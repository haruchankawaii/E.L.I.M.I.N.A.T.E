"""SQLite WAL high-throughput storage layer supporting 100k+ findings and atomic batch CSV tracking."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

from patroli.models import (
    BatchExportRecord,
    Category,
    DetectionResult,
    ISPStatus,
    ReviewStatus,
    Verdict,
    ZipArchiveRecord,
    utc_now_iso,
)
from patroli.security import extract_registered_domain, url_hash

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA temp_store=MEMORY;
PRAGMA cache_size=-65536;
PRAGMA busy_timeout=15000;

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url_hash TEXT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    registered_domain TEXT NOT NULL,
    category TEXT NOT NULL,
    verdict TEXT NOT NULL,
    review_status TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence_groups_json TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    isp_status TEXT NOT NULL,
    isp_block_reason TEXT,
    cloaking_detected INTEGER NOT NULL DEFAULT 0,
    cloaking_notes TEXT,
    redirect_chain_json TEXT NOT NULL,
    discovered_via TEXT NOT NULL,
    parent_url TEXT,
    title TEXT,
    http_status INTEGER,
    resolved_ip TEXT,
    favicon_hash TEXT,
    tls_sans_count INTEGER NOT NULL DEFAULT 0,
    screenshot_path TEXT,
    vision_verdict TEXT,
    vision_notes TEXT,
    stage2_done INTEGER NOT NULL DEFAULT 0,
    csv_batch_id INTEGER,
    first_seen_utc TEXT NOT NULL,
    last_checked_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_verdict_id ON findings(verdict, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_unexported ON findings(verdict, csv_batch_id, id ASC);
CREATE INDEX IF NOT EXISTS idx_findings_category_id ON findings(category, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_isp_id ON findings(isp_status, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_review_id ON findings(review_status, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_reg_domain ON findings(registered_domain);
CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(resolved_ip);
CREATE INDEX IF NOT EXISTS idx_findings_favicon ON findings(favicon_hash);

CREATE TABLE IF NOT EXISTS seen_urls (
    url_hash TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    first_seen_utc TEXT NOT NULL,
    last_status TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS csv_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_no INTEGER UNIQUE NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    item_count INTEGER NOT NULL,
    zip_archive_id INTEGER,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS zip_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    zip_no INTEGER UNIQUE NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    csv_count INTEGER NOT NULL,
    total_links INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ct_cursors (
    log_url TEXT PRIMARY KEY,
    last_index INTEGER NOT NULL,
    tree_size INTEGER NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS manual_seeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runtime_metrics (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
    cluster_id TEXT PRIMARY KEY,
    primary_category TEXT NOT NULL,
    domain_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    max_risk_score INTEGER NOT NULL,
    unblocked_count INTEGER NOT NULL,
    shared_pivots_json TEXT NOT NULL,
    shared_trackers_json TEXT NOT NULL,
    shared_payment_rails_json TEXT NOT NULL,
    shared_contacts_json TEXT NOT NULL,
    sample_domains_json TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS takedown_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    previous_isp_status TEXT,
    current_isp_status TEXT NOT NULL,
    current_http_status INTEGER,
    takedown_status TEXT NOT NULL,
    is_taken_down INTEGER NOT NULL DEFAULT 0,
    evidence_note TEXT,
    html_sha256 TEXT,
    checked_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_takedown_domain ON takedown_checks(domain, id DESC);
"""

_FINDINGS_OSINT_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("html_sha256", "TEXT"),
    ("screenshot_sha256", "TEXT"),
    ("trackers_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("ad_trails_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("payment_rails_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("public_contacts_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("theme_engine", "TEXT"),
    ("theme_hash", "TEXT"),
    ("cert_sha256", "TEXT"),
    ("cert_issuer", "TEXT"),
    ("tls_sans_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("ns_records_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("mx_records_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("registrar", "TEXT"),
    ("registrar_abuse_email", "TEXT"),
    ("asn_org", "TEXT"),
    ("hosting_abuse_email", "TEXT"),
    ("cluster_id", "TEXT"),
)


class PatroliStorage:
    """Thread-safe SQLite WAL repository optimized for high-volume crawling and cursor pagination."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,  # explicit transactions
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            # Safe idempotent migration for existing databases created prior to zip_archive_id & Hackathon 303 OSINT cols
            batch_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(csv_batches)").fetchall()
            }
            if "zip_archive_id" not in batch_cols:
                self._conn.execute("ALTER TABLE csv_batches ADD COLUMN zip_archive_id INTEGER")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_csv_batches_unzipped ON csv_batches(zip_archive_id, batch_no ASC)"
            )

            finding_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(findings)").fetchall()
            }
            for col_name, col_def in _FINDINGS_OSINT_MIGRATIONS:
                if col_name not in finding_cols:
                    self._conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_cluster ON findings(cluster_id)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_theme ON findings(theme_hash)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_cert ON findings(cert_sha256)")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Seen URL deduplication
    # ------------------------------------------------------------------
    def is_url_seen(self, normalized_url: str) -> bool:
        uh = url_hash(normalized_url)
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM seen_urls WHERE url_hash = ? LIMIT 1", (uh,)
            ).fetchone()
            return row is not None

    def mark_url_seen(self, normalized_url: str, domain: str, status: str) -> None:
        uh = url_hash(normalized_url)
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO seen_urls (url_hash, domain, first_seen_utc, last_status)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(url_hash) DO UPDATE SET last_status = excluded.last_status
                """,
                (uh, domain, now, status),
            )

    def bulk_mark_seen_urls(self, url_domain_pairs: list[tuple[str, str]], status: str = "dedup_imported") -> int:
        """Fast transactional bulk insert into seen_urls for cross-machine Drive/CSV deduplication."""
        if not url_domain_pairs:
            return 0
        now = utc_now_iso()
        rows = [(url_hash(u), d, now, status) for u, d in url_domain_pairs]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                before = self._conn.total_changes
                self._conn.executemany(
                    """
                    INSERT OR IGNORE INTO seen_urls (url_hash, domain, first_seen_utc, last_status)
                    VALUES (?, ?, ?, ?)
                    """,
                    rows,
                )
                inserted = self._conn.total_changes - before
                self._conn.execute("COMMIT")
                return inserted
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def backup_to_path(self, dest_path: Path) -> None:
        """Create an atomic, WAL-safe SQLite snapshot (safe for copying to Google Drive FUSE)."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest_path.with_suffix(dest_path.suffix + ".tmp")
        with self._lock:
            dest_conn = sqlite3.connect(str(tmp_path))
            try:
                self._conn.backup(dest_conn)
            finally:
                dest_conn.close()
        tmp_path.replace(dest_path)

    def increment_metric(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO runtime_metrics (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = value + excluded.value
                """,
                (key, delta),
            )

    def get_metrics(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM runtime_metrics").fetchall()
            return {r["key"]: int(r["value"]) for r in rows}

    # ------------------------------------------------------------------
    # Findings upsert & queries
    # ------------------------------------------------------------------
    def upsert_finding(
        self,
        *,
        url: str,
        final_url: str,
        domain: str,
        detection: DetectionResult,
        isp_status: ISPStatus,
        isp_block_reason: str | None,
        redirect_chain: list[str],
        discovered_via: str,
        parent_url: str | None = None,
        title: str = "",
        http_status: int | None = None,
        resolved_ip: str | None = None,
        favicon_hash: str | None = None,
        tls_sans_count: int = 0,
        screenshot_path: str | None = None,
        screenshot_sha256: str | None = None,
        vision_verdict: str | None = None,
        vision_notes: str | None = None,
        stage2_done: bool = False,
        osint: Any | None = None,
    ) -> tuple[int, bool]:
        """Insert or update a finding. Returns (finding_id, newly_verified_illegal)."""
        uh = url_hash(url)
        reg_domain = extract_registered_domain(domain)
        now = utc_now_iso()
        review_status = (
            ReviewStatus.AUTO_VERIFIED
            if detection.verdict == Verdict.VERIFIED_ILLEGAL
            else ReviewStatus.PENDING_REVIEW
        )
        groups_json = json.dumps(detection.confidence_groups, ensure_ascii=False)
        signals_json = json.dumps([s.to_dict() for s in detection.signals], ensure_ascii=False)
        redirects_json = json.dumps(redirect_chain, ensure_ascii=False)

        html_sha256 = getattr(osint, "html_sha256", None) if osint is not None else None
        trackers_json = json.dumps(getattr(osint, "trackers", []), ensure_ascii=False) if osint is not None else "[]"
        ad_trails_json = json.dumps(getattr(osint, "ad_trails", []), ensure_ascii=False) if osint is not None else "[]"
        payment_rails_json = json.dumps(getattr(osint, "payment_rails", []), ensure_ascii=False) if osint is not None else "[]"
        public_contacts_json = json.dumps(getattr(osint, "public_contacts", []), ensure_ascii=False) if osint is not None else "[]"
        theme_engine = getattr(osint, "theme_engine", None) if osint is not None else None
        theme_hash = getattr(osint, "theme_hash", None) if osint is not None else None
        cert_sha256 = getattr(osint, "cert_sha256", None) if osint is not None else None
        cert_issuer = getattr(osint, "cert_issuer", None) if osint is not None else None
        tls_sans_json = json.dumps(getattr(osint, "tls_sans", [])[:60], ensure_ascii=False) if osint is not None else "[]"
        ns_records_json = json.dumps(getattr(osint, "ns_records", []), ensure_ascii=False) if osint is not None else "[]"
        mx_records_json = json.dumps(getattr(osint, "mx_records", []), ensure_ascii=False) if osint is not None else "[]"
        registrar = getattr(osint, "registrar", None) if osint is not None else None
        registrar_abuse_email = getattr(osint, "registrar_abuse_email", None) if osint is not None else None
        asn_org = getattr(osint, "asn_org", None) if osint is not None else None
        hosting_abuse_email = getattr(osint, "hosting_abuse_email", None) if osint is not None else None

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT id, verdict, review_status, screenshot_path, screenshot_sha256, csv_batch_id "
                    "FROM findings WHERE url_hash = ?",
                    (uh,),
                ).fetchone()

                if existing is None:
                    cur = self._conn.execute(
                        """
                        INSERT INTO findings (
                            url_hash, url, final_url, domain, registered_domain,
                            category, verdict, review_status, risk_score,
                            confidence_groups_json, signals_json,
                            isp_status, isp_block_reason,
                            cloaking_detected, cloaking_notes,
                            redirect_chain_json, discovered_via, parent_url,
                            title, http_status, resolved_ip, favicon_hash,
                            tls_sans_count, screenshot_path, screenshot_sha256,
                            vision_verdict, vision_notes, stage2_done, csv_batch_id,
                            html_sha256, trackers_json, ad_trails_json,
                            payment_rails_json, public_contacts_json,
                            theme_engine, theme_hash, cert_sha256, cert_issuer,
                            tls_sans_json, ns_records_json, mx_records_json,
                            registrar, registrar_abuse_email, asn_org, hosting_abuse_email,
                            first_seen_utc, last_checked_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            uh,
                            url,
                            final_url or url,
                            domain,
                            reg_domain,
                            detection.category.value,
                            detection.verdict.value,
                            review_status.value,
                            int(detection.risk_score),
                            groups_json,
                            signals_json,
                            isp_status.value,
                            isp_block_reason,
                            1 if detection.cloaking_detected else 0,
                            detection.cloaking_notes,
                            redirects_json,
                            discovered_via,
                            parent_url,
                            (title or "")[:500],
                            http_status,
                            resolved_ip,
                            favicon_hash,
                            tls_sans_count,
                            screenshot_path,
                            screenshot_sha256,
                            vision_verdict,
                            vision_notes,
                            1 if stage2_done else 0,
                            html_sha256,
                            trackers_json,
                            ad_trails_json,
                            payment_rails_json,
                            public_contacts_json,
                            theme_engine,
                            theme_hash,
                            cert_sha256,
                            cert_issuer,
                            tls_sans_json,
                            ns_records_json,
                            mx_records_json,
                            registrar,
                            registrar_abuse_email,
                            asn_org,
                            hosting_abuse_email,
                            now,
                            now,
                        ),
                    )
                    finding_id = int(cur.lastrowid)
                    newly_verified = detection.verdict == Verdict.VERIFIED_ILLEGAL
                else:
                    finding_id = int(existing["id"])
                    prev_verdict = existing["verdict"]
                    keep_review = existing["review_status"]
                    if keep_review not in {
                        ReviewStatus.HUMAN_CONFIRMED.value,
                        ReviewStatus.FALSE_POSITIVE.value,
                    }:
                        keep_review = review_status.value

                    final_screenshot = screenshot_path or existing["screenshot_path"]
                    final_shot_sha = screenshot_sha256 or existing["screenshot_sha256"]
                    self._conn.execute(
                        """
                        UPDATE findings SET
                            final_url = ?,
                            category = ?,
                            verdict = ?,
                            review_status = ?,
                            risk_score = ?,
                            confidence_groups_json = ?,
                            signals_json = ?,
                            isp_status = ?,
                            isp_block_reason = ?,
                            cloaking_detected = ?,
                            cloaking_notes = COALESCE(?, cloaking_notes),
                            redirect_chain_json = ?,
                            title = CASE WHEN ? != '' THEN ? ELSE title END,
                            http_status = COALESCE(?, http_status),
                            resolved_ip = COALESCE(?, resolved_ip),
                            favicon_hash = COALESCE(?, favicon_hash),
                            tls_sans_count = MAX(tls_sans_count, ?),
                            screenshot_path = ?,
                            screenshot_sha256 = ?,
                            vision_verdict = COALESCE(?, vision_verdict),
                            vision_notes = COALESCE(?, vision_notes),
                            stage2_done = MAX(stage2_done, ?),
                            html_sha256 = COALESCE(?, html_sha256),
                            trackers_json = CASE WHEN ? != '[]' THEN ? ELSE trackers_json END,
                            ad_trails_json = CASE WHEN ? != '[]' THEN ? ELSE ad_trails_json END,
                            payment_rails_json = CASE WHEN ? != '[]' THEN ? ELSE payment_rails_json END,
                            public_contacts_json = CASE WHEN ? != '[]' THEN ? ELSE public_contacts_json END,
                            theme_engine = COALESCE(?, theme_engine),
                            theme_hash = COALESCE(?, theme_hash),
                            cert_sha256 = COALESCE(?, cert_sha256),
                            cert_issuer = COALESCE(?, cert_issuer),
                            tls_sans_json = CASE WHEN ? != '[]' THEN ? ELSE tls_sans_json END,
                            ns_records_json = CASE WHEN ? != '[]' THEN ? ELSE ns_records_json END,
                            mx_records_json = CASE WHEN ? != '[]' THEN ? ELSE mx_records_json END,
                            registrar = COALESCE(?, registrar),
                            registrar_abuse_email = COALESCE(?, registrar_abuse_email),
                            asn_org = COALESCE(?, asn_org),
                            hosting_abuse_email = COALESCE(?, hosting_abuse_email),
                            last_checked_utc = ?
                        WHERE id = ?
                        """,
                        (
                            final_url or url,
                            detection.category.value,
                            detection.verdict.value,
                            keep_review,
                            int(detection.risk_score),
                            groups_json,
                            signals_json,
                            isp_status.value,
                            isp_block_reason,
                            1 if detection.cloaking_detected else 0,
                            detection.cloaking_notes,
                            redirects_json,
                            (title or "")[:500],
                            (title or "")[:500],
                            http_status,
                            resolved_ip,
                            favicon_hash,
                            tls_sans_count,
                            final_screenshot,
                            final_shot_sha,
                            vision_verdict,
                            vision_notes,
                            1 if stage2_done else 0,
                            html_sha256,
                            trackers_json,
                            trackers_json,
                            ad_trails_json,
                            ad_trails_json,
                            payment_rails_json,
                            payment_rails_json,
                            public_contacts_json,
                            public_contacts_json,
                            theme_engine,
                            theme_hash,
                            cert_sha256,
                            cert_issuer,
                            tls_sans_json,
                            tls_sans_json,
                            ns_records_json,
                            ns_records_json,
                            mx_records_json,
                            mx_records_json,
                            registrar,
                            registrar_abuse_email,
                            asn_org,
                            hosting_abuse_email,
                            now,
                            finding_id,
                        ),
                    )
                    newly_verified = (
                        prev_verdict != Verdict.VERIFIED_ILLEGAL.value
                        and detection.verdict == Verdict.VERIFIED_ILLEGAL
                        and existing["csv_batch_id"] is None
                    )
                self._conn.execute("COMMIT")
                return finding_id, newly_verified
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            return self._row_to_finding_dict(row) if row else None

    def update_review_status(self, finding_id: int, status: ReviewStatus) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE findings SET review_status = ?, last_checked_utc = ? WHERE id = ?",
                (status.value, utc_now_iso(), finding_id),
            )
            return cur.rowcount > 0

    def update_screenshot(self, finding_id: int, screenshot_path: str, screenshot_sha256: str | None = None) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE findings SET screenshot_path = ?, screenshot_sha256 = COALESCE(?, screenshot_sha256), stage2_done = 1, last_checked_utc = ? WHERE id = ?",
                (screenshot_path, screenshot_sha256, utc_now_iso(), finding_id),
            )
            return cur.rowcount > 0

    def update_finding_osint(self, finding_id: int, osint: Any) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE findings SET
                    html_sha256 = COALESCE(?, html_sha256),
                    trackers_json = CASE WHEN ? != '[]' THEN ? ELSE trackers_json END,
                    ad_trails_json = CASE WHEN ? != '[]' THEN ? ELSE ad_trails_json END,
                    payment_rails_json = CASE WHEN ? != '[]' THEN ? ELSE payment_rails_json END,
                    public_contacts_json = CASE WHEN ? != '[]' THEN ? ELSE public_contacts_json END,
                    theme_engine = COALESCE(?, theme_engine),
                    theme_hash = COALESCE(?, theme_hash),
                    cert_sha256 = COALESCE(?, cert_sha256),
                    cert_issuer = COALESCE(?, cert_issuer),
                    tls_sans_json = CASE WHEN ? != '[]' THEN ? ELSE tls_sans_json END,
                    tls_sans_count = MAX(tls_sans_count, ?),
                    ns_records_json = CASE WHEN ? != '[]' THEN ? ELSE ns_records_json END,
                    mx_records_json = CASE WHEN ? != '[]' THEN ? ELSE mx_records_json END,
                    registrar = COALESCE(?, registrar),
                    registrar_abuse_email = COALESCE(?, registrar_abuse_email),
                    asn_org = COALESCE(?, asn_org),
                    hosting_abuse_email = COALESCE(?, hosting_abuse_email),
                    last_checked_utc = ?
                WHERE id = ?
                """,
                (
                    osint.html_sha256 or None,
                    json.dumps(osint.trackers, ensure_ascii=False),
                    json.dumps(osint.trackers, ensure_ascii=False),
                    json.dumps(osint.ad_trails, ensure_ascii=False),
                    json.dumps(osint.ad_trails, ensure_ascii=False),
                    json.dumps(osint.payment_rails, ensure_ascii=False),
                    json.dumps(osint.payment_rails, ensure_ascii=False),
                    json.dumps(osint.public_contacts, ensure_ascii=False),
                    json.dumps(osint.public_contacts, ensure_ascii=False),
                    osint.theme_engine,
                    osint.theme_hash,
                    osint.cert_sha256,
                    osint.cert_issuer,
                    json.dumps(osint.tls_sans[:60], ensure_ascii=False),
                    json.dumps(osint.tls_sans[:60], ensure_ascii=False),
                    len(osint.tls_sans),
                    json.dumps(osint.ns_records, ensure_ascii=False),
                    json.dumps(osint.ns_records, ensure_ascii=False),
                    json.dumps(osint.mx_records, ensure_ascii=False),
                    json.dumps(osint.mx_records, ensure_ascii=False),
                    osint.registrar,
                    osint.registrar_abuse_email,
                    osint.asn_org,
                    osint.hosting_abuse_email,
                    utc_now_iso(),
                    finding_id,
                ),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Clusters & Takedown Verification Persistence (Hackathon 303)
    # ------------------------------------------------------------------
    def replace_clusters(self, cluster_rows: list[dict[str, Any]], finding_cluster_map: dict[int, str]) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM clusters")
                self._conn.execute("UPDATE findings SET cluster_id = NULL")
                self._conn.executemany(
                    """
                    INSERT INTO clusters (
                        cluster_id, primary_category, domain_count, finding_count,
                        max_risk_score, unblocked_count, shared_pivots_json,
                        shared_trackers_json, shared_payment_rails_json,
                        shared_contacts_json, sample_domains_json, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            c["cluster_id"],
                            c["primary_category"],
                            c["domain_count"],
                            c["finding_count"],
                            c["max_risk_score"],
                            c["unblocked_count"],
                            json.dumps(c["shared_pivots"], ensure_ascii=False),
                            json.dumps(c["shared_trackers"], ensure_ascii=False),
                            json.dumps(c["shared_payment_rails"], ensure_ascii=False),
                            json.dumps(c["shared_contacts"], ensure_ascii=False),
                            json.dumps(c["sample_domains"], ensure_ascii=False),
                            now,
                        )
                        for c in cluster_rows
                    ],
                )
                self._conn.executemany(
                    "UPDATE findings SET cluster_id = ? WHERE id = ?",
                    [(cid, fid) for fid, cid in finding_cluster_map.items()],
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_clusters(self, limit: int = 100, min_domains: int = 1) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM clusters
                WHERE domain_count >= ?
                ORDER BY domain_count DESC, finding_count DESC, max_risk_score DESC
                LIMIT ?
                """,
                (min_domains, limit),
            ).fetchall()
            return [
                {
                    "cluster_id": r["cluster_id"],
                    "primary_category": r["primary_category"],
                    "domain_count": int(r["domain_count"]),
                    "finding_count": int(r["finding_count"]),
                    "max_risk_score": int(r["max_risk_score"]),
                    "unblocked_count": int(r["unblocked_count"]),
                    "shared_pivots": json.loads(r["shared_pivots_json"] or "[]"),
                    "shared_trackers": json.loads(r["shared_trackers_json"] or "[]"),
                    "shared_payment_rails": json.loads(r["shared_payment_rails_json"] or "[]"),
                    "shared_contacts": json.loads(r["shared_contacts_json"] or "[]"),
                    "sample_domains": json.loads(r["sample_domains_json"] or "[]"),
                    "updated_at_utc": r["updated_at_utc"],
                }
                for r in rows
            ]

    def get_cluster_findings(self, cluster_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE cluster_id = ? ORDER BY risk_score DESC, id ASC",
                (cluster_id,),
            ).fetchall()
            return [self._row_to_finding_dict(r) for r in rows]

    def record_takedown_check(
        self,
        *,
        finding_id: int | None,
        url: str,
        domain: str,
        previous_isp_status: str | None,
        current_isp_status: str,
        current_http_status: int | None,
        takedown_status: str,
        is_taken_down: bool,
        evidence_note: str,
        html_sha256: str | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO takedown_checks (
                    finding_id, url, domain, previous_isp_status,
                    current_isp_status, current_http_status,
                    takedown_status, is_taken_down, evidence_note,
                    html_sha256, checked_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    url,
                    domain,
                    previous_isp_status,
                    current_isp_status,
                    current_http_status,
                    takedown_status,
                    1 if is_taken_down else 0,
                    evidence_note,
                    html_sha256,
                    utc_now_iso(),
                ),
            )
            return int(cur.lastrowid)

    def list_takedown_checks(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM takedown_checks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def list_findings_cursor(
        self,
        *,
        limit: int = 50,
        before_id: int | None = None,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
        search: str | None = None,
    ) -> tuple[list[dict[str, Any]], int | None]:
        """Fast keyset/cursor-paginated query designed for 100k+ rows."""
        clauses: list[str] = []
        params: list[Any] = []
        if before_id is not None:
            clauses.append("id < ?")
            params.append(before_id)
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if isp_status:
            clauses.append("isp_status = ?")
            params.append(isp_status)
        if review_status:
            clauses.append("review_status = ?")
            params.append(review_status)
        if search:
            like = f"%{search.strip()}%"
            clauses.append("(url LIKE ? OR domain LIKE ? OR title LIKE ?)")
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM findings {where} ORDER BY id DESC LIMIT ?"
        params.append(limit + 1)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        has_more = len(rows) > limit
        items = [self._row_to_finding_dict(r) for r in rows[:limit]]
        next_cursor = items[-1]["id"] if (has_more and items) else None
        return items, next_cursor

    def iter_findings_stream(
        self,
        *,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
        chunk_size: int = 500,
    ) -> Iterator[dict[str, Any]]:
        """Memory-safe keyset streaming iterator for exporting 100k+ rows."""
        last_id = 0
        while True:
            clauses = ["id > ?"]
            params: list[Any] = [last_id]
            if verdict:
                clauses.append("verdict = ?")
                params.append(verdict)
            if category:
                clauses.append("category = ?")
                params.append(category)
            if isp_status:
                clauses.append("isp_status = ?")
                params.append(isp_status)
            if review_status:
                clauses.append("review_status = ?")
                params.append(review_status)
            sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY id ASC LIMIT ?"
            params.append(chunk_size)
            with self._lock:
                rows = self._conn.execute(sql, params).fetchall()
            if not rows:
                break
            for row in rows:
                item = self._row_to_finding_dict(row)
                last_id = item["id"]
                yield item

    # ------------------------------------------------------------------
    # Auto-Batch CSV (19 links per batch) transactional helpers
    # ------------------------------------------------------------------
    def count_unexported_verified(self) -> int:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM findings
                WHERE verdict = ? AND csv_batch_id IS NULL
                  AND review_status != ?
                """,
                (Verdict.VERIFIED_ILLEGAL.value, ReviewStatus.FALSE_POSITIVE.value),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def peek_unexported_verified(self, batch_size: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM findings
                WHERE verdict = ? AND csv_batch_id IS NULL
                  AND review_status != ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (Verdict.VERIFIED_ILLEGAL.value, ReviewStatus.FALSE_POSITIVE.value, batch_size),
            ).fetchall()
            return [self._row_to_finding_dict(r) for r in rows]

    def get_next_batch_no(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(batch_no), 0) AS max_no FROM csv_batches"
            ).fetchone()
            return int(row["max_no"]) + 1

    def commit_csv_batch(
        self,
        *,
        batch_no: int,
        filename: str,
        file_path: str,
        finding_ids: list[int],
    ) -> BatchExportRecord:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO csv_batches (batch_no, filename, file_path, item_count, created_at_utc)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (batch_no, filename, file_path, len(finding_ids), now),
                )
                batch_id = int(cur.lastrowid)
                placeholders = ",".join("?" for _ in finding_ids)
                self._conn.execute(
                    f"UPDATE findings SET csv_batch_id = ? WHERE id IN ({placeholders})",
                    [batch_id, *finding_ids],
                )
                self._conn.execute("COMMIT")
                return BatchExportRecord(
                    id=batch_id,
                    batch_no=batch_no,
                    filename=filename,
                    file_path=file_path,
                    item_count=len(finding_ids),
                    created_at_utc=now,
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_csv_batches(self, limit: int = 100) -> list[BatchExportRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM csv_batches ORDER BY batch_no DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                BatchExportRecord(
                    id=int(r["id"]),
                    batch_no=int(r["batch_no"]),
                    filename=r["filename"],
                    file_path=r["file_path"],
                    item_count=int(r["item_count"]),
                    created_at_utc=r["created_at_utc"],
                    zip_archive_id=r["zip_archive_id"],
                )
                for r in rows
            ]

    def get_csv_batch_by_filename(self, filename: str) -> BatchExportRecord | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM csv_batches WHERE filename = ? LIMIT 1",
                (filename,),
            ).fetchone()
            if not r:
                return None
            return BatchExportRecord(
                id=int(r["id"]),
                batch_no=int(r["batch_no"]),
                filename=r["filename"],
                file_path=r["file_path"],
                item_count=int(r["item_count"]),
                created_at_utc=r["created_at_utc"],
                zip_archive_id=r["zip_archive_id"],
            )

    # ------------------------------------------------------------------
    # Auto-ZIP Archive (every 50 CSV batches) transactional helpers
    # ------------------------------------------------------------------
    def count_unzipped_csv_batches(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM csv_batches WHERE zip_archive_id IS NULL"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def peek_unzipped_csv_batches(self, limit: int) -> list[BatchExportRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM csv_batches
                WHERE zip_archive_id IS NULL
                ORDER BY batch_no ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                BatchExportRecord(
                    id=int(r["id"]),
                    batch_no=int(r["batch_no"]),
                    filename=r["filename"],
                    file_path=r["file_path"],
                    item_count=int(r["item_count"]),
                    created_at_utc=r["created_at_utc"],
                    zip_archive_id=r["zip_archive_id"],
                )
                for r in rows
            ]

    def get_next_zip_no(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(zip_no), 0) AS max_no FROM zip_archives"
            ).fetchone()
            return int(row["max_no"]) + 1

    def commit_zip_archive(
        self,
        *,
        zip_no: int,
        filename: str,
        file_path: str,
        csv_batch_ids: list[int],
        total_links: int,
    ) -> ZipArchiveRecord:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO zip_archives (zip_no, filename, file_path, csv_count, total_links, created_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (zip_no, filename, file_path, len(csv_batch_ids), total_links, now),
                )
                zip_id = int(cur.lastrowid)
                placeholders = ",".join("?" for _ in csv_batch_ids)
                self._conn.execute(
                    f"UPDATE csv_batches SET zip_archive_id = ? WHERE id IN ({placeholders})",
                    [zip_id, *csv_batch_ids],
                )
                self._conn.execute("COMMIT")
                return ZipArchiveRecord(
                    id=zip_id,
                    zip_no=zip_no,
                    filename=filename,
                    file_path=file_path,
                    csv_count=len(csv_batch_ids),
                    total_links=total_links,
                    created_at_utc=now,
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_zip_archives(self, limit: int = 100) -> list[ZipArchiveRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM zip_archives ORDER BY zip_no DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                ZipArchiveRecord(
                    id=int(r["id"]),
                    zip_no=int(r["zip_no"]),
                    filename=r["filename"],
                    file_path=r["file_path"],
                    csv_count=int(r["csv_count"]),
                    total_links=int(r["total_links"]),
                    created_at_utc=r["created_at_utc"],
                )
                for r in rows
            ]

    def get_zip_archive_by_filename(self, filename: str) -> ZipArchiveRecord | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM zip_archives WHERE filename = ? LIMIT 1",
                (filename,),
            ).fetchone()
            if not r:
                return None
            return ZipArchiveRecord(
                id=int(r["id"]),
                zip_no=int(r["zip_no"]),
                filename=r["filename"],
                file_path=r["file_path"],
                csv_count=int(r["csv_count"]),
                total_links=int(r["total_links"]),
                created_at_utc=r["created_at_utc"],
            )

    # ------------------------------------------------------------------
    # CT Log Cursors & Manual Seeds
    # ------------------------------------------------------------------
    def get_ct_cursor(self, log_url: str) -> int | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT last_index FROM ct_cursors WHERE log_url = ?",
                (log_url,),
            ).fetchone()
            return int(row["last_index"]) if row else None

    def set_ct_cursor(self, log_url: str, last_index: int, tree_size: int) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ct_cursors (log_url, last_index, tree_size, updated_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(log_url) DO UPDATE SET
                    last_index = excluded.last_index,
                    tree_size = excluded.tree_size,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (log_url, last_index, tree_size, utc_now_iso()),
            )

    def add_manual_seed(self, url: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO manual_seeds (url, status, created_at_utc) VALUES (?, 'queued', ?)",
                (url, utc_now_iso()),
            )
            return int(cur.lastrowid)

    # ------------------------------------------------------------------
    # Summary stats
    # ------------------------------------------------------------------
    def get_summary_stats(self, batch_size: int = 19, zip_every_csv: int = 50) -> dict[str, Any]:
        with self._lock:
            verdict_rows = self._conn.execute(
                "SELECT verdict, COUNT(*) AS cnt FROM findings GROUP BY verdict"
            ).fetchall()
            cat_rows = self._conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM findings WHERE verdict = ? GROUP BY category",
                (Verdict.VERIFIED_ILLEGAL.value,),
            ).fetchall()
            isp_rows = self._conn.execute(
                "SELECT isp_status, COUNT(*) AS cnt FROM findings WHERE verdict = ? GROUP BY isp_status",
                (Verdict.VERIFIED_ILLEGAL.value,),
            ).fetchall()
            seen_total = self._conn.execute("SELECT COUNT(*) AS cnt FROM seen_urls").fetchone()["cnt"]
            batches_total = self._conn.execute("SELECT COUNT(*) AS cnt FROM csv_batches").fetchone()["cnt"]
            zips_total = self._conn.execute("SELECT COUNT(*) AS cnt FROM zip_archives").fetchone()["cnt"]

        verdicts = {r["verdict"]: int(r["cnt"]) for r in verdict_rows}
        categories = {r["category"]: int(r["cnt"]) for r in cat_rows}
        isp_counts = {r["isp_status"]: int(r["cnt"]) for r in isp_rows}
        unexported = self.count_unexported_verified()
        unzipped_csv = self.count_unzipped_csv_batches()
        metrics = self.get_metrics()

        return {
            "verified_illegal": verdicts.get(Verdict.VERIFIED_ILLEGAL.value, 0),
            "needs_review": verdicts.get(Verdict.NEEDS_REVIEW.value, 0),
            "total_findings": sum(verdicts.values()),
            "total_seen_urls": int(seen_total),
            "categories": categories,
            "isp_status": isp_counts,
            "csv_batches_total": int(batches_total),
            "auto_csv_batch_size": batch_size,
            "unexported_verified_pending": unexported,
            "zip_archives_total": int(zips_total),
            "auto_zip_every_csv": zip_every_csv,
            "unzipped_csv_pending": unzipped_csv,
            "clusters_total": int(
                self._conn.execute("SELECT COUNT(*) AS cnt FROM clusters WHERE domain_count >= 2").fetchone()["cnt"]
            ),
            "takedowns_verified": int(
                self._conn.execute("SELECT COUNT(DISTINCT domain) AS cnt FROM takedown_checks WHERE is_taken_down = 1").fetchone()["cnt"]
            ),
            "metrics": metrics,
        }

    @staticmethod
    def _row_to_finding_dict(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())

        def _col(name: str, default: Any = None) -> Any:
            return row[name] if name in keys else default

        return {
            "id": int(row["id"]),
            "url": row["url"],
            "final_url": row["final_url"],
            "domain": row["domain"],
            "registered_domain": row["registered_domain"],
            "category": row["category"],
            "verdict": row["verdict"],
            "review_status": row["review_status"],
            "risk_score": int(row["risk_score"]),
            "confidence_groups": json.loads(row["confidence_groups_json"] or "[]"),
            "signals": json.loads(row["signals_json"] or "[]"),
            "isp_status": row["isp_status"],
            "isp_block_reason": row["isp_block_reason"],
            "cloaking_detected": bool(row["cloaking_detected"]),
            "cloaking_notes": row["cloaking_notes"],
            "redirect_chain": json.loads(row["redirect_chain_json"] or "[]"),
            "discovered_via": row["discovered_via"],
            "parent_url": row["parent_url"],
            "title": row["title"] or "",
            "http_status": row["http_status"],
            "resolved_ip": row["resolved_ip"],
            "favicon_hash": row["favicon_hash"],
            "tls_sans_count": int(row["tls_sans_count"] or 0),
            "screenshot_path": row["screenshot_path"],
            "screenshot_sha256": _col("screenshot_sha256"),
            "vision_verdict": row["vision_verdict"],
            "vision_notes": row["vision_notes"],
            "stage2_done": bool(row["stage2_done"]),
            "csv_batch_id": row["csv_batch_id"],
            "html_sha256": _col("html_sha256"),
            "trackers": json.loads(_col("trackers_json") or "[]"),
            "ad_trails": json.loads(_col("ad_trails_json") or "[]"),
            "payment_rails": json.loads(_col("payment_rails_json") or "[]"),
            "public_contacts": json.loads(_col("public_contacts_json") or "[]"),
            "theme_engine": _col("theme_engine"),
            "theme_hash": _col("theme_hash"),
            "cert_sha256": _col("cert_sha256"),
            "cert_issuer": _col("cert_issuer"),
            "tls_sans": json.loads(_col("tls_sans_json") or "[]"),
            "ns_records": json.loads(_col("ns_records_json") or "[]"),
            "mx_records": json.loads(_col("mx_records_json") or "[]"),
            "registrar": _col("registrar"),
            "registrar_abuse_email": _col("registrar_abuse_email"),
            "asn_org": _col("asn_org"),
            "hosting_abuse_email": _col("hosting_abuse_email"),
            "cluster_id": _col("cluster_id"),
            "first_seen_utc": row["first_seen_utc"],
            "last_checked_utc": row["last_checked_utc"],
        }
