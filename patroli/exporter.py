"""Atomic Auto-Batch CSV Exporter (per 19 verified links), Auto-ZIP Archiver (per 50 CSVs), Drive Sync, and Cross-Machine Dedup."""

from __future__ import annotations

import csv
import io
import json
import logging
import shutil
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from patroli.config import Settings
from patroli.models import BatchExportRecord, ZipArchiveRecord
from patroli.security import extract_registered_domain, normalize_url, safe_filename_slug
from patroli.storage import PatroliStorage

logger = logging.getLogger("patroli.exporter")

CSV_HEADERS: list[str] = [
    "no",
    "batch_no",
    "finding_id",
    "cluster_id",
    "url",
    "final_url",
    "domain",
    "registered_domain",
    "category",
    "verdict",
    "review_status",
    "risk_score",
    "confidence_groups",
    "isp_status",
    "isp_block_reason",
    "cloaking_detected",
    "cloaking_notes",
    "title",
    "http_status",
    "resolved_ip",
    "trackers",
    "ad_trails",
    "payment_rails",
    "public_contacts",
    "theme_engine",
    "theme_hash",
    "cert_sha256",
    "cert_issuer",
    "ns_records",
    "registrar",
    "registrar_abuse_email",
    "asn_org",
    "hosting_abuse_email",
    "html_sha256",
    "screenshot_sha256",
    "matched_signals",
    "redirect_chain",
    "discovered_via",
    "screenshot_file",
    "first_seen_utc",
    "last_checked_utc",
]


def _csv_safe_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection (=, +, -, @) when exported CSV is opened in Excel."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text


def format_finding_csv_row(index_no: int, batch_no: int | str, item: dict[str, Any]) -> list[str]:
    signals_str = "; ".join(
        f"[{s.get('group')}:{s.get('code')}(+{s.get('weight')})] {s.get('detail', '')}"
        for s in (item.get("signals") or [])
    )
    groups_str = ", ".join(item.get("confidence_groups") or [])
    redirects_str = " -> ".join(item.get("redirect_chain") or [])
    return [
        str(index_no),
        str(batch_no),
        str(item.get("id", "")),
        _csv_safe_cell(item.get("cluster_id", "")),
        _csv_safe_cell(item.get("url", "")),
        _csv_safe_cell(item.get("final_url", "")),
        _csv_safe_cell(item.get("domain", "")),
        _csv_safe_cell(item.get("registered_domain", "")),
        _csv_safe_cell(item.get("category", "")),
        _csv_safe_cell(item.get("verdict", "")),
        _csv_safe_cell(item.get("review_status", "")),
        str(item.get("risk_score", 0)),
        _csv_safe_cell(groups_str),
        _csv_safe_cell(item.get("isp_status", "")),
        _csv_safe_cell(item.get("isp_block_reason", "")),
        "YES" if item.get("cloaking_detected") else "NO",
        _csv_safe_cell(item.get("cloaking_notes", "")),
        _csv_safe_cell(item.get("title", "")),
        str(item.get("http_status") or ""),
        _csv_safe_cell(item.get("resolved_ip", "")),
        _csv_safe_cell(", ".join(item.get("trackers") or [])),
        _csv_safe_cell(", ".join(item.get("ad_trails") or [])),
        _csv_safe_cell(", ".join(item.get("payment_rails") or [])),
        _csv_safe_cell(", ".join(item.get("public_contacts") or [])),
        _csv_safe_cell(item.get("theme_engine", "")),
        _csv_safe_cell(item.get("theme_hash", "")),
        _csv_safe_cell(item.get("cert_sha256", "")),
        _csv_safe_cell(item.get("cert_issuer", "")),
        _csv_safe_cell(", ".join(item.get("ns_records") or [])),
        _csv_safe_cell(item.get("registrar", "")),
        _csv_safe_cell(item.get("registrar_abuse_email", "")),
        _csv_safe_cell(item.get("asn_org", "")),
        _csv_safe_cell(item.get("hosting_abuse_email", "")),
        _csv_safe_cell(item.get("html_sha256", "")),
        _csv_safe_cell(item.get("screenshot_sha256", "")),
        _csv_safe_cell(signals_str),
        _csv_safe_cell(redirects_str),
        _csv_safe_cell(item.get("discovered_via", "")),
        _csv_safe_cell(item.get("screenshot_path", "")),
        _csv_safe_cell(item.get("first_seen_utc", "")),
        _csv_safe_cell(item.get("last_checked_utc", "")),
    ]


def _atomic_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    shutil.copy2(src, tmp)
    tmp.replace(dst)


class BatchCSVExporter:
    """Auto-exports CSV every N (default 19) verified links, auto-ZIPs every M (default 50) CSVs, and syncs to Google Drive."""

    def __init__(self, settings: Settings, storage: PatroliStorage) -> None:
        self.settings = settings
        self.storage = storage
        self._lock = threading.Lock()
        self.settings.ensure_dirs()
        self._worker_slug = safe_filename_slug(settings.worker_name or "local", max_len=24)

    @property
    def batch_size(self) -> int:
        return self.settings.auto_csv_batch_size

    @property
    def zip_every_csv(self) -> int:
        return self.settings.auto_zip_every_csv

    def check_and_export_batches(self) -> list[BatchExportRecord]:
        """Export one or more complete batches of exactly `auto_csv_batch_size` (default 19) verified links."""
        created: list[BatchExportRecord] = []
        with self._lock:
            while True:
                pending = self.storage.peek_unexported_verified(self.batch_size)
                if len(pending) < self.batch_size:
                    break
                record = self._write_and_commit_batch(pending)
                created.append(record)
        return created

    def check_and_create_zip_archives(self) -> list[ZipArchiveRecord]:
        """Bundle every `auto_zip_every_csv` (default 50) unarchived CSV batches into one compressed ZIP file."""
        if self.zip_every_csv <= 0:
            return []
        created: list[ZipArchiveRecord] = []
        with self._lock:
            while True:
                pending_csvs = self.storage.peek_unzipped_csv_batches(self.zip_every_csv)
                if len(pending_csvs) < self.zip_every_csv:
                    break
                zip_rec = self._write_and_commit_zip(pending_csvs)
                if zip_rec is not None:
                    created.append(zip_rec)
                else:
                    break
        return created

    def check_export_and_archive(self) -> tuple[list[BatchExportRecord], list[ZipArchiveRecord]]:
        """Run both auto-CSV (every 19 links) and auto-ZIP (every 50 CSVs) checks sequentially."""
        batches = self.check_and_export_batches()
        zips = self.check_and_create_zip_archives()
        return batches, zips

    def flush_partial_batch(self) -> BatchExportRecord | None:
        """Manually export remaining (< 19) unexported verified links into a CSV batch on user request."""
        with self._lock:
            pending = self.storage.peek_unexported_verified(self.batch_size)
            if not pending:
                return None
            return self._write_and_commit_batch(pending)

    def flush_partial_zip(self) -> ZipArchiveRecord | None:
        """Manually package remaining (< 50) unarchived CSV files into a ZIP archive."""
        with self._lock:
            limit = self.zip_every_csv if self.zip_every_csv > 0 else 50
            pending_csvs = self.storage.peek_unzipped_csv_batches(limit)
            if not pending_csvs:
                return None
            return self._write_and_commit_zip(pending_csvs)

    def _write_and_commit_batch(self, items: list[dict[str, Any]]) -> BatchExportRecord:
        batch_no = self.storage.get_next_batch_no()
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"{self._worker_slug}_batch_{batch_no:04d}_{len(items)}links_{ts}.csv"
        out_path = self.settings.exports_dir / filename
        tmp_path = out_path.with_suffix(".csv.tmp")

        # UTF-8 with BOM (utf-8-sig) ensures clean opening in Windows Excel
        with tmp_path.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(CSV_HEADERS)
            for idx, item in enumerate(items, start=1):
                writer.writerow(format_finding_csv_row(idx, batch_no, item))

        tmp_path.replace(out_path)

        # Mirror CSV immediately to Google Drive if configured
        if self.settings.drive_sync_dir is not None:
            drive_csv_dst = self.settings.drive_sync_dir / "csv" / self._worker_slug / filename
            try:
                _atomic_copy(out_path, drive_csv_dst)
            except Exception as exc:
                logger.warning("Failed to mirror CSV %s to Drive: %s", filename, exc)

        finding_ids = [int(it["id"]) for it in items]
        return self.storage.commit_csv_batch(
            batch_no=batch_no,
            filename=filename,
            file_path=str(out_path.resolve()),
            finding_ids=finding_ids,
        )

    def _write_and_commit_zip(self, batches: list[BatchExportRecord]) -> ZipArchiveRecord | None:
        zip_no = self.storage.get_next_zip_no()
        total_links = sum(b.item_count for b in batches)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"{self._worker_slug}_archive_{zip_no:04d}_{len(batches)}csv_{total_links}links_{ts}.zip"
        out_path = self.settings.zips_dir / filename
        tmp_path = out_path.with_suffix(".zip.tmp")

        added_files: list[Path] = []
        with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for b in batches:
                candidate = Path(b.file_path)
                if not candidate.exists():
                    alt = self.settings.exports_dir / b.filename
                    if alt.exists():
                        candidate = alt
                    elif self.settings.drive_sync_dir is not None:
                        drive_alt = self.settings.drive_sync_dir / "csv" / self._worker_slug / b.filename
                        if drive_alt.exists():
                            candidate = drive_alt
                if candidate.exists():
                    zf.write(candidate, arcname=b.filename)
                    added_files.append(candidate)

        if not added_files:
            tmp_path.unlink(missing_ok=True)
            return None

        tmp_path.replace(out_path)

        # Mirror ZIP immediately to Google Drive if configured
        if self.settings.drive_sync_dir is not None:
            drive_zip_dst = self.settings.drive_sync_dir / "zips" / filename
            try:
                _atomic_copy(out_path, drive_zip_dst)
            except Exception as exc:
                logger.warning("Failed to mirror ZIP %s to Drive: %s", filename, exc)

        record = self.storage.commit_zip_archive(
            zip_no=zip_no,
            filename=filename,
            file_path=str(out_path.resolve()),
            csv_batch_ids=[b.id for b in batches],
            total_links=total_links,
        )

        # Optionally remove individual loose CSVs after they are safely packed into the ZIP
        if self.settings.remove_csv_after_zip:
            for b in batches:
                for p in [
                    Path(b.file_path),
                    self.settings.exports_dir / b.filename,
                    *(
                        [self.settings.drive_sync_dir / "csv" / self._worker_slug / b.filename]
                        if self.settings.drive_sync_dir is not None
                        else []
                    ),
                ]:
                    try:
                        p.unlink(missing_ok=True)
                    except Exception:
                        pass

        return record

    def sync_db_checkpoint_to_drive(self) -> Path | None:
        """Safely back up active local SSD SQLite DB into Google Drive state folder using online backup API."""
        if self.settings.drive_sync_dir is None:
            return None
        dest = self.settings.drive_sync_dir / "state" / f"{self._worker_slug}_patroli.db"
        self.storage.backup_to_path(dest)
        return dest

    def import_dedup_from_directory(self, directory: Path) -> int:
        """Scan existing CSV & ZIP archives in a shared directory (e.g. Google Drive) and mark URLs as seen."""
        if not directory.exists():
            return 0
        pairs: list[tuple[str, str]] = []
        seen_local: set[str] = set()

        def _extract_rows_from_csv_text(text: str) -> None:
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                for key in ("url", "final_url"):
                    raw_u = (row.get(key) or "").lstrip("'").strip()
                    if not raw_u:
                        continue
                    norm = normalize_url(raw_u)
                    if norm and norm not in seen_local:
                        seen_local.add(norm)
                        dom = (row.get("domain") or "").lstrip("'").strip() or extract_registered_domain(norm)
                        pairs.append((norm, dom))

        for csv_path in directory.rglob("*.csv"):
            try:
                _extract_rows_from_csv_text(csv_path.read_text(encoding="utf-8-sig", errors="replace"))
            except Exception:
                continue

        for zip_path in directory.rglob("*.zip"):
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for name in zf.namelist():
                        if name.lower().endswith(".csv"):
                            raw = zf.read(name).decode("utf-8-sig", errors="replace")
                            _extract_rows_from_csv_text(raw)
            except Exception:
                continue

        if not pairs:
            return 0
        return self.storage.bulk_mark_seen_urls(pairs, status="dedup_imported")

    def stream_csv_chunks(
        self,
        *,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
    ) -> Iterator[bytes]:
        """Memory-safe streaming CSV generator capable of exporting 100k+ rows."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(CSV_HEADERS)
        yield ("\ufeff" + buf.getvalue()).encode("utf-8")

        row_no = 0
        for item in self.storage.iter_findings_stream(
            verdict=verdict,
            category=category,
            isp_status=isp_status,
            review_status=review_status,
        ):
            row_no += 1
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(format_finding_csv_row(row_no, item.get("csv_batch_id") or "", item))
            yield buf.getvalue().encode("utf-8")

    def stream_jsonl_chunks(
        self,
        *,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
    ) -> Iterator[bytes]:
        """Memory-safe streaming JSONL generator for 100k+ rows."""
        for item in self.storage.iter_findings_stream(
            verdict=verdict,
            category=category,
            isp_status=isp_status,
            review_status=review_status,
        ):
            yield (json.dumps(item, ensure_ascii=False) + "\n").encode("utf-8")

    def export_all_to_file(
        self,
        out_path: Path,
        *,
        fmt: str = "csv",
        verdict: str | None = None,
    ) -> int:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        count = 0
        if fmt == "jsonl":
            with tmp.open("wb") as fh:
                for chunk in self.stream_jsonl_chunks(verdict=verdict):
                    fh.write(chunk)
                    count += 1
        else:
            with tmp.open("wb") as fh:
                for i, chunk in enumerate(self.stream_csv_chunks(verdict=verdict)):
                    fh.write(chunk)
                    if i > 0:
                        count += 1
        tmp.replace(out_path)
        return count


def merge_and_deduplicate_exports(source_dirs: list[Path], output_csv: Path) -> tuple[int, int]:
    """Merge all CSV and ZIP exports from Local + Colab directories into one deduplicated master CSV.

    Returns (unique_rows_written, duplicates_skipped).
    """
    seen_urls: set[str] = set()
    unique_rows: list[dict[str, str]] = []
    duplicates = 0

    def _consume_csv(text: str) -> None:
        nonlocal duplicates
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            raw_u = (row.get("url") or "").lstrip("'").strip()
            norm = normalize_url(raw_u) or raw_u.lower()
            if not norm:
                continue
            if norm in seen_urls:
                duplicates += 1
                continue
            seen_urls.add(norm)
            unique_rows.append(row)

    for src in source_dirs:
        if not src.exists():
            continue
        for csv_path in sorted(src.rglob("*.csv")):
            try:
                _consume_csv(csv_path.read_text(encoding="utf-8-sig", errors="replace"))
            except Exception:
                continue
        for zip_path in sorted(src.rglob("*.zip")):
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for name in sorted(zf.namelist()):
                        if name.lower().endswith(".csv"):
                            _consume_csv(zf.read(name).decode("utf-8-sig", errors="replace"))
            except Exception:
                continue

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_csv.with_suffix(".csv.tmp")
    with tmp.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADERS)
        for idx, row in enumerate(unique_rows, start=1):
            out_row = [str(idx)] + [_csv_safe_cell(row.get(col, "")) for col in CSV_HEADERS[1:]]
            writer.writerow(out_row)
    tmp.replace(output_csv)
    return len(unique_rows), duplicates
