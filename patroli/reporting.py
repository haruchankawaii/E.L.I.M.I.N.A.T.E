"""Hackathon 303 Stage 6 Reporting: Reproducible Cluster Dossiers, Abuse Reports, Takedown Verifier, and CSV OSINT Enricher."""

from __future__ import annotations

import asyncio
import csv
import html as html_lib
import io
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from patroli.clustering import build_clusters
from patroli.config import Settings
from patroli.crawler.http_stage import HTTPStageCrawler
from patroli.detector import StrictDetector
from patroli.dns_resolver import DualDNSResolver, is_isp_block_response
from patroli.models import Category, DetectionResult, DetectionSignal, ISPStatus, Verdict, utc_now_iso
from patroli.osint import (
    PassiveOSINTClient,
    extract_page_osint,
    fetch_tls_cert_details,
    sha256_text,
)
from patroli.security import extract_registered_domain, normalize_url
from patroli.storage import PatroliStorage

_SUSPENDED_PAGE_MARKERS: tuple[str, ...] = (
    "account suspended",
    "this account has been suspended",
    "site has been suspended",
    "website has been disabled",
    "page not found - cloudflare",
    "deployment_not_found",
    "this deployment does not exist",
    "domain has been seized",
    "taken down for abuse",
    "suspended due to abuse",
    "451 unavailable for legal reasons",
    "this site has been blocked",
)


# ---------------------------------------------------------------------------
# 1. Reproducible Cluster Dossiers & Abuse Reports (Markdown, JSON, HTML, CSV)
# ---------------------------------------------------------------------------


def generate_hackathon_reports(
    storage: PatroliStorage,
    output_dir: Path,
    *,
    top_clusters: int = 40,
    rebuild_clusters: bool = True,
) -> dict[str, Any]:
    """Generate complete Hackathon 303 deliverables: Cluster Dossiers, Abuse Reports, and HTML Index."""
    output_dir.mkdir(parents=True, exist_ok=True)
    dossiers_dir = output_dir / "dossiers"
    abuse_dir = output_dir / "abuse_reports"
    dossiers_dir.mkdir(parents=True, exist_ok=True)
    abuse_dir.mkdir(parents=True, exist_ok=True)

    cluster_summary = build_clusters(storage) if rebuild_clusters else None
    clusters = storage.list_clusters(limit=top_clusters, min_domains=1)
    generated_at = utc_now_iso()

    all_verified: list[dict[str, Any]] = list(
        storage.iter_findings_stream(verdict=Verdict.VERIFIED_ILLEGAL.value)
    )
    takedown_checks = storage.list_takedown_checks(limit=500)
    takedown_verified_domains = {
        c["domain"] for c in takedown_checks if c.get("is_taken_down")
    }

    # Global aggregates for executive summary
    payment_counts: Counter[str] = Counter()
    tracker_counts: Counter[str] = Counter()
    contact_counts: Counter[str] = Counter()
    registrar_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    hosting_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    unblocked_rows: list[dict[str, Any]] = []

    for f in all_verified:
        for p in f.get("payment_rails") or []:
            payment_counts[p] += 1
        for t in f.get("trackers") or []:
            tracker_counts[t] += 1
        for c in f.get("public_contacts") or []:
            contact_counts[c] += 1
        if f.get("isp_status") == ISPStatus.ACTIVE_UNBLOCKED.value:
            unblocked_rows.append(f)

        reg_label = f.get("registrar") or "Unknown Registrar"
        reg_email = f.get("registrar_abuse_email") or "lookup-required"
        registrar_groups[f"{reg_label} <{reg_email}>"].append(f)

        host_label = f.get("asn_org") or ("Cloudflare Pages" if str(f.get("domain", "")).endswith(".pages.dev") else "Unknown Hosting/CDN")
        host_email = f.get("hosting_abuse_email") or ("abuse@cloudflare.com" if "cloudflare" in host_label.lower() else "lookup-required")
        hosting_groups[f"{host_label} <{host_email}>"].append(f)

    # Write per-cluster dossiers (Markdown + JSON)
    dossier_files: list[str] = []
    for cl in clusters:
        cid = cl["cluster_id"]
        members = storage.get_cluster_findings(cid)
        if not members:
            continue
        md_text = _render_cluster_dossier_md(cl, members, generated_at)
        md_path = dossiers_dir / f"{cid}_dossier.md"
        md_path.write_text(md_text, encoding="utf-8")

        json_path = dossiers_dir / f"{cid}_dossier.json"
        json_path.write_text(
            json.dumps(
                {
                    "generated_at_utc": generated_at,
                    "methodology": "Passive public OSINT only (CT Logs, DoH DNS, Public RDAP, HTTP GET). Zero exploitation or unauthorized access.",
                    "cluster": cl,
                    "members": members,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        dossier_files.append(md_path.name)

    # Write Abuse Reports
    komdigi_csv = abuse_dir / "komdigi_aduankonten_report.csv"
    _write_komdigi_csv(komdigi_csv, unblocked_rows)

    reg_md = abuse_dir / "registrar_abuse_reports.md"
    reg_md.write_text(_render_abuse_email_md("Registrar", registrar_groups, generated_at), encoding="utf-8")

    host_md = abuse_dir / "hosting_cdn_abuse_reports.md"
    host_md.write_text(_render_abuse_email_md("Hosting / CDN", hosting_groups, generated_at), encoding="utf-8")

    # Write Executive Summary Markdown + Interactive HTML Index
    summary_md = output_dir / "SUMMARY_REPORT.md"
    summary_md.write_text(
        _render_summary_md(
            generated_at=generated_at,
            all_verified=all_verified,
            clusters=clusters,
            payment_counts=payment_counts,
            tracker_counts=tracker_counts,
            contact_counts=contact_counts,
            takedown_verified_count=len(takedown_verified_domains),
        ),
        encoding="utf-8",
    )

    index_html = output_dir / "index.html"
    index_html.write_text(
        _render_index_html(
            generated_at=generated_at,
            all_verified=all_verified,
            clusters=clusters,
            payment_counts=payment_counts,
            tracker_counts=tracker_counts,
            contact_counts=contact_counts,
            takedown_verified_count=len(takedown_verified_domains),
        ),
        encoding="utf-8",
    )

    return {
        "generated_at_utc": generated_at,
        "output_dir": str(output_dir.resolve()),
        "verified_findings_total": len(all_verified),
        "clusters_reported": len(dossier_files),
        "multi_domain_clusters": sum(1 for c in clusters if c["domain_count"] >= 2),
        "unblocked_for_komdigi": len(unblocked_rows),
        "registrar_abuse_targets": len(registrar_groups),
        "hosting_abuse_targets": len(hosting_groups),
        "takedowns_verified": len(takedown_verified_domains),
        "summary_md": str(summary_md.resolve()),
        "index_html": str(index_html.resolve()),
        "cluster_summary": cluster_summary,
    }


def _render_cluster_dossier_md(cl: dict[str, Any], members: list[dict[str, Any]], generated_at: str) -> str:
    cid = cl["cluster_id"]
    lines = [
        f"# Dossier Klaster OSINT: `{cid}`",
        "",
        f"- **Dibuat (UTC):** `{generated_at}`",
        f"- **Kategori Utama:** `{cl['primary_category']}`",
        f"- **Jumlah Domain Unik:** `{cl['domain_count']}` ({cl['finding_count']} URL tervalidasi)",
        f"- **Status Aktif Belum Diblokir ISP:** `{cl['unblocked_count']}`",
        f"- **Skor Risiko Maksimum:** `{cl['max_risk_score']}/100`",
        "- **Kepatuhan Metodologi:** 100% sumber publik pasif (CT Logs, DNS DoH, RDAP publik, HTTP GET publik). Tanpa uji celah/akses dan tanpa tindakan destruktif.",
        "",
        "## 1. Bukti Korelasi Klaster (Mengapa Domain-Domain Ini Terhubung)",
    ]
    if cl["shared_pivots"]:
        for p in cl["shared_pivots"]:
            lines.append(f"- `{p}`")
    else:
        lines.append("- Single-domain campaign / infrastruktur terisolasi.")

    lines.extend(["", "## 2. Jejak Iklan & Tracker Publik"])
    if cl["shared_trackers"]:
        for t in cl["shared_trackers"]:
            lines.append(f"- `{t}`")
    else:
        lines.append("- Tidak ditemukan tracker publik eksplisit pada HTML statis.")

    lines.extend(["", "## 3. Rel Pembayaran & Kanal Kontak Publik"])
    lines.append(
        f"- **Metode Pembayaran di Halaman Publik:** {', '.join(f'`{p}`' for p in cl['shared_payment_rails']) or '-'}"
    )
    lines.append(
        f"- **Kanal Kontak Publik (WA/Telegram/LiveChat):** {', '.join(f'`{c}`' for c in cl['shared_contacts']) or '-'}"
    )

    lines.extend(
        [
            "",
            "## 4. Inventaris Domain & Bukti Reproduksi (SHA-256)",
            "",
            "| # | Domain | Final URL | Skor | Status ISP | IP | Registrar / Abuse | HTML SHA-256 (16) | First Seen (UTC) |",
            "| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for idx, m in enumerate(members, start=1):
        h_sha = (m.get("html_sha256") or "-")[:16]
        reg_str = f"{m.get('registrar') or '-'} ({m.get('registrar_abuse_email') or '-'})"
        lines.append(
            f"| {idx} | `{m['domain']}` | `{m['final_url'][:80]}` | {m['risk_score']} | `{m['isp_status']}` | "
            f"`{m.get('resolved_ip') or '-'}` | {reg_str} | `{h_sha}` | `{m['first_seen_utc']}` |"
        )

    lines.extend(["", "## 5. Langkah Reproduksi Bukti Secara Independen (Pasif)"])
    sample = members[0]
    lines.extend(
        [
            "Siapa pun dapat memverifikasi bukti di atas menggunakan alat standar publik tanpa menyentuh sistem target:",
            "```bash",
            f"dig +short A {sample['domain']} @1.1.1.1",
            f"dig +short NS {sample['registered_domain']} @1.1.1.1",
            f"curl -sSLI --max-redirs 5 \"{sample['url']}\"",
            f"curl -sS \"https://rdap.org/domain/{sample['registered_domain']}\"",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _write_komdigi_csv(out_path: Path, rows: list[dict[str, Any]]) -> None:
    headers = [
        "no",
        "cluster_id",
        "url",
        "final_url",
        "domain",
        "category",
        "risk_score",
        "isp_status",
        "payment_rails",
        "public_contacts",
        "trackers",
        "registrar",
        "registrar_abuse_email",
        "html_sha256",
        "screenshot_file",
        "first_seen_utc",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(headers)
        for idx, r in enumerate(rows, start=1):
            w.writerow(
                [
                    idx,
                    r.get("cluster_id") or "",
                    r.get("url") or "",
                    r.get("final_url") or "",
                    r.get("domain") or "",
                    r.get("category") or "",
                    r.get("risk_score") or 0,
                    r.get("isp_status") or "",
                    ", ".join(r.get("payment_rails") or []),
                    ", ".join(r.get("public_contacts") or []),
                    ", ".join(r.get("trackers") or []),
                    r.get("registrar") or "",
                    r.get("registrar_abuse_email") or "",
                    r.get("html_sha256") or "",
                    r.get("screenshot_path") or "",
                    r.get("first_seen_utc") or "",
                ]
            )


def _render_abuse_email_md(
    target_kind: str,
    groups: dict[str, list[dict[str, Any]]],
    generated_at: str,
) -> str:
    lines = [
        f"# Draft Abuse Reports — {target_kind}",
        "",
        f"Generated (UTC): `{generated_at}`",
        "Semua bukti dikumpulkan secara pasif dari sumber publik (CT Logs, DNS DoH, RDAP, HTTP GET publik).",
        "",
    ]
    sorted_groups = sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True)
    for recipient, items in sorted_groups[:40]:
        uniq_domains = sorted({it["domain"] for it in items})
        lines.extend(
            [
                f"---",
                f"## To: `{recipient}` ({len(uniq_domains)} domain)",
                "",
                f"**Subject:** Abuse Report: Illegal Online Gambling / Phishing Network ({len(uniq_domains)} Domains) — Reproducible OSINT Evidence",
                "",
                "Dear Abuse Team,",
                "",
                "We are reporting the following domains observed via passive public OSINT monitoring (Certificate Transparency logs and public HTTP GET verification) hosting active illegal online gambling / phishing content targeting Indonesian users:",
                "",
            ]
        )
        for it in items[:50]:
            lines.append(
                f"- `{it['url']}` (Category: `{it['category']}`, Risk: `{it['risk_score']}/100`, "
                f"Cluster: `{it.get('cluster_id') or '-'}`, IP: `{it.get('resolved_ip') or '-'}`, "
                f"HTML SHA-256: `{(it.get('html_sha256') or '-')[:16]}`, Observed: `{it['first_seen_utc']}`)"
            )
        if len(items) > 50:
            lines.append(f"- *(... and {len(items) - 50} additional URLs in attached CSV)*")
        lines.extend(
            [
                "",
                "All evidence was gathered strictly from public resources without unauthorized access or intrusive testing. Please review and take appropriate action in accordance with your Terms of Service.",
                "",
            ]
        )
    return "\n".join(lines)


def _render_summary_md(
    *,
    generated_at: str,
    all_verified: list[dict[str, Any]],
    clusters: list[dict[str, Any]],
    payment_counts: Counter[str],
    tracker_counts: Counter[str],
    contact_counts: Counter[str],
    takedown_verified_count: int,
) -> str:
    multi = [c for c in clusters if c["domain_count"] >= 2]
    unblocked = sum(1 for f in all_verified if f.get("isp_status") == ISPStatus.ACTIVE_UNBLOCKED.value)
    lines = [
        "# Ringkasan Laporan OSINT & Bukti — Patroli Crawler (Hackathon 303)",
        "",
        f"- **Waktu Pembuatan (UTC):** `{generated_at}`",
        f"- **Total Temuan Tervalidasi (`VERIFIED_ILLEGAL`):** `{len(all_verified):,}` URL",
        f"- **Masih Aktif / Belum Diblokir ISP (`ACTIVE_UNBLOCKED`):** `{unblocked:,}`",
        f"- **Total Klaster Terbentuk:** `{len(clusters):,}` (**{len(multi)} klaster multi-domain**)",
        f"- **Takedown Terverifikasi:** `{takedown_verified_count}` domain",
        "",
        "## Milestone 1: Top Klaster Jaringan Domain",
        "| Cluster ID | Kategori | Domain Unik | URL | Pivot Korelasi Utama |",
        "| :--- | :--- | ---: | ---: | :--- |",
    ]
    for c in clusters[:20]:
        piv = ", ".join(c["shared_pivots"][:3]) or "-"
        lines.append(
            f"| [`{c['cluster_id']}`](dossiers/{c['cluster_id']}_dossier.md) | `{c['primary_category']}` | {c['domain_count']} | {c['finding_count']} | {piv} |"
        )

    lines.extend(["", "## Milestone 2: Rel Pembayaran & Kanal Kontak Publik Terbanyak"])
    for p, cnt in payment_counts.most_common(12):
        lines.append(f"- Payment Rail `{p}`: **{cnt}** temuan")
    for ct, cnt in contact_counts.most_common(10):
        lines.append(f"- Kontak Publik `{ct}`: **{cnt}** temuan")

    lines.extend(["", "## Milestone 3: Jejak Iklan & Tracker Terbanyak"])
    for tr, cnt in tracker_counts.most_common(15):
        lines.append(f"- Tracker `{tr}`: **{cnt}** temuan")

    lines.extend(
        [
            "",
            "## Milestone 4 & 5: Laporan Abuse & Takedown Terverifikasi",
            "- Draft Abuse Report Registrar: `abuse_reports/registrar_abuse_reports.md`",
            "- Draft Abuse Report Hosting/CDN: `abuse_reports/hosting_cdn_abuse_reports.md`",
            "- CSV Siap Lapor Komdigi (`ACTIVE_UNBLOCKED`): `abuse_reports/komdigi_aduankonten_report.csv`",
            "- Verifikasi Takedown berkala: jalankan `uv run patroli verify-takedown`",
            "",
        ]
    )
    return "\n".join(lines)


def _render_index_html(
    *,
    generated_at: str,
    all_verified: list[dict[str, Any]],
    clusters: list[dict[str, Any]],
    payment_counts: Counter[str],
    tracker_counts: Counter[str],
    contact_counts: Counter[str],
    takedown_verified_count: int,
) -> str:
    esc = html_lib.escape
    multi_cnt = sum(1 for c in clusters if c["domain_count"] >= 2)
    unblocked_cnt = sum(1 for f in all_verified if f.get("isp_status") == ISPStatus.ACTIVE_UNBLOCKED.value)

    cluster_rows_html = []
    for c in clusters[:35]:
        pivs = esc(", ".join(c["shared_pivots"][:3]) or "-")
        pays = esc(", ".join(c["shared_payment_rails"][:4]) or "-")
        trks = esc(", ".join(c["shared_trackers"][:3]) or "-")
        doms = esc(", ".join(c["sample_domains"][:4]))
        cid = esc(c["cluster_id"])
        cluster_rows_html.append(
            f"<tr><td><a href='dossiers/{cid}_dossier.md'><strong>{cid}</strong></a></td>"
            f"<td>{esc(c['primary_category'])}</td><td>{c['domain_count']}</td><td>{c['finding_count']}</td>"
            f"<td><code>{doms}</code></td><td>{pivs}</td><td>{pays}</td><td>{trks}</td></tr>"
        )

    pay_badges = "".join(
        f"<span class='pill'>{esc(k)}: <strong>{v}</strong></span>" for k, v in payment_counts.most_common(12)
    ) or "<span class='muted'>Belum ada data</span>"
    trk_badges = "".join(
        f"<span class='pill'>{esc(k)}: <strong>{v}</strong></span>" for k, v in tracker_counts.most_common(12)
    ) or "<span class='muted'>Belum ada data</span>"
    cnt_badges = "".join(
        f"<span class='pill'>{esc(k)}: <strong>{v}</strong></span>" for k, v in contact_counts.most_common(10)
    ) or "<span class='muted'>Belum ada data</span>"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Patroli Crawler — Dossier OSINT &amp; Klaster (Hackathon 303)</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0d1117; color: #e6edf3; padding: 24px; }}
  h1, h2 {{ margin-top: 0; }}
  .sub {{ color: #8b949e; margin-bottom: 18px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; }}
  .val {{ font-size: 26px; font-weight: 700; font-family: monospace; margin-top: 4px; }}
  .lbl {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
  .pill {{ display: inline-block; background: #1f2937; border: 1px solid #374151; border-radius: 999px; padding: 4px 10px; margin: 3px; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; font-size: 13px; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid #21262d; text-align: left; vertical-align: top; }}
  th {{ background: #1f2630; color: #8b949e; font-size: 11px; text-transform: uppercase; }}
  a {{ color: #58a6ff; text-decoration: none; }}
  .muted {{ color: #8b949e; }}
</style>
</head>
<body>
  <h1>Patroli Crawler — Dossier OSINT, Klaster &amp; Abuse Report</h1>
  <p class="sub">Hackathon 303 Passive OSINT Report • Generated: {esc(generated_at)} • 100% Sumber Publik &amp; Reproducible</p>
  <div class="grid">
    <div class="card"><div class="lbl">Verified Illegal</div><div class="val">{len(all_verified):,}</div></div>
    <div class="card"><div class="lbl">Active / Unblocked ISP</div><div class="val">{unblocked_cnt:,}</div></div>
    <div class="card"><div class="lbl">Multi-Domain Clusters</div><div class="val">{multi_cnt:,}</div></div>
    <div class="card"><div class="lbl">Takedowns Verified</div><div class="val">{takedown_verified_count:,}</div></div>
  </div>
  <div class="card" style="margin-bottom:16px;">
    <h2>Rel Pembayaran Publik</h2><div>{pay_badges}</div>
    <h2 style="margin-top:14px;">Kanal Kontak Publik (WA / Telegram / LiveChat)</h2><div>{cnt_badges}</div>
    <h2 style="margin-top:14px;">Jejak Iklan &amp; Tracker</h2><div>{trk_badges}</div>
  </div>
  <h2>Klaster Jaringan Terdeteksi</h2>
  <table>
    <thead><tr><th>Cluster</th><th>Kategori</th><th>Domain</th><th>URL</th><th>Sampel Domain</th><th>Bukti Korelasi</th><th>Rel Pembayaran</th><th>Tracker</th></tr></thead>
    <tbody>{''.join(cluster_rows_html) or '<tr><td colspan="8" class="muted">Belum ada klaster.</td></tr>'}</tbody>
  </table>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 2. Takedown Verifier (Milestone 5: Takedown Terverifikasi — Before vs After)
# ---------------------------------------------------------------------------


def classify_takedown_outcome(
    *,
    previous_isp_status: str | None,
    current_isp_status: ISPStatus,
    http_status: int,
    http_error: str | None,
    title: str,
    html: str,
) -> tuple[str, bool, str]:
    """Classify passive re-check result into a reproducible takedown verdict."""
    if current_isp_status == ISPStatus.DNS_ERROR:
        return "TAKEDOWN_DNS_NXDOMAIN", True, "Domain no longer resolves via public DoH (NXDOMAIN / Registrar hold)"

    if current_isp_status == ISPStatus.BLOCKED_BY_ISP:
        if previous_isp_status != ISPStatus.BLOCKED_BY_ISP.value:
            return "TAKEDOWN_ISP_BLOCKED", True, "Newly blocked by Indonesian ISP / Komdigi DNS since first observation"
        return "TAKEDOWN_ISP_BLOCKED", True, "Confirmed blocked by Indonesian ISP DNS"

    combined = f"{title} {(html or '')[:8000]}".lower()
    if http_status in (410, 451) or any(m in combined for m in _SUSPENDED_PAGE_MARKERS):
        return "TAKEDOWN_SUSPENDED", True, f"Hosting/platform suspension detected (HTTP {http_status})"

    if http_error and any(tok in http_error for tok in ("ConnectError", "ConnectTimeout", "ReadError")):
        return "UNREACHABLE_OFFLINE", True, f"Origin unreachable ({http_error})"

    if http_status in (200, 301, 302, 303, 307, 308):
        return "STILL_ACTIVE", False, f"Site remains live (HTTP {http_status}, ISP={current_isp_status.value})"

    return "INDETERMINATE", False, f"HTTP {http_status} / err={http_error or 'none'}"


async def verify_takedowns(
    settings: Settings,
    storage: PatroliStorage,
    *,
    limit: int = 200,
    concurrency: int = 30,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Re-verify stored VERIFIED_ILLEGAL domains passively to document verified takedowns."""
    candidates: list[dict[str, Any]] = []
    seen_domains: set[str] = set()
    for item in storage.iter_findings_stream(verdict=Verdict.VERIFIED_ILLEGAL.value):
        dom = item["domain"]
        if dom in seen_domains:
            continue
        seen_domains.add(dom)
        candidates.append(item)
        if len(candidates) >= limit:
            break

    dns = DualDNSResolver(settings)
    http_crawler = HTTPStageCrawler(settings, dns)
    await dns.start()
    await http_crawler.start()

    sem = asyncio.Semaphore(concurrency)
    results: list[dict[str, Any]] = []

    async def _check_one(item: dict[str, Any]) -> None:
        async with sem:
            fetch_res, dns_res = await http_crawler.fetch(item["url"], run_dual_persona_probe=False)
            if not fetch_res.error and is_isp_block_response(fetch_res.final_url, fetch_res.title, fetch_res.html):
                dns_res.isp_status = ISPStatus.BLOCKED_BY_ISP
            td_status, is_td, note = classify_takedown_outcome(
                previous_isp_status=item.get("isp_status"),
                current_isp_status=dns_res.isp_status,
                http_status=fetch_res.status_code,
                http_error=fetch_res.error,
                title=fetch_res.title,
                html=fetch_res.html,
            )
            h_sha = sha256_text(fetch_res.html) if fetch_res.html else None
            storage.record_takedown_check(
                finding_id=item["id"],
                url=item["url"],
                domain=item["domain"],
                previous_isp_status=item.get("isp_status"),
                current_isp_status=dns_res.isp_status.value,
                current_http_status=fetch_res.status_code,
                takedown_status=td_status,
                is_taken_down=is_td,
                evidence_note=note,
                html_sha256=h_sha,
            )
            results.append(
                {
                    "domain": item["domain"],
                    "url": item["url"],
                    "cluster_id": item.get("cluster_id") or "",
                    "previous_isp_status": item.get("isp_status") or "",
                    "current_isp_status": dns_res.isp_status.value,
                    "http_status": fetch_res.status_code,
                    "takedown_status": td_status,
                    "is_taken_down": is_td,
                    "evidence_note": note,
                    "checked_at_utc": utc_now_iso(),
                }
            )

    try:
        await asyncio.gather(*(_check_one(c) for c in candidates))
    finally:
        await http_crawler.close()
        await dns.close()

    taken_down = [r for r in results if r["is_taken_down"]]
    still_active = [r for r in results if not r["is_taken_down"]]

    report_paths: dict[str, str] = {}
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        csv_path = output_dir / "takedown_verification_report.csv"
        with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(
                fh,
                fieldnames=[
                    "domain",
                    "url",
                    "cluster_id",
                    "previous_isp_status",
                    "current_isp_status",
                    "http_status",
                    "takedown_status",
                    "is_taken_down",
                    "evidence_note",
                    "checked_at_utc",
                ],
            )
            w.writeheader()
            w.writerows(results)
        md_path = output_dir / "takedown_verification_report.md"
        md_lines = [
            "# Laporan Verifikasi Takedown (Before vs After)",
            "",
            f"- **Diperiksa:** `{len(results)}` domain unik",
            f"- **Takedown Terverifikasi:** `{len(taken_down)}` domain",
            f"- **Masih Aktif:** `{len(still_active)}` domain",
            "",
            "| Domain | Cluster | Status Awal | Status Kini | HTTP | Verifikasi Takedown | Catatan Bukti |",
            "| :--- | :--- | :--- | :--- | ---: | :--- | :--- |",
        ]
        for r in sorted(results, key=lambda x: (not x["is_taken_down"], x["domain"])):
            md_lines.append(
                f"| `{r['domain']}` | `{r['cluster_id'] or '-'}` | `{r['previous_isp_status']}` | "
                f"`{r['current_isp_status']}` | {r['http_status']} | **{r['takedown_status']}** | {r['evidence_note']} |"
            )
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
        report_paths = {"csv": str(csv_path.resolve()), "md": str(md_path.resolve())}

    return {
        "checked_total": len(results),
        "taken_down_verified": len(taken_down),
        "still_active": len(still_active),
        "breakdown": dict(Counter(r["takedown_status"] for r in results)),
        "reports": report_paths,
    }


# ---------------------------------------------------------------------------
# 3. Retroactive OSINT Enricher for Existing Local & Colab CSV/ZIP Archives!
# ---------------------------------------------------------------------------


async def enrich_existing_exports(
    settings: Settings,
    storage: PatroliStorage,
    source_paths: list[Path],
    *,
    max_domains: int = 500,
    concurrency: int = 40,
) -> dict[str, Any]:
    """Import URLs from existing CSV/ZIP exports (Local + Colab Drive), enrich full passive OSINT, and rebuild clusters."""
    url_rows: dict[str, dict[str, str]] = {}

    def _consume_csv(text: str) -> None:
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            raw_u = (row.get("url") or "").lstrip("'").strip()
            norm = normalize_url(raw_u)
            if not norm:
                continue
            dom = (urlsplit(norm).hostname or "").lower()
            if dom and dom not in url_rows:
                url_rows[dom] = {"url": norm, "category": (row.get("category") or "JUDOL").lstrip("'").strip()}

    for src in source_paths:
        if not src.exists():
            continue
        if src.is_file() and src.suffix.lower() == ".csv":
            _consume_csv(src.read_text(encoding="utf-8-sig", errors="replace"))
        elif src.is_file() and src.suffix.lower() == ".zip":
            with zipfile.ZipFile(src, "r") as zf:
                for name in zf.namelist():
                    if name.lower().endswith(".csv"):
                        _consume_csv(zf.read(name).decode("utf-8-sig", errors="replace"))
        elif src.is_dir():
            for p in sorted(src.rglob("*.csv")):
                try:
                    _consume_csv(p.read_text(encoding="utf-8-sig", errors="replace"))
                except Exception:
                    continue
            for p in sorted(src.rglob("*.zip")):
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        for name in zf.namelist():
                            if name.lower().endswith(".csv"):
                                _consume_csv(zf.read(name).decode("utf-8-sig", errors="replace"))
                except Exception:
                    continue

    targets = list(url_rows.values())[:max_domains]
    dns = DualDNSResolver(settings)
    http_crawler = HTTPStageCrawler(settings, dns)
    osint_client = PassiveOSINTClient(settings.doh_endpoint)
    detector = StrictDetector()
    await dns.start()
    await http_crawler.start()
    await osint_client.start()

    sem = asyncio.Semaphore(concurrency)
    enriched_ok = 0
    offline_count = 0

    async def _enrich_one(entry: dict[str, str]) -> None:
        nonlocal enriched_ok, offline_count
        async with sem:
            u = entry["url"]
            host = (urlsplit(u).hostname or "").lower()
            fetch_res, dns_res = await http_crawler.fetch(u, run_dual_persona_probe=False)
            final_u = fetch_res.final_url or u
            final_host = (urlsplit(final_u).hostname or host).lower()
            final_reg = extract_registered_domain(final_host)
            resolved_ip = fetch_res.resolved_ip or dns_res.primary_ip

            if fetch_res.error and not fetch_res.html:
                offline_count += 1
                # Still lookup RDAP/NS even if origin went offline
                ns_mx, rdap_info = await asyncio.gather(
                    osint_client.enumerate_ns_mx(final_reg),
                    osint_client.lookup_rdap(final_reg, resolved_ip),
                )
                osint = extract_page_osint(final_u, "")
                osint.ns_records, osint.mx_records = ns_mx
                osint.registrar = rdap_info.registrar
                osint.registrar_abuse_email = rdap_info.registrar_abuse_email
                osint.asn_org = rdap_info.asn_org
                osint.hosting_abuse_email = rdap_info.hosting_abuse_email
                cat_val = Category(entry["category"]) if entry["category"] in {c.value for c in Category} else Category.JUDOL
                det = DetectionResult(
                    verdict=Verdict.VERIFIED_ILLEGAL,
                    category=cat_val,
                    risk_score=75,
                    confidence_groups=["imported_verified"],
                    signals=[DetectionSignal("imported", "prior_verified_export", 75, f"imported ({fetch_res.error})")],
                )
            else:
                osint = extract_page_osint(final_u, fetch_res.html, fetch_res.headers)
                cert_info, fav_hash, ns_mx, rdap_info = await asyncio.gather(
                    fetch_tls_cert_details(final_host, resolved_ip),
                    http_crawler.fetch_favicon_hash(final_u),
                    osint_client.enumerate_ns_mx(final_reg),
                    osint_client.lookup_rdap(final_reg, resolved_ip),
                )
                osint.cert_sha256 = cert_info.cert_sha256
                osint.cert_issuer = cert_info.issuer_cn
                osint.tls_sans = cert_info.sans
                osint.ns_records, osint.mx_records = ns_mx
                osint.registrar = rdap_info.registrar
                osint.registrar_abuse_email = rdap_info.registrar_abuse_email
                osint.asn_org = rdap_info.asn_org
                osint.hosting_abuse_email = rdap_info.hosting_abuse_email
                fetch_res.favicon_hash = fav_hash

                det = detector.analyze(
                    url=u,
                    final_url=final_u,
                    html=fetch_res.html,
                    title=fetch_res.title,
                    headers=fetch_res.headers,
                    redirect_chain=fetch_res.redirect_chain,
                )
                if det.verdict != Verdict.VERIFIED_ILLEGAL:
                    # Keep prior verified status from exported CSV while preserving newly extracted OSINT signals
                    cat_val = Category(entry["category"]) if entry["category"] in {c.value for c in Category} else det.category
                    det.verdict = Verdict.VERIFIED_ILLEGAL
                    det.category = cat_val if cat_val != Category.UNKNOWN else Category.JUDOL
                    det.risk_score = max(det.risk_score, 75)
                enriched_ok += 1

            storage.upsert_finding(
                url=u,
                final_url=final_u,
                domain=host,
                detection=det,
                isp_status=dns_res.isp_status,
                isp_block_reason=dns_res.block_reason,
                redirect_chain=fetch_res.redirect_chain or [u],
                discovered_via="retroactive_osint_enrich",
                title=fetch_res.title,
                http_status=fetch_res.status_code,
                resolved_ip=resolved_ip,
                favicon_hash=fetch_res.favicon_hash,
                tls_sans_count=len(osint.tls_sans),
                osint=osint,
            )

    try:
        await asyncio.gather(*(_enrich_one(t) for t in targets))
    finally:
        await osint_client.close()
        await http_crawler.close()
        await dns.close()

    cluster_info = build_clusters(storage)
    return {
        "unique_domains_found_in_sources": len(url_rows),
        "processed_domains": len(targets),
        "enriched_live": enriched_ok,
        "offline_rdap_only": offline_count,
        "clusters": cluster_info,
    }
