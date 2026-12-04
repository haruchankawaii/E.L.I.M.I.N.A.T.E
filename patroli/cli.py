"""Command-Line Interface for Patroli Crawler (`patroli run`, `dashboard`, `scan-url`, `export`, `status`)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from patroli.clustering import build_clusters
from patroli.config import Settings
from patroli.engine import PatrolOrchestrator
from patroli.exporter import BatchCSVExporter, merge_and_deduplicate_exports
from patroli.reporting import (
    enrich_existing_exports,
    generate_hackathon_reports,
    verify_takedowns,
)
from patroli.security import parse_partition_spec
from patroli.storage import PatroliStorage
from patroli.web.app import create_app

app = typer.Typer(
    name="patroli",
    help="Active hybrid crawler & strict multi-signal validator for judol, .go.id/.ac.id hijacks, and Indonesian scams.",
    no_args_is_help=True,
)
console = Console()


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def _build_settings(
    *,
    data_dir: Optional[Path] = None,
    auto_csv_batch: Optional[int] = None,
    auto_zip_every: Optional[int] = None,
    remove_csv_after_zip: Optional[bool] = None,
    worker_name: Optional[str] = None,
    partition: Optional[str] = None,
    drive_sync_dir: Optional[Path] = None,
    dedup_dir: Optional[Path] = None,
    workers: Optional[int] = None,
    browser_workers: Optional[int] = None,
    backfill: Optional[int] = None,
    proxy: Optional[str] = None,
    proxy_file: Optional[Path] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    ct_enabled: Optional[bool] = None,
) -> Settings:
    overrides = {}
    if data_dir is not None:
        overrides["data_dir"] = data_dir
    if auto_csv_batch is not None:
        overrides["auto_csv_batch_size"] = auto_csv_batch
    if auto_zip_every is not None:
        overrides["auto_zip_every_csv"] = auto_zip_every
    if remove_csv_after_zip is not None:
        overrides["remove_csv_after_zip"] = remove_csv_after_zip
    if worker_name is not None:
        overrides["worker_name"] = worker_name
    if partition is not None:
        p_idx, p_tot = parse_partition_spec(partition)
        overrides["partition_index"] = p_idx
        overrides["partition_total"] = p_tot
    if drive_sync_dir is not None:
        overrides["drive_sync_dir"] = drive_sync_dir
    if dedup_dir is not None:
        overrides["dedup_import_dir"] = dedup_dir
    if workers is not None:
        overrides["http_workers"] = workers
    if browser_workers is not None:
        overrides["browser_workers"] = browser_workers
    if backfill is not None:
        overrides["ct_backfill_entries"] = backfill
    if proxy is not None:
        overrides["proxy_url"] = proxy
    if proxy_file is not None:
        overrides["proxy_file"] = proxy_file
    if host is not None:
        overrides["dashboard_host"] = host
    if port is not None:
        overrides["dashboard_port"] = port
    if ct_enabled is not None:
        overrides["ct_enabled"] = ct_enabled
    return Settings(**overrides)


@app.command()
def run(
    seed_file: Optional[Path] = typer.Option(None, "--seed-file", help="File .txt berisi daftar seed URL/domain (1 per baris)."),
    workers: int = typer.Option(120, "--workers", help="Jumlah async HTTP Stage 1 worker paralel."),
    browser_workers: int = typer.Option(2, "--browser-workers", help="Jumlah Stage 2 Playwright worker."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Matikan Stage 2 Playwright (mode HTTP-only super cepat, cocok untuk Colab throughput tinggi)."),
    auto_csv_batch: int = typer.Option(19, "--auto-csv-batch", help="Auto-convert ke CSV setiap N link ilegal tervalidasi (default: 19)."),
    auto_zip_every: int = typer.Option(50, "--auto-zip-every", help="Auto-convert menjadi file ZIP setiap N file CSV terbentuk (default: 50, 0 = nonaktif)."),
    remove_csv_after_zip: bool = typer.Option(False, "--remove-csv-after-zip", help="Hapus file CSV lepas setelah berhasil masuk arsip ZIP."),
    worker_name: str = typer.Option("local", "--worker-name", help="Label worker untuk prefix nama file CSV/ZIP (mis. 'local' atau 'colab')."),
    partition: str = typer.Option("0/1", "--partition", help="Pembagian kerja anti-duplikat INDEX/TOTAL (mis. '0/2' untuk Lokal dan '1/2' untuk Colab)."),
    drive_sync_dir: Optional[Path] = typer.Option(None, "--drive-sync-dir", help="Folder sinkronisasi Google Drive (mis. /content/drive/MyDrive/PatroliCrawler)."),
    dedup_dir: Optional[Path] = typer.Option(None, "--dedup-dir", help="Folder berisi CSV/ZIP lama dari mesin lain untuk di-import sebagai dedup saat startup."),
    backfill: int = typer.Option(10000, "--backfill", help="Jumlah entri sertifikat CT Log terbaru yang disisir saat pertama mulai."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Proxy HTTP/SOCKS5 opsional (mis. socks5://127.0.0.1:1080)."),
    proxy_file: Optional[Path] = typer.Option(None, "--proxy-file", help="File daftar proxy rotasi (1 per baris)."),
    no_ct: bool = typer.Option(False, "--no-ct", help="Matikan Direct CT Log Poller (hanya crawl seed manual & spider)."),
    no_dashboard: bool = typer.Option(False, "--no-dashboard", help="Jalankan headless di terminal tanpa web dashboard."),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host web dashboard."),
    port: int = typer.Option(8765, "--port", help="Bind port web dashboard."),
    data_dir: Path = typer.Option(Path("data"), "--data-dir", help="Direktori penyimpanan DB, screenshot, dan export CSV."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Mulai active crawler (Direct CT Log + Cluster Spider) dan Web Dashboard sekaligus."""
    _configure_logging(verbose)
    settings = _build_settings(
        data_dir=data_dir,
        auto_csv_batch=auto_csv_batch,
        auto_zip_every=auto_zip_every,
        remove_csv_after_zip=remove_csv_after_zip,
        worker_name=worker_name,
        partition=partition,
        drive_sync_dir=drive_sync_dir,
        dedup_dir=dedup_dir,
        workers=workers,
        browser_workers=browser_workers,
        backfill=backfill,
        proxy=proxy,
        proxy_file=proxy_file,
        host=host,
        port=port,
        ct_enabled=not no_ct,
    )

    seed_urls: list[str] = []
    if seed_file and seed_file.exists():
        seed_urls = [
            line.strip()
            for line in seed_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    if no_dashboard:
        async def _headless_runner() -> None:
            engine = PatrolOrchestrator(settings)
            await engine.start(enable_ct=not no_ct, enable_browser_stage=not no_browser)
            if seed_urls:
                added = await engine.add_manual_seeds(seed_urls)
                console.print(f"[green]Injected {len(added)} manual seeds.[/green]")
            console.print(
                f"[bold cyan]Patroli Headless berjalan[/bold cyan] | Worker: [bold]{worker_name}[/bold] "
                f"(Partisi {partition}) | Workers: {workers} | "
                f"Auto-CSV: [bold yellow]{auto_csv_batch} link[/bold yellow] | "
                f"Auto-ZIP: [bold yellow]{auto_zip_every} CSV[/bold yellow]"
            )
            if drive_sync_dir:
                console.print(f"[green]Google Drive Auto-Sync aktif ->[/green] {drive_sync_dir}")
            try:
                while True:
                    await asyncio.sleep(10)
                    snap = engine.status_snapshot()
                    st = snap["stats"]
                    m = st["metrics"]
                    console.print(
                        f"CT={m.get('ct_entries_processed', 0):,} | S1={m.get('urls_crawled_stage1', 0):,} | "
                        f"S2={m.get('urls_crawled_stage2', 0):,} | [bold red]Verified={st['verified_illegal']:,}[/bold red] | "
                        f"CSV={st['csv_batches_total']} ({st['unexported_verified_pending']}/{auto_csv_batch}) | "
                        f"ZIP={st['zip_archives_total']} ({st['unzipped_csv_pending']}/{auto_zip_every})"
                    )
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
            finally:
                await engine.stop()
                engine.close_storage()

        asyncio.run(_headless_runner())
        return

    engine = PatrolOrchestrator(settings)
    web_app = create_app(settings, auto_start_engine=True, orchestrator=engine)

    if seed_urls:
        @web_app.on_event("startup")
        async def _load_initial_seeds() -> None:
            await engine.add_manual_seeds(seed_urls)

    console.print(
        f"[bold green]Patroli Crawler + Dashboard aktif:[/bold green] http://{host}:{port}\n"
        f"[cyan]Worker:[/cyan] {worker_name} (Partisi {partition}) | "
        f"[cyan]Auto-CSV:[/cyan] setiap [bold yellow]{auto_csv_batch}[/bold yellow] link | "
        f"[cyan]Auto-ZIP:[/cyan] setiap [bold yellow]{auto_zip_every}[/bold yellow] CSV -> {settings.exports_dir.resolve()}"
    )
    try:
        uvicorn.run(web_app, host=host, port=port, log_level="warning")
    finally:
        engine.close_storage()


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8765, "--port"),
    auto_csv_batch: int = typer.Option(19, "--auto-csv-batch"),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Buka Web Dashboard tanpa otomatis menyalakan crawler (bisa start/stop lewat tombol UI)."""
    settings = _build_settings(data_dir=data_dir, auto_csv_batch=auto_csv_batch, host=host, port=port)
    web_app = create_app(settings, auto_start_engine=False)
    console.print(f"[bold green]Dashboard siap di:[/bold green] http://{host}:{port}")
    uvicorn.run(web_app, host=host, port=port, log_level="warning")


@app.command("scan-url")
def scan_url(
    url: str = typer.Argument(..., help="URL target yang ingin diuji validasi dan crawl langsung."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Lewati Stage 2 Playwright (hanya Stage 1 HTTP + Dual-DNS)."),
    proxy: Optional[str] = typer.Option(None, "--proxy"),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
    as_json: bool = typer.Option(False, "--json", help="Tampilkan output dalam format JSON."),
) -> None:
    """Scan dan validasi satu URL secara langsung dengan Strict Multi-Signal Engine + Dual-DNS."""
    settings = _build_settings(data_dir=data_dir, proxy=proxy)

    async def _run() -> dict:
        engine = PatrolOrchestrator(settings)
        try:
            return await engine.scan_single_url(url, run_browser=not no_browser)
        finally:
            await engine.stop()
            engine.close_storage()

    result = asyncio.run(_run())
    if as_json:
        console.print_json(json.dumps(result, ensure_ascii=False))
        return

    verdict_color = (
        "bold red"
        if result["verdict"] == "VERIFIED_ILLEGAL"
        else "bold yellow"
        if result["verdict"] == "NEEDS_REVIEW"
        else "bold green"
    )
    console.print(f"\n[{verdict_color}]VERDICT: {result['verdict']}[/{verdict_color}] | Category: [bold]{result['category']}[/bold] | Score: [bold]{result['risk_score']}/100[/bold]")
    console.print(f"URL: {result['url']} -> {result['final_url']}")
    console.print(f"ISP Status: {result['isp_status']} ({result['isp_block_reason'] or 'ok'}) | HTTP: {result['http_status']} | Cloaking: {result['cloaking_detected']}")
    if result["screenshot_path"]:
        console.print(f"Screenshot: {settings.screenshots_dir / result['screenshot_path']}")
    if result["signals"]:
        table = Table(title="Matched Validation Signals")
        table.add_column("Group")
        table.add_column("Code")
        table.add_column("Weight", justify="right")
        table.add_column("Detail")
        for s in result["signals"]:
            table.add_row(s["group"], s["code"], str(s["weight"]), s["detail"])
        console.print(table)


@app.command()
def export(
    out: Path = typer.Option(Path("data/exports/full_export.csv"), "--out", "-o", help="Path output file."),
    fmt: str = typer.Option("csv", "--fmt", help="Format: csv atau jsonl."),
    verdict: str = typer.Option("VERIFIED_ILLEGAL", "--verdict", help="VERIFIED_ILLEGAL | NEEDS_REVIEW | ALL"),
    flush_batch: bool = typer.Option(False, "--flush-batch", help="Flush sisa link (<19) menjadi file batch CSV."),
    flush_zip: bool = typer.Option(False, "--flush-zip", help="Flush sisa CSV (<50) menjadi file arsip ZIP."),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Ekspor streaming CSV/JSONL (aman untuk 100k+ baris) atau flush batch CSV / ZIP."""
    settings = _build_settings(data_dir=data_dir)
    storage = PatroliStorage(settings.db_path)
    exporter = BatchCSVExporter(settings, storage)
    try:
        if flush_batch:
            rec = exporter.flush_partial_batch()
            if rec:
                console.print(f"[green]Batch #{rec.batch_no} ({rec.item_count} link) disimpan:[/green] {rec.file_path}")
            else:
                console.print("[yellow]Tidak ada link tervalidasi yang menunggu ekspor.[/yellow]")
            if not flush_zip:
                return
        if flush_zip:
            zrec = exporter.flush_partial_zip()
            if zrec:
                console.print(f"[green]ZIP #{zrec.zip_no} ({zrec.csv_count} CSV / {zrec.total_links} link) disimpan:[/green] {zrec.file_path}")
            else:
                console.print("[yellow]Tidak ada file CSV yang menunggu di-ZIP.[/yellow]")
            return
        v_filter = None if verdict.upper() == "ALL" else verdict
        count = exporter.export_all_to_file(out, fmt=fmt, verdict=v_filter)
        console.print(f"[green]Berhasil mengekspor {count} baris ke:[/green] {out.resolve()}")
    finally:
        storage.close()


@app.command("merge-exports")
def merge_exports(
    sources: list[Path] = typer.Argument(..., help="Daftar folder berisi CSV/ZIP (mis. data/exports dan folder Drive Colab)."),
    out: Path = typer.Option(Path("data/exports/master_deduplicated.csv"), "--out", "-o", help="Path file master CSV bebas duplikat."),
) -> None:
    """Gabungkan semua file CSV dan ZIP dari PC Lokal + Google Colab menjadi 1 master CSV bebas duplikat."""
    unique_count, dup_count = merge_and_deduplicate_exports(sources, out)
    console.print(
        f"[bold green]Selesai menggabungkan![/bold green] "
        f"Unik: [bold]{unique_count:,}[/bold] link | Duplikat dibuang: [yellow]{dup_count:,}[/yellow] -> {out.resolve()}"
    )


@app.command()
def cluster(
    include_review: bool = typer.Option(False, "--include-review", help="Ikutkan temuan NEEDS_REVIEW dalam korelasi klaster."),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Jalankan Cluster Correlation Engine (tracker, WA/TG/LiveChat, cert, favicon, tema, origin IP non-CDN)."""
    settings = _build_settings(data_dir=data_dir)
    storage = PatroliStorage(settings.db_path)
    try:
        res = build_clusters(storage, include_needs_review=include_review)
        console.print(
            f"[bold green]Korelasi Klaster Selesai:[/bold green] "
            f"{res['total_findings_analyzed']:,} temuan -> [bold]{res['clusters_total']:,}[/bold] klaster "
            f"([bold yellow]{res['multi_domain_clusters']}[/bold yellow] klaster multi-domain)"
        )
        if res["top_clusters"]:
            t = Table(title="Top Operator Clusters (Hackathon 303)")
            t.add_column("Cluster")
            t.add_column("Category")
            t.add_column("Domains", justify="right")
            t.add_column("URLs", justify="right")
            t.add_column("Shared Pivots")
            t.add_column("Payment / Contacts")
            for c in res["top_clusters"][:15]:
                piv = ", ".join(c["shared_pivots"][:2]) or "-"
                pay = ", ".join((c["shared_payment_rails"][:3] + c["shared_contacts"][:2])) or "-"
                t.add_row(c["cluster_id"], c["primary_category"], str(c["domain_count"]), str(c["finding_count"]), piv, pay)
            console.print(t)
    finally:
        storage.close()


@app.command()
def report(
    out: Path = typer.Option(Path("data/reports"), "--out", "-o", help="Direktori output dossier & abuse reports."),
    top_clusters: int = typer.Option(40, "--top-clusters", help="Jumlah klaster teratas yang dibuatkan dossier MD/JSON."),
    no_rebuild: bool = typer.Option(False, "--no-rebuild", help="Gunakan klaster yang sudah tersimpan tanpa rebuild."),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Buat Dossier per Klaster (MD/JSON/HTML) + Draft Abuse Reports (Registrar, Hosting/CDN, Komdigi)."""
    settings = _build_settings(data_dir=data_dir)
    storage = PatroliStorage(settings.db_path)
    try:
        res = generate_hackathon_reports(
            storage,
            out,
            top_clusters=top_clusters,
            rebuild_clusters=not no_rebuild,
        )
        console.print(
            f"[bold green]Laporan Hackathon 303 Selesai![/bold green]\n"
            f"- Verified Findings : {res['verified_findings_total']:,}\n"
            f"- Dossier Klaster   : {res['clusters_reported']} ({res['multi_domain_clusters']} multi-domain)\n"
            f"- Siap Lapor Komdigi: {res['unblocked_for_komdigi']:,} URL ACTIVE_UNBLOCKED\n"
            f"- Target Registrar  : {res['registrar_abuse_targets']} | Hosting/CDN: {res['hosting_abuse_targets']}\n"
            f"- HTML Index        : {res['index_html']}\n"
            f"- Ringkasan MD      : {res['summary_md']}"
        )
    finally:
        storage.close()


@app.command("verify-takedown")
def verify_takedown_cmd(
    limit: int = typer.Option(200, "--limit", help="Maksimal jumlah domain unik yang diperiksa ulang."),
    concurrency: int = typer.Option(30, "--concurrency"),
    out: Path = typer.Option(Path("data/reports"), "--out", "-o", help="Direktori output laporan verifikasi takedown."),
    proxy: Optional[str] = typer.Option(None, "--proxy"),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Cek ulang pasif domain tervalidasi untuk mendokumentasikan Takedown Terverifikasi (before vs after)."""
    settings = _build_settings(data_dir=data_dir, proxy=proxy)
    storage = PatroliStorage(settings.db_path)
    try:
        res = asyncio.run(
            verify_takedowns(settings, storage, limit=limit, concurrency=concurrency, output_dir=out)
        )
        console.print(
            f"[bold green]Verifikasi Takedown Selesai:[/bold green] "
            f"Diperiksa={res['checked_total']} | [bold cyan]Takedown Terverifikasi={res['taken_down_verified']}[/bold cyan] | "
            f"Masih Aktif={res['still_active']}\n"
            f"Breakdown: {res['breakdown']}"
        )
        if res["reports"]:
            console.print(f"Laporan MD : {res['reports']['md']}\nLaporan CSV: {res['reports']['csv']}")
    finally:
        storage.close()


@app.command("enrich-csv")
def enrich_csv_cmd(
    sources: list[Path] = typer.Argument(..., help="Folder/file CSV atau ZIP yang sudah dikumpulkan (Lokal & Colab Drive)."),
    max_domains: int = typer.Option(300, "--max-domains", help="Maksimal jumlah domain unik yang diperkaya OSINT-nya."),
    concurrency: int = typer.Option(40, "--concurrency"),
    generate_report_dir: Optional[Path] = typer.Option(Path("data/reports"), "--report-out", help="Langsung generate Dossier & Abuse Reports setelah selesai."),
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Impor CSV/ZIP hasil crawling sebelumnya, perkaya OSINT pasif (tracker, rel bayar, tema, cert, RDAP), klasterkan, dan buat dossier."""
    settings = _build_settings(data_dir=data_dir)
    storage = PatroliStorage(settings.db_path)
    try:
        res = asyncio.run(
            enrich_existing_exports(settings, storage, sources, max_domains=max_domains, concurrency=concurrency)
        )
        cl = res["clusters"]
        console.print(
            f"[bold green]OSINT Enrichment & Klastering Selesai![/bold green]\n"
            f"- Domain unik di sumber : {res['unique_domains_found_in_sources']:,}\n"
            f"- Diproses              : {res['processed_domains']:,} (Live={res['enriched_live']}, Offline/RDAP={res['offline_rdap_only']})\n"
            f"- Klaster terbentuk     : {cl['clusters_total']} ({cl['multi_domain_clusters']} klaster multi-domain)"
        )
        if generate_report_dir is not None:
            rep = generate_hackathon_reports(storage, generate_report_dir, rebuild_clusters=False)
            console.print(f"[cyan]Dossier & Abuse Report dibuat di:[/cyan] {rep['output_dir']}")
    finally:
        storage.close()


@app.command()
def status(
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
    auto_csv_batch: int = typer.Option(19, "--auto-csv-batch"),
    auto_zip_every: int = typer.Option(50, "--auto-zip-every"),
) -> None:
    """Tampilkan ringkasan database temuan, Auto-CSV Batch (19 link), dan Auto-ZIP Archive (50 CSV)."""
    settings = _build_settings(data_dir=data_dir, auto_csv_batch=auto_csv_batch, auto_zip_every=auto_zip_every)
    storage = PatroliStorage(settings.db_path)
    try:
        st = storage.get_summary_stats(batch_size=auto_csv_batch, zip_every_csv=auto_zip_every)
        batches = storage.list_csv_batches(limit=15)
        zips = storage.list_zip_archives(limit=15)
        table = Table(title="Patroli Crawler Status")
        table.add_column("Metric")
        table.add_column("Value", justify="right")
        table.add_row("Verified Illegal", str(st["verified_illegal"]))
        table.add_row("Needs Review", str(st["needs_review"]))
        table.add_row("Total Seen URLs", str(st["total_seen_urls"]))
        table.add_row("Auto-CSV Progress", f"{st['unexported_verified_pending']} / {auto_csv_batch}")
        table.add_row("Total CSV Batches", str(st["csv_batches_total"]))
        table.add_row("Auto-ZIP Progress", f"{st['unzipped_csv_pending']} / {auto_zip_every} CSV")
        table.add_row("Total ZIP Archives", str(st["zip_archives_total"]))
        table.add_row("CT Entries Scanned", str(st["metrics"].get("ct_entries_processed", 0)))
        table.add_row("Stage 1 Crawls", str(st["metrics"].get("urls_crawled_stage1", 0)))
        table.add_row("Stage 2 Renders", str(st["metrics"].get("urls_crawled_stage2", 0)))
        console.print(table)
        if batches:
            bt = Table(title="Recent Auto-CSV Batches")
            bt.add_column("Batch #")
            bt.add_column("Items", justify="right")
            bt.add_column("Filename")
            bt.add_column("Created (UTC)")
            for b in batches:
                bt.add_row(str(b.batch_no), str(b.item_count), b.filename, b.created_at_utc)
            console.print(bt)
        if zips:
            zt = Table(title="Recent Auto-ZIP Archives")
            zt.add_column("ZIP #")
            zt.add_column("CSVs", justify="right")
            zt.add_column("Links", justify="right")
            zt.add_column("Filename")
            for z in zips:
                zt.add_row(str(z.zip_no), str(z.csv_count), str(z.total_links), z.filename)
            console.print(zt)
    finally:
        storage.close()


if __name__ == "__main__":
    app()
