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

from patroli.config import Settings
from patroli.engine import PatrolOrchestrator
from patroli.exporter import BatchCSVExporter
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
    auto_csv_batch: int = typer.Option(19, "--auto-csv-batch", help="Auto-convert ke CSV setiap N link ilegal tervalidasi (default: 19)."),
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
            await engine.start(enable_ct=not no_ct)
            if seed_urls:
                added = await engine.add_manual_seeds(seed_urls)
                console.print(f"[green]Injected {len(added)} manual seeds.[/green]")
            console.print(
                f"[bold cyan]Patroli Headless berjalan[/bold cyan] | Workers: {workers} | "
                f"Auto-CSV: setiap [bold yellow]{auto_csv_batch}[/bold yellow] link tervalidasi -> {settings.exports_dir.resolve()}"
            )
            try:
                while True:
                    await asyncio.sleep(10)
                    snap = engine.status_snapshot()
                    st = snap["stats"]
                    m = st["metrics"]
                    console.print(
                        f"CT={m.get('ct_entries_processed', 0)} | S1={m.get('urls_crawled_stage1', 0)} | "
                        f"S2={m.get('urls_crawled_stage2', 0)} | [bold red]Verified={st['verified_illegal']}[/bold red] | "
                        f"Review={st['needs_review']} | CSV Batch={st['csv_batches_total']} "
                        f"({st['unexported_verified_pending']}/{auto_csv_batch})"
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
        f"[cyan]Auto-CSV Batch:[/cyan] otomatis convert setiap [bold yellow]{auto_csv_batch}[/bold yellow] link ilegal tervalidasi -> {settings.exports_dir.resolve()}"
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
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
) -> None:
    """Ekspor streaming CSV/JSONL (aman untuk 100k+ baris) atau flush batch CSV."""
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
            return
        v_filter = None if verdict.upper() == "ALL" else verdict
        count = exporter.export_all_to_file(out, fmt=fmt, verdict=v_filter)
        console.print(f"[green]Berhasil mengekspor {count} baris ke:[/green] {out.resolve()}")
    finally:
        storage.close()


@app.command()
def status(
    data_dir: Path = typer.Option(Path("data"), "--data-dir"),
    auto_csv_batch: int = typer.Option(19, "--auto-csv-batch"),
) -> None:
    """Tampilkan ringkasan database temuan dan daftar Auto-CSV Batch (19 link/batch)."""
    settings = _build_settings(data_dir=data_dir, auto_csv_batch=auto_csv_batch)
    storage = PatroliStorage(settings.db_path)
    try:
        st = storage.get_summary_stats(batch_size=auto_csv_batch)
        batches = storage.list_csv_batches(limit=20)
        table = Table(title="Patroli Crawler Status")
        table.add_column("Metric")
        table.add_column("Value", justify="right")
        table.add_row("Verified Illegal", str(st["verified_illegal"]))
        table.add_row("Needs Review", str(st["needs_review"]))
        table.add_row("Total Seen URLs", str(st["total_seen_urls"]))
        table.add_row("Auto-CSV Progress", f"{st['unexported_verified_pending']} / {auto_csv_batch}")
        table.add_row("Total CSV Batches", str(st["csv_batches_total"]))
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
    finally:
        storage.close()


if __name__ == "__main__":
    app()
