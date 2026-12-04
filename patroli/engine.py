"""Main Patroli Orchestrator coordinating CT Poller, Cluster Spider, Stage 1/2 Crawlers, Strict Detector, and Auto-19 CSV Exporter."""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict
from typing import Any
from urllib.parse import urlsplit

from patroli.config import Settings
from patroli.crawler.browser_stage import BrowserStageCrawler
from patroli.crawler.http_stage import HTTPStageCrawler
from patroli.detector import StrictDetector
from patroli.discovery.ct_poller import DirectCTLogPoller
from patroli.discovery.spider import (
    extract_sitemap_tasks,
    extract_spider_tasks,
    extract_tls_san_pivot_tasks,
)
from patroli.dns_resolver import DualDNSResolver
from patroli.exporter import BatchCSVExporter
from patroli.models import CrawlTask, ISPStatus, Verdict, utc_now_iso
from patroli.osint import (
    PassiveOSINTClient,
    extract_page_osint,
    fetch_tls_cert_details,
    sha256_bytes,
)
from patroli.security import belongs_to_partition, extract_registered_domain, is_gov_or_edu_id, normalize_url, url_hash
from patroli.storage import PatroliStorage
from patroli.vision import VisionVerifier

logger = logging.getLogger("patroli.engine")


class PatrolOrchestrator:
    """Coordinates all discovery, two-stage crawling, strict validation, and auto-19 CSV batch conversion."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.settings.ensure_dirs()
        self.storage = PatroliStorage(settings.db_path)
        self.dns = DualDNSResolver(settings)
        self.http_crawler = HTTPStageCrawler(settings, self.dns)
        self.browser_crawler = BrowserStageCrawler(settings)
        self.detector = StrictDetector()
        self.vision = VisionVerifier(settings)
        self.osint_client = PassiveOSINTClient(settings.doh_endpoint)
        self.exporter = BatchCSVExporter(settings, self.storage)
        self.ct_poller = DirectCTLogPoller(
            settings=settings,
            storage=self.storage,
            enqueue_cb=self.enqueue_task,
            queue_size_cb=lambda: self._stage1_queue.qsize(),
            event_cb=self.publish_event,
        )

        self._stage1_queue: asyncio.PriorityQueue[CrawlTask] = asyncio.PriorityQueue(
            maxsize=settings.queue_max_size
        )
        self._stage2_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=2000)

        # Fast bounded in-memory dedup cache (250k hashes) backed by SQLite seen_urls
        self._mem_seen: OrderedDict[str, None] = OrderedDict()
        self._mem_seen_limit = 250_000
        self._gov_sitemap_checked: set[str] = set()

        self._running = False
        self._started_at_utc: str | None = None
        self._worker_tasks: list[asyncio.Task[None]] = []
        self._sse_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    @property
    def running(self) -> bool:
        return self._running

    def status_snapshot(self) -> dict[str, Any]:
        stats = self.storage.get_summary_stats(
            batch_size=self.settings.auto_csv_batch_size,
            zip_every_csv=self.settings.auto_zip_every_csv,
        )
        return {
            "running": self._running,
            "started_at_utc": self._started_at_utc,
            "worker_name": self.settings.worker_name,
            "partition": f"{self.settings.partition_index}/{self.settings.partition_total}",
            "drive_sync_enabled": self.settings.drive_sync_dir is not None,
            "stage1_queue_size": self._stage1_queue.qsize(),
            "stage2_queue_size": self._stage2_queue.qsize(),
            "http_workers": self.settings.http_workers,
            "browser_workers": self.settings.browser_workers,
            "ct_enabled": self.settings.ct_enabled,
            "active_ct_logs": self.ct_poller.active_logs,
            "vision_provider": self.settings.vision_provider,
            "vision_enabled": self.vision.enabled,
            "playwright_available": self.browser_crawler.available,
            "stats": stats,
        }

    # ------------------------------------------------------------------
    # SSE Live Event Bus
    # ------------------------------------------------------------------
    def subscribe_events(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._sse_subscribers.add(q)
        return q

    def unsubscribe_events(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._sse_subscribers.discard(q)

    async def publish_event(self, event_type: str, payload: dict[str, Any]) -> None:
        msg = {"event": event_type, "timestamp_utc": utc_now_iso(), "data": payload}
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for q in list(self._sse_subscribers):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                # Drop oldest event so slow browser tabs never stall crawler workers
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except Exception:
                    dead.append(q)
        for q in dead:
            self._sse_subscribers.discard(q)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def start(self, *, enable_ct: bool | None = None, enable_browser_stage: bool = True) -> None:
        if self._running:
            return
        self._install_asyncio_noise_filter()
        self._running = True
        self._started_at_utc = utc_now_iso()
        await self.dns.start()
        await self.http_crawler.start()
        await self.osint_client.start()

        # Import cross-machine dedup URLs from Drive / external CSV+ZIP folder on startup
        dedup_dirs = []
        if self.settings.dedup_import_dir is not None:
            dedup_dirs.append(self.settings.dedup_import_dir)
        if self.settings.drive_sync_dir is not None and self.settings.drive_sync_dir not in dedup_dirs:
            dedup_dirs.append(self.settings.drive_sync_dir)
        for d in dedup_dirs:
            imported = await asyncio.to_thread(self.exporter.import_dedup_from_directory, d)
            if imported > 0:
                logger.info("Imported %d previously exported URLs for cross-machine dedup from %s", imported, d)

        # Check if pending unexported findings or CSVs from a previous session already hit 19 / 50
        existing_batches, existing_zips = await asyncio.to_thread(self.exporter.check_export_and_archive)
        for batch in existing_batches:
            await self.publish_event("csv_batch_exported", batch.to_dict())
        for z in existing_zips:
            await self.publish_event("zip_archive_created", z.to_dict())

        # Start Stage 1 High-Throughput HTTP Worker Pool
        for idx in range(self.settings.http_workers):
            self._worker_tasks.append(
                asyncio.create_task(self._stage1_worker(idx), name=f"stage1-http-{idx}")
            )

        # Start Stage 2 Selective Playwright Worker Pool (can be disabled for ultra-fast Colab HTTP-only mode)
        if enable_browser_stage:
            for idx in range(self.settings.browser_workers):
                self._worker_tasks.append(
                    asyncio.create_task(self._stage2_worker(idx), name=f"stage2-browser-{idx}")
                )

        # Periodic stats ticker for live dashboard
        self._worker_tasks.append(asyncio.create_task(self._stats_ticker(), name="stats-ticker"))

        # Periodic WAL-safe SQLite checkpoint backup to Google Drive (Colab resilience)
        if self.settings.drive_sync_dir is not None:
            self._worker_tasks.append(
                asyncio.create_task(self._drive_checkpoint_loop(), name="drive-checkpoint")
            )

        use_ct = self.settings.ct_enabled if enable_ct is None else enable_ct
        if use_ct:
            await self.ct_poller.start()

        await self.publish_event("engine_status", {"running": True, "ct_enabled": use_ct})

    async def stop(self) -> None:
        if not self._running:
            await self.http_crawler.close()
            await self.browser_crawler.close()
            await self.dns.close()
            return
        self._running = False
        await self.ct_poller.stop()
        for t in self._worker_tasks:
            t.cancel()
        if self._worker_tasks:
            await asyncio.gather(*self._worker_tasks, return_exceptions=True)
        self._worker_tasks.clear()
        await self.http_crawler.close()
        await self.browser_crawler.close()
        await self.osint_client.close()
        await self.dns.close()
        if self.settings.drive_sync_dir is not None:
            try:
                await asyncio.to_thread(self.exporter.sync_db_checkpoint_to_drive)
            except Exception as exc:
                logger.warning("Final Drive DB checkpoint failed: %s", exc)
        await self.publish_event("engine_status", {"running": False})

    @staticmethod
    def _install_asyncio_noise_filter() -> None:
        """Silence harmless Windows ProactorEventLoop ConnectionResetError (WinError 10054) on remote TCP RST."""
        try:
            loop = asyncio.get_running_loop()
            prev_handler = loop.get_exception_handler()

            def _handler(lp: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
                exc = context.get("exception")
                if isinstance(exc, ConnectionResetError) and getattr(exc, "winerror", None) == 10054:
                    return
                if prev_handler is not None:
                    prev_handler(lp, context)
                else:
                    lp.default_exception_handler(context)

            loop.set_exception_handler(_handler)
        except Exception:
            pass

    def close_storage(self) -> None:
        self.storage.close()

    # ------------------------------------------------------------------
    # Queueing & Seeding
    # ------------------------------------------------------------------
    async def enqueue_task(self, task: CrawlTask, *, allow_rescan: bool = False) -> bool:
        norm = normalize_url(task.url)
        if not norm:
            return False
        # Enforce deterministic hash partitioning across all auto-discovered & spidered URLs
        if (
            not allow_rescan
            and task.source != "manual_seed"
            and self.settings.partition_total > 1
            and not belongs_to_partition(norm, self.settings.partition_index, self.settings.partition_total)
        ):
            return False
        uh = url_hash(norm)
        if not allow_rescan:
            if uh in self._mem_seen:
                return False
            if self.storage.is_url_seen(norm):
                self._remember_seen(uh)
                return False

        self._remember_seen(uh)
        task.url = norm
        try:
            self._stage1_queue.put_nowait(task)
            return True
        except asyncio.QueueFull:
            return False

    async def add_manual_seeds(self, raw_urls: list[str], *, force_browser: bool = False) -> list[str]:
        accepted: list[str] = []
        for raw in raw_urls:
            norm = normalize_url(raw)
            if not norm:
                continue
            self.storage.add_manual_seed(norm)
            ok = await self.enqueue_task(
                CrawlTask(
                    priority=1,
                    url=norm,
                    source="manual_seed",
                    depth=0,
                    parent_url=None,
                    force_browser=force_browser,
                ),
                allow_rescan=True,
            )
            if ok:
                accepted.append(norm)
        if accepted:
            await self.publish_event("seeds_added", {"count": len(accepted), "urls": accepted[:10]})
        return accepted

    def _remember_seen(self, uh: str) -> None:
        self._mem_seen[uh] = None
        self._mem_seen.move_to_end(uh)
        while len(self._mem_seen) > self._mem_seen_limit:
            self._mem_seen.popitem(last=False)

    # ------------------------------------------------------------------
    # Stage 1 & Stage 2 Workers
    # ------------------------------------------------------------------
    async def _stage1_worker(self, worker_idx: int) -> None:
        while self._running:
            try:
                task = await self._stage1_queue.get()
            except asyncio.CancelledError:
                break
            try:
                await self._process_stage1_task(task)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.storage.increment_metric("errors_count", 1)
                logger.debug("Stage 1 worker-%d error on %s: %s", worker_idx, task.url, exc)
            finally:
                self._stage1_queue.task_done()

    async def _process_stage1_task(self, task: CrawlTask) -> dict[str, Any] | None:
        host = (urlsplit(task.url).hostname or "").lower()
        fetch_res, dns_res = await self.http_crawler.fetch(task.url, run_dual_persona_probe=True)
        self.storage.increment_metric("urls_crawled_stage1", 1)

        if fetch_res.error:
            self.storage.mark_url_seen(task.url, host, f"err:{fetch_res.error[:40]}")
            return None

        self.storage.mark_url_seen(task.url, host, f"http:{fetch_res.status_code}")

        detection = self.detector.analyze(
            url=task.url,
            final_url=fetch_res.final_url,
            html=fetch_res.html,
            title=fetch_res.title,
            headers=fetch_res.headers,
            redirect_chain=fetch_res.redirect_chain,
            alt_html=fetch_res.alt_html,
            alt_title=fetch_res.alt_title,
            alt_final_url=fetch_res.alt_final_url,
            is_stage2_rendered=False,
        )

        is_suspicious = detection.verdict != Verdict.BENIGN
        saved_finding: dict[str, Any] | None = None

        if is_suspicious or task.force_browser:
            final_u = fetch_res.final_url or task.url
            final_host = (urlsplit(final_u).hostname or host).lower()
            final_reg = extract_registered_domain(final_host)
            resolved_ip = fetch_res.resolved_ip or dns_res.primary_ip

            # Passive OSINT extraction from public HTML (trackers, ad trails, payment rails, contacts, theme, SHA-256)
            osint = extract_page_osint(final_u, fetch_res.html, fetch_res.headers)

            # Infrastructure enrichment (TLS cert details + Favicon hash + DNS NS/MX & RDAP for verified findings)
            if detection.verdict == Verdict.VERIFIED_ILLEGAL:
                cert_info, fav_hash, ns_mx, rdap_info = await asyncio.gather(
                    fetch_tls_cert_details(final_host, resolved_ip),
                    self.http_crawler.fetch_favicon_hash(final_u),
                    self.osint_client.enumerate_ns_mx(final_reg),
                    self.osint_client.lookup_rdap(final_reg, resolved_ip),
                )
                osint.ns_records, osint.mx_records = ns_mx
                osint.registrar = rdap_info.registrar
                osint.registrar_abuse_email = rdap_info.registrar_abuse_email
                osint.asn_org = rdap_info.asn_org
                osint.hosting_abuse_email = rdap_info.hosting_abuse_email
            else:
                cert_info, fav_hash = await asyncio.gather(
                    fetch_tls_cert_details(final_host, resolved_ip),
                    self.http_crawler.fetch_favicon_hash(final_u),
                )

            tls_sans = cert_info.sans
            osint.cert_sha256 = cert_info.cert_sha256
            osint.cert_issuer = cert_info.issuer_cn
            osint.tls_sans = tls_sans
            fetch_res.tls_sans = tls_sans
            fetch_res.favicon_hash = fav_hash

            finding_id, newly_verified = self.storage.upsert_finding(
                url=task.url,
                final_url=final_u,
                domain=host,
                detection=detection,
                isp_status=dns_res.isp_status,
                isp_block_reason=dns_res.block_reason,
                redirect_chain=fetch_res.redirect_chain,
                discovered_via=task.source,
                parent_url=task.parent_url,
                title=fetch_res.title,
                http_status=fetch_res.status_code,
                resolved_ip=resolved_ip,
                favicon_hash=fav_hash,
                tls_sans_count=len(tls_sans),
                stage2_done=False,
                osint=osint,
            )
            saved_finding = self.storage.get_finding(finding_id)

            if newly_verified:
                await self._trigger_auto_csv_check()

            if saved_finding:
                await self.publish_event("finding", saved_finding)

            # TLS SAN Pivoting -> discover clone domains sharing the same certificate!
            if tls_sans:
                san_tasks = extract_tls_san_pivot_tasks(
                    source_url=fetch_res.final_url or task.url,
                    tls_sans=tls_sans,
                    current_depth=task.depth,
                )
                for st in san_tasks:
                    await self.enqueue_task(st)

            # Selective Stage 2 Playwright Trigger
            if detection.needs_stage2 or task.force_browser:
                stage2_item = {
                    "finding_id": finding_id,
                    "url": task.url,
                    "source": task.source,
                    "depth": task.depth,
                    "parent_url": task.parent_url,
                    "dns_res": dns_res,
                    "http_status": fetch_res.status_code,
                    "resolved_ip": fetch_res.resolved_ip or dns_res.primary_ip,
                    "favicon_hash": fav_hash,
                    "tls_sans_count": len(tls_sans),
                    "reasons": detection.stage2_reasons,
                }
                try:
                    self._stage2_queue.put_nowait(stage2_item)
                except asyncio.QueueFull:
                    pass
        else:
            self.storage.increment_metric("benign_filtered", 1)

        # Web-Graph Spidering (Safe Bounded Patrol)
        if fetch_res.html and task.depth < self.settings.max_spider_depth:
            spider_tasks = extract_spider_tasks(
                base_url=fetch_res.final_url or task.url,
                html=fetch_res.html,
                current_depth=task.depth,
                max_depth=self.settings.max_spider_depth,
                max_outbound=self.settings.max_outbound_per_page,
                max_gov_internal=self.settings.max_gov_internal_links,
                parent_is_suspicious=is_suspicious,
            )
            for st in spider_tasks:
                await self.enqueue_task(st)

            # For .go.id/.ac.id root domains, also inspect /sitemap.xml once (bounded <= 15 URLs)
            if is_gov_or_edu_id(host) and task.depth == 0 and host not in self._gov_sitemap_checked:
                self._gov_sitemap_checked.add(host)
                sitemap_xml = await self.http_crawler.fetch_sitemap_xml(task.url)
                if sitemap_xml:
                    for sm_task in extract_sitemap_tasks(
                        base_url=task.url,
                        sitemap_xml=sitemap_xml,
                        max_links=self.settings.max_gov_internal_links,
                        current_depth=task.depth,
                    ):
                        await self.enqueue_task(sm_task)

        return saved_finding

    async def _stage2_worker(self, worker_idx: int) -> None:
        while self._running:
            try:
                item = await self._stage2_queue.get()
            except asyncio.CancelledError:
                break
            try:
                await self._process_stage2_item(item)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.storage.increment_metric("errors_count", 1)
                logger.debug("Stage 2 worker-%d error on %s: %s", worker_idx, item.get("url"), exc)
            finally:
                self._stage2_queue.task_done()

    async def _process_stage2_item(self, item: dict[str, Any]) -> dict[str, Any] | None:
        url = item["url"]
        host = (urlsplit(url).hostname or "").lower()
        dns_res = item["dns_res"]

        browser_res = await self.browser_crawler.render_and_capture(
            url,
            dual_persona=True,
            take_screenshot=True,
        )
        self.storage.increment_metric("urls_crawled_stage2", 1)
        if browser_res.error:
            return None

        # First run strict detection on JS-rendered DOM + browser cloaking differential
        detection = self.detector.analyze(
            url=url,
            final_url=browser_res.final_url or url,
            html=browser_res.html,
            title=browser_res.title,
            redirect_chain=browser_res.redirect_chain,
            browser_cloaking_detected=browser_res.cloaking_detected,
            browser_cloaking_notes=browser_res.cloaking_notes,
            is_stage2_rendered=True,
        )

        # Optional Vision/LLM Verifier ONLY if enabled and verdict is still ambiguous
        vision_res = None
        if (
            self.vision.enabled
            and browser_res.screenshot_path
            and detection.verdict == Verdict.NEEDS_REVIEW
        ):
            shot_full_path = self.settings.screenshots_dir / browser_res.screenshot_path
            vision_res = await self.vision.verify_screenshot(shot_full_path, browser_res.final_url or url)
            if vision_res is not None:
                detection = self.detector.analyze(
                    url=url,
                    final_url=browser_res.final_url or url,
                    html=browser_res.html,
                    title=browser_res.title,
                    redirect_chain=browser_res.redirect_chain,
                    browser_cloaking_detected=browser_res.cloaking_detected,
                    browser_cloaking_notes=browser_res.cloaking_notes,
                    vision_result=vision_res,
                    is_stage2_rendered=True,
                )

        # Re-extract OSINT on JS-rendered DOM + compute reproducible screenshot SHA-256
        final_u2 = browser_res.final_url or url
        osint2 = extract_page_osint(final_u2, browser_res.html)
        shot_sha256: str | None = None
        if browser_res.screenshot_path:
            shot_file = self.settings.screenshots_dir / browser_res.screenshot_path
            if shot_file.exists():
                shot_sha256 = sha256_bytes(shot_file.read_bytes())

        finding_id, newly_verified = self.storage.upsert_finding(
            url=url,
            final_url=final_u2,
            domain=host,
            detection=detection,
            isp_status=dns_res.isp_status,
            isp_block_reason=dns_res.block_reason,
            redirect_chain=browser_res.redirect_chain,
            discovered_via=item["source"],
            parent_url=item.get("parent_url"),
            title=browser_res.title,
            http_status=item.get("http_status"),
            resolved_ip=item.get("resolved_ip"),
            favicon_hash=item.get("favicon_hash"),
            tls_sans_count=item.get("tls_sans_count", 0),
            screenshot_path=browser_res.screenshot_path,
            screenshot_sha256=shot_sha256,
            vision_verdict=(
                f"{vision_res.provider}:{'illegal' if vision_res.is_illegal else 'benign'}({vision_res.confidence:.2f})"
                if vision_res and vision_res.is_illegal is not None
                else None
            ),
            vision_notes=vision_res.notes if vision_res else None,
            stage2_done=True,
            osint=osint2,
        )

        if newly_verified:
            await self._trigger_auto_csv_check()

        updated = self.storage.get_finding(finding_id)
        if updated:
            await self.publish_event("finding_updated", updated)

        # Follow links discovered after JS rendering if still within bounded depth
        if browser_res.html and item["depth"] < self.settings.max_spider_depth and detection.verdict != Verdict.BENIGN:
            for st in extract_spider_tasks(
                base_url=browser_res.final_url or url,
                html=browser_res.html,
                current_depth=item["depth"],
                max_depth=self.settings.max_spider_depth,
                max_outbound=self.settings.max_outbound_per_page,
                max_gov_internal=self.settings.max_gov_internal_links,
                parent_is_suspicious=True,
            ):
                await self.enqueue_task(st)

        return updated

    async def _trigger_auto_csv_check(self) -> None:
        batches, zips = await asyncio.to_thread(self.exporter.check_export_and_archive)
        for batch in batches:
            logger.info(
                "AUTO-CSV BATCH #%d CREATED (%d verified links): %s",
                batch.batch_no,
                batch.item_count,
                batch.file_path,
            )
            await self.publish_event("csv_batch_exported", batch.to_dict())
        for z in zips:
            logger.info(
                "AUTO-ZIP ARCHIVE #%d CREATED (%d CSVs / %d links): %s",
                z.zip_no,
                z.csv_count,
                z.total_links,
                z.file_path,
            )
            await self.publish_event("zip_archive_created", z.to_dict())

    async def _drive_checkpoint_loop(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(60.0)
                await asyncio.to_thread(self.exporter.sync_db_checkpoint_to_drive)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Periodic Drive checkpoint warning: %s", exc)

    async def _stats_ticker(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(3.0)
                await self.publish_event("stats", self.status_snapshot())
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    # ------------------------------------------------------------------
    # On-Demand Single URL Scan & On-Demand Screenshot Capture
    # ------------------------------------------------------------------
    async def scan_single_url(self, raw_url: str, *, run_browser: bool = True) -> dict[str, Any]:
        """Synchronously scan a single URL (for CLI `patroli scan-url` or immediate API inspection)."""
        norm = normalize_url(raw_url)
        if not norm:
            raise ValueError(f"Invalid or unsafe URL: {raw_url}")
        await self.dns.start()
        await self.http_crawler.start()
        await self.osint_client.start()

        host = (urlsplit(norm).hostname or "").lower()
        fetch_res, dns_res = await self.http_crawler.fetch(norm, run_dual_persona_probe=True)
        detection = self.detector.analyze(
            url=norm,
            final_url=fetch_res.final_url or norm,
            html=fetch_res.html,
            title=fetch_res.title,
            headers=fetch_res.headers,
            redirect_chain=fetch_res.redirect_chain,
            alt_html=fetch_res.alt_html,
            alt_title=fetch_res.alt_title,
            alt_final_url=fetch_res.alt_final_url,
            is_stage2_rendered=False,
        )

        screenshot_path = None
        browser_error = None
        final_url = fetch_res.final_url or norm
        title = fetch_res.title
        redirect_chain = fetch_res.redirect_chain

        if run_browser and (detection.needs_stage2 or detection.verdict != Verdict.BENIGN or not fetch_res.error):
            bres = await self.browser_crawler.render_and_capture(norm, dual_persona=True, take_screenshot=True)
            if not bres.error:
                screenshot_path = bres.screenshot_path
                final_url = bres.final_url or final_url
                title = bres.title or title
                redirect_chain = bres.redirect_chain or redirect_chain
                detection = self.detector.analyze(
                    url=norm,
                    final_url=final_url,
                    html=bres.html or fetch_res.html,
                    title=title,
                    redirect_chain=redirect_chain,
                    browser_cloaking_detected=bres.cloaking_detected,
                    browser_cloaking_notes=bres.cloaking_notes,
                    is_stage2_rendered=True,
                )
            else:
                browser_error = bres.error

        finding_id: int | None = None
        if detection.verdict != Verdict.BENIGN:
            finding_id, newly_verified = self.storage.upsert_finding(
                url=norm,
                final_url=final_url,
                domain=host,
                detection=detection,
                isp_status=dns_res.isp_status,
                isp_block_reason=dns_res.block_reason,
                redirect_chain=redirect_chain,
                discovered_via="manual_scan",
                title=title,
                http_status=fetch_res.status_code,
                resolved_ip=fetch_res.resolved_ip or dns_res.primary_ip,
                screenshot_path=screenshot_path,
                stage2_done=bool(screenshot_path),
            )
            if newly_verified:
                await self._trigger_auto_csv_check()

        return {
            "finding_id": finding_id,
            "url": norm,
            "final_url": final_url,
            "domain": host,
            "verdict": detection.verdict.value,
            "category": detection.category.value,
            "risk_score": detection.risk_score,
            "confidence_groups": detection.confidence_groups,
            "isp_status": dns_res.isp_status.value,
            "isp_block_reason": dns_res.block_reason,
            "cloaking_detected": detection.cloaking_detected,
            "cloaking_notes": detection.cloaking_notes,
            "is_news_or_benign_context": detection.is_news_or_benign_context,
            "is_parked": detection.is_parked,
            "http_status": fetch_res.status_code,
            "http_error": fetch_res.error,
            "browser_error": browser_error,
            "title": title,
            "redirect_chain": redirect_chain,
            "screenshot_path": screenshot_path,
            "signals": [s.to_dict() for s in detection.signals],
        }

    async def capture_finding_screenshot(self, finding_id: int) -> dict[str, Any] | None:
        """On-demand Playwright screenshot capture from the dashboard for any existing finding."""
        finding = self.storage.get_finding(finding_id)
        if not finding:
            return None
        bres = await self.browser_crawler.render_and_capture(
            finding["url"], dual_persona=False, take_screenshot=True
        )
        if bres.error or not bres.screenshot_path:
            return {"error": bres.error or "screenshot_failed", "finding": finding}
        shot_file = self.settings.screenshots_dir / bres.screenshot_path
        shot_sha = sha256_bytes(shot_file.read_bytes()) if shot_file.exists() else None
        self.storage.update_screenshot(finding_id, bres.screenshot_path, screenshot_sha256=shot_sha)
        updated = self.storage.get_finding(finding_id)
        if updated:
            await self.publish_event("finding_updated", updated)
        return {"screenshot_path": bres.screenshot_path, "finding": updated}
