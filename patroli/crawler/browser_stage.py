"""Stage 2 Selective Sandboxed Playwright Crawler: JS rendering, Dual-Persona Anti-Cloaking, and WebP Screenshots."""

from __future__ import annotations

import asyncio
import io
import logging
from pathlib import Path
from urllib.parse import urlsplit

from PIL import Image

from patroli.config import Settings
from patroli.models import BrowserResult
from patroli.security import (
    extract_registered_domain,
    has_dangerous_extension,
    is_gov_or_edu_id,
    is_ip_literal,
    is_public_ip,
    safe_filename_slug,
    url_hash,
)

logger = logging.getLogger("patroli.browser_stage")

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"
)
DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class BrowserStageCrawler:
    """Sandboxed Playwright Chromium pool with download blocking, anti-SSRF routing, and WebP disk quota."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._playwright = None
        self._browser = None
        self._semaphore = asyncio.Semaphore(settings.browser_workers)
        self._start_lock = asyncio.Lock()
        self._available = True
        self._init_error: str | None = None

    @property
    def available(self) -> bool:
        return self._available

    @property
    def init_error(self) -> str | None:
        return self._init_error

    async def start(self) -> bool:
        async with self._start_lock:
            if self._browser is not None:
                return True
            try:
                from playwright.async_api import async_playwright

                self._playwright = await async_playwright().start()
                launch_kwargs = {
                    "headless": True,
                    "args": [
                        "--disable-gpu",
                        "--disable-dev-shm-usage",
                        "--no-sandbox",
                        "--disable-extensions",
                        "--disable-background-networking",
                        "--disable-sync",
                        "--mute-audio",
                    ],
                }
                proxies = self.settings.load_proxies()
                if proxies:
                    launch_kwargs["proxy"] = {"server": proxies[0]}
                self._browser = await self._playwright.chromium.launch(**launch_kwargs)
                self._available = True
                self._init_error = None
                return True
            except Exception as exc:
                self._available = False
                self._init_error = str(exc)
                logger.warning("Playwright Stage 2 unavailable: %s", exc)
                return False

    async def close(self) -> None:
        async with self._start_lock:
            if self._browser is not None:
                try:
                    await self._browser.close()
                except Exception:
                    pass
                self._browser = None
            if self._playwright is not None:
                try:
                    await self._playwright.stop()
                except Exception:
                    pass
                self._playwright = None

    async def render_and_capture(
        self,
        url: str,
        *,
        dual_persona: bool = True,
        take_screenshot: bool = True,
    ) -> BrowserResult:
        """Render URL inside an isolated context, optionally comparing Mobile ID+Google vs Desktop."""
        if not await self.start():
            return BrowserResult(url=url, final_url=url, error=f"playwright_unavailable:{self._init_error}")

        async with self._semaphore:
            # Primary render: Mobile Indonesia + Google Referer (exposes Indonesian judol/scam cloaking)
            mobile_res = await self._render_persona(
                url,
                persona="mobile_id",
                take_screenshot=take_screenshot,
            )
            if mobile_res.error:
                return mobile_res

            host = (urlsplit(url).hostname or "").lower()
            should_compare = dual_persona or is_gov_or_edu_id(host)
            if not should_compare:
                return mobile_res

            desktop_res = await self._render_persona(
                url,
                persona="desktop",
                take_screenshot=False,
            )
            mobile_res.mobile_title = mobile_res.title
            mobile_res.mobile_final_url = mobile_res.final_url
            mobile_res.desktop_title = desktop_res.title
            mobile_res.desktop_final_url = desktop_res.final_url

            if not desktop_res.error:
                m_reg = extract_registered_domain((urlsplit(mobile_res.final_url).hostname or "").lower())
                d_reg = extract_registered_domain((urlsplit(desktop_res.final_url).hostname or "").lower())
                if m_reg and d_reg and m_reg != d_reg:
                    mobile_res.cloaking_detected = True
                    mobile_res.cloaking_notes = (
                        f"Browser redirect divergence: Mobile+Google -> {m_reg}, Desktop -> {d_reg}"
                    )
                elif (
                    mobile_res.title
                    and desktop_res.title
                    and mobile_res.title.lower() != desktop_res.title.lower()
                ):
                    mt = mobile_res.title.lower()
                    dt = desktop_res.title.lower()
                    gambling_words = ("slot", "gacor", "togel", "maxwin", "rtp", "judi", "sbobet", "toto")
                    if any(w in mt for w in gambling_words) and not any(w in dt for w in gambling_words):
                        mobile_res.cloaking_detected = True
                        mobile_res.cloaking_notes = (
                            f"Browser title cloaking: Desktop='{desktop_res.title[:50]}' vs Mobile+Google='{mobile_res.title[:50]}'"
                        )

            return mobile_res

    async def _render_persona(
        self,
        url: str,
        *,
        persona: str,
        take_screenshot: bool,
    ) -> BrowserResult:
        assert self._browser is not None
        context = None
        redirect_chain: list[str] = [url]

        try:
            if persona == "mobile_id":
                context = await self._browser.new_context(
                    user_agent=MOBILE_UA,
                    viewport={"width": 412, "height": 915},
                    locale="id-ID",
                    timezone_id="Asia/Jakarta",
                    accept_downloads=False,
                    ignore_https_errors=True,
                    extra_http_headers={
                        "Referer": "https://www.google.co.id/",
                        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
                    },
                )
            else:
                context = await self._browser.new_context(
                    user_agent=DESKTOP_UA,
                    viewport={"width": 1366, "height": 768},
                    locale="en-US",
                    accept_downloads=False,
                    ignore_https_errors=True,
                )

            # Security route guardrail: block SSRF private IPs, dangerous file downloads, and heavy media
            async def _route_guard(route) -> None:
                req = route.request
                req_url = req.url
                if req.resource_type in ("media", "font"):
                    await route.abort()
                    return
                if has_dangerous_extension(req_url):
                    await route.abort()
                    return
                req_host = (urlsplit(req_url).hostname or "").lower()
                if req_host in ("localhost", "localhost.localdomain") or (
                    is_ip_literal(req_host) and not is_public_ip(req_host.strip("[]"))
                ):
                    await route.abort()
                    return
                await route.continue_()

            await context.route("**/*", _route_guard)
            page = await context.new_page()
            page.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))
            page.on("download", lambda dl: asyncio.create_task(dl.cancel()))

            def _track_nav(frame) -> None:
                if frame == page.main_frame:
                    fu = frame.url
                    if fu and fu.startswith("http") and (not redirect_chain or redirect_chain[-1] != fu):
                        redirect_chain.append(fu)

            page.on("framenavigated", _track_nav)

            await page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=self.settings.browser_timeout_ms,
            )
            # Wait briefly for JS redirects / SPA rendering to settle
            try:
                await page.wait_for_load_state("networkidle", timeout=4500)
            except Exception:
                await asyncio.sleep(1.5)

            final_url = page.url or url
            if final_url.startswith("http") and redirect_chain[-1] != final_url:
                redirect_chain.append(final_url)

            title = (await page.title())[:300]
            html = (await page.content())[: self.settings.max_html_bytes]

            screenshot_rel: str | None = None
            if take_screenshot:
                screenshot_rel = await self._capture_webp_screenshot(page, url)

            return BrowserResult(
                url=url,
                final_url=final_url,
                html=html,
                title=title,
                redirect_chain=redirect_chain,
                screenshot_path=screenshot_rel,
            )
        except Exception as exc:
            return BrowserResult(
                url=url,
                final_url=redirect_chain[-1] if redirect_chain else url,
                redirect_chain=redirect_chain,
                error=f"browser_error:{type(exc).__name__}: {str(exc)[:140]}",
            )
        finally:
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    pass

    async def _capture_webp_screenshot(self, page, url: str) -> str | None:
        """Capture compressed WebP screenshot while enforcing screenshot_quota_mb."""
        self.settings.screenshots_dir.mkdir(parents=True, exist_ok=True)
        if not self._has_disk_quota():
            logger.warning(
                "Screenshot disk quota (%d MB) reached; skipping capture for %s",
                self.settings.screenshot_quota_mb,
                url,
            )
            return None
        try:
            png_bytes = await page.screenshot(type="png", full_page=False, timeout=8000)
            host = (urlsplit(url).hostname or "site").lower()
            filename = f"{safe_filename_slug(host, 36)}_{url_hash(url)[:12]}.webp"
            out_path = self.settings.screenshots_dir / filename
            tmp_path = out_path.with_suffix(".webp.tmp")

            def _convert_and_save() -> None:
                with Image.open(io.BytesIO(png_bytes)) as img:
                    img.convert("RGB").save(tmp_path, format="WEBP", quality=72, method=4)
                tmp_path.replace(out_path)

            await asyncio.to_thread(_convert_and_save)
            return filename
        except Exception as exc:
            logger.debug("Screenshot capture failed for %s: %s", url, exc)
            return None

    def _has_disk_quota(self) -> bool:
        quota_bytes = self.settings.screenshot_quota_mb * 1024 * 1024
        total = 0
        try:
            for p in self.settings.screenshots_dir.glob("*.webp"):
                total += p.stat().st_size
                if total >= quota_bytes:
                    return False
        except Exception:
            return True
        return True
