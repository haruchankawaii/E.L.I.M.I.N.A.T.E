"""Stage 1 High-Throughput Async HTTP Crawler with Per-Host Rate Limiting, Anti-SSRF, DoH Bypass, and Dual-Persona Probe."""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import logging
import ssl
import time
from collections import OrderedDict
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from patroli.config import Settings
from patroli.discovery.ct_poller import extract_domains_from_der_cert
from patroli.dns_resolver import DualDNSResolver, is_isp_block_response
from patroli.models import DNSResolution, HTTPFetchResult, ISPStatus
from patroli.security import (
    has_dangerous_extension,
    is_gov_or_edu_id,
    is_public_ip,
    is_shortlink_domain,
    normalize_url,
)

logger = logging.getLogger("patroli.http_stage")

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

MOBILE_ID_UA = (
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"
)


class PerHostRateLimiter:
    """Memory-bounded per-host token interval limiter enforcing Safe Bounded Patrol."""

    def __init__(self, rps: float = 1.0, max_hosts: int = 50_000) -> None:
        self._min_interval = 1.0 / max(rps, 0.05)
        self._max_hosts = max_hosts
        self._last_hit: OrderedDict[str, float] = OrderedDict()
        self._lock = asyncio.Lock()

    async def acquire(self, host: str) -> None:
        host_l = host.lower()
        while True:
            async with self._lock:
                now = time.monotonic()
                prev = self._last_hit.get(host_l)
                if prev is None or (now - prev) >= self._min_interval:
                    self._last_hit[host_l] = now
                    self._last_hit.move_to_end(host_l)
                    while len(self._last_hit) > self._max_hosts:
                        self._last_hit.popitem(last=False)
                    return
                wait_for = self._min_interval - (now - prev)
            await asyncio.sleep(min(wait_for, 1.5))


class HTTPStageCrawler:
    """High-throughput async HTTP crawler supporting 100-200 parallel workers and safe redirect handling."""

    def __init__(self, settings: Settings, dns_resolver: DualDNSResolver) -> None:
        self.settings = settings
        self.dns = dns_resolver
        self.rate_limiter = PerHostRateLimiter(rps=settings.per_host_rps)
        self._proxies = settings.load_proxies()
        self._proxy_cycle = itertools.cycle(self._proxies) if self._proxies else None
        self._clients: list[httpx.AsyncClient] = []
        self._direct_client: httpx.AsyncClient | None = None
        self._bypass_client: httpx.AsyncClient | None = None

    async def start(self) -> None:
        timeout = httpx.Timeout(
            self.settings.http_timeout_sec,
            connect=min(6.0, self.settings.http_timeout_sec),
        )
        limits = httpx.Limits(
            max_connections=max(200, self.settings.http_workers * 2),
            max_keepalive_connections=min(120, self.settings.http_workers),
        )
        if self._proxies:
            for proxy_url in self._proxies:
                self._clients.append(
                    httpx.AsyncClient(
                        proxy=proxy_url,
                        timeout=timeout,
                        limits=limits,
                        follow_redirects=False,
                        verify=True,
                        http2=False,
                    )
                )
        self._direct_client = httpx.AsyncClient(
            timeout=timeout,
            limits=limits,
            follow_redirects=False,
            verify=True,
            http2=False,
        )
        # Dedicated client for direct-IP DoH bypass (when local ISP DNS hijacks domain)
        self._bypass_client = httpx.AsyncClient(
            timeout=timeout,
            limits=httpx.Limits(max_connections=128, max_keepalive_connections=32),
            follow_redirects=False,
            verify=False,
            http2=False,
        )

    async def close(self) -> None:
        for c in self._clients:
            await c.aclose()
        self._clients.clear()
        if self._direct_client is not None:
            await self._direct_client.aclose()
            self._direct_client = None
        if self._bypass_client is not None:
            await self._bypass_client.aclose()
            self._bypass_client = None

    def _pick_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._clients:
            # Round-robin across configured proxies
            idx = int(time.monotonic_ns()) % len(self._clients)
            return self._clients[idx], True
        assert self._direct_client is not None
        return self._direct_client, False

    async def fetch(
        self,
        url: str,
        *,
        run_dual_persona_probe: bool = True,
    ) -> tuple[HTTPFetchResult, DNSResolution]:
        """Fetch URL safely (anti-SSRF, max 7 redirects, bounded body) + optional lightweight cloaking probe."""
        start_t = time.monotonic()
        parsed = urlsplit(url)
        orig_host = (parsed.hostname or "").lower()
        dns_res = await self.dns.resolve(orig_host)

        if dns_res.isp_status == ISPStatus.DNS_ERROR and not self._clients:
            return (
                HTTPFetchResult(
                    url=url,
                    final_url=url,
                    error=dns_res.block_reason or "dns_resolution_failed",
                    elapsed_ms=int((time.monotonic() - start_t) * 1000),
                ),
                dns_res,
            )

        desktop_headers = {
            "User-Agent": DESKTOP_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
            "Cache-Control": "no-cache",
        }
        res = await self._fetch_single_persona(url, desktop_headers, initial_dns=dns_res)
        res.elapsed_ms = int((time.monotonic() - start_t) * 1000)

        # If direct HTTP hit an Indonesian ISP block page (e.g. DPI/transparent redirect), mark ISP status & retry via DoH IP
        if not res.error and is_isp_block_response(res.final_url, res.title, res.html):
            res.isp_block_page_detected = True
            dns_res.isp_status = ISPStatus.BLOCKED_BY_ISP
            dns_res.block_reason = dns_res.block_reason or "http_isp_block_page"
            if dns_res.doh_ips and not res.used_doh_bypass and not self._clients:
                bypass_res = await self._fetch_single_persona(
                    url,
                    desktop_headers,
                    initial_dns=dns_res,
                    force_doh_ip=True,
                )
                if not bypass_res.error and not is_isp_block_response(
                    bypass_res.final_url, bypass_res.title, bypass_res.html
                ):
                    bypass_res.isp_block_page_detected = True
                    bypass_res.elapsed_ms = int((time.monotonic() - start_t) * 1000)
                    res = bypass_res

        # Lightweight Dual-Persona HTTP Cloaking Probe (Mobile ID + Google Referer)
        should_probe_alt = run_dual_persona_probe and not res.error and (
            is_gov_or_edu_id(orig_host)
            or is_shortlink_domain(orig_host)
            or len(res.html) < 4000
            or res.status_code in (200, 403, 404)
        )
        if should_probe_alt:
            mobile_headers = {
                "User-Agent": MOBILE_ID_UA,
                "Referer": "https://www.google.co.id/",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
            }
            alt = await self._fetch_single_persona(
                url,
                mobile_headers,
                initial_dns=dns_res,
                force_doh_ip=res.used_doh_bypass,
                max_redirects=5,
            )
            if not alt.error and not is_isp_block_response(alt.final_url, alt.title, alt.html):
                res.alt_final_url = alt.final_url
                res.alt_status_code = alt.status_code
                res.alt_html = alt.html
                res.alt_title = alt.title
                res.alt_redirect_chain = alt.redirect_chain

        return res, dns_res

    async def _fetch_single_persona(
        self,
        start_url: str,
        headers: dict[str, str],
        *,
        initial_dns: DNSResolution | None = None,
        force_doh_ip: bool = False,
        max_redirects: int = 7,
    ) -> HTTPFetchResult:
        current_url = start_url
        redirect_chain: list[str] = [start_url]
        used_doh_bypass = False
        last_ip: str | None = None
        client, using_proxy = self._pick_client()

        for hop in range(max_redirects + 1):
            parts = urlsplit(current_url)
            host = (parts.hostname or "").lower()
            if not host:
                return HTTPFetchResult(url=start_url, final_url=current_url, redirect_chain=redirect_chain, error="invalid_host")

            if has_dangerous_extension(current_url):
                return HTTPFetchResult(
                    url=start_url,
                    final_url=current_url,
                    status_code=200,
                    redirect_chain=redirect_chain,
                    content_type="application/octet-stream-blocked",
                    html=f"<a href='{current_url}'>Blocked dangerous file link</a>",
                )

            dns_info = initial_dns if (hop == 0 and initial_dns is not None) else await self.dns.resolve(host)
            if not using_proxy:
                # Strict Anti-SSRF verification before opening any socket
                valid_ips = [ip for ip in (dns_info.doh_ips or dns_info.local_ips) if is_public_ip(ip)]
                if not valid_ips:
                    return HTTPFetchResult(
                        url=start_url,
                        final_url=current_url,
                        redirect_chain=redirect_chain,
                        error=dns_info.block_reason or "no_public_ip",
                    )
                last_ip = valid_ips[0]

            await self.rate_limiter.acquire(host)

            try:
                use_bypass = (
                    not using_proxy
                    and bool(dns_info.doh_ips)
                    and (force_doh_ip or dns_info.isp_status == ISPStatus.BLOCKED_BY_ISP)
                )
                if use_bypass and self._bypass_client is not None:
                    target_ip = dns_info.doh_ips[0]
                    bypass_url = self._build_ip_url(parts, target_ip)
                    req_headers = dict(headers)
                    req_headers["Host"] = parts.netloc
                    extensions = {"sni_hostname": host.encode("ascii")} if parts.scheme == "https" else {}
                    used_doh_bypass = True
                    async with self._bypass_client.stream(
                        "GET", bypass_url, headers=req_headers, extensions=extensions
                    ) as resp:
                        outcome = await self._consume_response(resp, start_url, current_url, redirect_chain, last_ip, used_doh_bypass)
                else:
                    async with client.stream("GET", current_url, headers=headers) as resp:
                        outcome = await self._consume_response(resp, start_url, current_url, redirect_chain, last_ip, used_doh_bypass)
            except httpx.HTTPError as exc:
                # Retry HTTP fallback once if HTTPS failed on hop 0 and DoH had valid IP
                if hop == 0 and current_url.startswith("https://") and dns_info.doh_ips and not force_doh_ip and not using_proxy:
                    # Sometimes TLS fails due to ISP SNI reset or self-signed cert on gambling site
                    if self._bypass_client is not None:
                        try:
                            target_ip = dns_info.doh_ips[0]
                            bypass_url = self._build_ip_url(parts, target_ip)
                            req_headers = dict(headers)
                            req_headers["Host"] = parts.netloc
                            async with self._bypass_client.stream(
                                "GET",
                                bypass_url,
                                headers=req_headers,
                                extensions={"sni_hostname": host.encode("ascii")},
                            ) as resp:
                                outcome = await self._consume_response(
                                    resp, start_url, current_url, redirect_chain, target_ip, True
                                )
                                used_doh_bypass = True
                        except Exception as inner_exc:
                            return HTTPFetchResult(
                                url=start_url,
                                final_url=current_url,
                                redirect_chain=redirect_chain,
                                resolved_ip=last_ip,
                                error=f"http_error:{type(inner_exc).__name__}",
                            )
                    else:
                        return HTTPFetchResult(
                            url=start_url,
                            final_url=current_url,
                            redirect_chain=redirect_chain,
                            resolved_ip=last_ip,
                            error=f"http_error:{type(exc).__name__}",
                        )
                else:
                    return HTTPFetchResult(
                        url=start_url,
                        final_url=current_url,
                        redirect_chain=redirect_chain,
                        resolved_ip=last_ip,
                        error=f"http_error:{type(exc).__name__}",
                    )
            except Exception as exc:
                return HTTPFetchResult(
                    url=start_url,
                    final_url=current_url,
                    redirect_chain=redirect_chain,
                    resolved_ip=last_ip,
                    error=f"fetch_error:{type(exc).__name__}",
                )

            if isinstance(outcome, str):
                # Redirect target URL
                next_norm = normalize_url(urljoin(current_url, outcome))
                if not next_norm or next_norm in redirect_chain:
                    return HTTPFetchResult(
                        url=start_url,
                        final_url=current_url,
                        redirect_chain=redirect_chain,
                        resolved_ip=last_ip,
                        used_doh_bypass=used_doh_bypass,
                        error="redirect_loop_or_invalid",
                    )
                redirect_chain.append(next_norm)
                current_url = next_norm
                continue

            return outcome

        return HTTPFetchResult(
            url=start_url,
            final_url=current_url,
            redirect_chain=redirect_chain,
            resolved_ip=last_ip,
            used_doh_bypass=used_doh_bypass,
            error="max_redirects_exceeded",
        )

    async def _consume_response(
        self,
        resp: httpx.Response,
        start_url: str,
        current_url: str,
        redirect_chain: list[str],
        resolved_ip: str | None,
        used_doh_bypass: bool,
    ) -> HTTPFetchResult | str:
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location")
            if loc:
                return loc

        ctype = (resp.headers.get("content-type") or "").lower()
        # Refuse to pull large non-text binaries (e.g. APKs disguised without .apk extension)
        is_text_like = any(
            t in ctype for t in ("text/", "html", "xml", "json", "javascript", "xhtml")
        ) or not ctype

        chunks: list[bytes] = []
        total = 0
        if is_text_like:
            async for chunk in resp.aiter_bytes(chunk_size=16384):
                chunks.append(chunk)
                total += len(chunk)
                if total >= self.settings.max_html_bytes:
                    break

        raw_bytes = b"".join(chunks)
        html_text = raw_bytes.decode(resp.encoding or "utf-8", errors="replace") if raw_bytes else ""
        title = ""
        if html_text and ("<title" in html_text.lower()):
            try:
                t_node = HTMLParser(html_text[:80_000]).css_first("title")
                if t_node:
                    title = t_node.text(strip=True)[:300]
            except Exception:
                pass

        return HTTPFetchResult(
            url=start_url,
            final_url=current_url,
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            html=html_text,
            title=title,
            redirect_chain=list(redirect_chain),
            content_type=ctype,
            body_bytes_len=total,
            resolved_ip=resolved_ip,
            used_doh_bypass=used_doh_bypass,
        )

    async def fetch_sitemap_xml(self, base_url: str) -> str:
        """Safely fetch /sitemap.xml from a .go.id/.ac.id domain (bounded size)."""
        parts = urlsplit(base_url)
        sitemap_url = f"{parts.scheme}://{parts.netloc}/sitemap.xml"
        headers = {"User-Agent": DESKTOP_UA, "Accept": "application/xml,text/xml,*/*"}
        res = await self._fetch_single_persona(sitemap_url, headers, max_redirects=3)
        if res.error or res.status_code != 200:
            return ""
        return res.html

    async def fetch_tls_sans(self, host: str, ip: str | None = None) -> list[str]:
        """Connect over TLS (only for suspicious/verified findings) to extract SANs for cluster pivoting."""
        target = ip if (ip and is_public_ip(ip)) else host
        if not target:
            return []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        writer = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target, 443, ssl=ctx, server_hostname=host),
                timeout=4.5,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                return []
            der = ssl_obj.getpeercert(binary_form=True)
            if not der:
                return []
            return extract_domains_from_der_cert(der)
        except Exception:
            return []
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def fetch_favicon_hash(self, base_url: str) -> str | None:
        """Compute lightweight SHA-256 prefix of /favicon.ico for infrastructure clustering."""
        parts = urlsplit(base_url)
        fav_url = f"{parts.scheme}://{parts.netloc}/favicon.ico"
        host = (parts.hostname or "").lower()
        dns_info = await self.dns.resolve(host)
        client, using_proxy = self._pick_client()
        if not using_proxy:
            valid_ips = [ip for ip in (dns_info.doh_ips or dns_info.local_ips) if is_public_ip(ip)]
            if not valid_ips:
                return None
        try:
            async with client.stream("GET", fav_url, headers={"User-Agent": DESKTOP_UA}, timeout=5.0) as resp:
                if resp.status_code != 200:
                    return None
                buf = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=8192):
                    buf.extend(chunk)
                    if len(buf) > 131_072:
                        break
                if not buf:
                    return None
                return hashlib.sha256(bytes(buf)).hexdigest()[:16]
        except Exception:
            return None

    @staticmethod
    def _build_ip_url(parts, target_ip: str) -> str:
        port = parts.port
        host_fmt = f"[{target_ip}]" if ":" in target_ip else target_ip
        netloc = f"{host_fmt}:{port}" if port else host_fmt
        return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
