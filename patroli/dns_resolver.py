"""Dual-DNS engine: DoH resolution for authentic content + Local ISP block comparison."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any

import httpx

from patroli.config import Settings
from patroli.models import DNSResolution, ISPStatus
from patroli.security import is_ip_literal, is_public_ip

# Known Indonesian ISP TrustPositif / Nawala / Mercusuar / Internet Positif sinkhole IPs
KNOWN_ID_BLOCK_IPS: frozenset[str] = frozenset(
    {
        "0.0.0.0",
        "127.0.0.1",
        "36.86.63.182",
        "36.86.63.185",
        "114.127.208.84",
        "118.97.115.30",
        "118.98.97.100",
        "180.131.146.7",
        "180.131.147.7",
        "202.3.218.138",
        "202.3.218.139",
        "203.130.196.155",
        "103.111.86.10",
        "103.155.26.28",
        "103.155.26.29",
        "118.98.97.101",
    }
)

ISP_BLOCK_HOST_MARKERS: tuple[str, ...] = (
    "internetpositif",
    "trustpositif",
    "lamanlabuh.aduankonten.id",
    "aduankonten.kominfo.go.id",
    "aduankonten.komdigi.go.id",
    "mercusuar.uzone.id",
    "uzone.id/block",
    "blockpage",
    "internetbaik.telkomsel",
    "safesearch.indosat",
    "nawala",
)

ISP_BLOCK_BODY_MARKERS: tuple[str, ...] = (
    "situs diblokir",
    "internet positif",
    "trust positif",
    "laman labuh",
    "undang-undang nomor 19 tahun 2016",
    "uu ite",
    "kementerian komunikasi dan informatika",
    "kementerian komunikasi dan digital",
    "situs ini tidak dapat diakses melalui jaringan",
    "aduankonten@kominfo.go.id",
    "aduankonten@mail.kominfo.go.id",
)


def is_isp_block_response(final_url: str, title: str, html_snippet: str) -> bool:
    """Detect whether an HTTP response is an Indonesian ISP TrustPositif/Nawala block page."""
    url_l = (final_url or "").lower()
    if any(marker in url_l for marker in ISP_BLOCK_HOST_MARKERS):
        return True
    combined = f"{title or ''} {(html_snippet or '')[:6000]}".lower()
    hits = sum(1 for marker in ISP_BLOCK_BODY_MARKERS if marker in combined)
    if hits >= 2:
        return True
    if ("internet positif" in combined or "trust positif" in combined) and (
        "diblokir" in combined or "blocked" in combined
    ):
        return True
    return False


class DualDNSResolver:
    """Resolves domains via DoH and local system DNS to detect ISP blocking and prevent SSRF."""

    def __init__(
        self,
        settings: Settings,
        cache_size: int = 50_000,
        cache_ttl_sec: float = 600.0,
    ) -> None:
        self.settings = settings
        self._cache_size = cache_size
        self._cache_ttl_sec = cache_ttl_sec
        self._cache: OrderedDict[str, tuple[float, DNSResolution]] = OrderedDict()
        self._client: httpx.AsyncClient | None = None
        self._endpoints = [settings.doh_endpoint, *settings.doh_fallback_endpoints]

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(6.0, connect=4.0),
                limits=httpx.Limits(max_connections=64, max_keepalive_connections=32),
                headers={"Accept": "application/dns-json"},
                http2=False,
            )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_cached(self, domain: str) -> DNSResolution | None:
        item = self._cache.get(domain)
        if item is None:
            return None
        ts, res = item
        if time.monotonic() - ts > self._cache_ttl_sec:
            self._cache.pop(domain, None)
            return None
        self._cache.move_to_end(domain)
        return res

    def _put_cached(self, domain: str, res: DNSResolution) -> None:
        self._cache[domain] = (time.monotonic(), res)
        self._cache.move_to_end(domain)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    async def _query_doh(self, domain: str) -> tuple[list[str], list[str]]:
        if self._client is None:
            await self.start()
        assert self._client is not None

        for endpoint in self._endpoints:
            try:
                resp = await self._client.get(
                    endpoint,
                    params={"name": domain, "type": "A"},
                    headers={"Accept": "application/dns-json"},
                )
                if resp.status_code != 200:
                    continue
                payload: dict[str, Any] = resp.json()
                answers = payload.get("Answer") or []
                ips: list[str] = []
                cnames: list[str] = []
                for ans in answers:
                    rec_type = ans.get("type")
                    data = str(ans.get("data", "")).strip().rstrip(".")
                    if rec_type == 1 and is_public_ip(data):
                        if data not in ips:
                            ips.append(data)
                    elif rec_type == 5 and data:
                        cnames.append(data.lower())
                return ips, cnames
            except Exception:
                continue
        return [], []

    async def _query_local(self, domain: str) -> list[str]:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(domain, None, type=0),
                timeout=3.5,
            )
        except Exception:
            return []
        ips: list[str] = []
        for info in infos:
            ip = info[4][0]
            if ip and ip not in ips:
                ips.append(ip)
        return ips

    @staticmethod
    def classify_isp_status(
        doh_ips: list[str],
        local_ips: list[str],
        cname_chain: list[str],
    ) -> tuple[ISPStatus, str | None]:
        # Check for sinkhole / block IPs or private hijack returned by local ISP DNS
        local_sinkholes = [
            ip for ip in local_ips if ip in KNOWN_ID_BLOCK_IPS or not is_public_ip(ip)
        ]
        if local_sinkholes and doh_ips:
            return ISPStatus.BLOCKED_BY_ISP, f"local_sinkhole_ip:{','.join(local_sinkholes[:2])}"

        if any(any(m in c for m in ISP_BLOCK_HOST_MARKERS) for c in cname_chain):
            return ISPStatus.BLOCKED_BY_ISP, "cname_block_marker"

        if doh_ips and not local_ips:
            return ISPStatus.BLOCKED_BY_ISP, "local_dns_nxdomain_vs_doh"

        if doh_ips:
            return ISPStatus.ACTIVE_UNBLOCKED, None

        if local_ips:
            if local_sinkholes:
                return ISPStatus.BLOCKED_BY_ISP, f"local_sinkhole_ip:{','.join(local_sinkholes[:2])}"
            return ISPStatus.ACTIVE_UNBLOCKED, None

        return ISPStatus.DNS_ERROR, "no_dns_records"

    async def resolve(self, domain: str) -> DNSResolution:
        domain_l = domain.lower().strip().rstrip(".")
        if is_ip_literal(domain_l):
            if is_public_ip(domain_l):
                return DNSResolution(
                    domain=domain_l,
                    doh_ips=[domain_l],
                    local_ips=[domain_l],
                    isp_status=ISPStatus.ACTIVE_UNBLOCKED,
                )
            return DNSResolution(
                domain=domain_l,
                isp_status=ISPStatus.DNS_ERROR,
                block_reason="non_public_ip_blocked",
            )

        cached = self._get_cached(domain_l)
        if cached is not None:
            return cached

        (doh_ips, cnames), local_ips = await asyncio.gather(
            self._query_doh(domain_l),
            self._query_local(domain_l),
        )
        isp_status, block_reason = self.classify_isp_status(doh_ips, local_ips, cnames)
        result = DNSResolution(
            domain=domain_l,
            doh_ips=doh_ips,
            local_ips=local_ips,
            cname_chain=cnames,
            isp_status=isp_status,
            block_reason=block_reason,
        )
        self._put_cached(domain_l, result)
        return result
