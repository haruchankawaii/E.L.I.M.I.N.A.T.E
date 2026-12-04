"""Passive Public OSINT Enricher & Fingerprinter (Hackathon 303 Compliant: Public Sources Only, Zero Exploitation).

Extracts strictly from public HTTP GET responses, TLS certificates, DoH DNS records, and public RDAP:
- Ad trails & trackers (GTM, GA4/UA, Google Ads AW, Google Site Verification, FB/Meta Pixel, TikTok Pixel, Yandex, affiliate codes)
- Payment rails & public operator channels (QRIS, DANA, OVO, GoPay, ID banks, pulsa, USDT, wa.me, t.me, LiveChat/Tawk/Crisp IDs)
- Theme / template fingerprint (white-label judol engine signature + normalized CSS/JS asset structure hash)
- Reproducible evidence hashes (full SHA-256 of HTML body & WebP screenshot)
- DNS NS/MX enumeration & public RDAP lookup (Registrar, ASN/Hosting, Abuse Contact emails)
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import ssl
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from patroli.discovery.ct_poller import extract_domains_from_der_cert
from patroli.security import extract_registered_domain, is_public_ip

# ---------------------------------------------------------------------------
# Known Shared CDN / Proxy IP CIDRs (excluded from shared-IP clustering to avoid false clusters!)
# ---------------------------------------------------------------------------
SHARED_CDN_CIDRS: tuple[ipaddress.IPv4Network, ...] = (
    # Cloudflare
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
    # Fastly
    ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("199.232.0.0/16"),
    # GitHub Pages / Vercel / Netlify common Anycast ranges
    ipaddress.ip_network("185.199.108.0/22"),
    ipaddress.ip_network("76.76.21.0/24"),
    ipaddress.ip_network("75.2.60.0/24"),
)


def is_shared_cdn_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        return False
    return any(addr in net for net in SHARED_CDN_CIDRS)


# ---------------------------------------------------------------------------
# Tracker / Ad-Trail Regex Patterns
# ---------------------------------------------------------------------------
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{4,10})\b")
_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{8,14})\b")
_UA_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")
_GADS_RE = re.compile(r"\b(AW-\d{8,12})\b")
_FBQ_INIT_RE = re.compile(r"fbq\s*\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]", re.IGNORECASE)
_FB_TR_RE = re.compile(r"facebook\.com/tr\?[^'\"\s>]*\bid=(\d{10,20})", re.IGNORECASE)
_TTQ_RE = re.compile(r"ttq\.load\s*\(\s*['\"]([A-Z0-9]{15,25})['\"]", re.IGNORECASE)
_YM_RE = re.compile(r"ym\s*\(\s*(\d{6,10})\s*,\s*['\"]init['\"]", re.IGNORECASE)
_HISTATS_RE = re.compile(r"histats\.com[^'\"\s>]*?(?:sid|id)[=/](\d{5,10})", re.IGNORECASE)
_CLARITY_RE = re.compile(r"clarity\.ms/tag/([a-z0-9]{8,14})", re.IGNORECASE)

_AD_NETWORK_DOMAINS: tuple[tuple[str, str], ...] = (
    ("popads.net", "popads"),
    ("propellerads.com", "propellerads"),
    ("exoclick.com", "exoclick"),
    ("adsterra.com", "adsterra"),
    ("mgid.com", "mgid"),
    ("juicyads.com", "juicyads"),
    ("clickadu.com", "clickadu"),
    ("hilltopads.net", "hilltopads"),
    ("trafficjunky.com", "trafficjunky"),
    ("googlesyndication.com", "google_adsense"),
    ("doubleclick.net", "google_doubleclick"),
    ("googletagmanager.com", "google_tag_manager"),
    ("connect.facebook.net", "meta_pixel_sdk"),
    ("analytics.tiktok.com", "tiktok_pixel_sdk"),
)

_AFFILIATE_PARAM_KEYS: frozenset[str] = frozenset(
    {"ref", "aff", "affid", "aff_id", "referral", "referral_code", "invite", "agent", "upline", "promo", "code"}
)

# ---------------------------------------------------------------------------
# Payment Rails & Public Contact Channel Patterns
# ---------------------------------------------------------------------------
_PAYMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("QRIS", re.compile(r"\bqris\b", re.IGNORECASE)),
    ("DANA", re.compile(r"\b(?:deposit|depo|bayar|via|e-?wallet|qris|pembayaran).{0,35}\bdana\b|\bdana\b.{0,25}\b(?:qris|ovo|gopay|linkaja|shopeepay|tanpa\s+potongan)\b", re.IGNORECASE)),
    ("OVO", re.compile(r"\bovo\b", re.IGNORECASE)),
    ("GoPay", re.compile(r"\bgopay\b|\bgo-?pay\b", re.IGNORECASE)),
    ("LinkAja", re.compile(r"\blinkaja\b", re.IGNORECASE)),
    ("ShopeePay", re.compile(r"\bshopeepay\b", re.IGNORECASE)),
    ("BCA", re.compile(r"\bbank\s+bca\b|\bbca\b(?=.{0,35}\b(?:bri|bni|mandiri|deposit|transfer|bank|wd)\b)", re.IGNORECASE)),
    ("BRI", re.compile(r"\bbank\s+bri\b|\bbri\b(?=.{0,35}\b(?:bca|bni|mandiri|deposit|transfer|bank|wd)\b)|\bbrimo\b", re.IGNORECASE)),
    ("Mandiri", re.compile(r"\bbank\s+mandiri\b|\b(?:bca|bri|bni).{0,35}\bmandiri\b|\bmandiri\b(?=.{0,35}\b(?:bca|bri|bni|deposit|transfer|bank|wd)\b)|\blivin\b", re.IGNORECASE)),
    ("BNI", re.compile(r"\bbank\s+bni\b|\b(?:bca|bri|mandiri).{0,35}\bbni\b|\bbni\b(?=.{0,35}\b(?:bca|bri|mandiri|deposit|transfer|bank|wd)\b)", re.IGNORECASE)),
    ("BSI", re.compile(r"\bbank\s+bsi\b|\bbsi\b(?=[^a-z]{0,25}(?:bca|bri|bni|mandiri|deposit))", re.IGNORECASE)),
    ("CIMB", re.compile(r"\bcimb\s*niaga\b|\bcimb\b", re.IGNORECASE)),
    ("SeaBank", re.compile(r"\bseabank\b", re.IGNORECASE)),
    ("Bank_Jago", re.compile(r"\bbank\s+jago\b", re.IGNORECASE)),
    ("Pulsa_Telkomsel", re.compile(r"\bpulsa\s+telkomsel\b|\bdeposit\s+pulsa\b", re.IGNORECASE)),
    ("Pulsa_XL_Axis", re.compile(r"\bpulsa\s+(?:xl|axis)\b", re.IGNORECASE)),
    ("Crypto_USDT", re.compile(r"\busdt\b|\btrc20\b|\bdeposit\s+crypto\b", re.IGNORECASE)),
)

_WA_RE = re.compile(
    r"(?:wa\.me/|api\.whatsapp\.com/send\?[^'\"\s>]*phone=)(\+?\d{9,15})",
    re.IGNORECASE,
)
_TG_RE = re.compile(
    r"(?:t\.me|telegram\.me)/([a-zA-Z][a-zA-Z0-9_]{3,32})(?:[/?#'\"\s<]|$)",
    re.IGNORECASE,
)
_TG_SKIP = frozenset({"share", "addstickers", "joinchat", "proxy", "socks", "iv", "s"})
_LC_DIRECT_RE = re.compile(r"(?:direct\.)?lc\.chat/(\d{5,12})", re.IGNORECASE)
_LC_LICENSE_RE = re.compile(r"livechatinc\.com[^'\"\s>]{0,80}(?:license|licence)[^\d]{0,10}(\d{5,12})", re.IGNORECASE)
_TAWK_RE = re.compile(r"embed\.tawk\.to/([a-f0-9]{20,30}/[a-z0-9]+)", re.IGNORECASE)
_CRISP_RE = re.compile(r"CRISP_WEBSITE_ID\s*=\s*['\"]([a-f0-9-]{36})['\"]", re.IGNORECASE)

# ---------------------------------------------------------------------------
# White-Label Slot/Judol Theme Engine Fingerprints
# ---------------------------------------------------------------------------
_THEME_ENGINE_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("NexusEngine", ("nexusengine", "nx-container", "nexus-slot", "nxs-", "nx-game")),
    ("Pay4D", ("pay4d", "pay4d-assets", "p4d-", "pay4d.net")),
    ("IDNPlay", ("idnplay", "idnpoker", "idnslot", "idnlive", "idn-game")),
    ("Infini88", ("infini88", "infinigaming", "infini-slot")),
    ("MPOPlay", ("mpoplay", "mpo-engine", "mpogaming", "mpo88")),
    ("PKVGames", ("pkvgames", "pkv-games", "serverpkv")),
    ("AMP_Judol_Landing", ("cdn.ampproject.org", "amp-boilerplate")),
    ("WordPress", ("/wp-content/", "/wp-includes/")),
    ("OJS_Academic", ("pkp_structure_page", "open journal systems", "/index.php/")),
)


@dataclass
class TLSCertInfo:
    cert_sha256: str | None = None
    issuer_cn: str | None = None
    not_before_utc: str | None = None
    not_after_utc: str | None = None
    sans: list[str] = field(default_factory=list)


@dataclass
class RDAPInfo:
    registrar: str | None = None
    registrar_abuse_email: str | None = None
    domain_created_utc: str | None = None
    asn_org: str | None = None
    hosting_abuse_email: str | None = None


@dataclass
class OSINTProfile:
    html_sha256: str = ""
    trackers: list[str] = field(default_factory=list)
    ad_trails: list[str] = field(default_factory=list)
    payment_rails: list[str] = field(default_factory=list)
    public_contacts: list[str] = field(default_factory=list)
    theme_engine: str | None = None
    theme_hash: str | None = None
    cert_sha256: str | None = None
    cert_issuer: str | None = None
    tls_sans: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    registrar: str | None = None
    registrar_abuse_email: str | None = None
    asn_org: str | None = None
    hosting_abuse_email: str | None = None


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_page_osint(url: str, html: str, headers: dict[str, str] | None = None) -> OSINTProfile:
    """Extract all passive OSINT fingerprints (trackers, ad trails, payment rails, contacts, theme) from public HTML."""
    raw = html or ""
    profile = OSINTProfile(html_sha256=sha256_text(raw) if raw else "")
    if not raw:
        return profile

    tree = HTMLParser(raw)
    trackers: list[str] = []
    ad_trails: list[str] = []
    contacts: list[str] = []
    seen_t: set[str] = set()
    seen_a: set[str] = set()
    seen_c: set[str] = set()

    def _add(target: list[str], seen: set[str], val: str) -> None:
        if val and val not in seen:
            seen.add(val)
            target.append(val)

    # 1. Meta tags: Google Site Verification, Facebook Domain Verification, Generator
    for meta in tree.css("meta"):
        name = (meta.attributes.get("name") or "").lower().strip()
        content = (meta.attributes.get("content") or "").strip()
        if not content:
            continue
        if name == "google-site-verification" and len(content) <= 100:
            _add(trackers, seen_t, f"gsc:{content}")
        elif name == "facebook-domain-verification" and len(content) <= 100:
            _add(trackers, seen_t, f"fb_verify:{content}")
        elif name == "yandex-verification" and len(content) <= 100:
            _add(trackers, seen_t, f"yandex_verify:{content}")

    # 2. Tracker IDs from HTML/JS
    snippet = raw[:400_000]
    for m in _GTM_RE.findall(snippet):
        _add(trackers, seen_t, f"gtm:{m}")
    for m in _GA4_RE.findall(snippet):
        _add(trackers, seen_t, f"ga4:{m}")
    for m in _UA_RE.findall(snippet):
        _add(trackers, seen_t, f"ua:{m}")
    for m in _GADS_RE.findall(snippet):
        _add(trackers, seen_t, f"gads:{m}")
        _add(ad_trails, seen_a, f"google_ads:{m}")
    for m in _FBQ_INIT_RE.findall(snippet) + _FB_TR_RE.findall(snippet):
        _add(trackers, seen_t, f"fb_pixel:{m}")
        _add(ad_trails, seen_a, f"meta_pixel:{m}")
    for m in _TTQ_RE.findall(snippet):
        _add(trackers, seen_t, f"tiktok_pixel:{m}")
        _add(ad_trails, seen_a, f"tiktok_pixel:{m}")
    for m in _YM_RE.findall(snippet):
        _add(trackers, seen_t, f"yandex_metrika:{m}")
    for m in _HISTATS_RE.findall(snippet):
        _add(trackers, seen_t, f"histats:{m}")
    for m in _CLARITY_RE.findall(snippet):
        _add(trackers, seen_t, f"clarity:{m}")

    # 3. Ad network script hosts & affiliate/referral trail extraction
    raw_lower = snippet.lower()
    for ad_dom, ad_label in _AD_NETWORK_DOMAINS:
        if ad_dom in raw_lower:
            _add(ad_trails, seen_a, f"ad_sdk:{ad_label}")

    # Check referral / affiliate query parameters in current URL and outbound links
    urls_to_check = [url]
    for a in tree.css("a"):
        href = (a.attributes.get("href") or "").strip()
        if href.startswith("http"):
            urls_to_check.append(href)
    for u in urls_to_check[:150]:
        q = urlsplit(u).query
        if not q:
            continue
        for k, v in parse_qsl(q):
            kl = k.lower()
            if kl in _AFFILIATE_PARAM_KEYS and v and len(v) <= 40:
                _add(ad_trails, seen_a, f"aff:{kl}={v}")

    # 4. Payment rails advertised on public page
    payments: list[str] = []
    for pay_label, pat in _PAYMENT_PATTERNS:
        if pat.search(snippet):
            payments.append(pay_label)

    # 5. Public operator contact / support channels (WhatsApp, Telegram, LiveChat, Tawk, Crisp)
    for num in _WA_RE.findall(snippet):
        digits = re.sub(r"[^0-9]", "", num)
        if 9 <= len(digits) <= 15:
            _add(contacts, seen_c, f"wa:{digits}")
    for handle in _TG_RE.findall(snippet):
        hl = handle.lower()
        if hl not in _TG_SKIP:
            _add(contacts, seen_c, f"tg:@{hl}")
    for lc_id in _LC_DIRECT_RE.findall(snippet) + _LC_LICENSE_RE.findall(snippet):
        _add(contacts, seen_c, f"livechat:{lc_id}")
    for tawk_id in _TAWK_RE.findall(snippet):
        _add(contacts, seen_c, f"tawk:{tawk_id}")
    for crisp_id in _CRISP_RE.findall(snippet):
        _add(contacts, seen_c, f"crisp:{crisp_id}")

    # 6. Theme / white-label engine fingerprint + normalized asset structure hash
    detected_engine: str | None = None
    for eng_name, markers in _THEME_ENGINE_SIGNATURES:
        if any(m in raw_lower for m in markers):
            detected_engine = eng_name
            break

    asset_tokens: list[str] = []
    base_reg = extract_registered_domain((urlsplit(url).hostname or "").lower())
    for tag in tree.css("script[src], link[rel='stylesheet'][href]"):
        src = (tag.attributes.get("src") or tag.attributes.get("href") or "").strip()
        if not src or src.startswith("data:"):
            continue
        sp = urlsplit(src)
        h = (sp.hostname or "").lower()
        path_norm = re.sub(r"\?.*$", "", sp.path or "").lower()
        if h and extract_registered_domain(h) == base_reg:
            asset_tokens.append(f"self:{path_norm}")
        elif h:
            asset_tokens.append(f"{h}:{path_norm}")
        elif path_norm:
            asset_tokens.append(f"rel:{path_norm}")

    theme_hash: str | None = None
    if len(asset_tokens) >= 2:
        canonical_assets = "|".join(sorted(set(asset_tokens))[:40])
        theme_hash = hashlib.sha256(canonical_assets.encode("utf-8")).hexdigest()[:16]

    profile.trackers = trackers[:25]
    profile.ad_trails = ad_trails[:25]
    profile.payment_rails = payments[:20]
    profile.public_contacts = contacts[:20]
    profile.theme_engine = detected_engine
    profile.theme_hash = theme_hash
    return profile


async def fetch_tls_cert_details(host: str, ip: str | None = None) -> TLSCertInfo:
    """Passively read public TLS certificate SHA-256 fingerprint, issuer, validity, and SANs."""
    target = ip if (ip and is_public_ip(ip)) else host
    if not target:
        return TLSCertInfo()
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
            return TLSCertInfo()
        der = ssl_obj.getpeercert(binary_form=True)
        if not der:
            return TLSCertInfo()
        cert = x509.load_der_x509_certificate(der)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        issuer_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        issuer_cn = str(issuer_attrs[0].value) if issuer_attrs else None
        sans = extract_domains_from_der_cert(der)
        return TLSCertInfo(
            cert_sha256=fp,
            issuer_cn=issuer_cn,
            not_before_utc=cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            not_after_utc=cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            sans=sans,
        )
    except Exception:
        return TLSCertInfo()
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class PassiveOSINTClient:
    """Cached public DNS (NS/MX via DoH) and public RDAP client (Registrar, ASN, Abuse Contacts)."""

    def __init__(self, doh_endpoint: str = "https://cloudflare-dns.com/dns-query") -> None:
        self.doh_endpoint = doh_endpoint
        self._client: httpx.AsyncClient | None = None
        self._rdap_domain_cache: OrderedDict[str, tuple[float, tuple[str | None, str | None, str | None]]] = OrderedDict()
        self._rdap_ip_cache: OrderedDict[str, tuple[float, tuple[str | None, str | None]]] = OrderedDict()
        self._dns_extra_cache: OrderedDict[str, tuple[float, tuple[list[str], list[str]]]] = OrderedDict()
        self._ttl = 3600.0
        self._max_cache = 20_000

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(7.0, connect=4.0),
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                headers={"User-Agent": "PatroliOSINT/0.3 (Passive-Public-RDAP)"},
                follow_redirects=True,
            )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def enumerate_ns_mx(self, registered_domain: str) -> tuple[list[str], list[str]]:
        dom = registered_domain.lower().strip().rstrip(".")
        if not dom:
            return [], []
        cached = self._dns_extra_cache.get(dom)
        if cached and (time.monotonic() - cached[0]) < self._ttl:
            return cached[1]
        if self._client is None:
            await self.start()
        assert self._client is not None

        async def _q(rtype: str) -> list[str]:
            try:
                r = await self._client.get(  # type: ignore[union-attr]
                    self.doh_endpoint,
                    params={"name": dom, "type": rtype},
                    headers={"Accept": "application/dns-json"},
                )
                if r.status_code != 200:
                    return []
                out: list[str] = []
                for ans in (r.json().get("Answer") or []):
                    val = str(ans.get("data", "")).strip().lower().rstrip(".")
                    if rtype == "MX" and " " in val:
                        val = val.split(" ", 1)[1].rstrip(".")
                    if val and val not in out:
                        out.append(val)
                return out[:6]
            except Exception:
                return []

        ns, mx = await asyncio.gather(_q("NS"), _q("MX"))
        self._put_cache(self._dns_extra_cache, dom, (ns, mx))
        return ns, mx

    async def lookup_rdap(self, registered_domain: str, ip: str | None = None) -> RDAPInfo:
        """Query public RFC 7480 RDAP registries for Registrar, Hosting/ASN, and Abuse Contact emails."""
        if self._client is None:
            await self.start()
        dom_res, ip_res = await asyncio.gather(
            self._lookup_rdap_domain(registered_domain),
            self._lookup_rdap_ip(ip) if (ip and is_public_ip(ip)) else asyncio.sleep(0, result=(None, None)),
        )
        registrar, reg_abuse, created = dom_res
        asn_org, host_abuse = ip_res
        return RDAPInfo(
            registrar=registrar,
            registrar_abuse_email=reg_abuse,
            domain_created_utc=created,
            asn_org=asn_org,
            hosting_abuse_email=host_abuse,
        )

    async def _lookup_rdap_domain(self, registered_domain: str) -> tuple[str | None, str | None, str | None]:
        dom = registered_domain.lower().strip().rstrip(".")
        if not dom:
            return None, None, None
        cached = self._rdap_domain_cache.get(dom)
        if cached and (time.monotonic() - cached[0]) < self._ttl:
            return cached[1]
        assert self._client is not None
        registrar: str | None = None
        abuse_email: str | None = None
        created: str | None = None
        try:
            resp = await self._client.get(f"https://rdap.org/domain/{dom}")
            if resp.status_code == 200:
                data = resp.json()
                for ev in data.get("events") or []:
                    if str(ev.get("eventAction", "")).lower() == "registration":
                        created = str(ev.get("eventDate", ""))[:30]
                        break
                registrar, abuse_email = _extract_rdap_entities(data.get("entities") or [])
        except Exception:
            pass
        val = (registrar, abuse_email, created)
        self._put_cache(self._rdap_domain_cache, dom, val)
        return val

    async def _lookup_rdap_ip(self, ip: str) -> tuple[str | None, str | None]:
        ip_c = ip.strip()
        cached = self._rdap_ip_cache.get(ip_c)
        if cached and (time.monotonic() - cached[0]) < self._ttl:
            return cached[1]
        assert self._client is not None
        org: str | None = None
        abuse_email: str | None = None
        try:
            resp = await self._client.get(f"https://rdap.org/ip/{ip_c}")
            if resp.status_code == 200:
                data = resp.json()
                org = data.get("name") or data.get("handle")
                ent_org, ent_abuse = _extract_rdap_entities(data.get("entities") or [])
                if ent_org and (not org or len(ent_org) > len(str(org))):
                    org = ent_org
                abuse_email = ent_abuse
        except Exception:
            pass
        val = (str(org)[:120] if org else None, abuse_email)
        self._put_cache(self._rdap_ip_cache, ip_c, val)
        return val

    def _put_cache(self, cache: OrderedDict, key: str, value: Any) -> None:
        cache[key] = (time.monotonic(), value)
        cache.move_to_end(key)
        while len(cache) > self._max_cache:
            cache.popitem(last=False)


def _extract_rdap_entities(entities: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """Recursively extract organization/registrar name and abuse email from RDAP vCardArray entities."""
    org_name: str | None = None
    abuse_email: str | None = None

    def _walk(ents: list[dict[str, Any]]) -> None:
        nonlocal org_name, abuse_email
        for ent in ents:
            roles = {str(r).lower() for r in (ent.get("roles") or [])}
            vcard = ent.get("vcardArray")
            fn_val = None
            email_val = None
            if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if not isinstance(item, list) or len(item) < 4:
                        continue
                    field_name = str(item[0]).lower()
                    if field_name == "fn" and isinstance(item[3], str) and item[3].strip():
                        fn_val = item[3].strip()
                    elif field_name == "email" and isinstance(item[3], str) and "@" in item[3]:
                        email_val = item[3].strip().lower()
            if fn_val and ("registrar" in roles or "registrant" in roles or not org_name):
                if "registrar" in roles or not org_name:
                    org_name = fn_val[:120]
            if email_val:
                if "abuse" in roles or "abuse" in email_val:
                    abuse_email = email_val[:140]
                elif abuse_email is None and "registrar" in roles:
                    abuse_email = email_val[:140]
            sub = ent.get("entities")
            if isinstance(sub, list):
                _walk(sub)

    _walk(entities)
    return org_name, abuse_email
