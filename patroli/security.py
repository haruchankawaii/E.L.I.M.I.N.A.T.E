"""Security guardrails, anti-SSRF validation, URL normalization, and allowlists."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import tldextract

# Offline-only TLD extractor (uses bundled Public Suffix List; never blocks on network fetch)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

GOV_EDU_ID_SUFFIXES: tuple[str, ...] = (
    ".go.id",
    ".ac.id",
    ".sch.id",
    ".mil.id",
    ".desa.id",
    ".or.id",
)

DANGEROUS_DOWNLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".apk",
        ".exe",
        ".msi",
        ".bat",
        ".cmd",
        ".ps1",
        ".scr",
        ".vbs",
        ".jar",
        ".zip",
        ".rar",
        ".7z",
        ".dmg",
        ".pkg",
        ".iso",
        ".img",
        ".deb",
        ".rpm",
        ".tar",
        ".gz",
        ".bin",
        ".dll",
        ".so",
    }
)

STATIC_ASSET_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".css",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
    }
)

# High-volume legitimate platforms we should NOT waste spider depth crawling
SKIP_SPIDER_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "google.co.id",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "youtube.com",
        "youtu.be",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "threads.net",
        "twitter.com",
        "x.com",
        "tiktok.com",
        "linkedin.com",
        "wikipedia.org",
        "wikimedia.org",
        "github.com",
        "githubusercontent.com",
        "gitlab.com",
        "microsoft.com",
        "live.com",
        "office.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "amazonaws.com",
        "cloudflare.com",
        "w3.org",
        "schema.org",
        "mozilla.org",
        "wordpress.org",
        "jquery.com",
        "jsdelivr.net",
        "cdnjs.cloudflare.com",
        "bootstrapcdn.com",
        "fontawesome.com",
        "gravatar.com",
        "whatsapp.com",
        "telegram.org",
        "discord.com",
        "reddit.com",
        "pinterest.com",
        "vimeo.com",
        "spotify.com",
        "play.google.com",
        "apps.apple.com",
    }
)

# Shortlink / bio-link aggregators commonly used to cloak/distribute judol & scam links
SHORTLINK_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.cx",
        "tinyurl.com",
        "s.id",
        "cutt.ly",
        "linktr.ee",
        "heylink.me",
        "lynk.id",
        "t.ly",
        "shorturl.at",
        "rebrand.ly",
        "rb.gy",
        "is.gd",
        "ow.ly",
        "tiny.cc",
        "bio.link",
        "beacons.ai",
        "taplink.cc",
        "campsite.bio",
        "msha.ke",
        "carrd.co",
        "solo.to",
        "direct.me",
        "shor.by",
        "urlis.net",
        "gg.gg",
        "v.gd",
        "clck.ru",
        "t.co",
    }
)

# Official Indonesian financial, fintech, courier, marketplace, and government domains
OFFICIAL_BRAND_ALLOWLIST: frozenset[str] = frozenset(
    {
        # Banks
        "bca.co.id",
        "klikbca.com",
        "bri.co.id",
        "bankmandiri.co.id",
        "bni.co.id",
        "bankbsi.co.id",
        "btn.co.id",
        "cimbniaga.co.id",
        "danamon.co.id",
        "ocbc.id",
        "ocbcnisp.com",
        "permatabank.com",
        "bankmega.com",
        "maybank.co.id",
        "panin.co.id",
        "btpn.com",
        "jenius.com",
        "jago.com",
        "seabank.co.id",
        "bankneo.co.id",
        "allobank.com",
        "bankbjb.co.id",
        "bankjatim.co.id",
        "bankjateng.co.id",
        "bankdki.co.id",
        # E-Wallets & Payments
        "dana.id",
        "ovo.id",
        "gopay.co.id",
        "gojek.com",
        "shopeepay.co.id",
        "linkaja.id",
        "doku.com",
        "xendit.co",
        "midtrans.com",
        "flip.id",
        "kredivo.id",
        "akulaku.com",
        # Marketplaces
        "shopee.co.id",
        "tokopedia.com",
        "bukalapak.com",
        "blibli.com",
        "lazada.co.id",
        "zalora.co.id",
        "traveloka.com",
        "tiket.com",
        # Logistics / Couriers
        "jne.co.id",
        "jet.co.id",
        "jntexpress.id",
        "posindonesia.co.id",
        "sicepat.com",
        "anteraja.id",
        "tiki.id",
        "wahana.com",
        "ninjaexpress.co",
        "lalamove.com",
        "lionparcel.com",
        # Telcos
        "telkomsel.com",
        "telkom.co.id",
        "indihome.co.id",
        "indosatooredoo.com",
        "ioh.co.id",
        "xl.co.id",
        "axis.co.id",
        "smartfren.com",
        # Key Government & Regulators
        "komdigi.go.id",
        "kominfo.go.id",
        "ojk.go.id",
        "bi.go.id",
        "pajak.go.id",
        "bpjs-kesehatan.go.id",
        "bpjsketenagakerjaan.go.id",
        "polri.go.id",
        "bssn.go.id",
        "kemkes.go.id",
        "kemdikbud.go.id",
        "kemenkeu.go.id",
        "imigrasi.go.id",
        "dukcapil.kemendagri.go.id",
        "aduankonten.id",
        "cekrekening.id",
        "lapor.go.id",
    }
)

# Verified mainstream Indonesian & international news/media domains (anti-false-positive)
TRUSTED_NEWS_DOMAINS: frozenset[str] = frozenset(
    {
        "detik.com",
        "kompas.com",
        "kompas.id",
        "kompas.tv",
        "tempo.co",
        "cnnindonesia.com",
        "cnbcindonesia.com",
        "liputan6.com",
        "tribunnews.com",
        "kumparan.com",
        "antaranews.com",
        "republika.co.id",
        "suara.com",
        "okezone.com",
        "sindonews.com",
        "merdeka.com",
        "viva.co.id",
        "katadata.co.id",
        "tirto.id",
        "narasi.tv",
        "idntimes.com",
        "bisnis.com",
        "kontan.co.id",
        "jawapos.com",
        "mediaindonesia.com",
        "metrotvnews.com",
        "tvonenews.com",
        "inews.id",
        "jpnn.com",
        "pikiran-rakyat.com",
        "beritasatu.com",
        "grid.id",
        "kapanlagi.com",
        "bola.net",
        "bbc.com",
        "reuters.com",
        "apnews.com",
        "theguardian.com",
        "nytimes.com",
    }
)

_TRACKING_PARAMS = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "mc_cid",
        "mc_eid",
    }
)

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly if ip_str is a globally routable public IP address (anti-SSRF)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def is_ip_literal(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    host_l = host.lower().rstrip(".")
    if host_l in {"localhost", "localhost.localdomain"}:
        return False
    if is_ip_literal(host_l):
        return is_public_ip(host_l.strip("[]"))
    try:
        ascii_host = host_l.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return bool(_HOST_RE.match(ascii_host))


def extract_registered_domain(host: str) -> str:
    """Return eTLD+1 registered domain (e.g. 'sub.slot88.co.id' -> 'slot88.co.id')."""
    if not host:
        return ""
    host_clean = host.lower().split(":")[0].rstrip(".")
    if is_ip_literal(host_clean):
        return host_clean
    ext = _TLD_EXTRACTOR(host_clean)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host_clean


def is_gov_or_edu_id(host: str) -> bool:
    host_l = host.lower().rstrip(".")
    return any(host_l.endswith(sfx) for sfx in GOV_EDU_ID_SUFFIXES)


def is_shortlink_domain(host: str) -> bool:
    reg = extract_registered_domain(host)
    return reg in SHORTLINK_DOMAINS or host.lower() in SHORTLINK_DOMAINS


def is_skip_spider_domain(host: str) -> bool:
    reg = extract_registered_domain(host)
    return reg in SKIP_SPIDER_DOMAINS


def is_official_brand_domain(host: str) -> bool:
    host_l = host.lower().rstrip(".")
    reg = extract_registered_domain(host_l)
    return host_l in OFFICIAL_BRAND_ALLOWLIST or reg in OFFICIAL_BRAND_ALLOWLIST


def is_trusted_news_domain(host: str) -> bool:
    reg = extract_registered_domain(host)
    return reg in TRUSTED_NEWS_DOMAINS


def has_dangerous_extension(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in DANGEROUS_DOWNLOAD_EXTENSIONS)


def has_static_asset_extension(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


def normalize_url(raw_url: str) -> str | None:
    """Normalize and validate an HTTP/HTTPS URL, rejecting private hosts and malformed strings."""
    if not raw_url:
        return None
    candidate = raw_url.strip()
    if len(candidate) > 2048:
        return None
    if "://" not in candidate:
        if candidate.startswith("//"):
            candidate = "https:" + candidate
        else:
            candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None

    host = (parts.hostname or "").lower().rstrip(".")
    if not is_valid_hostname(host):
        return None

    try:
        port = parts.port
    except ValueError:
        return None

    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host

    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    # Strip known marketing/tracking query params to improve dedup
    if parts.query:
        filtered_q = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k.lower() not in _TRACKING_PARAMS
        ]
        query = urlencode(filtered_q, doseq=True)
    else:
        query = ""

    return urlunsplit((scheme, netloc, path, query, ""))


def url_hash(normalized_url: str) -> str:
    return hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()


def belongs_to_partition(host_or_url: str, partition_index: int, partition_total: int) -> bool:
    """Deterministically assign a domain/URL to one worker partition so Local (0/2) and Colab (1/2) have 0% overlap."""
    if partition_total <= 1:
        return True
    raw = host_or_url.strip().lower()
    if "://" in raw:
        host = (urlsplit(raw).hostname or "").lower()
    else:
        host = raw.split("/")[0].split(":")[0].lstrip("*.").rstrip(".")
    reg = extract_registered_domain(host) or host
    digest = hashlib.sha256(reg.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:8], "big") % partition_total
    return bucket == partition_index


def parse_partition_spec(spec: str) -> tuple[int, int]:
    """Parse 'INDEX/TOTAL' partition string (e.g. '0/2' for Local, '1/2' for Colab)."""
    parts = spec.strip().split("/")
    if len(parts) != 2:
        raise ValueError(f"Format partition harus INDEX/TOTAL (contoh: 0/2 atau 1/2), diterima: {spec}")
    idx = int(parts[0])
    total = int(parts[1])
    if total < 1 or idx < 0 or idx >= total:
        raise ValueError(f"Nilai partition tidak valid ({idx}/{total}): harus 0 <= INDEX < TOTAL")
    return idx, total


def safe_filename_slug(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", text).strip("._-")
    return (slug[:max_len] or "item")
