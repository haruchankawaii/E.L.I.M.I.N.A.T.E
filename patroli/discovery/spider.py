"""Web-Graph & Cluster Spidering: outbound links, shortlinks, TLS SAN pivoting, and safe .go.id/.ac.id sitemap checks."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from patroli.detector import JS_REDIRECT_RE, META_REFRESH_RE, prefilter_domain_for_ct
from patroli.models import CrawlTask
from patroli.security import (
    extract_registered_domain,
    has_dangerous_extension,
    has_static_asset_extension,
    is_gov_or_edu_id,
    is_official_brand_domain,
    is_shortlink_domain,
    is_skip_spider_domain,
    is_trusted_news_domain,
    normalize_url,
)

# Generic CDN / hosting SAN patterns that should NOT be pivoted into cluster crawling
_GENERIC_SHARED_SAN_SUFFIXES: tuple[str, ...] = (
    "cloudflaressl.com",
    "cloudflare.net",
    "cloudflare.com",
    "fastly.net",
    "akamaized.net",
    "akamaihd.net",
    "cloudfront.net",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "github.io",
    "azurewebsites.net",
    "appspot.com",
    "googleapis.com",
    "amazonaws.com",
    "secureserver.net",
    "hostinger.com",
    "cpanel.net",
)

_SUSPICIOUS_PATH_RE = re.compile(
    r"(slot|gacor|togel|maxwin|rtp|judi|judol|sbobet|poker|toto|daftar|deposit|link-?alternatif|brimo|danakaget|klaim|tarif|verifikasi|undian)",
    re.IGNORECASE,
)


def extract_spider_tasks(
    *,
    base_url: str,
    html: str,
    current_depth: int,
    max_depth: int,
    max_outbound: int,
    max_gov_internal: int,
    parent_is_suspicious: bool,
) -> list[CrawlTask]:
    """Extract safe bounded next-hop crawl tasks from an HTML page."""
    if not html or current_depth >= max_depth:
        return []

    parsed_base = urlsplit(base_url)
    base_host = (parsed_base.hostname or "").lower()
    base_reg = extract_registered_domain(base_host)
    base_is_gov = is_gov_or_edu_id(base_host)

    tree = HTMLParser(html)
    raw_candidates: list[tuple[int, str, str]] = []  # (priority, source, raw_url)

    # 1. Cross-domain AMP / Canonical links (very high value for .go.id/.ac.id judol injection)
    for link in tree.css("link"):
        rel = (link.attributes.get("rel") or "").lower()
        href = (link.attributes.get("href") or "").strip()
        if not href:
            continue
        if "amphtml" in rel or "canonical" in rel:
            abs_u = urljoin(base_url, href)
            h = (urlsplit(abs_u).hostname or "").lower()
            if h and extract_registered_domain(h) != base_reg:
                raw_candidates.append((5, "spider_hijack_link", abs_u))

    # 2. Meta-refresh & JS redirects
    for meta in tree.css("meta"):
        if (meta.attributes.get("http-equiv") or "").lower() == "refresh":
            m = META_REFRESH_RE.search(meta.attributes.get("content") or "")
            if m:
                raw_candidates.append((6, "spider_meta_refresh", urljoin(base_url, m.group(1))))

    for m in JS_REDIRECT_RE.findall(html[:150_000]):
        raw_candidates.append((6, "spider_js_redirect", m))

    # 3. External iframes (commonly used for embedded gambling/phishing frames)
    for iframe in tree.css("iframe"):
        src = (iframe.attributes.get("src") or "").strip()
        if src:
            abs_u = urljoin(base_url, src)
            h = (urlsplit(abs_u).hostname or "").lower()
            if h and extract_registered_domain(h) != base_reg:
                raw_candidates.append((12, "spider_iframe", abs_u))

    # 4. Anchor links
    internal_gov_links: list[tuple[int, str]] = []
    outbound_links: list[tuple[int, str, str]] = []

    for a in tree.css("a"):
        href = (a.attributes.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        abs_u = urljoin(base_url, href)
        norm = normalize_url(abs_u)
        if not norm:
            continue
        if has_static_asset_extension(norm) or has_dangerous_extension(norm):
            continue

        h = (urlsplit(norm).hostname or "").lower()
        reg = extract_registered_domain(h)
        if not h or is_skip_spider_domain(h) or is_trusted_news_domain(h):
            continue
        if is_official_brand_domain(h) and not is_gov_or_edu_id(h):
            continue

        a_text = a.text(strip=True)[:120]
        is_same_reg = reg == base_reg
        path_suspicious = bool(_SUSPICIOUS_PATH_RE.search(norm) or _SUSPICIOUS_PATH_RE.search(a_text))

        if is_same_reg:
            # For .go.id/.ac.id: check bounded internal links (prioritizing suspicious injected slugs)
            # For regular judol/scam domains: skip internal /daftar /login subpages so CSV batches stay unique per domain!
            if base_is_gov:
                prio = 10 if path_suspicious else 40
                internal_gov_links.append((prio, norm))
        else:
            # External outbound link
            if is_shortlink_domain(h):
                if parent_is_suspicious or path_suspicious:
                    outbound_links.append((9, "spider_shortlink", norm))
            elif parent_is_suspicious:
                prio = 11 if (path_suspicious or prefilter_domain_for_ct(h).should_crawl) else 22
                outbound_links.append((prio, "spider_outbound", norm))
            elif base_is_gov and (path_suspicious or prefilter_domain_for_ct(h).should_crawl):
                # Outbound link from .go.id/.ac.id to suspicious gambling/scam domain!
                outbound_links.append((8, "spider_gov_outbound_suspect", norm))

    tasks: list[CrawlTask] = []
    seen_norm: set[str] = {base_url}

    for prio, src, raw_u in raw_candidates:
        norm = normalize_url(raw_u)
        if not norm or norm in seen_norm or has_dangerous_extension(norm) or has_static_asset_extension(norm):
            continue
        h = (urlsplit(norm).hostname or "").lower()
        if is_skip_spider_domain(h) or is_trusted_news_domain(h):
            continue
        seen_norm.add(norm)
        tasks.append(
            CrawlTask(
                priority=prio,
                url=norm,
                source=src,
                depth=current_depth + 1,
                parent_url=base_url,
            )
        )

    # Bounded internal .go.id/.ac.id links (Safe Bounded Patrol guardrail)
    internal_gov_links.sort(key=lambda x: x[0])
    gov_added = 0
    for prio, norm in internal_gov_links:
        if gov_added >= max_gov_internal:
            break
        if norm in seen_norm:
            continue
        seen_norm.add(norm)
        gov_added += 1
        tasks.append(
            CrawlTask(
                priority=prio,
                url=norm,
                source="spider_gov_internal",
                depth=current_depth + 1,
                parent_url=base_url,
            )
        )

    # Bounded outbound links
    outbound_links.sort(key=lambda x: x[0])
    out_added = 0
    for prio, src, norm in outbound_links:
        if out_added >= max_outbound:
            break
        if norm in seen_norm:
            continue
        seen_norm.add(norm)
        out_added += 1
        tasks.append(
            CrawlTask(
                priority=prio,
                url=norm,
                source=src,
                depth=current_depth + 1,
                parent_url=base_url,
            )
        )

    return tasks


def extract_sitemap_tasks(
    *,
    base_url: str,
    sitemap_xml: str,
    max_links: int = 15,
    current_depth: int = 0,
) -> list[CrawlTask]:
    """Parse sitemap.xml from a .go.id/.ac.id domain, prioritizing suspicious injected URLs."""
    if not sitemap_xml:
        return []
    locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", sitemap_xml[:500_000], flags=re.IGNORECASE)
    if not locs:
        return []

    base_reg = extract_registered_domain((urlsplit(base_url).hostname or "").lower())
    scored: list[tuple[int, str]] = []
    seen: set[str] = set()
    for raw in locs:
        norm = normalize_url(raw)
        if not norm or norm in seen or has_static_asset_extension(norm) or has_dangerous_extension(norm):
            continue
        h = (urlsplit(norm).hostname or "").lower()
        if extract_registered_domain(h) != base_reg:
            continue
        seen.add(norm)
        if _SUSPICIOUS_PATH_RE.search(norm):
            scored.append((7, norm))
        else:
            scored.append((45, norm))

    scored.sort(key=lambda x: x[0])
    return [
        CrawlTask(
            priority=prio,
            url=u,
            source="gov_sitemap",
            depth=current_depth + 1,
            parent_url=base_url,
        )
        for prio, u in scored[:max_links]
    ]


def extract_tls_san_pivot_tasks(
    *,
    source_url: str,
    tls_sans: list[str],
    current_depth: int,
    max_pivots: int = 40,
) -> list[CrawlTask]:
    """Pivot from a confirmed/suspicious site's TLS Subject Alternative Names to sibling clone domains."""
    if not tls_sans or len(tls_sans) > 100:
        # Huge shared CDN certs (>100 SANs) usually host unrelated tenants — skip to avoid noise
        return []

    source_host = (urlsplit(source_url).hostname or "").lower()
    tasks: list[CrawlTask] = []
    seen: set[str] = {source_host}

    for raw_san in tls_sans:
        san = raw_san.strip().lower().lstrip("*.").rstrip(".")
        if not san or san in seen or "." not in san:
            continue
        if any(san.endswith(sfx) for sfx in _GENERIC_SHARED_SAN_SUFFIXES):
            continue
        if is_skip_spider_domain(san) or is_official_brand_domain(san) or is_trusted_news_domain(san):
            continue
        norm = normalize_url(f"https://{san}/")
        if not norm:
            continue
        seen.add(san)
        tasks.append(
            CrawlTask(
                priority=9,
                url=norm,
                source="tls_san_pivot",
                depth=current_depth,
                parent_url=source_url,
            )
        )
        if len(tasks) >= max_pivots:
            break

    return tasks
