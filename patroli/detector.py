"""Offline-first Strict Multi-Signal Detection Engine for Judol, .go.id/.ac.id Hijacks, and ID Scams."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from patroli.models import Category, DetectionResult, DetectionSignal, Verdict, VisionResult
from patroli.security import (
    DANGEROUS_DOWNLOAD_EXTENSIONS,
    extract_registered_domain,
    is_gov_or_edu_id,
    is_official_brand_domain,
    is_shortlink_domain,
    is_trusted_news_domain,
)

# ---------------------------------------------------------------------------
# Curated Domain Pre-Filter & Detection Lexicons (Indonesian Context)
# ---------------------------------------------------------------------------

RISKY_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "site",
        "online",
        "top",
        "vip",
        "club",
        "live",
        "fun",
        "icu",
        "pro",
        "store",
        "shop",
        "cc",
        "pw",
        "buzz",
        "cfd",
        "sbs",
        "click",
        "link",
        "work",
        "monster",
        "quest",
        "cyou",
        "lat",
        "my.id",
        "biz.id",
        "web.id",
        "id",
    }
)

# Free PaaS / static hosting suffixes heavily abused for Indonesian judol & phishing landing pages
PAAS_HOSTING_SUFFIXES: frozenset[str] = frozenset(
    {
        "pages.dev",
        "workers.dev",
        "vercel.app",
        "netlify.app",
        "web.app",
        "firebaseapp.com",
        "blogspot.com",
        "github.io",
        "onrender.com",
        "surge.sh",
        "webflow.io",
        "wixsite.com",
        "carrd.co",
        "heylink.me",
        "linktr.ee",
        "site123.me",
        "myshopify.com",
    }
)

# High-precision gambling tokens for fast CT Log domain pre-filtering
CT_JUDOL_STRONG_TOKENS: tuple[str, ...] = (
    "slotgacor",
    "gacor",
    "maxwin",
    "rtpslot",
    "rtplive",
    "togel",
    "toto4d",
    "togel4d",
    "bandartogel",
    "situsjudi",
    "judionline",
    "judol",
    "slot77",
    "slot88",
    "slot99",
    "slot138",
    "slot168",
    "slot188",
    "slot303",
    "slot365",
    "slot777",
    "slot888",
    "slot5000",
    "sbobet",
    "pragmatic88",
    "pragmatic138",
    "pgsoft",
    "idnpoker",
    "idnslot",
    "dominoqq",
    "pkvgames",
    "sabungayam",
    "sv388",
    "mahjongways",
    "mahjong88",
    "olympus88",
    "olympus138",
    "zeus88",
    "zeus138",
    "kakekzeus",
    "scatter77",
    "scatter88",
    "joker123",
    "joker388",
    "depositpulsa",
    "linkalternatif",
    "slotonline",
    "agenslot",
    "bandarslot",
    "rajagacor",
    "raja77",
    "raja88",
    "raja99",
    "raja138",
    "dewaslot",
    "dewa77",
    "dewa88",
    "dewa99",
    "dewa138",
    "hokislot",
    "hoki77",
    "hoki88",
    "hoki99",
    "hoki138",
    "cuanslot",
    "cuan77",
    "cuan88",
    "cuan99",
    "cuan138",
    "sultan77",
    "sultan88",
    "sultan33",
    "garuda88",
    "garuda99",
    "garuda138",
    "nusantara88",
    "bintang4d",
    "bintang88",
    "megaslot",
    "mega88",
    "mega188",
    "mega303",
    "boslot",
    "mpo77",
    "mpo88",
    "mpo99",
    "mpo188",
    "mpo303",
    "mpo777",
    "mpo888",
    "pay4d",
    "infini88",
    "nexus88",
    "indo4d",
    "macau4d",
    "sdy4d",
    "sgp4d",
    "hk4d",
    "toto77",
    "toto88",
    "toto99",
    "toto168",
    "bet88",
    "indobet",
    "idnbet",
    "sbo88",
    "casino88",
    "bola88",
    "parlay88",
    "qq88",
    "qq188",
    "qq288",
    "jp88",
    "jp138",
    "jp188",
    "win88",
    "win138",
    "win188",
    "gacor77",
    "gacor88",
    "gacor99",
    "gacor138",
    "gacor303",
    "gacor777",
    "maxwin88",
    "maxwin138",
    "rtp88",
    "rtp99",
    "rtp138",
    "rtp303",
)

CT_JUDOL_COMPONENT_A: tuple[str, ...] = (
    "slot",
    "toto",
    "togel",
    "judi",
    "poker",
    "casino",
    "domino",
    "parlay",
    "bola",
    "gacor",
    "maxwin",
    "zeus",
    "olympus",
    "mahjong",
    "scatter",
    "rtp",
    "jackpot",
    "sabung",
    "sbobet",
    "baccarat",
    "pkv",
)

CT_JUDOL_COMPONENT_B: tuple[str, ...] = (
    "88",
    "77",
    "777",
    "99",
    "138",
    "188",
    "288",
    "303",
    "365",
    "388",
    "4d",
    "123",
    "indo",
    "idn",
    "asia",
    "raja",
    "dewa",
    "hoki",
    "cuan",
    "win",
    "vip",
    "max",
    "play",
    "bos",
    "master",
    "agen",
    "bandar",
    "situs",
    "link",
    "resmi",
    "login",
    "daftar",
    "alternatif",
)

_BET_FALSE_POSITIVE_RE = re.compile(
    r"(beta|better|between|alphabet|diabetes|tibet|elizabeth|sorbet|sherbet|gibbet|corbet|abet|albet)",
    re.IGNORECASE,
)
_BET_GAMBLING_RE = re.compile(
    r"(?:^|[0-9\-_])(?:bet(?:88|77|99|188|288|303|365|388|4d|123|indo|idn|asia|vip|win|slot|bola|togel|pro|live|club|max|king|raja|dewa|hoki|bos)|(?:indo|idn|sbo|raja|dewa|hoki|bola|slot|max|win|vip|bos|agen|bandar|88|77|99|365|188|303)bet)(?:$|[0-9\-_])",
    re.IGNORECASE,
)

# Indonesian brands frequently impersonated in phishing / APK scams
ID_TARGET_BRANDS: dict[str, tuple[str, ...]] = {
    "bca": ("bca", "klikbca", "mybca", "bcadigital", "blu-bca"),
    "bri": ("bri", "brimo", "bankbri", "briceria", "brilink", "ib-bri"),
    "mandiri": ("mandiri", "livin", "livinmandiri", "bankmandiri"),
    "bni": ("bni", "wondr", "bnimobile", "bankbni"),
    "bsi": ("bsi", "bsimobile", "byond", "bankbsi"),
    "dana": ("dana", "danakaget", "danaindonesia", "dompetdana"),
    "ovo": ("ovo", "ovocash"),
    "gopay": ("gopay", "gojek"),
    "shopee": ("shopee", "shopeepay", "spaylater", "spinjam"),
    "tokopedia": ("tokopedia",),
    "jne": ("jne", "myjne"),
    "jnt": ("jnt", "jntexpress"),
    "pos": ("posindonesia", "pospay", "posaja"),
    "bpjs": ("bpjs", "bpjskesehatan", "bpjstk", "jmo"),
    "pajak": ("djp", "djponline", "coretax", "pajak"),
    "telkomsel": ("telkomsel", "mytelkomsel"),
    "ojk": ("ojk", "slikojk"),
    "pegadaian": ("pegadaian",),
    "kredivo": ("kredivo", "akulaku"),
}

PHISHING_LURE_DOMAIN_TOKENS: tuple[str, ...] = (
    "verif",
    "verify",
    "verifikasi",
    "klaim",
    "claim",
    "kaget",
    "tarif",
    "biaya",
    "perubahan",
    "update",
    "pembaruan",
    "aktivasi",
    "bantuan",
    "bansos",
    "hadiah",
    "undian",
    "kupon",
    "gebyar",
    "festival",
    "blokir",
    "terblokir",
    "suspend",
    "restore",
    "login",
    "masuk",
    "akun",
    "resmi",
    "layanan",
    "bantuan",
    "cs",
    "helpdesk",
    "kurir",
    "paket",
    "resi",
    "undangan",
    "tilang",
    "etilang",
    "apk",
    "pinjol",
    "cair",
    "promo",
    "daftar",
    "formulir",
    "form",
    "konfirmasi",
    "otp",
)

# ---------------------------------------------------------------------------
# Content Scoring Lexicons
# ---------------------------------------------------------------------------

JUDOL_STRONG_PHRASES: tuple[tuple[str, int], ...] = (
    ("slot gacor", 28),
    ("gacor hari ini", 25),
    ("gacor maxwin", 28),
    ("rtp live", 24),
    ("rtp slot", 24),
    ("bocoran rtp", 24),
    ("pola gacor", 24),
    ("situs slot", 22),
    ("agen slot", 22),
    ("bandar slot", 22),
    ("link slot", 22),
    ("daftar slot", 22),
    ("judi online", 18),
    ("situs judi", 24),
    ("agen judi", 24),
    ("bandar togel", 26),
    ("togel online", 24),
    ("togel hongkong", 24),
    ("togel singapore", 24),
    ("togel sydney", 24),
    ("toto macau", 22),
    ("data hk", 14),
    ("keluaran hk", 18),
    ("keluaran sgp", 18),
    ("keluaran sdy", 18),
    ("prediksi togel", 22),
    ("sabung ayam online", 24),
    ("sv388", 22),
    ("judi bola", 22),
    ("mix parlay", 18),
    ("sbobet", 22),
    ("idn poker", 24),
    ("pkv games", 24),
    ("dominoqq", 22),
    ("bandarqq", 24),
    ("deposit pulsa tanpa potongan", 26),
    ("deposit dana", 16),
    ("deposit qris", 16),
    ("minimal deposit", 18),
    ("bonus new member", 20),
    ("bonus rollingan", 22),
    ("bonus cashback", 14),
    ("turnover", 12),
    ("withdraw cepat", 20),
    ("wd cepat", 18),
    ("link alternatif", 14),
    ("scatter hitam", 24),
    ("maxwin", 18),
    ("gates of olympus", 16),
    ("starlight princess", 16),
    ("mahjong ways", 18),
    ("spaceman", 10),
    ("pragmatic play", 18),
    ("pg soft", 18),
    ("habanero", 12),
    ("spadegaming", 18),
    ("joker123", 22),
    ("microgaming", 12),
    ("idn slot", 24),
    ("slot88", 22),
    ("slot777", 22),
    ("gampang menang", 16),
    ("anti rungkad", 22),
    ("rungkad", 16),
    ("jp paus", 20),
    ("jackpot terbesar", 18),
    ("live casino", 18),
    ("baccarat", 12),
    ("roulette", 10),
)

SCAM_PHISHING_PHRASES: tuple[tuple[str, int], ...] = (
    ("perubahan tarif transaksi", 30),
    ("tarif transaksi baru", 28),
    ("konfirmasi tarif", 24),
    ("klaim dana kaget", 30),
    ("dana kaget hari ini", 28),
    ("ambil saldo dana", 26),
    ("akun anda terblokir", 26),
    ("rekening anda diblokir", 28),
    ("verifikasi akun segera", 24),
    ("masukkan kode otp", 26),
    ("masukkan pin", 22),
    ("pin atm", 24),
    ("pin m-banking", 26),
    ("pin brimo", 28),
    ("user id brimo", 28),
    ("kata sandi brimo", 28),
    ("kode akses m-bca", 28),
    ("pin m-bca", 28),
    ("nomor kartu debit", 24),
    ("masa berlaku kartu", 22),
    ("kode cvv", 24),
    ("undian gebyar", 22),
    ("gebyar undian", 22),
    ("kupon undian", 20),
    ("pemenang undian", 20),
    ("hadiah mobil", 16),
    ("paket anda tertahan", 26),
    ("cek foto paket", 24),
    ("unduh aplikasi resi", 26),
    ("install aplikasi", 16),
    ("undangan pernikahan", 12),
    ("surat tilang", 16),
    ("bansos cair", 20),
    ("daftar bansos", 18),
    ("investasi profit pasti", 26),
    ("profit harian", 20),
    ("titip dana", 22),
    ("cair dalam 5 menit", 18),
    ("pinjaman tanpa ktp", 22),
    ("aktivasi kartu kredit", 20),
    ("pembaruan data nasabah", 24),
    ("formulir konfirmasi", 16),
)

NEWS_AND_EDU_MARKERS: tuple[str, ...] = (
    "bareskrim",
    "polda metro",
    "polri",
    "mabesp",
    "ditangkap polisi",
    "tersangka kasus",
    "diblokir kominfo",
    "diblokir komdigi",
    "pemberantasan judi online",
    "satgas judi online",
    "satgas pasti",
    "waspada penipuan",
    "waspada modus",
    "hati-hati penipuan",
    "tips menghindari penipuan",
    "cara melaporkan",
    "artikel ini telah tayang",
    "baca juga:",
    "tim redaksi",
    "wartawan",
    "jurnalis",
    "kantor berita",
    "kompas.com",
    "detik.com",
    "tempo.co",
    "cnn indonesia",
    "cnbc indonesia",
    "penelitian ini",
    "abstrak",
    "daftar pustaka",
    "skripsi",
    "jurnal ilmiah",
    "undang-undang ite",
    "pasal 27 ayat",
)

PARKED_DOMAIN_MARKERS: tuple[str, ...] = (
    "domain is for sale",
    "buy this domain",
    "this domain may be for sale",
    "domain name is for sale",
    "inquire about this domain",
    "sedoparking",
    "parkingcrew",
    "bodis.com",
    "hugedomains",
    "afternic",
    "dan.com",
    "godaddy.com/domainsearch",
    "related searches",
    "sponsored listings",
    "courtesy of",
    "welcome to nginx",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "test page for the http server",
    "cgi-sys/defaultwebpage.cgi",
    "account suspended",
    "this account has been suspended",
    "website coming soon",
    "domain parked",
    "future home of something quite cool",
    "index of /",
)

JUDOL_DOM_ACTION_RE = re.compile(
    r"\b(daftar|register|login|masuk|deposit|withdraw|wd|live\s*chat|livechat|rtp|link\s*alternatif|promosi|bonus)\b",
    re.IGNORECASE,
)

SENSITIVE_INPUT_RE = re.compile(
    r"(pin|otp|cvv|cvc|password|passwd|sandi|kartu|card_?num|rekening|norek|saldo|ktp|nik|mother|ibu_kandung|user_?id|brimo|mbca|livin)",
    re.IGNORECASE,
)

JS_REDIRECT_RE = re.compile(
    r"(?:window\.location|document\.location|location\.href|location\.replace|top\.location)\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
    re.IGNORECASE,
)

META_REFRESH_RE = re.compile(
    r"url\s*=\s*['\"]?(https?://[^'\"\s>]+)",
    re.IGNORECASE,
)


@dataclass
class DomainPreFilterResult:
    should_crawl: bool
    priority: int
    reason: str
    is_gov_target: bool = False


def prefilter_domain_for_ct(domain: str) -> DomainPreFilterResult:
    """Ultra-fast in-memory pre-filter for raw CT log hostnames (microseconds per domain)."""
    host = domain.lower().strip().lstrip("*.").rstrip(".")
    if not host or "." not in host or len(host) > 120:
        return DomainPreFilterResult(False, 99, "invalid")

    reg = extract_registered_domain(host)
    if is_trusted_news_domain(host):
        return DomainPreFilterResult(False, 99, "trusted_news")

    # 1. Indonesian government/education domains -> check for deface/sisipan judol!
    if is_gov_or_edu_id(host):
        return DomainPreFilterResult(True, 35, "gov_edu_id_monitor", is_gov_target=True)

    # Skip official brands (no false alarms)
    if is_official_brand_domain(host):
        return DomainPreFilterResult(False, 99, "official_allowlist")

    # Evaluate compound patterns on the registered domain stem, OR on the subdomain stem for free PaaS hosts
    # (e.g., 'raja-slot-77.pages.dev', 'brimo-tarif-baru.vercel.app') while ignoring generic foreign sub-labels like 'beta.'
    is_paas_host = reg in PAAS_HOSTING_SUFFIXES and host != reg
    if is_paas_host:
        target_stem = host[: -(len(reg) + 1)]
    else:
        target_stem = reg.split(".", 1)[0] if "." in reg else reg

    full_label_part = host.rsplit(".", 1)[0]
    reg_compact = re.sub(r"[^a-z0-9]", "", target_stem)
    full_compact = re.sub(r"[^a-z0-9]", "", full_label_part)
    suffix = reg.split(".", 1)[1] if "." in reg else ""

    # 2. Direct strong judol domain tokens (anywhere in hostname)
    for tok in CT_JUDOL_STRONG_TOKENS:
        if tok in full_compact:
            return DomainPreFilterResult(True, 10, f"ct_judol_strong:{tok}")

    # 2b. Explicit gambling 'bet' patterns (strictly excluding 'beta', 'better', 'alphabet', etc.)
    if not _BET_FALSE_POSITIVE_RE.search(target_stem) and _BET_GAMBLING_RE.search(target_stem):
        return DomainPreFilterResult(True, 14, "ct_judol_bet_pattern")

    # 3. Compound judol domain patterns on target stem (requires distinct Component A + B, risky TLD, or PaaS host)
    matched_a = [tok for tok in CT_JUDOL_COMPONENT_A if tok in reg_compact]
    if matched_a:
        matched_b = [tok for tok in CT_JUDOL_COMPONENT_B if tok in reg_compact and tok not in matched_a]
        if matched_b or suffix in RISKY_TLDS or is_paas_host:
            return DomainPreFilterResult(True, 15, f"ct_judol_compound:{matched_a[0]}")

    # 4. Indonesian Brand Impersonation / Phishing Lure on non-official domain
    matched_brand = _detect_impersonated_brand_in_host(host, full_compact)
    if matched_brand:
        has_lure = any(lure in full_compact for lure in PHISHING_LURE_DOMAIN_TOKENS)
        if has_lure or suffix in RISKY_TLDS or is_paas_host or "-" in target_stem:
            return DomainPreFilterResult(True, 12, f"ct_brand_impersonation:{matched_brand}")

    # 5. Pure phishing lure combos in Indonesian (e.g., undian-gebyar-hadiah.site, cek-paket-kurir.xyz)
    lure_hits = sum(1 for lure in PHISHING_LURE_DOMAIN_TOKENS if len(lure) >= 4 and lure in reg_compact)
    if lure_hits >= 2 and (suffix in RISKY_TLDS or is_paas_host or suffix == "id" or "indo" in reg_compact):
        return DomainPreFilterResult(True, 20, "ct_id_lure_combo")

    return DomainPreFilterResult(False, 99, "no_match")


_EXACT_TOKEN_BRAND_ALIASES: frozenset[str] = frozenset(
    {
        "bca",
        "bri",
        "bni",
        "bsi",
        "ovo",
        "jne",
        "jnt",
        "pos",
        "ojk",
        "djp",
        "bpjs",
        "jmo",
        "dana",
        "livin",
        "wondr",
        "byond",
        "pajak",
    }
)


def _detect_impersonated_brand_in_host(host: str, compact_label: str) -> str | None:
    if is_official_brand_domain(host):
        return None
    # Split host tokens on dots, hyphens, underscores, and digits to prevent substring accidents
    # like 'bri' in 'bridge', 'livin' in 'living', or 'dana' in 'bandana'.
    tokens = [t for t in re.split(r"[.\-_0-9]+", host.rsplit(".", 1)[0]) if t]
    token_set = set(tokens)
    for brand, aliases in ID_TARGET_BRANDS.items():
        for alias in aliases:
            if len(alias) <= 3 or alias in _EXACT_TOKEN_BRAND_ALIASES:
                if alias in token_set:
                    return brand
            else:
                if alias in compact_label:
                    return brand
    return None


class StrictDetector:
    """Strict multi-signal validator requiring corroborated evidence groups for VERIFIED_ILLEGAL."""

    def analyze(
        self,
        *,
        url: str,
        final_url: str,
        html: str,
        title: str = "",
        headers: dict[str, str] | None = None,
        redirect_chain: list[str] | None = None,
        alt_html: str | None = None,
        alt_title: str | None = None,
        alt_final_url: str | None = None,
        browser_cloaking_detected: bool = False,
        browser_cloaking_notes: str | None = None,
        vision_result: VisionResult | None = None,
        is_stage2_rendered: bool = False,
    ) -> DetectionResult:
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        redirect_chain = redirect_chain or []
        effective_url = final_url or url
        parsed = urlsplit(effective_url)
        orig_parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        orig_host = (orig_parsed.hostname or "").lower()
        reg_domain = extract_registered_domain(host)
        orig_reg = extract_registered_domain(orig_host)
        is_gov = is_gov_or_edu_id(orig_host) or is_gov_or_edu_id(host)

        signals: list[DetectionSignal] = []
        judol_score = 0
        scam_score = 0
        apk_scam_hit = False
        hijack_hit = False
        cloaking_detected = browser_cloaking_detected
        cloaking_notes = browser_cloaking_notes

        # Parse primary HTML safely
        tree = HTMLParser(html or "")
        extracted_title = title.strip() if title else ""
        if not extracted_title:
            t_node = tree.css_first("title")
            if t_node:
                extracted_title = t_node.text(strip=True)

        meta_desc = ""
        meta_kw = ""
        og_type = ""
        amp_href = ""
        canonical_href = ""
        meta_refresh_target = ""

        for meta in tree.css("meta"):
            name = (meta.attributes.get("name") or "").lower()
            prop = (meta.attributes.get("property") or "").lower()
            http_eq = (meta.attributes.get("http-equiv") or "").lower()
            content = (meta.attributes.get("content") or "").strip()
            if name == "description" or prop == "og:description":
                meta_desc = f"{meta_desc} {content}".strip()
            elif name == "keywords":
                meta_kw = content
            elif prop == "og:type":
                og_type = content.lower()
            elif http_eq == "refresh" and content:
                m = META_REFRESH_RE.search(content)
                if m:
                    meta_refresh_target = m.group(1)

        for link in tree.css("link"):
            rel = (link.attributes.get("rel") or "").lower()
            href = (link.attributes.get("href") or "").strip()
            if not href:
                continue
            if "amphtml" in rel:
                amp_href = href
            elif "canonical" in rel:
                canonical_href = href

        # Extract visible body text (strip script/style)
        for tag in tree.css("script, style, noscript"):
            tag.decompose()
        body_text = re.sub(r"\s+", " ", tree.text(separator=" ", strip=True))
        visible_text_len = len(body_text)
        combined_text = f"{extracted_title} {meta_desc} {meta_kw} {body_text[:25000]}".lower()

        # Check parked domain early
        is_parked = self._check_parked(combined_text, visible_text_len, extracted_title)

        # Check news / educational context early
        is_news_context = self._check_news_context(
            host=host,
            og_type=og_type,
            raw_html=html or "",
            combined_text=combined_text,
            tree=tree,
        )

        # ------------------------------------------------------------------
        # 1. Domain & Brand Intelligence Signals (group: domain_brand)
        # ------------------------------------------------------------------
        if not is_official_brand_domain(host) and not is_trusted_news_domain(host):
            pre = prefilter_domain_for_ct(host)
            if pre.should_crawl and not pre.is_gov_target:
                if pre.reason.startswith("ct_judol"):
                    w = 24 if "strong" in pre.reason else 16
                    judol_score += w
                    signals.append(
                        DetectionSignal("domain_brand", "domain_judol_pattern", w, pre.reason)
                    )
                elif pre.reason.startswith("ct_brand_impersonation"):
                    scam_score += 28
                    signals.append(
                        DetectionSignal("domain_brand", "brand_typosquat_host", 28, pre.reason)
                    )
                elif pre.reason == "ct_id_lure_combo":
                    scam_score += 18
                    signals.append(
                        DetectionSignal("domain_brand", "id_scam_lure_host", 18, pre.reason)
                    )

        # Also inspect URL path/query for injected judol slugs (very common on defaced .go.id/.ac.id)
        path_lower = f"{parsed.path} {parsed.query}".lower()
        path_judol_hits = [
            tok
            for tok in ("slot-gacor", "slotgacor", "togel", "maxwin", "rtp-slot", "slot88", "judol", "gacor")
            if tok in path_lower
        ]
        if path_judol_hits:
            w = 22 if is_gov else 14
            judol_score += w
            signals.append(
                DetectionSignal(
                    "domain_brand",
                    "url_path_judol_slug",
                    w,
                    f"path matched: {', '.join(path_judol_hits[:4])}",
                )
            )

        # ------------------------------------------------------------------
        # 2. Content Lexicon Scoring (group: content_judol / content_scam)
        # ------------------------------------------------------------------
        matched_judol_phrases: list[str] = []
        judol_content_pts = 0
        for phrase, weight in JUDOL_STRONG_PHRASES:
            if phrase in combined_text:
                matched_judol_phrases.append(phrase)
                judol_content_pts += weight

        # Cap content contribution so keywords alone CANNOT reach verified without corroboration
        judol_content_capped = min(judol_content_pts, 52)
        if judol_content_capped >= 18:
            judol_score += judol_content_capped
            signals.append(
                DetectionSignal(
                    "content_judol",
                    "judol_lexicon_match",
                    judol_content_capped,
                    f"matched ({len(matched_judol_phrases)}): {', '.join(matched_judol_phrases[:6])}",
                )
            )

        # Extra boost when Title/H1 itself explicitly advertises slot/togel
        title_l = extracted_title.lower()
        title_judol_hits = [
            p
            for p in (
                "slot gacor",
                "situs slot",
                "togel",
                "maxwin",
                "rtp live",
                "rtp slot",
                "bandar",
                "sbobet",
                "sabung ayam",
                "slot88",
                "slot777",
                "judi online",
                "dominoqq",
                "pkv games",
                "idn poker",
            )
            if p in title_l
        ]
        if title_judol_hits:
            w = 24 if is_gov else 16
            judol_score += w
            signals.append(
                DetectionSignal(
                    "content_judol",
                    "judol_title_banner",
                    w,
                    f"title contains: {', '.join(title_judol_hits[:4])}",
                )
            )

        matched_scam_phrases: list[str] = []
        scam_content_pts = 0
        for phrase, weight in SCAM_PHISHING_PHRASES:
            if phrase in combined_text:
                matched_scam_phrases.append(phrase)
                scam_content_pts += weight

        # Check brand mention in text on a NON-OFFICIAL domain
        mentioned_brands: list[str] = []
        if not is_official_brand_domain(host) and not is_trusted_news_domain(host):
            for brand, aliases in ID_TARGET_BRANDS.items():
                if any(
                    re.search(rf"\b{re.escape(a)}\b", f"{title_l} {meta_desc.lower()} {body_text[:4000].lower()}")
                    for a in aliases
                ):
                    mentioned_brands.append(brand)

        scam_content_capped = min(scam_content_pts, 50)
        if scam_content_capped >= 18:
            scam_score += scam_content_capped
            signals.append(
                DetectionSignal(
                    "content_scam",
                    "scam_lexicon_match",
                    scam_content_capped,
                    f"matched ({len(matched_scam_phrases)}): {', '.join(matched_scam_phrases[:6])}",
                )
            )

        # ------------------------------------------------------------------
        # 3. DOM Action & Behavioral Signals (group: dom_action)
        # ------------------------------------------------------------------
        action_terms_found: set[str] = set()
        chat_links = 0
        apk_links: list[str] = []
        shortlink_outbounds = 0
        for a in tree.css("a, button"):
            a_text = a.text(strip=True)
            href = (a.attributes.get("href") or "").strip()
            href_l = href.lower()
            for m in JUDOL_DOM_ACTION_RE.findall(a_text):
                action_terms_found.add(m.lower().replace(" ", ""))
            if any(
                chat in href_l
                for chat in ("wa.me/", "api.whatsapp.com", "t.me/", "telegram.me/", "livechat", "lc.chat", "tawk.to", "direct.lc.chat")
            ):
                chat_links += 1
            if href_l.endswith(".apk") or ".apk?" in href_l or "download.apk" in href_l:
                apk_links.append(href[:160])
            if href_l.startswith("http"):
                h_out = (urlsplit(href_l).hostname or "").lower()
                if h_out and is_shortlink_domain(h_out):
                    shortlink_outbounds += 1

        # Judol transactional DOM signature: Login/Daftar + Deposit/Withdraw/RTP/Livechat
        has_account_cta = bool(action_terms_found & {"daftar", "register", "login", "masuk"})
        has_gambling_cta = bool(
            action_terms_found & {"deposit", "withdraw", "wd", "rtp", "livechat", "linkalternatif"}
        )
        if has_account_cta and (has_gambling_cta or chat_links > 0) and len(matched_judol_phrases) >= 1:
            w = 30
            judol_score += w
            signals.append(
                DetectionSignal(
                    "dom_action",
                    "judol_transactional_ui",
                    w,
                    f"CTAs={sorted(action_terms_found)[:6]}, chat_links={chat_links}",
                )
            )
        elif (has_gambling_cta or (chat_links > 0 and shortlink_outbounds > 0)) and len(matched_judol_phrases) >= 1:
            w = 22
            judol_score += w
            signals.append(
                DetectionSignal(
                    "dom_action",
                    "judol_cta_or_chat",
                    w,
                    f"CTAs={sorted(action_terms_found)[:5]}, chat_links={chat_links}, shortlinks={shortlink_outbounds}",
                )
            )

        # Phishing credential/financial form harvesting on non-official domain
        forms = tree.css("form")
        sensitive_inputs: list[str] = []
        has_password_input = False
        for inp in tree.css("input"):
            itype = (inp.attributes.get("type") or "text").lower()
            iname = " ".join(
                [
                    inp.attributes.get("name") or "",
                    inp.attributes.get("id") or "",
                    inp.attributes.get("placeholder") or "",
                    inp.attributes.get("aria-label") or "",
                ]
            )
            if itype == "password":
                has_password_input = True
            if SENSITIVE_INPUT_RE.search(iname):
                sensitive_inputs.append(iname.strip()[:40])

        if not is_official_brand_domain(host) and not is_trusted_news_domain(host):
            if (sensitive_inputs or has_password_input) and (mentioned_brands or scam_content_capped >= 18):
                w = 34 if (mentioned_brands and sensitive_inputs) else 24
                scam_score += w
                signals.append(
                    DetectionSignal(
                        "dom_action",
                        "phishing_credential_form",
                        w,
                        f"brands={mentioned_brands[:3]}, forms={len(forms)}, sensitive_inputs={len(sensitive_inputs)}, pw={has_password_input}",
                    )
                )

            if apk_links and (not is_official_brand_domain(host)):
                apk_scam_hit = True
                w = 35 if (mentioned_brands or scam_content_capped >= 12) else 24
                scam_score += w
                signals.append(
                    DetectionSignal(
                        "dom_action",
                        "suspicious_apk_download",
                        w,
                        f"apk_links={apk_links[:2]}",
                    )
                )

        # ------------------------------------------------------------------
        # 4. Deface / Sisipan / Hijack Signals (group: hijack)
        # ------------------------------------------------------------------
        if amp_href:
            amp_host = (urlsplit(amp_href).hostname or "").lower()
            amp_reg = extract_registered_domain(amp_host)
            if amp_host and amp_reg and amp_reg != reg_domain:
                # Cross-domain AMP hijack is the #1 signature of .go.id/.ac.id judol injection!
                w = 38 if is_gov else 26
                judol_score += w
                hijack_hit = True
                signals.append(
                    DetectionSignal(
                        "hijack",
                        "cross_domain_amp_hijack",
                        w,
                        f"amphtml points to external domain: {amp_href[:140]}",
                    )
                )

        if canonical_href:
            can_host = (urlsplit(canonical_href).hostname or "").lower()
            can_reg = extract_registered_domain(can_host)
            if is_gov and can_host and can_reg and can_reg != orig_reg:
                w = 28
                judol_score += w
                hijack_hit = True
                signals.append(
                    DetectionSignal(
                        "hijack",
                        "gov_cross_domain_canonical",
                        w,
                        f"canonical points externally: {canonical_href[:140]}",
                    )
                )

        if is_gov and (len(matched_judol_phrases) >= 2 or title_judol_hits):
            hijack_hit = True
            w = 32
            judol_score += w
            signals.append(
                DetectionSignal(
                    "hijack",
                    "gov_edu_judol_injection",
                    w,
                    f"Indonesian gov/edu domain ({orig_host}) serves gambling content",
                )
            )

        # Cross-domain redirect from .go.id/.ac.id or shortlink to gambling/scam domain
        if is_gov and orig_reg != reg_domain and reg_domain:
            hijack_hit = True
            w = 30
            judol_score += w
            signals.append(
                DetectionSignal(
                    "hijack",
                    "gov_external_redirect",
                    w,
                    f"{orig_host} redirected externally to {host}",
                )
            )

        # Hidden SEO spam block (common in WordPress/OJS .ac.id/.go.id defacements)
        hidden_spam = self._check_hidden_judol_spam(html or "")
        if hidden_spam:
            hijack_hit = True
            w = 30
            judol_score += w
            signals.append(
                DetectionSignal(
                    "hijack",
                    "hidden_seo_judol_injection",
                    w,
                    hidden_spam,
                )
            )

        # ------------------------------------------------------------------
        # 5. Cloaking Differential Signals (group: cloaking)
        # ------------------------------------------------------------------
        if alt_html is not None:
            cloak_res = self._check_http_cloaking_diff(
                primary_url=effective_url,
                primary_title=extracted_title,
                primary_judol_hits=len(matched_judol_phrases),
                alt_url=alt_final_url or effective_url,
                alt_title=alt_title or "",
                alt_html=alt_html,
            )
            if cloak_res is not None:
                cloaking_detected = True
                cloaking_notes = cloak_res
                w = 38
                judol_score += w
                signals.append(
                    DetectionSignal("cloaking", "dual_persona_cloaking", w, cloak_res)
                )
        elif browser_cloaking_detected:
            w = 38
            judol_score += w
            signals.append(
                DetectionSignal(
                    "cloaking",
                    "browser_dual_persona_cloaking",
                    w,
                    browser_cloaking_notes or "Significant DOM/destination divergence across personas",
                )
            )

        # ------------------------------------------------------------------
        # 6. Optional Vision / LLM Verifier Signal (group: vision)
        # ------------------------------------------------------------------
        if vision_result is not None and vision_result.is_illegal is not None:
            if vision_result.is_illegal and vision_result.confidence >= 0.7:
                w = 35
                if vision_result.category_hint in (Category.PHISHING_SCAM, Category.APK_SCAM):
                    scam_score += w
                else:
                    judol_score += w
                signals.append(
                    DetectionSignal(
                        "vision",
                        f"vision_{vision_result.provider}_confirmed",
                        w,
                        f"conf={vision_result.confidence:.2f}: {vision_result.notes[:160]}",
                    )
                )
            elif vision_result.is_illegal is False and vision_result.confidence >= 0.8:
                signals.append(
                    DetectionSignal(
                        "vision",
                        f"vision_{vision_result.provider}_benign",
                        -30,
                        f"conf={vision_result.confidence:.2f}: {vision_result.notes[:160]}",
                    )
                )
                judol_score = max(0, judol_score - 30)
                scam_score = max(0, scam_score - 30)

        # ------------------------------------------------------------------
        # 7. Anti-False-Positive Penalties (News / Parked / Official)
        # ------------------------------------------------------------------
        positive_groups = sorted({s.group for s in signals if s.weight > 0})
        has_hard_proof = bool(
            hijack_hit
            or cloaking_detected
            or ("dom_action" in positive_groups)
            or ("vision" in positive_groups)
        )

        if is_news_context and not has_hard_proof:
            judol_score = min(20, max(0, judol_score - 65))
            scam_score = min(20, max(0, scam_score - 65))
            signals.append(
                DetectionSignal(
                    "context_guard",
                    "news_or_educational_context",
                    -65,
                    "Article/journalistic or anti-scam educational context without active gambling/phishing UI",
                )
            )

        if is_parked and not hijack_hit and not cloaking_detected:
            judol_score = min(judol_score, 20)
            scam_score = min(scam_score, 20)
            signals.append(
                DetectionSignal(
                    "context_guard",
                    "parked_or_default_page",
                    -40,
                    "Domain appears parked, for sale, or default server page",
                )
            )

        # Official non-gov brand domains are never flagged as phishing
        if is_official_brand_domain(host) and not is_gov:
            return DetectionResult(
                verdict=Verdict.BENIGN,
                category=Category.UNKNOWN,
                risk_score=0,
                confidence_groups=[],
                signals=[],
                is_news_or_benign_context=True,
                is_parked=False,
            )

        # Choose dominant category and score
        if judol_score >= scam_score and judol_score > 0:
            raw_score = min(100, judol_score)
            category = Category.SISIPAN_JUDOL if (is_gov and hijack_hit) else Category.JUDOL
        elif scam_score > 0:
            raw_score = min(100, scam_score)
            category = Category.APK_SCAM if apk_scam_hit else Category.PHISHING_SCAM
        else:
            raw_score = 0
            category = Category.UNKNOWN

        # Determine if Stage 2 Playwright should be triggered (Selective Smart Trigger!)
        stage2_reasons: list[str] = []
        if not is_stage2_rendered:
            js_redirect_match = JS_REDIRECT_RE.search(html or "")
            if js_redirect_match or meta_refresh_target:
                stage2_reasons.append("client_side_redirect_detected")
            if visible_text_len < 180 and (
                len(html or "") > 400 or prefilter_domain_for_ct(host).should_crawl or is_shortlink_domain(host)
            ) and not is_parked:
                stage2_reasons.append("thin_or_js_rendered_page")
            if 35 <= raw_score < 70:
                stage2_reasons.append("ambiguous_score_band")
            if raw_score >= 70 and len(positive_groups) < 2:
                stage2_reasons.append("single_signal_group_needs_visual_corroboration")
            if is_gov and (raw_score >= 30 or hijack_hit):
                stage2_reasons.append("gov_edu_evidence_capture")
            if cloaking_detected:
                stage2_reasons.append("cloaking_evidence_capture")

        # ------------------------------------------------------------------
        # STRICT VALIDATION VERDICT RULE (High Precision)
        # Requires score >= 70 AND >= 2 independent positive evidence groups,
        # AND not parked, AND not news/benign without hard proof.
        # ------------------------------------------------------------------
        high_value_stage2 = bool(
            set(stage2_reasons)
            & {"client_side_redirect_detected", "cloaking_evidence_capture", "gov_edu_evidence_capture"}
        )
        if (
            raw_score >= 70
            and len(positive_groups) >= 2
            and not is_parked
            and (not is_news_context or has_hard_proof)
        ):
            verdict = Verdict.VERIFIED_ILLEGAL
        elif raw_score >= 35 or (high_value_stage2 and raw_score >= 24):
            verdict = Verdict.NEEDS_REVIEW
        else:
            verdict = Verdict.BENIGN

        return DetectionResult(
            verdict=verdict,
            category=category,
            risk_score=raw_score,
            confidence_groups=positive_groups,
            signals=signals,
            cloaking_detected=cloaking_detected,
            cloaking_notes=cloaking_notes,
            needs_stage2=bool(stage2_reasons) and (verdict != Verdict.BENIGN or is_gov),
            stage2_reasons=stage2_reasons,
            is_news_or_benign_context=is_news_context,
            is_parked=is_parked,
        )

    @staticmethod
    def _check_parked(combined_text: str, visible_text_len: int, title: str) -> bool:
        t_l = title.lower()
        hits = sum(1 for m in PARKED_DOMAIN_MARKERS if m in combined_text)
        if hits >= 2:
            return True
        if hits == 1 and visible_text_len < 1200:
            return True
        if any(m in t_l for m in ("domain for sale", "parked domain", "welcome to nginx", "account suspended")):
            return True
        return False

    @staticmethod
    def _check_news_context(
        *,
        host: str,
        og_type: str,
        raw_html: str,
        combined_text: str,
        tree: HTMLParser,
    ) -> bool:
        if is_trusted_news_domain(host):
            return True
        news_hits = sum(1 for m in NEWS_AND_EDU_MARKERS if m in combined_text)
        has_article_schema = (
            og_type == "article"
            or '"NewsArticle"' in raw_html
            or '"BlogPosting"' in raw_html
            or '"ScholarlyArticle"' in raw_html
            or tree.css_first("article") is not None
        )
        if news_hits >= 3:
            return True
        if has_article_schema and news_hits >= 1:
            return True
        return False

    @staticmethod
    def _check_hidden_judol_spam(raw_html: str) -> str | None:
        if not raw_html:
            return None
        # Detect display:none or off-screen blocks stuffed with gambling keywords
        hidden_blocks = re.findall(
            r"<(?:div|p|span|section)[^>]+style=['\"][^'\"]*(?:display\s*:\s*none|left\s*:\s*-\d{3,}|visibility\s*:\s*hidden)[^'\"]*['\"][^>]*>(.*?)</(?:div|p|span|section)>",
            raw_html[:200_000],
            flags=re.IGNORECASE | re.DOTALL,
        )
        for block in hidden_blocks[:25]:
            bl = block.lower()
            hits = [
                kw
                for kw in ("slot gacor", "togel", "maxwin", "rtp slot", "slot88", "judi online", "sbobet")
                if kw in bl
            ]
            if len(hits) >= 2:
                return f"Hidden DOM element contains gambling keywords: {', '.join(hits[:4])}"
        return None

    @staticmethod
    def _check_http_cloaking_diff(
        *,
        primary_url: str,
        primary_title: str,
        primary_judol_hits: int,
        alt_url: str,
        alt_title: str,
        alt_html: str,
    ) -> str | None:
        p_reg = extract_registered_domain((urlsplit(primary_url).hostname or "").lower())
        a_reg = extract_registered_domain((urlsplit(alt_url).hostname or "").lower())
        alt_l = f"{alt_title} {alt_html[:15000]}".lower()
        alt_judol_hits = sum(1 for phrase, _ in JUDOL_STRONG_PHRASES if phrase in alt_l)
        alt_scam_hits = sum(1 for phrase, _ in SCAM_PHISHING_PHRASES if phrase in alt_l)

        # Case 1: Mobile ID + Google Referer redirected to a completely different domain with gambling/scam content
        if p_reg and a_reg and p_reg != a_reg and (alt_judol_hits >= 2 or alt_scam_hits >= 2):
            return f"Mobile+Google persona redirected to different domain ({a_reg}) with {alt_judol_hits} judol / {alt_scam_hits} scam hits"

        # Case 2: Primary looked clean (0-1 hits), but Mobile+Google persona suddenly serves rich gambling content
        if primary_judol_hits <= 1 and alt_judol_hits >= 4:
            return (
                f"Content cloaking: desktop hits={primary_judol_hits} vs mobile+google hits={alt_judol_hits} "
                f"(title '{primary_title[:40]}' -> '{alt_title[:40]}')"
            )
        return None
