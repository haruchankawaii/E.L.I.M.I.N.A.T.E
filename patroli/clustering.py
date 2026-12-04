"""Multi-Artifact Cluster Correlation Engine (Hackathon 303 Stage 5: Klaster — Korelasi & Verifikasi).

Correlates verified illegal websites into operator campaign clusters (`CLU-0001`, ...) using
strictly public non-generic pivots:
- Shared Ad/Tracker IDs (GTM, GA4/UA, Google Ads, FB/TikTok Pixel, Google Site Verification)
- Shared Public Operator Contacts (WhatsApp wa.me, Telegram t.me, LiveChat/Tawk/Crisp IDs)
- Shared TLS Certificate SHA-256 (excluding huge shared CDN certs)
- Shared Final Redirect Destination Domain
- Shared Favicon Hash & White-Label Theme Asset Hash
- Shared Non-CDN Origin IP (explicitly filtering Cloudflare/Fastly/Vercel/Netlify Anycast IPs!)
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any
from urllib.parse import urlsplit

from patroli.detector import PAAS_HOSTING_SUFFIXES
from patroli.models import ISPStatus, ReviewStatus, Verdict
from patroli.osint import is_shared_cdn_ip
from patroli.security import extract_registered_domain, is_shortlink_domain
from patroli.storage import PatroliStorage

_EMPTY_SHA256_PREFIX = "e3b0c44298fc1c14"


class _UnionFind:
    def __init__(self, ids: list[int]) -> None:
        self.parent = {i: i for i in ids}

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _is_shared_platform_host(reg_domain: str) -> bool:
    return reg_domain in PAAS_HOSTING_SUFFIXES or is_shortlink_domain(reg_domain)


def extract_finding_pivots(item: dict[str, Any]) -> list[str]:
    """Return high-precision correlation pivot keys for one finding."""
    pivots: list[str] = []
    cat = item.get("category") or "UNKNOWN"
    reg = (item.get("registered_domain") or "").lower()
    host = (item.get("domain") or "").lower()

    # 1. Same non-PaaS registered domain (e.g. sub1.slot88.xyz and sub2.slot88.xyz)
    if reg and not _is_shared_platform_host(reg):
        pivots.append(f"reg_domain:{reg}")
    elif host:
        pivots.append(f"host:{host}")

    # 2. Shared Final Redirect Destination (e.g. bit.ly/x & shortling.org/y -> bestoto88.com)
    final_u = item.get("final_url") or ""
    if final_u:
        f_host = (urlsplit(final_u).hostname or "").lower()
        f_reg = extract_registered_domain(f_host)
        if f_reg and not _is_shared_platform_host(f_reg):
            pivots.append(f"redirect_target:{f_reg}")
        elif f_host and f_host != host:
            pivots.append(f"redirect_host:{f_host}")

    # 3. Shared Tracker / Ad IDs (strongest operator attribution signal!)
    for tr in item.get("trackers") or []:
        if tr:
            pivots.append(f"tracker:{tr}")

    # 4. Shared Public Operator Contact / Support Channels (WhatsApp, Telegram, LiveChat, Tawk, Crisp)
    for ct in item.get("public_contacts") or []:
        if ct:
            pivots.append(f"contact:{ct}")

    # 5. Shared TLS Certificate SHA-256 (ignore giant >80 SAN multi-tenant CDN certificates)
    cert_sha = item.get("cert_sha256")
    sans_cnt = int(item.get("tls_sans_count") or 0)
    if cert_sha and sans_cnt <= 80:
        pivots.append(f"cert:{cert_sha[:16]}")

    # 6. Shared Favicon Hash (ignoring empty file hash)
    fav = item.get("favicon_hash")
    if fav and fav != _EMPTY_SHA256_PREFIX:
        pivots.append(f"favicon:{cat}:{fav}")

    # 7. Shared White-Label Theme Asset Hash (scoped by category to prevent benign overlap)
    th = item.get("theme_hash")
    if th:
        pivots.append(f"theme:{cat}:{th}")

    # 8. Shared Non-CDN Dedicated Origin IP
    ip = item.get("resolved_ip")
    if ip and not is_shared_cdn_ip(ip):
        pivots.append(f"origin_ip:{ip}")

    return list(dict.fromkeys(pivots))


def build_clusters(
    storage: PatroliStorage,
    *,
    include_needs_review: bool = False,
) -> dict[str, Any]:
    """Run cluster correlation across stored findings and persist cluster assignments."""
    verdict_filter = None if include_needs_review else Verdict.VERIFIED_ILLEGAL.value
    findings: list[dict[str, Any]] = []
    for item in storage.iter_findings_stream(verdict=verdict_filter):
        if item.get("review_status") == ReviewStatus.FALSE_POSITIVE.value:
            continue
        findings.append(item)

    if not findings:
        storage.replace_clusters([], {})
        return {
            "total_findings_analyzed": 0,
            "clusters_total": 0,
            "multi_domain_clusters": 0,
            "top_clusters": [],
        }

    id_to_item = {int(f["id"]): f for f in findings}
    uf = _UnionFind(list(id_to_item.keys()))
    pivot_to_ids: dict[str, list[int]] = defaultdict(list)

    for fid, item in id_to_item.items():
        for pkey in extract_finding_pivots(item):
            pivot_to_ids[pkey].append(fid)

    # Cap overly generic accidental pivots (> 500 findings on a single favicon/theme unless tracker/contact/cert)
    for pkey, fids in pivot_to_ids.items():
        if len(fids) < 2:
            continue
        if (pkey.startswith(("favicon:", "theme:")) and len(fids) > 400):
            continue
        first = fids[0]
        for other in fids[1:]:
            uf.union(first, other)

    # Group findings by connected component root
    comp_members: dict[int, list[int]] = defaultdict(list)
    for fid in id_to_item:
        comp_members[uf.find(fid)].append(fid)

    # Compute which pivots actually linked >= 2 distinct domains inside each component
    raw_clusters: list[dict[str, Any]] = []
    for root_id, member_ids in comp_members.items():
        members = [id_to_item[fid] for fid in member_ids]
        domains = sorted({m["domain"] for m in members if m.get("domain")})
        cats = Counter(m["category"] for m in members)
        primary_cat = cats.most_common(1)[0][0] if cats else "UNKNOWN"
        max_risk = max(int(m["risk_score"]) for m in members)
        unblocked = sum(1 for m in members if m.get("isp_status") == ISPStatus.ACTIVE_UNBLOCKED.value)

        # Shared pivots across >= 2 members
        pivot_counter: Counter[str] = Counter()
        trackers_counter: Counter[str] = Counter()
        payments_counter: Counter[str] = Counter()
        contacts_counter: Counter[str] = Counter()
        for m in members:
            for pkey in extract_finding_pivots(m):
                if not pkey.startswith(("reg_domain:", "host:")):
                    pivot_counter[pkey] += 1
            for t in m.get("trackers") or []:
                trackers_counter[t] += 1
            for pay in m.get("payment_rails") or []:
                payments_counter[pay] += 1
            for c in m.get("public_contacts") or []:
                contacts_counter[c] += 1

        shared_pivots = [f"{k} ({cnt}x)" for k, cnt in pivot_counter.most_common(15) if cnt >= 2]
        if not shared_pivots and len(domains) >= 2:
            shared_pivots = [f"same_registered_domain ({len(domains)} hosts)"]

        raw_clusters.append(
            {
                "member_ids": member_ids,
                "primary_category": primary_cat,
                "domain_count": len(domains),
                "finding_count": len(members),
                "max_risk_score": max_risk,
                "unblocked_count": unblocked,
                "shared_pivots": shared_pivots,
                "shared_trackers": [k for k, _ in trackers_counter.most_common(12)],
                "shared_payment_rails": [k for k, _ in payments_counter.most_common(12)],
                "shared_contacts": [k for k, _ in contacts_counter.most_common(12)],
                "sample_domains": domains[:20],
            }
        )

    # Sort largest campaign networks first so CLU-0001 is the biggest network!
    raw_clusters.sort(
        key=lambda c: (c["domain_count"], c["finding_count"], len(c["shared_pivots"]), c["max_risk_score"]),
        reverse=True,
    )

    cluster_rows: list[dict[str, Any]] = []
    finding_cluster_map: dict[int, str] = {}
    for idx, cl in enumerate(raw_clusters, start=1):
        cid = f"CLU-{idx:04d}"
        for fid in cl["member_ids"]:
            finding_cluster_map[fid] = cid
        cluster_rows.append(
            {
                "cluster_id": cid,
                "primary_category": cl["primary_category"],
                "domain_count": cl["domain_count"],
                "finding_count": cl["finding_count"],
                "max_risk_score": cl["max_risk_score"],
                "unblocked_count": cl["unblocked_count"],
                "shared_pivots": cl["shared_pivots"],
                "shared_trackers": cl["shared_trackers"],
                "shared_payment_rails": cl["shared_payment_rails"],
                "shared_contacts": cl["shared_contacts"],
                "sample_domains": cl["sample_domains"],
            }
        )

    storage.replace_clusters(cluster_rows, finding_cluster_map)
    multi_domain = sum(1 for c in cluster_rows if c["domain_count"] >= 2)
    return {
        "total_findings_analyzed": len(findings),
        "clusters_total": len(cluster_rows),
        "multi_domain_clusters": multi_domain,
        "top_clusters": cluster_rows[:15],
    }
