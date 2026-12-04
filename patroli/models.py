"""Shared data models and enumerations for Patroli Crawler."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Verdict(StrEnum):
    VERIFIED_ILLEGAL = "VERIFIED_ILLEGAL"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    BENIGN = "BENIGN"


class Category(StrEnum):
    JUDOL = "JUDOL"
    SISIPAN_JUDOL = "SISIPAN_JUDOL"
    PHISHING_SCAM = "PHISHING_SCAM"
    APK_SCAM = "APK_SCAM"
    UNKNOWN = "UNKNOWN"


class ISPStatus(StrEnum):
    ACTIVE_UNBLOCKED = "ACTIVE_UNBLOCKED"
    BLOCKED_BY_ISP = "BLOCKED_BY_ISP"
    DNS_ERROR = "DNS_ERROR"
    UNKNOWN = "UNKNOWN"


class ReviewStatus(StrEnum):
    AUTO_VERIFIED = "AUTO_VERIFIED"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    PENDING_REVIEW = "PENDING_REVIEW"


@dataclass(order=True)
class CrawlTask:
    """Unit of work scheduled into the Stage 1 crawler queue."""

    priority: int
    url: str = field(compare=False)
    source: str = field(default="manual_seed", compare=False)
    depth: int = field(default=0, compare=False)
    parent_url: str | None = field(default=None, compare=False)
    force_browser: bool = field(default=False, compare=False)


@dataclass
class DNSResolution:
    domain: str
    doh_ips: list[str] = field(default_factory=list)
    local_ips: list[str] = field(default_factory=list)
    cname_chain: list[str] = field(default_factory=list)
    isp_status: ISPStatus = ISPStatus.UNKNOWN
    block_reason: str | None = None

    @property
    def primary_ip(self) -> str | None:
        if self.doh_ips:
            return self.doh_ips[0]
        if self.local_ips:
            return self.local_ips[0]
        return None


@dataclass
class HTTPFetchResult:
    url: str
    final_url: str = ""
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    html: str = ""
    title: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    content_type: str = ""
    body_bytes_len: int = 0
    elapsed_ms: int = 0
    resolved_ip: str | None = None
    used_doh_bypass: bool = False
    tls_sans: list[str] = field(default_factory=list)
    favicon_hash: str | None = None
    error: str | None = None
    isp_block_page_detected: bool = False

    # Lightweight Dual-Persona (Mobile ID + Google Referer) probe results
    alt_final_url: str | None = None
    alt_status_code: int | None = None
    alt_html: str | None = None
    alt_title: str | None = None
    alt_redirect_chain: list[str] = field(default_factory=list)


@dataclass
class BrowserResult:
    url: str
    final_url: str = ""
    html: str = ""
    title: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    screenshot_path: str | None = None
    cloaking_detected: bool = False
    cloaking_notes: str | None = None
    mobile_title: str = ""
    desktop_title: str = ""
    mobile_final_url: str = ""
    desktop_final_url: str = ""
    error: str | None = None


@dataclass
class DetectionSignal:
    group: str
    code: str
    weight: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "code": self.code,
            "weight": self.weight,
            "detail": self.detail,
        }


@dataclass
class DetectionResult:
    verdict: Verdict
    category: Category
    risk_score: int
    confidence_groups: list[str] = field(default_factory=list)
    signals: list[DetectionSignal] = field(default_factory=list)
    cloaking_detected: bool = False
    cloaking_notes: str | None = None
    needs_stage2: bool = False
    stage2_reasons: list[str] = field(default_factory=list)
    is_news_or_benign_context: bool = False
    is_parked: bool = False


@dataclass
class VisionResult:
    provider: str
    is_illegal: bool | None
    category_hint: Category | None = None
    confidence: float = 0.0
    notes: str = ""


@dataclass
class BatchExportRecord:
    id: int
    batch_no: int
    filename: str
    file_path: str
    item_count: int
    created_at_utc: str
    zip_archive_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "batch_no": self.batch_no,
            "filename": self.filename,
            "file_path": self.file_path,
            "item_count": self.item_count,
            "created_at_utc": self.created_at_utc,
            "zip_archive_id": self.zip_archive_id,
        }


@dataclass
class ZipArchiveRecord:
    id: int
    zip_no: int
    filename: str
    file_path: str
    csv_count: int
    total_links: int
    created_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "zip_no": self.zip_no,
            "filename": self.filename,
            "file_path": self.file_path,
            "csv_count": self.csv_count,
            "total_links": self.total_links,
            "created_at_utc": self.created_at_utc,
        }
