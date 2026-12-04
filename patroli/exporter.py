"""Atomic Auto-Batch CSV Exporter (converts every 19 verified illegal links to CSV) & Streaming Exporters."""

from __future__ import annotations

import csv
import io
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from patroli.config import Settings
from patroli.models import BatchExportRecord
from patroli.storage import PatroliStorage

CSV_HEADERS: list[str] = [
    "no",
    "batch_no",
    "finding_id",
    "url",
    "final_url",
    "domain",
    "registered_domain",
    "category",
    "verdict",
    "review_status",
    "risk_score",
    "confidence_groups",
    "isp_status",
    "isp_block_reason",
    "cloaking_detected",
    "cloaking_notes",
    "title",
    "http_status",
    "resolved_ip",
    "matched_signals",
    "redirect_chain",
    "discovered_via",
    "screenshot_file",
    "first_seen_utc",
    "last_checked_utc",
]


def _csv_safe_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection (=, +, -, @) when exported CSV is opened in Excel."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text


def format_finding_csv_row(index_no: int, batch_no: int | str, item: dict[str, Any]) -> list[str]:
    signals_str = "; ".join(
        f"[{s.get('group')}:{s.get('code')}(+{s.get('weight')})] {s.get('detail', '')}"
        for s in (item.get("signals") or [])
    )
    groups_str = ", ".join(item.get("confidence_groups") or [])
    redirects_str = " -> ".join(item.get("redirect_chain") or [])
    return [
        str(index_no),
        str(batch_no),
        str(item.get("id", "")),
        _csv_safe_cell(item.get("url", "")),
        _csv_safe_cell(item.get("final_url", "")),
        _csv_safe_cell(item.get("domain", "")),
        _csv_safe_cell(item.get("registered_domain", "")),
        _csv_safe_cell(item.get("category", "")),
        _csv_safe_cell(item.get("verdict", "")),
        _csv_safe_cell(item.get("review_status", "")),
        str(item.get("risk_score", 0)),
        _csv_safe_cell(groups_str),
        _csv_safe_cell(item.get("isp_status", "")),
        _csv_safe_cell(item.get("isp_block_reason", "")),
        "YES" if item.get("cloaking_detected") else "NO",
        _csv_safe_cell(item.get("cloaking_notes", "")),
        _csv_safe_cell(item.get("title", "")),
        str(item.get("http_status") or ""),
        _csv_safe_cell(item.get("resolved_ip", "")),
        _csv_safe_cell(signals_str),
        _csv_safe_cell(redirects_str),
        _csv_safe_cell(item.get("discovered_via", "")),
        _csv_safe_cell(item.get("screenshot_path", "")),
        _csv_safe_cell(item.get("first_seen_utc", "")),
        _csv_safe_cell(item.get("last_checked_utc", "")),
    ]


class BatchCSVExporter:
    """Automatically creates a deduplicated atomic CSV file whenever N (default 19) verified illegal links accumulate."""

    def __init__(self, settings: Settings, storage: PatroliStorage) -> None:
        self.settings = settings
        self.storage = storage
        self._lock = threading.Lock()
        self.settings.exports_dir.mkdir(parents=True, exist_ok=True)

    @property
    def batch_size(self) -> int:
        return self.settings.auto_csv_batch_size

    def check_and_export_batches(self) -> list[BatchExportRecord]:
        """Export one or more complete batches of exactly `auto_csv_batch_size` (default 19) verified links."""
        created: list[BatchExportRecord] = []
        with self._lock:
            while True:
                pending = self.storage.peek_unexported_verified(self.batch_size)
                if len(pending) < self.batch_size:
                    break
                record = self._write_and_commit_batch(pending)
                created.append(record)
        return created

    def flush_partial_batch(self) -> BatchExportRecord | None:
        """Manually export remaining (< 19) unexported verified links into a CSV batch on user request."""
        with self._lock:
            pending = self.storage.peek_unexported_verified(self.batch_size)
            if not pending:
                return None
            return self._write_and_commit_batch(pending)

    def _write_and_commit_batch(self, items: list[dict[str, Any]]) -> BatchExportRecord:
        batch_no = self.storage.get_next_batch_no()
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"ilegal_batch_{batch_no:04d}_{len(items)}links_{ts}.csv"
        out_path = self.settings.exports_dir / filename
        tmp_path = out_path.with_suffix(".csv.tmp")

        # UTF-8 with BOM (utf-8-sig) ensures clean opening in Windows Excel
        with tmp_path.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(CSV_HEADERS)
            for idx, item in enumerate(items, start=1):
                writer.writerow(format_finding_csv_row(idx, batch_no, item))

        tmp_path.replace(out_path)
        finding_ids = [int(it["id"]) for it in items]
        return self.storage.commit_csv_batch(
            batch_no=batch_no,
            filename=filename,
            file_path=str(out_path.resolve()),
            finding_ids=finding_ids,
        )

    def stream_csv_chunks(
        self,
        *,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
    ) -> Iterator[bytes]:
        """Memory-safe streaming CSV generator capable of exporting 100k+ rows."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        # Emit UTF-8 BOM + header
        writer.writerow(CSV_HEADERS)
        yield ("\ufeff" + buf.getvalue()).encode("utf-8")

        row_no = 0
        for item in self.storage.iter_findings_stream(
            verdict=verdict,
            category=category,
            isp_status=isp_status,
            review_status=review_status,
        ):
            row_no += 1
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(format_finding_csv_row(row_no, item.get("csv_batch_id") or "", item))
            yield buf.getvalue().encode("utf-8")

    def stream_jsonl_chunks(
        self,
        *,
        verdict: str | None = None,
        category: str | None = None,
        isp_status: str | None = None,
        review_status: str | None = None,
    ) -> Iterator[bytes]:
        """Memory-safe streaming JSONL generator for 100k+ rows."""
        for item in self.storage.iter_findings_stream(
            verdict=verdict,
            category=category,
            isp_status=isp_status,
            review_status=review_status,
        ):
            yield (json.dumps(item, ensure_ascii=False) + "\n").encode("utf-8")

    def export_all_to_file(
        self,
        out_path: Path,
        *,
        fmt: str = "csv",
        verdict: str | None = None,
    ) -> int:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        count = 0
        if fmt == "jsonl":
            with tmp.open("wb") as fh:
                for chunk in self.stream_jsonl_chunks(verdict=verdict):
                    fh.write(chunk)
                    count += 1
        else:
            with tmp.open("wb") as fh:
                for i, chunk in enumerate(self.stream_csv_chunks(verdict=verdict)):
                    fh.write(chunk)
                    if i > 0:
                        count += 1
        tmp.replace(out_path)
        return count
