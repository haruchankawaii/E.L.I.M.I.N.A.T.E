"""Tests for the exact 19-link Auto-Batch CSV Exporter (persistence across restarts, dedup, Excel safety)."""

import csv
from pathlib import Path

from patroli.config import Settings
from patroli.exporter import BatchCSVExporter
from patroli.models import Category, DetectionResult, DetectionSignal, ISPStatus, ReviewStatus, Verdict
from patroli.storage import PatroliStorage


def _insert_verified(storage: PatroliStorage, idx: int, title: str = "Slot Gacor 88") -> int:
    det = DetectionResult(
        verdict=Verdict.VERIFIED_ILLEGAL,
        category=Category.JUDOL,
        risk_score=88,
        confidence_groups=["content_judol", "dom_action"],
        signals=[
            DetectionSignal("content_judol", "judol_lexicon_match", 48, "slot gacor, maxwin"),
            DetectionSignal("dom_action", "judol_transactional_ui", 30, "daftar, deposit, livechat"),
        ],
    )
    fid, _ = storage.upsert_finding(
        url=f"https://slot-test-{idx}.xyz/",
        final_url=f"https://slot-test-{idx}.xyz/",
        domain=f"slot-test-{idx}.xyz",
        detection=det,
        isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        isp_block_reason=None,
        redirect_chain=[f"https://slot-test-{idx}.xyz/"],
        discovered_via="ct_log:test",
        title=title,
        http_status=200,
    )
    return fid


def test_auto_csv_triggers_exactly_every_19_verified_links(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, auto_csv_batch_size=19)
    storage = PatroliStorage(settings.db_path)
    exporter = BatchCSVExporter(settings, storage)

    # Insert 18 verified + 5 needs_review -> should NOT trigger batch yet
    for i in range(1, 19):
        _insert_verified(storage, i, title="=CMD|' /C calc'!A0" if i == 1 else f"Slot Site #{i}")

    for j in range(1, 6):
        storage.upsert_finding(
            url=f"https://review-only-{j}.xyz/",
            final_url=f"https://review-only-{j}.xyz/",
            domain=f"review-only-{j}.xyz",
            detection=DetectionResult(verdict=Verdict.NEEDS_REVIEW, category=Category.JUDOL, risk_score=50),
            isp_status=ISPStatus.ACTIVE_UNBLOCKED,
            isp_block_reason=None,
            redirect_chain=[],
            discovered_via="ct_log:test",
        )

    assert storage.count_unexported_verified() == 18
    assert exporter.check_and_export_batches() == []
    assert storage.list_csv_batches() == []

    # 19th verified link triggers Batch #1 automatically!
    _insert_verified(storage, 19, title="Slot Site #19")
    created = exporter.check_and_export_batches()
    assert len(created) == 1
    batch1 = created[0]
    assert batch1.batch_no == 1
    assert batch1.item_count == 19
    assert storage.count_unexported_verified() == 0

    # Verify physical CSV file content, UTF-8 BOM, row count, and formula injection escaping
    csv_path1 = Path(batch1.file_path)
    assert csv_path1.exists()
    raw_bytes = csv_path1.read_bytes()
    assert raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for Windows Excel
    with csv_path1.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 19
    assert rows[0]["title"].startswith("'=CMD")  # Excel formula injection neutralized
    batch1_urls = {r["url"] for r in rows}
    assert len(batch1_urls) == 19

    # Insert 12 more + 1 false positive (excluded from batch count), then simulate full process restart
    for i in range(20, 32):
        _insert_verified(storage, i)
    fp_id = _insert_verified(storage, 999)
    storage.update_review_status(fp_id, ReviewStatus.FALSE_POSITIVE)
    assert storage.count_unexported_verified() == 12
    assert exporter.check_and_export_batches() == []
    storage.close()

    # Re-open SQLite DB after restart and add 7 more -> 12 + 7 = 19 -> Batch #2!
    storage2 = PatroliStorage(settings.db_path)
    exporter2 = BatchCSVExporter(settings, storage2)
    for i in range(32, 39):
        _insert_verified(storage2, i)
    assert storage2.count_unexported_verified() == 19

    created2 = exporter2.check_and_export_batches()
    assert len(created2) == 1
    batch2 = created2[0]
    assert batch2.batch_no == 2
    assert batch2.item_count == 19
    assert storage2.count_unexported_verified() == 0

    with Path(batch2.file_path).open("r", encoding="utf-8-sig", newline="") as fh:
        rows2 = list(csv.DictReader(fh))
    assert len(rows2) == 19
    batch2_urls = {r["url"] for r in rows2}
    # Zero overlap between Batch #1 and Batch #2, and false positive excluded!
    assert batch1_urls.isdisjoint(batch2_urls)
    assert "https://slot-test-999.xyz/" not in batch2_urls
    storage2.close()
