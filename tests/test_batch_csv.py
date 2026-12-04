"""Tests for the exact 19-link Auto-Batch CSV Exporter (persistence across restarts, dedup, Excel safety)."""

import csv
import json
import zipfile
from pathlib import Path

from patroli.config import Settings
from patroli.exporter import BatchCSVExporter, merge_and_deduplicate_exports
from patroli.models import Category, DetectionResult, DetectionSignal, ISPStatus, ReviewStatus, Verdict
from patroli.security import belongs_to_partition, parse_partition_spec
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


def test_auto_zip_every_50_csvs_drive_sync_and_dedup(tmp_path: Path) -> None:
    runtime_dir = tmp_path / "colab_runtime"
    drive_dir = tmp_path / "google_drive"
    settings = Settings(
        data_dir=runtime_dir,
        drive_sync_dir=drive_dir,
        worker_name="colab",
        auto_csv_batch_size=2,
        auto_zip_every_csv=50,
        remove_csv_after_zip=True,
    )
    storage = PatroliStorage(settings.db_path)
    exporter = BatchCSVExporter(settings, storage)

    # Insert 98 links -> 49 CSV batches -> should NOT trigger ZIP yet
    for i in range(1, 99):
        _insert_verified(storage, i)
    batches, zips = exporter.check_export_and_archive()
    assert len(batches) == 49
    assert len(zips) == 0
    assert storage.count_unzipped_csv_batches() == 49

    # 2 more links (total 100 -> 50th CSV batch) -> MUST auto-create ZIP #1 with exactly 50 CSVs!
    _insert_verified(storage, 99)
    _insert_verified(storage, 100)
    batches2, zips2 = exporter.check_export_and_archive()
    assert len(batches2) == 1
    assert len(zips2) == 1
    z1 = zips2[0]
    assert z1.zip_no == 1
    assert z1.csv_count == 50
    assert z1.total_links == 100
    assert storage.count_unzipped_csv_batches() == 0

    # Verify ZIP exists in both local runtime AND mirrored Google Drive zips folder with 50 CSV files inside
    drive_zip = drive_dir / "zips" / z1.filename
    assert Path(z1.file_path).exists()
    assert drive_zip.exists()
    with zipfile.ZipFile(drive_zip, "r") as zf:
        names = zf.namelist()
        assert len(names) == 50
        assert all(n.startswith("colab_batch_") and n.endswith(".csv") for n in names)

    # Loose CSVs cleaned up because remove_csv_after_zip=True
    assert list((drive_dir / "csv" / "colab").glob("*.csv")) == []

    # Verify WAL-safe SQLite checkpoint backup to Drive works
    backup_path = exporter.sync_db_checkpoint_to_drive()
    assert backup_path is not None and backup_path.exists()
    storage.close()

    # Verify another machine (Local) importing dedup from Drive marks all 100 Colab URLs as seen
    local_settings = Settings(data_dir=tmp_path / "local_runtime", worker_name="local")
    local_storage = PatroliStorage(local_settings.db_path)
    local_exporter = BatchCSVExporter(local_settings, local_storage)
    imported_count = local_exporter.import_dedup_from_directory(drive_dir)
    assert imported_count == 100
    assert local_storage.is_url_seen("https://slot-test-1.xyz/") is True
    assert local_storage.is_url_seen("https://slot-test-100.xyz/") is True
    local_storage.close()

    # Verify cross-machine master merge & deduplication (feeding duplicate zip + csv directories)
    master_csv = tmp_path / "master.csv"
    uniq, dups = merge_and_deduplicate_exports([drive_dir / "zips", runtime_dir / "exports" / "zips"], master_csv)
    assert uniq == 100
    assert dups == 100


def test_deterministic_partitioning_zero_overlap() -> None:
    assert parse_partition_spec("0/2") == (0, 2)
    assert parse_partition_spec("1/2") == (1, 2)

    domains = [f"slot-domain-{i}.xyz" for i in range(1000)]
    p0 = {d for d in domains if belongs_to_partition(d, 0, 2)}
    p1 = {d for d in domains if belongs_to_partition(d, 1, 2)}

    # Mathematically 0% overlap and 100% coverage!
    assert p0.isdisjoint(p1)
    assert len(p0 | p1) == 1000
    assert 420 <= len(p0) <= 580

    # Subdomains of the same registered domain always map to the same worker
    assert belongs_to_partition("a.slot88test.xyz", 0, 2) == belongs_to_partition("b.slot88test.xyz", 0, 2)


def test_colab_notebook_is_valid_ipynb() -> None:
    root = Path(__file__).resolve().parent.parent
    nb_path = root / "Patroli_Crawler_Colab.ipynb"
    assert nb_path.exists()
    nb = json.loads(nb_path.read_text(encoding="utf-8"))
    assert nb["nbformat"] == 4
    assert len(nb["cells"]) >= 5

    # Verify all 5 pre-configured Full Colab parallel worker clones have distinct worker names & 0/5..4/5 partitions
    expected = [
        (1, "colab1", "0/5"),
        (2, "colab2", "1/5"),
        (3, "colab3", "2/5"),
        (4, "colab4", "3/5"),
        (5, "colab5", "4/5"),
    ]
    for num, wname, part in expected:
        p = root / "colab" / f"Patroli_Colab_Worker{num}.ipynb"
        assert p.exists()
        wnb = json.loads(p.read_text(encoding="utf-8"))
        assert wnb["nbformat"] == 4
        cfg_src = "".join(wnb["cells"][1]["source"])
        assert f'WORKER_NAME = "{wname}"' in cfg_src
        assert f'PARTITION = "{part}"' in cfg_src

    # Verify 5-way partitioning is 100% disjoint with full coverage
    domains = [f"judol-test-{i}.xyz" for i in range(1000)]
    buckets = [{d for d in domains if belongs_to_partition(d, k, 5)} for k in range(5)]
    for i in range(5):
        for j in range(i + 1, 5):
            assert buckets[i].isdisjoint(buckets[j])
    assert len(set().union(*buckets)) == 1000
