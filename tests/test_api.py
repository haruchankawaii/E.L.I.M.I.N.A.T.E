"""API and dashboard endpoint tests (cursor pagination, batch CSV download, security headers)."""

from pathlib import Path

from fastapi.testclient import TestClient

from patroli.config import Settings
from patroli.models import Category, DetectionResult, DetectionSignal, ISPStatus, Verdict
from patroli.web.app import create_app


def test_dashboard_api_endpoints_and_batch_download(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, auto_csv_batch_size=3, ct_enabled=False)
    app = create_app(settings, auto_start_engine=False)

    with TestClient(app) as client:
        # Security headers on HTML dashboard
        root = client.get("/")
        assert root.status_code == 200
        assert "Content-Security-Policy" in root.headers
        assert root.headers["X-Frame-Options"] == "DENY"

        # Seed 4 verified findings directly via storage to test cursor pagination + auto CSV batch
        engine = app.state.engine
        for i in range(1, 5):
            det = DetectionResult(
                verdict=Verdict.VERIFIED_ILLEGAL,
                category=Category.JUDOL,
                risk_score=85,
                confidence_groups=["content_judol", "dom_action"],
                signals=[DetectionSignal("content_judol", "judol_lexicon_match", 50, "slot gacor")],
            )
            engine.storage.upsert_finding(
                url=f"https://api-slot-{i}.xyz/",
                final_url=f"https://api-slot-{i}.xyz/",
                domain=f"api-slot-{i}.xyz",
                detection=det,
                isp_status=ISPStatus.ACTIVE_UNBLOCKED,
                isp_block_reason=None,
                redirect_chain=[f"https://api-slot-{i}.xyz/"],
                discovered_via="test",
                title=f"Slot {i}",
                http_status=200,
            )

        batches_created = engine.exporter.check_and_export_batches()
        assert len(batches_created) == 1

        # Cursor pagination (limit 2 -> page 1, then page 2)
        p1 = client.get("/api/findings?limit=2&verdict=VERIFIED_ILLEGAL").json()
        assert len(p1["items"]) == 2
        assert p1["next_cursor"] is not None
        p2 = client.get(f"/api/findings?limit=2&verdict=VERIFIED_ILLEGAL&before_id={p1['next_cursor']}").json()
        assert len(p2["items"]) == 2
        assert p2["next_cursor"] is None

        # List & download CSV batch
        blist = client.get("/api/batches").json()
        assert blist["batch_size"] == 3
        assert blist["pending_unexported"] == 1
        assert len(blist["batches"]) == 1
        fname = blist["batches"][0]["filename"]

        dl = client.get(f"/api/batches/{fname}/download")
        assert dl.status_code == 200
        assert "text/csv" in dl.headers["content-type"]
        assert "api-slot-1.xyz" in dl.text

        # Path traversal attempt must fail
        bad = client.get("/api/batches/..%2Fpatroli.db/download")
        assert bad.status_code in (400, 404)

        # Streaming export CSV & JSONL
        stream_csv = client.get("/api/export/stream?fmt=csv&verdict=VERIFIED_ILLEGAL")
        assert stream_csv.status_code == 200
        assert "api-slot-4.xyz" in stream_csv.text

        stream_jsonl = client.get("/api/export/stream?fmt=jsonl&verdict=VERIFIED_ILLEGAL")
        assert stream_jsonl.status_code == 200
        assert len(stream_jsonl.text.strip().splitlines()) == 4

        # Review status update
        fid = p1["items"][0]["id"]
        upd = client.patch(f"/api/findings/{fid}/review", json={"review_status": "HUMAN_CONFIRMED"})
        assert upd.status_code == 200
        assert upd.json()["review_status"] == "HUMAN_CONFIRMED"

        # Flush & download ZIP archive via API
        zf = client.post("/api/zips/flush")
        assert zf.status_code == 200
        assert zf.json()["flushed"] is True
        zname = zf.json()["zip"]["filename"]
        zlist = client.get("/api/zips").json()
        assert len(zlist["zips"]) == 1
        zdl = client.get(f"/api/zips/{zname}/download")
        assert zdl.status_code == 200
        assert zdl.headers["content-type"] == "application/zip"
