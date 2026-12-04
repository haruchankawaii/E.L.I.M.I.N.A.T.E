"""FastAPI Threat-Intel Dashboard, Cursor-Paginated REST API, Auto-CSV Batch Downloads, and SSE Live Feed."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from patroli.clustering import build_clusters
from patroli.config import Settings
from patroli.engine import PatrolOrchestrator
from patroli.models import ReviewStatus
from patroli.reporting import generate_hackathon_reports

STATIC_DIR = Path(__file__).parent / "static"


class StartEnginePayload(BaseModel):
    ct_enabled: bool = True


class SeedsPayload(BaseModel):
    urls: list[str] = Field(default_factory=list, max_length=500)
    force_browser: bool = False


class ReviewUpdatePayload(BaseModel):
    review_status: ReviewStatus


def create_app(
    settings: Settings | None = None,
    *,
    auto_start_engine: bool = False,
    orchestrator: PatrolOrchestrator | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    engine = orchestrator or PatrolOrchestrator(cfg)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = cfg
        app.state.engine = engine
        if auto_start_engine and not engine.running:
            await engine.start()
        try:
            yield
        finally:
            await engine.stop()
            if orchestrator is None:
                engine.close_storage()

    app = FastAPI(
        title="Patroli Crawler — Active Threat Discovery Console",
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self';"
        )
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/status")
    async def get_status() -> dict[str, Any]:
        return engine.status_snapshot()

    @app.post("/api/engine/start")
    async def start_engine(payload: StartEnginePayload | None = None) -> dict[str, Any]:
        ct_flag = payload.ct_enabled if payload is not None else cfg.ct_enabled
        await engine.start(enable_ct=ct_flag)
        return engine.status_snapshot()

    @app.post("/api/engine/stop")
    async def stop_engine() -> dict[str, Any]:
        await engine.stop()
        return engine.status_snapshot()

    @app.get("/api/findings")
    async def list_findings(
        limit: int = Query(default=50, ge=1, le=200),
        before_id: int | None = Query(default=None, ge=1),
        verdict: str | None = Query(default=None),
        category: str | None = Query(default=None),
        isp_status: str | None = Query(default=None),
        review_status: str | None = Query(default=None),
        search: str | None = Query(default=None, max_length=200),
    ) -> dict[str, Any]:
        items, next_cursor = engine.storage.list_findings_cursor(
            limit=limit,
            before_id=before_id,
            verdict=verdict or None,
            category=category or None,
            isp_status=isp_status or None,
            review_status=review_status or None,
            search=search or None,
        )
        return {"items": items, "next_cursor": next_cursor, "count": len(items)}

    @app.get("/api/findings/{finding_id}")
    async def get_finding(finding_id: int) -> dict[str, Any]:
        item = engine.storage.get_finding(finding_id)
        if not item:
            raise HTTPException(status_code=404, detail="Finding not found")
        return item

    @app.patch("/api/findings/{finding_id}/review")
    async def update_review(finding_id: int, payload: ReviewUpdatePayload) -> dict[str, Any]:
        ok = engine.storage.update_review_status(finding_id, payload.review_status)
        if not ok:
            raise HTTPException(status_code=404, detail="Finding not found")
        updated = engine.storage.get_finding(finding_id)
        if updated:
            await engine.publish_event("finding_updated", updated)
        return updated or {"id": finding_id, "review_status": payload.review_status.value}

    @app.post("/api/findings/{finding_id}/screenshot")
    async def capture_screenshot(finding_id: int) -> dict[str, Any]:
        res = await engine.capture_finding_screenshot(finding_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        if "error" in res:
            raise HTTPException(status_code=500, detail=res["error"])
        return res

    @app.get("/api/screenshots/{filename}")
    async def get_screenshot(filename: str) -> FileResponse:
        # Strict path traversal prevention
        safe_name = Path(filename).name
        if safe_name != filename or not safe_name.endswith((".webp", ".png")):
            raise HTTPException(status_code=400, detail="Invalid screenshot filename")
        full_path = (cfg.screenshots_dir / safe_name).resolve()
        if not full_path.is_relative_to(cfg.screenshots_dir.resolve()) or not full_path.exists():
            raise HTTPException(status_code=404, detail="Screenshot not found")
        media_type = "image/webp" if safe_name.endswith(".webp") else "image/png"
        return FileResponse(full_path, media_type=media_type)

    @app.post("/api/seeds")
    async def inject_seeds(payload: SeedsPayload) -> dict[str, Any]:
        if not payload.urls:
            raise HTTPException(status_code=400, detail="No URLs provided")
        accepted = await engine.add_manual_seeds(payload.urls, force_browser=payload.force_browser)
        return {"accepted_count": len(accepted), "accepted": accepted}

    @app.get("/api/batches")
    async def list_batches(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        batches = engine.storage.list_csv_batches(limit=limit)
        return {
            "batch_size": cfg.auto_csv_batch_size,
            "pending_unexported": engine.storage.count_unexported_verified(),
            "batches": [b.to_dict() for b in batches],
        }

    @app.post("/api/batches/flush")
    async def flush_partial_batch() -> dict[str, Any]:
        rec = await asyncio.to_thread(engine.exporter.flush_partial_batch)
        if rec is None:
            return {"flushed": False, "message": "Tidak ada link tervalidasi yang menunggu ekspor."}
        await engine.publish_event("csv_batch_exported", rec.to_dict())
        return {"flushed": True, "batch": rec.to_dict()}

    @app.get("/api/batches/{filename}/download")
    async def download_batch(filename: str) -> FileResponse:
        safe_name = Path(filename).name
        if safe_name != filename or not safe_name.endswith(".csv"):
            raise HTTPException(status_code=400, detail="Invalid batch filename")
        rec = engine.storage.get_csv_batch_by_filename(safe_name)
        if not rec:
            raise HTTPException(status_code=404, detail="CSV batch not found")
        full_path = (cfg.exports_dir / safe_name).resolve()
        if not full_path.is_relative_to(cfg.exports_dir.resolve()) or not full_path.exists():
            raise HTTPException(status_code=404, detail="Batch file missing on disk")
        return FileResponse(full_path, media_type="text/csv; charset=utf-8", filename=safe_name)

    @app.get("/api/zips")
    async def list_zips(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        zips = engine.storage.list_zip_archives(limit=limit)
        return {
            "zip_every_csv": cfg.auto_zip_every_csv,
            "pending_unzipped_csv": engine.storage.count_unzipped_csv_batches(),
            "zips": [z.to_dict() for z in zips],
        }

    @app.post("/api/zips/flush")
    async def flush_partial_zip() -> dict[str, Any]:
        zrec = await asyncio.to_thread(engine.exporter.flush_partial_zip)
        if zrec is None:
            return {"flushed": False, "message": "Tidak ada file CSV yang menunggu di-ZIP."}
        await engine.publish_event("zip_archive_created", zrec.to_dict())
        return {"flushed": True, "zip": zrec.to_dict()}

    @app.get("/api/zips/{filename}/download")
    async def download_zip(filename: str) -> FileResponse:
        safe_name = Path(filename).name
        if safe_name != filename or not safe_name.endswith(".zip"):
            raise HTTPException(status_code=400, detail="Invalid zip filename")
        rec = engine.storage.get_zip_archive_by_filename(safe_name)
        if not rec:
            raise HTTPException(status_code=404, detail="ZIP archive not found")
        full_path = (cfg.zips_dir / safe_name).resolve()
        if not full_path.is_relative_to(cfg.zips_dir.resolve()) or not full_path.exists():
            raise HTTPException(status_code=404, detail="ZIP file missing on disk")
        return FileResponse(full_path, media_type="application/zip", filename=safe_name)

    @app.get("/api/clusters")
    async def list_clusters(
        limit: int = Query(default=50, ge=1, le=500),
        min_domains: int = Query(default=1, ge=1, le=100),
    ) -> dict[str, Any]:
        items = engine.storage.list_clusters(limit=limit, min_domains=min_domains)
        return {"count": len(items), "clusters": items}

    @app.post("/api/clusters/rebuild")
    async def rebuild_clusters() -> dict[str, Any]:
        res = await asyncio.to_thread(build_clusters, engine.storage)
        await engine.publish_event("clusters_rebuilt", {"clusters_total": res["clusters_total"], "multi_domain": res["multi_domain_clusters"]})
        return res

    @app.post("/api/reports/generate")
    async def generate_reports_endpoint() -> dict[str, Any]:
        out_dir = cfg.data_dir / "reports"
        res = await asyncio.to_thread(generate_hackathon_reports, engine.storage, out_dir)
        await engine.publish_event("reports_generated", {"output_dir": res["output_dir"], "clusters": res["clusters_reported"]})
        return res

    @app.get("/api/takedowns")
    async def list_takedowns(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        checks = engine.storage.list_takedown_checks(limit=limit)
        return {"count": len(checks), "checks": checks}

    @app.get("/api/export/stream")
    async def stream_export(
        fmt: str = Query(default="csv", pattern="^(csv|jsonl)$"),
        verdict: str | None = Query(default="VERIFIED_ILLEGAL"),
        category: str | None = Query(default=None),
        isp_status: str | None = Query(default=None),
        review_status: str | None = Query(default=None),
    ) -> StreamingResponse:
        v_filter = None if verdict in ("", "ALL", None) else verdict
        if fmt == "jsonl":
            gen = engine.exporter.stream_jsonl_chunks(
                verdict=v_filter,
                category=category or None,
                isp_status=isp_status or None,
                review_status=review_status or None,
            )
            return StreamingResponse(
                gen,
                media_type="application/x-ndjson",
                headers={"Content-Disposition": 'attachment; filename="patroli_export.jsonl"'},
            )
        gen = engine.exporter.stream_csv_chunks(
            verdict=v_filter,
            category=category or None,
            isp_status=isp_status or None,
            review_status=review_status or None,
        )
        return StreamingResponse(
            gen,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="patroli_export.csv"'},
        )

    @app.get("/api/events")
    async def sse_events(request: Request) -> StreamingResponse:
        q = engine.subscribe_events()

        async def event_stream():
            try:
                # Send initial status immediately
                init_payload = json.dumps(engine.status_snapshot(), ensure_ascii=False)
                yield f"event: stats\ndata: {init_payload}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15.0)
                        ev_name = msg["event"]
                        data_json = json.dumps(msg["data"], ensure_ascii=False)
                        yield f"event: {ev_name}\ndata: {data_json}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                engine.unsubscribe_events(q)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return app
