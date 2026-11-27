"""FastAPI dashboard API: submit audits, poll reports, stream SSE progress."""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from reposcore_core import SCHEMA_VERSION, __version__
from reposcore_core.config import Settings, get_settings
from reposcore_core.orchestrator import AuditOptions, Orchestrator
from reposcore_core.reporting import render_json, render_markdown
from reposcore_core.storage.sqlite_store import SQLiteStore

from .worker import AuditJobQueue, get_queue

STATIC_DIR = Path(__file__).parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"

SSE_HEARTBEAT_SECONDS = 15.0
SSE_MAX_SECONDS = 900.0


# ------------------------------------------------------------------ request models
class AuditRequest(BaseModel):
    target: str = Field(..., min_length=1, description="Local directory path or git URL")
    offline: bool | None = Field(default=None, description="Defaults to server setting")
    sandbox: bool = True
    sandbox_backend: str | None = Field(
        default=None, pattern="^(docker|subprocess|none)?$"
    )
    out_dir: str | None = None
    formats: list[str] = Field(default_factory=lambda: ["md", "json"])


class AuditAccepted(BaseModel):
    audit_id: str
    status: str = "QUEUED"
    schema_version: str = SCHEMA_VERSION


# ------------------------------------------------------------------------ factory
def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    resolved.ensure_dirs()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = resolved
        app.state.store = SQLiteStore(resolved.db_path)
        app.state.queue = AuditJobQueue(resolved, app.state.store)
        try:
            yield
        finally:
            await app.state.queue.shutdown()

    app = FastAPI(
        title="RepoScore v2.0 (Bridge Edition)",
        version=__version__,
        description="Evidence-based repository auditing: five factors, provenance-tagged evidence, "
        "critical-security guardrail, SSE progress stream.",
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------ health
    @app.get("/api/health")
    async def health(request: Request) -> dict:
        queue: AuditJobQueue = request.app.state.queue
        return {
            "status": "ok",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "offline_default": resolved.offline,
            "sandbox_backend": resolved.sandbox_backend,
            "max_concurrency": resolved.max_concurrency,
            "pending": len(queue.pending()),
            "time": datetime.now(timezone.utc).isoformat(),
        }

    # ------------------------------------------------------------------ audits
    @app.post("/api/audits", response_model=AuditAccepted, status_code=202)
    async def create_audit(payload: AuditRequest, request: Request) -> AuditAccepted:
        target = payload.target.strip()
        if not target:
            raise HTTPException(status_code=422, detail="target must not be empty")
        if not (Path(target).expanduser().exists() or "://" in target or target.startswith("git@")):
            raise HTTPException(
                status_code=422,
                detail="target must be an existing local directory or a git URL",
            )
        formats = tuple(f for f in payload.formats if f in {"md", "json"}) or ("md", "json")
        queue: AuditJobQueue = request.app.state.queue
        try:
            audit_id = await queue.submit(
                target,
                offline=payload.offline,
                sandbox=payload.sandbox,
                sandbox_backend=payload.sandbox_backend,
                out_dir=payload.out_dir,
                formats=formats,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return AuditAccepted(audit_id=audit_id)

    @app.get("/api/audits")
    async def list_audits(request: Request, limit: int = Query(50, ge=1, le=500)) -> dict:
        store: SQLiteStore = request.app.state.store
        summaries = store.list_audits(limit=limit)
        return {
            "count": len(summaries),
            "audits": [summary.model_dump(mode="json") for summary in summaries],
        }

    @app.get("/api/audits/{audit_id}")
    async def get_audit(audit_id: str, request: Request) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        report = store.get_report(audit_id)
        if report is None:
            row = store.get_audit_row(audit_id)
            if row is None:
                raise HTTPException(status_code=404, detail="audit not found")
            return JSONResponse(
                {
                    "audit_id": audit_id,
                    "status": row["status"],
                    "target_name": row["target_name"],
                    "target_uri": row["target_uri"],
                    "detail": "audit still in progress; no report yet",
                },
                status_code=202,
            )
        from reposcore_core.reporting import render_prompt

        payload = json.loads(render_json(report, include_derived=True))
        payload["critical_alert"] = report.alert().model_dump(mode="json")
        document = render_prompt(report)
        payload["next_build_prompt"] = {
            "task_count": len(document.tasks),
            "phases": {p: sum(1 for t in document.tasks if t.phase == p) for p in ("P0", "P1", "P2", "P3")},
            "download_url": f"/api/audits/{audit_id}/export?format=prompt",
        }
        return JSONResponse(payload)

    @app.get("/api/audits/{audit_id}/events")
    async def get_events(audit_id: str, request: Request) -> dict:
        store: SQLiteStore = request.app.state.store
        if store.get_audit_row(audit_id) is None:
            raise HTTPException(status_code=404, detail="audit not found")
        return {"audit_id": audit_id, "events": store.events_for(audit_id)}

    # -------------------------------------------------------------------- SSE
    @app.get("/api/audits/{audit_id}/stream")
    async def stream(audit_id: str, request: Request) -> StreamingResponse:
        store: SQLiteStore = request.app.state.store
        queue: AuditJobQueue = request.app.state.queue
        if store.get_audit_row(audit_id) is None:
            raise HTTPException(status_code=404, detail="audit not found")

        async def event_source() -> AsyncIterator[bytes]:
            yield _sse(
                "open",
                {"audit_id": audit_id, "server_time": datetime.now(timezone.utc).isoformat()},
            )
            # Replay anything already persisted (late joiners get the full timeline).
            replayed = store.events_for(audit_id)
            for event in replayed:
                yield _sse("stage", event)
            if replayed and replayed[-1]["stage"] in {"COMPLETED", "FAILED"}:
                yield _sse("done", {"audit_id": audit_id, "reason": "already finished"})
                return

            # Subscribe *before* re-reading so nothing published during the replay is lost. Every
            # event carries its persisted row id, so anything at or below `cursor` is a duplicate
            # and anything above it is genuinely new. A catch-up sweep after subscribing closes the
            # remaining window where the worker finishes while the replay is still being written.
            subscriber = queue.subscribe(audit_id)
            cursor = max((event.get("id") or 0 for event in replayed), default=0)
            replayed_stage_keys = {
                (event.get("stage"), event.get("status"), event.get("message")) for event in replayed
            }
            for missed in store.events_for(audit_id, after_id=cursor):
                yield _sse("stage", missed)
                cursor = max(cursor, missed.get("id") or 0)
                if missed.get("stage") in {"COMPLETED", "FAILED"}:
                    yield _sse("done", {"audit_id": audit_id, "reason": "audit finished"})
                    queue.unsubscribe(audit_id, subscriber)
                    return

            started = time.monotonic()
            last_beat = time.monotonic()
            try:
                while True:
                    if await request.is_disconnected():
                        return
                    if time.monotonic() - started > SSE_MAX_SECONDS:
                        yield _sse("done", {"audit_id": audit_id, "reason": "stream timeout"})
                        return
                    try:
                        item = await asyncio.wait_for(subscriber.get(), timeout=1.0)
                    except asyncio.TimeoutError:
                        if time.monotonic() - last_beat > SSE_HEARTBEAT_SECONDS:
                            last_beat = time.monotonic()
                            yield b": keep-alive\n\n"
                        continue
                    if item is None:
                        yield _sse("done", {"audit_id": audit_id, "reason": "audit finished"})
                        return
                    item_cursor = getattr(item, "persisted_id", None)
                    if item_cursor is not None and item_cursor <= cursor:
                        continue  # already delivered by the replay or the catch-up sweep
                    if item_cursor is not None:
                        cursor = item_cursor
                    elif item.stage in replayed_stage_keys:
                        continue
                    yield _sse("stage", item.to_sse())
                    if item.stage in {"COMPLETED", "FAILED"}:
                        payload = {"audit_id": audit_id, "reason": "audit finished"}
                        try:
                            report = store.get_report(audit_id)
                            if report is not None:
                                payload["score"] = report.overall_score
                                payload["grade"] = report.grade
                        except Exception:  # noqa: BLE001 - never break the stream
                            pass
                        yield _sse("done", payload)
                        return
            finally:
                queue.unsubscribe(audit_id, subscriber)

        return StreamingResponse(
            event_source(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # ------------------------------------------------------------------ export
    @app.get("/api/audits/{audit_id}/export")
    async def export(audit_id: str, request: Request, format: str = Query("md")) -> PlainTextResponse:
        store: SQLiteStore = request.app.state.store
        report = store.get_report(audit_id)
        if report is None:
            raise HTTPException(status_code=404, detail="audit not found or not finished")

        if format.lower() == "json":
            return PlainTextResponse(
                render_json(report, include_derived=True),
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="reposcore-{audit_id}.json"'
                },
            )
        if format.lower() in {"prompt", "build-prompt", "next_build_prompt"}:
            from reposcore_core.reporting import render_prompt

            return PlainTextResponse(
                render_prompt(report).text,
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="reposcore-{audit_id}-next-build-prompt.md"'
                },
            )
        if format.lower() in {"md", "markdown"}:
            return PlainTextResponse(
                render_markdown(report),
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="reposcore-{audit_id}.md"'
                },
            )
        raise HTTPException(status_code=422, detail="format must be md or json")

    # ---------------------------------------------------------------- static UI
    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        if not INDEX_HTML.is_file():  # pragma: no cover - packaging issue
            raise HTTPException(status_code=500, detail="dashboard asset missing")
        return FileResponse(INDEX_HTML, media_type="text/html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> JSONResponse:
        return JSONResponse(status_code=204, content=None)

    _register_schema_route(app)
    return app


def _register_schema_route(app: FastAPI) -> None:
    @app.get("/api/schema/audit-report", include_in_schema=False)
    async def report_schema() -> JSONResponse:  # pragma: no cover - introspection helper
        from reposcore_core.schemas import AuditReport

        return JSONResponse(AuditReport.model_json_schema())


def _sse(event: str, data: dict) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n".encode()


app = create_app()
