"""In-process bounded background audit runner.

Design (single-node bridge edition):
* One asyncio queue + a semaphore of ``settings.max_concurrency`` (default **1**) — a queued audit
  waits cleanly in FIFO order instead of overloading an 8GB host.
* Events are persisted through ``SQLiteStore`` *and* fanned out to live SSE subscribers, so a
  late-joining browser still receives the full timeline by replaying the store first.
* No Redis, no Celery: a single process owns the queue.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from reposcore_core.config import Settings, get_settings
from reposcore_core.orchestrator import AuditOptions, Orchestrator
from reposcore_core.schemas.events import AuditStageEvent
from reposcore_core.storage.sqlite_store import SQLiteStore


@dataclass
class Submission:
    audit_id: str
    target: str
    offline: bool
    sandbox: bool
    sandbox_backend: str | None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class AuditJobQueue:
    """Serialised audit executor with SSE fan-out."""

    def __init__(self, settings: Settings | None = None, store: SQLiteStore | None = None) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteStore(self.settings.db_path)
        self._semaphore = asyncio.Semaphore(max(1, self.settings.max_concurrency))
        self._subscribers: dict[str, set[asyncio.Queue]] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._pending: dict[str, Submission] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ submit
    async def submit(
        self,
        target: str,
        *,
        offline: bool | None = None,
        sandbox: bool = True,
        sandbox_backend: str | None = None,
        out_dir: str | None = None,
        formats: tuple[str, ...] = ("md", "json"),
    ) -> str:
        target = (target or "").strip()
        if not target:
            raise ValueError("target must be a non-empty local path or git URL")

        audit_id = uuid.uuid4().hex[:16]
        offline_mode = self.settings.offline if offline is None else bool(offline)
        submission = Submission(
            audit_id=audit_id,
            target=target,
            offline=offline_mode,
            sandbox=sandbox,
            sandbox_backend=sandbox_backend,
        )
        async with self._lock:
            self._pending[audit_id] = submission

        # Register the row immediately so the UI can poll/stream straight away.
        self.store.create_audit(audit_id, target, _name_for(target), status="QUEUED")
        self._publish(
            AuditStageEvent(
                audit_id=audit_id,
                stage="QUEUED",
                status="STARTED",
                message=f"queued '{target}' (concurrency={self.settings.max_concurrency})",
            )
        )
        self._tasks[audit_id] = asyncio.create_task(
            self._execute(submission, out_dir, formats), name=f"audit-{audit_id}"
        )
        return audit_id

    async def _execute(
        self, submission: Submission, out_dir: str | None, formats: tuple[str, ...]
    ) -> None:
        from pathlib import Path

        async with self._semaphore:
            orchestrator = Orchestrator(
                settings=self.settings,
                store=self.store,
                event_sink=self._publish,
            )
            runner_backend = submission.sandbox_backend or self.settings.sandbox_backend
            from reposcore_core.sandbox.runner import DockerSandboxRunner

            orchestrator.runner = DockerSandboxRunner(
                self.settings, backend="none" if not submission.sandbox else runner_backend
            )
            options = AuditOptions(
                target=submission.target,
                audit_id=submission.audit_id,
                offline=submission.offline,
                sandbox=submission.sandbox,
                sandbox_backend=runner_backend,
                out_dir=Path(out_dir) if out_dir else self.settings.report_dir,
                formats=formats,
            )
            try:
                await orchestrator.run(options)
            except Exception as exc:  # noqa: BLE001 - never let a background task die silently
                from reposcore_core.schemas.events import AuditStageEvent as _Event

                message = f"{type(exc).__name__}: {exc}"
                try:
                    self.store.update_status(submission.audit_id, "FAILED")
                    self.store.append_event(
                        _Event(
                            audit_id=submission.audit_id,
                            stage="FAILED",
                            status="FAILED",
                            message=message,
                        )
                    )
                except Exception:  # noqa: BLE001 - best effort persistence
                    pass
                self._publish(
                    AuditStageEvent(
                        audit_id=submission.audit_id,
                        stage="FAILED",
                        status="FAILED",
                        message=message,
                    )
                )
            finally:
                async with self._lock:
                    self._pending.pop(submission.audit_id, None)
                self._close_stream(submission.audit_id)

    # ------------------------------------------------------------- subscriptions
    def subscribe(self, audit_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=512)
        self._subscribers.setdefault(audit_id, set()).add(queue)
        return queue

    def unsubscribe(self, audit_id: str, queue: asyncio.Queue) -> None:
        subscribers = self._subscribers.get(audit_id)
        if subscribers:
            subscribers.discard(queue)
            if not subscribers:
                self._subscribers.pop(audit_id, None)

    def _publish(self, event: AuditStageEvent) -> None:
        for queue in list(self._subscribers.get(event.audit_id, ())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:  # pragma: no cover - slow consumer
                pass

    def _close_stream(self, audit_id: str) -> None:
        for queue in list(self._subscribers.get(audit_id, ())):
            try:
                queue.put_nowait(None)  # sentinel: stream complete
            except asyncio.QueueFull:  # pragma: no cover
                pass

    # -------------------------------------------------------------------- state
    def is_running(self, audit_id: str) -> bool:
        task = self._tasks.get(audit_id)
        return bool(task and not task.done())

    def pending(self) -> list[Submission]:
        return list(self._pending.values())

    def replay(self, audit_id: str) -> list[dict]:
        return self.store.events_for(audit_id)

    async def wait(self, audit_id: str, timeout: float = 600.0) -> None:
        task = self._tasks.get(audit_id)
        if task is not None:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout)

    async def shutdown(self) -> None:
        for task in list(self._tasks.values()):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()


def _name_for(target: str) -> str:
    from pathlib import Path

    return Path(target.rstrip("/\\")).name or "repository"


_queue_singleton: AuditJobQueue | None = None


def get_queue(settings: Settings | None = None) -> AuditJobQueue:
    global _queue_singleton
    if _queue_singleton is None:
        _queue_singleton = AuditJobQueue(settings)
    return _queue_singleton


def reset_queue() -> None:
    global _queue_singleton
    _queue_singleton = None
