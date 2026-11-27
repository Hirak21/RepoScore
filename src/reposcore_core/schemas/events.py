"""Audit stage events — shared by CLI progress, SQLite stage_logs and SSE."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AuditStage = Literal[
    "QUEUED",
    "INGESTING",
    "DISCOVERING",
    "SECURITY_AUDIT",
    "CODE_QUALITY_AUDIT",
    "FUNCTIONALITY_AUDIT",
    "TESTING_AUDIT",
    "DOCS_DEVOPS_AUDIT",
    "SYNTHESIZING",
    "SCORING",
    "COMPLETED",
    "FAILED",
]

STAGE_SEQUENCE: tuple[str, ...] = (
    "QUEUED",
    "INGESTING",
    "DISCOVERING",
    "SECURITY_AUDIT",
    "CODE_QUALITY_AUDIT",
    "FUNCTIONALITY_AUDIT",
    "TESTING_AUDIT",
    "DOCS_DEVOPS_AUDIT",
    "SYNTHESIZING",
    "SCORING",
    "COMPLETED",
)

StageStatus = Literal["STARTED", "PROGRESS", "COMPLETED", "SKIPPED", "FAILED", "WARNING"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AuditStageEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audit_id: str
    stage: AuditStage
    status: StageStatus
    message: str = ""
    progress: float | None = Field(default=None, ge=0.0, le=1.0)
    payload: dict = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=_now)
    # Persistence cursor, set by the store after the row is written. Deliberately excluded from
    # the serialised payload so the SSE wire contract is unchanged.
    persisted_id: int | None = Field(default=None, exclude=True, repr=False)

    def to_sse(self) -> dict:
        return {
            "audit_id": self.audit_id,
            "stage": self.stage,
            "status": self.status,
            "message": self.message,
            "progress": self.progress,
            "payload": _jsonable(self.payload),
            "timestamp": self.timestamp.isoformat(),
            "sequence": STAGE_SEQUENCE.index(self.stage) if self.stage in STAGE_SEQUENCE else -1,
        }


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)
