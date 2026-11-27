"""Evidence primitives — the provenance contract of RepoScore."""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ProvenanceTier = Literal["VERIFIED_FACT", "STATIC_OBSERVATION", "AI_INTERPRETATION"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
FactorName = Literal["security", "code_quality", "functionality", "testing", "docs_devops"]

FACTOR_NAMES: tuple[str, ...] = (
    "security",
    "code_quality",
    "functionality",
    "testing",
    "docs_devops",
)
PROVENANCE_TIERS: tuple[str, ...] = (
    "VERIFIED_FACT",
    "STATIC_OBSERVATION",
    "AI_INTERPRETATION",
)
SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Confidences assigned to each provenance tier by the confidence engine.
PROVENANCE_VERIFICATION_WEIGHT: dict[str, float] = {
    "VERIFIED_FACT": 1.0,
    "STATIC_OBSERVATION": 0.75,
    "AI_INTERPRETATION": 0.50,
}


class ToolRunStatus(str, Enum):
    """Outcome of a single planned check."""

    OK = "OK"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    SKIPPED_NO_DOCKER = "SKIPPED_NO_DOCKER"
    SKIPPED_NO_DEPS = "SKIPPED_NO_DEPS"
    SKIPPED_TIMEOUT = "SKIPPED_TIMEOUT"
    ERROR = "ERROR"


# Deterministic redaction of secret material inside snippets/tool output.
# Deterministic redaction of secret material inside snippets/tool output.
# (pattern, replacement) — every replacement keeps at most the first 4 characters of the secret.
_SECRET_REDACTIONS: list[tuple[re.Pattern[str], object]] = [
    (
        re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)"),
        "***REDACTED_PRIVATE_KEY***",
    ),
    # scheme://user:password@host -> username kept, password masked
    (
        re.compile(r"(://[^:/\s@\"']{1,64}:)([^@\s/\"']{3,})(@)"),
        lambda m: f"{m.group(1)}{m.group(2)[:4]}***REDACTED***{m.group(3)}",
    ),
    (re.compile(r"(sk-[A-Za-z0-9_\-]{4})[A-Za-z0-9_\-]{6,}"), lambda m: f"{m.group(1)}***REDACTED***"),
    (re.compile(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{12,}"), lambda m: f"{m.group(1)}***REDACTED***"),
    (re.compile(r"(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]{10,}"), lambda m: f"{m.group(1)}***REDACTED***"),
    (re.compile(r"(xox[baprs]-[A-Za-z0-9]{4})[A-Za-z0-9\-]{6,}"), lambda m: f"{m.group(1)}***REDACTED***"),
    (re.compile(r"(AIza[0-9A-Za-z_\-]{4})[0-9A-Za-z_\-]{10,}"), lambda m: f"{m.group(1)}***REDACTED***"),
    (
        re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"']?)([^\s\"',;]{6,})"),
        lambda m: f"{m.group(1)}{m.group(2)[:4]}***REDACTED***",
    ),
]


def redact(text: str | None, max_len: int = 600) -> str | None:
    """Mask secret tokens: keep at most the first 4 chars, append ``***REDACTED***``."""
    if text is None:
        return None
    out = text
    for pattern, replacement in _SECRET_REDACTIONS:
        out = pattern.sub(replacement, out)  # type: ignore[arg-type]
    out = out.strip()
    if len(out) > max_len:
        out = out[:max_len] + " […truncated]"
    return out


class FileLocation(BaseModel):
    """Repo-relative location of a finding."""

    model_config = ConfigDict(extra="forbid")

    path: str
    line_start: int | None = None
    line_end: int | None = None


class EvidenceItem(BaseModel):
    """A single auditable finding. Provenance is mandatory and never inferred."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default="", description="Deterministic hash or UUID")
    factor: FactorName
    severity: Severity
    provenance: ProvenanceTier
    confidence: float = Field(ge=0.0, le=1.0)
    rule_id: str
    title: str
    description: str
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    snippet: str | None = None
    remediation: str
    tool_source: str
    raw_tool_output: str | None = None

    @field_validator("snippet", "raw_tool_output")
    @classmethod
    def _redact_on_construction(cls, v: str | None) -> str | None:
        return redact(v)

    @model_validator(mode="after")
    def _fill_deterministic_id(self) -> EvidenceItem:
        if not self.id:
            basis = "|".join(
                [
                    self.factor,
                    self.rule_id,
                    self.file_path or "",
                    str(self.line_start or ""),
                    self.title,
                ]
            )
            self.id = "ev_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
        return self

    def location(self) -> FileLocation | None:
        if not self.file_path:
            return None
        return FileLocation(
            path=self.file_path, line_start=self.line_start, line_end=self.line_end
        )

    def label(self) -> str:
        """Human-facing location string, e.g. ``server/routes/upload.ts:42``."""
        if not self.file_path:
            return "(repository-wide)"
        if self.line_start:
            return f"{self.file_path}:{self.line_start}"
        return self.file_path


class ToolRun(BaseModel):
    """Record of one planned check inside a factor (drives the confidence engine)."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    status: ToolRunStatus
    provenance: ProvenanceTier = "STATIC_OBSERVATION"
    planned_weight: float = 1.0
    achieved_weight: float = 0.0
    skip_reason: str | None = None
    detail: str | None = None
    command: str | None = None
    exit_code: int | None = None
    duration_ms: int | None = None

    @model_validator(mode="after")
    def _derive_achieved(self) -> ToolRun:
        if self.status in {
            ToolRunStatus.SKIPPED,
            ToolRunStatus.SKIPPED_NO_DOCKER,
            ToolRunStatus.SKIPPED_NO_DEPS,
            ToolRunStatus.SKIPPED_TIMEOUT,
            ToolRunStatus.ERROR,
        }:
            self.achieved_weight = 0.0
        elif self.provenance == "VERIFIED_FACT":
            self.achieved_weight = 1.0
        elif self.provenance == "STATIC_OBSERVATION":
            self.achieved_weight = 0.75
        else:
            self.achieved_weight = 0.50
        return self
