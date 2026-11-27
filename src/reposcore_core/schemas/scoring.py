"""Scoring schemas: FactorResult, CriticalAlert, AuditReport."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .discovery import DiscoveryManifest
from .evidence import EvidenceItem, FactorName, ToolRun


class FactorResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    factor: FactorName
    weight: float = Field(ge=0.0, le=1.0)
    raw_score: float = Field(ge=0.0, le=100.0)
    weighted_contribution: float = 0.0
    confidence: float = Field(ge=0.0, le=1.0)
    checks_run: int = 0
    checks_skipped: int = 0
    skip_reasons: list[str] = Field(default_factory=list)
    summary: str = ""
    findings: list[EvidenceItem] = Field(default_factory=list)
    tool_runs: list[ToolRun] = Field(default_factory=list)
    penalty_applied: float = 0.0
    bonus_applied: float = 0.0
    capped_by_rule: str | None = None

    @model_validator(mode="after")
    def _derive_weighted(self) -> FactorResult:
        self.weighted_contribution = round(self.raw_score * self.weight, 4)
        if not self.checks_run and not self.checks_skipped:
            self.checks_run = sum(
                1 for run in self.tool_runs if not run.status.value.startswith("SKIPPED")
            )
            self.checks_skipped = sum(
                1 for run in self.tool_runs if run.status.value.startswith("SKIPPED")
            )
        return self

    def findings_sorted(self) -> list[EvidenceItem]:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        return sorted(self.findings, key=lambda f: (order[f.severity], f.file_path or ""))


class CriticalAlert(BaseModel):
    """Compact banner view of the triggered critical findings (spec §3 guardrail)."""

    model_config = ConfigDict(extra="forbid")

    triggered: bool = False
    cap_applied: str | None = None
    count: int = 0
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str = ""


class AuditReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audit_id: str
    schema_version: str = "2.0-bridge"
    target_name: str
    target_uri: str
    started_at: datetime
    completed_at: datetime
    offline_mode: bool = True
    sandbox_available: bool = False
    manifest: DiscoveryManifest
    overall_score: float = Field(ge=0.0, le=100.0)
    uncapped_score: float = Field(ge=0.0, le=100.0)
    overall_confidence: float = Field(ge=0.0, le=1.0)
    grade: Literal["A+", "A", "B", "C", "D", "F"]
    production_ready: bool
    critical_alerts: list[EvidenceItem] = Field(default_factory=list)
    cap_applied: str | None = None
    factors: dict[str, FactorResult] = Field(default_factory=dict)
    executive_summary: str = ""
    top_priorities: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    status: Literal["COMPLETED", "FAILED", "PARTIAL"] = "COMPLETED"

    def alert(self) -> CriticalAlert:
        ids = [finding.id for finding in self.critical_alerts]
        if ids:
            cap_note = (
                f"composite capped at 59 (final {self.overall_score:.0f}/100, grade {self.grade})"
                if self.cap_applied
                else f"composite {self.overall_score:.0f}/100 (grade {self.grade})"
            )
            summary = (
                f"{len(ids)} critical security finding(s) — production is BLOCKED; {cap_note}."
            )
        else:
            summary = "No critical security findings."
        return CriticalAlert(
            triggered=bool(ids),
            cap_applied=self.cap_applied,
            count=len(ids),
            evidence_ids=ids,
            summary=summary,
        )

    def all_findings(self) -> list[EvidenceItem]:
        out: list[EvidenceItem] = []
        for factor in self.factors.values():
            out.extend(factor.findings)
        return out

    def evidence_by_id(self) -> dict[str, EvidenceItem]:
        return {f.id: f for f in self.all_findings()}


class AuditSummary(BaseModel):
    """Lightweight row used by `GET /api/audits` and `reposcore list`."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    target_name: str
    target_uri: str
    status: str
    overall_score: float | None = None
    overall_confidence: float | None = None
    grade: str | None = None
    production_ready: bool | None = None
    created_at: datetime | None = None
    completed_at: datetime | None = None
