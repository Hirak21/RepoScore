"""BaseAnalyst interface, shared audit context and finding helpers."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..config import Settings
from ..ingestion.repo_loader import LoadedRepo
from ..ingestion.source_index import SourceIndex, is_test_path
from ..sandbox.profiles import DetectedTools, detect_tools
from ..sandbox.runner import DockerSandboxRunner, SandboxCommand, SandboxResult
from ..schemas.discovery import DiscoveryManifest
from ..schemas.evidence import (
    EvidenceItem,
    FactorName,
    Severity,
    ToolRun,
    ToolRunStatus,
)

Severity_t = str


@dataclass
class AuditContext:
    """Everything an analyst may read. Analysts never mutate the repository."""

    manifest: DiscoveryManifest
    index: SourceIndex
    loaded: LoadedRepo
    settings: Settings
    runner: DockerSandboxRunner
    offline: bool = True
    tools: DetectedTools = field(default_factory=DetectedTools)
    notes: list[str] = field(default_factory=list)

    @classmethod
    def build(
        cls,
        manifest: DiscoveryManifest,
        index: SourceIndex,
        loaded: LoadedRepo,
        settings: Settings,
        runner: DockerSandboxRunner,
        offline: bool = True,
    ) -> AuditContext:
        # Tool detection uses the execution root so locally installed dependencies are visible.
        tools = detect_tools(manifest, loaded.exec_root)
        return cls(
            manifest=manifest,
            index=index,
            loaded=loaded,
            settings=settings,
            runner=runner,
            offline=offline,
            tools=tools,
        )

    @property
    def exec_root(self) -> Path:
        return self.loaded.exec_root

    def sandbox_available(self) -> bool:
        return self.runner.available

    def run_command(self, command: SandboxCommand) -> SandboxResult:
        return self.runner.run(command, self.exec_root)

    def add_note(self, note: str) -> None:
        if note not in self.notes:
            self.notes.append(note)


@dataclass
class FactorDraft:
    """Mutable working set an analyst fills in; the engine turns it into a FactorResult."""

    factor: FactorName
    findings: list[EvidenceItem] = field(default_factory=list)
    tool_runs: list[ToolRun] = field(default_factory=list)
    base_score: float = 100.0
    bonuses: list[tuple[str, float]] = field(default_factory=list)
    penalties: list[tuple[str, float]] = field(default_factory=list)
    hard_caps: list[tuple[str, float]] = field(default_factory=list)
    summary_bits: list[str] = field(default_factory=list)
    skip_reasons: list[str] = field(default_factory=list)

    # ---------------------------------------------------------------- helpers
    def add(self, finding: EvidenceItem) -> EvidenceItem:
        self.findings.append(finding)
        return finding

    def check(
        self,
        check_id: str,
        status: ToolRunStatus,
        *,
        provenance: str = "STATIC_OBSERVATION",
        skip_reason: str | None = None,
        detail: str | None = None,
        command: str | None = None,
        exit_code: int | None = None,
        duration_ms: int | None = None,
        planned_weight: float = 1.0,
        applicable: bool = True,
    ) -> ToolRun:
        """Register one planned check.

        ``applicable=False`` marks a check that does not apply to this repository at all
        (no upload routes, no Dockerfile, …). It is recorded for traceability but carries zero
        planned weight, so a genuinely absent feature cannot deflate confidence.
        """
        run = ToolRun(
            check_id=check_id,
            status=status,
            provenance=provenance,  # type: ignore[arg-type]
            planned_weight=planned_weight if applicable else 0.0,
            skip_reason=skip_reason,
            detail=_clip(detail, 400),
            command=command,
            exit_code=exit_code,
            duration_ms=duration_ms,
        )
        self.tool_runs.append(run)
        if skip_reason and skip_reason not in self.skip_reasons:
            self.skip_reasons.append(skip_reason)
        return run

    def bonus(self, reason: str, points: float) -> None:
        self.bonuses.append((reason, points))

    def penalise(self, reason: str, points: float) -> None:
        self.penalties.append((reason, points))

    def cap(self, rule: str, value: float) -> None:
        self.hard_caps.append((rule, value))

    def note(self, summary: str) -> None:
        if summary not in self.summary_bits:
            self.summary_bits.append(summary)

    @property
    def planned_checks(self) -> int:
        return len(self.tool_runs)

    @property
    def skipped_checks(self) -> int:
        return sum(1 for run in self.tool_runs if run.status.value.startswith("SKIPPED") or run.status.value == "ERROR")


@dataclass
class SandboxCheckOutcome:
    """Convenience wrapper for turning a SandboxResult into a ToolRun."""

    result: SandboxResult

    @property
    def verified(self) -> bool:
        return self.result.backend == "docker" and self.result.ran

    def register(self, draft: FactorDraft, check_id: str, *, provenance: str | None = None) -> ToolRun:
        result = self.result
        if result.status.skipped:
            return draft.check(
                check_id,
                ToolRunStatus.SKIPPED_NO_DOCKER
                if result.status.value == "SKIPPED_NO_DOCKER"
                else ToolRunStatus.SKIPPED_NO_DEPS,
                provenance="VERIFIED_FACT",
                skip_reason=result.skip_reason or "check unavailable",
                command=result.command,
            )
        if result.status.value == "TIMEOUT":
            return draft.check(
                check_id,
                ToolRunStatus.SKIPPED_TIMEOUT,
                provenance="VERIFIED_FACT",
                skip_reason=f"command exceeded {result.duration_ms}ms",
                command=result.command,
            )
        chosen = provenance or ("VERIFIED_FACT" if result.ran else "STATIC_OBSERVATION")
        return draft.check(
            check_id,
            ToolRunStatus.OK if result.ok else ToolRunStatus.FAILED,
            provenance=chosen,
            detail=result.output_tail(300) or None,
            command=result.command,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
        )


class BaseAnalyst(ABC):
    """Contract implemented by all five analyst modules."""

    factor: FactorName
    display_name: str

    @abstractmethod
    def analyze(self, ctx: AuditContext) -> FactorDraft:
        """Return the factor draft. Must be deterministic and side-effect free."""

    # ------------------------------------------------------------- utilities
    def finding(
        self,
        *,
        severity: Severity,
        provenance: str,
        confidence: float,
        rule_id: str,
        title: str,
        description: str,
        remediation: str,
        tool_source: str,
        file_path: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        snippet: str | None = None,
        raw_tool_output: str | None = None,
    ) -> EvidenceItem:
        return EvidenceItem(
            factor=self.factor,
            severity=severity,
            provenance=provenance,  # type: ignore[arg-type]
            confidence=confidence,
            rule_id=rule_id,
            title=title,
            description=description,
            remediation=remediation,
            tool_source=tool_source,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            snippet=snippet,
            raw_tool_output=raw_tool_output,
        )

    def file_finding(
        self,
        ctx: AuditContext,
        *,
        match_path: str,
        line: int,
        severity: Severity,
        rule_id: str,
        title: str,
        description: str,
        remediation: str,
        tool_source: str = "heuristic-ast",
        provenance: str = "STATIC_OBSERVATION",
        confidence: float = 0.8,
        context_lines: int = 1,
        raw_tool_output: str | None = None,
    ) -> EvidenceItem:
        lines = ctx.index.lines(match_path)
        start = max(1, line - context_lines)
        end = min(len(lines) or line, line + context_lines)
        snippet = "\n".join(lines[start - 1 : end])
        return self.finding(
            severity=severity,
            provenance=provenance,
            confidence=confidence,
            rule_id=rule_id,
            title=title,
            description=description,
            remediation=remediation,
            tool_source=tool_source,
            file_path=match_path,
            line_start=line,
            line_end=end,
            snippet=snippet,
            raw_tool_output=raw_tool_output,
        )

    @staticmethod
    def dedupe(findings: Iterable[EvidenceItem]) -> list[EvidenceItem]:
        seen: dict[str, EvidenceItem] = {}
        for finding in findings:
            key = f"{finding.rule_id}|{finding.file_path}|{finding.line_start}"
            seen.setdefault(key, finding)
        return list(seen.values())


# --------------------------------------------------------------------- helpers
PLACEHOLDER_VALUES = re.compile(
    r"(?i)(your[_-]?(?:api[_-]?)?(?:key|token|secret)|changeme|change[_-]me|placeholder|"
    r"example|dummy|sample|xxxx+|\*\*\*|\.\.\.|<[a-z_]+>|test[_-]?key|fake|redacted|"
    r"process\.env|os\.getenv|import\.meta\.env|env\[|\$\{)"
)


def is_placeholder(value: str) -> bool:
    """True when a matched secret is obviously a placeholder and must not be reported."""
    stripped = value.strip().strip("\"'`")
    if len(stripped) < 8:
        return True
    return bool(PLACEHOLDER_VALUES.search(stripped))


def is_test_file(path: str) -> bool:
    return is_test_path(path)


def _clip(text: str | None, limit: int) -> str | None:
    if text is None:
        return None
    text = text.strip()
    return text if len(text) <= limit else text[:limit] + "…"
