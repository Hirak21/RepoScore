"""Audit orchestrator — drives the stage machine and assembles the AuditReport.

Stage order (docs/01_ARCHITECTURE_SPEC.md §2):
QUEUED → INGESTING → DISCOVERING → SECURITY_AUDIT → CODE_QUALITY_AUDIT →
FUNCTIONALITY_AUDIT → TESTING_AUDIT → DOCS_DEVOPS_AUDIT → SYNTHESIZING → SCORING →
COMPLETED | FAILED
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from .analysts import ANALYSTS, AuditContext, BaseAnalyst, FactorDraft
from .config import Settings, get_settings
from .constants import FACTOR_WEIGHTS
from .ingestion import RepoLoader, RepoLoadError, discover
from .ingestion.repo_loader import LoadedRepo
from .llm.provider import LLMProvider
from .llm.synthesizer import Synthesizer
from .reporting import write_reports
from .sandbox.runner import DockerSandboxRunner
from .schemas.events import AuditStageEvent
from .schemas.scoring import AuditReport, FactorResult
from .scoring import ConfidenceCalculator, calibrate_factor, score_audit
from .storage.sqlite_store import SQLiteStore

EventSink = Callable[[AuditStageEvent], None]

STAGE_FOR_ANALYST = {
    "security": "SECURITY_AUDIT",
    "code_quality": "CODE_QUALITY_AUDIT",
    "functionality": "FUNCTIONALITY_AUDIT",
    "testing": "TESTING_AUDIT",
    "docs_devops": "DOCS_DEVOPS_AUDIT",
}


@dataclass
class AuditOptions:
    target: str
    audit_id: str | None = None  # caller-supplied id (API/worker); generated when omitted
    offline: bool = True
    sandbox: bool = True
    sandbox_backend: str | None = None
    out_dir: Path | None = None
    formats: tuple[str, ...] = ("md", "json")
    write_prompt: bool = True  # emit next_build_prompt.md beside the report
    keep_workspace: bool = False
    allow_dep_install: bool = False


@dataclass
class AuditResult:
    report: AuditReport
    markdown: str = ""
    report_paths: dict[str, Path] = field(default_factory=dict)


class Orchestrator:
    """Runs one audit end-to-end. Safe to call from the CLI or from an asyncio worker."""

    def __init__(
        self,
        settings: Settings | None = None,
        store: SQLiteStore | None = None,
        event_sink: EventSink | None = None,
        llm_provider: LLMProvider | None = None,
        runner: DockerSandboxRunner | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteStore(self.settings.db_path)
        self.event_sink = event_sink
        backend = (
            self.settings.sandbox_backend
            if self.settings.sandbox_backend != "docker"
            else "docker"
        )
        self.runner = runner or DockerSandboxRunner(self.settings, backend=backend)
        self.llm_provider = llm_provider

    # ------------------------------------------------------------------ events
    def _emit(
        self,
        audit_id: str,
        stage: str,
        status: str,
        message: str,
        progress: float | None = None,
        payload: dict | None = None,
    ) -> None:
        event = AuditStageEvent(
            audit_id=audit_id,
            stage=stage,  # type: ignore[arg-type]
            status=status,  # type: ignore[arg-type]
            message=message,
            progress=progress,
            payload=payload or {},
        )
        try:
            row_id = self.store.append_event(event)
            if row_id is not None:
                # The SSE layer needs the cursor to tell replayed events from live ones.
                event.persisted_id = int(row_id)
        except Exception:  # noqa: BLE001 - persistence must never break an audit
            pass
        if self.event_sink is not None:
            self.event_sink(event)

    # ------------------------------------------------------------------- public
    async def run(self, options: AuditOptions) -> AuditResult:
        settings = self.settings
        audit_id = options.audit_id or uuid.uuid4().hex[:16]
        started = datetime.now(timezone.utc)

        loaded: LoadedRepo | None = None
        # The audits row must exist before any stage_events row references it (FK).
        self.store.create_audit(
            audit_id=audit_id, target_uri=options.target, target_name=_guess_name(options.target)
        )
        self._emit(audit_id, "QUEUED", "STARTED", f"queued {options.target}")

        try:
            # ---------------------------------------------------------- INGESTING
            self._emit(audit_id, "INGESTING", "STARTED", "copying target into isolated workspace")
            loader = RepoLoader(
                max_files=settings.max_repo_files,
                max_bytes=settings.max_repo_bytes,
                clone_depth=settings.clone_depth,
                keep_workspace=options.keep_workspace,
            )
            loaded = await asyncio.to_thread(loader.load, options.target)
            self.store.update_status(audit_id, "INGESTING")
            self._emit(
                audit_id,
                "INGESTING",
                "COMPLETED",
                f"{len(loaded.files)} files, {loaded.total_bytes / 1024:.0f} KiB ingested",
                progress=0.1,
                payload={"files": len(loaded.files), "bytes": loaded.total_bytes},
            )

            # --------------------------------------------------------- DISCOVERING
            self._emit(audit_id, "DISCOVERING", "STARTED", "detecting stacks and entry points")
            manifest, index, discovery_run = await asyncio.to_thread(discover, loaded)
            self.store.update_status(
                audit_id, "DISCOVERING", manifest_json=manifest.model_dump(mode="json")
            )
            self._emit(
                audit_id,
                "DISCOVERING",
                "COMPLETED",
                f"{len(manifest.stacks)} stack signals · {len(manifest.route_files)} route files · "
                f"{len(manifest.test_files)} test files",
                progress=0.2,
                payload={
                    "stacks": manifest.stack_names,
                    "databases": manifest.databases,
                    "languages": [lang.model_dump() for lang in manifest.languages[:5]],
                    "entry_points": [e.path for e in manifest.entry_points[:6]],
                },
            )

            # ------------------------------------------------------- analyst stages
            # Per-run backend wins over the instance default: the API and the CLI both let a caller
            # pick docker/subprocess/none for a single audit.
            if not options.sandbox:
                requested = "none"
            else:
                requested = options.sandbox_backend or self.runner.backend
            runner = (
                self.runner
                if self.runner.backend == requested
                else DockerSandboxRunner(settings, backend=requested)
            )
            sandbox_available, sandbox_reason = runner.availability()
            ctx = AuditContext.build(
                manifest=manifest,
                index=index,
                loaded=loaded,
                settings=settings,
                runner=runner,
                offline=options.offline,
            )
            self._emit(
                audit_id,
                "SECURITY_AUDIT",
                "PROGRESS",
                f"sandbox backend: {runner.backend} ({sandbox_reason})",
            )

            drafts: dict[str, FactorDraft] = {}
            analyst_classes: dict[str, type[BaseAnalyst]] = {cls.factor: cls for cls in ANALYSTS}
            order = ("security", "code_quality", "functionality", "testing", "docs_devops")
            for position, factor_name in enumerate(order):
                stage = STAGE_FOR_ANALYST[factor_name]
                analyst = analyst_classes[factor_name]()
                self._emit(audit_id, stage, "STARTED", f"{analyst.display_name} audit started")
                draft = await asyncio.to_thread(analyst.analyze, ctx)
                drafts[factor_name] = draft
                self.store.update_status(audit_id, stage)

                notes = "; ".join(draft.summary_bits[:2]) or "no summary"
                self._emit(
                    audit_id,
                    stage,
                    "COMPLETED",
                    f"{len(draft.findings)} finding(s) · {draft.skipped_checks} skipped check(s)",
                    progress=0.2 + 0.1 * (position + 1),
                    payload={
                        "factor": factor_name,
                        "findings": len(draft.findings),
                        "critical": sum(1 for f in draft.findings if f.severity == "CRITICAL"),
                        "skipped": draft.skipped_checks,
                        "notes": notes[:300],
                    },
                )

            # --------------------------------------------------------- factor results
            factor_results: dict[str, FactorResult] = {}
            for factor_name, draft in drafts.items():
                calibration = calibrate_factor(
                    draft.base_score,
                    draft.findings,
                    draft.bonuses,
                    draft.penalties,
                    draft.hard_caps,
                )
                factor_results[factor_name] = FactorResult(
                    factor=factor_name,  # type: ignore[arg-type]
                    weight=FACTOR_WEIGHTS[factor_name],
                    raw_score=calibration.raw_score,
                    confidence=0.0,
                    summary=_factor_summary(draft, calibration),
                    findings=draft.findings,
                    tool_runs=draft.tool_runs,
                    skip_reasons=draft.skip_reasons,
                    penalty_applied=calibration.penalty_total,
                    capped_by_rule=calibration.capped_by,
                    bonus_applied=sum(points for _, points in draft.bonuses),
                )

            has_sast_skips = any(
                run.status.value == "SKIPPED_NO_DOCKER"
                for draft in drafts.values()
                for run in draft.tool_runs
            )
            if has_sast_skips:
                for stage in ("SECURITY_AUDIT", "CODE_QUALITY_AUDIT", "FUNCTIONALITY_AUDIT", "TESTING_AUDIT"):
                    self._emit(
                        audit_id,
                        stage,
                        "WARNING",
                        "one or more execution checks were skipped (see skip reasons)",
                    )

            # -------------------------------------------------------- SYNTHESIZING
            self._emit(audit_id, "SYNTHESIZING", "STARTED", "assembling executive verdict")
            scoring_preview = score_audit(
                {name: result.model_copy(deep=True) for name, result in factor_results.items()}
            )
            provider = self.llm_provider or LLMProvider(settings)
            synthesizer = Synthesizer(provider)
            try:
                synthesis = await synthesizer.synthesize(
                    manifest,
                    scoring_preview.factors,
                    overall_score=scoring_preview.overall_score,
                    overall_confidence=scoring_preview.overall_confidence,
                    cap_applied=scoring_preview.cap_applied,
                    offline=options.offline or not provider.enabled,
                    uncapped_score=scoring_preview.uncapped_score,
                )
            except Exception as exc:  # noqa: BLE001 - synthesis must never fail the audit
                synthesis = synthesizer.deterministic(
                    manifest,
                    scoring_preview.factors,
                    [],
                    overall_score=scoring_preview.overall_score,
                    overall_confidence=scoring_preview.overall_confidence,
                    cap_applied=scoring_preview.cap_applied,
                    uncapped_score=scoring_preview.uncapped_score,
                )
                synthesis.warning = f"synthesis failed ({type(exc).__name__}); template used"
            self._emit(
                audit_id,
                "SYNTHESIZING",
                "COMPLETED" if synthesis.source == "deterministic" else "COMPLETED",
                f"summary source: {synthesis.source}"
                + (f" ({synthesis.warning})" if synthesis.warning else ""),
                progress=0.8,
            )

            # -------------------------------------------------------------- SCORING
            self._emit(audit_id, "SCORING", "STARTED", "computing weighted composite")
            outcome = score_audit(factor_results, ConfidenceCalculator())
            self.store.update_status(
                audit_id,
                "SCORING",
                overall_score=outcome.overall_score,
                overall_confidence=outcome.overall_confidence,
                grade=outcome.grade,
                production_ready=1 if outcome.production_ready else 0,
            )
            self._emit(
                audit_id,
                "SCORING",
                "COMPLETED",
                f"score {outcome.overall_score:.1f}/100 · grade {outcome.grade}"
                + (f" · capped by {outcome.cap_applied}" if outcome.cap_applied else ""),
                progress=0.92,
                payload={
                    "overall_score": outcome.overall_score,
                    "uncapped_score": outcome.uncapped_score,
                    "grade": outcome.grade,
                    "confidence": outcome.overall_confidence,
                    "cap_applied": outcome.cap_applied,
                    "factors": {
                        name: {
                            "raw_score": factor.raw_score,
                            "weight": factor.weight,
                            "weighted": factor.weighted_contribution,
                            "confidence": factor.confidence,
                        }
                        for name, factor in outcome.factors.items()
                    },
                },
            )

            completed = datetime.now(timezone.utc)
            warnings = list(outcome.warnings)
            if synthesis.warning:
                warnings.append(synthesis.warning)
            if not sandbox_available:
                warnings.append(
                    f"SANDBOX_UNAVAILABLE: {sandbox_reason}. Build, typecheck and test execution were "
                    "skipped, so execution-dependent findings are unverified."
                )

            report = AuditReport(
                audit_id=audit_id,
                target_name=manifest.target_name,
                target_uri=loaded.sanitized_uri,
                started_at=started,
                completed_at=completed,
                offline_mode=options.offline or not provider.enabled,
                sandbox_available=sandbox_available,
                manifest=manifest,
                overall_score=outcome.overall_score,
                uncapped_score=outcome.uncapped_score,
                overall_confidence=outcome.overall_confidence,
                grade=outcome.grade,  # type: ignore[arg-type]
                production_ready=outcome.production_ready,
                critical_alerts=outcome.critical_alerts,
                cap_applied=outcome.cap_applied,
                factors=outcome.factors,
                executive_summary=synthesis.verdict,
                top_priorities=synthesis.top_priorities,
                warnings=warnings,
                status="COMPLETED",
            )

            paths: dict[str, Path] = {}
            if options.out_dir is not None:
                try:
                    paths = await asyncio.to_thread(
                        write_reports,
                        report,
                        options.out_dir,
                        options.formats,
                        write_prompt=options.write_prompt,
                    )
                except OSError as exc:
                    report.warnings.append(f"report export failed: {exc}")

            self.store.save_report(report)
            self._emit(
                audit_id,
                "COMPLETED",
                "COMPLETED",
                f"{report.overall_score:.1f}/100 · {report.grade} · "
                f"{len(report.critical_alerts)} critical alert(s)",
                progress=1.0,
                payload={
                    "overall_score": report.overall_score,
                    "grade": report.grade,
                    "production_ready": report.production_ready,
                    "critical_alerts": len(report.critical_alerts),
                    "reports": {key: str(value) for key, value in paths.items()},
                },
            )
            return AuditResult(report=report, report_paths=paths)

        except RepoLoadError as exc:
            self._fail(audit_id, "INGESTING", str(exc), self.store)
            raise
        except Exception as exc:  # noqa: BLE001
            self._fail(audit_id, "FAILED", f"{type(exc).__name__}: {exc}", self.store)
            raise
        finally:
            if loaded is not None and not options.keep_workspace:
                loaded.cleanup()

    def _fail(self, audit_id: str, stage: str, message: str, store: SQLiteStore) -> None:
        try:
            store.update_status(audit_id, "FAILED")
        except Exception:  # noqa: BLE001
            pass
        self._emit(audit_id, "FAILED", "FAILED", message)


def _factor_summary(draft: FactorDraft, calibration) -> str:
    parts: list[str] = list(draft.summary_bits[:3])
    if calibration.deductions:
        worst = sorted(calibration.deductions, key=lambda d: d.points, reverse=True)[:3]
        parts.append(
            "Largest deductions: "
            + ", ".join(f"{d.rule_id} −{d.points:.0f}" for d in worst)
        )
    if draft.bonuses:
        parts.append(
            "Credits: " + ", ".join(f"{reason} +{points:.0f}" for reason, points in draft.bonuses[:3])
        )
    if calibration.capped_by:
        parts.append(f"Score capped by rule {calibration.capped_by}.")
    if draft.skip_reasons:
        parts.append(f"{len(draft.skip_reasons)} check(s) skipped.")
    return " ".join(parts) or "No findings."


def _guess_name(target: str) -> str:
    cleaned = target.rstrip("/\\")
    return Path(cleaned).name or "repository"


def run_sync(options: AuditOptions, **kwargs) -> AuditResult:
    """Blocking helper for the CLI."""
    orchestrator = Orchestrator(**kwargs)
    return asyncio.run(orchestrator.run(options))
