"""Deterministic five-factor scoring engine with the Critical Security Cap.

Math (docs/02_SCORING_RUBRIC.md):
    factor_raw = clamp(base + bonuses - penalties, 0, 100)   [then factor hard caps]
    weighted   = sum(factor_raw * weight)
    overall    = min(weighted, 59.0)  if a critical security finding is present
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..constants import (
    CRITICAL_CAP_LABEL,
    CRITICAL_CAP_VALUE,
    CRITICAL_MIN_CONFIDENCE,
    FACTOR_WEIGHTS,
    PRODUCTION_READY_MIN_CONFIDENCE,
    PRODUCTION_READY_MIN_SCORE,
    SEVERITY_BAND_CAP,
    SEVERITY_DEDUCTION,
    SEVERITY_ORDER,
    grade_for,
)
from ..schemas.evidence import EvidenceItem, FactorName
from ..schemas.scoring import FactorResult
from .confidence import ConfidenceCalculator


@dataclass
class DeductionDetail:
    rule_id: str
    severity: str
    count: int
    points: float


@dataclass
class FactorCalibration:
    """Result of applying severity bands to a factor's findings."""

    raw_score: float
    deductions: list[DeductionDetail] = field(default_factory=list)
    penalty_total: float = 0.0
    capped_by: str | None = None


def calibrate_factor(
    base_score: float,
    findings: list[EvidenceItem],
    bonuses: list[tuple[str, float]] | None = None,
    penalties: list[tuple[str, float]] | None = None,
    hard_caps: list[tuple[str, float]] | None = None,
) -> FactorCalibration:
    """Apply severity deduction bands (with per-rule and per-band caps) and bonuses."""
    per_rule: dict[tuple[str, str], int] = {}
    for finding in findings:
        if finding.severity == "INFO":
            continue
        per_rule[(finding.rule_id, finding.severity)] = (
            per_rule.get((finding.rule_id, finding.severity), 0) + 1
        )

    band_totals: dict[str, float] = {severity: 0.0 for severity in SEVERITY_DEDUCTION}
    deductions: list[DeductionDetail] = []
    for (rule_id, severity), count in sorted(per_rule.items()):
        unit = SEVERITY_DEDUCTION.get(severity, 0.0)
        if unit == 0.0:
            continue
        room = max(0.0, SEVERITY_BAND_CAP[severity] - band_totals[severity])
        points = min(unit * count, room)
        if points <= 0:
            continue
        band_totals[severity] += points
        # Fold the count into the reported points so the traceability stays honest.
        deductions.append(DeductionDetail(rule_id=rule_id, severity=severity, count=count, points=round(points, 2)))

    severity_penalty = sum(band_totals.values())
    explicit_penalty = sum(points for _, points in (penalties or []))
    bonus_total = sum(points for _, points in (bonuses or []))

    raw = base_score + bonus_total - severity_penalty - explicit_penalty
    capped_by: str | None = None
    for rule, cap_value in hard_caps or []:
        if raw > cap_value:
            raw = cap_value
            capped_by = rule

    return FactorCalibration(
        raw_score=clamp_score(raw),
        deductions=deductions,
        penalty_total=round(severity_penalty + explicit_penalty, 2),
        capped_by=capped_by,
    )


def clamp_score(value: float) -> float:
    return round(max(0.0, min(100.0, float(value))), 2)


def weighted_total(factors: dict[str, FactorResult]) -> float:
    total = 0.0
    for name, weight in FACTOR_WEIGHTS.items():
        factor = factors.get(name)
        score = factor.raw_score if factor else 0.0
        total += score * weight
    return round(total, 2)


def is_critical_security_finding(finding: EvidenceItem) -> bool:
    """Spec §3 trigger predicate."""
    return (
        finding.factor == "security"
        and finding.severity == "CRITICAL"
        and finding.provenance in ("VERIFIED_FACT", "STATIC_OBSERVATION")
        and finding.confidence >= CRITICAL_MIN_CONFIDENCE
    )


def collect_critical_alerts(factors: dict[str, FactorResult]) -> list[EvidenceItem]:
    alerts: list[EvidenceItem] = []
    seen: set[str] = set()
    for name in ("security",):
        factor = factors.get(name)
        if not factor:
            continue
        for finding in factor.findings:
            if is_critical_security_finding(finding) and finding.id not in seen:
                seen.add(finding.id)
                alerts.append(finding)
    alerts.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path or ""))
    return alerts


@dataclass
class ScoreOutcome:
    overall_score: float
    uncapped_score: float
    overall_confidence: float
    grade: str
    production_ready: bool
    cap_applied: str | None
    critical_alerts: list[EvidenceItem]
    factors: dict[str, FactorResult]
    warnings: list[str] = field(default_factory=list)


def score_audit(
    factor_results: dict[str, FactorResult],
    confidence_calculator: ConfidenceCalculator | None = None,
) -> ScoreOutcome:
    """Compute the final composite, applying the Critical Security Cap."""
    calculator = confidence_calculator or ConfidenceCalculator()

    factors: dict[str, FactorResult] = {}
    for name, weight in FACTOR_WEIGHTS.items():
        result = factor_results.get(name)
        if result is None:
            result = FactorResult(
                factor=name,  # type: ignore[arg-type]
                weight=weight,
                raw_score=0.0,
                confidence=0.0,
                summary="factor not evaluated",
                skip_reasons=["factor not evaluated"],
            )
        result.weight = weight
        result.weighted_contribution = round(result.raw_score * weight, 2)
        result.confidence = calculator.factor_confidence(result)
        factors[name] = result

    uncapped = weighted_total(factors)
    overall_confidence = calculator.overall_confidence(factors)
    critical_alerts = collect_critical_alerts(factors)

    cap_applied: str | None = None
    overall = uncapped
    if critical_alerts:
        overall = min(uncapped, CRITICAL_CAP_VALUE)
        cap_applied = CRITICAL_CAP_LABEL

    production_ready = (
        overall >= PRODUCTION_READY_MIN_SCORE
        and not critical_alerts
        and overall_confidence >= PRODUCTION_READY_MIN_CONFIDENCE
    )

    warnings: list[str] = []
    if overall_confidence < 0.60:
        skipped = [
            f"{name}: {reason}"
            for name, factor in factors.items()
            for reason in factor.skip_reasons
        ]
        detail = "; ".join(skipped[:6]) or "no verifiable checks were planned"
        warnings.append(
            "LOW_CONFIDENCE_WARNING: only "
            f"{overall_confidence:.0%} of planned checks could be verified, so treat this score as "
            f"provisional. Skipped checks — {detail}."
        )
    if critical_alerts and uncapped > CRITICAL_CAP_VALUE:
        warnings.append(
            f"CRITICAL_SECURITY_CAP_59: composite reduced from {uncapped:.1f} to {overall:.1f} "
            f"because {len(critical_alerts)} critical security finding(s) are present."
        )

    return ScoreOutcome(
        overall_score=round(overall, 2),
        uncapped_score=uncapped,
        overall_confidence=round(overall_confidence, 4),
        grade=grade_for(round(overall, 2)),
        production_ready=production_ready,
        cap_applied=cap_applied,
        critical_alerts=critical_alerts,
        factors=factors,
        warnings=warnings,
    )
