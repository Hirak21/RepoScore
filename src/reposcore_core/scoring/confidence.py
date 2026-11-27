"""Confidence engine: measures verification coverage, not code quality."""

from __future__ import annotations

from ..constants import FACTOR_WEIGHTS
from ..schemas.evidence import PROVENANCE_VERIFICATION_WEIGHT
from ..schemas.scoring import FactorResult


class ConfidenceCalculator:
    """Implements docs/02_SCORING_RUBRIC.md §5.

    ``factor.confidence = sum(achieved) / sum(planned)`` where achieved is
    1.0 for VERIFIED_FACT, 0.75 for STATIC_OBSERVATION, 0.50 for AI_INTERPRETATION and 0.0 for
    any skipped/errored check. Findings without a planned check still contribute a small
    denominator floor so a factor that produced evidence cannot claim 0 planned weight.
    """

    def __init__(self, min_planned_weight: float = 1.0) -> None:
        self.min_planned_weight = min_planned_weight

    def factor_confidence(self, result: FactorResult) -> float:
        planned = sum(run.planned_weight for run in result.tool_runs)
        achieved = sum(
            run.planned_weight * run.achieved_weight for run in result.tool_runs
        )

        # Findings themselves carry verification weight even when no explicit tool run was
        # registered (e.g. a deterministic regex pass that is not a sandbox command).
        for finding in result.findings:
            weight = PROVENANCE_VERIFICATION_WEIGHT.get(finding.provenance, 0.5)
            planned += 1.0
            achieved += weight * finding.confidence

        if planned < self.min_planned_weight:
            if result.findings:
                planned = self.min_planned_weight
            else:
                # Nothing planned and nothing found: no basis to claim confidence.
                return 0.0

        return round(min(1.0, max(0.0, achieved / planned)), 4)

    def overall_confidence(self, factors: dict[str, FactorResult]) -> float:
        """Weighted mean of the recomputed per-factor confidences.

        Always recomputes rather than trusting ``factor.confidence`` so a stale field on an
        inbound object can never silently inflate or deflate the composite.
        """
        total = 0.0
        for name, weight in FACTOR_WEIGHTS.items():
            factor = factors.get(name)
            if factor is None:
                continue
            total += self.factor_confidence(factor) * weight
        return round(min(1.0, max(0.0, total)), 4)

    def skip_summary(self, factors: dict[str, FactorResult]) -> list[str]:
        lines: list[str] = []
        for name, factor in factors.items():
            for reason in factor.skip_reasons:
                lines.append(f"{name}: {reason}")
        return lines
