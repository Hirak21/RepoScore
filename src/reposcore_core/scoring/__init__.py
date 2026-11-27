"""Scoring engine and confidence calculator."""

from .confidence import ConfidenceCalculator
from .engine import (
    ScoreOutcome,
    calibrate_factor,
    clamp_score,
    collect_critical_alerts,
    is_critical_security_finding,
    score_audit,
    weighted_total,
)

__all__ = [
    "ConfidenceCalculator",
    "ScoreOutcome",
    "calibrate_factor",
    "clamp_score",
    "collect_critical_alerts",
    "is_critical_security_finding",
    "score_audit",
    "weighted_total",
]
