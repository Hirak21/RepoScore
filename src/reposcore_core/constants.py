"""Shared constants used by multiple layers."""

from __future__ import annotations

FACTOR_WEIGHTS: dict[str, float] = {
    "security": 0.25,
    "code_quality": 0.20,
    "functionality": 0.20,
    "testing": 0.20,
    "docs_devops": 0.15,
}

# Severity deduction bands (points removed from a factor per unique rule hit).
SEVERITY_DEDUCTION: dict[str, float] = {
    "CRITICAL": 35.0,
    "HIGH": 15.0,
    "MEDIUM": 6.0,
    "LOW": 2.0,
    "INFO": 0.0,
}

# Maximum total deduction a single severity band may cause on one factor.
SEVERITY_BAND_CAP: dict[str, float] = {
    "CRITICAL": 70.0,
    "HIGH": 45.0,
    "MEDIUM": 24.0,
    "LOW": 10.0,
    "INFO": 0.0,
}

CRITICAL_CAP_VALUE = 59.0
CRITICAL_CAP_LABEL = "CRITICAL_SECURITY_CAP_59"
CRITICAL_MIN_CONFIDENCE = 0.75
PRODUCTION_READY_MIN_SCORE = 70.0
PRODUCTION_READY_MIN_CONFIDENCE = 0.55
LOW_CONFIDENCE_THRESHOLD = 0.60

GRADE_BANDS: tuple[tuple[float, str], ...] = (
    (90.0, "A+"),
    (80.0, "A"),
    (70.0, "B"),
    (60.0, "C"),
    (45.0, "D"),
    (0.0, "F"),
)

VIRTUALENV_PYTHONS: tuple[str, ...] = (
    ".venv/bin/python",
    "venv/bin/python",
    ".venv/Scripts/python.exe",
    "venv/Scripts/python.exe",
    "env/bin/python",
)

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def grade_for(score: float) -> str:
    """Map a 0-100 composite to the spec's grade scale."""
    for threshold, grade in GRADE_BANDS:
        if score >= threshold:
            return grade
    return "F"
