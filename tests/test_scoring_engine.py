"""Milestone 4 gate: the five-factor engine, deduction bands and the Critical Security Cap."""

from __future__ import annotations

from pathlib import Path

import pytest

from reposcore_core.analysts import ANALYSTS
from reposcore_core.constants import FACTOR_WEIGHTS, GRADE_BANDS, grade_for
from reposcore_core.schemas.evidence import EvidenceItem, ToolRun, ToolRunStatus
from reposcore_core.schemas.scoring import FactorResult
from reposcore_core.scoring import (
    ConfidenceCalculator,
    calibrate_factor,
    collect_critical_alerts,
    is_critical_security_finding,
    score_audit,
    weighted_total,
)


def _finding(
    factor="security",
    severity="CRITICAL",
    provenance="VERIFIED_FACT",
    confidence=0.95,
    rule_id="SEC-TEST",
    path="server/x.js",
    line=1,
) -> EvidenceItem:
    return EvidenceItem(
        factor=factor,
        severity=severity,
        provenance=provenance,
        confidence=confidence,
        rule_id=rule_id,
        title="t",
        description="d",
        remediation="r",
        tool_source="unit-test",
        file_path=path,
        line_start=line,
    )


def _factor(name: str, raw: float, findings=None, confidence: float = 0.8) -> FactorResult:
    """Build a factor whose *computed* confidence matches ``confidence``.

    Confidence is always recomputed from tool runs/findings by the calculator, so the helper
    expresses the intended level through the runs that produced it.
    """
    if confidence >= 0.75:
        runs = [ToolRun(check_id="r1", status=ToolRunStatus.OK, provenance="VERIFIED_FACT")]
    elif confidence >= 0.5:
        runs = [ToolRun(check_id="r1", status=ToolRunStatus.OK, provenance="STATIC_OBSERVATION")]
    else:
        runs = []
    return FactorResult(
        factor=name,
        weight=FACTOR_WEIGHTS[name],
        raw_score=raw,
        confidence=0.0,
        summary="",
        findings=findings or [],
        tool_runs=runs,
    )


# ------------------------------------------------------------------- weights
def test_weights_match_the_rubric():
    assert FACTOR_WEIGHTS == {
        "security": 0.25,
        "code_quality": 0.20,
        "functionality": 0.20,
        "testing": 0.20,
        "docs_devops": 0.15,
    }
    assert sum(FACTOR_WEIGHTS.values()) == pytest.approx(1.0)


def test_weighted_total_math():
    factors = {name: _factor(name, 100.0) for name in FACTOR_WEIGHTS}
    assert weighted_total(factors) == pytest.approx(100.0)
    factors["security"] = _factor("security", 0.0)
    assert weighted_total(factors) == pytest.approx(75.0)


@pytest.mark.parametrize(
    "score,grade",
    [(100, "A+"), (90, "A+"), (89.9, "A"), (80, "A"), (79.9, "B"), (70, "B"),
     (69.9, "C"), (60, "C"), (59.9, "D"), (45, "D"), (44.9, "F"), (0, "F")],
)
def test_grade_bands(score: float, grade: str):
    assert grade_for(score) == grade


# ------------------------------------------------------------ severity bands
def test_critical_deduction_35_points_per_unique_issue():
    calibration = calibrate_factor(100.0, [_finding(rule_id="SEC-A")])
    assert calibration.raw_score == pytest.approx(65.0)
    assert calibration.deductions[0].points == 35.0


def test_duplicate_findings_of_same_rule_are_capped_per_rule():
    many = [_finding(rule_id="SEC-A", path=f"f{i}.js") for i in range(10)]
    calibration = calibrate_factor(100.0, many)
    # CRITICAL band cap is 70 points regardless of 10 identical issues.
    assert calibration.raw_score == pytest.approx(30.0)
    assert calibration.penalty_total == pytest.approx(70.0)


@pytest.mark.parametrize(
    "severity,expected",
    [("CRITICAL", 65.0), ("HIGH", 85.0), ("MEDIUM", 94.0), ("LOW", 98.0), ("INFO", 100.0)],
)
def test_severity_deduction_bands(severity: str, expected: float):
    calibration = calibrate_factor(100.0, [_finding(severity=severity)])
    assert calibration.raw_score == pytest.approx(expected)


def test_band_caps_are_enforced_per_severity():
    highs = [_finding(severity="HIGH", rule_id=f"SEC-H{i}") for i in range(10)]
    calibration = calibrate_factor(100.0, highs)
    assert calibration.penalty_total == pytest.approx(45.0)  # HIGH band max
    lows = [_finding(severity="LOW", rule_id=f"SEC-L{i}") for i in range(20)]
    assert calibrate_factor(100.0, lows).penalty_total == pytest.approx(10.0)  # LOW band max
    mediums = [_finding(severity="MEDIUM", rule_id=f"SEC-M{i}") for i in range(20)]
    assert calibrate_factor(100.0, mediums).penalty_total == pytest.approx(24.0)  # MEDIUM band max


def test_scores_are_clamped_to_range():
    assert calibrate_factor(0.0, [_finding()] * 5).raw_score == 0.0
    assert calibrate_factor(150.0, []).raw_score == 100.0


def test_bonuses_and_hard_caps():
    calibration = calibrate_factor(60.0, [], bonuses=[("build ok", 15.0)])
    assert calibration.raw_score == pytest.approx(75.0)
    capped = calibrate_factor(
        10.0, [], bonuses=[("good", 90.0)], hard_caps=[("NO_TESTS_PRESENT", 30.0)]
    )
    assert capped.raw_score == pytest.approx(30.0)
    assert capped.capped_by == "NO_TESTS_PRESENT"


# ------------------------------------------------------------ critical guardrail
def test_critical_cap_trigger_predicate():
    assert is_critical_security_finding(_finding()) is True
    assert is_critical_security_finding(_finding(provenance="STATIC_OBSERVATION")) is True
    assert is_critical_security_finding(_finding(provenance="AI_INTERPRETATION")) is False
    assert is_critical_security_finding(_finding(confidence=0.74)) is False
    assert is_critical_security_finding(_finding(severity="HIGH")) is False
    assert is_critical_security_finding(_finding(factor="code_quality")) is False


def test_critical_cap_forces_59_and_blocks_production():
    """The headline rule: a high-scoring repo with one critical finding cannot pass."""
    factors = {
        "security": _factor("security", 95.0, [_finding()]),
        "code_quality": _factor("code_quality", 98.0),
        "functionality": _factor("functionality", 96.0),
        "testing": _factor("testing", 92.0),
        "docs_devops": _factor("docs_devops", 90.0),
    }
    outcome = score_audit(factors)
    assert outcome.uncapped_score > 90.0
    assert outcome.overall_score == 59.0
    assert outcome.cap_applied == "CRITICAL_SECURITY_CAP_59"
    assert outcome.grade == "D"
    assert outcome.production_ready is False
    assert len(outcome.critical_alerts) == 1
    assert any("CRITICAL_SECURITY_CAP_59" in w for w in outcome.warnings)


def test_cap_never_raises_a_low_score():
    factors = {"security": _factor("security", 0.0, [_finding()])}
    factors.update(
        {name: _factor(name, 10.0) for name in FACTOR_WEIGHTS if name != "security"}
    )
    outcome = score_audit(factors)
    assert outcome.overall_score == outcome.uncapped_score < 59.0
    assert outcome.cap_applied == "CRITICAL_SECURITY_CAP_59"


def test_high_confidence_ai_interpretation_does_not_cap():
    finding = _finding(provenance="AI_INTERPRETATION", confidence=0.99)
    factors = {"security": _factor("security", 90.0, [finding])}
    outcome = score_audit(factors)
    assert outcome.cap_applied is None
    assert collect_critical_alerts(factors) == []


def test_low_confidence_critical_does_not_cap():
    finding = _finding(confidence=0.5)
    outcome = score_audit({"security": _factor("security", 90.0, [finding])})
    assert outcome.cap_applied is None


def test_clean_high_score_is_production_ready():
    factors = {name: _factor(name, 88.0, confidence=0.8) for name in FACTOR_WEIGHTS}
    outcome = score_audit(factors)
    assert outcome.overall_score == pytest.approx(88.0)
    assert outcome.grade == "A"
    assert outcome.production_ready is True
    assert outcome.cap_applied is None


def test_production_readiness_requires_confidence():
    factors = {name: _factor(name, 88.0, confidence=0.3) for name in FACTOR_WEIGHTS}
    outcome = score_audit(factors)
    assert outcome.production_ready is False
    assert any("LOW_CONFIDENCE_WARNING" in w for w in outcome.warnings)


def test_missing_factor_defaults_to_zero_with_skip_reason():
    factors = {"security": _factor("security", 100.0)}
    outcome = score_audit(factors)
    assert set(outcome.factors) == set(FACTOR_WEIGHTS)
    assert outcome.factors["testing"].raw_score == 0.0
    assert outcome.factors["testing"].skip_reasons


# ---------------------------------------------------------------- confidence
def test_confidence_weights_per_provenance():
    calculator = ConfidenceCalculator()
    result = FactorResult(
        factor="testing",
        weight=0.2,
        raw_score=80.0,
        confidence=0.0,
        tool_runs=[
            ToolRun(check_id="a", status=ToolRunStatus.OK, provenance="VERIFIED_FACT"),
            ToolRun(check_id="b", status=ToolRunStatus.OK, provenance="STATIC_OBSERVATION"),
            ToolRun(check_id="c", status=ToolRunStatus.OK, provenance="AI_INTERPRETATION"),
            ToolRun(
                check_id="d",
                status=ToolRunStatus.SKIPPED_NO_DOCKER,
                provenance="VERIFIED_FACT",
                skip_reason="no docker",
            ),
        ],
    )
    # (1.0 + 0.75 + 0.50 + 0.0) / 4
    assert calculator.factor_confidence(result) == pytest.approx(0.5625)


def test_overall_confidence_is_weighted():
    calculator = ConfidenceCalculator()
    factors = {name: _factor(name, 50.0, confidence=1.0) for name in FACTOR_WEIGHTS}
    factors["docs_devops"] = _factor("docs_devops", 50.0, confidence=0.0)
    assert calculator.overall_confidence(factors) == pytest.approx(0.85)


def test_factor_with_nothing_planned_and_nothing_found_has_zero_confidence():
    calculator = ConfidenceCalculator()
    result = FactorResult(factor="docs_devops", weight=0.15, raw_score=80.0, confidence=0.0)
    assert calculator.factor_confidence(result) == 0.0


# ------------------------------------------------------------ end-to-end engine
def _run_all(audit_ctx):
    from reposcore_core.scoring import score_audit as run

    results = {}
    for analyst_cls in ANALYSTS:
        draft = analyst_cls().analyze(audit_ctx)
        calibration = calibrate_factor(
            draft.base_score, draft.findings, draft.bonuses, draft.penalties, draft.hard_caps
        )
        results[draft.factor] = FactorResult(
            factor=draft.factor,  # type: ignore[arg-type]
            weight=FACTOR_WEIGHTS[draft.factor],
            raw_score=calibration.raw_score,
            confidence=0.0,
            summary="; ".join(draft.summary_bits),
            findings=draft.findings,
            tool_runs=draft.tool_runs,
            skip_reasons=draft.skip_reasons,
            penalty_applied=calibration.penalty_total,
            capped_by_rule=calibration.capped_by,
        )
    return run(results)


def test_vulnerable_fixture_is_capped_and_blocked(audit_ctx_factory, vulnerable_repo: Path):
    outcome = _run_all(audit_ctx_factory(vulnerable_repo))
    assert outcome.critical_alerts
    assert outcome.overall_score <= 59.0
    assert outcome.cap_applied == "CRITICAL_SECURITY_CAP_59"
    assert outcome.production_ready is False
    assert outcome.grade in {"D", "F"}
    assert all(f.factor == "security" for f in outcome.critical_alerts)
    assert all(f.provenance != "AI_INTERPRETATION" for f in outcome.critical_alerts)


def test_healthy_js_fixture_scores_well_without_alerts(audit_ctx_factory, healthy_js_repo: Path):
    outcome = _run_all(audit_ctx_factory(healthy_js_repo))
    assert outcome.critical_alerts == []
    assert outcome.cap_applied is None
    assert outcome.overall_score >= 70.0
    assert outcome.grade in {"A+", "A", "B"}


def test_healthy_python_fixture_verifies_real_test_execution(audit_ctx_factory, healthy_py_repo: Path):
    ctx = audit_ctx_factory(healthy_py_repo, backend="subprocess")
    outcome = _run_all(ctx)
    testing = outcome.factors["testing"]
    verified = [r for r in testing.tool_runs if r.provenance == "VERIFIED_FACT" and r.status is ToolRunStatus.OK]
    assert verified, "expected a real pytest execution recorded as VERIFIED_FACT"
    assert testing.raw_score >= 80.0
    assert outcome.overall_score >= 80.0


def test_vulnerable_scores_below_healthy(audit_ctx_factory, vulnerable_repo: Path, healthy_js_repo: Path):
    bad = _run_all(audit_ctx_factory(vulnerable_repo))
    good = _run_all(audit_ctx_factory(healthy_js_repo))
    assert bad.overall_score < good.overall_score
    assert bad.uncapped_score < good.uncapped_score
