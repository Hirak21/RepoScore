"""Milestone 1 gate: Pydantic v2 schema integrity and JSON-schema round-trip."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from reposcore_core import SCHEMA_VERSION
from reposcore_core.schemas import (
    FACTOR_NAMES,
    PROVENANCE_TIERS,
    SEVERITIES,
    AuditReport,
    AuditStageEvent,
    DiscoveryManifest,
    EvidenceItem,
    FactorResult,
    ToolRun,
    ToolRunStatus,
    redact,
)


def _evidence(**overrides) -> EvidenceItem:
    payload = dict(
        factor="security",
        severity="HIGH",
        provenance="STATIC_OBSERVATION",
        confidence=0.8,
        rule_id="SEC-TEST",
        title="Test finding",
        description="Synthetic",
        remediation="Fix it",
        tool_source="unit-test",
    )
    payload.update(overrides)
    return EvidenceItem(**payload)


def test_schema_version_constant():
    assert SCHEMA_VERSION == "2.0-bridge"


def test_enumerations_match_spec():
    assert FACTOR_NAMES == ("security", "code_quality", "functionality", "testing", "docs_devops")
    assert PROVENANCE_TIERS == ("VERIFIED_FACT", "STATIC_OBSERVATION", "AI_INTERPRETATION")
    assert SEVERITIES == ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@pytest.mark.parametrize("bad_factor", ["maintainability", "Security", ""])
def test_invalid_factor_rejected(bad_factor):
    with pytest.raises(ValidationError):
        _evidence(factor=bad_factor)


@pytest.mark.parametrize("bad_provenance", ["GUESS", "verified_fact", ""])
def test_invalid_provenance_rejected(bad_provenance):
    with pytest.raises(ValidationError):
        _evidence(provenance=bad_provenance)


def test_confidence_bounds_enforced():
    with pytest.raises(ValidationError):
        _evidence(confidence=1.5)
    with pytest.raises(ValidationError):
        _evidence(confidence=-0.1)


def test_evidence_ids_are_deterministic():
    first = _evidence(file_path="a.py", line_start=10)
    second = _evidence(file_path="a.py", line_start=10)
    third = _evidence(file_path="a.py", line_start=11)
    assert first.id == second.id
    assert first.id != third.id
    assert first.id.startswith("ev_")


def test_secret_is_redacted_on_construction():
    item = _evidence(
        rule_id="SEC-HARDCODED-SECRET",
        title="OpenAI key",
        file_path="server/.env",
        line_start=2,
        snippet="OPENAI_API_KEY=sk-live1234567890abcdefghijklmn",
    )
    assert "sk-live1234567890abcdefghijklmn" not in (item.snippet or "")
    assert "***REDACTED***" in (item.snippet or "")
    assert item.label() == "server/.env:2"


def test_redact_private_key_and_uri_credentials():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    assert "MIIEow" not in (redact(key) or "")
    uri = "mongodb://admin:SuperSecret123@cluster0.mongodb.net/db"
    masked = redact(uri) or ""
    assert "SuperSecret123" not in masked
    assert "***REDACTED***" in masked


def test_tool_run_confidence_weights():
    verified = ToolRun(check_id="a", status=ToolRunStatus.OK, provenance="VERIFIED_FACT")
    static = ToolRun(check_id="b", status=ToolRunStatus.OK, provenance="STATIC_OBSERVATION")
    skipped = ToolRun(
        check_id="c",
        status=ToolRunStatus.SKIPPED_NO_DOCKER,
        provenance="VERIFIED_FACT",
        skip_reason="docker unavailable",
    )
    assert (verified.achieved_weight, static.achieved_weight, skipped.achieved_weight) == (1.0, 0.75, 0.0)


def test_factor_result_derives_weighted_contribution():
    result = FactorResult(
        factor="security",
        weight=0.25,
        raw_score=80.0,
        confidence=0.75,
        summary="ok",
        findings=[_evidence()],
    )
    assert result.weighted_contribution == pytest.approx(20.0)


def test_audit_report_json_schema_round_trip():
    manifest = DiscoveryManifest(root="/tmp/repo", target_name="repo")
    report = AuditReport(
        audit_id="audit-1",
        target_name="repo",
        target_uri="/tmp/repo",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        manifest=manifest,
        overall_score=52.0,
        uncapped_score=81.0,
        overall_confidence=0.7,
        grade="D",
        production_ready=False,
        critical_alerts=[_evidence(severity="CRITICAL", provenance="VERIFIED_FACT", confidence=0.95)],
        cap_applied="CRITICAL_SECURITY_CAP_59",
    )
    restored = AuditReport.model_validate_json(report.model_dump_json())
    assert restored.audit_id == report.audit_id
    assert restored.grade == "D"
    assert restored.alert().triggered is True
    assert len(restored.alert().evidence_ids) == 1

    # Every model must emit a valid JSON Schema document.
    for model in (EvidenceItem, FactorResult, AuditReport, DiscoveryManifest, AuditStageEvent):
        schema = model.model_json_schema()
        assert schema["type"] == "object"
        assert "properties" in schema


def test_stage_event_sequence_mapping():
    event = AuditStageEvent(audit_id="a", stage="SECURITY_AUDIT", status="STARTED", message="go")
    payload = event.to_sse()
    assert payload["sequence"] == 3
    assert payload["stage"] == "SECURITY_AUDIT"


def test_report_rejects_out_of_range_scores():
    manifest = DiscoveryManifest(root="/tmp/repo", target_name="repo")
    with pytest.raises(ValidationError):
        AuditReport(
            audit_id="x",
            target_name="repo",
            target_uri="/tmp/repo",
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            manifest=manifest,
            overall_score=140.0,
            uncapped_score=140.0,
            overall_confidence=0.9,
            grade="A+",
            production_ready=True,
        )
