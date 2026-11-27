"""Milestone 5 gate: offline determinism, LLM grounding, and report exporters."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from reposcore_core.config import Settings
from reposcore_core.llm import (
    LLMProvider,
    LLMUnavailable,
    Synthesizer,
    build_payload,
    extract_json,
    select_evidence,
)
from reposcore_core.reporting import render_json, render_markdown, write_reports
from reposcore_core.schemas import (
    AuditReport,
    DiscoveryManifest,
    EvidenceItem,
    FactorResult,
)
from reposcore_core.schemas.scoring import CriticalAlert


# --------------------------------------------------------------------- fixtures
def _evidence(
    severity="CRITICAL", rule_id="SEC-X", path="server/a.js", line=1, provenance="STATIC_OBSERVATION"
) -> EvidenceItem:
    return EvidenceItem(
        factor="security",
        severity=severity,
        provenance=provenance,
        confidence=0.9,
        rule_id=rule_id,
        title=f"{rule_id} title",
        description="description of the issue",
        remediation="do the fix",
        tool_source="heuristic-ast",
        file_path=path,
        line_start=line,
        snippet='const k = "sk-live-abcdefghijklmnopqrstuvwx";',
    )


def _report() -> AuditReport:
    critical = _evidence()
    factors = {
        "security": FactorResult(
            factor="security", weight=0.25, raw_score=20.0, confidence=0.8, findings=[critical]
        ),
        "code_quality": FactorResult(factor="code_quality", weight=0.20, raw_score=82.0, confidence=0.6),
        "functionality": FactorResult(factor="functionality", weight=0.20, raw_score=70.0, confidence=0.5),
        "testing": FactorResult(factor="testing", weight=0.20, raw_score=40.0, confidence=0.4),
        "docs_devops": FactorResult(factor="docs_devops", weight=0.15, raw_score=64.0, confidence=0.7),
    }
    return AuditReport(
        audit_id="audit-export-1",
        target_name="vulnerable_sample_app",
        target_uri="/tmp/vulnerable_sample_app",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        completed_at=datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc),
        offline_mode=True,
        sandbox_available=False,
        manifest=DiscoveryManifest(
            root="/tmp/repo",
            target_name="vulnerable_sample_app",
            analyzed_files=12,
            total_loc=400,
            languages=[],
            stacks=[],
            route_files=[],
            test_files=[],
        ),
        overall_score=59.0,
        uncapped_score=68.5,
        overall_confidence=0.62,
        grade="D",
        production_ready=False,
        critical_alerts=[critical],
        cap_applied="CRITICAL_SECURITY_CAP_59",
        factors=factors,
        executive_summary="Blocked pending credential rotation.",
        top_priorities=["P0: rotate the key [{}]".format(critical.id)],
        warnings=["LOW_CONFIDENCE_WARNING: sandbox unavailable"],
    )


# ------------------------------------------------------------------- provider
def test_provider_disabled_in_offline_mode():
    provider = LLMProvider(Settings(offline=True, llm_api_key="sk-test"))
    assert provider.enabled is False


def test_provider_disabled_without_key():
    provider = LLMProvider(Settings(offline=False, llm_api_key=""))
    assert provider.enabled is False


@pytest.mark.asyncio
async def test_provider_raises_when_disabled():
    provider = LLMProvider(Settings(offline=True, llm_api_key="sk-test"))
    with pytest.raises(LLMUnavailable):
        await provider.complete("sys", "user")


@pytest.mark.asyncio
async def test_provider_parses_openai_compatible_response():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers["Authorization"] == "Bearer sk-test"
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "choices": [{"message": {"content": '{"verdict": "ok"}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    settings = Settings(offline=False, llm_api_key="sk-test", llm_base_url="http://localhost:9999/v1")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = LLMProvider(settings, client=client)
        response = await provider.complete("sys", "user")
    assert response.model == "test-model"
    assert extract_json(response.text) == {"verdict": "ok"}


@pytest.mark.asyncio
async def test_provider_http_error_becomes_llm_unavailable():
    transport = httpx.MockTransport(lambda request: httpx.Response(500, json={"error": "boom"}))
    settings = Settings(offline=False, llm_api_key="sk-test")
    async with httpx.AsyncClient(transport=transport) as client:
        provider = LLMProvider(settings, client=client)
        with pytest.raises(LLMUnavailable):
            await provider.complete("sys", "user")


def test_extract_json_handles_fenced_blocks():
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('Sure! {"a": 2} hope that helps') == {"a": 2}
    with pytest.raises(LLMUnavailable):
        extract_json("no json here")


# ----------------------------------------------------------------- synthesis
def _factors_with(findings):
    return {"security": FactorResult(factor="security", weight=0.25, raw_score=10.0, confidence=0.9, findings=findings)}


def test_evidence_selection_prioritises_severity_and_caps_at_40():
    findings = [_evidence(severity="LOW", rule_id=f"LOW-{i}") for i in range(50)]
    findings.append(_evidence(severity="CRITICAL", rule_id="CRIT"))
    selected = select_evidence(_factors_with(findings))
    assert len(selected) == 40
    assert selected[0].severity == "CRITICAL"


def test_payload_carries_only_redacted_grounded_facts():
    manifest = DiscoveryManifest(root="/tmp/r", target_name="app", analyzed_files=3, total_loc=99)
    payload = build_payload(
        manifest, _factors_with([_evidence()]), [_evidence()], 59.0, 0.6, "CRITICAL_SECURITY_CAP_59"
    )
    blob = json.dumps(payload)
    assert "sk-live-abcdefghijklmnopqrstuvwx" not in blob
    assert payload["evidence"][0]["id"].startswith("ev_")
    assert payload["scores"]["cap_applied"] == "CRITICAL_SECURITY_CAP_59"
    assert payload["repository"]["name"] == "app"


@pytest.mark.asyncio
async def test_offline_synthesis_is_deterministic_and_labelled():
    manifest = DiscoveryManifest(root="/tmp/r", target_name="app", analyzed_files=3, total_loc=99)
    factors = _factors_with([_evidence()])
    synthesizer = Synthesizer(provider=None)
    first = await synthesizer.synthesize(
        manifest, factors, overall_score=59.0, overall_confidence=0.6,
        cap_applied="CRITICAL_SECURITY_CAP_59", offline=True,
    )
    second = await synthesizer.synthesize(
        manifest, factors, overall_score=59.0, overall_confidence=0.6,
        cap_applied="CRITICAL_SECURITY_CAP_59", offline=True,
    )
    assert first.source == "deterministic"
    assert first.verdict == second.verdict
    assert first.top_priorities == second.top_priorities
    assert "NOT production ready" in first.verdict
    # Every priority is grounded on a real evidence id.
    assert all(("[ev_" in p) or p.startswith("P2:") for p in first.top_priorities)


@pytest.mark.asyncio
async def test_llm_response_is_rejected_when_it_cites_unknown_evidence():
    manifest = DiscoveryManifest(root="/tmp/r", target_name="app")
    finding = _evidence()

    def handler(request: httpx.Request) -> httpx.Response:
        content = json.dumps(
            {
                "verdict": "Looks fine to me.",
                "top_priorities": [
                    f"P0: fix the thing [{finding.id}]",
                    "P0: invented finding [ev_0000000000000000]",
                ],
                "architecture_notes": "notes",
                "risk_narrative": "risk",
            }
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    settings = Settings(offline=False, llm_api_key="sk-test", llm_model="m")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = LLMProvider(settings, client=client)
        result = await Synthesizer(provider).synthesize(
            manifest, _factors_with([finding]), overall_score=59.0, overall_confidence=0.6,
            cap_applied=None, offline=False,
        )

    assert result.source == "llm"
    assert len(result.top_priorities) == 1
    assert "invented finding" not in " ".join(result.top_priorities)
    assert result.dropped_items
    assert "dropped" in (result.warning or "")


@pytest.mark.asyncio
async def test_llm_failure_falls_back_without_raising():
    manifest = DiscoveryManifest(root="/tmp/r", target_name="app")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    settings = Settings(offline=False, llm_api_key="sk-test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = LLMProvider(settings, client=client)
        result = await Synthesizer(provider).synthesize(
            manifest, _factors_with([_evidence()]), overall_score=59.0, overall_confidence=0.6,
            cap_applied=None, offline=False,
        )
    assert result.source == "deterministic"
    assert result.warning and "deterministic summary used" in result.warning


# ------------------------------------------------------------------ exporters
def test_markdown_report_contains_alert_banner_and_traceable_locations():
    markdown = render_markdown(_report())
    assert "CRITICAL SECURITY ALERT — PRODUCTION BLOCKED" in markdown
    assert "server/a.js:1" in markdown
    assert "CRITICAL_SECURITY_CAP_59" in markdown
    assert "Five-factor breakdown" in markdown
    assert "Evidence ledger" in markdown
    assert "sk-live-abcdefghijklmnopqrstuvwx" not in markdown
    assert "***REDACTED***" in markdown


def test_json_report_is_canonical_and_schema_strict():
    payload = json.loads(render_json(_report()))
    assert payload["schema_version"] == "2.0-bridge"
    assert payload["audit_id"] == "audit-export-1"
    assert payload["overall_score"] == 59.0
    assert payload["cap_applied"] == "CRITICAL_SECURITY_CAP_59"
    assert set(payload["factors"]) == {
        "security", "code_quality", "functionality", "testing", "docs_devops"
    }
    # The canonical artefact must revalidate against its own schema, unchanged.
    AuditReport.model_validate(payload)


def test_json_report_derived_view_is_opt_in():
    payload = json.loads(render_json(_report(), include_derived=True))
    assert payload["critical_alert"]["triggered"] is True
    assert payload["critical_alert"]["count"] == 1
    assert payload["finding_counts"]["by_severity"]["CRITICAL"] == 1
    assert payload["finding_counts"]["by_provenance"]["STATIC_OBSERVATION"] == 1


def test_critical_alert_view_is_derived_from_evidence():
    alert = _report().alert()
    assert isinstance(alert, CriticalAlert)
    assert alert.triggered is True
    assert alert.cap_applied == "CRITICAL_SECURITY_CAP_59"
    assert len(alert.evidence_ids) == 1


def test_write_reports_creates_both_formats_and_per_audit_copies(tmp_path: Path):
    paths = write_reports(_report(), tmp_path, formats=("md", "json"))
    assert paths["md"].is_file() and paths["json"].is_file()
    assert (tmp_path / "audit-export-1.md").is_file()
    assert (tmp_path / "audit-export-1.json").is_file()
    assert "RepoScore Audit" in paths["md"].read_text()
    assert json.loads(paths["json"].read_text())["audit_id"] == "audit-export-1"


def test_write_reports_rejects_unknown_format(tmp_path: Path):
    with pytest.raises(ValueError):
        write_reports(_report(), tmp_path, formats=("pdf",))


def test_offline_audit_makes_no_network_calls(monkeypatch, tmp_path: Path):
    """Milestone 5 requirement: --offline runs cleanly with zero outbound calls."""
    import socket

    def _no_network(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("offline audit attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket, "create_connection", _no_network)

    import asyncio

    from reposcore_core.config import Settings
    from reposcore_core.orchestrator import AuditOptions, Orchestrator

    fixtures = Path(__file__).parent / "fixtures" / "healthy_fastapi_app"
    settings = Settings(
        offline=True,
        db_path=tmp_path / "db.sqlite",
        report_dir=tmp_path / "reports",
        sandbox_backend="none",
    )
    settings.ensure_dirs()
    result = asyncio.run(
        Orchestrator(settings=settings).run(
            AuditOptions(target=str(fixtures), offline=True, out_dir=tmp_path / "out")
        )
    )
    assert result.report.offline_mode is True
    assert (tmp_path / "out" / "audit_report.md").is_file()
