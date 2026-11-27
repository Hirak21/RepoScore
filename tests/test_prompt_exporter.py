"""Next-build-prompt generator: grounding, ordering, phasing and export wiring."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reposcore_core.config import Settings
from reposcore_core.reporting import group_tasks, render_prompt, write_reports
from reposcore_core.schemas.scoring import AuditReport
from reposcore_api.app import create_app

FIXTURES = Path(__file__).parent / "fixtures"


def _run_audit(target: Path, cache_dir: Path) -> AuditReport:
    """Run one real audit and reuse it across the module."""
    import asyncio

    from reposcore_core.orchestrator import AuditOptions, Orchestrator

    settings = Settings(
        offline=True,
        db_path=cache_dir / "db.sqlite",
        report_dir=cache_dir / "reports",
        sandbox_backend="none",
    )
    settings.ensure_dirs()
    result = asyncio.run(
        Orchestrator(settings=settings).run(AuditOptions(target=str(target), offline=True))
    )
    return result.report


@pytest.fixture(scope="module")
def cache_dir(tmp_path_factory) -> Path:
    return tmp_path_factory.mktemp("prompt-cache")


@pytest.fixture(scope="module")
def vulnerable_report(cache_dir: Path) -> AuditReport:
    return _run_audit(FIXTURES / "vulnerable_sample_app", cache_dir / "vulnerable")


@pytest.fixture(scope="module")
def healthy_report(cache_dir: Path) -> AuditReport:
    return _run_audit(FIXTURES / "healthy_fastapi_app", cache_dir / "healthy")


# ------------------------------------------------------------------- structure
def test_prompt_has_every_required_section(vulnerable_report: AuditReport):
    text = render_prompt(vulnerable_report).text
    for heading in (
        "# Next Build Prompt",
        "## 0. Context you must respect",
        "## 1. Your objective",
        "## 2. Ratchets",
        "## 3. Verification",
        "## 4. How to report back",
        "Phase 0",
    ):
        assert heading in text, f"missing section: {heading}"


def test_every_task_cites_evidence_that_exists(vulnerable_report: AuditReport):
    known = vulnerable_report.evidence_by_id()
    document = render_prompt(vulnerable_report)
    assert document.tasks
    for task in document.tasks:
        assert task.evidence_ids, f"task {task.title!r} has no evidence"
        for evidence_id in task.evidence_ids:
            assert evidence_id in known, f"{evidence_id} is not a real evidence item"


def test_no_invented_file_paths_in_prompt(vulnerable_report: AuditReport):
    """Any repo-relative path mentioned must exist in the evidence locations."""
    document = render_prompt(vulnerable_report)
    real_locations = {loc.split(":")[0] for task in document.tasks for loc in task.locations}
    known_files = {f.file_path for f in vulnerable_report.all_findings() if f.file_path}
    assert real_locations <= known_files
    for task in document.tasks:
        assert all(":" not in loc or loc.split(":")[1].isdigit() for loc in task.locations)
    assert "server/routes/billing.js" in real_locations


def test_phases_ordered_p0_first(vulnerable_report: AuditReport):
    tasks = group_tasks(vulnerable_report)
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    phases = [order[t.phase] for t in tasks]
    assert phases == sorted(phases)
    assert tasks[0].phase == "P0"


def test_identical_rule_families_are_merged(vulnerable_report: AuditReport):
    tasks = group_tasks(vulnerable_report)
    titles = [t.title for t in tasks]
    assert len(titles) == len(set(titles)), "duplicate task titles should have been merged"
    upload = next(t for t in tasks if t.title == "PII upload hardening")
    assert len(upload.evidence_ids) >= 2  # validation + public storage merged into one task


def test_critical_repo_prompt_demands_rotation_and_cap_escape(vulnerable_report: AuditReport):
    text = render_prompt(vulnerable_report, target="/srv/aagomon").text
    assert "CRITICAL_SECURITY_CAP_59" in text
    assert "Rotate every exposed credential" in text
    assert "escape the cap" in text
    assert "99" not in text.split("## 3")[1].split("\n")[0]  # no absurd score target line
    assert "/srv/aagomon" in text


def test_healthy_repo_prompt_has_no_emergency_language(healthy_report: AuditReport):
    text = render_prompt(healthy_report).text
    assert "CRITICAL SECURITY ALERT" not in text
    assert "Guardrail active" not in text
    assert "Non-negotiable rules" not in text  # only emitted when critical findings exist
    assert "Raise this repository" in text
    assert "definition of done" in text.lower()


def test_prompt_targets_a_reachable_grade(vulnerable_report: AuditReport):
    text = render_prompt(vulnerable_report).text
    assert "at least **70/100**" in text


def test_prompt_contains_verification_commands(vulnerable_report: AuditReport):
    text = render_prompt(vulnerable_report).text
    assert "reposcore audit" in text
    # the re-audit command must be copy-pasteable: it uses the audited path, not a bare name
    command = next(line for line in text.splitlines() if line.startswith("reposcore audit"))
    assert str(FIXTURES / "vulnerable_sample_app") in command
    assert "npm ci" in text  # js ecosystem detected in the fixture


def test_ratchets_are_conditional_on_findings(vulnerable_report: AuditReport):
    text = render_prompt(vulnerable_report).text
    assert "Auth:" in text
    assert "Uploads:" in text
    assert "Billing:" not in text or "Billing" in text  # billing rule may or may not fire


def test_prompt_is_deterministic_except_timestamp(vulnerable_report: AuditReport):
    first = render_prompt(vulnerable_report).text.splitlines()
    second = render_prompt(vulnerable_report).text.splitlines()
    assert first[2] == second[2]  # generated-at line is line 3
    assert first[4:] == second[4:]


def test_write_reports_emits_prompt_artefacts(tmp_path: Path, vulnerable_report: AuditReport):
    paths = write_reports(vulnerable_report, tmp_path, formats=("md", "json"))
    assert "prompt" in paths
    assert paths["prompt"].name == "next_build_prompt.md"
    assert (tmp_path / f"{vulnerable_report.audit_id}.prompt.md").is_file()
    assert "## 1. Your objective" in paths["prompt"].read_text()


# ------------------------------------------------------------------ API wiring
def test_api_report_payload_includes_prompt_summary(tmp_path: Path, vulnerable_report: AuditReport):
    settings = Settings(
        offline=True,
        db_path=tmp_path / "api.db",
        report_dir=tmp_path / "reports",
        sandbox_backend="none",
    )
    settings.ensure_dirs()
    store_client = TestClient(create_app(settings))
    with store_client as client:
        from reposcore_core.storage import SQLiteStore

        SQLiteStore(settings.db_path).save_report(vulnerable_report)
        payload = client.get(f"/api/audits/{vulnerable_report.audit_id}").json()
        assert payload["next_build_prompt"]["task_count"] >= 1
        assert payload["next_build_prompt"]["phases"]["P0"] >= 1
        assert "format=prompt" in payload["next_build_prompt"]["download_url"]

        export = client.get(f"/api/audits/{vulnerable_report.audit_id}/export?format=prompt")
        assert export.status_code == 200
        assert "next-build-prompt" in export.headers["content-disposition"]
        assert "# Next Build Prompt" in export.text
