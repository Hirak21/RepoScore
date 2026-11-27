"""Regression tests for bugs found while exercising the CLI and dashboard end-to-end.

Each test names the bug it locks down so a future refactor cannot reintroduce it silently.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reposcore_cli.main import app
from reposcore_core.config import Settings
from reposcore_core.orchestrator import AuditOptions, Orchestrator

FIXTURES = Path(__file__).parent / "fixtures"
INDEX = Path(__file__).parent.parent / "src" / "reposcore_api" / "static" / "index.html"


def _settings(tmp_path: Path, backend: str = "none") -> Settings:
    settings = Settings(
        offline=True,
        db_path=tmp_path / "db.sqlite",
        report_dir=tmp_path / "reports",
        sandbox_backend=backend,
    )
    settings.ensure_dirs()
    return settings


# --------------------------------------------------------------------- orchestrator
def test_per_run_backend_overrides_the_instance_default(tmp_path: Path):
    """BUG: AuditOptions.sandbox_backend was declared but never read, so the API's backend choice
    (and `--sandbox-backend`) was silently ignored in favour of the server-wide default."""
    settings = _settings(tmp_path, backend="docker")  # instance default: docker
    runner = Orchestrator(settings=settings)
    assert runner.runner.backend == "docker"

    result = asyncio.run(
        runner.run(
            AuditOptions(
                target=str(FIXTURES / "healthy_fastapi_app"),
                offline=True,
                sandbox=True,
                sandbox_backend="none",  # per-run override
            )
        )
    )
    # When the run asked for "none" every execution check must be skipped, not attempted.
    assert result.report.sandbox_available is False
    assert any("sandbox disabled" in w for w in result.report.warnings)


def test_subprocess_backend_verifies_executed_checks(tmp_path: Path):
    """The subprocess tier must still verify executed checks when requested per run.

    Note: a *passing* check produces no finding, so its provenance lives on the tool run — which is
    exactly the gap that made the evidence ledger claim "0 verified facts" on a verified repo.
    """
    settings = _settings(tmp_path, backend="docker")
    result = asyncio.run(
        Orchestrator(settings=settings).run(
            AuditOptions(
                target=str(FIXTURES / "healthy_fastapi_app"),
                offline=True,
                sandbox=True,
                sandbox_backend="subprocess",
            )
        )
    )
    report = result.report
    verified_runs = [
        run
        for factor in report.factors.values()
        for run in factor.tool_runs
        if run.provenance == "VERIFIED_FACT"
    ]
    assert verified_runs, "the subprocess sandbox produced no verified check"
    assert any(run.exit_code == 0 for run in verified_runs)
    assert report.overall_score > 80

    # and the markdown must surface those counts instead of reporting zero
    from reposcore_core.reporting import render_markdown

    markdown = render_markdown(report)
    assert "| Provenance tier | Findings | Checks |" in markdown
    row = next(line for line in markdown.splitlines() if line.startswith("| VERIFIED_FACT |"))
    assert int(row.split("|")[3].strip()) >= 1


# ------------------------------------------------------------------------- CLI output
def test_json_mode_carries_the_prompt_reference(tmp_path: Path, monkeypatch):
    """BUG: `--json` printed the report only, so scripted callers could not find the prompt."""
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "jsonrun"
    result = CliRunner().invoke(
        app,
        ["--db", str(tmp_path / "c.db"), "audit", str(FIXTURES / "healthy_vite_ts_app"),
         "--offline", "--no-sandbox", "--json", "--out", str(out)],
    )
    payload = json.loads(result.output)
    assert payload["next_build_prompt"]["task_count"] >= 1
    assert payload["next_build_prompt"]["path"].endswith("next_build_prompt.md")
    assert (out / "next_build_prompt.md").is_file()


def test_verdict_line_never_prints_a_double_slash(tmp_path: Path, monkeypatch):
    """BUG (cosmetic): the progress line briefly rendered "38.6//100"."""
    monkeypatch.setenv("NO_COLOR", "1")
    result = CliRunner().invoke(
        app,
        ["--db", str(tmp_path / "v.db"), "audit", str(FIXTURES / "healthy_vite_ts_app"),
         "--offline", "--no-sandbox", "--quiet", "--out", str(tmp_path / "v")],
    )
    assert "//100" not in result.output
    assert "/100" in result.output


def test_quiet_mode_is_short(tmp_path: Path, monkeypatch):
    """`--quiet` promises verdict + paths; a regression that dumps findings must fail here."""
    monkeypatch.setenv("NO_COLOR", "1")
    result = CliRunner().invoke(
        app,
        ["--db", str(tmp_path / "q.db"), "audit", str(FIXTURES / "vulnerable_sample_app"),
         "--offline", "--no-sandbox", "--quiet", "--out", str(tmp_path / "q")],
    )
    assert result.exit_code == 1
    assert len(result.output.strip().splitlines()) <= 12
    assert "BLOCKED —" not in result.output


# ------------------------------------------------------------------------- dashboard
@pytest.mark.skipif(not INDEX.is_file(), reason="dashboard asset missing")
def test_dashboard_cap_display_is_honest():
    """BUG: a capped repo whose raw score was already below the cap rendered "38.6 → capped"."""
    html = INDEX.read_text()
    assert "below cap" in html
    assert "report.uncapped_score > report.overall_score" in html


@pytest.mark.skipif(not INDEX.is_file(), reason="dashboard asset missing")
def test_dashboard_stream_retries_before_polling():
    """BUG: the first SSE hiccup permanently downgraded the live feed to polling."""
    html = INDEX.read_text()
    assert "reconnecting" in html
    assert "state.retries <= 2" in html


@pytest.mark.skipif(not INDEX.is_file(), reason="dashboard asset missing")
def test_dashboard_polling_stops_on_failure_and_404():
    """BUG: polling spun for ~7 minutes on a failed or unknown audit."""
    html = INDEX.read_text()
    assert 'r.status === 404' in html
    assert '"FAILED"' in html
    assert "timed out waiting for the audit" in html


@pytest.mark.skipif(not INDEX.is_file(), reason="dashboard asset missing")
def test_dashboard_is_fully_self_contained():
    """No external assets: the preview sandbox has no network access."""
    html = INDEX.read_text()
    external = re.findall(r'(?:src|href)="(https?://[^"]+)"', html)
    assert external == [], f"dashboard references external assets: {external}"


@pytest.mark.skipif(not INDEX.is_file(), reason="dashboard asset missing")
def test_every_prompt_control_exists():
    """The prompt panel JS must only touch elements that are actually in the HTML."""
    html = INDEX.read_text()
    for element_id in ("prompt-panel", "prompt-phases", "prompt-body", "copy-prompt",
                       "toggle-prompt", "dl-prompt"):
        assert f'id="{element_id}"' in html, f"missing element #{element_id}"
