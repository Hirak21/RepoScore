"""CLI surface: minimal UI formatting, commands and exit codes."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reposcore_cli.main import app
from reposcore_cli.ui import UI, _wrap, supports_colour

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def runner(tmp_path: Path) -> CliRunner:
    return CliRunner()


@pytest.fixture()
def cli_args(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("REPOSCORE_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("REPOSCORE_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("NO_COLOR", "1")
    from reposcore_core.config import reset_settings_cache

    reset_settings_cache()
    return ["--db", str(tmp_path / "cli.db"), "--no-color"]


# ------------------------------------------------------------------- ui basics
def test_ui_disables_colour_when_no_color_is_set(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert supports_colour() is False


def test_ui_paint_is_noop_without_colour():
    ui = UI(colour=False)
    assert ui.paint("hello", "\x1b[31m") == "hello"
    coloured = UI(colour=True)
    assert "\x1b[31m" in coloured.paint("hello", "\x1b[31m")


def test_ui_wrap_never_breaks_words():
    lines = list(_wrap("alpha beta gamma delta", 11))
    assert lines == ["alpha beta", "gamma delta"]
    assert list(_wrap("", 10)) == [""]


def test_verdict_line_is_single_line(tmp_path: Path):
    """>80 columns of output make CI logs unreadable — the verdict must stay on one line."""
    from io import StringIO

    from reposcore_core.schemas import AuditReport

    report = _report_from_fixture()
    stream = StringIO()
    ui = UI(stream=stream, colour=False)
    ui.verdict(report)
    body = [line for line in stream.getvalue().splitlines() if "/100" in line]
    assert len(body) == 1
    assert len(body[0]) <= 100


def _report_from_fixture():
    import asyncio

    from reposcore_core.orchestrator import AuditOptions, Orchestrator
    from reposcore_core.config import Settings

    import tempfile

    tmp = Path(tempfile.mkdtemp())
    settings = Settings(
        offline=True, db_path=tmp / "db.sqlite", report_dir=tmp / "reports", sandbox_backend="none"
    )
    settings.ensure_dirs()
    return asyncio.run(
        Orchestrator(settings=settings).run(AuditOptions(target=str(FIXTURES / "vulnerable_sample_app"), offline=True))
    ).report


# ------------------------------------------------------------------- commands
def test_help_lists_every_command(runner: CliRunner):
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("audit", "inspect", "list", "show", "serve", "prompt"):
        assert command in result.output


def test_inspect_prints_manifest(runner: CliRunner, cli_args):
    result = runner.invoke(app, [*cli_args, "inspect", str(FIXTURES / "healthy_fastapi_app")])
    assert result.exit_code == 0
    assert "healthy_fastapi_app" in result.output
    assert "FastAPI" in result.output
    assert "app/routers/rooms.py" in result.output


def test_audit_writes_all_three_artefacts_and_exits_1_when_blocked(
    runner: CliRunner, cli_args, tmp_path: Path
):
    out = tmp_path / "vuln"
    result = runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "vulnerable_sample_app"), "--offline",
         "--no-sandbox", "--quiet", "--out", str(out)],
    )
    assert result.exit_code == 1, result.output
    assert (out / "audit_report.md").is_file()
    assert (out / "audit_report.json").is_file()
    assert (out / "next_build_prompt.md").is_file()
    assert "next build prompt" in result.output
    assert "38.6" in result.output


def test_audit_exits_0_for_a_shippable_repo(runner: CliRunner, cli_args, tmp_path: Path):
    result = runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "healthy_vite_ts_app"), "--offline", "--no-sandbox",
         "--quiet", "--out", str(tmp_path / "ok")],
    )
    assert result.exit_code == 0, result.output
    assert "ready" in result.output


def test_audit_json_mode_emits_only_json(runner: CliRunner, cli_args, tmp_path: Path):
    import json

    result = runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "healthy_fastapi_app"), "--offline", "--no-sandbox",
         "--json", "--out", str(tmp_path / "j")],
    )
    payload = json.loads(result.output)
    assert payload["schema_version"] == "2.0-bridge"
    assert payload["critical_alert"]["triggered"] is False


def test_audit_rejects_unknown_format(runner: CliRunner, cli_args):
    result = runner.invoke(
        app, [*cli_args, "audit", str(FIXTURES / "healthy_fastapi_app"), "--format", "pdf"]
    )
    assert result.exit_code == 2
    assert "unknown format" in result.output


def test_audit_reports_missing_target(runner: CliRunner, cli_args):
    result = runner.invoke(app, [*cli_args, "audit", "/definitely/not/here"])
    assert result.exit_code == 2
    assert "error:" in result.output


def test_no_prompt_flag_suppresses_prompt(runner: CliRunner, cli_args, tmp_path: Path):
    out = tmp_path / "noprompt"
    result = runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "healthy_vite_ts_app"), "--offline", "--no-sandbox",
         "--quiet", "--no-prompt", "--out", str(out)],
    )
    assert result.exit_code == 0
    assert not (out / "next_build_prompt.md").exists()


def test_list_shows_the_completed_audit(runner: CliRunner, cli_args, tmp_path: Path):
    runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "healthy_fastapi_app"), "--offline", "--no-sandbox",
         "--quiet", "--out", str(tmp_path / "l")],
    )
    result = runner.invoke(app, [*cli_args, "list"])
    assert result.exit_code == 0
    assert "healthy_fastapi_app" in result.output
    assert "AUDIT ID" in result.output


def test_show_renders_markdown_and_prompt(runner: CliRunner, cli_args, tmp_path: Path):
    runner.invoke(
        app,
        [*cli_args, "audit", str(FIXTURES / "vulnerable_sample_app"), "--offline", "--no-sandbox",
         "--quiet", "--out", str(tmp_path / "s")],
    )
    listing = runner.invoke(app, [*cli_args, "list"])
    audit_id = next(
        token.split()[0] for token in listing.output.splitlines() if "vulnerable_sample_app" in token
    )

    md = runner.invoke(app, [*cli_args, "show", audit_id, "--format", "md"])
    assert md.exit_code == 0
    assert "CRITICAL SECURITY ALERT" in md.output

    prompt = runner.invoke(app, [*cli_args, "show", audit_id, "--format", "prompt"])
    assert prompt.exit_code == 0
    assert "# Next Build Prompt" in prompt.output

    missing = runner.invoke(app, [*cli_args, "show", "nope"])
    assert missing.exit_code == 1


def test_prompt_command_writes_from_report_file(runner: CliRunner, cli_args, tmp_path: Path):
    out = tmp_path / "p.md"
    result = runner.invoke(
        app, [*cli_args, "prompt-file", "reports/healthy_fastapi_app/audit_report.json", "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert out.is_file()
    assert "## 1. Your objective" in out.read_text()
    assert "tasks" in result.output


def test_prompt_command_rejects_non_report_file(runner: CliRunner, cli_args, tmp_path: Path):
    bogus = tmp_path / "bogus.json"
    bogus.write_text('{"not": "a report"}')
    result = runner.invoke(app, [*cli_args, "prompt-file", str(bogus)])
    assert result.exit_code == 2
    assert "not a valid RepoScore report" in result.output
