"""RepoScore CLI — a thin adapter over ``reposcore_core``.

Commands:
    reposcore audit <path|url> [--offline] [--no-sandbox] [--out DIR] [--format md,json,prompt]
    reposcore prompt <audit_id|path> [--out FILE]      # next build prompt from an audit
    reposcore serve [--host H] [--port P]
    reposcore list
    reposcore show <audit_id> [--format md|json|prompt]
    reposcore inspect <path|url>
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Optional

import typer

from reposcore_core.config import Settings, get_settings
from reposcore_core.ingestion import RepoLoader, discover
from reposcore_core.orchestrator import AuditOptions, Orchestrator
from reposcore_core.reporting import render_json, render_markdown, render_prompt
from reposcore_core.schemas.scoring import AuditReport
from reposcore_core.storage.sqlite_store import SQLiteStore

from .ui import UI

app = typer.Typer(
    add_completion=False,
    help="RepoScore v2.0 (Bridge Edition) — evidence-based repository auditing.",
    no_args_is_help=True,
    rich_markup_mode=None,
)

VALID_FORMATS = ("md", "json", "prompt")


# --------------------------------------------------------------------------- helpers
def _ui(ctx: typer.Context) -> UI:
    return ctx.obj["ui"]


def _resolve_backend(no_sandbox: bool, sandbox_backend: Optional[str], settings: Settings) -> str:
    if no_sandbox:
        return "none"
    return sandbox_backend or settings.sandbox_backend


def _fail(ctx: typer.Context, message: str, code: int = 2) -> None:
    ui = _ui(ctx)
    ui.line(ui.paint(f"  error: {message}", "\x1b[31m"))
    raise typer.Exit(code=code)


# ----------------------------------------------------------------------------- audit
@app.command()
def audit(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Local directory or git URL to audit"),
    offline: bool = typer.Option(
        True, "--offline/--online", help="Offline deterministic mode (no LLM, no network)"
    ),
    no_sandbox: bool = typer.Option(False, "--no-sandbox", help="Skip all sandbox execution"),
    sandbox_backend: Optional[str] = typer.Option(
        None, "--sandbox-backend", help="docker (default) | subprocess (opt-in local fallback) | none"
    ),
    allow_dep_install: bool = typer.Option(
        False, "--allow-dep-install", help="Permit a network install stage when deps are missing"
    ),
    out: Optional[Path] = typer.Option(None, "--out", help="Directory for the report artefacts"),
    formats: str = typer.Option("md,json,prompt", "--format", help="Comma-separated: md,json,prompt"),
    no_prompt: bool = typer.Option(
        False, "--no-prompt", help="Do not write next_build_prompt.md"
    ),
    keep_workspace: bool = typer.Option(
        False, "--keep-workspace", help="Keep the temp workspace (debug)"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only the verdict line and paths"),
    json_out: bool = typer.Option(False, "--json", help="Print only the JSON report to stdout"),
) -> None:
    """Run a full five-factor audit against a repository."""
    ui = _ui(ctx)
    settings = ctx.obj["settings"]
    out_dir = out or settings.report_dir
    fmt = tuple(part.strip().lower() for part in formats.split(",") if part.strip())
    unknown = [f for f in fmt if f not in VALID_FORMATS]
    if unknown:
        _fail(ctx, f"unknown format(s): {', '.join(unknown)} (valid: {', '.join(VALID_FORMATS)})")

    backend = _resolve_backend(no_sandbox, sandbox_backend, settings)
    if not json_out and not quiet:
        ui.header(
            target,
            "offline" if offline else "llm",
            backend,
            str(out_dir),
        )

    orchestrator = Orchestrator(
        settings=settings,
        event_sink=None if (json_out or quiet) else ui.stage,
    )
    options = AuditOptions(
        target=target,
        offline=offline,
        sandbox=not no_sandbox,
        sandbox_backend=backend,
        out_dir=out_dir,
        # The prompt is a document, not a report format — it is written alongside every run.
        formats=tuple(f for f in fmt if f in {"md", "json"}) or ("md", "json"),
        write_prompt=not no_prompt,
        keep_workspace=keep_workspace,
        allow_dep_install=allow_dep_install,
    )
    try:
        result = asyncio.run(orchestrator.run(options))
    except Exception as exc:  # noqa: BLE001
        _fail(ctx, str(exc))

    report = result.report
    if json_out:
        payload = json.loads(render_json(report, include_derived=True))
        if "prompt" in result.report_paths and not no_prompt:
            payload["next_build_prompt"] = {
                "path": str(result.report_paths["prompt"]),
                "task_count": len(render_prompt(report).tasks),
            }
        typer.echo(json.dumps(payload, indent=2, sort_keys=False))
        _exit_for(report)

    ui.verdict(report)
    if not quiet:
        ui.alert(report)
        ui.summary(report)
        ui.priorities(report)
        ui.factors(report)
        ui.findings(report)
        ui.warnings(report)

    summary = None
    if "prompt" in result.report_paths:
        prompt_doc = render_prompt(report)
        summary = (
            f"{len(prompt_doc.tasks)} tasks · {sum(t.phase == 'P0' for t in prompt_doc.tasks)} P0"
            f" · paste it into your coding agent"
        )
    ui.artefacts(result.report_paths, summary)
    ui.footer(report)

    _exit_for(report)


def _exit_for(report: AuditReport) -> None:
    """0 = shippable, 1 = completed but not shippable. Assertion failures use 2."""
    code = 0 if report.production_ready and not report.critical_alerts else 1
    raise typer.Exit(code=code)


# ---------------------------------------------------------------------------- prompt
@app.command()
def prompt(
    ctx: typer.Context,
    audit_id: str = typer.Argument(..., help="Audit id (from `reposcore list`) or a report JSON path"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write to a file instead of stdout"),
) -> None:
    """Generate the next build prompt for a stored audit."""
    ui = _ui(ctx)
    report = _load_report(ctx, audit_id)
    document = render_prompt(report)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(document.text, encoding="utf-8")
        phases = {p: sum(1 for t in document.tasks if t.phase == p) for p in ("P0", "P1", "P2", "P3")}
        ui.line(
            f"  {ui.paint('written', '\x1b[1m')} {out}"
            f"  {ui.paint(f'{len(document.tasks)} tasks (' + ', '.join(f'{k} {v}' for k, v in phases.items() if v) + ')', '\x1b[90m')}"
        )
        return

    typer.echo(document.text)


# ------------------------------------------------------------------------------ show
@app.command()
def show(
    ctx: typer.Context,
    audit_id: str = typer.Argument(..., help="Audit id from `reposcore list`"),
    fmt: str = typer.Option("md", "--format", help="md | json | prompt"),
    save: Optional[Path] = typer.Option(None, "--save", help="Write the rendered document here"),
) -> None:
    """Render a stored audit report."""
    ui = _ui(ctx)
    report = _load_report(ctx, audit_id)

    choice = fmt.lower()
    if choice == "json":
        text = render_json(report, include_derived=True)
    elif choice in {"prompt", "next-build", "next_build_prompt"}:
        text = render_prompt(report).text
    elif choice in {"md", "markdown"}:
        text = render_markdown(report)
    else:
        _fail(ctx, f"unknown format {fmt!r} (valid: md, json, prompt)")

    if save:
        save.parent.mkdir(parents=True, exist_ok=True)
        save.write_text(text, encoding="utf-8")
        ui.line(f"  written {save}")
        return
    typer.echo(text)


@app.command(name="prompt-file")
def prompt_file(
    ctx: typer.Context,
    path: Path = typer.Argument(..., help="A report JSON file (e.g. reports/x/audit_report.json)"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write to a file instead of stdout"),
) -> None:
    """Generate the next build prompt straight from a report JSON file."""
    ui = _ui(ctx)
    if not path.is_file():
        _fail(ctx, f"{path} does not exist")
    try:
        report = AuditReport.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        _fail(ctx, f"{path} is not a valid RepoScore report ({type(exc).__name__})")

    document = render_prompt(report)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(document.text, encoding="utf-8")
        ui.line(f"  written {out}  ({len(document.tasks)} tasks)")
        return
    typer.echo(document.text)


# ------------------------------------------------------------------------------ list
@app.command(name="list")
def list_audits(
    ctx: typer.Context,
    limit: int = typer.Option(20, "--limit", "-n", help="How many audits to show"),
) -> None:
    """List previously stored audits."""
    ui = _ui(ctx)
    settings = ctx.obj["settings"]
    store = SQLiteStore(settings.db_path)
    summaries = store.list_audits(limit=limit)
    if not summaries:
        ui.line(ui.paint("  no audits stored yet — run: reposcore audit <path>", "\x1b[90m"))
        return

    ui.line()
    ui.line(
        ui.paint(f"  {'AUDIT ID':<17}{'SCORE':<9}{'READY':<7}{'CREATED':<18}TARGET", "\x1b[2m")
    )
    for summary in summaries:
        scored = summary.overall_score is not None
        score = f"{summary.overall_score:.1f} {summary.grade}" if scored else "—"
        colour = (
            "\x1b[32m" if scored and summary.overall_score >= 80
            else "\x1b[33m" if scored and summary.overall_score >= 60
            else "\x1b[31m" if scored else "\x1b[90m"
        )
        ready = (
            ui.paint("yes", "\x1b[32m") if summary.production_ready
            else ui.paint("no", "\x1b[31m") if summary.production_ready is not None
            else ui.paint("—", "\x1b[90m")
        )
        created = summary.created_at.strftime("%Y-%m-%d %H:%M") if summary.created_at else "—"
        # NOTE: colour codes are invisible but count as characters, so the plain fields are padded
        # before colourising to keep the columns aligned.
        ui.line(
            f"  {ui.paint(f'{summary.audit_id:<17}', colour)}"
            f"{ui.paint(f'{score:<9}', colour)}"
            f"{ready:<7}"
            f"{ui.paint(f'{created:<18}', '\x1b[90m')}"
            f"{summary.target_name}"
        )
    ui.line()


# --------------------------------------------------------------------------- inspect
@app.command()
def inspect(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Local directory or git URL"),
) -> None:
    """Show the polyglot DiscoveryManifest without running an audit."""
    ui = _ui(ctx)
    try:
        loaded = RepoLoader().load(target)
    except Exception as exc:  # noqa: BLE001
        _fail(ctx, str(exc))
    try:
        manifest, _, _ = discover(loaded)
    finally:
        loaded.cleanup()

    ui.line()
    ui.line(f"  {ui.paint(manifest.target_name, '\x1b[1m')}  {ui.paint(str(manifest.root), '\x1b[90m')}")
    ui.line(
        ui.paint(
            f"  {manifest.analyzed_files} files · {manifest.total_loc} LOC · "
            f"{manifest.primary_language or 'unknown'} · {len(manifest.stacks)} stack signals",
            "\x1b[90m",
        )
    )
    rows: tuple[tuple[str, list[str]], ...] = (
        ("stacks", [f"{s.name} ({s.package_root})" if s.package_root not in {'.', ''} else s.name
                    for s in manifest.stacks]),
        ("databases", manifest.databases),
        ("entry points", [e.path for e in manifest.entry_points]),
        ("route files", [f"{r.path} ({r.routes_found} routes, auth={'yes' if r.auth_guarded else 'no'})"
                         for r in manifest.route_files]),
        ("uploads", manifest.upload_handlers),
        ("tests", manifest.test_files),
        ("runners", manifest.test_runners),
        ("lockfiles", manifest.lockfiles),
        ("ci", manifest.ci_files),
        ("containers", manifest.docker_files),
        ("env examples", manifest.env_example_files),
    )
    for label, values in rows:
        if not values:
            continue
        ui.line()
        ui.line(f"  {ui.paint(label, '\x1b[2m')}")
        for value in values[:10]:
            ui.line(f"    · {value}")
        if len(values) > 10:
            ui.line(ui.paint(f"    · … {len(values) - 10} more", "\x1b[90m"))
    ui.line()


# ----------------------------------------------------------------------------- serve
@app.command()
def serve(
    ctx: typer.Context,
    host: str = typer.Option(None, "--host", help="Bind address (default 127.0.0.1)"),
    port: int = typer.Option(None, "--port", help="Port (default 8787)"),
    reload: bool = typer.Option(False, "--reload", help="Auto-reload (development)"),
) -> None:
    """Start the FastAPI dashboard with live SSE streaming."""
    import uvicorn

    ui = _ui(ctx)
    settings = ctx.obj["settings"]
    settings.ensure_dirs()
    bind_host = host or settings.api_host
    bind_port = port or settings.api_port
    ui.line()
    ui.line(f"  {ui.paint('dashboard', '\x1b[1m')}  http://{bind_host}:{bind_port}")
    ui.line(ui.paint(f"  database   {settings.db_path}", "\x1b[90m"))
    ui.line()
    uvicorn.run("reposcore_api.app:app", host=bind_host, port=bind_port, reload=reload, log_level="info")


# ------------------------------------------------------------------------ internals
def _load_report(ctx: typer.Context, reference: str) -> AuditReport:
    """Accept an audit id *or* a path to a report JSON."""
    candidate = Path(reference)
    if candidate.is_file():
        try:
            return AuditReport.model_validate_json(candidate.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            _fail(ctx, f"{candidate} is not a valid RepoScore report ({type(exc).__name__})")

    settings = ctx.obj["settings"]
    report = SQLiteStore(settings.db_path).get_report(reference)
    if report is None:
        _fail(ctx, f"audit {reference!r} not found (try `reposcore list`)", code=1)
    return report


@app.callback()
def main(
    ctx: typer.Context,
    db: Optional[Path] = typer.Option(None, "--db", help="Override REPOSCORE_DB_PATH"),
    reports: Optional[Path] = typer.Option(None, "--reports", help="Override the report directory"),
    offline: bool = typer.Option(True, "--offline/--online", help="Global default for offline mode"),
    no_colour: bool = typer.Option(False, "--no-color", help="Disable ANSI colour output"),
) -> None:
    settings = get_settings()
    if db or reports or not offline:
        settings = settings.model_copy(
            update={
                "db_path": db or settings.db_path,
                "report_dir": reports or settings.report_dir,
                "offline": offline,
            }
        )
    settings.ensure_dirs()
    ctx.obj = {"settings": settings, "ui": UI(colour=False if no_colour else None)}


if __name__ == "__main__":  # pragma: no cover
    app()
