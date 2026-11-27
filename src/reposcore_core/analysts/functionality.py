"""FunctionalityAnalyst — build verification, env parity, stubs and route wiring."""

from __future__ import annotations

import re
from pathlib import Path

from ..ingestion.source_index import is_test_path
from ..sandbox.profiles import build_profiles
from ..schemas.evidence import ToolRunStatus
from .base import AuditContext, BaseAnalyst, FactorDraft, SandboxCheckOutcome

ENV_REFERENCES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js", re.compile(r"(?:process\.env\.([A-Z][A-Z0-9_]{2,})|process\.env\[['\"]([A-Z][A-Z0-9_]{2,})['\"]\])")),
    ("vite", re.compile(r"import\.meta\.env\.([A-Z][A-Z0-9_]{2,})")),
    ("python", re.compile(r"os\.(?:getenv|environ\.get)\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]")),
    ("python-dict", re.compile(r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]\s*\]")),
    ("pydantic", re.compile(r"Field\([^)]*env\s*=\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]")),
)
ENV_DEFINED = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=")
STUB_PATTERNS = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
PY_STUB = re.compile(r"raise\s+NotImplementedError|^\s*pass\s*$", re.MULTILINE)
JS_STUB = re.compile(r"catch\s*\([^)]*\)\s*(?:=>\s*)?\{\s*\}|\.catch\(\s*\([^)]*\)\s*=>\s*\{\s*\}\s*\)|return\s+null;\s*//\s*stub")
MOCK_DATA = re.compile(r"(mock[A-Z]\w+|dummy[A-Z]\w+|fake[A-Z]\w+|MOCK_|DUMMY_)")
PLACEHOLDER_TEXT = re.compile(r"(lorem ipsum|coming soon|not implemented|todo: implement)", re.IGNORECASE)


class FunctionalityAnalyst(BaseAnalyst):
    factor = "functionality"
    display_name = "Functionality & Completeness"

    def analyze(self, ctx: AuditContext) -> FactorDraft:
        draft = FactorDraft(factor=self.factor, base_score=88.0)

        self._build_verification(ctx, draft)
        self._env_parity(ctx, draft)
        self._stub_scan(ctx, draft)
        self._route_wiring(ctx, draft)

        draft.note(
            f"{len(ctx.manifest.test_runners)} test runner(s), "
            f"{len(ctx.manifest.entry_points)} entry point(s) resolved."
        )
        return draft

    # -------------------------------------------------------------- build check
    def _build_verification(self, ctx: AuditContext, draft: FactorDraft) -> None:
        profiles = build_profiles(ctx.tools)
        if not profiles:
            draft.check(
                "functionality.build",
                ToolRunStatus.SKIPPED_NO_DEPS,
                provenance="VERIFIED_FACT",
                skip_reason=(
                    "no production build command is executable (missing node_modules / build script "
                    "or Python package root)"
                ),
            )
            # Not scored as a *failure* (rubric rule 2), but a small, explicitly-labelled penalty
            # reflects that completeness could not be evidenced at all.
            draft.penalise("production build could not be verified", 6.0)
            draft.note("Build verification skipped — reported as unverified, not as a build failure.")
            return

        for profile in profiles:
            result = ctx.run_command(profile)
            outcome = SandboxCheckOutcome(result)
            if result.status.skipped:
                outcome.register(draft, _check_id(profile.profile_id))
                draft.penalise("production build could not be verified", 6.0)
                draft.note(f"{profile.profile_id} skipped ({result.skip_reason}).")
                continue

            outcome.register(draft, _check_id(profile.profile_id))
            if result.ok:
                draft.bonus(f"{profile.profile_id} succeeded (exit 0)", 15.0)
                draft.note(f"Production build verified: `{profile.command_line}` exited 0 in {result.duration_ms}ms.")
            else:
                draft.penalise(f"{profile.profile_id} failed (exit {result.exit_code})", 25.0)
                errors = _extract_build_errors(result.output_tail(4000))
                draft.add(
                    self.finding(
                        severity="HIGH",
                        provenance="VERIFIED_FACT",
                        confidence=0.97,
                        rule_id="FUNC-BUILD-FAIL",
                        title=f"Production build fails (`{profile.command_line}`)",
                        description=(
                            f"The sandboxed build exited {result.exit_code}. A repository that cannot "
                            f"build cannot be deployed. First error(s): {errors or 'see tool output'}"
                        ),
                        remediation="Fix the compiler/bundler errors, then gate deployments on `npm run build` in CI.",
                        tool_source=profile.profile_id,
                        raw_tool_output=result.output_tail(3000),
                    )
                )

    # --------------------------------------------------------------- env parity
    def _env_parity(self, ctx: AuditContext, draft: FactorDraft) -> None:
        referenced: dict[str, tuple[str, int]] = {}
        for relative in ctx.index.code_files():
            if is_test_path(relative):
                continue
            for _, pattern in ENV_REFERENCES:
                for match in pattern.finditer(ctx.index.read(relative)):
                    name = next((g for g in match.groups() if g), None)
                    if not name:
                        continue
                    line = ctx.index.read(relative)[: match.start()].count("\n") + 1
                    referenced.setdefault(name, (relative, line))

        if not referenced:
            draft.check(
                "functionality.env-parity",
                ToolRunStatus.SKIPPED,
                skip_reason="no environment variables referenced in source",
            )
            return

        documented: set[str] = set()
        for relative in ctx.manifest.env_example_files:
            for line in ctx.index.lines(relative):
                match = ENV_DEFINED.match(line)
                if match:
                    documented.add(match.group(1))

        missing = {name: loc for name, loc in referenced.items() if name not in documented}
        draft.check(
            "functionality.env-parity",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=(
                f"{len(referenced)} env vars referenced; {len(documented)} documented; "
                f"{len(missing)} undocumented"
            ),
        )

        if not ctx.manifest.env_example_files:
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id="FUNC-NO-ENV-EXAMPLE",
                    title="No `.env.example` documented",
                    description=(
                        f"{len(referenced)} environment variables are read at runtime but no "
                        "`.env.example` exists, so a fresh checkout cannot be configured."
                    ),
                    remediation="Commit `.env.example` listing every required variable with dummy values.",
                    tool_source="heuristic-ast",
                )
            )

        for name, (path, line) in sorted(missing.items())[:12]:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.85,
                    rule_id="FUNC-UNDOCUMENTED-ENV",
                    title=f"Undocumented environment variable `{name}`",
                    description=f"`{name}` is read at {path}:{line} but is not declared in `.env.example`.",
                    remediation=f"Add `{name}=` to `.env.example` with a description comment.",
                    tool_source="heuristic-ast",
                    file_path=path,
                    line_start=line,
                )
            )

        # Env-file presence is a *positive* signal only when the example exists.
        if documented and not missing:
            draft.bonus("environment variables fully documented", 3.0)

    # ---------------------------------------------------------------- stub scan
    def _stub_scan(self, ctx: AuditContext, draft: FactorDraft) -> None:
        todos = [
            match
            for match in ctx.index.grep(STUB_PATTERNS, max_matches=400)
            if not is_test_path(match.path)
        ]
        density = len(todos) / max(ctx.manifest.total_loc / 1000.0, 1.0)
        draft.check(
            "functionality.stub-scan",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(todos)} TODO/FIXME markers ({density:.1f} per 1000 LOC)",
        )
        if len(todos) > 10:
            draft.add(
                self.finding(
                    severity="MEDIUM" if len(todos) > 40 else "LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.8,
                    rule_id="FUNC-TODO-DENSITY",
                    title=f"{len(todos)} unfinished markers in production source",
                    description=(
                        f"TODO/FIXME/HACK markers appear {density:.1f} times per 1000 LOC, which "
                        "signals unfinished workflows rather than polish."
                    ),
                    remediation="Convert markers into tracked issues and resolve the ones in user-facing paths first.",
                    tool_source="heuristic-regex",
                    file_path=todos[0].path,
                    line_start=todos[0].line,
                )
            )

        for match in ctx.index.grep(PY_STUB, max_matches=40):
            if is_test_path(match.path):
                continue
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="MEDIUM",
                    rule_id="FUNC-UNIMPLEMENTED",
                    title="Unimplemented code path",
                    description="A `NotImplementedError`/bare `pass` body makes the function silently useless.",
                    remediation="Implement the path or remove it so callers fail loudly at build time.",
                    confidence=0.75,
                )
            )

        for match in ctx.index.grep(JS_STUB, max_matches=40):
            if is_test_path(match.path):
                continue
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="MEDIUM",
                    rule_id="FUNC-EMPTY-BRANCH",
                    title="Empty branch / stub return",
                    description="An empty catch or body-less arrow stub drops work silently in production.",
                    remediation="Handle the branch explicitly and cover it with a test.",
                    confidence=0.7,
                )
            )

        mocks = [
            match
            for match in ctx.index.grep(MOCK_DATA, max_matches=60)
            if not is_test_path(match.path)
        ]
        if len(mocks) > 3:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.7,
                    rule_id="FUNC-MOCK-DATA-IN-SRC",
                    title="Mock/dummy data referenced outside tests",
                    description=f"{len(mocks)} mock identifiers appear in production source paths.",
                    remediation="Move fixtures into test scope and load real data through the repository layer.",
                    tool_source="heuristic-regex",
                    file_path=mocks[0].path,
                    line_start=mocks[0].line,
                )
            )

        placeholders = list(ctx.index.grep(PLACEHOLDER_TEXT, max_matches=20))
        for match in placeholders[:5]:
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="LOW",
                    rule_id="FUNC-PLACEHOLDER-UI",
                    title="Placeholder copy left in the interface",
                    description="User-facing placeholder text ('coming soon', 'lorem ipsum') remains in the code.",
                    remediation="Replace with real copy or gate the feature behind a flag.",
                    confidence=0.7,
                )
            )

    # ------------------------------------------------------------- route wiring
    def _route_wiring(self, ctx: AuditContext, draft: FactorDraft) -> None:
        declared = sum(route.routes_found for route in ctx.manifest.route_files)
        mounted = 0
        server_files = [
            entry.path for entry in ctx.manifest.entry_points if entry.kind == "server_entry"
        ] + [f for f in ctx.index.by_suffix(".ts", ".js", ".py") if "server" in Path(f).name or Path(f).name in {"main.py", "app.py", "index.js", "index.ts"}]

        for relative in sorted(set(server_files)):
            text = ctx.index.read(relative)
            mounted += len(re.findall(r"\b(?:app|server)\.use\s*\(", text))
            mounted += len(re.findall(r"include_router\s*\(", text))

        draft.check(
            "functionality.route-wiring",
            ToolRunStatus.OK if declared else ToolRunStatus.SKIPPED,
            provenance="STATIC_OBSERVATION",
            skip_reason=None if declared else "no HTTP routes detected (library or static site)",
            applicable=bool(declared),
            detail=f"{declared} route declarations; {mounted} mount/include statements",
        )

        if declared and not ctx.manifest.entry_points:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.7,
                    rule_id="FUNC-NO-ENTRYPOINT",
                    title="Routes declared but no recognisable entry point",
                    description=(
                        f"{declared} routes were found, but no conventional server entry point "
                        "(server/index.js, src/server.ts, app/main.py …) was detected."
                    ),
                    remediation="Add a single documented entry point that mounts all routers.",
                    tool_source="heuristic-fs",
                )
            )
        elif declared and mounted == 0:
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.65,
                    rule_id="FUNC-UNMOUNTED-ROUTER",
                    title="Routes declared but never mounted",
                    description="No `app.use(...)`/`include_router(...)` mounting was found for the declared routes.",
                    remediation="Mount each router in the entry point and add a smoke test per route.",
                    tool_source="heuristic-ast",
                )
            )
        elif declared and mounted:
            draft.bonus("routers mounted in an entry point", 2.0)


def _check_id(profile_id: str) -> str:
    return profile_id if profile_id.startswith("functionality.") else f"functionality.{profile_id}"


def _extract_build_errors(output: str) -> str:
    lines = [
        line.strip()
        for line in (output or "").splitlines()
        if re.search(r"(error TS\d+:|ERROR|Error:|failed|Cannot find)", line)
    ]
    return " | ".join(lines[:3])[:400]
