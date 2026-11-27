"""CodeQualityAnalyst — type safety, lint, complexity hotspots, architecture modularity."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from ..ingestion.source_index import is_test_path
from ..sandbox.profiles import lint_profiles, typecheck_profiles
from ..sandbox.runner import SandboxStatus
from ..schemas.evidence import ToolRunStatus
from .base import AuditContext, BaseAnalyst, FactorDraft, SandboxCheckOutcome

GOD_FILE_LOC = 500
NESTING_SUSPECT_LOC = 300
PATTERNS = {
    "ts_any": re.compile(r"(?::\s*any\b|as\s+any\b|<any>)"),
    "ts_ignore": re.compile(r"@ts-(?:ignore|nocheck)|eslint-disable(?:-next-line)?"),
    "console": re.compile(r"\bconsole\.(log|debug|warn|error)\s*\("),
    "py_print": re.compile(r"^\s*print\s*\(", re.MULTILINE),
    "broad_except": re.compile(r"except\s*(?:Exception)?\s*:\s*(?:pass|\.\.\.)?"),
    "empty_catch": re.compile(r"catch\s*\([^)]*\)\s*(?:=>\s*)?\{\s*\}|\.catch\(\s*\([^)]*\)\s*=>\s*\{\s*\}\s*\)"),
    "todo": re.compile(r"\b(TODO|FIXME|HACK|XXX)\b"),
    "fun_len_ts": re.compile(r"(?:function\s+\w+|=>)\s*[^{]*\{"),
}
ARCH_DB_IN_UI = re.compile(
    r"(from\s+['\"](?:mongoose|mongoose/|firebase-admin|@prisma/client|pg|mysql2|sequelize)['\"]|"
    r"require\(['\"](?:mongoose|firebase-admin|@prisma/client)['\"]\))"
)
UI_PATH = re.compile(r"(src/components|src/pages|components/|pages/|screens/)")
LOOSE_TS_CONFIG = re.compile(r"\"(?:strict|noImplicitAny|strictNullChecks)\"\s*:\s*false")


class CodeQualityAnalyst(BaseAnalyst):
    factor = "code_quality"
    display_name = "Code Quality & Architecture"

    def analyze(self, ctx: AuditContext) -> FactorDraft:
        draft = FactorDraft(factor=self.factor, base_score=100.0)

        self._type_safety(ctx, draft)
        self._hotspots(ctx, draft)
        self._clutter(ctx, draft)
        self._architecture(ctx, draft)
        self._run_tools(ctx, draft)

        draft.note(
            f"{ctx.manifest.total_loc} LOC across {ctx.manifest.analyzed_files} analysed files; "
            f"{len(draft.findings)} quality findings."
        )
        return draft

    # ------------------------------------------------------------ type safety
    def _type_safety(self, ctx: AuditContext, draft: FactorDraft) -> None:
        ts_files = ctx.index.by_suffix(".ts", ".tsx")
        py_files = ctx.index.by_suffix(".py")

        for relative in ctx.index.matching(lambda f: Path(f).name.startswith("tsconfig")):
            if LOOSE_TS_CONFIG.search(ctx.index.read(relative)):
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=relative,
                        line=_line_of(ctx, relative, LOOSE_TS_CONFIG),
                        severity="HIGH",
                        rule_id="QUALITY-TS-NOT-STRICT",
                        title="TypeScript strictness disabled",
                        description="`strict`/`noImplicitAny` is turned off, so type errors are unenforced.",
                        remediation="Enable `\"strict\": true` and fix the surfaced errors incrementally with `// @ts-expect-error` markers.",
                        confidence=0.9,
                    )
                )

        if ts_files:
            any_hits = sum(1 for _ in ctx.index.grep(PATTERNS["ts_any"], files=ts_files, max_matches=5_000))
            typed_symbols = sum(
                len(re.findall(r"(?::\s*\w+|interface\s+\w+|type\s+\w+)", ctx.index.read(f)))
                for f in ts_files
            )
            ratio = any_hits / max(typed_symbols, 1)
            draft.check(
                "code_quality.any-ratio",
                ToolRunStatus.OK,
                provenance="STATIC_OBSERVATION",
                detail=f"any_count={any_hits} typed_symbols={typed_symbols} ratio={ratio:.3f}",
            )
            if any_hits >= 5 and ratio > 0.05:
                draft.add(
                    self.finding(
                        severity="MEDIUM",
                        provenance="STATIC_OBSERVATION",
                        confidence=0.8,
                        rule_id="QUALITY-EXCESSIVE-ANY",
                        title="Excessive `any` usage in TypeScript",
                        description=(
                            f"{any_hits} `any` escapes against {typed_symbols} typed symbols "
                            f"({ratio:.1%}), which defeats the type system at module boundaries."
                        ),
                        remediation="Replace `any` with precise types/unknown + narrowing, and add lint rules "
                        "(`@typescript-eslint/no-explicit-any`).",
                        tool_source="heuristic-ast",
                    )
                )
        elif py_files:
            untyped = 0
            for relative in py_files:
                for match in ctx.index.grep(r"^\s*def\s+\w+\s*\((?![^)]*->)", files=[relative]):
                    untyped += 1
                    if untyped > 3:
                        break
            draft.check(
                "code_quality.python-annotations",
                ToolRunStatus.OK,
                provenance="STATIC_OBSERVATION",
                detail=f"{untyped} public functions without return annotations",
            )
            if untyped > 3:
                draft.add(
                    self.finding(
                        severity="LOW",
                        provenance="STATIC_OBSERVATION",
                        confidence=0.7,
                        rule_id="QUALITY-MISSING-ANNOTATIONS",
                        title="Public functions missing return annotations",
                        description=f"{untyped}+ functions lack return type annotations, limiting static checking.",
                        remediation="Add annotations and enforce them with `mypy --strict` in CI.",
                        tool_source="heuristic-ast",
                    )
                )

        suppression = list(ctx.index.grep(PATTERNS["ts_ignore"], max_matches=50))
        if len(suppression) > 10:
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.75,
                    rule_id="QUALITY-TYPE-SUPPRESSION",
                    title="Heavy use of type/lint suppressions",
                    description=f"{len(suppression)} `@ts-ignore`/`eslint-disable` markers found.",
                    remediation="Replace suppressions with real types; track the remainder as explicit debt.",
                    tool_source="heuristic-ast",
                    file_path=suppression[0].path,
                    line_start=suppression[0].line,
                )
            )

    # -------------------------------------------------------------- hotspots
    def _hotspots(self, ctx: AuditContext, draft: FactorDraft) -> None:
        god_files = []
        for relative in ctx.index.code_files():
            if is_test_path(relative):
                continue
            loc = ctx.index.line_count(relative)
            if loc > GOD_FILE_LOC:
                god_files.append((relative, loc))

        god_files.sort(key=lambda pair: pair[1], reverse=True)
        for relative, loc in god_files[:10]:
            draft.add(
                self.finding(
                    severity="MEDIUM" if loc > 900 else "LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.9,
                    rule_id="QUALITY-GOD-FILE",
                    title=f"Oversized file ({loc} LOC)",
                    description=(
                        f"`{relative}` is {loc} lines. Files this large mix several responsibilities and "
                        "are the usual home of untested edge cases."
                    ),
                    remediation="Split by responsibility into cohesive modules (<300 LOC) with narrow interfaces.",
                    tool_source="heuristic-loc",
                    file_path=relative,
                )
            )

        draft.check(
            "code_quality.hotspots",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(god_files)} file(s) over {GOD_FILE_LOC} LOC",
        )

        # Duplicate helper definitions across files (copy-paste drift signal).
        definitions: dict[str, set[str]] = defaultdict(set)
        for relative in ctx.index.code_files():
            if is_test_path(relative):
                continue
            for match in ctx.index.grep(
                r"(?:^|\s)(?:export\s+)?(?:async\s+)?function\s+(\w{6,})",
                files=[relative],
                max_matches=200,
            ):
                if match.group:
                    definitions[match.group].add(relative)

        duplicated = {name: files for name, files in definitions.items() if len(files) >= 3}
        if duplicated:
            name = max(duplicated, key=lambda key: len(duplicated[key]))
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.6,
                    rule_id="QUALITY-DUPLICATED-LOGIC",
                    title="Duplicated helper implementations",
                    description=(
                        f"`{name}` is defined in {len(duplicated[name])} files "
                        f"({', '.join(sorted(duplicated[name])[:4])}); copies drift apart over time."
                    ),
                    remediation="Extract the shared helper into one module and import it everywhere.",
                    tool_source="heuristic-ast",
                    file_path=sorted(duplicated[name])[0],
                )
            )

    # ---------------------------------------------------------------- clutter
    def _clutter(self, ctx: AuditContext, draft: FactorDraft) -> None:
        console_hits = [
            match
            for match in ctx.index.grep(PATTERNS["console"], max_matches=400)
            if not is_test_path(match.path) and not match.path.endswith(("vite.config.ts", "vite.config.js"))
        ]
        if len(console_hits) > 5:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.85,
                    rule_id="QUALITY-CONSOLE-CLUTTER",
                    title=f"{len(console_hits)} console statements in production source",
                    description="Debug logging leaks internal state to the browser console and clutters logs.",
                    remediation="Route diagnostics through a single logger with levels, and strip debug calls in production builds.",
                    tool_source="heuristic-regex",
                    file_path=console_hits[0].path,
                    line_start=console_hits[0].line,
                )
            )

        py_prints = [
            match
            for match in ctx.index.grep(PATTERNS["py_print"], max_matches=200)
            if not is_test_path(match.path)
        ]
        if len(py_prints) > 5:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.85,
                    rule_id="QUALITY-PRINT-LOGGING",
                    title=f"{len(py_prints)} print() calls instead of logging",
                    description="print() bypasses log levels, handlers and structured fields.",
                    remediation="Use the logging module (or structlog) with per-module loggers.",
                    tool_source="heuristic-regex",
                    file_path=py_prints[0].path,
                    line_start=py_prints[0].line,
                )
            )

        empty_catches = list(ctx.index.grep(PATTERNS["empty_catch"], max_matches=50))
        broad = list(ctx.index.grep(PATTERNS["broad_except"], max_matches=50))
        for match in (empty_catches + broad)[:8]:
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="MEDIUM",
                    rule_id="QUALITY-SWALLOWED-ERROR",
                    title="Error swallowed without handling",
                    description="An empty/silent catch block hides failures, including database and network errors.",
                    remediation="Log with context and either recover deliberately or re-raise a typed error.",
                    confidence=0.85,
                )
            )

    # ----------------------------------------------------------- architecture
    def _architecture(self, ctx: AuditContext, draft: FactorDraft) -> None:
        ui_db_leaks = [
            match
            for match in ctx.index.grep(ARCH_DB_IN_UI, max_matches=50)
            if UI_PATH.search(match.path)
        ]
        for match in ui_db_leaks[:6]:
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="HIGH",
                    rule_id="QUALITY-UI-COUPLED-DB",
                    title="UI component imports the database layer directly",
                    description=(
                        "A front-end component depends on a database/admin SDK, which either ships "
                        "server credentials to the browser or bypasses the API boundary entirely."
                    ),
                    remediation="Move data access behind the API client module; the UI should only speak HTTP.",
                    confidence=0.85,
                )
            )

        # Monolithic router files (all routes in one file) signal missing modularity.
        if ctx.manifest.route_files:
            biggest = max(
                ctx.manifest.route_files, key=lambda r: r.routes_found, default=None
            )
            if biggest and biggest.routes_found >= 20:
                draft.add(
                    self.finding(
                        severity="MEDIUM",
                        provenance="STATIC_OBSERVATION",
                        confidence=0.8,
                        rule_id="QUALITY-MONOLITHIC-ROUTER",
                        title=f"{biggest.routes_found} routes declared in a single file",
                        description=f"`{biggest.path}` declares all routes inline, coupling unrelated domains.",
                        remediation="Split routers by domain (rooms, guests, billing, uploads) and mount them in the app entry point.",
                        tool_source="heuristic-ast",
                        file_path=biggest.path,
                    )
                )

        top_dirs = [d for d in ctx.manifest.top_level_dirs if not d.startswith(".")]
        if len(top_dirs) == 0:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.7,
                    rule_id="QUALITY-FLAT-STRUCTURE",
                    title="Flat repository structure",
                    description="All files sit at the repository root, leaving no module boundaries.",
                    remediation="Introduce `src/`, `server/`, `tests/` boundaries with clear ownership.",
                    tool_source="heuristic-fs",
                )
            )

        draft.check(
            "code_quality.architecture",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(top_dirs)} top-level module(s); {len(ui_db_leaks)} UI→DB coupling hit(s)",
        )
        if len(top_dirs) >= 3:
            draft.bonus("modular top-level structure", 3.0)

    # ------------------------------------------------------------ sandbox tools
    def _run_tools(self, ctx: AuditContext, draft: FactorDraft) -> None:
        profiles = typecheck_profiles(ctx.tools) + lint_profiles(ctx.tools)
        if not profiles:
            draft.check(
                "code_quality.typecheck",
                ToolRunStatus.SKIPPED_NO_DEPS,
                provenance="VERIFIED_FACT",
                skip_reason="no typechecker/linter runnable (dependencies not installed)",
            )
            draft.note("Typecheck/lint skipped: dependencies are not installed.")
            return

        for profile in profiles:
            result = ctx.run_command(profile)
            check_id = (
                profile.profile_id
                if profile.profile_id.startswith("code_quality.")
                else f"code_quality.{profile.profile_id}"
            )
            SandboxCheckOutcome(result).register(draft, check_id)
            if result.status.skipped:
                draft.note(f"{profile.profile_id} skipped ({result.skip_reason}).")
                continue
            errors = _count_tool_errors(profile.profile_id, result.stdout + "\n" + result.stderr)
            if errors:
                severity = "HIGH" if errors >= 20 else "MEDIUM"
                draft.add(
                    self.finding(
                        severity=severity,
                        provenance="VERIFIED_FACT",
                        confidence=min(0.95, 0.75 + ctx.runner.confidence_weight * 0.15),
                        rule_id=f"QUALITY-{'TYPECHECK' if profile.intent == 'typecheck' else 'LINT'}-ERRORS",
                        title=f"{profile.profile_id.split('.')[-1]} reported {errors} error(s)",
                        description=(
                            f"The sandboxed `{profile.command_line}` run exited {result.exit_code} with "
                            f"{errors} error line(s)."
                        ),
                        remediation="Fix the reported type/lint errors; gate merges on this check in CI.",
                        tool_source=profile.profile_id,
                        raw_tool_output=result.output_tail(2500),
                    )
                )
            elif result.ok:
                draft.bonus(f"{profile.profile_id} clean", 4.0)


def _count_tool_errors(profile_id: str, output: str) -> int:
    if not output:
        return 0
    if "tsc" in profile_id:
        return len(re.findall(r"error TS\d+:", output))
    if "ruff" in profile_id:
        return len(re.findall(r"^[^:\n]+:\d+:\d+:", output, re.MULTILINE))
    if "eslint" in profile_id:
        return len(re.findall(r"^\S+:\d+:\d+:", output, re.MULTILINE))
    if "mypy" in profile_id:
        return len(re.findall(r": error:", output))
    return 0


def _line_of(ctx: AuditContext, relative: str, pattern: re.Pattern[str]) -> int:
    """1-based line number of the first match of ``pattern`` in ``relative``."""
    text = ctx.index.read(relative)
    match = pattern.search(text)
    if not match:
        return 1
    return text[: match.start()].count("\n") + 1
