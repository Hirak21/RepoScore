"""TestingAnalyst — test discovery, sandbox execution, pass-rate and reliability signals."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..ingestion.source_index import is_test_path

from ..sandbox.profiles import test_profiles
from ..sandbox.runner import SandboxStatus
from ..schemas.evidence import ToolRunStatus
from .base import AuditContext, BaseAnalyst, FactorDraft, SandboxCheckOutcome

NO_TESTS_CAP = 30.0
PYTEST_SUMMARY = re.compile(
    r"(?P<passed>\d+)\s+passed|(?P<failed>\d+)\s+failed|(?P<errors>\d+)\s+error|(?P<skipped>\d+)\s+skipped",
    re.IGNORECASE,
)
VITEST_SUMMARY = re.compile(r"Tests\s+(?P<failed>\d+)\s+failed\s*\|\s*(?P<passed>\d+)\s+passed|Tests\s+(?P<p2>\d+)\s+passed")
COVERAGE_RE = re.compile(r"(?:All files|TOTAL)[^\n]*?(\d{1,3}(?:\.\d+)?)\s*%")
ERROR_HANDLING = re.compile(r"(try\s*\{|try\s*:|except\s|\.catch\(|catch\s*\(|errorBoundary|ErrorBoundary)")
TIMEOUT_CONFIG = re.compile(r"(timeout|AbortSignal|AbortController|signal\s*:)")
AWAIT_FETCH = re.compile(r"\bawait\s+fetch\s*\(")
REACT_ROOT = re.compile(r"createRoot\([^)]*\)\.render")
ERROR_BOUNDARY = re.compile(r"(ErrorBoundary|componentDidCatch|errorElement|onError)")
HTTP_CALL = re.compile(r"\b(?:requests\.(?:get|post|put|delete)|axios\.(?:get|post|put|delete)|fetch)\s*\(")


TEST_PYRAMID = {
    "unit": re.compile(r"\.(?:test|spec)\.[jt]sx?$|test_[^/]*\.py$"),
    "e2e": re.compile(r"(?:^|/)(?:e2e|playwright|cypress)/|\.e2e\.[jt]s$"),
    "integration": re.compile(r"(?:^|/)(?:integration|api)/.*\.(?:test|spec)\.[jt]sx?$|test_(?:api|integration)"),
}


class TestingAnalyst(BaseAnalyst):
    factor = "testing"
    display_name = "Testing & Reliability"

    def analyze(self, ctx: AuditContext) -> FactorDraft:
        draft = FactorDraft(factor=self.factor, base_score=60.0)

        test_files = ctx.manifest.test_files
        has_tests = bool(test_files)
        self._discovery(ctx, draft, test_files)

        if not has_tests:
            draft.cap("NO_TESTS_PRESENT", NO_TESTS_CAP)
            draft.add(
                self.finding(
                    severity="HIGH",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.95,
                    rule_id="TEST-NO-TESTS",
                    title="No automated tests in the repository",
                    description=(
                        "No unit, integration or end-to-end test files were discovered. Every "
                        "regression in this repository reaches production undetected, so the testing "
                        "score is capped at 30 regardless of other signals."
                    ),
                    remediation=(
                        "Add a test runner (vitest/pytest), cover the highest-risk workflows first "
                        "(auth, uploads, billing), and run them in CI on every pull request."
                    ),
                    tool_source="heuristic-fs",
                )
            )
        else:
            self._test_pyramid(ctx, draft, test_files)

        self._execution(ctx, draft, has_tests)
        self._reliability(ctx, draft)
        return draft

    # --------------------------------------------------------------- discovery
    def _discovery(self, ctx: AuditContext, draft: FactorDraft, test_files: list[str]) -> None:
        draft.check(
            "testing.discovery",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=(
                f"{len(test_files)} test file(s); runners={ctx.manifest.test_runners or 'none detected'}; "
                f"configs={[Path(f).name for f in ctx.index.matching(lambda p: 'test' in Path(p).name and Path(p).suffix in {'.ts', '.js', '.py', '.json', '.ini', '.toml'})][:5]}"
            ),
        )
        if not ctx.manifest.test_runners and test_files:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.75,
                    rule_id="TEST-NO-RUNNER-CONFIG",
                    title="Test files present without a runner configuration",
                    description="Test files exist but no vitest/jest/pytest configuration was detected.",
                    remediation="Commit the runner config so tests can be executed reproducibly in CI.",
                    tool_source="heuristic-fs",
                )
            )

    def _test_pyramid(self, ctx: AuditContext, draft: FactorDraft, test_files: list[str]) -> None:
        buckets = {kind: 0 for kind in TEST_PYRAMID}
        for relative in test_files:
            for kind, pattern in TEST_PYRAMID.items():
                if pattern.search(relative):
                    buckets[kind] += 1
                    break
            else:
                buckets["unit"] += 1

        draft.check(
            "testing.pyramid",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"unit={buckets['unit']} integration={buckets['integration']} e2e={buckets['e2e']}",
        )
        if buckets["e2e"] == 0:
            draft.add(
                self.finding(
                    severity="LOW",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.7,
                    rule_id="TEST-NO-E2E",
                    title="No end-to-end tests",
                    description="No Playwright/Cypress specs were found, so user journeys are unverified.",
                    remediation="Add a small Playwright suite covering login and the primary booking/payment path.",
                    tool_source="heuristic-fs",
                )
            )
        if buckets["unit"] >= 3:
            draft.bonus("meaningful unit-test coverage surface", 5.0)

    # --------------------------------------------------------------- execution
    def _execution(self, ctx: AuditContext, draft: FactorDraft, has_tests: bool) -> None:
        profiles = test_profiles(ctx.tools) if has_tests else []
        if not profiles:
            draft.check(
                "testing.execution",
                ToolRunStatus.SKIPPED_NO_DEPS,
                provenance="VERIFIED_FACT",
                skip_reason=(
                    "test execution not possible (no runnable test command or dependencies missing)"
                    if has_tests
                    else "no tests to execute"
                ),
                applicable=has_tests,
            )
            return

        for profile in profiles:
            result = ctx.run_command(profile)
            outcome = SandboxCheckOutcome(result)
            if result.status.skipped:
                outcome.register(draft, _check_id(profile.profile_id))
                draft.note(f"{profile.profile_id} skipped ({result.skip_reason}).")
                continue

            outcome.register(draft, _check_id(profile.profile_id))
            stats = _parse_test_stats(result.stdout + "\n" + result.stderr)
            total = stats["passed"] + stats["failed"] + stats["errors"]
            coverage = _parse_coverage(result.stdout)

            if result.ok and total > 0 and stats["failed"] == 0 and stats["errors"] == 0:
                draft.base_score = 85.0
                draft.bonus(f"{stats['passed']} tests passed in sandbox", 8.0)
                if coverage is not None:
                    if coverage >= 70:
                        draft.bonus(f"coverage {coverage:.0f}%", 7.0)
                    elif coverage < 40:
                        draft.penalise(f"low coverage {coverage:.0f}%", 6.0)
                if stats["skipped"]:
                    draft.add(
                        self.finding(
                            severity="LOW",
                            provenance="VERIFIED_FACT",
                            confidence=0.85,
                            rule_id="TEST-SKIPPED-CASES",
                            title=f"{stats['skipped']} test(s) skipped",
                            description="Skipped tests hide broken behaviour while keeping CI green.",
                            remediation="Fix or delete skipped tests; do not merge permanent skips.",
                            tool_source=profile.profile_id,
                        )
                    )
                draft.note(
                    f"Verified test run: {stats['passed']} passed, 0 failed "
                    f"(`{profile.command_line}`)."
                )
            elif result.ok and total == 0:
                draft.penalise("test command produced no parseable results", 10.0)
                draft.add(
                    self.finding(
                        severity="MEDIUM",
                        provenance="VERIFIED_FACT",
                        confidence=0.9,
                        rule_id="TEST-NO-RESULTS",
                        title="Test command exited 0 but ran no tests",
                        description="The configured test command collected zero tests, giving false confidence.",
                        remediation="Ensure the runner's test globs match the test directory and fail on empty runs.",
                        tool_source=profile.profile_id,
                        raw_tool_output=result.output_tail(2000),
                    )
                )
            else:
                ratio = stats["failed"] / max(total, 1)
                draft.penalise("test suite failed in sandbox", 20.0 + ratio * 15.0)
                draft.add(
                    self.finding(
                        severity="HIGH",
                        provenance="VERIFIED_FACT",
                        confidence=0.97,
                        rule_id="TEST-SUITE-FAIL",
                        title="Test suite fails in an isolated sandbox",
                        description=(
                            f"The sandboxed run exited {result.exit_code}: {stats['failed']} failed, "
                            f"{stats['errors']} error(s), {stats['passed']} passed."
                        ),
                        remediation="Reproduce with a clean checkout and fix the failing cases before shipping.",
                        tool_source=profile.profile_id,
                        raw_tool_output=result.output_tail(3000),
                    )
                )

    # -------------------------------------------------------------- reliability
    def _reliability(self, ctx: AuditContext, draft: FactorDraft) -> None:
        """Flag error-handling gaps only when the *whole file* lacks the countermeasure."""
        checks: list[tuple[str, str, str, str, str]] = []  # rule, severity, path, line, description

        for relative in ctx.index.code_files():
            if is_test_path(relative):
                continue
            text = ctx.index.read(relative)
            if not text:
                continue
            has_handling = bool(ERROR_HANDLING.search(text))

            if AWAIT_FETCH.search(text) and not has_handling:
                match = AWAIT_FETCH.search(text)
                checks.append(
                    (
                        "REL-UNHANDLED-REJECTION",
                        "MEDIUM",
                        relative,
                        _line_of(text, AWAIT_FETCH),
                        "An awaited network call sits in a file with no try/catch or `.catch()`, so a "
                        "failed request surfaces as an unhandled rejection.",
                    )
                )
            if REACT_ROOT.search(text) and not ERROR_BOUNDARY.search(text) and not has_handling:
                checks.append(
                    (
                        "REL-NO-ERROR-BOUNDARY",
                        "LOW",
                        relative,
                        _line_of(text, REACT_ROOT),
                        "The React root renders with no error boundary, so a single render error blanks "
                        "the entire application.",
                    )
                )
            if (
                HTTP_CALL.search(text)
                and not TIMEOUT_CONFIG.search(text)
                and not has_handling
                and Path(relative).suffix in {".ts", ".tsx", ".js", ".py"}
                and "test" not in relative.lower()
            ):
                checks.append(
                    (
                        "REL-NO-TIMEOUT",
                        "MEDIUM",
                        relative,
                        _line_of(text, HTTP_CALL),
                        "Outbound HTTP calls are made with no timeout or AbortSignal, so a hung upstream "
                        "can pin a request handler open.",
                    )
                )

        for rule_id, severity, path, line, description in checks[:10]:
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=path,
                    line=line,
                    severity=severity,
                    rule_id=rule_id,
                    title="Reliability gap in error handling",
                    description=description,
                    remediation=(
                        "Wrap the call in try/except or a typed error handler, surface the failure to the "
                        "user, and add an error boundary at the app root."
                        if "timeout" not in description
                        else "Configure explicit connect/read timeouts (AbortSignal) and retry idempotent "
                        "calls with backoff."
                    ),
                    confidence=0.7,
                    context_lines=1,
                )
            )

        draft.check(
            "testing.reliability",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(checks)} error-handling gap(s) detected across {len(ctx.index.code_files())} source files",
        )
        draft.note(
            f"{len(draft.findings)} testing/reliability finding(s); "
            f"{draft.skipped_checks} check(s) skipped."
        )


def _line_of(text: str, pattern: re.Pattern[str]) -> int:
    match = pattern.search(text)
    if not match:
        return 1
    return text[: match.start()].count("\n") + 1


def _check_id(profile_id: str) -> str:
    return profile_id if profile_id.startswith("testing.") else f"testing.{profile_id}"


def _parse_test_stats(output: str) -> dict[str, int]:
    """Parse pytest/vitest/jest summaries into counts."""
    stats = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    if not output:
        return stats

    for match in PYTEST_SUMMARY.finditer(output):
        for key in ("passed", "failed", "errors", "skipped"):
            value = match.group(key)
            if value:
                stats[key] = max(stats[key], int(value))

    for match in VITEST_SUMMARY.finditer(output):
        if match.group("passed"):
            stats["passed"] = max(stats["passed"], int(match.group("passed")))
        if match.group("failed"):
            stats["failed"] = max(stats["failed"], int(match.group("failed")))
        if match.group("p2"):
            stats["passed"] = max(stats["passed"], int(match.group("p2")))

    # Jest JSON output
    try:
        data = json.loads(output[output.find("{") :]) if "{" in output else {}
        if isinstance(data, dict) and "numPassedTests" in data:
            stats["passed"] = max(stats["passed"], int(data.get("numPassedTests", 0)))
            stats["failed"] = max(stats["failed"], int(data.get("numFailedTests", 0)))
    except (json.JSONDecodeError, ValueError):
        pass

    # Fallback: dotted progress lines (pytest -q without summary)
    if stats["passed"] == 0 and stats["failed"] == 0:
        dots = re.findall(r"^[.sF]{3,}\s*(\[|$)", output, re.MULTILINE)
        if dots:
            for line in output.splitlines():
                if re.match(r"^[.sF]+\s*(\[|$)", line):
                    stats["passed"] += line.count(".")
                    stats["failed"] += line.count("F")
                    stats["skipped"] += line.count("s")
    return stats


def _parse_coverage(output: str) -> float | None:
    match = COVERAGE_RE.search(output or "")
    if match:
        try:
            value = float(match.group(1))
            return value if 0.0 <= value <= 100.0 else None
        except ValueError:
            return None
    return None
