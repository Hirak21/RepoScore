"""Next-build prompt generator.

Turns an :class:`AuditReport` into a copy-paste-ready build prompt for a coding agent (Arena,
Claude Code, Cursor, OpenCode…). The point is continuity: the audit says *what is wrong with the
evidence to prove it*, this document says *what to build next, in what order, and how to prove the
fix landed*.

Grounding rules (identical spirit to ``llm/synthesizer.py``):
* Every task cites the ``EvidenceItem.id`` values it is derived from.
* Severity, file paths and rule ids come from the report — never invented.
* If the audit has no critical/high findings, the prompt switches to a hardening/ratchet plan instead
  of pretending there is an emergency.

The generator is fully deterministic and therefore works in ``--offline`` mode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..constants import GRADE_BANDS
from ..schemas.evidence import SEVERITIES, EvidenceItem
from ..schemas.scoring import AuditReport

# Remediation playbooks per rule family. These turn a one-line finding into an implementable task
# with acceptance criteria. Families are matched on rule-id prefixes.
PLAYBOOKS: dict[str, tuple[str, list[str]]] = {
    "SECRET": (
        "Secret rotation & history purge",
        [
            "Revoke/rotate every exposed credential at the provider, then issue replacements into the "
            "platform secret store (never into a file).",
            "Purge the values from git history (`git filter-repo --replace-text` or BFG) and force-push "
            "with the team's coordination.",
            "Add a pre-commit secret scanner (gitleaks/detect-secrets) and a CI check that fails on any "
            "high-entropy hit.",
        ],
    ),
    "SEC-DB-URI": (
        "Database credential hygiene",
        [
            "Rotate the database password and switch to per-environment, least-privilege users.",
            "Load the URI from the environment/secret manager only; fail fast at boot when it is absent.",
        ],
    ),
    "SEC-UPLOAD": (
        "PII upload hardening",
        [
            "Enforce a size limit and a MIME allow-list validated by magic bytes, not by the client header "
            "(`file-type` / `python-magic`).",
            "Generate server-side filenames (UUID) and assert the resolved path stays inside the upload root.",
            "Move objects to private storage and serve them through authenticated, short-lived signed URLs "
            "scoped to the tenant.",
        ],
    ),
    "SEC-UNAUTHENTICATED": (
        "Route authorisation",
        [
            "Mount authentication middleware on the router so no handler can be added unguarded by accident.",
            "Add an explicit per-route authorisation check (role + tenant) and a test that asserts a 401/403 "
            "for anonymous and cross-tenant callers.",
        ],
    ),
    "SEC-TENANT": (
        "Tenant isolation",
        [
            "Derive the tenant/property id from the verified session or JWT claim — never from query/body.",
            "Centralise it in one repository helper that injects the scope into every query, and add a test "
            "proving property A cannot read property B.",
        ],
    ),
    "SEC-NOSQL": (
        "Injection sink removal",
        [
            "Replace string-built query operators with typed filter objects; whitelist allowed filter keys.",
            "Add a regression test that sends a malicious operator payload and asserts it is rejected.",
        ],
    ),
    "SEC-SQL": (
        "Injection sink removal",
        [
            "Convert every interpolated statement to a parameterised query or ORM filter.",
            "Add a regression test with a payload containing quote/comment characters.",
        ],
    ),
    "SEC-COMMAND": (
        "Shell execution removal",
        [
            "Replace the shell invocation with an argv-list API (`execFile`/`subprocess.run([...])`).",
            "Validate every argument against an allow-list and reject path traversal.",
        ],
    ),
    "SEC-DANGEROUS": (
        "XSS sink removal",
        [
            "Sanitise with DOMPurify before rendering HTML, or render text instead of HTML.",
            "Add a strict Content-Security-Policy header and an error boundary around rich-text rendering.",
        ],
    ),
    "SEC-INNERHTML": (
        "XSS sink removal",
        [
            "Use `textContent`/framework escaping; never assign server data to `innerHTML`.",
            "Add a CSP header and a lint rule banning `innerHTML`.",
        ],
    ),
    "SEC-CORS": (
        "CORS lockdown",
        [
            "Replace wildcard origins with an explicit allow-list read from configuration.",
            "Only enable `credentials: true` for trusted first-party hosts.",
        ],
    ),
    "SEC-CLIENT-TRUSTED": (
        "Server-authoritative billing",
        [
            "Recompute totals server-side from stored rates/line items; ignore client-supplied amounts.",
            "Store money as integer minor units and make charge endpoints idempotent via an idempotency key.",
        ],
    ),
    "SEC-FLOAT": (
        "Monetary precision",
        [
            "Migrate float money handling to integer minor units (paise/cents) end to end, including the UI "
            "formatting layer.",
        ],
    ),
    "SEC-FIRESTORE": (
        "Storage rules",
        [
            "Deny by default; require `request.auth` and a matching tenant claim in every rule.",
            "Add emulator rule tests to CI.",
        ],
    ),
    "DEPENDENCY": (
        "Dependency upgrade",
        [
            "Upgrade the affected packages to patched releases and regenerate the lockfile.",
            "Enable an automated dependency audit (Dependabot / pip-audit) in CI.",
        ],
    ),
    "ENV-DOCS": (
        "Environment documentation",
        [
            "Add every referenced variable to `.env.example` with a description, and fail fast at boot "
            "when a required one is missing.",
        ],
    ),
    "TEST": (
        "Test suite foundation",
        [
            "Add a runner (vitest/pytest) with one smoke test per critical route and a CI job that blocks merges.",
            "Prioritise the highest-risk paths first: auth, uploads, billing calculations, tenant scoping.",
        ],
    ),
    "FUNC-BUILD": (
        "Build repair",
        [
            "Fix the compiler/bundler errors listed in the evidence until `npm run build` exits 0.",
            "Gate deployments on a clean build in CI.",
        ],
    ),
    "DEVOPS-NO-CI": (
        "CI pipeline",
        [
            "Add a workflow running install → typecheck → build → test on every pull request, marked required.",
        ],
    ),
    "DEVOPS-NO-LOCKFILE": (
        "Reproducible installs",
        [
            "Commit the lockfile and switch CI to `npm ci` / `uv sync --frozen`.",
        ],
    ),
    "DEVOPS-NO-GITIGNORE": (
        "Repository hygiene",
        [
            "Add a `.gitignore` covering `.env*`, dependencies, build output and caches.",
        ],
    ),
    "QUALITY-TS": (
        "Type-safety ratchet",
        [
            "Fix the surfaced type errors and enable `strict` (plus `noImplicitAny`) in `tsconfig`.",
            "Add `tsc --noEmit` and mypy to CI so the type surface cannot silently weaken.",
        ],
    ),
    "QUALITY-": (
        "Code quality ratchet",
        [
            "Resolve the listed quality findings (complexity, duplication, swallowed errors).",
            "Add the matching linter rule to CI so the finding class cannot regress.",
        ],
    ),
    "REL-": (
        "Error handling & resilience",
        [
            "Wrap outbound calls with typed error handling and explicit timeouts (AbortSignal).",
            "Add an error boundary at the app root so one failure cannot blank the UI.",
        ],
    ),
    "DOCS-": (
        "Documentation completion",
        [
            "Rewrite the README with overview, prerequisites, install/run, environment variables, tests "
            "and architecture notes.",
            "Document every required env var in `.env.example` with a one-line comment.",
        ],
    ),
    "DEVOPS-CI": (
        "CI pipeline",
        [
            "Add a workflow running install → typecheck → build → test on every pull request, marked required.",
        ],
    ),
    "DEVOPS-GITIGNORE": (
        "Repository hygiene",
        [
            "Add a `.gitignore` covering `.env*`, dependencies, build output and caches.",
        ],
    ),
    "QUALITY-UI-COUPLED-DB": (
        "Architecture boundary repair",
        [
            "Remove database/admin SDK imports from UI modules; move the logic behind the API client.",
            "Add an import-boundary lint rule so the coupling cannot return.",
        ],
    ),
}

# Explicit rule-prefix → playbook family. Longest prefix wins, so specific playbooks
# (e.g. ``QUALITY-UI-COUPLED-DB``) beat their generic parents.
RULE_FAMILIES: tuple[tuple[str, str], ...] = (
    ("SEC-HARDCODED", "SECRET"),
    ("SEC-PRIVATE-KEY", "SECRET"),
    ("SEC-COMMITTED-ENV", "SECRET"),
    ("SEC-AUTH-TOKEN", "SECRET"),
    ("SEC-DB-URI", "SEC-DB-URI"),
    ("SEC-UPLOAD", "SEC-UPLOAD"),
    ("SEC-UNAUTHENTICATED", "SEC-UNAUTHENTICATED"),
    ("SEC-TENANT", "SEC-TENANT"),
    ("SEC-NOSQL", "SEC-NOSQL"),
    ("SEC-SQL", "SEC-SQL"),
    ("SEC-COMMAND", "SEC-COMMAND"),
    ("SEC-DYNAMIC-EVAL", "SEC-COMMAND"),
    ("SEC-DANGEROUS", "SEC-DANGEROUS"),
    ("SEC-INNERHTML", "SEC-INNERHTML"),
    ("SEC-CORS", "SEC-CORS"),
    ("SEC-CLIENT-TRUSTED", "SEC-CLIENT-TRUSTED"),
    ("SEC-FLOAT", "SEC-FLOAT"),
    ("SEC-FIRESTORE", "SEC-FIRESTORE"),
    ("SEC-NO-LOCKFILE", "DEVOPS-NO-LOCKFILE"),
    ("SEC-VULN-DEP", "DEPENDENCY"),
    ("TEST-", "TEST"),
    ("FUNC-BUILD", "FUNC-BUILD"),
    ("FUNC-NO-ENV", "ENV-DOCS"),
    ("FUNC-UNDOCUMENTED-ENV", "ENV-DOCS"),
    ("QUALITY-UI-COUPLED-DB", "QUALITY-UI-COUPLED-DB"),
    ("QUALITY-TS", "QUALITY-TS"),
    ("QUALITY-", "QUALITY-"),
    ("REL-", "REL-"),
    ("DOCS-", "DOCS-"),
    ("DEVOPS-CI", "DEVOPS-CI"),
    ("DEVOPS-NO-CI", "DEVOPS-CI"),
    ("DEVOPS-GITIGNORE", "DEVOPS-GITIGNORE"),
    ("DEVOPS-NO-GITIGNORE", "DEVOPS-GITIGNORE"),
    ("DEVOPS-NO-LOCKFILE", "DEVOPS-NO-LOCKFILE"),
    ("DEVOPS-NO-ENV", "ENV-DOCS"),
)


def _family(rule_id: str) -> str | None:
    """Map a rule id to its playbook family (longest matching prefix wins)."""
    best: tuple[int, str] | None = None
    for prefix, family in RULE_FAMILIES:
        if rule_id.startswith(prefix) and (best is None or len(prefix) > best[0]):
            best = (len(prefix), family)
    return best[1] if best else None


# Fallback playbook per factor, used when no rule family matches.
FACTOR_PLAYBOOK: dict[str, tuple[str, list[str]]] = {
    "security": ("Security hardening", ["Remediate the listed security findings and re-run the audit."]),
    "code_quality": (
        "Code quality ratchet",
        ["Fix the listed quality findings and add the corresponding linter/type rule to CI so they cannot regress."],
    ),
    "functionality": (
        "Functionality completion",
        ["Close the listed completeness gaps and document the resulting behaviour."],
    ),
    "testing": (
        "Reliability & tests",
        ["Add the missing tests and error handling listed in the evidence."],
    ),
    "docs_devops": (
        "Docs & DevOps",
        ["Fill the documentation/deployment gaps listed in the evidence."],
    ),
    "llm": ("Synthesis", ["Review the listed recommendations."]),
}

SEVERITY_PHASE = {"CRITICAL": "P0", "HIGH": "P1", "MEDIUM": "P2", "LOW": "P3", "INFO": "P3"}

PHASE_TITLES = {
    "P0": "Phase 0 — Stop the bleeding (blocks any deployment)",
    "P1": "Phase 1 — Close high-severity gaps",
    "P2": "Phase 2 — Structural debt",
    "P3": "Phase 3 — Polish & ratchets",
}


@dataclass
class BuildTask:
    phase: str
    title: str
    why: str
    acceptance: list[str]
    evidence_ids: list[str]
    locations: list[str]
    rules: list[str] = field(default_factory=list)

    def primary_rule(self) -> str:
        return self.rules[0] if self.rules else ""


@dataclass
class NextBuildPrompt:
    text: str
    tasks: list[BuildTask]
    path: str | None = None


def _loc(finding: EvidenceItem) -> str:
    return finding.label()


def group_tasks(report: AuditReport) -> list[BuildTask]:
    """Group findings into implementable tasks, best-first, grounded on evidence ids.

    Grouping rules:
    * A recognised rule family becomes **one** task, merged across severities and placed in the
      phase of its most severe member (the playbook is the same work either way).
    * Everything else groups per (factor, severity phase) so a repository with 20 README nits gets
      one documentation task, not twenty.
    """
    phase_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    tasks: dict[str, BuildTask] = {}

    def _ensure(key: str, phase: str, title: str, acceptance: list[str], finding: EvidenceItem) -> BuildTask:
        task = tasks.get(key)
        if task is None:
            task = BuildTask(
                phase=phase,
                title=title,
                why=finding.description,
                acceptance=list(acceptance),
                evidence_ids=[],
                locations=[],
                rules=[],
            )
            tasks[key] = task
        elif phase_order[phase] < phase_order[task.phase]:
            # Promote to the earlier phase; the most severe member decides when it must be done.
            task.phase = phase
            task.why = finding.description
        return task

    for finding in report.all_findings():
        if finding.severity == "INFO":
            continue
        phase = SEVERITY_PHASE.get(finding.severity, "P3")
        family = _family(finding.rule_id)

        if family:
            title, acceptance = PLAYBOOKS[family]
            task = _ensure(f"family:{family}", phase, title, acceptance, finding)
        else:
            fallback_title, acceptance = FACTOR_PLAYBOOK.get(
                finding.factor, ("Follow-up work", ["Review and remediate the listed findings."])
            )
            key = f"factor:{finding.factor}:{phase}"
            task = _ensure(key, phase, finding.title, acceptance, finding)

        task.evidence_ids.append(finding.id)
        if finding.file_path and finding.label() not in task.locations:
            task.locations.append(_loc(finding))
        if finding.rule_id not in task.rules:
            task.rules.append(finding.rule_id)

    # Fallback tasks that swallowed several findings get an honest, countable title.
    for key, task in tasks.items():
        if key.startswith("factor:") and len(task.rules) > 1:
            first = task.title
            task.title = f"{first} (+{len(task.rules) - 1} related)"

    return sorted(
        tasks.values(),
        key=lambda t: (phase_order[t.phase], len(t.evidence_ids) * -1, t.title),
    )


def _verification_commands(report: AuditReport, target: str) -> list[str]:
    commands = [
        f"reposcore audit {target} --offline --out ./reports/after --format md,json",
    ]
    if report.manifest.has_ecosystem("js"):
        commands.insert(0, "npm ci && npm run build && npm test")
    if report.manifest.has_ecosystem("python"):
        commands.insert(0, "pip install -e \".[dev]\" && pytest -q")
    if report.sandbox_available:
        commands.append(
            "reposcore audit " + target + " --out ./reports/after-sandbox   # sandboxed VERIFIED_FACT run"
        )
    return commands


def render_prompt(
    report: AuditReport,
    *,
    target: str | None = None,
    audience: str = "autonomous coding agent",
) -> NextBuildPrompt:
    """Render the next-build prompt for this audit."""
    # Report `target_uri` is the audited path (or git URL); it is the only value that makes the
    # verification command copy-pasteable, so prefer it over the bare folder name.
    target = target or report.target_uri or report.manifest.target_name
    tasks = group_tasks(report)
    phases_present = [p for p in ("P0", "P1", "P2", "P3") if any(t.phase == p for t in tasks)]
    stacks = ", ".join(sorted({s.name for s in report.manifest.stacks})) or "not detected"
    # GRADE_BANDS is ordered high → low; ascending gives the *next* band above the current score.
    next_grade_threshold = next(
        (band for band in sorted(GRADE_BANDS) if band[0] > report.overall_score), None
    )
    if report.cap_applied:
        # While the guardrail is active no grade above D is reachable: the first milestone is
        # clearing the critical findings, which is what the goal must say.
        target_score = 70.0
        grade_goal = "escape the cap — at least **70/100** with zero critical alerts"
    elif next_grade_threshold:
        # Aim one band above the current grade, but never demand less than the production bar.
        target_score = max(next_grade_threshold[0], 70.0)
        grade_goal = f"{next_grade_threshold[1]} (≥{target_score:.0f})"
    else:
        target_score = 90.0
        grade_goal = "A+ (hold ≥90)"

    lines: list[str] = []
    add = lines.append

    add("# Next Build Prompt — generated from a RepoScore audit")
    add("")
    add(f"> Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · audit "
        f"`{report.audit_id}` · schema `{report.schema_version}`")
    add("> Paste this whole document into your coding agent as the build instruction. "
        "It is grounded on the audit evidence: every task cites the evidence ids that justify it.")
    add("")

    # ---------------------------------------------------------------- context
    add("## 0. Context you must respect")
    add("")
    add(f"- **Repository:** `{target}` · stack: **{stacks}** · "
        f"{report.manifest.analyzed_files} files / {report.manifest.total_loc} LOC")
    add(f"- **Audited verdict:** {report.overall_score:.1f}/100 (grade **{report.grade}**), "
        f"verification confidence {report.overall_confidence:.0%}, "
        f"production ready: **{'yes' if report.production_ready else 'no'}**")
    if report.cap_applied:
        add(f"- **Guardrail active:** `{report.cap_applied}` — {len(report.critical_alerts)} critical "
            "security finding(s) hard-cap the composite at 59. Until they are fixed, no other work "
            "changes the rating.")
    if report.cap_applied:
        add(f"- **Definition of done:** re-run the audit at the end; {grade_goal} and no new HIGH findings.")
    else:
        add(f"- **Definition of done:** re-run the audit at the end; target grade **{grade_goal}** with "
            "**zero** critical alerts and no new HIGH findings.")
    if not report.sandbox_available:
        add("- **Caveat:** this audit ran without an execution sandbox, so build/test results are "
            "unverified. Run the verification commands below where Docker is available before "
            "declaring the work complete.")
    add("")
    if report.critical_alerts:
        add("**Non-negotiable rules**")
        add("")
        add("1. Rotate every exposed credential **before** any refactoring — a leaked key in git history "
            "stays leaked until it is revoked at the provider.")
        add("2. Do not weaken a check to make the audit pass (no blanket `@ts-ignore`, no disabled rule, "
            "no `--no-verify`). If a rule is genuinely wrong, say so and justify it.")
        add("3. Keep every change traceable to the evidence id listed with the task.")
        add("")

    # ------------------------------------------------------------- objective
    add("## 1. Your objective")
    add("")
    if report.critical_alerts:
        add("Take this repository from **blocked** to **deployable**: clear every P0 item, then work the "
            "phases in order. Do not start Phase 1 until all Phase 0 tasks are complete and verified.")
    else:
        add("Raise this repository from its current grade to the next band without regressing any existing "
            "score. Work the phases in order and stop when the definition of done is met.")
    add("")

    # ---------------------------------------------------------------- phases
    for phase in phases_present:
        phase_tasks = [t for t in tasks if t.phase == phase]
        add(f"## {PHASE_TITLES[phase]}")
        add("")
        for index, task in enumerate(phase_tasks, start=1):
            add(f"### {phase}.{index} {task.title}")
            add("")
            if task.why:
                add(f"**Why (from evidence):** {task.why}")
                add("")
            if task.locations:
                add("**Where:**")
                for loc in task.locations[:8]:
                    add(f"- `{loc}`")
                if len(task.locations) > 8:
                    add(f"- …and {len(task.locations) - 8} more location(s)")
                add("")
            add("**Do:**")
            for step in task.acceptance:
                add(f"- [ ] {step}")
            add("")
            add(f"**Evidence:** {', '.join(f'`{i}`' for i in task.evidence_ids)}"
                f" · rules: {', '.join(f'`{r}`' for r in task.rules[:5])}")
            add("")

    # ------------------------------------------------------------ ratchets
    add("## 2. Ratchets — prevent regressions")
    add("")
    ratchets: list[str] = []
    rules = {r for task in tasks for r in task.rules}
    if any(r.startswith(("SEC-UNAUTHENTICATED", "SEC-TENANT")) for r in rules):
        ratchets.append("Auth: a middleware-level guard plus one test per mutating route asserting 401/403 for "
                        "anonymous and cross-tenant callers.")
    if any(r.startswith("SEC-UPLOAD") for r in rules):
        ratchets.append("Uploads: a test uploading an oversized file and a wrong MIME type, both expected to fail.")
    if any(r.startswith(("SEC-CLIENT-TRUSTED", "SEC-FLOAT")) for r in rules):
        ratchets.append("Billing: a property-based test that server-computed totals match line items for "
                        "random split-payment inputs, using integer minor units.")
    if any(r.startswith("TEST") for r in rules):
        ratchets.append("Tests: CI job runs the suite and blocks merge on failure; coverage floor published.")
    ratchets.append("Secrets: pre-commit scanner + CI secret scan; `.env` ignored and only `.env.example` committed.")
    ratchets.append("Types: `strict: true` / `mypy` enforced in CI; no new `any`/`@ts-ignore` without a comment.")
    for item in ratchets:
        add(f"- [ ] {item}")
    add("")

    # ---------------------------------------------------------- verification
    add("## 3. Verification (run these, paste the output)")
    add("")
    add("```bash")
    for command in _verification_commands(report, target):
        add(command)
    add("```")
    add("")
    add("Pass criteria: the re-audit reports **zero** critical alerts, `production_ready: true`, and a "
        f"composite of at least **{target_score:.0f}/100**. "
        "Per-factor scores must not drop below their current values.")
    add("")
    add("Current per-factor baseline to beat:")
    add("")
    add("| Factor | Baseline | Confidence |")
    add("|---|---|---|")
    for name in ("security", "code_quality", "functionality", "testing", "docs_devops"):
        factor = report.factors.get(name)
        if factor:
            add(f"| {name.replace('_', ' ').title()} | {factor.raw_score:.1f} | {factor.confidence:.0%} |")
    add("")

    # -------------------------------------------------------------- handoff
    add("## 4. How to report back")
    add("")
    add("For each completed task output: the task id (e.g. `P0.2`), the files changed, and the evidence id "
        "it closes. At the end, paste the verification command output verbatim. If a task cannot be "
        "completed, say which one, why, and what you did instead — do not silently skip it.")
    add("")
    add("---")
    add("")
    add(f"_Generated by RepoScore v2.0 (Bridge Edition) · {len(tasks)} task(s) · "
        f"{len(report.critical_alerts)} critical · target audience: {audience}_")

    return NextBuildPrompt(text="\n".join(lines) + "\n", tasks=tasks)
