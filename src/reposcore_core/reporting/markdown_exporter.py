"""Deterministic Markdown engineering report."""

from __future__ import annotations

from ..constants import SEVERITY_ORDER
from ..schemas.evidence import EvidenceItem
from ..schemas.scoring import AuditReport

PROVENANCE_BADGE = {
    "VERIFIED_FACT": "✅ VERIFIED",
    "STATIC_OBSERVATION": "◐ STATIC",
    "AI_INTERPRETATION": "◇ AI",
}

SEVERITY_ORDER_LIST = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _bar(score: float, width: int = 20) -> str:
    filled = int(round(max(0.0, min(100.0, score)) / 100 * width))
    return "█" * filled + "░" * (width - filled)


def _fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%SZ") if value else "—"


def render_markdown(report: AuditReport) -> str:
    """Render a complete audit report as Markdown."""
    lines: list[str] = []
    alert = report.alert()
    add = lines.append

    add(f"# RepoScore Audit — {report.target_name}")
    add("")
    add(f"`audit_id` `{report.audit_id}` · schema `{report.schema_version}`")
    add("")
    add(f"- **Target:** `{report.target_uri}`")
    add(f"- **Started:** {_fmt_dt(report.started_at)} · **Completed:** {_fmt_dt(report.completed_at)}")
    add(
        f"- **Mode:** {'offline (deterministic)' if report.offline_mode else 'LLM-enriched'}"
        f" · **Sandbox:** {'available' if report.sandbox_available else 'unavailable (checks skipped)'}"
    )
    add("")

    if alert.triggered:
        add("> ## 🛑 CRITICAL SECURITY ALERT — PRODUCTION BLOCKED")
        add("> ")
        add(f"> {alert.summary}")
        add("> ")
        for finding in report.critical_alerts[:8]:
            add(f"> - **{finding.title}** — `{finding.label()}` ({finding.rule_id})")
        if len(report.critical_alerts) > 8:
            add(f"> - …and {len(report.critical_alerts) - 8} more critical finding(s).")
        add("")

    add("## Verdict")
    add("")
    add("| Metric | Value |")
    add("|---|---|")
    add(f"| **Overall score** | **{report.overall_score:.1f}/100** |")
    if report.cap_applied:
        add(f"| Uncapped score | {report.uncapped_score:.1f}/100 |")
        add(f"| Cap applied | `{report.cap_applied}` |")
    add(f"| **Grade** | **{report.grade}** |")
    add(f"| Verification confidence | {report.overall_confidence:.0%} |")
    add(f"| Production ready | {'✅ yes' if report.production_ready else '❌ no'} |")
    add(f"| Critical alerts | {len(report.critical_alerts)} |")
    add("")

    add(report.executive_summary.strip() or "_No executive summary produced._")
    add("")

    if report.top_priorities:
        add("## Prioritised remediation")
        add("")
        for index, item in enumerate(report.top_priorities, start=1):
            add(f"{index}. {item}")
        add("")

    for warning in report.warnings:
        add(f"> ⚠️ **{warning}**")
        add("")

    add("## Five-factor breakdown")
    add("")
    add("| Factor | Weight | Raw | Weighted | Confidence | Checks (run/skipped) |")
    add("|---|---|---|---|---|---|")
    for name in ("security", "code_quality", "functionality", "testing", "docs_devops"):
        factor = report.factors.get(name)
        if not factor:
            continue
        add(
            f"| {name.replace('_', ' ').title()} | {factor.weight:.0%} | {factor.raw_score:.1f} | "
            f"{factor.weighted_contribution:.1f} | {factor.confidence:.0%} | "
            f"{factor.checks_run}/{factor.checks_skipped} |"
        )
    add("")

    for name in ("security", "code_quality", "functionality", "testing", "docs_devops"):
        factor = report.factors.get(name)
        if not factor:
            continue
        add(f"### {name.replace('_', ' ').title()} — {factor.raw_score:.1f}/100")
        add("")
        add(f"`{_bar(factor.raw_score)}` confidence {factor.confidence:.0%}")
        add("")
        if factor.summary:
            add(factor.summary)
            add("")
        if factor.skip_reasons:
            add("**Skipped checks**")
            add("")
            for reason in factor.skip_reasons:
                add(f"- {reason}")
            add("")
        if factor.findings:
            add("| Severity | Provenance | Conf | Location | Finding |")
            add("|---|---|---|---|---|")
            for finding in sorted(
                factor.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file_path or "")
            ):
                add(
                    f"| {finding.severity} | {PROVENANCE_BADGE.get(finding.provenance, finding.provenance)} | "
                    f"{finding.confidence:.2f} | `{finding.label()}` | {finding.title} |"
                )
            add("")
            add("**Detail**")
            add("")
            for finding in sorted(
                factor.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file_path or "")
            ):
                lines.extend(_finding_block(finding))
        else:
            add("_No findings for this factor._")
            add("")

    add("## Discovery manifest")
    add("")
    manifest = report.manifest
    add(f"- Files analysed: **{manifest.analyzed_files}** / {manifest.total_files} · LOC **{manifest.total_loc}**")
    add(f"- Primary language: **{manifest.primary_language or 'unknown'}**")
    if manifest.stacks:
        stacks = ", ".join(
            f"{stack.name}" + (f" ({stack.package_root})" if stack.package_root not in {".", ""} else "")
            for stack in manifest.stacks
        )
        add(f"- Stacks: {stacks}")
    if manifest.databases:
        add(f"- Databases/ORMs: {', '.join(manifest.databases)}")
    if manifest.entry_points:
        add(f"- Entry points: {', '.join(f'`{e.path}`' for e in manifest.entry_points[:6])}")
    if manifest.route_files:
        add(
            f"- Route files: {len(manifest.route_files)} "
            f"({sum(r.routes_found for r in manifest.route_files)} routes)"
        )
    add(f"- Test files: {len(manifest.test_files)} · runners: {', '.join(manifest.test_runners) or 'none'}")
    add(f"- Lockfiles: {', '.join(manifest.lockfiles) or 'none'}")
    add(f"- CI: {', '.join(manifest.ci_files) or 'none'}")
    add(f"- Containers: {', '.join(manifest.docker_files) or 'none'}")
    if manifest.upload_handlers:
        add(f"- Upload handlers: {', '.join(f'`{p}`' for p in manifest.upload_handlers)}")
    add("")

    add("## Evidence ledger")
    add("")
    all_findings = report.all_findings()
    counts = {severity: 0 for severity in SEVERITY_ORDER_LIST}
    provenance_counts = {"VERIFIED_FACT": 0, "STATIC_OBSERVATION": 0, "AI_INTERPRETATION": 0}
    for finding in all_findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        provenance_counts[finding.provenance] = provenance_counts.get(finding.provenance, 0) + 1
    # Findings only carry the provenance of the *finding*; a clean, executed check produces no
    # finding at all. Counting checks as well is what makes "1 verified fact" honest on a repo whose
    # sandboxed test run passed.
    check_provenance = {"VERIFIED_FACT": 0, "STATIC_OBSERVATION": 0, "AI_INTERPRETATION": 0}
    for factor in report.factors.values():
        for run in factor.tool_runs:
            if run.status == "SKIPPED_NO_DEPS" or run.status.startswith("SKIPPED"):
                continue
            if run.provenance in check_provenance:
                check_provenance[run.provenance] += 1

    add("| Severity | Count |")
    add("|---|---|")
    for severity in SEVERITY_ORDER_LIST:
        add(f"| {severity} | {counts[severity]} |")
    add("")
    add("| Provenance tier | Findings | Checks |")
    add("|---|---|---|")
    for tier in ("VERIFIED_FACT", "STATIC_OBSERVATION", "AI_INTERPRETATION"):
        add(f"| {tier} | {provenance_counts[tier]} | {check_provenance[tier]} |")
    add("")
    add("Findings by provenance tier:")
    add("")
    add("| Provenance | Findings |")
    add("|---|---|")
    for provenance, count in provenance_counts.items():
        add(f"| {PROVENANCE_BADGE.get(provenance, provenance)} | {count} |")
    add("")

    add("## Method & limits")
    add("")
    add(
        "- Every finding carries a provenance tier: ✅ `VERIFIED_FACT` (executed and observed), "
        "◐ `STATIC_OBSERVATION` (deterministic analyser), ◇ `AI_INTERPRETATION` (model judgement)."
    )
    add(
        "- Secrets are redacted at construction time: only the first 4 characters of any matched "
        "credential are retained, and the value is never written to disk in clear text."
    )
    add(
        "- The audited repository was copied into an isolated temporary workspace; no file inside the "
        "original repository was modified."
    )
    add(
        "- Scores are clamped to 0–100 and a confirmed critical security finding caps the composite at "
        "59/100 regardless of every other factor."
    )
    if report.warnings:
        add("")
        add("**Warnings**")
        add("")
        for warning in report.warnings:
            add(f"- {warning}")
    add("")
    add("---")
    add("")
    add(
        f"_Generated by RepoScore v2.0 (Bridge Edition) · audit `{report.audit_id}` · "
        f"{len(all_findings)} findings · deterministic offline mode: {report.offline_mode}_"
    )
    add("")
    add(
        "> **Next step:** `next_build_prompt.md` in this folder is a copy-paste-ready build "
        "instruction for a coding agent, generated from this report's evidence. "
        f"Re-create it any time with `reposcore prompt {report.audit_id}`."
    )
    return "\n".join(lines) + "\n"


def _finding_block(finding: EvidenceItem) -> list[str]:
    lines = [
        f"<details><summary><code>{finding.rule_id}</code> — {finding.title} "
        f"<code>{finding.label()}</code></summary>",
        "",
        f"- Severity: **{finding.severity}** · Provenance: **{finding.provenance}** · "
        f"Confidence: **{finding.confidence:.2f}** · Source: `{finding.tool_source}`",
        f"- Evidence id: `{finding.id}`",
        "",
        finding.description,
        "",
    ]
    if finding.snippet:
        lines += ["```", finding.snippet, "```", ""]
    if finding.raw_tool_output:
        lines += ["```text", finding.raw_tool_output, "```", ""]
    lines += [f"**Remediation.** {finding.remediation}", "", "</details>", ""]
    return lines
