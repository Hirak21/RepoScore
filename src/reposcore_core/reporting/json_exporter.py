"""Canonical machine-readable report export."""

from __future__ import annotations

import json
from pathlib import Path

from ..schemas.scoring import AuditReport


def render_json(report: AuditReport, indent: int = 2, include_derived: bool = False) -> str:
    """Serialise the canonical ``AuditReport``.

    With ``include_derived=False`` (the default, used for the written artefacts) the document
    revalidates cleanly against the ``AuditReport`` JSON Schema — nothing is added to the contract.
    ``include_derived=True`` appends two convenience views (``critical_alert`` and
    ``finding_counts``) for dashboards; those documents are intentionally *not* schema-strict.
    """
    payload = report.model_dump(mode="json")
    if include_derived:
        payload["critical_alert"] = report.alert().model_dump(mode="json")
        payload["finding_counts"] = _counts(report)
    return json.dumps(payload, indent=indent, sort_keys=False, ensure_ascii=False)


def _counts(report: AuditReport) -> dict:
    severities: dict[str, int] = {}
    provenance: dict[str, int] = {}
    for finding in report.all_findings():
        severities[finding.severity] = severities.get(finding.severity, 0) + 1
        provenance[finding.provenance] = provenance.get(finding.provenance, 0) + 1
    return {
        "total": sum(severities.values()),
        "by_severity": severities,
        "by_provenance": provenance,
    }


def write_reports(
    report: AuditReport,
    out_dir: str | Path,
    formats: tuple[str, ...] = ("md", "json"),
    *,
    write_prompt: bool = True,
) -> dict[str, Path]:
    """Write the requested report formats (plus the next-build prompt) and return the paths."""
    from .markdown_exporter import render_markdown
    from .prompt_exporter import render_prompt

    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    for fmt in formats:
        fmt = fmt.strip().lower()
        if fmt in {"md", "markdown"}:
            path = directory / "audit_report.md"
            path.write_text(render_markdown(report), encoding="utf-8")
            written["md"] = path
        elif fmt == "json":
            path = directory / "audit_report.json"
            path.write_text(render_json(report), encoding="utf-8")
            written["json"] = path
        else:  # pragma: no cover - guarded by the CLI/API
            raise ValueError(f"unsupported report format: {fmt}")

    # Always keep the per-audit copy addressable by id for the API export endpoint.
    (directory / f"{report.audit_id}.json").write_text(render_json(report), encoding="utf-8")
    (directory / f"{report.audit_id}.md").write_text(render_markdown(report), encoding="utf-8")

    if write_prompt:
        prompt = render_prompt(report)
        path = directory / "next_build_prompt.md"
        path.write_text(prompt.text, encoding="utf-8")
        (directory / f"{report.audit_id}.prompt.md").write_text(prompt.text, encoding="utf-8")
        written["prompt"] = path

    return written
