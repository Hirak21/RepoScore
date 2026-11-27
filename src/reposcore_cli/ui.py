"""Minimal, dependency-light presentation layer for the CLI.

Design rules:
* One line per event (no wrapped tables) — readable at 80 columns and in CI logs.
* Plain ANSI colour when the stream is a TTY and ``NO_COLOR`` is unset; zero escape codes otherwise,
  so `--json`, `> file` and grep pipelines stay clean.
* Nothing here makes decisions; it only formats what the orchestrator already produced.
"""

from __future__ import annotations

import os
import sys
from typing import Iterable, TextIO

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
CYAN = "\x1b[36m"
MAGENTA = "\x1b[35m"
GREY = "\x1b[90m"

STAGE_COLOURS = {
    "QUEUED": GREY,
    "INGESTING": CYAN,
    "DISCOVERING": CYAN,
    "SECURITY_AUDIT": MAGENTA,
    "CODE_QUALITY_AUDIT": MAGENTA,
    "FUNCTIONALITY_AUDIT": MAGENTA,
    "TESTING_AUDIT": MAGENTA,
    "DOCS_DEVOPS_AUDIT": MAGENTA,
    "SYNTHESIZING": CYAN,
    "SCORING": YELLOW,
    "COMPLETED": GREEN,
    "FAILED": RED,
}

SEVERITY_COLOURS = {
    "CRITICAL": RED,
    "HIGH": RED,
    "MEDIUM": YELLOW,
    "LOW": CYAN,
    "INFO": GREY,
}

PROVENANCE_LABELS = {
    "VERIFIED_FACT": "verified",
    "STATIC_OBSERVATION": "static",
    "AI_INTERPRETATION": "ai",
}
PROVENANCE_COLOURS = {
    "VERIFIED_FACT": GREEN,
    "STATIC_OBSERVATION": YELLOW,
    "AI_INTERPRETATION": MAGENTA,
}

FACTOR_ORDER = ("security", "code_quality", "functionality", "testing", "docs_devops")
FACTOR_LABELS = {
    "security": "Security",
    "code_quality": "Code quality",
    "functionality": "Functionality",
    "testing": "Testing",
    "docs_devops": "Docs & DevOps",
}


def supports_colour(stream: TextIO | None = None) -> bool:
    stream = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


class UI:
    """Tiny formatter. ``ui.on`` is False when colour is disabled."""

    def __init__(self, stream: TextIO | None = None, colour: bool | None = None) -> None:
        # Resolve lazily: the stream must be whatever sys.stdout is *now* (pytest/CliRunner swap it).
        self.stream = stream if stream is not None else sys.stdout
        self.on = supports_colour(stream) if colour is None else colour

    # ---------------------------------------------------------------- helpers
    def paint(self, text: str, *codes: str) -> str:
        if not self.on or not codes:
            return text
        return "".join(codes) + text + RESET

    def line(self, text: str = "") -> None:
        self.stream.write(text + "\n")
        self.stream.flush()

    def rule(self, width: int = 64) -> None:
        self.line(self.paint("─" * width, GREY))

    # ----------------------------------------------------------------- events
    def stage(self, event) -> None:
        colour = STAGE_COLOURS.get(event.stage, GREY)
        marker = {
            "STARTED": "•",
            "PROGRESS": "·",
            "COMPLETED": "✓",
            "WARNING": "!",
            "SKIPPED": "-",
            "FAILED": "✗",
        }.get(event.status, "·")
        stage = f"{marker} {event.stage.lower().replace('_', ' '):<20}"
        message = event.message or ""
        if len(message) > 92:
            message = message[:89] + "…"
        self.line(f"  {self.paint(stage, colour)} {self.paint(message, DIM)}")

    # ---------------------------------------------------------------- results
    def header(self, target: str, mode: str, sandbox: str, out_dir: str) -> None:
        self.line()
        self.line(
            f"{self.paint('reposcore', BOLD)} {self.paint('v2.0 bridge', GREY)}"
            f"  {self.paint(target, BOLD)}"
        )
        self.line(self.paint(f"{mode} · sandbox {sandbox} · out {out_dir}", GREY))
        self.line()

    def alert(self, report) -> None:
        alert = report.alert()
        if not alert.triggered:
            return
        self.line()
        self.line(self.paint("  BLOCKED — CRITICAL SECURITY FINDINGS", RED, BOLD))
        self.line(self.paint(f"  {alert.summary}", RED))
        for finding in report.critical_alerts[:5]:
            self.line(
                f"    {self.paint('×', RED)} {finding.title} "
                f"{self.paint(finding.label(), GREY)}"
            )
        if len(report.critical_alerts) > 5:
            self.line(self.paint(f"    … {len(report.critical_alerts) - 5} more", GREY))
        self.line()

    def verdict(self, report) -> None:
        score_colour = GREEN if report.overall_score >= 80 else YELLOW if report.overall_score >= 60 else RED
        self.rule()
        # The footer line already ends with "/100" text on its own; keep this segment self-contained.
        head = (
            f"  {self.paint(f'{report.overall_score:.1f}', score_colour, BOLD)}"
            f"{self.paint('/100', GREY)}   "
            f"{self.paint(report.grade, score_colour, BOLD)}   "
            f"{self.paint(f'confidence {report.overall_confidence:.0%}', GREY)}   "
            f"{self.paint('ready' if report.production_ready else 'not ready', GREEN if report.production_ready else RED)}"
        )
        if report.cap_applied and report.uncapped_score > report.overall_score:
            head += f"   {self.paint(f'capped from {report.uncapped_score:.1f}', RED)}"
        elif report.cap_applied:
            head += f"   {self.paint('cap active', RED)}"
        self.line(head)
        self.rule()

    def factors(self, report) -> None:
        self.line()
        for name in FACTOR_ORDER:
            factor = report.factors.get(name)
            if factor is None:
                continue
            width = 24
            filled = int(round(factor.raw_score / 100 * width))
            bar = "█" * filled + "·" * (width - filled)
            colour = GREEN if factor.raw_score >= 80 else YELLOW if factor.raw_score >= 60 else RED
            skipped = f" {self.paint(f'{factor.checks_skipped} skipped', GREY)}" if factor.checks_skipped else ""
            self.line(
                f"  {FACTOR_LABELS[name]:<14} {self.paint(bar, colour)} "
                f"{factor.raw_score:>5.1f}  {self.paint(f'{factor.weight:.0%}', GREY)}"
                f"{skipped}"
            )

    def summary(self, report) -> None:
        if report.executive_summary:
            self.line()
            for chunk in _wrap(report.executive_summary, 96):
                self.line(f"  {chunk}")

    def priorities(self, report, limit: int = 7) -> None:
        if not report.top_priorities:
            return
        self.line()
        self.line(f"  {self.paint('next actions', BOLD)}")
        for index, item in enumerate(report.top_priorities[:limit], start=1):
            text = item
            colour = RED
            if text.startswith(("P0:", "P1:", "P2:")):
                tag, _, rest = text.partition(":")
                colour = RED if tag == "P0" else YELLOW if tag == "P1" else GREY
                text = rest.strip()
                prefix = f"  {index:>2}. {self.paint(tag, colour, BOLD)} "
            else:
                prefix = f"  {index:>2}. "
            for offset, chunk in enumerate(_wrap(text, 88)):
                self.line((prefix if offset == 0 else " " * len(prefix)) + chunk)

    def findings(self, report, limit: int = 10) -> None:
        findings = sorted(
            report.all_findings(),
            key=lambda f: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}[f.severity],
                           f.file_path or ""),
        )
        if not findings:
            return
        self.line()
        self.line(f"  {self.paint(f'findings ({min(limit, len(findings))} of {len(findings)})', BOLD)}")
        for finding in findings[:limit]:
            sev = self.paint(f"{finding.severity:<8}", SEVERITY_COLOURS[finding.severity])
            prov = self.paint(
                f"{PROVENANCE_LABELS[finding.provenance]:<8}", PROVENANCE_COLOURS[finding.provenance]
            )
            self.line(f"  {sev} {prov} {finding.title}")
            self.line(f"           {self.paint(f'{finding.rule_id}  {finding.label()}', GREY)}")

    def warnings(self, report) -> None:
        for warning in report.warnings[:4]:
            for offset, chunk in enumerate(_wrap(warning, 92)):
                self.line(f"  {self.paint('!', YELLOW)} {self.paint(chunk, GREY)}" if offset == 0
                          else f"    {self.paint(chunk, GREY)}")
        if report.warnings:
            self.line()

    def artefacts(self, paths: dict, prompt_summary: str | None = None) -> None:
        if not paths:
            return
        self.line()
        self.line(f"  {self.paint('written', BOLD)}")
        labels = {"md": "report (md)", "json": "report (json)", "prompt": "next build prompt"}
        for key in ("md", "json", "prompt"):
            if key not in paths:
                continue
            self.line(f"    {self.paint(labels.get(key, key), GREY):<34} {paths[key]}")
        if prompt_summary:
            self.line(f"    {self.paint(prompt_summary, GREY)}")
        self.line()

    def footer(self, report) -> None:
        self.line(
            self.paint(f"  audit {report.audit_id} · reposcore show {report.audit_id} · "
                       f"reposcore prompt {report.audit_id}", GREY)
        )
        self.line()


def _wrap(text: str, width: int) -> Iterable[str]:
    """Simple greedy wrap that never breaks inside a word."""
    words = str(text).split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines
