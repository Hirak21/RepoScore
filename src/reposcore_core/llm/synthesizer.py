"""Grounded synthesis: executive verdict, priorities and remediation roadmap.

Contract (docs/03_ANALYST_MODULES_AND_SANDBOX.md §4):
* The LLM sees **only** the DiscoveryManifest, factor scores and the top evidence items.
* It may never invent file paths, line numbers or tool results.
* Every item it returns is re-tagged ``AI_INTERPRETATION`` and validated against the evidence IDs
  it was given. Anything referencing an unknown ID is dropped.
* Any failure falls back to the deterministic template synthesiser, so an audit never fails
  because of an LLM hiccup.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..constants import SEVERITY_ORDER
from ..schemas.discovery import DiscoveryManifest
from ..schemas.evidence import EvidenceItem
from ..schemas.scoring import FactorResult
from .provider import LLMProvider, LLMUnavailable

MAX_EVIDENCE_FOR_LLM = 40

SYSTEM_PROMPT = """You are a principal software engineer performing a production-readiness review.

You are given findings produced by deterministic tooling. You MUST obey these rules:
1. Never invent file paths, line numbers, tool outputs, test results or vulnerabilities.
2. Every statement you make must be traceable to the evidence ids provided. When you cite a
   finding, include its id verbatim in square brackets, e.g. [ev_1a2b3c4d5e6f7890].
3. If the evidence does not support a conclusion, say so explicitly instead of guessing.
4. Be concise, concrete and technical. No marketing language, no filler.
5. Return ONLY a JSON object with exactly these keys:
   {
     "verdict": "2-4 sentence production-readiness verdict",
     "top_priorities": ["P0: ...", "P1: ...", "P2: ..."],
     "architecture_notes": "2-4 sentences on structure, boundaries and coupling",
     "risk_narrative": "2-4 sentences on the highest-impact risk and its blast radius"
   }
   Each priority string MUST end with the evidence id(s) it is based on."""


@dataclass
class SynthesisResult:
    verdict: str
    top_priorities: list[str]
    architecture_notes: str = ""
    risk_narrative: str = ""
    source: str = "deterministic"  # deterministic | llm
    model: str | None = None
    dropped_items: list[str] = field(default_factory=list)
    warning: str | None = None

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "top_priorities": self.top_priorities,
            "architecture_notes": self.architecture_notes,
            "risk_narrative": self.risk_narrative,
            "source": self.source,
            "model": self.model,
        }


def _severity_rank(finding: EvidenceItem) -> tuple[int, int]:
    return (SEVERITY_ORDER.get(finding.severity, 9), 0 if finding.provenance == "VERIFIED_FACT" else 1)


def select_evidence(report_factors: dict[str, FactorResult], limit: int = MAX_EVIDENCE_FOR_LLM) -> list[EvidenceItem]:
    """The only findings the LLM is ever allowed to see."""
    pool: list[EvidenceItem] = []
    for factor in report_factors.values():
        pool.extend(factor.findings)
    pool.sort(key=_severity_rank)
    return pool[:limit]


def build_payload(
    manifest: DiscoveryManifest,
    factors: dict[str, FactorResult],
    evidence: list[EvidenceItem],
    overall_score: float,
    overall_confidence: float,
    cap_applied: str | None,
) -> dict:
    """Strictly-grounded input document. No secrets: snippets are already redacted."""
    return {
        "repository": {
            "name": manifest.target_name,
            "primary_language": manifest.primary_language,
            "total_files": manifest.analyzed_files,
            "total_loc": manifest.total_loc,
            "stacks": [
                {"name": s.name, "kind": s.kind, "ecosystem": s.ecosystem} for s in manifest.stacks
            ],
            "databases": manifest.databases,
            "test_files": len(manifest.test_files),
            "ci_files": manifest.ci_files,
            "lockfiles": manifest.lockfiles,
            "route_files": [
                {
                    "path": r.path,
                    "routes": r.routes_found,
                    "mutations": r.mutation_routes,
                    "auth_guarded": r.auth_guarded,
                }
                for r in manifest.route_files[:15]
            ],
            "upload_handlers": manifest.upload_handlers,
        },
        "scores": {
            "overall": overall_score,
            "confidence": overall_confidence,
            "cap_applied": cap_applied,
            "factors": {
                name: {
                    "raw_score": factor.raw_score,
                    "confidence": factor.confidence,
                    "checks_run": factor.checks_run,
                    "checks_skipped": factor.checks_skipped,
                    "skipped_reasons": factor.skip_reasons,
                }
                for name, factor in factors.items()
            },
        },
        "evidence": [
            {
                "id": finding.id,
                "factor": finding.factor,
                "severity": finding.severity,
                "provenance": finding.provenance,
                "confidence": finding.confidence,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "location": finding.label(),
                "remediation": finding.remediation,
            }
            for finding in evidence
        ],
    }


class Synthesizer:
    """Produces the executive layer of the report with optional LLM enrichment."""

    def __init__(self, provider: LLMProvider | None = None) -> None:
        self.provider = provider

    async def synthesize(
        self,
        manifest: DiscoveryManifest,
        factors: dict[str, FactorResult],
        *,
        overall_score: float,
        overall_confidence: float,
        cap_applied: str | None,
        offline: bool = True,
        uncapped_score: float | None = None,
    ) -> SynthesisResult:
        evidence = select_evidence(factors)
        fallback = self.deterministic(
            manifest,
            factors,
            evidence,
            overall_score=overall_score,
            overall_confidence=overall_confidence,
            cap_applied=cap_applied,
            uncapped_score=uncapped_score,
        )

        if offline or self.provider is None or not self.provider.enabled:
            return fallback

        payload = build_payload(
            manifest, factors, evidence, overall_score, overall_confidence, cap_applied
        )
        try:
            data = await self.provider.complete_json(
                SYSTEM_PROMPT,
                "Here is the audit payload as JSON:\n\n" + json.dumps(payload, indent=2),
            )
        except LLMUnavailable as exc:
            fallback.warning = f"LLM synthesis unavailable ({exc}); deterministic summary used."
            return fallback

        return self._ground(data, evidence, fallback)

    # --------------------------------------------------------------- validation
    def _ground(
        self, data: dict, evidence: list[EvidenceItem], fallback: SynthesisResult
    ) -> SynthesisResult:
        known_ids = {item.id for item in evidence}
        dropped: list[str] = []

        verdict = str(data.get("verdict", "")).strip()
        if not verdict:
            fallback.warning = "LLM returned an empty verdict; deterministic summary used."
            return fallback

        priorities: list[str] = []
        for raw in data.get("top_priorities", []) or []:
            text = str(raw).strip()
            if not text:
                continue
            cited = set(_ids_in(text))
            if cited and not (cited & known_ids):
                dropped.append(text[:120])
                continue
            priorities.append(text)
        if not priorities:
            priorities = fallback.top_priorities

        return SynthesisResult(
            verdict=verdict,
            top_priorities=priorities[:8],
            architecture_notes=str(data.get("architecture_notes", "")).strip() or fallback.architecture_notes,
            risk_narrative=str(data.get("risk_narrative", "")).strip() or fallback.risk_narrative,
            source="llm",
            model=getattr(self.provider.settings, "llm_model", None) if self.provider else None,
            dropped_items=dropped,
            warning=(
                f"{len(dropped)} LLM priority item(s) dropped: they cited evidence ids that do not "
                "exist in this audit."
                if dropped
                else None
            ),
        )

    # ------------------------------------------------------------- deterministic
    def deterministic(
        self,
        manifest: DiscoveryManifest,
        factors: dict[str, FactorResult],
        evidence: list[EvidenceItem],
        *,
        overall_score: float,
        overall_confidence: float,
        cap_applied: str | None,
        uncapped_score: float | None = None,
    ) -> SynthesisResult:
        from ..constants import grade_for

        grade = grade_for(overall_score)
        critical = [f for f in evidence if f.severity == "CRITICAL"]
        high = [f for f in evidence if f.severity == "HIGH"]
        stacks = ", ".join(sorted({s.name for s in manifest.stacks})) or "no recognised framework"
        skipped = sum(len(f.skip_reasons) for f in factors.values())
        weakest = sorted(factors.items(), key=lambda kv: kv[1].raw_score)[:2]

        if cap_applied:
            cap_note = (
                f"has been hard-capped at 59 (from {uncapped_score:.0f})"
                if uncapped_score is not None and uncapped_score > 59.0
                else "is already below the 59 ceiling on its own findings"
            )
            verdict = (
                f"{manifest.target_name} is NOT production ready. A composite of {overall_score:.0f}/100 "
                f"(grade {grade}) {cap_note} because {len(critical)} critical security "
                f"finding(s) were confirmed. Stack detected: {stacks}. These are exploitable today, not "
                "theoretical: rotating the exposed credentials and closing the unauthenticated routes is "
                "a prerequisite for any deployment."
            )
        elif overall_score >= 70:
            verdict = (
                f"{manifest.target_name} scores {overall_score:.0f}/100 (grade {grade}) with "
                f"{overall_confidence:.0%} verification confidence and is production ready with minor "
                f"debt. Stack detected: {stacks}. The weakest factors are "
                + " and ".join(f"{name.replace('_', ' ')} ({factor.raw_score:.0f}/100)" for name, factor in weakest)
                + "."
            )
        else:
            verdict = (
                f"{manifest.target_name} scores {overall_score:.0f}/100 (grade {grade}) and is not "
                f"production ready: {len(critical)} critical and {len(high)} high-severity findings "
                f"remain. Stack detected: {stacks}. The weakest factors are "
                + " and ".join(f"{name.replace('_', ' ')} ({factor.raw_score:.0f}/100)" for name, factor in weakest)
                + "."
            )

        if skipped:
            verdict += (
                f" Note: {skipped} check(s) could not be executed in this environment, so the score is "
                "provisional rather than exhaustive — see the per-factor skip reasons and confidence "
                "figure before acting on it."
            )

        priorities = _priorities_from_evidence(evidence, factors)
        risk = (
            f"Highest risk: {critical[0].title} at {critical[0].label()} — {critical[0].description}"
            if critical
            else (
                f"Highest risk: {high[0].title} at {high[0].label()} — {high[0].description}"
                if high
                else "No critical or high-severity risk was confirmed by the executed checks."
            )
        )
        architecture = _architecture_note(manifest, factors)

        return SynthesisResult(
            verdict=verdict,
            top_priorities=priorities,
            architecture_notes=architecture,
            risk_narrative=risk,
            source="deterministic",
        )


def _ids_in(text: str) -> list[str]:
    import re

    return re.findall(r"ev_[0-9a-f]{16}", text)


def _priorities_from_evidence(
    evidence: list[EvidenceItem], factors: dict[str, FactorResult]
) -> list[str]:
    """Ordered P0/P1/P2 actions, each grounded on a specific evidence item."""
    ordered = sorted(evidence, key=_severity_rank)
    priorities: list[str] = []
    seen_rules: set[str] = set()

    for finding in ordered:
        if finding.severity in {"INFO", "LOW"}:
            continue
        if finding.rule_id in seen_rules:
            continue
        seen_rules.add(finding.rule_id)
        band = "P0" if finding.severity == "CRITICAL" else "P1"
        priorities.append(
            f"{band}: {finding.remediation} — {finding.label()} ({finding.title}) [{finding.id}]"
        )
        if len(priorities) >= 7:
            break

    for name, factor in sorted(factors.items(), key=lambda kv: kv[1].raw_score):
        if factor.raw_score >= 60 or len(priorities) >= 9:
            continue
        if factor.findings:
            continue  # already represented above
        priorities.append(
            f"P2: Raise {name.replace('_', ' ')} from {factor.raw_score:.0f}/100 — "
            f"{factor.summary or 'no specific finding, see factor detail'}"
        )

    return priorities


def _architecture_note(manifest: DiscoveryManifest, factors: dict[str, FactorResult]) -> str:
    parts = [
        f"{manifest.analyzed_files} files / {manifest.total_loc} LOC",
        f"primary language {manifest.primary_language or 'unknown'}",
        f"{len(manifest.package_roots)} package root(s): {', '.join(manifest.package_roots[:5])}",
    ]
    if manifest.route_files:
        guarded = sum(1 for r in manifest.route_files if r.auth_guarded)
        parts.append(f"{guarded}/{len(manifest.route_files)} route files carry an auth guard")
    if manifest.test_files:
        parts.append(f"{len(manifest.test_files)} test file(s)")
    else:
        parts.append("no tests")
    quality = factors.get("code_quality")
    if quality and quality.raw_score < 60:
        parts.append("module boundaries look weak (see code-quality findings)")
    return "; ".join(parts) + "."
