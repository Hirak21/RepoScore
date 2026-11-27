"""Canonical Pydantic v2 schemas for RepoScore v2.0 (Bridge Edition)."""

from .discovery import (
    DetectedStack,
    DiscoveryManifest,
    EntryPoint,
    LanguageStat,
    RouteFile,
)
from .events import STAGE_SEQUENCE, AuditStage, AuditStageEvent, StageStatus
from .evidence import (
    FACTOR_NAMES,
    PROVENANCE_TIERS,
    PROVENANCE_VERIFICATION_WEIGHT,
    SEVERITIES,
    EvidenceItem,
    FactorName,
    FileLocation,
    ProvenanceTier,
    Severity,
    ToolRun,
    ToolRunStatus,
    redact,
)
from .scoring import AuditReport, AuditSummary, CriticalAlert, FactorResult

__all__ = [
    "AuditReport",
    "AuditStage",
    "AuditStageEvent",
    "AuditSummary",
    "CriticalAlert",
    "DetectedStack",
    "DiscoveryManifest",
    "EntryPoint",
    "EvidenceItem",
    "FACTOR_NAMES",
    "FactorName",
    "FactorResult",
    "FileLocation",
    "LanguageStat",
    "PROVENANCE_TIERS",
    "PROVENANCE_VERIFICATION_WEIGHT",
    "ProvenanceTier",
    "RouteFile",
    "SEVERITIES",
    "STAGE_SEQUENCE",
    "Severity",
    "StageStatus",
    "ToolRun",
    "ToolRunStatus",
    "redact",
]
