# 01 — Architecture Specification (Single-Node Bridge Edition)

## 1. Architectural Goals
RepoScore v2.0 Bridge Edition is engineered to run comfortably on a single developer machine (e.g., 8GB RAM Linux/Windows laptop) or a modest single-node Ubuntu VPS, while keeping internal boundaries clean enough to later swap SQLite -> PostgreSQL and in-process asyncio -> Celery without rewriting any analyst logic.

## 2. Pipeline State Machine

Every audit transitions strictly through these states (emitted as `AuditStageEvent` records and persisted to `stage_events`):

```text
QUEUED
  -> INGESTING             (clone or copy repo into isolated tmp workspace)
  -> DISCOVERING           (polyglot stack detection, route/entry mapping, manifest generation)
  -> SECURITY_AUDIT        (secrets, Semgrep/Bandit/regex sinks, auth/CORS/upload checks)
  -> CODE_QUALITY_AUDIT    (lint/tsc, complexity hotspots, architecture modularity)
  -> FUNCTIONALITY_AUDIT   (sandbox build check, env parity, stub/TODO/dead-route analysis)
  -> TESTING_AUDIT         (test discovery, sandbox test execution, coverage extraction)
  -> DOCS_DEVOPS_AUDIT     (README, .env.example, CI/CD, Dockerfile, lockfile hygiene)
  -> SYNTHESIZING          (optional LLM grounded synthesis; skipped gracefully in --offline mode)
  -> SCORING               (5-factor weighted computation, confidence aggregation, security caps)
  -> COMPLETED | FAILED
```

## 3. Canonical Pydantic v2 Schemas

### `ProvenanceTier` & `Severity`
- `ProvenanceTier`: `"VERIFIED_FACT" | "STATIC_OBSERVATION" | "AI_INTERPRETATION"`
- `Severity`: `"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"`
- `FactorName`: `"security" | "code_quality" | "functionality" | "testing" | "docs_devops"`

### `EvidenceItem`
```python
class EvidenceItem(BaseModel):
    id: str                         # deterministic hash or UUID
    factor: FactorName
    severity: Severity
    provenance: ProvenanceTier
    confidence: float               # 0.0 to 1.0
    rule_id: str                    # e.g., "SEC-HARDCODED-SECRET", "FUNC-BUILD-FAIL"
    title: str
    description: str
    file_path: str | None = None    # repo-relative path
    line_start: int | None = None
    line_end: int | None = None
    snippet: str | None = None      # redacted if secret! Never leak raw secret values into reports
    remediation: str
    tool_source: str                # e.g., "semgrep", "docker-tsc", "heuristic-ast", "llm-architect"
```

### `FactorResult`
```python
class FactorResult(BaseModel):
    factor: FactorName
    weight: float                   # e.g., 0.25 for security
    raw_score: float                # 0.0 to 100.0
    weighted_contribution: float    # raw_score * weight
    confidence: float               # 0.0 to 1.0
    checks_run: int
    checks_skipped: int
    skip_reasons: list[str]
    summary: str
    findings: list[EvidenceItem]
```

### `AuditReport`
```python
class AuditReport(BaseModel):
    audit_id: str
    schema_version: str = "2.0-bridge"
    target_name: str
    target_uri: str
    started_at: datetime
    completed_at: datetime
    offline_mode: bool
    sandbox_available: bool
    manifest: DiscoveryManifest
    overall_score: float            # 0.0 to 100.0 (post-cap)
    uncapped_score: float           # 0.0 to 100.0 (pre-cap)
    overall_confidence: float       # 0.0 to 1.0
    grade: str                      # A+, A, B, C, D, F
    production_ready: bool
    critical_alerts: list[EvidenceItem]
    cap_applied: str | None = None  # e.g., "CRITICAL_SECURITY_CAP_59"
    factors: dict[FactorName, FactorResult]
    executive_summary: str
    top_priorities: list[str]       # Ordered P0/P1/P2 remediation actions
```

## 4. SQLite WAL Configuration & Storage Contract
- Database path configurable via `REPOSCORE_DB_PATH` (default `./data/reposcore.db`).
- Always open connections with `timeout=30.0`, `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=NORMAL;`, `PRAGMA busy_timeout=5000;`.
- Redaction Rule: Before writing `EvidenceItem.snippet` to SQLite or reports, mask detected secret tokens (keep first 4 chars + `***REDACTED***`).

## 5. Security & Resource Envelope for 8GB Hosts
- Default worker concurrency: `1` active audit at a time (queued audits wait cleanly in FIFO asyncio queue).
- Sandbox container hard ceiling: `1024MB` RAM, `1.0` CPU, `128` PIDs, `120s` per command, `600s` total audit timeout.
- Workspace cleanup: Delete temporary cloned/copied workspace directories immediately after audit completion (unless `--keep-workspace` debug flag is passed).
