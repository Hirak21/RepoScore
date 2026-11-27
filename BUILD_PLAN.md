# RepoScore v2.0 (Bridge Edition) — Build Plan & File Manifest

Authored after the mandatory pre-flight read of:
`MASTER_AGENT_PROMPT.md`, `docs/01_ARCHITECTURE_SPEC.md`, `docs/02_SCORING_RUBRIC.md`,
`docs/03_ANALYST_MODULES_AND_SANDBOX.md`, `docs/04_AAGOMON_E2E_BENCHMARK.md`.

## 0. Constraints accepted (non-negotiable)

| Constraint | How it is honoured |
|---|---|
| Single-node Bridge Edition | Python 3.11+, FastAPI, SQLite WAL, Docker SDK, Pydantic v2. **No** Redis / Celery / K8s / Postgres. |
| Provenance separation | Every `EvidenceItem.provenance` ∈ {`VERIFIED_FACT`, `STATIC_OBSERVATION`, `AI_INTERPRETATION`}; enforced by enum + a schema-level validator. |
| Untrusted code isolation | All build/typecheck/test execution goes through `DockerSandboxRunner` (`network_mode="none"`, non-root, 1g / 1 CPU / 128 PIDs / 120 s, `kill+remove(force=True)` in `finally`). |
| Offline-first determinism | `--offline` sets `offline_mode=True`, hard-disables LLM + dependency fetch, uses static heuristics + sandbox verification only. Zero network syscalls attempted. |
| Confidence-aware scoring | Every planned check carries a planned verification weight; skipped checks add `skip_reason` and contribute `0.0` achieved weight. No silent zeros. |
| CLI-first, API-wrapped | All logic in `reposcore_core`; `reposcore_cli` and `reposcore_api` are thin adapters. |

## 1. Requirement → module traceability

| Spec requirement | Module(s) | Milestone |
|---|---|---|
| Pydantic v2 schemas (`ProvenanceTier`, `Severity`, `FactorName`, `EvidenceItem`, `FactorResult`, `AuditReport`, `DiscoveryManifest`, `AuditStageEvent`) | `reposcore_core/schemas/{evidence,discovery,scoring,events}.py` | 1 |
| Settings / resource envelope / LLM config | `reposcore_core/config.py` | 1 |
| Local copy **or** sanitized shallow git clone, never mutating origin | `ingestion/repo_loader.py` | 2 |
| Polyglot stack/framework/DB/entry/route/auth/upload/test discovery | `ingestion/discovery.py` | 2 |
| SQLite WAL + `audits` / `evidence_items` / `stage_events` + redaction on write | `storage/sqlite_store.py` | 2 |
| Hardened sandbox (limits, non-root, no network, timeout kill, 64 KB truncation, no-Docker fallback) | `sandbox/runner.py`, `sandbox/profiles.py`, `docker/Dockerfile.sandbox-polyglot`, `docker/build_sandbox.sh` | 3 |
| Secret scan + SAST + web/SaaS heuristics | `analysts/security.py` | 4 |
| Typecheck/lint, god-files, `any` ratio, console clutter, architecture map | `analysts/code_quality.py` | 4 |
| Build verification, env parity, stub/TODO scan, route wiring | `analysts/functionality.py` | 4 |
| Test discovery, sandbox test execution, coverage/pass parsing, reliability | `analysts/testing.py` | 4 |
| README audit, `.env.example` parity, lockfile, Dockerfile/CI hygiene, `.gitignore` | `analysts/docs_devops.py` | 4 |
| 25/20/20/20/15 weighted engine + severity bands + per-rule caps + Critical Cap ≤ 59 | `scoring/engine.py` | 4 |
| Confidence calculator (1.0 / 0.75 / 0.50 / 0.0 tiers) + `LOW_CONFIDENCE_WARNING` | `scoring/confidence.py` | 4 |
| OpenAI-compatible provider (OpenAI / OpenRouter / Ollama) | `llm/provider.py` | 5 |
| Strictly grounded synthesis, `AI_INTERPRETATION` tagging, deterministic fallback | `llm/synthesizer.py` | 5 |
| Markdown + JSON exporters | `reporting/{markdown_exporter,json_exporter}.py` | 5 |
| Stage-machine orchestration + `AuditStageEvent` emission | `orchestrator.py` | 5 |
| Typer CLI (`audit`, `serve`, `list`, `show`, `inspect`) | `reposcore_cli/main.py` | 6 |
| FastAPI + in-process bounded asyncio worker + SSE | `reposcore_api/{app,worker}.py` | 6 |
| Dark brutalist single-file UI | `reposcore_api/static/index.html` | 6 |
| Fixtures + tests | `tests/fixtures/*`, `tests/test_*.py` | 2–6 |

## 2. Execution slices and verification gates

1. **M1 — Scaffolding & schemas** → `pytest tests/test_schemas.py` (JSON-schema round-trip).
2. **M2 — Ingestion, discovery, SQLite** → `test_discovery.py`, `test_sqlite_store.py`.
3. **M3 — Sandbox + polyglot image** → `test_sandbox_runner.py` (timeout kill, network isolation args, no-Docker fallback).
4. **M4 — Analysts + scoring** → `test_security_analyst.py`, `test_scoring_engine.py` (Critical Cap ≤ 59 proof).
5. **M5 — LLM + exporters** → offline mode run makes zero outbound calls (asserted via provider stub).
6. **M6 — CLI/API/UI + E2E** → full `pytest`, then the two mandated fixture audits + `reposcore serve` SSE smoke.

## 3. Design decisions taken beyond the letter of the spec (documented, not silent)

1. **Third sandbox backend `subprocess`, opt-in only.** The spec mandates Docker as the execution
   path and requires a `SKIPPED_NO_DOCKER` fallback. On hosts without a Docker daemon (including the
   build host for this repo) that means *every* execution check is skipped forever. So an explicit,
   non-default `--sandbox-backend subprocess` tier exists: same `CommandProfile` objects, same
   timeouts, memory/PID rlimits via `resource.setrlimit`, hard timeout kill, 64 KB truncation — but
   marked `tool_source="local-subprocess"` and confidence `0.9` (not the Docker `1.0`) because the
   isolation guarantee is weaker. Docker stays the default and the only tier that yields full 1.0.
2. **Unverifiable ≠ failed.** If the build command cannot even start (no `node_modules`, no network,
   no interpreter) the check is `SKIPPED` with a `skip_reason`; the `-25` build penalty is applied
   **only** to a genuine non-zero exit code (`VERIFIED_FACT` failure). This keeps the rubric from
   punishing repos we simply could not execute.
3. **`CriticalAlert`** is modelled as a summary view (`triggered`, `cap_applied`, `evidence_ids`,
   `count`, `summary`) while `AuditReport.critical_alerts` stays `list[EvidenceItem]` exactly as
   `01_ARCHITECTURE_SPEC.md` declares — no duplicated finding payloads.
4. **`healthy_fastapi_app` fixture added** alongside the two mandated fixtures so the execution tier
   (pytest actually running → `VERIFIED_FACT`) is provably exercised in CI without Docker.
