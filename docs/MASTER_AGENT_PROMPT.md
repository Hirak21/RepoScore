# RepoScore v2.0 (Bridge Edition) — Master Agent Build Prompt

> **Target Execution Environment:** Autonomous Frontier Coding Agent (Arena / Claude Code / OpenCode / Hermes)  
> **Build Mode:** Single-Node Python Bridge v1 (Zero distributed broker overhead; ready for immediate end-to-end auditing of real full-stack repositories such as Aagomon)  
> **Source of Truth:** Read and strictly adhere to all specification files inside `./docs/` BEFORE writing a single line of application code.

---

## 0. Mandatory Pre-Flight Protocol (Read First)

Before creating files or installing dependencies:
1. Read all four specification documents in `./docs/`:
   - `docs/01_ARCHITECTURE_SPEC.md`
   - `docs/02_SCORING_RUBRIC.md`
   - `docs/03_ANALYST_MODULES_AND_SANDBOX.md`
   - `docs/04_AAGOMON_E2E_BENCHMARK.md`
2. Output a concise **Build Plan & File Manifest** confirming how each requirement maps to modules inside `reposcore_core/`, `reposcore_api/`, and `reposcore_cli/`.
3. Do **not** introduce Redis, Celery, Kubernetes, PostgreSQL, or heavy microservice boilerplate. This is the **Single-Node Bridge Edition**: Python 3.11+, FastAPI, SQLite (WAL mode), Docker SDK (`docker`), and Pydantic v2.
4. Build in vertical, verifiable slices. After completing each slice, execute unit/integration tests and fix all failures before proceeding.

---

## 1. Mission & Engineering Philosophy

You are building **RepoScore v2.0 (Bridge Edition)** — an autonomous, evidence-based software intelligence and repository auditing engine. RepoScore moves beyond superficial GitHub vanity metrics (stars, commit counts, line counts) to produce an honest, reproducible, traceable engineering verdict on **production readiness and technical health**.

### Non-Negotiable Principles
1. **Strict Provenance Separation:** Every single finding MUST be tagged as one of:
   - `VERIFIED_FACT` — directly observed from sandbox command execution, exit codes, test output, or parsed AST/lockfile proof.
   - `STATIC_OBSERVATION` — detected by deterministic static analyzers, regex/AST scanners, or linters without runtime execution.
   - `AI_INTERPRETATION` — architectural or semantic judgment inferred by the LLM analyst.
   Never disguise an LLM guess as a verified fact.
2. **Untrusted Code Isolation:** Audited repositories are treated as untrusted. All dependency inspection, builds, typechecks, and test runs MUST occur inside ephemeral, resource-capped Docker containers (`network_mode="none"` by default during test/build unless explicitly whitelisted for dependency fetch in a dedicated isolated stage).
3. **Offline-First Determinism:** RepoScore MUST run cleanly in `--offline` mode using deterministic static heuristics and sandbox verification alone (no LLM API key required). When an OpenAI-compatible LLM provider (`OPENAI_API_KEY` / `OPENAI_BASE_URL` / Ollama / OpenRouter) is configured, the LLM enriches architectural synthesis, remediation advice, and semantic code review without fabricating tool outputs.
4. **Confidence-Aware Scoring:** If a step cannot execute (e.g., Docker unavailable, missing lockfile, private registry, no test suite), RepoScore MUST explicitly lower the factor's `confidence` score and record the exact `skip_reason` rather than hallucinating a pass or silently assigning zero.
5. **CLI-First, API-Wrapped:** All core auditing logic lives inside the standalone `reposcore_core` Python package. The CLI (`reposcore`) and the FastAPI + SSE web dashboard are thin adapters over `reposcore_core`.

---

## 2. Target Workspace & Repository Layout

Create the workspace with this exact module separation:

```text
reposcore/
├── pyproject.toml
├── .env.example
├── README.md
├── docs/                                # Specification source-of-truth files
├── docker/
│   ├── Dockerfile.sandbox-polyglot      # Hardened non-root sandbox image (Node 20 + Python 3.11 + git + semgrep + bandit)
│   └── build_sandbox.sh
├── src/
│   ├── reposcore_core/
│   │   ├── __init__.py
│   │   ├── config.py                    # Pydantic Settings (.env, timeouts, RAM/CPU limits, LLM config)
│   │   ├── schemas/
│   │   │   ├── __init__.py
│   │   │   ├── discovery.py             # DiscoveryManifest, DetectedStack, EntryPoint
│   │   │   ├── evidence.py              # EvidenceItem, ProvenanceTier, Severity, FileLocation
│   │   │   ├── scoring.py               # FactorResult, CriticalAlert, AuditReport
│   │   │   └── events.py                # AuditStageEvent (for CLI progress & FastAPI SSE)
│   │   ├── ingestion/
│   │   │   ├── repo_loader.py           # Local path copy OR git shallow clone with URL sanitization
│   │   │   └── discovery.py             # Polyglot stack detector (JS/TS/Vite/React/Node, Python, Go, Docker, DBs)
│   │   ├── sandbox/
│   │   │   ├── runner.py                # Docker SDK runner (CPU/RAM/PID/timeout/read-only/non-root enforcement)
│   │   │   └── profiles.py              # Safe command profiles per detected stack (tsc, vite build, pytest, npm test)
│   │   ├── analysts/
│   │   │   ├── base.py                  # Abstract BaseAnalyst interface
│   │   │   ├── security.py              # Secret scan, Semgrep/Bandit, auth/CORS/upload/injection checks
│   │   │   ├── code_quality.py          # Complexity, file size hotspots, dead code, lint/typecheck, architecture map
│   │   │   ├── functionality.py         # Build verification, route/API completeness, env config parity, TODO/stub scan
│   │   │   ├── testing.py               # Test discovery, sandbox test execution, coverage parsing, reliability checks
│   │   │   └── docs_devops.py           # README quality, .env.example parity, CI/CD, Dockerfile & deployment hygiene
│   │   ├── llm/
│   │   │   ├── provider.py              # OpenAI-compatible async client (supports OpenRouter, OpenAI, local Ollama)
│   │   │   └── synthesizer.py           # Grounded synthesis: takes EvidenceItems ONLY, outputs executive verdict & roadmap
│   │   ├── scoring/
│   │   │   ├── engine.py                # Exact 5-factor weighted calculation + Critical Security Cap logic
│   │   │   └── confidence.py            # Confidence calculator based on verified vs static vs skipped checks
│   │   ├── storage/
│   │   │   └── sqlite_store.py          # SQLite WAL persistence (audits, evidence_items, stage_logs)
│   │   ├── reporting/
│   │   │   ├── markdown_exporter.py     # Clean engineering audit report (.md)
│   │   │   └── json_exporter.py         # Machine-readable canonical AuditReport (.json)
│   │   └── orchestrator.py              # Sequential/async pipeline coordinator emitting AuditStageEvents
│   ├── reposcore_cli/
│   │   └── main.py                      # Typer CLI: `reposcore audit <path|url>`, `reposcore serve`, `reposcore inspect`
│   └── reposcore_api/
│       ├── app.py                       # FastAPI app: POST /api/audits, GET /api/audits/{id}, SSE /api/audits/{id}/stream
│       ├── worker.py                    # In-process asyncio bounded background runner (max_concurrency=1 default)
│       └── static/
│           └── index.html               # Ultra-minimalist, high-contrast dark brutalist single-file UI (SSE live feed + report viewer)
└── tests/
    ├── fixtures/
    │   ├── healthy_vite_ts_app/         # Minimal passing Vite + TS + Node sample repo
    │   └── vulnerable_sample_app/       # Repo with hardcoded secret, SQLi/XSS pattern, missing tests, broken build
    ├── test_discovery.py
    ├── test_scoring_engine.py
    ├── test_security_analyst.py
    ├── test_sqlite_store.py
    ├── test_sandbox_runner.py
    └── test_api_sse.py
```

---

## 3. Core Technical Requirements

### 3.1 Ingestion & Polyglot Discovery (`reposcore_core/ingestion/`)
- Accept either a **local filesystem directory** (critical for auditing local repos like Aagomon without pushing to GitHub) or a **Git repository URL**.
- Always copy/clone into an isolated temporary workspace directory so the user's original repository is **never mutated**.
- Exclude `.git/`, `node_modules/`, `.venv/`, `dist/`, `build/`, `__pycache__/` from file metrics and secret scans while still inspecting lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `requirements.txt`).
- Produce a typed `DiscoveryManifest` identifying:
  - Languages & byte/file breakdown
  - Frameworks (Vite, React, Next.js, Express, Fastify, FastAPI, Django, Flask, etc.)
  - Databases/ORMs (MongoDB/Mongoose, Firebase, Prisma, SQLAlchemy, SQLite, PostgreSQL)
  - Entry points, API route files, auth middleware candidates, upload handlers, and test runners.

### 3.2 Hardened Docker Sandbox (`reposcore_core/sandbox/`)
- Implement `DockerSandboxRunner` using the official Python `docker` SDK.
- Every execution MUST enforce:
  - `mem_limit` (default `1g`) & `memswap_limit` (default `1g`, preventing swap thrash on 8GB machines)
  - `nano_cpus` (default `1_000_000_000` = 1 vCPU)
  - `pids_limit=128`
  - `network_mode="none"` for static analysis, builds, and unit tests (only allow optional `--allow-dep-install` phase in a separate network-scoped container if `node_modules`/venv is not cached)
  - Non-root container user (`sandboxuser`, UID 1000)
  - Hard wall-clock timeout per command (default 120s) with guaranteed `container.kill()` and `container.remove(force=True)` inside a `finally:` block.
  - Truncated stdout/stderr capture (max 64KB per command) stored as traceable artifact snippets.
- Implement a graceful fallback detector: if Docker daemon is unreachable, do NOT crash; mark sandbox checks as `SKIPPED_NO_DOCKER`, drop confidence accordingly, and continue static + heuristic audit.

### 3.3 Five-Factor Audit Pipeline & Scoring (`docs/02_SCORING_RUBRIC.md`)
Implement the exact weighted scoring engine:
- **Security:** `25%`
- **Code Quality & Architecture:** `20%`
- **Functionality & Completeness:** `20%`
- **Testing & Reliability:** `20%`
- **Documentation & DevOps:** `15%`

Mandatory **Critical Security Guardrail**:
- Any `VERIFIED_FACT` or high-confidence `STATIC_OBSERVATION` of severity `CRITICAL` (e.g., committed live credentials/API keys, exposed unauthenticated admin/PII routes, arbitrary file upload without type/size validation, SQL/NoSQL injection sink, `dangerouslySetInnerHTML` with unsanitized input) MUST trigger a `CriticalAlert` banner and cap the overall composite score at **<= 59/100** (Grade: `D` or `F` / Status: `BLOCKED_FOR_PRODUCTION`) regardless of how high other factors score.

### 3.4 SQLite WAL Persistence (`reposcore_core/storage/sqlite_store.py`)
- Initialize SQLite with:
  - `PRAGMA journal_mode=WAL;`
  - `PRAGMA synchronous=NORMAL;`
  - `PRAGMA foreign_keys=ON;`
- Tables:
  - `audits` (id, target_uri, target_name, status, overall_score, overall_confidence, grade, production_ready, created_at, completed_at, manifest_json, report_json)
  - `evidence_items` (id, audit_id, factor, severity, provenance, confidence, title, file_path, line_start, line_end, snippet, remediation, raw_tool_output)
  - `stage_events` (id, audit_id, stage, status, message, payload_json, timestamp)

### 3.5 CLI & FastAPI + SSE Web UI
- **CLI Commands (`reposcore`):**
  - `reposcore audit <local_path_or_git_url> [--offline] [--no-sandbox] [--out ./reports] [--format md,json]`
  - `reposcore serve --host 127.0.0.1 --port 8787`
  - `reposcore list` / `reposcore show <audit_id>`
- **FastAPI Endpoints:**
  - `POST /api/audits` — starts an audit job (local path or git URL) in background asyncio worker; returns `{ "audit_id": "..." }`.
  - `GET /api/audits` — lists past audits with scores, grades, and timestamps.
  - `GET /api/audits/{audit_id}` — returns full structured `AuditReport`.
  - `GET /api/audits/{audit_id}/stream` — Server-Sent Events (SSE) streaming live `AuditStageEvent` updates (`INGESTING`, `DISCOVERING`, `SECURITY_AUDIT`, `CODE_QUALITY_AUDIT`, `FUNCTIONALITY_AUDIT`, `TESTING_AUDIT`, `DOCS_DEVOPS_AUDIT`, `SYNTHESIZING`, `SCORING`, `COMPLETED`).
  - `GET /api/audits/{audit_id}/export?format=md|json` — downloads report.
- **Frontend UI (`src/reposcore_api/static/index.html`):**
  - Single-file zero-build UI (clean vanilla HTML/CSS/JS—no node build step required to run RepoScore itself).
  - Design language: **Ultra-minimalist, high-contrast dark brutalist** (`#0A0A0A` obsidian background, `#141414` sharp-bordered panels, `#F5F5F5` crisp typography, `#EF4444` critical alert red, `#10B981` verified green, `#F59E0B` static amber, generous negative space, monospace technical readouts).
  - Displays: Audit launcher (local path / git URL + Offline toggle), live terminal-style SSE stage timeline, Overall Score & Confidence Gauge, Critical Security Warning banner (if triggered), 5-Factor Breakdown Bars, Filterable Evidence Table (filter by Factor, Severity, Provenance), and One-Click Markdown/JSON Report Download.

---

## 4. Execution Sequence & Verification Gates

Execute the build in these **6 sequential milestones**. Do not skip tests.

1. **Milestone 1 — Scaffolding & Schemas:** Create `pyproject.toml`, install dependencies in a virtual environment, implement all Pydantic v2 models (`schemas/`), and verify JSON Schema round-trip serialization.
2. **Milestone 2 — Ingestion, Discovery & SQLite Store:** Implement `repo_loader.py`, `discovery.py`, and `sqlite_store.py`. Pass `test_discovery.py` and `test_sqlite_store.py` against both fixture repos.
3. **Milestone 3 — Docker Sandbox & Polyglot Image:** Create `docker/Dockerfile.sandbox-polyglot`, `runner.py`, and `profiles.py`. Pass `test_sandbox_runner.py` (including timeout kill test, network-isolation test, and graceful no-Docker fallback test).
4. **Milestone 4 — Five Analysts & Confidence-Aware Scoring Engine:** Implement all 5 analyst modules (`security`, `code_quality`, `functionality`, `testing`, `docs_devops`), `scoring/engine.py`, and `scoring/confidence.py`. Pass `test_security_analyst.py` and `test_scoring_engine.py` (specifically verifying the Critical Security Cap <= 59 rule).
5. **Milestone 5 — LLM Synthesizer & Exporters:** Implement `llm/provider.py` (OpenAI-compatible), `llm/synthesizer.py` (strictly grounded on `EvidenceItem` list), `markdown_exporter.py`, and `json_exporter.py`. Verify `--offline` mode runs cleanly with zero external network calls.
6. **Milestone 6 — CLI, FastAPI SSE Server, Brutalist UI & End-to-End Smoke Test:** Wire up `reposcore_cli`, `reposcore_api`, and `static/index.html`. Run `pytest` across the entire test suite, then run `reposcore audit tests/fixtures/vulnerable_sample_app --offline` and `reposcore audit tests/fixtures/healthy_vite_ts_app --offline` and confirm the vulnerable repo triggers a Critical Security Cap while the healthy repo passes with high confidence.

---

## 5. Final Deliverable Verification Checklist

Before declaring completion, output a verification summary proving:
- [ ] `pytest` passes 100% of unit and integration tests.
- [ ] `reposcore audit <fixture>` generates valid `.md` and `.json` reports with traceable file paths and line numbers.
- [ ] Every finding has a valid `provenance` (`VERIFIED_FACT`, `STATIC_OBSERVATION`, or `AI_INTERPRETATION`) and `confidence` float (`0.0`–`1.0`).
- [ ] `reposcore serve` launches cleanly on `127.0.0.1:8787`, streams live SSE audit progress, and renders the full report in the dark brutalist UI.
- [ ] Ready for immediate execution against the Aagomon repository as specified in `docs/04_AAGOMON_E2E_BENCHMARK.md`.
