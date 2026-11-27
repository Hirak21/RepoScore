# RepoScore v2.0 (Bridge Edition)

Evidence-based repository auditing. RepoScore copies a repository into an isolated workspace, runs
five deterministic analyst modules over it, executes builds/typechecks/tests inside a resource-capped
sandbox, and produces a **traceable, reproducible production-readiness verdict** — never a vanity
metric score.

- **Provenance on every finding** — `VERIFIED_FACT` / `STATIC_OBSERVATION` / `AI_INTERPRETATION`.
- **Critical Security Guardrail** — a confirmed critical finding hard-caps the composite at **59/100**
  (`BLOCKED_FOR_PRODUCTION`), no matter how good everything else is.
- **Offline-first** — `--offline` needs no API key and makes zero outbound calls.
- **Single node, no infrastructure** — Python 3.11+, FastAPI, SQLite (WAL), Docker SDK. No Redis,
  no Celery, no Postgres, no Kubernetes.

```
reposcore audit ./my-app --offline --out ./reports/my-app   # report + next build prompt
reposcore prompt <audit_id> -o next.md                      # re-create the prompt for any audit
reposcore serve --host 127.0.0.1 --port 8787                # dashboard + SSE live feed
python scripts/snapshot.py                                  # offline HTML snapshot of the dashboard
reposcore inspect ./my-app                                  # discovery manifest only
reposcore list / reposcore show <audit_id> [--format md|json|prompt]
```

---

### Viewing the dashboard without a server

`python scripts/snapshot.py` writes `reports/dashboard_snapshot.html`: the same UI with its reports
inlined and `fetch` stubbed, so it opens as a single file (no network, no server) for review,
attaching to a ticket, or previewing in a sandboxed viewer. Launch buttons are disabled there by
design — auditing needs the real process.

## 1. Install

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # or: pip install -e .
cp .env.example .env             # every value is optional
```

Optional but recommended for full-verification scores:

```bash
./docker/build_sandbox.sh        # builds reposcore/sandbox-polyglot:latest
```

Without a Docker daemon RepoScore still runs — execution checks degrade to `SKIPPED_NO_DOCKER`,
confidence drops, and the report says so explicitly.

## 2. Quickstart

```bash
# deterministic audit, no network, no LLM
reposcore audit ./tests/fixtures/vulnerable_sample_app --offline --out ./reports/vuln

# with the sandbox execution tier enabled (docker by default)
docker/build_sandbox.sh
reposcore audit ./tests/fixtures/healthy_vite_ts_app --offline --out ./reports/healthy

# dashboard
reposcore serve --port 8787   # then open http://127.0.0.1:8787
```

Exit codes: `0` = production ready with no critical alerts, `1` = audit completed but blocked/weak,
`2` = the audit itself failed (bad path, bad flag, invalid report).

### What a run looks like

The CLI is deliberately quiet: one line per stage, the verdict first, then the supporting detail.
Use `--quiet` for the verdict and file paths only, `--json` for machine-readable output.

```
reposcore  v2.0 bridge  ./tests/fixtures/vulnerable_sample_app
offline · sandbox none · out reports/vulnerable_sample_app

  • queued               queued ./tests/fixtures/vulnerable_sample_app
  • ingesting            copying target into isolated workspace
  ✓ ingesting            12 files, 4 KiB ingested
  ✓ security audit       16 finding(s) · 2 skipped check(s)
  ...
─────────────────────────────────────────────────────────────────
  38.6/100   F   confidence 63%   not ready   cap active
─────────────────────────────────────────────────────────────────

  BLOCKED — CRITICAL SECURITY FINDINGS
  Security       ························   0.0  25% 2 skipped
  Code quality   ████████████████████····  82.0  20% 1 skipped
  ...

  next actions
   1. P0 Strip the Stripe live key from billing.js and rotate it …
  written
    report (md)               reports/vulnerable_sample_app/audit_report.md
    report (json)             reports/vulnerable_sample_app/audit_report.json
    next build prompt         reports/vulnerable_sample_app/next_build_prompt.md
    17 tasks · 6 P0 · paste it into your coding agent
```

## 3. Next build prompt

Every audit emits **`next_build_prompt.md`** next to the report: a copy-paste-ready instruction
document for a coding agent (Claude Code, Codex, Cursor…), derived from the same evidence ledger.

- Tasks are grouped by rule family, so a repo with 12 README nits gets **one** documentation task.
- Phases map to severity: **P0** critical, **P1** high, **P2** medium, **P3** low/info.
- Every task carries its `Do` checklist, file:line locations and the **evidence ids** that justify it.
- Ratchets (regression guards), verification commands and pass criteria are appended, plus the
  current per-factor baseline to beat.
- Deterministic and offline: identical input → identical guidance (only the timestamp line differs).

See [reports/EXAMPLE_next_build_prompt.md](reports/EXAMPLE_next_build_prompt.md) for a full generated
example (the deliberately vulnerable fixture), and
[reports/healthy_fastapi_app/next_build_prompt.md](reports/healthy_fastapi_app/next_build_prompt.md)
for how it reads on a repo that is already shippable.

Reachable from every surface: written by `reposcore audit`, re-generated with
`reposcore prompt <audit_id>` or `reposcore show <audit_id> --format prompt`, downloadable from
`GET /api/audits/{id}/export?format=prompt`, and previewable/copyable in the dashboard.

## 4. Architecture

```
src/
├── reposcore_core/          # all logic lives here (CLI and API are thin adapters)
│   ├── config.py            # Pydantic Settings + the 8GB-safe resource envelope
│   ├── constants.py         # weights, severity bands, grade bands, cap value
│   ├── schemas/             # evidence / discovery / scoring / events (Pydantic v2)
│   ├── ingestion/           # repo_loader (copy|clone), source_index, discovery
│   ├── sandbox/             # runner (docker | subprocess | none) + command profiles
│   ├── analysts/            # security, code_quality, functionality, testing, docs_devops
│   ├── scoring/             # engine (bands + cap) and confidence calculator
│   ├── llm/                 # OpenAI-compatible provider + strictly grounded synthesizer
│   ├── storage/             # SQLite WAL store (audits, evidence_items, stage_events)
│   ├── reporting/           # markdown + json exporters, next-build-prompt generator
│   └── orchestrator.py      # stage machine, emits AuditStageEvents
├── reposcore_cli/
│   ├── main.py              # Typer CLI (audit | prompt | show | list | inspect | serve)
│   └── ui.py                # minimal line-oriented renderer (ANSI, NO_COLOR aware)
└── reposcore_api/           # FastAPI app, in-process bounded worker, single-file UI
```

Pipeline states: `QUEUED → INGESTING → DISCOVERING → SECURITY_AUDIT → CODE_QUALITY_AUDIT →
FUNCTIONALITY_AUDIT → TESTING_AUDIT → DOCS_DEVOPS_AUDIT → SYNTHESIZING → SCORING → COMPLETED|FAILED`.

## 5. Scoring

| Factor | Weight |
|---|---|
| Security | 25% |
| Code Quality & Architecture | 20% |
| Functionality & Completeness | 20% |
| Testing & Reliability | 20% |
| Documentation & DevOps | 15% |

Per factor: `raw = clamp(base + bonuses − deductions, 0, 100)`.
Deduction bands with per-band caps: CRITICAL −35 (max −70), HIGH −15 (max −45), MEDIUM −6 (max −24),
LOW −2 (max −10), INFO 0. Identical rule hits share one band deduction, so 40 lint warnings cannot
zero a factor.

**Critical Security Guardrail.** Any `security` finding with severity `CRITICAL`, provenance
`VERIFIED_FACT`/`STATIC_OBSERVATION` and confidence ≥ 0.75 →
`overall = min(uncapped, 59)`, `production_ready = False`, `cap_applied = CRITICAL_SECURITY_CAP_59`.

Grades: A+ ≥90, A ≥80, B ≥70, C ≥60, D ≥45, F <45.
`production_ready = score ≥ 70 and no critical alerts and confidence ≥ 0.55`.

**Confidence** measures verification coverage, not quality: `VERIFIED_FACT` 1.0,
`STATIC_OBSERVATION` 0.75, `AI_INTERPRETATION` 0.50, skipped 0.0. Checks that do not apply to a
repository at all (no upload routes, no Dockerfile) are recorded as *inapplicable* and carry no
planned weight, so a genuinely absent feature never deflates confidence.

## 6. Live stream guarantees

`GET /api/audits/{id}/stream` replays persisted history and then follows the audit live. Each event
carries its persisted row id, so the client sees **exactly** the stored timeline — no duplicated
stages, no gaps, in order — whether it connects before the audit starts, mid-run, or after it
finishes. Two clients tailing the same audit observe identical sequences.

## 7. Sections

- [VERIFICATION.md](VERIFICATION.md) — the deliverable verification checklist with real command
  output: test suite, fixture audits, live SSE/dashboard run, offline determinism.
- [BUILD_PLAN.md](BUILD_PLAN.md) — requirement → module traceability and the execution slices.
- [docs/](docs/) — the five specification documents (source of truth).
- [reports/](reports/) — generated `audit_report.md` / `.json` / `next_build_prompt.md` artefacts.

## 8. Sandbox notes

| Backend | Isolation | Confidence weight | When |
|---|---|---|---|
| `docker` (default) | `network_mode="none"`, non-root `1000:1000`, `--read-only` rootfs, `cap_drop=ALL`, `no-new-privileges`, tmpfs scratch, 1g/1 CPU/128 PIDs/120 s, guaranteed kill+remove | 1.0 | production use |
| `subprocess` (opt-in) | rlimits (`RLIMIT_AS/NPROC/CPU`), hard timeout kill, 64 KiB capture — weaker isolation | 0.9 | hosts without a Docker daemon |
| `none` | static analysis only | 0.0 (skipped) | `--no-sandbox`, `--offline` triage |

The user's repository is **never** modified: analysis reads an isolated temp copy, and any execution
mount is read-only with writes confined to an ephemeral in-container copy.

## 9. Configuration

All settings are env vars prefixed `REPOSCORE_` (see `.env.example`): `DB_PATH`, `REPORT_DIR`,
`MEM_LIMIT`, `NANO_CPUS`, `PIDS_LIMIT`, `COMMAND_TIMEOUT`, `MAX_CONCURRENCY`, `OFFLINE`,
`SANDBOX_BACKEND`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`. Values outside the 8GB envelope are
rejected at startup.

## 10. Licence

MIT.
# RepoScore
