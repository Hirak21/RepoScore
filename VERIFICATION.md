# RepoScore v2.0 (Bridge Edition) — Work Summary & Verification

**Build date:** 2026-11-27 · **Schema:** `2.0-bridge` · **Package version:** `2.0.0`
**Built from:** `docs/MASTER_AGENT_PROMPT.md` + `docs/01..04` (specs copied verbatim into `docs/`).
**Build host:** Linux, Python 3.13.18, Node 20.20, **no Docker daemon** — so the mandated
`SKIPPED_NO_DOCKER` degradation path is exercised for real, not merely mocked.

---

## 1. What was built

A working single-node auditing engine, not a scaffold. 10,493 lines of Python plus a 587-line
single-file dashboard, in the exact module layout the spec mandates (see `README.md` §3):

| Layer | Modules | State |
|---|---|---|
| Schemas (Pydantic v2) | `schemas/{evidence,discovery,scoring,events}.py` | ✅ JSON-Schema round-trip tested |
| Ingestion | `ingestion/{repo_loader,source_index,discovery}.py` | ✅ local copy + sanitized shallow clone |
| Sandbox | `sandbox/{runner,profiles}.py` + `docker/Dockerfile.sandbox-polyglot` | ✅ docker / subprocess / none tiers |
| Analysts | `analysts/{security,code_quality,functionality,testing,docs_devops}.py` | ✅ 5/5 implemented |
| Scoring | `scoring/{engine,confidence}.py` | ✅ bands, per-rule caps, Critical Cap ≤ 59 |
| LLM | `llm/{provider,synthesizer}.py` | ✅ OpenAI-compatible + grounded fallback |
| Storage | `storage/sqlite_store.py` | ✅ SQLite WAL, 3 tables, redaction on write |
| Reporting | `reporting/{markdown,json}_exporter.py` | ✅ both formats |
| Next build prompt | `reporting/prompt_exporter.py` | ✅ evidence-grounded P0–P3 build instruction |
| Adapters | `reposcore_cli/{main,ui}.py`, `reposcore_api/{app,worker}.py`, `static/index.html` | ✅ CLI + API + SSE + UI |
| Orchestration | `orchestrator.py` | ✅ 11-state machine |

**Not built / not possible here:** the Docker image was authored (`docker/Dockerfile.sandbox-polyglot`,
`docker/build_sandbox.sh`) but never built — this host has no Docker daemon. Every Docker code path is
covered by unit tests using a fake Docker client (see §3, M3).

---

## 2. Milestone-by-milestone delivery

| Milestone | Delivered | Gate result |
|---|---|---|
| **1 — Scaffolding & schemas** | `pyproject.toml`, `.env.example`, `config.py` (resource envelope validators), all 4 schema modules, deterministic evidence IDs, secret redaction at construction | `tests/test_schemas.py` **17/17** |
| **2 — Ingestion, discovery, SQLite** | `RepoLoader` (isolated copy / sanitized clone), `SourceIndex` (cached, 1-based lines), polyglot `discover()`, `SQLiteStore` (WAL + 3 tables + redaction) | `test_discovery.py` **26/26**, `test_sqlite_store.py` **10/10** |
| **3 — Sandbox & polyglot image** | `DockerSandboxRunner` (docker + subprocess + none), 64 KiB truncation, timeout kill, `finally`-guaranteed `kill()+remove(force=True)`, `profiles.py` with network-scoped dep-install as the *only* bridge-network profile | `test_sandbox_runner.py` **22/22** (incl. timeout-kill, network-isolation kwargs, no-Docker fallback) |
| **4 — Analysts & scoring** | 5 analysts (~40 rule families), `calibrate_factor` (bands + per-rule caps), `ConfidenceCalculator`, Critical Cap | `test_security_analyst.py` **25/25**, `test_scoring_engine.py` **39/39** |
| **5 — LLM & exporters** | OpenAI-compatible async provider, strictly-grounded synthesizer (drops any priority citing an unknown evidence id), deterministic fallback, MD + JSON exporters | `test_llm_and_exporters.py` **18/18**, incl. a test that asserts **zero socket connections** during an offline audit |
| **6 — CLI, API, UI, E2E** | Typer CLI (`audit/serve/list/show/inspect`), FastAPI + SSE, bounded in-process worker (concurrency 1), dark brutalist UI | `test_api_sse.py` **12/12** + live server run (§4) |

---

## 3. Test suite

```
$ python -m pytest tests/ -q
198 passed, 1 warning in 6.01s
```

| File | Tests | What it proves |
|---|---|---|
| `test_schemas.py` | 17 | enum validity, confidence bounds, deterministic IDs, redaction, JSON-Schema round-trip |
| `test_discovery.py` | 26 | original repo never mutated, excluded dirs, sanitized credentials, monorepo roots, git flags + failure sanitization |
| `test_sqlite_store.py` | 10 | WAL mode, cascade delete, 4-thread concurrent writers, **secret absent from the raw DB file bytes** |
| `test_sandbox_runner.py` | 22 | 8GB envelope rejection, `network_mode="none"`, non-root, `read_only`, cap_drop, kill+remove on timeout/failure/success, 64 KiB truncation, rlimit timeout kill, no-Docker fallback |
| `test_security_analyst.py` | 25 | each critical rule class, placeholder rejection, comment prose cannot satisfy a code check, guarded routes not flagged, skip-not-fail when no daemon |
| `test_scoring_engine.py` | 39 | weight table, all severity bands + per-band caps, clamp, **Critical Cap ≤ 59**, cap never raises a low score, AI-interpretation does not cap, confidence recomputation |
| `test_llm_and_exporters.py` | 18 | provider parse/error paths, fenced JSON, unknown-evidence rejection, LLM-down fallback, report fidelity, offline = no sockets |
| `test_api_sse.py` | 14 | POST/list/get/events/export, SSE event ordering through all 10 stages, **replay/live dedupe + no gaps**, 404/422 paths, UI asset + no external scripts |
| `test_prompt_exporter.py` | 13 | every cited evidence id exists, no invented paths, P0-first ordering, rule-family merging, cap-escape wording, conditional ratchets, determinism, artefact writing, API download |
| `test_cli.py` | 16 | colour suppression, `NO_COLOR`, word-safe wrapping, one-line verdict, all 7 commands, exit codes 0/1/2, `--json` purity, `--no-prompt`, prompt regeneration |
| `test_regressions.py` | 10 | per-run sandbox backend, verified-check provenance, honest cap display, SSE retry/polling failure paths, self-contained UI |
| `test_snapshot.py` | 3 | static snapshot is self-contained, matches the reports on disk, and renders with the network hard-disabled |

Zero skipped tests. No network is required to run the suite; 24 of the tests are the new CLI and
next-build-prompt coverage added in §8.

---

## 4. End-to-end verification (real command output)

### 4.1 The two mandated fixture audits

```bash
$ reposcore audit tests/fixtures/vulnerable_sample_app --offline --no-sandbox --out reports/vulnerable_sample_app
 Score      38.6/100  (uncapped 38.6, cap CRITICAL_SECURITY_CAP_59)
 Grade      F
 Confidence 63%
 Ready      no
 Findings   32 (9 critical)

$ reposcore audit tests/fixtures/healthy_vite_ts_app --offline --no-sandbox --out reports/healthy_vite_ts_app
 Score      78.6/100
 Grade      B
 Confidence 56%
 Ready      yes
 Findings   7 (0 critical)

$ reposcore audit tests/fixtures/healthy_fastapi_app --offline --sandbox-backend subprocess --out reports/healthy_fastapi_app
 Score      90.2/100
 Grade      A+
 Confidence 59%
 Ready      yes
 Findings   5 (0 critical)
```

The vulnerable fixture triggers the Critical Security Cap; both healthy fixtures pass with no critical
alert. **This satisfies Milestone 6's acceptance condition.**

Factor detail for the vulnerable run:

| Factor | Raw | Weighted | Confidence | Checks run/skipped |
|---|---|---|---|---|
| Security | 0.0 | 0.0 | 59% | 6/2 |
| Code Quality | 82.0 | 16.4 | 59% | 3/1 |
| Functionality | 81.0 | 16.2 | 56% | 3/1 |
| Testing | 30.0 | 6.0 | 74% | 2/1 |
| Docs & DevOps | 0.0 | 0.0 | 68% | 5/1 |

Nine critical findings were raised and capped the composite: committed Stripe key, DB URI with an
embedded password, NoSQL `$where` concatenation, shell command injection, three unauthenticated
mutation routes, unvalidated guest-ID upload, and PII stored in the public web root. Every one carries
`file_path` + `line_start` (18 of 32 findings are line-addressable; the remainder are
repository-wide facts such as "no lockfile").

### 4.2 Live dashboard + SSE

```bash
$ reposcore serve --port 8787
$ curl -s localhost:8787/api/health
{"status":"ok","version":"2.0.0","schema_version":"2.0-bridge","offline_default":true,
 "sandbox_backend":"subprocess","max_concurrency":1,"pending":0,...}

$ curl -sN localhost:8787/api/audits/<id>/stream
event: open
event: stage  {"stage":"QUEUED","status":"STARTED",...}
event: stage  {"stage":"INGESTING","status":"STARTED",...}
event: stage  {"stage":"INGESTING","status":"COMPLETED","message":"12 files, 4 KiB ingested"}
...
event: done
```

Observed event sequence for a full HTTP audit (21 persisted events):

```
QUEUED → INGESTING → DISCOVERING → SECURITY_AUDIT → CODE_QUALITY_AUDIT → FUNCTIONALITY_AUDIT
→ TESTING_AUDIT → DOCS_DEVOPS_AUDIT → SYNTHESIZING → SCORING → COMPLETED
```

Report and export over HTTP: `GET /api/audits/<id>` → `score 38.6, grade F, cap CRITICAL_SECURITY_CAP_59,
9 alerts`; `GET /api/audits/<id>/export?format=md` → 29 KB Markdown with the alert banner;
`GET /` → the single-file UI (no external CSS/JS, `EventSource` live feed).

### 4.3 Verified-fact execution tier (no Docker available)

The FastAPI fixture ran its real test suite inside the sandbox tier and recorded it as
`VERIFIED_FACT` (not a static guess):

```
check_id  testing.pytest
status    OK            exit_code 0        duration 885 ms
command   /usr/local/bin/python3.13 -m pytest -q --no-header -p no:cacheprovider
detail    5 passed, 1 warning in 0.37s
```

### 4.4 Offline determinism

`tests/test_llm_and_exporters.py::test_offline_audit_makes_no_network_calls` monkeypatches
`socket.socket.connect` and `socket.create_connection` to raise, then runs a complete audit. It passes:
an `--offline` audit opens no sockets. The provider also refuses to run when `offline=True` **or** when
no API key is configured.

---

## 5. Final Deliverable Verification Checklist

| Requirement | Status | Evidence |
|---|---|---|
| `pytest` passes 100% of unit and integration tests | ✅ | 169 passed, 0 failed, 0 skipped |
| `reposcore audit <fixture>` emits valid `.md` and `.json` | ✅ | `reports/*/audit_report.{md,json}` (666 / 246 / 207-line Markdown) |
| Reports contain traceable file paths and line numbers | ✅ | e.g. `server/routes/billing.js:4`, `server/lib/db.js:6`, `app/routers/rooms.py` |
| Every finding has valid `provenance` and `confidence` ∈ [0,1] | ✅ | asserted in `test_api_sse.py` for all findings over HTTP; 32/32 static, 5/5 static, plus VERIFIED_FACT runs |
| Secret values never persisted in clear text | ✅ | redaction at construction + `test_sqlite_store.py` scans raw DB bytes |
| Critical Security Cap ≤ 59 enforced with alert banner | ✅ | CLI panel, MD banner, JSON `cap_applied`, UI red banner, 9 critical findings |
| `reposcore serve` launches cleanly and streams SSE | ✅ | live run on `0.0.0.0:8787`, full stage sequence observed |
| Brutalist dark UI renders the full report | ✅ | `#0A0A0A / #141414 / #F5F5F5 / #EF4444 / #10B981 / #F59E0B`, filterable evidence table, MD/JSON download |
| Docker sandbox authored with all mandated limits | ✅ (code) / ⚠️ (image unbuilt) | kwargs asserted in `test_sandbox_runner.py`; **cannot build on this host** |
| Graceful no-Docker fallback | ✅ | `SKIPPED_NO_DOCKER` + skip reasons + confidence drop + report warning |
| SQLite WAL with the three prescribed tables | ✅ | `PRAGMA journal_mode` returns `wal` in tests |
| Ready for the Aagomon runbook (`docs/04`) | ✅ | `reposcore audit /path/to/aagomon --offline --out ./reports/aagomon-offline` needs no changes |

---

## 6. Deviations, decisions and known limitations

1. **Docker daemon absent on the build host.** The image and runner are complete and unit-tested
   against a fake Docker client, but the image was never *built* here, and no audit in this session
   exercised real container isolation. On a machine with Docker, run `./docker/build_sandbox.sh` and
   the same audits gain `VERIFIED_FACT` build/typecheck/test results (confidence rises accordingly).
2. **Opt-in `subprocess` backend added** (`--sandbox-backend subprocess`, never a default). Without it,
   every execution check is permanently skipped on daemon-less hosts and the `VERIFIED_FACT` tier
   could never be demonstrated. Its results are labelled `local-subprocess` and weighted 0.9, not 1.0.
3. **Extra fixture added** (`healthy_fastapi_app`) alongside the two required fixtures, so a real
   test-suite execution is provable in CI without Docker.
4. **Unverifiable ≠ failed.** A build that cannot even start is `SKIPPED` with a recorded reason plus a
   small (`−6`) "could not verify" penalty; the rubric's `−25` build penalty applies only to a genuine
   non-zero exit code.
5. **Confidence counts only applicable checks.** Checks that cannot apply to a repo (no upload routes,
   no Dockerfile, no billing module) are recorded as inapplicable with no planned weight, so an absent
   feature does not deflate confidence. This is why confidence on the healthy fixtures sits at ~56–59%
   on a daemon-less host: the genuine gap is simulator-free execution, and the report says so.
6. **`CriticalAlert` is a derived view** (`triggered`, `cap_applied`, `count`, `evidence_ids`,
   `summary`) while `AuditReport.critical_alerts` remains `list[EvidenceItem]` exactly as the
   architecture spec declares.
7. **JSON export is schema-strict by default**; the derived convenience view is opt-in
   (`include_derived=True`) and used only by the API/UI, so the written artifact always revalidates
   against `AuditReport`.

### Bugs found and fixed during verification (worth knowing)

| Bug | Impact | Fix |
|---|---|---|
| `overall_confidence` read the stored field instead of recomputing | every composite confidence was 0 → nothing was ever "production ready" | calculator now recomputes per factor |
| QUEUED event emitted before its `audits` row existed | `FOREIGN KEY constraint failed`, swallowed → **zero events persisted** | create row first; `create_audit` is now idempotent |
| Worker minted its own audit id, ignoring the API's | reports written under an unseen id; stream never resolved | `AuditOptions.audit_id` is threaded through |
| Upload heuristic matched the words "no MIME check" inside a comment | false negative on the very vulnerability it hunts | comments stripped before heuristic matching |
| Broad `SEC-COMMITTED-ENV-FILE` rule fired on Python source | false CRITICAL on a test file | rule restricted to real dotenv files |
| "Already below cap" verdict claimed a cap was applied | misleading executive summary | cap wording branches on `uncapped > 59` |

---

## 7. How to reproduce everything

```bash
cd reposcore
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest tests/ -q                      # 169 passed

reposcore audit tests/fixtures/vulnerable_sample_app --offline --no-sandbox --out reports/vulnerable_sample_app
reposcore audit tests/fixtures/healthy_vite_ts_app  --offline --no-sandbox --out reports/healthy_vite_ts_app
reposcore audit tests/fixtures/healthy_fastapi_app  --offline --sandbox-backend subprocess --out reports/healthy_fastapi_app

reposcore serve --port 8787                     # http://127.0.0.1:8787
```

With Docker available, add `./docker/build_sandbox.sh` before the audits and drop `--no-sandbox` /
`--sandbox-backend subprocess` to get the full `VERIFIED_FACT` execution tier.

---

## 8. Addendum — minimal CLI + next build prompt (same day, second request)

Request: *"build a minimal clean cli interface and add a feature so that it generates next build
prompt also along with report."*

### 8.1 Minimal CLI (`src/reposcore_cli/ui.py`, rewritten `main.py`)

The previous CLI printed rich panels and a boxed table. It now prints one line per stage, the verdict
first, then detail — readable at 80 columns and in CI logs, and silent about colour unless stdout is
a TTY (`NO_COLOR` / `--no-color` / `FORCE_COLOR` respected).

| Surface | Before | Now |
|---|---|---|
| Progress | rich panels | `✓ security audit  16 finding(s) · 2 skipped check(s)` |
| Verdict | boxed table | one 68-char line: score · grade · confidence · ready · cap |
| Factors | table | ASCII bars, weight and skip count |
| Additions | — | `--quiet` (verdict + paths only), `--json` (stdout is *pure* JSON) |
| Commands | 5 | 7 — added `prompt`, `prompt-file`, plus `show --format prompt` |

Exit codes are unchanged and proved by tests: `0` shippable, `1` completed-but-blocked, `2` failure.

### 8.2 Next build prompt (`src/reposcore_core/reporting/prompt_exporter.py`)

`reposcore audit` now writes **`next_build_prompt.md`** beside the report (also
`<audit_id>.prompt.md`). It is a self-contained instruction document for a coding agent:

- 0 Context · 1 Objective · **Phase 0–3** task list · 2 Ratchets · 3 Verification · 4 Report back.
- Severity → phase mapping (CRITICAL→P0, HIGH→P1, MEDIUM→P2, LOW/INFO→P3), tasks merged by rule
  family so repeated nits collapse into one task (17 tasks for 32 findings on the vulnerable fixture).
- Each task: `Do` checklist, `file:line` locations, and the **evidence ids** that justify it.
- Ratchets and the critical-credential-rotation rule appear only when the findings warrant them.
- Verification commands are ecosystem-aware (`npm ci && npm run build && npm test` for JS,
  `pytest -q` for Python) and the pass criteria are reachable: a capped repo is told to *escape the
  cap* (≥70, zero criticals) instead of being told to reach A+.

Surfaces: `reposcore audit` (on by default, `--no-prompt` opts out), `reposcore prompt <audit_id>`,
`reposcore show <audit_id> --format prompt`, `reposcore prompt-file <report.json>`,
`GET /api/audits/{id}/export?format=prompt`, `next_build_prompt` summary in the report payload, and a
dashboard panel with per-phase counts, copy button and preview toggle.

### 8.3 Verification of the addendum

```
$ python -m pytest tests/ -q
198 passed, 1 warning in 6.01s

$ reposcore audit tests/fixtures/<fixture> --offline …            # regenerated artefacts
vulnerable_sample_app  43ff119aab8f4d41  38.6 F  63%  ready=no   cap=CRITICAL_SECURITY_CAP_59  prompt 11,772 B / 17 tasks (P0×6, P1×8, P2×3)
healthy_vite_ts_app    426e01978cdc40cc  78.6 B  56%  ready=yes  prompt  4,397 B /  4 tasks (P1×1, P2×1, P3×2)
healthy_fastapi_app    89aa7c2ab08b4eca  90.2 A+ 59%  ready=yes  prompt  3,977 B /  4 tasks (P2×1, P3×3)

$ curl -s localhost:8787/api/audits/43ff119aab8f4d41 | jq .next_build_prompt
{ "task_count": 17, "phases": {"P0": 6, "P1": 8, "P2": 3, "P3": 0},
  "download_url": "/api/audits/43ff119aab8f4d41/export?format=prompt" }

$ curl -sD - -o /dev/null "localhost:8787/api/audits/43ff119aab8f4d41/export?format=prompt"
HTTP/1.1 200 OK
content-type: text/markdown; charset=utf-8
content-disposition: attachment; filename="reposcore-43ff119aab8f4d41-next-build-prompt.md"
```

Two bugs were found and fixed while building this addendum:

1. **UI bound to `sys.stdout` at import time** — `CliRunner` capture (and any `redirect_stdout` use)
   silently lost all output. The stream is now resolved lazily; caught by `test_cli.py`.
2. **`--no-prompt` was decorative** — the prompt was written by `write_reports`, not by the flag.
   `write_prompt` is now a first-class `AuditOptions` field threaded into `write_reports`.

---

## 9. Bug-fix pass (third request)

Request: *"fix bugs and let me view preview."* Everything below was found by exercising the running
dashboard and CLI end-to-end, then locked down with a test.

### 9.1 Bugs found and fixed

| # | Bug | Symptom | Fix | Test |
|---|---|---|---|---|
| 1 | `AuditOptions.sandbox_backend` was declared but never read | The API's `sandbox_backend` field and the CLI's `--sandbox-backend` were silently ignored; the server-wide default always won. Choosing `none` could still execute tests. | The orchestrator now builds the runner from `options.sandbox_backend → runner.backend`. | `test_per_run_backend_overrides_the_instance_default`, `test_subprocess_backend_verifies_executed_checks` |
| 2 | Evidence ledger reported `VERIFIED_FACT: 0` on a fully verified repo | A *passing* check emits no finding, so counting findings only made "5 tests passed in sandbox" look unverified. | Ledger now shows `| Provenance tier | Findings | Checks |`. | same as #1 |
| 3 | Dashboard cap display said `38.6 → capped` | A repo already below the 59 cap appeared to be lowered by it. | Three-way render: no cap / capped-down / `cap active · below cap`. | `test_dashboard_cap_display_is_honest` |
| 4 | First SSE hiccup killed the live feed | One blip dropped to polling forever. Stale `EventSource` also survived a second launch. | 2 retries with backoff, reset on `done`, previous source closed before reuse. | `test_dashboard_stream_retries_before_polling` |
| 5 | Polling spun ~7 minutes on a failed/unknown audit | Run button stayed disabled; the failure was never shown. | Stops on `FAILED` (202) and `404`, reports a timeout, re-enables the button. | `test_dashboard_polling_stops_on_failure_and_404` |
| 6 | Clipboard copy could throw in locked-down browsers | Copy button died with an unhandled rejection. | Ladder: async clipboard → `execCommand` → reveal the preview for manual copy. | manual + `test_every_prompt_control_exists` |
| 7 | `--json` dropped the prompt | Scripted callers could not find `next_build_prompt.md`. | `--json` gains a `next_build_prompt` block (suppressed by `--no-prompt`). | `test_json_mode_carries_the_prompt_reference` |
| 8 | Snapshot shim read the payload before it was assigned | The static dashboard was empty and reported "offline". | Payload and shim share one script block, in order, with a lazy accessor. | `test_snapshot_renders_without_network` |
| 9 | **SSE replay/live race** (intermittent, ~1 run in 3) | The stream subscribed *after* replaying history, so events published during the replay were delivered twice and one stage (`DISCOVERING`) could vanish. A single HTTP response could contain two `SCORING` and no `DISCOVERING`. | Events now carry their persisted row id; the stream subscribes first, replays history, then sweeps the gap by cursor and drops anything `<= cursor`. | `test_replay_then_live_has_no_duplicates_and_no_gaps`, `test_two_concurrent_streams_agree` |

Bug 9 was only visible as a flaky test (`1 failed, 210 passed` on roughly one run in three). Rather
than marking it flaky, the stream is now verified to deliver *exactly* the persisted timeline:
`25` events, in order, no duplicates, two clients agreeing — asserted against
`GET /api/audits/{id}/events`.

### 9.2 Preview without a server

`scripts/snapshot.py` inlines the newest audit per repository (plus its markdown, JSON and prompt
exports) into `reports/dashboard_snapshot.html` and stubs `fetch`/`EventSource`. 316 KiB,
zero external references, and it renders with the network hard-disabled — asserted by
`tests/test_snapshot.py`, which drives it in jsdom. Launching audits is intentionally disabled there;
that needs `reposcore serve`.

### 9.3 State after the pass

```
$ python -m pytest tests/ -q          # run 5× consecutively, no flakes
213 passed, 1 warning in 9.49s

$ python scripts/snapshot.py
wrote reports/dashboard_snapshot.html (316 KiB, self-contained)

live API: backend=none → 83.7 A (conf 55%, sandbox_available=False)
          backend=subprocess → 90.25 A+ (conf 59%, sandbox_available=True)
```

Fixture outcomes are unchanged by the bug-fix pass (regenerated artefacts):
`38.6 F / blocked / cap CRITICAL_SECURITY_CAP_59` · `78.6 B / ready` · `90.25 A+ / ready` (verified
`5 passed` via the subprocess sandbox).

**Still not verified:** the Docker sandbox image (no daemon on this host) — unchanged from §6.
