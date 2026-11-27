# Next Build Prompt — generated from a RepoScore audit

> Generated 2026-11-27 17:03 UTC · audit `4a8390ca8e2c4bb7` · schema `2.0-bridge`
> Paste this whole document into your coding agent as the build instruction. It is grounded on the audit evidence: every task cites the evidence ids that justify it.

## 0. Context you must respect

- **Repository:** `/home/user/reposcore/tests/fixtures/vulnerable_sample_app` · stack: **CORS middleware, Express, Mongoose, Multer, TypeScript** · 12 files / 138 LOC
- **Audited verdict:** 38.6/100 (grade **F**), verification confidence 63%, production ready: **no**
- **Guardrail active:** `CRITICAL_SECURITY_CAP_59` — 9 critical security finding(s) hard-cap the composite at 59. Until they are fixed, no other work changes the rating.
- **Definition of done:** re-run the audit at the end; escape the cap — at least **70/100** with zero critical alerts and no new HIGH findings.
- **Caveat:** this audit ran without an execution sandbox, so build/test results are unverified. Run the verification commands below where Docker is available before declaring the work complete.

**Non-negotiable rules**

1. Rotate every exposed credential **before** any refactoring — a leaked key in git history stays leaked until it is revoked at the provider.
2. Do not weaken a check to make the audit pass (no blanket `@ts-ignore`, no disabled rule, no `--no-verify`). If a rule is genuinely wrong, say so and justify it.
3. Keep every change traceable to the evidence id listed with the task.

## 1. Your objective

Take this repository from **blocked** to **deployable**: clear every P0 item, then work the phases in order. Do not start Phase 1 until all Phase 0 tasks are complete and verified.

## Phase 0 — Stop the bleeding (blocks any deployment)

### P0.1 PII upload hardening

**Why (from evidence):** Upload handler accepts files with no MIME/magic-byte whitelist and no size cap. Guest ID documents are PII: unvalidated uploads enable stored XSS, disk exhaustion and malware hosting.

**Where:**
- `server/routes/upload.js:2`

**Do:**
- [ ] Enforce a size limit and a MIME allow-list validated by magic bytes, not by the client header (`file-type` / `python-magic`).
- [ ] Generate server-side filenames (UUID) and assert the resolved path stays inside the upload root.
- [ ] Move objects to private storage and serve them through authenticated, short-lived signed URLs scoped to the tenant.

**Evidence:** `ev_ec8116ec7b4de89c`, `ev_8f892ec1d4772396`, `ev_a2076cfc0492497f` · rules: `SEC-UPLOAD-NO-VALIDATION`, `SEC-UPLOAD-PUBLIC-STORAGE`, `SEC-UPLOAD-NO-AUTH`

### P0.2 Route authorisation

**Why (from evidence):** This mutating route (`POST /split`) has no authentication guard in its own body or at file scope, so any caller can mutate data.

**Where:**
- `server/routes/billing.js:8`
- `server/routes/guests.js:7`
- `server/routes/upload.js:10`

**Do:**
- [ ] Mount authentication middleware on the router so no handler can be added unguarded by accident.
- [ ] Add an explicit per-route authorisation check (role + tenant) and a test that asserts a 401/403 for anonymous and cross-tenant callers.

**Evidence:** `ev_63b28fe2c79254d3`, `ev_d4ca5bca5cf9b364`, `ev_212bd501f2be2f9a` · rules: `SEC-UNAUTHENTICATED-MUTATION`

### P0.3 Secret rotation & history purge

**Why (from evidence):** Detected at server/routes/billing.js:4. The matched value is redacted in this report and in storage.

**Where:**
- `server/routes/billing.js:4`
- `server/routes/billing.js:5`

**Do:**
- [ ] Revoke/rotate every exposed credential at the provider, then issue replacements into the platform secret store (never into a file).
- [ ] Purge the values from git history (`git filter-repo --replace-text` or BFG) and force-push with the team's coordination.
- [ ] Add a pre-commit secret scanner (gitleaks/detect-secrets) and a CI check that fails on any high-entropy hit.

**Evidence:** `ev_feccdac0baa42848`, `ev_94530b3bde4513e6` · rules: `SEC-HARDCODED-SECRET-STRIPE`, `SEC-HARDCODED-JWT-SECRET`

### P0.4 Database credential hygiene

**Why (from evidence):** Detected at server/index.js:14. The matched value is redacted in this report and in storage.

**Where:**
- `server/index.js:14`

**Do:**
- [ ] Rotate the database password and switch to per-environment, least-privilege users.
- [ ] Load the URI from the environment/secret manager only; fail fast at boot when it is absent.

**Evidence:** `ev_7ee3968f35195430` · rules: `SEC-DB-URI-WITH-CREDENTIALS`

### P0.5 Injection sink removal

**Why (from evidence):** Pattern matched at server/lib/db.js:6.

**Where:**
- `server/lib/db.js:6`

**Do:**
- [ ] Replace string-built query operators with typed filter objects; whitelist allowed filter keys.
- [ ] Add a regression test that sends a malicious operator payload and asserts it is rejected.

**Evidence:** `ev_401d5940eaa447a8` · rules: `SEC-NOSQL-INJECTION`

### P0.6 Shell execution removal

**Why (from evidence):** Pattern matched at server/lib/db.js:11.

**Where:**
- `server/lib/db.js:11`

**Do:**
- [ ] Replace the shell invocation with an argv-list API (`execFile`/`subprocess.run([...])`).
- [ ] Validate every argument against an allow-list and reject path traversal.

**Evidence:** `ev_8085976bc53d73cf` · rules: `SEC-COMMAND-INJECTION`

## Phase 1 — Close high-severity gaps

### P1.1 CORS lockdown

**Why (from evidence):** Pattern matched at server/index.js:11.

**Where:**
- `server/index.js:11`

**Do:**
- [ ] Replace wildcard origins with an explicit allow-list read from configuration.
- [ ] Only enable `credentials: true` for trusted first-party hosts.

**Evidence:** `ev_9a48ef7b542e99ab`, `ev_7ded62949ffbe9c4` · rules: `SEC-CORS-WILDCARD-CREDENTIALS`, `SEC-CORS-WILDCARD`

### P1.2 Reproducible installs

**Why (from evidence):** Builds are not reproducible: two installs can resolve different transitive versions, and dependency CVEs cannot be audited deterministically.

**Do:**
- [ ] Commit the lockfile and switch CI to `npm ci` / `uv sync --frozen`.

**Evidence:** `ev_64ffb8cb38c9efb8`, `ev_721564dec90730aa` · rules: `SEC-NO-LOCKFILE`, `DEVOPS-NO-LOCKFILE`

### P1.3 CI pipeline

**Why (from evidence):** Nothing runs tests, typechecks or builds automatically, so regressions merge freely.

**Do:**
- [ ] Add a workflow running install → typecheck → build → test on every pull request, marked required.

**Evidence:** `ev_ba71d25c9a4323f5` · rules: `DEVOPS-NO-CI`

### P1.4 Repository hygiene

**Why (from evidence):** Without a .gitignore, secrets, dependencies and build output get committed.

**Do:**
- [ ] Add a `.gitignore` covering `.env*`, dependencies, build output and caches.

**Evidence:** `ev_e5436be7f954b27d` · rules: `DEVOPS-NO-GITIGNORE`

### P1.5 Tenant isolation

**Why (from evidence):** The property/tenant scope is read from the request instead of the authenticated session, so one property can read another property's records by swapping an id.

**Where:**
- `server/routes/guests.js:14`

**Do:**
- [ ] Derive the tenant/property id from the verified session or JWT claim — never from query/body.
- [ ] Centralise it in one repository helper that injects the scope into every query, and add a test proving property A cannot read property B.

**Evidence:** `ev_554f4cd50b4c7dc5` · rules: `SEC-TENANT-ID-FROM-CLIENT`

### P1.6 Test suite foundation

**Why (from evidence):** No unit, integration or end-to-end test files were discovered. Every regression in this repository reaches production undetected, so the testing score is capped at 30 regardless of other signals.

**Do:**
- [ ] Add a runner (vitest/pytest) with one smoke test per critical route and a CI job that blocks merges.
- [ ] Prioritise the highest-risk paths first: auth, uploads, billing calculations, tenant scoping.

**Evidence:** `ev_ba4e44c0725b5cdc` · rules: `TEST-NO-TESTS`

### P1.7 Type-safety ratchet

**Why (from evidence):** `strict`/`noImplicitAny` is turned off, so type errors are unenforced.

**Where:**
- `client/tsconfig.json:5`

**Do:**
- [ ] Fix the surfaced type errors and enable `strict` (plus `noImplicitAny`) in `tsconfig`.
- [ ] Add `tsc --noEmit` and mypy to CI so the type surface cannot silently weaken.

**Evidence:** `ev_699b243924bc9b02` · rules: `QUALITY-TS-NOT-STRICT`

### P1.8 XSS sink removal

**Why (from evidence):** Pattern matched at client/src/NotePanel.tsx:10.

**Where:**
- `client/src/NotePanel.tsx:10`

**Do:**
- [ ] Sanitise with DOMPurify before rendering HTML, or render text instead of HTML.
- [ ] Add a strict Content-Security-Policy header and an error boundary around rich-text rendering.

**Evidence:** `ev_96364cd2c0509e43` · rules: `SEC-DANGEROUS_INNERHTML`

## Phase 2 — Structural debt

### P2.1 Documentation completion

**Why (from evidence):** The README lacks enough detail to set up or operate the project.

**Where:**
- `README.md`

**Do:**
- [ ] Rewrite the README with overview, prerequisites, install/run, environment variables, tests and architecture notes.
- [ ] Document every required env var in `.env.example` with a one-line comment.

**Evidence:** `ev_9204a161ae0d484c`, `ev_790b033447933c9c`, `ev_eabce24481aeaec5`, `ev_e7b8a4b4d2d526e4`, `ev_003b591d0bfaabdb`, `ev_68ec3c90bd596288`, `ev_c4c02acfe5a81988`, `ev_cf8c08ac7c9874eb`, `ev_644e03f7e7ae0559` · rules: `DOCS-README-THIN`, `DOCS-README-MISSING-OVERVIEW`, `DOCS-README-MISSING-PREREQUISITES`, `DOCS-README-MISSING-INSTALL`, `DOCS-README-MISSING-RUN`

### P2.2 Code quality ratchet

**Why (from evidence):** An empty/silent catch block hides failures, including database and network errors.

**Where:**
- `server/index.js:19`

**Do:**
- [ ] Resolve the listed quality findings (complexity, duplication, swallowed errors).
- [ ] Add the matching linter rule to CI so the finding class cannot regress.

**Evidence:** `ev_7f7800dced9aa526` · rules: `QUALITY-SWALLOWED-ERROR`

### P2.3 Empty branch / stub return

**Why (from evidence):** An empty catch or body-less arrow stub drops work silently in production.

**Where:**
- `server/index.js:19`

**Do:**
- [ ] Close the listed completeness gaps and document the resulting behaviour.

**Evidence:** `ev_91fde9a1438b7b2e` · rules: `FUNC-EMPTY-BRANCH`

## 2. Ratchets — prevent regressions

- [ ] Auth: a middleware-level guard plus one test per mutating route asserting 401/403 for anonymous and cross-tenant callers.
- [ ] Uploads: a test uploading an oversized file and a wrong MIME type, both expected to fail.
- [ ] Tests: CI job runs the suite and blocks merge on failure; coverage floor published.
- [ ] Secrets: pre-commit scanner + CI secret scan; `.env` ignored and only `.env.example` committed.
- [ ] Types: `strict: true` / `mypy` enforced in CI; no new `any`/`@ts-ignore` without a comment.

## 3. Verification (run these, paste the output)

```bash
npm ci && npm run build && npm test
reposcore audit /home/user/reposcore/tests/fixtures/vulnerable_sample_app --offline --out ./reports/after --format md,json
```

Pass criteria: the re-audit reports **zero** critical alerts, `production_ready: true`, and a composite of at least **70/100**. Per-factor scores must not drop below their current values.

Current per-factor baseline to beat:

| Factor | Baseline | Confidence |
|---|---|---|
| Security | 0.0 | 59% |
| Code Quality | 82.0 | 59% |
| Functionality | 81.0 | 56% |
| Testing | 30.0 | 74% |
| Docs Devops | 0.0 | 68% |

## 4. How to report back

For each completed task output: the task id (e.g. `P0.2`), the files changed, and the evidence id it closes. At the end, paste the verification command output verbatim. If a task cannot be completed, say which one, why, and what you did instead — do not silently skip it.

---

_Generated by RepoScore v2.0 (Bridge Edition) · 17 task(s) · 9 critical · target audience: autonomous coding agent_
