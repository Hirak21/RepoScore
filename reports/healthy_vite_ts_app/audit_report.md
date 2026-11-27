# RepoScore Audit — healthy_vite_ts_app

`audit_id` `e53c525f65134c18` · schema `2.0-bridge`

- **Target:** `/home/user/reposcore/tests/fixtures/healthy_vite_ts_app`
- **Started:** 2026-11-27 17:03:18Z · **Completed:** 2026-11-27 17:03:18Z
- **Mode:** offline (deterministic) · **Sandbox:** unavailable (checks skipped)

## Verdict

| Metric | Value |
|---|---|
| **Overall score** | **78.6/100** |
| **Grade** | **B** |
| Verification confidence | 56% |
| Production ready | ✅ yes |
| Critical alerts | 0 |

healthy_vite_ts_app scores 79/100 (grade B) with 56% verification confidence and is production ready with minor debt. Stack detected: Docker, GitHub Actions, React, React DOM, TypeScript, Vite, Vitest. The weakest factors are testing (50/100) and docs devops (54/100). Note: 8 check(s) could not be executed in this environment, so the score is provisional rather than exhaustive — see the per-factor skip reasons and confidence figure before acting on it.

## Prioritised remediation

1. P1: Commit package-lock.json (or pnpm-lock.yaml / poetry.lock / uv.lock) and use `npm ci` in CI. — (repository-wide) (No dependency lockfile) [ev_721564dec90730aa]
2. P1: Commit package-lock.json / pnpm-lock.yaml / poetry.lock / uv.lock. — (repository-wide) (No dependency lockfile committed) [ev_64ffb8cb38c9efb8]
3. P1: Wrap the call in try/except or a typed error handler, surface the failure to the user, and add an error boundary at the app root. — src/api/client.ts:4 (Reliability gap in error handling) [ev_fe384c51d08df9d3]

> ⚠️ **LOW_CONFIDENCE_WARNING: only 56% of planned checks could be verified, so treat this score as provisional. Skipped checks — security: no file-upload handlers detected; security: no billing/payment modules detected; security: no lockfile committed, so dependency CVEs cannot be resolved deterministically; security: sandbox disabled (backend=none); code_quality: no typechecker/linter runnable (dependencies not installed); functionality: no production build command is executable (missing node_modules / build script or Python package root).**

> ⚠️ **SANDBOX_UNAVAILABLE: sandbox disabled (backend=none). Build, typecheck and test execution were skipped, so execution-dependent findings are unverified.**

## Five-factor breakdown

| Factor | Weight | Raw | Weighted | Confidence | Checks (run/skipped) |
|---|---|---|---|---|---|
| Security | 25% | 94.0 | 23.5 | 51% | 4/4 |
| Code Quality | 20% | 100.0 | 20.0 | 56% | 3/1 |
| Functionality | 20% | 85.0 | 17.0 | 50% | 2/2 |
| Testing | 20% | 50.0 | 10.0 | 55% | 3/1 |
| Docs Devops | 15% | 54.0 | 8.1 | 72% | 6/0 |

### Security — 94.0/100

`███████████████████░` confidence 51%

Secret scan: high-entropy/structured patterns over all analysed files. security.semgrep could not run (sandbox disabled (backend=none)). 1 findings across secrets, SAST patterns and web/SaaS heuristics. Largest deductions: SEC-NO-LOCKFILE −6 4 check(s) skipped.

**Skipped checks**

- no file-upload handlers detected
- no billing/payment modules detected
- no lockfile committed, so dependency CVEs cannot be resolved deterministically
- sandbox disabled (backend=none)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| MEDIUM | ◐ STATIC | 0.80 | `(repository-wide)` | No dependency lockfile committed |

**Detail**

<details><summary><code>SEC-NO-LOCKFILE</code> — No dependency lockfile committed <code>(repository-wide)</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-fs`
- Evidence id: `ev_64ffb8cb38c9efb8`

Without a lockfile, dependency trees are not reproducible and cannot be audited for known CVEs.

**Remediation.** Commit package-lock.json / pnpm-lock.yaml / poetry.lock / uv.lock.

</details>

### Code Quality — 100.0/100

`████████████████████` confidence 56%

Typecheck/lint skipped: dependencies are not installed. 222 LOC across 16 analysed files; 0 quality findings. 1 check(s) skipped.

**Skipped checks**

- no typechecker/linter runnable (dependencies not installed)

_No findings for this factor._

### Functionality — 85.0/100

`█████████████████░░░` confidence 50%

Build verification skipped — reported as unverified, not as a build failure. 1 test runner(s), 2 entry point(s) resolved. Credits: environment variables fully documented +3 2 check(s) skipped.

**Skipped checks**

- no production build command is executable (missing node_modules / build script or Python package root)
- no HTTP routes detected (library or static site)

_No findings for this factor._

### Testing — 50.0/100

`██████████░░░░░░░░░░` confidence 55%

3 testing/reliability finding(s); 1 check(s) skipped. Largest deductions: REL-UNHANDLED-REJECTION −6, REL-NO-ERROR-BOUNDARY −2, TEST-NO-E2E −2 1 check(s) skipped.

**Skipped checks**

- test execution not possible (no runnable test command or dependencies missing)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| MEDIUM | ◐ STATIC | 0.70 | `src/api/client.ts:4` | Reliability gap in error handling |
| LOW | ◐ STATIC | 0.70 | `(repository-wide)` | No end-to-end tests |
| LOW | ◐ STATIC | 0.70 | `src/main.tsx:10` | Reliability gap in error handling |

**Detail**

<details><summary><code>REL-UNHANDLED-REJECTION</code> — Reliability gap in error handling <code>src/api/client.ts:4</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_fe384c51d08df9d3`

An awaited network call sits in a file with no try/catch or `.catch()`, so a failed request surfaces as an unhandled rejection.

```
export async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(`${BASE_URL}${path}`, {
    headers: { Accept: "application/json" },
```

**Remediation.** Wrap the call in try/except or a typed error handler, surface the failure to the user, and add an error boundary at the app root.

</details>

<details><summary><code>TEST-NO-E2E</code> — No end-to-end tests <code>(repository-wide)</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-fs`
- Evidence id: `ev_10ac98f1b9da9889`

No Playwright/Cypress specs were found, so user journeys are unverified.

**Remediation.** Add a small Playwright suite covering login and the primary booking/payment path.

</details>

<details><summary><code>REL-NO-ERROR-BOUNDARY</code> — Reliability gap in error handling <code>src/main.tsx:10</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_805a28676d6f2f12`

The React root renders with no error boundary, so a single render error blanks the entire application.

```
ReactDOM.createRoot(root).render(
  <React.StrictMode>
```

**Remediation.** Wrap the call in try/except or a typed error handler, surface the failure to the user, and add an error boundary at the app root.

</details>

### Docs Devops — 54.0/100

`███████████░░░░░░░░░` confidence 72%

1 CI file(s), 1 container file(s), 0 lockfile(s). Largest deductions: DEVOPS-NO-LOCKFILE −15, DOCS-README-MISSING-DEPLOY −2, DOCS-README-MISSING-OVERVIEW −2 Credits: usable README +5, .gitignore covers secrets and build output +4, CI runs build/tests +6

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| HIGH | ◐ STATIC | 0.92 | `(repository-wide)` | No dependency lockfile |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no overview section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no deploy section |

**Detail**

<details><summary><code>DEVOPS-NO-LOCKFILE</code> — No dependency lockfile <code>(repository-wide)</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.92** · Source: `heuristic-fs`
- Evidence id: `ev_721564dec90730aa`

Builds are not reproducible: two installs can resolve different transitive versions, and dependency CVEs cannot be audited deterministically.

**Remediation.** Commit package-lock.json (or pnpm-lock.yaml / poetry.lock / uv.lock) and use `npm ci` in CI.

</details>

<details><summary><code>DOCS-README-MISSING-OVERVIEW</code> — README has no overview section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_790b033447933c9c`

Documentation does not cover `overview`.

**Remediation.** Add a `overview` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-DEPLOY</code> — README has no deploy section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_644e03f7e7ae0559`

Documentation does not cover `deploy`.

**Remediation.** Add a `deploy` section to `README.md`.

</details>

## Discovery manifest

- Files analysed: **16** / 16 · LOC **222**
- Primary language: **TypeScript**
- Stacks: React, React DOM, TypeScript, Vite, Vitest, Docker, GitHub Actions
- Entry points: `src/main.tsx`, `src/App.tsx`
- Test files: 1 · runners: vitest
- Lockfiles: none
- CI: .github/workflows/ci.yml
- Containers: Dockerfile

## Evidence ledger

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 2 |
| LOW | 4 |
| INFO | 0 |

| Provenance tier | Findings | Checks |
|---|---|---|
| VERIFIED_FACT | 0 | 0 |
| STATIC_OBSERVATION | 7 | 18 |
| AI_INTERPRETATION | 0 | 0 |

Findings by provenance tier:

| Provenance | Findings |
|---|---|
| ✅ VERIFIED | 0 |
| ◐ STATIC | 7 |
| ◇ AI | 0 |

## Method & limits

- Every finding carries a provenance tier: ✅ `VERIFIED_FACT` (executed and observed), ◐ `STATIC_OBSERVATION` (deterministic analyser), ◇ `AI_INTERPRETATION` (model judgement).
- Secrets are redacted at construction time: only the first 4 characters of any matched credential are retained, and the value is never written to disk in clear text.
- The audited repository was copied into an isolated temporary workspace; no file inside the original repository was modified.
- Scores are clamped to 0–100 and a confirmed critical security finding caps the composite at 59/100 regardless of every other factor.

**Warnings**

- LOW_CONFIDENCE_WARNING: only 56% of planned checks could be verified, so treat this score as provisional. Skipped checks — security: no file-upload handlers detected; security: no billing/payment modules detected; security: no lockfile committed, so dependency CVEs cannot be resolved deterministically; security: sandbox disabled (backend=none); code_quality: no typechecker/linter runnable (dependencies not installed); functionality: no production build command is executable (missing node_modules / build script or Python package root).
- SANDBOX_UNAVAILABLE: sandbox disabled (backend=none). Build, typecheck and test execution were skipped, so execution-dependent findings are unverified.

---

_Generated by RepoScore v2.0 (Bridge Edition) · audit `e53c525f65134c18` · 7 findings · deterministic offline mode: True_

> **Next step:** `next_build_prompt.md` in this folder is a copy-paste-ready build instruction for a coding agent, generated from this report's evidence. Re-create it any time with `reposcore prompt e53c525f65134c18`.
