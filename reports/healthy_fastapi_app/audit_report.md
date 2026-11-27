# RepoScore Audit — healthy_fastapi_app

`audit_id` `b44c8ea0a1e14eef` · schema `2.0-bridge`

- **Target:** `/home/user/reposcore/tests/fixtures/healthy_fastapi_app`
- **Started:** 2026-11-27 17:03:19Z · **Completed:** 2026-11-27 17:03:20Z
- **Mode:** offline (deterministic) · **Sandbox:** available

## Verdict

| Metric | Value |
|---|---|
| **Overall score** | **90.2/100** |
| **Grade** | **A+** |
| Verification confidence | 59% |
| Production ready | ✅ yes |
| Critical alerts | 0 |

healthy_fastapi_app scores 90/100 (grade A+) with 59% verification confidence and is production ready with minor debt. Stack detected: FastAPI, GitHub Actions, Pydantic. The weakest factors are docs devops (67/100) and functionality (87/100). Note: 8 check(s) could not be executed in this environment, so the score is provisional rather than exhaustive — see the per-factor skip reasons and confidence figure before acting on it.

## Prioritised remediation

1. P1: Add `node_modules` to `.gitignore` and purge it from history if already committed. — .gitignore (.gitignore does not exclude node_modules) [ev_930b48f11d1214b6]

> ⚠️ **LOW_CONFIDENCE_WARNING: only 59% of planned checks could be verified, so treat this score as provisional. Skipped checks — security: no file-upload handlers detected; security: no multi-tenant identifiers found (single-tenant or not a SaaS app); security: no billing/payment modules detected; security: executable not available: bandit; security: executable not available: semgrep; code_quality: dependency not installed locally.**

## Five-factor breakdown

| Factor | Weight | Raw | Weighted | Confidence | Checks (run/skipped) |
|---|---|---|---|---|---|
| Security | 25% | 100.0 | 25.0 | 50% | 4/5 |
| Code Quality | 20% | 98.0 | 19.6 | 46% | 3/2 |
| Functionality | 20% | 87.0 | 17.4 | 56% | 3/1 |
| Testing | 20% | 91.0 | 18.2 | 76% | 4/0 |
| Docs Devops | 15% | 67.0 | 10.1 | 71% | 5/1 |

### Security — 100.0/100

`████████████████████` confidence 50%

Secret scan: high-entropy/structured patterns over all analysed files. security.bandit could not run (executable not available: bandit). security.semgrep could not run (executable not available: semgrep). 5 check(s) skipped.

**Skipped checks**

- no file-upload handlers detected
- no multi-tenant identifiers found (single-tenant or not a SaaS app)
- no billing/payment modules detected
- executable not available: bandit
- executable not available: semgrep

_No findings for this factor._

### Code Quality — 98.0/100

`████████████████████` confidence 46%

typecheck.mypy skipped (dependency not installed locally). code_quality.ruff skipped (dependency not installed locally). 183 LOC across 14 analysed files; 1 quality findings. Largest deductions: QUALITY-MISSING-ANNOTATIONS −2 1 check(s) skipped.

**Skipped checks**

- dependency not installed locally

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| LOW | ◐ STATIC | 0.70 | `(repository-wide)` | Public functions missing return annotations |

**Detail**

<details><summary><code>QUALITY-MISSING-ANNOTATIONS</code> — Public functions missing return annotations <code>(repository-wide)</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_92e8966684829d71`

5+ functions lack return type annotations, limiting static checking.

**Remediation.** Add annotations and enforce them with `mypy --strict` in CI.

</details>

### Functionality — 87.0/100

`█████████████████░░░` confidence 56%

Build verification skipped — reported as unverified, not as a build failure. 1 test runner(s), 1 entry point(s) resolved. Credits: environment variables fully documented +3, routers mounted in an entry point +2 1 check(s) skipped.

**Skipped checks**

- no production build command is executable (missing node_modules / build script or Python package root)

_No findings for this factor._

### Testing — 91.0/100

`██████████████████░░` confidence 76%

Verified test run: 5 passed, 0 failed (`/usr/local/bin/python3 -m pytest -q --no-header -p no:cacheprovider`). 1 testing/reliability finding(s); 0 check(s) skipped. Largest deductions: TEST-NO-E2E −2 Credits: 5 tests passed in sandbox +8

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| LOW | ◐ STATIC | 0.70 | `(repository-wide)` | No end-to-end tests |

**Detail**

<details><summary><code>TEST-NO-E2E</code> — No end-to-end tests <code>(repository-wide)</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-fs`
- Evidence id: `ev_10ac98f1b9da9889`

No Playwright/Cypress specs were found, so user journeys are unverified.

**Remediation.** Add a small Playwright suite covering login and the primary booking/payment path.

</details>

### Docs Devops — 67.0/100

`█████████████░░░░░░░` confidence 71%

1 CI file(s), 0 container file(s), 1 lockfile(s). Largest deductions: DEVOPS-GITIGNORE-MISSING-NODE_MODULES −6, DOCS-README-MISSING-DEPLOY −2, DOCS-README-MISSING-OVERVIEW −2 Credits: usable README +5, dependency versions pinned by a lockfile +8, CI runs build/tests +6 1 check(s) skipped.

**Skipped checks**

- no Dockerfile (deployment may be platform-managed)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| MEDIUM | ◐ STATIC | 0.90 | `.gitignore` | .gitignore does not exclude node_modules |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no overview section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no deploy section |

**Detail**

<details><summary><code>DEVOPS-GITIGNORE-MISSING-NODE_MODULES</code> — .gitignore does not exclude node_modules <code>.gitignore</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.90** · Source: `heuristic-text`
- Evidence id: `ev_930b48f11d1214b6`

`node_modules` can be committed accidentally.

**Remediation.** Add `node_modules` to `.gitignore` and purge it from history if already committed.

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

- Files analysed: **14** / 14 · LOC **183**
- Primary language: **Python**
- Stacks: FastAPI, Pydantic, GitHub Actions
- Entry points: `app/main.py`
- Route files: 2 (4 routes)
- Test files: 2 · runners: pytest
- Lockfiles: requirements.txt
- CI: .github/workflows/ci.yml
- Containers: none

## Evidence ledger

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 1 |
| LOW | 4 |
| INFO | 0 |

| Provenance tier | Findings | Checks |
|---|---|---|
| VERIFIED_FACT | 0 | 1 |
| STATIC_OBSERVATION | 5 | 18 |
| AI_INTERPRETATION | 0 | 0 |

Findings by provenance tier:

| Provenance | Findings |
|---|---|
| ✅ VERIFIED | 0 |
| ◐ STATIC | 5 |
| ◇ AI | 0 |

## Method & limits

- Every finding carries a provenance tier: ✅ `VERIFIED_FACT` (executed and observed), ◐ `STATIC_OBSERVATION` (deterministic analyser), ◇ `AI_INTERPRETATION` (model judgement).
- Secrets are redacted at construction time: only the first 4 characters of any matched credential are retained, and the value is never written to disk in clear text.
- The audited repository was copied into an isolated temporary workspace; no file inside the original repository was modified.
- Scores are clamped to 0–100 and a confirmed critical security finding caps the composite at 59/100 regardless of every other factor.

**Warnings**

- LOW_CONFIDENCE_WARNING: only 59% of planned checks could be verified, so treat this score as provisional. Skipped checks — security: no file-upload handlers detected; security: no multi-tenant identifiers found (single-tenant or not a SaaS app); security: no billing/payment modules detected; security: executable not available: bandit; security: executable not available: semgrep; code_quality: dependency not installed locally.

---

_Generated by RepoScore v2.0 (Bridge Edition) · audit `b44c8ea0a1e14eef` · 5 findings · deterministic offline mode: True_

> **Next step:** `next_build_prompt.md` in this folder is a copy-paste-ready build instruction for a coding agent, generated from this report's evidence. Re-create it any time with `reposcore prompt b44c8ea0a1e14eef`.
