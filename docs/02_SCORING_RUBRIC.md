# 02 — Five-Factor Scoring Rubric & Confidence Engine

## 1. Weighted Five-Factor Model

| Factor | Key | Weight | Primary Signals |
|---|---|---|---|
| **Security** | `security` | **25%** | Secret hygiene, static SAST (Semgrep/Bandit), dependency CVEs, auth/RBAC guards, input/file-upload validation, CORS/headers |
| **Code Quality & Architecture** | `code_quality` | **20%** | Type safety (`tsc --noEmit` / `mypy`), linter cleanliness, file/function complexity hotspots, modular separation, circular imports |
| **Functionality & Completeness** | `functionality` | **20%** | Clean production build (`vite build` / Python import check), route/controller wiring, env variable completeness, stub/TODO/FIXME density |
| **Testing & Reliability** | `testing` | **20%** | Presence of unit/integration/E2E tests, sandbox test execution pass rate, error handling & try/catch discipline, coverage signal |
| **Documentation & DevOps** | `docs_devops` | **15%** | README clarity & setup instructions, `.env.example` parity, lockfile determinism, Dockerfile/CI pipeline presence, `.gitignore` hygiene |

**Total Weight:** `100%` (`1.00`)

---

## 2. Scoring Mechanics (Base + Deduction + Verification Bonus)

Each factor starts at a calibrated baseline and applies deterministic, traceable point adjustments so every point lost or gained links directly to an `EvidenceItem`:

### Severity Deduction Bands (Per Factor, with Diminishing Cap per Rule ID)
To prevent 50 identical lint warnings from zeroing out an entire repo, apply per-rule caps:
- `CRITICAL`: `-35` points per unique issue (max `-70` on factor)
- `HIGH`: `-15` points per unique issue (max `-45` on factor)
- `MEDIUM`: `-6` points per unique issue (max `-24` on factor)
- `LOW`: `-2` points per unique issue (max `-10` on factor)
- `INFO`: `0` points (informational traceability only)

### Verification Bonuses (Applied Only for `VERIFIED_FACT`)
- `functionality`: `+15` if production build succeeds inside sandbox (`exit_code == 0`); `-25` if production build fails.
- `testing`: If zero test files exist, cap `testing` raw score at `<= 30` (cannot score high on testing without tests). If sandbox test suite runs and passes `100%`, baseline starts at `85` (plus up to `+15` for coverage/E2E tests). If tests fail in sandbox, deduct proportionally + `-20` base reliability penalty.

All factor raw scores are clamped to `[0.0, 100.0]`.

---

## 3. Critical Security Guardrail (Hard Cap)

RepoScore must **never** award a passing/production-ready grade to a repository with an active critical vulnerability.

- **Trigger:** One or more `EvidenceItem` entries with `factor == "security"` AND `severity == "CRITICAL"` AND `provenance in ("VERIFIED_FACT", "STATIC_OBSERVATION")` AND `confidence >= 0.75`.
- **Action:**
  1. Populate `AuditReport.critical_alerts` with all triggering findings.
  2. Set `AuditReport.production_ready = False`.
  3. Cap `overall_score = min(uncapped_score, 59.0)`.
  4. Set `cap_applied = "CRITICAL_SECURITY_CAP_59"`.
  5. Display a prominent red alert banner at the top of both the CLI output, Markdown report, and Web UI.

### Examples of Critical Security Triggers
- Committed private keys, database connection strings with credentials, Firebase admin service account JSON, or live API keys (OpenAI/Stripe/AWS/JWT secrets).
- Unauthenticated write/delete API routes or missing tenant-scoping checks on multi-tenant endpoints.
- Unrestricted file upload endpoints (e.g., guest ID image uploads) missing MIME/magic-byte verification, file size caps, or path traversal protection.
- Raw SQL/NoSQL query interpolation or command execution (`eval`, `exec`, `child_process` with user input).

---

## 4. Grade Scale & Production Readiness

| Score Range | Grade | Default Readiness (if no Critical Alerts) |
|---|---|---|
| 90 – 100 | `A+` | Production Ready |
| 80 – 89.9 | `A` | Production Ready |
| 70 – 79.9 | `B` | Production Ready (with Minor Debt) |
| 60 – 69.9 | `C` | Staging / Pilot Only |
| 45 – 59.9 | `D` | Not Production Ready |
| 0 – 44.9 | `F` | Blocked / High Risk |

`production_ready = (overall_score >= 70.0) and (len(critical_alerts) == 0) and (overall_confidence >= 0.55)`

---

## 5. Confidence-Aware Calculation

Confidence (`0.0` to `1.0`) reflects **how thoroughly RepoScore was able to verify its findings**, NOT how good the code is:
- Each planned check in a factor has a verification weight:
  - Executed & verified in sandbox (`VERIFIED_FACT`): `1.0`
  - Deterministic static tool ran (`STATIC_OBSERVATION`): `0.75`
  - Heuristic / regex fallback only: `0.50`
  - Skipped (e.g., Docker unavailable, missing deps): `0.0`
- `factor.confidence = sum(achieved_verification_weight) / sum(planned_verification_weight)`
- `overall_confidence = sum(factor.confidence * factor.weight for factor in factors)`
- If `overall_confidence < 0.60`, the report MUST surface a clear `LOW_CONFIDENCE_WARNING` explaining exactly which checks were skipped and how to enable full verification (e.g., starting Docker daemon or supplying `.env.test`).
