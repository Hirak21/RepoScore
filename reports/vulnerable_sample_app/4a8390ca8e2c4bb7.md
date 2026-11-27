# RepoScore Audit — vulnerable_sample_app

`audit_id` `4a8390ca8e2c4bb7` · schema `2.0-bridge`

- **Target:** `/home/user/reposcore/tests/fixtures/vulnerable_sample_app`
- **Started:** 2026-11-27 17:03:18Z · **Completed:** 2026-11-27 17:03:18Z
- **Mode:** offline (deterministic) · **Sandbox:** unavailable (checks skipped)

> ## 🛑 CRITICAL SECURITY ALERT — PRODUCTION BLOCKED
> 
> 9 critical security finding(s) — production is BLOCKED; composite capped at 59 (final 39/100, grade F).
> 
> - **Database connection string with an embedded password.** — `server/index.js:14` (SEC-DB-URI-WITH-CREDENTIALS)
> - **NoSQL injection sink: `$where` clause built from string concatenation.** — `server/lib/db.js:6` (SEC-NOSQL-INJECTION)
> - **Command execution with user-controlled input concatenated into the shell command.** — `server/lib/db.js:11` (SEC-COMMAND-INJECTION)
> - **Stripe live secret key committed in source.** — `server/routes/billing.js:4` (SEC-HARDCODED-SECRET-STRIPE)
> - **Unauthenticated POST route `/split`** — `server/routes/billing.js:8` (SEC-UNAUTHENTICATED-MUTATION)
> - **Unauthenticated DELETE route `/:id`** — `server/routes/guests.js:7` (SEC-UNAUTHENTICATED-MUTATION)
> - **File upload without MIME or size validation** — `server/routes/upload.js:2` (SEC-UPLOAD-NO-VALIDATION)
> - **Uploaded PII written into the public web root** — `server/routes/upload.js:2` (SEC-UPLOAD-PUBLIC-STORAGE)
> - …and 1 more critical finding(s).

## Verdict

| Metric | Value |
|---|---|
| **Overall score** | **38.6/100** |
| Uncapped score | 38.6/100 |
| Cap applied | `CRITICAL_SECURITY_CAP_59` |
| **Grade** | **F** |
| Verification confidence | 63% |
| Production ready | ❌ no |
| Critical alerts | 9 |

vulnerable_sample_app is NOT production ready. A composite of 39/100 (grade F) is already below the 59 ceiling on its own findings because 9 critical security finding(s) were confirmed. Stack detected: CORS middleware, Express, Mongoose, Multer, TypeScript. These are exploitable today, not theoretical: rotating the exposed credentials and closing the unauthenticated routes is a prerequisite for any deployment. Note: 6 check(s) could not be executed in this environment, so the score is provisional rather than exhaustive — see the per-factor skip reasons and confidence figure before acting on it.

## Prioritised remediation

1. P0: Roll the key immediately, move it to a secrets manager, and add a pre-commit secret scan. — server/routes/billing.js:4 (Stripe live secret key committed in source.) [ev_feccdac0baa42848]
2. P0: Rotate the database password, use short-lived credentials from a secret manager, and never commit URIs with inline credentials. — server/index.js:14 (Database connection string with an embedded password.) [ev_7ee3968f35195430]
3. P0: Use parameterised query objects with validated, typed inputs; never concatenate user input into Mongo operators. — server/lib/db.js:6 (NoSQL injection sink: `$where` clause built from string concatenation.) [ev_401d5940eaa447a8]
4. P0: Avoid the shell entirely: pass an argv list, validate against an allow-list, and use a dedicated library for archiving/IO tasks. — server/lib/db.js:11 (Command execution with user-controlled input concatenated into the shell command.) [ev_8085976bc53d73cf]
5. P0: Add a multer/express `limits.fileSize` cap, validate MIME with magic-byte sniffing (file-type), generate server-side filenames, and store the files outside the web root behind authenticated, short-lived signed URLs. — server/routes/upload.js:2 (File upload without MIME or size validation) [ev_ec8116ec7b4de89c]
6. P0: Move uploads to private object storage (S3/GCS/Firebase Storage) and serve them only through authenticated endpoints with per-tenant scoping. — server/routes/upload.js:2 (Uploaded PII written into the public web root) [ev_8f892ec1d4772396]
7. P0: Mount an authentication middleware for the router and add an explicit authorisation check (role + tenant) on the individual handler. — server/routes/billing.js:8 (Unauthenticated POST route `/split`) [ev_63b28fe2c79254d3]

> ⚠️ **SANDBOX_UNAVAILABLE: sandbox disabled (backend=none). Build, typecheck and test execution were skipped, so execution-dependent findings are unverified.**

## Five-factor breakdown

| Factor | Weight | Raw | Weighted | Confidence | Checks (run/skipped) |
|---|---|---|---|---|---|
| Security | 25% | 0.0 | 0.0 | 59% | 6/2 |
| Code Quality | 20% | 82.0 | 16.4 | 59% | 3/1 |
| Functionality | 20% | 81.0 | 16.2 | 56% | 3/1 |
| Testing | 20% | 30.0 | 6.0 | 74% | 2/1 |
| Docs Devops | 15% | 0.0 | 0.0 | 68% | 5/1 |

### Security — 0.0/100

`░░░░░░░░░░░░░░░░░░░░` confidence 59%

Secret scan: high-entropy/structured patterns over all analysed files. security.semgrep could not run (sandbox disabled (backend=none)). 16 findings across secrets, SAST patterns and web/SaaS heuristics. Largest deductions: SEC-COMMAND-INJECTION −35, SEC-DB-URI-WITH-CREDENTIALS −35, SEC-CORS-WILDCARD-CREDENTIALS −15 2 check(s) skipped.

**Skipped checks**

- no lockfile committed, so dependency CVEs cannot be resolved deterministically
- sandbox disabled (backend=none)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| CRITICAL | ◐ STATIC | 0.95 | `server/index.js:14` | Database connection string with an embedded password. |
| CRITICAL | ◐ STATIC | 0.82 | `server/lib/db.js:6` | NoSQL injection sink: `$where` clause built from string concatenation. |
| CRITICAL | ◐ STATIC | 0.82 | `server/lib/db.js:11` | Command execution with user-controlled input concatenated into the shell command. |
| CRITICAL | ◐ STATIC | 0.97 | `server/routes/billing.js:4` | Stripe live secret key committed in source. |
| CRITICAL | ◐ STATIC | 0.80 | `server/routes/billing.js:8` | Unauthenticated POST route `/split` |
| CRITICAL | ◐ STATIC | 0.80 | `server/routes/guests.js:7` | Unauthenticated DELETE route `/:id` |
| CRITICAL | ◐ STATIC | 0.86 | `server/routes/upload.js:2` | File upload without MIME or size validation |
| CRITICAL | ◐ STATIC | 0.85 | `server/routes/upload.js:2` | Uploaded PII written into the public web root |
| CRITICAL | ◐ STATIC | 0.80 | `server/routes/upload.js:10` | Unauthenticated POST route `/guest-id` |
| HIGH | ◐ STATIC | 0.70 | `client/src/NotePanel.tsx:10` | `dangerouslySetInnerHTML` renders non-literal HTML (XSS sink). |
| HIGH | ◐ STATIC | 0.70 | `server/index.js:11` | Wildcard CORS origin combined with credentialed requests. |
| HIGH | ◐ STATIC | 0.90 | `server/routes/billing.js:5` | Hardcoded JWT signing secret. |
| HIGH | ◐ STATIC | 0.72 | `server/routes/guests.js:14` | Tenant/property id taken from client input |
| HIGH | ◐ STATIC | 0.80 | `server/routes/upload.js:2` | Upload route has no authentication guard |
| MEDIUM | ◐ STATIC | 0.80 | `(repository-wide)` | No dependency lockfile committed |
| MEDIUM | ◐ STATIC | 0.70 | `server/index.js:11` | CORS allows every origin. |

**Detail**

<details><summary><code>SEC-DB-URI-WITH-CREDENTIALS</code> — Database connection string with an embedded password. <code>server/index.js:14</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.95** · Source: `heuristic-regex`
- Evidence id: `ev_7ee3968f35195430`

Detected at server/index.js:14. The matched value is redacted in this report and in storage.

```
const MONGO_CONNECTION = "mongodb://admin:Gh0s***REDACTED***@cluster0.mongodb.net/pms?retryWrites=true";
```

**Remediation.** Rotate the database password, use short-lived credentials from a secret manager, and never commit URIs with inline credentials.

</details>

<details><summary><code>SEC-NOSQL-INJECTION</code> — NoSQL injection sink: `$where` clause built from string concatenation. <code>server/lib/db.js:6</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.82** · Source: `heuristic-ast`
- Evidence id: `ev_401d5940eaa447a8`

Pattern matched at server/lib/db.js:6.

```
async function findGuestByName(name) {
  return mongoose.connection.db.collection("guests").find({ $where: "this.name == '" + name + "'" });
}
```

**Remediation.** Use parameterised query objects with validated, typed inputs; never concatenate user input into Mongo operators.

</details>

<details><summary><code>SEC-COMMAND-INJECTION</code> — Command execution with user-controlled input concatenated into the shell command. <code>server/lib/db.js:11</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.82** · Source: `heuristic-ast`
- Evidence id: `ev_8085976bc53d73cf`

Pattern matched at server/lib/db.js:11.

```
function archiveUpload(userPath, cb) {
  exec("tar -czf backup.tgz " + userPath, cb);
}
```

**Remediation.** Avoid the shell entirely: pass an argv list, validate against an allow-list, and use a dedicated library for archiving/IO tasks.

</details>

<details><summary><code>SEC-HARDCODED-SECRET-STRIPE</code> — Stripe live secret key committed in source. <code>server/routes/billing.js:4</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.97** · Source: `heuristic-regex`
- Evidence id: `ev_feccdac0baa42848`

Detected at server/routes/billing.js:4. The matched value is redacted in this report and in storage.

```
const STRIPE_KEY = "sk-live***REDACTED***";
```

**Remediation.** Roll the key immediately, move it to a secrets manager, and add a pre-commit secret scan.

</details>

<details><summary><code>SEC-UNAUTHENTICATED-MUTATION</code> — Unauthenticated POST route `/split` <code>server/routes/billing.js:8</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-ast`
- Evidence id: `ev_63b28fe2c79254d3`

This mutating route (`POST /split`) has no authentication guard in its own body or at file scope, so any caller can mutate data.

```
// Total is trusted from the client body.
router.post("/split", async (req, res) => {
  const { nights, rate, total } = req.body;
  const computed = nights * rate;
```

**Remediation.** Mount an authentication middleware for the router and add an explicit authorisation check (role + tenant) on the individual handler.

</details>

<details><summary><code>SEC-UNAUTHENTICATED-MUTATION</code> — Unauthenticated DELETE route `/:id` <code>server/routes/guests.js:7</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-ast`
- Evidence id: `ev_d4ca5bca5cf9b364`

This mutating route (`DELETE /:id`) has no authentication guard in its own body or at file scope, so any caller can mutate data.

```
// No auth middleware: anyone can delete a guest record for any property.
router.delete("/:id", async (req, res) => {
  await Guest.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
```

**Remediation.** Mount an authentication middleware for the router and add an explicit authorisation check (role + tenant) on the individual handler.

</details>

<details><summary><code>SEC-UPLOAD-NO-VALIDATION</code> — File upload without MIME or size validation <code>server/routes/upload.js:2</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.86** · Source: `heuristic-ast`
- Evidence id: `ev_ec8116ec7b4de89c`

Upload handler accepts files with no MIME/magic-byte whitelist and no size cap. Guest ID documents are PII: unvalidated uploads enable stored XSS, disk exhaustion and malware hosting.

```
const express = require("express");
const multer = require("multer");
const path = require("path");
```

**Remediation.** Add a multer/express `limits.fileSize` cap, validate MIME with magic-byte sniffing (file-type), generate server-side filenames, and store the files outside the web root behind authenticated, short-lived signed URLs.

</details>

<details><summary><code>SEC-UPLOAD-PUBLIC-STORAGE</code> — Uploaded PII written into the public web root <code>server/routes/upload.js:2</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-ast`
- Evidence id: `ev_8f892ec1d4772396`

Uploads are written under a publicly served directory, so any guessed URL exposes guest identity documents without authentication.

```
const express = require("express");
const multer = require("multer");
const path = require("path");
```

**Remediation.** Move uploads to private object storage (S3/GCS/Firebase Storage) and serve them only through authenticated endpoints with per-tenant scoping.

</details>

<details><summary><code>SEC-UNAUTHENTICATED-MUTATION</code> — Unauthenticated POST route `/guest-id` <code>server/routes/upload.js:10</code></summary>

- Severity: **CRITICAL** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-ast`
- Evidence id: `ev_212bd501f2be2f9a`

This mutating route (`POST /guest-id`) has no authentication guard in its own body or at file scope, so any caller can mutate data.

```
// Guest ID documents (Aadhaar / passport) uploaded with no MIME check, no size cap,
// and stored inside the public web root.
router.post("/guest-id", upload.single("document"), (req, res) => {
  res.json({ path: `/uploads/${req.file.filename}` });
});
```

**Remediation.** Mount an authentication middleware for the router and add an explicit authorisation check (role + tenant) on the individual handler.

</details>

<details><summary><code>SEC-DANGEROUS_INNERHTML</code> — `dangerouslySetInnerHTML` renders non-literal HTML (XSS sink). <code>client/src/NotePanel.tsx:10</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_96364cd2c0509e43`

Pattern matched at client/src/NotePanel.tsx:10.

```
// eslint-disable-next-line react/no-danger
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
```

**Remediation.** Sanitise with DOMPurify before rendering, or render text instead of HTML.

</details>

<details><summary><code>SEC-CORS-WILDCARD-CREDENTIALS</code> — Wildcard CORS origin combined with credentialed requests. <code>server/index.js:11</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_9a48ef7b542e99ab`

Pattern matched at server/index.js:11.

```
// Wide-open CORS with credentials enabled.
app.use(cors({ origin: "*", credentials: true }));
app.use(express.json());
```

**Remediation.** Replace the wildcard with an explicit allow-list of origins and keep credentials scoped to trusted front-end hosts.

</details>

<details><summary><code>SEC-HARDCODED-JWT-SECRET</code> — Hardcoded JWT signing secret. <code>server/routes/billing.js:5</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.90** · Source: `heuristic-regex`
- Evidence id: `ev_94530b3bde4513e6`

Detected at server/routes/billing.js:5. The matched value is redacted in this report and in storage.

```
const JWT_SECRET = "supe***REDACTED***";
```

**Remediation.** Generate a high-entropy secret per environment and load it from configuration; rotate it so forged tokens become invalid.

</details>

<details><summary><code>SEC-TENANT-ID-FROM-CLIENT</code> — Tenant/property id taken from client input <code>server/routes/guests.js:14</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.72** · Source: `heuristic-ast`
- Evidence id: `ev_554f4cd50b4c7dc5`

The property/tenant scope is read from the request instead of the authenticated session, so one property can read another property's records by swapping an id.

```
router.get("/", async (req, res) => {
  const guests = await Guest.find({ propertyId: req.query.propertyId });
  res.json(guests);
```

**Remediation.** Derive the tenant id from the verified session/JWT claim, and assert the record's tenant matches it in a single shared repository helper.

</details>

<details><summary><code>SEC-UPLOAD-NO-AUTH</code> — Upload route has no authentication guard <code>server/routes/upload.js:2</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-ast`
- Evidence id: `ev_a2076cfc0492497f`

Anyone reachable can POST a document to this endpoint.

```
const express = require("express");
const multer = require("multer");
const path = require("path");
```

**Remediation.** Require an authenticated session plus a per-property role check.

</details>

<details><summary><code>SEC-NO-LOCKFILE</code> — No dependency lockfile committed <code>(repository-wide)</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.80** · Source: `heuristic-fs`
- Evidence id: `ev_64ffb8cb38c9efb8`

Without a lockfile, dependency trees are not reproducible and cannot be audited for known CVEs.

**Remediation.** Commit package-lock.json / pnpm-lock.yaml / poetry.lock / uv.lock.

</details>

<details><summary><code>SEC-CORS-WILDCARD</code> — CORS allows every origin. <code>server/index.js:11</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_7ded62949ffbe9c4`

Pattern matched at server/index.js:11.

```
// Wide-open CORS with credentials enabled.
app.use(cors({ origin: "*", credentials: true }));
app.use(express.json());
```

**Remediation.** Restrict CORS to known front-end origins.

</details>

### Code Quality — 82.0/100

`████████████████░░░░` confidence 59%

Typecheck/lint skipped: dependencies are not installed. 138 LOC across 12 analysed files; 2 quality findings. Largest deductions: QUALITY-TS-NOT-STRICT −15, QUALITY-SWALLOWED-ERROR −6 Credits: modular top-level structure +3 1 check(s) skipped.

**Skipped checks**

- no typechecker/linter runnable (dependencies not installed)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| HIGH | ◐ STATIC | 0.90 | `client/tsconfig.json:5` | TypeScript strictness disabled |
| MEDIUM | ◐ STATIC | 0.85 | `server/index.js:19` | Error swallowed without handling |

**Detail**

<details><summary><code>QUALITY-TS-NOT-STRICT</code> — TypeScript strictness disabled <code>client/tsconfig.json:5</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.90** · Source: `heuristic-ast`
- Evidence id: `ev_699b243924bc9b02`

`strict`/`noImplicitAny` is turned off, so type errors are unenforced.

```
"jsx": "react-jsx",
    "strict": false,
    "noImplicitAny": false,
```

**Remediation.** Enable `"strict": true` and fix the surfaced errors incrementally with `// @ts-expect-error` markers.

</details>

<details><summary><code>QUALITY-SWALLOWED-ERROR</code> — Error swallowed without handling <code>server/index.js:19</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-ast`
- Evidence id: `ev_7f7800dced9aa526`

An empty/silent catch block hides failures, including database and network errors.

```
.then(() => console.log("connected"))
  .catch((e) => {});
```

**Remediation.** Log with context and either recover deliberately or re-raise a typed error.

</details>

### Functionality — 81.0/100

`████████████████░░░░` confidence 56%

Build verification skipped — reported as unverified, not as a build failure. 0 test runner(s), 1 entry point(s) resolved. Largest deductions: FUNC-EMPTY-BRANCH −6 Credits: environment variables fully documented +3, routers mounted in an entry point +2 1 check(s) skipped.

**Skipped checks**

- no production build command is executable (missing node_modules / build script or Python package root)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| MEDIUM | ◐ STATIC | 0.70 | `server/index.js:19` | Empty branch / stub return |

**Detail**

<details><summary><code>FUNC-EMPTY-BRANCH</code> — Empty branch / stub return <code>server/index.js:19</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.70** · Source: `heuristic-ast`
- Evidence id: `ev_91fde9a1438b7b2e`

An empty catch or body-less arrow stub drops work silently in production.

```
.then(() => console.log("connected"))
  .catch((e) => {});
```

**Remediation.** Handle the branch explicitly and cover it with a test.

</details>

### Testing — 30.0/100

`██████░░░░░░░░░░░░░░` confidence 74%

1 testing/reliability finding(s); 1 check(s) skipped. Largest deductions: TEST-NO-TESTS −15 Score capped by rule NO_TESTS_PRESENT. 1 check(s) skipped.

**Skipped checks**

- no tests to execute

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| HIGH | ◐ STATIC | 0.95 | `(repository-wide)` | No automated tests in the repository |

**Detail**

<details><summary><code>TEST-NO-TESTS</code> — No automated tests in the repository <code>(repository-wide)</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.95** · Source: `heuristic-fs`
- Evidence id: `ev_ba4e44c0725b5cdc`

No unit, integration or end-to-end test files were discovered. Every regression in this repository reaches production undetected, so the testing score is capped at 30 regardless of other signals.

**Remediation.** Add a test runner (vitest/pytest), cover the highest-risk workflows first (auth, uploads, billing), and run them in CI on every pull request.

</details>

### Docs Devops — 0.0/100

`░░░░░░░░░░░░░░░░░░░░` confidence 68%

0 CI file(s), 0 container file(s), 0 lockfile(s). Largest deductions: DEVOPS-NO-CI −15, DEVOPS-NO-GITIGNORE −15, DEVOPS-NO-LOCKFILE −15 Credits: 2 environment keys documented +3 1 check(s) skipped.

**Skipped checks**

- no Dockerfile (deployment may be platform-managed)

| Severity | Provenance | Conf | Location | Finding |
|---|---|---|---|---|
| HIGH | ◐ STATIC | 0.95 | `(repository-wide)` | No .gitignore |
| HIGH | ◐ STATIC | 0.92 | `(repository-wide)` | No dependency lockfile |
| HIGH | ◐ STATIC | 0.90 | `(repository-wide)` | No continuous-integration pipeline |
| MEDIUM | ◐ STATIC | 0.90 | `README.md` | README is only 10 words |
| MEDIUM | ◐ STATIC | 0.85 | `README.md` | README has no install section |
| MEDIUM | ◐ STATIC | 0.85 | `README.md` | README has no run section |
| MEDIUM | ◐ STATIC | 0.85 | `README.md` | README has no env section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no overview section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no prerequisites section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no tests section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no architecture section |
| LOW | ◐ STATIC | 0.85 | `README.md` | README has no deploy section |

**Detail**

<details><summary><code>DEVOPS-NO-GITIGNORE</code> — No .gitignore <code>(repository-wide)</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.95** · Source: `heuristic-fs`
- Evidence id: `ev_e5436be7f954b27d`

Without a .gitignore, secrets, dependencies and build output get committed.

**Remediation.** Add a .gitignore covering .env*, node_modules/, dist/, build/, __pycache__/, coverage/.

</details>

<details><summary><code>DEVOPS-NO-LOCKFILE</code> — No dependency lockfile <code>(repository-wide)</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.92** · Source: `heuristic-fs`
- Evidence id: `ev_721564dec90730aa`

Builds are not reproducible: two installs can resolve different transitive versions, and dependency CVEs cannot be audited deterministically.

**Remediation.** Commit package-lock.json (or pnpm-lock.yaml / poetry.lock / uv.lock) and use `npm ci` in CI.

</details>

<details><summary><code>DEVOPS-NO-CI</code> — No continuous-integration pipeline <code>(repository-wide)</code></summary>

- Severity: **HIGH** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.90** · Source: `heuristic-fs`
- Evidence id: `ev_ba71d25c9a4323f5`

Nothing runs tests, typechecks or builds automatically, so regressions merge freely.

**Remediation.** Add a GitHub Actions workflow running install → typecheck → build → test on every PR.

</details>

<details><summary><code>DOCS-README-THIN</code> — README is only 10 words <code>README.md</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.90** · Source: `heuristic-text`
- Evidence id: `ev_9204a161ae0d484c`

The README lacks enough detail to set up or operate the project.

**Remediation.** Expand the README with setup, environment, run and test instructions.

</details>

<details><summary><code>DOCS-README-MISSING-INSTALL</code> — README has no install section <code>README.md</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_e7b8a4b4d2d526e4`

Documentation does not cover `install`.

**Remediation.** Add a `install` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-RUN</code> — README has no run section <code>README.md</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_003b591d0bfaabdb`

Documentation does not cover `run`.

**Remediation.** Add a `run` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-ENV</code> — README has no env section <code>README.md</code></summary>

- Severity: **MEDIUM** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_68ec3c90bd596288`

Documentation does not cover `env`.

**Remediation.** Add a `env` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-OVERVIEW</code> — README has no overview section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_790b033447933c9c`

Documentation does not cover `overview`.

**Remediation.** Add a `overview` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-PREREQUISITES</code> — README has no prerequisites section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_eabce24481aeaec5`

Documentation does not cover `prerequisites`.

**Remediation.** Add a `prerequisites` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-TESTS</code> — README has no tests section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_c4c02acfe5a81988`

Documentation does not cover `tests`.

**Remediation.** Add a `tests` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-ARCHITECTURE</code> — README has no architecture section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_cf8c08ac7c9874eb`

Documentation does not cover `architecture`.

**Remediation.** Add a `architecture` section to `README.md`.

</details>

<details><summary><code>DOCS-README-MISSING-DEPLOY</code> — README has no deploy section <code>README.md</code></summary>

- Severity: **LOW** · Provenance: **STATIC_OBSERVATION** · Confidence: **0.85** · Source: `heuristic-text`
- Evidence id: `ev_644e03f7e7ae0559`

Documentation does not cover `deploy`.

**Remediation.** Add a `deploy` section to `README.md`.

</details>

## Discovery manifest

- Files analysed: **12** / 12 · LOC **138**
- Primary language: **JavaScript**
- Stacks: Express, Mongoose, Multer, CORS middleware, TypeScript
- Databases/ORMs: Mongoose
- Entry points: `server/index.js`
- Route files: 4 (9 routes)
- Test files: 0 · runners: none
- Lockfiles: none
- CI: none
- Containers: none
- Upload handlers: `server/routes/upload.js`

## Evidence ledger

| Severity | Count |
|---|---|
| CRITICAL | 9 |
| HIGH | 10 |
| MEDIUM | 8 |
| LOW | 5 |
| INFO | 0 |

| Provenance tier | Findings | Checks |
|---|---|---|
| VERIFIED_FACT | 0 | 0 |
| STATIC_OBSERVATION | 32 | 19 |
| AI_INTERPRETATION | 0 | 0 |

Findings by provenance tier:

| Provenance | Findings |
|---|---|
| ✅ VERIFIED | 0 |
| ◐ STATIC | 32 |
| ◇ AI | 0 |

## Method & limits

- Every finding carries a provenance tier: ✅ `VERIFIED_FACT` (executed and observed), ◐ `STATIC_OBSERVATION` (deterministic analyser), ◇ `AI_INTERPRETATION` (model judgement).
- Secrets are redacted at construction time: only the first 4 characters of any matched credential are retained, and the value is never written to disk in clear text.
- The audited repository was copied into an isolated temporary workspace; no file inside the original repository was modified.
- Scores are clamped to 0–100 and a confirmed critical security finding caps the composite at 59/100 regardless of every other factor.

**Warnings**

- SANDBOX_UNAVAILABLE: sandbox disabled (backend=none). Build, typecheck and test execution were skipped, so execution-dependent findings are unverified.

---

_Generated by RepoScore v2.0 (Bridge Edition) · audit `4a8390ca8e2c4bb7` · 32 findings · deterministic offline mode: True_

> **Next step:** `next_build_prompt.md` in this folder is a copy-paste-ready build instruction for a coding agent, generated from this report's evidence. Re-create it any time with `reposcore prompt 4a8390ca8e2c4bb7`.
