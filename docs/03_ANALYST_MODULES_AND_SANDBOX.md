# 03 — Analyst Modules, Sandbox Profiles & LLM Grounding

## 1. Polyglot Discovery Matrix (`ingestion/discovery.py`)

The Discovery engine inspects the workspace root and nested packages (supporting monorepos like `/client` + `/server` or `/frontend` + `/backend`) to build a `DiscoveryManifest`:

| Stack Signal | Detection Files | Detected Capabilities |
|---|---|---|
| **Vite / React / TS** | `package.json`, `vite.config.*`, `tsconfig.json` | Frontend SPA, TS strictness, Tailwind, router, API client files |
| **Node.js Backend** | `package.json` (`express`, `fastify`, `nestjs`, `mongoose`, `firebase-admin`) | REST routes, middleware, auth guards, upload handlers (`multer`, `busboy`) |
| **Python Backend** | `pyproject.toml`, `requirements.txt`, `manage.py`, `main.py` | FastAPI/Flask/Django, Pydantic, SQLAlchemy, pytest |
| **Database & Storage** | `prisma/schema.prisma`, `firebase.json`, `firestore.rules`, `*.sql`, Mongoose models | Schema structure, security rules, migration presence |
| **DevOps & CI** | `Dockerfile`, `docker-compose.yml`, `.github/workflows/*`, `vercel.json`, `render.yaml` | Deployment readiness, container hardening |

---

## 2. Five Specialized Analyst Modules

All analysts inherit from `BaseAnalyst` and implement `async def analyze(self, ctx: AuditContext) -> FactorResult`.

### A. `SecurityAnalyst` (`analysts/security.py`)
1. **Secret Scanner (Deterministic):** High-entropy + structured regex patterns (AWS keys, OpenAI/Anthropic/Google keys, MongoDB URI with password, JWT hardcoded secrets, Firebase private keys, `.env` files accidentally committed to git).
2. **SAST Tools (Sandbox or Local CLI if available):**
   - Run `semgrep --config auto --json` (if present in sandbox) or built-in AST/regex security rulebook for JS/TS and Python.
   - Run `bandit -r` on Python repos.
   - Run `npm audit --json` / `pip-audit` (offline lockfile check where supported).
3. **Web/SaaS Security Heuristics (Crucial for Apps like Aagomon):**
   - Wildcard CORS (`origin: "*"` combined with `credentials: true`).
   - File upload handlers without explicit MIME whitelist & file size limit.
   - Express/FastAPI routes performing mutations (`POST`/`PUT`/`DELETE`) lacking auth/session middleware.
   - Missing security headers (`helmet`, CSP) or `dangerouslySetInnerHTML` / unsanitized `innerHTML`.
   - Firestore/Firebase rules set to `allow read, write: if true;`.

### B. `CodeQualityAnalyst` (`analysts/code_quality.py`)
1. **Static Type Verification (Sandbox):** `npx tsc --noEmit` (TS) or `mypy`/`ruff` (Python).
2. **Hotspot Detection (Deterministic):** Flag god-files (`> 500 LOC`), deeply nested functions, duplicated utility logic, excessive `any` usage in TypeScript (`> 5%` of typed symbols), and console debug clutter (`console.log` in production src).
3. **Architectural Mapping:** Extract top-level folder boundaries, detect UI-coupled DB calls or circular import chains.

### C. `FunctionalityAnalyst` (`analysts/functionality.py`)
1. **Production Build Verification (Sandbox):** Execute `npm run build` / `vite build` or Python package import smoke check. Capture exact exit code and compiler errors as `VERIFIED_FACT`.
2. **Environment Parity Check:** Cross-reference every `process.env.X`, `import.meta.env.VITE_X`, and `os.getenv("X")` in source code against `.env.example`. Flag undocumented required variables.
3. **Completeness & Stub Scan:** Detect unfinished stubs (`TODO`, `FIXME`, `NotImplementedError`, empty catch blocks `catch (e) {}`, placeholder mock arrays left in production routes).

### D. `TestingAnalyst` (`analysts/testing.py`)
1. **Test Discovery:** Locate `*.test.*`, `*.spec.*`, `tests/test_*.py`, `playwright.config.*`, `vitest.config.*`, `jest.config.*`.
2. **Sandbox Execution:** Run `pytest`, `npx vitest run`, or `npm test -- --watchAll=false` inside the isolated Docker container (`network_mode="none"`).
3. **Reliability Signals:** Parse pass/fail/skip counts, detect unhandled promise rejections, check API error boundary coverage.

### E. `DocsDevOpsAnalyst` (`analysts/docs_devops.py`)
1. **README Audit:** Check presence of project overview, prerequisites, local run instructions, environment setup, and architecture notes.
2. **Reproducibility & Deployment Hygiene:** Verify lockfile existence, `.gitignore` coverage (must ignore `.env`, `node_modules`, build artifacts), Dockerfile non-root user & pinned base tags, and CI workflow presence.

---

## 3. Hardened Sandbox Image (`docker/Dockerfile.sandbox-polyglot`)

Build a single lightweight polyglot image so audits execute consistently without pulling multiple huge images:
- Base: `python:3.11-slim` + Node.js 20 LTS (`node`, `npm`, `npx`)
- Installed tools: `git`, `ripgrep`, `semgrep` (optional/lightweight), `bandit`, `ruff`, `pytest`
- Non-root user: `sandboxuser` (UID 1000)
- Working directory: `/workspace` (mounted read-only for static scans, or copied into ephemeral container `/tmp/work` for builds/tests so host files remain untouched)

---

## 4. Grounded LLM Synthesizer Contract (`llm/synthesizer.py`)

When `offline_mode=False` and an LLM endpoint is configured (`REPOSCORE_LLM_BASE_URL`, `REPOSCORE_LLM_API_KEY`, `REPOSCORE_LLM_MODEL`):
- **Input to LLM:** Strictly the serialized `DiscoveryManifest`, aggregated `FactorResult` scores, and top 40 prioritized `EvidenceItem` objects (with redacted snippets).
- **Strict Grounding Prompt Rule:** The LLM is forbidden from inventing new file paths, line numbers, or tool execution results. Every recommendation in `top_priorities` MUST reference an existing `EvidenceItem.id` or clearly carry `provenance="AI_INTERPRETATION"`.
- **Fallback:** If the LLM call times out, errors, or returns invalid JSON, log a warning and automatically fall back to the deterministic template synthesizer so the audit NEVER fails due to an LLM hiccup.
