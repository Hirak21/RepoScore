# 04 — Aagomon End-to-End Validation Benchmark

## 1. Purpose
The primary immediate goal of **RepoScore v2.0 (Bridge Edition)** is to audit **Aagomon** (multi-tenant hospitality operations & Property Management System) end-to-end as a real-world production-readiness stress test before commercial rollout.

## 2. Aagomon Architectural Profile (Target Characteristics)
RepoScore must cleanly handle these real-world patterns found in Aagomon and similar modern hospitality SaaS stacks:
- **Frontend:** Vite + React + TypeScript + Tailwind CSS (room status boards, real-time dashboards, mobile-first workflows).
- **Backend / Services:** API-driven workflows (Node.js / Express / Firebase / MongoDB / integrated REST APIs such as Invento POS menu & billing integration).
- **High-Risk Hospitality Domain Workflows:**
  1. **Multi-Adult Guest ID Check-In Uploads:** Sensitive PII documents (Aadhaar/ID images). RepoScore's `SecurityAnalyst` MUST specifically inspect upload routes/storage rules for MIME validation, file size limits, auth protection, and private storage access (no public bucket exposure).
  2. **Multi-Tenant Property Isolation:** Queries and API routes MUST scope records by property/tenant ID so one guest house cannot read or mutate another property's rooms, bookings, or invoices.
  3. **Split-Payment Billing & Kitchen Order Workflows:** Inspect billing calculation code for client-trusted totals (price/total must be verified server-side), floating-point precision risks, empty error catches, and idempotency/state transition gaps.
  4. **Environment & Secret Hygiene:** Verify Firebase keys, DB URIs, POS API tokens, and admin credentials are strictly loaded via environment variables and excluded from git history.

## 3. End-to-End Acceptance Runbook

Once the Arena agent finishes building RepoScore, run these exact validation commands against Aagomon:

### Step 1: Offline Deterministic Audit (Zero LLM Cost)
```bash
reposcore audit /path/to/aagomon --offline --out ./reports/aagomon-offline
```
**Acceptance Criteria:**
- Completes cleanly without modifying a single file inside `/path/to/aagomon`.
- Correctly detects Vite/React/TypeScript frontend + backend/database integrations in `DiscoveryManifest`.
- Runs `tsc --noEmit` and `vite build` inside the isolated Docker sandbox (or cleanly reports `SKIPPED_NO_DOCKER` with lowered confidence if Docker is off).
- Produces `audit_report.json` and `audit_report.md` with exact file paths, line numbers, and zero hallucinated findings.
- Surfaces any missing `.env.example` keys, exposed secrets, unprotected upload/mutation routes, or missing test coverage.

### Step 2: Full LLM-Synthesized Audit (Frontier / Local Ollama Model)
```bash
reposcore audit /path/to/aagomon --out ./reports/aagomon-full
```
**Acceptance Criteria:**
- Generates an executive production-readiness verdict and ordered P0/P1/P2 remediation roadmap grounded strictly in verified & static evidence IDs.

### Step 3: Live Dashboard & SSE Verification
```bash
reposcore serve --host 127.0.0.1 --port 8787
```
**Acceptance Criteria:**
- Open `http://127.0.0.1:8787`, submit `/path/to/aagomon`, watch real-time SSE stage events stream into the dark brutalist UI, inspect the 5-factor breakdown and Critical Alert banner (if triggered), and export the Markdown report in one click.
