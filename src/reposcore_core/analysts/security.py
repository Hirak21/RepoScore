"""SecurityAnalyst — secret scanning, SAST and web/SaaS security heuristics."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..ingestion.source_index import Match
from ..sandbox.profiles import sast_profiles
from ..sandbox.runner import SandboxStatus
from ..schemas.evidence import ToolRunStatus
from ..schemas.evidence import Severity
from .base import AuditContext, BaseAnalyst, FactorDraft, SandboxCheckOutcome, is_placeholder, is_test_file

# --------------------------------------------------------------- secret rules
# (rule_id, severity, pattern, description, remediation, confidence)
SECRET_RULES: tuple[tuple[str, Severity, re.Pattern[str], str, str, float], ...] = (
    (
        "SEC-HARDCODED-SECRET-OPENAI",
        "CRITICAL",
        re.compile(r"\b(sk-(?:proj-)?(?!live-|test-)[A-Za-z0-9]{20,})"),
        "Live OpenAI-style API key committed in source.",
        "Revoke the key in the provider dashboard, purge it from git history (git-filter-repo / BFG) "
        "and load it from the environment at runtime.",
        0.95,
    ),
    (
        "SEC-HARDCODED-SECRET-STRIPE",
        "CRITICAL",
        re.compile(r"\b((?:sk|rk)[-_]live[-_][A-Za-z0-9]{16,})"),
        "Stripe live secret key committed in source.",
        "Roll the key immediately, move it to a secrets manager, and add a pre-commit secret scan.",
        0.97,
    ),
    (
        "SEC-HARDCODED-SECRET-AWS",
        "CRITICAL",
        re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b"),
        "AWS access key id committed in source.",
        "Deactivate the key pair, audit CloudTrail for use, and adopt OIDC/role-based credentials.",
        0.95,
    ),
    (
        "SEC-HARDCODED-SECRET-GITHUB",
        "CRITICAL",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,})\b"),
        "GitHub personal access token committed in source.",
        "Revoke the token, rotate, and store it as an Actions secret instead.",
        0.95,
    ),
    (
        "SEC-HARDCODED-SECRET-SLACK",
        "CRITICAL",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{12,})\b"),
        "Slack token committed in source.",
        "Revoke the token in the Slack admin console and move it to a secret store.",
        0.92,
    ),
    (
        "SEC-HARDCODED-SECRET-GOOGLE",
        "HIGH",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        "Google API key committed in source.",
        "Restrict and rotate the key, and load it from configuration at runtime.",
        0.9,
    ),
    (
        "SEC-DB-URI-WITH-CREDENTIALS",
        "CRITICAL",
        re.compile(
            r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql)://[^\s:@/\"']+:[^\s@/\"']{4,}@[^\s\"']+)"
        ),
        "Database connection string with an embedded password.",
        "Rotate the database password, use short-lived credentials from a secret manager, and never "
        "commit URIs with inline credentials.",
        0.95,
    ),
    (
        "SEC-FIREBASE-SERVICE-ACCOUNT",
        "CRITICAL",
        re.compile(r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,400}?\"private_key\""),
        "Firebase/Google service-account JSON (admin credentials) committed.",
        "Delete the service-account key in GCP IAM, rotate it, and inject credentials via the "
        "platform secret mechanism (never as a repo file).",
        0.97,
    ),
    (
        "SEC-PRIVATE-KEY-BLOCK",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
        "Private key material committed in the repository.",
        "Treat the key as compromised, regenerate the pair, and store the private half outside the repo.",
        0.97,
    ),
    (
        "SEC-HARDCODED-JWT-SECRET",
        "HIGH",
        re.compile(
            r"(?i)\b(?:jwt[_-]?secret|jwtSecret|JWT_SECRET|token[_-]?secret)\s*[:=]\s*[\"']([^\"']{8,})[\"']"
        ),
        "Hardcoded JWT signing secret.",
        "Generate a high-entropy secret per environment and load it from configuration; rotate it so "
        "forged tokens become invalid.",
        0.9,
    ),
    (
        "SEC-HARDCODED-PASSWORD",
        "HIGH",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|admin[_-]?password)\s*[:=]\s*[\"']([^\"']{6,})[\"']"
        ),
        "Hardcoded password in source.",
        "Remove the literal, rotate the credential, and require environment/secret-manager injection.",
        0.85,
    ),
    (
        "SEC-COMMITTED-ENV-FILE",
        "CRITICAL",
        re.compile(r"^\s*[A-Z0-9_]{3,}\s*=\s*[^\s#]{8,}\s*$"),
        "A live `.env` file appears to be committed with real values.",
        "Delete the file from the repository, add `.env` to .gitignore, rotate every value it held, "
        "and commit only `.env.example`.",
        0.9,
    ),
    (
        "SEC-HARDCODED-FIREBASE-CONFIG",
        "HIGH",
        re.compile(r"apiKey\s*:\s*[\"'](AIza[0-9A-Za-z_\-]{20,})[\"']"),
        "Firebase web config with a hardcoded API key.",
        "Move the Firebase config into environment variables (VITE_FIREBASE_*) and restrict key usage "
        "by HTTP referrer / API scope.",
        0.85,
    ),
    (
        "SEC-AUTH-TOKEN-LITERAL",
        "MEDIUM",
        re.compile(r"(?i)\b(?:auth|api|access|secret)[_-]?token\s*[:=]\s*[\"']([A-Za-z0-9_\-]{20,})[\"']"),
        "Auth/API token literal detected in source.",
        "Rotate the token, load it from the environment, and add a secret-scanning pre-commit hook.",
        0.8,
    ),
)

# ------------------------------------------------------------ code-level SAST
SAST_RULES: tuple[tuple[str, Severity, re.Pattern[str], str, str], ...] = (
    (
        "SEC-NOSQL-INJECTION",
        "CRITICAL",
        re.compile(r"\$where\s*:\s*[\"'`][^\"'`]*[\"'`]\s*\+|\.find\s*\(\s*\{\s*\$where"),
        "NoSQL injection sink: `$where` clause built from string concatenation.",
        "Use parameterised query objects with validated, typed inputs; never concatenate user input "
        "into Mongo operators.",
    ),
    (
        "SEC-NOSQL-INJECTION-OBJECT",
        "HIGH",
        re.compile(r"\.(?:find|findOne|updateOne|deleteOne)\s*\(\s*req\.(?:body|query)\b"),
        "Request body/query passed straight into a Mongo query.",
        "Whitelist allowed filter keys and coerce types (string ids) before querying.",
    ),
    (
        "SEC-SQL-INJECTION",
        "CRITICAL",
        re.compile(
            r"(?:execute|query|raw)\s*\(\s*(?:f?[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*(?:\+|%|\.format)|\+)"
        ),
        "SQL string interpolation feeding a query executor.",
        "Switch to parameterised queries / an ORM query builder with bound parameters.",
    ),
    (
        "SEC-COMMAND-INJECTION",
        "CRITICAL",
        re.compile(
            r"\b(?:exec|execSync|spawn|spawnSync|system|popen|subprocess\.(?:run|call|Popen))\s*\(\s*[^)]*?\+\s*(?:req\.|user|input|params|query|body)"
        ),
        "Command execution with user-controlled input concatenated into the shell command.",
        "Avoid the shell entirely: pass an argv list, validate against an allow-list, and use a "
        "dedicated library for archiving/IO tasks.",
    ),
    (
        "SEC-DYNAMIC-EVAL",
        "HIGH",
        re.compile(r"\b(?:eval|new Function)\s*\(\s*(?:req\.|user|input|params|query|body|window\.location)"),
        "Dynamic code evaluation of untrusted input.",
        "Remove eval/new Function; use a safe parser (JSON.parse) or an explicit dispatch table.",
    ),
    (
        "SEC-DANGEROUS_INNERHTML",
        "HIGH",
        re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?![\s]*['\"`])"),
        "`dangerouslySetInnerHTML` renders non-literal HTML (XSS sink).",
        "Sanitise with DOMPurify before rendering, or render text instead of HTML.",
    ),
    (
        "SEC-INNERHTML-ASSIGNMENT",
        "HIGH",
        re.compile(r"\.innerHTML\s*=\s*(?![\s]*['\"`])|document\.write\s*\("),
        "`innerHTML` assignment from a non-literal value (XSS sink).",
        "Use textContent or a sanitising renderer; enforce a Content-Security-Policy.",
    ),
    (
        "SEC-PATH-TRAVERSAL-UPLOAD",
        "HIGH",
        re.compile(r"(?:originalname|originalName|filename|file\.name)[^;\n]{0,80}(?:path\.join|/uploads|\.\./)"),
        "Upload handler derives a stored path from the client-supplied filename.",
        "Generate a server-side filename (UUID), validate the resolved path stays inside the upload "
        "root, and never trust `originalname`.",
    ),
    (
        "SEC-WEAK-HASH",
        "MEDIUM",
        re.compile(r"\b(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]"),
        "Weak hash algorithm used (MD5/SHA-1).",
        "Use bcrypt/argon2 for passwords and SHA-256+ for integrity checks.",
    ),
    (
        "SEC-TLS-VERIFY-DISABLED",
        "HIGH",
        re.compile(r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        "TLS certificate verification disabled.",
        "Remove the override; trust the platform CA bundle and pin certificates if required.",
    ),
    (
        "SEC-DEBUG-MODE-PROD",
        "MEDIUM",
        re.compile(r"\bDEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True"),
        "Framework debug mode enabled (stack traces / interactive debugger exposed).",
        "Drive debug mode from the environment and force it off in production settings.",
    ),
    (
        "SEC-CORS-WILDCARD-CREDENTIALS",
        "HIGH",
        re.compile(
            r"origin\s*:\s*(?:['\"]\*['\"]|true)\s*,[^}\n]{0,80}credentials\s*:\s*true|"
            r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*['\"]"
        ),
        "Wildcard CORS origin combined with credentialed requests.",
        "Replace the wildcard with an explicit allow-list of origins and keep credentials scoped to "
        "trusted front-end hosts.",
    ),
    (
        "SEC-CORS-WILDCARD",
        "MEDIUM",
        re.compile(r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*['\"]|origin\s*:\s*['\"]\*['\"]"),
        "CORS allows every origin.",
        "Restrict CORS to known front-end origins.",
    ),
    (
        "SEC-FIRESTORE-OPEN-RULES",
        "CRITICAL",
        re.compile(r"allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true\s*;"),
        "Firestore/Storage security rules allow unauthenticated access.",
        "Scope rules by `request.auth` and tenant/property id; deny by default and add emulator tests.",
    ),
)

# Auth / authorisation heuristics ------------------------------------------------
MUTATION_ROUTE = re.compile(
    r"\b(?:app|router|server)\.(post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]([\s\S]{0,400}?)\)\s*;",
    re.IGNORECASE,
)
ROUTE_AUTH = re.compile(
    r"(requireAuth|require_auth|isAuthenticated|authenticate|verifyToken|verify_token|verifyIdToken|"
    r"jwt_required|loginRequired|login_required|ensureLoggedIn|authMiddleware|auth_middleware|"
    r"Depends\(\s*(?:get_current_user|require_token|verify_token|auth)|@PreAuthorize|passport\.authenticate|"
    r"router\.use\s*\(\s*[a-zA-Z_]*[Aa]uth)",
    re.IGNORECASE,
)
PUBLIC_BY_DESIGN = re.compile(r"(login|signup|register|health|ping|public|webhook|/auth/)", re.IGNORECASE)

MULTI_TENANT = re.compile(r"(propertyId|property_id|tenantId|tenant_id|orgId|org_id|branchId|branch_id)")
TENANT_FROM_CLIENT = re.compile(
    r"(req\.query\.(?:propertyId|property_id|tenantId|tenant_id|orgId)|req\.body\.(?:propertyId|property_id|tenantId))"
)

UPLOAD_VALIDATION_LIMITS = re.compile(
    r"(limits\s*:\s*\{|fileSize|file_size|maxFileSize|max_size|MAX_FILE_SIZE|mimetype|mimeType|"
    r"MIME|allowedTypes|allowed_types|ALLOWED_EXT|content_type|magic|file-type|fileTypeFromBuffer)"
)

SERVER_TRUSTED_TOTAL = re.compile(
    r"(req\.body\.(?:total|amount|price|grandTotal)[^\n]{0,120})|(?:\bcharged\s*:\s*(?:total|req\.body))",
    re.IGNORECASE,
)
SECURITY_HEADERS = re.compile(r"(helmet\(|Content-Security-Policy|X-Frame-Options|Strict-Transport-Security)")
RATE_LIMIT = re.compile(r"(rateLimit|rate_limit|slowDown|express-rate-limit|limiter)")


_JS_COMMENT = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
_PY_COMMENT = re.compile(r"#[^\n]*")
_STRING_LITERAL = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")


def _strip_comments(text: str) -> str:
    """Remove JS/Python comments so documentation prose can never satisfy a code check."""
    return _PY_COMMENT.sub(" ", _JS_COMMENT.sub(" ", text))


def _strip_comments_and_literals(text: str) -> str:
    """Comments *and* string literals removed — used where prose mentions the control name."""
    return _STRING_LITERAL.sub('""', _strip_comments(text))


def _check_id(profile_id: str) -> str:
    """`security.bandit` stays as-is; anything else gets the factor prefix once."""
    return profile_id if profile_id.startswith("security.") else f"security.{profile_id}"


def _is_env_file(path: str) -> bool:
    """True for dotenv-style files (`.env`, `.env.local`, `prod.env`) — never for source code."""
    name = Path(path).name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env") or name.startswith("env.")


class SecurityAnalyst(BaseAnalyst):
    factor = "security"
    display_name = "Security"

    # ------------------------------------------------------------------ entry
    def analyze(self, ctx: AuditContext) -> FactorDraft:
        draft = FactorDraft(factor=self.factor)

        self._scan_secrets(ctx, draft)
        self._scan_sast(ctx, draft)
        self._scan_uploads(ctx, draft)
        self._scan_routes(ctx, draft)
        self._scan_multitenancy(ctx, draft)
        self._scan_billing(ctx, draft)
        self._scan_dependencies(ctx, draft)
        self._run_sast_tools(ctx, draft)

        if not draft.findings:
            draft.note("No secret, injection or authorisation findings in the scanned surface.")
        draft.note(
            f"{len(draft.findings)} findings across secrets, SAST patterns and web/SaaS heuristics."
        )
        return draft

    # ---------------------------------------------------------------- secrets
    def _scan_secrets(self, ctx: AuditContext, draft: FactorDraft) -> None:
        scanned = 0
        hit_rules: dict[str, int] = {}
        for rule_id, severity, pattern, description, remediation, confidence in SECRET_RULES:
            for match in ctx.index.grep(pattern, max_matches=50, skip_tests=False):
                candidate = match.group or match.text
                if is_placeholder(candidate):
                    continue
                # The committed-.env rule only applies to real dotenv files, never to source.
                if rule_id == "SEC-COMMITTED-ENV-FILE":
                    if not _is_env_file(match.path):
                        continue
                if any(
                    match.path.lower().endswith(suffix)
                    for suffix in (".env.example", ".env.sample", ".env.template", "example.env")
                ):
                    continue
                if is_test_file(match.path) and severity != "CRITICAL":
                    continue
                scanned += 1
                hit_rules[rule_id] = hit_rules.get(rule_id, 0) + 1
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=match.path,
                        line=match.line,
                        severity=severity,
                        rule_id=rule_id,
                        title=description,
                        description=(
                            f"Detected at {match.path}:{match.line}. "
                            "The matched value is redacted in this report and in storage."
                        ),
                        remediation=remediation,
                        tool_source="heuristic-regex",
                        provenance="STATIC_OBSERVATION",
                        confidence=confidence,
                        context_lines=0,
                    )
                )

        draft.check(
            "security.secret-scan",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(SECRET_RULES)} secret patterns over {len(ctx.index.files)} files; "
            f"{sum(hit_rules.values())} confirmed hits",
        )
        draft.note("Secret scan: high-entropy/structured patterns over all analysed files.")

    # ------------------------------------------------------------------- SAST
    def _scan_sast(self, ctx: AuditContext, draft: FactorDraft) -> None:
        hits = 0
        for rule_id, severity, pattern, description, remediation in SAST_RULES:
            for match in ctx.index.grep(pattern, max_matches=30):
                if is_test_file(match.path) and severity != "CRITICAL":
                    continue
                hits += 1
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=match.path,
                        line=match.line,
                        severity=severity,
                        rule_id=rule_id,
                        title=description,
                        description=f"Pattern matched at {match.path}:{match.line}.",
                        remediation=remediation,
                        tool_source="heuristic-ast",
                        confidence=0.82 if severity == "CRITICAL" else 0.7,
                        context_lines=1,
                    )
                )
        draft.check(
            "security.sast-heuristics",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(SAST_RULES)} injection/XSS/transport rules; {hits} hits",
        )

    # ---------------------------------------------------------------- uploads
    def _scan_uploads(self, ctx: AuditContext, draft: FactorDraft) -> None:
        if not ctx.manifest.upload_handlers:
            draft.check(
                "security.upload-handlers",
                ToolRunStatus.SKIPPED,
                skip_reason="no file-upload handlers detected",
                applicable=False,
            )
            return

        for path in ctx.manifest.upload_handlers:
            text = ctx.index.read(path)
            if not text:
                continue
            has_limits = bool(UPLOAD_VALIDATION_LIMITS.search(_strip_comments_and_literals(text)))
            has_auth = bool(ROUTE_AUTH.search(text))
            public_storage = bool(
                re.search(
                    r"(public/uploads|/public/|static/uploads|dest\s*:\s*path\.join[^\n]*public)",
                    _strip_comments(text),
                )
            )
            line = self._first_line(text, r"(multer|UploadFile|req\.file|FileField|formidable|busboy)")

            if not has_limits:
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=path,
                        line=line,
                        severity="CRITICAL",
                        rule_id="SEC-UPLOAD-NO-VALIDATION",
                        title="File upload without MIME or size validation",
                        description=(
                            "Upload handler accepts files with no MIME/magic-byte whitelist and no size "
                            "cap. Guest ID documents are PII: unvalidated uploads enable stored XSS, "
                            "disk exhaustion and malware hosting."
                        ),
                        remediation=(
                            "Add a multer/express `limits.fileSize` cap, validate MIME with magic-byte "
                            "sniffing (file-type), generate server-side filenames, and store the files "
                            "outside the web root behind authenticated, short-lived signed URLs."
                        ),
                        tool_source="heuristic-ast",
                        confidence=0.86,
                        context_lines=2,
                    )
                )
            if public_storage:
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=path,
                        line=line,
                        severity="CRITICAL",
                        rule_id="SEC-UPLOAD-PUBLIC-STORAGE",
                        title="Uploaded PII written into the public web root",
                        description=(
                            "Uploads are written under a publicly served directory, so any guessed URL "
                            "exposes guest identity documents without authentication."
                        ),
                        remediation=(
                            "Move uploads to private object storage (S3/GCS/Firebase Storage) and serve "
                            "them only through authenticated endpoints with per-tenant scoping."
                        ),
                        tool_source="heuristic-ast",
                        confidence=0.85,
                        context_lines=1,
                    )
                )
            if not has_auth:
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=path,
                        line=line,
                        severity="HIGH",
                        rule_id="SEC-UPLOAD-NO-AUTH",
                        title="Upload route has no authentication guard",
                        description="Anyone reachable can POST a document to this endpoint.",
                        remediation="Require an authenticated session plus a per-property role check.",
                        tool_source="heuristic-ast",
                        confidence=0.8,
                        context_lines=1,
                    )
                )

        draft.check(
            "security.upload-handlers",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(ctx.manifest.upload_handlers)} upload handler(s) inspected",
        )

    # ----------------------------------------------------------------- routes
    def _scan_routes(self, ctx: AuditContext, draft: FactorDraft) -> None:
        unguarded = 0
        for route_file in ctx.manifest.route_files:
            if route_file.mutation_routes == 0:
                continue
            text = ctx.index.read(route_file.path)
            if not text:
                continue
            file_has_guard = bool(ROUTE_AUTH.search(text))
            for match in MUTATION_ROUTE.finditer(text):
                verb, route_path, tail = match.group(1).lower(), match.group(2), match.group(3)
                guarded = file_has_guard or bool(ROUTE_AUTH.search(tail))
                if guarded or PUBLIC_BY_DESIGN.search(route_path):
                    continue
                unguarded += 1
                line = text[: match.start()].count("\n") + 1
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=route_file.path,
                        line=line,
                        severity="CRITICAL",
                        rule_id="SEC-UNAUTHENTICATED-MUTATION",
                        title=f"Unauthenticated {verb.upper()} route `{route_path}`",
                        description=(
                            f"This mutating route (`{verb.upper()} {route_path}`) has no authentication "
                            "guard in its own body or at file scope, so any caller can mutate data."
                        ),
                        remediation=(
                            "Mount an authentication middleware for the router and add an explicit "
                            "authorisation check (role + tenant) on the individual handler."
                        ),
                        tool_source="heuristic-ast",
                        confidence=0.8,
                        context_lines=2,
                    )
                )
        draft.check(
            "security.route-auth",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=(
                f"{len(ctx.manifest.route_files)} route file(s) inspected; "
                f"{unguarded} unguarded mutation route(s)"
            ),
        )

    # ---------------------------------------------------------- multi-tenancy
    def _scan_multitenancy(self, ctx: AuditContext, draft: FactorDraft) -> None:
        tenant_usage = list(ctx.index.grep(MULTI_TENANT, max_matches=200))
        if not tenant_usage:
            draft.check(
                "security.tenant-isolation",
                ToolRunStatus.SKIPPED,
                skip_reason="no multi-tenant identifiers found (single-tenant or not a SaaS app)",
                applicable=False,
            )
            return

        client_supplied = list(ctx.index.grep(TENANT_FROM_CLIENT, max_matches=60))
        for match in client_supplied:
            draft.add(
                self.file_finding(
                    ctx,
                    match_path=match.path,
                    line=match.line,
                    severity="HIGH",
                    rule_id="SEC-TENANT-ID-FROM-CLIENT",
                    title="Tenant/property id taken from client input",
                    description=(
                        "The property/tenant scope is read from the request instead of the "
                        "authenticated session, so one property can read another property's records by "
                        "swapping an id."
                    ),
                    remediation=(
                        "Derive the tenant id from the verified session/JWT claim, and assert the "
                        "record's tenant matches it in a single shared repository helper."
                    ),
                    tool_source="heuristic-ast",
                    confidence=0.72,
                    context_lines=1,
                )
            )

        draft.check(
            "security.tenant-isolation",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(tenant_usage)} tenant-scoped references; {len(client_supplied)} client-supplied",
        )

    # --------------------------------------------------------------- billing
    def _scan_billing(self, ctx: AuditContext, draft: FactorDraft) -> None:
        billing_files = [
            path
            for path in ctx.index.code_files()
            if re.search(r"(billing|invoice|payment|charge|order|kitchen)", path, re.IGNORECASE)
        ]
        if not billing_files:
            draft.check(
                "security.billing-trust",
                ToolRunStatus.SKIPPED,
                skip_reason="no billing/payment modules detected",
                applicable=False,
            )
            return

        flagged = 0
        for path in billing_files:
            text = ctx.index.read(path)
            if not text:
                continue
            for match in SERVER_TRUSTED_TOTAL.finditer(text):
                # Only flag when the value is echoed without a recomputation on the server.
                window = text[max(0, match.start() - 400) : match.start() + 400]
                if re.search(r"(nights\s*\*|rate\s*\*|sum\s*\(|total\s*=\s*calc|calculate)", window):
                    continue
                flagged += 1
                line = text[: match.start()].count("\n") + 1
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=path,
                        line=line,
                        severity="HIGH",
                        rule_id="SEC-CLIENT-TRUSTED-TOTAL",
                        title="Monetary total accepted from the client",
                        description=(
                            "The charged amount is taken from the request body instead of being "
                            "recomputed server-side from line items and rates."
                        ),
                        remediation=(
                            "Recompute totals on the server from stored rates/line items, store money "
                            "as integer minor units, and make the charge endpoint idempotent with a "
                            "client-supplied idempotency key."
                        ),
                        tool_source="heuristic-ast",
                        confidence=0.7,
                        context_lines=2,
                    )
                )
            if re.search(r"parseFloat|toFixed\(", text) and re.search(r"(amount|total|price)", text):
                draft.add(
                    self.file_finding(
                        ctx,
                        match_path=path,
                        line=self._first_line(text, r"(parseFloat|toFixed\()"),
                        severity="MEDIUM",
                        rule_id="SEC-FLOAT-MONEY",
                        title="Floating-point arithmetic on monetary values",
                        description="Money is handled as a float, which accumulates rounding error in split payments.",
                        remediation="Store and compute money as integer minor units (paise/cents).",
                        tool_source="heuristic-ast",
                        confidence=0.65,
                        context_lines=1,
                    )
                )

        draft.check(
            "security.billing-trust",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(billing_files)} billing module(s); {flagged} client-trusted total(s)",
        )

    # ---------------------------------------------------------- dependencies
    def _scan_dependencies(self, ctx: AuditContext, draft: FactorDraft) -> None:
        lockfiles = ctx.manifest.lockfiles
        if not lockfiles:
            draft.check(
                "security.dependency-audit",
                ToolRunStatus.SKIPPED,
                skip_reason="no lockfile committed, so dependency CVEs cannot be resolved deterministically",
            )
            draft.add(
                self.finding(
                    severity="MEDIUM",
                    provenance="STATIC_OBSERVATION",
                    confidence=0.8,
                    rule_id="SEC-NO-LOCKFILE",
                    title="No dependency lockfile committed",
                    description=(
                        "Without a lockfile, dependency trees are not reproducible and cannot be "
                        "audited for known CVEs."
                    ),
                    remediation="Commit package-lock.json / pnpm-lock.yaml / poetry.lock / uv.lock.",
                    tool_source="heuristic-fs",
                )
            )
            return

        # Offline lockfile inspection: known-vulnerable pinned versions (conservative subset).
        known_bad = {
            "lodash": ("4.17.20", "Prototype pollution (CVE-2021-23337)"),
            "node-fetch": ("2.6.6", "Exposure of sensitive headers (CVE-2022-0235)"),
            "minimist": ("1.2.5", "Prototype pollution (CVE-2021-44906)"),
            "jsonwebtoken": ("8.5.1", "Verification bypass in old versions (CVE-2022-23529)"),
            "axios": ("0.21.1", "SSRF / ReDoS (CVE-2021-3749)"),
        }
        flagged = 0
        for lockfile in lockfiles:
            if not Path(lockfile).name.endswith(("package-lock.json", "yarn.lock", "pnpm-lock.yaml")):
                continue
            text = ctx.index.read(lockfile)
            for package, (fixed, note) in known_bad.items():
                for match in re.finditer(rf'"{package}"\s*:\s*\{{\s*"version"\s*:\s*"([^"]+)"', text):
                    version = match.group(1)
                    if _version_tuple(version) <= _version_tuple(fixed):
                        flagged += 1
                        draft.add(
                            self.finding(
                                severity="HIGH" if "bypass" in note.lower() else "MEDIUM",
                                provenance="STATIC_OBSERVATION",
                                confidence=0.8,
                                rule_id=f"SEC-VULN-DEP-{package.upper()}",
                                title=f"Vulnerable dependency: {package} {version}",
                                description=f"{note}. Pinned version is at or below {fixed}.",
                                remediation=f"Upgrade {package} to a patched release and regenerate the lockfile.",
                                tool_source="lockfile-audit",
                                file_path=lockfile,
                            )
                        )
        draft.check(
            "security.dependency-audit",
            ToolRunStatus.OK,
            provenance="STATIC_OBSERVATION",
            detail=f"{len(lockfiles)} lockfile(s) inspected offline; {flagged} known-vulnerable pin(s)",
        )

    # ------------------------------------------------------------- SAST tools
    def _run_sast_tools(self, ctx: AuditContext, draft: FactorDraft) -> None:
        profiles = sast_profiles(ctx.manifest)
        if not profiles:
            draft.check(
                "security.sast-tools",
                ToolRunStatus.SKIPPED,
                skip_reason="no SAST profile applicable to the detected stack",
                applicable=False,
            )
            return

        for profile in profiles:
            result = ctx.run_command(profile)
            outcome = SandboxCheckOutcome(result)
            if result.status.skipped:
                draft.check(
                    _check_id(profile.profile_id),
                    ToolRunStatus.SKIPPED_NO_DOCKER
                    if result.status is SandboxStatus.SKIPPED_NO_DOCKER
                    else ToolRunStatus.SKIPPED_NO_DEPS,
                    provenance="VERIFIED_FACT",
                    skip_reason=result.skip_reason,
                    command=result.command,
                )
                draft.note(f"{profile.profile_id} could not run ({result.skip_reason}).")
                continue

            outcome.register(draft, _check_id(profile.profile_id))
            findings = _parse_sast_output(profile.profile_id, result.stdout)
            for parsed in findings:
                draft.add(
                    self.finding(
                        severity=parsed["severity"],
                        provenance="VERIFIED_FACT",
                        confidence=min(0.95, 0.8 + ctx.runner.confidence_weight * 0.1),
                        rule_id=parsed["rule_id"],
                        title=parsed["title"],
                        description=parsed.get("description", "") or parsed["title"],
                        remediation=parsed.get(
                            "remediation", "Review the reported sink and apply the tool's guidance."
                        ),
                        tool_source=profile.profile_id,
                        file_path=parsed.get("path"),
                        line_start=parsed.get("line"),
                        raw_tool_output=result.output_tail(1500),
                    )
                )

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _first_line(text: str, pattern: str) -> int:
        regex = re.compile(pattern)
        for number, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                return number
        return 1


def _version_tuple(version: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in re.split(r"[.\-+]", version.strip().lstrip("^~=")):
        if chunk.isdigit():
            parts.append(int(chunk))
        else:
            break
    return tuple(parts) or (0,)


def _parse_sast_output(profile_id: str, stdout: str) -> list[dict]:
    """Parse semgrep/bandit JSON without ever trusting free-form text."""
    parsed: list[dict] = []
    stdout = (stdout or "").strip()
    if not stdout:
        return parsed
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        # Bandit sometimes prefixes YAML progress lines; try the last JSON object.
        start = stdout.find("{")
        if start < 0:
            return parsed
        try:
            data = json.loads(stdout[start:])
        except json.JSONDecodeError:
            return parsed

    if "semgrep" in profile_id and isinstance(data, dict):
        for item in (data.get("results") or [])[:40]:
            severity = str(item.get("extra", {}).get("severity", "WARNING")).upper()
            parsed.append(
                {
                    "rule_id": f"SEC-SEMGREP-{str(item.get('check_id', 'RULE')).split('.')[-1].upper()[:40]}",
                    "title": item.get("extra", {}).get("message", "Semgrep finding")[:160],
                    "severity": {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO"}.get(severity, "MEDIUM"),
                    "path": item.get("path"),
                    "line": (item.get("start") or {}).get("line"),
                    "description": item.get("extra", {}).get("metadata", {}).get("owasp", "") or "",
                    "remediation": item.get("extra", {}).get("metadata", {}).get("fix", "")
                    or "Apply the Semgrep guidance and re-run the audit.",
                }
            )
    elif "bandit" in profile_id and isinstance(data, dict):
        for item in (data.get("results") or [])[:40]:
            severity = str(item.get("issue_severity", "LOW")).upper()
            parsed.append(
                {
                    "rule_id": f"SEC-BANDIT-{item.get('test_id', 'X')}",
                    "title": str(item.get("issue_text", "Bandit finding"))[:160],
                    "severity": {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}.get(severity, "MEDIUM"),
                    "path": item.get("filename"),
                    "line": item.get("line_number"),
                    "description": str(item.get("issue_text", "")),
                    "remediation": f"See {item.get('more_info', 'bandit documentation')}.",
                }
            )
    return parsed
