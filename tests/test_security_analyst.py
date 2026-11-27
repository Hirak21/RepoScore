"""Milestone 4 gate: SecurityAnalyst rule coverage and precision."""

from __future__ import annotations

from pathlib import Path

import pytest

from reposcore_core.analysts.base import is_placeholder
from reposcore_core.analysts.security import SecurityAnalyst, _strip_comments
from reposcore_core.schemas.evidence import ToolRunStatus


def _rule_ids(draft) -> set[str]:
    return {finding.rule_id for finding in draft.findings}


def _find(draft, rule_id: str):
    matches = [f for f in draft.findings if f.rule_id == rule_id]
    assert matches, f"{rule_id} not found; got {sorted(_rule_ids(draft))}"
    return matches[0]


# ----------------------------------------------------------------- vulnerable app
def test_detects_committed_stripe_key_with_redacted_snippet(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-HARDCODED-SECRET-STRIPE")
    assert finding.severity == "CRITICAL"
    assert finding.provenance == "STATIC_OBSERVATION"
    assert finding.confidence >= 0.9
    assert finding.file_path == "server/routes/billing.js"
    assert finding.line_start == 4
    assert "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c" not in (finding.snippet or "")


def test_detects_database_uri_credentials(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-DB-URI-WITH-CREDENTIALS")
    assert finding.severity == "CRITICAL"
    assert "Gh0stHouse" not in (finding.snippet or "")
    assert finding.file_path == "server/index.js"


def test_detects_injection_sinks(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    nosql = _find(draft, "SEC-NOSQL-INJECTION")
    assert nosql.file_path == "server/lib/db.js"
    assert nosql.severity == "CRITICAL"
    command = _find(draft, "SEC-COMMAND-INJECTION")
    assert command.file_path == "server/lib/db.js"
    assert command.severity == "CRITICAL"


def test_detects_xss_sink(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-DANGEROUS_INNERHTML")
    assert finding.file_path == "client/src/NotePanel.tsx"
    assert finding.severity == "HIGH"


def test_detects_wildcard_cors_with_credentials(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-CORS-WILDCARD-CREDENTIALS")
    assert finding.file_path == "server/index.js"
    assert finding.severity == "HIGH"


def test_detects_unvalidated_pii_upload(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    no_validation = _find(draft, "SEC-UPLOAD-NO-VALIDATION")
    assert no_validation.severity == "CRITICAL"
    assert no_validation.file_path == "server/routes/upload.js"
    assert "guest id" in no_validation.description.lower() or "pii" in no_validation.description.lower()
    # Public storage is reported as its own, separately traceable finding.
    _find(draft, "SEC-UPLOAD-PUBLIC-STORAGE")


def test_detects_unauthenticated_mutation_routes(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    mutations = [f for f in draft.findings if f.rule_id == "SEC-UNAUTHENTICATED-MUTATION"]
    assert len(mutations) >= 3
    paths = {f.file_path for f in mutations}
    assert {"server/routes/billing.js", "server/routes/guests.js"} <= paths
    assert all(f.severity == "CRITICAL" for f in mutations)
    # The unauth DELETE must be located on its declaration line.
    guests = next(f for f in mutations if f.file_path == "server/routes/guests.js")
    assert guests.line_start == 7


def test_detects_client_supplied_tenant_scope(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-TENANT-ID-FROM-CLIENT")
    assert finding.severity == "HIGH"
    assert "propertyId" in (finding.snippet or "")


def test_missing_lockfile_reported_but_not_critical(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    finding = _find(draft, "SEC-NO-LOCKFILE")
    assert finding.severity == "MEDIUM"


# --------------------------------------------------------------------- healthy app
def test_clean_app_has_no_critical_security_findings(audit_ctx_factory, healthy_js_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(healthy_js_repo))
    critical = [f for f in draft.findings if f.severity == "CRITICAL"]
    assert critical == []
    assert "SEC-HARDCODED-SECRET-STRIPE" not in _rule_ids(draft)
    assert "SEC-UNAUTHENTICATED-MUTATION" not in _rule_ids(draft)
    assert "SEC-DANGEROUS_INNERHTML" not in _rule_ids(draft)


def test_guarded_python_routes_are_not_flagged(audit_ctx_factory, healthy_py_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(healthy_py_repo))
    assert "SEC-UNAUTHENTICATED-MUTATION" not in _rule_ids(draft)
    assert not [f for f in draft.findings if f.severity == "CRITICAL"]


# ------------------------------------------------------------------- precision
def test_placeholder_secrets_are_not_reported(tmp_path: Path, audit_ctx_factory):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.ts").write_text(
        'export const apiKey = "sk-your-api-key-here";\n'
        'export const other = "changeme";\n'
        'const key = process.env.STRIPE_KEY;\n'
    )
    draft = SecurityAnalyst().analyze(audit_ctx_factory(tmp_path))
    secret_rules = {f.rule_id for f in draft.findings if f.rule_id.startswith("SEC-HARDCODED-SECRET")}
    assert secret_rules == set()


def test_test_files_do_not_trigger_non_critical_secret_rules(tmp_path: Path, audit_ctx_factory):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_auth.py").write_text('PASSWORD = "supersecret123"\n')
    draft = SecurityAnalyst().analyze(audit_ctx_factory(tmp_path))
    assert not [f for f in draft.findings if f.severity in {"CRITICAL", "HIGH"}]


def test_comment_prose_cannot_satisfy_upload_validation(tmp_path: Path, audit_ctx_factory):
    """A comment claiming 'no MIME check' must not be read as MIME validation."""
    (tmp_path / "server").mkdir()
    (tmp_path / "server" / "upload.js").write_text(
        'const multer = require("multer");\n'
        "// TODO: no MIME check, no fileSize limit\n"
        'const upload = multer({ dest: "/tmp/up" });\n'
        'router.post("/upload", upload.single("file"), (req, res) => res.json({ ok: true }));\n'
    )
    draft = SecurityAnalyst().analyze(audit_ctx_factory(tmp_path))
    assert "SEC-UPLOAD-NO-VALIDATION" in _rule_ids(draft)


def test_upload_with_limits_and_auth_is_accepted(tmp_path: Path, audit_ctx_factory):
    (tmp_path / "server").mkdir()
    (tmp_path / "server" / "upload.js").write_text(
        'const multer = require("multer");\n'
        "const upload = multer({\n"
        "  limits: { fileSize: 5 * 1024 * 1024 },\n"
        '  fileFilter: (req, file, cb) => cb(null, ["image/jpeg", "image/png"].includes(file.mimetype)),\n'
        "});\n"
        'router.post("/upload", authMiddleware, upload.single("file"), (req, res) => res.json({}));\n'
    )
    draft = SecurityAnalyst().analyze(audit_ctx_factory(tmp_path))
    assert "SEC-UPLOAD-NO-VALIDATION" not in _rule_ids(draft)
    assert "SEC-UPLOAD-NO-AUTH" not in _rule_ids(draft)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("your-api-key", True),
        ("changeme", True),
        ("xxxxxxxxxxxx", True),
        ("process.env.KEY", True),
        ("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", False),
        ("short", True),
    ],
)
def test_placeholder_detection(value: str, expected: bool):
    assert is_placeholder(value) is expected


def test_strip_comments_removes_js_and_python_comments():
    text = 'a = 1  # secret\nb = 2 // note\n/* block */ c = 3'
    stripped = _strip_comments(text)
    assert "secret" not in stripped
    assert "note" not in stripped
    assert "block" not in stripped
    assert "a = 1" in stripped


# ------------------------------------------------------------------- telemetry
def test_secret_scan_is_registered_as_static_observation(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    secret_run = next(r for r in draft.tool_runs if r.check_id == "security.secret-scan")
    assert secret_run.status is ToolRunStatus.OK
    assert secret_run.provenance in {"STATIC_OBSERVATION", "VERIFIED_FACT"}
    assert secret_run.achieved_weight > 0


def test_sast_without_sandbox_is_skipped_not_failed(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo, backend="docker"))
    sast_runs = [r for r in draft.tool_runs if "semgrep" in r.check_id or "bandit" in r.check_id]
    # No Docker daemon in CI: every SAST run must be registered as skipped with a reason.
    assert sast_runs
    assert all(r.status is ToolRunStatus.SKIPPED_NO_DOCKER for r in sast_runs)
    assert all(r.skip_reason for r in sast_runs)
    assert all(r.planned_weight > 0 for r in sast_runs)


def test_every_finding_carries_provenance_and_confidence(audit_ctx_factory, vulnerable_repo: Path):
    draft = SecurityAnalyst().analyze(audit_ctx_factory(vulnerable_repo))
    assert draft.findings
    for finding in draft.findings:
        assert finding.provenance in {"VERIFIED_FACT", "STATIC_OBSERVATION", "AI_INTERPRETATION"}
        assert 0.0 <= finding.confidence <= 1.0
        assert finding.factor == "security"
        assert finding.remediation
        assert finding.tool_source
