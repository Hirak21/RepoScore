"""Milestone 2 gate: SQLite WAL persistence contract."""

from __future__ import annotations

from datetime import datetime, timezone

from reposcore_core.schemas import (
    AuditReport,
    AuditStageEvent,
    DiscoveryManifest,
    EvidenceItem,
    FactorResult,
)
from reposcore_core.storage import SQLiteStore


def _report(audit_id: str = "audit-1", score: float = 71.0) -> AuditReport:
    secret = EvidenceItem(
        factor="security",
        severity="CRITICAL",
        provenance="VERIFIED_FACT",
        confidence=0.98,
        rule_id="SEC-HARDCODED-SECRET",
        title="Committed Stripe live key",
        description="A live key is committed",
        file_path="server/routes/billing.js",
        line_start=4,
        snippet='const STRIPE_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";',
        remediation="Rotate and move to env",
        tool_source="heuristic-ast",
    )
    factor = FactorResult(
        factor="security",
        weight=0.25,
        raw_score=20.0,
        confidence=0.9,
        summary="critical secrets",
        findings=[secret],
    )
    return AuditReport(
        audit_id=audit_id,
        target_name="vulnerable_sample_app",
        target_uri="/tmp/vulnerable_sample_app",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        offline_mode=True,
        sandbox_available=False,
        manifest=DiscoveryManifest(root="/tmp/repo", target_name="vulnerable_sample_app"),
        overall_score=min(score, 59.0),
        uncapped_score=score,
        overall_confidence=0.66,
        grade="D",
        production_ready=False,
        critical_alerts=[secret],
        cap_applied="CRITICAL_SECURITY_CAP_59",
        factors={"security": factor},
        executive_summary="Blocked.",
        top_priorities=["Rotate the Stripe key"],
    )


def test_wal_mode_enabled(store: SQLiteStore):
    assert store.journal_mode() == "wal"


def test_create_and_list_audits(store: SQLiteStore):
    store.create_audit("a1", "/tmp/one", "one")
    store.create_audit("a2", "/tmp/two", "two")
    summaries = store.list_audits()
    assert {s.audit_id for s in summaries} == {"a1", "a2"}
    assert all(s.status == "QUEUED" for s in summaries)
    assert summaries[0].created_at is not None


def test_save_report_round_trip(store: SQLiteStore):
    report = _report()
    store.save_report(report)

    restored = store.get_report(report.audit_id)
    assert restored is not None
    assert restored.overall_score == report.overall_score
    assert restored.cap_applied == "CRITICAL_SECURITY_CAP_59"
    assert restored.factors["security"].findings[0].id == report.critical_alerts[0].id

    row = store.get_audit_row(report.audit_id)
    assert row["status"] == "COMPLETED"
    assert row["production_ready"] == 0
    assert row["grade"] == "D"
    assert row["target_uri"] == "/tmp/vulnerable_sample_app"


def test_secret_never_persisted_in_plaintext(store: SQLiteStore, tmp_db):
    report = _report()
    store.save_report(report)
    rows = store.evidence_for(report.audit_id)
    assert rows and rows[0]["snippet"].count("***REDACTED***") == 1
    assert "sk-live-9f8a7b6c" not in rows[0]["snippet"]

    raw = tmp_db.read_bytes()
    assert b"sk-live-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c" not in raw


def test_save_report_is_idempotent(store: SQLiteStore):
    report = _report()
    store.save_report(report)
    store.save_report(report)
    rows = store.evidence_for(report.audit_id)
    assert len(rows) == 1
    assert len(store.list_audits()) == 1


def test_status_updates_only_whitelisted_columns(store: SQLiteStore):
    store.create_audit("a3", "/tmp/three", "three")
    store.update_status("a3", "SECURITY_AUDIT", bogus_column="x", overall_score=12.5)
    row = store.get_audit_row("a3")
    assert row["status"] == "SECURITY_AUDIT"
    assert row["overall_score"] == 12.5
    assert "bogus_column" not in row


def test_stage_events_append_and_ordered_read(store: SQLiteStore):
    store.create_audit("a4", "/tmp/four", "four")
    for stage, status in (
        ("INGESTING", "STARTED"),
        ("DISCOVERING", "STARTED"),
        ("SECURITY_AUDIT", "STARTED"),
    ):
        store.append_event(AuditStageEvent(audit_id="a4", stage=stage, status=status, message=stage))
    events = store.events_for("a4")
    assert [e["stage"] for e in events] == ["INGESTING", "DISCOVERING", "SECURITY_AUDIT"]
    assert [e["id"] for e in events] == sorted(e["id"] for e in events)
    assert store.events_for("a4", after_id=events[0]["id"])[0]["stage"] == "DISCOVERING"


def test_evidence_query_by_factor(store: SQLiteStore):
    report = _report()
    store.save_report(report)
    assert len(store.evidence_for(report.audit_id, factor="security")) == 1
    assert store.evidence_for(report.audit_id, factor="testing") == []


def test_delete_audit_cascades(store: SQLiteStore):
    report = _report("audit-del")
    store.save_report(report)
    store.append_event(AuditStageEvent(audit_id="audit-del", stage="INGESTING", status="STARTED"))
    assert store.delete_audit("audit-del") is True
    assert store.get_report("audit-del") is None
    assert store.evidence_for("audit-del") == []
    assert store.events_for("audit-del") == []


def test_concurrent_writers_do_not_lock(tmp_db):
    import threading

    store = SQLiteStore(tmp_db)
    store.create_audit("c1", "/tmp/c", "c")
    errors: list[Exception] = []

    def writer(number: int) -> None:
        try:
            for index in range(10):
                store.append_event(
                    AuditStageEvent(
                        audit_id="c1",
                        stage="SECURITY_AUDIT",
                        status="PROGRESS",
                        message=f"w{number}-{index}",
                    )
                )
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(store.events_for("c1")) == 40
