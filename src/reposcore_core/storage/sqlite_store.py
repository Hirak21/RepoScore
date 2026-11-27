"""SQLite WAL persistence for audits, evidence items and stage events.

Connections are opened per-operation with the documented pragmas so the store is safe to use from
both the CLI (sync) and the FastAPI worker (running anyio/asyncio background tasks).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ..schemas.evidence import redact
from ..schemas.scoring import AuditReport, AuditSummary
from ..schemas.events import AuditStageEvent

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audits (
    id                 TEXT PRIMARY KEY,
    target_uri         TEXT NOT NULL,
    target_name        TEXT NOT NULL,
    status             TEXT NOT NULL,
    overall_score      REAL,
    overall_confidence REAL,
    grade              TEXT,
    production_ready   INTEGER,
    created_at         TEXT NOT NULL,
    completed_at       TEXT,
    manifest_json      TEXT,
    report_json        TEXT
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id              TEXT NOT NULL,
    audit_id        TEXT NOT NULL,
    factor          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    provenance      TEXT NOT NULL,
    confidence      REAL NOT NULL,
    title           TEXT NOT NULL,
    file_path       TEXT,
    line_start      INTEGER,
    line_end        INTEGER,
    snippet         TEXT,
    remediation     TEXT,
    raw_tool_output TEXT,
    PRIMARY KEY (audit_id, id),
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS stage_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id     TEXT NOT NULL,
    stage        TEXT NOT NULL,
    status       TEXT NOT NULL,
    message      TEXT,
    payload_json TEXT,
    timestamp    TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_evidence_audit   ON evidence_items(audit_id);
CREATE INDEX IF NOT EXISTS idx_evidence_factor  ON evidence_items(audit_id, factor);
CREATE INDEX IF NOT EXISTS idx_stage_audit      ON stage_events(audit_id, id);
CREATE INDEX IF NOT EXISTS idx_audits_created   ON audits(created_at DESC);
"""

_PRAGMAS = (
    "PRAGMA journal_mode=WAL;",
    "PRAGMA synchronous=NORMAL;",
    "PRAGMA foreign_keys=ON;",
    "PRAGMA busy_timeout=5000;",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:  # pragma: no cover - defensive
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class SQLiteStore:
    """Thin, thread-safe repository over a single SQLite file."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialise()

    # --------------------------------------------------------------- plumbing
    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            str(self.db_path), timeout=30.0, isolation_level=None, check_same_thread=False
        )
        connection.row_factory = sqlite3.Row
        try:
            for pragma in _PRAGMAS:
                connection.execute(pragma)
            yield connection
        finally:
            connection.close()

    def _initialise(self) -> None:
        with self._lock, self.connect() as connection:
            connection.executescript(SCHEMA_SQL)

    def journal_mode(self) -> str:
        with self.connect() as connection:
            return str(connection.execute("PRAGMA journal_mode;").fetchone()[0]).lower()

    # ----------------------------------------------------------------- audits
    def create_audit(  # noqa: D401
        self,
        audit_id: str,
        target_uri: str,
        target_name: str,
        status: str = "QUEUED",
        manifest_json: dict | None = None,
    ) -> None:
        with self._lock, self.connect() as connection:
            connection.execute(
                # Idempotent: a row pre-registered by the API worker keeps its created_at.
                "INSERT OR IGNORE INTO audits "
                "(id, target_uri, target_name, status, created_at, manifest_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    audit_id,
                    target_uri,
                    target_name,
                    status,
                    _utc_now(),
                    json.dumps(manifest_json) if manifest_json is not None else None,
                ),
            )

    def update_status(self, audit_id: str, status: str, **fields) -> None:
        allowed = {"overall_score", "overall_confidence", "grade", "production_ready", "manifest_json"}
        assignments = ["status = ?"]
        values: list[object] = [status]
        for key, value in fields.items():
            if key not in allowed:
                continue
            assignments.append(f"{key} = ?")
            values.append(json.dumps(value) if key == "manifest_json" else value)
        with self._lock, self.connect() as connection:
            connection.execute(
                f"UPDATE audits SET {', '.join(assignments)} WHERE id = ?", (*values, audit_id)
            )

    def save_report(self, report: AuditReport) -> None:
        """Persist the final report plus its denormalised evidence rows (redacted)."""
        payload = report.model_dump(mode="json")
        with self._lock, self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO audits (id, target_uri, target_name, status, overall_score,
                        overall_confidence, grade, production_ready, created_at, completed_at,
                        manifest_json, report_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        status=excluded.status,
                        overall_score=excluded.overall_score,
                        overall_confidence=excluded.overall_confidence,
                        grade=excluded.grade,
                        production_ready=excluded.production_ready,
                        completed_at=excluded.completed_at,
                        manifest_json=excluded.manifest_json,
                        report_json=excluded.report_json
                    """,
                    (
                        report.audit_id,
                        report.target_uri,
                        report.target_name,
                        report.status,
                        report.overall_score,
                        report.overall_confidence,
                        report.grade,
                        1 if report.production_ready else 0,
                        report.started_at.isoformat(),
                        report.completed_at.isoformat(),
                        json.dumps(payload.get("manifest")),
                        json.dumps(payload),
                    ),
                )
                connection.execute(
                    "DELETE FROM evidence_items WHERE audit_id = ?", (report.audit_id,)
                )
                rows = []
                for factor in report.factors.values():
                    for finding in factor.findings:
                        rows.append(
                            (
                                finding.id,
                                report.audit_id,
                                finding.factor,
                                finding.severity,
                                finding.provenance,
                                finding.confidence,
                                finding.title,
                                finding.file_path,
                                finding.line_start,
                                finding.line_end,
                                redact(finding.snippet),
                                finding.remediation,
                                redact(finding.raw_tool_output, max_len=4000),
                            )
                        )
                connection.executemany(
                    """
                    INSERT OR REPLACE INTO evidence_items
                        (id, audit_id, factor, severity, provenance, confidence, title, file_path,
                         line_start, line_end, snippet, remediation, raw_tool_output)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def get_report(self, audit_id: str) -> AuditReport | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT report_json FROM audits WHERE id = ?", (audit_id,)
            ).fetchone()
        if not row or not row["report_json"]:
            return None
        return AuditReport.model_validate_json(row["report_json"])

    def get_audit_row(self, audit_id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
        return dict(row) if row else None

    def list_audits(self, limit: int = 50) -> list[AuditSummary]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, target_uri, target_name, status, overall_score, overall_confidence,"
                " grade, production_ready, created_at, completed_at FROM audits"
                " ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [
            AuditSummary(
                audit_id=row["id"],
                target_name=row["target_name"],
                target_uri=row["target_uri"],
                status=row["status"],
                overall_score=row["overall_score"],
                overall_confidence=row["overall_confidence"],
                grade=row["grade"],
                production_ready=bool(row["production_ready"]) if row["production_ready"] is not None else None,
                created_at=_parse_dt(row["created_at"]),
                completed_at=_parse_dt(row["completed_at"]),
            )
            for row in rows
        ]

    def delete_audit(self, audit_id: str) -> bool:
        with self._lock, self.connect() as connection:
            cursor = connection.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
        return cursor.rowcount > 0

    # ----------------------------------------------------------------- events
    def append_event(self, event: AuditStageEvent) -> int | None:
        """Persist a stage event and return its row id, which doubles as the stream cursor."""
        with self._lock, self.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO stage_events (audit_id, stage, status, message, payload_json, timestamp)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event.audit_id,
                    event.stage,
                    event.status,
                    event.message,
                    json.dumps(event.to_sse()["payload"]),
                    event.timestamp.isoformat(),
                ),
            )
            return cursor.lastrowid

    def events_for(self, audit_id: str, after_id: int = 0) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM stage_events WHERE audit_id = ? AND id > ? ORDER BY id",
                (audit_id, after_id),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "audit_id": row["audit_id"],
                "stage": row["stage"],
                "status": row["status"],
                "message": row["message"],
                "payload": json.loads(row["payload_json"] or "{}"),
                "timestamp": row["timestamp"],
            }
            for row in rows
        ]

    def evidence_for(self, audit_id: str, factor: str | None = None) -> list[dict]:
        query = "SELECT * FROM evidence_items WHERE audit_id = ?"
        params: list[object] = [audit_id]
        if factor:
            query += " AND factor = ?"
            params.append(factor)
        with self.connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]
