"""Milestone 6 gate: FastAPI endpoints, in-process worker and SSE streaming."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reposcore_core.config import Settings
from reposcore_api.app import create_app


@pytest.fixture()
def api_client(tmp_path: Path):
    settings = Settings(
        offline=True,
        db_path=tmp_path / "api.sqlite",
        report_dir=tmp_path / "reports",
        sandbox_backend="none",
        max_concurrency=1,
    )
    settings.ensure_dirs()
    app = create_app(settings)
    with TestClient(app) as client:
        client.app_settings = settings  # type: ignore[attr-defined]
        yield client


def _wait_for(client: TestClient, audit_id: str, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/audits/{audit_id}")
        assert response.status_code in {200, 202}
        if response.status_code == 200:
            return response.json()
        time.sleep(0.2)
    raise AssertionError(f"audit {audit_id} did not finish within {timeout}s")


# --------------------------------------------------------------------- health
def test_health_endpoint(api_client: TestClient):
    payload = api_client.get("/api/health").json()
    assert payload["status"] == "ok"
    assert payload["schema_version"] == "2.0-bridge"
    assert payload["max_concurrency"] == 1


# ------------------------------------------------------------------ validation
def test_rejects_missing_target(api_client: TestClient):
    assert api_client.post("/api/audits", json={"target": ""}).status_code == 422


def test_rejects_nonexistent_target(api_client: TestClient):
    response = api_client.post("/api/audits", json={"target": "/definitely/not/here"})
    assert response.status_code == 422
    assert "existing local directory" in response.json()["detail"]


def test_unknown_audit_returns_404(api_client: TestClient):
    assert api_client.get("/api/audits/deadbeef").status_code == 404
    assert api_client.get("/api/audits/deadbeef/stream").status_code == 404


# ---------------------------------------------------------------- full audit
def test_full_audit_over_http_triggers_critical_cap(api_client: TestClient, vulnerable_repo: Path):
    response = api_client.post(
        "/api/audits", json={"target": str(vulnerable_repo), "offline": True, "formats": ["md", "json"]}
    )
    assert response.status_code == 202
    audit_id = response.json()["audit_id"]
    assert response.json()["status"] == "QUEUED"

    report = _wait_for(api_client, audit_id)
    assert report["audit_id"] == audit_id
    assert report["cap_applied"] == "CRITICAL_SECURITY_CAP_59"
    assert report["overall_score"] <= 59.0
    assert report["production_ready"] is False
    assert report["critical_alert"]["triggered"] is True
    assert report["critical_alert"]["count"] >= 1
    assert set(report["factors"]) == {
        "security", "code_quality", "functionality", "testing", "docs_devops"
    }
    for factor in report["factors"].values():
        for finding in factor["findings"]:
            assert finding["provenance"] in {
                "VERIFIED_FACT", "STATIC_OBSERVATION", "AI_INTERPRETATION"
            }
            assert 0.0 <= finding["confidence"] <= 1.0

    # listing includes it
    listing = api_client.get("/api/audits").json()
    assert any(item["audit_id"] == audit_id for item in listing["audits"])


def test_healthy_audit_has_no_critical_alert(api_client: TestClient, healthy_js_repo: Path):
    audit_id = api_client.post(
        "/api/audits", json={"target": str(healthy_js_repo), "offline": True}
    ).json()["audit_id"]
    report = _wait_for(api_client, audit_id)
    assert report["critical_alert"]["triggered"] is False
    assert report["cap_applied"] is None
    assert report["overall_score"] >= 70


# ---------------------------------------------------------------------- SSE
def test_sse_stream_replays_and_completes(api_client: TestClient, healthy_py_repo: Path):
    audit_id = api_client.post(
        "/api/audits", json={"target": str(healthy_py_repo), "offline": True}
    ).json()["audit_id"]

    stages: list[str] = []
    events: list[str] = []
    done = False
    with api_client.stream("GET", f"/api/audits/{audit_id}/stream") as stream:
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        for raw in stream.iter_lines():
            if not raw:
                continue
            if raw.startswith("event:"):
                events.append(raw.split(":", 1)[1].strip())
            elif raw.startswith("data:"):
                payload = json.loads(raw.split(":", 1)[1].strip())
                if "stage" in payload:
                    stages.append(payload["stage"])
                if events and events[-1] == "done":
                    done = True
                    break
            if done:
                break

    assert events[0] == "open"
    assert "done" in events
    # The mandated stage sequence must be observed in order.
    for expected in (
        "INGESTING",
        "DISCOVERING",
        "SECURITY_AUDIT",
        "CODE_QUALITY_AUDIT",
        "FUNCTIONALITY_AUDIT",
        "TESTING_AUDIT",
        "DOCS_DEVOPS_AUDIT",
        "SYNTHESIZING",
        "SCORING",
        "COMPLETED",
    ):
        assert expected in stages, f"{expected} missing from stream ({stages})"
    assert stages.index("INGESTING") < stages.index("SCORING") < stages.index("COMPLETED")


def test_events_endpoint_matches_stream(api_client: TestClient, healthy_js_repo: Path):
    audit_id = api_client.post(
        "/api/audits", json={"target": str(healthy_js_repo), "offline": True}
    ).json()["audit_id"]
    _wait_for(api_client, audit_id)
    events = api_client.get(f"/api/audits/{audit_id}/events").json()["events"]
    assert len(events) >= 10
    assert events[0]["stage"] == "QUEUED"
    assert events[-1]["stage"] == "COMPLETED"
    assert all("timestamp" in event for event in events)


# ------------------------------------------------------------------- exports
def test_export_markdown_and_json(api_client: TestClient, vulnerable_repo: Path):
    audit_id = api_client.post(
        "/api/audits", json={"target": str(vulnerable_repo), "offline": True}
    ).json()["audit_id"]
    _wait_for(api_client, audit_id)

    md = api_client.get(f"/api/audits/{audit_id}/export?format=md")
    assert md.status_code == 200
    assert "attachment" in md.headers["content-disposition"]
    assert "CRITICAL SECURITY ALERT" in md.text
    assert f"reposcore-{audit_id}.md" in md.headers["content-disposition"]

    js = api_client.get(f"/api/audits/{audit_id}/export?format=json")
    payload = js.json()
    assert payload["audit_id"] == audit_id
    assert payload["cap_applied"] == "CRITICAL_SECURITY_CAP_59"

    assert api_client.get(f"/api/audits/{audit_id}/export?format=pdf").status_code == 422


def test_export_missing_audit_is_404(api_client: TestClient):
    assert api_client.get("/api/audits/nope/export?format=md").status_code == 404


# ----------------------------------------------------------------------- UI
def test_dashboard_serves_brutalist_single_file(api_client: TestClient):
    response = api_client.get("/")
    assert response.status_code == 200
    html = response.text
    assert "#0A0A0A" in html  # obsidian background
    assert "#EF4444" in html  # critical red
    assert "#10B981" in html  # verified green
    assert "#F59E0B" in html  # static amber
    assert "EventSource" in html  # live SSE feed
    assert "/api/audits" in html
    assert "<script src=" not in html  # zero build step, no external scripts


def test_openapi_schema_is_published(api_client: TestClient):
    schema = api_client.get("/openapi.json").json()
    assert "/api/audits" in schema["paths"]
    assert "/api/audits/{audit_id}/stream" in schema["paths"]
    assert "/api/audits/{audit_id}/export" in schema["paths"]


def test_replay_then_live_has_no_duplicates_and_no_gaps(api_client: TestClient, healthy_py_repo: Path):
    """Regression: the stream subscribed *after* replaying, so events published during the replay
    were delivered twice and a stage could be dropped entirely (seen live as a missing DISCOVERING)."""
    audit_id = api_client.post(
        "/api/audits", json={"target": str(healthy_py_repo), "offline": True}
    ).json()["audit_id"]

    pairs: list[tuple[str, str]] = []
    with api_client.stream("GET", f"/api/audits/{audit_id}/stream") as stream:
        for raw in stream.iter_lines():
            if raw.startswith("data:"):
                payload = json.loads(raw.split(":", 1)[1].strip())
                if "stage" in payload:
                    pairs.append((payload["stage"], payload["status"]))
            if raw.startswith("event: done"):
                break

    stages = [stage for stage, _ in pairs]
    assert "DISCOVERING" in stages, f"DISCOVERING missing ({pairs})"
    assert pairs[0] == ("QUEUED", "STARTED")
    assert pairs[-1] == ("COMPLETED", "COMPLETED")
    # No (stage, status) tuple may be delivered twice, and the single-instance lifecycle stages
    # must appear exactly once each.
    assert len(pairs) == len(set(pairs)), f"duplicate deliveries: {pairs}"
    for once in (
        ("QUEUED", "STARTED"),
        ("INGESTING", "STARTED"),
        ("INGESTING", "COMPLETED"),
        ("DISCOVERING", "STARTED"),
        ("DISCOVERING", "COMPLETED"),
        ("SYNTHESIZING", "STARTED"),
        ("SCORING", "COMPLETED"),
        ("COMPLETED", "COMPLETED"),
    ):
        assert pairs.count(once) == 1, f"{once} delivered {pairs.count(once)}× ({pairs})"

    # And the stream must be complete: it should match what was persisted, in order.
    persisted = api_client.get(f"/api/audits/{audit_id}/events").json()["events"]
    assert [(e["stage"], e["status"]) for e in persisted] == pairs


def test_two_concurrent_streams_agree(api_client: TestClient, healthy_js_repo: Path):
    """Two clients tailing the same audit must both get the full ordered timeline."""
    audit_id = api_client.post(
        "/api/audits", json={"target": str(healthy_js_repo), "offline": True, "sandbox": False}
    ).json()["audit_id"]

    def tail() -> list[tuple[str, str]]:
        seen: list[tuple[str, str]] = []
        with api_client.stream("GET", f"/api/audits/{audit_id}/stream") as stream:
            for raw in stream.iter_lines():
                if raw.startswith("data:"):
                    payload = json.loads(raw.split(":", 1)[1].strip())
                    if "stage" in payload:
                        seen.append((payload["stage"], payload["status"]))
                if raw.startswith("event: done"):
                    break
        return seen

    first, second = tail(), tail()
    assert first[-1] == second[-1] == ("COMPLETED", "COMPLETED")
    for client_pairs in (first, second):
        assert ("DISCOVERING", "COMPLETED") in client_pairs
        assert len(client_pairs) == len(set(client_pairs)), "duplicate delivery"
    # Both clients observe the same ordered timeline.
    assert first == second
