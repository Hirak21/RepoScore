"""Build a self-contained, read-only snapshot of the dashboard.

The live dashboard talks to the FastAPI server. That is the real product, but it cannot render in a
sandboxed file preview (no network). This script inlines the reports it needs and stubs ``fetch``, so
the *same* UI — same CSS, same JS, no forks — can be opened as a single HTML file anywhere.

    python3 scripts/snapshot.py [--out reports/dashboard_snapshot.html]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from reposcore_core.config import Settings
from reposcore_core.reporting import render_json, render_markdown, render_prompt
from reposcore_core.schemas.scoring import AuditReport
from reposcore_core.storage.sqlite_store import SQLiteStore

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "src" / "reposcore_api" / "static" / "index.html"

SNAPSHOT_BANNER = """
<div id="snapshot-banner" style="position:fixed;right:14px;bottom:14px;z-index:9999;
     background:var(--panel);border:1px solid var(--line);padding:8px 12px;font:11px var(--mono);
     color:var(--muted);letter-spacing:.06em">
  static snapshot · read-only · run <b style="color:var(--text)">reposcore serve</b> for live audits
</div>
"""

# The live download uses `window.location.href`, which would navigate away from a static file.
DOWNLOAD_SHIM = """
  function download(format) {
    if (!state.report) return;
    const id = state.report.audit_id;
    const payload = (window.__SNAPSHOT__.exports[id] || {})[format] || "";
    const mime = format === "json" ? "application/json" : "text/markdown";
    const name = format === "prompt" ? `${id}-next-build-prompt.md`
               : format === "json" ? `${id}.json` : `${id}.md`;
    const blob = new Blob([payload], { type: mime + ";charset=utf-8" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1500);
  }
"""

FETCH_SHIM = r"""
(function () {
  // Lazy accessor: the dashboard IIFE starts running before the payload assignment below finishes.
  const S = () => window.__SNAPSHOT__ || {};
  const respond = (data, status) => ({
    ok: status < 400,
    status,
    json: async () => data,
    text: async () => (typeof data === "string" ? data : JSON.stringify(data)),
    headers: { get: () => null },
  });
  window.fetch = async function (url, options) {
    if (options && options.method && options.method !== "GET") {
      return respond({ detail: "static snapshot — run `reposcore serve` to launch audits" }, 400);
    }
    const u = new URL(url, location.href);
    const snap = S();
    // Compare on a query-free, slash-trimmed path so file:// and hosted paths both match.
    const path = u.pathname.replace(/\/+$/, "");
    const q = u.searchParams;
    if (path.endsWith("/api/health")) return respond(snap.health || { status: "snapshot" }, 200);
    if (path.endsWith("/api/audits")) return respond(snap.list || { count: 0, audits: [] }, 200);
    let m = path.match(/\/api\/audits\/([^/]+)$/);
    if (m) {
      const report = (snap.reports || {})[m[1]];
      return report ? respond(report, 200) : respond({ detail: "not found" }, 404);
    }
    m = path.match(/\/api\/audits\/([^/]+)\/export$/);
    if (m) {
      const bundle = (snap.exports || {})[m[1]] || {};
      return respond(bundle[q.get("format") || "md"] || "", 200);
    }
    m = path.match(/\/api\/audits\/([^/]+)\/events$/);
    if (m) return respond({ audit_id: m[1], events: ((snap.events || {})[m[1]]) || [] }, 200);
    return respond({ detail: "not in snapshot" }, 404);
  };
  // No streaming in a static file; the UI only opens one when launching a new audit.
  window.EventSource = function () {
    this.close = function () {};
    this.addEventListener = function () {};
  };
})();
"""


def payload_for(report: AuditReport) -> dict:
    """Exactly the JSON the live `GET /api/audits/{id}` returns."""
    payload = json.loads(render_json(report, include_derived=True))
    payload["critical_alert"] = report.alert().model_dump(mode="json")
    document = render_prompt(report)
    payload["next_build_prompt"] = {
        "task_count": len(document.tasks),
        "phases": {p: sum(1 for t in document.tasks if t.phase == p) for p in ("P0", "P1", "P2", "P3")},
        "download_url": f"/api/audits/{report.audit_id}/export?format=prompt",
    }
    return payload


def collect(limit: int = 6, per_target: bool = True) -> dict:
    settings = Settings()
    store = SQLiteStore(settings.db_path)
    reports: dict[str, dict] = {}
    exports: dict[str, dict] = {}
    events: dict[str, list] = {}
    listing: list[dict] = []

    seen_targets: set[str] = set()
    for summary in store.list_audits(limit=100):
        if per_target:
            # One audit per repository keeps the snapshot small and the history tab readable.
            if summary.target_name in seen_targets:
                continue
            seen_targets.add(summary.target_name)
        if len(listing) >= limit:
            break
        audit_id = summary.audit_id
        events[audit_id] = store.events_for(audit_id)
        listing.append(
            {
                "audit_id": audit_id,
                "target_name": summary.target_name,
                "target_uri": summary.target_uri,
                "status": summary.status,
                "overall_score": summary.overall_score,
                "overall_confidence": summary.overall_confidence,
                "grade": summary.grade,
                "production_ready": summary.production_ready,
                "created_at": summary.created_at.isoformat() if summary.created_at else None,
                "completed_at": summary.completed_at.isoformat() if summary.completed_at else None,
            }
        )
        report = store.get_report(audit_id)
        if report is None:
            continue
        reports[audit_id] = payload_for(report)
        exports[audit_id] = {
            "md": render_markdown(report),
            "json": render_json(report, indent=2, include_derived=True),
            "prompt": render_prompt(report).text,
        }

    return {
        "health": {
            "status": "snapshot",
            "version": "2.0.0",
            "schema_version": "2.0-bridge",
            "offline_default": True,
            "sandbox_backend": settings.sandbox_backend,
            "max_concurrency": settings.max_concurrency,
            "pending": 0,
        },
        "list": {"count": len(listing), "audits": listing},
        "reports": reports,
        "exports": exports,
        "events": events,
    }


def build(out: Path, *, limit: int = 6, per_target: bool = True) -> Path:
    html = INDEX.read_text(encoding="utf-8")
    data = collect(limit=limit, per_target=per_target)
    if not data["reports"]:
        raise SystemExit("no stored audits — run `reposcore audit <path>` first")

    # One script block: payload, then the fetch shim, then the untouched dashboard code. Order
    # matters — the IIFE calls fetch() synchronously while the block is still executing.
    payload = "window.__SNAPSHOT__ = " + json.dumps(data, separators=(",", ":")) + ";\n"
    open_tag = html.index("<script>") + len("<script>")
    html = html[:open_tag] + payload + FETCH_SHIM + html[open_tag:]

    if "function download(format)" in html:
        start = html.index("  function download(format)")
        end = html.index('  $("run").addEventListener', start)
        html = html[:start] + DOWNLOAD_SHIM + "\n" + html[end:]

    html = html.replace("</body>", SNAPSHOT_BANNER + "</body>")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a static dashboard snapshot")
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "dashboard_snapshot.html")
    parser.add_argument("--limit", type=int, default=6, help="Max audits to embed")
    parser.add_argument("--all", action="store_true", help="Every stored audit, newest first")
    args = parser.parse_args()
    path = build(args.out, limit=args.limit, per_target=not args.all)
    print(f"wrote {path} ({path.stat().st_size / 1024:.0f} KiB, self-contained)")


if __name__ == "__main__":
    main()
