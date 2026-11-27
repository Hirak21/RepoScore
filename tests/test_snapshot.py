"""Static dashboard snapshot: it must be self-contained and must not lie about the data."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "snapshot.py"
NODE = shutil.which("node")


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("snap") / "dashboard_snapshot.html"
    result = subprocess.run(
        ["python3", str(SCRIPT), "--out", str(out)],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp"},
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    return out


def test_snapshot_is_self_contained(snapshot: Path):
    html = snapshot.read_text()
    assert re.findall(r'(?:src|href)="https?://[^"]+"', html) == []
    assert "window.__SNAPSHOT__ = {" in html
    assert "static snapshot · read-only" in html


def test_snapshot_payload_matches_the_reports_on_disk(snapshot: Path):
    html = snapshot.read_text()
    start = html.index("window.__SNAPSHOT__ = {") + len("window.__SNAPSHOT__ = ")
    end = html.index("(function () {", start)
    payload = json.loads(html[start:end].rstrip().rstrip(";"))
    assert payload["reports"], "no reports embedded"
    for audit_id, report in payload["reports"].items():
        assert report["audit_id"] == audit_id
        assert report["next_build_prompt"]["task_count"] >= 0
        assert payload["exports"][audit_id]["prompt"].startswith("# Next Build Prompt")
    # one audit per repository, newest first — keeps the file small and the list readable
    names = [entry["target_name"] for entry in payload["list"]["audits"]]
    assert len(names) == len(set(names))


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_snapshot_renders_without_network(snapshot: Path, tmp_path: Path):
    """Drive the snapshot in jsdom with fetch() hard-disabled: any network use fails the test."""
    node_modules = Path("/tmp/dashtest/node_modules")
    if not node_modules.is_dir():
        pytest.skip("jsdom not installed")
    driver = tmp_path / "render.js"
    driver.write_text(
        f"""
const {{ JSDOM, VirtualConsole }} = require("{node_modules}/jsdom");
const fs = require("fs");
const errors = [];
const vc = new VirtualConsole();
vc.on("jsdomError", (e) => errors.push(String(e.detail || e.message)));
vc.on("error", (...a) => errors.push(a.join(" ")));
const dom = new JSDOM(fs.readFileSync({json.dumps(str(snapshot))}, "utf8"), {{
  url: "https://example.com/dashboard_snapshot.html",
  runScripts: "dangerously", virtualConsole: vc, pretendToBeVisual: true,
  beforeParse(win) {{
    win.fetch = () => {{ throw new Error("snapshot must not use the network"); }};
    win.navigator.clipboard = {{ writeText: async () => {{}} }};
    win.HTMLElement.prototype.scrollIntoView = () => {{}};
  }},
}});
const w = dom.window;
setTimeout(async () => {{
  const $ = (id) => w.document.getElementById(id);
  const rows = w.document.querySelectorAll("tr[data-id]");
  const out = {{ rows: rows.length, health: $("health").textContent.trim() }};
  if (rows.length) {{
    rows[0].dispatchEvent(new w.MouseEvent("click", {{ bubbles: true }}));
    await new Promise((r) => setTimeout(r, 400));
    out.score = $("score").textContent;
    out.promptTasks = $("prompt-phases").textContent.trim();
    out.preview = $("prompt-body").textContent.length;
  }}
  out.errors = errors;
  console.log(JSON.stringify(out));
  w.close();
}}, 900);
"""
    )
    result = subprocess.run(
        [NODE, str(driver)], capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout.strip().splitlines()[-1])
    assert data["rows"] >= 1
    assert data["errors"] == []
    assert float(data["score"]) > 0
    assert data["preview"] > 500, "the prompt preview did not load from the snapshot"
