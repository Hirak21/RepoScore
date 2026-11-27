"""Milestone 2 gate: ingestion isolation + polyglot discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from reposcore_core.ingestion import (
    EXCLUDED_DIRS,
    RepoLoader,
    RepoLoadError,
    SourceIndex,
    discover,
    is_git_url,
    sanitize_uri,
    walk_repo,
)
from reposcore_core.ingestion.source_index import is_test_path


# --------------------------------------------------------------------- loader
def test_local_load_copies_into_isolated_workspace(healthy_js_repo: Path):
    loader = RepoLoader()
    loaded = loader.load(str(healthy_js_repo))
    try:
        assert loaded.source_kind == "local"
        assert loaded.root != healthy_js_repo
        assert loaded.root.is_dir()
        assert str(healthy_js_repo) not in str(loaded.root)
        assert "package.json" in loaded.files
        assert loaded.target_name == "healthy_vite_ts_app"
    finally:
        loaded.cleanup()
    assert not loaded.root.exists()


def test_original_repository_is_never_mutated(healthy_js_repo: Path):
    before = sorted(p.name for p in healthy_js_repo.rglob("*"))
    loaded = RepoLoader().load(str(healthy_js_repo))
    (loaded.root / "INJECTED.txt").write_text("should not leak")
    loaded.cleanup()
    after = sorted(p.name for p in healthy_js_repo.rglob("*"))
    assert before == after
    assert not (healthy_js_repo / "INJECTED.txt").exists()


def test_excluded_directories_are_not_copied(healthy_js_repo: Path, tmp_path: Path):
    noisy = tmp_path / "noisy"
    noisy.mkdir()
    (noisy / "keep.ts").write_text("export const x = 1;\n")
    for name in ("node_modules", "dist", ".git", "__pycache__", ".venv"):
        sub = noisy / name
        sub.mkdir()
        (sub / "junk.js").write_text("var ignored = true;\n")
    loaded = RepoLoader().load(str(noisy))
    try:
        assert "keep.ts" in loaded.files
        assert not any(part in EXCLUDED_DIRS for part in loaded.files)
    finally:
        loaded.cleanup()


def test_missing_target_raises(tmp_path: Path):
    with pytest.raises(RepoLoadError):
        RepoLoader().load(str(tmp_path / "does-not-exist"))
    with pytest.raises(RepoLoadError):
        RepoLoader().load("")


def test_file_target_raises(tmp_path: Path):
    target = tmp_path / "single.txt"
    target.write_text("hi")
    with pytest.raises(RepoLoadError):
        RepoLoader().load(str(target))


def test_uri_sanitization_removes_credentials():
    url = "https://oauth2:ghp_SuperSecretToken123@github.com/acme/app.git"
    sanitized = sanitize_uri(url)
    assert "SuperSecretToken123" not in sanitized
    assert "***REDACTED***" in sanitized
    assert sanitized.startswith("https://")


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/acme/app.git", True),
        ("git@github.com:acme/app.git", True),
        ("ssh://git@host/acme/app", True),
        ("ssh://git@host/acme/app.git", True),
        ("/home/user/project", False),
        ("just-a-name", False),
    ],
)
def test_is_git_url(url: str, expected: bool):
    assert is_git_url(url) is expected


def test_walk_repo_skips_binaries(tmp_path: Path):
    (tmp_path / "a.py").write_text("print('x')\n")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02binary")
    files, total, truncated, ignored = walk_repo(tmp_path)
    assert files == ["a.py"]
    assert total > 0
    assert truncated is False
    assert "<binary>" in ignored or ".bin" in ignored


# ------------------------------------------------------------------ discovery
def test_discovers_vite_react_ts_stack(healthy_js_repo: Path):
    loaded = RepoLoader().load(str(healthy_js_repo))
    try:
        manifest, index, run = discover(loaded)
    finally:
        loaded.cleanup()

    names = set(manifest.stack_names)
    assert {"Vite", "React", "TypeScript"} <= names
    assert "Vitest" in names or "vitest" in manifest.test_runners
    assert manifest.primary_language in {"TypeScript", "JavaScript"}
    assert manifest.total_files > 5
    assert manifest.lockfiles == []  # no lockfile committed in the fixture
    assert any(entry.path == "src/main.tsx" for entry in manifest.entry_points)
    assert "tests/RoomBoard.test.tsx" in manifest.test_files
    assert manifest.ci_files and manifest.ci_files[0].startswith(".github/workflows/")
    assert "Dockerfile" in manifest.docker_files
    assert manifest.env_example_files == [".env.example"]
    assert run.status.value == "OK"
    assert index.exists("package.json")


def test_discovers_vulnerable_node_stack(vulnerable_repo: Path):
    loaded = RepoLoader().load(str(vulnerable_repo))
    try:
        manifest, index, _ = discover(loaded)
    finally:
        loaded.cleanup()

    names = set(manifest.stack_names)
    assert {"Express", "Mongoose", "Multer"} <= names
    assert "Mongoose" in manifest.databases
    assert manifest.upload_handlers == ["server/routes/upload.js"]
    assert "server/routes/guests.js" in {r.path for r in manifest.route_files}
    guests = next(r for r in manifest.route_files if r.path == "server/routes/guests.js")
    assert guests.mutation_routes >= 1
    assert guests.auth_guarded is False
    assert manifest.test_files == []
    assert manifest.ci_files == []
    assert manifest.env_example_files == [".env.example"]


def test_discovers_fastapi_stack(healthy_py_repo: Path):
    loaded = RepoLoader().load(str(healthy_py_repo))
    try:
        manifest, _, _ = discover(loaded)
    finally:
        loaded.cleanup()

    assert "FastAPI" in manifest.stack_names
    assert manifest.primary_language == "Python"
    assert "requirements.txt" in manifest.lockfiles
    assert set(manifest.test_files) == {"tests/test_rooms.py", "tests/conftest.py"}
    assert "pytest" in manifest.test_runners
    assert "app/routers/rooms.py" in manifest.auth_candidates
    rooms = next(r for r in manifest.route_files if r.path == "app/routers/rooms.py")
    assert rooms.auth_guarded is True
    assert rooms.mutation_routes == 2


def test_monorepo_package_roots(tmp_path: Path):
    client = tmp_path / "client"
    server = tmp_path / "server"
    client.mkdir()
    server.mkdir()
    (client / "package.json").write_text('{"dependencies": {"react": "^18", "vite": "^5"}}')
    (server / "package.json").write_text('{"dependencies": {"express": "^4"}}')
    loaded = RepoLoader().load(str(tmp_path))
    try:
        manifest, _, _ = discover(loaded)
    finally:
        loaded.cleanup()
    assert "client" in manifest.package_roots
    assert "server" in manifest.package_roots
    roots = {s.name: s.package_root for s in manifest.stacks}
    assert roots["React"] == "client"
    assert roots["Express"] == "server"


def test_source_index_grep_reports_one_based_lines(vulnerable_repo: Path):
    loaded = RepoLoader().load(str(vulnerable_repo))
    try:
        index = SourceIndex(loaded.root, loaded.files)
        match = index.first_match(r"origin:\s*\"\*\"")
        assert match is not None
        assert match.path == "server/index.js"
        assert match.line >= 1
        assert index.lines(match.path)[match.line - 1] == match.text
        assert index.count_matches(r"dangerouslySetInnerHTML") == 1
    finally:
        loaded.cleanup()


@pytest.mark.parametrize(
    "path,expected",
    [
        ("tests/test_rooms.py", True),
        ("src/__tests__/App.test.tsx", True),
        ("e2e/login.spec.ts", True),
        ("app/main.py", False),
        ("src/components/RoomBoard.tsx", False),
    ],
)
def test_is_test_path(path: str, expected: bool):
    assert is_test_path(path) is expected


# ------------------------------------------------------------------ git sources
def test_git_clone_failure_is_reported_with_sanitized_credentials(monkeypatch):
    import subprocess as sp

    def fake_run(*args, **kwargs):
        return sp.CompletedProcess(
            args=args[0],
            returncode=128,
            stdout="",
            stderr="fatal: Authentication failed for 'https://oauth2:ghp_SuperSecret123@host/app.git'",
        )

    monkeypatch.setattr(sp, "run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/git")
    with pytest.raises(RepoLoadError) as excinfo:
        RepoLoader().load("https://oauth2:ghp_SuperSecret123@host/app.git")
    message = str(excinfo.value)
    assert "ghp_SuperSecret123" not in message
    assert "***REDACTED***" in message or "Authentication failed" in message


def test_git_clone_success_uses_safe_flags(monkeypatch, tmp_path):
    import subprocess as sp

    captured: dict = {}

    def fake_run(cmd, **kwargs):
        if cmd[1:2] == ["-C"]:  # the later `git rev-parse HEAD` probe
            return sp.CompletedProcess(args=cmd, returncode=0, stdout="deadbeef\n", stderr="")
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env", {})
        destination = Path(cmd[-1])
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "package.json").write_text('{"dependencies": {"express": "^4"}}')
        (destination / "server.js").write_text("app.get('/', (q,s)=>s.json({}))\n")
        return sp.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(sp, "run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/git")

    loaded = RepoLoader().load("https://github.com/acme/app.git")
    try:
        assert loaded.source_kind == "git"
        assert loaded.target_name == "app"
        assert "package.json" in loaded.files
    finally:
        loaded.cleanup()

    cmd = captured["cmd"]
    assert cmd[:2] == ["git", "clone"]
    assert "--depth" in cmd and "--single-branch" in cmd and "--no-tags" in cmd
    assert captured["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert captured["env"]["GIT_ASKPASS"] == "true"


def test_git_remote_without_git_binary_fails_clearly(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    with pytest.raises(RepoLoadError, match="git executable not found"):
        RepoLoader().load("https://github.com/acme/app.git")
