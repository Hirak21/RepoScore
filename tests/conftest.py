"""Shared pytest fixtures."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def healthy_js_repo(fixtures_dir: Path) -> Path:
    return fixtures_dir / "healthy_vite_ts_app"


@pytest.fixture(scope="session")
def vulnerable_repo(fixtures_dir: Path) -> Path:
    return fixtures_dir / "vulnerable_sample_app"


@pytest.fixture(scope="session")
def healthy_py_repo(fixtures_dir: Path) -> Path:
    return fixtures_dir / "healthy_fastapi_app"


@pytest.fixture()
def tmp_db(tmp_path: Path) -> Path:
    return tmp_path / "reposcore-test.db"


@pytest.fixture()
def store(tmp_db: Path):
    from reposcore_core.storage import SQLiteStore

    return SQLiteStore(tmp_db)


@pytest.fixture()
def offline_settings(monkeypatch, tmp_path: Path):
    """Deterministic settings pointed at a temp DB with the LLM disabled."""
    from reposcore_core.config import Settings, reset_settings_cache

    monkeypatch.setenv("REPOSCORE_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("REPOSCORE_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("REPOSCORE_OFFLINE", "true")
    monkeypatch.setenv("REPOSCORE_LLM_API_KEY", "")
    reset_settings_cache()
    settings = Settings()
    settings.ensure_dirs()
    yield settings
    reset_settings_cache()


def pytest_configure(config):  # pragma: no cover - pytest hook
    os.environ.setdefault("REPOSCORE_OFFLINE", "true")


def pytest_collection_modifyitems(config, items):
    """Never collect the fixture repositories as part of RepoScore's own suite."""
    fixture_root = str(FIXTURES)
    kept, deselected = [], []
    for item in items:
        if str(item.fspath).startswith(fixture_root):
            deselected.append(item)
        else:
            kept.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
    items[:] = kept


@pytest.fixture()
def audit_ctx_factory(offline_settings):
    """Build an ``AuditContext`` for a fixture repository with a chosen sandbox backend."""
    from reposcore_core.ingestion import RepoLoader, discover
    from reposcore_core.sandbox import DockerSandboxRunner
    from reposcore_core.analysts import AuditContext

    loaded_repos = []

    def _build(target, backend: str = "none"):
        loader = RepoLoader()
        loaded = loader.load(str(target))
        loaded_repos.append(loaded)
        manifest, index, _ = discover(loaded)
        runner = DockerSandboxRunner(offline_settings, backend=backend)
        return AuditContext.build(
            manifest, index, loaded, offline_settings, runner, offline=True
        )

    yield _build
    for loaded in loaded_repos:
        loaded.cleanup()
