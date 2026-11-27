"""Safe, stack-aware command profiles.

Only fixed argv lists built here may ever reach the sandbox — analysts never construct shell
strings, and nothing user-controlled is interpolated into a command.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..constants import VIRTUALENV_PYTHONS
from ..schemas.discovery import DiscoveryManifest
from .runner import SandboxCommand


@dataclass
class DetectedTools:
    """What can actually be executed for this repository."""

    node_available: bool = False
    node_modules_present: bool = False
    npm_scripts: dict[str, str] = field(default_factory=dict)
    has_tsconfig: bool = False
    has_vite: bool = False
    python_available: bool = False
    python_interpreter: str | None = None
    pytest_available: bool = False
    package_roots: list[str] = field(default_factory=list)
    python_root: str = "."


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _node_modules_present(root: Path, package_root: str) -> bool:
    candidate = root / package_root / "node_modules"
    try:
        return candidate.is_dir() and any(candidate.iterdir())
    except OSError:  # pragma: no cover - unreadable mount
        return False


def _find_python(root: Path) -> str | None:
    """Prefer a project virtualenv interpreter over the host interpreter."""
    for relative in VIRTUALENV_PYTHONS:
        candidate = root / relative
        if candidate.is_file():
            return str(candidate)
    import shutil
    import sys

    return sys.executable if shutil.which("python3") or shutil.which("python") else None


def detect_tools(manifest: DiscoveryManifest, root: Path) -> DetectedTools:
    tools = DetectedTools()
    root = Path(root)

    for package_root in manifest.package_roots or ["."]:
        package_json = root / package_root / "package.json"
        if package_json.is_file():
            data = _read_json(package_json)
            scripts = data.get("scripts") or {}
            if isinstance(scripts, dict):
                for name, body in scripts.items():
                    tools.npm_scripts.setdefault(str(name), str(body))
            tools.package_roots.append(package_root)
            tools.node_modules_present = tools.node_modules_present or _node_modules_present(
                root, package_root
            )
            tools.has_tsconfig = tools.has_tsconfig or any(
                (root / package_root / name).is_file() for name in ("tsconfig.json",)
            )
            if any(
                (root / package_root / name).is_file()
                for name in ("vite.config.ts", "vite.config.js", "vite.config.mts")
            ):
                tools.has_vite = True

    stack_names = {s.name for s in manifest.stacks}
    tools.has_vite = tools.has_vite or "Vite" in stack_names or "vite" in tools.npm_scripts
    tools.node_available = bool(tools.package_roots)

    if manifest.has_ecosystem("python"):
        tools.python_available = True
        tools.python_interpreter = _find_python(root)
        tools.pytest_available = (
            "pytest" in manifest.test_runners
            or (root / "tests").is_dir()
            or any(Path(f).name == "conftest.py" for f in manifest.test_files)
        )
        for candidate in (".", "backend", "server", "app"):
            if (root / candidate / "pyproject.toml").is_file() or (
                root / candidate / "requirements.txt"
            ).is_file():
                tools.python_root = candidate
                break

    return tools


def _npm_script(tools: DetectedTools, *names: str) -> str | None:
    for name in names:
        if name in tools.npm_scripts:
            return name
    return None


def typecheck_profiles(tools: DetectedTools) -> list[SandboxCommand]:
    """``tsc --noEmit`` / ``mypy`` style checks (read-only mount is enough)."""
    commands: list[SandboxCommand] = []
    if tools.has_tsconfig and tools.node_modules_present:
        commands.append(
            SandboxCommand(
                profile_id="typecheck.tsc",
                argv=["npx", "--no-install", "tsc", "--noEmit"],
                intent="typecheck",
                network="none",
                writable_copy=True,
            )
        )
    if tools.python_available and tools.python_interpreter:
        commands.append(
            SandboxCommand(
                profile_id="typecheck.mypy",
                argv=[tools.python_interpreter, "-m", "mypy", "--ignore-missing-imports", "."],
                intent="typecheck",
                network="none",
                writable_copy=True,
                env={"MYPY_CACHE_DIR": "/tmp/.mypy_cache"},
            )
        )
    return commands


def build_profiles(tools: DetectedTools) -> list[SandboxCommand]:
    """Production-build verification."""
    commands: list[SandboxCommand] = []
    script = _npm_script(tools, "build")
    if script and tools.node_modules_present:
        commands.append(
            SandboxCommand(
                profile_id="functionality.build",
                argv=["npm", "run", script, "--silent"],
                intent="build",
                network="none",
                writable_copy=True,
            )
        )
    elif tools.python_available and tools.python_interpreter and tools.python_root != ".":
        commands.append(
            SandboxCommand(
                profile_id="functionality.import",
                argv=[tools.python_interpreter, "-c", f"import {Path(tools.python_root).name}; print('import ok')"],
                intent="build",
                network="none",
                writable_copy=True,
                env={"PYTHONPATH": "/tmp/work"},
            )
        )
    return commands


def test_profiles(tools: DetectedTools) -> list[SandboxCommand]:
    """Unit-test execution profiles."""
    commands: list[SandboxCommand] = []
    script = _npm_script(tools, "test")
    if script and tools.node_modules_present:
        commands.append(
            SandboxCommand(
                profile_id="testing.npm-test",
                argv=["npm", "run", script, "--silent", "--", "--run"],
                intent="test",
                network="none",
                writable_copy=True,
            )
        )
    if tools.pytest_available and tools.python_interpreter:
        commands.append(
            SandboxCommand(
                profile_id="testing.pytest",
                argv=[
                    tools.python_interpreter,
                    "-m",
                    "pytest",
                    "-q",
                    "--no-header",
                    "-p",
                    "no:cacheprovider",
                ],
                intent="test",
                network="none",
                writable_copy=True,
                env={"PYTHONDONTWRITEBYTECODE": "1"},
            )
        )
    return commands


def lint_profiles(tools: DetectedTools) -> list[SandboxCommand]:
    commands: list[SandboxCommand] = []
    if tools.python_available and tools.python_interpreter:
        commands.append(
            SandboxCommand(
                profile_id="code_quality.ruff",
                argv=[tools.python_interpreter, "-m", "ruff", "check", "--output-format", "concise", "."],
                intent="lint",
                network="none",
                writable_copy=True,
                env={"RUFF_CACHE_DIR": "/tmp/.ruff_cache"},
            )
        )
    if tools.node_modules_present:
        commands.append(
            SandboxCommand(
                profile_id="code_quality.eslint",
                argv=["npx", "--no-install", "eslint", ".", "-f", "unix", "--max-warnings", "9999"],
                intent="lint",
                network="none",
                writable_copy=True,
            )
        )
    return commands


def sast_profiles(manifest: DiscoveryManifest) -> list[SandboxCommand]:
    """Semgrep / bandit profiles — only meaningful inside the polyglot image."""
    commands: list[SandboxCommand] = []
    if manifest.has_ecosystem("python"):
        commands.append(
            SandboxCommand(
                profile_id="security.bandit",
                argv=["bandit", "-r", ".", "-f", "json", "-q"],
                intent="sast",
                network="none",
            )
        )
    if manifest.total_files:
        commands.append(
            SandboxCommand(
                profile_id="security.semgrep",
                argv=["semgrep", "--config", "auto", "--json", "--quiet", "--metrics=off", "."],
                intent="sast",
                network="none",
            )
        )
    return commands


def dep_install_profile(tools: DetectedTools, allow: bool) -> SandboxCommand | None:
    """The *only* profile allowed to use the network, and only when explicitly enabled."""
    if not allow:
        return None
    if tools.package_roots and not tools.node_modules_present:
        return SandboxCommand(
            profile_id="deps.npm-ci",
            argv=["npm", "ci", "--no-audit", "--no-fund"],
            intent="deps",
            network="bridge",
            writable_copy=True,
        )
    if tools.python_available and tools.python_interpreter:
        return SandboxCommand(
            profile_id="deps.pip-install",
            argv=[tools.python_interpreter, "-m", "pip", "install", "-q", "-e", ".[dev]"],
            intent="deps",
            network="bridge",
            writable_copy=True,
        )
    return None


def all_offline_profiles(
    manifest: DiscoveryManifest, tools: DetectedTools
) -> dict[str, list[SandboxCommand]]:
    """Every non-network profile grouped by factor intent."""
    return {
        "security": sast_profiles(manifest),
        "code_quality": typecheck_profiles(tools) + lint_profiles(tools),
        "functionality": build_profiles(tools),
        "testing": test_profiles(tools),
    }
