"""Milestone 3 gate: sandbox limits, timeout kill, network isolation, no-Docker fallback."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from reposcore_core.config import Settings
from reposcore_core.sandbox import (
    DetectedTools,
    DockerSandboxRunner,
    SandboxCommand,
    SandboxLimits,
    SandboxStatus,
    build_profiles,
    dep_install_profile,
    detect_tools,
    test_profiles as build_test_profiles,
    typecheck_profiles,
)


# --------------------------------------------------------------------- limits
def test_limits_clamped_to_8gb_envelope():
    limits = SandboxLimits.from_settings(Settings())
    assert limits.mem_limit == "1g"
    assert limits.memswap_limit == "1g"
    assert limits.nano_cpus == 1_000_000_000
    assert limits.pids_limit == 128
    assert limits.timeout == 120
    assert limits.as_rlimit_bytes() == 1024**3


@pytest.mark.parametrize(
    "field,value",
    [
        ("mem_limit", "4g"),
        ("pids_limit", 100_000),
        ("nano_cpus", 64_000_000_000),
        ("command_timeout", 99_999),
    ],
)
def test_settings_reject_out_of_envelope_values(field: str, value):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(**{field: value})


def test_settings_accept_values_at_the_envelope_boundary():
    settings = Settings(pids_limit=256, nano_cpus=2_000_000_000, command_timeout=600)
    assert settings.pids_limit == 256
    assert settings.nano_cpus == 2_000_000_000
    assert settings.command_timeout == 600


# ---------------------------------------------------------------- no-docker
def test_graceful_no_docker_fallback(tmp_path: Path):
    def boom():
        raise RuntimeError("Cannot connect to the Docker daemon")

    runner = DockerSandboxRunner(
        Settings(), backend="docker", client_factory=boom
    )
    available, reason = runner.availability()
    assert available is False
    assert "daemon" in reason

    result = runner.run(SandboxCommand(profile_id="testing.pytest", argv=["pytest"]), tmp_path)
    assert result.status is SandboxStatus.SKIPPED_NO_DOCKER
    assert result.skip_reason
    assert result.ran is False


def test_missing_image_is_reported_not_crashed(tmp_path: Path):
    class FakeClient:
        def ping(self):
            return True

        @property
        def images(self):
            raise RuntimeError("image not found")

    runner = DockerSandboxRunner(Settings(), backend="docker", client_factory=FakeClient)
    available, reason = runner.availability()
    assert available is False
    assert "not built" in reason


def test_backend_none_skips_everything(tmp_path: Path):
    runner = DockerSandboxRunner(Settings(), backend="none")
    assert runner.available is False
    result = runner.run(SandboxCommand(profile_id="x", argv=["true"]), tmp_path)
    assert result.status is SandboxStatus.SKIPPED_NO_DOCKER


# --------------------------------------------------------- docker enforcement
class _FakeContainer:
    def __init__(self, kwargs, exit_code=0, stdout=b"ok", stderr=b"", hang=False):
        self.kwargs = kwargs
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.hang = hang
        self.killed = False
        self.removed = False

    def start(self):
        return None

    def wait(self, timeout=None):
        if self.hang:
            raise TimeoutError("read timed out")
        return {"StatusCode": self.exit_code}

    def logs(self, stdout=True, stderr=False):
        return self.stdout if stdout else self.stderr

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        self.removed = force


class _FakeClient:
    def __init__(self, exit_code=0, stdout=b"ok", stderr=b"", hang=False):
        self.containers = SimpleNamespace(create=self._create)
        self._created: list[_FakeContainer] = []
        self._exit_code = exit_code
        self._stdout = stdout
        self._stderr = stderr
        self._hang = hang

    def _create(self, **kwargs):
        container = _FakeContainer(kwargs, self._exit_code, self._stdout, self._stderr, self._hang)
        self._created.append(container)
        return container

    def ping(self):
        return True

    @property
    def images(self):
        return SimpleNamespace(get=lambda name: True)


def _docker_runner(client) -> DockerSandboxRunner:
    runner = DockerSandboxRunner(
        Settings(), backend="docker", client_factory=lambda: client, image="reposcore/sandbox-polyglot:latest"
    )
    assert runner.available is True
    return runner


def test_docker_kwargs_enforce_isolation(tmp_path: Path):
    (tmp_path / "package.json").write_text("{}")
    client = _FakeClient()
    runner = _docker_runner(client)
    runner.run(
        SandboxCommand(profile_id="security.semgrep", argv=["semgrep", "--config", "auto", "."]),
        tmp_path,
    )
    kwargs = client._created[0].kwargs
    assert kwargs["network_mode"] == "none"
    assert kwargs["user"] == "1000:1000"
    assert kwargs["mem_limit"] == "1g"
    assert kwargs["memswap_limit"] == "1g"
    assert kwargs["nano_cpus"] == 1_000_000_000
    assert kwargs["pids_limit"] == 128
    assert kwargs["read_only"] is True
    assert "ALL" in kwargs["cap_drop"]
    assert "no-new-privileges" in kwargs["security_opt"]
    assert kwargs["volumes"][str(tmp_path)]["mode"] == "ro"


def test_container_always_removed_even_on_timeout(tmp_path: Path):
    client = _FakeClient(hang=True)
    runner = _docker_runner(client)
    result = runner.run(SandboxCommand(profile_id="x", argv=["sleep", "999"], timeout=1), tmp_path)
    assert result.status is SandboxStatus.TIMEOUT
    assert result.timed_out is True
    container = client._created[0]
    assert container.killed is True
    assert container.removed is True


def test_container_removed_on_success_and_failure(tmp_path: Path):
    for exit_code, expected in ((0, SandboxStatus.OK), (2, SandboxStatus.FAILED)):
        client = _FakeClient(exit_code=exit_code, stderr=b"boom")
        runner = _docker_runner(client)
        result = runner.run(SandboxCommand(profile_id="x", argv=["false"]), tmp_path)
        assert result.status is expected
        assert client._created[0].removed is True


def test_writable_copy_keeps_host_mount_read_only(tmp_path: Path):
    client = _FakeClient()
    runner = _docker_runner(client)
    runner.run(
        SandboxCommand(
            profile_id="functionality.build",
            argv=["npm", "run", "build"],
            writable_copy=True,
        ),
        tmp_path,
    )
    kwargs = client._created[0].kwargs
    assert kwargs["volumes"][str(tmp_path)]["mode"] == "ro"
    assert kwargs["command"][:2] == ["sh", "-lc"]
    script = kwargs["command"][2]
    assert "/tmp/work" in script and "cp -a /workspace/." in script


def test_output_is_truncated_to_64kb(tmp_path: Path):
    huge = b"x" * (200 * 1024)
    client = _FakeClient(stdout=huge)
    runner = _docker_runner(client)
    result = runner.run(SandboxCommand(profile_id="x", argv=["cat"]), tmp_path)
    assert result.truncated is True
    assert len(result.stdout.encode()) <= 64 * 1024


def test_missing_dependency_is_skipped_not_failed(tmp_path: Path):
    client = _FakeClient(exit_code=1, stderr=b"Error: Cannot find module 'vite'")
    runner = _docker_runner(client)
    result = runner.run(SandboxCommand(profile_id="functionality.build", argv=["npm", "run", "build"]), tmp_path)
    assert result.status is SandboxStatus.SKIPPED_MISSING_DEP
    assert result.skip_reason


# ----------------------------------------------------- subprocess (opt-in) tier
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX rlimits required")
def test_subprocess_backend_timeout_kills_child(tmp_path: Path):
    runner = DockerSandboxRunner(Settings(), backend="subprocess")
    assert runner.available is True
    result = runner.run(
        SandboxCommand(profile_id="x", argv=["python3", "-c", "import time; time.sleep(30)"], timeout=2),
        tmp_path,
    )
    assert result.status is SandboxStatus.TIMEOUT
    assert result.timed_out is True
    assert result.duration_ms < 10_000
    assert "was killed" in result.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX rlimits required")
def test_subprocess_backend_success_and_failure(tmp_path: Path):
    runner = DockerSandboxRunner(Settings(), backend="subprocess")
    ok = runner.run(SandboxCommand(profile_id="ok", argv=["python3", "-c", "print('hello')"]), tmp_path)
    assert ok.status is SandboxStatus.OK
    assert "hello" in ok.stdout

    bad = runner.run(SandboxCommand(profile_id="bad", argv=["python3", "-c", "raise SystemExit(3)"]), tmp_path)
    assert bad.status is SandboxStatus.FAILED
    assert bad.exit_code == 3


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX rlimits required")
def test_subprocess_backend_missing_executable_is_skipped(tmp_path: Path):
    runner = DockerSandboxRunner(Settings(), backend="subprocess")
    result = runner.run(SandboxCommand(profile_id="x", argv=["definitely-not-a-binary-xyz"]), tmp_path)
    assert result.status is SandboxStatus.SKIPPED_MISSING_DEP


def test_subprocess_results_carry_lower_confidence(tmp_path: Path):
    docker_runner = DockerSandboxRunner(Settings(), backend="subprocess")
    assert docker_runner.confidence_weight == 0.9
    docker_backend = DockerSandboxRunner(Settings(), backend="docker")
    assert docker_backend.confidence_weight == 1.0


# --------------------------------------------------------------------- profiles
def test_only_dep_install_profile_may_use_network(fixtures_dir: Path, tmp_path: Path):
    import json

    from reposcore_core.ingestion import RepoLoader, discover

    # A Vite/TS repo *with* installed dependencies (the fixtures never commit node_modules).
    repo = tmp_path / "vite_with_deps"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"scripts": {"build": "vite build", "test": "vitest run"}})
    )
    (repo / "tsconfig.json").write_text("{}")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / ".package-lock.json").write_text("{}")

    loaded = RepoLoader().load(str(repo))
    try:
        manifest, _, _ = discover(loaded)
        # Tool detection runs against the *execution* root, which is where installed
        # dependencies live (the analysis copy excludes node_modules by design).
        assert loaded.exec_root == repo.resolve()
        tools = detect_tools(manifest, loaded.exec_root)
    finally:
        loaded.cleanup()

    assert tools.node_modules_present is True
    assert dep_install_profile(tools, allow=False) is None
    network_profile = dep_install_profile(tools, allow=True)
    assert network_profile is None, "deps are already installed: no network profile needed"

    offline = typecheck_profiles(tools) + build_profiles(tools) + build_test_profiles(tools)
    assert offline, "expected offline profiles for a Vite/TS repo"
    assert all(command.network == "none" for command in offline)

    # Without node_modules there is nothing we may legitimately execute...
    tools.node_modules_present = False
    assert build_profiles(tools) == []
    assert build_test_profiles(tools) == []
    # ...but an explicit opt-in network install profile is offered.
    install = dep_install_profile(tools, allow=True)
    assert install is not None and install.network == "bridge"


def test_no_profile_uses_a_shell_string():
    tools = DetectedTools(
        node_modules_present=True,
        npm_scripts={"build": "vite build", "test": "vitest run"},
        has_tsconfig=True,
        python_available=True,
        python_interpreter="python3",
        pytest_available=True,
    )
    for command in typecheck_profiles(tools) + build_profiles(tools) + build_test_profiles(tools):
        assert isinstance(command.argv, list)
        assert all(";" not in part and "|" not in part for part in command.argv[:1])
        assert command.argv[0] != "sh"


def test_pytest_profile_requires_tests_and_interpreter():
    without = DetectedTools(python_available=True, python_interpreter=None, pytest_available=True)
    assert build_test_profiles(without) == []
    with_pytest = DetectedTools(python_available=True, python_interpreter="python3", pytest_available=True)
    profiles = build_test_profiles(with_pytest)
    assert profiles[0].profile_id == "testing.pytest"
    assert profiles[0].network == "none"
    assert "-q" in profiles[0].argv
