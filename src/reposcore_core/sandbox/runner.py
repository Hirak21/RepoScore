"""Sandbox execution: resource-capped, network-isolated command runner.

Backends
--------
``docker``      (default) Ephemeral container from ``reposcore/sandbox-polyglot``. Hard caps on
                memory/CPU/PIDs, non-root UID, ``network_mode="none"``, host repo mounted
                **read-only** and copied into an ephemeral ``/tmp/work`` for builds/tests.
                Guaranteed ``kill()`` + ``remove(force=True)`` in ``finally``.
``subprocess``  Opt-in local fallback for hosts with no Docker daemon. Applies rlimits
                (address space, PIDs, CPU) and a hard timeout kill, but the isolation guarantee is
                weaker, so its results are recorded with lower confidence (0.9 vs 1.0).
``none``        Every execution check is skipped as ``SKIPPED_NO_DOCKER``; confidence drops.
"""

from __future__ import annotations

import os
import resource
import shlex
import signal
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from ..config import Settings

MAX_CAPTURE_BYTES = 64 * 1024
SANDBOX_USER = "1000:1000"
SANDBOX_WORKDIR = "/workspace"
SANDBOX_SCRATCH = "/tmp/work"


class SandboxStatus(str, Enum):
    OK = "OK"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    SKIPPED_NO_DOCKER = "SKIPPED_NO_DOCKER"
    SKIPPED_BACKEND = "SKIPPED_BACKEND"
    SKIPPED_MISSING_DEP = "SKIPPED_MISSING_DEP"
    ERROR = "ERROR"

    @property
    def skipped(self) -> bool:
        return self in {
            SandboxStatus.SKIPPED_NO_DOCKER,
            SandboxStatus.SKIPPED_BACKEND,
            SandboxStatus.SKIPPED_MISSING_DEP,
        }


@dataclass(frozen=True)
class SandboxLimits:
    """Hard resource envelope. Mirrors docs/01_ARCHITECTURE_SPEC.md §5."""

    mem_limit: str = "1g"
    memswap_limit: str = "1g"
    nano_cpus: int = 1_000_000_000
    pids_limit: int = 128
    timeout: int = 120

    @classmethod
    def from_settings(cls, settings: Settings) -> SandboxLimits:
        return cls(
            mem_limit=settings.mem_limit,
            memswap_limit=settings.memswap_limit,
            nano_cpus=settings.nano_cpus,
            pids_limit=settings.pids_limit,
            timeout=settings.command_timeout,
        )

    def as_rlimit_bytes(self) -> int:
        units = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}
        raw = self.mem_limit.strip().lower()
        suffix = raw[-1] if raw[-1].isalpha() else "b"
        number = raw[:-1] if raw[-1].isalpha() else raw
        return int(float(number) * units.get(suffix, 1))


@dataclass
class SandboxCommand:
    """One concrete command to execute inside the sandbox."""

    profile_id: str
    argv: list[str]
    intent: str = "check"  # build | test | typecheck | lint | sast | deps | check
    network: str = "none"
    writable_copy: bool = False
    env: dict[str, str] = field(default_factory=dict)
    timeout: int | None = None

    @property
    def command_line(self) -> str:
        return " ".join(shlex.quote(part) for part in self.argv)


@dataclass
class SandboxResult:
    """Outcome of one sandboxed command, with truncated, traceable output."""

    profile_id: str
    status: SandboxStatus
    backend: str
    command: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    skip_reason: str | None = None
    timed_out: bool = False
    truncated: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status is SandboxStatus.OK

    @property
    def ran(self) -> bool:
        return not self.status.skipped and self.status is not SandboxStatus.ERROR

    def output_tail(self, limit: int = 3000) -> str:
        combined = (self.stdout + ("\n" + self.stderr if self.stderr else "")).strip()
        return combined[-limit:]

    def summary_line(self) -> str:
        if self.status.skipped:
            return f"{self.profile_id}: SKIPPED ({self.skip_reason})"
        return f"{self.profile_id}: {self.status.value} exit={self.exit_code} in {self.duration_ms}ms"


def _truncate(text: str) -> tuple[str, bool]:
    """Keep the tail of oversized output (most relevant part of compiler/test logs)."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= MAX_CAPTURE_BYTES:
        return text, False
    return encoded[-MAX_CAPTURE_BYTES:].decode("utf-8", errors="replace"), True


def _looks_like_missing_dep(stderr: str) -> bool:
    markers = (
        "Cannot find module",
        "MODULE_NOT_FOUND",
        "ModuleNotFoundError",
        "No module named",
        "command not found",
        "not found: npx",
        "ENOENT",
        "npm ERR! enoent",
        "is not recognized as an internal or external command",
    )
    return any(marker in stderr for marker in markers)


class DockerSandboxRunner:
    """Runs commands in an ephemeral, resource-capped container (or a documented fallback)."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        image: str | None = None,
        limits: SandboxLimits | None = None,
        backend: str | None = None,
        client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.image = image or self.settings.sandbox_image
        self.limits = limits or SandboxLimits.from_settings(self.settings)
        self.backend = (backend or self.settings.sandbox_backend).lower()
        self._client_factory = client_factory
        self._client: Any | None = None
        self._availability: tuple[bool, str] | None = None

    # ------------------------------------------------------------- availability
    def _docker_client(self) -> Any:
        if self._client is not None:
            return self._client
        if self._client_factory is not None:
            self._client = self._client_factory()
            return self._client
        import docker  # local import: the daemon may be entirely absent

        self._client = docker.from_env(timeout=15)
        return self._client

    def availability(self, refresh: bool = False) -> tuple[bool, str]:
        """``(usable, reason)`` — never raises."""
        if self._availability is not None and not refresh:
            return self._availability

        if self.backend == "none":
            self._availability = (False, "sandbox disabled (backend=none)")
            return self._availability
        if self.backend == "subprocess":
            self._availability = (True, "local subprocess backend (reduced isolation)")
            return self._availability

        try:
            client = self._docker_client()
            client.ping()
        except ImportError:
            self._availability = (False, "python docker SDK not installed")
            return self._availability
        except Exception as exc:  # noqa: BLE001 - any daemon error means "no docker"
            self._availability = (False, f"docker daemon unreachable ({type(exc).__name__})")
            return self._availability

        try:
            client.images.get(self.image)
        except Exception:  # noqa: BLE001
            self._availability = (
                False,
                f"sandbox image {self.image!r} not built (run docker/build_sandbox.sh)",
            )
            return self._availability

        self._availability = (True, "docker sandbox ready")
        return self._availability

    @property
    def available(self) -> bool:
        return self.availability()[0]

    @property
    def confidence_weight(self) -> float:
        """Verification weight granted to results from this backend."""
        return 1.0 if self.backend == "docker" else 0.9

    # --------------------------------------------------------------------- run
    def run(self, command: SandboxCommand, repo_root: Path) -> SandboxResult:
        ok, reason = self.availability()
        if not ok:
            return SandboxResult(
                profile_id=command.profile_id,
                status=SandboxStatus.SKIPPED_NO_DOCKER,
                backend=self.backend,
                command=command.command_line,
                skip_reason=reason,
            )
        if self.backend == "subprocess":
            return self._run_subprocess(command, Path(repo_root))
        return self._run_docker(command, Path(repo_root))

    def run_many(
        self, commands: list[SandboxCommand], repo_root: Path, stop_on_failure: bool = False
    ) -> list[SandboxResult]:
        results: list[SandboxResult] = []
        for command in commands:
            result = self.run(command, repo_root)
            results.append(result)
            if stop_on_failure and result.status is SandboxStatus.FAILED:
                break
        return results

    # ------------------------------------------------------------------ docker
    def _container_kwargs(self, command: SandboxCommand, repo_root: Path) -> dict[str, Any]:
        argv = list(command.argv)
        if command.writable_copy:
            # Host mount stays read-only; the ephemeral scratch copy is writable.
            script = (
                f"mkdir -p {SANDBOX_SCRATCH} && cp -a {SANDBOX_WORKDIR}/. {SANDBOX_SCRATCH}/ && "
                f"cd {SANDBOX_SCRATCH} && exec " + " ".join(shlex.quote(a) for a in argv)
            )
            argv = ["sh", "-lc", script]

        return {
            "image": self.image,
            "command": argv,
            "working_dir": SANDBOX_WORKDIR,
            "user": SANDBOX_USER,
            "network_mode": command.network,
            "mem_limit": self.limits.mem_limit,
            "memswap_limit": self.limits.memswap_limit,
            "nano_cpus": self.limits.nano_cpus,
            "pids_limit": self.limits.pids_limit,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges"],
            "read_only": True,
            "tmpfs": {"/tmp": "rw,exec,size=512m", "/home/sandboxuser": "rw,size=64m"},
            "environment": {"CI": "1", "NODE_ENV": "production", **command.env},
            "volumes": {str(repo_root): {"bind": SANDBOX_WORKDIR, "mode": "ro"}},
            "detach": True,
            "stdin_open": False,
            "tty": False,
            "auto_remove": False,
            "labels": {"app": "reposcore", "profile": command.profile_id},
        }

    def _run_docker(self, command: SandboxCommand, repo_root: Path) -> SandboxResult:
        timeout = command.timeout or self.limits.timeout
        container = None
        started = time.monotonic()
        try:
            client = self._docker_client()
            container = client.containers.create(**self._container_kwargs(command, repo_root))
            container.start()
            try:
                exit_code = container.wait(timeout=timeout)["StatusCode"]
                timed_out = False
            except Exception:  # ReadTimeout / APIError on wait => hard timeout
                timed_out = True
                exit_code = 124
            elapsed = int((time.monotonic() - started) * 1000)
            stdout = _decode(container.logs(stdout=True, stderr=False))
            stderr = _decode(container.logs(stdout=False, stderr=True))
            stdout, cut_a = _truncate(stdout)
            stderr, cut_b = _truncate(stderr)
            status = (
                SandboxStatus.TIMEOUT
                if timed_out
                else (SandboxStatus.OK if exit_code == 0 else SandboxStatus.FAILED)
            )
            if status is SandboxStatus.FAILED and _looks_like_missing_dep(stderr):
                status = SandboxStatus.SKIPPED_MISSING_DEP
            return SandboxResult(
                profile_id=command.profile_id,
                status=status,
                backend="docker",
                command=command.command_line,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=elapsed,
                timed_out=timed_out,
                truncated=cut_a or cut_b,
                skip_reason="dependency not installed in sandbox" if status is SandboxStatus.SKIPPED_MISSING_DEP else None,
            )
        except Exception as exc:  # noqa: BLE001
            return SandboxResult(
                profile_id=command.profile_id,
                status=SandboxStatus.ERROR,
                backend="docker",
                command=command.command_line,
                stderr=f"{type(exc).__name__}: {exc}",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        finally:
            if container is not None:
                try:
                    container.kill()
                except Exception:  # noqa: BLE001 - already stopped
                    pass
                try:
                    container.remove(force=True)
                except Exception:  # noqa: BLE001
                    pass

    # -------------------------------------------------------------- subprocess
    def _run_subprocess(self, command: SandboxCommand, repo_root: Path) -> SandboxResult:
        timeout = command.timeout or self.limits.timeout
        started = time.monotonic()
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(repo_root),
            "CI": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NODE_ENV": "production",
            **command.env,
        }
        mem_bytes = self.limits.as_rlimit_bytes()

        def _limits() -> None:  # pragma: no cover - executed in the child
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
                resource.setrlimit(resource.RLIMIT_NPROC, (self.limits.pids_limit, self.limits.pids_limit))
                resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout + 5))
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            except (ValueError, OSError):
                pass

        try:
            process = subprocess.Popen(  # noqa: S603 - argv list, no shell
                command.argv,
                cwd=str(repo_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                preexec_fn=_limits,
            )
        except FileNotFoundError as exc:
            return SandboxResult(
                profile_id=command.profile_id,
                status=SandboxStatus.SKIPPED_MISSING_DEP,
                backend="subprocess",
                command=command.command_line,
                stderr=str(exc),
                skip_reason=f"executable not available: {exc.filename}",
            )

        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(process)
            stdout, stderr = process.communicate()
            stderr = (stderr or "") + f"\n[reposcore] command exceeded {timeout}s and was killed"
        elapsed = int((time.monotonic() - started) * 1000)
        stdout = stdout or ""
        stderr = stderr or ""
        stdout, cut_a = _truncate(stdout)
        stderr, cut_b = _truncate(stderr)

        exit_code = process.returncode
        if timed_out:
            status = SandboxStatus.TIMEOUT
        elif exit_code == 0:
            status = SandboxStatus.OK
        else:
            status = SandboxStatus.FAILED
            if _looks_like_missing_dep(stderr):
                status = SandboxStatus.SKIPPED_MISSING_DEP
        return SandboxResult(
            profile_id=command.profile_id,
            status=status,
            backend="subprocess",
            command=command.command_line,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=elapsed,
            timed_out=timed_out,
            truncated=cut_a or cut_b,
            skip_reason="dependency not installed locally" if status is SandboxStatus.SKIPPED_MISSING_DEP else None,
        )


def _kill_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):  # pragma: no cover
        try:
            process.kill()
        except Exception:  # noqa: BLE001
            pass


def _decode(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)
