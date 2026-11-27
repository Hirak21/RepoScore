"""Repository ingestion: local copy or sanitized shallow git clone into an isolated workspace.

The user's original repository is **never** mutated: we always materialise a copy under a
temporary directory and run every scan against that copy.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".turbo",
        ".cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "coverage",
        "htmlcov",
        ".idea",
        ".vscode",
        "vendor",
        "target",
        ".gradle",
        "Pods",
        ".terraform",
    }
)

EXCLUDED_SUFFIXES: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".ico",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".svgz",
        ".mp4",
        ".mov",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".pdf",
        ".lockb",
    }
)

# Lockfiles are excluded from *metrics* but still inspected as artefacts.
LOCKFILES: tuple[str, ...] = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "poetry.lock",
    "requirements.txt",
    "Pipfile.lock",
    "uv.lock",
    "go.sum",
    "Cargo.lock",
    "composer.lock",
)

MAX_BINARY_PROBE_BYTES = 8192

_GIT_URL_RE = re.compile(r"^(?:https?|ssh|git)://[\w.\-:@]+[/~][\w.\-/@]+?(\.git)?/?$")
_CREDENTIALS_RE = re.compile(r"(?P<scheme>https?://)(?P<user>[^/:@\s]+):(?P<pw>[^/@\s]+)@")


class RepoLoadError(RuntimeError):
    """Raised when a target cannot be materialised into an isolated workspace."""


@dataclass
class LoadedRepo:
    """Result of ingestion."""

    root: Path
    target_name: str
    target_uri: str
    sanitized_uri: str
    source_kind: str  # "local" | "git"
    temp_dir: Path | None = None
    source_root: Path | None = None  # user's original path (local sources only)
    files: list[str] = field(default_factory=list)
    total_bytes: int = 0
    truncated: bool = False
    ignored_counts: dict[str, int] = field(default_factory=dict)
    resolved_ref: str | None = None

    @property
    def exec_root(self) -> Path:
        """Root that sandboxed execution should mount read-only.

        Analysis always reads ``root`` (the isolated copy, which excludes node_modules/.venv).
        Execution instead mounts the *original* local directory read-only when it already has
        installed dependencies, so builds/tests can run without a network install. The mount is
        read-only and any writable work happens in an ephemeral copy, so nothing in the user's
        repository is modified.
        """
        if self.source_root is not None:
            for name in ("node_modules", ".venv", "venv", "env"):
                if (self.source_root / name).is_dir():
                    return self.source_root
        return self.root

    @property
    def has_installed_deps(self) -> bool:
        candidates = [self.root] + ([self.source_root] if self.source_root else [])
        return any(
            (candidate / name).is_dir()
            for candidate in candidates
            for name in ("node_modules", ".venv", "venv", "env")
        )

    def cleanup(self) -> None:
        if self.temp_dir and self.temp_dir.exists():
            shutil.rmtree(self.temp_dir, ignore_errors=True)
            self.temp_dir = None


_SCP_URL_RE = re.compile(r"^[\w.\-]+@[\w.\-]+:[\w.\-/]+?(\.git)?/?$")


def is_git_url(target: str) -> bool:
    """True for http(s)://, ssh://, git:// and scp-style ``user@host:path`` remotes only."""
    stripped = target.strip()
    if "://" in stripped:
        scheme = stripped.split("://", 1)[0].lower()
        return scheme in {"http", "https", "ssh", "git"} and bool(_GIT_URL_RE.match(stripped))
    return bool(_SCP_URL_RE.match(stripped))


def sanitize_uri(uri: str) -> str:
    """Strip embedded credentials from a URI before it is logged or persisted."""
    return _CREDENTIALS_RE.sub(lambda m: f"{m.group('scheme')}***REDACTED***@", uri)


def _assert_safe_remote(url: str) -> None:
    parts = urlsplit(url if "://" in url else "ssh://" + url.replace(":", "/", 1))
    if parts.scheme in {"http", "https"} and not parts.hostname:
        raise RepoLoadError("git URL has no hostname")
    if parts.scheme not in {"http", "https", "ssh", "git"}:
        raise RepoLoadError(f"unsupported git URL scheme: {parts.scheme!r}")


def walk_repo(root: Path, max_files: int = 20_000) -> tuple[list[str], int, bool, dict[str, int]]:
    """Walk a repository returning (relative file paths, total bytes, truncated, ignored counts)."""
    files: list[str] = []
    total_bytes = 0
    truncated = False
    ignored: dict[str, int] = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:  # pragma: no cover - defensive
                continue
            if path.suffix.lower() in EXCLUDED_SUFFIXES:
                ignored[path.suffix.lower()] = ignored.get(path.suffix.lower(), 0) + 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if _looks_binary(path):
                ignored["<binary>"] = ignored.get("<binary>", 0) + 1
                continue
            if len(files) >= max_files:
                truncated = True
                break
            files.append(relative)
            total_bytes += size
        if truncated:
            break

    return files, total_bytes, truncated, ignored


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            chunk = handle.read(MAX_BINARY_PROBE_BYTES)
    except OSError:
        return True
    if not chunk:
        return False
    if b"\x00" in chunk:
        return True
    # Heuristic: >30% non-text bytes.
    nontext = sum(1 for byte in chunk if byte < 9 or (13 < byte < 32))
    return nontext / max(len(chunk), 1) > 0.30


class RepoLoader:
    """Materialises a repository into a private temporary workspace."""

    def __init__(
        self,
        max_files: int = 20_000,
        max_bytes: int = 512 * 1024 * 1024,
        clone_depth: int = 1,
        keep_workspace: bool = False,
    ) -> None:
        self.max_files = max_files
        self.max_bytes = max_bytes
        self.clone_depth = clone_depth
        self.keep_workspace = keep_workspace

    def load(self, target: str) -> LoadedRepo:
        target = target.strip()
        if not target:
            raise RepoLoadError("empty target")

        source_path = Path(target).expanduser()
        if source_path.exists():
            return self._load_local(source_path)

        if is_git_url(target):
            return self._load_git(target)

        raise RepoLoadError(
            f"target {target!r} is neither an existing directory nor a valid git URL"
        )

    # ------------------------------------------------------------------ local
    def _load_local(self, source: Path) -> LoadedRepo:
        if source.is_file():
            raise RepoLoadError(f"{source} is a file; pass the repository directory")
        if not os.access(source, os.R_OK | os.X_OK):
            raise RepoLoadError(f"cannot read {source}")

        temp_dir = Path(tempfile.mkdtemp(prefix="reposcore-"))
        destination = temp_dir / "repo"
        try:
            shutil.copytree(
                source,
                destination,
                symlinks=True,
                ignore=shutil.ignore_patterns(*sorted(EXCLUDED_DIRS)),
                dirs_exist_ok=False,
            )
        except (OSError, shutil.Error) as exc:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise RepoLoadError(f"failed to copy {source}: {exc}") from exc

        files, total_bytes, truncated, ignored = walk_repo(destination, self.max_files)
        self._enforce_size_limit(source.stat().st_size, total_bytes, temp_dir)

        return LoadedRepo(
            root=destination,
            target_name=source.resolve().name or "repository",
            target_uri=str(source.resolve()),
            sanitized_uri=sanitize_uri(str(source.resolve())),
            source_kind="local",
            temp_dir=temp_dir,
            source_root=source.resolve(),
            files=files,
            total_bytes=total_bytes,
            truncated=truncated,
            ignored_counts=ignored,
        )

    # -------------------------------------------------------------------- git
    def _load_git(self, url: str) -> LoadedRepo:
        _assert_safe_remote(url)
        sanitized = sanitize_uri(url)
        if not shutil.which("git"):
            raise RepoLoadError("git executable not found; cannot clone remote repository")

        temp_dir = Path(tempfile.mkdtemp(prefix="reposcore-"))
        destination = temp_dir / "repo"
        env = {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "true",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(temp_dir),
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        }
        command = [
            "git",
            "clone",
            "--depth",
            str(max(1, self.clone_depth)),
            "--single-branch",
            "--no-tags",
            "--config",
            "core.symlinks=false",
            "--",
            url,
            str(destination),
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                command,
                capture_output=True,
                text=True,
                timeout=180,
                env=env,
                cwd=str(temp_dir),
            )
        except subprocess.TimeoutExpired as exc:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise RepoLoadError(f"git clone timed out for {sanitized}") from exc

        if proc.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            stderr = sanitize_uri((proc.stderr or "").strip())[:400]
            raise RepoLoadError(f"git clone failed for {sanitized}: {stderr}")

        name = Path(url.rstrip("/").rsplit("/", 1)[-1]).name
        if name.endswith(".git"):
            name = name[:-4]
        files, total_bytes, truncated, ignored = walk_repo(destination, self.max_files)

        return LoadedRepo(
            root=destination,
            target_name=name or "repository",
            target_uri=url,
            sanitized_uri=sanitized,
            source_kind="git",
            temp_dir=temp_dir,
            files=files,
            total_bytes=total_bytes,
            truncated=truncated,
            ignored_counts=ignored,
            resolved_ref=_read_git_ref(destination),
        )

    def _enforce_size_limit(self, source_size: int, copied_bytes: int, temp_dir: Path) -> None:
        if copied_bytes > self.max_bytes or source_size > self.max_bytes:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise RepoLoadError(
                f"repository exceeds the {self.max_bytes // (1024 * 1024)}MB ingestion cap"
            )


def _read_git_ref(root: Path) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover
        return None
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def new_workspace(prefix: str = "reposcore-ws-") -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix + uuid.uuid4().hex[:8] + "-"))
