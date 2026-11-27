"""Central configuration — Pydantic Settings with the 8GB-safe resource envelope."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Hard ceilings from docs/01_ARCHITECTURE_SPEC.md §5 — cannot be raised past these.
MAX_MEM_LIMIT_BYTES = 1024 * 1024 * 1024
MAX_NANO_CPUS = 2_000_000_000
MAX_PIDS = 256
MAX_COMMAND_TIMEOUT = 600
MAX_TOTAL_AUDIT_TIMEOUT = 900
MAX_SNIPPET_BYTES = 64 * 1024


class Settings(BaseSettings):
    """Runtime configuration. Every value may be overridden by env var or `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="REPOSCORE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Storage
    db_path: Path = Path("./data/reposcore.db")
    report_dir: Path = Path("./reports")

    # Sandbox / resource envelope
    sandbox_image: str = "reposcore/sandbox-polyglot:latest"
    mem_limit: str = "1g"
    memswap_limit: str = "1g"
    nano_cpus: int = 1_000_000_000
    pids_limit: int = 128
    command_timeout: int = 120
    total_audit_timeout: int = 600
    allow_dep_install: bool = False
    sandbox_backend: str = "docker"  # docker | subprocess | none
    keep_workspace: bool = False

    # Worker
    max_concurrency: int = 1

    # LLM synthesis
    offline: bool = True
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout: int = 60

    # API
    api_host: str = "127.0.0.1"
    api_port: int = 8787
    max_upload_mb: int = 64

    # Ingestion
    max_repo_files: int = 20_000
    max_repo_bytes: int = 512 * 1024 * 1024
    clone_depth: int = 1

    @field_validator("nano_cpus")
    @classmethod
    def _check_cpus(cls, v: int) -> int:
        if not 100_000_000 <= v <= MAX_NANO_CPUS:
            raise ValueError(f"nano_cpus must be between 0.1 and {MAX_NANO_CPUS // 1_000_000_000} vCPU")
        return v

    @field_validator("pids_limit")
    @classmethod
    def _check_pids(cls, v: int) -> int:
        if not 16 <= v <= MAX_PIDS:
            raise ValueError(f"pids_limit must be between 16 and {MAX_PIDS}")
        return v

    @field_validator("command_timeout")
    @classmethod
    def _check_cmd_timeout(cls, v: int) -> int:
        if not 5 <= v <= MAX_COMMAND_TIMEOUT:
            raise ValueError(f"command_timeout must be between 5 and {MAX_COMMAND_TIMEOUT}s")
        return v

    @field_validator("total_audit_timeout")
    @classmethod
    def _check_total_timeout(cls, v: int) -> int:
        if not 30 <= v <= MAX_TOTAL_AUDIT_TIMEOUT:
            raise ValueError(f"total_audit_timeout must be between 30 and {MAX_TOTAL_AUDIT_TIMEOUT}s")
        return v

    @field_validator("mem_limit", "memswap_limit")
    @classmethod
    def _validate_mem(cls, v: str) -> str:
        _check_mem_ceiling(v)
        return v

    @field_validator("sandbox_backend")
    @classmethod
    def _validate_backend(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in {"docker", "subprocess", "none"}:
            raise ValueError("sandbox_backend must be one of: docker, subprocess, none")
        return v

    @property
    def llm_enabled(self) -> bool:
        """LLM is only used when not offline AND a key is configured."""
        return (not self.offline) and bool(self.llm_api_key)

    def ensure_dirs(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.report_dir.mkdir(parents=True, exist_ok=True)


def _check_mem_ceiling(value: str) -> None:
    units = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}
    raw = value.strip().lower()
    suffix = raw[-1] if raw and raw[-1].isalpha() else "b"
    number = raw[:-1] if raw[-1:].isalpha() else raw
    try:
        amount = float(number) * units.get(suffix, 1)
    except ValueError as exc:  # pragma: no cover - defensive
        raise ValueError(f"invalid memory limit: {value!r}") from exc
    if amount > MAX_MEM_LIMIT_BYTES:
        raise ValueError(
            f"memory limit {value!r} exceeds the 8GB-host ceiling (max 1g per sandbox)"
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
