"""Polyglot discovery manifest."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class LanguageStat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    language: str
    files: int = 0
    bytes: int = 0
    loc: int = 0

    @property
    def share(self) -> float:  # pragma: no cover - convenience
        return float(self.loc)


class DetectedStack(BaseModel):
    """A framework/runtime detected in the repository (possibly a monorepo package)."""

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["frontend", "backend", "fullstack", "database", "devops", "testing", "other"]
    ecosystem: Literal["js", "python", "go", "docker", "config", "other"] = "other"
    package_root: str = "."
    version: str | None = None
    signals: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)


class EntryPoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: Literal["frontend_entry", "server_entry", "cli", "worker", "config", "other"]
    evidence: str = ""


class RouteFile(BaseModel):
    """A file that appears to declare HTTP routes."""

    model_config = ConfigDict(extra="forbid")

    path: str
    ecosystem: Literal["js", "python", "other"] = "other"
    routes_found: int = 0
    mutation_routes: int = 0
    auth_guarded: bool = False
    auth_signals: list[str] = Field(default_factory=list)


class DiscoveryManifest(BaseModel):
    """Typed output of ``ingestion.discovery`` — the map every analyst shares."""

    model_config = ConfigDict(extra="forbid")

    root: str
    target_name: str
    total_files: int = 0
    analyzed_files: int = 0
    total_bytes: int = 0
    total_loc: int = 0
    languages: list[LanguageStat] = Field(default_factory=list)
    stacks: list[DetectedStack] = Field(default_factory=list)
    databases: list[str] = Field(default_factory=list)
    package_roots: list[str] = Field(default_factory=list)
    entry_points: list[EntryPoint] = Field(default_factory=list)
    route_files: list[RouteFile] = Field(default_factory=list)
    auth_candidates: list[str] = Field(default_factory=list)
    upload_handlers: list[str] = Field(default_factory=list)
    test_runners: list[str] = Field(default_factory=list)
    test_files: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    env_example_files: list[str] = Field(default_factory=list)
    ci_files: list[str] = Field(default_factory=list)
    docker_files: list[str] = Field(default_factory=list)
    migrations: list[str] = Field(default_factory=list)
    top_level_dirs: list[str] = Field(default_factory=list)
    ignored_paths: list[str] = Field(default_factory=list)
    truncated: bool = False

    @property
    def stack_names(self) -> list[str]:
        return sorted({s.name for s in self.stacks})

    @property
    def primary_language(self) -> str | None:
        if not self.languages:
            return None
        return max(self.languages, key=lambda entry: entry.loc or entry.files).language

    def has_ecosystem(self, eco: str) -> bool:
        return any(s.ecosystem == eco for s in self.stacks)
