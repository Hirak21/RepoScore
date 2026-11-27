"""Ingestion: repository materialisation, source indexing and polyglot discovery."""

from .discovery import discover
from .repo_loader import (
    EXCLUDED_DIRS,
    LOCKFILES,
    LoadedRepo,
    RepoLoader,
    RepoLoadError,
    is_git_url,
    sanitize_uri,
    walk_repo,
)
from .source_index import Match, SourceIndex, is_test_path

__all__ = [
    "EXCLUDED_DIRS",
    "LOCKFILES",
    "LoadedRepo",
    "Match",
    "RepoLoadError",
    "RepoLoader",
    "SourceIndex",
    "discover",
    "is_git_url",
    "is_test_path",
    "sanitize_uri",
    "walk_repo",
]
