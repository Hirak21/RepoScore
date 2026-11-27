"""Cached, read-only view over an ingested repository.

Analysts share one ``SourceIndex`` so every scan reads each file at most once (important on an
8GB host) and so line numbers are always 1-based and consistent with what is reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Iterator, Pattern

MAX_FILE_BYTES = 2 * 1024 * 1024  # do not read anything larger than 2MB into memory

CODE_SUFFIXES: dict[str, str] = {
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".py": "Python",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".sql": "SQL",
    ".sh": "Shell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".md": "Markdown",
    ".css": "CSS",
    ".html": "HTML",
    ".prisma": "Prisma",
    ".vue": "Vue",
    ".svelte": "Svelte",
}

EXECUTABLE_SUFFIXES: frozenset[str] = frozenset(
    {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".rb", ".php"}
)


@dataclass(frozen=True)
class Match:
    path: str
    line: int
    text: str
    groups: tuple[str | None, ...] = ()

    @property
    def group(self) -> str | None:
        """First non-empty capture group, if the pattern had one."""
        return next((g for g in self.groups if g), None)

    def snippet(self, context: int = 0, lines_provider: "SourceIndex | None" = None) -> str:
        if context == 0 or lines_provider is None:
            return self.text.strip()[:400]
        lines = lines_provider.lines(self.path)
        start = max(0, self.line - 1 - context)
        end = min(len(lines), self.line + context)
        return "\n".join(lines[start:end])[:800]


class SourceIndex:
    """Read-only repository index with per-file caching."""

    def __init__(self, root: Path, files: Iterable[str]) -> None:
        self.root = Path(root)
        self.files: list[str] = sorted(files)
        self._file_set = set(self.files)
        self._text: dict[str, str | None] = {}
        self._lines: dict[str, list[str]] = {}

    # ------------------------------------------------------------------ access
    def exists(self, relative: str) -> bool:
        return relative in self._file_set

    def read(self, relative: str) -> str:
        if relative in self._text:
            return self._text[relative] or ""
        text = self._read_disk(relative)
        self._text[relative] = text
        return text or ""

    def _read_disk(self, relative: str) -> str | None:
        path = self.root / relative
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def lines(self, relative: str) -> list[str]:
        if relative not in self._lines:
            self._lines[relative] = self.read(relative).splitlines()
        return self._lines[relative]

    def line_count(self, relative: str) -> int:
        return len(self.lines(relative))

    def byte_size(self, relative: str) -> int:
        try:
            return (self.root / relative).stat().st_size
        except OSError:
            return 0

    # ----------------------------------------------------------------- filters
    def by_suffix(self, *suffixes: str) -> list[str]:
        wanted = {s.lower() for s in suffixes}
        return [f for f in self.files if Path(f).suffix.lower() in wanted]

    def code_files(self) -> list[str]:
        return [f for f in self.files if Path(f).suffix.lower() in EXECUTABLE_SUFFIXES]

    def by_ecosystem(self, ecosystem: str) -> list[str]:
        if ecosystem == "js":
            return self.by_suffix(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
        if ecosystem == "python":
            return self.by_suffix(".py")
        return []

    def matching(self, predicate) -> list[str]:
        return [f for f in self.files if predicate(f)]

    def path_matches(self, pattern: str | Pattern[str]) -> list[str]:
        regex = re.compile(pattern) if isinstance(pattern, str) else pattern
        return [f for f in self.files if regex.search(f)]

    # --------------------------------------------------------------- searching
    def grep(
        self,
        pattern: str | Pattern[str],
        *,
        files: Iterable[str] | None = None,
        flags: int = 0,
        max_matches: int = 5_000,
        skip_tests: bool = False,
    ) -> Iterator[Match]:
        regex = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        pool = files if files is not None else self.files
        count = 0
        for relative in pool:
            if skip_tests and is_test_path(relative):
                continue
            text = self.read(relative)
            if not text:
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                found = regex.search(line)
                if found:
                    yield Match(
                        path=relative,
                        line=number,
                        text=line,
                        groups=tuple(found.groups()),
                    )
                    count += 1
                    if count >= max_matches:
                        return

    def count_matches(self, pattern: str | Pattern[str], *, files: Iterable[str] | None = None) -> int:
        return sum(1 for _ in self.grep(pattern, files=files, max_matches=10_000_000))

    def first_match(self, pattern: str | Pattern[str], **kwargs) -> Match | None:
        for match in self.grep(pattern, max_matches=1, **kwargs):
            return match
        return None

    # ------------------------------------------------------------------ naming
    def basename_index(self) -> dict[str, list[str]]:
        index: dict[str, list[str]] = {}
        for relative in self.files:
            index.setdefault(Path(relative).name, []).append(relative)
        return index

    def top_level(self) -> list[str]:
        tops = {f.split("/", 1)[0] for f in self.files if "/" in f}
        return sorted(tops)


def is_test_path(relative: str) -> bool:
    lowered = relative.lower()
    name = lowered.rsplit("/", 1)[-1]
    if "/tests/" in f"/{lowered}" or "/test/" in f"/{lowered}" or "/__tests__/" in f"/{lowered}":
        return True
    if "/spec/" in f"/{lowered}" or "/e2e/" in f"/{lowered}":
        return True
    if re.search(r"\.(test|spec)\.[a-z0-9]+$", name):
        return True
    if re.match(r"^test_.*\.py$", name) or re.search(r"_test\.py$", name):
        return True
    if name == "conftest.py":
        return True
    return False


@lru_cache(maxsize=64)
def _compile(pattern: str) -> Pattern[str]:
    return re.compile(pattern)


def compile_pattern(pattern: str) -> Pattern[str]:
    return _compile(pattern)
