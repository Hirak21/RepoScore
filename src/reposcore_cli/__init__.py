"""Typer CLI adapter."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from typer import Typer


def __getattr__(name: str) -> Any:
    """Lazy re-export so ``python -m reposcore_cli.main`` does not import the module twice."""
    if name == "app":
        from .main import app

        return app
    raise AttributeError(name)


__all__ = ["app"]
