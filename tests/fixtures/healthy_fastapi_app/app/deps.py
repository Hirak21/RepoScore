"""Shared dependencies."""

from __future__ import annotations

import os

from fastapi import Header, HTTPException, status


def require_token(authorization: str | None = Header(default=None)) -> str:
    """Bearer-token guard used by every mutating route."""
    expected = os.getenv("LEDGER_API_TOKEN", "")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server token is not configured",
        )
    if not authorization or authorization != f"Bearer {expected}":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    return authorization
