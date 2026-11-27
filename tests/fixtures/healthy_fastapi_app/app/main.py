"""Application entry point."""

from __future__ import annotations

from fastapi import FastAPI

from .routers import rooms

app = FastAPI(title="Ledger API", version="1.2.0")
app.include_router(rooms.router, prefix="/api/rooms", tags=["rooms"])


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
