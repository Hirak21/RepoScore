"""Domain models."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class Room(BaseModel):
    id: str
    number: str = Field(min_length=1, max_length=8)
    status: str = "vacant"

    @field_validator("status")
    @classmethod
    def _allowed_status(cls, value: str) -> str:
        if value not in {"vacant", "occupied", "cleaning"}:
            raise ValueError("invalid status")
        return value
