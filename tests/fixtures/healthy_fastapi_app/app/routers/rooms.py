"""Room routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from ..deps import require_token
from ..models import Room

router = APIRouter()
_ROOMS: dict[str, Room] = {"r1": Room(id="r1", number="101")}


@router.get("")
def list_rooms() -> list[Room]:
    return list(_ROOMS.values())


@router.post("", dependencies=[Depends(require_token)])
def create_room(room: Room) -> Room:
    _ROOMS[room.id] = room
    return room


@router.delete("/{room_id}", dependencies=[Depends(require_token)])
def delete_room(room_id: str) -> dict[str, str]:
    if room_id not in _ROOMS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Room not found")
    del _ROOMS[room_id]
    return {"deleted": room_id}
