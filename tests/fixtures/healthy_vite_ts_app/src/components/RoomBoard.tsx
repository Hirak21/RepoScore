import type { Room } from "../api/types";

interface RoomBoardProps {
  rooms: Room[];
}

export function RoomBoard({ rooms }: RoomBoardProps) {
  if (rooms.length === 0) {
    return <p>No rooms yet.</p>;
  }
  return (
    <ul className="room-board">
      {rooms.map((room) => (
        <li key={room.id} data-status={room.status}>
          {room.number}
        </li>
      ))}
    </ul>
  );
}
