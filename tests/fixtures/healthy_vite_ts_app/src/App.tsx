import { useEffect, useState } from "react";
import { RoomBoard } from "./components/RoomBoard";
import { fetchRooms } from "./api/rooms";
import type { Room } from "./api/types";

export function App() {
  const [rooms, setRooms] = useState<Room[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetchRooms()
      .then((data) => {
        if (!cancelled) setRooms(data);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Unknown error");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return <p role="alert">Could not load rooms: {error}</p>;
  }

  return (
    <main>
      <h1>Rooms</h1>
      <RoomBoard rooms={rooms} />
    </main>
  );
}
