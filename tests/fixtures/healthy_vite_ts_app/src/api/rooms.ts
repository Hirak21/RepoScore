import { getJson } from "./client";
import type { Room } from "./types";

export function fetchRooms(signal?: AbortSignal): Promise<Room[]> {
  return getJson<Room[]>("/rooms", signal);
}
