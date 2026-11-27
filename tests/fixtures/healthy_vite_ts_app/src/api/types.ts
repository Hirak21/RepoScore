export type RoomStatus = "vacant" | "occupied" | "cleaning";

export interface Room {
  id: string;
  number: string;
  status: RoomStatus;
  propertyId: string;
}
