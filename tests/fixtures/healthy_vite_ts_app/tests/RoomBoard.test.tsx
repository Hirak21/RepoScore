import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { RoomBoard } from "../src/components/RoomBoard";

describe("RoomBoard", () => {
  it("renders an empty state", () => {
    expect(renderToStaticMarkup(<RoomBoard rooms={[]} />)).toContain("No rooms yet.");
  });

  it("renders each room number", () => {
    const html = renderToStaticMarkup(
      <RoomBoard rooms={[{ id: "r1", number: "101", status: "vacant", propertyId: "p1" }]} />,
    );
    expect(html).toContain("101");
  });
});
