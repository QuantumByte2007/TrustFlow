import { describe, expect, it } from "vitest";
import { castEvents } from "./CastReplay";

describe("castEvents", () => {
  it("reads asciicast v2 and shortens long pauses", () => {
    const cast = [
      JSON.stringify({ version: 2, width: 80, height: 24 }),
      JSON.stringify([0.5, "o", "$ "]),
      JSON.stringify([10.5, "o", "ls\r\n"]),       // the operator thought for 10 s
      JSON.stringify([10.7, "r", "120x40"]),
      '[11.0, "o", "cut',                           // a cut-off last line
    ].join("\n");
    const ev = castEvents(cast, 1.5);
    expect(ev.map((e) => e[1])).toEqual(["o", "o", "r"]);
    expect(ev[1][0]).toBeCloseTo(2.0);               // 0.5 + the 1.5 s cap
    expect(ev[2][0]).toBeCloseTo(2.2);
  });
});
