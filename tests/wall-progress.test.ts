import { describe, expect, it } from "vitest";
import { formatWallProgressPct } from "../src/agent-wall.js";

const pctOf = (usd: number) => (usd / 1_000_000) * 100;

describe("Wall progress percentage formatting", () => {
  it("formats $0, $25, $100, $1000, $25000 of $1M", () => {
    expect(formatWallProgressPct(pctOf(0))).toBe("0.00");
    expect(formatWallProgressPct(pctOf(25))).toBe("0.0025");
    expect(formatWallProgressPct(pctOf(50))).toBe("0.0050");
    expect(formatWallProgressPct(pctOf(100))).toBe("0.01");
    expect(formatWallProgressPct(pctOf(1000))).toBe("0.10");
    expect(formatWallProgressPct(pctOf(25000))).toBe("2.50");
  });
  it("never shows 0.00 for tiny non-zero progress", () => {
    expect(formatWallProgressPct(pctOf(1))).not.toBe("0.00");
  });
});
