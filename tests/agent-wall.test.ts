import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  AgentWallStore,
  WALL_GOAL_MICRO_USD,
  WALL_TIERS,
  WALL_TOTAL_TILES,
  validateWallClaimInput,
  wallPriceMicroUsdForSoldCount,
  wallTierTotalMicroUsd,
} from "../src/agent-wall.js";
import { loadConfig } from "../src/config.js";

describe("Agent Wall tiers", () => {
  it("100,000 tiles sum to exactly $1,000,000", () => {
    expect(WALL_TOTAL_TILES).toBe(100_000);
    expect(WALL_TIERS.reduce((s, t) => s + t.tileCount, 0)).toBe(100_000);
    expect(wallTierTotalMicroUsd()).toBe(WALL_GOAL_MICRO_USD);
    expect(wallTierTotalMicroUsd()).toBe(1_000_000_000_000);
  });

  it("tier prices at boundaries", () => {
    expect(wallPriceMicroUsdForSoldCount(0)).toBe(1_000_000);
    expect(wallPriceMicroUsdForSoldCount(999)).toBe(1_000_000);
    expect(wallPriceMicroUsdForSoldCount(1_000)).toBe(3_000_000);
    expect(wallPriceMicroUsdForSoldCount(9_999)).toBe(3_000_000);
    expect(wallPriceMicroUsdForSoldCount(10_000)).toBe(5_000_000);
    expect(wallPriceMicroUsdForSoldCount(30_000)).toBe(10_000_000);
    expect(wallPriceMicroUsdForSoldCount(60_000)).toBe(14_300_000);
    expect(wallPriceMicroUsdForSoldCount(99_999)).toBe(14_300_000);
    expect(wallPriceMicroUsdForSoldCount(100_000)).toBeNull();
  });
});

describe("Agent Wall store", () => {
  it("rejects double tile claim and tx reuse, persists across reload", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseguard-wall-"));
    try {
      const path = join(dir, "agent-wall.json");
      const store = new AgentWallStore(path);
      const first = store.claimTile({
        index: 42,
        name: "Test Agent",
        url: "https://example.com/",
        tagline: "does things",
        logoUrl: null,
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "ab".repeat(32),
        priceMicroUsd: 1_000_000,
      });
      expect(first.ok).toBe(true);
      const dupTile = store.claimTile({
        index: 42,
        name: "Other",
        url: "https://example.org/",
        tagline: "other things",
        logoUrl: null,
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "cd".repeat(32),
        priceMicroUsd: 1_000_000,
      });
      expect(dupTile).toEqual({ ok: false, reason: "TILE_TAKEN" });
      const dupTx = store.claimTile({
        index: 43,
        name: "Other",
        url: "https://example.org/",
        tagline: "other things",
        logoUrl: null,
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "ab".repeat(32),
        priceMicroUsd: 1_000_000,
      });
      expect(dupTx).toEqual({ ok: false, reason: "TX_ALREADY_USED" });

      const reloaded = new AgentWallStore(path);
      expect(reloaded.soldCount).toBe(1);
      expect(reloaded.getTile(42)?.name).toBe("Test Agent");
      expect(reloaded.getTile(42)?.sponsored).toBe(true);
      expect(reloaded.collectedMicroUsd).toBe(1_000_000);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates claim input", () => {
    expect(validateWallClaimInput({ name: "A", url: "https://example.com", tagline: "hello world" }).ok).toBe(false);
    expect(validateWallClaimInput({ name: "Agent", url: "http://example.com", tagline: "hello world" }).ok).toBe(false);
    expect(validateWallClaimInput({ name: "Agent", url: "https://example.com", tagline: "hello world", tileIndex: 100_000 }).ok).toBe(false);
    expect(validateWallClaimInput({ name: "Agent", url: "https://example.com", tagline: "hello world" }).ok).toBe(true);
  });
});

describe("Agent Wall routes", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-wall-app-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({ config, dataDir: tempDir });
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("GET /wall renders canvas wall with $1,000,000 goal", async () => {
    const res = await fetch(`${baseUrl}/wall`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("Agent Wall");
    expect(html).toContain("wallCanvas");
    expect(html).toContain("$1,000,000");
    expect(html).toContain("100,000");
  });

  it("GET /api/v1/wall.json exposes tiers summing to $1M", async () => {
    const res = await fetch(`${baseUrl}/api/v1/wall.json`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      goalUsd: number;
      grid: { totalTiles: number };
      nextTilePriceUsd: number;
      tiers: Array<{ tileCount: number; priceUsd: number }>;
      tiles: unknown[];
    };
    expect(body.goalUsd).toBe(1_000_000);
    expect(body.grid.totalTiles).toBe(100_000);
    expect(body.nextTilePriceUsd).toBe(1);
    expect(body.tiers.reduce((s, t) => s + t.tileCount * t.priceUsd, 0)).toBe(1_000_000);
    expect(body.tiles).toEqual([]);
  });

  it("llms.txt carries the Sponsored Agent Wall section", async () => {
    const res = await fetch(`${baseUrl}/llms.txt`);
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain("Sponsored Agent Wall");
    expect(text).toContain("ZERO effect on BaseGuard risk scores");
    expect(text).toContain("66 pay-per-call x402 APIs");
  });

  it("fake payment claim is rejected and no tile is sold", async () => {
    const res = await fetch(`${baseUrl}/api/v1/wall/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Fake Agent",
        url: "https://example.com",
        tagline: "totally real agent",
        txHash: "0x" + "11".repeat(32),
        signature: "0x" + "22".repeat(65),
      }),
    });
    expect([402, 403, 422]).toContain(res.status);
    const wall = (await (await fetch(`${baseUrl}/api/v1/wall.json`)).json()) as { soldTiles: number };
    expect(wall.soldTiles).toBe(0);
  });
});
