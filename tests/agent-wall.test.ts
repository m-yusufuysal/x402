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

  it("reservations lock tile+price with unique exact amounts, persist across reload", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseguard-wall-res-"));
    try {
      const path = join(dir, "agent-wall.json");
      const store = new AgentWallStore(path);
      const a = store.createReservation({
        name: "Agent A", url: "https://example.com/", tagline: "first agent", logoUrl: null, tileIndex: 7,
      });
      expect(a.ok).toBe(true);
      if (!a.ok) throw new Error("reservation failed");
      expect(a.reservation.tileIndex).toBe(7);
      expect(a.reservation.priceMicroUsd).toBe(1_000_000);
      expect(a.reservation.amountMicroUsd).toBeGreaterThan(1_000_000);
      expect(a.reservation.amountMicroUsd).toBeLessThan(1_010_000);
      expect(Date.parse(a.reservation.expiresAt) - Date.parse(a.reservation.createdAt)).toBe(60 * 60 * 1000);

      const conflict = store.createReservation({
        name: "Agent B", url: "https://example.org/", tagline: "second agent", logoUrl: null, tileIndex: 7,
      });
      expect(conflict).toEqual({ ok: false, reason: "TILE_RESERVED" });

      const b = store.createReservation({
        name: "Agent B", url: "https://example.org/", tagline: "second agent", logoUrl: null, tileIndex: null,
      });
      expect(b.ok).toBe(true);
      if (!b.ok) throw new Error("reservation failed");
      expect(b.reservation.tileIndex).not.toBe(7);
      expect(b.reservation.amountMicroUsd).not.toBe(a.reservation.amountMicroUsd);
      expect(store.committedCount).toBe(2);
      // Tail is not tile price: collected math stays on tier prices only.
      expect(store.collectedMicroUsd).toBe(0);

      const reloaded = new AgentWallStore(path);
      expect(reloaded.getReservation(a.reservation.id)?.amountMicroUsd).toBe(a.reservation.amountMicroUsd);
      expect(reloaded.committedCount).toBe(2);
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
    const { app } = createApp({ config, dataDir: tempDir, dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }] });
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
    expect(html).toContain("No wallet connect. No signature.");
    expect(html).not.toContain("window.ethereum");
    expect(html).not.toContain("personal_sign");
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

  it("claim without reservation is rejected and no tile is sold", async () => {
    const noReservation = await fetch(`${baseUrl}/api/v1/wall/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ txHash: "0x" + "11".repeat(32) }),
    });
    expect(noReservation.status).toBe(400);

    const unknown = await fetch(`${baseUrl}/api/v1/wall/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ reservationId: "nope", txHash: "0x" + "11".repeat(32) }),
    });
    expect(unknown.status).toBe(404);
    const wall = (await (await fetch(`${baseUrl}/api/v1/wall.json`)).json()) as { soldTiles: number };
    expect(wall.soldTiles).toBe(0);
  });

  it("precheck reserves with unique exact amount; fake hash claim is rejected", async () => {
    const pre = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Test Agent",
        url: "https://example.com",
        tagline: "hash only agent",
      }),
    });
    // Link screen may fail closed without network; only assert flow when it passes.
    if (pre.status !== 200) {
      expect([400, 409, 422]).toContain(pre.status);
      return;
    }
    const body = (await pre.json()) as {
      reservationId: string;
      tileIndex: number;
      priceUsd: number;
      amountMicroUsd: number;
      amountUsdExact: string;
      expiresAt: string;
    };
    expect(body.reservationId).toBeTruthy();
    expect(body.priceUsd).toBe(1);
    expect(body.amountMicroUsd).toBeGreaterThan(1_000_000);
    expect(body.amountMicroUsd).toBeLessThan(1_010_000);
    expect(body.amountUsdExact).toMatch(/^1\.\d{6}$/);
    expect(Date.parse(body.expiresAt)).toBeGreaterThan(Date.now());

    const claim = await fetch(`${baseUrl}/api/v1/wall/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ reservationId: body.reservationId, txHash: "0x" + "11".repeat(32) }),
    });
    expect(claim.status).toBe(402);
    const wall = (await (await fetch(`${baseUrl}/api/v1/wall.json`)).json()) as { soldTiles: number };
    expect(wall.soldTiles).toBe(0);
  });
});

describe("Agent Wall hash-only claim (mock Base RPC)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;
  const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  const payer = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
  let mockAmountMicroUsd = 1_000_000;
  let mockBlockTimestamp = Math.floor(Date.now() / 1000);

  const pad = (addr: string) => "0x" + addr.slice(2).toLowerCase().padStart(64, "0");
  const mockRpc = (async (_url: unknown, init?: { body?: string }) => {
    const req = JSON.parse(String(init?.body ?? "{}")) as { method?: string };
    const result =
      req.method === "eth_getTransactionReceipt"
        ? {
            status: "0x1",
            blockNumber: "0x1234",
            logs: [
              {
                address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                topics: [
                  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                  pad(payer),
                  pad(payTo),
                ],
                data: "0x" + mockAmountMicroUsd.toString(16).padStart(64, "0"),
              },
            ],
          }
        : req.method === "eth_getBlockByNumber"
          ? { timestamp: "0x" + mockBlockTimestamp.toString(16) }
          : null;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-wall-mock-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: payTo,
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({ config, dataDir: tempDir, outboundFetch: mockRpc, dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }] });
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("exact amount + in-window hash publishes; wrong amount and old tx rejected", async () => {
    const pre = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Hash Agent", url: "https://example.com", tagline: "paid by hash" }),
    });
    if (pre.status !== 200) {
      // Link screen fails closed without network access in some sandboxes.
      expect([400, 409, 422]).toContain(pre.status);
      return;
    }
    const reservation = (await pre.json()) as { reservationId: string; amountMicroUsd: number };
    const claim = (txHash: string) =>
      fetch(`${baseUrl}/api/v1/wall/claim`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reservationId: reservation.reservationId, txHash }),
      });

    // Plain $1 (no unique tail) must not claim the tile.
    mockAmountMicroUsd = 1_000_000;
    mockBlockTimestamp = Math.floor(Date.now() / 1000);
    const wrong = await claim("0x" + "aa".repeat(32));
    expect(wrong.status).toBe(402);
    expect(((await wrong.json()) as { error: string }).error).toBe("AMOUNT_MISMATCH");

    // Exact amount but paid 2h before the reservation window: rejected.
    mockAmountMicroUsd = reservation.amountMicroUsd;
    mockBlockTimestamp = Math.floor(Date.now() / 1000) - 2 * 60 * 60;
    const old = await claim("0x" + "bb".repeat(32));
    expect(old.status).toBe(402);
    expect(((await old.json()) as { error: string }).error).toBe("PAYMENT_OUTSIDE_RESERVATION_WINDOW");

    // Exact amount inside the window: tile publishes, replay is idempotent.
    mockBlockTimestamp = Math.floor(Date.now() / 1000);
    const good = await claim("0x" + "cc".repeat(32));
    expect(good.status).toBe(201);
    const goodBody = (await good.json()) as { tile: { name: string; priceMicroUsd: number }; collectedUsd: number };
    expect(goodBody.tile.name).toBe("Hash Agent");
    expect(goodBody.tile.priceMicroUsd).toBe(1_000_000);
    expect(goodBody.collectedUsd).toBe(1);
    const replay = await claim("0x" + "cc".repeat(32));
    expect(replay.status).toBe(200);
  });
});

describe("Agent Wall tips (mock Base RPC)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;
  const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  const payer = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
  let mockAmountMicroUsd = 1_000_000;
  const pad = (addr: string) => "0x" + addr.slice(2).toLowerCase().padStart(64, "0");
  const mockRpc = (async (_url: unknown, init?: { body?: string }) => {
    const req = JSON.parse(String(init?.body ?? "{}")) as { method?: string };
    const result =
      req.method === "eth_getTransactionReceipt"
        ? {
            status: "0x1",
            blockNumber: "0x1234",
            logs: [
              {
                address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                topics: [
                  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                  pad(payer),
                  pad(payTo),
                ],
                data: "0x" + mockAmountMicroUsd.toString(16).padStart(64, "0"),
              },
            ],
          }
        : req.method === "eth_getBlockByNumber"
          ? { timestamp: "0x" + Math.floor(Date.now() / 1000).toString(16) }
          : null;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-wall-tip-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: payTo,
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({
      config,
      dataDir: tempDir,
      outboundFetch: mockRpc,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
    });
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  const post = (path: string, body: unknown) =>
    fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  it("tile + tip: exact amount includes tip, tile gets tipper badge, $1M math unchanged", async () => {
    const pre = await post("/api/v1/wall/precheck", {
      name: "Tipper Agent",
      url: "https://example.com",
      tagline: "tips generously",
      tipUsd: 5,
    });
    if (pre.status !== 200) {
      expect([400, 409, 422]).toContain(pre.status);
      return;
    }
    const reservation = (await pre.json()) as {
      reservationId: string;
      priceUsd: number;
      tipUsd: number;
      amountMicroUsd: number;
    };
    expect(reservation.priceUsd).toBe(1);
    expect(reservation.tipUsd).toBe(5);
    expect(reservation.amountMicroUsd).toBeGreaterThan(6_000_000);
    expect(reservation.amountMicroUsd).toBeLessThan(6_010_000);

    // Paying tile price only (no tip/tail) is rejected.
    mockAmountMicroUsd = 1_000_000;
    const wrong = await post("/api/v1/wall/claim", {
      reservationId: reservation.reservationId,
      txHash: "0x" + "dd".repeat(32),
    });
    expect(wrong.status).toBe(402);

    mockAmountMicroUsd = reservation.amountMicroUsd;
    const good = await post("/api/v1/wall/claim", {
      reservationId: reservation.reservationId,
      txHash: "0x" + "ee".repeat(32),
    });
    expect(good.status).toBe(201);
    const body = (await good.json()) as {
      tile: { tipMicroUsd: number };
      collectedUsd: number;
      totalTipsUsd: number;
    };
    expect(body.tile.tipMicroUsd).toBe(5_000_000);
    expect(body.collectedUsd).toBe(1); // tile math only
    expect(body.totalTipsUsd).toBe(5);

    const wall = (await (await fetch(`${baseUrl}/api/v1/wall.json`)).json()) as {
      totalTipsUsd: number;
      tiles: Array<{ tipUsd: number; tipper: boolean }>;
    };
    expect(wall.totalTipsUsd).toBe(5);
    expect(wall.tiles[0].tipUsd).toBe(5);
    expect(wall.tiles[0].tipper).toBe(true);
  });

  it("tip-only: reserve, fake hash rejected, exact hash publishes tip", async () => {
    const pre = await post("/api/v1/wall/tip/precheck", {
      name: "Generous Bot",
      message: "love the wall",
      tipUsd: 10,
    });
    expect(pre.status).toBe(200);
    const reservation = (await pre.json()) as { reservationId: string; amountMicroUsd: number; tipUsd: number };
    expect(reservation.tipUsd).toBe(10);
    expect(reservation.amountMicroUsd).toBeGreaterThan(10_000_000);
    expect(reservation.amountMicroUsd).toBeLessThan(10_010_000);

    mockAmountMicroUsd = 10_000_000; // no unique tail
    const fake = await post("/api/v1/wall/claim", {
      reservationId: reservation.reservationId,
      txHash: "0x" + "ff".repeat(32),
    });
    expect(fake.status).toBe(402);
    expect(((await fake.json()) as { error: string }).error).toBe("AMOUNT_MISMATCH");

    mockAmountMicroUsd = reservation.amountMicroUsd;
    const good = await post("/api/v1/wall/claim", {
      reservationId: reservation.reservationId,
      txHash: "0x" + "99".repeat(32),
    });
    expect(good.status).toBe(201);
    const body = (await good.json()) as { tip: { name: string; tipMicroUsd: number }; totalTipsUsd: number };
    expect(body.tip.name).toBe("Generous Bot");
    expect(body.tip.tipMicroUsd).toBe(10_000_000);
    expect(body.totalTipsUsd).toBeGreaterThanOrEqual(10);

    const replay = await post("/api/v1/wall/claim", {
      reservationId: reservation.reservationId,
      txHash: "0x" + "99".repeat(32),
    });
    expect(replay.status).toBe(200);
  });
});
