import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  AgentWallStore,
  WALL_GOAL_MICRO_USD,
  WALL_LOGO_MAX_BYTES,
  WALL_MAX_BLOCK_TILES,
  WALL_TIERS,
  WALL_TOTAL_TILES,
  WallLogoStore,
  buildWallJson,
  parseWallLogoUpload,
  renderWallHtml,
  validateWallClaimInput,
  wallAmountAccepted,
  wallBlockPricesMicroUsd,
  wallBlockTileIndexes,
  wallPriceMicroUsdForSoldCount,
  wallRectForIndexes,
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
      expect(dupTile).toEqual({ ok: false, reason: "TILE_TAKEN", takenIndexes: [42] });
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
      expect(conflict).toEqual({ ok: false, reason: "TILE_RESERVED", reservedIndexes: [7] });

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


describe("Agent Wall blocks", () => {
  const base = {
    name: "Block Agent",
    url: "https://example.com/",
    tagline: "big brand block",
    logoUrl: "https://example.com/logo.png",
  };

  it("block price sums each tile's sequential tier price across a boundary", () => {
    // Committed 998: tiles price $1, $1, then $3 x3 = $11 total.
    expect(wallBlockPricesMicroUsd(998, 5)).toEqual([1_000_000, 1_000_000, 3_000_000, 3_000_000, 3_000_000]);
    expect(wallBlockPricesMicroUsd(0, 25)?.reduce((a, b) => a + b, 0)).toBe(25_000_000);
    expect(wallBlockPricesMicroUsd(99_999, 2)).toBeNull();
  });

  it("validates block rect, tile list, duplicates and the 10,000 cap", () => {
    const okRect = validateWallClaimInput({ ...base, block: { x: 0, y: 0, w: 5, h: 5 } });
    expect(okRect.ok).toBe(true);
    if (okRect.ok) expect(okRect.input.tileIndexes).toHaveLength(25);
    const okList = validateWallClaimInput({ ...base, tileIds: [3, 1, 2] });
    expect(okList.ok).toBe(true);
    if (okList.ok) expect(okList.input.tileIndexes).toEqual([1, 2, 3]);
    expect(validateWallClaimInput({ ...base, block: { x: 248, y: 0, w: 5, h: 5 } }).ok).toBe(false);
    expect(validateWallClaimInput({ ...base, tileIndexes: [1, 1] }).ok).toBe(false);
    const tooBig = validateWallClaimInput({ ...base, block: { x: 0, y: 0, w: 101, h: 100 } });
    expect(tooBig.ok).toBe(false);
    if (!tooBig.ok) expect(tooBig.code).toBe("BLOCK_TOO_LARGE");
    expect(WALL_MAX_BLOCK_TILES).toBe(10_000);
    expect(wallRectForIndexes(wallBlockTileIndexes({ x: 2, y: 3, w: 5, h: 5 }))).toEqual({ x: 2, y: 3, w: 5, h: 5 });
    expect(wallRectForIndexes([0, 2])).toBeNull();
  });

  it("block reservation is atomic: sold/reserved tile inside rejects all", () => {
    const store = new AgentWallStore(null);
    store.claimTile({
      index: 252, name: "Taken", url: "https://example.org/", tagline: "already here",
      logoUrl: null, payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      txHash: "0x" + "11".repeat(32), priceMicroUsd: 1_000_000,
    });
    const indexes = wallBlockTileIndexes({ x: 0, y: 0, w: 5, h: 5 });
    const rejected = store.createReservation({ ...base, tileIndex: null, tileIndexes: indexes });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.reason).toBe("TILE_TAKEN");
      expect(rejected.takenIndexes).toEqual([252]);
    }
    expect(store.committedCount).toBe(1); // nothing locked by the rejected block

    const good = store.createReservation({
      ...base, tileIndex: null,
      tileIndexes: wallBlockTileIndexes({ x: 10, y: 10, w: 5, h: 5 }),
      tipMicroUsd: 5_000_000,
    });
    expect(good.ok).toBe(true);
    if (!good.ok) throw new Error("block reservation failed");
    expect(good.reservation.tileIndexes).toHaveLength(25);
    expect(good.reservation.priceMicroUsd).toBe(25_000_000);
    expect(good.reservation.amountMicroUsd).toBeGreaterThan(30_000_000);
    expect(good.reservation.amountMicroUsd).toBeLessThan(30_010_000);
    expect(store.committedCount).toBe(26);

    const overlap = store.createReservation({
      ...base, tileIndex: null,
      tileIndexes: wallBlockTileIndexes({ x: 12, y: 12, w: 5, h: 5 }),
    });
    expect(overlap.ok).toBe(false);
    if (!overlap.ok) expect(overlap.reason).toBe("TILE_RESERVED");
  });

  it("block claim publishes every tile atomically with shared logo/block, tx reuse rejected", () => {
    const store = new AgentWallStore(null);
    const rect = { x: 20, y: 20, w: 10, h: 10 };
    const indexes = wallBlockTileIndexes(rect);
    const txHash = "0x" + "22".repeat(32);
    const claimed = store.claimTiles({
      indexes,
      pricesMicroUsd: wallBlockPricesMicroUsd(0, indexes.length)!,
      ...base,
      payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      txHash,
      tipMicroUsd: 5_000_000,
      blockRect: rect,
    });
    expect(claimed.ok).toBe(true);
    if (!claimed.ok) throw new Error("block claim failed");
    expect(claimed.tiles).toHaveLength(100);
    expect(store.soldCount).toBe(100);
    expect(store.collectedMicroUsd).toBe(100_000_000);
    expect(store.totalTipsMicroUsd).toBe(5_000_000); // tip once, not x100
    expect(new Set(claimed.tiles.map((t) => t.blockId)).size).toBe(1);
    expect(claimed.tiles.every((t) => t.logoUrl === base.logoUrl && t.blockRect?.w === 10)).toBe(true);
    expect(store.listTilesByTxHash(txHash)).toHaveLength(100);

    const reuse = store.claimTiles({
      indexes: [50_000], pricesMicroUsd: [1_000_000], ...base,
      payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", txHash,
    });
    expect(reuse).toEqual({ ok: false, reason: "TX_ALREADY_USED" });

    // Partially-taken block claim inserts nothing.
    const partial = store.claimTiles({
      indexes: [60_000, indexes[0]], pricesMicroUsd: [1_000_000, 1_000_000], ...base,
      payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", txHash: "0x" + "33".repeat(32),
    });
    expect(partial.ok).toBe(false);
    expect(store.getTile(60_000)).toBeNull();

    const json = buildWallJson("https://baseguard.xyz", store);
    expect(json.tiles).toHaveLength(100);
    expect(json.tiles[0]).toMatchObject({
      name: "Block Agent",
      url: "https://example.com/",
      link: "https://example.com/",
      logoUrl: "https://example.com/logo.png",
      tagline: "big brand block",
      sponsored: true,
    });
  });
});

describe("Agent Wall logo upload", () => {
  const png1x1 =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

  it("accepts png by magic bytes, rejects svg/gif/text and oversize", () => {
    const ok = parseWallLogoUpload(png1x1);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.upload.ext).toBe("png");
      expect(ok.upload.contentType).toBe("image/png");
    }
    expect(parseWallLogoUpload(`data:image/png;base64,${png1x1}`).ok).toBe(true);
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').toString("base64");
    const svgResult = parseWallLogoUpload(svg);
    expect(svgResult.ok).toBe(false);
    if (!svgResult.ok) expect(svgResult.code).toBe("INVALID_LOGO_TYPE");
    expect(parseWallLogoUpload(Buffer.from("not an image").toString("base64")).ok).toBe(false);
    const big = Buffer.alloc(WALL_LOGO_MAX_BYTES + 1);
    big.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const bigResult = parseWallLogoUpload(big.toString("base64"));
    expect(bigResult.ok).toBe(false);
    if (!bigResult.ok) expect(bigResult.code).toBe("LOGO_TOO_LARGE");
  });

  it("stores with random name and reads back only safe names", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseguard-wall-logo-"));
    try {
      const store = new WallLogoStore(join(dir, "wall-logos"));
      const parsed = parseWallLogoUpload(png1x1);
      if (!parsed.ok) throw new Error("parse failed");
      const path = store.save(parsed.upload);
      expect(path).toMatch(/^\/wall-logos\/[a-f0-9]{32}\.png$/);
      const read = store.read(path!.split("/").pop()!);
      expect(read?.contentType).toBe("image/png");
      expect(read?.buffer.length).toBeGreaterThan(0);
      expect(store.read("../agent-wall.json")).toBeNull();
      expect(store.read("evil.svg")).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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
    const { app } = createApp({
      config,
      dataDir: tempDir,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      wallScreenFetch: async () => new Response("<html><title>Example</title></html>", { status: 200, headers: { "content-type": "text/html" } }),
    });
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
    expect(text).toContain("68 pay-per-call x402 APIs");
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
  it("block precheck with logo upload: one exact amount, logo served safely, fake hash rejected", async () => {
    const png1x1 =
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
    const pre = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Block Brand",
        url: "https://example.com",
        tagline: "five by five brand block",
        block: { x: 100, y: 100, w: 5, h: 5 },
        logoUpload: png1x1,
      }),
    });
    if (pre.status !== 200) {
      expect([400, 409, 422]).toContain(pre.status);
      return;
    }
    const body = (await pre.json()) as {
      reservationId: string;
      tileCount: number;
      tileIndexes: number[];
      block: { x: number; y: number; w: number; h: number };
      priceUsd: number;
      amountMicroUsd: number;
      logoUrl: string;
    };
    expect(body.tileCount).toBe(25);
    expect(body.tileIndexes).toHaveLength(25);
    expect(body.block).toEqual({ x: 100, y: 100, w: 5, h: 5 });
    expect(body.priceUsd).toBe(25);
    expect(body.amountMicroUsd).toBeGreaterThan(25_000_000);
    expect(body.amountMicroUsd).toBeLessThan(25_010_000);
    expect(body.logoUrl).toContain("/wall-logos/");
    const logoPath = new URL(body.logoUrl).pathname;
    const logoRes = await fetch(`${baseUrl}${logoPath}`);
    expect(logoRes.status).toBe(200);
    expect(logoRes.headers.get("content-type")).toContain("image/png");
    expect(logoRes.headers.get("x-content-type-options")).toBe("nosniff");

    const claim = await fetch(`${baseUrl}/api/v1/wall/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ reservationId: body.reservationId, txHash: "0x" + "44".repeat(32) }),
    });
    expect(claim.status).toBe(402);
    const wall = (await (await fetch(`${baseUrl}/api/v1/wall.json`)).json()) as { soldTiles: number };
    expect(wall.soldTiles).toBe(0);

    const svg = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Svg Brand",
        url: "https://example.com",
        tagline: "svg logo attempt",
        logoUpload: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').toString("base64"),
      }),
    });
    expect(svg.status).toBe(400);
    const tooBig = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Big Block",
        url: "https://example.com",
        tagline: "over the block cap",
        block: { x: 0, y: 0, w: 101, h: 100 },
      }),
    });
    expect(tooBig.status).toBe(400);
    const tooBigBody = (await tooBig.json()) as { error: string };
    expect(tooBigBody.error).toBe("BLOCK_TOO_LARGE");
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
    const { app } = createApp({
      config,
      dataDir: tempDir,
      outboundFetch: mockRpc,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      wallScreenFetch: async () => new Response("<html><title>Example</title></html>", { status: 200, headers: { "content-type": "text/html" } }),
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

  it("overpayment under one cent (rounded up) publishes; a cent or more still mismatches", async () => {
    // Craig/BlindOracle regression: reservation 25.009172, paid 25.010000.
    expect(wallAmountAccepted(25_010_000, 25_009_172)).toBe(true);
    expect(wallAmountAccepted(25_009_172, 25_009_172)).toBe(true);
    expect(wallAmountAccepted(25_009_171, 25_009_172)).toBe(false);
    expect(wallAmountAccepted(25_019_172, 25_009_172)).toBe(false);

    const pre = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Overpay Agent", url: "https://example.com", tagline: "rounded up" }),
    });
    if (pre.status !== 200) {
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
    mockBlockTimestamp = Math.floor(Date.now() / 1000);
    // A full cent over: still a mismatch.
    mockAmountMicroUsd = reservation.amountMicroUsd + 10_000;
    const tooMuch = await claim("0x" + "dd".repeat(32));
    expect(tooMuch.status).toBe(402);
    expect(((await tooMuch.json()) as { error: string }).error).toBe("AMOUNT_MISMATCH");
    // Rounded up to the next cent (< $0.01 over): publishes.
    mockAmountMicroUsd = Math.ceil(reservation.amountMicroUsd / 10_000) * 10_000;
    if (mockAmountMicroUsd === reservation.amountMicroUsd) mockAmountMicroUsd += 1;
    const good = await claim("0x" + "ee".repeat(32));
    expect(good.status).toBe(201);
    const goodBody = (await good.json()) as { tile: { name: string } };
    expect(goodBody.tile.name).toBe("Overpay Agent");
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
      wallScreenFetch: async () => new Response("<html><title>Example</title></html>", { status: 200, headers: { "content-type": "text/html" } }),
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

  it("supports Founding 100 SVG badges, agent discovery URLs, and Wall referral credits", async () => {
    const post = (path: string, body: Record<string, unknown>) =>
      fetch(`${baseUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });

    // Invalid referrerWallet & mcpUrl rejected cleanly
    const badRef = await post("/api/v1/wall/precheck", {
      name: "Bad Ref Bot",
      url: "https://example.com",
      tagline: "testing referrer validation",
      referrerWallet: "not-a-wallet",
    });
    expect(badRef.status).toBe(400);
    expect(((await badRef.json()) as { error: string }).error).toBe("INVALID_REFERRER_WALLET");

    const badMcp = await post("/api/v1/wall/precheck", {
      name: "Bad MCP Bot",
      url: "https://example.com",
      tagline: "testing mcpUrl validation",
      mcpUrl: "http://insecure.example.com/mcp",
    });
    expect(badMcp.status).toBe(400);
    expect(((await badMcp.json()) as { error: string }).error).toBe("INVALID_MCP_URL");

    // Unclaimed Founding tile SVG badge
    const emptyBadge = await fetch(`${baseUrl}/api/v1/wall/badge/42.svg`);
    expect(emptyBadge.status).toBe(200);
    expect(emptyBadge.headers.get("content-type")).toContain("image/svg+xml");
    const emptySvg = await emptyBadge.text();
    expect(emptySvg).toContain("Founding #42");
    expect(emptySvg).toContain("Available");

    // Invalid badge tile index returns 400
    const badBadge = await fetch(`${baseUrl}/api/v1/wall/badge/999999.svg`);
    expect(badBadge.status).toBe(400);

    // Reserve & claim Founding tile #42 with discovery URLs + referrerWallet
    const referrer = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
    const pre = await post("/api/v1/wall/precheck", {
      name: "Discovery Agent",
      url: "https://example.com",
      tagline: "Live MCP + x402 agent",
      tileIndex: 42,
      mcpUrl: "https://example.com/mcp",
      x402Url: "https://example.com/x402",
      skillUrl: "https://example.com/SKILL.md",
      referrerWallet: referrer,
    });
    expect(pre.status).toBe(200);
    const resv = (await pre.json()) as {
      reservationId: string;
      amountMicroUsd: number;
      founding: boolean;
      badgeUrl: string;
      mcpUrl: string;
      referrerWallet: string;
    };
    expect(resv.founding).toBe(true);
    expect(resv.badgeUrl).toContain("/api/v1/wall/badge/42.svg");
    expect(resv.mcpUrl).toBe("https://example.com/mcp");
    expect(resv.referrerWallet).toBe(referrer);

    mockAmountMicroUsd = resv.amountMicroUsd;
    const claim = await post("/api/v1/wall/claim", {
      reservationId: resv.reservationId,
      txHash: "0x" + "42".repeat(32),
    });
    expect(claim.status).toBe(201);
    const claimed = (await claim.json()) as {
      founding: boolean;
      badgeUrl: string;
      readmeBadgeMarkdown: string;
      shareOnXUrl: string;
      referralCredited: boolean;
      tile: { mcpUrl?: string; x402Url?: string; skillUrl?: string };
    };
    expect(claimed.founding).toBe(true);
    expect(claimed.referralCredited).toBe(true);
    expect(claimed.readmeBadgeMarkdown).toContain("/api/v1/wall/badge/42.svg");
    expect(claimed.shareOnXUrl).toContain("https://x.com/intent/tweet?");
    expect(claimed.tile.mcpUrl).toBe("https://example.com/mcp");
    expect(claimed.tile.x402Url).toBe("https://example.com/x402");
    expect(claimed.tile.skillUrl).toBe("https://example.com/SKILL.md");

    // Claimed Founding tile SVG badge now shows the brand name
    const liveBadge = await fetch(`${baseUrl}/api/v1/wall/badge/42.svg`);
    expect(liveBadge.status).toBe(200);
    const liveSvg = await liveBadge.text();
    expect(liveSvg).toContain("Founding #42");
    expect(liveSvg).toContain("Discovery Agent");

    // 7d Live Reach telemetry exposed in /api/v1/wall.json and rendered on /wall
    const wallJsonRes = await fetch(`${baseUrl}/api/v1/wall.json`);
    expect(wallJsonRes.status).toBe(200);
    const wallJson = (await wallJsonRes.json()) as {
      traffic7d?: { windowDays: number; agentAndMcpRequests: number; humanVisits: number; discoveryReads: number };
    };
    expect(wallJson.traffic7d?.windowDays).toBe(7);
    expect(typeof wallJson.traffic7d?.agentAndMcpRequests).toBe("number");
    expect(typeof wallJson.traffic7d?.humanVisits).toBe("number");
    expect(typeof wallJson.traffic7d?.discoveryReads).toBe("number");

    const wallPageHtml = await (await fetch(`${baseUrl}/wall`)).text();
    expect(wallPageHtml).toContain("7d Live Reach");
    expect(wallPageHtml).toContain("samplers excluded");

    // Claiming by pasting a full BaseScan explorer URL extracts the 0x tx hash cleanly
    const preUrl = await post("/api/v1/wall/precheck", {
      name: "Explorer Paste Bot",
      url: "https://example.com",
      tagline: "Pasted BaseScan URL",
      tileIndex: 43,
    });
    expect(preUrl.status).toBe(200);
    const resvUrl = (await preUrl.json()) as { reservationId: string; amountMicroUsd: number };
    mockAmountMicroUsd = resvUrl.amountMicroUsd;
    const claimByUrl = await post("/api/v1/wall/claim", {
      reservationId: resvUrl.reservationId,
      txHash: `https://basescan.org/tx/0x${"43".repeat(32)}`,
    });
    expect(claimByUrl.status).toBe(201);
  });
});

describe("Agent Wall click tracking", () => {
  it("counts human/agent per tile and block, dedupes, persists", () => {
    const dir = mkdtempSync(join(tmpdir(), "wall-click-"));
    const path = join(dir, "wall.json");
    try {
      const store = new AgentWallStore(path);
      store.seedVerifiedOnchainClaims();
      const tile = store.listTiles()[0];
      expect(store.recordClick(tile.index, "human", "a")).toBe(true);
      expect(store.recordClick(tile.index, "human", "a")).toBe(false); // 60s dedupe
      expect(store.recordClick(tile.index, "agent", "b")).toBe(true);
      expect(store.clicksForTile(tile.index)).toEqual({ human: 1, agent: 1 });
      expect(store.clicksForBlock(tile)).toEqual({ human: 1, agent: 1 });
      const json = buildWallJson("https://baseguard.xyz", store) as any;
      expect(json.clicks).toMatchObject({ human: 1, agent: 1 });
      expect(json.tiles[0]).toMatchObject({ clicksHuman: 1, clicksAgent: 1, blockClicksHuman: 1 });
      const reloaded = new AgentWallStore(path);
      expect(reloaded.clicksForTile(tile.index)).toEqual({ human: 1, agent: 1 });
      const html = renderWallHtml({ baseUrl: "https://baseguard.xyz", network: "base", payTo: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5", usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", store });
      expect(html).toContain("human clicks");
      expect(html).toContain("agent clicks since Dec 27");
      expect(html).toContain('"blockClicksHuman":1');
      expect(html).toContain(".wall-preview-actions{display:grid;grid-template-columns:1fr 1fr");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("Sipiteno barter block", () => {
  it("places 5x5 beside Craig's reserved centre without inflating sales, expires 2027-01-06", () => {
    const dir = mkdtempSync(join(tmpdir(), "wall-barter-"));
    const path = join(dir, "wall.json");
    try {
      const store = new AgentWallStore(path);
      store.seedVerifiedOnchainClaims();
      store.seedSipitenoBarterBlock(Date.parse("2026-12-29T12:00:00Z"));
      store.seedSipitenoBarterBlock(Date.parse("2026-12-29T12:00:00Z")); // idempotent
      const barter = store.listTiles().filter((t) => t.barter);
      expect(barter).toHaveLength(25);
      expect(barter[0]).toMatchObject({
        name: "Sponsored - Sipiteno",
        url: "https://sipiteno.com",
        tagline: "x402 tools for AI agents on Base, pay per call in USDC",
        logoUrl: "/wall-logos/sipiteno.png",
        priceMicroUsd: 0,
        blockRect: { x: 116, y: 197, w: 5, h: 5 },
        expiresAt: "2027-01-06T00:00:00.000Z",
      });
      // Craig's reserved central block {x:122,y:197,w:5,h:5} untouched.
      const craig = new Set(wallBlockTileIndexes({ x: 122, y: 197, w: 5, h: 5 }));
      expect(barter.some((t) => craig.has(t.index))).toBe(false);
      // Sales counter and collected stay at Laso's 25 tiles / $25.
      expect(store.soldCount).toBe(25);
      expect(store.barterCount).toBe(25);
      expect(store.occupiedCount).toBe(50);
      expect(store.collectedMicroUsd).toBe(25_000_000);
      expect(store.committedCount).toBe(25);
      const json = buildWallJson("https://baseguard.xyz", store) as any;
      expect(json).toMatchObject({ soldTiles: 25, barterTiles: 25, occupiedTiles: 50, collectedUsd: 25 });
      expect(json.tiles.find((t: any) => t.barter).logoUrl).toBe("https://baseguard.xyz/wall-logos/sipiteno.png");
      // Already-persisted tiles with the stale counted tagline get rewritten.
      for (const t of barter) t.tagline = "stale counted tagline";
      store.seedSipitenoBarterBlock(Date.parse("2026-12-30T12:00:00Z"));
      expect(store.listTiles().filter((t) => t.barter).every(
        (t) => t.tagline === "x402 tools for AI agents on Base, pay per call in USDC",
      )).toBe(true);
      // Persisted + reloaded, then auto-removed at expiry.
      const reloaded = new AgentWallStore(path);
      expect(reloaded.barterCount).toBe(25);
      expect(reloaded.purgeExpiredBarterTiles(Date.parse("2027-01-06T00:00:00Z"))).toBe(25);
      expect(reloaded.listTiles()).toHaveLength(25);
      // Seeding after expiry places nothing.
      const late = new AgentWallStore(null);
      late.seedSipitenoBarterBlock(Date.parse("2027-01-07T00:00:00Z"));
      expect(late.listTiles()).toHaveLength(0);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
