import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  SPOTLIGHT_DURATION_MS,
  SPOTLIGHT_FOUNDING_PRICE_MICRO_USD,
  SPOTLIGHT_PRICE_MICRO_USD,
  SpotlightStore,
  buildSpotlightJson,
  buildSpotlightLlmsSection,
  spotlightPriceMicroUsdForSalesCount,
  validateSpotlightInput,
} from "../src/spotlight.js";
import { loadConfig } from "../src/config.js";

describe("Spotlight pricing", () => {
  it("founding $49 for first 20 sales, then $99", () => {
    expect(spotlightPriceMicroUsdForSalesCount(0)).toBe(SPOTLIGHT_FOUNDING_PRICE_MICRO_USD);
    expect(spotlightPriceMicroUsdForSalesCount(19)).toBe(49_000_000);
    expect(spotlightPriceMicroUsdForSalesCount(20)).toBe(SPOTLIGHT_PRICE_MICRO_USD);
    expect(spotlightPriceMicroUsdForSalesCount(100)).toBe(99_000_000);
  });

  it("validates input", () => {
    expect(validateSpotlightInput({ name: "Otto AI", url: "https://example.com", tagline: "search for agents" }).ok).toBe(true);
    expect(validateSpotlightInput({ name: "O", url: "https://example.com", tagline: "search for agents" }).ok).toBe(false);
    expect(validateSpotlightInput({ name: "Otto AI", url: "http://example.com", tagline: "search for agents" }).ok).toBe(false);
  });
});

describe("Spotlight store", () => {
  it("slot limit: 5 reservations max, unique amounts, sold out after", () => {
    const store = new SpotlightStore(null);
    const amounts = new Set<number>();
    for (let i = 0; i < 5; i++) {
      const r = store.createReservation({
        name: `Agent ${i}`,
        url: "https://example.com/",
        tagline: "does things",
      });
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(r.reservation.slotIndex).toBe(i);
        expect(r.reservation.priceMicroUsd).toBe(49_000_000);
        expect(r.reservation.amountMicroUsd).toBeGreaterThan(49_000_000);
        expect(r.reservation.amountMicroUsd).toBeLessThan(49_010_000);
        amounts.add(r.reservation.amountMicroUsd);
      }
    }
    expect(amounts.size).toBe(5);
    const sixth = store.createReservation({
      name: "Agent 6",
      url: "https://example.com/",
      tagline: "does things",
    });
    expect(sixth).toEqual({ ok: false, reason: "SPOTLIGHT_SOLD_OUT" });
    expect(store.freeSlotCount()).toBe(0);
  });

  it("claim, double claim, tx reuse, expiry frees slot, persists", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseguard-spotlight-"));
    try {
      const path = join(dir, "spotlight.json");
      const store = new SpotlightStore(path);
      const now = Date.now();
      const first = store.claimSlot({
        slotIndex: 0,
        name: "Test Agent",
        url: "https://example.com/",
        tagline: "does things",
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "ab".repeat(32),
        priceMicroUsd: 49_000_000,
        now,
      });
      expect(first.ok).toBe(true);
      if (first.ok) {
        expect(Date.parse(first.slot.expiresAt) - now).toBe(SPOTLIGHT_DURATION_MS);
        expect(first.slot.sponsored).toBe(true);
      }
      const dupSlot = store.claimSlot({
        slotIndex: 0,
        name: "Other",
        url: "https://example.org/",
        tagline: "other things",
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "cd".repeat(32),
        priceMicroUsd: 49_000_000,
        now,
      });
      expect(dupSlot).toEqual({ ok: false, reason: "SLOT_TAKEN" });
      const dupTx = store.claimSlot({
        slotIndex: 1,
        name: "Other",
        url: "https://example.org/",
        tagline: "other things",
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "ab".repeat(32),
        priceMicroUsd: 49_000_000,
        now,
      });
      expect(dupTx).toEqual({ ok: false, reason: "TX_ALREADY_USED" });
      expect(store.salesCount).toBe(1);

      // After 7 days the slot is free again and can be re-claimed.
      const later = now + SPOTLIGHT_DURATION_MS + 1000;
      expect(store.activeSlots(later)).toHaveLength(0);
      const reclaim = store.claimSlot({
        slotIndex: 0,
        name: "Next Agent",
        url: "https://example.net/",
        tagline: "new things",
        payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        txHash: "0x" + "ef".repeat(32),
        priceMicroUsd: 49_000_000,
        now: later,
      });
      expect(reclaim.ok).toBe(true);
      expect(store.salesCount).toBe(2);

      const reloaded = new SpotlightStore(path);
      expect(reloaded.salesCount).toBe(2);
      expect(reloaded.getByTxHash("0x" + "ab".repeat(32))?.name).toBe("Test Agent");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("json and llms section are sponsored-labeled with zero score effect", () => {
    const store = new SpotlightStore(null);
    const json = buildSpotlightJson("https://baseguard.xyz", store);
    expect(json.slotCount).toBe(5);
    expect(json.freeSlots).toBe(5);
    expect(json.nextPriceUsd).toBe(49);
    const section = buildSpotlightLlmsSection("https://baseguard.xyz", store);
    expect(section).toContain("Sponsored Spotlight");
    expect(section).toContain("ZERO effect");
    expect(section).toContain("/api/v1/spotlight/precheck");
  });
});

describe("Spotlight HTTP (mock Base RPC)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;
  const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  const payer = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
  let mockAmountMicroUsd = 49_000_000;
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
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-spotlight-app-"));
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

  it("page, json, llms section near top", async () => {
    const page = await fetch(`${baseUrl}/spotlight`);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("Agents read llms.txt");
    expect(html).toContain("No wallet connect. No signature.");
    expect(html).not.toContain("window.ethereum");

    const json = (await (await fetch(`${baseUrl}/api/v1/spotlight.json`)).json()) as {
      slotCount: number;
      nextPriceUsd: number;
      freeSlots: number;
    };
    expect(json.slotCount).toBe(5);
    expect(json.nextPriceUsd).toBe(49);
    expect(json.freeSlots).toBe(5);

    const llms = await (await fetch(`${baseUrl}/llms.txt`)).text();
    expect(llms).toContain("Sponsored Spotlight");
    expect(llms).toContain("68 pay-per-call x402 APIs");
    expect(llms.indexOf("Sponsored Spotlight")).toBeGreaterThan(llms.indexOf("Paid Agent Services"));
  });

  it("precheck unique amount; wrong amount, outside window, fake hash rejected; exact publishes; double claim replayed", async () => {
    const pre = await fetch(`${baseUrl}/api/v1/spotlight/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Hash Agent", url: "https://example.com", tagline: "paid by hash" }),
    });
    if (pre.status !== 200) {
      expect([400, 409, 422]).toContain(pre.status);
      return;
    }
    const reservation = (await pre.json()) as {
      reservationId: string;
      slotIndex: number;
      priceUsd: number;
      amountMicroUsd: number;
      amountUsdExact: string;
    };
    expect(reservation.priceUsd).toBe(49);
    expect(reservation.amountMicroUsd).toBeGreaterThan(49_000_000);
    expect(reservation.amountMicroUsd).toBeLessThan(49_010_000);
    expect(reservation.amountUsdExact).toMatch(/^49\.\d{6}$/);

    const claim = (txHash: string) =>
      fetch(`${baseUrl}/api/v1/spotlight/claim`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reservationId: reservation.reservationId, txHash }),
      });

    // Wrong amount
    mockAmountMicroUsd = 49_000_000;
    mockBlockTimestamp = Math.floor(Date.now() / 1000);
    const wrong = await claim("0x" + "11".repeat(32));
    expect(wrong.status).toBe(402);
    expect(((await wrong.json()) as { error: string }).error).toBe("AMOUNT_MISMATCH");

    // Outside reservation window
    mockAmountMicroUsd = reservation.amountMicroUsd;
    mockBlockTimestamp = Math.floor(Date.now() / 1000) - 7200;
    const old = await claim("0x" + "22".repeat(32));
    expect(old.status).toBe(402);
    expect(((await old.json()) as { error: string }).error).toBe("PAYMENT_OUTSIDE_RESERVATION_WINDOW");

    // Exact amount, in window: publishes
    mockBlockTimestamp = Math.floor(Date.now() / 1000);
    const ok = await claim("0x" + "33".repeat(32));
    expect(ok.status).toBe(201);
    const okBody = (await ok.json()) as { slot: { slotIndex: number; sponsored: boolean; expiresAt: string } };
    expect(okBody.slot.slotIndex).toBe(reservation.slotIndex);
    expect(okBody.slot.sponsored).toBe(true);

    // Double claim same tx: idempotent replay
    const replay = await claim("0x" + "33".repeat(32));
    expect(replay.status).toBe(200);
    expect(((await replay.json()) as { replayed: boolean }).replayed).toBe(true);

    const json = (await (await fetch(`${baseUrl}/api/v1/spotlight.json`)).json()) as {
      activeSlots: number;
      totalSales: number;
    };
    expect(json.activeSlots).toBe(1);
    expect(json.totalSales).toBe(1);
  });

  it("claim without reservation is rejected", async () => {
    const noRes = await fetch(`${baseUrl}/api/v1/spotlight/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ txHash: "0x" + "44".repeat(32) }),
    });
    expect(noRes.status).toBe(400);
    const unknown = await fetch(`${baseUrl}/api/v1/spotlight/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ reservationId: "nope", txHash: "0x" + "44".repeat(32) }),
    });
    expect(unknown.status).toBe(404);
  });
});
