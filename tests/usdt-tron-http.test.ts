import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { keccak256, type Hex } from "viem";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { PINNED_TRON_PAY_TO } from "../src/payto-pin.js";
import { tronHexToBase58 } from "../src/tron-deposit.js";

const USDT_HEX = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";
const TREASURY_HEX = "03d5db495bee6b315e34212d1e8c5cd43f02a8a1";
const TRANSFER = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const topic = (hex20: string) => "0".repeat(24) + hex20;
const word = (n: bigint) => n.toString(16).padStart(64, "0");
const account = privateKeyToAccount(("0x" + "33".repeat(32)) as Hex);
const PAYER_HEX = account.address.slice(2).toLowerCase();

// txHash -> amount (micro USDT)
const tronTxs = new Map<string, bigint>();

const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
  const u = String(url);
  if (u.includes("trongrid")) {
    const body = JSON.parse(String(init?.body ?? "{}")) as { value?: string };
    const id = String(body.value ?? "").toLowerCase();
    const amount = tronTxs.get(id);
    if (amount === undefined) return new Response("{}", { status: 200 });
    if (u.endsWith("/wallet/gettransactioninfobyid")) {
      return new Response(
        JSON.stringify({
          id,
          blockNumber: 89098444,
          blockTimeStamp: Date.now() - 5_000,
          receipt: { result: "SUCCESS" },
          log: [{ address: USDT_HEX, topics: [TRANSFER, topic(PAYER_HEX), topic(TREASURY_HEX)], data: word(amount) }],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ txID: id, ret: [{ contractRet: "SUCCESS" }] }), { status: 200 });
  }
  // Any EVM RPC: transaction not found.
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: null }), { status: 200 });
}) as typeof fetch;

async function tronSign(message: string): Promise<string> {
  const msg = Buffer.from(message, "utf8");
  const hash = keccak256(Uint8Array.from(Buffer.concat([Buffer.from("\x19TRON Signed Message:\n" + msg.length, "utf8"), msg])));
  return account.sign({ hash });
}

describe("TRON TRC-20 USDT over HTTP (Agent Wall + credits)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-tron-http-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5",
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({
      config,
      dataDir: tempDir,
      outboundFetch: mockFetch,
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
    fetch(baseUrl + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  it("exposes TRON rails on /wall, /api/v1/wall.json and /api/v1/credits/plans, and the /credits selector", async () => {
    const wall = await (await fetch(baseUrl + "/wall")).text();
    expect(wall).toContain(PINNED_TRON_PAY_TO);
    expect(wall).toContain("USDT (TRC-20) on TRON");
    expect(wall).toContain('id="payRail"');
    const wallJson = (await (await fetch(baseUrl + "/api/v1/wall.json")).json()) as { paymentRails: Array<{ id: string; payTo: string }> };
    expect(wallJson.paymentRails.find((r) => r.id === "tron:usdt")?.payTo).toBe(PINNED_TRON_PAY_TO);
    expect(wallJson.paymentRails.some((r) => r.id === "bsc:usdt")).toBe(true);
    const plans = (await (await fetch(baseUrl + "/api/v1/credits/plans")).json()) as { tronPayTo: string; acceptedTronDeposits: { assets: Array<{ contractAddress: string }> } };
    expect(plans.tronPayTo).toBe(PINNED_TRON_PAY_TO);
    expect(plans.acceptedTronDeposits.assets[0].contractAddress).toBe("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
    const credits = await (await fetch(baseUrl + "/credits")).text();
    expect(credits).toContain("TRON (TRC-20)");
    expect(credits).toContain(PINNED_TRON_PAY_TO);
  });

  it("wall: claims a tile with an exact TRC-20 USDT payment, replays idempotently, blocks reuse", async () => {
    const pre = await post("/api/v1/wall/precheck", { name: "Tron Agent", url: "https://example.com", tagline: "paid in TRC-20" });
    expect(pre.status).toBe(200);
    const preBody = (await pre.json()) as { reservationId: string; amountMicroUsd: number; paymentRails: Array<{ id: string }> };
    expect(preBody.paymentRails.some((r) => r.id === "tron:usdt")).toBe(true);

    const wrongAmountTx = "b1".repeat(32);
    tronTxs.set(wrongAmountTx, BigInt(preBody.amountMicroUsd + 1));
    const mismatch = await post("/api/v1/wall/claim", { reservationId: preBody.reservationId, txHash: wrongAmountTx, chain: "tron" });
    expect(mismatch.status).toBe(402);
    expect(((await mismatch.json()) as { error: string }).error).toBe("AMOUNT_MISMATCH");

    const tx = "b2".repeat(32);
    tronTxs.set(tx, BigInt(preBody.amountMicroUsd));
    const claim = await post("/api/v1/wall/claim", { reservationId: preBody.reservationId, txHash: tx, chain: "tron", asset: "usdt" });
    expect(claim.status).toBe(201);
    const replay = await post("/api/v1/wall/claim", { reservationId: preBody.reservationId, txHash: "0x" + tx, chain: "tron" });
    expect(replay.status).toBe(200);
    expect(((await replay.json()) as { replayed: boolean }).replayed).toBe(true);

    // Same TRON payment cannot be reused for prepaid credits.
    const sig = await tronSign(`BaseGuard Credit Topup: ${tx}:new`);
    const reuse = await post("/api/v1/credits/topup", { chain: "tron", asset: "usdt", txHash: tx, signature: sig });
    expect(reuse.status).toBe(409);

    const badRail = await post("/api/v1/wall/claim", { reservationId: preBody.reservationId, txHash: tx, chain: "tron", asset: "usdc" });
    expect(badRail.status).toBe(400);
  });

  it("credits: mints a key for a signed TRC-20 USDT topup and rejects replays and bad signatures", async () => {
    const tx = "c3".repeat(32);
    tronTxs.set(tx, 10_000_000n);
    const message = `BaseGuard Credit Topup: ${tx}:new`;

    const noSig = await post("/api/v1/credits/topup", { chain: "tron", txHash: tx });
    expect(noSig.status).toBe(400);

    const rogue = privateKeyToAccount(("0x" + "44".repeat(32)) as Hex);
    const rogueSig = await rogue.signMessage({ message });
    const badSig = await post("/api/v1/credits/topup", { chain: "tron", asset: "usdt", txHash: tx, signature: rogueSig });
    expect(badSig.status).toBe(403);

    const sig = await tronSign(message);
    const ok = await post("/api/v1/credits/topup", { chain: "tron", txHash: tx.toUpperCase(), signature: sig, message });
    expect(ok.status).toBe(201);
    const body = (await ok.json()) as { apiKey: string; depositChain: string; depositSymbol: string; payer: string };
    expect(body.apiKey).toMatch(/^bg_live_/);
    expect(body.depositChain).toBe("tron");
    expect(body.depositSymbol).toBe("USDT");
    expect(body.payer).toBe(tronHexToBase58(PAYER_HEX));

    const again = await post("/api/v1/credits/topup", { chain: "tron", asset: "usdt", txHash: "0x" + tx, signature: sig });
    expect(again.status).toBe(409);

    // Same TRON payment cannot later buy a wall tile.
    const pre = await post("/api/v1/wall/precheck", { name: "Reuse Agent", url: "https://example.com", tagline: "replay" });
    const preBody = (await pre.json()) as { reservationId: string };
    const wallReuse = await post("/api/v1/wall/claim", { reservationId: preBody.reservationId, txHash: tx, chain: "trx" });
    expect(wallReuse.status).toBe(409);
  });

  it("credits: rejects unsupported TRON assets and unknown TRON transactions", async () => {
    const badAsset = await post("/api/v1/credits/topup", { chain: "tron", asset: "usdc", txHash: "d4".repeat(32), signature: "0x" + "11".repeat(65) });
    expect(badAsset.status).toBe(400);
    const unknown = await post("/api/v1/credits/topup", { chain: "tron", txHash: "d5".repeat(32), signature: "0x" + "11".repeat(65) });
    expect(unknown.status).toBe(402);
    expect(((await unknown.json()) as { error: string }).error).toBe("TX_NOT_FOUND");
  });
});
