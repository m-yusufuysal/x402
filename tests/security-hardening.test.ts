import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import {
  PINNED_EVM_PAY_TO,
  PINNED_SOLANA_PAY_TO,
  assertPinnedPayTo,
  checkPinnedPayTo,
} from "../src/payto-pin.js";
import { verifyBaseUsdcDepositTx } from "../src/credits.js";
import { AgentWallStore, renderWallHtml } from "../src/agent-wall.js";

describe("payTo pin integrity", () => {
  it("accepts the pinned wallets, rejects any other", () => {
    expect(checkPinnedPayTo({ evmPayTo: PINNED_EVM_PAY_TO, solanaPayTo: PINNED_SOLANA_PAY_TO }).ok).toBe(true);
    expect(checkPinnedPayTo({ evmPayTo: PINNED_EVM_PAY_TO.toLowerCase() }).ok).toBe(true);
    expect(checkPinnedPayTo({ evmPayTo: "0x000000000000000000000000000000000000dEaD" }).ok).toBe(false);
    expect(checkPinnedPayTo({ solanaPayTo: "11111111111111111111111111111111" }).ok).toBe(false);
    expect(
      checkPinnedPayTo({ env: { X402_SOLANA_PAY_TO: "11111111111111111111111111111111" } as NodeJS.ProcessEnv }).ok
    ).toBe(false);
    expect(() => assertPinnedPayTo({ evmPayTo: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" })).toThrow(
      /SECURITY-ALARM/
    );
  });

  it("loadConfig fails closed on mainnet when pin enforcement is on and env is tampered", () => {
    expect(() =>
      loadConfig({
        X402_NETWORK: "base",
        X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        BASEGUARD_ENFORCE_PAYTO_PIN: "1",
      })
    ).toThrow(/SECURITY-ALARM/);
    const ok = loadConfig({
      X402_NETWORK: "base",
      X402_PAY_TO: PINNED_EVM_PAY_TO,
      SOLANA_PAY_TO: PINNED_SOLANA_PAY_TO,
      BASEGUARD_ENFORCE_PAYTO_PIN: "1",
    });
    expect(ok.payTo).toBe(PINNED_EVM_PAY_TO);
  });
});

describe("RPC quorum for deposit verification", () => {
  const TX = "0x" + "cd".repeat(32);
  const json = (result: unknown) =>
    new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  const transferLog = (to: string, amount: bigint) => ({
    address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    topics: [
      "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
      "0x00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8",
      "0x000000000000000000000000" + to.toLowerCase().replace(/^0x/, ""),
    ],
    data: "0x" + amount.toString(16).padStart(64, "0"),
  });

  it("a single lying RPC cannot fabricate a deposit", async () => {
    // One RPC claims a $5 deposit to payTo; the others say no such tx / no logs.
    const fetchImpl = (async (u: string | URL | Request, init?: RequestInit) => {
      const url = String(u);
      const body = typeof init?.body === "string" ? init.body : "";
      if (body.includes("eth_getBlockByNumber"))
        return json({ timestamp: "0x" + Math.floor(Date.now() / 1000).toString(16) });
      if (url.includes("mainnet.base.org"))
        return json({ status: "0x1", blockNumber: "0x501", logs: [transferLog(PINNED_EVM_PAY_TO, 5_000_000n)] });
      if (url.includes("publicnode")) return json(null);
      return json({ status: "0x1", blockNumber: "0x501", logs: [] });
    }) as typeof fetch;
    const r = await verifyBaseUsdcDepositTx({ txHash: TX, payTo: PINNED_EVM_PAY_TO, fetchImpl });
    expect(r.ok).toBe(false);
  });

  it("two agreeing RPCs verify a real deposit", async () => {
    const fetchImpl = (async (_u: string | URL | Request, init?: RequestInit) => {
      const body = typeof init?.body === "string" ? init.body : "";
      if (body.includes("eth_getBlockByNumber"))
        return json({ timestamp: "0x" + Math.floor(Date.now() / 1000).toString(16) });
      return json({ status: "0x1", blockNumber: "0x501", logs: [transferLog(PINNED_EVM_PAY_TO, 5_000_000n)] });
    }) as typeof fetch;
    const r = await verifyBaseUsdcDepositTx({ txHash: TX, payTo: PINNED_EVM_PAY_TO, fetchImpl });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.depositedMicroUsd).toBe(5_000_000);
  });
});

describe("wall page English + XSS escaping", () => {
  it("custom English file picker, no native locale button, escaped tile fields", () => {
    const store = new AgentWallStore(null);
    store.claimTile({
      index: 0,
      name: "<script>alert(1)</script>",
      url: "https://example.com/?a=\"b\"",
      tagline: "<img src=x onerror=alert(2)>",
      logoUrl: null,
      payer: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      txHash: "0x" + "11".repeat(32),
      priceMicroUsd: 1_000_000,
    });
    const html = renderWallHtml({
      baseUrl: "https://baseguard.xyz",
      network: "base",
      payTo: PINNED_EVM_PAY_TO,
      usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      store,
    });
    expect(html).toContain("Choose file");
    expect(html).toContain("No file chosen");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x onerror");
    expect(html).toContain("&lt;script&gt;");
  });
});

describe("admin lockout + payTo surface consistency", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-sec-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: PINNED_EVM_PAY_TO,
      SOLANA_PAY_TO: PINNED_SOLANA_PAY_TO,
      X402_NETWORK: "base",
      ADMIN_API_KEY: "test-admin-key-0123456789abcdef",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({
      config,
      keyless: { enabled: false },
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      wallScreenFetch: async () => new Response("<html><title>Example</title></html>", { status: 200, headers: { "content-type": "text/html" } }),
    } as never);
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

  it("every payment surface shows the pinned payTo", async () => {
    const root = await (await fetch(`${baseUrl}/`)).text();
    expect(root).toContain(PINNED_EVM_PAY_TO);
    const llms = await (await fetch(`${baseUrl}/llms.txt`)).text();
    // Any EVM address named in llms.txt as a payment target must be pinned;
    // at minimum no foreign payTo-style address may appear next to "payTo".
    expect(llms).not.toMatch(/payTo[^\n]*0x(?!aE4B6B1CbDAe767D27d2C5D906FF578f60b584D5)[0-9a-fA-F]{40}/);
    const wall = await (await fetch(`${baseUrl}/wall`)).text();
    expect(wall).toContain(PINNED_EVM_PAY_TO);
    expect(wall).toContain("Choose file");
    const pre = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Sec Test", url: "https://example.com", tagline: "security test tile" }),
    });
    expect(pre.status).toBe(200);
    const preBody = (await pre.json()) as { payTo: string; eip681: string };
    expect(preBody.payTo).toBe(PINNED_EVM_PAY_TO);
    expect(preBody.eip681).toContain(PINNED_EVM_PAY_TO);
    const spot = await fetch(`${baseUrl}/api/v1/spotlight/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Sec Test", url: "https://example.com", tagline: "security test slot" }),
    });
    const spotBody = (await spot.json()) as { payTo?: string };
    if (spot.status === 200) expect(spotBody.payTo).toBe(PINNED_EVM_PAY_TO);
    // Paid endpoint 402 challenge must name the pinned wallet.
    const paid = await fetch(`${baseUrl}/api/v1/llm-chat`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ prompt: "hi" }),
    });
    expect(paid.status).toBe(402);
    const paidText = await paid.text();
    const headerText = [...paid.headers.values()].join(" ");
    const decoded = (() => {
      try {
        return Buffer.from(paid.headers.get("payment-required") || "", "base64").toString("utf8");
      } catch {
        return "";
      }
    })();
    expect(paidText + headerText + decoded).toContain(PINNED_EVM_PAY_TO);
    expect(paidText + decoded).toContain(PINNED_SOLANA_PAY_TO);
  });

  it("security headers present", async () => {
    const res = await fetch(`${baseUrl}/wall`);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
  });

  it("admin brute force locks out after repeated failures", async () => {
    let last = 0;
    for (let i = 0; i < 12; i++) {
      const res = await fetch(`${baseUrl}/api/v1/admin/analytics`, {
        headers: { "x-admin-key": "wrong-key-" + i },
      });
      last = res.status;
      await res.text();
    }
    expect(last).toBe(429);
  });
});
