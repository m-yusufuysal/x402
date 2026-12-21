import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Hex } from "viem";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import {
  KEYLESS_ALLOWLIST_PATHS,
  KEYLESS_ALLOWLIST_SLUGS,
  KeylessQuotaStore,
  consumeKeylessQuota,
  formatKeylessJsonBody,
  isKeylessAllowlisted,
  loadKeylessConfig,
} from "../src/keyless.js";
import type { ChainInspector } from "../src/oracle.js";

const SAFE_TOKEN = "0x1111111111111111111111111111111111111111";

function createMockInspector(): ChainInspector {
  return {
    async inspect(_address) {
      return {
        bytecode: "0x60ff60005260206000f3" as Hex,
        blockNumber: 123456n,
        implementationSlot: null,
        adminSlot: null,
        name: "Safe Base Token",
        symbol: "SAFE",
        decimals: 18,
        totalSupply: "1000000000000000000000000",
        owner: null,
        rpcReachable: true,
      };
    },
  };
}

function makeTestConfig(tmpDir: string) {
  return loadConfig({
    X402_NETWORK: "base-sepolia",
    X402_PAY_TO: "0x000000000000000000000000000000000000dEaD",
    PUBLIC_BASE_URL: "https://baseguard.xyz",
    METRICS_LOG_PATH: join(tmpDir, "telemetry.jsonl"),
    NODE_ENV: "test",
  });
}

async function startServer(app: ReturnType<typeof createApp>["app"]): Promise<{
  server: Server;
  baseUrl: string;
}> {
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function stopServer(server: Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

// ============================================================================
// 1. Unit Tests: Allowlist, Quota, Burst, Kill-Switch & Bounded Eviction
// ============================================================================
describe("KeylessQuotaStore (unit)", () => {
  it("enforces strict 5-endpoint allowlist and rejects all expensive/paid-only endpoints", () => {
    expect(KEYLESS_ALLOWLIST_PATHS).toEqual([
      "/api/v1/live-token-price",
      "/api/v1/token-risk-audit",
      "/api/v1/solana-token-audit",
      "/api/v1/url-phishing-check",
      "/api/v1/quick-vet",
    ]);

    for (const p of KEYLESS_ALLOWLIST_PATHS) {
      expect(isKeylessAllowlisted(p)).toBe(true);
      expect(isKeylessAllowlisted(p + "/")).toBe(true);
    }

    const paidOnly = [
      "/api/v1/pre-trade-bundle",
      "/api/v1/action-gate",
      "/api/v1/batch-risk-audit",
      "/api/v1/deep-honeypot-audit",
      "/api/v1/mcp-security-eval",
      "/api/v1/polymarket-arb-detector",
      "/api/v1/perp-liquidation-radar",
      "/api/v1/signed-compliance-certificate",
      "/api/v1/signed-price-attestation",
      "/api/v1/smart-money-pnl",
      "/api/v1/llm-chat",
      "/api/v1/agent-web-search",
      "/api/v1/full-due-diligence",
    ];
    const store = new KeylessQuotaStore({ enabled: true, dailyLimit: 10, burstPerMin: 2 });
    for (const p of paidOnly) {
      expect(isKeylessAllowlisted(p)).toBe(false);
      const res = consumeKeylessQuota("203.0.113.10", p, store);
      expect(res.allowed).toBe(false);
      expect(res.reason).toBe("not_allowlisted");
    }
  });

  it("enforces default 10/day daily quota and 2/min burst limit with UTC rollover", () => {
    const cfg = loadKeylessConfig({});
    expect(cfg.enabled).toBe(true);
    expect(cfg.dailyLimit).toBe(10);
    expect(cfg.burstPerMin).toBe(2);

    const store = new KeylessQuotaStore({ enabled: true, dailyLimit: 10, burstPerMin: 2 });
    const baseMs = Date.UTC(2026, 11, 21, 10, 0, 0);

    // 2 calls within 1 minute succeed
    const r1 = store.consume("198.51.100.1", "/api/v1/token-risk-audit", baseMs);
    expect(r1).toMatchObject({ allowed: true, reason: "ok", remaining: 9, limit: 10 });
    const r2 = store.consume("198.51.100.1", "/api/v1/live-token-price", baseMs + 5_000);
    expect(r2).toMatchObject({ allowed: true, reason: "ok", remaining: 8, limit: 10 });

    // 3rd call in the same 60s window hits burst limit
    const r3 = store.consume("198.51.100.1", "/api/v1/quick-vet", baseMs + 10_000);
    expect(r3.allowed).toBe(false);
    expect(r3.reason).toBe("burst_limit_exceeded");
    expect(r3.remaining).toBe(8);
    expect(r3.retryAfterSec).toBeGreaterThanOrEqual(45);

    // Advance 61s per pair to consume remaining 8 daily requests
    for (let i = 0; i < 8; i++) {
      const t = baseMs + (Math.floor(i / 2) + 1) * 65_000 + (i % 2) * 1_000;
      const r = store.consume("198.51.100.1", "/api/v1/token-risk-audit", t);
      expect(r.allowed).toBe(true);
      expect(r.remaining).toBe(7 - i);
    }

    // 11th request on same UTC day hits daily limit
    const exhausted = store.consume("198.51.100.1", "/api/v1/token-risk-audit", baseMs + 600_000);
    expect(exhausted.allowed).toBe(false);
    expect(exhausted.reason).toBe("daily_limit_exceeded");
    expect(exhausted.remaining).toBe(0);

    // Next UTC day resets quota
    const nextDayMs = Date.UTC(2026, 11, 22, 0, 0, 5);
    const resetRes = store.consume("198.51.100.1", "/api/v1/token-risk-audit", nextDayMs);
    expect(resetRes.allowed).toBe(true);
    expect(resetRes.remaining).toBe(9);
  });

  it("honors KEYLESS_ENABLED=false kill-switch", () => {
    const cfg = loadKeylessConfig({ KEYLESS_ENABLED: "false" });
    expect(cfg.enabled).toBe(false);

    const store = new KeylessQuotaStore({ enabled: false, dailyLimit: 10, burstPerMin: 2 });
    const r = store.consume("198.51.100.9", "/api/v1/token-risk-audit");
    expect(r.allowed).toBe(false);
    expect(r.reason).toBe("disabled");
  });

  it("prunes expired entries and evicts only oldest entry when bounded capacity is reached (never wipes active entries)", () => {
    const store = new KeylessQuotaStore({
      enabled: true,
      dailyLimit: 10,
      burstPerMin: 5,
      maxTrackedIps: 3,
    });
    const day1 = Date.UTC(2026, 11, 21, 12, 0, 0);
    const day2 = Date.UTC(2026, 11, 22, 12, 0, 0);

    // Fill capacity with 3 IPs on day 1
    store.consume("10.0.0.1", "/api/v1/quick-vet", day1);
    store.consume("10.0.0.2", "/api/v1/quick-vet", day1 + 1000);
    store.consume("10.0.0.3", "/api/v1/quick-vet", day1 + 2000);
    expect(store.size).toBe(3);

    // Adding a 4th IP on the same day evicts ONLY oldest (10.0.0.1), keeping active 10.0.0.2 and 10.0.0.3
    store.consume("10.0.0.4", "/api/v1/quick-vet", day1 + 3000);
    expect(store.size).toBe(3);
    expect(store.hasIp("10.0.0.1")).toBe(false);
    expect(store.hasIp("10.0.0.2")).toBe(true);
    expect(store.hasIp("10.0.0.3")).toBe(true);
    expect(store.hasIp("10.0.0.4")).toBe(true);

    // On day 2, inserting a new IP prunes expired day-1 entries instead of wiping fresh day-2 entries
    store.consume("10.0.0.5", "/api/v1/quick-vet", day2);
    expect(store.hasIp("10.0.0.5")).toBe(true);
    expect(store.size).toBeLessThanOrEqual(3);
  });

  it("strips paid signature proofs and attaches _keyless metadata", () => {
    const formatted = formatKeylessJsonBody(
      {
        risk: { score: 5, verdict: "SAFE" },
        ed25519Attestation: { signature: "sig123" },
        signedReceipt: { sig: "rcpt123" },
        enforcement: { action: "ALLOW" },
        billing: { protocol: "x402", paymentRail: "x402-usdc", costUsd: "$0.004" },
      },
      { remaining: 7, limit: 10, resetAt: "2026-12-22T00:00:00.000Z" },
      "https://baseguard.xyz"
    ) as Record<string, unknown>;

    expect(formatted.ed25519Attestation).toBeUndefined();
    expect(formatted.signedReceipt).toBeUndefined();
    expect(formatted.enforcement).toBeUndefined();
    expect(formatted.billing).toMatchObject({ paymentRail: "keyless_free", costUsd: "$0.000" });
    expect(formatted._keyless).toMatchObject({
      tier: "keyless_free",
      remaining: 7,
      limit: 10,
      resetAt: "2026-12-22T00:00:00.000Z",
      signedReceipts: "paid_only",
    });
    expect(String((formatted._keyless as { upgrade: string }).upgrade)).toContain("https://baseguard.xyz");
  });
});

// ============================================================================
// 2. Integration Tests: HTTP Endpoints, Burst 429, Exhausted 402, Auth Bypass, MCP & Discovery
// ============================================================================
describe("Keyless Free Tier (HTTP & MCP integration)", () => {
  let tmpDir: string;
  let server: Server;
  let baseUrl: string;
  let creditStore: ReturnType<typeof createApp>["creditStore"];
  let metrics: ReturnType<typeof createApp>["metrics"];

  let prevTrustCf: string | undefined;

  beforeAll(async () => {
    prevTrustCf = process.env.TRUST_CLOUDFLARE_HEADERS;
    process.env.TRUST_CLOUDFLARE_HEADERS = "true";
    tmpDir = mkdtempSync(join(tmpdir(), "baseguard-keyless-"));
    const config = makeTestConfig(tmpDir);
    const created = createApp({
      config,
      inspector: createMockInspector(),
      keyless: { enabled: true, dailyLimit: 10, burstPerMin: 2 },
    });
    creditStore = created.creditStore;
    metrics = created.metrics;
    const started = await startServer(created.app);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  afterAll(async () => {
    if (prevTrustCf === undefined) delete process.env.TRUST_CLOUDFLARE_HEADERS;
    else process.env.TRUST_CLOUDFLARE_HEADERS = prevTrustCf;
    await stopServer(server);
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("keeps default unauthenticated HTTP probes strictly HTTP 402 for x402scan/Bazaar compatibility", async () => {
    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "cf-ray": "test-ray-probe",
        "cf-connecting-ip": "198.51.100.10",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(res.status).toBe(402);
    expect(res.headers.get("payment-required")).toBeTruthy();
    expect(res.headers.get("x-baseguard-tier")).toBeNull();
    const body = (await res.json()) as Record<string, unknown>;
    expect(Array.isArray(body.accepts)).toBe(true);
    expect(body.keylessStarterTier).toMatchObject({
      available: true,
      httpOptInHeader: "X-BaseGuard-Free-Trial: 1",
    });
  });

  it("allows an allowlisted endpoint with X-BaseGuard-Free-Trial: 1, sets keyless headers, strips Ed25519 proof, and decrements quota", async () => {
    const res1 = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-BaseGuard-Free-Trial": "1",
        "cf-ray": "test-ray-1",
        "cf-connecting-ip": "198.51.100.11",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });

    expect(res1.status).toBe(200);
    expect(res1.headers.get("x-baseguard-tier")).toBe("keyless");
    expect(res1.headers.get("x-baseguard-quota-limit")).toBe("10");
    expect(res1.headers.get("x-baseguard-quota-remaining")).toBe("9");
    expect(res1.headers.get("x-baseguard-quota-reset")).toBeTruthy();
    expect(res1.headers.get("x-attestation-signature")).toBeNull();

    const body1 = (await res1.json()) as Record<string, unknown>;
    expect(body1.ed25519Attestation).toBeUndefined();
    expect(body1.signedReceipt).toBeUndefined();
    expect(body1.enforcement).toBeUndefined();
    expect(body1._keyless).toMatchObject({
      tier: "keyless_free",
      remaining: 9,
      limit: 10,
      signedReceipts: "paid_only",
    });

    // Ensure keyless call was NOT counted as paid revenue
    const snap = metrics.getSummary();
    expect(snap.totalPaidRequests).toBe(0);
    expect(snap.totalRevenueUsdc).toBe("0.000000");

    // 2nd call decrements remaining to 8
    const res2 = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-BaseGuard-Free-Trial": "1",
        "cf-ray": "test-ray-2",
        "cf-connecting-ip": "198.51.100.11",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(res2.status).toBe(200);
    expect(res2.headers.get("x-baseguard-quota-remaining")).toBe("8");

    // 3rd call within 60s hits burst limit -> 429 with Retry-After and upgrade hint
    const res3 = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-BaseGuard-Free-Trial": "1",
        "cf-ray": "test-ray-3",
        "cf-connecting-ip": "198.51.100.11",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(res3.status).toBe(429);
    expect(Number(res3.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    const body3 = (await res3.json()) as Record<string, unknown>;
    expect(body3.error).toBe("KEYLESS_BURST_LIMIT_EXCEEDED");
    expect(String(body3.agentUpgradeHint)).toContain("https://baseguard.xyz");
  });

  it("keeps paid-only endpoints strictly behind HTTP 402 and attaches starter endpoint hint", async () => {
    const paidEndpoints = [
      { path: "/api/v1/pre-trade-bundle", body: { address: SAFE_TOKEN } },
      { path: "/api/v1/llm-chat", body: { messages: [{ role: "user", content: "hi" }] } },
      { path: "/api/v1/deep-honeypot-audit", body: { address: SAFE_TOKEN } },
      { path: "/api/v1/action-gate", body: { action: "swap", target: SAFE_TOKEN } },
    ];

    for (const ep of paidEndpoints) {
      const res = await fetch(`${baseUrl}${ep.path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "cf-ray": "test-ray-paid",
          "cf-connecting-ip": "198.51.100.22",
        },
        body: JSON.stringify(ep.body),
      });
      expect(res.status).toBe(402);
      expect(res.headers.get("payment-required")).toBeTruthy();
      const body = (await res.json()) as Record<string, unknown>;
      expect(Array.isArray(body.accepts)).toBe(true);
      expect(body.keylessStarterTier).toMatchObject({
        available: true,
        starterEndpoints: KEYLESS_ALLOWLIST_SLUGS,
      });
    }
  });

  it("bypasses keyless tier when request carries an API key or payment header", async () => {
    // 1. Unfunded/unknown API key goes to prepaid path (402 INSUFFICIENT_CREDITS), NOT keyless
    const badKeyRes = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": "bg_live_nonexistent_test_key",
        "cf-ray": "test-ray-key1",
        "cf-connecting-ip": "198.51.100.33",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(badKeyRes.status).toBe(402);
    expect(badKeyRes.headers.get("x-baseguard-tier")).toBeNull();
    const badKeyBody = (await badKeyRes.json()) as Record<string, unknown>;
    expect(badKeyBody.error).toBe("INSUFFICIENT_CREDITS");

    // 2. Funded API key runs paid path with Ed25519 attestation & X-PAYMENT-RAIL: PREPAID_API_KEY
    const funded = creditStore.redeemDeposit({
      depositedMicroUsd: 1_000_000,
      txHash: "0x" + "ab".repeat(32),
    });
    const fundedRes = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": funded.apiKey,
        "cf-ray": "test-ray-key2",
        "cf-connecting-ip": "198.51.100.33",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(fundedRes.status).toBe(200);
    expect(fundedRes.headers.get("x-payment-rail")).toBe("PREPAID_API_KEY");
    expect(fundedRes.headers.get("x-baseguard-tier")).toBeNull();
    const fundedBody = (await fundedRes.json()) as Record<string, unknown>;
    expect(fundedBody.ed25519Attestation).toBeTruthy();
    expect(fundedBody._keyless).toBeUndefined();

    // 3. Payment header (PAYMENT-SIGNATURE / X-PAYMENT) never falls into keyless tier
    const payHdrRes = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": "invalid-base64-signature",
        "cf-ray": "test-ray-payhdr",
        "cf-connecting-ip": "198.51.100.34",
      },
      body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
    });
    expect(payHdrRes.status).toBe(402);
    expect(payHdrRes.headers.get("x-baseguard-tier")).toBeNull();
  });

  it("supports keyless starter tools on Remote MCP (/mcp) and keeps paid-only MCP tools behind 402", async () => {
    // 1. initialize advertises keyless tier
    const initRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as { result: { instructions: string } };
    expect(initBody.result.instructions).toContain("Free keyless starter tier");

    // 2. Unauthenticated tools/call on allowlisted audit_token_risk succeeds with _keyless metadata
    const mcpAllowRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "cf-ray": "test-ray-mcp1",
        "cf-connecting-ip": "198.51.100.55",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "audit_token_risk",
          arguments: { address: SAFE_TOKEN, chain: "base-sepolia" },
        },
      }),
    });
    expect(mcpAllowRes.status).toBe(200);
    const mcpAllowJson = (await mcpAllowRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const toolPayload = JSON.parse(mcpAllowJson.result.content[0].text) as Record<string, unknown>;
    expect(toolPayload._keyless).toMatchObject({
      tier: "keyless_free",
      remaining: 9,
      limit: 10,
      signedReceipts: "paid_only",
    });
    expect(toolPayload.ed25519Attestation).toBeUndefined();

    // 3. Unauthenticated tools/call on paid-only pre_trade_bundle returns 402 guidance + starter hint
    const mcpPaidRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "cf-ray": "test-ray-mcp2",
        "cf-connecting-ip": "198.51.100.55",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "pre_trade_bundle",
          arguments: { address: SAFE_TOKEN },
        },
      }),
    });
    expect(mcpPaidRes.status).toBe(200);
    const mcpPaidJson = (await mcpPaidRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const paidPayload = JSON.parse(mcpPaidJson.result.content[0].text) as Record<string, unknown>;
    expect(paidPayload.status).toBe(402);
    expect(paidPayload.keylessStarterTier).toMatchObject({
      available: true,
      starterEndpoints: KEYLESS_ALLOWLIST_SLUGS,
    });
  });

  it("advertises keyless starter tier in /llms.txt, /llms-full.txt, and /.well-known/agent-card.json", async () => {
    const [llmsRes, llmsFullRes, cardRes] = await Promise.all([
      fetch(`${baseUrl}/llms.txt`),
      fetch(`${baseUrl}/llms-full.txt`),
      fetch(`${baseUrl}/.well-known/agent-card.json`),
    ]);

    const llmsText = await llmsRes.text();
    const llmsFullText = await llmsFullRes.text();
    const cardJson = (await cardRes.json()) as {
      keylessStarterTier?: { enabled: boolean; endpoints: string[] };
    };

    expect(llmsText).toContain("Free keyless starter tier");
    expect(llmsText).toContain("/api/v1/token-risk-audit");
    expect(llmsFullText).toContain("Free keyless starter tier");
    expect(cardJson.keylessStarterTier?.enabled).toBe(true);
    expect(cardJson.keylessStarterTier?.endpoints).toEqual(KEYLESS_ALLOWLIST_PATHS);
  });
});

describe("Keyless Free Tier: Daily Exhaustion (402) & Kill-Switch", () => {
  it("returns 402 with intact x402 payment requirements + agentUpgradeHint when daily limit is exhausted", async () => {
    const prevTrust = process.env.TRUST_CLOUDFLARE_HEADERS;
    process.env.TRUST_CLOUDFLARE_HEADERS = "true";
    const tmpDir = mkdtempSync(join(tmpdir(), "baseguard-keyless-exhaust-"));
    const config = makeTestConfig(tmpDir);
    const { app } = createApp({
      config,
      inspector: createMockInspector(),
      keyless: { enabled: true, dailyLimit: 2, burstPerMin: 10 },
    });
    const { server, baseUrl } = await startServer(app);
    try {
      for (let i = 0; i < 2; i++) {
        const okRes = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-BaseGuard-Free-Trial": "1",
            "cf-ray": `ray-${i}`,
            "cf-connecting-ip": "198.51.100.77",
          },
          body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
        });
        expect(okRes.status).toBe(200);
        expect(okRes.headers.get("x-baseguard-quota-remaining")).toBe(String(1 - i));
      }

      // 3rd request exceeds daily limit -> 402 with full x402 quote + agentUpgradeHint
      const exhaustedRes = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-BaseGuard-Free-Trial": "1",
          "cf-ray": "ray-exhaust",
          "cf-connecting-ip": "198.51.100.77",
        },
        body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
      });
      expect(exhaustedRes.status).toBe(402);
      expect(exhaustedRes.headers.get("payment-required")).toBeTruthy();
      expect(exhaustedRes.headers.get("x-baseguard-tier")).toBe("keyless");
      expect(exhaustedRes.headers.get("x-baseguard-quota-remaining")).toBe("0");

      const body = (await exhaustedRes.json()) as Record<string, unknown>;
      expect(Array.isArray(body.accepts)).toBe(true);
      expect((body.accepts as unknown[]).length).toBeGreaterThan(0);
      expect(body.keylessQuota).toMatchObject({
        tier: "keyless_free",
        exhausted: true,
        remaining: 0,
        limit: 2,
      });
      expect(String(body.agentUpgradeHint)).toContain("https://baseguard.xyz");
    } finally {
      if (prevTrust === undefined) delete process.env.TRUST_CLOUDFLARE_HEADERS;
      else process.env.TRUST_CLOUDFLARE_HEADERS = prevTrust;
      await stopServer(server);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("disables keyless tier completely when KEYLESS_ENABLED=false", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "baseguard-keyless-off-"));
    const config = makeTestConfig(tmpDir);
    const { app } = createApp({
      config,
      inspector: createMockInspector(),
      keyless: { enabled: false, dailyLimit: 10, burstPerMin: 2 },
    });
    const { server, baseUrl } = await startServer(app);
    try {
      const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ address: SAFE_TOKEN, chain: "base-sepolia" }),
      });
      expect(res.status).toBe(402);
      expect(res.headers.get("x-baseguard-tier")).toBeNull();
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.keylessQuota).toBeUndefined();
      expect(body.keylessStarterTier).toBeUndefined();
    } finally {
      await stopServer(server);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
