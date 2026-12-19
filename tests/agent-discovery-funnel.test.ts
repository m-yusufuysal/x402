import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { parseInboundCheckRequest, verifyInboundSecret } from "../src/inbound.js";

describe("agent discovery funnel: lite + facade", () => {
  let server: Server; let baseUrl: string; let tempDir: string;
  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-funnel-"));
    const config = loadConfig({ PORT: "0", PUBLIC_BASE_URL: "https://baseguard.xyz", X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", X402_NETWORK: "base", METRICS_LOG_PATH: join(tempDir, "metrics.jsonl") });
    server = createApp({ config, dataDir: tempDir }).app.listen(0);
    await new Promise<void>((r) => server.once("listening", r));
    const addr = server.address(); if (!addr || typeof addr === "string") throw new Error("no addr");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });
  afterAll(async () => { await new Promise<void>((r) => server.close(() => r())); rmSync(tempDir, { recursive: true, force: true }); });

  it("facade lists 6 task-shaped intents", async () => {
    const res = await fetch(`${baseUrl}/api/v1/facade`); expect(res.status).toBe(200);
    const body = await res.json() as { tools: Array<{ intent: string; useWhen: string }>; inbound: { url: string } };
    expect(body.tools).toHaveLength(6);
    expect(body.tools[0].intent).toBe("before_buying_a_token");
    expect(body.tools.every((t) => t.useWhen.startsWith("Use "))).toBe(true);
    expect(body.inbound.url).toContain("/api/v1/inbound/check");
  });
  it("lite rejects invalid address and unknown chain fail-closed", async () => {
    expect((await fetch(`${baseUrl}/api/v1/lite?address=nope`)).status).toBe(400);
    const res = await fetch(`${baseUrl}/api/v1/lite?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&chain=nosuch`);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("UNSUPPORTED_CHAIN");
  });

  it("agent-registration.json is ERC-8004 registration-v1 shaped (pre-mint)", async () => {
    const res = await fetch(`${baseUrl}/.well-known/agent-registration.json`);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown> & {
      services: Array<{ name: string; endpoint: string; version?: string }>;
      registrations: unknown[];
    };
    expect(body.type).toBe("https://eips.ethereum.org/EIPS/eip-8004#registration-v1");
    expect(body.name).toBe("BaseGuard");
    expect(typeof body.description).toBe("string");
    expect(String(body.image)).toContain("/logo.png");
    expect(body.x402Support).toBe(true);
    expect(body.active).toBe(true);
    expect(body.registrations).toEqual([]);
    expect(body.supportedTrust).toEqual(["reputation"]);
    expect(body.services.map((s) => s.name)).toEqual(["web", "MCP", "A2A", "email"]);
    expect(body.services.find((s) => s.name === "MCP")?.version).toBe("2025-06-18");
    expect(body.services.find((s) => s.name === "A2A")?.version).toBe("0.3.0");
  });

  it("inbound check: usage, validation, consent and draft secret gate", async () => {
    const usage = await fetch(`${baseUrl}/api/v1/inbound/check`);
    expect(usage.status).toBe(200);
    expect(((await usage.json()) as { consentModel: string }).consentModel).toBe("explicit_request_only_no_outbound");

    const post = (payload: unknown, headers: Record<string, string> = {}) =>
      fetch(`${baseUrl}/api/v1/inbound/check`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(payload),
      });

    expect((await post({})).status).toBe(400);
    expect((await post({ cast: { text: "check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 and 0x4200000000000000000000000000000000000006" } })).status).toBe(400);
    expect((await post({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", consent: false })).status).toBe(403);
    const badChain = await post({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "nosuch" });
    expect(badChain.status).toBe(400);
    expect(((await badChain.json()) as { error: string }).error).toBe("UNSUPPORTED_CHAIN");

    process.env.INBOUND_WEBHOOK_SECRET = "test-secret";
    try {
      expect((await post({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" })).status).toBe(401);
      expect((await post({ address: "nope" }, { "x-baseguard-inbound-secret": "test-secret" })).status).toBe(400);
    } finally {
      delete process.env.INBOUND_WEBHOOK_SECRET;
    }
  });

  it("inbound parser extracts mention address and secret verifier is draft-labelled", () => {
    const parsed = parseInboundCheckRequest({ cast: { text: "@baseguard check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 please" } });
    expect(parsed.address).toBe("0x833589fcD6eDb6E08f4c7C32D4f71b54bdA02913".toLowerCase());
    expect(parsed.source).toBe("farcaster");
    expect(verifyInboundSecret(undefined, undefined)).toBe("not_configured_draft");
    expect(verifyInboundSecret("s", "s")).toBe("verified_draft");
    expect(verifyInboundSecret("x", "s")).toBe("rejected");
  });
});
