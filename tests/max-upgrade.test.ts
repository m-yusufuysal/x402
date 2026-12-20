import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { bazaarMetaForPath } from "../src/bazaar-metadata.js";
import { CANONICAL_ENDPOINT_PRICES, PRICE_LADDER } from "../src/catalog.js";
import { loadConfig } from "../src/config.js";

describe("Max upgrade 2026-12-19 (7 items)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-max-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({ config, dataDir: tempDir, keyless: { enabled: false } });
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

  it("1. bazaar metadata: task-language names, <=5 tags, declarative, no-charge note for every paid route", () => {
    for (const [path, price] of Object.entries(CANONICAL_ENDPOINT_PRICES)) {
      const m = bazaarMetaForPath(path, price);
      expect(m.serviceName.length).toBeGreaterThan(3);
      expect(m.tags.length).toBeLessThanOrEqual(5);
      expect(m.description).toContain("no charge");
      expect(m.description.toLowerCase()).not.toContain("use before");
    }
    expect(bazaarMetaForPath("/api/v1/token-risk-audit").serviceName).toBe("Token Risk & Honeypot Check");
    expect(bazaarMetaForPath("/api/v1/wallet-compliance-check").tags).toContain("ofac");
  });

  it("1b. unpaid 402 carries bazaar serviceName/tags/description", async () => {
    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }),
    });
    expect(res.status).toBe(402);
    const header = res.headers.get("payment-required") ?? res.headers.get("x-payment-required");
    expect(header).toBeTruthy();
    const decoded = JSON.parse(Buffer.from(header as string, "base64").toString("utf8")) as {
      resource: { serviceName: string; description: string; tags: string[] };
    };
    expect(decoded.resource.serviceName).toBe("Token Risk & Honeypot Check");
    expect(decoded.resource.tags).toContain("honeypot");
    expect(decoded.resource.description).toContain("no charge");
  });

  it("2. count consistency: llms 10 networks + 66/42, server-card 42 tools", async () => {
    const llms = await (await fetch(`${baseUrl}/llms.txt`)).text();
    expect(llms).toContain("10 networks");
    expect(llms).toContain("66 pay-per-call");
    expect(llms).toContain("42 MCP tools");
    expect(llms).not.toContain("Dual-rail settlement on Base");
    const card = (await (await fetch(`${baseUrl}/.well-known/mcp/server-card.json`)).json()) as {
      tools: unknown[];
      toolCount: number;
    };
    expect(card.tools.length).toBe(42);
    expect(card.toolCount).toBe(42);
  });

  it("3+5. single price ladder + checkout deeplink/QR/copy on /report", async () => {
    expect(PRICE_LADDER.map((t) => t.priceUsd)).toEqual([0, 29, 79, 249, 199]);
    const html = await (await fetch(`${baseUrl}/report`)).text();
    expect(html).toContain("One price ladder");
    expect(html).toContain("deeplink79");
    expect(html).toContain("payQr");
    expect(html).toContain("copyPay");
    expect(html).toContain("application/ld+json");
  });

  it("4. funnel beacon allowlist", async () => {
    const ok = await fetch(`${baseUrl}/api/v1/funnel/event`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ event: "report_checkout_start", src: "test" }),
    });
    expect(ok.status).toBe(200);
    const bad = await fetch(`${baseUrl}/api/v1/funnel/event`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ event: "page_view" }),
    });
    expect(bad.status).toBe(400);
  });

  it("6+7. growth pages live with JSON-LD and in sitemap", async () => {
    for (const [path, needle] of [
      ["/audit-mcp", "$499-$1,499"],
      ["/brand-watch", "$149-$299"],
      ["/telegram", "BaseGuardRadarBot"],
      ["/x", "@baseguardx"],
    ] as const) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain(needle);
      expect(html).toContain("application/ld+json");
    }
    const sitemap = await (await fetch(`${baseUrl}/sitemap.xml`)).text();
    for (const path of ["/audit-mcp", "/brand-watch", "/telegram", "/x"]) {
      expect(sitemap).toContain(`https://baseguard.xyz${path}`);
    }
  });
});
