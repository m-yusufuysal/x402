import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  CANONICAL_ENDPOINT_PRICES,
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PAYMENT_CAIP2,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
  assertCatalogPriceMatch,
  getCanonicalPriceUsd,
} from "../src/catalog.js";
import { loadConfig } from "../src/config.js";

const FORBIDDEN_STALE_PHRASES = [
  "46 paid",
  "46 pay-per",
  "58 paid",
  "58 pay-per",
  "41 remote",
  "41 tools",
] as const;

describe("Cross-Surface Catalog & Metadata Consistency (Madde 2)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-catalog-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      X402_NETWORK: "base",
      // Deliberately set SOLANA_PAY_TO to verify /.well-known/x402.json stays Base-only until Solana settlement exists
      SOLANA_PAY_TO: "DemoSolAddr1111111111111111111111111111111",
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

  it("1. reports exact version 2.5.2 across package.json, server.json, GET / (JSON), and GET /openapi.json", async () => {
    const pkg = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8")) as {
      version: string;
      description: string;
    };
    const serverJson = JSON.parse(readFileSync(join(process.cwd(), "server.json"), "utf8")) as {
      version: string;
      description: string;
    };
    const rootRes = await fetch(`${baseUrl}/`, { headers: { Accept: "application/json" } });
    expect(rootRes.status).toBe(200);
    const rootJson = (await rootRes.json()) as {
      version: string;
      paidEndpointCount: number;
      mcpToolCount: number;
    };

    const openApiRes = await fetch(`${baseUrl}/openapi.json`);
    expect(openApiRes.status).toBe(200);
    const openApi = (await openApiRes.json()) as {
      info: { version: string; description: string };
    };

    expect(CATALOG_VERSION).toBe("2.5.2");
    expect(pkg.version).toBe(CATALOG_VERSION);
    expect(serverJson.version).toBe(CATALOG_VERSION);
    expect(serverJson.description.length).toBeLessThanOrEqual(100);
    expect(rootJson.version).toBe(CATALOG_VERSION);
    expect(openApi.info.version).toBe(CATALOG_VERSION);
  });

  it("2. consistently reports 68 paid endpoints & 42 Remote MCP tools across all public surfaces with zero stale counts", async () => {
    const [rootJsonRes, rootHtmlRes, x402Res, openApiRes, llmsRes, skillRes] = await Promise.all([
      fetch(`${baseUrl}/`, { headers: { Accept: "application/json" } }),
      fetch(`${baseUrl}/`, { headers: { Accept: "text/html" } }),
      fetch(`${baseUrl}/.well-known/x402.json`),
      fetch(`${baseUrl}/openapi.json`),
      fetch(`${baseUrl}/llms.txt`),
      fetch(`${baseUrl}/SKILL.md`),
    ]);

    expect(rootJsonRes.status).toBe(200);
    expect(rootHtmlRes.status).toBe(200);
    expect(x402Res.status).toBe(200);
    expect(openApiRes.status).toBe(200);
    expect(llmsRes.status).toBe(200);
    expect(skillRes.status).toBe(200);

    const rootJson = (await rootJsonRes.json()) as {
      paidEndpointCount: number;
      mcpToolCount: number;
    };
    const rootHtml = await rootHtmlRes.text();
    const x402Doc = (await x402Res.json()) as {
      resources: string[];
      endpoints: Array<{ resource: string; pricing: { priceUsd: string; maxAmountRequired: string }; whenToUse?: string }>;
    };
    const openApi = (await openApiRes.json()) as { info: { description: string } };
    const llmsTxt = await llmsRes.text();
    const skillMd = await skillRes.text();
    const readmeMd = readFileSync(join(process.cwd(), "README.md"), "utf8");

    expect(Object.keys(CANONICAL_ENDPOINT_PRICES).length).toBe(CATALOG_PAID_ENDPOINT_COUNT);
    expect(rootJson.paidEndpointCount).toBe(CATALOG_PAID_ENDPOINT_COUNT);
    expect(rootJson.mcpToolCount).toBe(CATALOG_REMOTE_MCP_TOOL_COUNT);
    expect(x402Doc.resources.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);
    expect(x402Doc.endpoints.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);

    const textSurfaces: Array<[string, string]> = [
      ["GET /openapi.json info.description", openApi.info.description],
      ["GET /llms.txt", llmsTxt],
      ["GET /SKILL.md", skillMd],
      ["GET / (HTML)", rootHtml],
      ["README.md", readmeMd],
    ];

    for (const [name, content] of textSurfaces) {
      expect(content, `${name} must mention ${CATALOG_PAID_ENDPOINT_COUNT}`).toContain(
        String(CATALOG_PAID_ENDPOINT_COUNT)
      );
      expect(content, `${name} must mention ${CATALOG_REMOTE_MCP_TOOL_COUNT}`).toContain(
        String(CATALOG_REMOTE_MCP_TOOL_COUNT)
      );
      const lower = content.toLowerCase();
      for (const stale of FORBIDDEN_STALE_PHRASES) {
        expect(lower, `${name} contains forbidden stale phrase "${stale}"`).not.toContain(stale);
      }
    }
  });

  it("3. guarantees every whenToUse price and pricing field in /.well-known/x402.json matches canonical & maxAmountRequired", async () => {
    const x402Res = await fetch(`${baseUrl}/.well-known/x402.json`);
    expect(x402Res.status).toBe(200);
    const x402Doc = (await x402Res.json()) as {
      endpoints: Array<{
        resource: string;
        whenToUse?: string;
        pricing: { priceUsd: string; maxAmountRequired: string };
      }>;
    };

    expect(x402Doc.endpoints.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);

    for (const ep of x402Doc.endpoints) {
      const path = new URL(ep.resource).pathname;
      const canonical = getCanonicalPriceUsd(path);
      assertCatalogPriceMatch(path, ep.pricing.priceUsd);

      const expectedMicro = Number(ep.pricing.maxAmountRequired);
      const actualUsd = expectedMicro / 1_000_000;
      expect(expectedMicro).toBe(Math.round(Number(canonical.replace(/^\$/, "")) * 1_000_000));

      const wtu = ep.whenToUse ?? "";
      const priceMatches = [...wtu.matchAll(/\$(\d+\.\d+)/g)];
      for (const match of priceMatches) {
        const claimed = Number(match[1]);
        expect(
          claimed,
          `whenToUse price mismatch on ${path}: claimed ${match[0]} vs actual $${actualUsd} in "${wtu}"`
        ).toBeCloseTo(actualUsd, 9);
      }
    }
  });

  it("4. enforces every Bazaar resource description is <= 500 characters", async () => {
    const bazaarRes = await fetch(`${baseUrl}/api/v1/bazaar.json`);
    expect(bazaarRes.status).toBe(200);
    const bazaar = (await bazaarRes.json()) as {
      resources: Array<{ resource: string; description?: string }>;
    };

    expect(bazaar.resources.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);
    for (const r of bazaar.resources) {
      const desc = r.description ?? "";
      expect(desc.length, `Bazaar description > 500 chars for ${r.resource}`).toBeLessThanOrEqual(500);
    }
  });

  it("5. advertises all 6 live x402 settlement networks in /.well-known/x402.json (Base CDP + PayAI multi-chain)", async () => {
    const x402Res = await fetch(`${baseUrl}/.well-known/x402.json`);
    expect(x402Res.status).toBe(200);
    const x402Doc = (await x402Res.json()) as {
      supportedNetworks: string[];
    };

    expect(x402Doc.supportedNetworks).toEqual([
      CATALOG_PAYMENT_CAIP2,
      "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      "eip155:137",
      "eip155:42161",
      "eip155:43114",
      "eip155:56",
      "eip155:1",
      "eip155:10",
      "eip155:143",
      "eip155:480",
    ]);
  });

  it("6. returns 42 Remote MCP tools from POST /mcp tools/list, all with title, annotations.readOnlyHint, inputSchema, and outputSchema", async () => {
    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpJson = (await mcpRes.json()) as {
      result: {
        tools: Array<{
          name: string;
          title?: string;
          annotations?: { readOnlyHint?: boolean };
          inputSchema?: Record<string, unknown>;
          outputSchema?: Record<string, unknown>;
        }>;
      };
    };

    const tools = mcpJson.result.tools;
    expect(tools.length).toBe(CATALOG_REMOTE_MCP_TOOL_COUNT);

    for (const tool of tools) {
      expect(typeof tool.title, `tool ${tool.name} missing title`).toBe("string");
      expect((tool.title ?? "").trim().length, `tool ${tool.name} empty title`).toBeGreaterThan(0);
      expect(
        typeof tool.annotations?.readOnlyHint,
        `tool ${tool.name} missing annotations.readOnlyHint`
      ).toBe("boolean");
      expect(tool.inputSchema, `tool ${tool.name} missing inputSchema`).toBeDefined();
      expect(tool.outputSchema, `tool ${tool.name} missing outputSchema`).toBeDefined();
    }
  });
});
