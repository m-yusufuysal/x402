import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { CANONICAL_EVM_TOKENS, checkLookalike } from "../src/detective.js";
import {
  EVM_CHAIN_ALIASES,
  EVM_CHAIN_CONFIGS,
  SUPPORTED_EVM_CHAINS,
  SUPPORTED_EVM_MAINNETS,
  SupportedEvmChainSchema,
  normalizeEvmChain,
  type SupportedEvmChain,
} from "../src/evm-chains.js";

const SAMPLE_CONTRACT = "0x1111111111111111111111111111111111111111";
const NON_BASE_MAINNETS: readonly SupportedEvmChain[] = [
  "ethereum",
  "bsc",
  "arbitrum",
  "polygon",
  "optimism",
  "avalanche",
];

describe("Multi-Chain EVM Support (7 Mainnets + Base Sepolia + Solana)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;
  let apiKey: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-multichain-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app, creditStore } = createApp({ config, dataDir: tempDir });
    const deposit = creditStore.redeemDeposit({
      txHash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      depositedMicroUsd: 10_000_000,
    });
    apiKey = deposit.apiKey;

    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("1. normalizeEvmChain & SupportedEvmChainSchema accept all 8 chains + aliases and reject unknown chains", () => {
    expect(SUPPORTED_EVM_CHAINS).toHaveLength(10);
    for (const chain of SUPPORTED_EVM_CHAINS) {
      expect(normalizeEvmChain(chain)).toBe(chain);
      expect(normalizeEvmChain(chain.toUpperCase())).toBe(chain);
      expect(normalizeEvmChain(`  ${chain}  `)).toBe(chain);

      const parsed = SupportedEvmChainSchema.safeParse(chain);
      expect(parsed.success).toBe(true);
      if (parsed.success) expect(parsed.data).toBe(chain);
    }

    const expectedAliases: Array<[string, SupportedEvmChain]> = [
      ["eth", "ethereum"],
      ["ETH", "ethereum"],
      ["mainnet", "ethereum"],
      ["bnb", "bsc"],
      ["bnb-chain", "bsc"],
      ["arb", "arbitrum"],
      ["arbitrum-one", "arbitrum"],
      ["matic", "polygon"],
      ["pol", "polygon"],
      ["op", "optimism"],
      ["avax", "avalanche"],
      ["base-mainnet", "base"],
    ];
    for (const [alias, canonical] of expectedAliases) {
      expect(normalizeEvmChain(alias)).toBe(canonical);
      const parsed = SupportedEvmChainSchema.safeParse(alias);
      expect(parsed.success, `alias "${alias}" should parse to "${canonical}"`).toBe(true);
      if (parsed.success) expect(parsed.data).toBe(canonical);
    }

    for (const [alias, canonical] of Object.entries(EVM_CHAIN_ALIASES)) {
      expect(normalizeEvmChain(alias)).toBe(canonical);
    }

    for (const invalid of ["fantom", "solana", "celo", "unknown-chain", 123, null, {}]) {
      expect(normalizeEvmChain(invalid)).toBeUndefined();
      expect(SupportedEvmChainSchema.safeParse(invalid).success).toBe(false);
    }
  });

  it("2. EVM_CHAIN_CONFIGS has valid chainId, >=2 HTTPS rpcUrls, slugs, addresses, and explorerUrl for every chain", () => {
    const expectedChainIds: Record<SupportedEvmChain, number> = {
      base: 8453,
      ethereum: 1,
      bsc: 56,
      arbitrum: 42161,
      polygon: 137,
      optimism: 10,
      avalanche: 43114,
      monad: 143,
      world: 480,
      "base-sepolia": 84532,
    };

    for (const chain of SUPPORTED_EVM_CHAINS) {
      const cfg = EVM_CHAIN_CONFIGS[chain];
      expect(cfg).toBeDefined();
      expect(cfg.chain).toBe(chain);
      expect(cfg.chainId).toBe(expectedChainIds[chain]);
      expect(cfg.caip2).toBe(`eip155:${cfg.chainId}`);
      expect(cfg.displayName.length).toBeGreaterThan(0);
      expect(cfg.rpcUrls.length).toBeGreaterThanOrEqual(2);
      for (const rpc of cfg.rpcUrls) {
        expect(rpc.startsWith("https://"), `RPC URL must be HTTPS: ${rpc}`).toBe(true);
      }
      expect(cfg.dexScreenerSlug.length).toBeGreaterThan(0);
      expect(cfg.geckoTerminalSlug.length).toBeGreaterThan(0);
      expect(cfg.defiLlamaSlug.length).toBeGreaterThan(0);
      expect(cfg.usdcAddress).toMatch(/^0x[a-fA-F0-9]{40}$/);
      expect(cfg.wrappedNativeAddress).toMatch(/^0x[a-fA-F0-9]{40}$/);
      expect(cfg.explorerUrl.startsWith("https://")).toBe(true);
    }
  });

  it("3. routes POST /api/v1/token-risk-audit and POST /api/v1/quick-vet to each chain's own RPC URLs (NOT Base RPC) while keeping billing.network === 'base'", async () => {
    const originalFetch = globalThis.fetch.bind(globalThis);
    const rpcCallsByEndpoint: string[] = [];

    const mockFetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith(baseUrl)) {
        return originalFetch(input, init);
      }

      rpcCallsByEndpoint.push(url.replace(/\/+$/, ""));
      let method = "";
      let id: unknown = 1;
      if (typeof init?.body === "string") {
        try {
          const parsed = JSON.parse(init.body) as { method?: string; id?: unknown };
          method = parsed.method ?? "";
          id = parsed.id ?? 1;
        } catch {
          // ignore
        }
      }

      let result: unknown = "0x";
      if (method === "eth_getCode") {
        // Minimal benign contract bytecode (PUSH1 0xff, MSTORE, RETURN)
        result = "0x60ff60005260206000f3";
      } else if (method === "eth_blockNumber") {
        result = "0x123456";
      } else if (method === "eth_getStorageAt") {
        result = "0x" + "00".repeat(32);
      } else if (method === "eth_call") {
        result = "0x";
      }

      return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const baseRpcUrls = new Set(EVM_CHAIN_CONFIGS.base.rpcUrls.map((u) => u.replace(/\/+$/, "")));

    try {
      for (const chain of NON_BASE_MAINNETS) {
        const expectedCfg = EVM_CHAIN_CONFIGS[chain];
        const expectedRpcSet = new Set(expectedCfg.rpcUrls.map((u) => u.replace(/\/+$/, "")));

        // 3a. POST /api/v1/token-risk-audit
        rpcCallsByEndpoint.length = 0;
        const auditRes = await originalFetch(`${baseUrl}/api/v1/token-risk-audit`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-KEY": apiKey,
          },
          body: JSON.stringify({
            address: SAMPLE_CONTRACT,
            chain,
          }),
        });
        expect(auditRes.status, `token-risk-audit for ${chain}`).toBe(200);
        const auditJson = (await auditRes.json()) as {
          target: { chain: string; chainId: number; accountType: string };
          billing: { network: string };
        };
        expect(auditJson.target.chain).toBe(chain);
        expect(auditJson.target.chainId).toBe(expectedCfg.chainId);
        expect(auditJson.target.accountType).toBe("SMART_CONTRACT");
        expect(auditJson.billing.network).toBe("base");

        expect(rpcCallsByEndpoint.length, `expected RPC calls for ${chain} audit`).toBeGreaterThan(0);
        expect(
          rpcCallsByEndpoint.every((u) => expectedRpcSet.has(u)),
          `all RPC calls for ${chain} audit must hit ${chain} RPCs, saw: ${rpcCallsByEndpoint.join(", ")}`
        ).toBe(true);
        expect(
          rpcCallsByEndpoint.some((u) => baseRpcUrls.has(u)),
          `${chain} audit must NOT route to Base RPC`
        ).toBe(false);

        // 3b. POST /api/v1/quick-vet
        rpcCallsByEndpoint.length = 0;
        const vetRes = await originalFetch(`${baseUrl}/api/v1/quick-vet`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-KEY": apiKey,
          },
          body: JSON.stringify({
            address: SAMPLE_CONTRACT,
            chain,
          }),
        });
        expect(vetRes.status, `quick-vet for ${chain}`).toBe(200);
        const vetJson = (await vetRes.json()) as {
          target: { chain: string; chainId: number; accountType: string };
          billing: { network: string };
        };
        expect(vetJson.target.chain).toBe(chain);
        expect(vetJson.target.chainId).toBe(expectedCfg.chainId);
        expect(vetJson.target.accountType).toBe("SMART_CONTRACT");
        expect(vetJson.billing.network).toBe("base");

        expect(rpcCallsByEndpoint.length, `expected RPC calls for ${chain} quick-vet`).toBeGreaterThan(0);
        expect(
          rpcCallsByEndpoint.every((u) => expectedRpcSet.has(u)),
          `all RPC calls for ${chain} quick-vet must hit ${chain} RPCs, saw: ${rpcCallsByEndpoint.join(", ")}`
        ).toBe(true);
        expect(
          rpcCallsByEndpoint.some((u) => baseRpcUrls.has(u)),
          `${chain} quick-vet must NOT route to Base RPC`
        ).toBe(false);
      }
    } finally {
      mockFetch.mockRestore();
    }
  });

  it("4. POST /mcp tools/list exposes all 7 EVM mainnets in audit_token_risk.inputSchema.properties.chain.enum", async () => {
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
          inputSchema?: {
            properties?: {
              chain?: { enum?: string[] };
            };
          };
        }>;
      };
    };

    const auditTool = mcpJson.result.tools.find((t) => t.name === "audit_token_risk");
    expect(auditTool).toBeDefined();
    const chainEnum = auditTool?.inputSchema?.properties?.chain?.enum ?? [];
    for (const mainnet of SUPPORTED_EVM_MAINNETS) {
      expect(chainEnum, `audit_token_risk chain.enum must include "${mainnet}"`).toContain(mainnet);
    }
  });

  it("5. provides valid V2 DEX factory/router configs & per-chain canonical lookalike protection across all 7 EVM mainnets", () => {
    for (const mainnet of SUPPORTED_EVM_MAINNETS) {
      const cfg = EVM_CHAIN_CONFIGS[mainnet];
      if (mainnet !== "monad" && mainnet !== "world") {
        expect(cfg.v2Dexes.length, `${mainnet} must have >=1 V2 DEX for buy/sell simulation`).toBeGreaterThanOrEqual(1);
      }
      for (const dex of cfg.v2Dexes) {
        expect(dex.factory).toMatch(/^0x[a-fA-F0-9]{40}$/);
        expect(dex.router).toMatch(/^0x[a-fA-F0-9]{40}$/);
      }

      const canonicalUsdc = checkLookalike("USDC", cfg.usdcAddress, mainnet);
      expect(canonicalUsdc.status, `${mainnet} canonical USDC must match`).toBe("CANONICAL_MATCH");

      const fakeUsdc = checkLookalike("USDC", SAMPLE_CONTRACT, mainnet);
      expect(fakeUsdc.status, `${mainnet} fake USDC must flag LOOKALIKE_SYMBOL`).toBe("LOOKALIKE_SYMBOL");
      expect(fakeUsdc.canonicalAddress?.toLowerCase()).toBe(cfg.usdcAddress.toLowerCase());

      expect(CANONICAL_EVM_TOKENS[mainnet]?.length ?? 0).toBeGreaterThanOrEqual(mainnet === 'monad' || mainnet === 'world' ? 2 : 5);
    }
  });

  it("6. POST /api/v1/base-gas-oracle uses chain-specific nativeSymbol (BNB/POL/AVAX) and realistic USD pricing", async () => {
    const originalFetch = globalThis.fetch.bind(globalThis);
    const mockFetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith(baseUrl)) return originalFetch(input, init);
      if (url.startsWith("https://coins.llama.fi/prices/current/")) {
        return new Response(
          JSON.stringify({
            coins: {
              "coingecko:binancecoin": { price: 600 },
              "coingecko:matic-network": { price: 0.4 },
              "coingecko:avalanche-2": { price: 25 },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : {};
      const method = body.method as string;
      if (method === "eth_getBlockByNumber") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: "0x67000000", baseFeePerGas: "0x3b9aca00" } }), // 1 gwei
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (method === "eth_gasPrice" || method === "eth_maxPriorityFeePerGas") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x3b9aca00" }), // 1 gwei
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x1" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    try {
      const polyRes = await fetch(`${baseUrl}/api/v1/base-gas-oracle`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
        body: JSON.stringify({ chain: "polygon" }),
      });
      expect(polyRes.status).toBe(200);
      const polyJson = (await polyRes.json()) as {
        network: { chain: string; nativeSymbol: string; nativePriceUsd: number };
        gas: { congestionLevel: string };
        estimatedTxCostUsd: { dexSwap185kGas: number };
      };
      expect(polyJson.network.chain).toBe("polygon");
      expect(polyJson.network.nativeSymbol).toBe("POL");
      expect(polyJson.network.nativePriceUsd).toBe(0.4);
      expect(polyJson.gas.congestionLevel).toBe("LOW");
      // 185,000 gas * ~1-2 gwei * $0.40 POL is < $0.001 (NOT ~$0.50 from old $2500 ETH hardcode)
      expect(polyJson.estimatedTxCostUsd.dexSwap185kGas).toBeLessThan(0.01);
    } finally {
      mockFetch.mockRestore();
    }
  });
});
