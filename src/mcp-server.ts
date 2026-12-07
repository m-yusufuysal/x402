#!/usr/bin/env node
import "dotenv/config";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  ARB_SIMULATE_PATH,
  ARB_SPREAD_SCANNER_PATH,
  BASE_RPC_READ_PATH,
  BASENAME_RESOLVE_PATH,
  DEEP_ENDPOINT_PATH,
  DEFI_YIELD_RADAR_PATH,
  DEX_LIQUIDITY_QUOTE_PATH,
  PAID_ENDPOINT_PATH,
  WEB_EXTRACT_MD_PATH,
  WHALE_FLOW_SIGNAL_PATH,
} from "./schemas.js";

let x402FetchPromise: Promise<typeof import("x402-fetch")> | null = null;
function loadX402Fetch() {
  if (!x402FetchPromise) {
    x402FetchPromise = import("x402-fetch");
  }
  return x402FetchPromise;
}

export interface McpOracleOptions {
  apiBaseUrl?: string;
  network?: "base-sepolia" | "base";
  buyerPrivateKey?: `0x${string}`;
}

async function parseJsonSafely(res: Response): Promise<unknown> {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { rawBody: text };
  }
}

function errorToolResponse(message: string, details?: unknown) {
  return {
    isError: true as const,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(
          {
            error: message,
            ...(details !== undefined ? { details } : {}),
          },
          null,
          2
        ),
      },
    ],
  };
}

export function createMcpOracleServer(options: McpOracleOptions = {}) {
  const apiBaseUrl = (
    options.apiBaseUrl ||
    process.env.API_BASE_URL ||
    "http://localhost:4021"
  ).replace(/\/+$/, "");
  const x402Network = (options.network ||
    process.env.X402_NETWORK ||
    "base-sepolia") as "base-sepolia" | "base";
  const buyerPrivateKey = (options.buyerPrivateKey ||
    process.env.BUYER_PRIVATE_KEY?.trim()) as `0x${string}` | undefined;

  const server = new McpServer({
    name: "x402-token-risk-oracle",
    version: "1.9.0",
  });

  // Tool 1: Free health & pricing discovery
  server.tool(
    "get_oracle_status",
    "USE FIRST (Free) to check BaseGuard live status, active Base network, USDC/ETH pricing, and cache hit rate. Example args: {}.",
    {},
    async () => {
      try {
        const res = await fetch(`${apiBaseUrl}/api/v1/health`);
        const data = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Oracle health check returned HTTP ${res.status}`, data);
        }
        return {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        };
      } catch (err) {
        return errorToolResponse(
          `Failed to reach oracle API at ${apiBaseUrl}`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  // Tool 2: Free address preview (converts agents to paid audit)
  server.tool(
    "preview_token_audit",
    'USE BEFORE paying (Free) to validate a Base 0x contract address and inspect exact x402 unlock terms. Example args: {"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}.',
    {
      address: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("EVM smart contract or ERC-20 token address on Base"),
    },
    async ({ address }) => {
      try {
        const res = await fetch(
          `${apiBaseUrl}/api/v1/preview?address=${encodeURIComponent(address)}`
        );
        const data = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Preview endpoint returned HTTP ${res.status}`, data);
        }
        return {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        };
      } catch (err) {
        return errorToolResponse(
          `Failed to reach preview endpoint at ${apiBaseUrl}`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  // Tool 3: Paid x402 Token Risk Audit ($0.01 USDC)
  server.tool(
    "audit_token_risk",
    'USE BEFORE any Base token swap or approval ($0.01 USDC via x402, Idempotency-Key supported). Scans bytecode opcodes, EIP-1967 proxy implementation, gasShield & SHA-256 attestation. Example args: {"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}.',
    {
      address: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("Target EVM smart contract or ERC-20 token address on Base"),
      chain: z
        .enum(["base-sepolia", "base"])
        .optional()
        .describe("Optional Base network override (defaults to server network)"),
    },
    async ({ address, chain }) => {
      const targetUrl = `${apiBaseUrl}${PAID_ENDPOINT_PATH}`;
      const payload: Record<string, unknown> = {
        address,
        includeBytecodeMetrics: true,
      };
      if (chain) {
        payload.chain = chain;
      }
      const requestBody = JSON.stringify(payload);

      try {
        if (!buyerPrivateKey) {
          // Without a buyer wallet key, probe the endpoint and return the machine-readable 402 terms
          const res = await fetch(targetUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: requestBody,
          });
          const challenge = await parseJsonSafely(res);
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    status: res.status,
                    note: "Set BUYER_PRIVATE_KEY in MCP server env to auto-sign x402 USDC payments.",
                    paymentChallenge: challenge,
                  },
                  null,
                  2
                ),
              },
            ],
          };
        }

        const { createSigner, decodeXPaymentResponse, wrapFetchWithPayment } =
          await loadX402Fetch();
        const signer = await createSigner(x402Network, buyerPrivateKey);
        const fetchWithPay = wrapFetchWithPayment(fetch, signer);

        const res = await fetchWithPay(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: requestBody,
        });

        const body = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Paid audit request returned HTTP ${res.status}`, body);
        }

        const paymentHeader =
          res.headers.get("PAYMENT-RESPONSE") || res.headers.get("X-PAYMENT-RESPONSE");
        const receipt = paymentHeader ? decodeXPaymentResponse(paymentHeader) : null;

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  status: res.status,
                  settlementReceipt: receipt,
                  auditResult: body,
                },
                null,
                2
              ),
            },
          ],
        };
      } catch (err) {
        return errorToolResponse(
          `Paid audit execution failed`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  // Tool 4: Tier-2 Paid Deep Honeypot & DEX Liquidity Audit ($0.05 USDC)
  server.tool(
    "deep_honeypot_audit",
    'USE BEFORE high-value swaps or new-token snipes ($0.05 USDC via x402). Runs live eth_call transfer simulation, Uniswap V2/Aerodrome liquidity reserves, flashloan trap & 6-layer consensus. Example args: {"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}.',
    {
      address: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("Target EVM smart contract or ERC-20 token address on Base"),
      chain: z
        .enum(["base-sepolia", "base"])
        .optional()
        .describe("Optional Base network override (defaults to server network)"),
    },
    async ({ address, chain }) => {
      const targetUrl = `${apiBaseUrl}${DEEP_ENDPOINT_PATH}`;
      const payload: Record<string, unknown> = {
        address,
        includeBytecodeMetrics: true,
      };
      if (chain) {
        payload.chain = chain;
      }
      const requestBody = JSON.stringify(payload);

      try {
        if (!buyerPrivateKey) {
          const res = await fetch(targetUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: requestBody,
          });
          const challenge = await parseJsonSafely(res);
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    status: res.status,
                    note: "Set BUYER_PRIVATE_KEY in MCP server env to auto-sign x402 USDC payments.",
                    paymentChallenge: challenge,
                  },
                  null,
                  2
                ),
              },
            ],
          };
        }

        const { createSigner, decodeXPaymentResponse, wrapFetchWithPayment } =
          await loadX402Fetch();
        const signer = await createSigner(x402Network, buyerPrivateKey);
        const fetchWithPay = wrapFetchWithPayment(fetch, signer);
        const res = await fetchWithPay(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: requestBody,
        });

        const body = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Deep honeypot audit returned HTTP ${res.status}`, body);
        }

        const paymentHeader =
          res.headers.get("PAYMENT-RESPONSE") || res.headers.get("X-PAYMENT-RESPONSE");
        const receipt = paymentHeader ? decodeXPaymentResponse(paymentHeader) : null;

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  status: res.status,
                  settlementReceipt: receipt,
                  auditResult: body,
                },
                null,
                2
              ),
            },
          ],
        };
      } catch (err) {
        return errorToolResponse(
          `Deep honeypot audit execution failed`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  async function callPaidEndpoint(
    endpointPath: string,
    label: string,
    payload: Record<string, unknown>
  ) {
    const targetUrl = `${apiBaseUrl}${endpointPath}`;
    const requestBody = JSON.stringify(payload);
    try {
      if (!buyerPrivateKey) {
        const res = await fetch(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: requestBody,
        });
        const challenge = await parseJsonSafely(res);
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(
                {
                  status: res.status,
                  note: "Set BUYER_PRIVATE_KEY in MCP server env to auto-sign x402 USDC payments.",
                  paymentChallenge: challenge,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      const { createSigner, decodeXPaymentResponse, wrapFetchWithPayment } =
        await loadX402Fetch();
      const signer = await createSigner(x402Network, buyerPrivateKey);
      const fetchWithPay = wrapFetchWithPayment(fetch, signer);
      const res = await fetchWithPay(targetUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: requestBody,
      });

      const body = await parseJsonSafely(res);
      if (!res.ok) {
        return errorToolResponse(`${label} returned HTTP ${res.status}`, body);
      }

      const paymentHeader =
        res.headers.get("PAYMENT-RESPONSE") || res.headers.get("X-PAYMENT-RESPONSE");
      const receipt = paymentHeader ? decodeXPaymentResponse(paymentHeader) : null;

      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              {
                status: res.status,
                settlementReceipt: receipt,
                result: body,
              },
              null,
              2
            ),
          },
        ],
      };
    } catch (err) {
      return errorToolResponse(
        `${label} execution failed`,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  // Tool 5: Paid x402 Basename Resolver ($0.001 USDC)
  server.tool(
    "basename_resolve",
    'USE WHEN resolving a .base.eth basename to a 0x address or reverse-resolving a 0x address to its .base.eth name via Base L2Resolver ($0.001 USDC via x402). Example args: {"query":"jesse.base.eth"}.',
    {
      query: z
        .string()
        .min(3)
        .max(255)
        .describe("A .base.eth basename (e.g. jesse.base.eth) or 40-hex 0x EVM address"),
    },
    async ({ query }) => callPaidEndpoint(BASENAME_RESOLVE_PATH, "Basename resolve", { query })
  );

  // Tool 6: Paid x402 DEX Liquidity & Slippage Quote ($0.002 USDC)
  server.tool(
    "dex_liquidity_quote",
    'USE BEFORE executing a Base DEX swap to estimate pool depth, slippage (bps), price impact %, and execution risk ($0.002 USDC via x402). Example args: {"tokenAddress":"0x4200000000000000000000000000000000000006","tradeSizeUsd":1000}.',
    {
      tokenAddress: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("Target Base ERC-20 token contract address"),
      tradeSizeUsd: z
        .number()
        .min(1)
        .max(10_000_000)
        .optional()
        .describe("Simulated trade size in USD (default: 1000)"),
      chain: z
        .enum(["base-sepolia", "base"])
        .optional()
        .describe("Optional Base network override (defaults to base)"),
    },
    async ({ tokenAddress, tradeSizeUsd, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (tradeSizeUsd !== undefined) payload.tradeSizeUsd = tradeSizeUsd;
      if (chain) payload.chain = chain;
      return callPaidEndpoint(DEX_LIQUIDITY_QUOTE_PATH, "DEX liquidity quote", payload);
    }
  );

  // Tool 7: Paid x402 Whale Flow Signal ($0.003 USDC)
  server.tool(
    "whale_flow_signal",
    'USE WHEN analyzing real-time Base token 5m/1h/24h buy/sell pressure, volume-to-liquidity velocity, and whale accumulation vs distribution ($0.003 USDC via x402). Example args: {"tokenAddress":"0x4200000000000000000000000000000000000006"}.',
    {
      tokenAddress: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("Target Base ERC-20 token contract address"),
      chain: z
        .enum(["base-sepolia", "base"])
        .optional()
        .describe("Optional Base network override (defaults to base)"),
    },
    async ({ tokenAddress, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (chain) payload.chain = chain;
      return callPaidEndpoint(WHALE_FLOW_SIGNAL_PATH, "Whale flow signal", payload);
    }
  );

  // Tool 8: Paid x402 Cross-DEX Arbitrage Spread Scanner ($0.003 USDC)
  server.tool(
    "arb_spread_scanner",
    'USE WHEN scanning cross-DEX Base arbitrage spreads and generating a permissionless Morpho Blue 0%-fee flashloan execution blueprint with 85%/15% profit share ($0.003 USDC via x402). Example args: {"tokenAddress":"0x4200000000000000000000000000000000000006","tradeSizeUsd":5000}.',
    {
      tokenAddress: z
        .string()
        .regex(/^0x[a-fA-F0-9]{40}$/)
        .describe("Target Base ERC-20 token contract address"),
      tradeSizeUsd: z
        .number()
        .min(100)
        .max(1_000_000)
        .optional()
        .describe("Simulated flashloan/arbitrage trade size in USD (default: 5000)"),
      chain: z
        .enum(["base-sepolia", "base"])
        .optional()
        .describe("Optional Base network override (defaults to base)"),
    },
    async ({ tokenAddress, tradeSizeUsd, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (tradeSizeUsd !== undefined) payload.tradeSizeUsd = tradeSizeUsd;
      if (chain) payload.chain = chain;
      return callPaidEndpoint(ARB_SPREAD_SCANNER_PATH, "Arb spread scanner", payload);
    }
  );

  // Tool 9: Paid x402 Web Extract Markdown ($0.002 USDC)
  server.tool(
    "web_extract_md",
    'USE WHEN reading web pages or docs to fetch any public URL as clean LLM Markdown with prompt-injection defense ($0.002 USDC via x402). Example args: {"url":"https://baseguard.xyz/docs"}.',
    {
      url: z.string().url().describe("Public http(s) URL to extract as Markdown"),
      maxChars: z.number().int().min(500).max(40000).optional(),
    },
    async ({ url, maxChars }) => {
      const payload: Record<string, unknown> = { url };
      if (maxChars !== undefined) payload.maxChars = maxChars;
      return callPaidEndpoint(WEB_EXTRACT_MD_PATH, "Web Extract Markdown", payload);
    }
  );

  // Tool 10: Paid x402 Base RPC Read ($0.001 USDC)
  server.tool(
    "base_rpc_read",
    'USE WHEN querying live Base Mainnet state via read-only JSON-RPC without an API key ($0.001 USDC via x402). Example args: {"method":"eth_blockNumber","params":[]}.',
    {
      method: z.enum([
        "eth_blockNumber",
        "eth_getBalance",
        "eth_getCode",
        "eth_getTransactionCount",
        "eth_gasPrice",
        "eth_call",
        "eth_feeHistory",
        "eth_getLogs",
      ]),
      params: z.array(z.unknown()).optional(),
      chain: z.enum(["base-sepolia", "base"]).optional(),
    },
    async ({ method, params, chain }) => {
      const payload: Record<string, unknown> = { method, params: params ?? [] };
      if (chain) payload.chain = chain;
      return callPaidEndpoint(BASE_RPC_READ_PATH, "Base RPC Read", payload);
    }
  );

  // Tool 11: Paid x402 DeFi Yield Radar ($0.004 USDC)
  server.tool(
    "defi_yield_radar",
    'USE WHEN ranking Base & multi-chain DeFi yield pools by TVL and risk-adjusted APY ($0.004 USDC via x402). Example args: {"chain":"Base","stablecoinOnly":true,"limit":10}.',
    {
      chain: z.string().optional(),
      minTvlUsd: z.number().optional(),
      stablecoinOnly: z.boolean().optional(),
      limit: z.number().int().min(1).max(20).optional(),
    },
    async ({ chain, minTvlUsd, stablecoinOnly, limit }) => {
      const payload: Record<string, unknown> = {};
      if (chain) payload.chain = chain;
      if (minTvlUsd !== undefined) payload.minTvlUsd = minTvlUsd;
      if (stablecoinOnly !== undefined) payload.stablecoinOnly = stablecoinOnly;
      if (limit !== undefined) payload.limit = limit;
      return callPaidEndpoint(DEFI_YIELD_RADAR_PATH, "DeFi Yield Radar", payload);
    }
  );

  // Tool 12: Paid x402 Flashloan Arb Simulate ($0.001 USDC)
  server.tool(
    "arb_simulate",
    'USE BEFORE broadcasting a flashloan arb tx to build executeArb calldata and simulate BaseGuardPublicArbExecutor (0x0896...937) via eth_call ($0.001 USDC via x402).',
    {
      loanToken: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
      midToken: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
      flashLoanAmountWei: z.string().regex(/^\d+$/),
      router1: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
      router2: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
      calldata1: z.string().optional(),
      calldata2: z.string().optional(),
    },
    async (args) => {
      return callPaidEndpoint(ARB_SIMULATE_PATH, "Flashloan Arb Simulate", args);
    }
  );

  return server;
}

// Only start stdio transport when invoked directly as the MCP server CLI
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("mcp-server.ts") ||
    process.argv[1].endsWith("mcp-server.js") ||
    process.argv[1].endsWith("baseguard-mcp") ||
    process.argv[1].endsWith("baseguard-x402-mcp") ||
    process.argv[1].endsWith("x402-token-risk-oracle"));

if (isDirectRun) {
  const server = createMcpOracleServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
