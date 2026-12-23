#!/usr/bin/env node
import "dotenv/config";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CATALOG_VERSION } from "./catalog.js";
import { SUPPORTED_EVM_CHAINS } from "./evm-chains.js";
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

const MCP_SECURITY_EVAL_PATH = "/api/v1/mcp-security-eval";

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

const READ_ONLY_OPEN_WORLD_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;

const OracleStatusOutputSchema = z
  .object({
    status: z.string().optional().describe("Service health state (e.g. ok)"),
    version: z.string().optional().describe("BaseGuard API version"),
    network: z.string().optional().describe("Active Base network identifier"),
    priceUsd: z.string().optional().describe("Standard token audit price in USD"),
    cache: z.record(z.unknown()).optional().describe("Cache hit rate and entry count metrics"),
  })
  .passthrough();

const PreviewTokenAuditOutputSchema = z
  .object({
    mode: z.string().optional().describe("Preview mode identifier (e.g. FREE_PREVIEW)"),
    address: z.string().optional().describe("Validated 0x-prefixed EVM contract address"),
    network: z.string().optional().describe("Target Base network"),
    pricing: z.record(z.unknown()).optional().describe("x402 pricing metadata for paid unlock"),
    paymentTerms: z.record(z.unknown()).optional().describe("Machine-readable x402 unlock terms"),
  })
  .passthrough();

const PaidAuditOutputSchema = z
  .object({
    status: z.number().int().describe("HTTP status code returned by the API (200 settled, 402 payment required)"),
    settlementReceipt: z
      .unknown()
      .nullable()
      .optional()
      .describe("Decoded x402 settlement receipt when paid"),
    auditResult: z
      .record(z.unknown())
      .optional()
      .describe("Structured risk audit verdict, opcode findings, proxy inspection, and attestation"),
    note: z
      .string()
      .optional()
      .describe("Setup hint returned when BUYER_PRIVATE_KEY is unset and HTTP 402 is returned"),
    paymentChallenge: z
      .unknown()
      .optional()
      .describe("Machine-readable x402 payment requirements returned on HTTP 402"),
  })
  .passthrough();

const PaidResultOutputSchema = z
  .object({
    status: z.number().int().describe("HTTP status code returned by the API (200 settled, 402 payment required)"),
    settlementReceipt: z
      .unknown()
      .nullable()
      .optional()
      .describe("Decoded x402 settlement receipt when paid"),
    result: z
      .unknown()
      .optional()
      .describe("Structured endpoint response payload when HTTP 200 is returned"),
    note: z
      .string()
      .optional()
      .describe("Setup hint returned when BUYER_PRIVATE_KEY is unset and HTTP 402 is returned"),
    paymentChallenge: z
      .unknown()
      .optional()
      .describe("Machine-readable x402 payment requirements returned on HTTP 402"),
  })
  .passthrough();

async function parseJsonSafely(res: Response): Promise<unknown> {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { rawBody: text };
  }
}

function asStructuredObject(data: unknown): Record<string, unknown> {
  if (data !== null && typeof data === "object" && !Array.isArray(data)) {
    return data as Record<string, unknown>;
  }
  return { data };
}

function jsonToolResponse(payload: Record<string, unknown>) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload, null, 2),
      },
    ],
    structuredContent: payload,
  };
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
    version: CATALOG_VERSION,
  });

  async function callPaidEndpoint(
    endpointPath: string,
    label: string,
    payload: Record<string, unknown>,
    resultKey: "result" | "auditResult" = "result"
  ) {
    const targetUrl = `${apiBaseUrl}${endpointPath}`;
    const requestBody = JSON.stringify(payload);
    try {
      if (!buyerPrivateKey) {
        const res = await fetch(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: requestBody,
          signal: AbortSignal.timeout(15_000),
        });
        const challenge = await parseJsonSafely(res);
        return jsonToolResponse({
          status: res.status,
          note: "Set BUYER_PRIVATE_KEY in MCP server env to auto-sign x402 USDC payments.",
          paymentChallenge: challenge,
        });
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

      return jsonToolResponse({
        status: res.status,
        settlementReceipt: receipt,
        [resultKey]: body,
      });
    } catch (err) {
      return errorToolResponse(
        `${label} execution failed`,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  // Tool 1: Free health & pricing discovery
  server.registerTool(
    "get_oracle_status",
    {
      title: "Oracle Health & Pricing Status",
      description:
        "Check BaseGuard API availability, active Base network, x402 USDC/ETH pricing, and cache hit metrics without payment. Takes no arguments. Returns service status, version, network, pricing, and cache telemetry. Use before calling paid tools; for contract-specific address validation and payment terms use preview_token_audit.",
      inputSchema: {},
      outputSchema: OracleStatusOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async () => {
      try {
        const res = await fetch(`${apiBaseUrl}/api/v1/health`, { signal: AbortSignal.timeout(10_000) });
        const data = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Oracle health check returned HTTP ${res.status}`, data);
        }
        return jsonToolResponse(asStructuredObject(data));
      } catch (err) {
        return errorToolResponse(
          `Failed to reach oracle API at ${apiBaseUrl}`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  // Tool 2: Free address preview
  server.registerTool(
    "preview_token_audit",
    {
      title: "Token Audit Preview & x402 Terms",
      description:
        "Validate a 20-byte 0x EVM contract address on Base and inspect exact x402 payment unlock terms without incurring fees. Accepts a Base 0x contract address. Returns preview mode status, normalized address, and machine-readable x402 pricing terms. Use before paying for an audit; for fast (<200ms) bytecode risk scoring use audit_token_risk; for full swap-simulation honeypot testing use deep_honeypot_audit.",
      inputSchema: {
        address: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("EVM smart contract or ERC-20 token address on Base (0x-prefixed 40 hex characters)"),
      },
      outputSchema: PreviewTokenAuditOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ address }) => {
      try {
        const res = await fetch(
          `${apiBaseUrl}/api/v1/preview?address=${encodeURIComponent(address)}`,
          { signal: AbortSignal.timeout(10_000) }
        );
        const data = await parseJsonSafely(res);
        if (!res.ok) {
          return errorToolResponse(`Preview endpoint returned HTTP ${res.status}`, data);
        }
        return jsonToolResponse(asStructuredObject(data));
      } catch (err) {
        return errorToolResponse(
          `Failed to reach preview endpoint at ${apiBaseUrl}`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  );

  // Tool 3: Paid x402 Token Risk Audit ($0.01 USDC)
  server.registerTool(
    "audit_token_risk",
    {
      title: "Token Risk & Rug Audit (Base/EVM)",
      description:
        "Scan a Base/EVM token contract for bytecode opcode hazards, EIP-1967 proxy implementation risks, gasShield metrics, and SHA-256 attestation ($0.01 USDC via x402). Accepts a 0x contract address and optional Base network override. Returns HTTP status, settlement receipt, and structured risk verdict (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for fast (<200ms) single-token Base/EVM risk checks; for full swap-simulation honeypot testing and DEX reserve verification use deep_honeypot_audit; for free address validation use preview_token_audit.",
      inputSchema: {
        address: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("Target EVM smart contract or ERC-20 token address on Base"),
        chain: z
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to server network)"),
      },
      outputSchema: PaidAuditOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ address, chain }) => {
      const payload: Record<string, unknown> = {
        address,
        includeBytecodeMetrics: true,
      };
      if (chain) {
        payload.chain = chain;
      }
      return callPaidEndpoint(PAID_ENDPOINT_PATH, "Paid audit request", payload, "auditResult");
    }
  );

  // Tool 4: Tier-2 Paid Deep Honeypot & DEX Liquidity Audit ($0.05 USDC)
  server.registerTool(
    "deep_honeypot_audit",
    {
      title: "Deep Honeypot & DEX Liquidity Audit (Base)",
      description:
        "Run live eth_call transfer simulation, Uniswap V2/Aerodrome reserve inspection, flashloan trap checks, and multi-layer consensus scoring for a Base token ($0.05 USDC via x402). Accepts a 0x contract address and optional Base network override. Returns HTTP status, settlement receipt, and deep honeypot audit verdict (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for high-value swaps or newly deployed tokens requiring transfer simulation; for fast (<200ms) bytecode-only screening use audit_token_risk; for slippage estimation only use dex_liquidity_quote.",
      inputSchema: {
        address: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("Target EVM smart contract or ERC-20 token address on Base"),
        chain: z
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to server network)"),
      },
      outputSchema: PaidAuditOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ address, chain }) => {
      const payload: Record<string, unknown> = {
        address,
        includeBytecodeMetrics: true,
      };
      if (chain) {
        payload.chain = chain;
      }
      return callPaidEndpoint(DEEP_ENDPOINT_PATH, "Deep honeypot audit", payload, "auditResult");
    }
  );

  // Tool 5: Paid x402 Basename Resolver ($0.001 USDC)
  server.registerTool(
    "basename_resolve",
    {
      title: "Base Name Service (.base.eth) Resolver",
      description:
        "Forward-resolve a .base.eth basename to a 0x EVM address or reverse-resolve a 0x address to its .base.eth name via Base L2Resolver ($0.001 USDC via x402). Accepts a .base.eth name or 40-hex 0x address. Returns HTTP status, settlement receipt, and resolved name/address record (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for Base naming resolution only; for arbitrary contract state or JSON-RPC queries use base_rpc_read.",
      inputSchema: {
        query: z
          .string()
          .min(3)
          .max(255)
          .describe("A .base.eth basename (e.g. jesse.base.eth) or 40-hex 0x EVM address"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ query }) => callPaidEndpoint(BASENAME_RESOLVE_PATH, "Basename resolve", { query })
  );

  // Tool 6: Paid x402 DEX Liquidity & Slippage Quote ($0.002 USDC)
  server.registerTool(
    "dex_liquidity_quote",
    {
      title: "Base DEX Liquidity & Slippage Quote",
      description:
        "Estimate Base DEX pool depth, expected slippage in basis points, price impact percentage, and execution risk for a candidate swap ($0.002 USDC via x402). Accepts a Base ERC-20 token address, optional USD trade size (1 to 10,000,000), and optional Base network override. Returns HTTP status, settlement receipt, and pool liquidity/slippage metrics (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for single-pool swap slippage estimation; for cross-DEX arbitrage spreads use arb_spread_scanner; for transfer-simulation honeypot testing use deep_honeypot_audit.",
      inputSchema: {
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
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to base)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ tokenAddress, tradeSizeUsd, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (tradeSizeUsd !== undefined) payload.tradeSizeUsd = tradeSizeUsd;
      if (chain) payload.chain = chain;
      return callPaidEndpoint(DEX_LIQUIDITY_QUOTE_PATH, "DEX liquidity quote", payload);
    }
  );

  // Tool 7: Paid x402 Whale Flow Signal ($0.003 USDC)
  server.registerTool(
    "whale_flow_signal",
    {
      title: "Base Token Whale Flow & Orderflow Signal",
      description:
        "Analyze 5m, 1h, and 24h buy/sell pressure, volume-to-liquidity velocity, and whale accumulation or distribution signals for a Base ERC-20 token ($0.003 USDC via x402). Accepts a Base token address and optional Base network override. Returns HTTP status, settlement receipt, and directional orderflow metrics (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for short-term token flow analysis; for pool depth and slippage quotes use dex_liquidity_quote; for token contract risk checks use audit_token_risk.",
      inputSchema: {
        tokenAddress: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("Target Base ERC-20 token contract address"),
        chain: z
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to base)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ tokenAddress, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (chain) payload.chain = chain;
      return callPaidEndpoint(WHALE_FLOW_SIGNAL_PATH, "Whale flow signal", payload);
    }
  );

  // Tool 8: Paid x402 Cross-DEX Arbitrage Spread Scanner ($0.003 USDC)
  server.registerTool(
    "arb_spread_scanner",
    {
      title: "Cross-DEX Arbitrage Spread Scanner (Base)",
      description:
        "Scan cross-DEX Base price spreads for a token and generate a permissionless Morpho Blue 0%-fee flashloan execution blueprint with 85%/15% profit split ($0.003 USDC via x402). Accepts a Base ERC-20 token address, optional USD trade size (100 to 1,000,000), and optional Base network override. Returns HTTP status, settlement receipt, and spread/route telemetry (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for discovering cross-DEX spreads; for simulating exact executeArb calldata via eth_call before broadcast use arb_simulate; for single-swap slippage quotes use dex_liquidity_quote.",
      inputSchema: {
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
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to base)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ tokenAddress, tradeSizeUsd, chain }) => {
      const payload: Record<string, unknown> = { tokenAddress };
      if (tradeSizeUsd !== undefined) payload.tradeSizeUsd = tradeSizeUsd;
      if (chain) payload.chain = chain;
      return callPaidEndpoint(ARB_SPREAD_SCANNER_PATH, "Arb spread scanner", payload);
    }
  );

  // Tool 9: Paid x402 Web Extract Markdown ($0.002 USDC)
  server.registerTool(
    "web_extract_md",
    {
      title: "Public Web Page to Markdown Extractor",
      description:
        "Fetch a public http(s) URL and convert its HTML content into sanitized Markdown with prompt-injection filtering ($0.002 USDC via x402). Accepts a public URL and optional maxChars limit (500 to 40,000). Returns HTTP status, settlement receipt, and extracted Markdown payload (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for reading public web pages or documentation; for auditing a remote MCP server endpoint for tool poisoning or schema flaws use mcp_security_eval.",
      inputSchema: {
        url: z.string().url().describe("Public http(s) URL to extract as Markdown"),
        maxChars: z
          .number()
          .int()
          .min(500)
          .max(40000)
          .optional()
          .describe("Optional maximum character count for extracted Markdown (500-40000)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ url, maxChars }) => {
      const payload: Record<string, unknown> = { url };
      if (maxChars !== undefined) payload.maxChars = maxChars;
      return callPaidEndpoint(WEB_EXTRACT_MD_PATH, "Web Extract Markdown", payload);
    }
  );

  // Tool 10: Paid x402 Base RPC Read ($0.001 USDC)
  server.registerTool(
    "base_rpc_read",
    {
      title: "Base Read-Only JSON-RPC Proxy",
      description:
        "Execute a whitelisted read-only JSON-RPC call against Base without managing an RPC API key ($0.001 USDC via x402). Accepts a read-only method name, optional params array, and optional Base network override. Returns HTTP status, settlement receipt, and raw JSON-RPC result (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for direct chain state reads; for structured token security scoring use audit_token_risk; for .base.eth resolution use basename_resolve.",
      inputSchema: {
        method: z
          .enum([
            "eth_blockNumber",
            "eth_getBalance",
            "eth_getCode",
            "eth_getTransactionCount",
            "eth_gasPrice",
            "eth_call",
            "eth_feeHistory",
            "eth_getLogs",
          ])
          .describe("Whitelisted read-only EVM JSON-RPC method name"),
        params: z
          .array(z.unknown())
          .optional()
          .describe("Optional positional JSON-RPC parameters array (defaults to [])"),
        chain: z
          .enum(SUPPORTED_EVM_CHAINS)
          .optional()
          .describe("Optional Base network override (defaults to server network)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ method, params, chain }) => {
      const payload: Record<string, unknown> = { method, params: params ?? [] };
      if (chain) payload.chain = chain;
      return callPaidEndpoint(BASE_RPC_READ_PATH, "Base RPC Read", payload);
    }
  );

  // Tool 11: Paid x402 DeFi Yield Radar ($0.004 USDC)
  server.registerTool(
    "defi_yield_radar",
    {
      title: "DeFi Yield Pool Radar (Base & Multi-Chain)",
      description:
        "Rank Base and multi-chain DeFi yield pools by TVL and risk-adjusted APY ($0.004 USDC via x402). Accepts optional chain filter, minimum TVL in USD, stablecoinOnly filter, and result limit (1-20). Returns HTTP status, settlement receipt, and ranked pool list (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for yield pool screening; for single-token swap liquidity quotes use dex_liquidity_quote.",
      inputSchema: {
        chain: z
          .string()
          .optional()
          .describe("Optional chain name filter (e.g. Base, Ethereum, Arbitrum)"),
        minTvlUsd: z
          .number()
          .optional()
          .describe("Optional minimum pool TVL threshold in USD"),
        stablecoinOnly: z
          .boolean()
          .optional()
          .describe("Optional filter restricting results to stablecoin pools"),
        limit: z
          .number()
          .int()
          .min(1)
          .max(20)
          .optional()
          .describe("Maximum number of pools to return (1-20)"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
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
  server.registerTool(
    "arb_simulate",
    {
      title: "Flashloan Arbitrage Calldata Simulator (Base)",
      description:
        "Build executeArb calldata and simulate BaseGuardPublicArbExecutor (0x0896...937) via read-only eth_call before broadcasting a transaction ($0.001 USDC via x402). Accepts loanToken, midToken, flashLoanAmountWei, router1, router2, and optional calldata1/calldata2 hex strings. Returns HTTP status, settlement receipt, and simulation profit/revert output (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use to verify a specific flashloan route via eth_call; for discovering cross-DEX spreads first use arb_spread_scanner.",
      inputSchema: {
        loanToken: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("0x address of the Morpho Blue flashloan token on Base"),
        midToken: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("0x address of the intermediate swap token"),
        flashLoanAmountWei: z
          .string()
          .regex(/^\d+$/)
          .describe("Flashloan amount in base units (wei) as a non-negative integer string"),
        router1: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("0x address of the first DEX router"),
        router2: z
          .string()
          .regex(/^0x[a-fA-F0-9]{40}$/)
          .describe("0x address of the second DEX router"),
        calldata1: z
          .string()
          .optional()
          .describe("Optional 0x-prefixed swap calldata for router1"),
        calldata2: z
          .string()
          .optional()
          .describe("Optional 0x-prefixed swap calldata for router2"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async (args) => {
      return callPaidEndpoint(ARB_SIMULATE_PATH, "Flashloan Arb Simulate", args);
    }
  );

  // Tool 13: Paid x402 MCP Security & Tool-Poisoning Evaluator ($0.25 USDC)
  server.registerTool(
    "mcp_security_eval",
    {
      title: "MCP Server Security & Tool-Poisoning Evaluator",
      description:
        "Audit a remote MCP server endpoint or raw MCP tool definitions for tool-poisoning prompt injections, shadow tool overrides, unsafe annotations, missing schemas, and data-exfiltration patterns ($0.25 USDC via x402). Accepts an optional serverUrl (http/https MCP endpoint), optional raw tools array, and optional serverName label. Returns HTTP status, settlement receipt, and structured security score, findings, and remediation guidance (or HTTP 402 paymentChallenge when BUYER_PRIVATE_KEY is unset). Use for auditing MCP servers or tool manifests; for general web page text extraction use web_extract_md; for EVM token contract audits use audit_token_risk.",
      inputSchema: {
        serverUrl: z
          .string()
          .url()
          .optional()
          .describe("Remote http(s) MCP server endpoint URL to probe via JSON-RPC tools/list"),
        tools: z
          .array(z.record(z.unknown()))
          .optional()
          .describe("Optional raw MCP tools/list entries to evaluate directly without probing a remote URL"),
        serverName: z
          .string()
          .min(1)
          .max(120)
          .optional()
          .describe("Optional display label for the MCP server under evaluation"),
      },
      outputSchema: PaidResultOutputSchema,
      annotations: READ_ONLY_OPEN_WORLD_ANNOTATIONS,
    },
    async ({ serverUrl, tools, serverName }) => {
      const payload: Record<string, unknown> = {};
      if (serverUrl !== undefined) payload.serverUrl = serverUrl;
      if (tools !== undefined) payload.tools = tools;
      if (serverName !== undefined) payload.serverName = serverName;
      return callPaidEndpoint(MCP_SECURITY_EVAL_PATH, "MCP Security Eval", payload);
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
