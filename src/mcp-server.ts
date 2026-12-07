#!/usr/bin/env node
import "dotenv/config";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { DEEP_ENDPOINT_PATH, PAID_ENDPOINT_PATH } from "./schemas.js";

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
    version: "1.5.0",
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

  return server;
}

// Only start stdio transport when invoked directly as the MCP server CLI
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("mcp-server.ts") ||
    process.argv[1].endsWith("mcp-server.js") ||
    process.argv[1].endsWith("baseguard-x402-mcp"));

if (isDirectRun) {
  const server = createMcpOracleServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
