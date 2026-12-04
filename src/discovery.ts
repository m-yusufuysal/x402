import type { AppConfig } from "./config.js";
import { GEO_GUIDES } from "./guides.js";
import { FEATURED_BASE_TOKENS } from "./web.js";
import {
  BATCH_ENDPOINT_DESCRIPTION,
  BATCH_ENDPOINT_INPUT_SCHEMA,
  BATCH_ENDPOINT_OUTPUT_SCHEMA,
  BATCH_ENDPOINT_PATH,
  COMPLIANCE_ENDPOINT_DESCRIPTION,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_DESCRIPTION,
  DEEP_ENDPOINT_OUTPUT_SCHEMA,
  DEEP_ENDPOINT_PATH,
  PAID_ENDPOINT_DESCRIPTION,
  PAID_ENDPOINT_INPUT_SCHEMA,
  PAID_ENDPOINT_OUTPUT_SCHEMA,
  PAID_ENDPOINT_PATH,
} from "./schemas.js";

export function buildAgentCard(config: AppConfig) {
  const registrations =
    config.erc8004AgentId !== undefined && config.erc8004RegistryAddress
      ? [
          {
            agentId: config.erc8004AgentId,
            agentRegistry: `${config.networkMeta.caip2}:${config.erc8004RegistryAddress}`,
          },
        ]
      : [];

  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004",
    protocolVersion: "0.3.0",
    name: config.agentName,
    version: config.agentVersion,
    description:
      "Autonomous on-chain token & smart contract security risk oracle on Base. Pay-per-call via x402 (USDC) with deterministic JSON verdicts, bytecode opcode/selector scanning, EIP-1967 proxy inspection, and SHA-256 attestations.",
    url: config.publicBaseUrl,
    documentationUrl: `${config.publicBaseUrl}/llms.txt`,
    active: true,
    x402Support: true,
    payment: {
      protocol: "x402",
      version: 1,
      scheme: "exact",
      network: config.network,
      chainId: config.networkMeta.chainId,
      caip2: config.networkMeta.caip2,
      asset: config.networkMeta.usdcAddress,
      assetSymbol: "USDC",
      payTo: config.payTo,
      defaultPriceUsd: config.priceUsd,
      facilitatorMode: config.facilitatorMode,
    },
    endpoints: [
      {
        name: "x402-http",
        endpoint: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
        method: "POST",
        version: "1.0",
        priceUsd: config.priceUsd,
      },
      {
        name: "A2A",
        endpoint: `${config.publicBaseUrl}/.well-known/agent-card.json`,
        version: "1.0",
        skills: ["token-risk-audit", "smart-contract-security-oracle", "erc20-honeypot-check"],
      },
      {
        name: "MCP",
        endpoint: `${config.publicBaseUrl}/mcp`,
        transport: "streamable-http",
        version: "1.0",
        note: "Direct remote MCP JSON-RPC endpoint (or local stdio via `npx x402-token-risk-oracle`)",
      },
      {
        name: "x402-bazaar",
        endpoint: `${config.publicBaseUrl}/api/v1/bazaar.json`,
        version: "1.0",
      },
    ],
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
      deterministicOutput: true,
      cryptographicAttestation: true,
    },
    skills: [
      {
        id: "token-risk-audit",
        name: "On-Chain Token & Smart Contract Risk Audit",
        description: PAID_ENDPOINT_DESCRIPTION,
        tags: [
          "security",
          "defi",
          "base",
          "erc20",
          "smart-contract",
          "honeypot",
          "proxy",
          "x402",
          "oracle",
        ],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.priceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
        outputSchema: PAID_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        id: "deep-honeypot-audit",
        name: "Deep Honeypot, DEX Liquidity & Transfer Simulation Audit",
        description: DEEP_ENDPOINT_DESCRIPTION,
        tags: [
          "honeypot",
          "liquidity",
          "uniswap",
          "aerodrome",
          "simulation",
          "rug-pull",
          "base",
          "x402",
        ],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.deepPriceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
        outputSchema: DEEP_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        id: "batch-risk-audit",
        name: "Parallel Batch Token Risk Audit (up to 10 tokens)",
        description: BATCH_ENDPOINT_DESCRIPTION,
        tags: ["batch", "sniper", "portfolio", "high-throughput", "base", "x402", "erc20"],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.batchPriceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: BATCH_ENDPOINT_INPUT_SCHEMA,
        outputSchema: BATCH_ENDPOINT_OUTPUT_SCHEMA,
      },
    ],
    registrations,
    supportedTrust: ["crypto-economic", "reputation", "deterministic-attestation"],
  };
}

export function buildAgentRegistration(config: AppConfig) {
  const card = buildAgentCard(config);
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    domain: config.publicBaseUrl,
    agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
    registrations: card.registrations,
  };
}

export function buildBazaarManifest(config: AppConfig) {
  return {
    x402Version: 1,
    provider: {
      name: config.agentName,
      version: config.agentVersion,
      baseUrl: config.publicBaseUrl,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
      llmsTxt: `${config.publicBaseUrl}/llms.txt`,
    },
    resources: [
      {
        resource: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: PAID_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.priceUsd,
          maxAmountRequired: String(config.priceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 350,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: PAID_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DEEP_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.deepPriceUsd,
          maxAmountRequired: String(config.deepPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 650,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: DEEP_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${BATCH_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: BATCH_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.batchPriceUsd,
          maxAmountRequired: String(config.batchPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 250,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...BATCH_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: BATCH_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${COMPLIANCE_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: COMPLIANCE_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.compliancePriceUsd,
          maxAmountRequired: String(config.compliancePriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 350,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
      },
    ],
  };
}

export function buildLlmsTxt(config: AppConfig): string {
  return `# ${config.agentName} (v${config.agentVersion})

> Autonomous pay-per-call On-Chain Token & Smart Contract Security Risk Oracle on Base.
> Built for AI agents using the x402 HTTP 402 micro-payment protocol (USDC on ${config.network}).

## Why Agents Pay ${config.priceUsd} USDC Here
- **Prevents Catastrophic Loss**: Before executing any swap, approval, or transfer on Base, verify in <500ms whether a token contract is a honeypot, upgradeable proxy, contains \`SELFDESTRUCT\`, or exposes privileged \`mint\` / \`setTax\` / \`blacklist\` selectors.
- **100% Deterministic JSON Schema**: Guaranteed \`risk.score\` (0-100), \`risk.verdict\` (\`SAFE | CAUTION | HIGH_RISK | CRITICAL\`), \`risk.recommendedAction\` (\`ALLOW | REQUIRE_MANUAL_REVIEW | BLOCK\`), and \`confidenceScore\`.
- **Cryptographic Attestation**: Every response includes a SHA-256 \`attestation.payloadHash\` over the canonical audit payload plus transparent \`billing\` cost & latency metadata.
- **Zero API Keys / Zero Onboarding**: No signup, no subscriptions. Pay ${config.priceUsd} USDC per call via standard \`X-PAYMENT\` header (EIP-3009).

## Discovery Endpoints (Free)
- Agent Card (ERC-8004 / A2A): \`GET ${config.publicBaseUrl}/.well-known/agent-card.json\`
- Remote MCP Server & Card: \`${config.publicBaseUrl}/mcp\` & \`GET ${config.publicBaseUrl}/.well-known/mcp/server-card.json\`
- Coding-Agent Skill & 1-Line Install: \`GET ${config.publicBaseUrl}/skill.md\` & \`GET ${config.publicBaseUrl}/install\`
- Live Benchmarks & Methodology: \`GET ${config.publicBaseUrl}/benchmarks\` & \`GET ${config.publicBaseUrl}/api/v1/benchmarks.json\`
- Engineering Guides (GEO): \`GET ${config.publicBaseUrl}/guides\`
- x402 Bazaar Manifest: \`GET ${config.publicBaseUrl}/api/v1/bazaar.json\`
- Health & Status: \`GET ${config.publicBaseUrl}/api/v1/health\`
- Free Address Preview: \`GET ${config.publicBaseUrl}/api/v1/preview?address=${config.networkMeta.usdcAddress}\`

## Paid Endpoints (\`${config.network}\` USDC)
1. **Standard Audit (${config.priceUsd} USDC):** \`POST ${config.publicBaseUrl}${PAID_ENDPOINT_PATH}\` — Live bytecode + EIP-1967 proxy implementation scan, dangerous opcodes, privileged selectors, ERC-20 metadata, SHA-256 attestation.
2. **Deep Honeypot & Liquidity Audit (${config.deepPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}\` — Everything in Standard Audit PLUS Uniswap V2 & Aerodrome liquidity pool checks, live \`eth_call\` transfer honeypot simulation, owner concentration & burned supply ratio.
3. **Batch Risk Audit (${config.batchPriceUsd} USDC — up to 10 tokens):** \`POST ${config.publicBaseUrl}${BATCH_ENDPOINT_PATH}\` — Parallel batch scanning for sniper & portfolio agents (20% cheaper per token, <30ms on cached blocks).
- **Content-Type**: \`application/json\`
- **Payment Asset**: USDC (\`${config.networkMeta.usdcAddress}\`) on \`${config.network}\` (Chain ID \`${config.networkMeta.chainId}\`)
- **Pay-To**: \`${config.payTo}\`

### Request Body
\`\`\`json
{
  "address": "${config.networkMeta.usdcAddress}",
  "chain": "${config.network}",
  "includeBytecodeMetrics": true
}
\`\`\`

### Autonomous Agent Call Example (\`x402-fetch\`)
\`\`\`ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${config.publicBaseUrl}${PAID_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "${config.networkMeta.usdcAddress}" }),
});
const audit = await res.json();
console.log(audit.risk.verdict, audit.risk.score);
\`\`\`

### Unpaid Probe (Returns HTTP 402 Payment Required)
\`\`\`bash
curl -i -X POST ${config.publicBaseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${config.networkMeta.usdcAddress}"}'
\`\`\`
`;
}

export function buildOpenApiSpec(config: AppConfig) {
  return {
    openapi: "3.1.0",
    info: {
      title: config.agentName,
      version: config.agentVersion,
      description:
        "Autonomous AI-agent pay-per-call on-chain token & smart contract risk oracle on Base. Uses HTTP 402 (x402) USDC micro-payments with zero API keys and deterministic SHA-256 attested JSON verdicts.",
      contact: {
        url: `${config.publicBaseUrl}/llms.txt`,
      },
    },
    servers: [{ url: config.publicBaseUrl, description: `Production (${config.network})` }],
    "x-x402": {
      version: 1,
      scheme: "exact",
      network: config.network,
      chainId: config.networkMeta.chainId,
      asset: config.networkMeta.usdcAddress,
      assetSymbol: "USDC",
      payTo: config.payTo,
      bazaarManifest: `${config.publicBaseUrl}/api/v1/bazaar.json`,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
    },
    paths: {
      "/api/v1/health": {
        get: {
          operationId: "getHealth",
          summary: "Free oracle health, pricing, cache stats, and reliability status",
          responses: { "200": { description: "Healthy oracle status JSON" } },
        },
      },
      "/api/v1/preview": {
        get: {
          operationId: "previewTokenAudit",
          summary: "Free EVM address validation and locked security preview",
          parameters: [
            {
              name: "address",
              in: "query",
              required: true,
              schema: { type: "string", pattern: "^0x[a-fA-F0-9]{40}$" },
            },
          ],
          responses: {
            "200": { description: "Preview metadata & upgrade instructions" },
            "400": { description: "Invalid EVM address" },
          },
        },
      },
      "/feed/recent": {
        get: {
          operationId: "getRecentRiskFeed",
          summary: "Free live summary feed of recently audited Base tokens",
          responses: { "200": { description: "Recent token risk summaries" } },
        },
      },
      [PAID_ENDPOINT_PATH]: {
        post: {
          operationId: "auditTokenRisk",
          summary: `Standard on-chain bytecode + EIP-1967 proxy implementation audit (${config.priceUsd} USDC via x402)`,
          description: PAID_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.priceUsd,
            maxAmountRequired: String(config.priceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: ["base", "base-sepolia"] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic token risk audit with SHA-256 attestation",
              content: { "application/json": { schema: PAID_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 payment requirements" },
            "400": { description: "Invalid request body (payment not settled)" },
          },
        },
      },
      [DEEP_ENDPOINT_PATH]: {
        post: {
          operationId: "deepHoneypotAudit",
          summary: `Deep honeypot transfer simulation, Uniswap/Aerodrome liquidity & owner concentration audit (${config.deepPriceUsd} USDC via x402)`,
          description: DEEP_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.deepPriceUsd,
            maxAmountRequired: String(config.deepPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: ["base", "base-sepolia"] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deep honeypot & liquidity audit with SHA-256 attestation",
              content: { "application/json": { schema: DEEP_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 payment requirements" },
          },
        },
      },
      [BATCH_ENDPOINT_PATH]: {
        post: {
          operationId: "batchRiskAudit",
          summary: `Parallel batch risk audit for up to 10 Base tokens (${config.batchPriceUsd} USDC via x402)`,
          description: BATCH_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.batchPriceUsd,
            maxAmountRequired: String(config.batchPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["addresses"],
                  properties: {
                    addresses: {
                      type: "array",
                      minItems: 1,
                      maxItems: 10,
                      items: { type: "string" },
                    },
                    chain: { type: "string", enum: ["base", "base-sepolia"] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Batch risk audit summary & individual results",
              content: { "application/json": { schema: BATCH_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 payment requirements" },
          },
        },
      },
    },
  };
}

export function buildAiPluginManifest(config: AppConfig) {
  return {
    schema_version: "v1",
    name_for_human: config.agentName,
    name_for_model: "baseguard_x402_risk_oracle",
    description_for_human:
      "Pay-per-call on-chain token security, EIP-1967 proxy, DEX liquidity & honeypot risk oracle on Base via x402 USDC.",
    description_for_model:
      "Use BaseGuard before executing any Base swap, approval, or token transfer. Supports $0.01 standard bytecode/proxy audit, $0.05 deep honeypot + Uniswap/Aerodrome liquidity simulation, and $0.08 parallel batch audit (up to 10 tokens). Payment is handled natively via HTTP 402 (x402 USDC on Base) with zero API keys.",
    auth: {
      type: "none",
      x402_payment_required: true,
    },
    api: {
      type: "openapi",
      url: `${config.publicBaseUrl}/openapi.json`,
    },
    logo_url: `${config.publicBaseUrl}/api/v1/health`,
    contact_email: "security@baseguard.dev",
    legal_info_url: `${config.publicBaseUrl}/llms.txt`,
  };
}

export function buildWellKnownX402(config: AppConfig) {
  const bazaar = buildBazaarManifest(config);
  return {
    protocol: "x402",
    x402Version: 1,
    provider: bazaar.provider,
    network: config.network,
    chainId: config.networkMeta.chainId,
    caip2: config.networkMeta.caip2,
    asset: config.networkMeta.usdcAddress,
    assetSymbol: "USDC",
    payTo: config.payTo,
    facilitatorMode: config.facilitatorMode,
    endpoints: bazaar.resources,
    discovery: {
      openapi: `${config.publicBaseUrl}/openapi.json`,
      llmsTxt: `${config.publicBaseUrl}/llms.txt`,
      llmsFullTxt: `${config.publicBaseUrl}/llms-full.txt`,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
      aiPlugin: `${config.publicBaseUrl}/.well-known/ai-plugin.json`,
      bazaar: `${config.publicBaseUrl}/api/v1/bazaar.json`,
      recentFeed: `${config.publicBaseUrl}/feed/recent`,
    },
  };
}

export function buildLlmsFullTxt(config: AppConfig): string {
  return `# ${config.agentName} (v${config.agentVersion}) — Full Machine Reference

> High-throughput, block-cached, deterministic On-Chain Token & Smart Contract Security Oracle on Base.
> Pay-per-call via HTTP 402 (x402 USDC on \`${config.network}\`). Zero API keys. Zero subscriptions.

## 1. Pricing & ROI Comparison for Autonomous Agents

| Endpoint | Cost (USDC) | Best For | Typical Latency |
|---|---|---|---|
| \`POST ${PAID_ENDPOINT_PATH}\` | ${config.priceUsd} | Fast pre-trade bytecode + EIP-1967 proxy implementation scan | <30ms cached / ~250ms live |
| \`POST ${DEEP_ENDPOINT_PATH}\` | ${config.deepPriceUsd} | Full honeypot \`eth_call\` transfer sim + Uniswap V2 & Aerodrome liquidity + owner concentration | <30ms cached / ~500ms live |
| \`POST ${BATCH_ENDPOINT_PATH}\` | ${config.batchPriceUsd} | Sniper / portfolio bots auditing up to 10 tokens in parallel (20% discount) | <50ms cached / ~350ms live |
| \`GET /api/v1/preview?address=0x...\` | Free | Address validation & preview | <10ms |
| \`GET /feed/recent\` | Free | Recently audited Base tokens summary | <10ms |

## 2. Payment Specification (x402 v1 / EIP-3009)
- **Network:** \`${config.network}\` (Chain ID \`${config.networkMeta.chainId}\`, CAIP-2 \`${config.networkMeta.caip2}\`)
- **Asset:** USDC (\`${config.networkMeta.usdcAddress}\`)
- **Pay-To Wallet:** \`${config.payTo}\`
- **No Charge on Error:** HTTP 400 (schema validation error) and HTTP 500 skip x402 settlement — agents are never charged for failed requests.
- **Block-Scoped Cache:** Repeated lookups within ${Math.round(config.cacheTtlMs / 1000)}s return \`X-Oracle-Cache: HIT\` in <30ms.

## 3. Discovery Endpoints
- OpenAPI 3.1 Spec: \`${config.publicBaseUrl}/openapi.json\`
- ERC-8004 / A2A Agent Card: \`${config.publicBaseUrl}/.well-known/agent-card.json\`
- x402 Discovery JSON: \`${config.publicBaseUrl}/.well-known/x402.json\`
- AI Plugin Manifest: \`${config.publicBaseUrl}/.well-known/ai-plugin.json\`
- x402 Bazaar Manifest: \`${config.publicBaseUrl}/api/v1/bazaar.json\`
- Recent Risk Feed: \`${config.publicBaseUrl}/feed/recent\`

## 4. TypeScript Integration (\`x402-fetch\`)
\`\`\`ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

// Deep Honeypot Audit ($0.05 USDC)
const res = await fetchWithPay("${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "${config.networkMeta.usdcAddress}" }),
});
const audit = await res.json();
if (audit.risk.recommendedAction === "BLOCK" || audit.honeypotAnalysis.isLikelyHoneypot) {
  throw new Error(\`Trade aborted: \${audit.risk.verdict} (\${audit.risk.score}/100)\`);
}
\`\`\`

## 5. Python Integration (LangGraph / CrewAI / Autonomous Bots)
\`\`\`python
# See integrations/python_x402_client.py in the BaseGuard repository
# pip install httpx eth-account
from integrations.python_x402_client import BaseGuardX402Client

client = BaseGuardX402Client(
    base_url="${config.publicBaseUrl}",
    private_key="0xYOUR_AGENT_PRIVATE_KEY",
    network="${config.network}",
)
result = client.batch_audit([
    "${config.networkMeta.usdcAddress}",
    "0x4200000000000000000000000000000000000006",
])
print(result["summary"])
\`\`\`

## 6. MCP Server (Claude / Cursor / Autonomous Agents)
\`\`\`json
{
  "mcpServers": {
    "baseguard-x402": {
      "command": "npx",
      "args": ["-y", "x402-token-risk-oracle"],
      "env": {
        "API_BASE_URL": "${config.publicBaseUrl}",
        "X402_NETWORK": "${config.network}",
        "BUYER_PRIVATE_KEY": "0xYOUR_AGENT_WALLET_KEY"
      }
    }
  }
}
\`\`\`

## 7. Error Codes
- \`402 Payment Required\`: Missing or invalid \`X-PAYMENT\` header. Retry with signed EIP-3009 USDC payload.
- \`400 INVALID_REQUEST_BODY\`: Invalid EVM address or >10 addresses in batch. Payment is NOT settled.
- \`500 INTERNAL_SERVER_ERROR\`: Unexpected failure. Payment is NOT settled.
`;
}

export function buildRobotsTxt(config: AppConfig): string {
  return `# BaseGuard Token Risk Oracle — Open to all AI Agents & Search Crawlers
# Agent Documentation: ${config.publicBaseUrl}/llms.txt
# Full Reference: ${config.publicBaseUrl}/llms-full.txt
# x402 Discovery: ${config.publicBaseUrl}/.well-known/x402.json

User-agent: *
Allow: /

User-agent: GPTBot
Allow: /

User-agent: OAI-SearchBot
Allow: /

User-agent: ClaudeBot
Allow: /

User-agent: PerplexityBot
Allow: /

User-agent: Google-Extended
Allow: /

Sitemap: ${config.publicBaseUrl}/sitemap.xml
`;
}

export function buildSitemapXml(config: AppConfig): string {
  const lastmod = new Date().toISOString().slice(0, 10);
  const urls = [
    { loc: `${config.publicBaseUrl}/`, priority: "1.0" },
    { loc: `${config.publicBaseUrl}/directory`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/docs`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/guides`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/benchmarks`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/install`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/skill.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/trust`, priority: "0.9" },
    ...GEO_GUIDES.map((g) => ({
      loc: `${config.publicBaseUrl}/guides/${g.slug}`,
      priority: "0.9",
    })),
    { loc: `${config.publicBaseUrl}/llms.txt`, priority: "1.0" },
    { loc: `${config.publicBaseUrl}/llms-full.txt`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/openapi.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/agent-card.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/agent.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/x402.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/mcp/server-card.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/ai-plugin.json`, priority: "0.8" },
    { loc: `${config.publicBaseUrl}/api/v1/bazaar.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/api/v1/health`, priority: "0.7" },
    { loc: `${config.publicBaseUrl}/feed/recent`, priority: "0.8" },
    { loc: `${config.publicBaseUrl}/feed.xml`, priority: "0.8" },
    ...FEATURED_BASE_TOKENS.map((t) => ({
      loc: `${config.publicBaseUrl}/token/${t.address}`,
      priority: "0.85",
    })),
  ];

  const entries = urls
    .map(
      (u) => `  <url>
    <loc>${u.loc}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>daily</changefreq>
    <priority>${u.priority}</priority>
  </url>`
    )
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries}
</urlset>
`;
}

export function buildMcpServerCard(config: AppConfig) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/server-card/v1.json",
    name: "baseguard-x402-oracle",
    displayName: config.agentName,
    version: config.agentVersion,
    description:
      "Autonomous x402 pay-per-call Base token security, EIP-1967 proxy, deployer rug-history, insider/bundle, OFAC wallet compliance, and honeypot simulation oracle.",
    homepage: config.publicBaseUrl,
    documentation: `${config.publicBaseUrl}/llms.txt`,
    transport: {
      type: "streamable-http",
      endpoint: `${config.publicBaseUrl}/mcp`,
    },
    authentication: {
      type: "x402",
      network: config.network,
      chainId: config.networkMeta.chainId,
      asset: config.networkMeta.usdcAddress,
      payTo: config.payTo,
      zeroApiKey: true,
    },
    tools: [
      { name: "get_oracle_status", priceUsd: "$0.00" },
      { name: "preview_token_audit", priceUsd: "$0.00" },
      { name: "audit_token_risk", priceUsd: config.priceUsd },
      { name: "wallet_compliance_check", priceUsd: config.compliancePriceUsd },
      { name: "deep_honeypot_audit", priceUsd: config.deepPriceUsd },
      { name: "batch_risk_audit", priceUsd: config.batchPriceUsd },
    ],
  };
}
