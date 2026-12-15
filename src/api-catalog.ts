export const DEFAULT_BASE_URL = "https://baseguard.xyz";
export const DEFAULT_PAY_TO = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
export const BASE_MAINNET_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_MAINNET_CAIP2 = "eip155:8453";

export const API_CATALOG_PATH = "/.well-known/api-catalog";
export const API_CATALOG_MEDIA_TYPE = "application/linkset+json";
export const API_CATALOG_CONTENT_TYPE =
  'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"';

export const API_CATALOG_LINK_HEADER = `<${DEFAULT_BASE_URL}${API_CATALOG_PATH}>; rel="api-catalog"`;

export interface LinkTargetObject {
  href: string;
  type?: string;
  title?: string;
}

export interface ApiCatalogLinksetEntry {
  anchor: string;
  "service-desc": LinkTargetObject[];
  "service-doc": LinkTargetObject[];
  status: LinkTargetObject[];
  mcp: LinkTargetObject[];
  "agent-card": LinkTargetObject[];
}

export interface ApiCatalogDocument {
  linkset: ApiCatalogLinksetEntry[];
}

export interface PolicySnippet {
  id: "agentkit" | "x402-fetch" | "mcp-client";
  title: string;
  language: "typescript" | "json";
  description: string;
  code: string;
}

export interface AgentAllowlistSnippets {
  baseUrl: string;
  payTo: string;
  network: string;
  usdcContract: string;
  agentKit: PolicySnippet;
  x402Fetch: PolicySnippet;
  mcpClient: PolicySnippet;
  all: readonly [PolicySnippet, PolicySnippet, PolicySnippet];
}

export function normalizeBaseUrl(baseUrl?: string): string {
  const trimmed = (baseUrl ?? "").trim().replace(/\/+$/, "");
  return trimmed.length > 0 ? trimmed : DEFAULT_BASE_URL;
}

export function buildApiCatalogLinkHeader(baseUrl: string = DEFAULT_BASE_URL): string {
  return `<${normalizeBaseUrl(baseUrl)}${API_CATALOG_PATH}>; rel="api-catalog"`;
}

/**
 * Generates an RFC 9727 (`application/linkset+json`) API Catalog document
 * advertising BaseGuard's OpenAPI/x402 descriptions, documentation, health/ledger
 * status endpoints, Streamable HTTP MCP server, and A2A/ERC-8004 agent card.
 */
export function buildApiCatalog(baseUrl: string = DEFAULT_BASE_URL): ApiCatalogDocument {
  const origin = normalizeBaseUrl(baseUrl);

  return {
    linkset: [
      {
        anchor: `${origin}/api/v1`,
        "service-desc": [
          {
            href: `${origin}/openapi.json`,
            type: "application/openapi+json",
            title: "BaseGuard OpenAPI 3.1 Specification",
          },
          {
            href: `${origin}/.well-known/x402.json`,
            type: "application/json",
            title: "BaseGuard x402 v2 Payment & Discovery Manifest",
          },
        ],
        "service-doc": [
          {
            href: `${origin}/methodology`,
            type: "text/html",
            title: "BaseGuard Scoring Methodology & Fail-Closed Guarantees",
          },
          {
            href: `${origin}/security-audit`,
            type: "text/html",
            title: "BaseGuard Security Architecture & Audit",
          },
          {
            href: `${origin}/SKILL.md`,
            type: "text/markdown",
            title: "BaseGuard Agent Skill Specification (SKILL.md)",
          },
          {
            href: `${origin}/llms.txt`,
            type: "text/plain",
            title: "BaseGuard LLMs.txt Agent Discovery Index",
          },
        ],
        status: [
          {
            href: `${origin}/health`,
            type: "application/json",
            title: "BaseGuard Health & Liveness Status",
          },
          {
            href: `${origin}/ledger`,
            type: "application/json",
            title: "BaseGuard Public Verification & Settlement Ledger",
          },
        ],
        mcp: [
          {
            href: `${origin}/mcp`,
            type: "application/json",
            title: "BaseGuard Streamable HTTP MCP Endpoint",
          },
        ],
        "agent-card": [
          {
            href: `${origin}/.well-known/agent.json`,
            type: "application/json",
            title: "BaseGuard A2A / ERC-8004 Agent Card",
          },
        ],
      },
    ],
  };
}

/**
 * Returns copy-paste agent allowlist and spend-cap policy snippets for
 * AgentKit, `@x402/fetch`, and Claude/Cursor MCP clients.
 */
export function getAgentAllowlistSnippets(
  baseUrl: string = DEFAULT_BASE_URL,
  payTo: string = DEFAULT_PAY_TO
): AgentAllowlistSnippets {
  const origin = normalizeBaseUrl(baseUrl);
  const recipient = payTo.trim() || DEFAULT_PAY_TO;

  const agentKit: PolicySnippet = {
    id: "agentkit",
    title: "AgentKit URL & Spend-Cap Allowlist",
    language: "typescript",
    description:
      "Restrict autonomous agent HTTP & x402 payments to BaseGuard origins, verified Base USDC recipient, and a strict $1.00 session cap.",
    code: [
      `export const BASEGUARD_AGENTKIT_POLICY = {`,
      `  allowedOrigins: ["${origin}"],`,
      `  allowedUrls: [`,
      `    "${origin}/api/v1/*",`,
      `    "${origin}/mcp",`,
      `    "${origin}/.well-known/api-catalog",`,
      `  ],`,
      `  allowedPayTo: ["${recipient}"],`,
      `  network: "${BASE_MAINNET_CAIP2}",`,
      `  asset: "${BASE_MAINNET_USDC_ADDRESS}", // Base Mainnet USDC`,
      `  maxPaymentPerCallAtomicUsdc: 20_000n,   // $0.02 max per call`,
      `  maxSessionSpendAtomicUsdc: 1_000_000n,  // $1.00 hard cap (x402 $1 Cap Friendly)`,
      `  autoRecharge: false,`,
      `} as const;`,
    ].join("\n"),
  };

  const x402Fetch: PolicySnippet = {
    id: "x402-fetch",
    title: "@x402/fetch maxValue Policy Guard",
    language: "typescript",
    description:
      "Wrap fetch with an explicit maxValue atomic USDC ceiling and origin allowlist before calling BaseGuard x402 endpoints.",
    code: [
      `import { wrapFetchWithPayment } from "@x402/fetch";`,
      ``,
      `const ALLOWED_ORIGIN = "${origin}";`,
      `const VERIFIED_PAY_TO = "${recipient}";`,
      `const MAX_VALUE_ATOMIC_USDC = BigInt(1_000_000); // $1.00 USDC hard ceiling`,
      ``,
      `const baseFetch: typeof fetch = (input, init) => {`,
      `  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;`,
      `  if (!url.startsWith(ALLOWED_ORIGIN + "/")) {`,
      `    throw new Error(\`Blocked non-allowlisted x402 origin: \${url}\`);`,
      `  }`,
      `  return fetch(input, init);`,
      `};`,
      ``,
      `// Pass your viem WalletClient / x402 signer with a strict maxValue cap`,
      `export const safeBaseGuardFetch = wrapFetchWithPayment(`,
      `  baseFetch,`,
      `  signer,`,
      `  MAX_VALUE_ATOMIC_USDC // Verified payTo: ${recipient}`,
      `);`,
      ``,
      `// Example: $0.002 Base token safety check (500 calls per $1.00)`,
      `// const res = await safeBaseGuardFetch(\`\${ALLOWED_ORIGIN}/api/v1/base/token-safety\`, { method: "POST", ... });`,
    ].join("\n"),
  };

  const mcpClient: PolicySnippet = {
    id: "mcp-client",
    title: "Claude Desktop / Cursor MCP Config",
    language: "json",
    description:
      "Connect Claude Desktop, Cursor, or any Streamable HTTP MCP client directly to BaseGuard with optional prepaid Micro-Credit API key.",
    code: JSON.stringify(
      {
        mcpServers: {
          baseguard: {
            url: `${origin}/mcp`,
            transport: "streamable-http",
            headers: {
              "X-API-Key": "bg_live_REPLACE_WITH_YOUR_KEY",
            },
            metadata: {
              apiCatalog: `${origin}${API_CATALOG_PATH}`,
              payTo: recipient,
              network: BASE_MAINNET_CAIP2,
            },
          },
        },
      },
      null,
      2
    ),
  };

  return {
    baseUrl: origin,
    payTo: recipient,
    network: BASE_MAINNET_CAIP2,
    usdcContract: BASE_MAINNET_USDC_ADDRESS,
    agentKit,
    x402Fetch,
    mcpClient,
    all: [agentKit, x402Fetch, mcpClient],
  };
}
