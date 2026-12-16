import type { Request, Response } from "express";
import type { RecentFeedItem } from "./cache.js";
import type { AppConfig } from "./config.js";
import { GEO_GUIDES, type GeoGuide } from "./guides.js";
import type { MetricsSummary } from "./metrics.js";
import { RESEARCH_ARTICLES } from "./research.js";
import {
  BATCH_ENDPOINT_PATH,
  CLEAN_EXTRACT_PATH,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_PATH,
  LAUNCH_RADAR_PATH,
  PAID_ENDPOINT_PATH,
  TX_FIREWALL_PATH,
  WALLET_ALPHA_PATH,
  X402_TRUST_PATH,
} from "./schemas.js";

export const CONTENT_SIGNAL_HEADER = "ai-train=yes, search=yes, ai-input=yes";

export function estimateMarkdownTokens(markdown: string): number {
  return Math.max(1, Math.ceil(Buffer.byteLength(markdown, "utf8") / 4));
}

function parseAcceptQuality(acceptHeader: string, mediaType: string): number {
  const ranges = acceptHeader.split(",");
  let bestQ = -1;
  for (const rawRange of ranges) {
    const parts = rawRange
      .trim()
      .toLowerCase()
      .split(";")
      .map((p) => p.trim());
    if (parts[0] !== mediaType) continue;
    let q = 1;
    for (let i = 1; i < parts.length; i++) {
      if (parts[i].startsWith("q=")) {
        const parsed = Number(parts[i].slice(2));
        q = Number.isFinite(parsed) && parsed >= 0 && parsed <= 1 ? parsed : 0;
        break;
      }
    }
    if (q > bestQ) bestQ = q;
  }
  return bestQ;
}

export function wantsMarkdown(req: Request): boolean {
  if (req.path.toLowerCase().endsWith(".md")) {
    return true;
  }
  const accept = (req.header("Accept") || "").toLowerCase();
  if (!accept.includes("text/markdown")) {
    return false;
  }
  const mdQ = parseAcceptQuality(accept, "text/markdown");
  if (mdQ <= 0) {
    return false;
  }
  const htmlQ = parseAcceptQuality(accept, "text/html");
  if (htmlQ > mdQ) {
    return false;
  }
  return true;
}

export function sendMarkdown(
  res: Response,
  markdown: string,
  cacheControl = "public, max-age=300"
): void {
  res.setHeader("Content-Type", "text/markdown; charset=utf-8");
  res.setHeader("x-markdown-tokens", String(estimateMarkdownTokens(markdown)));
  res.setHeader("Content-Signal", CONTENT_SIGNAL_HEADER);
  res.setHeader("Vary", "Accept");
  res.setHeader("Cache-Control", cacheControl);
  res.send(markdown);
}

export function renderLandingMarkdown(
  config: AppConfig,
  metrics: MetricsSummary,
  recentFeed: RecentFeedItem[]
): string {
  const recentRows =
    recentFeed.length > 0
      ? recentFeed
          .slice(0, 8)
          .map(
            (item) =>
              `| \`${item.symbol || item.address.slice(0, 10)}\` | \`${item.address}\` | ${item.verdict} | ${item.riskScore}/100 | ${item.isUpgradeableProxy ? "Yes" : "No"} |`
          )
      : [`| \`USDC\` | \`${config.networkMeta.usdcAddress}\` | Reference Asset | Live on POST | Yes (EIP-1967) |`];

  return [
    `# ${config.agentName} (v${config.agentVersion})`,
    ``,
    `> Autonomous Pay-Per-Call On-Chain Security, Tx Firewall & Agent Commerce Suite on Base (Chain ID \`${config.networkMeta.chainId}\`).`,
    `> Powered by the **BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)** (\`L1_BYTECODE_VM\`, \`L2_PROXY_IMPL\`, \`L3_EVM_SIMULATION\`, \`L4_MEV_LIQUIDITY\`, \`L5_DEPLOYER_GRAPH\`, \`L6_THREAT_CONSENSUS\`).`,
    `> Zero API keys. Dual-rail settlement: **x402 v1 (USDC EIP-3009)** or **Native ETH/WETH (\`X-PAYMENT-ETH-TX\`)**. Full \`Idempotency-Key\` retry protection.`,
    ``,
    `## Live Telemetry`,
    `- **Network:** \`${config.network}\` (Chain ID \`${config.networkMeta.chainId}\`)`,
    `- **Paid Audits Served:** ${metrics.totalPaidRequests}`,
    `- **Average Latency:** ${metrics.averageLatencyMs} ms`,
    `- **Pay-To Treasury:** \`${config.payTo}\``,
    ``,
    `## 9 Paid x402 Endpoints (Zero API Keys, Idempotency-Key Supported)`,
    `| Service | Endpoint | Price (USDC) | When to Use |`,
    `|---|---|---|---|`,
    `| Token Risk Audit | \`POST ${PAID_ENDPOINT_PATH}\` | ${config.priceUsd} | Bytecode + EIP-1967 proxy scan before any Base swap |`,
    `| Wallet Compliance | \`POST ${COMPLIANCE_ENDPOINT_PATH}\` | ${config.compliancePriceUsd} | OFAC sanctions, AML/mixer & phishing counterparty screening |`,
    `| Deep Honeypot Audit | \`POST ${DEEP_ENDPOINT_PATH}\` | ${config.deepPriceUsd} | Full 6-layer transfer simulation, DEX reserves & flashloan traps |`,
    `| Parallel Batch Audit | \`POST ${BATCH_ENDPOINT_PATH}\` | ${config.batchPriceUsd} | Screen up to 10 Base tokens in 1 call (20% discount) |`,
    `| Pre-Sign Tx Firewall | \`POST ${TX_FIREWALL_PATH}\` | $0.02 | Decode approve/permit drainers + \`eth_call\` revert shield |`,
    `| Base Launch Radar | \`POST ${LAUNCH_RADAR_PATH}\` | $0.05 | Liquidity-filtered active Base launches with flashloan screening |`,
    `| x402 Trust Check | \`POST ${X402_TRUST_PATH}\` | $0.01 | Verify third-party x402 liveness, 402 schema & \`payTo\` sanctions |`,
    `| Clean Web Extract | \`POST ${CLEAN_EXTRACT_PATH}\` | $0.01 | SSRF-safe HTML-to-clean-text with prompt-injection screening |`,
    `| Wallet Alpha Profile | \`POST ${WALLET_ALPHA_PATH}\` | $0.03 | Whale, smart-money & smart-account classification on Base |`,
    ``,
    `## Recent Audited Base Tokens`,
    `| Symbol | Address | Verdict | Risk Score | EIP-1967 Proxy |`,
    `|---|---|---|---|---|`,
    ...recentRows,
    ``,
    `## Agent Discovery & Markdown Endpoints`,
    `- Remote MCP Server: \`${config.publicBaseUrl}/mcp\``,
    `- x402 Manifest: \`${config.publicBaseUrl}/.well-known/x402.json\``,
    `- ERC-8004 Agent Card: \`${config.publicBaseUrl}/.well-known/agent-card.json\``,
    `- Documentation (Markdown): \`${config.publicBaseUrl}/docs.md\``,
    `- Scientific GEO Research: \`${config.publicBaseUrl}/research.md\` & \`${config.publicBaseUrl}/feed.json\``,
    `- Engineering Guides: \`${config.publicBaseUrl}/guides.md\``,
    `- Benchmarks: \`${config.publicBaseUrl}/benchmarks.md\``,
    `- Trust & SHA-256 Verifier: \`${config.publicBaseUrl}/trust.md\``,
    `- LLMs Reference: \`${config.publicBaseUrl}/llms.txt\``,
  ].join("\n") + "\n";
}

export function renderDocsMarkdown(config: AppConfig): string {
  return [
    `# ${config.agentName} — API & Integration Documentation (v${config.agentVersion})`,
    ``,
    `> Zero-API-key HTTP 402 (x402) documentation for autonomous AI agents, automated agents, and MCP clients on Base (\`${config.network}\`, Chain ID \`${config.networkMeta.chainId}\`).`,
    ``,
    `## Authentication & Payment Rails`,
    `1. **Primary Rail — x402 v1 USDC (EIP-3009):** Send \`POST\` to any paid endpoint without payment to receive HTTP \`402 Payment Required\` with exact USDC terms (\`${config.networkMeta.usdcAddress}\` -> \`${config.payTo}\`). Retry with signed \`X-PAYMENT\` header.`,
    `2. **Secondary Rail — Native ETH / WETH:** Transfer the USD-equivalent ETH or Base WETH (\`0x4200000000000000000000000000000000000006\`) to \`${config.payTo}\` and send the confirmed tx hash in \`X-PAYMENT-ETH-TX\`.`,
    `3. **Idempotency-Key Retry Protection:** Include \`Idempotency-Key: <unique-ascii-key>\` on any paid \`POST\` request. Retries within 10 minutes with the same key and body return the cached SHA-256 attested response (\`X-Idempotency-Replayed: true\`) without charging a second time. Mutated bodies with a reused key return \`409 IDEMPOTENCY_KEY_CONFLICT\`.`,
    `4. **Zero Charge on Error:** HTTP \`400\` (validation/SSRF block) and HTTP \`500\` skip settlement.`,
    ``,
    `## Quickstart (TypeScript \`x402-fetch\`)`,
    `\`\`\`ts`,
    `import { wrapFetchWithPayment, createSigner } from "x402-fetch";`,
    ``,
    `const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);`,
    `const fetchWithPay = wrapFetchWithPayment(fetch, signer);`,
    ``,
    `const res = await fetchWithPay("${config.publicBaseUrl}${PAID_ENDPOINT_PATH}", {`,
    `  method: "POST",`,
    `  headers: {`,
    `    "Content-Type": "application/json",`,
    `    "Idempotency-Key": "audit-001",`,
    `  },`,
    `  body: JSON.stringify({ address: "${config.networkMeta.usdcAddress}", chain: "${config.network}" }),`,
    `});`,
    `const audit = await res.json();`,
    `\`\`\``,
    ``,
    `## Remote MCP Configuration`,
    `\`\`\`json`,
    `{`,
    `  "mcpServers": {`,
    `    "baseguard-x402": {`,
    `      "url": "${config.publicBaseUrl}/mcp"`,
    `    }`,
    `  }`,
    `}`,
    `\`\`\``,
    ``,
    `## Content Negotiation (Markdown for Agents)`,
    `Request any documentation, guide, research, benchmark, or trust page with \`Accept: text/markdown\` or append \`.md\` to the URL to receive pure Markdown with \`x-markdown-tokens\` and \`Content-Signal\` headers.`,
    ``,
    `## Machine-Readable Schemas`,
    `- OpenAPI 3.1: \`${config.publicBaseUrl}/openapi.json\``,
    `- x402 Discovery: \`${config.publicBaseUrl}/.well-known/x402.json\``,
    `- Bazaar Manifest: \`${config.publicBaseUrl}/api/v1/bazaar.json\``,
    `- Research Feed: \`${config.publicBaseUrl}/feed.json\``,
  ].join("\n") + "\n";
}

export function renderGuidesIndexMarkdown(config: AppConfig): string {
  return [
    `# ${config.agentName} — Engineering Guides`,
    ``,
    `> Step-by-step integration guides for autonomous DeFi agents, MCP clients, and x402 API clients on Base.`,
    ``,
    ...GEO_GUIDES.flatMap((g, idx) => [
      `## ${idx + 1}. ${g.title}`,
      `- **HTML:** ${config.publicBaseUrl}/guides/${g.slug}`,
      `- **Markdown:** ${config.publicBaseUrl}/guides/${g.slug}.md`,
      `- **Endpoint:** \`POST ${g.endpointPath}\` (${g.priceUsd} USDC)`,
      `- **Summary:** ${g.answerNugget}`,
      ``,
    ]),
    `## Technical Research Papers`,
    ...RESEARCH_ARTICLES.map(
      (a) => `- [${a.shortTitle}](${config.publicBaseUrl}/research/${a.slug}.md)`
    ),
  ].join("\n") + "\n";
}

export function renderGeoGuideMarkdown(config: AppConfig, guide: GeoGuide): string {
  return [
    `# ${guide.title}`,
    ``,
    `> **Endpoint:** \`POST ${config.publicBaseUrl}${guide.endpointPath}\` (${guide.priceUsd} USDC via x402 or \`X-PAYMENT-ETH-TX\`)`,
    ``,
    `## Direct Answer`,
    guide.answerNugget,
    ``,
    `## Step-by-Step Implementation`,
    ...guide.steps.map((s, i) => `${i + 1}. **${s.name}:** ${s.text}`),
    ``,
    `## Benchmark Comparison`,
    `| Metric | BaseGuard x402 | Legacy SaaS / Naive Approach |`,
    `|---|---|---|`,
    ...guide.benchmarkRows.map(([m, bg, leg]) => `| ${m} | **${bg}** | ${leg} |`),
    ``,
    `## ${guide.codeTitle}`,
    `\`\`\``,
    guide.codeSnippet(config.publicBaseUrl),
    `\`\`\``,
  ].join("\n") + "\n";
}

export function renderBenchmarksMarkdown(params: {
  config: AppConfig;
  metrics: MetricsSummary;
  cacheStats: { snapshotEntries: number; deepEntries: number; hits: number; misses: number; hitRate: number };
  uptimeSeconds: number;
}): string {
  const { config, metrics, cacheStats, uptimeSeconds } = params;
  const totalCacheEntries = cacheStats.snapshotEntries + cacheStats.deepEntries;
  return [
    `# ${config.agentName} — Live Benchmarks & Scoring Formula (v${config.agentVersion})`,
    ``,
    `> Deterministic 6-layer evidence stack (own checks + named third-party sources) (\`L1_BYTECODE_VM\` through \`L6_THREAT_CONSENSUS\`) on Base (\`${config.network}\`).`,
    ``,
    `## Live Runtime Metrics`,
    `| Metric | Value |`,
    `|---|---|`,
    `| Uptime | ${uptimeSeconds}s |`,
    `| Paid Audits Served | ${metrics.totalPaidRequests} |`,
    `| Average Latency | ${metrics.averageLatencyMs} ms |`,
    `| Cache Entries | ${totalCacheEntries} (${cacheStats.snapshotEntries} standard / ${cacheStats.deepEntries} deep) |`,
    `| Cache Hit Rate | ${(cacheStats.hitRate * 100).toFixed(1)}% (${cacheStats.hits} hits / ${cacheStats.misses} misses) |`,
    ``,
    `## Mathematical Risk Scoring Formula`,
    `\`\`\``,
    `S = min(100, sum(w_i * signal_i))`,
    `\`\`\``,
    `- **0–19:** \`SAFE\` -> \`ALLOW\``,
    `- **20–44:** \`CAUTION\` -> \`REQUIRE_MANUAL_REVIEW\``,
    `- **45–69:** \`HIGH_RISK\` -> \`BLOCK\``,
    `- **70–100:** \`CRITICAL\` -> \`BLOCK\``,
    ``,
    `## Machine JSON`,
    `- Live Benchmarks JSON: \`${config.publicBaseUrl}/api/v1/benchmarks.json\``,
  ].join("\n") + "\n";
}

export function renderTrustMarkdown(config: AppConfig): string {
  return [
    `# ${config.agentName} — Cryptographic Trust & SHA-256 Attestation Verification`,
    ``,
    `> Every BaseGuard paid audit includes a deterministic SHA-256 attestation (\`attestation.payloadHash\`) over its canonical core payload and an \`ownerJustification\` CFO receipt.`,
    ``,
    `## 6-layer evidence stack (own checks + named third-party sources)`,
    `1. \`L1_BYTECODE_VM\`: PUSH1–PUSH32 instruction-aligned opcode & selector VM with Solidity CBOR metadata stripping.`,
    `2. \`L2_PROXY_IMPL\`: Automatic EIP-1967 implementation & admin storage slot resolution and recursive bytecode scanning.`,
    `3. \`L3_EVM_SIMULATION\`: Live \`eth_call\` transfer, swap tax, and calldata revert simulation.`,
    `4. \`L4_MEV_LIQUIDITY\`: Multi-DEX liquidity depth, pool imbalance, and flashloan manipulation screening.`,
    `5. \`L5_DEPLOYER_GRAPH\`: Deployer history, rug-pattern heuristics, and holder concentration analysis.`,
    `6. \`L6_THREAT_CONSENSUS\`: Real-time OFAC sanctions, AML/mixer, phishing, and drainer consensus.`,
    ``,
    `## Mathematical Scoring Formula`,
    `\`\`\``,
    `S = min(100, sum(w_i * signal_i))`,
    `\`\`\``,
    ``,
    `## Client-Side SHA-256 Verification`,
    `- Interactive Web Verifier: \`${config.publicBaseUrl}/trust\``,
    `- Security Disclosure (RFC 9116): \`${config.publicBaseUrl}/.well-known/security.txt\``,
    `- Security Guarantees: DNS-rebinding SSRF protection (\`dns.lookup(host, { all: true })\` + \`redirect: "manual"\`), indirect prompt-injection screening on \`/api/v1/clean-extract\`, per-IP token-bucket rate limiting, and \`Idempotency-Key\` double-charge protection.`,
  ].join("\n") + "\n";
}
