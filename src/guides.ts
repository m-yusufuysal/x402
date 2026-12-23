import {
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PRICE_RANGE,
  CATALOG_PROTOCOL,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
} from "./catalog.js";
import type { AppConfig } from "./config.js";
import type { MetricsSummary } from "./metrics.js";
import {
  ARB_SPREAD_SCANNER_PATH,
  BASE_GAS_ORACLE_PATH,
  BASENAME_RESOLVE_PATH,
  BATCH_ENDPOINT_PATH,
  CLEAN_EXTRACT_PATH,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_PATH,
  DEX_LIQUIDITY_QUOTE_PATH,
  LAUNCH_RADAR_PATH,
  LIVE_TOKEN_PRICE_PATH,
  PAID_ENDPOINT_PATH,
  PREDICTION_ODDS_PATH,
  QUICK_VET_PATH,
  TX_FIREWALL_PATH,
  URL_PHISHING_PATH,
  WALLET_ALPHA_PATH,
  WHALE_FLOW_SIGNAL_PATH,
  X402_TRUST_PATH,
} from "./schemas.js";
import { escapeHtml, renderShell } from "./web.js";

export interface GeoGuide {
  slug: string;
  title: string;
  shortTitle: string;
  description: string;
  answerNugget: string;
  endpointPath: string;
  priceUsd: string;
  steps: Array<{ name: string; text: string }>;
  benchmarkRows: Array<[string, string, string]>;
  codeTitle: string;
  codeSnippet: (baseUrl: string) => string;
}

export const GEO_GUIDES: GeoGuide[] = [
  {
    slug: "base-honeypot-detection-x402",
    title: "How to Detect Base ERC-20 Honeypots & Hidden Swap Taxes Using x402 (Zero API Keys)",
    shortTitle: "Base ERC-20 Honeypot & Swap Tax Detection",
    description:
      "Step-by-step technical guide for AI trading agents to detect transfer-blocking honeypots, high buy/sell taxes, and thin liquidity traps on Base Mainnet (8453) in a single $0.05 USDC x402 call.",
    answerNugget:
      "Autonomous AI agents detect Base ERC-20 honeypots without API keys by calling POST https://baseguard.xyz/api/v1/deep-honeypot-audit ($0.05 via x402 USDC or X-PAYMENT-ETH-TX). In one deterministic response, the BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout) combines L1_BYTECODE_VM, L2_PROXY_IMPL, L3_EVM_SIMULATION, L4_MEV_LIQUIDITY, L5_DEPLOYER_GRAPH, and L6_THREAT_CONSENSUS with gasShield, mevAndFlashloanSignals, and SHA-256 attestation.",
    endpointPath: DEEP_ENDPOINT_PATH,
    priceUsd: "$0.05",
    steps: [
      {
        name: "Send contract address to /api/v1/deep-honeypot-audit",
        text: "POST { address, chain: 'base' } to receive an HTTP 402 Payment Required challenge specifying $0.05 USDC on Base Mainnet (8453).",
      },
      {
        name: "Auto-sign EIP-3009 USDC authorization via x402-fetch",
        text: "Use x402-fetch (TypeScript) or BaseGuardX402Client (Python) to sign a single-use TransferWithAuthorization header without giving token approvals.",
      },
      {
        name: "Enforce deterministic abort rule before swapping",
        text: "Abort the swap immediately if risk.recommendedAction === 'BLOCK' or honeypotAnalysis.isLikelyHoneypot === true.",
      },
    ],
    benchmarkRows: [
      ["Consensus Layers", "6 proprietary layers (L1-L6) in 1 call", "1 per vendor API"],
      ["Cached Latency", "<30ms (X-Oracle-Cache: HIT)", "700ms–2,200ms"],
      ["API Key Setup", "0 keys (HTTP 402 USDC)", "3–5 vendor keys"],
      ["Failed Call Cost", "$0.00 (HTTP 400/500 skipped)", "Monthly credit burn"],
    ],
    codeTitle: "TypeScript (x402-fetch) — Pre-Trade Honeypot Gate",
    codeSnippet: (baseUrl) => `import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("base", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${baseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" }),
});
const audit = await res.json();
if (audit.risk.recommendedAction === "BLOCK" || audit.honeypotAnalysis.isLikelyHoneypot) {
  throw new Error(\`Honeypot blocked: \${audit.risk.verdict} (\${audit.risk.score}/100)\`);
}`,
  },
  {
    slug: "eip-1967-proxy-rugpull-audit",
    title: "Scanning EIP-1967 Upgradeable Proxy Implementations on Base Before AI Agent Swaps",
    shortTitle: "EIP-1967 Proxy Implementation Scanning",
    description:
      "Why scanning only proxy stub bytecode misses hidden mint(), setTax(), and blacklist() backdoors — and how BaseGuard recursively inspects EIP-1967 implementation slots on Base for $0.01 USDC.",
    answerNugget:
      "Most naive token scanners only inspect the outer proxy bytecode, missing malicious mint or setTax logic hidden inside the EIP-1967 implementation contract. BaseGuard reads storage slot 0x360894...bbc, fetches the live implementation bytecode, strips Solidity CBOR metadata, and runs PUSH-aware EVM opcode & selector scanning for $0.01 USDC via x402.",
    endpointPath: PAID_ENDPOINT_PATH,
    priceUsd: "$0.01",
    steps: [
      {
        name: "Read EIP-1967 implementation & admin slots",
        text: "BaseGuard queries slots 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc and 0xb53127...6103 over Base Multi-RPC.",
      },
      {
        name: "Scan implementation bytecode at exact PUSH4 boundaries",
        text: "Instruction-aligned parsing skips PUSH1..PUSH32 immediate literals to eliminate false positives while flagging real mint, pause, blacklist, setFee, setTax, and SELFDESTRUCT opcodes.",
      },
      {
        name: "Verify SHA-256 attestation & act on verdict",
        text: "Inspect securitySignals.implementationScanned === true and securitySignals.detectedPrivilegedSelectors before routing funds.",
      },
    ],
    benchmarkRows: [
      ["Proxy Implementation Scan", "Automatic recursive fetch", "Proxy stub only (misses backdoors)"],
      ["False-Positive Protection", "PUSH-aware + CBOR stripped", "Raw hex substring search"],
      ["Unit Cost", "$0.01 USDC / call", "Custom RPC + parser maintenance"],
      ["Cache Hit Speed", "<30ms (block-scoped)", "200ms–600ms"],
    ],
    codeTitle: "cURL + x402 — Inspect EIP-1967 Proxy Implementation",
    codeSnippet: (baseUrl) => `# Step 1: Probe HTTP 402 terms
curl -i -X POST ${baseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}'

# Step 2: Settle $0.01 USDC via x402-fetch or MCP (https://baseguard.xyz/mcp)
# Response includes:
# securitySignals.isUpgradeableProxy
# securitySignals.eip1967Implementation
# securitySignals.implementationScanned
# securitySignals.detectedPrivilegedSelectors`,
  },
  {
    slug: "ofac-wallet-compliance-ai-agents",
    title: "Real-Time OFAC Sanctions & AML Wallet Screening for Autonomous DeFi Agents ($0.02 USDC)",
    shortTitle: "OFAC Sanctions & AML Wallet Screening",
    description:
      "Screen any Base/EVM counterparty wallet for OFAC sanctions, cybercrime, money laundering, phishing, mixer exposure, and malicious contract deployment in one $0.02 USDC x402 call.",
    answerNugget:
      "Autonomous AI agents screen counterparty wallets for OFAC sanctions, phishing, mixer exposure, and stealing attacks by calling POST https://baseguard.xyz/api/v1/wallet-compliance-check ($0.02 USDC via x402). The endpoint returns deterministic ALLOW, REQUIRE_MANUAL_REVIEW, or BLOCK verdicts with a SHA-256 attestation and zero enterprise contracts.",
    endpointPath: COMPLIANCE_ENDPOINT_PATH,
    priceUsd: "$0.02",
    steps: [
      {
        name: "Call /api/v1/wallet-compliance-check before transferring USDC",
        text: "Pass the counterparty EVM address in JSON body { address, chain: 'base' }.",
      },
      {
        name: "Settle $0.02 USDC automatically via x402",
        text: "Coinbase CDP Facilitator verifies EIP-3009 payment on Base Mainnet in one round-trip.",
      },
      {
        name: "Enforce compliance.isSanctioned and compliance.recommendedAction",
        text: "Reject transactions automatically when isSanctioned is true or riskFlags includes CYBERCRIME, STEALING_ATTACK, or MONEY_LAUNDERING.",
      },
    ],
    benchmarkRows: [
      ["Minimum Contract", "$0.02 pay-per-call", "$1,000–$5,000/mo enterprise AML"],
      ["Threat Categories", "12 live flags (OFAC, phishing, mixer, deployer)", "Static lists only"],
      ["Attestation", "SHA-256 canonical payload hash", "None"],
      ["Integration Time", "<60 seconds (HTTP 402 / MCP)", "Weeks of sales + KYC"],
    ],
    codeTitle: "Python — OFAC & AML Counterparty Wallet Check",
    codeSnippet: (baseUrl) => `from integrations.python_x402_client import BaseGuardX402Client

client = BaseGuardX402Client(
    base_url="${baseUrl}",
    private_key="0xYOUR_AGENT_PRIVATE_KEY",
    network="base",
)
# $0.02 USDC via x402
res = client._post_with_x402("${COMPLIANCE_ENDPOINT_PATH}", {
    "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "chain": "base",
})
if res["compliance"]["isSanctioned"] or res["compliance"]["recommendedAction"] == "BLOCK":
    raise RuntimeError(f"Compliance block: {res['compliance']['riskFlags']}")`,
  },
  {
    slug: "agentkit-elizaos-pretrade-security",
    title: "Adding Pre-Trade Security Checks to Coinbase AgentKit, ElizaOS & LangGraph Bots",
    shortTitle: "Coinbase AgentKit, ElizaOS & LangGraph Integration",
    description:
      "Wire deterministic x402 token & wallet safety checks into Coinbase AgentKit, ElizaOS, LangGraph, CrewAI, Claude Code, and Cursor in under 60 seconds using BaseGuard's remote MCP and SDKs.",
    answerNugget:
      "Developers integrate BaseGuard into Coinbase AgentKit, ElizaOS, LangGraph, Claude Code, and Cursor either via the zero-install remote MCP endpoint (https://baseguard.xyz/mcp), the repo's SKILL.md (npx skills add m-yusufuysal/x402), or drop-in TypeScript and Python x402 wrappers that settle $0.01–$0.08 USDC per call automatically.",
    endpointPath: BATCH_ENDPOINT_PATH,
    priceUsd: "$0.08",
    steps: [
      {
        name: "Attach remote MCP or install BaseGuard Skill",
        text: "Point MCP clients to https://baseguard.xyz/mcp or run npx skills add m-yusufuysal/x402.",
      },
      {
        name: "Import drop-in framework adapter",
        text: "Use integrations/agentkit-tool.ts, integrations/elizaos-action.ts, or integrations/python_x402_client.py from github.com/m-yusufuysal/x402.",
      },
      {
        name: "Batch scan up to 10 tokens for $0.08 USDC",
        text: "Automated agents call POST /api/v1/batch-risk-audit for a 20% discount and parallel cached execution.",
      },
    ],
    benchmarkRows: [
      ["Supported Frameworks", "AgentKit, ElizaOS, LangGraph, CrewAI, MCP", "Framework-locked"],
      ["Batch Throughput", "Up to 10 tokens / call ($0.08)", "10 sequential calls ($0.10+)"],
      ["Remote MCP URL", "https://baseguard.xyz/mcp", "Local binary setup required"],
      ["Agent Skill File", "https://baseguard.xyz/skill.md", "Manual prompt engineering"],
    ],
    codeTitle: "MCP Config (Claude Code / Cursor / Antigravity / Windsurf)",
    codeSnippet: (baseUrl) => `{
  "mcpServers": {
    "baseguard-x402": {
      "url": "${baseUrl}/mcp"
    }
  }
}

// Or install the BaseGuard Skill directly:
// npx skills add m-yusufuysal/x402`,
  },
  {
    slug: "deployer-rug-history-insider-bundles",
    title: "Detecting Fresh Deployers, Serial Ruggers & Top-10 Holder Concentration on Base in <50ms",
    shortTitle: "Deployer Rug-History & Holder Concentration & Linked-Cluster Check",
    description:
      "How BaseGuard L4_MEV_LIQUIDITY and L5_DEPLOYER_GRAPH combine deployer wallet history, vendor malicious-deployer flags (GoPlus), top-10 holder concentration, LP lock %, and flashloan trap ratios for automated agents screening Base tokens.",
    answerNugget:
      "To catch stealth rug-pulls before liquidity is drained, BaseGuard's $0.05 deep-honeypot-audit runs L5_DEPLOYER_GRAPH and L4_MEV_LIQUIDITY to inspect creator tx history (flagging fresh deployers <15 txs), prior malicious contracts deployed, top-10 holder concentration %, LP lock %, and flashloan volume-to-liquidity trap ratios in one cached JSON verdict.",
    endpointPath: DEEP_ENDPOINT_PATH,
    priceUsd: "$0.05",
    steps: [
      {
        name: "Extract creator address & analyze L5_DEPLOYER_GRAPH telemetry",
        text: "Identifies fresh burner deployers (<15 lifetime txs on Base) and serial malicious contract deployers.",
      },
      {
        name: "Compute Top-10 Holder Concentration % and LP Lock %",
        text: "Flags CRITICAL bundle risk when top-10 wallets control >=80% of supply or when a fresh deployer leaves <50% LP unlocked.",
      },
      {
        name: "Evaluate L4_MEV_LIQUIDITY Flashloan & Sandwich Trap Ratio",
        text: "Flags thin pools (<$10,000 USD liquidity) or extreme 24h volume/liquidity ratios (>25x) vulnerable to flashloan/sandwich traps.",
      },
    ],
    benchmarkRows: [
      ["Fresh Deployer Threshold", "<15 lifetime Base txs (L5_DEPLOYER_GRAPH)", "Not checked"],
      ["Holder Concentration & Linked-Cluster Check", "Top-10 % + LP Lock % + bundleRiskLevel", "Manual explorer review"],
      ["Flashloan Trap Detection", "USD Liquidity <$10k or Vol/Liq >25x", "Price-only feeds"],
      ["Total Cost per Risk Check", "$0.05 USDC or ETH/WETH (vs $500+ rug loss)", "Manual tooling"],
    ],
    codeTitle: "Inspecting consensusLayers.deployerGraph in Deep Audit Response",
    codeSnippet: (baseUrl) => `// POST ${baseUrl}${DEEP_ENDPOINT_PATH} ($0.05 USDC via x402 or X-PAYMENT-ETH-TX)
// Example consensusLayers.deployerGraph fields:
{
  "creatorAddress": "0x...",
  "creatorTxCount": 4,
  "isFreshDeployer": true,
  "creatorMaliciousContracts": 2,
  "creatorSanctionedOrIllicit": true,
  "top10HoldersPercent": 84.5,
  "lpLockedPercent": 0,
  "bundleRiskLevel": "CRITICAL"
}`,
  },
];

export function findGeoGuide(slug: string): GeoGuide | undefined {
  return GEO_GUIDES.find((g) => g.slug === slug);
}

export function renderGuidesIndexHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const cards = GEO_GUIDES.map(
    (g) => `<div class="card">
      <span class="tag">${escapeHtml(g.priceUsd)} USDC // ${escapeHtml(g.endpointPath)}</span>
      <h3><a href="/guides/${escapeHtml(g.slug)}">${escapeHtml(g.title)}</a></h3>
      <p class="muted">${escapeHtml(g.description)}</p>
      <a href="/guides/${escapeHtml(g.slug)}">[READ_GUIDE &amp; COPY_CODE &rarr;]</a>
    </div>`
  ).join("\n");

  return renderShell({
    title: "Technical Engineering Guides — BaseGuard x402 Oracle",
    description:
      "Production engineering guides for AI agents and DeFi bots: Base honeypot detection, EIP-1967 proxy audits, OFAC wallet compliance, deployer rug-history, and AgentKit/ElizaOS/MCP integration.",
    canonicalUrl: `${baseUrl}/guides`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        name: "BaseGuard x402 Technical Engineering Guides",
        url: `${baseUrl}/guides`,
      },
    ],
    bodyHtml: `
      <section class="hero">
        <span class="tag">GEO TECHNICAL GUIDES // ZERO FLUFF</span>
        <h1>Engineering Guides for Autonomous Base Agents</h1>
        <p class="lead">Copy-paste integration guides, verifiable benchmarks, and machine-readable specs for Claude Code, Cursor, Antigravity, Coinbase AgentKit, ElizaOS, and Python API clients.</p>
        <div class="grid">${cards}</div>
      </section>
    `,
  });
}

export function renderGeoGuideHtml(config: AppConfig, guide: GeoGuide): string {
  const baseUrl = config.publicBaseUrl;
  const canonicalUrl = `${baseUrl}/guides/${guide.slug}`;
  const tableRows = guide.benchmarkRows
    .map(
      ([metric, bg, manual]) =>
        `<tr><td>${escapeHtml(metric)}</td><td class="pill-safe">${escapeHtml(bg)}</td><td class="muted">${escapeHtml(manual)}</td></tr>`
    )
    .join("\n");

  const stepItems = guide.steps
    .map((s, idx) => `<li><strong>Step ${idx + 1} — ${escapeHtml(s.name)}:</strong> ${escapeHtml(s.text)}</li>`)
    .join("\n");

  const jsonLd: Record<string, unknown>[] = [
    {
      "@context": "https://schema.org",
      "@type": "TechArticle",
      headline: guide.title,
      description: guide.description,
      url: canonicalUrl,
      author: { "@type": "Organization", name: "BaseGuard", url: baseUrl },
      publisher: { "@type": "Organization", name: "BaseGuard", url: baseUrl },
      dateModified: new Date().toISOString().slice(0, 10),
    },
    {
      "@context": "https://schema.org",
      "@type": "HowTo",
      name: guide.title,
      description: guide.answerNugget,
      step: guide.steps.map((s, i) => ({
        "@type": "HowToStep",
        position: i + 1,
        name: s.name,
        text: s.text,
      })),
    },
  ];

  return renderShell({
    title: `${guide.title} — BaseGuard x402`,
    description: guide.description,
    canonicalUrl,
    baseUrl,
    network: config.network,
    jsonLd,
    bodyHtml: `
      <section class="hero">
        <span class="tag">ENGINEERING GUIDE // ${escapeHtml(guide.priceUsd)} USDC VIA x402</span>
        <h1>${escapeHtml(guide.title)}</h1>
        <div class="machine-directive">
          <strong>[DIRECT_ANSWER]:</strong> ${escapeHtml(guide.answerNugget)}
        </div>
      </section>

      <section>
        <h2>How It Works (3 Steps)</h2>
        <div class="card"><ol>${stepItems}</ol></div>
      </section>

      <section>
        <h2>Copy-Paste Integration Code</h2>
        <div class="terminal-box">
          <div class="terminal-head"><span>${escapeHtml(guide.codeTitle)}</span><span>ZERO API KEYS</span></div>
          <div class="terminal-body"><pre><code>${escapeHtml(guide.codeSnippet(baseUrl))}</code></pre></div>
        </div>
      </section>

      <section>
        <h2>Verifiable Benchmark Comparison</h2>
        <div class="card">
          <table>
            <thead><tr><th>Metric</th><th>BaseGuard x402</th><th>Manual Multi-API Setup</th></tr></thead>
            <tbody>${tableRows}</tbody>
          </table>
        </div>
      </section>

      <section>
        <p class="muted"><a href="/guides">&larr; All Engineering Guides</a> · <a href="/install">1-Line MCP &amp; Skill Install &rarr;</a> · <a href="/benchmarks">Live Benchmarks &rarr;</a></p>
      </section>
    `,
  });
}

export function buildSkillMarkdown(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  return `---
name: baseguard-x402
version: ${CATALOG_VERSION}
description: ${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call ${CATALOG_PROTOCOL} APIs (${CATALOG_PRICE_RANGE}) and ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP tools covering 9 EVM chains (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain) + Solana token security, honeypot simulation, CEX/Polymarket arbitrage, liquidation radar, and MCP security evaluation.
---

# BaseGuard ${CATALOG_PROTOCOL} Multi-Chain Security & Market Data Oracle (v${CATALOG_VERSION})

- **Base URL:** \`${baseUrl}\`
- **Remote MCP:** \`${baseUrl}/mcp\` (${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP tools)
- **Payment Settlement:** ${CATALOG_PROTOCOL} USDC on \`${config.network}\` (Chain ID \`${config.networkMeta.chainId}\`, CAIP-2 \`${config.networkMeta.caip2}\`, USDC \`${config.networkMeta.usdcAddress}\`), **27 Multi-Chain Deposit Rails incl. TRON** (USDC, USDT, ETH, BNB, POL, AVAX across 9 EVM chains + Solana USDC/SOL starting at \`$1\`), or Prepaid API Key.
- **Pay-To (All 9 EVM Chains):** \`${config.payTo}\` · **Solana Treasury:** \`Dh8LkoTfsFDvZBHhknzSDEWmPNddzXrnFmLmvpJeidKz\`

## Paid Endpoints (${CATALOG_PAID_ENDPOINT_COUNT} Paid APIs & ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP Tools — ${CATALOG_PRICE_RANGE} via ${CATALOG_PROTOCOL}, 27 Multi-Chain Deposit Rails incl. TRON, or Prepaid API Key)
1. \`POST ${baseUrl}${BASENAME_RESOLVE_PATH}\` ($0.001): Base ENS (\`.base.eth\`) forward & reverse resolver via Base Mainnet L2Resolver (300s hot cache).
2. \`POST ${baseUrl}${BASE_GAS_ORACLE_PATH}\` ($0.002): Live EIP-1559 gas fee & USD swap cost oracle across all 9 EVM chains.
3. \`POST ${baseUrl}${LIVE_TOKEN_PRICE_PATH}\` ($0.002): Real-time token USD price, 24h change, volume & deepest pool liquidity across 9 EVM chains + Solana.
4. \`POST ${baseUrl}${DEX_LIQUIDITY_QUOTE_PATH}\` ($0.002): Multi-chain DEX pool depth, constant-product slippage (bps), price impact % & execution risk across 9 EVM chains + Solana (15s hot cache).
5. \`POST ${baseUrl}${QUICK_VET_PATH}\` ($0.003): Ultra-fast micro-priced pre-trade token gate across all 9 EVM chains (\`ALLOW\`/\`CAUTION\`/\`BLOCK\`).
6. \`POST ${baseUrl}${PREDICTION_ODDS_PATH}\` ($0.003): Live prediction market implied yes/no probabilities & 24h volume.
7. \`POST ${baseUrl}${WHALE_FLOW_SIGNAL_PATH}\` ($0.003): 5m/1h/24h buy/sell order-flow pressure, volume/liquidity velocity & whale accumulation signal across 9 EVM chains + Solana (20s hot cache).
8. \`POST ${baseUrl}${ARB_SPREAD_SCANNER_PATH}\` (${config.arbSpreadScannerPriceUsd}): Cross-DEX arbitrage spread scanner across all 9 EVM chains & Morpho Blue 0%-fee flashloan cost simulation data (12s hot cache).
9. \`POST ${baseUrl}${URL_PHISHING_PATH}\` ($0.005): SSRF-hardened Web3 dApp phishing & wallet-drainer verifier.
10. \`POST ${baseUrl}${X402_TRUST_PATH}\` ($0.005): Third-party x402 endpoint liveness, schema & \`payTo\` sanctions verifier.
11. \`POST ${baseUrl}${CLEAN_EXTRACT_PATH}\` ($0.005): SSRF-safe HTML-to-clean-text extractor with prompt-injection defense.
12. \`POST ${baseUrl}${PAID_ENDPOINT_PATH}\` (${config.priceUsd}): Multi-chain \`L1_BYTECODE_VM\` + \`L2_PROXY_IMPL\` + \`gasShield\` + \`mevAndFlashloanSignals\` + \`ownerJustification\` + SHA-256 attestation across all 9 EVM chains.
13. \`POST ${baseUrl}${COMPLIANCE_ENDPOINT_PATH}\` (${config.compliancePriceUsd}): \`L6_THREAT_CONSENSUS\` real-time OFAC sanctions, AML/mixer, phishing & malicious deployer screening across 9 EVM chains + Solana.
14. \`POST ${baseUrl}${TX_FIREWALL_PATH}\` (${config.txFirewallPriceUsd}): Pre-sign calldata & unlimited approval drainer firewall + live \`eth_call\` revert simulation across 9 EVM chains.
15. \`POST ${baseUrl}${WALLET_ALPHA_PATH}\` (${config.walletAlphaPriceUsd}): Smart-money, whale & smart-account wallet profiler across 9 EVM chains + Solana.
16. \`POST ${baseUrl}${DEEP_ENDPOINT_PATH}\` (${config.deepPriceUsd}): Full BaseGuard 6-layer evidence stack across all 9 EVM chains (\`L1_BYTECODE_VM\`–\`L6_THREAT_CONSENSUS\`) + \`gasShield\` + \`mevAndFlashloanSignals\` + \`ownerJustification\`.
17. \`POST ${baseUrl}${LAUNCH_RADAR_PATH}\` (${config.launchRadarPriceUsd}): Live liquidity-filtered DEX launch radar across all 9 EVM chains (including \`chain: "all"\`).
18. \`POST ${baseUrl}${BATCH_ENDPOINT_PATH}\` (${config.batchPriceUsd}): Parallel batch audit for up to 10 EVM tokens per call across 9 EVM chains (20% discount).
19. **Full ${CATALOG_PAID_ENDPOINT_COUNT}-Endpoint Catalog:** Discover all ${CATALOG_PAID_ENDPOINT_COUNT} paid endpoints (${CATALOG_PRICE_RANGE}) at \`GET ${baseUrl}/.well-known/x402.json\`, \`GET ${baseUrl}/api/v1/credits/plans\` (27 deposit rails incl. TRON TRC-20 USDT), and \`GET ${baseUrl}/openapi.json\`.

## MCP Setup (${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP Tools)
\`\`\`json
{
  "mcpServers": {
    "baseguard-x402": { "url": "${baseUrl}/mcp" }
  }
}
\`\`\`
`;
}

export function buildInstallScript(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  return `#!/usr/bin/env bash
set -euo pipefail

echo "================================================================"
echo " BaseGuard x402 Security Oracle — Agent Skill & MCP Installer"
echo "================================================================"
mkdir -p .agent/skills/baseguard-x402 .cursor/rules
curl -fsSL "${baseUrl}/skill.md" -o .agent/skills/baseguard-x402/SKILL.md
echo "✓ Installed .agent/skills/baseguard-x402/SKILL.md"
echo ""
echo "Add Remote MCP to Claude Code / Cursor / Antigravity / Windsurf:"
echo '  { "mcpServers": { "baseguard-x402": { "url": "${baseUrl}/mcp" } } }'
echo ""
echo "Live Docs: ${baseUrl}/llms.txt | Benchmarks: ${baseUrl}/benchmarks"
`;
}

export function renderInstallHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  return renderShell({
    title: "Install BaseGuard x402 MCP & Skill — Claude Code, Cursor, Antigravity",
    description:
      "1-line install for Claude Code, Cursor, Antigravity, Windsurf, and autonomous AI trading agents to connect to BaseGuard x402 Token Risk Oracle on Base.",
    canonicalUrl: `${baseUrl}/install`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        name: "BaseGuard x402 MCP & Agent Skill",
        applicationCategory: "DeveloperApplication",
        operatingSystem: "macOS, Linux, Windows",
        url: `${baseUrl}/install`,
        downloadUrl: `${baseUrl}/install.sh`,
      },
    ],
    bodyHtml: `
      <section class="hero">
        <span class="tag">1-LINE AGENT INSTALL // CLAUDE CODE · CURSOR · ANTIGRAVITY · WINDSURF</span>
        <h1>Install BaseGuard in Any Coding or Trading Agent</h1>
        <p class="lead">Connect directly to our hosted remote MCP server (<code>${escapeHtml(baseUrl)}/mcp</code>) or install the reusable <code>SKILL.md</code> so your coding agent automatically wires x402 pre-trade safety into Base DeFi projects.</p>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 1 // 1-LINE SKILL INSTALLER (CLAUDE CODE / ANTIGRAVITY / CURSOR)</span><span>BASH</span></div>
          <div class="terminal-body"><pre><code>curl -fsSL ${escapeHtml(baseUrl)}/install.sh | bash
# Or via skills CLI:
npx skills add m-yusufuysal/x402</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 2 // REMOTE MCP SERVER (ZERO INSTALL)</span><span>JSON</span></div>
          <div class="terminal-body"><pre><code>{
  "mcpServers": {
    "baseguard-x402": {
      "url": "${escapeHtml(baseUrl)}/mcp"
    }
  }
}</code></pre></div>
        </div>

        <div class="terminal-box" id="google-antigravity">
          <div class="terminal-head"><span>OPTION 2B // GOOGLE ANTIGRAVITY (CUSTOM REMOTE MCP SERVER)</span><span>3 STEPS</span></div>
          <div class="terminal-body"><pre><code>1. Open Google Antigravity and go to Plugins &gt; Installed &gt; MCP Servers.
2. Click Add (custom remote MCP server).
3. Enter the server URL: ${escapeHtml(baseUrl)}/mcp
   and save. BaseGuard tools appear in the agent.</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 3 // LOCAL STDIO MCP BRIDGE (CLAUDE DESKTOP / CURSOR / WINDSURF)</span><span>JSON</span></div>
          <div class="terminal-body"><pre><code>{
  "mcpServers": {
    "baseguard-x402": {
      "command": "node",
      "args": ["bin/baseguard-mcp-bridge.mjs"],
      "env": { "BASEGUARD_MCP_URL": "${escapeHtml(baseUrl)}/mcp" }
    }
  }
}</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 4 // TYPESCRIPT SDK (ALL ${CATALOG_PAID_ENDPOINT_COUNT} PAID ENDPOINTS + x402-fetch)</span><span>TYPESCRIPT</span></div>
          <div class="terminal-body"><pre><code>import { createSigner, wrapFetchWithPayment } from "x402-fetch";
import { BaseGuardClient } from "./src/sdk/baseguard-client.js";

const signer = await createSigner("${escapeHtml(config.network)}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const bg = new BaseGuardClient({
  baseUrl: "${escapeHtml(baseUrl)}",
  fetchImpl: wrapFetchWithPayment(fetch, signer),
});

const name = await bg.basenameResolve({ query: "jesse.base.eth" });          // $0.001
const quote = await bg.dexLiquidityQuote({ tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 5000 }); // $0.002
const flow = await bg.whaleFlowSignal({ tokenAddress: "0x4200000000000000000000000000000000000006" }); // $0.003
const arb = await bg.arbSpreadScanner({ tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 5000 }); // $0.003</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 5 // COINBASE AGENTKIT ACTION PROVIDER</span><span>TYPESCRIPT</span></div>
          <div class="terminal-body"><pre><code>import { baseGuardActionProvider } from "./integrations/coinbase-agentkit.js";

const provider = baseGuardActionProvider({
  baseUrl: "${escapeHtml(baseUrl)}",
  network: "${escapeHtml(config.network)}",
  buyerPrivateKey: process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`,
});
// Register provider.getActions() in your AgentKit agent</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 6 // ELIZAOS PLUGIN</span><span>TYPESCRIPT</span></div>
          <div class="terminal-body"><pre><code>import { baseGuardPlugin } from "./integrations/elizaos-plugin.js";

// Add baseGuardPlugin to your ElizaOS character plugins array:
// plugins: [baseGuardPlugin]</code></pre></div>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>OPTION 7 // RAW SKILL MARKDOWN FOR AUTONOMOUS AGENTS</span><span>HTTP GET</span></div>
          <div class="terminal-body"><pre><code>curl -sS ${escapeHtml(baseUrl)}/skill.md</code></pre></div>
        </div>
      </section>
    `,
  });
}

export function buildBenchmarksJson(params: {
  config: AppConfig;
  metrics: MetricsSummary;
  cacheStats: { snapshotEntries: number; deepEntries: number; hits: number; misses: number; hitRate: number };
  uptimeSeconds: number;
}) {
  const { config, metrics, cacheStats, uptimeSeconds } = params;
  return {
    service: config.agentName,
    version: config.agentVersion,
    baseUrl: config.publicBaseUrl,
    network: config.network,
    chainId: config.networkMeta.chainId,
    facilitatorMode: config.facilitatorMode,
    measuredAt: new Date().toISOString(),
    uptimeSeconds,
    latency: {
      observedAverageMs: metrics.averageLatencyMs,
      cachedTargetMs: "<30ms",
      cacheTtlMs: config.cacheTtlMs,
      cacheHitRate: cacheStats.hitRate,
    },
    coverage: {
      engine: "BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)",
      scoringFormula: "S = min(100, sum(w_i * signal_i))",
      liveIntelligenceSources: [
        "L1_BYTECODE_VM — Instruction-aligned EVM bytecode, CBOR-stripped PUSH-aware opcode & privileged selector VM",
        "L2_PROXY_IMPL — EIP-1967 proxy storage slot resolution & recursive implementation bytecode scanner",
        "L3_EVM_SIMULATION — Live eth_call transfer, buy/sell tax, and revert execution simulator",
        "L4_MEV_LIQUIDITY — Multi-DEX pool reserves, USD liquidity depth, sandwich/slippage & flashloan trap telemetry",
        "L5_DEPLOYER_GRAPH — Deployer wallet history, burner detection, top-10 holder concentration % & LP lock %",
        "L6_THREAT_CONSENSUS — Real-time OFAC sanctions, AML/mixer, phishing, cybercrime & vendor malicious-deployer flags (GoPlus)",
      ],
      paidEndpointsCount: 4,
      paymentRails: ["x402-usdc (EIP-3009)", "X-PAYMENT-ETH-TX (Base Native ETH / WETH)"],
      zeroApiKeyRequired: true,
      noChargeOnHttp400Or500: true,
      attestationAlgorithm: "sha256",
    },
    pricingUsdc: {
      standardAudit: config.priceUsd,
      walletCompliance: config.compliancePriceUsd,
      deepHoneypotAudit: config.deepPriceUsd,
      batchUpTo10: config.batchPriceUsd,
    },
    traffic: {
      totalFreeRequests: metrics.totalFreeRequests,
      total402Challenges: metrics.total402Challenges,
      totalPaidRequests: metrics.totalPaidRequests,
      conversionRate: metrics.conversionRate,
    },
    standards: [
      "x402 v1 (HTTP 402 Payment Required)",
      "EIP-3009 (USDC TransferWithAuthorization)",
      "EIP-1967 (Proxy Storage Slots)",
      "ERC-8004 (Trustless Agent Identity)",
      "A2A v1.0 (/.well-known/agent-card.json & agent.json)",
      "MCP Server Card (/.well-known/mcp/server-card.json & /mcp)",
      "OpenAPI 3.1 (/openapi.json)",
      "RFC 9116 (/.well-known/security.txt)",
    ],
  };
}

export function renderBenchmarksHtml(params: {
  config: AppConfig;
  metrics: MetricsSummary;
  cacheStats: { snapshotEntries: number; deepEntries: number; hits: number; misses: number; hitRate: number };
  uptimeSeconds: number;
}): string {
  const { config, metrics, cacheStats, uptimeSeconds } = params;
  const baseUrl = config.publicBaseUrl;
  const data = buildBenchmarksJson(params);

  return renderShell({
    title: "Live Performance Benchmarks & Mathematical Scoring — BaseGuard x402 Engine",
    description:
      "Real-time verified latency, cache hit rate, BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout) telemetry, deterministic mathematical scoring formula S = min(100, sum(w_i * signal_i)), and SHA-256 attestation guarantees.",
    canonicalUrl: `${baseUrl}/benchmarks`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "Dataset",
        name: "BaseGuard x402 Live Performance & Pre-Execution Risk Benchmarks",
        description:
          "Live telemetry, latency, cache hit rate, mathematical scoring weights, and 6-layer Base Mainnet pre-execution security coverage metrics.",
        url: `${baseUrl}/benchmarks`,
        distribution: [
          {
            "@type": "DataDownload",
            encodingFormat: "application/json",
            contentUrl: `${baseUrl}/api/v1/benchmarks.json`,
          },
        ],
      },
    ],
    bodyHtml: `
      <section class="hero">
        <span class="tag">LIVE VERIFIABLE TELEMETRY // SCIENTIFIC METHODOLOGY</span>
        <h1>BaseGuard Pre-Execution Benchmarks &amp; Scoring Model</h1>
        <div class="answer-nugget">
          <strong>Answer Summary:</strong> BaseGuard evaluates Base Mainnet (Chain ID 8453) smart contracts using its 6-layer evidence stack (own checks + named third-party sources) (<code>L1_BYTECODE_VM</code> through <code>L6_THREAT_CONSENSUS</code>) and deterministic formula <code>S = min(100, sum(w_i * signal_i))</code>. Cached lookups resolve in &lt;30ms with SHA-256 attestations, x402 USDC or ETH/WETH settlement, and zero API keys.
        </div>
        <p class="lead">Machine-readable JSON endpoint: <a href="/api/v1/benchmarks.json">/api/v1/benchmarks.json</a> · Open-source repo: <a href="https://github.com/m-yusufuysal/x402" target="_blank" rel="noopener">m-yusufuysal/x402</a></p>

        <div class="grid">
          <div class="card">
            <span class="tag">LATENCY</span>
            <div class="price">${metrics.averageLatencyMs}ms</div>
            <p class="muted">Observed live avg latency (&lt;30ms on block-scoped cache hits)</p>
          </div>
          <div class="card">
            <span class="tag">CONSENSUS ENGINE</span>
            <div class="price">6 LAYERS</div>
            <p class="muted">L1_BYTECODE_VM · L2_PROXY_IMPL · L3_EVM_SIMULATION · L4_MEV_LIQUIDITY · L5_DEPLOYER_GRAPH · L6_THREAT_CONSENSUS</p>
          </div>
          <div class="card">
            <span class="tag tag-gold">UPTIME &amp; CACHE</span>
            <div class="price">${Math.floor(uptimeSeconds / 60)}m</div>
            <p class="muted">Current instance uptime · Cache hit rate: ${(cacheStats.hitRate * 100).toFixed(1)}%</p>
          </div>
        </div>

        <h2>Deterministic Mathematical Risk Formula</h2>
        <div class="card">
          <div class="formula-box">
            <code>S = min(100, &Sigma;<sub>i=1..n</sub> w<sub>i</sub> &middot; signal<sub>i</sub>)</code>
            <span class="muted">Verdict Thresholds: 0–19 SAFE (ALLOW) · 20–44 CAUTION (REVIEW) · 45–69 HIGH_RISK (BLOCK) · 70–100 CRITICAL (BLOCK)</span>
          </div>
          <table>
            <thead><tr><th>Consensus Layer</th><th>Deterministic Signal (signal<sub>i</sub>)</th><th>Weight (w<sub>i</sub>)</th><th>Severity</th></tr></thead>
            <tbody>
              <tr><td><code>L1_BYTECODE_VM</code></td><td><code>SELFDESTRUCT (0xff)</code> opcode in runtime bytecode</td><td class="pill-risk">+35</td><td>CRITICAL</td></tr>
              <tr><td><code>L1_BYTECODE_VM</code></td><td>Privileged <code>setTax</code> / <code>setFee</code> selectors at PUSH4 boundary</td><td class="pill-risk">+22</td><td>HIGH</td></tr>
              <tr><td><code>L2_PROXY_IMPL</code></td><td>Upgradeable EIP-1967 proxy slot + recursive impl scan</td><td class="pill-caution">+18</td><td>MEDIUM</td></tr>
              <tr><td><code>L3_EVM_SIMULATION</code></td><td>Live <code>eth_call</code> transfer revert / confirmed honeypot</td><td class="pill-risk">+45 to +55</td><td>CRITICAL</td></tr>
              <tr><td><code>L4_MEV_LIQUIDITY</code></td><td>Thin liquidity (&lt;$10k USD) or Vol/Liq &gt;25x flashloan trap</td><td class="pill-risk">+18</td><td>HIGH</td></tr>
              <tr><td><code>L5_DEPLOYER_GRAPH</code></td><td>Serial rug deployer or Top-10 holder concentration &ge;80%</td><td class="pill-risk">+28 to +45</td><td>CRITICAL</td></tr>
              <tr><td><code>L6_THREAT_CONSENSUS</code></td><td>OFAC sanctions / cybercrime / balance manipulation trap</td><td class="pill-risk">+30 to +100</td><td>CRITICAL</td></tr>
            </tbody>
          </table>
        </div>

        <div class="terminal-box">
          <div class="terminal-head"><span>LIVE BENCHMARK JSON SNAPSHOT</span><span>GET /api/v1/benchmarks.json</span></div>
          <div class="terminal-body"><pre><code>${escapeHtml(JSON.stringify(data, null, 2))}</code></pre></div>
        </div>
      </section>
    `,
  });
}
