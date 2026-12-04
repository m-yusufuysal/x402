import type { RecentFeedItem } from "./cache.js";
import type { AppConfig } from "./config.js";
import type { MetricsSummary } from "./metrics.js";
import {
  BATCH_ENDPOINT_PATH,
  DEEP_ENDPOINT_PATH,
  PAID_ENDPOINT_PATH,
} from "./schemas.js";

export interface FeaturedBaseToken {
  symbol: string;
  name: string;
  address: string;
  category: string;
}

/**
 * High-intent Base Mainnet tokens for Programmatic SEO (/token/:address) & /sitemap.xml
 */
export const FEATURED_BASE_TOKENS: FeaturedBaseToken[] = [
  {
    symbol: "WETH",
    name: "Wrapped Ether",
    address: "0x4200000000000000000000000000000000000006",
    category: "Core Asset",
  },
  {
    symbol: "USDC",
    name: "USD Coin",
    address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    category: "Stablecoin",
  },
  {
    symbol: "cbBTC",
    name: "Coinbase Wrapped BTC",
    address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf",
    category: "Wrapped BTC",
  },
  {
    symbol: "cbETH",
    name: "Coinbase Wrapped Staked ETH",
    address: "0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22",
    category: "LST",
  },
  {
    symbol: "AERO",
    name: "Aerodrome Finance",
    address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631",
    category: "DEX",
  },
  {
    symbol: "VIRTUAL",
    name: "Virtuals Protocol",
    address: "0x0b3e328455c4059EEb9e3f84b5543F74E24e7E1b",
    category: "AI Agents",
  },
  {
    symbol: "BRETT",
    name: "Brett (Based)",
    address: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
    category: "Memecoin",
  },
  {
    symbol: "DEGEN",
    name: "Degen",
    address: "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed",
    category: "SocialFi",
  },
  {
    symbol: "TOSHI",
    name: "Toshi",
    address: "0xAC1Bd2486aAf3B5C0fc3Fd868558b082a531B2B4",
    category: "Memecoin",
  },
  {
    symbol: "WELL",
    name: "Moonwell",
    address: "0xA88594D404727625A9437C3f886C7643872296AE",
    category: "DeFi Lending",
  },
];

function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderShell(params: {
  title: string;
  description: string;
  canonicalUrl: string;
  baseUrl: string;
  jsonLd: Record<string, unknown>[];
  bodyHtml: string;
}): string {
  const jsonLdScripts = params.jsonLd
    .map((obj) => `<script type="application/ld+json">${JSON.stringify(obj)}</script>`)
    .join("\n  ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(params.title)}</title>
  <meta name="description" content="${escapeHtml(params.description)}" />
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large" />
  <link rel="canonical" href="${escapeHtml(params.canonicalUrl)}" />
  <link rel="alternate" type="text/markdown" title="LLMs.txt Agent Reference" href="${escapeHtml(params.baseUrl)}/llms.txt" />
  <meta property="og:type" content="website" />
  <meta property="og:title" content="${escapeHtml(params.title)}" />
  <meta property="og:description" content="${escapeHtml(params.description)}" />
  <meta property="og:url" content="${escapeHtml(params.canonicalUrl)}" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${escapeHtml(params.title)}" />
  <meta name="twitter:description" content="${escapeHtml(params.description)}" />
  ${jsonLdScripts}
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface-2: #131f38;
      --border: #1e293b;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #3b82f6;
      --accent-2: #22d3ee;
      --green: #10b981;
      --yellow: #f59e0b;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, #0c1d3d 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.6;
    }
    a { color: var(--accent-2); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1080px; margin: 0 auto; padding: 24px 20px 80px; }
    nav {
      display: flex; justify-content: space-between; align-items: center;
      padding: 16px 0 32px; border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 12px;
    }
    .brand { font-weight: 800; font-size: 1.2rem; letter-spacing: -0.02em; color: #fff; }
    .brand span { color: var(--accent-2); }
    .nav-links { display: flex; gap: 18px; font-size: 0.92rem; flex-wrap: wrap; }
    .badge {
      display: inline-block; padding: 4px 10px; border-radius: 999px;
      background: rgba(34, 211, 238, 0.12); color: var(--accent-2);
      border: 1px solid rgba(34, 211, 238, 0.35); font-size: 0.8rem; font-weight: 600;
    }
    .hero { padding: 48px 0 32px; }
    h1 { font-size: clamp(2rem, 4.2vw, 3.1rem); line-height: 1.12; margin: 14px 0 16px; letter-spacing: -0.03em; }
    .lead { font-size: 1.12rem; color: var(--muted); max-width: 760px; margin: 0 0 28px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 18px; margin: 28px 0; }
    .card {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 22px;
    }
    .card h3 { margin: 0 0 8px; font-size: 1.08rem; }
    .price { font-size: 1.7rem; font-weight: 800; color: var(--accent-2); margin: 8px 0; }
    .muted { color: var(--muted); font-size: 0.92rem; }
    pre {
      background: #04070e; border: 1px solid var(--border); border-radius: 10px;
      padding: 16px; overflow-x: auto; font-size: 0.84rem; color: #e2e8f0;
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .scanner {
      display: flex; gap: 10px; flex-wrap: wrap; margin: 18px 0;
    }
    input[type="text"] {
      flex: 1; min-width: 260px; padding: 13px 16px; border-radius: 10px;
      border: 1px solid #334155; background: #04070e; color: #fff; font-size: 0.95rem;
    }
    button {
      padding: 13px 22px; border-radius: 10px; border: 0; cursor: pointer;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      color: #020617; font-weight: 700; font-size: 0.95rem;
    }
    table { width: 100%; border-collapse: collapse; margin: 18px 0; font-size: 0.92rem; }
    th, td { text-align: left; padding: 11px 12px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .pill-safe { color: var(--green); font-weight: 700; }
    .pill-caution { color: var(--yellow); font-weight: 700; }
    .pill-risk { color: var(--red); font-weight: 700; }
    footer {
      margin-top: 64px; padding-top: 24px; border-top: 1px solid var(--border);
      color: var(--muted); font-size: 0.88rem; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px;
    }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a class="brand" href="/">Base<span>Guard</span> x402</a>
      <div class="nav-links">
        <a href="/directory">Token Directory</a>
        <a href="/docs">Agent Docs</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/.well-known/agent-card.json">ERC-8004</a>
        <a href="/api/v1/bazaar.json">Bazaar</a>
      </div>
    </nav>
    ${params.bodyHtml}
    <footer>
      <div>BaseGuard Token Risk Oracle — Autonomous x402 Security API on Base (Chain ID 8453)</div>
      <div>
        <a href="/llms-full.txt">llms-full.txt</a> ·
        <a href="/.well-known/x402.json">x402.json</a> ·
        <a href="/sitemap.xml">sitemap.xml</a> ·
        <a href="https://github.com/m-yusufuysal/x402" target="_blank" rel="noopener">GitHub</a>
      </div>
    </footer>
  </div>
</body>
</html>`;
}

export function renderLandingHtml(
  config: AppConfig,
  metrics: MetricsSummary,
  recentFeed: RecentFeedItem[]
): string {
  const baseUrl = config.publicBaseUrl;
  const jsonLd: Record<string, unknown>[] = [
    {
      "@context": "https://schema.org",
      "@type": "WebAPI",
      name: config.agentName,
      url: baseUrl,
      documentation: `${baseUrl}/llms.txt`,
      description:
        "Pay-per-call autonomous AI agent smart contract, EIP-1967 proxy, Uniswap V2 / Aerodrome liquidity, and honeypot risk oracle on Base powered by x402 HTTP 402 USDC micro-payments.",
      provider: {
        "@type": "Organization",
        name: "BaseGuard",
        url: baseUrl,
      },
      offers: [
        {
          "@type": "Offer",
          name: "Standard Token Risk Audit",
          price: config.priceUsd.replace("$", ""),
          priceCurrency: "USD",
          url: `${baseUrl}${PAID_ENDPOINT_PATH}`,
        },
        {
          "@type": "Offer",
          name: "Deep Honeypot & DEX Liquidity Audit",
          price: config.deepPriceUsd.replace("$", ""),
          priceCurrency: "USD",
          url: `${baseUrl}${DEEP_ENDPOINT_PATH}`,
        },
        {
          "@type": "Offer",
          name: "Parallel Batch Risk Audit (10 Tokens)",
          price: config.batchPriceUsd.replace("$", ""),
          priceCurrency: "USD",
          url: `${baseUrl}${BATCH_ENDPOINT_PATH}`,
        },
      ],
    },
    {
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: [
        {
          "@type": "Question",
          name: "How do AI agents pay for BaseGuard Token Risk Oracle?",
          acceptedAnswer: {
            "@type": "Answer",
            text: `BaseGuard uses the open x402 (HTTP 402 Payment Required) protocol with instant EIP-3009 USDC micro-payments on Base (${config.network}). No API keys, accounts, or subscriptions are required.`,
          },
        },
        {
          "@type": "Question",
          name: "What security checks does BaseGuard run before an AI agent swaps a token on Base?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "BaseGuard scans live EVM bytecode (including EIP-1967 proxy implementation bytecode), detects SELFDESTRUCT/DELEGATECALL opcodes and privileged selectors (mint, pause, blacklist, setFee, setTax, upgradeTo), verifies Uniswap V2 and Aerodrome liquidity pools, runs live eth_call transfer honeypot simulations, checks owner supply concentration, and returns a SHA-256 attested JSON verdict.",
          },
        },
        {
          "@type": "Question",
          name: "Which AI agent frameworks work with BaseGuard x402?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "BaseGuard works natively with Coinbase AgentKit, ElizaOS, LangGraph, CrewAI, AutoGen, Claude/Cursor MCP (npx x402-token-risk-oracle), and any HTTP client supporting x402-fetch or Python EIP-3009 signing.",
          },
        },
      ],
    },
  ];

  const tokenRows = FEATURED_BASE_TOKENS.map(
    (t) => `<tr>
      <td><a href="/token/${t.address}"><strong>$${escapeHtml(t.symbol)}</strong> — ${escapeHtml(t.name)}</a></td>
      <td><code>${t.address.slice(0, 10)}...${t.address.slice(-6)}</code></td>
      <td>${escapeHtml(t.category)}</td>
      <td><a href="/token/${t.address}">Inspect Audit &rarr;</a></td>
    </tr>`
  ).join("\n");

  const recentRows = recentFeed
    .slice(0, 6)
    .map((item) => {
      const cls =
        item.verdict === "SAFE"
          ? "pill-safe"
          : item.verdict === "CAUTION"
            ? "pill-caution"
            : "pill-risk";
      return `<tr>
        <td><a href="/token/${item.address}"><strong>${escapeHtml(item.symbol || "CONTRACT")}</strong></a></td>
        <td><code>${item.address.slice(0, 10)}...${item.address.slice(-6)}</code></td>
        <td class="${cls}">${escapeHtml(item.verdict)} (${item.riskScore}/100)</td>
        <td>${item.isUpgradeableProxy ? "EIP-1967 Proxy" : "Immutable"}</td>
      </tr>`;
    })
    .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="badge">LIVE ON ${escapeHtml(config.network.toUpperCase())} · x402 + ERC-8004 + MCP</span>
      <h1>Autonomous Token Security &amp; Honeypot Oracle for AI Agents on Base</h1>
      <p class="lead">
        Zero API keys. Zero Stripe. Zero human onboarding. AI trading and DeFi agents pay
        <strong>${escapeHtml(config.priceUsd)}–${escapeHtml(config.batchPriceUsd)} USDC</strong> per call via
        <code>HTTP 402</code> (x402) and receive deterministic, block-cached (&lt;30ms hit),
        SHA-256 attested rug-pull &amp; honeypot verdicts before executing a swap.
      </p>

      <div class="card">
        <h3>Try Live Free Preview (Instant Address Check)</h3>
        <div class="scanner">
          <input id="addrInput" type="text" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="Enter any Base 0x token or contract address..." />
          <button onclick="runPreview()">Check Token &rarr;</button>
        </div>
        <pre id="previewOut">Click "Check Token" or open /token/0x... for instant audit instructions.</pre>
      </div>
    </section>

    <section>
      <h2>Pay-Per-Call x402 Pricing (Base USDC)</h2>
      <div class="grid">
        <div class="card">
          <span class="badge">TIER 1 · FAST</span>
          <div class="price">${escapeHtml(config.priceUsd)} USDC</div>
          <h3>Standard Risk Audit</h3>
          <p class="muted"><code>POST ${PAID_ENDPOINT_PATH}</code></p>
          <p class="muted">Live EVM bytecode + EIP-1967 proxy implementation scan, SELFDESTRUCT/DELEGATECALL opcodes, privileged selectors (mint/pause/blacklist/setTax), ERC-20 compliance, SHA-256 attestation.</p>
        </div>
        <div class="card">
          <span class="badge">TIER 2 · MOST POPULAR</span>
          <div class="price">${escapeHtml(config.deepPriceUsd)} USDC</div>
          <h3>Deep Honeypot &amp; Liquidity</h3>
          <p class="muted"><code>POST ${DEEP_ENDPOINT_PATH}</code></p>
          <p class="muted">Everything in Tier 1 PLUS Uniswap V2 &amp; Aerodrome pool reserve inspection, live <code>eth_call</code> transfer honeypot simulation, owner supply %, and burned supply ratio.</p>
        </div>
        <div class="card">
          <span class="badge">TIER 3 · SNIPER BOTS</span>
          <div class="price">${escapeHtml(config.batchPriceUsd)} USDC</div>
          <h3>Parallel Batch (10 Tokens)</h3>
          <p class="muted"><code>POST ${BATCH_ENDPOINT_PATH}</code></p>
          <p class="muted">Scan up to 10 Base contracts in parallel in a single x402 payment (20% discount). Block-cached hits resolve in &lt;30ms.</p>
        </div>
      </div>
    </section>

    <section>
      <h2>1-Line Integration for Autonomous AI Agents</h2>
      <pre><code>import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${baseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" })
});
const audit = await res.json(); // deterministic SAFE | CAUTION | HIGH_RISK | CRITICAL</code></pre>
    </section>

    <section>
      <h2>Recent Live Audits (${metrics.totalPaidRequests} Paid Audits Served)</h2>
      <div class="card">
        <table>
          <thead><tr><th>Token</th><th>Address</th><th>Verdict</th><th>Proxy Status</th></tr></thead>
          <tbody>${recentRows}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Base Ecosystem Token Risk Directory</h2>
      <div class="card">
        <table>
          <thead><tr><th>Token</th><th>Contract Address</th><th>Category</th><th>Report</th></tr></thead>
          <tbody>${tokenRows}</tbody>
        </table>
      </div>
    </section>

    <script>
      async function runPreview() {
        const addr = document.getElementById('addrInput').value.trim();
        const out = document.getElementById('previewOut');
        out.textContent = 'Querying BaseGuard...';
        try {
          const res = await fetch('/api/v1/preview?address=' + encodeURIComponent(addr));
          const data = await res.json();
          out.textContent = JSON.stringify(data, null, 2);
        } catch (e) {
          out.textContent = 'Error: ' + e.message;
        }
      }
    </script>
  `;

  return renderShell({
    title: "BaseGuard x402 — Autonomous AI Agent Token Risk & Honeypot Oracle on Base",
    description:
      "Pay-per-call on-chain token security, EIP-1967 proxy, Uniswap/Aerodrome liquidity & honeypot simulation API on Base ($0.01-$0.08 USDC via x402). Zero API keys. Built for AI trading agents, MCP, AgentKit & ElizaOS.",
    canonicalUrl: `${baseUrl}/`,
    baseUrl,
    jsonLd,
    bodyHtml,
  });
}

export function renderTokenAuditPageHtml(
  config: AppConfig,
  address: string,
  meta?: FeaturedBaseToken
): string {
  const baseUrl = config.publicBaseUrl;
  const label = meta ? `${meta.name} ($${meta.symbol})` : `Base Contract ${address}`;
  const title = `Is ${label} on Base a Honeypot or Rug-Pull? Live Risk Audit — BaseGuard x402`;
  const description = `Run an instant deterministic on-chain security, EIP-1967 proxy, Uniswap/Aerodrome liquidity, and eth_call honeypot simulation for ${label} (${address}) on Base via x402 USDC micro-payments.`;

  const jsonLd: Record<string, unknown>[] = [
    {
      "@context": "https://schema.org",
      "@type": "TechArticle",
      headline: title,
      description,
      url: `${baseUrl}/token/${address}`,
      about: {
        "@type": "Thing",
        name: label,
        identifier: address,
      },
      publisher: { "@type": "Organization", name: "BaseGuard", url: baseUrl },
    },
  ];

  const bodyHtml = `
    <section class="hero">
      <span class="badge">BASE MAINNET CONTRACT AUDIT · x402</span>
      <h1>${escapeHtml(label)}</h1>
      <p class="lead">Contract: <code>${escapeHtml(address)}</code></p>

      <div class="grid">
        <div class="card">
          <h3>Standard Security Audit (${escapeHtml(config.priceUsd)} USDC)</h3>
          <p class="muted">Inspects live bytecode, EIP-1967 proxy implementation, SELFDESTRUCT/DELEGATECALL opcodes, and privileged selectors.</p>
          <pre><code>curl -X POST ${baseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${escapeHtml(address)}","chain":"base"}'</code></pre>
        </div>
        <div class="card">
          <h3>Deep Honeypot &amp; Liquidity (${escapeHtml(config.deepPriceUsd)} USDC)</h3>
          <p class="muted">Checks Uniswap V2 &amp; Aerodrome reserves, runs live <code>eth_call</code> transfer simulation, and computes owner supply %.</p>
          <pre><code>curl -X POST ${baseUrl}${DEEP_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${escapeHtml(address)}","chain":"base"}'</code></pre>
        </div>
      </div>

      <div class="card">
        <h3>Autonomous Agent Snippet (TypeScript <code>x402-fetch</code>)</h3>
        <pre><code>import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("base", process.env.BUYER_PRIVATE_KEY);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);
const res = await fetchWithPay("${baseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "${escapeHtml(address)}", chain: "base" }),
});
console.log(await res.json());</code></pre>
      </div>
    </section>
  `;

  return renderShell({
    title,
    description,
    canonicalUrl: `${baseUrl}/token/${address}`,
    baseUrl,
    jsonLd,
    bodyHtml,
  });
}

export function renderDirectoryHtml(config: AppConfig, recentFeed: RecentFeedItem[]): string {
  const baseUrl = config.publicBaseUrl;
  const rows = FEATURED_BASE_TOKENS.map(
    (t) => `<tr>
      <td><a href="/token/${t.address}"><strong>$${escapeHtml(t.symbol)}</strong> — ${escapeHtml(t.name)}</a></td>
      <td><code>${escapeHtml(t.address)}</code></td>
      <td>${escapeHtml(t.category)}</td>
      <td><a href="/token/${t.address}">Audit Page &rarr;</a></td>
    </tr>`
  ).join("\n");

  const recentList = recentFeed
    .map(
      (r) =>
        `<li><a href="/token/${r.address}"><strong>${escapeHtml(r.symbol || r.address)}</strong></a> — ${escapeHtml(r.verdict)} (${r.riskScore}/100) on ${escapeHtml(r.chain)}</li>`
    )
    .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="badge">BASE TOKEN SECURITY DIRECTORY</span>
      <h1>Audited Base Ecosystem Tokens</h1>
      <p class="lead">Direct x402 pre-trade risk &amp; honeypot audit endpoints for top Base tokens. Autonomous agents can also fetch <a href="/feed/recent">/feed/recent</a> as JSON.</p>
      <div class="card">
        <table>
          <thead><tr><th>Token</th><th>Address</th><th>Category</th><th>Action</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <h2>Recently Scanned Contracts</h2>
      <div class="card"><ul>${recentList}</ul></div>
    </section>
  `;

  return renderShell({
    title: "Base Token Security & Honeypot Directory — BaseGuard x402",
    description:
      "Browse live Base token security audit pages for WETH, USDC, AERO, VIRTUAL, BRETT, DEGEN, TOSHI, cbBTC, and newly scanned ERC-20 contracts.",
    canonicalUrl: `${baseUrl}/directory`,
    baseUrl,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        name: "BaseGuard Base Token Security Directory",
        url: `${baseUrl}/directory`,
      },
    ],
    bodyHtml,
  });
}

export function renderDocsHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const bodyHtml = `
    <section class="hero">
      <span class="badge">AGENT &amp; DEVELOPER DOCUMENTATION</span>
      <h1>Integrate BaseGuard x402 in 60 Seconds</h1>
      <p class="lead">Machine-readable specs: <a href="/llms.txt">/llms.txt</a> · <a href="/llms-full.txt">/llms-full.txt</a> · <a href="/openapi.json">/openapi.json</a> · <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> · <a href="/.well-known/x402.json">/.well-known/x402.json</a></p>

      <div class="card">
        <h3>1. Claude / Cursor / MCP Agents</h3>
        <pre><code>{
  "mcpServers": {
    "baseguard-x402": {
      "command": "npx",
      "args": ["-y", "x402-token-risk-oracle"],
      "env": {
        "API_BASE_URL": "${baseUrl}",
        "X402_NETWORK": "${config.network}",
        "BUYER_PRIVATE_KEY": "0xYOUR_AGENT_WALLET_KEY"
      }
    }
  }
}</code></pre>
      </div>

      <div class="card" style="margin-top:18px;">
        <h3>2. Python (LangGraph / CrewAI / AutoGen)</h3>
        <pre><code>pip install httpx eth-account
# Clone or copy integrations/python_x402_client.py from https://github.com/m-yusufuysal/x402
from integrations.python_x402_client import BaseGuardX402Client

client = BaseGuardX402Client(base_url="${baseUrl}", private_key="0x...", network="${config.network}")
audit = client.deep_honeypot_audit("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")</code></pre>
      </div>

      <div class="card" style="margin-top:18px;">
        <h3>3. Parallel Batch Audit ($0.08 USDC for up to 10 Tokens)</h3>
        <pre><code>POST ${baseUrl}${BATCH_ENDPOINT_PATH}
Content-Type: application/json

{
  "addresses": [
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "0x4200000000000000000000000000000000000006",
    "0x940181a94A35A4569E4529A3CDfB74e38FD98631"
  ]
}</code></pre>
      </div>
    </section>
  `;

  return renderShell({
    title: "Agent Integration Docs — BaseGuard x402 Token Risk Oracle",
    description:
      "Connect Coinbase AgentKit, ElizaOS, LangGraph, CrewAI, Python bots, and MCP servers to BaseGuard x402 Token Risk Oracle on Base.",
    canonicalUrl: `${baseUrl}/docs`,
    baseUrl,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "Integrate BaseGuard x402 Token Risk Oracle",
        url: `${baseUrl}/docs`,
      },
    ],
    bodyHtml,
  });
}
