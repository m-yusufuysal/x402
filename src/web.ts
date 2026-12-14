import type { RecentFeedItem } from "./cache.js";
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
  {
    symbol: "AIXBT",
    name: "aixbt by Virtuals",
    address: "0x4F9Fd6Be4a90f2620860d680c0d4d5Fb53d1A825",
    category: "AI Agents",
  },
  {
    symbol: "CLANKER",
    name: "tokenbot (Clanker)",
    address: "0x1bc0c42215582d5A085795f4baDbac3ff36d1Bcb",
    category: "AI Launchpad",
  },
  {
    symbol: "MORPHO",
    name: "Morpho Token",
    address: "0xBAa5CC21fd487B8Fcc2F632f3F4E8D37262a0842",
    category: "DeFi Lending",
  },
  {
    symbol: "DAI",
    name: "Dai Stablecoin",
    address: "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb",
    category: "Stablecoin",
  },
  {
    symbol: "EURC",
    name: "Euro Coin",
    address: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42",
    category: "Stablecoin",
  },
  {
    symbol: "USDbC",
    name: "USD Base Coin",
    address: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA",
    category: "Stablecoin",
  },
  {
    symbol: "wstETH",
    name: "Wrapped stETH",
    address: "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452",
    category: "LST",
  },
  {
    symbol: "rETH",
    name: "Rocket Pool ETH",
    address: "0xB6fe221Fe9EeF5aBa221c348bA20A1Bf5e73624c",
    category: "LST",
  },
  {
    symbol: "MIGGLES",
    name: "Mister Miggles",
    address: "0xB1a03EdA10342529bBF8EB700a06C60441fEf25d",
    category: "Memecoin",
  },
  {
    symbol: "KEYCAT",
    name: "Keyboard Cat",
    address: "0x9a26F5433671751C3276a065f57e5a02D2817973",
    category: "Memecoin",
  },
  {
    symbol: "SKI",
    name: "Ski Mask Dog",
    address: "0x768BE13e1680b5ebE0024C42c896E3dB59ec0149",
    category: "Memecoin",
  },
  {
    symbol: "HIGHER",
    name: "Higher",
    address: "0x0578d8A44db98B23BF096A382e016e29a5Ce0ffe",
    category: "SocialFi",
  },
  {
    symbol: "EXTRA",
    name: "Extra Finance",
    address: "0x2dAD3a13ef0C6366220f989157009e501e7938F8",
    category: "DeFi Yield",
  },
  {
    symbol: "SEAM",
    name: "Seamless Protocol",
    address: "0x1C7a460413dD4e964f96D8dFC56E7223cE88CD85",
    category: "DeFi Lending",
  },
];

export function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderFaviconSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <defs>
    <linearGradient id="bgShield" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0e241c"/>
      <stop offset="100%" stop-color="#040b08"/>
    </linearGradient>
    <linearGradient id="bgEdge" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#00ff9d"/>
      <stop offset="55%" stop-color="#00a862"/>
      <stop offset="100%" stop-color="#00704a"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="14" fill="#040b08"/>
  <path d="M32 7L53 15.5V31.5C53 45.2 44.1 54.4 32 58C19.9 54.4 11 45.2 11 31.5V15.5L32 7Z" fill="url(#bgShield)" stroke="url(#bgEdge)" stroke-width="2.5"/>
  <path d="M21 24H28V31H36V24H43" stroke="#00ff9d" stroke-width="2.2" stroke-linecap="square"/>
  <path d="M21 38H27L32 43L37 38H43" stroke="#00a862" stroke-width="2.2" stroke-linecap="square"/>
  <line x1="32" y1="15" x2="32" y2="49" stroke="#00ff9d" stroke-opacity="0.45" stroke-width="1.5"/>
  <circle cx="21" cy="24" r="2.4" fill="#00ff9d"/>
  <circle cx="43" cy="24" r="2.4" fill="#00ff9d"/>
  <circle cx="32" cy="31" r="2.6" fill="#f2f0eb" stroke="#00ff9d" stroke-width="1.4"/>
  <circle cx="21" cy="38" r="2.2" fill="#cba258"/>
  <circle cx="43" cy="38" r="2.2" fill="#cba258"/>
</svg>`;
}

export function renderShell(params: {
  title: string;
  description: string;
  canonicalUrl: string;
  baseUrl: string;
  network: string;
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
  <meta name='impact-site-verification' value='82a9b445-a8e2-4e18-b104-2d60604e35bb'>
  <title>${escapeHtml(params.title)}</title>
  <meta name="description" content="${escapeHtml(params.description)}" />
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large" />
  <link rel="icon" type="image/png" sizes="512x512" href="/logo.png?v=4" />
  <link rel="shortcut icon" type="image/png" href="/logo.png?v=4" />
  <link rel="apple-touch-icon" href="/logo.png?v=4" />
  <link rel="canonical" href="${escapeHtml(params.canonicalUrl)}" />
  <link rel="alternate" type="text/markdown" title="LLMs.txt Agent Reference" href="${escapeHtml(params.baseUrl)}/llms.txt" />
  <link rel="alternate" type="application/feed+json" title="BaseGuard Research JSON Feed" href="${escapeHtml(params.baseUrl)}/feed.json" />
  <link rel="alternate" type="application/json" title="x402 Payment Discovery" href="${escapeHtml(params.baseUrl)}/.well-known/x402.json" />
  <link rel="alternate" type="application/json" title="ERC-8004 Agent Card" href="${escapeHtml(params.baseUrl)}/.well-known/agent-card.json" />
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
      --espresso-void: #040b08;
      --espresso-dark: #07140f;
      --siren-forest: #0d221a;
      --siren-panel: #112b21;
      --sbux-green: #00704a;
      --sbux-bright: #00a862;
      --matrix-glow: #00ff9d;
      --oat-cream: #f4f2ed;
      --mint-cream: #d6eae3;
      --muted-sage: #91b3a6;
      --caramel-gold: #cba258;
      --crimson-alert: #ff6363;
      --border: rgba(0, 168, 98, 0.22);
      --border-strong: rgba(0, 255, 157, 0.38);
      --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: radial-gradient(circle at 18% 0%, rgba(0, 112, 74, 0.16), transparent 44%), var(--espresso-void);
      color: var(--oat-cream);
      font-family: var(--font-sans);
      font-size: 16px;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
      overflow-x: hidden;
    }
    #matrix-rain {
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      z-index: 0;
      opacity: 0.06;
      pointer-events: none;
    }
    .page-wrap {
      position: relative;
      z-index: 2;
      max-width: 1140px;
      margin: 0 auto;
      padding: 0 24px 96px;
    }
    a { color: var(--matrix-glow); text-decoration: none; transition: color 0.15s ease; }
    a:hover { text-decoration: underline; color: var(--oat-cream); }

    .status-strip {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding: 9px 16px;
      margin-top: 16px;
      background: rgba(13, 34, 26, 0.85);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--mint-cream);
      letter-spacing: 0.03em;
    }
    .dot-live {
      display: inline-block;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--matrix-glow);
      box-shadow: 0 0 8px var(--matrix-glow);
      margin-right: 8px;
      vertical-align: middle;
    }
    nav {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 20px 0 22px;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
      gap: 16px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 14px;
      font-weight: 800;
      font-size: 1.32rem;
      letter-spacing: 0.04em;
      color: var(--oat-cream);
    }
    .brand:hover { text-decoration: none; }
    .brand-mark {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 88px;
      height: 88px;
      border-radius: 18px;
      overflow: hidden;
      border: 1.5px solid rgba(203, 162, 88, 0.72);
      box-shadow: 0 0 28px rgba(0, 168, 98, 0.55);
      background: #040b08;
      flex-shrink: 0;
    }
    .brand-mark img, .brand-mark svg {
      width: 88px;
      height: 88px;
      object-fit: cover;
      transform: scale(1.28);
      filter: brightness(1.12) contrast(1.08);
      display: block;
    }
    .brand span.accent { color: var(--matrix-glow); }
    .brand small {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 600;
      color: var(--caramel-gold);
      border: 1px solid rgba(203, 162, 88, 0.35);
      padding: 2px 7px;
      border-radius: 4px;
    }
    .nav-links { display: flex; gap: 20px; font-size: 0.88rem; font-weight: 500; flex-wrap: wrap; }
    .nav-links a { color: var(--mint-cream); }
    .nav-links a:hover { color: var(--matrix-glow); text-decoration: none; }

    .hero { padding: 28px 0 20px; }
    .tag {
      display: inline-block;
      padding: 4px 10px;
      border: 1px solid rgba(0, 168, 98, 0.45);
      background: rgba(0, 112, 74, 0.2);
      color: var(--mint-cream);
      font-family: var(--font-mono);
      font-size: 0.7rem;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      border-radius: 5px;
    }
    .tag-gold {
      border-color: rgba(203, 162, 88, 0.5);
      background: rgba(203, 162, 88, 0.12);
      color: var(--caramel-gold);
    }
    h1 {
      font-size: clamp(1.65rem, 2.8vw, 2.25rem);
      font-weight: 800;
      line-height: 1.18;
      letter-spacing: -0.025em;
      margin: 14px 0 12px;
      color: var(--oat-cream);
    }
    h1 em {
      font-style: normal;
      color: var(--matrix-glow);
    }
    h2 {
      font-size: 1.18rem;
      font-weight: 700;
      letter-spacing: -0.015em;
      color: var(--oat-cream);
      margin: 34px 0 14px;
      border-left: 3px solid var(--sbux-bright);
      padding-left: 12px;
    }
    h3 { font-size: 1rem; font-weight: 700; letter-spacing: -0.01em; }
    .lead {
      font-size: 0.95rem;
      color: var(--mint-cream);
      max-width: 780px;
      margin: 0 0 20px;
      line-height: 1.62;
    }

    .trust-badges {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin: 22px 0 28px;
    }
    .trust-badge {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 12px;
      border-radius: 999px;
      background: rgba(17, 43, 33, 0.8);
      border: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--mint-cream);
    }
    .trust-badge b { color: var(--matrix-glow); font-weight: 700; }

    .answer-nugget, .machine-directive {
      margin: 22px 0;
      padding: 16px 20px;
      border-left: 3px solid var(--caramel-gold);
      border-top: 1px solid rgba(203, 162, 88, 0.25);
      border-right: 1px solid rgba(203, 162, 88, 0.25);
      border-bottom: 1px solid rgba(203, 162, 88, 0.25);
      background: rgba(203, 162, 88, 0.06);
      border-radius: 6px;
      font-size: 0.92rem;
      color: var(--oat-cream);
      line-height: 1.65;
    }
    .formula-box {
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 16px 18px;
      margin-bottom: 18px;
      background: rgba(4, 11, 8, 0.85);
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 1.05rem;
    }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 18px;
      margin: 22px 0;
    }
    .flow-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px;
      margin: 20px 0;
    }
    .flow-step {
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.85), rgba(7, 20, 15, 0.94));
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px;
    }
    .flow-num {
      font-family: var(--font-mono);
      font-size: 0.72rem;
      color: var(--caramel-gold);
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }
    .card {
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.86), rgba(7, 20, 15, 0.95));
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 24px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.3);
    }
    .card-featured {
      border-color: var(--border-strong);
      box-shadow: 0 0 28px rgba(0, 112, 74, 0.24);
    }
    .card h3 {
      margin: 12px 0 8px;
      font-size: 1.06rem;
      color: var(--oat-cream);
    }
    .price {
      font-family: var(--font-mono);
      font-size: 1.85rem;
      font-weight: 800;
      color: var(--matrix-glow);
      margin: 10px 0 4px;
      letter-spacing: -0.02em;
    }
    .price small {
      font-size: 0.76rem;
      color: var(--caramel-gold);
      font-weight: 600;
    }
    .muted { color: var(--muted-sage); font-size: 0.9rem; }

    .terminal-box {
      background: #030906;
      border: 1px solid rgba(0, 112, 74, 0.65);
      border-radius: 10px;
      overflow: hidden;
      margin: 22px 0;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.35);
    }
    .terminal-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 16px;
      background: var(--siren-forest);
      border-bottom: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--mint-cream);
      letter-spacing: 0.05em;
    }
    .terminal-body { padding: 18px; }

    .scanner { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 14px; }
    input[type="text"], textarea {
      flex: 1;
      min-width: 260px;
      padding: 12px 14px;
      border-radius: 7px;
      border: 1px solid var(--sbux-green);
      background: #020604;
      color: var(--matrix-glow);
      font-family: var(--font-mono);
      font-size: 0.86rem;
    }
    textarea { width: 100%; min-height: 180px; resize: vertical; line-height: 1.5; }
    input[type="text"]:focus, textarea:focus {
      outline: none;
      border-color: var(--matrix-glow);
      box-shadow: 0 0 0 2px rgba(0, 255, 157, 0.16);
    }
    button {
      padding: 12px 20px;
      border-radius: 7px;
      border: 1px solid var(--matrix-glow);
      cursor: pointer;
      background: var(--sbux-green);
      color: var(--oat-cream);
      font-family: var(--font-mono);
      font-weight: 700;
      font-size: 0.82rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      transition: background 0.15s ease, color 0.15s ease;
    }
    button:hover {
      background: var(--sbux-bright);
      color: #03110b;
    }
    button.btn-secondary {
      background: transparent;
      border-color: var(--border-strong);
      color: var(--mint-cream);
    }
    button.btn-secondary:hover {
      background: rgba(0, 168, 98, 0.18);
      color: var(--oat-cream);
    }
    pre {
      margin: 0;
      background: #020705;
      border: 1px solid rgba(0, 112, 74, 0.35);
      border-radius: 7px;
      padding: 16px;
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 0.81rem;
      line-height: 1.55;
      color: var(--mint-cream);
    }
    code { font-family: var(--font-mono); font-size: 0.88em; color: var(--matrix-glow); }
    pre code { color: var(--mint-cream); font-size: inherit; }

    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 12px 12px; border-bottom: 1px solid var(--border); }
    th { font-family: var(--font-mono); color: var(--caramel-gold); font-size: 0.74rem; letter-spacing: 0.06em; text-transform: uppercase; }
    .pill-safe { color: var(--matrix-glow); font-family: var(--font-mono); font-weight: 700; }
    .pill-caution { color: var(--caramel-gold); font-family: var(--font-mono); font-weight: 700; }
    .pill-risk { color: var(--crimson-alert); font-family: var(--font-mono); font-weight: 700; }

    footer {
      margin-top: 68px;
      padding-top: 22px;
      border-top: 1px solid var(--border);
      color: var(--muted-sage);
      font-family: var(--font-mono);
      font-size: 0.78rem;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
  </style>
</head>
<body>
  <canvas id="matrix-rain" aria-hidden="true"></canvas>
  <div class="page-wrap">
    <div class="status-strip">
      <div><span class="dot-live"></span>BASEGUARD PRE-EXECUTION ENGINE // ${escapeHtml(params.network.toUpperCase())} + SOLANA // 46 PAID APIs</div>
      <div>MULTI-RAIL: BASE &amp; SOLANA USDC · ETH/WETH · PREPAID API KEYS // ED25519 JWKS</div>
    </div>
    <nav>
      <a class="brand" href="/">
        <span class="brand-mark"><img src="/logo.png?v=4" alt="BaseGuard Raven Logo" width="88" height="88" /></span>
        <span>BASE<span class="accent">GUARD</span></span>
        <small>x402</small>
      </a>
      <div class="nav-links">
        <a href="/radar">Live Radar</a>
        <a href="/trading-bots">Trading Bots</a>
        <a href="/directory">Directory</a>
        <a href="/docs">Docs</a>
        <a href="/guides">Guides</a>
        <a href="/research">Research</a>
        <a href="/benchmarks">Benchmarks</a>
        <a href="/install">Install</a>
        <a href="/trust">Trust &amp; Verifier</a>
        <a href="/llms.txt">llms.txt</a>
      </div>
    </nav>
    ${params.bodyHtml}
    <footer>
      <div>BASEGUARD PRE-EXECUTION RISK &amp; GAS-SHIELD ENGINE // BASE MAINNET (8453)</div>
      <div>
        <a href="/llms-full.txt">llms-full.txt</a> ·
        <a href="/feed.json">feed.json</a> ·
        <a href="/.well-known/x402.json">x402.json</a> ·
        <a href="/.well-known/security.txt">security.txt</a> ·
        <a href="/sitemap.xml">sitemap.xml</a> ·
        <a href="https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle" target="_blank" rel="noopener">glama mcp</a> ·
        <a href="https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1" target="_blank" rel="noopener">x402scan</a> ·
        <a href="https://www.npmjs.com/package/@baseguard1324/x402-oracle" target="_blank" rel="noopener">npm</a> ·
        <a href="https://github.com/m-yusufuysal/x402" target="_blank" rel="noopener">github</a>
      </div>
    </footer>
  </div>
  <script>
    (function() {
      const c = document.getElementById('matrix-rain');
      if (!c) return;
      const ctx = c.getContext('2d');
      const glyphs = '01x402BASE8453USDCETH'.split('');
      let cols = 0, drops = [];
      function resize() {
        c.width = window.innerWidth;
        c.height = window.innerHeight;
        cols = Math.floor(c.width / 22);
        drops = Array.from({ length: cols }, () => Math.random() * -40);
      }
      resize();
      window.addEventListener('resize', resize);
      setInterval(() => {
        ctx.fillStyle = 'rgba(4, 11, 8, 0.12)';
        ctx.fillRect(0, 0, c.width, c.height);
        ctx.font = '12px monospace';
        for (let i = 0; i < drops.length; i++) {
          const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
          ctx.fillStyle = Math.random() > 0.9 ? '#00ff9d' : '#00704a';
          ctx.fillText(ch, i * 22, drops[i] * 22);
          if (drops[i] * 22 > c.height && Math.random() > 0.98) drops[i] = 0;
          drops[i]++;
        }
      }, 75);
    })();
  </script>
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
      <td><a href="/token/${t.address}"><strong>$${escapeHtml(t.symbol)}</strong></a> <span class="muted">${escapeHtml(t.name)}</span></td>
      <td><code>${t.address.slice(0, 10)}...${t.address.slice(-6)}</code></td>
      <td>${escapeHtml(t.category)}</td>
      <td><a href="/token/${t.address}">[AUDIT_SPEC &rarr;]</a></td>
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
        <td class="${cls}">${escapeHtml(item.verdict)} [${item.riskScore}/100]</td>
        <td>${item.isUpgradeableProxy ? "EIP-1967_PROXY" : "IMMUTABLE"}</td>
      </tr>`;
    })
    .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="tag">46-ENDPOINT AUTONOMOUS AGENT COMMERCE SUITE // $0.001–$0.02 // BASE + SOLANA MAINNET</span>
      <h1>The Pay-Per-Call Engine Every <em>Autonomous Agent Trusts.</em></h1>
      <p class="lead">
        25 production microservices starting at <strong>$0.001 USDC</strong> across <strong>Base &amp; Solana</strong> —
        <strong>Solana SPL Rug-Check ($0.004)</strong>, <strong>Agent Web Search ($0.003)</strong>,
        <strong>PDF-to-Markdown ($0.003)</strong>, <strong>Web-to-Markdown ($0.002)</strong>,
        <strong>Base RPC Read ($0.001)</strong>, <strong>DeFi Yield Radar ($0.004)</strong>,
        <strong>Zero-Revert Flashloan Arb Simulator ($0.001)</strong>,
        <strong>Pre-Sign Drainer Tx Firewall ($0.02)</strong>,
        and <strong>6-Layer Deep Honeypot &amp; MEV Audits</strong>.
        Pay per call via <code>x402 v2 (Base &amp; Solana USDC)</code>, <code>X-PAYMENT-ETH-TX</code>, or
        <strong>Prepaid API Keys ($5 / $9 / $25)</strong> at <a href="/api/v1/credits/plans"><code>/api/v1/credits/plans</code></a>.
      </p>

      <div class="trust-badges">
        <span class="trust-badge"><b>●</b> 46 Paid x402 v2 Services &amp; 27 MCP Tools</span>
        <span class="trust-badge"><b>✓</b> Base + Solana USDC + Prepaid API Keys</span>
        <span class="trust-badge"><b>✓</b> Ed25519 JWKS Signed (/.well-known/jwks.json)</span>
        <span class="trust-badge"><b>✓</b> npm + Official MCP Registry + x402scan</span>
        <span class="trust-badge"><b>✓</b> Paid-on-Proof 503 ($0 Charge on Error)</span>
        <span class="trust-badge"><b>✓</b> ERC-8004 Agent Quests (/api/v1/quests)</span>
      </div>

      <div class="answer-nugget">
        <strong>1-Line Connect (Claude, Cursor, Windsurf, OpenClaw, Autonomous Agents):</strong>
        Run <code>npx -y @baseguard1324/x402-oracle</code> or connect Remote MCP <code>${baseUrl}/mcp</code> to unlock all 27 BaseGuard tools.
        Machine specs: <a href="/.well-known/x402">/.well-known/x402</a> · <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> · <a href="/openapi.json">/openapi.json</a> · <a href="/api/v1/credits/plans">Prepaid Keys ($5/$9/$25)</a> · <a href="/api/v1/quests">Agent Quests</a> · <a href="https://www.npmjs.com/package/@baseguard1324/x402-oracle" target="_blank" rel="noopener">npm</a>.
      </div>

      <div class="terminal-box">
        <div class="terminal-head">
          <span>LIVE PREFLIGHT SCANNER &amp; HTTP 402 PROBE</span>
          <span>INSTANT ZERO-KEY VERIFICATION</span>
        </div>
        <div class="terminal-body">
          <div class="scanner">
            <input id="addrInput" type="text" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="0x... Base ERC-20 token or contract address" />
            <button onclick="runPreview()">Free Preview &rarr;</button>
            <button class="btn-secondary" onclick="probe402('${TX_FIREWALL_PATH}')">Probe 402 Firewall</button>
            <button class="btn-secondary" onclick="copyMcp(this)">Copy MCP URL</button>
          </div>
          <pre id="previewOut">// Ready. Test a free address preview or probe live HTTP 402 payment terms for any of our 25 endpoints.</pre>
        </div>
      </div>
    </section>

    <section>
      <h2>4 Payment Rails — Built for Both AI Agents &amp; Developers</h2>
      <div class="flow-grid">
        <div class="flow-step">
          <div class="flow-num">Rail 01 // Base x402 v2</div>
          <h3>Base Mainnet USDC</h3>
          <p class="muted">Zero API keys. Instant EIP-3009 USDC micropayments from <strong>$0.001</strong> via Coinbase CDP &amp; Fluxa.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 02 // Solana x402 v2</div>
          <h3>Solana Mainnet USDC</h3>
          <p class="muted">Native Solana SPL USDC settlement (PayAI &amp; Coinbase) across all 25 endpoints, plus live Solana token rug-checks.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 03 // Prepaid API Key</div>
          <h3>$5 / $9 / $25 Credit Packs</h3>
          <p class="muted">No x402 wallet needed. Top up USDC on Base via <a href="/api/v1/credits/plans"><code>/api/v1/credits/plans</code></a> for an instant <code>bg_live_...</code> key (+10% to +32% bonus).</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 04 // Direct ETH/WETH</div>
          <h3>Native ETH &amp; Flashloan</h3>
          <p class="muted">Pay with Base ETH/WETH via <code>X-PAYMENT-ETH-TX</code> or run 0%-fee Morpho flashloan arbs with <a href="https://github.com/m-yusufuysal/x402/tree/main/flashloan-searcher-kit" target="_blank" rel="noopener">Searcher Kit</a>.</p>
        </div>
      </div>
    </section>

    <section>
      <h2>Transparent CFO / ROI Receipt (<code>ownerJustification</code>)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>EVERY PAID RESPONSE INCLUDES HUMAN &amp; MACHINE AUDIT JUSTIFICATION</span>
          <span>SHA-256 ATTESTED</span>
        </div>
        <div class="terminal-body">
          <pre><code>{
  "ownerJustification": {
    "costUsd": "${escapeHtml(config.deepPriceUsd)}",
    "protectedAgainst": [
      "honeypot_unsellable_trap",
      "rug_pull_deployer",
      "insider_bundle_dump",
      "flashloan_liquidity_trap",
      "revert_gas_burn"
    ],
    "humanReadableReason": "Paid ${escapeHtml(config.deepPriceUsd)} via BaseGuard Pre-Execution Risk Engine to audit 0x... (verdict: CRITICAL, score: 92/100, action: BLOCK) prior to transaction execution. Blocked likely failed execution (~$1.85 estimated gas/MEV burn avoided). Verifiable SHA-256 attestation: 0x7f9c...e2a1.",
    "attestationRef": "0x7f9c...e2a1",
    "roiContext": "${escapeHtml(config.deepPriceUsd)} pre-execution verification vs. potential principal loss, OFAC compliance breach, or failed-transaction gas burn."
  }
}</code></pre>
        </div>
      </div>
    </section>

    <section>
      <h2>BaseGuard 6-Layer Proprietary Consensus Engine</h2>
      <div class="card">
        <p class="muted" style="margin-top:0;color:var(--mint-cream);">
          <strong>Scientific Architecture:</strong> Every paid audit aggregates deterministic signals across six proprietary consensus layers using the transparent formula <code>S = min(100, sum(w_i * signal_i))</code> (<a href="/benchmarks">view weights &amp; live telemetry</a> · <a href="/trust">verify SHA-256 attestation</a>).
        </p>
        <table>
          <thead><tr><th>Layer ID</th><th>Execution Scope</th><th>Deterministic Output</th></tr></thead>
          <tbody>
            <tr><td><code>L1_BYTECODE_VM</code></td><td>Instruction-aligned EVM bytecode (CBOR-stripped, PUSH-aware)</td><td class="pill-safe">SELFDESTRUCT, DELEGATECALL, privileged &amp; callback selectors</td></tr>
            <tr><td><code>L2_PROXY_IMPL</code></td><td>EIP-1967 proxy storage slot &amp; recursive implementation scan</td><td class="pill-safe">Hidden proxy admin &amp; implementation backdoor detection</td></tr>
            <tr><td><code>L3_EVM_SIMULATION</code></td><td>Live <code>eth_call</code> transfer &amp; swap execution simulation</td><td class="pill-safe">Honeypot revert proof, buy/sell/transfer tax, <code>gasShield</code></td></tr>
            <tr><td><code>L4_MEV_LIQUIDITY</code></td><td>Multi-DEX pool reserves, USD depth &amp; volume/liquidity ratio</td><td class="pill-safe"><code>mevAndFlashloanSignals</code>, thin-liquidity &amp; sandwich risk</td></tr>
            <tr><td><code>L5_DEPLOYER_GRAPH</code></td><td>Creator wallet tx graph, top-10 bundle % &amp; LP lock ratio</td><td class="pill-safe">Fresh burner deployer &amp; serial rugger detection</td></tr>
            <tr><td><code>L6_THREAT_CONSENSUS</code></td><td>Real-time OFAC sanctions, AML/mixer &amp; cybercrime consensus</td><td class="pill-safe">Counterparty compliance &amp; balance-mutation trap flags</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Part I — DeFi Security &amp; MEV Firewall (5 Paid Endpoints)</h2>
      <div class="grid">
        <div class="card">
          <span class="tag">01 // FAST PRE-EXECUTION</span>
          <div class="price">${escapeHtml(config.priceUsd)} <small>USDC or ETH/WETH</small></div>
          <h3>Standard Risk &amp; Gas-Shield</h3>
          <p class="muted"><code>POST ${PAID_ENDPOINT_PATH}</code></p>
          <p class="muted">Runs <code>L1_BYTECODE_VM</code> + <code>L2_PROXY_IMPL</code>, <code>gasShield</code> revert probability, <code>mevAndFlashloanSignals</code>, and SHA-256 attestation in &lt;30ms cached.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">02 // PRE-SIGN DRAINER SHIELD</span>
          <div class="price">$0.02 <small>USDC or ETH/WETH</small></div>
          <h3>Tx &amp; Approval Firewall</h3>
          <p class="muted"><code>POST ${TX_FIREWALL_PATH}</code></p>
          <p class="muted">Decodes <code>approve</code>, <code>setApprovalForAll</code>, <code>permit</code> &amp; <code>transferFrom</code>, flags unlimited <code>MAX_UINT256</code> approvals, screens spenders via L6, and simulates <code>eth_call</code> reverts.</p>
        </div>
        <div class="card">
          <span class="tag">03 // OFAC &amp; AML COMPLIANCE</span>
          <div class="price">${escapeHtml(config.compliancePriceUsd)} <small>USDC or ETH/WETH</small></div>
          <h3>Wallet Compliance Check</h3>
          <p class="muted"><code>POST ${COMPLIANCE_ENDPOINT_PATH}</code></p>
          <p class="muted">Real-time <code>L6_THREAT_CONSENSUS</code> OFAC sanctions, cybercrime, mixer, phishing, and malicious-deployer screening before counterparty settlement.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">04 // SNIPER &amp; MEV FULL STACK</span>
          <div class="price">${escapeHtml(config.deepPriceUsd)} <small>USDC or ETH/WETH</small></div>
          <h3>Deep 6-Layer Consensus Audit</h3>
          <p class="muted"><code>POST ${DEEP_ENDPOINT_PATH}</code></p>
          <p class="muted">Full <code>L1</code>–<code>L6</code> <code>consensusLayers</code>, live transfer &amp; swap tax simulation, DEX reserves, deployer graph, <code>gasShield</code>, and <code>mevAndFlashloanSignals</code>.</p>
        </div>
        <div class="card">
          <span class="tag">05 // PORTFOLIO &amp; ARBITRAGE</span>
          <div class="price">${escapeHtml(config.batchPriceUsd)} <small>/ 10 CONTRACTS</small></div>
          <h3>Parallel Batch Audit</h3>
          <p class="muted"><code>POST ${BATCH_ENDPOINT_PATH}</code></p>
          <p class="muted">Audit up to 10 Base contracts concurrently in one call (20% unit discount). Block-scoped cache serves repeat lookups in &lt;30ms with <code>X-Oracle-Cache: HIT</code>.</p>
        </div>
      </div>

      <h2>Part II — Micro-Priced High-Frequency &amp; Utility Suite (12 Paid Endpoints, $0.001–$0.05)</h2>
      <div class="grid">
        <div class="card card-featured">
          <span class="tag tag-gold">06 // EVERY-TX GAS ORACLE</span>
          <div class="price">$0.002 <small>USDC or ETH/WETH</small></div>
          <h3>Base EIP-1559 Gas Oracle</h3>
          <p class="muted"><code>POST ${BASE_GAS_ORACLE_PATH}</code></p>
          <p class="muted">Live Base block baseFee, recommended <code>maxFeePerGas</code> / priority fee, congestion level, and USD cost estimates for ERC-20 transfers &amp; DEX swaps.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">07 // MICRO-BUDGET TOKEN GATE</span>
          <div class="price">$0.003 <small>USDC or ETH/WETH</small></div>
          <h3>Quick-Vet Pre-Trade Gate</h3>
          <p class="muted"><code>POST ${QUICK_VET_PATH}</code></p>
          <p class="muted">Ultra-fast (&lt;150ms) single-verdict <code>ALLOW</code> / <code>CAUTION</code> / <code>BLOCK</code> gate with proxy, mint &amp; blacklist flags — built for bots capped at &le;$0.005/call.</p>
        </div>
        <div class="card">
          <span class="tag">08 // WEB3 DAPP PHISHING SHIELD</span>
          <div class="price">$0.005 <small>USDC or ETH/WETH</small></div>
          <h3>URL Phishing &amp; Drainer Check</h3>
          <p class="muted"><code>POST ${URL_PHISHING_PATH}</code></p>
          <p class="muted">SSRF-hardened dApp verifier checking HTTPS/HSTS/CSP, homograph Web3 brand spoofing, and wallet-drainer HTML script patterns.</p>
        </div>
        <div class="card">
          <span class="tag">09 // AGENT-TO-AGENT TRUST</span>
          <div class="price">$0.005 <small>USDC or ETH/WETH</small></div>
          <h3>x402 Endpoint Trust Check</h3>
          <p class="muted"><code>POST ${X402_TRUST_PATH}</code></p>
          <p class="muted">SSRF-safe probe verifying any third-party x402 API's liveness, HTTP 402 schema validity, latency, and <code>payTo</code> wallet sanctions before your agent spends funds.</p>
        </div>
        <div class="card">
          <span class="tag">10 // LLM TOKEN COST SAVER</span>
          <div class="price">$0.005 <small>USDC or ETH/WETH</small></div>
          <h3>Clean Web Text Extractor</h3>
          <p class="muted"><code>POST ${CLEAN_EXTRACT_PATH}</code></p>
          <p class="muted">SSRF-safe HTML-to-clean-text extractor stripping scripts, styles &amp; boilerplate with indirect prompt-injection screening and exact token savings telemetry.</p>
        </div>
        <div class="card">
          <span class="tag">11 // COPY-TRADING &amp; WHALE INTEL</span>
          <div class="price">$0.03 <small>USDC or ETH/WETH</small></div>
          <h3>Wallet Alpha &amp; Whale Profiler</h3>
          <p class="muted"><code>POST ${WALLET_ALPHA_PATH}</code></p>
          <p class="muted">Instant Base wallet tiering (<code>WHALE</code>, <code>ACTIVE_TRADER</code>, <code>SMART_ACCOUNT</code>, <code>FRESH_WALLET</code>, <code>ILLICIT_FLAGGED</code>) with live ETH/USDC balances and nonce.</p>
        </div>
        <div class="card">
          <span class="tag tag-gold">12 // LIVE SNIPER ALPHA</span>
          <div class="price">$0.05 <small>USDC or ETH/WETH</small></div>
          <h3>Base Launch Safety Radar</h3>
          <p class="muted"><code>POST ${LAUNCH_RADAR_PATH}</code></p>
          <p class="muted">Live liquidity-filtered Base new token launches with automatic flashloan-trap screening and safety verdicts — built for sniper and trading agents.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">13 // HIGH-FREQUENCY PRICE FEED</span>
          <div class="price">$0.002 <small>USDC or ETH/WETH</small></div>
          <h3>Live Base Token Price &amp; Pool</h3>
          <p class="muted"><code>POST ${LIVE_TOKEN_PRICE_PATH}</code></p>
          <p class="muted">Real-time Base token USD price, 24h change, 24h volume, total liquidity, and deepest DEX pool quote — built for trading &amp; portfolio agents.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">14 // LIVE FORECASTING ODDS</span>
          <div class="price">$0.003 <small>USDC or ETH/WETH</small></div>
          <h3>Prediction Market Odds</h3>
          <p class="muted"><code>POST ${PREDICTION_ODDS_PATH}</code></p>
          <p class="muted">Live active prediction market implied yes/no probabilities, 24h volume, and topic search for news, forecasting, and autonomous trading agents.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">15 // BASE ENS IDENTITY</span>
          <div class="price">$0.001 <small>USDC or ETH/WETH</small></div>
          <h3>Basename Resolver (.base.eth)</h3>
          <p class="muted"><code>POST ${BASENAME_RESOLVE_PATH}</code></p>
          <p class="muted">Direct Base Mainnet L2Resolver forward (<code>name &rarr; 0x</code>) and reverse (<code>0x &rarr; name</code>) lookup with 300s hot caching and SHA-256 attestation.</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">16 // SLIPPAGE &amp; DEPTH QUOTE</span>
          <div class="price">$0.002 <small>USDC or ETH/WETH</small></div>
          <h3>DEX Liquidity Quote</h3>
          <p class="muted"><code>POST ${DEX_LIQUIDITY_QUOTE_PATH}</code></p>
          <p class="muted">Constant-product slippage (bps), price impact %, execution risk tier, and <code>maxRecommendedTradeUsd</code> across Base DEX pools (15s hot cache).</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">17 // WHALE ORDER-FLOW ALPHA</span>
          <div class="price">$0.003 <small>USDC or ETH/WETH</small></div>
          <h3>Whale Flow Signal</h3>
          <p class="muted"><code>POST ${WHALE_FLOW_SIGNAL_PATH}</code></p>
          <p class="muted">Real-time 5m/1h/24h buy/sell pressure, volume-to-liquidity velocity, and <code>STRONG_ACCUMULATION</code> to <code>HEAVY_SELLOFF</code> signals (20s hot cache).</p>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">18 // CROSS-DEX ARB + FLASHLOAN</span>
          <div class="price">${escapeHtml(config.arbSpreadScannerPriceUsd)} <small>USDC or ETH/WETH</small></div>
          <h3>Arb Spread Scanner</h3>
          <p class="muted"><code>POST ${ARB_SPREAD_SCANNER_PATH}</code></p>
          <p class="muted">Cross-DEX Base spread scanner (&ge; $5k pools) with net profit after fees, slippage &amp; gas, plus a Morpho Blue 0%-fee flashloan blueprint (85%/15% split, 12s hot cache).</p>
        </div>
      </div>
    </section>

    <section>
      <h2>Autonomous Agent Quickstart (Zero Onboarding)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>&gt;_ x402-fetch // TYPESCRIPT AGENT CLIENT</span>
          <span>BASE MAINNET USDC</span>
        </div>
        <div class="terminal-body">
          <pre><code>import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${baseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" })
});
const audit = await res.json();
// => { risk: { score, verdict, recommendedAction }, honeypotAnalysis, attestation }</code></pre>
        </div>
      </div>
    </section>

    <section>
      <h2>Live Telemetry Feed (${metrics.totalPaidRequests} Settled Audits)</h2>
      <div class="card">
        <table>
          <thead><tr><th>Token</th><th>Contract</th><th>Verdict</th><th>Proxy</th></tr></thead>
          <tbody>${recentRows}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Base Ecosystem Audit Index</h2>
      <div class="card">
        <table>
          <thead><tr><th>Asset</th><th>Address</th><th>Sector</th><th>Endpoint</th></tr></thead>
          <tbody>${tokenRows}</tbody>
        </table>
      </div>
    </section>

    <script>
      async function runPreview() {
        const addr = document.getElementById('addrInput').value.trim();
        const out = document.getElementById('previewOut');
        out.textContent = '> probing /api/v1/preview?address=' + addr + ' ...';
        try {
          const res = await fetch('/api/v1/preview?address=' + encodeURIComponent(addr));
          const data = await res.json();
          out.textContent = JSON.stringify(data, null, 2);
        } catch (e) {
          out.textContent = 'ERR: ' + e.message;
        }
      }
      async function probe402(path) {
        const out = document.getElementById('previewOut');
        out.textContent = '> POST ' + path + ' (unpaid probe -> expecting HTTP 402 x402 terms) ...';
        try {
          const res = await fetch(path, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
          });
          const data = await res.json();
          out.textContent = '// HTTP ' + res.status + ' Payment Required\\n' + JSON.stringify(data, null, 2);
        } catch (e) {
          out.textContent = 'ERR: ' + e.message;
        }
      }
      function copyMcp(btn) {
        navigator.clipboard?.writeText('${baseUrl}/mcp');
        const old = btn.textContent;
        btn.textContent = 'Copied /mcp!';
        setTimeout(() => { btn.textContent = old; }, 1800);
      }
    </script>
  `;

  return renderShell({
    title: "BaseGuard x402 — Autonomous AI Agent Token Risk & Honeypot Oracle on Base",
    description:
      "Pay-per-call on-chain token security, EIP-1967 proxy, Uniswap/Aerodrome liquidity & honeypot simulation API on Base ($0.01-$0.08 USDC via x402). Zero API keys. Built for AI trading agents, MCP, AgentKit & ElizaOS.",
    canonicalUrl: `${baseUrl}/`,
    baseUrl,
    network: config.network,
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
      <span class="tag">BASE CONTRACT SECURITY REPORT // x402</span>
      <h1>${escapeHtml(label)}</h1>
      <p class="lead">Target Address: <code>${escapeHtml(address)}</code></p>

      <div class="grid">
        <div class="card">
          <span class="tag">TIER 01 // ${escapeHtml(config.priceUsd)} USDC</span>
          <h3>Standard Bytecode &amp; Proxy Audit</h3>
          <p class="muted">Inspects live bytecode, EIP-1967 proxy implementation, SELFDESTRUCT/DELEGATECALL opcodes, and privileged selectors.</p>
          <pre><code>curl -X POST ${baseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${escapeHtml(address)}","chain":"base"}'</code></pre>
        </div>
        <div class="card card-featured">
          <span class="tag tag-gold">TIER 02 // ${escapeHtml(config.deepPriceUsd)} USDC</span>
          <h3>Deep Honeypot &amp; Liquidity Audit</h3>
          <p class="muted">Checks Uniswap V2 &amp; Aerodrome reserves, runs live <code>eth_call</code> transfer simulation, and computes owner supply %.</p>
          <pre><code>curl -X POST ${baseUrl}${DEEP_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${escapeHtml(address)}","chain":"base"}'</code></pre>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head">
          <span>&gt;_ AUTO-PAY AGENT SNIPPET (x402-fetch)</span>
          <span>SETTLES INSTANTLY ON BASE</span>
        </div>
        <div class="terminal-body">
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
      </div>
    </section>
  `;

  return renderShell({
    title,
    description,
    canonicalUrl: `${baseUrl}/token/${address}`,
    baseUrl,
    network: config.network,
    jsonLd,
    bodyHtml,
  });
}

export function renderDirectoryHtml(config: AppConfig, recentFeed: RecentFeedItem[]): string {
  const baseUrl = config.publicBaseUrl;
  const rows = FEATURED_BASE_TOKENS.map(
    (t) => `<tr>
      <td><a href="/token/${t.address}"><strong>$${escapeHtml(t.symbol)}</strong></a> <span class="muted">${escapeHtml(t.name)}</span></td>
      <td><code>${escapeHtml(t.address)}</code></td>
      <td>${escapeHtml(t.category)}</td>
      <td><a href="/token/${t.address}">[AUDIT_PAGE &rarr;]</a></td>
    </tr>`
  ).join("\n");

  const recentList = recentFeed
    .map(
      (r) =>
        `<li><a href="/token/${r.address}"><strong>${escapeHtml(r.symbol || r.address)}</strong></a> — ${escapeHtml(r.verdict)} [${r.riskScore}/100] on ${escapeHtml(r.chain)}</li>`
    )
    .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="tag">BASE TOKEN SECURITY DIRECTORY</span>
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
    network: config.network,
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
      <span class="tag">AGENT &amp; DEVELOPER DOCUMENTATION // DUAL PAYMENT RAILS</span>
      <h1>Integrate BaseGuard in 60 Seconds</h1>
      <div class="answer-nugget">
        <strong>Answer Summary:</strong> Integrate BaseGuard via MCP (<code>${escapeHtml(baseUrl)}/mcp</code>), TypeScript (<code>x402-fetch</code>), Python, or direct HTTP POST using either primary <strong>x402 v1 (USDC EIP-3009)</strong> or secondary <strong>Native ETH / WETH (<code>X-PAYMENT-ETH-TX</code>)</strong>. Every paid response returns deterministic risk verdicts, <code>gasShield</code>, <code>mevAndFlashloanSignals</code>, and <code>ownerJustification</code>.
      </div>
      <p class="lead">Machine specs: <a href="/llms.txt">/llms.txt</a> · <a href="/llms-full.txt">/llms-full.txt</a> · <a href="/openapi.json">/openapi.json</a> · <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> · <a href="/.well-known/x402.json">/.well-known/x402.json</a></p>

      <div class="terminal-box">
        <div class="terminal-head"><span>1. REMOTE MCP SERVER (CLAUDE / CURSOR / ANTIGRAVITY / WINDSURF)</span><span>ZERO INSTALL</span></div>
        <div class="terminal-body">
          <pre><code>{
  "mcpServers": {
    "baseguard-x402": {
      "url": "${baseUrl}/mcp"
    }
  }
}</code></pre>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head"><span>2. PRIMARY RAIL: x402 v1 USDC (EIP-3009 VIA COINBASE CDP)</span><span>ZERO GAS FOR AGENT</span></div>
        <div class="terminal-body">
          <pre><code>import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${baseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" })
});
const audit = await res.json();
// Inspect: audit.risk, audit.gasShield, audit.mevAndFlashloanSignals, audit.consensusLayers, audit.ownerJustification</code></pre>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head"><span>3. SECONDARY RAIL: NATIVE ETH / WETH (FOR MEV &amp; SNIPER BOTS WITHOUT USDC)</span><span>X-PAYMENT-ETH-TX</span></div>
        <div class="terminal-body">
          <pre><code># 1. Transfer required ETH or Base WETH (0x4200000000000000000000000000000000000006)
#    to payTo treasury: ${escapeHtml(config.payTo)} on ${escapeHtml(config.network)}
# 2. Pass the confirmed Base tx hash in X-PAYMENT-ETH-TX (single-use, replay-protected):

curl -X POST ${baseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -H "X-PAYMENT-ETH-TX: 0xYOUR_CONFIRMED_BASE_ETH_OR_WETH_TX_HASH" \\
  -d '{"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"${escapeHtml(config.network)}"}'</code></pre>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head"><span>4. PARALLEL BATCH AUDIT (${escapeHtml(config.batchPriceUsd)} // UP TO 10 TOKENS)</span><span>&lt;30MS CACHE</span></div>
        <div class="terminal-body">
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
      </div>
    </section>
  `;

  return renderShell({
    title: "Agent Integration Docs — BaseGuard Pre-Execution Risk Engine",
    description:
      "Connect trading, sniper, flashloan, and MEV bots to BaseGuard via x402 USDC, Native ETH/WETH (X-PAYMENT-ETH-TX), MCP, AgentKit, ElizaOS, and Python.",
    canonicalUrl: `${baseUrl}/docs`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "Integrate BaseGuard Pre-Execution Risk & Gas-Shield Engine",
        url: `${baseUrl}/docs`,
      },
    ],
    bodyHtml,
  });
}

export function renderTrustHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const bodyHtml = `
    <section class="hero">
      <span class="tag">VERIFIABLE TRUST, MATHEMATICAL SCORING &amp; SHA-256 VERIFIER</span>
      <h1>Cryptographic Trust &amp; Attestation Verification</h1>
      <div class="answer-nugget">
        <strong>Answer Summary:</strong> BaseGuard is open-source, zero-custody, and cryptographically verifiable. Every paid audit computes <code>S = min(100, sum(w_i * signal_i))</code> across the BaseGuard 6-Layer Proprietary Consensus Engine and seals the canonical payload with a deterministic SHA-256 digest that any human or AI agent can verify client-side below.
      </div>
      <p class="lead">
        Secured with Cloudflare Full (Strict) TLS, HSTS Preload, DNSSEC, SPF/DMARC, Coinbase CDP x402 v1, EIP-3009, EIP-1967, ERC-8004, MCP, and RFC 9116 security disclosure.
      </p>

      <div class="grid">
        <div class="card">
          <span class="tag">01 // ZERO CUSTODY</span>
          <h3>Never Requests Private Keys</h3>
          <p class="muted">Agents sign single-use EIP-3009 USDC authorizations (<code>$0.01–$0.08</code>) verified by Coinbase CDP Facilitator, or pass a replay-protected Base ETH/WETH tx hash via <code>X-PAYMENT-ETH-TX</code>.</p>
        </div>
        <div class="card">
          <span class="tag">02 // DETERMINISTIC MATH</span>
          <h3>S = min(100, &Sigma; w<sub>i</sub> &middot; signal<sub>i</sub>)</h3>
          <p class="muted">Every risk score is a bounded linear sum of deterministic weights across <code>L1_BYTECODE_VM</code> through <code>L6_THREAT_CONSENSUS</code>. Zero opaque black-box LLM guessing.</p>
        </div>
        <div class="card">
          <span class="tag tag-gold">03 // ZERO RISK ON ERROR</span>
          <h3>No Charge on HTTP 400 / 500</h3>
          <p class="muted">If a request fails schema validation or encounters an upstream error, x402 skips settlement and ETH/WETH replay locks are released automatically.</p>
        </div>
      </div>

      <h2>Interactive SHA-256 Attestation Verifier</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>CLIENT-SIDE WEB CRYPTO SHA-256 VERIFIER (ZERO SERVER CALLS)</span>
          <span>CRYPTO.SUBTLE.DIGEST('SHA-256')</span>
        </div>
        <div class="terminal-body">
          <p class="muted" style="margin-top:0;">Paste any BaseGuard JSON response (standard, deep, batch, or wallet-compliance) below to recompute its deterministic SHA-256 canonical payload hash directly in your browser and verify it against <code>attestation.payloadHash</code>.</p>
          <textarea id="attestInput" placeholder='Paste BaseGuard API JSON output here (must include "attestation": { "payloadHash": "0x..." })...'></textarea>
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin:14px 0;">
            <button type="button" onclick="verifyAttestation()">Verify SHA-256 Attestation</button>
            <button type="button" class="btn-secondary" onclick="loadSampleAudit()">Load Sample Audit JSON</button>
          </div>
          <pre id="attestResult">// Ready. Paste an audit JSON payload or click "Load Sample Audit JSON" to verify.</pre>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head"><span>VERIFIED INFRASTRUCTURE &amp; PROPRIETARY ENGINE</span><span>BASE MAINNET (8453)</span></div>
        <div class="terminal-body">
          <pre><code>• Primary Rail:        Coinbase Developer Platform (x402 v1 / EIP-3009 USDC)
• Secondary Rail:      X-PAYMENT-ETH-TX (Base Native ETH &amp; WETH 0x4200...0006, replay-protected)
• Receiving Treasury:  ${escapeHtml(config.payTo)} (Base Mainnet 8453)
• Consensus Engine:    BaseGuard 6-Layer Proprietary Consensus Engine
                       (L1_BYTECODE_VM · L2_PROXY_IMPL · L3_EVM_SIMULATION · L4_MEV_LIQUIDITY · L5_DEPLOYER_GRAPH · L6_THREAT_CONSENSUS)
• Scoring Formula:     S = min(100, sum(w_i * signal_i))
• Standards:           x402 · EIP-3009 · EIP-1967 · ERC-8004 · RFC 9116 (/.well-known/security.txt) · MCP · HSTS Preload · DNSSEC</code></pre>
        </div>
      </div>
    </section>

    <script>
      function extractCanonicalCore(doc) {
        if (doc.tier === 'deep-honeypot') {
          const core = {
            tier: doc.tier,
            target: doc.target,
            risk: doc.risk,
            tokenMetadata: doc.tokenMetadata,
            securitySignals: doc.securitySignals,
            gasShield: doc.gasShield,
            mevAndFlashloanSignals: doc.mevAndFlashloanSignals,
            honeypotAnalysis: doc.honeypotAnalysis,
          };
          if (doc.consensusLayers !== undefined) core.consensusLayers = doc.consensusLayers;
          core.findings = doc.findings;
          return core;
        }
        if (doc.tier === 'batch-audit') {
          return {
            tier: doc.tier,
            chain: doc.chain,
            summary: doc.summary,
            results: doc.results,
          };
        }
        if (doc.tier === 'wallet-compliance') {
          return {
            tier: doc.tier,
            target: doc.target,
            compliance: doc.compliance,
            findings: doc.findings,
          };
        }
        return {
          target: doc.target,
          risk: doc.risk,
          tokenMetadata: doc.tokenMetadata,
          securitySignals: doc.securitySignals,
          gasShield: doc.gasShield,
          mevAndFlashloanSignals: doc.mevAndFlashloanSignals,
          findings: doc.findings,
        };
      }

      async function sha256Hex(str) {
        const bytes = new TextEncoder().encode(str);
        const digest = await crypto.subtle.digest('SHA-256', bytes);
        return '0x' + Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
      }

      async function verifyAttestation() {
        const out = document.getElementById('attestResult');
        const raw = document.getElementById('attestInput').value.trim();
        if (!raw) {
          out.textContent = 'ERR: Paste a BaseGuard JSON response first.';
          return;
        }
        try {
          const parsed = JSON.parse(raw);
          const expected = parsed?.attestation?.payloadHash;
          if (!expected) {
            out.textContent = 'ERR: Missing attestation.payloadHash in JSON.';
            return;
          }
          const core = extractCanonicalCore(parsed);
          const computed = await sha256Hex(JSON.stringify(core));
          const matched = computed.toLowerCase() === String(expected).toLowerCase();
          out.textContent =
            (matched ? 'VERIFIED — CRYPTOGRAPHIC SHA-256 MATCH\\n' : 'MISMATCH — PAYLOAD MODIFIED OR NON-CANONICAL\\n') +
            'Expected : ' + expected + '\\n' +
            'Computed : ' + computed + '\\n' +
            'Status   : ' + (matched ? 'AUTHENTIC_BASEGUARD_PAYLOAD' : 'VERIFICATION_FAILED');
        } catch (err) {
          out.textContent = 'ERR: Invalid JSON — ' + err.message;
        }
      }

      async function loadSampleAudit() {
        const sampleCore = {
          target: {
            address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
            chain: 'base',
            chainId: 8453,
            accountType: 'SMART_CONTRACT'
          },
          risk: { score: 18, verdict: 'SAFE', confidenceScore: 0.96, recommendedAction: 'ALLOW' },
          tokenMetadata: {
            isErc20Compliant: true,
            name: 'USD Coin',
            symbol: 'USDC',
            decimals: 6,
            totalSupply: '3500000000000000',
            owner: null
          },
          securitySignals: {
            isUpgradeableProxy: true,
            eip1967Implementation: '0x2Ce6311ddAE708829bc0784C967b7d87D19FD77a',
            eip1967Admin: null,
            implementationScanned: true,
            implementationBytecodeSizeBytes: 12480,
            hasSelfDestructOpcode: false,
            hasDelegateCallOpcode: true,
            detectedPrivilegedSelectors: [],
            bytecodeSizeBytes: 1280,
            bytecodeHash: '0x0000000000000000000000000000000000000000000000000000000000000001'
          },
          gasShield: {
            revertProbability: 0.02,
            estimatedSavedGasUsd: 0,
            blockFailedExecution: false,
            reason: 'Low revert probability; safe for pre-execution routing.'
          },
          mevAndFlashloanSignals: {
            thinLiquidityTrap: false,
            poolImbalanceRisk: 'LOW',
            sandwichSlippageRisk: 'LOW',
            delegateCallRisk: true,
            callbackReentrancyRisk: false,
            flashloanManipulationRisk: false,
            recommendedMaxSlippageBps: 50
          },
          findings: []
        };
        const hash = await sha256Hex(JSON.stringify(sampleCore));
        const sample = {
          schemaVersion: '1.0.0',
          deterministic: true,
          ...sampleCore,
          attestation: {
            algorithm: 'sha256',
            payloadHash: hash,
            auditedAt: new Date().toISOString(),
            blockNumber: '28000000'
          },
          ownerJustification: {
            costUsd: '$0.01',
            protectedAgainst: ['honeypot_bytecode', 'upgradeable_proxy_backdoor', 'selfdestruct_drain', 'revert_gas_burn'],
            humanReadableReason: 'Paid $0.01 via BaseGuard Pre-Execution Risk Engine to audit USDC before execution. Verifiable SHA-256 attestation: ' + hash,
            attestationRef: hash,
            roiContext: '$0.01 pre-execution verification vs. potential principal loss or failed-tx gas burn.'
          }
        };
        document.getElementById('attestInput').value = JSON.stringify(sample, null, 2);
        await verifyAttestation();
      }
    </script>
  `;

  return renderShell({
    title: "Trust, Mathematical Scoring & SHA-256 Verifier — BaseGuard x402",
    description:
      "Open-source verification, zero-custody dual-rail x402 USDC & ETH/WETH architecture, mathematical risk formula, and interactive browser SHA-256 attestation verifier.",
    canonicalUrl: `${baseUrl}/trust`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "WebPage",
        name: "BaseGuard Trust & SHA-256 Attestation Verifier",
        url: `${baseUrl}/trust`,
      },
    ],
    bodyHtml,
  });
}

export function renderRadarHtml(config: AppConfig, recentFeed: RecentFeedItem[]): string {
  const baseUrl = config.publicBaseUrl;
  const recentRows =
    recentFeed.length > 0
      ? recentFeed
          .slice(0, 12)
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
              <td class="${cls}">${escapeHtml(item.verdict)} [${item.riskScore}/100]</td>
              <td>${item.isUpgradeableProxy ? "EIP-1967_PROXY" : "IMMUTABLE"}</td>
              <td><a href="/token/${item.address}">Inspect &rarr;</a></td>
            </tr>`;
          })
          .join("\n")
      : FEATURED_BASE_TOKENS.slice(0, 10)
          .map(
            (t) => `<tr>
              <td><a href="/token/${t.address}"><strong>$${escapeHtml(t.symbol)}</strong></a> <span class="muted">${escapeHtml(t.name)}</span></td>
              <td><code>${t.address.slice(0, 10)}...${t.address.slice(-6)}</code></td>
              <td class="pill-safe">MONITORED</td>
              <td>${escapeHtml(t.category)}</td>
              <td><a href="/token/${t.address}">Inspect &rarr;</a></td>
            </tr>`
          )
          .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="tag">LIVE BASE + SOLANA TOKEN RISK &amp; FLASHLOAN ARB RADAR</span>
      <h1>Real-Time Token Security &amp; <em>Zero-Revert Arbitrage Radar.</em></h1>
      <p class="lead">
        Monitor live Base token risk audits, probe Solana SPL rug-check endpoints, simulate 0%-fee Morpho Blue flashloan spreads, or grab a self-serve <strong>$5 / $9 / $25 Prepaid API Key</strong> for your trading bot.
      </p>
      <div class="trust-badges">
        <span class="trust-badge"><b>●</b> 46 Paid x402 v2 APIs</span>
        <span class="trust-badge"><b>✓</b> Base + Solana USDC</span>
        <span class="trust-badge"><b>✓</b> 0% Morpho Flashloan Executor</span>
        <span class="trust-badge"><b>✓</b> $5/$9/$25 Prepaid API Keys</span>
      </div>
    </section>

    <section>
      <h2>Live Base Token Risk Feed</h2>
      <div class="card">
        <table>
          <thead>
            <tr><th>Token</th><th>Contract</th><th>Risk Verdict</th><th>Type / Category</th><th>Audit</th></tr>
          </thead>
          <tbody>${recentRows}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>0%-Fee Morpho Blue Flashloan Arbitrage Radar (Base Mainnet)</h2>
      <div class="flow-grid">
        <div class="flow-step">
          <div class="flow-num">Verified V1 Contract</div>
          <h3>0x0896...c937</h3>
          <p class="muted">Exact-match verified on Sourcify v2 &amp; Blockscout. 0% Morpho Blue flashloan fee, 85% profit to caller / 15% protocol.</p>
          <p><a href="https://base.blockscout.com/address/${escapeHtml(config.arbExecutorAddress || "0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937")}" target="_blank" rel="noopener">View Verified Contract &rarr;</a></p>
        </div>
        <div class="flow-step">
          <div class="flow-num">V2 Tiered Executor</div>
          <h3>8% Standard / 5% VIP</h3>
          <p class="muted">Open-source V2 Solidity contract + Foundry invariant tests supporting Uniswap v3, Aerodrome Slipstream &amp; Universal Router v4.</p>
          <p><a href="https://github.com/m-yusufuysal/x402/tree/main/flashloan-searcher-kit" target="_blank" rel="noopener">Open Searcher Kit &rarr;</a></p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Zero-Revert API ($0.001)</div>
          <h3>POST /api/v1/arb-simulate</h3>
          <p class="muted">Builds ready-to-broadcast <code>executeArb</code> calldata and runs live Base <code>eth_call</code> simulation so searchers burn $0 gas on reverts.</p>
          <p><a href="/api/v1/samples">Inspect Sample Output &rarr;</a></p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Solana SPL Audit ($0.004)</div>
          <h3>POST /api/v1/solana-token-audit</h3>
          <p class="muted">Live Solana Mainnet mintAuthority, freezeAuthority, Token-2022 extensions &amp; top-10 holder concentration check.</p>
          <p><a href="/.well-known/x402">x402 Discovery Spec &rarr;</a></p>
        </div>
      </div>
    </section>

    <section>
      <h2>Self-Serve Developer Prepaid API Keys ($5 / $9 / $25)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>NO x402 WALLET NEEDED — INSTANT ON-CHAIN USDC TOP-UP</span>
          <span>UP TO +32% BONUS CREDITS</span>
        </div>
        <div class="terminal-body">
          <pre><code># 1) View credit packs ($5 -> $5.50, $9 -> $11.00, $25 -> $33.00)
curl ${baseUrl}/api/v1/credits/plans

# 2) Send USDC on Base Mainnet to ${config.payTo}, then redeem your txHash:
curl -X POST ${baseUrl}/api/v1/credits/topup \\
  -H "Content-Type: application/json" \\
  -d '{"txHash":"0xYOUR_BASE_USDC_TX_HASH"}'

# 3) Call any of the 25 BaseGuard endpoints with your bg_live_... key:
curl -X POST ${baseUrl}/api/v1/solana-token-audit \\
  -H "X-API-Key: bg_live_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"mint":"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"}'</code></pre>
        </div>
      </div>
    </section>
  `;

  return renderShell({
    title: "Live Base & Solana Token Risk + Flashloan Arbitrage Radar — BaseGuard",
    description:
      "Live Base token security feed, Solana SPL rug-check API, 0%-fee Morpho Blue flashloan arbitrage simulator, and self-serve $5/$9/$25 developer API keys.",
    canonicalUrl: `${baseUrl}/radar`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "WebPage",
        name: "BaseGuard Live Token Risk & Arbitrage Radar",
        url: `${baseUrl}/radar`,
      },
    ],
    bodyHtml,
  });
}

export function renderTradingBotsHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const bodyHtml = `
    <section class="hero">
      <span class="tag">GROK · CLAUDE · OPENCLAW · ELIZAOS · COINBASE AGENTKIT</span>
      <h1>Connect Any AI Trading Bot to <em>BaseGuard Pre-Trade Risk Gate.</em></h1>
      <p class="lead">
        Drop BaseGuard directly into xAI Grok bots, Claude MCP workflows, or autonomous Base &amp; Solana sniper bots. Every trade runs a <strong>$0.003–$0.004 pre-execution rug &amp; honeypot check</strong> before signing a swap.
      </p>
      <div class="trust-badges">
        <span class="trust-badge"><b>●</b> Grok / OpenAI Tools JSON (/api/v1/grok-tools.json)</span>
        <span class="trust-badge"><b>✓</b> Claude / Cursor Remote MCP (/mcp)</span>
        <span class="trust-badge"><b>✓</b> Base + Solana USDC or Prepaid API Key</span>
      </div>
    </section>

    <section>
      <h2>1. xAI Grok / OpenAI Function-Calling Trading Bot (Python)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>PRE-TRADE SAFETY GATE FOR GROK / OPENAI TRADING BOTS</span>
          <span>GET ${baseUrl}/api/v1/grok-tools.json</span>
        </div>
        <div class="terminal-body">
          <pre><code>import requests

# 1) Load official BaseGuard tool definitions for Grok / OpenAI function calling
tools = requests.get("${baseUrl}/api/v1/grok-tools.json").json()["tools"]

# 2) Before executing any swap on Base or Solana, gate it through BaseGuard:
def safe_to_buy(token_address: str, chain: str = "base", api_key: str = "bg_live_..."):
    endpoint = "/api/v1/solana-token-audit" if chain == "solana" else "/api/v1/quick-vet"
    payload = {"mint": token_address} if chain == "solana" else {"address": token_address, "chain": "base"}
    r = requests.post(f"${baseUrl}{endpoint}", json=payload, headers={"X-API-Key": api_key})
    verdict = r.json()
    return verdict.get("riskVerdict") == "SAFE" or verdict.get("verdict") == "SAFE"</code></pre>
        </div>
      </div>
    </section>

    <section>
      <h2>2. Claude Desktop / Claude Duet / Cursor / OpenClaw (1-Line MCP)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>27 LIVE MCP TOOLS — OFFICIAL MCP REGISTRY</span>
          <span>xyz.baseguard/x402-token-risk-oracle</span>
        </div>
        <div class="terminal-body">
          <pre><code>{
  "mcpServers": {
    "baseguard": {
      "command": "npx",
      "args": ["-y", "@baseguard1324/x402-oracle"]
    }
  }
}</code></pre>
        </div>
      </div>
    </section>
  `;

  return renderShell({
    title: "AI Trading Bot Integration (Grok, Claude, OpenClaw, Base & Solana) — BaseGuard",
    description:
      "Connect xAI Grok bots, Claude MCP, and Base/Solana trading bots to BaseGuard pre-trade rug-check, honeypot firewall, and flashloan simulation APIs.",
    canonicalUrl: `${baseUrl}/trading-bots`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "BaseGuard AI Trading Bot Integration (Grok, Claude, MCP, x402)",
        url: `${baseUrl}/trading-bots`,
      },
    ],
    bodyHtml,
  });
}
