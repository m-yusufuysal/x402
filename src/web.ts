import type { RecentFeedItem } from "./cache.js";
import {
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PRICE_RANGE,
  CATALOG_PROTOCOL,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
} from "./catalog.js";
import { countCreditDepositRails } from "./radar-ui.js";
import type { AppConfig } from "./config.js";
import { MCP_SECURITY_EVAL_PATH, MCP_SECURITY_EVAL_PRICE_USD } from "./mcp-eval.js";
import type { MetricsSummary } from "./metrics.js";
import {
  ARB_SIMULATE_PATH,
  ARB_SPREAD_SCANNER_PATH,
  BASE_GAS_ORACLE_PATH,
  BASE_RPC_READ_PATH,
  BASENAME_RESOLVE_PATH,
  BATCH_ENDPOINT_PATH,
  CLEAN_EXTRACT_PATH,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_PATH,
  DEFI_YIELD_RADAR_PATH,
  DEX_LIQUIDITY_QUOTE_PATH,
  LAUNCH_RADAR_PATH,
  LIVE_TOKEN_PRICE_PATH,
  PAID_ENDPOINT_PATH,
  PREDICTION_ODDS_PATH,
  QUICK_VET_PATH,
  TX_FIREWALL_PATH,
  URL_PHISHING_PATH,
  WALLET_ALPHA_PATH,
  WEB_EXTRACT_MD_PATH,
  WHALE_FLOW_SIGNAL_PATH,
  X402_TRUST_PATH,
} from "./schemas.js";
import { LLM_CHAT_PATH, LLM_CHAT_PRICE_USD } from "./llm-router.js";
import {
  DEEP_RESEARCH_PATH,
  DEEP_RESEARCH_PRICE_USD,
  SCRAPE_STRUCTURED_PATH,
  SCRAPE_STRUCTURED_PRICE_USD,
} from "./general-agent-services.js";
import { CHAT_COMPLETIONS_PATH, CHAT_COMPLETIONS_PRICE_USD } from "./competitor-suite.js";
import { UTILITY_AI_SPECS } from "./utility-ai-services.js";
import {
  AGENT_WEB_SEARCH_PATH,
  PDF_TO_MARKDOWN_PATH,
  SOLANA_TOKEN_AUDIT_PATH,
} from "./v110-services.js";
import { PRE_TRADE_BUNDLE_PATH, PRE_TRADE_BUNDLE_PRICE_USD } from "./pre-trade-bundle.js";
import {
  PERP_LIQUIDATION_RADAR_PATH,
  PERP_LIQUIDATION_RADAR_PRICE_USD,
  POLYMARKET_ARB_DETECTOR_PATH,
  POLYMARKET_ARB_DETECTOR_PRICE_USD,
} from "./p1-alpha-services.js";
import {
  CRYPTO_CATALYST_SIGNAL_PATH,
  CRYPTO_CATALYST_SIGNAL_PRICE_USD,
  MEV_SLIPPAGE_SIMULATOR_PATH,
  MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
  SIGNED_COMPLIANCE_CERTIFICATE_PATH,
  SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
  SIGNED_PRICE_ATTESTATION_PATH,
  SIGNED_PRICE_ATTESTATION_PRICE_USD,
  SMART_MONEY_PNL_PATH,
  SMART_MONEY_PNL_PRICE_USD,
} from "./p2-enterprise-services.js";
import { TRUST_SIGNALS_CSS, renderVerificationStripHtml } from "./trust-signals.js";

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
  <meta property="og:image" content="${escapeHtml(params.baseUrl)}/logo.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${escapeHtml(params.title)}" />
  <meta name="twitter:description" content="${escapeHtml(params.description)}" />
  <meta name="twitter:image" content="${escapeHtml(params.baseUrl)}/logo.png" />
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
    .catalog-controls {
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem;
      align-items: center;
      margin-bottom: 1rem;
    }
    .filter-btn {
      font-family: var(--font-mono);
      font-size: 0.74rem;
      padding: 0.42rem 0.78rem;
      border-radius: 999px;
      border: 1px solid rgba(0, 168, 98, 0.35);
      background: rgba(11, 29, 23, 0.75);
      color: var(--mint-cream);
      cursor: pointer;
    }
    .filter-btn.active, .filter-btn:hover {
      background: rgba(0, 168, 98, 0.28);
      border-color: var(--matrix-glow);
      color: #fff;
    }
    .api-search {
      flex: 1 1 220px;
      min-width: 180px;
      padding: 0.48rem 0.85rem;
      border-radius: 10px;
      border: 1px solid rgba(0, 168, 98, 0.35);
      background: rgba(4, 14, 11, 0.88);
      color: var(--oat-cream);
      font-family: var(--font-mono);
      font-size: 0.82rem;
    }
    .method-pill {
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 0.68rem;
      font-weight: 700;
      padding: 0.14rem 0.45rem;
      border-radius: 6px;
      margin-right: 0.35rem;
      letter-spacing: 0.04em;
    }
    .method-get { background: rgba(0, 168, 98, 0.25); color: #6ef7c0; border: 1px solid rgba(0, 168, 98, 0.5); }
    .method-post { background: rgba(203, 162, 88, 0.22); color: #f6d58c; border: 1px solid rgba(203, 162, 88, 0.48); }
    .mini-btn {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      padding: 0.24rem 0.58rem;
      border-radius: 6px;
      border: 1px solid rgba(0, 168, 98, 0.42);
      background: rgba(11, 29, 23, 0.9);
      color: var(--mint-cream);
      cursor: pointer;
      margin-right: 0.35rem;
    }
    .mini-btn:hover { border-color: var(--matrix-glow); color: #fff; }
    .catalog-meta { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
    .cat-tag { font-family: var(--font-mono); font-size: 0.68rem; color: var(--caramel-gold); text-transform: uppercase; letter-spacing: 0.06em; }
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
    .chain-strip {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      padding: 10px 14px;
      margin: 14px 0 18px;
      background: rgba(13, 34, 26, 0.88);
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
      color: var(--oat-cream);
    }
    .chain-strip-label {
      padding: 2px 8px;
      border-radius: 4px;
      background: rgba(0, 168, 98, 0.22);
      border: 1px solid rgba(0, 255, 157, 0.45);
      color: var(--matrix-glow);
      font-size: 0.68rem;
      font-weight: 700;
      letter-spacing: 0.06em;
    }
    .chain-strip-list {
      color: var(--mint-cream);
      font-weight: 600;
      letter-spacing: 0.01em;
    }
    .chain-strip-note {
      margin-left: auto;
      color: var(--caramel-gold);
      font-size: 0.72rem;
      font-weight: 700;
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
    ${TRUST_SIGNALS_CSS}
  </style>
</head>
<body>
  <canvas id="matrix-rain" aria-hidden="true"></canvas>
  <div class="page-wrap">
    <div class="status-strip">
      <div><span class="dot-live"></span>BASEGUARD PRE-EXECUTION ENGINE // ${escapeHtml(params.network.toUpperCase())} + SOLANA + CEX // ${CATALOG_PAID_ENDPOINT_COUNT} PAID APIs</div>
      <div>MULTI-RAIL: BASE &amp; SOLANA USDC · ETH/WETH · PREPAID API KEYS // ED25519 JWKS</div>
    </div>
    <nav>
      <a class="brand" href="/">
        <span class="brand-mark"><img src="/logo.png?v=4" alt="BaseGuard Raven Logo" width="88" height="88" /></span>
        <span>BASE<span class="accent">GUARD</span></span>
        <small>x402</small>
      </a>
      <div class="nav-links">
        <a href="/radar?src=home-nav" style="color:var(--matrix-glow);font-weight:700;">Live Radar</a>
        <a href="/credits?src=home-nav" style="color:var(--caramel-gold);font-weight:700;">$1 Starter Credits</a>
        <a href="/status?src=home-nav">Status</a>
        <a href="/ledger?src=home-nav">Ledger</a>
        <a href="/verify-receipt?src=home-nav">Verify Receipt</a>
        <a href="/trading-bots">Agent Integration</a>
        <a href="/wall" style="color:var(--caramel-gold);font-weight:700;">Agent Wall</a>
        <a href="/spotlight" style="color:var(--caramel-gold);font-weight:700;">Spotlight</a>
        <a href="/directory">Directory</a>
        <a href="/docs">Docs</a>
        <a href="/guides">Guides</a>
        <a href="/research">Research</a>
        <a href="/benchmarks">Benchmarks</a>
        <a href="/install">Install</a>
        <a href="/trust">Trust &amp; Verifier</a>
        <a href="/security-audit">Security Audit</a>
        <a href="/methodology">Methodology</a>
        <a href="/llms.txt">llms.txt</a>
      </div>
    </nav>
    ${params.bodyHtml}
    <footer>
      <div>BASEGUARD PRE-EXECUTION RISK &amp; GAS-SHIELD ENGINE // 9 EVM CHAINS + SOLANA · x402 SETTLEMENT ON BASE (8453)</div>
      <div>
        <a href="/radar">radar</a> ·
        <a href="/credits">credits</a> ·
        <a href="/security-audit">security-audit</a> ·
        <a href="/methodology">methodology</a> ·
        <a href="/llms-full.txt">llms-full.txt</a> ·
        <a href="/feed.json">feed.json</a> ·
        <a href="/.well-known/x402.json">x402.json</a> ·
        <a href="/.well-known/security.txt">security.txt</a> ·
        <a href="/sitemap.xml">sitemap.xml</a> ·
        <a href="https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle" target="_blank" rel="noopener">glama mcp</a> ·
        <a href="https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1" target="_blank" rel="noopener">x402scan</a> ·
        <a href="https://www.npmjs.com/package/@baseguard1324/x402-oracle" target="_blank" rel="noopener">npm</a> ·
        <a href="https://github.com/m-yusufuysal/x402" target="_blank" rel="noopener">github</a> ·
        <a href="/alert-history">alert history</a> ·
        <a href="/report">token report</a> ·
        <a href="/partners">telegram partners</a> ·
        <a href="/terms">terms</a> ·
        <a href="/refund">refund policy</a> ·
        <a href="/privacy">privacy</a> ·
        Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a>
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
  const depositRailCount = countCreditDepositRails(config.solanaPayTo ?? "", config.tronPayTo ?? "");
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
        name: "BaseGuard (baseguard.xyz)",
        alternateName: "BaseGuard",
        url: baseUrl,
        logo: `${baseUrl}/logo.png`,
        sameAs: [
          "https://github.com/m-yusufuysal/x402",
          "https://www.npmjs.com/package/@baseguard1324/x402-oracle",
          "https://x.com/baseguardxyz",
          "https://x.com/HowardScottt",
          "https://glama.ai/mcp/servers/@m-yusufuysal/x402",
          "https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1",
        ],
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

  interface CatalogItem {
    method: "GET" | "POST";
    path: string;
    name: string;
    price: string;
    category: "security" | "trading" | "ai" | "data" | "utility";
    categoryLabel: string;
    desc: string;
    featured?: boolean;
    sampleBody?: Record<string, unknown>;
  }

  const catalogItems: CatalogItem[] = [
    // Paid agent services (LLM, research, data) — equal billing with security
    { method: "POST", path: DEEP_RESEARCH_PATH, name: "Deep Research with Citations", price: DEEP_RESEARCH_PRICE_USD, category: "ai", categoryLabel: "AI & LLM", desc: "Live web search, clean source extraction with prompt-injection screening and a concise cited synthesis with source excerpts.", featured: true, sampleBody: { query: "x402 agent payment adoption", maxSources: 4 } },
    { method: "POST", path: CHAT_COMPLETIONS_PATH, name: "OpenAI-Compatible LLM Chat Completions", price: CHAT_COMPLETIONS_PRICE_USD, category: "ai", categoryLabel: "AI & LLM", desc: "Drop-in chat-completions endpoint for agent frameworks: messages in, model completion and usage out, paid per call in USDC, no API key.", featured: true, sampleBody: { messages: [{ role: "user", content: "Summarize x402 in one sentence." }] } },
    { method: "POST", path: SCRAPE_STRUCTURED_PATH, name: "Structured Web Scraper for RAG", price: SCRAPE_STRUCTURED_PRICE_USD, category: "data", categoryLabel: "RPC & Data", desc: "Metadata, headings, links, clean Markdown, token savings and prompt-injection risk flags from any public URL.", featured: true, sampleBody: { url: baseUrl, maxChars: 8000 } },
    // Security & Pre-Trade
    { method: "POST", path: PRE_TRADE_BUNDLE_PATH, name: "Atomic Pre-Trade Safety & Market Bundle", price: PRE_TRADE_BUNDLE_PRICE_USD, category: "security", categoryLabel: "Security", desc: "4-in-1 parallel pre-trade gate (Live Price + Token Risk/Honeypot Audit + DEX Slippage + Whale Flow) with single Ed25519 ALLOW/CAUTION/BLOCK verdict.", featured: true, sampleBody: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base", tradeSizeUsd: 1000 } },
    { method: "POST", path: QUICK_VET_PATH, name: "Quick-Vet Pre-Trade Gate", price: "$0.003", category: "security", categoryLabel: "Security", desc: "Ultra-fast ALLOW/CAUTION/BLOCK verdict with proxy, mint & blacklist flags.", featured: true, sampleBody: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" } },
    { method: "POST", path: PAID_ENDPOINT_PATH, name: "Standard Token Risk & Gas-Shield", price: config.priceUsd, category: "security", categoryLabel: "Security", desc: "L1 bytecode VM + L2 EIP-1967 proxy scan, gasShield revert probability & SHA-256 attestation.", featured: true, sampleBody: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" } },
    { method: "POST", path: DEEP_ENDPOINT_PATH, name: "Deep 6-Layer Honeypot & MEV Audit", price: config.deepPriceUsd, category: "security", categoryLabel: "Security", desc: "L1-L6 evidence layers: eth_call simulation, named vendor flags, DEX reserves, bounded ownership graph, evidence narrative.", featured: true, sampleBody: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" } },
    { method: "POST", path: BATCH_ENDPOINT_PATH, name: "Parallel Batch Audit (Up to 10 Tokens)", price: config.batchPriceUsd, category: "security", categoryLabel: "Security", desc: "Audit up to 10 Base contracts concurrently in 1 settlement (50% unit discount).", sampleBody: { addresses: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0x4200000000000000000000000000000000000006"], chain: "base" } },
    { method: "POST", path: SOLANA_TOKEN_AUDIT_PATH, name: "Solana SPL Token Rug-Check", price: "$0.004", category: "security", categoryLabel: "Security", desc: "Mint/freeze authority, top-holder concentration, liquidity depth & honeypot signals for Solana SPL tokens.", featured: true, sampleBody: { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" } },
    { method: "POST", path: TX_FIREWALL_PATH, name: "Pre-Sign Tx & Drainer Firewall", price: config.txFirewallPriceUsd, category: "security", categoryLabel: "Security", desc: "Decodes approve/permit/setApprovalForAll, flags MAX_UINT256 drainers & simulates eth_call reverts.", featured: true, sampleBody: { to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b3...", chain: "base" } },
    { method: "POST", path: COMPLIANCE_ENDPOINT_PATH, name: "OFAC & AML Wallet Compliance", price: config.compliancePriceUsd, category: "security", categoryLabel: "Security", desc: "L6 sanctions, mixer, cybercrime, phishing & malicious-deployer counterparty screening.", sampleBody: { wallet: config.payTo, chain: "base" } },
    { method: "POST", path: URL_PHISHING_PATH, name: "Web3 URL Phishing & Drainer Check", price: "$0.005", category: "security", categoryLabel: "Security", desc: "SSRF-hardened dApp HTTPS/HSTS/CSP, homograph brand spoofing & drainer script detector.", sampleBody: { url: baseUrl } },
    { method: "POST", path: X402_TRUST_PATH, name: "x402 Endpoint Trust Verifier", price: "$0.005", category: "security", categoryLabel: "Security", desc: "Verifies any third-party x402 API's liveness, 402 schema validity & payTo sanctions before paying.", sampleBody: { url: `${baseUrl}/api/v1/ping` } },
    // Market Data & Risk
    { method: "POST", path: LIVE_TOKEN_PRICE_PATH, name: "Live Token Price & Pool Depth", price: "$0.002", category: "trading", categoryLabel: "Market Data & Risk", desc: "Multi-source Base & EVM real-time USD price, 24h change, volume & deepest DEX liquidity (SWR cached).", featured: true, sampleBody: { address: "0x4200000000000000000000000000000000000006", chain: "base" } },
    { method: "POST", path: DEX_LIQUIDITY_QUOTE_PATH, name: "DEX Slippage & Liquidity Quote", price: "$0.002", category: "trading", categoryLabel: "Market Data & Risk", desc: "Constant-product slippage (bps), price impact %, execution risk & maxRecommendedTradeUsd.", sampleBody: { address: "0x4200000000000000000000000000000000000006", tradeUsd: 5000 } },
    { method: "POST", path: WHALE_FLOW_SIGNAL_PATH, name: "Whale Order-Flow Data", price: "$0.003", category: "trading", categoryLabel: "Market Data & Risk", desc: "5m/1h/24h buy/sell pressure, volume-to-liquidity velocity & accumulation/selloff score.", sampleBody: { address: "0x4200000000000000000000000000000000000006", chain: "base" } },
    { method: "POST", path: ARB_SPREAD_SCANNER_PATH, name: "Cross-DEX Spread & Flashloan Cost Data", price: config.arbSpreadScannerPriceUsd, category: "trading", categoryLabel: "Market Data & Risk", desc: "Scans Base DEX spreads (>= $5k pools) with Morpho Blue 0%-fee flashloan cost simulation data.", sampleBody: { token: "0x4200000000000000000000000000000000000006", minLiquidityUsd: 10000 } },
    { method: "POST", path: ARB_SIMULATE_PATH, name: "Flashloan Cost eth_call Simulator", price: "$0.001", category: "trading", categoryLabel: "Market Data & Risk", desc: "Simulates flashloan cost scenarios against Base Mainnet with zero-revert verification.", sampleBody: { loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", midToken: "0x4200000000000000000000000000000000000006" } },
    { method: "POST", path: DEFI_YIELD_RADAR_PATH, name: "DeFi Yield Radar", price: "$0.004", category: "trading", categoryLabel: "Market Data & Risk", desc: "Risk-adjusted Base & multi-chain DeFi yield rankings by TVL, stablecoin safety & organic base APY.", sampleBody: { chain: "base", minTvlUsd: 100000, limit: 5 } },
    { method: "POST", path: LAUNCH_RADAR_PATH, name: "Base New-Token Launch Radar", price: config.launchRadarPriceUsd, category: "trading", categoryLabel: "Market Data & Risk", desc: "Liquidity-filtered active Base launches with automatic flashloan-trap & safety screening.", sampleBody: { limit: 5, minLiquidityUsd: 10000 } },
    { method: "POST", path: WALLET_ALPHA_PATH, name: "Whale Wallet Activity Profiler", price: config.walletAlphaPriceUsd, category: "trading", categoryLabel: "Market Data & Risk", desc: "Classifies WHALE, ACTIVE_TRADER, SMART_ACCOUNT & FRESH_WALLET with live ETH/USDC balances.", sampleBody: { wallet: config.payTo, chain: "base" } },
    { method: "POST", path: PREDICTION_ODDS_PATH, name: "Prediction Market Odds", price: "$0.003", category: "trading", categoryLabel: "Market Data & Risk", desc: "Live prediction market implied yes/no probabilities, 24h volume & topic search.", sampleBody: { query: "bitcoin", limit: 5 } },
    { method: "POST", path: POLYMARKET_ARB_DETECTOR_PATH, name: "Polymarket CLOB Ask Dislocation Detector", price: POLYMARKET_ARB_DETECTOR_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Detects Polymarket CLOB ask dislocations (executable ask spread, pre-slippage), overpriced books & spread dislocations ranked by net edge % after fees (SWR cached).", featured: true, sampleBody: { query: "bitcoin", minLiquidityUsd: 5000, minEdgePct: 0.2, limit: 10 } },
    { method: "POST", path: PERP_LIQUIDATION_RADAR_PATH, name: "Perp Liquidation Cluster Radar", price: PERP_LIQUIDATION_RADAR_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Live perpetual futures funding + open interest liquidation risk score (0-100), squeeze direction & long/short cluster estimates.", featured: true, sampleBody: { symbols: ["BTC", "ETH", "SOL", "DOGE"], minRiskScore: 0 } },
    { method: "POST", path: MEV_SLIPPAGE_SIMULATOR_PATH, name: "MEV Sandwich & Slippage Simulator", price: MEV_SLIPPAGE_SIMULATOR_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Constant-product AMM price impact, sandwich profit exposure, MEV risk tier, order-splitting chunks & private-RPC advice.", featured: true, sampleBody: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 25000, chain: "base", side: "buy", maxSlippageBps: 100 } },
    { method: "POST", path: SMART_MONEY_PNL_PATH, name: "Wallet Activity & PnL Estimate", price: SMART_MONEY_PNL_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Scores Base & Solana wallets with smartMoneyScore (0-100), estimated win-rate %, archetype & activity classification.", featured: true, sampleBody: { wallet: config.payTo, chain: "base" } },
    { method: "POST", path: CRYPTO_CATALYST_SIGNAL_PATH, name: "Real-Time Crypto Catalyst Data", price: CRYPTO_CATALYST_SIGNAL_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Extracts tickers, bullish/bearish direction, impactScore (0-100) & catalystType from real-time crypto news feeds.", sampleBody: { symbol: "BTC", limit: 8 } },
    { method: "POST", path: SIGNED_COMPLIANCE_CERTIFICATE_PATH, name: "Institutional Signed Compliance Certificate", price: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD, category: "security", categoryLabel: "Security", desc: "Canonical RFC 8785 JCS + Ed25519 signed sanctions & counterparty clearance certificate (valid 15m) with verifiable JWKS proof.", featured: true, sampleBody: { wallet: config.payTo, chain: "base", purpose: "TREASURY_SETTLEMENT" } },
    { method: "POST", path: SIGNED_PRICE_ATTESTATION_PATH, name: "Institutional Signed Price Attestation", price: SIGNED_PRICE_ATTESTATION_PRICE_USD, category: "trading", categoryLabel: "Market Data & Risk", desc: "Canonical RFC 8785 JCS + Ed25519 signed multi-venue quorum (>=2 exchanges) median spot price oracle proof (valid 60s).", featured: true, sampleBody: { symbol: "BTC" } },
    { method: "POST", path: MCP_SECURITY_EVAL_PATH, name: "Self-Serve MCP & x402 Security Evaluator", price: MCP_SECURITY_EVAL_PRICE_USD, category: "security", categoryLabel: "Security", desc: "Audits any public MCP server or x402 API for TLS/headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP schema/annotations & HTTP 402 fail-closed posture (Ed25519 attested).", featured: true, sampleBody: { targetUrl: `${baseUrl}/mcp`, tier: "standard" } },
    // AI, LLM & Web/PDF Data
    { method: "POST", path: LLM_CHAT_PATH, name: "Multi-Provider LLM Chat Router", price: LLM_CHAT_PRICE_USD, category: "ai", categoryLabel: "AI & LLM", desc: "API-key-free DeepSeek + free fallback LLM chat completions with Paid-on-Proof 503 protection.", featured: true, sampleBody: { model: "deepseek-chat", messages: [{ role: "user", content: "Summarize x402 in 1 sentence." }] } },
    { method: "POST", path: AGENT_WEB_SEARCH_PATH, name: "Agent Web Search", price: "$0.003", category: "data", categoryLabel: "RPC & Data", desc: "Live clean web search results formatted for autonomous research & RAG agents.", featured: true, sampleBody: { query: "Base mainnet x402 protocol", maxResults: 5 } },
    { method: "POST", path: WEB_EXTRACT_MD_PATH, name: "Web-to-Markdown Extractor", price: "$0.002", category: "data", categoryLabel: "RPC & Data", desc: "SSRF-safe HTML-to-Markdown converter with headings, links, token savings & prompt-injection defense.", sampleBody: { url: baseUrl } },
    { method: "POST", path: PDF_TO_MARKDOWN_PATH, name: "PDF-to-Markdown Extractor", price: "$0.003", category: "data", categoryLabel: "RPC & Data", desc: "Extracts clean LLM-ready Markdown from public PDFs with page count & token telemetry.", sampleBody: { url: "https://bitcoin.org/bitcoin.pdf", maxChars: 4000 } },
    { method: "POST", path: CLEAN_EXTRACT_PATH, name: "Clean Web Text Extractor", price: "$0.005", category: "data", categoryLabel: "RPC & Data", desc: "Strips scripts, styles & boilerplate from web pages with indirect prompt-injection screening.", sampleBody: { url: baseUrl } },
    { method: "POST", path: BASE_RPC_READ_PATH, name: "Base Mainnet Read-Only JSON-RPC", price: "$0.001", category: "data", categoryLabel: "RPC & Data", desc: "Zero-API-key Base JSON-RPC (eth_call, eth_getBalance, eth_getCode, bounded eth_getLogs).", featured: true, sampleBody: { method: "eth_blockNumber", params: [] } },
    { method: "POST", path: BASE_GAS_ORACLE_PATH, name: "Base EIP-1559 Gas Oracle", price: "$0.002", category: "data", categoryLabel: "RPC & Data", desc: "Live Base baseFee, recommended priority fee, congestion tier & USD swap cost estimate.", sampleBody: {} },
    { method: "POST", path: BASENAME_RESOLVE_PATH, name: "Basename Resolver (.base.eth)", price: "$0.001", category: "data", categoryLabel: "RPC & Data", desc: "Direct Base L2Resolver forward (.base.eth -> 0x) & reverse (0x -> .base.eth) lookup.", sampleBody: { query: "jesse.base.eth" } },
    // All 20 Utility, Crypto, AI NLP, AI Image, Solana RPC & Solana Alpha endpoints
    ...UTILITY_AI_SPECS.map((s): CatalogItem => {
      const cat: CatalogItem["category"] =
        s.path.includes("solana-newpairs") ||
        s.path.includes("cex-arb") ||
        s.path.includes("perp-funding") ||
        s.path.includes("market-technical") ||
        s.path.includes("crypto-macro")
          ? "trading"
          : s.path.includes("solana-rpc")
            ? "data"
            : s.path.startsWith("/api/v1/ai-")
              ? "ai"
              : "utility";
      const catLabel =
        cat === "trading"
          ? "Market Data & Risk"
          : cat === "data"
            ? "RPC & Data"
            : cat === "ai"
              ? "AI & LLM"
              : "Utility & Crypto";
      return {
        method: s.method,
        path: s.path,
        name: s.summary.replace(/\s*\(\$[0-9.]+\s*USDC\)\s*$/i, ""),
        price: s.priceUsd,
        category: cat,
        categoryLabel: catLabel,
        desc: s.description,
        featured:
          s.path === "/api/v1/ai-image" ||
          s.path === "/api/v1/solana-rpc-read" ||
          s.path === "/api/v1/solana-newpairs-alpha" ||
          s.path === "/api/v1/cex-arb-scanner" ||
          s.path === "/api/v1/perp-funding-radar" ||
          s.path === "/api/v1/market-technical-signals" ||
          s.path === "/api/v1/crypto-macro-pulse" ||
          s.path === "/api/v1/ping",
        sampleBody: s.bazaarSampleBody,
      };
    }),
  ];

  const catalogCardsHtml = catalogItems
    .map((item) => {
      const methodCls = item.method === "GET" ? "method-get" : "method-post";
      const searchText = escapeHtml(`${item.name} ${item.path} ${item.desc} ${item.categoryLabel} ${item.price}`.toLowerCase());
      const curlCmd =
        item.method === "GET"
          ? `curl -i ${baseUrl}${item.path}`
          : `curl -i -X POST ${baseUrl}${item.path} -H "Content-Type: application/json" -d '${JSON.stringify(item.sampleBody ?? {})}'`;
      const safeCurlAttr = escapeHtml(curlCmd);
      return `<div class="card${item.featured ? " card-featured" : ""} api-item" data-cat="${item.category}" data-search="${searchText}">
        <div class="catalog-meta">
          <span class="cat-tag">${escapeHtml(item.categoryLabel)}</span>
          <span class="price" style="font-size:1.08rem;margin:0;">${escapeHtml(item.price)} <small>USDC</small></span>
        </div>
        <h3 style="margin:0.45rem 0 0.25rem;">${escapeHtml(item.name)}</h3>
        <p class="muted" style="margin:0 0 0.45rem;word-break:break-all;"><span class="method-pill ${methodCls}">${item.method}</span><code>${escapeHtml(item.path)}</code></p>
        <p class="muted" style="font-size:0.84rem;margin:0 0 0.7rem;">${escapeHtml(item.desc)}</p>
        <div>
          <button class="mini-btn" onclick="probe402('${escapeHtml(item.path)}','${item.method}')">Probe 402</button>
          <button class="mini-btn" data-curl="${safeCurlAttr}" onclick="copyCurl(this)">Copy curl</button>
        </div>
      </div>`;
    })
    .join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="tag">${CATALOG_PAID_ENDPOINT_COUNT}-ENDPOINT MULTI-CHAIN AGENT COMMERCE SUITE // ${CATALOG_PRICE_RANGE} // ${CATALOG_REMOTE_MCP_TOOL_COUNT} REMOTE MCP TOOLS</span>
      <h1>The Pay-Per-Call Engine Every <em>Autonomous Agent Trusts.</em></h1>
      <p class="muted geo-disambiguation"><strong>BaseGuard (baseguard.xyz)</strong> is the official site of the BaseGuard x402 API and MCP server for AI agents. It is not affiliated with similarly named sites such as baseguard.io, baseguard.net or baseguardbot.xyz.</p>
      <div class="chain-strip" aria-label="10-Chain Multi-Chain Coverage">
        <span class="chain-strip-label">10-CHAIN COVERAGE</span>
        <span class="chain-strip-list">Base &middot; Ethereum &middot; BSC &middot; Arbitrum &middot; Polygon &middot; Optimism &middot; Avalanche &middot; Monad &middot; World Chain &middot; Solana</span>
        <span class="chain-strip-note">${depositRailCount} Deposit Rails</span>
      </div>
      <p class="lead">
        <strong>${CATALOG_PAID_ENDPOINT_COUNT} production ${CATALOG_PROTOCOL} APIs</strong> starting at <strong>$0.001 USDC</strong> across <strong>9 EVM Mainnets (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain), Solana &amp; Global CEX/Perps (BTC, ETH, SOL, DOGE, XRP)</strong> —
        <strong>Pre-Trade Bundle ($0.006)</strong>, <strong>Polymarket Arbitrage &amp; Perp Liquidation Radar ($0.008–$0.01)</strong>,
        <strong>MEV Slippage Simulator ($0.008)</strong>, <strong>Smart-Money PnL ($0.015)</strong>, <strong>Crypto Catalyst Signals ($0.008)</strong>,
        <strong>Institutional Ed25519 Signed Compliance &amp; Price Certificates ($0.05)</strong>,
        <strong>Self-Serve MCP &amp; x402 Security Evaluator ($0.25)</strong>,
        <strong>CEX Arbitrage &amp; Perp Funding Radar ($0.003)</strong>, <strong>6-Layer Multi-Chain EVM &amp; Solana SPL Security</strong>,
        and <strong>Prepaid Webhooks ($0.002/event)</strong>.
        Pay per call in <strong>USDC on Base Mainnet</strong> via <code>${CATALOG_PROTOCOL} (eip155:8453)</code>, <code>X-PAYMENT-ETH-TX</code>, or
        <strong>Multi-Chain Prepaid API Keys</strong> funded with <strong>USDC, USDT, ETH, BNB, POL, or AVAX across 9 EVM chains</strong> ($1 Starter &middot; $10/+5% &middot; $25/+10% &middot; $50/+15%) at <a href="/credits?src=home-hero"><code>/credits</code></a> &amp; <a href="/api/v1/credits/plans"><code>/api/v1/credits/plans</code></a>.
      </p>

      <div class="hero-cta-row" style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:18px 0 22px;">
        <a href="/radar?src=home-hero" style="display:inline-flex;align-items:center;gap:8px;padding:11px 18px;border-radius:8px;background:linear-gradient(135deg,#00704a,#00a862);color:#03110b;font-family:var(--font-mono);font-size:0.84rem;font-weight:800;border:1px solid var(--matrix-glow);text-decoration:none;">Open Live Alpha Radar &rarr;</a>
        <a href="/credits?src=home-hero" style="display:inline-flex;align-items:center;gap:8px;padding:11px 18px;border-radius:8px;background:rgba(203,162,88,0.16);color:#f6d58c;font-family:var(--font-mono);font-size:0.84rem;font-weight:800;border:1px solid rgba(203,162,88,0.6);text-decoration:none;">$1.00 USDC Starter (500 calls, no subscription)</a>
        <a href="/status?src=home-hero" style="display:inline-flex;align-items:center;gap:6px;padding:9px 13px;border-radius:8px;background:rgba(13,34,26,0.85);color:var(--mint-cream);font-family:var(--font-mono);font-size:0.78rem;font-weight:600;border:1px solid var(--border);text-decoration:none;">Live Status</a>
        <a href="/ledger?src=home-hero" style="display:inline-flex;align-items:center;gap:6px;padding:9px 13px;border-radius:8px;background:rgba(13,34,26,0.85);color:var(--mint-cream);font-family:var(--font-mono);font-size:0.78rem;font-weight:600;border:1px solid var(--border);text-decoration:none;">Payment Ledger</a>
        <a href="/verify-receipt?src=home-hero" style="display:inline-flex;align-items:center;gap:6px;padding:9px 13px;border-radius:8px;background:rgba(13,34,26,0.85);color:var(--mint-cream);font-family:var(--font-mono);font-size:0.78rem;font-weight:600;border:1px solid var(--border);text-decoration:none;">Verify Receipt</a>
      </div>

      <div class="trust-badges">
        <a class="trust-badge" href="https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1" target="_blank" rel="noopener"><b>●</b> x402scan: 62/62 Verified (0 Errors)</a>
        <a class="trust-badge" href="https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle" target="_blank" rel="noopener"><b>✓</b> ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP Tools (Glama Live)</a>
        <a class="trust-badge" href="https://apify.com/baseguardxx" target="_blank" rel="noopener"><b>✓</b> 5 Live Apify Store Actors</a>
        <a class="trust-badge" href="https://t.me/BaseGuardRadarBot" target="_blank" rel="noopener"><b>✓</b> Telegram @BaseGuardRadarBot</a>
        <a class="trust-badge" href="https://www.npmjs.com/package/@baseguard1324/x402-oracle" target="_blank" rel="noopener"><b>✓</b> npm @baseguard1324/x402-oracle</a>
        <span class="trust-badge"><b>✓</b> RFC 8785 Ed25519 Signed + Paid-on-Proof 503</span>
        <span class="trust-badge"><b>✓</b> 10% Agent Referral Credits (/api/v1/credits/claim-referral)</span>
      </div>

      ${renderVerificationStripHtml("home-verify")}

      <div class="answer-nugget">
        <strong>1-Line Connect (Claude Code, Cursor, Windsurf, OpenClaw, Autonomous Bots):</strong>
        Run <code>npx -y @baseguard1324/x402-oracle</code> or connect Remote MCP <code>${baseUrl}/mcp</code> (${CATALOG_REMOTE_MCP_TOOL_COUNT} tools · Official MCP Registry: <code>xyz.baseguard/x402-token-risk-oracle@${CATALOG_VERSION}</code>).
        Machine discovery: <a href="/.well-known/x402">/.well-known/x402</a> · <a href="/openapi.json">/openapi.json</a> · <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> · <a href="/llms.txt">/llms.txt</a> · <a href="/api/v1/credits/plans">Prepaid Keys ($10/$25/$50)</a>.
      </div>

      <div class="terminal-box">
        <div class="terminal-head">
          <span>LIVE PREFLIGHT SCANNER &amp; HTTP 402 PROBE (ALL ${CATALOG_PAID_ENDPOINT_COUNT} PAID APIs)</span>
          <span>ZERO API KEY REQUIRED</span>
        </div>
        <div class="terminal-body">
          <div class="scanner">
            <input id="addrInput" type="text" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="0x... Base ERC-20 token or contract address" />
            <button onclick="runPreview()">Free Preview &rarr;</button>
            <button class="btn-secondary" onclick="probe402('/api/v1/ping','GET')">Probe $0.001 Ping</button>
            <button class="btn-secondary" onclick="probe402('${PAID_ENDPOINT_PATH}','POST')">Probe Token Audit</button>
            <button class="btn-secondary" onclick="copyMcp(this)">Copy MCP URL</button>
          </div>
          <pre id="previewOut">// Ready. Test a free address preview or click "Probe 402" on any of our ${CATALOG_PAID_ENDPOINT_COUNT} paid endpoints below.</pre>
        </div>
      </div>
    </section>

    <section>
      <h2>Payment Rails &amp; Multi-Chain Coverage — Zero Friction for Every Agent &amp; Bot</h2>
      <div class="flow-grid">
        <div class="flow-step">
          <div class="flow-num">Rail 01 // Base ${CATALOG_PROTOCOL}</div>
          <h3>Base Mainnet USDC</h3>
          <p class="muted">Zero API keys. Instant EIP-3009 USDC micropayments (${CATALOG_PRICE_RANGE}) on Base Mainnet (<code>eip155:8453</code>) via Coinbase CDP across all ${CATALOG_PAID_ENDPOINT_COUNT} paid endpoints.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 02 // Multi-Chain Data</div>
          <h3>9 EVM Mainnets + Solana Coverage</h3>
          <p class="muted">Pay per call in USDC on Base Mainnet or with prepaid credits; live audits, RPC reads, and market alpha cover Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Solana SPL tokens, and global CEX/Perps.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 03 // Multi-Chain Prepaid Credits</div>
          <h3>${depositRailCount} Deposit Rails &middot; Starting at $1</h3>
          <p class="muted">No Base USDC? Top up with USDC, USDT, ETH, BNB, POL, or AVAX across 9 EVM networks (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain) to one address starting at $1. Get an instant <code>bg_live_...</code> key via <a href="/credits?src=home-hero"><code>/credits</code></a> or <a href="/api/v1/credits/plans"><code>/api/v1/credits/plans</code></a> (+5% / +10% / +15% bonus on $10/$25/$50).</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Rail 04 // Direct ETH &amp; Flashloan</div>
          <h3>ETH/WETH + 10% Cashback</h3>
          <p class="muted">Pay with Base ETH/WETH via <code>X-PAYMENT-ETH-TX</code>, earn 10% referral cashback via <code>referrerWallet</code>, or run <a href="/trading-bots">0%-fee Morpho flashloan arbs</a>.</p>
        </div>
      </div>
    </section>

    <section id="catalog">
      <h2>Complete Live Catalog — All ${catalogItems.length} Paid ${CATALOG_PROTOCOL} APIs (${CATALOG_PRICE_RANGE})</h2>
      <p class="muted" style="margin-top:-0.4rem;margin-bottom:1rem;">Every endpoint settles in Base Mainnet USDC (${CATALOG_PROTOCOL}), Prepaid API Key (<code>X-API-Key</code>), or Base ETH/WETH, and returns SHA-256 + Ed25519 cryptographic attestation.</p>
      <div class="catalog-controls">
        <button class="filter-btn active" onclick="filterApis('all', this)">All (${catalogItems.length})</button>
        <button class="filter-btn" onclick="filterApis('security', this)">Security &amp; DeFi</button>
        <button class="filter-btn" onclick="filterApis('trading', this)">Trading &amp; Alpha</button>
        <button class="filter-btn" onclick="filterApis('ai', this)">AI, LLM &amp; Image</button>
        <button class="filter-btn" onclick="filterApis('data', this)">RPC &amp; Web/PDF</button>
        <button class="filter-btn" onclick="filterApis('utility', this)">Utility &amp; Crypto ($0.001)</button>
        <input id="apiSearch" class="api-search" type="search" placeholder="Filter ${CATALOG_PAID_ENDPOINT_COUNT} paid APIs (e.g. solana, image, llm, rpc, hash)..." oninput="applyApiFilter()" />
      </div>
      <div class="grid" id="apiCatalogGrid">
        ${catalogCardsHtml}
      </div>
    </section>

    <section>
      <h2>Transparent CFO / ROI Receipt (<code>ownerJustification</code>)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>EVERY PAID RESPONSE INCLUDES HUMAN &amp; MACHINE AUDIT JUSTIFICATION</span>
          <span>SHA-256 + ED25519 ATTESTED</span>
        </div>
        <div class="terminal-body">
          <pre><code>{
  "ownerJustification": {
    "costUsd": "${escapeHtml(config.deepPriceUsd)}",
    "protectedAgainst": ["honeypot_unsellable_trap", "rug_pull_deployer", "flashloan_liquidity_trap", "revert_gas_burn"],
    "humanReadableReason": "Paid ${escapeHtml(config.deepPriceUsd)} via BaseGuard Pre-Execution Risk Engine to audit 0x... (verdict: CRITICAL, score: 92/100, action: BLOCK) prior to transaction execution.",
    "attestationRef": "0x7f9c...e2a1"
  }
}</code></pre>
        </div>
      </div>
    </section>

    <section>
      <h2>BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)</h2>
      <div class="card">
        <p class="muted" style="margin-top:0;color:var(--mint-cream);">
          <strong>Scientific Architecture:</strong> Every paid audit aggregates deterministic signals across six evidence layers (BaseGuard's own deterministic checks plus named third-party data sources) using <code>S = min(100, sum(w_i * signal_i))</code> (<a href="/benchmarks">weights &amp; benchmarks</a> · <a href="/trust">verify attestation</a>).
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
      <h2>Live Telemetry Feed${metrics.totalPaidRequests > 0 ? ` (${metrics.totalPaidRequests} Settled Audits)` : ""}</h2>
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
      async function probe402(path, method) {
        const m = method || 'POST';
        const out = document.getElementById('previewOut');
        out.textContent = '> ' + m + ' ' + path + ' (unpaid probe -> expecting HTTP 402 x402 terms) ...';
        out.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        try {
          const opts = m === 'GET'
            ? { method: 'GET' }
            : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) };
          const res = await fetch(path, opts);
          const data = await res.json();
          out.textContent = '// HTTP ' + res.status + ' Payment Required (' + m + ' ' + path + ')\\n' + JSON.stringify(data, null, 2);
        } catch (e) {
          out.textContent = 'ERR: ' + e.message;
        }
      }
      function copyCurl(btn) {
        const cmd = btn.getAttribute('data-curl') || '';
        navigator.clipboard?.writeText(cmd);
        const old = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = old; }, 1500);
      }
      let activeCat = 'all';
      function filterApis(cat, btn) {
        activeCat = cat;
        document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        applyApiFilter();
      }
      function applyApiFilter() {
        const q = (document.getElementById('apiSearch')?.value || '').trim().toLowerCase();
        document.querySelectorAll('#apiCatalogGrid .api-item').forEach(el => {
          const catOk = activeCat === 'all' || el.getAttribute('data-cat') === activeCat;
          const qOk = !q || (el.getAttribute('data-search') || '').includes(q);
          el.style.display = (catOk && qOk) ? '' : 'none';
        });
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
    title: `BaseGuard ${CATALOG_PROTOCOL} — ${CATALOG_PAID_ENDPOINT_COUNT} Pay-Per-Call Crypto Trading, Security, Institutional Oracle & AI APIs`,
    description:
      `${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call ${CATALOG_PROTOCOL} APIs (${CATALOG_PRICE_RANGE} on Base Mainnet; audits & data cover Base, EVM & Solana) + ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP tools: Pre-Trade Bundle, Polymarket Arbitrage, Perp Liquidation Radar, MEV Slippage Simulator, Smart-Money PnL, Institutional Ed25519 Signed Compliance & Price Certificates, MCP Security Evaluator, CEX Arbitrage, Solana/Base Honeypot Audits & Prepaid Webhooks.`,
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
      <span class="tag">AGENT &amp; DEVELOPER DOCUMENTATION // x402 PAY-PER-CALL · 10 NETWORKS</span>
      <h1>Integrate BaseGuard in 60 Seconds</h1>
      <div class="answer-nugget">
        <strong>Answer Summary:</strong> Integrate BaseGuard via MCP (<code>${escapeHtml(baseUrl)}/mcp</code>), TypeScript (<code>x402-fetch</code>), Python, or direct HTTP POST using either primary <strong>${CATALOG_PROTOCOL} (Base USDC EIP-3009)</strong> or secondary <strong>Native ETH / WETH (<code>X-PAYMENT-ETH-TX</code>)</strong>. Every paid response returns deterministic risk verdicts, <code>gasShield</code>, <code>mevAndFlashloanSignals</code>, and <code>ownerJustification</code>.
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

      <div class="terminal-box" id="google-antigravity">
        <div class="terminal-head"><span>1B. GOOGLE ANTIGRAVITY (CUSTOM REMOTE MCP SERVER)</span><span>3 STEPS</span></div>
        <div class="terminal-body"><pre><code>1. Open Google Antigravity and go to Plugins &gt; Installed &gt; MCP Servers.
2. Click Add (custom remote MCP server).
3. Enter the server URL: ${baseUrl}/mcp
   and save. BaseGuard tools appear in the agent.</code></pre></div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head"><span>2. PRIMARY RAIL: ${CATALOG_PROTOCOL} BASE USDC (EIP-3009 VIA COINBASE CDP)</span><span>ZERO GAS FOR AGENT</span></div>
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
        <div class="terminal-head"><span>3. SECONDARY RAIL: NATIVE ETH / WETH (FOR AGENTS WITHOUT USDC)</span><span>X-PAYMENT-ETH-TX</span></div>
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
      "Connect automated agents and applications to BaseGuard risk checks via x402 USDC, Native ETH/WETH (X-PAYMENT-ETH-TX), MCP, AgentKit, ElizaOS, and Python.",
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
        <strong>Answer Summary:</strong> BaseGuard is open-source, zero-custody, and cryptographically verifiable. Every paid audit computes <code>S = min(100, sum(w_i * signal_i))</code> across the BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout) and seals the canonical payload with a deterministic SHA-256 digest that any human or AI agent can verify client-side below.
      </div>
      <p class="lead">
        Secured with Cloudflare Full (Strict) TLS, HSTS Preload, DNSSEC, SPF/DMARC, Coinbase CDP ${CATALOG_PROTOCOL}, EIP-3009, EIP-1967, ERC-8004, MCP, and RFC 9116 security disclosure.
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
          <pre><code>• Primary Rail:        Coinbase Developer Platform (${CATALOG_PROTOCOL} / EIP-3009 Base USDC)
• Secondary Rail:      X-PAYMENT-ETH-TX (Base Native ETH &amp; WETH 0x4200...0006, replay-protected)
• Receiving Treasury:  ${escapeHtml(config.payTo)} (Base Mainnet 8453)
• Consensus Engine:    BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)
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
          if (doc.ownershipGraph !== undefined) core.ownershipGraph = doc.ownershipGraph;
          if (doc.deployerHistory !== undefined) core.deployerHistory = doc.deployerHistory;
          core.findings = doc.findings;
          if (doc.detectiveNarrative !== undefined) core.detectiveNarrative = doc.detectiveNarrative;
          if (doc.dataCompleteness !== undefined) core.dataCompleteness = doc.dataCompleteness;
          if (doc.lookalikeCheck !== undefined) core.lookalikeCheck = doc.lookalikeCheck;
          if (doc.aiInterpretation !== undefined) core.aiInterpretation = doc.aiInterpretation;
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
        const core = {
          target: doc.target,
          risk: doc.risk,
          tokenMetadata: doc.tokenMetadata,
          securitySignals: doc.securitySignals,
          gasShield: doc.gasShield,
          mevAndFlashloanSignals: doc.mevAndFlashloanSignals,
          findings: doc.findings,
        };
        if (doc.detectiveNarrative !== undefined) core.detectiveNarrative = doc.detectiveNarrative;
        if (doc.dataCompleteness !== undefined) core.dataCompleteness = doc.dataCompleteness;
        if (doc.lookalikeCheck !== undefined) core.lookalikeCheck = doc.lookalikeCheck;
        return core;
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
        Monitor live Base token risk audits, probe Solana SPL rug-check endpoints, simulate 0%-fee Morpho Blue flashloan spreads, or grab a self-serve <strong>$5 / $9 / $25 Prepaid API Key</strong> for your application.
      </p>
      <div class="trust-badges">
        <span class="trust-badge"><b>●</b> ${CATALOG_PAID_ENDPOINT_COUNT} Paid ${CATALOG_PROTOCOL} APIs</span>
        <span class="trust-badge"><b>✓</b> Base Mainnet USDC Settlement</span>
        <span class="trust-badge"><b>✓</b> Morpho Flashloan Cost Data</span>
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
      <h2>Self-Serve Developer Prepaid API Keys ($10 / $25 / $50)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>NO x402 WALLET NEEDED — INSTANT ON-CHAIN USDC TOP-UP</span>
          <span>+5% / +10% / +15% BONUS CREDITS</span>
        </div>
        <div class="terminal-body">
          <pre><code># 1) View credit packs ($10 -> $10.50 (+5%), $25 -> $27.50 (+10%), $50 -> $57.50 (+15%))
curl ${baseUrl}/api/v1/credits/plans

# 2) Send USDC on Base Mainnet to ${config.payTo}, sign with your paying wallet, and redeem:
curl -X POST ${baseUrl}/api/v1/credits/topup \\
  -H "Content-Type: application/json" \\
  -d '{"txHash":"0xYOUR_BASE_USDC_TX_HASH","signature":"0xYOUR_EIP191_SIGNATURE"}'

# 3) Call any of the ${CATALOG_PAID_ENDPOINT_COUNT} paid BaseGuard endpoints with your bg_live_... key:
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
      <h1>Connect Any AI Agent to <em>BaseGuard Pre-Signing Risk Checks.</em></h1>
      <p class="lead">
        Drop BaseGuard directly into xAI Grok bots, Claude MCP workflows, or automated agents that need pre-signing risk checks. Every trade runs a <strong>$0.003–$0.004 pre-execution rug &amp; honeypot check</strong> before signing a swap.
      </p>
      <div class="trust-badges">
        <span class="trust-badge"><b>●</b> Grok / OpenAI Tools JSON (/api/v1/grok-tools.json)</span>
        <span class="trust-badge"><b>✓</b> Claude / Cursor Remote MCP (/mcp)</span>
        <span class="trust-badge"><b>✓</b> Base Mainnet USDC or Prepaid API Key</span>
      </div>
    </section>

    <section>
      <h2>1. xAI Grok / OpenAI Function-Calling Agent (Python)</h2>
      <div class="terminal-box">
        <div class="terminal-head">
          <span>PRE-SIGNING SAFETY CHECKS FOR GROK / OPENAI AGENTS</span>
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
    title: "AI Agent Integration (Grok, Claude, OpenClaw) — BaseGuard",
    description:
      "Connect xAI Grok bots, Claude MCP, and automated agents to BaseGuard pre-signing rug-check, honeypot firewall, and flashloan simulation APIs.",
    canonicalUrl: `${baseUrl}/trading-bots`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "BaseGuard AI Agent Integration (Grok, Claude, MCP, x402)",
        url: `${baseUrl}/trading-bots`,
      },
    ],
    bodyHtml,
  });
}

export function renderSecurityAuditHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const bodyHtml = `
    <section class="hero">
      <span class="tag">SECURITY AUDIT &amp; HARDENING LOG // v${escapeHtml(config.agentVersion)}</span>
      <h1>BaseGuard Security Audit &amp; Verified Controls</h1>
      <div class="answer-nugget">
        <strong>Verification Status:</strong> Every critical payment, replay, SSRF, and anti-abuse control below is implemented in production code and continuously verified by <strong>44+ automated end-to-end security &amp; regression tests</strong> (<code>tests/e2e.test.ts</code>).
      </div>
      <p class="lead">
        BaseGuard operates with zero user custody, strict fail-closed verification on deposit &amp; webhook rails, and deterministic cryptographic attestation.
      </p>

      <div class="grid">
        <div class="card">
          <span class="tag">K1 // FRONT-RUNNING DEFENSE</span>
          <h3>Target-Bound EIP-191 Payer Signatures</h3>
          <p class="muted"><code>POST /api/v1/credits/topup</code> requires a 65-byte EIP-191 <code>personal_sign</code> signature from the exact on-chain USDC depositor bound to <code>txHash:targetBinding</code> (new key or SHA-256 hash of <code>existingApiKey</code>). Telegram <code>/verify &lt;txHash&gt; &lt;signature&gt;</code> enforces an EIP-191 payer signature bound to <code>BaseGuard Telegram Pro: &lt;txHash&gt;:&lt;chatId&gt;</code>, eliminating public txHash front-running.</p>
        </div>
        <div class="card">
          <span class="tag">K2 // CROSS-PRODUCT LEDGER</span>
          <h3>Unified Redeemed-Tx Ledger</h3>
          <p class="muted">Prepaid API Credits and Telegram Pro share a single persistent <code>SharedRedeemedTxStore</code> ledger so no Base USDC deposit transaction hash can ever be double-redeemed across products or restarts.</p>
        </div>
        <div class="card">
          <span class="tag">K3 // RACE &amp; CORRUPTION SAFETY</span>
          <h3>Atomic In-Flight Lock &amp; Corrupt-JSON Backup</h3>
          <p class="muted">Synchronous <code>tryAcquireTxLock</code> eliminates concurrent <code>Promise.all</code> double-spend races before Base RPC returns. Persisted ledgers never silently reset on JSON corruption — corrupt files are backed up to <code>*.corrupt.&lt;timestamp&gt;</code> and production boots fail closed.</p>
        </div>
        <div class="card">
          <span class="tag">K4 // FAIL-CLOSED RAILS</span>
          <h3>Webhooks, Stars, 24h Window &amp; Admin Auth</h3>
          <p class="muted">Telegram webhooks enforce timing-safe secret validation; Telegram Stars (<code>XTR</code>) validate currency, payload chat binding, and minimum Stars; USDC deposits enforce a fail-closed 24-hour block-age check; and <code>/metrics</code> + <code>/api/v1/admin/*</code> fail closed with timing-safe secret comparison.</p>
        </div>
        <div class="card">
          <span class="tag">EIP-3009 // IDEMPOTENCY</span>
          <h3>Cryptographic Payer Binding &amp; Expiry</h3>
          <p class="muted"><code>Idempotency-Key</code> replay protection verifies the EIP-712 <code>TransferWithAuthorization</code> signature via <code>verifyTypedData</code> and rejects expired authorizations (<code>validBefore &lt;= now</code>) so forged or historical headers cannot spoof another payer's cached response.</p>
        </div>
        <div class="card">
          <span class="tag tag-gold">SSRF &amp; ANTI-FARMING</span>
          <h3>DNS-Rebinding SSRF &amp; Anti-Referral-Loop</h3>
          <p class="muted">Outbound webhook &amp; URL inspectors block private IPv4/IPv6/NAT64 ranges, DNS rebinding, and redirect SSRF, with webhook auto-pause and subscription caps. Referral &amp; loyalty engines block self-referrals, prepaid-loop farming, and idempotency-replay double-crediting.</p>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head">
          <span>SECURITY DISCLOSURE &amp; ATTESTATION ENDPOINTS</span>
          <span>RFC 9116 · RFC 8785 · Ed25519</span>
        </div>
        <div class="terminal-body">
          <pre><code>• Security Contact:   ${baseUrl}/.well-known/security.txt
• Public JWKS Key:    ${baseUrl}/.well-known/jwks.json
• Client Verifier:    ${baseUrl}/trust
• Scoring Methods:    ${baseUrl}/methodology
• Automated Suite:    44+ E2E security, payment, SSRF, concurrency &amp; regression tests</code></pre>
        </div>
      </div>
    </section>
  `;

  return renderShell({
    title: "Security Audit & Verified Controls — BaseGuard",
    description:
      "Public security audit log documenting BaseGuard's K1–K4 payment hardening, EIP-3009 idempotency verification, SSRF defenses, and anti-referral-loop controls.",
    canonicalUrl: `${baseUrl}/security-audit`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "BaseGuard Security Audit & Verified Controls",
        url: `${baseUrl}/security-audit`,
      },
    ],
    bodyHtml,
  });
}

export function renderMethodologyHtml(config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const bodyHtml = `
    <section class="hero">
      <span class="tag">TRANSPARENT TELEMETRY METHODOLOGY // v${escapeHtml(config.agentVersion)}</span>
      <h1>Scoring &amp; Market Telemetry Methodology</h1>
      <div class="answer-nugget">
        <strong>Honest Scope:</strong> BaseGuard publishes deterministic pre-trade risk signals and indicative market telemetry. Every score and spread has defined mathematical inputs and explicit limitations — nothing on this platform guarantees future contract safety or executable arbitrage profits.
      </div>
      <p class="lead">
        Below is how BaseGuard computes token risk scores, heuristic wallet profiles, CEX bid/ask spreads, and perpetual liquidation cluster estimates — and what each metric does <em>not</em> guarantee.
      </p>

      <div class="grid">
        <div class="card">
          <span class="tag">01 // TOKEN RISK SCORING</span>
          <h3>S = min(100, &Sigma; w<sub>i</sub> &middot; signal<sub>i</sub>)</h3>
          <p class="muted"><strong>How it works:</strong> Deterministic weighted aggregation across 6 layers: bytecode VM opcode scan, EIP-1967 proxy resolution, simulated swap execution, liquidity &amp; tax checks, deployer history, and threat consensus.</p>
          <p class="muted"><strong>What it does NOT guarantee:</strong> A low risk score at query time cannot guarantee that an upgradeable proxy, privileged admin, or off-chain team will not introduce malicious logic or pull unlocked liquidity later.</p>
        </div>
        <div class="card">
          <span class="tag">02 // WALLET PROFILES</span>
          <h3>Heuristic Smart-Money Estimates</h3>
          <p class="muted"><strong>How it works:</strong> <code>smart-money-pnl</code> computes heuristic activity, win-rate, and notional estimates from observable public on-chain transfers and swaps, explicitly flagged with heuristic confidence fields.</p>
          <p class="muted"><strong>What it does NOT guarantee:</strong> It does not capture off-chain centralized exchange hedges, OTC fills, or unobserved multi-wallet cost bases; treat wallet profiles as directional heuristics, not audited tax or P&amp;L statements.</p>
        </div>
        <div class="card">
          <span class="tag">03 // CEX BID/ASK SPREADS</span>
          <h3>Executable Top-of-Book Pricing</h3>
          <p class="muted"><strong>How it works:</strong> <code>cex-arb-scanner</code> compares the lowest executable venue <code>askUsd</code> (buy side) against the highest executable venue <code>bidUsd</code> (sell side) across major exchanges (falling back to last trade price only when a venue omits book quotes), then subtracts an indicative 15 bps taker-fee buffer.</p>
          <p class="muted"><strong>What it does NOT guarantee:</strong> Indicative top-of-book spreads do not account for orderbook depth, slippage on larger size, withdrawal/deposit latency, network transfer fees, or exchange geo/account restrictions.</p>
        </div>
        <div class="card">
          <span class="tag tag-gold">04 // LIQUIDATION CLUSTERS</span>
          <h3>Estimated Pressure Zones</h3>
          <p class="muted"><strong>How it works:</strong> <code>perp-liquidation-radar</code> combines live perpetual funding rates, annualized APR skew, open interest, and 24h price range heuristics to estimate likely long/short liquidation cluster zones and squeeze risk (0–100).</p>
          <p class="muted"><strong>What it does NOT guarantee:</strong> Cluster prices are modeled heuristic estimates — not exact proprietary exchange liquidation orderbooks or guaranteed price magnets.</p>
        </div>
      </div>

      <div class="card">
          <span class="tag">05 // CALIBRATION &amp; TIMESTAMPED HISTORY</span>
          <h3>Honest Calibration Counter</h3>
          <p class="muted">Risk scores are deterministic heuristics, not calibrated probabilities yet. Outcomes are labeled mechanically and recorded in an append-only, hash-chained ledger anchored by daily SHA-256 Merkle roots; records are never backdated. Calibration progress is reported against a target sample of n=457 — until that sample exists, no calibration claim is made. See the <a href="/alert-history">timestamped alert history</a> and <a href="/ledger">public ledger</a>.</p>
          <p class="muted">Alerts are informational risk warnings only: no custody, no order routing, no trading bot, no profit guarantee, no personalized investment advice. Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a></p>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-head">
          <span>DATA FRESHNESS &amp; RISK DISCLAIMER</span>
          <span>SWR TELEMETRY · NO FINANCIAL ADVICE</span>
        </div>
        <div class="terminal-body">
          <pre><code>• Freshness Metadata:  Market endpoints return explicit dataAgeMs, cacheHit, and staleServed fields
                       so downstream agents and traders can enforce their own staleness thresholds.
• Risk Disclaimer:     Informational market telemetry only — not financial advice, investment
                       recommendation, or guaranteed executable arbitrage.</code></pre>
        </div>
      </div>
    </section>
  `;

  return renderShell({
    title: "Methodology & Telemetry Limitations — BaseGuard",
    description:
      "Transparent documentation of how BaseGuard computes token risk scores, heuristic wallet profiles, executable CEX bid/ask spreads, and estimated liquidation clusters.",
    canonicalUrl: `${baseUrl}/methodology`,
    baseUrl,
    network: config.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "BaseGuard Scoring & Market Telemetry Methodology",
        url: `${baseUrl}/methodology`,
      },
    ],
    bodyHtml,
  });
}
