import type { AppConfig } from "./config.js";
import { renderCreemCheckoutButtonsHtml } from "./card-checkout.js";
import { BASEGUARD_CREDIT_PLANS } from "./credits.js";
import {
  DEFAULT_SOLANA_TREASURY,
  getAcceptedMultiChainDepositMatrix,
  getAcceptedSolanaDepositEntry,
} from "./multichain-deposit.js";
import { getAcceptedTronDepositEntry } from "./tron-deposit.js";
import { resolveTronPayTo } from "./payto-pin.js";
import { CATALOG_PAID_ENDPOINT_COUNT } from "./catalog.js";
import { runCexArbScanner } from "./cex-trading-services.js";
import {
  runPerpLiquidationRadar,
  runPolymarketArbDetector,
  type PerpLiquidationSignal,
  type PolymarketArbOpportunity,
} from "./p1-alpha-services.js";
import {
  runCryptoCatalystSignal,
  type CryptoCatalystItem,
} from "./p2-enterprise-services.js";

/** Total accepted prepaid-credit deposit rails (EVM matrix + Solana + TRON TRC-20 USDT). */
export function countCreditDepositRails(solanaPayTo: string, tronPayTo: string): number {
  return (
    getAcceptedMultiChainDepositMatrix().reduce((n, e) => n + e.assets.length, 0) +
    getAcceptedSolanaDepositEntry(solanaPayTo).assets.length +
    getAcceptedTronDepositEntry(tronPayTo).assets.length
  );
}

export const RADAR_FEED_PATH = "/api/v1/radar/feed";
export const RADAR_FEED_COST_MICRO_USD = 2_000; // $0.002 per unlocked refresh
export const RADAR_FREE_PREVIEW_LIMIT = 2;
export const RADAR_UNLOCKED_LIMIT = 8;
export const TELEGRAM_RADAR_BOT_URL = "https://t.me/BaseGuardRadarBot";

const RADAR_CEX_SYMBOLS = ["BTC", "ETH", "SOL", "BNB", "XRP", "DOGE", "AVAX", "SUI"] as const;
const RADAR_PERP_SYMBOLS = ["BTC", "ETH", "SOL", "DOGE", "XRP", "BNB", "AVAX", "SUI"];

export interface RadarCexArbRow {
  symbol: string;
  venueCount: number;
  medianPriceUsd: number;
  bestBuyVenue: string;
  bestBuyPriceUsd: number;
  bestSellVenue: string;
  bestSellPriceUsd: number;
  spreadUsd: number;
  spreadPct: number;
  spreadBps: number;
  estimatedNetBpsAfterFees: number;
  actionableArb: boolean;
  dataAgeMs: number;
}

export interface RadarLockedTeaser {
  rank: number;
  metricLabel: string;
  metricValue: string;
}

export interface RadarCategoryPayload<T> {
  ok: boolean;
  items: T[];
  totalAvailable: number;
  lockedTopCount: number;
  lockedCount: number;
  lockedTeasers?: RadarLockedTeaser[];
  dataAgeMs: number;
  fetchedAtMs?: number;
}

export interface RadarFeedResponse {
  schemaVersion: "1.0.0";
  unlocked: boolean;
  authMode: "free_preview" | "api_key" | "rapidapi";
  authError: string | null;
  costUsd: string;
  balanceUsd: number | null;
  freePreviewLimit: number;
  maxItemsPerCategory: number;
  upgrade: {
    creditsUrl: string;
    telegramBotUrl: string;
    refreshCostUsd: string;
  };
  categories: {
    cexArb: RadarCategoryPayload<RadarCexArbRow>;
    perpLiquidations: RadarCategoryPayload<PerpLiquidationSignal>;
    polymarketArb: RadarCategoryPayload<PolymarketArbOpportunity>;
    catalysts: RadarCategoryPayload<CryptoCatalystItem>;
  };
  latencyMs: number;
  timestamp: string;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeRadarCopy(text: string): string {
  return text
    .replace(/\block\s*\$/gi, "indicative $")
    .replace(/\bsurebets?\b/gi, "pricing dislocation")
    .replace(/\bactionable\s+arb\b/gi, "indicative spread");
}

export function redactCategory<T>(
  allItems: T[],
  ok: boolean,
  unlocked: boolean,
  dataAgeMs?: number,
  fetchedAtMs?: number
): RadarCategoryPayload<T> {
  const capped = allItems.slice(0, RADAR_UNLOCKED_LIMIT);
  const resolvedAgeMs =
    typeof fetchedAtMs === "number" && Number.isFinite(fetchedAtMs) && fetchedAtMs > 0
      ? Math.max(1, Date.now() - fetchedAtMs)
      : typeof dataAgeMs === "number" && Number.isFinite(dataAgeMs)
        ? Math.max(1, Math.round(dataAgeMs))
        : 1;
  const fetchedField =
    typeof fetchedAtMs === "number" && Number.isFinite(fetchedAtMs) && fetchedAtMs > 0
      ? { fetchedAtMs }
      : {};
  if (unlocked) {
    return {
      ok,
      items: capped,
      totalAvailable: capped.length,
      lockedTopCount: 0,
      lockedCount: 0,
      dataAgeMs: resolvedAgeMs,
      ...fetchedField,
    };
  }
  const lockedTopCount = Math.min(RADAR_FREE_PREVIEW_LIMIT, capped.length);
  const visible = capped.slice(
    RADAR_FREE_PREVIEW_LIMIT,
    RADAR_FREE_PREVIEW_LIMIT + RADAR_FREE_PREVIEW_LIMIT
  );
  return {
    ok,
    items: visible,
    totalAvailable: capped.length,
    lockedTopCount,
    lockedCount: Math.max(0, capped.length - visible.length),
    dataAgeMs: resolvedAgeMs,
    ...fetchedField,
  };
}

export async function buildRadarFeed(params: {
  unlocked: boolean;
  authMode: "free_preview" | "api_key" | "rapidapi";
  authError: string | null;
  balanceMicroUsd: number | null;
  costMicroUsd: number;
  outboundFetch?: typeof fetch;
  bypassCache?: boolean;
}): Promise<{ response: RadarFeedResponse; anyCategoryOk: boolean }> {
  const t0 = Date.now();
  const fetchOpts =
    params.outboundFetch || params.bypassCache !== undefined
      ? {
          ...(params.outboundFetch ? { fetchImpl: params.outboundFetch } : {}),
          ...(params.bypassCache !== undefined ? { bypassCache: params.bypassCache } : {}),
        }
      : undefined;

  const [cexSettled, perpSettled, polySettled, catSettled] = await Promise.allSettled([
    Promise.allSettled(
      RADAR_CEX_SYMBOLS.map((symbol) => runCexArbScanner({ symbol }, fetchOpts))
    ),
    runPerpLiquidationRadar(
      { symbols: RADAR_PERP_SYMBOLS, minRiskScore: 0 },
      fetchOpts
    ),
    runPolymarketArbDetector(
      { minLiquidityUsd: 1000, minEdgePct: 0.1, limit: RADAR_UNLOCKED_LIMIT },
      fetchOpts
    ),
    runCryptoCatalystSignal({ limit: RADAR_UNLOCKED_LIMIT }, fetchOpts),
  ]);

  let cexItems: RadarCexArbRow[] = [];
  let cexOk = false;
  let cexFetchedAtMs = t0;
  if (cexSettled.status === "fulfilled") {
    const fulfilledCex = cexSettled.value.filter(
      (r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof runCexArbScanner>>> =>
        r.status === "fulfilled"
    );
    if (fulfilledCex.length > 0) {
      cexFetchedAtMs = Math.min(...fulfilledCex.map((r) => r.value.fetchedAtMs));
    }
    cexItems = fulfilledCex
      .map((r) => ({
        symbol: r.value.symbol,
        venueCount: r.value.venueCount,
        medianPriceUsd: r.value.medianPriceUsd,
        bestBuyVenue: r.value.bestBuyVenue,
        bestBuyPriceUsd: r.value.bestBuyPriceUsd,
        bestSellVenue: r.value.bestSellVenue,
        bestSellPriceUsd: r.value.bestSellPriceUsd,
        spreadUsd: r.value.spreadUsd,
        spreadPct: r.value.spreadPct,
        spreadBps: r.value.spreadBps,
        estimatedNetBpsAfterFees: r.value.estimatedNetBpsAfterFees,
        actionableArb: r.value.actionableArb,
        dataAgeMs: Math.max(1, Date.now() - r.value.fetchedAtMs),
      }))
      .sort((a, b) => b.spreadBps - a.spreadBps);
    cexOk = cexItems.length > 0;
  }

  let perpItems: PerpLiquidationSignal[] = [];
  let perpOk = false;
  let perpFetchedAtMs = t0;
  if (perpSettled.status === "fulfilled") {
    perpItems = (perpSettled.value.signals ?? []).map((s) => ({
      ...s,
      actionableSignal: sanitizeRadarCopy(s.actionableSignal),
    }));
    perpFetchedAtMs = perpSettled.value.fetchedAtMs;
    perpOk = true;
  }

  let polyItems: PolymarketArbOpportunity[] = [];
  let polyOk = false;
  let polyFetchedAtMs = t0;
  if (polySettled.status === "fulfilled") {
    polyItems = (polySettled.value.opportunities ?? []).map((p) => ({
      ...p,
      actionableStrategy: sanitizeRadarCopy(p.actionableStrategy),
    }));
    polyFetchedAtMs = polySettled.value.fetchedAtMs;
    polyOk = true;
  }

  let catalystItems: CryptoCatalystItem[] = [];
  let catOk = false;
  let catFetchedAtMs = t0;
  if (catSettled.status === "fulfilled") {
    catalystItems = catSettled.value.catalysts ?? [];
    catFetchedAtMs = catSettled.value.fetchedAtMs;
    catOk = true;
  }

  const now = Date.now();
  const cexAgeMs = Math.max(1, now - cexFetchedAtMs);
  const perpAgeMs = Math.max(1, now - perpFetchedAtMs);
  const polyAgeMs = Math.max(1, now - polyFetchedAtMs);
  const catAgeMs = Math.max(1, now - catFetchedAtMs);

  const cexCategory = redactCategory(cexItems, cexOk, params.unlocked, cexAgeMs, cexFetchedAtMs);
  const perpCategory = redactCategory(perpItems, perpOk, params.unlocked, perpAgeMs, perpFetchedAtMs);
  const polyCategory = redactCategory(polyItems, polyOk, params.unlocked, polyAgeMs, polyFetchedAtMs);
  const catCategory = redactCategory(catalystItems, catOk, params.unlocked, catAgeMs, catFetchedAtMs);

  if (!params.unlocked) {
    if (cexCategory.lockedTopCount > 0) {
      cexCategory.lockedTeasers = cexItems
        .slice(0, cexCategory.lockedTopCount)
        .map((item, idx) => ({
          rank: idx + 1,
          metricLabel: "Indicative Spread",
          metricValue: `${Number(item.spreadBps || 0).toFixed(1)} bps`,
        }));
    }
    if (perpCategory.lockedTopCount > 0) {
      perpCategory.lockedTeasers = perpItems
        .slice(0, perpCategory.lockedTopCount)
        .map((item, idx) => {
          const clusterUsd =
            Math.max(
              Number(item.estimatedLongLiqClusterUsd || 0),
              Number(item.estimatedShortLiqClusterUsd || 0)
            ) || Number(item.openInterestUsd || 0);
          return {
            rank: idx + 1,
            metricLabel: "Est. Cluster",
            metricValue: `$${(clusterUsd / 1e6).toFixed(1)}M OI`,
          };
        });
    }
    if (polyCategory.lockedTopCount > 0) {
      polyCategory.lockedTeasers = polyItems
        .slice(0, polyCategory.lockedTopCount)
        .map((item, idx) => ({
          rank: idx + 1,
          metricLabel: "CLOB Ask Edge",
          metricValue: `+${Number(item.netEdgePct || 0).toFixed(2)}%`,
        }));
    }
    if (catCategory.lockedTopCount > 0) {
      catCategory.lockedTeasers = catalystItems
        .slice(0, catCategory.lockedTopCount)
        .map((item, idx) => {
          const score = Number(item.impactScore || 0);
          const impact = score >= 75 ? "HIGH" : score >= 45 ? "MEDIUM" : "LOW";
          return {
            rank: idx + 1,
            metricLabel: "Impact Signal",
            metricValue: `${impact} catalyst`,
          };
        });
    }
  }

  const anyCategoryOk = cexOk || perpOk || polyOk || catOk;
  const response: RadarFeedResponse = {
    schemaVersion: "1.0.0",
    unlocked: params.unlocked,
    authMode: params.authMode,
    authError: params.authError,
    costUsd: `$${(params.costMicroUsd / 1_000_000).toFixed(3)}`,
    balanceUsd:
      params.balanceMicroUsd !== null
        ? Number((params.balanceMicroUsd / 1_000_000).toFixed(6))
        : null,
    freePreviewLimit: RADAR_FREE_PREVIEW_LIMIT,
    maxItemsPerCategory: RADAR_UNLOCKED_LIMIT,
    upgrade: {
      creditsUrl: "/credits",
      telegramBotUrl: TELEGRAM_RADAR_BOT_URL,
      refreshCostUsd: "$0.002",
    },
    categories: {
      cexArb: cexCategory,
      perpLiquidations: perpCategory,
      polymarketArb: polyCategory,
      catalysts: catCategory,
    },
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };

  return { response, anyCategoryOk };
}

function renderAppShell(params: {
  title: string;
  description: string;
  canonicalUrl: string;
  config: AppConfig;
  activeNav: "radar" | "credits";
  extraStyles: string;
  bodyHtml: string;
  inlineScript: string;
}): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(params.title)}</title>
  <meta name="description" content="${escapeHtml(params.description)}" />
  <meta name="robots" content="index, follow" />
  <link rel="icon" type="image/png" sizes="512x512" href="/logo.png?v=4" />
  <link rel="canonical" href="${escapeHtml(params.canonicalUrl)}" />
  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="BaseGuard (baseguard.xyz)" />
  <meta property="og:title" content="${escapeHtml(params.title)}" />
  <meta property="og:description" content="${escapeHtml(params.description)}" />
  <meta property="og:url" content="${escapeHtml(params.canonicalUrl)}" />
  <meta property="og:image" content="${escapeHtml(params.config.publicBaseUrl)}/logo.png" />
  <meta name="twitter:card" content="summary" />
  <meta name="twitter:title" content="${escapeHtml(params.title)}" />
  <meta name="twitter:description" content="${escapeHtml(params.description)}" />
  <script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": params.activeNav === "credits" ? "WebPage" : "WebPage",
    name: params.title,
    description: params.description,
    url: params.canonicalUrl,
    isPartOf: { "@type": "WebSite", name: "BaseGuard (baseguard.xyz)", url: params.config.publicBaseUrl },
    publisher: {
      "@type": "Organization",
      name: "BaseGuard (baseguard.xyz)",
      url: params.config.publicBaseUrl,
      sameAs: [
        "https://github.com/m-yusufuysal/x402",
        "https://www.npmjs.com/package/@baseguard1324/x402-oracle",
        "https://x.com/baseguardxyz",
        "https://x.com/HowardScottt",
      ],
    },
    about: params.activeNav === "credits"
      ? "Prepaid API keys for BaseGuard (baseguard.xyz): deposit from $1 across multi-chain rails and receive an instant API key. No wallet connect."
      : "BaseGuard (baseguard.xyz) live risk radar: liquidation, funding and token-risk alerts for AI agents and traders.",
  }).replace(/</g, "\u003c")}</script>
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
      --border: rgba(0, 168, 98, 0.24);
      --border-strong: rgba(0, 255, 157, 0.42);
      --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: radial-gradient(circle at 18% 0%, rgba(0, 112, 74, 0.18), transparent 46%), var(--espresso-void);
      color: var(--oat-cream);
      font-family: var(--font-sans);
      font-size: 15px;
      line-height: 1.58;
      -webkit-font-smoothing: antialiased;
      overflow-x: hidden;
    }
    .page-wrap {
      max-width: 1180px;
      margin: 0 auto;
      padding: 0 22px 84px;
    }
    a { color: var(--matrix-glow); text-decoration: none; transition: color 0.15s ease; }
    a:hover { color: var(--oat-cream); text-decoration: underline; }
    .status-strip {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding: 9px 16px;
      margin-top: 14px;
      background: rgba(13, 34, 26, 0.88);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      color: var(--mint-cream);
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
      padding: 18px 0 20px;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
      gap: 16px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 12px;
      font-weight: 800;
      font-size: 1.24rem;
      letter-spacing: 0.04em;
      color: var(--oat-cream);
    }
    .brand:hover { text-decoration: none; }
    .brand-mark {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 48px;
      height: 48px;
      border-radius: 12px;
      overflow: hidden;
      border: 1.5px solid rgba(203, 162, 88, 0.7);
      box-shadow: 0 0 20px rgba(0, 168, 98, 0.45);
      background: #040b08;
      flex-shrink: 0;
    }
    .brand-mark img {
      width: 48px;
      height: 48px;
      object-fit: cover;
      transform: scale(1.24);
      display: block;
    }
    .brand span.accent { color: var(--matrix-glow); }
    .brand small {
      font-family: var(--font-mono);
      font-size: 0.68rem;
      font-weight: 600;
      color: var(--caramel-gold);
      border: 1px solid rgba(203, 162, 88, 0.38);
      padding: 2px 6px;
      border-radius: 4px;
    }
    .nav-links {
      display: flex;
      gap: 16px;
      align-items: center;
      font-size: 0.86rem;
      font-weight: 500;
      flex-wrap: wrap;
    }
    .nav-links a { color: var(--mint-cream); padding: 4px 8px; border-radius: 6px; }
    .nav-links a:hover { color: var(--matrix-glow); text-decoration: none; }
    .nav-links a.active {
      background: rgba(0, 168, 98, 0.22);
      border: 1px solid var(--border-strong);
      color: var(--matrix-glow);
      font-weight: 700;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      padding: 9px 15px;
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
      font-weight: 700;
      cursor: pointer;
      border: 1px solid var(--border-strong);
      background: rgba(0, 168, 98, 0.22);
      color: var(--oat-cream);
      transition: background 0.15s ease, border-color 0.15s ease, transform 0.1s ease;
    }
    .btn:hover { background: rgba(0, 168, 98, 0.38); border-color: var(--matrix-glow); text-decoration: none; }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-primary {
      background: linear-gradient(135deg, #00704a, #00a862);
      color: #03110b;
      border-color: var(--matrix-glow);
    }
    .btn-primary:hover { background: linear-gradient(135deg, #008a5b, #00c975); color: #020c08; }
    .btn-gold {
      background: rgba(203, 162, 88, 0.16);
      border-color: rgba(203, 162, 88, 0.55);
      color: #f6d58c;
    }
    .btn-gold:hover { background: rgba(203, 162, 88, 0.28); color: #fff; }
    .btn-ghost {
      background: rgba(11, 29, 23, 0.85);
      border-color: var(--border);
      color: var(--mint-cream);
    }
    .btn-ghost:hover { border-color: var(--matrix-glow); color: #fff; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .pill-green { background: rgba(0, 168, 98, 0.2); border: 1px solid rgba(0, 255, 157, 0.45); color: var(--matrix-glow); }
    .pill-gold { background: rgba(203, 162, 88, 0.16); border: 1px solid rgba(203, 162, 88, 0.45); color: #f6d58c; }
    .pill-red { background: rgba(255, 99, 99, 0.16); border: 1px solid rgba(255, 99, 99, 0.45); color: #ff9c9c; }
    .card {
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.86), rgba(7, 20, 15, 0.95));
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.32);
    }
    .input {
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid rgba(0, 168, 98, 0.36);
      background: rgba(4, 14, 11, 0.92);
      color: var(--oat-cream);
      font-family: var(--font-mono);
      font-size: 0.82rem;
      outline: none;
    }
    .input:focus { border-color: var(--matrix-glow); box-shadow: 0 0 0 2px rgba(0, 255, 157, 0.15); }
    footer {
      margin-top: 56px;
      padding-top: 22px;
      border-top: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--muted-sage);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
    ${params.extraStyles}
  </style>
</head>
<body>
  <div class="page-wrap">
    <div class="status-strip">
      <div><span class="dot-live"></span>BASEGUARD LIVE RISK ALERT TERMINAL // 10 CHAINS (9 EVM + SOLANA) · 6-CHAIN DIRECT x402</div>
      <div>27 MULTI-CHAIN DEPOSIT RAILS FROM $1 (USDC · USDT incl. TRON TRC-20 · ETH · BNB · POL · AVAX · SOL) · ZERO LOCK-IN</div>
    </div>
    <nav>
      <a class="brand" href="/">
        <span class="brand-mark"><img src="/logo.png?v=4" alt="BaseGuard Logo" width="48" height="48" /></span>
        <span>BASE<span class="accent">GUARD</span></span>
        <small>x402</small>
      </a>
      <div class="nav-links">
        <a href="/radar" class="${params.activeNav === "radar" ? "active" : ""}">Live Radar</a>
        <a href="/credits" class="${params.activeNav === "credits" ? "active" : ""}">Prepaid Credits</a>
        <a href="/docs">API Docs</a>
        <a href="/guides">Guides</a>
        <a href="/trust">Trust</a>
        <a href="/security-audit">Security Audit</a>
        <a href="/methodology">Methodology</a>
        <a href="/">Home</a>
      </div>
    </nav>
    ${params.bodyHtml}
    <footer>
      <div>
        <div>BASEGUARD SECURITY, MARKET DATA &amp; RISK ALERTS // 9 EVM CHAINS + SOLANA</div>
        <div style="font-size:0.74rem;color:var(--muted-sage);margin-top:4px;">Informational market telemetry only — not financial advice or guaranteed executable arbitrage.</div>
      </div>
      <div>
        <a href="/radar">Live Radar</a> ·
        <a href="/credits">Prepaid Credits</a> ·
        <a href="/security-audit">Security Audit</a> ·
        <a href="/methodology">Methodology</a> ·
        <a href="${TELEGRAM_RADAR_BOT_URL}" target="_blank" rel="noopener noreferrer">Telegram Pro Bot</a> ·
        <a href="/docs">Docs</a> ·
        <a href="/alert-history">Alert History</a> ·
        <a href="https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle" target="_blank" rel="noopener">Glama MCP</a> ·
        <a href="/terms">Terms</a> ·
        <a href="/refund">Refund Policy</a> ·
        <a href="/privacy">Privacy</a> ·
        Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a>
      </div>
    </footer>
  </div>
  <script>
${params.inlineScript}
  </script>
</body>
</html>`;
}

export function renderLiveRadarHtml(config: AppConfig): string {
  const extraStyles = `
    .hero-bar {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      flex-wrap: wrap;
      gap: 16px;
      margin: 24px 0 18px;
    }
    .hero-bar h1 {
      margin: 8px 0 6px;
      font-size: clamp(1.5rem, 2.6vw, 2.05rem);
      font-weight: 800;
      letter-spacing: -0.02em;
    }
    .hero-bar h1 em { font-style: normal; color: var(--matrix-glow); }
    .hero-sub { color: var(--mint-cream); margin: 0; font-size: 0.92rem; max-width: 680px; }
    .hero-actions { display: flex; gap: 10px; flex-wrap: wrap; }
    .control-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      padding: 14px 16px;
      margin-bottom: 18px;
    }
    .key-group { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; flex: 1 1 360px; }
    .key-group .input { flex: 1 1 220px; min-width: 190px; }
    .meta-group { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; font-family: var(--font-mono); font-size: 0.76rem; color: var(--muted-sage); }
    .tabs {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
    }
    .tab-btn {
      padding: 9px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: rgba(11, 29, 23, 0.75);
      color: var(--mint-cream);
      font-family: var(--font-mono);
      font-size: 0.78rem;
      font-weight: 700;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .tab-btn:hover { border-color: var(--matrix-glow); color: #fff; }
    .tab-btn.active {
      background: rgba(0, 168, 98, 0.28);
      border-color: var(--matrix-glow);
      color: var(--matrix-glow);
    }
    .tab-count {
      background: rgba(4, 11, 8, 0.8);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 999px;
      font-size: 0.68rem;
      color: var(--oat-cream);
    }
    .feed-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
      gap: 14px;
    }
    .signal-card {
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.88), rgba(7, 20, 15, 0.96));
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .signal-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
    .signal-title { font-weight: 800; font-size: 1rem; color: var(--oat-cream); line-height: 1.3; }
    .signal-metric { font-family: var(--font-mono); font-size: 1.15rem; font-weight: 800; color: var(--matrix-glow); white-space: nowrap; }
    .signal-kv {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
      font-family: var(--font-mono);
      font-size: 0.74rem;
      background: rgba(4, 11, 8, 0.65);
      border: 1px solid rgba(0, 168, 98, 0.16);
      border-radius: 8px;
      padding: 10px;
    }
    .signal-kv span.k { color: var(--muted-sage); display: block; font-size: 0.66rem; text-transform: uppercase; }
    .signal-kv span.v { color: var(--oat-cream); font-weight: 700; }
    .signal-note { font-size: 0.82rem; color: var(--mint-cream); margin: 0; }
    .locked-card {
      position: relative;
      overflow: hidden;
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.55), rgba(7, 20, 15, 0.85));
      border: 1px dashed rgba(203, 162, 88, 0.45);
      border-radius: 10px;
      padding: 16px;
      min-height: 168px;
    }
    .locked-skeleton { filter: blur(6px); opacity: 0.35; pointer-events: none; user-select: none; }
    .skel-bar { height: 14px; border-radius: 6px; background: rgba(214, 234, 227, 0.25); margin-bottom: 10px; }
    .skel-bar.w60 { width: 60%; }
    .skel-bar.w85 { width: 85%; }
    .skel-bar.w45 { width: 45%; }
    .locked-overlay {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
      padding: 16px;
      background: rgba(4, 11, 8, 0.52);
      gap: 8px;
    }
    .locked-overlay strong { font-family: var(--font-mono); font-size: 0.82rem; color: #f6d58c; }
    .locked-overlay span { font-size: 0.76rem; color: var(--mint-cream); max-width: 260px; }
    .paywall-banner {
      margin-top: 18px;
      padding: 18px 20px;
      border-radius: 10px;
      border: 1px solid rgba(203, 162, 88, 0.45);
      background: linear-gradient(135deg, rgba(203, 162, 88, 0.1), rgba(0, 112, 74, 0.14));
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 14px;
    }
    .alert-bar {
      padding: 10px 14px;
      border-radius: 8px;
      margin-bottom: 14px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
      display: none;
    }
    .alert-bar.show { display: block; }
    .alert-warn { background: rgba(255, 99, 99, 0.14); border: 1px solid rgba(255, 99, 99, 0.45); color: #ffb3b3; }
    .alert-ok { background: rgba(0, 168, 98, 0.16); border: 1px solid var(--border-strong); color: var(--matrix-glow); }
  `;

  const bodyHtml = `
    <section class="hero-bar">
      <div>
        <span id="access-pill" class="pill pill-gold">FREE PREVIEW · TOP #1–#2 LOCKED</span>
        <h1>BaseGuard <em>Live Risk Radar</em></h1>
        <p class="hero-sub">Real-time indicative cross-exchange bid/ask spreads, estimated perpetual funding &amp; liquidation clusters, prediction market pricing dislocations, and crypto catalysts. <strong>$0.002/refresh deducted when unlocked with API Key</strong>.</p>
      </div>
      <div class="hero-actions">
        <a class="btn btn-primary" href="/credits?plan=micro-1&amp;src=radar-hero">Unlock Top #1–#2 from $1 (500 Refreshes)</a>
        <a class="btn btn-gold" href="${TELEGRAM_RADAR_BOT_URL}" target="_blank" rel="noopener noreferrer">Telegram Pro Alerts</a>
      </div>
    </section>

    <section class="card control-bar">
      <div class="key-group">
        <input id="api-key-input" class="input" type="password" autocomplete="off" placeholder="Paste bg_live_... API Key to unlock Top #1–#2 &amp; all rows ($0.002/refresh)" aria-label="BaseGuard Prepaid API Key" />
        <button id="unlock-btn" class="btn btn-primary" type="button">Unlock Pro</button>
        <a class="btn btn-gold" href="/credits?plan=micro-1&amp;src=radar-controlbar">Get $1 Key (15s)</a>
        <button id="clear-key-btn" class="btn btn-ghost" type="button" style="display:none;">Clear Key</button>
      </div>
      <div class="meta-group">
        <span class="pill pill-gold" style="font-size:0.66rem;">$0.002/refresh deducted when unlocked with API Key</span>
        <span id="balance-badge"></span>
        <span id="updated-at">Loading live feed...</span>
        <button id="refresh-btn" class="btn btn-ghost" type="button">Refresh</button>
      </div>
    </section>

    <div id="status-alert" class="alert-bar"></div>

    <div class="tabs" role="tablist" aria-label="Radar Categories">
      <button class="tab-btn active" data-tab="cexArb" role="tab" aria-selected="true" type="button">
        CEX Arbitrage <span class="tab-count" id="count-cexArb">-</span>
      </button>
      <button class="tab-btn" data-tab="perpLiquidations" role="tab" aria-selected="false" type="button">
        Perp Funding &amp; Liquidations <span class="tab-count" id="count-perpLiquidations">-</span>
      </button>
      <button class="tab-btn" data-tab="polymarketArb" role="tab" aria-selected="false" type="button">
        Polymarket Arbitrage <span class="tab-count" id="count-polymarketArb">-</span>
      </button>
      <button class="tab-btn" data-tab="catalysts" role="tab" aria-selected="false" type="button">
        Breaking Crypto Catalysts <span class="tab-count" id="count-catalysts">-</span>
      </button>
    </div>

    <main id="feed-container" class="feed-grid" aria-live="polite">
      <div class="signal-card"><div class="signal-title">Fetching live market telemetry...</div></div>
    </main>

    <section id="paywall-banner" class="paywall-banner" style="display:none;">
      <div>
        <strong style="color:#f6d58c;font-family:var(--font-mono);">TOP #1–#2 HIGHEST-RANKED SIGNALS LOCKED IN FREE PREVIEW</strong>
        <div style="font-size:0.86rem;color:var(--mint-cream);margin-top:4px;">
          Start with just <strong>$1</strong> (500 live refreshes at $0.002 each) or grab a bonus pack ($10/+5%, $25/+10%, $50/+15%) across <strong>9 EVM chains + Solana + TRON (27 deposit rails)</strong>. Instant self-serve API key, auto-unlocked in your browser.
        </div>
      </div>
      <div class="hero-actions">
        <a class="btn btn-primary" href="/credits?plan=micro-1&amp;src=radar-banner">Unlock with $1 (500 Refreshes)</a>
        <a class="btn btn-gold" href="${TELEGRAM_RADAR_BOT_URL}" target="_blank" rel="noopener noreferrer">Open Telegram Pro</a>
      </div>
    </section>

    <section class="card" id="alert-subscriptions" style="margin-top:22px;">
      <div class="step-label">Risk Alert Subscriptions</div>
      <h2 style="margin:6px 0 8px;font-size:1.08rem;">Alerts Starter $19/mo · Alerts + Radar Pro $29/mo</h2>
      <p style="margin:0;font-size:0.86rem;">Informational risk alerts only: liquidation clusters, funding extremes, catalyst events and token-risk warnings. No custody, no order routing, no profit guarantee and no personalized investment advice.</p>
      ${renderCreemCheckoutButtonsHtml(["alerts_19", "alerts_29"])}
    </section>
  `;

  const inlineScript = `
    (function () {
      const STORAGE_KEY = "baseguard_api_key";
      const TELEGRAM_URL = ${JSON.stringify(TELEGRAM_RADAR_BOT_URL)};
      let activeTab = "cexArb";
      let latestData = null;

      const keyInput = document.getElementById("api-key-input");
      const unlockBtn = document.getElementById("unlock-btn");
      const clearBtn = document.getElementById("clear-key-btn");
      const refreshBtn = document.getElementById("refresh-btn");
      const accessPill = document.getElementById("access-pill");
      const balanceBadge = document.getElementById("balance-badge");
      const updatedAt = document.getElementById("updated-at");
      const statusAlert = document.getElementById("status-alert");
      const feedContainer = document.getElementById("feed-container");
      const paywallBanner = document.getElementById("paywall-banner");
      const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));

      function esc(v) {
        return String(v == null ? "" : v)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function fmtUsd(n) {
        const num = Number(n);
        if (!Number.isFinite(num)) return "-";
        if (Math.abs(num) >= 1e9) return "$" + (num / 1e9).toFixed(2) + "B";
        if (Math.abs(num) >= 1e6) return "$" + (num / 1e6).toFixed(2) + "M";
        if (Math.abs(num) >= 1e3) return "$" + num.toLocaleString("en-US", { maximumFractionDigits: 2 });
        if (Math.abs(num) >= 1) return "$" + num.toFixed(4);
        return "$" + num.toFixed(6);
      }

      function showAlert(msg, kind) {
        if (!msg) {
          statusAlert.className = "alert-bar";
          statusAlert.textContent = "";
          return;
        }
        statusAlert.className = "alert-bar show " + (kind === "ok" ? "alert-ok" : "alert-warn");
        statusAlert.textContent = msg;
      }

      function getSavedKey() {
        try { return (localStorage.getItem(STORAGE_KEY) || "").trim(); } catch (_) { return ""; }
      }

      function setSavedKey(k) {
        try {
          if (k) localStorage.setItem(STORAGE_KEY, k);
          else localStorage.removeItem(STORAGE_KEY);
        } catch (_) {}
      }

      function fmtAge(ms) {
        const n = Number(ms);
        if (!Number.isFinite(n) || n < 0) return "0ms";
        if (n < 1000) return Math.round(n) + "ms";
        return (n / 1000).toFixed(1) + "s";
      }

      function renderLockedCards(count, startRank, isTopLock, lockedTeasers) {
        let html = "";
        for (let i = 0; i < count; i++) {
          const rank = startRank + i;
          const teaser = Array.isArray(lockedTeasers)
            ? lockedTeasers.find(function (t) { return t && Number(t.rank) === rank; })
            : null;
          const teaserBadgeHtml = teaser
            ? '<span class="pill pill-green" style="font-size:0.72rem;">&#128274; #' + rank + ' Locked &middot; ' + esc(teaser.metricLabel) + ': ' + esc(teaser.metricValue) + '</span>'
            : '<span class="pill pill-gold">' + (isTopLock ? 'TOP #' + rank + ' PRO SIGNAL LOCKED' : 'PRO SIGNAL LOCKED') + '</span>';
          html += '<article class="locked-card">'
            + '<div class="locked-skeleton" aria-hidden="true">'
            + '<div class="skel-bar w60"></div>'
            + '<div class="skel-bar w85"></div>'
            + '<div class="skel-bar w45"></div>'
            + '<div class="skel-bar w85"></div>'
            + '</div>'
            + '<div class="locked-overlay">'
            + teaserBadgeHtml
            + '<strong>Unlock Rank #' + rank + ' Identity &amp; Execution Route</strong>'
            + '<span>Redacted server-side in free preview. Unlock with X-API-Key ($0.002/refresh) or Telegram Pro.</span>'
            + '<div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:4px;">'
            + '<a class="btn btn-primary" href="/credits?plan=micro-1&src=radar-locked-top2" style="padding:6px 11px;font-size:0.72rem;">Unlock Top-2 — Start with $1 USDC (500 Refreshes)</a>'
            + '<a class="btn btn-gold" href="' + esc(TELEGRAM_URL) + '" target="_blank" rel="noopener noreferrer" style="padding:6px 11px;font-size:0.72rem;">Telegram Pro</a>'
            + '</div>'
            + '</div></article>';
        }
        return html;
      }

      function renderCexCard(item) {
        const netClass = item.estimatedNetBpsAfterFees > 0 ? "pill-green" : "pill-gold";
        return '<article class="signal-card">'
          + '<div class="signal-top">'
          + '<div><div class="signal-title">' + esc(item.symbol) + ' / USD</div>'
          + '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">'
          + '<span class="pill ' + netClass + '">' + (item.actionableArb ? "PRICING DISLOCATION" : "INDICATIVE SPREAD") + '</span>'
          + '<span class="pill pill-gold">AGE ' + esc(fmtAge(item.dataAgeMs)) + '</span>'
          + '</div></div>'
          + '<div class="signal-metric">' + Number(item.spreadBps).toFixed(2) + ' bps</div>'
          + '</div>'
          + '<div class="signal-kv">'
          + '<div><span class="k">Best Buy (Ask)</span><span class="v">' + esc(item.bestBuyVenue) + ' · ' + fmtUsd(item.bestBuyPriceUsd) + '</span></div>'
          + '<div><span class="k">Best Sell (Bid)</span><span class="v">' + esc(item.bestSellVenue) + ' · ' + fmtUsd(item.bestSellPriceUsd) + '</span></div>'
          + '<div><span class="k">Est. Net After Fees</span><span class="v">' + Number(item.estimatedNetBpsAfterFees).toFixed(2) + ' bps</span></div>'
          + '<div><span class="k">Venues Tracked</span><span class="v">' + esc(item.venueCount) + ' exchanges</span></div>'
          + '</div>'
          + '</article>';
      }

      function renderPerpCard(item, catAgeMs) {
        const pillClass = item.liquidationRiskScore >= 65 ? "pill-red" : item.liquidationRiskScore >= 40 ? "pill-gold" : "pill-green";
        return '<article class="signal-card">'
          + '<div class="signal-top">'
          + '<div><div class="signal-title">' + esc(item.symbol) + '-USDT-SWAP</div>'
          + '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">'
          + '<span class="pill ' + pillClass + '">' + esc(item.squeezeDirection) + ' · RISK ' + esc(item.liquidationRiskScore) + '/100</span>'
          + '<span class="pill pill-gold">ESTIMATED CLUSTER</span>'
          + '<span class="pill pill-gold">AGE ' + esc(fmtAge(catAgeMs)) + '</span>'
          + '</div></div>'
          + '<div class="signal-metric">' + Number(item.annualizedAprPct).toFixed(1) + '% APR</div>'
          + '</div>'
          + '<div class="signal-kv">'
          + '<div><span class="k">Price (24h)</span><span class="v">' + fmtUsd(item.priceUsd) + ' (' + Number(item.change24hPct).toFixed(2) + '%)</span></div>'
          + '<div><span class="k">Open Interest</span><span class="v">' + fmtUsd(item.openInterestUsd) + '</span></div>'
          + '<div><span class="k">Est. Long Liq Cluster</span><span class="v">' + fmtUsd(item.longLiqClusterPriceUsd) + '</span></div>'
          + '<div><span class="k">Est. Short Liq Cluster</span><span class="v">' + fmtUsd(item.shortLiqClusterPriceUsd) + '</span></div>'
          + '</div>'
          + '<p class="signal-note">' + esc(item.actionableSignal) + '</p>'
          + '</article>';
      }

      function renderPolyCard(item, catAgeMs) {
        const isClobAsk = item.arbType === "CLOB_ASK_DISLOCATION";
        const yesLabel = isClobAsk ? "YES / NO Ask" : "YES / NO";
        const sizeLabel = isClobAsk && item.executableDepthUsd != null ? "Top-of-Book Depth" : "Max Size Hint";
        const sizeVal = isClobAsk && item.executableDepthUsd != null ? item.executableDepthUsd : item.maxSizeHintUsd;
        return '<article class="signal-card">'
          + '<div class="signal-top">'
          + '<div class="signal-title">' + esc(item.question) + '</div>'
          + '<div class="signal-metric">+' + Number(item.netEdgePct).toFixed(2) + '%</div>'
          + '</div>'
          + '<div style="display:flex;gap:6px;flex-wrap:wrap;">'
          + '<span class="pill pill-green">' + (isClobAsk ? 'CLOB ASK DISLOCATION' : 'PRICING DISLOCATION') + '</span>'
          + '<span class="pill pill-gold">' + (isClobAsk ? 'EXECUTABLE ASK SPREAD (PRE-SLIPPAGE)' : 'INDICATIVE SPREAD') + '</span>'
          + '<span class="pill pill-gold">AGE ' + esc(fmtAge(catAgeMs)) + '</span>'
          + '</div>'
          + '<div class="signal-kv">'
          + '<div><span class="k">' + yesLabel + '</span><span class="v">' + Number(item.yesAsk != null ? item.yesAsk : item.yesPrice).toFixed(3) + ' / ' + Number(item.noAsk != null ? item.noAsk : item.noPrice).toFixed(3) + '</span></div>'
          + '<div><span class="k">Gross Ask Spread</span><span class="v">' + Number(item.grossEdgePct).toFixed(2) + '%</span></div>'
          + '<div><span class="k">Liquidity</span><span class="v">' + fmtUsd(item.liquidityUsd) + '</span></div>'
          + '<div><span class="k">' + sizeLabel + '</span><span class="v">' + fmtUsd(sizeVal) + '</span></div>'
          + '</div>'
          + '<p class="signal-note">' + esc(item.actionableStrategy) + '</p>'
          + '</article>';
      }

      function renderCatalystCard(item, catAgeMs) {
        const dirClass = item.direction === "BULLISH" ? "pill-green" : item.direction === "BEARISH" ? "pill-red" : "pill-gold";
        const tickers = Array.isArray(item.tickers) && item.tickers.length ? item.tickers.join(", ") : "MACRO";
        return '<article class="signal-card">'
          + '<div class="signal-top">'
          + '<div class="signal-title">' + esc(item.title) + '</div>'
          + '<div class="signal-metric">' + esc(item.impactScore) + '/100</div>'
          + '</div>'
          + '<div style="display:flex;gap:6px;flex-wrap:wrap;">'
          + '<span class="pill ' + dirClass + '">' + esc(item.direction) + '</span>'
          + '<span class="pill pill-gold">' + esc(item.catalystType) + '</span>'
          + '<span class="pill pill-green">' + esc(tickers) + '</span>'
          + '<span class="pill pill-gold">AGE ' + esc(fmtAge(catAgeMs)) + '</span>'
          + '</div>'
          + '<p class="signal-note">' + esc(item.summary) + '</p>'
          + '</article>';
      }

      function renderActiveTab() {
        if (!latestData) return;
        const cats = latestData.categories || {};
        for (const k of ["cexArb", "perpLiquidations", "polymarketArb", "catalysts"]) {
          const el = document.getElementById("count-" + k);
          if (el && cats[k]) {
            el.textContent = cats[k].items.length + (cats[k].lockedCount > 0 ? "+" + cats[k].lockedCount : "");
          }
        }
        const cat = cats[activeTab];
        if (!cat) return;

        let html = "";
        const lockedTop = !latestData.unlocked ? Number(cat.lockedTopCount || 0) : 0;
        if (lockedTop > 0) {
          html += renderLockedCards(lockedTop, 1, true, cat.lockedTeasers);
        }
        const catAgeMs = Number(cat.dataAgeMs || 0);
        for (const item of cat.items || []) {
          if (activeTab === "cexArb") html += renderCexCard(item);
          else if (activeTab === "perpLiquidations") html += renderPerpCard(item, catAgeMs);
          else if (activeTab === "polymarketArb") html += renderPolyCard(item, catAgeMs);
          else html += renderCatalystCard(item, catAgeMs);
        }
        const remainingLocked = !latestData.unlocked ? Math.max(0, Number(cat.lockedCount || 0) - lockedTop) : 0;
        if (remainingLocked > 0) {
          html += renderLockedCards(remainingLocked, lockedTop + (cat.items ? cat.items.length : 0) + 1, false);
        }
        if (!html) {
          html = '<div class="signal-card"><div class="signal-title">No live signals available in this category right now.</div><p class="signal-note">Try refreshing in a few seconds.</p></div>';
        }
        feedContainer.innerHTML = html;
        paywallBanner.style.display = latestData.unlocked ? "none" : "flex";
      }

      async function loadFeed() {
        const key = getSavedKey();
        keyInput.value = key;
        clearBtn.style.display = key ? "inline-flex" : "none";
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Loading...";
        try {
          const headers = { Accept: "application/json" };
          if (key) headers["X-API-Key"] = key;
          const urlParams = new URLSearchParams(window.location.search);
          const attrSrc = urlParams.get("src") || urlParams.get("utm_source");
          if (attrSrc) headers["X-BaseGuard-Source"] = attrSrc;
          const res = await fetch("/api/v1/radar/feed", { headers });
          const data = await res.json().catch(function () { return {}; });
          if (!res.ok) {
            showAlert((data && data.message) ? data.message : "Failed to load radar feed (HTTP " + res.status + ").", "warn");
            return;
          }
          latestData = data;

          if (data.unlocked) {
            accessPill.className = "pill pill-green";
            accessPill.textContent = "PRO UNLOCKED · ALL 8 SIGNALS / TAB";
            if (typeof data.balanceUsd === "number") {
              balanceBadge.textContent = "Balance: $" + data.balanceUsd.toFixed(4);
            } else {
              balanceBadge.textContent = "Pro Access Active";
            }
            showAlert("", "ok");
          } else {
            accessPill.className = "pill pill-gold";
            accessPill.textContent = "FREE PREVIEW · TOP #1–#2 LOCKED";
            balanceBadge.textContent =
              typeof data.balanceUsd === "number" ? "Balance: $" + data.balanceUsd.toFixed(4) : "";
            if (data.authError === "INVALID_API_KEY") {
              showAlert("API key not recognized — showing free preview. Check your key or mint one at /credits.", "warn");
            } else if (data.authError === "INSUFFICIENT_BALANCE") {
              showAlert("API key balance is below $0.002 — showing free preview. Top up at /credits.", "warn");
            } else {
              showAlert("", "ok");
            }
          }
          updatedAt.textContent = "Updated " + new Date(data.timestamp).toLocaleTimeString() + " (" + data.latencyMs + "ms)";
          renderActiveTab();
        } catch (err) {
          showAlert("Failed to load radar feed: " + (err && err.message ? err.message : "network error"), "warn");
        } finally {
          refreshBtn.disabled = false;
          refreshBtn.textContent = "Refresh";
        }
      }

      unlockBtn.addEventListener("click", function () {
        const val = keyInput.value.trim();
        if (!val) {
          showAlert("Paste a bg_live_... Prepaid API Key first, or buy one at /credits.", "warn");
          return;
        }
        setSavedKey(val);
        loadFeed();
      });

      keyInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          unlockBtn.click();
        }
      });

      clearBtn.addEventListener("click", function () {
        setSavedKey("");
        keyInput.value = "";
        loadFeed();
      });

      refreshBtn.addEventListener("click", loadFeed);

      for (const btn of tabButtons) {
        btn.addEventListener("click", function () {
          activeTab = btn.getAttribute("data-tab") || "cexArb";
          for (const b of tabButtons) {
            const isActive = b === btn;
            b.classList.toggle("active", isActive);
            b.setAttribute("aria-selected", isActive ? "true" : "false");
          }
          renderActiveTab();
        });
      }

      loadFeed();
    })();
  `;

  return renderAppShell({
    title: "BaseGuard Live Risk Radar — Liquidation, Funding & Catalyst Alerts",
    description:
      "Live self-serve liquidation, funding and token-risk alerts powered by BaseGuard x402 prepaid API keys.",
    canonicalUrl: `${config.publicBaseUrl}/radar`,
    config,
    activeNav: "radar",
    extraStyles,
    bodyHtml,
    inlineScript,
  });
}

export function renderCreditsCheckoutHtml(config: AppConfig): string {
  const solanaPayTo = (config.solanaPayTo || process.env.SOLANA_PAY_TO || DEFAULT_SOLANA_TREASURY).trim();
  const evmDepositMatrix = getAcceptedMultiChainDepositMatrix();
  const solanaEntry = getAcceptedSolanaDepositEntry(solanaPayTo);
  const tronEntry = getAcceptedTronDepositEntry(resolveTronPayTo(config.tronPayTo));
  const depositMatrix = [
    ...evmDepositMatrix.map((entry) => ({ ...entry, payTo: String(config.payTo) })),
    {
      chain: solanaEntry.chain,
      chainId: null as number | null,
      caip2: solanaEntry.caip2,
      displayName: solanaEntry.displayName,
      payTo: solanaEntry.payTo,
      assets: solanaEntry.assets,
    },
    {
      chain: tronEntry.chain,
      chainId: null as number | null,
      caip2: tronEntry.caip2,
      displayName: tronEntry.displayName,
      payTo: tronEntry.payTo,
      assets: tronEntry.assets,
    },
  ];
  const depositRailCount = depositMatrix.reduce((n, entry) => n + entry.assets.length, 0);
  const chainLabels: Record<string, string> = {
    base: "Base",
    ethereum: "Ethereum",
    bsc: "BSC (BNB Chain)",
    arbitrum: "Arbitrum",
    polygon: "Polygon",
    optimism: "Optimism",
    avalanche: "Avalanche",
    solana: "Solana",
    tron: "TRON (TRC-20)",
  };
  const chainOptionsHtml = depositMatrix
    .map((entry) => {
      const label = chainLabels[entry.chain] ?? entry.displayName;
      const suffix = entry.chainId ? `Chain ID ${entry.chainId}` : entry.chain === "tron" ? "TRC-20 USDT" : "SPL / SOL";
      return `<option value="${escapeHtml(entry.chain)}">${escapeHtml(label)} (${suffix})</option>`;
    })
    .join("");
  const defaultEntry = depositMatrix[0];
  const defaultAssetOptionsHtml = (defaultEntry?.assets ?? [])
    .map((a) => {
      const label =
        a.asset === "native"
          ? `Native ${a.symbol} (Gas Coin)`
          : `${a.symbol} (${defaultEntry?.chain === "solana" ? "SPL" : defaultEntry?.chain === "tron" ? "TRC-20" : "ERC-20"}, ${a.decimals} decimals)`;
      return `<option value="${escapeHtml(a.asset)}">${escapeHtml(label)}</option>`;
    })
    .join("");
  const serializedMatrix = JSON.stringify(
    depositMatrix.map((entry) => ({
      ...entry,
      label: chainLabels[entry.chain] ?? entry.displayName,
    }))
  ).replace(/</g, "\\u003c");

  const extraStyles = `
    .hero { margin: 24px 0 22px; }
    .hero h1 { margin: 8px 0 8px; font-size: clamp(1.55rem, 2.6vw, 2.1rem); font-weight: 800; letter-spacing: -0.02em; }
    .hero h1 em { font-style: normal; color: var(--matrix-glow); }
    .hero p { color: var(--mint-cream); margin: 0; max-width: 760px; }
    .plans-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 16px;
      margin: 22px 0 26px;
    }
    .plan-card {
      cursor: pointer;
      position: relative;
      transition: border-color 0.15s ease, transform 0.12s ease;
    }
    .plan-card:hover { border-color: var(--matrix-glow); transform: translateY(-2px); }
    .plan-card.selected {
      border-color: var(--matrix-glow);
      box-shadow: 0 0 28px rgba(0, 168, 98, 0.28);
    }
    .plan-price {
      font-family: var(--font-mono);
      font-size: 1.9rem;
      font-weight: 800;
      color: var(--oat-cream);
      margin: 10px 0 4px;
    }
    .plan-credit {
      font-family: var(--font-mono);
      font-size: 0.96rem;
      font-weight: 700;
      color: var(--matrix-glow);
      margin-bottom: 10px;
    }
    .plan-meta { font-family: var(--font-mono); font-size: 0.76rem; color: var(--muted-sage); }
    .two-col {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 18px;
      margin-bottom: 22px;
    }
    .selector-row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin: 8px 0 12px;
    }
    @media (max-width: 540px) {
      .selector-row { grid-template-columns: 1fr; }
    }
    select.input {
      appearance: none;
      background-color: rgba(4, 11, 8, 0.92);
      color: var(--oat-cream);
      cursor: pointer;
    }
    .step-label {
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 700;
      color: var(--caramel-gold);
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }
    .copy-box {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 11px 12px;
      margin: 8px 0 14px;
      background: rgba(4, 11, 8, 0.9);
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
      word-break: break-all;
    }
    .field-label {
      display: block;
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--mint-cream);
      margin: 12px 0 6px;
    }
    .full-input { width: 100%; }
    .msg-preview {
      padding: 10px 12px;
      border-radius: 8px;
      background: rgba(4, 11, 8, 0.85);
      border: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--muted-sage);
      word-break: break-all;
      margin: 8px 0 14px;
    }
    .result-box {
      display: none;
      margin-top: 16px;
      padding: 16px;
      border-radius: 10px;
      border: 1px solid var(--matrix-glow);
      background: rgba(0, 168, 98, 0.14);
    }
    .result-box.show { display: block; }
    .result-err {
      border-color: rgba(255, 99, 99, 0.55);
      background: rgba(255, 99, 99, 0.12);
      color: #ffb3b3;
    }
    .minted-key {
      font-family: var(--font-mono);
      font-size: 0.92rem;
      font-weight: 800;
      color: var(--matrix-glow);
      background: rgba(4, 11, 8, 0.92);
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border-strong);
      word-break: break-all;
      margin: 10px 0;
    }
    details.manual-sig { margin-top: 12px; font-size: 0.82rem; color: var(--muted-sage); }
    details.manual-sig summary { cursor: pointer; font-family: var(--font-mono); color: var(--mint-cream); }
  `;

  const planCardsHtml = BASEGUARD_CREDIT_PLANS.map((plan, idx) => {
    const badge =
      plan.id === "builder"
        ? '<span class="pill pill-green">MOST POPULAR</span>'
        : plan.id === "pro"
          ? '<span class="pill pill-gold">BEST VALUE</span>'
          : '<span class="pill pill-green">STARTER</span>';
    return `
      <article class="card plan-card ${idx === 1 ? "selected" : ""}" data-plan-id="${escapeHtml(plan.id)}" data-price="${plan.priceUsdc}" data-credit="${plan.creditUsd.toFixed(2)}" data-bonus="${plan.bonusPercent}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong style="font-size:1.02rem;">${escapeHtml(plan.name)}</strong>
          ${badge}
        </div>
        <div class="plan-price">$${plan.priceUsdc} <small style="font-size:0.8rem;color:var(--muted-sage);">USD</small></div>
        <div class="plan-credit">&rarr; $${plan.creditUsd.toFixed(2)} Credit (+${plan.bonusPercent}% Bonus)</div>
        <div class="plan-meta">~${plan.approxMicroCalls.toLocaleString("en-US")} Live Radar refreshes ($0.002 ea)</div>
      </article>
    `;
  }).join("");

  const bodyHtml = `
    <section class="hero">
      <span class="pill pill-green">MULTI-CHAIN PREPAID CHECKOUT · 9 EVM + SOLANA + TRON · ${depositRailCount} DEPOSIT RAILS · INSTANT API KEY</span>
      <h1>Prepaid <em>Multi-Chain API Credits</em></h1>
      <p>Fund a single <code>bg_live_...</code> API key starting at <strong>$1</strong> with <strong>USDC, USDT, ETH, BNB, POL, AVAX, or SOL across 9 EVM mainnets + Solana + TRON</strong> (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain, Solana, TRON TRC-20 USDT). Unlock all 8 rows per tab on <a href="/radar">/radar</a> ($0.002/refresh) and access all ${CATALOG_PAID_ENDPOINT_COUNT} BaseGuard paid APIs with up to +15% deposit bonus and zero monthly lock-in.</p>
    </section>

    <section class="plans-grid" aria-label="Prepaid Credit Plans">
      ${planCardsHtml}
    </section>

    <section class="two-col">
      <div class="card">
        <div class="step-label">Step 1 · Deposit Crypto (9 EVM Mainnets + Solana + TRON · ${depositRailCount} rails)</div>
        <h2 style="margin:6px 0 10px;font-size:1.15rem;">Send <span id="selected-amount">$10</span> <span id="selected-asset-label">USDC</span> on <span id="selected-chain-label">Base</span></h2>
        <p style="margin:0 0 10px;color:var(--mint-cream);font-size:0.88rem;">
          Pick any of the <strong>11 supported networks (9 EVM + Solana + TRON)</strong> and send <strong>USDC, USDT (incl. TRC-20 on TRON), or native coin (ETH / BNB / POL / AVAX / SOL)</strong> to the displayed BaseGuard deposit address below. Minimum deposit: <strong>$1.00 USD</strong>. Redeem within 24 hours.
        </p>

        <div class="selector-row">
          <div>
            <label class="field-label" for="depositChain" style="margin-top:4px;">Deposit Network</label>
            <select id="depositChain" class="input full-input" aria-label="Deposit Network">
              ${chainOptionsHtml}
            </select>
          </div>
          <div>
            <label class="field-label" for="depositAsset" style="margin-top:4px;">Deposit Asset</label>
            <select id="depositAsset" class="input full-input" aria-label="Deposit Asset">
              ${defaultAssetOptionsHtml}
            </select>
          </div>
        </div>

        <div id="native-amount-wrap" style="display:none;">
          <label class="field-label" for="native-amount-input" id="native-amount-label">Native ETH Amount to Send (1-Click Wallet Pay)</label>
          <input id="native-amount-input" class="input full-input" type="text" value="0.004" autocomplete="off" />
          <div style="font-family:var(--font-mono);font-size:0.71rem;color:var(--muted-sage);margin-top:4px;">
            Credited at live USD spot value on confirmation (must equal &ge; $1.00 USD).
          </div>
        </div>

        <div style="display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 10px;">
          <button id="metamask-pay-btn" class="btn btn-primary" style="width:100%;padding:12px 16px;font-size:0.86rem;" type="button">1-Click Pay $10 USDC on Base &rarr; Instant Key</button>
        </div>

        <div style="font-family:var(--font-mono);font-size:0.74rem;color:var(--muted-sage);margin-bottom:12px;">
          Selected pack: <strong id="selected-summary" style="color:var(--matrix-glow);">$10 USD &rarr; $10.50 (+5%)</strong> · Auto-switches network &amp; unlocks <a href="/radar">/radar</a> immediately.<br/>
          Prefer push alerts in Telegram? <a href="${TELEGRAM_RADAR_BOT_URL}" target="_blank" rel="noopener noreferrer">Open @BaseGuardRadarBot</a>
        </div>

        <details id="manual-deposit-details" class="manual-sig" open>
          <summary>Manual Transfer Details (Exchange / Mobile Wallet / Solana / TRON)</summary>
          <div class="field-label" id="deposit-address-label">Unified Multi-Chain Deposit Address (payTo · All 9 EVM Chains)</div>
          <p class="credits-fee-warn" id="creditsFeeWarn" style="margin:8px 0 10px;font-size:0.8rem;color:#f6d58c;">Send the <b>exact</b> amount shown for your pack — if withdrawing from an exchange, add the withdrawal fee on top so the net received matches (minimum $1.00 credited).</p>
          <div class="copy-box">
            <code id="deposit-address">${escapeHtml(config.payTo)}</code>
            <button class="btn btn-ghost" id="copy-address-btn" type="button">Copy</button>
          </div>

          <div class="field-label" id="contract-field-label">Base USDC Token Contract (6 decimals)</div>
          <div class="copy-box" id="contract-copy-box">
            <code id="usdc-contract">${escapeHtml(config.networkMeta.usdcAddress)}</code>
            <button class="btn btn-ghost" id="copy-usdc-btn" type="button">Copy</button>
          </div>
        </details>
      </div>

      <div class="card">
        <div class="step-label">Step 2 · Sign Ownership &amp; Mint Key</div>
        <h2 style="margin:6px 0 10px;font-size:1.15rem;">Claim Your Instant <code>bg_live_...</code> Key</h2>
        <p style="margin:0 0 8px;color:var(--mint-cream);font-size:0.88rem;">
          Already sent USDC, USDT, ETH, BNB, POL, or AVAX on any of the 9 EVM chains, or TRC-20 USDT on TRON? Select the deposit chain &amp; asset, paste your confirmed tx hash, and sign the EIP-191 ownership message with the same wallet.
        </p>

        <div class="selector-row">
          <div>
            <label class="field-label" for="claimChain" style="margin-top:4px;">Deposit Network</label>
            <select id="claimChain" class="input full-input" aria-label="Claim Deposit Network">
              ${chainOptionsHtml}
            </select>
          </div>
          <div>
            <label class="field-label" for="claimAsset" style="margin-top:4px;">Deposit Asset</label>
            <select id="claimAsset" class="input full-input" aria-label="Claim Deposit Asset">
              ${defaultAssetOptionsHtml}
            </select>
          </div>
        </div>

        <label class="field-label" for="tx-hash-input">Confirmed Deposit Tx Hash (0x...)</label>
        <input id="tx-hash-input" class="input full-input" type="text" placeholder="0x..." autocomplete="off" />

        <div class="field-label">EIP-191 Message to Sign (K1 Payer Binding)</div>
        <div id="sign-message-preview" class="msg-preview">BaseGuard Credit Topup: &lt;lowercase_txhash&gt;:new</div>

        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <button id="wallet-sign-claim-btn" class="btn btn-primary" type="button">Connect Wallet, Sign &amp; Mint Key</button>
        </div>

        <details class="manual-sig">
          <summary>Or submit a manually signed EIP-191 signature (CLI / Hardware Wallet)</summary>
          <label class="field-label" for="manual-sig-input">65-byte EIP-191 Signature (0x...)</label>
          <input id="manual-sig-input" class="input full-input" type="text" placeholder="0x... (130 hex chars)" autocomplete="off" />
          <div style="margin-top:10px;">
            <button id="manual-submit-btn" class="btn btn-ghost" type="button">Submit Tx + Signature</button>
          </div>
        </details>

        <div id="topup-result" class="result-box" aria-live="polite"></div>
      </div>
    </section>

    <section class="card">
      <div class="step-label">Existing Key Lookup</div>
      <h2 style="margin:6px 0 10px;font-size:1.08rem;">Check Prepaid API Key Balance</h2>
      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
        <input id="balance-key-input" class="input" style="flex:1 1 280px;" type="password" placeholder="Paste bg_live_... API key" autocomplete="off" />
        <button id="check-balance-btn" class="btn btn-ghost" type="button">Check Balance</button>
      </div>
      <div id="balance-result" style="margin-top:10px;font-family:var(--font-mono);font-size:0.8rem;color:var(--mint-cream);"></div>
    </section>
  `;

  const inlineScript = `
    (function () {
      const STORAGE_KEY = "baseguard_api_key";
      const DEPOSIT_MATRIX = ${serializedMatrix};
      const NATIVE_ESTIMATE_USD = { ETH: 2500, BNB: 600, POL: 0.35, AVAX: 22, SOL: 140 };
      const EVM_ADD_CHAIN_PARAMS = {
        8453: { chainId: "0x2105", chainName: "Base", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: ["https://mainnet.base.org"], blockExplorerUrls: ["https://basescan.org"] },
        56: { chainId: "0x38", chainName: "BNB Smart Chain", nativeCurrency: { name: "BNB", symbol: "BNB", decimals: 18 }, rpcUrls: ["https://bsc-dataseed.binance.org"], blockExplorerUrls: ["https://bscscan.com"] },
        42161: { chainId: "0xa4b1", chainName: "Arbitrum One", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: ["https://arb1.arbitrum.io/rpc"], blockExplorerUrls: ["https://arbiscan.io"] },
        137: { chainId: "0x89", chainName: "Polygon", nativeCurrency: { name: "POL", symbol: "POL", decimals: 18 }, rpcUrls: ["https://polygon-rpc.com"], blockExplorerUrls: ["https://polygonscan.com"] },
        10: { chainId: "0xa", chainName: "OP Mainnet", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: ["https://mainnet.optimism.io"], blockExplorerUrls: ["https://optimistic.etherscan.io"] },
        43114: { chainId: "0xa86a", chainName: "Avalanche C-Chain", nativeCurrency: { name: "AVAX", symbol: "AVAX", decimals: 18 }, rpcUrls: ["https://api.avax.network/ext/bc/C/rpc"], blockExplorerUrls: ["https://snowtrace.io"] },
      };

      const planCards = Array.from(document.querySelectorAll(".plan-card"));
      const selectedAmount = document.getElementById("selected-amount");
      const selectedAssetLabel = document.getElementById("selected-asset-label");
      const selectedChainLabel = document.getElementById("selected-chain-label");
      const selectedSummary = document.getElementById("selected-summary");
      const depositChainSel = document.getElementById("depositChain");
      const depositAssetSel = document.getElementById("depositAsset");
      const claimChainSel = document.getElementById("claimChain");
      const claimAssetSel = document.getElementById("claimAsset");
      const nativeAmountWrap = document.getElementById("native-amount-wrap");
      const nativeAmountLabel = document.getElementById("native-amount-label");
      const nativeAmountInput = document.getElementById("native-amount-input");
      const contractFieldLabel = document.getElementById("contract-field-label");
      const copyAddressBtn = document.getElementById("copy-address-btn");
      const copyUsdcBtn = document.getElementById("copy-usdc-btn");
      const depositAddressLabel = document.getElementById("deposit-address-label");
      const depositAddressEl = document.getElementById("deposit-address");
      const depositAddress = depositAddressEl.textContent.trim();
      const contractCodeEl = document.getElementById("usdc-contract");
      const metamaskPayBtn = document.getElementById("metamask-pay-btn");
      const txHashInput = document.getElementById("tx-hash-input");
      const msgPreview = document.getElementById("sign-message-preview");
      const walletSignBtn = document.getElementById("wallet-sign-claim-btn");
      const manualSigInput = document.getElementById("manual-sig-input");
      const manualSubmitBtn = document.getElementById("manual-submit-btn");
      const topupResult = document.getElementById("topup-result");
      const balanceKeyInput = document.getElementById("balance-key-input");
      const checkBalanceBtn = document.getElementById("check-balance-btn");
      const balanceResult = document.getElementById("balance-result");

      let currentPlanPrice = 10;
      const initiallySelected = document.querySelector(".plan-card.selected");
      if (initiallySelected) {
        const initPrice = Number(initiallySelected.getAttribute("data-price") || "10");
        if (Number.isFinite(initPrice) && initPrice > 0) currentPlanPrice = initPrice;
      }

      function esc(v) {
        return String(v == null ? "" : v)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function getChainEntry(chainKey) {
        return DEPOSIT_MATRIX.find(function (c) { return c.chain === chainKey; }) || DEPOSIT_MATRIX[0];
      }

      function getAssetEntry(chainEntry, assetKey) {
        return chainEntry.assets.find(function (a) { return a.asset === assetKey; }) || chainEntry.assets[0];
      }

      function populateAssetSelect(selectEl, chainEntry, preferredAsset) {
        const prev = preferredAsset || selectEl.value;
        selectEl.innerHTML = "";
        for (const a of chainEntry.assets) {
          const opt = document.createElement("option");
          opt.value = a.asset;
          opt.textContent = a.asset === "native"
            ? "Native " + a.symbol + " (Gas Coin)"
            : a.symbol + " (" + (chainEntry.chain === "solana" ? "SPL" : chainEntry.chain === "tron" ? "TRC-20" : "ERC-20") + ", " + a.decimals + " decimals)";
          selectEl.appendChild(opt);
        }
        const match = chainEntry.assets.find(function (a) { return a.asset === prev; });
        selectEl.value = match ? match.asset : chainEntry.assets[0].asset;
      }

      function estimateNativeCoinAmount(symbol, usdAmount) {
        const refPrice = NATIVE_ESTIMATE_USD[symbol] || 100;
        const est = (usdAmount * 1.05) / refPrice;
        return est >= 1 ? est.toFixed(4) : est.toFixed(6);
      }

      function getDefaultPayBtnLabel() {
        const chainEntry = getChainEntry(depositChainSel.value);
        const assetEntry = getAssetEntry(chainEntry, depositAssetSel.value);
        return "1-Click Pay $" + currentPlanPrice + " " + assetEntry.symbol + " on " + chainEntry.label + " -> Instant Key";
      }

      function refreshStep1Ui() {
        const chainEntry = getChainEntry(depositChainSel.value);
        const assetEntry = getAssetEntry(chainEntry, depositAssetSel.value);
        selectedChainLabel.textContent = chainEntry.label;
        selectedAssetLabel.textContent = assetEntry.symbol;
        const activePayTo = chainEntry.payTo || depositAddress;
        depositAddressEl.textContent = activePayTo;
        if (depositAddressLabel) {
          depositAddressLabel.textContent = chainEntry.chain === "solana"
            ? "BaseGuard Solana Treasury Address (SPL USDC & Native SOL)"
            : chainEntry.chain === "tron"
              ? "BaseGuard TRON Treasury Address (TRC-20 USDT only — send on the TRON network)"
              : "Unified Multi-Chain Deposit Address (payTo · All 9 EVM Chains)";
        }
        metamaskPayBtn.style.display = (chainEntry.chain === "solana" || chainEntry.chain === "tron") ? "none" : "";
        if (!metamaskPayBtn.disabled) {
          metamaskPayBtn.textContent = getDefaultPayBtnLabel();
        }

        if (assetEntry.asset === "native") {
          nativeAmountWrap.style.display = "block";
          nativeAmountLabel.textContent = "Native " + assetEntry.symbol + " Amount to Send";
          nativeAmountInput.value = estimateNativeCoinAmount(assetEntry.symbol, currentPlanPrice);
          contractFieldLabel.textContent = chainEntry.label + " Native " + assetEntry.symbol + " Transfer";
          contractCodeEl.textContent = "Send native " + assetEntry.symbol + " directly to " + activePayTo;
          copyUsdcBtn.style.display = "none";
        } else {
          nativeAmountWrap.style.display = "none";
          contractFieldLabel.textContent = chainEntry.label + " " + assetEntry.symbol + " " + (chainEntry.chain === "solana" ? "SPL Mint" : chainEntry.chain === "tron" ? "TRC-20 Contract" : "Token Contract") + " (" + assetEntry.decimals + " decimals)";
          contractCodeEl.textContent = assetEntry.contractAddress || "";
          copyUsdcBtn.style.display = "";
        }
      }

      depositChainSel.addEventListener("change", function () {
        const chainEntry = getChainEntry(depositChainSel.value);
        populateAssetSelect(depositAssetSel, chainEntry, depositAssetSel.value);
        claimChainSel.value = chainEntry.chain;
        populateAssetSelect(claimAssetSel, chainEntry, depositAssetSel.value);
        refreshStep1Ui();
      });

      depositAssetSel.addEventListener("change", function () {
        const chainEntry = getChainEntry(depositChainSel.value);
        claimChainSel.value = chainEntry.chain;
        populateAssetSelect(claimAssetSel, chainEntry, depositAssetSel.value);
        refreshStep1Ui();
      });

      claimChainSel.addEventListener("change", function () {
        const chainEntry = getChainEntry(claimChainSel.value);
        populateAssetSelect(claimAssetSel, chainEntry, claimAssetSel.value);
      });

      async function copyText(text, btn) {
        try {
          await navigator.clipboard.writeText(text);
          const prev = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(function () { btn.textContent = prev; }, 1600);
        } catch (_) {
          btn.textContent = "Select & Copy";
        }
      }

      copyAddressBtn.addEventListener("click", function () { copyText(depositAddressEl.textContent.trim(), copyAddressBtn); });
      copyUsdcBtn.addEventListener("click", function () { copyText(contractCodeEl.textContent.trim(), copyUsdcBtn); });

      function selectPlanCard(card) {
        if (!card) return;
        for (const c of planCards) c.classList.remove("selected");
        card.classList.add("selected");
        const p = card.getAttribute("data-price");
        const cr = card.getAttribute("data-credit");
        const b = card.getAttribute("data-bonus");
        currentPlanPrice = Number(p || "10");
        selectedAmount.textContent = "$" + p;
        selectedSummary.textContent = "$" + p + " USD -> $" + cr + (Number(b) > 0 ? " (+" + b + "%)" : " (500 refreshes)");
        refreshStep1Ui();
      }

      for (const card of planCards) {
        card.addEventListener("click", function () { selectPlanCard(card); });
      }

      // Auto-select plan from ?plan=micro-1 or when arriving from /radar CTA
      (function applyInitialPlanFromQuery() {
        const qs = new URLSearchParams(window.location.search);
        const reqPlan = (qs.get("plan") || "").trim().toLowerCase();
        const src = (qs.get("src") || "").trim().toLowerCase();
        const targetId = reqPlan || (src.startsWith("radar") ? "micro-1" : "");
        if (!targetId) return;
        const match = planCards.find(function (c) {
          return (c.getAttribute("data-plan-id") || "").toLowerCase() === targetId;
        });
        if (match) selectPlanCard(match);
      })();

      function buildSignMessage(txHash, chain) {
        const clean = txHash.trim();
        if (chain === "tron") return "BaseGuard Credit Topup: " + clean.toLowerCase().replace(/^0x/, "") + ":new";
        return "BaseGuard Credit Topup: " + (chain === "solana" ? clean : clean.toLowerCase()) + ":new";
      }

      function updateMessagePreview() {
        const tx = txHashInput.value.trim();
        const ch = claimChainSel.value;
        const validEvm = /^0x[a-fA-F0-9]{64}$/.test(tx);
        const validSol = ch === "solana" && /^[1-9A-HJ-NP-Za-km-z]{64,96}$/.test(tx);
        const validTron = ch === "tron" && /^(0x)?[a-fA-F0-9]{64}$/.test(tx);
        msgPreview.textContent = (ch === "tron" ? validTron : (validEvm && ch !== "solana") || validSol)
          ? buildSignMessage(tx, ch)
          : "BaseGuard Credit Topup: <lowercase_txhash>:new";
      }
      txHashInput.addEventListener("input", updateMessagePreview);
      claimChainSel.addEventListener("change", updateMessagePreview);

      function showError(msg) {
        topupResult.className = "result-box result-err show";
        topupResult.textContent = msg;
      }

      function showStatus(msg) {
        topupResult.className = "result-box show";
        topupResult.textContent = msg;
      }

      function showSuccess(data) {
        topupResult.className = "result-box show";
        const key = String(data.apiKey || "");
        if (key) {
          try { localStorage.setItem(STORAGE_KEY, key); } catch (_) {}
        }
        const balNum = data.balanceUsd != null && data.balanceUsd !== "" ? Number(data.balanceUsd) : NaN;
        const bal = Number.isFinite(balNum) ? "$" + balNum.toFixed(4) : "";
        const bonusNum = data.bonusPercent != null && data.bonusPercent !== "" ? Number(data.bonusPercent) : NaN;
        const bonus = Number.isFinite(bonusNum) && bonusNum > 0 ? " (+" + bonusNum + "% bonus)" : "";
        topupResult.innerHTML =
          '<div style="font-family:var(--font-mono);font-size:0.78rem;color:var(--matrix-glow);font-weight:700;">API KEY MINTED' + (bal ? ' · BALANCE ' + esc(bal) : '') + esc(bonus) + '</div>'
          + '<div class="minted-key" id="minted-api-key">' + esc(key) + '</div>'
          + '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">'
          + '<button class="btn btn-ghost" id="copy-minted-btn" type="button">Copy API Key</button>'
          + '<button class="btn btn-primary" id="save-open-radar-btn" type="button">Save Key &amp; Open Live Radar &rarr;</button>'
          + '</div>';
        document.getElementById("copy-minted-btn").addEventListener("click", function (ev) {
          copyText(key, ev.currentTarget);
        });
        document.getElementById("save-open-radar-btn").addEventListener("click", function () {
          try { localStorage.setItem(STORAGE_KEY, key); } catch (_) {}
          window.location.href = "/radar";
        });
      }

      function encodeErc20Transfer(toAddr, usdAmount, decimals) {
        const dec = Number(decimals);
        if (!Number.isInteger(dec) || dec < 2) throw new Error("Unsupported token decimals");
        const cents = BigInt(Math.round(Number(usdAmount) * 100));
        const rawUnits = cents * (10n ** BigInt(dec - 2));
        const toPadded = toAddr.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
        const amtPadded = rawUnits.toString(16).padStart(64, "0");
        return "0xa9059cbb" + toPadded + amtPadded;
      }

      function decimalToHexWei(decStr) {
        const cleaned = String(decStr || "").trim();
        if (!/^\\d+(\\.\\d+)?$/.test(cleaned)) return null;
        const parts = cleaned.split(".");
        const whole = BigInt(parts[0] || "0");
        const fracRaw = (parts[1] || "").slice(0, 18).padEnd(18, "0");
        const frac = BigInt(fracRaw || "0");
        const wei = whole * (10n ** 18n) + frac;
        if (wei <= 0n) return null;
        return "0x" + wei.toString(16);
      }

      async function submitTopup(txHash, signature, message, chain, asset, maxAttempts) {
        const attempts = maxAttempts || 1;
        const headers = { "Content-Type": "application/json", Accept: "application/json" };
        const urlParams = new URLSearchParams(window.location.search);
        const attrSrc = urlParams.get("src") || urlParams.get("utm_source");
        if (attrSrc) headers["X-BaseGuard-Source"] = attrSrc;

        for (let i = 0; i < attempts; i++) {
          const res = await fetch("/api/v1/credits/topup", {
            method: "POST",
            headers: headers,
            body: JSON.stringify({
              txHash: txHash,
              signature: signature,
              message: message,
              chain: chain,
              asset: asset,
            }),
          });
          const json = await res.json().catch(function () { return {}; });
          if (res.ok) {
            showSuccess(json);
            return;
          }
          const retryable = json && (json.code === "TX_NOT_FOUND" || json.error === "DEPOSIT_TX_UNVERIFIED");
          if (retryable && i + 1 < attempts) {
            showStatus("Waiting for on-chain confirmation on " + chain + " (attempt " + (i + 2) + "/" + attempts + ")...");
            await new Promise(function (r) { setTimeout(r, 2500); });
            continue;
          }
          showError((json && json.message) ? json.message : "Topup failed (HTTP " + res.status + ").");
          return;
        }
      }

      metamaskPayBtn.addEventListener("click", async function () {
        if (!window.ethereum || typeof window.ethereum.request !== "function") {
          showError("No browser wallet detected in this browser. On mobile, open this page inside MetaMask, Coinbase Wallet, or Trust Wallet — or send from any wallet/exchange to the deposit address above and claim your key in Step 2.");
          return;
        }
        const chainEntry = getChainEntry(depositChainSel.value);
        const assetEntry = getAssetEntry(chainEntry, depositAssetSel.value);
        const hexChainId = "0x" + Number(chainEntry.chainId).toString(16);

        metamaskPayBtn.disabled = true;
        metamaskPayBtn.textContent = "Switching Network...";
        try {
          const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
          const account = Array.isArray(accounts) && accounts[0] ? accounts[0] : null;
          if (!account) {
            showError("No wallet account selected.");
            return;
          }

          try {
            await window.ethereum.request({
              method: "wallet_switchEthereumChain",
              params: [{ chainId: hexChainId }],
            });
          } catch (switchErr) {
            const addParams = EVM_ADD_CHAIN_PARAMS[Number(chainEntry.chainId)];
            if (switchErr && (switchErr.code === 4902 || switchErr.code === -32603) && addParams) {
              await window.ethereum.request({
                method: "wallet_addEthereumChain",
                params: [addParams],
              });
            } else {
              throw switchErr;
            }
          }

          let txParams;
          if (assetEntry.asset === "native") {
            const hexWei = decimalToHexWei(nativeAmountInput.value);
            if (!hexWei) {
              showError("Enter a valid positive native " + assetEntry.symbol + " amount.");
              return;
            }
            txParams = { from: account, to: depositAddress, value: hexWei };
          } else {
            const data = encodeErc20Transfer(depositAddress, currentPlanPrice, assetEntry.decimals);
            txParams = { from: account, to: assetEntry.contractAddress, data: data };
          }

          metamaskPayBtn.textContent = "Confirm Deposit in Wallet...";
          const txHash = await window.ethereum.request({
            method: "eth_sendTransaction",
            params: [txParams],
          });

          if (typeof txHash !== "string" || !/^0x[a-fA-F0-9]{64}$/.test(txHash)) {
            showError("Wallet did not return a valid transaction hash.");
            return;
          }

          txHashInput.value = txHash;
          claimChainSel.value = chainEntry.chain;
          populateAssetSelect(claimAssetSel, chainEntry, assetEntry.asset);
          updateMessagePreview();

          metamaskPayBtn.textContent = "Sign Ownership Message...";
          const message = buildSignMessage(txHash, chainEntry.chain);
          const signature = await window.ethereum.request({
            method: "personal_sign",
            params: [message, account],
          });

          metamaskPayBtn.textContent = "Verifying On-Chain...";
          showStatus("Deposit broadcast (" + txHash.slice(0, 12) + "...). Verifying on " + chainEntry.label + "...");
          await submitTopup(txHash, signature, message, chainEntry.chain, assetEntry.asset, 6);
        } catch (err) {
          showError(err && err.message ? err.message : "Wallet payment or signing cancelled.");
        } finally {
          metamaskPayBtn.disabled = false;
          metamaskPayBtn.textContent = getDefaultPayBtnLabel();
        }
      });

      walletSignBtn.addEventListener("click", async function () {
        const txHash = txHashInput.value.trim();
        const chain = claimChainSel.value;
        const asset = claimAssetSel.value;
        const isSol = chain === "solana";
        const isTron = chain === "tron";
        const badHash = isSol ? !/^[1-9A-HJ-NP-Za-km-z]{64,96}$/.test(txHash) : isTron ? !/^(0x)?[a-fA-F0-9]{64}$/.test(txHash) : !/^0x[a-fA-F0-9]{64}$/.test(txHash);
        if (badHash) {
          showError(isSol
            ? "Enter a valid base58 Solana deposit transaction signature first."
            : isTron
              ? "Enter a valid 64-hex TRON transaction hash first."
              : "Enter a valid 0x-prefixed 64-hex EVM deposit transaction hash first.");
          return;
        }
        walletSignBtn.disabled = true;
        walletSignBtn.textContent = "Waiting for Wallet...";
        try {
          const message = buildSignMessage(txHash, chain);
          let signature = "";
          if (isTron) {
            const tronWeb = window.tronWeb || (window.tronLink && window.tronLink.tronWeb);
            if (!tronWeb || !tronWeb.trx || typeof tronWeb.trx.signMessageV2 !== "function") {
              showError("No TRON wallet (TronLink) detected. Sign the message with your TRON wallet and submit the signature below.");
              return;
            }
            signature = await tronWeb.trx.signMessageV2(message);
          } else if (isSol) {
            const solProvider = window.solana || (window.phantom && window.phantom.solana);
            if (!solProvider || typeof solProvider.signMessage !== "function") {
              showError("No Solana wallet (Phantom / Solflare) detected. Submit a manual Ed25519 signature below.");
              return;
            }
            if (typeof solProvider.connect === "function") await solProvider.connect();
            const encoded = new TextEncoder().encode(message);
            const signed = await solProvider.signMessage(encoded, "utf8");
            const rawSig = signed && signed.signature ? signed.signature : signed;
            signature = "0x" + Array.from(new Uint8Array(rawSig)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
          } else {
            if (!window.ethereum || typeof window.ethereum.request !== "function") {
              showError("No browser wallet detected in this browser. On mobile, open this page inside MetaMask, Coinbase Wallet, or Trust Wallet to sign — or submit a manual EIP-191 signature below.");
              return;
            }
            const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
            const account = Array.isArray(accounts) && accounts[0] ? accounts[0] : null;
            if (!account) {
              showError("No wallet account selected.");
              return;
            }
            signature = await window.ethereum.request({
              method: "personal_sign",
              params: [message, account],
            });
          }
          walletSignBtn.textContent = "Verifying On-Chain...";
          await submitTopup(txHash, signature, message, chain, asset, 1);
        } catch (err) {
          showError(err && err.message ? err.message : "Wallet signing cancelled or failed.");
        } finally {
          walletSignBtn.disabled = false;
          walletSignBtn.textContent = "Connect Wallet, Sign & Mint Key";
        }
      });

      manualSubmitBtn.addEventListener("click", async function () {
        const txHash = txHashInput.value.trim();
        const sig = manualSigInput.value.trim();
        const chain = claimChainSel.value;
        const asset = claimAssetSel.value;
        const isSol = chain === "solana";
        const isTron = chain === "tron";
        const badHash = isSol ? !/^[1-9A-HJ-NP-Za-km-z]{64,96}$/.test(txHash) : isTron ? !/^(0x)?[a-fA-F0-9]{64}$/.test(txHash) : !/^0x[a-fA-F0-9]{64}$/.test(txHash);
        if (badHash) {
          showError(isSol
            ? "Enter a valid base58 Solana deposit transaction signature."
            : isTron
              ? "Enter a valid 64-hex TRON transaction hash."
              : "Enter a valid 0x-prefixed 64-hex EVM deposit transaction hash.");
          return;
        }
        const badSig = isSol ? sig.length < 32 : isTron ? !/^(0x)?[a-fA-F0-9]{130}$/.test(sig) : !/^0x[a-fA-F0-9]{130}$/.test(sig);
        if (badSig) {
          showError(isSol
            ? "Enter a valid Solana Ed25519 signature (hex, base64, or base58)."
            : isTron
              ? "Enter a valid 65-byte TRON message signature (130 hex chars)."
              : "Enter a valid 65-byte 0x-prefixed EIP-191 signature.");
          return;
        }
        manualSubmitBtn.disabled = true;
        try {
          await submitTopup(txHash, sig, buildSignMessage(txHash, chain), chain, asset, 1);
        } finally {
          manualSubmitBtn.disabled = false;
        }
      });

      checkBalanceBtn.addEventListener("click", async function () {
        const key = balanceKeyInput.value.trim();
        if (!key) {
          balanceResult.textContent = "Enter a bg_live_... API key to check balance.";
          return;
        }
        balanceResult.textContent = "Checking...";
        try {
          const res = await fetch("/api/v1/credits/balance", {
            headers: { "X-API-Key": key, Accept: "application/json" },
          });
          const json = await res.json().catch(function () { return {}; });
          if (!res.ok) {
            balanceResult.textContent = (json && json.message) ? json.message : "Key not found (HTTP " + res.status + ").";
            return;
          }
          balanceResult.textContent =
            "Key " + (json.keyPrefix || "") + "... · Balance: $" + Number(json.balanceUsd || 0).toFixed(4)
            + " · Total Calls: " + Number(json.totalCalls || 0);
        } catch (_) {
          balanceResult.textContent = "Failed to check balance.";
        }
      });

      balanceKeyInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          checkBalanceBtn.click();
        }
      });

      refreshStep1Ui();
    })();
  `;

  return renderAppShell({
    title: "BaseGuard Multi-Chain Prepaid Credits — 9 EVM Chains + Solana & Instant API Key",
    description:
      `Self-serve multi-chain prepaid API key checkout across 9 EVM mainnets + Solana (${depositRailCount} deposit rails: USDC, USDT incl. TRC-20 on TRON, ETH, BNB, POL, AVAX, SOL) starting at $1.`,
    canonicalUrl: `${config.publicBaseUrl}/credits`,
    config,
    activeNav: "credits",
    extraStyles,
    bodyHtml,
    inlineScript,
  });
}
