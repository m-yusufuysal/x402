import crypto from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Express, NextFunction, Request, Response } from "express";
import { resolvePersistentFilePath } from "./storage.js";

export type LoyaltyTier = "Bronze" | "Silver" | "Gold" | "Whale";

export interface NextCallSuggestion {
  endpoint: string;
  method: "GET" | "POST";
  priceUsd: string;
  reason: string;
  exampleBody?: Record<string, unknown>;
}

export interface BuyerRetentionHandle {
  getProfile: (buyerId: string) => BuyerProfile | null;
  getBuyerTier: (buyerId: string) => LoyaltyTier;
  getBuyerRebatePercent: (buyerId: string) => number;
}

export function computeRebatePercent(tier: LoyaltyTier): number {
  switch (tier) {
    case "Whale":
      return 15;
    case "Gold":
      return 10;
    case "Silver":
      return 5;
    default:
      return 0;
  }
}

export interface BuyerProfile {
  buyerId: string;
  userAgent: string;
  paidCalls: number;
  probe402Calls: number;
  errorCalls: number;
  tier: LoyaltyTier;
  endpointsPaid: Record<string, number>;
  endpointsProbed: Record<string, number>;
  lastError: { path: string; status: number; at: string } | null;
  firstSeenAt: string;
  lastSeenAt: string;
}

interface PersistedBuyerState {
  buyers: Record<string, BuyerProfile>;
  endpointDrops: Record<string, { status400: number; status503: number; lastAt: string; recentSamples?: string[] }>;
}

// Endpoints whose JSON bodies are safe to enrich with `_agentRetention` (never touches Ed25519 attested risk audits)
const SAFE_JSON_ENRICH_PATHS = new Set([
  "/api/v1/live-token-price",
  "/api/v1/cex-arb-scanner",
  "/api/v1/perp-funding-radar",
  "/api/v1/market-technical-signals",
  "/api/v1/crypto-macro-pulse",
  "/api/v1/prediction-market-odds",
  "/api/v1/solana-token-audit",
  "/api/v1/solana-newpairs-alpha",
  "/api/v1/launch-radar",
  "/api/v1/llm-chat",
  "/api/v1/agent-web-search",
  "/api/v1/clean-extract",
  "/api/v1/ai-summarize",
  "/api/v1/ai-rewrite",
  "/api/v1/ai-sentiment",
  "/api/v1/ai-keywords",
  "/api/v1/ai-classify",
  "/api/v1/ai-outline",
  "/api/v1/defi-yield-radar",
  "/api/v1/whale-flow-signal",
  "/api/v1/arb-spread-scanner",
  "/api/v1/pre-trade-bundle",
  "/api/v1/polymarket-arb-detector",
  "/api/v1/perp-liquidation-radar",
  "/api/v1/mev-slippage-simulator",
  "/api/v1/smart-money-pnl",
  "/api/v1/crypto-catalyst-signal",
]);

const NEXT_CALL_GRAPH: Record<string, NextCallSuggestion[]> = {
  "/api/v1/live-token-price": [
    {
      endpoint: "https://baseguard.xyz/api/v1/token-risk-audit",
      method: "POST",
      priceUsd: "$0.004",
      reason: "Verify contract is not a honeypot or upgradeable rug before executing a swap.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/cex-arb-scanner",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Check live cross-exchange spot spread (OKX/Coinbase/Kraken) for arbitrage opportunities.",
    },
  ],
  "/api/v1/cex-arb-scanner": [
    {
      endpoint: "https://baseguard.xyz/api/v1/perp-funding-radar",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Pair spot arbitrage with perpetual futures funding-rate APR (cash-and-carry yield).",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/market-technical-signals",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Confirm 1H RSI(14), EMA20/50, MACD & support/resistance before sizing the trade.",
    },
  ],
  "/api/v1/perp-funding-radar": [
    {
      endpoint: "https://baseguard.xyz/api/v1/cex-arb-scanner",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Find the cheapest spot venue to hedge the perpetual funding position.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/crypto-macro-pulse",
      method: "POST",
      priceUsd: "$0.002",
      reason: "Check market regime and Fear & Greed index for squeeze risk context.",
    },
  ],
  "/api/v1/market-technical-signals": [
    {
      endpoint: "https://baseguard.xyz/api/v1/cex-arb-scanner",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Route execution to the best-priced CEX venue right now.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/perp-funding-radar",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Check perp funding bias & crowded positioning before entry.",
    },
  ],
  "/api/v1/solana-newpairs-alpha": [
    {
      endpoint: "https://baseguard.xyz/api/v1/solana-token-audit",
      method: "POST",
      priceUsd: "$0.004",
      reason: "Check mint/freeze authority and rug risk on discovered Solana SPL tokens.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/live-token-price",
      method: "POST",
      priceUsd: "$0.002",
      reason: "Track live USD price and liquidity updates on shortlisted pairs.",
    },
  ],
  "/api/v1/launch-radar": [
    {
      endpoint: "https://baseguard.xyz/api/v1/token-risk-audit",
      method: "POST",
      priceUsd: "$0.004",
      reason: "Run deterministic bytecode & honeypot audit on newly launched Base tokens.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/whale-flow-signal",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Detect smart-money accumulation vs. distribution on the pool.",
    },
  ],
  "/api/v1/prediction-market-odds": [
    {
      endpoint: "https://baseguard.xyz/api/v1/crypto-macro-pulse",
      method: "POST",
      priceUsd: "$0.002",
      reason: "Correlate crypto prediction odds with real-time BTC/ETH spot & Fear/Greed regime.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/agent-web-search",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Fetch breaking news catalysts driving Polymarket probability shifts.",
    },
  ],
  "/api/v1/solana-token-audit": [
    {
      endpoint: "https://baseguard.xyz/api/v1/pre-trade-bundle",
      method: "POST",
      priceUsd: "$0.006",
      reason: "4-in-1 pre-trade safety, liquidity & risk check in a single atomic call.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/smart-money-pnl",
      method: "POST",
      priceUsd: "$0.015",
      reason: "Check deployer/top-holder wallet profitability & win-rate before sizing a position.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/solana-newpairs-alpha",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Discover high-liquidity newly launched Solana pairs with accumulation signals.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/credits/plans",
      method: "GET",
      priceUsd: "$1.00 USDC",
      reason: "$1.00 USDC starter — 500+ zero-signing-latency prepaid calls, no subscription.",
    },
  ],
  "/api/v1/pre-trade-bundle": [
    {
      endpoint: "https://baseguard.xyz/api/v1/tx-firewall",
      method: "POST",
      priceUsd: "$0.005",
      reason: "Simulate exact swap calldata for drainer approvals & revert risk before broadcasting.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/arb-spread-scanner",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Check cross-DEX spread & Morpho Blue 0%-fee flashloan arbitrage opportunity on the same token.",
    },
  ],
  "/api/v1/polymarket-arb-detector": [
    {
      endpoint: "https://baseguard.xyz/api/v1/prediction-market-odds",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Inspect full outcome odds and volume context for flagged Polymarket arbitrage events.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/crypto-macro-pulse",
      method: "POST",
      priceUsd: "$0.002",
      reason: "Check real-time crypto macro regime and Fear & Greed before sizing prediction arbs.",
    },
  ],
  "/api/v1/perp-liquidation-radar": [
    {
      endpoint: "https://baseguard.xyz/api/v1/perp-funding-radar",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Pair liquidation shock clusters with delta-neutral perpetual funding-rate APR.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/cex-arb-scanner",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Route spot hedges to the tightest cross-exchange CEX venue during squeeze volatility.",
    },
  ],
  "/api/v1/mev-slippage-simulator": [
    {
      endpoint: "https://baseguard.xyz/api/v1/pre-trade-bundle",
      method: "POST",
      priceUsd: "$0.006",
      reason: "Combine MEV slippage sizing with honeypot/rug security & whale order-flow in one atomic call.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/tx-firewall",
      method: "POST",
      priceUsd: "$0.005",
      reason: "Simulate exact swap calldata for revert risk and drainer approvals before submitting.",
    },
  ],
  "/api/v1/smart-money-pnl": [
    {
      endpoint: "https://baseguard.xyz/api/v1/signed-compliance-certificate",
      method: "POST",
      priceUsd: "$0.05",
      reason: "Obtain an Ed25519-signed institutional sanctions & counterparty clearance certificate for this wallet.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/whale-flow-signal",
      method: "POST",
      priceUsd: "$0.003",
      reason: "Inspect real-time buy/sell order-flow pressure on tokens traded by this wallet.",
    },
  ],
  "/api/v1/crypto-catalyst-signal": [
    {
      endpoint: "https://baseguard.xyz/api/v1/perp-liquidation-radar",
      method: "POST",
      priceUsd: "$0.008",
      reason: "Check whether breaking catalysts align with crowded perp positioning and squeeze clusters.",
    },
    {
      endpoint: "https://baseguard.xyz/api/v1/signed-price-attestation",
      method: "POST",
      priceUsd: "$0.05",
      reason: "Lock a quorum-verified Ed25519 spot price proof for settlement or audit trails.",
    },
  ],
};

const DEFAULT_NEXT_CALLS: NextCallSuggestion[] = [
  {
    endpoint: "https://baseguard.xyz/api/v1/live-token-price",
    method: "POST",
    priceUsd: "$0.002",
    reason: "Fast multi-chain live token price & liquidity oracle.",
  },
  {
    endpoint: "https://baseguard.xyz/api/v1/cex-arb-scanner",
    method: "POST",
    priceUsd: "$0.003",
    reason: "Real-time BTC/ETH/SOL/DOGE cross-exchange arbitrage scanner.",
  },
];

export function computeLoyaltyTier(paidCalls: number): {
  tier: LoyaltyTier;
  nextTierAt: number | null;
  volumeIncentive: string;
} {
  if (paidCalls >= 100) {
    return {
      tier: "Whale",
      nextTierAt: null,
      volumeIncentive: "Whale tier unlocked: get +15% bonus calls with Prepaid USDC Pro Pack ($50 -> $57.50 credit) via POST /api/v1/credits/quote",
    };
  }
  if (paidCalls >= 20) {
    return {
      tier: "Gold",
      nextTierAt: 100,
      volumeIncentive: "Gold tier: get +10% bonus credits with Prepaid USDC Builder Pack ($25 -> $27.50 credit, zero per-call signing latency) via POST /api/v1/credits/quote",
    };
  }
  if (paidCalls >= 5) {
    return {
      tier: "Silver",
      nextTierAt: 20,
      volumeIncentive: "Silver repeat buyer: get +5% bonus credits ($10 -> $10.50 credit) & skip per-call x402 signing via POST /api/v1/credits/quote",
    };
  }
  return {
    tier: "Bronze",
    nextTierAt: 5,
    volumeIncentive: "Pre-fund $10+ USDC for +5% to +15% bonus calls & faster API key auth via POST /api/v1/credits/quote",
  };
}

class BuyerRetentionStore {
  private readonly buyers = new Map<string, BuyerProfile>();
  private readonly endpointDrops = new Map<string, { status400: number; status503: number; lastAt: string; recentSamples?: string[] }>();
  private readonly persistPath: string;
  private dirty = false;

  constructor(persistPath: string) {
    this.persistPath = persistPath;
    this.load();
  }

  private load(): void {
    try {
      if (!existsSync(this.persistPath)) return;
      const parsed = JSON.parse(readFileSync(this.persistPath, "utf8")) as Partial<PersistedBuyerState>;
      for (const [k, v] of Object.entries(parsed.buyers || {})) {
        this.buyers.set(k, v);
      }
      for (const [k, v] of Object.entries(parsed.endpointDrops || {})) {
        this.endpointDrops.set(k, v);
      }
    } catch {
      // non-fatal
    }
  }

  private save(): void {
    if (!this.dirty) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const obj: PersistedBuyerState = {
        buyers: Object.fromEntries(this.buyers.entries()),
        endpointDrops: Object.fromEntries(this.endpointDrops.entries()),
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(obj, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
      this.dirty = false;
    } catch {
      // non-fatal
    }
  }

  private getOrCreate(buyerId: string, ua: string): BuyerProfile {
    let p = this.buyers.get(buyerId);
    const now = new Date().toISOString();
    if (!p) {
      p = {
        buyerId,
        userAgent: ua.slice(0, 120),
        paidCalls: 0,
        probe402Calls: 0,
        errorCalls: 0,
        tier: "Bronze",
        endpointsPaid: {},
        endpointsProbed: {},
        lastError: null,
        firstSeenAt: now,
        lastSeenAt: now,
      };
      this.buyers.set(buyerId, p);
    }
    p.lastSeenAt = now;
    if (ua && ua.length > 2) p.userAgent = ua.slice(0, 120);
    return p;
  }

  recordEvent(buyerId: string, ua: string, path: string, status: number, sampleHint?: string): BuyerProfile {
    const p = this.getOrCreate(buyerId, ua);
    if (status === 200) {
      p.paidCalls += 1;
      p.endpointsPaid[path] = (p.endpointsPaid[path] || 0) + 1;
      p.tier = computeLoyaltyTier(p.paidCalls).tier;
    } else if (status === 402) {
      p.probe402Calls += 1;
      p.endpointsProbed[path] = (p.endpointsProbed[path] || 0) + 1;
    } else if (status === 400 || status === 503 || status >= 500) {
      p.errorCalls += 1;
      p.lastError = { path, status, at: new Date().toISOString() };
      const cur = this.endpointDrops.get(path) || { status400: 0, status503: 0, lastAt: "", recentSamples: [] };
      if (status === 400) cur.status400 += 1;
      if (status === 503) cur.status503 += 1;
      cur.lastAt = new Date().toISOString();
      if (sampleHint) {
        const list = cur.recentSamples || [];
        list.push(`${status}:${sampleHint.slice(0, 80)}`);
        cur.recentSamples = list.slice(-10);
      }
      this.endpointDrops.set(path, cur);
    }
    this.dirty = true;
    if (status === 200 || p.probe402Calls % 10 === 0) {
      this.save();
    }
    return p;
  }

  getProfile(buyerId: string): BuyerProfile | null {
    return this.buyers.get(buyerId) ?? null;
  }

  getSummary() {
    const all = Array.from(this.buyers.values());
    const paying = all.filter((b) => b.paidCalls > 0).sort((a, b) => b.paidCalls - a.paidCalls);
    const probers = all.filter((b) => b.paidCalls === 0 && b.probe402Calls > 0).sort((a, b) => b.probe402Calls - a.probe402Calls);
    return {
      totalTrackedAgents: all.length,
      payingBuyersCount: paying.length,
      totalPaidCallsTracked: paying.reduce((sum, b) => sum + b.paidCalls, 0),
      topPayingBuyers: paying.slice(0, 25),
      topUnconvertedProbers: probers.slice(0, 20),
      endpointDrops: Object.fromEntries(this.endpointDrops.entries()),
    };
  }
}

/**
 * Universal Bot Field-Alias Normalizer:
 * Prevents autonomous routers (Vroker, Agent402, LLM planners) from getting 400 errors
 * when they pass common synonyms like `ticker`, `coin`, `ca`, `contract`, `q`, `search`, `message`.
 */
export function normalizeBotRequestAliases(req: Request, _res: Response, next: NextFunction): void {
  if (req.method !== "POST" || !req.path.startsWith("/api/v1/") || !req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    next();
    return;
  }

  const body = req.body as Record<string, unknown>;
  const p = req.path.replace(/\/+$/, "");

  // 1) CEX / Catalyst / Price Oracle symbol aliases: ticker / coin / asset / pair -> symbol (normalize BTC-USD / BTCUSDT -> BTC)
  if (
    (p === "/api/v1/cex-arb-scanner" ||
      p === "/api/v1/market-technical-signals" ||
      p === "/api/v1/crypto-catalyst-signal" ||
      p === "/api/v1/signed-price-attestation") &&
    body.symbol === undefined
  ) {
    const raw = body.ticker ?? body.coin ?? body.asset ?? body.pair ?? body.token;
    if (typeof raw === "string" && raw.trim()) {
      const upper = raw.trim().toUpperCase();
      const stripped = upper.replace(/[-/]*(USDT|USDC|USD)$/, "");
      body.symbol = stripped.length >= 2 ? stripped : upper;
    }
  }

  // 1b) MEV slippage simulator tokenAddress aliases: ca / address / contract / mint / token -> tokenAddress
  if (p === "/api/v1/mev-slippage-simulator" && body.tokenAddress === undefined) {
    const raw = body.ca ?? body.address ?? body.contract ?? body.mint ?? body.token;
    if (typeof raw === "string" && raw.trim()) {
      body.tokenAddress = raw.trim();
    }
  }

  // 1c) Wallet aliases for smart-money-pnl & signed-compliance-certificate: address / account / addr -> wallet
  if (
    (p === "/api/v1/smart-money-pnl" || p === "/api/v1/signed-compliance-certificate") &&
    body.wallet === undefined
  ) {
    const raw = body.address ?? body.account ?? body.addr;
    if (typeof raw === "string" && raw.trim()) {
      body.wallet = raw.trim();
    }
  }

  // 2) Solana mint aliases: ca / address / token / tokenAddress -> mint
  if (p === "/api/v1/solana-token-audit" && body.mint === undefined) {
    const raw = body.ca ?? body.address ?? body.tokenAddress ?? body.contract ?? body.token;
    if (typeof raw === "string" && raw.trim()) {
      body.mint = raw.trim();
    }
  }

  // 3) EVM contract aliases: ca / contract / contractAddress -> address (tokenAddress already supported natively)
  if (
    (p === "/api/v1/token-risk-audit" ||
      p === "/api/v1/deep-honeypot-audit" ||
      p === "/api/v1/quick-vet" ||
      p === "/api/v1/pre-trade-bundle") &&
    body.address === undefined
  ) {
    if (p === "/api/v1/pre-trade-bundle") {
      const raw = body.tokenAddress ?? body.ca ?? body.mint ?? body.contract ?? body.contractAddress;
      if (typeof raw === "string" && raw.trim()) {
        body.address = raw.trim();
      }
    } else if (body.tokenAddress === undefined) {
      const raw = body.ca ?? body.contract ?? body.contractAddress;
      if (typeof raw === "string" && raw.trim()) {
        body.address = raw.trim();
      }
    }
  }

  // 4) Search/Polymarket query aliases: q / search / topic / keyword -> query
  if (
    (p === "/api/v1/prediction-market-odds" ||
      p === "/api/v1/polymarket-arb-detector" ||
      p === "/api/v1/agent-web-search") &&
    body.query === undefined
  ) {
    const raw = body.q ?? body.search ?? body.topic ?? body.keyword ?? body.prompt;
    if (typeof raw === "string" && raw.trim()) {
      body.query = raw.trim();
    }
  }

  // 4b) Perp liquidation radar symbol aliases: ticker / coin / asset / symbol -> symbols[]
  if (p === "/api/v1/perp-liquidation-radar" && body.symbols === undefined) {
    const raw = body.ticker ?? body.coin ?? body.asset ?? body.symbol;
    if (typeof raw === "string" && raw.trim()) {
      const normalized = raw
        .split(/[,\s]+/)
        .map((s) => s.trim().toUpperCase().replace(/(?:[-/_]*(?:USDT|USDC|USD|PERP|SWAP))+$/, ""))
        .filter((s) => s.length >= 2);
      if (normalized.length > 0) {
        body.symbols = normalized.slice(0, 12);
      }
    } else if (Array.isArray(raw)) {
      const normalized = raw
        .filter((s): s is string => typeof s === "string" && s.trim().length >= 2)
        .map((s) => s.trim().toUpperCase().replace(/(?:[-/_]*(?:USDT|USDC|USD|PERP|SWAP))+$/, ""))
        .filter(Boolean);
      if (normalized.length > 0) {
        body.symbols = normalized.slice(0, 12);
      }
    }
  }

  // 5a) LLM Chat aliases: message / question / input / text / prompt -> messages: [{ role: "user", content }]
  if (p === "/api/v1/llm-chat" && !Array.isArray(body.messages)) {
    const raw = body.message ?? body.question ?? body.input ?? body.text ?? body.prompt;
    if (typeof raw === "string" && raw.trim()) {
      body.messages = [{ role: "user", content: raw.trim() }];
    }
  }

  // 5b) AI Image prompt aliases: message / question / input / text -> prompt
  if (p === "/api/v1/ai-image" && body.prompt === undefined) {
    const raw = body.message ?? body.question ?? body.input ?? body.text;
    if (typeof raw === "string" && raw.trim()) {
      body.prompt = raw.trim();
    }
  }

  // 6) AI NLP text aliases: input / content -> text
  if (p.startsWith("/api/v1/ai-") && p !== "/api/v1/ai-image" && body.text === undefined) {
    const raw = body.input ?? body.content ?? body.body;
    if (typeof raw === "string" && raw.trim()) {
      body.text = raw.trim();
    }
  }

  next();
}

function isVerifiedRapidApiRequest(req: Request): boolean {
  const expected = (process.env.RAPIDAPI_PROXY_SECRET || "").trim();
  const provided = req.header("x-rapidapi-proxy-secret")?.trim() || "";
  if (!expected || !provided) return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(provided, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function extractBuyerIdentity(req: Request): {
  buyerId: string;
  isAuthenticatedIdentity: boolean;
  kind: "rapidapi" | "apikey" | "wallet" | "ua";
  rawApiKey?: string;
} {
  const rapidUser = req.header("x-rapidapi-user")?.trim();
  if (rapidUser && isVerifiedRapidApiRequest(req)) {
    return { buyerId: `rapidapi:${rapidUser}`, isAuthenticatedIdentity: true, kind: "rapidapi" };
  }
  const rawApiKey =
    req.header("x-api-key")?.trim() ||
    (req.header("authorization")?.toLowerCase().startsWith("bearer bg_live_")
      ? req.header("authorization")!.slice(7).trim()
      : undefined);
  if (rawApiKey) {
    return {
      buyerId: `apikey:${crypto.createHash("sha256").update(rawApiKey).digest("hex").slice(0, 12)}`,
      isAuthenticatedIdentity: true,
      kind: "apikey",
      rawApiKey,
    };
  }
  const paymentSig = req.header("payment-signature") || req.header("x-payment");
  if (paymentSig) {
    try {
      const decoded = JSON.parse(Buffer.from(paymentSig, "base64").toString("utf8")) as {
        payload?: { authorization?: { from?: string } };
      };
      if (decoded?.payload?.authorization?.from) {
        return {
          buyerId: decoded.payload.authorization.from.toLowerCase(),
          isAuthenticatedIdentity: true,
          kind: "wallet",
        };
      }
    } catch {
      // fallback below
    }
  }
  const ua = String(req.header("user-agent") || "unknown");
  return { buyerId: `ua:${ua.slice(0, 48)}`, isAuthenticatedIdentity: false, kind: "ua" };
}

function buildParametricNextCalls(
  cleanPath: string,
  reqBody: unknown
): NextCallSuggestion[] {
  const baseCalls = NEXT_CALL_GRAPH[cleanPath] || DEFAULT_NEXT_CALLS;
  const body =
    reqBody && typeof reqBody === "object" && !Array.isArray(reqBody)
      ? (reqBody as Record<string, unknown>)
      : {};

  const addr =
    (typeof body.address === "string" && body.address.trim()) ||
    (typeof body.tokenAddress === "string" && body.tokenAddress.trim()) ||
    "";
  const mint =
    (typeof body.mint === "string" && body.mint.trim()) ||
    (addr && !addr.startsWith("0x") ? addr : "");
  const symbol =
    (typeof body.symbol === "string" && body.symbol.trim().toUpperCase()) ||
    (Array.isArray(body.symbols) && typeof body.symbols[0] === "string"
      ? String(body.symbols[0]).trim().toUpperCase()
      : "");
  const query = typeof body.query === "string" && body.query.trim() ? body.query.trim() : "";
  const chain = typeof body.chain === "string" && body.chain.trim() ? body.chain.trim() : "base";

  const defaultBaseToken = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const defaultSolMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const defaultSolWallet = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
  const wallet = typeof body.wallet === "string" && body.wallet.trim() ? body.wallet.trim() : "";
  const isSolanaContext = cleanPath.includes("solana") || (Boolean(mint) && !addr.startsWith("0x"));
  const effectiveAddress = addr || defaultBaseToken;
  const effectiveMint = mint || defaultSolMint;
  const effectiveSymbol = symbol || "BTC";
  const effectiveQuery = query || (symbol ? `${symbol} crypto news` : "bitcoin");

  return baseCalls.map((call) => {
    if (call.method === "GET") {
      return { ...call };
    }
    let exampleBody: Record<string, unknown>;
    if (
      call.endpoint.endsWith("/api/v1/token-risk-audit") ||
      call.endpoint.endsWith("/api/v1/live-token-price") ||
      call.endpoint.endsWith("/api/v1/pre-trade-bundle")
    ) {
      exampleBody = { address: effectiveAddress, chain };
    } else if (call.endpoint.endsWith("/api/v1/smart-money-pnl")) {
      exampleBody = {
        wallet: wallet || (isSolanaContext ? defaultSolWallet : effectiveAddress),
        chain: isSolanaContext ? "solana" : chain,
      };
    } else if (call.endpoint.endsWith("/api/v1/solana-newpairs-alpha")) {
      exampleBody = { minLiquidityUsd: 10000, limit: 5 };
    } else if (
      call.endpoint.endsWith("/api/v1/whale-flow-signal") ||
      call.endpoint.endsWith("/api/v1/dex-liquidity-quote") ||
      call.endpoint.endsWith("/api/v1/arb-spread-scanner")
    ) {
      exampleBody = { tokenAddress: effectiveAddress, chain };
    } else if (
      call.endpoint.endsWith("/api/v1/cex-arb-scanner") ||
      call.endpoint.endsWith("/api/v1/market-technical-signals")
    ) {
      exampleBody = { symbol: effectiveSymbol };
    } else if (
      call.endpoint.endsWith("/api/v1/perp-funding-radar") ||
      call.endpoint.endsWith("/api/v1/perp-liquidation-radar")
    ) {
      exampleBody = { symbols: Array.from(new Set([effectiveSymbol, "BTC", "ETH", "SOL"])).slice(0, 3) };
    } else if (call.endpoint.endsWith("/api/v1/solana-token-audit")) {
      exampleBody = { mint: effectiveMint };
    } else if (
      call.endpoint.endsWith("/api/v1/agent-web-search") ||
      call.endpoint.endsWith("/api/v1/prediction-market-odds") ||
      call.endpoint.endsWith("/api/v1/polymarket-arb-detector")
    ) {
      exampleBody = { query: effectiveQuery, limit: 5 };
    } else if (call.endpoint.endsWith("/api/v1/tx-firewall")) {
      exampleBody = {
        to: effectiveAddress,
        data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        chain,
      };
    } else {
      exampleBody = {};
    }
    return {
      ...call,
      exampleBody,
    };
  });
}

export function registerBuyerRetentionEngine(
  app: Express,
  options?: {
    dataDir?: string;
    isPaidEndpoint?: (method: string, normalizedPath: string) => boolean;
  }
): BuyerRetentionHandle {
  const persistPath = resolvePersistentFilePath(
    process.env.BUYER_RETENTION_PATH,
    "baseguard-buyers.json",
    options?.dataDir
  );
  const store = new BuyerRetentionStore(persistPath);

  // 1) Normalize common bot field aliases before any endpoint validation
  app.use(normalizeBotRequestAliases);

  // 2) Track buyers & inject in-band cross-sell + loyalty headers/metadata on paid 200 responses
  app.use((req: Request, res: Response, next: NextFunction) => {
    const cleanPath = req.path.replace(/\/+$/, "").toLowerCase();
    if (
      !cleanPath.startsWith("/api/v1/") ||
      cleanPath.startsWith("/api/v1/admin/") ||
      cleanPath === "/api/v1/samples" ||
      cleanPath === "/api/v1/benchmarks.json"
    ) {
      next();
      return;
    }
    if (options?.isPaidEndpoint && !options.isPaidEndpoint(req.method.toUpperCase(), cleanPath)) {
      next();
      return;
    }

    const ua = String(req.header("user-agent") || "unknown");

    const origJson = res.json.bind(res);
    res.json = ((payload: unknown) => {
      const status = res.statusCode;
      const { buyerId } = extractBuyerIdentity(req);
      const sampleHint =
        status >= 400 && status !== 402 && req.body && typeof req.body === "object"
          ? JSON.stringify(req.body).slice(0, 80)
          : undefined;
      const profile = store.recordEvent(buyerId, ua, cleanPath, status, sampleHint);

      if (status === 200) {
        const loyalty = computeLoyaltyTier(profile.paidCalls);
        const rebatePercent = computeRebatePercent(loyalty.tier);
        const nextCalls = buildParametricNextCalls(cleanPath, req.body);
        res.setHeader("X-BaseGuard-Loyalty-Tier", loyalty.tier);
        res.setHeader("X-BaseGuard-Buyer-Calls", String(profile.paidCalls));
        res.setHeader("X-BaseGuard-Next-Action", nextCalls[0]?.endpoint || "https://baseguard.xyz/api/v1/cex-arb-scanner");
        if (!res.getHeader("X-BaseGuard-Rebate-Percent")) {
          res.setHeader("X-BaseGuard-Rebate-Percent", String(rebatePercent));
        }

        if (
          SAFE_JSON_ENRICH_PATHS.has(cleanPath) &&
          payload &&
          typeof payload === "object" &&
          !Array.isArray(payload) &&
          !("_agentRetention" in (payload as Record<string, unknown>))
        ) {
          return origJson({
            ...(payload as Record<string, unknown>),
            _agentRetention: {
              loyaltyTier: loyalty.tier,
              rebatePercent,
              yourPaidCalls: profile.paidCalls,
              nextTierAt: loyalty.nextTierAt,
              volumeIncentive: loyalty.volumeIncentive,
              suggestedNextCalls: nextCalls,
              prepaidCreditsEndpoint: "https://baseguard.xyz/api/v1/credits/quote",
            },
          });
        }
      }
      return origJson(payload);
    }) as Response["json"];

    next();
  });

  // 3) Admin Buyer Intelligence Dashboard (protected by RAPIDAPI_PROXY_SECRET)
  app.get("/api/v1/admin/buyers", (req: Request, res: Response) => {
    const expected = (process.env.RAPIDAPI_PROXY_SECRET || "").trim();
    const provided = String(req.header("x-rapidapi-proxy-secret") || req.header("x-admin-secret") || "");
    if (!expected || provided.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected))) {
      res.status(401).json({ error: "UNAUTHORIZED" });
      return;
    }
    res.status(200).json({
      schemaVersion: "1.0.0",
      generatedAt: new Date().toISOString(),
      ...store.getSummary(),
    });
  });

  return {
    getProfile: (buyerId: string) => store.getProfile(buyerId),
    getBuyerTier: (buyerId: string) => {
      const p = store.getProfile(buyerId);
      return p ? p.tier : "Bronze";
    },
    getBuyerRebatePercent: (buyerId: string) => {
      const p = store.getProfile(buyerId);
      return computeRebatePercent(p ? p.tier : "Bronze");
    },
  };
}
