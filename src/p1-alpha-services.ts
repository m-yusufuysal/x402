import { z } from "zod";
import { UpstreamDataUnavailableError } from "./suite-services.js";

// =============================================================================
// BaseGuard P1 High-Margin Alpha Services (2 Paid Endpoints)
// 1. POST /api/v1/polymarket-arb-detector ($0.01 USDC)
// 2. POST /api/v1/perp-liquidation-radar ($0.008 USDC)
// $0 upstream cost, true background SWR + stale-if-error caching, Paid-on-Proof 503.
// =============================================================================

export const POLYMARKET_ARB_DETECTOR_PATH = "/api/v1/polymarket-arb-detector";
export const POLYMARKET_ARB_DETECTOR_PRICE_USD = "$0.01";
export const POLYMARKET_ARB_DETECTOR_ATOMIC_USDC = 10_000;

export const PERP_LIQUIDATION_RADAR_PATH = "/api/v1/perp-liquidation-radar";
export const PERP_LIQUIDATION_RADAR_PRICE_USD = "$0.008";
export const PERP_LIQUIDATION_RADAR_ATOMIC_USDC = 8_000;

const POLYMARKET_GAMMA_URL =
  "https://gamma-api.polymarket.com/markets?active=true&closed=false&limit=100";
const POLYMARKET_CLOB_BOOK_URL = "https://clob.polymarket.com/book";
const POLYMARKET_SWR_FRESH_MS = 30_000;
const POLYMARKET_SWR_STALE_MS = 120_000;
const POLYMARKET_CLOB_CONCURRENCY = 4;
const POLYMARKET_CLOB_TIMEOUT_MS = 3_500;
const POLYMARKET_CLOB_MAX_CANDIDATES = 15;

const PERP_LIQ_SWR_FRESH_MS = 15_000;
const PERP_LIQ_SWR_STALE_MS = 120_000;

const POLYMARKET_DEFAULT_TAKER_FEE_BPS = 50;
const POLYMARKET_FEE_ESTIMATE_PCT = POLYMARKET_DEFAULT_TAKER_FEE_BPS / 100;

const DEFAULT_PERP_SYMBOLS = ["BTC", "ETH", "SOL", "DOGE", "XRP", "BNB", "AVAX", "SUI"];

export const PolymarketArbDetectorRequestSchema = z.object({
  query: z.string().trim().max(120).optional(),
  minLiquidityUsd: z.number().min(0).max(100_000_000).optional().default(5000),
  minEdgePct: z.number().min(0).max(100).optional().default(0.2),
  limit: z.number().int().min(1).max(40).optional().default(15),
});

export type PolymarketArbDetectorInput = z.infer<typeof PolymarketArbDetectorRequestSchema>;

export const PerpLiquidationRadarRequestSchema = z.object({
  symbols: z
    .array(z.string().trim().min(2).max(16))
    .min(1)
    .max(12)
    .optional()
    .default(DEFAULT_PERP_SYMBOLS),
  minRiskScore: z.number().min(0).max(100).optional().default(0),
});

export type PerpLiquidationRadarInput = z.infer<typeof PerpLiquidationRadarRequestSchema>;

export type PolymarketArbType = "CLOB_ASK_DISLOCATION" | "OVERPRICED_BOOK" | "HIGH_VOL_DISLOCATION";

export interface BinaryPolymarketAskArbInput {
  yesAsk: number;
  noAsk: number;
  yesAskSizeUsd: number;
  noAskSizeUsd: number;
  takerFeeBps?: number;
  minNetEdgePct?: number;
}

export interface BinaryPolymarketAskArbEvaluation {
  yesAsk: number;
  noAsk: number;
  combinedAsk: number;
  grossEdgePct: number;
  netEdgePct: number;
  feeEstimatePct: number;
  executableDepthUsd: number;
}

export function evaluateBinaryPolymarketAskArb(
  input: BinaryPolymarketAskArbInput
): BinaryPolymarketAskArbEvaluation | null {
  const {
    yesAsk,
    noAsk,
    yesAskSizeUsd,
    noAskSizeUsd,
    takerFeeBps = POLYMARKET_DEFAULT_TAKER_FEE_BPS,
    minNetEdgePct = 0.2,
  } = input;

  if (
    !Number.isFinite(yesAsk) ||
    !Number.isFinite(noAsk) ||
    !Number.isFinite(yesAskSizeUsd) ||
    !Number.isFinite(noAskSizeUsd) ||
    !Number.isFinite(takerFeeBps) ||
    !Number.isFinite(minNetEdgePct) ||
    yesAsk <= 0 ||
    noAsk <= 0 ||
    yesAsk >= 1 ||
    noAsk >= 1
  ) {
    return null;
  }

  const combinedAsk = Number((yesAsk + noAsk).toFixed(6));
  if (combinedAsk >= 1) {
    return null;
  }

  const executableDepthUsd = Number(Math.min(yesAskSizeUsd, noAskSizeUsd).toFixed(2));
  if (executableDepthUsd <= 0) {
    return null;
  }

  const grossEdgePct = Number(((1 - combinedAsk) * 100).toFixed(3));
  const feeEstimatePct = Number((takerFeeBps / 100).toFixed(3));
  const netEdgePct = Number(((1 - combinedAsk) * 100 - takerFeeBps / 100).toFixed(3));

  if (netEdgePct < minNetEdgePct) {
    return null;
  }

  return {
    yesAsk: Number(yesAsk.toFixed(4)),
    noAsk: Number(noAsk.toFixed(4)),
    combinedAsk: Number(combinedAsk.toFixed(4)),
    grossEdgePct,
    netEdgePct,
    feeEstimatePct,
    executableDepthUsd,
  };
}

export interface PolymarketArbOpportunity {
  marketId: string;
  question: string;
  yesPrice: number;
  noPrice: number;
  priceSum: number;
  yesAsk?: number;
  noAsk?: number;
  combinedAsk?: number;
  executableDepthUsd?: number;
  arbType: PolymarketArbType;
  grossEdgePct: number;
  netEdgePct: number;
  feeEstimatePct: number;
  maxSizeHintUsd: number;
  liquidityUsd: number;
  volume24hUsd: number;
  url: string;
  actionableStrategy: string;
}

export interface PolymarketArbDetectorResult {
  schemaVersion: "1.0.0";
  service: "polymarket-arb-detector";
  query: string | null;
  minLiquidityUsd: number;
  minEdgePct: number;
  scannedMarkets: number;
  opportunityCount: number;
  topOpportunity: PolymarketArbOpportunity | null;
  opportunities: PolymarketArbOpportunity[];
  cacheHit: boolean;
  staleServed: boolean;
  dataAgeMs: number;
  fetchedAtMs: number;
  latencyMs: number;
  timestamp: string;
}

export type SqueezeDirection = "SHORT_SQUEEZE" | "LONG_FLUSH" | "BALANCED";

export interface PerpLiquidationSignal {
  symbol: string;
  venue: "okx-swap";
  liquidationRiskScore: number;
  squeezeDirection: SqueezeDirection;
  estimatedLongLiqClusterUsd: number;
  estimatedShortLiqClusterUsd: number;
  longLiqClusterPriceUsd: number;
  shortLiqClusterPriceUsd: number;
  fundingRatePct: number;
  annualizedAprPct: number;
  openInterestBase: number;
  openInterestUsd: number;
  priceUsd: number;
  change24hPct: number;
  actionableSignal: string;
}

export interface PerpLiquidationRadarResult {
  schemaVersion: "1.0.0";
  service: "perp-liquidation-radar";
  count: number;
  minRiskScore: number;
  topShock: PerpLiquidationSignal | null;
  signals: PerpLiquidationSignal[];
  cacheHit: boolean;
  staleServed: boolean;
  dataAgeMs: number;
  fetchedAtMs: number;
  latencyMs: number;
  timestamp: string;
}

// =============================================================================
// True Background SWR + Stale-If-Error Cache
// =============================================================================
interface SwrCacheEntry<T = unknown> {
  value: T;
  fetchedAt: number;
  freshUntil: number;
  staleUntil: number;
}

const p1Cache = new Map<string, SwrCacheEntry>();
const p1InFlight = new Map<string, Promise<{ value: unknown; fetchedAt: number }>>();

function p1CacheSet(key: string, value: unknown, freshMs: number, staleMs: number): number {
  if (!p1Cache.has(key) && p1Cache.size >= 128) {
    const oldest = p1Cache.keys().next().value;
    if (oldest !== undefined) p1Cache.delete(oldest);
  }
  const now = Date.now();
  p1Cache.set(key, {
    value,
    fetchedAt: now,
    freshUntil: now + freshMs,
    staleUntil: now + Math.max(freshMs, staleMs),
  });
  return now;
}

export function clearP1SwrCacheForTests(): void {
  p1Cache.clear();
  p1InFlight.clear();
}

async function p1SwrFetch<T>(
  key: string,
  fetcher: () => Promise<T>,
  freshMs: number,
  staleMs: number,
  bypassCache = false
): Promise<{
  data: T;
  cacheHit: boolean;
  staleServed: boolean;
  fetchedAtMs: number;
  dataAgeMs: number;
}> {
  if (bypassCache) {
    const fetchedAtMs = Date.now();
    const fresh = await fetcher();
    return {
      data: fresh,
      cacheHit: false,
      staleServed: false,
      fetchedAtMs,
      dataAgeMs: Math.max(1, Date.now() - fetchedAtMs),
    };
  }

  const now = Date.now();
  const entry = p1Cache.get(key) as SwrCacheEntry<T> | undefined;

  // 1) Fresh hit
  if (entry && now <= entry.freshUntil) {
    return {
      data: entry.value,
      cacheHit: true,
      staleServed: false,
      fetchedAtMs: entry.fetchedAt,
      dataAgeMs: Math.max(1, Date.now() - entry.fetchedAt),
    };
  }

  const startLiveRefresh = (): Promise<{ value: T; fetchedAt: number }> => {
    const p = Promise.resolve()
      .then(() => fetcher())
      .then((fresh) => {
        const fetchedAt = p1CacheSet(key, fresh, freshMs, staleMs);
        return { value: fresh, fetchedAt };
      })
      .finally(() => {
        if (p1InFlight.get(key) === p) {
          p1InFlight.delete(key);
        }
      });
    p1InFlight.set(key, p);
    return p;
  };

  // 2) Stale-While-Revalidate hit — serve immediately & refresh in background
  if (entry && now <= entry.staleUntil) {
    if (!p1InFlight.has(key)) {
      startLiveRefresh().catch(() => undefined);
    }
    return {
      data: entry.value,
      cacheHit: true,
      staleServed: true,
      fetchedAtMs: entry.fetchedAt,
      dataAgeMs: Math.max(1, Date.now() - entry.fetchedAt),
    };
  }

  // 3) Cache miss or expired — fetch live (coalesce concurrent requests)
  const inFlight =
    (p1InFlight.get(key) as Promise<{ value: T; fetchedAt: number }> | undefined) ??
    startLiveRefresh();
  try {
    const { value: fresh, fetchedAt } = await inFlight;
    return {
      data: fresh,
      cacheHit: false,
      staleServed: false,
      fetchedAtMs: fetchedAt,
      dataAgeMs: Math.max(1, Date.now() - fetchedAt),
    };
  } catch (err) {
    // Stale-if-error fallback
    if (entry) {
      return {
        data: entry.value,
        cacheHit: true,
        staleServed: true,
        fetchedAtMs: entry.fetchedAt,
        dataAgeMs: Math.max(1, Date.now() - entry.fetchedAt),
      };
    }
    throw err;
  }
}

// =============================================================================
// 1. POST /api/v1/polymarket-arb-detector ($0.01 USDC)
// =============================================================================
interface RawGammaMarket {
  id?: string | number;
  question?: string;
  slug?: string;
  category?: string;
  groupItemTitle?: string;
  outcomes?: string | string[];
  outcomePrices?: string | Array<string | number>;
  clobTokenIds?: string | string[];
  liquidity?: string | number;
  liquidityNum?: number;
  volume24hr?: string | number;
  volume24hrClob?: string | number;
  volumeNum?: number;
  volume?: string | number;
  bestBid?: string | number;
  bestAsk?: string | number;
  spread?: string | number;
  oneDayPriceChange?: string | number;
}

function parseJsonStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map((x) => String(x));
  if (typeof val === "string") {
    try {
      const parsed = JSON.parse(val);
      if (Array.isArray(parsed)) return parsed.map((x) => String(x));
    } catch {
      return [];
    }
  }
  return [];
}

function toFiniteNumber(val: unknown): number {
  if (typeof val === "number") return Number.isFinite(val) ? val : 0;
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val);
    return Number.isFinite(n) ? n : 0;
  }
  return 0;
}

interface ClobBestAsk {
  askPrice: number;
  askSizeUsd: number;
}

interface PolymarketSnapshot {
  markets: RawGammaMarket[];
  clobAsksByTokenId: Record<string, ClobBestAsk | null>;
}

async function fetchClobBestAsk(
  tokenId: string,
  fetchFn: typeof fetch
): Promise<ClobBestAsk | null> {
  try {
    const url = `${POLYMARKET_CLOB_BOOK_URL}?token_id=${encodeURIComponent(tokenId)}`;
    const res = await fetchFn(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(POLYMARKET_CLOB_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      asks?: Array<{ price?: string | number; size?: string | number }>;
    };
    if (!Array.isArray(json.asks) || json.asks.length === 0) return null;

    let bestPrice = Infinity;
    let totalSizeAtBest = 0;
    for (const level of json.asks) {
      const price = toFiniteNumber(level?.price);
      const size = toFiniteNumber(level?.size);
      if (price <= 0 || price >= 1 || size <= 0) continue;
      if (price < bestPrice) {
        bestPrice = price;
        totalSizeAtBest = size;
      } else if (price === bestPrice) {
        totalSizeAtBest += size;
      }
    }
    if (!Number.isFinite(bestPrice) || totalSizeAtBest <= 0) return null;
    return {
      askPrice: bestPrice,
      askSizeUsd: Number((bestPrice * totalSizeAtBest).toFixed(2)),
    };
  } catch {
    return null;
  }
}

async function fetchClobAsksBounded(
  tokenIds: string[],
  fetchFn: typeof fetch
): Promise<Record<string, ClobBestAsk | null>> {
  const uniqueIds = Array.from(new Set(tokenIds.filter((id) => id.trim().length > 0)));
  const out: Record<string, ClobBestAsk | null> = {};
  if (uniqueIds.length === 0) return out;

  let cursor = 0;
  const workerCount = Math.min(POLYMARKET_CLOB_CONCURRENCY, uniqueIds.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < uniqueIds.length) {
      const idx = cursor++;
      const tokenId = uniqueIds[idx];
      out[tokenId] = await fetchClobBestAsk(tokenId, fetchFn);
    }
  });
  await Promise.all(workers);
  return out;
}

export async function runPolymarketArbDetector(
  rawInput: Partial<PolymarketArbDetectorInput>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
): Promise<PolymarketArbDetectorResult> {
  const t0 = Date.now();
  const input = PolymarketArbDetectorRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;

  // Use a separate cache namespace when a custom fetchImpl is injected in tests unless default fetch is used
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const {
    data: snapshot,
    cacheHit,
    staleServed,
    fetchedAtMs,
    dataAgeMs,
  } = await p1SwrFetch<PolymarketSnapshot>(
    "polymarket:active:100",
    async () => {
      let res: Response;
      try {
        res = await fetchFn(POLYMARKET_GAMMA_URL, {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(6_000),
        });
      } catch (err) {
        throw new UpstreamDataUnavailableError(
          "polymarket-arb-detector",
          err instanceof Error ? `Polymarket Gamma API request failed: ${err.message}` : "Polymarket Gamma API unreachable",
          15
        );
      }
      if (!res.ok) {
        throw new UpstreamDataUnavailableError(
          "polymarket-arb-detector",
          `Polymarket Gamma API returned HTTP ${res.status}`,
          15
        );
      }
      let json: unknown;
      try {
        json = await res.json();
      } catch {
        throw new UpstreamDataUnavailableError(
          "polymarket-arb-detector",
          "Polymarket Gamma API returned malformed JSON",
          15
        );
      }
      if (!Array.isArray(json)) {
        throw new UpstreamDataUnavailableError(
          "polymarket-arb-detector",
          "Polymarket Gamma API returned unexpected payload shape",
          15
        );
      }
      const markets = json as RawGammaMarket[];

      // Identify binary candidate markets with Gamma mid sum < 0.995 and clobTokenIds for real CLOB ask verification
      const candidateTokenIds: string[] = [];
      const candidateMarkets = markets
        .filter((m) => {
          const prices = parseJsonStringArray(m.outcomePrices).map((x) => Number(x));
          if (prices.length !== 2) return false;
          const [y, n] = prices;
          if (!Number.isFinite(y) || !Number.isFinite(n) || y <= 0 || n <= 0 || y >= 1 || n >= 1) {
            return false;
          }
          if (y + n >= 0.995) return false;
          const tokenIds = parseJsonStringArray(m.clobTokenIds).filter((id) => id.trim().length > 0);
          return tokenIds.length === 2;
        })
        .sort(
          (a, b) =>
            toFiniteNumber(b.liquidityNum ?? b.liquidity) -
            toFiniteNumber(a.liquidityNum ?? a.liquidity)
        )
        .slice(0, POLYMARKET_CLOB_MAX_CANDIDATES);

      for (const m of candidateMarkets) {
        const tokenIds = parseJsonStringArray(m.clobTokenIds);
        if (tokenIds.length === 2) {
          candidateTokenIds.push(tokenIds[0], tokenIds[1]);
        }
      }

      const clobAsksByTokenId = await fetchClobAsksBounded(candidateTokenIds, fetchFn);
      return { markets, clobAsksByTokenId };
    },
    POLYMARKET_SWR_FRESH_MS,
    POLYMARKET_SWR_STALE_MS,
    bypassCache
  );

  const rawMarkets = snapshot.markets;
  const clobAsksByTokenId = snapshot.clobAsksByTokenId;
  const queryLower = input.query?.trim().toLowerCase() || "";
  const opportunities: PolymarketArbOpportunity[] = [];

  for (const m of rawMarkets) {
    const question = String(m.question || "").trim();
    if (!question) continue;

    if (queryLower) {
      const haystack = `${question} ${m.slug || ""} ${m.category || ""} ${m.groupItemTitle || ""}`.toLowerCase();
      if (!haystack.includes(queryLower)) continue;
    }

    const liquidityUsd = Math.round(
      toFiniteNumber(m.liquidityNum ?? m.liquidity)
    );
    if (liquidityUsd < input.minLiquidityUsd) continue;

    const pricesRaw = parseJsonStringArray(m.outcomePrices).map((x) => Number(x));
    if (pricesRaw.length !== 2) continue;
    const [yesPrice, noPrice] = pricesRaw;
    if (
      !Number.isFinite(yesPrice) ||
      !Number.isFinite(noPrice) ||
      yesPrice <= 0 ||
      noPrice <= 0 ||
      yesPrice >= 1 ||
      noPrice >= 1
    ) {
      continue;
    }

    const volume24hUsd = Math.round(
      toFiniteNumber(m.volume24hr ?? m.volume24hrClob ?? m.volumeNum ?? m.volume)
    );
    const priceSum = Number((yesPrice + noPrice).toFixed(4));
    const slug = String(m.slug || "").trim();
    const url = slug ? `https://polymarket.com/event/${slug}` : "https://polymarket.com";

    // NEVER emit a binary ask dislocation from Gamma mid-prices alone — require verified CLOB orderbook asks.
    if (priceSum < 0.995) {
      const tokenIds = parseJsonStringArray(m.clobTokenIds).filter((id) => id.trim().length > 0);
      if (tokenIds.length !== 2) continue;

      const yesBook = clobAsksByTokenId[tokenIds[0]];
      const noBook = clobAsksByTokenId[tokenIds[1]];
      if (!yesBook || !noBook) continue;

      const askEval = evaluateBinaryPolymarketAskArb({
        yesAsk: yesBook.askPrice,
        noAsk: noBook.askPrice,
        yesAskSizeUsd: yesBook.askSizeUsd,
        noAskSizeUsd: noBook.askSizeUsd,
        takerFeeBps: POLYMARKET_DEFAULT_TAKER_FEE_BPS,
        minNetEdgePct: input.minEdgePct,
      });
      if (!askEval) continue;

      opportunities.push({
        marketId: String(m.id ?? slug ?? question.slice(0, 24)),
        question,
        yesPrice: askEval.yesAsk,
        noPrice: askEval.noAsk,
        priceSum: askEval.combinedAsk,
        yesAsk: askEval.yesAsk,
        noAsk: askEval.noAsk,
        combinedAsk: askEval.combinedAsk,
        executableDepthUsd: askEval.executableDepthUsd,
        arbType: "CLOB_ASK_DISLOCATION",
        grossEdgePct: askEval.grossEdgePct,
        netEdgePct: askEval.netEdgePct,
        feeEstimatePct: askEval.feeEstimatePct,
        maxSizeHintUsd: Math.round(askEval.executableDepthUsd),
        liquidityUsd,
        volume24hUsd,
        url,
        actionableStrategy: `CLOB_ASK_DISLOCATION: executable ask spread (pre-slippage) — YES ask $${askEval.yesAsk.toFixed(4)} + NO ask $${askEval.noAsk.toFixed(4)} = $${askEval.combinedAsk.toFixed(4)} (~$${Math.round(askEval.executableDepthUsd)} top-of-book depth)`,
      });
      continue;
    }

    let arbType: PolymarketArbType;
    let grossEdgePct: number;
    let actionableStrategy: string;

    if (priceSum > 1.005) {
      arbType = "OVERPRICED_BOOK";
      grossEdgePct = (priceSum - 1) * 100;
      actionableStrategy = `MINT_AND_SELL_BOTH: split $1 collateral and sell YES+NO for $${priceSum.toFixed(4)} (indicative mid-price spread, pre-slippage)`;
    } else {
      const bestBid = toFiniteNumber(m.bestBid);
      const bestAsk = toFiniteNumber(m.bestAsk);
      const explicitSpread = toFiniteNumber(m.spread);
      const spreadPct =
        bestAsk > bestBid && bestBid > 0
          ? (bestAsk - bestBid) * 100
          : explicitSpread > 0
            ? explicitSpread * 100
            : 0;
      const movePct = Math.abs(toFiniteNumber(m.oneDayPriceChange)) * 100;
      arbType = "HIGH_VOL_DISLOCATION";
      grossEdgePct = Math.max(spreadPct, movePct * 0.25);
      actionableStrategy = "PROVIDE_PASSIVE_LIQUIDITY_OR_FADE_SPREAD_DISLOCATION";
    }

    const roundedGross = Number(grossEdgePct.toFixed(3));
    const netEdgePct = Number((grossEdgePct - POLYMARKET_FEE_ESTIMATE_PCT).toFixed(3));

    if (netEdgePct < input.minEdgePct) continue;

    const maxSizeHintUsd = Math.round(
      Math.max(0, Math.min(liquidityUsd * 0.05, Math.max(250, volume24hUsd * 0.02)))
    );

    opportunities.push({
      marketId: String(m.id ?? slug ?? question.slice(0, 24)),
      question,
      yesPrice: Number(yesPrice.toFixed(4)),
      noPrice: Number(noPrice.toFixed(4)),
      priceSum,
      arbType,
      grossEdgePct: roundedGross,
      netEdgePct,
      feeEstimatePct: POLYMARKET_FEE_ESTIMATE_PCT,
      maxSizeHintUsd,
      liquidityUsd,
      volume24hUsd,
      url,
      actionableStrategy,
    });
  }

  opportunities.sort((a, b) => b.netEdgePct - a.netEdgePct || b.liquidityUsd - a.liquidityUsd);
  const limited = opportunities.slice(0, input.limit);

  return {
    schemaVersion: "1.0.0",
    service: "polymarket-arb-detector",
    query: input.query?.trim() || null,
    minLiquidityUsd: input.minLiquidityUsd,
    minEdgePct: input.minEdgePct,
    scannedMarkets: rawMarkets.length,
    opportunityCount: limited.length,
    topOpportunity: limited[0] ?? null,
    opportunities: limited,
    cacheHit,
    staleServed,
    dataAgeMs,
    fetchedAtMs,
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}

// =============================================================================
// 2. POST /api/v1/perp-liquidation-radar ($0.008 USDC)
// =============================================================================
function normalizePerpSymbol(raw: string): string {
  return raw
    .trim()
    .toUpperCase()
    .replace(/(?:[-/_]?(?:USDT|USDC|USD|PERP|SWAP))+$/i, "")
    .replace(/[^A-Z0-9]/g, "");
}

function roundPrice(price: number): number {
  if (price >= 100) return Number(price.toFixed(2));
  if (price >= 1) return Number(price.toFixed(4));
  return Number(price.toFixed(6));
}

export async function runPerpLiquidationRadar(
  rawInput: Partial<PerpLiquidationRadarInput>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
): Promise<PerpLiquidationRadarResult> {
  const t0 = Date.now();
  const input = PerpLiquidationRadarRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const symbols = Array.from(
    new Set(input.symbols.map(normalizePerpSymbol).filter(Boolean))
  ).slice(0, 12);
  if (symbols.length === 0) {
    symbols.push(...DEFAULT_PERP_SYMBOLS);
  }

  const cacheKey = `perp-liq:${[...symbols].sort().join(",")}`;

  const {
    data: allSignals,
    cacheHit,
    staleServed,
    fetchedAtMs,
    dataAgeMs,
  } = await p1SwrFetch<PerpLiquidationSignal[]>(
    cacheKey,
    async () => {
      const results = await Promise.all(
        symbols.map(async (sym): Promise<PerpLiquidationSignal | null> => {
          try {
            const instId = `${encodeURIComponent(sym)}-USDT-SWAP`;
            const [frRes, oiRes, tickerRes] = await Promise.all([
              fetchFn(`https://www.okx.com/api/v5/public/funding-rate?instId=${instId}`, {
                signal: AbortSignal.timeout(4_500),
              }),
              fetchFn(`https://www.okx.com/api/v5/public/open-interest?instType=SWAP&instId=${instId}`, {
                signal: AbortSignal.timeout(4_500),
              }),
              fetchFn(`https://www.okx.com/api/v5/market/ticker?instId=${instId}`, {
                signal: AbortSignal.timeout(4_500),
              }),
            ]);

            if (!frRes.ok || !tickerRes.ok) return null;

            const frJson = (await frRes.json()) as {
              data?: Array<{ fundingRate?: string }>;
            };
            const tickerJson = (await tickerRes.json()) as {
              data?: Array<{
                last?: string;
                open24h?: string;
                high24h?: string;
                low24h?: string;
              }>;
            };

            const rate = Number(frJson.data?.[0]?.fundingRate);
            const tData = tickerJson.data?.[0];
            const priceUsd = Number(tData?.last);
            if (!Number.isFinite(rate) || !Number.isFinite(priceUsd) || priceUsd <= 0) {
              return null;
            }

            let openInterestBase = 0;
            if (oiRes.ok) {
              const oiJson = (await oiRes.json()) as {
                data?: Array<{ oi?: string; oiCcy?: string }>;
              };
              const oiCcy = Number(oiJson.data?.[0]?.oiCcy ?? oiJson.data?.[0]?.oi);
              if (Number.isFinite(oiCcy) && oiCcy > 0) {
                openInterestBase = Math.round(oiCcy);
              }
            }

            const open24h = Number(tData?.open24h);
            const high24h = Number(tData?.high24h);
            const low24h = Number(tData?.low24h);
            const change24hPct =
              Number.isFinite(open24h) && open24h > 0
                ? Number((((priceUsd - open24h) / open24h) * 100).toFixed(2))
                : 0;
            const range24hPct =
              Number.isFinite(high24h) && Number.isFinite(low24h) && high24h > low24h
                ? ((high24h - low24h) / priceUsd) * 100
                : Math.abs(change24hPct);

            const fundingRatePct = Number((rate * 100).toFixed(5));
            const annualizedAprPct = Number((rate * 3 * 365 * 100).toFixed(2));
            const openInterestUsd = Math.round(openInterestBase * priceUsd);

            // Determine squeeze direction from funding crowding + price momentum
            let squeezeDirection: SqueezeDirection = "BALANCED";
            if (annualizedAprPct >= 20 || (annualizedAprPct >= 10 && change24hPct <= -1.5)) {
              squeezeDirection = "LONG_FLUSH";
            } else if (annualizedAprPct <= -15 || (annualizedAprPct <= -8 && change24hPct >= 1.5)) {
              squeezeDirection = "SHORT_SQUEEZE";
            }

            // Compute liquidation risk score (0-100)
            const fundingScore = Math.min(55, Math.abs(annualizedAprPct) * 0.85);
            const volatilityScore = Math.min(25, range24hPct * 2.5);
            let crowdingAlignmentBonus = 0;
            if (squeezeDirection === "LONG_FLUSH" && change24hPct < 0) {
              crowdingAlignmentBonus = Math.min(20, Math.abs(change24hPct) * 3.5);
            } else if (squeezeDirection === "SHORT_SQUEEZE" && change24hPct > 0) {
              crowdingAlignmentBonus = Math.min(20, Math.abs(change24hPct) * 3.5);
            } else if (Math.abs(annualizedAprPct) >= 35) {
              crowdingAlignmentBonus = 12;
            }
            const liquidationRiskScore = Math.max(
              0,
              Math.min(100, Math.round(fundingScore + volatilityScore + crowdingAlignmentBonus))
            );

            // Skewed cluster estimate (~18% of OI sits in high-leverage 10x-25x bands within +/-4.5%)
            const longShare = Math.min(0.8, Math.max(0.2, 0.5 + annualizedAprPct / 150));
            const shortShare = 1 - longShare;
            const estimatedLongLiqClusterUsd = Math.round(openInterestUsd * longShare * 0.18);
            const estimatedShortLiqClusterUsd = Math.round(openInterestUsd * shortShare * 0.18);

            const actionableSignal =
              liquidationRiskScore >= 65 && squeezeDirection === "LONG_FLUSH"
                ? "HIGH_RISK_LONG_FLUSH_WATCH: crowded longs vulnerable below mark"
                : liquidationRiskScore >= 65 && squeezeDirection === "SHORT_SQUEEZE"
                  ? "HIGH_RISK_SHORT_SQUEEZE_WATCH: crowded shorts vulnerable above mark"
                  : squeezeDirection === "LONG_FLUSH"
                    ? "MODERATE_LONG_CROWDING: tighten long stops or fade upside spikes"
                    : squeezeDirection === "SHORT_SQUEEZE"
                      ? "MODERATE_SHORT_CROWDING: watch for short-covering breakout"
                      : "BALANCED_POSITIONING: low immediate liquidation cascade risk";

            return {
              symbol: sym,
              venue: "okx-swap",
              liquidationRiskScore,
              squeezeDirection,
              estimatedLongLiqClusterUsd,
              estimatedShortLiqClusterUsd,
              longLiqClusterPriceUsd: roundPrice(priceUsd * 0.955),
              shortLiqClusterPriceUsd: roundPrice(priceUsd * 1.045),
              fundingRatePct,
              annualizedAprPct,
              openInterestBase,
              openInterestUsd,
              priceUsd: roundPrice(priceUsd),
              change24hPct,
              actionableSignal,
            };
          } catch {
            return null;
          }
        })
      );

      const valid = results.filter((x): x is PerpLiquidationSignal => x !== null);
      if (valid.length === 0) {
        throw new UpstreamDataUnavailableError(
          "perp-liquidation-radar",
          "OKX perpetual swap funding/OI feed temporarily unavailable",
          15
        );
      }
      valid.sort(
        (a, b) =>
          b.liquidationRiskScore - a.liquidationRiskScore ||
          Math.abs(b.annualizedAprPct) - Math.abs(a.annualizedAprPct)
      );
      return valid;
    },
    PERP_LIQ_SWR_FRESH_MS,
    PERP_LIQ_SWR_STALE_MS,
    bypassCache
  );

  const filtered = allSignals.filter((s) => s.liquidationRiskScore >= input.minRiskScore);

  return {
    schemaVersion: "1.0.0",
    service: "perp-liquidation-radar",
    count: filtered.length,
    minRiskScore: input.minRiskScore,
    topShock: filtered[0] ?? null,
    signals: filtered,
    cacheHit,
    staleServed,
    dataAgeMs,
    fetchedAtMs,
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}
