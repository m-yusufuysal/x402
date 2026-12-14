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
const POLYMARKET_SWR_FRESH_MS = 30_000;
const POLYMARKET_SWR_STALE_MS = 120_000;

const PERP_LIQ_SWR_FRESH_MS = 15_000;
const PERP_LIQ_SWR_STALE_MS = 120_000;

const POLYMARKET_FEE_ESTIMATE_PCT = 0.5;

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

export type PolymarketArbType = "BINARY_SUREBET" | "OVERPRICED_BOOK" | "HIGH_VOL_DISLOCATION";

export interface PolymarketArbOpportunity {
  marketId: string;
  question: string;
  yesPrice: number;
  noPrice: number;
  priceSum: number;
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
  latencyMs: number;
  timestamp: string;
}

// =============================================================================
// True Background SWR + Stale-If-Error Cache
// =============================================================================
interface SwrCacheEntry<T = unknown> {
  value: T;
  freshUntil: number;
  staleUntil: number;
}

const p1Cache = new Map<string, SwrCacheEntry>();
const p1InFlight = new Map<string, Promise<unknown>>();

function p1CacheSet(key: string, value: unknown, freshMs: number, staleMs: number): void {
  if (!p1Cache.has(key) && p1Cache.size >= 128) {
    const oldest = p1Cache.keys().next().value;
    if (oldest !== undefined) p1Cache.delete(oldest);
  }
  const now = Date.now();
  p1Cache.set(key, {
    value,
    freshUntil: now + freshMs,
    staleUntil: now + Math.max(freshMs, staleMs),
  });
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
): Promise<{ data: T; cacheHit: boolean; staleServed: boolean }> {
  if (bypassCache) {
    const fresh = await fetcher();
    return { data: fresh, cacheHit: false, staleServed: false };
  }

  const now = Date.now();
  const entry = p1Cache.get(key) as SwrCacheEntry<T> | undefined;

  // 1) Fresh hit
  if (entry && now <= entry.freshUntil) {
    return { data: entry.value, cacheHit: true, staleServed: false };
  }

  const startLiveRefresh = (): Promise<T> => {
    const p = Promise.resolve()
      .then(() => fetcher())
      .then((fresh) => {
        p1CacheSet(key, fresh, freshMs, staleMs);
        return fresh;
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
    return { data: entry.value, cacheHit: true, staleServed: true };
  }

  // 3) Cache miss or expired — fetch live (coalesce concurrent requests)
  const inFlight = (p1InFlight.get(key) as Promise<T> | undefined) ?? startLiveRefresh();
  try {
    const fresh = await inFlight;
    return { data: fresh, cacheHit: false, staleServed: false };
  } catch (err) {
    // Stale-if-error fallback
    if (entry) {
      return { data: entry.value, cacheHit: true, staleServed: true };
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

export async function runPolymarketArbDetector(
  rawInput: Partial<PolymarketArbDetectorInput>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
): Promise<PolymarketArbDetectorResult> {
  const t0 = Date.now();
  const input = PolymarketArbDetectorRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;

  // Use a separate cache namespace when a custom fetchImpl is injected in tests unless default fetch is used
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const { data: rawMarkets, cacheHit, staleServed } = await p1SwrFetch<RawGammaMarket[]>(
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
      return json as RawGammaMarket[];
    },
    POLYMARKET_SWR_FRESH_MS,
    POLYMARKET_SWR_STALE_MS,
    bypassCache
  );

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

    let arbType: PolymarketArbType;
    let grossEdgePct: number;
    let actionableStrategy: string;

    if (priceSum < 0.995) {
      arbType = "BINARY_SUREBET";
      grossEdgePct = ((1 - priceSum) / priceSum) * 100;
      actionableStrategy = `BUY_BOTH_YES_AND_NO: lock $${(1 - priceSum).toFixed(4)} per $1 redemption`;
    } else if (priceSum > 1.005) {
      arbType = "OVERPRICED_BOOK";
      grossEdgePct = (priceSum - 1) * 100;
      actionableStrategy = `MINT_AND_SELL_BOTH: split $1 collateral and sell YES+NO for $${priceSum.toFixed(4)}`;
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

    const slug = String(m.slug || "").trim();
    const url = slug ? `https://polymarket.com/event/${slug}` : "https://polymarket.com";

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

  const { data: allSignals, cacheHit, staleServed } = await p1SwrFetch<PerpLiquidationSignal[]>(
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
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}
