import { z } from "zod";
import type { UtilityAiSpec } from "./utility-ai-services.js";

// =============================================================================
// BaseGuard Multi-Exchange CEX & Perp Trading Intelligence Suite (4 Endpoints)
// Covers BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI, PEPE, LINK & all major pairs
// across OKX, Coinbase, Kraken, Binance, Bybit & Hyperliquid with $0 upstream cost.
// =============================================================================

export const CEX_ARB_SCANNER_PATH = "/api/v1/cex-arb-scanner";
export const PERP_FUNDING_RADAR_PATH = "/api/v1/perp-funding-radar";
export const MARKET_TECHNICAL_SIGNALS_PATH = "/api/v1/market-technical-signals";
export const CRYPTO_MACRO_PULSE_PATH = "/api/v1/crypto-macro-pulse";

export const CEX_TRADING_SPECS: UtilityAiSpec[] = [
  {
    method: "POST",
    path: CEX_ARB_SCANNER_PATH,
    priceUsd: "$0.003",
    priceAtomicUsdc: 3000,
    summary: "Cross-Exchange CEX Arbitrage Scanner ($0.003 USDC)",
    description:
      "Real-time multi-exchange spot price & arbitrage spread scanner for BTC, ETH, SOL, DOGE, XRP, BNB, SUI, PEPE & more across OKX, Coinbase, Kraken, Binance, and Bybit ($0.003 USDC via x402). Returns bestBuyVenue, bestSellVenue, spreadBps, and actionable arbitrage signal.",
    tags: ["trading", "crypto", "arbitrage", "cex", "btc", "eth", "sol", "doge"],
    bazaarSampleBody: { symbol: "BTC" },
    bazaarOutputExample: {
      symbol: "BTC",
      bestBuyVenue: "kraken",
      bestSellVenue: "okx",
      spreadBps: 7.9,
      actionableArb: false,
      venues: [{ venue: "okx", priceUsd: 46933.4 }, { venue: "coinbase", priceUsd: 46924.5 }],
    },
  },
  {
    method: "POST",
    path: PERP_FUNDING_RADAR_PATH,
    priceUsd: "$0.003",
    priceAtomicUsdc: 3000,
    summary: "Perpetual Futures Funding Rate & Squeeze Radar ($0.003 USDC)",
    description:
      "Live perpetual futures funding rates, annualized delta-neutral funding APR %, open interest, and long/short squeeze risk across BTC, ETH, SOL, DOGE, XRP, BNB, AVAX & SUI ($0.003 USDC via x402).",
    tags: ["trading", "crypto", "perps", "funding", "derivatives"],
    bazaarSampleBody: { symbols: ["BTC", "ETH", "SOL", "DOGE"] },
    bazaarOutputExample: {
      count: 4,
      rates: [{ symbol: "BTC", fundingRatePct: 0.01, annualizedAprPct: 10.95, squeezeRisk: "BALANCED", strategy: "SHORT_PERP_LONG_SPOT" }],
    },
  },
  {
    method: "POST",
    path: MARKET_TECHNICAL_SIGNALS_PATH,
    priceUsd: "$0.003",
    priceAtomicUsdc: 3000,
    summary: "Deterministic Technical Indicators & Trade Signal ($0.003 USDC)",
    description:
      "Computes live RSI(14), EMA(20/50), MACD(12,26,9), Bollinger Bands(20,2), ATR(14) volatility, support/resistance, and deterministic BUY/SELL/HOLD consensus for BTC, ETH, SOL, DOGE, XRP & any major CEX pair ($0.003 USDC via x402).",
    tags: ["trading", "crypto", "signals", "indicators", "ai"],
    bazaarSampleBody: { symbol: "BTC", timeframe: "1H" },
    bazaarOutputExample: {
      symbol: "BTC",
      timeframe: "1H",
      priceUsd: 46933.4,
      signal: "HOLD",
      confidence: 68,
      indicators: { rsi14: 52.4, ema20: 46810.2, ema50: 46640.8 },
    },
  },
  {
    method: "POST",
    path: CRYPTO_MACRO_PULSE_PATH,
    priceUsd: "$0.002",
    priceAtomicUsdc: 2000,
    summary: "Crypto Macro Pulse & Fear/Greed Regime ($0.002 USDC)",
    description:
      "Single-call crypto market regime oracle returning live BTC/ETH/SOL/DOGE/XRP prices, 24h momentum, Fear & Greed Index (0-100), ETH/BTC ratio, market regime (RISK_ON/RISK_OFF/CAPITULATION), and suggested position sizing multiplier ($0.002 USDC via x402).",
    tags: ["trading", "crypto", "macro", "sentiment", "btc"],
    bazaarSampleBody: {},
    bazaarOutputExample: {
      regime: "CAPITULATION",
      fearGreed: { value: 18, classification: "Extreme Fear" },
      majors: { BTC: { priceUsd: 46933.4, change24hPct: -1.4 } },
    },
  },
];

// Schemas
const normalizeSymbol = (raw: string) =>
  raw
    .trim()
    .toUpperCase()
    .replace(/[-/_]?(USDT|USD|PERP)$/i, "")
    .replace(/[^A-Z0-9]/g, "");

export const CexArbScannerRequestSchema = z.object({
  symbol: z.string().trim().min(2).max(16).optional().default("BTC"),
});

export const PerpFundingRadarRequestSchema = z.object({
  symbols: z.array(z.string().trim().min(2).max(16)).min(1).max(12).optional().default(["BTC", "ETH", "SOL", "DOGE", "XRP", "BNB", "AVAX", "SUI"]),
});

export const MarketTechnicalSignalsRequestSchema = z.object({
  symbol: z.string().trim().min(2).max(16).optional().default("BTC"),
  timeframe: z.enum(["15m", "1H", "4H", "1D"]).optional().default("1H"),
});

export const CryptoMacroPulseRequestSchema = z.object({}).optional().default({});

// True background Stale-While-Revalidate (SWR) + stale-if-error cache
// 15s fresh, up to 120s stale served immediately while refreshing asynchronously in the background.
const SWR_DEFAULT_FRESH_MS = 15_000;
const SWR_DEFAULT_STALE_MS = 120_000;

interface SwrCacheEntry<T = unknown> {
  value: T;
  fetchedAt: number;
  freshUntil: number;
  staleUntil: number;
}

const cexCache = new Map<string, SwrCacheEntry>();
const cexInFlightRefreshes = new Map<string, Promise<unknown>>();

function cexCacheSet(key: string, value: unknown, freshMs = SWR_DEFAULT_FRESH_MS, staleMs = SWR_DEFAULT_STALE_MS) {
  if (!cexCache.has(key) && cexCache.size >= 256) {
    const k = cexCache.keys().next().value;
    if (k !== undefined) cexCache.delete(k);
  }
  const now = Date.now();
  cexCache.set(key, {
    value,
    fetchedAt: now,
    freshUntil: now + freshMs,
    staleUntil: now + Math.max(freshMs, staleMs),
  });
}

export function clearCexSwrCacheForTests(): void {
  cexCache.clear();
  cexInFlightRefreshes.clear();
}

export async function swrFetch<T>(
  key: string,
  fetcher: () => Promise<T>,
  freshMs = SWR_DEFAULT_FRESH_MS,
  staleMs = SWR_DEFAULT_STALE_MS
): Promise<{
  data: T;
  cacheHit: boolean;
  staleServed: boolean;
  fetchedAtMs: number;
  dataAgeMs: number;
}> {
  const now = Date.now();
  const entry = cexCache.get(key) as SwrCacheEntry<T> | undefined;

  // 1) Fresh hit — instant return
  if (entry && now <= entry.freshUntil) {
    return {
      data: entry.value,
      cacheHit: true,
      staleServed: false,
      fetchedAtMs: entry.fetchedAt,
      dataAgeMs: Math.max(1, Date.now() - entry.fetchedAt),
    };
  }

  const startLiveRefresh = (): Promise<T> => {
    const p = Promise.resolve()
      .then(() => fetcher())
      .then((fresh) => {
        cexCacheSet(key, fresh, freshMs, staleMs);
        return fresh;
      })
      .finally(() => {
        if (cexInFlightRefreshes.get(key) === p) {
          cexInFlightRefreshes.delete(key);
        }
      });
    cexInFlightRefreshes.set(key, p);
    return p;
  };

  // 2) Stale-While-Revalidate hit — serve immediately & refresh asynchronously in the background
  if (entry && now <= entry.staleUntil) {
    if (!cexInFlightRefreshes.has(key)) {
      // Attach no-op rejection handler to prevent unhandledRejection while still letting foreground waiters observe failure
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

  // 3) Cache miss or past max stale window — fetch live (coalescing concurrent requests)
  const inFlight =
    (cexInFlightRefreshes.get(key) as Promise<T> | undefined) ?? startLiveRefresh();

  try {
    const fresh = await inFlight;
    const stored = cexCache.get(key) as SwrCacheEntry<T> | undefined;
    const fetchedAtMs = stored?.fetchedAt ?? Date.now();
    return {
      data: fresh,
      cacheHit: false,
      staleServed: false,
      fetchedAtMs,
      dataAgeMs: Math.max(1, Date.now() - fetchedAtMs),
    };
  } catch (err) {
    // Stale-if-error last-resort fallback if an older cached value exists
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

const KRAKEN_PAIR_MAP: Record<string, string> = {
  BTC: "XBTUSD",
  ETH: "ETHUSD",
  SOL: "SOLUSD",
  DOGE: "XDGUSD",
  XRP: "XRPUSD",
  ADA: "ADAUSD",
  AVAX: "AVAXUSD",
  LINK: "LINKUSD",
  LTC: "LTCUSD",
  SUI: "SUIUSD",
  PEPE: "PEPEUSD",
  ARB: "ARBUSD",
  OP: "OPUSD",
};

interface VenueQuote {
  venue: string;
  priceUsd: number;
  bidUsd?: number;
  askUsd?: number;
  change24hPct?: number;
  volume24hUsd?: number;
}

async function fetchVenueQuotes(sym: string, fetchFn: typeof fetch = fetch): Promise<VenueQuote[]> {
  const krakenPair = KRAKEN_PAIR_MAP[sym] ?? `${sym}USD`;
  const tasks: Array<Promise<VenueQuote | null>> = [
    // 1. OKX
    (async () => {
      const r = await fetchFn(`https://www.okx.com/api/v5/market/ticker?instId=${encodeURIComponent(sym)}-USDT`, {
        signal: AbortSignal.timeout(4_500),
      });
      if (!r.ok) return null;
      const j = (await r.json()) as { data?: Array<{ last?: string; bidPx?: string; askPx?: string; open24h?: string; volCcy24h?: string }> };
      const d = j.data?.[0];
      const last = Number(d?.last);
      if (!Number.isFinite(last) || last <= 0) return null;
      const open = Number(d?.open24h);
      const chg = Number.isFinite(open) && open > 0 ? Number((((last - open) / open) * 100).toFixed(2)) : undefined;
      return {
        venue: "okx",
        priceUsd: last,
        bidUsd: Number(d?.bidPx) || undefined,
        askUsd: Number(d?.askPx) || undefined,
        change24hPct: chg,
        volume24hUsd: Number(d?.volCcy24h) ? Math.round(Number(d?.volCcy24h)) : undefined,
      };
    })().catch(() => null),
    // 2. Coinbase
    (async () => {
      const r = await fetchFn(`https://api.coinbase.com/v2/prices/${encodeURIComponent(sym)}-USD/spot`, {
        signal: AbortSignal.timeout(4_500),
      });
      if (!r.ok) return null;
      const j = (await r.json()) as { data?: { amount?: string } };
      const last = Number(j.data?.amount);
      if (!Number.isFinite(last) || last <= 0) return null;
      return { venue: "coinbase", priceUsd: last };
    })().catch(() => null),
    // 3. Kraken
    (async () => {
      const r = await fetchFn(`https://api.kraken.com/0/public/Ticker?pair=${encodeURIComponent(krakenPair)}`, {
        signal: AbortSignal.timeout(4_500),
      });
      if (!r.ok) return null;
      const j = (await r.json()) as { result?: Record<string, { c?: string[]; b?: string[]; a?: string[] }> };
      const entry = j.result ? Object.values(j.result)[0] : undefined;
      const last = Number(entry?.c?.[0]);
      if (!Number.isFinite(last) || last <= 0) return null;
      return {
        venue: "kraken",
        priceUsd: last,
        bidUsd: Number(entry?.b?.[0]) || undefined,
        askUsd: Number(entry?.a?.[0]) || undefined,
      };
    })().catch(() => null),
    // 4. Binance (optional — gracefully ignored if geo-blocked 451)
    (async () => {
      const r = await fetchFn(`https://api.binance.com/api/v3/ticker/24hr?symbol=${encodeURIComponent(sym)}USDT`, {
        signal: AbortSignal.timeout(3_500),
      });
      if (!r.ok) return null;
      const j = (await r.json()) as { lastPrice?: string; bidPrice?: string; askPrice?: string; priceChangePercent?: string; quoteVolume?: string };
      const last = Number(j.lastPrice);
      if (!Number.isFinite(last) || last <= 0) return null;
      return {
        venue: "binance",
        priceUsd: last,
        bidUsd: Number(j.bidPrice) || undefined,
        askUsd: Number(j.askPrice) || undefined,
        change24hPct: Number.isFinite(Number(j.priceChangePercent)) ? Number(Number(j.priceChangePercent).toFixed(2)) : undefined,
        volume24hUsd: Number(j.quoteVolume) ? Math.round(Number(j.quoteVolume)) : undefined,
      };
    })().catch(() => null),
    // 5. Bybit (optional — gracefully ignored if geo-blocked)
    (async () => {
      const r = await fetchFn(`https://api.bybit.com/v5/market/tickers?category=spot&symbol=${encodeURIComponent(sym)}USDT`, {
        signal: AbortSignal.timeout(3_500),
      });
      if (!r.ok) return null;
      const j = (await r.json()) as { result?: { list?: Array<{ lastPrice?: string; bid1Price?: string; ask1Price?: string; turnover24h?: string }> } };
      const d = j.result?.list?.[0];
      const last = Number(d?.lastPrice);
      if (!Number.isFinite(last) || last <= 0) return null;
      return {
        venue: "bybit",
        priceUsd: last,
        bidUsd: Number(d?.bid1Price) || undefined,
        askUsd: Number(d?.ask1Price) || undefined,
        volume24hUsd: Number(d?.turnover24h) ? Math.round(Number(d?.turnover24h)) : undefined,
      };
    })().catch(() => null),
  ];

  const settled = await Promise.all(tasks);
  return settled.filter((q): q is VenueQuote => q !== null);
}

// =============================================================================
// 1. POST /api/v1/cex-arb-scanner ($0.003)
// =============================================================================
export async function runCexArbScanner(
  input: z.infer<typeof CexArbScannerRequestSchema>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
) {
  const t0 = Date.now();
  const sym = normalizeSymbol(input.symbol) || "BTC";
  const fetchFn = options?.fetchImpl ?? fetch;
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);
  const cacheKey = `cex-arb:${sym}`;
  const compute = async () => {
    const venues = await fetchVenueQuotes(sym, fetchFn);
    if (venues.length === 0) {
      throw new Error(`No live CEX spot quotes found for symbol ${sym}`);
    }
    venues.sort((a, b) => a.priceUsd - b.priceUsd);
    const getBuyPrice = (v: VenueQuote) =>
      typeof v.askUsd === "number" && Number.isFinite(v.askUsd) && v.askUsd > 0 ? v.askUsd : v.priceUsd;
    const getSellPrice = (v: VenueQuote) =>
      typeof v.bidUsd === "number" && Number.isFinite(v.bidUsd) && v.bidUsd > 0 ? v.bidUsd : v.priceUsd;
    let bestBuy = venues[0];
    let bestSell = venues[0];
    if (venues.length >= 2) {
      let bestPairSpread = -Infinity;
      for (const buyCandidate of venues) {
        const buyPx = getBuyPrice(buyCandidate);
        for (const sellCandidate of venues) {
          if (sellCandidate.venue === buyCandidate.venue) continue;
          const sellPx = getSellPrice(sellCandidate);
          const pairSpread = sellPx - buyPx;
          if (pairSpread > bestPairSpread) {
            bestPairSpread = pairSpread;
            bestBuy = buyCandidate;
            bestSell = sellCandidate;
          }
        }
      }
    }
    const bestBuyPriceUsd = getBuyPrice(bestBuy);
    const bestSellPriceUsd = getSellPrice(bestSell);
    const medianPriceUsd = venues[Math.floor(venues.length / 2)].priceUsd;
    const spreadUsd = Number((bestSellPriceUsd - bestBuyPriceUsd).toFixed(6));
    const spreadPct = Number((((bestSellPriceUsd - bestBuyPriceUsd) / bestBuyPriceUsd) * 100).toFixed(4));
    const spreadBps = Number((spreadPct * 100).toFixed(2));
    // Typical taker fee across 2 venues ~10-20 bps
    const estimatedNetBpsAfterFees = Number((spreadBps - 15).toFixed(2));

    return {
      symbol: sym,
      venueCount: venues.length,
      medianPriceUsd,
      bestBuyVenue: bestBuy.venue,
      bestBuyPriceUsd,
      bestSellVenue: bestSell.venue,
      bestSellPriceUsd,
      spreadUsd,
      spreadPct,
      spreadBps,
      estimatedNetBpsAfterFees,
      actionableArb: estimatedNetBpsAfterFees > 5,
      venues,
      timestamp: new Date().toISOString(),
    };
  };
  if (bypassCache) {
    const fetchedAtMs = Date.now();
    const data = await compute();
    return {
      ...data,
      cacheHit: false,
      staleServed: false,
      fetchedAtMs,
      dataAgeMs: Math.max(1, Date.now() - fetchedAtMs),
      latencyMs: Date.now() - t0,
    };
  }
  const { data, cacheHit, staleServed, fetchedAtMs, dataAgeMs } = await swrFetch(cacheKey, compute);
  return { ...data, cacheHit, staleServed, fetchedAtMs, dataAgeMs, latencyMs: Date.now() - t0 };
}

// =============================================================================
// 2. POST /api/v1/perp-funding-radar ($0.003)
// =============================================================================
export async function runPerpFundingRadar(input: z.infer<typeof PerpFundingRadarRequestSchema>) {
  const t0 = Date.now();
  const symbols = Array.from(new Set(input.symbols.map(normalizeSymbol).filter(Boolean))).slice(0, 12);
  const cacheKey = `perp-funding:${symbols.join(",")}`;
  const { data, cacheHit, staleServed, dataAgeMs } = await swrFetch(cacheKey, async () => {
    const results = await Promise.all(
      symbols.map(async (sym) => {
        try {
          const [frRes, oiRes] = await Promise.all([
            fetch(`https://www.okx.com/api/v5/public/funding-rate?instId=${encodeURIComponent(sym)}-USDT-SWAP`, {
              signal: AbortSignal.timeout(4_500),
            }),
            fetch(`https://www.okx.com/api/v5/public/open-interest?instType=SWAP&instId=${encodeURIComponent(sym)}-USDT-SWAP`, {
              signal: AbortSignal.timeout(4_500),
            }),
          ]);
          if (!frRes.ok) return null;
          const frJson = (await frRes.json()) as {
            data?: Array<{ fundingRate?: string; nextFundingRate?: string; fundingTime?: string }>;
          };
          const fr = frJson.data?.[0];
          const rate = Number(fr?.fundingRate);
          if (!Number.isFinite(rate)) return null;
          let openInterestContracts: number | null = null;
          if (oiRes.ok) {
            const oiJson = (await oiRes.json()) as { data?: Array<{ oi?: string; oiCcy?: string }> };
            const oiCcy = Number(oiJson.data?.[0]?.oiCcy);
            if (Number.isFinite(oiCcy)) openInterestContracts = Math.round(oiCcy);
          }
          const fundingRatePct = Number((rate * 100).toFixed(5));
          const annualizedAprPct = Number((rate * 3 * 365 * 100).toFixed(2));
          const squeezeRisk =
            annualizedAprPct >= 35
              ? "LONG_SQUEEZE_ELEVATED"
              : annualizedAprPct <= -20
                ? "SHORT_SQUEEZE_ELEVATED"
                : "BALANCED";
          const strategy =
            annualizedAprPct >= 12
              ? "SHORT_PERP_LONG_SPOT"
              : annualizedAprPct <= -12
                ? "LONG_PERP_SHORT_SPOT"
                : "NEUTRAL";
          return {
            symbol: sym,
            venue: "okx-swap",
            fundingRatePct,
            annualizedAprPct,
            nextFundingTime: fr?.fundingTime ? new Date(Number(fr.fundingTime)).toISOString() : null,
            openInterestBase: openInterestContracts,
            squeezeRisk,
            strategy,
          };
        } catch {
          return null;
        }
      })
    );

    const rates = results.filter((x): x is NonNullable<typeof x> => x !== null);
    if (rates.length === 0) {
      throw new Error("Perpetual funding feed temporarily unavailable");
    }
    rates.sort((a, b) => Math.abs(b.annualizedAprPct) - Math.abs(a.annualizedAprPct));

    return {
      count: rates.length,
      topOpportunity: rates[0],
      rates,
      timestamp: new Date().toISOString(),
    };
  });
  return { ...data, cacheHit, staleServed, dataAgeMs, latencyMs: Date.now() - t0 };
}

// =============================================================================
// 3. POST /api/v1/market-technical-signals ($0.003)
// =============================================================================
function computeEma(values: number[], period: number): number[] {
  const k = 2 / (period + 1);
  const out: number[] = [];
  let prev = values[0];
  out.push(prev);
  for (let i = 1; i < values.length; i++) {
    prev = values[i] * k + prev * (1 - k);
    out.push(prev);
  }
  return out;
}

function computeRsi(closes: number[], period = 14): number {
  if (closes.length <= period) return 50;
  let gains = 0;
  let losses = 0;
  for (let i = 1; i <= period; i++) {
    const diff = closes[i] - closes[i - 1];
    if (diff >= 0) gains += diff;
    else losses -= diff;
  }
  let avgGain = gains / period;
  let avgLoss = losses / period;
  for (let i = period + 1; i < closes.length; i++) {
    const diff = closes[i] - closes[i - 1];
    const g = diff > 0 ? diff : 0;
    const l = diff < 0 ? -diff : 0;
    avgGain = (avgGain * (period - 1) + g) / period;
    avgLoss = (avgLoss * (period - 1) + l) / period;
  }
  if (avgLoss === 0) return 100;
  const rs = avgGain / avgLoss;
  return Number((100 - 100 / (1 + rs)).toFixed(2));
}

export async function runMarketTechnicalSignals(input: z.infer<typeof MarketTechnicalSignalsRequestSchema>) {
  const t0 = Date.now();
  const sym = normalizeSymbol(input.symbol) || "BTC";
  const tf = input.timeframe;
  const cacheKey = `tech:${sym}:${tf}`;
  const { data, cacheHit, staleServed, dataAgeMs } = await swrFetch(cacheKey, async () => {
    const res = await fetch(
      `https://www.okx.com/api/v5/market/candles?instId=${encodeURIComponent(sym)}-USDT&bar=${encodeURIComponent(tf)}&limit=100`,
      { signal: AbortSignal.timeout(5_000) }
    );
    if (!res.ok) throw new Error(`OHLCV feed unavailable for ${sym} (HTTP ${res.status})`);
    const json = (await res.json()) as { data?: string[][] };
    const raw = json.data ?? [];
    if (raw.length < 30) throw new Error(`Insufficient candle history for ${sym}-USDT (${raw.length} bars)`);

    // OKX returns newest first -> reverse to chronological order
    const candles = [...raw].reverse().map((c) => ({
      ts: Number(c[0]),
      open: Number(c[1]),
      high: Number(c[2]),
      low: Number(c[3]),
      close: Number(c[4]),
      volume: Number(c[5]),
    }));
    const closes = candles.map((c) => c.close);
    const priceUsd = closes[closes.length - 1];

    const rsi14 = computeRsi(closes, 14);
    const ema12 = computeEma(closes, 12);
    const ema20Arr = computeEma(closes, 20);
    const ema26 = computeEma(closes, 26);
    const ema50Arr = computeEma(closes, 50);

    const ema20 = Number(ema20Arr[ema20Arr.length - 1].toFixed(6));
    const ema50 = Number(ema50Arr[ema50Arr.length - 1].toFixed(6));
    const macdSeries = ema12.map((v, i) => v - ema26[i]);
    const signalSeries = computeEma(macdSeries, 9);
    const macd = Number(macdSeries[macdSeries.length - 1].toFixed(6));
    const macdSignal = Number(signalSeries[signalSeries.length - 1].toFixed(6));
    const macdHistogram = Number((macd - macdSignal).toFixed(6));

    // Bollinger Bands (20, 2)
    const last20 = closes.slice(-20);
    const sma20 = last20.reduce((a, b) => a + b, 0) / last20.length;
    const variance = last20.reduce((a, b) => a + (b - sma20) ** 2, 0) / last20.length;
    const std20 = Math.sqrt(variance);
    const bbUpper = Number((sma20 + 2 * std20).toFixed(6));
    const bbLower = Number((sma20 - 2 * std20).toFixed(6));
    const bbPercentB = Number(((priceUsd - bbLower) / Math.max(1e-9, bbUpper - bbLower)).toFixed(3));

    // ATR(14)
    const trs: number[] = [];
    for (let i = 1; i < candles.length; i++) {
      const cur = candles[i];
      const prevClose = candles[i - 1].close;
      trs.push(Math.max(cur.high - cur.low, Math.abs(cur.high - prevClose), Math.abs(cur.low - prevClose)));
    }
    const atr14 = trs.slice(-14).reduce((a, b) => a + b, 0) / Math.min(14, trs.length);
    const atrPct = Number(((atr14 / Math.max(1e-9, priceUsd)) * 100).toFixed(3));

    const recent20 = candles.slice(-20);
    const support20 = Math.min(...recent20.map((c) => c.low));
    const resistance20 = Math.max(...recent20.map((c) => c.high));

    // Deterministic scoring (-100 to +100)
    let score = 0;
    const reasons: string[] = [];
    if (rsi14 < 32) { score += 30; reasons.push(`RSI(14)=${rsi14} oversold`); }
    else if (rsi14 > 68) { score -= 30; reasons.push(`RSI(14)=${rsi14} overbought`); }
    else { reasons.push(`RSI(14)=${rsi14} neutral`); }

    if (ema20 > ema50) { score += 25; reasons.push("EMA20 > EMA50 bullish trend"); }
    else { score -= 25; reasons.push("EMA20 < EMA50 bearish trend"); }

    if (macdHistogram > 0) { score += 20; reasons.push("MACD histogram positive"); }
    else { score -= 20; reasons.push("MACD histogram negative"); }

    if (bbPercentB < 0.15) { score += 15; reasons.push("Price near lower Bollinger Band"); }
    else if (bbPercentB > 0.85) { score -= 15; reasons.push("Price near upper Bollinger Band"); }

    const signal = score >= 30 ? "BUY" : score <= -30 ? "SELL" : "HOLD";
    const confidence = Math.min(95, Math.max(40, Math.abs(score) + 25));

    return {
      symbol: sym,
      timeframe: tf,
      priceUsd,
      signal,
      score,
      confidence,
      reasons,
      indicators: {
        rsi14,
        ema20,
        ema50,
        macd,
        macdSignal,
        macdHistogram,
        bollingerUpper: bbUpper,
        bollingerMiddle: Number(sma20.toFixed(6)),
        bollingerLower: bbLower,
        bollingerPercentB: bbPercentB,
        atr14: Number(atr14.toFixed(6)),
        atrPct,
      },
      levels: {
        support20,
        resistance20,
      },
      timestamp: new Date().toISOString(),
    };
  });
  return { ...data, cacheHit, staleServed, dataAgeMs, latencyMs: Date.now() - t0 };
}

// =============================================================================
// 4. POST /api/v1/crypto-macro-pulse ($0.002)
// =============================================================================
export async function runCryptoMacroPulse() {
  const t0 = Date.now();
  const cacheKey = "crypto-macro-pulse";
  const { data, cacheHit, staleServed, dataAgeMs } = await swrFetch(cacheKey, async () => {
    const majorsList = ["BTC", "ETH", "SOL", "DOGE", "XRP"];
    const [fngRes, ...majorQuotes] = await Promise.all([
      fetch("https://api.alternative.me/fng/?limit=1", { signal: AbortSignal.timeout(4_500) })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
      ...majorsList.map(async (sym) => {
        try {
          const r = await fetch(`https://www.okx.com/api/v5/market/ticker?instId=${sym}-USDT`, {
            signal: AbortSignal.timeout(4_500),
          });
          if (!r.ok) return [sym, null] as const;
          const j = (await r.json()) as { data?: Array<{ last?: string; open24h?: string; volCcy24h?: string }> };
          const d = j.data?.[0];
          const priceUsd = Number(d?.last);
          const open = Number(d?.open24h);
          if (!Number.isFinite(priceUsd) || priceUsd <= 0) return [sym, null] as const;
          const change24hPct = Number.isFinite(open) && open > 0 ? Number((((priceUsd - open) / open) * 100).toFixed(2)) : 0;
          return [sym, { priceUsd, change24hPct, volume24hUsd: Math.round(Number(d?.volCcy24h ?? 0)) }] as const;
        } catch {
          return [sym, null] as const;
        }
      }),
    ]);

    const majors: Record<string, { priceUsd: number; change24hPct: number; volume24hUsd: number }> = {};
    for (const [sym, q] of majorQuotes) {
      if (q) majors[sym] = q;
    }
    if (Object.keys(majors).length === 0) {
      throw new Error("Macro crypto price feed temporarily unavailable");
    }

    const fngRaw = (fngRes as { data?: Array<{ value?: string; value_classification?: string }> } | null)?.data?.[0];
    const fngVal = Number(fngRaw?.value ?? 50);
    const fngClass = String(fngRaw?.value_classification ?? "Neutral");
    const btcChg = majors.BTC?.change24hPct ?? 0;
    const ethBtcRatio =
      majors.ETH && majors.BTC ? Number((majors.ETH.priceUsd / majors.BTC.priceUsd).toFixed(5)) : null;

    const regime =
      fngVal <= 20
        ? "CAPITULATION"
        : fngVal >= 70 && btcChg > 1
          ? "RISK_ON"
          : fngVal <= 38 || btcChg < -3
            ? "RISK_OFF"
            : "NEUTRAL";
    const suggestedRiskMultiplier =
      regime === "RISK_ON" ? 1.15 : regime === "NEUTRAL" ? 1.0 : regime === "RISK_OFF" ? 0.65 : 0.5;

    return {
      regime,
      suggestedRiskMultiplier,
      fearGreed: { value: fngVal, classification: fngClass },
      ethBtcRatio,
      majors,
      timestamp: new Date().toISOString(),
    };
  });
  return { ...data, cacheHit, staleServed, dataAgeMs, latencyMs: Date.now() - t0 };
}
