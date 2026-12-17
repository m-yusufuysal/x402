import { beforeEach, describe, expect, it } from "vitest";
import {
  clearP1SwrCacheForTests,
  evaluateBinaryPolymarketAskArb,
  runPolymarketArbDetector,
} from "../src/p1-alpha-services.js";
import { clearCexSwrCacheForTests } from "../src/cex-trading-services.js";
import { clearP2SwrCacheForTests } from "../src/p2-enterprise-services.js";
import { buildRadarFeed, redactCategory } from "../src/radar-ui.js";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("Madde 3 — Radar Honesty Package", () => {
  beforeEach(() => {
    clearP1SwrCacheForTests();
    clearCexSwrCacheForTests();
    clearP2SwrCacheForTests();
  });

  // =========================================================================
  // Test 1: CLOB Ask vs Mid-Price (Zero False Surebets)
  // =========================================================================
  it("Test 1 (CLOB Ask vs Mid-Price): emits 0 arb signals when Gamma mid-prices sum < 1 (0.47+0.49=0.96) but CLOB asks sum >= 1 (0.51+0.51=1.02)", async () => {
    const fetchMock: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("gamma-api.polymarket.com/markets")) {
        return new Response(
          JSON.stringify([
            {
              id: "poly-mid-illusion",
              question: "Will ETH hit $6k before June?",
              slug: "eth-6k-june",
              outcomePrices: JSON.stringify(["0.47", "0.49"]), // mid sum = 0.96 (< 1)
              clobTokenIds: JSON.stringify(["tok-eth-yes", "tok-eth-no"]),
              liquidityNum: 120_000,
              volume24hr: 350_000,
            },
            {
              id: "poly-no-clob-ids",
              question: "Will SOL hit $500 without CLOB token IDs?",
              slug: "sol-500-no-clob",
              outcomePrices: JSON.stringify(["0.40", "0.45"]), // mid sum = 0.85, but no clobTokenIds
              liquidityNum: 90_000,
              volume24hr: 200_000,
            },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url.includes("clob.polymarket.com/book")) {
        const tokenId = new URL(url).searchParams.get("token_id");
        if (tokenId === "tok-eth-yes") {
          return new Response(
            JSON.stringify({ asks: [{ price: "0.51", size: "2000" }] }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (tokenId === "tok-eth-no") {
          return new Response(
            JSON.stringify({ asks: [{ price: "0.51", size: "2000" }] }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
      }

      return new Response("not found", { status: 404 });
    };

    const result = await runPolymarketArbDetector(
      { minLiquidityUsd: 1000, minEdgePct: 0.1 },
      { fetchImpl: fetchMock, bypassCache: true }
    );

    expect(result.scannedMarkets).toBe(2);
    expect(result.opportunityCount).toBe(0);
    expect(result.opportunities).toEqual([]);
    expect(result.topOpportunity).toBeNull();
    expect(result.dataAgeMs).toBeGreaterThan(0);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain("BINARY_SUREBET");
    expect(serialized).not.toMatch(/lock\s*\$/i);
    expect(serialized).not.toMatch(/\bsurebet\b/i);
  });

  // =========================================================================
  // Test 2: True Executable CLOB Ask Arb + Pure Helper Edge Cases
  // =========================================================================
  it("Test 2 (True Executable CLOB Ask Arb): emits CLOB_ASK_DISLOCATION with exact yesAsk, noAsk, executableDepthUsd=$500, and dataAgeMs > 0", async () => {
    // Pure helper edge cases
    expect(
      evaluateBinaryPolymarketAskArb({
        yesAsk: 0.51,
        noAsk: 0.51,
        yesAskSizeUsd: 1000,
        noAskSizeUsd: 1000,
        takerFeeBps: 50,
        minNetEdgePct: 0.2,
      })
    ).toBeNull();

    expect(
      evaluateBinaryPolymarketAskArb({
        yesAsk: 0,
        noAsk: 0.5,
        yesAskSizeUsd: 1000,
        noAskSizeUsd: 1000,
      })
    ).toBeNull();

    expect(
      evaluateBinaryPolymarketAskArb({
        yesAsk: 0.46,
        noAsk: 0.49,
        yesAskSizeUsd: 0,
        noAskSizeUsd: 500,
      })
    ).toBeNull();

    expect(
      evaluateBinaryPolymarketAskArb({
        yesAsk: 0.498,
        noAsk: 0.498,
        yesAskSizeUsd: 500,
        noAskSizeUsd: 500,
        takerFeeBps: 50, // 0.4% gross - 0.5% fee = -0.1% net < 0.2%
        minNetEdgePct: 0.2,
      })
    ).toBeNull();

    const pureEval = evaluateBinaryPolymarketAskArb({
      yesAsk: 0.46,
      noAsk: 0.49,
      yesAskSizeUsd: 500,
      noAskSizeUsd: 800,
      takerFeeBps: 50,
      minNetEdgePct: 0.2,
    });
    expect(pureEval).not.toBeNull();
    expect(pureEval!.yesAsk).toBe(0.46);
    expect(pureEval!.noAsk).toBe(0.49);
    expect(pureEval!.combinedAsk).toBe(0.95);
    expect(pureEval!.grossEdgePct).toBeCloseTo(5.0, 3);
    expect(pureEval!.netEdgePct).toBeCloseTo(4.5, 3);
    expect(pureEval!.executableDepthUsd).toBe(500);

    // End-to-end detector with CLOB orderbook mocks (yesAsk=0.46, noAsk=0.49, depth=$500)
    const fetchMock: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("gamma-api.polymarket.com/markets")) {
        return new Response(
          JSON.stringify([
            {
              id: "poly-real-clob-arb",
              question: "Will BTC close above $150k in Q4?",
              slug: "btc-150k-q4",
              outcomePrices: JSON.stringify(["0.45", "0.48"]),
              clobTokenIds: JSON.stringify(["tok-btc-q4-yes", "tok-btc-q4-no"]),
              liquidityNum: 150_000,
              volume24hr: 500_000,
            },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url.includes("clob.polymarket.com/book")) {
        const tokenId = new URL(url).searchParams.get("token_id");
        if (tokenId === "tok-btc-q4-yes") {
          // 0.46 * (500 / 0.46) = $500.00 depth at best ask 0.46 (unsorted levels to test min-ask selection)
          return new Response(
            JSON.stringify({
              asks: [
                { price: "0.48", size: "5000" },
                { price: "0.46", size: String(500 / 0.46) },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (tokenId === "tok-btc-q4-no") {
          // 0.49 * (900 / 0.49) = $900.00 depth at best ask 0.49 -> min(500, 900) = $500.00
          return new Response(
            JSON.stringify({
              asks: [
                { price: "0.52", size: "4000" },
                { price: "0.49", size: String(900 / 0.49) },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
      }

      return new Response("not found", { status: 404 });
    };

    const result = await runPolymarketArbDetector(
      { minLiquidityUsd: 1000, minEdgePct: 0.2 },
      { fetchImpl: fetchMock, bypassCache: true }
    );

    expect(result.opportunityCount).toBe(1);
    expect(result.topOpportunity).not.toBeNull();
    expect(result.topOpportunity!.arbType).toBe("CLOB_ASK_DISLOCATION");
    expect(result.topOpportunity!.yesAsk).toBe(0.46);
    expect(result.topOpportunity!.noAsk).toBe(0.49);
    expect(result.topOpportunity!.combinedAsk).toBe(0.95);
    expect(result.topOpportunity!.executableDepthUsd).toBe(500);
    expect(result.topOpportunity!.netEdgePct).toBeCloseTo(4.5, 2);
    expect(result.topOpportunity!.actionableStrategy).toContain("executable ask spread (pre-slippage)");
    expect(result.dataAgeMs).toBeGreaterThan(0);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain("BINARY_SUREBET");
    expect(serialized).not.toMatch(/lock\s*\$/i);
  });

  // =========================================================================
  // Test 3: < 3 Rows Free-Preview Leak Closed
  // =========================================================================
  it("Test 3 (< 3 Rows Free-Preview Leak Closed): never leaks #1 or #2 when category has 1, 2, or 5 items", () => {
    const oneItem = [{ id: "TOP_SECRET_1" }];
    const freeOne = redactCategory(oneItem, true, false, 12);
    expect(freeOne.items).toEqual([]);
    expect(freeOne.lockedTopCount).toBe(1);
    expect(freeOne.lockedCount).toBe(1);
    expect(freeOne.totalAvailable).toBe(1);
    expect(freeOne.dataAgeMs).toBeGreaterThan(0);

    const twoItems = [{ id: "TOP_SECRET_1" }, { id: "TOP_SECRET_2" }];
    const freeTwo = redactCategory(twoItems, true, false, 15);
    expect(freeTwo.items).toEqual([]);
    expect(freeTwo.lockedTopCount).toBe(2);
    expect(freeTwo.lockedCount).toBe(2);
    expect(freeTwo.totalAvailable).toBe(2);

    const fiveItems = [
      { id: "TOP_SECRET_1" },
      { id: "TOP_SECRET_2" },
      { id: "PREVIEW_3" },
      { id: "PREVIEW_4" },
      { id: "LOCKED_TAIL_5" },
    ];
    const freeFive = redactCategory(fiveItems, true, false, 20);
    expect(freeFive.items).toEqual([{ id: "PREVIEW_3" }, { id: "PREVIEW_4" }]);
    expect(freeFive.lockedTopCount).toBe(2);
    expect(freeFive.lockedCount).toBe(3);
    expect(freeFive.totalAvailable).toBe(5);
    expect(JSON.stringify(freeFive.items)).not.toContain("TOP_SECRET_1");
    expect(JSON.stringify(freeFive.items)).not.toContain("TOP_SECRET_2");
    expect(JSON.stringify(freeFive.items)).not.toContain("LOCKED_TAIL_5");

    // Unlocked Pro sees all items with lockedTopCount === 0
    const proTwo = redactCategory(twoItems, true, true, 15);
    expect(proTwo.items).toEqual(twoItems);
    expect(proTwo.lockedTopCount).toBe(0);
    expect(proTwo.lockedCount).toBe(0);
  });

  // =========================================================================
  // Test 4: dataAgeMs Real & Variable Across Cached Requests
  // =========================================================================
  it("Test 4 (dataAgeMs real & variable): two cached calls separated by a brief delay return dataAgeMs > 0 and second >= first", async () => {
    const radarMockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("clob.polymarket.com/book")) {
        const tokenId = new URL(url).searchParams.get("token_id") || "";
        const price = tokenId.endsWith("-yes") ? "0.46" : "0.49";
        return new Response(
          JSON.stringify({ asks: [{ price, size: "1500" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("gamma-api.polymarket.com/markets")) {
        return new Response(
          JSON.stringify([
            {
              id: "age-poly-1",
              question: "Will BTC exceed $140k?",
              slug: "btc-140k",
              outcomePrices: JSON.stringify(["0.46", "0.49"]),
              clobTokenIds: JSON.stringify(["age-poly-1-yes", "age-poly-1-no"]),
              liquidityNum: 80_000,
              volume24hr: 200_000,
            },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("coindesk.com") || url.includes("cointelegraph.com")) {
        const rss = `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
          <item><title>BTC Institutional Flow Accelerates</title><description>Major spot demand.</description><pubDate>Tue, 15 Dec 2026 07:00:00 GMT</pubDate></item>
        </channel></rss>`;
        return new Response(rss, { status: 200, headers: { "Content-Type": "application/rss+xml" } });
      }
      if (url.includes("okx.com/api/v5/public/funding-rate")) {
        return new Response(JSON.stringify({ data: [{ fundingRate: "0.0005" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/public/open-interest")) {
        return new Response(JSON.stringify({ data: [{ oiCcy: "10000" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/market/ticker") && url.includes("-SWAP")) {
        return new Response(
          JSON.stringify({ data: [{ last: "95000", open24h: "94000", high24h: "96000", low24h: "93500" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("api.binance.com/api/v3/ticker/bookTicker")) {
        return new Response(JSON.stringify({ bidPrice: "95000", askPrice: "95005" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("api.exchange.coinbase.com/products/")) {
        return new Response(JSON.stringify({ price: "95100", bid: "95090", ask: "95110", volume: "5000" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/market/ticker")) {
        return new Response(
          JSON.stringify({ data: [{ last: "95050", bidPx: "95040", askPx: "95060", volCcy24h: "1000000" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("api.bybit.com/v5/market/tickers")) {
        return new Response(
          JSON.stringify({ result: { list: [{ lastPrice: "95020", bid1Price: "95010", ask1Price: "95030", turnover24h: "800000" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    };

    const first = await buildRadarFeed({
      unlocked: false,
      authMode: "free_preview",
      authError: null,
      balanceMicroUsd: null,
      costMicroUsd: 0,
      outboundFetch: radarMockFetch,
      bypassCache: false,
    });

    // Also verify < 3 rows leak is closed live for the 1-item polymarket & catalyst categories
    expect(first.response.categories.polymarketArb.totalAvailable).toBe(1);
    expect(first.response.categories.polymarketArb.items).toEqual([]);
    expect(first.response.categories.polymarketArb.lockedTopCount).toBe(1);

    await sleep(35);

    const second = await buildRadarFeed({
      unlocked: false,
      authMode: "free_preview",
      authError: null,
      balanceMicroUsd: null,
      costMicroUsd: 0,
      outboundFetch: radarMockFetch,
      bypassCache: false,
    });

    for (const catKey of ["cexArb", "perpLiquidations", "polymarketArb", "catalysts"] as const) {
      const age1 = first.response.categories[catKey].dataAgeMs;
      const age2 = second.response.categories[catKey].dataAgeMs;
      expect(age1).toBeGreaterThan(0);
      expect(age2).toBeGreaterThan(0);
      expect(age2).toBeGreaterThanOrEqual(age1);
      expect(age2).toBeGreaterThanOrEqual(25);
    }
  });

  // =========================================================================
  // Test 5: lockedTeasers Show Magnitude Only — Zero Identity Leak
  // =========================================================================
  it("Test 5 (lockedTeasers zero identity leak): shows bps/OI/edge%/catalyst magnitude while containing ZERO symbols, venues, market questions, or URLs", async () => {
    const radarMockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("clob.polymarket.com/book")) {
        const tokenId = new URL(url).searchParams.get("token_id") || "";
        const price = tokenId.endsWith("-yes") ? "0.45" : "0.49";
        return new Response(
          JSON.stringify({ asks: [{ price, size: "2500" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("gamma-api.polymarket.com/markets")) {
        return new Response(
          JSON.stringify([
            {
              id: "secret-poly-1",
              question: "SECRET_QUESTION_WILL_SUPERCOIN_MOON_2027",
              slug: "secret-supercoin-moon-2027",
              outcomePrices: JSON.stringify(["0.45", "0.49"]),
              clobTokenIds: JSON.stringify(["secret-poly-1-yes", "secret-poly-1-no"]),
              liquidityNum: 120_000,
              volume24hr: 450_000,
            },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("coindesk.com") || url.includes("cointelegraph.com")) {
        const rss = `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
          <item><title>SECRET_HEADLINE_SEC_APPROVES_SOLANA_ETF</title><link>https://coindesk.com/secret-article</link><description>Major regulatory catalyst.</description><pubDate>Tue, 15 Dec 2026 07:00:00 GMT</pubDate></item>
        </channel></rss>`;
        return new Response(rss, { status: 200, headers: { "Content-Type": "application/rss+xml" } });
      }
      if (url.includes("okx.com/api/v5/public/funding-rate")) {
        return new Response(JSON.stringify({ data: [{ fundingRate: "0.0006" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/public/open-interest")) {
        return new Response(JSON.stringify({ data: [{ oiCcy: "12000" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/market/ticker") && url.includes("-SWAP")) {
        return new Response(
          JSON.stringify({ data: [{ last: "95000", open24h: "94000", high24h: "96000", low24h: "93500" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("api.binance.com/api/v3/ticker/bookTicker")) {
        return new Response(JSON.stringify({ bidPrice: "95000", askPrice: "95005" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("api.exchange.coinbase.com/products/")) {
        return new Response(JSON.stringify({ price: "95150", bid: "95140", ask: "95160", volume: "5000" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("okx.com/api/v5/market/ticker")) {
        return new Response(
          JSON.stringify({ data: [{ last: "95050", bidPx: "95040", askPx: "95060", volCcy24h: "1000000" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("api.bybit.com/v5/market/tickers")) {
        return new Response(
          JSON.stringify({ result: { list: [{ lastPrice: "95020", bid1Price: "95010", ask1Price: "95030", turnover24h: "800000" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    };

    const freeFeed = await buildRadarFeed({
      unlocked: false,
      authMode: "free_preview",
      authError: null,
      balanceMicroUsd: null,
      costMicroUsd: 0,
      outboundFetch: radarMockFetch,
      bypassCache: true,
    });

    const { cexArb, perpLiquidations, polymarketArb, catalysts } = freeFeed.response.categories;

    // 1. CEX Arb lockedTeasers show bps magnitude only
    expect(cexArb.lockedTopCount).toBe(2);
    expect(cexArb.lockedTeasers).toHaveLength(2);
    expect(cexArb.lockedTeasers![0].rank).toBe(1);
    expect(cexArb.lockedTeasers![0].metricLabel).toBe("Indicative Spread");
    expect(cexArb.lockedTeasers![0].metricValue).toMatch(/^\d+\.\d bps$/);

    // 2. Perp Liquidations lockedTeasers show $X.XM OI magnitude only
    expect(perpLiquidations.lockedTopCount).toBe(2);
    expect(perpLiquidations.lockedTeasers).toHaveLength(2);
    expect(perpLiquidations.lockedTeasers![0].metricLabel).toBe("Est. Cluster");
    expect(perpLiquidations.lockedTeasers![0].metricValue).toMatch(/^\$\d+\.\dM OI$/);

    // 3. Polymarket lockedTeasers show +X.XX% edge magnitude only (and items stays [] for < 3 rows)
    expect(polymarketArb.items).toEqual([]);
    expect(polymarketArb.lockedTopCount).toBe(1);
    expect(polymarketArb.lockedTeasers).toHaveLength(1);
    expect(polymarketArb.lockedTeasers![0].metricLabel).toBe("CLOB Ask Edge");
    expect(polymarketArb.lockedTeasers![0].metricValue).toMatch(/^\+\d+\.\d{2}%$/);

    // 4. Catalysts lockedTeasers show impact magnitude only
    expect(catalysts.lockedTopCount).toBeGreaterThanOrEqual(1);
    expect(catalysts.lockedTeasers!.length).toBe(catalysts.lockedTopCount);
    expect(catalysts.lockedTeasers![0].metricLabel).toBe("Impact Signal");
    expect(catalysts.lockedTeasers![0].metricValue).toMatch(/^(HIGH|MEDIUM|LOW) catalyst$/);

    // 5. Strict zero-identity-leak assertion across ALL lockedTeasers combined
    const serializedTeasers = JSON.stringify({
      cexArb: cexArb.lockedTeasers,
      perpLiquidations: perpLiquidations.lockedTeasers,
      polymarketArb: polymarketArb.lockedTeasers,
      catalysts: catalysts.lockedTeasers,
    });
    for (const forbidden of [
      "BTC",
      "ETH",
      "SOL",
      "BNB",
      "XRP",
      "DOGE",
      "AVAX",
      "SUI",
      "binance",
      "coinbase",
      "okx",
      "bybit",
      "kraken",
      "SECRET_QUESTION",
      "SUPERCOIN",
      "secret-supercoin",
      "SECRET_HEADLINE",
      "coindesk",
      "cointelegraph",
      "polymarket.com",
      "http://",
      "https://",
    ]) {
      expect(serializedTeasers.toLowerCase()).not.toContain(forbidden.toLowerCase());
    }

    // 6. Unlocked Pro feed omits lockedTeasers
    const proFeed = await buildRadarFeed({
      unlocked: true,
      authMode: "api_key",
      authError: null,
      balanceMicroUsd: 1_000_000,
      costMicroUsd: 2_000,
      outboundFetch: radarMockFetch,
      bypassCache: false,
    });
    expect(proFeed.response.categories.cexArb.lockedTeasers).toBeUndefined();
    expect(proFeed.response.categories.polymarketArb.lockedTeasers).toBeUndefined();
  });
});
