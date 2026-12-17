import { z } from "zod";
import type { OracleCache } from "./cache.js";
import type { SupportedBaseNetwork } from "./config.js";
import {
  SUPPORTED_EVM_CHAINS,
  normalizeEvmChain,
  type SupportedEvmChain,
} from "./evm-chains.js";
import { auditContractRisk, type ChainInspector } from "./oracle.js";
import { runDexLiquidityQuote, runLiveTokenPrice, runWhaleFlowSignal } from "./suite-services.js";
import { runSolanaTokenAudit } from "./v110-services.js";

export const PRE_TRADE_BUNDLE_PATH = "/api/v1/pre-trade-bundle";
export const PRE_TRADE_BUNDLE_PRICE_USD = "$0.006";
export const PRE_TRADE_BUNDLE_ATOMIC_USDC = 6_000;

const EVM_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const SOLANA_MINT_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export const PRE_TRADE_BUNDLE_CHAINS = [...SUPPORTED_EVM_CHAINS, "solana"] as const;
export type PreTradeBundleChain = SupportedEvmChain | "solana";

const PreTradeChainSchema = z.preprocess((raw) => {
  if (raw === undefined || raw === null || raw === "") return undefined;
  if (typeof raw === "string") {
    const lower = raw.trim().toLowerCase();
    if (lower === "solana" || lower === "sol") return "solana";
    const evm = normalizeEvmChain(lower);
    if (evm) return evm;
  }
  return raw;
}, z.enum(PRE_TRADE_BUNDLE_CHAINS));

export const PreTradeBundleRequestSchema = z.object({
  address: z.string().trim().min(20).max(64),
  chain: PreTradeChainSchema.optional(),
  symbol: z.string().trim().min(1).max(20).optional(),
  tradeSizeUsd: z.number().min(1).max(10_000_000).optional().default(1000),
});

export type PreTradeVerdict = "ALLOW" | "CAUTION" | "BLOCK";

export interface PreTradeBundleResult {
  schemaVersion: "1.0.0";
  tier: "pre-trade-bundle";
  target: {
    address: string;
    chain: PreTradeBundleChain;
    symbol: string | null;
  };
  verdict: PreTradeVerdict;
  riskScore: number;
  priceUsd: number | null;
  liquidityUsd: number | null;
  estimatedSlippageBps: number | null;
  reasons: string[];
  components: {
    tokenAudit: Record<string, unknown> | null;
    livePrice: Record<string, unknown> | null;
    dexLiquidity: Record<string, unknown> | null;
    whaleFlow: Record<string, unknown> | null;
  };
  componentStatus: {
    tokenAudit: "ok" | "unavailable";
    livePrice: "ok" | "unavailable";
    dexLiquidity: "ok" | "unavailable";
    whaleFlow: "ok" | "unavailable";
  };
  latencyMs: number;
  timestamp: string;
}

export async function runPreTradeBundle(params: {
  address: string;
  chain?: PreTradeBundleChain;
  symbol?: string;
  tradeSizeUsd?: number;
  defaultBaseNetwork: SupportedBaseNetwork;
  paymentNetwork: SupportedBaseNetwork;
  payer: string | null;
  paymentRail: "x402-usdc" | "eth-tx" | "weth-tx";
  rpcUrl?: string;
  inspector: ChainInspector;
  cache?: OracleCache;
  fetchImpl?: typeof fetch;
}): Promise<PreTradeBundleResult> {
  const startedAt = Date.now();
  const address = params.address.trim();
  const tradeSizeUsd = params.tradeSizeUsd ?? 1000;

  let resolvedChain: PreTradeBundleChain;
  if (params.chain) {
    resolvedChain = params.chain;
  } else if (EVM_ADDRESS_RE.test(address)) {
    resolvedChain = params.defaultBaseNetwork;
  } else if (SOLANA_MINT_RE.test(address)) {
    resolvedChain = "solana";
  } else {
    throw new Error("INVALID_ADDRESS: Provide a valid 0x EVM address (Base) or base58 SPL mint (Solana).");
  }

  if (resolvedChain === "solana") {
    if (!SOLANA_MINT_RE.test(address)) {
      throw new Error("INVALID_SOLANA_MINT: Provide a valid base58 Solana SPL token mint address.");
    }
  } else {
    if (!EVM_ADDRESS_RE.test(address)) {
      throw new Error("INVALID_EVM_ADDRESS: Provide a valid 0x-prefixed 40-hex Base token contract address.");
    }
  }

  let tokenAudit: Record<string, unknown> | null = null;
  let livePrice: Record<string, unknown> | null = null;
  let dexLiquidity: Record<string, unknown> | null = null;
  let whaleFlow: Record<string, unknown> | null = null;

  let riskScore = 50;
  let auditVerdictHint: string | null = null;
  let priceUsd: number | null = null;
  let liquidityUsd: number | null = null;
  let estimatedSlippageBps: number | null = null;
  let resolvedSymbol: string | null = params.symbol?.trim().toUpperCase() || null;

  if (resolvedChain === "solana") {
    const fetcher = params.fetchImpl ?? fetch;
    const fetchSolanaMarket = async () => {
      const res = await fetcher(
        `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(address)}`,
        {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(5_000),
        }
      );
      if (!res.ok) return null;
      const json = (await res.json()) as {
        pairs?: Array<{
          chainId?: string;
          baseToken?: { symbol?: string; name?: string };
          priceUsd?: string | number;
          liquidity?: { usd?: number };
          volume?: { h24?: number };
          priceChange?: { h24?: number };
          txns?: { h24?: { buys?: number; sells?: number } };
        }>;
      };
      const allPairs = Array.isArray(json.pairs) ? json.pairs : [];
      const solPairs = allPairs.filter((p) => !p.chainId || p.chainId.toLowerCase() === "solana");
      const candidates = solPairs.length > 0 ? solPairs : allPairs;
      if (candidates.length === 0) return null;
      candidates.sort((x, y) => Number(y.liquidity?.usd ?? 0) - Number(x.liquidity?.usd ?? 0));
      const top = candidates[0];
      const totalLiq = candidates.reduce((s, p) => s + Math.max(0, Number(p.liquidity?.usd ?? 0)), 0);
      const topLiq = Math.max(0, Number(top.liquidity?.usd ?? 0));
      const vol24h = candidates.reduce((s, p) => s + Math.max(0, Number(p.volume?.h24 ?? 0)), 0);
      const buys = candidates.reduce((s, p) => s + Math.max(0, Number(p.txns?.h24?.buys ?? 0)), 0);
      const sells = candidates.reduce((s, p) => s + Math.max(0, Number(p.txns?.h24?.sells ?? 0)), 0);
      const parsedPrice = Number(top.priceUsd);
      return {
        symbol: top.baseToken?.symbol ? String(top.baseToken.symbol).toUpperCase() : null,
        priceUsd: Number.isFinite(parsedPrice) && parsedPrice > 0 ? parsedPrice : null,
        priceChange24hPct:
          top.priceChange?.h24 !== undefined && Number.isFinite(Number(top.priceChange.h24))
            ? Number(top.priceChange.h24)
            : null,
        volume24hUsd: Math.round(vol24h * 100) / 100,
        topPoolLiquidityUsd: Math.round(topLiq * 100) / 100,
        totalLiquidityUsd: Math.round(totalLiq * 100) / 100,
        buys24h: buys,
        sells24h: sells,
      };
    };

    const [auditSettled, marketSettled] = await Promise.allSettled([
      runSolanaTokenAudit({ mint: address }, { fetchImpl: params.fetchImpl }),
      fetchSolanaMarket(),
    ]);

    if (auditSettled.status === "fulfilled" && auditSettled.value) {
      const a = auditSettled.value;
      tokenAudit = {
        mint: a.mint ?? address,
        riskScore: a.riskScore,
        verdict: a.riskVerdict,
        flags: a.flags,
        authorities: a.authorities,
        holderConcentration: a.holderConcentration,
      };
      if (typeof a.riskScore === "number" && Number.isFinite(a.riskScore)) {
        riskScore = Math.max(0, Math.min(100, Math.round(a.riskScore)));
      }
      if (typeof a.riskVerdict === "string") {
        auditVerdictHint = a.riskVerdict.toUpperCase();
      }
    }

    if (marketSettled.status === "fulfilled" && marketSettled.value) {
      const m = marketSettled.value;
      if (!resolvedSymbol && m.symbol) {
        resolvedSymbol = m.symbol;
      }
      if (m.priceUsd !== null) {
        priceUsd = m.priceUsd;
        livePrice = {
          priceUsd: m.priceUsd,
          priceChange24hPct: m.priceChange24hPct,
          volume24hUsd: m.volume24hUsd,
          totalLiquidityUsd: m.totalLiquidityUsd,
        };
      }
      if (m.totalLiquidityUsd > 0 || m.topPoolLiquidityUsd > 0) {
        liquidityUsd = m.totalLiquidityUsd > 0 ? m.totalLiquidityUsd : m.topPoolLiquidityUsd;
        const depth = m.topPoolLiquidityUsd > 0 ? m.topPoolLiquidityUsd : liquidityUsd;
        const slippage =
          depth > 0 ? Math.min(5000, Math.round((tradeSizeUsd / (2 * depth)) * 10000)) : 5000;
        estimatedSlippageBps = slippage;
        const executionRisk =
          slippage >= 1000 || depth < 10_000
            ? "CRITICAL"
            : slippage >= 200 || depth < 50_000
              ? "HIGH"
              : slippage >= 50 || depth < 250_000
                ? "MEDIUM"
                : "LOW";
        dexLiquidity = {
          tradeSizeUsd,
          estimatedSlippageBps: slippage,
          priceImpactPct: Number((slippage / 100).toFixed(2)),
          topPoolLiquidityUsd: m.topPoolLiquidityUsd,
          totalLiquidityUsd: m.totalLiquidityUsd,
          executionRisk,
        };
      }
      const totalTx = m.buys24h + m.sells24h;
      if (totalTx > 0 || m.volume24hUsd > 0) {
        const buyPressureRatio = totalTx > 0 ? Number((m.buys24h / totalTx).toFixed(4)) : 0.5;
        const vlr =
          liquidityUsd && liquidityUsd > 0 ? Number((m.volume24hUsd / liquidityUsd).toFixed(2)) : 0;
        const signal =
          buyPressureRatio >= 0.58 && vlr >= 0.5
            ? "ACCUMULATION"
            : buyPressureRatio <= 0.42 && vlr >= 0.5
              ? "DISTRIBUTION"
              : "NEUTRAL";
        whaleFlow = {
          signal,
          buyPressureRatio,
          volumeToLiquidityRatio: vlr,
        };
      }
    }
  } else {
    const evmNet: SupportedEvmChain = resolvedChain;
    const effectiveRpcUrl = evmNet === params.defaultBaseNetwork ? params.rpcUrl : undefined;
    const [auditSettled, priceSettled, liqSettled, whaleSettled] = await Promise.allSettled([
      auditContractRisk({
        address,
        network: evmNet,
        paymentNetwork: params.paymentNetwork,
        paymentRail: params.paymentRail,
        includeBytecodeMetrics: false,
        priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
        payer: params.payer,
        inspector: params.inspector,
        cache: params.cache,
      }),
      runLiveTokenPrice({
        address,
        network: evmNet,
        paymentNetwork: params.paymentNetwork,
        priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
        payer: params.payer,
        paymentRail: params.paymentRail,
        rpcUrl: effectiveRpcUrl,
        fetchImpl: params.fetchImpl,
      }),
      runDexLiquidityQuote({
        tokenAddress: address,
        tradeSizeUsd,
        network: evmNet,
        paymentNetwork: params.paymentNetwork,
        priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
        payer: params.payer,
        paymentRail: params.paymentRail,
        fetchImpl: params.fetchImpl,
      }),
      runWhaleFlowSignal({
        tokenAddress: address,
        network: evmNet,
        paymentNetwork: params.paymentNetwork,
        priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
        payer: params.payer,
        paymentRail: params.paymentRail,
        fetchImpl: params.fetchImpl,
      }),
    ]);

    if (auditSettled.status === "fulfilled" && auditSettled.value) {
      const a = auditSettled.value;
      riskScore = Math.max(0, Math.min(100, Math.round(a.risk.score)));
      auditVerdictHint = a.risk.recommendedAction || a.risk.verdict;
      if (!resolvedSymbol && a.tokenMetadata?.symbol) {
        resolvedSymbol = a.tokenMetadata.symbol;
      }
      tokenAudit = {
        riskScore: a.risk.score,
        verdict: a.risk.verdict,
        recommendedAction: a.risk.recommendedAction,
        isContract: a.target.accountType === "SMART_CONTRACT",
        isUpgradeableProxy: a.securitySignals.isUpgradeableProxy,
        findingsCount: a.findings.length,
        topFindings: a.findings.slice(0, 5).map((f) => ({
          id: f.id,
          severity: f.severity,
          title: f.title,
        })),
      };
    }

    if (priceSettled.status === "fulfilled" && priceSettled.value) {
      const p = priceSettled.value;
      const market = p.market;
      if (market && typeof market === "object") {
        if (typeof market.priceUsd === "number" && Number.isFinite(market.priceUsd)) {
          priceUsd = market.priceUsd;
        }
        if (typeof market.totalLiquidityUsd === "number" && Number.isFinite(market.totalLiquidityUsd)) {
          liquidityUsd = market.totalLiquidityUsd;
        }
        if (!resolvedSymbol && typeof p.target?.symbol === "string" && p.target.symbol) {
          resolvedSymbol = p.target.symbol.toUpperCase();
        }
        livePrice = {
          priceUsd: market.priceUsd ?? null,
          priceChange24hPct: market.priceChange24hPct ?? null,
          volume24hUsd: market.volume24hUsd ?? null,
          totalLiquidityUsd: market.totalLiquidityUsd ?? null,
        };
      }
    }

    if (liqSettled.status === "fulfilled" && liqSettled.value) {
      const l = liqSettled.value;
      if (typeof l.estimatedSlippageBps === "number" && Number.isFinite(l.estimatedSlippageBps)) {
        estimatedSlippageBps = l.estimatedSlippageBps;
      }
      if (liquidityUsd === null && typeof l.totalLiquidityUsd === "number" && Number.isFinite(l.totalLiquidityUsd)) {
        liquidityUsd = l.totalLiquidityUsd;
      } else if (
        liquidityUsd === null &&
        typeof l.topPoolLiquidityUsd === "number" &&
        Number.isFinite(l.topPoolLiquidityUsd)
      ) {
        liquidityUsd = l.topPoolLiquidityUsd;
      }
      if (priceUsd === null && typeof l.priceUsd === "number" && Number.isFinite(l.priceUsd)) {
        priceUsd = l.priceUsd;
      }
      if (!resolvedSymbol && typeof l.target?.symbol === "string" && l.target.symbol) {
        resolvedSymbol = l.target.symbol.toUpperCase();
      }
      dexLiquidity = {
        tradeSizeUsd: l.tradeSizeUsd,
        estimatedSlippageBps: l.estimatedSlippageBps,
        priceImpactPct: l.estimatedPriceImpactPct,
        topPoolLiquidityUsd: l.topPoolLiquidityUsd,
        totalLiquidityUsd: l.totalLiquidityUsd,
        executionRisk: l.executionRisk,
        maxRecommendedTradeUsd: l.maxRecommendedTradeUsd,
      };
    }

    if (whaleSettled.status === "fulfilled" && whaleSettled.value) {
      const w = whaleSettled.value;
      if (liquidityUsd === null && typeof w.liquidityUsd === "number" && Number.isFinite(w.liquidityUsd)) {
        liquidityUsd = w.liquidityUsd;
      }
      whaleFlow = {
        signal: w.signal,
        whaleActivityScore: w.whaleActivityScore,
        buyPressureRatio: w.buyPressureRatio,
        volumeToLiquidityRatio: w.volumeToLiquidityRatio,
        summary: w.summary,
      };
    }
  }

  // Synthesize unified verdict
  const reasons: string[] = [];
  let verdict: PreTradeVerdict = "ALLOW";

  const isHardBlockAudit =
    auditVerdictHint === "BLOCK" ||
    auditVerdictHint === "CRITICAL" ||
    auditVerdictHint === "DANGER" ||
    auditVerdictHint === "HIGH_RISK";

  if (riskScore >= 70 || isHardBlockAudit) {
    verdict = "BLOCK";
    reasons.push(`Token security audit flagged high risk (score ${riskScore}/100).`);
  } else if (riskScore >= 35 || auditVerdictHint === "CAUTION" || auditVerdictHint === "WARNING" || auditVerdictHint === "REQUIRE_MANUAL_REVIEW") {
    verdict = "CAUTION";
    reasons.push(`Token security audit returned moderate risk (score ${riskScore}/100).`);
  } else if (tokenAudit) {
    reasons.push(`Token security audit passed (score ${riskScore}/100).`);
  } else {
    verdict = "CAUTION";
    reasons.push("Token security audit component unavailable; exercise caution.");
  }

  if (estimatedSlippageBps !== null) {
    if (estimatedSlippageBps >= 1000) {
      verdict = "BLOCK";
      reasons.push(`Severe DEX slippage (${estimatedSlippageBps} bps) for $${tradeSizeUsd} trade.`);
    } else if (estimatedSlippageBps >= 200) {
      if (verdict === "ALLOW") verdict = "CAUTION";
      reasons.push(`Elevated DEX slippage (${estimatedSlippageBps} bps) for $${tradeSizeUsd} trade.`);
    }
  }

  if (liquidityUsd !== null) {
    if (liquidityUsd < 1_000) {
      verdict = "BLOCK";
      reasons.push(`Critically thin DEX liquidity ($${Math.round(liquidityUsd)}).`);
    } else if (liquidityUsd < 25_000) {
      if (verdict === "ALLOW") verdict = "CAUTION";
      reasons.push(`Low DEX pool liquidity ($${Math.round(liquidityUsd)}).`);
    }
  }

  return {
    schemaVersion: "1.0.0",
    tier: "pre-trade-bundle",
    target: {
      address,
      chain: resolvedChain,
      symbol: resolvedSymbol,
    },
    verdict,
    riskScore,
    priceUsd,
    liquidityUsd,
    estimatedSlippageBps,
    reasons,
    components: {
      tokenAudit,
      livePrice,
      dexLiquidity,
      whaleFlow,
    },
    componentStatus: {
      tokenAudit: tokenAudit ? "ok" : "unavailable",
      livePrice: livePrice ? "ok" : "unavailable",
      dexLiquidity: dexLiquidity ? "ok" : "unavailable",
      whaleFlow: whaleFlow ? "ok" : "unavailable",
    },
    latencyMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  };
}
