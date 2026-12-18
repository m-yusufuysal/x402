import crypto from "node:crypto";
import { getAddress } from "viem";
import { z } from "zod";
import type { AttestationSigner, Ed25519Attestation } from "./attestation.js";
import { runCexArbScanner } from "./cex-trading-services.js";
import type { SupportedBaseNetwork } from "./config.js";
import {
  EVM_CHAIN_CONFIGS,
  SUPPORTED_EVM_CHAINS,
  normalizeEvmChain,
  type SupportedEvmChain,
} from "./evm-chains.js";

const P2_SUPPORTED_CHAINS = [...SUPPORTED_EVM_CHAINS, "solana"] as const;
export type P2Chain = SupportedEvmChain | "solana";

const P2ChainSchema = z.preprocess((raw) => {
  if (raw === undefined || raw === null || raw === "") return undefined;
  if (typeof raw === "string") {
    const lower = raw.trim().toLowerCase();
    if (lower === "solana" || lower === "sol") return "solana";
    const evm = normalizeEvmChain(lower);
    if (evm) return evm;
  }
  return raw;
}, z.enum(P2_SUPPORTED_CHAINS));
import { auditContractRisk, type ChainInspector } from "./oracle.js";
import { UpstreamDataUnavailableError } from "./suite-services.js";

// =============================================================================
// BaseGuard P2 High-Ticket Alpha & Institutional Cryptographically Attested APIs
// 1. POST /api/v1/mev-slippage-simulator ($0.008 USDC)
// 2. POST /api/v1/smart-money-pnl ($0.015 USDC)
// 3. POST /api/v1/crypto-catalyst-signal ($0.008 USDC)
// 4. POST /api/v1/signed-compliance-certificate ($0.05 USDC — Ed25519 JCS)
// 5. POST /api/v1/signed-price-attestation ($0.05 USDC — Ed25519 JCS)
// =============================================================================

export const MEV_SLIPPAGE_SIMULATOR_PATH = "/api/v1/mev-slippage-simulator";
export const MEV_SLIPPAGE_SIMULATOR_PRICE_USD = "$0.008";
export const MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC = 8_000;

export const SMART_MONEY_PNL_PATH = "/api/v1/smart-money-pnl";
export const SMART_MONEY_PNL_PRICE_USD = "$0.015";
export const SMART_MONEY_PNL_ATOMIC_USDC = 15_000;

export const CRYPTO_CATALYST_SIGNAL_PATH = "/api/v1/crypto-catalyst-signal";
export const CRYPTO_CATALYST_SIGNAL_PRICE_USD = "$0.008";
export const CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC = 8_000;

export const SIGNED_COMPLIANCE_CERTIFICATE_PATH = "/api/v1/signed-compliance-certificate";
export const SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD = "$0.05";
export const SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC = 50_000;

export const SIGNED_PRICE_ATTESTATION_PATH = "/api/v1/signed-price-attestation";
export const SIGNED_PRICE_ATTESTATION_PRICE_USD = "$0.05";
export const SIGNED_PRICE_ATTESTATION_ATOMIC_USDC = 50_000;

const EVM_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const SOLANA_ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const MEV_SWR_FRESH_MS = 15_000;
const MEV_SWR_STALE_MS = 90_000;

const SMART_MONEY_SWR_FRESH_MS = 30_000;
const SMART_MONEY_SWR_STALE_MS = 120_000;

const CATALYST_SWR_FRESH_MS = 60_000;
const CATALYST_SWR_STALE_MS = 300_000;

const DEFAULT_BASE_RPC_URL = "https://mainnet.base.org";
const DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com";

const CATALYST_RSS_FEEDS = [
  "https://www.coindesk.com/arc/outboundfeeds/rss/",
  "https://cointelegraph.com/rss",
];

// =============================================================================
// Zod Request Schemas
// =============================================================================

export const MevSlippageSimulatorRequestSchema = z
  .object({
    tokenAddress: z.string().trim().min(20).max(64),
    tradeSizeUsd: z.number().min(10).max(10_000_000).optional().default(1000),
    chain: P2ChainSchema.optional().default("base"),
    side: z.enum(["buy", "sell"]).optional().default("buy"),
    maxSlippageBps: z.number().min(1).max(5000).optional().default(100),
  })
  .superRefine((val, ctx) => {
    if (val.chain === "solana") {
      if (!SOLANA_ADDRESS_RE.test(val.tokenAddress)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["tokenAddress"],
          message: "Invalid Solana base58 mint address",
        });
      }
    } else if (!EVM_ADDRESS_RE.test(val.tokenAddress)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["tokenAddress"],
        message: "Invalid Base 0x EVM token address",
      });
    }
  });

export type MevSlippageSimulatorInput = z.infer<typeof MevSlippageSimulatorRequestSchema>;

export const SmartMoneyPnlRequestSchema = z
  .object({
    wallet: z.string().trim().min(20).max(64),
    chain: P2ChainSchema.optional().default("base"),
  })
  .superRefine((val, ctx) => {
    if (val.chain === "solana") {
      if (!SOLANA_ADDRESS_RE.test(val.wallet)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["wallet"],
          message: "Invalid Solana base58 wallet address",
        });
      }
    } else if (!EVM_ADDRESS_RE.test(val.wallet)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["wallet"],
        message: "Invalid Base 0x EVM wallet address",
      });
    }
  });

export type SmartMoneyPnlInput = z.infer<typeof SmartMoneyPnlRequestSchema>;

export const CryptoCatalystSignalRequestSchema = z.object({
  symbol: z.string().trim().min(2).max(16).optional(),
  limit: z.number().int().min(1).max(20).optional().default(8),
});

export type CryptoCatalystSignalInput = z.infer<typeof CryptoCatalystSignalRequestSchema>;

export const SignedComplianceCertificateRequestSchema = z
  .object({
    wallet: z.string().trim().min(20).max(64),
    counterpartyContract: z.string().trim().min(20).max(64).optional(),
    chain: P2ChainSchema.optional().default("base"),
    purpose: z.string().trim().max(200).optional().default("PRE_SETTLEMENT_COMPLIANCE"),
  })
  .superRefine((val, ctx) => {
    if (val.chain === "solana") {
      if (!SOLANA_ADDRESS_RE.test(val.wallet)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["wallet"],
          message: "Invalid Solana base58 wallet address",
        });
      }
      if (val.counterpartyContract && !SOLANA_ADDRESS_RE.test(val.counterpartyContract)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["counterpartyContract"],
          message: "Invalid Solana base58 counterparty address",
        });
      }
    } else {
      if (!EVM_ADDRESS_RE.test(val.wallet)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["wallet"],
          message: "Invalid Base 0x EVM wallet address",
        });
      }
      if (val.counterpartyContract && !EVM_ADDRESS_RE.test(val.counterpartyContract)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["counterpartyContract"],
          message: "Invalid Base 0x EVM counterparty contract address",
        });
      }
    }
  });

export type SignedComplianceCertificateInput = z.infer<
  typeof SignedComplianceCertificateRequestSchema
>;

export const SignedPriceAttestationRequestSchema = z.object({
  symbol: z.string().trim().min(2).max(16),
});

export type SignedPriceAttestationInput = z.infer<typeof SignedPriceAttestationRequestSchema>;

// =============================================================================
// Result Types
// =============================================================================

export type MevRiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ExecutionAdvice =
  | "PUBLIC_RPC_SAFE"
  | "USE_PRIVATE_RPC"
  | "SPLIT_ORDER_AND_PRIVATE_RPC";

export interface MevSlippageSimulatorResult {
  schemaVersion: "1.0.0";
  service: "mev-slippage-simulator";
  tokenAddress: string;
  chain: P2Chain;
  side: "buy" | "sell";
  tradeSizeUsd: number;
  maxSlippageBps: number;
  priceUsd: number | null;
  poolLiquidityUsd: number;
  poolVolume24hUsd: number;
  priceImpactBps: number;
  estimatedSlippageBps: number;
  recommendedMinOutBps: number;
  estimatedSandwichProfitUsd: number;
  mevRiskLevel: MevRiskLevel;
  exceedsMaxSlippage: boolean;
  recommendedChunks: number;
  executionAdvice: ExecutionAdvice;
  cacheHit: boolean;
  staleServed: boolean;
  dataAgeMs: number;
  latencyMs: number;
  timestamp: string;
}

export type WalletArchetype =
  | "SMART_MONEY"
  | "ACTIVE_TRADER"
  | "BOT_OR_CONTRACT"
  | "FRESH_WALLET"
  | "DORMANT";
export type CopyTradeSignal = "FOLLOW" | "WATCH" | "IGNORE";

export interface SmartMoneyPnlResult {
  schemaVersion: "1.0.0";
  service: "smart-money-pnl";
  wallet: string;
  chain: P2Chain;
  nativeSymbol: "ETH" | "BNB" | "POL" | "AVAX" | "MON" | "SOL";
  nativeBalance: number;
  txCount: number;
  isContract: boolean;
  smartMoneyScore: number;
  activityHeuristicScore: number;
  /** @deprecated Heuristic activity index; not realized trade win rate. Prefer `activityHeuristicIndex`. */
  estimatedWinRatePct: number;
  activityHeuristicIndex: number;
  methodologyNote: string;
  archetype: WalletArchetype;
  copyTradeSignal: CopyTradeSignal;
  riskFlags: string[];
  cacheHit: boolean;
  staleServed: boolean;
  dataAgeMs: number;
  latencyMs: number;
  timestamp: string;
}

export type CatalystDirection = "BULLISH" | "BEARISH" | "NEUTRAL";
export type CatalystType =
  | "REGULATORY"
  | "EXCHANGE_LISTING"
  | "EXPLOIT_SECURITY"
  | "ETF_MACRO"
  | "PROTOCOL_UPGRADE"
  | "MARKET_FLOW";

export interface CryptoCatalystItem {
  title: string;
  publishedAt: string | null;
  tickers: string[];
  direction: CatalystDirection;
  impactScore: number;
  catalystType: CatalystType;
  summary: string;
}

export interface CryptoCatalystSignalResult {
  schemaVersion: "1.0.0";
  service: "crypto-catalyst-signal";
  symbol: string | null;
  overallBias: CatalystDirection;
  count: number;
  catalysts: CryptoCatalystItem[];
  cacheHit: boolean;
  staleServed: boolean;
  dataAgeMs: number;
  fetchedAtMs: number;
  latencyMs: number;
  timestamp: string;
}

export type ComplianceCertificateVerdict = "CLEARED" | "ENHANCED_REVIEW" | "BLOCKED";

export interface SignedComplianceCertificateCore {
  certificateId: string;
  schemaVersion: "1.0.0";
  service: "signed-compliance-certificate";
  issuedAt: string;
  validUntil: string;
  wallet: string;
  counterpartyContract: string | null;
  chain: P2Chain;
  purpose: string;
  verdict: ComplianceCertificateVerdict;
  riskScore: number;
  checks: {
    walletCompliance: {
      status: "PASS" | "WARN" | "FAIL";
      isSanctioned: boolean;
      riskFlags: string[];
      score: number;
    };
    counterpartyContract: {
      status: "PASS" | "WARN" | "FAIL";
      isContract: boolean;
      riskScore: number;
      flags: string[];
    } | null;
  };
  jwksUrl: string;
  erc8004AgentId: number | null;
  erc8004RegistryAddress: string | null;
}

export interface SignedComplianceCertificateResult extends SignedComplianceCertificateCore {
  ed25519Attestation: Ed25519Attestation;
}

export interface SignedPriceAttestationCore {
  attestationId: string;
  schemaVersion: "1.0.0";
  service: "signed-price-attestation";
  symbol: string;
  issuedAt: string;
  validUntil: string;
  medianPriceUsd: number;
  dispersionBps: number;
  venueCount: number;
  quorumMet: boolean;
  venuePrices: Array<{ venue: string; priceUsd: number }>;
  jwksUrl: string;
  erc8004AgentId: number | null;
  erc8004RegistryAddress: string | null;
}

export interface SignedPriceAttestationResult extends SignedPriceAttestationCore {
  ed25519Attestation: Ed25519Attestation;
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

const p2Cache = new Map<string, SwrCacheEntry>();
const p2InFlight = new Map<string, Promise<unknown>>();

function p2CacheSet(key: string, value: unknown, freshMs: number, staleMs: number): void {
  if (!p2Cache.has(key) && p2Cache.size >= 256) {
    const oldest = p2Cache.keys().next().value;
    if (oldest !== undefined) p2Cache.delete(oldest);
  }
  const now = Date.now();
  p2Cache.set(key, {
    value,
    fetchedAt: now,
    freshUntil: now + freshMs,
    staleUntil: now + Math.max(freshMs, staleMs),
  });
}

export function clearP2SwrCacheForTests(): void {
  p2Cache.clear();
  p2InFlight.clear();
}

async function p2SwrFetch<T>(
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
  const entry = p2Cache.get(key) as SwrCacheEntry<T> | undefined;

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
        p2CacheSet(key, fresh, freshMs, staleMs);
        return fresh;
      })
      .finally(() => {
        if (p2InFlight.get(key) === p) {
          p2InFlight.delete(key);
        }
      });
    p2InFlight.set(key, p);
    return p;
  };

  if (entry && now <= entry.staleUntil) {
    if (!p2InFlight.has(key)) {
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

  const inFlight = (p2InFlight.get(key) as Promise<T> | undefined) ?? startLiveRefresh();
  try {
    const fresh = await inFlight;
    const stored = p2Cache.get(key) as SwrCacheEntry<T> | undefined;
    const fetchedAtMs = stored?.fetchedAt ?? Date.now();
    return {
      data: fresh,
      cacheHit: false,
      staleServed: false,
      fetchedAtMs,
      dataAgeMs: Math.max(1, Date.now() - fetchedAtMs),
    };
  } catch (err) {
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

function toFiniteNumber(val: unknown): number {
  if (typeof val === "number") return Number.isFinite(val) ? val : 0;
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val);
    return Number.isFinite(n) ? n : 0;
  }
  return 0;
}

function normalizeCryptoSymbol(raw: string): string {
  const cleaned = raw.trim().toUpperCase();
  const stripped = cleaned.replace(/(?:[-/_]?(?:USDT|USDC|USD|PERP|SWAP))+$/i, "");
  const candidate = stripped.length >= 2 ? stripped : cleaned;
  return candidate.replace(/[^A-Z0-9]/g, "");
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function safeHexToBigInt(hex: unknown): bigint {
  if (typeof hex !== "string") {
    throw new Error("Invalid hex string");
  }
  const trimmed = hex.trim();
  if (trimmed === "" || trimmed === "0x" || trimmed === "0X") {
    return 0n;
  }
  return BigInt(trimmed);
}

// =============================================================================
// 1. POST /api/v1/mev-slippage-simulator ($0.008 USDC)
// =============================================================================

interface PoolSnapshot {
  liquidityUsd: number;
  volume24hUsd: number;
  priceUsd: number | null;
}

export async function runMevSlippageSimulator(
  rawInput: Partial<MevSlippageSimulatorInput>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
): Promise<MevSlippageSimulatorResult> {
  const t0 = Date.now();
  const input = MevSlippageSimulatorRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const normalizedAddr =
    input.chain !== "solana" ? input.tokenAddress.toLowerCase() : input.tokenAddress;
  const cacheKey = `mev-pool:${input.chain}:${normalizedAddr}`;

  const { data: pool, cacheHit, staleServed, dataAgeMs } = await p2SwrFetch<PoolSnapshot>(
    cacheKey,
    async () => {
      let res: Response;
      try {
        res = await fetchFn(
          `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(input.tokenAddress)}`,
          {
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(5_000),
          }
        );
      } catch {
        throw new UpstreamDataUnavailableError(
          "mev-slippage-simulator",
          "DEX pool liquidity feed temporarily unavailable",
          15
        );
      }
      if (!res.ok) {
        throw new UpstreamDataUnavailableError(
          "mev-slippage-simulator",
          `DEX pool liquidity feed returned HTTP ${res.status}`,
          15
        );
      }
      let json: {
        pairs?: Array<{
          chainId?: string;
          priceUsd?: string | number;
          liquidity?: { usd?: number | string };
          volume?: { h24?: number | string };
        }>;
      };
      try {
        json = (await res.json()) as typeof json;
      } catch {
        throw new UpstreamDataUnavailableError(
          "mev-slippage-simulator",
          "DEX pool liquidity feed returned malformed JSON",
          15
        );
      }

      const pairs = Array.isArray(json?.pairs) ? json.pairs : [];
      const expectedSlug =
        input.chain === "solana" ? "solana" : EVM_CHAIN_CONFIGS[input.chain].dexScreenerSlug;
      const matchingPairs = pairs.filter((p) => {
        const cid = String(p.chainId || "").toLowerCase();
        return !cid || cid === expectedSlug;
      });
      const candidates = matchingPairs.filter(
        (p) => toFiniteNumber(p.liquidity?.usd) > 0
      );

      if (candidates.length === 0) {
        throw new UpstreamDataUnavailableError(
          "mev-slippage-simulator",
          "No active DEX liquidity pool found for requested token",
          15
        );
      }

      candidates.sort(
        (a, b) => toFiniteNumber(b.liquidity?.usd) - toFiniteNumber(a.liquidity?.usd)
      );
      const best = candidates[0];
      const liquidityUsd = Math.round(toFiniteNumber(best.liquidity?.usd));
      const volume24hUsd = Math.round(toFiniteNumber(best.volume?.h24));
      const rawPrice = toFiniteNumber(best.priceUsd);

      return {
        liquidityUsd,
        volume24hUsd,
        priceUsd: rawPrice > 0 ? rawPrice : null,
      };
    },
    MEV_SWR_FRESH_MS,
    MEV_SWR_STALE_MS,
    bypassCache
  );

  // Constant-product AMM (x * y = k): single-sided reserve R = L / 2
  const reserveUsd = Math.max(1, pool.liquidityUsd / 2);
  const dx = input.tradeSizeUsd;
  const priceImpactFrac = dx / (reserveUsd + dx);
  const priceImpactBps = Number(Math.min(9999, priceImpactFrac * 10_000).toFixed(2));

  // Typical AMM fee (30 bps) + dynamic volatility buffer if volume/liquidity velocity is elevated
  const feeBps = 30;
  const velocityRatio = pool.liquidityUsd > 0 ? pool.volume24hUsd / pool.liquidityUsd : 0;
  const volatilityBufferBps = Number(Math.min(40, velocityRatio * 5).toFixed(2));
  const estimatedSlippageBps = Number(
    Math.min(9999, priceImpactBps + feeBps + volatilityBufferBps).toFixed(2)
  );

  const recommendedToleranceBps = Math.ceil(estimatedSlippageBps * 1.2 + 15);
  const recommendedMinOutBps = Math.max(
    5000,
    10_000 - Math.min(5000, recommendedToleranceBps)
  );

  // Sandwich extraction model: front-run + victim impact - gas/priority fee overhead
  const gasCostUsd = input.chain === "solana" ? 0.01 : 0.05;
  const extractableFrac = Math.max(
    0,
    Math.min(0.15, (priceImpactBps / 10_000) * 0.65)
  );
  const estimatedSandwichProfitUsd = Number(
    Math.max(0, dx * extractableFrac - gasCostUsd).toFixed(2)
  );

  const exceedsMaxSlippage = estimatedSlippageBps > input.maxSlippageBps;

  let mevRiskLevel: MevRiskLevel = "LOW";
  if (
    estimatedSandwichProfitUsd >= 100 ||
    priceImpactBps >= 500 ||
    (exceedsMaxSlippage && estimatedSandwichProfitUsd >= 25)
  ) {
    mevRiskLevel = "CRITICAL";
  } else if (
    estimatedSandwichProfitUsd >= 20 ||
    priceImpactBps >= 200 ||
    exceedsMaxSlippage
  ) {
    mevRiskLevel = "HIGH";
  } else if (estimatedSandwichProfitUsd >= 3 || priceImpactBps >= 50) {
    mevRiskLevel = "MEDIUM";
  }

  const targetChunkImpactBps = Math.max(25, Math.min(80, input.maxSlippageBps * 0.6));
  const recommendedChunks = Math.max(
    1,
    Math.min(10, Math.ceil(priceImpactBps / targetChunkImpactBps))
  );

  const executionAdvice: ExecutionAdvice =
    recommendedChunks > 1 || mevRiskLevel === "CRITICAL"
      ? "SPLIT_ORDER_AND_PRIVATE_RPC"
      : mevRiskLevel === "HIGH" || mevRiskLevel === "MEDIUM"
        ? "USE_PRIVATE_RPC"
        : "PUBLIC_RPC_SAFE";

  return {
    schemaVersion: "1.0.0",
    service: "mev-slippage-simulator",
    tokenAddress: input.tokenAddress,
    chain: input.chain,
    side: input.side,
    tradeSizeUsd: input.tradeSizeUsd,
    maxSlippageBps: input.maxSlippageBps,
    priceUsd: pool.priceUsd,
    poolLiquidityUsd: pool.liquidityUsd,
    poolVolume24hUsd: pool.volume24hUsd,
    priceImpactBps,
    estimatedSlippageBps,
    recommendedMinOutBps,
    estimatedSandwichProfitUsd,
    mevRiskLevel,
    exceedsMaxSlippage,
    recommendedChunks,
    executionAdvice,
    cacheHit,
    staleServed,
    dataAgeMs,
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}

// =============================================================================
// 2. POST /api/v1/smart-money-pnl ($0.015 USDC)
// =============================================================================

interface WalletTelemetry {
  nativeBalance: number;
  txCount: number;
  isContract: boolean;
  successRateHint: number | null;
}

async function rpcPost<T>(
  fetchFn: typeof fetch,
  url: string,
  method: string,
  params: unknown[]
): Promise<T> {
  const res = await fetchFn(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) {
    throw new Error(`RPC HTTP ${res.status}`);
  }
  const json = (await res.json()) as { result?: T; error?: { message?: string } };
  if (json.error) {
    throw new Error(json.error.message || "RPC error");
  }
  if (json.result === undefined) {
    throw new Error("RPC missing result");
  }
  return json.result;
}

export async function runSmartMoneyPnl(
  rawInput: Partial<SmartMoneyPnlInput>,
  options?: {
    fetchImpl?: typeof fetch;
    bypassCache?: boolean;
    baseRpcUrl?: string;
    solanaRpcUrl?: string;
  }
): Promise<SmartMoneyPnlResult> {
  const t0 = Date.now();
  const input = SmartMoneyPnlRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const baseRpcUrl = options?.baseRpcUrl || process.env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL;
  const solanaRpcUrl =
    options?.solanaRpcUrl || process.env.SOLANA_RPC_URL || DEFAULT_SOLANA_RPC_URL;

  const normalizedWallet =
    input.chain !== "solana" ? getAddress(input.wallet.toLowerCase()) : input.wallet;
  const cacheKey = `smart-money:${input.chain}:${normalizedWallet.toLowerCase()}`;
  const evmRpcUrl =
    input.chain === "solana"
      ? baseRpcUrl
      : input.chain === "base"
        ? baseRpcUrl
        : EVM_CHAIN_CONFIGS[input.chain].rpcUrls[0];

  const { data: telemetry, cacheHit, staleServed, dataAgeMs } = await p2SwrFetch<WalletTelemetry>(
    cacheKey,
    async () => {
      try {
        if (input.chain !== "solana") {
          const [balHex, nonceHex, codeHex] = await Promise.all([
            rpcPost<string>(fetchFn, evmRpcUrl, "eth_getBalance", [normalizedWallet, "latest"]),
            rpcPost<string>(fetchFn, evmRpcUrl, "eth_getTransactionCount", [
              normalizedWallet,
              "latest",
            ]),
            rpcPost<string>(fetchFn, evmRpcUrl, "eth_getCode", [normalizedWallet, "latest"]),
          ]);
          const nativeBalance = Number((Number(safeHexToBigInt(balHex)) / 1e18).toFixed(6));
          const txCount = Number(safeHexToBigInt(nonceHex));
          const isContract = typeof codeHex === "string" && codeHex !== "0x" && codeHex.length > 2;
          return { nativeBalance, txCount, isContract, successRateHint: null };
        } else {
          const [balResult, sigsResult] = await Promise.all([
            rpcPost<{ value?: number }>(fetchFn, solanaRpcUrl, "getBalance", [normalizedWallet]),
            rpcPost<Array<{ err?: unknown }>>(fetchFn, solanaRpcUrl, "getSignaturesForAddress", [
              normalizedWallet,
              { limit: 100 },
            ]),
          ]);
          const lamports = Number(balResult?.value ?? 0);
          if (!Number.isFinite(lamports)) {
            throw new Error("Invalid Solana lamports");
          }
          const sigs = Array.isArray(sigsResult) ? sigsResult : [];
          const nativeBalance = Number((lamports / 1e9).toFixed(6));
          const txCount = sigs.length;
          const successCount = sigs.filter((s) => s && s.err === null).length;
          const successRateHint = txCount > 0 ? successCount / txCount : null;
          return { nativeBalance, txCount, isContract: false, successRateHint };
        }
      } catch {
        throw new UpstreamDataUnavailableError(
          "smart-money-pnl",
          `${input.chain === "solana" ? "Solana" : EVM_CHAIN_CONFIGS[input.chain].displayName} RPC telemetry temporarily unavailable`,
          15
        );
      }
    },
    SMART_MONEY_SWR_FRESH_MS,
    SMART_MONEY_SWR_STALE_MS,
    bypassCache
  );

  const { nativeBalance, txCount, isContract, successRateHint } = telemetry;
  const riskFlags: string[] = [];

  if (isContract) riskFlags.push("CONTRACT_OR_BOT_ACCOUNT");
  if (txCount >= 5000) riskFlags.push("HIGH_TX_VELOCITY_BOT");
  if (txCount === 0) riskFlags.push("DORMANT_ZERO_ACTIVITY");
  else if (txCount < 5) riskFlags.push("FRESH_WALLET_LOW_HISTORY");

  const whaleThreshold = input.chain !== "solana" ? 1.5 : 25;
  const activeThreshold = input.chain !== "solana" ? 0.15 : 3;
  const dustThreshold = input.chain !== "solana" ? 0.005 : 0.05;
  if (nativeBalance < dustThreshold) riskFlags.push("DUST_NATIVE_BALANCE");

  let archetype: WalletArchetype;
  if (isContract || txCount >= 5000) {
    archetype = "BOT_OR_CONTRACT";
  } else if (txCount === 0 && nativeBalance < activeThreshold) {
    archetype = "DORMANT";
  } else if (txCount < 5) {
    archetype = "FRESH_WALLET";
  } else if (nativeBalance >= whaleThreshold && txCount >= 25) {
    archetype = "SMART_MONEY";
  } else if (txCount >= 10) {
    archetype = "ACTIVE_TRADER";
  } else {
    archetype = "FRESH_WALLET";
  }

  // Balance component (0-45)
  const balanceRatio = Math.min(1, nativeBalance / (whaleThreshold * 4));
  const balanceScore =
    nativeBalance >= whaleThreshold * 4
      ? 45
      : nativeBalance >= whaleThreshold
        ? 34 + Math.round(balanceRatio * 11)
        : nativeBalance >= activeThreshold
          ? 18 + Math.round((nativeBalance / whaleThreshold) * 14)
          : Math.round((nativeBalance / Math.max(activeThreshold, 0.0001)) * 15);

  // Activity maturity component (0-40)
  let activityScore = 0;
  if (txCount >= 25 && txCount <= 2500) {
    activityScore = 30 + Math.min(10, Math.round(Math.log10(txCount) * 3));
  } else if (txCount >= 10 && txCount < 25) {
    activityScore = 22;
  } else if (txCount > 2500 && txCount < 5000) {
    activityScore = 24;
  } else if (txCount >= 5000) {
    activityScore = 15;
  } else if (txCount >= 1) {
    activityScore = 8;
  }

  // EOA & execution cleanliness bonus (-20 to +15)
  const eoaBonus = isContract ? -20 : txCount >= 10 ? 15 : 5;

  const smartMoneyScore = Math.max(
    0,
    Math.min(100, Math.round(balanceScore + activityScore + eoaBonus))
  );

  let baseWinRate = 38 + smartMoneyScore * 0.36;
  if (successRateHint !== null) {
    baseWinRate = baseWinRate * 0.75 + successRateHint * 100 * 0.25;
  }
  if (isContract) baseWinRate -= 8;
  const estimatedWinRatePct = Number(
    Math.max(20, Math.min(85, baseWinRate)).toFixed(1)
  );

  const copyTradeSignal: CopyTradeSignal =
    archetype === "SMART_MONEY" && smartMoneyScore >= 70 && !isContract
      ? "FOLLOW"
      : smartMoneyScore >= 45 && !isContract
        ? "WATCH"
        : "IGNORE";

  return {
    schemaVersion: "1.0.0",
    service: "smart-money-pnl",
    wallet: normalizedWallet,
    chain: input.chain,
    nativeSymbol: input.chain === "solana" ? "SOL" : EVM_CHAIN_CONFIGS[input.chain].nativeSymbol,
    nativeBalance,
    txCount,
    isContract,
    smartMoneyScore,
    activityHeuristicScore: smartMoneyScore,
    estimatedWinRatePct,
    activityHeuristicIndex: estimatedWinRatePct,
    methodologyNote:
      "Heuristic on-chain activity profile (balance, tx cadence, contract type); not realized trade PnL.",
    archetype,
    copyTradeSignal,
    riskFlags,
    cacheHit,
    staleServed,
    dataAgeMs,
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}

// =============================================================================
// 3. POST /api/v1/crypto-catalyst-signal ($0.008 USDC)
// =============================================================================

const TRACKED_TICKER_PATTERNS: Array<{ ticker: string; pattern: RegExp }> = [
  { ticker: "BTC", pattern: /\b(btc|bitcoin)\b/i },
  { ticker: "ETH", pattern: /\b(eth|ethereum|ether)\b/i },
  { ticker: "SOL", pattern: /\b(sol|solana)\b/i },
  { ticker: "DOGE", pattern: /\b(doge|dogecoin)\b/i },
  { ticker: "XRP", pattern: /\b(xrp|ripple)\b/i },
  { ticker: "BNB", pattern: /\b(bnb|binance coin)\b/i },
  { ticker: "AVAX", pattern: /\b(avax|avalanche)\b/i },
  { ticker: "SUI", pattern: /\b(sui)\b/i },
  { ticker: "BASE", pattern: /\b(base l2|base chain|base network|coinbase base)\b/i },
  { ticker: "USDC", pattern: /\b(usdc|usd coin)\b/i },
];

const BULLISH_KEYWORDS = [
  "approval",
  "approved",
  "inflow",
  "inflows",
  "surge",
  "surges",
  "rally",
  "rallies",
  "breakout",
  "listing",
  "lists",
  "adoption",
  "upgrade",
  "partnership",
  "launch",
  "launches",
  "bullish",
  "record high",
  "all-time high",
  "rate cut",
  "accumulation",
  "treasury",
  "expands",
  "milestone",
];

const BEARISH_KEYWORDS = [
  "hack",
  "hacked",
  "exploit",
  "exploited",
  "drain",
  "drained",
  "stolen",
  "lawsuit",
  "sues",
  "ban",
  "banned",
  "delist",
  "delisting",
  "outflow",
  "outflows",
  "crash",
  "plunge",
  "slump",
  "liquidation",
  "liquidated",
  "bankrupt",
  "bankruptcy",
  "sanction",
  "sanctions",
  "warning",
  "bearish",
  "delay",
  "rejected",
  "fine",
  "probe",
  "vulnerability",
  "breach",
];

function safeCodePoint(cp: number): string {
  if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) return "";
  try {
    return String.fromCodePoint(cp);
  } catch {
    return "";
  }
}

function sanitizeThirdPartyVendorText(text: string): string {
  return text
    .replace(/\s*(?:[-–—|:]\s*)?(?:coindesk|cointelegraph)\s*$/i, "")
    .replace(/\b(coindesk|cointelegraph)\b/gi, "market wire")
    .replace(/\b(goplus|gopluslabs|honeypot\.is|dexscreener|blockscout)\b/gi, "on-chain analytics")
    .replace(/\s+/g, " ")
    .trim();
}

function decodeXmlEntities(raw: string): string {
  const unwrapped = raw
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;|&#39;|&#x27;/gi, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => safeCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => safeCodePoint(Number(dec)))
    .replace(/&amp;/g, "&");
  return sanitizeThirdPartyVendorText(unwrapped.replace(/<[^>]+>/g, " "));
}

function extractXmlTag(block: string, tag: string): string {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, "i");
  const match = block.match(re);
  return match ? decodeXmlEntities(match[1]) : "";
}

function parseRssItems(xml: string): Array<{ title: string; description: string; pubDate: string | null }> {
  const items: Array<{ title: string; description: string; pubDate: string | null }> = [];
  const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
  let match: RegExpExecArray | null;
  while ((match = itemRe.exec(xml)) !== null) {
    const block = match[1];
    const title = extractXmlTag(block, "title");
    if (!title) continue;
    const description = extractXmlTag(block, "description");
    const rawDate = extractXmlTag(block, "pubDate");
    let publishedAt: string | null = null;
    if (rawDate) {
      const parsed = Date.parse(rawDate);
      if (Number.isFinite(parsed)) {
        publishedAt = new Date(parsed).toISOString();
      }
    }
    items.push({ title, description, pubDate: publishedAt });
  }
  if (items.length === 0) {
    const entryRe = /<entry\b[^>]*>([\s\S]*?)<\/entry>/gi;
    while ((match = entryRe.exec(xml)) !== null) {
      const block = match[1];
      const title = extractXmlTag(block, "title");
      if (!title) continue;
      const description = extractXmlTag(block, "summary") || extractXmlTag(block, "content");
      const rawDate = extractXmlTag(block, "published") || extractXmlTag(block, "updated");
      let publishedAt: string | null = null;
      if (rawDate) {
        const parsed = Date.parse(rawDate);
        if (Number.isFinite(parsed)) {
          publishedAt = new Date(parsed).toISOString();
        }
      }
      items.push({ title, description, pubDate: publishedAt });
    }
  }
  return items;
}

function classifyCatalyst(title: string, description: string): CryptoCatalystItem {
  const combined = `${title} ${description}`.trim();
  const lower = combined.toLowerCase();

  const tickers: string[] = [];
  for (const entry of TRACKED_TICKER_PATTERNS) {
    if (entry.pattern.test(combined)) {
      tickers.push(entry.ticker);
    }
  }

  let catalystType: CatalystType = "MARKET_FLOW";
  if (/\b(hack|hacked|exploit|exploited|drain|drained|breach|stolen|vulnerability|phishing|rug)\b/i.test(lower)) {
    catalystType = "EXPLOIT_SECURITY";
  } else if (/\b(sec|cftc|lawsuit|ban|sanction|sanctions|compliance|senate|congress|regulation|regulatory|fine|settlement|probe)\b/i.test(lower)) {
    catalystType = "REGULATORY";
  } else if (/\b(etf|fed|fomc|cpi|inflation|rate cut|treasury|macro|inflow|outflow|blackrock|fidelity)\b/i.test(lower)) {
    catalystType = "ETF_MACRO";
  } else if (/\b(listing|lists|launchpool|delist|delisting|perpetual listing)\b/i.test(lower)) {
    catalystType = "EXCHANGE_LISTING";
  } else if (/\b(upgrade|mainnet|hard fork|testnet|roadmap|v2|v3|v4|integration|partnership|launch)\b/i.test(lower)) {
    catalystType = "PROTOCOL_UPGRADE";
  }

  let bullHits = 0;
  let bearHits = 0;
  for (const kw of BULLISH_KEYWORDS) {
    if (lower.includes(kw)) bullHits += 1;
  }
  for (const kw of BEARISH_KEYWORDS) {
    if (lower.includes(kw)) bearHits += 1;
  }

  let direction: CatalystDirection = "NEUTRAL";
  if (catalystType === "EXPLOIT_SECURITY") {
    direction = "BEARISH";
  } else if (bullHits > bearHits) {
    direction = "BULLISH";
  } else if (bearHits > bullHits) {
    direction = "BEARISH";
  }

  const typeWeight: Record<CatalystType, number> = {
    EXPLOIT_SECURITY: 72,
    REGULATORY: 66,
    ETF_MACRO: 64,
    EXCHANGE_LISTING: 60,
    PROTOCOL_UPGRADE: 54,
    MARKET_FLOW: 46,
  };
  const keywordBoost = Math.min(24, (bullHits + bearHits) * 7);
  const tickerBoost = Math.min(10, tickers.length * 4);
  const impactScore = Math.max(
    10,
    Math.min(100, Math.round(typeWeight[catalystType] + keywordBoost + tickerBoost))
  );

  const summarySource = description || title;
  const summary =
    summarySource.length > 220 ? `${summarySource.slice(0, 217).trim()}...` : summarySource;

  return {
    title,
    publishedAt: null,
    tickers,
    direction,
    impactScore,
    catalystType,
    summary,
  };
}

export async function runCryptoCatalystSignal(
  rawInput: Partial<CryptoCatalystSignalInput>,
  options?: { fetchImpl?: typeof fetch; bypassCache?: boolean }
): Promise<CryptoCatalystSignalResult> {
  const t0 = Date.now();
  const input = CryptoCatalystSignalRequestSchema.parse(rawInput ?? {});
  const fetchFn = options?.fetchImpl ?? fetch;
  const bypassCache = options?.bypassCache ?? Boolean(options?.fetchImpl);

  const { data: allCatalysts, cacheHit, staleServed, fetchedAtMs, dataAgeMs } = await p2SwrFetch<CryptoCatalystItem[]>(
    "crypto-catalysts:rss:v1",
    async () => {
      const feedResults = await Promise.all(
        CATALYST_RSS_FEEDS.map(async (url) => {
          try {
            const res = await fetchFn(url, {
              headers: { Accept: "application/rss+xml, application/xml, text/xml, */*" },
              signal: AbortSignal.timeout(5_000),
            });
            if (!res.ok) return [];
            const xml = await res.text();
            return parseRssItems(xml);
          } catch {
            return [];
          }
        })
      );

      const rawItems = feedResults.flat();
      if (rawItems.length === 0) {
        throw new UpstreamDataUnavailableError(
          "crypto-catalyst-signal",
          "Crypto catalyst news feeds temporarily unavailable",
          30
        );
      }

      const seen = new Set<string>();
      const classified: CryptoCatalystItem[] = [];
      for (const item of rawItems) {
        const dedupKey = item.title
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, " ")
          .trim()
          .slice(0, 72);
        if (!dedupKey || seen.has(dedupKey)) continue;
        seen.add(dedupKey);
        const c = classifyCatalyst(item.title, item.description);
        c.publishedAt = item.pubDate;
        classified.push(c);
      }

      classified.sort((a, b) => b.impactScore - a.impactScore);
      return classified;
    },
    CATALYST_SWR_FRESH_MS,
    CATALYST_SWR_STALE_MS,
    bypassCache
  );

  const filterSymbol = input.symbol ? normalizeCryptoSymbol(input.symbol) : null;
  const filterRe = filterSymbol ? new RegExp(`\\b${escapeRegExp(filterSymbol)}\\b`, "i") : null;
  const filtered = filterSymbol
    ? allCatalysts.filter(
        (c) =>
          c.tickers.includes(filterSymbol) ||
          (filterRe ? filterRe.test(c.title) : false)
      )
    : allCatalysts;

  const limited = filtered.slice(0, input.limit);

  let bullWeight = 0;
  let bearWeight = 0;
  for (const c of limited) {
    if (c.direction === "BULLISH") bullWeight += c.impactScore;
    else if (c.direction === "BEARISH") bearWeight += c.impactScore;
  }
  const overallBias: CatalystDirection =
    bullWeight > bearWeight * 1.15
      ? "BULLISH"
      : bearWeight > bullWeight * 1.15
        ? "BEARISH"
        : "NEUTRAL";

  return {
    schemaVersion: "1.0.0",
    service: "crypto-catalyst-signal",
    symbol: filterSymbol,
    overallBias,
    count: limited.length,
    catalysts: limited,
    cacheHit,
    staleServed,
    dataAgeMs,
    fetchedAtMs,
    latencyMs: Date.now() - t0,
    timestamp: new Date().toISOString(),
  };
}

// =============================================================================
// 4. POST /api/v1/signed-compliance-certificate ($0.05 USDC — Institutional)
// =============================================================================

async function screenWalletCompliance(
  wallet: string,
  chain: P2Chain,
  fetchFn: typeof fetch
): Promise<{ isSanctioned: boolean; riskFlags: string[]; score: number }> {
  const chainParam = chain === "solana" ? "solana" : String(EVM_CHAIN_CONFIGS[chain].chainId);
  let res: Response;
  try {
    res = await fetchFn(
      `https://api.gopluslabs.io/api/v1/address_security/${encodeURIComponent(wallet)}?chain_id=${chainParam}`,
      {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(4_500),
      }
    );
  } catch {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      "Institutional sanctions & AML screening layer temporarily unavailable",
      15
    );
  }
  if (!res.ok) {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      `Institutional sanctions screening layer returned HTTP ${res.status}`,
      15
    );
  }
  let json: { code?: number | string; message?: string; result?: Record<string, unknown> };
  try {
    json = (await res.json()) as {
      code?: number | string;
      message?: string;
      result?: Record<string, unknown>;
    };
  } catch {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      "Institutional sanctions screening layer returned malformed JSON",
      15
    );
  }
  if (json?.code !== undefined && Number(json.code) !== 1) {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      `Institutional sanctions screening layer returned upstream error code ${json.code}`,
      15
    );
  }
  const r = json?.result;
  if (!r || typeof r !== "object") {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      "Institutional sanctions screening layer returned empty result",
      15
    );
  }

  const isSanctioned = r.sanctioned === "1";
  const riskFlags: string[] = [];
  let score = 0;

  if (isSanctioned) {
    riskFlags.push("OFAC_SANCTIONED");
    score += 100;
  }
  if (
    r.stealing_attack === "1" ||
    r.phishing_activities === "1" ||
    r.cybercrime === "1" ||
    r.blackmail_activities === "1"
  ) {
    if (r.stealing_attack === "1") riskFlags.push("STEALING_ATTACK");
    if (r.phishing_activities === "1") riskFlags.push("PHISHING");
    if (r.cybercrime === "1") riskFlags.push("CYBERCRIME");
    if (r.blackmail_activities === "1") riskFlags.push("BLACKMAIL");
    score += 75;
  }
  if (
    r.money_laundering === "1" ||
    r.mixer === "1" ||
    r.darkweb_transactions === "1" ||
    r.fake_kyc === "1"
  ) {
    if (r.money_laundering === "1") riskFlags.push("MONEY_LAUNDERING");
    if (r.mixer === "1") riskFlags.push("MIXER_EXPOSURE");
    if (r.darkweb_transactions === "1") riskFlags.push("DARKWEB");
    if (r.fake_kyc === "1") riskFlags.push("FAKE_KYC");
    score += 55;
  }
  if (
    r.honeypot_related_address === "1" ||
    r.malicious_mining_activities === "1" ||
    Number(r.number_of_malicious_contracts_created ?? 0) > 0
  ) {
    if (r.malicious_mining_activities === "1") riskFlags.push("MALICIOUS_MINING");
    if (
      r.honeypot_related_address === "1" ||
      Number(r.number_of_malicious_contracts_created ?? 0) > 0
    ) {
      riskFlags.push("MALICIOUS_CONTRACT_DEPLOYER");
    }
    score += 60;
  }

  return {
    isSanctioned,
    riskFlags,
    score: Math.min(100, Math.max(0, score)),
  };
}

async function screenCounterpartyContract(
  contractAddress: string,
  chain: P2Chain,
  options: {
    fetchFn: typeof fetch;
    inspector?: ChainInspector;
    network: SupportedBaseNetwork;
    baseRpcUrl?: string;
    solanaRpcUrl?: string;
    useLiveInspector: boolean;
  }
): Promise<{ status: "PASS" | "WARN" | "FAIL"; isContract: boolean; riskScore: number; flags: string[] }> {
  if (chain !== "solana" && options.useLiveInspector && options.inspector) {
    try {
      const audit = await auditContractRisk({
        address: contractAddress,
        network: chain === "base" ? options.network : chain,
        includeBytecodeMetrics: false,
        priceUsd: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
        payer: null,
        inspector: options.inspector,
      });
      const flags = audit.findings.map((f) => f.id);
      const riskScore = audit.risk.score;
      return {
        status: riskScore >= 70 ? "FAIL" : riskScore >= 30 ? "WARN" : "PASS",
        isContract: audit.target.accountType === "SMART_CONTRACT",
        riskScore,
        flags,
      };
    } catch {
      // Fallback to direct RPC bytecode check below
    }
  }

  if (chain !== "solana") {
    const evmRpcUrl =
      chain === "base"
        ? options.baseRpcUrl || process.env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL
        : EVM_CHAIN_CONFIGS[chain].rpcUrls[0];
    let codeHex: string;
    try {
      codeHex = await rpcPost<string>(options.fetchFn, evmRpcUrl, "eth_getCode", [
        contractAddress,
        "latest",
      ]);
    } catch {
      throw new UpstreamDataUnavailableError(
        "signed-compliance-certificate",
        "Counterparty contract screening RPC temporarily unavailable",
        15
      );
    }
    const isContract = typeof codeHex === "string" && codeHex !== "0x" && codeHex.length > 2;
    const flags: string[] = [];
    let riskScore = 10;
    if (!isContract) {
      flags.push("COUNTERPARTY_NOT_A_CONTRACT");
      riskScore = 25;
    }
    return {
      status: riskScore >= 70 ? "FAIL" : riskScore >= 30 ? "WARN" : "PASS",
      isContract,
      riskScore,
      flags,
    };
  }

  const solanaRpcUrl = options.solanaRpcUrl || process.env.SOLANA_RPC_URL || DEFAULT_SOLANA_RPC_URL;
  let acct: { value?: { executable?: boolean } | null };
  try {
    acct = await rpcPost<{ value?: { executable?: boolean } | null }>(
      options.fetchFn,
      solanaRpcUrl,
      "getAccountInfo",
      [contractAddress, { encoding: "base64" }]
    );
  } catch {
    throw new UpstreamDataUnavailableError(
      "signed-compliance-certificate",
      "Solana counterparty contract screening RPC temporarily unavailable",
      15
    );
  }
  const isContract = Boolean(acct?.value?.executable);
  return {
    status: "PASS",
    isContract,
    riskScore: isContract ? 15 : 20,
    flags: isContract ? [] : ["NON_EXECUTABLE_SOLANA_ACCOUNT"],
  };
}

export async function runSignedComplianceCertificate(
  rawInput: Partial<SignedComplianceCertificateInput>,
  ctx: {
    attestationSigner: AttestationSigner;
    payTo: string;
    publicBaseUrl: string;
    network: SupportedBaseNetwork;
    erc8004AgentId?: number;
    erc8004RegistryAddress?: string;
    inspector?: ChainInspector;
    baseRpcUrl?: string;
    solanaRpcUrl?: string;
    fetchImpl?: typeof fetch;
  }
): Promise<SignedComplianceCertificateResult> {
  const input = SignedComplianceCertificateRequestSchema.parse(rawInput ?? {});
  const fetchFn = ctx.fetchImpl ?? fetch;

  const normalizedWallet =
    input.chain !== "solana" ? getAddress(input.wallet.toLowerCase()) : input.wallet;
  const normalizedCounterparty = input.counterpartyContract
    ? input.chain !== "solana"
      ? getAddress(input.counterpartyContract.toLowerCase())
      : input.counterpartyContract
    : null;

  const [walletCheck, counterpartyCheck] = await Promise.all([
    screenWalletCompliance(normalizedWallet, input.chain, fetchFn),
    normalizedCounterparty
      ? screenCounterpartyContract(normalizedCounterparty, input.chain, {
          fetchFn,
          inspector: ctx.inspector,
          network: ctx.network,
          baseRpcUrl: ctx.baseRpcUrl,
          solanaRpcUrl: ctx.solanaRpcUrl,
          useLiveInspector: !ctx.fetchImpl,
        })
      : Promise.resolve(null),
  ]);

  const combinedScore = Math.min(
    100,
    Math.max(walletCheck.score, counterpartyCheck ? counterpartyCheck.riskScore : 0)
  );

  const verdict: ComplianceCertificateVerdict =
    walletCheck.isSanctioned || combinedScore >= 70
      ? "BLOCKED"
      : combinedScore >= 30
        ? "ENHANCED_REVIEW"
        : "CLEARED";

  const issuedDate = new Date();
  const validUntilDate = new Date(issuedDate.getTime() + 15 * 60 * 1000);

  const core: SignedComplianceCertificateCore = {
    certificateId: `bg-cert-${crypto.randomUUID()}`,
    schemaVersion: "1.0.0",
    service: "signed-compliance-certificate",
    issuedAt: issuedDate.toISOString(),
    validUntil: validUntilDate.toISOString(),
    wallet: normalizedWallet,
    counterpartyContract: normalizedCounterparty,
    chain: input.chain,
    purpose: input.purpose,
    verdict,
    riskScore: combinedScore,
    checks: {
      walletCompliance: {
        status:
          walletCheck.isSanctioned || walletCheck.score >= 70
            ? "FAIL"
            : walletCheck.score >= 30
              ? "WARN"
              : "PASS",
        isSanctioned: walletCheck.isSanctioned,
        riskFlags: walletCheck.riskFlags,
        score: walletCheck.score,
      },
      counterpartyContract: counterpartyCheck,
    },
    jwksUrl: `${ctx.publicBaseUrl}/.well-known/jwks.json`,
    erc8004AgentId: ctx.erc8004AgentId ?? null,
    erc8004RegistryAddress: ctx.erc8004RegistryAddress ?? null,
  };

  const ed25519Attestation = ctx.attestationSigner.signPayload(
    SIGNED_COMPLIANCE_CERTIFICATE_PATH,
    ctx.payTo,
    core
  );

  return {
    ...core,
    ed25519Attestation,
  };
}

// =============================================================================
// 5. POST /api/v1/signed-price-attestation ($0.05 USDC — Institutional)
// =============================================================================

export async function runSignedPriceAttestation(
  rawInput: Partial<SignedPriceAttestationInput>,
  ctx: {
    attestationSigner: AttestationSigner;
    payTo: string;
    publicBaseUrl: string;
    erc8004AgentId?: number;
    erc8004RegistryAddress?: string;
    fetchImpl?: typeof fetch;
    bypassCache?: boolean;
  }
): Promise<SignedPriceAttestationResult> {
  const input = SignedPriceAttestationRequestSchema.parse(rawInput ?? {});
  const symbol = normalizeCryptoSymbol(input.symbol);
  if (!symbol || symbol.length < 2) {
    throw new Error("INVALID_SYMBOL: Provide a valid crypto asset ticker (e.g. BTC, ETH, SOL).");
  }

  let arbResult: Awaited<ReturnType<typeof runCexArbScanner>>;
  try {
    arbResult = await runCexArbScanner(
      { symbol },
      { fetchImpl: ctx.fetchImpl, bypassCache: ctx.bypassCache }
    );
  } catch {
    throw new UpstreamDataUnavailableError(
      "signed-price-attestation",
      `Multi-venue spot price feeds unavailable for ${symbol}`,
      15
    );
  }

  const venuePrices = arbResult.venues
    .filter((v) => Number.isFinite(v.priceUsd) && v.priceUsd > 0)
    .map((v) => ({ venue: v.venue, priceUsd: v.priceUsd }))
    .sort((a, b) => a.priceUsd - b.priceUsd);

  const quorumMet = venuePrices.length >= 2;
  if (!quorumMet) {
    throw new UpstreamDataUnavailableError(
      "signed-price-attestation",
      `Multi-venue oracle quorum not met for ${symbol} (need >= 2 venues, got ${venuePrices.length})`,
      15
    );
  }

  const mid = Math.floor(venuePrices.length / 2);
  const medianPriceUsd =
    venuePrices.length % 2 === 1
      ? venuePrices[mid].priceUsd
      : Number(((venuePrices[mid - 1].priceUsd + venuePrices[mid].priceUsd) / 2).toFixed(6));

  const minPrice = venuePrices[0].priceUsd;
  const maxPrice = venuePrices[venuePrices.length - 1].priceUsd;
  const dispersionBps = Number(
    (((maxPrice - minPrice) / medianPriceUsd) * 10_000).toFixed(2)
  );

  const issuedDate = new Date();
  const validUntilDate = new Date(issuedDate.getTime() + 60 * 1000);

  const core: SignedPriceAttestationCore = {
    attestationId: `bg-price-${crypto.randomUUID()}`,
    schemaVersion: "1.0.0",
    service: "signed-price-attestation",
    symbol,
    issuedAt: issuedDate.toISOString(),
    validUntil: validUntilDate.toISOString(),
    medianPriceUsd,
    dispersionBps,
    venueCount: venuePrices.length,
    quorumMet: true,
    venuePrices,
    jwksUrl: `${ctx.publicBaseUrl}/.well-known/jwks.json`,
    erc8004AgentId: ctx.erc8004AgentId ?? null,
    erc8004RegistryAddress: ctx.erc8004RegistryAddress ?? null,
  };

  const ed25519Attestation = ctx.attestationSigner.signPayload(
    SIGNED_PRICE_ATTESTATION_PATH,
    ctx.payTo,
    core
  );

  return {
    ...core,
    ed25519Attestation,
  };
}
