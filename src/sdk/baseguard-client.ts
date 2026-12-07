/**
 * BaseGuard Official TypeScript / ESM Client SDK (v1.7.0)
 *
 * Typed client for all 18 x402 pay-per-call Base endpoints ($0.001–$0.08 USDC)
 * plus free discovery/health/samples endpoints.
 *
 * Works with standard `fetch` (for free endpoints or X-PAYMENT-ETH-TX rail)
 * or an x402-wrapped `fetch` from `x402-fetch` (`wrapFetchWithPayment(fetch, signer)`).
 */

export type BaseGuardChain = "base" | "base-sepolia";

/** Compatible with both standard `fetch` and `x402-fetch`'s `wrapFetchWithPayment(fetch, signer)` */
export type BaseGuardFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface BaseGuardClientOptions {
  /** Base URL of the BaseGuard API (default: "https://baseguard.xyz") */
  baseUrl?: string;
  /** Custom fetch implementation (e.g. `wrapFetchWithPayment(fetch, signer)` from `x402-fetch`) */
  fetchImpl?: BaseGuardFetchLike;
  /** Default chain for chain-aware endpoints (default: "base") */
  defaultChain?: BaseGuardChain;
  /** Optional extra headers sent on every request */
  defaultHeaders?: Record<string, string>;
}

export interface BaseGuardCallOptions {
  /** Optional Idempotency-Key for zero-double-charge replay safety */
  idempotencyKey?: string;
  /** Optional confirmed Base ETH/WETH tx hash for Native ETH/WETH payment rail */
  ethPaymentTxHash?: `0x${string}`;
  /** Optional per-request custom headers */
  headers?: Record<string, string>;
}

export class BaseGuardApiError extends Error {
  public readonly status: number;
  public readonly body: unknown;
  public readonly paymentRequired: unknown | null;

  constructor(status: number, message: string, body: unknown, paymentRequired: unknown | null = null) {
    super(message);
    this.name = "BaseGuardApiError";
    this.status = status;
    this.body = body;
    this.paymentRequired = paymentRequired;
  }
}

export interface BaseGuardAttestation {
  algorithm: "sha256";
  payloadHash: string;
  auditedAt: string;
  blockNumber?: string | null;
}

export interface BaseGuardBilling {
  protocol: "x402";
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
  network: string;
  costUsd: string;
  latencyMs: number;
  payer: string | null;
  cacheHit?: boolean;
}

export interface BasenameResolveResponse {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "basename-resolve";
  query: string;
  direction: "forward" | "reverse";
  resolved: boolean;
  name: string | null;
  address: string | null;
  node: string;
  resolver: string;
  chain: "base";
  chainId: 8453;
  attestation: BaseGuardAttestation;
  billing: BaseGuardBilling;
}

export interface DexLiquidityQuoteResponse {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "dex-liquidity-quote";
  target: {
    tokenAddress: string;
    symbol: string;
    name: string;
    chain: BaseGuardChain;
    chainId: number;
  };
  tradeSizeUsd: number;
  priceUsd: number;
  totalLiquidityUsd: number;
  topPoolLiquidityUsd: number;
  estimatedSlippageBps: number;
  estimatedPriceImpactPct: number;
  executionRisk: "LOW" | "MEDIUM" | "HIGH" | "EXTREME";
  maxRecommendedTradeUsd: number;
  pairCount: number;
  volume24hUsd: number;
  latencyMs: number;
  attestation: BaseGuardAttestation;
  ownerJustification: {
    costUsd: string;
    protectedAgainst: string[];
    humanReadableReason: string;
    attestationRef: string;
  };
  billing: BaseGuardBilling;
}

export interface WhaleFlowSignalResponse {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "whale-flow-signal";
  target: {
    tokenAddress: string;
    symbol: string;
    name: string;
    chain: BaseGuardChain;
    chainId: number;
  };
  signal: "STRONG_ACCUMULATION" | "ACCUMULATION" | "NEUTRAL" | "DISTRIBUTION" | "HEAVY_SELLOFF";
  whaleActivityScore: number;
  buyPressureRatio: number;
  volumeToLiquidityRatio: number;
  txCounts: {
    m5: { buys: number; sells: number };
    h1: { buys: number; sells: number };
    h24: { buys: number; sells: number };
  };
  priceChangePct: {
    m5: number | null;
    h1: number | null;
    h24: number | null;
  };
  liquidityUsd: number;
  summary: string;
  latencyMs: number;
  attestation: BaseGuardAttestation;
  ownerJustification: {
    costUsd: string;
    protectedAgainst: string[];
    humanReadableReason: string;
    attestationRef: string;
  };
  billing: BaseGuardBilling;
}

export interface ArbSpreadScannerResponse {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "arb-spread-scanner";
  target: {
    tokenAddress: string;
    symbol: string;
    name: string;
    chain: BaseGuardChain;
    chainId: number;
  };
  tradeSizeUsd: number;
  poolCount: number;
  bestBuy: {
    dex: string;
    pairAddress: string;
    priceUsd: number;
    liquidityUsd: number;
  };
  bestSell: {
    dex: string;
    pairAddress: string;
    priceUsd: number;
    liquidityUsd: number;
  };
  grossSpreadBps: number;
  estimatedDexFeesBps: number;
  estimatedSlippageBps: number;
  estimatedNetSpreadBps: number;
  estimatedGrossProfitUsd: number;
  estimatedNetProfitUsd: number;
  actionable: boolean;
  executionBlueprint: {
    executorContract: string | null;
    status: "LIVE" | "DEPLOY_READY";
    flashloanProvider: "Morpho Blue (0% fee)";
    morphoAddress: string;
    protocolFeeBps: number;
    callerShareBps: number;
    entrypoint: string;
    whitelistedRouters: {
      uniswapV3SwapRouter02: string;
      aerodromeSlipstream: string;
      aerodromeV2: string;
    };
  };
  latencyMs: number;
  attestation: BaseGuardAttestation;
  ownerJustification: {
    costUsd: string;
    protectedAgainst: string[];
    humanReadableReason: string;
    attestationRef: string;
  };
  billing: BaseGuardBilling;
}

export class BaseGuardClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: BaseGuardFetchLike;
  private readonly defaultChain: BaseGuardChain;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: BaseGuardClientOptions = {}) {
    this.baseUrl = (options.baseUrl || "https://baseguard.xyz").replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.defaultChain = options.defaultChain ?? "base";
    this.defaultHeaders = options.defaultHeaders ?? {};
  }

  private async request<T>(
    method: "GET" | "POST",
    path: string,
    body?: Record<string, unknown>,
    callOpts?: BaseGuardCallOptions
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...this.defaultHeaders,
      ...(callOpts?.headers ?? {}),
    };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
    }
    if (callOpts?.idempotencyKey) {
      headers["Idempotency-Key"] = callOpts.idempotencyKey;
    }
    if (callOpts?.ethPaymentTxHash) {
      headers["X-PAYMENT-ETH-TX"] = callOpts.ethPaymentTxHash;
    }

    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    });

    const text = await res.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = text;
    }

    if (!res.ok) {
      let paymentRequired: unknown | null = null;
      const prHeader = res.headers.get("PAYMENT-REQUIRED");
      if (prHeader) {
        try {
          paymentRequired = JSON.parse(Buffer.from(prHeader, "base64").toString("utf8"));
        } catch {
          paymentRequired = prHeader;
        }
      }
      throw new BaseGuardApiError(
        res.status,
        `BaseGuard ${method} ${path} failed with HTTP ${res.status}`,
        parsed,
        paymentRequired
      );
    }

    return parsed as T;
  }

  // ---------------------------------------------------------------------------
  // Free Discovery & Health Endpoints
  // ---------------------------------------------------------------------------
  health<T = Record<string, unknown>>(): Promise<T> {
    return this.request<T>("GET", "/api/v1/health");
  }

  samples<T = Record<string, unknown>>(): Promise<T> {
    return this.request<T>("GET", "/api/v1/samples");
  }

  preview<T = Record<string, unknown>>(address: string): Promise<T> {
    return this.request<T>("GET", `/api/v1/preview?address=${encodeURIComponent(address)}`);
  }

  // ---------------------------------------------------------------------------
  // 18 Paid x402 Endpoints ($0.001–$0.08 USDC)
  // ---------------------------------------------------------------------------

  /** $0.001 USDC — Base ENS (.base.eth) forward & reverse resolver */
  basenameResolve(
    input: { query: string },
    opts?: BaseGuardCallOptions
  ): Promise<BasenameResolveResponse> {
    return this.request("POST", "/api/v1/basename-resolve", input, opts);
  }

  /** $0.002 USDC — Base DEX liquidity depth, slippage (bps) & execution risk */
  dexLiquidityQuote(
    input: { tokenAddress: string; tradeSizeUsd?: number; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<DexLiquidityQuoteResponse> {
    return this.request(
      "POST",
      "/api/v1/dex-liquidity-quote",
      { chain: this.defaultChain, ...input },
      opts
    );
  }

  /** $0.003 USDC — Base token 5m/1h/24h buy/sell pressure & whale flow signal */
  whaleFlowSignal(
    input: { tokenAddress: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<WhaleFlowSignalResponse> {
    return this.request(
      "POST",
      "/api/v1/whale-flow-signal",
      { chain: this.defaultChain, ...input },
      opts
    );
  }

  /** $0.003 USDC — Cross-DEX Base arbitrage spread scanner & Morpho Blue flashloan blueprint */
  arbSpreadScanner(
    input: { tokenAddress: string; tradeSizeUsd?: number; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<ArbSpreadScannerResponse> {
    return this.request(
      "POST",
      "/api/v1/arb-spread-scanner",
      { chain: this.defaultChain, ...input },
      opts
    );
  }

  /** $0.002 USDC — Live Base EIP-1559 gas & USD execution cost oracle */
  baseGasOracle<T = Record<string, unknown>>(
    input: { chain?: BaseGuardChain } = {},
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/base-gas-oracle", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.002 USDC — Real-time Base token USD price, 24h change & pool depth */
  liveTokenPrice<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/live-token-price", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.003 USDC — Ultra-fast pre-trade Base token gate */
  quickVet<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/quick-vet", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.003 USDC — Live prediction market implied probabilities & 24h volume */
  predictionMarketOdds<T = Record<string, unknown>>(
    input: { query?: string; limit?: number } = {},
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/prediction-market-odds", input, opts);
  }

  /** $0.005 USDC — SSRF-hardened Web3 dApp phishing & drainer verifier */
  urlPhishingCheck<T = Record<string, unknown>>(
    input: { url: string },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/url-phishing-check", input, opts);
  }

  /** $0.005 USDC — Third-party x402 endpoint trust & sanctions verifier */
  x402TrustCheck<T = Record<string, unknown>>(
    input: { url: string; method?: "GET" | "POST" },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/x402-trust-check", input, opts);
  }

  /** $0.005 USDC — SSRF-safe HTML-to-clean-text extractor */
  cleanExtract<T = Record<string, unknown>>(
    input: { url: string; maxChars?: number },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/clean-extract", input, opts);
  }

  /** $0.01 USDC — Standard pre-execution bytecode & EIP-1967 proxy audit */
  tokenRiskAudit<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain; includeBytecodeMetrics?: boolean },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/token-risk-audit", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.02 USDC — OFAC sanctions, AML & malicious-deployer wallet check */
  walletComplianceCheck<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/wallet-compliance-check", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.02 USDC — Pre-sign transaction calldata & unlimited approval drainer firewall */
  txFirewall<T = Record<string, unknown>>(
    input: { from?: string; to: string; data: string; valueWei?: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/tx-firewall", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.03 USDC — Base smart-money, whale & smart-account wallet profiler */
  walletAlphaProfile<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/wallet-alpha-profile", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.05 USDC — Full 6-layer deep honeypot, MEV & liquidity audit */
  deepHoneypotAudit<T = Record<string, unknown>>(
    input: { address: string; chain?: BaseGuardChain; includeBytecodeMetrics?: boolean },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/deep-honeypot-audit", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.05 USDC — Live Base new token safety radar */
  launchRadar<T = Record<string, unknown>>(
    input: { limit?: number; minLiquidityUsd?: number } = {},
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/launch-radar", input, opts);
  }

  /** $0.08 USDC — Parallel batch risk audit for up to 10 Base contracts */
  batchRiskAudit<T = Record<string, unknown>>(
    input: { addresses: string[]; chain?: BaseGuardChain; includeBytecodeMetrics?: boolean },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/batch-risk-audit", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.002 USDC — SSRF-safe HTML-to-clean-Markdown web extractor */
  webExtractMd<T = Record<string, unknown>>(
    input: { url: string; maxChars?: number; includeLinks?: boolean },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/web-extract-md", input, opts);
  }

  /** $0.001 USDC — Zero-API-key read-only Base Mainnet JSON-RPC bridge */
  baseRpcRead<T = Record<string, unknown>>(
    input: { method: string; params?: unknown[]; chain?: BaseGuardChain },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/base-rpc-read", { chain: this.defaultChain, ...input }, opts);
  }

  /** $0.004 USDC — Risk-adjusted Base & multi-chain DeFi yield radar */
  defiYieldRadar<T = Record<string, unknown>>(
    input: { chain?: string; minTvlUsd?: number; stablecoinOnly?: boolean; limit?: number } = {},
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/defi-yield-radar", input, opts);
  }

  /** $0.001 USDC — Zero-revert eth_call simulation & calldata builder for BaseGuardPublicArbExecutor */
  arbSimulate<T = Record<string, unknown>>(
    input: {
      loanToken: string;
      midToken: string;
      flashLoanAmountWei: string;
      router1: string;
      router2: string;
      calldata1?: string;
      calldata2?: string;
      minMidOutWei?: string;
      minProfitWei?: string;
      maxBlock?: number;
      recipient?: string;
      from?: string;
      chain?: BaseGuardChain;
    },
    opts?: BaseGuardCallOptions
  ): Promise<T> {
    return this.request("POST", "/api/v1/arb-simulate", { chain: this.defaultChain, ...input }, opts);
  }
}
