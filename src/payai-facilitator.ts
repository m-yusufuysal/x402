import { createHash } from "node:crypto";
import type { Address } from "viem";
import { parseUsdToMicroUsdc } from "./config.js";
import { DEFAULT_SOLANA_TREASURY, SOLANA_CAIP2, SOLANA_USDC_MINT } from "./multichain-deposit.js";

export const DEFAULT_PAYAI_FACILITATOR_URL = "https://facilitator.payai.network";
export const DEFAULT_PAYAI_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";

export type PayAiChainSlug =
  | "solana" | "polygon" | "arbitrum" | "avalanche" | "bsc"
  | "ethereum" | "optimism" | "monad" | "world";
export type SecondaryFacilitator =
  | "payai"
  | "coinbase-cdp"
  | "ultravioleta"
  | "dexter"
  | "daydreams";
export const ULTRAVIOLETA_FACILITATOR_URL = "https://facilitator.ultravioletadao.xyz";
export const DEXTER_FACILITATOR_URL = "https://x402.dexter.cash";
export const DAYDREAMS_FACILITATOR_URL = "https://facilitator.daydreams.systems";

export interface PayAiNetworkSpec {
  readonly caip2: string;
  readonly aliases: readonly string[];
  readonly chainSlug: PayAiChainSlug;
  readonly asset: string;
  readonly assetSymbol: "USDC";
  readonly decimals: 6 | 18;
  readonly isSolana: boolean;
  readonly eip712Extra?: Readonly<{ name: string; version: string }>;
  readonly facilitator: SecondaryFacilitator;
  readonly assetTransferMethod?: "eip3009" | "permit2";
}

/**
 * Secondary x402 v2 settlement networks routed through PayAI Facilitator.
 * Base Mainnet (eip155:8453) remains on our primary Coinbase CDP facilitator
 * and is intentionally excluded from this table so zero Base traffic is altered.
 */
export const PAYAI_SECONDARY_NETWORKS: readonly PayAiNetworkSpec[] = [
  {
    caip2: SOLANA_CAIP2,
    aliases: ["solana", "solana-mainnet", SOLANA_CAIP2],
    chainSlug: "solana",
    asset: SOLANA_USDC_MINT,
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: true,
    facilitator: "payai",
  },
  {
    caip2: "eip155:137",
    aliases: ["polygon", "matic", "eip155:137"],
    chainSlug: "polygon",
    asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "payai",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    caip2: "eip155:42161",
    aliases: ["arbitrum", "arb", "eip155:42161"],
    chainSlug: "arbitrum",
    asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "payai",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    caip2: "eip155:43114",
    aliases: ["avalanche", "avax", "eip155:43114"],
    chainSlug: "avalanche",
    asset: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "payai",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    // BSC Binance-Peg USDC (18 dec) does not implement EIP-3009 transferWithAuthorization;
    // PayAI settles eip155:56 via Permit2 (verified live against facilitator.payai.network/verify).
    caip2: "eip155:56",
    aliases: ["bsc", "bnb", "eip155:56"],
    chainSlug: "bsc",
    asset: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    assetSymbol: "USDC",
    decimals: 18,
    isSolana: false,
    facilitator: "payai",
    assetTransferMethod: "permit2",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    // Ethereum Mainnet exact (EIP-3009) via Ultravioleta DAO open facilitator
    // (live /supported 2026-12-20: eip155:1 exact USDC, no Bearer token required).
    caip2: "eip155:1",
    aliases: ["ethereum", "eth", "eip155:1"],
    chainSlug: "ethereum",
    asset: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "ultravioleta",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    // Optimism Mainnet exact (EIP-3009) via Ultravioleta DAO open facilitator
    // (live /supported 2026-12-20: eip155:10 exact USDC, native EIP-3009 without Permit2).
    caip2: "eip155:10",
    aliases: ["optimism", "op", "eip155:10"],
    chainSlug: "optimism",
    asset: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "ultravioleta",
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    // Monad exact via Coinbase CDP (CDP docs/supported 2026-12-18:
    // eip155:143 exact/upto/batch). PayAI does not list Monad.
    caip2: "eip155:143",
    aliases: ["monad", "eip155:143"],
    chainSlug: "monad",
    asset: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "coinbase-cdp",
    eip712Extra: { name: "USDC", version: "2" },
  },
  {
    // World Chain exact via Coinbase CDP (eip155:480 exact/upto/batch).
    caip2: "eip155:480",
    aliases: ["world", "worldchain", "world-chain", "eip155:480"],
    chainSlug: "world",
    asset: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
    facilitator: "coinbase-cdp",
    eip712Extra: { name: "USDC", version: "2" },
  },
] as const;

export const PAYAI_SECONDARY_CAIP2_LIST: readonly string[] = PAYAI_SECONDARY_NETWORKS.map(
  (n) => n.caip2
);

const ALIAS_TO_SPEC = new Map<string, PayAiNetworkSpec>();
for (const spec of PAYAI_SECONDARY_NETWORKS) {
  for (const alias of spec.aliases) {
    ALIAS_TO_SPEC.set(alias.toLowerCase(), spec);
  }
}

export function resolvePayAiNetworkSpec(rawNetwork: string | undefined | null): PayAiNetworkSpec | null {
  if (!rawNetwork || typeof rawNetwork !== "string") return null;
  return ALIAS_TO_SPEC.get(rawNetwork.trim().toLowerCase()) ?? null;
}

export function microUsdToAtomicAmount(microUsd: number, decimals: 6 | 18): string {
  const safeMicro = Math.max(0, Math.round(microUsd));
  if (decimals === 6) {
    return String(safeMicro);
  }
  return (BigInt(safeMicro) * 1_000_000_000_000n).toString();
}

export interface PayAiV2AcceptOption {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  resource: string;
  extra: Record<string, unknown>;
}

export function buildPayAiRequirementForNetwork(params: {
  spec: PayAiNetworkSpec;
  priceUsd: string;
  evmPayTo: Address | string;
  solanaPayTo?: string;
  resource: string;
  maxTimeoutSeconds?: number;
  solanaFeePayer?: string;
}): PayAiV2AcceptOption {
  const microUsd = parseUsdToMicroUsdc(params.priceUsd);
  const amount = microUsdToAtomicAmount(microUsd, params.spec.decimals);
  const payTo = params.spec.isSolana
    ? (params.solanaPayTo?.trim() || DEFAULT_SOLANA_TREASURY)
    : String(params.evmPayTo);

  const extra: Record<string, unknown> = params.spec.isSolana
    ? {
        feePayer: params.solanaFeePayer?.trim() || DEFAULT_PAYAI_SOLANA_FEE_PAYER,
      }
    : {
        ...(params.spec.eip712Extra ?? {}),
        ...(params.spec.assetTransferMethod
          ? { assetTransferMethod: params.spec.assetTransferMethod }
          : {}),
      };

  return {
    scheme: "exact",
    network: params.spec.caip2,
    amount,
    asset: params.spec.asset,
    payTo,
    maxTimeoutSeconds: params.maxTimeoutSeconds ?? 300,
    resource: params.resource,
    extra,
  };
}

export function buildPayAiMultiChainAccepts(params: {
  priceUsd: string;
  evmPayTo: Address | string;
  solanaPayTo?: string;
  resource: string;
  maxTimeoutSeconds?: number;
  solanaFeePayer?: string;
}): PayAiV2AcceptOption[] {
  return PAYAI_SECONDARY_NETWORKS.map((spec) =>
    buildPayAiRequirementForNetwork({
      spec,
      priceUsd: params.priceUsd,
      evmPayTo: params.evmPayTo,
      solanaPayTo: params.solanaPayTo,
      resource: params.resource,
      maxTimeoutSeconds: params.maxTimeoutSeconds,
      solanaFeePayer: params.solanaFeePayer,
    })
  );
}

export interface ParsedPayAiPaymentHeader {
  spec: PayAiNetworkSpec;
  x402Version: number;
  decodedPayload: Record<string, unknown>;
  sourceHeader: "PAYMENT-SIGNATURE" | "X-PAYMENT";
}

/**
 * Inspects PAYMENT-SIGNATURE or X-PAYMENT and returns a parsed PayAI payment
 * ONLY when the payment explicitly targets one of the 5 PayAI secondary
 * networks (Solana, Polygon, Arbitrum, Avalanche, BSC). Returns null for Base
 * (eip155:8453 / base / base-sepolia) or malformed/empty headers so Base CDP
 * middleware remains 100% authoritative for Base payments.
 */
export function parsePayAiPaymentHeader(params: {
  paymentSignatureHeader?: string;
  xPaymentHeader?: string;
}): ParsedPayAiPaymentHeader | null {
  const candidates: Array<{ header: "PAYMENT-SIGNATURE" | "X-PAYMENT"; raw?: string }> = [
    { header: "PAYMENT-SIGNATURE", raw: params.paymentSignatureHeader },
    { header: "X-PAYMENT", raw: params.xPaymentHeader },
  ];

  for (const candidate of candidates) {
    if (!candidate.raw || !candidate.raw.trim()) continue;
    try {
      const normalizedB64 = candidate.raw.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
      const jsonStr = Buffer.from(normalizedB64, "base64").toString("utf8");
      const parsed = JSON.parse(jsonStr) as Record<string, unknown>;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;

      const accepted =
        parsed.accepted && typeof parsed.accepted === "object"
          ? (parsed.accepted as Record<string, unknown>)
          : null;
      const rawNetwork =
        typeof accepted?.network === "string"
          ? accepted.network
          : typeof parsed.network === "string"
            ? parsed.network
            : null;

      const spec = resolvePayAiNetworkSpec(rawNetwork);
      if (!spec) {
        // Not a PayAI secondary network (e.g. Base mainnet/sepolia) -> leave for CDP
        return null;
      }

      const x402Version = typeof parsed.x402Version === "number" ? parsed.x402Version : 2;
      return {
        spec,
        x402Version,
        decodedPayload: parsed,
        sourceHeader: candidate.header,
      };
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Deterministic RFC 8785-style canonical JSON serialization (sorted keys,
 * zero whitespace) so semantically identical payment payloads always hash to
 * the exact same in-flight lock key regardless of base64/base64url encoding,
 * padding, whitespace, or JSON key ordering.
 */
export function canonicalizePayAiValue(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizePayAiValue(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizePayAiValue(obj[k])).join(",") + "}";
}

/**
 * Computes a collision-resistant, canonical in-flight deduplication key for a
 * parsed PayAI x402 payment header. Keys off the canonical inner cryptographic
 * `payload` (signature / authorization / transaction) + network CAIP-2 when
 * present so outer JSON wrapper mutations or base64/base64url re-encoding
 * cannot bypass the concurrent verify->settle lock.
 */
export function computePayAiInFlightKey(
  payment: Pick<ParsedPayAiPaymentHeader, "spec" | "decodedPayload">
): string {
  const innerPayload =
    payment.decodedPayload && typeof payment.decodedPayload === "object" && "payload" in payment.decodedPayload && payment.decodedPayload.payload !== undefined
      ? payment.decodedPayload.payload
      : payment.decodedPayload;
  const canonical = canonicalizePayAiValue({
    network: payment.spec.caip2,
    payload: innerPayload,
  });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export interface PayAiVerifyResult {
  isValid: boolean;
  payer?: string;
  invalidReason?: string;
}

export interface PayAiSettleResult {
  success: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
}

export interface PayAiFacilitatorClient {
  readonly facilitatorUrl: string;
  getCachedSolanaFeePayer: () => string;
  refreshSolanaFeePayer: () => Promise<string>;
  verify: (params: {
    x402Version: number;
    paymentPayload: Record<string, unknown>;
    paymentRequirements: PayAiV2AcceptOption;
  }) => Promise<PayAiVerifyResult>;
  settle: (params: {
    x402Version: number;
    paymentPayload: Record<string, unknown>;
    paymentRequirements: PayAiV2AcceptOption;
  }) => Promise<PayAiSettleResult>;
}

const FEE_PAYER_CACHE_TTL_MS = 10 * 60 * 1000;

export function createPayAiFacilitatorClient(options?: {
  facilitatorUrl?: string;
  fetchImpl?: typeof fetch;
  defaultSolanaFeePayer?: string;
  apiKeyId?: string;
  apiKeySecret?: string;
  cdpFacilitatorUrl?: string;
  cdpAuthHeaders?: () => Promise<{
    verify?: Record<string, string>;
    settle?: Record<string, string>;
    supported?: Record<string, string>;
  }>;
}): PayAiFacilitatorClient {
  const facilitatorUrl = (
    options?.facilitatorUrl ||
    process.env.PAYAI_FACILITATOR_URL ||
    DEFAULT_PAYAI_FACILITATOR_URL
  ).replace(/\/+$/, "");
  const fetchImpl = options?.fetchImpl ?? fetch;
  let cachedFeePayer =
    options?.defaultSolanaFeePayer?.trim() ||
    process.env.PAYAI_SOLANA_FEE_PAYER?.trim() ||
    DEFAULT_PAYAI_SOLANA_FEE_PAYER;
  let lastFeePayerRefreshMs = 0;
  let inflightRefresh: Promise<string> | null = null;

  function facilitatorUrlForSpec(spec: PayAiNetworkSpec | null): string {
    if (!spec || spec.facilitator === "payai") return facilitatorUrl;
    if (spec.facilitator === "ultravioleta")
      return (process.env.ULTRAVIOLETA_FACILITATOR_URL || ULTRAVIOLETA_FACILITATOR_URL).replace(/\/+$/, "");
    if (spec.facilitator === "dexter")
      return (process.env.DEXTER_FACILITATOR_URL || DEXTER_FACILITATOR_URL).replace(/\/+$/, "");
    if (spec.facilitator === "daydreams")
      return (process.env.DAYDREAMS_FACILITATOR_URL || DAYDREAMS_FACILITATOR_URL).replace(/\/+$/, "");
    return (options?.cdpFacilitatorUrl || process.env.CDP_FACILITATOR_URL || "https://api.cdp.coinbase.com/platform/v2/x402").replace(/\/+$/, "");
  }

  async function buildHeadersFor(
    spec: PayAiNetworkSpec | null,
    kind: "verify" | "settle"
  ): Promise<Record<string, string>> {
    const headers = buildHeaders();
    if (spec?.facilitator === "coinbase-cdp" && options?.cdpAuthHeaders) {
      try {
        const auth = await options.cdpAuthHeaders();
        Object.assign(headers, auth[kind] ?? {});
      } catch {
        // Fail closed downstream: CDP rejects unauthenticated verify/settle.
      }
    }
    if (spec && spec.facilitator !== "payai") {
      delete headers["X-API-Key-Id"];
      delete headers["X-API-Key-Secret"];
    }
    return headers;
  }

  function buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    const keyId = options?.apiKeyId?.trim() || process.env.PAYAI_API_KEY_ID?.trim();
    const keySecret = options?.apiKeySecret?.trim() || process.env.PAYAI_API_KEY_SECRET?.trim();
    if (keyId && keySecret) {
      headers["X-API-Key-Id"] = keyId;
      headers["X-API-Key-Secret"] = keySecret;
    }
    return headers;
  }

  async function refreshSolanaFeePayer(): Promise<string> {
    if (inflightRefresh) return inflightRefresh;
    inflightRefresh = (async () => {
      try {
        const res = await fetchImpl(`${facilitatorUrl}/supported`, {
          method: "GET",
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(5_000),
        });
        if (res.ok) {
          const data = (await res.json()) as {
            kinds?: Array<{
              x402Version?: number;
              network?: string;
              extra?: { feePayer?: string };
            }>;
          };
          const solKind = data.kinds?.find(
            (k) => k.network === SOLANA_CAIP2 && typeof k.extra?.feePayer === "string"
          );
          if (solKind?.extra?.feePayer) {
            cachedFeePayer = solKind.extra.feePayer;
            lastFeePayerRefreshMs = Date.now();
          }
        }
      } catch {
        // Keep last known valid feePayer on transient network error
      } finally {
        inflightRefresh = null;
      }
      return cachedFeePayer;
    })();
    return inflightRefresh;
  }

  function getCachedSolanaFeePayer(): string {
    const now = Date.now();
    if (
      lastFeePayerRefreshMs === 0 ||
      now - lastFeePayerRefreshMs > FEE_PAYER_CACHE_TTL_MS
    ) {
      // Trigger non-blocking background refresh only when not in unit test without custom fetch
      if (process.env.NODE_ENV !== "test" && !process.env.VITEST) {
        void refreshSolanaFeePayer();
      }
    }
    return cachedFeePayer;
  }

  async function verify(params: {
    x402Version: number;
    paymentPayload: Record<string, unknown>;
    paymentRequirements: PayAiV2AcceptOption;
  }): Promise<PayAiVerifyResult> {
    try {
      const spec = resolvePayAiNetworkSpec(params.paymentRequirements.network);
      const res = await fetchImpl(`${facilitatorUrlForSpec(spec)}/verify`, {
        method: "POST",
        headers: await buildHeadersFor(spec, "verify"),
        body: JSON.stringify({
          x402Version: params.x402Version,
          paymentPayload: params.paymentPayload,
          paymentRequirements: params.paymentRequirements,
        }),
        signal: AbortSignal.timeout(12_000),
      });
      const data = (await res.json().catch(() => ({}))) as {
        isValid?: boolean;
        payer?: string;
        invalidReason?: string;
        error?: string;
      };
      if (!res.ok) {
        return {
          isValid: false,
          invalidReason: data.invalidReason || data.error || `PAYAI_VERIFY_HTTP_${res.status}`,
        };
      }
      return {
        isValid: Boolean(data.isValid),
        payer: typeof data.payer === "string" ? data.payer : undefined,
        invalidReason:
          typeof data.invalidReason === "string"
            ? data.invalidReason
            : data.isValid
              ? undefined
              : "PAYAI_PAYMENT_INVALID",
      };
    } catch (err) {
      return {
        isValid: false,
        invalidReason: err instanceof Error ? `PAYAI_VERIFY_ERROR:${err.message}` : "PAYAI_VERIFY_ERROR",
      };
    }
  }

  async function settle(params: {
    x402Version: number;
    paymentPayload: Record<string, unknown>;
    paymentRequirements: PayAiV2AcceptOption;
  }): Promise<PayAiSettleResult> {
    try {
      const spec = resolvePayAiNetworkSpec(params.paymentRequirements.network);
      const res = await fetchImpl(`${facilitatorUrlForSpec(spec)}/settle`, {
        method: "POST",
        headers: await buildHeadersFor(spec, "settle"),
        body: JSON.stringify({
          x402Version: params.x402Version,
          paymentPayload: params.paymentPayload,
          paymentRequirements: params.paymentRequirements,
        }),
        signal: AbortSignal.timeout(20_000),
      });
      const data = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        transaction?: string;
        txHash?: string;
        network?: string;
        payer?: string;
        errorReason?: string;
        error?: string;
      };
      if (!res.ok || !data.success) {
        return {
          success: false,
          errorReason: data.errorReason || data.error || `PAYAI_SETTLE_HTTP_${res.status}`,
        };
      }
      return {
        success: true,
        transaction: data.transaction || data.txHash,
        network: data.network || params.paymentRequirements.network,
        payer: data.payer,
      };
    } catch (err) {
      return {
        success: false,
        errorReason: err instanceof Error ? `PAYAI_SETTLE_ERROR:${err.message}` : "PAYAI_SETTLE_ERROR",
      };
    }
  }

  return {
    facilitatorUrl,
    getCachedSolanaFeePayer,
    refreshSolanaFeePayer,
    verify,
    settle,
  };
}
