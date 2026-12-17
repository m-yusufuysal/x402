import type { Address } from "viem";
import { parseUsdToMicroUsdc } from "./config.js";
import { DEFAULT_SOLANA_TREASURY, SOLANA_CAIP2, SOLANA_USDC_MINT } from "./multichain-deposit.js";

export const DEFAULT_PAYAI_FACILITATOR_URL = "https://facilitator.payai.network";
export const DEFAULT_PAYAI_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";

export type PayAiChainSlug = "solana" | "polygon" | "arbitrum" | "avalanche" | "bsc";

export interface PayAiNetworkSpec {
  readonly caip2: string;
  readonly aliases: readonly string[];
  readonly chainSlug: PayAiChainSlug;
  readonly asset: string;
  readonly assetSymbol: "USDC";
  readonly decimals: 6 | 18;
  readonly isSolana: boolean;
  readonly eip712Extra?: Readonly<{ name: string; version: string }>;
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
  },
  {
    caip2: "eip155:137",
    aliases: ["polygon", "matic", "eip155:137"],
    chainSlug: "polygon",
    asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    assetSymbol: "USDC",
    decimals: 6,
    isSolana: false,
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
    eip712Extra: { name: "USD Coin", version: "2" },
  },
  {
    caip2: "eip155:56",
    aliases: ["bsc", "bnb", "eip155:56"],
    chainSlug: "bsc",
    asset: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    assetSymbol: "USDC",
    decimals: 18,
    isSolana: false,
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
        facilitator: "payai",
      }
    : {
        ...(params.spec.eip712Extra ? { ...params.spec.eip712Extra } : {}),
        facilitator: "payai",
      };

  return {
    scheme: "exact",
    network: params.spec.caip2,
    amount,
    asset: params.spec.asset,
    payTo,
    maxTimeoutSeconds: params.maxTimeoutSeconds ?? 60,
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
      const jsonStr = Buffer.from(candidate.raw.trim(), "base64").toString("utf8");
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
      const res = await fetchImpl(`${facilitatorUrl}/verify`, {
        method: "POST",
        headers: buildHeaders(),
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
      const res = await fetchImpl(`${facilitatorUrl}/settle`, {
        method: "POST",
        headers: buildHeaders(),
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
