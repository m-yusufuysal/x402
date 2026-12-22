import { createFacilitatorConfig } from "@coinbase/x402";
import type { FacilitatorConfig, Network } from "x402/types";
import type { Address } from "viem";
import { getAddress } from "viem";
import { z } from "zod";
import { CATALOG_VERSION } from "./catalog.js";
import { assertPinnedPayTo, resolveTronPayTo } from "./payto-pin.js";

const SupportedBaseNetworkSchema = z.enum(["base-sepolia", "base"]);
export type SupportedBaseNetwork = z.infer<typeof SupportedBaseNetworkSchema>;

export interface NetworkMetadata {
  network: SupportedBaseNetwork;
  chainId: number;
  caip2: string;
  usdcAddress: Address;
  usdcEip712Name: string;
  usdcEip712Version: string;
  defaultRpcUrl: string;
  explorerBaseUrl: string;
  isTestnet: boolean;
}

export const BASE_NETWORKS: Record<SupportedBaseNetwork, NetworkMetadata> = {
  "base-sepolia": {
    network: "base-sepolia",
    chainId: 84532,
    caip2: "eip155:84532",
    usdcAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    usdcEip712Name: "USDC",
    usdcEip712Version: "2",
    defaultRpcUrl: "https://sepolia.base.org",
    explorerBaseUrl: "https://sepolia.basescan.org",
    isTestnet: true,
  },
  base: {
    network: "base",
    chainId: 8453,
    caip2: "eip155:8453",
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    usdcEip712Name: "USD Coin",
    usdcEip712Version: "2",
    defaultRpcUrl: "https://mainnet.base.org",
    explorerBaseUrl: "https://basescan.org",
    isTestnet: false,
  },
};

export interface AppConfig {
  port: number;
  host: string;
  publicBaseUrl: string;
  payTo: Address;
  network: SupportedBaseNetwork;
  networkMeta: NetworkMetadata;
  priceUsd: string;
  priceAtomicUsdc: number;
  deepPriceUsd: string;
  deepPriceAtomicUsdc: number;
  batchPriceUsd: string;
  batchPriceAtomicUsdc: number;
  compliancePriceUsd: string;
  compliancePriceAtomicUsdc: number;
  txFirewallPriceUsd: string;
  txFirewallPriceAtomicUsdc: number;
  launchRadarPriceUsd: string;
  launchRadarPriceAtomicUsdc: number;
  walletAlphaPriceUsd: string;
  walletAlphaPriceAtomicUsdc: number;
  arbSpreadScannerPriceUsd: string;
  arbSpreadScannerPriceAtomicUsdc: number;
  arbExecutorAddress: string | null;
  arbProtocolFeeBps: number;
  facilitatorMode: "cdp" | "custom-url";
  facilitatorConfig: FacilitatorConfig;
  rpcUrl: string;
  fallbackRpcUrls: string[];
  cacheTtlMs: number;
  agentName: string;
  agentVersion: string;
  erc8004AgentId?: number;
  erc8004RegistryAddress?: string;
  solanaPayTo?: string;
  /** TRON treasury for TRC-20 USDT deposits (pinned; defaults to PINNED_TRON_PAY_TO). */
  tronPayTo?: string;
  adminApiKey?: string;
  metricsLogPath: string;
}

export function parseUsdToMicroUsdc(priceUsd: string): number {
  const cleaned = priceUsd.trim().replace(/^\$/, "");
  const num = Number(cleaned);
  if (!Number.isFinite(num) || num <= 0) {
    throw new Error(`Invalid X402_PRICE_USD value: "${priceUsd}"`);
  }
  return Math.round(num * 1_000_000);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const port = Number(env.PORT || 4021);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid PORT: "${env.PORT}"`);
  }

  const host = env.HOST || "0.0.0.0";
  const publicBaseUrl = (env.PUBLIC_BASE_URL || `http://localhost:${port}`).replace(/\/+$/, "");

  const rawPayTo = env.X402_PAY_TO || "0x000000000000000000000000000000000000dEaD";
  let payTo: Address;
  try {
    payTo = getAddress(rawPayTo);
  } catch {
    throw new Error(`Invalid X402_PAY_TO EVM address: "${rawPayTo}"`);
  }

  const network = SupportedBaseNetworkSchema.parse(env.X402_NETWORK || "base-sepolia");
  const networkMeta = BASE_NETWORKS[network];

  const priceUsd = env.X402_PRICE_USD || "$0.004";
  const priceAtomicUsdc = parseUsdToMicroUsdc(priceUsd);
  const deepPriceUsd = env.X402_DEEP_PRICE_USD || "$0.01";
  const deepPriceAtomicUsdc = parseUsdToMicroUsdc(deepPriceUsd);
  const batchPriceUsd = env.X402_BATCH_PRICE_USD || "$0.02";
  const batchPriceAtomicUsdc = parseUsdToMicroUsdc(batchPriceUsd);
  const compliancePriceUsd = env.X402_COMPLIANCE_PRICE_USD || "$0.005";
  const compliancePriceAtomicUsdc = parseUsdToMicroUsdc(compliancePriceUsd);
  const txFirewallPriceUsd = env.X402_TX_FIREWALL_PRICE_USD || "$0.005";
  const txFirewallPriceAtomicUsdc = parseUsdToMicroUsdc(txFirewallPriceUsd);
  const launchRadarPriceUsd = env.X402_LAUNCH_RADAR_PRICE_USD || "$0.008";
  const launchRadarPriceAtomicUsdc = parseUsdToMicroUsdc(launchRadarPriceUsd);
  const walletAlphaPriceUsd = env.X402_WALLET_ALPHA_PRICE_USD || "$0.008";
  const walletAlphaPriceAtomicUsdc = parseUsdToMicroUsdc(walletAlphaPriceUsd);
  const arbSpreadScannerPriceUsd = env.X402_ARB_SPREAD_SCANNER_PRICE_USD || "$0.003";
  const arbSpreadScannerPriceAtomicUsdc = parseUsdToMicroUsdc(arbSpreadScannerPriceUsd);

  const rawArbExecutor = env.BASEGUARD_ARB_EXECUTOR_ADDRESS?.trim() || "";
  let arbExecutorAddress: string | null = null;
  if (rawArbExecutor) {
    try {
      arbExecutorAddress = getAddress(rawArbExecutor);
    } catch {
      throw new Error(`Invalid BASEGUARD_ARB_EXECUTOR_ADDRESS EVM address: "${rawArbExecutor}"`);
    }
  }
  const arbProtocolFeeBps = 1500;

  const cdpApiKeyId = env.CDP_API_KEY_ID?.trim();
  const cdpApiKeySecret = env.CDP_API_KEY_SECRET?.trim();
  const customFacilitatorUrl = (env.FACILITATOR_URL || "https://x402.org/facilitator").trim();

  let facilitatorMode: "cdp" | "custom-url";
  let facilitatorConfig: FacilitatorConfig;

  if (cdpApiKeyId && cdpApiKeySecret) {
    facilitatorMode = "cdp";
    const cdpConfig = createFacilitatorConfig(cdpApiKeyId, cdpApiKeySecret);
    facilitatorConfig = {
      url: cdpConfig.url as `${string}://${string}`,
      createAuthHeaders: cdpConfig.createAuthHeaders
        ? async () => {
            const headers = await cdpConfig.createAuthHeaders!();
            return {
              verify: headers.verify ?? {},
              settle: headers.settle ?? {},
              supported: headers.supported ?? {},
            };
          }
        : undefined,
    };
  } else {
    facilitatorMode = "custom-url";
    facilitatorConfig = {
      url: customFacilitatorUrl as `${string}://${string}`,
    };
  }

  const rpcUrl = env.BASE_RPC_URL?.trim() || networkMeta.defaultRpcUrl;
  const fallbackRpcUrls = (env.BASE_FALLBACK_RPC_URLS || "")
    .split(",")
    .map((u) => u.trim())
    .filter(Boolean);
  const parsedCacheTtl = Number(env.ORACLE_CACHE_TTL_MS ?? 15_000);
  const cacheTtlMs = Number.isFinite(parsedCacheTtl) && parsedCacheTtl >= 0 ? parsedCacheTtl : 15_000;
  const agentName = env.AGENT_NAME?.trim() || "BaseGuard Token Risk Oracle";
  const agentVersion = env.AGENT_VERSION?.trim() || CATALOG_VERSION;

  const rawAgentId = env.ERC8004_AGENT_ID?.trim();
  const erc8004AgentId = rawAgentId ? Number(rawAgentId) : undefined;
  const erc8004RegistryAddress = env.ERC8004_REGISTRY_ADDRESS?.trim() || undefined;
  const solanaPayTo = env.SOLANA_PAY_TO?.trim() || env.X402_SOLANA_PAY_TO?.trim() || undefined;
  const tronPayTo = resolveTronPayTo(env.TRON_PAY_TO?.trim() || env.X402_TRON_PAY_TO?.trim() || undefined);
  const adminApiKey = env.ADMIN_API_KEY?.trim() || undefined;
  // payTo pin: enforced in production mainnet (and when explicitly enabled).
  // A tampered env var must never silently redirect customer payments.
  if (
    network === "base" &&
    (env.NODE_ENV === "production" || env.BASEGUARD_ENFORCE_PAYTO_PIN === "1")
  ) {
    assertPinnedPayTo({ evmPayTo: payTo, solanaPayTo, tronPayTo, env });
  }
  if (adminApiKey && adminApiKey.length < 24) {
    console.warn("[SECURITY] ADMIN_API_KEY is shorter than 24 characters; rotate to a long random value.");
  }
  const metricsLogPath = env.METRICS_LOG_PATH?.trim() || "./data/telemetry.jsonl";

  return {
    port,
    host,
    publicBaseUrl,
    payTo,
    network: network as SupportedBaseNetwork & Network,
    networkMeta,
    priceUsd,
    priceAtomicUsdc,
    deepPriceUsd,
    deepPriceAtomicUsdc,
    batchPriceUsd,
    batchPriceAtomicUsdc,
    compliancePriceUsd,
    compliancePriceAtomicUsdc,
    txFirewallPriceUsd,
    txFirewallPriceAtomicUsdc,
    launchRadarPriceUsd,
    launchRadarPriceAtomicUsdc,
    walletAlphaPriceUsd,
    walletAlphaPriceAtomicUsdc,
    arbSpreadScannerPriceUsd,
    arbSpreadScannerPriceAtomicUsdc,
    arbExecutorAddress,
    arbProtocolFeeBps,
    facilitatorMode,
    facilitatorConfig,
    rpcUrl,
    fallbackRpcUrls,
    cacheTtlMs,
    agentName,
    agentVersion,
    erc8004AgentId: Number.isFinite(erc8004AgentId) ? erc8004AgentId : undefined,
    erc8004RegistryAddress,
    solanaPayTo,
    tronPayTo,
    adminApiKey,
    metricsLogPath,
  };
}
