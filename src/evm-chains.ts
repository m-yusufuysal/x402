import type { Address, Chain } from "viem";
import {
  arbitrum,
  avalanche,
  base,
  baseSepolia,
  bsc,
  mainnet,
  optimism,
  polygon,
} from "viem/chains";
import { z } from "zod";

export const SUPPORTED_EVM_CHAINS = [
  "base",
  "ethereum",
  "bsc",
  "arbitrum",
  "polygon",
  "optimism",
  "avalanche",
  "base-sepolia",
] as const;

export type SupportedEvmChain = (typeof SUPPORTED_EVM_CHAINS)[number];

export const SUPPORTED_EVM_MAINNETS = [
  "base",
  "ethereum",
  "bsc",
  "arbitrum",
  "polygon",
  "optimism",
  "avalanche",
] as const;

export const EVM_CHAIN_ALIASES: Readonly<Record<string, SupportedEvmChain>> = {
  eth: "ethereum",
  mainnet: "ethereum",
  bnb: "bsc",
  "bnb-chain": "bsc",
  arb: "arbitrum",
  "arbitrum-one": "arbitrum",
  matic: "polygon",
  pol: "polygon",
  op: "optimism",
  avax: "avalanche",
  "base-mainnet": "base",
};

const SUPPORTED_EVM_CHAIN_SET = new Set<string>(SUPPORTED_EVM_CHAINS);

/**
 * Normalizes a chain name or alias (case-insensitive, trimmed) into a canonical
 * `SupportedEvmChain`. Returns `undefined` for unknown/invalid inputs.
 */
export function normalizeEvmChain(input: unknown): SupportedEvmChain | undefined {
  if (typeof input !== "string") return undefined;
  const cleaned = input.trim().toLowerCase();
  if (!cleaned) return undefined;
  if (SUPPORTED_EVM_CHAIN_SET.has(cleaned)) {
    return cleaned as SupportedEvmChain;
  }
  return EVM_CHAIN_ALIASES[cleaned];
}

export const SupportedEvmChainSchema = z.preprocess((raw) => {
  if (raw === undefined || raw === null || raw === "") return undefined;
  if (typeof raw === "string") {
    const normalized = normalizeEvmChain(raw);
    if (normalized) return normalized;
  }
  return raw;
}, z.enum(SUPPORTED_EVM_CHAINS));

export interface EvmChainConfig {
  chain: SupportedEvmChain;
  chainId: number;
  caip2: string;
  displayName: string;
  nativeSymbol: "ETH" | "BNB" | "POL" | "AVAX";
  rpcUrls: readonly string[];
  dexScreenerSlug: string;
  geckoTerminalSlug: string;
  defiLlamaSlug: string;
  usdcAddress: Address;
  wrappedNativeAddress: Address;
  explorerUrl: string;
  isTestnet: boolean;
  viemChain: Chain;
}

export const EVM_CHAIN_CONFIGS: Readonly<Record<SupportedEvmChain, EvmChainConfig>> = {
  base: {
    chain: "base",
    chainId: 8453,
    caip2: "eip155:8453",
    displayName: "Base",
    nativeSymbol: "ETH",
    rpcUrls: [
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://base.llamarpc.com",
    ],
    dexScreenerSlug: "base",
    geckoTerminalSlug: "base",
    defiLlamaSlug: "base",
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    explorerUrl: "https://basescan.org",
    isTestnet: false,
    viemChain: base,
  },
  ethereum: {
    chain: "ethereum",
    chainId: 1,
    caip2: "eip155:1",
    displayName: "Ethereum",
    nativeSymbol: "ETH",
    rpcUrls: [
      "https://ethereum-rpc.publicnode.com",
      "https://eth.llamarpc.com",
      "https://cloudflare-eth.com",
    ],
    dexScreenerSlug: "ethereum",
    geckoTerminalSlug: "eth",
    defiLlamaSlug: "ethereum",
    usdcAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    wrappedNativeAddress: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    explorerUrl: "https://etherscan.io",
    isTestnet: false,
    viemChain: mainnet,
  },
  bsc: {
    chain: "bsc",
    chainId: 56,
    caip2: "eip155:56",
    displayName: "BNB Smart Chain",
    nativeSymbol: "BNB",
    rpcUrls: [
      "https://bsc-rpc.publicnode.com",
      "https://bsc-dataseed.binance.org",
      "https://bsc-dataseed1.defibit.io",
    ],
    dexScreenerSlug: "bsc",
    geckoTerminalSlug: "bsc",
    defiLlamaSlug: "bsc",
    usdcAddress: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    wrappedNativeAddress: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
    explorerUrl: "https://bscscan.com",
    isTestnet: false,
    viemChain: bsc,
  },
  arbitrum: {
    chain: "arbitrum",
    chainId: 42161,
    caip2: "eip155:42161",
    displayName: "Arbitrum One",
    nativeSymbol: "ETH",
    rpcUrls: [
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arb1.arbitrum.io/rpc",
    ],
    dexScreenerSlug: "arbitrum",
    geckoTerminalSlug: "arbitrum",
    defiLlamaSlug: "arbitrum",
    usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    wrappedNativeAddress: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    explorerUrl: "https://arbiscan.io",
    isTestnet: false,
    viemChain: arbitrum,
  },
  polygon: {
    chain: "polygon",
    chainId: 137,
    caip2: "eip155:137",
    displayName: "Polygon",
    nativeSymbol: "POL",
    rpcUrls: [
      "https://polygon-bor-rpc.publicnode.com",
      "https://polygon-rpc.com",
    ],
    dexScreenerSlug: "polygon",
    geckoTerminalSlug: "polygon_pos",
    defiLlamaSlug: "polygon",
    usdcAddress: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    wrappedNativeAddress: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
    explorerUrl: "https://polygonscan.com",
    isTestnet: false,
    viemChain: polygon,
  },
  optimism: {
    chain: "optimism",
    chainId: 10,
    caip2: "eip155:10",
    displayName: "OP Mainnet",
    nativeSymbol: "ETH",
    rpcUrls: [
      "https://optimism-rpc.publicnode.com",
      "https://mainnet.optimism.io",
    ],
    dexScreenerSlug: "optimism",
    geckoTerminalSlug: "optimism",
    defiLlamaSlug: "optimism",
    usdcAddress: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    explorerUrl: "https://optimistic.etherscan.io",
    isTestnet: false,
    viemChain: optimism,
  },
  avalanche: {
    chain: "avalanche",
    chainId: 43114,
    caip2: "eip155:43114",
    displayName: "Avalanche C-Chain",
    nativeSymbol: "AVAX",
    rpcUrls: [
      "https://avalanche-c-chain-rpc.publicnode.com",
      "https://api.avax.network/ext/bc/C/rpc",
    ],
    dexScreenerSlug: "avalanche",
    geckoTerminalSlug: "avax",
    defiLlamaSlug: "avax",
    usdcAddress: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    wrappedNativeAddress: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7",
    explorerUrl: "https://snowtrace.io",
    isTestnet: false,
    viemChain: avalanche,
  },
  "base-sepolia": {
    chain: "base-sepolia",
    chainId: 84532,
    caip2: "eip155:84532",
    displayName: "Base Sepolia",
    nativeSymbol: "ETH",
    rpcUrls: [
      "https://sepolia.base.org",
      "https://base-sepolia-rpc.publicnode.com",
    ],
    dexScreenerSlug: "base",
    geckoTerminalSlug: "base",
    defiLlamaSlug: "base",
    usdcAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    explorerUrl: "https://sepolia.basescan.org",
    isTestnet: true,
    viemChain: baseSepolia,
  },
};

/**
 * Returns a deduplicated ordered list of JSON-RPC URLs for the given EVM chain.
 * Optional custom primary RPC URL and extra fallbacks are placed ahead of defaults.
 */
export function getRpcPoolForChain(
  chain: SupportedEvmChain,
  customRpcUrl?: string,
  extraFallbacks: readonly string[] = []
): string[] {
  const cfg = EVM_CHAIN_CONFIGS[chain];
  const candidates: string[] = [];
  if (customRpcUrl?.trim()) candidates.push(customRpcUrl.trim());
  for (const url of extraFallbacks) {
    if (url?.trim()) candidates.push(url.trim());
  }
  for (const url of cfg.rpcUrls) {
    candidates.push(url);
  }
  return Array.from(new Set(candidates));
}
