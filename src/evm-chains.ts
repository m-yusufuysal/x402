import type { Address, Chain } from "viem";
import {
  arbitrum,
  avalanche,
  base,
  baseSepolia,
  bsc,
  mainnet,
  monad,
  optimism,
  polygon,
  worldchain,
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
  "monad",
  "world",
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
  "monad",
  "world",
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
  "world-chain": "world",
  worldchain: "world",
  wld: "world",
  mon: "monad",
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

export type V2DexId =
  | "uniswap-v2"
  | "aerodrome-v2"
  | "sushiswap-v2"
  | "pancakeswap-v2"
  | "quickswap-v2"
  | "traderjoe-v1";

export interface V2DexSpec {
  readonly dex: V2DexId;
  readonly factory: Address;
  readonly router: Address;
  readonly style: "uniswap-v2" | "aerodrome-v2" | "traderjoe-v1";
}

export interface EvmChainConfig {
  chain: SupportedEvmChain;
  chainId: number;
  caip2: string;
  displayName: string;
  nativeSymbol: "ETH" | "BNB" | "POL" | "AVAX" | "MON";
  wrappedNativeSymbol: "WETH" | "WBNB" | "WPOL" | "WAVAX" | "WMON";
  rpcUrls: readonly string[];
  dexScreenerSlug: string;
  geckoTerminalSlug: string;
  defiLlamaSlug: string;
  usdcAddress: Address;
  wrappedNativeAddress: Address;
  v2Dexes: readonly V2DexSpec[];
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
    wrappedNativeSymbol: "WETH",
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
    v2Dexes: [
      {
        dex: "uniswap-v2",
        factory: "0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6",
        router: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24",
        style: "uniswap-v2",
      },
      {
        dex: "aerodrome-v2",
        factory: "0x420DD381b31aEf6683db6B902084cB0FFECe40Da",
        router: "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43",
        style: "aerodrome-v2",
      },
    ],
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
    wrappedNativeSymbol: "WETH",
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
    v2Dexes: [
      {
        dex: "uniswap-v2",
        factory: "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
        router: "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
        style: "uniswap-v2",
      },
      {
        dex: "sushiswap-v2",
        factory: "0xC0AEe478e3658e2610c5F7A4A2E1777cE9e4f2Ac",
        router: "0xd9e1cE17f2641f24aE83637ab66a2cca9C378B9F",
        style: "uniswap-v2",
      },
    ],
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
    wrappedNativeSymbol: "WBNB",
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
    v2Dexes: [
      {
        dex: "pancakeswap-v2",
        factory: "0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73",
        router: "0x10ED43C718714eb63d5aA57B78B54704E256024E",
        style: "uniswap-v2",
      },
    ],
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
    wrappedNativeSymbol: "WETH",
    rpcUrls: [
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arb1.arbitrum.io/rpc",
    ],
    dexScreenerSlug: "arbitrum",
    geckoTerminalSlug: "arbitrum",
    defiLlamaSlug: "arbitrum",
    usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    wrappedNativeAddress: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    v2Dexes: [
      {
        dex: "uniswap-v2",
        factory: "0xf1D7CC64Fb4452F05c498126312eBE29f30Fbcf9",
        router: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24",
        style: "uniswap-v2",
      },
      {
        dex: "sushiswap-v2",
        factory: "0xc35DADB65012eC5796536bD9864eD8773aBc74C4",
        router: "0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506",
        style: "uniswap-v2",
      },
    ],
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
    wrappedNativeSymbol: "WPOL",
    rpcUrls: [
      "https://polygon-bor-rpc.publicnode.com",
      "https://polygon-rpc.com",
    ],
    dexScreenerSlug: "polygon",
    geckoTerminalSlug: "polygon_pos",
    defiLlamaSlug: "polygon",
    usdcAddress: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    wrappedNativeAddress: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
    v2Dexes: [
      {
        dex: "quickswap-v2",
        factory: "0x5757371414417b8C6CAad45bAeF941aBc7d3Ab32",
        router: "0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff",
        style: "uniswap-v2",
      },
      {
        dex: "sushiswap-v2",
        factory: "0xc35DADB65012eC5796536bD9864eD8773aBc74C4",
        router: "0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506",
        style: "uniswap-v2",
      },
    ],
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
    wrappedNativeSymbol: "WETH",
    rpcUrls: [
      "https://optimism-rpc.publicnode.com",
      "https://mainnet.optimism.io",
    ],
    dexScreenerSlug: "optimism",
    geckoTerminalSlug: "optimism",
    defiLlamaSlug: "optimism",
    usdcAddress: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    v2Dexes: [
      {
        dex: "uniswap-v2",
        factory: "0x0c3c1c532F1e39EdF36BE9Fe0bE1410313E074Bf",
        router: "0x4A7b5Da61326A6379179b40d00F57E5bbDC962c2",
        style: "uniswap-v2",
      },
    ],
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
    wrappedNativeSymbol: "WAVAX",
    rpcUrls: [
      "https://avalanche-c-chain-rpc.publicnode.com",
      "https://api.avax.network/ext/bc/C/rpc",
    ],
    dexScreenerSlug: "avalanche",
    geckoTerminalSlug: "avax",
    defiLlamaSlug: "avax",
    usdcAddress: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    wrappedNativeAddress: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7",
    v2Dexes: [
      {
        dex: "traderjoe-v1",
        factory: "0x9Ad6C38BE94206cA50bb0d90783181662f0Cfa10",
        router: "0x60aE616a2155Ee3d9A68541Ba4544862310933d4",
        style: "traderjoe-v1",
      },
      {
        dex: "uniswap-v2",
        factory: "0x9e5A52f57b3038F1B8EeE45F28b3C1967e22799C",
        router: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24",
        style: "uniswap-v2",
      },
    ],
    explorerUrl: "https://snowtrace.io",
    isTestnet: false,
    viemChain: avalanche,
  },
  monad: {
    chain: "monad",
    chainId: 143,
    caip2: "eip155:143",
    displayName: "Monad",
    nativeSymbol: "MON",
    wrappedNativeSymbol: "WMON",
    rpcUrls: ["https://rpc.monad.xyz", "https://rpc1.monad.xyz", "https://rpc2.monad.xyz"],
    dexScreenerSlug: "monad",
    geckoTerminalSlug: "monad",
    defiLlamaSlug: "monad",
    usdcAddress: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603",
    wrappedNativeAddress: "0x3bd359C1119dA7Da1D913D1C4D2B7c461115433A",
    v2Dexes: [],
    explorerUrl: "https://monadscan.com",
    isTestnet: false,
    viemChain: monad,
  },
  world: {
    chain: "world",
    chainId: 480,
    caip2: "eip155:480",
    displayName: "World Chain",
    nativeSymbol: "ETH",
    wrappedNativeSymbol: "WETH",
    rpcUrls: ["https://worldchain-mainnet.g.alchemy.com/public", "https://480.rpc.thirdweb.com"],
    dexScreenerSlug: "worldchain",
    geckoTerminalSlug: "world-chain",
    defiLlamaSlug: "world",
    usdcAddress: "0x79A02482A880bCe3F13e09Da970dC34db4CD24d1",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    v2Dexes: [],
    explorerUrl: "https://worldscan.org",
    isTestnet: false,
    viemChain: worldchain,
  },
  "base-sepolia": {
    chain: "base-sepolia",
    chainId: 84532,
    caip2: "eip155:84532",
    displayName: "Base Sepolia",
    nativeSymbol: "ETH",
    wrappedNativeSymbol: "WETH",
    rpcUrls: [
      "https://sepolia.base.org",
      "https://base-sepolia-rpc.publicnode.com",
    ],
    dexScreenerSlug: "base",
    geckoTerminalSlug: "base",
    defiLlamaSlug: "base",
    usdcAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    wrappedNativeAddress: "0x4200000000000000000000000000000000000006",
    v2Dexes: [],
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
