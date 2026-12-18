import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { Address } from "viem";
import {
  EVM_CHAIN_CONFIGS,
  SUPPORTED_EVM_MAINNETS,
  getRpcPoolForChain,
  normalizeEvmChain,
  type SupportedEvmChain,
} from "./evm-chains.js";

export const DEFAULT_SOLANA_TREASURY = "Dh8LkoTfsFDvZBHhknzSDEWmPNddzXrnFmLmvpJeidKz";
export const SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const SOLANA_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const DEFAULT_SOLANA_RPC_POOL = [
  "https://api.mainnet-beta.solana.com",
  "https://solana-rpc.publicnode.com",
] as const;
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map(BASE58_ALPHABET.split("").map((ch, idx) => [ch, idx]));
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" as const;

export const DEFAULT_MIN_TOPUP_MICRO_USD = 1_000_000; // $1.00 USD
export const DEFAULT_MAX_DEPOSIT_AGE_SECONDS = 24 * 60 * 60; // 24 hours

export const SUPPORTED_DEPOSIT_ASSETS = ["usdc", "usdt", "native"] as const;
export type SupportedDepositAsset = (typeof SUPPORTED_DEPOSIT_ASSETS)[number];

export type SupportedDepositMainnet = (typeof SUPPORTED_EVM_MAINNETS)[number];

export interface DepositTokenMeta {
  readonly address: Address;
  readonly decimals: number;
  readonly symbol: "USDC" | "USDT";
}

export interface NativeDepositAssetMeta {
  readonly symbol: "ETH" | "BNB" | "POL" | "AVAX" | "MON";
  readonly decimals: 18;
  readonly defiLlamaId: string;
}

export interface ChainDepositTokenConfig {
  readonly usdc: DepositTokenMeta;
  readonly usdt: DepositTokenMeta | null;
  readonly native: NativeDepositAssetMeta;
}

/**
 * Canonical multi-chain deposit token & native asset registry for all 9 EVM
 * mainnets supported by BaseGuard Prepaid Credits.
 */
export const SUPPORTED_DEPOSIT_TOKENS: Readonly<
  Record<SupportedDepositMainnet, ChainDepositTokenConfig>
> = {
  base: {
    usdc: {
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: null,
    native: {
      symbol: "ETH",
      decimals: 18,
      defiLlamaId: "coingecko:ethereum",
    },
  },
  ethereum: {
    usdc: {
      address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: {
      address: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
      decimals: 6,
      symbol: "USDT",
    },
    native: {
      symbol: "ETH",
      decimals: 18,
      defiLlamaId: "coingecko:ethereum",
    },
  },
  bsc: {
    usdc: {
      address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
      decimals: 18,
      symbol: "USDC",
    },
    usdt: {
      address: "0x55d398326f99059fF775485246999027B3197955",
      decimals: 18,
      symbol: "USDT",
    },
    native: {
      symbol: "BNB",
      decimals: 18,
      defiLlamaId: "coingecko:binancecoin",
    },
  },
  arbitrum: {
    usdc: {
      address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      decimals: 6,
      symbol: "USDT",
    },
    native: {
      symbol: "ETH",
      decimals: 18,
      defiLlamaId: "coingecko:ethereum",
    },
  },
  polygon: {
    usdc: {
      address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: {
      address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
      decimals: 6,
      symbol: "USDT",
    },
    native: {
      symbol: "POL",
      decimals: 18,
      defiLlamaId: "coingecko:matic-network",
    },
  },
  optimism: {
    usdc: {
      address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: {
      address: "0x94b008aA00579c1307B0EF2c4B9aD98a8ce58e58",
      decimals: 6,
      symbol: "USDT",
    },
    native: {
      symbol: "ETH",
      decimals: 18,
      defiLlamaId: "coingecko:ethereum",
    },
  },
  avalanche: {
    usdc: {
      address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
      decimals: 6,
      symbol: "USDC",
    },
    usdt: {
      address: "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7",
      decimals: 6,
      symbol: "USDT",
    },
    native: {
      symbol: "AVAX",
      decimals: 18,
      defiLlamaId: "coingecko:avalanche-2",
    },
  },
  monad: {
    usdc: { address: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603", decimals: 6, symbol: "USDC" },
    usdt: null,
    native: { symbol: "MON", decimals: 18, defiLlamaId: "coingecko:monad" },
  },
  world: {
    usdc: { address: "0x79A02482A880bCe3F13e09Da970dC34db4CD24d1", decimals: 6, symbol: "USDC" },
    usdt: null,
    native: { symbol: "ETH", decimals: 18, defiLlamaId: "coingecko:ethereum" },
  },
} as const;

export interface AcceptedDepositAssetEntry {
  asset: SupportedDepositAsset;
  symbol: string;
  contractAddress: Address | null;
  decimals: number;
}

export interface AcceptedMultiChainDepositEntry {
  chain: SupportedDepositMainnet;
  chainId: number;
  caip2: string;
  displayName: string;
  assets: AcceptedDepositAssetEntry[];
}

/**
 * Returns a clean machine-readable matrix of all supported EVM mainnets and
 * deposit assets for `/api/v1/credits/plans` and `402` alternative payment guidance.
 */
export function getAcceptedMultiChainDepositMatrix(): AcceptedMultiChainDepositEntry[] {
  return SUPPORTED_EVM_MAINNETS.map((chain) => {
    const chainCfg = EVM_CHAIN_CONFIGS[chain];
    const tokenCfg = SUPPORTED_DEPOSIT_TOKENS[chain];
    const assets: AcceptedDepositAssetEntry[] = [
      {
        asset: "usdc",
        symbol: tokenCfg.usdc.symbol,
        contractAddress: tokenCfg.usdc.address,
        decimals: tokenCfg.usdc.decimals,
      },
    ];

    if (tokenCfg.usdt) {
      assets.push({
        asset: "usdt",
        symbol: tokenCfg.usdt.symbol,
        contractAddress: tokenCfg.usdt.address,
        decimals: tokenCfg.usdt.decimals,
      });
    }

    assets.push({
      asset: "native",
      symbol: tokenCfg.native.symbol,
      contractAddress: null,
      decimals: tokenCfg.native.decimals,
    });

    return {
      chain,
      chainId: chainCfg.chainId,
      caip2: chainCfg.caip2,
      displayName: chainCfg.displayName,
      assets,
    };
  });
}

export interface AcceptedSolanaDepositEntry {
  chain: "solana";
  chainId: null;
  caip2: string;
  displayName: "Solana";
  payTo: string;
  assets: Array<{
    asset: "usdc" | "native";
    symbol: "USDC" | "SOL";
    contractAddress: string | null;
    decimals: number;
  }>;
}

export function getAcceptedSolanaDepositEntry(
  payTo: string = process.env.SOLANA_PAY_TO || DEFAULT_SOLANA_TREASURY
): AcceptedSolanaDepositEntry {
  return {
    chain: "solana",
    chainId: null,
    caip2: SOLANA_CAIP2,
    displayName: "Solana",
    payTo: payTo.trim() || DEFAULT_SOLANA_TREASURY,
    assets: [
      {
        asset: "usdc",
        symbol: "USDC",
        contractAddress: SOLANA_USDC_MINT,
        decimals: 6,
      },
      {
        asset: "native",
        symbol: "SOL",
        contractAddress: null,
        decimals: 9,
      },
    ],
  };
}

export function decodeBase58(input: string): Uint8Array | null {
  const s = input.trim();
  if (!s) return null;
  let num = 0n;
  for (const ch of s) {
    const digit = BASE58_MAP.get(ch);
    if (digit === undefined) return null;
    num = num * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of s) {
    if (ch === "1") leadingZeros += 1;
    else break;
  }
  return Uint8Array.from([...new Array(leadingZeros).fill(0), ...bytes]);
}

export type MultiChainDepositErrorCode =
  | "INVALID_TX_HASH"
  | "INVALID_PAY_TO"
  | "UNSUPPORTED_CHAIN"
  | "UNSUPPORTED_ASSET"
  | "RPC_UNAVAILABLE"
  | "TX_NOT_FOUND"
  | "TX_REVERTED"
  | "BLOCK_TIMESTAMP_UNAVAILABLE"
  | "TX_TOO_OLD"
  | "WRONG_RECIPIENT"
  | "PRICE_UNAVAILABLE"
  | "INSUFFICIENT_DEPOSIT";

export interface MultiChainDepositVerified {
  ok: true;
  txHash: string;
  chain: SupportedDepositMainnet;
  asset: SupportedDepositAsset;
  symbol: string;
  payer: string;
  amountMicroUsd: number;
  amountUsd: number;
  nativeAmountFormatted?: string;
  spotPriceUsd?: number;
  blockNumber: number;
  blockTimestamp: number;
  paymentIdentity: string;
}

export interface MultiChainDepositFailed {
  ok: false;
  error: string;
  code: MultiChainDepositErrorCode;
}

export type MultiChainDepositVerificationResult =
  | MultiChainDepositVerified
  | MultiChainDepositFailed;

export interface VerifyMultiChainDepositInput {
  txHash: string;
  chain: SupportedEvmChain | (string & {});
  asset?: SupportedDepositAsset | (string & {});
  expectedPayTo: string;
  minMicroUsd?: number;
  maxAgeSeconds?: number;
  rpcUrlOverride?: string;
  fetchImpl?: typeof fetch;
  nativePriceLookup?: (symbol: string) => Promise<number>;
}

const SUPPORTED_DEPOSIT_MAINNET_SET = new Set<string>(SUPPORTED_EVM_MAINNETS);

function isSupportedDepositMainnet(
  chain: SupportedEvmChain | undefined
): chain is SupportedDepositMainnet {
  return typeof chain === "string" && SUPPORTED_DEPOSIT_MAINNET_SET.has(chain);
}

function normalizeDepositAsset(input: unknown): SupportedDepositAsset | undefined {
  if (input === undefined || input === null || input === "") return "usdc";
  if (typeof input !== "string") return undefined;
  const cleaned = input.trim().toLowerCase();
  if (cleaned === "usdc" || cleaned === "usdt" || cleaned === "native") {
    return cleaned;
  }
  return undefined;
}

interface RpcTransactionReceipt {
  status?: string;
  blockNumber?: string;
  logs?: Array<{
    address?: string;
    topics?: string[];
    data?: string;
  }>;
}

interface RpcTransaction {
  from?: string;
  to?: string | null;
  value?: string;
}

interface RpcBlock {
  timestamp?: string;
}

async function evmRpcCall<T>(
  fetchFn: typeof fetch,
  urls: readonly string[],
  method: string,
  params: unknown[]
): Promise<{ ok: true; result: T | null } | { ok: false }> {
  let sawNull = false;
  for (const url of urls) {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetchFn(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
          signal: AbortSignal.timeout(5_000),
        });
        if (!res.ok) continue;
        const json = (await res.json()) as { result?: T | null; error?: unknown };
        if (json.error || !("result" in json)) continue;
        if (json.result == null) {
          sawNull = true;
          break; // try next RPC (propagation lag)
        }
        return { ok: true, result: json.result };
      } catch {
        // timeout/network error: retry once, then fail over to next RPC
      }
    }
  }
  return sawNull ? { ok: true, result: null } : { ok: false };
}

/**
 * Converts a raw ERC-20 stablecoin amount (BigInt) with arbitrary `decimals`
 * (e.g. 6 on Ethereum/Base/Arbitrum or 18 on BSC) into integer micro-USD
 * (6 decimals) using pure BigInt arithmetic with zero floating-point loss.
 */
function stablecoinUnitsToMicroUsd(rawUnits: bigint, decimals: number): bigint {
  if (decimals === 6) return rawUnits;
  if (decimals > 6) {
    const scale = 10n ** BigInt(decimals - 6);
    return rawUnits / scale; // conservative floor division
  }
  const scale = 10n ** BigInt(6 - decimals);
  return rawUnits * scale;
}

/**
 * Formats a `wei` amount (18 decimals) into a clean decimal string without
 * floating-point precision loss.
 */
function formatWeiToDecimalString(wei: bigint): string {
  const WEI_PER_UNIT = 10n ** 18n;
  const whole = wei / WEI_PER_UNIT;
  const frac = wei % WEI_PER_UNIT;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(18, "0").replace(/0+$/, "");
  return `${whole.toString()}.${fracStr}`;
}

async function fetchDefiLlamaSpotPriceUsd(
  fetchFn: typeof fetch,
  defiLlamaId: string
): Promise<number | null> {
  const url = `https://coins.llama.fi/prices/current/${encodeURIComponent(defiLlamaId)}`;
  try {
    const res = await fetchFn(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      coins?: Record<string, { price?: unknown }>;
    };
    const price = json?.coins?.[defiLlamaId]?.price;
    if (typeof price === "number" && Number.isFinite(price) && price > 0) {
      return price;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Fail-closed multi-chain EVM deposit verifier supporting USDC, USDT, and
 * native gas coins (ETH, BNB, POL, AVAX) across all 9 EVM mainnets.
 */
export async function verifyMultiChainEvmDepositTx(
  input: VerifyMultiChainDepositInput
): Promise<MultiChainDepositVerificationResult> {
  const txHash = typeof input.txHash === "string" ? input.txHash.trim() : "";
  if (!/^0x[a-fA-F0-9]{64}$/.test(txHash)) {
    return {
      ok: false,
      code: "INVALID_TX_HASH",
      error: "Provide a valid 0x-prefixed 64-hex EVM transaction hash.",
    };
  }
  const normalizedTxHash = txHash.toLowerCase();

  const expectedPayTo =
    typeof input.expectedPayTo === "string" ? input.expectedPayTo.trim() : "";
  if (!/^0x[a-fA-F0-9]{40}$/.test(expectedPayTo)) {
    return {
      ok: false,
      code: "INVALID_PAY_TO",
      error: "Configured expectedPayTo address is not a valid 0x-prefixed 40-hex EVM address.",
    };
  }
  const expectedPayToLower = expectedPayTo.toLowerCase();

  const normalizedChain = normalizeEvmChain(input.chain);
  if (!isSupportedDepositMainnet(normalizedChain)) {
    return {
      ok: false,
      code: "UNSUPPORTED_CHAIN",
      error: `Unsupported deposit chain "${String(input.chain)}". Supported mainnets: ${SUPPORTED_EVM_MAINNETS.join(", ")}.`,
    };
  }

  const asset = normalizeDepositAsset(input.asset);
  if (!asset) {
    return {
      ok: false,
      code: "UNSUPPORTED_ASSET",
      error: `Unsupported deposit asset "${String(input.asset)}". Supported assets: ${SUPPORTED_DEPOSIT_ASSETS.join(", ")}.`,
    };
  }

  const chainTokens = SUPPORTED_DEPOSIT_TOKENS[normalizedChain];
  const chainConfig = EVM_CHAIN_CONFIGS[normalizedChain];

  if (asset === "usdt" && !chainTokens.usdt) {
    return {
      ok: false,
      code: "UNSUPPORTED_ASSET",
      error: `USDT deposits are not supported on ${chainConfig.displayName}; use USDC or ${chainTokens.native.symbol}.`,
    };
  }

  const minMicroUsd =
    typeof input.minMicroUsd === "number" &&
    Number.isFinite(input.minMicroUsd) &&
    input.minMicroUsd > 0
      ? Math.floor(input.minMicroUsd)
      : DEFAULT_MIN_TOPUP_MICRO_USD;

  const maxAgeSeconds =
    typeof input.maxAgeSeconds === "number" &&
    Number.isFinite(input.maxAgeSeconds) &&
    input.maxAgeSeconds > 0
      ? Math.floor(input.maxAgeSeconds)
      : DEFAULT_MAX_DEPOSIT_AGE_SECONDS;

  const rpcUrls = getRpcPoolForChain(normalizedChain, input.rpcUrlOverride);
  const fetchFn = input.fetchImpl ?? fetch;

  // 1. Fetch transaction receipt (fail-closed)
  const receiptCall = await evmRpcCall<RpcTransactionReceipt>(
    fetchFn,
    rpcUrls,
    "eth_getTransactionReceipt",
    [normalizedTxHash]
  );
  if (!receiptCall.ok) {
    return {
      ok: false,
      code: "RPC_UNAVAILABLE",
      error: `${chainConfig.displayName} RPC temporarily unavailable; retry shortly.`,
    };
  }
  const receipt = receiptCall.result;
  if (!receipt) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: `Transaction not yet confirmed on ${chainConfig.displayName}.`,
    };
  }
  if (receipt.status !== "0x1") {
    return {
      ok: false,
      code: "TX_REVERTED",
      error: `Transaction reverted on-chain on ${chainConfig.displayName}.`,
    };
  }

  // 2. Fetch block timestamp & enforce maxAgeSeconds (strictly fail-closed)
  if (typeof receipt.blockNumber !== "string" || receipt.blockNumber.trim().length === 0) {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: `Transaction receipt is missing blockNumber on ${chainConfig.displayName}; cannot verify deposit age.`,
    };
  }

  let blockNumber: number;
  try {
    blockNumber = Number(BigInt(receipt.blockNumber));
    if (!Number.isSafeInteger(blockNumber) || blockNumber < 0) {
      throw new Error("invalid blockNumber");
    }
  } catch {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: `Malformed blockNumber in ${chainConfig.displayName} receipt.`,
    };
  }

  const blockCall = await evmRpcCall<RpcBlock>(
    fetchFn,
    rpcUrls,
    "eth_getBlockByNumber",
    [receipt.blockNumber, false]
  );
  if (!blockCall.ok || !blockCall.result) {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: `Unable to verify deposit block age via ${chainConfig.displayName} RPC; retry shortly.`,
    };
  }

  let blockTimestamp = NaN;
  const rawTs = blockCall.result.timestamp;
  if (typeof rawTs === "string" && rawTs.trim().length > 0) {
    try {
      blockTimestamp = Number(BigInt(rawTs));
    } catch {
      blockTimestamp = NaN;
    }
  }
  if (!Number.isFinite(blockTimestamp) || blockTimestamp <= 0) {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: `Deposit block timestamp missing from ${chainConfig.displayName} RPC; retry shortly.`,
    };
  }

  const ageSeconds = Math.floor(Date.now() / 1000) - blockTimestamp;
  if (ageSeconds > maxAgeSeconds) {
    return {
      ok: false,
      code: "TX_TOO_OLD",
      error: `Deposit transaction is older than the ${Math.round(maxAgeSeconds / 3600)}-hour redemption window.`,
    };
  }

  const paymentIdentity = `${normalizedChain}:${asset}:${normalizedTxHash}`;

  // 3a. Stablecoin ERC-20 verification (USDC / USDT)
  if (asset === "usdc" || asset === "usdt") {
    const tokenMeta = asset === "usdc" ? chainTokens.usdc : chainTokens.usdt!;
    const expectedTokenAddrLower = tokenMeta.address.toLowerCase();
    const targetPayToTopic = expectedPayToLower.replace(/^0x/, "").padStart(64, "0");

    let totalRawUnits = 0n;
    let sawTokenTransferToOtherRecipient = false;
    let payer = "";

    for (const log of receipt.logs ?? []) {
      if (
        String(log.address ?? "").toLowerCase() !== expectedTokenAddrLower ||
        !Array.isArray(log.topics) ||
        log.topics.length < 3 ||
        String(log.topics[0] ?? "").toLowerCase() !== ERC20_TRANSFER_TOPIC
      ) {
        continue;
      }

      const toTopicNormalized = String(log.topics[2] ?? "")
        .toLowerCase()
        .replace(/^0x/, "")
        .padStart(64, "0");

      if (toTopicNormalized !== targetPayToTopic) {
        sawTokenTransferToOtherRecipient = true;
        continue;
      }

      let rawAmount: bigint;
      try {
        rawAmount = BigInt(log.data || "0x0");
      } catch {
        continue;
      }

      if (rawAmount > 0n) {
        totalRawUnits += rawAmount;
        const fromHex = String(log.topics[1] ?? "").toLowerCase();
        if (fromHex.length >= 40) {
          payer = `0x${fromHex.slice(-40)}`;
        }
      }
    }

    if (totalRawUnits === 0n) {
      if (sawTokenTransferToOtherRecipient) {
        return {
          ok: false,
          code: "WRONG_RECIPIENT",
          error: `${tokenMeta.symbol} transfer on ${chainConfig.displayName} was not sent to ${expectedPayTo}.`,
        };
      }
      return {
        ok: false,
        code: "INSUFFICIENT_DEPOSIT",
        error: `No ${chainConfig.displayName} ${tokenMeta.symbol} transfer >= $${(minMicroUsd / 1_000_000).toFixed(2)} found to ${expectedPayTo} in this transaction.`,
      };
    }

    const microUsdBigInt = stablecoinUnitsToMicroUsd(totalRawUnits, tokenMeta.decimals);
    if (microUsdBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
      return {
        ok: false,
        code: "INSUFFICIENT_DEPOSIT",
        error: "Deposit amount exceeds safe numeric bounds.",
      };
    }

    const amountMicroUsd = Number(microUsdBigInt);
    if (amountMicroUsd < minMicroUsd) {
      return {
        ok: false,
        code: "INSUFFICIENT_DEPOSIT",
        error: `${chainConfig.displayName} ${tokenMeta.symbol} deposit of $${(amountMicroUsd / 1_000_000).toFixed(2)} is below the $${(minMicroUsd / 1_000_000).toFixed(2)} minimum.`,
      };
    }

    return {
      ok: true,
      txHash: normalizedTxHash,
      chain: normalizedChain,
      asset,
      symbol: tokenMeta.symbol,
      payer,
      amountMicroUsd,
      amountUsd: Number((amountMicroUsd / 1_000_000).toFixed(6)),
      blockNumber,
      blockTimestamp,
      paymentIdentity,
    };
  }

  // 3b. Native gas coin verification (ETH / BNB / POL / AVAX)
  const nativeMeta = chainTokens.native;
  const txCall = await evmRpcCall<RpcTransaction>(
    fetchFn,
    rpcUrls,
    "eth_getTransactionByHash",
    [normalizedTxHash]
  );
  if (!txCall.ok) {
    return {
      ok: false,
      code: "RPC_UNAVAILABLE",
      error: `${chainConfig.displayName} RPC temporarily unavailable while fetching transaction details; retry shortly.`,
    };
  }
  const tx = txCall.result;
  if (!tx) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: `Transaction details not found on ${chainConfig.displayName}.`,
    };
  }

  const txToLower = typeof tx.to === "string" ? tx.to.trim().toLowerCase() : "";
  if (txToLower !== expectedPayToLower) {
    return {
      ok: false,
      code: "WRONG_RECIPIENT",
      error: `Native ${nativeMeta.symbol} transfer on ${chainConfig.displayName} was sent to ${tx.to || "contract-creation"}, expected ${expectedPayTo}.`,
    };
  }

  const txFromLower = typeof tx.from === "string" ? tx.from.trim().toLowerCase() : "";
  if (!/^0x[a-f0-9]{40}$/.test(txFromLower)) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: `Transaction sender address missing on ${chainConfig.displayName}.`,
    };
  }

  let weiValue: bigint;
  try {
    weiValue = BigInt(tx.value || "0x0");
  } catch {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: `Malformed native transfer value on ${chainConfig.displayName}.`,
    };
  }

  if (weiValue <= 0n) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: `Native ${nativeMeta.symbol} transfer value must be greater than 0.`,
    };
  }

  // Fetch live USD spot price (fail-closed)
  let spotPriceUsd: number | null = null;
  if (input.nativePriceLookup) {
    try {
      const lookedUp = await input.nativePriceLookup(nativeMeta.symbol);
      if (typeof lookedUp === "number" && Number.isFinite(lookedUp) && lookedUp > 0) {
        spotPriceUsd = lookedUp;
      }
    } catch {
      spotPriceUsd = null;
    }
  } else {
    spotPriceUsd = await fetchDefiLlamaSpotPriceUsd(fetchFn, nativeMeta.defiLlamaId);
  }

  if (spotPriceUsd === null || !Number.isFinite(spotPriceUsd) || spotPriceUsd <= 0) {
    return {
      ok: false,
      code: "PRICE_UNAVAILABLE",
      error: `Live USD spot price for ${nativeMeta.symbol} is temporarily unavailable; cannot verify deposit value.`,
    };
  }

  // Exact BigInt scaling: wei (18 dec) * priceScaled (8 dec) / 10^20 -> micro-USD (6 dec)
  const priceScaled = BigInt(Math.round(spotPriceUsd * 1e8));
  if (priceScaled <= 0n) {
    return {
      ok: false,
      code: "PRICE_UNAVAILABLE",
      error: `Invalid USD spot price for ${nativeMeta.symbol}.`,
    };
  }

  const microUsdBigInt = (weiValue * priceScaled) / 10n ** 20n;
  if (microUsdBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: "Native deposit USD value exceeds safe numeric bounds.",
    };
  }

  const amountMicroUsd = Number(microUsdBigInt);
  if (amountMicroUsd < minMicroUsd) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: `Native ${nativeMeta.symbol} deposit worth $${(amountMicroUsd / 1_000_000).toFixed(2)} is below the $${(minMicroUsd / 1_000_000).toFixed(2)} minimum.`,
    };
  }

  return {
    ok: true,
    txHash: normalizedTxHash,
    chain: normalizedChain,
    asset: "native",
    symbol: nativeMeta.symbol,
    payer: txFromLower,
    amountMicroUsd,
    amountUsd: Number((amountMicroUsd / 1_000_000).toFixed(6)),
    nativeAmountFormatted: formatWeiToDecimalString(weiValue),
    spotPriceUsd,
    blockNumber,
    blockTimestamp,
    paymentIdentity,
  };
}

export interface SolanaDepositVerified {
  ok: true;
  txHash: string;
  chain: "solana";
  asset: "usdc" | "native";
  symbol: "USDC" | "SOL";
  payer: string;
  amountMicroUsd: number;
  amountUsd: number;
  nativeAmountFormatted?: string;
  spotPriceUsd?: number;
  blockNumber: number;
  blockTimestamp: number;
  paymentIdentity: string;
}

export interface VerifySolanaDepositInput {
  txHash: string;
  asset?: "usdc" | "native" | (string & {});
  expectedPayTo?: string;
  minMicroUsd?: number;
  maxAgeSeconds?: number;
  rpcUrlOverride?: string;
  fetchImpl?: typeof fetch;
  nativePriceLookup?: (symbol: string) => Promise<number>;
}

const SOLANA_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{64,96}$/;
const SOLANA_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function formatLamportsToSolString(lamports: bigint): string {
  const LAMPORTS_PER_SOL = 10n ** 9n;
  const whole = lamports / LAMPORTS_PER_SOL;
  const frac = lamports % LAMPORTS_PER_SOL;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(9, "0").replace(/0+$/, "");
  return `${whole.toString()}.${fracStr}`;
}

export async function verifySolanaDepositTx(
  input: VerifySolanaDepositInput
): Promise<SolanaDepositVerified | MultiChainDepositFailed> {
  const txHash = typeof input.txHash === "string" ? input.txHash.trim() : "";
  if (!SOLANA_SIG_RE.test(txHash)) {
    return {
      ok: false,
      code: "INVALID_TX_HASH",
      error: "Invalid Solana transaction signature format (expected base58 signature).",
    };
  }

  const rawAsset = typeof input.asset === "string" && input.asset.trim() ? input.asset.trim().toLowerCase() : "usdc";
  if (rawAsset !== "usdc" && rawAsset !== "native" && rawAsset !== "sol") {
    return {
      ok: false,
      code: "UNSUPPORTED_ASSET",
      error: `Asset "${input.asset}" is not supported on Solana; use "usdc" or "native" (SOL).`,
    };
  }
  const asset: "usdc" | "native" = rawAsset === "usdc" ? "usdc" : "native";

  const expectedPayTo = (input.expectedPayTo || process.env.SOLANA_PAY_TO || DEFAULT_SOLANA_TREASURY).trim();
  if (!SOLANA_ADDR_RE.test(expectedPayTo)) {
    return {
      ok: false,
      code: "INVALID_PAY_TO",
      error: `Invalid Solana treasury payTo address "${expectedPayTo}".`,
    };
  }

  const fetchFn = input.fetchImpl ?? fetch;
  const minMicroUsd = input.minMicroUsd ?? DEFAULT_MIN_TOPUP_MICRO_USD;
  const maxAgeSeconds = input.maxAgeSeconds ?? DEFAULT_MAX_DEPOSIT_AGE_SECONDS;
  const paymentIdentity = `solana:${asset}:${txHash}`;

  const rpcUrls: string[] = [];
  if (input.rpcUrlOverride?.trim()) rpcUrls.push(input.rpcUrlOverride.trim());
  if (process.env.SOLANA_RPC_URL?.trim()) rpcUrls.push(process.env.SOLANA_RPC_URL.trim());
  for (const fallback of DEFAULT_SOLANA_RPC_POOL) {
    if (!rpcUrls.includes(fallback)) rpcUrls.push(fallback);
  }

  interface SolTokenBalanceEntry {
    accountIndex?: number;
    mint?: string;
    owner?: string;
    uiTokenAmount?: { amount?: string; decimals?: number };
  }
  interface SolTxResult {
    slot?: number;
    blockTime?: number | null;
    meta?: {
      err?: unknown;
      preBalances?: number[];
      postBalances?: number[];
      preTokenBalances?: SolTokenBalanceEntry[];
      postTokenBalances?: SolTokenBalanceEntry[];
    } | null;
    transaction?: {
      message?: {
        accountKeys?: Array<string | { pubkey?: string; signer?: boolean }>;
      };
    };
  }

  let txResult: SolTxResult | null = null;
  let sawNull = false;
  let rpcResponded = false;

  for (const url of rpcUrls) {
    try {
      const res = await fetchFn(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "getTransaction",
          params: [txHash, { encoding: "jsonParsed", commitment: "confirmed", maxSupportedTransactionVersion: 0 }],
        }),
        signal: AbortSignal.timeout(6_000),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as { result?: SolTxResult | null; error?: unknown };
      if (json.error || !("result" in json)) continue;
      rpcResponded = true;
      if (json.result == null) {
        sawNull = true;
        continue;
      }
      txResult = json.result;
      break;
    } catch {
      // Try next RPC
    }
  }

  if (!txResult) {
    if (!rpcResponded && !sawNull) {
      return {
        ok: false,
        code: "RPC_UNAVAILABLE",
        error: "Solana RPC temporarily unavailable while checking deposit transaction; retry shortly.",
      };
    }
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: "Transaction not yet confirmed on Solana Mainnet.",
    };
  }

  if (!txResult.meta || txResult.meta.err !== null) {
    return {
      ok: false,
      code: "TX_REVERTED",
      error: "Solana deposit transaction failed on-chain (meta.err != null).",
    };
  }

  const blockTimestamp = typeof txResult.blockTime === "number" ? txResult.blockTime : NaN;
  if (!Number.isFinite(blockTimestamp) || blockTimestamp <= 0) {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: "Block timestamp missing on Solana RPC; retry shortly.",
    };
  }
  const ageSec = Math.floor(Date.now() / 1000) - blockTimestamp;
  if (ageSec > maxAgeSeconds) {
    return {
      ok: false,
      code: "TX_TOO_OLD",
      error: `Solana deposit transaction is older than the ${Math.round(maxAgeSeconds / 3600)}-hour redemption window.`,
    };
  }

  const rawKeys = txResult.transaction?.message?.accountKeys ?? [];
  const accountKeys = rawKeys.map((k) => (typeof k === "string" ? k : String(k?.pubkey || ""))).filter(Boolean);
  const feePayer = accountKeys[0] || "";
  if (!SOLANA_ADDR_RE.test(feePayer)) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: "Solana fee-payer account missing from transaction.",
    };
  }

  const slotNumber = typeof txResult.slot === "number" && Number.isFinite(txResult.slot) ? txResult.slot : 0;

  if (asset === "usdc") {
    const preMap = new Map<number, bigint>();
    for (const entry of txResult.meta.preTokenBalances ?? []) {
      if (entry.mint === SOLANA_USDC_MINT && entry.owner === expectedPayTo && typeof entry.accountIndex === "number") {
        try {
          preMap.set(entry.accountIndex, BigInt(entry.uiTokenAmount?.amount || "0"));
        } catch {
          // ignore malformed
        }
      }
    }
    let receivedRawUnits = 0n;
    let sawUsdcMovementElsewhere = false;
    for (const entry of txResult.meta.postTokenBalances ?? []) {
      if (entry.mint !== SOLANA_USDC_MINT || typeof entry.accountIndex !== "number") continue;
      if (entry.owner !== expectedPayTo) {
        sawUsdcMovementElsewhere = true;
        continue;
      }
      try {
        const postAmt = BigInt(entry.uiTokenAmount?.amount || "0");
        const preAmt = preMap.get(entry.accountIndex) ?? 0n;
        if (postAmt > preAmt) {
          receivedRawUnits += postAmt - preAmt;
        }
      } catch {
        // ignore malformed
      }
    }

    if (receivedRawUnits <= 0n) {
      if (sawUsdcMovementElsewhere) {
        return {
          ok: false,
          code: "WRONG_RECIPIENT",
          error: `Solana USDC transfer was not credited to ${expectedPayTo}.`,
        };
      }
      return {
        ok: false,
        code: "INSUFFICIENT_DEPOSIT",
        error: `No Solana USDC transfer >= $${(minMicroUsd / 1_000_000).toFixed(2)} found to ${expectedPayTo}.`,
      };
    }

    const amountMicroUsd = Number(receivedRawUnits); // Solana USDC is 6 decimals
    if (!Number.isFinite(amountMicroUsd) || amountMicroUsd < minMicroUsd) {
      return {
        ok: false,
        code: "INSUFFICIENT_DEPOSIT",
        error: `Solana USDC deposit of $${((amountMicroUsd || 0) / 1_000_000).toFixed(2)} is below the $${(minMicroUsd / 1_000_000).toFixed(2)} minimum.`,
      };
    }

    return {
      ok: true,
      txHash,
      chain: "solana",
      asset: "usdc",
      symbol: "USDC",
      payer: feePayer,
      amountMicroUsd,
      amountUsd: Number((amountMicroUsd / 1_000_000).toFixed(6)),
      blockNumber: slotNumber,
      blockTimestamp,
      paymentIdentity,
    };
  }

  // Native SOL transfer verification (lamports balance delta to expectedPayTo)
  const recipientIdx = accountKeys.indexOf(expectedPayTo);
  if (recipientIdx < 0) {
    return {
      ok: false,
      code: "WRONG_RECIPIENT",
      error: `Native SOL transfer was not addressed to treasury ${expectedPayTo}.`,
    };
  }

  const preBal = BigInt(txResult.meta.preBalances?.[recipientIdx] ?? 0);
  const postBal = BigInt(txResult.meta.postBalances?.[recipientIdx] ?? 0);
  const lamportsDelta = postBal - preBal;
  if (lamportsDelta <= 0n) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: `No positive native SOL credit to ${expectedPayTo} in this transaction.`,
    };
  }

  let spotPriceUsd: number | null = null;
  if (input.nativePriceLookup) {
    try {
      const p = await input.nativePriceLookup("SOL");
      if (typeof p === "number" && Number.isFinite(p) && p > 0) spotPriceUsd = p;
    } catch {
      spotPriceUsd = null;
    }
  } else {
    spotPriceUsd = await fetchDefiLlamaSpotPriceUsd(fetchFn, "coingecko:solana");
  }

  if (spotPriceUsd === null || !Number.isFinite(spotPriceUsd) || spotPriceUsd <= 0) {
    return {
      ok: false,
      code: "PRICE_UNAVAILABLE",
      error: "Live USD spot price for SOL is temporarily unavailable; cannot verify deposit value.",
    };
  }

  const priceScaled = BigInt(Math.round(spotPriceUsd * 1e8));
  const microUsdBigInt = (lamportsDelta * priceScaled) / 10n ** 11n; // 9 (lamports) + 8 (price) - 6 (microUSD) = 11
  const amountMicroUsd = Number(microUsdBigInt);
  if (!Number.isFinite(amountMicroUsd) || amountMicroUsd < minMicroUsd) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error: `Native SOL deposit worth $${((amountMicroUsd || 0) / 1_000_000).toFixed(2)} is below the $${(minMicroUsd / 1_000_000).toFixed(2)} minimum.`,
    };
  }

  return {
    ok: true,
    txHash,
    chain: "solana",
    asset: "native",
    symbol: "SOL",
    payer: feePayer,
    amountMicroUsd,
    amountUsd: Number((amountMicroUsd / 1_000_000).toFixed(6)),
    nativeAmountFormatted: formatLamportsToSolString(lamportsDelta),
    spotPriceUsd,
    blockNumber: slotNumber,
    blockTimestamp,
    paymentIdentity,
  };
}

function decodeSolanaEd25519Signature(sig: string): Buffer | null {
  const s = sig.trim();
  if (!s) return null;
  if (/^(0x)?[0-9a-fA-F]{128}$/.test(s)) {
    return Buffer.from(s.replace(/^0x/i, ""), "hex");
  }
  const b58 = decodeBase58(s);
  if (b58 && b58.length === 64) {
    return Buffer.from(b58);
  }
  try {
    const b64 = Buffer.from(s, "base64");
    if (b64.length === 64) return b64;
  } catch {
    // ignore
  }
  return null;
}

export function verifySolanaPayerOwnershipSignature(input: {
  payer: string;
  txHash: string;
  signature: string;
  existingApiKey?: string;
  message?: string;
}): { ok: true } | { ok: false; code: "SIGNATURE_REQUIRED" | "INVALID_SIGNATURE"; message: string } {
  const sigTrimmed = input.signature?.trim() || "";
  if (!sigTrimmed) {
    return {
      ok: false,
      code: "SIGNATURE_REQUIRED",
      message: "Ed25519 signature from the Solana fee-payer wallet is required.",
    };
  }

  const target = input.existingApiKey
    ? createHash("sha256").update(input.existingApiKey).digest("hex")
    : "new";
  const canonicalExact = `BaseGuard Credit Topup: ${input.txHash.trim()}:${target}`;
  const canonicalLower = `BaseGuard Credit Topup: ${input.txHash.trim().toLowerCase()}:${target}`;

  if (input.message && input.message.trim() !== canonicalExact && input.message.trim() !== canonicalLower) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: `Signed message mismatch. Sign exact message "${canonicalExact}" with the Solana paying wallet.`,
    };
  }

  const pubBytes = decodeBase58(input.payer);
  const sigBytes = decodeSolanaEd25519Signature(sigTrimmed);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: "Invalid Solana Ed25519 payer public key or 64-byte signature.",
    };
  }

  try {
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubBytes)]);
    const keyObj = createPublicKey({ key: spki, format: "der", type: "spki" });
    const msgToVerify = input.message?.trim() || canonicalExact;
    const valid =
      cryptoVerify(null, Buffer.from(msgToVerify, "utf8"), keyObj, sigBytes) ||
      cryptoVerify(null, Buffer.from(canonicalLower, "utf8"), keyObj, sigBytes);
    if (!valid) {
      return {
        ok: false,
        code: "INVALID_SIGNATURE",
        message: "Solana Ed25519 signature does not match the on-chain fee-payer wallet.",
      };
    }
    return { ok: true };
  } catch {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: "Failed to verify Solana Ed25519 signature.",
    };
  }
}
