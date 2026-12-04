import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  type Address,
  type Hex,
  createPublicClient,
  fallback,
  formatEther,
  getAddress,
  http,
} from "viem";
import { base, baseSepolia } from "viem/chains";
import { BASE_NETWORKS, parseUsdToMicroUsdc, type SupportedBaseNetwork } from "./config.js";

export const BASE_WETH_ADDRESS: Address = "0x4200000000000000000000000000000000000006";
export const ERC20_TRANSFER_TOPIC: Hex =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const TX_HASH_REGEX = /^0x[a-fA-F0-9]{64}$/;
const DEFAULT_ETH_USD_PRICE = 2500;
const PRICE_TOLERANCE_FACTOR = 0.85; // 15% volatility tolerance
/** Max age in Base blocks (~2s/block => 1800 blocks ≈ 60 minutes) to prevent historical tx replay. */
export const DEFAULT_MAX_ETH_TX_BLOCK_AGE = 1_800n;

export interface EthTxReceiptData {
  from: Address;
  to: Address | null;
  value: bigint;
  status: "success" | "reverted";
  blockNumber?: bigint;
  currentBlockNumber?: bigint;
  logs: Array<{
    address: Address;
    topics: readonly Hex[];
    data: Hex;
  }>;
}

export interface EthPaymentVerifier {
  getTxAndReceipt(txHash: Hex, network: SupportedBaseNetwork): Promise<EthTxReceiptData | null>;
}

export interface EthPaymentSuccess {
  ok: true;
  txHash: Hex;
  payer: Address;
  asset: "ETH" | "WETH";
  paymentRail: "eth-tx" | "weth-tx";
  amountWei: bigint;
}

export interface EthPaymentFailure {
  ok: false;
  code:
    | "INVALID_ETH_TX_HASH"
    | "ETH_TX_REPLAY_DETECTED"
    | "ETH_TX_NOT_FOUND"
    | "ETH_TX_REVERTED"
    | "ETH_TX_EXPIRED"
    | "ETH_PAYMENT_INSUFFICIENT_OR_WRONG_RECIPIENT";
  message: string;
}

export type EthPaymentVerificationResult = EthPaymentSuccess | EthPaymentFailure;

/**
 * Computes minimum required wei for a USD price tier using a conservative ETH/USD reference
 * with a 15% price-movement tolerance buffer.
 */
export function computeMinRequiredWei(
  priceUsd: string,
  ethUsdPrice = Number(process.env.ETH_USD_REFERENCE_PRICE || DEFAULT_ETH_USD_PRICE)
): bigint {
  const safeEthUsd =
    Number.isFinite(ethUsdPrice) && ethUsdPrice > 100 ? ethUsdPrice : DEFAULT_ETH_USD_PRICE;
  const microUsd = parseUsdToMicroUsdc(priceUsd);
  // usd = microUsd / 1e6; eth = (usd / safeEthUsd) * 0.85; wei = eth * 1e18
  const weiFloat = (microUsd / 1_000_000 / safeEthUsd) * PRICE_TOLERANCE_FACTOR * 1e18;
  return BigInt(Math.max(1, Math.floor(weiFloat)));
}

export function formatRecommendedEthAmount(priceUsd: string): string {
  const minWei = computeMinRequiredWei(priceUsd);
  // Recommend ~1.25x minWei so bots never fail due to rounding/slippage
  const recWei = (minWei * 125n) / 100n;
  return Number(formatEther(recWei)).toFixed(6);
}

/**
 * Replay guard preventing the same Base ETH/WETH tx hash from being redeemed twice.
 * Optionally persists committed hashes to an append-only JSONL file so restarts do not clear state.
 */
export class EthTxReplayGuard {
  private readonly consumed = new Set<string>();
  private readonly storePath?: string;

  constructor(storePath?: string) {
    this.storePath = storePath;
    if (storePath && existsSync(storePath)) {
      try {
        const lines = readFileSync(storePath, "utf8").split("\n");
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const parsed = JSON.parse(trimmed) as { txHash?: string };
            if (typeof parsed.txHash === "string" && TX_HASH_REGEX.test(parsed.txHash)) {
              this.consumed.add(parsed.txHash.toLowerCase());
            }
          } catch {
            if (TX_HASH_REGEX.test(trimmed)) {
              this.consumed.add(trimmed.toLowerCase());
            }
          }
        }
      } catch {
        // Ignore unreadable store on boot; continue with in-memory guard
      }
    }
  }

  tryAcquire(txHash: string): boolean {
    const key = txHash.toLowerCase();
    if (this.consumed.has(key)) return false;
    this.consumed.add(key);
    return true;
  }

  commit(txHash: string): void {
    const key = txHash.toLowerCase();
    this.consumed.add(key);
    if (this.storePath) {
      try {
        mkdirSync(dirname(this.storePath), { recursive: true });
        appendFileSync(
          this.storePath,
          `${JSON.stringify({ txHash: key, redeemedAt: new Date().toISOString() })}\n`,
          "utf8"
        );
      } catch {
        // Best-effort persistence; in-memory guard remains active
      }
    }
  }

  release(txHash: string): void {
    this.consumed.delete(txHash.toLowerCase());
  }

  has(txHash: string): boolean {
    return this.consumed.has(txHash.toLowerCase());
  }

  size(): number {
    return this.consumed.size;
  }
}

function extractAddressFromTopic(topic: Hex | undefined): Address | null {
  if (!topic || topic.length !== 66) return null;
  try {
    return getAddress(`0x${topic.slice(-40)}`);
  } catch {
    return null;
  }
}

export async function verifyEthOrWethPayment(params: {
  txHashRaw: string;
  payTo: Address;
  priceUsd: string;
  network: SupportedBaseNetwork;
  verifier: EthPaymentVerifier;
  replayGuard: EthTxReplayGuard;
  maxBlockAge?: bigint;
}): Promise<EthPaymentVerificationResult> {
  const trimmed = params.txHashRaw.trim();
  if (!TX_HASH_REGEX.test(trimmed)) {
    return {
      ok: false,
      code: "INVALID_ETH_TX_HASH",
      message: "X-PAYMENT-ETH-TX must be a valid 32-byte Base transaction hash (0x + 64 hex chars).",
    };
  }

  const txHash = trimmed as Hex;
  if (!params.replayGuard.tryAcquire(txHash)) {
    return {
      ok: false,
      code: "ETH_TX_REPLAY_DETECTED",
      message: "Transaction hash has already been redeemed (replay protection active).",
    };
  }

  const minRequiredWei = computeMinRequiredWei(params.priceUsd);
  let receiptData: EthTxReceiptData | null = null;
  try {
    receiptData = await params.verifier.getTxAndReceipt(txHash, params.network);
  } catch {
    params.replayGuard.release(txHash);
    return {
      ok: false,
      code: "ETH_TX_NOT_FOUND",
      message: `Transaction ${txHash} could not be verified on ${params.network} RPC.`,
    };
  }

  if (!receiptData) {
    params.replayGuard.release(txHash);
    return {
      ok: false,
      code: "ETH_TX_NOT_FOUND",
      message: `Transaction ${txHash} was not found or is not yet confirmed on ${params.network}.`,
    };
  }

  if (receiptData.status !== "success") {
    params.replayGuard.release(txHash);
    return {
      ok: false,
      code: "ETH_TX_REVERTED",
      message: `Transaction ${txHash} reverted on-chain and cannot settle payment.`,
    };
  }

  const maxAge = params.maxBlockAge ?? DEFAULT_MAX_ETH_TX_BLOCK_AGE;
  if (
    receiptData.blockNumber !== undefined &&
    receiptData.currentBlockNumber !== undefined &&
    receiptData.currentBlockNumber > receiptData.blockNumber &&
    receiptData.currentBlockNumber - receiptData.blockNumber > maxAge
  ) {
    params.replayGuard.release(txHash);
    return {
      ok: false,
      code: "ETH_TX_EXPIRED",
      message: `Transaction ${txHash} is older than ${maxAge.toString()} Base blocks (~60 min). Submit a fresh payment transaction.`,
    };
  }

  const targetPayTo = params.payTo.toLowerCase();

  // 1. Check direct Native ETH transfer
  if (
    receiptData.to &&
    receiptData.to.toLowerCase() === targetPayTo &&
    receiptData.value >= minRequiredWei
  ) {
    return {
      ok: true,
      txHash,
      payer: getAddress(receiptData.from),
      asset: "ETH",
      paymentRail: "eth-tx",
      amountWei: receiptData.value,
    };
  }

  // 2. Check Base WETH ERC-20 Transfer(from, to, value) logs (summing split transfers to payTo)
  let totalWethToPayTo = 0n;
  let wethPayer: Address | null = null;
  for (const log of receiptData.logs) {
    if (log.address.toLowerCase() !== BASE_WETH_ADDRESS.toLowerCase()) continue;
    if (log.topics.length < 3) continue;
    if (log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue;

    const toAddr = extractAddressFromTopic(log.topics[2]);
    if (!toAddr || toAddr.toLowerCase() !== targetPayTo) continue;

    let amountWei = 0n;
    try {
      amountWei = BigInt(log.data);
    } catch {
      continue;
    }

    if (amountWei > 0n) {
      totalWethToPayTo += amountWei;
      if (!wethPayer) {
        wethPayer = extractAddressFromTopic(log.topics[1]) ?? getAddress(receiptData.from);
      }
    }
  }

  if (totalWethToPayTo >= minRequiredWei) {
    return {
      ok: true,
      txHash,
      payer: wethPayer ?? getAddress(receiptData.from),
      asset: "WETH",
      paymentRail: "weth-tx",
      amountWei: totalWethToPayTo,
    };
  }

  params.replayGuard.release(txHash);
  return {
    ok: false,
    code: "ETH_PAYMENT_INSUFFICIENT_OR_WRONG_RECIPIENT",
    message: `Transaction ${txHash} did not transfer at least ${formatEther(minRequiredWei)} ETH/WETH to ${params.payTo} on ${params.network}.`,
  };
}

const DEFAULT_RPC_URLS: Record<SupportedBaseNetwork, string[]> = {
  base: ["https://mainnet.base.org", "https://base-rpc.publicnode.com", "https://base.llamarpc.com"],
  "base-sepolia": ["https://sepolia.base.org", "https://base-sepolia-rpc.publicnode.com"],
};

function createEthPublicClient(
  network: SupportedBaseNetwork,
  custom?: string,
  extras: string[] = []
) {
  const meta = BASE_NETWORKS[network];
  const urls = Array.from(
    new Set(
      custom && custom !== meta.defaultRpcUrl
        ? [custom, ...extras]
        : [meta.defaultRpcUrl, ...extras, ...DEFAULT_RPC_URLS[network]]
    )
  );
  const transports = urls.map((u) => http(u, { timeout: 5_000, retryCount: 1 }));
  return createPublicClient({
    chain: network === "base" ? base : baseSepolia,
    transport: transports.length > 1 ? fallback(transports, { rank: false }) : transports[0],
  });
}

export function createViemEthPaymentVerifier(
  rpcOverrides?: Partial<Record<SupportedBaseNetwork, string>>,
  fallbackRpcOverrides?: Partial<Record<SupportedBaseNetwork, string[]>>
): EthPaymentVerifier {
  const clients = new Map<SupportedBaseNetwork, ReturnType<typeof createEthPublicClient>>();

  function getClient(network: SupportedBaseNetwork) {
    let client = clients.get(network);
    if (!client) {
      client = createEthPublicClient(
        network,
        rpcOverrides?.[network],
        fallbackRpcOverrides?.[network] ?? []
      );
      clients.set(network, client);
    }
    return client;
  }

  return {
    async getTxAndReceipt(
      txHash: Hex,
      network: SupportedBaseNetwork
    ): Promise<EthTxReceiptData | null> {
      const client = getClient(network);
      try {
        const [tx, receipt, currentBlockNumber] = await Promise.all([
          client.getTransaction({ hash: txHash }),
          client.getTransactionReceipt({ hash: txHash }),
          client.getBlockNumber(),
        ]);
        if (!tx || !receipt) return null;
        return {
          from: getAddress(tx.from),
          to: tx.to ? getAddress(tx.to) : null,
          value: tx.value,
          status: receipt.status === "success" ? "success" : "reverted",
          blockNumber: receipt.blockNumber,
          currentBlockNumber,
          logs: receipt.logs.map((l) => ({
            address: getAddress(l.address),
            topics: l.topics,
            data: l.data,
          })),
        };
      } catch {
        return null;
      }
    },
  };
}
