import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { verifyMessage, type Hex } from "viem";
import { backupCorruptJsonFile, type SharedRedeemedTxStore } from "./storage.js";

const BASE_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_MAX_DEPOSIT_AGE_SECONDS = 24 * 60 * 60; // 24 hours

export interface CreditPlan {
  id: string;
  name: string;
  priceUsdc: number;
  creditUsd: number;
  bonusPercent: number;
  approxMicroCalls: number;
}

export const BASEGUARD_CREDIT_PLANS: readonly CreditPlan[] = [
  {
    id: "starter",
    name: "Starter Pack",
    priceUsdc: 10,
    creditUsd: 10.5,
    bonusPercent: 5,
    approxMicroCalls: 5250,
  },
  {
    id: "builder",
    name: "Builder Pack",
    priceUsdc: 25,
    creditUsd: 27.5,
    bonusPercent: 10,
    approxMicroCalls: 13750,
  },
  {
    id: "pro",
    name: "Pro Pack",
    priceUsdc: 50,
    creditUsd: 57.5,
    bonusPercent: 15,
    approxMicroCalls: 28750,
  },
] as const;

export interface ApiKeyAccount {
  keyHash: string;
  keyPrefix: string;
  balanceMicroUsd: number;
  totalCalls: number;
  totalDepositedMicroUsd: number;
  createdAt: string;
  lastUsedAt: string | null;
}

interface PersistedCreditState {
  accounts: Record<string, ApiKeyAccount>;
  redeemedTxHashes: string[];
}

export function hashApiKey(rawKey: string): string {
  return createHash("sha256").update(rawKey.trim()).digest("hex");
}

export function parseUsdToMicroUsd(priceUsd: string): number {
  const n = Number(String(priceUsd).replace(/[^0-9.]/g, ""));
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.round(n * 1_000_000);
}

export function computeCreditBonusMicroUsd(depositedMicroUsd: number): {
  creditedMicroUsd: number;
  bonusPercent: number;
} {
  const usd = depositedMicroUsd / 1_000_000;
  if (usd >= 50) return { creditedMicroUsd: Math.round(depositedMicroUsd * 1.15), bonusPercent: 15 };
  if (usd >= 25) return { creditedMicroUsd: Math.round(depositedMicroUsd * 1.1), bonusPercent: 10 };
  if (usd >= 10) return { creditedMicroUsd: Math.round(depositedMicroUsd * 1.05), bonusPercent: 5 };
  return { creditedMicroUsd: depositedMicroUsd, bonusPercent: 0 };
}

export class PrepaidCreditStore {
  private readonly accounts = new Map<string, ApiKeyAccount>();
  private readonly redeemedTxHashes = new Set<string>();
  private readonly persistPath: string | null;
  private readonly sharedRedeemedTxStore: SharedRedeemedTxStore | null;

  constructor(persistPath?: string, sharedRedeemedTxStore?: SharedRedeemedTxStore) {
    this.persistPath = persistPath ?? null;
    this.sharedRedeemedTxStore = sharedRedeemedTxStore ?? null;
    this.load();
  }

  private load(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    let raw: string;
    try {
      raw = readFileSync(this.persistPath, "utf8");
    } catch {
      return;
    }
    if (raw.trim().length === 0) return;

    let parsed: Partial<PersistedCreditState>;
    try {
      const json = JSON.parse(raw) as unknown;
      if (!json || typeof json !== "object" || Array.isArray(json)) {
        throw new Error("Persisted credit state root is not a JSON object");
      }
      parsed = json as Partial<PersistedCreditState>;
    } catch (err) {
      backupCorruptJsonFile(this.persistPath, "PrepaidCreditStore", err);
      return;
    }

    if (parsed.accounts && typeof parsed.accounts === "object") {
      for (const [k, v] of Object.entries(parsed.accounts)) {
        if (v && typeof v.balanceMicroUsd === "number") {
          this.accounts.set(k, v);
        }
      }
    }
    if (Array.isArray(parsed.redeemedTxHashes)) {
      for (const h of parsed.redeemedTxHashes) {
        if (typeof h === "string") {
          const norm = h.trim().toLowerCase();
          this.redeemedTxHashes.add(norm);
          if (this.sharedRedeemedTxStore && !this.sharedRedeemedTxStore.isRedeemed(norm)) {
            this.sharedRedeemedTxStore.markRedeemed(norm, "credits", "legacy");
          }
        }
      }
    }
  }

  private save(): void {
    if (!this.persistPath) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const state: PersistedCreditState = {
        accounts: Object.fromEntries(this.accounts.entries()),
        redeemedTxHashes: Array.from(this.redeemedTxHashes.values()),
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in ephemeral containers
    }
  }

  isTxRedeemed(txHash: string): boolean {
    const norm = txHash.trim().toLowerCase();
    return this.redeemedTxHashes.has(norm) || Boolean(this.sharedRedeemedTxStore?.isRedeemed(norm));
  }

  redeemDeposit(input: {
    txHash: string;
    depositedMicroUsd: number;
    existingApiKey?: string;
  }): {
    apiKey: string;
    keyPrefix: string;
    creditedMicroUsd: number;
    bonusPercent: number;
    balanceMicroUsd: number;
    isNewKey: boolean;
  } {
    const txLower = input.txHash.trim().toLowerCase();
    const { creditedMicroUsd, bonusPercent } = computeCreditBonusMicroUsd(input.depositedMicroUsd);
    this.redeemedTxHashes.add(txLower);

    if (input.existingApiKey) {
      const existingHash = hashApiKey(input.existingApiKey);
      const acct = this.accounts.get(existingHash);
      if (acct) {
        acct.balanceMicroUsd += creditedMicroUsd;
        acct.totalDepositedMicroUsd += input.depositedMicroUsd;
        this.sharedRedeemedTxStore?.markRedeemed(txLower, "credits", existingHash);
        this.save();
        return {
          apiKey: input.existingApiKey,
          keyPrefix: acct.keyPrefix,
          creditedMicroUsd,
          bonusPercent,
          balanceMicroUsd: acct.balanceMicroUsd,
          isNewKey: false,
        };
      }
    }

    const rawKey = `bg_live_${randomBytes(18).toString("hex")}`;
    const keyHash = hashApiKey(rawKey);
    const keyPrefix = rawKey.slice(0, 14);
    const acct: ApiKeyAccount = {
      keyHash,
      keyPrefix,
      balanceMicroUsd: creditedMicroUsd,
      totalCalls: 0,
      totalDepositedMicroUsd: input.depositedMicroUsd,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    };
    this.accounts.set(keyHash, acct);
    this.sharedRedeemedTxStore?.markRedeemed(txLower, "credits", keyHash);
    this.save();
    return {
      apiKey: rawKey,
      keyPrefix,
      creditedMicroUsd,
      bonusPercent,
      balanceMicroUsd: acct.balanceMicroUsd,
      isNewKey: true,
    };
  }

  getAccount(rawKey: string): ApiKeyAccount | null {
    return this.accounts.get(hashApiKey(rawKey)) ?? null;
  }

  getAccountByKeyHash(keyHash: string): ApiKeyAccount | null {
    return this.accounts.get(keyHash) ?? null;
  }

  charge(rawKey: string, costMicroUsd: number): { ok: boolean; balanceMicroUsd: number } {
    return this.chargeByKeyHash(hashApiKey(rawKey), costMicroUsd);
  }

  chargeByKeyHash(keyHash: string, costMicroUsd: number): { ok: boolean; balanceMicroUsd: number } {
    const acct = this.accounts.get(keyHash);
    if (!acct) return { ok: false, balanceMicroUsd: 0 };
    if (acct.balanceMicroUsd < costMicroUsd) {
      return { ok: false, balanceMicroUsd: acct.balanceMicroUsd };
    }
    acct.balanceMicroUsd -= costMicroUsd;
    acct.totalCalls += 1;
    acct.lastUsedAt = new Date().toISOString();
    this.save();
    return { ok: true, balanceMicroUsd: acct.balanceMicroUsd };
  }

  creditReferralReward(input: {
    amountMicroUsd: number;
    existingApiKey?: string;
  }): {
    apiKey: string;
    keyPrefix: string;
    creditedMicroUsd: number;
    balanceMicroUsd: number;
    isNewKey: boolean;
  } {
    const creditedMicroUsd = Math.max(0, Math.round(input.amountMicroUsd));
    if (input.existingApiKey) {
      const existingHash = hashApiKey(input.existingApiKey);
      const acct = this.accounts.get(existingHash);
      if (acct) {
        acct.balanceMicroUsd += creditedMicroUsd;
        acct.totalDepositedMicroUsd += creditedMicroUsd;
        this.save();
        return {
          apiKey: input.existingApiKey,
          keyPrefix: acct.keyPrefix,
          creditedMicroUsd,
          balanceMicroUsd: acct.balanceMicroUsd,
          isNewKey: false,
        };
      }
    }

    const rawKey = `bg_live_${randomBytes(18).toString("hex")}`;
    const keyHash = hashApiKey(rawKey);
    const keyPrefix = rawKey.slice(0, 14);
    const acct: ApiKeyAccount = {
      keyHash,
      keyPrefix,
      balanceMicroUsd: creditedMicroUsd,
      totalCalls: 0,
      totalDepositedMicroUsd: creditedMicroUsd,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    };
    this.accounts.set(keyHash, acct);
    this.save();
    return {
      apiKey: rawKey,
      keyPrefix,
      creditedMicroUsd,
      balanceMicroUsd: acct.balanceMicroUsd,
      isNewKey: true,
    };
  }

  refund(rawKey: string, costMicroUsd: number): void {
    const acct = this.accounts.get(hashApiKey(rawKey));
    if (!acct) return;
    acct.balanceMicroUsd += costMicroUsd;
    acct.totalCalls = Math.max(0, acct.totalCalls - 1);
    this.save();
  }
}

export async function verifyPayerOwnershipSignature(input: {
  payer: string;
  txHash: string;
  signature: string;
  existingApiKey?: string;
  message?: string;
}): Promise<{ ok: true } | { ok: false; code: string; message: string }> {
  const sig = input.signature.trim();
  if (!/^0x[a-fA-F0-9]{130}$/.test(sig)) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE_FORMAT",
      message: "Provide a valid 65-byte 0x-prefixed EIP-191 personal_sign signature.",
    };
  }
  const txLower = input.txHash.trim().toLowerCase();
  const targetBinding = input.existingApiKey ? hashApiKey(input.existingApiKey) : "new";

  const customMessage =
    typeof input.message === "string" && input.message.trim().length > 0
      ? input.message.trim()
      : null;

  if (customMessage) {
    if (!customMessage.toLowerCase().includes(txLower)) {
      return {
        ok: false,
        code: "SIGNATURE_TX_MISMATCH",
        message: `Signed message must include the deposit txHash (${txLower}).`,
      };
    }
    if (input.existingApiKey && !customMessage.toLowerCase().includes(targetBinding.toLowerCase())) {
      return {
        ok: false,
        code: "SIGNATURE_TARGET_MISMATCH",
        message: `Signed message must bind existingApiKey SHA-256 hash (${targetBinding}).`,
      };
    }
    if (!input.existingApiKey) {
      const boundToOtherTarget = new RegExp(`${txLower}:(?!new(?:\\s|$))\\S+`, "i").test(customMessage);
      if (boundToOtherTarget) {
        return {
          ok: false,
          code: "SIGNATURE_TARGET_MISMATCH",
          message:
            'Signed message is bound to an existing API key target and cannot be used to create a new key.',
        };
      }
    }
  }

  const candidateMessages = customMessage
    ? [customMessage]
    : input.existingApiKey
      ? [`BaseGuard Credit Topup: ${txLower}:${targetBinding}`]
      : [
          `BaseGuard Credit Topup: ${txLower}:${targetBinding}`,
          `BaseGuard Credit Topup: ${txLower}`,
          `BaseGuard prepaid credit topup: ${txLower}`,
        ];

  try {
    for (const candidate of candidateMessages) {
      const valid = await verifyMessage({
        address: input.payer as Hex,
        message: candidate,
        signature: sig as Hex,
      });
      if (valid) {
        return { ok: true };
      }
    }
    return {
      ok: false,
      code: "INVALID_PAYER_SIGNATURE",
      message:
        "EIP-191 signature does not match the on-chain USDC deposit payer wallet or target key binding.",
    };
  } catch {
    return {
      ok: false,
      code: "INVALID_PAYER_SIGNATURE",
      message: "Failed to verify EIP-191 payer signature.",
    };
  }
}

export async function verifyReferralClaimSignature(input: {
  wallet: string;
  signature: string;
}): Promise<{ ok: true; canonicalMessage: string } | { ok: false; code: string; message: string }> {
  const wallet = input.wallet.trim();
  if (!/^0x[a-fA-F0-9]{40}$/.test(wallet)) {
    return {
      ok: false,
      code: "INVALID_WALLET",
      message: "Provide a valid 0x-prefixed 40-hex EVM wallet address.",
    };
  }
  const sig = input.signature.trim();
  if (!/^0x[a-fA-F0-9]{130}$/.test(sig)) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE_FORMAT",
      message: "Provide a valid 65-byte 0x-prefixed EIP-191 personal_sign signature.",
    };
  }
  const canonicalMessage = `BaseGuard Referral Claim: ${wallet.toLowerCase()}`;
  try {
    const valid = await verifyMessage({
      address: wallet as Hex,
      message: canonicalMessage,
      signature: sig as Hex,
    });
    if (!valid) {
      return {
        ok: false,
        code: "INVALID_REFERRAL_SIGNATURE",
        message: `EIP-191 signature does not match wallet ${wallet} over "${canonicalMessage}".`,
      };
    }
    return { ok: true, canonicalMessage };
  } catch {
    return {
      ok: false,
      code: "INVALID_REFERRAL_SIGNATURE",
      message: "Failed to verify EIP-191 referral claim signature.",
    };
  }
}

export async function verifyBaseUsdcDepositTx(input: {
  txHash: string;
  payTo: string;
  rpcUrl?: string;
  maxAgeSeconds?: number;
  fetchImpl?: typeof fetch;
}): Promise<
  | { ok: true; depositedMicroUsd: number; payer: string; blockNumber: number; blockTimestamp?: number }
  | { ok: false; code: string; message: string }
> {
  const txHash = input.txHash.trim();
  if (!/^0x[a-fA-F0-9]{64}$/.test(txHash)) {
    return { ok: false, code: "INVALID_TX_HASH", message: "Provide a valid 0x-prefixed 64-hex Base transaction hash." };
  }

  const rpcUrl = input.rpcUrl || process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com";
  const fetchFn = input.fetchImpl ?? fetch;
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getTransactionReceipt",
      params: [txHash],
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    return { ok: false, code: "RPC_UNAVAILABLE", message: "Base RPC temporarily unavailable; retry shortly." };
  }
  const rpcJson = (await res.json()) as {
    result?: {
      status?: string;
      blockNumber?: string;
      logs?: Array<{ address?: string; topics?: string[]; data?: string }>;
    } | null;
  };
  const receipt = rpcJson.result;
  if (!receipt) {
    return { ok: false, code: "TX_NOT_FOUND", message: "Transaction not yet confirmed on Base Mainnet." };
  }
  if (receipt.status !== "0x1") {
    return { ok: false, code: "TX_REVERTED", message: "Transaction reverted on-chain." };
  }

  // Enforce max 24h block-age window fail-closed whenever blockNumber is present
  const maxAgeSeconds = input.maxAgeSeconds ?? DEFAULT_MAX_DEPOSIT_AGE_SECONDS;
  let blockTimestamp: number | undefined;
  if (receipt.blockNumber) {
    let blockRes: Response;
    try {
      blockRes = await fetchFn(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "eth_getBlockByNumber",
          params: [receipt.blockNumber, false],
        }),
        signal: AbortSignal.timeout(8_000),
      });
    } catch {
      return {
        ok: false,
        code: "BLOCK_TIMESTAMP_UNAVAILABLE",
        message: "Unable to verify deposit block age via Base RPC; retry shortly.",
      };
    }
    if (!blockRes.ok) {
      return {
        ok: false,
        code: "BLOCK_TIMESTAMP_UNAVAILABLE",
        message: "Base RPC failed to return block timestamp for 24h age check; retry shortly.",
      };
    }
    let blockJson: { result?: { timestamp?: string } | null };
    try {
      blockJson = (await blockRes.json()) as { result?: { timestamp?: string } | null };
    } catch {
      return {
        ok: false,
        code: "BLOCK_TIMESTAMP_UNAVAILABLE",
        message: "Base RPC returned malformed block payload during 24h age check; retry shortly.",
      };
    }
    const rawTs = blockJson.result?.timestamp;
    let tsSec = NaN;
    if (typeof rawTs === "string" && rawTs.trim().length > 0) {
      try {
        tsSec = Number(BigInt(rawTs));
      } catch {
        tsSec = NaN;
      }
    }
    if (!Number.isFinite(tsSec) || tsSec <= 0) {
      return {
        ok: false,
        code: "BLOCK_TIMESTAMP_UNAVAILABLE",
        message: "Deposit block timestamp missing from Base RPC; retry shortly.",
      };
    }
    blockTimestamp = tsSec;
    const ageSec = Math.floor(Date.now() / 1000) - tsSec;
    if (ageSec > maxAgeSeconds) {
      return {
        ok: false,
        code: "TX_TOO_OLD",
        message: `Deposit transaction is older than the ${Math.round(maxAgeSeconds / 3600)}-hour redemption window.`,
      };
    }
  }

  const targetPayTo = input.payTo.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  let totalMicroUsd = 0;
  let payer = "0x0000000000000000000000000000000000000000";

  for (const log of receipt.logs ?? []) {
    if (
      String(log.address || "").toLowerCase() === BASE_USDC_ADDRESS &&
      Array.isArray(log.topics) &&
      log.topics.length >= 3 &&
      log.topics[0].toLowerCase() === TRANSFER_TOPIC &&
      log.topics[2].toLowerCase().replace(/^0x/, "") === targetPayTo
    ) {
      const amount = Number(BigInt(log.data || "0x0"));
      if (Number.isFinite(amount) && amount > 0) {
        totalMicroUsd += amount;
        payer = "0x" + log.topics[1].slice(-40);
      }
    }
  }

  if (totalMicroUsd < 1_000_000) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      message: `No Base USDC transfer >= $1.00 found to ${input.payTo} in this transaction.`,
    };
  }

  return {
    ok: true,
    depositedMicroUsd: totalMicroUsd,
    payer,
    blockNumber: Number(BigInt(receipt.blockNumber || "0x0")),
    ...(blockTimestamp !== undefined ? { blockTimestamp } : {}),
  };
}
