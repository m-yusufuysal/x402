import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { mkdir, rename, writeFile as writeFileAsync } from "node:fs/promises";
import { dirname } from "node:path";
import { verifyMessage, type Hex } from "viem";
import {
  DEFAULT_BASE_URL,
  DEFAULT_PAY_TO,
  getAgentAllowlistSnippets,
} from "./api-catalog.js";
import { backupCorruptJsonFile, type SharedRedeemedTxStore } from "./storage.js";
import type { LedgerEntryInput } from "./payment-ledger.js";

const BASE_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_MAX_DEPOSIT_AGE_SECONDS = 24 * 60 * 60; // 24 hours

export const MIN_TOPUP_USD = 1;
export const MIN_TOPUP_MICRO_USD = 1_000_000;
export const MAX_BONUS_PERCENT = 25;
export const REQUIRED_RESERVE_TARGET_KAPPA = 1.1;

export type CreditBreakagePolicy = "ZERO_BREAKAGE_TARGET";

export interface CreditLot {
  lotId: string;
  txHash: string;
  depositedMicroUsd: number;
  bonusMicroUsd: number;
  initialTotalMicroUsd: number;
  consumedMicroUsd: number;
  remainingMicroUsd: number;
  createdAt: string;
}

export interface CreditLiabilityReport {
  totalTopupsPrincipalMicroUsd: number;
  totalPromoBonusMicroUsd: number;
  totalConsumedMicroUsd: number;
  outstandingLiabilityMicroUsd: number;
  requiredReserveTargetKappa: number;
  requiredReserveMicroUsd: number;
  backingAssetMicroUsd: number;
  reserveRatioKappa: number | null;
  reserveHealthy: boolean;
  breakagePolicy: CreditBreakagePolicy;
  activeLotCount: number;
  totalLotCount: number;
  accountCount: number;
}

export interface SpendSafetyMetadata {
  readonly autoRecharge: false;
  readonly alertThresholds: readonly [50, 80, 100];
  readonly unusedCreditPolicy: string;
}

export const DEFAULT_SPEND_SAFETY_METADATA: SpendSafetyMetadata = {
  autoRecharge: false,
  alertThresholds: [50, 80, 100],
  unusedCreditPolicy:
    "Prepaid credits never expire; unused balances >= $5 eligible for on-chain USDC refund upon signed owner request.",
} as const;

export interface CreditPlan {
  id: string;
  name: string;
  priceUsdc: number;
  creditUsd: number;
  bonusPercent: number;
  approxMicroCalls: number;
  badge?: string;
}

export const BASEGUARD_CREDIT_PLANS: readonly CreditPlan[] = [
  {
    id: "micro-1",
    name: "Micro Starter",
    priceUsdc: 1,
    creditUsd: 1.0,
    bonusPercent: 0,
    approxMicroCalls: 500,
    badge: "x402 $1 Cap Friendly",
  },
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

export const CREDIT_TIERS: readonly CreditPlan[] = BASEGUARD_CREDIT_PLANS;

export function isValidTopupUsd(amountUsd: number): boolean {
  return Number.isFinite(amountUsd) && amountUsd >= MIN_TOPUP_USD;
}

export interface ApiKeyAccount {
  keyHash: string;
  keyPrefix: string;
  balanceMicroUsd: number;
  totalCalls: number;
  totalDepositedMicroUsd: number;
  createdAt: string;
  lastUsedAt: string | null;
  lots: CreditLot[];
}

export type CreditAccount = ApiKeyAccount;

function hydrateAccountLots(
  acct: Omit<ApiKeyAccount, "lots"> & { lots?: unknown },
  fallbackKeyHash: string
): CreditLot[] {
  if (Array.isArray(acct.lots)) {
    const validLots: CreditLot[] = [];
    for (const rawLot of acct.lots) {
      if (!rawLot || typeof rawLot !== "object") continue;
      const l = rawLot as Partial<CreditLot>;
      const depositedMicroUsd =
        typeof l.depositedMicroUsd === "number" && Number.isFinite(l.depositedMicroUsd)
          ? Math.max(0, Math.round(l.depositedMicroUsd))
          : 0;
      const bonusMicroUsd =
        typeof l.bonusMicroUsd === "number" && Number.isFinite(l.bonusMicroUsd)
          ? Math.max(0, Math.round(l.bonusMicroUsd))
          : 0;
      const initialTotalMicroUsd =
        typeof l.initialTotalMicroUsd === "number" && Number.isFinite(l.initialTotalMicroUsd)
          ? Math.max(0, Math.round(l.initialTotalMicroUsd))
          : depositedMicroUsd + bonusMicroUsd;
      const consumedMicroUsd =
        typeof l.consumedMicroUsd === "number" && Number.isFinite(l.consumedMicroUsd)
          ? Math.max(0, Math.round(l.consumedMicroUsd))
          : 0;
      const remainingMicroUsd =
        typeof l.remainingMicroUsd === "number" && Number.isFinite(l.remainingMicroUsd)
          ? Math.max(0, Math.round(l.remainingMicroUsd))
          : Math.max(0, initialTotalMicroUsd - consumedMicroUsd);
      validLots.push({
        lotId:
          typeof l.lotId === "string" && l.lotId.trim().length > 0
            ? l.lotId.trim()
            : `lot_legacy_${acct.keyHash || fallbackKeyHash}`,
        txHash: typeof l.txHash === "string" && l.txHash.trim().length > 0 ? l.txHash : "legacy",
        depositedMicroUsd,
        bonusMicroUsd,
        initialTotalMicroUsd,
        consumedMicroUsd,
        remainingMicroUsd,
        createdAt:
          typeof l.createdAt === "string" && l.createdAt.trim().length > 0
            ? l.createdAt
            : acct.createdAt || new Date().toISOString(),
      });
    }
    return validLots;
  }

  const balance = Math.max(0, Math.round(acct.balanceMicroUsd));
  const deposited = Math.max(
    0,
    Math.round(
      typeof acct.totalDepositedMicroUsd === "number" && Number.isFinite(acct.totalDepositedMicroUsd)
        ? acct.totalDepositedMicroUsd
        : balance
    )
  );
  const bonus = Math.max(0, balance - deposited);
  const initialTotal = deposited + bonus;
  const consumed = Math.max(0, initialTotal - balance);

  if (initialTotal === 0 && balance === 0) {
    return [];
  }

  return [
    {
      lotId: `lot_legacy_${acct.keyHash || fallbackKeyHash}`,
      txHash: "legacy",
      depositedMicroUsd: deposited,
      bonusMicroUsd: bonus,
      initialTotalMicroUsd: initialTotal,
      consumedMicroUsd: consumed,
      remainingMicroUsd: balance,
      createdAt:
        typeof acct.createdAt === "string" && acct.createdAt.trim().length > 0
          ? acct.createdAt
          : new Date().toISOString(),
    },
  ];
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
          this.accounts.set(k, {
            ...v,
            lots: hydrateAccountLots(v, k),
          });
        }
      }
    }
    if (Array.isArray(parsed.redeemedTxHashes)) {
      for (const h of parsed.redeemedTxHashes) {
        if (typeof h === "string") {
          const norm = h.trim().toLowerCase();
          this.redeemedTxHashes.add(norm);
          if (this.sharedRedeemedTxStore && !this.sharedRedeemedTxStore.isRedeemed(norm)) {
            this.sharedRedeemedTxStore.seedLegacyRedeemed(norm, "credits", "legacy");
          }
        }
      }
    }
  }

  private saveInFlight: Promise<void> | null = null;
  private saveDirty = false;
  private pendingSerializedState: string | null = null;
  private saveTempSeq = 0;
  private lastSaveError: unknown = null;

  private save(): void {
    if (!this.persistPath) return;
    const state: PersistedCreditState = {
      accounts: Object.fromEntries(this.accounts.entries()),
      redeemedTxHashes: Array.from(this.redeemedTxHashes.values()),
    };
    this.pendingSerializedState = JSON.stringify(state);
    this.saveDirty = true;
    this.lastSaveError = null;
    if (!this.saveInFlight) {
      this.saveInFlight = this.drainSaveQueue().finally(() => {
        this.saveInFlight = null;
      });
    }
  }

  private async drainSaveQueue(): Promise<void> {
    if (!this.persistPath) return;
    while (this.saveDirty && this.pendingSerializedState !== null) {
      const snapshot = this.pendingSerializedState;
      this.saveDirty = false;
      const target = this.persistPath;
      const tmp = `${target}.${process.pid}.${++this.saveTempSeq}.tmp`;
      try {
        await mkdir(dirname(target), { recursive: true });
        await writeFileAsync(tmp, snapshot, "utf8");
        await rename(tmp, target);
      } catch (err) {
        this.lastSaveError = err;
        console.error(
          `[CRITICAL][PrepaidCreditStore] Failed to persist credit state to ${target}:`,
          err
        );
        if (!this.saveDirty) {
          this.pendingSerializedState = snapshot;
        }
        return;
      }
    }
  }

  /** Wait for all queued coalesced async writes to complete. */
  async flush(): Promise<void> {
    while (this.saveInFlight) {
      await this.saveInFlight;
    }
    if (this.lastSaveError) {
      const err = this.lastSaveError;
      this.lastSaveError = null;
      throw err;
    }
  }

  /** Synchronous flush for graceful process shutdown hooks. */
  flushSync(): void {
    if (!this.persistPath || !this.saveDirty || this.pendingSerializedState === null) return;
    const snapshot = this.pendingSerializedState;
    this.saveDirty = false;
    const tmp = `${this.persistPath}.${process.pid}.sync.tmp`;
    mkdirSync(dirname(this.persistPath), { recursive: true });
    writeFileSync(tmp, snapshot, "utf8");
    renameSync(tmp, this.persistPath);
  }

  isTxRedeemed(txHash: string): boolean {
    const norm = txHash.trim().toLowerCase();
    return this.redeemedTxHashes.has(norm) || Boolean(this.sharedRedeemedTxStore?.isRedeemed(norm));
  }

  redeemDeposit(input: {
    txHash: string;
    depositedMicroUsd: number;
    existingApiKey?: string;
    chain?: string;
    assetSymbol?: string;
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
    const bonusMicroUsd = Math.max(0, creditedMicroUsd - input.depositedMicroUsd);
    const buildTopupEntries = (beneficiaryHash: string): LedgerEntryInput[] => {
      const entries: LedgerEntryInput[] = [
        {
          account: `asset:${(input.chain ?? "base").toLowerCase()}_${(input.assetSymbol ?? "USDC").toLowerCase()}`,
          direction: "DEBIT",
          amountMicroUsd: input.depositedMicroUsd,
          note: `${input.chain ?? "base"} ${input.assetSymbol ?? "USDC"} deposit (${txLower})`,
        },
        {
          account: "liability:prepaid_credits",
          direction: "CREDIT",
          amountMicroUsd: input.depositedMicroUsd,
          note: `Prepaid credits issued to ${beneficiaryHash}`,
        },
      ];
      if (bonusMicroUsd > 0) {
        entries.push(
          {
            account: "expense:promo_bonus",
            direction: "DEBIT",
            amountMicroUsd: bonusMicroUsd,
            note: `${bonusPercent}% volume topup bonus (${txLower})`,
          },
          {
            account: "liability:prepaid_credits",
            direction: "CREDIT",
            amountMicroUsd: bonusMicroUsd,
            note: `Promo bonus credits issued to ${beneficiaryHash}`,
          }
        );
      }
      return entries;
    };

    const nowIso = new Date().toISOString();
    const txPrefix = txLower.replace(/^0x/, "").slice(0, 12) || "tx";
    const newLot: CreditLot = {
      lotId: `lot_${txPrefix}_${Date.now()}_${randomBytes(3).toString("hex")}`,
      txHash: txLower,
      depositedMicroUsd: input.depositedMicroUsd,
      bonusMicroUsd,
      initialTotalMicroUsd: creditedMicroUsd,
      consumedMicroUsd: 0,
      remainingMicroUsd: creditedMicroUsd,
      createdAt: nowIso,
    };

    if (!Number.isFinite(input.depositedMicroUsd) || input.depositedMicroUsd <= 0) {
      throw new Error("INVALID_DEPOSIT_AMOUNT");
    }
    if (this.redeemedTxHashes.has(txLower)) {
      throw new Error("TX_ALREADY_REDEEMED");
    }

    // Resolve the beneficiary WITHOUT mutating any balance first.
    const existingHash = input.existingApiKey ? hashApiKey(input.existingApiKey) : null;
    const existingAcct = existingHash ? this.accounts.get(existingHash) : undefined;
    const rawKey = existingAcct ? null : `bg_live_${randomBytes(18).toString("hex")}`;
    const beneficiaryHash = existingAcct ? existingHash! : hashApiKey(rawKey!);
    const keyPrefix = existingAcct ? existingAcct.keyPrefix : rawKey!.slice(0, 14);

    // Atomic claim BEFORE crediting: markRedeemed returns false when the
    // tx was already settled (any purpose), and no balance has moved yet,
    // so a double-redeem can never double-credit. When the caller already
    // holds the in-flight tx lock, this finalizes that claim.
    if (this.sharedRedeemedTxStore) {
      const claimed = this.sharedRedeemedTxStore.markRedeemed(txLower, "credits", beneficiaryHash, {
        rail: (input.chain ?? "base") === "base" && (input.assetSymbol ?? "USDC") === "USDC" ? "base_usdc" : (input.chain === "solana" ? "solana_usdc" : "multichain_deposit"),
        amountMicroUsd: input.depositedMicroUsd,
        entries: buildTopupEntries(beneficiaryHash),
        metadata: {
          chain: input.chain ?? "base",
          assetSymbol: input.assetSymbol ?? "USDC",
          bonusPercent,
          bonusMicroUsd,
          creditedMicroUsd,
          lotId: newLot.lotId,
          isNewKey: !existingAcct,
        },
      });
      if (!claimed) {
        throw new Error("TX_ALREADY_REDEEMED");
      }
    }
    this.redeemedTxHashes.add(txLower);

    if (existingAcct) {
      if (!Array.isArray(existingAcct.lots)) {
        existingAcct.lots = hydrateAccountLots(existingAcct, beneficiaryHash);
      }
      existingAcct.balanceMicroUsd += creditedMicroUsd;
      existingAcct.totalDepositedMicroUsd += input.depositedMicroUsd;
      existingAcct.lots.push(newLot);
      this.save();
      return {
        apiKey: input.existingApiKey!,
        keyPrefix,
        creditedMicroUsd,
        bonusPercent,
        balanceMicroUsd: existingAcct.balanceMicroUsd,
        isNewKey: false,
      };
    }

    const acct: ApiKeyAccount = {
      keyHash: beneficiaryHash,
      keyPrefix,
      balanceMicroUsd: creditedMicroUsd,
      totalCalls: 0,
      totalDepositedMicroUsd: input.depositedMicroUsd,
      createdAt: nowIso,
      lastUsedAt: null,
      lots: [newLot],
    };
    this.accounts.set(beneficiaryHash, acct);
    this.save();
    return {
      apiKey: rawKey!,
      keyPrefix,
      creditedMicroUsd,
      bonusPercent,
      balanceMicroUsd: acct.balanceMicroUsd,
      isNewKey: true,
    };
  }

  /**
   * Credits a card (Creem MoR) purchase to an existing API-key account,
   * identified by key hash only — raw keys never travel in webhook metadata.
   * No volume bonus: the $20 pack credits exactly $20. Idempotency is the
   * caller's job (ledger UNIQUE claim before this is invoked).
   */
  creditCardPurchase(input: {
    referenceId: string;
    amountMicroUsd: number;
    apiKeyHash: string;
  }): { ok: boolean; balanceMicroUsd: number; lotId?: string } {
    const acct = this.accounts.get(input.apiKeyHash.trim().toLowerCase());
    if (!acct) return { ok: false, balanceMicroUsd: 0 };
    const amount = Math.round(input.amountMicroUsd);
    if (!Number.isFinite(amount) || amount <= 0) {
      return { ok: false, balanceMicroUsd: acct.balanceMicroUsd };
    }
    if (!Array.isArray(acct.lots)) acct.lots = hydrateAccountLots(acct, acct.keyHash);
    const lot: CreditLot = {
      lotId: `lot_creem_${Date.now()}_${randomBytes(3).toString("hex")}`,
      txHash: input.referenceId,
      depositedMicroUsd: amount,
      bonusMicroUsd: 0,
      initialTotalMicroUsd: amount,
      consumedMicroUsd: 0,
      remainingMicroUsd: amount,
      createdAt: new Date().toISOString(),
    };
    acct.lots.push(lot);
    acct.balanceMicroUsd += amount;
    acct.totalDepositedMicroUsd += amount;
    this.save();
    return { ok: true, balanceMicroUsd: acct.balanceMicroUsd, lotId: lot.lotId };
  }

  /**
   * Removes unused credits granted by a refunded card purchase. Consumed
   * credits are not clawed back (refund policy); returns what was removed.
   */
  clawbackCardPurchase(input: {
    referenceId: string;
    apiKeyHash: string;
  }): { removedMicroUsd: number; balanceMicroUsd: number } {
    const acct = this.accounts.get(input.apiKeyHash.trim().toLowerCase());
    if (!acct) return { removedMicroUsd: 0, balanceMicroUsd: 0 };
    if (!Array.isArray(acct.lots)) acct.lots = hydrateAccountLots(acct, acct.keyHash);
    let removed = 0;
    for (const lot of acct.lots) {
      if (lot.txHash !== input.referenceId) continue;
      removed += lot.remainingMicroUsd;
      lot.consumedMicroUsd += lot.remainingMicroUsd;
      lot.remainingMicroUsd = 0;
    }
    removed = Math.min(removed, acct.balanceMicroUsd);
    acct.balanceMicroUsd -= removed;
    if (removed > 0) this.save();
    return { removedMicroUsd: removed, balanceMicroUsd: acct.balanceMicroUsd };
  }

  getAccount(rawKey: string): ApiKeyAccount | null {
    return this.accounts.get(hashApiKey(rawKey)) ?? null;
  }

  getAccountSummary(rawKey: string): CreditAccountSummary | null {
    const acct = this.getAccount(rawKey);
    return acct ? buildCreditAccountSummary(acct) : null;
  }

  getAccountByKeyHash(keyHash: string): ApiKeyAccount | null {
    return this.accounts.get(keyHash) ?? null;
  }

  debit(
    rawKey: string,
    costMicroUsd: number,
    note?: string
  ): { ok: boolean; balanceMicroUsd: number } {
    return this.chargeByKeyHash(hashApiKey(rawKey), costMicroUsd, note);
  }

  charge(
    rawKey: string,
    costMicroUsd: number,
    note?: string
  ): { ok: boolean; balanceMicroUsd: number } {
    return this.chargeByKeyHash(hashApiKey(rawKey), costMicroUsd, note);
  }

  chargeByKeyHash(
    keyHash: string,
    costMicroUsd: number,
    note?: string
  ): { ok: boolean; balanceMicroUsd: number } {
    const acct = this.accounts.get(keyHash);
    if (!acct) return { ok: false, balanceMicroUsd: 0 };
    if (!Number.isFinite(costMicroUsd) || costMicroUsd < 0) {
      return { ok: false, balanceMicroUsd: acct.balanceMicroUsd };
    }
    const debitAmount = Math.round(costMicroUsd);
    if (acct.balanceMicroUsd < debitAmount) {
      return { ok: false, balanceMicroUsd: acct.balanceMicroUsd };
    }

    if (!Array.isArray(acct.lots)) {
      acct.lots = hydrateAccountLots(acct, keyHash);
    }

    // Consume lots strictly in FIFO order
    let remainingToDebit = debitAmount;
    const consumedLotIds: string[] = [];
    for (const lot of acct.lots) {
      if (remainingToDebit <= 0) break;
      if (lot.remainingMicroUsd <= 0) continue;
      const take = Math.min(lot.remainingMicroUsd, remainingToDebit);
      lot.consumedMicroUsd += take;
      lot.remainingMicroUsd -= take;
      remainingToDebit -= take;
      consumedLotIds.push(lot.lotId);
    }

    acct.balanceMicroUsd -= debitAmount;
    acct.totalCalls += 1;
    acct.lastUsedAt = new Date().toISOString();

    const paymentLedger = this.sharedRedeemedTxStore?.getPaymentLedger();
    if (paymentLedger && debitAmount > 0) {
      const lotSuffix = consumedLotIds.length > 0 ? ` [${consumedLotIds.join(",")}]` : "";
      const entryNote =
        note?.trim() || `Prepaid credit consumption for ${acct.keyPrefix}${lotSuffix}`;
      paymentLedger.recordJournalEntry({
        txGroupId: `credit_use_${acct.keyHash.slice(0, 12)}_${Date.now()}_${randomBytes(4).toString("hex")}`,
        note: entryNote,
        entries: [
          {
            account: "liability:prepaid_credits",
            direction: "DEBIT",
            amountMicroUsd: debitAmount,
            note: entryNote,
          },
          {
            account: "revenue:api_usage",
            direction: "CREDIT",
            amountMicroUsd: debitAmount,
            note: entryNote,
          },
        ],
      });
    }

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
    const nowIso = new Date().toISOString();
    const referralLot: CreditLot | null =
      creditedMicroUsd > 0
        ? {
            lotId: `lot_referral_${Date.now()}_${randomBytes(3).toString("hex")}`,
            txHash: "referral",
            depositedMicroUsd: 0,
            bonusMicroUsd: creditedMicroUsd,
            initialTotalMicroUsd: creditedMicroUsd,
            consumedMicroUsd: 0,
            remainingMicroUsd: creditedMicroUsd,
            createdAt: nowIso,
          }
        : null;

    if (input.existingApiKey) {
      const existingHash = hashApiKey(input.existingApiKey);
      const acct = this.accounts.get(existingHash);
      if (acct) {
        if (!Array.isArray(acct.lots)) {
          acct.lots = hydrateAccountLots(acct, existingHash);
        }
        acct.balanceMicroUsd += creditedMicroUsd;
        acct.totalDepositedMicroUsd += creditedMicroUsd;
        if (referralLot) {
          acct.lots.push(referralLot);
        }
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
      createdAt: nowIso,
      lastUsedAt: null,
      lots: referralLot ? [referralLot] : [],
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
    const keyHash = hashApiKey(rawKey);
    const acct = this.accounts.get(keyHash);
    if (!acct) return;
    if (!Number.isFinite(costMicroUsd) || costMicroUsd < 0) return;
    const refundAmount = Math.round(costMicroUsd);
    if (!Array.isArray(acct.lots)) {
      acct.lots = hydrateAccountLots(acct, keyHash);
    }

    let remainingToRestore = refundAmount;
    for (let i = acct.lots.length - 1; i >= 0 && remainingToRestore > 0; i -= 1) {
      const lot = acct.lots[i];
      if (lot.consumedMicroUsd <= 0) continue;
      const restore = Math.min(lot.consumedMicroUsd, remainingToRestore);
      lot.consumedMicroUsd -= restore;
      lot.remainingMicroUsd += restore;
      remainingToRestore -= restore;
    }

    acct.balanceMicroUsd += refundAmount;
    acct.totalCalls = Math.max(0, acct.totalCalls - 1);

    const paymentLedger = this.sharedRedeemedTxStore?.getPaymentLedger();
    if (paymentLedger && refundAmount > 0) {
      const entryNote = `Prepaid credit refund reversal for ${acct.keyPrefix}`;
      paymentLedger.recordJournalEntry({
        txGroupId: `credit_refund_${acct.keyHash.slice(0, 12)}_${Date.now()}_${randomBytes(4).toString("hex")}`,
        note: entryNote,
        entries: [
          {
            account: "revenue:api_usage",
            direction: "DEBIT",
            amountMicroUsd: refundAmount,
            note: entryNote,
          },
          {
            account: "liability:prepaid_credits",
            direction: "CREDIT",
            amountMicroUsd: refundAmount,
            note: entryNote,
          },
        ],
      });
    }

    this.save();
  }

  getLiabilityReport(backingAssetMicroUsd?: number): CreditLiabilityReport {
    let totalTopupsPrincipalMicroUsd = 0;
    let totalPromoBonusMicroUsd = 0;
    let totalConsumedMicroUsd = 0;
    let outstandingLiabilityMicroUsd = 0;
    let activeLotCount = 0;
    let totalLotCount = 0;

    for (const [keyHash, acct] of this.accounts.entries()) {
      const lots = Array.isArray(acct.lots) ? acct.lots : hydrateAccountLots(acct, keyHash);
      for (const lot of lots) {
        totalTopupsPrincipalMicroUsd += lot.depositedMicroUsd;
        totalPromoBonusMicroUsd += lot.bonusMicroUsd;
        totalConsumedMicroUsd += lot.consumedMicroUsd;
        outstandingLiabilityMicroUsd += lot.remainingMicroUsd;
        totalLotCount += 1;
        if (lot.remainingMicroUsd > 0) {
          activeLotCount += 1;
        }
      }
    }

    const requiredReserveTargetKappa = REQUIRED_RESERVE_TARGET_KAPPA;
    const requiredReserveMicroUsd = Math.ceil((outstandingLiabilityMicroUsd * 11) / 10);
    const effectiveBackingAssetMicroUsd =
      typeof backingAssetMicroUsd === "number" && Number.isFinite(backingAssetMicroUsd)
        ? Math.max(0, Math.round(backingAssetMicroUsd))
        : totalTopupsPrincipalMicroUsd;
    const reserveRatioKappa =
      outstandingLiabilityMicroUsd === 0
        ? null
        : Number((effectiveBackingAssetMicroUsd / outstandingLiabilityMicroUsd).toFixed(4));
    const reserveHealthy =
      outstandingLiabilityMicroUsd === 0
        ? true
        : effectiveBackingAssetMicroUsd >= requiredReserveMicroUsd;

    return {
      totalTopupsPrincipalMicroUsd,
      totalPromoBonusMicroUsd,
      totalConsumedMicroUsd,
      outstandingLiabilityMicroUsd,
      requiredReserveTargetKappa,
      requiredReserveMicroUsd,
      backingAssetMicroUsd: effectiveBackingAssetMicroUsd,
      reserveRatioKappa,
      reserveHealthy,
      breakagePolicy: "ZERO_BREAKAGE_TARGET",
      activeLotCount,
      totalLotCount,
      accountCount: this.accounts.size,
    };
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


// Primary (env/config) + public Base RPC fallbacks. Verification stays
// fail-closed: a result is only trusted from a successful JSON-RPC response,
// and RPC_UNAVAILABLE is returned only after every endpoint fails.
export const BASE_RPC_FALLBACK_URLS = [
  "https://mainnet.base.org",
  "https://base.drpc.org",
  "https://base.meowrpc.com",
  "https://base-mainnet.public.blastapi.io",
  "https://base-rpc.publicnode.com",
] as const;

export function baseRpcUrls(primary?: string): string[] {
  const urls = [primary?.trim(), process.env.BASE_RPC_URL?.trim(), ...BASE_RPC_FALLBACK_URLS]
    .filter((u): u is string => Boolean(u));
  return [...new Set(urls)];
}

async function baseRpcCallOne<T>(
  fetchFn: typeof fetch,
  url: string,
  method: string,
  params: unknown[],
): Promise<{ ok: true; result: T | null } | { ok: false }> {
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
      return { ok: true, result: json.result ?? null };
    } catch { /* timeout/network: retry once */ }
  }
  return { ok: false };
}

/**
 * Multi-RPC quorum: a payment-relevant answer is only trusted when at
 * least two independent RPC endpoints agree on it. A single compromised
 * or lying RPC can therefore not fabricate a deposit receipt.
 * Fail-closed on disagreement or when fewer than two RPCs answer.
 */
async function baseRpcQuorum<T>(
  fetchFn: typeof fetch,
  urls: string[],
  method: string,
  params: unknown[],
  fingerprint: (result: T | null) => string,
): Promise<
  | { ok: true; result: T | null; agreements: number }
  | { ok: false; reason: "UNAVAILABLE" | "DISAGREEMENT" }
> {
  const answers = await Promise.all(
    urls.map(async (url) => ({ url, ...(await baseRpcCallOne<T>(fetchFn, url, method, params)) }))
  );
  const okAnswers = answers.filter(
    (a): a is { url: string; ok: true; result: T | null } => a.ok
  );
  if (okAnswers.length < 2) return { ok: false, reason: "UNAVAILABLE" };
  const groups = new Map<string, { result: T | null; count: number }>();
  for (const a of okAnswers) {
    const fp = fingerprint(a.result);
    const g = groups.get(fp) ?? { result: a.result, count: 0 };
    g.count += 1;
    groups.set(fp, g);
  }
  const best = [...groups.values()].sort((a, b) => b.count - a.count)[0];
  if (!best || best.count < 2) return { ok: false, reason: "DISAGREEMENT" };
  return { ok: true, result: best.result, agreements: best.count };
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

  const rpcUrls = baseRpcUrls(input.rpcUrl);
  const fetchFn = input.fetchImpl ?? fetch;
  type ReceiptShape = {
    status?: string;
    blockNumber?: string;
    logs?: Array<{ address?: string; topics?: string[]; data?: string }>;
  };
  const receiptCall = await baseRpcQuorum<ReceiptShape>(
    fetchFn, rpcUrls, "eth_getTransactionReceipt", [txHash],
    (r) =>
      r === null
        ? "null"
        : [
            r.status ?? "",
            r.blockNumber ?? "",
            ...(r.logs ?? []).map(
              (l) => `${String(l.address ?? "").toLowerCase()}|${(l.topics ?? []).join(",").toLowerCase()}|${String(l.data ?? "").toLowerCase()}`
            ),
          ].join(";")
  );
  if (!receiptCall.ok) {
    return receiptCall.reason === "DISAGREEMENT"
      ? { ok: false, code: "RPC_DISAGREEMENT", message: "Base RPC endpoints disagree on this transaction; retry shortly." }
      : { ok: false, code: "RPC_UNAVAILABLE", message: "Base RPC temporarily unavailable; retry shortly." };
  }
  const receipt = receiptCall.result;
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
    const blockCall = await baseRpcQuorum<{ timestamp?: string }>(
      fetchFn, rpcUrls, "eth_getBlockByNumber", [receipt.blockNumber, false],
      (r) => (r === null ? "null" : String(r.timestamp ?? ""))
    );
    if (!blockCall.ok || !blockCall.result) {
      return {
        ok: false,
        code: "BLOCK_TIMESTAMP_UNAVAILABLE",
        message: "Unable to verify deposit block age via Base RPC; retry shortly.",
      };
    }
    const blockJson = { result: blockCall.result };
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

  if (totalMicroUsd < MIN_TOPUP_MICRO_USD) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      message: `No Base USDC transfer >= $${MIN_TOPUP_USD.toFixed(2)} found to ${input.payTo} in this transaction.`,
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

export interface CreditAccountSummary {
  keyPrefix: string;
  balanceUsd: string;
  totalDepositedUsd: string;
  totalCalls: number;
  createdAt: string;
  lastUsedAt: string | null;
  usedPercent: number;
  triggeredAlertThresholds: number[];
  autoRecharge: false;
  alertThresholds: readonly [50, 80, 100];
  unusedCreditPolicy: string;
  spendSafety: SpendSafetyMetadata;
}

export function buildCreditAccountSummary(acct: ApiKeyAccount): CreditAccountSummary {
  const totalDeposited = Math.max(0, acct.totalDepositedMicroUsd);
  const balance = Math.max(0, acct.balanceMicroUsd);
  const rawUsedPercent =
    totalDeposited > 0 ? ((totalDeposited - balance) / totalDeposited) * 100 : 0;
  const usedPercent = Number(Math.min(100, Math.max(0, rawUsedPercent)).toFixed(2));
  const triggeredAlertThresholds = DEFAULT_SPEND_SAFETY_METADATA.alertThresholds.filter(
    (threshold) => usedPercent >= threshold
  );

  return {
    keyPrefix: acct.keyPrefix,
    balanceUsd: (acct.balanceMicroUsd / 1_000_000).toFixed(6),
    totalDepositedUsd: (acct.totalDepositedMicroUsd / 1_000_000).toFixed(6),
    totalCalls: acct.totalCalls,
    createdAt: acct.createdAt,
    lastUsedAt: acct.lastUsedAt,
    usedPercent,
    triggeredAlertThresholds,
    autoRecharge: DEFAULT_SPEND_SAFETY_METADATA.autoRecharge,
    alertThresholds: DEFAULT_SPEND_SAFETY_METADATA.alertThresholds,
    unusedCreditPolicy: DEFAULT_SPEND_SAFETY_METADATA.unusedCreditPolicy,
    spendSafety: DEFAULT_SPEND_SAFETY_METADATA,
  };
}

export interface CreditQuoteSummary {
  planId: string | null;
  depositUsdc: number;
  bonusPercent: number;
  totalCreditUsd: number;
  approxMicroCalls: number;
  minTopupUsd: number;
  autoRecharge: false;
  alertThresholds: readonly [50, 80, 100];
  unusedCreditPolicy: string;
  spendSafety: SpendSafetyMetadata;
}

export function buildCreditQuoteSummary(input: {
  amountUsd?: unknown;
  planId?: unknown;
  defaultAmountUsd?: number;
}): CreditQuoteSummary {
  const requestedPlan =
    typeof input.planId === "string"
      ? BASEGUARD_CREDIT_PLANS.find((p) => p.id === input.planId)
      : undefined;
  const fallbackAmount =
    typeof input.defaultAmountUsd === "number" && isValidTopupUsd(input.defaultAmountUsd)
      ? input.defaultAmountUsd
      : 25;
  const rawAmount =
    requestedPlan?.priceUsdc ??
    (typeof input.amountUsd === "number" && isValidTopupUsd(input.amountUsd)
      ? input.amountUsd
      : fallbackAmount);
  const depositedMicroUsd = Math.round(rawAmount * 1_000_000);
  const { creditedMicroUsd, bonusPercent } = computeCreditBonusMicroUsd(depositedMicroUsd);

  return {
    planId: requestedPlan?.id ?? null,
    depositUsdc: Number(rawAmount.toFixed(2)),
    bonusPercent,
    totalCreditUsd: Number((creditedMicroUsd / 1_000_000).toFixed(2)),
    approxMicroCalls: Math.floor(creditedMicroUsd / 2_000),
    minTopupUsd: MIN_TOPUP_USD,
    autoRecharge: DEFAULT_SPEND_SAFETY_METADATA.autoRecharge,
    alertThresholds: DEFAULT_SPEND_SAFETY_METADATA.alertThresholds,
    unusedCreditPolicy: DEFAULT_SPEND_SAFETY_METADATA.unusedCreditPolicy,
    spendSafety: DEFAULT_SPEND_SAFETY_METADATA,
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders the credit tier cards HTML fragment (including the $1.00 Micro Starter
 * "x402 $1 Cap Friendly" tier and $10/$25/$50 bonus tiers) plus spend-safety
 * policy metadata for embedding in `/credits`.
 */
export function renderCreditTierCardsHtml(
  plans: readonly CreditPlan[] = BASEGUARD_CREDIT_PLANS
): string {
  const cards = plans
    .map((plan) => {
      const badgeHtml = plan.badge
        ? `<span class="bg-tier-badge" style="display:inline-block;margin-bottom:8px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.03em;background:rgba(16,185,129,0.16);color:#34d399;border:1px solid rgba(16,185,129,0.4);">${escapeHtml(plan.badge)}</span>`
        : plan.bonusPercent > 0
          ? `<span class="bg-tier-badge" style="display:inline-block;margin-bottom:8px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.03em;background:rgba(59,130,246,0.16);color:#60a5fa;border:1px solid rgba(59,130,246,0.4);">+${plan.bonusPercent}% Bonus</span>`
          : "";
      return [
        `<div class="bg-credit-tier-card" data-plan-id="${escapeHtml(plan.id)}" style="background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:18px;display:flex;flex-direction:column;gap:6px;">`,
        badgeHtml,
        `  <div style="font-size:15px;font-weight:700;color:#f8fafc;">${escapeHtml(plan.name)}</div>`,
        `  <div style="font-size:26px;font-weight:800;color:#ffffff;">$${plan.priceUsdc.toFixed(plan.priceUsdc < 10 ? 2 : 0)} <span style="font-size:13px;font-weight:500;color:#94a3b8;">USDC</span></div>`,
        `  <div style="font-size:13px;color:#cbd5e1;">Receives <strong>$${plan.creditUsd.toFixed(2)}</strong> API credits</div>`,
        `  <div style="font-size:12px;color:#94a3b8;">~${plan.approxMicroCalls.toLocaleString("en-US")} micro-calls ($0.002 each)</div>`,
        `</div>`,
      ]
        .filter(Boolean)
        .join("\n");
    })
    .join("\n");

  const safety = DEFAULT_SPEND_SAFETY_METADATA;
  return [
    `<section id="credit-tiers" aria-label="BaseGuard Prepaid Credit Tiers">`,
    `  <div class="bg-credit-tier-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;">`,
    cards,
    `  </div>`,
    `  <div class="bg-spend-safety-note" style="margin-top:14px;padding:12px 16px;border-radius:10px;background:rgba(15,23,42,0.85);border:1px solid #1e293b;font-size:12px;color:#cbd5e1;line-height:1.55;">`,
    `    <strong>Spend-Safety Defaults:</strong> <code>autoRecharge: ${String(safety.autoRecharge)}</code> (never auto-billed) &middot; Alert thresholds at <code>${safety.alertThresholds.join("%, ")}%</code> used &middot; ${escapeHtml(safety.unusedCreditPolicy)}`,
    `  </div>`,
    `</section>`,
  ].join("\n");
}

/**
 * Renders the copy-paste "Agent Allowlist & Policy Snippets" HTML section for
 * `/credits` (AgentKit URL allowlist, `@x402/fetch` `maxValue` policy, and
 * Claude/Cursor MCP config).
 */
export function renderAgentAllowlistSnippetsHtml(
  baseUrl: string = DEFAULT_BASE_URL,
  payTo: string = DEFAULT_PAY_TO
): string {
  const snippets = getAgentAllowlistSnippets(baseUrl, payTo);
  const blocks = snippets.all
    .map(
      (s) => [
        `<div class="bg-policy-snippet" data-snippet-id="${escapeHtml(s.id)}" style="background:#0b1220;border:1px solid #1e293b;border-radius:12px;padding:16px;margin-top:14px;">`,
        `  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:6px;">`,
        `    <strong style="font-size:14px;color:#f8fafc;">${escapeHtml(s.title)}</strong>`,
        `    <span style="font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:#94a3b8;">${escapeHtml(s.language)}</span>`,
        `  </div>`,
        `  <p style="margin:0 0 10px 0;font-size:12px;color:#94a3b8;">${escapeHtml(s.description)}</p>`,
        `  <pre style="margin:0;padding:12px;border-radius:8px;background:#020617;border:1px solid #1e293b;overflow-x:auto;font-size:12px;line-height:1.5;color:#e2e8f0;"><code>${escapeHtml(s.code)}</code></pre>`,
        `</div>`,
      ].join("\n")
    )
    .join("\n");

  return [
    `<section id="agent-allowlist-snippets" aria-label="Agent Allowlist and Policy Snippets" style="margin-top:28px;">`,
    `  <h2 style="margin:0 0 6px 0;font-size:20px;color:#f8fafc;">Agent Allowlist &amp; Policy Snippets</h2>`,
    `  <p style="margin:0 0 12px 0;font-size:13px;color:#94a3b8;">Copy-paste guardrails for autonomous agents calling <code>${escapeHtml(snippets.baseUrl)}</code> and paying verified recipient <code>${escapeHtml(snippets.payTo)}</code> on Base Mainnet (<code>${escapeHtml(snippets.network)}</code>).</p>`,
    blocks,
    `</section>`,
  ].join("\n");
}
