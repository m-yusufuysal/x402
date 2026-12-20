import { mkdirSync, renameSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  PaymentLedger,
  type ReportDeliveryRecord,
  inferPaymentRail,
  toCanonicalPaymentIdentity,
  type LedgerEntryInput,
  type PaymentPurpose,
  type PaymentRail,
  type ReconciliationStage,
} from "./payment-ledger.js";

/**
 * Resolves a unified persistent data directory for stateful BaseGuard stores
 * (PrepaidCreditStore, BuyerRetentionStore, TelegramStateStore, CashbackLedger).
 *
 * Precedence:
 *  1) process.env.RAILWAY_VOLUME_MOUNT_PATH (Railway persistent volume)
 *  2) process.env.BASEGUARD_DATA_DIR (explicit custom persistent directory)
 *  3) optional fallbackDir (e.g. test temp dir derived from metricsLogPath)
 *  4) path.join(process.cwd(), "data")
 *
 * Avoids ephemeral `/tmp` whenever a persistent directory is available.
 */
export function resolvePersistentDataDir(fallbackDir?: string): string {
  const dir =
    process.env.RAILWAY_VOLUME_MOUNT_PATH?.trim() ||
    process.env.BASEGUARD_DATA_DIR?.trim() ||
    fallbackDir?.trim() ||
    join(process.cwd(), "data");
  try {
    mkdirSync(dir, { recursive: true });
  } catch {
    // Non-fatal in read-only containers
  }
  return dir;
}

export function resolvePersistentFilePath(
  envOverride: string | undefined,
  filename: string,
  fallbackDir?: string
): string {
  const override = envOverride?.trim();
  const target = override || join(resolvePersistentDataDir(fallbackDir), filename);
  try {
    mkdirSync(dirname(target), { recursive: true });
  } catch {
    // Non-fatal in read-only containers
  }
  return target;
}

export function backupCorruptJsonFile(
  filePath: string,
  storeName: string,
  err: unknown,
  options?: { critical?: boolean }
): string | null {
  const critical = options?.critical ?? true;
  const backupPath = `${filePath}.corrupt.${Date.now()}`;
  try {
    renameSync(filePath, backupPath);
  } catch {
    // Best-effort backup if filesystem is read-only
  }
  console.error(
    `[CRITICAL][${storeName}] Persisted JSON at ${filePath} is corrupt and could not be parsed. Backed up to ${backupPath}.`,
    err
  );
  const isTestEnv =
    process.env.NODE_ENV === "test" ||
    Boolean(process.env.VITEST) ||
    Boolean(process.env.JEST_WORKER_ID);
  if (critical && !isTestEnv) {
    throw new Error(
      `[${storeName}] Refusing to silently reset corrupt persisted ledger at ${filePath} (backed up to ${backupPath})`
    );
  }
  return backupPath;
}

export type RedeemedTxPurpose = "credits" | "telegram-pro" | "report" | "wall" | "wall-tip" | "spotlight";

export interface RedeemedTxRecord {
  txHash: string;
  purpose: RedeemedTxPurpose;
  redeemedAt: string;
  beneficiary: string;
}

export interface MarkRedeemedLedgerOptions {
  rail?: PaymentRail;
  amountMicroUsd?: number;
  entries?: LedgerEntryInput[];
  reconciliationStage?: ReconciliationStage;
  metadata?: Record<string, unknown>;
}

/**
 * Single shared cross-product redeemed-tx ledger & atomic in-flight claim lock,
 * backed by the transactional double-entry SQLite `PaymentLedger`.
 * Prevents a Base USDC deposit txHash or Telegram Stars charge from being
 * double-redeemed across Prepaid API Credits (`/api/v1/credits/topup`) and
 * Telegram Pro (`/verify <txHash>` / Stars), and eliminates concurrent
 * Promise.all double-spend races before Base RPC returns.
 */
export class SharedRedeemedTxStore {
  private readonly ledger: PaymentLedger;
  private readonly ownsLedger: boolean;

  constructor(persistPathOrLedger?: string | PaymentLedger) {
    if (persistPathOrLedger instanceof PaymentLedger) {
      this.ledger = persistPathOrLedger;
      this.ownsLedger = false;
      return;
    }

    const persistPath = persistPathOrLedger?.trim() || null;
    if (!persistPath) {
      this.ledger = new PaymentLedger(":memory:");
      this.ownsLedger = true;
      return;
    }

    const isSqlitePath =
      persistPath.toLowerCase().endsWith(".sqlite") ||
      persistPath.toLowerCase().endsWith(".db");
    const dbPath = isSqlitePath
      ? persistPath
      : join(dirname(persistPath), "baseguard-payment-ledger.sqlite");

    this.ledger = new PaymentLedger(dbPath);
    this.ownsLedger = true;

    if (!isSqlitePath) {
      this.ledger.migrateLegacyRedeemedJson(persistPath, (filePath, err) => {
        backupCorruptJsonFile(filePath, "SharedRedeemedTxStore", err);
      });
    }
  }

  getPaymentLedger(): PaymentLedger {
    return this.ledger;
  }

  close(): void {
    if (this.ownsLedger) {
      this.ledger.close();
    }
  }

  private normalizeRaw(txHash: string): string {
    return txHash.trim().toLowerCase();
  }

  private toIdentity(txHash: string, rail?: PaymentRail): string {
    return toCanonicalPaymentIdentity(txHash, rail);
  }

  isRedeemed(txHash: string, rail?: PaymentRail): boolean {
    const claim = this.ledger.getClaim(this.toIdentity(txHash, rail));
    return claim !== null && claim.status !== "claimed";
  }

  getRecord(txHash: string, rail?: PaymentRail): RedeemedTxRecord | null {
    const claim = this.ledger.getClaim(this.toIdentity(txHash, rail));
    if (!claim || claim.status === "claimed") return null;
    return {
      txHash: this.normalizeRaw(txHash),
      purpose:
        claim.purpose === "telegram-pro"
          ? "telegram-pro"
          : claim.purpose === "report"
            ? "report"
            : claim.purpose === "wall"
              ? "wall"
              : claim.purpose === "wall-tip"
                ? "wall-tip"
                : claim.purpose === "spotlight"
                  ? "spotlight"
                  : "credits",
      redeemedAt: claim.updatedAt || claim.createdAt,
      beneficiary: claim.beneficiary,
    };
  }

  tryAcquireTxLock(
    txHash: string,
    opts?: {
      rail?: PaymentRail;
      purpose?: PaymentPurpose;
      beneficiary?: string;
      amountMicroUsd?: number;
      idempotencyKey?: string;
    }
  ): { ok: true } | { ok: false; reason: "ALREADY_REDEEMED" | "IN_PROGRESS" } {
    const rail = opts?.rail ?? inferPaymentRail(txHash);
    const identity = this.toIdentity(txHash, rail);
    const result = this.ledger.claimPayment({
      paymentIdentity: identity,
      rail,
      purpose: opts?.purpose ?? "credits",
      beneficiary: opts?.beneficiary ?? "pending",
      amountMicroUsd: opts?.amountMicroUsd ?? 0,
      idempotencyKey: opts?.idempotencyKey,
    });
    if (!result.ok) {
      return { ok: false, reason: result.reason };
    }
    return { ok: true };
  }

  releaseTxLock(txHash: string, rail?: PaymentRail): void {
    this.ledger.abortClaim(this.toIdentity(txHash, rail));
  }

  seedLegacyRedeemed(
    txHash: string,
    purpose: RedeemedTxPurpose,
    beneficiary = "legacy",
    rail?: PaymentRail
  ): boolean {
    const effectiveRail = rail ?? inferPaymentRail(txHash);
    const identity = this.toIdentity(txHash, effectiveRail);
    return this.ledger.seedLegacyClaim({
      paymentIdentity: identity,
      rail: effectiveRail,
      purpose,
      beneficiary,
      amountMicroUsd: 0,
    });
  }

  getStoredReport(txHash: string, rail?: PaymentRail): ReportDeliveryRecord | null {
    return this.ledger.getReportDelivery(this.toIdentity(txHash, rail));
  }

  storeReport(
    txHash: string,
    record: Omit<ReportDeliveryRecord, "paymentIdentity" | "txHash">,
    rail?: PaymentRail
  ): ReportDeliveryRecord {
    return this.ledger.saveReportDelivery({
      ...record,
      paymentIdentity: this.toIdentity(txHash, rail),
      txHash: txHash.trim().toLowerCase(),
    });
  }

  markRedeemed(
    txHash: string,
    purpose: RedeemedTxPurpose,
    beneficiary: string,
    options?: MarkRedeemedLedgerOptions
  ): boolean {
    const rail = options?.rail ?? inferPaymentRail(txHash);
    const identity = this.toIdentity(txHash, rail);
    const amountMicroUsd = Math.max(0, Math.round(options?.amountMicroUsd ?? 0));

    const existing = this.ledger.getClaim(identity);
    if (existing) {
      if (existing.status !== "claimed") {
        return false;
      }
    } else {
      const claim = this.ledger.claimPayment({
        paymentIdentity: identity,
        rail,
        purpose,
        beneficiary,
        amountMicroUsd,
        metadata: options?.metadata,
      });
      if (!claim.ok) {
        return false;
      }
    }

    const assetAccount =
      rail === "telegram_stars"
        ? "asset:telegram_stars"
        : rail === "solana_usdc"
          ? "asset:solana_usdc"
          : rail === "card_mor"
            ? "asset:card_mor"
            : "asset:base_usdc";
    const creditAccount =
      purpose === "telegram-pro"
        ? "revenue:telegram_pro"
        : purpose === "report"
          ? "revenue:report"
          : purpose === "wall"
            ? "revenue:agent_wall"
            : purpose === "wall-tip"
              ? "revenue:agent_wall_tips"
              : purpose === "spotlight"
                ? "revenue:spotlight"
                : "liability:prepaid_credits";

    const entries: LedgerEntryInput[] =
      options?.entries && options.entries.length >= 2
        ? options.entries
        : [
            {
              account: assetAccount,
              direction: "DEBIT",
              amountMicroUsd,
              note: `${purpose} settlement (${identity})`,
            },
            {
              account: creditAccount,
              direction: "CREDIT",
              amountMicroUsd,
              note: `${purpose} beneficiary (${beneficiary})`,
            },
          ];

    this.ledger.finalizePayment({
      paymentIdentity: identity,
      amountMicroUsd,
      reconciliationStage: options?.reconciliationStage ?? "authorized",
      entries,
      beneficiary,
      purpose,
      metadata: options?.metadata,
    });
    return true;
  }
}
