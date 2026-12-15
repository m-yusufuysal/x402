import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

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

export type RedeemedTxPurpose = "credits" | "telegram-pro";

export interface RedeemedTxRecord {
  txHash: string;
  purpose: RedeemedTxPurpose;
  redeemedAt: string;
  beneficiary: string;
}

interface PersistedRedeemedTxState {
  records: Record<string, RedeemedTxRecord>;
}

/**
 * Single shared cross-product redeemed-tx ledger & atomic in-flight claim lock.
 * Prevents a Base USDC deposit txHash from being double-redeemed across
 * Prepaid API Credits (`/api/v1/credits/topup`) and Telegram Pro (`/verify <txHash>`),
 * and eliminates concurrent Promise.all double-spend races before Base RPC returns.
 */
export class SharedRedeemedTxStore {
  private readonly records = new Map<string, RedeemedTxRecord>();
  private readonly inFlight = new Set<string>();
  private readonly persistPath: string | null;

  constructor(persistPath?: string) {
    this.persistPath = persistPath?.trim() || null;
    this.load();
  }

  private normalize(txHash: string): string {
    return txHash.trim().toLowerCase();
  }

  private load(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    try {
      const raw = readFileSync(this.persistPath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedRedeemedTxState>;
      if (parsed.records && typeof parsed.records === "object") {
        for (const [k, v] of Object.entries(parsed.records)) {
          if (v && typeof v.purpose === "string" && typeof v.redeemedAt === "string") {
            const norm = this.normalize(k);
            this.records.set(norm, {
              txHash: norm,
              purpose: v.purpose === "telegram-pro" ? "telegram-pro" : "credits",
              redeemedAt: v.redeemedAt,
              beneficiary: String(v.beneficiary ?? ""),
            });
          }
        }
      }
    } catch {
      // Ignore corrupt/empty state on cold boot
    }
  }

  private save(): void {
    if (!this.persistPath) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const state: PersistedRedeemedTxState = {
        records: Object.fromEntries(this.records.entries()),
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in read-only/ephemeral containers
    }
  }

  isRedeemed(txHash: string): boolean {
    return this.records.has(this.normalize(txHash));
  }

  getRecord(txHash: string): RedeemedTxRecord | null {
    return this.records.get(this.normalize(txHash)) ?? null;
  }

  tryAcquireTxLock(
    txHash: string
  ): { ok: true } | { ok: false; reason: "ALREADY_REDEEMED" | "IN_PROGRESS" } {
    const norm = this.normalize(txHash);
    if (this.records.has(norm)) {
      return { ok: false, reason: "ALREADY_REDEEMED" };
    }
    if (this.inFlight.has(norm)) {
      return { ok: false, reason: "IN_PROGRESS" };
    }
    this.inFlight.add(norm);
    return { ok: true };
  }

  releaseTxLock(txHash: string): void {
    this.inFlight.delete(this.normalize(txHash));
  }

  markRedeemed(txHash: string, purpose: RedeemedTxPurpose, beneficiary: string): boolean {
    const norm = this.normalize(txHash);
    if (this.records.has(norm)) {
      this.inFlight.delete(norm);
      return false;
    }
    this.records.set(norm, {
      txHash: norm,
      purpose,
      redeemedAt: new Date().toISOString(),
      beneficiary,
    });
    this.inFlight.delete(norm);
    this.save();
    return true;
  }
}
