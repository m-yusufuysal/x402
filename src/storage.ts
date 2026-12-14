import { mkdirSync } from "node:fs";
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
