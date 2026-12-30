/**
 * Ephemeral-container state persistence via Cloudflare KV sync Worker.
 *
 * On platforms without a persistent disk (e.g. Render Free), container restarts
 * wipe `/data` (agent-wall.json, spotlight.json, baseguard-payment-ledger.sqlite,
 * canary-watches.json, webhooks.json, visitor-analytics-rollup.json).
 *
 * When BASEGUARD_STATE_SYNC_URL and BASEGUARD_STATE_SYNC_TOKEN are configured:
 *  - `pullRemoteState(dataDir)` runs BEFORE `createApp()` opens stores so paid
 *    Agent Wall tiles, prepaid credits, and redeemed txHashes survive restarts.
 *  - `startStateSyncLoop(dataDir)` periodically uploads only files whose SHA-256
 *    changed (conserving Cloudflare KV free write quota) and exposes `flush()`
 *    for graceful SIGTERM/SIGINT shutdown.
 *
 * When env vars are unset (local dev / tests), all functions are safe no-ops.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const SYNCED_STATE_FILES = [
  "agent-wall.json",
  // Public score ledger: without this every deploy/restart wiped the
  // hash-chained record back to 0 entries (found 2026-12-30).
  "baseguard-score-ledger.json",
  // Compact analytics rollup (NOT the raw visitor-analytics.jsonl, which is
  // too large for KV): without this every deploy/restart reset traffic7d.
  "visitor-analytics-rollup.json",
  "spotlight.json",
  "baseguard-payment-ledger.sqlite",
  "canary-watches.json",
  "webhooks.json",
] as const;

export interface StateSyncConfig {
  url: string;
  token: string;
  intervalMs: number;
}

export function loadStateSyncConfig(env: NodeJS.ProcessEnv = process.env): StateSyncConfig | null {
  const url = (env.BASEGUARD_STATE_SYNC_URL ?? "").trim().replace(/\/+$/, "");
  const token = (env.BASEGUARD_STATE_SYNC_TOKEN ?? "").trim();
  if (!url || !token) return null;
  const rawInterval = Number(env.BASEGUARD_STATE_SYNC_INTERVAL_MS);
  const intervalMs =
    Number.isFinite(rawInterval) && rawInterval >= 10_000 ? Math.floor(rawInterval) : 60_000;
  return { url, token, intervalMs };
}

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Pull persisted state files from Cloudflare KV into `dataDir` before stores open.
 * Fail-open: network/auth errors are logged and never block server boot.
 */
export async function pullRemoteState(
  dataDir: string,
  env: NodeJS.ProcessEnv = process.env
): Promise<{ restored: string[]; hashes: Map<string, string> }> {
  const hashes = new Map<string, string>();
  const restored: string[] = [];
  const cfg = loadStateSyncConfig(env);
  if (!cfg) return { restored, hashes };

  try {
    mkdirSync(dataDir, { recursive: true });
  } catch {
    // ignore
  }

  for (const key of SYNCED_STATE_FILES) {
    const dest = join(dataDir, key);
    try {
      const res = await fetch(`${cfg.url}/state/${encodeURIComponent(key)}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${cfg.token}` },
        signal: AbortSignal.timeout(8_000),
      });
      if (res.status === 404) continue;
      if (!res.ok) {
        console.warn(`[state-sync] pull ${key} returned HTTP ${res.status}`);
        continue;
      }
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length === 0) continue;
      const tmp = `${dest}.sync.tmp`;
      writeFileSync(tmp, buf);
      if (key.endsWith(".sqlite")) {
        for (const suffix of ["-wal", "-shm"]) {
          try {
            if (existsSync(dest + suffix)) unlinkSync(dest + suffix);
          } catch {
            // ignore
          }
        }
      }
      renameSync(tmp, dest);
      hashes.set(key, sha256Hex(buf));
      restored.push(key);
    } catch (err) {
      console.warn(`[state-sync] pull ${key} failed:`, err instanceof Error ? err.message : String(err));
    }
  }

  if (restored.length > 0) {
    console.log(`[state-sync] Restored ${restored.length} file(s) from Cloudflare KV: ${restored.join(", ")}`);
  }
  return { restored, hashes };
}

export interface StateSyncController {
  flush: () => Promise<void>;
  stop: () => void;
}

/**
 * Periodically push modified state files to Cloudflare KV.
 * Only uploads a file when its SHA-256 differs from the last synced hash.
 */
export function startStateSyncLoop(
  dataDir: string,
  initialHashes: Map<string, string>,
  env: NodeJS.ProcessEnv = process.env
): StateSyncController {
  const cfg = loadStateSyncConfig(env);
  if (!cfg) {
    return { flush: async () => undefined, stop: () => undefined };
  }

  const lastHashes = new Map(initialHashes);
  let inFlight = false;

  const flush = async (): Promise<void> => {
    if (inFlight) return;
    inFlight = true;
    try {
      for (const key of SYNCED_STATE_FILES) {
        const filePath = join(dataDir, key);
        if (!existsSync(filePath)) continue;
        let buf: Buffer;
        try {
          buf = readFileSync(filePath);
        } catch {
          continue;
        }
        if (buf.length === 0) continue;
        const hash = sha256Hex(buf);
        if (lastHashes.get(key) === hash) continue;

        try {
          const res = await fetch(`${cfg.url}/state/${encodeURIComponent(key)}`, {
            method: "PUT",
            headers: {
              Authorization: `Bearer ${cfg.token}`,
              "Content-Type": "application/octet-stream",
            },
            body: new Uint8Array(buf),
            signal: AbortSignal.timeout(10_000),
          });
          if (res.ok) {
            lastHashes.set(key, hash);
          } else {
            console.warn(`[state-sync] push ${key} returned HTTP ${res.status}`);
          }
        } catch (err) {
          console.warn(`[state-sync] push ${key} failed:`, err instanceof Error ? err.message : String(err));
        }
      }
    } finally {
      inFlight = false;
    }
  };

  // Run an initial push shortly after boot so freshly seeded files are backed up.
  const initialTimer = setTimeout(() => {
    void flush();
  }, 5_000);
  initialTimer.unref();

  const timer = setInterval(() => {
    void flush();
  }, cfg.intervalMs);
  timer.unref();

  return {
    flush,
    stop: () => {
      clearTimeout(initialTimer);
      clearInterval(timer);
    },
  };
}
