/**
 * Keyless Free Tier (Starter Evaluation Gate)
 *
 * Allows AI agents and developers to immediately evaluate BaseGuard on a strict
 * allowlist of 5 low-cost, high-hook endpoints without an API key or wallet,
 * under tight per-IP daily + burst quotas and an instant env kill-switch.
 *
 * Expensive / high-value endpoints (LLM, deep audits, bundles, signed certs,
 * arbitrage/liquidation scanners, etc.) NEVER enter the keyless tier.
 */

export const KEYLESS_ALLOWLIST_PATHS = [
  "/api/v1/live-token-price",
  "/api/v1/token-risk-audit",
  "/api/v1/solana-token-audit",
  "/api/v1/url-phishing-check",
  "/api/v1/quick-vet",
] as const;

export type KeylessAllowlistedPath = (typeof KEYLESS_ALLOWLIST_PATHS)[number];

export const KEYLESS_ALLOWLIST_SET: ReadonlySet<string> = new Set<string>(KEYLESS_ALLOWLIST_PATHS);

export const KEYLESS_ALLOWLIST_SLUGS = [
  "live-token-price",
  "token-risk-audit",
  "solana-token-audit",
  "url-phishing-check",
  "quick-vet",
] as const;

export interface KeylessConfig {
  /** Kill-switch: set KEYLESS_ENABLED=false to disable immediately. Default: true */
  enabled: boolean;
  /** Max keyless requests per 24h UTC window per client IP. Default: 10 */
  dailyLimit: number;
  /** Max keyless requests per 60s sliding window per client IP. Default: 2 */
  burstPerMin: number;
  /** Hard upper bound on tracked IP entries in memory. Default: 50_000 */
  maxTrackedIps: number;
}

export type KeylessQuotaReason =
  | "ok"
  | "disabled"
  | "not_allowlisted"
  | "daily_limit_exceeded"
  | "burst_limit_exceeded";

export interface KeylessQuotaResult {
  allowed: boolean;
  reason: KeylessQuotaReason;
  remaining: number;
  limit: number;
  resetAt: string;
  retryAfterSec: number;
}

export interface KeylessResponseMetadata {
  tier: "keyless_free";
  remaining: number;
  limit: number;
  resetAt: string;
  signedReceipts: "paid_only";
  upgrade: string;
}

interface KeylessIpState {
  dayKey: string;
  dailyCount: number;
  burstTimestamps: number[];
  lastSeenMs: number;
}

const BURST_WINDOW_MS = 60_000;
const DEFAULT_DAILY_LIMIT = 10;
const DEFAULT_BURST_PER_MIN = 2;
const DEFAULT_MAX_TRACKED_IPS = 50_000;

function parsePositiveInt(raw: string | undefined, fallback: number, max = 100_000): number {
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, max);
}

export function loadKeylessConfig(env: NodeJS.ProcessEnv = process.env): KeylessConfig {
  const rawEnabled = env.KEYLESS_ENABLED?.trim().toLowerCase();
  const enabled = rawEnabled !== "false" && rawEnabled !== "0" && rawEnabled !== "off";
  return {
    enabled,
    dailyLimit: parsePositiveInt(env.KEYLESS_DAILY_LIMIT, DEFAULT_DAILY_LIMIT, 10_000),
    burstPerMin: parsePositiveInt(env.KEYLESS_BURST_PER_MIN, DEFAULT_BURST_PER_MIN, 1_000),
    maxTrackedIps: parsePositiveInt(env.KEYLESS_MAX_TRACKED_IPS, DEFAULT_MAX_TRACKED_IPS, 500_000),
  };
}

export function normalizeEndpointPath(path: string): string {
  return path.replace(/\/+$/, "").toLowerCase() || "/";
}

export function isKeylessAllowlisted(path: string): boolean {
  return KEYLESS_ALLOWLIST_SET.has(normalizeEndpointPath(path));
}

function getUtcDayWindow(nowMs: number): { dayKey: string; resetAtMs: number; resetAt: string } {
  const d = new Date(nowMs);
  const year = d.getUTCFullYear();
  const month = d.getUTCMonth();
  const day = d.getUTCDate();
  const dayKey = d.toISOString().slice(0, 10);
  const resetAtMs = Date.UTC(year, month, day + 1, 0, 0, 0, 0);
  return {
    dayKey,
    resetAtMs,
    resetAt: new Date(resetAtMs).toISOString(),
  };
}

function normalizeIp(ip: string): string {
  const trimmed = (ip || "").trim().toLowerCase();
  if (!trimmed) return "unknown";
  // Normalize IPv4-mapped IPv6 addresses (::ffff:127.0.0.1 -> 127.0.0.1)
  return trimmed.startsWith("::ffff:") ? trimmed.slice(7) : trimmed;
}

export class KeylessQuotaStore {
  readonly config: KeylessConfig;
  private readonly entries = new Map<string, KeylessIpState>();

  constructor(config?: Partial<KeylessConfig>) {
    const base = loadKeylessConfig();
    this.config = {
      enabled: config?.enabled ?? base.enabled,
      dailyLimit: config?.dailyLimit ?? base.dailyLimit,
      burstPerMin: config?.burstPerMin ?? base.burstPerMin,
      maxTrackedIps: Math.max(1, config?.maxTrackedIps ?? base.maxTrackedIps),
    };
  }

  get size(): number {
    return this.entries.size;
  }

  hasIp(ip: string): boolean {
    return this.entries.has(normalizeIp(ip));
  }

  consume(ip: string, endpointPath: string, nowMs = Date.now()): KeylessQuotaResult {
    const { dayKey, resetAtMs, resetAt } = getUtcDayWindow(nowMs);

    if (!this.config.enabled) {
      return {
        allowed: false,
        reason: "disabled",
        remaining: 0,
        limit: this.config.dailyLimit,
        resetAt,
        retryAfterSec: 0,
      };
    }

    if (!isKeylessAllowlisted(endpointPath)) {
      return {
        allowed: false,
        reason: "not_allowlisted",
        remaining: 0,
        limit: this.config.dailyLimit,
        resetAt,
        retryAfterSec: 0,
      };
    }

    const key = normalizeIp(ip);
    const existing = this.entries.get(key);
    let state: KeylessIpState;

    if (existing) {
      if (existing.dayKey !== dayKey) {
        existing.dayKey = dayKey;
        existing.dailyCount = 0;
      }
      existing.burstTimestamps = existing.burstTimestamps.filter((ts) => nowMs - ts < BURST_WINDOW_MS);
      state = existing;
    } else {
      state = {
        dayKey,
        dailyCount: 0,
        burstTimestamps: [],
        lastSeenMs: nowMs,
      };
    }

    // 1. Check daily UTC quota first
    if (state.dailyCount >= this.config.dailyLimit) {
      state.lastSeenMs = nowMs;
      // Refresh LRU position so active exhausted IPs are not prematurely evicted
      this.touch(key, state);
      return {
        allowed: false,
        reason: "daily_limit_exceeded",
        remaining: 0,
        limit: this.config.dailyLimit,
        resetAt,
        retryAfterSec: Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000)),
      };
    }

    // 2. Check 60s burst limit
    if (state.burstTimestamps.length >= this.config.burstPerMin) {
      const oldestInWindow = state.burstTimestamps[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldestInWindow + BURST_WINDOW_MS - nowMs) / 1000));
      state.lastSeenMs = nowMs;
      this.touch(key, state);
      return {
        allowed: false,
        reason: "burst_limit_exceeded",
        remaining: Math.max(0, this.config.dailyLimit - state.dailyCount),
        limit: this.config.dailyLimit,
        resetAt,
        retryAfterSec,
      };
    }

    // 3. Enforce bounded capacity before inserting a brand-new IP (never .clear() everything)
    if (!existing && this.entries.size >= this.config.maxTrackedIps) {
      this.pruneAndEvict(dayKey, nowMs);
    }

    // 4. Consume 1 request
    state.dailyCount += 1;
    state.burstTimestamps.push(nowMs);
    state.lastSeenMs = nowMs;
    this.touch(key, state);

    return {
      allowed: true,
      reason: "ok",
      remaining: Math.max(0, this.config.dailyLimit - state.dailyCount),
      limit: this.config.dailyLimit,
      resetAt,
      retryAfterSec: 0,
    };
  }

  private touch(key: string, state: KeylessIpState): void {
    // Re-insert so Map iteration order tracks recency (oldest-seen at front)
    this.entries.delete(key);
    this.entries.set(key, state);
  }

  private pruneAndEvict(currentDayKey: string, nowMs: number): void {
    // Pass 1: Remove expired entries (from prior UTC days with no active burst timestamps)
    for (const [k, entry] of this.entries) {
      const hasRecentBurst = entry.burstTimestamps.some((ts) => nowMs - ts < BURST_WINDOW_MS);
      if (entry.dayKey !== currentDayKey && !hasRecentBurst) {
        this.entries.delete(k);
      }
      if (this.entries.size < this.config.maxTrackedIps) {
        return;
      }
    }

    // Pass 2: If still at capacity, evict only the oldest-seen entries to make room for 1 new key
    while (this.entries.size >= this.config.maxTrackedIps) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
  }
}

const defaultStore = new KeylessQuotaStore();

export function consumeKeylessQuota(
  ip: string,
  endpointPath: string,
  store: KeylessQuotaStore = defaultStore,
  nowMs = Date.now()
): KeylessQuotaResult {
  return store.consume(ip, endpointPath, nowMs);
}

export function buildKeylessMetadata(
  quota: Pick<KeylessQuotaResult, "remaining" | "limit" | "resetAt">,
  publicBaseUrl: string
): KeylessResponseMetadata {
  const base = publicBaseUrl.replace(/\/+$/, "");
  return {
    tier: "keyless_free",
    remaining: quota.remaining,
    limit: quota.limit,
    resetAt: quota.resetAt,
    signedReceipts: "paid_only",
    upgrade: `Fund a prepaid API key from $1 (or pay per call via x402 USDC) at ${base} for all 68 endpoints, Ed25519 signed receipts, pre-sign enforcer, and <100ms latency.`,
  };
}

/**
 * Strips paid cryptographic signature proofs from keyless responses and attaches
 * the standardized `_keyless` metadata block so agents know their remaining quota
 * and why upgrading unlocks Ed25519 signed receipts & all 68 endpoints.
 */
export function formatKeylessJsonBody(
  body: unknown,
  quota: Pick<KeylessQuotaResult, "remaining" | "limit" | "resetAt">,
  publicBaseUrl: string
): unknown {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return body;
  }
  const clone: Record<string, unknown> = { ...(body as Record<string, unknown>) };
  delete clone.ed25519Attestation;
  delete clone.signedReceipt;
  delete clone.enforcement;

  if (clone.billing && typeof clone.billing === "object" && !Array.isArray(clone.billing)) {
    clone.billing = {
      ...(clone.billing as Record<string, unknown>),
      paymentRail: "keyless_free",
      costUsd: "$0.000",
    };
  }

  clone._keyless = buildKeylessMetadata(quota, publicBaseUrl);
  return clone;
}

export function buildKeylessExhaustedPayload(
  quota: Pick<KeylessQuotaResult, "remaining" | "limit" | "resetAt" | "retryAfterSec">,
  publicBaseUrl: string
): {
  keylessQuota: {
    tier: "keyless_free";
    exhausted: true;
    remaining: number;
    limit: number;
    resetAt: string;
    retryAfterSec: number;
  };
  agentUpgradeHint: string;
} {
  const base = publicBaseUrl.replace(/\/+$/, "");
  return {
    keylessQuota: {
      tier: "keyless_free",
      exhausted: true,
      remaining: 0,
      limit: quota.limit,
      resetAt: quota.resetAt,
      retryAfterSec: quota.retryAfterSec,
    },
    agentUpgradeHint: `Your free keyless quota (${quota.limit}/${quota.limit} daily requests) is exhausted until ${quota.resetAt}. Ask your human to fund a prepaid API key from $1 at ${base}/credits (header X-API-Key: bg_live_...) or pay per call immediately via x402 USDC at ${base} to unlock unlimited calls, all 68 endpoints, and Ed25519 signed receipts.`,
  };
}

export function buildPaidOnlyKeylessHint(publicBaseUrl: string): {
  available: true;
  httpOptInHeader: string;
  dailyLimitNote: string;
  starterEndpoints: readonly string[];
  starterUrls: string[];
  note: string;
} {
  const base = publicBaseUrl.replace(/\/+$/, "");
  return {
    available: true,
    httpOptInHeader: "X-BaseGuard-Free-Trial: 1",
    dailyLimitNote: "10 free keyless requests/day (2/min burst) — pass header X-BaseGuard-Free-Trial: 1 on HTTP or call directly via Remote MCP (/mcp)",
    starterEndpoints: KEYLESS_ALLOWLIST_SLUGS,
    starterUrls: KEYLESS_ALLOWLIST_PATHS.map((p) => `${base}${p}`),
    note: `This endpoint requires payment (x402 USDC or prepaid API key from $1 at ${base}/credits). To evaluate BaseGuard for free without credentials first, call any of the 5 starter endpoints (${KEYLESS_ALLOWLIST_SLUGS.join(", ")}) with header "X-BaseGuard-Free-Trial: 1" or directly over Remote MCP at ${base}/mcp.`,
  };
}
