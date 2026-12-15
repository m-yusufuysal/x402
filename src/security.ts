import { createHash } from "node:crypto";

export interface RateLimitConfig {
  capacity: number;
  refillPerSecond: number;
  maxTrackedIps?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

interface BucketState {
  tokens: number;
  lastRefillMs: number;
}

/**
 * Memory-bounded per-IP token-bucket rate limiter.
 * Uses Map insertion order to evict the stalest IP when `maxTrackedIps` is reached,
 * preventing memory exhaustion under distributed spoofed-IP DDoS attacks.
 */
export class TokenBucketRateLimiter {
  private readonly capacity: number;
  private readonly refillPerSecond: number;
  private readonly maxTrackedIps: number;
  private readonly buckets = new Map<string, BucketState>();

  constructor(config: RateLimitConfig) {
    this.capacity = Math.max(1, config.capacity);
    this.refillPerSecond = Math.max(0.01, config.refillPerSecond);
    this.maxTrackedIps = Math.max(16, config.maxTrackedIps ?? 10_000);
  }

  consume(ip: string, nowMs: number = Date.now()): RateLimitResult {
    const key = ip || "unknown";
    let state = this.buckets.get(key);

    if (state) {
      // Refresh LRU position
      this.buckets.delete(key);
      const elapsedSec = Math.max(0, (nowMs - state.lastRefillMs) / 1000);
      const refilled = Math.min(this.capacity, state.tokens + elapsedSec * this.refillPerSecond);
      state = { tokens: refilled, lastRefillMs: nowMs };
    } else {
      if (this.buckets.size >= this.maxTrackedIps) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) {
          this.buckets.delete(oldestKey);
        }
      }
      state = { tokens: this.capacity, lastRefillMs: nowMs };
    }

    if (state.tokens >= 1) {
      state.tokens -= 1;
      this.buckets.set(key, state);
      return {
        allowed: true,
        limit: this.capacity,
        remaining: Math.floor(state.tokens),
        retryAfterSeconds: 0,
      };
    }

    this.buckets.set(key, state);
    const neededTokens = 1 - state.tokens;
    const retryAfterSeconds = Math.max(1, Math.ceil(neededTokens / this.refillPerSecond));
    return {
      allowed: false,
      limit: this.capacity,
      remaining: 0,
      retryAfterSeconds,
    };
  }

  get size(): number {
    return this.buckets.size;
  }
}

export interface IdempotencyEntry {
  bodyHash: string;
  statusCode: number;
  responseBody: unknown;
  createdAt: number;
  expiresAt: number;
}

export type IdempotencyLookupResult =
  | { status: "MISS" }
  | { status: "HIT"; entry: IdempotencyEntry }
  | { status: "IN_FLIGHT" }
  | { status: "CONFLICT" };

/**
 * Memory-bounded Idempotency-Key response cache for paid x402 endpoints.
 * Prevents double-charging autonomous agents on network retries and concurrent
 * duplicate requests by tracking in-flight keys and returning the exact same
 * SHA-256 attested response before invoking x402 settlement.
 */
export class IdempotencyStore {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, IdempotencyEntry>();
  private readonly inFlight = new Map<string, { bodyHash: string; startedAt: number }>();

  constructor(options?: { ttlMs?: number; maxEntries?: number }) {
    this.ttlMs = Math.max(1_000, options?.ttlMs ?? 10 * 60 * 1_000);
    this.maxEntries = Math.max(32, options?.maxEntries ?? 5_000);
  }

  static validateKey(rawKey: string | undefined): string | null {
    if (!rawKey) return null;
    const trimmed = rawKey.trim();
    if (trimmed.length === 0 || trimmed.length > 128) return null;
    // Printable ASCII without control characters
    if (!/^[\x21-\x7E]+$/.test(trimmed)) return null;
    return trimmed;
  }

  static computeBodyHash(body: unknown): string {
    const canonical = stableStringify(body ?? {});
    return createHash("sha256").update(canonical).digest("hex");
  }

  static buildScopeKey(callerIdentity: string, method: string, normalizedPath: string): string {
    const safeCaller = callerIdentity.trim().toLowerCase() || "unknown";
    const safeMethod = method.trim().toUpperCase() || "POST";
    return `${safeCaller}:${safeMethod}:${normalizedPath}`;
  }

  private compositeKey(scopeKey: string, key: string): string {
    return `${scopeKey}::${key}`;
  }

  lookup(
    scopeKey: string,
    key: string,
    bodyHash: string,
    nowMs: number = Date.now()
  ): IdempotencyLookupResult {
    const composite = this.compositeKey(scopeKey, key);
    const existing = this.entries.get(composite);
    if (existing) {
      if (nowMs >= existing.expiresAt) {
        this.entries.delete(composite);
      } else if (existing.bodyHash !== bodyHash) {
        return { status: "CONFLICT" };
      } else {
        return { status: "HIT", entry: existing };
      }
    }

    const active = this.inFlight.get(composite);
    if (active) {
      // Expire stale in-flight locks after 65s (exceeds 60s x402 maxTimeoutSeconds)
      if (nowMs - active.startedAt >= 65_000) {
        this.inFlight.delete(composite);
      } else if (active.bodyHash !== bodyHash) {
        return { status: "CONFLICT" };
      } else {
        return { status: "IN_FLIGHT" };
      }
    }

    return { status: "MISS" };
  }

  acquireInFlight(
    scopeKey: string,
    key: string,
    bodyHash: string,
    nowMs: number = Date.now()
  ): void {
    const composite = this.compositeKey(scopeKey, key);
    if (!this.inFlight.has(composite) && this.inFlight.size >= this.maxEntries) {
      const oldest = this.inFlight.keys().next().value;
      if (oldest !== undefined) {
        this.inFlight.delete(oldest);
      }
    }
    this.inFlight.set(composite, { bodyHash, startedAt: nowMs });
  }

  releaseInFlight(scopeKey: string, key: string): void {
    const composite = this.compositeKey(scopeKey, key);
    this.inFlight.delete(composite);
  }

  save(
    scopeKey: string,
    key: string,
    bodyHash: string,
    statusCode: number,
    responseBody: unknown,
    nowMs: number = Date.now()
  ): void {
    const composite = this.compositeKey(scopeKey, key);
    this.inFlight.delete(composite);
    if (this.entries.has(composite)) {
      this.entries.delete(composite);
    } else if (this.entries.size >= this.maxEntries) {
      // Prune oldest entry
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) {
        this.entries.delete(oldest);
      }
    }
    this.entries.set(composite, {
      bodyHash,
      statusCode,
      responseBody,
      createdAt: nowMs,
      expiresAt: nowMs + this.ttlMs,
    });
  }

  get size(): number {
    return this.entries.size;
  }
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}
