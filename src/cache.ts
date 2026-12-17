import type { DeepOnChainSnapshot, OnChainSnapshot } from "./oracle.js";
import type { SupportedEvmChain } from "./evm-chains.js";
import type { RiskVerdict } from "./schemas.js";

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

/**
 * Bounded TTL in-memory cache keyed by (network, address) so repeated audits
 * within a ~7-block Base window (~15s) resolve in <5ms without hitting RPC limits.
 */
export class BoundedTtlCache<T> {
  private readonly store = new Map<string, CacheEntry<T>>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  public hits = 0;
  public misses = 0;

  constructor(ttlMs = 15_000, maxEntries = 5_000) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  public get(key: string): T | undefined {
    if (this.ttlMs <= 0) return undefined;
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      this.misses += 1;
      return undefined;
    }
    this.hits += 1;
    // Refresh insertion order for simple LRU eviction
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value;
  }

  public set(key: string, value: T): void {
    if (this.ttlMs <= 0) return;
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, { value, expiresAt: Date.now() + this.ttlMs });
  }

  public size(): number {
    return this.store.size;
  }
}

export class OracleCache {
  public readonly snapshots: BoundedTtlCache<OnChainSnapshot>;
  public readonly deepSnapshots: BoundedTtlCache<DeepOnChainSnapshot>;

  constructor(ttlMs = 15_000, maxEntries = 5_000) {
    this.snapshots = new BoundedTtlCache<OnChainSnapshot>(ttlMs, maxEntries);
    this.deepSnapshots = new BoundedTtlCache<DeepOnChainSnapshot>(ttlMs, maxEntries);
  }

  public getStats() {
    const totalLookups = this.snapshots.hits + this.snapshots.misses;
    return {
      snapshotEntries: this.snapshots.size(),
      deepEntries: this.deepSnapshots.size(),
      hits: this.snapshots.hits,
      misses: this.snapshots.misses,
      hitRate: totalLookups > 0 ? Number((this.snapshots.hits / totalLookups).toFixed(4)) : 0,
    };
  }
}

export interface RecentFeedItem {
  address: string;
  chain: SupportedEvmChain;
  symbol: string | null;
  verdict: RiskVerdict;
  riskScore: number;
  isUpgradeableProxy: boolean;
  auditedAt: string;
}

/**
 * Bounded ring buffer powering GET /feed/recent — an organic inbound magnet for
 * search crawlers, AI search engines, and autonomous agents discovering BaseGuard.
 */
export class RecentFeedStore {
  private readonly items: RecentFeedItem[] = [];
  private readonly maxItems: number;

  constructor(maxItems = 50) {
    this.maxItems = maxItems;
    // Seed with canonical Base Mainnet benchmarks so the feed is never empty on cold boot
    const now = new Date().toISOString();
    this.items.push(
      {
        address: "0x4200000000000000000000000000000000000006",
        chain: "base",
        symbol: "WETH",
        verdict: "SAFE",
        riskScore: 0,
        isUpgradeableProxy: false,
        auditedAt: now,
      },
      {
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        chain: "base",
        symbol: "USDC",
        verdict: "CAUTION",
        riskScore: 29,
        isUpgradeableProxy: false,
        auditedAt: now,
      }
    );
  }

  public push(item: RecentFeedItem): void {
    const existingIdx = this.items.findIndex(
      (x) => x.address.toLowerCase() === item.address.toLowerCase() && x.chain === item.chain
    );
    if (existingIdx !== -1) {
      this.items.splice(existingIdx, 1);
    }
    this.items.unshift(item);
    if (this.items.length > this.maxItems) {
      this.items.pop();
    }
  }

  public list(limit = 20): RecentFeedItem[] {
    return this.items.slice(0, Math.min(limit, this.maxItems));
  }
}
