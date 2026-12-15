/**
 * KYT & Sanctions Screening Module with Bounded TTL Cache (Madde 15).
 *
 * Strict Policy Invariant:
 *   action === "HARD_BLOCK" IF AND ONLY IF exactSanctionsMatch === true.
 *
 * Soft heuristics, cluster proximity, mixer-adjacency, or transient upstream
 * lookup failures MUST NEVER hard-block — they emit ALLOW_WITH_REVIEW_FLAG
 * to guarantee zero false-positive freezes.
 */

export type KytChain = "evm" | "solana";

export type KytAction = "ALLOW" | "ALLOW_WITH_REVIEW_FLAG" | "HARD_BLOCK";

export interface KytScreenResult {
  address: string;
  chain: KytChain;
  action: KytAction;
  exactSanctionsMatch: boolean;
  softFlags: string[];
  cached: boolean;
  screenedAt: string;
  cacheExpiresAt: string;
}

export interface KytLookupResponse {
  /**
   * Must ONLY be true for an exact, confirmed match against an authoritative
   * sanctions list (e.g. OFAC SDN). Soft heuristics must never set this true.
   */
  exactSanctionsMatch: boolean;
  /**
   * Non-blocking heuristic or review flags (e.g. "MIXER_ADJACENT").
   * Never triggers HARD_BLOCK on its own.
   */
  softFlags?: string[];
}

export type KytLookupFn = (
  address: string,
  chain: KytChain,
) => Promise<KytLookupResponse> | KytLookupResponse;

export interface KytScreenerOptions {
  /** Cache entry TTL in milliseconds. Defaults to 6 hours (21,600,000 ms). */
  ttlMs?: number;
  /** Maximum number of cached entries before LRU eviction. Defaults to 5,000. */
  maxEntries?: number;
  /** Optional external KYT/sanctions lookup function. */
  lookupFn?: KytLookupFn;
  /** Optional additional confirmed sanctioned addresses to merge with built-in baseline. */
  additionalSanctionedAddresses?: Iterable<string>;
  /** Injectable clock for deterministic TTL testing. Defaults to Date.now. */
  nowFn?: () => number;
}

export interface KytCacheStats {
  size: number;
  hits: number;
  misses: number;
  maxEntries: number;
  ttlMs: number;
}

export interface ValidatedWalletAddress {
  address: string;
  chain: KytChain;
}

export class KytValidationError extends Error {
  public readonly code = "INVALID_ADDRESS" as const;
  public readonly input: string;

  constructor(input: string, message?: string) {
    super(message ?? `Invalid wallet address format: expected EVM (0x + 40 hex) or Solana base58 address`);
    this.name = "KytValidationError";
    this.input = input;
  }
}

export const DEFAULT_KYT_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
export const DEFAULT_KYT_MAX_ENTRIES = 5_000;

const EVM_ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;
// Solana public keys are 32 bytes, Base58-encoded to 32-44 chars (no 0, O, I, l)
const SOLANA_BASE58_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/**
 * Deterministic baseline of publicly designated OFAC SDN canonical addresses.
 * All EVM addresses are stored in lowercase canonical form; Solana addresses
 * preserve exact Base58 casing.
 */
export const BUILTIN_SANCTIONED_ADDRESSES: ReadonlySet<string> = new Set<string>([
  // Public OFAC SDN designated EVM addresses (Tornado Cash & Lazarus Group)
  "0x8589427373d6d84e98730d7795d8f6f8731fda16",
  "0x722122df12d4e14e13ac3b6895a86e84145b6967",
  "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b",
  "0x901bb9583b24d97e995513c6778dc6888ab6870e",
  "0xa7e5d5a720f06526557c513402f2e6b5fa20b008",
  "0x098b716b8aaf21512996dc57eb0615e2383e2f96",
  "0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b",
  "0x3cffd56b47b7b41c56258d9c7731abadc360e073",
  "0x53b6936513e738f44fb50d2b9476730c0ab3bfc1",
]);

/**
 * Validates and canonicalizes an EVM or Solana wallet address.
 * Throws KytValidationError (code: "INVALID_ADDRESS") on invalid input.
 */
export function validateWalletAddress(rawAddress: string): ValidatedWalletAddress {
  if (typeof rawAddress !== "string") {
    throw new KytValidationError(String(rawAddress));
  }

  const trimmed = rawAddress.trim();
  if (trimmed.length === 0) {
    throw new KytValidationError(rawAddress);
  }

  if (EVM_ADDRESS_REGEX.test(trimmed)) {
    return {
      address: trimmed.toLowerCase(),
      chain: "evm",
    };
  }

  if (SOLANA_BASE58_REGEX.test(trimmed)) {
    return {
      address: trimmed,
      chain: "solana",
    };
  }

  throw new KytValidationError(rawAddress);
}

/**
 * Enforces the core KYT invariant:
 * HARD_BLOCK is returned IF AND ONLY IF exactSanctionsMatch === true.
 */
export function resolveKytAction(
  exactSanctionsMatch: boolean,
  softFlags: readonly string[],
): KytAction {
  if (exactSanctionsMatch === true) {
    return "HARD_BLOCK";
  }
  return softFlags.length > 0 ? "ALLOW_WITH_REVIEW_FLAG" : "ALLOW";
}

function normalizeSoftFlags(flags?: readonly string[]): string[] {
  if (!flags || flags.length === 0) return [];
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const flag of flags) {
    if (typeof flag !== "string") continue;
    const cleaned = flag.trim();
    if (cleaned.length > 0 && !seen.has(cleaned)) {
      seen.add(cleaned);
      normalized.push(cleaned);
    }
  }
  return normalized;
}

interface KytCacheEntry {
  result: KytScreenResult;
  expiresAtMs: number;
}

/**
 * Cached KYT & Sanctions Screener for EVM and Solana wallet addresses.
 */
export class KytScreener {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly lookupFn?: KytLookupFn;
  private readonly nowFn: () => number;
  private readonly sanctionedSet: Set<string>;
  private readonly cache = new Map<string, KytCacheEntry>();
  private hits = 0;
  private misses = 0;

  constructor(options: KytScreenerOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_KYT_TTL_MS;
    this.maxEntries = options.maxEntries ?? DEFAULT_KYT_MAX_ENTRIES;
    this.lookupFn = options.lookupFn;
    this.nowFn = options.nowFn ?? (() => Date.now());

    this.sanctionedSet = new Set<string>(BUILTIN_SANCTIONED_ADDRESSES);
    if (options.additionalSanctionedAddresses) {
      for (const addr of options.additionalSanctionedAddresses) {
        const validated = validateWalletAddress(addr);
        this.sanctionedSet.add(validated.address);
      }
    }
  }

  /**
   * Screens an EVM or Solana wallet address against the built-in canonical
   * sanctions set and optional injected lookupFn, using a bounded TTL cache.
   */
  public async screen(rawAddress: string): Promise<KytScreenResult> {
    const { address, chain } = validateWalletAddress(rawAddress);
    const cacheKey = `${chain}:${address}`;
    const now = this.nowFn();

    if (this.ttlMs > 0 && this.maxEntries > 0) {
      const existing = this.cache.get(cacheKey);
      if (existing) {
        if (now < existing.expiresAtMs) {
          this.hits += 1;
          // Refresh insertion order for LRU eviction
          this.cache.delete(cacheKey);
          this.cache.set(cacheKey, existing);
          return {
            ...existing.result,
            softFlags: [...existing.result.softFlags],
            cached: true,
          };
        }
        // Entry expired — evict before re-querying
        this.cache.delete(cacheKey);
      }
    }

    this.misses += 1;

    let exactSanctionsMatch = this.sanctionedSet.has(address);
    let softFlags: string[] = [];
    let shouldCache = true;

    if (!exactSanctionsMatch && this.lookupFn) {
      try {
        const lookupResult = await this.lookupFn(address, chain);
        exactSanctionsMatch = lookupResult?.exactSanctionsMatch === true;
        softFlags = normalizeSoftFlags(lookupResult?.softFlags);
      } catch {
        // Zero false-positive hard blocks: fail open with a review flag on
        // transient upstream errors and skip caching so the next call retries.
        exactSanctionsMatch = false;
        softFlags = ["KYT_LOOKUP_UNAVAILABLE"];
        shouldCache = false;
      }
    }

    const action = resolveKytAction(exactSanctionsMatch, softFlags);
    const expiresAtMs = now + Math.max(0, this.ttlMs);

    const result: KytScreenResult = {
      address,
      chain,
      action,
      exactSanctionsMatch,
      softFlags,
      cached: false,
      screenedAt: new Date(now).toISOString(),
      cacheExpiresAt: new Date(expiresAtMs).toISOString(),
    };

    if (shouldCache && this.ttlMs > 0 && this.maxEntries > 0) {
      if (this.cache.has(cacheKey)) {
        this.cache.delete(cacheKey);
      } else if (this.cache.size >= this.maxEntries) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey !== undefined) {
          this.cache.delete(oldestKey);
        }
      }
      this.cache.set(cacheKey, { result, expiresAtMs });
    }

    return {
      ...result,
      softFlags: [...result.softFlags],
    };
  }

  /**
   * Returns current bounded cache statistics.
   */
  public getCacheStats(): KytCacheStats {
    return {
      size: this.cache.size,
      hits: this.hits,
      misses: this.misses,
      maxEntries: this.maxEntries,
      ttlMs: this.ttlMs,
    };
  }

  /**
   * Invalidates a single address from the cache if present.
   */
  public invalidate(rawAddress: string): boolean {
    const { address, chain } = validateWalletAddress(rawAddress);
    return this.cache.delete(`${chain}:${address}`);
  }

  /**
   * Clears all cached screening entries (preserves cumulative hit/miss counters).
   */
  public clearCache(): void {
    this.cache.clear();
  }
}
