import { describe, expect, it, vi } from "vitest";
import {
  BUILTIN_SANCTIONED_ADDRESSES,
  DEFAULT_KYT_MAX_ENTRIES,
  DEFAULT_KYT_TTL_MS,
  KytScreener,
  KytValidationError,
  resolveKytAction,
  validateWalletAddress,
} from "../src/kyt-screen.js";

const CLEAN_EVM_LOWER = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
const CLEAN_EVM_CHECKSUM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const SECOND_EVM = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc";
const THIRD_EVM = "0x90f79bf6eb2c4f870365e785982e1f101e93b906";
const CLEAN_SOLANA = "So11111111111111111111111111111111111111112";
const CUSTOM_SOLANA = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const BUILTIN_OFAC_EVM = "0x8589427373d6d84e98730d7795d8f6f8731fda16";
const BUILTIN_OFAC_EVM_MIXED = "0x8589427373D6D84E98730D7795D8F6F8731FDA16";

describe("Madde 15 — KytScreener (Sanctions Exact-Match Policy, Validation & Bounded TTL Cache)", () => {
  describe("Exact sanctions match -> HARD_BLOCK", () => {
    it("hard-blocks built-in canonical OFAC EVM address regardless of hex casing", async () => {
      const lookupFn = vi.fn(async () => ({
        exactSanctionsMatch: false,
        softFlags: [],
      }));
      const screener = new KytScreener({ lookupFn });

      expect(BUILTIN_SANCTIONED_ADDRESSES.has(BUILTIN_OFAC_EVM)).toBe(true);

      const res = await screener.screen(BUILTIN_OFAC_EVM_MIXED);
      expect(res.address).toBe(BUILTIN_OFAC_EVM);
      expect(res.chain).toBe("evm");
      expect(res.exactSanctionsMatch).toBe(true);
      expect(res.action).toBe("HARD_BLOCK");
      expect(res.cached).toBe(false);
      // Built-in exact match resolves locally without unnecessary external I/O
      expect(lookupFn).not.toHaveBeenCalled();
    });

    it("hard-blocks EVM and Solana addresses when lookupFn confirms exactSanctionsMatch: true", async () => {
      const lookupFn = vi.fn(async () => ({
        exactSanctionsMatch: true,
        softFlags: ["OFAC_SDN_CONFIRMED"],
      }));
      const screener = new KytScreener({ lookupFn });

      const evmRes = await screener.screen(CLEAN_EVM_CHECKSUM);
      expect(evmRes.action).toBe("HARD_BLOCK");
      expect(evmRes.exactSanctionsMatch).toBe(true);
      expect(evmRes.chain).toBe("evm");

      const solRes = await screener.screen(CUSTOM_SOLANA);
      expect(solRes.action).toBe("HARD_BLOCK");
      expect(solRes.exactSanctionsMatch).toBe(true);
      expect(solRes.chain).toBe("solana");
      expect(solRes.address).toBe(CUSTOM_SOLANA);
    });
  });

  describe("Soft heuristics -> ALLOW_WITH_REVIEW_FLAG (NEVER HARD_BLOCK)", () => {
    it("returns ALLOW_WITH_REVIEW_FLAG for mixer-adjacent / soft heuristic flags without exact sanctions match", async () => {
      const lookupFn = vi.fn(async () => ({
        exactSanctionsMatch: false,
        softFlags: ["MIXER_ADJACENT", "UNCONFIRMED_CLUSTER_EXPOSURE", "MIXER_ADJACENT"],
      }));
      const screener = new KytScreener({ lookupFn });

      const res = await screener.screen(CLEAN_EVM_CHECKSUM);
      expect(res.exactSanctionsMatch).toBe(false);
      expect(res.action).toBe("ALLOW_WITH_REVIEW_FLAG");
      expect(res.action).not.toBe("HARD_BLOCK");
      // Deduplicates soft flags cleanly
      expect(res.softFlags).toEqual(["MIXER_ADJACENT", "UNCONFIRMED_CLUSTER_EXPOSURE"]);
    });

    it("enforces the HARD_BLOCK iff exactSanctionsMatch invariant even with severe softFlag names", () => {
      expect(resolveKytAction(false, ["EXACT_SANCTIONS_MATCH", "OFAC_SUSPECTED"])).toBe(
        "ALLOW_WITH_REVIEW_FLAG",
      );
      expect(resolveKytAction(false, [])).toBe("ALLOW");
      expect(resolveKytAction(true, [])).toBe("HARD_BLOCK");
      expect(resolveKytAction(true, ["MIXER_ADJACENT"])).toBe("HARD_BLOCK");
    });

    it("fails open with ALLOW_WITH_REVIEW_FLAG on transient lookupFn errors and does not cache the failure", async () => {
      let attempt = 0;
      const lookupFn = vi.fn(async () => {
        attempt += 1;
        if (attempt === 1) {
          throw new Error("upstream KYT timeout");
        }
        return { exactSanctionsMatch: false, softFlags: [] };
      });
      const screener = new KytScreener({ lookupFn });

      const first = await screener.screen(CLEAN_EVM_LOWER);
      expect(first.action).toBe("ALLOW_WITH_REVIEW_FLAG");
      expect(first.exactSanctionsMatch).toBe(false);
      expect(first.softFlags).toEqual(["KYT_LOOKUP_UNAVAILABLE"]);
      expect(first.cached).toBe(false);
      expect(screener.getCacheStats().size).toBe(0);

      // Next call retries upstream instead of serving a poisoned cache entry
      const second = await screener.screen(CLEAN_EVM_LOWER);
      expect(second.action).toBe("ALLOW");
      expect(second.softFlags).toEqual([]);
      expect(second.cached).toBe(false);
      expect(lookupFn).toHaveBeenCalledTimes(2);
    });
  });

  describe("Clean address -> ALLOW, TTL caching & bounded LRU eviction", () => {
    it("returns ALLOW, caches within TTL without re-invoking lookupFn, and re-queries after TTL expiry", async () => {
      let currentTime = Date.UTC(2026, 0, 1, 0, 0, 0);
      const ttlMs = 60_000;
      const lookupFn = vi.fn(async () => ({
        exactSanctionsMatch: false,
        softFlags: [],
      }));

      const screener = new KytScreener({
        ttlMs,
        maxEntries: 100,
        lookupFn,
        nowFn: () => currentTime,
      });

      // 1st call: cache miss -> invokes lookupFn
      const first = await screener.screen(CLEAN_EVM_CHECKSUM);
      expect(first.address).toBe(CLEAN_EVM_LOWER);
      expect(first.chain).toBe("evm");
      expect(first.action).toBe("ALLOW");
      expect(first.exactSanctionsMatch).toBe(false);
      expect(first.softFlags).toEqual([]);
      expect(first.cached).toBe(false);
      expect(first.screenedAt).toBe(new Date(currentTime).toISOString());
      expect(first.cacheExpiresAt).toBe(new Date(currentTime + ttlMs).toISOString());
      expect(lookupFn).toHaveBeenCalledTimes(1);
      expect(screener.getCacheStats()).toMatchObject({ size: 1, hits: 0, misses: 1 });

      // 2nd call within TTL (lowercase variant): cache hit -> lookupFn NOT called again
      currentTime += 30_000;
      const second = await screener.screen(CLEAN_EVM_LOWER);
      expect(second.action).toBe("ALLOW");
      expect(second.cached).toBe(true);
      expect(second.screenedAt).toBe(first.screenedAt);
      expect(second.cacheExpiresAt).toBe(first.cacheExpiresAt);
      expect(lookupFn).toHaveBeenCalledTimes(1);
      expect(screener.getCacheStats()).toMatchObject({ size: 1, hits: 1, misses: 1 });

      // 3rd call after TTL expiry: cache miss -> re-queries lookupFn cleanly
      currentTime += 30_000; // now === initial + 60_000 === expiresAtMs
      const third = await screener.screen(CLEAN_EVM_CHECKSUM);
      expect(third.action).toBe("ALLOW");
      expect(third.cached).toBe(false);
      expect(third.screenedAt).toBe(new Date(currentTime).toISOString());
      expect(third.cacheExpiresAt).toBe(new Date(currentTime + ttlMs).toISOString());
      expect(lookupFn).toHaveBeenCalledTimes(2);
      expect(screener.getCacheStats()).toMatchObject({ size: 1, hits: 1, misses: 2 });
    });

    it("uses 6-hour default TTL and 5,000 default maxEntries", () => {
      const screener = new KytScreener();
      const stats = screener.getCacheStats();
      expect(stats.ttlMs).toBe(6 * 60 * 60 * 1000);
      expect(stats.ttlMs).toBe(DEFAULT_KYT_TTL_MS);
      expect(stats.maxEntries).toBe(5_000);
      expect(stats.maxEntries).toBe(DEFAULT_KYT_MAX_ENTRIES);
      expect(stats.size).toBe(0);
      expect(stats.hits).toBe(0);
      expect(stats.misses).toBe(0);
    });

    it("caches Solana addresses and enforces maxEntries LRU bound", async () => {
      const lookupFn = vi.fn(async () => ({ exactSanctionsMatch: false, softFlags: [] }));
      const screener = new KytScreener({ maxEntries: 2, lookupFn });

      const sol = await screener.screen(CLEAN_SOLANA);
      expect(sol.chain).toBe("solana");
      expect(sol.action).toBe("ALLOW");
      expect(sol.cached).toBe(false);

      await screener.screen(SECOND_EVM);
      expect(screener.getCacheStats().size).toBe(2);

      // Refresh CLEAN_SOLANA so SECOND_EVM becomes least-recently used
      const solCached = await screener.screen(CLEAN_SOLANA);
      expect(solCached.cached).toBe(true);

      // Adding THIRD_EVM evicts SECOND_EVM while keeping CLEAN_SOLANA
      await screener.screen(THIRD_EVM);
      expect(screener.getCacheStats().size).toBe(2);

      const solStillCached = await screener.screen(CLEAN_SOLANA);
      expect(solStillCached.cached).toBe(true);

      const secondRequeried = await screener.screen(SECOND_EVM);
      expect(secondRequeried.cached).toBe(false);
    });
  });

  describe("Address validation -> INVALID_ADDRESS", () => {
    it.each([
      "",
      "   ",
      "not-an-address",
      "0x123456",
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c", // 39 hex chars
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c88", // 41 hex chars
      "0xGGGG7970c51812dc3a010c7d01b50e0d17dc79c8", // non-hex chars
      "0OIl111111111111111111111111111111111111111", // invalid Base58 chars (0, O, I, l)
      "shortBase58", // too short for Solana
      "1".repeat(45), // too long for Solana
    ])("rejects invalid address %j with KytValidationError (INVALID_ADDRESS)", async (badInput) => {
      const lookupFn = vi.fn(async () => ({ exactSanctionsMatch: false, softFlags: [] }));
      const screener = new KytScreener({ lookupFn });

      expect(() => validateWalletAddress(badInput)).toThrowError(KytValidationError);

      try {
        await screener.screen(badInput);
        expect.unreachable("Expected KytValidationError to be thrown");
      } catch (err) {
        expect(err).toBeInstanceOf(KytValidationError);
        expect((err as KytValidationError).code).toBe("INVALID_ADDRESS");
      }

      expect(lookupFn).not.toHaveBeenCalled();
      expect(screener.getCacheStats()).toMatchObject({ size: 0, hits: 0, misses: 0 });
    });
  });
});
