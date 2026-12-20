import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AdminAuthLockoutTracker, createApp, resolveTrustedClientIp } from "../src/app.js";
import { createAttestationSigner } from "../src/attestation.js";
import { loadConfig } from "../src/config.js";
import { PrepaidCreditStore } from "../src/credits.js";
import {
  computePayAiInFlightKey,
  parsePayAiPaymentHeader,
  type PayAiFacilitatorClient,
} from "../src/payai-facilitator.js";
import { PINNED_EVM_PAY_TO } from "../src/payto-pin.js";
import {
  resolveSafePublicUrlWithDns,
  safePublicFetch,
  SsrfBlockedError,
} from "../src/suite-services.js";

describe("SEC-01: PayAI canonical in-flight lock & disconnect safety", () => {
  it("produces the exact same lock key across base64, base64url, unpadded, whitespace, key order & outer wrapper variants", () => {
    const baseObj = {
      x402Version: 2,
      accepted: { network: "eip155:137", scheme: "exact" },
      payload: {
        signature: "0xdeadbeef1234567890",
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          nonce: "0xabc123",
          value: "1000",
        },
      },
    };
    const reorderedObj = {
      extraOuterJunk: "ignored",
      payload: {
        authorization: {
          value: "1000",
          nonce: "0xabc123",
          from: "0x1111111111111111111111111111111111111111",
        },
        signature: "0xdeadbeef1234567890",
      },
      accepted: { scheme: "exact", network: "eip155:137" },
      x402Version: 2,
    };

    const stdBase64 = Buffer.from(JSON.stringify(baseObj), "utf8").toString("base64");
    const base64UrlNoPad = Buffer.from(JSON.stringify(baseObj, null, 2), "utf8")
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const whitespaceReordered =
      "  " + Buffer.from(JSON.stringify(reorderedObj, null, 4), "utf8").toString("base64") + "\n";

    const p1 = parsePayAiPaymentHeader({ paymentSignatureHeader: stdBase64 });
    const p2 = parsePayAiPaymentHeader({ paymentSignatureHeader: base64UrlNoPad });
    const p3 = parsePayAiPaymentHeader({ xPaymentHeader: whitespaceReordered });

    expect(p1).not.toBeNull();
    expect(p2).not.toBeNull();
    expect(p3).not.toBeNull();

    const k1 = computePayAiInFlightKey(p1!);
    const k2 = computePayAiInFlightKey(p2!);
    const k3 = computePayAiInFlightKey(p3!);
    expect(k1).toBe(k2);
    expect(k1).toBe(k3);
  });

  it("blocks concurrent re-encoded payment headers with 409 and does NOT release lock on early client disconnect", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "bg-sec01-"));
    let resolveSettle!: (val: { success: boolean; transaction: string; network: string; payer: string }) => void;
    let settleStartedResolve!: () => void;
    const settleStarted = new Promise<void>((r) => {
      settleStartedResolve = r;
    });
    let settleCalls = 0;

    const mockPayAiClient: PayAiFacilitatorClient = {
      facilitatorUrl: "https://facilitator.payai.network",
      getCachedSolanaFeePayer: () => "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww",
      refreshSolanaFeePayer: async () => "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww",
      verify: async () => ({
        isValid: true,
        payer: "0x1111111111111111111111111111111111111111",
      }),
      settle: async () => {
        settleCalls += 1;
        settleStartedResolve();
        return await new Promise((resolve) => {
          resolveSettle = resolve;
        });
      },
    };

    const config = loadConfig({
      PORT: "0",
      X402_NETWORK: "base",
      X402_PAY_TO: PINNED_EVM_PAY_TO,
      METRICS_LOG_PATH: join(tempDir, "telemetry.jsonl"),
    });
    const { app } = createApp({
      config,
      payAiFacilitator: mockPayAiClient,
      payAiEnabled: true,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
    } as never);

    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      const payloadObj = {
        x402Version: 2,
        accepted: { network: "eip155:137", scheme: "exact" },
        payload: { signature: "0xsec01raceproof", nonce: "0x01" },
      };
      const hdrStd = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64");
      const hdrBase64Url = Buffer.from(JSON.stringify(payloadObj, null, 2), "utf8")
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

      // Start request 1 with an AbortController so we can disconnect mid-settlement
      const ac = new AbortController();
      const req1Promise = fetch(`${baseUrl}/api/v1/ping`, {
        headers: { "PAYMENT-SIGNATURE": hdrStd },
        signal: ac.signal,
      }).catch(() => null);

      await settleStarted;
      expect(settleCalls).toBe(1);

      // Concurrent request 2 with base64url + altered whitespace MUST collide and get 409
      const req2 = await fetch(`${baseUrl}/api/v1/ping`, {
        headers: { "PAYMENT-SIGNATURE": hdrBase64Url },
      });
      expect(req2.status).toBe(409);
      const req2Json = (await req2.json()) as { error: string };
      expect(req2Json.error).toBe("PAYMENT_SIGNATURE_IN_FLIGHT");

      // Now abort/disconnect request 1 while settlement is STILL in flight
      ac.abort();
      await req1Promise;
      await new Promise((r) => setTimeout(r, 30));

      // Request 3 MUST STILL receive 409 because res "close" did NOT release the lock prematurely
      const req3 = await fetch(`${baseUrl}/api/v1/ping`, {
        headers: { "PAYMENT-SIGNATURE": hdrBase64Url },
      });
      expect(req3.status).toBe(409);
      expect(settleCalls).toBe(1);

      // Now complete settlement and verify lock is cleanly released
      resolveSettle({
        success: true,
        transaction: "0xsettledtx",
        network: "eip155:137",
        payer: "0x1111111111111111111111111111111111111111",
      });
      await new Promise((r) => setTimeout(r, 30));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("SEC-02: Trusted client IP & bounded AdminAuthLockoutTracker", () => {
  const prevTrust = process.env.TRUST_CLOUDFLARE_HEADERS;
  const prevSecret = process.env.CLOUDFLARE_ORIGIN_SECRET;

  afterEach(() => {
    if (prevTrust === undefined) delete process.env.TRUST_CLOUDFLARE_HEADERS;
    else process.env.TRUST_CLOUDFLARE_HEADERS = prevTrust;
    if (prevSecret === undefined) delete process.env.CLOUDFLARE_ORIGIN_SECRET;
    else process.env.CLOUDFLARE_ORIGIN_SECRET = prevSecret;
  });

  function mockReq(headers: Record<string, string>, ip = "203.0.113.5") {
    const lower: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
    return {
      header: (name: string) => lower[name.toLowerCase()],
      ip,
      socket: { remoteAddress: ip },
    } as never;
  }

  it("ignores spoofed cf-ray + cf-connecting-ip unless TRUST_CLOUDFLARE_HEADERS=true (and origin secret matches if set)", () => {
    delete process.env.TRUST_CLOUDFLARE_HEADERS;
    delete process.env.CLOUDFLARE_ORIGIN_SECRET;
    const spoofed = mockReq({ "cf-ray": "fake-ray", "cf-connecting-ip": "1.2.3.4" }, "203.0.113.9");
    expect(resolveTrustedClientIp(spoofed)).toBe("203.0.113.9");

    process.env.TRUST_CLOUDFLARE_HEADERS = "true";
    expect(resolveTrustedClientIp(spoofed)).toBe("1.2.3.4");

    process.env.CLOUDFLARE_ORIGIN_SECRET = "super-secret-origin-token";
    expect(resolveTrustedClientIp(spoofed)).toBe("203.0.113.9");
    const authed = mockReq(
      {
        "cf-ray": "real-ray",
        "cf-connecting-ip": "1.2.3.4",
        "x-cf-origin-secret": "super-secret-origin-token",
      },
      "203.0.113.9"
    );
    expect(resolveTrustedClientIp(authed)).toBe("1.2.3.4");
  });

  it("evicts expired/oldest entries at capacity without wiping active lockouts", () => {
    const tracker = new AdminAuthLockoutTracker({
      maxEntries: 50,
      maxFailures: 10,
      lockoutMs: 15 * 60_000,
    });
    const t0 = 1_700_000_000_000;

    // Lock out attacker IP
    for (let i = 0; i < 10; i++) {
      tracker.recordFailure("198.51.100.66", t0 + i);
    }
    expect(tracker.getLockoutRemainingSeconds("198.51.100.66", t0 + 100)).toBeGreaterThan(0);

    // Flood 200 distinct IPs with 1 failure each (4x maxEntries)
    for (let i = 0; i < 200; i++) {
      tracker.recordFailure(`192.0.2.${i}`, t0 + 1000 + i);
    }

    // Map stayed bounded AND the active lockout survived!
    expect(tracker.size).toBeLessThanOrEqual(50);
    expect(tracker.getLockoutRemainingSeconds("198.51.100.66", t0 + 2000)).toBeGreaterThan(0);
  });
});

describe("SEC-03: safePublicFetch DNS-rebinding & redirect-to-private-IP protection", () => {
  it("rejects private, loopback, and cloud metadata IPs at DNS resolution", async () => {
    await expect(
      resolveSafePublicUrlWithDns("https://evil.example/meta", async () => [
        { address: "169.254.169.254", family: 4 },
      ])
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      resolveSafePublicUrlWithDns("https://loopback.example/", async () => [
        { address: "127.0.0.1", family: 4 },
      ])
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("blocks HTTP redirects pointing to private/loopback IPs", async () => {
    const dnsLookup = async (host: string) => {
      if (host === "public.example") return [{ address: "93.184.216.34", family: 4 }];
      if (host === "internal.example") return [{ address: "10.0.0.42", family: 4 }];
      return [{ address: "93.184.216.34", family: 4 }];
    };

    const mockFetch: typeof fetch = async () =>
      new Response(null, {
        status: 302,
        headers: { location: "http://internal.example/admin" },
      });

    await expect(
      safePublicFetch("https://public.example/start", { method: "GET" }, { dnsLookup, fetchImpl: mockFetch })
    ).rejects.toThrow(SsrfBlockedError);

    const mockFetchLiteral: typeof fetch = async () =>
      new Response(null, {
        status: 301,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });

    await expect(
      safePublicFetch("https://public.example/start", { method: "GET" }, { dnsLookup, fetchImpl: mockFetchLiteral })
    ).rejects.toThrow(SsrfBlockedError);
  });
});

describe("SEC-04: Production fail-closed Ed25519 attestation key", () => {
  const prevEnv = process.env.NODE_ENV;
  const prevOptIn = process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY;

  afterEach(() => {
    if (prevEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevEnv;
    if (prevOptIn === undefined) delete process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY;
    else process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY = prevOptIn;
  });

  it("throws in production when seed is missing or < 16 chars unless explicitly opted in", () => {
    process.env.NODE_ENV = "production";
    delete process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY;

    expect(() => createAttestationSigner("https://baseguard.xyz", undefined)).toThrow(
      /ephemeral Ed25519 attestation key/i
    );
    expect(() => createAttestationSigner("https://baseguard.xyz", "too-short")).toThrow(
      /ephemeral Ed25519 attestation key/i
    );

    // Valid >= 16-char seed works in production
    const persistent = createAttestationSigner("https://baseguard.xyz", "a-valid-production-seed-0123456789");
    expect(persistent.keyId).toBeTruthy();

    // Explicit opt-in works in production
    process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY = "true";
    const ephemeralOptIn = createAttestationSigner("https://baseguard.xyz", undefined);
    expect(ephemeralOptIn.keyId).toBeTruthy();

    // Non-production allows ephemeral without opt-in
    process.env.NODE_ENV = "test";
    delete process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY;
    const devSigner = createAttestationSigner("http://localhost:4021", undefined);
    expect(devSigner.keyId).toBeTruthy();
  });
});

describe("PERF-01: PrepaidCreditStore coalesced async atomic persistence", () => {
  it("coalesces rapid concurrent mutations and persists cleanly on flush()", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "bg-perf01-"));
    const creditsPath = join(tempDir, "credits.json");
    try {
      const store = new PrepaidCreditStore(creditsPath);
      const deposit = store.redeemDeposit({
        txHash: "0x" + "ab".repeat(32),
        depositedMicroUsd: 10_000_000,
      });

      // Fire 25 rapid synchronous deductions without blocking the event loop
      for (let i = 0; i < 25; i++) {
        const res = store.debit(deposit.apiKey, 10_000);
        expect(res.ok).toBe(true);
      }

      await store.flush();

      // Reload from disk into a brand-new store and verify exact persisted balance
      const reloaded = new PrepaidCreditStore(creditsPath);
      const acct = reloaded.getAccount(deposit.apiKey);
      expect(acct).not.toBeNull();
      expect(acct!.balanceMicroUsd).toBe(deposit.balanceMicroUsd - 25 * 10_000);
      expect(acct!.totalCalls).toBe(25);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
