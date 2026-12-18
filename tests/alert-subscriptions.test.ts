import { describe, expect, it } from "vitest";
import {
  ALERT_SUBSCRIPTION_TIERS,
  AlertSubscriptionStore,
  MAX_COMBINED_DISCOUNT_PCT,
  decodeBase64UrlReceipt,
  encodeBase64UrlReceipt,
  evaluateReferralRebate,
  renderVerifyReceiptPageHtml,
  verifyReceiptInput,
} from "../src/alert-subscriptions.js";
import { createAttestationSigner, verifySignedReceipt } from "../src/attestation.js";

const TEST_SEED = "baseguard-madde14-attestation-seed-0001-abcdef123456";
const PREV_SEED = "baseguard-madde14-attestation-prev-0002-fedcba654321";

function evmAddress(n: number): string {
  return `0x${n.toString(16).padStart(40, "0")}`;
}

describe("Madde 14 — Ü1 Alert Subscriptions, Signed Receipt Verifier & Abuse-Proof Referrals", () => {
  describe("AlertSubscriptionStore & Tier Limits", () => {
    it("defines exact $19/mo and $29/mo tier limits", () => {
      expect(ALERT_SUBSCRIPTION_TIERS.alerts_19).toMatchObject({
        id: "alerts_19",
        priceUsdPerMonth: 19,
        maxTargets: 5,
        maxAlertsPerDay: 20,
      });
      expect(ALERT_SUBSCRIPTION_TIERS.alerts_29).toMatchObject({
        id: "alerts_29",
        priceUsdPerMonth: 29,
        maxTargets: 25,
        maxAlertsPerDay: 100,
      });
    });

    it("enforces $19/mo max 5 watched targets and 20 alerts/day cap", () => {
      const store = new AlertSubscriptionStore();
      const day1 = new Date("2026-12-15T12:00:00Z");
      const day2 = new Date("2026-12-16T00:05:00Z");

      store.activateSubscription({ userId: "user-19", tierId: "alerts_19", nowUtc: day1 });

      for (let i = 1; i <= 5; i++) {
        const res = store.addWatchTarget("user-19", evmAddress(i));
        expect(res.ok).toBe(true);
        expect(res.count).toBe(i);
        expect(res.maxTargets).toBe(5);
      }

      // Duplicate (different case) rejected
      const dup = store.addWatchTarget("user-19", evmAddress(1).toUpperCase().replace("0X", "0x"));
      expect(dup.ok).toBe(false);
      expect(dup.reason).toBe("DUPLICATE_TARGET");

      // 6th target rejected
      const overflow = store.addWatchTarget("user-19", evmAddress(6));
      expect(overflow.ok).toBe(false);
      expect(overflow.reason).toBe("TARGET_LIMIT_REACHED");
      expect(overflow.count).toBe(5);

      // 20 alerts allowed on day 1
      for (let i = 1; i <= 20; i++) {
        expect(store.canDeliverAlert("user-19", day1).allowed).toBe(true);
        const rec = store.recordAlertDelivered("user-19", day1);
        expect(rec.recorded).toBe(true);
        expect(rec.deliveredToday).toBe(i);
      }

      // 21st alert blocked by daily cap
      const blocked = store.canDeliverAlert("user-19", day1);
      expect(blocked.allowed).toBe(false);
      expect(blocked.reason).toBe("DAILY_CAP_REACHED");
      expect(blocked.remainingToday).toBe(0);

      const blockedRecord = store.recordAlertDelivered("user-19", day1);
      expect(blockedRecord.recorded).toBe(false);
      expect(blockedRecord.reason).toBe("DAILY_CAP_REACHED");

      // Resets on next UTC day
      const nextDay = store.canDeliverAlert("user-19", day2);
      expect(nextDay.allowed).toBe(true);
      expect(nextDay.remainingToday).toBe(20);
    });

    it("enforces $29/mo max 25 watched targets and 100 alerts/day cap", () => {
      const store = new AlertSubscriptionStore();
      const now = new Date("2026-12-15T14:00:00Z");

      store.activateSubscription({ userId: "user-29", tierId: "alerts_29", nowUtc: now });

      for (let i = 1; i <= 25; i++) {
        const res = store.addWatchTarget("user-29", evmAddress(i));
        expect(res.ok).toBe(true);
        expect(res.count).toBe(i);
      }

      const overflow = store.addWatchTarget("user-29", evmAddress(26));
      expect(overflow.ok).toBe(false);
      expect(overflow.reason).toBe("TARGET_LIMIT_REACHED");

      for (let i = 1; i <= 100; i++) {
        const rec = store.recordAlertDelivered("user-29", now);
        expect(rec.recorded).toBe(true);
      }

      const blocked = store.canDeliverAlert("user-29", now);
      expect(blocked.allowed).toBe(false);
      expect(blocked.reason).toBe("DAILY_CAP_REACHED");
    });

    it("suppresses alerts during UTC quiet hours (overnight and daytime windows) and blocks inactive users", () => {
      const store = new AlertSubscriptionStore();

      // Unknown user is INACTIVE
      expect(store.canDeliverAlert("missing-user")).toEqual({
        allowed: false,
        reason: "INACTIVE",
      });

      // Overnight quiet hours: 22:00 UTC -> 07:00 UTC
      store.activateSubscription({
        userId: "quiet-overnight",
        tierId: "alerts_19",
        quietHoursUtc: { startHour: 22, endHour: 7 },
      });

      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-15T22:00:00Z"))).toMatchObject({
        allowed: false,
        reason: "QUIET_HOURS",
      });
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-16T03:30:00Z"))).toMatchObject({
        allowed: false,
        reason: "QUIET_HOURS",
      });
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-16T07:00:00Z"))).toMatchObject({
        allowed: true,
      });
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-15T21:59:59Z"))).toMatchObject({
        allowed: true,
      });

      // Recording during quiet hours does not consume daily quota
      const quietRecord = store.recordAlertDelivered(
        "quiet-overnight",
        new Date("2026-12-15T23:15:00Z"),
      );
      expect(quietRecord.recorded).toBe(false);
      expect(quietRecord.reason).toBe("QUIET_HOURS");
      expect(quietRecord.deliveredToday).toBe(0);

      // Daytime quiet hours: 13:00 UTC -> 15:00 UTC
      store.setQuietHours("quiet-overnight", { startHour: 13, endHour: 15 });
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-15T14:00:00Z"))).toMatchObject({
        allowed: false,
        reason: "QUIET_HOURS",
      });
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-15T15:00:00Z"))).toMatchObject({
        allowed: true,
      });

      // Deactivated subscription is blocked
      store.deactivateSubscription("quiet-overnight");
      expect(store.canDeliverAlert("quiet-overnight", new Date("2026-12-15T16:00:00Z"))).toEqual({
        allowed: false,
        reason: "INACTIVE",
      });
    });
  });

  describe("Shareable Signed Report Verification Page & Independent Verification", () => {
    it("renders a clean dark HTML verification page referencing JWKS, /api/v1/verify-receipt, and ?receipt=", () => {
      const html = renderVerifyReceiptPageHtml("https://baseguard.xyz/");
      expect(html).toContain("<!DOCTYPE html>");
      expect(html).toContain("Verify Signed Report Receipt");
      expect(html).toContain("https://baseguard.xyz/.well-known/jwks.json");
      expect(html).toContain("/api/v1/verify-receipt");
      expect(html).toContain("?receipt=");
      expect(html).toContain("x402-receipt-v1");
    });

    it("independently verifies valid receipts (JSON & base64url) and rejects 1-char tampered receipts", () => {
      const signer = createAttestationSigner("https://baseguard.xyz", TEST_SEED, [PREV_SEED]);
      const jwks = signer.getJwks();
      const payload = {
        endpoint: "/api/v1/token-risk-audit",
        token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        riskScore: 14,
        verdict: "SAFE",
      };

      const receipt = signer.signReceipt(payload, {
        issuer: "https://baseguard.xyz",
        subject: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        ttlSeconds: 86_400,
      });

      // Direct verification via attestation.ts
      const directResult = verifySignedReceipt(receipt, jwks);
      expect(directResult.valid).toBe(true);
      expect(directResult.payloadHashValid).toBe(true);
      expect(directResult.signatureValid).toBe(true);
      expect(directResult.keyStatus).toBe("active");

      // Verification via wrapper / JSON string / base64url ?receipt= query param
      expect(verifyReceiptInput({ receipt }, jwks).valid).toBe(true);
      expect(verifyReceiptInput(JSON.stringify(receipt), jwks).valid).toBe(true);

      const encoded = encodeBase64UrlReceipt(receipt);
      expect(decodeBase64UrlReceipt(encoded)).toEqual(receipt);
      expect(verifyReceiptInput(encoded, jwks).valid).toBe(true);

      // 1-char tampered payload MUST be rejected
      const tamperedPayloadReceipt = {
        ...receipt,
        payload: {
          ...receipt.payload,
          verdict: "SAFF", // 1-char tamper: SAFE -> SAFF
        },
      };
      const tamperedPayloadRes = verifySignedReceipt(tamperedPayloadReceipt, jwks);
      expect(tamperedPayloadRes.valid).toBe(false);
      expect(tamperedPayloadRes.payloadHashValid).toBe(false);

      // 1-char tampered signature MUST be rejected
      // Flip a fully-significant base64url char (the final char of a
      // 64-byte Ed25519 signature encodes only 2 bits, so flipping it can
      // decode to identical bytes and flake this test).
      const midChar = receipt.signature[10];
      const flippedChar = midChar === "A" ? "B" : "A";
      const tamperedSigReceipt = {
        ...receipt,
        signature: receipt.signature.slice(0, 10) + flippedChar + receipt.signature.slice(11),
      };
      const tamperedSigRes = verifySignedReceipt(tamperedSigReceipt, jwks);
      expect(tamperedSigRes.valid).toBe(false);
      expect(tamperedSigRes.signatureValid).toBe(false);

      // 1-char tampered base64url input MUST be rejected
      const tamperedEncoded = encodeBase64UrlReceipt(tamperedPayloadReceipt);
      expect(verifyReceiptInput(tamperedEncoded, jwks).valid).toBe(false);
    });
  });

  describe("Abuse-Proof Referral Credit Policy (evaluateReferralRebate)", () => {
    it("rejects self-referral by userId, normalized wallet, or cross-identity match", () => {
      const sameId = evaluateReferralRebate({
        referrerId: "Alice",
        refereeId: "  alice ",
        recipientType: "human",
        consumedPaidMicroUsd: 10_000_000,
      });
      expect(sameId.eligible).toBe(false);
      expect(sameId.reason).toBe("SELF_REFERRAL_BLOCKED");
      expect(sameId.rebateMicroUsd).toBe(0);
      expect(sameId.withdrawable).toBe(false);

      const sameWallet = evaluateReferralRebate({
        referrerId: "user-a",
        refereeId: "user-b",
        referrerWallet: "0xAbCdEf0123456789012345678901234567890123",
        refereeWallet: "0xabcdef0123456789012345678901234567890123",
        recipientType: "human",
        consumedPaidMicroUsd: 10_000_000,
      });
      expect(sameWallet.eligible).toBe(false);
      expect(sameWallet.reason).toBe("SELF_REFERRAL_BLOCKED");
      expect(sameWallet.rebateMicroUsd).toBe(0);
      expect(sameWallet.withdrawable).toBe(false);
    });

    it("rejects agent-side referrals (AGENT_REFERRAL_DISABLED)", () => {
      const res = evaluateReferralRebate({
        referrerId: "agent-referrer-1",
        refereeId: "human-referee-2",
        recipientType: "agent",
        consumedPaidMicroUsd: 50_000_000,
      });
      expect(res.eligible).toBe(false);
      expect(res.reason).toBe("AGENT_REFERRAL_DISABLED");
      expect(res.rebateMicroUsd).toBe(0);
      expect(res.withdrawable).toBe(false);
    });

    it("yields $0 for unconsumed topups / signups with $0 consumed paid usage", () => {
      const unconsumed = evaluateReferralRebate({
        referrerId: "human-1",
        refereeId: "human-2",
        recipientType: "human",
        consumedPaidMicroUsd: 0,
        unconsumedTopupMicroUsd: 250_000_000, // $250 deposited, $0 consumed
      });
      expect(unconsumed.eligible).toBe(false);
      expect(unconsumed.reason).toBe("NO_CONSUMED_PAID_USAGE");
      expect(unconsumed.rebateMicroUsd).toBe(0);
      expect(unconsumed.rebateUsd).toBe("0.000000");
      expect(unconsumed.withdrawable).toBe(false);
    });

    it("caps total combined discount strictly at <= 25% and marks rebate non-withdrawable", () => {
      expect(MAX_COMBINED_DISCOUNT_PCT).toBe(25);

      // Standard 10% rebate on $20 consumed paid usage -> $2 non-withdrawable service credit
      const standard = evaluateReferralRebate({
        referrerId: "human-1",
        refereeId: "human-2",
        recipientType: "human",
        consumedPaidMicroUsd: 20_000_000,
      });
      expect(standard.eligible).toBe(true);
      expect(standard.effectiveRebatePct).toBe(10);
      expect(standard.combinedDiscountPct).toBe(10);
      expect(standard.rebateMicroUsd).toBe(2_000_000);
      expect(standard.rebateUsd).toBe("2.000000");
      expect(standard.withdrawable).toBe(false);
      expect(standard.creditType).toBe("service_credit");

      // Existing 20% promo + 10% referral -> clamped to 5% effective (25% combined cap)
      const clamped = evaluateReferralRebate({
        referrerId: "human-1",
        refereeId: "human-2",
        recipientType: "organization",
        consumedPaidMicroUsd: 100_000_000,
        existingDiscountPct: 20,
        referralRebatePct: 10,
      });
      expect(clamped.eligible).toBe(true);
      expect(clamped.effectiveRebatePct).toBe(5);
      expect(clamped.combinedDiscountPct).toBe(25);
      expect(clamped.rebateMicroUsd).toBe(5_000_000);
      expect(clamped.withdrawable).toBe(false);

      // Existing 25% promo -> 0% headroom left -> rejected
      const cappedOut = evaluateReferralRebate({
        referrerId: "human-1",
        refereeId: "human-2",
        recipientType: "human",
        consumedPaidMicroUsd: 100_000_000,
        existingDiscountPct: 25,
        referralRebatePct: 10,
      });
      expect(cappedOut.eligible).toBe(false);
      expect(cappedOut.reason).toBe("DISCOUNT_CAP_REACHED");
      expect(cappedOut.rebateMicroUsd).toBe(0);
      expect(cappedOut.combinedDiscountPct).toBe(25);
      expect(cappedOut.withdrawable).toBe(false);

      // Requested 40% rebate with 0% existing -> strictly clamped to 25%
      const overRequested = evaluateReferralRebate({
        referrerId: "human-1",
        refereeId: "human-2",
        recipientType: "human",
        consumedPaidMicroUsd: 40_000_000,
        referralRebatePct: 40,
      });
      expect(overRequested.eligible).toBe(true);
      expect(overRequested.effectiveRebatePct).toBe(25);
      expect(overRequested.combinedDiscountPct).toBe(25);
      expect(overRequested.rebateMicroUsd).toBe(10_000_000);
      expect(overRequested.withdrawable).toBe(false);
    });
  });
});
