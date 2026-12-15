import express from "express";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { PaymentLedger } from "../src/payment-ledger.js";
import {
  CARD_CHECKOUT_PRODUCTS,
  CardCheckoutConfigError,
  CardCheckoutManager,
  DEFAULT_CARD_DESCRIPTOR,
  buildCardWebhookPayload,
  calculateDisputeReserveMicroUsd,
  computeCardWebhookSignature,
  createCardCheckoutRouter,
  resolveCardCheckoutConfig,
} from "../src/card-checkout.js";

const TEST_WEBHOOK_SECRET = "whsec_test_sandbox_secret_1234567890";

async function withExpressServer<T>(
  app: express.Express,
  fn: (baseUrl: string) => Promise<T>
): Promise<T> {
  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const addr = server.address() as AddressInfo;
    return await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
}

describe("Card Checkout MoR (Feature-Flagged Sandbox + Refund-First)", () => {
  it("defaults to disabled (enabled: false) and enforces zero ledger writes when off", async () => {
    const config = resolveCardCheckoutConfig({});
    expect(config.enabled).toBe(false);
    expect(config.mode).toBe("sandbox");
    expect(config.provider).toBe("creem");
    expect(config.categoryApproved).toBe(false);
    expect(config.descriptor).toBe(DEFAULT_CARD_DESCRIPTOR);
    expect(config.descriptor).toBe("BASEGUARD API SECURITY");

    const ledger = new PaymentLedger(":memory:");
    try {
      const manager = new CardCheckoutManager(ledger, config);

      const sessionRes = manager.createSandboxSession({
        productId: "credits_25",
        customerEmail: "dev@example.com",
        beneficiaryId: "acct_1",
      });
      expect(sessionRes.ok).toBe(false);
      if (!sessionRes.ok) {
        expect(sessionRes.statusCode).toBe(503);
        expect(sessionRes.code).toBe("FEATURE_DISABLED");
      }

      const payload = buildCardWebhookPayload({
        eventId: "evt_disabled_1",
        type: "checkout.completed",
        productId: "credits_25",
        amountMicroUsd: 25_000_000,
        beneficiaryId: "acct_1",
      });
      const sig = computeCardWebhookSignature(payload, TEST_WEBHOOK_SECRET);

      const webhookRes = manager.handleWebhookEvent({
        eventId: "evt_disabled_1",
        type: "checkout.completed",
        productId: "credits_25",
        amountMicroUsd: 25_000_000,
        beneficiaryId: "acct_1",
        signature: sig,
      });
      expect(webhookRes.ok).toBe(false);
      if (!webhookRes.ok) {
        expect(webhookRes.statusCode).toBe(503);
        expect(webhookRes.code).toBe("FEATURE_DISABLED");
      }

      const refundRes = manager.requestNoQuestionsRefund({
        eventId: "evt_disabled_1",
        reason: "test",
      });
      expect(refundRes.ok).toBe(false);
      if (!refundRes.ok) {
        expect(refundRes.statusCode).toBe(503);
        expect(refundRes.code).toBe("FEATURE_DISABLED");
      }

      const cancelRes = manager.cancelSubscriptionOneClick({
        subscriptionId: "sub_disabled_1",
      });
      expect(cancelRes.ok).toBe(false);
      if (!cancelRes.ok) {
        expect(cancelRes.statusCode).toBe(503);
        expect(cancelRes.code).toBe("FEATURE_DISABLED");
      }

      // Express router must return 503 FEATURE_DISABLED on every route
      const app = express();
      app.use(express.json());
      app.use("/api/v1/card-checkout", createCardCheckoutRouter(manager));

      await withExpressServer(app, async (baseUrl) => {
        const prodResp = await fetch(`${baseUrl}/api/v1/card-checkout/products`);
        expect(prodResp.status).toBe(503);
        const prodBody = (await prodResp.json()) as { code: string };
        expect(prodBody.code).toBe("FEATURE_DISABLED");

        const sessResp = await fetch(`${baseUrl}/api/v1/card-checkout/sessions`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            productId: "credits_10",
            customerEmail: "dev@example.com",
            beneficiaryId: "acct_1",
          }),
        });
        expect(sessResp.status).toBe(503);
      });

      // Zero side effects in PaymentLedger
      const report = ledger.getReconciliationReport();
      expect(report.totalClaims).toBe(0);
      expect(report.totalDebitsMicroUsd).toBe(0);
      expect(report.totalCreditsMicroUsd).toBe(0);
      expect(report.balanced).toBe(true);
    } finally {
      ledger.close();
    }
  });

  it("fails closed in live mode without explicit CARD_MOR_CATEGORY_APPROVED=true and webhook secret", () => {
    // Missing CARD_MOR_CATEGORY_APPROVED=true -> must throw
    expect(() =>
      resolveCardCheckoutConfig({
        CARD_CHECKOUT_ENABLED: "true",
        CARD_CHECKOUT_MODE: "live",
        CARD_CHECKOUT_PROVIDER: "dodo",
        CARD_CHECKOUT_WEBHOOK_SECRET: "whsec_live_example_1234567890",
      })
    ).toThrow(CardCheckoutConfigError);

    try {
      resolveCardCheckoutConfig({
        CARD_CHECKOUT_ENABLED: "true",
        CARD_CHECKOUT_MODE: "live",
        CARD_MOR_CATEGORY_APPROVED: "false",
        CARD_CHECKOUT_WEBHOOK_SECRET: "whsec_live_example_1234567890",
      });
    } catch (err) {
      expect(err).toBeInstanceOf(CardCheckoutConfigError);
      expect((err as CardCheckoutConfigError).code).toBe("LIVE_MODE_NOT_APPROVED");
    }

    // Approved category but missing webhook secret -> must throw
    try {
      resolveCardCheckoutConfig({
        CARD_CHECKOUT_ENABLED: "true",
        CARD_CHECKOUT_MODE: "live",
        CARD_MOR_CATEGORY_APPROVED: "true",
      });
      expect.unreachable("Should have thrown WEBHOOK_SECRET_REQUIRED");
    } catch (err) {
      expect(err).toBeInstanceOf(CardCheckoutConfigError);
      expect((err as CardCheckoutConfigError).code).toBe("WEBHOOK_SECRET_REQUIRED");
    }

    // Even if manager is constructed manually with an unapproved live config, operations fail closed
    const ledger = new PaymentLedger(":memory:");
    try {
      const manager = new CardCheckoutManager(ledger, {
        enabled: true,
        mode: "live",
        provider: "dodo",
        categoryApproved: false,
        webhookSecret: "whsec_live_example_1234567890",
        descriptor: DEFAULT_CARD_DESCRIPTOR,
      });

      const res = manager.createSandboxSession({
        productId: "credits_10",
        customerEmail: "dev@example.com",
        beneficiaryId: "acct_live_blocked",
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.statusCode).toBe(503);
        expect(res.code).toBe("LIVE_MODE_NOT_APPROVED");
      }
      expect(ledger.getReconciliationReport().totalClaims).toBe(0);
    } finally {
      ledger.close();
    }
  });

  it("exposes compliant SKU catalog with explicit non-transferable software product types", () => {
    expect(CARD_CHECKOUT_PRODUCTS.credits_10?.productType).toBe("non_transferable_service_credit");
    expect(CARD_CHECKOUT_PRODUCTS.credits_25?.productType).toBe("non_transferable_service_credit");
    expect(CARD_CHECKOUT_PRODUCTS.credits_50?.productType).toBe("non_transferable_service_credit");
    expect(CARD_CHECKOUT_PRODUCTS.alerts_19?.productType).toBe("software_subscription");
    expect(CARD_CHECKOUT_PRODUCTS.alerts_29?.productType).toBe("software_subscription");
    expect(CARD_CHECKOUT_PRODUCTS.security_report_49?.productType).toBe(
      "automated_security_report"
    );

    for (const product of Object.values(CARD_CHECKOUT_PRODUCTS)) {
      expect(product.transferable).toBe(false);
      expect(product.refundable).toBe(true);
      expect(product.disputeReserveBps).toBe(500);
    }
  });

  it("executes sandbox end-to-end: session -> signed webhook -> settled ledger -> replay blocked -> 1-click cancel -> no-questions refund reversal", () => {
    const config = resolveCardCheckoutConfig({
      CARD_CHECKOUT_ENABLED: "true",
      CARD_CHECKOUT_MODE: "sandbox",
      CARD_CHECKOUT_PROVIDER: "creem",
      CARD_CHECKOUT_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
    });
    expect(config.enabled).toBe(true);
    expect(config.mode).toBe("sandbox");

    const ledger = new PaymentLedger(":memory:");
    try {
      const manager = new CardCheckoutManager(ledger, config);

      // 1. Create sandbox checkout session for $29 alert subscription
      const sessionRes = manager.createSandboxSession({
        productId: "alerts_29",
        customerEmail: "alice@example.com",
        beneficiaryId: "tg_user_42",
      });
      expect(sessionRes.ok).toBe(true);
      if (!sessionRes.ok) throw new Error(sessionRes.error);
      expect(sessionRes.session.descriptor).toBe("BASEGUARD API SECURITY");
      expect(sessionRes.session.amountMicroUsd).toBe(29_000_000);
      expect(sessionRes.session.disputeReserveMicroUsd).toBe(
        calculateDisputeReserveMicroUsd(29_000_000)
      );
      expect(sessionRes.session.disputeReserveMicroUsd).toBe(1_450_000);
      // Session creation itself writes nothing to PaymentLedger
      expect(ledger.getReconciliationReport().totalClaims).toBe(0);

      // 2. Reject invalid webhook signature with zero ledger writes
      const badSigRes = manager.handleWebhookEvent({
        eventId: "evt_sub_001",
        type: "checkout.completed",
        productId: "alerts_29",
        amountMicroUsd: 29_000_000,
        beneficiaryId: "tg_user_42",
        signature: "0000000000000000000000000000000000000000000000000000000000000000",
        sessionId: sessionRes.session.sessionId,
      });
      expect(badSigRes.ok).toBe(false);
      if (!badSigRes.ok) {
        expect(badSigRes.statusCode).toBe(401);
        expect(badSigRes.code).toBe("INVALID_SIGNATURE");
      }
      expect(ledger.getReconciliationReport().totalClaims).toBe(0);

      // 3. Deliver valid HMAC-SHA256 signed checkout.completed webhook
      const payload = buildCardWebhookPayload({
        eventId: "evt_sub_001",
        type: "checkout.completed",
        productId: "alerts_29",
        amountMicroUsd: 29_000_000,
        beneficiaryId: "tg_user_42",
      });
      const validSig = computeCardWebhookSignature(payload, TEST_WEBHOOK_SECRET);

      const settledRes = manager.handleWebhookEvent({
        eventId: "evt_sub_001",
        type: "checkout.completed",
        productId: "alerts_29",
        amountMicroUsd: 29_000_000,
        beneficiaryId: "tg_user_42",
        signature: validSig,
        sessionId: sessionRes.session.sessionId,
      });
      expect(settledRes.ok).toBe(true);
      if (!settledRes.ok) throw new Error(settledRes.error);

      expect(settledRes.paymentIdentity).toBe("card:creem:evt_sub_001");
      expect(settledRes.disputeReserveMicroUsd).toBe(1_450_000);
      expect(settledRes.subscriptionId).toBeTruthy();

      const claimAfterSettle = ledger.getClaim("card:creem:evt_sub_001");
      expect(claimAfterSettle?.status).toBe("settled");
      expect(claimAfterSettle?.rail).toBe("card_mor");
      expect(claimAfterSettle?.amountMicroUsd).toBe(29_000_000);

      const reportAfterSettle = ledger.getReconciliationReport();
      expect(reportAfterSettle.balanced).toBe(true);
      expect(reportAfterSettle.totalDebitsMicroUsd).toBe(30_450_000);
      expect(reportAfterSettle.totalCreditsMicroUsd).toBe(30_450_000);
      expect(reportAfterSettle.byAccount["asset:card_mor"]?.debitsMicroUsd).toBe(29_000_000);
      expect(reportAfterSettle.byAccount["revenue:software_subscription"]?.creditsMicroUsd).toBe(
        29_000_000
      );
      expect(reportAfterSettle.byAccount["liability:dispute_reserve"]?.creditsMicroUsd).toBe(
        1_450_000
      );
      expect(
        reportAfterSettle.byAccount["expense:dispute_reserve_provision"]?.debitsMicroUsd
      ).toBe(1_450_000);

      // 4. Replay of the same webhook eventId is blocked
      const replayRes = manager.handleWebhookEvent({
        eventId: "evt_sub_001",
        type: "checkout.completed",
        productId: "alerts_29",
        amountMicroUsd: 29_000_000,
        beneficiaryId: "tg_user_42",
        signature: validSig,
      });
      expect(replayRes.ok).toBe(false);
      if (!replayRes.ok) {
        expect(replayRes.statusCode).toBe(409);
        expect(replayRes.code).toBe("REPLAY_BLOCKED");
        expect(replayRes.existingStatus).toBe("settled");
      }

      // 5. Immediate 1-click cancel (no dark patterns, idempotent)
      const cancelRes = manager.cancelSubscriptionOneClick({
        subscriptionId: settledRes.subscriptionId!,
      });
      expect(cancelRes.ok).toBe(true);
      if (!cancelRes.ok) throw new Error(cancelRes.error);
      expect(cancelRes.alreadyCanceled).toBe(false);
      expect(cancelRes.subscription.status).toBe("canceled");
      expect(cancelRes.subscription.cancelMethod).toBe("one_click");
      expect(cancelRes.subscription.canceledAt).toBeTruthy();

      const cancelAgain = manager.cancelSubscriptionOneClick({
        subscriptionId: settledRes.subscriptionId!,
      });
      expect(cancelAgain.ok).toBe(true);
      if (cancelAgain.ok) {
        expect(cancelAgain.alreadyCanceled).toBe(true);
      }

      // 6. No-questions-asked refund reverses claim status + double-entry cleanly
      const refundRes = manager.requestNoQuestionsRefund({
        eventId: "evt_sub_001",
        reason: "customer_changed_mind_within_14d",
      });
      expect(refundRes.ok).toBe(true);
      if (!refundRes.ok) throw new Error(refundRes.error);
      expect(refundRes.status).toBe("refunded");
      expect(refundRes.refundedMicroUsd).toBe(29_000_000);
      expect(refundRes.releasedReserveMicroUsd).toBe(1_450_000);

      const claimAfterRefund = ledger.getClaim("card:creem:evt_sub_001");
      expect(claimAfterRefund?.status).toBe("refunded");

      const reportAfterRefund = ledger.getReconciliationReport();
      expect(reportAfterRefund.balanced).toBe(true);
      expect(reportAfterRefund.totalDebitsMicroUsd).toBe(60_900_000);
      expect(reportAfterRefund.totalCreditsMicroUsd).toBe(60_900_000);
      expect(reportAfterRefund.byAccount["asset:card_mor"]?.netMicroUsd).toBe(0);
      expect(reportAfterRefund.byAccount["revenue:software_subscription"]?.netMicroUsd).toBe(0);
      expect(reportAfterRefund.byAccount["liability:dispute_reserve"]?.netMicroUsd).toBe(0);
      expect(
        reportAfterRefund.byAccount["expense:dispute_reserve_provision"]?.netMicroUsd
      ).toBe(0);

      // 7. Double-refund is blocked
      const doubleRefund = manager.requestNoQuestionsRefund({
        eventId: "evt_sub_001",
        reason: "duplicate_request",
      });
      expect(doubleRefund.ok).toBe(false);
      if (!doubleRefund.ok) {
        expect(doubleRefund.statusCode).toBe(409);
        expect(doubleRefund.code).toBe("ALREADY_REFUNDED");
      }
    } finally {
      ledger.close();
    }
  });

  it("credits liability:prepaid_credits for $10/$25/$50 packs and reverses cleanly on refund", () => {
    const config = resolveCardCheckoutConfig({
      CARD_CHECKOUT_ENABLED: "true",
      CARD_CHECKOUT_MODE: "sandbox",
      CARD_CHECKOUT_PROVIDER: "dodo",
      CARD_CHECKOUT_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
    });
    const ledger = new PaymentLedger(":memory:");
    try {
      const manager = new CardCheckoutManager(ledger, config);

      const payload = buildCardWebhookPayload({
        eventId: "evt_pack_50",
        type: "checkout.completed",
        productId: "credits_50",
        amountMicroUsd: 50_000_000,
        beneficiaryId: "api_key_hash_abc",
      });
      const sig = computeCardWebhookSignature(payload, TEST_WEBHOOK_SECRET);

      const settled = manager.handleWebhookEvent({
        eventId: "evt_pack_50",
        type: "checkout.completed",
        productId: "credits_50",
        amountMicroUsd: 50_000_000,
        beneficiaryId: "api_key_hash_abc",
        signature: sig,
      });
      expect(settled.ok).toBe(true);
      if (!settled.ok) throw new Error(settled.error);
      expect(settled.paymentIdentity).toBe("card:dodo:evt_pack_50");
      expect(settled.disputeReserveMicroUsd).toBe(2_500_000);

      const midReport = ledger.getReconciliationReport();
      expect(midReport.balanced).toBe(true);
      expect(midReport.byAccount["liability:prepaid_credits"]?.creditsMicroUsd).toBe(50_000_000);
      expect(midReport.byAccount["asset:card_mor"]?.debitsMicroUsd).toBe(50_000_000);

      const refunded = manager.requestNoQuestionsRefund({
        eventId: "evt_pack_50",
        reason: "unused_credits_refund_first",
      });
      expect(refunded.ok).toBe(true);

      const finalReport = ledger.getReconciliationReport();
      expect(finalReport.balanced).toBe(true);
      expect(finalReport.byAccount["liability:prepaid_credits"]?.netMicroUsd).toBe(0);
      expect(finalReport.byAccount["asset:card_mor"]?.netMicroUsd).toBe(0);
    } finally {
      ledger.close();
    }
  });
});
