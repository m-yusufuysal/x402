import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { AlertSubscriptionStore } from "../src/alert-subscriptions.js";
import { CARD_CHECKOUT_PRODUCTS, CREEM_CHECKOUT_PRODUCTS } from "../src/card-checkout.js";
import { PrepaidCreditStore, hashApiKey } from "../src/credits.js";
import {
  CreemFulfillmentStore,
  handleCreemWebhook,
  verifyCreemSignature,
  type CreemWebhookDeps,
} from "../src/creem-webhook.js";
import { PaymentLedger } from "../src/payment-ledger.js";

const SECRET = "whsec_test_creem_secret";

function sign(body: string, secret = SECRET): string {
  return crypto.createHmac("sha256", secret).update(body, "utf8").digest("hex");
}

function makeDeps(secret: string | null = SECRET): CreemWebhookDeps & {
  notifications: string[];
} {
  const notifications: string[] = [];
  return {
    ledger: new PaymentLedger(":memory:"),
    creditStore: new PrepaidCreditStore(),
    alertStore: new AlertSubscriptionStore(),
    fulfillmentStore: new CreemFulfillmentStore(),
    secret,
    notifySupport: (subject) => notifications.push(subject),
    notifications,
  };
}

function send(deps: CreemWebhookDeps, event: unknown, secret = SECRET) {
  const body = JSON.stringify(event);
  return handleCreemWebhook(Buffer.from(body, "utf8"), sign(body, secret), deps);
}

const CREDITS_ID = "prod_1MJJF1lSNLLMTfrCgl4hCH";
const ALERT_ID = "prod_6Z4K2YfgzJnfqIUifGDV0F";
const REPORT_ID = "prod_2hEJ8s2QHNmB8mUs6NWlZQ";

describe("Creem webhook", () => {
  it("catalog prices match the live Creem store (single source)", () => {
    expect(CARD_CHECKOUT_PRODUCTS.signed_report_79?.amountMicroUsd).toBe(79_000_000);
    expect(CARD_CHECKOUT_PRODUCTS.api_credits_20?.amountMicroUsd).toBe(20_000_000);
    expect(CARD_CHECKOUT_PRODUCTS.alerts_19?.amountMicroUsd).toBe(19_000_000);
    expect(CARD_CHECKOUT_PRODUCTS.alerts_29?.amountMicroUsd).toBe(29_000_000);
    for (const p of CREEM_CHECKOUT_PRODUCTS) {
      expect(p.checkoutUrl).toBe(`https://www.creem.io/payment/${p.creemProductId}`);
      expect(CARD_CHECKOUT_PRODUCTS[p.id]?.creemProductId).toBe(p.creemProductId);
    }
  });

  it("fails closed without secret and rejects bad signatures", () => {
    const noSecret = makeDeps(null);
    const body = JSON.stringify({ id: "evt_1", eventType: "checkout.completed", object: {} });
    expect(handleCreemWebhook(Buffer.from(body), sign(body), noSecret).statusCode).toBe(503);

    const deps = makeDeps();
    expect(handleCreemWebhook(Buffer.from(body), undefined, deps).statusCode).toBe(401);
    expect(handleCreemWebhook(Buffer.from(body), "0".repeat(64), deps).statusCode).toBe(401);
    expect(handleCreemWebhook(Buffer.from(body), sign(body, "wrong"), deps).statusCode).toBe(401);
    expect(verifyCreemSignature(Buffer.from(body), sign(body), SECRET)).toBe(true);
    expect(deps.ledger.getReconciliationReport().totalClaims).toBe(0);
  });

  it("credits purchase with api_key_hash metadata credits the account exactly once", () => {
    const deps = makeDeps();
    const rawKey = "bg_live_testkey1234567890";
    // Seed an existing account via referral credit (creates the key record).
    deps.creditStore.creditReferralReward({ amountMicroUsd: 1_000_000, existingApiKey: rawKey });
    // creditReferralReward with unknown key creates a NEW key; instead seed
    // through redeemDeposit-free path: use the hash of the returned key.
    const seeded = deps.creditStore.creditReferralReward({ amountMicroUsd: 0 });
    const keyHash = hashApiKey(seeded.apiKey);
    const before = deps.creditStore.getAccount(seeded.apiKey)?.balanceMicroUsd ?? 0;

    const event = {
      id: "evt_credits_1",
      eventType: "checkout.completed",
      created_at: 1765800000000,
      object: {
        id: "ch_1",
        object: "checkout",
        product: { id: CREDITS_ID },
        customer: { id: "cus_1", email: "Buyer@Example.com" },
        order: { id: "ord_credits_1", amount: 2000, amount_paid: 2000, currency: "USD" },
        metadata: { api_key_hash: keyHash },
      },
    };
    const res = send(deps, event);
    expect(res.statusCode).toBe(200);
    expect(res.body.action).toBe("credits_applied");
    expect(deps.creditStore.getAccount(seeded.apiKey)?.balanceMicroUsd).toBe(before + 20_000_000);

    // Automatic retry (same event id) and manual resend (new event id,
    // same order) must both be duplicates.
    expect(send(deps, event).body.action).toBe("duplicate_ignored");
    expect(send(deps, { ...event, id: "evt_credits_1_resend" }).body.action).toBe("duplicate_ignored");
    expect(deps.creditStore.getAccount(seeded.apiKey)?.balanceMicroUsd).toBe(before + 20_000_000);
    expect(deps.ledger.getReconciliationReport().balanced).toBe(true);
    void rawKey;
  });

  it("credits purchase without metadata becomes pending activation + support draft", () => {
    const deps = makeDeps();
    const res = send(deps, {
      id: "evt_credits_2",
      eventType: "checkout.completed",
      object: {
        id: "ch_2",
        object: "checkout",
        product_id: CREDITS_ID,
        customer: { id: "cus_2", email: "static@example.com" },
        order: { id: "ord_credits_2", amount_paid: 2000 },
        metadata: {},
      },
    });
    expect(res.body.action).toBe("credits_pending_activation");
    expect(deps.fulfillmentStore.get("ord_credits_2")?.status).toBe("pending_activation");
    expect(deps.notifications.length).toBe(1);
  });

  it("subscription: checkout records pending, paid activates once, cancel removes", () => {
    const deps = makeDeps();
    const checkout = send(deps, {
      id: "evt_sub_checkout",
      eventType: "checkout.completed",
      object: {
        id: "ch_sub",
        object: "checkout",
        product: { id: ALERT_ID },
        customer: { id: "cus_3", email: "sub@example.com" },
        order: { id: "ord_sub_1", amount_paid: 1900 },
        subscription: { id: "sub_1" },
        metadata: {},
      },
    });
    expect(checkout.body.action).toBe("subscription_pending_activation_recorded");
    expect(deps.alertStore.getSubscription("email:sub@example.com")).toBeUndefined();
    expect(deps.ledger.getReconciliationReport().totalClaims).toBe(0);

    const paid = {
      id: "evt_sub_paid_1",
      eventType: "subscription.paid",
      object: {
        id: "sub_1",
        object: "subscription",
        product_id: ALERT_ID,
        customer: { id: "cus_3", email: "sub@example.com" },
        last_transaction: { id: "txn_sub_1", amount: 1900 },
        metadata: {},
      },
    };
    expect(send(deps, paid).body.action).toBe("subscription_activated");
    expect(deps.alertStore.getSubscription("email:sub@example.com")?.active).toBe(true);
    expect(send(deps, { ...paid, id: "evt_sub_paid_1_resend" }).body.action).toBe("duplicate_ignored");

    const canceled = send(deps, {
      id: "evt_sub_cancel",
      eventType: "subscription.canceled",
      object: { id: "sub_1", object: "subscription", product_id: ALERT_ID, customer: { email: "sub@example.com" } },
    });
    expect(canceled.body.action).toBe("subscription_canceled_access_removed");
    expect(deps.alertStore.getSubscription("email:sub@example.com")?.active).toBe(false);
  });

  it("report purchase becomes a pending order", () => {
    const deps = makeDeps();
    const res = send(deps, {
      id: "evt_report_1",
      eventType: "checkout.completed",
      object: {
        id: "ch_report",
        object: "checkout",
        product: { id: REPORT_ID },
        customer: { id: "cus_4", email: "report@example.com" },
        order: { id: "ord_report_1", amount_paid: 7900 },
        metadata: {},
      },
    });
    expect(res.body.action).toBe("report_order_pending");
    expect(deps.fulfillmentStore.get("ord_report_1")?.amountMicroUsd).toBe(79_000_000);
  });

  it("refund reverses ledger and claws back unused credits", () => {
    const deps = makeDeps();
    const seeded = deps.creditStore.creditReferralReward({ amountMicroUsd: 0 });
    const keyHash = hashApiKey(seeded.apiKey);
    send(deps, {
      id: "evt_credits_refund_src",
      eventType: "checkout.completed",
      object: {
        id: "ch_r",
        object: "checkout",
        product: { id: CREDITS_ID },
        customer: { id: "cus_5", email: "refund@example.com" },
        order: { id: "ord_refund_1", amount_paid: 2000 },
        metadata: { api_key_hash: keyHash },
      },
    });
    expect(deps.creditStore.getAccount(seeded.apiKey)?.balanceMicroUsd).toBe(20_000_000);

    const refund = {
      id: "evt_refund_1",
      eventType: "refund.created",
      object: {
        id: "ref_1",
        object: "refund",
        amount: 2000,
        order: { id: "ord_refund_1" },
        customer: { id: "cus_5", email: "refund@example.com" },
      },
    };
    expect(send(deps, refund).body.action).toBe("refund_processed");
    expect(deps.creditStore.getAccount(seeded.apiKey)?.balanceMicroUsd).toBe(0);
    expect(deps.fulfillmentStore.get("ord_refund_1")?.status).toBe("refunded");
    const report = deps.ledger.getReconciliationReport();
    expect(report.balanced).toBe(true);
    expect(report.byAccount["asset:card_mor"]?.netMicroUsd).toBe(0);
    // Second refund delivery is a duplicate.
    expect(send(deps, { ...refund, id: "evt_refund_2" }).body.action).toBe("duplicate_ignored");
  });

  it("unknown product and unknown event types are acked without side effects", () => {
    const deps = makeDeps();
    expect(
      send(deps, {
        id: "evt_unknown",
        eventType: "checkout.completed",
        object: { id: "ch_x", product: { id: "prod_unknown" }, order: { id: "ord_x" } },
      }).body.action
    ).toBe("ignored_unknown_product");
    expect(
      send(deps, { id: "evt_other", eventType: "credits.granted", object: { id: "cr_1" } }).body.action
    ).toBe("ignored_unknown_event_type");
    expect(deps.ledger.getReconciliationReport().totalClaims).toBe(0);
  });
});
