import crypto from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Request, Response } from "express";
import {
  calculateDisputeReserveMicroUsd,
  findCardProductByCreemId,
  type CardCheckoutProduct,
} from "./card-checkout.js";
import type { AlertSubscriptionStore, AlertSubscriptionTierId } from "./alert-subscriptions.js";
import type { PrepaidCreditStore } from "./credits.js";
import type { LedgerEntryInput, PaymentLedger } from "./payment-ledger.js";

/**
 * Creem (merchant of record) webhook + fulfillment.
 *
 * Contract (docs.creem.io/code/webhooks, checked 2026-12-15):
 * - POST JSON, header `creem-signature` = bare hex HMAC-SHA256 of the RAW
 *   body keyed with the endpoint secret (Developers > Webhook). No
 *   timestamp is signed.
 * - Envelope: { id: "evt_...", eventType, created_at, object: {...} }.
 * - Retries: 5 attempts (30s/5m/30m/6h), never after 24h; automatic
 *   retries keep the event id, manual resends get a NEW id — so money
 *   work is keyed on the order/transaction id, not only the event id.
 * - `subscription.paid` is Creem's recommended access-granting event
 *   (first payment + every renewal); `subscription.active` is sync-only.
 *   A subscription's first charge also arrives as `checkout.completed`,
 *   so checkout for subscription products records a pending activation
 *   only — the paid event grants access exactly once.
 * - `refund.created` fires once the refund reaches `succeeded`.
 *
 * Fail-closed: no CREEM_WEBHOOK_SECRET (or CARD_CHECKOUT_WEBHOOK_SECRET)
 * configured -> 503, nothing processed. Bad signature -> 401.
 */

export function resolveCreemWebhookSecret(
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const secret = (env.CREEM_WEBHOOK_SECRET ?? env.CARD_CHECKOUT_WEBHOOK_SECRET ?? "").trim();
  return secret.length > 0 ? secret : null;
}

export function verifyCreemSignature(
  rawBody: Buffer,
  signature: string | undefined,
  secret: string
): boolean {
  if (!signature || !secret) return false;
  const cleaned = signature.trim();
  if (!/^[0-9a-f]{64}$/i.test(cleaned)) return false;
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest();
  return crypto.timingSafeEqual(expected, Buffer.from(cleaned, "hex"));
}

// ---------------------------------------------------------------------------
// Payload extraction (defensive: field placement varies by event type)
// ---------------------------------------------------------------------------

type Json = Record<string, unknown>;

function asRecord(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function asString(v: unknown): string | null {
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : null;
}
function asNumber(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

export interface CreemEventView {
  eventId: string;
  eventType: string;
  object: Json;
  creemProductId: string | null;
  customerEmail: string | null;
  customerId: string | null;
  orderId: string | null;
  subscriptionId: string | null;
  transactionId: string | null;
  /** Amount in cents as reported by Creem, when present. */
  amountCents: number | null;
  metadata: Json;
}

export function parseCreemEvent(payload: unknown): CreemEventView | null {
  const root = asRecord(payload);
  if (!root) return null;
  const eventId = asString(root.id);
  const eventType = asString(root.eventType) ?? asString(root.type);
  const object = asRecord(root.object) ?? asRecord(asRecord(root.data)?.object);
  if (!eventId || !eventType || !object) return null;

  const product = asRecord(object.product);
  const order = asRecord(object.order);
  const customer = asRecord(object.customer);
  const subscription = asRecord(object.subscription);
  const lastTx = asRecord(object.last_transaction) ?? asRecord(subscription?.last_transaction);
  const tx = asRecord(object.transaction);

  const creemProductId =
    asString(product?.id) ??
    asString(object.product_id) ??
    asString(order?.product_id) ??
    asString(asRecord(order?.product)?.id) ??
    asString(subscription?.product_id) ??
    asString(asRecord(subscription?.product)?.id) ??
    // subscription.* events: the object IS the subscription
    (eventType.startsWith("subscription.") ? asString(object.product_id) : null);

  const customerEmail =
    asString(customer?.email) ??
    asString(object.customer_email) ??
    asString(asRecord(subscription?.customer)?.email) ??
    asString(asRecord(order?.customer)?.email);

  const amountCents =
    asNumber(order?.amount_paid) ??
    asNumber(order?.amount) ??
    asNumber(lastTx?.amount) ??
    asNumber(tx?.amount) ??
    asNumber(object.amount);

  return {
    eventId,
    eventType,
    object,
    creemProductId,
    customerEmail: customerEmail?.toLowerCase() ?? null,
    customerId: asString(customer?.id) ?? asString(object.customer_id),
    orderId: asString(order?.id) ?? asString(object.order_id),
    subscriptionId:
      asString(subscription?.id) ??
      asString(object.subscription_id) ??
      (eventType.startsWith("subscription.") ? asString(object.id) : null),
    transactionId: asString(lastTx?.id) ?? asString(tx?.id) ?? asString(object.transaction_id),
    amountCents,
    metadata: asRecord(object.metadata) ?? asRecord(subscription?.metadata) ?? {},
  };
}

// ---------------------------------------------------------------------------
// Persistent fulfillment records (orders, subscriptions, pending activations)
// ---------------------------------------------------------------------------

export type FulfillmentStatus =
  | "pending_activation"
  | "fulfilled"
  | "active"
  | "canceled"
  | "past_due"
  | "refunded"
  | "ignored";

export interface FulfillmentRecord {
  /** Stable key: order/transaction/subscription id from Creem. */
  referenceId: string;
  kind: "credits" | "subscription" | "report";
  productId: string;
  creemProductId: string;
  customerEmail: string | null;
  subscriptionId: string | null;
  orderId: string | null;
  paymentIdentity: string | null;
  amountMicroUsd: number;
  status: FulfillmentStatus;
  /** API-key hash credited, when metadata carried one. */
  apiKeyHash: string | null;
  note: string;
  createdAt: string;
  updatedAt: string;
}

export class CreemFulfillmentStore {
  private readonly records = new Map<string, FulfillmentRecord>();
  private readonly persistPath: string | null;

  constructor(persistPath?: string) {
    this.persistPath = persistPath ?? null;
    this.load();
  }

  private load(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.persistPath, "utf8")) as {
        records?: FulfillmentRecord[];
      };
      for (const r of parsed.records ?? []) {
        if (r && typeof r.referenceId === "string") this.records.set(r.referenceId, r);
      }
    } catch {
      // Corrupt state must not crash boot; ledger claims still guard money.
    }
  }

  private save(): void {
    if (!this.persistPath) return;
    mkdirSync(dirname(this.persistPath), { recursive: true });
    const tmp = `${this.persistPath}.tmp`;
    writeFileSync(tmp, JSON.stringify({ records: [...this.records.values()] }, null, 2), "utf8");
    renameSync(tmp, this.persistPath);
  }

  upsert(record: FulfillmentRecord): FulfillmentRecord {
    const existing = this.records.get(record.referenceId);
    const merged: FulfillmentRecord = existing
      ? { ...existing, ...record, createdAt: existing.createdAt, updatedAt: new Date().toISOString() }
      : record;
    this.records.set(record.referenceId, merged);
    this.save();
    return merged;
  }

  get(referenceId: string): FulfillmentRecord | null {
    return this.records.get(referenceId) ?? null;
  }

  findBySubscriptionId(subscriptionId: string): FulfillmentRecord | null {
    for (const r of this.records.values()) {
      if (r.subscriptionId === subscriptionId) return r;
    }
    return null;
  }

  findByOrderId(orderId: string): FulfillmentRecord | null {
    for (const r of this.records.values()) {
      if (r.orderId === orderId || r.referenceId === orderId) return r;
    }
    return null;
  }

  list(): FulfillmentRecord[] {
    return [...this.records.values()];
  }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

export interface CreemWebhookDeps {
  ledger: PaymentLedger;
  creditStore: PrepaidCreditStore;
  alertStore: AlertSubscriptionStore;
  fulfillmentStore: CreemFulfillmentStore;
  secret: string | null;
  /** Draft notification sink for pending activations (support inbox). */
  notifySupport?: (subject: string, body: string) => void;
}

export interface CreemWebhookResult {
  statusCode: number;
  body: Record<string, unknown>;
}

function kindOf(product: CardCheckoutProduct): FulfillmentRecord["kind"] {
  if (product.productType === "non_transferable_service_credit") return "credits";
  if (product.productType === "software_subscription") return "subscription";
  return "report";
}

function beneficiaryOf(view: CreemEventView): string {
  return view.customerEmail ? `email:${view.customerEmail}` : `creem:${view.customerId ?? "unknown"}`;
}

export function handleCreemWebhook(
  rawBody: Buffer,
  signature: string | undefined,
  deps: CreemWebhookDeps
): CreemWebhookResult {
  if (!deps.secret) {
    return {
      statusCode: 503,
      body: { ok: false, code: "WEBHOOK_SECRET_NOT_CONFIGURED", error: "Creem webhook secret is not configured; fail-closed." },
    };
  }
  if (!verifyCreemSignature(rawBody, signature, deps.secret)) {
    return { statusCode: 401, body: { ok: false, code: "INVALID_SIGNATURE" } };
  }
  let payload: unknown;
  try {
    payload = JSON.parse(rawBody.toString("utf8"));
  } catch {
    return { statusCode: 400, body: { ok: false, code: "INVALID_JSON" } };
  }
  const view = parseCreemEvent(payload);
  if (!view) {
    return { statusCode: 400, body: { ok: false, code: "INVALID_EVENT" } };
  }

  switch (view.eventType) {
    case "checkout.completed":
      return onCheckoutCompleted(view, deps);
    case "subscription.paid":
      return onSubscriptionPaid(view, deps);
    case "subscription.active":
    case "subscription.update":
    case "subscription.trialing":
      return ack(view, "sync_only");
    case "subscription.canceled":
    case "subscription.expired":
      return onSubscriptionEnded(view, deps, "canceled");
    case "subscription.scheduled_cancel":
      return ack(view, "scheduled_cancel_noted_access_until_period_end");
    case "subscription.past_due":
    case "subscription.unpaid":
    case "subscription.paused":
      return onSubscriptionEnded(view, deps, "past_due");
    case "refund.created":
      return onRefund(view, deps);
    case "dispute.created":
      deps.notifySupport?.(
        `Creem dispute created (${view.eventId})`,
        `Dispute for order ${view.orderId ?? "?"} / subscription ${view.subscriptionId ?? "?"}; customer ${view.customerEmail ?? "?"}. Review in Creem dashboard and respond with signed receipt evidence.`
      );
      return ack(view, "dispute_noted_support_notified");
    default:
      return ack(view, "ignored_unknown_event_type");
  }
}

function ack(view: CreemEventView, action: string): CreemWebhookResult {
  return { statusCode: 200, body: { ok: true, eventId: view.eventId, eventType: view.eventType, action } };
}

function resolveProduct(view: CreemEventView): CardCheckoutProduct | null {
  return view.creemProductId ? findCardProductByCreemId(view.creemProductId) : null;
}

/**
 * Claims + settles the money in the SQLite ledger exactly once.
 * Identity keys on the Creem order/transaction id so manual resends
 * (new event id) cannot double-fulfill.
 */
function claimAndSettle(
  view: CreemEventView,
  product: CardCheckoutProduct,
  referenceId: string,
  deps: CreemWebhookDeps
): { ok: true; paymentIdentity: string } | { ok: false; duplicate: true } {
  const paymentIdentity = `card:creem:${referenceId.toLowerCase()}`;
  const amountMicroUsd = product.amountMicroUsd;
  const reserve = calculateDisputeReserveMicroUsd(amountMicroUsd);
  const claim = deps.ledger.claimPayment({
    paymentIdentity,
    rail: "card_mor",
    purpose: product.purpose,
    beneficiary: beneficiaryOf(view),
    amountMicroUsd,
    idempotencyKey: paymentIdentity,
    metadata: {
      provider: "creem",
      eventId: view.eventId,
      eventType: view.eventType,
      productId: product.id,
      creemProductId: product.creemProductId,
      orderId: view.orderId,
      subscriptionId: view.subscriptionId,
      transactionId: view.transactionId,
      customerEmail: view.customerEmail,
      creditAccount: product.creditAccount,
      disputeReserveMicroUsd: reserve,
      reportedAmountCents: view.amountCents,
    },
  });
  if (!claim.ok) return { ok: false, duplicate: true };
  const entries: LedgerEntryInput[] = [
    { account: "asset:card_mor", direction: "DEBIT", amountMicroUsd, note: `Creem ${view.eventType} ${product.id}` },
    { account: product.creditAccount, direction: "CREDIT", amountMicroUsd, note: `${product.productType} for ${beneficiaryOf(view)}` },
    { account: "expense:dispute_reserve_provision", direction: "DEBIT", amountMicroUsd: reserve, note: "5% rolling dispute reserve" },
    { account: "liability:dispute_reserve", direction: "CREDIT", amountMicroUsd: reserve, note: `5% dispute reserve ${paymentIdentity}` },
  ];
  deps.ledger.finalizePayment({
    paymentIdentity,
    amountMicroUsd,
    reconciliationStage: "authorized",
    entries,
    beneficiary: beneficiaryOf(view),
    purpose: product.purpose,
  });
  return { ok: true, paymentIdentity };
}

function baseRecord(
  view: CreemEventView,
  product: CardCheckoutProduct,
  referenceId: string,
  status: FulfillmentStatus,
  note: string
): FulfillmentRecord {
  const now = new Date().toISOString();
  return {
    referenceId,
    kind: kindOf(product),
    productId: product.id,
    creemProductId: product.creemProductId,
    customerEmail: view.customerEmail,
    subscriptionId: view.subscriptionId,
    orderId: view.orderId,
    paymentIdentity: null,
    amountMicroUsd: product.amountMicroUsd,
    status,
    apiKeyHash: null,
    note,
    createdAt: now,
    updatedAt: now,
  };
}

function onCheckoutCompleted(view: CreemEventView, deps: CreemWebhookDeps): CreemWebhookResult {
  const product = resolveProduct(view);
  if (!product) return ack(view, "ignored_unknown_product");
  const referenceId = view.orderId ?? view.transactionId ?? view.eventId;

  if (product.productType === "software_subscription") {
    // Access is granted by subscription.paid; record pending activation so
    // support can see the buyer even if the paid event is delayed.
    deps.fulfillmentStore.upsert(
      baseRecord(view, product, referenceId, "pending_activation",
        "Checkout completed; awaiting subscription.paid to grant access.")
    );
    return ack(view, "subscription_pending_activation_recorded");
  }

  const settled = claimAndSettle(view, product, referenceId, deps);
  if (!settled.ok) return ack(view, "duplicate_ignored");

  if (product.productType === "non_transferable_service_credit") {
    const apiKeyHash =
      typeof view.metadata.api_key_hash === "string" ? view.metadata.api_key_hash : null;
    if (apiKeyHash) {
      const credited = deps.creditStore.creditCardPurchase({
        referenceId,
        amountMicroUsd: product.amountMicroUsd,
        apiKeyHash,
      });
      const record = baseRecord(view, product, referenceId,
        credited.ok ? "fulfilled" : "pending_activation",
        credited.ok
          ? `Credited ${product.priceUsd} to API key hash ${apiKeyHash.slice(0, 12)}…`
          : "Metadata api_key_hash not found; pending manual activation.");
      record.paymentIdentity = settled.paymentIdentity;
      record.apiKeyHash = credited.ok ? apiKeyHash.toLowerCase() : null;
      deps.fulfillmentStore.upsert(record);
      if (!credited.ok) notifyPending(view, product, referenceId, deps);
      return ack(view, credited.ok ? "credits_applied" : "credits_pending_activation");
    }
    const record = baseRecord(view, product, referenceId, "pending_activation",
      "No api_key_hash in checkout metadata (static payment link); pending activation by support.");
    record.paymentIdentity = settled.paymentIdentity;
    deps.fulfillmentStore.upsert(record);
    notifyPending(view, product, referenceId, deps);
    return ack(view, "credits_pending_activation");
  }

  // Signed report: pending order for delivery.
  const record = baseRecord(view, product, referenceId, "pending_activation",
    "Signed report order pending delivery; customer must supply token/contract to audit.");
  record.paymentIdentity = settled.paymentIdentity;
  deps.fulfillmentStore.upsert(record);
  notifyPending(view, product, referenceId, deps);
  return ack(view, "report_order_pending");
}

function onSubscriptionPaid(view: CreemEventView, deps: CreemWebhookDeps): CreemWebhookResult {
  const product = resolveProduct(view);
  if (!product || product.productType !== "software_subscription") {
    return ack(view, "ignored_unknown_product");
  }
  const referenceId = view.transactionId ?? view.orderId ?? view.eventId;
  const settled = claimAndSettle(view, product, referenceId, deps);
  if (!settled.ok) return ack(view, "duplicate_ignored");

  const tierId = product.id as AlertSubscriptionTierId;
  const userId = beneficiaryOf(view);
  deps.alertStore.activateSubscription({ userId, tierId });
  const record = baseRecord(view, product, view.subscriptionId ?? referenceId, "active",
    `Alert subscription ${tierId} active for ${userId}.`);
  record.paymentIdentity = settled.paymentIdentity;
  deps.fulfillmentStore.upsert(record);
  return ack(view, "subscription_activated");
}

function onSubscriptionEnded(
  view: CreemEventView,
  deps: CreemWebhookDeps,
  status: "canceled" | "past_due"
): CreemWebhookResult {
  const existing = view.subscriptionId
    ? deps.fulfillmentStore.findBySubscriptionId(view.subscriptionId)
    : null;
  const userId = existing?.customerEmail
    ? `email:${existing.customerEmail}`
    : beneficiaryOf(view);
  deps.alertStore.deactivateSubscription(userId);
  if (existing) {
    deps.fulfillmentStore.upsert({
      ...existing,
      status,
      note: `Subscription ${status} via ${view.eventType}; access removed.`,
    });
  }
  return ack(view, status === "canceled" ? "subscription_canceled_access_removed" : "subscription_past_due_access_suspended");
}

function onRefund(view: CreemEventView, deps: CreemWebhookDeps): CreemWebhookResult {
  const record =
    (view.orderId ? deps.fulfillmentStore.findByOrderId(view.orderId) : null) ??
    (view.subscriptionId ? deps.fulfillmentStore.findBySubscriptionId(view.subscriptionId) : null) ??
    (view.transactionId ? deps.fulfillmentStore.get(view.transactionId) : null);
  if (!record || !record.paymentIdentity) {
    deps.notifySupport?.(
      `Creem refund without matching fulfillment (${view.eventId})`,
      `Refund for order ${view.orderId ?? "?"} / subscription ${view.subscriptionId ?? "?"} / customer ${view.customerEmail ?? "?"} has no local fulfillment record. Reconcile manually.`
    );
    return ack(view, "refund_unmatched_support_notified");
  }
  if (record.status === "refunded") return ack(view, "duplicate_ignored");

  // Reverse the ledger claim exactly once (status transition is the guard).
  const claim = deps.ledger.getClaim(record.paymentIdentity);
  if (claim && claim.status === "settled") {
    const reserve =
      typeof claim.metadata?.disputeReserveMicroUsd === "number"
        ? claim.metadata.disputeReserveMicroUsd
        : calculateDisputeReserveMicroUsd(claim.amountMicroUsd);
    const creditAccount =
      typeof claim.metadata?.creditAccount === "string"
        ? claim.metadata.creditAccount
        : "revenue:software_subscription";
    const entries: LedgerEntryInput[] = [
      { account: creditAccount, direction: "DEBIT", amountMicroUsd: claim.amountMicroUsd, note: `Creem refund reversal ${view.eventId}` },
      { account: "asset:card_mor", direction: "CREDIT", amountMicroUsd: claim.amountMicroUsd, note: `Creem refund ${record.paymentIdentity}` },
    ];
    if (reserve > 0) {
      entries.push(
        { account: "liability:dispute_reserve", direction: "DEBIT", amountMicroUsd: reserve, note: "Release dispute reserve on refund" },
        { account: "expense:dispute_reserve_provision", direction: "CREDIT", amountMicroUsd: reserve, note: "Reverse dispute reserve provision" }
      );
    }
    const internals = deps.ledger as unknown as {
      db?: { prepare: (sql: string) => { run: (...args: unknown[]) => unknown } };
      markRefunded?: (id: string, metadata?: Record<string, unknown>) => boolean;
    };
    const meta = { ...(claim.metadata ?? {}), refundedAt: new Date().toISOString(), refundEventId: view.eventId };
    if (typeof internals.markRefunded === "function") {
      internals.markRefunded(record.paymentIdentity, meta);
    } else if (internals.db) {
      internals.db
        .prepare("UPDATE payment_claims SET status='refunded', metadata_json=?, updated_at=? WHERE payment_identity=?")
        .run(JSON.stringify(meta), new Date().toISOString(), record.paymentIdentity);
    }
    deps.ledger.recordJournalEntry({
      paymentIdentity: record.paymentIdentity,
      entries,
      note: `Creem refund reversal for ${record.paymentIdentity}`,
    });
  }

  // Fulfillment clawback.
  if (record.kind === "credits" && record.apiKeyHash) {
    deps.creditStore.clawbackCardPurchase({
      referenceId: record.referenceId,
      apiKeyHash: record.apiKeyHash,
    });
  }
  if (record.kind === "subscription" && record.customerEmail) {
    deps.alertStore.deactivateSubscription(`email:${record.customerEmail}`);
  }
  deps.fulfillmentStore.upsert({
    ...record,
    status: "refunded",
    note: `Refunded via Creem refund.created ${view.eventId}; unused credits/access removed.`,
  });
  return ack(view, "refund_processed");
}

function notifyPending(
  view: CreemEventView,
  product: CardCheckoutProduct,
  referenceId: string,
  deps: CreemWebhookDeps
): void {
  deps.notifySupport?.(
    `BaseGuard pending activation: ${product.name} (${referenceId})`,
    [
      `Customer: ${view.customerEmail ?? "unknown"}`,
      `Product: ${product.name} (${product.creemProductId})`,
      `Order/reference: ${referenceId}`,
      `Action: activate manually (issue/credit API key, or collect token to audit for the signed report) and reply to the customer from support@baseguard.xyz.`,
    ].join("\n")
  );
}

/** Express handler; mount with express.raw so the signature sees raw bytes. */
export function createCreemWebhookHandler(deps: CreemWebhookDeps) {
  return (req: Request, res: Response): void => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from("");
    const signature = req.header("creem-signature") ?? undefined;
    const result = handleCreemWebhook(rawBody, signature, deps);
    res.status(result.statusCode).json(result.body);
  };
}
