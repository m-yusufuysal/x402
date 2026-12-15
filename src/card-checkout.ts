import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import type Database from "better-sqlite3";
import {
  type LedgerEntryInput,
  type PaymentClaimStatus,
  type PaymentLedger,
  type PaymentPurpose,
} from "./payment-ledger.js";

export type CardCheckoutMode = "sandbox" | "live";
export type CardCheckoutProvider = "creem" | "dodo";
export type CardProductType =
  | "non_transferable_service_credit"
  | "software_subscription"
  | "automated_security_report";
export type CardWebhookEventType =
  | "checkout.completed"
  | "subscription.canceled"
  | "charge.refunded";

export const DEFAULT_CARD_DESCRIPTOR = "BASEGUARD API SECURITY" as const;
export const DISPUTE_RESERVE_BPS = 500; // 5.00% rolling dispute reserve
const SANDBOX_FALLBACK_WEBHOOK_SECRET = "whsec_sandbox_baseguard_local_only";

export interface CardCheckoutConfig {
  enabled: boolean;
  mode: CardCheckoutMode;
  provider: CardCheckoutProvider;
  categoryApproved: boolean;
  webhookSecret: string | null;
  descriptor: string;
}

export interface CardCheckoutProduct {
  id: string;
  name: string;
  description: string;
  productType: CardProductType;
  billingInterval: "one_time" | "monthly";
  amountMicroUsd: number;
  priceUsd: string;
  creditAccount:
    | "liability:prepaid_credits"
    | "revenue:software_subscription"
    | "revenue:automated_security_report";
  purpose: PaymentPurpose;
  transferable: false;
  refundable: true;
  disputeReserveBps: number;
}

export const CARD_CHECKOUT_PRODUCTS: Readonly<Record<string, CardCheckoutProduct>> = Object.freeze({
  credits_10: {
    id: "credits_10",
    name: "BaseGuard API Credits — $10 Pack",
    description:
      "Non-transferable metered API service credits for automated Web3 & MCP security endpoints. Zero stored-value or escrow.",
    productType: "non_transferable_service_credit",
    billingInterval: "one_time",
    amountMicroUsd: 10_000_000,
    priceUsd: "$10",
    creditAccount: "liability:prepaid_credits",
    purpose: "credits",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
  credits_25: {
    id: "credits_25",
    name: "BaseGuard API Credits — $25 Pack",
    description:
      "Non-transferable metered API service credits for automated Web3 & MCP security endpoints. Zero stored-value or escrow.",
    productType: "non_transferable_service_credit",
    billingInterval: "one_time",
    amountMicroUsd: 25_000_000,
    priceUsd: "$25",
    creditAccount: "liability:prepaid_credits",
    purpose: "credits",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
  credits_50: {
    id: "credits_50",
    name: "BaseGuard API Credits — $50 Pack",
    description:
      "Non-transferable metered API service credits for automated Web3 & MCP security endpoints. Zero stored-value or escrow.",
    productType: "non_transferable_service_credit",
    billingInterval: "one_time",
    amountMicroUsd: 50_000_000,
    priceUsd: "$50",
    creditAccount: "liability:prepaid_credits",
    purpose: "credits",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
  alerts_19: {
    id: "alerts_19",
    name: "BaseGuard Automated Security Alerts — Starter ($19/mo)",
    description:
      "Automated SaaS security monitoring and real-time webhook/bot alert subscription. Cancel anytime in 1 click.",
    productType: "software_subscription",
    billingInterval: "monthly",
    amountMicroUsd: 19_000_000,
    priceUsd: "$19",
    creditAccount: "revenue:software_subscription",
    purpose: "telegram-pro",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
  alerts_29: {
    id: "alerts_29",
    name: "BaseGuard Automated Security Alerts — Pro ($29/mo)",
    description:
      "Automated SaaS security monitoring with priority webhook/bot alerts and expanded watchlists. Cancel anytime in 1 click.",
    productType: "software_subscription",
    billingInterval: "monthly",
    amountMicroUsd: 29_000_000,
    priceUsd: "$29",
    creditAccount: "revenue:software_subscription",
    purpose: "telegram-pro",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
  security_report_49: {
    id: "security_report_49",
    name: "BaseGuard Signed Security Report ($49)",
    description:
      "Automated, deterministic Ed25519-signed smart contract & MCP security report artifact. Pure software output; not human consulting or financial advice.",
    productType: "automated_security_report",
    billingInterval: "one_time",
    amountMicroUsd: 49_000_000,
    priceUsd: "$49",
    creditAccount: "revenue:automated_security_report",
    purpose: "api_call",
    transferable: false,
    refundable: true,
    disputeReserveBps: DISPUTE_RESERVE_BPS,
  },
});

export class CardCheckoutConfigError extends Error {
  public readonly code: "LIVE_MODE_NOT_APPROVED" | "WEBHOOK_SECRET_REQUIRED" | "INVALID_CONFIG";
  public readonly statusCode: number;

  constructor(
    code: "LIVE_MODE_NOT_APPROVED" | "WEBHOOK_SECRET_REQUIRED" | "INVALID_CONFIG",
    message: string,
    statusCode = 503
  ) {
    super(message);
    this.name = "CardCheckoutConfigError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function calculateDisputeReserveMicroUsd(amountMicroUsd: number): number {
  if (!Number.isFinite(amountMicroUsd) || amountMicroUsd <= 0) {
    return 0;
  }
  return Math.ceil(amountMicroUsd * 0.05);
}

/**
 * Resolves card checkout MoR configuration from environment variables.
 *
 * Security invariants:
 * - `CARD_CHECKOUT_ENABLED` defaults to `false` (disabled).
 * - `CARD_CHECKOUT_MODE` defaults to `"sandbox"`.
 * - Fail-closed if `enabled === true` AND `mode === "live"` without BOTH
 *   `CARD_MOR_CATEGORY_APPROVED=true` AND a non-empty `CARD_CHECKOUT_WEBHOOK_SECRET`.
 */
export function resolveCardCheckoutConfig(
  env: NodeJS.ProcessEnv = process.env
): CardCheckoutConfig {
  const enabled = (env.CARD_CHECKOUT_ENABLED ?? "false").trim().toLowerCase() === "true";

  const rawMode = (env.CARD_CHECKOUT_MODE ?? "sandbox").trim().toLowerCase();
  if (rawMode !== "sandbox" && rawMode !== "live") {
    throw new CardCheckoutConfigError(
      "INVALID_CONFIG",
      `Invalid CARD_CHECKOUT_MODE "${rawMode}": expected "sandbox" or "live"`
    );
  }
  const mode: CardCheckoutMode = rawMode;

  const rawProvider = (env.CARD_CHECKOUT_PROVIDER ?? "creem").trim().toLowerCase();
  if (rawProvider !== "creem" && rawProvider !== "dodo") {
    throw new CardCheckoutConfigError(
      "INVALID_CONFIG",
      `Invalid CARD_CHECKOUT_PROVIDER "${rawProvider}": expected "creem" or "dodo"`
    );
  }
  const provider: CardCheckoutProvider = rawProvider;

  const categoryApproved =
    (env.CARD_MOR_CATEGORY_APPROVED ?? "false").trim().toLowerCase() === "true";

  const rawSecret = (env.CARD_CHECKOUT_WEBHOOK_SECRET ?? "").trim();
  const webhookSecret = rawSecret.length > 0 ? rawSecret : null;

  const rawDescriptor = (env.CARD_CHECKOUT_DESCRIPTOR ?? DEFAULT_CARD_DESCRIPTOR).trim();
  const descriptor = rawDescriptor.length > 0 ? rawDescriptor.slice(0, 22) : DEFAULT_CARD_DESCRIPTOR;

  if (enabled && mode === "live") {
    if (!categoryApproved) {
      throw new CardCheckoutConfigError(
        "LIVE_MODE_NOT_APPROVED",
        "Fail-closed: CARD_CHECKOUT_MODE=live requires explicit CARD_MOR_CATEGORY_APPROVED=true after MoR underwriting approval."
      );
    }
    if (!webhookSecret || webhookSecret === SANDBOX_FALLBACK_WEBHOOK_SECRET) {
      throw new CardCheckoutConfigError(
        "WEBHOOK_SECRET_REQUIRED",
        "Fail-closed: CARD_CHECKOUT_MODE=live requires a live CARD_CHECKOUT_WEBHOOK_SECRET."
      );
    }
  }

  return {
    enabled,
    mode,
    provider,
    categoryApproved,
    webhookSecret,
    descriptor,
  };
}

export function buildCardWebhookPayload(input: {
  eventId: string;
  type: CardWebhookEventType;
  productId: string;
  amountMicroUsd: number;
  beneficiaryId: string;
}): string {
  return [
    input.eventId.trim(),
    input.type,
    input.productId.trim(),
    String(Math.round(input.amountMicroUsd)),
    input.beneficiaryId.trim(),
  ].join(":");
}

export function computeCardWebhookSignature(payload: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

export function verifyCardWebhookSignature(
  payload: string,
  signature: string,
  secret: string
): boolean {
  if (!payload || !signature || !secret) return false;
  const cleaned = signature.trim().replace(/^sha256=/i, "");
  if (!/^[a-f0-9]+$/i.test(cleaned)) return false;

  const expectedHex = computeCardWebhookSignature(payload, secret);
  const providedBuf = Buffer.from(cleaned.toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), "utf8");

  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

export interface CreateSandboxSessionInput {
  productId: string;
  customerEmail: string;
  beneficiaryId: string;
}

export interface SandboxCheckoutSession {
  sessionId: string;
  provider: CardCheckoutProvider;
  mode: CardCheckoutMode;
  productId: string;
  productType: CardProductType;
  amountMicroUsd: number;
  priceUsd: string;
  disputeReserveMicroUsd: number;
  customerEmail: string;
  beneficiaryId: string;
  descriptor: string;
  checkoutUrl: string;
  createdAt: string;
  expiresAt: string;
}

export interface HandleWebhookEventInput {
  eventId: string;
  type: CardWebhookEventType;
  productId: string;
  amountMicroUsd: number;
  beneficiaryId: string;
  signature: string;
  subscriptionId?: string;
  sessionId?: string;
}

export interface RequestNoQuestionsRefundInput {
  eventId: string;
  reason: string;
}

export interface CancelSubscriptionOneClickInput {
  subscriptionId: string;
}

export interface CardSubscriptionRecord {
  subscriptionId: string;
  provider: CardCheckoutProvider;
  productId: string;
  beneficiaryId: string;
  paymentIdentity: string;
  status: "active" | "canceled";
  createdAt: string;
  canceledAt: string | null;
  cancelMethod: "one_click" | "webhook" | null;
}

export type CardCheckoutErrorResult = {
  ok: false;
  statusCode: number;
  code:
    | "FEATURE_DISABLED"
    | "LIVE_MODE_NOT_APPROVED"
    | "WEBHOOK_SECRET_REQUIRED"
    | "SANDBOX_ONLY"
    | "INVALID_INPUT"
    | "UNKNOWN_PRODUCT"
    | "AMOUNT_MISMATCH"
    | "INVALID_SIGNATURE"
    | "REPLAY_BLOCKED"
    | "PAYMENT_NOT_FOUND"
    | "ALREADY_REFUNDED"
    | "INVALID_STATE"
    | "SUBSCRIPTION_NOT_FOUND";
  error: string;
  existingStatus?: PaymentClaimStatus;
  paymentIdentity?: string;
};

export type CreateSandboxSessionResult =
  | { ok: true; statusCode: 201; session: SandboxCheckoutSession }
  | CardCheckoutErrorResult;

export type HandleWebhookEventResult =
  | {
      ok: true;
      statusCode: 200;
      eventId: string;
      type: CardWebhookEventType;
      paymentIdentity: string;
      txGroupId?: string;
      productId: string;
      productType: CardProductType;
      amountMicroUsd: number;
      disputeReserveMicroUsd: number;
      subscriptionId?: string;
    }
  | CardCheckoutErrorResult;

export type RequestRefundResult =
  | {
      ok: true;
      statusCode: 200;
      paymentIdentity: string;
      status: "refunded";
      refundedMicroUsd: number;
      releasedReserveMicroUsd: number;
      txGroupId: string;
      reason: string;
    }
  | CardCheckoutErrorResult;

export type CancelSubscriptionResult =
  | {
      ok: true;
      statusCode: 200;
      subscription: CardSubscriptionRecord;
      alreadyCanceled: boolean;
    }
  | CardCheckoutErrorResult;

interface PaymentLedgerInternals {
  db?: Database.Database;
  markRefunded?: (paymentIdentity: string, metadata?: Record<string, unknown>) => boolean;
}

export class CardCheckoutManager {
  private readonly ledger: PaymentLedger;
  private readonly config: CardCheckoutConfig;
  private readonly sessions = new Map<string, SandboxCheckoutSession>();
  private readonly subscriptions = new Map<string, CardSubscriptionRecord>();

  constructor(
    ledger: PaymentLedger,
    config: CardCheckoutConfig = resolveCardCheckoutConfig()
  ) {
    this.ledger = ledger;
    this.config = { ...config };
  }

  getConfig(): Readonly<CardCheckoutConfig> {
    return Object.freeze({ ...this.config });
  }

  getProducts(): ReadonlyArray<CardCheckoutProduct> {
    return Object.values(CARD_CHECKOUT_PRODUCTS);
  }

  getSubscription(subscriptionId: string): CardSubscriptionRecord | null {
    return this.subscriptions.get(subscriptionId) ?? null;
  }

  toCardPaymentIdentity(eventId: string): string {
    return `card:${this.config.provider}:${eventId.trim().toLowerCase()}`;
  }

  private checkOperationalGate(): CardCheckoutErrorResult | null {
    if (!this.config.enabled) {
      return {
        ok: false,
        statusCode: 503,
        code: "FEATURE_DISABLED",
        error: "Card checkout is disabled (CARD_CHECKOUT_ENABLED=false).",
      };
    }

    if (this.config.mode === "live") {
      if (!this.config.categoryApproved) {
        return {
          ok: false,
          statusCode: 503,
          code: "LIVE_MODE_NOT_APPROVED",
          error:
            "Fail-closed: CARD_CHECKOUT_MODE=live requires explicit CARD_MOR_CATEGORY_APPROVED=true.",
        };
      }
      if (
        !this.config.webhookSecret ||
        this.config.webhookSecret === SANDBOX_FALLBACK_WEBHOOK_SECRET
      ) {
        return {
          ok: false,
          statusCode: 503,
          code: "WEBHOOK_SECRET_REQUIRED",
          error:
            "Fail-closed: CARD_CHECKOUT_MODE=live requires a live CARD_CHECKOUT_WEBHOOK_SECRET.",
        };
      }
    }

    return null;
  }

  private getEffectiveWebhookSecret(): string | null {
    if (this.config.webhookSecret && this.config.webhookSecret.trim().length > 0) {
      return this.config.webhookSecret.trim();
    }
    if (this.config.mode === "sandbox") {
      return SANDBOX_FALLBACK_WEBHOOK_SECRET;
    }
    return null;
  }

  private markClaimStatusRefunded(
    paymentIdentity: string,
    existingMetadata: Record<string, unknown> | null,
    reason: string
  ): void {
    const internals = this.ledger as unknown as PaymentLedgerInternals;
    const mergedMetadata: Record<string, unknown> = {
      ...(existingMetadata ?? {}),
      refundedAt: new Date().toISOString(),
      refundReason: reason,
      refundPolicy: "no_questions_asked_refund_first",
    };

    if (typeof internals.markRefunded === "function") {
      internals.markRefunded(paymentIdentity, mergedMetadata);
      return;
    }

    if (!internals.db) {
      throw new Error(
        "[CardCheckoutManager] Unable to update payment_claims status to refunded: SQLite handle unavailable."
      );
    }

    const now = new Date().toISOString();
    internals.db
      .prepare(
        `UPDATE payment_claims
         SET status = 'refunded',
             metadata_json = ?,
             updated_at = ?
         WHERE payment_identity = ?`
      )
      .run(JSON.stringify(mergedMetadata), now, paymentIdentity);
  }

  createSandboxSession(input: CreateSandboxSessionInput): CreateSandboxSessionResult {
    const gateError = this.checkOperationalGate();
    if (gateError) return gateError;

    if (this.config.mode !== "sandbox") {
      return {
        ok: false,
        statusCode: 400,
        code: "SANDBOX_ONLY",
        error: "createSandboxSession is only permitted when CARD_CHECKOUT_MODE=sandbox.",
      };
    }

    const productId = input.productId?.trim();
    const customerEmail = input.customerEmail?.trim().toLowerCase();
    const beneficiaryId = input.beneficiaryId?.trim();

    if (!productId || !customerEmail || !customerEmail.includes("@") || !beneficiaryId) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_INPUT",
        error: "productId, valid customerEmail, and beneficiaryId are required.",
      };
    }

    const product = CARD_CHECKOUT_PRODUCTS[productId];
    if (!product) {
      return {
        ok: false,
        statusCode: 400,
        code: "UNKNOWN_PRODUCT",
        error: `Unknown card checkout productId: "${productId}".`,
      };
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 30 * 60 * 1000);
    const sessionId = `cs_sandbox_${this.config.provider}_${crypto.randomBytes(8).toString("hex")}`;
    const disputeReserveMicroUsd = calculateDisputeReserveMicroUsd(product.amountMicroUsd);

    const session: SandboxCheckoutSession = {
      sessionId,
      provider: this.config.provider,
      mode: this.config.mode,
      productId: product.id,
      productType: product.productType,
      amountMicroUsd: product.amountMicroUsd,
      priceUsd: product.priceUsd,
      disputeReserveMicroUsd,
      customerEmail,
      beneficiaryId,
      descriptor: this.config.descriptor,
      checkoutUrl: `https://sandbox.${this.config.provider}.local/checkout/${sessionId}`,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    };

    this.sessions.set(sessionId, session);
    return { ok: true, statusCode: 201, session };
  }

  handleWebhookEvent(input: HandleWebhookEventInput): HandleWebhookEventResult {
    const gateError = this.checkOperationalGate();
    if (gateError) return gateError;

    const eventId = input.eventId?.trim();
    const productId = input.productId?.trim();
    const beneficiaryId = input.beneficiaryId?.trim();
    const amountMicroUsd = Math.round(input.amountMicroUsd);

    if (
      !eventId ||
      !productId ||
      !beneficiaryId ||
      !Number.isFinite(amountMicroUsd) ||
      amountMicroUsd <= 0
    ) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_INPUT",
        error: "eventId, productId, beneficiaryId, and positive amountMicroUsd are required.",
      };
    }

    const secret = this.getEffectiveWebhookSecret();
    if (!secret) {
      return {
        ok: false,
        statusCode: 503,
        code: "WEBHOOK_SECRET_REQUIRED",
        error: "Webhook secret is not configured.",
      };
    }

    const payload = buildCardWebhookPayload({
      eventId,
      type: input.type,
      productId,
      amountMicroUsd,
      beneficiaryId,
    });

    if (!verifyCardWebhookSignature(payload, input.signature, secret)) {
      return {
        ok: false,
        statusCode: 401,
        code: "INVALID_SIGNATURE",
        error: "Invalid HMAC-SHA256 webhook signature.",
      };
    }

    const product = CARD_CHECKOUT_PRODUCTS[productId];
    if (!product) {
      return {
        ok: false,
        statusCode: 400,
        code: "UNKNOWN_PRODUCT",
        error: `Unknown card checkout productId: "${productId}".`,
      };
    }

    if (input.type === "subscription.canceled") {
      const subId = input.subscriptionId?.trim();
      if (!subId) {
        return {
          ok: false,
          statusCode: 400,
          code: "INVALID_INPUT",
          error: "subscriptionId is required for subscription.canceled events.",
        };
      }
      const existing = this.subscriptions.get(subId);
      if (existing && existing.status !== "canceled") {
        existing.status = "canceled";
        existing.canceledAt = new Date().toISOString();
        existing.cancelMethod = "webhook";
      }
      return {
        ok: true,
        statusCode: 200,
        eventId,
        type: input.type,
        paymentIdentity: this.toCardPaymentIdentity(eventId),
        productId: product.id,
        productType: product.productType,
        amountMicroUsd,
        disputeReserveMicroUsd: calculateDisputeReserveMicroUsd(amountMicroUsd),
        subscriptionId: subId,
      };
    }

    if (input.type === "charge.refunded") {
      const refund = this.requestNoQuestionsRefund({
        eventId,
        reason: "mor_webhook_charge_refunded",
      });
      if (!refund.ok) {
        return refund;
      }
      return {
        ok: true,
        statusCode: 200,
        eventId,
        type: input.type,
        paymentIdentity: refund.paymentIdentity,
        txGroupId: refund.txGroupId,
        productId: product.id,
        productType: product.productType,
        amountMicroUsd: refund.refundedMicroUsd,
        disputeReserveMicroUsd: refund.releasedReserveMicroUsd,
      };
    }

    // checkout.completed — claim-before-deliver with balanced double-entry
    if (amountMicroUsd !== product.amountMicroUsd) {
      return {
        ok: false,
        statusCode: 400,
        code: "AMOUNT_MISMATCH",
        error: `Webhook amountMicroUsd (${amountMicroUsd}) does not match product "${product.id}" price (${product.amountMicroUsd}).`,
      };
    }

    const paymentIdentity = this.toCardPaymentIdentity(eventId);
    const disputeReserveMicroUsd = calculateDisputeReserveMicroUsd(amountMicroUsd);

    const claim = this.ledger.claimPayment({
      paymentIdentity,
      rail: "card_mor",
      purpose: product.purpose,
      beneficiary: beneficiaryId,
      amountMicroUsd,
      idempotencyKey: paymentIdentity,
      metadata: {
        provider: this.config.provider,
        mode: this.config.mode,
        productId: product.id,
        productType: product.productType,
        creditAccount: product.creditAccount,
        descriptor: this.config.descriptor,
        disputeReserveMicroUsd,
        sessionId: input.sessionId ?? null,
      },
    });

    if (!claim.ok) {
      return {
        ok: false,
        statusCode: 409,
        code: "REPLAY_BLOCKED",
        error: `Webhook event "${eventId}" already processed (${claim.reason}).`,
        existingStatus: claim.existingStatus,
        paymentIdentity,
      };
    }

    const entries: LedgerEntryInput[] = [
      {
        account: "asset:card_mor",
        direction: "DEBIT",
        amountMicroUsd,
        note: `Card MoR (${this.config.provider}) checkout.completed for ${product.id}`,
      },
      {
        account: product.creditAccount,
        direction: "CREDIT",
        amountMicroUsd,
        note: `${product.productType} fulfillment for ${beneficiaryId}`,
      },
      {
        account: "expense:dispute_reserve_provision",
        direction: "DEBIT",
        amountMicroUsd: disputeReserveMicroUsd,
        note: `5% rolling dispute reserve provision (${DISPUTE_RESERVE_BPS} bps)`,
      },
      {
        account: "liability:dispute_reserve",
        direction: "CREDIT",
        amountMicroUsd: disputeReserveMicroUsd,
        note: `5% rolling dispute reserve held for ${paymentIdentity}`,
      },
    ];

    const finalized = this.ledger.finalizePayment({
      paymentIdentity,
      amountMicroUsd,
      reconciliationStage: "authorized",
      entries,
      beneficiary: beneficiaryId,
      purpose: product.purpose,
    });

    let subscriptionId: string | undefined;
    if (product.productType === "software_subscription") {
      subscriptionId =
        input.subscriptionId?.trim() ||
        `sub_${this.config.mode}_${this.config.provider}_${crypto.randomBytes(6).toString("hex")}`;
      this.subscriptions.set(subscriptionId, {
        subscriptionId,
        provider: this.config.provider,
        productId: product.id,
        beneficiaryId,
        paymentIdentity,
        status: "active",
        createdAt: new Date().toISOString(),
        canceledAt: null,
        cancelMethod: null,
      });
    }

    return {
      ok: true,
      statusCode: 200,
      eventId,
      type: input.type,
      paymentIdentity,
      txGroupId: finalized.txGroupId,
      productId: product.id,
      productType: product.productType,
      amountMicroUsd,
      disputeReserveMicroUsd,
      subscriptionId,
    };
  }

  requestNoQuestionsRefund(input: RequestNoQuestionsRefundInput): RequestRefundResult {
    const gateError = this.checkOperationalGate();
    if (gateError) return gateError;

    const eventId = input.eventId?.trim();
    const reason = input.reason?.trim() || "customer_requested_no_questions_refund";

    if (!eventId) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_INPUT",
        error: "eventId is required.",
      };
    }

    const paymentIdentity = this.toCardPaymentIdentity(eventId);
    const claim = this.ledger.getClaim(paymentIdentity);
    if (!claim) {
      return {
        ok: false,
        statusCode: 404,
        code: "PAYMENT_NOT_FOUND",
        error: `No settled card checkout payment found for eventId "${eventId}".`,
        paymentIdentity,
      };
    }

    if (claim.status === "refunded") {
      return {
        ok: false,
        statusCode: 409,
        code: "ALREADY_REFUNDED",
        error: `Payment "${paymentIdentity}" has already been refunded.`,
        existingStatus: claim.status,
        paymentIdentity,
      };
    }

    if (claim.status !== "settled") {
      return {
        ok: false,
        statusCode: 409,
        code: "INVALID_STATE",
        error: `Cannot refund payment "${paymentIdentity}" in status "${claim.status}".`,
        existingStatus: claim.status,
        paymentIdentity,
      };
    }

    const metaCreditAccount =
      typeof claim.metadata?.creditAccount === "string" ? claim.metadata.creditAccount : null;
    const reversalDebitAccount =
      metaCreditAccount ??
      (claim.purpose === "credits"
        ? "liability:prepaid_credits"
        : claim.purpose === "telegram-pro"
          ? "revenue:software_subscription"
          : "revenue:automated_security_report");

    const disputeReserveMicroUsd =
      typeof claim.metadata?.disputeReserveMicroUsd === "number" &&
      Number.isInteger(claim.metadata.disputeReserveMicroUsd) &&
      claim.metadata.disputeReserveMicroUsd >= 0
        ? claim.metadata.disputeReserveMicroUsd
        : calculateDisputeReserveMicroUsd(claim.amountMicroUsd);

    const reversalEntries: LedgerEntryInput[] = [
      {
        account: reversalDebitAccount,
        direction: "DEBIT",
        amountMicroUsd: claim.amountMicroUsd,
        note: `No-questions refund reversal (${reason})`,
      },
      {
        account: "asset:card_mor",
        direction: "CREDIT",
        amountMicroUsd: claim.amountMicroUsd,
        note: `Card MoR refund issued for ${paymentIdentity}`,
      },
    ];

    if (disputeReserveMicroUsd > 0) {
      reversalEntries.push(
        {
          account: "liability:dispute_reserve",
          direction: "DEBIT",
          amountMicroUsd: disputeReserveMicroUsd,
          note: `Release 5% dispute reserve on refund for ${paymentIdentity}`,
        },
        {
          account: "expense:dispute_reserve_provision",
          direction: "CREDIT",
          amountMicroUsd: disputeReserveMicroUsd,
          note: `Reverse 5% dispute reserve provision on refund`,
        }
      );
    }

    this.markClaimStatusRefunded(paymentIdentity, claim.metadata, reason);
    const journal = this.ledger.recordJournalEntry({
      paymentIdentity,
      entries: reversalEntries,
      note: `Refund reversal for ${paymentIdentity}: ${reason}`,
    });

    return {
      ok: true,
      statusCode: 200,
      paymentIdentity,
      status: "refunded",
      refundedMicroUsd: claim.amountMicroUsd,
      releasedReserveMicroUsd: disputeReserveMicroUsd,
      txGroupId: journal.txGroupId,
      reason,
    };
  }

  cancelSubscriptionOneClick(
    input: CancelSubscriptionOneClickInput
  ): CancelSubscriptionResult {
    const gateError = this.checkOperationalGate();
    if (gateError) return gateError;

    const subscriptionId = input.subscriptionId?.trim();
    if (!subscriptionId) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_INPUT",
        error: "subscriptionId is required.",
      };
    }

    const sub = this.subscriptions.get(subscriptionId);
    if (!sub) {
      return {
        ok: false,
        statusCode: 404,
        code: "SUBSCRIPTION_NOT_FOUND",
        error: `Subscription "${subscriptionId}" not found.`,
      };
    }

    if (sub.status === "canceled") {
      return {
        ok: true,
        statusCode: 200,
        subscription: { ...sub },
        alreadyCanceled: true,
      };
    }

    sub.status = "canceled";
    sub.canceledAt = new Date().toISOString();
    sub.cancelMethod = "one_click";

    return {
      ok: true,
      statusCode: 200,
      subscription: { ...sub },
      alreadyCanceled: false,
    };
  }
}

/**
 * Optional Express router for mounting card checkout routes behind the
 * `CARD_CHECKOUT_ENABLED` feature flag. When disabled, every route returns
 * HTTP 503 `FEATURE_DISABLED` with zero side effects.
 */
export function createCardCheckoutRouter(manager: CardCheckoutManager): Router {
  const router = Router();

  router.use((_req: Request, res: Response, next) => {
    const cfg = manager.getConfig();
    if (!cfg.enabled) {
      res.status(503).json({
        ok: false,
        code: "FEATURE_DISABLED",
        error: "Card checkout is disabled (CARD_CHECKOUT_ENABLED=false).",
      });
      return;
    }
    next();
  });

  router.get("/products", (_req: Request, res: Response) => {
    res.json({
      ok: true,
      mode: manager.getConfig().mode,
      provider: manager.getConfig().provider,
      descriptor: manager.getConfig().descriptor,
      products: manager.getProducts(),
    });
  });

  router.post("/sessions", (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Partial<CreateSandboxSessionInput>;
    const result = manager.createSandboxSession({
      productId: String(body.productId ?? ""),
      customerEmail: String(body.customerEmail ?? ""),
      beneficiaryId: String(body.beneficiaryId ?? ""),
    });
    res.status(result.statusCode).json(result);
  });

  router.post("/webhooks", (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Partial<HandleWebhookEventInput>;
    const headerSig = req.header("x-card-signature") ?? "";
    const result = manager.handleWebhookEvent({
      eventId: String(body.eventId ?? ""),
      type: (body.type ?? "checkout.completed") as CardWebhookEventType,
      productId: String(body.productId ?? ""),
      amountMicroUsd: Number(body.amountMicroUsd ?? 0),
      beneficiaryId: String(body.beneficiaryId ?? ""),
      signature: String(body.signature ?? headerSig),
      subscriptionId: body.subscriptionId,
      sessionId: body.sessionId,
    });
    res.status(result.statusCode).json(result);
  });

  router.post("/refunds", (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Partial<RequestNoQuestionsRefundInput>;
    const result = manager.requestNoQuestionsRefund({
      eventId: String(body.eventId ?? ""),
      reason: String(body.reason ?? "customer_requested_no_questions_refund"),
    });
    res.status(result.statusCode).json(result);
  });

  router.post("/subscriptions/:subscriptionId/cancel", (req: Request, res: Response) => {
    const result = manager.cancelSubscriptionOneClick({
      subscriptionId: String(req.params.subscriptionId ?? ""),
    });
    res.status(result.statusCode).json(result);
  });

  return router;
}

/**
 * Creem hosted checkout links (live store "BaseGuard", created 2026-12-15).
 * Payments start only after Creem store review approval, so every public
 * surface gates these links behind CREEM_CHECKOUT_ENABLED (default off).
 * Flip CREEM_CHECKOUT_ENABLED=true in Railway after approval — no code change.
 */
export interface CreemCheckoutProduct {
  id: "alerts_19" | "alerts_29" | "signed_report_79" | "api_credits_20";
  label: string;
  priceLabel: string;
  checkoutUrl: string;
}

export const CREEM_CHECKOUT_PRODUCTS: ReadonlyArray<CreemCheckoutProduct> = Object.freeze([
  {
    id: "alerts_19",
    label: "Alerts Starter",
    priceLabel: "$19/mo",
    checkoutUrl: "https://www.creem.io/payment/prod_6Z4K2YfgzJnfqIUifGDV0F",
  },
  {
    id: "alerts_29",
    label: "Alerts + Radar Pro",
    priceLabel: "$29/mo",
    checkoutUrl: "https://www.creem.io/payment/prod_5swsHGO5W7xwzGDChm41HN",
  },
  {
    id: "signed_report_79",
    label: "Signed Token-Risk Report",
    priceLabel: "$79",
    checkoutUrl: "https://www.creem.io/payment/prod_2hEJ8s2QHNmB8mUs6NWlZQ",
  },
  {
    id: "api_credits_20",
    label: "API Credits",
    priceLabel: "$20",
    checkoutUrl: "https://www.creem.io/payment/prod_1MJJF1lSNLLMTfrCgl4hCH",
  },
]);

export function isCreemCheckoutEnabled(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  return (env.CREEM_CHECKOUT_ENABLED ?? "false").trim().toLowerCase() === "true";
}

/**
 * Renders Creem checkout buttons for the given product ids.
 * Returns an empty string while CREEM_CHECKOUT_ENABLED is off, so pages
 * keep showing the "card checkout is not open yet" note instead.
 */
export function renderCreemCheckoutButtonsHtml(
  productIds: ReadonlyArray<CreemCheckoutProduct["id"]>,
  env: NodeJS.ProcessEnv = process.env
): string {
  if (!isCreemCheckoutEnabled(env)) return "";
  const buttons = CREEM_CHECKOUT_PRODUCTS.filter((p) =>
    productIds.includes(p.id)
  )
    .map(
      (p) =>
        `<a class="btn btn-gold" href="${p.checkoutUrl}" target="_blank" rel="noopener noreferrer" style="display:inline-block;margin:6px 8px 0 0;">${p.label} — ${p.priceLabel} (card)</a>`
    )
    .join("\n");
  if (!buttons) return "";
  return `<div class="creem-checkout" style="margin-top:10px;">${buttons}<div style="font-size:0.78rem;margin-top:6px;">Secure card checkout via Creem (merchant of record). Cancel anytime; see <a href="/refund">refund policy</a>.</div></div>`;
}
