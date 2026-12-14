import { createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Express, Request, Response } from "express";
import { z } from "zod";
import { hashApiKey, type PrepaidCreditStore } from "./credits.js";
import { resolvePersistentFilePath } from "./storage.js";
import {
  assertSafePublicUrl,
  assertSafePublicUrlWithDns,
  type DnsLookupFn,
} from "./suite-services.js";
import { runCexArbScanner, runPerpFundingRadar } from "./cex-trading-services.js";
import { runPerpLiquidationRadar, runPolymarketArbDetector } from "./p1-alpha-services.js";

// =============================================================================
// BaseGuard Webhook / Event Subscription Engine
// - Authenticated via Prepaid X-API-Key (requires balance >= $0.05 to subscribe)
// - Strict SSRF protection (HTTPS only, blocks loopback, RFC1918, link-local, .internal)
// - HMAC-SHA256 signed deliveries (X-BaseGuard-Webhook-Signature)
// - $0.002 (2,000 micro-USD) deducted per delivered event; auto-pauses when balance < $0.002
// =============================================================================

export const WEBHOOK_MIN_BALANCE_MICRO_USD = 50_000; // $0.05
export const WEBHOOK_EVENT_COST_MICRO_USD = 2_000; // $0.002
export const WEBHOOK_EVENT_PRICE_USD = "$0.002";
export const MAX_WEBHOOK_SUBSCRIPTIONS_PER_KEY = 25;

export const WEBHOOK_EVENT_TYPES = [
  "cex_arb",
  "perp_funding",
  "polymarket_arb",
  "liquidation_shock",
] as const;

export type WebhookEventType = (typeof WEBHOOK_EVENT_TYPES)[number];

export const WebhookSubscribeRequestSchema = z.object({
  callbackUrl: z.string().trim().url().max(2048),
  eventType: z.enum(WEBHOOK_EVENT_TYPES),
  threshold: z.number().finite().min(0).max(1_000_000),
  symbol: z.string().trim().min(1).max(20).optional(),
  signingSecret: z.string().trim().min(8).max(128).optional(),
});

export interface WebhookSubscription {
  id: string;
  ownerKeyHash: string;
  ownerKeyPrefix: string;
  callbackUrl: string;
  eventType: WebhookEventType;
  threshold: number;
  symbol?: string;
  signingSecret: string;
  active: boolean;
  createdAt: string;
  lastDeliveredAt: string | null;
  deliveryCount: number;
  pausedReason?: string | null;
}

interface PersistedWebhookState {
  subscriptions: WebhookSubscription[];
}

export function validateWebhookCallbackUrl(rawUrl: string): URL {
  const parsed = assertSafePublicUrl(rawUrl);
  if (parsed.protocol !== "https:") {
    throw new Error("Webhook callbackUrl must use https:// protocol");
  }
  return parsed;
}

export async function validateWebhookCallbackUrlWithDns(
  rawUrl: string,
  dnsLookup?: DnsLookupFn
): Promise<URL> {
  const parsed = validateWebhookCallbackUrl(rawUrl);
  await assertSafePublicUrlWithDns(rawUrl, dnsLookup);
  return parsed;
}

export function computeWebhookSignature(signingSecret: string, rawBody: string): string {
  return `sha256=${createHmac("sha256", signingSecret).update(rawBody).digest("hex")}`;
}

export class WebhookStore {
  private readonly subscriptions = new Map<string, WebhookSubscription>();
  private readonly persistPath: string | null;

  constructor(persistPath?: string) {
    this.persistPath = persistPath?.trim() || null;
    this.load();
  }

  private load(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    try {
      const raw = readFileSync(this.persistPath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedWebhookState>;
      if (Array.isArray(parsed.subscriptions)) {
        for (const sub of parsed.subscriptions) {
          if (sub && typeof sub.id === "string" && typeof sub.ownerKeyHash === "string") {
            this.subscriptions.set(sub.id, sub);
          }
        }
      }
    } catch {
      // Ignore corrupt/empty state on cold boot
    }
  }

  save(): void {
    if (!this.persistPath) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const state: PersistedWebhookState = {
        subscriptions: Array.from(this.subscriptions.values()),
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in ephemeral containers
    }
  }

  create(input: {
    ownerKeyHash: string;
    ownerKeyPrefix: string;
    callbackUrl: string;
    eventType: WebhookEventType;
    threshold: number;
    symbol?: string;
    signingSecret?: string;
  }): WebhookSubscription {
    const id = `wh_${randomBytes(10).toString("hex")}`;
    const sub: WebhookSubscription = {
      id,
      ownerKeyHash: input.ownerKeyHash,
      ownerKeyPrefix: input.ownerKeyPrefix,
      callbackUrl: input.callbackUrl,
      eventType: input.eventType,
      threshold: input.threshold,
      ...(input.symbol ? { symbol: input.symbol.trim().toUpperCase() } : {}),
      signingSecret: input.signingSecret?.trim() || `whsec_${randomBytes(16).toString("hex")}`,
      active: true,
      createdAt: new Date().toISOString(),
      lastDeliveredAt: null,
      deliveryCount: 0,
      pausedReason: null,
    };
    this.subscriptions.set(id, sub);
    this.save();
    return sub;
  }

  listByOwner(ownerKeyHash: string, activeOnly = true): WebhookSubscription[] {
    return Array.from(this.subscriptions.values()).filter(
      (s) => s.ownerKeyHash === ownerKeyHash && (!activeOnly || s.active)
    );
  }

  listActiveByEventType(eventType: WebhookEventType): WebhookSubscription[] {
    return Array.from(this.subscriptions.values()).filter(
      (s) => s.active && s.eventType === eventType
    );
  }

  hasActiveSubscriptions(): boolean {
    for (const sub of this.subscriptions.values()) {
      if (sub.active) return true;
    }
    return false;
  }

  getById(id: string): WebhookSubscription | null {
    return this.subscriptions.get(id) ?? null;
  }

  deleteByOwner(id: string, ownerKeyHash: string): boolean {
    const sub = this.subscriptions.get(id);
    if (!sub || sub.ownerKeyHash !== ownerKeyHash) {
      return false;
    }
    this.subscriptions.delete(id);
    this.save();
    return true;
  }

  pause(id: string, reason: string): void {
    const sub = this.subscriptions.get(id);
    if (!sub) return;
    sub.active = false;
    sub.pausedReason = reason;
    this.save();
  }

  recordDelivery(id: string): void {
    const sub = this.subscriptions.get(id);
    if (!sub) return;
    sub.deliveryCount += 1;
    sub.lastDeliveredAt = new Date().toISOString();
    this.save();
  }
}

export interface WebhookEventSignal {
  eventType: WebhookEventType;
  metricValue: number;
  symbol?: string;
  payload: Record<string, unknown>;
}

export interface WebhookDeliveryOutcome {
  subscriptionId: string;
  status: "delivered" | "paused_insufficient_balance" | "failed";
  httpStatus?: number;
  signature?: string;
  remainingBalanceMicroUsd?: number;
  error?: string;
}

export async function evaluateAndDeliverWebhooks(params: {
  store: WebhookStore;
  creditStore: PrepaidCreditStore;
  event: WebhookEventSignal;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupFn;
}): Promise<{
  matched: number;
  delivered: number;
  paused: number;
  failed: number;
  deliveries: WebhookDeliveryOutcome[];
}> {
  const fetchFn = params.fetchImpl ?? fetch;
  const activeSubs = params.store.listActiveByEventType(params.event.eventType);
  const eventSymbolUpper = params.event.symbol?.trim().toUpperCase();

  const matching = activeSubs.filter((sub) => {
    if (params.event.metricValue < sub.threshold) return false;
    if (sub.symbol && eventSymbolUpper && sub.symbol.toUpperCase() !== eventSymbolUpper) {
      return false;
    }
    if (sub.symbol && !eventSymbolUpper) {
      return false;
    }
    return true;
  });

  const deliveries: WebhookDeliveryOutcome[] = [];
  let delivered = 0;
  let paused = 0;
  let failed = 0;

  for (const sub of matching) {
    const acct = params.creditStore.getAccountByKeyHash(sub.ownerKeyHash);
    if (!acct || acct.balanceMicroUsd < WEBHOOK_EVENT_COST_MICRO_USD) {
      params.store.pause(sub.id, "INSUFFICIENT_BALANCE");
      paused += 1;
      deliveries.push({
        subscriptionId: sub.id,
        status: "paused_insufficient_balance",
        remainingBalanceMicroUsd: acct?.balanceMicroUsd ?? 0,
      });
      continue;
    }

    try {
      await validateWebhookCallbackUrlWithDns(sub.callbackUrl, params.dnsLookup);
    } catch (err) {
      failed += 1;
      deliveries.push({
        subscriptionId: sub.id,
        status: "failed",
        error: err instanceof Error ? err.message : "SSRF validation failed",
      });
      continue;
    }

    const deliveryId = `evt_${randomBytes(10).toString("hex")}`;
    const envelope = {
      id: deliveryId,
      subscriptionId: sub.id,
      eventType: params.event.eventType,
      ...(eventSymbolUpper ? { symbol: eventSymbolUpper } : {}),
      metricValue: params.event.metricValue,
      threshold: sub.threshold,
      priceUsd: WEBHOOK_EVENT_PRICE_USD,
      timestamp: new Date().toISOString(),
      data: params.event.payload,
    };
    const rawBody = JSON.stringify(envelope);
    const signature = computeWebhookSignature(sub.signingSecret, rawBody);

    try {
      const res = await fetchFn(sub.callbackUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-BaseGuard-Webhook-Signature": signature,
          "X-BaseGuard-Webhook-Event": params.event.eventType,
          "X-BaseGuard-Webhook-Id": deliveryId,
        },
        body: rawBody,
        redirect: "error",
        signal: AbortSignal.timeout(8_000),
      });

      if (res.ok) {
        const charge = params.creditStore.chargeByKeyHash(
          sub.ownerKeyHash,
          WEBHOOK_EVENT_COST_MICRO_USD
        );
        params.store.recordDelivery(sub.id);
        if (!charge.ok || charge.balanceMicroUsd < WEBHOOK_EVENT_COST_MICRO_USD) {
          params.store.pause(sub.id, "INSUFFICIENT_BALANCE");
        }
        delivered += 1;
        deliveries.push({
          subscriptionId: sub.id,
          status: "delivered",
          httpStatus: res.status,
          signature,
          remainingBalanceMicroUsd: charge.balanceMicroUsd,
        });
      } else {
        failed += 1;
        deliveries.push({
          subscriptionId: sub.id,
          status: "failed",
          httpStatus: res.status,
          error: `Callback returned HTTP ${res.status}`,
        });
      }
    } catch (err) {
      failed += 1;
      deliveries.push({
        subscriptionId: sub.id,
        status: "failed",
        error: err instanceof Error ? err.message : "Webhook delivery network error",
      });
    }
  }

  return {
    matched: matching.length,
    delivered,
    paused,
    failed,
    deliveries,
  };
}

function extractApiKeyFromRequest(req: Request): string | null {
  const direct = req.header("X-API-Key")?.trim();
  if (direct && direct.startsWith("bg_live_")) return direct;
  const auth = req.header("Authorization")?.trim();
  if (auth && auth.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    if (token.startsWith("bg_live_")) return token;
  }
  return null;
}

export function registerWebhookEngine(
  app: Express,
  deps: {
    dataDir: string;
    creditStore: PrepaidCreditStore;
    dnsLookup?: DnsLookupFn;
    fetchImpl?: typeof fetch;
  }
): { webhookStore: WebhookStore; stopPoller: () => void } {
  const persistPath = resolvePersistentFilePath(
    process.env.WEBHOOKS_STATE_PATH,
    "baseguard-webhooks.json",
    deps.dataDir
  );
  const webhookStore = new WebhookStore(persistPath);

  app.post("/api/v1/webhooks/subscribe", async (req: Request, res: Response) => {
    const rawKey = extractApiKeyFromRequest(req);
    if (!rawKey) {
      res.status(401).json({
        error: "MISSING_API_KEY",
        message: "Pass X-API-Key: bg_live_... to subscribe to BaseGuard webhooks.",
      });
      return;
    }
    const acct = deps.creditStore.getAccount(rawKey);
    if (!acct) {
      res.status(401).json({
        error: "INVALID_API_KEY",
        message: "API key not found. Top up via POST /api/v1/credits/topup.",
      });
      return;
    }
    if (acct.balanceMicroUsd < WEBHOOK_MIN_BALANCE_MICRO_USD) {
      res.status(402).json({
        error: "INSUFFICIENT_PREPAID_BALANCE",
        message: `Webhook subscriptions require a prepaid balance >= $0.05 (current: $${(acct.balanceMicroUsd / 1_000_000).toFixed(6)}). Top up via POST /api/v1/credits/topup.`,
        requiredMinBalanceUsd: "0.050000",
        currentBalanceUsd: (acct.balanceMicroUsd / 1_000_000).toFixed(6),
      });
      return;
    }

    const parsed = WebhookSubscribeRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_WEBHOOK_REQUEST",
        message: "Invalid webhook subscription payload.",
        issues: parsed.error.issues,
      });
      return;
    }

    try {
      await validateWebhookCallbackUrlWithDns(parsed.data.callbackUrl, deps.dnsLookup);
    } catch (err) {
      res.status(400).json({
        error: "SSRF_BLOCKED_CALLBACK_URL",
        message:
          err instanceof Error
            ? err.message
            : "Webhook callbackUrl failed SSRF/HTTPS security validation.",
      });
      return;
    }

    const ownerKeyHash = hashApiKey(rawKey);
    const existingSubs = webhookStore.listByOwner(ownerKeyHash, false);
    if (existingSubs.length >= MAX_WEBHOOK_SUBSCRIPTIONS_PER_KEY) {
      res.status(429).json({
        error: "TOO_MANY_WEBHOOK_SUBSCRIPTIONS",
        message: `Maximum of ${MAX_WEBHOOK_SUBSCRIPTIONS_PER_KEY} webhook subscriptions per API key reached. Delete unused subscriptions via DELETE /api/v1/webhooks/:id.`,
        limit: MAX_WEBHOOK_SUBSCRIPTIONS_PER_KEY,
      });
      return;
    }

    const sub = webhookStore.create({
      ownerKeyHash,
      ownerKeyPrefix: acct.keyPrefix,
      callbackUrl: parsed.data.callbackUrl,
      eventType: parsed.data.eventType,
      threshold: parsed.data.threshold,
      symbol: parsed.data.symbol,
      signingSecret: parsed.data.signingSecret,
    });

    res.status(201).json({
      id: sub.id,
      callbackUrl: sub.callbackUrl,
      eventType: sub.eventType,
      threshold: sub.threshold,
      ...(sub.symbol ? { symbol: sub.symbol } : {}),
      signingSecret: sub.signingSecret,
      pricePerEventUsd: WEBHOOK_EVENT_PRICE_USD,
      active: sub.active,
      createdAt: sub.createdAt,
    });
  });

  app.get("/api/v1/webhooks/list", (req: Request, res: Response) => {
    const rawKey = extractApiKeyFromRequest(req);
    if (!rawKey) {
      res.status(401).json({
        error: "MISSING_API_KEY",
        message: "Pass X-API-Key: bg_live_... to list your webhook subscriptions.",
      });
      return;
    }
    const acct = deps.creditStore.getAccount(rawKey);
    if (!acct) {
      res.status(401).json({
        error: "INVALID_API_KEY",
        message: "API key not found.",
      });
      return;
    }

    const subs = webhookStore.listByOwner(hashApiKey(rawKey), true).map((s) => ({
      id: s.id,
      callbackUrl: s.callbackUrl,
      eventType: s.eventType,
      threshold: s.threshold,
      ...(s.symbol ? { symbol: s.symbol } : {}),
      pricePerEventUsd: WEBHOOK_EVENT_PRICE_USD,
      active: s.active,
      deliveryCount: s.deliveryCount,
      lastDeliveredAt: s.lastDeliveredAt,
      createdAt: s.createdAt,
    }));

    res.json({
      count: subs.length,
      subscriptions: subs,
    });
  });

  app.delete("/api/v1/webhooks/:id", (req: Request, res: Response) => {
    const rawKey = extractApiKeyFromRequest(req);
    if (!rawKey) {
      res.status(401).json({
        error: "MISSING_API_KEY",
        message: "Pass X-API-Key: bg_live_... to delete a webhook subscription.",
      });
      return;
    }
    const acct = deps.creditStore.getAccount(rawKey);
    if (!acct) {
      res.status(401).json({
        error: "INVALID_API_KEY",
        message: "API key not found.",
      });
      return;
    }

    const id = String(req.params.id || "").trim();
    const deleted = webhookStore.deleteByOwner(id, hashApiKey(rawKey));
    if (!deleted) {
      res.status(404).json({
        error: "WEBHOOK_NOT_FOUND",
        message: `Webhook subscription "${id}" was not found for this API key.`,
      });
      return;
    }

    res.json({
      deleted: true,
      id,
    });
  });

  // 5-minute background evaluator — disabled during Vitest / NODE_ENV=test
  let timer: ReturnType<typeof setInterval> | null = null;
  if (process.env.NODE_ENV !== "test" && !process.env.VITEST) {
    const pollOnce = async () => {
      if (!webhookStore.hasActiveSubscriptions()) return;

      // 1. Polymarket arb webhooks
      if (webhookStore.listActiveByEventType("polymarket_arb").length > 0) {
        try {
          const poly = await runPolymarketArbDetector(
            { minLiquidityUsd: 5000, minEdgePct: 0.2, limit: 5 },
            { fetchImpl: deps.fetchImpl }
          );
          if (poly.topOpportunity) {
            await evaluateAndDeliverWebhooks({
              store: webhookStore,
              creditStore: deps.creditStore,
              event: {
                eventType: "polymarket_arb",
                metricValue: poly.topOpportunity.netEdgePct,
                payload: poly.topOpportunity as unknown as Record<string, unknown>,
              },
              fetchImpl: deps.fetchImpl,
              dnsLookup: deps.dnsLookup,
            });
          }
        } catch {
          // Non-fatal: isolate polymarket_arb failures from other event types
        }
      }

      // 2. Liquidation shock webhooks (merge subscribed symbols with defaults)
      const liqSubs = webhookStore.listActiveByEventType("liquidation_shock");
      if (liqSubs.length > 0) {
        try {
          const liqSymbols = Array.from(
            new Set([
              ...liqSubs.map((s) => s.symbol).filter((s): s is string => Boolean(s)),
              "BTC",
              "ETH",
              "SOL",
              "DOGE",
              "XRP",
              "BNB",
              "AVAX",
              "SUI",
            ])
          ).slice(0, 12);
          const liq = await runPerpLiquidationRadar(
            { symbols: liqSymbols, minRiskScore: 0 },
            { fetchImpl: deps.fetchImpl }
          );
          for (const sig of liq.signals) {
            await evaluateAndDeliverWebhooks({
              store: webhookStore,
              creditStore: deps.creditStore,
              event: {
                eventType: "liquidation_shock",
                metricValue: sig.liquidationRiskScore,
                symbol: sig.symbol,
                payload: sig as unknown as Record<string, unknown>,
              },
              fetchImpl: deps.fetchImpl,
              dnsLookup: deps.dnsLookup,
            });
          }
        } catch {
          // Non-fatal: isolate liquidation_shock failures
        }
      }

      // 3. CEX arb webhooks
      const cexSubs = webhookStore.listActiveByEventType("cex_arb");
      if (cexSubs.length > 0) {
        const syms = Array.from(new Set(cexSubs.map((s) => s.symbol || "BTC"))).slice(0, 5);
        for (const sym of syms) {
          try {
            const arb = await runCexArbScanner({ symbol: sym });
            await evaluateAndDeliverWebhooks({
              store: webhookStore,
              creditStore: deps.creditStore,
              event: {
                eventType: "cex_arb",
                metricValue: arb.spreadBps,
                symbol: arb.symbol,
                payload: arb as unknown as Record<string, unknown>,
              },
              fetchImpl: deps.fetchImpl,
              dnsLookup: deps.dnsLookup,
            });
          } catch {
            // Non-fatal: isolate per-symbol CEX arb failures
          }
        }
      }

      // 4. Perp funding webhooks (merge subscribed symbols with defaults)
      const fundingSubs = webhookStore.listActiveByEventType("perp_funding");
      if (fundingSubs.length > 0) {
        try {
          const fundingSymbols = Array.from(
            new Set([
              ...fundingSubs.map((s) => s.symbol).filter((s): s is string => Boolean(s)),
              "BTC",
              "ETH",
              "SOL",
              "DOGE",
              "XRP",
              "BNB",
              "AVAX",
              "SUI",
            ])
          ).slice(0, 12);
          const funding = await runPerpFundingRadar({ symbols: fundingSymbols });
          for (const rate of funding.rates) {
            await evaluateAndDeliverWebhooks({
              store: webhookStore,
              creditStore: deps.creditStore,
              event: {
                eventType: "perp_funding",
                metricValue: Math.abs(rate.annualizedAprPct),
                symbol: rate.symbol,
                payload: rate as unknown as Record<string, unknown>,
              },
              fetchImpl: deps.fetchImpl,
              dnsLookup: deps.dnsLookup,
            });
          }
        } catch {
          // Non-fatal: isolate perp_funding failures
        }
      }
    };

    timer = setInterval(() => {
      void pollOnce();
    }, 5 * 60 * 1000);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
  }

  return {
    webhookStore,
    stopPoller: () => {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
