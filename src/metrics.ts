import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

export type TelemetryEventType =
  | "402_CHALLENGE"
  | "PAYMENT_SETTLED"
  | "PAYMENT_FAILED"
  | "FREE_REQUEST";

export type PaymentProtocolHint = "x402-v2" | "x402-v1" | "eth-tx" | "unpaid-probe";

export const WALLET_CAPABLE_AGENT_SIGNATURES = [
  "agentic-router",
  "p402",
  "router402",
  "x402-fetch",
  "agentcash",
  "coinbase",
  "eliza",
  "mcp",
  "cdp",
] as const;

export function detectWalletCapableSignal(userAgent: string | null | undefined): string | null {
  if (!userAgent) return null;
  const lower = userAgent.toLowerCase();
  for (const sig of WALLET_CAPABLE_AGENT_SIGNATURES) {
    if (lower.includes(sig)) return sig;
  }
  return null;
}

export function sanitizeForensicText(
  value: string | null | undefined,
  maxLen = 200
): string | null {
  if (!value) return null;
  const cleaned = value
    .replace(/0x[a-fA-F0-9]{64}/g, "[REDACTED_HEX]")
    .replace(/\b[a-fA-F0-9]{64}\b/g, "[REDACTED_HEX]")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/[\r\n\t]+/g, " ")
    .trim();
  if (!cleaned) return null;
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned;
}

export interface TelemetryEvent {
  timestamp: string;
  type: TelemetryEventType;
  method: string;
  path: string;
  statusCode: number;
  latencyMs: number;
  payer: string | null;
  amountMicroUsdc: number;
  network: string;
  txHash: string | null;
  userAgent: string | null;
  protocolHint?: PaymentProtocolHint;
  hasPaymentHeader?: boolean;
  walletCapableSignal?: boolean;
  walletSignature?: string | null;
  failureReason?: string | null;
  requestedPriceUsd?: string | null;
  bodyKeys?: string[];
  acceptHeader?: string | null;
}

export interface EndpointMetrics {
  challenges402: number;
  paidRequests: number;
  paymentFailures: number;
  conversionRate: number;
  revenueMicroUsdc: number;
  revenueUsdc: string;
}

export interface Forensic402UserAgentEntry {
  userAgent: string;
  challenges402: number;
  paymentFailures: number;
  paidRequests: number;
  walletCapableSignal: boolean;
  walletSignature: string | null;
  endpoints: string[];
  lastSeenAt: string;
}

export interface Forensic402ProbeEntry {
  timestamp: string;
  type: "402_CHALLENGE" | "PAYMENT_FAILED" | "PAYMENT_SETTLED";
  endpoint: string;
  userAgent: string;
  protocolHint: PaymentProtocolHint;
  hasPaymentHeader: boolean;
  walletCapableSignal: boolean;
  walletSignature: string | null;
  failureReason: string | null;
  requestedPriceUsd: string | null;
  bodyKeys: string[];
  acceptHeader: string | null;
}

export interface ProtocolBucketMetrics {
  challenges402: number;
  paymentFailures: number;
  paidRequests: number;
}

export interface PriceElasticityBucket extends ProtocolBucketMetrics {
  conversionRate: number;
}

export interface Forensic402Summary {
  top402UserAgents: Forensic402UserAgentEntry[];
  walletCapableNonPayers: Forensic402UserAgentEntry[];
  protocolBreakdown: {
    v2: ProtocolBucketMetrics;
    v1: ProtocolBucketMetrics;
    "eth-tx": ProtocolBucketMetrics;
    "unpaid-probe": ProtocolBucketMetrics;
  };
  priceElasticityBreakdown: {
    micro_001_003: PriceElasticityBucket;
    low_004_005: PriceElasticityBucket;
    mid_008_010: PriceElasticityBucket;
    high_020_plus: PriceElasticityBucket;
  };
  recent402Probes: Forensic402ProbeEntry[];
}

export interface MetricsSummary {
  startedAt: string;
  total402Challenges: number;
  totalPaidRequests: number;
  totalPaymentFailures: number;
  totalFreeRequests: number;
  conversionRate: number;
  totalRevenueMicroUsdc: number;
  totalRevenueUsdc: string;
  revenueLast1hUsdc: string;
  revenueLast24hUsdc: string;
  revenueByDay: Record<string, string>;
  byEndpoint: Record<string, EndpointMetrics>;
  uniquePayingAgents: number;
  averageLatencyMs: number;
  activeLogFile: string | null;
  topPayers: Array<{
    wallet: string;
    paidCalls: number;
    totalSpentUsdc: string;
  }>;
  recentSettlements: TelemetryEvent[];
  forensic402Summary: Forensic402Summary;
}

const MAX_IN_MEMORY_EVENTS = 50_000;

function utcDateStamp(isoOrDate: string | Date = new Date()): string {
  const d = typeof isoOrDate === "string" ? new Date(isoOrDate) : isoOrDate;
  return Number.isNaN(d.getTime())
    ? new Date().toISOString().slice(0, 10)
    : d.toISOString().slice(0, 10);
}

export function getRotatedLogPath(baseLogPath: string, dateStamp = utcDateStamp()): string {
  const dir = dirname(baseLogPath);
  const file = basename(baseLogPath);
  if (file.endsWith(".jsonl")) {
    const stem = file.slice(0, -".jsonl".length);
    return join(dir, `${stem}-${dateStamp}.jsonl`);
  }
  return `${baseLogPath}-${dateStamp}.jsonl`;
}

export class MetricsTracker {
  private readonly baseLogPath: string | null;
  private readonly startedAt = new Date().toISOString();
  private events: TelemetryEvent[] = [];

  constructor(logPath?: string | null) {
    this.baseLogPath = logPath ?? null;
    if (this.baseLogPath) {
      const dir = dirname(this.baseLogPath);
      if (!existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
      this.hydrateFromDisk();
    }
  }

  private hydrateFile(filePath: string): void {
    if (!existsSync(filePath)) return;
    try {
      const raw = readFileSync(filePath, "utf8");
      for (const line of raw.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as TelemetryEvent;
          if (parsed && typeof parsed.type === "string") {
            this.events.push(parsed);
          }
        } catch {
          // Ignore malformed log line
        }
      }
      if (this.events.length > MAX_IN_MEMORY_EVENTS) {
        this.events = this.events.slice(-MAX_IN_MEMORY_EVENTS);
      }
    } catch {
      // Non-fatal on startup
    }
  }

  private hydrateFromDisk(): void {
    if (!this.baseLogPath) return;
    // Hydrate legacy unrotated file if present, plus today's rotated file
    this.hydrateFile(this.baseLogPath);
    const todayFile = getRotatedLogPath(this.baseLogPath);
    if (todayFile !== this.baseLogPath) {
      this.hydrateFile(todayFile);
    }
  }

  public getActiveLogFile(): string | null {
    return this.baseLogPath ? getRotatedLogPath(this.baseLogPath) : null;
  }

  public record(event: TelemetryEvent): void {
    const safeUserAgent = sanitizeForensicText(event.userAgent, 256);
    const detectedSig = event.walletSignature ?? detectWalletCapableSignal(safeUserAgent);
    const safeEvent: TelemetryEvent = {
      ...event,
      userAgent: safeUserAgent,
      walletSignature: detectedSig,
      walletCapableSignal:
        event.walletCapableSignal !== undefined ? event.walletCapableSignal : detectedSig !== null,
      failureReason: sanitizeForensicText(event.failureReason, 180),
    };
    this.events.push(safeEvent);
    if (this.events.length > MAX_IN_MEMORY_EVENTS) {
      this.events.shift();
    }
    if (this.baseLogPath) {
      try {
        const rotatedPath = getRotatedLogPath(this.baseLogPath, utcDateStamp(safeEvent.timestamp));
        appendFileSync(rotatedPath, `${JSON.stringify(safeEvent)}\n`, "utf8");
      } catch {
        // Never fail API request on log append error
      }
    }
  }

  public getSummary(): MetricsSummary {
    let total402Challenges = 0;
    let totalPaidRequests = 0;
    let totalPaymentFailures = 0;
    let totalFreeRequests = 0;
    let totalRevenueMicroUsdc = 0;
    let revenueLast1hMicro = 0;
    let revenueLast24hMicro = 0;
    let totalLatency = 0;

    const nowMs = Date.now();
    const oneHourAgo = nowMs - 3_600_000;
    const twentyFourHoursAgo = nowMs - 86_400_000;

    const payerStats = new Map<string, { paidCalls: number; microUsdc: number }>();
    const endpointStats = new Map<
      string,
      { challenges402: number; paidRequests: number; paymentFailures: number; revenueMicroUsdc: number }
    >();
    const dayRevenue = new Map<string, number>();
    const settlements: TelemetryEvent[] = [];

    const uaStats = new Map<
      string,
      {
        challenges402: number;
        paymentFailures: number;
        paidRequests: number;
        walletCapableSignal: boolean;
        walletSignature: string | null;
        endpoints: Set<string>;
        lastSeenAt: string;
      }
    >();
    const protocolBreakdown: Forensic402Summary["protocolBreakdown"] = {
      v2: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      v1: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      "eth-tx": { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      "unpaid-probe": { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
    };
    const priceElasticity: Record<
      "micro_001_003" | "low_004_005" | "mid_008_010" | "high_020_plus",
      ProtocolBucketMetrics
    > = {
      micro_001_003: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      low_004_005: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      mid_008_010: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
      high_020_plus: { challenges402: 0, paymentFailures: 0, paidRequests: 0 },
    };
    const classifyPriceTier = (priceUsd?: string | null, micro?: number) => {
      let num = 0;
      if (priceUsd) {
        num = Number(priceUsd.replace(/^\$/, ""));
      } else if (typeof micro === "number" && micro > 0) {
        num = micro / 1_000_000;
      }
      if (num <= 0.0035) return priceElasticity.micro_001_003;
      if (num <= 0.006) return priceElasticity.low_004_005;
      if (num <= 0.015) return priceElasticity.mid_008_010;
      return priceElasticity.high_020_plus;
    };
    const forensicProbes: Forensic402ProbeEntry[] = [];

    for (const ev of this.events) {
      totalLatency += ev.latencyMs;
      const normPath = ev.path.replace(/\/+$/, "").toLowerCase() || "/";
      const ensureEp = () => {
        let ep = endpointStats.get(normPath);
        if (!ep) {
          ep = { challenges402: 0, paidRequests: 0, paymentFailures: 0, revenueMicroUsdc: 0 };
          endpointStats.set(normPath, ep);
        }
        return ep;
      };

      if (
        ev.type === "402_CHALLENGE" ||
        ev.type === "PAYMENT_FAILED" ||
        ev.type === "PAYMENT_SETTLED"
      ) {
        const uaLabel = sanitizeForensicText(ev.userAgent, 256) || "unknown";
        const sig = ev.walletSignature ?? detectWalletCapableSignal(uaLabel);
        const walletSignal = ev.walletCapableSignal ?? sig !== null;
        const proto: PaymentProtocolHint =
          ev.protocolHint ??
          (ev.type === "402_CHALLENGE" ? "unpaid-probe" : "x402-v1");
        const hasPaymentHeader = ev.hasPaymentHeader ?? proto !== "unpaid-probe";

        let uaEntry = uaStats.get(uaLabel);
        if (!uaEntry) {
          uaEntry = {
            challenges402: 0,
            paymentFailures: 0,
            paidRequests: 0,
            walletCapableSignal: walletSignal,
            walletSignature: sig,
            endpoints: new Set<string>(),
            lastSeenAt: ev.timestamp,
          };
          uaStats.set(uaLabel, uaEntry);
        }
        if (walletSignal) {
          uaEntry.walletCapableSignal = true;
          if (sig && !uaEntry.walletSignature) uaEntry.walletSignature = sig;
        }
        uaEntry.endpoints.add(normPath);
        uaEntry.lastSeenAt = ev.timestamp;

        const protoBucket =
          proto === "x402-v2"
            ? protocolBreakdown.v2
            : proto === "x402-v1"
              ? protocolBreakdown.v1
              : proto === "eth-tx"
                ? protocolBreakdown["eth-tx"]
                : protocolBreakdown["unpaid-probe"];

        const priceBucket = classifyPriceTier(ev.requestedPriceUsd, ev.amountMicroUsdc);
        if (ev.type === "402_CHALLENGE") {
          uaEntry.challenges402 += 1;
          protoBucket.challenges402 += 1;
          priceBucket.challenges402 += 1;
        } else if (ev.type === "PAYMENT_FAILED") {
          uaEntry.paymentFailures += 1;
          protoBucket.paymentFailures += 1;
          priceBucket.paymentFailures += 1;
        } else if (ev.type === "PAYMENT_SETTLED") {
          uaEntry.paidRequests += 1;
          protoBucket.paidRequests += 1;
          priceBucket.paidRequests += 1;
        }

        forensicProbes.push({
          timestamp: ev.timestamp,
          type: ev.type,
          endpoint: normPath,
          userAgent: uaLabel,
          protocolHint: proto,
          hasPaymentHeader,
          walletCapableSignal: walletSignal,
          walletSignature: sig,
          failureReason: sanitizeForensicText(ev.failureReason, 180),
          requestedPriceUsd: ev.requestedPriceUsd ?? null,
          bodyKeys: Array.isArray(ev.bodyKeys) ? ev.bodyKeys.slice(0, 10) : [],
          acceptHeader: sanitizeForensicText(ev.acceptHeader, 120),
        });
      }

      switch (ev.type) {
        case "402_CHALLENGE":
          total402Challenges += 1;
          ensureEp().challenges402 += 1;
          break;
        case "PAYMENT_SETTLED": {
          totalPaidRequests += 1;
          totalRevenueMicroUsdc += ev.amountMicroUsdc;
          const ep = ensureEp();
          ep.paidRequests += 1;
          ep.revenueMicroUsdc += ev.amountMicroUsdc;
          settlements.push(ev);

          const evMs = Date.parse(ev.timestamp);
          if (!Number.isNaN(evMs)) {
            if (evMs >= oneHourAgo) revenueLast1hMicro += ev.amountMicroUsdc;
            if (evMs >= twentyFourHoursAgo) revenueLast24hMicro += ev.amountMicroUsdc;
          }
          const day = utcDateStamp(ev.timestamp);
          dayRevenue.set(day, (dayRevenue.get(day) ?? 0) + ev.amountMicroUsdc);

          if (ev.payer) {
            const key = ev.payer.toLowerCase();
            const current = payerStats.get(key) ?? { paidCalls: 0, microUsdc: 0 };
            current.paidCalls += 1;
            current.microUsdc += ev.amountMicroUsdc;
            payerStats.set(key, current);
          }
          break;
        }
        case "PAYMENT_FAILED":
          totalPaymentFailures += 1;
          ensureEp().paymentFailures += 1;
          break;
        case "FREE_REQUEST":
          totalFreeRequests += 1;
          break;
      }
    }

    const paidAttempts = total402Challenges + totalPaidRequests;
    const conversionRate =
      paidAttempts > 0 ? Number((totalPaidRequests / paidAttempts).toFixed(4)) : 0;

    const averageLatencyMs =
      this.events.length > 0 ? Number((totalLatency / this.events.length).toFixed(2)) : 0;

    const byEndpoint: Record<string, EndpointMetrics> = {};
    for (const [epPath, st] of endpointStats.entries()) {
      const attempts = st.challenges402 + st.paidRequests;
      byEndpoint[epPath] = {
        challenges402: st.challenges402,
        paidRequests: st.paidRequests,
        paymentFailures: st.paymentFailures,
        conversionRate: attempts > 0 ? Number((st.paidRequests / attempts).toFixed(4)) : 0,
        revenueMicroUsdc: st.revenueMicroUsdc,
        revenueUsdc: (st.revenueMicroUsdc / 1_000_000).toFixed(6),
      };
    }

    const revenueByDay: Record<string, string> = {};
    for (const [day, micro] of Array.from(dayRevenue.entries()).sort()) {
      revenueByDay[day] = (micro / 1_000_000).toFixed(6);
    }

    const topPayers = Array.from(payerStats.entries())
      .sort((a, b) => b[1].microUsdc - a[1].microUsdc)
      .slice(0, 10)
      .map(([wallet, stats]) => ({
        wallet,
        paidCalls: stats.paidCalls,
        totalSpentUsdc: (stats.microUsdc / 1_000_000).toFixed(6),
      }));

    const allUaEntries: Forensic402UserAgentEntry[] = Array.from(uaStats.entries()).map(
      ([userAgent, st]) => ({
        userAgent,
        challenges402: st.challenges402,
        paymentFailures: st.paymentFailures,
        paidRequests: st.paidRequests,
        walletCapableSignal: st.walletCapableSignal,
        walletSignature: st.walletSignature,
        endpoints: Array.from(st.endpoints).slice(0, 18),
        lastSeenAt: st.lastSeenAt,
      })
    );

    const top402UserAgents = [...allUaEntries]
      .sort(
        (a, b) =>
          b.challenges402 + b.paymentFailures - (a.challenges402 + a.paymentFailures) ||
          b.paidRequests - a.paidRequests
      )
      .slice(0, 20);

    const walletCapableNonPayers = allUaEntries
      .filter((e) => e.walletCapableSignal && e.paidRequests === 0 && e.challenges402 + e.paymentFailures > 0)
      .sort((a, b) => b.challenges402 + b.paymentFailures - (a.challenges402 + a.paymentFailures))
      .slice(0, 20);

    return {
      startedAt: this.startedAt,
      total402Challenges,
      totalPaidRequests,
      totalPaymentFailures,
      totalFreeRequests,
      conversionRate,
      totalRevenueMicroUsdc,
      totalRevenueUsdc: (totalRevenueMicroUsdc / 1_000_000).toFixed(6),
      revenueLast1hUsdc: (revenueLast1hMicro / 1_000_000).toFixed(6),
      revenueLast24hUsdc: (revenueLast24hMicro / 1_000_000).toFixed(6),
      revenueByDay,
      byEndpoint,
      uniquePayingAgents: payerStats.size,
      averageLatencyMs,
      activeLogFile: this.getActiveLogFile(),
      topPayers,
      recentSettlements: settlements.slice(-20).reverse(),
      forensic402Summary: {
        top402UserAgents,
        walletCapableNonPayers,
        protocolBreakdown,
        priceElasticityBreakdown: {
          micro_001_003: {
            ...priceElasticity.micro_001_003,
            conversionRate:
              priceElasticity.micro_001_003.challenges402 + priceElasticity.micro_001_003.paidRequests > 0
                ? Number(
                    (
                      priceElasticity.micro_001_003.paidRequests /
                      (priceElasticity.micro_001_003.challenges402 + priceElasticity.micro_001_003.paidRequests)
                    ).toFixed(4)
                  )
                : 0,
          },
          low_004_005: {
            ...priceElasticity.low_004_005,
            conversionRate:
              priceElasticity.low_004_005.challenges402 + priceElasticity.low_004_005.paidRequests > 0
                ? Number(
                    (
                      priceElasticity.low_004_005.paidRequests /
                      (priceElasticity.low_004_005.challenges402 + priceElasticity.low_004_005.paidRequests)
                    ).toFixed(4)
                  )
                : 0,
          },
          mid_008_010: {
            ...priceElasticity.mid_008_010,
            conversionRate:
              priceElasticity.mid_008_010.challenges402 + priceElasticity.mid_008_010.paidRequests > 0
                ? Number(
                    (
                      priceElasticity.mid_008_010.paidRequests /
                      (priceElasticity.mid_008_010.challenges402 + priceElasticity.mid_008_010.paidRequests)
                    ).toFixed(4)
                  )
                : 0,
          },
          high_020_plus: {
            ...priceElasticity.high_020_plus,
            conversionRate:
              priceElasticity.high_020_plus.challenges402 + priceElasticity.high_020_plus.paidRequests > 0
                ? Number(
                    (
                      priceElasticity.high_020_plus.paidRequests /
                      (priceElasticity.high_020_plus.challenges402 + priceElasticity.high_020_plus.paidRequests)
                    ).toFixed(4)
                  )
                : 0,
          },
        },
        recent402Probes: forensicProbes.slice(-25).reverse(),
      },
    };
  }
}

/**
 * Safely decodes the base64 JSON X-PAYMENT header to extract the payer EVM wallet address.
 */
export function extractPayerFromXPaymentHeader(headerValue: string | undefined): string | null {
  if (!headerValue) return null;
  try {
    const decoded = JSON.parse(Buffer.from(headerValue, "base64").toString("utf8")) as {
      payload?: { authorization?: { from?: string } };
    };
    const from = decoded?.payload?.authorization?.from;
    return typeof from === "string" ? from : null;
  } catch {
    return null;
  }
}

/**
 * Safely decodes the base64 JSON X-PAYMENT-RESPONSE header to extract the settlement tx hash.
 */
export function extractSettlementFromResponseHeader(
  headerValue: string | number | string[] | undefined
): { success: boolean; transaction: string | null; payer: string | null } | null {
  if (!headerValue || typeof headerValue !== "string") return null;
  try {
    const decoded = JSON.parse(Buffer.from(headerValue, "base64").toString("utf8")) as {
      success?: boolean;
      transaction?: string;
      payer?: string;
    };
    return {
      success: Boolean(decoded.success),
      transaction: typeof decoded.transaction === "string" ? decoded.transaction : null,
      payer: typeof decoded.payer === "string" ? decoded.payer : null,
    };
  } catch {
    return null;
  }
}
