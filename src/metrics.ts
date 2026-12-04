import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

export type TelemetryEventType =
  | "402_CHALLENGE"
  | "PAYMENT_SETTLED"
  | "PAYMENT_FAILED"
  | "FREE_REQUEST";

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
}

export interface EndpointMetrics {
  challenges402: number;
  paidRequests: number;
  paymentFailures: number;
  conversionRate: number;
  revenueMicroUsdc: number;
  revenueUsdc: string;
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
    this.events.push(event);
    if (this.events.length > MAX_IN_MEMORY_EVENTS) {
      this.events.shift();
    }
    if (this.baseLogPath) {
      try {
        const rotatedPath = getRotatedLogPath(this.baseLogPath, utcDateStamp(event.timestamp));
        appendFileSync(rotatedPath, `${JSON.stringify(event)}\n`, "utf8");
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
