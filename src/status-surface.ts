import { CATALOG_VERSION } from "./catalog.js";
import type { CreditBreakagePolicy, CreditLiabilityReport } from "./credits.js";
import type { ScoreLedgerSummary } from "./ledger.js";
import type { ReconciliationReport } from "./payment-ledger.js";

export const DEFAULT_LATENCY_BUFFER_SIZE = 1_000;

export interface LatencySample {
  readonly statusCode: number;
  readonly latencyMs: number;
  readonly timestampMs: number;
}

export interface LatencyTrackerOptions {
  /** Maximum samples retained in the bounded ring buffer. Defaults to 1,000. */
  maxSamples?: number;
  /** Process/tracker start epoch in milliseconds. Defaults to now(). */
  startedAtMs?: number;
  /** Clock function for deterministic testing. Defaults to Date.now. */
  now?: () => number;
}

export interface LatencySnapshot {
  sampleCount: number;
  maxSamples: number;
  p50Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  errorRatePct: number | null;
  server5xxCount: number;
  uptimeSeconds: number;
}

export type MetricStatus = "MEASURED" | "NOT_MEASURED";

export type MetricCategory =
  | "reliability"
  | "financial_integrity"
  | "calibration"
  | "unit_economics";

export interface ProofMetricEntry<T = number | boolean | string | null> {
  key: string;
  label: string;
  category: MetricCategory;
  value: T | null;
  displayValue: string;
  unit?: string;
  measured: boolean;
  status: MetricStatus;
  policy?: string;
  note: string;
}

export interface ReliabilityProofInputs {
  latency: LatencySnapshot;
  paymentReconciliation: ReconciliationReport;
  creditLiability: CreditLiabilityReport;
  scoreLedger: Pick<
    ScoreLedgerSummary,
    "totalRecorded" | "storedCount" | "chainValid" | "calibrationProgress"
  >;
  generatedAt?: string;
  serviceName?: string;
  serviceVersion?: string;
}

export interface ReliabilityProofReport {
  schemaVersion: "1.0.0";
  service: string;
  version: string;
  generatedAt: string;
  overallStatus: "OPERATIONAL" | "DEGRADED";
  honestyPolicy: string;
  piiPolicy: string;
  summary: {
    measuredMetricCount: number;
    notMeasuredMetricCount: number;
    totalMetricCount: number;
  };
  liveLatency: LatencySnapshot;
  ledgerHealth: {
    paymentLedgerBalanced: boolean;
    totalPaymentClaims: number;
    creditReserveRatioKappa: number | null;
    creditReserveTargetKappa: number;
    creditReserveHealthy: boolean;
    creditBreakagePolicy: CreditBreakagePolicy;
    scoreArchiveCount: number;
    scoreChainValid: boolean;
    calibrationLabeledCount: number;
    calibrationTargetN: number;
    calibrationStatus: ScoreLedgerSummary["calibrationProgress"]["status"];
  };
  measuredMetrics: {
    p50Ms: ProofMetricEntry<number>;
    p95Ms: ProofMetricEntry<number>;
    p99Ms: ProofMetricEntry<number>;
    errorRatePct: ProofMetricEntry<number>;
    uptimeSeconds: ProofMetricEntry<number>;
    totalPaymentClaims: ProofMetricEntry<number>;
    ledgerBalanced: ProofMetricEntry<boolean>;
    creditReserveRatioKappa: ProofMetricEntry<number>;
    scoreArchiveCount: ProofMetricEntry<number>;
    calibrationLabeledCount: ProofMetricEntry<number>;
  };
  unmeasuredMetrics: {
    marginalCostPerCallUsd: ProofMetricEntry<null>;
    scoreSensitivitySpecificity: ProofMetricEntry<null>;
    churnCohort30d: ProofMetricEntry<null>;
    disputeRatePct: ProofMetricEntry<null>;
    payoutHoldDays: ProofMetricEntry<null>;
    usdcToAedTotalCostPct: ProofMetricEntry<null>;
    breakageRatePct: ProofMetricEntry<null>;
  };
  metricsTable: ProofMetricEntry<number | boolean | string | null>[];
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

/**
 * Nearest-rank percentile on a pre-sorted ascending array of finite numbers.
 * Returns null when the array is empty — never fabricates a percentile.
 */
export function computePercentile(sortedAscending: readonly number[], percentile: number): number | null {
  const n = sortedAscending.length;
  if (n === 0) return null;
  const clampedP = Math.min(100, Math.max(0, percentile));
  const rank = Math.ceil((clampedP / 100) * n);
  const index = Math.min(n - 1, Math.max(0, rank - 1));
  return round2(sortedAscending[index]);
}

/**
 * Bounded in-memory ring buffer tracking strictly anonymized HTTP latency & status samples.
 * Zero PII: never stores IP addresses, wallet addresses, API keys, headers, or request payloads.
 */
export class LatencyTracker {
  private readonly maxSamples: number;
  private readonly now: () => number;
  private readonly startedAtMs: number;
  private readonly buffer: Array<LatencySample | undefined>;
  private writeIndex = 0;
  private count = 0;

  constructor(options: LatencyTrackerOptions = {}) {
    const requestedMax = options.maxSamples ?? DEFAULT_LATENCY_BUFFER_SIZE;
    if (!Number.isInteger(requestedMax) || requestedMax < 1) {
      throw new RangeError(`LatencyTracker maxSamples must be a positive integer, got ${requestedMax}`);
    }
    this.maxSamples = requestedMax;
    this.now = options.now ?? (() => Date.now());
    this.startedAtMs = options.startedAtMs ?? this.now();
    this.buffer = new Array<LatencySample | undefined>(this.maxSamples);
  }

  /**
   * Record a single request observation. Only statusCode, latencyMs, and timestampMs are stored.
   */
  record(latencyMs: number, statusCode: number, timestampMs?: number): void {
    if (!Number.isFinite(latencyMs)) return;
    if (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) return;

    const sample: LatencySample = {
      statusCode,
      latencyMs: Math.max(0, round2(latencyMs)),
      timestampMs: timestampMs !== undefined && Number.isFinite(timestampMs) ? Math.trunc(timestampMs) : this.now(),
    };

    this.buffer[this.writeIndex] = sample;
    this.writeIndex = (this.writeIndex + 1) % this.maxSamples;
    if (this.count < this.maxSamples) {
      this.count += 1;
    }
  }

  /**
   * Return an ordered copy of currently retained samples (oldest -> newest).
   */
  getSamples(): LatencySample[] {
    if (this.count === 0) return [];
    const result: LatencySample[] = [];
    const startIndex = this.count < this.maxSamples ? 0 : this.writeIndex;
    for (let i = 0; i < this.count; i += 1) {
      const item = this.buffer[(startIndex + i) % this.maxSamples];
      if (item) {
        result.push({
          statusCode: item.statusCode,
          latencyMs: item.latencyMs,
          timestampMs: item.timestampMs,
        });
      }
    }
    return result;
  }

  /**
   * Compute live p50/p95/p99 latency percentiles, 5xx error rate, and uptime.
   * Returns null for percentiles and errorRatePct when sampleCount === 0 (never fabricates).
   */
  getSnapshot(): LatencySnapshot {
    const uptimeSeconds = Math.max(0, Math.floor((this.now() - this.startedAtMs) / 1000));

    if (this.count === 0) {
      return {
        sampleCount: 0,
        maxSamples: this.maxSamples,
        p50Ms: null,
        p95Ms: null,
        p99Ms: null,
        errorRatePct: null,
        server5xxCount: 0,
        uptimeSeconds,
      };
    }

    const latencies: number[] = [];
    let server5xxCount = 0;

    for (let i = 0; i < this.count; i += 1) {
      const sample = this.buffer[i];
      if (!sample) continue;
      latencies.push(sample.latencyMs);
      if (sample.statusCode >= 500 && sample.statusCode <= 599) {
        server5xxCount += 1;
      }
    }

    latencies.sort((a, b) => a - b);

    return {
      sampleCount: latencies.length,
      maxSamples: this.maxSamples,
      p50Ms: computePercentile(latencies, 50),
      p95Ms: computePercentile(latencies, 95),
      p99Ms: computePercentile(latencies, 99),
      errorRatePct: round2((server5xxCount / latencies.length) * 100),
      server5xxCount,
      uptimeSeconds,
    };
  }

  reset(): void {
    this.buffer.fill(undefined);
    this.writeIndex = 0;
    this.count = 0;
  }
}

function makeLatencyMetric(
  key: string,
  label: string,
  value: number | null,
  unit: string,
  sampleCount: number,
  noteWhenMeasured: string
): ProofMetricEntry<number> {
  if (value === null || sampleCount === 0) {
    return {
      key,
      label,
      category: "reliability",
      value: null,
      displayValue: "NOT_MEASURED",
      unit,
      measured: false,
      status: "NOT_MEASURED",
      note: "Awaiting live HTTP samples in current process ring buffer (0 samples recorded).",
    };
  }
  return {
    key,
    label,
    category: "reliability",
    value,
    displayValue: `${value} ${unit}`,
    unit,
    measured: true,
    status: "MEASURED",
    note: noteWhenMeasured,
  };
}

/**
 * Combines live latency telemetry, double-entry payment reconciliation, prepaid credit liability,
 * and prospective score archive calibration into a single machine-readable status & unit-economics report.
 *
 * Strict Honesty Rule: every metric lacking live empirical measurement is explicitly emitted as
 * `{ status: "NOT_MEASURED", value: null, measured: false }` — zero fabricated numbers.
 */
export function buildReliabilityProofReport(inputs: ReliabilityProofInputs): ReliabilityProofReport {
  const { latency, paymentReconciliation, creditLiability, scoreLedger } = inputs;
  const generatedAt = inputs.generatedAt ?? new Date().toISOString();
  const service = inputs.serviceName ?? "BaseGuard";
  const version = inputs.serviceVersion ?? CATALOG_VERSION;

  const targetN = scoreLedger.calibrationProgress.targetSampleSize;
  const labeledCount = scoreLedger.calibrationProgress.labeledCount;
  const kappaValue =
    creditLiability.reserveRatioKappa !== null ? round4(creditLiability.reserveRatioKappa) : null;

  const p50Ms = makeLatencyMetric(
    "p50Ms",
    "HTTP Latency p50",
    latency.p50Ms,
    "ms",
    latency.sampleCount,
    `Computed over ${latency.sampleCount} anonymized requests in ring buffer (capacity ${latency.maxSamples}).`
  );

  const p95Ms = makeLatencyMetric(
    "p95Ms",
    "HTTP Latency p95",
    latency.p95Ms,
    "ms",
    latency.sampleCount,
    `Computed over ${latency.sampleCount} anonymized requests in ring buffer (capacity ${latency.maxSamples}).`
  );

  const p99Ms = makeLatencyMetric(
    "p99Ms",
    "HTTP Latency p99",
    latency.p99Ms,
    "ms",
    latency.sampleCount,
    `Computed over ${latency.sampleCount} anonymized requests in ring buffer (capacity ${latency.maxSamples}).`
  );

  const errorRatePct = makeLatencyMetric(
    "errorRatePct",
    "HTTP 5xx Error Rate",
    latency.errorRatePct,
    "%",
    latency.sampleCount,
    `${latency.server5xxCount} server 5xx responses out of ${latency.sampleCount} sampled requests.`
  );

  const uptimeSeconds: ProofMetricEntry<number> = {
    key: "uptimeSeconds",
    label: "Process Uptime",
    category: "reliability",
    value: latency.uptimeSeconds,
    displayValue: `${latency.uptimeSeconds} s`,
    unit: "s",
    measured: true,
    status: "MEASURED",
    note: "Live monotonic elapsed seconds since service tracker initialization.",
  };

  const totalPaymentClaims: ProofMetricEntry<number> = {
    key: "totalPaymentClaims",
    label: "Total Payment Claims",
    category: "financial_integrity",
    value: paymentReconciliation.totalClaims,
    displayValue: String(paymentReconciliation.totalClaims),
    unit: "claims",
    measured: true,
    status: "MEASURED",
    note: "Total unique payment claims recorded across all payment rails in PaymentLedger.",
  };

  const ledgerBalanced: ProofMetricEntry<boolean> = {
    key: "ledgerBalanced",
    label: "Double-Entry Ledger Balanced",
    category: "financial_integrity",
    value: paymentReconciliation.balanced,
    displayValue: paymentReconciliation.balanced ? "BALANCED" : "IMBALANCED",
    measured: true,
    status: "MEASURED",
    note: `Total debits (${paymentReconciliation.totalDebitsMicroUsd} µUSD) vs total credits (${paymentReconciliation.totalCreditsMicroUsd} µUSD).`,
  };

  const creditReserveRatioKappa: ProofMetricEntry<number> =
    kappaValue !== null
      ? {
          key: "creditReserveRatioKappa",
          label: "Prepaid Credit Reserve Ratio (κ)",
          category: "financial_integrity",
          value: kappaValue,
          displayValue: `${kappaValue.toFixed(2)}x`,
          unit: "ratio",
          measured: true,
          status: "MEASURED",
          note: `Target κ >= ${creditLiability.requiredReserveTargetKappa.toFixed(2)}x against outstanding prepaid liability (${creditLiability.outstandingLiabilityMicroUsd} µUSD).`,
        }
      : {
          key: "creditReserveRatioKappa",
          label: "Prepaid Credit Reserve Ratio (κ)",
          category: "financial_integrity",
          value: null,
          displayValue: "NOT_MEASURED",
          unit: "ratio",
          measured: false,
          status: "NOT_MEASURED",
          note: `No outstanding prepaid credit liability yet (0 µUSD); target κ >= ${creditLiability.requiredReserveTargetKappa.toFixed(2)}x once deposits are active.`,
        };

  const scoreArchiveCount: ProofMetricEntry<number> = {
    key: "scoreArchiveCount",
    label: "Hash-Chained Score Archive Count",
    category: "calibration",
    value: scoreLedger.totalRecorded,
    displayValue: String(scoreLedger.totalRecorded),
    unit: "records",
    measured: true,
    status: "MEASURED",
    note:
      scoreLedger.totalRecorded === 0
        ? "Hash chain integrity: EMPTY (0 entries recorded yet — nothing verified; pre-2026-12-30 entries were lost on deploy/restart and not backfilled)."
        : `Hash chain integrity: ${scoreLedger.chainValid ? "CONSISTENT" : "INVALID"} (${scoreLedger.storedCount} entries retained in active window; no external anchor yet).`,
  };

  const calibrationLabeledCount: ProofMetricEntry<number> = {
    key: "calibrationLabeledCount",
    label: "Prospective Calibration Outcomes",
    category: "calibration",
    value: labeledCount,
    displayValue: `${labeledCount} / ${targetN}`,
    unit: `/ ${targetN}`,
    measured: true,
    status: "MEASURED",
    note: `Status: ${scoreLedger.calibrationProgress.status} (${scoreLedger.calibrationProgress.progressPct}% of n=${targetN} prospective target).`,
  };

  const marginalCostPerCallUsd: ProofMetricEntry<null> = {
    key: "marginalCostPerCallUsd",
    label: "Marginal Cost per API Call (USD)",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "USD",
    measured: false,
    status: "NOT_MEASURED",
    note: "Requires empirical upstream RPC, compute, and LLM invoice reconciliation across production traffic.",
  };

  const scoreSensitivitySpecificity: ProofMetricEntry<null> = {
    key: "scoreSensitivitySpecificity",
    label: "Score Sensitivity & Specificity",
    category: "calibration",
    value: null,
    displayValue: "NOT_MEASURED",
    measured: false,
    status: "NOT_MEASURED",
    note: `Blocked until n=${targetN} prospective labeled outcomes are collected (${labeledCount} / ${targetN} currently labeled).`,
  };

  const churnCohort30d: ProofMetricEntry<null> = {
    key: "churnCohort30d",
    label: "30-Day Paid Cohort Churn",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "%",
    measured: false,
    status: "NOT_MEASURED",
    note: "Requires at least one completed 30-day recurring paid cohort cycle.",
  };

  const disputeRatePct: ProofMetricEntry<null> = {
    key: "disputeRatePct",
    label: "Card / Payment Dispute Rate",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "%",
    measured: false,
    status: "NOT_MEASURED",
    note: "Card MoR rail is not yet live; dispute rate will be measured from live settlement windows.",
  };

  const payoutHoldDays: ProofMetricEntry<null> = {
    key: "payoutHoldDays",
    label: "Observed Payout Hold Window",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "days",
    measured: false,
    status: "NOT_MEASURED",
    note: "Requires completed live MoR / Stars payout settlements to observe actual hold duration.",
  };

  const usdcToAedTotalCostPct: ProofMetricEntry<null> = {
    key: "usdcToAedTotalCostPct",
    label: "USDC-to-AED Total Off-Ramp Cost",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "%",
    measured: false,
    status: "NOT_MEASURED",
    note: "Requires completed live USDC -> AED treasury settlement receipts (FX spread + network + bank fees).",
  };

  const breakageRatePct: ProofMetricEntry<null> = {
    key: "breakageRatePct",
    label: "Prepaid Credit Breakage Rate",
    category: "unit_economics",
    value: null,
    displayValue: "NOT_MEASURED",
    unit: "%",
    measured: false,
    status: "NOT_MEASURED",
    policy: creditLiability.breakagePolicy,
    note: "Policy: ZERO_BREAKAGE_TARGET (credits never expire; unused balances >= $5 eligible for refund). No empirical breakage measured.",
  };

  const measuredMetrics = {
    p50Ms,
    p95Ms,
    p99Ms,
    errorRatePct,
    uptimeSeconds,
    totalPaymentClaims,
    ledgerBalanced,
    creditReserveRatioKappa,
    scoreArchiveCount,
    calibrationLabeledCount,
  };

  const unmeasuredMetrics = {
    marginalCostPerCallUsd,
    scoreSensitivitySpecificity,
    churnCohort30d,
    disputeRatePct,
    payoutHoldDays,
    usdcToAedTotalCostPct,
    breakageRatePct,
  };

  const metricsTable: ProofMetricEntry<number | boolean | string | null>[] = [
    p50Ms,
    p95Ms,
    p99Ms,
    errorRatePct,
    uptimeSeconds,
    totalPaymentClaims,
    ledgerBalanced,
    creditReserveRatioKappa,
    scoreArchiveCount,
    calibrationLabeledCount,
    marginalCostPerCallUsd,
    scoreSensitivitySpecificity,
    churnCohort30d,
    disputeRatePct,
    payoutHoldDays,
    usdcToAedTotalCostPct,
    breakageRatePct,
  ];

  const measuredMetricCount = metricsTable.filter((m) => m.measured).length;
  const notMeasuredMetricCount = metricsTable.length - measuredMetricCount;

  const isDegraded =
    !paymentReconciliation.balanced ||
    !scoreLedger.chainValid ||
    !creditLiability.reserveHealthy ||
    (latency.errorRatePct !== null && latency.errorRatePct >= 5);

  return {
    schemaVersion: "1.0.0",
    service,
    version,
    generatedAt,
    overallStatus: isDegraded ? "DEGRADED" : "OPERATIONAL",
    honestyPolicy:
      "Every metric without live empirical telemetry is explicitly marked NOT_MEASURED (value: null, measured: false). Zero fabricated numbers.",
    piiPolicy:
      "Latency ring buffer stores strictly { statusCode, latencyMs, timestampMs }. Zero IP addresses, wallet addresses, or personal data.",
    summary: {
      measuredMetricCount,
      notMeasuredMetricCount,
      totalMetricCount: metricsTable.length,
    },
    liveLatency: { ...latency },
    ledgerHealth: {
      paymentLedgerBalanced: paymentReconciliation.balanced,
      totalPaymentClaims: paymentReconciliation.totalClaims,
      creditReserveRatioKappa: kappaValue,
      creditReserveTargetKappa: creditLiability.requiredReserveTargetKappa,
      creditReserveHealthy: creditLiability.reserveHealthy,
      creditBreakagePolicy: creditLiability.breakagePolicy,
      scoreArchiveCount: scoreLedger.totalRecorded,
      scoreChainValid: scoreLedger.chainValid,
      calibrationLabeledCount: labeledCount,
      calibrationTargetN: targetN,
      calibrationStatus: scoreLedger.calibrationProgress.status,
    },
    measuredMetrics,
    unmeasuredMetrics,
    metricsTable,
  };
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDuration(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const days = Math.floor(safe / 86_400);
  const hours = Math.floor((safe % 86_400) / 3_600);
  const mins = Math.floor((safe % 3_600) / 60);
  const secs = safe % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

/**
 * Renders a dark-themed, zero-PII, HTML-escaped public reliability & honesty proof page for GET /status.
 */
export function renderStatusPageHtml(report: ReliabilityProofReport): string {
  const serviceEsc = escapeHtml(report.service);
  const versionEsc = escapeHtml(report.version);
  const generatedAtEsc = escapeHtml(report.generatedAt);
  const overallEsc = escapeHtml(report.overallStatus);
  const statusPillClass = report.overallStatus === "OPERATIONAL" ? "pill-ok" : "pill-warn";

  const p50Text = escapeHtml(report.measuredMetrics.p50Ms.displayValue);
  const p95Text = escapeHtml(report.measuredMetrics.p95Ms.displayValue);
  const p99Text = escapeHtml(report.measuredMetrics.p99Ms.displayValue);
  const errText = escapeHtml(report.measuredMetrics.errorRatePct.displayValue);
  const uptimeText = escapeHtml(formatDuration(report.liveLatency.uptimeSeconds));
  const ledgerText = report.ledgerHealth.paymentLedgerBalanced ? "BALANCED" : "IMBALANCED";
  const ledgerPillClass = report.ledgerHealth.paymentLedgerBalanced ? "pill-ok" : "pill-err";
  const kappaText = escapeHtml(report.measuredMetrics.creditReserveRatioKappa.displayValue);
  const calText = escapeHtml(report.measuredMetrics.calibrationLabeledCount.displayValue);

  const tableRowsHtml = report.metricsTable
    .map((row) => {
      const badgeClass = row.measured ? "badge-measured" : "badge-unmeasured";
      const policySuffix = row.policy ? ` · Policy: ${row.policy}` : "";
      return `      <tr>
        <td><strong>${escapeHtml(row.label)}</strong><div class="metric-key"><code>${escapeHtml(row.key)}</code></div></td>
        <td><span class="cat-tag">${escapeHtml(row.category)}</span></td>
        <td><span class="badge ${badgeClass}">${escapeHtml(row.status)}</span></td>
        <td class="val-cell">${escapeHtml(row.displayValue)}</td>
        <td class="note-cell">${escapeHtml(row.note + policySuffix)}</td>
      </tr>`;
    })
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Reliability &amp; Honesty Status — ${serviceEsc}</title>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0a0d14; color: #e6edf3; line-height: 1.6; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 40px 24px 72px; }
    .nav { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 28px; font-size: 14px; }
    .nav a { color: #79c0ff; text-decoration: none; }
    .nav a:hover { text-decoration: underline; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }
    h1 { font-size: 30px; margin: 0 0 6px; color: #ffffff; }
    .sub { color: #8b949e; margin: 0; font-size: 14px; }
    .pill { display: inline-block; padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.04em; }
    .pill-ok { background: #0f2e1d; color: #3fb950; border: 1px solid #238636; }
    .pill-warn { background: #33240a; color: #d29922; border: 1px solid #9e6a03; }
    .pill-err { background: #3b1219; color: #f85149; border: 1px solid #da3633; }
    .banner { background: #111622; border: 1px solid #21262d; border-radius: 10px; padding: 14px 18px; margin-bottom: 24px; font-size: 13px; color: #c9d1d9; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 28px; }
    .kpi { background: #111622; border: 1px solid #21262d; border-radius: 10px; padding: 16px; }
    .kpi-label { font-size: 12px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 6px; }
    .kpi-value { font-size: 22px; font-weight: 700; color: #ffffff; }
    .kpi-meta { font-size: 12px; color: #8b949e; margin-top: 4px; }
    h2 { font-size: 20px; margin: 28px 0 12px; color: #f0f6fc; border-bottom: 1px solid #21262d; padding-bottom: 6px; }
    .table-wrap { overflow-x: auto; background: #111622; border: 1px solid #21262d; border-radius: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #21262d; vertical-align: top; }
    th { color: #8b949e; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; background: #0d1117; }
    tr:last-child td { border-bottom: none; }
    .metric-key { margin-top: 2px; }
    code { background: #161b22; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #a5d6ff; }
    .cat-tag { font-size: 12px; color: #8b949e; white-space: nowrap; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
    .badge-measured { background: #0f2e1d; color: #3fb950; border: 1px solid #238636; }
    .badge-unmeasured { background: #1f242c; color: #d29922; border: 1px solid #6e5010; }
    .val-cell { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; white-space: nowrap; color: #f0f6fc; }
    .note-cell { color: #c9d1d9; font-size: 13px; }
    .footer { margin-top: 40px; padding-top: 18px; border-top: 1px solid #21262d; font-size: 13px; color: #8b949e; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
    .footer a { color: #79c0ff; text-decoration: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/">BaseGuard Home</a>
      <a href="/radar">Radar</a>
      <a href="/credits">Prepaid Credits</a>
      <a href="/ledger">Public Ledger</a>
      <a href="/status">Status</a>
      <a href="/api/v1/status">JSON API</a>
      <a href="/security-audit">Security Audit</a>
      <a href="/methodology">Methodology</a>
    </nav>

    <div class="header">
      <div>
        <h1>${serviceEsc} Reliability Proof Surface</h1>
        <p class="sub">Version ${versionEsc} · Snapshot generated ${generatedAtEsc}</p>
      </div>
      <span class="pill ${statusPillClass}">${overallEsc}</span>
    </div>

    <div class="banner">
      <strong>Measurement Honesty Policy:</strong> ${escapeHtml(report.honestyPolicy)}<br />
      <strong>Privacy Guarantee:</strong> ${escapeHtml(report.piiPolicy)}
    </div>

    <div class="grid">
      <div class="kpi">
        <div class="kpi-label">Latency p50 / p95 / p99</div>
        <div class="kpi-value">${p50Text}</div>
        <div class="kpi-meta">p95: ${p95Text} · p99: ${p99Text} (${report.liveLatency.sampleCount} samples)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">5xx Error Rate</div>
        <div class="kpi-value">${errText}</div>
        <div class="kpi-meta">${report.liveLatency.server5xxCount} server 5xx errors</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Process Uptime</div>
        <div class="kpi-value">${uptimeText}</div>
        <div class="kpi-meta">${report.liveLatency.uptimeSeconds} seconds elapsed</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Payment Ledger</div>
        <div class="kpi-value"><span class="pill ${ledgerPillClass}">${ledgerText}</span></div>
        <div class="kpi-meta">${report.ledgerHealth.totalPaymentClaims} claims · κ = ${kappaText}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Score Calibration</div>
        <div class="kpi-value">${calText}</div>
        <div class="kpi-meta">${report.ledgerHealth.scoreArchiveCount} archived · chain ${report.ledgerHealth.scoreChainValid ? "VALID" : "INVALID"}</div>
      </div>
    </div>

    <h2>Measured vs. NOT_MEASURED Transparency Table</h2>
    <p class="sub" style="margin-bottom:14px;">${report.summary.measuredMetricCount} measured live metrics · ${report.summary.notMeasuredMetricCount} explicitly unmeasured metrics (zero estimates or placeholders).</p>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Metric</th>
            <th>Category</th>
            <th>Status</th>
            <th>Value</th>
            <th>Methodology / Evidence Note</th>
          </tr>
        </thead>
        <tbody>
${tableRowsHtml}
        </tbody>
      </table>
    </div>

    <div class="footer">
      <span>${serviceEsc} · Schema v${escapeHtml(report.schemaVersion)}</span>
      <span>Machine-readable feed: <a href="/api/v1/status">/api/v1/status</a></span>
    </div>
  </div>
</body>
</html>`;
}
