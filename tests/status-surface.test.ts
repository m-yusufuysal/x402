import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PrepaidCreditStore } from "../src/credits.js";
import { CALIBRATION_TARGET_N, ScoreLedger } from "../src/ledger.js";
import { PaymentLedger } from "../src/payment-ledger.js";
import {
  LatencyTracker,
  buildReliabilityProofReport,
  computePercentile,
  escapeHtml,
  renderStatusPageHtml,
} from "../src/status-surface.js";
import { SharedRedeemedTxStore } from "../src/storage.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "baseguard-status-surface-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("Madde 16 — LatencyTracker (Zero-PII Bounded Ring Buffer)", () => {
  it("returns null percentiles and null errorRatePct when sampleCount === 0 (never fabricates)", () => {
    let fakeNow = 1_700_000_000_000;
    const tracker = new LatencyTracker({
      startedAtMs: fakeNow,
      now: () => fakeNow,
    });

    fakeNow += 125_000;
    const snap = tracker.getSnapshot();
    expect(snap).toEqual({
      sampleCount: 0,
      maxSamples: 1_000,
      p50Ms: null,
      p95Ms: null,
      p99Ms: null,
      errorRatePct: null,
      server5xxCount: 0,
      uptimeSeconds: 125,
    });
    expect(computePercentile([], 50)).toBeNull();
  });

  it("computes exact p50, p95, p99 and 5xx error rate on known sample arrays", () => {
    let fakeNow = 1_700_000_000_000;
    const tracker = new LatencyTracker({
      maxSamples: 1_000,
      startedAtMs: fakeNow,
      now: () => fakeNow,
    });

    // Insert 1..100 in reverse order to ensure sorting is applied
    for (let i = 100; i >= 1; i -= 1) {
      // 3 server 5xx errors (500, 502, 503), 5 client 4xx errors (should NOT count as 5xx)
      let status = 200;
      if (i === 98) status = 500;
      else if (i === 99) status = 502;
      else if (i === 100) status = 503;
      else if (i <= 5) status = 400;
      tracker.record(i, status, fakeNow + i);
    }

    fakeNow += 60_000;
    const snap = tracker.getSnapshot();
    expect(snap.sampleCount).toBe(100);
    expect(snap.p50Ms).toBe(50);
    expect(snap.p95Ms).toBe(95);
    expect(snap.p99Ms).toBe(99);
    expect(snap.server5xxCount).toBe(3);
    expect(snap.errorRatePct).toBe(3);
    expect(snap.uptimeSeconds).toBe(60);

    // Verify 10-element array exact nearest-rank math
    const tracker10 = new LatencyTracker();
    for (const v of [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]) {
      tracker10.record(v, 200);
    }
    const snap10 = tracker10.getSnapshot();
    expect(snap10.p50Ms).toBe(50);
    expect(snap10.p95Ms).toBe(100);
    expect(snap10.p99Ms).toBe(100);
    expect(snap10.errorRatePct).toBe(0);

    // Single sample
    const single = new LatencyTracker();
    single.record(42.5, 200);
    expect(single.getSnapshot()).toMatchObject({
      sampleCount: 1,
      p50Ms: 42.5,
      p95Ms: 42.5,
      p99Ms: 42.5,
      errorRatePct: 0,
    });
  });

  it("enforces bounded ring buffer eviction and stores strictly zero-PII fields", () => {
    const tracker = new LatencyTracker({ maxSamples: 5 });

    // Record 10 samples; only the latest 5 (60, 70, 80, 90, 100) should remain
    for (let i = 1; i <= 10; i += 1) {
      tracker.record(i * 10, i === 10 ? 503 : 200, 1_700_000_000_000 + i);
    }

    // Invalid samples should be safely ignored
    tracker.record(Number.NaN, 200);
    tracker.record(Number.POSITIVE_INFINITY, 200);
    tracker.record(15, 99);
    tracker.record(15, 600);
    tracker.record(15, 200.5);

    const samples = tracker.getSamples();
    expect(samples).toHaveLength(5);
    expect(samples.map((s) => s.latencyMs)).toEqual([60, 70, 80, 90, 100]);

    for (const sample of samples) {
      expect(Object.keys(sample).sort()).toEqual(["latencyMs", "statusCode", "timestampMs"]);
    }

    const snap = tracker.getSnapshot();
    expect(snap.sampleCount).toBe(5);
    expect(snap.p50Ms).toBe(80);
    expect(snap.p95Ms).toBe(100);
    expect(snap.p99Ms).toBe(100);
    expect(snap.server5xxCount).toBe(1);
    expect(snap.errorRatePct).toBe(20);
  });
});

describe("Madde 16 — buildReliabilityProofReport (Measured vs NOT_MEASURED Honesty)", () => {
  it("combines live telemetry & ledgers and strictly marks all 7 unmeasured metrics NOT_MEASURED", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const paymentLedger = new PaymentLedger(join(dir, "payment-ledger-main.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);
    const scoreLedger = new ScoreLedger(join(dir, "score-ledger.json"));

    try {
      let fakeNow = 1_700_000_000_000;
      const tracker = new LatencyTracker({ startedAtMs: fakeNow, now: () => fakeNow });
      for (let i = 1; i <= 20; i += 1) {
        tracker.record(i * 5, 200, fakeNow + i);
      }
      fakeNow += 3_665_000; // 1h 1m 5s

      // Seed real PaymentLedger claim
      paymentLedger.claimPayment({
        paymentIdentity: "x402:0xabc123",
        rail: "x402_usdc",
        purpose: "api_call",
        beneficiary: "baseguard",
        amountMicroUsd: 25_000,
      });

      // Seed real PrepaidCreditStore deposit ($10 + 5% bonus = $10.50) with healthy reserve backing
      creditStore.redeemDeposit({
        txHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
        depositedMicroUsd: 10_000_000,
      });
      // Backing asset = $12.60 against $10.50 liability -> κ = 1.20 (>= 1.10 healthy)
      const creditLiability = creditStore.getLiabilityReport(12_600_000);

      // Seed real ScoreLedger entry
      scoreLedger.record({
        service: "token-risk-audit",
        chain: "base",
        subject: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        score: 92,
        verdict: "SAFE",
      });

      const report = buildReliabilityProofReport({
        latency: tracker.getSnapshot(),
        paymentReconciliation: paymentLedger.getReconciliationReport(),
        creditLiability,
        scoreLedger: scoreLedger.getSummary(),
        generatedAt: "2026-12-15T12:45:00.000Z",
      });

      expect(report.overallStatus).toBe("OPERATIONAL");
      expect(report.summary.totalMetricCount).toBe(17);
      expect(report.summary.measuredMetricCount).toBe(10);
      expect(report.summary.notMeasuredMetricCount).toBe(7);

      // All 10 live metrics are measured
      expect(report.measuredMetrics.p50Ms).toMatchObject({ value: 50, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.p95Ms).toMatchObject({ value: 95, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.p99Ms).toMatchObject({ value: 100, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.errorRatePct).toMatchObject({ value: 0, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.uptimeSeconds).toMatchObject({ value: 3665, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.totalPaymentClaims).toMatchObject({ value: 1, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.ledgerBalanced).toMatchObject({ value: true, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.creditReserveRatioKappa).toMatchObject({
        value: 1.2,
        measured: true,
        status: "MEASURED",
      });
      expect(report.measuredMetrics.scoreArchiveCount).toMatchObject({ value: 1, measured: true, status: "MEASURED" });
      expect(report.measuredMetrics.calibrationLabeledCount).toMatchObject({
        value: 0,
        displayValue: `0 / ${CALIBRATION_TARGET_N}`,
        measured: true,
        status: "MEASURED",
      });

      // All 7 unmeasured metrics MUST strictly be NOT_MEASURED with value: null, measured: false
      const unmeasuredKeys = [
        "marginalCostPerCallUsd",
        "scoreSensitivitySpecificity",
        "churnCohort30d",
        "disputeRatePct",
        "payoutHoldDays",
        "usdcToAedTotalCostPct",
        "breakageRatePct",
      ] as const;

      for (const key of unmeasuredKeys) {
        const entry = report.unmeasuredMetrics[key];
        expect(entry.status).toBe("NOT_MEASURED");
        expect(entry.value).toBeNull();
        expect(entry.measured).toBe(false);
        expect(entry.displayValue).toBe("NOT_MEASURED");
      }

      expect(report.unmeasuredMetrics.breakageRatePct.policy).toBe("ZERO_BREAKAGE_TARGET");
      expect(report.unmeasuredMetrics.scoreSensitivitySpecificity.note).toContain("457");
    } finally {
      sharedStore.close();
      paymentLedger.close();
    }
  });

  it("marks latency metrics NOT_MEASURED when tracker is empty and flags DEGRADED on high error rate", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const paymentLedger = new PaymentLedger(join(dir, "payment-ledger-main.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);
    const scoreLedger = new ScoreLedger(join(dir, "score-ledger.json"));

    try {
      const emptyTracker = new LatencyTracker();
      const emptyReport = buildReliabilityProofReport({
        latency: emptyTracker.getSnapshot(),
        paymentReconciliation: paymentLedger.getReconciliationReport(),
        creditLiability: creditStore.getLiabilityReport(),
        scoreLedger: scoreLedger.getSummary(),
      });

      expect(emptyReport.measuredMetrics.p50Ms).toMatchObject({
        value: null,
        measured: false,
        status: "NOT_MEASURED",
      });
      expect(emptyReport.measuredMetrics.p95Ms.status).toBe("NOT_MEASURED");
      expect(emptyReport.measuredMetrics.p99Ms.status).toBe("NOT_MEASURED");
      expect(emptyReport.measuredMetrics.errorRatePct.status).toBe("NOT_MEASURED");
      expect(emptyReport.measuredMetrics.creditReserveRatioKappa.status).toBe("NOT_MEASURED");

      // High 5xx error rate flips overallStatus to DEGRADED
      const failingTracker = new LatencyTracker();
      failingTracker.record(50, 500);
      failingTracker.record(60, 200);
      const degradedReport = buildReliabilityProofReport({
        latency: failingTracker.getSnapshot(),
        paymentReconciliation: paymentLedger.getReconciliationReport(),
        creditLiability: creditStore.getLiabilityReport(),
        scoreLedger: scoreLedger.getSummary(),
      });
      expect(degradedReport.overallStatus).toBe("DEGRADED");
    } finally {
      sharedStore.close();
      paymentLedger.close();
    }
  });
});

describe("Madde 16 — renderStatusPageHtml (Dark HTML & XSS Escaping)", () => {
  it("renders live percentiles, ledger status, NOT_MEASURED labels, and escapes HTML cleanly", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const paymentLedger = new PaymentLedger(join(dir, "payment-ledger-main.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);
    const scoreLedger = new ScoreLedger(join(dir, "score-ledger.json"));

    try {
      const tracker = new LatencyTracker({ startedAtMs: 1_700_000_000_000, now: () => 1_700_000_090_000 });
      tracker.record(12, 200);
      tracker.record(34, 200);
      tracker.record(88, 200);

      const report = buildReliabilityProofReport({
        latency: tracker.getSnapshot(),
        paymentReconciliation: paymentLedger.getReconciliationReport(),
        creditLiability: creditStore.getLiabilityReport(),
        scoreLedger: scoreLedger.getSummary(),
        generatedAt: "2026-12-15T12:45:00.000Z",
        serviceName: 'BaseGuard <script>alert("xss")</script>',
        serviceVersion: '2.5.0"><img src=x onerror=alert(1)>',
      });

      const html = renderStatusPageHtml(report);

      // Dark theme & live telemetry present
      expect(html).toContain("color-scheme: dark");
      expect(html).toContain("34 ms");
      expect(html).toContain("88 ms");
      expect(html).toContain("BALANCED");
      expect(html).toContain("0 / 457");
      expect(html).toContain("NOT_MEASURED");
      expect(html).toContain("ZERO_BREAKAGE_TARGET");
      expect(html).toContain("marginalCostPerCallUsd");
      expect(html).toContain("scoreSensitivitySpecificity");
      expect(html).toContain("usdcToAedTotalCostPct");

      // Strict HTML escaping: raw script/img tags must never appear
      expect(html).not.toContain("<script>alert");
      expect(html).not.toContain("<img src=x");
      expect(html).toContain(escapeHtml('BaseGuard <script>alert("xss")</script>'));
      expect(html).toContain(escapeHtml('2.5.0"><img src=x onerror=alert(1)>'));
    } finally {
      sharedStore.close();
      paymentLedger.close();
    }
  });
});
