import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  PrepaidCreditStore,
  REQUIRED_RESERVE_TARGET_KAPPA,
  hashApiKey,
} from "../src/credits.js";
import { PaymentLedger } from "../src/payment-ledger.js";
import { SharedRedeemedTxStore } from "../src/storage.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "baseguard-credit-liability-"): string {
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

describe("Madde 6 — Credit Liability, FIFO Lot Tracking & Reserve Ratio κ >= 1.10", () => {
  it("records $10 topup (+$0.50 bonus = $10.50) strictly as liability, NOT revenue", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);

    try {
      const txHash = "0x1111111111111111111111111111111111111111111111111111111111111111";
      const result = creditStore.redeemDeposit({
        txHash,
        depositedMicroUsd: 10_000_000, // $10.00 principal -> 5% bonus = $0.50 -> $10.50 credit
      });

      expect(result.creditedMicroUsd).toBe(10_500_000);
      expect(result.bonusPercent).toBe(5);
      expect(result.balanceMicroUsd).toBe(10_500_000);

      const acct = creditStore.getAccount(result.apiKey);
      expect(acct).not.toBeNull();
      expect(acct!.lots).toHaveLength(1);
      expect(acct!.lots[0]).toMatchObject({
        txHash,
        depositedMicroUsd: 10_000_000,
        bonusMicroUsd: 500_000,
        initialTotalMicroUsd: 10_500_000,
        consumedMicroUsd: 0,
        remainingMicroUsd: 10_500_000,
      });

      const report = creditStore.getLiabilityReport();
      expect(report.totalTopupsPrincipalMicroUsd).toBe(10_000_000);
      expect(report.totalPromoBonusMicroUsd).toBe(500_000);
      expect(report.totalConsumedMicroUsd).toBe(0);
      expect(report.outstandingLiabilityMicroUsd).toBe(10_500_000);
      expect(report.outstandingLiabilityMicroUsd).toBe(
        report.totalTopupsPrincipalMicroUsd +
          report.totalPromoBonusMicroUsd -
          report.totalConsumedMicroUsd
      );
      expect(report.breakagePolicy).toBe("ZERO_BREAKAGE_TARGET");
      expect(report.activeLotCount).toBe(1);
      expect(report.totalLotCount).toBe(1);
      expect(report.accountCount).toBe(1);

      // Verify PaymentLedger: topup must NOT touch revenue:api_usage
      const recon = sharedStore.getPaymentLedger().getReconciliationReport();
      expect(recon.balanced).toBe(true);
      expect(recon.byAccount["revenue:api_usage"]).toBeUndefined();
      expect(recon.byAccount["liability:prepaid_credits"]).toEqual({
        debitsMicroUsd: 0,
        creditsMicroUsd: 10_500_000,
        netMicroUsd: -10_500_000,
      });
    } finally {
      sharedStore.close();
    }
  });

  it("consumes lots on API debits ($0.004 and $0.25), recognizes exact revenue once, and stays double-entry balanced", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);

    try {
      const topup = creditStore.redeemDeposit({
        txHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
        depositedMicroUsd: 10_000_000, // $10.50 total credit
      });

      const debit1 = creditStore.debit(topup.apiKey, 4_000, "GET /api/v1/token-check");
      expect(debit1).toEqual({ ok: true, balanceMicroUsd: 10_496_000 });

      const debit2 = creditStore.debit(topup.apiKey, 250_000, "POST /api/v1/deep-audit");
      expect(debit2).toEqual({ ok: true, balanceMicroUsd: 10_246_000 });

      const report = creditStore.getLiabilityReport();
      expect(report.totalTopupsPrincipalMicroUsd).toBe(10_000_000);
      expect(report.totalPromoBonusMicroUsd).toBe(500_000);
      expect(report.totalConsumedMicroUsd).toBe(254_000);
      expect(report.outstandingLiabilityMicroUsd).toBe(10_246_000);
      expect(report.outstandingLiabilityMicroUsd).toBe(
        report.totalTopupsPrincipalMicroUsd +
          report.totalPromoBonusMicroUsd -
          report.totalConsumedMicroUsd
      );

      const recon = sharedStore.getPaymentLedger().getReconciliationReport();
      expect(recon.balanced).toBe(true);
      expect(recon.byAccount["liability:prepaid_credits"]).toEqual({
        debitsMicroUsd: 254_000,
        creditsMicroUsd: 10_500_000,
        netMicroUsd: 254_000 - 10_500_000,
      });
      expect(recon.byAccount["revenue:api_usage"]).toEqual({
        debitsMicroUsd: 0,
        creditsMicroUsd: 254_000,
        netMicroUsd: -254_000,
      });
    } finally {
      sharedStore.close();
    }
  });

  it("consumes multiple lots strictly in FIFO order", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "payment-ledger.sqlite"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);

    try {
      // Lot 1: $1.00 (no bonus)
      const first = creditStore.redeemDeposit({
        txHash: "0x3333333333333333333333333333333333333333333333333333333333333333",
        depositedMicroUsd: 1_000_000,
      });
      // Lot 2: $10.00 (+$0.50 bonus = $10.50)
      const second = creditStore.redeemDeposit({
        txHash: "0x4444444444444444444444444444444444444444444444444444444444444444",
        depositedMicroUsd: 10_000_000,
        existingApiKey: first.apiKey,
      });
      expect(second.balanceMicroUsd).toBe(11_500_000);

      // Debit $1.25 -> exhausts Lot 1 ($1.00) and consumes $0.25 from Lot 2
      const chargeRes = creditStore.debit(first.apiKey, 1_250_000);
      expect(chargeRes).toEqual({ ok: true, balanceMicroUsd: 10_250_000 });

      const acct = creditStore.getAccount(first.apiKey)!;
      expect(acct.lots).toHaveLength(2);
      expect(acct.lots[0].consumedMicroUsd).toBe(1_000_000);
      expect(acct.lots[0].remainingMicroUsd).toBe(0);
      expect(acct.lots[1].consumedMicroUsd).toBe(250_000);
      expect(acct.lots[1].remainingMicroUsd).toBe(10_250_000);

      const report = creditStore.getLiabilityReport();
      expect(report.totalLotCount).toBe(2);
      expect(report.activeLotCount).toBe(1);
      expect(report.totalConsumedMicroUsd).toBe(1_250_000);
      expect(report.outstandingLiabilityMicroUsd).toBe(10_250_000);
      expect(report.outstandingLiabilityMicroUsd).toBe(
        report.totalTopupsPrincipalMicroUsd +
          report.totalPromoBonusMicroUsd -
          report.totalConsumedMicroUsd
      );
    } finally {
      sharedStore.close();
    }
  });

  it("enforces reserve ratio κ >= 1.10 health checks and ZERO_BREAKAGE_TARGET policy", () => {
    const dir = makeTempDir();
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"));

    // Empty store: zero liability -> reserveRatioKappa is null, reserveHealthy is true
    const emptyReport = creditStore.getLiabilityReport();
    expect(emptyReport.outstandingLiabilityMicroUsd).toBe(0);
    expect(emptyReport.requiredReserveTargetKappa).toBe(REQUIRED_RESERVE_TARGET_KAPPA);
    expect(emptyReport.requiredReserveMicroUsd).toBe(0);
    expect(emptyReport.reserveRatioKappa).toBeNull();
    expect(emptyReport.reserveHealthy).toBe(true);
    expect(emptyReport.breakagePolicy).toBe("ZERO_BREAKAGE_TARGET");

    // Topup $10 -> $10.50 liability -> required reserve = ceil(10_500_000 * 1.10) = 11_550_000
    creditStore.redeemDeposit({
      txHash: "0x5555555555555555555555555555555555555555555555555555555555555555",
      depositedMicroUsd: 10_000_000,
    });

    // Healthy at exact 1.10x backing ($11.55)
    const exactHealthy = creditStore.getLiabilityReport(11_550_000);
    expect(exactHealthy.requiredReserveMicroUsd).toBe(11_550_000);
    expect(exactHealthy.backingAssetMicroUsd).toBe(11_550_000);
    expect(exactHealthy.reserveRatioKappa).toBe(1.1);
    expect(exactHealthy.reserveHealthy).toBe(true);

    // Healthy above 1.10x backing ($12.60 -> κ = 1.20)
    const overReserved = creditStore.getLiabilityReport(12_600_000);
    expect(overReserved.reserveRatioKappa).toBe(1.2);
    expect(overReserved.reserveHealthy).toBe(true);

    // Under-reserved ($11.00 -> κ ≈ 1.0476 < 1.10)
    const underReserved = creditStore.getLiabilityReport(11_000_000);
    expect(underReserved.reserveRatioKappa).toBe(1.0476);
    expect(underReserved.reserveHealthy).toBe(false);

    // Default backing uses principal ($10.00 vs $10.50 liability -> κ ≈ 0.9524 -> unhealthy until treasury buffer added)
    const defaultBacking = creditStore.getLiabilityReport();
    expect(defaultBacking.backingAssetMicroUsd).toBe(10_000_000);
    expect(defaultBacking.reserveRatioKappa).toBe(0.9524);
    expect(defaultBacking.reserveHealthy).toBe(false);
  });

  it("hydrates legacy persisted accounts missing lots while preserving accounting invariants", () => {
    const dir = makeTempDir();
    const creditsPath = join(dir, "legacy-credits.json");
    const rawKey = "bg_live_legacykey0000000000000000000000000000";
    const keyHash = hashApiKey(rawKey);

    writeFileSync(
      creditsPath,
      JSON.stringify({
        accounts: {
          [keyHash]: {
            keyHash,
            keyPrefix: rawKey.slice(0, 14),
            balanceMicroUsd: 7_500_000,
            totalCalls: 12,
            totalDepositedMicroUsd: 10_000_000,
            createdAt: "2026-01-01T00:00:00.000Z",
            lastUsedAt: "2026-01-02T00:00:00.000Z",
          },
        },
        redeemedTxHashes: [],
      }),
      "utf8"
    );

    const store = new PrepaidCreditStore(creditsPath);
    const acct = store.getAccount(rawKey);
    expect(acct).not.toBeNull();
    expect(acct!.lots).toHaveLength(1);
    expect(acct!.lots[0]).toEqual({
      lotId: `lot_legacy_${keyHash}`,
      txHash: "legacy",
      depositedMicroUsd: 10_000_000,
      bonusMicroUsd: 0,
      initialTotalMicroUsd: 10_000_000,
      consumedMicroUsd: 2_500_000,
      remainingMicroUsd: 7_500_000,
      createdAt: "2026-01-01T00:00:00.000Z",
    });

    const report = store.getLiabilityReport(8_250_000);
    expect(report.outstandingLiabilityMicroUsd).toBe(7_500_000);
    expect(report.totalConsumedMicroUsd).toBe(2_500_000);
    expect(report.reserveRatioKappa).toBe(1.1);
    expect(report.reserveHealthy).toBe(true);
  });

  it("PaymentLedger.recordJournalEntry enforces balanced double-entry without requiring a payment_claims row", () => {
    const ledger = new PaymentLedger(":memory:");
    try {
      const ok = ledger.recordJournalEntry({
        txGroupId: "journal_test_1",
        note: "API usage recognition",
        entries: [
          {
            account: "liability:prepaid_credits",
            direction: "DEBIT",
            amountMicroUsd: 50_000,
          },
          {
            account: "revenue:api_usage",
            direction: "CREDIT",
            amountMicroUsd: 50_000,
          },
        ],
      });
      expect(ok).toEqual({
        ok: true,
        txGroupId: "journal_test_1",
        entryCount: 2,
      });

      expect(() =>
        ledger.recordJournalEntry({
          entries: [
            { account: "liability:prepaid_credits", direction: "DEBIT", amountMicroUsd: 50_000 },
            { account: "revenue:api_usage", direction: "CREDIT", amountMicroUsd: 40_000 },
          ],
        })
      ).toThrow(/Double-entry imbalance/);

      expect(() =>
        ledger.recordJournalEntry({
          entries: [
            { account: "liability:prepaid_credits", direction: "DEBIT", amountMicroUsd: 50_000 },
          ],
        })
      ).toThrow(/at least 2 ledger entries/);

      const recon = ledger.getReconciliationReport();
      expect(recon.balanced).toBe(true);
      expect(recon.totalClaims).toBe(0);
      expect(recon.totalDebitsMicroUsd).toBe(50_000);
      expect(recon.totalCreditsMicroUsd).toBe(50_000);
    } finally {
      ledger.close();
    }
  });
});
