import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  PaymentLedger,
  toCanonicalPaymentIdentity,
} from "../src/payment-ledger.js";
import { SharedRedeemedTxStore } from "../src/storage.js";
import { PrepaidCreditStore } from "../src/credits.js";
import { TelegramStateStore } from "../src/telegram-bot.js";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "baseguard-ledger-test-"): string {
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

describe("PaymentLedger — Transactional Double-Entry Multi-Rail SQLite Ledger", () => {
  it("Test 1: Concurrent double-claim race (20 simultaneous claims -> strictly 1 ok, 19 rejected)", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "baseguard-payment-ledger.sqlite");
    const ledger = new PaymentLedger(dbPath);
    try {
      const paymentIdentity = "base:usdc:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

      const results = await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
          Promise.resolve().then(() =>
            ledger.claimPayment({
              paymentIdentity,
              rail: "base_usdc",
              purpose: "credits",
              beneficiary: `user-${i}`,
              amountMicroUsd: 10_000_000,
            })
          )
        )
      );

      const wins = results.filter((r) => r.ok);
      const losses = results.filter((r) => !r.ok);

      expect(wins).toHaveLength(1);
      expect(losses).toHaveLength(19);
      for (const loss of losses) {
        if (!loss.ok) {
          expect(loss.reason).toBe("IN_PROGRESS");
        }
      }
    } finally {
      ledger.close();
    }
  });

  it("Test 2: Cross-rail & cross-product double-redemption blocked (same txHash cannot be redeemed for both credits and telegram-pro)", () => {
    const dir = makeTempDir();
    const sharedStore = new SharedRedeemedTxStore(join(dir, "baseguard-redeemed-txs.json"));
    const creditStore = new PrepaidCreditStore(join(dir, "credits.json"), sharedStore);
    const tgStore = new TelegramStateStore(join(dir, "telegram.json"), sharedStore);

    try {
      const txHash = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

      // First redeem for Prepaid Credits ($25 -> 10% promo bonus = $27.50)
      const lock = sharedStore.tryAcquireTxLock(txHash, { purpose: "credits" });
      expect(lock.ok).toBe(true);

      const issued = creditStore.redeemDeposit({
        txHash,
        depositedMicroUsd: 25_000_000,
      });
      expect(issued.bonusPercent).toBe(10);
      expect(issued.creditedMicroUsd).toBe(27_500_000);
      sharedStore.releaseTxLock(txHash); // must be a no-op on settled claim

      // Attempt to redeem the exact same txHash for Telegram Pro -> MUST BE BLOCKED
      const secondLock = sharedStore.tryAcquireTxLock(txHash, { purpose: "telegram-pro" });
      expect(secondLock.ok).toBe(false);
      if (!secondLock.ok) {
        expect(secondLock.reason).toBe("ALREADY_REDEEMED");
      }

      const tgActivation = tgStore.activatePro(99001, "private", txHash, 30, "attacker", true, {
        rail: "base_usdc",
        amountMicroUsd: 49_000_000,
      });
      expect(tgActivation.ok).toBe(false);

      // Verify double-entry accounts for the $25 + 10% bonus topup
      const report = sharedStore.getPaymentLedger().getReconciliationReport();
      expect(report.balanced).toBe(true);
      expect(report.totalDebitsMicroUsd).toBe(27_500_000);
      expect(report.totalCreditsMicroUsd).toBe(27_500_000);
      expect(report.byAccount["asset:base_usdc"]?.debitsMicroUsd).toBe(25_000_000);
      expect(report.byAccount["expense:promo_bonus"]?.debitsMicroUsd).toBe(2_500_000);
      expect(report.byAccount["liability:prepaid_credits"]?.creditsMicroUsd).toBe(27_500_000);

      // Cross-rail idempotencyKey uniqueness check
      const ledger = sharedStore.getPaymentLedger();
      const firstIdemp = ledger.claimPayment({
        paymentIdentity: "x402:base:0x1111111111111111111111111111111111111111111111111111111111111111",
        rail: "x402_exact",
        purpose: "api_call",
        beneficiary: "agent-1",
        amountMicroUsd: 20_000,
        idempotencyKey: "order-idemp-42",
      });
      expect(firstIdemp.ok).toBe(true);

      const dupIdempOtherRail = ledger.claimPayment({
        paymentIdentity: "solana:usdc:5sigxyz",
        rail: "solana_usdc",
        purpose: "api_call",
        beneficiary: "agent-1",
        amountMicroUsd: 20_000,
        idempotencyKey: "order-idemp-42",
      });
      expect(dupIdempOtherRail.ok).toBe(false);
    } finally {
      sharedStore.close();
    }
  });

  it("Test 3: Process restart persistence (settled claims & double-entry balances survive, replay rejected)", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "baseguard-payment-ledger.sqlite");
    const paymentIdentity = "telegram:stars:chg_restart_001";

    // Process 1: claim, finalize, and close
    const ledger1 = new PaymentLedger(dbPath);
    const claim1 = ledger1.claimPayment({
      paymentIdentity,
      rail: "telegram_stars",
      purpose: "telegram-pro",
      beneficiary: "tg:424242",
      amountMicroUsd: 49_000_000,
    });
    expect(claim1.ok).toBe(true);

    ledger1.finalizePayment({
      paymentIdentity,
      amountMicroUsd: 49_000_000,
      reconciliationStage: "authorized",
      entries: [
        { account: "asset:telegram_stars", direction: "DEBIT", amountMicroUsd: 49_000_000 },
        { account: "revenue:telegram_pro", direction: "CREDIT", amountMicroUsd: 49_000_000 },
      ],
    });

    // abortClaim MUST NOT undo a settled claim
    expect(ledger1.abortClaim(paymentIdentity)).toBe(false);
    ledger1.close();

    // Process 2: reopen fresh PaymentLedger on the same file
    const ledger2 = new PaymentLedger(dbPath);
    try {
      expect(ledger2.isSettled(paymentIdentity)).toBe(true);
      const persistedClaim = ledger2.getClaim(paymentIdentity);
      expect(persistedClaim?.status).toBe("settled");
      expect(persistedClaim?.amountMicroUsd).toBe(49_000_000);
      expect(persistedClaim?.beneficiary).toBe("tg:424242");

      // Replay rejected after restart
      const replay = ledger2.claimPayment({
        paymentIdentity,
        rail: "telegram_stars",
        purpose: "telegram-pro",
        beneficiary: "tg:999999",
        amountMicroUsd: 49_000_000,
      });
      expect(replay.ok).toBe(false);
      if (!replay.ok) {
        expect(replay.reason).toBe("ALREADY_REDEEMED");
      }

      // Double-entry balances survived restart
      const report = ledger2.getReconciliationReport();
      expect(report.balanced).toBe(true);
      expect(report.totalDebitsMicroUsd).toBe(49_000_000);
      expect(report.totalCreditsMicroUsd).toBe(49_000_000);
      expect(report.totalClaims).toBe(1);
      expect(report.byAccount["asset:telegram_stars"]?.debitsMicroUsd).toBe(49_000_000);
      expect(report.byAccount["revenue:telegram_pro"]?.creditsMicroUsd).toBe(49_000_000);
    } finally {
      ledger2.close();
    }
  });

  it("Test 4: Corrupt SQLite file fail-closed (throws on boot AND creates .corrupt.* backup)", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "baseguard-payment-ledger.sqlite");
    writeFileSync(dbPath, Buffer.from("NOT_A_VALID_SQLITE_FILE_CORRUPTED_BYTES_1234567890"));

    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      expect(() => new PaymentLedger(dbPath)).toThrow(/Fail-closed/i);
    } finally {
      errSpy.mockRestore();
    }

    const files = readdirSync(dir);
    expect(files.some((f) => f.startsWith("baseguard-payment-ledger.sqlite.corrupt."))).toBe(true);
  });

  it("Test 5: Legacy JSON migration creates .pre-sqlite-backup.* and imports all records losslessly", () => {
    const dir = makeTempDir();
    const legacyJsonPath = join(dir, "baseguard-redeemed-txs.json");
    const dbPath = join(dir, "baseguard-payment-ledger.sqlite");

    const txA = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const txB = "0x2222222222222222222222222222222222222222222222222222222222222222";
    writeFileSync(
      legacyJsonPath,
      JSON.stringify(
        {
          records: {
            [txA]: {
              txHash: txA,
              purpose: "credits",
              redeemedAt: "2026-12-01T00:00:00.000Z",
              beneficiary: "keyhash-a",
            },
            [txB]: {
              txHash: txB,
              purpose: "telegram-pro",
              redeemedAt: "2026-12-02T00:00:00.000Z",
              beneficiary: "tg:777",
            },
          },
        },
        null,
        2
      ),
      "utf8"
    );

    const ledger = new PaymentLedger(dbPath);
    try {
      const firstMigration = ledger.migrateLegacyRedeemedJson(legacyJsonPath);
      expect(firstMigration.migrated).toBe(2);
      expect(firstMigration.backupPath).not.toBeNull();

      const files = readdirSync(dir);
      expect(
        files.some((f) => f.startsWith("baseguard-redeemed-txs.json.pre-sqlite-backup."))
      ).toBe(true);

      const claimA = ledger.getClaim(toCanonicalPaymentIdentity(txA));
      const claimB = ledger.getClaim(toCanonicalPaymentIdentity(txB));
      expect(claimA?.status).toBe("settled");
      expect(claimA?.reconciliationStage).toBe("dispute_window_closed");
      expect(claimA?.purpose).toBe("credits");
      expect(claimA?.beneficiary).toBe("keyhash-a");

      expect(claimB?.status).toBe("settled");
      expect(claimB?.reconciliationStage).toBe("dispute_window_closed");
      expect(claimB?.purpose).toBe("telegram-pro");
      expect(claimB?.beneficiary).toBe("tg:777");

      // Idempotent second run imports 0 duplicates
      const secondMigration = ledger.migrateLegacyRedeemedJson(legacyJsonPath);
      expect(secondMigration.migrated).toBe(0);
    } finally {
      ledger.close();
    }
  });

  it("Test 6: Double-entry invariant (unbalanced entries throw) + 3-layer reconciliation report + admin endpoint", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "baseguard-payment-ledger.sqlite");
    const ledger = new PaymentLedger(dbPath);

    try {
      // Unbalanced entries MUST throw and leave claim unsettled
      const badId = "base:usdc:0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
      expect(
        ledger.claimPayment({
          paymentIdentity: badId,
          rail: "base_usdc",
          purpose: "credits",
          beneficiary: "acct-bad",
          amountMicroUsd: 10_000_000,
        }).ok
      ).toBe(true);

      expect(() =>
        ledger.finalizePayment({
          paymentIdentity: badId,
          amountMicroUsd: 10_000_000,
          entries: [
            { account: "asset:base_usdc", direction: "DEBIT", amountMicroUsd: 10_000_000 },
            { account: "liability:prepaid_credits", direction: "CREDIT", amountMicroUsd: 9_000_000 },
          ],
        })
      ).toThrow(/Double-entry imbalance/i);

      // Fewer than 2 entries MUST throw
      expect(() =>
        ledger.finalizePayment({
          paymentIdentity: badId,
          amountMicroUsd: 10_000_000,
          entries: [
            { account: "asset:base_usdc", direction: "DEBIT", amountMicroUsd: 10_000_000 },
          ],
        })
      ).toThrow(/at least 2 ledger entries/i);

      // Abort the failed claim
      expect(ledger.abortClaim(badId)).toBe(true);
      expect(ledger.getClaim(badId)).toBeNull();

      // Seed 3 payments across all 3 reconciliation stages & multiple rails
      const idAuth = "base:usdc:0x0000000000000000000000000000000000000000000000000000000000000001";
      const idPayout = "telegram:stars:chg_payout_002";
      const idClosed = "x402:base:0x0000000000000000000000000000000000000000000000000000000000000003";

      ledger.claimPayment({
        paymentIdentity: idAuth,
        rail: "base_usdc",
        purpose: "credits",
        beneficiary: "acct-1",
        amountMicroUsd: 10_000_000,
      });
      ledger.finalizePayment({
        paymentIdentity: idAuth,
        amountMicroUsd: 10_000_000,
        reconciliationStage: "authorized",
        entries: [
          { account: "asset:base_usdc", direction: "DEBIT", amountMicroUsd: 10_000_000 },
          { account: "liability:prepaid_credits", direction: "CREDIT", amountMicroUsd: 10_000_000 },
        ],
      });

      ledger.claimPayment({
        paymentIdentity: idPayout,
        rail: "telegram_stars",
        purpose: "telegram-pro",
        beneficiary: "tg:2002",
        amountMicroUsd: 15_000_000,
      });
      ledger.finalizePayment({
        paymentIdentity: idPayout,
        amountMicroUsd: 15_000_000,
        reconciliationStage: "authorized",
        entries: [
          { account: "asset:telegram_stars", direction: "DEBIT", amountMicroUsd: 15_000_000 },
          { account: "revenue:telegram_pro", direction: "CREDIT", amountMicroUsd: 15_000_000 },
        ],
      });
      expect(ledger.advanceReconciliationStage(idPayout, "payout")).toBe(true);

      ledger.claimPayment({
        paymentIdentity: idClosed,
        rail: "x402_exact",
        purpose: "api_call",
        beneficiary: "0xagent",
        amountMicroUsd: 50_000,
      });
      ledger.finalizePayment({
        paymentIdentity: idClosed,
        amountMicroUsd: 50_000,
        reconciliationStage: "authorized",
        entries: [
          { account: "asset:base_usdc", direction: "DEBIT", amountMicroUsd: 50_000 },
          { account: "revenue:x402_api", direction: "CREDIT", amountMicroUsd: 50_000 },
        ],
      });
      expect(ledger.advanceReconciliationStage(idClosed, "dispute_window_closed")).toBe(true);

      const report = ledger.getReconciliationReport();
      expect(report.balanced).toBe(true);
      expect(report.totalDebitsMicroUsd).toBe(25_050_000);
      expect(report.totalCreditsMicroUsd).toBe(25_050_000);
      expect(report.totalClaims).toBe(3);
      expect(report.byStage.authorized).toEqual({ count: 1, amountMicroUsd: 10_000_000 });
      expect(report.byStage.payout).toEqual({ count: 1, amountMicroUsd: 15_000_000 });
      expect(report.byStage.dispute_window_closed).toEqual({ count: 1, amountMicroUsd: 50_000 });
      expect(report.byRail.base_usdc).toEqual({ count: 1, amountMicroUsd: 10_000_000 });
      expect(report.byRail.telegram_stars).toEqual({ count: 1, amountMicroUsd: 15_000_000 });
      expect(report.byRail.x402_exact).toEqual({ count: 1, amountMicroUsd: 50_000 });

      // Verify fail-closed admin endpoint GET /api/v1/admin/reconciliation
      const adminSecret = "test-recon-admin-secret-999";
      const cfg = loadConfig({
        PORT: "0",
        ADMIN_API_KEY: adminSecret,
        METRICS_LOG_PATH: join(dir, "metrics.jsonl"),
      });
      const { app } = createApp({ config: cfg, paymentLedger: ledger });
      const server = await new Promise<import("node:http").Server>((resolve) => {
        const s = app.listen(0, "127.0.0.1", () => resolve(s));
      });
      try {
        const port = (server.address() as AddressInfo).port;
        const baseUrl = `http://127.0.0.1:${port}`;

        // Unauthenticated -> 401 fail-closed
        const unauthRes = await fetch(`${baseUrl}/api/v1/admin/reconciliation`);
        expect(unauthRes.status).toBe(401);

        // Wrong secret -> 401
        const badAuthRes = await fetch(`${baseUrl}/api/v1/admin/reconciliation`, {
          headers: { "X-Admin-Key": "wrong-secret" },
        });
        expect(badAuthRes.status).toBe(401);

        // Valid secret -> 200 with full reconciliation report
        const okRes = await fetch(`${baseUrl}/api/v1/admin/reconciliation`, {
          headers: { Authorization: `Bearer ${adminSecret}` },
        });
        expect(okRes.status).toBe(200);
        const body = (await okRes.json()) as {
          balanced: boolean;
          totalDebitsMicroUsd: number;
          totalCreditsMicroUsd: number;
          totalClaims: number;
          byStage: {
            authorized: { count: number; amountMicroUsd: number };
            payout: { count: number; amountMicroUsd: number };
            dispute_window_closed: { count: number; amountMicroUsd: number };
          };
        };
        expect(body.balanced).toBe(true);
        expect(body.totalDebitsMicroUsd).toBe(25_050_000);
        expect(body.totalCreditsMicroUsd).toBe(25_050_000);
        expect(body.totalClaims).toBe(3);
        expect(body.byStage.authorized.count).toBe(1);
        expect(body.byStage.payout.count).toBe(1);
        expect(body.byStage.dispute_window_closed.count).toBe(1);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      ledger.close();
    }
  });
});
