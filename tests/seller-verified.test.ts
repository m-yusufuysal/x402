import { describe, expect, it } from "vitest";
import {
  buildSellerScorecard,
  classifyPayers,
  renderVerifiedPageHtml,
  type SellerPayment,
} from "../src/seller-verified.js";

const SELLER = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DAY = 86_400;
const T0 = 1_760_000_000;

function pay(payer: string, micro: number, dayOffset: number, n = 0): SellerPayment {
  return {
    payer,
    amountMicroUsd: micro,
    blockNumber: 1_000_000 + n,
    txHash: `0x${n.toString(16).padStart(64, "0")}`,
    estimatedTimestamp: T0 + dayOffset * DAY,
  };
}

describe("seller verified scorecard", () => {
  it("classifies self-pay, burst, sampler, repeat and single payers", () => {
    const payments: SellerPayment[] = [
      pay(SELLER, 5_000_000, 0, 1),
      ...Array.from({ length: 10 }, (_, i) =>
        pay("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4_000, 1, 10 + i)
      ),
      ...Array.from({ length: 24 }, (_, i) =>
        pay("0xcccccccccccccccccccccccccccccccccccccccc", 2_000, i % 6, 100 + i)
      ),
      pay("0xdddddddddddddddddddddddddddddddddddddddd", 29_000_000, 0, 200),
      pay("0xdddddddddddddddddddddddddddddddddddddddd", 29_000_000, 3, 201),
      pay("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", 10_000, 2, 300),
    ];
    const byPayer = new Map(classifyPayers(SELLER, payments).map((p) => [p.payer, p]));
    expect(byPayer.get(SELLER)?.classification).toBe("self_pay");
    expect(byPayer.get("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")?.classification).toBe(
      "burst_monitor_like"
    );
    expect(byPayer.get("0xcccccccccccccccccccccccccccccccccccccccc")?.classification).toBe(
      "sampler_like"
    );
    expect(byPayer.get("0xdddddddddddddddddddddddddddddddddddddddd")?.classification).toBe(
      "repeat_payer"
    );
    expect(byPayer.get("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")?.classification).toBe(
      "single_payer"
    );
  });

  it("filtered upper bound excludes wash patterns and states limitations", () => {
    const card = buildSellerScorecard({
      seller: SELLER,
      windowDays: 7,
      fromBlock: 1,
      toBlock: 2,
      payments: [
        pay(SELLER, 5_000_000, 0, 1),
        pay("0xdddddddddddddddddddddddddddddddddddddddd", 29_000_000, 0, 2),
        pay("0xdddddddddddddddddddddddddddddddddddddddd", 29_000_000, 3, 3),
      ],
      publicBaseUrl: "https://baseguard.xyz",
    });
    expect(card.gross.totalUsd).toBe(63);
    expect(card.filteredUpperBound.totalUsd).toBe(58);
    expect(card.excluded.selfPay.totalUsd).toBe(5);
    expect(card.filteredUpperBound.note).toContain("NOT proven organic revenue");
    expect(card.limitations.join(" ")).toContain("NOT_MEASURED");
    expect(card.verifiedReport.snapshotUsd).toBe(79);
  });

  it("verified page states pricing and honesty bounds", () => {
    const html = renderVerifiedPageHtml("https://baseguard.xyz", SELLER);
    expect(html).toContain("$79");
    expect(html).toContain("$249");
    expect(html).toContain("upper bound");
    expect(html).toContain("/api/v1/seller-scorecard");
  });
});
