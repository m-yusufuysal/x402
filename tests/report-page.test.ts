import { describe, expect, it } from "vitest";
import { REPORT_TIERS, renderReportHtml, reportSignMessage } from "../src/report-page.js";

describe("report page", () => {
  it("prices tiers at $29/$79", () => {
    expect(REPORT_TIERS.snapshot.amountMicroUsd).toBe(29_000_000);
    expect(REPORT_TIERS.signed.amountMicroUsd).toBe(79_000_000);
  });
  it("renders preview, tiers, legal and support links, card gated off by default", () => {
    const html = renderReportHtml({ payTo: "0x0000000000000000000000000000000000000001", publicBaseUrl: "https://baseguard.xyz" });
    expect(html).toContain("Free preview");
    expect(html).toContain("$29");
    expect(html).toContain("$79");
    expect(html).toContain("/refund");
    expect(html).toContain("support@baseguard.xyz");
    expect(html).not.toContain("creem.io/payment");
  });
  it("binds sign message to tier, address and tx", () => {
    expect(reportSignMessage("signed", "0xABC0000000000000000000000000000000000000", "0xDEF"))
      .toBe("BaseGuard Report signed 0xabc0000000000000000000000000000000000000: 0xdef");
  });
});
