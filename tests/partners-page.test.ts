import { describe, expect, it } from "vitest";
import {
  PARTNER_CONTACT_EMAIL,
  PARTNER_REVSHARE_TIERS,
  partnerMailtoUrl,
  renderPartnersHtml,
} from "../src/partners-page.js";
import { renderReportHtml } from "../src/report-page.js";

describe("partners page", () => {
  it("offers 30/40/50% revshare tiers", () => {
    expect(PARTNER_REVSHARE_TIERS.map((t) => t.pct)).toEqual([30, 40, 50]);
  });

  it("renders in the site shell with embed/API package, terms and one email CTA", () => {
    const html = renderPartnersHtml({ publicBaseUrl: "https://baseguard.xyz" });
    // Site shell
    expect(html).toContain("BASE");
    expect(html).toContain('href="https://baseguard.xyz/partners"');
    // Embed / API package
    expect(html).toContain("/report?ref=YOUR_PARTNER_CODE");
    // Telegram group offer on the same page
    expect(html).toContain("Telegram group admins");
    expect(html).toContain("/partner");
    expect(html).toContain("/quiet on");
    expect(html).toContain("BaseGuardRadarBot");
    expect(html).toContain("Copy message");
    expect(html).toContain("POST /api/v1/report/preview");
    expect(html).toContain("MCP");
    expect(html).toContain("$29");
    expect(html).toContain("$79");
    // Revshare terms with worked examples
    expect(html).toContain("30–50%");
    expect(html).toContain("$31.60");
    expect(html).toContain("$8.70");
    expect(html).toContain("Monthly in USDC on Base");
    // Single request CTA to support, prefilled
    expect(html).toContain(partnerMailtoUrl().replaceAll("&", "&amp;").slice(0, 60).split("&")[0]);
    expect(html).toContain(PARTNER_CONTACT_EMAIL);
    expect(decodeURIComponent(partnerMailtoUrl())).toContain("Partner revshare");
    // Honest presentation, no guarantee/certification claims
    expect(html).toContain("no profit guarantee");
    expect(html).not.toContain("guaranteed safe");
  });

  it("report checkout carries partner ref attribution through preview and purchase", () => {
    const html = renderReportHtml({
      payTo: "0x0000000000000000000000000000000000000001",
      publicBaseUrl: "https://baseguard.xyz",
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      ref: "tg_test123",
    });
    expect(html).toContain('REF="tg_test123"');
    expect(html).toContain("ref:REF||undefined");
    expect(html).toContain("Referred by partner");
    expect(html).toContain('value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"');
  });
});
