import { describe, expect, it } from "vitest";
import {
  renderPrivacyPolicyHtml,
  renderRefundPolicyHtml,
  renderTermsOfServiceHtml,
} from "../src/legal-pages.js";

describe("legal pages", () => {
  it("refund policy covers cancellation, credits, reports and contact", () => {
    const html = renderRefundPolicyHtml();
    expect(html).toContain("Refund Policy");
    expect(html).toContain("access continues until the end of the current paid billing period");
    expect(html).toContain("unused credits are removed from your balance");
    expect(html).toContain("fully refundable");
    expect(html).toContain("original payment method");
    expect(html).toContain("support@baseguard.xyz");
  });

  it("terms, privacy and refund cross-link each other", () => {
    for (const html of [
      renderTermsOfServiceHtml(),
      renderPrivacyPolicyHtml(),
      renderRefundPolicyHtml(),
    ]) {
      expect(html).toContain('href="/terms"');
      expect(html).toContain('href="/refund"');
      expect(html).toContain('href="/privacy"');
    }
  });
});
