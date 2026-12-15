import { describe, expect, it } from "vitest";
import {
  CREEM_CHECKOUT_PRODUCTS,
  isCreemCheckoutEnabled,
  renderCreemCheckoutButtonsHtml,
} from "../src/card-checkout.js";

describe("Creem checkout flag", () => {
  it("is disabled by default and renders no buttons", () => {
    expect(isCreemCheckoutEnabled({})).toBe(false);
    expect(renderCreemCheckoutButtonsHtml(["alerts_19"], {})).toBe("");
    expect(
      renderCreemCheckoutButtonsHtml(["alerts_19"], {
        CREEM_CHECKOUT_ENABLED: "false",
      })
    ).toBe("");
  });

  it("renders only requested product links when enabled", () => {
    const html = renderCreemCheckoutButtonsHtml(["alerts_19", "alerts_29"], {
      CREEM_CHECKOUT_ENABLED: "true",
    });
    expect(html).toContain("prod_6Z4K2YfgzJnfqIUifGDV0F");
    expect(html).toContain("prod_5swsHGO5W7xwzGDChm41HN");
    expect(html).not.toContain("prod_2hEJ8s2QHNmB8mUs6NWlZQ");
  });

  it("has four live products with creem.io payment links", () => {
    expect(CREEM_CHECKOUT_PRODUCTS).toHaveLength(4);
    for (const p of CREEM_CHECKOUT_PRODUCTS) {
      expect(p.checkoutUrl).toMatch(/^https:\/\/www\.creem\.io\/payment\/prod_/);
    }
  });
});
