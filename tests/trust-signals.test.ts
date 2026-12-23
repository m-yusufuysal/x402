import { describe, expect, it } from "vitest";
import {
  LASO_WALL_PURCHASE_BASESCAN,
  WALL_RECEIVING_WALLET,
  WALL_RECEIVING_WALLET_BASESCAN,
  renderVerificationStripHtml,
  renderWallOnchainProofHtml,
} from "../src/trust-signals.js";
import { PINNED_EVM_PAY_TO } from "../src/payto-pin.js";
import { renderPrivacyPolicyHtml, renderTermsOfServiceHtml } from "../src/legal-pages.js";

describe("public trust & verification signals", () => {
  it("verification strip links third-party listings and support, with a badge fallback", () => {
    const html = renderVerificationStripHtml("t");
    expect(html).toContain('src="https://x402route.com/badge/baseguard.xyz.svg"');
    expect(html).toContain('href="https://x402route.com/status/baseguard.xyz"');
    expect(html).toContain("onerror=");
    expect(html).toContain("x402route: Verified Live");
    expect(html).toContain('href="https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1"');
    expect(html).toContain('href="https://www.npmjs.com/package/@baseguard1324/agentkit-actions"');
    expect(html).toContain('href="mailto:support@baseguard.xyz"');
  });

  it("does not link personal X or GitHub accounts", () => {
    const html = renderVerificationStripHtml("t") + renderWallOnchainProofHtml();
    expect(html).not.toContain("HowardScottt");
    expect(html).not.toContain("m-yusufuysal");
  });

  it("wall on-chain proof shows no wallet connect and BaseScan links", () => {
    const html = renderWallOnchainProofHtml();
    expect(html).toContain("No wallet connect &middot; No signatures.");
    expect(html).toContain(`href="${WALL_RECEIVING_WALLET_BASESCAN}"`);
    expect(html).not.toContain("Verified purchase by Laso Finance");
    expect(WALL_RECEIVING_WALLET).toBe(PINNED_EVM_PAY_TO);
    expect(html).not.toMatch(/window\.ethereum|walletconnect|metamask/i);
  });

  it("terms cover the Agent Wall and privacy covers no wallet connect / no data sale", () => {
    const terms = renderTermsOfServiceHtml();
    expect(terms).toContain("$1M Agent Wall");
    expect(terms).toContain("permanently");
    expect(terms).toContain("manual transfer");
    expect(terms).toContain("No custody");
    const privacy = renderPrivacyPolicyHtml();
    expect(privacy).toContain("never asks you to connect a wallet");
    expect(privacy).toContain("We do not sell personal data");
    expect(privacy).toContain("Cloudflare");
    expect(privacy).toContain("mailto:support@baseguard.xyz");
  });
});
