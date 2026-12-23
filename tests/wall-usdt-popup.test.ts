import { describe, expect, it } from "vitest";
import { AgentWallStore, renderWallHtml } from "../src/agent-wall.js";
import { PINNED_EVM_PAY_TO } from "../src/payto-pin.js";
import { LASO_WALL_PURCHASE_TX, renderWallOnchainProofHtml } from "../src/trust-signals.js";

function html(): string {
  const store = new AgentWallStore(null);
  store.claimTile({
    index: 53 * 250 + 93,
    name: "Laso Finance",
    url: "https://laso.finance/agent",
    tagline: "Prepaid cards for agents",
    logoUrl: null,
    payer: "0xe39e778ab196434e9b23529109d6b3d2c2dcc07c",
    txHash: LASO_WALL_PURCHASE_TX,
    priceMicroUsd: 1_000_000,
  });
  return renderWallHtml({
    baseUrl: "https://baseguard.xyz",
    network: "base",
    payTo: PINNED_EVM_PAY_TO,
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    store,
  });
}

describe("Wall USDT selector and popup tx proof", () => {
  it("shows a visible USDC/USDT payment selector before reserving", () => {
    const page = html();
    expect(page).toContain("Reserve → send USDC or USDT → paste tx hash.");
    expect(page).not.toContain("Reserve → send USDC on Base → paste tx hash.");
    const pick = page.indexOf('id="payRailPick"');
    expect(pick).toBeGreaterThan(-1);
    expect(pick).toBeLessThan(page.indexOf('id="reserveBtn"'));
    expect(page).toContain("Payment currency / network");
    for (const rail of ["tron:usdt", "ethereum:usdt", "arbitrum:usdt", "bsc:usdt", "polygon:usdt", "optimism:usdt", "avalanche:usdt", "base:usdc"]) {
      expect(page).toContain('"id":"' + rail + '"');
    }
    expect(page).toContain("fillRailSelect('payRailPick')");
    expect(page).toContain("Object.assign(formBody(), railClaimFields('pay'))");
    expect(page).not.toMatch(/window\.ethereum|walletconnect/i);
  });

  it("removes the hardcoded Laso line from the claim form", () => {
    const page = html();
    expect(page).not.toContain("Verified purchase by Laso Finance");
    expect(renderWallOnchainProofHtml()).not.toContain("Verified purchase by Laso Finance");
  });

  it("renders the verified tx link in the tile hover tip and click preview", () => {
    const page = html();
    expect(page).toContain('id="previewTx"');
    expect(page).toContain("✓ Verified on-chain · View tx on ");
    expect(page).toContain("'https://basescan.org/tx/'");
    expect(page).toContain("'https://tronscan.org/#/transaction/'");
    expect(page).toContain(LASO_WALL_PURCHASE_TX);
    expect(page).toContain("tileTxProof(t)");
    expect(page).toContain("tileTxProof(tile)");
  });
});
