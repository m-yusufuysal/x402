import { describe, expect, it } from "vitest";
import { ScoreLedger } from "../src/ledger.js";
import { SYNCED_STATE_FILES } from "../src/state-sync.js";

// Regression (2026-12-30): the score ledger file was missing from the
// Cloudflare KV state-sync list, so every Render deploy/restart wiped the
// public ledger back to 0 entries while the page claimed "CHAIN VERIFIED".
describe("ledger persistence + honest integrity status", () => {
  it("syncs the score ledger file across deploys/restarts", () => {
    expect(SYNCED_STATE_FILES).toContain("baseguard-score-ledger.json");
  });

  it("reports an empty ledger as empty, not verified", () => {
    const summary = new ScoreLedger(null).getSummary();
    expect(summary.totalRecorded).toBe(0);
    expect(summary.integrity.status).toBe("empty");
    expect(summary.integrity.entriesChecked).toBe(0);
    expect(summary.integrity.externalAnchor).toBe("none-yet");
  });

  it("reports a non-empty consistent chain as valid", () => {
    const ledger = new ScoreLedger(null);
    ledger.record({
      service: "token-risk-audit",
      subject: "0x0000000000000000000000000000000000000001",
      chain: "base",
      riskScore: 10,
      verdict: "SAFE",
    });
    const summary = ledger.getSummary();
    expect(summary.integrity.status).toBe("valid");
    expect(summary.integrity.entriesChecked).toBe(1);
  });
});
