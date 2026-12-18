import { describe, expect, it } from "vitest";
import {
  CanaryWatchStore,
  evaluateDelegation,
  renderAlertsHtml,
  renderCalibrationHtml,
  renderDelegationHtml,
  renderPassportHtml,
  renderProofHtml,
} from "../src/verification-layer.js";
import { buildAgentCard, buildLlmsTxt, buildSitemapXml } from "../src/discovery.js";
import { loadConfig } from "../src/config.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const AGENT = "0x2222222222222222222222222222222222222222";
const TARGET = "0x3333333333333333333333333333333333333333";

describe("delegation policy check", () => {
  it("allows within policy", () => {
    const d = evaluateDelegation(
      { owner: OWNER, agent: AGENT, allowedContracts: [TARGET], maxSpendUsdPerTx: 50 },
      { to: TARGET, valueUsd: 25 }
    );
    expect(d.decision).toBe("ALLOW");
  });
  it("denies over cap, off-allowlist, revoked, expired", () => {
    expect(evaluateDelegation({ owner: OWNER, agent: AGENT, maxSpendUsdPerTx: 10 }, { to: TARGET, valueUsd: 25 }).decision).toBe("DENY");
    expect(evaluateDelegation({ owner: OWNER, agent: AGENT, allowedContracts: [OWNER] }, { to: TARGET }).decision).toBe("DENY");
    expect(evaluateDelegation({ owner: OWNER, agent: AGENT, revoked: true }, { to: TARGET }).decision).toBe("DENY");
    expect(evaluateDelegation({ owner: OWNER, agent: AGENT, expiresAt: "2020-01-01T00:00:00Z" }, { to: TARGET }).decision).toBe("DENY");
    expect(evaluateDelegation({ owner: OWNER, agent: AGENT, maxSpendUsdPerDay: 100, spentTodayUsd: 90 }, { to: TARGET, valueUsd: 25 }).decision).toBe("DENY");
  });
});

describe("canary watch store", () => {
  it("registers, dedupes, validates", () => {
    const store = new CanaryWatchStore("/tmp/baseguard-canary-test.json");
    const a = store.register({ tokenAddress: TARGET, symbol: "TST", contactEmail: "team@example.com" });
    expect(a.ok).toBe(true);
    const b = store.register({ tokenAddress: TARGET, contactEmail: "team@example.com" });
    expect(b.ok && b.duplicate).toBe(true);
    expect(store.register({ tokenAddress: "nope", contactEmail: "team@example.com" }).ok).toBe(false);
    expect(store.register({ tokenAddress: TARGET, contactEmail: "nope" }).ok).toBe(false);
  });
});

describe("verification layer pages + discovery", () => {
  const cfg = { publicBaseUrl: "https://baseguard.xyz", network: "base" };
  it("pages carry pricing and honesty labels", () => {
    expect(renderDelegationHtml(cfg)).toContain("$99/mo");
    expect(renderAlertsHtml(cfg)).toContain("$19–49/mo");
    expect(renderPassportHtml(cfg)).toContain("NOT_MEASURED");
    expect(renderProofHtml(cfg)).toContain("$149");
    expect(renderProofHtml(cfg)).toContain("not arbitrate");
  });
  it("calibration page shows count, no accuracy claim", () => {
    const html = renderCalibrationHtml(cfg, {
      calibrationProgress: { labeledCount: 0, targetSampleSize: 457, progressPct: 0, status: "COLLECTING_PROSPECTIVE_ONLY", note: "note" },
      outcomes: { totalLabeled: 0, byOutcome: {}, bySeq: {}, records: [] },
    } as never);
    expect(html).toContain("0 / 457");
    expect(html).toContain("NOT_MEASURED");
  });
  it("llms/agent.json/sitemap list the new surfaces", () => {
    const config = loadConfig({ ...process.env, PUBLIC_BASE_URL: "https://baseguard.xyz" });
    const llms = buildLlmsTxt(config);
    for (const p of ["/delegation", "/alerts", "/passport", "/proof", "/calibration"])
      expect(llms).toContain(p);
    const card = buildAgentCard(config) as unknown as Record<string, unknown>;
    expect(card.verificationLayer).toBeTruthy();
    const sitemap = buildSitemapXml(config);
    for (const p of ["/delegation", "/alerts", "/passport", "/proof", "/calibration"])
      expect(sitemap).toContain(`https://baseguard.xyz${p}`);
  });
});
