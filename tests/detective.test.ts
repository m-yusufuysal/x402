import { describe, expect, it } from "vitest";
import {
  authoritySignals,
  buildDetectiveNarrative,
  buildOwnershipGraph,
  checkLookalike,
  computeDataCompleteness,
  lpLockSignal,
} from "../src/detective.js";
import { auditContractRisk, type ChainInspector } from "../src/oracle.js";
import { ScoreLedger } from "../src/ledger.js";
import { decideOutcome, runOutcomeLabeling } from "../src/outcome-labeler.js";

const NOW = "2026-12-16T00:00:00.000Z";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FAKE_USDC = "0x1111111111111111111111111111111111111111";

describe("lookalike check", () => {
  it("flags a canonical symbol at a non-canonical address", () => {
    const r = checkLookalike("USDC", FAKE_USDC);
    expect(r.status).toBe("LOOKALIKE_SYMBOL");
    expect(r.canonicalAddress).toBe(USDC);
  });
  it("recognizes the canonical deployment and unknown symbols", () => {
    expect(checkLookalike("usdc", USDC).status).toBe("CANONICAL_MATCH");
    expect(checkLookalike("PEPE2", FAKE_USDC).status).toBe("NO_CANONICAL_SYMBOL");
    expect(checkLookalike(null, FAKE_USDC).status).toBe("NOT_MEASURED");
  });
});

describe("authority signals", () => {
  const telemetry = {
    cannotBuy: true,
    hiddenOwner: true,
    canTakeBackOwnership: false,
    isMintable: true,
    transferPausable: null,
    isBlacklisted: true,
  };
  it("scores vendor authority flags with named evidence", () => {
    const signals = authoritySignals(telemetry, [], NOW);
    const byId = Object.fromEntries(signals.map((s) => [s.id, s]));
    expect(byId.AUTHORITY_CANNOT_BUY.scoreImpact).toBe(40);
    expect(byId.AUTHORITY_HIDDEN_OWNER.scoreImpact).toBe(25);
    expect(byId.AUTHORITY_MINTABLE.scoreImpact).toBe(12);
    expect(byId.AUTHORITY_BLACKLIST.evidence[0].source).toContain("GoPlus");
    expect(byId.AUTHORITY_TAKE_BACK_OWNERSHIP).toBeUndefined();
  });
  it("does not double-count a capability already scored from bytecode", () => {
    const signals = authoritySignals(telemetry, ["mint(address,uint256)"], NOW);
    const mint = signals.find((s) => s.id === "AUTHORITY_MINTABLE")!;
    expect(mint.scoreImpact).toBe(0);
    expect(mint.evidence).toHaveLength(2);
  });
});

describe("LP lock signal", () => {
  it("locked LP is protective, unlocked LP with liquidity is scored, unknown is silent", () => {
    expect(lpLockSignal(95, true, NOW)?.scoreImpact).toBe(-8);
    expect(lpLockSignal(60, true, NOW)?.scoreImpact).toBe(-4);
    expect(lpLockSignal(5, true, NOW)?.scoreImpact).toBe(14);
    expect(lpLockSignal(5, false, NOW)).toBeNull();
    expect(lpLockSignal(null, true, NOW)).toBeNull();
  });
});

describe("ownership graph", () => {
  const holders = [
    { address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", percent: 30, isContract: false, tag: null },
    { address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", percent: 25, isContract: false, tag: null },
    { address: "0xcccccccccccccccccccccccccccccccccccccccc", percent: 10, isContract: true, tag: "pool" },
  ];
  it("computes cluster-adjusted concentration from a shared funder", () => {
    const funder = "0xdddddddddddddddddddddddddddddddddddddddd";
    const graph = buildOwnershipGraph({
      tokenAddress: FAKE_USDC,
      holders,
      deployerAddress: null,
      ownerAddress: null,
      top10HoldersPercent: 65,
      recentFundersByAddress: {
        [holders[0].address]: [funder],
        [holders[1].address]: [funder],
        [holders[2].address]: [],
      },
      checkedAt: NOW,
    });
    expect(graph.largestLinkedClusterPercent).toBe(55);
    expect(graph.fundingCheck.status).toBe("MEASURED");
    expect(graph.edges.some((e) => e.relation === "FUNDED_RECENT_SAMPLE")).toBe(true);
  });
  it("labels unmeasured linkage NOT_MEASURED instead of inventing independence", () => {
    const graph = buildOwnershipGraph({
      tokenAddress: FAKE_USDC,
      holders,
      deployerAddress: holders[0].address,
      ownerAddress: null,
      top10HoldersPercent: 65,
      recentFundersByAddress: null,
      checkedAt: NOW,
    });
    expect(graph.status).toBe("PARTIAL");
    expect(graph.fundingCheck.status).toBe("NOT_MEASURED");
    expect(graph.largestLinkedClusterPercent).toBeNull();
  });
});

describe("data completeness confidence", () => {
  it("derives confidence mechanically from measured layers", () => {
    const layers = [
      { id: "a", label: "A", status: "MEASURED" as const, source: "s", detail: "d" },
      { id: "b", label: "B", status: "NOT_MEASURED" as const, source: "s", detail: "d" },
    ];
    const dc = computeDataCompleteness(layers, true);
    expect(dc.completenessRatio).toBe(0.5);
    expect(dc.confidenceScore).toBe(0.55);
    expect(dc.confidenceBasis).toContain("not a probability");
    expect(computeDataCompleteness(layers, false).confidenceScore).toBe(0.25);
  });
});

describe("standard audit evidence chain", () => {
  const inspector: ChainInspector = {
    async inspect() {
      return {
        bytecode: "0x6001600055" as const,
        blockNumber: 123n,
        implementationSlot: null,
        adminSlot: null,
        name: "USD Coin",
        symbol: "USDC",
        decimals: 6,
        totalSupply: "1000000",
        owner: null,
        rpcReachable: true,
      };
    },
  };
  it("scores a lookalike USDC critically and explains it with evidence", async () => {
    const result = await auditContractRisk({
      address: FAKE_USDC,
      network: "base",
      includeBytecodeMetrics: false,
      priceUsd: "$0.004",
      payer: null,
      inspector,
    });
    const finding = result.findings.find((f) => f.id === "LOOKALIKE_CANONICAL_SYMBOL")!;
    expect(finding.severity).toBe("CRITICAL");
    expect(finding.scoreImpact).toBe(45);
    expect(finding.evidence?.length).toBeGreaterThanOrEqual(3);
    expect(result.lookalikeCheck.status).toBe("LOOKALIKE_SYMBOL");
    expect(result.detectiveNarrative).toContain("Impersonation check");
    expect(result.detectiveNarrative).toContain("uncalibrated");
    // Standard tier measures 4/8 layers -> completeness-derived confidence.
    expect(result.dataCompleteness.measuredCount).toBe(4);
    expect(result.risk.confidenceScore).toBe(result.dataCompleteness.confidenceScore);
    expect(result.risk.confidenceScore).toBeLessThan(0.96);
    for (const f of result.findings) {
      expect(f.evidence?.[0]?.source).toBeTruthy();
      expect(f.evidence?.[0]?.checkedAt).toBeTruthy();
    }
  });
});

describe("outcome labeler", () => {
  const watch = {
    seq: 1,
    address: FAKE_USDC.toLowerCase(),
    chain: "base",
    service: "deep-honeypot-audit" as const,
    recordedAt: "2026-11-01T00:00:00.000Z",
    baselineLiquidityUsd: 100_000,
  };
  const healthy = {
    liquidityUsd: 90_000,
    pairCount: 3,
    isHoneypot: false,
    cannotSellAll: false,
    sellTaxPercent: 0,
    sourcesAnswered: ["dexscreener", "goplus"],
  };
  it("labels >=90% LP drain as rug, even before 30 days", () => {
    const d = decideOutcome(
      watch,
      { ...healthy, liquidityUsd: 5_000 },
      new Date("2026-11-10T00:00:00Z")
    );
    expect(d.label).toBe("CONFIRMED_RUG_OR_HONEYPOT");
  });
  it("labels unsellable tokens as honeypot", () => {
    const d = decideOutcome(
      watch,
      { ...healthy, isHoneypot: true },
      new Date("2026-11-10T00:00:00Z")
    );
    expect(d.label).toBe("CONFIRMED_RUG_OR_HONEYPOT");
  });
  it("waits for the 30-day window, then labels safe with continuity", () => {
    expect(decideOutcome(watch, healthy, new Date("2026-11-20T00:00:00Z")).label).toBeNull();
    expect(
      decideOutcome(watch, healthy, new Date("2026-12-05T00:00:00Z")).label
    ).toBe("CONFIRMED_SAFE_30D");
  });
  it("is inconclusive when untraceable without a baseline", () => {
    const d = decideOutcome(
      { ...watch, baselineLiquidityUsd: null },
      {
        liquidityUsd: 0,
        pairCount: 0,
        isHoneypot: null,
        cannotSellAll: null,
        sellTaxPercent: null,
        sourcesAnswered: ["dexscreener"],
      },
      new Date("2026-12-05T00:00:00Z")
    );
    expect(d.label).toBe("INCONCLUSIVE");
  });
  it("runOutcomeLabeling attaches outcomes through the ledger", async () => {
    const ledger = new ScoreLedger(null);
    ledger.record({
      service: "deep-honeypot-audit",
      subject: FAKE_USDC,
      chain: "base",
      riskScore: 80,
      verdict: "CRITICAL",
      timestamp: "2026-11-01T00:00:00.000Z",
      baselineLiquidityUsd: 100_000,
    });
    const report = await runOutcomeLabeling(ledger, {
      now: new Date("2026-11-10T00:00:00Z"),
      observe: async () => ({ ...healthy, liquidityUsd: 1_000 }),
    });
    expect(report.labeled).toHaveLength(1);
    expect(ledger.getOutcomeBySeq(1)?.outcome).toBe("CONFIRMED_RUG_OR_HONEYPOT");
    expect(ledger.getUnlabeledWatch()).toHaveLength(0);
  });
});

describe("ledger ring-buffer protection", () => {
  it("never evicts an unlabeled entry inside its outcome window", () => {
    const ledger = new ScoreLedger(null, { maxEntries: 2 });
    for (let i = 0; i < 4; i++) {
      ledger.record({
        service: "token-risk-audit",
        subject: `0x${String(i + 1).padStart(40, "0")}`,
        chain: "base",
        riskScore: 10,
        verdict: "SAFE",
      });
    }
    // Window exceeds maxEntries rather than destroying labelable records.
    expect(ledger.getSummary(10).storedCount).toBe(4);
    expect(ledger.verifyChain().valid).toBe(true);
    expect(ledger.getUnlabeledWatch()).toHaveLength(4);
    // Once labeled, eviction can proceed from the front.
    ledger.attachOutcome({
      seq: 1,
      outcome: "INCONCLUSIVE",
      evidenceUrlOrTx: "https://example.invalid/evidence",
    });
    ledger.record({
      service: "token-risk-audit",
      subject: `0x${"9".padStart(40, "0")}`,
      chain: "base",
      riskScore: 10,
      verdict: "SAFE",
    });
    expect(ledger.getEntryBySeq(1)).toBeNull();
    expect(ledger.verifyChain().valid).toBe(true);
    // The outcome record itself survives eviction of its entry.
    expect(ledger.getOutcomeBySeq(1)?.outcome).toBe("INCONCLUSIVE");
  });
});

describe("detective narrative", () => {
  it("cites evidence and missing layers, without probability language", () => {
    const dc = computeDataCompleteness(
      [
        { id: "a", label: "Bytecode", status: "MEASURED", source: "s", detail: "d" },
        { id: "b", label: "Ownership graph", status: "NOT_MEASURED", source: "s", detail: "vendor down" },
      ],
      true
    );
    const text = buildDetectiveNarrative({
      symbol: "XYZ",
      address: FAKE_USDC,
      score: 40,
      verdict: "CAUTION",
      recommendedAction: "REQUIRE_MANUAL_REVIEW",
      findings: [
        {
          id: "X",
          severity: "HIGH",
          title: "Hidden owner",
          scoreImpact: 25,
          evidence: [
            { type: "goplus.hiddenOwner", value: true, source: "GoPlus", checkedAt: NOW },
          ],
        },
      ],
      dataCompleteness: dc,
    });
    expect(text).toContain("goplus.hiddenOwner=true via GoPlus");
    expect(text).toContain("Not measured: Ownership graph");
    expect(text).toContain("not a probability of loss");
  });
});

describe("canonical issuer score cap", () => {
  it("caps canonical USDC below CAUTION but never a lookalike", async () => {
    const { applyCanonicalScoreCap, checkLookalike: cl } = await import("../src/detective.js");
    const capped = applyCanonicalScoreCap({
      score: 29,
      lookalike: cl("USDC", USDC),
      cap: 10,
      checkedAt: NOW,
    });
    expect(capped.score).toBe(10);
    expect(capped.capFinding?.scoreImpact).toBe(-19);
    const lookalike = applyCanonicalScoreCap({
      score: 74,
      lookalike: cl("USDC", FAKE_USDC),
      cap: 10,
      checkedAt: NOW,
    });
    expect(lookalike.score).toBe(74);
    expect(lookalike.capFinding).toBeNull();
    const override = applyCanonicalScoreCap({
      score: 80,
      lookalike: cl("USDC", USDC),
      cap: 19,
      checkedAt: NOW,
      overrideEvidence: true,
    });
    expect(override.score).toBe(80);
  });
});

describe("deployer archive", () => {
  it("records prospectively and counts prior high-risk tokens", async () => {
    const { DeployerArchive } = await import("../src/deployer-archive.js");
    const archive = new DeployerArchive(null);
    const deployer = "0xdddddddddddddddddddddddddddddddddddddddd";
    const first = archive.recordAndGetHistory({
      deployerAddress: deployer,
      tokenAddress: FAKE_USDC,
      symbol: "SCAM",
      score: 90,
      verdict: "CRITICAL",
    });
    expect(first.priorTokensSeen).toBe(0);
    const second = archive.recordAndGetHistory({
      deployerAddress: deployer,
      tokenAddress: "0x2222222222222222222222222222222222222222",
      symbol: "NEW",
      score: 30,
      verdict: "CAUTION",
    });
    expect(second.priorTokensSeen).toBe(1);
    expect(second.priorHighRiskOrCritical).toBe(1);
    expect(second.note).toContain("not a full on-chain");
    const unknown = archive.recordAndGetHistory({
      deployerAddress: null,
      tokenAddress: FAKE_USDC,
      symbol: null,
      score: 0,
      verdict: "SAFE",
    });
    expect(unknown.status).toBe("NOT_MEASURED");
  });
});
