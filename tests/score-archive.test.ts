import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CALIBRATION_TARGET_N,
  LEDGER_FILENAME,
  OUTCOME_LABELING_SPEC,
  OUTCOME_SPEC_EFFECTIVE_DATE,
  OUTCOME_SPEC_HASH,
  SCORE_OUTCOME_LABELS,
  ScoreLedger,
  computeMerkleRoot,
  renderLedgerPageHtml,
  sha256Hex,
} from "../src/ledger.js";
import { decideOutcome, runOutcomeLabeling } from "../src/outcome-labeler.js";

const tempDirs: string[] = [];

function createTempLedgerPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "baseguard-score-archive-"));
  tempDirs.push(dir);
  return join(dir, LEDGER_FILENAME);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Madde 4 — Score-Outcome Archive (Daily Merkle Roots, Mechanical Outcomes & Calibration)", () => {
  it("exposes a deterministic pre-committed mechanical outcome labeling spec with effective date 2026-12-15", () => {
    expect(OUTCOME_SPEC_EFFECTIVE_DATE).toBe("2026-12-15");
    expect(CALIBRATION_TARGET_N).toBe(457);
    expect(OUTCOME_LABELING_SPEC).toContain("2026-12-15");
    expect(OUTCOME_LABELING_SPEC).toContain("NO_RETROSPECTIVE_FABRICATION");
    for (const label of SCORE_OUTCOME_LABELS) {
      expect(OUTCOME_LABELING_SPEC).toContain(label);
    }
    expect(OUTCOME_SPEC_HASH).toBe(sha256Hex(OUTCOME_LABELING_SPEC));
    expect(OUTCOME_SPEC_HASH).toMatch(/^[0-9a-f]{64}$/);
  });

  it("computeMerkleRoot is deterministic for empty, single, even, and odd leaf counts", () => {
    expect(computeMerkleRoot([])).toBe(sha256Hex("EMPTY_MERKLE_TREE"));

    const h1 = sha256Hex("leaf-1");
    const h2 = sha256Hex("leaf-2");
    const h3 = sha256Hex("leaf-3");
    const h4 = sha256Hex("leaf-4");

    // Single leaf (already 64-char SHA-256 hex)
    expect(computeMerkleRoot([h1])).toBe(h1);

    // Even leaf count (2)
    const expected2 = sha256Hex(`${h1}:${h2}`);
    expect(computeMerkleRoot([h1, h2])).toBe(expected2);
    expect(computeMerkleRoot([h1, h2])).toBe(computeMerkleRoot([h1, h2]));

    // Odd leaf count (3) duplicates the last leaf
    const p0 = sha256Hex(`${h1}:${h2}`);
    const p1 = sha256Hex(`${h3}:${h3}`);
    const expected3 = sha256Hex(`${p0}:${p1}`);
    expect(computeMerkleRoot([h1, h2, h3])).toBe(expected3);

    // Even leaf count (4)
    const q0 = sha256Hex(`${h1}:${h2}`);
    const q1 = sha256Hex(`${h3}:${h4}`);
    const expected4 = sha256Hex(`${q0}:${q1}`);
    expect(computeMerkleRoot([h1, h2, h3, h4])).toBe(expected4);

    // Order-sensitive
    expect(computeMerkleRoot([h2, h1])).not.toBe(expected2);
  });

  it("computes daily UTC Merkle roots and fails verification when a single character of riskScore or verdict is tampered on disk", () => {
    const ledgerPath = createTempLedgerPath();
    const ledger = new ScoreLedger(ledgerPath);

    ledger.record({
      service: "token-risk-audit",
      subject: "0x1111111111111111111111111111111111111111",
      chain: "base",
      riskScore: 18,
      verdict: "SAFE",
      timestamp: "2026-12-15T08:15:00.000Z",
    });
    ledger.record({
      service: "deep-honeypot-audit",
      subject: "0x2222222222222222222222222222222222222222",
      chain: "base",
      riskScore: 91,
      verdict: "CRITICAL",
      timestamp: "2026-12-15T14:30:00.000Z",
    });
    ledger.record({
      service: "mcp-security-eval",
      subject: "https://mcp.example.com/sse",
      chain: "mcp",
      riskScore: 42,
      verdict: "WARN",
      timestamp: "2026-12-16T01:05:00.000Z",
    });

    const dailyRoots = ledger.getDailyMerkleRoots();
    expect(dailyRoots).toHaveLength(2);
    expect(dailyRoots[0]).toMatchObject({
      dateUtc: "2026-12-15",
      count: 2,
      firstSeq: 1,
      lastSeq: 2,
    });
    expect(dailyRoots[1]).toMatchObject({
      dateUtc: "2026-12-16",
      count: 1,
      firstSeq: 3,
      lastSeq: 3,
    });

    // Untampered verification passes
    const validDay1 = ledger.verifyDailyMerkleRoot("2026-12-15", dailyRoots[0].merkleRoot);
    expect(validDay1).toEqual({
      valid: true,
      dateUtc: "2026-12-15",
      computedRoot: dailyRoots[0].merkleRoot,
      entryCount: 2,
    });

    const validDay2 = ledger.verifyDailyMerkleRoot("2026-12-16", dailyRoots[1].merkleRoot);
    expect(validDay2.valid).toBe(true);

    // Tamper 1: alter riskScore by 1 point on disk (18 -> 19)
    const rawJson = JSON.parse(readFileSync(ledgerPath, "utf8")) as {
      entries: Array<{ seq: number; riskScore: number; verdict: string }>;
    };
    const tamperedRisk = structuredClone(rawJson);
    tamperedRisk.entries[0].riskScore = 19;
    writeFileSync(ledgerPath, JSON.stringify(tamperedRisk, null, 2), "utf8");

    const reloadedRiskTampered = new ScoreLedger(ledgerPath);
    const checkRiskTampered = reloadedRiskTampered.verifyDailyMerkleRoot(
      "2026-12-15",
      dailyRoots[0].merkleRoot
    );
    expect(checkRiskTampered.valid).toBe(false);
    expect(checkRiskTampered.computedRoot).not.toBe(dailyRoots[0].merkleRoot);
    expect(checkRiskTampered.entryCount).toBe(2);

    // Tamper 2: restore riskScore, alter verdict on disk (CRITICAL -> SAFE)
    const tamperedVerdict = structuredClone(rawJson);
    tamperedVerdict.entries[1].verdict = "SAFE";
    writeFileSync(ledgerPath, JSON.stringify(tamperedVerdict, null, 2), "utf8");

    const reloadedVerdictTampered = new ScoreLedger(ledgerPath);
    const checkVerdictTampered = reloadedVerdictTampered.verifyDailyMerkleRoot(
      "2026-12-15",
      dailyRoots[0].merkleRoot
    );
    expect(checkVerdictTampered.valid).toBe(false);
    expect(checkVerdictTampered.computedRoot).not.toBe(dailyRoots[0].merkleRoot);
  });

  it("attaches prospective outcomes append-only toward n=457 without altering entryHash, hash chain, or daily Merkle roots", () => {
    const ledgerPath = createTempLedgerPath();
    const ledger = new ScoreLedger(ledgerPath);

    const e1 = ledger.record({
      service: "deep-honeypot-audit",
      subject: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      chain: "base",
      riskScore: 95,
      verdict: "CRITICAL",
      timestamp: "2026-12-15T10:00:00.000Z",
    });
    const e2 = ledger.record({
      service: "token-risk-audit",
      subject: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      chain: "base",
      riskScore: 12,
      verdict: "SAFE",
      timestamp: "2026-12-15T11:00:00.000Z",
    });

    const rootsBefore = ledger.getDailyMerkleRoots();
    const headBefore = ledger.getSummary().headHash;
    expect(ledger.getSummary().calibrationProgress).toEqual({
      labeledCount: 0,
      targetSampleSize: 457,
      progressPct: 0,
      status: "COLLECTING_PROSPECTIVE_ONLY",
      note: "Target n=457 labeled outcomes for p=5% +/-2pp at 95% CI. Uncalibrated until target reached; no retrospective scores fabricated.",
    });

    const outcome1 = ledger.attachOutcome({
      seq: e1.seq,
      outcome: "CONFIRMED_RUG_OR_HONEYPOT",
      evidenceUrlOrTx: "https://basescan.org/tx/0xdeadbeef00000000000000000000000000000000000000000000000000000001",
      observedAt: "2026-12-18T12:00:00.000Z",
    });
    expect(outcome1.seq).toBe(1);
    expect(outcome1.outcome).toBe("CONFIRMED_RUG_OR_HONEYPOT");
    expect(outcome1.outcomeHash).toMatch(/^[0-9a-f]{64}$/);

    // Identical re-attach is idempotent
    const identicalReattach = ledger.attachOutcome({
      seq: e1.seq,
      outcome: "CONFIRMED_RUG_OR_HONEYPOT",
      evidenceUrlOrTx: "https://basescan.org/tx/0xdeadbeef00000000000000000000000000000000000000000000000000000001",
      observedAt: "2026-12-18T12:00:00.000Z",
    });
    expect(identicalReattach).toEqual(outcome1);

    // Silent overwrite with different outcome or evidence is rejected
    expect(() =>
      ledger.attachOutcome({
        seq: e1.seq,
        outcome: "CONFIRMED_SAFE_30D",
        evidenceUrlOrTx: "https://basescan.org/tx/0x0002",
      })
    ).toThrow(/silent overwrite/i);

    // Missing seq is rejected
    expect(() =>
      ledger.attachOutcome({
        seq: 999,
        outcome: "INCONCLUSIVE",
        evidenceUrlOrTx: "https://basescan.org/tx/0x0003",
      })
    ).toThrow(/not found/i);

    // Attach second outcome
    ledger.attachOutcome({
      seq: e2.seq,
      outcome: "CONFIRMED_SAFE_30D",
      evidenceUrlOrTx: "https://basescan.org/address/0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      observedAt: "2027-01-15T11:00:00.000Z",
    });

    // Reload from disk and verify persistence + cryptographic immutability of original scores
    const reloaded = new ScoreLedger(ledgerPath);
    const summary = reloaded.getSummary();
    expect(summary.chainValid).toBe(true);
    expect(summary.headHash).toBe(headBefore);
    expect(reloaded.getEntryBySeq(e1.seq)?.entryHash).toBe(e1.entryHash);
    expect(reloaded.getEntryBySeq(e2.seq)?.entryHash).toBe(e2.entryHash);
    expect(reloaded.getDailyMerkleRoots()).toEqual(rootsBefore);
    expect(reloaded.verifyDailyMerkleRoot("2026-12-15", rootsBefore[0].merkleRoot).valid).toBe(true);

    expect(summary.calibrationProgress.labeledCount).toBe(2);
    expect(summary.calibrationProgress.targetSampleSize).toBe(457);
    expect(summary.calibrationProgress.progressPct).toBe(0.44);
    expect(summary.calibrationProgress.status).toBe("COLLECTING_PROSPECTIVE_ONLY");
    expect(summary.outcomes.totalLabeled).toBe(2);
    expect(summary.outcomes.byOutcome.CONFIRMED_RUG_OR_HONEYPOT).toBe(1);
    expect(summary.outcomes.byOutcome.CONFIRMED_SAFE_30D).toBe(1);
  });

  it("renderLedgerPageHtml displays daily Merkle roots, mechanical outcome labeling spec, 457 target, and escapes HTML", () => {
    const ledgerPath = createTempLedgerPath();
    const ledger = new ScoreLedger(ledgerPath);

    const entry = ledger.record({
      service: "mcp-security-eval",
      subject: "https://evil.example/mcp",
      subjectLabel: `<script>alert("xss")</script>`,
      chain: "mcp",
      riskScore: 88,
      verdict: "FAIL",
      timestamp: "2026-12-15T18:00:00.000Z",
    });

    ledger.attachOutcome({
      seq: entry.seq,
      outcome: "CONFIRMED_VULNERABILITY",
      evidenceUrlOrTx: `https://example.com/advisory?q="><img src=x onerror=alert(1)>`,
      observedAt: "2026-12-16T09:00:00.000Z",
    });

    const summary = ledger.getSummary();
    const html = renderLedgerPageHtml(summary);

    // Daily Merkle roots section
    expect(html).toContain("Daily Binary SHA-256 Merkle Roots (UTC)");
    expect(html).toContain("2026-12-15");
    expect(html).toContain(summary.dailyMerkleRoots[0].merkleRoot);

    // Mechanical outcome labeling spec section
    expect(html).toContain("Pre-Committed Mechanical Outcome Labeling Spec");
    expect(html).toContain(OUTCOME_SPEC_HASH);
    expect(html).toContain("NO_RETROSPECTIVE_FABRICATION");
    expect(html).toContain("CONFIRMED_RUG_OR_HONEYPOT");

    // Honest calibration sample progress section
    expect(html).toContain("Honest Calibration Sample Progress");
    expect(html).toContain("/ 457 labeled outcomes");
    expect(html).toContain("COLLECTING_PROSPECTIVE_ONLY");
    expect(html).toContain("Zero fabricated historical scores or outcomes.");

    // Strict HTML escaping of untrusted strings
    expect(html).not.toContain(`<script>alert("xss")</script>`);
    expect(html).toContain(`&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;`);
    expect(html).not.toContain(`<img src=x onerror=alert(1)>`);
    expect(html).toContain(`&quot;&gt;&lt;img src=x onerror=alert(1)&gt;`);
  });

  it("runOutcomeLabeling and decideOutcome evaluate all 7 EVM mainnets (e.g. bsc & arbitrum) using per-chain evidence URLs", async () => {
    const ledgerPath = createTempLedgerPath();
    const ledger = new ScoreLedger(ledgerPath);

    ledger.record({
      service: "token-risk-audit",
      subject: "0x1111111111111111111111111111111111111111",
      chain: "bsc",
      riskScore: 80,
      verdict: "CRITICAL",
      timestamp: "2026-11-01T00:00:00.000Z",
      baselineLiquidityUsd: 100_000,
    });
    ledger.record({
      service: "token-risk-audit",
      subject: "0x2222222222222222222222222222222222222222",
      chain: "arbitrum",
      riskScore: 10,
      verdict: "SAFE",
      timestamp: "2026-11-01T00:00:00.000Z",
      baselineLiquidityUsd: 500_000,
    });
    ledger.record({
      service: "mcp-security-eval",
      subject: "https://example.com/mcp",
      chain: "mcp",
      riskScore: 20,
      verdict: "PASS",
      timestamp: "2026-11-01T00:00:00.000Z",
    });

    const seenChains: string[] = [];
    const report = await runOutcomeLabeling(ledger, {
      now: new Date("2026-12-10T00:00:00.000Z"),
      observe: async (_address, chain) => {
        seenChains.push(chain || "unknown");
        if (chain === "bsc") {
          return {
            liquidityUsd: 2_000,
            pairCount: 1,
            isHoneypot: true,
            cannotSellAll: false,
            sellTaxPercent: 100,
            sourcesAnswered: ["dexscreener", "goplus"],
          };
        }
        return {
          liquidityUsd: 480_000,
          pairCount: 3,
          isHoneypot: false,
          cannotSellAll: false,
          sellTaxPercent: 0,
          sourcesAnswered: ["dexscreener", "goplus"],
        };
      },
    });

    expect(seenChains).toEqual(["bsc", "arbitrum"]);
    expect(report.examined).toBe(2);
    expect(report.labeled).toHaveLength(2);
    expect(report.labeled[0].label).toBe("CONFIRMED_RUG_OR_HONEYPOT");
    expect(report.labeled[1].label).toBe("CONFIRMED_SAFE_30D");

    const decisionBsc = decideOutcome(
      ledger.getUnlabeledWatch()[0] ?? {
        seq: 1,
        chain: "bsc",
        address: "0x1111111111111111111111111111111111111111",
        recordedAt: "2026-11-01T00:00:00.000Z",
        baselineLiquidityUsd: 100_000,
      },
      {
        liquidityUsd: 2_000,
        pairCount: 1,
        isHoneypot: true,
        cannotSellAll: false,
        sellTaxPercent: 100,
        sourcesAnswered: ["dexscreener", "goplus"],
      },
      new Date("2026-12-10T00:00:00.000Z")
    );
    expect(decisionBsc.evidenceUrlOrTx).toContain("https://dexscreener.com/bsc/");
  });
});
