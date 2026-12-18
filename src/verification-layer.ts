import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { renderShell, escapeHtml } from "./web.js";
import { resolvePersistentFilePath } from "./storage.js";
import type { ScoreLedgerSummary } from "./ledger.js";

/**
 * Verification layer (a16z Frontier integration): delegation policy check,
 * canary watch registration, reputation passport view, dispute proof
 * package, calibration dashboard. Honesty rules: no custody/escrow/
 * arbitration claim, no measured-accuracy claim, unmeasured = NOT_MEASURED.
 */

export const DELEGATION_CHECK_PATH = "/api/v1/delegation/check";
export const ALERTS_REGISTER_PATH = "/api/v1/alerts/register";
export const PASSPORT_API_PATH = "/api/v1/passport";
export const PROOF_BUILD_PATH = "/api/v1/proof/build";
export const CALIBRATION_API_PATH = "/api/v1/calibration";

const EVM_RE = /^0x[a-fA-F0-9]{40}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ---------------------------------------------------------------- delegation
export interface DelegationPolicy {
  owner: string;
  agent: string;
  allowedContracts?: string[];
  deniedContracts?: string[];
  maxSpendUsdPerTx?: number;
  maxSpendUsdPerDay?: number;
  spentTodayUsd?: number;
  expiresAt?: string;
  revoked?: boolean;
}
export interface DelegationProposal {
  to: string;
  valueUsd?: number;
  tokenAddress?: string;
}
export interface DelegationDecision {
  decision: "ALLOW" | "DENY";
  reasons: string[];
  checkedAt: string;
  policyHash: string;
  note: string;
}

export function evaluateDelegation(
  policy: DelegationPolicy,
  proposal: DelegationProposal,
  now = new Date()
): DelegationDecision {
  const reasons: string[] = [];
  const to = (proposal.to || "").toLowerCase();
  if (!EVM_RE.test(policy.owner || "")) reasons.push("owner is not a valid EVM address");
  if (!EVM_RE.test(policy.agent || "")) reasons.push("agent is not a valid EVM address");
  if (!EVM_RE.test(proposal.to || "")) reasons.push("proposal.to is not a valid EVM address");
  if (policy.revoked) reasons.push("delegation is revoked");
  if (policy.expiresAt) {
    const exp = Date.parse(policy.expiresAt);
    if (!Number.isFinite(exp)) reasons.push("expiresAt is not a valid timestamp");
    else if (exp <= now.getTime()) reasons.push("delegation expired");
  }
  const denied = (policy.deniedContracts ?? []).map((a) => a.toLowerCase());
  if (denied.includes(to)) reasons.push("target contract is on the deny list");
  const allowed = (policy.allowedContracts ?? []).map((a) => a.toLowerCase());
  if (allowed.length > 0 && !allowed.includes(to))
    reasons.push("target contract is not on the allow list");
  const value = proposal.valueUsd ?? 0;
  if (!Number.isFinite(value) || value < 0) reasons.push("valueUsd must be a non-negative number");
  if (policy.maxSpendUsdPerTx !== undefined && value > policy.maxSpendUsdPerTx)
    reasons.push(`value $${value} exceeds per-tx cap $${policy.maxSpendUsdPerTx}`);
  if (policy.maxSpendUsdPerDay !== undefined) {
    const spent = policy.spentTodayUsd ?? 0;
    if (spent + value > policy.maxSpendUsdPerDay)
      reasons.push(`daily cap exceeded: spent $${spent} + $${value} > $${policy.maxSpendUsdPerDay}`);
  }
  const policyHash = createHash("sha256")
    .update(JSON.stringify({ policy, proposal }), "utf8")
    .digest("hex");
  return {
    decision: reasons.length === 0 ? "ALLOW" : "DENY",
    reasons: reasons.length === 0 ? ["within delegated policy"] : reasons,
    checkedAt: now.toISOString(),
    policyHash,
    note: "Policy evaluation only. Pair with POST /api/v1/tx-firewall for calldata/drainer screening before signing. BaseGuard holds no keys and cannot enforce or revoke on-chain delegation.",
  };
}

// ---------------------------------------------------------------- canary store
export interface CanaryWatch {
  id: string;
  tokenAddress: string;
  chain: string;
  symbol?: string;
  contactEmail: string;
  registeredAt: string;
  status: "pilot";
}
export class CanaryWatchStore {
  private watches: CanaryWatch[] = [];
  constructor(private filePath?: string) {
    this.filePath =
      filePath ?? resolvePersistentFilePath(process.env.BASEGUARD_CANARY_PATH, "canary-watches.json");
    try {
      if (existsSync(this.filePath)) {
        const parsed = JSON.parse(readFileSync(this.filePath, "utf8")) as unknown;
        if (Array.isArray(parsed)) this.watches = parsed as CanaryWatch[];
      }
    } catch {
      this.watches = [];
    }
  }
  register(input: {
    tokenAddress: string;
    chain?: string;
    symbol?: string;
    contactEmail: string;
  }): { ok: true; watch: CanaryWatch; duplicate: boolean } | { ok: false; error: string } {
    const tokenAddress = (input.tokenAddress || "").trim().toLowerCase();
    const contactEmail = (input.contactEmail || "").trim().toLowerCase();
    if (!EVM_RE.test(tokenAddress)) return { ok: false, error: "tokenAddress must be an EVM address" };
    if (!EMAIL_RE.test(contactEmail)) return { ok: false, error: "contactEmail must be a valid email" };
    const chain = (input.chain || "base").trim().toLowerCase();
    const existing = this.watches.find(
      (w) => w.tokenAddress === tokenAddress && w.chain === chain && w.contactEmail === contactEmail
    );
    if (existing) return { ok: true, watch: existing, duplicate: true };
    const watch: CanaryWatch = {
      id: createHash("sha256")
        .update(`${chain}:${tokenAddress}:${contactEmail}`, "utf8")
        .digest("hex")
        .slice(0, 16),
      tokenAddress,
      chain,
      symbol: input.symbol?.trim().slice(0, 32) || undefined,
      contactEmail,
      registeredAt: new Date().toISOString(),
      status: "pilot",
    };
    this.watches.push(watch);
    try {
      writeFileSync(this.filePath!, JSON.stringify(this.watches, null, 2), "utf8");
    } catch {
      /* persistence best-effort; registration still recorded in memory */
    }
    return { ok: true, watch, duplicate: false };
  }
  count(): number {
    return this.watches.length;
  }
}

// ---------------------------------------------------------------- pages
type Cfg = { publicBaseUrl: string; network?: string };
function page(cfg: Cfg, slug: string, title: string, description: string, bodyHtml: string): string {
  const base = cfg.publicBaseUrl.replace(/\/+$/, "");
  return renderShell({
    title, description, canonicalUrl: `${base}/${slug}`, baseUrl: base,
    network: cfg.network ?? "base", jsonLd: [], bodyHtml,
  });
}
const HONESTY =
  "Scores are an uncalibrated rule rubric; unmeasured layers stay labeled NOT_MEASURED. No custody, no escrow, no arbitration, no safety certification.";

export function renderDelegationHtml(cfg: Cfg): string {
  const base = cfg.publicBaseUrl.replace(/\/+$/, "");
  return page(cfg, "delegation", "Delegation Policy Check — BaseGuard",
    "Pre-sign delegation policy check for AI agents: allow/deny against owner-defined contract allowlists and spend caps, with an Ed25519-signed receipt. Pilot $99/mo, per-call $0.01–$0.05 planned.",
    `<section class="hero"><span class="tag tag-gold">Delegation</span>
    <h1>Can this agent do this? <em>Check before it signs.</em></h1>
    <p class="lead">Owners define the delegation — allowed contracts, per-tx and daily spend caps, expiry, revocation. Before signing, the agent (or its wallet) asks BaseGuard; we return ALLOW/DENY with reasons and an Ed25519-signed receipt verifiable at <a href="/verify">/verify</a>. Pair with the paid <code>POST /api/v1/tx-firewall</code> calldata/drainer screen for the full pre-sign check.</p>
    <div class="trust-badges"><span class="trust-badge"><b>Pilot</b> $99/mo</span><span class="trust-badge"><b>Per call</b> $0.01–$0.05 planned</span><span class="trust-badge"><b>Ed25519</b> signed receipt</span></div></section>
    <section class="card card-featured"><span class="cat-tag">Try the pilot endpoint</span><h3>POST /api/v1/delegation/check</h3>
    <pre>curl -sS -X POST "${base}/api/v1/delegation/check" -H "content-type: application/json" -d '{
  "policy": {"owner":"0x...","agent":"0x...","allowedContracts":["0x..."],
             "maxSpendUsdPerTx":50,"maxSpendUsdPerDay":200,"spentTodayUsd":0,
             "expiresAt":"2027-01-01T00:00:00Z"},
  "proposal": {"to":"0x...","valueUsd":25}
}'</pre>
    <p class="muted">Pilot access is free while we measure demand; production pricing is $99/mo pilot or $0.01–$0.05 per call via x402. ${HONESTY} BaseGuard holds no keys and cannot enforce or revoke on-chain delegation — enforcement stays with your wallet/policy layer. Pilot: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a></p></section>`);
}

export function renderAlertsHtml(cfg: Cfg): string {
  const base = cfg.publicBaseUrl.replace(/\/+$/, "");
  return page(cfg, "alerts", "Lookalike / Canary Alerts — BaseGuard",
    "Register your token for lookalike-contract monitoring. Free pilot; paid monitoring $19–$49/mo per token.",
    `<section class="hero"><span class="tag tag-gold">Alerts</span>
    <h1>Know when a fake copy of your token appears.</h1>
    <p class="lead">Register your canonical contract. We watch for lookalike contracts reusing your symbol/name and alert you with evidence links. Monitoring + alerting only — no traps that harm third parties.</p>
    <div class="trust-badges"><span class="trust-badge"><b>Free</b> pilot</span><span class="trust-badge"><b>$19–49/mo</b> per token paid</span></div></section>
    <section class="card card-featured"><span class="cat-tag">Register a watch</span><h3>POST /api/v1/alerts/register</h3>
    <pre>curl -sS -X POST "${base}/api/v1/alerts/register" -H "content-type: application/json" \\
  -d '{"tokenAddress":"0x...","chain":"base","symbol":"YOUR","contactEmail":"team@example.com"}'</pre>
    <p class="muted">Pilot registrations are free while we measure coverage and false-positive rate; paid monitoring will be $19–$49/mo per token via web/USDC. Detection coverage is not yet measured — pilot alerts are best-effort, labeled as such. ${HONESTY}</p></section>`);
}

export function renderPassportHtml(cfg: Cfg): string {
  const base = cfg.publicBaseUrl.replace(/\/+$/, "");
  return page(cfg, "passport", "Reputation Passport — BaseGuard",
    "Portable evidence history for a token/deployer/agent: signed reports and outcome labels from the hash-chained ledger. Evidence, not a score.",
    `<section class="hero"><span class="tag tag-gold">Passport</span>
    <h1>Evidence history, <em>not a reputation score.</em></h1>
    <p class="lead">A passport is the auditable trail behind an address: hash-chained score-ledger entries, outcome labels, and signed reports anyone can verify at <a href="/verify">/verify</a>. No stake-weighted reputation, no purchasable ranking.</p>
    <div class="trust-badges"><span class="trust-badge"><b>Hash-chained</b> ledger</span><span class="trust-badge"><b>Ed25519</b> signed reports</span><span class="trust-badge"><b>Due-diligence</b> $79–149</span></div></section>
    <section class="card card-featured"><span class="cat-tag">Look up</span><h3>GET /api/v1/passport?address=0x…</h3>
    <pre>curl -sS "${base}/api/v1/passport?address=0x..."</pre>
    <p class="muted">Returns ledger summary + calibration status for the address trail we hold. Sparse history is labeled NOT_MEASURED, never padded. Full agent/seller due-diligence reports: $79–149, <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a>. ${HONESTY}</p></section>`);
}

export function renderProofHtml(cfg: Cfg): string {
  const base = cfg.publicBaseUrl.replace(/\/+$/, "");
  return page(cfg, "proof", "Dispute Proof Package — BaseGuard",
    "Turn a signed report into a dispute-ready evidence package: timestamp, evidence chain, reproducible hash. $149. Evidence only — BaseGuard is not an arbitrator.",
    `<section class="hero"><span class="tag tag-gold">Proof</span>
    <h1>A signed report, packaged as <em>evidence.</em></h1>
    <p class="lead">For marketplaces, launchpads and escrow platforms (custody stays with you): timestamp, evidence chain, reproducible SHA-256 bundle hash and process record around a $79 Signed Report, ready to hand to whoever decides the dispute. BaseGuard provides evidence — we do not arbitrate, hold escrow, or decide outcomes.</p>
    <div class="trust-badges"><span class="trust-badge"><b>$149</b> package</span><span class="trust-badge"><b>SHA-256</b> bundle hash</span><span class="trust-badge"><b>Ed25519</b> signed</span></div></section>
    <section class="card card-featured"><span class="cat-tag">Build a bundle</span><h3>POST /api/v1/proof/build</h3>
    <pre>curl -sS -X POST "${base}/api/v1/proof/build" -H "content-type: application/json" \\
  -d '{"input": "&lt;signed report / receipt JSON as a string&gt;"}'</pre>
    <p class="muted">The endpoint verifies the signature and returns the reproducible bundle hash + verification summary. The full signed $149 package (process/revision record, delivery letter) is ordered via <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a> with the bundle hash. ${HONESTY}</p></section>`);
}

export function renderCalibrationHtml(cfg: Cfg, summary: ScoreLedgerSummary): string {
  const c = summary.calibrationProgress;
  const rows = Object.entries(summary.outcomes.byOutcome)
    .map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${v}</td></tr>`).join("");
  return page(cfg, "calibration", "Calibration Dashboard — BaseGuard",
    "Public score-outcome calibration status: labeled outcomes vs the n=457 target. Uncalibrated until the target sample exists; NOT_MEASURED labels stay visible.",
    `<section class="hero"><span class="tag tag-gold">Calibration</span>
    <h1>How calibrated are our scores? <em>Not yet — and we show the count.</em></h1>
    <p class="lead">Risk scores are a deterministic, uncalibrated rule rubric. We label outcomes prospectively in a hash-chained ledger and publish progress toward the n=${c.targetSampleSize} target (p=5% ±2pp at 95% CI). No Brier/log-loss claim is made before the sample exists.</p>
    <div class="trust-badges"><span class="trust-badge"><b>${c.labeledCount} / ${c.targetSampleSize}</b> labeled outcomes</span><span class="trust-badge"><b>${c.progressPct}%</b> of target</span><span class="trust-badge"><b>${escapeHtml(c.status)}</b></span></div></section>
    <section class="card"><span class="cat-tag">Outcome labels</span><h3>By outcome</h3>
    <table>${rows || "<tr><td>No labeled outcomes yet — NOT_MEASURED</td><td>0</td></tr>"}</table>
    <p class="muted">${escapeHtml(c.note)} Ledger: <a href="/ledger">/ledger</a> · chain verification: <a href="/api/v1/ledger/verify">/api/v1/ledger/verify</a> · machine-readable: <a href="/api/v1/calibration">/api/v1/calibration</a>. ${HONESTY}</p></section>`);
}
