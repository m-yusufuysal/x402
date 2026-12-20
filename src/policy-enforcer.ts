import { createHash, createPublicKey, verify } from "node:crypto";
import {
  canonicalizeJson,
  verifySignedReceipt,
  type AttestationJwks,
  type Ed25519Attestation,
  type SignedReceipt,
} from "./attestation.js";

export type ActionGateActionType =
  | "swap"
  | "transfer"
  | "approve"
  | "fetch_url"
  | "pay_x402"
  | "call_contract";

export interface EnforcedActionInput {
  actionType?: ActionGateActionType;
  target: string;
  chain?: string;
  amountUsd?: number;
  spender?: string;
}

export interface ActionGateEnforcementMeta {
  failClosed: boolean;
  allowSigning: boolean;
  recommendedAction: "PROCEED" | "HOLD_FOR_REVIEW" | "ABORT_SIGNING";
  maxReceiptAgeSec: number;
  expiresAt: string;
  jwksUrl: string;
  enforcerSdkUrl: string;
}

export interface ActionGateVerdictResponse {
  schemaVersion: string;
  service: "action-gate";
  actionType: ActionGateActionType;
  target: string;
  decision: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
  riskScore: number;
  reasons: string[];
  checksRun: string[];
  enforcement?: ActionGateEnforcementMeta;
  checkedAt?: string;
  ed25519Attestation?: Ed25519Attestation;
  signedReceipt?: SignedReceipt;
  [key: string]: unknown;
}

export type PolicyBlockCode =
  | "LOCAL_SPEND_CAP_PER_TX"
  | "LOCAL_SPEND_CAP_DAILY"
  | "LOCAL_CHAIN_NOT_ALLOWED"
  | "LOCAL_TARGET_BLOCKED"
  | "ORACLE_UNREACHABLE_FAIL_CLOSED"
  | "ORACLE_HTTP_ERROR"
  | "SIGNATURE_MISSING"
  | "SIGNATURE_INVALID"
  | "RECEIPT_EXPIRED"
  | "VERDICT_BLOCK"
  | "VERDICT_REQUIRE_MANUAL_REVIEW"
  | "ENFORCEMENT_DISALLOWED";

export class BaseGuardPolicyBlockedError extends Error {
  readonly code: PolicyBlockCode;
  readonly riskScore: number | null;
  readonly reasons: string[];
  readonly verdict: ActionGateVerdictResponse | null;

  constructor(params: {
    code: PolicyBlockCode;
    message: string;
    riskScore?: number | null;
    reasons?: string[];
    verdict?: ActionGateVerdictResponse | null;
  }) {
    super(params.message);
    this.name = "BaseGuardPolicyBlockedError";
    this.code = params.code;
    this.riskScore = params.riskScore ?? null;
    this.reasons = params.reasons ?? [];
    this.verdict = params.verdict ?? null;
  }
}

export interface BaseGuardEnforcerConfig {
  /** BaseGuard origin (defaults to https://baseguard.xyz) */
  baseUrl?: string;
  /** PayTo address expected in Ed25519 attestation (defaults to BaseGuard treasury) */
  expectedPayTo?: string;
  /** Optional prepaid API key (`bg_live_...`) if not using an x402-wrapped fetch */
  apiKey?: string;
  /** Custom fetch (pass your `@x402/fetch` wrapped fetch here for automatic x402 payment) */
  fetchImpl?: typeof fetch;
  /** Optional static JWKS override (for offline testing or pinned keys) */
  jwks?: AttestationJwks;
  /** Maximum USD allowed per single action/tx */
  maxUsdPerTx?: number;
  /** Maximum rolling 24h USD spend allowed across all guarded calls */
  maxUsdPerDay?: number;
  /** Optional allowlist of chains (e.g. ["base", "arbitrum", "polygon"]) */
  allowedChains?: string[];
  /** Optional explicit denylist of targets (addresses or URLs, case-insensitive) */
  blockedTargets?: string[];
  /** Block signing on REQUIRE_MANUAL_REVIEW as well as BLOCK (default: true) */
  blockOnReview?: boolean;
  /** Require cryptographic Ed25519 signature verification against JWKS (default: true) */
  requireSignature?: boolean;
  /** Fail-closed if BaseGuard or JWKS cannot be reached (default: true) */
  failClosed?: boolean;
  /** Maximum allowed receipt age in seconds (default: 300) */
  maxReceiptAgeSec?: number;
  /** Optional clock override for deterministic tests */
  nowMs?: () => number;
}

const DEFAULT_BASE_URL = "https://baseguard.xyz";
const DEFAULT_PAY_TO = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const ACTION_GATE_ENDPOINT = "/api/v1/action-gate";

function stripEnvelopeFields(payload: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (k === "ed25519Attestation" || k === "signedReceipt" || k === "attestation") continue;
    out[k] = v;
  }
  return out;
}

export function verifyActionGateAttestation(params: {
  response: ActionGateVerdictResponse;
  jwks: AttestationJwks;
  endpoint?: string;
  expectedPayTo?: string;
  nowMs?: number;
  maxReceiptAgeSec?: number;
}): { valid: boolean; reason?: string; keyId?: string } {
  const nowMs = params.nowMs ?? Date.now();
  const maxAgeSec = params.maxReceiptAgeSec ?? 300;

  if (params.response.signedReceipt) {
    const res = verifySignedReceipt(params.response.signedReceipt, params.jwks, {
      nowSeconds: Math.floor(nowMs / 1000),
      checkExpiry: true,
    });
    if (!res.valid) {
      return { valid: false, reason: res.reason || "SIGNED_RECEIPT_INVALID", keyId: res.kid };
    }
    return { valid: true, keyId: res.kid };
  }

  const att = params.response.ed25519Attestation;
  if (!att || typeof att.signature !== "string" || typeof att.keyId !== "string") {
    return { valid: false, reason: "MISSING_ED25519_ATTESTATION" };
  }

  const jwk = params.jwks.keys.find(
    (k) => k.kid === att.keyId && k.kty === "OKP" && k.crv === "Ed25519" && typeof k.x === "string",
  );
  if (!jwk) {
    return { valid: false, reason: `UNKNOWN_SIGNING_KEY:${att.keyId}` };
  }

  const signedAtMs = Date.parse(att.signedAt);
  if (!Number.isFinite(signedAtMs) || Math.abs(nowMs - signedAtMs) > maxAgeSec * 1000) {
    return { valid: false, reason: "ATTESTATION_EXPIRED_OR_CLOCK_SKEW", keyId: att.keyId };
  }

  const canonicalPayload = canonicalizeJson(stripEnvelopeFields(params.response));
  const expectedHash = "0x" + createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
  if (expectedHash !== att.payloadHash) {
    return { valid: false, reason: "PAYLOAD_HASH_MISMATCH_TAMPERED", keyId: att.keyId };
  }

  const message = canonicalizeJson({
    endpoint: params.endpoint ?? ACTION_GATE_ENDPOINT,
    payTo: params.expectedPayTo ?? DEFAULT_PAY_TO,
    signedAt: att.signedAt,
    payloadHash: att.payloadHash,
  });

  try {
    const pubKey = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
      format: "jwk",
    });
    const ok = verify(null, Buffer.from(message, "utf8"), pubKey, Buffer.from(att.signature, "base64url"));
    return ok
      ? { valid: true, keyId: att.keyId }
      : { valid: false, reason: "ED25519_SIGNATURE_VERIFICATION_FAILED", keyId: att.keyId };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? `ED25519_VERIFY_ERROR:${err.message}` : "ED25519_VERIFY_ERROR",
      keyId: att.keyId,
    };
  }
}

export function createBaseGuardEnforcer(config: BaseGuardEnforcerConfig = {}) {
  const baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const expectedPayTo = config.expectedPayTo ?? DEFAULT_PAY_TO;
  const fetchImpl = config.fetchImpl ?? fetch;
  const blockOnReview = config.blockOnReview ?? true;
  const requireSignature = config.requireSignature ?? true;
  const failClosed = config.failClosed ?? true;
  const maxReceiptAgeSec = config.maxReceiptAgeSec ?? 300;
  const nowMs = config.nowMs ?? (() => Date.now());
  const allowedChainsSet = config.allowedChains
    ? new Set(config.allowedChains.map((c) => c.trim().toLowerCase()))
    : null;
  const blockedTargetsSet = config.blockedTargets
    ? new Set(config.blockedTargets.map((t) => t.trim().toLowerCase()))
    : null;

  let cachedJwks: { jwks: AttestationJwks; fetchedAtMs: number } | null = config.jwks
    ? { jwks: config.jwks, fetchedAtMs: Number.MAX_SAFE_INTEGER }
    : null;

  const spendLog: Array<{ timestampMs: number; amountUsd: number }> = [];

  function getRolling24hSpendUsd(): number {
    const cutoff = nowMs() - 86_400_000;
    while (spendLog.length > 0 && spendLog[0].timestampMs < cutoff) {
      spendLog.shift();
    }
    return spendLog.reduce((sum, entry) => sum + entry.amountUsd, 0);
  }

  async function loadJwks(): Promise<AttestationJwks> {
    if (cachedJwks && nowMs() - cachedJwks.fetchedAtMs < 5 * 60_000) {
      return cachedJwks.jwks;
    }
    const res = await fetchImpl(`${baseUrl}/.well-known/jwks.json`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new BaseGuardPolicyBlockedError({
        code: "ORACLE_UNREACHABLE_FAIL_CLOSED",
        message: `Failed to fetch BaseGuard JWKS (HTTP ${res.status}); fail-closed blocking signature.`,
      });
    }
    const jwks = (await res.json()) as AttestationJwks;
    cachedJwks = { jwks, fetchedAtMs: nowMs() };
    return jwks;
  }

  async function evaluateAction(action: EnforcedActionInput): Promise<ActionGateVerdictResponse> {
    const amountUsd = typeof action.amountUsd === "number" ? action.amountUsd : 0;

    // 1. Local hard spend rules — enforced BEFORE touching the network or private key
    if (typeof config.maxUsdPerTx === "number" && amountUsd > config.maxUsdPerTx) {
      throw new BaseGuardPolicyBlockedError({
        code: "LOCAL_SPEND_CAP_PER_TX",
        message: `Blocked locally: amountUsd ($${amountUsd}) exceeds maxUsdPerTx ($${config.maxUsdPerTx}).`,
        reasons: ["LOCAL_SPEND_CAP_PER_TX"],
      });
    }

    if (typeof config.maxUsdPerDay === "number") {
      const projected = getRolling24hSpendUsd() + amountUsd;
      if (projected > config.maxUsdPerDay) {
        throw new BaseGuardPolicyBlockedError({
          code: "LOCAL_SPEND_CAP_DAILY",
          message: `Blocked locally: projected 24h spend ($${projected.toFixed(2)}) exceeds maxUsdPerDay ($${config.maxUsdPerDay}).`,
          reasons: ["LOCAL_SPEND_CAP_DAILY"],
        });
      }
    }

    if (allowedChainsSet && action.chain && !allowedChainsSet.has(action.chain.trim().toLowerCase())) {
      throw new BaseGuardPolicyBlockedError({
        code: "LOCAL_CHAIN_NOT_ALLOWED",
        message: `Blocked locally: chain "${action.chain}" is not in allowedChains.`,
        reasons: ["LOCAL_CHAIN_NOT_ALLOWED"],
      });
    }

    if (blockedTargetsSet && blockedTargetsSet.has(action.target.trim().toLowerCase())) {
      throw new BaseGuardPolicyBlockedError({
        code: "LOCAL_TARGET_BLOCKED",
        message: `Blocked locally: target "${action.target}" is in blockedTargets.`,
        reasons: ["LOCAL_TARGET_BLOCKED"],
      });
    }

    // 2. Call BaseGuard /api/v1/action-gate
    let res: Response;
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Accept: "application/json",
      };
      if (config.apiKey) {
        headers["X-BaseGuard-Key"] = config.apiKey;
      }
      res = await fetchImpl(`${baseUrl}${ACTION_GATE_ENDPOINT}`, {
        method: "POST",
        headers,
        body: JSON.stringify(action),
      });
    } catch (err) {
      if (failClosed) {
        throw new BaseGuardPolicyBlockedError({
          code: "ORACLE_UNREACHABLE_FAIL_CLOSED",
          message: `BaseGuard action-gate unreachable (${err instanceof Error ? err.message : "network error"}); fail-closed blocking signature.`,
          reasons: ["ORACLE_UNREACHABLE_FAIL_CLOSED"],
        });
      }
      throw err;
    }

    if (!res.ok) {
      throw new BaseGuardPolicyBlockedError({
        code: "ORACLE_HTTP_ERROR",
        message: `BaseGuard action-gate returned HTTP ${res.status}; fail-closed blocking signature.`,
        reasons: [`ORACLE_HTTP_${res.status}`],
      });
    }

    const verdict = (await res.json()) as ActionGateVerdictResponse;

    // 3. Cryptographic Ed25519 verification against /.well-known/jwks.json
    if (requireSignature) {
      if (!verdict.ed25519Attestation && !verdict.signedReceipt) {
        throw new BaseGuardPolicyBlockedError({
          code: "SIGNATURE_MISSING",
          message: "BaseGuard verdict is missing Ed25519 attestation; refusing to sign.",
          riskScore: verdict.riskScore,
          reasons: ["SIGNATURE_MISSING"],
          verdict,
        });
      }
      const jwks = await loadJwks();
      const verified = verifyActionGateAttestation({
        response: verdict,
        jwks,
        endpoint: ACTION_GATE_ENDPOINT,
        expectedPayTo,
        nowMs: nowMs(),
        maxReceiptAgeSec,
      });
      if (!verified.valid) {
        const isExpired = verified.reason?.includes("EXPIRED");
        throw new BaseGuardPolicyBlockedError({
          code: isExpired ? "RECEIPT_EXPIRED" : "SIGNATURE_INVALID",
          message: `BaseGuard Ed25519 verification failed (${verified.reason}); refusing to sign.`,
          riskScore: verdict.riskScore,
          reasons: [verified.reason || "SIGNATURE_INVALID"],
          verdict,
        });
      }
    }

    // 4. Enforce expiry & verdict fail-closed
    if (verdict.enforcement?.expiresAt) {
      const expMs = Date.parse(verdict.enforcement.expiresAt);
      if (Number.isFinite(expMs) && nowMs() > expMs) {
        throw new BaseGuardPolicyBlockedError({
          code: "RECEIPT_EXPIRED",
          message: `BaseGuard enforcement receipt expired at ${verdict.enforcement.expiresAt}; refusing to sign.`,
          riskScore: verdict.riskScore,
          reasons: ["RECEIPT_EXPIRED"],
          verdict,
        });
      }
    }

    if (verdict.decision === "BLOCK") {
      throw new BaseGuardPolicyBlockedError({
        code: "VERDICT_BLOCK",
        message: `BaseGuard BLOCKED action (riskScore=${verdict.riskScore}): ${(verdict.reasons || []).join(", ") || "HIGH_RISK"}`,
        riskScore: verdict.riskScore,
        reasons: verdict.reasons,
        verdict,
      });
    }

    if (blockOnReview && verdict.decision === "REQUIRE_MANUAL_REVIEW") {
      throw new BaseGuardPolicyBlockedError({
        code: "VERDICT_REQUIRE_MANUAL_REVIEW",
        message: `BaseGuard requires manual review (riskScore=${verdict.riskScore}); hard-blocked by policy.`,
        riskScore: verdict.riskScore,
        reasons: verdict.reasons,
        verdict,
      });
    }

    if (verdict.enforcement && verdict.enforcement.allowSigning === false) {
      throw new BaseGuardPolicyBlockedError({
        code: "ENFORCEMENT_DISALLOWED",
        message: `BaseGuard enforcement.allowSigning=false (${verdict.enforcement.recommendedAction}); refusing to sign.`,
        riskScore: verdict.riskScore,
        reasons: verdict.reasons,
        verdict,
      });
    }

    return verdict;
  }

  /**
   * Hard pre-sign gate: evaluates local spend rules + BaseGuard signed verdict.
   * Only invokes `executeSignFn` if EVERY check passes cryptographically.
   */
  async function guardAction<T>(
    action: EnforcedActionInput,
    executeSignFn: (verdict: ActionGateVerdictResponse) => Promise<T> | T,
  ): Promise<{ result: T; verdict: ActionGateVerdictResponse }> {
    const verdict = await evaluateAction(action);
    const amountUsd = typeof action.amountUsd === "number" ? action.amountUsd : 0;
    if (amountUsd > 0) {
      spendLog.push({ timestampMs: nowMs(), amountUsd });
    }
    const result = await executeSignFn(verdict);
    return { result, verdict };
  }

  return {
    evaluateAction,
    guardAction,
    getRolling24hSpendUsd,
  };
}

/**
 * Self-contained zero-dependency ESM module served at GET /enforcer.mjs
 * so any Node 18+ AI agent or wallet SDK can drop in fail-closed pre-sign enforcement.
 */
export function renderStandaloneEnforcerModule(): string {
  return `// BaseGuard Non-Custodial Pre-Sign Policy Enforcer (Zero-Dependency ESM)
// Usage:
//   import { createBaseGuardEnforcer } from "https://baseguard.xyz/enforcer.mjs";
//   const enforcer = createBaseGuardEnforcer({ maxUsdPerTx: 500, maxUsdPerDay: 2000, apiKey: process.env.BASEGUARD_KEY });
//   await enforcer.guardAction({ actionType: "swap", chain: "base", target: tokenAddress, amountUsd: 100 }, () => wallet.sendTransaction(tx));

import { createHash, createPublicKey, verify } from "node:crypto";

const DEFAULT_BASE_URL = "https://baseguard.xyz";
const DEFAULT_PAY_TO = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const ACTION_GATE_ENDPOINT = "/api/v1/action-gate";

function canonicalizeJson(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return Number.isFinite(value) ? (Object.is(value, -0) ? "0" : JSON.stringify(value)) : "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalizeJson(v)).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson(value[k])).join(",") + "}";
  }
  return "null";
}

export class BaseGuardPolicyBlockedError extends Error {
  constructor({ code, message, riskScore = null, reasons = [], verdict = null }) {
    super(message);
    this.name = "BaseGuardPolicyBlockedError";
    this.code = code;
    this.riskScore = riskScore;
    this.reasons = reasons;
    this.verdict = verdict;
  }
}

export function createBaseGuardEnforcer(config = {}) {
  const baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\\/+$/, "");
  const expectedPayTo = config.expectedPayTo || DEFAULT_PAY_TO;
  const fetchImpl = config.fetchImpl || fetch;
  const blockOnReview = config.blockOnReview ?? true;
  const requireSignature = config.requireSignature ?? true;
  const failClosed = config.failClosed ?? true;
  const maxReceiptAgeSec = config.maxReceiptAgeSec ?? 300;
  const allowedChains = config.allowedChains ? new Set(config.allowedChains.map((c) => c.toLowerCase())) : null;
  const blockedTargets = config.blockedTargets ? new Set(config.blockedTargets.map((t) => t.toLowerCase())) : null;
  const spendLog = [];
  let cachedJwks = null;

  function rolling24hSpend() {
    const cutoff = Date.now() - 86400000;
    while (spendLog.length && spendLog[0].ts < cutoff) spendLog.shift();
    return spendLog.reduce((s, e) => s + e.usd, 0);
  }

  async function getJwks() {
    if (cachedJwks && Date.now() - cachedJwks.ts < 300000) return cachedJwks.jwks;
    const r = await fetchImpl(baseUrl + "/.well-known/jwks.json");
    if (!r.ok) throw new BaseGuardPolicyBlockedError({ code: "ORACLE_UNREACHABLE_FAIL_CLOSED", message: "JWKS fetch failed: HTTP " + r.status });
    const jwks = await r.json();
    cachedJwks = { jwks, ts: Date.now() };
    return jwks;
  }

  async function evaluateAction(action) {
    const usd = typeof action.amountUsd === "number" ? action.amountUsd : 0;
    if (typeof config.maxUsdPerTx === "number" && usd > config.maxUsdPerTx) {
      throw new BaseGuardPolicyBlockedError({ code: "LOCAL_SPEND_CAP_PER_TX", message: "Exceeds maxUsdPerTx" });
    }
    if (typeof config.maxUsdPerDay === "number" && rolling24hSpend() + usd > config.maxUsdPerDay) {
      throw new BaseGuardPolicyBlockedError({ code: "LOCAL_SPEND_CAP_DAILY", message: "Exceeds maxUsdPerDay" });
    }
    if (allowedChains && action.chain && !allowedChains.has(action.chain.toLowerCase())) {
      throw new BaseGuardPolicyBlockedError({ code: "LOCAL_CHAIN_NOT_ALLOWED", message: "Chain not allowed: " + action.chain });
    }
    if (blockedTargets && blockedTargets.has(String(action.target || "").toLowerCase())) {
      throw new BaseGuardPolicyBlockedError({ code: "LOCAL_TARGET_BLOCKED", message: "Target blocked locally" });
    }

    const headers = { "Content-Type": "application/json", Accept: "application/json" };
    if (config.apiKey) headers["X-BaseGuard-Key"] = config.apiKey;
    let res;
    try {
      res = await fetchImpl(baseUrl + ACTION_GATE_ENDPOINT, { method: "POST", headers, body: JSON.stringify(action) });
    } catch (err) {
      if (failClosed) throw new BaseGuardPolicyBlockedError({ code: "ORACLE_UNREACHABLE_FAIL_CLOSED", message: "Action-gate unreachable: " + err.message });
      throw err;
    }
    if (!res.ok) throw new BaseGuardPolicyBlockedError({ code: "ORACLE_HTTP_ERROR", message: "Action-gate HTTP " + res.status });
    const verdict = await res.json();

    if (requireSignature) {
      const att = verdict.ed25519Attestation;
      if (!att || !att.signature || !att.keyId) {
        throw new BaseGuardPolicyBlockedError({ code: "SIGNATURE_MISSING", message: "Missing Ed25519 attestation", verdict });
      }
      const jwks = await getJwks();
      const jwk = (jwks.keys || []).find((k) => k.kid === att.keyId && k.kty === "OKP" && k.crv === "Ed25519");
      if (!jwk) throw new BaseGuardPolicyBlockedError({ code: "SIGNATURE_INVALID", message: "Unknown keyId: " + att.keyId, verdict });
      if (Math.abs(Date.now() - Date.parse(att.signedAt)) > maxReceiptAgeSec * 1000) {
        throw new BaseGuardPolicyBlockedError({ code: "RECEIPT_EXPIRED", message: "Attestation expired", verdict });
      }
      const stripped = {};
      for (const [k, v] of Object.entries(verdict)) {
        if (k !== "ed25519Attestation" && k !== "signedReceipt" && k !== "attestation") stripped[k] = v;
      }
      const hash = "0x" + createHash("sha256").update(canonicalizeJson(stripped), "utf8").digest("hex");
      if (hash !== att.payloadHash) throw new BaseGuardPolicyBlockedError({ code: "SIGNATURE_INVALID", message: "Payload hash mismatch (tampered)", verdict });
      const msg = canonicalizeJson({ endpoint: ACTION_GATE_ENDPOINT, payTo: expectedPayTo, signedAt: att.signedAt, payloadHash: att.payloadHash });
      const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
      if (!verify(null, Buffer.from(msg, "utf8"), pub, Buffer.from(att.signature, "base64url"))) {
        throw new BaseGuardPolicyBlockedError({ code: "SIGNATURE_INVALID", message: "Ed25519 signature invalid", verdict });
      }
    }

    if (verdict.decision === "BLOCK" || (blockOnReview && verdict.decision === "REQUIRE_MANUAL_REVIEW") || verdict.enforcement?.allowSigning === false) {
      throw new BaseGuardPolicyBlockedError({
        code: verdict.decision === "BLOCK" ? "VERDICT_BLOCK" : "VERDICT_REQUIRE_MANUAL_REVIEW",
        message: "BaseGuard blocked signing: " + verdict.decision + " (riskScore=" + verdict.riskScore + ")",
        riskScore: verdict.riskScore,
        reasons: verdict.reasons || [],
        verdict,
      });
    }
    return verdict;
  }

  return {
    evaluateAction,
    async guardAction(action, executeSignFn) {
      const verdict = await evaluateAction(action);
      if (typeof action.amountUsd === "number" && action.amountUsd > 0) {
        spendLog.push({ ts: Date.now(), usd: action.amountUsd });
      }
      const result = await executeSignFn(verdict);
      return { result, verdict };
    },
    getRolling24hSpendUsd: rolling24hSpend,
  };
}
`;
}
