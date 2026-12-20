import { describe, expect, it, vi } from "vitest";
import { createAttestationSigner } from "../src/attestation.js";
import {
  BaseGuardPolicyBlockedError,
  createBaseGuardEnforcer,
  renderStandaloneEnforcerModule,
  type ActionGateVerdictResponse,
} from "../src/policy-enforcer.js";

const TEST_SEED = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
const TEST_PAY_TO = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";

function buildSignedVerdict(
  signer: ReturnType<typeof createAttestationSigner>,
  overrides: Partial<ActionGateVerdictResponse> = {},
): ActionGateVerdictResponse {
  const decision = overrides.decision ?? "ALLOW";
  const base: ActionGateVerdictResponse = {
    schemaVersion: "1.0.0",
    service: "action-gate",
    actionType: "swap",
    target: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    decision,
    riskScore: decision === "BLOCK" ? 95 : decision === "REQUIRE_MANUAL_REVIEW" ? 50 : 5,
    reasons: decision === "BLOCK" ? ["OFAC_SANCTIONED_COUNTERPARTY"] : [],
    checksRun: ["evm_ofac_compliance", "evm_approval_check"],
    enforcement: {
      failClosed: true,
      allowSigning: decision === "ALLOW",
      recommendedAction:
        decision === "ALLOW"
          ? "PROCEED"
          : decision === "REQUIRE_MANUAL_REVIEW"
            ? "HOLD_FOR_REVIEW"
            : "ABORT_SIGNING",
      maxReceiptAgeSec: 300,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      jwksUrl: "https://baseguard.xyz/.well-known/jwks.json",
      enforcerSdkUrl: "https://baseguard.xyz/enforcer.mjs",
    },
    checkedAt: new Date().toISOString(),
    ...overrides,
  };
  const att = signer.signPayload("/api/v1/action-gate", TEST_PAY_TO, base);
  return { ...base, ed25519Attestation: att };
}

describe("BaseGuard Non-Custodial Pre-Sign Policy Enforcer", () => {
  const signer = createAttestationSigner("https://baseguard.xyz", TEST_SEED);
  const jwks = signer.getJwks();

  it("1. allows signing when verdict is ALLOW and Ed25519 signature is valid, and tracks 24h spend", async () => {
    const verdict = buildSignedVerdict(signer, { decision: "ALLOW" });
    const mockFetch = vi.fn(async () => new Response(JSON.stringify(verdict), { status: 200 }));
    const signCallback = vi.fn(async () => "0xsigned_tx_hash");

    const enforcer = createBaseGuardEnforcer({
      fetchImpl: mockFetch as unknown as typeof fetch,
      jwks,
      maxUsdPerTx: 500,
      maxUsdPerDay: 1000,
      allowedChains: ["base", "arbitrum"],
    });

    const out = await enforcer.guardAction(
      { actionType: "swap", chain: "base", target: verdict.target, amountUsd: 120 },
      signCallback,
    );

    expect(out.result).toBe("0xsigned_tx_hash");
    expect(signCallback).toHaveBeenCalledTimes(1);
    expect(enforcer.getRolling24hSpendUsd()).toBe(120);
  });

  it("2. hard-blocks signing (0 signer calls) when BaseGuard returns BLOCK", async () => {
    const verdict = buildSignedVerdict(signer, { decision: "BLOCK" });
    const mockFetch = vi.fn(async () => new Response(JSON.stringify(verdict), { status: 200 }));
    const signCallback = vi.fn(async () => "SHOULD_NEVER_SIGN");

    const enforcer = createBaseGuardEnforcer({
      fetchImpl: mockFetch as unknown as typeof fetch,
      jwks,
    });

    await expect(
      enforcer.guardAction({ actionType: "swap", chain: "base", target: verdict.target, amountUsd: 50 }, signCallback),
    ).rejects.toMatchObject({ name: "BaseGuardPolicyBlockedError", code: "VERDICT_BLOCK" });

    expect(signCallback).not.toHaveBeenCalled();
  });

  it("3. hard-blocks signing when an LLM/MITM tampers BLOCK -> ALLOW (Ed25519 mismatch)", async () => {
    const verdict = buildSignedVerdict(signer, { decision: "BLOCK" });
    const tampered: ActionGateVerdictResponse = {
      ...verdict,
      decision: "ALLOW",
      enforcement: { ...verdict.enforcement!, allowSigning: true, recommendedAction: "PROCEED" },
    };
    const mockFetch = vi.fn(async () => new Response(JSON.stringify(tampered), { status: 200 }));
    const signCallback = vi.fn(async () => "SHOULD_NEVER_SIGN");

    const enforcer = createBaseGuardEnforcer({
      fetchImpl: mockFetch as unknown as typeof fetch,
      jwks,
    });

    await expect(
      enforcer.guardAction({ actionType: "swap", chain: "base", target: verdict.target, amountUsd: 50 }, signCallback),
    ).rejects.toMatchObject({ name: "BaseGuardPolicyBlockedError", code: "SIGNATURE_INVALID" });

    expect(signCallback).not.toHaveBeenCalled();
  });

  it("4. enforces local maxUsdPerTx & maxUsdPerDay caps BEFORE calling the network or signer", async () => {
    const mockFetch = vi.fn();
    const signCallback = vi.fn();

    const enforcer = createBaseGuardEnforcer({
      fetchImpl: mockFetch as unknown as typeof fetch,
      jwks,
      maxUsdPerTx: 100,
    });

    await expect(
      enforcer.guardAction(
        { actionType: "transfer", chain: "base", target: "0x1111111111111111111111111111111111111111", amountUsd: 250 },
        signCallback,
      ),
    ).rejects.toMatchObject({ code: "LOCAL_SPEND_CAP_PER_TX" });

    expect(mockFetch).not.toHaveBeenCalled();
    expect(signCallback).not.toHaveBeenCalled();
  });

  it("5. fails closed (0 signer calls) when BaseGuard oracle is unreachable", async () => {
    const mockFetch = vi.fn(async () => {
      throw new Error("ECONNREFUSED");
    });
    const signCallback = vi.fn();

    const enforcer = createBaseGuardEnforcer({
      fetchImpl: mockFetch as unknown as typeof fetch,
      jwks,
      failClosed: true,
    });

    await expect(
      enforcer.guardAction(
        { actionType: "swap", chain: "base", target: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amountUsd: 10 },
        signCallback,
      ),
    ).rejects.toBeInstanceOf(BaseGuardPolicyBlockedError);

    expect(signCallback).not.toHaveBeenCalled();
  });

  it("6. renders standalone ESM /enforcer.mjs module with createBaseGuardEnforcer export", () => {
    const src = renderStandaloneEnforcerModule();
    expect(src).toContain("export function createBaseGuardEnforcer");
    expect(src).toContain("export class BaseGuardPolicyBlockedError");
    expect(src).toContain("https://baseguard.xyz");
  });
});
