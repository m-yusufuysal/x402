import { describe, expect, it } from "vitest";
import { createAttestationSigner } from "../src/attestation.js";
import {
  renderSpecHtml,
  renderVerifyHtml,
  verifyAnyInput,
} from "../src/verify-spec-pages.js";

const signer = createAttestationSigner(
  "https://baseguard.xyz",
  "test-seed-material-for-verify-spec-0123456789"
);
const jwks = signer.getJwks();
const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

describe("/verify verification logic", () => {
  it("verifies a Signed Report purchase envelope and detects tampering", () => {
    const receipt = signer.signReceipt(
      {
        kind: "baseguard-signed-report",
        tier: "signed",
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        audit: { risk: { score: 10, verdict: "SAFE" } },
      },
      { subject: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", payTo }
    );
    const envelope = { ok: true, tier: "signed", report: { signedReceipt: receipt } };
    const ok = verifyAnyInput({ input: JSON.stringify(envelope) }, jwks);
    expect(ok.valid).toBe(true);
    expect(ok.format).toBe("signed-receipt");
    expect(ok.summary?.verdict).toBe("SAFE");

    const tampered = JSON.parse(JSON.stringify(envelope)) as typeof envelope;
    (tampered.report.signedReceipt.payload as { audit: { risk: { score: number } } }).audit.risk.score = 0;
    const bad = verifyAnyInput(tampered, jwks);
    expect(bad.valid).toBe(false);
    expect(bad.payloadHashValid).toBe(false);
  });

  it("verifies an ed25519Attestation paid-response envelope", () => {
    const payload: Record<string, unknown> = { verdict: "CAUTION", riskScore: 30 };
    payload.ed25519Attestation = signer.signPayload("/api/v1/token-risk-audit", payTo, payload);
    const ok = verifyAnyInput(payload, jwks, [
      { endpoint: "/api/v1/token-risk-audit", payTo },
    ]);
    expect(ok.valid).toBe(true);
    expect(ok.format).toBe("ed25519-attestation");
    expect(ok.matchedEndpoint).toBe("/api/v1/token-risk-audit");

    const bad = verifyAnyInput({ ...payload, riskScore: 0 }, jwks, [
      { endpoint: "/api/v1/token-risk-audit", payTo },
    ]);
    expect(bad.valid).toBe(false);
  });

  it("rejects unknown formats with guidance", () => {
    const result = verifyAnyInput({ hello: "world" }, jwks);
    expect(result.valid).toBe(false);
    expect(result.format).toBe("unknown");
    expect(result.reason).toContain("signedReceipt");
  });
});

describe("/verify and /spec pages (site shell)", () => {
  it("renders verify page with paste box, JWKS and honesty note", () => {
    const html = renderVerifyHtml({ publicBaseUrl: "https://baseguard.xyz" });
    expect(html).toContain('href="https://baseguard.xyz/verify"');
    expect(html).toContain("verifyInput");
    expect(html).toContain("/api/v1/verify");
    expect(html).toContain("/.well-known/jwks.json");
    expect(html).toContain("NOT_MEASURED");
    expect(html).toContain("does <b>not</b> certify");
  });

  it("renders spec library linking every machine surface", () => {
    const html = renderSpecHtml({ publicBaseUrl: "https://baseguard.xyz" });
    expect(html).toContain('href="https://baseguard.xyz/spec"');
    for (const path of [
      "/.well-known/agent.json",
      "/llms.txt",
      "/openapi.json",
      "/.well-known/x402",
      "/.well-known/mcp/server-card.json",
      "/.well-known/jwks.json",
      "/verify",
      "/report",
      "/partners",
    ]) {
      expect(html).toContain(path);
    }
    expect(html).toContain("$29");
    expect(html).toContain("$79");
    expect(html).toContain("x402-receipt-v1");
    expect(html).toContain("NOT_MEASURED");
    expect(html).toContain("59");
    expect(html).toContain("42");
  });
});
