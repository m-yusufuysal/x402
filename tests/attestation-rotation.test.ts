import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertSigningKeySeparateFromPayTo,
  canonicalJson,
  canonicalizeJson,
  createAttestationSigner,
  verifySignedReceipt,
} from "../src/attestation.js";

const SEED_A = "baseguard-rotation-seed-alpha-0001-a9f8c7d6e5b4";
const SEED_B = "baseguard-rotation-seed-bravo-0002-1234567890ab";
const SEED_C = "baseguard-rotation-seed-charlie-0003-fedcba987654";
const SAMPLE_PAY_TO = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

describe("Madde 10 — Signed Offers & Receipts, RFC 8785 JCS, Key Separation & Key Rotation Drill", () => {
  const originalPrevSeedsEnv = process.env.BASEGUARD_ATTESTATION_PREVIOUS_SEEDS;
  const originalPayToEnv = process.env.X402_PAY_TO;

  afterEach(() => {
    if (originalPrevSeedsEnv === undefined) {
      delete process.env.BASEGUARD_ATTESTATION_PREVIOUS_SEEDS;
    } else {
      process.env.BASEGUARD_ATTESTATION_PREVIOUS_SEEDS = originalPrevSeedsEnv;
    }
    if (originalPayToEnv === undefined) {
      delete process.env.X402_PAY_TO;
    } else {
      process.env.X402_PAY_TO = originalPayToEnv;
    }
  });

  describe("RFC 8785 JCS canonicalization test vectors", () => {
    it("sorts top-level and nested object keys deterministically regardless of insertion order", () => {
      const a = { z: 1, a: { c: true, b: [3, 2, 1], a: "ok" }, m: null };
      const b = { m: null, a: { a: "ok", b: [3, 2, 1], c: true }, z: 1 };
      const expected = '{"a":{"a":"ok","b":[3,2,1],"c":true},"m":null,"z":1}';

      expect(canonicalJson(a)).toBe(expected);
      expect(canonicalJson(b)).toBe(expected);
      expect(canonicalizeJson(a)).toBe(canonicalJson(b));
    });

    it("normalizes numbers per RFC 8785 §3.2.2.3 (-0 -> 0, ES6 serialization)", () => {
      expect(canonicalJson({ negZero: -0, int: 42, float: 1.5, big: 1e21, small: 1e-7 })).toBe(
        '{"big":1e+21,"float":1.5,"int":42,"negZero":0,"small":1e-7}',
      );
      expect(canonicalJson({ a: Number.NaN, b: Number.POSITIVE_INFINITY })).toBe(
        '{"a":null,"b":null}',
      );
    });

    it("sorts Unicode keys by UTF-16 code units (RFC 8785 §3.2.3) and preserves Unicode strings", () => {
      // RFC 8785 §3.2.3 ordering:
      // "\r" (0x000D) < "1" (0x0031) < "\u0080" (0x0080) < "\u20ac" (0x20AC)
      // < "\ud83d\ude00" (surrogate 0xD83D...) < "\ufb33" (0xFB33)
      const unicodeObj: Record<string, string> = {
        "\ufb33": "hebrew",
        "\ud83d\ude00": "emoji",
        "\u20ac": "euro",
        "\u0080": "control",
        "1": "one",
        "\r": "cr",
      };
      expect(canonicalJson(unicodeObj)).toBe(
        '{"\\r":"cr","1":"one","\u0080":"control","\u20ac":"euro","\ud83d\ude00":"emoji","\ufb33":"hebrew"}',
      );

      expect(canonicalJson({ city: "İstanbul", symbol: "Ξ", rocket: "🚀" })).toBe(
        '{"city":"İstanbul","rocket":"🚀","symbol":"Ξ"}',
      );
    });

    it("omits undefined object properties and serializes undefined array items as null", () => {
      expect(canonicalJson({ b: undefined, a: 1, c: [1, undefined, 3] })).toBe(
        '{"a":1,"c":[1,null,3]}',
      );
    });
  });

  describe("Standard Signed Receipts (x402-receipt-v1)", () => {
    it("emits all required claims with valid payloadHash and Ed25519 signature", () => {
      const signer = createAttestationSigner(SEED_A);
      const payload = {
        endpoint: "/api/v1/quick-verdict",
        amountUsdc: "0.005",
        chain: "eip155:8453",
        verdict: { safe: true, score: 12 },
      };

      const receipt = signer.signReceipt(payload, {
        ttlSeconds: 3600,
        issuer: "https://baseguard.xyz",
        subject: "0x1111111111111111111111111111111111111111",
      });

      expect(receipt.receiptVersion).toBe("x402-receipt-v1");
      expect(receipt.alg).toBe("EdDSA");
      expect(receipt.kid).toBe(signer.keyId);
      expect(receipt.kid).toMatch(/^baseguard-ed25519-[0-9a-f]{12}$/);
      expect(receipt.iss).toBe("https://baseguard.xyz");
      expect(receipt.sub).toBe("0x1111111111111111111111111111111111111111");
      expect(typeof receipt.iat).toBe("number");
      expect(receipt.exp).toBe(receipt.iat + 3600);
      expect(receipt.jti).toMatch(/^rcpt_[0-9a-f]{32}$/);
      expect(receipt.canonicalization).toBe("RFC8785-JCS");
      expect(receipt.signingKeySeparateFromPayTo).toBe(true);

      const expectedHash = createHash("sha256")
        .update(canonicalJson(payload), "utf8")
        .digest("hex");
      expect(receipt.payloadHash).toBe(expectedHash);
      expect(receipt.signature.length).toBeGreaterThan(40);

      // Unique jti across receipts
      const receipt2 = signer.signReceipt(payload);
      expect(receipt2.jti).not.toBe(receipt.jti);
      expect(receipt2.exp - receipt2.iat).toBe(86_400 * 365);

      const verification = verifySignedReceipt(receipt, signer.getJwks());
      expect(verification).toEqual({
        valid: true,
        kid: signer.keyId,
        keyStatus: "active",
        payloadHashValid: true,
        signatureValid: true,
        expired: false,
      });
    });

    it("rejects expired receipts by default and supports checkExpiry: false for historical audits", () => {
      const signer = createAttestationSigner(SEED_A);
      const pastIat = Math.floor(Date.now() / 1000) - 7200;
      const expiredReceipt = signer.signReceipt(
        { orderId: "ord_123" },
        { nowSeconds: pastIat, ttlSeconds: 60 },
      );

      const defaultCheck = verifySignedReceipt(expiredReceipt, signer.getJwks());
      expect(defaultCheck.valid).toBe(false);
      expect(defaultCheck.expired).toBe(true);
      expect(defaultCheck.signatureValid).toBe(true);
      expect(defaultCheck.payloadHashValid).toBe(true);

      const auditCheck = verifySignedReceipt(expiredReceipt, signer.getJwks(), {
        checkExpiry: false,
      });
      expect(auditCheck.valid).toBe(true);
      expect(auditCheck.expired).toBe(true);
    });
  });

  describe("Strict Key Separation from EVM payTo", () => {
    it("throws if an EVM payTo address is used as the Ed25519 attestation seed", () => {
      expect(() => createAttestationSigner(SAMPLE_PAY_TO)).toThrow(/Key separation violation/i);
      expect(() => createAttestationSigner(SEED_A, [SAMPLE_PAY_TO])).toThrow(
        /Key separation violation/i,
      );
      expect(() =>
        assertSigningKeySeparateFromPayTo(SAMPLE_PAY_TO.toLowerCase(), SAMPLE_PAY_TO),
      ).toThrow(/Key separation violation/i);
    });

    it("throws if seed matches configured X402_PAY_TO env var", () => {
      process.env.X402_PAY_TO = "custom-payto-identifier-00001";
      expect(() => createAttestationSigner("custom-payto-identifier-00001")).toThrow(
        /Key separation violation/i,
      );
    });

    it("marks signingKeySeparateFromPayTo: true on signer, JWKS, attestations, and receipts", () => {
      const signer = createAttestationSigner("https://baseguard.xyz", SEED_A, [SEED_B]);
      expect(signer.signingKeySeparateFromPayTo).toBe(true);
      expect(signer.publicJwk.signingKeySeparateFromPayTo).toBe(true);
      for (const key of signer.getJwks().keys) {
        expect(key.signingKeySeparateFromPayTo).toBe(true);
      }
      const att = signer.signPayload("/api/v1/quick-verdict", SAMPLE_PAY_TO, { ok: true });
      expect(att.signingKeySeparateFromPayTo).toBe(true);
    });
  });

  describe("Key Rotation Drill (Multi-Key JWKS)", () => {
    it("rotates from Key A to Key B, verifies BOTH R1 (retired Key A) and R2 (active Key B), and rejects tampered R1", () => {
      // 1. Sign receipt R1 with Key A (seedA)
      const signerA = createAttestationSigner(SEED_A);
      const r1Payload = {
        offerId: "offer_base_001",
        endpoint: "/api/v1/signed-compliance-certificate",
        priceAtomicUsdc: 50_000,
        riskScore: 8,
        verdict: "SAFE",
      };
      const r1 = signerA.signReceipt(r1Payload);

      // 2. Rotate signer to active Key B (seedB) with previousSeeds: [seedA]
      const rotatedSigner = createAttestationSigner(SEED_B, [SEED_A]);
      const rotatedJwks = rotatedSigner.getJwks();

      expect(rotatedJwks.keys).toHaveLength(2);
      const [activeJwk, retiredJwk] = rotatedJwks.keys;

      // Standard JWK fields preserved on both active & retired keys
      expect(activeJwk).toMatchObject({
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        use: "sig",
        kid: rotatedSigner.keyId,
        status: "active",
        verifyOnly: false,
        signingKeySeparateFromPayTo: true,
      });
      expect(typeof activeJwk.x).toBe("string");

      expect(retiredJwk).toMatchObject({
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        use: "sig",
        kid: signerA.keyId,
        status: "retired",
        verifyOnly: true,
        signingKeySeparateFromPayTo: true,
      });
      expect(typeof retiredJwk.x).toBe("string");

      // 3. Sign receipt R2 with Key B (assert R2.kid !== R1.kid)
      const r2 = rotatedSigner.signReceipt({
        offerId: "offer_base_002",
        endpoint: "/api/v1/signed-price-attestation",
        priceAtomicUsdc: 50_000,
        symbol: "ETH",
        priceUsd: 3450.12,
      });
      expect(r2.kid).toBe(rotatedSigner.keyId);
      expect(r2.kid).not.toBe(r1.kid);

      // 4. Verify BOTH R1 (retired Key A) and R2 (active Key B) against rotatedSigner.getJwks()
      const verifyR1 = verifySignedReceipt(r1, rotatedJwks);
      expect(verifyR1.valid).toBe(true);
      expect(verifyR1.kid).toBe(r1.kid);
      expect(verifyR1.keyStatus).toBe("retired");
      expect(verifyR1.payloadHashValid).toBe(true);
      expect(verifyR1.signatureValid).toBe(true);

      const verifyR2 = verifySignedReceipt(r2, rotatedJwks);
      expect(verifyR2.valid).toBe(true);
      expect(verifyR2.kid).toBe(r2.kid);
      expect(verifyR2.keyStatus).toBe("active");
      expect(verifyR2.payloadHashValid).toBe(true);
      expect(verifyR2.signatureValid).toBe(true);

      // 5. Tamper 1 character in R1's payload -> verifySignedReceipt returns valid: false
      const tamperedR1 = {
        ...r1,
        payload: {
          ...r1.payload,
          verdict: "SAFF", // 1 character flipped ("SAFE" -> "SAFF")
        },
      };
      const verifyTampered = verifySignedReceipt(tamperedR1, rotatedJwks);
      expect(verifyTampered.valid).toBe(false);
      expect(verifyTampered.payloadHashValid).toBe(false);

      // 5b. Even if attacker also rewrites payloadHash, Ed25519 signature verification fails
      const tamperedHashR1 = {
        ...tamperedR1,
        payloadHash: createHash("sha256")
          .update(canonicalJson(tamperedR1.payload), "utf8")
          .digest("hex"),
      };
      const verifyTamperedHash = verifySignedReceipt(tamperedHashR1, rotatedJwks);
      expect(verifyTamperedHash.valid).toBe(false);
      expect(verifyTamperedHash.payloadHashValid).toBe(true);
      expect(verifyTamperedHash.signatureValid).toBe(false);

      // 5c. Tampering a signed claim (exp) also fails signature verification
      const tamperedClaimR2 = { ...r2, exp: r2.exp + 1 };
      const verifyTamperedClaim = verifySignedReceipt(tamperedClaimR2, rotatedJwks);
      expect(verifyTamperedClaim.valid).toBe(false);
      expect(verifyTamperedClaim.signatureValid).toBe(false);
    });

    it("loads comma-separated BASEGUARD_ATTESTATION_PREVIOUS_SEEDS when previousSeeds is not passed explicitly", () => {
      const signerA = createAttestationSigner("https://baseguard.xyz", SEED_A);
      const signerB = createAttestationSigner("https://baseguard.xyz", SEED_B);
      const rA = signerA.signReceipt({ step: "A" });
      const rB = signerB.signReceipt({ step: "B" });

      process.env.BASEGUARD_ATTESTATION_PREVIOUS_SEEDS = `${SEED_B}, ${SEED_A}`;
      const signerC = createAttestationSigner("https://baseguard.xyz", SEED_C);
      const jwksC = signerC.getJwks();

      expect(jwksC.keys).toHaveLength(3);
      expect(jwksC.keys[0].kid).toBe(signerC.keyId);
      expect(jwksC.keys[0].status).toBe("active");
      expect(jwksC.keys[1].kid).toBe(signerB.keyId);
      expect(jwksC.keys[1].status).toBe("retired");
      expect(jwksC.keys[2].kid).toBe(signerA.keyId);
      expect(jwksC.keys[2].status).toBe("retired");

      expect(verifySignedReceipt(rA, jwksC).valid).toBe(true);
      expect(verifySignedReceipt(rB, jwksC).valid).toBe(true);

      // Passing explicit empty array overrides env var
      const signerCNoPrev = createAttestationSigner(SEED_C, []);
      expect(signerCNoPrev.getJwks().keys).toHaveLength(1);
      expect(verifySignedReceipt(rA, signerCNoPrev.getJwks()).valid).toBe(false);
    });
  });
});
