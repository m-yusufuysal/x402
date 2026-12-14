import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from "node:crypto";

export interface Ed25519Attestation {
  algorithm: "Ed25519";
  canonicalization: "RFC8785-JCS";
  keyId: string;
  signedAt: string;
  payloadHash: string;
  signature: string;
  verifyUrl: string;
}

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS).
 * Recursively sorts object keys by UTF-16 code units, omits undefined object properties,
 * normalizes -0 to 0, and formats numbers using ES6 Number serialization (RFC 8785 §3.2.2.3).
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "bigint") {
    return JSON.stringify(value.toString());
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item === undefined ? null : item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const asObj = value as { toJSON?: () => unknown } & Record<string, unknown>;
    if (typeof asObj.toJSON === "function") {
      return canonicalizeJson(asObj.toJSON());
    }
    const keys = Object.keys(asObj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs: string[] = [];
    for (const k of keys) {
      const v = asObj[k];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") {
        continue;
      }
      pairs.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
    }
    return "{" + pairs.join(",") + "}";
  }
  return "null";
}

function stripNonCanonicalEnvelopeFields(payload: unknown): unknown {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return payload ?? {};
  }
  const obj = payload as Record<string, unknown>;
  if (!("_agentRetention" in obj) && !("ed25519Attestation" in obj)) {
    return obj;
  }
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === "_agentRetention" || k === "ed25519Attestation") continue;
    cleaned[k] = v;
  }
  return cleaned;
}

export interface AttestationSigner {
  keyId: string;
  publicJwk: Record<string, unknown>;
  signPayload: (endpoint: string, payTo: string, payload: unknown) => Ed25519Attestation;
}

export function createAttestationSigner(publicBaseUrl: string, seedMaterial?: string): AttestationSigner {
  let privateKey: KeyObject;
  let publicKey: KeyObject;

  if (seedMaterial && seedMaterial.trim().length >= 16) {
    const seed = createHash("sha256").update(seedMaterial.trim()).digest();
    // RFC 8410 PKCS8 DER wrapper for 32-byte raw Ed25519 private key
    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
    privateKey = createPrivateKey({
      key: Buffer.concat([pkcs8Prefix, seed]),
      format: "der",
      type: "pkcs8",
    });
    publicKey = createPublicKey(privateKey);
  } else {
    const pair = generateKeyPairSync("ed25519");
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
  }

  const rawJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const keyId =
    "baseguard-ed25519-" +
    createHash("sha256")
      .update(String(rawJwk.x ?? ""))
      .digest("hex")
      .slice(0, 12);

  const publicJwk: Record<string, unknown> = {
    ...rawJwk,
    kid: keyId,
    use: "sig",
    alg: "EdDSA",
  };

  const verifyUrl = `${publicBaseUrl}/.well-known/jwks.json`;

  return {
    keyId,
    publicJwk,
    signPayload(endpoint: string, payTo: string, payload: unknown): Ed25519Attestation {
      const signedAt = new Date().toISOString();
      const canonicalPayload = canonicalizeJson(stripNonCanonicalEnvelopeFields(payload));
      const payloadHash =
        "0x" + createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
      const message = canonicalizeJson({
        endpoint,
        payTo,
        signedAt,
        payloadHash,
      });
      const sigBuf = sign(null, Buffer.from(message, "utf8"), privateKey);
      return {
        algorithm: "Ed25519",
        canonicalization: "RFC8785-JCS",
        keyId,
        signedAt,
        payloadHash,
        signature: sigBuf.toString("base64url"),
        verifyUrl,
      };
    },
  };
}
