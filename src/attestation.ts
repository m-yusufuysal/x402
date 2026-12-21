import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject,
} from "node:crypto";

const DEFAULT_PUBLIC_BASE_URL = "https://baseguard.xyz";
const DEFAULT_RECEIPT_TTL_SECONDS = 86_400 * 365;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
// RFC 8410 PKCS8 DER wrapper for 32-byte raw Ed25519 private key
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface Ed25519Attestation {
  algorithm: "Ed25519";
  canonicalization: "RFC8785-JCS";
  keyId: string;
  signedAt: string;
  payloadHash: string;
  signature: string;
  verifyUrl: string;
  signingKeySeparateFromPayTo: true;
}

export interface AttestationJwk extends Record<string, unknown> {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  use: "sig";
  alg: "EdDSA";
  status: "active" | "retired";
  verifyOnly: boolean;
  signingKeySeparateFromPayTo: true;
}

export interface AttestationJwks {
  keys: AttestationJwk[];
}

export interface SignReceiptOptions {
  ttlSeconds?: number;
  issuer?: string;
  subject?: string;
  payTo?: string;
  nowSeconds?: number;
}

export interface SignedReceipt<T = unknown> {
  receiptVersion: "x402-receipt-v1";
  alg: "EdDSA";
  kid: string;
  iss: string;
  sub?: string;
  iat: number;
  exp: number;
  jti: string;
  canonicalization: "RFC8785-JCS";
  signingKeySeparateFromPayTo: true;
  payloadHash: string;
  payload: T;
  signature: string;
}

export interface VerifyReceiptOptions {
  nowSeconds?: number;
  checkExpiry?: boolean;
}

export interface ReceiptVerificationResult {
  valid: boolean;
  kid?: string;
  keyStatus?: "active" | "retired";
  payloadHashValid: boolean;
  signatureValid: boolean;
  expired: boolean;
  reason?: string;
}

export interface AttestationSignerOptions {
  payTo?: string;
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

/** Alias for `canonicalizeJson` (RFC 8785 JCS). */
export const canonicalJson = canonicalizeJson;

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

/**
 * Enforces strict cryptographic key separation between the Ed25519 attestation/receipt
 * signing seed and any EVM `payTo` settlement address.
 */
export function assertSigningKeySeparateFromPayTo(
  seedMaterial: string | undefined,
  payTo?: string,
): void {
  if (!seedMaterial) return;
  const trimmedSeed = seedMaterial.trim();
  if (!trimmedSeed) return;

  if (EVM_ADDRESS_RE.test(trimmedSeed)) {
    throw new Error(
      "Key separation violation: Ed25519 attestation seed must not be an EVM payTo address",
    );
  }

  const normalizedPayTo = (payTo ?? process.env.X402_PAY_TO ?? "").trim().toLowerCase();
  if (normalizedPayTo && trimmedSeed.toLowerCase() === normalizedPayTo) {
    throw new Error(
      "Key separation violation: Ed25519 attestation seed must be distinct from payTo address",
    );
  }
}

interface DerivedKeyMaterial {
  privateKey: KeyObject;
  publicKey: KeyObject;
  keyId: string;
  jwk: AttestationJwk;
}

function buildJwkFromPublicKey(
  publicKey: KeyObject,
  status: "active" | "retired",
): { keyId: string; jwk: AttestationJwk } {
  const rawJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const x = String(rawJwk.x ?? "");
  const keyId =
    "baseguard-ed25519-" +
    createHash("sha256")
      .update(x)
      .digest("hex")
      .slice(0, 12);

  const jwk: AttestationJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x,
    kid: keyId,
    use: "sig",
    alg: "EdDSA",
    status,
    verifyOnly: status === "retired",
    signingKeySeparateFromPayTo: true,
  };

  return { keyId, jwk };
}

function deriveEd25519KeyPair(
  seedMaterial: string | undefined,
  status: "active" | "retired",
): DerivedKeyMaterial {
  let privateKey: KeyObject;
  let publicKey: KeyObject;

  if (seedMaterial && seedMaterial.trim().length >= 16) {
    const seed = createHash("sha256").update(seedMaterial.trim()).digest();
    privateKey = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
      format: "der",
      type: "pkcs8",
    });
    publicKey = createPublicKey(privateKey);
  } else {
    if (
      status === "active" &&
      process.env.NODE_ENV === "production" &&
      process.env.ALLOW_EPHEMERAL_ATTESTATION_KEY !== "true"
    ) {
      throw new Error(
        "[SECURITY] Refusing to generate an ephemeral Ed25519 attestation key in production. " +
          "Set BASEGUARD_ATTESTATION_SEED (>= 16 chars) or explicitly opt in with ALLOW_EPHEMERAL_ATTESTATION_KEY=true."
      );
    }
    const pair = generateKeyPairSync("ed25519");
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
  }

  const { keyId, jwk } = buildJwkFromPublicKey(publicKey, status);
  return { privateKey, publicKey, keyId, jwk };
}

function parsePreviousSeeds(previousSeeds?: string[]): string[] {
  const rawList =
    previousSeeds !== undefined
      ? previousSeeds
      : (process.env.BASEGUARD_ATTESTATION_PREVIOUS_SEEDS ?? "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);

  return rawList.map((s) => s.trim()).filter((s) => s.length >= 16);
}

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "") || DEFAULT_PUBLIC_BASE_URL;
}

function safeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export interface AttestationSigner {
  keyId: string;
  publicJwk: AttestationJwk;
  signingKeySeparateFromPayTo: true;
  getJwks: () => AttestationJwks;
  signPayload: (endpoint: string, payTo: string, payload: unknown) => Ed25519Attestation;
  signReceipt: <T = unknown>(payload: T, options?: SignReceiptOptions) => SignedReceipt<T>;
}

/**
 * Creates an Ed25519 attestation & receipt signer with multi-key JWKS rotation support.
 *
 * Supports both calling conventions:
 * - `createAttestationSigner(seedHex?, previousSeedsHex?)`
 * - `createAttestationSigner(publicBaseUrl, seedMaterial?, previousSeeds?, options?)`
 */
export function createAttestationSigner(): AttestationSigner;
export function createAttestationSigner(
  seedOrPublicBaseUrl: string | undefined,
  previousSeedsHex?: string[],
): AttestationSigner;
export function createAttestationSigner(
  publicBaseUrl: string,
  seedMaterial?: string,
  previousSeeds?: string[],
  options?: AttestationSignerOptions,
): AttestationSigner;
export function createAttestationSigner(
  firstArg?: string,
  secondArg?: string | string[],
  thirdArg?: string[],
  fourthArg?: AttestationSignerOptions,
): AttestationSigner {
  let publicBaseUrl = DEFAULT_PUBLIC_BASE_URL;
  let seedMaterial: string | undefined;
  let explicitPreviousSeeds: string[] | undefined;
  let signerOptions: AttestationSignerOptions | undefined;

  if (Array.isArray(secondArg)) {
    seedMaterial = firstArg;
    explicitPreviousSeeds = secondArg;
  } else if (typeof secondArg === "string") {
    publicBaseUrl = firstArg ? normalizeBaseUrl(firstArg) : DEFAULT_PUBLIC_BASE_URL;
    seedMaterial = secondArg;
    explicitPreviousSeeds = thirdArg;
    signerOptions = fourthArg;
  } else if (thirdArg !== undefined || fourthArg !== undefined) {
    publicBaseUrl = firstArg ? normalizeBaseUrl(firstArg) : DEFAULT_PUBLIC_BASE_URL;
    seedMaterial = undefined;
    explicitPreviousSeeds = thirdArg;
    signerOptions = fourthArg;
  } else if (firstArg !== undefined) {
    if (/^https?:\/\//i.test(firstArg.trim())) {
      publicBaseUrl = normalizeBaseUrl(firstArg);
      seedMaterial = undefined;
    } else {
      publicBaseUrl = DEFAULT_PUBLIC_BASE_URL;
      seedMaterial = firstArg;
    }
  }

  assertSigningKeySeparateFromPayTo(seedMaterial, signerOptions?.payTo);

  const active = deriveEd25519KeyPair(seedMaterial, "active");

  const retiredJwks: AttestationJwk[] = [];
  const seenKids = new Set<string>([active.keyId]);

  for (const prevSeed of parsePreviousSeeds(explicitPreviousSeeds)) {
    assertSigningKeySeparateFromPayTo(prevSeed, signerOptions?.payTo);
    const retired = deriveEd25519KeyPair(prevSeed, "retired");
    if (seenKids.has(retired.keyId)) continue;
    seenKids.add(retired.keyId);
    retiredJwks.push(retired.jwk);
  }

  const verifyUrl = `${publicBaseUrl}/.well-known/jwks.json`;

  return {
    keyId: active.keyId,
    publicJwk: active.jwk,
    signingKeySeparateFromPayTo: true,

    getJwks(): AttestationJwks {
      return {
        keys: [{ ...active.jwk }, ...retiredJwks.map((k) => ({ ...k }))],
      };
    },

    signPayload(endpoint: string, payTo: string, payload: unknown): Ed25519Attestation {
      assertSigningKeySeparateFromPayTo(seedMaterial, payTo);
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
      const sigBuf = sign(null, Buffer.from(message, "utf8"), active.privateKey);
      return {
        algorithm: "Ed25519",
        canonicalization: "RFC8785-JCS",
        keyId: active.keyId,
        signedAt,
        payloadHash,
        signature: sigBuf.toString("base64url"),
        verifyUrl,
        signingKeySeparateFromPayTo: true,
      };
    },

    signReceipt<T = unknown>(payload: T, options?: SignReceiptOptions): SignedReceipt<T> {
      if (options?.payTo) {
        assertSigningKeySeparateFromPayTo(seedMaterial, options.payTo);
      }

      const iat = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
      const ttlSeconds = options?.ttlSeconds ?? DEFAULT_RECEIPT_TTL_SECONDS;
      const exp = iat + ttlSeconds;
      const iss = options?.issuer ?? publicBaseUrl;
      const jti = `rcpt_${randomBytes(16).toString("hex")}`;
      const payloadHash = createHash("sha256")
        .update(canonicalizeJson(payload), "utf8")
        .digest("hex");

      const signedEnvelope: Record<string, unknown> = {
        receiptVersion: "x402-receipt-v1",
        alg: "EdDSA",
        kid: active.keyId,
        iss,
        ...(options?.subject !== undefined ? { sub: options.subject } : {}),
        iat,
        exp,
        jti,
        canonicalization: "RFC8785-JCS",
        signingKeySeparateFromPayTo: true,
        payloadHash,
      };

      const sigBuf = sign(
        null,
        Buffer.from(canonicalizeJson(signedEnvelope), "utf8"),
        active.privateKey,
      );

      return {
        receiptVersion: "x402-receipt-v1",
        alg: "EdDSA",
        kid: active.keyId,
        iss,
        ...(options?.subject !== undefined ? { sub: options.subject } : {}),
        iat,
        exp,
        jti,
        canonicalization: "RFC8785-JCS",
        signingKeySeparateFromPayTo: true,
        payloadHash,
        payload,
        signature: sigBuf.toString("base64url"),
      };
    },
  };
}

/**
 * Verifies an Ed25519-signed receipt against a JWKS keyset (supporting both active
 * and retired/rotated keys), recomputing the RFC 8785 JCS `payloadHash` and verifying
 * the cryptographic signature via Node `crypto.verify`.
 */
export function verifySignedReceipt(
  receipt: SignedReceipt,
  jwks: { keys: ReadonlyArray<Record<string, unknown>> },
  options?: VerifyReceiptOptions,
): ReceiptVerificationResult {
  if (!receipt || typeof receipt !== "object") {
    return {
      valid: false,
      payloadHashValid: false,
      signatureValid: false,
      expired: false,
      reason: "Invalid receipt object",
    };
  }

  if (
    receipt.receiptVersion !== "x402-receipt-v1" ||
    receipt.alg !== "EdDSA" ||
    receipt.canonicalization !== "RFC8785-JCS" ||
    receipt.signingKeySeparateFromPayTo !== true ||
    typeof receipt.kid !== "string" ||
    typeof receipt.iss !== "string" ||
    typeof receipt.jti !== "string" ||
    typeof receipt.iat !== "number" ||
    typeof receipt.exp !== "number" ||
    typeof receipt.payloadHash !== "string" ||
    typeof receipt.signature !== "string"
  ) {
    return {
      valid: false,
      kid: typeof receipt.kid === "string" ? receipt.kid : undefined,
      payloadHashValid: false,
      signatureValid: false,
      expired: false,
      reason: "Malformed receipt claims",
    };
  }

  const matchedKey = jwks?.keys?.find(
    (k) =>
      k &&
      k.kid === receipt.kid &&
      k.kty === "OKP" &&
      k.crv === "Ed25519" &&
      typeof k.x === "string",
  );

  if (!matchedKey) {
    return {
      valid: false,
      kid: receipt.kid,
      payloadHashValid: false,
      signatureValid: false,
      expired: false,
      reason: `Signing key not found in JWKS for kid: ${receipt.kid}`,
    };
  }

  const keyStatus: "active" | "retired" =
    matchedKey.status === "retired" || matchedKey.verifyOnly === true ? "retired" : "active";

  const recomputedHash = createHash("sha256")
    .update(canonicalizeJson(receipt.payload), "utf8")
    .digest("hex");
  const payloadHashValid = safeHexEqual(recomputedHash, receipt.payloadHash);

  const signedEnvelope: Record<string, unknown> = {
    receiptVersion: receipt.receiptVersion,
    alg: receipt.alg,
    kid: receipt.kid,
    iss: receipt.iss,
    ...(receipt.sub !== undefined ? { sub: receipt.sub } : {}),
    iat: receipt.iat,
    exp: receipt.exp,
    jti: receipt.jti,
    canonicalization: receipt.canonicalization,
    signingKeySeparateFromPayTo: receipt.signingKeySeparateFromPayTo,
    payloadHash: receipt.payloadHash,
  };

  let signatureValid = false;
  try {
    const publicKey = createPublicKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: String(matchedKey.x),
      },
      format: "jwk",
    });
    const sigBuf = Buffer.from(receipt.signature, "base64url");
    signatureValid = verify(
      null,
      Buffer.from(canonicalizeJson(signedEnvelope), "utf8"),
      publicKey,
      sigBuf,
    );
  } catch {
    signatureValid = false;
  }

  const nowSeconds = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expired = receipt.exp <= nowSeconds;
  const checkExpiry = options?.checkExpiry ?? true;

  if (!payloadHashValid) {
    return {
      valid: false,
      kid: receipt.kid,
      keyStatus,
      payloadHashValid: false,
      signatureValid,
      expired,
      reason: "Payload hash mismatch",
    };
  }

  if (!signatureValid) {
    return {
      valid: false,
      kid: receipt.kid,
      keyStatus,
      payloadHashValid: true,
      signatureValid: false,
      expired,
      reason: "Ed25519 signature verification failed",
    };
  }

  if (checkExpiry && expired) {
    return {
      valid: false,
      kid: receipt.kid,
      keyStatus,
      payloadHashValid: true,
      signatureValid: true,
      expired: true,
      reason: "Receipt has expired",
    };
  }

  return {
    valid: true,
    kid: receipt.kid,
    keyStatus,
    payloadHashValid: true,
    signatureValid: true,
    expired,
  };
}

export interface Ed25519AttestationVerification {
  valid: boolean;
  kid?: string;
  keyStatus?: "active" | "retired";
  payloadHashValid: boolean;
  signatureValid: boolean;
  matchedEndpoint?: string;
  reason?: string;
}

/**
 * Verifies an `ed25519Attestation` envelope (signPayload format) against a
 * JWKS keyset. The signed message binds {endpoint, payTo, signedAt,
 * payloadHash}; endpoint/payTo are not stored in the envelope, so callers
 * pass the candidate pairs the payload could have been issued under.
 */
export function verifyEd25519Attestation(
  payload: unknown,
  attestation: Partial<Ed25519Attestation> | null | undefined,
  jwks: { keys: ReadonlyArray<Record<string, unknown>> },
  candidates: Array<{ endpoint: string; payTo: string }>
): Ed25519AttestationVerification {
  if (
    !attestation ||
    attestation.algorithm !== "Ed25519" ||
    attestation.canonicalization !== "RFC8785-JCS" ||
    typeof attestation.keyId !== "string" ||
    typeof attestation.signedAt !== "string" ||
    typeof attestation.payloadHash !== "string" ||
    typeof attestation.signature !== "string"
  ) {
    return { valid: false, payloadHashValid: false, signatureValid: false, reason: "Malformed ed25519Attestation envelope" };
  }
  const matchedKey = jwks?.keys?.find(
    (k) => k && k.kid === attestation.keyId && k.kty === "OKP" && k.crv === "Ed25519" && typeof k.x === "string"
  );
  if (!matchedKey) {
    return {
      valid: false, kid: attestation.keyId, payloadHashValid: false, signatureValid: false,
      reason: `Signing key not found in JWKS for kid: ${attestation.keyId}`,
    };
  }
  const keyStatus: "active" | "retired" =
    matchedKey.status === "retired" || matchedKey.verifyOnly === true ? "retired" : "active";
  const recomputed =
    "0x" + createHash("sha256").update(canonicalizeJson(stripNonCanonicalEnvelopeFields(payload)), "utf8").digest("hex");
  const payloadHashValid = safeHexEqual(recomputed, attestation.payloadHash);
  if (!payloadHashValid) {
    return { valid: false, kid: attestation.keyId, keyStatus, payloadHashValid: false, signatureValid: false, reason: "Payload hash mismatch (payload was modified after signing)" };
  }
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: String(matchedKey.x) }, format: "jwk" });
  } catch {
    return { valid: false, kid: attestation.keyId, keyStatus, payloadHashValid: true, signatureValid: false, reason: "Invalid JWKS public key" };
  }
  const sigBuf = Buffer.from(attestation.signature, "base64url");
  for (const candidate of candidates) {
    const message = canonicalizeJson({
      endpoint: candidate.endpoint,
      payTo: candidate.payTo,
      signedAt: attestation.signedAt,
      payloadHash: attestation.payloadHash,
    });
    let ok = false;
    try {
      ok = verify(null, Buffer.from(message, "utf8"), publicKey, sigBuf);
    } catch {
      ok = false;
    }
    if (ok) {
      return {
        valid: true, kid: attestation.keyId, keyStatus,
        payloadHashValid: true, signatureValid: true, matchedEndpoint: candidate.endpoint,
      };
    }
  }
  return {
    valid: false, kid: attestation.keyId, keyStatus, payloadHashValid: true, signatureValid: false,
    reason: "Ed25519 signature verification failed for all candidate endpoints",
  };
}
