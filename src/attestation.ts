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
  keyId: string;
  signedAt: string;
  payloadHash: string;
  signature: string;
  verifyUrl: string;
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
      const payloadHash =
        "0x" + createHash("sha256").update(JSON.stringify(payload ?? {})).digest("hex");
      const message = JSON.stringify({
        endpoint,
        payTo,
        signedAt,
        payloadHash,
      });
      const sigBuf = sign(null, Buffer.from(message, "utf8"), privateKey);
      return {
        algorithm: "Ed25519",
        keyId,
        signedAt,
        payloadHash,
        signature: sigBuf.toString("base64url"),
        verifyUrl,
      };
    },
  };
}
