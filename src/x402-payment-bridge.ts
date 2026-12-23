// x402 v2 PAYMENT-SIGNATURE -> v1 X-PAYMENT bridge + redacted payment diagnostics.
//
// The primary Coinbase CDP path is served by x402-express v1, which only reads
// the v1 X-PAYMENT header. v2 clients send PAYMENT-SIGNATURE, so this bridge
// rewrites a Base v2 payload into the v1 envelope the middleware understands.
//
// Nothing in this module logs, returns or stores signatures, nonces, keys or
// raw header bytes. Diagnostics only expose structural facts (versions, shapes,
// lengths, public network/asset/scheme identifiers).

export type BridgeOutcome =
  | "bridged_v2"
  | "bridged_v1_passthrough"
  | "already_v1_envelope"
  | "not_bridged";

export interface BridgeResult {
  outcome: BridgeOutcome;
  /** base64 v1 X-PAYMENT value to set, or null when nothing should change. */
  xPayment: string | null;
  reason: string | null;
  headerVersion: "v1" | "v2" | "unknown";
  network: string | null;
  scheme: string | null;
  asset: string | null;
}

const CAIP_TO_V1: Record<string, string> = {
  "eip155:8453": "base",
  base: "base",
  "eip155:84532": "base-sepolia",
  "base-sepolia": "base-sepolia",
};

/** Decode standard base64 or base64url (with or without padding), ignoring whitespace. */
export function decodeBase64Flexible(raw: string): string | null {
  const cleaned = String(raw ?? "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!cleaned || !/^[A-Za-z0-9+/]+=*$/.test(cleaned)) return null;
  try {
    const buf = Buffer.from(cleaned, "base64");
    if (buf.length === 0) return null;
    return buf.toString("utf8");
  } catch {
    return null;
  }
}

function parseHeaderObject(raw: string | undefined | null): Record<string, unknown> | null {
  if (!raw || !raw.trim()) return null;
  const text = decodeBase64Flexible(raw);
  if (text === null) return null;
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function versionOf(obj: Record<string, unknown> | null): number | null {
  if (!obj) return null;
  const v = obj.x402Version;
  if (typeof v === "number") return v;
  if (typeof v === "string" && /^\d+$/.test(v.trim())) return Number(v.trim());
  return null;
}

function str(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

/** Normalize EIP-3009 numeric fields to decimal strings (v1 schema requires strings). */
function normalizeExactEvmPayload(payload: unknown): unknown {
  if (!isRecord(payload) || !isRecord(payload.authorization)) return payload;
  const auth = { ...payload.authorization };
  for (const key of ["value", "validAfter", "validBefore"]) {
    const v = auth[key];
    if (typeof v === "number" && Number.isFinite(v)) auth[key] = String(v);
    else if (typeof v === "bigint") auth[key] = v.toString();
  }
  return { ...payload, authorization: auth };
}

function mapNetworkToV1(network: string | null, fallback: string): string {
  if (!network) return fallback;
  // Unknown networks keep the previous behaviour: fall back to the configured Base network.
  return CAIP_TO_V1[network] ?? CAIP_TO_V1[network.toLowerCase()] ?? fallback;
}

/**
 * Translate a PAYMENT-SIGNATURE header into a v1 X-PAYMENT value.
 * defaultNetwork is the v1 network name used when the v2 payload omits it.
 */
export function bridgePaymentSignatureToV1(
  paymentSignature: string,
  defaultNetwork: string
): BridgeResult {
  const base: Omit<BridgeResult, "outcome" | "xPayment" | "reason"> = {
    headerVersion: "unknown",
    network: null,
    scheme: null,
    asset: null,
  };
  const decoded = parseHeaderObject(paymentSignature);
  if (!decoded) {
    return { ...base, outcome: "not_bridged", xPayment: null, reason: "MALFORMED_PAYMENT_SIGNATURE" };
  }
  const version = versionOf(decoded);
  const accepted = isRecord(decoded.accepted) ? decoded.accepted : null;
  const network = str(accepted?.network) ?? str(decoded.network);
  const scheme = str(accepted?.scheme) ?? str(decoded.scheme);
  const asset = str(accepted?.asset) ?? str(decoded.asset);
  const info = {
    headerVersion: (version === 2 ? "v2" : version === 1 ? "v1" : accepted ? "v2" : "unknown") as
      | "v1"
      | "v2"
      | "unknown",
    network,
    scheme,
    asset,
  };

  // v1 envelope delivered in the v2 header name: pass through unchanged.
  if (version === 1 && decoded.payload && str(decoded.network) && str(decoded.scheme)) {
    return {
      ...info,
      outcome: "bridged_v1_passthrough",
      xPayment: Buffer.from(JSON.stringify(decoded)).toString("base64"),
      reason: null,
    };
  }

  const looksV2 = version === 2 || (version === null && Boolean(accepted));
  if (!looksV2 || decoded.payload === undefined || decoded.payload === null) {
    return { ...info, outcome: "not_bridged", xPayment: null, reason: "MALFORMED_PAYMENT_SIGNATURE" };
  }

  const v1Payload = {
    x402Version: 1,
    scheme: scheme ?? "exact",
    network: mapNetworkToV1(network, defaultNetwork),
    payload: normalizeExactEvmPayload(decoded.payload),
  };
  return {
    ...info,
    outcome: "bridged_v2",
    xPayment: Buffer.from(JSON.stringify(v1Payload)).toString("base64"),
    reason: null,
  };
}

/**
 * If an X-PAYMENT header actually carries a v2 envelope (some clients reuse the
 * v1 header name), translate it. Returns null when X-PAYMENT is already v1 or
 * cannot be decoded (the middleware then rejects it exactly as before).
 */
export function bridgeXPaymentIfV2(xPayment: string, defaultNetwork: string): BridgeResult | null {
  const decoded = parseHeaderObject(xPayment);
  if (!decoded) return null;
  const version = versionOf(decoded);
  const isV2 = version === 2 || (version !== 1 && isRecord(decoded.accepted));
  if (!isV2) return null;
  const result = bridgePaymentSignatureToV1(xPayment, defaultNetwork);
  return result.xPayment ? result : null;
}

export interface PaymentDiagnostics {
  event: "x402_payment_verification_failed";
  route: string;
  method: string;
  status: number;
  headerVersion: "v1" | "v2" | "v1+v2" | "none";
  bridgeOutcome: string | null;
  network: string | null;
  asset: string | null;
  scheme: string | null;
  payloadShape: string;
  signatureFormat: string | null;
  reason: string | null;
  error: string | null;
}

function describePayload(obj: Record<string, unknown> | null): { shape: string; sig: string | null } {
  if (!obj) return { shape: "undecodable", sig: null };
  const p = obj.payload;
  if (!isRecord(p)) return { shape: p === undefined ? "missing_payload" : "non_object_payload", sig: null };
  const keys = Object.keys(p).sort().slice(0, 8).join(",");
  let sig: string | null = null;
  if (typeof p.signature === "string") {
    const s = p.signature;
    sig = /^0x[0-9a-fA-F]{130}$/.test(s)
      ? "ecdsa65"
      : /^0x[0-9a-fA-F]+$/.test(s)
        ? "hex_len_" + (s.length - 2)
        : "non_hex";
  } else if (typeof p.transaction === "string") {
    sig = "svm_transaction";
  }
  return { shape: keys || "empty_payload", sig };
}

/** Build a redacted diagnostic record for a failed payment verification. */
export function buildPaymentDiagnostics(input: {
  route: string;
  method: string;
  status: number;
  paymentSignature?: string;
  xPayment?: string;
  bridgeOutcome?: string | null;
  bridgeReason?: string | null;
  responseError?: string | null;
  forensicReason?: string | null;
}): PaymentDiagnostics {
  const v2 = parseHeaderObject(input.paymentSignature);
  const v1 = parseHeaderObject(input.xPayment);
  const hasV2 = Boolean(input.paymentSignature && input.paymentSignature.trim());
  const hasV1 = Boolean(input.xPayment && input.xPayment.trim());
  const headerVersion: PaymentDiagnostics["headerVersion"] =
    hasV2 && hasV1 ? "v1+v2" : hasV2 ? "v2" : hasV1 ? "v1" : "none";
  const source = v2 ?? v1;
  const accepted = source && isRecord(source.accepted) ? source.accepted : null;
  const described = describePayload(v2 ?? v1 ?? (hasV2 || hasV1 ? null : null));
  const clip = (v: string | null | undefined) =>
    typeof v === "string" && v ? v.replace(/0x[0-9a-fA-F]{66,}/g, "[redacted-hex]").slice(0, 200) : null;
  return {
    event: "x402_payment_verification_failed",
    route: input.route,
    method: input.method,
    status: input.status,
    headerVersion,
    bridgeOutcome: input.bridgeOutcome ?? null,
    network: str(accepted?.network) ?? str(source?.network),
    asset: str(accepted?.asset) ?? str(source?.asset),
    scheme: str(accepted?.scheme) ?? str(source?.scheme),
    payloadShape: hasV2 || hasV1 ? described.shape : "no_payment_header",
    signatureFormat: described.sig,
    reason: clip(input.forensicReason) ?? clip(input.bridgeReason),
    error: clip(input.responseError),
  };
}
