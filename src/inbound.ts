import { timingSafeEqual } from "node:crypto";

/**
 * Consent-based inbound lite check parsing.
 *
 * A caller who explicitly asks (direct POST, or a mention/webhook payload the
 * caller forwards) gets the free lite verdict back in the HTTP response.
 * BaseGuard never initiates outbound messages from this path: no posts, no
 * DMs, no dust/memo transfers. If the caller wants to publish `replyText`,
 * that is the caller's own consented action.
 *
 * Signature verification is a DRAFT: when INBOUND_WEBHOOK_SECRET is set, the
 * caller must send it as `x-baseguard-inbound-secret`. Farcaster signer /
 * hub verification is intentionally NOT implemented here; it needs the
 * account owner's signer approval first.
 */

export interface InboundCheckRequest {
  address: string | null;
  chain: unknown;
  source: string;
  consent: boolean | null;
  ambiguousAddresses: string[];
}

const EVM_ADDRESS_RE = /0x[0-9a-fA-F]{40}/g;

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function firstString(...values: unknown[]): string | null {
  for (const value of values) {
    if (typeof value === "string" && value.trim().length > 0) return value.trim();
  }
  return null;
}

export function parseInboundCheckRequest(body: unknown): InboundCheckRequest {
  const root = asRecord(body) ?? {};
  const cast = asRecord(root.cast) ?? asRecord(root.data) ?? asRecord(root.event) ?? {};
  const text = firstString(root.text, cast.text, root.mentionText);
  const explicit = firstString(root.address, root.token, root.tokenAddress, cast.address);

  const found = text ? [...new Set((text.match(EVM_ADDRESS_RE) ?? []).map((a) => a.toLowerCase()))] : [];
  const ambiguousAddresses = !explicit && found.length > 1 ? found : [];
  const address = explicit ?? (found.length === 1 ? found[0] : null);

  const source =
    firstString(root.source, root.ref, cast.source) ?? (root.cast ? "farcaster" : "direct");
  const consent =
    typeof root.consent === "boolean" ? root.consent : typeof cast.consent === "boolean" ? cast.consent : null;

  return { address, chain: root.chain ?? cast.chain, source, consent, ambiguousAddresses };
}

export type InboundSignatureStatus = "not_configured_draft" | "verified_draft" | "rejected";

export function verifyInboundSecret(
  provided: string | undefined,
  expected: string | undefined
): InboundSignatureStatus {
  const secret = expected?.trim();
  if (!secret) return "not_configured_draft";
  if (!provided) return "rejected";
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(secret, "utf8");
  return a.length === b.length && timingSafeEqual(a, b) ? "verified_draft" : "rejected";
}

function clean(value: unknown, max: number): string {
  return typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max) : "";
}

export function buildInboundReplyText(input: {
  symbol: unknown;
  address: string;
  chain: string;
  riskScore: number;
  verdict: string;
  topReason: unknown;
  reportUrl: string;
}): string {
  const label = clean(input.symbol, 32) || input.address;
  const reason = clean(input.topReason, 80);
  const head = `BaseGuard lite (${input.chain}): ${label} risk ${input.riskScore}/100 - ${input.verdict}.`;
  const tail = `Scores uncalibrated; evidence: ${input.reportUrl}`;
  const text = reason ? `${head} ${reason} ${tail}` : `${head} ${tail}`;
  return text.slice(0, 280);
}
