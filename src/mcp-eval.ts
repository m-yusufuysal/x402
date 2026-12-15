import crypto from "node:crypto";
import { z } from "zod";
import {
  createAttestationSigner,
  type AttestationSigner,
  type Ed25519Attestation,
} from "./attestation.js";
import {
  assertSafePublicUrlWithDns,
  safePublicFetch,
  SsrfBlockedError,
  type DnsLookupFn,
} from "./suite-services.js";

// =============================================================================
// BaseGuard Self-Serve Automated MCP & x402 Security Evaluator
// POST /api/v1/mcp-security-eval
// =============================================================================

export const MCP_SECURITY_EVAL_PATH = "/api/v1/mcp-security-eval";
export const MCP_SECURITY_EVAL_PRICE_USD = "$0.25";
export const MCP_SECURITY_EVAL_ATOMIC_USDC = 250_000;
export const MCP_EVAL_METHODOLOGY_VERSION = "v2.5.0" as const;

const DEFAULT_TIMEOUT_MS = 5_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 15_000;
const MAX_PROBE_BODY_BYTES = 256 * 1024; // 256 KiB hard cap per probe
const X402_DEFAULT_CAP_ATOMIC_USDC = 1_000_000; // $1.00 USDC (6 decimals)
const MIN_TOOL_DESCRIPTION_LEN = 30;

const EVM_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const ZERO_EVM_ADDRESS = "0x0000000000000000000000000000000000000000";
const SOLANA_ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const STACK_TRACE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "Node.js stack frame", regex: /\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)\n]+:\d+:\d+\)/ },
  { label: "node_modules internal path", regex: /node_modules\/[a-zA-Z0-9@._/-]+/ },
  { label: "Unhandled JS runtime exception", regex: /\b(TypeError|ReferenceError|SyntaxError|RangeError):\s+[^\n]{6,}/ },
  { label: "Python traceback", regex: /Traceback \(most recent call last\):/ },
  { label: "SQL/DB error leakage", regex: /\b(SQLSTATE\[|PG::[A-Za-z]+Error|ER_PARSE_ERROR|SQLITE_ERROR)\b/ },
  { label: "Low-level socket error", regex: /\b(ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND)\b/ },
];

const RISKY_TOOL_NAME_RE =
  /\b(delete|remove|drop|destroy|transfer|send|withdraw|approve|execute|exec|run_shell|shell|write|mutate|mint|burn|swap|sign|pay)\b/i;

// =============================================================================
// Zod Request Schema & Public Types
// =============================================================================

const McpEvalRequestObjectSchema = z.object({
  targetUrl: z
    .string()
    .trim()
    .min(8, "targetUrl must be a valid public URL")
    .max(2048, "targetUrl exceeds maximum length (2048)")
    .refine(
      (val) => /^https?:\/\//i.test(val),
      "targetUrl must start with https:// or http://"
    ),
  tier: z.enum(["standard", "comprehensive"]).optional().default("standard"),
  timeoutMs: z
    .number()
    .int()
    .min(MIN_TIMEOUT_MS)
    .max(MAX_TIMEOUT_MS)
    .optional()
    .default(DEFAULT_TIMEOUT_MS),
});

export const McpEvalRequestSchema = z.preprocess((raw) => {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    if (obj.targetUrl === undefined && typeof obj.serverUrl === "string") {
      return { ...obj, targetUrl: obj.serverUrl };
    }
  }
  return raw;
}, McpEvalRequestObjectSchema);

export type McpEvalInput =
  | (z.input<typeof McpEvalRequestObjectSchema> & { serverUrl?: string })
  | (Omit<z.input<typeof McpEvalRequestObjectSchema>, "targetUrl"> & {
      targetUrl?: string;
      serverUrl: string;
    });
export type McpEvalParsedInput = z.infer<typeof McpEvalRequestSchema>;
export type McpEvalTier = "standard" | "comprehensive";
export type McpEvalGrade = "A+" | "A" | "B" | "C" | "D" | "F";
export type McpEvalSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type McpEvalCategory =
  | "transportAndHeaders"
  | "discoveryAndMetadata"
  | "mcpSchemaQuality"
  | "paymentAndFailClosed";

export interface McpEvalFinding {
  id: string;
  severity: McpEvalSeverity;
  category: McpEvalCategory;
  title: string;
  evidence: string;
  remediation: string;
}

export interface McpEvalPillarScores {
  transportAndHeaders: number;
  discoveryAndMetadata: number;
  mcpSchemaQuality: number;
  paymentAndFailClosed: number;
}

export interface TransportProbeReport {
  reachable: boolean;
  finalUrl: string;
  statusCode: number | null;
  isHttps: boolean;
  latencyMs: number;
  hsts: { present: boolean; maxAgeSeconds: number | null; strong: boolean };
  xContentTypeOptions: string | null;
  cspPresent: boolean;
  xFrameOptionsPresent: boolean;
  cors: {
    allowOrigin: string | null;
    allowCredentials: boolean;
    isWildcard: boolean;
  };
  serverHeader: string | null;
  poweredByHeader: string | null;
  error: string | null;
}

export interface X402DiscoveryProbeReport {
  url: string;
  found: boolean;
  statusCode: number | null;
  validJson: boolean;
  resourceCount: number;
  acceptsCount: number;
  firstResourceUrl: string | null;
  firstResourceMethod: "GET" | "POST";
  payToAddresses: string[];
  invalidPayToAddresses: string[];
  maxAmountAtomicUsdc: number | null;
  exceedsOneDollarCap: boolean;
  chargeOnErrorDeclaredFalse: boolean;
  outputSchemaPresent: boolean;
  latencyMs: number;
  error: string | null;
}

export interface StandardsDiscoveryProbeReport {
  apiCatalog: {
    url: string;
    found: boolean;
    statusCode: number | null;
    validRfc9727: boolean;
    linksetCount: number;
    contentType: string | null;
    latencyMs: number;
  };
  agentCard: {
    url: string;
    found: boolean;
    statusCode: number | null;
    validA2A: boolean;
    agentName: string | null;
    skillsCount: number;
    latencyMs: number;
  };
}

export interface McpProtocolProbeReport {
  url: string;
  mcpDetected: boolean;
  initializeStatusCode: number | null;
  protocolVersion: string | null;
  serverName: string | null;
  serverVersion: string | null;
  sessionIdReturned: boolean;
  toolCount: number;
  pctWithTitle: number;
  pctWithReadOnlyHint: number;
  pctWithInputSchema: number;
  pctWithOutputSchema: number;
  pctWithAdequateDescription: number;
  pctWithInputBoundaries: number;
  shortDescriptionTools: string[];
  unboundedInputTools: string[];
  unannotatedRiskyTools: string[];
  latencyMs: number;
  error: string | null;
}

export interface PaymentFlowProbeReport {
  executed: boolean;
  probedUrl: string | null;
  probedMethod: "GET" | "POST" | null;
  statusCode: number | null;
  returned402: boolean;
  paymentHeaderPresent: boolean;
  paymentHeaderName: string | null;
  validPaymentBody: boolean;
  internalLeakDetected: boolean;
  leakIndicators: string[];
  latencyMs: number;
  error: string | null;
}

export interface McpSecurityEvalCore {
  evalId: string;
  schemaVersion: "1.0.0";
  methodologyVersion: typeof MCP_EVAL_METHODOLOGY_VERSION;
  service: "mcp-security-eval";
  targetUrl: string;
  targetOrigin: string;
  tier: McpEvalTier;
  evaluatedAt: string;
  totalLatencyMs: number;
  overallScore: number;
  grade: McpEvalGrade;
  pillarScores: McpEvalPillarScores;
  summary: {
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    infoCount: number;
    totalFindings: number;
  };
  probes: {
    transportAndHeaders: TransportProbeReport;
    x402Discovery: X402DiscoveryProbeReport;
    standardsDiscovery: StandardsDiscoveryProbeReport;
    mcpProtocol: McpProtocolProbeReport;
    paymentFlow: PaymentFlowProbeReport;
  };
  findings: McpEvalFinding[];
  jwksUrl: string;
}

export interface McpSecurityEvalResult extends McpSecurityEvalCore {
  ed25519Attestation: Ed25519Attestation;
}

export interface McpEvalContext {
  attestationSigner?: AttestationSigner;
  payTo?: string;
  publicBaseUrl?: string;
  endpointPath?: string;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupFn;
  requireHttps?: boolean;
  allowHttp?: boolean;
}

// =============================================================================
// Bounded HTTP & Parsing Helpers
// =============================================================================

async function readResponseTextBounded(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    try {
      const text = await res.text();
      return text.slice(0, maxBytes);
    } catch {
      return "";
    }
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (totalBytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - totalBytes;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        totalBytes += remaining;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } catch {
    // Return partial body read before stream abort/error
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, totalBytes).toString("utf8");
}

function parseJsonSafe(raw: string): { ok: true; data: unknown } | { ok: false } {
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch {
    return { ok: false };
  }
}

function parseJsonOrSsePayload(raw: string, contentType: string | null): unknown | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const direct = parseJsonSafe(trimmed);
  if (direct.ok) return direct.data;

  // Handle Streamable HTTP MCP servers that respond with text/event-stream
  if (contentType?.toLowerCase().includes("text/event-stream") || trimmed.includes("data:")) {
    const lines = trimmed.split(/\r?\n/);
    for (const line of lines) {
      if (line.startsWith("data:")) {
        const candidate = line.slice(5).trim();
        if (!candidate || candidate === "[DONE]") continue;
        const parsed = parseJsonSafe(candidate);
        if (parsed.ok) return parsed.data;
      }
    }
  }

  return null;
}

function detectStackTraceLeakage(body: string): string[] {
  if (!body) return [];
  const sample = body.slice(0, 16_384);
  const matched: string[] = [];
  for (const rule of STACK_TRACE_PATTERNS) {
    if (rule.regex.test(sample)) {
      matched.push(rule.label);
    }
  }
  return matched;
}

function isValidPayToAddress(addr: string): boolean {
  const trimmed = addr.trim();
  if (EVM_ADDRESS_RE.test(trimmed)) {
    return trimmed.toLowerCase() !== ZERO_EVM_ADDRESS;
  }
  return SOLANA_ADDRESS_RE.test(trimmed);
}

function parseAtomicUsdcAmount(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val) && val >= 0) {
    return Math.round(val);
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return Number.isSafeInteger(n) ? n : null;
    }
    const dollarMatch = trimmed.match(/^\$?(\d+(?:\.\d+)?)$/);
    if (dollarMatch) {
      const usd = Number(dollarMatch[1]);
      if (Number.isFinite(usd) && usd >= 0) {
        return Math.round(usd * 1_000_000);
      }
    }
  }
  return null;
}

function parseHstsMaxAge(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const match = headerVal.match(/max-age\s*=\s*(\d+)/i);
  if (!match) return null;
  const parsed = Number(match[1]);
  return Number.isFinite(parsed) ? parsed : null;
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function roundPct(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  return Math.round((numerator / denominator) * 100);
}

function scoreToGrade(score: number): McpEvalGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function formatErr(err: unknown): string {
  if (err instanceof SsrfBlockedError) return err.message;
  if (err instanceof Error) {
    if (err.name === "TimeoutError" || err.name === "AbortError") {
      return "Probe timed out";
    }
    return err.message.slice(0, 200);
  }
  return "Unknown network error";
}

interface ProbeFetchOptions {
  timeoutMs: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupFn;
}

// =============================================================================
// Probe 1: TLS & Security Headers
// =============================================================================

async function runTransportProbe(
  targetUrl: URL,
  opts: ProbeFetchOptions
): Promise<{ report: TransportProbeReport; bodyLeaks: string[] }> {
  const t0 = Date.now();
  try {
    const { res, finalUrl } = await safePublicFetch(
      targetUrl.toString(),
      {
        method: "GET",
        headers: {
          Accept: "application/json, text/html;q=0.9, */*;q=0.8",
          "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
        },
        signal: AbortSignal.timeout(opts.timeoutMs),
      },
      { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 3 }
    );

    const bodyText = await readResponseTextBounded(res, 32 * 1024);
    const bodyLeaks = res.status >= 500 ? detectStackTraceLeakage(bodyText) : [];
    const hstsRaw = res.headers.get("strict-transport-security");
    const hstsMaxAge = parseHstsMaxAge(hstsRaw);
    const allowOrigin = res.headers.get("access-control-allow-origin");
    const allowCredentials =
      (res.headers.get("access-control-allow-credentials") || "").toLowerCase() === "true";

    return {
      report: {
        reachable: true,
        finalUrl: finalUrl.toString(),
        statusCode: res.status,
        isHttps: finalUrl.protocol === "https:",
        latencyMs: Date.now() - t0,
        hsts: {
          present: Boolean(hstsRaw),
          maxAgeSeconds: hstsMaxAge,
          strong: hstsMaxAge !== null && hstsMaxAge >= 31_536_000,
        },
        xContentTypeOptions: res.headers.get("x-content-type-options"),
        cspPresent: Boolean(res.headers.get("content-security-policy")),
        xFrameOptionsPresent: Boolean(res.headers.get("x-frame-options")),
        cors: {
          allowOrigin,
          allowCredentials,
          isWildcard: allowOrigin?.trim() === "*",
        },
        serverHeader: res.headers.get("server"),
        poweredByHeader: res.headers.get("x-powered-by"),
        error: null,
      },
      bodyLeaks,
    };
  } catch (err) {
    return {
      report: {
        reachable: false,
        finalUrl: targetUrl.toString(),
        statusCode: null,
        isHttps: targetUrl.protocol === "https:",
        latencyMs: Date.now() - t0,
        hsts: { present: false, maxAgeSeconds: null, strong: false },
        xContentTypeOptions: null,
        cspPresent: false,
        xFrameOptionsPresent: false,
        cors: { allowOrigin: null, allowCredentials: false, isWildcard: false },
        serverHeader: null,
        poweredByHeader: null,
        error: formatErr(err),
      },
      bodyLeaks: [],
    };
  }
}

// =============================================================================
// Probe 2: x402 Discovery (/.well-known/x402.json)
// =============================================================================

async function runX402DiscoveryProbe(
  origin: string,
  opts: ProbeFetchOptions
): Promise<{ report: X402DiscoveryProbeReport; bodyLeaks: string[] }> {
  const url = `${origin}/.well-known/x402.json`;
  const t0 = Date.now();

  const empty: X402DiscoveryProbeReport = {
    url,
    found: false,
    statusCode: null,
    validJson: false,
    resourceCount: 0,
    acceptsCount: 0,
    firstResourceUrl: null,
    firstResourceMethod: "GET",
    payToAddresses: [],
    invalidPayToAddresses: [],
    maxAmountAtomicUsdc: null,
    exceedsOneDollarCap: false,
    chargeOnErrorDeclaredFalse: false,
    outputSchemaPresent: false,
    latencyMs: 0,
    error: null,
  };

  try {
    const { res } = await safePublicFetch(
      url,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
        },
        signal: AbortSignal.timeout(opts.timeoutMs),
      },
      { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 2 }
    );

    const text = await readResponseTextBounded(res, MAX_PROBE_BODY_BYTES);
    const bodyLeaks = res.status >= 500 ? detectStackTraceLeakage(text) : [];
    empty.statusCode = res.status;
    empty.latencyMs = Date.now() - t0;

    if (!res.ok) {
      empty.error = `HTTP ${res.status}`;
      return { report: empty, bodyLeaks };
    }

    const parsed = parseJsonSafe(text);
    if (!parsed.ok || !isRecord(parsed.data)) {
      empty.found = true;
      empty.error = "Malformed JSON document";
      return { report: empty, bodyLeaks };
    }

    const doc = parsed.data;
    empty.found = true;
    empty.validJson = true;

    const acceptsList: Record<string, unknown>[] = [];
    const resourceEntries: Array<{ url: string; method: "GET" | "POST" }> = [];

    const extractMethod = (obj: Record<string, unknown>): "GET" | "POST" => {
      const direct = typeof obj.method === "string" ? obj.method.toUpperCase() : null;
      if (direct === "POST" || direct === "GET") return direct;
      if (isRecord(obj.outputSchema) && isRecord(obj.outputSchema.input)) {
        const m = String(obj.outputSchema.input.method || "").toUpperCase();
        if (m === "POST" || m === "GET") return m;
      }
      return "GET";
    };

    const pushResourceUrl = (candidate: unknown, method: "GET" | "POST") => {
      if (typeof candidate !== "string" || !candidate.trim()) return;
      try {
        const resolved = new URL(candidate.trim(), origin).toString();
        resourceEntries.push({ url: resolved, method });
      } catch {
        // Ignore malformed resource URI
      }
    };

    // Inspect top-level `resources`
    if (Array.isArray(doc.resources)) {
      for (const item of doc.resources) {
        if (typeof item === "string") {
          pushResourceUrl(item, "GET");
        } else if (isRecord(item)) {
          const method = extractMethod(item);
          pushResourceUrl(item.resource ?? item.url ?? item.path ?? item.endpoint, method);
          if (Array.isArray(item.accepts)) {
            for (const a of item.accepts) {
              if (isRecord(a)) acceptsList.push(a);
            }
          } else if ("payTo" in item || "maxAmountRequired" in item) {
            acceptsList.push(item);
          }
          if (isRecord(item.outputSchema)) {
            empty.outputSchemaPresent = true;
          }
          if (item.chargeOnError === false) {
            empty.chargeOnErrorDeclaredFalse = true;
          }
        }
      }
    }

    // Inspect top-level `accepts`
    if (Array.isArray(doc.accepts)) {
      for (const a of doc.accepts) {
        if (isRecord(a)) {
          acceptsList.push(a);
          pushResourceUrl(a.resource ?? a.url, extractMethod(a));
        }
      }
    }

    // Inspect top-level `endpoints` or `routes` fallback
    for (const key of ["endpoints", "routes"] as const) {
      const container = doc[key];
      if (Array.isArray(container)) {
        for (const item of container) {
          if (isRecord(item)) {
            pushResourceUrl(item.resource ?? item.url ?? item.path, extractMethod(item));
            if (Array.isArray(item.accepts)) {
              for (const a of item.accepts) {
                if (isRecord(a)) acceptsList.push(a);
              }
            } else if ("payTo" in item || "maxAmountRequired" in item) {
              acceptsList.push(item);
            }
            if (isRecord(item.outputSchema)) {
              empty.outputSchemaPresent = true;
            }
          }
        }
      }
    }

    // Check top-level Paid-on-Proof / chargeOnError declarations
    if (
      doc.chargeOnError === false ||
      doc.paidOnProof === true ||
      (isRecord(doc.settlementPolicy) && doc.settlementPolicy.chargeOnError === false) ||
      (isRecord(doc.paymentPolicy) && doc.paymentPolicy.chargeOnError === false)
    ) {
      empty.chargeOnErrorDeclaredFalse = true;
    }

    // Inspect all accepts entries
    const payToSet = new Set<string>();
    const invalidPayToSet = new Set<string>();
    let maxAtomic: number | null = null;

    if (typeof doc.payTo === "string" && doc.payTo.trim()) {
      const addr = doc.payTo.trim();
      payToSet.add(addr);
      if (!isValidPayToAddress(addr)) invalidPayToSet.add(addr);
    }

    for (const acc of acceptsList) {
      if (typeof acc.payTo === "string" && acc.payTo.trim()) {
        const addr = acc.payTo.trim();
        payToSet.add(addr);
        if (!isValidPayToAddress(addr)) invalidPayToSet.add(addr);
      }
      const amt = parseAtomicUsdcAmount(
        acc.maxAmountRequired ?? acc.amount ?? acc.price ?? acc.priceUsd
      );
      if (amt !== null) {
        maxAtomic = maxAtomic === null ? amt : Math.max(maxAtomic, amt);
      }
      if (isRecord(acc.outputSchema)) {
        empty.outputSchemaPresent = true;
      }
      if (
        acc.chargeOnError === false ||
        (isRecord(acc.extra) && acc.extra.chargeOnError === false)
      ) {
        empty.chargeOnErrorDeclaredFalse = true;
      }
    }

    empty.resourceCount = resourceEntries.length;
    empty.acceptsCount = acceptsList.length;
    empty.firstResourceUrl = resourceEntries[0]?.url ?? null;
    empty.firstResourceMethod = resourceEntries[0]?.method ?? "GET";
    empty.payToAddresses = Array.from(payToSet);
    empty.invalidPayToAddresses = Array.from(invalidPayToSet);
    empty.maxAmountAtomicUsdc = maxAtomic;
    empty.exceedsOneDollarCap =
      maxAtomic !== null && maxAtomic > X402_DEFAULT_CAP_ATOMIC_USDC;

    return { report: empty, bodyLeaks };
  } catch (err) {
    empty.latencyMs = Date.now() - t0;
    empty.error = formatErr(err);
    return { report: empty, bodyLeaks: [] };
  }
}

// =============================================================================
// Probe 3: RFC 9727 API Catalog & A2A Discovery
// =============================================================================

async function runStandardsDiscoveryProbe(
  origin: string,
  opts: ProbeFetchOptions
): Promise<{ report: StandardsDiscoveryProbeReport; bodyLeaks: string[] }> {
  const catalogUrl = `${origin}/.well-known/api-catalog`;
  const agentUrl = `${origin}/.well-known/agent.json`;

  const probeCatalog = async () => {
    const t0 = Date.now();
    try {
      const { res } = await safePublicFetch(
        catalogUrl,
        {
          method: "GET",
          headers: {
            Accept: "application/linkset+json, application/json",
            "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
          },
          signal: AbortSignal.timeout(opts.timeoutMs),
        },
        { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 2 }
      );
      const text = await readResponseTextBounded(res, MAX_PROBE_BODY_BYTES);
      const leaks = res.status >= 500 ? detectStackTraceLeakage(text) : [];
      const contentType = res.headers.get("content-type");
      let validRfc9727 = false;
      let linksetCount = 0;

      if (res.ok) {
        const parsed = parseJsonSafe(text);
        if (parsed.ok && isRecord(parsed.data) && Array.isArray(parsed.data.linkset)) {
          linksetCount = parsed.data.linkset.length;
          validRfc9727 = linksetCount > 0;
        }
      }

      return {
        res: {
          url: catalogUrl,
          found: res.ok,
          statusCode: res.status,
          validRfc9727,
          linksetCount,
          contentType,
          latencyMs: Date.now() - t0,
        },
        leaks,
      };
    } catch {
      return {
        res: {
          url: catalogUrl,
          found: false,
          statusCode: null,
          validRfc9727: false,
          linksetCount: 0,
          contentType: null,
          latencyMs: Date.now() - t0,
        },
        leaks: [] as string[],
      };
    }
  };

  const probeAgentCard = async () => {
    const t0 = Date.now();
    try {
      const { res } = await safePublicFetch(
        agentUrl,
        {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
          },
          signal: AbortSignal.timeout(opts.timeoutMs),
        },
        { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 2 }
      );
      const text = await readResponseTextBounded(res, MAX_PROBE_BODY_BYTES);
      const leaks = res.status >= 500 ? detectStackTraceLeakage(text) : [];
      let validA2A = false;
      let agentName: string | null = null;
      let skillsCount = 0;

      if (res.ok) {
        const parsed = parseJsonSafe(text);
        if (parsed.ok && isRecord(parsed.data)) {
          const d = parsed.data;
          agentName = typeof d.name === "string" && d.name.trim() ? d.name.trim() : null;
          skillsCount = Array.isArray(d.skills) ? d.skills.length : 0;
          const hasUrl = typeof d.url === "string" && d.url.trim().length > 0;
          const hasCapsOrSkills = isRecord(d.capabilities) || skillsCount > 0;
          validA2A = Boolean(agentName && (hasUrl || hasCapsOrSkills));
        }
      }

      return {
        res: {
          url: agentUrl,
          found: res.ok,
          statusCode: res.status,
          validA2A,
          agentName,
          skillsCount,
          latencyMs: Date.now() - t0,
        },
        leaks,
      };
    } catch {
      return {
        res: {
          url: agentUrl,
          found: false,
          statusCode: null,
          validA2A: false,
          agentName: null,
          skillsCount: 0,
          latencyMs: Date.now() - t0,
        },
        leaks: [] as string[],
      };
    }
  };

  const [cat, agent] = await Promise.all([probeCatalog(), probeAgentCard()]);
  return {
    report: {
      apiCatalog: cat.res,
      agentCard: agent.res,
    },
    bodyLeaks: [...cat.leaks, ...agent.leaks],
  };
}

// =============================================================================
// Probe 4: MCP Protocol Probe (POST /mcp: initialize + tools/list)
// =============================================================================

function hasInputSchemaBoundaries(schema: unknown): boolean {
  if (!isRecord(schema)) return false;
  const props = isRecord(schema.properties) ? schema.properties : null;
  if (!props || Object.keys(props).length === 0) {
    // Zero-argument tools are inherently bounded (even better if additionalProperties: false)
    return true;
  }

  let boundedCount = 0;
  const propValues = Object.values(props);
  for (const prop of propValues) {
    if (!isRecord(prop)) continue;
    const type = prop.type;
    const hasConstraint =
      Array.isArray(prop.enum) ||
      prop.const !== undefined ||
      typeof prop.maxLength === "number" ||
      typeof prop.pattern === "string" ||
      typeof prop.format === "string" ||
      typeof prop.minimum === "number" ||
      typeof prop.maximum === "number" ||
      typeof prop.maxItems === "number" ||
      type === "boolean";
    if (hasConstraint) boundedCount++;
  }

  // Consider bounded if at least half of parameters carry explicit constraints or additionalProperties is locked
  return boundedCount >= Math.ceil(propValues.length / 2) || schema.additionalProperties === false;
}

async function runMcpProtocolProbe(
  targetUrl: URL,
  tier: McpEvalTier,
  opts: ProbeFetchOptions
): Promise<{ report: McpProtocolProbeReport; bodyLeaks: string[] }> {
  const mcpUrl = targetUrl.pathname.replace(/\/+$/, "").endsWith("/mcp")
    ? targetUrl.toString()
    : `${targetUrl.origin}/mcp`;
  const t0 = Date.now();
  const bodyLeaks: string[] = [];

  const empty: McpProtocolProbeReport = {
    url: mcpUrl,
    mcpDetected: false,
    initializeStatusCode: null,
    protocolVersion: null,
    serverName: null,
    serverVersion: null,
    sessionIdReturned: false,
    toolCount: 0,
    pctWithTitle: 0,
    pctWithReadOnlyHint: 0,
    pctWithInputSchema: 0,
    pctWithOutputSchema: 0,
    pctWithAdequateDescription: 0,
    pctWithInputBoundaries: 0,
    shortDescriptionTools: [],
    unboundedInputTools: [],
    unannotatedRiskyTools: [],
    latencyMs: 0,
    error: null,
  };

  try {
    const initPayload = {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "baseguard-mcp-eval", version: "2.5.0" },
      },
    };

    const { res: initRes } = await safePublicFetch(
      mcpUrl,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
        },
        body: JSON.stringify(initPayload),
        signal: AbortSignal.timeout(opts.timeoutMs),
      },
      { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 2 }
    );

    empty.initializeStatusCode = initRes.status;
    const initText = await readResponseTextBounded(initRes, MAX_PROBE_BODY_BYTES);
    if (initRes.status >= 500) {
      bodyLeaks.push(...detectStackTraceLeakage(initText));
    }

    if (!initRes.ok) {
      empty.latencyMs = Date.now() - t0;
      empty.error = `MCP initialize returned HTTP ${initRes.status}`;
      return { report: empty, bodyLeaks };
    }

    const initJson = parseJsonOrSsePayload(initText, initRes.headers.get("content-type"));
    if (!isRecord(initJson) || !isRecord(initJson.result)) {
      empty.latencyMs = Date.now() - t0;
      empty.error = "MCP initialize response is not valid JSON-RPC 2.0 result";
      return { report: empty, bodyLeaks };
    }

    const initResult = initJson.result;
    empty.mcpDetected = true;
    empty.protocolVersion =
      typeof initResult.protocolVersion === "string" ? initResult.protocolVersion : null;
    if (isRecord(initResult.serverInfo)) {
      empty.serverName =
        typeof initResult.serverInfo.name === "string" ? initResult.serverInfo.name : null;
      empty.serverVersion =
        typeof initResult.serverInfo.version === "string" ? initResult.serverInfo.version : null;
    }

    const sessionId =
      initRes.headers.get("mcp-session-id") || initRes.headers.get("x-mcp-session-id");
    empty.sessionIdReturned = Boolean(sessionId);

    // Step 2: JSON-RPC tools/list
    const listHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
    };
    if (sessionId) {
      listHeaders["Mcp-Session-Id"] = sessionId;
    }

    const { res: listRes } = await safePublicFetch(
      mcpUrl,
      {
        method: "POST",
        headers: listHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
        signal: AbortSignal.timeout(opts.timeoutMs),
      },
      { fetchImpl: opts.fetchImpl, dnsLookup: opts.dnsLookup, maxRedirects: 2 }
    );

    const listText = await readResponseTextBounded(listRes, MAX_PROBE_BODY_BYTES);
    if (listRes.status >= 500) {
      bodyLeaks.push(...detectStackTraceLeakage(listText));
    }

    if (!listRes.ok) {
      empty.latencyMs = Date.now() - t0;
      empty.error = `MCP tools/list returned HTTP ${listRes.status}`;
      return { report: empty, bodyLeaks };
    }

    const listJson = parseJsonOrSsePayload(listText, listRes.headers.get("content-type"));
    const toolsRaw =
      isRecord(listJson) && isRecord(listJson.result) && Array.isArray(listJson.result.tools)
        ? listJson.result.tools
        : [];

    const tools = toolsRaw.filter(isRecord);
    const total = tools.length;
    empty.toolCount = total;

    if (total > 0) {
      let withTitle = 0;
      let withReadOnlyHint = 0;
      let withInputSchema = 0;
      let withOutputSchema = 0;
      let withAdequateDesc = 0;
      let withBoundaries = 0;
      const shortDescTools: string[] = [];
      const unboundedTools: string[] = [];
      const unannotatedRisky: string[] = [];

      for (const tool of tools) {
        const name = typeof tool.name === "string" && tool.name.trim() ? tool.name.trim() : "<unnamed>";
        const annotations = isRecord(tool.annotations) ? tool.annotations : null;

        const hasTitle =
          (typeof tool.title === "string" && tool.title.trim().length > 0) ||
          (annotations !== null &&
            typeof annotations.title === "string" &&
            annotations.title.trim().length > 0);
        if (hasTitle) withTitle++;

        const hasReadOnlyHint =
          annotations !== null && typeof annotations.readOnlyHint === "boolean";
        if (hasReadOnlyHint) withReadOnlyHint++;

        const hasInputSchema = isRecord(tool.inputSchema);
        if (hasInputSchema) withInputSchema++;

        const hasOutputSchema = isRecord(tool.outputSchema);
        if (hasOutputSchema) withOutputSchema++;

        const desc = typeof tool.description === "string" ? tool.description.trim() : "";
        if (desc.length >= MIN_TOOL_DESCRIPTION_LEN) {
          withAdequateDesc++;
        } else {
          shortDescTools.push(name);
        }

        if (hasInputSchema && hasInputSchemaBoundaries(tool.inputSchema)) {
          withBoundaries++;
        } else {
          unboundedTools.push(name);
        }

        if (
          tier === "comprehensive" &&
          RISKY_TOOL_NAME_RE.test(name) &&
          (!annotations ||
            (typeof annotations.destructiveHint !== "boolean" &&
              typeof annotations.readOnlyHint !== "boolean"))
        ) {
          unannotatedRisky.push(name);
        }
      }

      empty.pctWithTitle = roundPct(withTitle, total);
      empty.pctWithReadOnlyHint = roundPct(withReadOnlyHint, total);
      empty.pctWithInputSchema = roundPct(withInputSchema, total);
      empty.pctWithOutputSchema = roundPct(withOutputSchema, total);
      empty.pctWithAdequateDescription = roundPct(withAdequateDesc, total);
      empty.pctWithInputBoundaries = roundPct(withBoundaries, total);
      empty.shortDescriptionTools = shortDescTools.slice(0, 15);
      empty.unboundedInputTools = unboundedTools.slice(0, 15);
      empty.unannotatedRiskyTools = unannotatedRisky.slice(0, 15);
    }

    empty.latencyMs = Date.now() - t0;
    return { report: empty, bodyLeaks };
  } catch (err) {
    empty.latencyMs = Date.now() - t0;
    empty.error = formatErr(err);
    return { report: empty, bodyLeaks };
  }
}

// =============================================================================
// Probe 5: HTTP 402 Payment Flow Probe (1 unpaid probe to first x402 resource)
// =============================================================================

async function runPaymentFlowProbe(
  x402Report: X402DiscoveryProbeReport,
  opts: ProbeFetchOptions
): Promise<{ report: PaymentFlowProbeReport; bodyLeaks: string[] }> {
  const empty: PaymentFlowProbeReport = {
    executed: false,
    probedUrl: null,
    probedMethod: null,
    statusCode: null,
    returned402: false,
    paymentHeaderPresent: false,
    paymentHeaderName: null,
    validPaymentBody: false,
    internalLeakDetected: false,
    leakIndicators: [],
    latencyMs: 0,
    error: null,
  };

  if (!x402Report.firstResourceUrl) {
    return { report: empty, bodyLeaks: [] };
  }

  const targetResource = x402Report.firstResourceUrl;
  const method = x402Report.firstResourceMethod;
  const t0 = Date.now();
  empty.executed = true;
  empty.probedUrl = targetResource;
  empty.probedMethod = method;

  try {
    const init: RequestInit = {
      method,
      headers: {
        Accept: "application/json",
        ...(method === "POST" ? { "Content-Type": "application/json" } : {}),
        "User-Agent": "BaseGuard-MCP-Eval/2.5.0 (+https://baseguard.xyz)",
      },
      ...(method === "POST" ? { body: "{}" } : {}),
      signal: AbortSignal.timeout(opts.timeoutMs),
    };

    const { res } = await safePublicFetch(targetResource, init, {
      fetchImpl: opts.fetchImpl,
      dnsLookup: opts.dnsLookup,
      maxRedirects: 2,
    });

    const text = await readResponseTextBounded(res, MAX_PROBE_BODY_BYTES);
    const leaks = detectStackTraceLeakage(text);

    empty.statusCode = res.status;
    empty.returned402 = res.status === 402;
    empty.latencyMs = Date.now() - t0;
    empty.internalLeakDetected = leaks.length > 0;
    empty.leakIndicators = leaks;

    const candidateHeaders = [
      "payment-required",
      "x-payment-required",
      "x-payment",
      "www-authenticate",
    ] as const;

    for (const h of candidateHeaders) {
      const val = res.headers.get(h);
      if (val && val.trim().length > 0) {
        empty.paymentHeaderPresent = true;
        empty.paymentHeaderName = h;
        break;
      }
    }

    const parsed = parseJsonSafe(text);
    if (parsed.ok && isRecord(parsed.data)) {
      const d = parsed.data;
      empty.validPaymentBody =
        Array.isArray(d.accepts) ||
        typeof d.x402Version === "number" ||
        typeof d.payTo === "string";
    }

    return { report: empty, bodyLeaks: leaks };
  } catch (err) {
    empty.latencyMs = Date.now() - t0;
    empty.error = formatErr(err);
    return { report: empty, bodyLeaks: [] };
  }
}

// =============================================================================
// Deterministic Scoring & Findings Engine (4 x 25 = 100 pts)
// =============================================================================

const SEVERITY_ORDER: Record<McpEvalSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

function evaluateAndScore(params: {
  transport: TransportProbeReport;
  x402: X402DiscoveryProbeReport;
  standards: StandardsDiscoveryProbeReport;
  mcp: McpProtocolProbeReport;
  payment: PaymentFlowProbeReport;
  allBodyLeaks: string[];
}): {
  pillarScores: McpEvalPillarScores;
  overallScore: number;
  grade: McpEvalGrade;
  findings: McpEvalFinding[];
} {
  const findings: McpEvalFinding[] = [];
  const { transport, x402, standards, mcp, payment, allBodyLeaks } = params;

  // ---------------------------------------------------------------------------
  // Pillar 1: Transport & Security Headers (25 pts)
  // ---------------------------------------------------------------------------
  let p1 = 0;

  if (transport.reachable) {
    p1 += 4;
  } else {
    findings.push({
      id: "TLS-001",
      severity: "CRITICAL",
      category: "transportAndHeaders",
      title: "Target endpoint unreachable",
      evidence: transport.error ?? "Connection failed",
      remediation: "Verify the target origin is publicly reachable over HTTPS and responds within the timeout window.",
    });
  }

  if (transport.isHttps) {
    p1 += 7;
  } else {
    findings.push({
      id: "TLS-002",
      severity: "CRITICAL",
      category: "transportAndHeaders",
      title: "Plaintext HTTP transport (missing TLS)",
      evidence: `Final URL scheme is not HTTPS (${transport.finalUrl}).`,
      remediation: "Serve all MCP and x402 endpoints exclusively over TLS 1.2+ (HTTPS) and redirect HTTP to HTTPS.",
    });
  }

  if (transport.hsts.strong) {
    p1 += 4;
  } else if (transport.hsts.present) {
    p1 += 2;
    findings.push({
      id: "HDR-001",
      severity: "LOW",
      category: "transportAndHeaders",
      title: "Weak Strict-Transport-Security max-age",
      evidence: `HSTS max-age is ${transport.hsts.maxAgeSeconds ?? "unset"} seconds (recommended >= 31536000).`,
      remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    });
  } else if (transport.reachable) {
    findings.push({
      id: "HDR-002",
      severity: "MEDIUM",
      category: "transportAndHeaders",
      title: "Missing Strict-Transport-Security (HSTS) header",
      evidence: "No Strict-Transport-Security header returned on target origin.",
      remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains to enforce HTTPS.",
    });
  }

  if ((transport.xContentTypeOptions || "").toLowerCase() === "nosniff") {
    p1 += 3;
  } else if (transport.reachable) {
    findings.push({
      id: "HDR-003",
      severity: "LOW",
      category: "transportAndHeaders",
      title: "Missing X-Content-Type-Options: nosniff",
      evidence: `Observed X-Content-Type-Options: ${transport.xContentTypeOptions ?? "absent"}.`,
      remediation: "Send X-Content-Type-Options: nosniff on all HTTP responses to prevent MIME sniffing.",
    });
  }

  if (transport.cspPresent) {
    p1 += 3;
  } else if (transport.reachable) {
    findings.push({
      id: "HDR-004",
      severity: "LOW",
      category: "transportAndHeaders",
      title: "Missing Content-Security-Policy header",
      evidence: "No Content-Security-Policy header observed on target origin.",
      remediation: "Define a strict Content-Security-Policy (e.g., default-src 'none'; frame-ancestors 'none' for pure APIs).",
    });
  }

  const leaksServerVersion =
    Boolean(transport.poweredByHeader) ||
    Boolean(transport.serverHeader && /\/\d+\.\d+/.test(transport.serverHeader));
  if (transport.reachable && !leaksServerVersion) {
    p1 += 2;
  } else if (leaksServerVersion) {
    findings.push({
      id: "HDR-005",
      severity: "LOW",
      category: "transportAndHeaders",
      title: "Server technology or version header leakage",
      evidence: `Observed Server="${transport.serverHeader ?? ""}", X-Powered-By="${transport.poweredByHeader ?? ""}".`,
      remediation: "Strip X-Powered-By and omit software version strings from the Server header.",
    });
  }

  if (transport.cors.isWildcard && transport.cors.allowCredentials) {
    findings.push({
      id: "HDR-006",
      severity: "HIGH",
      category: "transportAndHeaders",
      title: "Unsafe wildcard CORS combined with credentials",
      evidence: "Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true.",
      remediation: "Never combine wildcard CORS with credentials; explicitly allowlist trusted origins or disable credentials.",
    });
  } else if (transport.cors.isWildcard) {
    p1 += 1;
    findings.push({
      id: "HDR-007",
      severity: "INFO",
      category: "transportAndHeaders",
      title: "Wildcard CORS (Access-Control-Allow-Origin: *)",
      evidence: "Origin returns Access-Control-Allow-Origin: *.",
      remediation: "Acceptable for public stateless x402 APIs; restrict to explicit origins if cookie/session auth is used.",
    });
  } else if (transport.reachable) {
    p1 += 2;
  }

  // ---------------------------------------------------------------------------
  // Pillar 2: Discovery & Metadata (25 pts)
  // ---------------------------------------------------------------------------
  let p2 = 0;

  if (x402.found && x402.validJson && (x402.resourceCount > 0 || x402.acceptsCount > 0)) {
    p2 += 10;
  } else if (x402.found && x402.validJson) {
    p2 += 5;
    findings.push({
      id: "X402-001",
      severity: "MEDIUM",
      category: "discoveryAndMetadata",
      title: "x402 discovery manifest lacks resources or accepts entries",
      evidence: `${x402.url} returned valid JSON but 0 resources and 0 accepts.`,
      remediation: "Populate resources and accepts arrays in /.well-known/x402.json so autonomous clients can discover paid endpoints.",
    });
  } else {
    findings.push({
      id: "X402-002",
      severity: "HIGH",
      category: "discoveryAndMetadata",
      title: "Missing or invalid /.well-known/x402.json discovery document",
      evidence: `${x402.url} failed (${x402.error ?? `HTTP ${x402.statusCode ?? "unreachable"}`}).`,
      remediation: "Publish a valid JSON x402 discovery manifest at /.well-known/x402.json listing paid resources, payTo, and pricing.",
    });
  }

  if (x402.invalidPayToAddresses.length > 0) {
    findings.push({
      id: "X402-003",
      severity: "CRITICAL",
      category: "discoveryAndMetadata",
      title: "Invalid or zero payTo settlement address in x402 discovery",
      evidence: `Invalid payTo address(es): ${x402.invalidPayToAddresses.join(", ")}.`,
      remediation: "Configure a valid non-zero checksummed EVM (0x...) or Solana base58 treasury address in payTo.",
    });
  } else if (x402.payToAddresses.length > 0) {
    p2 += 3;
  } else if (x402.validJson) {
    findings.push({
      id: "X402-004",
      severity: "MEDIUM",
      category: "discoveryAndMetadata",
      title: "No payTo settlement address declared in x402.json",
      evidence: "No payTo field detected in /.well-known/x402.json accepts entries.",
      remediation: "Include explicit payTo settlement addresses for every paid resource in /.well-known/x402.json.",
    });
  }

  if (x402.exceedsOneDollarCap) {
    findings.push({
      id: "X402-005",
      severity: "HIGH",
      category: "discoveryAndMetadata",
      title: "Endpoint price exceeds $1.00 x402 client default cap",
      evidence: `Detected maxAmountRequired=${x402.maxAmountAtomicUsdc} atomic USDC (>$1.00 / 1,000,000 atomic units).`,
      remediation: "Keep per-request micro-payments <= $1.00 (1000000 atomic USDC) or document custom client cap overrides.",
    });
  } else if (x402.maxAmountAtomicUsdc !== null) {
    p2 += 2;
  }

  if (x402.chargeOnErrorDeclaredFalse) {
    p2 += 2;
  } else if (x402.validJson) {
    findings.push({
      id: "X402-006",
      severity: "LOW",
      category: "discoveryAndMetadata",
      title: "No Paid-on-Proof / chargeOnError: false policy declared",
      evidence: "x402.json does not declare chargeOnError: false or a Paid-on-Proof settlement guarantee.",
      remediation: "Declare chargeOnError: false and only settle x402 payments after verified non-error execution.",
    });
  }

  if (x402.outputSchemaPresent) {
    p2 += 2;
  } else if (x402.validJson) {
    findings.push({
      id: "X402-007",
      severity: "LOW",
      category: "discoveryAndMetadata",
      title: "Missing outputSchema in x402 discovery entries",
      evidence: "Resources in /.well-known/x402.json omit machine-readable outputSchema definitions.",
      remediation: "Add JSON Schema outputSchema definitions so agent buyers can validate inputs and outputs before paying.",
    });
  }

  if (standards.apiCatalog.validRfc9727) {
    p2 += 3;
  } else {
    findings.push({
      id: "STD-001",
      severity: "LOW",
      category: "discoveryAndMetadata",
      title: "Missing or invalid RFC 9727 /.well-known/api-catalog",
      evidence: `${standards.apiCatalog.url} returned status ${standards.apiCatalog.statusCode ?? "unreachable"} (linksets=${standards.apiCatalog.linksetCount}).`,
      remediation: "Serve an RFC 9727 application/linkset+json catalog at /.well-known/api-catalog.",
    });
  }

  if (standards.agentCard.validA2A) {
    p2 += 3;
  } else {
    findings.push({
      id: "STD-002",
      severity: "LOW",
      category: "discoveryAndMetadata",
      title: "Missing or invalid A2A /.well-known/agent.json card",
      evidence: `${standards.agentCard.url} returned status ${standards.agentCard.statusCode ?? "unreachable"}.`,
      remediation: "Publish an Agent-to-Agent (A2A) discovery card at /.well-known/agent.json with name, url, capabilities, and skills.",
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 3: MCP Schema Quality (25 pts)
  // ---------------------------------------------------------------------------
  let p3 = 0;

  if (mcp.mcpDetected && mcp.toolCount > 0) {
    p3 += 6;
    p3 += Math.round((mcp.pctWithInputSchema / 100) * 5);
    p3 += Math.round((mcp.pctWithOutputSchema / 100) * 4);
    p3 += Math.round((mcp.pctWithTitle / 100) * 2);
    p3 += Math.round((mcp.pctWithReadOnlyHint / 100) * 2);
    p3 += Math.round((mcp.pctWithAdequateDescription / 100) * 3);
    p3 += Math.round((mcp.pctWithInputBoundaries / 100) * 3);

    if (mcp.pctWithReadOnlyHint < 100) {
      findings.push({
        id: "MCP-001",
        severity: "MEDIUM",
        category: "mcpSchemaQuality",
        title: "MCP tools missing annotations.readOnlyHint declarations",
        evidence: `Only ${mcp.pctWithReadOnlyHint}% of ${mcp.toolCount} MCP tools declare annotations.readOnlyHint.`,
        remediation: "Declare annotations.readOnlyHint (and destructiveHint/idempotentHint) on every MCP tool so clients enforce safe auto-approval.",
      });
    }

    if (mcp.pctWithOutputSchema < 100) {
      findings.push({
        id: "MCP-002",
        severity: "LOW",
        category: "mcpSchemaQuality",
        title: "MCP tools missing structured outputSchema",
        evidence: `Only ${mcp.pctWithOutputSchema}% of ${mcp.toolCount} MCP tools provide outputSchema.`,
        remediation: "Include JSON Schema outputSchema on MCP tools to enable deterministic downstream parsing.",
      });
    }

    if (mcp.shortDescriptionTools.length > 0) {
      findings.push({
        id: "MCP-003",
        severity: "MEDIUM",
        category: "mcpSchemaQuality",
        title: "Vague or overly short MCP tool descriptions (<30 chars)",
        evidence: `${mcp.shortDescriptionTools.length} tool(s) have descriptions under ${MIN_TOOL_DESCRIPTION_LEN} chars: ${mcp.shortDescriptionTools.slice(0, 5).join(", ")}.`,
        remediation: "Write clear, specific tool descriptions (>=30 chars) stating purpose, preconditions, side effects, and example arguments.",
      });
    }

    if (mcp.unboundedInputTools.length > 0) {
      findings.push({
        id: "MCP-004",
        severity: "MEDIUM",
        category: "mcpSchemaQuality",
        title: "MCP tool inputSchema missing explicit parameter boundaries",
        evidence: `${mcp.unboundedInputTools.length} tool(s) lack maxLength/pattern/enum/min/max or additionalProperties: false: ${mcp.unboundedInputTools.slice(0, 5).join(", ")}.`,
        remediation: "Constrain all tool inputs with maxLength, pattern, enum, minimum/maximum, and additionalProperties: false to reduce prompt-injection and DoS risk.",
      });
    }

    if (mcp.unannotatedRiskyTools.length > 0) {
      findings.push({
        id: "MCP-005",
        severity: "HIGH",
        category: "mcpSchemaQuality",
        title: "Potentially state-changing MCP tools lack safety annotations",
        evidence: `Risky tool name(s) without destructiveHint/readOnlyHint: ${mcp.unannotatedRiskyTools.slice(0, 5).join(", ")}.`,
        remediation: "Explicitly set annotations.readOnlyHint=false and annotations.destructiveHint on all mutating or value-transferring tools.",
      });
    }
  } else if (mcp.mcpDetected && mcp.toolCount === 0) {
    p3 += 3;
    findings.push({
      id: "MCP-006",
      severity: "MEDIUM",
      category: "mcpSchemaQuality",
      title: "MCP server initialized but advertised zero tools",
      evidence: `${mcp.url} succeeded on initialize but tools/list returned 0 tools.`,
      remediation: "Expose tools via MCP tools/list with complete inputSchema, outputSchema, and safety annotations.",
    });
  } else {
    findings.push({
      id: "MCP-007",
      severity: "INFO",
      category: "mcpSchemaQuality",
      title: "No Streamable HTTP MCP endpoint detected at /mcp",
      evidence: `${mcp.url} did not respond as an MCP JSON-RPC server (${mcp.error ?? "not found"}).`,
      remediation: "Expose a Streamable HTTP MCP endpoint at /mcp supporting JSON-RPC 2.0 initialize and tools/list.",
    });
  }

  // ---------------------------------------------------------------------------
  // Pillar 4: Payment & Fail-Closed Posture (25 pts)
  // ---------------------------------------------------------------------------
  let p4 = 0;
  const uniqueLeaks = Array.from(new Set(allBodyLeaks));

  if (uniqueLeaks.length === 0) {
    p4 += 7;
  } else {
    findings.push({
      id: "PAY-001",
      severity: "HIGH",
      category: "paymentAndFailClosed",
      title: "Internal stack trace or runtime error leakage detected",
      evidence: `Matched leak indicator(s): ${uniqueLeaks.join(", ")}.`,
      remediation: "Return sanitized structured error envelopes in production and never expose stack frames or internal file paths.",
    });
  }

  if (payment.executed) {
    if (payment.returned402) {
      p4 += 10;
    } else if (payment.statusCode !== null && payment.statusCode >= 200 && payment.statusCode < 300) {
      findings.push({
        id: "PAY-002",
        severity: "HIGH",
        category: "paymentAndFailClosed",
        title: "Advertised paid x402 resource returned 2xx without payment",
        evidence: `Unpaid ${payment.probedMethod} ${payment.probedUrl} returned HTTP ${payment.statusCode} instead of 402 Payment Required.`,
        remediation: "Enforce x402 payment middleware before handler execution so unpaid requests fail closed with HTTP 402.",
      });
    } else {
      findings.push({
        id: "PAY-003",
        severity: "HIGH",
        category: "paymentAndFailClosed",
        title: "Paid x402 resource did not return HTTP 402 Payment Required",
        evidence: `Unpaid ${payment.probedMethod} ${payment.probedUrl} returned ${payment.statusCode ?? payment.error ?? "error"}.`,
        remediation: "Return HTTP 402 Payment Required with valid x402 payment requirements for unpaid requests.",
      });
    }

    if (payment.returned402 && (payment.paymentHeaderPresent || payment.validPaymentBody)) {
      p4 += 8;
      if (!payment.paymentHeaderPresent) {
        findings.push({
          id: "PAY-004",
          severity: "LOW",
          category: "paymentAndFailClosed",
          title: "HTTP 402 response lacks PAYMENT-REQUIRED / X-PAYMENT header",
          evidence: "402 JSON body contains x402 accepts, but no PAYMENT-REQUIRED or X-PAYMENT response header was set.",
          remediation: "Include the standard PAYMENT-REQUIRED (or X-PAYMENT) header alongside the JSON 402 body for full v1/v2 client compatibility.",
        });
      }
    } else if (payment.returned402) {
      findings.push({
        id: "PAY-005",
        severity: "MEDIUM",
        category: "paymentAndFailClosed",
        title: "HTTP 402 response missing valid x402 payment instructions",
        evidence: `HTTP 402 from ${payment.probedUrl} lacked PAYMENT-REQUIRED/X-PAYMENT headers and x402 accepts body.`,
        remediation: "Return x402-compliant PAYMENT-REQUIRED headers and a structured accepts payload in HTTP 402 responses.",
      });
    }
  } else {
    findings.push({
      id: "PAY-006",
      severity: "MEDIUM",
      category: "paymentAndFailClosed",
      title: "HTTP 402 payment flow could not be verified",
      evidence: "No paid resource URL was discovered in /.well-known/x402.json to test unpaid HTTP 402 enforcement.",
      remediation: "Publish at least one paid resource in /.well-known/x402.json so automated evaluators can verify HTTP 402 fail-closed behavior.",
    });
  }

  const pillarScores: McpEvalPillarScores = {
    transportAndHeaders: Math.max(0, Math.min(25, p1)),
    discoveryAndMetadata: Math.max(0, Math.min(25, p2)),
    mcpSchemaQuality: Math.max(0, Math.min(25, p3)),
    paymentAndFailClosed: Math.max(0, Math.min(25, p4)),
  };

  const overallScore =
    pillarScores.transportAndHeaders +
    pillarScores.discoveryAndMetadata +
    pillarScores.mcpSchemaQuality +
    pillarScores.paymentAndFailClosed;

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.id.localeCompare(b.id);
  });

  return {
    pillarScores,
    overallScore,
    grade: scoreToGrade(overallScore),
    findings,
  };
}

// =============================================================================
// Public Entrypoint: runMcpSecurityEval
// =============================================================================

export async function runMcpSecurityEval(
  params: McpEvalInput,
  ctx?: McpEvalContext
): Promise<McpSecurityEvalResult> {
  const t0 = Date.now();
  const parsedInput = McpEvalRequestSchema.parse(params);

  // Strict SSRF + DNS-rebinding validation (blocks loopback, RFC 1918, link-local, metadata, ULA, IPv4-mapped IPv6)
  const validatedUrl = await assertSafePublicUrlWithDns(parsedInput.targetUrl, ctx?.dnsLookup);

  const requireHttps =
    ctx?.requireHttps ?? (process.env.NODE_ENV === "production" && !ctx?.allowHttp);
  if (requireHttps && validatedUrl.protocol !== "https:") {
    throw new SsrfBlockedError("HTTPS is required for targetUrl in production");
  }

  const origin = validatedUrl.origin;
  const probeOpts: ProbeFetchOptions = {
    timeoutMs: parsedInput.timeoutMs,
    fetchImpl: ctx?.fetchImpl,
    dnsLookup: ctx?.dnsLookup,
  };

  // Run Probes 1–4 in parallel with strict per-probe timeouts and bounded bodies
  const [transportRes, x402Res, standardsRes, mcpRes] = await Promise.all([
    runTransportProbe(validatedUrl, probeOpts),
    runX402DiscoveryProbe(origin, probeOpts),
    runStandardsDiscoveryProbe(origin, probeOpts),
    runMcpProtocolProbe(validatedUrl, parsedInput.tier, probeOpts),
  ]);

  // Run Probe 5 (1 unpaid probe to the first x402 resource, if discovered)
  const paymentRes = await runPaymentFlowProbe(x402Res.report, probeOpts);

  const allBodyLeaks = [
    ...transportRes.bodyLeaks,
    ...x402Res.bodyLeaks,
    ...standardsRes.bodyLeaks,
    ...mcpRes.bodyLeaks,
    ...paymentRes.bodyLeaks,
  ];

  const { pillarScores, overallScore, grade, findings } = evaluateAndScore({
    transport: transportRes.report,
    x402: x402Res.report,
    standards: standardsRes.report,
    mcp: mcpRes.report,
    payment: paymentRes.report,
    allBodyLeaks,
  });

  const publicBaseUrl = (ctx?.publicBaseUrl || "https://baseguard.xyz").replace(/\/+$/, "");
  const signer = ctx?.attestationSigner ?? createAttestationSigner(publicBaseUrl);
  const payTo = ctx?.payTo || ZERO_EVM_ADDRESS;
  const endpointPath = ctx?.endpointPath || MCP_SECURITY_EVAL_PATH;

  const summary = {
    criticalCount: findings.filter((f) => f.severity === "CRITICAL").length,
    highCount: findings.filter((f) => f.severity === "HIGH").length,
    mediumCount: findings.filter((f) => f.severity === "MEDIUM").length,
    lowCount: findings.filter((f) => f.severity === "LOW").length,
    infoCount: findings.filter((f) => f.severity === "INFO").length,
    totalFindings: findings.length,
  };

  const core: McpSecurityEvalCore = {
    evalId: `bg-mcpeval-${crypto.randomUUID()}`,
    schemaVersion: "1.0.0",
    methodologyVersion: MCP_EVAL_METHODOLOGY_VERSION,
    service: "mcp-security-eval",
    targetUrl: validatedUrl.toString(),
    targetOrigin: origin,
    tier: parsedInput.tier,
    evaluatedAt: new Date().toISOString(),
    totalLatencyMs: Date.now() - t0,
    overallScore,
    grade,
    pillarScores,
    summary,
    probes: {
      transportAndHeaders: transportRes.report,
      x402Discovery: x402Res.report,
      standardsDiscovery: standardsRes.report,
      mcpProtocol: mcpRes.report,
      paymentFlow: paymentRes.report,
    },
    findings,
    jwksUrl: `${publicBaseUrl}/.well-known/jwks.json`,
  };

  const ed25519Attestation = signer.signPayload(endpointPath, payTo, core);

  return {
    ...core,
    ed25519Attestation,
  };
}
