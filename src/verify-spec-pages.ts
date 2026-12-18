import { verifyReceiptInput } from "./alert-subscriptions.js";
import {
  verifyEd25519Attestation,
  type AttestationJwks,
  type Ed25519Attestation,
} from "./attestation.js";
import {
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PRICE_RANGE,
  CATALOG_PROTOCOL,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
} from "./catalog.js";
import { renderShell } from "./web.js";

/**
 * /verify — receipt & signed-report verification (same site shell).
 * Accepts every signed format BaseGuard issues:
 *  1. SignedReceipt (`x402-receipt-v1`) — direct, `{receipt}` wrapper,
 *     base64url string, or nested in a report / purchase envelope
 *     (`report.signedReceipt`, the $79 Signed Report).
 *  2. `ed25519Attestation` envelope on a paid API response payload.
 * Verification is against the published JWKS; a valid signature proves
 * BaseGuard issued exactly this payload — it does not certify a token safe.
 */

export interface VerifyAnyResult {
  valid: boolean;
  format: "signed-receipt" | "ed25519-attestation" | "unknown";
  kid?: string;
  keyStatus?: "active" | "retired";
  payloadHashValid: boolean;
  signatureValid: boolean;
  expired?: boolean;
  matchedEndpoint?: string;
  reason?: string;
  summary?: Record<string, unknown>;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function summarize(payload: unknown): Record<string, unknown> | undefined {
  const p = asRecord(payload);
  if (!p) return undefined;
  const audit = asRecord(p.audit) ?? p;
  const risk = asRecord(audit.risk);
  const target = asRecord(audit.target);
  const summary: Record<string, unknown> = {};
  for (const key of ["kind", "tier", "address", "chain", "payer", "paymentTxHash", "priceUsd", "deliveredAt"]) {
    if (p[key] !== undefined) summary[key] = p[key];
  }
  if (target?.address !== undefined) summary.targetAddress = target.address;
  if (risk?.score !== undefined) summary.riskScore = risk.score;
  if (risk?.verdict !== undefined) summary.verdict = risk.verdict;
  return Object.keys(summary).length > 0 ? summary : undefined;
}

export function verifyAnyInput(
  input: unknown,
  jwks: AttestationJwks,
  attestationCandidates: Array<{ endpoint: string; payTo: string }> = []
): VerifyAnyResult {
  // Unwrap {input: "<pasted JSON / base64url>"} from the /verify page.
  let candidate: unknown = input;
  const wrapper = asRecord(input);
  if (wrapper && typeof wrapper.input === "string") {
    candidate = wrapper.input;
  }
  if (typeof candidate === "string") {
    const trimmed = candidate.trim();
    if (trimmed.startsWith("{")) {
      try {
        candidate = JSON.parse(trimmed) as unknown;
      } catch {
        return {
          valid: false, format: "unknown", payloadHashValid: false, signatureValid: false,
          reason: "Input is not valid JSON",
        };
      }
    }
    // Non-JSON string: fall through to receipt verifier (base64url).
  }

  const obj = asRecord(candidate);
  if (obj) {
    // Report / purchase envelope carrying a signed receipt.
    const report = asRecord(obj.report);
    const nestedReceipt =
      asRecord(obj.signedReceipt) ?? (report ? asRecord(report.signedReceipt) : null);
    if (nestedReceipt) {
      const result = verifyReceiptInput(nestedReceipt, jwks);
      return {
        valid: result.valid, format: "signed-receipt", kid: result.kid,
        keyStatus: result.keyStatus, payloadHashValid: result.payloadHashValid,
        signatureValid: result.signatureValid, expired: result.expired,
        reason: result.reason, summary: summarize(nestedReceipt.payload),
      };
    }
    // Paid-response ed25519Attestation envelope.
    const attestation = asRecord(obj.ed25519Attestation);
    if (attestation) {
      const result = verifyEd25519Attestation(
        obj,
        attestation as Partial<Ed25519Attestation>,
        jwks,
        attestationCandidates
      );
      return {
        valid: result.valid, format: "ed25519-attestation", kid: result.kid,
        keyStatus: result.keyStatus, payloadHashValid: result.payloadHashValid,
        signatureValid: result.signatureValid, matchedEndpoint: result.matchedEndpoint,
        reason: result.reason, summary: summarize(obj),
      };
    }
  }

  // Direct SignedReceipt / {receipt} / base64url string.
  const receiptResult = verifyReceiptInput(candidate, jwks);
  if (receiptResult.reason !== "Malformed receipt claims" || obj?.receiptVersion !== undefined) {
    const receiptObj = asRecord(candidate);
    const payload = receiptObj?.payload ?? asRecord(receiptObj?.receipt)?.payload;
    return {
      valid: receiptResult.valid, format: "signed-receipt", kid: receiptResult.kid,
      keyStatus: receiptResult.keyStatus, payloadHashValid: receiptResult.payloadHashValid,
      signatureValid: receiptResult.signatureValid, expired: receiptResult.expired,
      reason: receiptResult.reason, summary: summarize(payload),
    };
  }
  return {
    valid: false, format: "unknown", payloadHashValid: false, signatureValid: false,
    reason:
      "Unrecognized format. Paste a Signed Report JSON (with signedReceipt), a SignedReceipt (x402-receipt-v1), a base64url receipt, or a paid API response with ed25519Attestation.",
  };
}

export function renderVerifyHtml(config: { publicBaseUrl: string; network?: string }): string {
  const base = config.publicBaseUrl.replace(/\/+$/, "");
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Verify</span>
      <h1>Verify a signed report or receipt — <em>without trusting us</em></h1>
      <p class="lead">Paste the JSON you received. We recompute the RFC 8785 (JCS) payload hash and check the Ed25519 signature against the public keyset at <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> — the same check you can run yourself from the <a href="/spec">spec</a>. A valid signature proves BaseGuard issued exactly this payload, unmodified. It does <b>not</b> certify any token as safe: scores are an uncalibrated rule rubric and unmeasured evidence layers stay labeled NOT_MEASURED.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>Ed25519</b> signatures</span>
        <span class="trust-badge"><b>RFC 8785</b> JCS hashing</span>
        <span class="trust-badge"><b>JWKS</b> public keys</span>
        <span class="trust-badge"><b>$79</b> Signed Report</span>
      </div>
    </section>
    <section class="card card-featured">
      <span class="cat-tag">Paste JSON</span>
      <h3>Signed Report, SignedReceipt, or attested API response</h3>
      <p class="muted">Accepted: the full $79 Signed Report purchase JSON (contains <code>report.signedReceipt</code>), a bare <code>x402-receipt-v1</code> SignedReceipt, a base64url receipt string, or any paid API response carrying <code>ed25519Attestation</code>. Nothing you paste is stored.</p>
      <textarea id="verifyInput" rows="12" spellcheck="false" placeholder='{"ok":true,"tier":"signed","report":{"signedReceipt":{...}}}' style="width:100%;box-sizing:border-box;background:#020604;color:var(--oat-cream);border:1px solid var(--border);border-radius:8px;padding:12px;font-family:var(--font-mono);font-size:0.82rem;"></textarea>
      <p><button id="verifyBtn" type="button">Verify signature</button></p>
      <pre id="verifyOut" hidden style="white-space:pre-wrap;word-break:break-word;"></pre>
    </section>
    <section class="card">
      <span class="cat-tag">Programmatic</span>
      <h3>Same check over HTTP</h3>
      <pre>curl -sS -X POST "${base}/api/v1/verify" \\
  -H "content-type: application/json" \\
  -d '{"input": "&lt;paste report / receipt JSON as a string&gt;"}'</pre>
      <p class="muted">Or POST the receipt/report object directly as the JSON body. Response: <code>{valid, format, kid, keyStatus, payloadHashValid, signatureValid, summary}</code>. Independent verification: fetch <a href="/.well-known/jwks.json">/.well-known/jwks.json</a>, canonicalize the payload with RFC 8785 JCS, compare its SHA-256 to <code>payloadHash</code>, then verify the Ed25519 signature over the canonical envelope — exact fields are in the <a href="/spec">spec library</a>. The older <a href="/verify-receipt">/verify-receipt</a> page remains available for shareable receipt links.</p>
    </section>
    <script>
      const $=id=>document.getElementById(id);
      $("verifyBtn").onclick=async()=>{
        const raw=$("verifyInput").value.trim();
        const out=$("verifyOut"); out.hidden=false;
        if(!raw){out.textContent="Paste a signed report or receipt JSON first.";return;}
        out.textContent="Verifying...";
        try{
          const r=await fetch("/api/v1/verify",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({input:raw})});
          const data=await r.json();
          out.textContent=(data.valid?"VALID — signature and payload hash verified.\\n":"INVALID — "+(data.reason||"verification failed")+"\\n")+JSON.stringify(data,null,2);
        }catch(e){out.textContent="Verification request failed: "+String(e);}
      };
    </script>`;
  return renderShell({
    title: "Verify Signed Report / Receipt — BaseGuard",
    description:
      "Verify a BaseGuard $79 Signed Report, x402-receipt-v1 SignedReceipt or Ed25519-attested API response against the public JWKS. RFC 8785 JCS + Ed25519.",
    canonicalUrl: `${base}/verify`,
    baseUrl: base,
    network: config.network ?? "base",
    jsonLd: [],
    bodyHtml,
  });
}

export function renderSpecHtml(config: { publicBaseUrl: string; network?: string }): string {
  const base = config.publicBaseUrl.replace(/\/+$/, "");
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Spec Library</span>
      <h1>Every BaseGuard machine spec, <em>in one place</em></h1>
      <p class="lead">BaseGuard v${CATALOG_VERSION}: ${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call ${CATALOG_PROTOCOL} APIs (${CATALOG_PRICE_RANGE}) and ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP tools for token-risk checks, plus a human report checkout ($29 Snapshot / $79 Signed, USDC on Base). This page is the index; each linked document is the live source of truth.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>${CATALOG_PAID_ENDPOINT_COUNT}</b> paid APIs</span>
        <span class="trust-badge"><b>${CATALOG_REMOTE_MCP_TOOL_COUNT}</b> MCP tools</span>
        <span class="trust-badge"><b>x402 v2</b> settlement</span>
        <span class="trust-badge"><b>Ed25519</b> receipts</span>
      </div>
    </section>
    <div class="grid">
      <section class="card">
        <span class="cat-tag">Agent discovery</span>
        <h3>Cards &amp; manifests</h3>
        <p class="muted">
          <a href="/.well-known/agent.json">/.well-known/agent.json</a> (A2A / ERC-8004 agent card, payment.version 2)<br>
          <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> (alias)<br>
          <a href="/.well-known/x402">/.well-known/x402</a> (x402 discovery + endpoint pricing)<br>
          <a href="/.well-known/mcp/server-card.json">/.well-known/mcp/server-card.json</a> (MCP server card)<br>
          <a href="/.well-known/api-catalog">/.well-known/api-catalog</a> (RFC 9727 linkset)<br>
          <a href="/api/v1/bazaar.json">/api/v1/bazaar.json</a> (Bazaar manifest)
        </p>
      </section>
      <section class="card">
        <span class="cat-tag">LLM reference</span>
        <h3>llms.txt &amp; skill</h3>
        <p class="muted">
          <a href="/llms.txt">/llms.txt</a> — endpoints, prices, report checkout, honesty rules<br>
          <a href="/llms-full.txt">/llms-full.txt</a> — full machine reference<br>
          <a href="/skill.md">/skill.md</a> — coding-agent skill + install<br>
          <a href="/openapi.json">/openapi.json</a> — OpenAPI 3.1 for every route
        </p>
      </section>
      <section class="card">
        <span class="cat-tag">Keys &amp; receipts</span>
        <h3>Ed25519 verification</h3>
        <p class="muted">
          <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> — public signing keys (active + retired)<br>
          <a href="/verify">/verify</a> — paste-and-verify page · <code>POST /api/v1/verify</code><br>
          <a href="/verify-receipt">/verify-receipt</a> — shareable receipt links
        </p>
      </section>
    </div>
    <section class="card card-featured">
      <span class="cat-tag">Report checkout</span>
      <h3>$29 Snapshot / $79 Signed Report (USDC on Base)</h3>
      <p class="muted">Free headline preview: <code>POST /api/v1/report/preview</code> with <code>{"address":"0x...","chain":"base"}</code>. Purchase: pay USDC on Base to the address shown on <a href="/report">/report</a>, sign <code>BaseGuard Report &lt;tier&gt; &lt;address-lowercase&gt;: &lt;txHash-lowercase&gt;</code> with the paying wallet (EIP-191), then <code>POST /api/v1/report/purchase</code> with <code>{"tier":"snapshot"|"signed","address":"0x...","chain":"base","txHash":"0x...","signature":"0x..."}</code>. The report is generated and stored bound to the payment tx before the payment is settled as redeemed: a generation failure does not burn the tx (retry the same request), and a retry after success returns the same stored report. Partner attribution rides <code>?ref=&lt;code&gt;</code> (see <a href="/partners">/partners</a>).</p>
    </section>
    <section class="card">
      <span class="cat-tag">Receipt format</span>
      <h3>x402-receipt-v1 (Signed Report)</h3>
      <p class="muted">The $79 Signed Report embeds <code>report.signedReceipt</code>: <code>{receiptVersion:"x402-receipt-v1", alg:"EdDSA", kid, iss, sub, iat, exp, jti, canonicalization:"RFC8785-JCS", signingKeySeparateFromPayTo:true, payloadHash, payload, signature}</code>. <code>payloadHash</code> is the hex SHA-256 of the RFC 8785 JCS canonicalization of <code>payload</code> (kind, tier, address, chain, payer, payment tx, price, deliveredAt, full audit). <code>signature</code> is base64url Ed25519 over the JCS canonicalization of the envelope without <code>payload</code>/<code>signature</code>. Paid API responses instead carry <code>ed25519Attestation</code> <code>{algorithm, canonicalization, keyId, signedAt, payloadHash, signature, verifyUrl}</code> over the response payload. Verify either at <a href="/verify">/verify</a>.</p>
    </section>
    <section class="card">
      <span class="cat-tag">Scoring honesty</span>
      <h3>Uncalibrated rubric, NOT_MEASURED labels</h3>
      <p class="muted">Risk score <code>S = min(100, sum(w_i * signal_i))</code>, thresholds <code>0-19 SAFE</code>, <code>20-44 CAUTION</code>, <code>45-69 HIGH_RISK</code>, <code>70-100 CRITICAL</code>. Scores are a deterministic, <b>uncalibrated</b> rule rubric — not a measured probability of loss. Fields named like probabilities or win-rates (<code>revertProbability</code>, <code>estimatedWinRatePct</code>, <code>confidenceScore</code>) are evidence-coverage heuristics; calibration status <b>NOT_MEASURED</b>. Evidence layers that could not run are labeled <code>NOT_MEASURED</code> with <code>dataCompleteness</code> counts instead of being assumed clean. A SAFE verdict means no scored risk evidence fired in the layers that ran — never a safety certification. Methodology: <a href="/methodology">/methodology</a> · public ledger: <a href="/ledger">/ledger</a>.</p>
    </section>
    <section class="card">
      <span class="cat-tag">Payment rails</span>
      <h3>How agents and humans pay</h3>
      <p class="muted">Agents: ${CATALOG_PROTOCOL} exact scheme, USDC on Base (EIP-3009) as the primary rail, additional settlement networks advertised in each 402 response, native ETH/WETH via <code>X-PAYMENT-ETH-TX</code>, and prepaid API-key credits (<a href="/credits">/credits</a>). Humans: report checkout in USDC on Base (<a href="/report">/report</a>); Telegram Pro via Telegram Stars in-bot — the bot never sells digital goods for USDC inside Telegram, group scans link out to the web report. Unpaid probes return HTTP 402 with payment terms; <code>Idempotency-Key</code> replays a paid response without double-charging.</p>
    </section>`;
  return renderShell({
    title: "Spec Library — BaseGuard",
    description:
      "BaseGuard machine specs in one place: agent card, llms.txt, OpenAPI, x402 discovery, MCP server card, JWKS, signed-receipt format, report checkout and scoring honesty rules.",
    canonicalUrl: `${base}/spec`,
    baseUrl: base,
    network: config.network ?? "base",
    jsonLd: [],
    bodyHtml,
  });
}
