import {
  verifySignedReceipt,
  type AttestationJwks,
  type ReceiptVerificationResult,
  type SignedReceipt,
  type VerifyReceiptOptions,
} from "./attestation.js";

const DEFAULT_PUBLIC_BASE_URL = "https://baseguard.xyz";
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

// ============================================================================
// 1. Alert Subscription Tiers & Store (Ü1)
// ============================================================================

export type AlertSubscriptionTierId = "alerts_19" | "alerts_29";

export interface AlertSubscriptionTier {
  id: AlertSubscriptionTierId;
  name: string;
  priceUsdPerMonth: number;
  priceMicroUsdPerMonth: number;
  maxTargets: number;
  maxAlertsPerDay: number;
}

export const ALERT_SUBSCRIPTION_TIERS: Readonly<
  Record<AlertSubscriptionTierId, AlertSubscriptionTier>
> = Object.freeze({
  alerts_19: Object.freeze({
    id: "alerts_19",
    name: "Alerts Starter ($19/mo)",
    priceUsdPerMonth: 19,
    priceMicroUsdPerMonth: 19_000_000,
    maxTargets: 5,
    maxAlertsPerDay: 20,
  }),
  alerts_29: Object.freeze({
    id: "alerts_29",
    name: "Alerts Pro ($29/mo)",
    priceUsdPerMonth: 29,
    priceMicroUsdPerMonth: 29_000_000,
    maxTargets: 25,
    maxAlertsPerDay: 100,
  }),
});

export interface QuietHoursUtc {
  /** Inclusive start hour in UTC (0-23). */
  startHour: number;
  /** Exclusive end hour in UTC (0-23). Supports wrap-around overnight windows (e.g. 22 -> 7). */
  endHour: number;
}

export interface ActivateSubscriptionInput {
  userId: string;
  tierId: AlertSubscriptionTierId;
  quietHoursUtc?: QuietHoursUtc;
  nowUtc?: Date;
}

export interface AlertSubscriptionRecord {
  userId: string;
  tierId: AlertSubscriptionTierId;
  active: boolean;
  watchedTargets: string[];
  quietHoursUtc?: QuietHoursUtc;
  activatedAt: string;
  updatedAt: string;
  dailyDeliveryCounts: Record<string, number>;
}

export type AddWatchTargetFailureReason =
  | "INACTIVE"
  | "INVALID_TARGET"
  | "DUPLICATE_TARGET"
  | "TARGET_LIMIT_REACHED";

export interface AddWatchTargetResult {
  ok: boolean;
  target?: string;
  count: number;
  maxTargets: number;
  reason?: AddWatchTargetFailureReason;
}

export type AlertDeliveryBlockReason = "INACTIVE" | "DAILY_CAP_REACHED" | "QUIET_HOURS";

export interface AlertDeliveryDecision {
  allowed: boolean;
  reason?: AlertDeliveryBlockReason;
  dailyLimit?: number;
  deliveredToday?: number;
  remainingToday?: number;
  utcDay?: string;
}

export interface AlertDeliveryRecordResult extends AlertDeliveryDecision {
  recorded: boolean;
}

function normalizeUserId(userId: string): string {
  return userId.trim();
}

function normalizeWatchTarget(addressOrToken: string): string {
  const trimmed = addressOrToken.trim();
  if (!trimmed) return "";
  return EVM_ADDRESS_RE.test(trimmed) ? trimmed.toLowerCase() : trimmed;
}

function validateQuietHours(quietHoursUtc?: QuietHoursUtc): QuietHoursUtc | undefined {
  if (!quietHoursUtc) return undefined;
  const { startHour, endHour } = quietHoursUtc;
  if (
    !Number.isInteger(startHour) ||
    !Number.isInteger(endHour) ||
    startHour < 0 ||
    startHour > 23 ||
    endHour < 0 ||
    endHour > 23
  ) {
    throw new Error("quietHoursUtc startHour and endHour must be integers between 0 and 23");
  }
  return { startHour, endHour };
}

export function isWithinQuietHoursUtc(quietHoursUtc: QuietHoursUtc, nowUtc: Date): boolean {
  const { startHour, endHour } = quietHoursUtc;
  if (startHour === endHour) return false;
  const hour = nowUtc.getUTCHours();
  if (startHour < endHour) {
    return hour >= startHour && hour < endHour;
  }
  // Overnight wrap-around window, e.g. 22:00 UTC -> 07:00 UTC
  return hour >= startHour || hour < endHour;
}

function utcDayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function cloneSubscription(record: AlertSubscriptionRecord): AlertSubscriptionRecord {
  return {
    ...record,
    watchedTargets: [...record.watchedTargets],
    quietHoursUtc: record.quietHoursUtc ? { ...record.quietHoursUtc } : undefined,
    dailyDeliveryCounts: { ...record.dailyDeliveryCounts },
  };
}

export class AlertSubscriptionStore {
  private readonly subscriptions = new Map<string, AlertSubscriptionRecord>();

  activateSubscription(input: ActivateSubscriptionInput): AlertSubscriptionRecord {
    const userId = normalizeUserId(input.userId);
    if (!userId) {
      throw new Error("userId is required");
    }

    const tier = ALERT_SUBSCRIPTION_TIERS[input.tierId];
    if (!tier) {
      throw new Error(`Unsupported alert subscription tier: ${String(input.tierId)}`);
    }

    const quietHoursUtc = validateQuietHours(input.quietHoursUtc);
    const nowIso = (input.nowUtc ?? new Date()).toISOString();
    const existing = this.subscriptions.get(userId);

    if (existing) {
      existing.tierId = tier.id;
      existing.active = true;
      existing.quietHoursUtc = quietHoursUtc;
      existing.updatedAt = nowIso;
      return cloneSubscription(existing);
    }

    const created: AlertSubscriptionRecord = {
      userId,
      tierId: tier.id,
      active: true,
      watchedTargets: [],
      quietHoursUtc,
      activatedAt: nowIso,
      updatedAt: nowIso,
      dailyDeliveryCounts: {},
    };
    this.subscriptions.set(userId, created);
    return cloneSubscription(created);
  }

  deactivateSubscription(userId: string, nowUtc: Date = new Date()): boolean {
    const record = this.subscriptions.get(normalizeUserId(userId));
    if (!record) return false;
    record.active = false;
    record.updatedAt = nowUtc.toISOString();
    return true;
  }

  getSubscription(userId: string): AlertSubscriptionRecord | undefined {
    const record = this.subscriptions.get(normalizeUserId(userId));
    return record ? cloneSubscription(record) : undefined;
  }

  setQuietHours(
    userId: string,
    quietHoursUtc?: QuietHoursUtc,
    nowUtc: Date = new Date(),
  ): AlertSubscriptionRecord | undefined {
    const record = this.subscriptions.get(normalizeUserId(userId));
    if (!record) return undefined;
    record.quietHoursUtc = validateQuietHours(quietHoursUtc);
    record.updatedAt = nowUtc.toISOString();
    return cloneSubscription(record);
  }

  addWatchTarget(userId: string, addressOrToken: string): AddWatchTargetResult {
    const record = this.subscriptions.get(normalizeUserId(userId));
    if (!record || !record.active) {
      return {
        ok: false,
        count: record?.watchedTargets.length ?? 0,
        maxTargets: record ? ALERT_SUBSCRIPTION_TIERS[record.tierId].maxTargets : 0,
        reason: "INACTIVE",
      };
    }

    const tier = ALERT_SUBSCRIPTION_TIERS[record.tierId];
    const normalized = normalizeWatchTarget(addressOrToken);
    if (!normalized) {
      return {
        ok: false,
        count: record.watchedTargets.length,
        maxTargets: tier.maxTargets,
        reason: "INVALID_TARGET",
      };
    }

    if (record.watchedTargets.includes(normalized)) {
      return {
        ok: false,
        target: normalized,
        count: record.watchedTargets.length,
        maxTargets: tier.maxTargets,
        reason: "DUPLICATE_TARGET",
      };
    }

    if (record.watchedTargets.length >= tier.maxTargets) {
      return {
        ok: false,
        target: normalized,
        count: record.watchedTargets.length,
        maxTargets: tier.maxTargets,
        reason: "TARGET_LIMIT_REACHED",
      };
    }

    record.watchedTargets.push(normalized);
    record.updatedAt = new Date().toISOString();

    return {
      ok: true,
      target: normalized,
      count: record.watchedTargets.length,
      maxTargets: tier.maxTargets,
    };
  }

  removeWatchTarget(userId: string, addressOrToken: string): boolean {
    const record = this.subscriptions.get(normalizeUserId(userId));
    if (!record) return false;
    const normalized = normalizeWatchTarget(addressOrToken);
    const idx = record.watchedTargets.indexOf(normalized);
    if (idx === -1) return false;
    record.watchedTargets.splice(idx, 1);
    record.updatedAt = new Date().toISOString();
    return true;
  }

  canDeliverAlert(userId: string, nowUtc: Date = new Date()): AlertDeliveryDecision {
    const record = this.subscriptions.get(normalizeUserId(userId));
    if (!record || !record.active) {
      return { allowed: false, reason: "INACTIVE" };
    }

    const tier = ALERT_SUBSCRIPTION_TIERS[record.tierId];
    const day = utcDayKey(nowUtc);
    const deliveredToday = record.dailyDeliveryCounts[day] ?? 0;
    const remainingToday = Math.max(0, tier.maxAlertsPerDay - deliveredToday);

    if (deliveredToday >= tier.maxAlertsPerDay) {
      return {
        allowed: false,
        reason: "DAILY_CAP_REACHED",
        dailyLimit: tier.maxAlertsPerDay,
        deliveredToday,
        remainingToday: 0,
        utcDay: day,
      };
    }

    if (record.quietHoursUtc && isWithinQuietHoursUtc(record.quietHoursUtc, nowUtc)) {
      return {
        allowed: false,
        reason: "QUIET_HOURS",
        dailyLimit: tier.maxAlertsPerDay,
        deliveredToday,
        remainingToday,
        utcDay: day,
      };
    }

    return {
      allowed: true,
      dailyLimit: tier.maxAlertsPerDay,
      deliveredToday,
      remainingToday,
      utcDay: day,
    };
  }

  recordAlertDelivered(userId: string, nowUtc: Date = new Date()): AlertDeliveryRecordResult {
    const decision = this.canDeliverAlert(userId, nowUtc);
    if (!decision.allowed) {
      return { ...decision, recorded: false };
    }

    const record = this.subscriptions.get(normalizeUserId(userId))!;
    const tier = ALERT_SUBSCRIPTION_TIERS[record.tierId];
    const day = decision.utcDay ?? utcDayKey(nowUtc);
    const nextCount = (record.dailyDeliveryCounts[day] ?? 0) + 1;
    record.dailyDeliveryCounts[day] = nextCount;
    record.updatedAt = nowUtc.toISOString();

    return {
      allowed: true,
      recorded: true,
      dailyLimit: tier.maxAlertsPerDay,
      deliveredToday: nextCount,
      remainingToday: Math.max(0, tier.maxAlertsPerDay - nextCount),
      utcDay: day,
    };
  }
}

// ============================================================================
// 2. Shareable Signed Report Verification Page & Receipt Verification Helper
// ============================================================================

export function decodeBase64UrlReceipt(encoded: string): SignedReceipt | null {
  const trimmed = encoded.trim();
  if (!trimmed) return null;
  try {
    const decoded = Buffer.from(trimmed, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(decoded);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as SignedReceipt;
  } catch {
    return null;
  }
}

export function encodeBase64UrlReceipt(receipt: SignedReceipt): string {
  return Buffer.from(JSON.stringify(receipt), "utf8").toString("base64url");
}

/**
 * Verifies a receipt provided as a `SignedReceipt` object, `{ receipt }` wrapper,
 * raw JSON string, or base64url-encoded JSON string against the published JWKS.
 */
export function verifyReceiptInput(
  input: unknown,
  jwks: AttestationJwks,
  options?: VerifyReceiptOptions,
): ReceiptVerificationResult {
  let candidate: unknown = input;

  if (
    candidate &&
    typeof candidate === "object" &&
    !Array.isArray(candidate) &&
    "receipt" in (candidate as Record<string, unknown>) &&
    !("receiptVersion" in (candidate as Record<string, unknown>))
  ) {
    candidate = (candidate as Record<string, unknown>).receipt;
  }

  if (typeof candidate === "string") {
    const trimmed = candidate.trim();
    if (!trimmed) {
      return {
        valid: false,
        payloadHashValid: false,
        signatureValid: false,
        expired: false,
        reason: "Empty receipt payload",
      };
    }

    if (trimmed.startsWith("{")) {
      try {
        candidate = JSON.parse(trimmed);
      } catch {
        return {
          valid: false,
          payloadHashValid: false,
          signatureValid: false,
          expired: false,
          reason: "Invalid receipt JSON",
        };
      }
    } else {
      const decoded = decodeBase64UrlReceipt(trimmed);
      if (!decoded) {
        return {
          valid: false,
          payloadHashValid: false,
          signatureValid: false,
          expired: false,
          reason: "Invalid base64url receipt encoding",
        };
      }
      candidate = decoded;
    }
  }

  return verifySignedReceipt(candidate as SignedReceipt, jwks, options);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function normalizeBaseUrl(publicBaseUrl: string): string {
  const trimmed = publicBaseUrl.trim().replace(/\/+$/, "");
  return trimmed || DEFAULT_PUBLIC_BASE_URL;
}

/**
 * Renders the standalone dark HTML verification page for `GET /verify-receipt`.
 * Supports pasting raw SignedReceipt JSON or opening a shareable `?receipt=<base64url>` link,
 * and verifies independently against `/.well-known/jwks.json` via `POST /api/v1/verify-receipt`.
 */
export function renderVerifyReceiptPageHtml(publicBaseUrl: string = DEFAULT_PUBLIC_BASE_URL): string {
  const baseUrl = normalizeBaseUrl(publicBaseUrl);
  const safeBaseUrl = escapeHtml(baseUrl);
  const jwksUrl = `${baseUrl}/.well-known/jwks.json`;
  const safeJwksUrl = escapeHtml(jwksUrl);
  const verifyApiPath = "/api/v1/verify-receipt";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Verify Signed Receipt — BaseGuard</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0a0d14; color: #e6edf3; line-height: 1.6; }
    .wrap { max-width: 880px; margin: 0 auto; padding: 44px 24px 72px; }
    .nav { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 28px; font-size: 14px; }
    .nav a { color: #79c0ff; text-decoration: none; }
    .nav a:hover { text-decoration: underline; }
    h1 { font-size: 30px; margin: 0 0 8px; color: #ffffff; }
    .sub { color: #8b949e; margin: 0 0 24px; font-size: 15px; }
    .card { background: #111622; border: 1px solid #21262d; border-radius: 12px; padding: 20px; margin: 18px 0; }
    label { display: block; font-size: 13px; font-weight: 600; color: #c9d1d9; margin-bottom: 8px; }
    textarea { width: 100%; min-height: 220px; background: #0d1117; color: #e6edf3; border: 1px solid #30363d; border-radius: 8px; padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 13px; resize: vertical; }
    textarea:focus { outline: none; border-color: #58a6ff; }
    .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
    button { border: 1px solid #30363d; border-radius: 8px; padding: 10px 16px; font-size: 14px; font-weight: 600; cursor: pointer; background: #21262d; color: #f0f6fc; }
    button.primary { background: #238636; border-color: #2ea043; color: #ffffff; }
    button.primary:hover { background: #2ea043; }
    button:hover { background: #30363d; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; }
    .badge.valid { background: rgba(46, 160, 67, 0.18); color: #3fb950; border: 1px solid rgba(63, 185, 80, 0.45); }
    .badge.invalid { background: rgba(248, 81, 73, 0.18); color: #f85149; border: 1px solid rgba(248, 81, 73, 0.45); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-top: 14px; }
    .kv { background: #0d1117; border: 1px solid #21262d; border-radius: 8px; padding: 10px 12px; }
    .kv .k { font-size: 11px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.04em; }
    .kv .v { font-size: 13px; color: #f0f6fc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin-top: 4px; word-break: break-all; }
    pre { background: #0d1117; border: 1px solid #21262d; border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; color: #c9d1d9; }
    code { background: #161b22; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #a5d6ff; }
    .muted { color: #8b949e; font-size: 13px; }
    .hidden { display: none; }
    .footer { margin-top: 40px; padding-top: 18px; border-top: 1px solid #21262d; font-size: 13px; color: #8b949e; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/">BaseGuard Home</a>
      <a href="/radar">Radar</a>
      <a href="/ledger">Public Ledger</a>
      <a href="/verify-receipt">Verify Receipt</a>
      <a href="/.well-known/jwks.json">JWKS</a>
      <a href="/security-audit">Security Audit</a>
    </nav>

    <h1>Verify Signed Report Receipt</h1>
    <p class="sub">
      Independently verify any BaseGuard Ed25519 signed receipt (<code>x402-receipt-v1</code>, RFC 8785 JCS)
      against the published public keyset at <a href="${safeJwksUrl}" style="color:#79c0ff;"><code>${safeJwksUrl}</code></a>.
    </p>

    <div class="card">
      <label for="receipt-input">SignedReceipt JSON (or open with <code>?receipt=&lt;base64url&gt;</code>)</label>
      <textarea id="receipt-input" spellcheck="false" placeholder='{"receiptVersion":"x402-receipt-v1","alg":"EdDSA","kid":"baseguard-ed25519-...","payload":{...},"signature":"..."}'></textarea>
      <div class="actions">
        <button id="verify-btn" class="primary" type="button">Verify Receipt</button>
        <button id="share-btn" type="button">Copy Shareable Link</button>
        <button id="clear-btn" type="button">Clear</button>
      </div>
      <p id="status-note" class="muted" style="margin: 12px 0 0;"></p>
    </div>

    <div id="result-card" class="card hidden" aria-live="polite">
      <div style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
        <strong style="font-size:16px;">Verification Result</strong>
        <span id="result-badge" class="badge"></span>
      </div>
      <p id="result-reason" class="muted" style="margin: 10px 0 0;"></p>
      <div class="grid">
        <div class="kv"><div class="k">Key ID (kid)</div><div class="v" id="res-kid">—</div></div>
        <div class="kv"><div class="k">Key Status</div><div class="v" id="res-key-status">—</div></div>
        <div class="kv"><div class="k">Payload Hash (JCS)</div><div class="v" id="res-hash">—</div></div>
        <div class="kv"><div class="k">Ed25519 Signature</div><div class="v" id="res-sig">—</div></div>
        <div class="kv"><div class="k">Expired</div><div class="v" id="res-exp">—</div></div>
      </div>
      <div id="payload-section" class="hidden" style="margin-top: 16px;">
        <label>Verified Payload</label>
        <pre id="res-payload"></pre>
      </div>
    </div>

    <div class="card">
      <strong>Independent CLI / Programmatic Verification</strong>
      <p class="muted" style="margin: 8px 0 10px;">
        Fetch public Ed25519 keys directly from <code>${safeJwksUrl}</code> or submit the receipt to
        <code>POST ${safeBaseUrl}${verifyApiPath}</code>.
      </p>
      <pre>curl -sS -X POST "${safeBaseUrl}${verifyApiPath}" \\
  -H "content-type: application/json" \\
  -d '{"receipt": &lt;SignedReceipt JSON&gt;}'</pre>
    </div>

    <div class="footer">
      BaseGuard · Cryptographic Receipt Verifier · <a href="${safeBaseUrl}" style="color:#79c0ff;">${safeBaseUrl}</a>
    </div>
  </div>

  <script>
    (function () {
      const VERIFY_API = "${verifyApiPath}";
      const inputEl = document.getElementById("receipt-input");
      const verifyBtn = document.getElementById("verify-btn");
      const shareBtn = document.getElementById("share-btn");
      const clearBtn = document.getElementById("clear-btn");
      const statusNote = document.getElementById("status-note");
      const resultCard = document.getElementById("result-card");
      const resultBadge = document.getElementById("result-badge");
      const resultReason = document.getElementById("result-reason");
      const resKid = document.getElementById("res-kid");
      const resKeyStatus = document.getElementById("res-key-status");
      const resHash = document.getElementById("res-hash");
      const resSig = document.getElementById("res-sig");
      const resExp = document.getElementById("res-exp");
      const payloadSection = document.getElementById("payload-section");
      const resPayload = document.getElementById("res-payload");

      function fromBase64Url(str) {
        const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return new TextDecoder().decode(bytes);
      }

      function toBase64Url(str) {
        const bytes = new TextEncoder().encode(str);
        let binary = "";
        for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
      }

      function renderResult(data, parsedReceipt) {
        resultCard.classList.remove("hidden");
        const ok = Boolean(data && data.valid);
        resultBadge.textContent = ok ? "VALID SIGNATURE" : "INVALID / TAMPERED";
        resultBadge.className = "badge " + (ok ? "valid" : "invalid");
        resultReason.textContent = ok
          ? "Ed25519 signature and RFC 8785 JCS payload hash verified against /.well-known/jwks.json."
          : (data && data.reason ? data.reason : "Verification failed.");
        resKid.textContent = data && data.kid ? String(data.kid) : "—";
        resKeyStatus.textContent = data && data.keyStatus ? String(data.keyStatus) : "—";
        resHash.textContent = data && data.payloadHashValid ? "PASS" : "FAIL";
        resSig.textContent = data && data.signatureValid ? "PASS" : "FAIL";
        resExp.textContent = data && data.expired ? "YES" : "NO";
        if (parsedReceipt && typeof parsedReceipt === "object" && "payload" in parsedReceipt) {
          payloadSection.classList.remove("hidden");
          resPayload.textContent = JSON.stringify(parsedReceipt.payload, null, 2);
        } else {
          payloadSection.classList.add("hidden");
          resPayload.textContent = "";
        }
      }

      async function verifyCurrent() {
        const raw = inputEl.value.trim();
        if (!raw) {
          statusNote.textContent = "Paste a SignedReceipt JSON object first.";
          return;
        }
        let parsed = null;
        try {
          parsed = JSON.parse(raw);
        } catch {
          renderResult({
            valid: false,
            payloadHashValid: false,
            signatureValid: false,
            expired: false,
            reason: "Input is not valid JSON."
          }, null);
          return;
        }

        statusNote.textContent = "Verifying against " + VERIFY_API + " ...";
        try {
          const resp = await fetch(VERIFY_API, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ receipt: parsed })
          });
          const data = await resp.json();
          statusNote.textContent = "";
          renderResult(data, parsed);
        } catch (err) {
          statusNote.textContent = "Verification request failed: " + (err && err.message ? err.message : String(err));
        }
      }

      verifyBtn.addEventListener("click", verifyCurrent);

      shareBtn.addEventListener("click", async () => {
        const raw = inputEl.value.trim();
        if (!raw) {
          statusNote.textContent = "Paste a SignedReceipt JSON first to build a shareable link.";
          return;
        }
        try {
          const compact = JSON.stringify(JSON.parse(raw));
          const url = new URL(window.location.href);
          url.searchParams.set("receipt", toBase64Url(compact));
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(url.toString());
            statusNote.textContent = "Shareable verification link copied to clipboard.";
          } else {
            statusNote.textContent = url.toString();
          }
        } catch {
          statusNote.textContent = "Cannot create shareable link: input is not valid JSON.";
        }
      });

      clearBtn.addEventListener("click", () => {
        inputEl.value = "";
        statusNote.textContent = "";
        resultCard.classList.add("hidden");
      });

      const params = new URLSearchParams(window.location.search);
      const encoded = params.get("receipt");
      if (encoded) {
        try {
          const decoded = fromBase64Url(encoded);
          const parsed = JSON.parse(decoded);
          inputEl.value = JSON.stringify(parsed, null, 2);
          void verifyCurrent();
        } catch {
          statusNote.textContent = "Could not decode ?receipt= query parameter.";
        }
      }
    })();
  </script>
</body>
</html>`;
}

// ============================================================================
// 3. Abuse-Proof Referral Credit Policy
// ============================================================================

export const MAX_COMBINED_DISCOUNT_PCT = 25;
export const DEFAULT_REFERRAL_REBATE_PCT = 10;

export type ReferralRecipientType = "human" | "organization" | "agent";

export type ReferralRejectionReason =
  | "AGENT_REFERRAL_DISABLED"
  | "SELF_REFERRAL_BLOCKED"
  | "NO_CONSUMED_PAID_USAGE"
  | "DISCOUNT_CAP_REACHED"
  | "INVALID_INPUT";

export interface ReferralRebateInput {
  referrerId: string;
  refereeId: string;
  referrerWallet?: string;
  refereeWallet?: string;
  recipientType: ReferralRecipientType;
  /** Paid usage actually consumed in micro-USD (1 USD = 1_000_000 micro-USD). */
  consumedPaidMicroUsd: number;
  /** Unconsumed prepaid topup (informational only — never earns a rebate). */
  unconsumedTopupMicroUsd?: number;
  /** Requested referral rebate percentage (defaults to 10%). */
  referralRebatePct?: number;
  /** Existing promo or tier discount percentage already applied (defaults to 0%). */
  existingDiscountPct?: number;
}

export interface ReferralRebateDecision {
  eligible: boolean;
  reason?: ReferralRejectionReason;
  rebateMicroUsd: number;
  rebateUsd: string;
  effectiveRebatePct: number;
  combinedDiscountPct: number;
  withdrawable: false;
  creditType: "service_credit";
}

function normalizeIdentity(value?: string): string {
  return (value ?? "").trim().toLowerCase();
}

function formatMicroUsd(microUsd: number): string {
  return (microUsd / 1_000_000).toFixed(6);
}

function rejectedReferral(
  reason: ReferralRejectionReason,
  combinedDiscountPct = 0,
): ReferralRebateDecision {
  return {
    eligible: false,
    reason,
    rebateMicroUsd: 0,
    rebateUsd: "0.000000",
    effectiveRebatePct: 0,
    combinedDiscountPct,
    withdrawable: false,
    creditType: "service_credit",
  };
}

/**
 * Evaluates a referral rebate under strict anti-abuse rules:
 * - Zero per-signup bounty and zero rebate on unconsumed topups (requires `consumedPaidMicroUsd > 0`).
 * - Agent-side referrals (`recipientType === "agent"`) are strictly disabled.
 * - Self-referrals (matching user IDs or normalized wallet addresses) are strictly blocked.
 * - Total combined discount (existing promo/tier + referral rebate) is strictly capped at <= 25%.
 * - All rebates are non-withdrawable service credit (`withdrawable: false`).
 */
export function evaluateReferralRebate(input: ReferralRebateInput): ReferralRebateDecision {
  const referrerId = normalizeIdentity(input.referrerId);
  const refereeId = normalizeIdentity(input.refereeId);
  const referrerWallet = normalizeIdentity(input.referrerWallet);
  const refereeWallet = normalizeIdentity(input.refereeWallet);

  if (!referrerId || !refereeId) {
    return rejectedReferral("INVALID_INPUT");
  }

  // Rule 1: No agent-side referral bounty
  if (input.recipientType === "agent") {
    return rejectedReferral("AGENT_REFERRAL_DISABLED");
  }

  // Rule 2: Block self-referral via ID match, wallet match, or cross-identity match
  const isSelfReferral =
    referrerId === refereeId ||
    (Boolean(referrerWallet) && Boolean(refereeWallet) && referrerWallet === refereeWallet) ||
    (Boolean(referrerWallet) && referrerWallet === refereeId) ||
    (Boolean(refereeWallet) && refereeWallet === referrerId);

  if (isSelfReferral) {
    return rejectedReferral("SELF_REFERRAL_BLOCKED");
  }

  // Rule 3: Validate discount parameters
  const existingDiscountPct = input.existingDiscountPct ?? 0;
  const requestedRebatePct = input.referralRebatePct ?? DEFAULT_REFERRAL_REBATE_PCT;

  if (
    !Number.isFinite(existingDiscountPct) ||
    existingDiscountPct < 0 ||
    !Number.isFinite(requestedRebatePct) ||
    requestedRebatePct < 0
  ) {
    return rejectedReferral("INVALID_INPUT");
  }

  // Rule 4: Rebate applies ONLY to consumed paid usage (zero per-signup / unconsumed topup reward)
  if (!Number.isFinite(input.consumedPaidMicroUsd) || input.consumedPaidMicroUsd <= 0) {
    return rejectedReferral(
      "NO_CONSUMED_PAID_USAGE",
      Math.min(MAX_COMBINED_DISCOUNT_PCT, existingDiscountPct),
    );
  }

  // Rule 5: Enforce strict <= 25% combined discount cap
  const remainingHeadroomPct = Math.max(0, MAX_COMBINED_DISCOUNT_PCT - existingDiscountPct);
  if (remainingHeadroomPct <= 0 || requestedRebatePct === 0) {
    return rejectedReferral(
      "DISCOUNT_CAP_REACHED",
      Math.min(MAX_COMBINED_DISCOUNT_PCT, existingDiscountPct),
    );
  }

  const effectiveRebatePct = Math.min(requestedRebatePct, remainingHeadroomPct);
  const combinedDiscountPct = Math.min(
    MAX_COMBINED_DISCOUNT_PCT,
    existingDiscountPct + effectiveRebatePct,
  );
  const rebateMicroUsd = Math.floor((input.consumedPaidMicroUsd * effectiveRebatePct) / 100);

  return {
    eligible: true,
    rebateMicroUsd,
    rebateUsd: formatMicroUsd(rebateMicroUsd),
    effectiveRebatePct,
    combinedDiscountPct,
    withdrawable: false,
    creditType: "service_credit",
  };
}
