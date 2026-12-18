/**
 * Telegram group mode: free detective summary in-group, paid full report on
 * the web (USDC checkout lives on baseguard.xyz/report, never inside the bot
 * — Telegram Bot Terms require Stars for in-bot digital sales, so the bot
 * only links out). Group attribution codes ride the report URL as ?ref= so
 * partner revenue share can be accounted from the payment ledger metadata.
 */

export interface DetectiveSummaryInput {
  address: string;
  symbol: string | null;
  name?: string | null;
  score: number;
  verdict: string;
  recommendedAction: string;
  findings: Array<{
    severity: string;
    title: string;
    scoreImpact: number;
    evidence?: Array<{ type: string; value: unknown; source: string }>;
  }>;
  lookalikeStatus?: string | null;
  dataCompleteness?: { measuredCount: number; totalCount: number } | null;
}

/** Deterministic, URL-safe attribution code for a Telegram group chat id. */
export function groupAttributionCode(chatId: number): string {
  const abs = Math.abs(Math.trunc(chatId));
  return `tg_${abs.toString(36)}`;
}

export function buildReportUrl(
  publicBaseUrl: string,
  address: string,
  ref?: string | null
): string {
  const base = (publicBaseUrl || "https://baseguard.xyz").trim().replace(/\/+$/, "");
  const params = new URLSearchParams();
  if (/^0x[a-fA-F0-9]{40}$/.test(address.trim())) params.set("address", address.trim());
  const cleanRef = (ref || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 48);
  if (cleanRef) params.set("ref", cleanRef);
  const qs = params.toString();
  return qs ? `${base}/report?${qs}` : `${base}/report`;
}

export function escapeTelegramHtml(text: string): string {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

const SEVERITY_ICON: Record<string, string> = {
  CRITICAL: "⛔",
  HIGH: "🔴",
  MEDIUM: "🟠",
  LOW: "🟡",
  INFO: "ℹ️",
};

/**
 * Free in-group summary: verdict + the 3 strongest evidence items. The full
 * evidence chain, ownership graph and signed attestation stay in the paid
 * web report; nothing here invents findings the audit did not produce.
 */
export function formatDetectiveSummary(input: DetectiveSummaryInput): string {
  const verdictIcon =
    input.verdict === "SAFE" ? "🟢" : input.verdict === "CAUTION" ? "🟡" : "🔴";
  const label = input.symbol
    ? `${input.name ? `${input.name} ` : ""}(${input.symbol})`
    : "Base token";
  const lines: string[] = [
    `🕵️ <b>BaseGuard Detective — ${escapeTelegramHtml(label)}</b>`,
    `<code>${escapeTelegramHtml(input.address)}</code>`,
    `${verdictIcon} <b>Verdict: ${escapeTelegramHtml(input.verdict)}</b> · rule score <b>${input.score}/100</b> · action <code>${escapeTelegramHtml(input.recommendedAction)}</code>`,
  ];

  if (input.lookalikeStatus === "LOOKALIKE_SYMBOL") {
    lines.push(
      `⛔ <b>Lookalike:</b> symbol matches a canonical Base token but this is <b>not</b> the canonical contract.`
    );
  } else if (input.lookalikeStatus === "CANONICAL_MATCH") {
    lines.push(`✅ <b>Canonical:</b> verified canonical Base deployment of this symbol.`);
  }

  const scored = [...input.findings]
    .filter((f) => f.scoreImpact !== 0)
    .sort((a, b) => Math.abs(b.scoreImpact) - Math.abs(a.scoreImpact))
    .slice(0, 3);
  if (scored.length === 0) {
    lines.push(
      `🔎 <b>Evidence:</b> no scored risk signals fired in the layers that ran — absence of detected evidence, not proof of safety.`
    );
  } else {
    lines.push(`🔎 <b>Top evidence:</b>`);
    for (const f of scored) {
      const icon = SEVERITY_ICON[f.severity] || "•";
      const pts = f.scoreImpact > 0 ? `+${f.scoreImpact}` : `${f.scoreImpact}`;
      const ev = (f.evidence || [])[0];
      const evText = ev
        ? ` <i>(${escapeTelegramHtml(ev.type)}=${escapeTelegramHtml(String(ev.value))} via ${escapeTelegramHtml(ev.source)})</i>`
        : "";
      lines.push(`${icon} ${escapeTelegramHtml(f.title)} (${pts} pts)${evText}`);
    }
  }

  if (input.dataCompleteness) {
    lines.push(
      `<i>Evidence layers measured: ${input.dataCompleteness.measuredCount}/${input.dataCompleteness.totalCount}. Score is an uncalibrated rule rubric, not a probability of loss.</i>`
    );
  }
  lines.push(
    `📄 <b>Full report</b> (evidence chain, holder/ownership graph, buy→sell simulation, Ed25519-signed): Snapshot $29 / Signed $79 on the web — button below.`
  );
  return lines.join("\n");
}

/* ------------------------------------------------------------------ */
/* Spam protection: sliding-window rate limits + same-address dedupe   */
/* ------------------------------------------------------------------ */

export interface GroupRateLimitConfig {
  /** Max scans answered per group per window. */
  groupMax: number;
  /** Max scans answered per user (inside one group) per window. */
  userMax: number;
  windowMs: number;
  /** Same address re-posted in the same group is answered at most this often. */
  addressCooldownMs: number;
}

export const DEFAULT_GROUP_RATE_LIMIT: GroupRateLimitConfig = {
  groupMax: 6,
  userMax: 3,
  windowMs: 60_000,
  addressCooldownMs: 10 * 60_000,
};

export type GroupScanDecision =
  | { allowed: true }
  | { allowed: false; reason: "GROUP_RATE_LIMIT" | "USER_RATE_LIMIT" | "ADDRESS_COOLDOWN" };

export class GroupScanLimiter {
  private groupHits = new Map<number, number[]>();
  private userHits = new Map<string, number[]>();
  private addressSeen = new Map<string, number>();
  private readonly config: GroupRateLimitConfig;

  constructor(config: Partial<GroupRateLimitConfig> = {}) {
    this.config = { ...DEFAULT_GROUP_RATE_LIMIT, ...config };
  }

  private prune(hits: number[], now: number): number[] {
    const cutoff = now - this.config.windowMs;
    return hits.filter((t) => t > cutoff);
  }

  /**
   * Check-and-record in one step so concurrent webhook deliveries cannot
   * both pass. Explicit /scan commands bypass the address cooldown (the
   * user asked on purpose) but never the rate limits.
   */
  check(params: {
    chatId: number;
    userId?: number | null;
    address: string;
    explicit: boolean;
    now?: number;
  }): GroupScanDecision {
    const now = params.now ?? Date.now();
    const addressKey = `${params.chatId}:${params.address.toLowerCase()}`;
    if (!params.explicit) {
      const last = this.addressSeen.get(addressKey);
      if (last !== undefined && now - last < this.config.addressCooldownMs) {
        return { allowed: false, reason: "ADDRESS_COOLDOWN" };
      }
    }

    const groupHits = this.prune(this.groupHits.get(params.chatId) || [], now);
    if (groupHits.length >= this.config.groupMax) {
      this.groupHits.set(params.chatId, groupHits);
      return { allowed: false, reason: "GROUP_RATE_LIMIT" };
    }

    const userKey = `${params.chatId}:${params.userId ?? "anon"}`;
    const userHits = this.prune(this.userHits.get(userKey) || [], now);
    if (userHits.length >= this.config.userMax) {
      this.userHits.set(userKey, userHits);
      return { allowed: false, reason: "USER_RATE_LIMIT" };
    }

    groupHits.push(now);
    userHits.push(now);
    this.groupHits.set(params.chatId, groupHits);
    this.userHits.set(userKey, userHits);
    this.addressSeen.set(addressKey, now);
    // Bound memory: drop stale address entries opportunistically.
    if (this.addressSeen.size > 5000) {
      for (const [k, t] of this.addressSeen) {
        if (now - t >= this.config.addressCooldownMs) this.addressSeen.delete(k);
      }
    }
    return { allowed: true };
  }
}

/** Ready-to-send pitch for a Telegram group admin (EN; TR version in docs). */
export function buildAdminPitchMessage(publicBaseUrl: string): string {
  const base = (publicBaseUrl || "https://baseguard.xyz").trim().replace(/\/+$/, "");
  return [
    `Hi — I run BaseGuard (baseguard.xyz), a token-risk detective for Base.`,
    ``,
    `Free offer for your group: add @BaseGuardRadarBot and members get an instant free verdict + top evidence whenever a contract address is posted (honeypot/authority/LP-lock/lookalike checks). No ads, rate-limited, and admins can switch it to silent mode (/quiet on) so it only answers explicit /scan commands.`,
    ``,
    `Revenue share for you: when a member buys the full report ($29 Snapshot / $79 Signed) through your group's link, you earn 30% of net revenue, rising to 40% after 10 paid reports in a month and 50% after 25. Payouts monthly in USDC on Base (min $25). Your group code is issued automatically in-group with /partner.`,
    ``,
    `Details + claim your code: ${base}/partners`,
    `Setup takes a minute: add the bot, make it admin (or disable privacy mode in BotFather) so it can see posted addresses, then send /partner to get your revenue-share link.`,
  ].join("\n");
}
