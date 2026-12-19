import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { backupCorruptJsonFile, resolvePersistentFilePath } from "./storage.js";

export type FunnelEventName =
  | "page_view"
  | "radar_unlock"
  | "credits_topup_success"
  | "telegram_pro_activated"
  | "report_purchase_success"
  | "lite_call"
  | "facade_view"
  | "inbound_check"
  | "seller_scorecard_view"
  | "verified_page_view"
  | "report_preview"
  | "report_checkout_start"
  | "audit_mcp_view"
  | "brand_watch_view"
  | "telegram_view"
  | "x_view"
  | "agent_wall_view"
  | "agent_wall_claim";

export interface FunnelCounters {
  page_view: number;
  radar_unlock: number;
  credits_topup_success: number;
  telegram_pro_activated: number;
  report_purchase_success: number;
  lite_call: number;
  facade_view: number;
  inbound_check: number;
  seller_scorecard_view: number;
  verified_page_view: number;
  report_preview: number;
  report_checkout_start: number;
  audit_mcp_view: number;
  brand_watch_view: number;
  telegram_view: number;
  x_view: number;
  agent_wall_view: number;
  agent_wall_claim: number;
}

interface PersistedFunnelState {
  totals: FunnelCounters;
  bySource: Record<string, FunnelCounters>;
  byPage: Record<string, number>;
  updatedAt: string;
}

function emptyCounters(): FunnelCounters {
  return {
    page_view: 0,
    radar_unlock: 0,
    credits_topup_success: 0,
    telegram_pro_activated: 0,
    report_purchase_success: 0,
    lite_call: 0,
    facade_view: 0,
    inbound_check: 0,
    seller_scorecard_view: 0,
    verified_page_view: 0,
    report_preview: 0,
    report_checkout_start: 0,
    audit_mcp_view: 0,
    brand_watch_view: 0,
    telegram_view: 0,
    x_view: 0,
    agent_wall_view: 0,
    agent_wall_claim: 0,
  };
}

export function normalizeAttributionSource(raw: unknown): string {
  if (typeof raw !== "string") return "direct";
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 48);
  return cleaned || "direct";
}

export function extractAttributionSource(req: {
  query?: Record<string, unknown>;
  body?: unknown;
  header?: (name: string) => string | undefined;
}): string {
  const qSrc = req.query?.ref ?? req.query?.src ?? req.query?.utm_source;
  if (typeof qSrc === "string" && qSrc.trim().length > 0) {
    return normalizeAttributionSource(qSrc);
  }
  const bodyObj = req.body && typeof req.body === "object" ? (req.body as Record<string, unknown>) : null;
  const bSrc = bodyObj?.ref ?? bodyObj?.src ?? bodyObj?.utm_source ?? bodyObj?.utmSource;
  if (typeof bSrc === "string" && bSrc.trim().length > 0) {
    return normalizeAttributionSource(bSrc);
  }
  const hSrc =
    req.header?.("x-baseguard-ref") ||
    req.header?.("x-baseguard-source") ||
    req.header?.("x-attribution-source");
  if (typeof hSrc === "string" && hSrc.trim().length > 0) {
    return normalizeAttributionSource(hSrc);
  }
  return "direct";
}

export class FunnelTracker {
  private totals: FunnelCounters = emptyCounters();
  private bySource: Record<string, FunnelCounters> = Object.create(null) as Record<
    string,
    FunnelCounters
  >;
  private byPage: Record<string, number> = Object.create(null) as Record<string, number>;
  private updatedAt: string = new Date().toISOString();
  private readonly persistPath: string | null;

  constructor(persistPath?: string) {
    this.persistPath = persistPath?.trim() || null;
    this.load();
  }

  static forDataDir(fallbackDir?: string): FunnelTracker {
    const path = resolvePersistentFilePath(
      process.env.FUNNEL_STATE_PATH,
      "baseguard-funnel.json",
      fallbackDir
    );
    return new FunnelTracker(path);
  }

  private load(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    let raw: string;
    try {
      raw = readFileSync(this.persistPath, "utf8");
    } catch {
      return;
    }
    if (raw.trim().length === 0) return;

    let parsed: Partial<PersistedFunnelState>;
    try {
      const json = JSON.parse(raw) as unknown;
      if (!json || typeof json !== "object" || Array.isArray(json)) {
        throw new Error("Persisted funnel state root is not a JSON object");
      }
      parsed = json as Partial<PersistedFunnelState>;
    } catch (err) {
      backupCorruptJsonFile(this.persistPath, "FunnelTracker", err, { critical: false });
      return;
    }

    if (parsed.totals && typeof parsed.totals === "object") {
      this.totals = {
        page_view: Number(parsed.totals.page_view) || 0,
        radar_unlock: Number(parsed.totals.radar_unlock) || 0,
        credits_topup_success: Number(parsed.totals.credits_topup_success) || 0,
        telegram_pro_activated: Number(parsed.totals.telegram_pro_activated) || 0,
        report_purchase_success: Number(parsed.totals.report_purchase_success) || 0,
        lite_call: Number(parsed.totals.lite_call) || 0,
        facade_view: Number(parsed.totals.facade_view) || 0,
        inbound_check: Number(parsed.totals.inbound_check) || 0,
        seller_scorecard_view: Number(parsed.totals.seller_scorecard_view) || 0,
        verified_page_view: Number(parsed.totals.verified_page_view) || 0,
        report_preview: Number(parsed.totals.report_preview) || 0,
        report_checkout_start: Number(parsed.totals.report_checkout_start) || 0,
        audit_mcp_view: Number(parsed.totals.audit_mcp_view) || 0,
        brand_watch_view: Number(parsed.totals.brand_watch_view) || 0,
        telegram_view: Number(parsed.totals.telegram_view) || 0,
        x_view: Number(parsed.totals.x_view) || 0,
        agent_wall_view: Number(parsed.totals.agent_wall_view) || 0,
        agent_wall_claim: Number(parsed.totals.agent_wall_claim) || 0,
      };
    }
    if (parsed.bySource && typeof parsed.bySource === "object") {
      for (const [src, counts] of Object.entries(parsed.bySource)) {
        if (counts && typeof counts === "object") {
          const norm = normalizeAttributionSource(src);
          this.bySource[norm] = {
            page_view: Number(counts.page_view) || 0,
            radar_unlock: Number(counts.radar_unlock) || 0,
            credits_topup_success: Number(counts.credits_topup_success) || 0,
            telegram_pro_activated: Number(counts.telegram_pro_activated) || 0,
            report_purchase_success: Number(counts.report_purchase_success) || 0,
            lite_call: Number(counts.lite_call) || 0,
            facade_view: Number(counts.facade_view) || 0,
            inbound_check: Number(counts.inbound_check) || 0,
            seller_scorecard_view: Number(counts.seller_scorecard_view) || 0,
            verified_page_view: Number(counts.verified_page_view) || 0,
            report_preview: Number(counts.report_preview) || 0,
            report_checkout_start: Number(counts.report_checkout_start) || 0,
            audit_mcp_view: Number(counts.audit_mcp_view) || 0,
            brand_watch_view: Number(counts.brand_watch_view) || 0,
            telegram_view: Number(counts.telegram_view) || 0,
            x_view: Number(counts.x_view) || 0,
            agent_wall_view: Number(counts.agent_wall_view) || 0,
            agent_wall_claim: Number(counts.agent_wall_claim) || 0,
          };
        }
      }
    }
    if (parsed.byPage && typeof parsed.byPage === "object") {
      for (const [page, count] of Object.entries(parsed.byPage)) {
        const n = Number(count);
        if (Number.isFinite(n) && n >= 0) {
          this.byPage[page] = n;
        }
      }
    }
    if (typeof parsed.updatedAt === "string") {
      this.updatedAt = parsed.updatedAt;
    }
  }

  private save(): void {
    if (!this.persistPath) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const state: PersistedFunnelState = {
        totals: this.totals,
        bySource: this.bySource,
        byPage: this.byPage,
        updatedAt: this.updatedAt,
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in read-only/ephemeral containers
    }
  }

  track(event: FunnelEventName, sourceRaw?: unknown, pagePath?: string): void {
    const source = normalizeAttributionSource(sourceRaw);
    this.totals[event] = (this.totals[event] || 0) + 1;

    const hasOwn = Object.prototype.hasOwnProperty;
    if (!hasOwn.call(this.bySource, source)) {
      if (Object.keys(this.bySource).length >= 500) {
        // Bound cardinality under arbitrary query-string fuzzing
        const fallback = hasOwn.call(this.bySource, "other")
          ? this.bySource["other"]
          : emptyCounters();
        fallback[event] = (fallback[event] || 0) + 1;
        this.bySource["other"] = fallback;
      } else {
        this.bySource[source] = emptyCounters();
        this.bySource[source][event] = 1;
      }
    } else {
      this.bySource[source][event] = (this.bySource[source][event] || 0) + 1;
    }

    if (event === "page_view" && pagePath) {
      const current = hasOwn.call(this.byPage, pagePath) ? this.byPage[pagePath] : 0;
      this.byPage[pagePath] = (current || 0) + 1;
    }

    this.updatedAt = new Date().toISOString();
    this.save();
  }

  getSummary(): {
    totals: FunnelCounters;
    bySource: Record<string, FunnelCounters>;
    byPage: Record<string, number>;
    updatedAt: string;
  } {
    return {
      totals: { ...this.totals },
      bySource: Object.fromEntries(
        Object.entries(this.bySource).map(([k, v]) => [k, { ...v }])
      ),
      byPage: { ...this.byPage },
      updatedAt: this.updatedAt,
    };
  }
}
