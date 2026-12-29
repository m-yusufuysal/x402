import crypto from "node:crypto";
import { appendFile, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

/**
 * First-party, privacy-conscious visitor analytics.
 *
 * - No third-party trackers, no fingerprinting.
 * - Raw IP addresses are never stored: only a salted SHA-256 hash.
 * - Session id is a first-party random cookie (browser page views) or a
 *   daily-rotating hash fallback for non-browser clients.
 * - Writes are batched/async so the request path is never blocked.
 * - Raw events are capped (count + 90-day retention), whichever hits first.
 */

export type VisitorClass =
  | "human_candidate"
  | "agent_api"
  | "sampler_monitor"
  | "crawler"
  | "spoof_browser"
  | "script"
  | "security_scanner"
  | "unknown";

export type AnalyticsEventType =
  | "page_view"
  | "wall_precheck"
  | "wall_claim"
  | "spotlight_precheck"
  | "spotlight_claim"
  | "report_preview"
  | "report_checkout"
  | "api_402_probe"
  | "api_paid_call"
  | "api_call"
  | "mcp_call"
  | "other_request";

export interface AnalyticsEvent {
  ts: string;
  path: string;
  method: string;
  status: number;
  durationMs: number;
  eventType: AnalyticsEventType;
  visitorClass: VisitorClass;
  uaFamily: string;
  device: string;
  referrerDomain: string | null;
  referrerPath: string | null;
  utmSource: string | null;
  utmMedium: string | null;
  utmCampaign: string | null;
  country: string | null;
  city: string | null;
  ipHash: string;
  sessionHash: string;
  selfTest: boolean;
}

const SECURITY_PATH =
  /(\.php($|\?)|wp-admin|wp-login|wp-content|wp-includes|wp-json|xmlrpc|\.env($|\?)|phpmyadmin|\.git\/|cgi-bin|adminer|\.asp($|\?)|\.jsp($|\?)|^\/config\.js($|\?)|^\/api\/(launchpad|launch-config|launch\/config|platform\/config|site|settings|config)($|\?)|^\/(launchpad|launch-token|create-token)($|\?))/i;
const SECURITY_UA =
  /(nikto|sqlmap|nmap|masscan|zgrab|censys|shodan|nuclei|dirbuster|gobuster|wpscan|acunetix|nessus|openvas)/i;
const SAMPLER_UA =
  /(x402station|carbonmonitor|payapi|402index|402-index|agent402|x402scan|bazaar|uptimerobot|pingdom|betteruptime|better-uptime|statuscake|healthcheck|health-check|sampler|monitor|glama|smithery|mcp-registry|registry.*probe|probe.*bot|checker|validator)/i;
const CRAWLER_UA =
  /(googlebot|bingbot|duckduckbot|baiduspider|yandex|facebookexternalhit|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp|applebot|semrush|ahrefs|mj12bot|dotbot|petalbot|gptbot|claudebot|ccbot|perplexitybot|amazonbot|bytespider|meta-externalagent|ia_archiver|archive\.org_bot)/i;
const SCRIPT_UA =
  /^(curl|wget|httpie|postmanruntime|insomnia)|python-requests|python-urllib|go-http-client|axios|node-fetch|undici|okhttp|java\/|libwww-perl|ruby|php\/|powershell/i;
const AGENT_UA =
  /(mcp|langchain|llamaindex|autogen|crewai|openai|anthropic|agent|x402|coinbase|daydreams|eliza|virtuals)/i;
const BROWSER_UA = /mozilla\/5\.0/i;

export function uaFamily(ua: string): string {
  const u = ua.toLowerCase();
  if (!u) return "empty";
  if (u.includes("iphone") || u.includes("ipad")) return "ios-safari";
  if (u.includes("android")) return u.includes("chrome") ? "android-chrome" : "android";
  if (u.includes("edg/")) return "edge";
  if (u.includes("opr/") || u.includes("opera")) return "opera";
  if (u.includes("firefox/")) return "firefox";
  if (u.includes("chrome/") || u.includes("chromium/")) return "chrome";
  if (u.includes("safari/")) return "safari";
  if (u.startsWith("curl")) return "curl";
  if (u.includes("python")) return "python";
  if (u.includes("node")) return "node";
  if (u.includes("go-http")) return "go";
  return u.split(/[\s/(]/)[0].slice(0, 32) || "other";
}

export function deviceKind(ua: string): string {
  const u = ua.toLowerCase();
  if (/iphone|ipod/.test(u)) return "iphone";
  if (/ipad|tablet/.test(u)) return "tablet";
  if (/android/.test(u)) return /mobile/.test(u) ? "android-phone" : "android-tablet";
  if (/mobile/.test(u)) return "mobile";
  if (BROWSER_UA.test(ua)) return "desktop";
  return "non-browser";
}

export interface ClassifyHints {
  accept?: string | null;
  acceptLanguage?: string | null;
}

export function classifyVisitor(
  uaRaw: string | null | undefined,
  path: string,
  hints: ClassifyHints = {}
): VisitorClass {
  const ua = (uaRaw || "").trim();
  if (SECURITY_PATH.test(path) || SECURITY_UA.test(ua)) return "security_scanner";
  if (SAMPLER_UA.test(ua)) return "sampler_monitor";
  if (CRAWLER_UA.test(ua)) return "crawler";
  if (/headlesschrome|phantomjs|puppeteer|playwright|selenium/i.test(ua)) return "spoof_browser";
  if (SCRIPT_UA.test(ua)) return "script";
  if (BROWSER_UA.test(ua)) {
    // Browser-looking UA but no browser-like headers => likely spoof fleet.
    const accept = (hints.accept || "").toLowerCase();
    const lang = (hints.acceptLanguage || "").trim();
    const chromeMatch = ua.match(/chrome\/(\d+)/i);
    const oldChrome = chromeMatch ? Number(chromeMatch[1]) < 90 : false;
    if (oldChrome) return "spoof_browser";
    if (!lang && (accept === "" || accept === "*/*")) return "spoof_browser";
    return "human_candidate";
  }
  if (AGENT_UA.test(ua)) return "agent_api";
  if (/^node(\.js)?\b|deno|bun\//i.test(ua)) return "agent_api";
  if (!ua) return "unknown";
  return "unknown";
}

export function hashWithSalt(value: string, salt: string): string {
  return crypto.createHash("sha256").update(`${salt}:${value}`).digest("hex").slice(0, 24);
}

function cleanParam(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const v = raw.trim().slice(0, 80);
  return v ? v : null;
}

export function parseUtm(query: Record<string, unknown>): {
  utmSource: string | null;
  utmMedium: string | null;
  utmCampaign: string | null;
} {
  return {
    utmSource: cleanParam(query.utm_source) ?? cleanParam(query.src) ?? cleanParam(query.ref),
    utmMedium: cleanParam(query.utm_medium),
    utmCampaign: cleanParam(query.utm_campaign),
  };
}

export function parseReferrer(raw: string | null | undefined): {
  referrerDomain: string | null;
  referrerPath: string | null;
} {
  if (!raw) return { referrerDomain: null, referrerPath: null };
  try {
    const url = new URL(raw);
    return {
      referrerDomain: url.hostname.toLowerCase().slice(0, 120),
      referrerPath: url.pathname.slice(0, 160),
    };
  } catch {
    return { referrerDomain: null, referrerPath: null };
  }
}

const PAGE_PATHS = new Set([
  "/", "/wall", "/spotlight", "/report", "/audit-mcp", "/brand-watch",
  "/radar", "/credits", "/partners", "/verified", "/telegram", "/x",
  "/privacy", "/terms", "/refund", "/support", "/status", "/verify",
  "/spec", "/seller", "/ledger", "/methodology", "/security-audit",
]);

export function deriveEventType(
  path: string,
  method: string,
  status: number,
  isPaidRoute: boolean
): AnalyticsEventType {
  const p = path.toLowerCase();
  const m = method.toUpperCase();
  if (m === "POST" && (p === "/api/v1/wall/precheck" || p === "/api/v1/wall/tip/precheck")) return "wall_precheck";
  if (m === "POST" && (p === "/api/v1/wall/claim" || p === "/api/v1/wall/tip/claim")) return "wall_claim";
  if (m === "POST" && p === "/api/v1/spotlight/precheck") return "spotlight_precheck";
  if (m === "POST" && p === "/api/v1/spotlight/claim") return "spotlight_claim";
  if (m === "POST" && p === "/api/v1/report/preview") return "report_preview";
  if (m === "POST" && p.includes("/report/") && (p.includes("checkout") || p.includes("purchase") || p.includes("claim"))) {
    return "report_checkout";
  }
  if (p === "/mcp" || p.startsWith("/mcp/")) return "mcp_call";
  if (status === 402) return "api_402_probe";
  if (isPaidRoute && status >= 200 && status < 300) return "api_paid_call";
  if (m === "GET" && PAGE_PATHS.has(p)) return "page_view";
  if (p.startsWith("/api/")) return "api_call";
  return "other_request";
}

export interface AnalyticsSummary {
  generatedAt: string;
  windowHours: number;
  retainedEvents: number;
  totalRequests: number;
  byClass: Record<string, number>;
  uniqueIpHashes: number;
  byStatus: Record<string, number>;
  topPages: Array<{ path: string; count: number }>;
  topEndpoints: Array<{ path: string; count: number }>;
  byReferrer: Array<{ domain: string; count: number }>;
  byTrafficSource: Array<{ source: TrafficSource; count: number }>;
  byUtmSource: Array<{ source: string; count: number }>;
  byUtmCampaign: Array<{ campaign: string; count: number }>;
  byCountry: Array<{ country: string; count: number }>;
  selfTestExcluded: number;
  hourly: Array<{ hourUtc: string; total: number; human: number; sampler: number }>;
  funnel: Record<string, number>;
  funnelByStatus: Record<string, { total: number; s2xx: number; s402: number; s4xx: number; s5xx: number; human2xx: number }>;
  humanSessions: Array<{
    session: string;
    firstSeen: string;
    lastSeen: string;
    pageViews: number;
    pages: string[];
    referrerDomain: string | null;
    utmSource: string | null;
    utmCampaign: string | null;
    country: string | null;
    device: string;
  }>;
}

export type TrafficSource =
  | "mail" | "x" | "instagram" | "tiktok" | "youtube" | "reddit"
  | "product_hunt" | "search" | "direct" | "agent_mcp" | "other";

export const TRAFFIC_SOURCES: TrafficSource[] = [
  "mail", "x", "instagram", "tiktok", "youtube", "reddit",
  "product_hunt", "search", "direct", "agent_mcp", "other",
];

/** Attribute one event to a traffic source. UTM wins over referrer. */
export function trafficSourceOf(e: Pick<AnalyticsEvent, "utmSource" | "utmMedium" | "referrerDomain" | "visitorClass" | "eventType">): TrafficSource {
  if (e.visitorClass === "agent_api" || e.eventType === "mcp_call") return "agent_mcp";
  const utm = `${e.utmSource || ""} ${e.utmMedium || ""}`.toLowerCase();
  const ref = (e.referrerDomain || "").toLowerCase();
  const has = (s: string, ...keys: string[]) => keys.some((k) => s.includes(k));
  if (has(utm, "mail", "email", "newsletter", "resend") || has(ref, "mail.google", "outlook", "mail.yahoo", "proton.me", "icloud.com")) return "mail";
  if (has(utm, "producthunt", "product_hunt", "product-hunt") || has(ref, "producthunt.com")) return "product_hunt";
  if (has(utm, "reddit") || has(ref, "reddit.com", "redd.it")) return "reddit";
  if (has(utm, "instagram") || /(^|\s)ig(\s|$)/.test(utm) || has(ref, "instagram.com", "l.instagram")) return "instagram";
  if (has(utm, "tiktok") || has(ref, "tiktok.com")) return "tiktok";
  if (has(utm, "youtube") || /(^|\s)yt(\s|$)/.test(utm) || has(ref, "youtube.com", "youtu.be")) return "youtube";
  if (/(^|\s)(x|twitter)(\s|$)/.test(utm) || has(ref, "x.com", "twitter.com", "t.co")) return "x";
  if (has(utm, "google", "bing", "duckduckgo", "search", "organic") || has(ref, "google.", "bing.com", "duckduckgo.com", "search.yahoo", "yandex.", "baidu.com", "ecosia.org", "brave.com")) return "search";
  if (utm.trim()) return "other";
  if (!ref || ref.endsWith("baseguard.xyz")) return "direct";
  return "other";
}

export interface PublicWallReachStats {
  windowDays: number;
  agentAndMcpRequests: number;
  humanVisits: number;
  discoveryReads: number;
  samplersExcluded: number;
  /** Post-reset persisted-rollup sources only; sampler/self-test excluded. */
  sources: Record<TrafficSource, number>;
  /** Alias of sources, named for the Dec 29 2026 counter reset. */
  sourcesSinceReset: Record<TrafficSource, number>;
  /**
   * Recorded snapshot from before the Dec 29 2026 counter reset. Its totals
   * are included in the fields above as a linearly decaying historical
   * baseline (not live-measured); its source split is shown separately and
   * is NOT merged into `sources`.
   */
  historicalBaseline?: {
    label: string;
    capturedAtIso: string;
    agentAndMcpRequests: number;
    humanVisits: number;
    discoveryReads: number;
    samplersExcluded: number;
    sources: Record<TrafficSource, number>;
    includedInTotalsAsDecayingBaseline: true;
  };
  note: string;
}

const MAX_RAW_EVENTS = 200_000;
const RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * Compact 10-minute rollup buckets for public reach counts. The raw event
 * JSONL is far too large to sync to Cloudflare KV on ephemeral hosts, so
 * `visitor-analytics-rollup.json` (a few hundred KB) is the file state-sync
 * persists across deploys/restarts; without it every restart reset the
 * public traffic7d counter to the decaying migration baseline only.
 */
export const ANALYTICS_ROLLUP_FILE = "visitor-analytics-rollup.json";
const ROLLUP_BUCKET_MS = 10 * 60 * 1000;
const ROLLUP_RETENTION_MS = 31 * 24 * 60 * 60 * 1000;

interface RollupBucket {
  a: number; // agent/MCP requests
  h: number; // human visits
  d: number; // discovery reads
  s: number; // samplers excluded
  src: Partial<Record<TrafficSource, number>>;
}

function emptyBucket(): RollupBucket {
  return { a: 0, h: 0, d: 0, s: 0, src: {} };
}

export class AnalyticsStore {
  private events: AnalyticsEvent[] = [];
  private buffer: AnalyticsEvent[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private readonly filePath: string | null;
  private readonly rollupPath: string | null;
  private readonly salt: string;
  private buckets = new Map<number, RollupBucket>();
  private rollupTimer: NodeJS.Timeout | null = null;

  constructor(filePath: string | null, salt: string, rollupPath?: string | null) {
    this.filePath = filePath;
    this.rollupPath =
      rollupPath !== undefined
        ? rollupPath
        : filePath
          ? join(dirname(filePath), ANALYTICS_ROLLUP_FILE)
          : null;
    this.salt = salt;
    this.load();
  }

  hashIp(ip: string): string {
    return hashWithSalt(ip || "unknown", this.salt);
  }

  hashSession(raw: string): string {
    return hashWithSalt(`session:${raw}`, this.salt);
  }

  private load(): void {
    if (!this.filePath || !existsSync(this.filePath)) {
      // Raw JSONL wiped (ephemeral restart): rollup may still be restored.
      this.loadRollup();
      return;
    }
    try {
      const cutoff = Date.now() - RETENTION_MS;
      const lines = readFileSync(this.filePath, "utf8").split("\n");
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const ev = JSON.parse(line) as AnalyticsEvent;
          if (ev && typeof ev.ts === "string" && Date.parse(ev.ts) >= cutoff) {
            this.events.push(ev);
          }
        } catch {
          // skip corrupt line
        }
      }
      if (this.events.length > MAX_RAW_EVENTS) {
        this.events = this.events.slice(-MAX_RAW_EVENTS);
      }
    } catch {
      // analytics must never break boot
    }
    this.loadRollup();
  }

  private loadRollup(): void {
    if (this.rollupPath && existsSync(this.rollupPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.rollupPath, "utf8")) as {
          buckets?: Record<string, RollupBucket>;
        };
        const cutoff = Date.now() - ROLLUP_RETENTION_MS;
        for (const [k, v] of Object.entries(parsed.buckets || {})) {
          const ts = Number(k);
          if (!Number.isFinite(ts) || ts < cutoff || !v) continue;
          this.buckets.set(ts, {
            a: v.a || 0,
            h: v.h || 0,
            d: v.d || 0,
            s: v.s || 0,
            src: v.src || {},
          });
        }
        if (this.buckets.size > 0) return;
      } catch {
        // fall through to rebuild from raw events
      }
    }
    // No usable rollup (first upgrade / local dev): rebuild from raw events
    // still on disk so counts are not lost where the JSONL survived.
    if (this.events.length > 0) {
      for (const ev of this.events) this.addToBucket(ev);
      this.scheduleRollupPersist(0);
    }
  }

  private addToBucket(e: AnalyticsEvent): void {
    if (e.selfTest) return;
    const ts = Date.parse(e.ts);
    if (!Number.isFinite(ts)) return;
    const key = Math.floor(ts / ROLLUP_BUCKET_MS) * ROLLUP_BUCKET_MS;
    let b = this.buckets.get(key);
    if (!b) {
      b = emptyBucket();
      this.buckets.set(key, b);
    }
    if (e.visitorClass === "sampler_monitor" || e.visitorClass === "security_scanner") {
      b.s += 1;
      return;
    }
    if (e.visitorClass === "human_candidate") {
      b.h += 1;
      const src = trafficSourceOf(e);
      b.src[src] = (b.src[src] || 0) + 1;
    } else if (
      e.visitorClass === "agent_api" ||
      e.eventType === "mcp_call" ||
      e.eventType === "api_paid_call"
    ) {
      b.a += 1;
      b.src.agent_mcp = (b.src.agent_mcp || 0) + 1;
    }
    if (e.path === "/api/v1/wall.json" || e.path === "/llms.txt" || e.path === "/wall") {
      b.d += 1;
    }
  }

  private scheduleRollupPersist(delayMs = 2000): void {
    if (!this.rollupPath || this.rollupTimer) return;
    this.rollupTimer = setTimeout(() => {
      this.rollupTimer = null;
      void this.persistRollup();
    }, delayMs);
    this.rollupTimer.unref?.();
  }

  async persistRollup(): Promise<void> {
    if (!this.rollupPath) return;
    try {
      const cutoff = Date.now() - ROLLUP_RETENTION_MS;
      for (const k of [...this.buckets.keys()]) {
        if (k < cutoff) this.buckets.delete(k);
      }
      await mkdir(dirname(this.rollupPath), { recursive: true });
      const tmp = `${this.rollupPath}.tmp`;
      await writeFile(
        tmp,
        JSON.stringify({ v: 1, buckets: Object.fromEntries(this.buckets) }),
        "utf8"
      );
      await rename(tmp, this.rollupPath);
    } catch {
      // best-effort, never fail requests
    }
  }

  record(ev: AnalyticsEvent): void {
    this.addToBucket(ev);
    this.scheduleRollupPersist();
    this.events.push(ev);
    if (this.events.length > MAX_RAW_EVENTS) {
      this.events.splice(0, this.events.length - MAX_RAW_EVENTS);
    }
    if (!this.filePath) return;
    this.buffer.push(ev);
    if (this.buffer.length >= 100) {
      void this.flush();
    } else if (!this.flushTimer) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        void this.flush();
      }, 2000);
      this.flushTimer.unref?.();
    }
  }

  async flush(): Promise<void> {
    if (!this.filePath || this.buffer.length === 0) return;
    const batch = this.buffer;
    this.buffer = [];
    try {
      await mkdir(dirname(this.filePath), { recursive: true });
      await appendFile(this.filePath, batch.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");
      // Occasional compaction when the in-memory cap trimmed old events.
      if (this.events.length >= MAX_RAW_EVENTS && Math.random() < 0.02) {
        const tmp = `${this.filePath}.tmp`;
        await writeFile(tmp, this.events.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");
        await rename(tmp, this.filePath);
      }
    } catch {
      // analytics writes are best-effort, never fail requests
    }
  }

  private migrationBaseline: {
    capturedAtMs: number;
    capturedAtIso: string;
    label: string;
    agentAndMcpRequests: number;
    humanVisits: number;
    discoveryReads: number;
    samplersExcluded: number;
    sources: Record<TrafficSource, number>;
  } | null = null;

  /**
   * Carry over verified pre-migration 7-day reach counts captured right before
   * a hosting move. Linearly decays to 0 over the rolling window as live local
   * events fill in, so counts stay accurate without permanent hardcoding.
   */
  setMigrationBaseline(baseline: {
    capturedAtIso: string;
    label?: string;
    agentAndMcpRequests: number;
    humanVisits: number;
    discoveryReads: number;
    samplersExcluded: number;
    sources?: Partial<Record<TrafficSource, number>>;
  }): void {
    const capturedAtMs = Date.parse(baseline.capturedAtIso);
    if (!Number.isFinite(capturedAtMs)) return;
    const sources = Object.fromEntries(TRAFFIC_SOURCES.map((s) => [s, baseline.sources?.[s] || 0])) as Record<TrafficSource, number>;
    this.migrationBaseline = {
      capturedAtMs,
      capturedAtIso: baseline.capturedAtIso,
      label: baseline.label || "Recorded historical baseline",
      agentAndMcpRequests: baseline.agentAndMcpRequests,
      humanVisits: baseline.humanVisits,
      discoveryReads: baseline.discoveryReads,
      samplersExcluded: baseline.samplersExcluded,
      sources,
    };
  }

  /**
   * Privacy-safe aggregate reach metrics for the public Agent Wall header and wall.json.
   * Excludes self-tests and uptime/registry samplers so counts are never inflated.
   */
  publicWallReach(windowDays = 7): PublicWallReachStats {
    const days = Math.max(1, Math.min(30, Math.floor(windowDays)));
    const windowMs = days * 24 * 60 * 60 * 1000;
    const now = Date.now();
    const cutoff = now - windowMs;
    let agentAndMcpRequests = 0;
    let humanVisits = 0;
    let discoveryReads = 0;
    let samplersExcluded = 0;
    const sources = Object.fromEntries(TRAFFIC_SOURCES.map((s) => [s, 0])) as Record<TrafficSource, number>;
    for (const [key, b] of this.buckets) {
      if (key + ROLLUP_BUCKET_MS <= cutoff || key > now) continue;
      agentAndMcpRequests += b.a;
      humanVisits += b.h;
      discoveryReads += b.d;
      samplersExcluded += b.s;
      for (const src of TRAFFIC_SOURCES) sources[src] += b.src[src] || 0;
    }
    if (this.migrationBaseline) {
      const elapsed = Math.max(0, now - this.migrationBaseline.capturedAtMs);
      const frac = Math.max(0, 1 - elapsed / windowMs);
      if (frac > 0) {
        agentAndMcpRequests += Math.round(this.migrationBaseline.agentAndMcpRequests * frac);
        humanVisits += Math.round(this.migrationBaseline.humanVisits * frac);
        discoveryReads += Math.round(this.migrationBaseline.discoveryReads * frac);
        samplersExcluded += Math.round(this.migrationBaseline.samplersExcluded * frac);
      }
    }
    return {
      windowDays: days,
      agentAndMcpRequests,
      humanVisits,
      discoveryReads,
      samplersExcluded,
      sources,
      sourcesSinceReset: sources,
      ...(this.migrationBaseline
        ? {
            historicalBaseline: {
              label: this.migrationBaseline.label,
              capturedAtIso: this.migrationBaseline.capturedAtIso,
              agentAndMcpRequests: this.migrationBaseline.agentAndMcpRequests,
              humanVisits: this.migrationBaseline.humanVisits,
              discoveryReads: this.migrationBaseline.discoveryReads,
              samplersExcluded: this.migrationBaseline.samplersExcluded,
              sources: this.migrationBaseline.sources,
              includedInTotalsAsDecayingBaseline: true as const,
            },
          }
        : {}),
      note: "Totals = recorded historical baseline (see historicalBaseline, captured before the Dec 29 2026 counter reset, linearly decaying over the window, not live-measured) + first-party persisted 10-minute rollup buckets since the reset (survive deploys/restarts). Self-tests and uptime/registry samplers excluded. sources/sourcesSinceReset are post-reset only; historicalBaseline.sources is the recorded pre-reset source split, shown separately and not merged into sources. Treat totals as approximate (about X) until the baseline fully decays.",
    };
  }

  summary(windowHours: number): AnalyticsSummary {
    const cutoff = Date.now() - windowHours * 60 * 60 * 1000;
    const inWindow = this.events.filter((e) => Date.parse(e.ts) >= cutoff);
    const evs = inWindow.filter((e) => !e.selfTest);
    const selfTestExcluded = inWindow.length - evs.length;
    const countBy = (fn: (e: AnalyticsEvent) => string | null) => {
      const m = new Map<string, number>();
      for (const e of evs) {
        const k = fn(e);
        if (k) m.set(k, (m.get(k) || 0) + 1);
      }
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    const byClass: Record<string, number> = {};
    const byStatus: Record<string, number> = {};
    const funnel: Record<string, number> = {};
    const funnelByStatus: Record<string, { total: number; s2xx: number; s402: number; s4xx: number; s5xx: number; human2xx: number }> = {};
    const OUTCOME_EVENTS = new Set([
      "wall_precheck",
      "wall_claim",
      "spotlight_precheck",
      "spotlight_claim",
      "report_checkout",
    ]);
    const hourlyMap = new Map<string, { total: number; human: number; sampler: number }>();
    for (const e of evs) {
      byClass[e.visitorClass] = (byClass[e.visitorClass] || 0) + 1;
      const bucket = `${Math.floor(e.status / 100)}xx`;
      byStatus[bucket] = (byStatus[bucket] || 0) + 1;
      funnel[e.eventType] = (funnel[e.eventType] || 0) + 1;
      if (OUTCOME_EVENTS.has(e.eventType)) {
        const fo = funnelByStatus[e.eventType] || { total: 0, s2xx: 0, s402: 0, s4xx: 0, s5xx: 0, human2xx: 0 };
        fo.total += 1;
        if (e.status >= 200 && e.status < 300) {
          fo.s2xx += 1;
          if (e.visitorClass === "human_candidate") fo.human2xx += 1;
        } else if (e.status === 402) {
          fo.s402 += 1;
        } else if (e.status >= 400 && e.status < 500) {
          fo.s4xx += 1;
        } else if (e.status >= 500) {
          fo.s5xx += 1;
        }
        funnelByStatus[e.eventType] = fo;
      }
      const hour = e.ts.slice(0, 13) + ":00Z";
      const h = hourlyMap.get(hour) || { total: 0, human: 0, sampler: 0 };
      h.total += 1;
      if (e.visitorClass === "human_candidate") h.human += 1;
      if (e.visitorClass === "sampler_monitor") h.sampler += 1;
      hourlyMap.set(hour, h);
    }
    // Human candidate sessions
    const sessions = new Map<string, AnalyticsEvent[]>();
    for (const e of evs) {
      if (e.visitorClass !== "human_candidate") continue;
      const arr = sessions.get(e.sessionHash) || [];
      arr.push(e);
      sessions.set(e.sessionHash, arr);
    }
    const humanSessions = [...sessions.entries()]
      .map(([session, arr]) => {
        arr.sort((a, b) => a.ts.localeCompare(b.ts));
        const first = arr[0];
        return {
          session: session.slice(0, 10),
          firstSeen: first.ts,
          lastSeen: arr[arr.length - 1].ts,
          pageViews: arr.filter((e) => e.eventType === "page_view").length,
          pages: [...new Set(arr.map((e) => e.path))].slice(0, 12),
          referrerDomain: first.referrerDomain,
          utmSource: first.utmSource,
          utmCampaign: first.utmCampaign,
          country: first.country,
          device: first.device,
        };
      })
      .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen))
      .slice(0, 100);

    return {
      generatedAt: new Date().toISOString(),
      windowHours,
      retainedEvents: this.events.length,
      totalRequests: evs.length,
      byClass,
      uniqueIpHashes: new Set(evs.map((e) => e.ipHash)).size,
      byStatus,
      topPages: countBy((e) => (e.eventType === "page_view" ? e.path : null))
        .slice(0, 20)
        .map(([path, count]) => ({ path, count })),
      topEndpoints: countBy((e) => e.path)
        .slice(0, 20)
        .map(([path, count]) => ({ path, count })),
      byReferrer: countBy((e) => e.referrerDomain)
        .slice(0, 20)
        .map(([domain, count]) => ({ domain, count })),
      byTrafficSource: TRAFFIC_SOURCES.map((source) => ({
        source,
        count: evs.filter(
          (e) =>
            e.visitorClass !== "sampler_monitor" &&
            e.visitorClass !== "security_scanner" &&
            (e.visitorClass === "human_candidate" || e.visitorClass === "agent_api" || e.eventType === "mcp_call") &&
            trafficSourceOf(e) === source
        ).length,
      })),
      byUtmSource: countBy((e) => e.utmSource)
        .slice(0, 20)
        .map(([source, count]) => ({ source, count })),
      byUtmCampaign: countBy((e) => e.utmCampaign)
        .slice(0, 20)
        .map(([campaign, count]) => ({ campaign, count })),
      byCountry: countBy((e) => e.country)
        .slice(0, 20)
        .map(([country, count]) => ({ country, count })),
      selfTestExcluded,
      hourly: [...hourlyMap.entries()]
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([hourUtc, v]) => ({ hourUtc, ...v })),
      funnel,
      funnelByStatus,
      humanSessions,
    };
  }
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string
  );
}

export function renderAnalyticsLoginHtml(configured: boolean): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BaseGuard Analytics</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6edf3;margin:0;padding:32px 16px}main{max-width:420px;margin:40px auto;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:28px}input{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #374151;background:#0b0f14;color:#e6edf3;margin:12px 0}button{width:100%;padding:12px;border:0;border-radius:10px;background:#f59e0b;color:#111827;font-weight:700;cursor:pointer}p{color:#9ca3af;line-height:1.5}</style></head>
<body><main><h1>BaseGuard Analytics</h1>${
    configured
      ? `<p>Private first-party visitor analytics. Enter the admin key (Railway variable <code>ADMIN_API_KEY</code>) to continue.</p>
<form method="post" action="/admin/analytics/login"><input type="password" name="key" autocomplete="current-password" placeholder="Admin key" required><button type="submit">Open panel</button></form>`
      : `<p>Analytics panel is disabled: <code>ADMIN_API_KEY</code> is not configured on the server. Set it in Railway variables and redeploy to enable.</p>`
  }</main></body></html>`;
}

export function renderAnalyticsPanelHtml(s: AnalyticsSummary): string {
  const rows = (items: Array<[string, number]>) =>
    items.map(([k, v]) => `<tr><td>${esc(k)}</td><td class="n">${v}</td></tr>`).join("");
  const maxHour = Math.max(1, ...s.hourly.map((h) => h.total));
  const bars = s.hourly
    .slice(-48)
    .map(
      (h) =>
        `<div class="bar" title="${esc(h.hourUtc)} total ${h.total} human ${h.human} sampler ${h.sampler}"><span style="height:${Math.max(2, Math.round((h.total / maxHour) * 100))}%"></span><label>${esc(h.hourUtc.slice(11, 13))}</label></div>`
    )
    .join("");
  const outcomeRows = Object.entries(s.funnelByStatus || {})
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(
      ([k, v]) =>
        `<tr><td>${esc(k)}</td><td class="n">${v.total}</td><td class="n">${v.s2xx}</td><td class="n">${v.human2xx}</td><td class="n">${v.s402}</td><td class="n">${v.s4xx}</td><td class="n">${v.s5xx}</td></tr>`
    )
    .join("");
  const sessions = s.humanSessions
    .map(
      (x) =>
        `<tr><td>${esc(x.lastSeen.slice(0, 16).replace("T", " "))}Z</td><td>${esc(x.device)}</td><td>${esc(x.country || "-")}</td><td>${esc(x.referrerDomain || "direct")}</td><td>${esc(x.utmSource || "-")}${x.utmCampaign ? " / " + esc(x.utmCampaign) : ""}</td><td class="n">${x.pageViews}</td><td>${esc(x.pages.join(", "))}</td></tr>`
    )
    .join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BaseGuard Analytics</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6edf3;margin:0;padding:20px 14px}main{max-width:1100px;margin:0 auto}h1{font-size:26px}h2{font-size:17px;margin-top:28px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:14px}.card b{font-size:24px;display:block}.card span{color:#9ca3af;font-size:13px}table{width:100%;border-collapse:collapse;background:#111827;border:1px solid #1f2937;border-radius:12px;overflow:hidden}td,th{padding:8px 10px;border-bottom:1px solid #1f2937;text-align:left;font-size:14px}.n{text-align:right;font-variant-numeric:tabular-nums}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}.bars{display:flex;align-items:flex-end;gap:3px;height:130px;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:12px}.bar{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;height:100%}.bar span{display:block;width:100%;background:#f59e0b;border-radius:3px 3px 0 0;min-height:2px}.bar label{font-size:9px;color:#9ca3af;margin-top:4px}a{color:#fbbf24}p{color:#9ca3af}</style></head>
<body><main><h1>BaseGuard visitor analytics</h1>
<p>Window: last ${s.windowHours}h · generated ${esc(s.generatedAt)} · retained events ${s.retainedEvents} · self-test excluded ${s.selfTestExcluded || 0} ·
<a href="?hours=24">24h</a> · <a href="?hours=168">7d</a> · <a href="?hours=720">30d</a> ·
JSON: <code>/api/v1/admin/analytics?hours=${s.windowHours}</code></p>
<div class="cards">
<div class="card"><b>${s.totalRequests}</b><span>requests</span></div>
<div class="card"><b>${s.byClass.human_candidate || 0}</b><span>human candidates</span></div>
<div class="card"><b>${s.byClass.sampler_monitor || 0}</b><span>sampler / monitor</span></div>
<div class="card"><b>${s.byClass.agent_api || 0}</b><span>agent / API</span></div>
<div class="card"><b>${s.uniqueIpHashes}</b><span>unique IP hashes</span></div>
<div class="card"><b>${s.funnel.api_402_probe || 0}</b><span>402 probes</span></div>
<div class="card"><b>${s.funnel.api_paid_call || 0}</b><span>paid calls</span></div>
<div class="card"><b>${s.funnel.mcp_call || 0}</b><span>MCP calls</span></div>
</div>
<h2>Hourly requests (UTC)</h2><div class="bars">${bars || "<p>No data yet</p>"}</div>
<div class="grid">
<section><h2>Visitor classes</h2><table>${rows(Object.entries(s.byClass).sort((a, b) => b[1] - a[1]))}</table></section>
<section><h2>Funnel events</h2><table>${rows(Object.entries(s.funnel).sort((a, b) => b[1] - a[1]))}</table></section>
<section><h2>Top pages</h2><table>${rows(s.topPages.map((x) => [x.path, x.count]))}</table></section>
<section><h2>Traffic sources (human + agent/MCP, sampler excluded)</h2><table>${rows((s.byTrafficSource || []).map((x) => [x.source, x.count]))}</table></section>
<section><h2>Referrers</h2><table>${rows(s.byReferrer.map((x) => [x.domain, x.count])) || "<tr><td>direct / none</td><td class=n>-</td></tr>"}</table></section>
<section><h2>UTM source</h2><table>${rows(s.byUtmSource.map((x) => [x.source, x.count])) || "<tr><td>none</td><td class=n>-</td></tr>"}</table></section>
<section><h2>UTM campaign</h2><table>${rows(s.byUtmCampaign.map((x) => [x.campaign, x.count])) || "<tr><td>none</td><td class=n>-</td></tr>"}</table></section>
<section><h2>Countries</h2><table>${rows(s.byCountry.map((x) => [x.country, x.count])) || "<tr><td>unknown</td><td class=n>-</td></tr>"}</table></section>
<section><h2>Status</h2><table>${rows(Object.entries(s.byStatus).sort())}</table></section>
</div>
<h2>Checkout funnel outcomes (POST)</h2>
<table><tr><th>Event</th><th class="n">Total</th><th class="n">2xx</th><th class="n">Human 2xx</th><th class="n">402</th><th class="n">Other 4xx</th><th class="n">5xx</th></tr>${outcomeRows || '<tr><td colspan="7">No checkout POST events in window</td></tr>'}</table>
<h2>Human candidate sessions (latest ${s.humanSessions.length})</h2>
<table><tr><th>Last seen</th><th>Device</th><th>Country</th><th>Referrer</th><th>UTM</th><th class="n">Pages</th><th>Paths</th></tr>${sessions || '<tr><td colspan="7">No human candidate sessions in window</td></tr>'}</table>
<p>First-party analytics only. IPs are salted hashes, never stored raw. Human candidate is a heuristic, not proof of a human.</p>
</main></body></html>`;
}
