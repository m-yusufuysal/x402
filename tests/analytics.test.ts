import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import {
  AnalyticsStore,
  classifyVisitor,
  deriveEventType,
  hashWithSalt,
  parseReferrer,
  parseUtm,
  trafficSourceOf,
} from "../src/analytics.js";

const IPHONE_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

describe("visitor classification", () => {
  it("classifies real browsers as human candidates", () => {
    expect(
      classifyVisitor(IPHONE_UA, "/wall", { accept: "text/html", acceptLanguage: "tr-TR" })
    ).toBe("human_candidate");
    expect(
      classifyVisitor(CHROME_UA, "/", { accept: "text/html", acceptLanguage: "en-US" })
    ).toBe("human_candidate");
  });

  it("classifies spoof browser fleets", () => {
    expect(classifyVisitor(CHROME_UA, "/", { accept: "*/*", acceptLanguage: "" })).toBe(
      "spoof_browser"
    );
    expect(
      classifyVisitor(CHROME_UA.replace("Chrome/131", "Chrome/72"), "/", {
        accept: "text/html",
        acceptLanguage: "en",
      })
    ).toBe("spoof_browser");
    expect(classifyVisitor("Mozilla/5.0 HeadlessChrome/131.0", "/", {})).toBe("spoof_browser");
  });

  it("classifies sampler/monitor, crawler, script, scanner, agent", () => {
    expect(classifyVisitor("x402station-monitor/1.0", "/api/v1/llm-chat")).toBe("sampler_monitor");
    expect(classifyVisitor("CarbonMonitor/2.0", "/mcp")).toBe("sampler_monitor");
    expect(classifyVisitor("Mozilla/5.0 (compatible; Googlebot/2.1)", "/")).toBe("crawler");
    expect(classifyVisitor("curl/8.5.0", "/llms.txt")).toBe("script");
    expect(classifyVisitor("python-requests/2.32", "/api/v1/lite")).toBe("script");
    expect(classifyVisitor(CHROME_UA, "/wp-admin/setup.php", { acceptLanguage: "en" })).toBe(
      "security_scanner"
    );
    expect(classifyVisitor("sqlmap/1.8", "/")).toBe("security_scanner");
    expect(classifyVisitor("mcp-client/1.0 (agent)", "/mcp")).toBe("agent_api");
    expect(classifyVisitor("", "/")).toBe("unknown");
  });
});

describe("traffic source attribution", () => {
  const base = { utmSource: null, utmMedium: null, referrerDomain: null, visitorClass: "human_candidate" as const, eventType: "page_view" as const };
  it("splits mail/x/instagram/tiktok/youtube/reddit/product_hunt/search/direct/agent", () => {
    expect(trafficSourceOf({ ...base, utmSource: "mail", utmMedium: "wall-spotlight" })).toBe("mail");
    expect(trafficSourceOf({ ...base, utmSource: "x" })).toBe("x");
    expect(trafficSourceOf({ ...base, referrerDomain: "l.instagram.com" })).toBe("instagram");
    expect(trafficSourceOf({ ...base, utmSource: "tiktok" })).toBe("tiktok");
    expect(trafficSourceOf({ ...base, referrerDomain: "www.youtube.com" })).toBe("youtube");
    expect(trafficSourceOf({ ...base, referrerDomain: "www.reddit.com" })).toBe("reddit");
    expect(trafficSourceOf({ ...base, utmSource: "producthunt" })).toBe("product_hunt");
    expect(trafficSourceOf({ ...base, referrerDomain: "www.google.com" })).toBe("search");
    expect(trafficSourceOf(base)).toBe("direct");
    expect(trafficSourceOf({ ...base, visitorClass: "agent_api", eventType: "mcp_call" })).toBe("agent_mcp");
    expect(trafficSourceOf({ ...base, referrerDomain: "example.com" })).toBe("other");
  });
});

describe("hashing and parsing", () => {
  it("hashes IPs with salt, never raw", () => {
    const h = hashWithSalt("203.0.113.7", "salt-a");
    expect(h).toHaveLength(24);
    expect(h).not.toContain("203");
    expect(hashWithSalt("203.0.113.7", "salt-b")).not.toBe(h);
    expect(hashWithSalt("203.0.113.7", "salt-a")).toBe(h);
  });

  it("parses UTM and referrer", () => {
    expect(
      parseUtm({ utm_source: "email", utm_medium: "outreach", utm_campaign: "wall-spotlight" })
    ).toEqual({ utmSource: "email", utmMedium: "outreach", utmCampaign: "wall-spotlight" });
    expect(parseUtm({})).toEqual({ utmSource: null, utmMedium: null, utmCampaign: null });
    expect(parseReferrer("https://x.com/baseguardx/status/1")).toEqual({
      referrerDomain: "x.com",
      referrerPath: "/baseguardx/status/1",
    });
    expect(parseReferrer("not a url")).toEqual({ referrerDomain: null, referrerPath: null });
    expect(parseReferrer(null)).toEqual({ referrerDomain: null, referrerPath: null });
  });

  it("derives funnel event types", () => {
    expect(deriveEventType("/wall", "GET", 200, false)).toBe("page_view");
    expect(deriveEventType("/api/v1/wall/precheck", "POST", 200, false)).toBe("wall_precheck");
    expect(deriveEventType("/api/v1/wall/claim", "POST", 402, false)).toBe("wall_claim");
    expect(deriveEventType("/api/v1/spotlight/precheck", "POST", 200, false)).toBe(
      "spotlight_precheck"
    );
    expect(deriveEventType("/api/v1/spotlight/claim", "POST", 200, false)).toBe("spotlight_claim");
    expect(deriveEventType("/api/v1/report/preview", "POST", 200, false)).toBe("report_preview");
    expect(deriveEventType("/mcp", "POST", 200, false)).toBe("mcp_call");
    expect(deriveEventType("/api/v1/llm-chat", "POST", 402, true)).toBe("api_402_probe");
    expect(deriveEventType("/api/v1/llm-chat", "POST", 200, true)).toBe("api_paid_call");
  });
});

describe("analytics store summary", () => {
  it("summarizes classes, funnel, utm, human sessions", () => {
    const store = new AnalyticsStore(null, "test-salt");
    const base = {
      ts: new Date().toISOString(),
      method: "GET",
      status: 200,
      durationMs: 5,
      uaFamily: "ios-safari",
      device: "iphone",
      referrerDomain: null,
      referrerPath: null,
      utmSource: null,
      utmMedium: null,
      utmCampaign: null,
      country: "AE",
      city: null,
      ipHash: store.hashIp("198.51.100.9"),
      sessionHash: store.hashSession("abc"),
      selfTest: false,
    };
    store.record({
      ...base,
      path: "/wall",
      eventType: "page_view",
      visitorClass: "human_candidate",
      utmSource: "email",
      utmCampaign: "wall-spotlight",
    });
    store.record({ ...base, path: "/spotlight", eventType: "page_view", visitorClass: "human_candidate" });
    store.record({
      ...base,
      path: "/api/v1/llm-chat",
      method: "POST",
      status: 402,
      eventType: "api_402_probe",
      visitorClass: "sampler_monitor",
      sessionHash: store.hashSession("bot"),
      ipHash: store.hashIp("198.51.100.10"),
    });
    const s = store.summary(24);
    expect(s.totalRequests).toBe(3);
    expect(s.byClass.human_candidate).toBe(2);
    expect(s.byClass.sampler_monitor).toBe(1);
    expect(s.funnel.api_402_probe).toBe(1);
    expect(s.byUtmSource).toEqual([{ source: "email", count: 1 }]);
    expect(s.humanSessions).toHaveLength(1);
    expect(s.humanSessions[0].pageViews).toBe(2);
    expect(s.humanSessions[0].pages).toContain("/wall");
    expect(s.uniqueIpHashes).toBe(2);
  });
});

describe("analytics panel auth (fail-closed) + capture", () => {
  let server: Server;
  let baseUrl = "";
  let tempDir = "";
  const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-analytics-app-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: payTo,
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
      ADMIN_API_KEY: "test-admin-key-123",
    });
    const { app } = createApp({ config, dataDir: tempDir });
    server = await new Promise<Server>((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("rejects unauthenticated panel and JSON, accepts admin key, captures UTM visit", async () => {
    const unauthPanel = await fetch(`${baseUrl}/admin/analytics`);
    expect(unauthPanel.status).toBe(401);
    expect(await unauthPanel.text()).not.toContain("visitor analytics</h1>\n<p>Window");

    const unauthJson = await fetch(`${baseUrl}/api/v1/admin/analytics`);
    expect(unauthJson.status).toBe(401);

    const wrongJson = await fetch(`${baseUrl}/api/v1/admin/analytics`, {
      headers: { "x-admin-key": "wrong" },
    });
    expect(wrongJson.status).toBe(401);

    // Human-candidate visit with UTM + referrer
    const visit = await fetch(
      `${baseUrl}/wall?utm_source=email&utm_medium=outreach&utm_campaign=wall-spotlight`,
      {
        headers: {
          "user-agent": IPHONE_UA,
          accept: "text/html",
          "accept-language": "tr-TR",
          referer: "https://mail.example.com/inbox",
        },
      }
    );
    expect(visit.status).toBe(200);
    expect(visit.headers.get("set-cookie") || "").toContain("bg_sid=");

    const authJson = await fetch(`${baseUrl}/api/v1/admin/analytics?hours=24`, {
      headers: { "x-admin-key": "test-admin-key-123" },
    });
    expect(authJson.status).toBe(200);
    const summary = (await authJson.json()) as {
      byClass: Record<string, number>;
      byUtmCampaign: Array<{ campaign: string; count: number }>;
      byReferrer: Array<{ domain: string; count: number }>;
      humanSessions: unknown[];
    };
    expect(summary.byClass.human_candidate).toBeGreaterThanOrEqual(1);
    expect(summary.byUtmCampaign).toContainEqual({ campaign: "wall-spotlight", count: 1 });
    expect(summary.byReferrer).toContainEqual({ domain: "mail.example.com", count: 1 });
    expect(summary.humanSessions.length).toBeGreaterThanOrEqual(1);

    // Login flow sets cookie and panel opens
    const login = await fetch(`${baseUrl}/admin/analytics/login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "key=test-admin-key-123",
      redirect: "manual",
    });
    expect(login.status).toBe(303);
    const cookie = (login.headers.get("set-cookie") || "").split(";")[0];
    expect(cookie).toContain("bg_admin=");
    const panel = await fetch(`${baseUrl}/admin/analytics`, { headers: { cookie } });
    expect(panel.status).toBe(200);
    expect(await panel.text()).toContain("BaseGuard visitor analytics");
  });
});
