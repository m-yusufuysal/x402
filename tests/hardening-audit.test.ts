import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { Server } from "node:http";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import {
  AnalyticsStore,
  classifyVisitor,
  deriveEventType,
  renderAnalyticsPanelHtml,
} from "../src/analytics.js";
import {
  PINNED_EVM_PAY_TO,
  PINNED_TRON_PAY_TO,
  PINNED_SOLANA_PAY_TO,
} from "../src/payto-pin.js";

function extractInlineScripts(html: string): string[] {
  const scripts: string[] = [];
  const re = /<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const body = m[1].trim();
    // Skip JSON-LD blocks
    if (/type=["']application\/ld\+json["']/i.test(m[0].slice(0, m[0].indexOf(">")))) continue;
    if (body) scripts.push(body);
  }
  return scripts;
}

describe("hardening audit — payto pin integrity", () => {
  it("preserves exact pinned receiving wallet addresses", () => {
    expect(PINNED_EVM_PAY_TO).toBe("0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5");
    expect(PINNED_TRON_PAY_TO).toBe("TAKVDehJmYpzLeseBbX1UtmmYGkAu63Y3u");
    expect(PINNED_SOLANA_PAY_TO).toBe("Dh8LkoTfsFDvZBHhknzSDEWmPNddzXrnFmLmvpJeidKz");
  });
});

describe("hardening audit — analytics accuracy", () => {
  const CHROME_UA =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

  it("classifies WordPress wp-json and wp-includes probes as security_scanner", () => {
    expect(classifyVisitor(CHROME_UA, "/wp-json/wp/v2/posts", { accept: "text/html", acceptLanguage: "en-US" })).toBe(
      "security_scanner"
    );
    expect(classifyVisitor(CHROME_UA, "/wp-includes/js/jquery/jquery.js", { accept: "text/html", acceptLanguage: "en-US" })).toBe(
      "security_scanner"
    );
  });

  it("counts wall/spotlight checkout funnel events only on POST", () => {
    expect(deriveEventType("/api/v1/wall/claim", "GET", 404, false)).toBe("api_call");
    expect(deriveEventType("/api/v1/wall/claim", "OPTIONS", 204, false)).toBe("api_call");
    expect(deriveEventType("/api/v1/spotlight/precheck", "GET", 404, false)).toBe("api_call");
    expect(deriveEventType("/api/v1/spotlight/claim", "HEAD", 404, false)).toBe("api_call");
    expect(deriveEventType("/api/v1/wall/precheck", "POST", 200, false)).toBe("wall_precheck");
    expect(deriveEventType("/api/v1/wall/claim", "POST", 402, false)).toBe("wall_claim");
    expect(deriveEventType("/api/v1/spotlight/claim", "POST", 200, false)).toBe("spotlight_claim");
  });

  it("excludes selfTest events from summary counts and tracks funnelByStatus", () => {
    const store = new AnalyticsStore(null, "salt-hardening");
    const base = {
      ts: new Date().toISOString(),
      durationMs: 12,
      uaFamily: "chrome",
      device: "desktop",
      referrerDomain: null,
      referrerPath: null,
      utmSource: null,
      utmMedium: null,
      utmCampaign: null,
      country: "US",
      city: null,
      ipHash: store.hashIp("198.51.100.2"),
      sessionHash: store.hashSession("real-user"),
    };
    store.record({
      ...base,
      path: "/api/v1/wall/precheck",
      method: "POST",
      status: 200,
      eventType: "wall_precheck",
      visitorClass: "human_candidate",
      selfTest: false,
    });
    store.record({
      ...base,
      path: "/api/v1/wall/claim",
      method: "POST",
      status: 400,
      eventType: "wall_claim",
      visitorClass: "human_candidate",
      selfTest: false,
    });
    store.record({
      ...base,
      path: "/api/v1/wall/claim",
      method: "POST",
      status: 200,
      eventType: "wall_claim",
      visitorClass: "human_candidate",
      selfTest: true,
    });
    store.record({
      ...base,
      path: "/api/v1/spotlight/claim",
      method: "POST",
      status: 200,
      eventType: "spotlight_claim",
      visitorClass: "human_candidate",
      selfTest: false,
    });

    const summary = store.summary(24);
    expect(summary.totalRequests).toBe(3);
    expect(summary.selfTestExcluded).toBe(1);
    expect(summary.funnelByStatus.wall_precheck).toMatchObject({
      total: 1,
      s2xx: 1,
      human2xx: 1,
    });
    expect(summary.funnelByStatus.wall_claim).toMatchObject({
      total: 1,
      s2xx: 0,
      s4xx: 1,
    });
    expect(summary.funnelByStatus.spotlight_claim).toMatchObject({
      total: 1,
      s2xx: 1,
      human2xx: 1,
    });
    const html = renderAnalyticsPanelHtml(summary);
    expect(html).toContain("Checkout funnel outcomes (POST)");
    expect(html).toContain("self-test excluded 1");
  });
});

describe("hardening audit — HTTP checkout UX, SSRF, cookies & OAuth discovery", () => {
  let server: Server;
  let baseUrl = "";
  let tempDir = "";
  const adminKey = "hardening-admin-key-xyz";
  let dnsMode: "public" | "private" | "transient_fail" = "public";
  let fetchMode: "ok" | "timeout" | "drainer" = "ok";

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-hardening-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: PINNED_EVM_PAY_TO,
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
      ANALYTICS_LOG_PATH: join(tempDir, "analytics.jsonl"),
      AGENT_WALL_STORE_PATH: join(tempDir, "wall.json"),
      SPOTLIGHT_STORE_PATH: join(tempDir, "spotlight.json"),
      ADMIN_API_KEY: adminKey,
      NODE_ENV: "test",
    });
    const created = createApp({ config, dataDir: tempDir,
      dnsLookup: async () => {
        if (dnsMode === "private") return [{ address: "169.254.169.254", family: 4 }];
        if (dnsMode === "transient_fail") throw new Error("EAI_AGAIN");
        return [{ address: "93.184.216.34", family: 4 }];
      },
      wallScreenFetch: async () => {
        if (fetchMode === "timeout") throw new Error("AbortError: timeout");
        if (fetchMode === "drainer") {
          return new Response("<html>Enter your 12 word recovery seed phrase</html>", {
            status: 200,
            headers: { "content-type": "text/html" },
          });
        }
        return new Response("<html><title>Startup</title></html>", {
          status: 403,
          headers: { "content-type": "text/html" },
        });
      },
    });
    server = created.app.listen(0);
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("No port");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("renders syntactically valid JS and checkout UX protections on /wall, /spotlight, /credits", async () => {
    for (const [path, needles] of [
      [
        "/wall",
        ["bg_wall_reservation_v1", "normalizeHttpsUrl", "claimStepBox", "withdrawal fee"],
      ],
      [
        "/spotlight",
        ["bg_spotlight_reservation_v1", "normalizeHttpsUrl", "spotClaimStepBox", "withdrawal fee"],
      ],
      ["/credits", ["MetaMask, Coinbase Wallet, or Trust Wallet"]],
    ] as const) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      for (const needle of needles) {
        expect(html).toContain(needle);
      }
      const scripts = extractInlineScripts(html);
      expect(scripts.length).toBeGreaterThan(0);
      for (const script of scripts) {
        expect(() => new Function(script)).not.toThrow();
      }
      if (path === "/wall" || path === "/spotlight") {
        expect(html).not.toMatch(/getElementById\(['"](?:tip)?[pP]ayAmount['"]\)\.innerHTML/);
      }
    }
  });

  it("keeps SSRF/drainer screening strict while allowing unreachable or transient-DNS startup sites", async () => {
    // 1. Private/metadata IP blocked (422)
    dnsMode = "private";
    fetchMode = "ok";
    const ssrfRes = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Evil",
        url: "https://metadata.example.com",
        tagline: "Trying SSRF metadata probe",
      }),
    });
    expect(ssrfRes.status).toBe(422);

    // 2. Drainer HTML blocked (422)
    dnsMode = "public";
    fetchMode = "drainer";
    const drainerRes = await fetch(`${baseUrl}/api/v1/spotlight/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Scam",
        url: "https://drainer.example.com",
        tagline: "Seed phrase drainer",
      }),
    });
    expect(drainerRes.status).toBe(422);

    // 3. Slow/timed-out legitimate site allowed with warning flag (200)
    dnsMode = "public";
    fetchMode = "timeout";
    const timeoutRes = await fetch(`${baseUrl}/api/v1/wall/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Slow Startup",
        url: "https://slow-startup.example.com",
        tagline: "Behind Cloudflare bot check",
      }),
    });
    expect(timeoutRes.status).toBe(200);
    const timeoutBody = (await timeoutRes.json()) as { ok: boolean; screen: { findings: string[] } };
    expect(timeoutBody.ok).toBe(true);
    expect(timeoutBody.screen.findings).toContain("UNREACHABLE_OR_TIMEOUT");

    // 4. Transient DNS failure allowed with warning flag (200)
    dnsMode = "transient_fail";
    fetchMode = "ok";
    const dnsRes = await fetch(`${baseUrl}/api/v1/spotlight/precheck`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Fresh Domain",
        url: "https://brand-new-agent.example.com",
        tagline: "DNS propagating right now",
      }),
    });
    expect(dnsRes.status).toBe(200);
  });

  it("handles comma-separated x-forwarded-proto for Secure cookie flag", async () => {
    const login = await fetch(`${baseUrl}/admin/analytics/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-forwarded-proto": "https, http",
      },
      body: `key=${encodeURIComponent(adminKey)}`,
      redirect: "manual",
    });
    expect(login.status).toBe(303);
    expect(login.headers.get("set-cookie") || "").toContain("; Secure");
  });

  it("serves RFC 9728 OAuth protected resource metadata and clean 404 JSON for unused OAuth AS probes", async () => {
    for (const path of [
      "/.well-known/oauth-protected-resource",
      "/.well-known/oauth-protected-resource/mcp",
    ]) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { resource: string; authorization_servers: string[] };
      expect(body.resource).toBe("https://baseguard.xyz/mcp");
      expect(body.authorization_servers).toEqual([]);
    }
    for (const path of [
      "/.well-known/oauth-authorization-server",
      "/.well-known/openid-configuration",
    ]) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: string; protectedResourceMetadata: string };
      expect(body.error).toBe("OAUTH_NOT_USED");
      expect(body.protectedResourceMetadata).toContain("/.well-known/oauth-protected-resource/mcp");
    }
  });
});
