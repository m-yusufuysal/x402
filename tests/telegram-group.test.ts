import { afterEach, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerTelegramBot } from "../src/telegram-bot.js";
import {
  GroupScanLimiter,
  buildAdminPitchMessage,
  buildReportUrl,
  formatDetectiveSummary,
  groupAttributionCode,
} from "../src/telegram-group.js";
import { renderPartnersHtml } from "../src/partners-page.js";
import { renderReportHtml } from "../src/report-page.js";
import { extractAttributionSource } from "../src/funnel.js";

const ADDR = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ADDR2 = "0x4200000000000000000000000000000000000006";

describe("telegram group attribution + report URL", () => {
  it("derives a stable URL-safe code from the group chat id", () => {
    expect(groupAttributionCode(-1001234567890)).toMatch(/^tg_[a-z0-9]+$/);
    expect(groupAttributionCode(-1001234567890)).toBe(groupAttributionCode(-1001234567890));
    expect(groupAttributionCode(-1001)).not.toBe(groupAttributionCode(-1002));
  });

  it("builds /report links carrying address + ref", () => {
    const url = buildReportUrl("https://baseguard.xyz/", ADDR, "tg_abc");
    expect(url).toBe(`https://baseguard.xyz/report?address=${ADDR}&ref=tg_abc`);
    expect(buildReportUrl("https://baseguard.xyz", "", "tg_abc")).toBe(
      "https://baseguard.xyz/report?ref=tg_abc"
    );
  });

  it("funnel attribution reads ref from query and body", () => {
    expect(extractAttributionSource({ query: { ref: "tg_ABC" } })).toBe("tg_abc");
    expect(extractAttributionSource({ body: { ref: "tg_xyz" } })).toBe("tg_xyz");
    expect(extractAttributionSource({ query: {} })).toBe("direct");
  });
});

describe("detective summary formatting", () => {
  it("shows verdict + top 3 evidence, strongest first, no invented findings", () => {
    const html = formatDetectiveSummary({
      address: ADDR,
      symbol: "SCAM",
      name: "Scam Token",
      score: 82,
      verdict: "HIGH_RISK",
      recommendedAction: "BLOCK",
      findings: [
        { severity: "LOW", title: "minor", scoreImpact: 3 },
        { severity: "CRITICAL", title: "cannot buy", scoreImpact: 40, evidence: [{ type: "goplus.cannotBuy", value: true, source: "GoPlus" }] },
        { severity: "HIGH", title: "LP unlocked", scoreImpact: 14 },
        { severity: "MEDIUM", title: "mintable", scoreImpact: 12 },
        { severity: "INFO", title: "protective", scoreImpact: -8 },
      ],
      dataCompleteness: { measuredCount: 5, totalCount: 7 },
    });
    expect(html).toContain("HIGH_RISK");
    expect(html).toContain("82/100");
    expect(html).toContain("cannot buy");
    expect(html).toContain("goplus.cannotBuy=true");
    expect(html).toContain("LP unlocked");
    expect(html).toContain("mintable");
    expect(html).not.toContain("minor");
    expect(html).toContain("$29");
    expect(html).toContain("$79");
  });

  it("flags lookalikes and states absence-of-evidence honestly", () => {
    const html = formatDetectiveSummary({
      address: ADDR,
      symbol: "USDC",
      score: 10,
      verdict: "SAFE",
      recommendedAction: "ALLOW",
      findings: [],
      lookalikeStatus: "LOOKALIKE_SYMBOL",
    });
    expect(html).toContain("not</b> the canonical contract");
    expect(html).toContain("not proof of safety");
  });
});

describe("group scan limiter", () => {
  it("enforces address cooldown for bare posts but not explicit /scan", () => {
    const limiter = new GroupScanLimiter();
    const t0 = 1_000_000;
    expect(limiter.check({ chatId: -1, userId: 1, address: ADDR, explicit: false, now: t0 }).allowed).toBe(true);
    const dup = limiter.check({ chatId: -1, userId: 2, address: ADDR, explicit: false, now: t0 + 60_000 });
    expect(dup).toEqual({ allowed: false, reason: "ADDRESS_COOLDOWN" });
    expect(limiter.check({ chatId: -1, userId: 2, address: ADDR, explicit: true, now: t0 + 61_000 }).allowed).toBe(true);
    // Different group is unaffected.
    expect(limiter.check({ chatId: -2, userId: 2, address: ADDR, explicit: false, now: t0 + 62_000 }).allowed).toBe(true);
  });

  it("enforces per-user and per-group rate limits", () => {
    const limiter = new GroupScanLimiter({ groupMax: 4, userMax: 2, windowMs: 60_000 });
    const t0 = 2_000_000;
    const addr = (i: number) => `0x${String(i).padStart(40, "0")}`;
    expect(limiter.check({ chatId: -1, userId: 1, address: addr(1), explicit: true, now: t0 }).allowed).toBe(true);
    expect(limiter.check({ chatId: -1, userId: 1, address: addr(2), explicit: true, now: t0 }).allowed).toBe(true);
    expect(limiter.check({ chatId: -1, userId: 1, address: addr(3), explicit: true, now: t0 }))
      .toEqual({ allowed: false, reason: "USER_RATE_LIMIT" });
    expect(limiter.check({ chatId: -1, userId: 2, address: addr(4), explicit: true, now: t0 }).allowed).toBe(true);
    expect(limiter.check({ chatId: -1, userId: 3, address: addr(5), explicit: true, now: t0 }).allowed).toBe(true);
    expect(limiter.check({ chatId: -1, userId: 4, address: addr(6), explicit: true, now: t0 }))
      .toEqual({ allowed: false, reason: "GROUP_RATE_LIMIT" });
    // Window slides: after 61s scans are allowed again.
    expect(limiter.check({ chatId: -1, userId: 4, address: addr(7), explicit: true, now: t0 + 61_000 }).allowed).toBe(true);
  });
});

describe("partners + report pages", () => {
  it("partners page states 30-50% tiers, manual monthly USDC, claim + pitch", () => {
    const html = renderPartnersHtml({ publicBaseUrl: "https://baseguard.xyz" });
    expect(html).toContain("30–50%");
    expect(html).toContain("40%");
    expect(html).toContain("50%");
    expect(html).toContain("monthly in USDC");
    expect(html).toContain("/partner");
    expect(html).toContain("/quiet on");
    expect(html).toContain("privacy mode");
    expect(html).toContain("support@baseguard.xyz");
    expect(buildAdminPitchMessage("https://baseguard.xyz")).toContain("30%");
  });

  it("report page prefills address and carries ref into purchase", () => {
    const html = renderReportHtml({
      payTo: "0x0000000000000000000000000000000000000001",
      publicBaseUrl: "https://baseguard.xyz",
      address: ADDR,
      ref: "tg_abc",
    });
    expect(html).toContain(`value="${ADDR}"`);
    expect(html).toContain('REF="tg_abc"');
    expect(html).toContain("ref:REF||undefined");
    expect(html).toContain("/partners");
  });
});

describe("group webhook flow", () => {
  let tmpDir: string;
  let prevToken: string | undefined;
  let prevSecret: string | undefined;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "tg-group-"));
    prevToken = process.env.TELEGRAM_BOT_TOKEN;
    prevSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
    process.env.TELEGRAM_BOT_TOKEN = "999999:GROUP_TOKEN";
    process.env.TELEGRAM_WEBHOOK_SECRET = "group-secret";
  });
  afterEach(() => {
    if (prevToken === undefined) delete process.env.TELEGRAM_BOT_TOKEN;
    else process.env.TELEGRAM_BOT_TOKEN = prevToken;
    if (prevSecret === undefined) delete process.env.TELEGRAM_WEBHOOK_SECRET;
    else process.env.TELEGRAM_WEBHOOK_SECRET = prevSecret;
    rmSync(tmpDir, { recursive: true, force: true });
  });

  async function startBot(adminIds: number[] = []) {
    const captured: Array<{ method: string; body: Record<string, unknown> }> = [];
    let auditCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = url.match(/api\.telegram\.org\/bot[^/]+\/([^?]+)/)?.[1] || "unknown";
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      captured.push({ method, body });
      const result =
        method === "getChatMember"
          ? { status: adminIds.includes(Number(body.user_id)) ? "administrator" : "member" }
          : true;
      return new Response(JSON.stringify({ ok: true, result }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };
    const app = express();
    app.use(express.json());
    const { store } = registerTelegramBot(app, {
      dataDir: tmpDir,
      outboundFetch: mockFetch,
      publicBaseUrl: "https://baseguard.xyz",
      detectiveAudit: async (address: string) => {
        auditCalls += 1;
        return {
          address,
          symbol: "TEST",
          name: "Test Token",
          score: 64,
          verdict: "HIGH_RISK",
          recommendedAction: "BLOCK",
          findings: [
            { severity: "HIGH", title: "LP is only 5% locked", scoreImpact: 14, evidence: [{ type: "lp.lockedPercent", value: 5, source: "GoPlus" }] },
          ],
          dataCompleteness: { measuredCount: 6, totalCount: 7 },
        };
      },
    });
    const server = await new Promise<Server>((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    const port = (server.address() as { port: number }).port;
    const send = async (text: string, fromId = 111, chatId = -100555) => {
      const res = await fetch(`http://127.0.0.1:${port}/telegram/webhook`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "group-secret" },
        body: JSON.stringify({
          message: {
            message_id: Math.floor(Math.random() * 1e9),
            chat: { id: chatId, type: "supergroup", title: "Test Group" },
            from: { id: fromId, username: `user${fromId}` },
            text,
          },
        }),
      });
      expect(res.status).toBe(200);
      await new Promise((r) => setTimeout(r, 40));
    };
    const messages = () =>
      captured.filter((c) => c.method === "sendMessage").map((c) => String(c.body.text || ""));
    const close = () => new Promise<void>((resolve) => server.close(() => resolve()));
    return { store, captured, send, messages, close, auditCalls: () => auditCalls };
  }

  it("bare address in group -> free detective summary + ref report link; duplicate stays silent", async () => {
    const bot = await startBot();
    try {
      await bot.send(`check this ${ADDR} please`, 111);
      const msgs = bot.messages();
      expect(msgs).toHaveLength(1);
      expect(msgs[0]).toContain("BaseGuard Detective");
      expect(msgs[0]).toContain("HIGH_RISK");
      expect(msgs[0]).toContain("LP is only 5% locked");
      const markup = JSON.stringify(bot.captured[0].body.reply_markup);
      expect(markup).toContain(`/report?address=${ADDR}&ref=${groupAttributionCode(-100555)}`);
      expect(markup).not.toMatch(/USDC|verify/i);

      // Same address re-posted by someone else: cooldown -> silence.
      await bot.send(ADDR, 222);
      expect(bot.messages()).toHaveLength(1);

      // Explicit /scan bypasses cooldown, summary served from cache.
      await bot.send(`/scan ${ADDR}`, 222);
      expect(bot.messages()).toHaveLength(2);
      expect(bot.auditCalls()).toBe(1);
      expect(bot.store.getStats().groupScans).toBe(2);
    } finally {
      await bot.close();
    }
  });

  it("/partner returns the group code; /quiet is admin-only and silences bare addresses", async () => {
    const bot = await startBot([999]);
    try {
      await bot.send("/partner", 111);
      expect(bot.messages()[0]).toContain(groupAttributionCode(-100555));
      expect(bot.messages()[0]).toContain("30%");

      await bot.send("/quiet on", 111); // not an admin
      expect(bot.messages().at(-1)).toContain("Only group admins");
      expect(bot.store.isGroupQuiet(-100555)).toBe(false);

      await bot.send("/quiet on", 999); // admin
      expect(bot.messages().at(-1)).toContain("Silent mode ON");
      expect(bot.store.isGroupQuiet(-100555)).toBe(true);

      const before = bot.messages().length;
      await bot.send(ADDR2, 111); // bare address in silent mode -> ignored
      expect(bot.messages()).toHaveLength(before);

      await bot.send(`/scan ${ADDR2}`, 111); // explicit still works
      expect(bot.messages()).toHaveLength(before + 1);

      await bot.send("/quiet off", 999);
      expect(bot.store.isGroupQuiet(-100555)).toBe(false);
    } finally {
      await bot.close();
    }
  });

  it("ignores commands addressed to other bots", async () => {
    const bot = await startBot();
    try {
      await bot.send(`/scan@SomeOtherBot ${ADDR}`, 111);
      expect(bot.messages()).toHaveLength(0);
    } finally {
      await bot.close();
    }
  });
});
