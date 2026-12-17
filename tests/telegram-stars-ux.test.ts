import { afterEach, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  TELEGRAM_STAR_NET_USD,
  buildTelegramVerifyMessage,
  buildTelegramVerifySignUrl,
  computeGrossedUpStars,
  registerTelegramBot,
  type TelegramBotOptions,
} from "../src/telegram-bot.js";

interface CapturedTgCall {
  method: string;
  body: Record<string, unknown>;
}

async function startTestBotServer(options: Omit<TelegramBotOptions, "outboundFetch">) {
  const captured: CapturedTgCall[] = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const match = url.match(/api\.telegram\.org\/bot[^/]+\/([^?]+)/);
    const method = match ? match[1] : "unknown";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    captured.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const app = express();
  app.use(express.json());
  const { store } = registerTelegramBot(app, {
    ...options,
    outboundFetch: mockFetch,
  });

  const server = await new Promise<Server>((resolve) => {
    const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const sendUpdate = async (update: Record<string, unknown>) => {
    const res = await fetch(`${baseUrl}/telegram/webhook`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-telegram-bot-api-secret-token": "stars-ux-secret",
      },
      body: JSON.stringify(update),
    });
    expect(res.status).toBe(200);
    await new Promise((r) => setTimeout(r, 30));
    return res;
  };

  const close = () =>
    new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));

  return { store, captured, sendUpdate, close };
}

describe("Madde 8 — Telegram Stars Pricing, Checkout Modes & Signature UX", () => {
  let tmpDir: string;
  let prevToken: string | undefined;
  let prevSecret: string | undefined;
  let prevProMode: string | undefined;
  let prevAllowUsdc: string | undefined;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "tg-stars-ux-"));
    prevToken = process.env.TELEGRAM_BOT_TOKEN;
    prevSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
    prevProMode = process.env.TELEGRAM_PRO_MODE;
    prevAllowUsdc = process.env.TELEGRAM_ALLOW_INBOT_USDC;
    process.env.TELEGRAM_BOT_TOKEN = "999999:STARS_UX_TOKEN";
    process.env.TELEGRAM_WEBHOOK_SECRET = "stars-ux-secret";
    delete process.env.TELEGRAM_PRO_MODE;
    delete process.env.TELEGRAM_ALLOW_INBOT_USDC;
  });

  afterEach(() => {
    if (prevToken === undefined) delete process.env.TELEGRAM_BOT_TOKEN;
    else process.env.TELEGRAM_BOT_TOKEN = prevToken;
    if (prevSecret === undefined) delete process.env.TELEGRAM_WEBHOOK_SECRET;
    else process.env.TELEGRAM_WEBHOOK_SECRET = prevSecret;
    if (prevProMode === undefined) delete process.env.TELEGRAM_PRO_MODE;
    else process.env.TELEGRAM_PRO_MODE = prevProMode;
    if (prevAllowUsdc === undefined) delete process.env.TELEGRAM_ALLOW_INBOT_USDC;
    else process.env.TELEGRAM_ALLOW_INBOT_USDC = prevAllowUsdc;
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("computes grossed-up Telegram Stars pricing for $29 net revenue", () => {
    expect(TELEGRAM_STAR_NET_USD).toBe(0.013);
    const pricing = computeGrossedUpStars(29);
    expect(pricing.targetNetUsd).toBe(29);
    expect(pricing.stars).toBe(2231);
    expect(pricing.approxBuyerUsd).toBeCloseTo(44.62, 2);
  });

  it("produces consistent deep-linked signing URL and EIP-191 message payload", () => {
    const txHash = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789";
    const chatId = 77712345;

    const urlWithoutTx = buildTelegramVerifySignUrl("https://baseguard.xyz/", chatId);
    expect(urlWithoutTx).toBe("https://baseguard.xyz/credits?intent=telegram-pro&chatId=77712345");

    const urlWithTx = buildTelegramVerifySignUrl("https://baseguard.xyz", chatId, txHash);
    expect(urlWithTx).toBe(
      `https://baseguard.xyz/credits?intent=telegram-pro&chatId=77712345&txHash=${txHash}`
    );

    const msg = buildTelegramVerifyMessage(txHash, chatId);
    expect(msg).toBe(`BaseGuard Telegram Pro: ${txHash.toLowerCase()}:${chatId}`);

    const emptyMsg = buildTelegramVerifyMessage("", chatId);
    expect(emptyMsg).toBe(`BaseGuard Telegram Pro: <txHash>:${chatId}`);
  });

  it('mode "stars": /pro shows native Stars checkout with zero in-bot USDC instructions and sends XTR invoice', async () => {
    const bot = await startTestBotServer({
      dataDir: tmpDir,
      proCheckoutMode: "stars",
      allowInBotUsdcVerify: false,
      publicBaseUrl: "https://baseguard.xyz",
    });

    try {
      await bot.sendUpdate({
        message: {
          message_id: 1,
          chat: { id: 40001, type: "private" },
          from: { id: 40001, username: "starsbuyer" },
          text: "/pro",
        },
      });

      const proMsg = bot.captured.find((c) => c.method === "sendMessage");
      expect(proMsg).toBeDefined();
      const text = String(proMsg?.body.text || "");
      expect(text).toContain("Telegram Stars");
      expect(text).toContain("2,231 Stars");
      expect(text).toContain("$44.62");
      expect(text).not.toMatch(/USDC/i);
      expect(text).not.toContain("/verify");
      expect(text).not.toContain("0xaE4B");

      const keyboardJson = JSON.stringify(proMsg?.body.reply_markup || {});
      expect(keyboardJson).toContain("cmd:buy_stars_30");
      expect(keyboardJson).toContain("cmd:buy_stars_7");
      expect(keyboardJson).not.toContain("copy_wallet");
      expect(keyboardJson).not.toContain("verify_help");
      expect(keyboardJson).not.toMatch(/USDC/i);

      await bot.sendUpdate({
        message: {
          message_id: 2,
          chat: { id: 40001, type: "private" },
          from: { id: 40001, username: "starsbuyer" },
          text: "/buy_stars_30",
        },
      });

      const invoice = bot.captured.find((c) => c.method === "sendInvoice");
      expect(invoice).toBeDefined();
      expect(invoice?.body.currency).toBe("XTR");
      expect(invoice?.body.provider_token).toBe("");
      expect(invoice?.body.prices).toEqual([{ label: "BaseGuard Pro (30 Days)", amount: 2231 }]);
    } finally {
      await bot.close();
    }
  });

  it("supports custom proStarsPrice override for Stars invoices and checkout validation", async () => {
    const bot = await startTestBotServer({
      dataDir: tmpDir,
      proCheckoutMode: "stars",
      allowInBotUsdcVerify: false,
      proStarsPrice: 2500,
    });

    try {
      await bot.sendUpdate({
        message: {
          message_id: 1,
          chat: { id: 40002, type: "private" },
          from: { id: 40002, username: "customstars" },
          text: "/buy_stars_30",
        },
      });

      const invoice = bot.captured.find((c) => c.method === "sendInvoice");
      expect(invoice?.body.currency).toBe("XTR");
      expect(invoice?.body.prices).toEqual([{ label: "BaseGuard Pro (30 Days)", amount: 2500 }]);

      // Lower amount (2231 < 2500) must be rejected by successful_payment
      await bot.sendUpdate({
        message: {
          message_id: 2,
          chat: { id: 40002, type: "private" },
          from: { id: 40002, username: "customstars" },
          successful_payment: {
            currency: "XTR",
            total_amount: 2231,
            invoice_payload: "pro_30_40002_1700000001",
            telegram_payment_charge_id: "chg_underpaid_override",
          },
        },
      });
      expect(bot.store.isPro(40002)).toBe(false);

      // Exact override amount (2500) activates Pro
      await bot.sendUpdate({
        message: {
          message_id: 3,
          chat: { id: 40002, type: "private" },
          from: { id: 40002, username: "customstars" },
          successful_payment: {
            currency: "XTR",
            total_amount: 2500,
            invoice_payload: "pro_30_40002_1700000002",
            telegram_payment_charge_id: "chg_exact_override",
          },
        },
      });
      expect(bot.store.isPro(40002)).toBe(true);
    } finally {
      await bot.close();
    }
  });

  it('mode "web_checkout": /pro shows external web checkout link with intent=telegram-pro&chatId and zero in-bot USDC instructions', async () => {
    const bot = await startTestBotServer({
      dataDir: tmpDir,
      proCheckoutMode: "web_checkout",
      allowInBotUsdcVerify: false,
      publicBaseUrl: "https://baseguard.xyz",
    });

    try {
      await bot.sendUpdate({
        message: {
          message_id: 1,
          chat: { id: 50001, type: "private" },
          from: { id: 50001, username: "webbuyer" },
          text: "/pro",
        },
      });

      const proMsg = bot.captured.find((c) => c.method === "sendMessage");
      expect(proMsg).toBeDefined();
      const text = String(proMsg?.body.text || "");
      const expectedUrl = "https://baseguard.xyz/credits?intent=telegram-pro&amp;chatId=50001";
      expect(text).toContain(expectedUrl);
      expect(text).not.toMatch(/USDC/i);
      expect(text).not.toContain("/verify");
      expect(text).not.toContain("0xaE4B");

      const markup = proMsg?.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      };
      const webBtn = markup.inline_keyboard.flat().find((b) => Boolean(b.url));
      expect(webBtn?.url).toBe("https://baseguard.xyz/credits?intent=telegram-pro&chatId=50001");
      expect(JSON.stringify(markup)).not.toContain("buy_stars");
      expect(JSON.stringify(markup)).not.toContain("copy_wallet");
    } finally {
      await bot.close();
    }
  });

  it("refuses /verify in-bot USDC activation when allowInBotUsdcVerify is false and redirects to /pro", async () => {
    const bot = await startTestBotServer({
      dataDir: tmpDir,
      proCheckoutMode: "stars",
      allowInBotUsdcVerify: false,
      publicBaseUrl: "https://baseguard.xyz",
    });

    try {
      const fakeTx = "0x" + "ab".repeat(32);
      const fakeSig = "0x" + "cd".repeat(65);
      await bot.sendUpdate({
        message: {
          message_id: 1,
          chat: { id: 60001, type: "private" },
          from: { id: 60001, username: "usdctry" },
          text: `/verify ${fakeTx} ${fakeSig}`,
        },
      });

      expect(bot.store.isPro(60001)).toBe(false);
      const reply = bot.captured.find((c) => c.method === "sendMessage");
      expect(reply).toBeDefined();
      const text = String(reply?.body.text || "");
      expect(text).toContain("Telegram Bot Terms");
      expect(text).toContain("/pro");
      expect(text).not.toContain("0xaE4B");
    } finally {
      await bot.close();
    }
  });

  it("auto-detects highest-liquidity chain (e.g. BSC) and supports explicit /scan 0x... eth override", async () => {
    const captured: CapturedTgCall[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes("api.dexscreener.com")) {
        return new Response(
          JSON.stringify({
            pairs: [
              {
                chainId: "ethereum",
                baseToken: { name: "Wrapped Ether", symbol: "WETH" },
                priceUsd: "3400.00",
                liquidity: { usd: 500_000 },
                volume: { h24: 1_200_000 },
              },
              {
                chainId: "bsc",
                baseToken: { name: "PancakeSwap", symbol: "CAKE" },
                priceUsd: "2.45",
                liquidity: { usd: 12_000_000 },
                volume: { h24: 8_000_000 },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      const match = url.match(/api\.telegram\.org\/bot[^/]+\/([^?]+)/);
      const method = match ? match[1] : "unknown";
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      captured.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const app = express();
    app.use(express.json());
    registerTelegramBot(app, {
      dataDir: tmpDir,
      outboundFetch: mockFetch,
    });
    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;

    const send = async (txt: string, id: number) => {
      await fetch(`http://127.0.0.1:${port}/telegram/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-telegram-bot-api-secret-token": "stars-ux-secret",
        },
        body: JSON.stringify({
          message: {
            message_id: id,
            chat: { id: 60002, type: "private" },
            from: { id: 60002, username: "multichainscan" },
            text: txt,
          },
        }),
      });
      await new Promise((r) => setTimeout(r, 40));
    };

    try {
      await send("0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82", 1);
      const autoReply = String(captured.filter((c) => c.method === "sendMessage").at(-1)?.body.text || "");
      expect(autoReply).toContain("BNB Smart Chain");
      expect(autoReply).toContain("CAKE");

      await send("/scan 0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82 eth", 2);
      const hintReply = String(captured.filter((c) => c.method === "sendMessage").at(-1)?.body.text || "");
      expect(hintReply).toContain("Ethereum");
      expect(hintReply).toContain("WETH");
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
    }
  });
});
