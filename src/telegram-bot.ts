import crypto from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { Express, Request, Response } from "express";
import {
  runCexArbScanner,
  runCryptoMacroPulse,
  runMarketTechnicalSignals,
  runPerpFundingRadar,
} from "./cex-trading-services.js";
import { verifyBaseUsdcDepositTx } from "./credits.js";
import { runLaunchRadar, runPredictionMarketOdds } from "./suite-services.js";
import { runSolanaNewpairsAlpha } from "./utility-ai-services.js";
import { runSolanaTokenAudit } from "./v110-services.js";

const BOT_USERNAME = "BaseGuardRadarBot";
const PAY_TO_BASE = process.env.PAY_TO_ADDRESS || "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const PRO_MONTHLY_MICRO_USD = 49_000_000; // $49 USDC = 30 days
const PRO_WEEKLY_MICRO_USD = 15_000_000; // $15 USDC = 7 days
const FREE_DAILY_DM_LIMIT = 10;

interface TgSubscriber {
  chatId: number;
  chatType: string;
  username?: string;
  proUntilMs: number;
  alertsEnabled: boolean;
  dailyCount: number;
  dailyDate: string;
  totalQueries: number;
  joinedAt: string;
}

interface TgPersistedState {
  subscribers: Record<string, TgSubscriber>;
  redeemedTxHashes: string[];
  totalScans: number;
}

interface TgUpdate {
  update_id?: number;
  message?: {
    message_id: number;
    text?: string;
    caption?: string;
    chat: { id: number; type: string; title?: string; username?: string };
    from?: { id: number; username?: string; first_name?: string; is_bot?: boolean };
  };
  callback_query?: {
    id: string;
    data?: string;
    from?: { id: number; username?: string };
    message?: { chat: { id: number; type: string }; message_id: number };
  };
}

class TelegramStateStore {
  private subscribers = new Map<number, TgSubscriber>();
  private redeemedTxHashes = new Set<string>();
  private totalScans = 0;
  private readonly persistPath: string;

  constructor(persistPath: string) {
    this.persistPath = persistPath;
    this.load();
  }

  private load(): void {
    try {
      if (!existsSync(this.persistPath)) return;
      const parsed = JSON.parse(readFileSync(this.persistPath, "utf8")) as Partial<TgPersistedState>;
      for (const [k, v] of Object.entries(parsed.subscribers || {})) {
        this.subscribers.set(Number(k), v);
      }
      for (const h of parsed.redeemedTxHashes || []) {
        this.redeemedTxHashes.add(h.toLowerCase());
      }
      this.totalScans = Number(parsed.totalScans || 0);
    } catch {
      // ignore corrupted state
    }
  }

  private save(): void {
    try {
      const obj: TgPersistedState = {
        subscribers: Object.fromEntries(Array.from(this.subscribers.entries()).map(([k, v]) => [String(k), v])),
        redeemedTxHashes: Array.from(this.redeemedTxHashes),
        totalScans: this.totalScans,
      };
      const tmp = `${this.persistPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(obj, null, 2), "utf8");
      renameSync(tmp, this.persistPath);
    } catch {
      // non-fatal
    }
  }

  touch(chatId: number, chatType: string, username?: string): TgSubscriber {
    const today = new Date().toISOString().slice(0, 10);
    let sub = this.subscribers.get(chatId);
    if (!sub) {
      sub = {
        chatId,
        chatType,
        username,
        proUntilMs: 0,
        alertsEnabled: false,
        dailyCount: 0,
        dailyDate: today,
        totalQueries: 0,
        joinedAt: new Date().toISOString(),
      };
      this.subscribers.set(chatId, sub);
    }
    if (sub.dailyDate !== today) {
      sub.dailyDate = today;
      sub.dailyCount = 0;
    }
    if (username) sub.username = username;
    return sub;
  }

  recordQuery(chatId: number, chatType: string, username?: string): { allowed: boolean; sub: TgSubscriber } {
    const sub = this.touch(chatId, chatType, username);
    this.totalScans += 1;
    sub.totalQueries += 1;
    // Group chats are ALWAYS free & unlimited for viral growth
    if (chatType !== "private") {
      this.save();
      return { allowed: true, sub };
    }
    const isPro = sub.proUntilMs > Date.now();
    if (!isPro && sub.dailyCount >= FREE_DAILY_DM_LIMIT) {
      this.save();
      return { allowed: false, sub };
    }
    sub.dailyCount += 1;
    this.save();
    return { allowed: true, sub };
  }

  isPro(chatId: number): boolean {
    const sub = this.subscribers.get(chatId);
    return Boolean(sub && sub.proUntilMs > Date.now());
  }

  activatePro(chatId: number, chatType: string, txHash: string, days: number, username?: string): { ok: boolean; expiresAt: string } {
    const norm = txHash.toLowerCase();
    if (this.redeemedTxHashes.has(norm)) {
      return { ok: false, expiresAt: "" };
    }
    const sub = this.touch(chatId, chatType, username);
    const base = Math.max(Date.now(), sub.proUntilMs);
    sub.proUntilMs = base + days * 24 * 60 * 60 * 1000;
    sub.alertsEnabled = true;
    this.redeemedTxHashes.add(norm);
    this.save();
    return { ok: true, expiresAt: new Date(sub.proUntilMs).toISOString().slice(0, 10) };
  }

  toggleAlerts(chatId: number, chatType: string, username?: string): { enabled: boolean; isPro: boolean } {
    const sub = this.touch(chatId, chatType, username);
    const isPro = sub.proUntilMs > Date.now();
    sub.alertsEnabled = !sub.alertsEnabled;
    this.save();
    return { enabled: sub.alertsEnabled, isPro };
  }

  getAlertRecipients(): TgSubscriber[] {
    const now = Date.now();
    return Array.from(this.subscribers.values()).filter((s) => s.alertsEnabled && s.proUntilMs > now);
  }

  getStats(): { totalChats: number; groups: number; proActive: number; totalScans: number } {
    const now = Date.now();
    let groups = 0;
    let proActive = 0;
    for (const s of this.subscribers.values()) {
      if (s.chatType !== "private") groups++;
      if (s.proUntilMs > now) proActive++;
    }
    return { totalChats: this.subscribers.size, groups, proActive, totalScans: this.totalScans };
  }
}

function escapeHtml(text: string): string {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function fmtUsd(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "N/A";
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `$${(n / 1_000).toFixed(1)}K`;
  if (n >= 1) return `$${n.toFixed(2)}`;
  return `$${n.toPrecision(4)}`;
}

async function tgApi(token: string, method: string, body: Record<string, unknown>): Promise<void> {
  try {
    await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12_000),
    });
  } catch {
    // non-fatal network drop
  }
}

const MAIN_KEYBOARD = {
  inline_keyboard: [
    [
      { text: "⚡ CEX Arbitrage", callback_data: "cmd:arb" },
      { text: "🔥 Funding APR", callback_data: "cmd:funding" },
    ],
    [
      { text: "📊 BTC/ETH/SOL Signals", callback_data: "cmd:signals" },
      { text: "🎯 Polymarket Odds", callback_data: "cmd:polymarket" },
    ],
    [
      { text: "🚀 New Launches", callback_data: "cmd:launches" },
      { text: "🌍 Macro Pulse", callback_data: "cmd:macro" },
    ],
    [
      { text: "💎 Upgrade to Pro ($49/mo)", callback_data: "cmd:pro" },
      { text: "➕ Add to Group (Free)", url: `https://t.me/${BOT_USERNAME}?startgroup=true` },
    ],
  ],
};

function buildViralFooter(isGroup: boolean) {
  return {
    inline_keyboard: [
      isGroup
        ? [
            { text: "⚡ Live CEX Arb & Pro Alerts", url: `https://t.me/${BOT_USERNAME}?start=group` },
            { text: "🌐 BaseGuard API", url: "https://baseguard.xyz" },
          ]
        : [
            { text: "⚡ CEX Arb", callback_data: "cmd:arb" },
            { text: "🔥 Funding", callback_data: "cmd:funding" },
            { text: "💎 Pro Alerts", callback_data: "cmd:pro" },
          ],
    ],
  };
}

async function scanBaseAddressQuick(address: string): Promise<string> {
  // Fast on-chain + DEX check via DexScreener + BaseGuard internal API
  const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${address}`, {
    signal: AbortSignal.timeout(10_000),
  });
  const data = (await res.json()) as {
    pairs?: Array<{
      chainId?: string;
      dexId?: string;
      baseToken?: { name?: string; symbol?: string };
      priceUsd?: string;
      liquidity?: { usd?: number };
      volume?: { h24?: number };
      priceChange?: { h1?: number; h24?: number };
      fdv?: number;
      url?: string;
    }>;
  };
  const basePairs = (data.pairs || []).filter((p) => p.chainId === "base");
  const top = basePairs[0] || (data.pairs || [])[0];

  // Also check BaseGuard's own live token-risk-audit via loopback/public proxy secret if set
  let auditSummary = "";
  const proxySecret = process.env.RAPIDAPI_PROXY_SECRET || "";
  if (proxySecret) {
    try {
      const aRes = await fetch("https://baseguard.xyz/api/v1/token-risk-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-RapidAPI-Proxy-Secret": proxySecret },
        body: JSON.stringify({ address, chain: "base" }),
        signal: AbortSignal.timeout(12_000),
      });
      if (aRes.ok) {
        const a = (await aRes.json()) as {
          risk?: { score?: number; verdict?: string; recommendedAction?: string };
          tokenMetadata?: { name?: string; symbol?: string };
          securitySignals?: { isUpgradeableProxy?: boolean };
        };
        const icon =
          a.risk?.verdict === "SAFE" ? "🟢" : a.risk?.verdict === "CAUTION" ? "🟡" : "🔴";
        auditSummary =
          `\n${icon} <b>Risk Verdict:</b> <code>${escapeHtml(a.risk?.verdict || "UNKNOWN")}</code> (Score: <b>${a.risk?.score ?? "?"}/100</b>)\n` +
          `🛡 <b>Proxy Upgradeable:</b> ${a.securitySignals?.isUpgradeableProxy ? "⚠️ YES" : "✅ No"}\n` +
          `📌 <b>Action:</b> <code>${escapeHtml(a.risk?.recommendedAction || "REVIEW")}</code>`;
      }
    } catch {
      // ignore fallback
    }
  }

  const name = top?.baseToken?.name || "Base Token";
  const sym = top?.baseToken?.symbol || "TOKEN";
  const price = top?.priceUsd ? `$${top.priceUsd}` : "N/A";
  const liq = fmtUsd(top?.liquidity?.usd);
  const vol = fmtUsd(top?.volume?.h24);
  const chg24 = top?.priceChange?.h24 !== undefined ? `${top.priceChange.h24 > 0 ? "+" : ""}${top.priceChange.h24}%` : "N/A";

  return (
    `🦅 <b>BaseGuard Scan — ${escapeHtml(name)} (${escapeHtml(sym)})</b>\n` +
    `<code>${escapeHtml(address)}</code>\n` +
    `💰 <b>Price:</b> ${price} (${chg24} 24h)\n` +
    `💧 <b>Liquidity:</b> ${liq} | 📊 <b>24h Vol:</b> ${vol}` +
    auditSummary +
    `\n\n<i>⚡ Instant CEX Arb, Funding APR & Pro Alerts → @${BOT_USERNAME}</i>`
  );
}

async function scanSolanaMint(mint: string): Promise<string> {
  const res = await runSolanaTokenAudit({ mint });
  const r = res as unknown as {
    name?: string;
    symbol?: string;
    riskScore?: number;
    verdict?: string;
    checks?: Record<string, unknown>;
    market?: { priceUsd?: number; liquidityUsd?: number; volume24hUsd?: number };
  };
  const icon = r.verdict === "SAFE" ? "🟢" : r.verdict === "CAUTION" ? "🟡" : "🔴";
  return (
    `🦅 <b>BaseGuard Solana Scan — ${escapeHtml(r.name || "SPL Token")} (${escapeHtml(r.symbol || "SPL")})</b>\n` +
    `<code>${escapeHtml(mint)}</code>\n` +
    `${icon} <b>Verdict:</b> <code>${escapeHtml(r.verdict || "REVIEW")}</code> (Risk: <b>${r.riskScore ?? "?"}/100</b>)\n` +
    `💰 <b>Price:</b> ${fmtUsd(r.market?.priceUsd)} | 💧 <b>Liq:</b> ${fmtUsd(r.market?.liquidityUsd)} | 📊 <b>24h Vol:</b> ${fmtUsd(r.market?.volume24hUsd)}\n\n` +
    `<i>⚡ Instant CEX Arb, Funding APR & Pro Alerts → @${BOT_USERNAME}</i>`
  );
}

async function buildArbMessage(symbolArg?: string): Promise<string> {
  const syms = symbolArg ? [symbolArg.toUpperCase()] : ["BTC", "ETH", "SOL", "DOGE"];
  const lines: string[] = ["⚡ <b>BaseGuard Live CEX Arbitrage Scanner</b>\n<i>OKX · Coinbase · Kraken real-time spreads</i>\n"];
  for (const s of syms) {
    try {
      const a = (await runCexArbScanner({ symbol: s as "BTC" })) as unknown as {
        symbol?: string;
        actionableArb?: boolean;
        spreadPct?: number;
        spreadUsd?: number;
        bestBuyVenue?: string;
        bestBuyPriceUsd?: number;
        bestSellVenue?: string;
        bestSellPriceUsd?: number;
      };
      const flag = a.actionableArb ? "🟢 ARB" : "⚪";
      lines.push(
        `${flag} <b>${a.symbol || s}</b> | Spread: <b>${Number(a.spreadPct || 0).toFixed(3)}%</b> (${fmtUsd(a.spreadUsd)})\n` +
          `   Buy <code>${a.bestBuyVenue || "?"}</code> (${fmtUsd(a.bestBuyPriceUsd)}) → Sell <code>${a.bestSellVenue || "?"}</code> (${fmtUsd(a.bestSellPriceUsd)})`
      );
    } catch {
      lines.push(`⚪ <b>${escapeHtml(s)}</b> — feed temporarily busy`);
    }
  }
  lines.push(`\n<i>Tip: /arb SOL or /pro for real-time 24/7 spread alerts</i>`);
  return lines.join("\n");
}

async function buildFundingMessage(): Promise<string> {
  const f = (await runPerpFundingRadar({
    symbols: ["BTC", "ETH", "SOL", "DOGE", "XRP", "BNB", "AVAX", "SUI"],
  })) as unknown as {
    rates?: Array<{
      symbol: string;
      venue: string;
      fundingRatePct: number;
      annualizedAprPct: number;
      squeezeRisk: string;
      strategy: string;
    }>;
  };
  const lines = ["🔥 <b>BaseGuard Perpetual Funding Rate Radar</b>\n<i>Top annualized funding APR opportunities</i>\n"];
  for (const r of (f.rates || []).slice(0, 8)) {
    const icon = r.annualizedAprPct >= 15 ? "🔥" : r.annualizedAprPct < 0 ? "❄️" : "⚡";
    lines.push(
      `${icon} <b>${r.symbol}</b> (${r.venue}): <b>${r.fundingRatePct.toFixed(4)}%</b> | APR: <b>${r.annualizedAprPct.toFixed(1)}%</b> | <code>${r.squeezeRisk}</code>`
    );
  }
  lines.push(`\n<i>Use /alerts (Pro) to get instant alerts when APR &gt; 15%</i>`);
  return lines.join("\n");
}

async function buildSignalsMessage(symbolArg?: string): Promise<string> {
  const syms = symbolArg ? [symbolArg.toUpperCase()] : ["BTC", "ETH", "SOL"];
  const lines = ["📊 <b>BaseGuard 1H Technical Signals</b>\n<i>RSI(14) · EMA20/50 · MACD · Bollinger</i>\n"];
  for (const s of syms) {
    try {
      const sig = (await runMarketTechnicalSignals({ symbol: s as "BTC", timeframe: "1H" })) as unknown as {
        symbol?: string;
        priceUsd?: number;
        signal?: string;
        score?: number;
        confidence?: number;
        indicators?: { rsi14?: number };
        levels?: { support20?: number; resistance20?: number };
      };
      const sigStr = sig.signal || "HOLD";
      const icon = sigStr.includes("BUY") ? "🟢" : sigStr.includes("SELL") ? "🔴" : "🟡";
      lines.push(
        `${icon} <b>${sig.symbol || s}</b> (${fmtUsd(sig.priceUsd)}) → <b>${sigStr}</b> (Score ${sig.score ?? 0}, Conf ${sig.confidence ?? 0}%)\n` +
          `   RSI14: <code>${sig.indicators?.rsi14 ?? "?"}</code> | Sup: ${fmtUsd(sig.levels?.support20)} | Res: ${fmtUsd(sig.levels?.resistance20)}`
      );
    } catch {
      lines.push(`🟡 <b>${escapeHtml(s)}</b> — unavailable`);
    }
  }
  return lines.join("\n");
}

async function buildPolymarketMessage(query = "Bitcoin"): Promise<string> {
  const data = await runPredictionMarketOdds({
    query,
    limit: 5,
    paymentNetwork: "base",
    priceUsd: "$0.003",
    payer: "telegram-bot",
    paymentRail: "x402-usdc",
  });
  const lines = [`🎯 <b>Polymarket Live Odds — "${escapeHtml(query)}"</b>\n`];
  for (const m of (data.markets || []).slice(0, 5)) {
    const yes = Array.isArray(m.probabilities) ? (Number(m.probabilities[0] || 0) * 100).toFixed(1) : "?";
    lines.push(
      `• <b>${escapeHtml(m.question)}</b>\n` +
        `  YES: <b>${yes}%</b> | 24h Vol: ${fmtUsd(m.volume24hUsd)} | Liq: ${fmtUsd(m.liquidityUsd)}`
    );
  }
  lines.push(`\n<i>Try /polymarket Ethereum or /polymarket Fed</i>`);
  return lines.join("\n");
}

async function buildLaunchesMessage(network = "solana"): Promise<string> {
  if (network === "base") {
    const data = await runLaunchRadar({
      limit: 5,
      minLiquidityUsd: 10000,
      paymentNetwork: "base",
      priceUsd: "$0.008",
      payer: "telegram-bot",
      paymentRail: "x402-usdc",
    });
    const lines = ["🚀 <b>BaseGuard Base DEX Launch Radar</b>\n"];
    for (const t of (data.tokens || []).slice(0, 5)) {
      lines.push(
        `• <b>${escapeHtml(t.symbol)}</b> (${t.dex}) — ${fmtUsd(t.priceUsd)} | Liq: ${fmtUsd(t.liquidityUsd)} | <code>${t.safetyVerdict}</code>\n` +
          `  <code>${t.address}</code>`
      );
    }
    return lines.join("\n");
  }
  const data = (await runSolanaNewpairsAlpha({ limit: 5, minLiquidityUsd: 10000, sortBy: "volume24h" })) as unknown as {
    pairs?: Array<{
      symbol: string;
      dex: string;
      volume24hUsd: number;
      liquidityUsd: number;
      signal: string;
      mint: string;
    }>;
  };
  const lines = ["🚀 <b>BaseGuard Solana New Pairs Alpha</b>\n"];
  for (const p of (data.pairs || []).slice(0, 5)) {
    lines.push(
      `• <b>${escapeHtml(p.symbol)}</b> (${p.dex}) — 24h Vol: ${fmtUsd(p.volume24hUsd)} | Liq: ${fmtUsd(p.liquidityUsd)} | <b>${p.signal}</b>\n` +
        `  <code>${p.mint}</code>`
    );
  }
  lines.push(`\n<i>Try /launches base for Base DEX pairs</i>`);
  return lines.join("\n");
}

async function buildMacroMessage(): Promise<string> {
  const m = (await runCryptoMacroPulse()) as unknown as {
    regime?: string;
    fearGreed?: { value?: number; classification?: string };
    majors?: Record<string, { priceUsd?: number; change24hPct?: number | null }>;
  };
  const lines = [
    `🌍 <b>BaseGuard Crypto Macro Pulse</b>`,
    `Regime: <b>${escapeHtml(m.regime || "NEUTRAL")}</b> | Fear &amp; Greed: <b>${m.fearGreed?.value ?? "?"} (${escapeHtml(m.fearGreed?.classification || "N/A")})</b>\n`,
  ];
  for (const [sym, c] of Object.entries(m.majors || {}).slice(0, 6)) {
    const chg =
      c.change24hPct !== null && c.change24hPct !== undefined
        ? `${c.change24hPct > 0 ? "+" : ""}${c.change24hPct.toFixed(2)}%`
        : "N/A";
    lines.push(`• <b>${escapeHtml(sym)}</b>: ${fmtUsd(c.priceUsd)} (${chg})`);
  }
  return lines.join("\n");
}

function buildProMessage(isPro: boolean): string {
  return (
    `💎 <b>BaseGuard Pro — Unlimited Trading &amp; Security Radar</b>\n\n` +
    (isPro ? `✅ <b>Status: ACTIVE PRO SUBSCRIBER</b>\n\n` : "") +
    `<b>What Pro unlocks:</b>\n` +
    `• ⚡ <b>24/7 Real-Time Push Alerts</b> (CEX arb spreads, high funding APR &gt; 15%, Solana accumulation launches)\n` +
    `• ♾️ <b>Unlimited Private Scans &amp; Signals</b> (no 10/day cap)\n` +
    `• 🛡 <b>Priority Honeypot &amp; Rug Audits</b> (Base + Solana)\n\n` +
    `<b>Plans (Instant On-Chain Activation):</b>\n` +
    `• 🗓 <b>Pro Monthly:</b> <b>$49 USDC</b> (30 days)\n` +
    `• ⚡ <b>Pro Weekly Trial:</b> <b>$15 USDC</b> (7 days)\n\n` +
    `<b>How to activate in 30 seconds:</b>\n` +
    `1. Send <b>$49 USDC</b> (or $15 USDC for 7-day trial) on <b>Base Network</b> to:\n` +
    `<code>${PAY_TO_BASE}</code>\n` +
    `2. Reply here with:\n` +
    `<code>/verify 0xYOUR_BASE_TX_HASH</code>\n\n` +
    `<i>Your Pro access activates automatically on-chain! Need API access? Visit https://baseguard.xyz</i>`
  );
}

export function registerTelegramBot(app: Express): void {
  const token = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
  const webhookSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || "").trim();
  const statePath = process.env.TELEGRAM_STATE_PATH || "/tmp/baseguard-telegram-state.json";
  const store = new TelegramStateStore(statePath);

  async function dispatchCommand(
    botToken: string,
    chatId: number,
    chatType: string,
    username: string | undefined,
    rawText: string,
    replyToMessageId?: number
  ): Promise<void> {
    const text = rawText.trim();
    const isGroup = chatType !== "private";
    const lower = text.toLowerCase();

    // Admin stats
    if (lower === "/stats" || lower.startsWith(`/stats@${BOT_USERNAME.toLowerCase()}`)) {
      const s = store.getStats();
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: `📈 <b>BaseGuard Bot Stats</b>\nChats: <b>${s.totalChats}</b> | Groups: <b>${s.groups}</b> | Pro Active: <b>${s.proActive}</b> | Total Queries: <b>${s.totalScans}</b>`,
      });
      return;
    }

    // /start or /help
    if (lower.startsWith("/start") || lower.startsWith("/help")) {
      store.touch(chatId, chatType, username);
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: MAIN_KEYBOARD,
        text:
          `🦅 <b>Welcome to BaseGuard Crypto Scanner &amp; Arbitrage Radar</b>\n\n` +
          `Paste any <b>Base (0x...)</b> or <b>Solana</b> token address for an instant honeypot/rug audit, or use live trading commands:\n\n` +
          `• <code>/arb BTC</code> — Live CEX Arbitrage (OKX/Coinbase/Kraken)\n` +
          `• <code>/funding</code> — Top Perp Funding Rate APRs\n` +
          `• <code>/signals ETH</code> — 1H RSI/EMA/MACD BUY/SELL Signals\n` +
          `• <code>/polymarket Bitcoin</code> — Live Polymarket Odds\n` +
          `• <code>/launches solana</code> — New High-Volume DEX Pairs\n` +
          `• <code>/scan 0x...</code> — Token Security &amp; Risk Audit\n` +
          `• <code>/pro</code> — Unlimited + 24/7 Push Alerts ($49/mo)\n\n` +
          `💡 <i>Add @${BOT_USERNAME} to your crypto Telegram group for <b>100% FREE unlimited</b> instant token scans!</i>`,
      });
      return;
    }

    // /pro
    if (lower.startsWith("/pro")) {
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: buildProMessage(store.isPro(chatId)),
      });
      return;
    }

    // /verify <txHash>
    if (lower.startsWith("/verify")) {
      const txHash = text.split(/\s+/)[1] || "";
      if (!txHash) {
        await tgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `Usage: <code>/verify 0xYOUR_BASE_USDC_TX_HASH</code>`,
        });
        return;
      }
      const check = await verifyBaseUsdcDepositTx({ txHash, payTo: PAY_TO_BASE });
      if (!check.ok) {
        await tgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `❌ <b>Verification Failed:</b> ${escapeHtml(check.message)}`,
        });
        return;
      }
      const days =
        check.depositedMicroUsd >= PRO_MONTHLY_MICRO_USD
          ? 30
          : check.depositedMicroUsd >= PRO_WEEKLY_MICRO_USD
            ? 7
            : 0;
      if (days === 0) {
        await tgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `⚠️ Received <b>$${(check.depositedMicroUsd / 1e6).toFixed(2)} USDC</b> — minimum is <b>$15 USDC</b> (7-day Pro) or <b>$49 USDC</b> (30-day Pro).`,
        });
        return;
      }
      const act = store.activatePro(chatId, chatType, txHash, days, username);
      if (!act.ok) {
        await tgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `⚠️ This transaction hash was already redeemed.`,
        });
        return;
      }
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: `🎉 <b>BaseGuard Pro Activated (${days} Days)!</b>\nExpires: <b>${act.expiresAt}</b>\n✅ Unlimited scans unlocked\n✅ 24/7 Real-Time Arbitrage &amp; Funding Alerts enabled!`,
      });
      return;
    }

    // /alerts
    if (lower.startsWith("/alerts")) {
      const res = store.toggleAlerts(chatId, chatType, username);
      if (!res.isPro) {
        await tgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `🔔 <b>24/7 Real-Time Push Alerts are a Pro feature.</b>\n\n` + buildProMessage(false),
        });
        return;
      }
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: res.enabled
          ? `🔔 <b>Real-Time Pro Alerts ENABLED!</b> You'll be notified automatically on actionable CEX arb spreads &amp; high funding APRs.`
          : `🔕 <b>Real-Time Pro Alerts PAUSED.</b> Send /alerts again anytime to resume.`,
      });
      return;
    }

    // Rate-limit check for data commands in private DMs (groups are always free!)
    const isCommand = lower.startsWith("/");
    const evmMatch = text.match(/0x[a-fA-F0-9]{40}/);
    const solMatch = !evmMatch && !isCommand && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(text) ? text : null;
    if (!isCommand && !evmMatch && !solMatch) {
      return; // Ignore normal chatter in groups!
    }

    const quota = store.recordQuery(chatId, chatType, username);
    if (!quota.allowed) {
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text:
          `⏳ <b>Daily Free Limit Reached (${FREE_DAILY_DM_LIMIT}/${FREE_DAILY_DM_LIMIT})</b>\n\n` +
          `Upgrade to <b>BaseGuard Pro</b> for unlimited scans + 24/7 live arbitrage alerts:\n` +
          `Send /pro to activate instantly with USDC!`,
      });
      return;
    }

    let replyHtml = "";
    try {
      if (lower.startsWith("/arb")) {
        const sym = text.split(/\s+/)[1];
        replyHtml = await buildArbMessage(sym);
      } else if (lower.startsWith("/funding")) {
        replyHtml = await buildFundingMessage();
      } else if (lower.startsWith("/signals") || lower.startsWith("/signal")) {
        const sym = text.split(/\s+/)[1];
        replyHtml = await buildSignalsMessage(sym);
      } else if (lower.startsWith("/polymarket") || lower.startsWith("/poly")) {
        const q = text.replace(/^\/\w+(@\w+)?\s*/i, "").trim() || "Bitcoin";
        replyHtml = await buildPolymarketMessage(q);
      } else if (lower.startsWith("/launches") || lower.startsWith("/launch")) {
        const net = (text.split(/\s+/)[1] || "solana").toLowerCase();
        replyHtml = await buildLaunchesMessage(net);
      } else if (lower.startsWith("/macro")) {
        replyHtml = await buildMacroMessage();
      } else if (lower.startsWith("/scan")) {
        const target = text.split(/\s+/)[1] || "";
        if (/^0x[a-fA-F0-9]{40}$/.test(target)) {
          replyHtml = await scanBaseAddressQuick(target);
        } else if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(target)) {
          replyHtml = await scanSolanaMint(target);
        } else {
          replyHtml = `Usage: <code>/scan 0xBaseAddress</code> or <code>/scan SolanaMintAddress</code>`;
        }
      } else if (evmMatch) {
        replyHtml = await scanBaseAddressQuick(evmMatch[0]);
      } else if (solMatch) {
        replyHtml = await scanSolanaMint(solMatch);
      }
    } catch (err) {
      replyHtml = `⚠️ Feed error: ${escapeHtml(err instanceof Error ? err.message : "try again shortly")}`;
    }

    if (replyHtml) {
      await tgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        disable_web_page_preview: true,
        reply_to_message_id: isGroup ? replyToMessageId : undefined,
        reply_markup: buildViralFooter(isGroup),
        text: replyHtml,
      });
    }
  }

  app.post("/telegram/webhook", (req: Request, res: Response) => {
    const activeToken = (process.env.TELEGRAM_BOT_TOKEN || token).trim();
    if (!activeToken) {
      res.status(503).json({ error: "TELEGRAM_BOT_NOT_CONFIGURED" });
      return;
    }
    const expectedSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || webhookSecret).trim();
    if (expectedSecret) {
      const provided = String(req.header("x-telegram-bot-api-secret-token") || "");
      const a = Buffer.from(provided);
      const b = Buffer.from(expectedSecret);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: "INVALID_WEBHOOK_SECRET" });
        return;
      }
    }

    // Respond 200 immediately so Telegram never retries slow commands
    res.status(200).json({ ok: true });

    const update = (req.body || {}) as TgUpdate;
    const cbData = update.callback_query?.data;
    const cbMsg = update.callback_query?.message;
    if (update.callback_query && cbData && cbMsg) {
      const cmd = cbData.replace(/^cmd:/, "/");
      void tgApi(activeToken, "answerCallbackQuery", { callback_query_id: update.callback_query.id });
      void dispatchCommand(
        activeToken,
        cbMsg.chat.id,
        cbMsg.chat.type,
        update.callback_query.from?.username,
        cmd
      );
      return;
    }

    if (update.message && !update.message.from?.is_bot) {
      const txt = update.message.text || update.message.caption || "";
      if (txt.trim()) {
        void dispatchCommand(
          activeToken,
          update.message.chat.id,
          update.message.chat.type,
          update.message.from?.username,
          txt,
          update.message.message_id
        );
      }
    }
  });

  // 10-minute background alert broadcaster for active Pro subscribers (disabled during tests)
  if (token && process.env.NODE_ENV !== "test" && !process.env.VITEST) {
    const interval = setInterval(async () => {
      const recipients = store.getAlertRecipients();
      if (recipients.length === 0) return;
      try {
        const f = (await runPerpFundingRadar({
          symbols: ["BTC", "ETH", "SOL", "DOGE", "XRP", "BNB", "AVAX", "SUI"],
        })) as unknown as {
          rates?: Array<{
            symbol: string;
            venue: string;
            fundingRatePct: number;
            annualizedAprPct: number;
            squeezeRisk: string;
            strategy: string;
          }>;
        };
        const top = (f.rates || []).find((r) => Math.abs(r.annualizedAprPct) >= 15);
        if (top) {
          const msg =
            `🚨 <b>BaseGuard Pro Funding Alert</b>\n` +
            `<b>${top.symbol}</b> (${top.venue}): <b>${top.fundingRatePct.toFixed(4)}%</b> | APR: <b>${top.annualizedAprPct.toFixed(1)}%</b>\n` +
            `Strategy: <code>${top.strategy}</code> | Squeeze Risk: <code>${top.squeezeRisk}</code>`;
          for (const r of recipients) {
            await tgApi(token, "sendMessage", { chat_id: r.chatId, parse_mode: "HTML", text: msg });
          }
        }
      } catch {
        // non-fatal
      }
    }, 10 * 60 * 1000);
    interval.unref?.();
  }
}
