import crypto from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Express, Request, Response } from "express";
import { verifyMessage, type Hex } from "viem";
import { resolvePersistentFilePath, type SharedRedeemedTxStore } from "./storage.js";
import {
  runCexArbScanner,
  runCryptoMacroPulse,
  runMarketTechnicalSignals,
  runPerpFundingRadar,
} from "./cex-trading-services.js";
import { verifyBaseUsdcDepositTx } from "./credits.js";
import { EVM_CHAIN_CONFIGS, normalizeEvmChain, type SupportedEvmChain } from "./evm-chains.js";
import { runLaunchRadar, runPredictionMarketOdds } from "./suite-services.js";
import { runSolanaNewpairsAlpha } from "./utility-ai-services.js";
import { runSolanaTokenAudit } from "./v110-services.js";
import {
  GroupScanLimiter,
  buildReportUrl,
  formatDetectiveSummary,
  groupAttributionCode,
  type DetectiveSummaryInput,
} from "./telegram-group.js";

const BOT_USERNAME = "BaseGuardRadarBot";
const PAY_TO_BASE = process.env.PAY_TO_ADDRESS || "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const PRO_MONTHLY_MICRO_USD = 49_000_000; // $49 USDC = 30 days
const PRO_WEEKLY_MICRO_USD = 15_000_000; // $15 USDC = 7 days
export const TELEGRAM_STAR_NET_USD = 0.013;
export const TELEGRAM_STAR_BUYER_USD = 0.02;
export const PRO_MONTHLY_TARGET_NET_USD = 29;
export type TelegramProCheckoutMode = "stars" | "web_checkout";

export interface TelegramBotOptions {
  dataDir?: string;
  sharedRedeemedTxStore?: SharedRedeemedTxStore;
  outboundFetch?: typeof fetch;
  payTo?: string;
  publicBaseUrl?: string;
  proCheckoutMode?: TelegramProCheckoutMode;
  allowInBotUsdcVerify?: boolean;
  proStarsPrice?: number;
  proWeeklyStarsPrice?: number;
  onProActivated?: (info: { chatId: number; method: "stars" | "usdc"; days: number }) => void;
  /**
   * Free detective audit for group/DM address scans (verdict + evidence).
   * Injected by app.ts (auditContractRisk) to avoid a circular import.
   * Without it the bot falls back to the DexScreener quick scan.
   */
  detectiveAudit?: (address: string) => Promise<DetectiveSummaryInput>;
  onGroupScan?: (info: { chatId: number; ref: string; address: string }) => void;
}

export function computeGrossedUpStars(targetNetUsd: number): {
  targetNetUsd: number;
  stars: number;
  approxBuyerUsd: number;
} {
  const safeTarget = Number.isFinite(targetNetUsd) && targetNetUsd > 0 ? targetNetUsd : 0;
  const stars = safeTarget === 0 ? 0 : Math.ceil(safeTarget / TELEGRAM_STAR_NET_USD);
  const approxBuyerUsd = Number((stars * TELEGRAM_STAR_BUYER_USD).toFixed(2));
  return {
    targetNetUsd: safeTarget,
    stars,
    approxBuyerUsd,
  };
}

export function buildTelegramVerifySignUrl(
  publicBaseUrl: string,
  chatId: number,
  txHash?: string
): string {
  const base = (publicBaseUrl || "https://baseguard.xyz").trim().replace(/\/+$/, "");
  const params = new URLSearchParams({
    intent: "telegram-pro",
    chatId: String(chatId),
  });
  const cleanTx = txHash?.trim();
  if (cleanTx) {
    params.set("txHash", cleanTx);
  }
  return `${base}/credits?${params.toString()}`;
}

export function buildTelegramVerifyMessage(txHash: string, chatId: number): string {
  const normalizedTx = txHash.trim().toLowerCase() || "<txHash>";
  return `BaseGuard Telegram Pro: ${normalizedTx}:${chatId}`;
}

const PRO_MONTHLY_STARS = computeGrossedUpStars(PRO_MONTHLY_TARGET_NET_USD).stars; // 2,231 Stars (~$44.62 buyer, $29 net)
const PRO_WEEKLY_STARS = 750; // ~$15 buyer (~$9.75 net) in Telegram Stars (XTR)
const FREE_DAILY_DM_LIMIT = 3;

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

interface TgGroupSettings {
  chatId: number;
  title?: string;
  username?: string;
  /** Silent mode: bare addresses ignored, only explicit /scan answered. */
  quiet: boolean;
  scans: number;
  joinedAt: string;
  updatedAt: string;
}

interface TgPersistedState {
  subscribers: Record<string, TgSubscriber>;
  redeemedTxHashes: string[];
  totalScans: number;
  groups?: Record<string, TgGroupSettings>;
}

interface TgUpdate {
  update_id?: number;
  pre_checkout_query?: {
    id: string;
    from: { id: number; username?: string };
    currency: string;
    total_amount: number;
    invoice_payload: string;
  };
  message?: {
    message_id: number;
    text?: string;
    caption?: string;
    successful_payment?: {
      currency: string;
      total_amount: number;
      invoice_payload: string;
      telegram_payment_charge_id: string;
    };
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

export class TelegramStateStore {
  private subscribers = new Map<number, TgSubscriber>();
  private groups = new Map<number, TgGroupSettings>();
  private redeemedTxHashes = new Set<string>();
  private totalScans = 0;
  private readonly persistPath: string;
  private readonly sharedRedeemedTxStore: SharedRedeemedTxStore | null;

  constructor(persistPath: string, sharedRedeemedTxStore?: SharedRedeemedTxStore) {
    this.persistPath = persistPath;
    this.sharedRedeemedTxStore = sharedRedeemedTxStore ?? null;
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
        const norm = h.trim().toLowerCase();
        this.redeemedTxHashes.add(norm);
        if (
          this.sharedRedeemedTxStore &&
          (norm.startsWith("0x") || norm.startsWith("stars:")) &&
          !this.sharedRedeemedTxStore.isRedeemed(norm)
        ) {
          this.sharedRedeemedTxStore.seedLegacyRedeemed(norm, "telegram-pro", "legacy");
        }
      }
      for (const [k, v] of Object.entries(parsed.groups || {})) {
        if (v && typeof v === "object") this.groups.set(Number(k), v);
      }
      this.totalScans = Number(parsed.totalScans || 0);
    } catch {
      // ignore corrupted state
    }
  }

  private save(): void {
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const obj: TgPersistedState = {
        subscribers: Object.fromEntries(Array.from(this.subscribers.entries()).map(([k, v]) => [String(k), v])),
        redeemedTxHashes: Array.from(this.redeemedTxHashes),
        totalScans: this.totalScans,
        groups: Object.fromEntries(
          Array.from(this.groups.entries()).map(([k, v]) => [String(k), v])
        ),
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

  activatePro(
    chatId: number,
    chatType: string,
    txHash: string,
    days: number,
    username?: string,
    useSharedTxLedger = true,
    paymentDetails?: {
      rail?: "base_usdc" | "telegram_stars";
      amountMicroUsd?: number;
    }
  ): { ok: boolean; expiresAt: string } {
    const norm = txHash.trim().toLowerCase();
    const rail =
      paymentDetails?.rail ?? (norm.startsWith("stars:") ? "telegram_stars" : "base_usdc");
    const amountMicroUsd =
      paymentDetails?.amountMicroUsd ??
      (days >= 30 ? PRO_MONTHLY_MICRO_USD : PRO_WEEKLY_MICRO_USD);
    if (
      this.redeemedTxHashes.has(norm) ||
      (useSharedTxLedger && this.sharedRedeemedTxStore?.isRedeemed(norm, rail))
    ) {
      return { ok: false, expiresAt: "" };
    }
    if (useSharedTxLedger && this.sharedRedeemedTxStore) {
      const assetAccount =
        rail === "telegram_stars" ? "asset:telegram_stars" : "asset:base_usdc";
      const claimed = this.sharedRedeemedTxStore.markRedeemed(
        norm,
        "telegram-pro",
        `tg:${chatId}`,
        {
          rail,
          amountMicroUsd,
          entries: [
            {
              account: assetAccount,
              direction: "DEBIT",
              amountMicroUsd,
              note: `Telegram Pro (${days}d) via ${rail} (${norm})`,
            },
            {
              account: "revenue:telegram_pro",
              direction: "CREDIT",
              amountMicroUsd,
              note: `Telegram Pro subscription for chat ${chatId}`,
            },
          ],
          metadata: {
            chatId,
            chatType,
            days,
            rail,
          },
        }
      );
      if (!claimed) {
        return { ok: false, expiresAt: "" };
      }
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

  getStats(): {
    totalChats: number;
    groups: number;
    proActive: number;
    totalScans: number;
    groupScans: number;
    quietGroups: number;
  } {
    const now = Date.now();
    let groups = 0;
    let proActive = 0;
    for (const s of this.subscribers.values()) {
      if (s.chatType !== "private") groups++;
      if (s.proUntilMs > now) proActive++;
    }
    let groupScans = 0;
    let quietGroups = 0;
    for (const g of this.groups.values()) {
      groupScans += g.scans || 0;
      if (g.quiet) quietGroups++;
    }
    return {
      totalChats: this.subscribers.size,
      groups: Math.max(groups, this.groups.size),
      proActive,
      totalScans: this.totalScans,
      groupScans,
      quietGroups,
    };
  }

  touchGroup(chatId: number, title?: string, username?: string): TgGroupSettings {
    let group = this.groups.get(chatId);
    if (!group) {
      group = {
        chatId,
        title,
        username,
        quiet: false,
        scans: 0,
        joinedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      this.groups.set(chatId, group);
      this.save();
    } else if ((title && group.title !== title) || (username && group.username !== username)) {
      if (title) group.title = title;
      if (username) group.username = username;
      group.updatedAt = new Date().toISOString();
      this.save();
    }
    return group;
  }

  isGroupQuiet(chatId: number): boolean {
    return Boolean(this.groups.get(chatId)?.quiet);
  }

  setGroupQuiet(chatId: number, quiet: boolean): TgGroupSettings {
    const group = this.touchGroup(chatId);
    group.quiet = quiet;
    group.updatedAt = new Date().toISOString();
    this.save();
    return group;
  }

  recordGroupScan(chatId: number): void {
    const group = this.touchGroup(chatId);
    group.scans += 1;
    group.updatedAt = new Date().toISOString();
    this.save();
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

async function tgApi(
  token: string,
  method: string,
  body: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch
): Promise<void> {
  try {
    await fetchImpl(`https://api.telegram.org/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12_000),
    });
  } catch {
    // non-fatal network drop
  }
}

async function tgApiJson(
  token: string,
  method: string,
  body: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch
): Promise<unknown> {
  try {
    const res = await fetchImpl(`https://api.telegram.org/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12_000),
    });
    const data = (await res.json()) as { ok?: boolean; result?: unknown };
    return data?.ok ? data.result : null;
  } catch {
    return null;
  }
}

const MAIN_KEYBOARD = {
  inline_keyboard: [
    [
      { text: "⚡ Live Arbitrage", callback_data: "cmd:arb" },
      { text: "🔥 Funding Yield (APR)", callback_data: "cmd:funding" },
    ],
    [
      { text: "📊 Technical Signals (1H)", callback_data: "cmd:signals" },
      { text: "🎯 Polymarket Odds", callback_data: "cmd:polymarket" },
    ],
    [
      { text: "🚀 Trending New Coins", callback_data: "cmd:launches" },
      { text: "🛡 Scan a Token", callback_data: "cmd:scan_help" },
    ],
    [
      { text: "🌍 Market Mood", callback_data: "cmd:macro" },
      { text: "💎 Pro Alerts", callback_data: "cmd:pro" },
    ],
    [
      { text: "➕ Add Free Scanner to Your Group", url: `https://t.me/${BOT_USERNAME}?startgroup=true` },
    ],
  ],
};

function buildProKeyboard(params: {
  mode: TelegramProCheckoutMode;
  publicBaseUrl: string;
  chatId: number;
  monthlyStars: number;
  weeklyStars: number;
}) {
  if (params.mode === "web_checkout") {
    return {
      inline_keyboard: [
        [
          {
            text: "🌐 Upgrade on BaseGuard Web",
            url: buildTelegramVerifySignUrl(params.publicBaseUrl, params.chatId),
          },
        ],
        [
          { text: "🔔 Toggle Alerts", callback_data: "cmd:alerts" },
          { text: "⬅️ Back to Main Menu", callback_data: "cmd:start" },
        ],
      ],
    };
  }
  return {
    inline_keyboard: [
      [
        {
          text: `⭐ Pay ${params.weeklyStars.toLocaleString("en-US")} Stars (7 Days)`,
          callback_data: "cmd:buy_stars_7",
        },
        {
          text: `⭐ Pay ${params.monthlyStars.toLocaleString("en-US")} Stars (30 Days)`,
          callback_data: "cmd:buy_stars_30",
        },
      ],
      [
        { text: "🔔 Toggle Alerts", callback_data: "cmd:alerts" },
        { text: "⬅️ Back to Main Menu", callback_data: "cmd:start" },
      ],
    ],
  };
}

const SCAN_HELP_KEYBOARD = {
  inline_keyboard: [
    [
      { text: "🧪 Try Example Scan (Base USDC)", callback_data: "cmd:scan 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    ],
    [
      { text: "⬅️ Back to Main Menu", callback_data: "cmd:start" },
    ],
  ],
};

function buildViralFooter(isGroup: boolean, refreshCmd?: string, reportUrl?: string) {
  if (isGroup) {
    return {
      inline_keyboard: [
        ...(reportUrl
          ? [[{ text: "📄 Full Report $29/$79 (web)", url: reportUrl }]]
          : []),
        [
          { text: "⚡ Live Arb & Pro Alerts", url: `https://t.me/${BOT_USERNAME}?start=group` },
          { text: "🤝 Group Partners 30–50%", url: "https://baseguard.xyz/partners" },
        ],
      ],
    };
  }
  if (reportUrl) {
    return {
      inline_keyboard: [
        [{ text: "📄 Full Report $29/$79 (web)", url: reportUrl }],
        [
          { text: "⬅️ Menu", callback_data: "cmd:start" },
          { text: "💎 Auto-Alerts", callback_data: "cmd:pro" },
        ],
      ],
    };
  }
  const row1: Array<{ text: string; callback_data: string }> = [];
  if (refreshCmd) row1.push({ text: "🔄 Refresh", callback_data: `cmd:${refreshCmd}` });
  row1.push({ text: "⬅️ Menu", callback_data: "cmd:start" });
  row1.push({ text: "💎 Auto-Alerts", callback_data: "cmd:pro" });
  return { inline_keyboard: [row1] };
}

async function scanEvmAddressQuick(
  address: string,
  chainHint?: string,
  fetchImpl: typeof fetch = fetch
): Promise<string> {
  // Fast multi-chain on-chain + DEX check across 9 EVM mainnets via DexScreener + BaseGuard internal API
  const res = await fetchImpl(`https://api.dexscreener.com/latest/dex/tokens/${address}`, {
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
  const allPairs = [...(data.pairs || [])].sort(
    (a, b) => Number(b.liquidity?.usd ?? 0) - Number(a.liquidity?.usd ?? 0)
  );
  const explicitChain = chainHint ? normalizeEvmChain(chainHint) : undefined;
  const resolvedHint = explicitChain && !EVM_CHAIN_CONFIGS[explicitChain].isTestnet ? explicitChain : undefined;

  let detectedChain: SupportedEvmChain = resolvedHint ?? "base";
  let top = allPairs.find((p) => normalizeEvmChain(p.chainId) === detectedChain);
  if (!resolvedHint) {
    const supportedPair = allPairs.find((p) => {
      const c = normalizeEvmChain(p.chainId);
      return Boolean(c && !EVM_CHAIN_CONFIGS[c].isTestnet);
    });
    if (supportedPair) {
      detectedChain = normalizeEvmChain(supportedPair.chainId)!;
      top = supportedPair;
    } else if (!top) {
      top = allPairs[0];
    }
  } else if (!top) {
    top = allPairs[0];
  }
  const chainLabel = EVM_CHAIN_CONFIGS[detectedChain].displayName;

  // Also check BaseGuard's own live token-risk-audit via loopback/public proxy secret if set
  let auditSummary = "";
  const proxySecret = process.env.RAPIDAPI_PROXY_SECRET || "";
  if (proxySecret) {
    try {
      const aRes = await fetchImpl("https://baseguard.xyz/api/v1/token-risk-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-RapidAPI-Proxy-Secret": proxySecret },
        body: JSON.stringify({ address, chain: detectedChain }),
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

  const name = top?.baseToken?.name || `${chainLabel} Token`;
  const sym = top?.baseToken?.symbol || "TOKEN";
  const price = top?.priceUsd ? `$${top.priceUsd}` : "N/A";
  const liq = fmtUsd(top?.liquidity?.usd);
  const vol = fmtUsd(top?.volume?.h24);
  const chg24 = top?.priceChange?.h24 !== undefined ? `${top.priceChange.h24 > 0 ? "+" : ""}${top.priceChange.h24}%` : "N/A";

  return (
    `🦅 <b>BaseGuard ${escapeHtml(chainLabel)} Scan — ${escapeHtml(name)} (${escapeHtml(sym)})</b>\n` +
    `<code>${escapeHtml(address)}</code> · Chain: <b>${escapeHtml(chainLabel)}</b>\n` +
    `💰 <b>Price:</b> ${price} (${chg24} 24h)\n` +
    `💧 <b>Liquidity:</b> ${liq} | 📊 <b>24h Vol:</b> ${vol}` +
    auditSummary +
    `\n\n<i>⚡ Instant CEX Arb, Funding APR &amp; Pro Alerts → @${BOT_USERNAME}</i>`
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
  const lines: string[] = [
    "⚡ <b>Live Exchange Arbitrage</b>",
    "<i>Buy cheaper on one exchange, sell higher on another (OKX · Coinbase · Kraken).</i>\n",
  ];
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
      const flag = a.actionableArb ? "🟢 LIVE ARB" : "⚪";
      lines.push(
        `${flag} <b>${a.symbol || s}</b> — Gap: <b>${Number(a.spreadPct || 0).toFixed(3)}%</b> (${fmtUsd(a.spreadUsd)})\n` +
          `   Buy <b>${a.bestBuyVenue || "?"}</b> (${fmtUsd(a.bestBuyPriceUsd)}) → Sell <b>${a.bestSellVenue || "?"}</b> (${fmtUsd(a.bestSellPriceUsd)})`
      );
    } catch {
      lines.push(`⚪ <b>${escapeHtml(s)}</b> — temporarily busy`);
    }
  }
  lines.push(`\n💡 <i>Want a single coin? Send <code>/arb XRP</code> or <code>/arb PEPE</code></i>`);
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
  const lines = [
    "🔥 <b>Perpetual Funding Yield (APR)</b>",
    "<i>Funding paid every 8h. High positive APR = longs pay shorts (carry yield opportunity).</i>\n",
  ];
  for (const r of (f.rates || []).slice(0, 8)) {
    const icon = r.annualizedAprPct >= 15 ? "🔥" : r.annualizedAprPct < 0 ? "❄️" : "⚡";
    lines.push(
      `${icon} <b>${r.symbol}</b> — <b>${r.annualizedAprPct.toFixed(1)}% APR</b> (${r.fundingRatePct.toFixed(4)}%/8h) · <code>${r.squeezeRisk}</code>`
    );
  }
  lines.push(`\n🔔 <i>Pro members get instant alerts whenever any coin crosses 15% APR.</i>`);
  return lines.join("\n");
}

async function buildSignalsMessage(symbolArg?: string): Promise<string> {
  const syms = symbolArg ? [symbolArg.toUpperCase()] : ["BTC", "ETH", "SOL"];
  const lines = [
    "📊 <b>Technical Signals (1H)</b>",
    "<i>Auto-calculated from RSI(14), EMA20/50, MACD &amp; Bollinger Bands (informational only, not financial advice).</i>\n",
  ];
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
      const rawSig = (sig.signal || "HOLD").toUpperCase();
      const biasLabel = rawSig.includes("BUY")
        ? "BULLISH"
        : rawSig.includes("SELL")
          ? "BEARISH"
          : "NEUTRAL";
      const icon = biasLabel === "BULLISH" ? "🟢" : biasLabel === "BEARISH" ? "🔴" : "🟡";
      lines.push(
        `${icon} <b>${sig.symbol || s}</b> (${fmtUsd(sig.priceUsd)}) → <b>${biasLabel}</b> (${sig.confidence ?? 0}% conf.)\n` +
          `   RSI: <code>${sig.indicators?.rsi14 ?? "?"}</code> | Floor: ${fmtUsd(sig.levels?.support20)} | Ceiling: ${fmtUsd(sig.levels?.resistance20)}`
      );
    } catch {
      lines.push(`🟡 <b>${escapeHtml(s)}</b> — unavailable`);
    }
  }
  lines.push(`\n💡 <i>Check any coin: <code>/signals DOGE</code> or <code>/signals SUI</code></i>`);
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
  const normalizedNet = network.trim().toLowerCase();
  const evmTarget = normalizedNet === "all" ? "all" : normalizeEvmChain(normalizedNet);
  if (evmTarget === "all" || (evmTarget && !EVM_CHAIN_CONFIGS[evmTarget].isTestnet)) {
    const data = await runLaunchRadar({
      chain: evmTarget,
      limit: 5,
      minLiquidityUsd: 10000,
      paymentNetwork: "base",
      priceUsd: "$0.008",
      payer: "telegram-bot",
      paymentRail: "x402-usdc",
    });
    const heading =
      evmTarget === "all"
        ? "All 9 EVM Chains Launch Radar"
        : `${EVM_CHAIN_CONFIGS[evmTarget].displayName} DEX Launch Radar`;
    const lines = [`🚀 <b>BaseGuard ${escapeHtml(heading)}</b>\n`];
    for (const t of (data.tokens || []).slice(0, 5)) {
      const chainTag = t.chain ? `${t.chain.toUpperCase()} · ` : "";
      lines.push(
        `• <b>${escapeHtml(t.symbol)}</b> (${chainTag}${escapeHtml(t.dex)}) — ${fmtUsd(t.priceUsd)} | Liq: ${fmtUsd(t.liquidityUsd)} | <code>${t.safetyVerdict}</code>\n` +
          `  <code>${t.address}</code>`
      );
    }
    lines.push(`\n<i>Try /launches all, /launches eth, /launches bsc, /launches arb, or /launches base</i>`);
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
  lines.push(`\n<i>Try /launches all, /launches eth, /launches bsc, /launches arb, or /launches base</i>`);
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

function buildProMessage(params: {
  isPro: boolean;
  mode: TelegramProCheckoutMode;
  publicBaseUrl: string;
  chatId: number;
  monthlyStars: number;
  weeklyStars: number;
}): string {
  const header =
    `💎 <b>BaseGuard Pro — Trade Faster, Never Miss a Move</b>\n\n` +
    (params.isPro ? `✅ <b>Your Status: ACTIVE PRO MEMBER</b>\n\n` : "") +
    `<b>Free vs. Pro:</b>\n` +
    `• <b>Free:</b> ${FREE_DAILY_DM_LIMIT} private checks/day · Manual checks only\n` +
    `• <b>Pro:</b> ♾️ <b>Unlimited checks</b> + 🔔 <b>24/7 Automatic Push Alerts</b>\n\n` +
    `<b>What Pro Alerts send you automatically:</b>\n` +
    `⚡ Live exchange arbitrage gaps as they open\n` +
    `🔥 High Funding Rate opportunities (&gt;15% APR)\n` +
    `🛡 Priority 7-EVM-Chain &amp; Solana rug/honeypot checks\n\n`;

  if (params.mode === "web_checkout") {
    const checkoutUrl = buildTelegramVerifySignUrl(params.publicBaseUrl, params.chatId);
    return (
      header +
      `<b>External Web Checkout:</b>\n` +
      `Complete your BaseGuard Pro upgrade securely on the web:\n` +
      `<a href="${escapeHtml(checkoutUrl)}">${escapeHtml(checkoutUrl)}</a>\n\n` +
      `Tap <b>"Upgrade on BaseGuard Web"</b> below to continue.`
    );
  }

  const weeklyBuyerUsd = (params.weeklyStars * TELEGRAM_STAR_BUYER_USD).toFixed(2);
  const monthlyBuyerUsd = (params.monthlyStars * TELEGRAM_STAR_BUYER_USD).toFixed(2);
  return (
    header +
    `<b>Instant 1-Tap Checkout (Telegram Stars · Apple Pay / Google Pay):</b>\n` +
    `• ⚡ <b>7-Day Trial:</b> <b>${params.weeklyStars.toLocaleString("en-US")} Stars</b> (~$${weeklyBuyerUsd})\n` +
    `• 💎 <b>30-Day Pro:</b> <b>${params.monthlyStars.toLocaleString("en-US")} Stars</b> (~$${monthlyBuyerUsd}) <i>(Best Value)</i>\n\n` +
    `Tap a Telegram Stars option below for instant activation.`
  );
}

export function registerTelegramBot(
  app: Express,
  options?: TelegramBotOptions
): { store: TelegramStateStore } {
  const token = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
  const webhookSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || "").trim();
  const statePath = resolvePersistentFilePath(
    process.env.TELEGRAM_STATE_PATH,
    "baseguard-telegram-state.json",
    options?.dataDir
  );
  const sharedRedeemedTxStore = options?.sharedRedeemedTxStore;
  const store = new TelegramStateStore(statePath, sharedRedeemedTxStore);
  const effectivePayTo = (options?.payTo || PAY_TO_BASE).trim();
  const effectivePublicBaseUrl = (
    options?.publicBaseUrl ||
    process.env.PUBLIC_BASE_URL ||
    "https://baseguard.xyz"
  )
    .trim()
    .replace(/\/+$/, "");
  const proCheckoutMode: TelegramProCheckoutMode =
    options?.proCheckoutMode === "stars" || options?.proCheckoutMode === "web_checkout"
      ? options.proCheckoutMode
      : (process.env.TELEGRAM_PRO_MODE || "").trim().toLowerCase() === "web_checkout"
        ? "web_checkout"
        : "stars";
  const allowInBotUsdcVerify: boolean =
    typeof options?.allowInBotUsdcVerify === "boolean"
      ? options.allowInBotUsdcVerify
      : process.env.TELEGRAM_ALLOW_INBOT_USDC !== undefined
        ? process.env.TELEGRAM_ALLOW_INBOT_USDC.trim().toLowerCase() === "true"
        : process.env.NODE_ENV === "test" || Boolean(process.env.VITEST);
  const monthlyStars =
    typeof options?.proStarsPrice === "number" &&
    Number.isInteger(options.proStarsPrice) &&
    options.proStarsPrice > 0
      ? options.proStarsPrice
      : PRO_MONTHLY_STARS;
  const weeklyStars =
    typeof options?.proWeeklyStarsPrice === "number" &&
    Number.isInteger(options.proWeeklyStarsPrice) &&
    options.proWeeklyStarsPrice > 0
      ? options.proWeeklyStarsPrice
      : PRO_WEEKLY_STARS;
  const tgFetch = options?.outboundFetch ?? fetch;
  const sendTgApi = (botToken: string, method: string, body: Record<string, unknown>) =>
    tgApi(botToken, method, body, tgFetch);
  const getProKeyboard = (chatId: number) =>
    buildProKeyboard({
      mode: proCheckoutMode,
      publicBaseUrl: effectivePublicBaseUrl,
      chatId,
      monthlyStars,
      weeklyStars,
    });
  const getProMessage = (chatId: number, isPro: boolean) =>
    buildProMessage({
      isPro,
      mode: proCheckoutMode,
      publicBaseUrl: effectivePublicBaseUrl,
      chatId,
      monthlyStars,
      weeklyStars,
    });

  const isTelegramAdmin = (chatId: number, username?: string): boolean => {
    const rawIds = (process.env.TELEGRAM_ADMIN_CHAT_IDS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const rawUsers = (process.env.TELEGRAM_ADMIN_USERNAMES || "")
      .split(",")
      .map((s) => s.trim().replace(/^@/, "").toLowerCase())
      .filter(Boolean);
    if (rawIds.length === 0 && rawUsers.length === 0) {
      return false;
    }
    if (rawIds.includes(String(chatId))) return true;
    if (username && rawUsers.includes(username.trim().replace(/^@/, "").toLowerCase())) return true;
    return false;
  };

  const groupLimiter = new GroupScanLimiter();
  const summaryCache = new Map<string, { html: string; at: number }>();
  const SUMMARY_CACHE_MS = 10 * 60_000;

  async function isGroupAdmin(
    botToken: string,
    chatId: number,
    userId: number | undefined
  ): Promise<boolean> {
    if (!userId) return false;
    const result = (await tgApiJson(
      botToken,
      "getChatMember",
      { chat_id: chatId, user_id: userId },
      tgFetch
    )) as { status?: string } | null;
    return result?.status === "creator" || result?.status === "administrator";
  }

  async function dispatchCommand(
    botToken: string,
    chatId: number,
    chatType: string,
    username: string | undefined,
    rawText: string,
    replyToMessageId?: number,
    fromId?: number,
    chatTitle?: string,
    chatUsername?: string
  ): Promise<void> {
    const text = rawText.trim();
    const isGroup = chatType !== "private";
    const lower = text.toLowerCase();
    if (isGroup) store.touchGroup(chatId, chatTitle, chatUsername);

    // Ignore commands addressed to other bots in the group.
    const addressed = lower.match(/^\/[a-z0-9_]+@([a-z0-9_]+)/);
    if (addressed && addressed[1] !== BOT_USERNAME.toLowerCase()) return;

    // /partner — group attribution code + revenue-share link for admins.
    if (lower.startsWith("/partner")) {
      if (!isGroup) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text:
            `🤝 <b>Telegram Group Partners — earn 30–50% revenue share</b>\n\n` +
            `Add me to your group, then send <code>/partner</code> there to get your group's attribution code and link.\n` +
            `Details: ${effectivePublicBaseUrl}/partners`,
          reply_markup: {
            inline_keyboard: [
              [{ text: "➕ Add to Your Group", url: `https://t.me/${BOT_USERNAME}?startgroup=true` }],
              [{ text: "🤝 Partner Terms", url: `${effectivePublicBaseUrl}/partners` }],
            ],
          },
        });
        return;
      }
      const ref = groupAttributionCode(chatId);
      const link = buildReportUrl(effectivePublicBaseUrl, "", ref);
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        disable_web_page_preview: true,
        reply_to_message_id: replyToMessageId,
        text:
          `🤝 <b>This group's BaseGuard partner code: <code>${ref}</code></b>\n\n` +
          `Revenue-share link: ${link}\n` +
          `When members buy the full report ($29 Snapshot / $79 Signed) through links carrying this code, the group admin earns <b>30%</b> of net revenue (40% at 10+ paid reports/month, 50% at 25+), paid monthly in USDC on Base.\n\n` +
          `Admins: claim this code at ${effectivePublicBaseUrl}/partners (group link + payout wallet) so payouts reach you. ` +
          `Silent mode: <code>/quiet on</code> · back to auto-scan: <code>/quiet off</code>`,
        reply_markup: {
          inline_keyboard: [
            [{ text: "🤝 Claim Code / Partner Terms", url: `${effectivePublicBaseUrl}/partners` }],
          ],
        },
      });
      return;
    }

    // /quiet on|off|status — silent mode, group admins only.
    if (lower.startsWith("/quiet") || lower.startsWith("/bgquiet")) {
      if (!isGroup) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `🔕 Silent mode is a group setting. Add me to a group and an admin can send <code>/quiet on</code> there.`,
        });
        return;
      }
      const arg = (text.split(/\s+/)[1] || "status").toLowerCase();
      if (arg === "status") {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_to_message_id: replyToMessageId,
          text: store.isGroupQuiet(chatId)
            ? `🔕 <b>Silent mode ON:</b> I only answer explicit <code>/scan 0x...</code> commands here. Admins: <code>/quiet off</code> to auto-scan posted addresses again.`
            : `🔔 <b>Auto-scan ON:</b> posted contract addresses get a free detective summary (rate-limited). Admins: <code>/quiet on</code> for silent mode.`,
        });
        return;
      }
      if (arg !== "on" && arg !== "off") {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_to_message_id: replyToMessageId,
          text: `Usage: <code>/quiet on</code> · <code>/quiet off</code> · <code>/quiet status</code> (group admins only)`,
        });
        return;
      }
      if (!(await isGroupAdmin(botToken, chatId, fromId))) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_to_message_id: replyToMessageId,
          text: `🔒 Only group admins can change silent mode.`,
        });
        return;
      }
      store.setGroupQuiet(chatId, arg === "on");
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_to_message_id: replyToMessageId,
        text:
          arg === "on"
            ? `🔕 <b>Silent mode ON.</b> Bare addresses are ignored; use <code>/scan 0x...</code> for a free detective summary.`
            : `🔔 <b>Auto-scan ON.</b> Posted contract addresses get a free detective summary (rate-limited, same address once per 10 min).`,
      });
      return;
    }

    // Admin stats (gated behind TELEGRAM_ADMIN_CHAT_IDS / TELEGRAM_ADMIN_USERNAMES)
    if (lower === "/stats" || lower.startsWith(`/stats@${BOT_USERNAME.toLowerCase()}`)) {
      if (!isTelegramAdmin(chatId, username)) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `🔒 <b>Admin only.</b> BaseGuard Radar Bot is online.`,
        });
        return;
      }
      const s = store.getStats();
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: `📈 <b>BaseGuard Bot Stats</b>\nChats: <b>${s.totalChats}</b> | Groups: <b>${s.groups}</b> (quiet: <b>${s.quietGroups}</b>) | Pro Active: <b>${s.proActive}</b> | Total Queries: <b>${s.totalScans}</b> | Group Scans: <b>${s.groupScans}</b>`,
      });
      return;
    }

    // /start or /help
    if (lower.startsWith("/start") || lower.startsWith("/help")) {
      store.touch(chatId, chatType, username);
      if (isGroup) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          disable_web_page_preview: true,
          reply_to_message_id: replyToMessageId,
          text:
            `🕵️ <b>BaseGuard Detective is live in this group</b>\n\n` +
            `Paste any Base contract address (<code>0x...</code>) and I'll reply with a free verdict + top evidence. Or use <code>/scan 0x...</code> anytime.\n` +
            `• Full report ($29/$79): web link under each scan\n` +
            `• Admins: <code>/partner</code> = revenue-share code (30–50%) · <code>/quiet on</code> = silent mode\n` +
            `<i>Note: if bare addresses get no reply, Telegram privacy mode is hiding group messages from me — make me admin or disable privacy mode in BotFather. /scan always works.</i>`,
          reply_markup: {
            inline_keyboard: [
              [{ text: "🤝 Group Partners 30–50%", url: `${effectivePublicBaseUrl}/partners` }],
            ],
          },
        });
        return;
      }
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: MAIN_KEYBOARD,
        text:
          `🦅 <b>BaseGuard — Your 24/7 Crypto Radar</b>\n\n` +
          `Tap any button below — no commands needed:\n\n` +
          `⚡ <b>Live Arbitrage</b> — Spot price gaps across exchanges\n` +
          `🔥 <b>Funding Yield</b> — Highest perp funding APRs right now\n` +
          `📊 <b>Technical Signals (1H)</b> — 1H RSI, EMA &amp; MACD indicators\n` +
          `🎯 <b>Polymarket Odds</b> — Real-time prediction market odds\n` +
          `🚀 <b>Trending New Coins</b> — High-volume 9 EVM chains &amp; Solana pairs\n` +
          `🛡 <b>Scan a Token</b> — Paste any <code>0x...</code> (Base, ETH, BSC, ARB, POL, OP, AVAX) or Solana address to check for rugs/honeypots\n` +
          `💎 <b>Pro Alerts</b> — Unlimited checks + 24/7 automatic push alerts\n\n` +
          `👇 <b>Pick an option below to start (${FREE_DAILY_DM_LIMIT} free checks/day):</b>`,
      });
      return;
    }

    // /scan_help
    if (lower === "/scan_help") {
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: SCAN_HELP_KEYBOARD,
        text:
          `🛡 <b>How to Scan Any Token (2 Seconds)</b>\n\n` +
          `Just <b>paste any token contract address</b> right here in chat:\n` +
          `• <b>9 EVM Chains:</b> paste any <code>0x...</code> (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain)\n` +
          `• <b>Solana (SPL):</b> paste any mint address\n\n` +
          `I'll check price, liquidity, honeypot/proxy risks, and give a clear <b>SAFE / CAUTION / HIGH RISK</b> verdict.\n\n` +
          `👇 Or tap below to see a live example:`,
      });
      return;
    }

    // /copy_wallet
    if (lower === "/copy_wallet") {
      if (!allowInBotUsdcVerify) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text:
            `ℹ️ <b>In-Bot USDC Pro Sales Disabled</b>\n\n` +
            `Per Telegram Bot Terms for digital services, in-bot USDC Pro deposits are disabled.\n` +
            `Use /pro to upgrade via ${proCheckoutMode === "web_checkout" ? "external BaseGuard Web Checkout" : "native Telegram Stars"}.`,
        });
        return;
      }
      const signUrl = buildTelegramVerifySignUrl(effectivePublicBaseUrl, chatId);
      const signMsg = buildTelegramVerifyMessage("<txHash>", chatId);
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text:
          `📋 <b>Tap the address below to copy (Base Network USDC):</b>\n\n` +
          `<code>${effectivePayTo}</code>\n\n` +
          `• Send <b>$15 USDC</b> → 7-Day Pro Trial\n` +
          `• Send <b>$49 USDC</b> → 30-Day Full Pro\n\n` +
          `After sending, sign <code>${escapeHtml(signMsg)}</code> with the paying wallet at ${escapeHtml(signUrl)} and reply:\n<code>/verify 0xYOUR_TX_HASH 0xYOUR_EIP191_SIGNATURE</code>\n\n` +
          `⚡ Want 1-tap activation without signing? Use /pro.`,
      });
      return;
    }

    // /verify_help
    if (lower === "/verify_help") {
      if (!allowInBotUsdcVerify) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text:
            `ℹ️ <b>In-Bot USDC Pro Verification Disabled</b>\n\n` +
            `Per Telegram Bot Terms for digital services, in-bot USDC Pro sales are disabled.\n` +
            `Use /pro to upgrade via ${proCheckoutMode === "web_checkout" ? "external BaseGuard Web Checkout" : "native Telegram Stars"}.`,
        });
        return;
      }
      const signUrl = buildTelegramVerifySignUrl(effectivePublicBaseUrl, chatId);
      const signMsg = buildTelegramVerifyMessage("<txHash>", chatId);
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: getProKeyboard(chatId),
        text:
          `❓ <b>How to Verify Your Payment (10 Seconds)</b>\n\n` +
          `1️⃣ Open your wallet (Coinbase Wallet, MetaMask, Rabby, Trust)\n` +
          `2️⃣ Open the USDC transfer you just sent on <b>Base</b>\n` +
          `3️⃣ Tap <b>"View on BaseScan"</b> and copy the <b>Transaction Hash</b> (starts with <code>0x...</code>)\n` +
          `4️⃣ Sign <code>${escapeHtml(signMsg)}</code> with the paying wallet at ${escapeHtml(signUrl)}\n` +
          `5️⃣ Paste both here like this:\n` +
          `<code>/verify 0x1234abcd... 0xYOUR_EIP191_SIGNATURE</code>\n\n` +
          `⚡ Prefer zero-signature 1-tap checkout? Use /pro below!`,
      });
      return;
    }

    // /buy_stars_7 or /buy_stars_30 — 1-tap Telegram Stars (XTR) checkout
    if (lower === "/buy_stars_7" || lower === "/buy_stars_30") {
      if (proCheckoutMode === "web_checkout") {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text: getProMessage(chatId, store.isPro(chatId)),
        });
        return;
      }
      const isMonthly = lower === "/buy_stars_30";
      const days = isMonthly ? 30 : 7;
      const stars = isMonthly ? monthlyStars : weeklyStars;
      await sendTgApi(botToken, "sendInvoice", {
        chat_id: chatId,
        title: isMonthly ? "BaseGuard Pro — 30 Days" : "BaseGuard Pro — 7-Day Trial",
        description: `Unlimited private scans, live CEX arbitrage, funding APR, Polymarket odds, and 24/7 automatic push alerts for ${days} days.`,
        payload: `pro_${days}_${chatId}_${Date.now()}`,
        provider_token: "",
        currency: "XTR",
        prices: [{ label: `BaseGuard Pro (${days} Days)`, amount: stars }],
      });
      return;
    }

    // /pro
    if (lower.startsWith("/pro")) {
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: getProKeyboard(chatId),
        text: getProMessage(chatId, store.isPro(chatId)),
      });
      return;
    }

    // /verify <txHash> <eip191_signature>
    if (lower.startsWith("/verify")) {
      if (!allowInBotUsdcVerify) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text:
            `🚫 <b>In-Bot USDC Pro Sales Disabled</b>\n\n` +
            `In-bot USDC Pro activation is disabled per Telegram Bot Terms for digital services.\n` +
            `Please use /pro to upgrade via ${proCheckoutMode === "web_checkout" ? "external BaseGuard Web Checkout" : "native Telegram Stars"}.`,
        });
        return;
      }
      const parts = text.split(/\s+/);
      const txHash = parts[1] || "";
      const signature = parts[2] || "";
      const expectedMessage = buildTelegramVerifyMessage(txHash, chatId);
      const signUrl = buildTelegramVerifySignUrl(effectivePublicBaseUrl, chatId, txHash || undefined);

      if (!txHash || !signature || !/^0x[a-fA-F0-9]{130}$/.test(signature)) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text:
            `🔐 <b>Payer Ownership Signature Required</b>\n\n` +
            `To protect deposits from public txHash front-running, <code>/verify</code> requires a 65-byte EIP-191 <code>personal_sign</code> signature from the paying wallet over:\n` +
            `<code>${escapeHtml(expectedMessage)}</code>\n\n` +
            `Usage:\n<code>/verify 0xYOUR_BASE_USDC_TX_HASH 0xYOUR_EIP191_SIGNATURE</code>\n\n` +
            `• ⚡ <b>Fastest (1-tap, no signing):</b> Pay via <b>Telegram Stars</b> below\n` +
            `• ✍️ <b>Sign &amp; continue online:</b> ${escapeHtml(signUrl)}`,
        });
        return;
      }
      if (sharedRedeemedTxStore) {
        const lock = sharedRedeemedTxStore.tryAcquireTxLock(txHash);
        if (!lock.ok) {
          await sendTgApi(botToken, "sendMessage", {
            chat_id: chatId,
            parse_mode: "HTML",
            text:
              lock.reason === "IN_PROGRESS"
                ? `⏳ This transaction hash is currently being verified; retry shortly.`
                : `⚠️ This transaction hash was already redeemed.`,
          });
          return;
        }
      }
      try {
        const check = await verifyBaseUsdcDepositTx({
          txHash,
          payTo: effectivePayTo,
          fetchImpl: options?.outboundFetch,
        });
        if (!check.ok) {
          await sendTgApi(botToken, "sendMessage", {
            chat_id: chatId,
            parse_mode: "HTML",
            text: `❌ <b>Verification Failed:</b> ${escapeHtml(check.message)}`,
          });
          return;
        }

        let validSig = false;
        try {
          validSig = await verifyMessage({
            address: check.payer as Hex,
            message: expectedMessage,
            signature: signature as Hex,
          });
        } catch {
          validSig = false;
        }
        if (!validSig) {
          await sendTgApi(botToken, "sendMessage", {
            chat_id: chatId,
            parse_mode: "HTML",
            reply_markup: getProKeyboard(chatId),
            text:
              `❌ <b>Verification Failed:</b> EIP-191 signature does not match the on-chain USDC deposit payer wallet for this chat.\n\n` +
              `Sign <code>${escapeHtml(expectedMessage)}</code> with the depositing wallet via ${escapeHtml(signUrl)}, or unlock in 1 tap with <b>Telegram Stars</b> below.`,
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
          await sendTgApi(botToken, "sendMessage", {
            chat_id: chatId,
            parse_mode: "HTML",
            text: `⚠️ Received <b>$${(check.depositedMicroUsd / 1e6).toFixed(2)} USDC</b> — minimum is <b>$15 USDC</b> (7-day Pro) or <b>$49 USDC</b> (30-day Pro).`,
          });
          return;
        }
        const act = store.activatePro(chatId, chatType, txHash, days, username, true, {
          rail: "base_usdc",
          amountMicroUsd: check.depositedMicroUsd,
        });
        if (!act.ok) {
          await sendTgApi(botToken, "sendMessage", {
            chat_id: chatId,
            parse_mode: "HTML",
            text: `⚠️ This transaction hash was already redeemed.`,
          });
          return;
        }
        options?.onProActivated?.({ chatId, method: "usdc", days });
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          text: `🎉 <b>BaseGuard Pro Activated (${days} Days)!</b>\nExpires: <b>${act.expiresAt}</b>\n✅ Unlimited scans unlocked\n✅ 24/7 Real-Time Arbitrage &amp; Funding Alerts enabled!`,
        });
      } finally {
        sharedRedeemedTxStore?.releaseTxLock(txHash);
      }
      return;
    }

    // /alerts
    if (lower.startsWith("/alerts")) {
      const res = store.toggleAlerts(chatId, chatType, username);
      if (!res.isPro) {
        await sendTgApi(botToken, "sendMessage", {
          chat_id: chatId,
          parse_mode: "HTML",
          reply_markup: getProKeyboard(chatId),
          text: `🔔 <b>24/7 Real-Time Push Alerts are a Pro feature.</b>\n\n` + getProMessage(chatId, false),
        });
        return;
      }
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        text: res.enabled
          ? `🔔 <b>Real-Time Pro Alerts ENABLED!</b> You'll be notified automatically on actionable CEX arb spreads &amp; high funding APRs.`
          : `🔕 <b>Real-Time Pro Alerts PAUSED.</b> Send /alerts again anytime to resume.`,
      });
      return;
    }

    // Data commands + address scans.
    // Groups: free detective summary, but spam-protected (rate limit,
    // same-address cooldown, silent mode). Private DMs: daily free quota.
    const isCommand = lower.startsWith("/");
    const explicitScan = lower.startsWith("/scan");
    const evmMatch = text.match(/0x[a-fA-F0-9]{40}/);
    const solMatch = !evmMatch && !isCommand && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(text) ? text : null;
    if (!isCommand && !evmMatch && !solMatch) {
      return; // Ignore normal chatter in groups!
    }

    const scanTarget = explicitScan
      ? text.split(/\s+/)[1] || ""
      : evmMatch
        ? evmMatch[0]
        : solMatch || "";
    const isAddressScan = /^0x[a-fA-F0-9]{40}$/.test(scanTarget) || Boolean(solMatch) ||
      (explicitScan && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(scanTarget));

    if (isGroup && isAddressScan) {
      // Silent mode: bare addresses ignored unless the bot is mentioned.
      const mentioned = lower.includes(`@${BOT_USERNAME.toLowerCase()}`);
      if (!explicitScan && !mentioned && store.isGroupQuiet(chatId)) return;
      const decision = groupLimiter.check({
        chatId,
        userId: fromId ?? null,
        address: scanTarget,
        explicit: explicitScan || mentioned,
      });
      if (!decision.allowed) {
        // Stay silent on cooldown/rate-limit: replying would add the spam
        // the limit exists to prevent.
        return;
      }
    }

    const quota = store.recordQuery(chatId, chatType, username);
    if (!quota.allowed) {
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        reply_markup: getProKeyboard(chatId),
        text:
          `🔒 <b>Daily Free Limit Reached (${FREE_DAILY_DM_LIMIT}/${FREE_DAILY_DM_LIMIT})</b>\n\n` +
          `Unlock <b>unlimited scans + 24/7 automatic arbitrage &amp; funding alerts</b> via ${proCheckoutMode === "web_checkout" ? "BaseGuard Web Checkout" : "Telegram Stars"}:`,
      });
      return;
    }

    const groupRef = isGroup ? groupAttributionCode(chatId) : null;
    let replyHtml = "";
    let refreshCmd: string | undefined;
    let reportUrl: string | undefined;

    const detectiveSummary = async (address: string): Promise<string> => {
      reportUrl = buildReportUrl(effectivePublicBaseUrl, address, groupRef);
      if (!options?.detectiveAudit) return scanEvmAddressQuick(address, undefined, tgFetch);
      const cacheKey = address.toLowerCase();
      const cached = summaryCache.get(cacheKey);
      if (cached && Date.now() - cached.at < SUMMARY_CACHE_MS) return cached.html;
      const audit = await options.detectiveAudit(address);
      const html = formatDetectiveSummary({ ...audit, address });
      summaryCache.set(cacheKey, { html, at: Date.now() });
      if (summaryCache.size > 1000) {
        for (const [k, v] of summaryCache) {
          if (Date.now() - v.at >= SUMMARY_CACHE_MS) summaryCache.delete(k);
        }
      }
      return html;
    };

    try {
      if (lower.startsWith("/arb")) {
        const sym = text.split(/\s+/)[1];
        refreshCmd = sym ? `arb ${sym}` : "arb";
        replyHtml = await buildArbMessage(sym);
      } else if (lower.startsWith("/funding")) {
        refreshCmd = "funding";
        replyHtml = await buildFundingMessage();
      } else if (lower.startsWith("/signals") || lower.startsWith("/signal")) {
        const sym = text.split(/\s+/)[1];
        refreshCmd = sym ? `signals ${sym}` : "signals";
        replyHtml = await buildSignalsMessage(sym);
      } else if (lower.startsWith("/polymarket") || lower.startsWith("/poly")) {
        const q = text.replace(/^\/\w+(@\w+)?\s*/i, "").trim() || "Bitcoin";
        refreshCmd = `polymarket ${q}`;
        replyHtml = await buildPolymarketMessage(q);
      } else if (lower.startsWith("/launches") || lower.startsWith("/launch")) {
        const net = (text.split(/\s+/)[1] || "solana").toLowerCase();
        refreshCmd = `launches ${net}`;
        replyHtml = await buildLaunchesMessage(net);
      } else if (lower.startsWith("/macro")) {
        refreshCmd = "macro";
        replyHtml = await buildMacroMessage();
      } else if (explicitScan) {
        const chainHint = text.split(/\s+/)[2];
        if (/^0x[a-fA-F0-9]{40}$/.test(scanTarget)) {
          refreshCmd = `scan ${scanTarget}`;
          // Base (default) gets the free detective summary; an explicit
          // non-Base chain hint keeps the multi-chain quick scan.
          replyHtml = chainHint && chainHint.toLowerCase() !== "base"
            ? await scanEvmAddressQuick(scanTarget, chainHint, tgFetch)
            : await detectiveSummary(scanTarget);
        } else if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(scanTarget)) {
          refreshCmd = `scan ${scanTarget}`;
          replyHtml = await scanSolanaMint(scanTarget);
        } else {
          replyHtml = `Paste any EVM (<code>0x...</code> across Base, ETH, BSC, ARB, POL, OP, AVAX) or Solana token address, or send <code>/scan 0x... bsc</code>`;
        }
      } else if (evmMatch) {
        refreshCmd = `scan ${evmMatch[0]}`;
        replyHtml = await detectiveSummary(evmMatch[0]);
      } else if (solMatch) {
        refreshCmd = `scan ${solMatch}`;
        replyHtml = await scanSolanaMint(solMatch);
      }
    } catch (err) {
      replyHtml = `⚠️ Feed error: ${escapeHtml(err instanceof Error ? err.message : "try again shortly")}`;
    }

    if (replyHtml) {
      if (isGroup && isAddressScan) {
        store.recordGroupScan(chatId);
        if (groupRef) options?.onGroupScan?.({ chatId, ref: groupRef, address: scanTarget });
      }
      const isProUser = store.isPro(chatId);
      const quotaNote =
        !isGroup && !isProUser
          ? `\n\n<i>Free checks used today: ${quota.sub.dailyCount}/${FREE_DAILY_DM_LIMIT} · Tap 💎 Auto-Alerts for unlimited</i>`
          : "";
      await sendTgApi(botToken, "sendMessage", {
        chat_id: chatId,
        parse_mode: "HTML",
        disable_web_page_preview: true,
        reply_to_message_id: isGroup ? replyToMessageId : undefined,
        reply_markup: buildViralFooter(isGroup, refreshCmd, reportUrl),
        text: replyHtml + quotaNote,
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
    const isTestEnv = process.env.NODE_ENV === "test" || Boolean(process.env.VITEST);
    if (!expectedSecret) {
      if (!isTestEnv) {
        res.status(503).json({ error: "TELEGRAM_WEBHOOK_SECRET_NOT_CONFIGURED" });
        return;
      }
    } else {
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

    // 1) Validate & approve Telegram Stars (XTR) pre-checkout
    if (update.pre_checkout_query) {
      const pq = update.pre_checkout_query;
      const payloadMatch =
        typeof pq.invoice_payload === "string"
          ? pq.invoice_payload.match(/^pro_(7|30)_(-?\d+)_/)
          : null;
      const days = payloadMatch ? Number(payloadMatch[1]) : 0;
      const minStars = days === 30 ? monthlyStars : weeklyStars;
      const validPreCheckout =
        pq.currency === "XTR" &&
        payloadMatch !== null &&
        typeof pq.total_amount === "number" &&
        Number.isFinite(pq.total_amount) &&
        pq.total_amount >= minStars;
      void sendTgApi(activeToken, "answerPreCheckoutQuery", {
        pre_checkout_query_id: pq.id,
        ok: validPreCheckout,
        ...(validPreCheckout ? {} : { error_message: "Invalid or tampered payment invoice." }),
      });
      return;
    }

    // 2) Activate Pro automatically on strictly verified Telegram Stars (XTR) payment
    if (update.message?.successful_payment) {
      const sp = update.message.successful_payment;
      const chat = update.message.chat;
      if (
        !chat ||
        typeof chat.id !== "number" ||
        !Number.isInteger(chat.id) ||
        sp.currency !== "XTR" ||
        typeof sp.invoice_payload !== "string" ||
        typeof sp.telegram_payment_charge_id !== "string" ||
        sp.telegram_payment_charge_id.trim().length === 0
      ) {
        return;
      }
      const payloadRegex = new RegExp(`^pro_(7|30)_${chat.id}_`);
      const payloadMatch = sp.invoice_payload.match(payloadRegex);
      if (!payloadMatch) {
        return;
      }
      const days = Number(payloadMatch[1]);
      const requiredStars = days === 30 ? monthlyStars : weeklyStars;
      if (
        typeof sp.total_amount !== "number" ||
        !Number.isFinite(sp.total_amount) ||
        sp.total_amount < requiredStars
      ) {
        return;
      }
      const act = store.activatePro(
        chat.id,
        chat.type,
        `stars:${sp.telegram_payment_charge_id}`,
        days,
        update.message.from?.username,
        true,
        {
          rail: "telegram_stars",
          amountMicroUsd: days >= 30 ? PRO_MONTHLY_MICRO_USD : PRO_WEEKLY_MICRO_USD,
        }
      );
      if (!act.ok) {
        return;
      }
      options?.onProActivated?.({ chatId: chat.id, method: "stars", days });
      void sendTgApi(activeToken, "sendMessage", {
        chat_id: chat.id,
        parse_mode: "HTML",
        reply_markup: MAIN_KEYBOARD,
        text:
          `🎉 <b>BaseGuard Pro Activated (${days} Days)!</b>\n` +
          `Expires: <b>${act.expiresAt || "Active"}</b>\n\n` +
          `✅ Unlimited private scans &amp; signals unlocked\n` +
          `✅ 24/7 Real-Time Arbitrage &amp; Funding Push Alerts enabled!`,
      });
      return;
    }

    const cbData = update.callback_query?.data;
    const cbMsg = update.callback_query?.message;
    if (update.callback_query && cbData && cbMsg) {
      const cmd = cbData.replace(/^cmd:/, "/");
      void sendTgApi(activeToken, "answerCallbackQuery", { callback_query_id: update.callback_query.id });
      void dispatchCommand(
        activeToken,
        cbMsg.chat.id,
        cbMsg.chat.type,
        update.callback_query.from?.username,
        cmd,
        undefined,
        update.callback_query.from?.id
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
          update.message.message_id,
          update.message.from?.id,
          update.message.chat.title,
          update.message.chat.username
        );
      }
    }
  });

  // 10-minute background alert broadcaster for Pro subscribers + 2-hour Public Channel autoposter
  if (token && process.env.NODE_ENV !== "test" && !process.env.VITEST) {
    // Publish the command menu (best-effort) so group admins discover
    // /scan, /partner and /quiet without documentation.
    void sendTgApi(token, "setMyCommands", {
      commands: [
        { command: "scan", description: "Free detective summary for a contract address" },
        { command: "partner", description: "Group revenue-share code (30-50%)" },
        { command: "quiet", description: "Silent mode on/off (group admins)" },
        { command: "arb", description: "Live exchange arbitrage gaps" },
        { command: "funding", description: "Perp funding yield APRs" },
        { command: "pro", description: "Pro alerts (Telegram Stars)" },
        { command: "help", description: "How BaseGuard works here" },
      ],
    });
    void sendTgApi(token, "setMyCommands", {
      scope: { type: "all_group_chats" },
      commands: [
        { command: "scan", description: "Free detective summary for a contract address" },
        { command: "partner", description: "Group revenue-share code (30-50%)" },
        { command: "quiet", description: "Silent mode on/off (group admins)" },
        { command: "help", description: "How BaseGuard works here" },
      ],
    });
    let channelCycle = 0;
    const channelInterval = setInterval(async () => {
      const channel = (process.env.TELEGRAM_PUBLIC_CHANNEL || "").trim();
      if (!channel) return;
      try {
        const slot = channelCycle % 4;
        channelCycle += 1;
        let html = "";
        if (slot === 0) html = await buildArbMessage();
        else if (slot === 1) html = await buildFundingMessage();
        else if (slot === 2) html = await buildLaunchesMessage("solana");
        else html = await buildPolymarketMessage("Bitcoin");
        await sendTgApi(token, "sendMessage", {
          chat_id: channel,
          parse_mode: "HTML",
          disable_web_page_preview: true,
          reply_markup: {
            inline_keyboard: [
              [
                { text: "⚡ Scan Tokens & Live Arb", url: `https://t.me/${BOT_USERNAME}?start=channel` },
                { text: "💎 Get 24/7 Pro Alerts", url: `https://t.me/${BOT_USERNAME}?start=pro` },
              ],
            ],
          },
          text: html,
        });
      } catch {
        // non-fatal
      }
    }, 2 * 60 * 60 * 1000);
    channelInterval.unref?.();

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
            await sendTgApi(token, "sendMessage", { chat_id: r.chatId, parse_mode: "HTML", text: msg });
          }
        }
      } catch {
        // non-fatal
      }
    }, 10 * 60 * 1000);
    interval.unref?.();
  }

  return { store };
}
