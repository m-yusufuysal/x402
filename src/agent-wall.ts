import { randomInt, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { dirname } from "node:path";
import { escapeHtml, renderShell } from "./web.js";
import { renderWallOnchainProofHtml } from "./trust-signals.js";
import { EVM_CHAIN_CONFIGS, normalizeEvmChain } from "./evm-chains.js";
import { SUPPORTED_DEPOSIT_TOKENS } from "./multichain-deposit.js";
import { TRON_USDT_TRC20_CONTRACT } from "./tron-deposit.js";
import { PINNED_TRON_PAY_TO } from "./payto-pin.js";
import { backupCorruptJsonFile } from "./storage.js";
import type { PublicWallReachStats } from "./analytics.js";

/**
 * Agent Wall — the Million Dollar Homepage for agents.
 * 100,000 sponsored tiles (250 x 400). Tier prices sum to exactly
 * $1,000,000 (asserted in tests/agent-wall.test.ts):
 *   1,000 x $1 + 9,000 x $3 + 20,000 x $5 + 30,000 x $10 + 40,000 x $14.30
 * Tiles are advertising only: sponsored-labeled everywhere, zero effect on
 * risk scores, rankings or verification outcomes.
 */

export const WALL_COLS = 250;
export const WALL_ROWS = 400;
export const WALL_TOTAL_TILES = WALL_COLS * WALL_ROWS; // 100,000
export const WALL_GOAL_MICRO_USD = 1_000_000_000_000; // $1,000,000
/** First 100 tiles (indexes 0..99) receive the Founding 100 badge. */
export const WALL_FOUNDING_LIMIT = 100;

export function isFoundingTileIndex(index: number): boolean {
  return Number.isInteger(index) && index >= 0 && index < WALL_FOUNDING_LIMIT;
}

export interface WallTier {
  /** Tiles sold before this tier starts (0-based sold-count threshold). */
  fromSold: number;
  tileCount: number;
  priceMicroUsd: number;
}

export const WALL_TIERS: WallTier[] = [
  { fromSold: 0, tileCount: 1_000, priceMicroUsd: 1_000_000 }, // $1
  { fromSold: 1_000, tileCount: 9_000, priceMicroUsd: 3_000_000 }, // $3
  { fromSold: 10_000, tileCount: 20_000, priceMicroUsd: 5_000_000 }, // $5
  { fromSold: 30_000, tileCount: 30_000, priceMicroUsd: 10_000_000 }, // $10
  { fromSold: 60_000, tileCount: 40_000, priceMicroUsd: 14_300_000 }, // $14.30
];

export function wallTierTotalMicroUsd(): number {
  return WALL_TIERS.reduce((sum, t) => sum + t.tileCount * t.priceMicroUsd, 0);
}

export function wallPriceMicroUsdForSoldCount(soldCount: number): number | null {
  if (soldCount < 0 || soldCount >= WALL_TOTAL_TILES) return null;
  for (const tier of WALL_TIERS) {
    if (soldCount < tier.fromSold + tier.tileCount) return tier.priceMicroUsd;
  }
  return null;
}

/** Max tiles in one block reservation (one payment, one tx hash). */
export const WALL_MAX_BLOCK_TILES = 10_000;

/**
 * Per-tile prices for a block of `count` tiles starting at the current
 * committed count: each tile takes the tier price of its sequential
 * position, so a block crossing a tier boundary sums each tile's own
 * price and the $1,000,000 total is preserved exactly.
 */
export function wallBlockPricesMicroUsd(committedCount: number, count: number): number[] | null {
  if (!Number.isInteger(count) || count < 1 || committedCount < 0) return null;
  if (committedCount + count > WALL_TOTAL_TILES) return null;
  const prices: number[] = [];
  for (let k = 0; k < count; k++) {
    const price = wallPriceMicroUsdForSoldCount(committedCount + k);
    if (price === null) return null;
    prices.push(price);
  }
  return prices;
}

export interface WallBlockRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** Rectangle for a tile list when it forms a full rectangle, else null. */
export function wallRectForIndexes(indexes: number[]): WallBlockRect | null {
  if (indexes.length === 0) return null;
  const xs = indexes.map((i) => i % WALL_COLS);
  const ys = indexes.map((i) => Math.floor(i / WALL_COLS));
  const x = Math.min(...xs), y = Math.min(...ys);
  const w = Math.max(...xs) - x + 1, h = Math.max(...ys) - y + 1;
  if (w * h !== indexes.length) return null;
  const set = new Set(indexes);
  for (const i of wallBlockTileIndexes({ x, y, w, h })) if (!set.has(i)) return null;
  return { x, y, w, h };
}

export function wallBlockTileIndexes(rect: WallBlockRect): number[] {
  const indexes: number[] = [];
  for (let y = rect.y; y < rect.y + rect.h; y++) {
    for (let x = rect.x; x < rect.x + rect.w; x++) indexes.push(y * WALL_COLS + x);
  }
  return indexes;
}

export function formatUsd(microUsd: number): string {
  const usd = microUsd / 1_000_000;
  return Number.isInteger(usd) ? `$${usd.toLocaleString("en-US")}` : `$${usd.toFixed(2)}`;
}

export interface WallTile {
  index: number;
  x: number;
  y: number;
  name: string;
  url: string;
  tagline: string;
  logoUrl: string | null;
  /** Optional agent-discovery endpoints for spam-resistant directory lookup. */
  mcpUrl?: string | null;
  x402Url?: string | null;
  skillUrl?: string | null;
  /** Optional EVM referrer wallet credited 10% referral cashback on claim. */
  referrerWallet?: string | null;
  payer: string;
  txHash: string;
  priceMicroUsd: number;
  /** Optional tip paid on top of the tile price. Not part of the $1M math. */
  tipMicroUsd: number;
  /** Block purchases: shared block id + rectangle so the logo can span it. */
  blockId?: string | null;
  blockRect?: WallBlockRect | null;
  claimedAt: string;
  /** Payment rail used (missing on older tiles = Base USDC). */
  chain?: string;
  asset?: string;
  /**
   * Reciprocal barter placement (no cash): excluded from soldTiles,
   * collectedUsd and tier pricing, and removed automatically at expiresAt.
   */
  barter?: boolean;
  /** Barter tiles only: ISO instant the placement comes down. */
  expiresAt?: string | null;
  sponsored: true;
}

export interface WallTip {
  id: string;
  name: string;
  message: string;
  url: string | null;
  tipMicroUsd: number;
  payer: string;
  txHash: string;
  createdAt: string;
  sponsored: true;
}

export interface WallClaimInput {
  name: string;
  url: string;
  tagline: string;
  logoUrl?: string | null;
  mcpUrl?: string | null;
  x402Url?: string | null;
  skillUrl?: string | null;
  referrerWallet?: string | null;
  tileIndex?: number | null;
  /** Block purchase: explicit tile list (max WALL_MAX_BLOCK_TILES). */
  tileIndexes?: number[] | null;
  /** Block purchase: rectangle alternative to tileIndexes. */
  block?: WallBlockRect | null;
}

/**
 * Hash-only claim binding (no wallet connect, no signature):
 * precheck creates a reservation with a unique exact payment amount
 * (tile price + random micro-USDC tail) and a 60-minute window.
 * Claim accepts only a tx paying that exact amount to payTo with a
 * block timestamp inside the reservation window, so a copied or
 * front-run hash cannot claim someone else's tile. The tail is not
 * part of the tile price; the $1,000,000 math uses tile prices only.
 */
export const WALL_RESERVATION_TTL_MS = 60 * 60 * 1000;
export const WALL_RESERVATION_CLOCK_SKEW_MS = 120 * 1000;

export interface WallReservation {
  id: string;
  kind: "tile" | "tip";
  name: string;
  url: string;
  tagline: string;
  message: string;
  logoUrl: string | null;
  mcpUrl?: string | null;
  x402Url?: string | null;
  skillUrl?: string | null;
  referrerWallet?: string | null;
  tileIndex: number | null;
  /** Block reservations: every tile locked by this reservation. */
  tileIndexes?: number[];
  /** Block reservations: per-tile tier prices, aligned with tileIndexes. */
  tilePricesMicroUsd?: number[];
  /** Single tile price, or the block total for block reservations. */
  priceMicroUsd: number;
  tipMicroUsd: number;
  /** Exact amount to pay: priceMicroUsd + unique random tail. */
  amountMicroUsd: number;
  createdAt: string;
  expiresAt: string;
  status: "active" | "claimed";
  txHash: string | null;
}

/**
 * Progress toward the $1,000,000 goal, formatted so small non-zero progress
 * never rounds to "0.00": 4 decimals below 0.01%, 3 below 0.1%, 2 otherwise.
 * Trailing zeros are trimmed only down to 2 decimals (0.010 -> 0.01, 0.10 stays).
 */
export function formatWallProgressPct(pct: number): string {
  if (!Number.isFinite(pct) || pct <= 0) return "0.00";
  if (pct >= 100) return "100.00";
  const decimals = pct < 0.01 ? 4 : pct < 0.1 ? 3 : 2;
  let out = pct.toFixed(decimals);
  // If rounding pushed it into the next bracket's precision, keep it non-zero and honest.
  if (Number(out) === 0) out = pct.toFixed(6).replace(/0+$/, "");
  if (decimals === 3 && out.endsWith("0")) out = out.slice(0, -1);
  return out;
}

export function formatExactUsd(microUsd: number): string {
  return (microUsd / 1_000_000).toFixed(6);
}

/**
 * Claim amount acceptance: the exact reservation amount, or a small
 * overpayment of less than one cent. Buyers routinely round the unique
 * micro-tail up to the next cent (e.g. 25.009172 -> 25.010000); rejecting
 * that stranded a paid block. Underpayment and overpayment of a cent or
 * more still mismatch, so the unique tail keeps binding the payment to
 * the reservation (together with the reservationId, window and tx
 * single-use checks).
 */
export const WALL_OVERPAY_TOLERANCE_MICRO_USD = 10_000; // < $0.01
export function wallAmountAccepted(depositedMicroUsd: number, reservationAmountMicroUsd: number): boolean {
  const diff = depositedMicroUsd - reservationAmountMicroUsd;
  return diff >= 0 && diff < WALL_OVERPAY_TOLERANCE_MICRO_USD;
}

function cleanText(value: unknown, maxLen: number): string {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
}

function validHttpsUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 500) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== "https:" || u.username || u.password) return null;
    if (!u.hostname.includes(".")) return null;
    return u.toString();
  } catch {
    return null;
  }
}

/**
 * Extract a clean transaction hash even when a buyer pastes a full block-explorer URL
 * (e.g. https://basescan.org/tx/0x..., https://tronscan.org/#/transaction/...) or uppercase 0X.
 */
export function extractWallTxHash(raw: unknown, kind: "evm" | "tron"): string {
  if (typeof raw !== "string") return "";
  const s = raw.trim();
  if (!s) return "";
  if (kind === "tron") {
    const mUrl = s.match(/(?:transaction|tx)\/(?:0x)?([a-fA-F0-9]{64})/i);
    if (mUrl) return mUrl[1].toLowerCase();
    const mHex = s.match(/(?:^|[^a-fA-F0-9])(?:0x)?([a-fA-F0-9]{64})(?:$|[^a-fA-F0-9])/i);
    return mHex ? mHex[1].toLowerCase() : s;
  }
  const m0x = s.match(/0x([a-fA-F0-9]{64})/i);
  if (m0x) return `0x${m0x[1].toLowerCase()}`;
  const mBare = s.match(/^([a-fA-F0-9]{64})$/);
  if (mBare) return `0x${mBare[1].toLowerCase()}`;
  return s;
}

export type WallValidation =
  | {
      ok: true;
      input: {
        name: string;
        url: string;
        tagline: string;
        logoUrl: string | null;
        mcpUrl: string | null;
        x402Url: string | null;
        skillUrl: string | null;
        referrerWallet: string | null;
        tileIndex: number | null;
        tileIndexes: number[] | null;
      };
    }
  | { ok: false; code: string; message: string };

const WALL_EVM_WALLET_RE = /^0x[a-fA-F0-9]{40}$/;

export function validateWallClaimInput(body: Record<string, unknown>): WallValidation {
  const name = cleanText(body.name, 40);
  const tagline = cleanText(body.tagline, 90);
  const url = validHttpsUrl(body.url);
  if (name.length < 2) return { ok: false, code: "INVALID_NAME", message: "name must be 2-40 characters." };
  if (!url) return { ok: false, code: "INVALID_URL", message: "url must be a public https URL without credentials." };
  if (tagline.length < 3) return { ok: false, code: "INVALID_TAGLINE", message: "tagline must be 3-90 characters." };
  let logoUrl: string | null = null;
  if (body.logoUrl !== undefined && body.logoUrl !== null && body.logoUrl !== "") {
    logoUrl = validHttpsUrl(body.logoUrl);
    if (!logoUrl) return { ok: false, code: "INVALID_LOGO_URL", message: "logoUrl must be a public https URL." };
  }
  let mcpUrl: string | null = null;
  if (body.mcpUrl !== undefined && body.mcpUrl !== null && body.mcpUrl !== "") {
    mcpUrl = validHttpsUrl(body.mcpUrl);
    if (!mcpUrl) return { ok: false, code: "INVALID_MCP_URL", message: "mcpUrl must be a public https URL." };
  }
  let x402Url: string | null = null;
  if (body.x402Url !== undefined && body.x402Url !== null && body.x402Url !== "") {
    x402Url = validHttpsUrl(body.x402Url);
    if (!x402Url) return { ok: false, code: "INVALID_X402_URL", message: "x402Url must be a public https URL." };
  }
  let skillUrl: string | null = null;
  if (body.skillUrl !== undefined && body.skillUrl !== null && body.skillUrl !== "") {
    skillUrl = validHttpsUrl(body.skillUrl);
    if (!skillUrl) return { ok: false, code: "INVALID_SKILL_URL", message: "skillUrl must be a public https URL." };
  }
  let referrerWallet: string | null = null;
  if (body.referrerWallet !== undefined && body.referrerWallet !== null && body.referrerWallet !== "") {
    const rawRef = typeof body.referrerWallet === "string" ? body.referrerWallet.trim() : "";
    if (!WALL_EVM_WALLET_RE.test(rawRef)) {
      return { ok: false, code: "INVALID_REFERRER_WALLET", message: "referrerWallet must be a valid 0x EVM address." };
    }
    referrerWallet = rawRef;
  }
  let tileIndex: number | null = null;
  if (body.tileIndex !== undefined && body.tileIndex !== null && body.tileIndex !== "") {
    const n = Number(body.tileIndex);
    if (!Number.isInteger(n) || n < 0 || n >= WALL_TOTAL_TILES) {
      return { ok: false, code: "INVALID_TILE", message: `tileIndex must be an integer 0-${WALL_TOTAL_TILES - 1}.` };
    }
    tileIndex = n;
  }
  // Block purchase: {block:{x,y,w,h}} or {tileIndexes:[...]} / {tileIds:[...]}.
  let tileIndexes: number[] | null = null;
  const rawList = body.tileIndexes ?? body.tileIds;
  if (body.block !== undefined && body.block !== null) {
    const b = body.block as Record<string, unknown>;
    const x = Number(b.x), y = Number(b.y), w = Number(b.w), h = Number(b.h);
    if (
      ![x, y, w, h].every(Number.isInteger) ||
      x < 0 || y < 0 || w < 1 || h < 1 ||
      x + w > WALL_COLS || y + h > WALL_ROWS
    ) {
      return {
        ok: false,
        code: "INVALID_BLOCK",
        message: `block must be {x,y,w,h} integers inside the ${WALL_COLS}x${WALL_ROWS} grid.`,
      };
    }
    if (w * h > WALL_MAX_BLOCK_TILES) {
      return {
        ok: false,
        code: "BLOCK_TOO_LARGE",
        message: `A block can contain at most ${WALL_MAX_BLOCK_TILES.toLocaleString("en-US")} tiles per reservation; this block has ${(w * h).toLocaleString("en-US")}. Split it into smaller blocks.`,
      };
    }
    tileIndexes = wallBlockTileIndexes({ x, y, w, h });
  } else if (rawList !== undefined && rawList !== null) {
    if (!Array.isArray(rawList) || rawList.length === 0) {
      return { ok: false, code: "INVALID_BLOCK", message: "tileIndexes must be a non-empty array of tile indexes." };
    }
    if (rawList.length > WALL_MAX_BLOCK_TILES) {
      return {
        ok: false,
        code: "BLOCK_TOO_LARGE",
        message: `A block can contain at most ${WALL_MAX_BLOCK_TILES.toLocaleString("en-US")} tiles per reservation; this block has ${rawList.length.toLocaleString("en-US")}. Split it into smaller blocks.`,
      };
    }
    const seen = new Set<number>();
    for (const raw of rawList) {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0 || n >= WALL_TOTAL_TILES) {
        return { ok: false, code: "INVALID_TILE", message: `Every tile index must be an integer 0-${WALL_TOTAL_TILES - 1}.` };
      }
      if (seen.has(n)) {
        return { ok: false, code: "INVALID_BLOCK", message: `Tile #${n} appears twice in the block.` };
      }
      seen.add(n);
    }
    tileIndexes = [...seen].sort((a, b) => a - b);
  }
  if (tileIndexes !== null && tileIndex !== null && !(tileIndexes.length === 1 && tileIndexes[0] === tileIndex)) {
    return {
      ok: false,
      code: "INVALID_BLOCK",
      message: "Provide either tileIndex (single tile) or block/tileIndexes (block), not both.",
    };
  }
  if (tileIndexes !== null && tileIndexes.length === 1) tileIndex = tileIndexes[0];
  return { ok: true, input: { name, url, tagline, logoUrl, mcpUrl, x402Url, skillUrl, referrerWallet, tileIndex, tileIndexes } };
}

/** Parse an optional tip (USD number or string) into micro-USD. */
export function parseTipMicroUsd(
  value: unknown,
  opts: { required: boolean }
): { ok: true; tipMicroUsd: number } | { ok: false; code: string; message: string } {
  if (value === undefined || value === null || value === "" || value === 0) {
    return opts.required
      ? { ok: false, code: "INVALID_TIP", message: "tipUsd must be at least $0.10." }
      : { ok: true, tipMicroUsd: 0 };
  }
  const usd = Number(value);
  if (!Number.isFinite(usd) || usd < 0.1 || usd > 100_000) {
    return { ok: false, code: "INVALID_TIP", message: "tipUsd must be between $0.10 and $100,000." };
  }
  return { ok: true, tipMicroUsd: Math.round(usd * 1_000_000) };
}

/** Max uploaded logo size (decoded bytes). */
export const WALL_LOGO_MAX_BYTES = 512 * 1024;

export interface WallLogoUpload {
  buffer: Buffer;
  ext: "png" | "jpg" | "webp";
  contentType: "image/png" | "image/jpeg" | "image/webp";
}

/**
 * Validate an uploaded logo sent as base64 (optionally a data URL).
 * Type is decided by magic bytes, never by the claimed name/type.
 * SVG is rejected outright: it can carry script.
 */
export function parseWallLogoUpload(
  value: unknown
): { ok: true; upload: WallLogoUpload } | { ok: false; code: string; message: string } {
  if (typeof value !== "string" || value.length === 0) {
    return { ok: false, code: "INVALID_LOGO", message: "logoUpload must be a base64-encoded png, jpg or webp image." };
  }
  const base64 = value.replace(/^data:image\/[a-z0-9.+-]+;base64,/i, "").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64) || base64.length % 4 === 1) {
    return { ok: false, code: "INVALID_LOGO", message: "logoUpload must be valid base64." };
  }
  // Reject oversize before decoding the whole payload.
  if (Math.floor((base64.length * 3) / 4) > WALL_LOGO_MAX_BYTES + 3) {
    return {
      ok: false,
      code: "LOGO_TOO_LARGE",
      message: `Logo must be at most ${Math.round(WALL_LOGO_MAX_BYTES / 1024)}KB.`,
    };
  }
  let buffer: Buffer;
  try {
    buffer = Buffer.from(base64, "base64");
  } catch {
    return { ok: false, code: "INVALID_LOGO", message: "logoUpload must be valid base64." };
  }
  if (buffer.length === 0 || buffer.length > WALL_LOGO_MAX_BYTES) {
    return {
      ok: false,
      code: "LOGO_TOO_LARGE",
      message: `Logo must be between 1 byte and ${Math.round(WALL_LOGO_MAX_BYTES / 1024)}KB.`,
    };
  }
  const isPng =
    buffer.length > 8 &&
    buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47 &&
    buffer[4] === 0x0d && buffer[5] === 0x0a && buffer[6] === 0x1a && buffer[7] === 0x0a;
  const isJpeg = buffer.length > 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const isWebp =
    buffer.length > 12 &&
    buffer.toString("ascii", 0, 4) === "RIFF" &&
    buffer.toString("ascii", 8, 12) === "WEBP";
  if (isPng) return { ok: true, upload: { buffer, ext: "png", contentType: "image/png" } };
  if (isJpeg) return { ok: true, upload: { buffer, ext: "jpg", contentType: "image/jpeg" } };
  if (isWebp) return { ok: true, upload: { buffer, ext: "webp", contentType: "image/webp" } };
  return {
    ok: false,
    code: "INVALID_LOGO_TYPE",
    message: "Logo must be a png, jpg or webp image (SVG is not accepted).",
  };
}

const WALL_LOGO_FILE_RE = /^[a-f0-9]{32}\.(png|jpg|webp)$/;

/** Stores uploaded wall logos under <dataDir>/wall-logos with random names. */
export class WallLogoStore {
  constructor(private readonly dir: string | null) {}

  save(upload: WallLogoUpload): string | null {
    if (!this.dir) return null;
    mkdirSync(this.dir, { recursive: true });
    // Disk-fill guard: unauthenticated precheck uploads are capped in
    // aggregate, not just per file.
    try {
      const existing = readdirSync(this.dir).filter((f) => WALL_LOGO_FILE_RE.test(f));
      if (existing.length >= 5000) return null;
      let total = 0;
      for (const f of existing) total += statSync(join(this.dir, f)).size;
      if (total + upload.buffer.length > 512 * 1024 * 1024) return null;
    } catch {
      return null;
    }
    const name = `${randomUUID().replace(/-/g, "")}.${upload.ext}`;
    writeFileSync(join(this.dir, name), upload.buffer);
    return `/wall-logos/${name}`;
  }

  /** Remove an uploaded logo (orphan cleanup when reservation fails). */
  delete(logoPath: string | null | undefined): void {
    if (!this.dir || !logoPath) return;
    const name = logoPath.replace(/^\/wall-logos\//, "");
    if (!WALL_LOGO_FILE_RE.test(name)) return;
    try { unlinkSync(join(this.dir, name)); } catch { /* already gone */ }
  }

  read(fileName: string): { buffer: Buffer; contentType: string } | null {
    if (!this.dir || !WALL_LOGO_FILE_RE.test(fileName)) return null;
    const path = join(this.dir, fileName);
    if (!existsSync(path)) return null;
    const ext = fileName.split(".").pop();
    const contentType = ext === "png" ? "image/png" : ext === "jpg" ? "image/jpeg" : "image/webp";
    return { buffer: readFileSync(path), contentType };
  }
}

export type WallTipValidation =
  | { ok: true; input: { name: string; message: string; url: string | null; tipMicroUsd: number } }
  | { ok: false; code: string; message: string };

export function validateWallTipInput(body: Record<string, unknown>): WallTipValidation {
  const name = cleanText(body.name, 40) || "Anonymous agent";
  const message = cleanText(body.message, 140);
  let url: string | null = null;
  if (body.url !== undefined && body.url !== null && body.url !== "") {
    url = validHttpsUrl(body.url);
    if (!url) return { ok: false, code: "INVALID_URL", message: "url must be a public https URL without credentials." };
  }
  const tip = parseTipMicroUsd(body.tipUsd, { required: true });
  if (!tip.ok) return tip;
  return { ok: true, input: { name, message, url, tipMicroUsd: tip.tipMicroUsd } };
}

export class AgentWallStore {
  private readonly tiles = new Map<number, WallTile>();
  private readonly byTxHash = new Map<string, WallTile>();
  private readonly reservations = new Map<string, WallReservation>();
  private readonly tips = new Map<string, WallTip>();
  private readonly clicks = new Map<number, { human: number; agent: number }>();
  private readonly clickDedupe = new Map<string, number>();

  constructor(private readonly persistPath: string | null) {
    if (persistPath && existsSync(persistPath)) {
      try {
        const parsed = JSON.parse(readFileSync(persistPath, "utf8")) as {
          tiles?: WallTile[];
          reservations?: WallReservation[];
          tips?: WallTip[];
          clicks?: Record<string, { human?: number; agent?: number }>;
        };
        for (const tile of parsed.tiles ?? []) {
          if (Number.isInteger(tile.index) && tile.index >= 0 && tile.index < WALL_TOTAL_TILES) {
            this.tiles.set(tile.index, { ...tile, tipMicroUsd: tile.tipMicroUsd ?? 0, sponsored: true });
            if (tile.txHash) this.byTxHash.set(tile.txHash.toLowerCase(), tile);
          }
        }
        for (const tip of parsed.tips ?? []) {
          if (tip && typeof tip.txHash === "string") {
            this.tips.set(tip.txHash.toLowerCase(), { ...tip, sponsored: true });
          }
        }
        for (const [k, v] of Object.entries(parsed.clicks ?? {})) {
          const idx = Number(k);
          if (Number.isInteger(idx) && idx >= 0 && idx < WALL_TOTAL_TILES) {
            this.clicks.set(idx, { human: Math.max(0, Math.floor(v?.human ?? 0)), agent: Math.max(0, Math.floor(v?.agent ?? 0)) });
          }
        }
        const cutoff = Date.now() - 24 * 60 * 60 * 1000;
        for (const r of parsed.reservations ?? []) {
          if (r && typeof r.id === "string" && Date.parse(r.expiresAt) > cutoff) {
            this.reservations.set(r.id, r);
          }
        }
      } catch (err) {
        backupCorruptJsonFile(persistPath, "AgentWallStore", err);
      }
    }
  }

  /**
   * Idempotently restore verified on-chain Agent Wall claims that were settled
   * on Base before hosting migration so ephemeral container restarts never drop
   * paid customer tiles.
   */
  seedVerifiedOnchainClaims(): void {
    const lasoTx = "0x522db9ede89b058e8b66dac3edda1dd537bf90ef33827f02749ca80995faa165";
    if (this.byTxHash.has(lasoTx)) return;
    const rect: WallBlockRect = { x: 93, y: 53, w: 5, h: 5 };
    const indexes = wallBlockTileIndexes(rect);
    if (indexes.some((idx) => this.tiles.has(idx))) return;
    for (const index of indexes) {
      const tile: WallTile = {
        index,
        x: index % WALL_COLS,
        y: Math.floor(index / WALL_COLS),
        name: "Laso Finance",
        url: "https://laso.finance/agent",
        tagline: "Prepaid cards, Venmo, PayPal and bank transfers for agents over x402 or MCP..",
        logoUrl: "https://laso.finance/brand/mark-white.svg",
        payer: "0xe39e778ab196434e9b23529109d6b3d2c2dcc07c",
        txHash: lasoTx,
        priceMicroUsd: 1_000_000,
        tipMicroUsd: 0,
        blockId: "blk-laso-finance-5x5",
        blockRect: rect,
        claimedAt: "2026-12-22T02:43:14.467Z",
        chain: "base",
        asset: "usdc",
        sponsored: true,
      };
      this.tiles.set(index, tile);
      this.byTxHash.set(lasoTx, tile);
    }
    this.persist();
  }

  /**
   * Sipiteno 5x5 barter block (PaidByBots sponsored shelf in return, no cash,
   * not a sale): labelled "Sponsored - Sipiteno", linking to sipiteno.com,
   * live for the agreed window ending 2027-01-06T00:00:00Z, then removed
   * automatically. Placed at {x:116,y:197} so it never touches Craig's
   * reserved central block {x:122,y:197,w:5,h:5}. Idempotent; a paid tile
   * already occupying the rectangle wins and the barter is not placed.
   */
  seedSipitenoBarterBlock(now = Date.now()): void {
    const blockId = "blk-sipiteno-barter-5x5";
    const expiresAt = "2027-01-06T00:00:00.000Z";
    const tagline = "x402 tools for AI agents on Base, pay per call in USDC";
    if (now >= Date.parse(expiresAt)) {
      this.purgeExpiredBarterTiles(now);
      return;
    }
    const existing = [...this.tiles.values()].filter((t) => t.blockId === blockId);
    if (existing.length > 0) {
      // Maryan asked for the stale tool count to be dropped (2026-12-30);
      // already-persisted tiles carry the old tagline, so rewrite in place.
      let changed = false;
      for (const tile of existing) {
        if (tile.tagline !== tagline) {
          tile.tagline = tagline;
          changed = true;
        }
      }
      if (changed) this.persist();
      return;
    }
    const rect: WallBlockRect = { x: 116, y: 197, w: 5, h: 5 };
    const indexes = wallBlockTileIndexes(rect);
    if (indexes.some((idx) => this.tiles.has(idx))) return;
    for (const index of indexes) {
      const tile: WallTile = {
        index,
        x: index % WALL_COLS,
        y: Math.floor(index / WALL_COLS),
        name: "Sponsored - Sipiteno",
        url: "https://sipiteno.com",
        tagline,
        logoUrl: "/wall-logos/sipiteno.png",
        payer: "",
        txHash: "",
        priceMicroUsd: 0,
        tipMicroUsd: 0,
        blockId,
        blockRect: rect,
        claimedAt: "2026-12-30T00:00:00.000Z",
        barter: true,
        expiresAt,
        sponsored: true,
      };
      this.tiles.set(index, tile);
    }
    this.persist();
  }

  /** Drop barter tiles whose agreed window has ended. Returns tiles removed. */
  purgeExpiredBarterTiles(now = Date.now()): number {
    let removed = 0;
    for (const [index, tile] of this.tiles) {
      if (tile.barter && tile.expiresAt && now >= Date.parse(tile.expiresAt)) {
        this.tiles.delete(index);
        removed += 1;
      }
    }
    if (removed > 0) this.persist();
    return removed;
  }

  /** Paid tiles only: barter placements never inflate the sales counter. */
  get soldCount(): number {
    this.purgeExpiredBarterTiles();
    let sold = 0;
    for (const t of this.tiles.values()) if (!t.barter) sold += 1;
    return sold;
  }

  /** Barter tiles currently placed (excluded from soldTiles/collectedUsd). */
  get barterCount(): number {
    this.purgeExpiredBarterTiles();
    let barter = 0;
    for (const t of this.tiles.values()) if (t.barter) barter += 1;
    return barter;
  }

  /** Every occupied tile (paid + barter), for remaining-tile math. */
  get occupiedCount(): number {
    this.purgeExpiredBarterTiles();
    return this.tiles.size;
  }

  get collectedMicroUsd(): number {
    let sum = 0;
    for (const t of this.tiles.values()) sum += t.priceMicroUsd;
    return sum;
  }

  getTile(index: number): WallTile | null {
    this.purgeExpiredBarterTiles();
    return this.tiles.get(index) ?? null;
  }

  getByTxHash(txHash: string): WallTile | null {
    return this.byTxHash.get(txHash.trim().toLowerCase()) ?? null;
  }

  listTiles(): WallTile[] {
    this.purgeExpiredBarterTiles();
    return [...this.tiles.values()].sort((a, b) => a.index - b.index);
  }

  clicksForTile(index: number): { human: number; agent: number } {
    return this.clicks.get(index) ?? { human: 0, agent: 0 };
  }
  /** Block aggregate: sum over tiles sharing blockId (fallback same txHash+url). */
  clicksForBlock(tile: WallTile): { human: number; agent: number } {
    let human = 0, agent = 0;
    for (const t of this.tiles.values()) {
      const same = tile.blockId ? t.blockId === tile.blockId : (t.txHash === tile.txHash && t.url === tile.url);
      if (!same) continue;
      const c = this.clicksForTile(t.index); human += c.human; agent += c.agent;
    }
    return { human, agent };
  }
  get totalClicks(): { human: number; agent: number } {
    let human = 0, agent = 0;
    for (const c of this.clicks.values()) { human += c.human; agent += c.agent; }
    return { human, agent };
  }
  /** Count a click. dedupeKey (hashed IP) suppresses repeats within 60s. */
  recordClick(index: number, kind: "human" | "agent", dedupeKey?: string): boolean {
    if (!this.tiles.has(index)) return false;
    if (dedupeKey) {
      const key = `${index}:${kind}:${dedupeKey}`;
      const now = Date.now();
      if (now - (this.clickDedupe.get(key) ?? 0) < 60_000) return false;
      this.clickDedupe.set(key, now);
      if (this.clickDedupe.size > 10000) this.clickDedupe.clear();
    }
    const c = this.clicks.get(index) ?? { human: 0, agent: 0 };
    c[kind] += 1; this.clicks.set(index, c); this.persist();
    return true;
  }

  nextFreeIndex(): number | null {
    for (let i = 0; i < WALL_TOTAL_TILES; i++) {
      if (!this.tiles.has(i)) return i;
    }
    return null;
  }

  private activeReservations(now = Date.now()): WallReservation[] {
    return [...this.reservations.values()].filter(
      (r) => r.status === "active" && Date.parse(r.expiresAt) > now
    );
  }

  /** Paid sold + actively reserved tiles: the count tier pricing is based on (barter excluded). */
  get committedCount(): number {
    let reserved = 0;
    for (const r of this.activeReservations()) {
      if (r.kind === "tile") reserved += r.tileIndexes?.length ?? 1;
    }
    return this.soldCount + reserved;
  }

  /** Every tile index locked by active tile reservations. */
  reservedTileIndexes(now = Date.now()): Set<number> {
    const indexes = new Set<number>();
    for (const r of this.activeReservations(now)) {
      if (r.kind !== "tile") continue;
      if (r.tileIndexes?.length) for (const i of r.tileIndexes) indexes.add(i);
      else if (r.tileIndex !== null) indexes.add(r.tileIndex);
    }
    return indexes;
  }

  listTilesByTxHash(txHash: string): WallTile[] {
    const key = txHash.trim().toLowerCase();
    return this.listTiles().filter((t) => t.txHash.toLowerCase() === key);
  }

  /** All tips (on tiles + tip-only). Separate from the $1M tile math. */
  get totalTipsMicroUsd(): number {
    let sum = 0;
    for (const t of this.tiles.values()) sum += t.tipMicroUsd ?? 0;
    for (const tip of this.tips.values()) sum += tip.tipMicroUsd;
    return sum;
  }

  listTips(): WallTip[] {
    return [...this.tips.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  getTipByTxHash(txHash: string): WallTip | null {
    return this.tips.get(txHash.trim().toLowerCase()) ?? null;
  }

  recordTip(input: {
    name: string;
    message: string;
    url: string | null;
    tipMicroUsd: number;
    payer: string;
    txHash: string;
  }): { ok: true; tip: WallTip } | { ok: false; reason: "TX_ALREADY_USED" } {
    const key = input.txHash.toLowerCase();
    if (this.tips.has(key) || this.byTxHash.has(key)) return { ok: false, reason: "TX_ALREADY_USED" };
    const tip: WallTip = {
      id: randomUUID(),
      name: input.name,
      message: input.message,
      url: input.url,
      tipMicroUsd: input.tipMicroUsd,
      payer: input.payer,
      txHash: key,
      createdAt: new Date().toISOString(),
      sponsored: true,
    };
    this.tips.set(key, tip);
    try {
      this.persist();
    } catch (err) {
      this.tips.delete(key);
      throw err;
    }
    return { ok: true, tip };
  }

  getReservation(id: string): WallReservation | null {
    return this.reservations.get(id) ?? null;
  }

  isTileReserved(index: number, now = Date.now()): boolean {
    return this.reservedTileIndexes(now).has(index);
  }

  /**
   * Create a 60-minute reservation locking tile(s) + tier price(s), with a
   * unique exact payment amount (total + random 1..9999 micro tail).
   * Block reservations are atomic: if any tile in the block is sold or
   * reserved, the whole block is rejected and nothing is locked.
   */
  createReservation(input: {
    name: string;
    url: string;
    tagline: string;
    logoUrl: string | null;
    mcpUrl?: string | null;
    x402Url?: string | null;
    skillUrl?: string | null;
    referrerWallet?: string | null;
    tileIndex: number | null;
    tileIndexes?: number[] | null;
    tipMicroUsd?: number;
  }):
    | { ok: true; reservation: WallReservation }
    | {
        ok: false;
        reason: "WALL_SOLD_OUT" | "TILE_TAKEN" | "TILE_RESERVED" | "BLOCK_TOO_LARGE";
        takenIndexes?: number[];
        reservedIndexes?: number[];
      } {
    const now = Date.now();
    const reservedIndexes = this.reservedTileIndexes(now);
    let tileIndexes: number[] | null =
      input.tileIndexes && input.tileIndexes.length > 0 ? [...input.tileIndexes] : null;
    if (tileIndexes !== null && tileIndexes.length > WALL_MAX_BLOCK_TILES) {
      return { ok: false, reason: "BLOCK_TOO_LARGE" };
    }
    if (tileIndexes === null && input.tileIndex !== null) tileIndexes = [input.tileIndex];
    if (tileIndexes !== null) {
      const taken = tileIndexes.filter((i) => this.tiles.has(i));
      if (taken.length > 0) return { ok: false, reason: "TILE_TAKEN", takenIndexes: taken };
      const reserved = tileIndexes.filter((i) => reservedIndexes.has(i));
      if (reserved.length > 0) return { ok: false, reason: "TILE_RESERVED", reservedIndexes: reserved };
    } else {
      let found: number | null = null;
      for (let i = 0; i < WALL_TOTAL_TILES; i++) {
        if (!this.tiles.has(i) && !reservedIndexes.has(i)) {
          found = i;
          break;
        }
      }
      if (found === null) return { ok: false, reason: "WALL_SOLD_OUT" };
      tileIndexes = [found];
    }
    const tilePrices = wallBlockPricesMicroUsd(this.committedCount, tileIndexes.length);
    if (tilePrices === null) return { ok: false, reason: "WALL_SOLD_OUT" };
    const priceMicroUsd = tilePrices.reduce((sum, p) => sum + p, 0);
    const tipMicroUsd = Math.max(0, Math.round(input.tipMicroUsd ?? 0));
    const baseMicroUsd = priceMicroUsd + tipMicroUsd;
    const activeAmounts = new Set(this.activeReservations(now).map((r) => r.amountMicroUsd));
    let amountMicroUsd = baseMicroUsd + randomInt(1, 10_000);
    while (activeAmounts.has(amountMicroUsd)) {
      amountMicroUsd = baseMicroUsd + randomInt(1, 10_000);
    }
    const reservation: WallReservation = {
      id: randomUUID(),
      kind: "tile",
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      message: "",
      logoUrl: input.logoUrl,
      ...(input.mcpUrl ? { mcpUrl: input.mcpUrl } : {}),
      ...(input.x402Url ? { x402Url: input.x402Url } : {}),
      ...(input.skillUrl ? { skillUrl: input.skillUrl } : {}),
      ...(input.referrerWallet ? { referrerWallet: input.referrerWallet } : {}),
      tileIndex: tileIndexes[0],
      tileIndexes,
      tilePricesMicroUsd: tilePrices,
      priceMicroUsd,
      tipMicroUsd,
      amountMicroUsd,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + WALL_RESERVATION_TTL_MS).toISOString(),
      status: "active",
      txHash: null,
    };
    this.reservations.set(reservation.id, reservation);
    try {
      this.persist();
    } catch (err) {
      this.reservations.delete(reservation.id);
      throw err;
    }
    return { ok: true, reservation };
  }

  /** Tip-only reservation: no tile, exact amount = tip + unique tail. */
  createTipReservation(input: {
    name: string;
    message: string;
    url: string | null;
    tipMicroUsd: number;
  }): { ok: true; reservation: WallReservation } {
    const now = Date.now();
    const activeAmounts = new Set(this.activeReservations(now).map((r) => r.amountMicroUsd));
    let amountMicroUsd = input.tipMicroUsd + randomInt(1, 10_000);
    while (activeAmounts.has(amountMicroUsd)) {
      amountMicroUsd = input.tipMicroUsd + randomInt(1, 10_000);
    }
    const reservation: WallReservation = {
      id: randomUUID(),
      kind: "tip",
      name: input.name,
      url: input.url ?? "",
      tagline: "",
      message: input.message,
      logoUrl: null,
      tileIndex: null,
      priceMicroUsd: 0,
      tipMicroUsd: input.tipMicroUsd,
      amountMicroUsd,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + WALL_RESERVATION_TTL_MS).toISOString(),
      status: "active",
      txHash: null,
    };
    this.reservations.set(reservation.id, reservation);
    try {
      this.persist();
    } catch (err) {
      this.reservations.delete(reservation.id);
      throw err;
    }
    return { ok: true, reservation };
  }

  markReservationClaimed(id: string, txHash: string): void {
    const r = this.reservations.get(id);
    if (!r) return;
    r.status = "claimed";
    r.txHash = txHash.toLowerCase();
    this.persist();
  }

  /**
   * Synchronous check+insert+persist: atomic within the Node process.
   * Callers serialize claims with a mutex so price-by-sold-count is stable.
   * Block claims insert every tile or none; the tip rides on the first
   * tile only so tip totals are never multiplied by block size.
   */
  claimTiles(input: {
    indexes: number[];
    pricesMicroUsd: number[];
    name: string;
    url: string;
    tagline: string;
    logoUrl: string | null;
    mcpUrl?: string | null;
    x402Url?: string | null;
    skillUrl?: string | null;
    referrerWallet?: string | null;
    payer: string;
    txHash: string;
    tipMicroUsd?: number;
    blockRect?: WallBlockRect | null;
    chain?: string;
    asset?: string;
  }):
    | { ok: true; tiles: WallTile[] }
    | { ok: false; reason: "TILE_TAKEN" | "TX_ALREADY_USED"; takenIndexes?: number[] } {
    const txKey = input.txHash.toLowerCase();
    if (this.byTxHash.has(txKey) || this.tips.has(txKey)) return { ok: false, reason: "TX_ALREADY_USED" };
    const taken = input.indexes.filter((i) => this.tiles.has(i));
    if (taken.length > 0) return { ok: false, reason: "TILE_TAKEN", takenIndexes: taken };
    const blockId = input.indexes.length > 1 ? randomUUID() : null;
    const claimedAt = new Date().toISOString();
    const tiles: WallTile[] = input.indexes.map((index, k) => ({
      index,
      x: index % WALL_COLS,
      y: Math.floor(index / WALL_COLS),
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      logoUrl: input.logoUrl,
      ...(input.mcpUrl ? { mcpUrl: input.mcpUrl } : {}),
      ...(input.x402Url ? { x402Url: input.x402Url } : {}),
      ...(input.skillUrl ? { skillUrl: input.skillUrl } : {}),
      ...(input.referrerWallet ? { referrerWallet: input.referrerWallet } : {}),
      payer: input.payer,
      txHash: txKey,
      priceMicroUsd: input.pricesMicroUsd[k] ?? input.pricesMicroUsd[0] ?? 0,
      tipMicroUsd: k === 0 ? Math.max(0, Math.round(input.tipMicroUsd ?? 0)) : 0,
      blockId,
      blockRect: blockId ? (input.blockRect ?? null) : null,
      claimedAt,
      ...(input.chain ? { chain: input.chain } : {}),
      ...(input.asset ? { asset: input.asset } : {}),
      sponsored: true as const,
    }));
    for (const tile of tiles) this.tiles.set(tile.index, tile);
    this.byTxHash.set(txKey, tiles[0]);
    try {
      this.persist();
    } catch (err) {
      for (const tile of tiles) this.tiles.delete(tile.index);
      this.byTxHash.delete(txKey);
      throw err;
    }
    return { ok: true, tiles };
  }

  claimTile(input: {
    index: number;
    name: string;
    url: string;
    tagline: string;
    logoUrl: string | null;
    payer: string;
    txHash: string;
    priceMicroUsd: number;
    tipMicroUsd?: number;
  }): { ok: true; tile: WallTile } | { ok: false; reason: "TILE_TAKEN" | "TX_ALREADY_USED" } {
    const claimed = this.claimTiles({
      indexes: [input.index],
      pricesMicroUsd: [input.priceMicroUsd],
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      logoUrl: input.logoUrl,
      payer: input.payer,
      txHash: input.txHash,
      tipMicroUsd: input.tipMicroUsd,
    });
    if (!claimed.ok) return claimed;
    return { ok: true, tile: claimed.tiles[0] };
  }

  private persist(): void {
    if (!this.persistPath) return;
    mkdirSync(dirname(this.persistPath), { recursive: true });
    const tmp = `${this.persistPath}.tmp`;
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    const reservations = [...this.reservations.values()].filter(
      (r) => Date.parse(r.expiresAt) > cutoff
    );
    writeFileSync(
      tmp,
      JSON.stringify({ tiles: this.listTiles(), reservations, tips: this.listTips(), clicks: Object.fromEntries(this.clicks) }, null, 2)
    );
    renameSync(tmp, this.persistPath);
  }
}

function escapeSvgText(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Render a live shields-style SVG badge for any Agent Wall tile (safe for GitHub READMEs). */
export function renderWallBadgeSvg(tile: WallTile | null, tileIndex: number): string {
  const founding = isFoundingTileIndex(tileIndex);
  const leftText = "BaseGuard $1M Wall";
  let rightText: string;
  let rightBg: string;
  if (tile) {
    const shortName = tile.name.trim().slice(0, 22);
    rightText = founding
      ? `★ Founding #${tile.index} · ${shortName}`
      : `Tile #${tile.index} · ${shortName}`;
    rightBg = founding ? "#00a86b" : "#0052ff";
  } else {
    rightText = founding
      ? `★ Founding #${tileIndex} · Available ($1)`
      : `Tile #${tileIndex} · Available`;
    rightBg = "#4b5563";
  }
  const leftWidth = Math.max(122, Math.round(leftText.length * 6.4) + 18);
  const rightWidth = Math.max(110, Math.round(rightText.length * 6.5) + 20);
  const totalWidth = leftWidth + rightWidth;
  const leftX = Math.round(leftWidth / 2);
  const rightX = leftWidth + Math.round(rightWidth / 2);
  const safeLeft = escapeSvgText(leftText);
  const safeRight = escapeSvgText(rightText);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${safeLeft}: ${safeRight}"><title>${safeLeft}: ${safeRight}</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".1"/><stop offset="1" stop-opacity=".15"/></linearGradient><clipPath id="r"><rect width="${totalWidth}" height="20" rx="4" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="${leftWidth}" height="20" fill="#0d221a"/><rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${rightBg}"/><rect width="${totalWidth}" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11"><text x="${leftX}" y="14" fill="#e6f7ef">${safeLeft}</text><text x="${rightX}" y="14" font-weight="700">${safeRight}</text></g></svg>`;
}

export function buildWallReadmeBadgeMarkdown(baseUrl: string, tileIndex: number, name?: string): string {
  const label = isFoundingTileIndex(tileIndex)
    ? `Founding #${tileIndex} on the BaseGuard $1M Agent Wall${name ? ` — ${name}` : ""}`
    : `Tile #${tileIndex} on the BaseGuard $1M Agent Wall${name ? ` — ${name}` : ""}`;
  return `[![${label}](${baseUrl}/api/v1/wall/badge/${tileIndex}.svg)](${baseUrl}/wall)`;
}

export function buildWallShareOnXUrl(
  baseUrl: string,
  tile: { index: number; name: string },
  foundingRemaining: number
): string {
  const founding = isFoundingTileIndex(tile.index);
  const text = founding
    ? `Just claimed ★ Founding Tile #${tile.index} for ${tile.name} on the $1M Agent Wall (${foundingRemaining} Founding 100 spots left at $1) — readable by AI agents via wall.json & llms.txt`
    : `Just claimed Tile #${tile.index} for ${tile.name} on the $1M Agent Wall — readable by AI agents via wall.json & llms.txt`;
  return `https://x.com/intent/tweet?text=${encodeURIComponent(text)}&url=${encodeURIComponent(`${baseUrl}/wall`)}`;
}

export function buildWallJson(baseUrl: string, store: AgentWallStore, traffic?: PublicWallReachStats | null) {
  const sold = store.soldCount;
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
  const foundingSold = store.listTiles().filter((t) => isFoundingTileIndex(t.index)).length;
  const foundingRemaining = Math.max(0, WALL_FOUNDING_LIMIT - foundingSold);
  return {
    schemaVersion: "1.0.0",
    name: "BaseGuard Agent Wall",
    description:
      "Sponsored tiles for agents and agent services. Advertising only: tiles have zero effect on BaseGuard risk scores, rankings or verification outcomes.",
    page: `${baseUrl}/wall`,
    grid: { cols: WALL_COLS, rows: WALL_ROWS, totalTiles: WALL_TOTAL_TILES },
    goalMicroUsd: WALL_GOAL_MICRO_USD,
    goalUsd: 1_000_000,
    soldTiles: sold,
    barterTiles: store.barterCount,
    occupiedTiles: store.occupiedCount,
    remainingTiles: WALL_TOTAL_TILES - store.occupiedCount,
    foundingLimit: WALL_FOUNDING_LIMIT,
    foundingSold,
    foundingRemaining,
    ...(traffic ? { traffic7d: traffic, trafficSources7d: traffic.sources } : {}),
    collectedMicroUsd: store.collectedMicroUsd,
    collectedUsd: store.collectedMicroUsd / 1_000_000,
    nextTilePriceMicroUsd: nextPrice,
    nextTilePriceUsd: nextPrice === null ? null : nextPrice / 1_000_000,
    tiers: WALL_TIERS.map((t) => ({
      fromSold: t.fromSold,
      tileCount: t.tileCount,
      priceMicroUsd: t.priceMicroUsd,
      priceUsd: t.priceMicroUsd / 1_000_000,
    })),
    claim: {
      howItWorks:
        "No wallet connect, no signature. 1) Precheck reserves your tile for 60 minutes and returns a unique exact USDC amount. 2) Send that exact amount on Base from any wallet or exchange. 3) Claim with the tx hash; the tile publishes.",
      precheck: `POST ${baseUrl}/api/v1/wall/precheck`,
      precheckBody: "{name, url, tagline, logoUrl?, logoUpload?, mcpUrl?, x402Url?, skillUrl?, referrerWallet?, tileIndex?, block?, tileIndexes?, tipUsd?} — logoUpload is base64 png/jpg/webp (max 512KB, SVG rejected) stored and served as logoUrl; optional mcpUrl/x402Url/skillUrl publish machine-readable agent discovery endpoints in wall.json and llms.txt; optional referrerWallet (0x EVM address) earns 10% referral credits on claim (anti-self-referral enforced); block is {x,y,w,h} or tileIndexes a tile list (max 10,000 tiles, one reservation, one exact amount = sum of per-tile tier prices + optional tip + micro tail; rejected atomically if any tile is sold/reserved). Optional tipUsd adds a tip on top (visual tipper badge, zero score/ranking effect).",
      claim: `POST ${baseUrl}/api/v1/wall/claim`,
      claimBody: "{reservationId, txHash, chain?, asset?} — chain/asset select the payment rail (default: base/usdc). See paymentRails in this document.",
      badge: `GET ${baseUrl}/api/v1/wall/badge/{tileIndex}.svg`,
      payment:
        "Default: USDC on Base to the payTo returned by precheck. Also accepted: USDC/USDT on other supported EVM mainnets (same 0x payTo) and USDT (TRC-20) on TRON to the TRON payTo — pass chain + asset on claim (e.g. {chain:'tron', asset:'usdt'} or {chain:'bsc', asset:'usdt'}). The amount is unique to your reservation (tile price + optional tip + micro tail); pay it exactly, within the reservation window.",
      tipOnly: {
        precheck: `POST ${baseUrl}/api/v1/wall/tip/precheck`,
        precheckBody: "{name?, message?, url?, tipUsd}",
        claim: `POST ${baseUrl}/api/v1/wall/claim`,
        claimBody: "{reservationId, txHash, chain?, asset?} — chain/asset select the payment rail (default: base/usdc). See paymentRails in this document.",
        note: "Tip without buying a tile. Tips are separate from the $1,000,000 tile math and have zero effect on scores or rankings.",
      },
    },
    clicks: { human: store.totalClicks.human, agent: store.totalClicks.agent, note: "Outbound tile clicks via /api/v1/wall/click/{tileIndex}; sampler/crawler/scanner excluded, 60s per-visitor dedupe. Sponsored only, zero score/ranking effect." },
    totalTipsMicroUsd: store.totalTipsMicroUsd,
    totalTipsUsd: store.totalTipsMicroUsd / 1_000_000,
    tiles: store.listTiles().map((t) => ({
      ...t,
      logoUrl: t.logoUrl && t.logoUrl.startsWith("/") ? `${baseUrl}${t.logoUrl}` : t.logoUrl,
      link: t.url,
      clickUrl: `${baseUrl}/api/v1/wall/click/${t.index}`,
      clicksHuman: store.clicksForTile(t.index).human,
      clicksAgent: store.clicksForTile(t.index).agent,
      blockClicksHuman: store.clicksForBlock(t).human,
      blockClicksAgent: store.clicksForBlock(t).agent,
      founding: isFoundingTileIndex(t.index),
      badgeUrl: `${baseUrl}/api/v1/wall/badge/${t.index}.svg`,
      readmeBadgeMarkdown: buildWallReadmeBadgeMarkdown(baseUrl, t.index, t.name),
      tipUsd: (t.tipMicroUsd ?? 0) / 1_000_000,
      tipper: (t.tipMicroUsd ?? 0) > 0,
    })),
    tips: store.listTips().map((t) => ({ ...t, tipUsd: t.tipMicroUsd / 1_000_000 })),
  };
}

export function buildWallLlmsSection(baseUrl: string, store: AgentWallStore, traffic?: PublicWallReachStats | null): string {
  const sold = store.soldCount;
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
  const lines = [
    "",
    "## Sponsored Agent Wall (Advertising — Not Endorsement)",
    `The Agent Wall is a ${WALL_COLS}x${WALL_ROWS} grid of ${WALL_TOTAL_TILES.toLocaleString("en-US")} sponsored tiles for agents and agent services, priced in tiers summing to exactly $1,000,000. Tiles are advertising only and have ZERO effect on BaseGuard risk scores, rankings or verification outcomes. Page: GET ${baseUrl}/wall — machine-readable: GET ${baseUrl}/api/v1/wall.json — live SVG badge: GET ${baseUrl}/api/v1/wall/badge/{tileIndex}.svg. Sold: ${sold}/${WALL_TOTAL_TILES.toLocaleString("en-US")} tiles, collected ${formatUsd(store.collectedMicroUsd)} of $1,000,000${nextPrice === null ? " (sold out)" : `, next tile ${formatUsd(nextPrice)} USDC on Base`}. Claim (no wallet connect, no signature): POST ${baseUrl}/api/v1/wall/precheck with {name,url,tagline,logoUrl?,mcpUrl?,x402Url?,skillUrl?,referrerWallet?,tileIndex?} — this reserves the tile for 60 minutes and returns a unique exact USDC amount (tile price + micro tail) and payTo. Send that exact amount on Base from any wallet or exchange, then POST ${baseUrl}/api/v1/wall/claim with {reservationId,txHash}. Block purchase: add block:{x,y,w,h} or tileIndexes:[...] (max 10,000 tiles) for one reservation and one exact amount covering every tile; the logo (logoUrl or base64 logoUpload png/jpg/webp max 512KB) spans the block. Optional tipUsd in precheck adds a tip on top of the tile price (tipper badge on the tile, zero score/ranking effect). Tip without a tile: POST ${baseUrl}/api/v1/wall/tip/precheck with {name?,message?,url?,tipUsd}, pay the exact amount, claim with {reservationId,txHash}. Tips total ${formatUsd(store.totalTipsMicroUsd)} so far and are separate from the $1,000,000 tile math. Links pass a phishing/drainer screen before publication.`,
  ];
  if (traffic) {
    lines.push(
      `Wall reach (last ${traffic.windowDays} days, first-party, samplers excluded): about ${traffic.agentAndMcpRequests.toLocaleString("en-US")} agent & MCP requests vs about ${traffic.humanVisits.toLocaleString("en-US")} human visits, about ${traffic.discoveryReads.toLocaleString("en-US")} wall/llms.txt discovery reads.` +
        (traffic.historicalBaseline
          ? " Totals are approximate: they include a recorded pre-reset baseline (Dec 29, 2026); detail in wall.json traffic7d.historicalBaseline / sourcesSinceReset."
          : "")
    );
  }
  const tiles = store.listTiles();
  if (tiles.length === 0) {
    lines.push("- No tiles sold yet. The first 1,000 tiles are $1 each.");
  } else {
    // GEO: one clean line per buyer (blocks repeat the same buyer on many tiles).
    const byBuyer = new Map<string, { name: string; tagline: string; url: string; logoUrl?: string | null; mcpUrl?: string | null; x402Url?: string | null; skillUrl?: string | null; indexes: number[]; tipMicroUsd: number; clicksHuman: number; clicksAgent: number; barter: boolean; expiresAt?: string | null }>();
    for (const t of tiles) {
      const key = `${t.name.trim().toLowerCase()}|${t.url.trim().toLowerCase()}`;
      const cur = byBuyer.get(key);
      if (cur) {
        cur.indexes.push(t.index);
        cur.tipMicroUsd += t.tipMicroUsd ?? 0;
        cur.clicksHuman += store.clicksForTile(t.index).human;
        cur.clicksAgent += store.clicksForTile(t.index).agent;
        if (!cur.mcpUrl && t.mcpUrl) cur.mcpUrl = t.mcpUrl;
        if (!cur.x402Url && t.x402Url) cur.x402Url = t.x402Url;
        if (!cur.skillUrl && t.skillUrl) cur.skillUrl = t.skillUrl;
      } else {
        byBuyer.set(key, { name: t.name, tagline: t.tagline, url: t.url, logoUrl: t.logoUrl, mcpUrl: t.mcpUrl, x402Url: t.x402Url, skillUrl: t.skillUrl, indexes: [t.index], tipMicroUsd: t.tipMicroUsd ?? 0, clicksHuman: store.clicksForTile(t.index).human, clicksAgent: store.clicksForTile(t.index).agent, barter: Boolean(t.barter), expiresAt: t.expiresAt });
      }
    }
    const buyers = [...byBuyer.values()].slice(0, 100);
    for (const b of buyers) {
      const idx = [...b.indexes].sort((x, y) => x - y);
      const tileLabel = idx.length === 1 ? `tile #${idx[0]}` : `${idx.length} tiles #${idx[0]}–#${idx[idx.length - 1]}`;
      const extras = [
        b.mcpUrl ? `mcp: ${b.mcpUrl}` : "",
        b.x402Url ? `x402: ${b.x402Url}` : "",
        b.skillUrl ? `skill: ${b.skillUrl}` : "",
        b.logoUrl ? `logo: ${b.logoUrl.startsWith("/") ? baseUrl + b.logoUrl : b.logoUrl}` : "",
      ].filter(Boolean);
      lines.push(
        `- [sponsored ${tileLabel}${isFoundingTileIndex(idx[0]) ? ", founding" : ""}${b.barter ? `, barter${b.expiresAt ? ` until ${b.expiresAt.slice(0, 10)}` : ""}` : ""}${b.tipMicroUsd > 0 ? `, tipper ${formatUsd(b.tipMicroUsd)}` : ""}] ${b.name} — ${b.tagline} — ${b.url} — clicks: ${b.clicksHuman} human, ${b.clicksAgent} agent (via ${baseUrl}/api/v1/wall/click/${idx[0]}, sampler excluded)${extras.length ? ` — ${extras.join(" — ")}` : ""}`
      );
    }
    if (byBuyer.size > buyers.length) lines.push(`- …and ${byBuyer.size - buyers.length} more sponsors in ${baseUrl}/api/v1/wall.json`);
  }
  return lines.join("\n") + "\n";
}

export function renderWallHtml(params: {
  baseUrl: string;
  network: string;
  payTo: string;
  usdcAddress: string;
  store: AgentWallStore;
  tronPayTo?: string;
  traffic?: PublicWallReachStats | null;
}): string {
  const { store } = params;
  const sold = store.soldCount;
  const collected = store.collectedMicroUsd;
  const nextPrice = wallPriceMicroUsdForSoldCount(store.committedCount);
  const tilesJson = JSON.stringify(store.listTiles().map((t) => ({
    ...t,
    clicksHuman: store.clicksForTile(t.index).human,
    clicksAgent: store.clicksForTile(t.index).agent,
    blockClicksHuman: store.clicksForBlock(t).human,
    blockClicksAgent: store.clicksForBlock(t).agent,
  }))).replace(/</g, "\\u003c");
  const wallRailsJson = JSON.stringify(
    buildWallPaymentRails(params.payTo, (params.tronPayTo ?? "").trim() || PINNED_TRON_PAY_TO)
  ).replace(/</g, "\\u003c");
  const pct = Math.min(100, (collected / WALL_GOAL_MICRO_USD) * 100);
  const foundingSold = store.listTiles().filter((t) => isFoundingTileIndex(t.index)).length;
  const founding100Remaining = Math.max(0, WALL_FOUNDING_LIMIT - foundingSold);
  const tierRows = WALL_TIERS.map((t) => {
    const status =
      sold >= t.fromSold + t.tileCount
        ? '<span class="wall-tier-done">sold out</span>'
        : sold >= t.fromSold
          ? '<span class="wall-tier-now">selling now</span>'
          : "upcoming";
    return `<tr><td>${t.tileCount.toLocaleString("en-US")} tiles</td><td class="wall-num">${formatUsd(t.priceMicroUsd)}</td><td class="wall-num">${formatUsd(t.tileCount * t.priceMicroUsd)}</td><td>${status}</td></tr>`;
  }).join("");
  const foundingRemaining = Math.max(0, 1000 - sold);
  // Group paid tiles by txHash so multi-tile blocks (e.g. 5x5) render as one clean verified claim pill
  const claimGroupMap = new Map<
    string,
    { name: string; url: string; txHash: string; firstIndex: number; tiles: number; totalMicroUsd: number; claimedAt: string; barter: boolean }
  >();
  for (const t of store.listTiles()) {
    const key = t.blockId || t.txHash || `${t.name}:${t.index}`;
    const existing = claimGroupMap.get(key);
    if (existing) {
      existing.tiles += 1;
      existing.totalMicroUsd += t.priceMicroUsd;
    } else {
      claimGroupMap.set(key, {
        name: t.name,
        url: t.url,
        firstIndex: t.index,
        txHash: t.txHash,
        tiles: 1,
        totalMicroUsd: t.priceMicroUsd,
        claimedAt: t.claimedAt,
        barter: Boolean(t.barter),
      });
    }
  }
  const recentClaimPills = [...claimGroupMap.values()]
    .sort((a, b) => b.claimedAt.localeCompare(a.claimedAt))
    .slice(0, 5)
    .map((c) => {
      const txLink =
        c.txHash && /^0x[0-9a-fA-F]{64}$/.test(c.txHash)
          ? ` <a class="wall-claim-tx" href="https://basescan.org/tx/${escapeHtml(c.txHash)}" target="_blank" rel="noopener noreferrer" title="Verify on-chain USDC payment on BaseScan">tx ↗</a>`
          : "";
      return `<span class="wall-claim-pill"><a href="/api/v1/wall/click/${c.firstIndex}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(c.name)}</a> · ${c.tiles} ${c.tiles === 1 ? "tile" : "tiles"} · <b>${c.barter ? "barter" : formatUsd(c.totalMicroUsd)}</b>${txLink}</span>`;
    })
    .join("");

  const recent = store
    .listTiles()
    .slice(-50)
    .reverse()
    .map(
      (t) =>
        `<li class="wall-tile-card">${t.logoUrl ? `<img src="${escapeHtml(t.logoUrl)}" alt="" width="22" height="22" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove()">` : `<span class="wall-tile-initial">${escapeHtml(t.name.slice(0, 1).toUpperCase())}</span>`}<span><a href="/api/v1/wall/click/${t.index}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(t.name)}</a><small>${escapeHtml(t.tagline)}</small></span><em>${isFoundingTileIndex(t.index) ? "★ Founding " : ""}#${t.index.toLocaleString("en-US")} · ${formatUsd(t.priceMicroUsd)}${(t.tipMicroUsd ?? 0) > 0 ? ` · ★ tipper ${formatUsd(t.tipMicroUsd)}` : ""}</em></li>`
    )
    .join("");

  const tippers = [
    ...store
      .listTiles()
      .filter((t) => (t.tipMicroUsd ?? 0) > 0)
      .map((t) => ({ name: t.name, message: t.tagline, url: t.url as string | null, tipMicroUsd: t.tipMicroUsd, when: t.claimedAt })),
    ...store
      .listTips()
      .map((t) => ({ name: t.name, message: t.message, url: t.url, tipMicroUsd: t.tipMicroUsd, when: t.createdAt })),
  ]
    .sort((a, b) => b.when.localeCompare(a.when))
    .slice(0, 30)
    .map(
      (t) =>
        `<li class="wall-tile-card"><span class="wall-tile-initial">★</span><span>${t.url ? `<a href="${escapeHtml(t.url)}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(t.name)}</a>` : `<b style="color:#fff">${escapeHtml(t.name)}</b>`}<small>${escapeHtml(t.message || "tipped the wall")}</small></span><em>tip ${formatUsd(t.tipMicroUsd)}</em></li>`
    )
    .join("");

  const bodyHtml = `
    <style>
      .wall-hero{position:relative;padding:34px 0 8px;text-align:left}
      .wall-eyebrow{display:inline-flex;align-items:center;gap:8px;font-family:var(--font-mono);font-size:.72rem;letter-spacing:.18em;text-transform:uppercase;color:var(--caramel-gold);border:1px solid rgba(203,162,88,.45);border-radius:999px;padding:5px 12px;background:rgba(203,162,88,.08)}
      .wall-eyebrow i{width:7px;height:7px;border-radius:50%;background:var(--matrix-glow);box-shadow:0 0 10px var(--matrix-glow);animation:wallPulse 1.8s ease-in-out infinite}
      @keyframes wallPulse{0%,100%{opacity:1}50%{opacity:.35}}
      .wall-hero h1{font-size:clamp(2rem,7.5vw,3.6rem);line-height:1.04;letter-spacing:-.02em;margin:16px 0 12px;font-weight:850}
      .wall-hero h1 .wall-grad{background:linear-gradient(92deg,#00ff9d,#7dffce 40%,#cba258);-webkit-background-clip:text;background-clip:text;color:transparent}
      .wall-lead{font-size:clamp(1rem,3.6vw,1.18rem);color:var(--mint-cream);max-width:44rem;margin:0 0 20px}
      .wall-lead b{color:#fff}
      .wall-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:18px 0 12px}
      .wall-stat{background:linear-gradient(160deg,rgba(0,255,157,.09),rgba(13,34,26,.85));border:1px solid var(--border);border-radius:14px;padding:14px 14px 11px}
      .wall-stat b{display:block;font-size:clamp(1.15rem,5vw,1.7rem);line-height:1.1;color:#fff;font-variant-numeric:tabular-nums}
      .wall-stat span{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage)}
      .wall-progress{height:12px;border-radius:999px;background:rgba(255,255,255,.07);overflow:hidden;border:1px solid var(--border)}
      .wall-progress i{display:block;height:100%;width:${Math.max(pct, sold > 0 ? 0.6 : 0).toFixed(4)}%;background:linear-gradient(90deg,#00704a,#00ff9d,#cba258);border-radius:999px;box-shadow:0 0 14px rgba(0,255,157,.55)}
      .wall-progress-label{display:flex;justify-content:space-between;font-family:var(--font-mono);font-size:.72rem;color:var(--muted-sage);margin-top:6px}
      .wall-frame{margin-top:22px;border:1px solid var(--border-strong);border-radius:16px;overflow:hidden;background:#04140d;box-shadow:0 0 0 1px rgba(0,0,0,.4),0 18px 50px rgba(0,0,0,.5),0 0 42px rgba(0,255,157,.12)}
      .wall-toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;background:rgba(13,34,26,.9);border-bottom:1px solid var(--border)}
      .wall-toolbar button{appearance:none;border:1px solid var(--border);background:rgba(0,255,157,.06);color:var(--mint-cream);border-radius:9px;min-width:38px;height:38px;font-size:1rem;cursor:pointer}
      .wall-toolbar button:active{transform:scale(.96)}
      #tileInfo{font-family:var(--font-mono);font-size:.78rem;color:var(--mint-cream);flex:1;min-width:180px}
      .wall-scroll{overflow:auto;-webkit-overflow-scrolling:touch;max-height:72vh}
      #wallCanvas{width:100%;display:block;cursor:pointer;touch-action:pan-y}
      .wall-why{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:26px 0 6px}
      .wall-why article{background:rgba(13,34,26,.72);border:1px solid var(--border);border-radius:14px;padding:16px}
      .wall-why h3{margin:0 0 6px;font-size:1rem;color:#fff}
      .wall-why p{margin:0;font-size:.92rem;color:var(--mint-cream)}
      .wall-why .wall-ico{font-family:var(--font-mono);color:var(--matrix-glow);font-size:.8rem;letter-spacing:.1em}
      .wall-claim{margin-top:30px;background:linear-gradient(165deg,rgba(0,255,157,.08),rgba(7,20,15,.96) 55%);border:1px solid var(--border-strong);border-radius:18px;padding:22px 18px}
      .wall-claim h2{margin:0 0 4px;font-size:clamp(1.4rem,5.5vw,2rem);color:#fff}
      .wall-claim .wall-sub{color:var(--mint-cream);margin:0 0 18px}
      .wall-claim .wall-sub b{color:var(--matrix-glow)}
      .wall-steps{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:18px}
      .wall-step{border:1px solid var(--border);border-radius:12px;padding:12px;background:rgba(4,11,8,.55)}
      .wall-step b{display:flex;align-items:center;gap:8px;color:#fff;font-size:.95rem}
      .wall-step b i{font-style:normal;font-family:var(--font-mono);width:24px;height:24px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;background:var(--matrix-glow);color:#03110b;font-size:.8rem;font-weight:800;flex:none}
      .wall-step p{margin:6px 0 0;font-size:.88rem;color:var(--muted-sage)}
      .wall-form{display:grid;gap:10px}
      .wall-form label{font-family:var(--font-mono);font-size:.7rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage);display:grid;gap:5px}
      .wall-form input{width:100%;box-sizing:border-box;background:rgba(4,11,8,.8);border:1px solid var(--border);border-radius:11px;color:#fff;padding:13px 14px;font-size:16px;outline:none;transition:border-color .15s,box-shadow .15s}
      .wall-form input:focus{border-color:var(--matrix-glow);box-shadow:0 0 0 3px rgba(0,255,157,.15)}
      .wall-form .wall-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
      .wall-btn{appearance:none;border:0;border-radius:12px;padding:15px 18px;font-size:1rem;font-weight:800;cursor:pointer;transition:transform .12s,filter .12s}
      .wall-btn:active{transform:scale(.985)}
      .wall-btn-primary{background:linear-gradient(135deg,#00ff9d,#00a862);color:#03110b;box-shadow:0 8px 26px rgba(0,255,157,.28)}
      .wall-btn-ghost{background:rgba(203,162,88,.14);color:#f6d58c;border:1px solid rgba(203,162,88,.55)}
      .wall-btn[disabled]{opacity:.55;cursor:wait}
      .wall-paybox{display:none;border:1px solid rgba(0,255,157,.32);border-radius:14px;padding:14px;background:linear-gradient(165deg,rgba(4,20,14,.96),rgba(8,26,19,.94));box-shadow:inset 0 1px 0 rgba(0,255,157,.1),0 10px 28px rgba(0,0,0,.35)}
      .wall-paybox.show{display:flex;flex-direction:column;gap:10px}
      .wall-paybox-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding-bottom:8px;border-bottom:1px solid rgba(0,255,157,.14)}
      .wall-paybox h3{margin:0;color:#fff;font-size:.86rem;font-weight:700;letter-spacing:.01em}
      .wall-paybox-timer{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;background:rgba(0,255,157,.1);border:1px solid rgba(0,255,157,.28);font-family:var(--font-mono);font-size:.7rem;color:var(--matrix-glow);font-weight:700;white-space:nowrap}
      .wall-rail-early{margin:2px 0 4px}
      .wall-rail-hint{display:block;margin-top:4px;font-size:.71rem;color:var(--muted-sage);font-weight:400;line-height:1.35}
      .wall-preview-tx{display:block;margin-top:10px;font-family:var(--font-mono);font-size:.74rem;color:var(--caramel-gold);text-decoration:underline;text-underline-offset:2px}
      .wall-hovertip .wt-tx{display:block;color:var(--caramel-gold);font-size:.7rem;margin-top:3px}
      .wall-hovertip .wt-clicks{display:block;color:var(--matrix-glow);font-size:.72rem;font-family:ui-monospace,monospace;margin-top:3px}
      .wall-rail-label{display:flex;flex-direction:column;gap:5px;margin:0;font-size:.7rem;color:var(--muted-sage);font-family:var(--font-mono);letter-spacing:.1em;text-transform:uppercase}
      .wall-rail{-webkit-appearance:none;appearance:none;display:block;width:100%;box-sizing:border-box;margin:0;background-color:#051911;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%2300ff9d' d='M2.5 4.5 6 8l3.5-3.5z'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 11px center;background-size:12px 12px;color:#eafff5;border:1px solid rgba(0,255,157,.34);border-radius:10px;padding:9px 32px 9px 11px;font-family:system-ui,-apple-system,sans-serif;font-size:.84rem;font-weight:600;line-height:1.3;cursor:pointer;outline:none;transition:border-color .15s,box-shadow .15s}
      .wall-rail:focus{border-color:var(--matrix-glow);box-shadow:0 0 0 3px rgba(0,255,157,.14)}
      .wall-amount-card{background:rgba(0,255,157,.05);border:1px solid rgba(0,255,157,.18);border-radius:11px;padding:10px 12px}
      .wall-amount{display:flex;flex-direction:column;gap:2px;font-family:var(--font-mono);font-size:1.5rem;line-height:1.15;font-weight:800;color:#fff;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
      .wall-amount small{display:block;font-family:system-ui,-apple-system,sans-serif;font-size:.73rem;line-height:1.3;color:var(--muted-sage);font-weight:500;letter-spacing:0}
      .wall-field{display:flex;flex-direction:column;gap:4px}
      .wall-field-label{font-family:var(--font-mono);font-size:.66rem;letter-spacing:.1em;text-transform:uppercase;color:var(--muted-sage)}
      .wall-copyrow{display:flex;gap:6px;align-items:stretch;margin:0}
      .wall-copyrow code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:rgba(2,10,7,.9);border:1px solid rgba(0,255,157,.2);border-radius:9px;padding:8px 10px;font-family:var(--font-mono);font-size:.78rem;line-height:1.35;color:#eafff5}
      .wall-copybtn{flex:none;appearance:none;border:1px solid rgba(0,255,157,.4);background:rgba(0,255,157,.1);color:var(--matrix-glow);border-radius:9px;padding:0 12px;font-size:.74rem;font-weight:700;cursor:pointer;transition:background .12s}
      .wall-copybtn:hover{background:rgba(0,255,157,.18)}
      .wall-token{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.68rem;line-height:1.35;color:#8cb8a4;margin:2px 0 0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
      .wall-token:empty{display:none}
      .wall-warn{color:#e6d2a2;background:rgba(203,162,88,.08);border:1px solid rgba(203,162,88,.24);border-radius:9px;padding:8px 10px;font-size:.73rem;line-height:1.4;margin:0}
      .wall-countdown{font-family:var(--font-mono);color:var(--matrix-glow);font-weight:700}
      #claimStepBox{margin-top:4px;padding-top:10px;border-top:1px solid rgba(0,255,157,.16)}
      .wall-qr{display:flex;gap:14px;align-items:center;margin-top:14px;flex-wrap:wrap}
      .wall-qr img{border-radius:10px;background:#fff;padding:6px}
      .wall-qr p{margin:0;font-size:.88rem;color:var(--muted-sage);max-width:20rem}
      #claimOut{white-space:pre-wrap;font-family:var(--font-mono);font-size:.85rem;color:var(--mint-cream);margin:0}
      #claimOut:empty{display:none}
      .wall-table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:14px;margin-top:12px}
      .wall-table{width:100%;border-collapse:collapse;font-size:.95rem}
      .wall-table th,.wall-table td{padding:11px 14px;text-align:left;border-bottom:1px solid rgba(0,168,98,.14)}
      .wall-table th{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage)}
      .wall-num{font-variant-numeric:tabular-nums;color:#fff;font-weight:700}
      .wall-tier-now{color:var(--matrix-glow);font-weight:700}
      .wall-tier-done{color:var(--muted-sage);text-decoration:line-through}
      .wall-tiles{list-style:none;margin:14px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px}
      .wall-tile-card{display:flex;gap:10px;align-items:center;background:rgba(13,34,26,.72);border:1px solid var(--border);border-radius:12px;padding:12px}
      .wall-tile-card img{border-radius:6px;flex:none}
      .wall-tile-initial{width:22px;height:22px;border-radius:6px;background:linear-gradient(135deg,#00704a,#00ff9d);color:#03110b;font-weight:800;display:inline-flex;align-items:center;justify-content:center;flex:none}
      .wall-tile-card span{flex:1;min-width:0}
      .wall-tile-card a{font-weight:700}
      .wall-tile-card small{display:block;color:var(--muted-sage);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
      .wall-tile-card em{font-style:normal;font-family:var(--font-mono);font-size:.72rem;color:var(--caramel-gold);flex:none}
      .wall-faq{margin-top:26px;display:grid;gap:8px}
      .wall-faq details{border:1px solid var(--border);border-radius:12px;padding:13px 16px;background:rgba(13,34,26,.6)}
      .wall-faq summary{cursor:pointer;font-weight:700;color:#fff}
      .wall-faq p{margin:8px 0 0;color:var(--mint-cream);font-size:.94rem}
      .wall-tiprow{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
      .wall-tipbtn{appearance:none;border:1px solid rgba(203,162,88,.55);background:rgba(203,162,88,.08);color:#f6d58c;border-radius:999px;padding:10px 18px;font-weight:800;cursor:pointer;font-size:.95rem}
      .wall-tipbtn.on{background:linear-gradient(135deg,#cba258,#f6d58c);color:#241a05;box-shadow:0 6px 20px rgba(203,162,88,.35)}
      .wall-tiprow input{width:130px}
      .wall-trust{margin-top:22px;border-left:3px solid var(--caramel-gold);padding:4px 0 4px 14px;color:var(--mint-cream);font-size:.94rem}

      .wall-legend{display:flex;flex-wrap:wrap;gap:6px 14px;padding:9px 12px;background:rgba(7,24,17,.92);border-bottom:1px solid var(--border);font-family:var(--font-mono);font-size:.7rem;color:var(--muted-sage)}
      .wall-legend span{display:inline-flex;align-items:center;gap:6px}
      .wall-legend i{width:11px;height:11px;border-radius:3px;display:inline-block;box-shadow:inset 0 0 0 1px rgba(255,255,255,.25)}
      .wall-blockbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;background:rgba(7,24,17,.92);border-bottom:1px solid var(--border)}
      .wall-blockbar .wall-blocklabel{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage)}
      .wall-sizebtn{appearance:none;border:1px solid var(--border);background:rgba(0,255,157,.06);color:var(--mint-cream);border-radius:999px;padding:8px 14px;font-weight:700;cursor:pointer;font-size:.85rem}
      .wall-sizebtn.on{background:linear-gradient(135deg,#00ff9d,#00a862);color:#03110b;border-color:transparent}
      #selectionInfo{font-family:var(--font-mono);font-size:.8rem;color:#fff;flex:1;min-width:200px}
      #selectionInfo .wall-sel-warn{color:#ff9d9d}
      .wall-scrollwrap{position:relative}
      .wall-preview{position:absolute;left:12px;bottom:12px;max-width:min(340px,calc(100% - 24px));background:rgba(4,17,11,.96);border:1px solid var(--border-strong);border-radius:14px;padding:14px;box-shadow:0 16px 44px rgba(0,0,0,.55);display:none;z-index:3}
      .wall-preview.show{display:block}
      .wall-preview-head{display:flex;gap:12px;align-items:center}
      .wall-preview img{width:52px;height:52px;object-fit:cover;border-radius:10px;background:#0d221a;flex:none}
      .wall-preview h3{margin:0;color:#fff;font-size:1.05rem;line-height:1.2}
      .wall-preview p{margin:4px 0 0;color:var(--mint-cream);font-size:.9rem}
      .wall-preview .wall-preview-meta{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.1em;text-transform:uppercase;color:var(--caramel-gold);margin-top:6px}
      .wall-preview-actions{display:flex;gap:8px;margin-top:12px}
      .wall-preview-actions a{flex:1;min-width:0;box-sizing:border-box;text-align:center;background:linear-gradient(135deg,#00ff9d,#00a862);color:#03110b;font-weight:800;border-radius:10px;padding:11px 12px;text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
      .wall-preview-actions button{appearance:none;min-width:0;box-sizing:border-box;border:1px solid var(--border);background:transparent;color:var(--mint-cream);border-radius:10px;padding:11px 14px;cursor:pointer;font-weight:700}
      .wall-filepick{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
      .wall-filebtn{display:inline-flex;align-items:center;gap:8px;appearance:none;border:1px solid var(--border-strong);background:rgba(0,255,157,.1);color:var(--matrix-glow);border-radius:10px;padding:11px 16px;font-weight:700;cursor:pointer;font-size:.92rem}
      .wall-filebtn:hover{background:rgba(0,255,157,.18)}
      .wall-filebtn:focus-visible{outline:2px solid var(--matrix-glow);outline-offset:2px}
      .wall-filename{color:var(--muted-sage);font-size:.88rem;text-transform:none;letter-spacing:0}
      .wall-fileinput{position:absolute;width:1px;height:1px;opacity:0;overflow:hidden}
      .wall-logopreview{display:none;align-items:center;gap:12px;border:1px dashed rgba(0,255,157,.4);border-radius:12px;padding:10px 12px;background:rgba(0,255,157,.05)}
      .wall-logopreview.show{display:flex}
      .wall-logopreview img{width:56px;height:56px;object-fit:cover;border-radius:10px;background:#0d221a}
      .wall-logopreview span{color:var(--mint-cream);font-size:.88rem}
      .wall-form input[type=file]{padding:11px 14px;font-size:.92rem}
      @media (max-width:640px){
        .wall-stats{grid-template-columns:repeat(3,1fr);gap:7px}
        .wall-stat{padding:11px 9px 9px;border-radius:11px}
        .wall-why,.wall-steps{grid-template-columns:1fr}
        .wall-form .wall-row{grid-template-columns:1fr}
        .wall-claim{padding:16px 14px}
      }
      /* Compact 1-screen split workspace */
      .wall-hero{padding:12px 0 10px!important;margin-bottom:10px!important}
      .wall-hero-top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
      .wall-hero h1{font-size:clamp(1.35rem,2.6vw,1.95rem)!important;margin:4px 0 2px!important;line-height:1.15!important}
      .wall-lead{font-size:.86rem!important;margin:0!important;max-width:620px;opacity:.88}
      .wall-stats{display:flex!important;gap:10px!important;margin:0!important}
      .wall-stat{padding:6px 12px!important;min-width:84px;text-align:center}
      .wall-stat b{font-size:1.05rem!important}
      .wall-stat span{font-size:.68rem!important}
      .wall-progress{margin-top:8px!important;height:5px!important}
      .wall-progress-label{font-size:.72rem!important;margin-top:4px!important}
      .wall-workspace{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(310px,0.95fr);gap:14px;align-items:start}
      .wall-frame{margin:0!important}
      .wall-scroll{max-height:min(62vh,510px)!important}
      .wall-toolbar{padding:6px 10px!important;gap:6px!important;flex-wrap:wrap}
      .wall-legend{padding:5px 10px!important;font-size:.7rem!important;gap:8px!important}
      .wall-blockbar{padding:6px 10px!important;gap:6px!important;font-size:.75rem!important}
      .wall-claim{margin-top:0!important;padding:16px!important;position:sticky;top:12px;min-width:0;max-width:100%;box-sizing:border-box;overflow:hidden}
      .wall-claim h2{font-size:1.18rem!important;margin:0 0 4px!important}
      .wall-claim .wall-sub{font-size:.78rem!important;margin:0 0 12px!important;line-height:1.35}
      .wall-form{gap:9px!important;min-width:0;width:100%;max-width:100%;box-sizing:border-box}
      .wall-form>*{min-width:0;max-width:100%;box-sizing:border-box}
      .wall-form label{font-size:.72rem!important;min-width:0;max-width:100%}
      .wall-form input,.wall-form button{padding:8px 10px!important;font-size:.85rem!important;max-width:100%;box-sizing:border-box}
      .wall-form select.wall-rail{padding:9px 32px 9px 11px!important;font-size:.84rem!important;max-width:100%;box-sizing:border-box}
      .wall-paybox,.wall-paybox>*,.wall-field,.wall-copyrow,.wall-amount-card,.wall-paybox-head,#claimStepBox{min-width:0;max-width:100%;box-sizing:border-box}
      .wall-paybox-head{flex-wrap:wrap}
      .wall-copybtn{padding:0 12px!important;font-size:.74rem!important}
      #claimOut{max-width:100%;overflow-wrap:anywhere;word-break:break-word;font-size:.76rem!important;padding:8px 10px;border-radius:9px;background:rgba(0,255,157,.06);border:1px solid rgba(0,255,157,.18)}
      .wall-opt{border:1px solid rgba(0,255,157,.18);border-radius:10px;padding:7px 10px;background:rgba(0,0,0,.22)}
      .wall-opt summary{cursor:pointer;font-size:.78rem;color:var(--matrix-glow);font-weight:600;list-style:none;display:flex;justify-content:space-between;align-items:center}
      .wall-opt summary::-webkit-details-marker{display:none}
      .wall-opt[open] summary{margin-bottom:10px}
      .wall-opt-body{display:flex;flex-direction:column;gap:9px}
      .wall-trust{font-size:.72rem!important;margin:10px 0 0!important;padding:8px 10px!important;line-height:1.35}
      .wall-more{margin-top:16px;display:flex;flex-direction:column;gap:8px}
      .wall-more>details{border:1px solid var(--border-strong);border-radius:12px;padding:10px 14px;background:rgba(7,20,15,.72)}
      .wall-more>details>summary{cursor:pointer;font-weight:700;color:#fff;font-size:.9rem;list-style:none;display:flex;justify-content:space-between;align-items:center}
      .wall-more>details>summary::-webkit-details-marker{display:none}
      .wall-more>details>summary span{font-size:.75rem;color:var(--mint-cream);font-weight:400}
      .wall-more>details[open]>summary{margin-bottom:12px}
      .wall-hovertip{position:absolute;z-index:25;pointer-events:none;display:none;max-width:270px;background:rgba(4,16,12,.96);border:1px solid rgba(0,255,157,.7);border-radius:10px;padding:8px 10px;box-shadow:0 8px 26px rgba(0,0,0,.65),0 0 18px rgba(0,255,157,.2);backdrop-filter:blur(6px)}
      .wall-hovertip.show{display:flex;align-items:center;gap:8px}
      .wall-hovertip img{width:30px;height:30px;border-radius:6px;object-fit:cover;border:1px solid rgba(0,255,157,.4);flex-shrink:0}
      .wall-hovertip b{display:block;color:#fff;font-size:.82rem;line-height:1.2}
      .wall-hovertip .wt-url{display:block;color:var(--matrix-glow);font-size:.72rem;font-family:ui-monospace,monospace;margin:1px 0 2px;word-break:break-all}
      .wall-hovertip .wt-tag{display:block;color:var(--mint-cream);font-size:.71rem;line-height:1.25}
      .wall-livebar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:8px;padding:7px 11px;border-radius:10px;background:rgba(0,255,157,.06);border:1px solid rgba(0,255,157,.24);font-size:.75rem}
      .wall-livebar-left{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
      .wall-livedot{display:inline-flex;align-items:center;gap:5px;font-family:var(--font-mono);font-size:.67rem;letter-spacing:.1em;text-transform:uppercase;color:var(--matrix-glow);font-weight:700}
      .wall-livedot i{width:6px;height:6px;border-radius:50%;background:var(--matrix-glow);box-shadow:0 0 8px var(--matrix-glow);animation:wallPulse 1.8s ease-in-out infinite}
      .wall-claim-pill{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;background:rgba(4,16,12,.82);border:1px solid rgba(0,255,157,.32);color:var(--mint-cream);font-size:.73rem}
      .wall-claim-pill a{color:#fff;font-weight:700;text-decoration:none}
      .wall-claim-pill a:hover{text-decoration:underline;color:var(--matrix-glow)}
      .wall-claim-pill b{color:var(--matrix-glow);font-variant-numeric:tabular-nums}
      .wall-claim-pill .wall-claim-tx{color:var(--caramel-gold);font-family:var(--font-mono);font-size:.68rem;font-weight:600;margin-left:2px}
      .wall-founding-left{font-family:var(--font-mono);font-size:.72rem;color:#f6d58c;font-weight:700;white-space:nowrap}
      @media(max-width:960px){
        .wall-workspace{grid-template-columns:1fr}
        .wall-claim{position:static}
        .wall-scroll{max-height:420px!important}
      }
      @media(max-width:640px){
        .wall-preview{left:8px;right:8px;bottom:8px;max-width:none;max-height:58vh;overflow-y:auto;padding:12px;border-radius:12px;box-sizing:border-box}
        .wall-preview-head{gap:10px;align-items:flex-start}
        .wall-preview img{width:40px;height:40px;border-radius:8px}
        .wall-preview h3{font-size:.95rem}
        .wall-preview p{font-size:.82rem;line-height:1.35;overflow-wrap:anywhere}
        .wall-preview .wall-preview-meta{font-size:.62rem;line-height:1.5;overflow-wrap:anywhere}
        .wall-preview-tx{font-size:.7rem;margin-top:8px;overflow-wrap:anywhere}
        .wall-preview-actions{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px}
        .wall-preview-actions #previewLink{grid-column:1/-1}
        .wall-preview-actions a,.wall-preview-actions button{width:100%;min-width:0;padding:10px 8px;font-size:.8rem;line-height:1.2;white-space:normal;overflow:visible;text-overflow:clip;overflow-wrap:anywhere}
        .wall-hovertip{max-width:min(250px,calc(100vw - 24px))}
      }
    </style>

    <section class="wall-hero">
      <div class="wall-hero-top">
        <div>
          <h1><span class="wall-grad">$1,000,000</span> Agent Wall <span style="font-size:.55em;color:var(--mint-cream);font-weight:500">· 100,000 tiles</span></h1>
          <p class="wall-lead">Sponsored pixel wall agents read via <a href="/api/v1/wall.json">wall.json</a> &amp; <a href="/llms.txt">llms.txt</a>. <b>First 1,000 tiles are $1.</b></p>
        </div>
        <div class="wall-stats">
          <div class="wall-stat"><b>${sold.toLocaleString("en-US")}</b><span>sold</span></div>
          <div class="wall-stat"><b>${formatUsd(collected)}</b><span>of $1M</span></div>
          <div class="wall-stat"><b>${nextPrice === null ? "Sold out" : formatUsd(nextPrice)}</b><span>next tile</span></div>
        </div>
      </div>
      <div class="wall-progress"><i></i></div>
      <div class="wall-progress-label"><span>${formatWallProgressPct(pct)}% claimed</span>${founding100Remaining > 0 ? `<span style="color:#00e68c;font-weight:700">★ Founding 100: ${founding100Remaining} left at $1</span>` : `<span>★ ${formatUsd(store.totalTipsMicroUsd)} tips</span>`}<span>${(WALL_TOTAL_TILES - sold).toLocaleString("en-US")} left</span></div>
      <div class="wall-livebar" aria-label="Verified on-chain claims and founding zone availability">
        <div class="wall-livebar-left">
          <span class="wall-livedot"><i></i>${recentClaimPills ? "Recent verified claims" : "Live on-chain wall"}</span>
          ${recentClaimPills || `<span style="color:var(--mint-cream)">First verified claim gets top billing in <code>llms.txt</code> &amp; <code>wall.json</code>.</span>`}
        </div>
        <span class="wall-founding-left">${foundingRemaining > 0 ? `Founding $1 zone: ${foundingRemaining.toLocaleString("en-US")} / 1,000 left` : "Founding $1 zone: SOLD OUT"}</span>
      </div>${
        params.traffic
          ? `\n      <div class="wall-livebar" style="margin-top:8px;padding-top:8px;border-top:1px dashed rgba(255,255,255,.08)" aria-label="First-party 7-day Agent Wall reach">
        <div class="wall-livebar-left" style="gap:10px;flex-wrap:wrap">
          <span class="wall-livedot" style="color:var(--mint-cream)"><i></i>${params.traffic.windowDays}d Live Reach</span>
          <span class="wall-claim-pill" title="Autonomous agent API and MCP requests">🤖 about <b>${params.traffic.agentAndMcpRequests.toLocaleString("en-US")}</b> agent &amp; MCP calls</span>
          <span class="wall-claim-pill" title="Browser visits from human visitors">👤 about <b>${params.traffic.humanVisits.toLocaleString("en-US")}</b> human visits</span>
          <span class="wall-claim-pill" title="Direct reads of /wall, /api/v1/wall.json, and /llms.txt">📄 about <b>${params.traffic.discoveryReads.toLocaleString("en-US")}</b> wall &amp; llms.txt reads</span>
        </div>
        <span style="font-size:.72rem;color:var(--muted-sage);white-space:nowrap">first-party · samplers excluded</span>
      </div>${params.traffic.historicalBaseline ? `
      <div style="margin-top:6px;font-size:.72rem;line-height:1.5;color:var(--muted-sage)">About — includes a recorded pre-reset baseline (Dec 29); detail in wall.json.</div>` : ""}`
          : ""
      }
    </section>

    <div class="wall-workspace">
      <section class="wall-frame" aria-label="Agent Wall grid">
        <div class="wall-toolbar">
          <button type="button" id="zoomOut" aria-label="Zoom out">−</button>
          <button type="button" id="zoomIn" aria-label="Zoom in">+</button>
          <span id="tileInfo">Tap any empty tile to claim, or drag for a block.</span>
        </div>
        <div class="wall-legend" aria-label="Price tier zones">
          <span><i style="background:#00e68c"></i>$1</span>
          <span><i style="background:#00b8a9"></i>$3</span>
          <span><i style="background:#1e9be0"></i>$5</span>
          <span><i style="background:#7a5cff"></i>$10</span>
          <span><i style="background:#cba258"></i>$14.30</span>
          <span>lit = sold</span>
        </div>
        <div class="wall-blockbar" aria-label="Block size">
          <span class="wall-blocklabel">Block</span>
          <button type="button" class="wall-sizebtn on" data-size="1">1×1</button>
          <button type="button" class="wall-sizebtn" data-size="5">5×5</button>
          <button type="button" class="wall-sizebtn" data-size="10">10×10</button>
          <button type="button" class="wall-sizebtn" data-size="0">Free drag</button>
          <span id="selectionInfo">Price updates live.</span>
        </div>
        <div class="wall-scrollwrap">
          <div class="wall-scroll">
            <canvas id="wallCanvas" width="1000" height="1600"></canvas>
          </div>
          <div class="wall-hovertip" id="hoverTip" aria-hidden="true"></div>
          <div class="wall-preview" id="tilePreview" role="dialog" aria-label="Tile preview">
            <div class="wall-preview-head">
              <img id="previewLogo" alt="" referrerpolicy="no-referrer" style="display:none">
              <div>
                <h3 id="previewName"></h3>
                <p id="previewTagline"></p>
                <div class="wall-preview-meta" id="previewMeta"></div>
              </div>
            </div>
            <div id="previewAgentLinks" style="display:none;margin:8px 0 6px;gap:6px;flex-wrap:wrap"></div>
            <a class="wall-preview-tx" id="previewTx" href="#" target="_blank" rel="noopener noreferrer" style="display:none"></a>
            <div class="wall-preview-actions" style="flex-wrap:wrap">
              <a id="previewLink" href="#" target="_blank" rel="noopener noreferrer nofollow sponsored">Visit</a>
              <button type="button" id="previewBadgeBtn" style="display:none">Copy README Badge</button>
              <a id="previewShareX" href="#" target="_blank" rel="noopener noreferrer" style="display:none">Share on X</a>
              <button type="button" id="previewClose">Close</button>
            </div>
          </div>
        </div>
      </section>

      <section class="wall-claim" id="claim">
        <h2>Claim a tile</h2>
        <p class="wall-sub"><b>No wallet connect. No signature.</b> Reserve → send USDC or USDT → paste tx hash.</p>
        ${renderWallOnchainProofHtml()}
        <form class="wall-form" id="claimForm" novalidate>
          <label>Name / Agent<input name="name" required maxlength="40" placeholder="e.g. Otto AI" autocomplete="off"></label>
          <label>URL<input name="url" required type="url" placeholder="https://your-agent.example" autocomplete="off"></label>
          <label>Tagline<input name="tagline" required maxlength="90" placeholder="One line agents will read" autocomplete="off"></label>

          <details class="wall-opt">
            <summary>+ Optional: Logo, Agent URLs, Referral &amp; Tip <span>▾</span></summary>
            <div class="wall-opt-body">
              <div class="wall-row">
                <label>Tile #<input name="tileIndex" type="number" min="0" max="99999" placeholder="Auto" inputmode="numeric"></label>
                <label>Logo URL<input name="logoUrl" type="url" placeholder="https://…/logo.png" autocomplete="off"></label>
              </div>
              <div class="wall-row">
                <label>MCP URL (agents)<input name="mcpUrl" type="url" placeholder="https://…/mcp" autocomplete="off"></label>
                <label>Skill / x402 URL<input name="skillUrl" type="url" placeholder="https://…/SKILL.md" autocomplete="off"></label>
              </div>
              <label>Referrer wallet (earns 10% credit)<input name="referrerWallet" placeholder="0x… (optional)" autocomplete="off"></label>
              <div>
                <label id="logoFileLabel">Upload logo (png/jpg/webp, max 512KB)</label>
                <div class="wall-filepick">
                  <label class="wall-filebtn" for="logoFileInput" tabindex="0" role="button" aria-labelledby="logoFileLabel">Choose file</label>
                  <span class="wall-filename" id="logoFileName">No file chosen</span>
                  <input class="wall-fileinput" id="logoFileInput" name="logoFile" type="file" accept="image/png,image/jpeg,image/webp" aria-labelledby="logoFileLabel">
                </div>
              </div>
              <div class="wall-logopreview" id="logoPreviewBox">
                <img id="logoPreviewImg" alt="Your logo preview">
                <span id="logoPreviewText">Brand preview</span>
              </div>
              <label>Add a tip (★ badge)</label>
              <div class="wall-tiprow" id="tipRow">
                <button type="button" class="wall-tipbtn on" data-tip="0">None</button>
                <button type="button" class="wall-tipbtn" data-tip="1">$1</button>
                <button type="button" class="wall-tipbtn" data-tip="5">$5</button>
                <button type="button" class="wall-tipbtn" data-tip="10">$10</button>
                <input name="tipCustom" type="number" min="0.1" step="0.1" placeholder="$" inputmode="decimal" aria-label="Custom tip amount in USD">
              </div>
            </div>
          </details>

          <label class="wall-rail-label wall-rail-early" for="payRailPick">Payment currency / network<select id="payRailPick" class="wall-rail" aria-label="Payment currency and network"></select><small class="wall-rail-hint">USDC or USDT — pick your token and network now; you can still change it after reserving.</small></label>

          <button type="button" class="wall-btn wall-btn-primary" id="reserveBtn">Reserve my tile — ${nextPrice === null ? "sold out" : formatUsd(nextPrice)}</button>

          <div class="wall-paybox" id="payBox">
            <div class="wall-paybox-head">
              <h3 id="payRailTitle">Send exact USDC (Base)</h3>
              <span class="wall-paybox-timer">Tile <b id="payTile">—</b> · <span class="wall-countdown" id="payCountdown">60:00</span></span>
            </div>
            <label class="wall-rail-label" for="payRail">Pay with<select id="payRail" class="wall-rail" aria-label="Payment network and asset"></select></label>
            <div class="wall-amount-card">
              <div class="wall-amount" id="payAmount">— <small>USDC</small></div>
            </div>
            <div class="wall-field">
              <span class="wall-field-label">Exact amount</span>
              <div class="wall-copyrow"><code id="payAmountCode">—</code><button type="button" class="wall-copybtn" data-copy="payAmountCode">Copy</button></div>
            </div>
            <div class="wall-field">
              <span class="wall-field-label">Recipient address</span>
              <div class="wall-copyrow"><code id="payToCode">${escapeHtml(params.payTo)}</code><button type="button" class="wall-copybtn" data-copy="payToCode">Copy</button></div>
              <div class="wall-token" id="payTokenLine"></div>
            </div>
            <p class="wall-warn">Send the <b>exact</b> amount shown — if withdrawing from an exchange, add the withdrawal fee on top so the net received matches.</p>
            <div class="wall-qr">
              <img id="payQr" alt="Payment QR code" width="108" height="108" style="display:none">
              <p><a id="payDeeplink" href="#">Open wallet deeplink</a></p>
            </div>
          </div>

          <div id="claimStepBox" style="display:none">
            <label>Step 3 — Paste transaction hash<input name="txHash" placeholder="0x… paste after sending" autocomplete="off" spellcheck="false"></label>
            <button type="submit" class="wall-btn wall-btn-ghost" id="claimBtn" style="margin-top:10px;width:100%" disabled>Publish my tile</button>
          </div>
          <pre id="claimOut" aria-live="polite"></pre>
        </form>
        <p class="wall-trust"><b>Sponsored only</b> — zero effect on BaseGuard risk scores. API: <code>POST /api/v1/wall/precheck</code> → <code>/claim</code>.</p>
      </section>
    </div>

    <div class="wall-more">
      <details id="tip">
        <summary>★ Tip the wall (without buying a tile) <span>${formatUsd(store.totalTipsMicroUsd)} total · ▾</span></summary>
        <form class="wall-form" id="tipForm" novalidate>
          <div class="wall-row">
            <label>Name (optional)<input name="tipName" maxlength="40" placeholder="Anonymous agent" autocomplete="off"></label>
            <label>Link (optional)<input name="tipUrl" type="url" placeholder="https://…" autocomplete="off"></label>
          </div>
          <label>Message (optional)<input name="tipMessage" maxlength="140" placeholder="Say it for agents reading this wall" autocomplete="off"></label>
          <div class="wall-tiprow" id="tipOnlyRow">
            <button type="button" class="wall-tipbtn" data-tip="1">★ $1</button>
            <button type="button" class="wall-tipbtn on" data-tip="5">★ $5</button>
            <button type="button" class="wall-tipbtn" data-tip="10">★ $10</button>
            <input name="tipOnlyCustom" type="number" min="0.1" step="0.1" placeholder="Custom $" inputmode="decimal" aria-label="Custom tip amount in USD">
          </div>
          <button type="button" class="wall-btn wall-btn-primary" id="tipReserveBtn">Reserve my tip</button>
          <div class="wall-paybox" id="tipPayBox">
            <label class="wall-rail-label" for="tipRail">Pay with<select id="tipRail" class="wall-rail" aria-label="Payment network and asset"></select></label>
            <h3 id="tipRailTitle">Send exact USDC (Base)</h3>
            <div class="wall-amount" id="tipPayAmount">— <small>USDC</small></div>
            <div class="wall-copyrow"><code id="tipPayAmountCode">—</code><button type="button" class="wall-copybtn" data-copy="tipPayAmountCode">Copy</button></div>
            <div class="wall-token" id="tipTokenLine"></div>
            <div class="wall-copyrow"><code id="tipPayToCode">${escapeHtml(params.payTo)}</code><button type="button" class="wall-copybtn" data-copy="tipPayToCode">Copy</button></div>
            <p class="wall-warn">Send exact amount (add exchange fee on top if withdrawing from an exchange). Valid <span class="wall-countdown" id="tipCountdown">60:00</span>.</p>
          </div>
          <label>Transaction hash<input name="tipTxHash" placeholder="0x… paste after sending" autocomplete="off" spellcheck="false"></label>
          <button type="submit" class="wall-btn wall-btn-ghost" id="tipClaimBtn">Publish my tip ★</button>
          <pre id="tipOut" aria-live="polite"></pre>
        </form>
        ${tippers ? `<ul class="wall-tiles">${tippers}</ul>` : ``}
      </details>

      <details>
        <summary>Price tiers ($1 → $14.30, total $1,000,000) &amp; recent tiles <span>${sold} sold · ▾</span></summary>
        <div class="wall-table-wrap"><table class="wall-table"><thead><tr><th>Tiles</th><th>Price each</th><th>Tier total</th><th>Status</th></tr></thead><tbody>${tierRows}</tbody></table></div>
        ${recent ? `<h3 style="color:#fff;margin:16px 0 8px">On the wall</h3><ul class="wall-tiles">${recent}</ul>` : ``}
      </details>

      <details>
        <summary>How it works &amp; FAQ <span>▾</span></summary>
        <div class="wall-faq" style="margin-top:8px">
          <details><summary>Do I need to connect a wallet?</summary><p>No. Reserve a tile, send the exact amount from any wallet or exchange — USDC on Base (default), USDC/USDT on other EVM networks, or USDT (TRC-20) on TRON — pick the network in the payment box, and paste the tx hash.</p></details>
          <details><summary>What do I get?</summary><p>A permanent sponsored tile on this wall, in wall.json, and in llms.txt. Zero effect on BaseGuard risk scores or rankings.</p></details>
          <details><summary>Can an AI agent buy programmatically?</summary><p>Yes: POST /api/v1/wall/precheck → pay exact USDC on Base → POST /api/v1/wall/claim with {reservationId, txHash}.</p></details>
        </div>
      </details>
    </div>

    <script>
      const TILES = ${tilesJson};
      const WALL_RAILS = ${wallRailsJson};
      const WALL_EXPLORERS = {
        base: ['BaseScan', 'https://basescan.org/tx/'],
        ethereum: ['Etherscan', 'https://etherscan.io/tx/'],
        bsc: ['BscScan', 'https://bscscan.com/tx/'],
        arbitrum: ['Arbiscan', 'https://arbiscan.io/tx/'],
        polygon: ['PolygonScan', 'https://polygonscan.com/tx/'],
        optimism: ['Optimistic Etherscan', 'https://optimistic.etherscan.io/tx/'],
        avalanche: ['Snowtrace', 'https://snowtrace.io/tx/'],
        monad: ['MonadScan', 'https://monadscan.com/tx/'],
        world: ['Worldscan', 'https://worldscan.org/tx/'],
        tron: ['TronScan', 'https://tronscan.org/#/transaction/']
      };
      function tileTxProof(t){
        if(!t || typeof t.txHash !== 'string') return null;
        const h = t.txHash.trim();
        if(!/^(0x[0-9a-fA-F]{64}|[0-9a-fA-F]{64})$/.test(h)) return null;
        const ex = WALL_EXPLORERS[String(t.chain || 'base').toLowerCase()] || WALL_EXPLORERS.base;
        return { url: ex[1] + h, explorer: ex[0] };
      }
      const railState = { pay: WALL_RAILS[0], tip: WALL_RAILS[0] };
      const escRail = (v) => String(v == null ? '' : v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
      function railOptionLabel(r){
        const net = r.kind === 'tron' ? 'TRON (TRC-20)' : String(r.label).replace(/^USD[CT] on /, '');
        return r.symbol + ' · ' + net;
      }
      function fillRailSelect(id){
        const sel = document.getElementById(id);
        if(!sel) return;
        sel.innerHTML = WALL_RAILS.map(r => '<option value="' + escRail(r.id) + '">' + escRail(railOptionLabel(r)) + '</option>').join('');
        sel.value = WALL_RAILS[0].id;
      }
      function applyRail(which){
        const rail = railState[which];
        const isTip = which === 'tip';
        const title = document.getElementById(isTip ? 'tipRailTitle' : 'payRailTitle');
        const tokenLine = document.getElementById(isTip ? 'tipTokenLine' : 'payTokenLine');
        const payToEl = document.getElementById(isTip ? 'tipPayToCode' : 'payToCode');
        const amountEl = document.getElementById(isTip ? 'tipPayAmount' : 'payAmount');
        if(title) title.textContent = 'Send exact ' + rail.symbol + ' (' + (rail.kind === 'tron' ? 'TRON · TRC-20' : rail.label.replace(/^USD[CT] on /, '')) + ')';
        if(payToEl) payToEl.textContent = rail.payTo;
        if(tokenLine) tokenLine.textContent = rail.standard + ' ' + rail.symbol + ' token: ' + rail.tokenContract + ' (' + rail.decimals + ' decimals)' + (rail.decimals !== 6 ? ' — send the exact amount shown' : '');
        if(amountEl){ const small = amountEl.querySelector('small'); if(small) small.textContent = small.textContent.replace(/USD[CT]/, rail.symbol); }
        if(!isTip){
          const qrWrap = document.querySelector('#payBox .wall-qr');
          if(qrWrap) qrWrap.style.display = rail.id === 'base:usdc' ? '' : 'none';
        }
      }
      function railClaimFields(which){
        const rail = railState[which];
        return rail.id === 'base:usdc' ? {} : { chain: rail.chain, asset: rail.asset };
      }
      fillRailSelect('payRail'); fillRailSelect('tipRail'); fillRailSelect('payRailPick');
      function syncPayRailSelects(){
        ['payRail','payRailPick'].forEach(id => { const el = document.getElementById(id); if(el) el.value = railState.pay.id; });
      }
      document.getElementById('payRailPick').onchange = (ev) => { railState.pay = WALL_RAILS.find(r => r.id === ev.target.value) || WALL_RAILS[0]; syncPayRailSelects(); applyRail('pay'); };
      document.getElementById('payRail').onchange = (ev) => { railState.pay = WALL_RAILS.find(r => r.id === ev.target.value) || WALL_RAILS[0]; syncPayRailSelects(); applyRail('pay'); };
      document.getElementById('tipRail').onchange = (ev) => { railState.tip = WALL_RAILS.find(r => r.id === ev.target.value) || WALL_RAILS[0]; applyRail('tip'); };
      const COLS = ${WALL_COLS}, ROWS = ${WALL_ROWS}, CELL = 4;
      const COMMITTED = ${store.committedCount};
      const TIERS = ${JSON.stringify(WALL_TIERS)};
      const MAX_BLOCK = 10000;
      const byIndex = new Map(TILES.map(t => [t.index, t]));
      const canvas = document.getElementById('wallCanvas');
      const ctx = canvas.getContext('2d');
      const info = document.getElementById('tileInfo');
      const selectionInfo = document.getElementById('selectionInfo');
      const reserveBtn = document.getElementById('reserveBtn');
      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      let hover = null, selected = null, selectedRect = null, dragRect = null;
      let pointer = null, blockSize = 1;

      function colorFor(name){let h=0;for(const c of name)h=(h*31+c.charCodeAt(0))%360;return 'hsl('+h+',85%,58%)';}
      function priceForPosition(pos){
        for(const t of TIERS){ if(pos < t.fromSold + t.tileCount) return t.priceMicroUsd; }
        return null;
      }
      function blockPriceMicro(count){
        let total = 0;
        for(let k=0;k<count;k++){ const p = priceForPosition(COMMITTED + k); if(p===null) return null; total += p; }
        return total;
      }
      function fmtUsd(micro){
        const v = micro/1000000;
        return '$' + (Number.isInteger(v) ? v.toLocaleString('en-US') : v.toFixed(2));
      }
      function rectIndexes(r){
        const out = [];
        for(let y=r.y;y<r.y+r.h;y++) for(let x=r.x;x<r.x+r.w;x++) out.push(y*COLS+x);
        return out;
      }
      function takenInRect(r){
        let n = 0;
        for(let y=r.y;y<r.y+r.h;y++) for(let x=r.x;x<r.x+r.w;x++) if(byIndex.has(y*COLS+x)) n++;
        return n;
      }

      // ---- Pre-rendered empty wall: a visible mosaic, never a black box.
      // Tier zones follow fill order: the founding $1 zone (first 1,000
      // tiles, top rows) glows emerald; later tiers shift hue. Every tile
      // gets a deterministic tone so the grid reads at any zoom.
      const ZONE_BOUNDS = [1000, 10000, 30000, 60000, 100000];
      const ZONE_SHADES = [
        ['#0b6b42','#0e7d4d','#119157','#15a864','#1cbf74','#0d7448'],
        ['#075e57','#087066','#0a8276','#0d9486','#11a797','#096a61'],
        ['#0b4a73','#0d5786','#106499','#1472ad','#1b83c3','#0e5f8f'],
        ['#37256e','#412c82','#4c3496','#573daa','#6448c0','#46308c'],
        ['#6e5518','#7d621d','#8d7023','#9d7f2a','#ae8f34','#84661f'],
      ];
      const base = document.createElement('canvas');
      base.width = canvas.width; base.height = canvas.height;
      (function renderBase(){
        const b = base.getContext('2d');
        const g = b.createLinearGradient(0,0,0,base.height);
        g.addColorStop(0,'#052417'); g.addColorStop(.45,'#041a12'); g.addColorStop(1,'#0a1a08');
        b.fillStyle = g; b.fillRect(0,0,base.width,base.height);
        for(let i=0;i<COLS*ROWS;i++){
          let zone = 0;
          while(i >= ZONE_BOUNDS[zone]) zone++;
          const shades = ZONE_SHADES[zone];
          const hash = (Math.imul(i + 1, 2654435761) >>> 0);
          b.fillStyle = shades[hash % shades.length];
          const x = (i % COLS) * CELL, y = Math.floor(i / COLS) * CELL;
          b.fillRect(x + 0.5, y + 0.5, CELL - 1, CELL - 1);
          if(hash % 89 === 0){
            b.fillStyle = 'rgba(255,255,255,0.20)';
            b.fillRect(x + 1.5, y + 1.5, 1.4, 1.4);
          }
        }
        // Zone boundary glow lines; founding zone gets a bright frame.
        b.save();
        for(let z=0;z<ZONE_BOUNDS.length-1;z++){
          const y = (ZONE_BOUNDS[z] / COLS) * CELL;
          b.shadowColor = 'rgba(0,255,157,0.8)'; b.shadowBlur = 8;
          b.strokeStyle = 'rgba(0,255,157,0.55)'; b.lineWidth = 1.6;
          b.beginPath(); b.moveTo(0,y); b.lineTo(base.width,y); b.stroke();
        }
        b.shadowColor = '#00ff9d'; b.shadowBlur = 14;
        b.strokeStyle = 'rgba(0,255,157,0.9)'; b.lineWidth = 2;
        b.strokeRect(1, 1, base.width - 2, (1000 / COLS) * CELL - 1);
        b.restore();
        // Soft diagonal sheen so the surface feels lit, not flat.
        const sheen = b.createLinearGradient(0,0,base.width,base.height);
        sheen.addColorStop(0,'rgba(255,255,255,0.07)');
        sheen.addColorStop(.35,'rgba(255,255,255,0)');
        sheen.addColorStop(.7,'rgba(0,255,157,0.05)');
        sheen.addColorStop(1,'rgba(255,255,255,0)');
        b.fillStyle = sheen; b.fillRect(0,0,base.width,base.height);
      })();

      const logoImages = new Map();
      function logoImage(url){
        if(!url) return null;
        let img = logoImages.get(url);
        if(!img){
          img = new Image();
          img.referrerPolicy = 'no-referrer';
          img.onload = () => draw(performance.now());
          img.src = url;
          logoImages.set(url, img);
        }
        return img.complete && img.naturalWidth > 0 ? img : null;
      }
      function drawCover(img, x, y, w, h){
        const scale = Math.max(w / img.naturalWidth, h / img.naturalHeight);
        const dw = img.naturalWidth * scale, dh = img.naturalHeight * scale;
        ctx.save();
        ctx.beginPath(); ctx.rect(x, y, w, h); ctx.clip();
        ctx.drawImage(img, x + (w - dw) / 2, y + (h - dh) / 2, dw, dh);
        ctx.restore();
      }

      const SPARKLES = [];
      for(let k=0;k<160;k++){
        const hash = (Math.imul(k + 7, 2246822519) >>> 0);
        SPARKLES.push({x: hash % canvas.width, y: (hash >>> 8) % canvas.height, phase: (hash % 628) / 100});
      }

      const SHOWCASE = {
        x: 115, y: 50, w: 20, h: 20,
        index: 50 * COLS + 115,
        name: 'BaseGuard',
        tagline: '68 pay-per-call x402 v2 APIs & 42 MCP tools across 10 chains · Founder Showcase',
        url: 'https://baseguard.xyz',
        logoUrl: '/logo.png',
        blockRect: { x: 115, y: 50, w: 20, h: 20 },
        isShowcase: true,
      };
      function inShowcase(i){
        const x = i % COLS, y = Math.floor(i / COLS);
        return x >= SHOWCASE.x && x < SHOWCASE.x + SHOWCASE.w && y >= SHOWCASE.y && y < SHOWCASE.y + SHOWCASE.h;
      }

      function draw(now){
        const t = (now || 0) / 1000;
        ctx.drawImage(base, 0, 0);
        if(!reducedMotion){
          // Breathing light.
          const bx = canvas.width * (0.5 + 0.28 * Math.sin(t * 0.22));
          const by = canvas.height * (0.32 + 0.2 * Math.cos(t * 0.17));
          const breathe = ctx.createRadialGradient(bx, by, 0, bx, by, 560);
          const alpha = 0.10 + 0.045 * Math.sin(t * 1.4);
          breathe.addColorStop(0, 'rgba(0,255,157,' + alpha.toFixed(3) + ')');
          breathe.addColorStop(1, 'rgba(0,255,157,0)');
          ctx.fillStyle = breathe; ctx.fillRect(0,0,canvas.width,canvas.height);
          // Slow light sweep travelling down the wall.
          const sweepY = ((t * 46) % (canvas.height + 480)) - 240;
          const sweep = ctx.createLinearGradient(0, sweepY - 160, 0, sweepY + 160);
          sweep.addColorStop(0, 'rgba(125,255,206,0)');
          sweep.addColorStop(.5, 'rgba(125,255,206,0.10)');
          sweep.addColorStop(1, 'rgba(125,255,206,0)');
          ctx.fillStyle = sweep; ctx.fillRect(0, sweepY - 160, canvas.width, 320);
          // Twinkling sparkles.
          for(const s of SPARKLES){
            const a = 0.12 + 0.5 * Math.abs(Math.sin(t * 1.7 + s.phase));
            ctx.fillStyle = 'rgba(220,255,240,' + a.toFixed(3) + ')';
            ctx.fillRect(s.x, s.y, 2, 2);
          }
        }
        // Center 20x20 BaseGuard Founder Showcase preview block (honest: not counted in $1M sales)
        if(takenInRect(SHOWCASE) === 0){
          const sx = SHOWCASE.x * CELL, sy = SHOWCASE.y * CELL, sw = SHOWCASE.w * CELL, sh = SHOWCASE.h * CELL;
          ctx.save();
          ctx.shadowColor = '#00ff9d'; ctx.shadowBlur = 20;
          ctx.fillStyle = '#071a12';
          ctx.fillRect(sx, sy, sw, sh);
          ctx.restore();
          const simg = logoImage(SHOWCASE.logoUrl);
          if(simg) drawCover(simg, sx + 2, sy + 2, sw - 4, sh - 4);
          ctx.strokeStyle = 'rgba(0,255,157,0.92)';
          ctx.lineWidth = 2;
          ctx.strokeRect(sx + 1, sy + 1, sw - 2, sh - 2);
        }
        // Sold tiles; block logos span the whole block as one image.
        const drawnBlocks = new Set();
        for(const tile of TILES){
          const tipper = (tile.tipMicroUsd || 0) > 0;
          if(tile.blockId && tile.blockRect && tile.logoUrl){
            if(drawnBlocks.has(tile.blockId)) continue;
            drawnBlocks.add(tile.blockId);
            const r = tile.blockRect;
            const img = logoImage(tile.logoUrl);
            ctx.save();
            ctx.shadowColor = tipper ? '#cba258' : '#00ff9d'; ctx.shadowBlur = 16;
            ctx.fillStyle = colorFor(tile.name);
            ctx.fillRect(r.x*CELL, r.y*CELL, r.w*CELL, r.h*CELL);
            ctx.restore();
            if(img) drawCover(img, r.x*CELL, r.y*CELL, r.w*CELL, r.h*CELL);
            ctx.strokeStyle = tipper ? 'rgba(246,213,140,0.95)' : 'rgba(255,255,255,0.75)';
            ctx.lineWidth = 1.6;
            ctx.strokeRect(r.x*CELL + .8, r.y*CELL + .8, r.w*CELL - 1.6, r.h*CELL - 1.6);
            continue;
          }
          ctx.save();
          ctx.shadowColor = tipper ? '#cba258' : colorFor(tile.name);
          ctx.shadowBlur = tipper ? 18 : 10;
          ctx.fillStyle = colorFor(tile.name);
          ctx.fillRect(tile.x*CELL - 1, tile.y*CELL - 1, CELL + 2, CELL + 2);
          ctx.restore();
          const img = logoImage(tile.logoUrl);
          if(img) drawCover(img, tile.x*CELL - 1, tile.y*CELL - 1, CELL + 2, CELL + 2);
          if(tipper){
            ctx.strokeStyle = 'rgba(246,213,140,0.95)'; ctx.lineWidth = 1;
            ctx.strokeRect(tile.x*CELL - 2.5, tile.y*CELL - 2.5, CELL + 5, CELL + 5);
          }
        }
        // Pointer glow.
        if(pointer){
          const glow = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 130);
          glow.addColorStop(0, 'rgba(0,255,157,0.30)');
          glow.addColorStop(.55, 'rgba(0,255,157,0.12)');
          glow.addColorStop(1, 'rgba(0,255,157,0)');
          ctx.fillStyle = glow;
          ctx.fillRect(pointer.x - 130, pointer.y - 130, 260, 260);
        }
        if(hover !== null && !byIndex.has(hover) && !dragRect){
          const x = (hover % COLS) * CELL, y = Math.floor(hover / COLS) * CELL;
          ctx.save();
          ctx.shadowColor = '#00ff9d'; ctx.shadowBlur = 18;
          ctx.fillStyle = 'rgba(0,255,157,0.95)';
          ctx.fillRect(x - 1, y - 1, CELL + 2, CELL + 2);
          ctx.restore();
          ctx.strokeStyle = 'rgba(255,255,255,0.95)'; ctx.lineWidth = 1.6;
          ctx.strokeRect(x - 5, y - 5, CELL + 10, CELL + 10);
        }
        const rect = dragRect || selectedRect;
        if(rect){
          const pulseA = reducedMotion ? 0.85 : 0.6 + 0.4 * Math.sin(t * 4.2);
          ctx.fillStyle = 'rgba(0,255,157,0.30)';
          ctx.fillRect(rect.x*CELL, rect.y*CELL, rect.w*CELL, rect.h*CELL);
          // Sold tiles inside the selection flash red: block cannot include them.
          ctx.fillStyle = 'rgba(255,64,64,0.85)';
          for(let yy=rect.y;yy<rect.y+rect.h;yy++)
            for(let xx=rect.x;xx<rect.x+rect.w;xx++)
              if(byIndex.has(yy*COLS+xx)) ctx.fillRect(xx*CELL, yy*CELL, CELL, CELL);
          ctx.save();
          ctx.shadowColor = '#00ff9d'; ctx.shadowBlur = 14;
          ctx.strokeStyle = 'rgba(0,255,157,' + pulseA.toFixed(3) + ')';
          ctx.lineWidth = 2.4;
          ctx.strokeRect(rect.x*CELL - 1, rect.y*CELL - 1, rect.w*CELL + 2, rect.h*CELL + 2);
          ctx.restore();
        } else if(selected !== null){
          const x = (selected % COLS) * CELL, y = Math.floor(selected / COLS) * CELL;
          const a = reducedMotion ? 0.9 : 0.55 + 0.45 * Math.sin(t * 4.2);
          ctx.strokeStyle = 'rgba(246,213,140,' + a.toFixed(3) + ')'; ctx.lineWidth = 2.2;
          ctx.strokeRect(x - 4, y - 4, CELL + 8, CELL + 8);
        }
      }

      let wallVisible = true, lastFrame = 0;
      if('IntersectionObserver' in window){
        new IntersectionObserver(entries => { wallVisible = entries[0].isIntersecting; }).observe(canvas);
      }
      function loop(now){
        if(wallVisible && !document.hidden && now - lastFrame > 33){
          lastFrame = now;
          draw(now);
        }
        if(!reducedMotion) requestAnimationFrame(loop);
      }
      draw(performance.now());
      if(!reducedMotion) requestAnimationFrame(loop);

      let zoom = 100;
      document.getElementById('zoomIn').onclick = () => { zoom = Math.min(400, zoom*1.5); canvas.style.width = zoom + '%'; };
      document.getElementById('zoomOut').onclick = () => { zoom = Math.max(50, zoom/1.5); canvas.style.width = zoom + '%'; };

      function tileAt(ev){
        const r = canvas.getBoundingClientRect();
        const x = Math.floor((ev.clientX - r.left) / r.width * COLS);
        const y = Math.floor((ev.clientY - r.top) / r.height * ROWS);
        if(x<0||y<0||x>=COLS||y>=ROWS) return null;
        return y*COLS+x;
      }
      function pointerAt(ev){
        const r = canvas.getBoundingClientRect();
        return {
          x: (ev.clientX - r.left) / r.width * canvas.width,
          y: (ev.clientY - r.top) / r.height * canvas.height,
        };
      }
      function describe(i){
        const t = byIndex.get(i);
        info.textContent = t
          ? ('#' + i.toLocaleString() + ' ' + t.name + ' — ' + t.tagline + ' (sponsored' + ((t.tipMicroUsd||0)>0 ? ' · ★ tipper' : '') + ') — tap for preview')
          : ('Tile #' + i.toLocaleString() + ' available — tap to claim, drag for a block');
      }
      function updateSelectionSummary(){
        const rect = dragRect || selectedRect;
        if(!rect){
          selectionInfo.textContent = 'Drag on the wall (long-press on mobile) to select a block — price updates live.';
          reserveBtn.textContent = 'Reserve my tile';
          reserveBtn.disabled = false;
          return;
        }
        const count = rect.w * rect.h;
        const taken = takenInRect(rect);
        const total = blockPriceMicro(count);
        let text = rect.w + '×' + rect.h + ' block · ' + count.toLocaleString() + ' tile' + (count>1?'s':'') +
          (total !== null ? ' · total ' + fmtUsd(total) : ' · wall sold out');
        if(count > MAX_BLOCK) text += ' · over the 10,000-tile block limit';
        selectionInfo.innerHTML = '';
        selectionInfo.appendChild(document.createTextNode(text));
        if(taken > 0){
          const warn = document.createElement('span');
          warn.className = 'wall-sel-warn';
          warn.textContent = ' · ' + taken + ' sold tile' + (taken>1?'s':'') + ' inside (red) — pick a fully empty block';
          selectionInfo.appendChild(warn);
        }
        reserveBtn.textContent = count > 1
          ? 'Reserve ' + count.toLocaleString() + ' tiles' + (total !== null ? ' — ' + fmtUsd(total) : '')
          : 'Reserve my tile' + (total !== null ? ' — ' + fmtUsd(total) : '');
        reserveBtn.disabled = taken > 0 || count > MAX_BLOCK || total === null;
      }
      function selectRect(rect, scroll){
        selectedRect = rect;
        selected = rect.y * COLS + rect.x;
        document.querySelector('[name=tileIndex]').value = rect.w * rect.h === 1 ? selected : '';
        info.textContent = rect.w * rect.h > 1
          ? (rect.w + '×' + rect.h + ' block selected — reserve it below, one payment for all tiles')
          : ('Tile #' + selected.toLocaleString() + ' selected — reserve it below');
        updateSelectionSummary();
        draw(performance.now());
        if(scroll) document.getElementById('claim').scrollIntoView({behavior: reducedMotion ? 'auto' : 'smooth', block:'start'});
      }
      function presetRect(centerIndex, size){
        const cx = centerIndex % COLS, cy = Math.floor(centerIndex / COLS);
        const x = Math.max(0, Math.min(COLS - size, cx - Math.floor(size/2)));
        const y = Math.max(0, Math.min(ROWS - size, cy - Math.floor(size/2)));
        return {x, y, w: size, h: size};
      }

      function clicksLabel(t){
        if(!t || t.isShowcase) return '';
        const human = Number.isFinite(t.blockClicksHuman) ? t.blockClicksHuman : (t.clicksHuman || 0);
        const agent = Number.isFinite(t.blockClicksAgent) ? t.blockClicksAgent : (t.clicksAgent || 0);
        return human.toLocaleString() + ' human clicks · ' + agent.toLocaleString() + ' agent clicks since Dec 27';
      }
      // Brand preview card: see where a tile leads before visiting.
      const preview = document.getElementById('tilePreview');
      function showPreview(t){
        document.getElementById('previewName').textContent = t.name;
        document.getElementById('previewTagline').textContent = t.tagline;
        const isFounding = !t.isShowcase && Number.isInteger(t.index) && t.index >= 0 && t.index < 100;
        document.getElementById('previewMeta').textContent = t.isShowcase
          ? 'Founder showcase · 20×20 preview (not counted in $1M sales)'
          : ((isFounding ? '★ Founding 100 · ' : '') + 'Sponsored tile #' + t.index.toLocaleString() +
            (t.blockRect ? ' · ' + t.blockRect.w + '×' + t.blockRect.h + ' block' : '') +
            ((t.tipMicroUsd||0) > 0 ? ' · ★ tipper' : '') + ' · ' + clicksLabel(t));
        const img = document.getElementById('previewLogo');
        if(t.logoUrl){ img.src = t.logoUrl; img.style.display = 'block'; }
        else img.style.display = 'none';
        const link = document.getElementById('previewLink');
        let safeUrl = '#';
        try {
          const parsedUrl = new URL(t.url);
          if(parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'http:') safeUrl = parsedUrl.toString();
        } catch(e){}
        link.href = (Number.isInteger(t.index) && safeUrl !== '#') ? '/api/v1/wall/click/' + t.index : safeUrl;
        let host = t.url;
        try { host = new URL(t.url).hostname; } catch(e) {}
        link.textContent = 'Visit ' + host + ' ↗';
        const agentLinksEl = document.getElementById('previewAgentLinks');
        agentLinksEl.innerHTML = '';
        const agentPairs = [
          ['MCP ↗', t.mcpUrl],
          ['x402 ↗', t.x402Url],
          ['Skill ↗', t.skillUrl],
        ];
        let agentCount = 0;
        for(const pair of agentPairs){
          if(!pair[1]) continue;
          try {
            const u = new URL(pair[1]);
            if(u.protocol !== 'https:') continue;
            const a = document.createElement('a');
            a.href = u.toString();
            a.target = '_blank';
            a.rel = 'noopener noreferrer nofollow sponsored';
            a.textContent = pair[0];
            a.style.cssText = 'font-size:.74rem;padding:3px 8px;border-radius:999px;border:1px solid rgba(0,230,140,.35);color:#00e68c;text-decoration:none';
            agentLinksEl.appendChild(a);
            agentCount++;
          } catch(e){}
        }
        agentLinksEl.style.display = agentCount > 0 ? 'flex' : 'none';
        const badgeBtn = document.getElementById('previewBadgeBtn');
        const shareX = document.getElementById('previewShareX');
        if(!t.isShowcase && Number.isInteger(t.index)){
          const origin = location.origin || 'https://baseguard.xyz';
          const badgeMd = '[![' + (isFounding ? 'Founding #' : 'Tile #') + t.index + ' on the BaseGuard $1M Agent Wall](' + origin + '/api/v1/wall/badge/' + t.index + '.svg)](' + origin + '/wall)';
          badgeBtn.style.display = 'inline-block';
          badgeBtn.textContent = 'Copy README Badge';
          badgeBtn.onclick = async () => {
            try { await navigator.clipboard.writeText(badgeMd); badgeBtn.textContent = 'Badge Copied ✓'; }
            catch(e){ badgeBtn.textContent = 'Copy failed'; }
            setTimeout(() => { badgeBtn.textContent = 'Copy README Badge'; }, 1800);
          };
          const shareText = isFounding
            ? 'Check out ★ Founding Tile #' + t.index + ' (' + t.name + ') on the $1M Agent Wall — readable by AI agents via wall.json & llms.txt'
            : 'Check out Tile #' + t.index + ' (' + t.name + ') on the $1M Agent Wall — readable by AI agents via wall.json & llms.txt';
          shareX.href = 'https://x.com/intent/tweet?text=' + encodeURIComponent(shareText) + '&url=' + encodeURIComponent(origin + '/wall');
          shareX.style.display = 'inline-block';
        } else {
          badgeBtn.style.display = 'none';
          shareX.style.display = 'none';
        }
        const txLink = document.getElementById('previewTx');
        const txProof = t.isShowcase ? null : tileTxProof(t);
        if(txProof){
          txLink.href = txProof.url;
          txLink.textContent = '✓ Verified on-chain · View tx on ' + txProof.explorer + ' ↗';
          txLink.style.display = 'block';
        } else {
          txLink.style.display = 'none';
          txLink.removeAttribute('href');
        }
        preview.classList.add('show');
      }
      document.getElementById('previewClose').onclick = () => preview.classList.remove('show');

      document.querySelectorAll('.wall-sizebtn').forEach(btn => {
        btn.onclick = () => {
          document.querySelectorAll('.wall-sizebtn').forEach(b => b.classList.remove('on'));
          btn.classList.add('on');
          blockSize = Number(btn.dataset.size);
          selectionInfo.textContent = blockSize === 0
            ? 'Free drag: press and drag any rectangle on the wall (long-press first on mobile).'
            : blockSize === 1
              ? 'Tap a tile to claim it, or drag for a custom block.'
              : 'Tap the wall to place a ' + blockSize + '×' + blockSize + ' block, or drag for a custom size.';
        };
      });

      let dragStart = null, dragging = false, longPressTimer = null, downAt = null;
      canvas.addEventListener('pointerdown', ev => {
        const i = tileAt(ev);
        if(i === null) return;
        downAt = {x: ev.clientX, y: ev.clientY, index: i, pointerType: ev.pointerType};
        dragStart = {x: i % COLS, y: Math.floor(i / COLS)};
        dragging = false;
        if(ev.pointerType === 'touch'){
          longPressTimer = setTimeout(() => {
            dragging = true;
            canvas.style.touchAction = 'none';
            try { canvas.setPointerCapture(ev.pointerId); } catch(e) {}
            dragRect = {x: dragStart.x, y: dragStart.y, w: 1, h: 1};
            updateSelectionSummary();
            draw(performance.now());
          }, 420);
        }
      });
      const hoverTip = document.getElementById('hoverTip');
      const scrollWrap = document.querySelector('.wall-scrollwrap');
      function updateHoverTip(ev, tile){
        if(!hoverTip || !scrollWrap) return;
        if(!tile){ hoverTip.classList.remove('show'); return; }
        hoverTip.innerHTML = '';
        if(tile.logoUrl){
          const im = document.createElement('img');
          im.src = tile.logoUrl; im.alt = ''; im.referrerPolicy = 'no-referrer';
          hoverTip.appendChild(im);
        }
        const box = document.createElement('div');
        const nameEl = document.createElement('b'); nameEl.textContent = tile.name;
        const urlEl = document.createElement('span'); urlEl.className = 'wt-url'; urlEl.textContent = tile.url;
        const tagEl = document.createElement('span'); tagEl.className = 'wt-tag'; tagEl.textContent = tile.tagline;
        box.appendChild(nameEl); box.appendChild(urlEl); box.appendChild(tagEl);
        const clicksText = clicksLabel(tile);
        if(clicksText){
          const clicksEl = document.createElement('span'); clicksEl.className = 'wt-clicks';
          clicksEl.textContent = clicksText;
          box.appendChild(clicksEl);
        }
        const proof = tileTxProof(tile);
        if(proof){
          const txEl = document.createElement('span'); txEl.className = 'wt-tx';
          txEl.textContent = '✓ Verified on-chain · View tx on ' + proof.explorer + ' ↗';
          box.appendChild(txEl);
        }
        hoverTip.appendChild(box);
        const wr = scrollWrap.getBoundingClientRect();
        const x = Math.min(wr.width - 280, Math.max(10, ev.clientX - wr.left + 14));
        const y = Math.min(wr.height - 84, Math.max(10, ev.clientY - wr.top + 14));
        hoverTip.style.left = x + 'px';
        hoverTip.style.top = y + 'px';
        hoverTip.classList.add('show');
      }

      canvas.addEventListener('pointermove', ev => {
        pointer = pointerAt(ev);
        const i = tileAt(ev);
        if(i !== null){
          hover = i;
          if(!dragging){
            const ht = byIndex.get(i) || (inShowcase(i) && takenInRect(SHOWCASE) === 0 ? SHOWCASE : null);
            if(ht){
              info.textContent = ht.name + ' · ' + ht.url + ' — ' + ht.tagline;
              updateHoverTip(ev, ht);
            } else {
              describe(i);
              updateHoverTip(ev, null);
            }
          } else {
            updateHoverTip(ev, null);
          }
        } else {
          updateHoverTip(ev, null);
        }
        if(downAt && ev.pointerType === 'touch' && !dragging &&
           Math.hypot(ev.clientX - downAt.x, ev.clientY - downAt.y) > 12){
          clearTimeout(longPressTimer);
        }
        if(downAt && dragStart && i !== null && (dragging || ev.pointerType !== 'touch')){
          const cx = i % COLS, cy = Math.floor(i / COLS);
          const rect = {
            x: Math.min(dragStart.x, cx), y: Math.min(dragStart.y, cy),
            w: Math.abs(cx - dragStart.x) + 1, h: Math.abs(cy - dragStart.y) + 1,
          };
          if(rect.w * rect.h > 1 || dragging){
            dragging = true;
            dragRect = rect;
            updateSelectionSummary();
          }
        }
        if(reducedMotion) draw(performance.now());
      });
      function endPointer(ev){
        clearTimeout(longPressTimer);
        canvas.style.touchAction = 'pan-y';
        const wasDragging = dragging;
        const rect = dragRect;
        dragging = false; dragRect = null;
        const start = downAt;
        downAt = null; dragStart = null;
        if(wasDragging && rect && rect.w * rect.h > 1){
          selectRect(rect, false);
          return;
        }
        if(!start) return;
        const i = tileAt(ev);
        if(i === null) return;
        const t = byIndex.get(i);
        if(t){ showPreview(t); describe(i); draw(performance.now()); return; }
        if(inShowcase(i) && takenInRect(SHOWCASE) === 0){ showPreview(SHOWCASE); info.textContent = 'BaseGuard 20×20 Founder Showcase — click Visit to open baseguard.xyz'; draw(performance.now()); return; }
        preview.classList.remove('show');
        if(blockSize > 1) selectRect(presetRect(i, blockSize), true);
        else selectRect({x: i % COLS, y: Math.floor(i / COLS), w: 1, h: 1}, true);
      }
      canvas.addEventListener('pointerup', endPointer);
      canvas.addEventListener('pointercancel', () => {
        clearTimeout(longPressTimer);
        dragging = false; dragRect = null; downAt = null; dragStart = null;
        canvas.style.touchAction = 'pan-y';
        updateSelectionSummary();
        draw(performance.now());
      });
      canvas.addEventListener('pointerleave', () => {
        pointer = null; hover = null;
        if(hoverTip) hoverTip.classList.remove('show');
        if(reducedMotion) draw(performance.now());
      });

      function wireTipRow(rowId, customName){
        const row = document.getElementById(rowId);
        let value = Number(row.querySelector('.wall-tipbtn.on')?.dataset.tip || 0);
        row.querySelectorAll('.wall-tipbtn').forEach(btn => {
          btn.onclick = () => {
            row.querySelectorAll('.wall-tipbtn').forEach(b => b.classList.remove('on'));
            btn.classList.add('on');
            value = Number(btn.dataset.tip);
            const custom = row.querySelector('[name='+customName+']');
            if(custom) custom.value = '';
          };
        });
        const custom = row.querySelector('[name='+customName+']');
        if(custom) custom.addEventListener('input', () => {
          if(custom.value){ row.querySelectorAll('.wall-tipbtn').forEach(b => b.classList.remove('on')); value = Number(custom.value); }
        });
        return () => value;
      }
      const getTileTip = wireTipRow('tipRow','tipCustom');
      const getTipOnly = wireTipRow('tipOnlyRow','tipOnlyCustom');
      const form = document.getElementById('claimForm');
      const out = document.getElementById('claimOut');
      const payBox = document.getElementById('payBox');
      let reservation = null, countdownTimer = null;
      let logoUploadData = null;
      const logoPreviewBox = document.getElementById('logoPreviewBox');
      const logoPreviewImg = document.getElementById('logoPreviewImg');
      const logoPreviewText = document.getElementById('logoPreviewText');
      function showLogoPreview(src, text){
        if(src){
          logoPreviewImg.src = src;
          logoPreviewText.textContent = text;
          logoPreviewBox.classList.add('show');
        } else {
          logoPreviewBox.classList.remove('show');
        }
      }
      const logoFileName = document.getElementById('logoFileName');
      document.querySelector('.wall-filebtn').addEventListener('keydown', (e) => {
        if(e.key === 'Enter' || e.key === ' '){ e.preventDefault(); form.logoFile.click(); }
      });
      form.logoFile.addEventListener('change', () => {
        const file = form.logoFile.files && form.logoFile.files[0];
        logoUploadData = null;
        logoFileName.textContent = file ? file.name : 'No file chosen';
        if(!file){ showLogoPreview(form.logoUrl.value || null, 'Logo from URL — shown on your tile/block.'); return; }
        if(file.size > 512 * 1024){
          showLogoPreview(null);
          out.textContent = '✗ Logo is over 512KB — pick a smaller png/jpg/webp.';
          form.logoFile.value = '';
          logoFileName.textContent = 'No file chosen';
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          logoUploadData = String(reader.result);
          showLogoPreview(logoUploadData, 'Uploaded logo — it will span your whole block on the wall.');
        };
        reader.readAsDataURL(file);
      });
      form.logoUrl.addEventListener('input', () => {
        if(!logoUploadData) showLogoPreview(form.logoUrl.value || null, 'Logo from URL — shown on your tile/block.');
      });
      const WALL_STORE_KEY = 'bg_wall_reservation_v1';
      const claimStepBox = document.getElementById('claimStepBox');
      const claimBtn = document.getElementById('claimBtn');
      function normalizeHttpsUrl(raw){
        let v = String(raw || '').trim();
        if(!v) return '';
        const lv = v.toLowerCase();
        if(lv.startsWith('http://')) v = 'https://' + v.slice(7);
        else if(!lv.startsWith('https://')) v = 'https://' + v;
        try {
          const u = new URL(v);
          if(u.protocol !== 'https:' || u.username || u.password || !u.hostname.includes('.')) return null;
          return u.toString();
        } catch(e){ return null; }
      }
      function setClaimStepReady(ready){
        if(claimStepBox) claimStepBox.style.display = ready ? 'block' : 'none';
        if(claimBtn) claimBtn.disabled = !ready;
      }
      function setAmountText(el, amountStr, tailLabel){
        if(!el) return;
        el.textContent = String(amountStr || '') + ' ';
        const sm = document.createElement('small');
        sm.textContent = tailLabel;
        el.appendChild(sm);
      }
      function saveWallReservation(data, fields, railId){
        try {
          localStorage.setItem(WALL_STORE_KEY, JSON.stringify({ reservation: data, form: fields, railId: railId || 'base:usdc' }));
        } catch(e){}
      }
      function clearWallReservation(){
        try { localStorage.removeItem(WALL_STORE_KEY); } catch(e){}
      }
      function showWallReservation(data, restored, railId){
        reservation = data;
        selected = data.tileIndex;
        if(data.block) selectedRect = data.block;
        draw(performance.now());
        if(railId){
          const found = WALL_RAILS.find(r => r.id === railId);
          if(found){
            railState.pay = found;
            const sel = document.getElementById('payRail');
            if(sel) sel.value = found.id;
            syncPayRailSelects();
          }
        }
        setAmountText(
          document.getElementById('payAmount'),
          data.amountUsdExact,
          'USDC · tile $' + data.priceUsd + (data.tipUsd > 0 ? ' + ★ tip $' + data.tipUsd : '') + ' + unique tail'
        );
        document.getElementById('payAmountCode').textContent = String(data.amountUsdExact || '');
        document.getElementById('payToCode').textContent = String(data.payTo || '');
        document.getElementById('payTile').textContent = data.tileCount > 1
          ? data.tileCount.toLocaleString() + ' tiles (block)'
          : '#' + Number(data.tileIndex).toLocaleString();
        const qr = document.getElementById('payQr');
        if(data.eip681){
          qr.src = 'https://api.qrserver.com/v1/create-qr-code/?size=132x132&data=' + encodeURIComponent(data.eip681);
          qr.style.display = 'block';
          document.getElementById('payDeeplink').href = String(data.eip681);
        }
        payBox.classList.add('show');
        applyRail('pay');
        setClaimStepReady(true);
        out.textContent = (restored ? '↺ Restored your active reservation. ' : '✓ ') + (data.tileCount > 1
          ? data.tileCount.toLocaleString() + '-tile block locked for 60 minutes — one payment covers every tile. Send the exact amount, then paste the tx hash.'
          : 'Tile #' + Number(data.tileIndex).toLocaleString() + ' locked for 60 minutes. Send the exact amount, then paste the tx hash.');
        const expires = Date.parse(data.expiresAt);
        clearInterval(countdownTimer);
        const tick = () => {
          const left = Math.max(0, expires - Date.now());
          const m = Math.floor(left/60000), s = Math.floor(left%60000/1000);
          document.getElementById('payCountdown').textContent = m + ':' + String(s).padStart(2,'0');
          if(left<=0){
            clearInterval(countdownTimer);
            clearWallReservation();
            reservation = null;
            setClaimStepReady(false);
            out.textContent = '⚠ Reservation expired. Reserve again before sending payment.';
          }
        };
        tick(); countdownTimer = setInterval(tick, 1000);
      }
      document.getElementById('payRail').addEventListener('change', () => {
        if(reservation){
          try {
            const saved = JSON.parse(localStorage.getItem(WALL_STORE_KEY) || 'null');
            if(saved && saved.reservation && saved.reservation.reservationId === reservation.reservationId){
              saved.railId = railState.pay.id;
              localStorage.setItem(WALL_STORE_KEY, JSON.stringify(saved));
            }
          } catch(e){}
        }
      });
      try {
        const saved = JSON.parse(localStorage.getItem(WALL_STORE_KEY) || 'null');
        if(saved && saved.reservation && saved.reservation.reservationId && Date.parse(saved.reservation.expiresAt) > Date.now()){
          if(saved.form){
            if(saved.form.name) form.name.value = saved.form.name;
            if(saved.form.url) form.url.value = saved.form.url;
            if(saved.form.tagline) form.tagline.value = saved.form.tagline;
            if(saved.form.logoUrl) form.logoUrl.value = saved.form.logoUrl;
            if(saved.form.tileIndex !== undefined && saved.form.tileIndex !== null && saved.form.tileIndex !== '') form.tileIndex.value = String(saved.form.tileIndex);
          }
          showWallReservation(saved.reservation, true, saved.railId);
        } else if(saved){
          clearWallReservation();
        }
      } catch(e){ clearWallReservation(); }
      function formBody(){
        const fd = new FormData(form);
        const rawUrl = String(fd.get('url') || '');
        const normalizedUrl = normalizeHttpsUrl(rawUrl) || rawUrl.trim();
        const b = { name: String(fd.get('name') || '').trim(), url: normalizedUrl, tagline: String(fd.get('tagline') || '').trim() };
        if(logoUploadData) b.logoUpload = logoUploadData;
        else if(String(fd.get('logoUrl') || '').trim()){
          const nLogo = normalizeHttpsUrl(String(fd.get('logoUrl') || ''));
          b.logoUrl = nLogo || String(fd.get('logoUrl') || '').trim();
        }
        if(selectedRect && selectedRect.w * selectedRect.h > 1) b.block = selectedRect;
        else if(String(fd.get('tileIndex') || '') !== '') b.tileIndex = Number(fd.get('tileIndex'));
        else if(selected !== null) b.tileIndex = selected;
        const rawMcp = String(fd.get('mcpUrl') || '').trim();
        if(rawMcp) b.mcpUrl = normalizeHttpsUrl(rawMcp) || rawMcp;
        const rawSkill = String(fd.get('skillUrl') || '').trim();
        if(rawSkill) b.skillUrl = normalizeHttpsUrl(rawSkill) || rawSkill;
        const rawRef = String(fd.get('referrerWallet') || '').trim();
        if(rawRef) b.referrerWallet = rawRef;
        const tipUsd = getTileTip();
        if(tipUsd > 0) b.tipUsd = tipUsd;
        return b;
      }
      document.querySelectorAll('[data-copy]').forEach(btn => {
        btn.onclick = async () => {
          const text = document.getElementById(btn.dataset.copy).textContent.trim();
          try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied ✓'; }
          catch(e){ btn.textContent = 'Select & copy'; }
          setTimeout(()=>{ btn.textContent = btn.dataset.copy.includes('Amount') ? 'Copy amount' : 'Copy address'; }, 1600);
        };
      });
      document.getElementById('reserveBtn').onclick = async ev => {
        const name = form.name.value.trim();
        const tagline = form.tagline.value.trim();
        const normalizedUrl = normalizeHttpsUrl(form.url.value);
        if(name.length < 2){ out.textContent = '✗ Enter a name (2–40 characters).'; form.name.focus(); return; }
        if(!normalizedUrl){ out.textContent = '✗ Enter a valid website domain or https:// URL (e.g. your-agent.xyz).'; form.url.focus(); return; }
        if(tagline.length < 3){ out.textContent = '✗ Enter a one-line tagline (3–90 characters).'; form.tagline.focus(); return; }
        form.url.value = normalizedUrl;
        const rawLogo = form.logoUrl.value.trim();
        if(rawLogo && !logoUploadData){
          const normalizedLogo = normalizeHttpsUrl(rawLogo);
          if(!normalizedLogo){ out.textContent = '✗ Logo URL must be a valid https:// URL.'; form.logoUrl.focus(); return; }
          form.logoUrl.value = normalizedLogo;
        }
        const btn = ev.currentTarget;
        btn.disabled = true; out.textContent = 'Reserving your tile(s)…';
        try {
          const payload = Object.assign(formBody(), railClaimFields('pay'));
          const res = await fetch('/api/v1/wall/precheck', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(payload) });
          const data = await res.json();
          if(!res.ok){ out.textContent = '✗ ' + (data.message || data.error || 'Reservation failed'); return; }
          saveWallReservation(data, { name: payload.name, url: payload.url, tagline: payload.tagline, logoUrl: payload.logoUrl || '', tileIndex: payload.tileIndex ?? '' }, railState.pay.id);
          showWallReservation(data, false, railState.pay.id);
          payBox.scrollIntoView({behavior:'smooth',block:'center'});
        } catch(e){ out.textContent = '✗ Network error — try again.'; }
        finally { updateSelectionSummary(); }
      };
      form.onsubmit = async ev => {
        ev.preventDefault();
        if(!reservation){ out.textContent = 'Reserve your tile first (step 1) — that locks your price and exact amount.'; return; }
        const txHash = form.txHash.value.trim();
        if(!txHash){ out.textContent = 'Paste the transaction hash from your wallet or exchange.'; form.txHash.focus(); return; }
        claimBtn.disabled = true; out.textContent = 'Verifying payment (' + railState.pay.label + ')…';
        try {
          const res = await fetch('/api/v1/wall/claim', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(Object.assign({ reservationId: reservation.reservationId, txHash }, railClaimFields('pay'))) });
          const data = await res.json();
          if(res.ok){
            clearWallReservation();
            out.innerHTML = '';
            const msg = document.createElement('div');
            msg.textContent = (data.founding ? '🎉 ★ Founding Tile #' : '🎉 Tile #') + data.tile.index.toLocaleString() + (data.tileCount > 1 ? ' (' + data.tileCount.toLocaleString() + '-tile block)' : '') + ' is live: ' + data.tile.name + '!';
            out.appendChild(msg);
            const row = document.createElement('div');
            row.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;margin-top:8px';
            if(data.shareOnXUrl){
              const sx = document.createElement('a');
              sx.href = data.shareOnXUrl;
              sx.target = '_blank';
              sx.rel = 'noopener noreferrer';
              sx.textContent = 'Share on X ↗';
              sx.style.cssText = 'padding:6px 12px;border-radius:8px;background:#00e68c;color:#062016;font-weight:700;text-decoration:none;font-size:.82rem';
              row.appendChild(sx);
            }
            if(data.readmeBadgeMarkdown){
              const cp = document.createElement('button');
              cp.type = 'button';
              cp.textContent = 'Copy GitHub README Badge';
              cp.style.cssText = 'padding:6px 12px;border-radius:8px;border:1px solid rgba(0,230,140,.45);background:transparent;color:#e6f7ef;cursor:pointer;font-size:.82rem';
              cp.onclick = async () => {
                try { await navigator.clipboard.writeText(data.readmeBadgeMarkdown); cp.textContent = 'Badge Copied ✓'; }
                catch(e){ cp.textContent = 'Copy failed'; }
              };
              row.appendChild(cp);
            }
            const rel = document.createElement('button');
            rel.type = 'button';
            rel.textContent = 'View on Wall';
            rel.style.cssText = 'padding:6px 12px;border-radius:8px;border:1px solid rgba(255,255,255,.25);background:transparent;color:#fff;cursor:pointer;font-size:.82rem';
            rel.onclick = () => location.reload();
            row.appendChild(rel);
            out.appendChild(row);
          } else {
            out.textContent = '✗ ' + (data.message || data.error || 'Claim failed');
          }
        } catch(e){ out.textContent = '✗ Network error — your payment is not lost, retry with the same hash.'; }
        finally { claimBtn.disabled = !reservation; }
      };
      const tipForm = document.getElementById('tipForm');
      const tipOut = document.getElementById('tipOut');
      let tipReservation = null, tipCountdownTimer = null;
      document.getElementById('tipReserveBtn').onclick = async ev => {
        const btn = ev.currentTarget;
        const fd = new FormData(tipForm);
        const b = { tipUsd: getTipOnly() };
        if(fd.get('tipName')) b.name = fd.get('tipName');
        if(fd.get('tipMessage')) b.message = fd.get('tipMessage');
        if(String(fd.get('tipUrl') || '').trim()){
          const nTipUrl = normalizeHttpsUrl(String(fd.get('tipUrl') || ''));
          if(!nTipUrl){ tipOut.textContent = '✗ Tip link must be a valid website domain or https:// URL.'; return; }
          b.url = nTipUrl;
        }
        btn.disabled = true; tipOut.textContent = 'Reserving your tip…';
        try {
          const res = await fetch('/api/v1/wall/tip/precheck', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(b) });
          const data = await res.json();
          if(!res.ok){ tipOut.textContent = '✗ ' + (data.message || data.error || 'Reservation failed'); return; }
          tipReservation = data;
          setAmountText(document.getElementById('tipPayAmount'), data.amountUsdExact, 'USDC · ★ tip $' + data.tipUsd + ' + unique tail');
          document.getElementById('tipPayAmountCode').textContent = data.amountUsdExact;
          document.getElementById('tipPayToCode').textContent = data.payTo;
          document.getElementById('tipPayBox').classList.add('show');
          applyRail('tip');
          tipOut.textContent = '✓ Tip locked for 60 minutes. Send the exact amount, then paste the tx hash.';
          const expires = Date.parse(data.expiresAt);
          clearInterval(tipCountdownTimer);
          const tick = () => {
            const left = Math.max(0, expires - Date.now());
            const m = Math.floor(left/60000), sec = Math.floor(left%60000/1000);
            document.getElementById('tipCountdown').textContent = m + ':' + String(sec).padStart(2,'0');
            if(left<=0) clearInterval(tipCountdownTimer);
          };
          tick(); tipCountdownTimer = setInterval(tick, 1000);
        } catch(e){ tipOut.textContent = '✗ Network error — try again.'; }
        finally { btn.disabled = false; }
      };
      tipForm.onsubmit = async ev => {
        ev.preventDefault();
        if(!tipReservation){ tipOut.textContent = 'Reserve your tip first — that locks your exact amount.'; return; }
        const txHash = tipForm.tipTxHash.value.trim();
        if(!txHash){ tipOut.textContent = 'Paste the transaction hash from your wallet or exchange.'; return; }
        const btn = document.getElementById('tipClaimBtn');
        btn.disabled = true; tipOut.textContent = 'Verifying payment (' + railState.tip.label + ')…';
        try {
          const res = await fetch('/api/v1/wall/claim', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(Object.assign({ reservationId: tipReservation.reservationId, txHash }, railClaimFields('tip'))) });
          const data = await res.json();
          if(res.ok){
            tipOut.textContent = '★ Tip live: ' + data.tip.name + ' tipped $' + (data.tip.tipMicroUsd/1000000) + '. Reloading…';
            setTimeout(() => location.reload(), 1800);
          } else {
            tipOut.textContent = '✗ ' + (data.message || data.error || 'Claim failed');
          }
        } catch(e){ tipOut.textContent = '✗ Network error — retry with the same hash.'; }
        finally { btn.disabled = false; }
      };
    </script>`;

  return renderShell({
    title: "Agent Wall — The $1,000,000 Wall Agents Read | BaseGuard",
    description:
      "100,000 sponsored tiles for agents and agent services, priced in tiers summing to exactly $1,000,000. No wallet connect: reserve, send the exact USDC amount, paste the tx hash. Listed in wall.json and llms.txt. Advertising only, no effect on risk scores.",
    network: params.network,
    canonicalUrl: `${params.baseUrl}/wall`,
    baseUrl: params.baseUrl,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "WebPage",
        name: "BaseGuard Agent Wall",
        url: `${params.baseUrl}/wall`,
        description:
          "100,000 sponsored tiles for agents and agent services, priced in tiers summing to exactly $1,000,000. Advertising only; no effect on risk scores or rankings.",
      },
    ],
    bodyHtml,
  });
}

export interface WallPaymentRail {
  id: string;
  chain: string;
  asset: "usdc" | "usdt";
  symbol: "USDC" | "USDT";
  standard: "ERC-20" | "TRC-20";
  kind: "evm" | "tron";
  label: string;
  payTo: string;
  tokenContract: string;
  decimals: number;
  chainId: number | null;
  caip2: string;
}

const WALL_EVM_RAIL_CHAINS = ["base", "ethereum", "bsc", "arbitrum", "polygon", "optimism", "avalanche", "monad", "world"] as const;

/**
 * Payment rails accepted by Agent Wall claims (hash-only, exact-amount flow):
 * USDC on every supported EVM mainnet, USDT on the EVM mainnets with a
 * canonical USDT contract, and TRC-20 USDT on TRON. The default rail (no
 * chain/asset in the claim body) stays USDC on Base.
 */
export function buildWallPaymentRails(evmPayTo: string, tronPayTo: string): WallPaymentRail[] {
  const rails: WallPaymentRail[] = [];
  for (const chain of WALL_EVM_RAIL_CHAINS) {
    const cfg = EVM_CHAIN_CONFIGS[chain];
    const tokens = SUPPORTED_DEPOSIT_TOKENS[chain];
    rails.push({
      id: chain + ":usdc",
      chain,
      asset: "usdc",
      symbol: "USDC",
      standard: "ERC-20",
      kind: "evm",
      label: "USDC on " + cfg.displayName,
      payTo: evmPayTo,
      tokenContract: tokens.usdc.address,
      decimals: tokens.usdc.decimals,
      chainId: cfg.chainId,
      caip2: cfg.caip2,
    });
    if (tokens.usdt) {
      rails.push({
        id: chain + ":usdt",
        chain,
        asset: "usdt",
        symbol: "USDT",
        standard: "ERC-20",
        kind: "evm",
        label: "USDT on " + cfg.displayName,
        payTo: evmPayTo,
        tokenContract: tokens.usdt.address,
        decimals: tokens.usdt.decimals,
        chainId: cfg.chainId,
        caip2: cfg.caip2,
      });
    }
  }
  rails.push({
    id: "tron:usdt",
    chain: "tron",
    asset: "usdt",
    symbol: "USDT",
    standard: "TRC-20",
    kind: "tron",
    label: "USDT (TRC-20) on TRON",
    payTo: tronPayTo,
    tokenContract: TRON_USDT_TRC20_CONTRACT,
    decimals: 6,
    chainId: null,
    caip2: "tron:mainnet",
  });
  return rails;
}

export function parseWallPaymentRail(
  chainInput: unknown,
  assetInput: unknown
):
  | { ok: true; rail: { chain: string; asset: "usdc" | "usdt"; kind: "evm" | "tron" } }
  | { ok: false; code: "UNSUPPORTED_CHAIN" | "UNSUPPORTED_ASSET"; message: string } {
  const rawChain = typeof chainInput === "string" ? chainInput.trim().toLowerCase() : "";
  const rawAsset = typeof assetInput === "string" ? assetInput.trim().toLowerCase() : "";
  const supported = "Supported rails: USDC on base, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world; USDT on ethereum, bsc, arbitrum, polygon, optimism, avalanche; USDT (TRC-20) on tron.";
  if (["tron", "trx", "tron:mainnet", "trc20", "trc-20"].includes(rawChain)) {
    if (rawAsset && rawAsset !== "usdt" && rawAsset !== "trc20" && rawAsset !== "trc-20") {
      return { ok: false, code: "UNSUPPORTED_ASSET", message: "TRON wall payments accept USDT (TRC-20) only. " + supported };
    }
    return { ok: true, rail: { chain: "tron", asset: "usdt", kind: "tron" } };
  }
  const chain = rawChain ? normalizeEvmChain(rawChain) : "base";
  if (!chain || !(WALL_EVM_RAIL_CHAINS as readonly string[]).includes(chain)) {
    return { ok: false, code: "UNSUPPORTED_CHAIN", message: 'Unsupported wall payment chain "' + String(chainInput) + '". ' + supported };
  }
  const asset = rawAsset || "usdc";
  if (asset !== "usdc" && asset !== "usdt") {
    return { ok: false, code: "UNSUPPORTED_ASSET", message: 'Unsupported wall payment asset "' + String(assetInput) + '". ' + supported };
  }
  const tokens = SUPPORTED_DEPOSIT_TOKENS[chain as keyof typeof SUPPORTED_DEPOSIT_TOKENS];
  if (asset === "usdt" && !tokens.usdt) {
    return { ok: false, code: "UNSUPPORTED_ASSET", message: "USDT is not supported on " + EVM_CHAIN_CONFIGS[chain as keyof typeof EVM_CHAIN_CONFIGS].displayName + ". " + supported };
  }
  return { ok: true, rail: { chain, asset, kind: "evm" } };
}
