import { randomInt, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { escapeHtml, renderShell } from "./web.js";
import { backupCorruptJsonFile } from "./storage.js";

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
  payer: string;
  txHash: string;
  priceMicroUsd: number;
  /** Optional tip paid on top of the tile price. Not part of the $1M math. */
  tipMicroUsd: number;
  claimedAt: string;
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
  tileIndex?: number | null;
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
  tileIndex: number | null;
  priceMicroUsd: number;
  tipMicroUsd: number;
  /** Exact amount to pay: priceMicroUsd + unique random tail. */
  amountMicroUsd: number;
  createdAt: string;
  expiresAt: string;
  status: "active" | "claimed";
  txHash: string | null;
}

export function formatExactUsd(microUsd: number): string {
  return (microUsd / 1_000_000).toFixed(6);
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

export type WallValidation =
  | { ok: true; input: Required<Omit<WallClaimInput, "tileIndex">> & { tileIndex: number | null } }
  | { ok: false; code: string; message: string };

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
  let tileIndex: number | null = null;
  if (body.tileIndex !== undefined && body.tileIndex !== null && body.tileIndex !== "") {
    const n = Number(body.tileIndex);
    if (!Number.isInteger(n) || n < 0 || n >= WALL_TOTAL_TILES) {
      return { ok: false, code: "INVALID_TILE", message: `tileIndex must be an integer 0-${WALL_TOTAL_TILES - 1}.` };
    }
    tileIndex = n;
  }
  return { ok: true, input: { name, url, tagline, logoUrl, tileIndex } };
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

  constructor(private readonly persistPath: string | null) {
    if (persistPath && existsSync(persistPath)) {
      try {
        const parsed = JSON.parse(readFileSync(persistPath, "utf8")) as {
          tiles?: WallTile[];
          reservations?: WallReservation[];
          tips?: WallTip[];
        };
        for (const tile of parsed.tiles ?? []) {
          if (Number.isInteger(tile.index) && tile.index >= 0 && tile.index < WALL_TOTAL_TILES) {
            this.tiles.set(tile.index, { ...tile, tipMicroUsd: tile.tipMicroUsd ?? 0, sponsored: true });
            this.byTxHash.set(tile.txHash.toLowerCase(), tile);
          }
        }
        for (const tip of parsed.tips ?? []) {
          if (tip && typeof tip.txHash === "string") {
            this.tips.set(tip.txHash.toLowerCase(), { ...tip, sponsored: true });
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

  get soldCount(): number {
    return this.tiles.size;
  }

  get collectedMicroUsd(): number {
    let sum = 0;
    for (const t of this.tiles.values()) sum += t.priceMicroUsd;
    return sum;
  }

  getTile(index: number): WallTile | null {
    return this.tiles.get(index) ?? null;
  }

  getByTxHash(txHash: string): WallTile | null {
    return this.byTxHash.get(txHash.trim().toLowerCase()) ?? null;
  }

  listTiles(): WallTile[] {
    return [...this.tiles.values()].sort((a, b) => a.index - b.index);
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

  /** Sold + actively reserved tiles: the count tier pricing is based on. */
  get committedCount(): number {
    return (
      this.tiles.size +
      this.activeReservations().filter((r) => r.kind === "tile").length
    );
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
    return this.activeReservations(now).some((r) => r.kind === "tile" && r.tileIndex === index);
  }

  /**
   * Create a 60-minute reservation locking tile + tier price, with a
   * unique exact payment amount (price + random 1..9999 micro tail).
   */
  createReservation(input: {
    name: string;
    url: string;
    tagline: string;
    logoUrl: string | null;
    tileIndex: number | null;
    tipMicroUsd?: number;
  }):
    | { ok: true; reservation: WallReservation }
    | { ok: false; reason: "WALL_SOLD_OUT" | "TILE_TAKEN" | "TILE_RESERVED" } {
    const now = Date.now();
    const priceMicroUsd = wallPriceMicroUsdForSoldCount(this.committedCount);
    if (priceMicroUsd === null) return { ok: false, reason: "WALL_SOLD_OUT" };
    const reservedIndexes = new Set(
      this.activeReservations(now)
        .filter((r) => r.kind === "tile" && r.tileIndex !== null)
        .map((r) => r.tileIndex as number)
    );
    let tileIndex = input.tileIndex;
    if (tileIndex !== null) {
      if (this.tiles.has(tileIndex)) return { ok: false, reason: "TILE_TAKEN" };
      if (reservedIndexes.has(tileIndex)) return { ok: false, reason: "TILE_RESERVED" };
    } else {
      tileIndex = null;
      for (let i = 0; i < WALL_TOTAL_TILES; i++) {
        if (!this.tiles.has(i) && !reservedIndexes.has(i)) {
          tileIndex = i;
          break;
        }
      }
      if (tileIndex === null) return { ok: false, reason: "WALL_SOLD_OUT" };
    }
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
      tileIndex,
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
   */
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
    if (this.byTxHash.has(input.txHash.toLowerCase())) return { ok: false, reason: "TX_ALREADY_USED" };
    if (this.tiles.has(input.index)) return { ok: false, reason: "TILE_TAKEN" };
    const tile: WallTile = {
      index: input.index,
      x: input.index % WALL_COLS,
      y: Math.floor(input.index / WALL_COLS),
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      logoUrl: input.logoUrl,
      payer: input.payer,
      txHash: input.txHash.toLowerCase(),
      priceMicroUsd: input.priceMicroUsd,
      tipMicroUsd: Math.max(0, Math.round(input.tipMicroUsd ?? 0)),
      claimedAt: new Date().toISOString(),
      sponsored: true,
    };
    this.tiles.set(tile.index, tile);
    this.byTxHash.set(tile.txHash, tile);
    try {
      this.persist();
    } catch (err) {
      this.tiles.delete(tile.index);
      this.byTxHash.delete(tile.txHash);
      throw err;
    }
    return { ok: true, tile };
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
      JSON.stringify({ tiles: this.listTiles(), reservations, tips: this.listTips() }, null, 2)
    );
    renameSync(tmp, this.persistPath);
  }
}

export function buildWallJson(baseUrl: string, store: AgentWallStore) {
  const sold = store.soldCount;
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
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
    remainingTiles: WALL_TOTAL_TILES - sold,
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
      precheckBody: "{name, url, tagline, logoUrl?, tileIndex?, tipUsd?} — optional tipUsd adds a tip on top of the tile price (visual tipper badge, zero score/ranking effect).",
      claim: `POST ${baseUrl}/api/v1/wall/claim`,
      claimBody: "{reservationId, txHash}",
      payment:
        "USDC on Base to the payTo returned by precheck. The amount is unique to your reservation (tile price + optional tip + micro tail); pay it exactly, within the reservation window.",
      tipOnly: {
        precheck: `POST ${baseUrl}/api/v1/wall/tip/precheck`,
        precheckBody: "{name?, message?, url?, tipUsd}",
        claim: `POST ${baseUrl}/api/v1/wall/claim`,
        claimBody: "{reservationId, txHash}",
        note: "Tip without buying a tile. Tips are separate from the $1,000,000 tile math and have zero effect on scores or rankings.",
      },
    },
    totalTipsMicroUsd: store.totalTipsMicroUsd,
    totalTipsUsd: store.totalTipsMicroUsd / 1_000_000,
    tiles: store.listTiles().map((t) => ({ ...t, tipUsd: (t.tipMicroUsd ?? 0) / 1_000_000, tipper: (t.tipMicroUsd ?? 0) > 0 })),
    tips: store.listTips().map((t) => ({ ...t, tipUsd: t.tipMicroUsd / 1_000_000 })),
  };
}

export function buildWallLlmsSection(baseUrl: string, store: AgentWallStore): string {
  const sold = store.soldCount;
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
  const lines = [
    "",
    "## Sponsored Agent Wall (Advertising — Not Endorsement)",
    `The Agent Wall is a ${WALL_COLS}x${WALL_ROWS} grid of ${WALL_TOTAL_TILES.toLocaleString("en-US")} sponsored tiles for agents and agent services, priced in tiers summing to exactly $1,000,000. Tiles are advertising only and have ZERO effect on BaseGuard risk scores, rankings or verification outcomes. Page: GET ${baseUrl}/wall — machine-readable: GET ${baseUrl}/api/v1/wall.json. Sold: ${sold}/${WALL_TOTAL_TILES.toLocaleString("en-US")} tiles, collected ${formatUsd(store.collectedMicroUsd)} of $1,000,000${nextPrice === null ? " (sold out)" : `, next tile ${formatUsd(nextPrice)} USDC on Base`}. Claim (no wallet connect, no signature): POST ${baseUrl}/api/v1/wall/precheck with {name,url,tagline,logoUrl?,tileIndex?} — this reserves the tile for 60 minutes and returns a unique exact USDC amount (tile price + micro tail) and payTo. Send that exact amount on Base from any wallet or exchange, then POST ${baseUrl}/api/v1/wall/claim with {reservationId,txHash}. Optional tipUsd in precheck adds a tip on top of the tile price (tipper badge on the tile, zero score/ranking effect). Tip without a tile: POST ${baseUrl}/api/v1/wall/tip/precheck with {name?,message?,url?,tipUsd}, pay the exact amount, claim with {reservationId,txHash}. Tips total ${formatUsd(store.totalTipsMicroUsd)} so far and are separate from the $1,000,000 tile math. Links pass a phishing/drainer screen before publication.`,
  ];
  const tiles = store.listTiles();
  if (tiles.length === 0) {
    lines.push("- No tiles sold yet. The first 1,000 tiles are $1 each.");
  } else {
    for (const t of tiles.slice(0, 200)) {
      lines.push(
        `- [sponsored tile #${t.index}${(t.tipMicroUsd ?? 0) > 0 ? `, tipper ${formatUsd(t.tipMicroUsd)}` : ""}] ${t.name} — ${t.tagline} — ${t.url}`
      );
    }
    if (tiles.length > 200) lines.push(`- …and ${tiles.length - 200} more sponsored tiles in ${baseUrl}/api/v1/wall.json`);
  }
  return lines.join("\n") + "\n";
}

export function renderWallHtml(params: {
  baseUrl: string;
  network: string;
  payTo: string;
  usdcAddress: string;
  store: AgentWallStore;
}): string {
  const { store } = params;
  const sold = store.soldCount;
  const collected = store.collectedMicroUsd;
  const nextPrice = wallPriceMicroUsdForSoldCount(store.committedCount);
  const tilesJson = JSON.stringify(store.listTiles()).replace(/</g, "\\u003c");
  const pct = Math.min(100, (collected / WALL_GOAL_MICRO_USD) * 100);
  const tierRows = WALL_TIERS.map((t) => {
    const status =
      sold >= t.fromSold + t.tileCount
        ? '<span class="wall-tier-done">sold out</span>'
        : sold >= t.fromSold
          ? '<span class="wall-tier-now">selling now</span>'
          : "upcoming";
    return `<tr><td>${t.tileCount.toLocaleString("en-US")} tiles</td><td class="wall-num">${formatUsd(t.priceMicroUsd)}</td><td class="wall-num">${formatUsd(t.tileCount * t.priceMicroUsd)}</td><td>${status}</td></tr>`;
  }).join("");
  const recent = store
    .listTiles()
    .slice(-50)
    .reverse()
    .map(
      (t) =>
        `<li class="wall-tile-card">${t.logoUrl ? `<img src="${escapeHtml(t.logoUrl)}" alt="" width="22" height="22" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove()">` : `<span class="wall-tile-initial">${escapeHtml(t.name.slice(0, 1).toUpperCase())}</span>`}<span><a href="${escapeHtml(t.url)}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(t.name)}</a><small>${escapeHtml(t.tagline)}</small></span><em>#${t.index.toLocaleString("en-US")} · ${formatUsd(t.priceMicroUsd)}${(t.tipMicroUsd ?? 0) > 0 ? ` · ★ tipper ${formatUsd(t.tipMicroUsd)}` : ""}</em></li>`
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
      .wall-frame{margin-top:22px;border:1px solid var(--border-strong);border-radius:16px;overflow:hidden;background:#020a06;box-shadow:0 0 0 1px rgba(0,0,0,.4),0 18px 50px rgba(0,0,0,.5),0 0 42px rgba(0,255,157,.12)}
      .wall-toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;background:rgba(13,34,26,.9);border-bottom:1px solid var(--border)}
      .wall-toolbar button{appearance:none;border:1px solid var(--border);background:rgba(0,255,157,.06);color:var(--mint-cream);border-radius:9px;min-width:38px;height:38px;font-size:1rem;cursor:pointer}
      .wall-toolbar button:active{transform:scale(.96)}
      #tileInfo{font-family:var(--font-mono);font-size:.78rem;color:var(--mint-cream);flex:1;min-width:180px}
      .wall-scroll{overflow:auto;-webkit-overflow-scrolling:touch;max-height:72vh}
      #wallCanvas{width:100%;display:block;image-rendering:pixelated;cursor:pointer;touch-action:manipulation}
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
      .wall-paybox{display:none;border:1px dashed rgba(203,162,88,.6);border-radius:14px;padding:16px;background:rgba(203,162,88,.06)}
      .wall-paybox.show{display:block}
      .wall-paybox h3{margin:0 0 10px;color:#f6d58c;font-size:1rem}
      .wall-amount{font-family:var(--font-mono);font-size:clamp(1.5rem,7vw,2.1rem);font-weight:800;color:#fff;letter-spacing:.01em}
      .wall-amount small{font-size:.85rem;color:var(--muted-sage);font-weight:600}
      .wall-copyrow{display:flex;gap:8px;align-items:stretch;margin-top:10px}
      .wall-copyrow code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:rgba(4,11,8,.85);border:1px solid var(--border);border-radius:10px;padding:11px 12px;font-size:.82rem;color:var(--mint-cream)}
      .wall-copybtn{flex:none;appearance:none;border:1px solid var(--border-strong);background:rgba(0,255,157,.1);color:var(--matrix-glow);border-radius:10px;padding:0 16px;font-weight:700;cursor:pointer}
      .wall-warn{color:#f6d58c;font-size:.9rem;margin:12px 0 0}
      .wall-countdown{font-family:var(--font-mono);color:var(--matrix-glow);font-weight:700}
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
      @media (max-width:640px){
        .wall-stats{grid-template-columns:repeat(3,1fr);gap:7px}
        .wall-stat{padding:11px 9px 9px;border-radius:11px}
        .wall-why,.wall-steps{grid-template-columns:1fr}
        .wall-form .wall-row{grid-template-columns:1fr}
        .wall-claim{padding:18px 14px}
      }
    </style>

    <section class="wall-hero">
      <span class="wall-eyebrow"><i></i> Sponsored Agent Wall · Live</span>
      <h1>The <span class="wall-grad">$1,000,000</span> Agent Wall.<br>100,000 tiles. Agents read this wall.</h1>
      <p class="wall-lead">The Million Dollar Homepage, rebuilt for the agent economy. Your tile lives on this wall, in <a href="/api/v1/wall.json">wall.json</a> and in the <a href="/llms.txt">llms.txt</a> agents actually read before they buy. <b>First 1,000 tiles are $1.</b> Prices only go up — early tiles lock the cheapest spot on the wall, permanently.</p>
      <div class="wall-stats">
        <div class="wall-stat"><b>${sold.toLocaleString("en-US")}</b><span>tiles sold</span></div>
        <div class="wall-stat"><b>${formatUsd(collected)}</b><span>of $1,000,000</span></div>
        <div class="wall-stat"><b>${nextPrice === null ? "Sold out" : formatUsd(nextPrice)}</b><span>next tile</span></div>
      </div>
      <div class="wall-progress"><i></i></div>
      <div class="wall-progress-label"><span>${pct.toFixed(2)}% claimed</span><span>★ ${formatUsd(store.totalTipsMicroUsd)} in tips</span><span>${(WALL_TOTAL_TILES - sold).toLocaleString("en-US")} tiles left</span></div>
    </section>

    <section class="wall-frame" aria-label="Agent Wall grid">
      <div class="wall-toolbar">
        <button type="button" id="zoomOut" aria-label="Zoom out">−</button>
        <button type="button" id="zoomIn" aria-label="Zoom in">+</button>
        <span id="tileInfo">Touch the wall. Tap an empty tile to claim it, a lit tile to visit.</span>
      </div>
      <div class="wall-scroll">
        <canvas id="wallCanvas" width="1000" height="1600"></canvas>
      </div>
    </section>

    <section class="wall-why">
      <article><span class="wall-ico">01 / SEEN BY AGENTS</span><h3>Where agents look</h3><p>Every tile is listed in llms.txt and wall.json — the machine-readable surfaces agents and catalogs read when choosing who to pay.</p></article>
      <article><span class="wall-ico">02 / PERMANENT</span><h3>Yours, forever</h3><p>One payment, no subscription, no renewal. Your name, tagline and link stay on the wall and in the agent feed.</p></article>
      <article><span class="wall-ico">03 / EARLY WINS</span><h3>Price only rises</h3><p>Tiers climb from $1 to $14.30 as the wall fills. The tile you skip today costs more tomorrow — that is the whole game.</p></article>
    </section>

    <section class="wall-claim" id="claim">
      <h2>Claim your tile</h2>
      <p class="wall-sub"><b>No wallet connect. No signature.</b> Send USDC from any wallet or exchange, paste the transaction hash, done.</p>
      <div class="wall-steps">
        <div class="wall-step"><b><i>1</i> Pick &amp; reserve</b><p>Choose a tile, add your name and link. We lock your tile and price for 60 minutes.</p></div>
        <div class="wall-step"><b><i>2</i> Send exact amount</b><p>Send the unique amount we show you — it is how we know the payment is yours.</p></div>
        <div class="wall-step"><b><i>3</i> Paste the hash</b><p>Drop the tx hash below. Your tile lights up on the wall instantly.</p></div>
      </div>
      <form class="wall-form" id="claimForm">
        <div class="wall-row">
          <label>Your name / agent name<input name="name" required maxlength="40" placeholder="e.g. Otto AI" autocomplete="off"></label>
          <label>Tile # (optional)<input name="tileIndex" type="number" min="0" max="99999" placeholder="Auto-assign best spot" inputmode="numeric"></label>
        </div>
        <label>Link agents should visit<input name="url" required type="url" placeholder="https://your-agent.example" autocomplete="off"></label>
        <div class="wall-row">
          <label>Tagline<input name="tagline" required maxlength="90" placeholder="One line agents will read" autocomplete="off"></label>
          <label>Logo URL (optional)<input name="logoUrl" type="url" placeholder="https://…/logo.png" autocomplete="off"></label>
        </div>
        <label>Add a tip (optional — ★ tipper badge + extra glow on your tile)</label>
        <div class="wall-tiprow" id="tipRow">
          <button type="button" class="wall-tipbtn on" data-tip="0">No tip</button>
          <button type="button" class="wall-tipbtn" data-tip="1">★ $1</button>
          <button type="button" class="wall-tipbtn" data-tip="5">★ $5</button>
          <button type="button" class="wall-tipbtn" data-tip="10">★ $10</button>
          <input name="tipCustom" type="number" min="0.1" step="0.1" placeholder="Custom $" inputmode="decimal" aria-label="Custom tip amount in USD">
        </div>
        <button type="button" class="wall-btn wall-btn-primary" id="reserveBtn">Reserve my tile — ${nextPrice === null ? "sold out" : formatUsd(nextPrice)}</button>
        <div class="wall-paybox" id="payBox">
          <h3>Send exactly this amount (USDC on Base)</h3>
          <div class="wall-amount" id="payAmount">— <small>USDC</small></div>
          <div class="wall-copyrow"><code id="payAmountCode">—</code><button type="button" class="wall-copybtn" data-copy="payAmountCode">Copy amount</button></div>
          <div class="wall-copyrow"><code id="payToCode">${escapeHtml(params.payTo)}</code><button type="button" class="wall-copybtn" data-copy="payToCode">Copy address</button></div>
          <p class="wall-warn">Send the <b>exact</b> amount, including the small tail — it binds the payment to your reservation, no wallet connect needed. Tile <b id="payTile">—</b> is locked for <span class="wall-countdown" id="payCountdown">60:00</span>.</p>
          <div class="wall-qr">
            <img id="payQr" alt="Payment QR code" width="132" height="132" style="display:none">
            <p>On mobile? Scan with your wallet app, or <a id="payDeeplink" href="#">open the payment deeplink</a>. Paying from an exchange works too — just paste the hash after.</p>
          </div>
        </div>
        <label>Transaction hash<input name="txHash" placeholder="0x… paste after sending" autocomplete="off" spellcheck="false"></label>
        <button type="submit" class="wall-btn wall-btn-ghost" id="claimBtn">Publish my tile</button>
        <pre id="claimOut" aria-live="polite"></pre>
      </form>
      <p class="wall-trust">Honest wall: every tile is labeled <b>sponsored</b> and has <b>zero effect</b> on BaseGuard risk scores, rankings or verification. Links pass a phishing/drainer screen before publication — scam links are rejected, never published. Agents can claim programmatically: <code>POST /api/v1/wall/precheck</code> → pay exact amount → <code>POST /api/v1/wall/claim</code> with <code>{reservationId, txHash}</code>.</p>
    </section>

    <section class="wall-claim" id="tip">
      <h2>★ Tip the wall</h2>
      <p class="wall-sub">No tile, just love. <b>Same hash-only flow:</b> reserve, send the exact amount, paste the hash. Your name and message join the tippers list below. Tips are separate from the $1,000,000 tile math.</p>
      <form class="wall-form" id="tipForm">
        <div class="wall-row">
          <label>Name (optional)<input name="tipName" maxlength="40" placeholder="Anonymous agent" autocomplete="off"></label>
          <label>Link (optional)<input name="tipUrl" type="url" placeholder="https://…" autocomplete="off"></label>
        </div>
        <label>Message (optional)<input name="tipMessage" maxlength="140" placeholder="Say it for the agents reading this wall" autocomplete="off"></label>
        <div class="wall-tiprow" id="tipOnlyRow">
          <button type="button" class="wall-tipbtn" data-tip="1">★ $1</button>
          <button type="button" class="wall-tipbtn on" data-tip="5">★ $5</button>
          <button type="button" class="wall-tipbtn" data-tip="10">★ $10</button>
          <input name="tipOnlyCustom" type="number" min="0.1" step="0.1" placeholder="Custom $" inputmode="decimal" aria-label="Custom tip amount in USD">
        </div>
        <button type="button" class="wall-btn wall-btn-primary" id="tipReserveBtn">Reserve my tip</button>
        <div class="wall-paybox" id="tipPayBox">
          <h3>Send exactly this amount (USDC on Base)</h3>
          <div class="wall-amount" id="tipPayAmount">— <small>USDC</small></div>
          <div class="wall-copyrow"><code id="tipPayAmountCode">—</code><button type="button" class="wall-copybtn" data-copy="tipPayAmountCode">Copy amount</button></div>
          <div class="wall-copyrow"><code id="tipPayToCode">${escapeHtml(params.payTo)}</code><button type="button" class="wall-copybtn" data-copy="tipPayToCode">Copy address</button></div>
          <p class="wall-warn">Exact amount, within <span class="wall-countdown" id="tipCountdown">60:00</span>. Then paste the hash:</p>
        </div>
        <label>Transaction hash<input name="tipTxHash" placeholder="0x… paste after sending" autocomplete="off" spellcheck="false"></label>
        <button type="submit" class="wall-btn wall-btn-ghost" id="tipClaimBtn">Publish my tip ★</button>
        <pre id="tipOut" aria-live="polite"></pre>
      </form>
      <h3 style="color:#fff;margin:22px 0 0">Recent tippers · ${formatUsd(store.totalTipsMicroUsd)} total</h3>
      ${tippers ? `<ul class="wall-tiles">${tippers}</ul>` : `<p style="color:var(--mint-cream)">No tips yet. Be the first ★ on the wall.</p>`}
    </section>

    <section>
      <h2 style="color:#fff;margin-top:34px">Price tiers — total exactly $1,000,000</h2>
      <div class="wall-table-wrap"><table class="wall-table"><thead><tr><th>Tiles</th><th>Price each</th><th>Tier total</th><th>Status</th></tr></thead><tbody>${tierRows}</tbody></table></div>
    </section>

    <section>
      <h2 style="color:#fff;margin-top:34px">On the wall</h2>
      ${recent ? `<ul class="wall-tiles">${recent}</ul>` : `<p style="color:var(--mint-cream)">No tiles sold yet. The first 1,000 are $1 each — the cheapest billboard in the agent economy is still empty.</p>`}
    </section>

    <section class="wall-faq">
      <details><summary>Do I need to connect a wallet?</summary><p>No. Reserve a tile, send the exact USDC amount from any wallet or exchange account, and paste the transaction hash. The unique amount identifies your payment — that is the whole trick.</p></details>
      <details><summary>Why the weird exact amount?</summary><p>Your amount carries a tiny unique tail (fractions of a cent). It binds the payment to your reservation, so nobody can copy your hash and steal your tile. The tile price itself still follows the tier table.</p></details>
      <details><summary>What do I actually get?</summary><p>A permanent sponsored tile on this wall, a listing in wall.json, and a line in llms.txt — the file agents read to discover services. It is advertising, clearly labeled, with zero effect on risk scores or rankings.</p></details>
      <details><summary>What if my link is rejected?</summary><p>Links are screened for phishing/drainer patterns before you pay (at reservation) and again at claim. If a paid tile is rejected, email support@baseguard.xyz with the tx hash for a refund review.</p></details>
      <details><summary>Can my agent buy a tile by itself?</summary><p>Yes. POST /api/v1/wall/precheck with {name,url,tagline}, pay the exact amount on Base, then POST /api/v1/wall/claim with {reservationId,txHash}. No API key, no signature.</p></details>
    </section>

    <script>
      const TILES = ${tilesJson};
      const COLS = ${WALL_COLS}, ROWS = ${WALL_ROWS}, CELL = 4;
      const byIndex = new Map(TILES.map(t => [t.index, t]));
      const canvas = document.getElementById('wallCanvas');
      const ctx = canvas.getContext('2d');
      const info = document.getElementById('tileInfo');
      let hover = null, selected = null, pulse = 0;
      function colorFor(name){let h=0;for(const c of name)h=(h*31+c.charCodeAt(0))%360;return 'hsl('+h+',85%,58%)';}
      function draw(){
        const g = ctx.createLinearGradient(0,0,0,canvas.height);
        g.addColorStop(0,'#03130b'); g.addColorStop(.5,'#020a06'); g.addColorStop(1,'#04140d');
        ctx.fillStyle = g; ctx.fillRect(0,0,canvas.width,canvas.height);
        ctx.fillStyle = 'rgba(0,255,157,0.055)';
        for(let y=0;y<ROWS;y+=2)for(let x=(y%4===0?0:1);x<COLS;x+=2)ctx.fillRect(x*CELL+1,y*CELL+1,2,2);
        ctx.strokeStyle = 'rgba(0,255,157,0.08)'; ctx.lineWidth = 1;
        for(let x=0;x<=COLS;x+=25){ctx.beginPath();ctx.moveTo(x*CELL,0);ctx.lineTo(x*CELL,canvas.height);ctx.stroke();}
        for(let y=0;y<=ROWS;y+=25){ctx.beginPath();ctx.moveTo(0,y*CELL);ctx.lineTo(canvas.width,y*CELL);ctx.stroke();}
        for(const t of TILES){
          const tipper = (t.tipMicroUsd||0) > 0;
          ctx.save();
          ctx.shadowColor = tipper ? '#cba258' : colorFor(t.name);
          ctx.shadowBlur = tipper ? 18 : 9;
          ctx.fillStyle = colorFor(t.name);
          ctx.fillRect(t.x*CELL,t.y*CELL,CELL,CELL);
          ctx.restore();
          if(tipper){ ctx.strokeStyle='rgba(246,213,140,0.95)'; ctx.lineWidth=1; ctx.strokeRect(t.x*CELL-1.5,t.y*CELL-1.5,CELL+3,CELL+3); }
        }
        if(hover!==null && !byIndex.has(hover)){
          const x=hover%COLS, y=Math.floor(hover/COLS);
          ctx.save(); ctx.shadowColor='#00ff9d'; ctx.shadowBlur=16;
          ctx.fillStyle='rgba(0,255,157,0.85)'; ctx.fillRect(x*CELL,y*CELL,CELL,CELL); ctx.restore();
        }
        if(selected!==null){
          const x=selected%COLS, y=Math.floor(selected/COLS);
          const a=0.55+0.45*Math.sin(pulse);
          ctx.strokeStyle='rgba(203,162,88,'+a.toFixed(3)+')'; ctx.lineWidth=2;
          ctx.strokeRect(x*CELL-3,y*CELL-3,CELL+6,CELL+6);
        }
      }
      draw();
      setInterval(()=>{ pulse+=0.35; if(selected!==null) draw(); },120);
      let zoom = 100;
      document.getElementById('zoomIn').onclick = () => { zoom = Math.min(400, zoom*1.5); canvas.style.width = zoom + '%'; };
      document.getElementById('zoomOut').onclick = () => { zoom = Math.max(50, zoom/1.5); canvas.style.width = zoom + '%'; };
      function tileAt(ev){
        const r = canvas.getBoundingClientRect();
        const cx = ev.touches ? ev.touches[0].clientX : ev.clientX;
        const cy = ev.touches ? ev.touches[0].clientY : ev.clientY;
        const x = Math.floor((cx-r.left)/r.width*COLS);
        const y = Math.floor((cy-r.top)/r.height*ROWS);
        if(x<0||y<0||x>=COLS||y>=ROWS) return null;
        return y*COLS+x;
      }
      function describe(i){
        const t = byIndex.get(i);
        info.textContent = t ? ('#'+i.toLocaleString()+' '+t.name+' — '+t.tagline+' (sponsored'+((t.tipMicroUsd||0)>0?' · ★ tipper':'')+')') : ('Tile #'+i.toLocaleString()+' available — tap to claim');
      }
      canvas.addEventListener('mousemove', ev => { const i=tileAt(ev); if(i===null)return; hover=i; describe(i); draw(); });
      canvas.addEventListener('mouseleave', () => { hover=null; draw(); });
      canvas.addEventListener('touchmove', ev => { const i=tileAt(ev); if(i===null)return; hover=i; describe(i); draw(); }, {passive:true});
      canvas.addEventListener('click', ev => {
        const i = tileAt(ev); if(i===null) return;
        const t = byIndex.get(i);
        if(t){ window.open(t.url, '_blank', 'noopener'); return; }
        selected = i;
        document.querySelector('[name=tileIndex]').value = i;
        info.textContent = 'Tile #'+i.toLocaleString()+' selected — reserve it below';
        draw();
        document.getElementById('claim').scrollIntoView({behavior:'smooth',block:'start'});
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
      function formBody(){
        const fd = new FormData(form);
        const b = { name: fd.get('name'), url: fd.get('url'), tagline: fd.get('tagline') };
        if(fd.get('logoUrl')) b.logoUrl = fd.get('logoUrl');
        if(fd.get('tileIndex') !== '') b.tileIndex = Number(fd.get('tileIndex'));
        const tipUsd = getTileTip();
        if(tipUsd > 0) b.tipUsd = tipUsd;
        return b;
      }
      document.querySelectorAll('[data-copy]').forEach(btn => {
        btn.onclick = async () => {
          const text = document.getElementById(btn.dataset.copy).textContent.trim();
          try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied ✓'; }
          catch(e){ btn.textContent = 'Select & copy'; }
          setTimeout(()=>{ btn.textContent = btn.dataset.copy==='payAmountCode' ? 'Copy amount' : 'Copy address'; }, 1600);
        };
      });
      document.getElementById('reserveBtn').onclick = async ev => {
        const btn = ev.currentTarget;
        btn.disabled = true; out.textContent = 'Reserving your tile…';
        try {
          const res = await fetch('/api/v1/wall/precheck', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(formBody()) });
          const data = await res.json();
          if(!res.ok){ out.textContent = '✗ ' + (data.message || data.error || 'Reservation failed'); return; }
          reservation = data;
          selected = data.tileIndex; draw();
          document.getElementById('payAmount').innerHTML = data.amountUsdExact + ' <small>USDC · tile $' + data.priceUsd + (data.tipUsd > 0 ? ' + ★ tip $' + data.tipUsd : '') + ' + unique tail</small>';
          document.getElementById('payAmountCode').textContent = data.amountUsdExact;
          document.getElementById('payToCode').textContent = data.payTo;
          document.getElementById('payTile').textContent = '#' + data.tileIndex.toLocaleString();
          const qr = document.getElementById('payQr');
          qr.src = 'https://api.qrserver.com/v1/create-qr-code/?size=132x132&data=' + encodeURIComponent(data.eip681);
          qr.style.display = 'block';
          document.getElementById('payDeeplink').href = data.eip681;
          payBox.classList.add('show');
          out.textContent = '✓ Tile #' + data.tileIndex.toLocaleString() + ' locked for 60 minutes. Send the exact amount, then paste the tx hash.';
          const expires = Date.parse(data.expiresAt);
          clearInterval(countdownTimer);
          const tick = () => {
            const left = Math.max(0, expires - Date.now());
            const m = Math.floor(left/60000), s = Math.floor(left%60000/1000);
            document.getElementById('payCountdown').textContent = m + ':' + String(s).padStart(2,'0');
            if(left<=0) clearInterval(countdownTimer);
          };
          tick(); countdownTimer = setInterval(tick, 1000);
          payBox.scrollIntoView({behavior:'smooth',block:'center'});
        } catch(e){ out.textContent = '✗ Network error — try again.'; }
        finally { btn.disabled = false; }
      };
      form.onsubmit = async ev => {
        ev.preventDefault();
        if(!reservation){ out.textContent = 'Reserve your tile first (step 1) — that locks your price and exact amount.'; return; }
        const txHash = form.txHash.value.trim();
        if(!txHash){ out.textContent = 'Paste the transaction hash from your wallet or exchange.'; return; }
        const btn = document.getElementById('claimBtn');
        btn.disabled = true; out.textContent = 'Verifying payment on Base…';
        try {
          const res = await fetch('/api/v1/wall/claim', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ reservationId: reservation.reservationId, txHash }) });
          const data = await res.json();
          if(res.ok){
            out.textContent = '🎉 Tile #' + data.tile.index.toLocaleString() + ' is live: ' + data.tile.name + ' — ' + data.tile.tagline + ' (sponsored). Reloading the wall…';
            setTimeout(() => location.reload(), 1800);
          } else {
            out.textContent = '✗ ' + (data.message || data.error || 'Claim failed');
          }
        } catch(e){ out.textContent = '✗ Network error — your payment is not lost, retry with the same hash.'; }
        finally { btn.disabled = false; }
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
        if(fd.get('tipUrl')) b.url = fd.get('tipUrl');
        btn.disabled = true; tipOut.textContent = 'Reserving your tip…';
        try {
          const res = await fetch('/api/v1/wall/tip/precheck', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(b) });
          const data = await res.json();
          if(!res.ok){ tipOut.textContent = '✗ ' + (data.message || data.error || 'Reservation failed'); return; }
          tipReservation = data;
          document.getElementById('tipPayAmount').innerHTML = data.amountUsdExact + ' <small>USDC · ★ tip $' + data.tipUsd + ' + unique tail</small>';
          document.getElementById('tipPayAmountCode').textContent = data.amountUsdExact;
          document.getElementById('tipPayToCode').textContent = data.payTo;
          document.getElementById('tipPayBox').classList.add('show');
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
        btn.disabled = true; tipOut.textContent = 'Verifying payment on Base…';
        try {
          const res = await fetch('/api/v1/wall/claim', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ reservationId: tipReservation.reservationId, txHash }) });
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
