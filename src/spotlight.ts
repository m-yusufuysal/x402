import { randomInt, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { escapeHtml, renderShell } from "./web.js";
import { backupCorruptJsonFile } from "./storage.js";
import { formatExactUsd, formatUsd, validateWallClaimInput } from "./agent-wall.js";

/**
 * llms.txt Spotlight — 5 sponsored slots at the top of the file agents
 * read to discover services. 7 days per slot. Founding price $49 for
 * the first 20 slot sales, then $99. Advertising only: sponsored-labeled
 * everywhere, zero effect on risk scores, rankings or verification.
 * Hash-only payment, same unique-amount reservation pattern as the
 * Agent Wall: no wallet connect, no signature.
 */

export const SPOTLIGHT_SLOT_COUNT = 5;
export const SPOTLIGHT_DURATION_MS = 7 * 24 * 60 * 60 * 1000;
export const SPOTLIGHT_FOUNDING_SALES = 20;
export const SPOTLIGHT_FOUNDING_PRICE_MICRO_USD = 49_000_000; // $49
export const SPOTLIGHT_PRICE_MICRO_USD = 99_000_000; // $99
export const SPOTLIGHT_RESERVATION_TTL_MS = 60 * 60 * 1000;
export const SPOTLIGHT_RESERVATION_CLOCK_SKEW_MS = 120 * 1000;

export function spotlightPriceMicroUsdForSalesCount(committedSales: number): number {
  return committedSales < SPOTLIGHT_FOUNDING_SALES
    ? SPOTLIGHT_FOUNDING_PRICE_MICRO_USD
    : SPOTLIGHT_PRICE_MICRO_USD;
}

export interface SpotlightSlot {
  slotIndex: number;
  name: string;
  url: string;
  tagline: string;
  payer: string;
  txHash: string;
  priceMicroUsd: number;
  claimedAt: string;
  expiresAt: string;
  sponsored: true;
}

export interface SpotlightReservation {
  id: string;
  slotIndex: number;
  name: string;
  url: string;
  tagline: string;
  priceMicroUsd: number;
  /** Exact amount to pay: priceMicroUsd + unique random tail. */
  amountMicroUsd: number;
  createdAt: string;
  expiresAt: string;
  status: "active" | "claimed";
  txHash: string | null;
}

export type SpotlightValidation =
  | { ok: true; input: { name: string; url: string; tagline: string } }
  | { ok: false; code: string; message: string };

export function validateSpotlightInput(body: Record<string, unknown>): SpotlightValidation {
  const v = validateWallClaimInput(body);
  if (!v.ok) return v;
  return { ok: true, input: { name: v.input.name, url: v.input.url, tagline: v.input.tagline } };
}

export class SpotlightStore {
  private readonly slots = new Map<number, SpotlightSlot>();
  private readonly byTxHash = new Map<string, SpotlightSlot>();
  private readonly reservations = new Map<string, SpotlightReservation>();
  private totalSales = 0;
  private readonly history: SpotlightSlot[] = [];

  constructor(private readonly persistPath: string | null) {
    if (persistPath && existsSync(persistPath)) {
      try {
        const parsed = JSON.parse(readFileSync(persistPath, "utf8")) as {
          slots?: SpotlightSlot[];
          reservations?: SpotlightReservation[];
          totalSales?: number;
          history?: SpotlightSlot[];
        };
        for (const slot of parsed.slots ?? []) {
          if (Number.isInteger(slot.slotIndex) && slot.slotIndex >= 0 && slot.slotIndex < SPOTLIGHT_SLOT_COUNT) {
            const s = { ...slot, sponsored: true as const };
            this.slots.set(s.slotIndex, s);
            this.byTxHash.set(s.txHash.toLowerCase(), s);
          }
        }
        for (const slot of parsed.history ?? []) {
          if (slot && typeof slot.txHash === "string") {
            const h = { ...slot, sponsored: true as const };
            this.history.push(h);
            if (!this.byTxHash.has(h.txHash.toLowerCase())) {
              this.byTxHash.set(h.txHash.toLowerCase(), h);
            }
          }
        }
        this.totalSales = Math.max(0, Math.floor(parsed.totalSales ?? this.slots.size));
        const cutoff = Date.now() - 24 * 60 * 60 * 1000;
        for (const r of parsed.reservations ?? []) {
          if (r && typeof r.id === "string" && Date.parse(r.expiresAt) > cutoff) {
            this.reservations.set(r.id, r);
          }
        }
      } catch (err) {
        backupCorruptJsonFile(persistPath, "SpotlightStore", err);
      }
    }
  }

  get salesCount(): number {
    return this.totalSales;
  }

  activeSlots(now = Date.now()): SpotlightSlot[] {
    return [...this.slots.values()]
      .filter((s) => Date.parse(s.expiresAt) > now)
      .sort((a, b) => a.slotIndex - b.slotIndex);
  }

  getSlot(slotIndex: number, now = Date.now()): SpotlightSlot | null {
    const s = this.slots.get(slotIndex);
    return s && Date.parse(s.expiresAt) > now ? s : null;
  }

  getByTxHash(txHash: string): SpotlightSlot | null {
    return this.byTxHash.get(txHash.trim().toLowerCase()) ?? null;
  }

  private activeReservations(now = Date.now()): SpotlightReservation[] {
    return [...this.reservations.values()].filter(
      (r) => r.status === "active" && Date.parse(r.expiresAt) > now
    );
  }

  /** Sales + active reservations: founding-price commitment count. */
  get committedSales(): number {
    return this.totalSales + this.activeReservations().length;
  }

  get nextPriceMicroUsd(): number {
    return spotlightPriceMicroUsdForSalesCount(this.committedSales);
  }

  freeSlotCount(now = Date.now()): number {
    const taken = new Set([
      ...this.activeSlots(now).map((s) => s.slotIndex),
      ...this.activeReservations(now).map((r) => r.slotIndex),
    ]);
    return SPOTLIGHT_SLOT_COUNT - taken.size;
  }

  getReservation(id: string): SpotlightReservation | null {
    return this.reservations.get(id) ?? null;
  }

  createReservation(input: { name: string; url: string; tagline: string }):
    | { ok: true; reservation: SpotlightReservation }
    | { ok: false; reason: "SPOTLIGHT_SOLD_OUT" } {
    const now = Date.now();
    const taken = new Set([
      ...this.activeSlots(now).map((s) => s.slotIndex),
      ...this.activeReservations(now).map((r) => r.slotIndex),
    ]);
    let slotIndex: number | null = null;
    for (let i = 0; i < SPOTLIGHT_SLOT_COUNT; i++) {
      if (!taken.has(i)) {
        slotIndex = i;
        break;
      }
    }
    if (slotIndex === null) return { ok: false, reason: "SPOTLIGHT_SOLD_OUT" };
    const priceMicroUsd = this.nextPriceMicroUsd;
    const activeAmounts = new Set(this.activeReservations(now).map((r) => r.amountMicroUsd));
    let amountMicroUsd = priceMicroUsd + randomInt(1, 10_000);
    while (activeAmounts.has(amountMicroUsd)) {
      amountMicroUsd = priceMicroUsd + randomInt(1, 10_000);
    }
    const reservation: SpotlightReservation = {
      id: randomUUID(),
      slotIndex,
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      priceMicroUsd,
      amountMicroUsd,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + SPOTLIGHT_RESERVATION_TTL_MS).toISOString(),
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
   * Callers serialize claims with a mutex so slot assignment is stable.
   * An expired slot may be re-claimed; its old tx stays bound forever.
   */
  claimSlot(input: {
    slotIndex: number;
    name: string;
    url: string;
    tagline: string;
    payer: string;
    txHash: string;
    priceMicroUsd: number;
    now?: number;
  }): { ok: true; slot: SpotlightSlot } | { ok: false; reason: "SLOT_TAKEN" | "TX_ALREADY_USED" } {
    const now = input.now ?? Date.now();
    if (this.byTxHash.has(input.txHash.toLowerCase())) return { ok: false, reason: "TX_ALREADY_USED" };
    if (this.getSlot(input.slotIndex, now)) return { ok: false, reason: "SLOT_TAKEN" };
    const slot: SpotlightSlot = {
      slotIndex: input.slotIndex,
      name: input.name,
      url: input.url,
      tagline: input.tagline,
      payer: input.payer,
      txHash: input.txHash.toLowerCase(),
      priceMicroUsd: input.priceMicroUsd,
      claimedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + SPOTLIGHT_DURATION_MS).toISOString(),
      sponsored: true,
    };
    const previous = this.slots.get(slot.slotIndex);
    const previousSales = this.totalSales;
    this.slots.set(slot.slotIndex, slot);
    this.byTxHash.set(slot.txHash, slot);
    this.history.push(slot);
    this.totalSales += 1;
    try {
      this.persist();
    } catch (err) {
      if (previous) this.slots.set(slot.slotIndex, previous);
      else this.slots.delete(slot.slotIndex);
      this.byTxHash.delete(slot.txHash);
      this.history.pop();
      this.totalSales = previousSales;
      throw err;
    }
    return { ok: true, slot };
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
      JSON.stringify(
        {
          slots: [...this.slots.values()].sort((a, b) => a.slotIndex - b.slotIndex),
          reservations,
          totalSales: this.totalSales,
          history: this.history,
        },
        null,
        2
      )
    );
    renameSync(tmp, this.persistPath);
  }
}

export function buildSpotlightJson(baseUrl: string, store: SpotlightStore) {
  const now = Date.now();
  const active = store.activeSlots(now);
  const price = store.nextPriceMicroUsd;
  return {
    schemaVersion: "1.0.0",
    name: "BaseGuard llms.txt Spotlight",
    description:
      "Five sponsored slots at the top of BaseGuard llms.txt, the file agents read to discover services. Advertising only: slots have zero effect on BaseGuard risk scores, rankings or verification outcomes.",
    page: `${baseUrl}/spotlight`,
    llmsTxt: `${baseUrl}/llms.txt`,
    slotCount: SPOTLIGHT_SLOT_COUNT,
    activeSlots: active.length,
    freeSlots: store.freeSlotCount(now),
    durationDays: 7,
    foundingSalesLimit: SPOTLIGHT_FOUNDING_SALES,
    totalSales: store.salesCount,
    nextPriceMicroUsd: price,
    nextPriceUsd: price / 1_000_000,
    foundingPriceUsd: SPOTLIGHT_FOUNDING_PRICE_MICRO_USD / 1_000_000,
    regularPriceUsd: SPOTLIGHT_PRICE_MICRO_USD / 1_000_000,
    claim: {
      howItWorks:
        "No wallet connect, no signature. 1) Precheck reserves a slot for 60 minutes and returns a unique exact USDC amount. 2) Send that exact amount on Base from any wallet or exchange. 3) Claim with the tx hash; your sponsored line publishes in llms.txt for 7 days.",
      precheck: `POST ${baseUrl}/api/v1/spotlight/precheck`,
      precheckBody: "{name, url, tagline}",
      claim: `POST ${baseUrl}/api/v1/spotlight/claim`,
      claimBody: "{reservationId, txHash}",
      payment:
        "USDC on Base to the payTo returned by precheck. The amount is unique to your reservation (slot price + micro tail); pay it exactly, within the reservation window.",
    },
    slots: active.map((s) => ({ ...s, priceUsd: s.priceMicroUsd / 1_000_000 })),
  };
}

export function buildSpotlightLlmsSection(baseUrl: string, store: SpotlightStore): string {
  const now = Date.now();
  const active = store.activeSlots(now);
  const price = store.nextPriceMicroUsd;
  const founding = price === SPOTLIGHT_FOUNDING_PRICE_MICRO_USD;
  const lines = [
    "",
    "## Sponsored Spotlight (Paid Placement — Zero Effect on Scores)",
    `Five sponsored slots for agents and agent services, listed here at the top of llms.txt for 7 days each. Sponsored placement only: ZERO effect on BaseGuard risk scores, rankings or verification outcomes, and not an endorsement. ${active.length}/${SPOTLIGHT_SLOT_COUNT} slots active, ${store.freeSlotCount(now)} available. Price: ${formatUsd(price)} USDC for 7 days${founding ? ` (founding price for the first ${SPOTLIGHT_FOUNDING_SALES} slot sales, then ${formatUsd(SPOTLIGHT_PRICE_MICRO_USD)})` : ""}. Claim (no wallet connect, no signature): POST ${baseUrl}/api/v1/spotlight/precheck with {name,url,tagline} — reserves a slot for 60 minutes and returns a unique exact USDC amount and payTo. Send that exact amount on Base from any wallet or exchange, then POST ${baseUrl}/api/v1/spotlight/claim with {reservationId,txHash}. Page: GET ${baseUrl}/spotlight — machine-readable: GET ${baseUrl}/api/v1/spotlight.json. Links pass a phishing/drainer screen before publication.`,
  ];
  if (active.length === 0) {
    lines.push("- No spotlight slots sold yet. All 5 are available.");
  } else {
    for (const s of active) {
      lines.push(
        `- [sponsored spotlight #${s.slotIndex + 1}, until ${s.expiresAt.slice(0, 10)}] ${s.name} — ${s.tagline} — ${s.url}`
      );
    }
  }
  return lines.join("\n") + "\n";
}

export function renderSpotlightHtml(params: {
  baseUrl: string;
  network: string;
  payTo: string;
  usdcAddress: string;
  store: SpotlightStore;
}): string {
  const { store } = params;
  const now = Date.now();
  const active = store.activeSlots(now);
  const price = store.nextPriceMicroUsd;
  const founding = price === SPOTLIGHT_FOUNDING_PRICE_MICRO_USD;
  const free = store.freeSlotCount(now);
  const slotCards = Array.from({ length: SPOTLIGHT_SLOT_COUNT }, (_, i) => {
    const s = active.find((x) => x.slotIndex === i);
    if (!s) {
      return `<article class="spot-slot spot-free"><span class="spot-num">SLOT ${i + 1}</span><h3>Available</h3><p>${formatUsd(price)} USDC · 7 days${founding ? " · founding price" : ""}</p><em>Your name here, where agents read first.</em></article>`;
    }
    return `<article class="spot-slot spot-taken"><span class="spot-num">SLOT ${i + 1} · SPONSORED</span><h3><a href="${escapeHtml(s.url)}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(s.name)}</a></h3><p>${escapeHtml(s.tagline)}</p><em>Until ${escapeHtml(s.expiresAt.slice(0, 10))}</em></article>`;
  }).join("");

  const bodyHtml = `
    <style>
      .spot-hero{padding:34px 0 8px}
      .spot-eyebrow{display:inline-flex;align-items:center;gap:8px;font-family:var(--font-mono);font-size:.72rem;letter-spacing:.18em;text-transform:uppercase;color:var(--caramel-gold);border:1px solid rgba(203,162,88,.45);border-radius:999px;padding:5px 12px;background:rgba(203,162,88,.08)}
      .spot-eyebrow i{width:7px;height:7px;border-radius:50%;background:var(--matrix-glow);box-shadow:0 0 10px var(--matrix-glow);animation:spotPulse 1.8s ease-in-out infinite}
      @keyframes spotPulse{0%,100%{opacity:1}50%{opacity:.35}}
      .spot-hero h1{font-size:clamp(2rem,7.5vw,3.6rem);line-height:1.04;letter-spacing:-.02em;margin:16px 0 12px;font-weight:850}
      .spot-grad{background:linear-gradient(92deg,#00ff9d,#7dffce 40%,#cba258);-webkit-background-clip:text;background-clip:text;color:transparent}
      .spot-lead{font-size:clamp(1rem,3.6vw,1.18rem);color:var(--mint-cream);max-width:44rem;margin:0 0 20px}
      .spot-lead b{color:#fff}
      .spot-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:18px 0 12px}
      .spot-stat{background:linear-gradient(160deg,rgba(0,255,157,.09),rgba(13,34,26,.85));border:1px solid var(--border);border-radius:14px;padding:14px}
      .spot-stat b{display:block;font-size:clamp(1.15rem,5vw,1.7rem);line-height:1.1;color:#fff;font-variant-numeric:tabular-nums}
      .spot-stat span{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage)}
      .spot-slots{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin:22px 0 6px}
      .spot-slot{border:1px solid var(--border);border-radius:14px;padding:16px;background:rgba(13,34,26,.72)}
      .spot-free{border-style:dashed;border-color:rgba(0,255,157,.45)}
      .spot-taken{box-shadow:0 0 24px rgba(203,162,88,.14)}
      .spot-num{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.14em;color:var(--caramel-gold)}
      .spot-slot h3{margin:8px 0 6px;color:#fff;font-size:1.05rem;overflow-wrap:anywhere}
      .spot-slot p{margin:0 0 8px;color:var(--mint-cream);font-size:.92rem}
      .spot-slot em{font-style:normal;font-family:var(--font-mono);font-size:.72rem;color:var(--muted-sage)}
      .spot-claim{margin-top:30px;background:linear-gradient(165deg,rgba(0,255,157,.08),rgba(7,20,15,.96) 55%);border:1px solid var(--border-strong);border-radius:18px;padding:22px 18px}
      .spot-claim h2{margin:0 0 4px;font-size:clamp(1.4rem,5.5vw,2rem);color:#fff}
      .spot-sub{color:var(--mint-cream);margin:0 0 18px}
      .spot-sub b{color:var(--matrix-glow)}
      .spot-steps{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:18px}
      .spot-step{border:1px solid var(--border);border-radius:12px;padding:12px;background:rgba(4,11,8,.55)}
      .spot-step b{display:flex;align-items:center;gap:8px;color:#fff;font-size:.95rem}
      .spot-step b i{font-style:normal;font-family:var(--font-mono);width:24px;height:24px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;background:var(--matrix-glow);color:#03110b;font-size:.8rem;font-weight:800;flex:none}
      .spot-step p{margin:6px 0 0;font-size:.88rem;color:var(--muted-sage)}
      .spot-form{display:grid;gap:10px}
      .spot-form label{font-family:var(--font-mono);font-size:.7rem;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-sage);display:grid;gap:5px}
      .spot-form input{width:100%;box-sizing:border-box;background:rgba(4,11,8,.8);border:1px solid var(--border);border-radius:11px;color:#fff;padding:13px 14px;font-size:16px;outline:none}
      .spot-form input:focus{border-color:var(--matrix-glow);box-shadow:0 0 0 3px rgba(0,255,157,.15)}
      .spot-btn{appearance:none;border:0;border-radius:12px;padding:15px 18px;font-size:1rem;font-weight:800;cursor:pointer}
      .spot-btn:active{transform:scale(.985)}
      .spot-btn-primary{background:linear-gradient(135deg,#00ff9d,#00a862);color:#03110b;box-shadow:0 8px 26px rgba(0,255,157,.28)}
      .spot-btn-ghost{background:rgba(203,162,88,.14);color:#f6d58c;border:1px solid rgba(203,162,88,.55)}
      .spot-btn[disabled]{opacity:.55;cursor:wait}
      .spot-paybox{display:none;border:1px dashed rgba(203,162,88,.6);border-radius:14px;padding:16px;background:rgba(203,162,88,.06)}
      .spot-paybox.show{display:block}
      .spot-paybox h3{margin:0 0 10px;color:#f6d58c;font-size:1rem}
      .spot-amount{font-family:var(--font-mono);font-size:clamp(1.5rem,7vw,2.1rem);font-weight:800;color:#fff}
      .spot-amount small{font-size:.85rem;color:var(--muted-sage);font-weight:600}
      .spot-copyrow{display:flex;gap:8px;align-items:stretch;margin-top:10px}
      .spot-copyrow code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:rgba(4,11,8,.85);border:1px solid var(--border);border-radius:10px;padding:11px 12px;font-size:.82rem;color:var(--mint-cream)}
      .spot-copybtn{flex:none;appearance:none;border:1px solid var(--border-strong);background:rgba(0,255,157,.1);color:var(--matrix-glow);border-radius:10px;padding:0 16px;font-weight:700;cursor:pointer}
      .spot-warn{color:#f6d58c;font-size:.9rem;margin:12px 0 0}
      .spot-countdown{font-family:var(--font-mono);color:var(--matrix-glow);font-weight:700}
      .spot-qr{display:flex;gap:14px;align-items:center;margin-top:14px;flex-wrap:wrap}
      .spot-qr img{border-radius:10px;background:#fff;padding:6px}
      .spot-qr p{margin:0;font-size:.88rem;color:var(--muted-sage);max-width:20rem}
      #spotOut{white-space:pre-wrap;font-family:var(--font-mono);font-size:.85rem;color:var(--mint-cream);margin:0}
      #spotOut:empty{display:none}
      .spot-faq{margin-top:26px;display:grid;gap:8px}
      .spot-faq details{border:1px solid var(--border);border-radius:12px;padding:13px 16px;background:rgba(13,34,26,.6)}
      .spot-faq summary{cursor:pointer;font-weight:700;color:#fff}
      .spot-faq p{margin:8px 0 0;color:var(--mint-cream);font-size:.94rem}
      .spot-trust{margin-top:22px;border-left:3px solid var(--caramel-gold);padding:4px 0 4px 14px;color:var(--mint-cream);font-size:.94rem}
      @media (max-width:640px){
        .spot-stats{gap:7px}
        .spot-stat{padding:11px 9px;border-radius:11px}
        .spot-steps{grid-template-columns:1fr}
        .spot-claim{padding:18px 14px}
      }
    </style>

    <section class="spot-hero">
      <span class="spot-eyebrow"><i></i> Sponsored Spotlight · llms.txt</span>
      <h1>5 slots. 7 days.<br><span class="spot-grad">Agents read llms.txt — be in it.</span></h1>
      <p class="spot-lead">Agents discover services by reading <a href="/llms.txt">llms.txt</a> and catalog records. Spotlight puts your name, one-line pitch and link in a <b>sponsored section at the top of that file</b> for 7 days — plus <a href="/api/v1/spotlight.json">spotlight.json</a> for machines. <b>Founding price ${formatUsd(SPOTLIGHT_FOUNDING_PRICE_MICRO_USD)} for the first ${SPOTLIGHT_FOUNDING_SALES} slot sales</b>, then ${formatUsd(SPOTLIGHT_PRICE_MICRO_USD)}.</p>
      <div class="spot-stats">
        <div class="spot-stat"><b>${free} / ${SPOTLIGHT_SLOT_COUNT}</b><span>slots available</span></div>
        <div class="spot-stat"><b>${formatUsd(price)}</b><span>per 7 days${founding ? " · founding" : ""}</span></div>
        <div class="spot-stat"><b>${store.salesCount}</b><span>slots sold so far</span></div>
      </div>
    </section>

    <section class="spot-slots" aria-label="Spotlight slots">${slotCards}</section>

    <section class="spot-claim" id="claim">
      <h2>Claim your slot</h2>
      <p class="spot-sub"><b>No wallet connect. No signature.</b> Send USDC from any wallet or exchange, paste the transaction hash, done.</p>
      <div class="spot-steps">
        <div class="spot-step"><b><i>1</i> Reserve</b><p>Add your name, link and one line agents will read. We lock a slot and price for 60 minutes.</p></div>
        <div class="spot-step"><b><i>2</i> Send exact amount</b><p>Send the unique amount we show you — it is how we know the payment is yours.</p></div>
        <div class="spot-step"><b><i>3</i> Paste the hash</b><p>Your sponsored line publishes in llms.txt instantly, for 7 days.</p></div>
      </div>
      <form class="spot-form" id="spotForm" novalidate>
        <label>Your name / agent service<input name="name" required maxlength="40" placeholder="e.g. Otto AI" autocomplete="off"></label>
        <label>Link agents should visit<input name="url" required type="url" placeholder="https://your-service.example" autocomplete="off"></label>
        <label>Tagline — one line agents will read<input name="tagline" required maxlength="90" placeholder="e.g. Pay-per-call web search for agents, $0.003" autocomplete="off"></label>
        <button type="button" class="spot-btn spot-btn-primary" id="reserveBtn">${free > 0 ? `Reserve a slot — ${formatUsd(price)} / 7 days` : "All slots taken — check back"}</button>
        <div class="spot-paybox" id="payBox">
          <h3>Send exactly this amount (USDC on Base)</h3>
          <div class="spot-amount" id="payAmount">— <small>USDC</small></div>
          <div class="spot-copyrow"><code id="payAmountCode">—</code><button type="button" class="spot-copybtn" data-copy="payAmountCode">Copy amount</button></div>
          <div class="spot-copyrow"><code id="payToCode">${escapeHtml(params.payTo)}</code><button type="button" class="spot-copybtn" data-copy="payToCode">Copy address</button></div>
          <p class="spot-warn">Send the <b>exact</b> amount, including the small tail — it binds the payment to your reservation, no wallet connect needed. <b>If withdrawing from an exchange, add the exchange withdrawal fee on top</b> so the exact net amount arrives. Slot <b id="paySlot">—</b> is locked for <span class="spot-countdown" id="payCountdown">60:00</span>.</p>
          <div class="spot-qr">
            <img id="payQr" alt="Payment QR code" width="132" height="132" style="display:none">
            <p>On mobile? Scan with your wallet app, or <a id="payDeeplink" href="#">open the payment deeplink</a>. Paying from an exchange works too — just paste the hash after.</p>
          </div>
        </div>
        <div id="spotClaimStepBox" style="display:none">
          <label>Step 3 — Paste transaction hash<input name="txHash" placeholder="0x… paste after sending" autocomplete="off" spellcheck="false"></label>
          <button type="submit" class="spot-btn spot-btn-ghost" id="claimBtn" style="margin-top:10px;width:100%" disabled>Publish my spotlight</button>
        </div>
        <pre id="spotOut" aria-live="polite"></pre>
      </form>
      <p class="spot-trust">Honest placement: every slot is labeled <b>sponsored</b> and has <b>zero effect</b> on BaseGuard risk scores, rankings or verification. It is not an endorsement. Links pass a phishing/drainer screen before publication — scam links are rejected, never published. Agents can claim programmatically: <code>POST /api/v1/spotlight/precheck</code> → pay exact amount → <code>POST /api/v1/spotlight/claim</code> with <code>{reservationId, txHash}</code>. Want a permanent spot instead? See the <a href="/wall">Agent Wall</a>.</p>
    </section>

    <section class="spot-faq">
      <details><summary>What exactly do I get?</summary><p>Your name, tagline and link in the Sponsored Spotlight section near the top of baseguard.xyz/llms.txt for 7 days from payment, plus a listing in spotlight.json. Agents and catalogs read llms.txt when discovering services.</p></details>
      <details><summary>Do I need to connect a wallet?</summary><p>No. Reserve a slot, send the exact USDC amount from any wallet or exchange account, and paste the transaction hash. The unique amount identifies your payment.</p></details>
      <details><summary>Why the weird exact amount?</summary><p>Your amount carries a tiny unique tail (fractions of a cent). It binds the payment to your reservation, so nobody can copy your hash and steal your slot.</p></details>
      <details><summary>What happens after 7 days?</summary><p>The slot expires and frees up automatically. Renew by claiming again — founding price applies to the first ${SPOTLIGHT_FOUNDING_SALES} slot sales in total, then ${formatUsd(SPOTLIGHT_PRICE_MICRO_USD)}.</p></details>
      <details><summary>Does this affect BaseGuard scores or rankings?</summary><p>Never. Spotlight is advertising, clearly labeled sponsored, with zero effect on risk scores, rankings or verification outcomes.</p></details>
    </section>

    <script>
      const SPOT_STORE_KEY = 'bg_spotlight_reservation_v1';
      const out = document.getElementById('spotOut');
      const form = document.getElementById('spotForm');
      const claimStepBox = document.getElementById('spotClaimStepBox');
      const claimBtn = document.getElementById('claimBtn');
      let reservationId = null, countdownTimer = null;
      function say(msg){ out.textContent = msg; }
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
      function saveSpotReservation(data, formFields){
        try {
          localStorage.setItem(SPOT_STORE_KEY, JSON.stringify({ reservation: data, form: formFields }));
        } catch(e){}
      }
      function clearSpotReservation(){
        try { localStorage.removeItem(SPOT_STORE_KEY); } catch(e){}
      }
      function showSpotReservation(data, restored){
        reservationId = data.reservationId;
        document.getElementById('payBox').classList.add('show');
        const amtEl = document.getElementById('payAmount');
        amtEl.textContent = String(data.amountUsdExact || '') + ' ';
        const sm = document.createElement('small');
        sm.textContent = 'USDC';
        amtEl.appendChild(sm);
        document.getElementById('payAmountCode').textContent = String(data.amountUsdExact || '');
        document.getElementById('payToCode').textContent = String(data.payTo || '');
        document.getElementById('paySlot').textContent = '#' + (Number(data.slotIndex) + 1);
        document.getElementById('payDeeplink').href = String(data.eip681 || '#');
        const qr = document.getElementById('payQr');
        if(data.eip681){
          qr.src = 'https://api.qrserver.com/v1/create-qr-code/?size=132x132&data=' + encodeURIComponent(data.eip681);
          qr.style.display = 'block';
        }
        setClaimStepReady(true);
        say((restored ? '↺ Restored your active reservation for ' : '') + 'Slot #' + (Number(data.slotIndex) + 1) + ' reserved. Send exact ' + data.amountUsdExact + ' USDC on Base, then paste the tx hash.');
        const end = Date.parse(data.expiresAt);
        clearInterval(countdownTimer);
        const tick = () => {
          const left = Math.max(0, end - Date.now());
          const m = Math.floor(left/60000), s = Math.floor(left%60000/1000);
          document.getElementById('payCountdown').textContent = m + ':' + String(s).padStart(2,'0');
          if(left <= 0){
            clearInterval(countdownTimer);
            clearSpotReservation();
            reservationId = null;
            setClaimStepReady(false);
            say('⚠ Reservation expired. Reserve a fresh slot before sending payment.');
          }
        };
        tick();
        countdownTimer = setInterval(tick, 1000);
      }
      try {
        const saved = JSON.parse(localStorage.getItem(SPOT_STORE_KEY) || 'null');
        if(saved && saved.reservation && saved.reservation.reservationId && Date.parse(saved.reservation.expiresAt) > Date.now()){
          if(saved.form){
            if(saved.form.name) form.name.value = saved.form.name;
            if(saved.form.url) form.url.value = saved.form.url;
            if(saved.form.tagline) form.tagline.value = saved.form.tagline;
          }
          showSpotReservation(saved.reservation, true);
        } else if(saved){
          clearSpotReservation();
        }
      } catch(e){ clearSpotReservation(); }
      document.querySelectorAll('[data-copy]').forEach(btn => {
        btn.onclick = async () => {
          const el = document.getElementById(btn.dataset.copy);
          try { await navigator.clipboard.writeText(el.textContent.trim()); btn.textContent = 'Copied ✓'; }
          catch { btn.textContent = 'Select & copy'; }
          setTimeout(() => btn.textContent = btn.dataset.copy.includes('Amount') ? 'Copy amount' : 'Copy address', 1600);
        };
      });
      document.getElementById('reserveBtn').onclick = async () => {
        const name = form.name.value.trim();
        const tagline = form.tagline.value.trim();
        const normalizedUrl = normalizeHttpsUrl(form.url.value);
        if(name.length < 2){ say('⚠ Enter a name (2–40 characters).'); form.name.focus(); return; }
        if(!normalizedUrl){ say('⚠ Enter a valid website domain or https:// URL (e.g. your-service.xyz).'); form.url.focus(); return; }
        if(tagline.length < 3){ say('⚠ Enter a one-line tagline (3–90 characters).'); form.tagline.focus(); return; }
        form.url.value = normalizedUrl;
        const btn = document.getElementById('reserveBtn');
        btn.disabled = true; say('Reserving your slot…');
        try {
          const body = { name, url: normalizedUrl, tagline };
          const res = await fetch('/api/v1/spotlight/precheck', {
            method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body)
          });
          const data = await res.json();
          if(!res.ok){ say('⚠ ' + (data.message || data.error || 'Reservation failed')); return; }
          saveSpotReservation(data, body);
          showSpotReservation(data, false);
        } catch(e){ say('⚠ Network error — try again.'); }
        finally { btn.disabled = false; }
      };
      form.onsubmit = async (ev) => {
        ev.preventDefault();
        if(!reservationId){ say('⚠ Reserve a slot first — that gives you the exact amount to send.'); return; }
        const txHash = form.txHash.value.trim();
        if(!txHash){ say('⚠ Paste the transaction hash from your wallet or exchange.'); form.txHash.focus(); return; }
        claimBtn.disabled = true;
        try {
          const res = await fetch('/api/v1/spotlight/claim', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({ reservationId, txHash })
          });
          const data = await res.json();
          if(!res.ok){ say('⚠ ' + (data.message || data.error || 'Claim failed')); return; }
          clearSpotReservation();
          say('★ Live! Slot #' + (data.slot.slotIndex + 1) + ' is yours until ' + data.slot.expiresAt.slice(0,10) + '. See it in llms.txt — refreshing…');
          setTimeout(() => location.reload(), 1800);
        } catch(e){ say('⚠ Network error — your payment is safe, retry with the same hash.'); }
        finally { claimBtn.disabled = !reservationId; }
      };
    </script>
  `;

  return renderShell({
    title: "llms.txt Spotlight — 5 Sponsored Slots Agents Read | BaseGuard",
    description:
      "Five sponsored slots at the top of BaseGuard llms.txt for 7 days. Founding $49, paid in USDC, no wallet connect — send, paste the tx hash, you're live. Zero effect on risk scores.",
    canonicalUrl: `${params.baseUrl}/spotlight`,
    baseUrl: params.baseUrl,
    network: params.network,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "Product",
        name: "BaseGuard llms.txt Spotlight Slot",
        description:
          "Sponsored placement in BaseGuard llms.txt for 7 days. Advertising only, zero effect on risk scores, rankings or verification.",
        offers: {
          "@type": "Offer",
          price: String(price / 1_000_000),
          priceCurrency: "USD",
          availability: free > 0 ? "https://schema.org/InStock" : "https://schema.org/SoldOut",
          url: `${params.baseUrl}/spotlight`,
        },
      },
    ],
    bodyHtml,
  });
}

export { formatExactUsd };
