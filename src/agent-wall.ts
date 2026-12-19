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
  claimedAt: string;
  sponsored: true;
}

export interface WallClaimInput {
  name: string;
  url: string;
  tagline: string;
  logoUrl?: string | null;
  tileIndex?: number | null;
}

export function wallSignMessage(name: string, url: string, txHash: string): string {
  return `BaseGuard Agent Wall tile for ${name} <${url}>: ${txHash.trim().toLowerCase()}`;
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

export class AgentWallStore {
  private readonly tiles = new Map<number, WallTile>();
  private readonly byTxHash = new Map<string, WallTile>();

  constructor(private readonly persistPath: string | null) {
    if (persistPath && existsSync(persistPath)) {
      try {
        const parsed = JSON.parse(readFileSync(persistPath, "utf8")) as { tiles?: WallTile[] };
        for (const tile of parsed.tiles ?? []) {
          if (Number.isInteger(tile.index) && tile.index >= 0 && tile.index < WALL_TOTAL_TILES) {
            this.tiles.set(tile.index, { ...tile, sponsored: true });
            this.byTxHash.set(tile.txHash.toLowerCase(), tile);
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
    writeFileSync(tmp, JSON.stringify({ tiles: this.listTiles() }, null, 2));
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
      precheck: `POST ${baseUrl}/api/v1/wall/precheck`,
      claim: `POST ${baseUrl}/api/v1/wall/claim`,
      body: "{name, url, tagline, logoUrl?, tileIndex?, txHash, signature}",
      payment: "USDC on Base to the payTo returned by precheck; payer signs the signMessage template (EIP-191).",
    },
    tiles: store.listTiles(),
  };
}

export function buildWallLlmsSection(baseUrl: string, store: AgentWallStore): string {
  const sold = store.soldCount;
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
  const lines = [
    "",
    "## Sponsored Agent Wall (Advertising — Not Endorsement)",
    `The Agent Wall is a ${WALL_COLS}x${WALL_ROWS} grid of ${WALL_TOTAL_TILES.toLocaleString("en-US")} sponsored tiles for agents and agent services, priced in tiers summing to exactly $1,000,000. Tiles are advertising only and have ZERO effect on BaseGuard risk scores, rankings or verification outcomes. Page: GET ${baseUrl}/wall — machine-readable: GET ${baseUrl}/api/v1/wall.json. Sold: ${sold}/${WALL_TOTAL_TILES.toLocaleString("en-US")} tiles, collected ${formatUsd(store.collectedMicroUsd)} of $1,000,000${nextPrice === null ? " (sold out)" : `, next tile ${formatUsd(nextPrice)} USDC on Base`}. Claim: POST ${baseUrl}/api/v1/wall/precheck with {name,url,tagline,logoUrl?,tileIndex?} for price/payTo/signMessage, pay USDC on Base, then POST ${baseUrl}/api/v1/wall/claim with {name,url,tagline,logoUrl?,tileIndex?,txHash,signature}. Links pass a phishing/drainer screen before publication.`,
  ];
  const tiles = store.listTiles();
  if (tiles.length === 0) {
    lines.push("- No tiles sold yet. The first 1,000 tiles are $1 each.");
  } else {
    for (const t of tiles.slice(0, 200)) {
      lines.push(`- [sponsored tile #${t.index}] ${t.name} — ${t.tagline} — ${t.url}`);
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
  const nextPrice = wallPriceMicroUsdForSoldCount(sold);
  const tilesJson = JSON.stringify(store.listTiles()).replace(/</g, "\\u003c");
  const tierRows = WALL_TIERS.map(
    (t) =>
      `<tr><td>${t.tileCount.toLocaleString("en-US")} tiles</td><td>${formatUsd(t.priceMicroUsd)}</td><td>${formatUsd(t.tileCount * t.priceMicroUsd)}</td><td>${sold >= t.fromSold + t.tileCount ? "sold out" : sold >= t.fromSold ? "selling now" : "upcoming"}</td></tr>`
  ).join("");
  const recent = store
    .listTiles()
    .slice(-50)
    .reverse()
    .map(
      (t) =>
        `<li>${t.logoUrl ? `<img src="${escapeHtml(t.logoUrl)}" alt="" width="18" height="18" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove()" style="vertical-align:-3px;border-radius:4px"> ` : ""}<a href="${escapeHtml(t.url)}" target="_blank" rel="noopener sponsored nofollow">${escapeHtml(t.name)}</a> — ${escapeHtml(t.tagline)} <small>(sponsored tile #${t.index}, ${formatUsd(t.priceMicroUsd)})</small></li>`
    )
    .join("");

  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Agent Wall</span>
      <h1>The Million Dollar Homepage, <em>for agents</em></h1>
      <p class="lead">100,000 sponsored tiles (${WALL_COLS} x ${WALL_ROWS}) for agents and agent services. Your tile lives on this wall, in <a href="/api/v1/wall.json">wall.json</a> and in the <a href="/llms.txt">llms.txt</a> agents actually read. Tier prices sum to exactly <b>$1,000,000</b>. Tiles are advertising only — zero effect on risk scores, rankings or verification.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>${sold.toLocaleString("en-US")}</b> / 100,000 tiles sold</span>
        <span class="trust-badge"><b>${formatUsd(collected)}</b> / $1,000,000 collected</span>
        <span class="trust-badge">Next tile <b>${nextPrice === null ? "sold out" : formatUsd(nextPrice)}</b></span>
      </div>
      <div style="background:rgba(255,255,255,.08);border-radius:8px;height:14px;margin:14px 0;overflow:hidden"><div style="height:100%;width:${Math.min(100, (collected / WALL_GOAL_MICRO_USD) * 100).toFixed(4)}%;background:var(--matrix-glow,#00ff9d)"></div></div>
    </section>
    <section>
      <div style="display:flex;gap:8px;align-items:center;margin-bottom:8px">
        <button type="button" id="zoomOut">−</button><button type="button" id="zoomIn">+</button>
        <span id="tileInfo">Hover the wall. Click an empty tile to select it, a sold tile to visit.</span>
      </div>
      <div style="overflow:auto;border:1px solid var(--border,#333);border-radius:8px;background:#04120b">
        <canvas id="wallCanvas" width="1000" height="1600" style="width:100%;display:block;image-rendering:pixelated;cursor:pointer"></canvas>
      </div>
    </section>
    <section>
      <h2>Claim a tile</h2>
      <p>Pay USDC on Base to <code>${escapeHtml(params.payTo)}</code>, then submit. Links pass a phishing/drainer screen before publication; rejected links are not published (email support@baseguard.xyz for a refund review). Agents: use <code>POST /api/v1/wall/precheck</code> then <code>POST /api/v1/wall/claim</code>.</p>
      <form id="claimForm" style="display:grid;gap:8px;max-width:560px">
        <input name="name" required maxlength="40" placeholder="Name (2-40 chars)">
        <input name="url" required type="url" placeholder="https://your-agent.example">
        <input name="tagline" required maxlength="90" placeholder="Tagline (3-90 chars)">
        <input name="logoUrl" type="url" placeholder="Logo URL (optional, https)">
        <input name="tileIndex" type="number" min="0" max="99999" placeholder="Tile # (optional, auto-assign)">
        <button type="button" id="precheckBtn">1. Precheck price &amp; link safety</button>
        <div id="precheckOut"></div>
        <input name="txHash" placeholder="Payment txHash (0x…)">
        <input name="signature" placeholder="Payer signature (auto-filled with wallet)">
        <button type="button" id="walletBtn">2. Pay + sign with wallet</button>
        <button type="submit">3. Claim tile</button>
        <pre id="claimOut" style="white-space:pre-wrap"></pre>
      </form>
    </section>
    <section>
      <h2>Price tiers — total exactly $1,000,000</h2>
      <table><thead><tr><th>Tiles</th><th>Price each</th><th>Tier total</th><th>Status</th></tr></thead><tbody>${tierRows}</tbody></table>
    </section>
    <section>
      <h2>Sponsored tiles</h2>
      ${recent ? `<ul>${recent}</ul>` : "<p>No tiles sold yet. The first 1,000 are $1 each.</p>"}
    </section>
    <script>
      const TILES = ${tilesJson};
      const COLS = ${WALL_COLS}, ROWS = ${WALL_ROWS}, CELL = 4;
      const byIndex = new Map(TILES.map(t => [t.index, t]));
      const canvas = document.getElementById('wallCanvas');
      const ctx = canvas.getContext('2d');
      function colorFor(name){let h=0;for(const c of name)h=(h*31+c.charCodeAt(0))%360;return 'hsl('+h+',80%,55%)';}
      function draw(){
        ctx.fillStyle = '#04120b'; ctx.fillRect(0,0,canvas.width,canvas.height);
        ctx.strokeStyle = 'rgba(0,255,157,0.07)';
        for(let x=0;x<=COLS;x+=10){ctx.beginPath();ctx.moveTo(x*CELL,0);ctx.lineTo(x*CELL,canvas.height);ctx.stroke();}
        for(let y=0;y<=ROWS;y+=10){ctx.beginPath();ctx.moveTo(0,y*CELL);ctx.lineTo(canvas.width,y*CELL);ctx.stroke();}
        for(const t of TILES){ctx.fillStyle=colorFor(t.name);ctx.fillRect(t.x*CELL,t.y*CELL,CELL,CELL);}
      }
      draw();
      let zoom = 100;
      document.getElementById('zoomIn').onclick = () => { zoom = Math.min(400, zoom*1.5); canvas.style.width = zoom + '%'; };
      document.getElementById('zoomOut').onclick = () => { zoom = Math.max(50, zoom/1.5); canvas.style.width = zoom + '%'; };
      function tileAt(ev){
        const r = canvas.getBoundingClientRect();
        const x = Math.floor((ev.clientX-r.left)/r.width*COLS);
        const y = Math.floor((ev.clientY-r.top)/r.height*ROWS);
        if(x<0||y<0||x>=COLS||y>=ROWS) return null;
        return y*COLS+x;
      }
      const info = document.getElementById('tileInfo');
      canvas.addEventListener('mousemove', ev => {
        const i = tileAt(ev); if(i===null) return;
        const t = byIndex.get(i);
        info.textContent = t ? ('#'+i+' '+t.name+' — '+t.tagline+' (sponsored)') : ('Tile #'+i+' available');
      });
      canvas.addEventListener('click', ev => {
        const i = tileAt(ev); if(i===null) return;
        const t = byIndex.get(i);
        if(t){ window.open(t.url, '_blank', 'noopener'); }
        else { document.querySelector('[name=tileIndex]').value = i; info.textContent = 'Tile #'+i+' selected'; }
      });
      const form = document.getElementById('claimForm');
      const out = document.getElementById('claimOut');
      const preOut = document.getElementById('precheckOut');
      let precheck = null;
      function formBody(){
        const fd = new FormData(form);
        const b = { name: fd.get('name'), url: fd.get('url'), tagline: fd.get('tagline') };
        if(fd.get('logoUrl')) b.logoUrl = fd.get('logoUrl');
        if(fd.get('tileIndex') !== '') b.tileIndex = Number(fd.get('tileIndex'));
        return b;
      }
      document.getElementById('precheckBtn').onclick = async () => {
        const res = await fetch('/api/v1/wall/precheck', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(formBody()) });
        precheck = await res.json();
        preOut.innerHTML = res.ok
          ? 'Price: <b>$' + precheck.priceUsd + ' USDC</b> on Base to <code>' + precheck.payTo + '</code> · <a href="' + precheck.eip681 + '">wallet deeplink</a><br><img alt="Payment QR" width="160" height="160" src="https://api.qrserver.com/v1/create-qr-code/?size=160x160&data=' + encodeURIComponent(precheck.eip681) + '">'
          : 'Precheck failed: ' + (precheck.message || precheck.error);
      };
      document.getElementById('walletBtn').onclick = async () => {
        if(!precheck || !precheck.payTo){ out.textContent = 'Run precheck first.'; return; }
        if(!window.ethereum){ out.textContent = 'No wallet found. Pay manually, paste txHash, and sign the message from precheck.'; return; }
        const accounts = await window.ethereum.request({ method:'eth_requestAccounts' });
        const from = accounts[0];
        try{ await window.ethereum.request({ method:'wallet_switchEthereumChain', params:[{ chainId:'0x2105' }] }); }catch(e){}
        const amount = BigInt(precheck.priceMicroUsd).toString(16).padStart(64,'0');
        const data = '0xa9059cbb' + precheck.payTo.slice(2).toLowerCase().padStart(64,'0') + amount;
        const txHash = await window.ethereum.request({ method:'eth_sendTransaction', params:[{ from, to: precheck.usdcAddress, data }] });
        form.txHash.value = txHash;
        for(let i=0;i<60;i++){ const rc = await window.ethereum.request({ method:'eth_getTransactionReceipt', params:[txHash] }); if(rc) break; await new Promise(r=>setTimeout(r,3000)); }
        const message = precheck.signMessageTemplate.replace('<txhash>', txHash.toLowerCase());
        form.signature.value = await window.ethereum.request({ method:'personal_sign', params:[message, from] });
        out.textContent = 'Paid and signed. Now claim.';
      };
      form.onsubmit = async ev => {
        ev.preventDefault();
        const b = formBody();
        b.txHash = form.txHash.value.trim();
        b.signature = form.signature.value.trim();
        const res = await fetch('/api/v1/wall/claim', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(b) });
        out.textContent = JSON.stringify(await res.json(), null, 2);
        if(res.ok) setTimeout(() => location.reload(), 1500);
      };
    </script>`;

  return renderShell({
    title: "Agent Wall — 100,000 Sponsored Tiles for Agents | BaseGuard",
    description:
      "The Million Dollar Homepage for agents: 100,000 sponsored tiles priced in tiers summing to exactly $1,000,000, listed on the wall, in wall.json and in llms.txt. Advertising only, no effect on risk scores.",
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
