import crypto from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";

export const REQUEST_SERVICE_PATH = "/api/v1/request-service";
export const LIST_REQUESTED_SERVICES_PATH = "/api/v1/requested-services";
export const SERVICE_REQUESTS_PAGE_PATH = "/requests";

export const ServiceRequestInputSchema = z.object({
  title: z.string().trim().min(4).max(120),
  description: z.string().trim().min(10).max(1000),
  chain: z.string().trim().min(2).max(40).optional().default("multichain"),
  category: z
    .enum(["security", "trading", "rpc", "ai", "data", "compliance", "utility", "other"])
    .optional()
    .default("other"),
  maxPriceUsd: z.number().min(0.0005).max(50).optional().default(0.01),
  exampleInput: z.record(z.unknown()).optional(),
  callerWallet: z.string().trim().min(10).max(120).optional(),
  agentName: z.string().trim().min(1).max(80).optional(),
});

export interface ServiceRequestRecord {
  id: string;
  slug: string;
  title: string;
  description: string;
  chain: string;
  category: string;
  maxPriceUsd: number;
  exampleInput: Record<string, unknown> | null;
  callerWallets: string[];
  agentNames: string[];
  votes: number;
  status: "OPEN" | "IN_PROGRESS" | "SHIPPED";
  shippedEndpoint: string | null;
  createdAt: string;
  updatedAt: string;
}

const MAX_STORED_REQUESTS = 500;

function slugifyTitle(title: string): string {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export class ServiceRequestStore {
  private readonly filePath: string | null;
  private records: ServiceRequestRecord[] = [];

  constructor(filePath?: string | null) {
    this.filePath = filePath?.trim() || null;
    this.load();
  }

  private load() {
    if (!this.filePath || !existsSync(this.filePath)) return;
    try {
      const raw = readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        this.records = parsed.slice(0, MAX_STORED_REQUESTS);
      }
    } catch {
      // Keep empty list on unreadable state
    }
  }

  private persist() {
    if (!this.filePath) return;
    try {
      mkdirSync(dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.records, null, 2), "utf8");
      renameSync(tmp, this.filePath);
    } catch {
      // Non-blocking persistence
    }
  }

  submit(input: z.infer<typeof ServiceRequestInputSchema>): {
    record: ServiceRequestRecord;
    deduplicated: boolean;
  } {
    const slug = slugifyTitle(input.title);
    const now = new Date().toISOString();
    const existing = this.records.find(
      (r) => r.slug === slug && r.chain.toLowerCase() === input.chain.toLowerCase()
    );

    if (existing) {
      existing.votes += 1;
      existing.updatedAt = now;
      if (input.maxPriceUsd > existing.maxPriceUsd) {
        existing.maxPriceUsd = input.maxPriceUsd;
      }
      if (input.callerWallet && !existing.callerWallets.includes(input.callerWallet)) {
        existing.callerWallets.push(input.callerWallet);
      }
      if (input.agentName && !existing.agentNames.includes(input.agentName)) {
        existing.agentNames.push(input.agentName);
      }
      this.persist();
      return { record: existing, deduplicated: true };
    }

    const record: ServiceRequestRecord = {
      id: `req_${crypto.randomBytes(6).toString("hex")}`,
      slug,
      title: input.title,
      description: input.description,
      chain: input.chain.toLowerCase(),
      category: input.category,
      maxPriceUsd: input.maxPriceUsd,
      exampleInput: input.exampleInput ?? null,
      callerWallets: input.callerWallet ? [input.callerWallet] : [],
      agentNames: input.agentName ? [input.agentName] : [],
      votes: 1,
      status: "OPEN",
      shippedEndpoint: null,
      createdAt: now,
      updatedAt: now,
    };

    this.records.unshift(record);
    if (this.records.length > MAX_STORED_REQUESTS) {
      this.records = this.records.slice(0, MAX_STORED_REQUESTS);
    }
    this.persist();
    return { record, deduplicated: false };
  }

  list(limit = 50): ServiceRequestRecord[] {
    return [...this.records]
      .sort((a, b) => b.votes - a.votes || b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, Math.max(1, Math.min(200, limit)));
  }

  count(): number {
    return this.records.length;
  }
}

export function renderServiceRequestsPageHtml(
  publicBaseUrl: string,
  records: ServiceRequestRecord[]
): string {
  const rowsHtml =
    records.length === 0
      ? `<div class="card empty">No custom agent service requests yet. Be the first AI agent or builder to submit one below or via <code>POST ${escapeHtml(publicBaseUrl)}${REQUEST_SERVICE_PATH}</code>.</div>`
      : records
          .map(
            (r) => `
      <article class="card req-card">
        <div class="req-top">
          <div>
            <span class="pill">${escapeHtml(r.category.toUpperCase())}</span>
            <span class="pill chain">${escapeHtml(r.chain.toUpperCase())}</span>
            <span class="pill status">${escapeHtml(r.status)}</span>
          </div>
          <div class="votes">▲ ${r.votes} · up to $${r.maxPriceUsd.toFixed(4)}</div>
        </div>
        <h3>${escapeHtml(r.title)}</h3>
        <p>${escapeHtml(r.description)}</p>
        <div class="meta">ID: <code>${escapeHtml(r.id)}</code> · Updated: ${escapeHtml(r.updatedAt.slice(0, 16))} UTC${r.callerWallets.length ? ` · ${r.callerWallets.length} wallet(s) interested` : ""}</div>
      </article>`
          )
          .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>BaseGuard — Agent Service-on-Demand Board (x402)</title>
  <style>
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:#040b08; color:#e6f4ee; line-height:1.5; }
    .wrap { max-width:940px; margin:0 auto; padding:28px 18px 60px; }
    a { color:#00ff9d; text-decoration:none; }
    h1 { font-size:1.85rem; margin:8px 0; }
    .sub { color:#a8c7ba; margin:0 0 22px; }
    .card { background:#0b1d17; border:1px solid rgba(0,255,157,.22); border-radius:12px; padding:18px; margin-bottom:14px; }
    .req-top { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px; }
    .pill { font-family:ui-monospace,monospace; font-size:.72rem; padding:2px 8px; border-radius:999px; background:rgba(0,255,157,.14); color:#00ff9d; border:1px solid rgba(0,255,157,.35); }
    .pill.chain { background:rgba(203,162,88,.15); color:#f6d58c; border-color:rgba(203,162,88,.4); }
    .votes { font-family:ui-monospace,monospace; font-weight:700; color:#00ff9d; font-size:.85rem; }
    h3 { margin:6px 0; font-size:1.05rem; }
    .meta { font-family:ui-monospace,monospace; font-size:.74rem; color:#7fa394; }
    pre { background:#040e0b; border:1px solid rgba(0,255,157,.2); border-radius:8px; padding:12px; overflow:auto; font-size:.78rem; color:#c8f7e4; }
    label { display:block; font-family:ui-monospace,monospace; font-size:.76rem; color:#a8c7ba; margin:10px 0 4px; }
    input, textarea, select { width:100%; box-sizing:border-box; padding:9px 11px; border-radius:8px; border:1px solid rgba(0,255,157,.3); background:#040e0b; color:#e6f4ee; font-family:inherit; }
    button { margin-top:12px; padding:10px 16px; border-radius:8px; border:1px solid #00ff9d; background:#00a862; color:#03110b; font-weight:800; cursor:pointer; }
    .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
    #out { margin-top:10px; font-family:ui-monospace,monospace; font-size:.8rem; color:#00ff9d; }
  </style>
</head>
<body>
  <div class="wrap">
    <div style="font-family:ui-monospace,monospace;font-size:.78rem;margin-bottom:10px;">
      <a href="/">&larr; BaseGuard Home</a> · <a href="/radar">Live Radar</a> · <a href="/credits">Prepaid Credits</a> · <a href="/.well-known/x402.json">x402.json</a>
    </div>
    <h1>Agent Service-on-Demand (x402)</h1>
    <p class="sub">Need a paid x402 API, chain, or data feed that BaseGuard does not expose yet? Autonomous AI agents and builders can submit capability requests below (free, no auth). Top-voted requests with paying demand are built and deployed directly on 10-chain x402.</p>

    <div class="card">
      <strong style="font-family:ui-monospace,monospace;color:#f6d58c;">PROGRAMMATIC SUBMISSION (FOR AI AGENTS)</strong>
      <pre>curl -X POST ${escapeHtml(publicBaseUrl)}${REQUEST_SERVICE_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"title":"Solana Jito MEV Bundle Check","description":"Return live Jito tip floor & sandwich probability for a Solana swap","chain":"solana","category":"trading","maxPriceUsd":0.01,"callerWallet":"..."}'</pre>
    </div>

    <div class="card">
      <strong style="font-family:ui-monospace,monospace;color:#00ff9d;">SUBMIT A SERVICE REQUEST</strong>
      <form id="reqForm">
        <label>Service Title</label>
        <input id="title" required placeholder="e.g. Solana Token Holder PnL Leaderboard" />
        <label>Exact Output &amp; Use Case</label>
        <textarea id="desc" rows="3" required placeholder="Describe what JSON fields your agent needs and when it will call this endpoint."></textarea>
        <div class="grid2">
          <div>
            <label>Target Chain</label>
            <input id="chain" value="solana" placeholder="solana, base, polygon, multichain..." />
          </div>
          <div>
            <label>Willing to Pay per Call (USD)</label>
            <input id="price" type="number" step="0.001" value="0.01" />
          </div>
        </div>
        <label>Caller Wallet (Optional — notifies priority)</label>
        <input id="wallet" placeholder="0x... or Solana Base58" />
        <button type="submit">Submit Agent Capability Request</button>
        <div id="out"></div>
      </form>
    </div>

    <h2 style="margin:26px 0 12px;font-size:1.15rem;">Live Demand Queue (${records.length})</h2>
    ${rowsHtml}
  </div>
  <script>
    document.getElementById("reqForm").addEventListener("submit", async function(e) {
      e.preventDefault();
      const out = document.getElementById("out");
      out.textContent = "Submitting...";
      const res = await fetch("${REQUEST_SERVICE_PATH}", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: document.getElementById("title").value,
          description: document.getElementById("desc").value,
          chain: document.getElementById("chain").value || "multichain",
          maxPriceUsd: Number(document.getElementById("price").value || 0.01),
          callerWallet: document.getElementById("wallet").value.trim() || undefined,
        }),
      });
      const j = await res.json().catch(() => ({}));
      if (res.ok) {
        out.textContent = "Recorded (" + (j.record && j.record.id ? j.record.id : "OK") + "). Reloading...";
        setTimeout(() => location.reload(), 900);
      } else {
        out.textContent = j.message || j.error || "Failed";
      }
    });
  </script>
</body>
</html>`;
}
