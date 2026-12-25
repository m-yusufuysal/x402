// Wash-filtered x402 seller scorecard + BaseGuard Verified surface.
//
// TrustMRR lesson applied honestly: the product is not a marketplace, it is
// verified numbers. Gross on-chain receipts overstate demand because catalog
// samplers, monitors, quest/campaign traffic and self-pay inflate them.
// This module classifies incoming USDC transfers to a seller payTo wallet on
// Base with transparent heuristics, labels what it cannot measure, and never
// calls filtered volume "organic revenue" — it is an upper bound.

export interface SellerPayment {
  payer: string;
  amountMicroUsd: number;
  blockNumber: number;
  txHash: string;
  /** Estimated unix seconds (interpolated from block height, ~2s/block). */
  estimatedTimestamp: number;
}

export type PayerClass =
  | "self_pay"
  | "burst_monitor_like"
  | "sampler_like"
  | "repeat_payer"
  | "single_payer";

export interface PayerSummary {
  payer: string;
  txCount: number;
  totalMicroUsd: number;
  distinctDays: number;
  classification: PayerClass;
  reasons: string[];
}

export interface SellerScorecard {
  seller: string;
  chain: "base";
  windowDays: number;
  fromBlock: number;
  toBlock: number;
  generatedAt: string;
  gross: { txCount: number; totalUsd: number; uniquePayers: number };
  filteredUpperBound: {
    txCount: number;
    totalUsd: number;
    uniquePayers: number;
    note: string;
  };
  excluded: {
    selfPay: { txCount: number; totalUsd: number };
    burstMonitorLike: { txCount: number; totalUsd: number };
    samplerLike: { txCount: number; totalUsd: number };
  };
  repeatPayerRate: number | null;
  topPayerSharePct: number | null;
  medianTicketUsd: number | null;
  payers: PayerSummary[];
  coverage: { chunksOk: number; chunksTotal: number; complete: boolean };
  methodology: string[];
  limitations: string[];
  verifiedReport: {
    snapshotUsd: 79;
    dueDiligenceUsd: 249;
    page: string;
    note: string;
  };
}

const usd = (micro: number): number => Math.round(micro) / 1_000_000;

function dayBucket(ts: number): number {
  return Math.floor(ts / 86_400);
}

/**
 * Classify payers with deterministic, explainable heuristics:
 * - self_pay: payer == seller.
 * - burst_monitor_like: >=8 payments, all within a single estimated day,
 *   near-identical amounts (catalog verification bursts / monitors).
 * - sampler_like: >=20 payments with median ticket <= $0.01 across >=3 days
 *   (scheduled catalog sweeps), or >=50 payments regardless of ticket.
 * - repeat_payer: paid on >=2 distinct estimated days (strongest demand hint
 *   available from receipts alone — still not proof of organic demand).
 * - single_payer: everything else.
 */
export function classifyPayers(
  seller: string,
  payments: SellerPayment[]
): PayerSummary[] {
  const byPayer = new Map<string, SellerPayment[]>();
  for (const p of payments) {
    const key = p.payer.toLowerCase();
    const list = byPayer.get(key) ?? [];
    list.push(p);
    byPayer.set(key, list);
  }
  const summaries: PayerSummary[] = [];
  for (const [payer, list] of byPayer) {
    const totalMicroUsd = list.reduce((s, p) => s + p.amountMicroUsd, 0);
    const days = new Set(list.map((p) => dayBucket(p.estimatedTimestamp)));
    const amounts = list.map((p) => p.amountMicroUsd).sort((a, b) => a - b);
    const median = amounts[Math.floor(amounts.length / 2)] ?? 0;
    const reasons: string[] = [];
    let classification: PayerClass;
    if (payer === seller.toLowerCase()) {
      classification = "self_pay";
      reasons.push("payer equals seller payTo wallet");
    } else if (
      list.length >= 8 &&
      days.size === 1 &&
      amounts[amounts.length - 1] <= Math.max(median * 2, median + 1000)
    ) {
      classification = "burst_monitor_like";
      reasons.push(
        `${list.length} near-identical payments inside one estimated day (catalog burst / monitor pattern)`
      );
    } else if (
      (list.length >= 20 && median <= 10_000 && days.size >= 3) ||
      list.length >= 50
    ) {
      classification = "sampler_like";
      reasons.push(
        `${list.length} payments, median ticket $${usd(median)} across ${days.size} days (scheduled catalog sweep pattern)`
      );
    } else if (days.size >= 2) {
      classification = "repeat_payer";
      reasons.push(`paid on ${days.size} distinct estimated days`);
    } else {
      classification = "single_payer";
      reasons.push("single-day payer; organic vs sampler NOT_MEASURED from receipts alone");
    }
    summaries.push({
      payer,
      txCount: list.length,
      totalMicroUsd,
      distinctDays: days.size,
      classification,
      reasons,
    });
  }
  return summaries.sort((a, b) => b.totalMicroUsd - a.totalMicroUsd);
}

export function buildSellerScorecard(input: {
  seller: string;
  windowDays: number;
  fromBlock: number;
  toBlock: number;
  payments: SellerPayment[];
  publicBaseUrl: string;
  coverage?: { chunksOk: number; chunksTotal: number; complete: boolean };
}): SellerScorecard {
  const payers = classifyPayers(input.seller, input.payments);
  const sum = (rows: PayerSummary[]) => ({
    txCount: rows.reduce((s, r) => s + r.txCount, 0),
    totalUsd: usd(rows.reduce((s, r) => s + r.totalMicroUsd, 0)),
  });
  const byClass = (c: PayerClass) => payers.filter((p) => p.classification === c);
  const kept = payers.filter(
    (p) => p.classification === "repeat_payer" || p.classification === "single_payer"
  );
  const grossMicro = input.payments.reduce((s, p) => s + p.amountMicroUsd, 0);
  const amounts = input.payments.map((p) => p.amountMicroUsd).sort((a, b) => a - b);
  const medianTicketUsd =
    amounts.length > 0 ? usd(amounts[Math.floor(amounts.length / 2)]) : null;
  const repeatPayers = byClass("repeat_payer").length;
  return {
    seller: input.seller.toLowerCase(),
    chain: "base",
    windowDays: input.windowDays,
    fromBlock: input.fromBlock,
    toBlock: input.toBlock,
    generatedAt: new Date().toISOString(),
    gross: {
      txCount: input.payments.length,
      totalUsd: usd(grossMicro),
      uniquePayers: payers.length,
    },
    filteredUpperBound: {
      ...sum(kept),
      uniquePayers: kept.length,
      note: "Upper bound only: repeat + single-day payers after removing self-pay, burst/monitor-like and sampler-like patterns. Some remaining payers may still be samplers; this is NOT proven organic revenue.",
    },
    excluded: {
      selfPay: sum(byClass("self_pay")),
      burstMonitorLike: sum(byClass("burst_monitor_like")),
      samplerLike: sum(byClass("sampler_like")),
    },
    repeatPayerRate:
      payers.length > 0 ? Math.round((repeatPayers / payers.length) * 1000) / 1000 : null,
    topPayerSharePct:
      grossMicro > 0 && payers.length > 0
        ? Math.round((payers[0].totalMicroUsd / grossMicro) * 1000) / 10
        : null,
    medianTicketUsd,
    payers: payers.slice(0, 50),
    coverage: input.coverage ?? { chunksOk: 1, chunksTotal: 1, complete: true },
    methodology: [
      "Incoming Base USDC Transfer logs to the seller payTo wallet over the window (public RPC eth_getLogs, 50k-block chunks).",
      "Payer classification: self-pay, burst/monitor-like, sampler-like, repeat payer (>=2 estimated days), single payer. Rules are deterministic and listed per payer.",
      "Timestamps are estimated from block height (~2s/block on Base); day buckets are approximate.",
    ],
    limitations: [
      "Receipts alone cannot prove a payer is an organic customer; identity and intent are NOT_MEASURED.",
      "Sweep wallets that pay many sellers once each look like single payers here; cross-seller sweep detection needs the paid due-diligence report.",
      "Only Base USDC is counted; other chains/assets are NOT_MEASURED in the free scorecard.",
      "Quest/campaign-funded demand cannot be separated from receipts alone and is NOT_MEASURED.",
    ],
    verifiedReport: {
      snapshotUsd: 79,
      dueDiligenceUsd: 249,
      page: `${input.publicBaseUrl}/verified`,
      note: "Paid Verified report adds cross-seller sweep checks, funding-source review, concentration analysis and an Ed25519-signed attestation verifiable at /verify.",
    },
  };
}

// Base native USDC (FiatTokenV2). Must be a 20-byte (42-char) address: a
// 41-char typo here made every eth_getLogs call fail with "Invalid params",
// so GET /seller/:address retried every RPC and returned 502 after ~23s.
export const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const RPC_URLS = [
  "https://base.publicnode.com",
  "https://base-rpc.publicnode.com",
  "https://mainnet.base.org",
];
const BLOCKS_PER_DAY = 43_200; // ~2s blocks
const CHUNK_BLOCKS = 50_000;

type FetchImpl = typeof fetch;

// Hard wall-clock budget for one scorecard fetch so a degraded RPC set can
// never hang the request until an upstream proxy turns it into a 502.
const SELLER_FETCH_BUDGET_MS = 15_000;
const RPC_CALL_TIMEOUT_MS = 6_000;

class RpcBudgetExceededError extends Error {
  constructor() {
    super("Base RPC time budget exceeded for seller scorecard");
  }
}

async function rpcCall(
  fetchImpl: FetchImpl,
  method: string,
  params: unknown[],
  preferredRpcUrl?: string,
  deadlineAt: number = Date.now() + SELLER_FETCH_BUDGET_MS
): Promise<unknown> {
  let lastError: Error | null = null;
  // eth_getLogs is rate-limited/disabled on the default Base RPC, so public
  // log-capable endpoints go first; the configured RPC is a fallback.
  const urls = preferredRpcUrl
    ? [...RPC_URLS.filter((u) => u !== preferredRpcUrl), preferredRpcUrl]
    : RPC_URLS;
  for (let attempt = 0; attempt < 2; attempt++) {
    for (const url of urls) {
      const remaining = deadlineAt - Date.now();
      if (remaining <= 250) throw lastError ?? new RpcBudgetExceededError();
      try {
        const res = await fetchImpl(url, {
          method: "POST",
          headers: { "content-type": "application/json", "user-agent": "BaseGuard/2.5.2 (+https://baseguard.xyz/verified)" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
          signal: AbortSignal.timeout(Math.max(250, Math.min(RPC_CALL_TIMEOUT_MS, remaining))),
        });
        if (!res.ok) throw new Error("RPC HTTP " + res.status);
        const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
        if (json.error) throw new Error(json.error.message ?? "RPC error");
        return json.result;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
      }
    }
    const backoffMs = 800 * (attempt + 1);
    if (deadlineAt - Date.now() <= backoffMs + 250) break;
    // Rate limits on public RPCs are transient; back off and retry.
    await new Promise((r) => setTimeout(r, backoffMs));
  }
  throw lastError ?? new Error("All Base RPC endpoints failed");
}

interface RawLog {
  topics?: string[];
  data?: string;
  blockNumber?: string;
  transactionHash?: string;
}

export async function fetchSellerPayments(input: {
  seller: string;
  windowDays: number;
  fetchImpl?: FetchImpl;
  rpcUrl?: string;
}): Promise<{ fromBlock: number; toBlock: number; payments: SellerPayment[]; coverage: { chunksOk: number; chunksTotal: number; complete: boolean } }> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const deadlineAt = Date.now() + SELLER_FETCH_BUDGET_MS;
  const headHex = (await rpcCall(fetchImpl, "eth_blockNumber", [], input.rpcUrl, deadlineAt)) as string;
  const toBlock = parseInt(headHex, 16);
  const fromBlock = Math.max(0, toBlock - input.windowDays * BLOCKS_PER_DAY);
  const toTopic = `0x${"0".repeat(24)}${input.seller.toLowerCase().slice(2)}`;
  const payments: SellerPayment[] = [];
  const nowSec = Math.floor(Date.now() / 1000);
  const ranges: Array<[number, number]> = [];
  for (let start = fromBlock; start <= toBlock; start += CHUNK_BLOCKS) {
    ranges.push([start, Math.min(toBlock, start + CHUNK_BLOCKS - 1)]);
  }
  let chunksOk = 0;
  let lastChunkError: Error | null = null;
  for (const [start, end] of ranges) {
    try {
      const logs = (await rpcCall(fetchImpl, "eth_getLogs", [
        {
          address: BASE_USDC,
          topics: [TRANSFER_TOPIC, null, toTopic],
          fromBlock: `0x${start.toString(16)}`,
          toBlock: `0x${end.toString(16)}`,
        },
      ], input.rpcUrl, deadlineAt)) as RawLog[];
      chunksOk++;
      for (const log of logs ?? []) {
        const fromTopic = log.topics?.[1];
        if (!fromTopic || !log.data || !log.blockNumber) continue;
        const payer = `0x${fromTopic.slice(-40)}`.toLowerCase();
        const amountMicroUsd = Number(BigInt(log.data));
        const blockNumber = parseInt(log.blockNumber, 16);
        payments.push({
          payer,
          amountMicroUsd,
          blockNumber,
          txHash: log.transactionHash ?? "",
          estimatedTimestamp: nowSec - (toBlock - blockNumber) * 2,
        });
      }
    } catch (err) {
      lastChunkError = err instanceof Error ? err : new Error(String(err));
      if (err instanceof RpcBudgetExceededError || deadlineAt - Date.now() <= 250) break;
    }
  }
  if (chunksOk === 0) {
    throw lastChunkError ?? new Error("All Base RPC endpoints failed");
  }
  const coverage = { chunksOk, chunksTotal: ranges.length, complete: chunksOk === ranges.length };
  payments.sort((a, b) => a.blockNumber - b.blockNumber);
  return { fromBlock, toBlock, payments, coverage };
}

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const PAGE_CSS = `
body{margin:0;background:#14100c;color:#f3ead9;font-family:Georgia,'Times New Roman',serif}
main{max-width:880px;margin:0 auto;padding:48px 20px 72px}
a{color:#7ee2a0} h1{font-size:2.2rem;line-height:1.15;margin:0 0 12px}
h2{color:#e8c476;margin-top:36px} .sub{color:#cbbfa5;font-size:1.05rem;line-height:1.6}
.card{background:#1e1811;border:1px solid #3a2f1f;border-radius:14px;padding:20px;margin:16px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px}
.big{font-size:1.7rem;color:#7ee2a0} .label{color:#cbbfa5;font-size:.85rem;text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;font-size:.9rem} td,th{padding:8px;border-bottom:1px solid #3a2f1f;text-align:left;word-break:break-all}
.btn{display:inline-block;background:#2e7d4f;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none;font-weight:bold}
.note{color:#cbbfa5;font-size:.92rem;line-height:1.6} code{color:#e8c476}
input{background:#14100c;color:#f3ead9;border:1px solid #3a2f1f;border-radius:8px;padding:10px;width:min(480px,90%)}
`;

export function renderVerifiedPageHtml(publicBaseUrl: string, payTo: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BaseGuard Verified — wash-filtered x402 seller revenue</title>
<meta name="description" content="Free wash-filtered scorecard for x402 sellers on Base: gross receipts vs sampler/self-pay-filtered upper bound, repeat payer rate and concentration. Signed Verified reports $79-$249.">
<link rel="canonical" href="${esc(publicBaseUrl)}/verified"><style>${PAGE_CSS}</style></head>
<body><main>
<p class="label">BaseGuard Verified</p>
<h1>Is that x402 revenue real?</h1>
<p class="sub">Gross receipts lie. Catalog samplers, monitors, quest traffic and self-pay inflate seller numbers across x402. BaseGuard Verified separates them with transparent, deterministic rules — free scorecard first, signed due-diligence report when money is on the line.</p>
<div class="card"><h2 style="margin-top:0">Free seller scorecard</h2>
<p class="note">Enter any seller payTo wallet (Base USDC, last 7 days). You get gross vs filtered upper bound, excluded sampler/burst/self-pay volume, repeat payer rate and top-payer concentration — with methodology and limitations stated, never hidden.</p>
<form method="get" action="/seller"><input name="address" placeholder="0x... seller payTo wallet" pattern="0x[a-fA-F0-9]{40}" required>
<button class="btn" type="submit">Check seller</button></form>
<p class="note">API: <code>GET ${esc(publicBaseUrl)}/api/v1/seller-scorecard?address=0x...&amp;days=7</code> (days 7 or 30). Example — our own wallet, warts and all: <a href="/seller/${esc(payTo)}">BaseGuard scorecard</a>.</p></div>
<div class="grid">
<div class="card"><p class="label">Verified Snapshot</p><p class="big">$79</p><p class="note">30-day wash-filtered analysis, payer classification evidence, concentration and repeat-rate, Ed25519-signed JSON verifiable at <a href="/verify">/verify</a>.</p></div>
<div class="card"><p class="label">Due Diligence</p><p class="big">$249</p><p class="note">Everything in Snapshot plus cross-seller sweep checks, funding-source review and a signed attestation for buyers, partners and marketplaces.</p></div>
<div class="card"><p class="label">For partners</p><p class="big">30–50%</p><p class="note">Launchpads, terminals and catalogs: embed the free scorecard or Verified badge and share revenue on paid reports. See <a href="/partners">/partners</a>.</p></div>
</div>
<h2>How to order</h2>
<p class="note">Pay USDC on Base to <code>${esc(payTo)}</code>, then email <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a> with the tx hash, seller wallet and tier. Signed report delivered within 24 hours; if we cannot produce it, the payment is refunded. No custody, no escrow, no revenue guarantee — verification only.</p>
<h2>Honesty</h2>
<p class="note">Filtered volume is an <strong>upper bound</strong>, not proven organic revenue. Receipts alone cannot prove payer intent; cross-seller sweep identity and quest funding are labeled NOT_MEASURED in the free scorecard. Token risk scores elsewhere on BaseGuard remain uncalibrated (0/457 outcomes).</p>
<p class="note"><a href="/">BaseGuard</a> · <a href="/report">Token risk report $29/$79</a> · <a href="/api/v1/lite?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913">Free lite check</a> · <a href="/llms.txt">llms.txt</a></p>
</main></body></html>`;
}

export function renderSellerPageHtml(
  card: SellerScorecard,
  publicBaseUrl: string
): string {
  const rows = card.payers
    .slice(0, 20)
    .map(
      (p) =>
        `<tr><td><code>${esc(p.payer)}</code></td><td>${p.txCount}</td><td>$${(p.totalMicroUsd / 1_000_000).toFixed(4)}</td><td>${p.distinctDays}</td><td>${esc(p.classification)}</td></tr>`
    )
    .join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Seller scorecard ${esc(card.seller)} — BaseGuard Verified</title>
<meta name="description" content="Wash-filtered x402 seller scorecard for ${esc(card.seller)}: gross $${card.gross.totalUsd} vs filtered upper bound $${card.filteredUpperBound.totalUsd} over ${card.windowDays} days on Base.">
<link rel="canonical" href="${esc(publicBaseUrl)}/seller/${esc(card.seller)}"><style>${PAGE_CSS}</style></head>
<body><main>
<p class="label">BaseGuard Verified · seller scorecard · last ${card.windowDays} days · Base USDC</p>
<h1><code style="font-size:1.2rem">${esc(card.seller)}</code></h1>
<div class="grid">
<div class="card"><p class="label">Gross receipts</p><p class="big">$${card.gross.totalUsd}</p><p class="note">${card.gross.txCount} tx · ${card.gross.uniquePayers} payers</p></div>
<div class="card"><p class="label">Filtered upper bound</p><p class="big">$${card.filteredUpperBound.totalUsd}</p><p class="note">${card.filteredUpperBound.txCount} tx · ${card.filteredUpperBound.uniquePayers} payers. Not proven organic revenue.</p></div>
<div class="card"><p class="label">Repeat payer rate</p><p class="big">${card.repeatPayerRate === null ? "NOT_MEASURED" : `${Math.round(card.repeatPayerRate * 100)}%`}</p><p class="note">Top payer share: ${card.topPayerSharePct === null ? "NOT_MEASURED" : `${card.topPayerSharePct}%`} · median ticket ${card.medianTicketUsd === null ? "NOT_MEASURED" : `$${card.medianTicketUsd}`}</p></div>
<div class="card"><p class="label">Excluded patterns</p><p class="note">Self-pay $${card.excluded.selfPay.totalUsd} (${card.excluded.selfPay.txCount} tx)<br>Burst/monitor-like $${card.excluded.burstMonitorLike.totalUsd} (${card.excluded.burstMonitorLike.txCount} tx)<br>Sampler-like $${card.excluded.samplerLike.totalUsd} (${card.excluded.samplerLike.txCount} tx)</p></div>
</div>
<h2>Top payers</h2>
<table><tr><th>Payer</th><th>Tx</th><th>Total</th><th>Days</th><th>Class</th></tr>${rows || '<tr><td colspan="5">No incoming Base USDC in window.</td></tr>'}</table>
<h2>Methodology &amp; limitations</h2>
${card.methodology.map((m) => `<p class="note">${esc(m)}</p>`).join("\n")}
${card.limitations.map((m) => `<p class="note">${esc(m)}</p>`).join("\n")}
<div class="card"><h2 style="margin-top:0">Claim this scorecard / order Verified</h2>
<p class="note">Signed Verified Snapshot $79 · Due Diligence $249 (cross-seller sweep + funding review). <a class="btn" href="/verified">BaseGuard Verified</a></p>
<p class="note">JSON: <code>GET ${esc(publicBaseUrl)}/api/v1/seller-scorecard?address=${esc(card.seller)}&amp;days=${card.windowDays}</code> · Generated ${esc(card.generatedAt)} · blocks ${card.fromBlock}–${card.toBlock}</p></div>
</main></body></html>`;
}
