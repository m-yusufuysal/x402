import { createHash } from "node:crypto";
import type { AppConfig } from "./config.js";
import { runBaseGasOracle, runLaunchRadar, runQuickVet } from "./suite-services.js";

export interface WeeklyThreatReport {
  schemaVersion: "1.0.0";
  weekId: string;
  generatedAt: string;
  chain: "base";
  chainId: 8453;
  summary: {
    activeLaunchesScreened: number;
    flashloanTrapFlagged: number;
    flashloanTrapRatePct: number;
    canonicalContractsAudited: number;
    baseGasBaseFeeGwei: number;
    baseGasCongestion: string;
    estimatedDexSwapGasUsd: number;
  };
  canonicalAudits: Array<{
    symbol: string;
    address: string;
    score: number;
    verdict: string;
    recommendedAction: string;
    isUpgradeableProxy: boolean;
    flags: string[];
    attestationHash: string;
  }>;
  liveLaunchRadarSnapshot: Array<{
    symbol: string;
    address: string;
    dex: string;
    liquidityUsd: number;
    volume24hUsd: number;
    flashloanTrapRisk: boolean;
    safetyVerdict: string;
  }>;
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    verifyAt: string;
  };
}

const CANONICAL_WATCHLIST: Array<{ symbol: string; address: string }> = [
  { symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
  { symbol: "WETH", address: "0x4200000000000000000000000000000000000006" },
  { symbol: "cbBTC", address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf" },
  { symbol: "AERO", address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631" },
  { symbol: "DEGEN", address: "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed" },
];

function getIsoWeekId(d: Date): string {
  const date = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dayNum = date.getUTCDay() || 7;
  date.setUTCDate(date.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(date.getUTCFullYear(), 0, 1));
  const weekNo = Math.ceil(((date.getTime() - yearStart.getTime()) / 86400000 + 1) / 7);
  return `${date.getUTCFullYear()}-W${String(weekNo).padStart(2, "0")}`;
}

let cachedReport: { report: WeeklyThreatReport; expiresAt: number } | null = null;
const REPORT_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // Refresh automatically every 6 hours

export async function getWeeklyBaseThreatReport(config: AppConfig): Promise<WeeklyThreatReport> {
  if (cachedReport && Date.now() < cachedReport.expiresAt) {
    return cachedReport.report;
  }

  const [gasResult, radarResult, ...vetResults] = await Promise.all([
    runBaseGasOracle({
      network: "base",
      paymentNetwork: config.network,
      priceUsd: "$0.002",
      payer: null,
      paymentRail: "x402-usdc",
      rpcUrl: config.rpcUrl,
    }),
    runLaunchRadar({
      limit: 5,
      minLiquidityUsd: 5000,
      paymentNetwork: config.network,
      priceUsd: "$0.05",
      payer: null,
      paymentRail: "x402-usdc",
    }),
    ...CANONICAL_WATCHLIST.map((item) =>
      runQuickVet({
        address: item.address,
        network: "base",
        paymentNetwork: config.network,
        priceUsd: "$0.003",
        payer: null,
        paymentRail: "x402-usdc",
        rpcUrl: config.rpcUrl,
      }).then((res) => ({ item, res }))
    ),
  ]);

  const canonicalAudits = vetResults.map(({ item, res }) => ({
    symbol: item.symbol,
    address: res.target.address,
    score: res.risk.score,
    verdict: res.risk.verdict,
    recommendedAction: res.risk.recommendedAction,
    isUpgradeableProxy: res.signals.isUpgradeableProxy,
    flags: res.signals.flags,
    attestationHash: res.attestation.payloadHash,
  }));

  const liveLaunchRadarSnapshot = radarResult.tokens.map((t) => ({
    symbol: t.symbol,
    address: t.address,
    dex: t.dex,
    liquidityUsd: t.liquidityUsd,
    volume24hUsd: t.volume24hUsd,
    flashloanTrapRisk: t.flashloanTrapRisk,
    safetyVerdict: t.safetyVerdict,
  }));

  const flaggedCount = liveLaunchRadarSnapshot.filter((t) => t.flashloanTrapRisk).length;
  const trapRatePct =
    liveLaunchRadarSnapshot.length > 0
      ? Number(((flaggedCount / liveLaunchRadarSnapshot.length) * 100).toFixed(1))
      : 0;

  const now = new Date();
  const core = {
    schemaVersion: "1.0.0" as const,
    weekId: getIsoWeekId(now),
    generatedAt: now.toISOString(),
    chain: "base" as const,
    chainId: 8453 as const,
    summary: {
      activeLaunchesScreened: liveLaunchRadarSnapshot.length,
      flashloanTrapFlagged: flaggedCount,
      flashloanTrapRatePct: trapRatePct,
      canonicalContractsAudited: canonicalAudits.length,
      baseGasBaseFeeGwei: gasResult.gas.baseFeePerGasGwei,
      baseGasCongestion: gasResult.gas.congestionLevel,
      estimatedDexSwapGasUsd: gasResult.estimatedTxCostUsd.dexSwap185kGas,
    },
    canonicalAudits,
    liveLaunchRadarSnapshot,
  };

  const payloadHash = `0x${createHash("sha256").update(JSON.stringify(core)).digest("hex")}`;
  const report: WeeklyThreatReport = {
    ...core,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      verifyAt: `${config.publicBaseUrl}/trust`,
    },
  };

  cachedReport = { report, expiresAt: Date.now() + REPORT_CACHE_TTL_MS };
  return report;
}

export function renderWeeklyReportMarkdown(report: WeeklyThreatReport, config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const canonicalRows = report.canonicalAudits
    .map(
      (a) =>
        `| ${a.symbol} | \`${a.address}\` | ${a.score}/100 | **${a.verdict}** (${a.recommendedAction}) | ${a.isUpgradeableProxy ? "Yes" : "No"} | \`${a.attestationHash.slice(0, 14)}...\` |`
    )
    .join("\n");

  const radarRows =
    report.liveLaunchRadarSnapshot.length > 0
      ? report.liveLaunchRadarSnapshot
          .map(
            (t) =>
              `| ${t.symbol} | \`${t.address}\` | ${t.dex} | $${t.liquidityUsd.toLocaleString("en-US")} | $${t.volume24hUsd.toLocaleString("en-US")} | ${t.flashloanTrapRisk ? "YES" : "No"} | **${t.safetyVerdict}** |`
          )
          .join("\n")
      : "| — | No active pairs matched filter during this window | — | — | — | — | — |";

  return `# Weekly Base Mainnet Threat & Honeypot Intelligence Report (${report.weekId})

> **Auto-generated from live Base Mainnet (Chain ID 8453) on-chain telemetry** at \`${report.generatedAt}\`.
> **SHA-256 Attestation:** \`${report.attestation.payloadHash}\` ([Verify client-side](${baseUrl}/trust))
> **Machine-Readable JSON:** \`GET ${baseUrl}/api/v1/weekly-report.json\`

## Executive Telemetry Summary (${report.weekId})
- **Base Mainnet EIP-1559 Base Fee:** \`${report.summary.baseGasBaseFeeGwei} gwei\` (Congestion: **${report.summary.baseGasCongestion}**, Est. DEX Swap Gas: \`$${report.summary.estimatedDexSwapGasUsd}\`)
- **Active Base Launches Screened:** \`${report.summary.activeLaunchesScreened}\` (Flashloan/Thin-Liquidity Trap Rate: **${report.summary.flashloanTrapRatePct}%**)
- **Canonical Base Contracts Audited:** \`${report.summary.canonicalContractsAudited}\`

## 1. Live Canonical Base Contract Structural Audits (L1_BYTECODE_VM + L2_PROXY_IMPL)

| Symbol | Contract Address (Base 8453) | Risk Score | Verdict | EIP-1967 Proxy | SHA-256 Proof |
|---|---|---:|---|---|---|
${canonicalRows}

## 2. Live Base Launch Radar Snapshot (Liquidity >= $5,000 USD)

| Symbol | Token Address | DEX | Liquidity (USD) | 24h Volume (USD) | Flashloan Trap | Verdict |
|---|---|---|---:|---:|---|---|
${radarRows}

## 3. Reproducible Autonomous Agent Verification (x402 v2 / MCP)
Any autonomous trading, sniper, or security agent can run these exact checks on any Base contract without API keys ($0.002–$0.05 USDC via x402 v2/v1 or ETH/WETH):

\`\`\`bash
# 1. Inspect free unredacted samples first ($0.00):
curl -s ${baseUrl}/api/v1/samples

# 2. Micro-priced Quick-Vet pre-trade gate ($0.003 USDC):
curl -X POST ${baseUrl}/api/v1/quick-vet \\
  -H "Content-Type: application/json" \\
  -d '{"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}'

# 3. Live Base EIP-1559 Gas Oracle ($0.002 USDC):
curl -X POST ${baseUrl}/api/v1/base-gas-oracle \\
  -H "Content-Type: application/json" -d '{"chain":"base"}'
\`\`\`

- **Remote MCP Server (19 tools):** \`${baseUrl}/mcp\`
- **x402 v2 Discovery:** \`${baseUrl}/.well-known/x402.json\` · \`${baseUrl}/openapi.json\`
`;
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderWeeklyReportHtml(report: WeeklyThreatReport, config: AppConfig): string {
  const baseUrl = config.publicBaseUrl;
  const title = `Weekly Base Threat & Honeypot Report (${report.weekId}) — BaseGuard`;
  const desc = `Live Base Mainnet (Chain ID 8453) on-chain threat, EIP-1967 proxy, flashloan-trap, and gas telemetry for ${report.weekId} with SHA-256 attestation.`;

  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    headline: title,
    description: desc,
    datePublished: report.generatedAt,
    dateModified: report.generatedAt,
    url: `${baseUrl}/research/weekly-base-threat-report`,
    publisher: { "@type": "Organization", name: "BaseGuard", url: baseUrl },
  };

  const canonicalRows = report.canonicalAudits
    .map(
      (a) => `<tr>
      <td><strong>${escapeHtml(a.symbol)}</strong></td>
      <td><code>${escapeHtml(a.address)}</code></td>
      <td>${a.score}/100</td>
      <td><strong>${escapeHtml(a.verdict)}</strong> (${escapeHtml(a.recommendedAction)})</td>
      <td>${a.isUpgradeableProxy ? "Yes" : "No"}</td>
      <td><code>${escapeHtml(a.attestationHash.slice(0, 14))}...</code></td>
    </tr>`
    )
    .join("\n");

  const radarRows =
    report.liveLaunchRadarSnapshot.length > 0
      ? report.liveLaunchRadarSnapshot
          .map(
            (t) => `<tr>
        <td><strong>${escapeHtml(t.symbol)}</strong></td>
        <td><code>${escapeHtml(t.address)}</code></td>
        <td>${escapeHtml(t.dex)}</td>
        <td>$${t.liquidityUsd.toLocaleString("en-US")}</td>
        <td>$${t.volume24hUsd.toLocaleString("en-US")}</td>
        <td>${t.flashloanTrapRisk ? "YES" : "No"}</td>
        <td><strong>${escapeHtml(t.safetyVerdict)}</strong></td>
      </tr>`
          )
          .join("\n")
      : `<tr><td colspan="7">No active pairs matched filter during this window.</td></tr>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <meta name="description" content="${escapeHtml(desc)}" />
  <link rel="canonical" href="${baseUrl}/research/weekly-base-threat-report" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <script type="application/ld+json">${JSON.stringify(jsonLd)}</script>
  <style>
    body { margin:0; background:#040b08; color:#f4f7f2; font-family:-apple-system,BlinkMacSystemFont,"Inter",sans-serif; line-height:1.65; }
    .wrap { max-width:1040px; margin:0 auto; padding:32px 24px 80px; }
    a { color:#00ff9d; text-decoration:none; }
    a:hover { text-decoration:underline; }
    h1 { font-size:2rem; margin:12px 0; }
    h2 { margin-top:36px; border-left:3px solid #00a862; padding-left:12px; }
    .meta { font-family:ui-monospace,monospace; font-size:0.82rem; color:#cba258; margin-bottom:20px; }
    .card { background:#0a1c14; border:1px solid rgba(0,168,98,0.28); border-radius:10px; padding:20px; margin:16px 0; overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:0.88rem; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid rgba(0,168,98,0.2); }
    th { color:#cba258; font-family:ui-monospace,monospace; font-size:0.78rem; text-transform:uppercase; }
    code { font-family:ui-monospace,monospace; color:#00ff9d; font-size:0.85em; }
    pre { background:#020705; border:1px solid rgba(0,168,98,0.35); border-radius:8px; padding:14px; overflow-x:auto; }
  </style>
</head>
<body>
  <div class="wrap">
    <p><a href="/">&larr; BaseGuard Home</a> · <a href="/research">All Research</a> · <a href="/research/weekly-base-threat-report.md">Markdown (.md)</a> · <a href="/api/v1/weekly-report.json">JSON API</a></p>
    <h1>Weekly Base Mainnet Threat &amp; Honeypot Report (${escapeHtml(report.weekId)})</h1>
    <div class="meta">
      Generated live from Base Mainnet (8453): ${escapeHtml(report.generatedAt)} · SHA-256: <code>${escapeHtml(report.attestation.payloadHash)}</code> · <a href="/trust">Verify</a>
    </div>
    <div class="card">
      <strong>Executive Telemetry:</strong>
      Base EIP-1559 Base Fee: <code>${report.summary.baseGasBaseFeeGwei} gwei</code> (${escapeHtml(report.summary.baseGasCongestion)}, Est. Swap Gas: <code>$${report.summary.estimatedDexSwapGasUsd}</code>) ·
      Active Launches Screened: <code>${report.summary.activeLaunchesScreened}</code> ·
      Flashloan Trap Rate: <code>${report.summary.flashloanTrapRatePct}%</code>
    </div>
    <h2>1. Live Canonical Base Contract Structural Audits</h2>
    <div class="card">
      <table>
        <thead><tr><th>Symbol</th><th>Address</th><th>Score</th><th>Verdict</th><th>Proxy</th><th>SHA-256 Proof</th></tr></thead>
        <tbody>${canonicalRows}</tbody>
      </table>
    </div>
    <h2>2. Live Base Launch Radar Snapshot (&ge;$5,000 Liquidity)</h2>
    <div class="card">
      <table>
        <thead><tr><th>Symbol</th><th>Token Address</th><th>DEX</th><th>Liquidity</th><th>24h Volume</th><th>Flashloan Trap</th><th>Verdict</th></tr></thead>
        <tbody>${radarRows}</tbody>
      </table>
    </div>
    <h2>3. Run Live via x402 v2 or Remote MCP ($0.002–$0.05 USDC)</h2>
    <div class="card">
      <pre><code>curl -s ${baseUrl}/api/v1/samples
curl -X POST ${baseUrl}/api/v1/quick-vet -H "Content-Type: application/json" -d '{"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}'</code></pre>
    </div>
  </div>
</body>
</html>`;
}
