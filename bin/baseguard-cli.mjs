#!/usr/bin/env node
/**
 * BaseGuard CLI — 1-command pre-trade security audit, live demo & MCP runner.
 *
 * Usage:
 *   npx -p @baseguard1324/x402-oracle baseguard demo
 *   npx -p @baseguard1324/x402-oracle baseguard check <0xAddress | SolanaMint | https://url> [--chain base]
 *   npx -p @baseguard1324/x402-oracle baseguard status
 *   npx -p @baseguard1324/x402-oracle baseguard enforcer
 */

const BASE_URL = (process.env.BASEGUARD_URL || "https://baseguard.xyz").replace(/\/+$/, "");
const API_KEY = (process.env.BASEGUARD_KEY || process.env.BASEGUARD_API_KEY || "").trim();

function printHelp() {
  console.log(`
BaseGuard CLI (https://baseguard.xyz) — 68 x402 v2 APIs · 42 MCP tools · 10 chains

Commands:
  demo                    Run a live zero-setup demo audit (uses 1/day free MCP trial)
  check <target>          Check an EVM address, Solana mint, or URL via /api/v1/action-gate (or free MCP trial)
  status                  Show live BaseGuard operational status, p50/p95 latency & 10-chain summary
  enforcer                Print the 5-line non-custodial pre-sign enforcer snippet (https://baseguard.xyz/enforcer.mjs)

Environment:
  BASEGUARD_KEY           Optional prepaid API key (from $1 at https://baseguard.xyz/credits)
  BASEGUARD_URL           Override API origin (default: https://baseguard.xyz)

Examples:
  baseguard demo
  baseguard check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --chain base
  baseguard check https://baseguard.xyz
`);
}

async function cmdStatus() {
  const res = await fetch(`${BASE_URL}/api/v1/status`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  console.log(JSON.stringify({
    service: data.service,
    version: data.version,
    status: data.overallStatus,
    liveLatency: data.liveLatency,
    chains: ["base", "polygon", "arbitrum", "avalanche", "optimism", "ethereum", "monad", "world", "bsc", "solana"],
    mcp: `${BASE_URL}/mcp`,
    enforcer: `${BASE_URL}/enforcer.mjs`,
    credits: `${BASE_URL}/credits`,
  }, null, 2));
}

async function callMcpTool(name, args) {
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  if (API_KEY) headers["X-BaseGuard-Key"] = API_KEY;
  const res = await fetch(`${BASE_URL}/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
  const rpc = await res.json();
  const txt = rpc?.result?.content?.[0]?.text;
  if (!txt) return rpc;
  try { return JSON.parse(txt); } catch { return { raw: txt }; }
}

async function cmdDemo() {
  console.log("Running live BaseGuard demo audit on Base USDC (0x8335...2913)...\n");
  const out = await callMcpTool("audit_token_risk", {
    address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  });
  console.log(JSON.stringify(out, null, 2));
  console.log(`\nNext step: Hard-block risky wallet signatures in 5 lines:`);
  console.log(`  import { createBaseGuardEnforcer } from "${BASE_URL}/enforcer.mjs";`);
  console.log(`  Starter prepaid key ($1 across 27 rails incl. TRON TRC-20 USDT): ${BASE_URL}/credits`);
}

async function cmdCheck(target, chain) {
  if (!target) {
    console.error("Error: missing <target>. Example: baseguard check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    process.exit(1);
  }
  if (API_KEY) {
    const res = await fetch(`${BASE_URL}/api/v1/action-gate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-BaseGuard-Key": API_KEY,
      },
      body: JSON.stringify({
        actionType: /^https?:\/\//i.test(target) ? "fetch_url" : "swap",
        target,
        ...(chain ? { chain } : {}),
      }),
    });
    const body = await res.json().catch(() => ({ status: res.status }));
    console.log(JSON.stringify(body, null, 2));
    return;
  }

  // No API key: use 1/day free MCP live trial on matching core tool
  const isUrl = /^https?:\/\//i.test(target);
  const isSol = !isUrl && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(target);
  const tool = isUrl ? "url_phishing_check" : isSol ? "solana_token_audit" : "audit_token_risk";
  const toolArgs = isUrl ? { url: target } : isSol ? { mint: target } : { address: target, ...(chain ? { chain } : {}) };
  const out = await callMcpTool(tool, toolArgs);
  console.log(JSON.stringify(out, null, 2));
}

function cmdEnforcer() {
  console.log(`// Drop-in Non-Custodial Pre-Sign Policy Enforcer (Zero Dependencies)
import { createBaseGuardEnforcer } from "${BASE_URL}/enforcer.mjs";

const enforcer = createBaseGuardEnforcer({
  maxUsdPerTx: 500,
  maxUsdPerDay: 2000,
  allowedChains: ["base", "arbitrum", "polygon", "ethereum"],
  apiKey: process.env.BASEGUARD_KEY, // or pass your @x402/fetch via fetchImpl
});

await enforcer.guardAction(
  { actionType: "swap", chain: "base", target: tokenAddress, amountUsd: 100 },
  () => wallet.sendTransaction(tx),
);`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = (args[0] || "help").toLowerCase();
  const chainIdx = args.indexOf("--chain");
  const chain = chainIdx >= 0 ? args[chainIdx + 1] : undefined;

  if (cmd === "help" || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
  }
  if (cmd === "status") return cmdStatus();
  if (cmd === "demo") return cmdDemo();
  if (cmd === "check") return cmdCheck(args[1], chain);
  if (cmd === "enforcer") return cmdEnforcer();
  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error("BaseGuard CLI error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
