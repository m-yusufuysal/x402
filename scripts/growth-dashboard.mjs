#!/usr/bin/env node
/**
 * BaseGuard + Fly402 + Flashloan Live Telemetry & Growth Dashboard
 * Zero dependencies (Node 18+ built-in fetch).
 * Usage: node scripts/growth-dashboard.mjs
 */

const RPC = "https://base-rpc.publicnode.com";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const COLD_WALLET = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const FLASHLOAN = "0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

async function rpc(method, params) {
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const data = await res.json();
  if (data.error) throw new Error(data.error.message);
  return data.result;
}

async function getUsdcBalance(address) {
  const data = "0x70a08231" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const hex = await rpc("eth_call", [{ to: USDC, data }, "latest"]);
  return Number(BigInt(hex)) / 1e6;
}

async function get24hUsdcInflows(address) {
  const latest = Number(BigInt(await rpc("eth_blockNumber", [])));
  const [bNow, bPrev] = await Promise.all([
    rpc("eth_getBlockByNumber", ["0x" + latest.toString(16), false]),
    rpc("eth_getBlockByNumber", ["0x" + Math.max(0, latest - 10000).toString(16), false]),
  ]);
  const secPerBlock = Math.max(
    0.1,
    (Number(BigInt(bNow.timestamp)) - Number(BigInt(bPrev.timestamp))) / 10000
  );
  const blocks24h = Math.min(600000, Math.round(86400 / secPerBlock));
  const toTopic = "0x" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");

  const ranges = [];
  for (let start = Math.max(0, latest - blocks24h); start < latest; start += 20000) {
    ranges.push([start, Math.min(start + 19999, latest)]);
  }
  const chunks = await Promise.all(
    ranges.map(([start, end]) =>
      rpc("eth_getLogs", [
        {
          address: USDC,
          fromBlock: "0x" + start.toString(16),
          toBlock: "0x" + end.toString(16),
          topics: [TRANSFER_TOPIC, null, toTopic],
        },
      ])
    )
  );
  const logs = chunks.flat();
  const totalUsdc = logs.reduce((sum, l) => sum + Number(BigInt(l.data)) / 1e6, 0);
  const uniquePayers = new Set(logs.map((l) => "0x" + l.topics[1].slice(-40))).size;
  return { count: logs.length, totalUsdc, uniquePayers };
}

async function checkUrl(url) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
    return { ok: res.ok, status: res.status, ms: Date.now() - t0 };
  } catch (err) {
    return { ok: false, status: "ERR", ms: Date.now() - t0 };
  }
}

async function getJson(url) {
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": "BaseGuard-Growth-Dashboard/1.0" },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function main() {
  const now = new Date().toISOString();
  console.log(`\n=== BASEGUARD / FLY402 / FLASHLOAN GROWTH DASHBOARD ===`);
  console.log(`Timestamp: ${now}\n`);

  const [
    walletUsdc,
    flashUsdc,
    inflows24h,
    npm7d,
    ghX402,
    ghFly402,
    bgX402,
    bgJwks,
    flyX402,
    flyUcp,
    flyDeals,
  ] = await Promise.all([
    getUsdcBalance(COLD_WALLET),
    getUsdcBalance(FLASHLOAN),
    get24hUsdcInflows(COLD_WALLET),
    getJson("https://api.npmjs.org/downloads/point/last-week/x402-token-risk-oracle"),
    getJson("https://api.github.com/repos/m-yusufuysal/x402"),
    getJson("https://api.github.com/repos/m-yusufuysal/fly402"),
    checkUrl("https://baseguard.xyz/.well-known/x402"),
    checkUrl("https://baseguard.xyz/.well-known/jwks.json"),
    checkUrl("https://fly.baseguard.xyz/.well-known/x402"),
    checkUrl("https://fly.baseguard.xyz/.well-known/ucp.json"),
    checkUrl("https://fly.baseguard.xyz/api/v1/steal-deals/feed.json"),
  ]);

  console.log("[1] ON-CHAIN REVENUE (Base Mainnet)");
  console.log(`  Cold Wallet Total : $${walletUsdc.toFixed(6)} USDC (${COLD_WALLET})`);
  console.log(
    `  Last 24h Inflow   : $${inflows24h.totalUsdc.toFixed(6)} USDC (${inflows24h.count} txs, ${inflows24h.uniquePayers} unique payers)`
  );
  console.log(`  Flashloan Contract: $${flashUsdc.toFixed(6)} USDC (${FLASHLOAN})\n`);

  console.log("[2] LIVE SERVICE HEALTH");
  console.log(`  baseguard.xyz/.well-known/x402     : ${bgX402.status} (${bgX402.ms}ms)`);
  console.log(`  baseguard.xyz/.well-known/jwks.json: ${bgJwks.status} (${bgJwks.ms}ms)`);
  console.log(`  fly.baseguard.xyz/.well-known/x402 : ${flyX402.status} (${flyX402.ms}ms)`);
  console.log(`  fly.baseguard.xyz/.well-known/ucp  : ${flyUcp.status} (${flyUcp.ms}ms)`);
  console.log(`  fly.baseguard.xyz/steal-deals/feed : ${flyDeals.status} (${flyDeals.ms}ms)\n`);

  console.log("[3] DISTRIBUTION & ADOPTION");
  console.log(`  npm (7d downloads): ${npm7d ? npm7d.downloads : "indexing (newly published)"}`);
  console.log(
    `  GitHub x402       : ${ghX402 ? `${ghX402.stargazers_count} stars, ${ghX402.forks_count} forks` : "unavailable"}`
  );
  console.log(
    `  GitHub fly402     : ${ghFly402 ? `${ghFly402.stargazers_count} stars, ${ghFly402.forks_count} forks` : "unavailable"}\n`
  );
}

main().catch((err) => {
  console.error("Dashboard error:", err.message);
  process.exit(1);
});
