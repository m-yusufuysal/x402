// 15-line autonomous x402 v2 buyer calling BaseGuard /deep-research ($0.05) & /action-gate ($0.01)
// Works across 10 chains (Base, Polygon, Arbitrum, Avalanche, Optimism, Ethereum, Monad, World, BSC, Solana)
import { wrapFetchWithPayment } from "x402-fetch";
import { privateKeyToAccount } from "viem/accounts";

const account = privateKeyToAccount(process.env.BUYER_PRIVATE_KEY);
const fetchWithPay = wrapFetchWithPayment(fetch, account);

const res = await fetchWithPay("https://baseguard.xyz/api/v1/deep-research", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ query: "x402 protocol adoption 2026", maxSources: 3 }),
});

console.log(await res.json());
