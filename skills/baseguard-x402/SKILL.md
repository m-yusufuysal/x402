---
name: baseguard-x402
description: Pay-per-call security and market-risk data for AI agents across 7 EVM chains (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche) + Solana — token contract risk checks, honeypot/proxy audits, wallet compliance, liquidation/funding alerts, and MCP evals. 59 x402 v2 endpoints + 42 Remote MCP tools, Paid-on-Proof, 22 deposit rails from $1.
---

# BaseGuard v2.5.1 — Multi-Chain Security & Market-Risk Data for Agents

- **Base URL:** `https://baseguard.xyz`
- **Remote MCP Endpoint (42 tools):** `https://baseguard.xyz/mcp`
- **x402 Direct Settlement (6 Networks):** Base (`eip155:8453`, Coinbase CDP) + Solana (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`), Polygon (`eip155:137`), Arbitrum (`eip155:42161`), Avalanche (`eip155:43114`), and BSC (`eip155:56`) via PayAI Facilitator.
- **Prepaid API Keys (22 Multi-Chain Rails):** Deposit `USDC`, `USDT`, `ETH`, `BNB`, `POL`, `AVAX`, or `SOL` across Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche & Solana starting at `$1` (`/credits`).
- **Paid-on-Proof:** upstream errors return HTTP 503 with `chargeOnError: false` — $0 settled.
- **Signed receipts:** Ed25519-signed, verifiable at `https://baseguard.xyz/verify-receipt`.
- **Support:** support@baseguard.xyz

BaseGuard is informational security/market-risk data only: no custody, no trade execution, no automated strategies, no return promises, no personalized investment advice.

## What it covers

- **Token & contract risk:** token risk audit, deep honeypot audit, batch risk audit, launch radar across 7 EVM chains (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche) + Solana SPL token audit
- **Wallet safety:** tx firewall (pre-sign simulation), wallet compliance (OFAC/phishing/mixer screening), wallet profile across all 8 chains
- **Market-risk alerts:** liquidation clusters, funding-rate warnings, whale flow, prediction-market odds, macro pulse
- **Agent infrastructure:** MCP security eval, x402 endpoint trust check, URL phishing check, clean web extraction
- **On-chain RPC & DEX data:** multi-chain EVM RPC read, Basename resolve, multi-chain gas oracle, live token price, DEX liquidity/slippage quotes

Full catalog with per-endpoint prices and schemas: `https://baseguard.xyz/llms.txt` and `https://baseguard.xyz/.well-known/x402.json`. Methodology and timestamped alert history: `https://baseguard.xyz/methodology`, `https://baseguard.xyz/alert-history`.

## MCP quickstart (Claude / Cursor / OpenClaw / Windsurf)

```json
{
  "mcpServers": {
    "baseguard-x402": {
      "url": "https://baseguard.xyz/mcp"
    }
  }
}
```

## x402 quickstart (TypeScript)

```ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("base", process.env.BUYER_PRIVATE_KEY as `0x${string}`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("https://baseguard.xyz/api/v1/token-risk-audit", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ tokenAddress: "0x4200000000000000000000000000000000000006" }),
});
const audit = await res.json();
```
