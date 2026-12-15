---
name: baseguard-x402
description: Pay-per-call security and market-risk data for AI agents — token contract risk checks, honeypot/proxy audits, wallet safety and compliance screening, phishing checks, liquidation/funding market-risk alerts, and MCP security evaluation. 59 x402 v2 endpoints + 42 Remote MCP tools, USDC on Base, no API key required.
---

# BaseGuard v2.5.0 — Security & Market-Risk Data for Agents

- **Base URL:** `https://baseguard.xyz`
- **Remote MCP Endpoint (42 tools):** `https://baseguard.xyz/mcp`
- **Network:** Base Mainnet (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **Payment:** x402 v2 pay-per-call (`$0.001–$0.25` USDC) or prepaid credits from `$1`. No API key needed for x402 calls.
- **Paid-on-Proof:** upstream errors return HTTP 503 with `chargeOnError: false` — $0 settled.
- **Signed receipts:** Ed25519-signed, verifiable at `https://baseguard.xyz/verify-receipt`.
- **Support:** support@baseguard.xyz

BaseGuard is informational security/market-risk data only: no custody, no trade execution, no automated strategies, no return promises, no personalized investment advice.

## What it covers

- **Token & contract risk:** token risk audit, deep honeypot audit, batch risk audit, launch radar, Solana SPL token audit (data coverage; settlement on Base)
- **Wallet safety:** tx firewall (pre-sign simulation), wallet compliance (OFAC/phishing/mixer screening), wallet profile
- **Market-risk alerts:** liquidation clusters, funding-rate warnings, whale flow, prediction-market odds, macro pulse
- **Agent infrastructure:** MCP security eval, x402 endpoint trust check, URL phishing check, clean web extraction
- **Base data:** Basename resolve, gas oracle, live token price, DEX liquidity/slippage quotes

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
