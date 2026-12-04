---
name: baseguard-x402
description: Autonomous pay-per-call on-chain Base token security, EIP-1967 proxy implementation, deployer rug-history, insider/bundle concentration, OFAC wallet compliance, and honeypot simulation oracle powered by x402 (HTTP 402 USDC on Base). Use whenever an AI agent or trading bot needs to verify a Base ERC-20 token or EVM wallet before swapping, approving, or transferring funds.
---

# BaseGuard x402 Security Oracle Skill

**Base URL:** `https://baseguard.xyz`
**Remote MCP Endpoint:** `https://baseguard.xyz/mcp`
**Network:** Base Mainnet (`base`, Chain ID `8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
**Zero API Keys:** Pay-per-call via standard `HTTP 402` (`X-PAYMENT` EIP-3009 USDC). HTTP 400/500 errors skip settlement (`$0.00` billed).

## Paid Endpoints

| Endpoint | Cost (USDC) | When to Use |
|---|---|---|
| `POST https://baseguard.xyz/api/v1/token-risk-audit` | `$0.01` | Fast pre-trade bytecode + EIP-1967 proxy implementation scan, `SELFDESTRUCT` / privileged selectors (`<30ms` cached) |
| `POST https://baseguard.xyz/api/v1/wallet-compliance-check` | `$0.02` | Real-time OFAC sanctions, cybercrime, phishing, mixer, and malicious deployer wallet screening |
| `POST https://baseguard.xyz/api/v1/deep-honeypot-audit` | `$0.05` | Full 6-layer BaseGuard Proprietary Consensus Engine (`L1_BYTECODE_VM`–`L6_THREAT_CONSENSUS`): swap tax sim + DEX liquidity & flashloan trap + deployer graph + top-10 bundle % + `gasShield` + `mevAndFlashloanSignals` + `ownerJustification` |
| `POST https://baseguard.xyz/api/v1/batch-risk-audit` | `$0.08` | Parallel batch audit for up to 10 Base tokens in 1 call (20% unit discount) |

## Quickstart (TypeScript `x402-fetch`)
```ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("base", process.env.BUYER_PRIVATE_KEY as `0x${string}`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("https://baseguard.xyz/api/v1/deep-honeypot-audit", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" }),
});
const audit = await res.json();
if (audit.risk.recommendedAction === "BLOCK" || audit.honeypotAnalysis?.isLikelyHoneypot) {
  throw new Error(`Blocked by BaseGuard: ${audit.risk.verdict} (${audit.risk.score}/100)`);
}
```

## Quickstart (MCP Server — Claude Code / Cursor / Antigravity / Windsurf)
```json
{
  "mcpServers": {
    "baseguard-x402": {
      "url": "https://baseguard.xyz/mcp"
    }
  }
}
```

## Discovery Specs
- Agent docs: `https://baseguard.xyz/llms.txt` & `https://baseguard.xyz/llms-full.txt`
- OpenAPI 3.1: `https://baseguard.xyz/openapi.json`
- MCP Server Card: `https://baseguard.xyz/.well-known/mcp/server-card.json`
- ERC-8004 / A2A Card: `https://baseguard.xyz/.well-known/agent-card.json`
- x402 Bazaar: `https://baseguard.xyz/api/v1/bazaar.json`
