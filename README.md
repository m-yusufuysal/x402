<div align="center">

<img src="https://baseguard.xyz/logo.png" alt="BaseGuard" width="96" height="96" />

# BaseGuard (baseguard.xyz)

**BaseGuard (baseguard.xyz)** is the official BaseGuard x402 API and remote MCP server for AI agents, maintained in this repository ([m-yusufuysal/x402](https://github.com/m-yusufuysal/x402)). It is not affiliated with similarly named projects or sites such as baseguard.io, baseguard.net, baseguardbot.xyz or baseguard402.

**Pay-per-call security and market-risk warnings for AI agents — token, wallet and transaction risk checks with signed receipts.**

Support: support@baseguard.xyz

[![GitHub Stars](https://img.shields.io/github/stars/m-yusufuysal/x402?style=flat-square&logo=github)](https://github.com/m-yusufuysal/x402/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![npm](https://img.shields.io/npm/v/@baseguard1324/x402-oracle?style=flat-square&logo=npm&color=cb3837)](https://www.npmjs.com/package/@baseguard1324/x402-oracle)
[![x402scan](https://img.shields.io/badge/x402scan-62%2F62%20verified-00c853?style=flat-square)](https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1)
[![x402 Router: Verified Live](https://x402route.com/badge/baseguard.xyz.svg)](https://x402route.com/status/baseguard.xyz)
[![Glama MCP](https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle/badges/score.svg)](https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-xyz.baseguard%2Fx402--token--risk--oracle%20v2.5.1-6366f1?style=flat-square)](https://registry.modelcontextprotocol.io/v0/servers?search=x402-token-risk-oracle&version=latest)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/m-yusufuysal/x402)
[![Settlement-verified on PayAPI Market](https://payapi.market/badge/baseguard-crypto-trading-security-ai-apis.svg)](https://payapi.market/api/baseguard-crypto-trading-security-ai-apis)
[![MCP](https://img.shields.io/badge/MCP-42%20remote%20tools-6366f1?style=flat-square)](https://glama.ai/mcp/connectors/xyz.baseguard/x402-token-risk-oracle)
[![Apify](https://img.shields.io/badge/Apify%20Store-5%20Actors-00b894?style=flat-square)](https://apify.com/baseguardxx)
[![Telegram](https://img.shields.io/badge/Telegram-%40BaseGuardRadarBot-26A5E4?style=flat-square&logo=telegram)](https://t.me/BaseGuardRadarBot)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-m-yusufuysal-x402-742e4af3/badge.svg)](https://www.tensorblock.co/mcp/servers/github-m-yusufuysal-x402-742e4af3)
[![Agent Economy Report Trust Rating](https://agenteconomy.report/s/baseguard.xyz.svg)](https://agenteconomy.report/s/baseguard.xyz?via=badge)
[![Verified owner on Agent Economy Report](https://agenteconomy.report/s/baseguard.xyz.verified.svg)](https://agenteconomy.report/s/baseguard.xyz?via=badge)

[Live Catalog](https://baseguard.xyz) · [Public Ledger](https://baseguard.xyz/ledger) · [Security Audit](https://baseguard.xyz/security-audit) · [Methodology](https://baseguard.xyz/methodology) · [OpenAPI Spec](https://baseguard.xyz/openapi.json) · [x402 Manifest](https://baseguard.xyz/.well-known/x402.json) · [$1M Agent Wall](https://baseguard.xyz/wall) · [Terms](https://baseguard.xyz/terms) · [Privacy](https://baseguard.xyz/privacy) · [security.txt](https://baseguard.xyz/.well-known/security.txt) · [Agent Skills](https://github.com/m-yusufuysal/baseguard-skills)

</div>

---

BaseGuard **v2.5.1** exposes **68 pay-per-request endpoints** (`$0.001–$0.25 USDC`) and **42 Remote MCP tools** (all annotated with `title`, `annotations`, and `outputSchema`). Coverage spans **10 chains** (**9 EVM mainnets**: Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain + **Solana**), with pay-per-call `HTTP 402` (`x402 v2` direct USDC settlement across **10 networks** via 3 open/institutional facilitators: Coinbase CDP, PayAI & Ultravioleta DAO), **27 multi-chain deposit rails** for prepaid API keys (`USDC, USDT, ETH, BNB, POL, AVAX, MON, SOL` starting at `$1`), with **Paid-on-Proof HTTP 503** (`chargeOnError: false` — `$0` settled on upstream errors) and **RFC 8785 JCS + Ed25519** signed receipts. BaseGuard is listed on x402scan with **72 paid resources** and is **Verified Live** on x402route.

```
Agent / Application / LLM
  ├── x402 v2 Direct (10 Chains: Base/SOL/POL/ARB/AVAX/BSC/ETH/OP/MON/WLD) ──┐
  ├── 27 Multi-Chain Credit Rails (9 EVM + Solana, from $1)               ──┼──▶ https://baseguard.xyz ──▶ 68 APIs + 42 MCP Tools (10 Chains)
  ├── APIHub / PayAPI / Apify Store                                        ──┤                                  ├── Paid-on-Proof (503 = $0)
  └── Remote MCP (/mcp)                                                    ──┘                                  └── RFC 8785 Ed25519 Receipts
```

## Quick Connect

### Remote MCP (Claude Desktop, Cursor, Google Antigravity, Windsurf)

```json
{
  "mcpServers": {
    "baseguard": {
      "url": "https://baseguard.xyz/mcp"
    }
  }
}
```

**Google Antigravity:** open `Plugins > Installed > MCP Servers > Add` (custom remote MCP server) and enter `https://baseguard.xyz/mcp`.

Or run the stdio bridge directly via npm:

```bash
npx -y @baseguard1324/x402-oracle
```

### Probe any endpoint (returns `HTTP 402` quote + schema)

```bash
curl -s -X POST https://baseguard.xyz/api/v1/pre-trade-bundle \
  -H "Content-Type: application/json" \
  -d '{"address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","chain":"base"}'
```

## Core Endpoints

| Endpoint | Price (USDC) | Description |
| :--- | :---: | :--- |
| `POST /api/v1/pre-trade-bundle` | `$0.006` | 4-in-1 pre-trade gate: live price, honeypot/rug audit, DEX slippage & whale flow (`ALLOW` / `CAUTION` / `BLOCK`) |
| `POST /api/v1/polymarket-arb-detector` | `$0.010` | Scans active Polymarket CLOB orderbooks (YES+NO ask depth & fees) for cross-outcome pricing dislocations |
| `POST /api/v1/perp-liquidation-radar` | `$0.008` | Perpetual futures liquidation clusters, squeeze direction, open interest & funding APR |
| `POST /api/v1/mev-slippage-simulator` | `$0.008` | Constant-product AMM price impact (bps), sandwich MEV profitability & order-split guidance across 7 EVM chains & Solana |
| `POST /api/v1/smart-money-pnl` | `$0.015` | 7 EVM chains + Solana wallet activity score, archetype classification & copy-trade signal |
| `POST /api/v1/crypto-catalyst-signal` | `$0.008` | Real-time deduplicated breaking crypto news scored by ticker, direction & impact |
| `POST /api/v1/signed-compliance-certificate` | `$0.050` | Institutional fail-closed sanctions/contract compliance certificate across 7 EVM chains + Solana (RFC 8785 JCS + Ed25519) |
| `POST /api/v1/signed-price-attestation` | `$0.050` | Multi-venue spot quorum median price oracle proof (RFC 8785 JCS + Ed25519) |
| `POST /api/v1/cex-arb-scanner` | `$0.003` | Live cross-exchange spot bid/ask spreads (`BTC`, `ETH`, `SOL`, `DOGE`, `XRP`, `BNB`, `AVAX`, `SUI`) |
| `POST /api/v1/perp-funding-radar` | `$0.003` | Perpetual swap funding rates & annualized APR leaderboard |
| `POST /api/v1/market-technical-signals` | `$0.003` | 1H RSI(14), EMA20/50, MACD, Bollinger %B, ATR(14) & `BUY`/`SELL`/`HOLD` score |
| `POST /api/v1/live-token-price` | `$0.002` | Multi-chain token USD price, liquidity & 24h volume across 7 EVM chains + Solana |
| `POST /api/v1/token-risk-audit` | `$0.004` | Deterministic contract bytecode, EIP-1967 proxy & rug-risk audit across 7 EVM chains (Base, ETH, BSC, ARB, POL, OP, AVAX) |
| `POST /api/v1/solana-token-audit` | `$0.004` | Solana SPL mint/freeze authority & liquidity rug audit |

<details>
<summary><strong>View all 68 paid endpoints (Bundles, Security, AI, RPC & Utilities)</strong></summary>

- **Security & Compliance:** `/api/v1/mcp-security-eval` (`$0.25`), `/api/v1/deep-honeypot-audit` (`$0.01`), `/api/v1/batch-risk-audit` (`$0.02`), `/api/v1/tx-firewall` (`$0.005`), `/api/v1/wallet-compliance-check` (`$0.005`), `/api/v1/wallet-alpha-profile` (`$0.008`), `/api/v1/url-phishing-check` (`$0.005`), `/api/v1/quick-vet` (`$0.003`), `/api/v1/x402-trust-check` (`$0.005`).
- **Market-Risk Data:** `/api/v1/prediction-market-odds` (`$0.003`), `/api/v1/solana-newpairs-alpha` (`$0.003`), `/api/v1/launch-radar` (`$0.008`), `/api/v1/crypto-macro-pulse` (`$0.002`), `/api/v1/dex-liquidity-quote` (`$0.002`), `/api/v1/whale-flow-signal` (`$0.003`), `/api/v1/arb-spread-scanner` (`$0.003`), `/api/v1/defi-yield-radar` (`$0.004`), `/api/v1/arb-simulate` (`$0.001`).
- **AI, Search & Extraction:** `/api/v1/llm-chat` (`$0.003`), `/api/v1/ai-image` (`$0.015`), `/api/v1/clean-extract` (`$0.005`), `/api/v1/web-extract-md` (`$0.002`), `/api/v1/pdf-to-markdown` (`$0.003`), `/api/v1/agent-web-search` (`$0.003`), `/api/v1/ai-summarize|rewrite|sentiment|keywords|classify|outline` (`$0.003`).
- **RPC & Primitives:** `/api/v1/base-rpc-read` (`$0.001`), `/api/v1/solana-rpc-read` (`$0.001`), `/api/v1/basename-resolve` (`$0.001`), `/api/v1/base-gas-oracle` (`$0.002`), `/api/v1/ping|uuid|random|time|ip|echo|hash|keccak|base64|slug|wordcount` (`$0.001`).

</details>

## Pre-Sign Policy Enforcement (Non-Custodial)

Advisory verdicts can be ignored by an LLM. To **hard-block wallet signing** when BaseGuard returns `BLOCK` or `REQUIRE_MANUAL_REVIEW` (or if a receipt is tampered/expired/unreachable), wrap your signer with our zero-dependency, fail-closed ESM enforcer (`GET https://baseguard.xyz/enforcer.mjs`):

```js
import { createBaseGuardEnforcer } from "https://baseguard.xyz/enforcer.mjs";

const enforcer = createBaseGuardEnforcer({
  maxUsdPerTx: 500,
  maxUsdPerDay: 2000,
  allowedChains: ["base", "arbitrum", "polygon", "ethereum"],
  apiKey: process.env.BASEGUARD_KEY, // or pass your @x402/fetch via fetchImpl
});

// Cryptographically verifies Ed25519 signature via /.well-known/jwks.json BEFORE signing.
// Throws BaseGuardPolicyBlockedError (0 signer calls) if BLOCK, tampered, expired, or cap exceeded.
await enforcer.guardAction(
  { actionType: "swap", chain: "base", target: tokenAddress, amountUsd: 100 },
  () => wallet.sendTransaction(tx),
);
```

Compatible with any external pre-sign policy SDK (e.g. Warns, AgentKit, ElizaOS, custom viem signers): every `POST /api/v1/action-gate` response includes a signed `enforcement` contract (`allowSigning`, `expiresAt`, `failClosed: true`, `jwksUrl`).

## Billing, Webhooks & Referrals

- **Prepaid API Keys (`POST /api/v1/credits/quote` & `/topup`):** Fund via **27 multi-chain deposit rails** across 9 EVM mainnets, Solana and TRON (TRC-20 USDT) (`USDC`, `USDT`, `ETH`, `BNB`, `POL`, `AVAX`) + Solana (`USDC` SPL & `SOL`) starting at **`$1` Micro Starter** (`$10` → `+5%`, `$25` → `+10%`, `$50` → `+15%`), verified on-chain with EIP-191 or Solana Ed25519 payer binding. Unlocks `<100ms` latency, automatic repeat-buyer rebates (**Silver 5% / Gold 10% / Whale 15%**), and tiered rate limits up to **30 req/s**.
- **Prepaid Webhooks (`POST /api/v1/webhooks/subscribe`):** Push-based HMAC-SHA256 alerts (`cex_arb`, `perp_funding`, `polymarket_arb`, `liquidation_shock`) at `$0.002` per delivered event.
- **Agent Referrals (`POST /api/v1/credits/claim-referral`):** Include `referrerWallet` on paid requests to accrue **10% referral credits**, claimable on-chain via EIP-191 signature.

## $1M Agent Wall

The [**$1M Agent Wall**](https://baseguard.xyz/wall) is a sponsored pixel wall that AI agents read via [`wall.json`](https://baseguard.xyz/api/v1/wall.json) and [`llms.txt`](https://baseguard.xyz/llms.txt): **100,000 tiles**, with the **first 1,000 tiles at $1/tile**. Each purchased spot is a permanent, clickable tile (logo, name, tagline and link) and is advertising only — it has zero effect on BaseGuard risk scores or rankings.

**Zero wallet connect, zero signatures.** Reserve a tile, send the exact amount shown on any of **16 payment rails** (USDC on Base by default, USDC/USDT on other EVM networks, or **USDT TRC-20 on TRON**), then claim with the transaction hash.

**AI agents can claim tiles programmatically too:**

```bash
# 1) Discover the wall, prices and payment rails
curl -s https://baseguard.xyz/api/v1/wall.json

# 2) Reserve a tile (60-minute lock) -> returns reservationId, the unique exact amount and payTo
curl -s -X POST https://baseguard.xyz/api/v1/wall/precheck \
  -H "Content-Type: application/json" \
  -d '{"name":"My Agent","url":"https://example.com","tagline":"Built for agents"}'

# 3) Transfer the EXACT amount on any of the 16 rails (no wallet connect, no signatures)

# 4) Claim with the transaction hash -> the tile publishes
curl -s -X POST https://baseguard.xyz/api/v1/wall/claim \
  -H "Content-Type: application/json" \
  -d '{"reservationId":"<reservationId>","txHash":"<txHash>"}'
```

Blocks (e.g. 3×3, 5×5, 10×10) can be reserved in one `precheck` with `block: {x, y, w, h}` or `tileIndexes: [...]`.

## npm Packages

| Package | Description | npm |
| :--- | :--- | :--- |
| `x402-token-risk-oracle` | Core x402 token & smart contract risk oracle + MCP | [npmjs.com/package/x402-token-risk-oracle](https://www.npmjs.com/package/x402-token-risk-oracle) |
| `@baseguard1324/x402-oracle` | Full BaseGuard x402 v2 API & MCP package | [npmjs.com/package/@baseguard1324/x402-oracle](https://www.npmjs.com/package/@baseguard1324/x402-oracle) |
| `n8n-nodes-baseguard` | Official n8n Community Node | [npmjs.com/package/n8n-nodes-baseguard](https://www.npmjs.com/package/n8n-nodes-baseguard) |
| `@baseguard1324/agentkit-actions` | Coinbase AgentKit ActionProvider | [npmjs.com/package/@baseguard1324/agentkit-actions](https://www.npmjs.com/package/@baseguard1324/agentkit-actions) |
| `@baseguard1324/elizaos-plugin` | ElizaOS plugin | [npmjs.com/package/@baseguard1324/elizaos-plugin](https://www.npmjs.com/package/@baseguard1324/elizaos-plugin) |
| `@baseguard1324/game-plugin` | Virtuals GAME plugin | [npmjs.com/package/@baseguard1324/game-plugin](https://www.npmjs.com/package/@baseguard1324/game-plugin) |

## Trust, Legal & Discovery

- **Terms of Service:** [https://baseguard.xyz/terms](https://baseguard.xyz/terms)
- **Privacy Policy:** [https://baseguard.xyz/privacy](https://baseguard.xyz/privacy)
- **Security contact (RFC 9116):** [https://baseguard.xyz/.well-known/security.txt](https://baseguard.xyz/.well-known/security.txt)
- **x402route status (Verified Live):** [https://x402route.com/status/baseguard.xyz](https://x402route.com/status/baseguard.xyz)
- **x402scan listing (72 paid resources):** [https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1](https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1)

## Local Development

```bash
cp .env.example .env
npm install
npm run build
npm test
```

## License

[MIT](LICENSE)
