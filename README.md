# BaseGuard — x402 Autonomous AI Agent Token Risk Oracle

An end-to-end **agent-to-agent micro-payment API (v1.6.0)** built on the **x402 v2/v1 protocol (`HTTP 402 Payment Required` + Base USDC EIP-3009)** and Native ETH/WETH rail, offering **17 pay-per-call Base endpoints ($0.001–$0.08 USDC)** with zero API keys, Paid-on-Proof HTTP 503 defect protection, and SHA-256 attestations.

## Why This Niche?
DeFi, trading, and treasury AI agents cannot reliably verify token safety for free without risking honeypots, `SELFDESTRUCT` traps, unverified EIP-1967 proxies, or dynamic `setTax` / `blacklist` / `mint` rug-pulls. Paying **$0.01 USDC** before executing a $100–$100,000 swap is a clear positive-EV autonomous decision.

## Architecture & Endpoints

| Endpoint | Method | Price | Purpose |
| :--- | :--- | :--- | :--- |
| `/api/v1/basename-resolve` | `POST` | **$0.001 USDC** | Base ENS (`.base.eth`) forward & reverse resolver via Base Mainnet L2Resolver (300s hot cache) |
| `/api/v1/base-gas-oracle` | `POST` | **$0.002 USDC** | Live Base EIP-1559 gas fee & USD swap cost oracle |
| `/api/v1/live-token-price` | `POST` | **$0.002 USDC** | Real-time Base token USD price, 24h change, volume & deepest pool liquidity |
| `/api/v1/dex-liquidity-quote` | `POST` | **$0.002 USDC** | Base DEX pool depth, constant-product slippage (bps), price impact % & execution risk (15s cache) |
| `/api/v1/quick-vet` | `POST` | **$0.003 USDC** | Ultra-fast pre-trade Base token gate (`ALLOW` / `CAUTION` / `BLOCK`) |
| `/api/v1/prediction-market-odds` | `POST` | **$0.003 USDC** | Live prediction market implied yes/no probabilities & 24h volume |
| `/api/v1/whale-flow-signal` | `POST` | **$0.003 USDC** | 5m/1h/24h buy/sell order-flow pressure, volume/liquidity velocity & whale flow signal (20s cache) |
| `/api/v1/token-risk-audit` | `POST` | **$0.01 USDC** | Deterministic on-chain risk audit (0–100 score, verdict, bytecode opcode/selector scan, EIP-1967 proxy inspection, SHA-256 attestation) |
| `/api/v1/tx-firewall` | `POST` | **$0.02 USDC** | Pre-sign calldata & unlimited approval drainer firewall + live `eth_call` revert simulation |
| `/api/v1/deep-honeypot-audit` | `POST` | **$0.05 USDC** | Full 6-layer honeypot, MEV & flashloan consensus audit |
| `/api/v1/samples` | `GET` | Free | Real, unredacted SHA-256 verifiable sample outputs across high-frequency & security endpoints |
| `/api/v1/health` | `GET` | Free | Live status, active Base network, pricing, facilitator mode, and reliability metrics |
| `/api/v1/preview?address=0x...` | `GET` | Free | Validates address format and previews locked security checks to convert agents to the paid endpoint |
| `/.well-known/agent-card.json` | `GET` | Free | **ERC-8004 & A2A** compliant identity, capabilities, skills, and x402 payment card |
| `/.well-known/agent-registration.json` | `GET` | Free | **ERC-8004** domain ownership verification manifest |
| `/llms.txt` | `GET` | Free | Concise agent-readable Markdown specification with pricing, schemas, and `x402-fetch` snippets |
| `/api/v1/bazaar.json` | `GET` | Free | **x402 Bazaar** discovery manifest (in addition to schemas embedded in every `402` response) |
| `/api/v1/metrics` | `GET` | Free / Bearer | Revenue, 402 challenge count, payer wallets, conversion rate, and recent settlements |

## Quick Start

```bash
cp .env.example .env
npm install
npm run dev
```

### Run Automated Tests & Buyer Agent Simulation
```bash
# Full Vitest E2E + edge-case suite
npm test

# Autonomous Test Buyer Agent (self-contained local E2E: Discovery -> 402 -> EIP-3009 Sign -> X-PAYMENT -> 200 OK -> Metrics)
npm run test:buyer

# Live Test Buyer Agent against a running server + Base Sepolia testnet USDC
API_BASE_URL=https://your-service.up.railway.app BUYER_PRIVATE_KEY=0x... npm run test:buyer -- --live
```

## Developer SDK & Agent Framework Integrations

### TypeScript SDK (`src/sdk/baseguard-client.ts`)
```ts
import { createSigner, wrapFetchWithPayment } from "x402-fetch";
import { BaseGuardClient } from "./src/sdk/baseguard-client.js";

const signer = await createSigner("base", process.env.BUYER_PRIVATE_KEY as `0x${string}`);
const bg = new BaseGuardClient({
  baseUrl: "https://baseguard.xyz",
  fetchImpl: wrapFetchWithPayment(fetch, signer),
});

const identity = await bg.basenameResolve({ query: "jesse.base.eth" }); // $0.001
const quote = await bg.dexLiquidityQuote({
  tokenAddress: "0x4200000000000000000000000000000000000006",
  tradeSizeUsd: 5000,
}); // $0.002
const flow = await bg.whaleFlowSignal({
  tokenAddress: "0x4200000000000000000000000000000000000006",
}); // $0.003
```

### Coinbase AgentKit (`integrations/coinbase-agentkit.ts`)
```ts
import { baseGuardActionProvider } from "./integrations/coinbase-agentkit.js";

const provider = baseGuardActionProvider({
  network: "base",
  buyerPrivateKey: process.env.BUYER_PRIVATE_KEY as `0x${string}`,
});
const actions = provider.getActions();
```

### ElizaOS Plugin (`integrations/elizaos-plugin.ts`)
```ts
import { baseGuardPlugin } from "./integrations/elizaos-plugin.js";

// Register in your ElizaOS character config:
// plugins: [baseGuardPlugin]
```

### Zero-Dependency Local MCP Stdio Bridge (`bin/baseguard-mcp-bridge.mjs`)
For Claude Desktop, Cursor, or Windsurf (connects to all 19 remote MCP tools):
```json
{
  "mcpServers": {
    "baseguard-x402": {
      "command": "node",
      "args": ["/absolute/path/to/x402-agent-api/bin/baseguard-mcp-bridge.mjs"],
      "env": {
        "BASEGUARD_MCP_URL": "https://baseguard.xyz/mcp"
      }
    }
  }
}
```

## MCP Server (Claude Desktop / Cursor / Autonomous Agents)

Build the project (`npm run build`) and add to your MCP client config:

```json
{
  "mcpServers": {
    "baseguard-x402-oracle": {
      "command": "node",
      "args": ["/absolute/path/to/x402-agent-api/dist/mcp-server.js"],
      "env": {
        "API_BASE_URL": "https://your-service.up.railway.app",
        "X402_NETWORK": "base-sepolia",
        "BUYER_PRIVATE_KEY": "0xYOUR_AGENT_WALLET_PRIVATE_KEY"
      }
    }
  }
}
```

Exposed MCP tools:
- `get_oracle_status` (Free)
- `preview_token_audit` (Free)
- `audit_token_risk` ($0.01 USDC via `x402-fetch`; if `BUYER_PRIVATE_KEY` is omitted, returns the structured `402` payment challenge so the caller can decide)

## Switching Testnet ↔ Mainnet (Single Env Variable)
Change one environment variable:
- Testnet: `X402_NETWORK=base-sepolia`
- Mainnet: `X402_NETWORK=base` (also set `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` for Coinbase CDP Facilitator)

See [GO_LIVE_CHECKLIST.md](./GO_LIVE_CHECKLIST.md) for Railway deployment, x402 Bazaar indexing, and ERC-8004 registration steps.
