# BaseGuard — x402 Autonomous AI Agent Token Risk Oracle

An end-to-end **agent-to-agent micro-payment API** built on the **x402 protocol (`HTTP 402 Payment Required` + Base USDC EIP-3009)**, designed to sell deterministic on-chain smart contract & ERC-20 security risk audits directly to autonomous AI agents at **$0.01 USDC per call**.

## Why This Niche?
DeFi, trading, and treasury AI agents cannot reliably verify token safety for free without risking honeypots, `SELFDESTRUCT` traps, unverified EIP-1967 proxies, or dynamic `setTax` / `blacklist` / `mint` rug-pulls. Paying **$0.01 USDC** before executing a $100–$100,000 swap is a clear positive-EV autonomous decision.

## Architecture & Endpoints

| Endpoint | Method | Price | Purpose |
| :--- | :--- | :--- | :--- |
| `/api/v1/token-risk-audit` | `POST` | **$0.01 USDC** | Deterministic on-chain risk audit (0–100 score, verdict, bytecode opcode/selector scan, EIP-1967 proxy inspection, SHA-256 attestation) |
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
