# BaseGuard Token Risk Oracle — Agent-First Marketing & Launch Kit

Replace `https://baseguard-api-production.up.railway.app` with your deployed Railway HTTPS domain once live.

---

## 1. X (Twitter) Launch Thread (Developer & AI Agent Builder Tone)

**Tweet 1 (Hook):**
I built an API with zero Stripe, zero signup, zero API keys — and zero human customers.

It’s **BaseGuard Token Risk Oracle**: an x402 micro-payment security oracle on @base built purely for autonomous AI trading agents.

$0.01 USDC for bytecode + proxy implementation scans.
$0.05 USDC for deep honeypot + Uniswap/Aerodrome liquidity simulation.

Here’s how agents discover and pay it autonomously 👇

**Tweet 2 (The Problem / ROI):**
Why would an AI agent pay $0.01–$0.05 USDC before a swap?

Because 1 rug-pull or transfer-blocking honeypot costs $500+.
LLMs cannot reliably simulate `eth_call` transfers, inspect EIP-1967 implementation slots, or scan PUSH-aware bytecode opcodes on their own.

BaseGuard returns a 100% deterministic `SAFE | CAUTION | HIGH_RISK | CRITICAL` JSON verdict + SHA-256 attestation in <500ms.

**Tweet 3 (Zero-Friction x402 Flow):**
No onboarding. No dashboards. Just HTTP 402:
1. Agent reads `https://baseguard-api-production.up.railway.app/llms.txt` or `/.well-known/agent-card.json` (ERC-8004)
2. Calls `POST /api/v1/deep-honeypot-audit` -> gets `402 Payment Required`
3. Signs EIP-3009 USDC on Base via `x402-fetch` -> gets `200 OK` + verified audit.

Works out-of-the-box with Coinbase AgentKit, ElizaOS, and MCP (`npx baseguard-x402-mcp`).

**Tweet 4 (CTA):**
Try the free preview or point your agent directly at `/llms.txt`:
• Agent docs: `https://baseguard-api-production.up.railway.app/llms.txt`
• ERC-8004 card: `https://baseguard-api-production.up.railway.app/.well-known/agent-card.json`
• Bazaar manifest: `https://baseguard-api-production.up.railway.app/api/v1/bazaar.json`

Building a trading/DeFi agent on Base? Drop your repo below — happy to wire the 10-line x402 hook for you.

---

## 2. Farcaster Cast (`/base`, `/ai-agents`, `/devs` channels)

Shipped **BaseGuard Token Risk Oracle** — a pay-per-call x402 security oracle on Base for autonomous AI agents (no API keys, no subscriptions).

• `POST /api/v1/token-risk-audit` ($0.01 USDC): live EVM bytecode + EIP-1967 implementation scan, privileged selectors (`mint`/`setTax`/`blacklist`), SHA-256 attestation
• `POST /api/v1/deep-honeypot-audit` ($0.05 USDC): Uniswap V2 & Aerodrome liquidity check + live `eth_call` transfer honeypot simulation + owner supply concentration
• Ready for x402 Bazaar, ERC-8004, MCP (`smithery.yaml` included), AgentKit & ElizaOS

Point your agent here: `https://baseguard-api-production.up.railway.app/llms.txt`

---

## 3. Directory Submissions (Copy-Paste)

### A. x402 Bazaar (Automatic Indexing)
1. Deploy on Railway with `X402_NETWORK=base` + `CDP_API_KEY_ID` + `CDP_API_KEY_SECRET`.
2. Run 1 real $0.01 and 1 real $0.05 call via `npm run test:buyer -- --live`.
3. CDP Facilitator automatically indexes both `discoverable: true` endpoints with full `inputSchema` & `outputSchema`.

### B. `awesome-x402` & `awesome-mcp-servers` PR Entry
```markdown
- **[BaseGuard Token Risk Oracle](https://baseguard-api-production.up.railway.app/llms.txt)** — Autonomous x402 pay-per-call smart contract & honeypot risk oracle on Base ($0.01 bytecode/proxy audit, $0.05 deep DEX liquidity + `eth_call` transfer simulation). Includes MCP server, ERC-8004 agent card, and AgentKit/ElizaOS integrations.
```

### C. Smithery.ai & Glama.ai MCP Listing
- **Package / Repo:** Push this project to a public GitHub repo and submit at `https://smithery.ai/new` (`smithery.yaml` is already configured).
- **Short Description:** `Pay-per-call Base token & smart contract honeypot/rug-pull risk oracle powered by x402 USDC micropayments.`
- **Tags:** `x402`, `base`, `defi`, `security`, `honeypot`, `erc-8004`, `usdc`, `web3`

---

## 4. Discord / Telegram Developer Post (Coinbase Developer Platform, ElizaOS, Virtuals)

Hey builders — if you're shipping an autonomous trading or DeFi agent on Base, I just launched **BaseGuard**, a zero-API-key pre-trade security oracle using **x402**:
- **$0.01 USDC** (`POST /api/v1/token-risk-audit`): bytecode + EIP-1967 implementation scan + privileged selectors
- **$0.05 USDC** (`POST /api/v1/deep-honeypot-audit`): Uniswap V2 / Aerodrome pool check + live `eth_call` transfer honeypot simulation + owner supply %
- Drop-in TypeScript snippets for **AgentKit** (`integrations/agentkit-tool.ts`) and **ElizaOS** (`integrations/elizaos-action.ts`), plus an **MCP server**.
- Machine-readable docs for your agent: `https://baseguard-api-production.up.railway.app/llms.txt`

Would love feedback on any extra risk signals your trading agents need!

---

## 5. Automated Daily Traffic Loop (`scripts/marketing-alert-bot.ts`)

Run this daily (or schedule via `/schedule` or GitHub Actions) to scan trending/new Base tokens and generate ready-to-post alerts that drive developers straight to your `/llms.txt`:
```bash
PUBLIC_BASE_URL=https://baseguard-api-production.up.railway.app npm run marketing:alerts -- 0xTOKEN_ADDRESS_1 0xTOKEN_ADDRESS_2
```
