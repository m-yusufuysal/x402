# BaseGuard Token Risk Oracle — One-Shot Ecosystem Distribution Pack

Live Production Base URL: `https://baseguard-api-production.up.railway.app`
Receiving Base Mainnet Wallet: `0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5`

---

## 1. Publish MCP Package to npm (1 Command)
```bash
cd /Users/yusufmacbook/.gemini/antigravity/scratch/x402-agent-api
npm login
npm run build
npm publish --access public
```
Once published, any Claude/Cursor/autonomous agent can install BaseGuard with:
```bash
npx -y x402-token-risk-oracle
```

---

## 2. Submit to Official MCP Registry, Smithery & Glama
1. Push this directory to a public GitHub repo (e.g. `https://github.com/<you>/baseguard-x402-oracle`).
2. **Smithery.ai:** Visit https://smithery.ai/new -> paste your GitHub repo URL (`smithery.yaml` is preconfigured).
3. **Glama.ai:** Visit https://glama.ai/mcp/servers -> submit your GitHub repo (`glama.json` is preconfigured).
4. **Official MCP Registry:** Submit `server.json` via `mcp-publisher publish` after updating the GitHub URL inside `server.json`.

---

## 3. Trigger Automatic x402 Bazaar Indexing
Run 1 real Base Mainnet call for each tier (money goes right back to your own receiving wallet):
```bash
API_BASE_URL=https://baseguard-api-production.up.railway.app \
X402_NETWORK=base \
BUYER_PRIVATE_KEY=0xYOUR_FUNDED_TEST_WALLET_KEY \
npm run test:buyer -- --live
```
Coinbase CDP Facilitator automatically indexes all `discoverable: true` endpoints (`/api/v1/token-risk-audit`, `/api/v1/deep-honeypot-audit`, `/api/v1/batch-risk-audit`).

---

## 4. Open-Source Awesome Lists (Copy-Paste PR Lines)

### `awesome-x402`
```markdown
- **[BaseGuard Token Risk Oracle](https://baseguard-api-production.up.railway.app/llms.txt)** — High-throughput, block-cached smart contract, EIP-1967 proxy, DEX liquidity & honeypot risk oracle on Base ($0.01 standard, $0.05 deep honeypot, $0.08 batch up to 10 tokens). Includes OpenAPI 3.1, ERC-8004 card, MCP server, and TypeScript/Python SDKs.
```

### `awesome-mcp-servers`
```markdown
- **[BaseGuard x402 Token Risk Oracle](https://baseguard-api-production.up.railway.app/llms.txt)** - Pay-per-call Base token & smart contract honeypot/rug-pull risk oracle powered by x402 USDC micropayments (`npx x402-token-risk-oracle`).
```

### `awesome-base`
```markdown
- **[BaseGuard Token Risk Oracle](https://baseguard-api-production.up.railway.app/llms.txt)** — Autonomous x402 pre-trade security oracle on Base with Uniswap V2 / Aerodrome liquidity checks, live `eth_call` honeypot simulation, and SHA-256 attestations.
```

---

## 5. Mint On-Chain ERC-8004 Identity NFT on Base (`eip155:8453`)
- Set `agentURI` to: `https://baseguard-api-production.up.railway.app/.well-known/agent-card.json`
- After minting, add `ERC8004_AGENT_ID` and `ERC8004_REGISTRY_ADDRESS` to Railway Variables so `/.well-known/agent-card.json` and `/.well-known/agent-registration.json` serve your verified on-chain identity.
