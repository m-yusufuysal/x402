# Go-Live Checklist: Railway Deploy, x402 Bazaar & ERC-8004 Registration

Follow these exact steps to take **BaseGuard Token Risk Oracle** from local testnet to production Base Mainnet and autonomous agent directories.

---

## Phase 1 — Deploy to Railway (Testnet First)

1. **Create a receiving EVM wallet** (Coinbase Wallet, MetaMask, or Safe on Base) and copy its `0x...` address.
2. **Initialize & deploy on Railway** from this directory:
   ```bash
   railway login
   railway init
   railway up
   ```
   `railway.json` and `Dockerfile` are preconfigured with `/api/v1/health` healthchecks.
3. **Generate a public HTTPS domain** in Railway (`Settings -> Networking -> Generate Domain`), e.g. `https://baseguard-oracle.up.railway.app`.
4. **Set Environment Variables** in Railway:
   - `PUBLIC_BASE_URL=https://baseguard-oracle.up.railway.app`
   - `X402_PAY_TO=0xYOUR_RECEIVING_WALLET`
   - `X402_NETWORK=base-sepolia`
   - `X402_PRICE_USD=$0.01`
   - `FACILITATOR_URL=https://x402.org/facilitator`
   - `ADMIN_API_KEY=<generate-random-32-byte-secret>`
5. **Verify live testnet `402 -> Pay -> 200` flow**:
   - Fund a test buyer wallet with free Base Sepolia USDC from https://faucet.circle.com/.
   - Run:
     ```bash
     API_BASE_URL=https://baseguard-oracle.up.railway.app \
     BUYER_PRIVATE_KEY=0xYOUR_TEST_BUYER_KEY \
     npm run test:buyer -- --live
     ```

---

## Phase 2 — Switch to Base Mainnet (1 Env Var + CDP Facilitator)

1. Create a Coinbase Developer Platform (CDP) API Key at https://portal.cdp.coinbase.com/ (enable x402 Facilitator permissions).
2. Update Railway environment variables:
   - `X402_NETWORK=base`  *(single switch from testnet to Base Mainnet)*
   - `CDP_API_KEY_ID=<your-cdp-api-key-id>`
   - `CDP_API_KEY_SECRET=<your-cdp-api-key-secret>`
   - *(Optional)* `BASE_RPC_URL=https://base-mainnet.g.alchemy.com/v2/<your-key>` for dedicated low-latency RPC.
3. Redeploy and confirm `GET /api/v1/health` reports:
   - `"network": "base"`
   - `"chainId": 8453`
   - `"facilitatorMode": "cdp"`

---

## Phase 3 — Register & Index in x402 Bazaar

Your paid route already embeds `discoverable: true`, `description`, `inputSchema`, and `outputSchema` in every HTTP `402` challenge (matching `x402-express` Bazaar specs) and serves `/api/v1/bazaar.json`.

1. **Trigger automatic Bazaar indexing**: Execute at least one real `$0.01` USDC payment against your Base Mainnet endpoint via the CDP Facilitator:
   ```bash
   API_BASE_URL=https://baseguard-oracle.up.railway.app \
   X402_NETWORK=base \
   BUYER_PRIVATE_KEY=0xYOUR_MAINNET_TEST_KEY \
   npm run test:buyer -- --live
   ```
   Once the CDP Facilitator settles a `discoverable: true` route, it automatically indexes the endpoint and its `inputSchema`/`outputSchema` into the x402 Bazaar catalog.
2. **Verify indexing**: Query the CDP Bazaar discovery endpoint (`/discovery/resources`) or inspect your endpoint on x402 Bazaar directories.

---

## Phase 4 — Register On-Chain Identity (ERC-8004)

1. Confirm your agent card is live and publicly reachable over HTTPS:
   - `https://baseguard-oracle.up.railway.app/.well-known/agent-card.json`
   - `https://baseguard-oracle.up.railway.app/llms.txt`
2. Mint your **ERC-8004 Identity Registry** NFT on Base (`eip155:8453`), setting `agentURI` to:
   ```
   https://baseguard-oracle.up.railway.app/.well-known/agent-card.json
   ```
3. Copy your minted `agentId` and the Identity Registry contract address into Railway env vars:
   - `ERC8004_AGENT_ID=<your-token-id>`
   - `ERC8004_REGISTRY_ADDRESS=0x<identity-registry-contract>`
4. Redeploy and confirm both `/.well-known/agent-card.json` and `/.well-known/agent-registration.json` now include your verified `registrations` entry.

---

## Phase 5 — Monitor Revenue & Agent Traffic

Query your protected metrics endpoint at any time:
```bash
curl -H "Authorization: Bearer $ADMIN_API_KEY" \
  https://baseguard-oracle.up.railway.app/api/v1/metrics
```
Track `total402Challenges`, `totalPaidRequests`, `conversionRate`, `totalRevenueUsdc`, `uniquePayingAgents`, and `topPayers`.
