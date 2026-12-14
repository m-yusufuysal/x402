# 🦅 BaseGuard — 58 Pay-Per-Call x402 v2 APIs & 41 Remote MCP Tools for Autonomous AI Agents

**Live Production:** https://baseguard.xyz  
**Remote MCP:** `https://baseguard.xyz/mcp` (41 tools · Official MCP Registry: `xyz.baseguard/x402-token-risk-oracle@2.0.0`)  
**x402scan Verified:** [62/62 Resources · 0 Errors](https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1)  
**Telegram Live Scanner & Pro Alerts:** [@BaseGuardRadarBot](https://t.me/BaseGuardRadarBot)  
**Open-Source Starter Bot:** [m-yusufuysal/crypto-arbitrage-rug-shield-bot](https://github.com/m-yusufuysal/crypto-arbitrage-rug-shield-bot)

An end-to-end **autonomous agent commerce engine** offering **58 pay-per-call x402 v2 APIs ($0.001–$0.05 USDC on Base & Solana)**, **41 Remote MCP tools**, **RFC 8785 JCS + Ed25519 cryptographic attestations**, **Paid-on-Proof HTTP 503 ($0 charge on upstream failure)**, **Prepaid USDC API Keys (+5%/+10%/+15% bonus + automatic loyalty rebates)**, **SSRF-hardened Prepaid Webhooks ($0.002/event)**, and **10% on-chain Agent Referral Credits**.

---

## 🔥 Flagship Endpoints (58 Paid APIs)

### Institutional Cryptographically Signed Oracles ($0.05 USDC — RFC 8785 JCS + Ed25519)
| Endpoint | Price | Purpose |
| :--- | :---: | :--- |
| `POST /api/v1/signed-compliance-certificate` | **$0.05** | Fail-closed wallet sanctions/mixer + optional counterparty contract compliance certificate signed with Ed25519 (`/.well-known/jwks.json`) |
| `POST /api/v1/signed-price-attestation` | **$0.05** | Multi-venue spot quorum median price proof (dispersion bps + Ed25519 signature) for on-chain settlement & prediction bots |

### High-Alpha Trading, Arbitrage & Execution ($0.002 – $0.015 USDC)
| Endpoint | Price | Purpose |
| :--- | :---: | :--- |
| `POST /api/v1/smart-money-pnl` | **$0.015** | Base & Solana wallet win-rate, smart-money score, archetype (`SMART_MONEY`/`BOT_OR_CONTRACT`) & copy-trade signal |
| `POST /api/v1/polymarket-arb-detector` | **$0.010** | Scans 100+ active Polymarket markets for binary surebets (`YES+NO < 1.0`), overpriced books & high-volume dislocations |
| `POST /api/v1/perp-liquidation-radar` | **$0.008** | Multi-coin perpetual futures liquidation clusters, squeeze direction (`SHORT_SQUEEZE`/`LONG_FLUSH`), OI & funding APR |
| `POST /api/v1/mev-slippage-simulator` | **$0.008** | Constant-product AMM price impact (bps), sandwich MEV profitability estimate & order-splitting execution advice |
| `POST /api/v1/crypto-catalyst-signal` | **$0.008** | Real-time deduplicated breaking crypto news & catalyst feed scored by ticker, direction (`BULLISH`/`BEARISH`) & impact |
| `POST /api/v1/pre-trade-bundle` | **$0.006** | Atomic 4-in-1 pre-trade gate (Live Price + Honeypot/Rug Audit + DEX Slippage + Whale Flow) -> single `ALLOW`/`CAUTION`/`BLOCK` verdict |
| `POST /api/v1/cex-arb-scanner` | **$0.003** | Live cross-exchange spot arbitrage spreads (`BTC`, `ETH`, `SOL`, `DOGE`, `XRP`, `BNB`, `AVAX`, `SUI`, `PEPE`) |
| `POST /api/v1/perp-funding-radar` | **$0.003** | Live perpetual funding rate & annualized APR radar across major crypto pairs |
| `POST /api/v1/market-technical-signals` | **$0.003** | 1H RSI(14), EMA20/50, MACD, Bollinger %B, ATR(14), support/resistance & `BUY`/`SELL`/`HOLD` signal |
| `POST /api/v1/live-token-price` | **$0.002** | Multi-chain live token USD price, liquidity & 24h volume with resilient fallback |
| `POST /api/v1/prediction-market-odds` | **$0.003** | Live Polymarket YES/NO implied probabilities, 24h volume & liquidity |
| `POST /api/v1/solana-newpairs-alpha` | **$0.003** | Trending Solana DEX new pairs with buy/sell ratio & accumulation signals |
| `POST /api/v1/launch-radar` | **$0.008** | Base DEX new token launch scanner with safety verdict |

### Security, Compliance, AI & Infrastructure
- **Security:** `/api/v1/token-risk-audit` ($0.003), `/api/v1/deep-honeypot-audit` ($0.01), `/api/v1/batch-risk-audit` ($0.02), `/api/v1/solana-token-audit` ($0.003), `/api/v1/tx-firewall` ($0.005), `/api/v1/wallet-compliance-check` ($0.005), `/api/v1/wallet-alpha-profile` ($0.008), `/api/v1/url-phishing-check` ($0.005), `/api/v1/quick-vet` ($0.003), `/api/v1/x402-trust-check` ($0.005).
- **AI & Web Extraction:** `/api/v1/llm-chat` ($0.003), `/api/v1/ai-image` ($0.015), `/api/v1/clean-extract` ($0.005, prompt-injection firewall), `/api/v1/pdf-to-markdown` ($0.003), `/api/v1/agent-web-search` ($0.003), `/api/v1/ai-summarize|rewrite|sentiment|keywords|classify|outline` ($0.003).
- **RPC & Sub-2ms Utilities:** `/api/v1/base-rpc-read`, `/api/v1/solana-rpc-read`, `/api/v1/basename-resolve`, `/api/v1/base-gas-oracle`, `/api/v1/ping|uuid|random|time|ip|echo|hash|keccak|base64|slug|wordcount` ($0.001).

---

## ⚡ Payment Rails, Loyalty & Webhooks

1. **x402 v2 Autonomous USDC (Base & Solana):** Zero API keys — standard `HTTP 402` -> `PAYMENT-SIGNATURE` -> `PAYMENT-RESPONSE`.
2. **Prepaid USDC API Keys (`X-API-Key`):** Zero per-call signing latency (`<100ms`), EIP-191 verified Base USDC top-ups (`POST /api/v1/credits/quote` & `/topup`):
   - **Starter ($10 USDC):** `$10.50` credit (**+5%**)
   - **Builder ($25 USDC):** `$27.50` credit (**+10%**)
   - **Pro ($50 USDC):** `$57.50` credit (**+15%**)
   - Automatic repeat-buyer loyalty rebates: **Silver (5%) / Gold (10%) / Whale (15%)** + tiered rate limits up to **30 req/s**.
3. **Prepaid Webhooks (`POST /api/v1/webhooks/subscribe`):** Subscribe to `cex_arb`, `perp_funding`, `polymarket_arb`, or `liquidation_shock` events ($0.002/delivered HMAC-SHA256 signed event, DNS-rebinding & redirect SSRF protected).
4. **10% Agent-to-Agent Referral Credits (`POST /api/v1/credits/claim-referral`):** Pass `referrerWallet` on paid requests and claim accumulated USDC credits via EIP-191 signature.
5. **RapidAPI & Apify Store:** Also available on RapidAPI Hub (`BaseGuard Crypto Trading Security AI`) and [5 Pay-Per-Event Apify Store Actors](https://apify.com/baseguardxx).

---

## 🤖 1-Line Remote MCP Setup (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "baseguard": {
      "url": "https://baseguard.xyz/mcp"
    }
  }
}
```

Or via npm stdio bridge:
```bash
npx -y @baseguard1324/x402-oracle
```

---

## 🧪 Local Development & Verification

```bash
cp .env.example .env
npm install
npm run build
npm test # 39/39 Vitest E2E + security + attestation + SWR tests
```

## License
MIT
