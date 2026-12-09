# Official Framework & Ecosystem PR Kit (BaseGuard + Fly402)

Use these ready-to-paste PR entries to list BaseGuard (26 x402 APIs, 28 MCP tools, Base + Solana USDC) and Fly402 (6 x402 APIs, 8 MCP tools, 105+ flight corridors) in the official ecosystem repositories.

---

## 1. `coinbase/x402` Ecosystem Directory PR
- **Target Repo:** `https://github.com/coinbase/x402`
- **PR Title:** `feat(ecosystem): add BaseGuard (26 x402 APIs) & Fly402 (Travel x402 Oracle)`
- **Entry JSON:**
```json
[
  {
    "name": "BaseGuard",
    "url": "https://baseguard.xyz",
    "x402Manifest": "https://baseguard.xyz/.well-known/x402",
    "category": "Security, LLM Routing & On-Chain Data",
    "networks": ["eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],
    "description": "26 pay-per-call x402 v2 APIs ($0.001-$0.08 USDC): token & Solana SPL rug-checks, tx firewall, LLM chat router, web/PDF-to-Markdown, Base RPC, DeFi yields & zero-revert flashloan simulation with Ed25519 JWKS attestations."
  },
  {
    "name": "Fly402",
    "url": "https://fly.baseguard.xyz",
    "x402Manifest": "https://fly.baseguard.xyz/.well-known/x402",
    "category": "Travel & Commerce",
    "networks": ["eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],
    "description": "Autonomous flight, hotel & 1-call trip bundle oracle (Flight + Hotel + eSIM + Airport Transfer) with Paid-on-Proof HTTP 503 protection and UCP 1.0 support."
  }
]
```

---

## 2. `elizaOS` Plugin Registry PR
- **Target Repo:** `https://github.com/elizaos-plugins/registry`
- **Source Files Already Ready in Our Repos:**
  - BaseGuard: `https://github.com/m-yusufuysal/x402/blob/main/integrations/elizaos-plugin.ts`
  - Fly402: `https://github.com/m-yusufuysal/fly402/blob/main/integrations/elizaos-plugin.ts`
- **PR Title:** `feat: register BaseGuard x402 Risk & LLM Oracle + Fly402 Travel Oracle plugins`

---

## 3. `coinbase/agentkit` Action Provider PR
- **Target Repo:** `https://github.com/coinbase/agentkit`
- **Source Files Already Ready in Our Repos:**
  - BaseGuard: `https://github.com/m-yusufuysal/x402/blob/main/integrations/coinbase-agentkit.ts`
  - Fly402: `https://github.com/m-yusufuysal/fly402/blob/main/integrations/coinbase-agentkit.ts`
- **PR Title:** `feat(action-providers): add BaseGuard & Fly402 x402 action providers`

---

## 4. OpenClaw / ClawHub Skill Submission
- **BaseGuard Skill:** `https://baseguard.xyz/skill.md` (`npx -y x402-token-risk-oracle`)
- **Fly402 Skill:** `https://fly.baseguard.xyz/skill.md` (`npx -y @baseguard1324/fly402-oracle`)
