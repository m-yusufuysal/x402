# BaseGuard — External Protocol & Payment Rail Signal Watchlist (Madde 17)

> **Operating Mode:** `MONITORING_ONLY` (Zero Premature Integration)
> **Last Checked:** `2026-12-15`
> **Review Cadence:** Bi-weekly (1st and 15th of each month)
> **Owner:** BaseGuard Operations & Protocol Engineering

---

## Anti-Premature-Integration Policy

BaseGuard does **not** write speculative adapter code, add unapproved SDK dependencies, or commit to unlaunched payment rails or agent registries. Every signal below remains strictly in **`MONITORING_ONLY`** status until its exact **Trigger Condition** is verifiably met in public documentation or written partner confirmation. Only when a trigger fires do we execute the **Pre-Committed Action**.

---

## Signal Monitoring Table

| # | Signal & Scope | Official Source URL | Last Checked | Current Status | Exact Trigger Condition | Pre-Committed Action Upon Trigger |
|---|---|---|---|---|---|---|
| 1 | **Mastercard Agent Pay for Machines** (commercial launch, merchant pricing, UAE eligibility) | https://developer.mastercard.com/agent-pay/ and https://www.mastercard.com/news/press/ | `2026-12-15` | `MONITORING_ONLY` | Public general availability (GA) commercial launch of Agent Pay for Machines **with** published merchant fee schedule **and** confirmed UAE / international merchant acquirer eligibility. | Request written merchant fee & category confirmation for BaseGuard's automated developer security SKUs; open a scoped RFC evaluating Agent Pay as a secondary card-tokenized rail alongside the MoR rail. |
| 2 | **Stripe SPT (Shared Payment Tokens)** (geography expansion to UAE / international merchants) | https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens | `2026-12-15` | `MONITORING_ONLY` | Stripe official documentation explicitly lists UAE (or BaseGuard's operating entity jurisdiction) as a supported merchant country for Shared Payment Tokens in production (not US-only / closed beta). | Verify BaseGuard's automated security API SKU eligibility under Stripe's Restricted Businesses list in writing; benchmark net effective take-rate (card + FX + payout) vs. active MoR and Base USDC x402 rails before prototyping. |
| 3 | **ACP / AP2 Merchant Acceptance** (open self-serve merchant onboarding) | https://github.com/agentic-commerce-protocol/agentic-commerce-protocol and https://github.com/google-agentic-commerce/AP2 | `2026-12-15` | `MONITORING_ONLY` | Either Agentic Commerce Protocol (ACP) or Agent Payments Protocol (AP2) opens self-serve production merchant onboarding without invite-only enterprise whitelisting, with documented developer-API / SaaS SKU support. | Publish a minimal ACP/AP2 merchant manifest endpoint mapped to existing BaseGuard credit-pack and security-report SKUs, gated behind a feature flag and routed through `PaymentLedger` double-entry accounting. |
| 4 | **ERC-8004 Validation Registry** (mainnet validation standard & anti-Sybil payment proof adoption) | https://eips.ethereum.org/EIPS/eip-8004 | `2026-12-15` | `MONITORING_ONLY` | ERC-8004 reaches `Final` (or broadly deployed Base Mainnet canonical Validation Registry contract) **and** at least two major agent directories/aggregators consume on-chain anti-Sybil payment-proof validations in ranking/trust decisions. | Register BaseGuard's Ed25519/on-chain attestation identity with the canonical Base Mainnet Validation Registry and emit verifiable payment-proof links from `ScoreLedger` receipts without altering existing x402 settlement flow. |
| 5 | **Claude Connectors Directory Policy** (paid/free tier policy, OAuth/x402 support changes) | https://docs.anthropic.com/en/docs/agents-and-tools/remote-mcp-servers and https://support.anthropic.com/ | `2026-12-15` | `MONITORING_ONLY` | Anthropic publishes updated Connectors Directory guidelines explicitly permitting metered/paid remote MCP servers (via OAuth billing, API-key prepaid credits, or x402 payment headers) or modifies free-tier authentication requirements affecting `https://baseguard.xyz/mcp`. | Update BaseGuard Remote MCP auth/discovery metadata to match the published directory policy, verify zero-friction free-tier tool compatibility, and submit/refresh the Connectors Directory listing. |

---

## Bi-Weekly Review Checklist

On each review date (1st and 15th of the month):
1. Check each official source URL above for changelog, release notes, or policy updates.
2. Update the **Last Checked** column with the ISO date (`YYYY-MM-DD`).
3. If no trigger condition is met, keep **Current Status** as `MONITORING_ONLY` and record a one-line entry in the Review Log below.
4. If a trigger condition is met, archive the primary source link/screenshot, flip status to `TRIGGERED`, and open a dedicated implementation task executing only the **Pre-Committed Action**.

---

## Review Log

| Date | Reviewer | Summary |
|---|---|---|
| `2026-12-15` | BaseGuard Ops | Initialized Madde 17 watchlist across all 5 signals. All 5 remain `MONITORING_ONLY`; zero premature integration permitted. |
