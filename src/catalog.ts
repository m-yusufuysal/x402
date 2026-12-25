/**
 * BaseGuard Canonical Catalog — Single Source of Truth
 *
 * All public surfaces (OpenAPI, /.well-known/x402.json, Bazaar manifest,
 * /llms.txt, /SKILL.md, HTML pages, MCP server metadata, and root JSON)
 * MUST derive version, counts, protocol label, payment rail, and canonical
 * endpoint prices from this module.
 */

export const CATALOG_VERSION = "2.5.2" as const;
export const CATALOG_PAID_ENDPOINT_COUNT = 68 as const;
export const CATALOG_REMOTE_MCP_TOOL_COUNT = 42 as const;
export const CATALOG_PRICE_RANGE = "$0.001–$0.25 USDC" as const;
export const CATALOG_PAYMENT_NETWORK = "base" as const;
export const CATALOG_PAYMENT_CAIP2 = "eip155:8453" as const;
export const CATALOG_PROTOCOL = "x402 v2" as const;

/**
 * Single human price ladder (2026-12-19 max upgrade). Every human-facing
 * surface derives from this: Lite $0 -> Snapshot $29 -> Signed Report
 * $79 (hero) -> Due Diligence $249 -> Partner API $199/mo or 30-50%
 * revenue share. The $79 Verified Snapshot is the same hero price point
 * applied to seller-revenue verification, not a second ladder.
 */
export const PRICE_LADDER = Object.freeze([
  { id: "lite", label: "Lite preview", priceUsd: 0, note: "Free headline verdict + top reasons" },
  { id: "snapshot", label: "Snapshot", priceUsd: 29, note: "Full token-risk audit, instant JSON" },
  { id: "signed", label: "Signed Report", priceUsd: 79, note: "Deep audit + Ed25519-signed attestation (hero)" },
  { id: "due-diligence", label: "Due Diligence", priceUsd: 249, note: "Signed deep-dive for buyers, partners, marketplaces" },
  { id: "partner-api", label: "Partner API", priceUsd: 199, note: "Per month, or 30-50% revenue share instead" },
] as const);

/**
 * Canonical default USD price string for every paid `/api/v1/...` route.
 * Matches `paidRoutePriceMap` / `paidMicroUsdcMap` in `src/app.ts` with 0 drift.
 */
export const CANONICAL_ENDPOINT_PRICES: Readonly<Record<string, string>> = Object.freeze({
  "/api/v1/token-risk-audit": "$0.004",
  "/api/v1/deep-honeypot-audit": "$0.01",
  "/api/v1/batch-risk-audit": "$0.02",
  "/api/v1/wallet-compliance-check": "$0.005",
  "/api/v1/tx-firewall": "$0.005",
  "/api/v1/launch-radar": "$0.008",
  "/api/v1/x402-trust-check": "$0.005",
  "/api/v1/clean-extract": "$0.005",
  "/api/v1/wallet-alpha-profile": "$0.008",
  "/api/v1/quick-vet": "$0.003",
  "/api/v1/base-gas-oracle": "$0.002",
  "/api/v1/url-phishing-check": "$0.005",
  "/api/v1/live-token-price": "$0.002",
  "/api/v1/prediction-market-odds": "$0.003",
  "/api/v1/basename-resolve": "$0.001",
  "/api/v1/dex-liquidity-quote": "$0.002",
  "/api/v1/whale-flow-signal": "$0.003",
  "/api/v1/arb-spread-scanner": "$0.003",
  "/api/v1/web-extract-md": "$0.002",
  "/api/v1/base-rpc-read": "$0.001",
  "/api/v1/defi-yield-radar": "$0.004",
  "/api/v1/arb-simulate": "$0.001",
  "/api/v1/solana-token-audit": "$0.004",
  "/api/v1/pre-trade-bundle": "$0.006",
  "/api/v1/polymarket-arb-detector": "$0.01",
  "/api/v1/perp-liquidation-radar": "$0.008",
  "/api/v1/mev-slippage-simulator": "$0.008",
  "/api/v1/smart-money-pnl": "$0.015",
  "/api/v1/crypto-catalyst-signal": "$0.008",
  "/api/v1/signed-compliance-certificate": "$0.05",
  "/api/v1/signed-price-attestation": "$0.05",
  "/api/v1/mcp-security-eval": "$0.25",
  "/api/v1/agent-web-search": "$0.003",
  "/api/v1/pdf-to-markdown": "$0.003",
  "/api/v1/llm-chat": "$0.003",
  "/api/v1/ping": "$0.001",
  "/api/v1/uuid": "$0.001",
  "/api/v1/random": "$0.001",
  "/api/v1/time": "$0.001",
  "/api/v1/ip": "$0.001",
  "/api/v1/echo": "$0.001",
  "/api/v1/hash": "$0.001",
  "/api/v1/keccak": "$0.001",
  "/api/v1/base64": "$0.001",
  "/api/v1/slug": "$0.001",
  "/api/v1/wordcount": "$0.001",
  "/api/v1/ai-summarize": "$0.003",
  "/api/v1/ai-rewrite": "$0.003",
  "/api/v1/ai-sentiment": "$0.003",
  "/api/v1/ai-keywords": "$0.003",
  "/api/v1/ai-classify": "$0.003",
  "/api/v1/ai-outline": "$0.003",
  "/api/v1/ai-image": "$0.015",
  "/api/v1/solana-rpc-read": "$0.001",
  "/api/v1/solana-newpairs-alpha": "$0.003",
  "/api/v1/cex-arb-scanner": "$0.003",
  "/api/v1/perp-funding-radar": "$0.003",
  "/api/v1/market-technical-signals": "$0.003",
  "/api/v1/crypto-macro-pulse": "$0.002",
  "/api/v1/chat/completions": "$0.01",
  "/api/v1/action-gate": "$0.01",
  "/api/v1/inspect": "$0.005",
  "/api/v1/rpc": "$0.002",
  "/api/v1/deep-research": "$0.05",
  "/api/v1/scrape-structured": "$0.02",
  "/api/v1/domain-intel": "$0.015",
  "/api/v1/company-intel": "$0.15",
  "/api/v1/full-due-diligence": "$0.25",
});

function parsePriceToMicroUsdc(priceStr: string): number {
  const cleaned = priceStr.trim().replace(/^\$/, "");
  const parsed = Number(cleaned);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid canonical USD price string: "${priceStr}"`);
  }
  return Math.round(parsed * 1_000_000);
}

/**
 * Returns the canonical USD price string (e.g. "$0.004") for a paid route path.
 * Throws if the path is not registered in `CANONICAL_ENDPOINT_PRICES`.
 */
export function getCanonicalPriceUsd(path: string): string {
  const normalized = path.replace(/\/+$/, "");
  const price = CANONICAL_ENDPOINT_PRICES[normalized];
  if (!price) {
    throw new Error(`Unknown paid catalog route path: "${path}"`);
  }
  return price;
}

/**
 * Asserts that `priceStr` matches the canonical catalog price for `path`
 * (compared at micro-USDC precision). Throws an Error on any mismatch.
 */
export function assertCatalogPriceMatch(path: string, priceStr: string): void {
  const canonical = getCanonicalPriceUsd(path);
  const expectedMicro = parsePriceToMicroUsdc(canonical);
  const actualMicro = parsePriceToMicroUsdc(priceStr);
  if (expectedMicro !== actualMicro) {
    throw new Error(
      `Catalog price mismatch for ${path}: expected ${canonical} (${expectedMicro} microUSDC), got ${priceStr} (${actualMicro} microUSDC)`
    );
  }
}
