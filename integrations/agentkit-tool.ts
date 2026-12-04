/**
 * Drop-in Coinbase AgentKit / LangChain x402 Tool for BaseGuard Token Risk Oracle
 *
 * Gives any autonomous trading/DeFi agent a 1-call pre-trade safety check
 * ($0.01 standard audit or $0.05 deep honeypot & liquidity simulation via x402 USDC on Base).
 *
 * Usage:
 *   npm i x402-fetch zod
 *   Set BASEGUARD_API_URL and BUYER_PRIVATE_KEY in your agent's environment.
 */
import { createSigner, wrapFetchWithPayment } from "x402-fetch";
import { z } from "zod";

export const BaseGuardAuditInputSchema = z.object({
  address: z
    .string()
    .regex(/^0x[a-fA-F0-9]{40}$/)
    .describe("Base ERC-20 token or smart contract address to audit before swapping"),
  deep: z
    .boolean()
    .optional()
    .default(false)
    .describe(
      "If true ($0.05 USDC), runs deep honeypot transfer simulation, DEX pool liquidity & owner concentration checks. If false ($0.01 USDC), runs fast bytecode + proxy audit."
    ),
});

export async function runBaseGuardAudit(
  input: z.infer<typeof BaseGuardAuditInputSchema>,
  options: {
    apiBaseUrl?: string;
    network?: "base" | "base-sepolia";
    buyerPrivateKey: `0x${string}`;
  }
) {
  const apiBaseUrl = (
    options.apiBaseUrl ||
    process.env.BASEGUARD_API_URL ||
    "https://baseguard-oracle.up.railway.app"
  ).replace(/\/+$/, "");
  const network = options.network || "base";

  const signer = await createSigner(network, options.buyerPrivateKey);
  const fetchWithPay = wrapFetchWithPayment(fetch, signer);

  const path = input.deep ? "/api/v1/deep-honeypot-audit" : "/api/v1/token-risk-audit";
  const res = await fetchWithPay(`${apiBaseUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ address: input.address, chain: network }),
  });

  if (!res.ok) {
    throw new Error(`BaseGuard x402 audit failed with HTTP ${res.status}: ${await res.text()}`);
  }

  return (await res.json()) as {
    risk: {
      score: number;
      verdict: "SAFE" | "CAUTION" | "HIGH_RISK" | "CRITICAL";
      recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
    };
    honeypotAnalysis?: {
      isLikelyHoneypot: boolean;
      hasActiveLiquidityPool: boolean;
      ownerBalancePercent: number | null;
    };
    attestation: { payloadHash: string };
  };
}
