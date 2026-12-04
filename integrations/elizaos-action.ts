/**
 * ElizaOS Action Plugin Template — BaseGuard x402 Token Risk Oracle
 *
 * Allows any ElizaOS agent to autonomously pay $0.01-$0.05 USDC on Base via x402
 * to verify whether a token is a honeypot or rug-pull before recommending or executing a swap.
 */
import { createSigner, wrapFetchWithPayment } from "x402-fetch";

export interface ElizaActionContext {
  getSetting(key: string): string | undefined;
}

export const baseGuardAuditAction = {
  name: "AUDIT_BASE_TOKEN_X402",
  similes: ["CHECK_HONEYPOT", "VERIFY_BASE_TOKEN", "SCAN_CONTRACT_RISK", "PRE_TRADE_SAFETY_CHECK"],
  description:
    "Pays $0.01-$0.05 USDC via x402 to BaseGuard Token Risk Oracle for a deterministic on-chain honeypot, proxy, and liquidity audit on Base.",

  async handler(
    runtime: ElizaActionContext,
    tokenAddress: string,
    deep = true
  ): Promise<{
    verdict: string;
    score: number;
    recommendedAction: string;
    summary: string;
  }> {
    const apiBaseUrl = (
      runtime.getSetting("BASEGUARD_API_URL") || "https://baseguard-oracle.up.railway.app"
    ).replace(/\/+$/, "");
    const network = (runtime.getSetting("X402_NETWORK") || "base") as "base" | "base-sepolia";
    const privateKey = runtime.getSetting("BUYER_PRIVATE_KEY") as `0x${string}` | undefined;

    if (!privateKey) {
      throw new Error("BUYER_PRIVATE_KEY must be configured in ElizaOS runtime settings for x402 payments.");
    }

    const signer = await createSigner(network, privateKey);
    const fetchWithPay = wrapFetchWithPayment(fetch, signer);
    const endpoint = deep ? "/api/v1/deep-honeypot-audit" : "/api/v1/token-risk-audit";

    const res = await fetchWithPay(`${apiBaseUrl}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: tokenAddress, chain: network }),
    });

    if (!res.ok) {
      throw new Error(`BaseGuard audit failed (${res.status}): ${await res.text()}`);
    }

    const data = (await res.json()) as {
      tokenMetadata: { symbol: string | null };
      risk: { score: number; verdict: string; recommendedAction: string };
      honeypotAnalysis?: { isLikelyHoneypot: boolean; hasActiveLiquidityPool: boolean };
    };

    const sym = data.tokenMetadata.symbol || tokenAddress.slice(0, 10);
    return {
      verdict: data.risk.verdict,
      score: data.risk.score,
      recommendedAction: data.risk.recommendedAction,
      summary: `BaseGuard Audit for ${sym}: ${data.risk.verdict} (${data.risk.score}/100) -> Action: ${data.risk.recommendedAction}${
        data.honeypotAnalysis?.isLikelyHoneypot ? " [HONEYPOT DETECTED]" : ""
      }`,
    };
  },
};
