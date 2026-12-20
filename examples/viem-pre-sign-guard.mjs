// 15-line Viem / Wallet Pre-Sign Policy Guard using BaseGuard /enforcer.mjs
// Hard-blocks signing (0 private-key calls) if BaseGuard returns BLOCK, tampered signature, or spend cap exceeded.
import { createBaseGuardEnforcer } from "https://baseguard.xyz/enforcer.mjs";

const enforcer = createBaseGuardEnforcer({
  maxUsdPerTx: 500,
  maxUsdPerDay: 2000,
  allowedChains: ["base", "arbitrum", "polygon", "ethereum"],
  apiKey: process.env.BASEGUARD_KEY, // Get a $1 starter key at https://baseguard.xyz/credits (or pass @x402/fetch as fetchImpl)
});

export async function safeSwap({ chain, tokenAddress, amountUsd, sendTx }) {
  const { result, verdict } = await enforcer.guardAction(
    { actionType: "swap", chain, target: tokenAddress, amountUsd },
    () => sendTx(),
  );
  return { txHash: result, riskScore: verdict.riskScore, decision: verdict.decision };
}
