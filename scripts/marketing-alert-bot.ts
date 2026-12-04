/**
 * Autonomous Marketing & Traffic Bot — BaseGuard Token Risk Alerts
 *
 * Scans real Base Mainnet tokens using BaseGuard's own deep honeypot engine
 * and generates ready-to-publish X (Twitter), Farcaster, and Telegram developer alerts
 * pointing AI agent builders to your $0.01 / $0.05 x402 API & /llms.txt.
 *
 * Usage:
 *   PUBLIC_BASE_URL=https://your-app.up.railway.app npm run marketing:alerts
 *   PUBLIC_BASE_URL=https://your-app.up.railway.app npm run marketing:alerts -- 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
 */
import "dotenv/config";
import { auditDeepHoneypotRisk, createViemChainInspector } from "../src/oracle.js";

const DEFAULT_BASE_TOKENS = [
  // Base Mainnet USDC
  "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  // Base Mainnet WETH
  "0x4200000000000000000000000000000000000006",
];

async function main() {
  const publicBaseUrl = (
    process.env.PUBLIC_BASE_URL || "https://baseguard-oracle.up.railway.app"
  ).replace(/\/+$/, "");

  const cliAddresses = process.argv.slice(2).filter((arg) => /^0x[a-fA-F0-9]{40}$/.test(arg));
  const targets = cliAddresses.length > 0 ? cliAddresses : DEFAULT_BASE_TOKENS;
  const inspector = createViemChainInspector(
    process.env.BASE_RPC_URL ? { base: process.env.BASE_RPC_URL } : undefined
  );

  console.log("=================================================================");
  console.log("📣 BaseGuard Marketing Alert Generator (Base Mainnet Live Scan)");
  console.log("=================================================================\n");

  for (const address of targets) {
    const result = await auditDeepHoneypotRisk({
      address,
      network: "base",
      paymentNetwork: "base",
      includeBytecodeMetrics: true,
      priceUsd: "$0.05",
      payer: "marketing-bot",
      inspector,
    });

    const sym = result.tokenMetadata.symbol || "UNKNOWN";
    const emoji =
      result.risk.verdict === "SAFE"
        ? "🟢"
        : result.risk.verdict === "CAUTION"
          ? "🟡"
          : "🔴";

    const post = [
      `${emoji} BaseGuard Live Scan: $${sym} (${address.slice(0, 6)}...${address.slice(-4)}) on Base`,
      ``,
      `• Risk Score: ${result.risk.score}/100 (${result.risk.verdict}) -> ${result.risk.recommendedAction}`,
      `• Proxy: ${result.securitySignals.isUpgradeableProxy ? "YES (EIP-1967, impl scanned)" : "No"}`,
      `• Honeypot Sim: ${result.honeypotAnalysis.transferSimulationStatus} | V2 Liquidity Pools: ${result.honeypotAnalysis.liquidityPools.length}`,
      `• Privileged Selectors: ${result.securitySignals.detectedPrivilegedSelectors.length > 0 ? result.securitySignals.detectedPrivilegedSelectors.join(", ") : "None"}`,
      `• SHA-256 Attestation: ${result.attestation.payloadHash.slice(0, 18)}...`,
      ``,
      `🤖 Let your AI trading agent run this pre-trade check autonomously via x402 ($0.01-$0.05 USDC, zero API keys):`,
      `Docs for agents: ${publicBaseUrl}/llms.txt`,
    ].join("\n");

    console.log("--- READY TO POST (X / Farcaster / Telegram) ---");
    console.log(post);
    console.log("------------------------------------------------\n");
  }
}

main().catch((err) => {
  console.error("Marketing alert bot failed:", err);
  process.exit(1);
});
