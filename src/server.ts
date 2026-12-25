import "dotenv/config";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";
import { PAID_ENDPOINT_PATH } from "./schemas.js";
import { assertPinnedPayTo } from "./payto-pin.js";
import { resolvePersistentDataDir } from "./storage.js";
import { pullRemoteState, startStateSyncLoop } from "./state-sync.js";

const config = loadConfig();
// Fail-closed payTo integrity: on mainnet the settlement wallets must match
// the constants pinned in src/payto-pin.ts, whatever the env says.
if (config.network === "base") {
  assertPinnedPayTo({ evmPayTo: config.payTo, solanaPayTo: config.solanaPayTo, tronPayTo: config.tronPayTo, env: process.env });
}

const dataDir = resolvePersistentDataDir();
const { hashes: initialSyncHashes } = await pullRemoteState(dataDir);
const { app } = createApp({ config });
const stateSync = startStateSyncLoop(dataDir, initialSyncHashes);

const server = app.listen(config.port, config.host, () => {
  console.log(`\n🚀 ${config.agentName} v${config.agentVersion} running`);
  console.log(`   Listen:       http://${config.host}:${config.port}`);
  console.log(`   Public URL:   ${config.publicBaseUrl}`);
  console.log(`   Network:      ${config.network} (chainId ${config.networkMeta.chainId})`);
  console.log(`   Pay-To:       ${config.payTo}`);
  console.log(`   Price:        ${config.priceUsd} USDC`);
  console.log(`   Facilitator:  ${config.facilitatorMode} (${config.facilitatorConfig.url})`);
  console.log(`\n📡 Agent Discovery Endpoints:`);
  console.log(`   Agent Card:   ${config.publicBaseUrl}/.well-known/agent-card.json`);
  console.log(`   llms.txt:     ${config.publicBaseUrl}/llms.txt`);
  console.log(`   Bazaar JSON:  ${config.publicBaseUrl}/api/v1/bazaar.json`);
  console.log(`   Health:       ${config.publicBaseUrl}/api/v1/health`);
  console.log(`   Free Preview: ${config.publicBaseUrl}/api/v1/preview?address=${config.networkMeta.usdcAddress}`);
  console.log(`   Metrics:      ${config.publicBaseUrl}/api/v1/metrics`);
  console.log(`\n💰 Paid x402 Endpoint:`);
  console.log(`   POST          ${config.publicBaseUrl}${PAID_ENDPOINT_PATH}\n`);
});

async function shutdown(signal: string) {
  console.log(`\n[${signal}] Shutting down gracefully...`);
  stateSync.stop();
  await stateSync.flush().catch(() => undefined);
  server.close(() => {
    process.exit(0);
  });
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
