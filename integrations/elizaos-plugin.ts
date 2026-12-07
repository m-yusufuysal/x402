/**
 * ElizaOS Plugin for BaseGuard x402 Micro-Endpoints & Security Suite (v1.7.0)
 *
 * Registers autonomous x402 pay-per-call actions ($0.001–$0.05 USDC on Base)
 * for Basename resolution, DEX slippage/liquidity quoting, whale order-flow signals,
 * quick token vetting, transaction firewall, and deep honeypot audits.
 *
 * Runtime settings:
 *   BASEGUARD_API_URL  (optional, default: "https://baseguard.xyz")
 *   X402_NETWORK       (optional, default: "base")
 *   BUYER_PRIVATE_KEY  (required, 0x-prefixed EVM key funded with Base USDC)
 */
import { createSigner, wrapFetchWithPayment } from "x402-fetch";
import { BaseGuardClient, type BaseGuardChain } from "../src/sdk/baseguard-client.js";

export interface ElizaRuntimeLike {
  getSetting(key: string): string | undefined;
}

export interface ElizaPluginAction {
  name: string;
  similes: string[];
  description: string;
  validate: (runtime: ElizaRuntimeLike) => Promise<boolean>;
  handler: (
    runtime: ElizaRuntimeLike,
    params: Record<string, unknown>
  ) => Promise<{ text: string; data: unknown }>;
}

async function createElizaClient(runtime: ElizaRuntimeLike): Promise<BaseGuardClient> {
  const baseUrl = (runtime.getSetting("BASEGUARD_API_URL") || "https://baseguard.xyz").replace(/\/+$/, "");
  const network = (runtime.getSetting("X402_NETWORK") || "base") as BaseGuardChain;
  const privateKey = runtime.getSetting("BUYER_PRIVATE_KEY") as `0x${string}` | undefined;

  if (!privateKey) {
    throw new Error("BUYER_PRIVATE_KEY must be set in ElizaOS runtime settings for BaseGuard x402 calls.");
  }

  const signer = await createSigner(network, privateKey);
  return new BaseGuardClient({
    baseUrl,
    defaultChain: network,
    fetchImpl: wrapFetchWithPayment(fetch, signer),
  });
}

const hasKey = async (runtime: ElizaRuntimeLike) => Boolean(runtime.getSetting("BUYER_PRIVATE_KEY"));

export const basenameResolveAction: ElizaPluginAction = {
  name: "BASENAME_RESOLVE_X402",
  similes: ["RESOLVE_BASENAME", "LOOKUP_BASE_ENS", "REVERSE_RESOLVE_BASE_ADDRESS"],
  description:
    "Pays $0.001 USDC via x402 to resolve a .base.eth name to an EVM address or reverse-resolve an address to its .base.eth name on Base Mainnet.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const query = String(params.query || "").trim();
    const data = await client.basenameResolve({ query });
    const text = data.resolved
      ? `Resolved ${data.query} (${data.direction}): ${data.name} <-> ${data.address}`
      : `No Base L2Resolver record found for ${data.query}.`;
    return { text, data };
  },
};

export const dexLiquidityQuoteAction: ElizaPluginAction = {
  name: "DEX_LIQUIDITY_QUOTE_X402",
  similes: ["CHECK_SLIPPAGE", "ESTIMATE_DEX_IMPACT", "QUOTE_BASE_LIQUIDITY"],
  description:
    "Pays $0.002 USDC via x402 to compute Base DEX pool depth, estimated slippage (bps), price impact %, and execution risk before a swap.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const tokenAddress = String(params.tokenAddress || params.address || "").trim();
    const tradeSizeUsd = typeof params.tradeSizeUsd === "number" ? params.tradeSizeUsd : 1000;
    const data = await client.dexLiquidityQuote({ tokenAddress, tradeSizeUsd });
    const text = `DEX Quote (${data.target.symbol}, $${data.tradeSizeUsd}): ${data.estimatedSlippageBps} bps slippage (${data.estimatedPriceImpactPct}%), risk=${data.executionRisk}, maxRecommended=$${data.maxRecommendedTradeUsd}.`;
    return { text, data };
  },
};

export const whaleFlowSignalAction: ElizaPluginAction = {
  name: "WHALE_FLOW_SIGNAL_X402",
  similes: ["CHECK_WHALE_FLOW", "ANALYZE_ORDER_FLOW", "TOKEN_ACCUMULATION_SIGNAL"],
  description:
    "Pays $0.003 USDC via x402 to analyze 5m/1h/24h buy/sell pressure, volume-to-liquidity velocity, and whale accumulation/distribution signals on Base.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const tokenAddress = String(params.tokenAddress || params.address || "").trim();
    const data = await client.whaleFlowSignal({ tokenAddress });
    return { text: data.summary, data };
  },
};

export const arbSpreadScannerAction: ElizaPluginAction = {
  name: "ARB_SPREAD_SCANNER_X402",
  similes: ["SCAN_ARB_SPREAD", "FIND_DEX_ARBITRAGE", "FLASHLOAN_ARB_BLUEPRINT"],
  description:
    "Pays $0.003 USDC via x402 to scan cross-DEX Base arbitrage spreads and return a permissionless Morpho Blue 0%-fee flashloan blueprint (85%/15% profit split).",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const tokenAddress = String(params.tokenAddress || params.address || "").trim();
    const tradeSizeUsd = typeof params.tradeSizeUsd === "number" ? params.tradeSizeUsd : 5000;
    const data = await client.arbSpreadScanner({ tokenAddress, tradeSizeUsd });
    const text = `Arb Scan (${data.target.symbol}, $${data.tradeSizeUsd}): ${data.grossSpreadBps} bps gross / ${data.estimatedNetSpreadBps} bps net ($${data.estimatedNetProfitUsd} est. profit, actionable=${data.actionable}) across ${data.poolCount} Base pools.`;
    return { text, data };
  },
};

export const quickVetTokenAction: ElizaPluginAction = {
  name: "QUICK_VET_TOKEN_X402",
  similes: ["QUICK_VET_BASE_TOKEN", "FAST_SAFETY_CHECK"],
  description:
    "Pays $0.003 USDC via x402 for an instant ALLOW/CAUTION/BLOCK pre-trade Base token safety gate.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const address = String(params.address || params.tokenAddress || "").trim();
    const data = await client.quickVet<{ risk?: { verdict?: string; score?: number; recommendedAction?: string } }>({
      address,
    });
    const text = `Quick-Vet ${address}: ${data.risk?.verdict ?? "UNKNOWN"} (${data.risk?.score ?? "?"}/100) -> ${data.risk?.recommendedAction ?? "REVIEW"}`;
    return { text, data };
  },
};

export const txFirewallAction: ElizaPluginAction = {
  name: "TX_FIREWALL_X402",
  similes: ["CHECK_TX_CALLDATA", "BLOCK_DRAINER_APPROVAL"],
  description:
    "Pays $0.02 USDC via x402 to inspect Base transaction calldata for unlimited approvals, drainer spenders, and eth_call revert risks.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const data = await client.txFirewall<{ risk?: { verdict?: string; recommendedAction?: string } }>({
      to: String(params.to || ""),
      data: String(params.data || "0x"),
      from: typeof params.from === "string" ? params.from : undefined,
    });
    const text = `Tx Firewall: ${data.risk?.verdict ?? "UNKNOWN"} -> ${data.risk?.recommendedAction ?? "REVIEW"}`;
    return { text, data };
  },
};

export const webExtractMdAction: ElizaPluginAction = {
  name: "BASEGUARD_WEB_EXTRACT_MD",
  similes: ["EXTRACT_MARKDOWN", "READ_WEBPAGE", "SCRAPE_MARKDOWN"],
  description:
    "Pays $0.002 USDC via x402 to fetch any public URL and convert it into clean LLM Markdown with prompt-injection screening.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const data = await client.webExtractMd<{
      url?: string;
      tokenSavings?: { tokensSaved?: number };
    }>({
      url: String(params.url || ""),
      maxChars: typeof params.maxChars === "number" ? params.maxChars : 12000,
    });
    const text = `Extracted Markdown from ${data.url ?? params.url} (saved ~${data.tokenSavings?.tokensSaved ?? 0} tokens)`;
    return { text, data };
  },
};

export const baseRpcReadAction: ElizaPluginAction = {
  name: "BASEGUARD_BASE_RPC_READ",
  similes: ["BASE_RPC", "ETH_CALL", "READ_BASE_STATE"],
  description:
    "Pays $0.001 USDC via x402 to execute read-only Base Mainnet JSON-RPC calls without an API key.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const data = await client.baseRpcRead<{ method?: string; result?: unknown }>({
      method: String(params.method || "eth_blockNumber"),
      params: Array.isArray(params.params) ? params.params : [],
    });
    const text = `Base RPC ${data.method}: ${JSON.stringify(data.result)}`;
    return { text, data };
  },
};

export const defiYieldRadarAction: ElizaPluginAction = {
  name: "BASEGUARD_DEFI_YIELD_RADAR",
  similes: ["FIND_DEFI_YIELD", "YIELD_RADAR", "BASE_APY"],
  description:
    "Pays $0.004 USDC via x402 to rank Base & multi-chain DeFi yield pools by TVL and risk-adjusted APY.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const data = await client.defiYieldRadar<{
      count?: number;
      pools?: Array<{ protocol?: string; apyPct?: number }>;
    }>({
      chain: typeof params.chain === "string" ? params.chain : "Base",
      stablecoinOnly: Boolean(params.stablecoinOnly),
      limit: typeof params.limit === "number" ? params.limit : 10,
    });
    const text = `Yield Radar (${data.count ?? 0} pools) top: ${data.pools?.[0]?.protocol ?? "none"} ${data.pools?.[0]?.apyPct ?? 0}%`;
    return { text, data };
  },
};

export const arbSimulateAction: ElizaPluginAction = {
  name: "BASEGUARD_ARB_SIMULATE",
  similes: ["SIMULATE_FLASHLOAN", "ARB_SIMULATE", "CHECK_ARB_REVERT"],
  description:
    "Pays $0.001 USDC via x402 to build executeArb calldata and simulate BaseGuardPublicArbExecutor (0x0896...937) via eth_call.",
  validate: hasKey,
  async handler(runtime, params) {
    const client = await createElizaClient(runtime);
    const data = await client.arbSimulate<{
      simulation?: { safeToBroadcast?: boolean; status?: string };
    }>({
      loanToken: String(params.loanToken || ""),
      midToken: String(params.midToken || ""),
      flashLoanAmountWei: String(params.flashLoanAmountWei || "1000000000"),
      router1: String(params.router1 || ""),
      router2: String(params.router2 || ""),
      calldata1: typeof params.calldata1 === "string" ? params.calldata1 : "0x",
      calldata2: typeof params.calldata2 === "string" ? params.calldata2 : "0x",
    });
    const text = `Arb Simulate: safeToBroadcast=${Boolean(data.simulation?.safeToBroadcast)} (${data.simulation?.status ?? "UNKNOWN"})`;
    return { text, data };
  },
};

export const baseGuardPlugin = {
  name: "baseguard-x402",
  description:
    "Autonomous BaseGuard x402 plugin for Basename resolution, DEX liquidity/slippage quoting, whale flow signals, web Markdown extraction, Base RPC reads, DeFi yield radar, flashloan simulation, and pre-trade DeFi security on Base.",
  actions: [
    basenameResolveAction,
    dexLiquidityQuoteAction,
    whaleFlowSignalAction,
    arbSpreadScannerAction,
    arbSimulateAction,
    webExtractMdAction,
    baseRpcReadAction,
    defiYieldRadarAction,
    quickVetTokenAction,
    txFirewallAction,
  ],
};

export default baseGuardPlugin;
