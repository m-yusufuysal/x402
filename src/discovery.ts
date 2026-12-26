import {
  CANONICAL_ENDPOINT_PRICES,
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PRICE_RANGE,
  CATALOG_PROTOCOL,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
} from "./catalog.js";
import type { AppConfig } from "./config.js";
import { SUPPORTED_EVM_CHAINS } from "./evm-chains.js";
import { PAYAI_SECONDARY_CAIP2_LIST, buildPayAiMultiChainAccepts } from "./payai-facilitator.js";
import { resolveSolanaPayTo } from "./payto-pin.js";
import { GEO_GUIDES } from "./guides.js";
import {
  LLM_CHAT_DESCRIPTION,
  LLM_CHAT_INPUT_SCHEMA,
  LLM_CHAT_PATH,
  LLM_CHAT_PRICE_USD,
} from "./llm-router.js";
import { UTILITY_AI_SPECS } from "./utility-ai-services.js";
import { RESEARCH_ARTICLES } from "./research.js";
import {
  AGENT_WEB_SEARCH_DESCRIPTION,
  AGENT_WEB_SEARCH_INPUT_SCHEMA,
  AGENT_WEB_SEARCH_PATH,
  PDF_TO_MARKDOWN_DESCRIPTION,
  PDF_TO_MARKDOWN_INPUT_SCHEMA,
  PDF_TO_MARKDOWN_PATH,
  SOLANA_TOKEN_AUDIT_DESCRIPTION,
  SOLANA_TOKEN_AUDIT_INPUT_SCHEMA,
  SOLANA_TOKEN_AUDIT_PATH,
} from "./v110-services.js";
import {
  PRE_TRADE_BUNDLE_ATOMIC_USDC,
  PRE_TRADE_BUNDLE_PATH,
  PRE_TRADE_BUNDLE_PRICE_USD,
} from "./pre-trade-bundle.js";
import {
  MCP_SECURITY_EVAL_ATOMIC_USDC,
  MCP_SECURITY_EVAL_PATH,
  MCP_SECURITY_EVAL_PRICE_USD,
} from "./mcp-eval.js";
import {
  ACTION_GATE_DESCRIPTION,
  ACTION_GATE_PATH,
  ACTION_GATE_PRICE_USD,
  CHAT_COMPLETIONS_DESCRIPTION,
  CHAT_COMPLETIONS_PATH,
  CHAT_COMPLETIONS_PRICE_USD,
  INSPECT_GET_DESCRIPTION,
  INSPECT_GET_PATH,
  INSPECT_GET_PRICE_USD,
  MULTICHAIN_RPC_DESCRIPTION,
  MULTICHAIN_RPC_PATH,
  MULTICHAIN_RPC_PRICE_USD,
} from "./competitor-suite.js";
import {
  COMPANY_INTEL_DESCRIPTION,
  COMPANY_INTEL_PATH,
  COMPANY_INTEL_PRICE_USD,
  DEEP_RESEARCH_DESCRIPTION,
  DEEP_RESEARCH_PATH,
  DEEP_RESEARCH_PRICE_USD,
  DOMAIN_INTEL_DESCRIPTION,
  DOMAIN_INTEL_PATH,
  DOMAIN_INTEL_PRICE_USD,
  FULL_DUE_DILIGENCE_DESCRIPTION,
  FULL_DUE_DILIGENCE_PATH,
  FULL_DUE_DILIGENCE_PRICE_USD,
  SCRAPE_STRUCTURED_DESCRIPTION,
  SCRAPE_STRUCTURED_PATH,
  SCRAPE_STRUCTURED_PRICE_USD,
} from "./general-agent-services.js";
import {
  PERP_LIQUIDATION_RADAR_ATOMIC_USDC,
  PERP_LIQUIDATION_RADAR_PATH,
  PERP_LIQUIDATION_RADAR_PRICE_USD,
  POLYMARKET_ARB_DETECTOR_ATOMIC_USDC,
  POLYMARKET_ARB_DETECTOR_PATH,
  POLYMARKET_ARB_DETECTOR_PRICE_USD,
} from "./p1-alpha-services.js";
import {
  CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC,
  CRYPTO_CATALYST_SIGNAL_PATH,
  CRYPTO_CATALYST_SIGNAL_PRICE_USD,
  MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC,
  MEV_SLIPPAGE_SIMULATOR_PATH,
  MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
  SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC,
  SIGNED_COMPLIANCE_CERTIFICATE_PATH,
  SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
  SIGNED_PRICE_ATTESTATION_ATOMIC_USDC,
  SIGNED_PRICE_ATTESTATION_PATH,
  SIGNED_PRICE_ATTESTATION_PRICE_USD,
  SMART_MONEY_PNL_ATOMIC_USDC,
  SMART_MONEY_PNL_PATH,
  SMART_MONEY_PNL_PRICE_USD,
} from "./p2-enterprise-services.js";
import { FEATURED_BASE_TOKENS } from "./web.js";
import {
  ARB_SIMULATE_DESCRIPTION,
  ARB_SIMULATE_INPUT_SCHEMA,
  ARB_SIMULATE_PATH,
  ARB_SPREAD_SCANNER_DESCRIPTION,
  ARB_SPREAD_SCANNER_INPUT_SCHEMA,
  ARB_SPREAD_SCANNER_PATH,
  BASE_GAS_INPUT_SCHEMA,
  BASE_GAS_ORACLE_DESCRIPTION,
  BASE_GAS_ORACLE_PATH,
  BASE_RPC_READ_DESCRIPTION,
  BASE_RPC_READ_INPUT_SCHEMA,
  BASE_RPC_READ_PATH,
  BASENAME_RESOLVE_DESCRIPTION,
  BASENAME_RESOLVE_INPUT_SCHEMA,
  BASENAME_RESOLVE_PATH,
  BATCH_ENDPOINT_DESCRIPTION,
  BATCH_ENDPOINT_INPUT_SCHEMA,
  BATCH_ENDPOINT_OUTPUT_SCHEMA,
  BATCH_ENDPOINT_PATH,
  CLEAN_EXTRACT_DESCRIPTION,
  CLEAN_EXTRACT_INPUT_SCHEMA,
  CLEAN_EXTRACT_PATH,
  COMPLIANCE_ENDPOINT_DESCRIPTION,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_DESCRIPTION,
  DEEP_ENDPOINT_OUTPUT_SCHEMA,
  DEEP_ENDPOINT_PATH,
  DEFI_YIELD_RADAR_DESCRIPTION,
  DEFI_YIELD_RADAR_INPUT_SCHEMA,
  DEFI_YIELD_RADAR_PATH,
  DEX_LIQUIDITY_QUOTE_DESCRIPTION,
  DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA,
  DEX_LIQUIDITY_QUOTE_PATH,
  LAUNCH_RADAR_DESCRIPTION,
  LAUNCH_RADAR_INPUT_SCHEMA,
  LAUNCH_RADAR_PATH,
  LIVE_TOKEN_PRICE_DESCRIPTION,
  LIVE_TOKEN_PRICE_PATH,
  PAID_ENDPOINT_DESCRIPTION,
  PAID_ENDPOINT_INPUT_SCHEMA,
  PAID_ENDPOINT_OUTPUT_SCHEMA,
  PAID_ENDPOINT_PATH,
  PREDICTION_ODDS_DESCRIPTION,
  PREDICTION_ODDS_INPUT_SCHEMA,
  PREDICTION_ODDS_PATH,
  QUICK_VET_DESCRIPTION,
  QUICK_VET_PATH,
  TX_FIREWALL_DESCRIPTION,
  TX_FIREWALL_INPUT_SCHEMA,
  TX_FIREWALL_PATH,
  URL_PHISHING_DESCRIPTION,
  URL_PHISHING_INPUT_SCHEMA,
  URL_PHISHING_PATH,
  WALLET_ALPHA_DESCRIPTION,
  WALLET_ALPHA_PATH,
  WEB_EXTRACT_MD_DESCRIPTION,
  WEB_EXTRACT_MD_INPUT_SCHEMA,
  WEB_EXTRACT_MD_PATH,
  WHALE_FLOW_SIGNAL_DESCRIPTION,
  WHALE_FLOW_SIGNAL_INPUT_SCHEMA,
  WHALE_FLOW_SIGNAL_PATH,
  X402_TRUST_DESCRIPTION,
  X402_TRUST_INPUT_SCHEMA,
  X402_TRUST_PATH,
} from "./schemas.js";

export function buildAgentCard(config: AppConfig) {
  const registrations =
    config.erc8004AgentId !== undefined && config.erc8004RegistryAddress
      ? [
          {
            agentId: config.erc8004AgentId,
            agentRegistry: `${config.networkMeta.caip2}:${config.erc8004RegistryAddress}`,
          },
        ]
      : [];

  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004",
    protocolVersion: "0.3.0",
    name: config.agentName,
    version: config.agentVersion,
    description:
      `Pay-per-call agent services: LLM chat, deep research with citations, company intel, structured scraping and market data, plus token risk and honeypot checks with signed evidence across 9 EVM mainnets and Solana. ${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call x402 APIs and 42 MCP tools, USDC settlement across 10 networks, no API key. Human signed reports at baseguard.xyz/report ($29 Snapshot, $79 Signed Report).`,
    url: config.publicBaseUrl,
    documentationUrl: `${config.publicBaseUrl}/llms.txt`,
    active: true,
    x402Support: true,
    keylessStarterTier: {
      enabled: process.env.KEYLESS_ENABLED?.trim().toLowerCase() !== "false",
      dailyLimit: Number.parseInt(process.env.KEYLESS_DAILY_LIMIT || "10", 10) || 10,
      burstPerMin: Number.parseInt(process.env.KEYLESS_BURST_PER_MIN || "2", 10) || 2,
      httpOptInHeader: "X-BaseGuard-Free-Trial: 1",
      endpoints: [
        "/api/v1/live-token-price",
        "/api/v1/token-risk-audit",
        "/api/v1/solana-token-audit",
        "/api/v1/url-phishing-check",
        "/api/v1/quick-vet",
      ],
      note: "Free keyless starter tier: 10 requests/day on 5 core risk/price endpoints — automatic on Remote MCP (/mcp), or pass header X-BaseGuard-Free-Trial: 1 on HTTP (default HTTP calls stay x402 HTTP 402). Paid calls unlock all 68 endpoints and Ed25519 signed receipts.",
    },
    payment: {
      protocol: "x402",
      version: 2,
      scheme: "exact",
      network: config.network,
      chainId: config.networkMeta.chainId,
      caip2: config.networkMeta.caip2,
      asset: config.networkMeta.usdcAddress,
      assetSymbol: "USDC",
      payTo: config.payTo,
      defaultPriceUsd: config.priceUsd,
      facilitatorMode: config.facilitatorMode,
      supportedNetworks: [
        "eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "eip155:137",
        "eip155:42161", "eip155:43114", "eip155:56", "eip155:1", "eip155:10",
        "eip155:143", "eip155:480",
      ],
      supportedNetworkNames: ["Base", "Solana", "Polygon", "Arbitrum", "Avalanche", "BSC", "Ethereum", "Optimism", "Monad", "World Chain"],
    },
    endpoints: [
      {
        name: "x402-http",
        endpoint: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
        method: "POST",
        version: "1.0",
        priceUsd: config.priceUsd,
      },
      {
        name: "A2A",
        endpoint: `${config.publicBaseUrl}/.well-known/agent-card.json`,
        version: "1.0",
        skills: ["token-risk-audit", "smart-contract-security-oracle", "erc20-honeypot-check"],
      },
      {
        name: "MCP",
        endpoint: `${config.publicBaseUrl}/mcp`,
        transport: "streamable-http",
        version: "1.0",
        note: "Direct remote MCP JSON-RPC endpoint (or local stdio via `npx x402-token-risk-oracle`)",
      },
      {
        name: "x402-bazaar",
        endpoint: `${config.publicBaseUrl}/api/v1/bazaar.json`,
        version: "1.0",
      },
    ],
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
      deterministicOutput: true,
      cryptographicAttestation: true,
    },
    verificationLayer: {
      delegationCheck: {
        page: `${config.publicBaseUrl}/delegation`,
        endpoint: `${config.publicBaseUrl}/api/v1/delegation/check`,
        method: "POST",
        pricing: { pilot: "$99/mo", perCallPlanned: "$0.01-$0.05", pilotAccess: "free while measuring demand" },
      },
      canaryAlerts: {
        page: `${config.publicBaseUrl}/alerts`,
        endpoint: `${config.publicBaseUrl}/api/v1/alerts/register`,
        pricing: { pilot: "free", paidPlanned: "$19-$49/mo per token" },
        coverageStatus: "NOT_MEASURED",
      },
      passport: { page: `${config.publicBaseUrl}/passport`, endpoint: `${config.publicBaseUrl}/api/v1/passport` },
      proofPackage: {
        page: `${config.publicBaseUrl}/proof`,
        endpoint: `${config.publicBaseUrl}/api/v1/proof/build`,
        priceUsd: 149,
        note: "Evidence only; not arbitration or escrow.",
      },
      calibration: {
        page: `${config.publicBaseUrl}/calibration`,
        endpoint: `${config.publicBaseUrl}/api/v1/calibration`,
        status: "NOT_MEASURED until n=457 labeled outcomes",
      },
    },
    skills: [
      {
        id: "token-risk-audit",
        name: "On-Chain Token & Smart Contract Risk Audit",
        description: PAID_ENDPOINT_DESCRIPTION,
        tags: [
          "security",
          "defi",
          "base",
          "erc20",
          "smart-contract",
          "honeypot",
          "proxy",
          "x402",
          "oracle",
        ],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.priceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
        outputSchema: PAID_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        id: "deep-honeypot-audit",
        name: "Deep Honeypot, DEX Liquidity & Transfer Simulation Audit",
        description: DEEP_ENDPOINT_DESCRIPTION,
        tags: [
          "honeypot",
          "liquidity",
          "uniswap",
          "aerodrome",
          "simulation",
          "rug-pull",
          "base",
          "x402",
        ],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.deepPriceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
        outputSchema: DEEP_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        id: "batch-risk-audit",
        name: "Parallel Batch Token Risk Audit (up to 10 tokens)",
        description: BATCH_ENDPOINT_DESCRIPTION,
        tags: ["batch", "portfolio", "high-throughput", "base", "x402", "erc20"],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.batchPriceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: BATCH_ENDPOINT_INPUT_SCHEMA,
        outputSchema: BATCH_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        id: "tx-firewall",
        name: "Pre-Sign Transaction & Approval Drainer Firewall",
        description: TX_FIREWALL_DESCRIPTION,
        tags: ["tx-firewall", "drainer", "approve", "permit", "simulation", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: config.txFirewallPriceUsd, currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: TX_FIREWALL_INPUT_SCHEMA,
      },
      {
        id: "launch-radar",
        name: "Live Base New Token Safety Radar",
        description: LAUNCH_RADAR_DESCRIPTION,
        tags: ["launch-radar", "new-tokens", "liquidity", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: config.launchRadarPriceUsd, currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: LAUNCH_RADAR_INPUT_SCHEMA,
      },
      {
        id: "x402-trust-check",
        name: "Third-Party x402 Endpoint Trust & Compliance Verifier",
        description: X402_TRUST_DESCRIPTION,
        tags: ["x402", "trust", "verifier", "compliance", "agent-commerce"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.005", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: X402_TRUST_INPUT_SCHEMA,
      },
      {
        id: "clean-extract",
        name: "Token-Saving Clean Web Text Extractor",
        description: CLEAN_EXTRACT_DESCRIPTION,
        tags: ["web-extract", "llm-tokens", "markdown", "research-agent", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.005", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: CLEAN_EXTRACT_INPUT_SCHEMA,
      },
      {
        id: "wallet-alpha-profile",
        name: "Base Whale Wallet Activity Profiler",
        description: WALLET_ALPHA_DESCRIPTION,
        tags: ["whale", "smart-money", "wallet-profile", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: config.walletAlphaPriceUsd, currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
      },
      {
        id: "wallet-compliance-check",
        name: "Wallet OFAC Sanctions & AML Compliance Screening",
        description: COMPLIANCE_ENDPOINT_DESCRIPTION,
        tags: ["ofac", "aml", "sanctions", "compliance", "wallet", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: config.compliancePriceUsd, currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
      },
      {
        id: "quick-vet",
        name: "Ultra-Fast Micro-Priced Pre-Trade Token Gate",
        description: QUICK_VET_DESCRIPTION,
        tags: ["quick-vet", "pre-trade", "micro-priced", "token-gate", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.003", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
      },
      {
        id: "base-gas-oracle",
        name: "Live Base Mainnet EIP-1559 Gas & Execution Cost Oracle",
        description: BASE_GAS_ORACLE_DESCRIPTION,
        tags: ["gas", "eip1559", "fee-oracle", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.002", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: BASE_GAS_INPUT_SCHEMA,
      },
      {
        id: "url-phishing-check",
        name: "Web3 dApp & URL Phishing / Drainer Verifier",
        description: URL_PHISHING_DESCRIPTION,
        tags: ["phishing", "drainer", "url-check", "web3-security", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.005", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: URL_PHISHING_INPUT_SCHEMA,
      },
      {
        id: "live-token-price",
        name: "Real-Time Base Token USD Price & Pool Depth",
        description: LIVE_TOKEN_PRICE_DESCRIPTION,
        tags: ["price", "dex", "liquidity", "market-data", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.002", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
      },
      {
        id: "prediction-market-odds",
        name: "Live Prediction Market Implied Probabilities & Volume",
        description: PREDICTION_ODDS_DESCRIPTION,
        tags: ["prediction-markets", "odds", "forecasting", "probabilities", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.003", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: PREDICTION_ODDS_INPUT_SCHEMA,
      },
      {
        id: "basename-resolve",
        name: "Base ENS (.base.eth) Forward & Reverse Resolver",
        description: BASENAME_RESOLVE_DESCRIPTION,
        tags: ["basename", "ens", "identity", "resolver", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.001", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: BASENAME_RESOLVE_INPUT_SCHEMA,
      },
      {
        id: "dex-liquidity-quote",
        name: "Base DEX Liquidity Depth, Slippage & Execution Risk Quote",
        description: DEX_LIQUIDITY_QUOTE_DESCRIPTION,
        tags: ["dex", "liquidity", "slippage", "price-impact", "trading", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.002", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA,
      },
      {
        id: "whale-flow-signal",
        name: "Base Token Whale Order-Flow & Accumulation Signal",
        description: WHALE_FLOW_SIGNAL_DESCRIPTION,
        tags: ["whale", "order-flow", "accumulation", "momentum", "trading", "base", "x402"],
        pricing: { model: "pay-per-call", protocol: "x402", amountUsd: "$0.003", currency: "USDC", network: config.network },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: WHALE_FLOW_SIGNAL_INPUT_SCHEMA,
      },
      {
        id: "arb-spread-scanner",
        name: "Cross-DEX Base Arbitrage Spread Scanner & Flashloan Blueprint",
        description: ARB_SPREAD_SCANNER_DESCRIPTION,
        tags: ["arbitrage", "dex", "spread", "flashloan", "morpho-blue", "mev", "base", "x402"],
        pricing: {
          model: "pay-per-call",
          protocol: "x402",
          amountUsd: config.arbSpreadScannerPriceUsd,
          currency: "USDC",
          network: config.network,
        },
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        inputSchema: ARB_SPREAD_SCANNER_INPUT_SCHEMA,
      },
    ],
    registrations,
    supportedTrust: ["crypto-economic", "reputation", "deterministic-attestation"],
  };
}

export function buildAgentRegistration(config: AppConfig) {
  // ERC-8004 registration-v1 file (https://eips.ethereum.org/EIPS/eip-8004).
  // `registrations` stays empty until the on-chain Identity Registry mint is
  // done by the owner (ERC8004_AGENT_ID / ERC8004_REGISTRY_ADDRESS env); the
  // file is spec-shaped either way so the mint can point agentURI here.
  const card = buildAgentCard(config);
  const base = config.publicBaseUrl;
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "BaseGuard",
    description:
      "Pay-per-call LLM chat, deep research with citations, live web search, structured scraping and market data, plus token-risk, honeypot, mint/freeze authority, holder-concentration and LP-lock checks with signed, evidence-linked verdicts. x402 USDC micropayments (no API key) over MCP and HTTP across 10 networks; human signed reports at " +
      `${base}/report. Consent-based inbound lite check: POST ${base}/api/v1/inbound/check. ` +
      "Risk scores are rule-engine outputs and are not yet calibration-validated; treat the evidence chain, not the score alone, as the product.",
    image: `${base}/logo.png?v=3`,
    services: [
      { name: "web", endpoint: `${base}/` },
      { name: "MCP", endpoint: `${base}/mcp`, version: "2025-06-18" },
      { name: "A2A", endpoint: `${base}/.well-known/agent-card.json`, version: "0.3.0" },
      { name: "email", endpoint: "support@baseguard.xyz" },
    ],
    x402Support: true,
    active: true,
    registrations: card.registrations,
    supportedTrust: ["reputation"],
  };
}

export function buildBazaarManifest(config: AppConfig) {
  return {
    x402Version: 1,
    provider: {
      name: config.agentName,
      version: config.agentVersion,
      baseUrl: config.publicBaseUrl,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
      llmsTxt: `${config.publicBaseUrl}/llms.txt`,
    },
    resources: [
      {
        resource: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: PAID_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.priceUsd,
          maxAmountRequired: String(config.priceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 350,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: PAID_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DEEP_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.deepPriceUsd,
          maxAmountRequired: String(config.deepPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 650,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: DEEP_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${BATCH_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: BATCH_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.batchPriceUsd,
          maxAmountRequired: String(config.batchPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 250,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...BATCH_ENDPOINT_INPUT_SCHEMA,
        },
        outputSchema: BATCH_ENDPOINT_OUTPUT_SCHEMA,
      },
      {
        resource: `${config.publicBaseUrl}${COMPLIANCE_ENDPOINT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: COMPLIANCE_ENDPOINT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.compliancePriceUsd,
          maxAmountRequired: String(config.compliancePriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: true,
          typicalLatencyMs: 350,
          attestation: "sha256",
        },
        inputSchema: {
          type: "http",
          method: "POST",
          ...PAID_ENDPOINT_INPUT_SCHEMA,
        },
      },
      {
        resource: `${config.publicBaseUrl}${TX_FIREWALL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: TX_FIREWALL_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.txFirewallPriceUsd,
          maxAmountRequired: String(config.txFirewallPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 300, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...TX_FIREWALL_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${LAUNCH_RADAR_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: LAUNCH_RADAR_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.launchRadarPriceUsd,
          maxAmountRequired: String(config.launchRadarPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 600, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...LAUNCH_RADAR_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${X402_TRUST_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: X402_TRUST_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.005",
          maxAmountRequired: "5000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 450, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...X402_TRUST_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${CLEAN_EXTRACT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: CLEAN_EXTRACT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.005",
          maxAmountRequired: "5000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 500, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...CLEAN_EXTRACT_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${WALLET_ALPHA_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: WALLET_ALPHA_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.walletAlphaPriceUsd,
          maxAmountRequired: String(config.walletAlphaPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 350, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...PAID_ENDPOINT_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${QUICK_VET_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: QUICK_VET_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.003",
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 140, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...PAID_ENDPOINT_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${BASE_GAS_ORACLE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: BASE_GAS_ORACLE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.002",
          maxAmountRequired: "2000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 120, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...BASE_GAS_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${URL_PHISHING_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: URL_PHISHING_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.005",
          maxAmountRequired: "5000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 380, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...URL_PHISHING_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${LIVE_TOKEN_PRICE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: LIVE_TOKEN_PRICE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.002",
          maxAmountRequired: "2000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 250, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...PAID_ENDPOINT_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${PREDICTION_ODDS_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: PREDICTION_ODDS_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.003",
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 300, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...PREDICTION_ODDS_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${BASENAME_RESOLVE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: BASENAME_RESOLVE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.001",
          maxAmountRequired: "1000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 120, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...BASENAME_RESOLVE_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${DEX_LIQUIDITY_QUOTE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DEX_LIQUIDITY_QUOTE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.002",
          maxAmountRequired: "2000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 220, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${WHALE_FLOW_SIGNAL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: WHALE_FLOW_SIGNAL_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.003",
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 240, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...WHALE_FLOW_SIGNAL_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${ARB_SPREAD_SCANNER_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: ARB_SPREAD_SCANNER_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: config.arbSpreadScannerPriceUsd,
          maxAmountRequired: String(config.arbSpreadScannerPriceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 220, attestation: "sha256" },
        inputSchema: { type: "http", method: "POST", ...ARB_SPREAD_SCANNER_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${WEB_EXTRACT_MD_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: WEB_EXTRACT_MD_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.002",
          maxAmountRequired: "2000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 350, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...WEB_EXTRACT_MD_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${BASE_RPC_READ_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: BASE_RPC_READ_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.001",
          maxAmountRequired: "1000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 140, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...BASE_RPC_READ_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${DEFI_YIELD_RADAR_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DEFI_YIELD_RADAR_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.004",
          maxAmountRequired: "4000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 280, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...DEFI_YIELD_RADAR_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${ARB_SIMULATE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: ARB_SIMULATE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.001",
          maxAmountRequired: "1000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 220, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...ARB_SIMULATE_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${SOLANA_TOKEN_AUDIT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: SOLANA_TOKEN_AUDIT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.004",
          maxAmountRequired: "4000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 320, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...SOLANA_TOKEN_AUDIT_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${PRE_TRADE_BUNDLE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE BEFORE ANY SWAP OR SNIPE ON BASE OR SOLANA to run 4 parallel pre-trade checks (Live Price + Token Risk/Honeypot Audit + DEX Liquidity/Slippage + Whale Order-Flow) in a single atomic call. Returns unified verdict (ALLOW/CAUTION/BLOCK), riskScore (0-100), priceUsd, liquidityUsd, estimatedSlippageBps, and Ed25519 attestation ($0.006 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
          maxAmountRequired: String(PRE_TRADE_BUNDLE_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 180, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            address: { type: "string", required: true, description: "Base 0x token contract address or Solana SPL mint address" },
            chain: { type: "string", required: false, description: "Target chain: base | solana (auto-detected if omitted)" },
            symbol: { type: "string", required: false, description: "Optional token ticker symbol" },
            tradeSizeUsd: { type: "number", required: false, description: "Trade size in USD for slippage estimation (default 1000)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${POLYMARKET_ARB_DETECTOR_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE WHEN scanning active Polymarket binary prediction markets for CLOB ask dislocations (executable ask spread, pre-slippage, where YES ask + NO ask < 1.00 after fees), overpriced books (YES+NO > 1.005), and high-volatility spread dislocations. Returns yesAsk, noAsk, executableDepthUsd, grossEdgePct, netEdgePct (after 0.5% fee estimate), arbType, maxSizeHintUsd, liquidityUsd, volume24hUsd, dataAgeMs, and direct market URL ($0.01 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: POLYMARKET_ARB_DETECTOR_PRICE_USD,
          maxAmountRequired: String(POLYMARKET_ARB_DETECTOR_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 140, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            query: { type: "string", required: false, description: "Optional topic/keyword filter (e.g. bitcoin, fed, election)" },
            minLiquidityUsd: { type: "number", required: false, description: "Minimum market liquidity in USD (default 5000)" },
            minEdgePct: { type: "number", required: false, description: "Minimum net edge % after 0.5% fee estimate (default 0.2)" },
            limit: { type: "number", required: false, description: "Max opportunities returned (default 15, max 40)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${PERP_LIQUIDATION_RADAR_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE WHEN detecting crowded perpetual futures positioning, short-squeeze or long-flush liquidation cascades, and estimated key liquidation clusters above/below mark across BTC, ETH, SOL, DOGE, XRP, BNB, AVAX & SUI. Returns liquidationRiskScore (0-100), squeezeDirection, estimatedLongLiqClusterUsd, estimatedShortLiqClusterUsd, fundingRatePct, annualizedAprPct, openInterestBase, priceUsd, and topShock ($0.008 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: PERP_LIQUIDATION_RADAR_PRICE_USD,
          maxAmountRequired: String(PERP_LIQUIDATION_RADAR_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 150, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            symbols: { type: "array", required: false, description: "Perp symbols (default BTC,ETH,SOL,DOGE,XRP,BNB,AVAX,SUI)" },
            minRiskScore: { type: "number", required: false, description: "Minimum liquidationRiskScore 0-100 filter (default 0)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${MEV_SLIPPAGE_SIMULATOR_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE BEFORE executing medium-to-large DEX swaps on Base or Solana to simulate constant-product AMM price impact, estimated slippage bps, sandwich attack profit exposure, MEV risk tier, order-splitting chunks, and private-RPC routing advice ($0.008 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
          maxAmountRequired: String(MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 140, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            tokenAddress: { type: "string", required: true, description: "Base 0x token contract or Solana SPL mint address" },
            tradeSizeUsd: { type: "number", required: false, description: "Order size in USD (10-10000000, default 1000)" },
            chain: { type: "string", required: false, description: "Target chain: base | solana (default base)" },
            side: { type: "string", required: false, description: "Trade direction: buy | sell (default buy)" },
            maxSlippageBps: { type: "number", required: false, description: "Max allowed slippage in bps (default 100)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${SMART_MONEY_PNL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE WHEN evaluating a Base or Solana wallet for copy-trading or counterparty profiling. Returns nativeBalance, txCount, isContract, smartMoneyScore (0-100), estimatedWinRatePct, archetype (SMART_MONEY/ACTIVE_TRADER/BOT_OR_CONTRACT/FRESH_WALLET/DORMANT), copyTradeSignal (FOLLOW/WATCH/IGNORE), and riskFlags ($0.015 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: SMART_MONEY_PNL_PRICE_USD,
          maxAmountRequired: String(SMART_MONEY_PNL_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 160, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            wallet: { type: "string", required: true, description: "Base 0x EVM wallet or Solana base58 wallet address" },
            chain: { type: "string", required: false, description: "Target chain: base | solana (default base)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${CRYPTO_CATALYST_SIGNAL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "USE WHEN scanning breaking crypto news catalysts for bullish/bearish market impact across BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI, BASE & USDC. Returns overallBias, deduplicated catalysts[] with tickers, direction, impactScore (0-100), and catalystType ($0.008 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: CRYPTO_CATALYST_SIGNAL_PRICE_USD,
          maxAmountRequired: String(CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 140, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            symbol: { type: "string", required: false, description: "Optional ticker filter (e.g. BTC, ETH, SOL)" },
            limit: { type: "number", required: false, description: "Max catalysts returned (1-20, default 8)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${SIGNED_COMPLIANCE_CERTIFICATE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "INSTITUTIONAL: USE BEFORE high-value treasury or institutional settlements to issue a cryptographically signed RFC 8785 JCS + Ed25519 compliance clearance certificate (valid 15 min) screening wallet sanctions/AML and optional counterparty contract risk on Base or Solana ($0.05 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
          maxAmountRequired: String(SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 220, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            wallet: { type: "string", required: true, description: "Wallet address to certify (Base 0x or Solana base58)" },
            counterpartyContract: { type: "string", required: false, description: "Optional counterparty contract address" },
            chain: { type: "string", required: false, description: "Target chain: base | solana (default base)" },
            purpose: { type: "string", required: false, description: "Optional settlement/audit purpose label" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${SIGNED_PRICE_ATTESTATION_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "INSTITUTIONAL: USE WHEN an autonomous vault, treasury, or settlement engine requires a quorum-verified (>=2 major spot venues) RFC 8785 JCS + Ed25519 signed median spot price proof with dispersionBps and 60s validity window ($0.05 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: SIGNED_PRICE_ATTESTATION_PRICE_USD,
          maxAmountRequired: String(SIGNED_PRICE_ATTESTATION_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 180, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            symbol: { type: "string", required: true, description: "Asset ticker (e.g. BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${MCP_SECURITY_EVAL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description:
          "SELF-SERVE SECURITY AUDIT: USE WHEN auditing any public MCP server or x402 API for TLS/headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP tool schema quality & annotations, and HTTP 402 fail-closed behavior. Returns 0-100 score, A+-F grade, prioritized findings, and Ed25519 attestation ($0.25 USDC via x402).",
        mimeType: "application/json",
        pricing: {
          priceUsd: MCP_SECURITY_EVAL_PRICE_USD,
          maxAmountRequired: String(MCP_SECURITY_EVAL_ATOMIC_USDC),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 1200, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            targetUrl: { type: "string", required: true, description: "Public https:// MCP or x402 server URL to evaluate (alias: serverUrl)" },
            tier: { type: "string", required: false, description: "Evaluation depth: standard | comprehensive (default standard)" },
            timeoutMs: { type: "number", required: false, description: "Per-probe timeout in ms (1000-15000, default 5000)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${CHAT_COMPLETIONS_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: CHAT_COMPLETIONS_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: CHAT_COMPLETIONS_PRICE_USD,
          maxAmountRequired: "10000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: false, typicalLatencyMs: 900, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            model: { type: "string", required: false, description: "OpenAI-compatible model ID (e.g. gpt-4o-mini, deepseek-chat, llama-3.3-70b-versatile)" },
            messages: { type: "array", required: true, description: "OpenAI chat messages array [{ role, content }]" },
            max_tokens: { type: "number", required: false, description: "Maximum output tokens (16-2048)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${ACTION_GATE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: ACTION_GATE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: ACTION_GATE_PRICE_USD,
          maxAmountRequired: "10000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 350, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            actionType: { type: "string", required: false, description: "swap | transfer | approve | fetch_url | pay_x402 | call_contract" },
            target: { type: "string", required: true, description: "Target URL, 0x EVM address, or Solana Base58 address" },
            chain: { type: "string", required: false, description: "Target chain across 10 networks (base, solana, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world)" },
            amountUsd: { type: "number", required: false, description: "Optional USD notional value for risk thresholds" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${INSPECT_GET_PATH}`,
        type: "http",
        method: "GET",
        discoverable: true,
        description: INSPECT_GET_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: INSPECT_GET_PRICE_USD,
          maxAmountRequired: "5000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 350, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "GET",
          queryParams: {
            url: { type: "string", required: false, description: "Public https:// URL to inspect for x402 trust & phishing" },
            address: { type: "string", required: false, description: "0x EVM or Solana address to inspect" },
            chain: { type: "string", required: false, description: "Target chain (base, solana, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${MULTICHAIN_RPC_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: MULTICHAIN_RPC_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: MULTICHAIN_RPC_PRICE_USD,
          maxAmountRequired: "2000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 250, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            chain: { type: "string", required: false, description: "base | ethereum | bsc | arbitrum | polygon | optimism | avalanche | monad | world | solana" },
            method: { type: "string", required: true, description: "Read-only JSON-RPC method (e.g. eth_blockNumber, eth_call, eth_getBalance, getBalance, getSlot)" },
            params: { type: "array", required: false, description: "JSON-RPC params array" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${DEEP_RESEARCH_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DEEP_RESEARCH_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: DEEP_RESEARCH_PRICE_USD,
          maxAmountRequired: "50000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: false, typicalLatencyMs: 2500, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            query: { type: "string", required: true, description: "Research question to investigate across live web sources" },
            maxSources: { type: "number", required: false, description: "Number of sources to extract (1-6, default 4)" },
            synthesize: { type: "boolean", required: false, description: "Include cited LLM synthesis (default true)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${SCRAPE_STRUCTURED_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: SCRAPE_STRUCTURED_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: SCRAPE_STRUCTURED_PRICE_USD,
          maxAmountRequired: "20000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 900, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            url: { type: "string", required: true, description: "Public https:// URL to scrape into structured JSON" },
            maxChars: { type: "number", required: false, description: "Max clean content chars (default 8000)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${DOMAIN_INTEL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: DOMAIN_INTEL_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: DOMAIN_INTEL_PRICE_USD,
          maxAmountRequired: "15000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 800, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            domainOrUrl: { type: "string", required: true, description: "Domain name or https:// URL to profile (DNS, SPF/DMARC, phishing & AI readiness)" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${COMPANY_INTEL_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: COMPANY_INTEL_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: COMPANY_INTEL_PRICE_USD,
          maxAmountRequired: "150000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: false, typicalLatencyMs: 3500, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            domainOrUrl: { type: "string", required: true, description: "Company or project domain / URL" },
            companyName: { type: "string", required: false, description: "Optional company/project name" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${FULL_DUE_DILIGENCE_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: FULL_DUE_DILIGENCE_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: FULL_DUE_DILIGENCE_PRICE_USD,
          maxAmountRequired: "250000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 1200, attestation: "ed25519" },
        inputSchema: {
          type: "http",
          method: "POST",
          bodyType: "json",
          bodyFields: {
            address: { type: "string", required: true, description: "EVM 0x address or Solana mint/wallet" },
            chain: { type: "string", required: false, description: "Chain slug (default base; auto-detects Solana)" },
            projectUrl: { type: "string", required: false, description: "Optional project website URL for domain/phishing audit" },
          },
        },
      },
      {
        resource: `${config.publicBaseUrl}${AGENT_WEB_SEARCH_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: AGENT_WEB_SEARCH_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.003",
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: false, typicalLatencyMs: 450, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...AGENT_WEB_SEARCH_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${PDF_TO_MARKDOWN_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: PDF_TO_MARKDOWN_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: "$0.003",
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: true, typicalLatencyMs: 520, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...PDF_TO_MARKDOWN_INPUT_SCHEMA },
      },
      {
        resource: `${config.publicBaseUrl}${LLM_CHAT_PATH}`,
        type: "http",
        method: "POST",
        discoverable: true,
        description: LLM_CHAT_DESCRIPTION,
        mimeType: "application/json",
        pricing: {
          priceUsd: LLM_CHAT_PRICE_USD,
          maxAmountRequired: "3000",
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: { deterministic: false, typicalLatencyMs: 650, attestation: "ed25519" },
        inputSchema: { type: "http", method: "POST", ...LLM_CHAT_INPUT_SCHEMA },
      },
      ...UTILITY_AI_SPECS.map((spec) => ({
        resource: `${config.publicBaseUrl}${spec.path}`,
        type: "http" as const,
        method: spec.method,
        discoverable: true,
        description: spec.description,
        mimeType: "application/json",
        tags: spec.tags,
        pricing: {
          priceUsd: spec.priceUsd,
          maxAmountRequired: String(spec.priceAtomicUsdc),
          asset: config.networkMeta.usdcAddress,
          assetSymbol: "USDC",
          network: config.network,
          scheme: "exact",
          payTo: config.payTo,
        },
        guarantees: {
          deterministic: spec.priceAtomicUsdc === 1000,
          typicalLatencyMs: spec.priceAtomicUsdc === 1000 ? 2 : 650,
          attestation: "ed25519",
        },
        inputSchema:
          spec.method === "GET"
            ? { type: "http", method: "GET" }
            : { type: "http", method: "POST", bodyType: "json", bodyFields: {} },
      })),
    ],
  };
}

export function buildLlmsTxt(config: AppConfig): string {
  return `# BaseGuard (baseguard.xyz) — ${config.agentName} (v${config.agentVersion})

> **BaseGuard (baseguard.xyz)** is a pay-per-call API and remote MCP server for AI agents: ${CATALOG_PAID_ENDPOINT_COUNT} x402 APIs and ${CATALOG_REMOTE_MCP_TOOL_COUNT} MCP tools for token, wallet and transaction risk checks (honeypot, rug-pull, drainer and sanctions screening) plus LLM chat, deep research, web search, scraping and crypto market data, paid per call in USDC with no API key. BaseGuard (baseguard.xyz) is the official site of this service; it is not affiliated with similarly named sites such as baseguard.io, baseguard.net or baseguardbot.xyz.

## Install (copy-paste)
- **Remote MCP URL (any MCP client):** \`${config.publicBaseUrl}/mcp\` (Streamable HTTP)
- **Claude Desktop / Claude Code:** add to \`claude_desktop_config.json\`: \`{"mcpServers":{"baseguard":{"url":"${config.publicBaseUrl}/mcp"}}}\` (Claude Code: \`claude mcp add --transport http baseguard ${config.publicBaseUrl}/mcp\`)
- **Cursor:** add to \`.cursor/mcp.json\`: \`{"mcpServers":{"baseguard":{"url":"${config.publicBaseUrl}/mcp"}}}\`
- **Google Antigravity:** Plugins > Installed > MCP Servers > Add (custom remote MCP server) and enter \`${config.publicBaseUrl}/mcp\`
- **Local stdio bridge (npm):** \`npx -y @baseguard1324/x402-oracle\`
- **Install guide:** ${config.publicBaseUrl}/install · **Docs:** ${config.publicBaseUrl}/docs · **Full reference:** ${config.publicBaseUrl}/llms-full.txt

## Pricing (transparent, pay-per-call)
- Paid APIs: ${CATALOG_PRICE_RANGE} per call, ${CATALOG_PAID_ENDPOINT_COUNT} paid endpoints; x402 USDC settlement across 10 networks. Bad input (HTTP 400) and upstream failure (HTTP 503) are never charged.
- Free keyless starter tier: 10 requests/day on 5 core risk/price endpoints.
- Prepaid API keys: deposit from $1 across 27 multi-chain deposit rails (9 EVM mainnets + Solana + TRON TRC-20 USDT) at ${config.publicBaseUrl}/credits.
- Human reports: Lite preview $0, Snapshot $29, Signed Report $79, Due Diligence $249.

> **Free keyless starter tier:** 10 requests/day (2/min burst) on 5 core risk/price endpoints (\`/api/v1/live-token-price\`, \`/api/v1/token-risk-audit\`, \`/api/v1/solana-token-audit\`, \`/api/v1/url-phishing-check\`, \`/api/v1/quick-vet\`) — automatic on Remote MCP (\`${config.publicBaseUrl}/mcp\`), or pass header \`X-BaseGuard-Free-Trial: 1\` on HTTP (standard HTTP calls remain x402 \`402\`-compliant). Paid calls unlock all 68 endpoints, Ed25519 signed receipts, and <100ms latency.

> Pay-per-call agent services — LLM chat, deep research with citations, live web search, structured scraping and market data — plus token risk, honeypot and verification checks with signed evidence across 9 EVM mainnets and Solana.
> **${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call x402 APIs and ${CATALOG_REMOTE_MCP_TOOL_COUNT} MCP tools** (${CATALOG_PRICE_RANGE}), USDC settlement across **10 networks** (Base, Solana, Polygon, Arbitrum, Avalanche, BSC, Ethereum, Optimism, Monad, World Chain) via Coinbase CDP, PayAI, Dexter and Daydreams facilitators. Zero API keys. Bad input returns HTTP 400 with no charge; upstream failure returns 503 with no charge (Paid-on-Proof).
> Human price ladder: Lite preview $0, Snapshot $29, Signed Report $79, Due Diligence $249, Partner API $199/mo or 30-50% revenue share.

## Paid Agent Services (LLM, Research, Data)
USE WHEN an agent needs inference, live information or market data without an API key or credit card. Every service below is pay-per-call in USDC via x402 across 10 networks; bad input returns HTTP 400 with no charge, upstream failure returns 503 with no charge (Paid-on-Proof).
- **Deep Research with Citations ($0.05 USDC):** USE WHEN a question needs a sourced answer, not a guess. \`POST ${config.publicBaseUrl}/api/v1/deep-research\` with \`{"query":"x402 agent payment adoption","maxSources":4}\` — live search, clean source extraction with prompt-injection screening, cited synthesis and source excerpts.
- **OpenAI-Compatible LLM Chat ($0.01 USDC):** USE WHEN an agent framework expects a chat-completions endpoint. \`POST ${config.publicBaseUrl}/api/v1/chat/completions\` with \`{"messages":[{"role":"user","content":"Summarize x402 in one sentence."}]}\` — drop-in messages-in/completion-out shape, paid per call. Lower-cost variant: \`POST ${config.publicBaseUrl}/api/v1/llm-chat\` ($0.003 USDC) with the same messages body.
- **Live Web Search + Page Extract ($0.003 + $0.002 USDC):** USE WHEN an agent needs current web facts or clean page text for RAG. \`POST ${config.publicBaseUrl}/api/v1/agent-web-search\` with \`{"query":"Base mainnet x402 protocol","maxResults":5}\`, then \`POST ${config.publicBaseUrl}/api/v1/web-extract-md\` with \`{"url":"https://example.com/article"}\` for LLM-ready Markdown with prompt-injection screening.
- **Structured Web Scraper ($0.02 USDC):** USE WHEN a public URL must become structured RAG input. \`POST ${config.publicBaseUrl}/api/v1/scrape-structured\` with \`{"url":"https://example.com","maxChars":8000}\` — metadata, headings, links, clean Markdown, token savings and prompt-injection risk flags.
- **Market Data Bundle ($0.002-$0.008 USDC):** USE WHEN a trading or research agent needs live crypto market readings. \`POST ${config.publicBaseUrl}/api/v1/live-token-price\` ($0.002, price/liquidity), \`POST ${config.publicBaseUrl}/api/v1/whale-flow-signal\` ($0.003, buy/sell pressure), \`POST ${config.publicBaseUrl}/api/v1/perp-liquidation-radar\` ($0.008, funding/liquidation clusters), \`POST ${config.publicBaseUrl}/api/v1/prediction-market-odds\` ($0.003, implied probabilities), \`POST ${config.publicBaseUrl}/api/v1/crypto-catalyst-signal\` ($0.008, news catalyst direction/impact).

## Why Agents and Developers Use BaseGuard for Risk Checks
- **Gas-Shield & MEV Protection**: Every \`token-risk-audit\` and \`deep-honeypot-audit\` returns deterministic \`gasShield\` (\`revertProbability\` — an uncalibrated heuristic score, NOT_MEASURED as a probability; see Honesty below — \`estimatedSavedGasUsd\`, \`blockFailedExecution\`) and \`mevAndFlashloanSignals\` (\`thinLiquidityTrap\`, \`poolImbalanceRisk\`, \`sandwichSlippageRisk\`, \`delegateCallRisk\`, \`callbackReentrancyRisk\`, \`flashloanManipulationRisk\`).
- **6-layer evidence stack (own checks + named third-party sources)**: Combines \`L1_BYTECODE_VM\` (PUSH-aware opcode/selector VM), \`L2_PROXY_IMPL\` (EIP-1967 implementation scan), \`L3_EVM_SIMULATION\` (live transfer/swap tax simulation), \`L4_MEV_LIQUIDITY\` (multi-DEX reserves & flashloan traps), \`L5_DEPLOYER_GRAPH\` (deployer history & top-10 holder concentration + bounded linked-cluster check), and \`L6_THREAT_CONSENSUS\` (OFAC/AML/phishing flags (GoPlus)).
- **Transparent CFO / ROI Receipt (\`ownerJustification\`)**: Every paid response includes \`ownerJustification\` (\`costUsd\`, \`protectedAgainst\`, \`humanReadableReason\`, \`attestationRef\`) so autonomous agents can transparently justify micro-spends to human owners.
- **Mathematical Scoring Formula**: \`S = min(100, sum(w_i * signal_i))\` with deterministic thresholds (\`0-19 SAFE\`, \`20-44 CAUTION\`, \`45-69 HIGH_RISK\`, \`70-100 CRITICAL\`) and verifiable SHA-256 attestation.

## Discovery Endpoints (Free — Markdown Negotiation Supported via \`Accept: text/markdown\` or \`.md\`)
- Agent Card (ERC-8004 / A2A): \`GET ${config.publicBaseUrl}/.well-known/agent-card.json\`
- ERC-8004 Registration File: \`GET ${config.publicBaseUrl}/.well-known/agent-registration.json\` (registrations empty until on-chain mint)
- Consent-based inbound lite check (explicit request only, never posts/sends outbound): \`POST ${config.publicBaseUrl}/api/v1/inbound/check\` with {address, chain?} or a mention payload {cast:{text}}
- Standard x402 Discovery & Ed25519 JWKS: \`GET ${config.publicBaseUrl}/.well-known/x402\` & \`GET ${config.publicBaseUrl}/.well-known/jwks.json\`
- Remote MCP Server & Card: \`${config.publicBaseUrl}/mcp\` & \`GET ${config.publicBaseUrl}/.well-known/mcp/server-card.json\`
- Coding-Agent Skill & 1-Line Install: \`GET ${config.publicBaseUrl}/skill.md\` & \`GET ${config.publicBaseUrl}/install\`
- Scientific GEO Research Blog & JSON Feed: \`GET ${config.publicBaseUrl}/research\` (\`/research.md\`) & \`GET ${config.publicBaseUrl}/feed.json\`
${RESEARCH_ARTICLES.map((a) => `  - ${a.shortTitle}: \`${config.publicBaseUrl}/research/${a.slug}.md\``).join("\n")}
- Live Benchmarks & Scoring Formula: \`GET ${config.publicBaseUrl}/benchmarks\` (\`/benchmarks.md\`) & \`GET ${config.publicBaseUrl}/api/v1/benchmarks.json\`
- Trust & Interactive SHA-256 Verifier: \`GET ${config.publicBaseUrl}/trust\` (\`/trust.md\`)
- Engineering Guides (GEO): \`GET ${config.publicBaseUrl}/guides\` (\`/guides.md\`)
- x402 Bazaar Manifest: \`GET ${config.publicBaseUrl}/api/v1/bazaar.json\`
- Health & Status: \`GET ${config.publicBaseUrl}/api/v1/health\`
- Free Address Preview: \`GET ${config.publicBaseUrl}/api/v1/preview?address=${config.networkMeta.usdcAddress}\`
- Retry Safety: Pass \`Idempotency-Key: <key>\` on any paid POST to replay the exact SHA-256 response without double-charging.
- Spec Library: \`GET ${config.publicBaseUrl}/spec\` — machine specs, payment rails, receipt format and scoring rubric in one page.
- MCP/x402 Payment-Flow Audit: \`GET ${config.publicBaseUrl}/audit-mcp\` — fixed-price $499-$1,499 audit with signed report and retest; self-serve evaluation \`POST ${config.publicBaseUrl}/api/v1/mcp-security-eval\` ($0.25).
- Brand Watch: \`GET ${config.publicBaseUrl}/brand-watch\` — impersonation/phishing monitoring $149-$299/mo, signed takedown evidence pack $79.
- Telegram Group Bot: \`GET ${config.publicBaseUrl}/telegram\` (@BaseGuardRadarBot, free group scans, 30-50% admin revenue share). X: \`GET ${config.publicBaseUrl}/x\` (@baseguardx).
- Verify a Signed Report/Receipt: \`GET ${config.publicBaseUrl}/verify\` (paste JSON) or \`POST ${config.publicBaseUrl}/api/v1/verify\`; public keys at \`GET ${config.publicBaseUrl}/.well-known/jwks.json\`.

## Token Risk Report (Human Checkout, USDC on Base)
- Free Preview: \`POST ${config.publicBaseUrl}/api/v1/report/preview\` with \`{"address":"0x...","chain":"base"}\` — headline verdict only.
- Snapshot — **$29 USDC**: full token-risk audit (evidence-linked findings, lookalike check, detective narrative) as JSON. Page: \`GET ${config.publicBaseUrl}/report\`.
- Signed Report — **$79 USDC**: deep honeypot audit + Ed25519-signed receipt (\`x402-receipt-v1\`, RFC 8785 JCS) verifiable at \`${config.publicBaseUrl}/verify\` against \`/.well-known/jwks.json\`.
- Purchase: \`POST ${config.publicBaseUrl}/api/v1/report/purchase\` with \`{"tier":"snapshot"|"signed","address":"0x...","chain":"base","txHash":"0x...","signature":"0x..."}\` where the payer wallet signs \`BaseGuard Report <tier> <address-lowercase>: <txHash-lowercase>\` (EIP-191). The report is generated and stored bound to the payment tx before the payment is settled as redeemed; if generation fails the tx is not burned and the same request can be retried, and a retry after success returns the same stored report.

## BaseGuard Verified — Wash-Filtered Seller Revenue (Free Scorecard + Signed Due Diligence)
- USE WHEN verifying an x402 seller revenue claim before listing, partnering, or buying an agent product. Gross receipts are inflated by catalog samplers, monitors, quest traffic and self-pay; Verified separates them.
- Free Scorecard: \`GET ${config.publicBaseUrl}/api/v1/seller-scorecard?address=0x...&days=7\` (days 7 or 30) — gross vs filtered upper bound, excluded self-pay/burst/sampler-like volume, repeat payer rate, top-payer concentration, methodology and NOT_MEASURED limitations. Page: \`GET ${config.publicBaseUrl}/verified\`, shareable seller page \`GET ${config.publicBaseUrl}/seller/0x...\`.
- Verified Snapshot — **$79 USDC**: 30-day wash-filtered analysis with payer-classification evidence and Ed25519-signed JSON verifiable at \`${config.publicBaseUrl}/verify\`.
- Due Diligence — **$249 USDC**: Snapshot plus cross-seller sweep checks, funding-source review and signed attestation for buyers/partners/marketplaces.
- Honesty: filtered volume is an UPPER BOUND, not proven organic revenue; payer intent from receipts alone is NOT_MEASURED.

## Verification Layer (Delegation, Alerts, Passport, Proof, Calibration)
- Delegation Policy Check: \`GET ${config.publicBaseUrl}/delegation\`, \`POST ${config.publicBaseUrl}/api/v1/delegation/check\` with \`{"policy":{"owner":"0x...","agent":"0x...","allowedContracts":["0x..."],"maxSpendUsdPerTx":50,"maxSpendUsdPerDay":200},"proposal":{"to":"0x...","valueUsd":25}}\` — ALLOW/DENY + reasons + Ed25519-signed receipt. Pilot free while measuring demand; production $99/mo pilot or $0.01-$0.05/call planned. Pair with paid tx-firewall. No keys held, no on-chain enforcement.
- Lookalike/Canary Alerts: \`GET ${config.publicBaseUrl}/alerts\`, \`POST ${config.publicBaseUrl}/api/v1/alerts/register\` — free pilot watch registration; paid monitoring $19-$49/mo per token planned; coverage NOT_MEASURED.
- Reputation Passport: \`GET ${config.publicBaseUrl}/passport\`, \`GET ${config.publicBaseUrl}/api/v1/passport?address=0x...\` — evidence history, not a score; due-diligence $79-$149.
- Dispute Proof Package: \`GET ${config.publicBaseUrl}/proof\`, \`POST ${config.publicBaseUrl}/api/v1/proof/build\` — verifies a signed report and returns a reproducible SHA-256 bundle hash; full signed package $149. Evidence only, not arbitration/escrow.
- Calibration Dashboard: \`GET ${config.publicBaseUrl}/calibration\`, \`GET ${config.publicBaseUrl}/api/v1/calibration\` — labeled outcomes vs n=457 target; no accuracy claim before the sample exists.
- Simulation Preview: free report preview includes \`simulationPreview\`; buy->sell simulation itself runs in the deep audit (Signed Report $79), otherwise labeled NOT_MEASURED.

## Honesty: Scores, Probabilities and NOT_MEASURED
- Risk scores are a deterministic, **uncalibrated** rule rubric (\`0-19 SAFE\`, \`20-44 CAUTION\`, \`45-69 HIGH_RISK\`, \`70-100 CRITICAL\`), not a measured probability of loss. Outcome labeling is in progress; no calibration claim is made until the target sample exists.
- Fields named like probabilities or win-rates (e.g. \`revertProbability\`, \`estimatedWinRatePct\`, \`confidenceScore\`) are deterministic heuristics derived from evidence coverage — calibration status: **NOT_MEASURED**. Do not present them to users as measured probabilities.
- Evidence layers that could not run are labeled **NOT_MEASURED** (with \`dataCompleteness\` counts) instead of being assumed clean or independent. A SAFE verdict means no scored risk evidence fired in the layers that ran — it is not a safety certification.

## Paid Endpoints (${CATALOG_PAID_ENDPOINT_COUNT} Paid APIs & ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP Tools — ${CATALOG_PRICE_RANGE} via ${CATALOG_PROTOCOL} Base USDC, Native ETH / WETH, or Prepaid API Key)
1. **Basename Resolver ($0.001 USDC):** \`POST ${config.publicBaseUrl}${BASENAME_RESOLVE_PATH}\` — On-chain Base Mainnet L2Resolver forward (\`.base.eth\` -> \`0x\`) & reverse (\`0x\` -> \`.base.eth\`) lookup (300s hot cache).
2. **Base RPC Read Bridge ($0.001 USDC):** \`POST ${config.publicBaseUrl}${BASE_RPC_READ_PATH}\` — Zero-API-key read-only Base Mainnet JSON-RPC (\`eth_blockNumber\`, \`eth_getBalance\`, \`eth_getCode\`, \`eth_call\`, \`eth_gasPrice\`, \`eth_feeHistory\`, bounded \`eth_getLogs\`).
3. **Flashloan Arb Simulator ($0.001 USDC):** \`POST ${config.publicBaseUrl}${ARB_SIMULATE_PATH}\` — Builds \`executeArb\` calldata for verified \`BaseGuardPublicArbExecutor\` (\`0x0896...937\`) & runs live Base \`eth_call\` zero-revert simulation.
4. **Web-to-Markdown Extractor ($0.002 USDC):** \`POST ${config.publicBaseUrl}${WEB_EXTRACT_MD_PATH}\` — SSRF-safe HTML-to-Markdown converter with headings, hyperlinks, token savings & prompt-injection defense.
5. **DeFi Yield Radar ($0.004 USDC):** \`POST ${config.publicBaseUrl}${DEFI_YIELD_RADAR_PATH}\` — Risk-adjusted Base & multi-chain DeFi yield pool rankings by TVL & organic base APY.
6. **Base Gas Oracle ($0.002 USDC):** \`POST ${config.publicBaseUrl}${BASE_GAS_ORACLE_PATH}\` — Live EIP-1559 baseFee, recommended priority fee, congestion & USD swap cost estimate.
7. **Live Token Price ($0.002 USDC):** \`POST ${config.publicBaseUrl}${LIVE_TOKEN_PRICE_PATH}\` — Real-time Base token USD price, 24h change, 24h volume & deepest DEX liquidity.
8. **DEX Liquidity Quote ($0.002 USDC):** \`POST ${config.publicBaseUrl}${DEX_LIQUIDITY_QUOTE_PATH}\` — Pool depth, constant-product slippage (bps), price impact %, execution risk & \`maxRecommendedTradeUsd\` (15s hot cache).
9. **Quick-Vet Pre-Trade Gate ($0.003 USDC):** \`POST ${config.publicBaseUrl}${QUICK_VET_PATH}\` — Ultra-fast \`ALLOW\`/\`CAUTION\`/\`BLOCK\` verdict with proxy, mint & blacklist flags.
10. **Prediction Market Odds ($0.003 USDC):** \`POST ${config.publicBaseUrl}${PREDICTION_ODDS_PATH}\` — Live implied probabilities, yes/no odds & 24h volume search.
11. **Whale Flow Signal ($0.003 USDC):** \`POST ${config.publicBaseUrl}${WHALE_FLOW_SIGNAL_PATH}\` — 5m/1h/24h buy/sell pressure, volume-to-liquidity velocity & accumulation/distribution signal (20s hot cache).
12. **Cross-DEX Arb Spread Scanner (${config.arbSpreadScannerPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${ARB_SPREAD_SCANNER_PATH}\` — Multi-pool Base DEX spread scanner & permissionless Morpho Blue 0%-fee flashloan cost simulation data (12s hot cache).
13. **URL Phishing & Drainer Check ($0.005 USDC):** \`POST ${config.publicBaseUrl}${URL_PHISHING_PATH}\` — SSRF-hardened dApp HTTPS/HSTS/CSP, homograph brand spoofing & wallet-drainer script verifier.
14. **x402 Endpoint Trust Check ($0.005 USDC):** \`POST ${config.publicBaseUrl}${X402_TRUST_PATH}\` — SSRF-safe third-party x402 liveness, HTTP 402 schema validity & \`payTo\` sanctions verifier.
15. **Clean Web Text Extractor ($0.005 USDC):** \`POST ${config.publicBaseUrl}${CLEAN_EXTRACT_PATH}\` — SSRF-safe HTML-to-clean-text extractor with indirect prompt-injection screening & token savings telemetry.
16. **Standard Pre-Execution & Gas-Shield Audit (${config.priceUsd} USDC):** \`POST ${config.publicBaseUrl}${PAID_ENDPOINT_PATH}\` — \`L1_BYTECODE_VM\` + \`L2_PROXY_IMPL\`, \`gasShield\`, \`mevAndFlashloanSignals\`, \`ownerJustification\`, SHA-256 attestation.
17. **Wallet OFAC & AML Compliance (${config.compliancePriceUsd} USDC):** \`POST ${config.publicBaseUrl}${COMPLIANCE_ENDPOINT_PATH}\` — \`L6_THREAT_CONSENSUS\` OFAC sanctions, AML/mixer, cybercrime & malicious deployer screening.
18. **Pre-Sign Tx & Drainer Firewall (${config.txFirewallPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${TX_FIREWALL_PATH}\` — Decodes \`approve\`/\`setApprovalForAll\`/\`permit\`/\`transferFrom\`, detects unlimited \`MAX_UINT256\` approvals, screens spenders via \`L6_THREAT_CONSENSUS\`, and simulates \`eth_call\` reverts.
19. **Wallet Alpha & Whale Profiler (${config.walletAlphaPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${WALLET_ALPHA_PATH}\` — Base smart-money/whale/smart-account classifier (ETH/USDC balance, nonce, contract detection, sanctions flags).
20. **Deep 6-Layer Token Risk Audit (${config.deepPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}\` — Full 6-layer \`consensusLayers\` (\`L1\`–\`L6\`), live transfer/swap simulation, DEX reserves, bounded holder/deployer ownership graph with evidence chain (detectiveNarrative, dataCompleteness), \`gasShield\`, \`mevAndFlashloanSignals\`, \`ownerJustification\`.
21. **Live Base Launch Radar (${config.launchRadarPriceUsd} USDC):** \`POST ${config.publicBaseUrl}${LAUNCH_RADAR_PATH}\` — Liquidity-filtered active Base new token radar with flashloan trap screening.
22. **Parallel Batch Audit (${config.batchPriceUsd} USDC — up to 10 tokens):** \`POST ${config.publicBaseUrl}${BATCH_ENDPOINT_PATH}\` — Concurrent batch scanning (20% unit discount, <30ms cached).
23. **Full ${CATALOG_PAID_ENDPOINT_COUNT}-Endpoint & ${CATALOG_REMOTE_MCP_TOOL_COUNT}-Tool Suite:** Includes CEX Arbitrage / Perp Funding / Technical Signals / Macro Pulse ($0.002–$0.003), Pre-Trade Bundle ($0.006), Polymarket Arb Detector ($0.01), Perp Liquidation Radar ($0.008), MEV Slippage Simulator ($0.008), Smart-Money Activity Profiler ($0.015), Crypto Catalyst Signal ($0.008), Institutional Signed Compliance Certificate & Signed Price Attestation ($0.05 Ed25519 JCS), Self-Serve MCP & x402 Security Evaluator ($0.25 Ed25519), plus AI/NLP/Solana/Utility endpoints. See \`GET ${config.publicBaseUrl}/.well-known/x402\` and \`POST ${config.publicBaseUrl}/mcp\` for all ${CATALOG_PAID_ENDPOINT_COUNT} paid endpoints and ${CATALOG_REMOTE_MCP_TOOL_COUNT} MCP tools.

## Payment Rails (10 networks)
- **Primary — ${CATALOG_PROTOCOL} USDC across 10 networks:** Base, Solana, Polygon, Arbitrum, Avalanche, BSC, Ethereum, Optimism, Monad and World Chain, via Coinbase CDP, PayAI, Dexter and Daydreams facilitators. The HTTP 402 response lists every accepted network with task-language service name, tags and price; bad input returns 400 with no charge.
- **Secondary — Native ETH / WETH on Base:** transfer the USD-equivalent ETH or WETH to \`${config.payTo}\` on Base and pass the confirmed tx hash in the \`X-PAYMENT-ETH-TX\` header (replay-protected, single-use).
- **Prepaid credits:** deposit $1+ across 27 multi-chain rails (incl. TRON TRC-20 USDT) for an instant X-API-Key at \`${config.publicBaseUrl}/credits\`.

### Request Body
\`\`\`json
{
  "address": "${config.networkMeta.usdcAddress}",
  "chain": "${config.network}",
  "includeBytecodeMetrics": true
}
\`\`\`

### Autonomous Agent Call Example (\`x402-fetch\` — USDC Rail)
\`\`\`ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

const res = await fetchWithPay("${config.publicBaseUrl}${PAID_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "${config.networkMeta.usdcAddress}" }),
});
const audit = await res.json();
console.log(audit.risk.verdict, audit.gasShield.blockFailedExecution, audit.ownerJustification.humanReadableReason);
\`\`\`

### Native ETH / WETH Rail Example (\`X-PAYMENT-ETH-TX\`)
\`\`\`bash
curl -X POST ${config.publicBaseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -H "X-PAYMENT-ETH-TX: 0xYOUR_CONFIRMED_BASE_ETH_OR_WETH_TX_HASH" \\
  -d '{"address":"${config.networkMeta.usdcAddress}"}'
\`\`\`

### Unpaid Probe (Returns HTTP 402 with USDC & ETH/WETH Payment Terms)
\`\`\`bash
curl -i -X POST ${config.publicBaseUrl}${PAID_ENDPOINT_PATH} \\
  -H "Content-Type: application/json" \\
  -d '{"address":"${config.networkMeta.usdcAddress}"}'
\`\`\`

## Ecosystem (Non-Sponsored Cross-Mentions — Not Endorsement)
Free reciprocal cross-mentions with other agent-ecosystem services, agreed by email. Not paid placement, not a sale, partnership, affiliation or endorsement, and ZERO effect on BaseGuard risk scores, rankings or verification outcomes. Sponsored placements, if any, are labeled separately below.
- **CLOB Radar** — Polymarket live terminal with LP reward pools, UMA watch, Kalshi arbitrage monitoring and x402 agent APIs: https://clobradar.com/
`;
}

type JsonRecord = Record<string, unknown>;

function isJsonRecord(v: unknown): v is JsonRecord {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function inferJsonType(v: unknown): string {
  if (Array.isArray(v)) return "array";
  if (v === null) return "string";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "object") return "object";
  return "string";
}

/** Converts a bazaar bodyFields/queryParams map into a JSON Schema object. */
function schemaFromFieldMap(fields: JsonRecord): JsonRecord {
  const properties: JsonRecord = {};
  const required: string[] = [];
  for (const [name, raw] of Object.entries(fields)) {
    if (!isJsonRecord(raw)) continue;
    const prop: JsonRecord = {};
    if (typeof raw.type === "string") prop.type = raw.type;
    if (typeof raw.description === "string") prop.description = raw.description;
    if (Array.isArray(raw.enum)) prop.enum = raw.enum;
    if ("example" in raw) prop.example = raw.example;
    properties[name] = prop;
    if (raw.required === true) required.push(name);
  }
  return {
    type: "object",
    ...(required.length > 0 ? { required } : {}),
    properties,
  };
}

/** Builds a permissive JSON Schema object from an example payload. */
function schemaFromExample(example: JsonRecord): JsonRecord {
  const properties: JsonRecord = {};
  for (const [name, value] of Object.entries(example)) {
    const prop: JsonRecord = { type: inferJsonType(value) };
    if (Array.isArray(value) && value.length > 0) prop.items = { type: inferJsonType(value[0]) };
    properties[name] = prop;
  }
  return { type: "object", properties, additionalProperties: true };
}

const OPTIONAL_QUERY_PARAM_EXAMPLES: Record<string, unknown> = {
  address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  chain: "base",
  url: "https://baseguard.xyz/api/v1/token-risk-audit",
};

const OPENAPI_METHODS = new Set(["get", "post", "put", "patch", "delete"]);

/**
 * Nevermined catalog agents use OpenAPI request examples to make their first call.
 * Ensures every /api/v1 operation carries a valid request example:
 * - POST/PUT/PATCH: `requestBody.content["application/json"].example` (a requestBody
 *   with a schema derived from the bazaar input schema is added when missing).
 * - GET with query/path parameters: `example` on each parameter.
 * - GET without input: an explicit empty `x-example-request: {}` extension.
 */
export function attachOpenApiRequestExamples(spec: JsonRecord, config: AppConfig): void {
  const paths = spec.paths;
  if (!isJsonRecord(paths)) return;
  const manifest = buildWellKnownX402(config) as unknown as {
    endpoints: Array<WellKnownEndpointLike & { inputSchema?: JsonRecord }>;
  };
  const byPath = new Map<string, WellKnownEndpointLike & { inputSchema?: JsonRecord }>();
  for (const ep of manifest.endpoints) {
    try {
      byPath.set(new URL(ep.resource).pathname, ep);
    } catch {
      // ignore malformed resource URLs
    }
  }

  const manualExamples: Record<string, Record<string, unknown>> = {
    "/api/v1/preview": { address: config.networkMeta.usdcAddress },
    "/api/v1/public/crypto/price/BTC": { symbol: "BTC" },
    "/api/v1/public/gas/base": { chain: "base" },
  };
  for (const [path, pathItem] of Object.entries(paths)) {
    if (!path.startsWith("/api/v1") || !isJsonRecord(pathItem)) continue;
    const ep = byPath.get(path);
    for (const [method, opRaw] of Object.entries(pathItem)) {
      if (!OPENAPI_METHODS.has(method) || !isJsonRecord(opRaw)) continue;
      const op = opRaw;
      const example: JsonRecord =
        ep?.exampleRequest && isJsonRecord(ep.exampleRequest)
          ? { ...ep.exampleRequest }
          : { ...(manualExamples[path] ?? {}) };
      const inputSchema = ep?.inputSchema && isJsonRecord(ep.inputSchema) ? ep.inputSchema : undefined;

      if (method === "get" || method === "delete") {
        const params: unknown[] = Array.isArray(op.parameters) ? [...(op.parameters as unknown[])] : [];
        const queryParams = inputSchema && isJsonRecord(inputSchema.queryParams) ? inputSchema.queryParams : undefined;
        if (queryParams) {
          for (const [name, raw] of Object.entries(queryParams)) {
            if (!isJsonRecord(raw) || params.some((p) => isJsonRecord(p) && p.name === name)) continue;
            params.push({
              name,
              in: "query",
              required: raw.required === true,
              ...(typeof raw.description === "string" ? { description: raw.description } : {}),
              schema: {
                type: typeof raw.type === "string" ? raw.type : "string",
                ...(Array.isArray(raw.enum) ? { enum: raw.enum } : {}),
              },
            });
          }
        }
        for (const p of params) {
          if (!isJsonRecord(p) || "example" in p || "examples" in p) continue;
          const name = String(p.name ?? "");
          if (name in example) {
            p.example = example[name];
          } else if (isJsonRecord(p.schema) && "example" in p.schema) {
            p.example = p.schema.example;
          } else if (isJsonRecord(p.schema) && Array.isArray(p.schema.enum) && p.schema.enum.length > 0) {
            p.example = p.schema.enum[0];
          } else if (isJsonRecord(p.schema)) {
            // Optional alternative parameters still get a representative example.
            const fallback = OPTIONAL_QUERY_PARAM_EXAMPLES[name];
            if (fallback !== undefined) p.example = fallback;
          }
        }
        if (params.length > 0) {
          op.parameters = params;
          op["x-example-request"] = Object.fromEntries(
            params
              .filter((p): p is JsonRecord => isJsonRecord(p) && "example" in p)
              .map((p) => [String(p.name), p.example])
          );
        } else {
          // Path segments such as /public/crypto/price/BTC are concrete in this spec;
          // document the example input via an extension instead of a path parameter.
          op["x-example-request"] = { ...(manualExamples[path] ?? {}) };
        }
        continue;
      }

      // Body methods
      let requestBody = isJsonRecord(op.requestBody) ? op.requestBody : undefined;
      if (!requestBody) {
        const bodyFields = inputSchema && isJsonRecord(inputSchema.bodyFields) ? inputSchema.bodyFields : undefined;
        const schema =
          bodyFields && Object.keys(bodyFields).length > 0 ? schemaFromFieldMap(bodyFields) : schemaFromExample(example);
        requestBody = {
          required: Array.isArray(schema.required) && (schema.required as unknown[]).length > 0,
          content: { "application/json": { schema } },
        };
        op.requestBody = requestBody;
      }
      const content = isJsonRecord(requestBody.content) ? requestBody.content : {};
      requestBody.content = content;
      const mediaTypeKey =
        Object.keys(content).find((k) => k.includes("json")) ?? Object.keys(content)[0] ?? "application/json";
      const media = isJsonRecord(content[mediaTypeKey]) ? (content[mediaTypeKey] as JsonRecord) : {};
      content[mediaTypeKey] = media;
      if (!("example" in media) && !("examples" in media)) {
        media.example = example;
      }
    }
  }
}

export function buildOpenApiSpec(config: AppConfig) {
  const spec = {
    openapi: "3.1.0",
    info: {
      title: config.agentName,
      version: CATALOG_VERSION,
      description:
        `${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call ${CATALOG_PROTOCOL} APIs + ${CATALOG_REMOTE_MCP_TOOL_COUNT} Remote MCP tools (${CATALOG_PRICE_RANGE} on Base Mainnet; audits & data cover Base, EVM & Solana): Market Data, Perp Funding & Liquidation Alerts, Prediction-Market Data, Slippage Risk & Wallet Activity Profiling, Institutional Signed Compliance & Price Attestations ($0.05 Ed25519 JCS), Self-Serve MCP & x402 Security Evaluator ($0.25 Ed25519), Token Risk & Honeypot Audits, AI Image ($0.015), AI NLP Suite ($0.003), Solana & Base RPC ($0.001), LLM Router, DeFi Yield Radar & Sub-2ms Utilities.`,
      "x-logo": `${config.publicBaseUrl}/logo.png?v=3`,
      "x-service-name": config.agentName,
      "x-guidance":
        "Utility ($0.001): GET /api/v1/ping|/uuid|/random|/time|/ip; POST /api/v1/echo|/hash|/keccak|/base64|/slug|/wordcount. AI ($0.003): POST /api/v1/llm-chat|/ai-summarize|/ai-rewrite|/ai-sentiment|/ai-keywords|/ai-classify|/ai-outline. Security & Market Data ($0.001-$0.02): POST /api/v1/quick-vet|/token-risk-audit|/deep-honeypot-audit|/live-token-price|/base-gas-oracle|/solana-token-audit.",
      "x-tags": ["x402", "utility", "crypto", "trading", "ai", "random", "security", "defi", "usdc", "base", "solana"],
      contact: {
        name: "BaseGuard Security",
        email: "support@baseguard.xyz",
        url: `${config.publicBaseUrl}/llms.txt`,
      },
    },
    servers: [{ url: config.publicBaseUrl, description: `Production (${config.network})` }],
    "x-x402": {
      version: 1,
      scheme: "exact",
      network: config.network,
      chainId: config.networkMeta.chainId,
      asset: config.networkMeta.usdcAddress,
      assetSymbol: "USDC",
      payTo: config.payTo,
      secondaryPaymentRail: {
        header: "X-PAYMENT-ETH-TX",
        assets: ["ETH", "WETH"],
        wethAsset: "0x4200000000000000000000000000000000000006",
        replayProtected: true,
      },
      bazaarManifest: `${config.publicBaseUrl}/api/v1/bazaar.json`,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
    },
    paths: {
      "/api/v1/health": {
        get: {
          operationId: "getHealth",
          summary: "Free oracle health, pricing, cache stats, and reliability status",
          security: [],
          responses: { "200": { description: "Healthy oracle status JSON" } },
        },
      },
      "/api/v1/preview": {
        get: {
          operationId: "previewTokenAudit",
          summary: "Free EVM address validation and locked security preview",
          security: [],
          parameters: [
            {
              name: "address",
              in: "query",
              required: true,
              schema: { type: "string", pattern: "^0x[a-fA-F0-9]{40}$" },
            },
          ],
          responses: {
            "200": { description: "Preview metadata & upgrade instructions" },
            "400": { description: "Invalid EVM address" },
          },
        },
      },
      "/feed/recent": {
        get: {
          operationId: "getRecentRiskFeed",
          summary: "Free live summary feed of recently audited Base tokens",
          security: [],
          responses: { "200": { description: "Recent token risk summaries" } },
        },
      },
      "/api/v1/samples": {
        get: {
          operationId: "getFreeSamples",
          summary: "Free unredacted real sample responses with verifiable SHA-256 attestations (try before paying)",
          security: [],
          responses: {
            "200": {
              description: "Unredacted real response samples",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      [PAID_ENDPOINT_PATH]: {
        post: {
          operationId: "auditTokenRisk",
          summary: `Standard on-chain bytecode + EIP-1967 proxy implementation audit (${config.priceUsd} USDC via x402)`,
          description: PAID_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.priceUsd,
            maxAmountRequired: String(config.priceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic token risk audit with SHA-256 attestation",
              content: { "application/json": { schema: PAID_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 payment requirements" },
            "400": { description: "Invalid request body (payment not settled)" },
          },
        },
      },
      [DEEP_ENDPOINT_PATH]: {
        post: {
          operationId: "deepHoneypotAudit",
          summary: `Deep honeypot transfer simulation, Uniswap/Aerodrome liquidity & owner concentration audit (${config.deepPriceUsd} USDC via x402)`,
          description: DEEP_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.deepPriceUsd,
            maxAmountRequired: String(config.deepPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deep honeypot & liquidity audit with SHA-256 attestation",
              content: { "application/json": { schema: DEEP_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 payment requirements" },
          },
        },
      },
      [BATCH_ENDPOINT_PATH]: {
        post: {
          operationId: "batchRiskAudit",
          summary: `Parallel batch risk audit for up to 10 Base tokens (${config.batchPriceUsd} USDC via x402)`,
          description: BATCH_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.batchPriceUsd,
            maxAmountRequired: String(config.batchPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["addresses"],
                  properties: {
                    addresses: {
                      type: "array",
                      minItems: 1,
                      maxItems: 10,
                      items: { type: "string" },
                    },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                    includeBytecodeMetrics: { type: "boolean", default: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Batch risk audit summary & individual results",
              content: { "application/json": { schema: BATCH_ENDPOINT_OUTPUT_SCHEMA } },
            },
            "402": { description: "HTTP 402 Payment Required with x402 USDC & X-PAYMENT-ETH-TX payment terms" },
          },
        },
      },
      [COMPLIANCE_ENDPOINT_PATH]: {
        post: {
          operationId: "walletComplianceCheck",
          summary: `OFAC sanctions, AML/mixer & phishing counterparty compliance check (${config.compliancePriceUsd} USDC via x402 or ETH/WETH via X-PAYMENT-ETH-TX)`,
          description: COMPLIANCE_ENDPOINT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.compliancePriceUsd,
            maxAmountRequired: String(config.compliancePriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic wallet compliance verdict with ownerJustification & SHA-256 attestation",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "target", "compliance", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["wallet-compliance"] },
                      target: { type: "object", properties: { address: { type: "string" }, chain: { type: "string" }, chainId: { type: "number" } } },
                      compliance: { type: "object", properties: { isSanctioned: { type: "boolean" }, verdict: { type: "string" }, riskScore: { type: "number" }, recommendedAction: { type: "string" }, riskFlags: { type: "array", items: { type: "string" } } } },
                      attestation: { type: "object", properties: { algorithm: { type: "string" }, payloadHash: { type: "string" }, auditedAt: { type: "string" } } },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required with x402 USDC & X-PAYMENT-ETH-TX payment terms" },
            "400": { description: "Invalid request body (payment not settled)" },
          },
        },
      },
      [TX_FIREWALL_PATH]: {
        post: {
          operationId: "txFirewall",
          summary: "Pre-sign calldata & approval drainer firewall with eth_call revert simulation ($0.02 USDC)",
          description: TX_FIREWALL_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.txFirewallPriceUsd,
            maxAmountRequired: String(config.txFirewallPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["to", "data"],
                  properties: {
                    from: { type: "string" },
                    to: { type: "string" },
                    data: { type: "string" },
                    valueWei: { type: "string" },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Pre-sign drainer & revert simulation verdict with SHA-256 attestation",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "target", "risk", "decodedCall", "simulation", "gasShield", "reasons", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["tx-firewall"] },
                      target: { type: "object", properties: { to: { type: "string" }, from: { type: ["string", "null"] }, chain: { type: "string" }, chainId: { type: "number" } } },
                      risk: { type: "object", properties: { score: { type: "number" }, verdict: { type: "string" }, recommendedAction: { type: "string" } } },
                      decodedCall: { type: "object", properties: { selector: { type: ["string", "null"] }, signature: { type: "string" }, extractedSpender: { type: ["string", "null"] }, isUnlimitedApproval: { type: "boolean" }, isSetApprovalForAllTrue: { type: "boolean" } } },
                      simulation: { type: "object", properties: { status: { type: "string" }, revertReason: { type: ["string", "null"] } } },
                      gasShield: { type: "object" },
                      reasons: { type: "array", items: { type: "string" } },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid request body (payment not settled)" },
          },
        },
      },
      [LAUNCH_RADAR_PATH]: {
        post: {
          operationId: "launchRadar",
          summary: "Live Base new token safety radar with liquidity & flashloan trap screening ($0.05 USDC)",
          description: LAUNCH_RADAR_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.launchRadarPriceUsd,
            maxAmountRequired: String(config.launchRadarPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    limit: { type: "number", minimum: 1, maximum: 10, default: 5 },
                    minLiquidityUsd: { type: "number", minimum: 0, default: 5000 },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Screened Base launch candidates with SHA-256 attestation",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "chain", "chainId", "count", "tokens", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["launch-radar"] },
                      chain: { type: "string" },
                      chainId: { type: "number" },
                      minLiquidityUsd: { type: "number" },
                      count: { type: "number" },
                      tokens: {
                        type: "array",
                        items: {
                          type: "object",
                          properties: {
                            address: { type: "string" },
                            symbol: { type: "string" },
                            name: { type: "string" },
                            dex: { type: "string" },
                            priceUsd: { type: ["number", "null"] },
                            liquidityUsd: { type: "number" },
                            volume24hUsd: { type: "number" },
                            flashloanTrapRisk: { type: "boolean" },
                            safetyVerdict: { type: "string" },
                          },
                        },
                      },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [X402_TRUST_PATH]: {
        post: {
          operationId: "x402TrustCheck",
          summary: "Third-party x402 endpoint liveness, 402 schema & payTo compliance verifier ($0.005 USDC)",
          description: X402_TRUST_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.005",
            maxAmountRequired: "5000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["url"],
                  properties: {
                    url: { type: "string", format: "uri" },
                    method: { type: "string", enum: ["GET", "POST"], default: "POST" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "x402 endpoint trust score and payTo compliance verdict",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "targetUrl", "reachable", "isValidX402", "trust", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["x402-trust-check"] },
                      targetUrl: { type: "string" },
                      reachable: { type: "boolean" },
                      httpStatus: { type: ["number", "null"] },
                      probeLatencyMs: { type: "number" },
                      isValidX402: { type: "boolean" },
                      extractedTerms: { type: "object" },
                      payToCompliance: { type: "object" },
                      trust: { type: "object", properties: { trustScore: { type: "number" }, verdict: { type: "string" }, recommendedAction: { type: "string" } } },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid or unsafe URL (payment not settled)" },
          },
        },
      },
      [CLEAN_EXTRACT_PATH]: {
        post: {
          operationId: "cleanExtract",
          summary: "Token-saving SSRF-safe HTML-to-clean-text web extractor ($0.005 USDC)",
          description: CLEAN_EXTRACT_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.005",
            maxAmountRequired: "5000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["url"],
                  properties: {
                    url: { type: "string", format: "uri" },
                    maxChars: { type: "number", minimum: 500, maximum: 25000, default: 8000 },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Clean LLM-ready text with token savings & prompt-injection telemetry",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "url", "httpStatus", "tokenSavings", "promptInjectionSignals", "content", "safeDelimitedContent", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["clean-extract"] },
                      url: { type: "string" },
                      httpStatus: { type: "number" },
                      metadata: { type: "object", properties: { title: { type: ["string", "null"] }, description: { type: ["string", "null"] } } },
                      tokenSavings: { type: "object", properties: { rawEstimatedTokens: { type: "number" }, cleanEstimatedTokens: { type: "number" }, tokensSaved: { type: "number" }, compressionRatio: { type: "number" } } },
                      promptInjectionSignals: { type: "object" },
                      content: { type: "string" },
                      safeDelimitedContent: { type: "string" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid or unsafe URL (payment not settled)" },
          },
        },
      },
      [WALLET_ALPHA_PATH]: {
        post: {
          operationId: "walletAlphaProfile",
          summary: "Base smart-money, whale, and smart-account wallet profiler ($0.03 USDC)",
          description: WALLET_ALPHA_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.walletAlphaPriceUsd,
            maxAmountRequired: String(config.walletAlphaPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string" },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Wallet alpha tier, balances, nonce, and sanctions screening",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "target", "profile", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["wallet-alpha-profile"] },
                      target: { type: "object", properties: { address: { type: "string" }, chain: { type: "string" }, chainId: { type: "number" }, accountType: { type: "string" } } },
                      profile: { type: "object", properties: { walletTier: { type: "string" }, ethBalance: { type: "string" }, usdcBalance: { type: "string" }, outboundTxNonce: { type: "number" }, isSanctioned: { type: "boolean" }, riskFlags: { type: "array", items: { type: "string" } } } },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid address (payment not settled)" },
          },
        },
      },
      [QUICK_VET_PATH]: {
        post: {
          operationId: "quickVet",
          summary: "Ultra-fast micro-priced Base token pre-trade gate ($0.003 USDC)",
          description: QUICK_VET_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.003",
            maxAmountRequired: "3000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Fast ALLOW/CAUTION/BLOCK verdict with SHA-256 attestation",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "target", "risk", "signals", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["quick-vet"] },
                      target: { type: "object" },
                      risk: { type: "object", properties: { score: { type: "number" }, verdict: { type: "string" }, recommendedAction: { type: "string" } } },
                      signals: { type: "object" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid address (payment not settled)" },
          },
        },
      },
      [BASE_GAS_ORACLE_PATH]: {
        post: {
          operationId: "baseGasOracle",
          summary: "Live Base Mainnet EIP-1559 gas fee & USD swap cost oracle ($0.002 USDC)",
          description: BASE_GAS_ORACLE_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.002",
            maxAmountRequired: "2000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Live Base EIP-1559 gas quote & USD tx cost estimates",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "network", "gas", "estimatedTxCostUsd", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["base-gas-oracle"] },
                      network: { type: "object" },
                      gas: { type: "object" },
                      estimatedTxCostUsd: { type: "object" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [URL_PHISHING_PATH]: {
        post: {
          operationId: "urlPhishingCheck",
          summary: "SSRF-hardened Web3 dApp & URL phishing/drainer verifier ($0.005 USDC)",
          description: URL_PHISHING_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.005",
            maxAmountRequired: "5000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["url"],
                  properties: {
                    url: { type: "string", format: "uri" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic Web3 URL phishing & drainer verdict",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "targetUrl", "host", "reachable", "securityHeaders", "risk", "findings", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["url-phishing-check"] },
                      targetUrl: { type: "string" },
                      host: { type: "string" },
                      reachable: { type: "boolean" },
                      securityHeaders: { type: "object" },
                      risk: { type: "object" },
                      findings: { type: "array", items: { type: "string" } },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid or unsafe URL (payment not settled)" },
          },
        },
      },
      [LIVE_TOKEN_PRICE_PATH]: {
        post: {
          operationId: "liveTokenPrice",
          summary: "Real-time Base token USD price, 24h change, volume & deepest DEX liquidity ($0.002 USDC)",
          description: LIVE_TOKEN_PRICE_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.002",
            maxAmountRequired: "2000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["address"],
                  properties: {
                    address: { type: "string", example: config.networkMeta.usdcAddress },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Live Base token USD price and DEX liquidity quote",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "target", "market", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["live-token-price"] },
                      target: { type: "object" },
                      market: { type: "object" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid address (payment not settled)" },
          },
        },
      },
      [PREDICTION_ODDS_PATH]: {
        post: {
          operationId: "predictionMarketOdds",
          summary: "Live prediction market probabilities, yes/no odds & 24h volume ($0.003 USDC)",
          description: PREDICTION_ODDS_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.003",
            maxAmountRequired: "3000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    query: { type: "string", example: "bitcoin" },
                    limit: { type: "number", minimum: 1, maximum: 10, default: 5 },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Live active prediction market probabilities and volumes",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "count", "markets", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["prediction-market-odds"] },
                      query: { type: ["string", "null"] },
                      count: { type: "number" },
                      markets: { type: "array", items: { type: "object" } },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [BASENAME_RESOLVE_PATH]: {
        post: {
          operationId: "basenameResolve",
          summary: "On-chain Base ENS (.base.eth) forward and reverse resolver ($0.001 USDC)",
          description: BASENAME_RESOLVE_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.001",
            maxAmountRequired: "1000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["query"],
                  properties: {
                    query: { type: "string", example: "jesse.base.eth" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Resolved Base ENS forward or reverse record",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "query", "direction", "resolved", "name", "address", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["basename-resolve"] },
                      query: { type: "string" },
                      direction: { type: "string", enum: ["forward", "reverse"] },
                      resolved: { type: "boolean" },
                      name: { type: ["string", "null"] },
                      address: { type: ["string", "null"] },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid basename or address (payment not settled)" },
            "503": { description: "Base Mainnet RPC unavailable (payment not settled)" },
          },
        },
      },
      [DEX_LIQUIDITY_QUOTE_PATH]: {
        post: {
          operationId: "dexLiquidityQuote",
          summary: "Base DEX liquidity depth, slippage (bps), price impact % & execution risk ($0.002 USDC)",
          description: DEX_LIQUIDITY_QUOTE_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.002",
            maxAmountRequired: "2000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["tokenAddress"],
                  properties: {
                    tokenAddress: { type: "string", example: "0x4200000000000000000000000000000000000006" },
                    tradeSizeUsd: { type: "number", minimum: 1, maximum: 10000000, default: 1000 },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "DEX liquidity depth and slippage estimate",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "priceUsd", "totalLiquidityUsd", "topPoolLiquidityUsd", "estimatedSlippageBps", "estimatedPriceImpactPct", "executionRisk", "maxRecommendedTradeUsd", "pairCount", "volume24hUsd", "latencyMs", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["dex-liquidity-quote"] },
                      priceUsd: { type: "number" },
                      totalLiquidityUsd: { type: "number" },
                      topPoolLiquidityUsd: { type: "number" },
                      estimatedSlippageBps: { type: "number" },
                      estimatedPriceImpactPct: { type: "number" },
                      executionRisk: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "EXTREME"] },
                      maxRecommendedTradeUsd: { type: "number" },
                      pairCount: { type: "number" },
                      volume24hUsd: { type: "number" },
                      latencyMs: { type: "number" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid tokenAddress or tradeSizeUsd (payment not settled)" },
            "503": { description: "Pool liquidity data unavailable (payment not settled)" },
          },
        },
      },
      [WHALE_FLOW_SIGNAL_PATH]: {
        post: {
          operationId: "whaleFlowSignal",
          summary: "Real-time Base token buy/sell order-flow pressure & whale accumulation signal ($0.003 USDC)",
          description: WHALE_FLOW_SIGNAL_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: "$0.003",
            maxAmountRequired: "3000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["tokenAddress"],
                  properties: {
                    tokenAddress: { type: "string", example: "0x4200000000000000000000000000000000000006" },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Whale order-flow pressure and accumulation signal",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["schemaVersion", "deterministic", "tier", "signal", "whaleActivityScore", "buyPressureRatio", "volumeToLiquidityRatio", "txCounts", "priceChangePct", "liquidityUsd", "summary", "latencyMs", "attestation", "ownerJustification", "billing"],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["whale-flow-signal"] },
                      signal: { type: "string", enum: ["STRONG_ACCUMULATION", "ACCUMULATION", "NEUTRAL", "DISTRIBUTION", "HEAVY_SELLOFF"] },
                      whaleActivityScore: { type: "number", minimum: 0, maximum: 100 },
                      buyPressureRatio: { type: "number", minimum: 0, maximum: 1 },
                      volumeToLiquidityRatio: { type: "number" },
                      txCounts: { type: "object" },
                      priceChangePct: { type: "object" },
                      liquidityUsd: { type: "number" },
                      summary: { type: "string" },
                      latencyMs: { type: "number" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid tokenAddress (payment not settled)" },
            "503": { description: "Live market flow telemetry unavailable (payment not settled)" },
          },
        },
      },
      [ARB_SPREAD_SCANNER_PATH]: {
        post: {
          operationId: "arbSpreadScanner",
          summary: `Cross-DEX Base arbitrage spread scanner & Morpho Blue 0%-fee flashloan blueprint (${config.arbSpreadScannerPriceUsd} USDC)`,
          description: ARB_SPREAD_SCANNER_DESCRIPTION,
          "x-x402-pricing": {
            priceUsd: config.arbSpreadScannerPriceUsd,
            maxAmountRequired: String(config.arbSpreadScannerPriceAtomicUsdc),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["tokenAddress"],
                  properties: {
                    tokenAddress: { type: "string", example: "0x4200000000000000000000000000000000000006" },
                    tradeSizeUsd: { type: "number", minimum: 100, maximum: 1000000, default: 5000, example: 5000 },
                    chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Cross-DEX arbitrage spread metrics and permissionless flashloan execution blueprint",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: [
                      "schemaVersion",
                      "deterministic",
                      "tier",
                      "target",
                      "tradeSizeUsd",
                      "poolCount",
                      "bestBuy",
                      "bestSell",
                      "grossSpreadBps",
                      "estimatedDexFeesBps",
                      "estimatedSlippageBps",
                      "estimatedNetSpreadBps",
                      "estimatedGrossProfitUsd",
                      "estimatedNetProfitUsd",
                      "actionable",
                      "executionBlueprint",
                      "latencyMs",
                      "attestation",
                      "ownerJustification",
                      "billing",
                    ],
                    properties: {
                      schemaVersion: { type: "string" },
                      deterministic: { type: "boolean" },
                      tier: { type: "string", enum: ["arb-spread-scanner"] },
                      target: { type: "object" },
                      tradeSizeUsd: { type: "number" },
                      poolCount: { type: "number" },
                      bestBuy: { type: "object" },
                      bestSell: { type: "object" },
                      grossSpreadBps: { type: "number" },
                      estimatedDexFeesBps: { type: "number" },
                      estimatedSlippageBps: { type: "number" },
                      estimatedNetSpreadBps: { type: "number" },
                      estimatedGrossProfitUsd: { type: "number" },
                      estimatedNetProfitUsd: { type: "number" },
                      actionable: { type: "boolean" },
                      executionBlueprint: { type: "object" },
                      latencyMs: { type: "number" },
                      attestation: { type: "object" },
                      ownerJustification: { type: "object" },
                      billing: { type: "object" },
                    },
                  },
                },
              },
            },
            "402": { description: "HTTP 402 Payment Required" },
            "400": { description: "Invalid tokenAddress or tradeSizeUsd (payment not settled)" },
            "503": { description: "Live Base DEX pool spread data unavailable (payment not settled)" },
          },
        },
      },
      [WEB_EXTRACT_MD_PATH]: {
        post: {
          operationId: "webExtractMd",
          summary: "Convert any public URL into clean LLM Markdown with prompt-injection defense ($0.002 USDC)",
          description: WEB_EXTRACT_MD_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.002", maxAmountRequired: "2000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Structured Markdown & links" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [BASE_RPC_READ_PATH]: {
        post: {
          operationId: "baseRpcRead",
          summary: "Zero-API-key Base Mainnet read-only JSON-RPC bridge ($0.001 USDC)",
          description: BASE_RPC_READ_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.001", maxAmountRequired: "1000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "JSON-RPC result" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [DEFI_YIELD_RADAR_PATH]: {
        post: {
          operationId: "defiYieldRadar",
          summary: "Risk-adjusted Base & multi-chain DeFi yield radar ($0.004 USDC)",
          description: DEFI_YIELD_RADAR_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.004", maxAmountRequired: "4000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Ranked yield pools" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [ARB_SIMULATE_PATH]: {
        post: {
          operationId: "arbSimulate",
          summary: "Zero-revert eth_call simulation & calldata builder for BaseGuardPublicArbExecutor ($0.001 USDC)",
          description: ARB_SIMULATE_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.001", maxAmountRequired: "1000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Simulation status & executeArb calldata" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [SOLANA_TOKEN_AUDIT_PATH]: {
        post: {
          operationId: "solanaTokenAudit",
          summary: "Solana SPL / Token-2022 Rug-Check & Authority Audit ($0.004 USDC)",
          description: SOLANA_TOKEN_AUDIT_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.004", maxAmountRequired: "4000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Solana SPL mint risk audit & holder concentration" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [AGENT_WEB_SEARCH_PATH]: {
        post: {
          operationId: "agentWebSearch",
          summary: "API-key-free Live Web Search for AI Agents ($0.003 USDC)",
          description: AGENT_WEB_SEARCH_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.003", maxAmountRequired: "3000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Structured live web search results" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [PDF_TO_MARKDOWN_PATH]: {
        post: {
          operationId: "pdfToMarkdown",
          summary: "SSRF-Protected Remote PDF-to-Markdown Extractor ($0.003 USDC)",
          description: PDF_TO_MARKDOWN_DESCRIPTION,
          "x-x402-pricing": { priceUsd: "$0.003", maxAmountRequired: "3000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "Extracted clean LLM-ready Markdown from PDF" }, "402": { description: "HTTP 402 Payment Required" } },
        },
      },
      [LLM_CHAT_PATH]: {
        post: {
          operationId: "llmChat",
          summary: "API-key-free Multi-Provider LLM Inference Router ($0.003 USDC)",
          description: LLM_CHAT_DESCRIPTION,
          "x-x402-pricing": { priceUsd: LLM_CHAT_PRICE_USD, maxAmountRequired: "3000", network: config.network, asset: config.networkMeta.usdcAddress, payTo: config.payTo },
          responses: { "200": { description: "LLM completion response" }, "402": { description: "HTTP 402 Payment Required" }, "503": { description: "Paid-on-Proof: upstream unavailable ($0 charged)" } },
        },
      },
      [PRE_TRADE_BUNDLE_PATH]: {
        post: {
          operationId: "preTradeBundle",
          summary: "Atomic Pre-Trade Safety & Market Bundle: Price + Rug Audit + Slippage + Whale Flow ($0.006 USDC)",
          description:
            "Runs Live Price, Token Risk/Honeypot Audit (Base or Solana), DEX Liquidity/Slippage, and Whale Flow in parallel, returning a unified ALLOW/CAUTION/BLOCK verdict with Ed25519 attestation.",
          "x-x402-pricing": {
            priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
            maxAmountRequired: String(PRE_TRADE_BUNDLE_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Unified pre-trade ALLOW/CAUTION/BLOCK verdict with component results" },
            "400": { description: "Invalid token address or chain" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [POLYMARKET_ARB_DETECTOR_PATH]: {
        post: {
          operationId: "polymarketArbDetector",
          summary: "Polymarket CLOB Ask Dislocation & Mispricing Detector ($0.01 USDC)",
          description:
            "Scans active Polymarket binary markets using real CLOB orderbook asks for CLOB ask dislocations (YES ask + NO ask < 1.00 after fees), YES+NO > 1.005 overpriced books, and high-volatility spread dislocations sorted by netEdgePct descending.",
          "x-x402-pricing": {
            priceUsd: POLYMARKET_ARB_DETECTOR_PRICE_USD,
            maxAmountRequired: String(POLYMARKET_ARB_DETECTOR_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Ranked Polymarket arbitrage opportunities with net edge and sizing hints" },
            "400": { description: "Invalid query or filter parameters" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: upstream unavailable ($0 charged)" },
          },
        },
      },
      [PERP_LIQUIDATION_RADAR_PATH]: {
        post: {
          operationId: "perpLiquidationRadar",
          summary: "Perpetual Futures Liquidation Cluster & Squeeze Radar ($0.008 USDC)",
          description:
            "Combines live perpetual swap funding rates, open interest, and 24h range to compute liquidationRiskScore (0-100), squeezeDirection (SHORT_SQUEEZE/LONG_FLUSH/BALANCED), and estimated long/short liquidation clusters.",
          "x-x402-pricing": {
            priceUsd: PERP_LIQUIDATION_RADAR_PRICE_USD,
            maxAmountRequired: String(PERP_LIQUIDATION_RADAR_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Per-symbol perpetual liquidation clusters, squeeze direction, and topShock" },
            "400": { description: "Invalid symbol list or minRiskScore" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: upstream unavailable ($0 charged)" },
          },
        },
      },
      [MEV_SLIPPAGE_SIMULATOR_PATH]: {
        post: {
          operationId: "mevSlippageSimulator",
          summary: "MEV Sandwich & AMM Slippage Simulator ($0.008 USDC)",
          description:
            "Simulates constant-product AMM price impact, estimated slippage bps, sandwich attack profit exposure, MEV risk tier, recommendedChunks (1-10), and private-RPC execution advice on Base & Solana.",
          "x-x402-pricing": {
            priceUsd: MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
            maxAmountRequired: String(MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "MEV risk, slippage bps, sandwich profit estimate, and chunking execution advice" },
            "400": { description: "Invalid tokenAddress or sizing parameters" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: DEX liquidity feed unavailable ($0 charged)" },
          },
        },
      },
      [SMART_MONEY_PNL_PATH]: {
        post: {
          operationId: "smartMoneyPnl",
          summary: "Smart-Money Wallet PnL & Copy-Trade Signal ($0.015 USDC)",
          description:
            "Profiles Base and Solana wallets via live RPC telemetry to return smartMoneyScore (0-100), estimatedWinRatePct, archetype, copyTradeSignal (FOLLOW/WATCH/IGNORE), and riskFlags.",
          "x-x402-pricing": {
            priceUsd: SMART_MONEY_PNL_PRICE_USD,
            maxAmountRequired: String(SMART_MONEY_PNL_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Smart-money score, win-rate estimate, archetype, and copy-trade signal" },
            "400": { description: "Invalid wallet address or chain" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: RPC telemetry unavailable ($0 charged)" },
          },
        },
      },
      [CRYPTO_CATALYST_SIGNAL_PATH]: {
        post: {
          operationId: "cryptoCatalystSignal",
          summary: "Real-Time Crypto News Catalyst Signal ($0.008 USDC)",
          description:
            "Aggregates live crypto news catalysts, extracts tickers (BTC/ETH/SOL/DOGE/XRP/BNB/AVAX/SUI/BASE/USDC), classifies direction (BULLISH/BEARISH/NEUTRAL), impactScore (0-100), and catalystType.",
          "x-x402-pricing": {
            priceUsd: CRYPTO_CATALYST_SIGNAL_PRICE_USD,
            maxAmountRequired: String(CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Classified crypto catalysts and overall market bias" },
            "400": { description: "Invalid symbol or limit" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: catalyst news feeds unavailable ($0 charged)" },
          },
        },
      },
      [SIGNED_COMPLIANCE_CERTIFICATE_PATH]: {
        post: {
          operationId: "signedComplianceCertificate",
          summary: "Institutional Ed25519 Signed Compliance Certificate ($0.05 USDC)",
          description:
            "Issues a pure RFC 8785 JCS + Ed25519 cryptographically signed wallet & counterparty compliance clearance certificate (valid 15 min) with verifiable JWKS URL and ERC-8004 agent identity.",
          "x-x402-pricing": {
            priceUsd: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
            maxAmountRequired: String(SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Canonical Ed25519-signed compliance certificate (CLEARED/ENHANCED_REVIEW/BLOCKED)" },
            "400": { description: "Invalid wallet or counterpartyContract address" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: compliance screening layer unavailable ($0 charged)" },
          },
        },
      },
      [SIGNED_PRICE_ATTESTATION_PATH]: {
        post: {
          operationId: "signedPriceAttestation",
          summary: "Institutional Ed25519 Signed Quorum Price Attestation ($0.05 USDC)",
          description:
            "Issues a pure RFC 8785 JCS + Ed25519 cryptographically signed multi-venue median spot price proof (valid 60s) requiring >=2 major venue quorum.",
          "x-x402-pricing": {
            priceUsd: SIGNED_PRICE_ATTESTATION_PRICE_USD,
            maxAmountRequired: String(SIGNED_PRICE_ATTESTATION_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Canonical Ed25519-signed multi-venue median price attestation" },
            "400": { description: "Invalid symbol" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: multi-venue oracle quorum (<2 venues) unavailable ($0 charged)" },
          },
        },
      },
      [MCP_SECURITY_EVAL_PATH]: {
        post: {
          operationId: "mcpSecurityEval",
          summary: "Self-Serve Automated MCP & x402 Security Evaluator ($0.25 USDC)",
          description:
            "Audits any public MCP server or x402 API for TLS/HSTS/CSP headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP tool schema quality & annotations, and HTTP 402 fail-closed behavior with an Ed25519-signed report.",
          "x-x402-pricing": {
            priceUsd: MCP_SECURITY_EVAL_PRICE_USD,
            maxAmountRequired: String(MCP_SECURITY_EVAL_ATOMIC_USDC),
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Ed25519-signed MCP & x402 security evaluation report" },
            "400": { description: "Invalid targetUrl or SSRF-blocked private target ($0 charged)" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: evaluator unavailable ($0 charged)" },
          },
        },
      },
      [CHAT_COMPLETIONS_PATH]: {
        post: {
          operationId: "chatCompletions",
          summary: "OpenAI-Compatible Chat Completions ($0.01 USDC across 10 chains)",
          description: CHAT_COMPLETIONS_DESCRIPTION,
          tags: ["AI"],
          "x-x402-pricing": {
            priceUsd: CHAT_COMPLETIONS_PRICE_USD,
            maxAmountRequired: "10000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "OpenAI-compatible chat.completion response" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: upstream LLM unavailable ($0 charged)" },
          },
        },
      },
      [ACTION_GATE_PATH]: {
        post: {
          operationId: "actionGate",
          summary: "Unified AI Agent Action Security Gate ($0.01 USDC across 10 chains)",
          description: ACTION_GATE_DESCRIPTION,
          tags: ["Security", "Crypto"],
          "x-x402-pricing": {
            priceUsd: ACTION_GATE_PRICE_USD,
            maxAmountRequired: "10000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Deterministic ALLOW / REQUIRE_MANUAL_REVIEW / BLOCK gate decision" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [INSPECT_GET_PATH]: {
        get: {
          operationId: "inspectTarget",
          summary: "One-Line GET Inspector for x402 URLs & 10-Chain Tokens/Wallets ($0.005 USDC)",
          description: INSPECT_GET_DESCRIPTION,
          tags: ["Security", "Search"],
          "x-x402-pricing": {
            priceUsd: INSPECT_GET_PRICE_USD,
            maxAmountRequired: "5000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Signed trust/security inspection report" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [MULTICHAIN_RPC_PATH]: {
        post: {
          operationId: "multichainRpc",
          summary: "10-Chain Read-Only JSON-RPC Passthrough ($0.002 USDC)",
          description: MULTICHAIN_RPC_DESCRIPTION,
          tags: ["Utility", "Crypto"],
          "x-x402-pricing": {
            priceUsd: MULTICHAIN_RPC_PRICE_USD,
            maxAmountRequired: "2000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "JSON-RPC result from requested chain" },
            "402": { description: "HTTP 402 Payment Required" },
            "503": { description: "Paid-on-Proof: upstream RPC unavailable ($0 charged)" },
          },
        },
      },
      [DEEP_RESEARCH_PATH]: {
        post: {
          operationId: "deepResearch",
          summary: "Multi-Source Live Web Research & Cited Synthesis ($0.05 USDC across 10 chains)",
          description: DEEP_RESEARCH_DESCRIPTION,
          tags: ["Search", "AI"],
          "x-x402-pricing": {
            priceUsd: DEEP_RESEARCH_PRICE_USD,
            maxAmountRequired: "50000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Cited multi-source research brief" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [SCRAPE_STRUCTURED_PATH]: {
        post: {
          operationId: "scrapeStructured",
          summary: "SSRF-Hardened Structured Web Scraper for AI & RAG ($0.02 USDC)",
          description: SCRAPE_STRUCTURED_DESCRIPTION,
          tags: ["Utility", "AI"],
          "x-x402-pricing": {
            priceUsd: SCRAPE_STRUCTURED_PRICE_USD,
            maxAmountRequired: "20000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Structured headings, links, metadata & clean markdown" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [DOMAIN_INTEL_PATH]: {
        post: {
          operationId: "domainIntel",
          summary: "Live Domain DNS, SPF/DMARC, Phishing & AI-Readiness Intel ($0.015 USDC)",
          description: DOMAIN_INTEL_DESCRIPTION,
          tags: ["Security", "Utility"],
          "x-x402-pricing": {
            priceUsd: DOMAIN_INTEL_PRICE_USD,
            maxAmountRequired: "15000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Domain DNS, email auth, phishing & AI discovery intelligence" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [COMPANY_INTEL_PATH]: {
        post: {
          operationId: "companyIntel",
          summary: "One-Call B2B & Web3 Company Intelligence Bundle ($0.15 USDC)",
          description: COMPANY_INTEL_DESCRIPTION,
          tags: ["Search", "AI", "Utility"],
          "x-x402-pricing": {
            priceUsd: COMPANY_INTEL_PRICE_USD,
            maxAmountRequired: "150000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Combined DNS, structured scrape, AI-readiness & cited research bundle" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      [FULL_DUE_DILIGENCE_PATH]: {
        post: {
          operationId: "fullDueDiligence",
          summary: "One-Call Institutional Pre-Trade Due-Diligence Dossier ($0.25 USDC)",
          description: FULL_DUE_DILIGENCE_DESCRIPTION,
          tags: ["Security", "Crypto"],
          "x-x402-pricing": {
            priceUsd: FULL_DUE_DILIGENCE_PRICE_USD,
            maxAmountRequired: "250000",
            network: config.network,
            asset: config.networkMeta.usdcAddress,
            payTo: config.payTo,
          },
          responses: {
            "200": { description: "Ed25519-signed multi-chain pre-trade due-diligence dossier & enforcement verdict" },
            "402": { description: "HTTP 402 Payment Required" },
          },
        },
      },
      "/api/v1/public/crypto/price/BTC": {
        get: {
          operationId: "publicCryptoPrice",
          summary: "Free Realtime Crypto Spot Price (Public)",
          description: "Free public realtime spot price for BTC, ETH, SOL, BNB, AVAX, POL, ARB, OP, DOGE, XRP, SUI, MON, WLD.",
          tags: ["Crypto", "Public"],
          responses: { "200": { description: "Live spot USD price" } },
        },
      },
      "/api/v1/public/gas/base": {
        get: {
          operationId: "publicGasSnapshot",
          summary: "Free Multi-Chain Gas Snapshot (Public)",
          description: "Free public gas oracle snapshot across 9 EVM chains + Solana.",
          tags: ["Utility", "Public"],
          responses: { "200": { description: "Live gas & congestion snapshot" } },
        },
      },
      "/api/v1/public/chains": {
        get: {
          operationId: "publicChainsDirectory",
          summary: "Free 10-Chain x402 Networks & Facilitators Directory (Public)",
          description: "Machine-readable directory of all 10 supported x402 settlement chains, 4 facilitators & recommended paid endpoints.",
          tags: ["Crypto", "Public"],
          responses: { "200": { description: "Supported chains and facilitators directory" } },
        },
      },
      ...Object.fromEntries(
        UTILITY_AI_SPECS.map((spec) => [
          spec.path,
          {
            [spec.method.toLowerCase()]: {
              operationId: spec.path.replace(/^\/api\/v1\//, "").replace(/-([a-z])/g, (_, c: string) => c.toUpperCase()),
              summary: spec.summary,
              description: spec.description,
              tags: spec.tags,
              "x-x402-pricing": {
                priceUsd: spec.priceUsd,
                maxAmountRequired: String(spec.priceAtomicUsdc),
                network: config.network,
                asset: config.networkMeta.usdcAddress,
                payTo: config.payTo,
              },
              responses: {
                "200": { description: `${spec.summary} response` },
                "402": { description: "HTTP 402 Payment Required" },
              },
            },
          },
        ])
      ),
    },
  };
  attachOpenApiRequestExamples(spec as unknown as Record<string, unknown>, config);
  return spec;
}

export function buildAiPluginManifest(config: AppConfig) {
  return {
    schema_version: "v1",
    name_for_human: config.agentName,
    name_for_model: "baseguard_x402_risk_oracle",
    description_for_human:
      "Pay-per-call on-chain token security, EIP-1967 proxy, DEX liquidity & honeypot risk oracle on Base via x402 USDC.",
    description_for_model:
      "Use BaseGuard before executing any Base swap, approval, or token transfer. Supports $0.01 standard bytecode/proxy audit, $0.05 deep honeypot + Uniswap/Aerodrome liquidity simulation, and $0.08 parallel batch audit (up to 10 tokens). Payment is handled natively via HTTP 402 (x402 USDC on Base) with zero API keys.",
    auth: {
      type: "none",
      x402_payment_required: true,
    },
    api: {
      type: "openapi",
      url: `${config.publicBaseUrl}/openapi.json`,
    },
    logo_url: `${config.publicBaseUrl}/favicon.svg`,
    contact_email: "support@baseguard.xyz",
    legal_info_url: `${config.publicBaseUrl}/llms.txt`,
  };
}

type WellKnownEndpointLike = {
  resource: string;
  type?: string;
  method?: string;
  description?: string;
  mimeType?: string;
  pricing: {
    priceUsd: string;
    maxAmountRequired: string;
    asset?: string;
    network?: string;
    scheme?: string;
    payTo?: string;
  };
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  exampleRequest?: Record<string, unknown>;
};

/**
 * Builds one /.well-known/x402 `resources[]` object with an `accepts` array whose
 * entries mirror the payment requirements returned by the endpoint's HTTP 402.
 */
export function buildWellKnownResourceEntry(config: AppConfig, ep: WellKnownEndpointLike) {
  const amount = String(ep.pricing.maxAmountRequired);
  const baseAccept = {
    scheme: ep.pricing.scheme ?? "exact",
    network: config.network,
    asset: ep.pricing.asset ?? config.networkMeta.usdcAddress,
    payTo: ep.pricing.payTo ?? config.payTo,
    amount,
    maxAmountRequired: amount,
    resource: ep.resource,
    description: ep.description,
    mimeType: ep.mimeType ?? "application/json",
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };
  const multiChainActive = config.network === "base" && process.env.PAYAI_ENABLED !== "false";
  const secondary = multiChainActive
    ? buildPayAiMultiChainAccepts({
        priceUsd: ep.pricing.priceUsd,
        evmPayTo: config.payTo,
        solanaPayTo: resolveSolanaPayTo(config.solanaPayTo),
        resource: ep.resource,
        maxTimeoutSeconds: 300,
      }).map((a) => ({ ...a, maxAmountRequired: a.amount }))
    : [];
  return {
    resource: ep.resource,
    url: ep.resource,
    type: ep.type ?? "http",
    method: ep.method ?? "POST",
    description: ep.description,
    mimeType: ep.mimeType ?? "application/json",
    accepts: [baseAccept, ...secondary],
    ...(ep.inputSchema ? { inputSchema: ep.inputSchema } : {}),
    ...(ep.outputSchema ? { outputSchema: ep.outputSchema } : {}),
    ...(ep.exampleRequest ? { exampleRequest: ep.exampleRequest } : {}),
  };
}

export function buildWellKnownX402(config: AppConfig) {
  const bazaar = buildBazaarManifest(config);
  const actionMetaByPath: Record<
    string,
    { whenToUse: string; exampleRequest: Record<string, unknown>; exampleResponse: Record<string, unknown> }
  > = {
    [PAID_ENDPOINT_PATH]: {
      whenToUse: `USE BEFORE any Base token swap or approval to audit bytecode opcodes and EIP-1967 proxy implementation (${config.priceUsd}).`,
      exampleRequest: { address: config.networkMeta.usdcAddress, chain: config.network },
      exampleResponse: { risk: { score: 27, verdict: "CAUTION", recommendedAction: "REQUIRE_MANUAL_REVIEW" }, attestation: { algorithm: "sha256", payloadHash: "0x..." } },
    },
    [DEEP_ENDPOINT_PATH]: {
      whenToUse: `USE BEFORE high-value swaps or new-token snipes for live eth_call honeypot simulation, DEX reserves, and flashloan trap screening (${config.deepPriceUsd}).`,
      exampleRequest: { address: config.networkMeta.usdcAddress, chain: config.network },
      exampleResponse: { risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" }, honeypotAnalysis: { isLikelyHoneypot: false }, gasShield: { blockFailedExecution: false } },
    },
    [BATCH_ENDPOINT_PATH]: {
      whenToUse: `USE WHEN screening 2 to 10 Base tokens concurrently in a single x402 settlement at 20% unit discount (${config.batchPriceUsd}).`,
      exampleRequest: { addresses: [config.networkMeta.usdcAddress, "0x4200000000000000000000000000000000000006"], chain: config.network },
      exampleResponse: { summary: { totalAudited: 2, criticalCount: 0, cacheHits: 0 } },
    },
    [COMPLIANCE_ENDPOINT_PATH]: {
      whenToUse: `USE BEFORE sending funds to or accepting funds from an unknown wallet to check OFAC sanctions, mixers, and phishing flags (${config.compliancePriceUsd}).`,
      exampleRequest: { address: config.payTo, chain: config.network },
      exampleResponse: { risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" }, compliance: { isSanctioned: false } },
    },
    [TX_FIREWALL_PATH]: {
      whenToUse: `USE BEFORE signing any Base transaction calldata to block approve(MAX_UINT256)/setApprovalForAll drainers and reverting swaps (${config.txFirewallPriceUsd}).`,
      exampleRequest: {
        to: config.networkMeta.usdcAddress,
        data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        chain: config.network,
      },
      exampleResponse: { decodedCall: { signature: "approve(address,uint256)", isUnlimitedApproval: true }, risk: { score: 25, verdict: "CAUTION" } },
    },
    [LAUNCH_RADAR_PATH]: {
      whenToUse: `USE WHEN discovering newly active Base tokens filtered by minimum USD liquidity and flashloan trap risk (${config.launchRadarPriceUsd}).`,
      exampleRequest: { limit: 5, minLiquidityUsd: 10000 },
      exampleResponse: { count: 5, tokens: [{ symbol: "TOKEN", liquidityUsd: 25000, flashloanTrapRisk: false, safetyVerdict: "CAUTION" }] },
    },
    [X402_TRUST_PATH]: {
      whenToUse: `USE BEFORE paying an untrusted third-party x402 API to verify HTTP 402 schema validity, liveness, and payTo sanctions (${CANONICAL_ENDPOINT_PRICES[X402_TRUST_PATH]}).`,
      exampleRequest: { url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`, method: "POST" },
      exampleResponse: { reachable: true, isValidX402: true, trust: { trustScore: 100, verdict: "SAFE", recommendedAction: "ALLOW" } },
    },
    [CLEAN_EXTRACT_PATH]: {
      whenToUse: `USE WHEN fetching external web pages to cut LLM input tokens by ~80% with DNS-rebinding SSRF and indirect prompt-injection defense (${CANONICAL_ENDPOINT_PRICES[CLEAN_EXTRACT_PATH]}).`,
      exampleRequest: { url: `${config.publicBaseUrl}/docs`, maxChars: 6000 },
      exampleResponse: { tokenSavings: { tokensSaved: 3200 }, promptInjectionSignals: { detected: false, severity: "NONE" } },
    },
    [WALLET_ALPHA_PATH]: {
      whenToUse: `USE BEFORE copy-trading or profiling a Base wallet to classify whale, smart-account, fresh-wallet, or illicit status (${config.walletAlphaPriceUsd}).`,
      exampleRequest: { address: config.payTo, chain: config.network },
      exampleResponse: { profile: { walletTier: "ACTIVE_TRADER", isSanctioned: false } },
    },
    [QUICK_VET_PATH]: {
      whenToUse: `USE FOR ultra-cheap pre-trade Base token screening with instant ALLOW/CAUTION/BLOCK verdict and proxy/blacklist flags (${CANONICAL_ENDPOINT_PRICES[QUICK_VET_PATH]}). Try free sample: GET /api/v1/samples.`,
      exampleRequest: { address: config.networkMeta.usdcAddress, chain: config.network },
      exampleResponse: { risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" }, signals: { isUpgradeableProxy: false } },
    },
    [BASE_GAS_ORACLE_PATH]: {
      whenToUse: "USE BEFORE sending any Base transaction to get live EIP-1559 baseFee, maxFeePerGas, congestion level, and USD swap cost estimates ($0.002).",
      exampleRequest: { chain: config.network },
      exampleResponse: { gas: { baseFeePerGasGwei: 0.01, congestionLevel: "LOW" }, estimatedTxCostUsd: { dexSwap185kGas: 0.0069 } },
    },
    [URL_PHISHING_PATH]: {
      whenToUse: "USE BEFORE connecting a wallet or opening a Web3 dApp URL to detect homograph brand spoofing, missing HTTPS/HSTS, and wallet-drainer scripts ($0.005).",
      exampleRequest: { url: config.publicBaseUrl },
      exampleResponse: { risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" }, findings: [] },
    },
    [LIVE_TOKEN_PRICE_PATH]: {
      whenToUse: "USE WHEN checking real-time Base token USD price, 24h change, 24h volume, and deepest DEX pool liquidity before trading ($0.002).",
      exampleRequest: { address: config.networkMeta.usdcAddress, chain: config.network },
      exampleResponse: { market: { priceUsd: 1.0, volume24hUsd: 45000000, totalLiquidityUsd: 120000000 } },
    },
    [PREDICTION_ODDS_PATH]: {
      whenToUse: "USE WHEN querying live prediction market implied probabilities, yes/no odds, and 24h volume by topic keyword ($0.003).",
      exampleRequest: { query: "bitcoin", limit: 5 },
      exampleResponse: { count: 5, markets: [{ question: "Will BTC reach ...?", probabilities: [0.62, 0.38] }] },
    },
    [BASENAME_RESOLVE_PATH]: {
      whenToUse: "USE WHEN resolving a .base.eth basename to a 0x address or reverse-resolving a 0x address to its .base.eth name via Base Mainnet L2Resolver ($0.001).",
      exampleRequest: { query: "jesse.base.eth" },
      exampleResponse: { direction: "forward", resolved: true, name: "jesse.base.eth", address: "0x2211d1D0020DAEA8039E46Cf1367962070d77DA9" },
    },
    [DEX_LIQUIDITY_QUOTE_PATH]: {
      whenToUse: "USE BEFORE sizing a Base DEX swap to estimate pool liquidity depth, slippage (bps), price impact %, and execution risk ($0.002).",
      exampleRequest: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 1000, chain: config.network },
      exampleResponse: { priceUsd: 3425.18, estimatedSlippageBps: 2, executionRisk: "LOW", maxRecommendedTradeUsd: 492500 },
    },
    [WHALE_FLOW_SIGNAL_PATH]: {
      whenToUse: "USE WHEN evaluating real-time Base token 5m/1h/24h buy/sell order-flow pressure, volume/liquidity velocity, and whale accumulation vs distribution ($0.003).",
      exampleRequest: { tokenAddress: "0x4200000000000000000000000000000000000006", chain: config.network },
      exampleResponse: { signal: "ACCUMULATION", whaleActivityScore: 72, buyPressureRatio: 0.612, volumeToLiquidityRatio: 0.5898 },
    },
    [ARB_SPREAD_SCANNER_PATH]: {
      whenToUse: `USE WHEN scanning cross-DEX Base arbitrage spreads across active pools (>= $5k liquidity) and generating a permissionless Morpho Blue 0%-fee flashloan cost simulation data (${config.arbSpreadScannerPriceUsd}).`,
      exampleRequest: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 5000, chain: config.network },
      exampleResponse: { poolCount: 4, grossSpreadBps: 100, estimatedNetSpreadBps: 37.38, estimatedNetProfitUsd: 18.67, actionable: true },
    },
    [WEB_EXTRACT_MD_PATH]: {
      whenToUse: "USE WHEN converting any public webpage into clean LLM Markdown with headings, hyperlinks, and indirect prompt-injection screening ($0.002).",
      exampleRequest: { url: `${config.publicBaseUrl}/docs`, maxChars: 12000, includeLinks: true },
      exampleResponse: { tier: "web-extract-md", tokenSavings: { tokensSaved: 3200 }, markdown: "# BaseGuard Docs..." },
    },
    [BASE_RPC_READ_PATH]: {
      whenToUse: "USE WHEN executing read-only Base Mainnet JSON-RPC calls (eth_blockNumber, eth_getBalance, eth_call, eth_getLogs) without an RPC API key ($0.001).",
      exampleRequest: { method: "eth_blockNumber", params: [], chain: config.network },
      exampleResponse: { tier: "base-rpc-read", method: "eth_blockNumber", result: "0x18a..." },
    },
    [DEFI_YIELD_RADAR_PATH]: {
      whenToUse: "USE WHEN ranking Base & multi-chain DeFi yield pools by TVL, organic base APY, and risk-adjusted yield score ($0.004).",
      exampleRequest: { chain: "Base", minTvlUsd: 100000, stablecoinOnly: false, limit: 10 },
      exampleResponse: { tier: "defi-yield-radar", count: 10, pools: [{ protocol: "aave-v3", symbol: "USDC", apyPct: 6.4 }] },
    },
    [ARB_SIMULATE_PATH]: {
      whenToUse: "USE BEFORE broadcasting an atomic flashloan arbitrage transaction to BaseGuardPublicArbExecutor (0x0896...937) to build calldata and guarantee zero-revert via eth_call ($0.001).",
      exampleRequest: { loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", midToken: "0x4200000000000000000000000000000000000006", flashLoanAmountWei: "1000000000", router1: "0x2626664c2603336E57B271c5C0b26F421741e481", router2: "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5" },
      exampleResponse: { tier: "arb-simulate", simulation: { status: "SIMULATED_OK", safeToBroadcast: true } },
    },
    [SOLANA_TOKEN_AUDIT_PATH]: {
      whenToUse: "USE BEFORE swapping any Solana SPL / Token-2022 token to verify mint/freeze authorities and top-10 holder concentration ($0.004).",
      exampleRequest: { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" },
      exampleResponse: { chain: "solana-mainnet", riskScore: 10, riskVerdict: "SAFE" },
    },
    [AGENT_WEB_SEARCH_PATH]: {
      whenToUse: "USE WHEN an autonomous agent needs live web search results with zero search API keys ($0.003).",
      exampleRequest: { query: "Base mainnet x402 protocol", maxResults: 5 },
      exampleResponse: { resultCount: 5, results: [{ rank: 1, title: "x402", url: "https://x402.org" }] },
    },
    [PDF_TO_MARKDOWN_PATH]: {
      whenToUse: "USE WHEN an agent needs to read a remote PDF whitepaper, invoice, or paper as clean LLM Markdown ($0.003).",
      exampleRequest: { url: "https://bitcoin.org/bitcoin.pdf", maxChars: 6000 },
      exampleResponse: { estimatedPages: 9, wordCount: 850, markdown: "# Bitcoin..." },
    },
    [LLM_CHAT_PATH]: {
      whenToUse: "USE WHEN an autonomous agent needs fast LLM inference (DeepSeek + free fallback) without an API key via x402 ($0.003).",
      exampleRequest: { model: "deepseek-chat", messages: [{ role: "user", content: "Summarize x402 in 1 sentence." }] },
      exampleResponse: { service: "llm-chat", provider: "deepseek", content: "x402 enables instant pay-per-call USDC micropayments." },
    },
    [PRE_TRADE_BUNDLE_PATH]: {
      whenToUse: "USE BEFORE ANY DEX SWAP OR SNIPE on Base or Solana to run Live Price + Token Risk/Honeypot Audit + DEX Slippage + Whale Flow in one atomic call ($0.006).",
      exampleRequest: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base", tradeSizeUsd: 1000 },
      exampleResponse: { tier: "pre-trade-bundle", verdict: "ALLOW", riskScore: 15, priceUsd: 1.0, liquidityUsd: 25000000 },
    },
    [POLYMARKET_ARB_DETECTOR_PATH]: {
      whenToUse: `USE WHEN hunting Polymarket CLOB ask dislocations (executable ask spread, pre-slippage, YES ask + NO ask < 1.00), overpriced books, or high-volatility spread dislocations (${POLYMARKET_ARB_DETECTOR_PRICE_USD}).`,
      exampleRequest: { query: "bitcoin", minLiquidityUsd: 5000, minEdgePct: 0.2, limit: 10 },
      exampleResponse: { service: "polymarket-arb-detector", opportunityCount: 3, topOpportunity: { arbType: "CLOB_ASK_DISLOCATION", grossEdgePct: 3.1, netEdgePct: 2.6, executableDepthUsd: 2500, maxSizeHintUsd: 2500 } },
    },
    [PERP_LIQUIDATION_RADAR_PATH]: {
      whenToUse: "USE WHEN tracking crowded perpetual futures funding, short-squeeze/long-flush risk scores, and estimated long/short liquidation clusters ($0.008).",
      exampleRequest: { symbols: ["BTC", "ETH", "SOL", "DOGE"], minRiskScore: 0 },
      exampleResponse: { service: "perp-liquidation-radar", count: 4, topShock: { symbol: "SOL", liquidationRiskScore: 78, squeezeDirection: "SHORT_SQUEEZE" } },
    },
    [MEV_SLIPPAGE_SIMULATOR_PATH]: {
      whenToUse: "USE BEFORE medium-to-large DEX swaps on Base or Solana to estimate AMM slippage bps, sandwich profit exposure, MEV risk, and chunking advice ($0.008).",
      exampleRequest: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 25000, chain: "base", side: "buy", maxSlippageBps: 100 },
      exampleResponse: { service: "mev-slippage-simulator", priceImpactBps: 48.2, mevRiskLevel: "MEDIUM", recommendedChunks: 1, executionAdvice: "USE_PRIVATE_RPC" },
    },
    [SMART_MONEY_PNL_PATH]: {
      whenToUse: "USE WHEN scoring a Base or Solana wallet for smart-money archetype, estimated win rate %, and FOLLOW/WATCH/IGNORE copy-trade signal ($0.015).",
      exampleRequest: { wallet: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" },
      exampleResponse: { service: "smart-money-pnl", smartMoneyScore: 82, estimatedWinRatePct: 67.5, archetype: "SMART_MONEY", copyTradeSignal: "FOLLOW" },
    },
    [CRYPTO_CATALYST_SIGNAL_PATH]: {
      whenToUse: "USE WHEN scanning breaking crypto news catalysts for bullish/bearish bias, impactScore (0-100), and ticker mentions across BTC/ETH/SOL/DOGE/XRP ($0.008).",
      exampleRequest: { symbol: "BTC", limit: 8 },
      exampleResponse: { service: "crypto-catalyst-signal", overallBias: "BULLISH", count: 5 },
    },
    [SIGNED_COMPLIANCE_CERTIFICATE_PATH]: {
      whenToUse: "USE BEFORE institutional treasury settlements to obtain a canonical RFC 8785 JCS + Ed25519 signed compliance clearance certificate valid 15 minutes ($0.05).",
      exampleRequest: { wallet: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base", purpose: "TREASURY_SETTLEMENT" },
      exampleResponse: { service: "signed-compliance-certificate", verdict: "CLEARED", riskScore: 0 },
    },
    [SIGNED_PRICE_ATTESTATION_PATH]: {
      whenToUse: "USE WHEN vaults or settlement engines require a quorum-verified (>=2 venues) RFC 8785 JCS + Ed25519 signed spot price oracle proof valid 60 seconds ($0.05).",
      exampleRequest: { symbol: "BTC" },
      exampleResponse: { service: "signed-price-attestation", symbol: "BTC", medianPriceUsd: 95000, quorumMet: true },
    },
    [MCP_SECURITY_EVAL_PATH]: {
      whenToUse: "USE WHEN auditing a public MCP server or x402 API for TLS/headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP schema/annotations quality, and HTTP 402 fail-closed posture ($0.25).",
      exampleRequest: { targetUrl: `${config.publicBaseUrl}/mcp`, tier: "standard" },
      exampleResponse: { service: "mcp-security-eval", overallScore: 96, grade: "A+" },
    },
    [CHAT_COMPLETIONS_PATH]: {
      whenToUse: "USE WHEN an OpenAI-SDK / LangChain / ElizaOS agent needs drop-in OpenAI-compatible chat completions paid per call in USDC across 10 chains ($0.01).",
      exampleRequest: { model: "gpt-4o-mini", messages: [{ role: "user", content: "Summarize EIP-3009." }] },
      exampleResponse: { object: "chat.completion", choices: [{ message: { role: "assistant", content: "..." } }] },
    },
    [ACTION_GATE_PATH]: {
      whenToUse: "USE WHEN gating any proposed AI agent action (swap, transfer, approve, fetch_url, pay_x402, call_contract) across 10 chains before execution ($0.01).",
      exampleRequest: { actionType: "pay_x402", target: `${config.publicBaseUrl}/api/v1/token-risk-audit` },
      exampleResponse: { service: "action-gate", decision: "ALLOW", riskScore: 0 },
    },
    [INSPECT_GET_PATH]: {
      whenToUse: "USE WHEN inspecting an x402 URL (?url=...) or 10-chain token/wallet (?address=...&chain=...) via a single GET query without a JSON body ($0.005).",
      exampleRequest: { url: `${config.publicBaseUrl}/api/v1/token-risk-audit` },
      exampleResponse: { service: "inspect", decision: "ALLOW", riskScore: 0 },
    },
    [MULTICHAIN_RPC_PATH]: {
      whenToUse: "USE WHEN an agent needs API-key-free read-only JSON-RPC calls (eth_call, eth_getBalance, getBalance, getSlot) across 10 chains ($0.002).",
      exampleRequest: { chain: "base", method: "eth_blockNumber", params: [] },
      exampleResponse: { service: "multichain-rpc", chain: "base", result: "0x..." },
    },
    [DEEP_RESEARCH_PATH]: {
      whenToUse: "USE WHEN a research or analyst agent needs multi-source live web search, clean page extraction, prompt-injection screening, and a cited synthesis ($0.05).",
      exampleRequest: { query: "x402 protocol multi-chain adoption 2026", maxSources: 4 },
      exampleResponse: { service: "deep-research", sourceCount: 4, synthesis: "..." },
    },
    [SCRAPE_STRUCTURED_PATH]: {
      whenToUse: "USE WHEN a RAG or browser agent needs structured headings, links, metadata, and clean markdown from a public web page ($0.02).",
      exampleRequest: { url: `${config.publicBaseUrl}/docs`, maxChars: 8000 },
      exampleResponse: { service: "scrape-structured", headings: [], links: [] },
    },
    [DOMAIN_INTEL_PATH]: {
      whenToUse: "USE WHEN verifying a domain's DNS, SPF/DMARC email auth, phishing risk, and AI/x402/A2A agent-readiness endpoints ($0.015).",
      exampleRequest: { domainOrUrl: "baseguard.xyz" },
      exampleResponse: { service: "domain-intel", domain: "baseguard.xyz", agentReadiness: { x402Manifest: true } },
    },
    [COMPANY_INTEL_PATH]: {
      whenToUse: "USE WHEN a B2B sales, research, or investment agent needs a one-call company/project dossier combining DNS, homepage scrape, AI-readiness, and cited web research ($0.15).",
      exampleRequest: { domainOrUrl: "baseguard.xyz", companyName: "BaseGuard" },
      exampleResponse: { service: "company-intel", company: "BaseGuard", domain: "baseguard.xyz" },
    },
    [FULL_DUE_DILIGENCE_PATH]: {
      whenToUse: "USE WHEN an institutional or trading agent needs a single Ed25519-signed pre-trade due-diligence dossier across EVM/Solana with compliance, domain phishing, and fail-closed enforcement ($0.25).",
      exampleRequest: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base", projectUrl: "https://baseguard.xyz" },
      exampleResponse: { service: "full-due-diligence", decision: "ALLOW", riskScore: 0 },
    },
    ...Object.fromEntries(
      UTILITY_AI_SPECS.map((spec) => [
        spec.path,
        {
          whenToUse: `USE WHEN needing ${spec.summary} — ${spec.description}`,
          exampleRequest: spec.bazaarSampleBody ?? {},
          exampleResponse: spec.bazaarOutputExample,
        },
      ])
    ),
  };

  const enrichedEndpoints = bazaar.resources.map((ep) => {
    const epPath = ep.resource.replace(config.publicBaseUrl, "");
    const meta = actionMetaByPath[epPath];
    return {
      ...ep,
      ...(meta ?? {}),
      idempotencySupported: true,
      chargeOnError: false,
    };
  });

  return {
    version: 1,
    protocol: "x402",
    x402Version: 2,
    chargeOnError: false,
    paidOnProof: true,
    settlementPolicy: {
      chargeOnError: false,
      paidOnProof: true,
    },
    // Nevermined catalog discovery expects each resource as an object carrying an
    // `accepts` array (scheme, network, asset, payTo, amount). Base (CDP) is listed
    // first, followed by the secondary multi-chain options advertised in HTTP 402.
    resources: enrichedEndpoints.map((ep) => buildWellKnownResourceEntry(config, ep)),
    // Legacy flat URL list kept for existing crawlers that read plain strings.
    resourceUrls: bazaar.resources.map((r) => r.resource),
    jwksUrl: `${config.publicBaseUrl}/.well-known/jwks.json`,
    provider: bazaar.provider,
    network: config.network,
    chainId: config.networkMeta.chainId,
    caip2: config.networkMeta.caip2,
    asset: config.networkMeta.usdcAddress,
    assetSymbol: "USDC",
    payTo: config.payTo,
    facilitatorMode: config.facilitatorMode,
    facilitators: ["coinbase-cdp", "payai", "ultravioleta"],
    supportedNetworks:
      config.network === "base" && process.env.PAYAI_ENABLED !== "false"
        ? [config.networkMeta.caip2, ...PAYAI_SECONDARY_CAIP2_LIST]
        : [config.networkMeta.caip2],
    idempotency: {
      header: "Idempotency-Key",
      ttlSeconds: 600,
      conflictStatus: 409,
      replayHeader: "X-Idempotency-Replayed",
      preventsDoubleCharge: true,
    },
    markdownNegotiation: {
      acceptHeader: "text/markdown",
      urlSuffix: ".md",
      responseHeaders: ["Content-Type: text/markdown; charset=utf-8", "x-markdown-tokens", "Content-Signal"],
    },
    endpoints: enrichedEndpoints,
    discovery: {
      openapi: `${config.publicBaseUrl}/openapi.json`,
      llmsTxt: `${config.publicBaseUrl}/llms.txt`,
      llmsFullTxt: `${config.publicBaseUrl}/llms-full.txt`,
      agentCard: `${config.publicBaseUrl}/.well-known/agent-card.json`,
      aiPlugin: `${config.publicBaseUrl}/.well-known/ai-plugin.json`,
      bazaar: `${config.publicBaseUrl}/api/v1/bazaar.json`,
      researchFeed: `${config.publicBaseUrl}/feed.json`,
      recentFeed: `${config.publicBaseUrl}/feed/recent`,
      apiCatalog: `${config.publicBaseUrl}/.well-known/api-catalog`,
      ledger: `${config.publicBaseUrl}/api/v1/ledger`,
      serviceRequests: {
        submit: `${config.publicBaseUrl}/api/v1/request-service`,
        list: `${config.publicBaseUrl}/api/v1/requested-services`,
        board: `${config.publicBaseUrl}/requests`,
      },
    },
  };
}

export function buildLlmsFullTxt(config: AppConfig): string {
  const catalog = buildLlmsTxt(config).replace(/^#[^\n]*\n/, "");
  return `# BaseGuard (baseguard.xyz) — Full Machine Reference (v${config.agentVersion})

> **BaseGuard (baseguard.xyz)** is a pay-per-call API and remote MCP server for AI agents: ${CATALOG_PAID_ENDPOINT_COUNT} x402 APIs and ${CATALOG_REMOTE_MCP_TOOL_COUNT} MCP tools for token, wallet and transaction risk checks plus LLM, research, scraping and market-data services, paid per call in USDC (${CATALOG_PRICE_RANGE}) with no API key. Official site: ${config.publicBaseUrl}. Not affiliated with similarly named sites such as baseguard.io, baseguard.net or baseguardbot.xyz.

> Risk engine: the **BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)** (\`L1_BYTECODE_VM\`, \`L2_PROXY_IMPL\`, \`L3_EVM_SIMULATION\`, \`L4_MEV_LIQUIDITY\`, \`L5_DEPLOYER_GRAPH\`, \`L6_THREAT_CONSENSUS\`).
> Powered by the **BaseGuard 6-layer evidence stack (own bytecode/simulation checks + named third-party sources: GoPlus, Honeypot.is, DexScreener, Blockscout)** (\`L1_BYTECODE_VM\`, \`L2_PROXY_IMPL\`, \`L3_EVM_SIMULATION\`, \`L4_MEV_LIQUIDITY\`, \`L5_DEPLOYER_GRAPH\`, \`L6_THREAT_CONSENSUS\`).
> **Free keyless starter tier:** 10 requests/day (2/min burst) on 5 core risk/price endpoints (\`/api/v1/live-token-price\`, \`/api/v1/token-risk-audit\`, \`/api/v1/solana-token-audit\`, \`/api/v1/url-phishing-check\`, \`/api/v1/quick-vet\`) — no API key or wallet needed to evaluate.
> Payment: **${CATALOG_PROTOCOL} USDC across 10 networks** (Base, Solana, Polygon, Arbitrum, Avalanche, BSC, Ethereum, Optimism, Monad, World Chain), optional Native ETH / WETH on Base (\`X-PAYMENT-ETH-TX\`), or a prepaid API key funded from $1 across 27 multi-chain deposit rails. Coverage: 9 EVM mainnets + Solana.

## 1. Pricing & ROI Comparison for Autonomous Agents

| Endpoint | Cost (USD) | Consensus Layers | Typical Latency |
|---|---|---|---|
| \`POST ${PAID_ENDPOINT_PATH}\` | ${config.priceUsd} | \`L1_BYTECODE_VM\`, \`L2_PROXY_IMPL\` + \`gasShield\` + \`mevAndFlashloanSignals\` | <30ms cached / ~250ms live |
| \`POST ${COMPLIANCE_ENDPOINT_PATH}\` | ${config.compliancePriceUsd} | \`L6_THREAT_CONSENSUS\` (OFAC, AML, phishing, mixer, deployer) | ~250ms live |
| \`POST ${DEEP_ENDPOINT_PATH}\` | ${config.deepPriceUsd} | Full 6-Layer (\`L1\`–\`L6\`) + \`gasShield\` + \`mevAndFlashloanSignals\` + \`consensusLayers\` | <30ms cached / ~500ms live |
| \`POST ${BATCH_ENDPOINT_PATH}\` | ${config.batchPriceUsd} | Parallel batch audit up to 10 contracts (20% discount) | <50ms cached / ~350ms live |
| \`POST ${TX_FIREWALL_PATH}\` | ${config.txFirewallPriceUsd} | Pre-sign calldata drainer & approval firewall + \`eth_call\` simulation | ~300ms live |
| \`POST ${LAUNCH_RADAR_PATH}\` | ${config.launchRadarPriceUsd} | Live liquidity-filtered Base new token safety radar | ~600ms live |
| \`POST ${X402_TRUST_PATH}\` | $0.005 | Third-party x402 endpoint liveness, schema & \`payTo\` compliance verifier | ~450ms live |
| \`POST ${CLEAN_EXTRACT_PATH}\` | $0.005 | SSRF-safe HTML-to-clean-text extractor with LLM token savings telemetry | ~500ms live |
| \`POST ${WALLET_ALPHA_PATH}\` | ${config.walletAlphaPriceUsd} | Base smart-money / whale / smart-account wallet profiler | ~350ms live |
| \`GET /api/v1/preview?address=0x...\` | Free | Address validation & locked preview | <10ms |
| \`GET /feed/recent\` | Free | Recently audited Base tokens summary | <10ms |

## 2. Payment Specification
- **Primary — ${CATALOG_PROTOCOL} USDC across 10 networks:** Base (\`${config.networkMeta.caip2}\`), Solana, Polygon, Arbitrum, Avalanche, BSC, Ethereum, Optimism, Monad and World Chain. The HTTP 402 response lists every accepted network, asset, amount and \`payTo\`; pay with any x402 client (\`x402-fetch\`, \`@x402/fetch\`).
- **Secondary — Native ETH / WETH on Base (\`X-PAYMENT-ETH-TX\`):** send the USD-equivalent ETH or Base WETH (\`0x4200000000000000000000000000000000000006\`) to \`${config.payTo}\` on Base and pass the confirmed tx hash in \`X-PAYMENT-ETH-TX\`. Each hash is single-use.
- **Prepaid API keys:** deposit from $1 across 27 multi-chain deposit rails (USDC, USDT incl. TRC-20 on TRON, ETH, BNB, POL, AVAX, MON, SOL) at \`${config.publicBaseUrl}/credits\`, then send the key as \`X-API-Key\`.
- **No Charge on Error (Paid-on-Proof):** HTTP 400 (schema validation error) is never charged; upstream failure returns HTTP 503 with no charge.
- **Block-Scoped Cache:** Repeated lookups within ${Math.round(config.cacheTtlMs / 1000)}s return \`X-Oracle-Cache: HIT\` in <30ms.

## 2b. MCP Install (Claude, Cursor, Google Antigravity)
- Remote MCP URL: \`${config.publicBaseUrl}/mcp\` (Streamable HTTP), ${CATALOG_REMOTE_MCP_TOOL_COUNT} tools.
- Claude Desktop / Cursor config: \`{"mcpServers":{"baseguard":{"url":"${config.publicBaseUrl}/mcp"}}}\`
- Google Antigravity: Plugins > Installed > MCP Servers > Add, then enter \`${config.publicBaseUrl}/mcp\`.
- Local stdio bridge: \`npx -y @baseguard1324/x402-oracle\`

## 3. Mathematical Risk Formula & Owner Justification
- **Formula:** \`S = min(100, sum(w_i * signal_i))\`
- **Verdicts:** \`0-19 SAFE (ALLOW)\` · \`20-44 CAUTION (REQUIRE_MANUAL_REVIEW)\` · \`45-69 HIGH_RISK (BLOCK)\` · \`70-100 CRITICAL (BLOCK)\`
- **CFO / ROI Receipt:** Every paid response includes \`ownerJustification\` (\`costUsd\`, \`protectedAgainst\`, \`humanReadableReason\`, \`attestationRef\`, \`roiContext\`).
- **SHA-256 Attestation Verification:** Paste any JSON output at \`${config.publicBaseUrl}/trust\` to verify \`attestation.payloadHash\` client-side.

## 4. Discovery Endpoints
- OpenAPI 3.1 Spec: \`${config.publicBaseUrl}/openapi.json\`
- ERC-8004 / A2A Agent Card: \`${config.publicBaseUrl}/.well-known/agent-card.json\`
- x402 Discovery JSON: \`${config.publicBaseUrl}/.well-known/x402.json\`
- AI Plugin Manifest: \`${config.publicBaseUrl}/.well-known/ai-plugin.json\`
- x402 Bazaar Manifest: \`${config.publicBaseUrl}/api/v1/bazaar.json\`
- Live Benchmarks JSON: \`${config.publicBaseUrl}/api/v1/benchmarks.json\`
- Recent Risk Feed: \`${config.publicBaseUrl}/feed/recent\`

## 5. TypeScript Integration (\`x402-fetch\`)
\`\`\`ts
import { wrapFetchWithPayment, createSigner } from "x402-fetch";

const signer = await createSigner("${config.network}", process.env.BUYER_PRIVATE_KEY as \`0x\${string}\`);
const fetchWithPay = wrapFetchWithPayment(fetch, signer);

// Deep 6-Layer Token Risk Audit (${config.deepPriceUsd})
const res = await fetchWithPay("${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ address: "${config.networkMeta.usdcAddress}" }),
});
const audit = await res.json();
if (audit.risk.recommendedAction === "BLOCK" || audit.gasShield.blockFailedExecution || audit.honeypotAnalysis.isLikelyHoneypot) {
  throw new Error(\`Trade aborted: \${audit.risk.verdict} (\${audit.risk.score}/100) — \${audit.gasShield.reason}\`);
}
\`\`\`

## 6. Python Integration (LangGraph / CrewAI / Autonomous Bots)
\`\`\`python
from integrations.python_x402_client import BaseGuardX402Client

client = BaseGuardX402Client(
    base_url="${config.publicBaseUrl}",
    private_key="0xYOUR_AGENT_PRIVATE_KEY",
    network="${config.network}",
)
result = client.batch_audit([
    "${config.networkMeta.usdcAddress}",
    "0x4200000000000000000000000000000000000006",
])
print(result["summary"], result["ownerJustification"]["humanReadableReason"])
\`\`\`

## 7. MCP Server (Claude / Cursor / Autonomous Agents)
\`\`\`json
{
  "mcpServers": {
    "baseguard-x402": {
      "url": "${config.publicBaseUrl}/mcp"
    }
  }
}
\`\`\`

## 8. Error Codes
- \`402 Payment Required\`: Missing/invalid \`X-PAYMENT\` / \`PAYMENT-SIGNATURE\` or \`X-PAYMENT-ETH-TX\` header, or no prepaid API key. The response lists the accepted x402 payment options.
- \`400 INVALID_REQUEST_BODY\`: Invalid EVM address or >10 addresses in batch. Payment is NOT settled.
- \`503 Service Unavailable\`: Upstream data source failed. Payment is NOT settled (Paid-on-Proof).

---

# Appendix: Complete Endpoint Catalog & Agent Reference (same content as ${config.publicBaseUrl}/llms.txt, without sponsored sections)

${catalog}`;

}

export function buildRobotsTxt(config: AppConfig): string {
  return `# BaseGuard Token Risk Oracle — Open to all AI Agents & Search Crawlers
# Agent Documentation: ${config.publicBaseUrl}/llms.txt
# Full Reference: ${config.publicBaseUrl}/llms-full.txt
# x402 Discovery: ${config.publicBaseUrl}/.well-known/x402.json

User-agent: *
Allow: /

User-agent: GPTBot
Allow: /

User-agent: OAI-SearchBot
Allow: /

User-agent: ClaudeBot
Allow: /

User-agent: PerplexityBot
Allow: /

User-agent: Google-Extended
Allow: /

Sitemap: ${config.publicBaseUrl}/sitemap.xml
`;
}

export function buildSitemapXml(config: AppConfig): string {
  const lastmod = new Date().toISOString().slice(0, 10);
  const urls = [
    { loc: `${config.publicBaseUrl}/`, priority: "1.0" },
    { loc: `${config.publicBaseUrl}/directory`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/docs`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/docs.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/guides`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/guides.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/research`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/research/weekly-base-threat-report`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/research/weekly-base-threat-report.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/research.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/feed.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/benchmarks`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/benchmarks.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/install`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/skill.md`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/trust`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/radar`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/credits`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/report`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/partners`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/verified`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/audit-mcp`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/brand-watch`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/wall`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/spotlight`, priority: "0.95" },
    { loc: `${config.publicBaseUrl}/telegram`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/x`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/verify`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/spec`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/delegation`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/alerts`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/passport`, priority: "0.85" },
    { loc: `${config.publicBaseUrl}/proof`, priority: "0.85" },
    { loc: `${config.publicBaseUrl}/calibration`, priority: "0.85" },
    { loc: `${config.publicBaseUrl}/terms`, priority: "0.6" },
    { loc: `${config.publicBaseUrl}/refund`, priority: "0.6" },
    { loc: `${config.publicBaseUrl}/privacy`, priority: "0.6" },
    { loc: `${config.publicBaseUrl}/trust.md`, priority: "0.85" },
    ...GEO_GUIDES.map((g) => ({
      loc: `${config.publicBaseUrl}/guides/${g.slug}`,
      priority: "0.9",
    })),
    ...RESEARCH_ARTICLES.flatMap((a) => [
      { loc: `${config.publicBaseUrl}/research/${a.slug}`, priority: "0.95" },
      { loc: `${config.publicBaseUrl}/research/${a.slug}.md`, priority: "0.9" },
    ]),
    { loc: `${config.publicBaseUrl}/llms.txt`, priority: "1.0" },
    { loc: `${config.publicBaseUrl}/llms-full.txt`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/openapi.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/agent-card.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/agent.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/x402.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/mcp/server-card.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/.well-known/ai-plugin.json`, priority: "0.8" },
    { loc: `${config.publicBaseUrl}/api/v1/bazaar.json`, priority: "0.9" },
    { loc: `${config.publicBaseUrl}/api/v1/health`, priority: "0.7" },
    { loc: `${config.publicBaseUrl}/feed/recent`, priority: "0.8" },
    { loc: `${config.publicBaseUrl}/feed.xml`, priority: "0.8" },
    ...FEATURED_BASE_TOKENS.map((t) => ({
      loc: `${config.publicBaseUrl}/token/${t.address}`,
      priority: "0.85",
    })),
  ];

  const entries = urls
    .map(
      (u) => `  <url>
    <loc>${u.loc}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>daily</changefreq>
    <priority>${u.priority}</priority>
  </url>`
    )
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries}
</urlset>
`;
}

export function buildMcpServerCard(config: AppConfig) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/server-card/v1.json",
    name: "baseguard-x402-oracle",
    displayName: config.agentName,
    version: config.agentVersion,
    description:
      `${CATALOG_PAID_ENDPOINT_COUNT} pay-per-call x402 APIs and 42 MCP tools across 10 networks: company intel, full due diligence, LLM chat, deep research with citations, structured scraping, market data, token risk and honeypot checks, wallet sanctions screening and MCP security evaluation. USDC settlement, no API key.`,
    homepage: config.publicBaseUrl,
    documentation: `${config.publicBaseUrl}/llms.txt`,
    transport: {
      type: "streamable-http",
      endpoint: `${config.publicBaseUrl}/mcp`,
    },
    authentication: {
      type: "x402",
      network: config.network,
      chainId: config.networkMeta.chainId,
      asset: config.networkMeta.usdcAddress,
      payTo: config.payTo,
      zeroApiKey: true,
    },
    tools: [
      { name: "get_oracle_status", priceUsd: "$0.00" },
      { name: "preview_token_audit", priceUsd: "$0.00" },
      { name: "audit_token_risk", priceUsd: config.priceUsd },
      { name: "wallet_compliance_check", priceUsd: config.compliancePriceUsd },
      { name: "deep_honeypot_audit", priceUsd: config.deepPriceUsd },
      { name: "batch_risk_audit", priceUsd: config.batchPriceUsd },
      { name: "tx_firewall", priceUsd: config.txFirewallPriceUsd },
      { name: "launch_radar", priceUsd: config.launchRadarPriceUsd },
      { name: "x402_trust_check", priceUsd: "$0.005" },
      { name: "clean_extract", priceUsd: "$0.005" },
      { name: "wallet_alpha_profile", priceUsd: config.walletAlphaPriceUsd },
      { name: "quick_vet", priceUsd: "$0.003" },
      { name: "base_gas_oracle", priceUsd: "$0.002" },
      { name: "url_phishing_check", priceUsd: "$0.005" },
      { name: "live_token_price", priceUsd: "$0.002" },
      { name: "prediction_market_odds", priceUsd: "$0.003" },
      { name: "basename_resolve", priceUsd: "$0.001" },
      { name: "dex_liquidity_quote", priceUsd: "$0.002" },
      { name: "whale_flow_signal", priceUsd: "$0.003" },
      { name: "arb_spread_scanner", priceUsd: config.arbSpreadScannerPriceUsd },
      { name: "web_extract_md", priceUsd: "$0.002" },
      { name: "base_rpc_read", priceUsd: "$0.001" },
      { name: "defi_yield_radar", priceUsd: "$0.004" },
      { name: "arb_simulate", priceUsd: "$0.001" },
      { name: "mcp_security_eval", priceUsd: MCP_SECURITY_EVAL_PRICE_USD },
      { name: "pre_trade_bundle", priceUsd: "$0.006" },
      { name: "cex_arb_scanner", priceUsd: "$0.003" },
      { name: "perp_funding_radar", priceUsd: "$0.003" },
      { name: "polymarket_arb_detector", priceUsd: "$0.01" },
      { name: "perp_liquidation_radar", priceUsd: "$0.008" },
      { name: "mev_slippage_simulator", priceUsd: "$0.008" },
      { name: "smart_money_pnl", priceUsd: "$0.015" },
      { name: "crypto_catalyst_signal", priceUsd: "$0.008" },
      { name: "signed_compliance_certificate", priceUsd: "$0.05" },
      { name: "signed_price_attestation", priceUsd: "$0.05" },
      { name: "market_technical_signals", priceUsd: "$0.003" },
      { name: "crypto_macro_pulse", priceUsd: "$0.002" },
      { name: "solana_token_audit", priceUsd: "$0.004" },
      { name: "solana_newpairs_alpha", priceUsd: "$0.003" },
      { name: "agent_web_search", priceUsd: "$0.003" },
      { name: "pdf_to_markdown", priceUsd: "$0.003" },
      { name: "llm_chat", priceUsd: "$0.003" },
    ],
    toolCount: CATALOG_REMOTE_MCP_TOOL_COUNT,
    paidEndpointCount: CATALOG_PAID_ENDPOINT_COUNT,
  };
}
