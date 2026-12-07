import { z } from "zod";
import type { PaymentMiddlewareConfig } from "x402/types";
import type { ConsensusLayerId, ConsensusLayersIntel, WalletComplianceIntel } from "./threat-intel.js";

export const EvmAddressSchema = z
  .string()
  .trim()
  .regex(/^0x[a-fA-F0-9]{40}$/, "Must be a valid 20-byte hex EVM address (0x...)");

function withAliasField(targetKey: string, aliases: string[]) {
  return (raw: unknown) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return raw;
    const obj = { ...(raw as Record<string, unknown>) };
    if (obj[targetKey] === undefined) {
      for (const alias of aliases) {
        if (obj[alias] !== undefined) {
          obj[targetKey] = obj[alias];
          break;
        }
      }
    }
    return obj;
  };
}

export const TokenRiskAuditRequestSchema = z.preprocess(
  withAliasField("address", ["tokenAddress", "walletAddress", "token", "contractAddress"]),
  z.object({
    address: EvmAddressSchema,
    chain: z.enum(["base-sepolia", "base"]).optional(),
    includeBytecodeMetrics: z.boolean().optional().default(true),
  })
);

export type TokenRiskAuditRequest = z.infer<typeof TokenRiskAuditRequestSchema>;

export const BatchRiskAuditRequestSchema = z.preprocess(
  withAliasField("addresses", ["tokenAddresses", "tokens", "wallets"]),
  z.object({
    addresses: z
      .array(EvmAddressSchema)
      .min(1, "Provide at least 1 EVM address")
      .max(10, "Maximum 10 EVM addresses per batch request"),
    chain: z.enum(["base-sepolia", "base"]).optional(),
    includeBytecodeMetrics: z.boolean().optional().default(true),
  })
);

export type BatchRiskAuditRequest = z.infer<typeof BatchRiskAuditRequestSchema>;

export const TxFirewallRequestSchema = z.object({
  from: EvmAddressSchema.optional(),
  to: EvmAddressSchema,
  data: z
    .string()
    .trim()
    .regex(/^0x[a-fA-F0-9]*$/, "Must be valid 0x-prefixed hex calldata")
    .default("0x"),
  valueWei: z
    .string()
    .trim()
    .regex(/^\d+$/, "valueWei must be a non-negative integer string")
    .optional(),
  chain: z.enum(["base-sepolia", "base"]).optional(),
});

export type TxFirewallRequest = z.infer<typeof TxFirewallRequestSchema>;

export const LaunchRadarRequestSchema = z.object({
  limit: z.number().int().min(1).max(10).optional().default(5),
  minLiquidityUsd: z.number().min(0).max(100_000_000).optional().default(5000),
});

export type LaunchRadarRequest = z.infer<typeof LaunchRadarRequestSchema>;

export const X402TrustCheckRequestSchema = z.object({
  url: z.string().trim().url("Must be a valid http(s) URL"),
  method: z.enum(["GET", "POST"]).optional().default("POST"),
});

export type X402TrustCheckRequest = z.infer<typeof X402TrustCheckRequestSchema>;

export const CleanExtractRequestSchema = z.object({
  url: z.string().trim().url("Must be a valid http(s) URL"),
  maxChars: z.number().int().min(500).max(25_000).optional().default(8000),
});

export type CleanExtractRequest = z.infer<typeof CleanExtractRequestSchema>;

export const BaseGasOracleRequestSchema = z.object({
  chain: z.enum(["base-sepolia", "base"]).optional(),
});

export type BaseGasOracleRequest = z.infer<typeof BaseGasOracleRequestSchema>;

export const UrlPhishingRequestSchema = z.object({
  url: z.string().trim().url("Must be a valid http(s) URL"),
});

export type UrlPhishingRequest = z.infer<typeof UrlPhishingRequestSchema>;

export const PredictionOddsRequestSchema = z.object({
  query: z.string().trim().min(1).max(120).optional(),
  limit: z.number().int().min(1).max(10).optional().default(5),
});

export type PredictionOddsRequest = z.infer<typeof PredictionOddsRequestSchema>;

const BASENAME_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.base\.eth$/i;
const EVM_ADDR_REGEX = /^0x[a-fA-F0-9]{40}$/;

export const BasenameResolveRequestSchema = z.preprocess(
  withAliasField("query", ["name", "basename", "address", "walletAddress"]),
  z.object({
    query: z
      .string()
      .trim()
      .min(3)
      .max(255)
      .refine((val) => BASENAME_REGEX.test(val) || EVM_ADDR_REGEX.test(val), {
        message: "Must be a valid .base.eth basename (e.g. jesse.base.eth) or 40-hex 0x EVM address",
      }),
  })
);

export type BasenameResolveRequest = z.infer<typeof BasenameResolveRequestSchema>;

export const DexLiquidityQuoteRequestSchema = z.preprocess(
  withAliasField("tokenAddress", ["address", "token", "contractAddress"]),
  z.object({
    tokenAddress: EvmAddressSchema,
    tradeSizeUsd: z.number().min(1).max(10_000_000).optional().default(1000),
    chain: z.enum(["base-sepolia", "base"]).optional().default("base"),
  })
);

export type DexLiquidityQuoteRequest = z.infer<typeof DexLiquidityQuoteRequestSchema>;

export const WhaleFlowSignalRequestSchema = z.preprocess(
  withAliasField("tokenAddress", ["address", "token", "contractAddress"]),
  z.object({
    tokenAddress: EvmAddressSchema,
    chain: z.enum(["base-sepolia", "base"]).optional().default("base"),
  })
);

export type WhaleFlowSignalRequest = z.infer<typeof WhaleFlowSignalRequestSchema>;

export const ArbSpreadScannerRequestSchema = z.preprocess(
  withAliasField("tokenAddress", ["address", "token", "contractAddress"]),
  z.object({
    tokenAddress: EvmAddressSchema,
    tradeSizeUsd: z.number().min(100).max(1_000_000).optional().default(5000),
    chain: z.enum(["base-sepolia", "base"]).optional().default("base"),
  })
);

export type ArbSpreadScannerRequest = z.infer<typeof ArbSpreadScannerRequestSchema>;

export type RiskSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type RiskVerdict = "SAFE" | "CAUTION" | "HIGH_RISK" | "CRITICAL";
export type SignalRiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface RiskFinding {
  id: string;
  severity: RiskSeverity;
  category:
    | "PROXY"
    | "PRIVILEGE"
    | "OPCODE"
    | "ERC20"
    | "ACCOUNT_TYPE"
    | "LIQUIDITY"
    | "HONEYPOT"
    | "COMPLIANCE"
    | "FLASHLOAN_TRAP";
  title: string;
  detail: string;
  scoreImpact: number;
}

export interface LiquidityPoolSignal {
  dex: "uniswap-v2" | "aerodrome-v2";
  pairAddress: string;
  quoteSymbol: "WETH" | "USDC";
  quoteAddress: string;
  tokenReserveRaw: string;
  quoteReserveRaw: string;
  hasLiquidity: boolean;
}

export interface HoneypotAnalysis {
  isLikelyHoneypot: boolean;
  transferSimulationStatus: "PASSED" | "REVERTED" | "SKIPPED_NO_HOLDER" | "UNAVAILABLE";
  transferRevertReason: string | null;
  hasActiveLiquidityPool: boolean;
  liquidityPools: LiquidityPoolSignal[];
  ownerBalancePercent: number | null;
  burnedSupplyPercent: number | null;
}

export interface GasShieldSignal {
  revertProbability: number; // 0.01 to 0.99
  estimatedSavedGasUsd: number;
  blockFailedExecution: boolean;
  reason: string;
}

export interface MevAndFlashloanSignals {
  thinLiquidityTrap: boolean;
  poolImbalanceRisk: SignalRiskLevel;
  sandwichSlippageRisk: SignalRiskLevel;
  delegateCallRisk: boolean;
  callbackReentrancyRisk: boolean;
  flashloanManipulationRisk: boolean;
  recommendedMaxSlippageBps: number;
}

export interface OwnerJustification {
  costUsd: string;
  protectedAgainst: string[];
  humanReadableReason: string;
  attestationRef: string;
  roiContext: string;
}

export interface BillingMetadata {
  protocol: "x402";
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
  network: string;
  costUsd: string;
  latencyMs: number;
  payer: string | null;
  cacheHit?: boolean;
}

export interface TokenRiskAuditResult {
  schemaVersion: "1.0.0";
  deterministic: true;
  target: {
    address: string;
    chain: "base-sepolia" | "base";
    chainId: number;
    accountType: "SMART_CONTRACT" | "EOA";
  };
  risk: {
    score: number; // 0 (safest) to 100 (critical risk)
    verdict: RiskVerdict;
    confidenceScore: number; // 0.0 to 1.0
    recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
  };
  tokenMetadata: {
    isErc20Compliant: boolean;
    name: string | null;
    symbol: string | null;
    decimals: number | null;
    totalSupply: string | null;
    owner: string | null;
  };
  securitySignals: {
    isUpgradeableProxy: boolean;
    eip1967Implementation: string | null;
    eip1967Admin: string | null;
    implementationScanned: boolean;
    implementationBytecodeSizeBytes: number | null;
    hasSelfDestructOpcode: boolean;
    hasDelegateCallOpcode: boolean;
    detectedPrivilegedSelectors: string[];
    bytecodeSizeBytes: number;
    bytecodeHash: string | null;
  };
  gasShield: GasShieldSignal;
  mevAndFlashloanSignals: MevAndFlashloanSignals;
  findings: RiskFinding[];
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    auditedAt: string;
    blockNumber: string | null;
  };
  ownerJustification: OwnerJustification;
  billing: BillingMetadata;
}

export interface DeepHoneypotAuditResult extends TokenRiskAuditResult {
  tier: "deep-honeypot";
  honeypotAnalysis: HoneypotAnalysis;
  consensusLayers?: ConsensusLayersIntel;
}

export interface WalletComplianceResult {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "wallet-compliance";
  target: {
    address: string;
    chain: "base-sepolia" | "base";
    chainId: number;
  };
  compliance: {
    score: number;
    verdict: RiskVerdict;
    recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
    isSanctioned: boolean;
    riskFlags: string[];
    details: WalletComplianceIntel["details"];
    consensusLayersSucceeded: ConsensusLayerId[];
  };
  findings: RiskFinding[];
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    auditedAt: string;
  };
  ownerJustification: OwnerJustification;
  billing: BillingMetadata;
}

export interface BatchRiskAuditResult {
  schemaVersion: "1.0.0";
  deterministic: true;
  tier: "batch-audit";
  chain: "base-sepolia" | "base";
  summary: {
    totalAudited: number;
    safeCount: number;
    cautionCount: number;
    highRiskCount: number;
    criticalCount: number;
    cacheHits: number;
  };
  results: TokenRiskAuditResult[];
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    auditedAt: string;
  };
  ownerJustification: OwnerJustification;
  billing: BillingMetadata;
}

export const PAID_ENDPOINT_PATH = "/api/v1/token-risk-audit";
export const DEEP_ENDPOINT_PATH = "/api/v1/deep-honeypot-audit";
export const BATCH_ENDPOINT_PATH = "/api/v1/batch-risk-audit";
export const COMPLIANCE_ENDPOINT_PATH = "/api/v1/wallet-compliance-check";
export const TX_FIREWALL_PATH = "/api/v1/tx-firewall";
export const LAUNCH_RADAR_PATH = "/api/v1/launch-radar";
export const X402_TRUST_PATH = "/api/v1/x402-trust-check";
export const CLEAN_EXTRACT_PATH = "/api/v1/clean-extract";
export const WALLET_ALPHA_PATH = "/api/v1/wallet-alpha-profile";
export const QUICK_VET_PATH = "/api/v1/quick-vet";
export const BASE_GAS_ORACLE_PATH = "/api/v1/base-gas-oracle";
export const URL_PHISHING_PATH = "/api/v1/url-phishing-check";
export const LIVE_TOKEN_PRICE_PATH = "/api/v1/live-token-price";
export const PREDICTION_ODDS_PATH = "/api/v1/prediction-market-odds";
export const BASENAME_RESOLVE_PATH = "/api/v1/basename-resolve";
export const DEX_LIQUIDITY_QUOTE_PATH = "/api/v1/dex-liquidity-quote";
export const WHALE_FLOW_SIGNAL_PATH = "/api/v1/whale-flow-signal";
export const ARB_SPREAD_SCANNER_PATH = "/api/v1/arb-spread-scanner";

export const ARB_SPREAD_SCANNER_DESCRIPTION =
  "Cross-DEX Base arbitrage spread scanner & permissionless Morpho Blue 0%-fee flashloan execution blueprint ($0.003 USDC via x402 or ETH/WETH). Compares active Base DEX pools (>= $5k liquidity), computes net spread & profit after DEX fees, slippage, and L2 gas, and returns an atomic 85%/15% profit-share executor blueprint with 12s hot caching and Paid-on-Proof 503 protection.";

export const BASENAME_RESOLVE_DESCRIPTION =
  "Ultra-cheap on-chain Base ENS (.base.eth) forward and reverse resolver ($0.001 USDC via x402 or ETH/WETH). Queries Base Mainnet L2Resolver via direct eth_call with 300s hot caching and SHA-256 attestation. Try free sample: GET https://baseguard.xyz/api/v1/samples.";
export const DEX_LIQUIDITY_QUOTE_DESCRIPTION =
  "High-frequency Base DEX liquidity depth, constant-product slippage (bps), price impact %, and execution risk quote ($0.002 USDC via x402 or ETH/WETH). Returns maxRecommendedTradeUsd and pool depth with 15s hot caching and Paid-on-Proof 503 protection.";
export const WHALE_FLOW_SIGNAL_DESCRIPTION =
  "Real-time Base token buy/sell order-flow pressure, volume-to-liquidity velocity, and whale accumulation/distribution signal ($0.003 USDC via x402 or ETH/WETH). Returns 5m/1h/24h tx counts, momentum, and 0-100 whaleActivityScore with 20s hot caching.";
export const LIVE_TOKEN_PRICE_DESCRIPTION =
  "Real-time Base token USD price, 24h change, 24h volume, and deepest DEX pool liquidity ($0.002 USDC via x402 or ETH/WETH). Built for high-frequency trading, portfolio, and arbitrage bots. Try free sample: GET https://baseguard.xyz/api/v1/samples.";
export const PREDICTION_ODDS_DESCRIPTION =
  "Live prediction market probabilities, yes/no implied odds, 24h volume, and liquidity search ($0.003 USDC via x402 or ETH/WETH). Built for news, forecasting, and autonomous trading agents with SHA-256 attestation.";

export const QUICK_VET_DESCRIPTION =
  "Ultra-fast micro-priced Base token pre-trade gate ($0.003 USDC via x402 or ETH/WETH). Returns instant ALLOW/CAUTION/BLOCK verdict, 0-100 structural risk score, EIP-1967 proxy flag, and SHA-256 attestation. Try free real sample: GET https://baseguard.xyz/api/v1/samples.";
export const BASE_GAS_ORACLE_DESCRIPTION =
  "Live Base Mainnet EIP-1559 gas fee & execution cost oracle ($0.002 USDC via x402 or ETH/WETH). Returns real-time block baseFee, recommended maxFeePerGas/maxPriorityFeePerGas, and USD cost estimates for ERC-20 transfers and DEX swaps. Try free real sample: GET https://baseguard.xyz/api/v1/samples.";
export const URL_PHISHING_DESCRIPTION =
  "SSRF-hardened Web3 dApp & URL phishing/drainer verifier ($0.005 USDC via x402 or ETH/WETH). Checks HTTPS/HSTS/CSP headers, punycode/lookalike Web3 brand spoofing, and wallet-drainer HTML script patterns with SHA-256 attestation. Try free real sample: GET https://baseguard.xyz/api/v1/samples.";
export const TX_FIREWALL_DESCRIPTION =
  "Pre-sign transaction calldata & approval drainer firewall on Base ($0.02 USDC via x402 or ETH/WETH). Decodes approve/setApprovalForAll/permit/transferFrom, flags MAX_UINT256 unlimited approvals, screens spenders via L6 Threat Consensus, and runs live eth_call revert simulation. Try free real sample: GET https://baseguard.xyz/api/v1/samples.";
export const LAUNCH_RADAR_DESCRIPTION =
  "Live Base new token safety radar ($0.05 USDC via x402 or ETH/WETH). Returns liquidity-filtered active Base launches with flashloan trap screening and safety verdicts for sniper and trading agents.";
export const X402_TRUST_DESCRIPTION =
  "Third-party x402 endpoint trust & compliance verifier ($0.005 USDC via x402 or ETH/WETH). Probes SSRF-safe public URLs for HTTP 402 x402 schema validity, latency, and payTo wallet sanctions screening before your agent sends funds.";
export const CLEAN_EXTRACT_DESCRIPTION =
  "Token-saving SSRF-safe HTML-to-clean-text web extractor ($0.005 USDC via x402 or ETH/WETH). Strips scripts, styles, SVGs, and boilerplate, returning clean LLM-ready text, prompt-injection screening, and exact token savings telemetry.";
export const WALLET_ALPHA_DESCRIPTION =
  "Base smart-money, whale, and smart-account wallet profiler ($0.03 USDC via x402 or ETH/WETH). Returns live ETH/USDC balances, outbound nonce, contract detection, walletTier classification, and sanctions flags.";

export const COMPLIANCE_ENDPOINT_DESCRIPTION =
  "Real-time OFAC sanctions, cybercrime, money-laundering, phishing, mixer, and malicious-contract-deployer screening via BaseGuard L6_THREAT_CONSENSUS on Base ($0.02 USDC via x402 or Native ETH/WETH via X-PAYMENT-ETH-TX). Returns SHA-256 attestation and ownerJustification CFO receipt.";
export const PAID_ENDPOINT_DESCRIPTION =
  "Deterministic pre-execution risk & gas-shield audit on Base ($0.01 USDC via x402 or ETH/WETH via X-PAYMENT-ETH-TX). Runs L1_BYTECODE_VM + L2_PROXY_IMPL (EIP-1967 implementation scan, SELFDESTRUCT/DELEGATECALL, privileged selectors, gasShield revert probability, mevAndFlashloanSignals) with SHA-256 attestation and ownerJustification receipt.";
export const DEEP_ENDPOINT_DESCRIPTION =
  "Institutional 6-layer pre-trade sniper, MEV & flashloan audit on Base ($0.05 USDC via x402 or ETH/WETH via X-PAYMENT-ETH-TX). Runs BaseGuard 6-Layer Proprietary Consensus Engine (L1_BYTECODE_VM, L2_PROXY_IMPL, L3_EVM_SIMULATION, L4_MEV_LIQUIDITY, L5_DEPLOYER_GRAPH, L6_THREAT_CONSENSUS) returning gasShield, mevAndFlashloanSignals, consensusLayers, SHA-256 attestation, and ownerJustification receipt.";
export const BATCH_ENDPOINT_DESCRIPTION =
  "High-throughput parallel batch pre-execution risk & gas-shield audit for up to 10 Base contracts in one x402 call ($0.08 USDC — 20% discount vs individual calls, or ETH/WETH via X-PAYMENT-ETH-TX). Built for sniper, MEV, and arbitrage bots needing <30ms cached verdicts with SHA-256 attestation.";

export const BATCH_ENDPOINT_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    addresses: {
      type: "array",
      required: true,
      description: "Array of 1 to 10 target EVM smart contract or ERC-20 token addresses on Base.",
      example: [
        "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "0x4200000000000000000000000000000000000006",
      ],
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network to inspect. Defaults to the server's active X402_NETWORK.",
    },
    includeBytecodeMetrics: {
      type: "boolean",
      required: false,
      description: "Include bytecode size and SHA-256 bytecode hash in each item (default: true).",
    },
  },
};

export const PAID_ENDPOINT_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    address: {
      type: "string",
      required: true,
      description: "Target EVM smart contract or ERC-20 token address on Base (0x-prefixed 40 hex chars).",
      example: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network to inspect. Defaults to the server's active X402_NETWORK.",
    },
    includeBytecodeMetrics: {
      type: "boolean",
      required: false,
      description: "Include bytecode size and SHA-256 bytecode hash in the response (default: true).",
    },
  },
};

export const TX_FIREWALL_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    from: {
      type: "string",
      required: false,
      description: "Optional sender wallet address for live eth_call pre-execution revert simulation.",
    },
    to: {
      type: "string",
      required: true,
      description: "Target contract or recipient address (0x-prefixed 40 hex chars).",
      example: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    data: {
      type: "string",
      required: true,
      description: "0x-prefixed hex calldata to inspect for drainer approvals and revert simulation.",
      example: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    },
    valueWei: {
      type: "string",
      required: false,
      description: "Optional ETH value in wei as a decimal string.",
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network (default: base).",
    },
  },
};

export const LAUNCH_RADAR_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    limit: {
      type: "number",
      required: false,
      description: "Maximum number of screened Base tokens to return (1-10, default: 5).",
      example: 5,
    },
    minLiquidityUsd: {
      type: "number",
      required: false,
      description: "Minimum USD pool liquidity filter (default: 5000).",
      example: 5000,
    },
  },
};

export const X402_TRUST_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    url: {
      type: "string",
      required: true,
      description: "Public http(s) URL of the third-party x402 endpoint to verify.",
      example: "https://baseguard.xyz/api/v1/token-risk-audit",
    },
    method: {
      type: "string",
      required: false,
      enum: ["GET", "POST"],
      description: "HTTP method to probe (default: POST).",
    },
  },
};

export const CLEAN_EXTRACT_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    url: {
      type: "string",
      required: true,
      description: "Public http(s) URL to extract clean LLM-ready text from.",
      example: "https://baseguard.xyz/docs",
    },
    maxChars: {
      type: "number",
      required: false,
      description: "Maximum characters to return (500-25000, default: 8000).",
      example: 8000,
    },
  },
};

export const BASE_GAS_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network (default: base).",
    },
  },
};

export const URL_PHISHING_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    url: {
      type: "string",
      required: true,
      description: "Public http(s) dApp or website URL to screen for phishing and wallet-drainer patterns.",
      example: "https://baseguard.xyz",
    },
  },
};

export const PREDICTION_ODDS_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    query: {
      type: "string",
      required: false,
      description: "Optional keyword filter (e.g. 'bitcoin', 'ethereum', 'fed', 'election'). Omit for top active markets by 24h volume.",
      example: "bitcoin",
    },
    limit: {
      type: "number",
      required: false,
      description: "Maximum active markets to return (1-10, default: 5).",
      example: 5,
    },
  },
};

export const BASENAME_RESOLVE_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    query: {
      type: "string",
      required: true,
      description: "A .base.eth basename (e.g. 'jesse.base.eth') for forward lookup or a 0x... 40-hex EVM address for reverse lookup.",
      example: "jesse.base.eth",
    },
  },
};

export const DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    tokenAddress: {
      type: "string",
      required: true,
      description: "Target Base ERC-20 token contract address (0x-prefixed 40 hex chars).",
      example: "0x4200000000000000000000000000000000000006",
    },
    tradeSizeUsd: {
      type: "number",
      required: false,
      description: "Simulated USD trade size for slippage & price-impact estimation (1 to 10,000,000, default: 1000).",
      example: 1000,
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network (default: base).",
    },
  },
};

export const WHALE_FLOW_SIGNAL_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    tokenAddress: {
      type: "string",
      required: true,
      description: "Target Base ERC-20 token contract address (0x-prefixed 40 hex chars).",
      example: "0x4200000000000000000000000000000000000006",
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network (default: base).",
    },
  },
};

export const ARB_SPREAD_SCANNER_INPUT_SCHEMA: NonNullable<PaymentMiddlewareConfig["inputSchema"]> = {
  bodyType: "json",
  bodyFields: {
    tokenAddress: {
      type: "string",
      required: true,
      description: "Target Base ERC-20 token contract address to scan across active Base DEX pools (0x-prefixed 40 hex chars).",
      example: "0x4200000000000000000000000000000000000006",
    },
    tradeSizeUsd: {
      type: "number",
      required: false,
      description: "Simulated flashloan/arbitrage trade size in USD (100 to 1,000,000, default: 5000).",
      example: 5000,
    },
    chain: {
      type: "string",
      required: false,
      enum: ["base-sepolia", "base"],
      description: "Target Base network (default: base).",
    },
  },
};

const OWNER_JUSTIFICATION_SCHEMA = {
  type: "object",
  required: ["costUsd", "protectedAgainst", "humanReadableReason", "attestationRef", "roiContext"],
  properties: {
    costUsd: { type: "string" },
    protectedAgainst: { type: "array", items: { type: "string" } },
    humanReadableReason: { type: "string" },
    attestationRef: { type: "string" },
    roiContext: { type: "string" },
  },
};

const GAS_SHIELD_SCHEMA = {
  type: "object",
  required: ["revertProbability", "estimatedSavedGasUsd", "blockFailedExecution", "reason"],
  properties: {
    revertProbability: { type: "number", minimum: 0, maximum: 1 },
    estimatedSavedGasUsd: { type: "number", minimum: 0 },
    blockFailedExecution: { type: "boolean" },
    reason: { type: "string" },
  },
};

const MEV_FLASHLOAN_SCHEMA = {
  type: "object",
  required: [
    "thinLiquidityTrap",
    "poolImbalanceRisk",
    "sandwichSlippageRisk",
    "delegateCallRisk",
    "callbackReentrancyRisk",
    "flashloanManipulationRisk",
    "recommendedMaxSlippageBps",
  ],
  properties: {
    thinLiquidityTrap: { type: "boolean" },
    poolImbalanceRisk: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
    sandwichSlippageRisk: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
    delegateCallRisk: { type: "boolean" },
    callbackReentrancyRisk: { type: "boolean" },
    flashloanManipulationRisk: { type: "boolean" },
    recommendedMaxSlippageBps: { type: "number" },
  },
};

export const PAID_ENDPOINT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: [
    "schemaVersion",
    "deterministic",
    "target",
    "risk",
    "tokenMetadata",
    "securitySignals",
    "gasShield",
    "mevAndFlashloanSignals",
    "findings",
    "attestation",
    "ownerJustification",
    "billing",
  ],
  properties: {
    schemaVersion: { type: "string", enum: ["1.0.0"] },
    deterministic: { type: "boolean", const: true },
    target: {
      type: "object",
      properties: {
        address: { type: "string" },
        chain: { type: "string", enum: ["base-sepolia", "base"] },
        chainId: { type: "number" },
        accountType: { type: "string", enum: ["SMART_CONTRACT", "EOA"] },
      },
    },
    risk: {
      type: "object",
      properties: {
        score: { type: "number", minimum: 0, maximum: 100 },
        verdict: { type: "string", enum: ["SAFE", "CAUTION", "HIGH_RISK", "CRITICAL"] },
        confidenceScore: { type: "number", minimum: 0, maximum: 1 },
        recommendedAction: { type: "string", enum: ["ALLOW", "REQUIRE_MANUAL_REVIEW", "BLOCK"] },
      },
    },
    tokenMetadata: {
      type: "object",
      properties: {
        isErc20Compliant: { type: "boolean" },
        name: { type: ["string", "null"] },
        symbol: { type: ["string", "null"] },
        decimals: { type: ["number", "null"] },
        totalSupply: { type: ["string", "null"] },
        owner: { type: ["string", "null"] },
      },
    },
    securitySignals: {
      type: "object",
      properties: {
        isUpgradeableProxy: { type: "boolean" },
        eip1967Implementation: { type: ["string", "null"] },
        eip1967Admin: { type: ["string", "null"] },
        implementationScanned: { type: "boolean" },
        implementationBytecodeSizeBytes: { type: ["number", "null"] },
        hasSelfDestructOpcode: { type: "boolean" },
        hasDelegateCallOpcode: { type: "boolean" },
        detectedPrivilegedSelectors: { type: "array", items: { type: "string" } },
        bytecodeSizeBytes: { type: "number" },
        bytecodeHash: { type: ["string", "null"] },
      },
    },
    gasShield: GAS_SHIELD_SCHEMA,
    mevAndFlashloanSignals: MEV_FLASHLOAN_SCHEMA,
    findings: {
      type: "array",
      items: {
        type: "object",
        properties: {
          id: { type: "string" },
          severity: { type: "string", enum: ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] },
          category: { type: "string" },
          title: { type: "string" },
          detail: { type: "string" },
          scoreImpact: { type: "number" },
        },
      },
    },
    attestation: {
      type: "object",
      properties: {
        algorithm: { type: "string", const: "sha256" },
        payloadHash: { type: "string" },
        auditedAt: { type: "string", format: "date-time" },
        blockNumber: { type: ["string", "null"] },
      },
    },
    ownerJustification: OWNER_JUSTIFICATION_SCHEMA,
    billing: {
      type: "object",
      properties: {
        protocol: { type: "string", const: "x402" },
        paymentRail: { type: "string", enum: ["x402-usdc", "eth-tx", "weth-tx"] },
        network: { type: "string" },
        costUsd: { type: "string" },
        latencyMs: { type: "number" },
        payer: { type: ["string", "null"] },
      },
    },
  },
};

export const DEEP_ENDPOINT_OUTPUT_SCHEMA: Record<string, unknown> = {
  ...PAID_ENDPOINT_OUTPUT_SCHEMA,
  required: [
    ...(PAID_ENDPOINT_OUTPUT_SCHEMA.required as string[]),
    "tier",
    "honeypotAnalysis",
  ],
  properties: {
    ...(PAID_ENDPOINT_OUTPUT_SCHEMA.properties as Record<string, unknown>),
    tier: { type: "string", enum: ["deep-honeypot"] },
    honeypotAnalysis: {
      type: "object",
      properties: {
        isLikelyHoneypot: { type: "boolean" },
        transferSimulationStatus: {
          type: "string",
          enum: ["PASSED", "REVERTED", "SKIPPED_NO_HOLDER", "UNAVAILABLE"],
        },
        transferRevertReason: { type: ["string", "null"] },
        hasActiveLiquidityPool: { type: "boolean" },
        liquidityPools: { type: "array", items: { type: "object" } },
        ownerBalancePercent: { type: ["number", "null"] },
        burnedSupplyPercent: { type: ["number", "null"] },
      },
    },
    consensusLayers: {
      type: "object",
      properties: {
        engine: { type: "string" },
        layersQueried: { type: "array", items: { type: "string" } },
        layersSucceeded: { type: "array", items: { type: "string" } },
        contractTelemetry: { type: ["object", "null"] },
        swapSimulation: { type: ["object", "null"] },
        liquidityTelemetry: { type: ["object", "null"] },
        deployerGraph: { type: ["object", "null"] },
      },
    },
  },
};

export const BATCH_ENDPOINT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: [
    "schemaVersion",
    "deterministic",
    "tier",
    "chain",
    "summary",
    "results",
    "attestation",
    "ownerJustification",
    "billing",
  ],
  properties: {
    schemaVersion: { type: "string", enum: ["1.0.0"] },
    deterministic: { type: "boolean", const: true },
    tier: { type: "string", enum: ["batch-audit"] },
    chain: { type: "string", enum: ["base-sepolia", "base"] },
    summary: {
      type: "object",
      properties: {
        totalAudited: { type: "number" },
        safeCount: { type: "number" },
        cautionCount: { type: "number" },
        highRiskCount: { type: "number" },
        criticalCount: { type: "number" },
        cacheHits: { type: "number" },
      },
    },
    results: { type: "array", items: PAID_ENDPOINT_OUTPUT_SCHEMA },
    attestation: {
      type: "object",
      properties: {
        algorithm: { type: "string", const: "sha256" },
        payloadHash: { type: "string" },
        auditedAt: { type: "string", format: "date-time" },
      },
    },
    ownerJustification: OWNER_JUSTIFICATION_SCHEMA,
    billing: {
      type: "object",
      properties: {
        protocol: { type: "string", const: "x402" },
        paymentRail: { type: "string", enum: ["x402-usdc", "eth-tx", "weth-tx"] },
        network: { type: "string" },
        costUsd: { type: "string" },
        latencyMs: { type: "number" },
        payer: { type: ["string", "null"] },
      },
    },
  },
};
