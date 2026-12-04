import { z } from "zod";
import type { PaymentMiddlewareConfig } from "x402/types";

export const EvmAddressSchema = z
  .string()
  .trim()
  .regex(/^0x[a-fA-F0-9]{40}$/, "Must be a valid 20-byte hex EVM address (0x...)");

export const TokenRiskAuditRequestSchema = z.object({
  address: EvmAddressSchema,
  chain: z.enum(["base-sepolia", "base"]).optional(),
  includeBytecodeMetrics: z.boolean().optional().default(true),
});

export type TokenRiskAuditRequest = z.infer<typeof TokenRiskAuditRequestSchema>;

export const BatchRiskAuditRequestSchema = z.object({
  addresses: z
    .array(EvmAddressSchema)
    .min(1, "Provide at least 1 EVM address")
    .max(10, "Maximum 10 EVM addresses per batch request"),
  chain: z.enum(["base-sepolia", "base"]).optional(),
  includeBytecodeMetrics: z.boolean().optional().default(true),
});

export type BatchRiskAuditRequest = z.infer<typeof BatchRiskAuditRequestSchema>;

export type RiskSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type RiskVerdict = "SAFE" | "CAUTION" | "HIGH_RISK" | "CRITICAL";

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
  findings: RiskFinding[];
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    auditedAt: string;
    blockNumber: string | null;
  };
  billing: {
    protocol: "x402";
    network: string;
    costUsd: string;
    latencyMs: number;
    payer: string | null;
    cacheHit?: boolean;
  };
}

export interface DeepHoneypotAuditResult extends TokenRiskAuditResult {
  tier: "deep-honeypot";
  honeypotAnalysis: HoneypotAnalysis;
  externalIntel?: import("./threat-intel.js").ExternalTokenIntel;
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
    details: import("./threat-intel.js").WalletComplianceIntel["details"];
    sourcesSucceeded: string[];
  };
  findings: RiskFinding[];
  attestation: {
    algorithm: "sha256";
    payloadHash: string;
    auditedAt: string;
  };
  billing: {
    protocol: "x402";
    network: string;
    costUsd: string;
    latencyMs: number;
    payer: string | null;
  };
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
  billing: {
    protocol: "x402";
    network: string;
    costUsd: string;
    latencyMs: number;
    payer: string | null;
  };
}

export const PAID_ENDPOINT_PATH = "/api/v1/token-risk-audit";
export const DEEP_ENDPOINT_PATH = "/api/v1/deep-honeypot-audit";
export const BATCH_ENDPOINT_PATH = "/api/v1/batch-risk-audit";
export const COMPLIANCE_ENDPOINT_PATH = "/api/v1/wallet-compliance-check";
export const COMPLIANCE_ENDPOINT_DESCRIPTION =
  "Real-time OFAC sanctions, cybercrime, money-laundering, phishing, mixer, and malicious-contract-deployer screening for any EVM wallet address on Base ($0.02 USDC via x402). Prevents AI agents from interacting with sanctioned or compromised counterparties.";
export const PAID_ENDPOINT_DESCRIPTION =
  "Deterministic pre-execution on-chain token & smart contract security risk audit on Base. Inspects live EVM bytecode (including EIP-1967 proxy implementation bytecode), dangerous opcodes (SELFDESTRUCT/DELEGATECALL), privileged selectors (mint/pause/blacklist/tax), and ERC-20 metadata to return a guaranteed JSON risk verdict (0-100) with SHA-256 attestation before an AI agent executes a swap or transfer.";
export const DEEP_ENDPOINT_DESCRIPTION =
  "Deep pre-trade sniper & security audit on Base ($0.05 USDC). Combines live EVM bytecode + EIP-1967 proxy implementation scan, Uniswap V2 & Aerodrome pool reserves, eth_call transfer honeypot simulation, GoPlus Labs + Honeypot.is v2 buy/sell tax simulation, DexScreener USD liquidity & flashloan trap detection, AND deployer rug-pull history + top-10 insider/bundle concentration + LP lock % with SHA-256 attestation.";
export const BATCH_ENDPOINT_DESCRIPTION =
  "High-throughput parallel batch risk audit for up to 10 Base tokens/contracts in a single x402 call ($0.08 USDC — 20% discount vs individual calls). Built for sniper, portfolio, and scanning AI agents needing <100ms cached parallel verdicts with SHA-256 attestation.";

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

export const PAID_ENDPOINT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: [
    "schemaVersion",
    "deterministic",
    "target",
    "risk",
    "tokenMetadata",
    "securitySignals",
    "findings",
    "attestation",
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
    billing: {
      type: "object",
      properties: {
        protocol: { type: "string", const: "x402" },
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
  },
};

export const BATCH_ENDPOINT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  required: ["schemaVersion", "deterministic", "tier", "chain", "summary", "results", "attestation", "billing"],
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
    billing: {
      type: "object",
      properties: {
        protocol: { type: "string", const: "x402" },
        network: { type: "string" },
        costUsd: { type: "string" },
        latencyMs: { type: "number" },
        payer: { type: ["string", "null"] },
      },
    },
  },
};
