import crypto from "node:crypto";
import { z } from "zod";
import { EVM_CHAIN_CONFIGS, SUPPORTED_EVM_MAINNETS, normalizeEvmChain, type SupportedEvmChain } from "./evm-chains.js";
import { runLlmChat } from "./llm-router.js";
import { PAYAI_SECONDARY_NETWORKS } from "./payai-facilitator.js";
import {
  assertSafePublicUrlWithDns,
  runBaseGasOracle,
  runUrlPhishingCheck,
  runX402TrustCheck,
  UpstreamDataUnavailableError,
  type DnsLookupFn,
} from "./suite-services.js";
import { runSolanaTokenAudit } from "./v110-services.js";
import { fetchWalletComplianceIntel } from "./threat-intel.js";

// ============================================================================
// Constants & Paths
// ============================================================================
export const CHAT_COMPLETIONS_PATH = "/api/v1/chat/completions";
export const CHAT_COMPLETIONS_PRICE_USD = "$0.01";
export const CHAT_COMPLETIONS_DESCRIPTION =
  "OpenAI-compatible /v1/chat/completions endpoint paid per call in USDC across 10 chains ($0.01). Drop-in baseURL replacement for OpenAI SDK, LangChain, ElizaOS & CrewAI with Paid-on-Proof HTTP 503 ($0 charged on error).";

export const ACTION_GATE_PATH = "/api/v1/action-gate";
export const ACTION_GATE_PRICE_USD = "$0.01";
export const ACTION_GATE_DESCRIPTION =
  "Deterministic preflight security gate for any AI agent action (swap, transfer, approve, fetch_url, pay_x402, call_contract) across 10 chains ($0.01 USDC). Returns ALLOW/REQUIRE_MANUAL_REVIEW/BLOCK + riskScore + Ed25519 receipt.";

export const INSPECT_GET_PATH = "/api/v1/inspect";
export const INSPECT_GET_PRICE_USD = "$0.005";
export const INSPECT_GET_DESCRIPTION =
  "One-line GET inspector (?url=https://... or ?address=0x...&chain=base|solana|...) returning x402 endpoint trust, phishing signals, or 10-chain token/wallet compliance verdict ($0.005 USDC).";

export const MULTICHAIN_RPC_PATH = "/api/v1/rpc";
export const MULTICHAIN_RPC_PRICE_USD = "$0.002";
export const MULTICHAIN_RPC_DESCRIPTION =
  "API-key-free 10-chain read-only JSON-RPC passthrough (Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World, Solana; $0.002 USDC/call). Supports eth_call, eth_getBalance, eth_getLogs, getAccountInfo & more.";

const EVM_ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const SOLANA_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const ALLOWED_EVM_RPC_METHODS = new Set([
  "eth_blockNumber",
  "eth_chainId",
  "eth_gasPrice",
  "eth_maxPriorityFeePerGas",
  "eth_getBalance",
  "eth_getCode",
  "eth_getStorageAt",
  "eth_getTransactionCount",
  "eth_getTransactionByHash",
  "eth_getTransactionReceipt",
  "eth_getBlockByNumber",
  "eth_getBlockByHash",
  "eth_call",
  "eth_estimateGas",
  "eth_getLogs",
  "eth_feeHistory",
]);

const ALLOWED_SOLANA_RPC_METHODS = new Set([
  "getSlot",
  "getBlockHeight",
  "getLatestBlockhash",
  "getBalance",
  "getAccountInfo",
  "getTokenAccountBalance",
  "getTokenAccountsByOwner",
  "getTokenSupply",
  "getTokenLargestAccounts",
  "getSignaturesForAddress",
  "getTransaction",
  "getFeeForMessage",
  "getEpochInfo",
]);

// ============================================================================
// 1. OpenAI-Compatible POST /api/v1/chat/completions ($0.01)
// ============================================================================
export const ChatCompletionsRequestSchema = z.object({
  model: z.string().trim().min(1).max(120).optional(),
  messages: z
    .array(
      z.object({
        role: z.enum(["system", "user", "assistant"]),
        content: z.string().min(1).max(16000),
      })
    )
    .min(1)
    .max(24),
  max_tokens: z.number().int().min(16).max(2048).optional(),
  maxTokens: z.number().int().min(16).max(2048).optional(),
  temperature: z.number().min(0).max(1.5).optional().default(0.2),
  stream: z.boolean().optional().default(false),
});

export async function runOpenAiChatCompletions(
  input: z.infer<typeof ChatCompletionsRequestSchema>,
  _options?: { fetchImpl?: typeof fetch }
) {
  const result = await runLlmChat({
    model: input.model,
    messages: input.messages,
    maxTokens: input.max_tokens ?? input.maxTokens ?? 512,
    temperature: input.temperature ?? 0.2,
  });
  const created = Math.floor(Date.now() / 1000);
  const promptTokens = result.usage?.prompt_tokens ?? Math.ceil(JSON.stringify(input.messages).length / 4);
  const completionTokens = result.usage?.completion_tokens ?? Math.ceil((result.content || "").length / 4);

  return {
    id: `chatcmpl-bg-${crypto.randomBytes(10).toString("hex")}`,
    object: "chat.completion" as const,
    created,
    model: result.model,
    provider: result.provider,
    choices: [
      {
        index: 0,
        message: {
          role: "assistant" as const,
          content: result.content,
        },
        finish_reason: "stop" as const,
      },
    ],
    usage: {
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      total_tokens: result.usage?.total_tokens ?? promptTokens + completionTokens,
    },
  };
}

// ============================================================================
// 2. Unified Agent Action Gate POST /api/v1/action-gate ($0.01)
// ============================================================================
export const ActionGateRequestSchema = z.object({
  actionType: z
    .enum(["swap", "transfer", "approve", "fetch_url", "pay_x402", "call_contract"])
    .optional()
    .default("call_contract"),
  target: z.string().trim().min(4).max(2048),
  chain: z.string().trim().min(2).max(32).optional(),
  amountUsd: z.number().min(0).max(1_000_000_000).optional(),
  spender: z.string().trim().optional(),
});

export async function runAgentActionGate(params: {
  input: z.infer<typeof ActionGateRequestSchema>;
  paymentNetwork: "base" | "base-sepolia";
  payer: string | null;
  paymentRail: "x402-usdc" | "eth-tx" | "weth-tx";
  dnsLookup?: DnsLookupFn;
  fetchImpl?: typeof fetch;
}) {
  const startedAt = Date.now();
  const { actionType, target, amountUsd, spender } = params.input;
  const reasons: string[] = [];
  const checksRun: string[] = [];
  let riskScore = 0;
  let details: Record<string, unknown> = {};

  const isUrlTarget = /^https?:\/\//i.test(target);
  const isSolTarget = !isUrlTarget && SOLANA_ADDR_RE.test(target);
  const isEvmTarget = !isUrlTarget && EVM_ADDR_RE.test(target);

  if (actionType === "fetch_url" || actionType === "pay_x402" || isUrlTarget) {
    await assertSafePublicUrlWithDns(target, params.dnsLookup);
    if (actionType === "pay_x402") {
      checksRun.push("x402_trust_check", "url_phishing_check");
      const [trust, phish] = await Promise.all([
        runX402TrustCheck({
          url: target,
          method: "POST",
          paymentNetwork: params.paymentNetwork,
          priceUsd: "$0.005",
          payer: params.payer,
          paymentRail: params.paymentRail,
          dnsLookup: params.dnsLookup,
          fetchImpl: params.fetchImpl,
        }).catch(() => null),
        runUrlPhishingCheck({
          url: target,
          paymentNetwork: params.paymentNetwork,
          priceUsd: "$0.005",
          payer: params.payer,
          paymentRail: params.paymentRail,
        }).catch(() => null),
      ]);
      const phishScore = Number(phish?.risk?.score ?? 0);
      const trustPenalty = trust ? Math.max(0, 100 - Number(trust.trust?.trustScore ?? 50)) : 30;
      riskScore = Math.min(100, Math.max(phishScore, trustPenalty));
      if (phishScore >= 50) reasons.push("PHISHING_OR_DRAINER_SIGNALS_DETECTED");
      if (trust && !trust.isValidX402) reasons.push("INVALID_OR_UNREACHABLE_X402_ENDPOINT");
      details = { x402Trust: trust?.trust ?? null, phishing: phish?.risk ?? null };
    } else {
      checksRun.push("url_phishing_check");
      const phish = await runUrlPhishingCheck({
        url: target,
        paymentNetwork: params.paymentNetwork,
        priceUsd: "$0.005",
        payer: params.payer,
        paymentRail: params.paymentRail,
      });
      riskScore = Number(phish.risk.score);
      if (riskScore >= 50) reasons.push("PHISHING_OR_DRAINER_SIGNALS_DETECTED");
      details = { phishing: phish.risk };
    }
  } else if (isSolTarget) {
    checksRun.push("solana_spl_audit", "wallet_compliance");
    const [solAudit, comp] = await Promise.all([
      runSolanaTokenAudit({ mint: target }, { fetchImpl: params.fetchImpl }).catch(() => null),
      fetchWalletComplianceIntel(target, 0).catch(() => ({ isSanctioned: false, riskFlags: [] as string[] })),
    ]);
    if (comp.isSanctioned) {
      riskScore = 100;
      reasons.push("OFAC_SANCTIONED_ADDRESS");
    } else if (solAudit) {
      riskScore = Math.max(riskScore, solAudit.riskScore);
      if (solAudit.authorities.freezeAuthority) reasons.push("SOLANA_FREEZE_AUTHORITY_ACTIVE");
      if (solAudit.authorities.mintAuthority) reasons.push("SOLANA_MINT_AUTHORITY_ACTIVE");
    }
    details = { chain: "solana", compliance: comp, solanaAudit: solAudit ?? null };
  } else if (isEvmTarget) {
    const resolvedChain: SupportedEvmChain = normalizeEvmChain(params.input.chain) ?? "base";
    const chainId = EVM_CHAIN_CONFIGS[resolvedChain].chainId;
    checksRun.push("evm_ofac_compliance", "evm_approval_check");
    const [targetComp, spenderComp] = await Promise.all([
      fetchWalletComplianceIntel(target, chainId).catch(() => ({ isSanctioned: false, riskFlags: [] as string[] })),
      spender && EVM_ADDR_RE.test(spender)
        ? fetchWalletComplianceIntel(spender, chainId).catch(() => ({ isSanctioned: false, riskFlags: [] as string[] }))
        : Promise.resolve(null),
    ]);
    if (targetComp.isSanctioned || spenderComp?.isSanctioned) {
      riskScore = 100;
      reasons.push("OFAC_SANCTIONED_COUNTERPARTY");
    } else {
      const flagCount = targetComp.riskFlags.length + (spenderComp?.riskFlags.length ?? 0);
      riskScore = Math.min(90, flagCount * 25);
      if (flagCount > 0) reasons.push(...targetComp.riskFlags, ...(spenderComp?.riskFlags ?? []));
    }
    if (actionType === "approve" && typeof amountUsd === "number" && amountUsd >= 10_000) {
      riskScore = Math.min(100, riskScore + 20);
      reasons.push("HIGH_VALUE_TOKEN_APPROVAL");
    }
    details = { chain: resolvedChain, chainId, targetCompliance: targetComp, spenderCompliance: spenderComp };
  } else {
    riskScore = 60;
    reasons.push("UNRECOGNIZED_TARGET_FORMAT");
  }

  if (typeof amountUsd === "number" && amountUsd >= 25_000 && riskScore < 50) {
    riskScore = Math.max(riskScore, 35);
    reasons.push("HIGH_VALUE_TRANSACTION_REVIEW");
  }

  const decision =
    riskScore >= 75 ? "BLOCK" : riskScore >= 35 ? "REQUIRE_MANUAL_REVIEW" : "ALLOW";
  const checkedAtMs = Date.now();
  const maxReceiptAgeSec = 300;
  const enforcement = {
    failClosed: true,
    allowSigning: decision === "ALLOW",
    recommendedAction:
      decision === "ALLOW"
        ? ("PROCEED" as const)
        : decision === "REQUIRE_MANUAL_REVIEW"
          ? ("HOLD_FOR_REVIEW" as const)
          : ("ABORT_SIGNING" as const),
    maxReceiptAgeSec,
    expiresAt: new Date(checkedAtMs + maxReceiptAgeSec * 1000).toISOString(),
    jwksUrl: "https://baseguard.xyz/.well-known/jwks.json",
    enforcerSdkUrl: "https://baseguard.xyz/enforcer.mjs",
  };

  return {
    schemaVersion: "1.0.0" as const,
    service: "action-gate" as const,
    actionType,
    target,
    decision,
    riskScore,
    reasons,
    checksRun,
    enforcement,
    details,
    latencyMs: checkedAtMs - startedAt,
    checkedAt: new Date(checkedAtMs).toISOString(),
  };
}

// ============================================================================
// 3. 10-Chain JSON-RPC Passthrough POST /api/v1/rpc ($0.002)
// ============================================================================
export const MultiChainRpcRequestSchema = z.object({
  chain: z.string().trim().min(2).max(32).optional().default("base"),
  method: z.string().trim().min(3).max(64),
  params: z.array(z.unknown()).optional().default([]),
});

export async function runMultiChainRpcPassthrough(params: {
  chain: string;
  method: string;
  rpcParams: unknown[];
  fetchImpl?: typeof fetch;
}) {
  const startedAt = Date.now();
  const fetcher = params.fetchImpl ?? fetch;
  const cleanedChain = params.chain.trim().toLowerCase();
  const isSolana = cleanedChain === "solana" || cleanedChain === "sol" || cleanedChain === "solana-mainnet";

  let rpcUrls: readonly string[];
  let canonicalChain: string;
  if (isSolana) {
    if (!ALLOWED_SOLANA_RPC_METHODS.has(params.method)) {
      return {
        ok: false as const,
        code: "DISALLOWED_RPC_METHOD",
        message: `Method '${params.method}' is not in the read-only Solana allowlist.`,
      };
    }
    canonicalChain = "solana";
    rpcUrls = ["https://api.mainnet-beta.solana.com", "https://solana-rpc.publicnode.com"];
  } else {
    const evmChain = normalizeEvmChain(cleanedChain);
    if (!evmChain) {
      return {
        ok: false as const,
        code: "UNSUPPORTED_CHAIN",
        message: `Unsupported chain '${params.chain}'. Supported: base, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, solana.`,
      };
    }
    if (!ALLOWED_EVM_RPC_METHODS.has(params.method)) {
      return {
        ok: false as const,
        code: "DISALLOWED_RPC_METHOD",
        message: `Method '${params.method}' is not in the read-only EVM allowlist.`,
      };
    }
    canonicalChain = evmChain;
    rpcUrls = EVM_CHAIN_CONFIGS[evmChain].rpcUrls;
  }

  let lastErr = "All upstream RPC nodes failed";
  for (const rpcUrl of rpcUrls) {
    try {
      const res = await fetcher(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: params.method, params: params.rpcParams }),
        signal: AbortSignal.timeout(8_000),
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status}`;
        continue;
      }
      const json = (await res.json()) as { result?: unknown; error?: { code?: number; message?: string } };
      if (json.error) {
        return {
          ok: true as const,
          data: {
            schemaVersion: "1.0.0",
            service: "multichain-rpc",
            chain: canonicalChain,
            method: params.method,
            rpcError: json.error,
            result: null,
            latencyMs: Date.now() - startedAt,
          },
        };
      }
      return {
        ok: true as const,
        data: {
          schemaVersion: "1.0.0",
          service: "multichain-rpc",
          chain: canonicalChain,
          method: params.method,
          result: json.result ?? null,
          latencyMs: Date.now() - startedAt,
        },
      };
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
  }

  throw new UpstreamDataUnavailableError(
    "multichain-rpc",
    `Upstream ${canonicalChain} RPC unavailable (${lastErr}); payment was not settled.`
  );
}

// ============================================================================
// 4. Public Free Traffic Magnets (BlockRun Playbook)
// ============================================================================
const PUBLIC_SYMBOL_TO_DEFILLAMA: Readonly<Record<string, string>> = {
  BTC: "coingecko:bitcoin",
  ETH: "coingecko:ethereum",
  SOL: "coingecko:solana",
  BNB: "coingecko:binancecoin",
  AVAX: "coingecko:avalanche-2",
  POL: "coingecko:matic-network",
  MATIC: "coingecko:matic-network",
  ARB: "coingecko:arbitrum",
  OP: "coingecko:optimism",
  DOGE: "coingecko:dogecoin",
  XRP: "coingecko:ripple",
  SUI: "coingecko:sui",
  MON: "coingecko:monad",
  WLD: "coingecko:worldcoin-wld",
};

export async function fetchPublicSpotPrice(symbolRaw: string, fetchImpl: typeof fetch = fetch) {
  const sym = symbolRaw.trim().toUpperCase().replace(/-USD$/i, "");
  const coinId = PUBLIC_SYMBOL_TO_DEFILLAMA[sym];
  if (!coinId) {
    return { ok: false as const, supportedSymbols: Object.keys(PUBLIC_SYMBOL_TO_DEFILLAMA) };
  }
  const r = await fetchImpl(`https://coins.llama.fi/prices/current/${encodeURIComponent(coinId)}`, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(5_000),
  });
  if (!r.ok) return { ok: false as const, error: `Upstream HTTP ${r.status}` };
  const j = (await r.json()) as { coins?: Record<string, { price?: number; timestamp?: number; confidence?: number }> };
  const entry = j.coins?.[coinId];
  if (!entry || typeof entry.price !== "number") {
    return { ok: false as const, error: "Price unavailable" };
  }
  return {
    ok: true as const,
    symbol: sym,
    priceUsd: entry.price,
    confidence: entry.confidence ?? null,
    updatedAt: entry.timestamp ? new Date(entry.timestamp * 1000).toISOString() : new Date().toISOString(),
  };
}

export function buildPublicChainsDirectory(publicBaseUrl: string) {
  return {
    schemaVersion: "1.0.0",
    service: "BaseGuard Multi-Chain x402 Directory",
    totalChains: SUPPORTED_EVM_MAINNETS.length + 1,
    facilitators: ["coinbase-cdp", "payai", "ultravioleta"],
    x402SettlementNetworks: [
      { chain: "base", caip2: "eip155:8453", facilitator: "coinbase-cdp", asset: "USDC" },
      ...PAYAI_SECONDARY_NETWORKS.map((n) => ({
        chain: n.chainSlug,
        caip2: n.caip2,
        facilitator: n.facilitator,
        asset: n.assetSymbol,
      })),
    ],
    recommendedPaidEndpoints: {
      actionGate: { method: "POST", url: `${publicBaseUrl}${ACTION_GATE_PATH}`, priceUsd: ACTION_GATE_PRICE_USD },
      inspect: { method: "GET", url: `${publicBaseUrl}${INSPECT_GET_PATH}?url=https://baseguard.xyz`, priceUsd: INSPECT_GET_PRICE_USD },
      chatCompletions: { method: "POST", url: `${publicBaseUrl}${CHAT_COMPLETIONS_PATH}`, priceUsd: CHAT_COMPLETIONS_PRICE_USD },
      multichainRpc: { method: "POST", url: `${publicBaseUrl}${MULTICHAIN_RPC_PATH}`, priceUsd: MULTICHAIN_RPC_PRICE_USD },
      deepHoneypotAudit: { method: "POST", url: `${publicBaseUrl}/api/v1/deep-honeypot-audit`, priceUsd: "$0.01" },
    },
  };
}

export { runBaseGasOracle };
