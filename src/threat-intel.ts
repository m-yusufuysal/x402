/**
 * BaseGuard evidence layers — live telemetry collector (Base Mainnet 8453).
 *
 * Honest sourcing: L1/L2 and the 1-wei transfer simulation are BaseGuard's
 * own deterministic checks (see oracle.ts). The layers collected here are
 * third-party data, named as such in every output — vendor names are never
 * hidden or rebranded as proprietary:
 *  - L3_EVM_SIMULATION: Honeypot.is swap simulation (buy/sell tax, honeypot)
 *  - L4_MEV_LIQUIDITY: DexScreener pair liquidity/volume aggregation
 *  - L5_DEPLOYER_GRAPH: GoPlus creator/holder/LP data + Base RPC nonce /
 *    eth_getLogs funding sample (bounded graph, not full funding history).
 *    Blockscout returns Cloudflare 403 from datacenter IPs, Etherscan API
 *    V2 free tier excludes Base, Routescan does not support Base — all
 *    three verified live 2026-12-16, hence the RPC-log route.
 *  - L6_THREAT_CONSENSUS: GoPlus token/address security flags
 */

import {
  EVM_CHAIN_CONFIGS,
  getRpcPoolForChain,
  normalizeEvmChain,
  type SupportedEvmChain,
} from "./evm-chains.js";

function chainForChainId(chainId: number): SupportedEvmChain {
  for (const cfg of Object.values(EVM_CHAIN_CONFIGS)) {
    if (cfg.chainId === chainId) return cfg.chain;
  }
  return "base";
}

function dexScreenerSlugForChainId(chainId: number): string {
  return EVM_CHAIN_CONFIGS[chainForChainId(chainId)].dexScreenerSlug;
}

export type ConsensusLayerId =
  | "L1_BYTECODE_VM"
  | "L2_PROXY_IMPL"
  | "L3_EVM_SIMULATION"
  | "L4_MEV_LIQUIDITY"
  | "L5_DEPLOYER_GRAPH"
  | "L6_THREAT_CONSENSUS";

export const ALL_CONSENSUS_LAYERS: ConsensusLayerId[] = [
  "L1_BYTECODE_VM",
  "L2_PROXY_IMPL",
  "L3_EVM_SIMULATION",
  "L4_MEV_LIQUIDITY",
  "L5_DEPLOYER_GRAPH",
  "L6_THREAT_CONSENSUS",
];

export interface ConsensusLayersIntel {
  engine: "BaseGuard evidence layers (own bytecode/simulation checks + named third-party sources)";
  /** Named data source per layer; vendor attribution is part of the output. */
  sources: Record<string, string>;
  layersQueried: ConsensusLayerId[];
  layersSucceeded: ConsensusLayerId[];
  contractTelemetry: {
    isHoneypot: boolean | null;
    buyTaxPercent: number | null;
    sellTaxPercent: number | null;
    cannotSellAll: boolean | null;
    cannotBuy: boolean | null;
    hiddenOwner: boolean | null;
    ownerChangeBalance: boolean | null;
    canTakeBackOwnership: boolean | null;
    isMintable: boolean | null;
    transferPausable: boolean | null;
    isBlacklisted: boolean | null;
    holderCount: number | null;
    lpHolderCount: number | null;
    creatorPercent: number | null;
  } | null;
  swapSimulation: {
    isHoneypot: boolean | null;
    honeypotReason: string | null;
    simulationSuccess: boolean | null;
    buyTaxPercent: number | null;
    sellTaxPercent: number | null;
    transferTaxPercent: number | null;
    riskLevel: string | null;
  } | null;
  liquidityTelemetry: {
    totalLiquidityUsd: number;
    volume24hUsd: number;
    priceUsd: number | null;
    topDex: string | null;
    pairCount: number;
    flashloanManipulationRisk: boolean;
  } | null;
  deployerGraph: {
    creatorAddress: string | null;
    creatorTxCount: number | null;
    isFreshDeployer: boolean | null;
    creatorMaliciousContracts: number;
    creatorSanctionedOrIllicit: boolean;
    top10HoldersPercent: number | null;
    lpLockedPercent: number | null;
    /** Raw holder-concentration level; concentration alone does not prove coordination. */
    concentrationRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    /** @deprecated alias of concentrationRiskLevel, kept for API compatibility. */
    bundleRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    topHolders: Array<{
      address: string;
      percent: number;
      isContract: boolean | null;
      tag: string | null;
    }>;
  } | null;
}

export interface WalletComplianceIntel {
  address: string;
  chainId: number;
  layersSucceeded: ConsensusLayerId[];
  isSanctioned: boolean;
  riskFlags: string[];
  details: {
    sanctioned: boolean;
    cybercrime: boolean;
    moneyLaundering: boolean;
    phishingActivities: boolean;
    stealingAttack: boolean;
    honeypotRelatedAddress: boolean;
    blackmailActivities: boolean;
    darkwebTransactions: boolean;
    mixer: boolean;
    maliciousMining: boolean;
    fakeKyc: boolean;
    numberOfMaliciousContractsCreated: number;
  };
}

async function fetchJsonWithTimeout<T>(url: string, timeoutMs = 3_500): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "BaseGuard-x402-Oracle/1.0" },
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function toBoolFlag(val: unknown): boolean | null {
  if (val === "1" || val === 1 || val === true) return true;
  if (val === "0" || val === 0 || val === false) return false;
  return null;
}

function toPercent(val: unknown): number | null {
  if (val === undefined || val === null || val === "") return null;
  const n = Number(val);
  if (!Number.isFinite(n)) return null;
  return Number((n * 100).toFixed(2));
}

function sanitizeVendorText(val: unknown): string | null {
  if (typeof val !== "string" || !val.trim()) return null;
  // Vendor attribution is preserved on purpose; only URLs are stripped.
  return val.replace(/https?:\/\/\S+/gi, "[redacted-url]").trim();
}

export async function fetchConsensusLayersIntel(
  address: string,
  chainId = 8453
): Promise<ConsensusLayersIntel> {
  const lower = address.toLowerCase();
  const layersQueried: ConsensusLayerId[] = [
    "L3_EVM_SIMULATION",
    "L4_MEV_LIQUIDITY",
    "L5_DEPLOYER_GRAPH",
    "L6_THREAT_CONSENSUS",
  ];
  const layersSucceededSet = new Set<ConsensusLayerId>();

  const [secRaw, simRaw, mktRaw] = await Promise.all([
    fetchJsonWithTimeout<{ result?: Record<string, Record<string, unknown>> }>(
      `https://api.gopluslabs.io/api/v1/token_security/${chainId}?contract_addresses=${lower}`,
      3_500
    ),
    fetchJsonWithTimeout<{
      summary?: { risk?: string };
      simulationSuccess?: boolean;
      honeypotResult?: { isHoneypot?: boolean; honeypotReason?: string };
      simulationResult?: { buyTax?: number; sellTax?: number; transferTax?: number };
    }>(`https://api.honeypot.is/v2/IsHoneypot?address=${address}&chainID=${chainId}`, 3_500),
    fetchJsonWithTimeout<{
      pairs?: Array<{
        chainId?: string;
        dexId?: string;
        priceUsd?: string;
        liquidity?: { usd?: number };
        volume?: { h24?: number };
      }>;
    }>(`https://api.dexscreener.com/latest/dex/tokens/${address}`, 3_500),
  ]);

  let contractTelemetry: ConsensusLayersIntel["contractTelemetry"] = null;
  const secItem = secRaw?.result?.[lower];
  if (secItem && typeof secItem === "object") {
    layersSucceededSet.add("L6_THREAT_CONSENSUS");
    contractTelemetry = {
      isHoneypot: toBoolFlag(secItem.is_honeypot),
      buyTaxPercent: toPercent(secItem.buy_tax),
      sellTaxPercent: toPercent(secItem.sell_tax),
      cannotSellAll: toBoolFlag(secItem.cannot_sell_all),
      cannotBuy: toBoolFlag(secItem.cannot_buy),
      hiddenOwner: toBoolFlag(secItem.hidden_owner),
      ownerChangeBalance: toBoolFlag(secItem.owner_change_balance),
      canTakeBackOwnership: toBoolFlag(secItem.can_take_back_ownership),
      isMintable: toBoolFlag(secItem.is_mintable),
      transferPausable: toBoolFlag(secItem.transfer_pausable),
      isBlacklisted: toBoolFlag(secItem.is_blacklisted),
      holderCount: secItem.holder_count !== undefined ? Number(secItem.holder_count) || null : null,
      lpHolderCount:
        secItem.lp_holder_count !== undefined ? Number(secItem.lp_holder_count) || null : null,
      creatorPercent: toPercent(secItem.creator_percent),
    };
  }

  let swapSimulation: ConsensusLayersIntel["swapSimulation"] = null;
  if (simRaw && (simRaw.honeypotResult || simRaw.simulationResult)) {
    layersSucceededSet.add("L3_EVM_SIMULATION");
    swapSimulation = {
      isHoneypot:
        typeof simRaw.honeypotResult?.isHoneypot === "boolean"
          ? simRaw.honeypotResult.isHoneypot
          : null,
      honeypotReason: sanitizeVendorText(simRaw.honeypotResult?.honeypotReason),
      simulationSuccess:
        typeof simRaw.simulationSuccess === "boolean" ? simRaw.simulationSuccess : null,
      buyTaxPercent:
        typeof simRaw.simulationResult?.buyTax === "number"
          ? Number(simRaw.simulationResult.buyTax.toFixed(2))
          : null,
      sellTaxPercent:
        typeof simRaw.simulationResult?.sellTax === "number"
          ? Number(simRaw.simulationResult.sellTax.toFixed(2))
          : null,
      transferTaxPercent:
        typeof simRaw.simulationResult?.transferTax === "number"
          ? Number(simRaw.simulationResult.transferTax.toFixed(2))
          : null,
      riskLevel: simRaw.summary?.risk ?? null,
    };
  }

  let liquidityTelemetry: ConsensusLayersIntel["liquidityTelemetry"] = null;
  if (mktRaw && Array.isArray(mktRaw.pairs)) {
    const expectedSlug = dexScreenerSlugForChainId(chainId);
    const basePairs = mktRaw.pairs.filter(
      (p) => !p.chainId || p.chainId.toLowerCase() === expectedSlug
    );
    layersSucceededSet.add("L4_MEV_LIQUIDITY");
    let totalLiquidityUsd = 0;
    let volume24hUsd = 0;
    let topDex: string | null = null;
    let maxLiq = -1;
    let priceUsd: number | null = null;

    for (const pair of basePairs) {
      const liq = Number(pair.liquidity?.usd ?? 0);
      const vol = Number(pair.volume?.h24 ?? 0);
      if (Number.isFinite(liq)) totalLiquidityUsd += liq;
      if (Number.isFinite(vol)) volume24hUsd += vol;
      if (liq > maxLiq) {
        maxLiq = liq;
        topDex = pair.dexId ?? null;
        const p = Number(pair.priceUsd);
        priceUsd = Number.isFinite(p) ? p : null;
      }
    }

    const flashloanManipulationRisk =
      basePairs.length > 0 &&
      (totalLiquidityUsd < 10_000 ||
        (totalLiquidityUsd > 0 && volume24hUsd / totalLiquidityUsd > 25));

    liquidityTelemetry = {
      totalLiquidityUsd: Math.round(totalLiquidityUsd * 100) / 100,
      volume24hUsd: Math.round(volume24hUsd * 100) / 100,
      priceUsd,
      topDex,
      pairCount: basePairs.length,
      flashloanManipulationRisk,
    };
  }

  // L5_DEPLOYER_GRAPH: deployer history + raw holder concentration (not proof of coordination)
  let deployerGraph: ConsensusLayersIntel["deployerGraph"] = null;
  if (secItem && typeof secItem === "object") {
    const creatorAddress =
      typeof secItem.creator_address === "string" &&
      /^0x[a-fA-F0-9]{40}$/.test(secItem.creator_address)
        ? secItem.creator_address
        : null;

    let top10HoldersPercent: number | null = null;
    const topHolders: Array<{
      address: string;
      percent: number;
      isContract: boolean | null;
      tag: string | null;
    }> = [];
    if (Array.isArray(secItem.holders) && secItem.holders.length > 0) {
      let sum = 0;
      for (const h of (
        secItem.holders as Array<{
          address?: string;
          percent?: string;
          is_contract?: number | string;
          tag?: string;
        }>
      ).slice(0, 10)) {
        const p = Number(h?.percent ?? 0);
        if (Number.isFinite(p)) sum += p * 100;
        if (typeof h?.address === "string" && /^0x[a-fA-F0-9]{40}$/.test(h.address)) {
          topHolders.push({
            address: h.address,
            percent: Number.isFinite(p) ? Number((p * 100).toFixed(4)) : 0,
            isContract:
              h.is_contract === 1 || h.is_contract === "1"
                ? true
                : h.is_contract === 0 || h.is_contract === "0"
                  ? false
                  : null,
            tag: typeof h.tag === "string" && h.tag.trim() ? h.tag.trim() : null,
          });
        }
      }
      top10HoldersPercent = Number(Math.min(100, sum).toFixed(2));
    }

    let lpLockedPercent: number | null = null;
    if (Array.isArray(secItem.lp_holders) && secItem.lp_holders.length > 0) {
      let locked = 0;
      for (const lp of secItem.lp_holders as Array<{ is_locked?: number | string; percent?: string }>) {
        if (lp?.is_locked === 1 || lp?.is_locked === "1") {
          const p = Number(lp?.percent ?? 0);
          if (Number.isFinite(p)) locked += p * 100;
        }
      }
      lpLockedPercent = Number(Math.min(100, locked).toFixed(2));
    }

    let creatorTxCount: number | null = null;
    let creatorMaliciousContracts = 0;
    let creatorSanctionedOrIllicit = false;

    if (creatorAddress) {
      const [creatorSec, creatorNonce] = await Promise.all([
        fetchWalletComplianceIntel(creatorAddress, chainId),
        // Blockscout counters 403 from datacenter IPs; the account nonce
        // (eth_getTransactionCount) is the same sent-tx count for an EOA.
        evmRpcCall<string>(chainForChainId(chainId), "eth_getTransactionCount", [
          creatorAddress,
          "latest",
        ]),
      ]);
      if (creatorSec.layersSucceeded.length > 0) {
        layersSucceededSet.add("L5_DEPLOYER_GRAPH");
        creatorMaliciousContracts = creatorSec.details.numberOfMaliciousContractsCreated;
        creatorSanctionedOrIllicit =
          creatorSec.isSanctioned ||
          creatorSec.details.honeypotRelatedAddress ||
          creatorSec.details.stealingAttack ||
          creatorSec.details.phishingActivities ||
          creatorSec.details.cybercrime;
      }
      if (creatorNonce) {
        layersSucceededSet.add("L5_DEPLOYER_GRAPH");
        const count = parseInt(creatorNonce, 16);
        creatorTxCount = Number.isFinite(count) ? count : null;
      }
    } else if (top10HoldersPercent !== null || lpLockedPercent !== null) {
      layersSucceededSet.add("L5_DEPLOYER_GRAPH");
    }

    const isFreshDeployer = creatorTxCount !== null ? creatorTxCount < 15 : null;
    const concentrationRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" =
      creatorSanctionedOrIllicit ||
      creatorMaliciousContracts > 0 ||
      (top10HoldersPercent !== null && top10HoldersPercent >= 80)
        ? "CRITICAL"
        : (top10HoldersPercent !== null && top10HoldersPercent >= 55) ||
            (isFreshDeployer && (lpLockedPercent ?? 100) < 50)
          ? "HIGH"
          : (top10HoldersPercent !== null && top10HoldersPercent >= 35) || isFreshDeployer
            ? "MEDIUM"
            : "LOW";

    deployerGraph = {
      creatorAddress,
      creatorTxCount,
      isFreshDeployer,
      creatorMaliciousContracts,
      creatorSanctionedOrIllicit,
      top10HoldersPercent,
      lpLockedPercent,
      concentrationRiskLevel,
      bundleRiskLevel: concentrationRiskLevel,
      topHolders,
    };
  }

  return {
    engine: "BaseGuard evidence layers (own bytecode/simulation checks + named third-party sources)",
    sources: {
      L1_BYTECODE_VM: "BaseGuard bytecode/opcode scan (Base RPC)",
      L2_PROXY_IMPL: "BaseGuard EIP-1967 slot inspection (Base RPC)",
      L3_EVM_SIMULATION: "Honeypot.is API + BaseGuard 1-wei eth_call transfer simulation",
      L4_MEV_LIQUIDITY: "DexScreener API + BaseGuard V2 pool reserve reads (Base RPC)",
      L5_DEPLOYER_GRAPH: "GoPlus Token Security API (creator/holders/LP) + Base RPC (creator nonce, eth_getLogs funding sample)",
      L6_THREAT_CONSENSUS: "GoPlus Token/Address Security API",
    },
    layersQueried,
    layersSucceeded: Array.from(layersSucceededSet),
    contractTelemetry,
    swapSimulation,
    liquidityTelemetry,
    deployerGraph,
  };
}

export async function fetchWalletComplianceIntel(
  address: string,
  chainId = 8453
): Promise<WalletComplianceIntel> {
  const layersSucceeded: ConsensusLayerId[] = [];
  const raw = await fetchJsonWithTimeout<{ result?: Record<string, unknown> }>(
    `https://api.gopluslabs.io/api/v1/address_security/${address}?chain_id=${chainId}`,
    3_500
  );

  const r = raw?.result ?? {};
  if (raw?.result) {
    layersSucceeded.push("L6_THREAT_CONSENSUS");
  }

  const details = {
    sanctioned: r.sanctioned === "1",
    cybercrime: r.cybercrime === "1",
    moneyLaundering: r.money_laundering === "1",
    phishingActivities: r.phishing_activities === "1",
    stealingAttack: r.stealing_attack === "1",
    honeypotRelatedAddress: r.honeypot_related_address === "1",
    blackmailActivities: r.blackmail_activities === "1",
    darkwebTransactions: r.darkweb_transactions === "1",
    mixer: r.mixer === "1",
    maliciousMining: r.malicious_mining_activities === "1",
    fakeKyc: r.fake_kyc === "1",
    numberOfMaliciousContractsCreated: Number(r.number_of_malicious_contracts_created ?? 0) || 0,
  };

  const riskFlags: string[] = [];
  if (details.sanctioned) riskFlags.push("OFAC_SANCTIONED");
  if (details.cybercrime) riskFlags.push("CYBERCRIME");
  if (details.moneyLaundering) riskFlags.push("MONEY_LAUNDERING");
  if (details.phishingActivities) riskFlags.push("PHISHING");
  if (details.stealingAttack) riskFlags.push("STEALING_ATTACK");
  if (details.honeypotRelatedAddress) riskFlags.push("HONEYPOT_RELATED");
  if (details.blackmailActivities) riskFlags.push("BLACKMAIL");
  if (details.darkwebTransactions) riskFlags.push("DARKWEB");
  if (details.mixer) riskFlags.push("MIXER_EXPOSURE");
  if (details.maliciousMining) riskFlags.push("MALICIOUS_MINING");
  if (details.fakeKyc) riskFlags.push("FAKE_KYC");
  if (details.numberOfMaliciousContractsCreated > 0) {
    riskFlags.push(`MALICIOUS_CONTRACTS_DEPLOYED:${details.numberOfMaliciousContractsCreated}`);
  }

  return {
    address,
    chainId,
    layersSucceeded,
    isSanctioned: details.sanctioned,
    riskFlags,
    details,
  };
}

async function evmRpcCall<T>(
  chain: SupportedEvmChain,
  method: string,
  params: unknown[]
): Promise<T | null> {
  const rpcUrls = getRpcPoolForChain(
    chain,
    undefined,
    chain === "base" ? ["https://base.drpc.org"] : []
  );
  for (const url of rpcUrls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6_000);
    try {
      const res = await fetch(url, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json", "User-Agent": "BaseGuard-x402-Oracle/1.0" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as { result?: T; error?: unknown };
      if (json.result !== undefined && !json.error) return json.result;
    } catch {
      // try next RPC
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/** ~28h of Base blocks; also the max eth_getLogs range on publicnode. */
export const FUNDING_SAMPLE_BLOCKS = 50_000;

function sampleBlocksForChain(chain: SupportedEvmChain): number {
  return chain === "base" || chain === "arbitrum" || chain === "optimism"
    ? FUNDING_SAMPLE_BLOCKS
    : 10_000;
}

/**
 * Bounded 1-hop shared-funder sample via EVM RPC eth_getLogs across any of
 * the 7 supported EVM mainnets: senders of recent incoming USDC/wrapped-native
 * transfers to each holder (max 6). Returns null when any holder could not be
 * measured, so the caller labels linkage NOT_MEASURED instead of assuming
 * independence.
 */
export async function fetchRecentFunders(
  addresses: string[],
  chain: SupportedEvmChain | string = "base"
): Promise<Record<string, string[]> | null> {
  const normalized = normalizeEvmChain(chain) ?? "base";
  const cfg = EVM_CHAIN_CONFIGS[normalized];
  if (!cfg || cfg.isTestnet) return null;

  const targets = Array.from(new Set(addresses.map((a) => a.toLowerCase()))).slice(0, 6);
  if (targets.length === 0) return null;
  const headHex = await evmRpcCall<string>(normalized, "eth_blockNumber", []);
  if (!headHex) return null;
  const head = parseInt(headHex, 16);
  if (!Number.isFinite(head)) return null;
  const fromBlock = "0x" + Math.max(0, head - sampleBlocksForChain(normalized)).toString(16);
  const toBlock = "0x" + head.toString(16);
  const fundingAssets = [cfg.usdcAddress, cfg.wrappedNativeAddress];

  const results: Array<readonly [string, string[]] | null> = [];
  for (const addr of targets) {
    const funders = new Set<string>();
    let measured = true;
    for (const asset of fundingAssets) {
      const logs = await evmRpcCall<Array<{ topics?: string[] }>>(normalized, "eth_getLogs", [
        {
          fromBlock,
          toBlock,
          address: asset,
          topics: [TRANSFER_TOPIC, null, "0x" + "0".repeat(24) + addr.slice(2)],
        },
      ]);
      if (logs === null) {
        measured = false;
        break;
      }
      for (const log of logs.slice(0, 200)) {
        const fromTopic = log.topics?.[1];
        if (fromTopic && fromTopic.length === 66) {
          const from = "0x" + fromTopic.slice(-40).toLowerCase();
          if (from !== addr) funders.add(from);
        }
      }
    }
    results.push(measured ? ([addr, Array.from(funders)] as const) : null);
  }
  if (results.some((r) => r === null)) return null;
  return Object.fromEntries(results as Array<readonly [string, string[]]>);
}
