/**
 * Multi-Source Live Threat Intelligence Engine (Base Mainnet 8453)
 *
 * Aggregates live, real-time on-chain & off-chain intelligence in parallel with strict timeouts:
 *  1. GoPlus Labs Token Security API (honeypot, buy/sell tax, hidden owner, balance manipulation)
 *  2. GoPlus Labs Address Security API (OFAC sanctioned, cybercrime, phishing, mixer, stealing)
 *  3. Honeypot.is v2 Live Swap Simulation API (real buy/sell/transfer tax & revert simulation)
 *  4. DexScreener Live Market API (USD liquidity, 24h volume, pair age, flashloan trap ratio)
 */

export interface ExternalTokenIntel {
  sourcesQueried: string[];
  sourcesSucceeded: string[];
  goPlus: {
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
  honeypotIs: {
    isHoneypot: boolean | null;
    honeypotReason: string | null;
    simulationSuccess: boolean | null;
    buyTaxPercent: number | null;
    sellTaxPercent: number | null;
    transferTaxPercent: number | null;
    riskLevel: string | null;
  } | null;
  dexMarket: {
    totalLiquidityUsd: number;
    volume24hUsd: number;
    priceUsd: number | null;
    topDex: string | null;
    pairCount: number;
    flashloanManipulationRisk: boolean;
  } | null;
  deployerAndInsider: {
    creatorAddress: string | null;
    creatorTxCount: number | null;
    isFreshDeployer: boolean | null;
    creatorMaliciousContracts: number;
    creatorSanctionedOrIllicit: boolean;
    top10HoldersPercent: number | null;
    lpLockedPercent: number | null;
    bundleRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  } | null;
}

export interface WalletComplianceIntel {
  address: string;
  chainId: number;
  sourcesSucceeded: string[];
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
  // GoPlus returns decimal ratios (e.g. "0.05" = 5%), Honeypot.is returns percentages
  return Number((n * 100).toFixed(2));
}

export async function fetchExternalTokenIntel(
  address: string,
  chainId = 8453
): Promise<ExternalTokenIntel> {
  const lower = address.toLowerCase();
  const sourcesQueried = ["goplus-token", "honeypot-is", "dexscreener"];
  const sourcesSucceeded: string[] = [];

  const [goPlusRaw, hpRaw, dexRaw] = await Promise.all([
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

  let goPlus: ExternalTokenIntel["goPlus"] = null;
  const gpItem = goPlusRaw?.result?.[lower];
  if (gpItem && typeof gpItem === "object") {
    sourcesSucceeded.push("goplus-token");
    goPlus = {
      isHoneypot: toBoolFlag(gpItem.is_honeypot),
      buyTaxPercent: toPercent(gpItem.buy_tax),
      sellTaxPercent: toPercent(gpItem.sell_tax),
      cannotSellAll: toBoolFlag(gpItem.cannot_sell_all),
      cannotBuy: toBoolFlag(gpItem.cannot_buy),
      hiddenOwner: toBoolFlag(gpItem.hidden_owner),
      ownerChangeBalance: toBoolFlag(gpItem.owner_change_balance),
      canTakeBackOwnership: toBoolFlag(gpItem.can_take_back_ownership),
      isMintable: toBoolFlag(gpItem.is_mintable),
      transferPausable: toBoolFlag(gpItem.transfer_pausable),
      isBlacklisted: toBoolFlag(gpItem.is_blacklisted),
      holderCount: gpItem.holder_count !== undefined ? Number(gpItem.holder_count) || null : null,
      lpHolderCount:
        gpItem.lp_holder_count !== undefined ? Number(gpItem.lp_holder_count) || null : null,
      creatorPercent: toPercent(gpItem.creator_percent),
    };
  }

  let honeypotIs: ExternalTokenIntel["honeypotIs"] = null;
  if (hpRaw && (hpRaw.honeypotResult || hpRaw.simulationResult)) {
    sourcesSucceeded.push("honeypot-is");
    honeypotIs = {
      isHoneypot:
        typeof hpRaw.honeypotResult?.isHoneypot === "boolean"
          ? hpRaw.honeypotResult.isHoneypot
          : null,
      honeypotReason: hpRaw.honeypotResult?.honeypotReason ?? null,
      simulationSuccess:
        typeof hpRaw.simulationSuccess === "boolean" ? hpRaw.simulationSuccess : null,
      buyTaxPercent:
        typeof hpRaw.simulationResult?.buyTax === "number"
          ? Number(hpRaw.simulationResult.buyTax.toFixed(2))
          : null,
      sellTaxPercent:
        typeof hpRaw.simulationResult?.sellTax === "number"
          ? Number(hpRaw.simulationResult.sellTax.toFixed(2))
          : null,
      transferTaxPercent:
        typeof hpRaw.simulationResult?.transferTax === "number"
          ? Number(hpRaw.simulationResult.transferTax.toFixed(2))
          : null,
      riskLevel: hpRaw.summary?.risk ?? null,
    };
  }

  let dexMarket: ExternalTokenIntel["dexMarket"] = null;
  if (dexRaw && Array.isArray(dexRaw.pairs)) {
    const basePairs = dexRaw.pairs.filter(
      (p) => !p.chainId || p.chainId.toLowerCase() === "base"
    );
    sourcesSucceeded.push("dexscreener");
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

    // Thin liquidity (<$10k) or extreme volume/liquidity ratio (>25x) indicates flashloan / sandwich manipulation trap risk
    const flashloanManipulationRisk =
      basePairs.length > 0 &&
      (totalLiquidityUsd < 10_000 ||
        (totalLiquidityUsd > 0 && volume24hUsd / totalLiquidityUsd > 25));

    dexMarket = {
      totalLiquidityUsd: Math.round(totalLiquidityUsd * 100) / 100,
      volume24hUsd: Math.round(volume24hUsd * 100) / 100,
      priceUsd,
      topDex,
      pairCount: basePairs.length,
      flashloanManipulationRisk,
    };
  }

  // 4. Deployer Rug-History & Insider / Bundle Concentration Analysis
  let deployerAndInsider: ExternalTokenIntel["deployerAndInsider"] = null;
  if (gpItem && typeof gpItem === "object") {
    const creatorAddress =
      typeof gpItem.creator_address === "string" && /^0x[a-fA-F0-9]{40}$/.test(gpItem.creator_address)
        ? gpItem.creator_address
        : null;

    // Sum top-10 non-contract / holder percentages from GoPlus holders array
    let top10HoldersPercent: number | null = null;
    if (Array.isArray(gpItem.holders) && gpItem.holders.length > 0) {
      let sum = 0;
      for (const h of (gpItem.holders as Array<{ percent?: string }>).slice(0, 10)) {
        const p = Number(h?.percent ?? 0);
        if (Number.isFinite(p)) sum += p * 100;
      }
      top10HoldersPercent = Number(Math.min(100, sum).toFixed(2));
    }

    // Sum locked LP percentage from GoPlus lp_holders array
    let lpLockedPercent: number | null = null;
    if (Array.isArray(gpItem.lp_holders) && gpItem.lp_holders.length > 0) {
      let locked = 0;
      for (const lp of gpItem.lp_holders as Array<{ is_locked?: number | string; percent?: string }>) {
        if (lp?.is_locked === 1 || lp?.is_locked === "1") {
          const p = Number(lp?.percent ?? 0);
          if (Number.isFinite(p)) locked += p * 100;
        }
      }
      lpLockedPercent = Number(Math.min(100, locked).toFixed(2));
    }

    // Live deployer history check (GoPlus Address Security + Base Blockscout tx count)
    let creatorTxCount: number | null = null;
    let creatorMaliciousContracts = 0;
    let creatorSanctionedOrIllicit = false;

    if (creatorAddress) {
      const [creatorSec, blockscoutAddr] = await Promise.all([
        fetchWalletComplianceIntel(creatorAddress, chainId),
        fetchJsonWithTimeout<{ transactions_count?: string | number }>(
          `https://base.blockscout.com/api/v2/addresses/${creatorAddress}/counters`,
          2_500
        ),
      ]);
      if (creatorSec.sourcesSucceeded.length > 0) {
        sourcesSucceeded.push("goplus-deployer-history");
        creatorMaliciousContracts = creatorSec.details.numberOfMaliciousContractsCreated;
        creatorSanctionedOrIllicit =
          creatorSec.isSanctioned ||
          creatorSec.details.honeypotRelatedAddress ||
          creatorSec.details.stealingAttack ||
          creatorSec.details.phishingActivities ||
          creatorSec.details.cybercrime;
      }
      if (blockscoutAddr?.transactions_count !== undefined) {
        sourcesSucceeded.push("base-blockscout-deployer");
        const count = Number(blockscoutAddr.transactions_count);
        creatorTxCount = Number.isFinite(count) ? count : null;
      }
    }

    const isFreshDeployer = creatorTxCount !== null ? creatorTxCount < 15 : null;
    const bundleRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" =
      creatorSanctionedOrIllicit || creatorMaliciousContracts > 0 || (top10HoldersPercent !== null && top10HoldersPercent >= 80)
        ? "CRITICAL"
        : (top10HoldersPercent !== null && top10HoldersPercent >= 55) || (isFreshDeployer && (lpLockedPercent ?? 100) < 50)
          ? "HIGH"
          : (top10HoldersPercent !== null && top10HoldersPercent >= 35) || isFreshDeployer
            ? "MEDIUM"
            : "LOW";

    deployerAndInsider = {
      creatorAddress,
      creatorTxCount,
      isFreshDeployer,
      creatorMaliciousContracts,
      creatorSanctionedOrIllicit,
      top10HoldersPercent,
      lpLockedPercent,
      bundleRiskLevel,
    };
  }

  return {
    sourcesQueried,
    sourcesSucceeded,
    goPlus,
    honeypotIs,
    dexMarket,
    deployerAndInsider,
  };
}

export async function fetchWalletComplianceIntel(
  address: string,
  chainId = 8453
): Promise<WalletComplianceIntel> {
  const sourcesSucceeded: string[] = [];
  const raw = await fetchJsonWithTimeout<{ result?: Record<string, unknown> }>(
    `https://api.gopluslabs.io/api/v1/address_security/${address}?chain_id=${chainId}`,
    3_500
  );

  const r = raw?.result ?? {};
  if (raw?.result) {
    sourcesSucceeded.push("goplus-address-security");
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
    sourcesSucceeded,
    isSanctioned: details.sanctioned,
    riskFlags,
    details,
  };
}
