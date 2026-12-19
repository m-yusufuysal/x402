/**
 * BaseGuard detective layer: explainable evidence chains over deterministic
 * checks. No probability language, no learned model: every point of score
 * traces to a named evidence item with a named source and a check time.
 *
 * Score honesty: the rubric is an uncalibrated rule score (outcome labeling
 * is prospective; see ledger.ts). `confidenceScore` here is NOT a probability
 * that the verdict is correct — it is a data-completeness ratio derived
 * mechanically from which evidence layers actually ran.
 */

export interface FindingEvidence {
  type: string;
  value: string | number | boolean | null;
  source: string;
  checkedAt: string;
}

export function ev(
  type: string,
  value: FindingEvidence["value"],
  source: string,
  checkedAt: string
): FindingEvidence {
  return { type, value, source, checkedAt };
}

/* ------------------------------------------------------------------ */
/* Canonical-token lookalike check                                     */
/* ------------------------------------------------------------------ */

/**
 * Canonical Base deployments. Symbols were verified on-chain against these
 * addresses (eth_call symbol()) on 2026-12-16. Only tokens whose canonical
 * Base address is unambiguous are listed; bridged/unofficial variants are
 * deliberately excluded so a symbol match at a different address is a real
 * impersonation signal, not a bridge false-positive.
 */
export interface CanonicalTokenEntry {
  symbol: string;
  name: string;
  address: string;
}

export const CANONICAL_BASE_TOKENS: CanonicalTokenEntry[] = [
  { symbol: "USDC", name: "USD Coin", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
  { symbol: "WETH", name: "Wrapped Ether", address: "0x4200000000000000000000000000000000000006" },
  { symbol: "cbETH", name: "Coinbase Wrapped Staked ETH", address: "0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22" },
  { symbol: "DAI", name: "Dai Stablecoin", address: "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb" },
  { symbol: "cbBTC", name: "Coinbase Wrapped BTC", address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf" },
  { symbol: "EURC", name: "EURC", address: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42" },
  { symbol: "AERO", name: "Aerodrome Finance", address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631" },
];

export const CANONICAL_EVM_TOKENS: Readonly<Record<string, readonly CanonicalTokenEntry[]>> = {
  base: CANONICAL_BASE_TOKENS,
  ethereum: [
    { symbol: "USDC", name: "USD Coin", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" },
    { symbol: "USDT", name: "Tether USD", address: "0xdAC17F958D2ee523a2206206994597C13D831ec7" },
    { symbol: "WETH", name: "Wrapped Ether", address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2" },
    { symbol: "WBTC", name: "Wrapped BTC", address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599" },
    { symbol: "DAI", name: "Dai Stablecoin", address: "0x6B175474E89094C44Da98b954EedeAC495271d0F" },
    { symbol: "LINK", name: "ChainLink Token", address: "0x514910771AF9Ca656af840dff83E8264EcF986CA" },
    { symbol: "UNI", name: "Uniswap", address: "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984" },
  ],
  bsc: [
    { symbol: "USDC", name: "USD Coin (BSC)", address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d" },
    { symbol: "USDT", name: "Tether USD (BSC)", address: "0x55d398326f99059fF775485246999027B3197955" },
    { symbol: "WBNB", name: "Wrapped BNB", address: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c" },
    { symbol: "BTCB", name: "BTCB Token", address: "0x7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c" },
    { symbol: "ETH", name: "Ethereum Token (BSC)", address: "0x2170Ed0880ac9A755fd29B2688956BD959F933F8" },
    { symbol: "CAKE", name: "PancakeSwap Token", address: "0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82" },
  ],
  arbitrum: [
    { symbol: "USDC", name: "USD Coin (Arbitrum)", address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831" },
    { symbol: "USDT", name: "Tether USD (Arbitrum)", address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9" },
    { symbol: "WETH", name: "Wrapped Ether", address: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1" },
    { symbol: "WBTC", name: "Wrapped BTC", address: "0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f" },
    { symbol: "ARB", name: "Arbitrum", address: "0x912CE59144191C1204E64559FE8253a0e49E6548" },
    { symbol: "DAI", name: "Dai Stablecoin", address: "0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1" },
  ],
  polygon: [
    { symbol: "USDC", name: "USD Coin (Polygon)", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359" },
    { symbol: "USDT", name: "Tether USD (Polygon)", address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F" },
    { symbol: "WPOL", name: "Wrapped POL", address: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270" },
    { symbol: "WMATIC", name: "Wrapped POL", address: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270" },
    { symbol: "WETH", name: "Wrapped Ether (PoS)", address: "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619" },
    { symbol: "WBTC", name: "Wrapped BTC (PoS)", address: "0x1BFD67037B42Cf73acF2047067bd4F2C47D9BfD6" },
  ],
  optimism: [
    { symbol: "USDC", name: "USD Coin (Optimism)", address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85" },
    { symbol: "USDT", name: "Tether USD (Optimism)", address: "0x94b008aA00579c1307B0EF2c4B9aD98a8ce58e58" },
    { symbol: "WETH", name: "Wrapped Ether", address: "0x4200000000000000000000000000000000000006" },
    { symbol: "OP", name: "Optimism", address: "0x4200000000000000000000000000000000000042" },
    { symbol: "WBTC", name: "Wrapped BTC", address: "0x68f180fcCe6836688e9084f035309E29Bf0A2095" },
    { symbol: "DAI", name: "Dai Stablecoin", address: "0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1" },
  ],
  avalanche: [
    { symbol: "USDC", name: "USD Coin (Avalanche)", address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E" },
    { symbol: "USDT", name: "TetherToken (Avalanche)", address: "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7" },
    { symbol: "WAVAX", name: "Wrapped AVAX", address: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7" },
    { symbol: "WETH.E", name: "Wrapped Ether (Avalanche)", address: "0x49D5c2BdFfac6CE2BFdB6640F4F80f226bc10bAB" },
    { symbol: "BTC.B", name: "Bitcoin (Avalanche)", address: "0x152b9d0FdC40C096757F570A51E494bd4b943E50" },
  ],
  monad: [
    { symbol: "USDC", name: "USD Coin (Monad)", address: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603" },
    { symbol: "WMON", name: "Wrapped Monad", address: "0x3bd359C1119dA7Da1D913D1C4D2B7c461115433A" },
  ],
  world: [
    { symbol: "USDC", name: "USD Coin (World Chain)", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1" },
    { symbol: "WETH", name: "Wrapped Ether", address: "0x4200000000000000000000000000000000000006" },
    { symbol: "WLD", name: "Worldcoin", address: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003" },
  ],
};

export interface LookalikeCheck {
  status: "CANONICAL_MATCH" | "LOOKALIKE_SYMBOL" | "NO_CANONICAL_SYMBOL" | "NOT_MEASURED";
  symbol: string | null;
  canonicalAddress: string | null;
  canonicalName: string | null;
}

function normalizeSymbol(symbol: string | null): string | null {
  if (!symbol) return null;
  const cleaned = symbol.trim().replace(/\s+/g, "").toUpperCase();
  return cleaned.length > 0 ? cleaned : null;
}

export function checkLookalike(
  symbol: string | null,
  address: string,
  chain: string = "base"
): LookalikeCheck {
  const normalized = normalizeSymbol(symbol);
  if (!normalized) {
    return { status: "NOT_MEASURED", symbol, canonicalAddress: null, canonicalName: null };
  }
  const chainKey = (chain || "base").trim().toLowerCase();
  const registry = CANONICAL_EVM_TOKENS[chainKey] ?? [];
  const canonical = registry.find(
    (t) => normalizeSymbol(t.symbol) === normalized
  );
  if (!canonical) {
    return { status: "NO_CANONICAL_SYMBOL", symbol, canonicalAddress: null, canonicalName: null };
  }
  const isCanonical = canonical.address.toLowerCase() === address.toLowerCase();
  return {
    status: isCanonical ? "CANONICAL_MATCH" : "LOOKALIKE_SYMBOL",
    symbol,
    canonicalAddress: canonical.address,
    canonicalName: canonical.name,
  };
}

/**
 * Canonical-issuer score cap. Canonical deployments (USDC, WETH, cbETH,
 * DAI, cbBTC, EURC, AERO) are upgradeable proxies with mint/pause/blacklist
 * powers by issuer design; scoring those known, disclosed powers like an
 * anonymous rug token produced USDC = 29 CAUTION, which misleads agents
 * into manual review of the settlement asset itself. Decision (2026-12-16):
 * cap the rule score for a verified canonical match at 10 in the standard
 * tier and 19 in the deep tier (below CAUTION), retaining every finding and
 * recording the cap as an explicit negative-impact finding. Residual issuer
 * / upgrade risk is real, so the cap is not 0. The cap never applies to a
 * lookalike, and deep-tier honeypot evidence from BaseGuard's own
 * simulation (transfer/buy-sell revert) overrides it.
 */
export const CANONICAL_SCORE_CAP_STANDARD = 10;
export const CANONICAL_SCORE_CAP_DEEP = 19;

export function applyCanonicalScoreCap(params: {
  score: number;
  lookalike: LookalikeCheck;
  cap: number;
  checkedAt: string;
  /** Own-simulation honeypot evidence overrides the cap. */
  overrideEvidence?: boolean;
}): { score: number; capFinding: ScoredSignal | null } {
  if (
    params.lookalike.status !== "CANONICAL_MATCH" ||
    params.overrideEvidence ||
    params.score <= params.cap
  ) {
    return { score: params.score, capFinding: null };
  }
  return {
    score: params.cap,
    capFinding: {
      id: "CANONICAL_ISSUER_SCORE_CAP",
      severity: "INFO",
      title: `Canonical issuer token: rule score capped at ${params.cap} (uncapped ${params.score})`,
      detail:
        "This is the verified canonical deployment of a known issuer token on its chain. Its proxy/upgrade/mint/pause/blacklist powers are disclosed issuer design, not anonymous-rug signals, so the aggregate rule score is capped while every individual finding above is retained. Residual issuer and upgrade risk remains; the cap is not a safety guarantee.",
      scoreImpact: params.cap - params.score,
      evidence: [
        ev("canonical.address", params.lookalike.canonicalAddress, "BaseGuard canonical-token registry (on-chain symbol verification)", params.checkedAt),
        ev("score.uncapped", params.score, "BaseGuard deterministic rule rubric", params.checkedAt),
        ev("score.cap", params.cap, "BaseGuard canonical-issuer cap policy (2026-12-16)", params.checkedAt),
      ],
    },
  };
}

/* ------------------------------------------------------------------ */
/* Authority flags (vendor-reported, scored once)                      */
/* ------------------------------------------------------------------ */

export interface AuthorityTelemetry {
  cannotBuy: boolean | null;
  hiddenOwner: boolean | null;
  canTakeBackOwnership: boolean | null;
  isMintable: boolean | null;
  transferPausable: boolean | null;
  isBlacklisted: boolean | null;
}

export interface ScoredSignal {
  id: string;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  title: string;
  detail: string;
  scoreImpact: number;
  evidence: FindingEvidence[];
}

const AUTHORITY_RULES: Array<{
  field: keyof AuthorityTelemetry;
  id: string;
  severity: ScoredSignal["severity"];
  impact: number;
  /** Bytecode selector label that already scores the same capability. */
  corroboratingSelector?: string;
  title: string;
  detail: string;
}> = [
  {
    field: "cannotBuy",
    id: "AUTHORITY_CANNOT_BUY",
    severity: "CRITICAL",
    impact: 40,
    title: "Token cannot be bought (vendor-reported cannot_buy)",
    detail:
      "GoPlus reports cannot_buy=1: buy transactions are blocked, so any quoted price is not an executable entry.",
  },
  {
    field: "hiddenOwner",
    id: "AUTHORITY_HIDDEN_OWNER",
    severity: "HIGH",
    impact: 25,
    title: "Hidden owner reported (vendor-reported hidden_owner)",
    detail:
      "GoPlus reports hidden_owner=1: an owner exists outside the visible owner() surface, so renounced-ownership claims cannot be trusted at face value.",
  },
  {
    field: "canTakeBackOwnership",
    id: "AUTHORITY_TAKE_BACK_OWNERSHIP",
    severity: "HIGH",
    impact: 20,
    title: "Ownership can be taken back (vendor-reported can_take_back_ownership)",
    detail:
      "GoPlus reports can_take_back_ownership=1: even if ownership looks renounced now, control can be reclaimed later.",
  },
  {
    field: "isMintable",
    id: "AUTHORITY_MINTABLE",
    severity: "MEDIUM",
    impact: 12,
    corroboratingSelector: "mint(address,uint256)",
    title: "Supply is mintable (vendor-reported is_mintable)",
    detail:
      "GoPlus reports is_mintable=1: privileged accounts can inflate supply and dilute holders.",
  },
  {
    field: "transferPausable",
    id: "AUTHORITY_TRANSFER_PAUSABLE",
    severity: "MEDIUM",
    impact: 12,
    corroboratingSelector: "pause()",
    title: "Transfers can be paused (vendor-reported transfer_pausable)",
    detail:
      "GoPlus reports transfer_pausable=1: an admin can halt transfers, freezing exits.",
  },
  {
    field: "isBlacklisted",
    id: "AUTHORITY_BLACKLIST",
    severity: "MEDIUM",
    impact: 14,
    corroboratingSelector: "blacklist(address)",
    title: "Blacklist function present (vendor-reported is_blacklisted)",
    detail:
      "GoPlus reports is_blacklisted=1: specific wallets can be frozen out of selling.",
  },
];

/**
 * Scores authority flags exactly once per capability: when BaseGuard's own
 * bytecode scan already scored the matching selector, the vendor flag is
 * recorded as corroborating evidence with zero additional impact instead of
 * double-counting the same underlying power.
 */
export function authoritySignals(
  telemetry: AuthorityTelemetry,
  detectedSelectors: string[],
  checkedAt: string
): ScoredSignal[] {
  const signals: ScoredSignal[] = [];
  for (const rule of AUTHORITY_RULES) {
    if (telemetry[rule.field] !== true) continue;
    const corroborated =
      rule.corroboratingSelector !== undefined &&
      detectedSelectors.includes(rule.corroboratingSelector);
    signals.push({
      id: rule.id,
      severity: rule.severity,
      title: rule.title,
      detail: corroborated
        ? `${rule.detail} The matching selector (${rule.corroboratingSelector}) was already scored by the bytecode scan, so this flag adds corroborating evidence only, no extra points.`
        : rule.detail,
      scoreImpact: corroborated ? 0 : rule.impact,
      evidence: [
        ev(`goplus.${rule.field}`, true, "GoPlus Token Security API", checkedAt),
        ...(corroborated
          ? [ev("bytecode.selector", rule.corroboratingSelector!, "BaseGuard bytecode scan (Base RPC)", checkedAt)]
          : []),
      ],
    });
  }
  return signals;
}

/* ------------------------------------------------------------------ */
/* LP lock                                                             */
/* ------------------------------------------------------------------ */

/**
 * LP-lock scoring. Locked LP is protective (negative impact, floored by the
 * caller's 0..100 clamp); unlocked LP on a token that actually has liquidity
 * is rug surface. Unknown lock state scores nothing and is surfaced through
 * dataCompleteness instead of being guessed.
 */
export function lpLockSignal(
  lpLockedPercent: number | null,
  hasLiquidity: boolean,
  checkedAt: string
): ScoredSignal | null {
  if (lpLockedPercent === null) return null;
  const evidence = [
    ev("lp.lockedPercent", lpLockedPercent, "GoPlus Token Security API (lp_holders)", checkedAt),
  ];
  if (lpLockedPercent >= 80) {
    return {
      id: "LP_LOCKED_PROTECTIVE",
      severity: "INFO",
      title: `LP is ${lpLockedPercent}% locked (protective)`,
      detail:
        "Most liquidity-provider tokens are locked, which mechanically limits an instant liquidity drain. Lock duration and locker identity were not verified.",
      scoreImpact: -8,
      evidence,
    };
  }
  if (lpLockedPercent >= 50) {
    return {
      id: "LP_PARTIALLY_LOCKED",
      severity: "INFO",
      title: `LP is ${lpLockedPercent}% locked (partially protective)`,
      detail:
        "A majority of LP tokens are locked; the unlocked remainder can still be withdrawn. Lock duration and locker identity were not verified.",
      scoreImpact: -4,
      evidence,
    };
  }
  if (!hasLiquidity) return null;
  if (lpLockedPercent < 20) {
    return {
      id: "LP_UNLOCKED",
      severity: "HIGH",
      title: `LP is only ${lpLockedPercent}% locked`,
      detail:
        "Liquidity exists but LP tokens are mostly unlocked, so whoever holds them can withdraw the pool in one transaction.",
      scoreImpact: 14,
      evidence,
    };
  }
  return {
    id: "LP_MOSTLY_UNLOCKED",
    severity: "MEDIUM",
    title: `LP is ${lpLockedPercent}% locked`,
    detail:
      "A minority of LP tokens are locked; most of the pool can be withdrawn by its holders at any time.",
    scoreImpact: 6,
    evidence,
  };
}

/* ------------------------------------------------------------------ */
/* Bounded ownership graph + cluster-adjusted concentration            */
/* ------------------------------------------------------------------ */

export interface HolderNode {
  address: string;
  percent: number;
  isContract: boolean | null;
  tag: string | null;
}

export interface GraphNode {
  address: string;
  role: "TOKEN" | "DEPLOYER" | "OWNER" | "HOLDER" | "SHARED_FUNDER";
  percentOfSupply: number | null;
  isContract: boolean | null;
  tag: string | null;
}

export interface GraphEdge {
  from: string;
  to: string;
  relation: "DEPLOYED" | "CONTROLS" | "HOLDS" | "FUNDED_RECENT_SAMPLE";
  evidence: FindingEvidence;
}

export interface OwnershipGraph {
  status: "MEASURED" | "PARTIAL" | "NOT_MEASURED";
  nodes: GraphNode[];
  edges: GraphEdge[];
  /** Raw top-10 holder share as reported by the vendor. */
  top10HoldersPercent: number | null;
  /**
   * Largest share of supply held by one linked cluster (holders linked by a
   * shared recent funder in the bounded sample, or by being the deployer /
   * owner). Null when no linkage could be measured — never fabricated.
   */
  largestLinkedClusterPercent: number | null;
  linkedClusters: Array<{ addresses: string[]; percentOfSupply: number; linkBasis: string }>;
  fundingCheck: {
    status: "MEASURED" | "NOT_MEASURED";
    method: string;
    addressesChecked: number;
    note: string;
  };
}

export function buildOwnershipGraph(params: {
  tokenAddress: string;
  holders: HolderNode[];
  deployerAddress: string | null;
  ownerAddress: string | null;
  top10HoldersPercent: number | null;
  /** address(lowercase) -> recent funder addresses (bounded sample) */
  recentFundersByAddress: Record<string, string[]> | null;
  checkedAt: string;
}): OwnershipGraph {
  const lower = (a: string) => a.toLowerCase();
  const nodes: GraphNode[] = [
    {
      address: params.tokenAddress,
      role: "TOKEN",
      percentOfSupply: null,
      isContract: true,
      tag: null,
    },
  ];
  const edges: GraphEdge[] = [];
  const seen = new Set<string>([lower(params.tokenAddress)]);

  const addNode = (node: GraphNode) => {
    if (!seen.has(lower(node.address))) {
      seen.add(lower(node.address));
      nodes.push(node);
    }
  };

  if (params.deployerAddress) {
    addNode({
      address: params.deployerAddress,
      role: "DEPLOYER",
      percentOfSupply: null,
      isContract: null,
      tag: null,
    });
    edges.push({
      from: params.deployerAddress,
      to: params.tokenAddress,
      relation: "DEPLOYED",
      evidence: ev(
        "goplus.creator_address",
        params.deployerAddress,
        "GoPlus Token Security API",
        params.checkedAt
      ),
    });
  }
  if (params.ownerAddress) {
    addNode({
      address: params.ownerAddress,
      role: "OWNER",
      percentOfSupply: null,
      isContract: null,
      tag: null,
    });
    edges.push({
      from: params.ownerAddress,
      to: params.tokenAddress,
      relation: "CONTROLS",
      evidence: ev("erc20.owner", params.ownerAddress, "Base RPC owner() call", params.checkedAt),
    });
  }
  for (const holder of params.holders) {
    addNode({
      address: holder.address,
      role: "HOLDER",
      percentOfSupply: holder.percent,
      isContract: holder.isContract,
      tag: holder.tag,
    });
    edges.push({
      from: holder.address,
      to: params.tokenAddress,
      relation: "HOLDS",
      evidence: ev(
        "goplus.holder_percent",
        holder.percent,
        "GoPlus Token Security API (holders)",
        params.checkedAt
      ),
    });
  }

  // Cluster linkage: union-find over holders.
  const holderKeys = params.holders.map((h) => lower(h.address));
  const parent = new Map<string, string>(holderKeys.map((k) => [k, k]));
  const find = (x: string): string => {
    let root = x;
    while (parent.get(root) !== root) root = parent.get(root)!;
    return root;
  };
  const union = (a: string, b: string) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };
  const linkBasisByRoot = new Map<string, Set<string>>();
  const noteBasis = (key: string, basis: string) => {
    const root = find(key);
    if (!linkBasisByRoot.has(root)) linkBasisByRoot.set(root, new Set());
    linkBasisByRoot.get(root)!.add(basis);
  };

  // Identity links: a holder that IS the deployer or owner is one actor.
  const privileged = new Set(
    [params.deployerAddress, params.ownerAddress]
      .filter((a): a is string => Boolean(a))
      .map(lower)
  );
  const privilegedHolders = holderKeys.filter((k) => privileged.has(k));
  for (let i = 1; i < privilegedHolders.length; i++) {
    union(privilegedHolders[0], privilegedHolders[i]);
  }
  if (privilegedHolders.length > 0) {
    noteBasis(privilegedHolders[0], "holder is the deployer/owner address");
  }

  // Shared recent funder links (bounded sample; only when measured).
  const fundingMeasured = params.recentFundersByAddress !== null;
  if (fundingMeasured) {
    const funderToHolders = new Map<string, string[]>();
    for (const [addr, funders] of Object.entries(params.recentFundersByAddress!)) {
      if (!parent.has(addr)) continue;
      for (const funder of funders) {
        const key = lower(funder);
        if (key === addr) continue;
        if (!funderToHolders.has(key)) funderToHolders.set(key, []);
        funderToHolders.get(key)!.push(addr);
      }
    }
    for (const [funder, linked] of funderToHolders) {
      const unique = Array.from(new Set(linked));
      if (unique.length < 2) continue;
      for (let i = 1; i < unique.length; i++) union(unique[0], unique[i]);
      noteBasis(unique[0], `shared recent funder ${funder} (bounded sample)`);
      addNode({
        address: funder,
        role: "SHARED_FUNDER",
        percentOfSupply: null,
        isContract: null,
        tag: null,
      });
      for (const addr of unique) {
        edges.push({
          from: funder,
          to: addr,
          relation: "FUNDED_RECENT_SAMPLE",
          evidence: ev(
            "rpc.erc20_recent_incoming_transfer",
            funder,
            "Base RPC eth_getLogs (bounded USDC/WETH Transfer sample, last ~50k blocks)",
            params.checkedAt
          ),
        });
      }
    }
  }

  const clusters = new Map<string, HolderNode[]>();
  for (const holder of params.holders) {
    const root = find(lower(holder.address));
    if (!clusters.has(root)) clusters.set(root, []);
    clusters.get(root)!.push(holder);
  }
  const linkedClusters = Array.from(clusters.entries())
    .filter(([, members]) => members.length >= 2)
    .map(([root, members]) => ({
      addresses: members.map((m) => m.address),
      percentOfSupply: Number(
        members.reduce((sum, m) => sum + m.percent, 0).toFixed(2)
      ),
      linkBasis: Array.from(linkBasisByRoot.get(root) ?? ["linked"]).join("; "),
    }))
    .sort((a, b) => b.percentOfSupply - a.percentOfSupply);

  const largestLinkedClusterPercent =
    linkedClusters.length > 0 ? linkedClusters[0].percentOfSupply : null;

  const hasAnyGraphData =
    params.holders.length > 0 || params.deployerAddress !== null || params.ownerAddress !== null;

  return {
    status: !hasAnyGraphData ? "NOT_MEASURED" : fundingMeasured ? "MEASURED" : "PARTIAL",
    nodes,
    edges,
    top10HoldersPercent: params.top10HoldersPercent,
    largestLinkedClusterPercent,
    linkedClusters,
    fundingCheck: {
      status: fundingMeasured ? "MEASURED" : "NOT_MEASURED",
      method:
        "1-hop shared-funder check over a bounded sample of recent incoming USDC/WETH ERC-20 transfers per holder (Base RPC eth_getLogs, last ~50,000 blocks ≈ 28h). Native-ETH funding is not covered (public RPCs do not expose trace filtering); this is not a first-funder or full funding-history proof.",
      addressesChecked: fundingMeasured
        ? Object.keys(params.recentFundersByAddress!).length
        : 0,
      note: fundingMeasured
        ? "Absence of a shared funder in the bounded sample does not prove holders are independent."
        : "Funding linkage was not measured for this audit; holder independence is unknown, not assumed.",
    },
  };
}

/* ------------------------------------------------------------------ */
/* Data completeness + honest confidence                               */
/* ------------------------------------------------------------------ */

export interface EvidenceLayerStatus {
  id: string;
  label: string;
  status: "MEASURED" | "NOT_MEASURED" | "FAILED";
  source: string;
  detail: string;
}

export interface DataCompleteness {
  layers: EvidenceLayerStatus[];
  measuredCount: number;
  totalCount: number;
  completenessRatio: number;
  /** Mechanical completeness-derived value, explicitly not a probability. */
  confidenceScore: number;
  confidenceBasis: string;
}

export function computeDataCompleteness(
  layers: EvidenceLayerStatus[],
  rpcReachable: boolean
): DataCompleteness {
  const measuredCount = layers.filter((l) => l.status === "MEASURED").length;
  const totalCount = layers.length;
  const completenessRatio =
    totalCount === 0 ? 0 : Number((measuredCount / totalCount).toFixed(3));
  // Transparent formula: confidence tracks how much of the evidence stack
  // actually ran. It is capped below 1 because the score rubric itself is
  // uncalibrated (prospective outcome labeling, target n=457).
  let confidenceScore = Number((0.15 + 0.8 * completenessRatio).toFixed(2));
  if (!rpcReachable) confidenceScore = Math.min(confidenceScore, 0.25);
  confidenceScore = Math.min(confidenceScore, 0.95);
  return {
    layers,
    measuredCount,
    totalCount,
    completenessRatio,
    confidenceScore,
    confidenceBasis:
      "confidenceScore = 0.15 + 0.80 x (measured evidence layers / total layers), capped at 0.95 (0.25 when Base RPC is unreachable). It measures data completeness only; it is not a probability that the verdict is correct. The risk score is an uncalibrated rule rubric until prospective outcome labeling reaches its target sample.",
  };
}

/* ------------------------------------------------------------------ */
/* Detective narrative                                                 */
/* ------------------------------------------------------------------ */

export function buildDetectiveNarrative(params: {
  symbol: string | null;
  address: string;
  score: number;
  verdict: string;
  recommendedAction: string;
  findings: Array<{
    id: string;
    severity: string;
    title: string;
    scoreImpact: number;
    evidence?: FindingEvidence[];
  }>;
  dataCompleteness: DataCompleteness;
  graph?: OwnershipGraph | null;
  lookalike?: LookalikeCheck | null;
}): string {
  const label = params.symbol ? `${params.symbol} (${params.address})` : params.address;
  const lines: string[] = [];
  lines.push(
    `Verdict for ${label}: ${params.verdict}, rule score ${params.score}/100, recommended action ${params.recommendedAction}. The score is an uncalibrated, explainable rule rubric — every point below traces to a named evidence item; it is not a probability of loss.`
  );

  const scored = params.findings
    .filter((f) => f.scoreImpact !== 0)
    .sort((a, b) => Math.abs(b.scoreImpact) - Math.abs(a.scoreImpact));
  if (scored.length === 0) {
    lines.push(
      "No scored risk signals fired in the layers that ran. That is absence of detected evidence, not proof of safety."
    );
  } else {
    lines.push("Why this score, strongest evidence first:");
    for (const f of scored.slice(0, 8)) {
      const evidenceText = (f.evidence ?? [])
        .map((e) => `${e.type}=${String(e.value)} via ${e.source}`)
        .join("; ");
      const points = f.scoreImpact > 0 ? `+${f.scoreImpact}` : `${f.scoreImpact}`;
      lines.push(
        `- [${f.severity}] ${f.title} (${points} pts)${evidenceText ? ` — evidence: ${evidenceText}` : ""}.`
      );
    }
  }

  if (params.lookalike?.status === "LOOKALIKE_SYMBOL") {
    lines.push(
      `Impersonation check: the symbol ${params.lookalike.symbol} matches canonical ${params.lookalike.canonicalName} on Base, but this contract is not the canonical address ${params.lookalike.canonicalAddress}. Treat any ${params.lookalike.symbol} branding on this contract as a lookalike until proven otherwise.`
    );
  } else if (params.lookalike?.status === "CANONICAL_MATCH") {
    lines.push(
      `Impersonation check: this is the canonical Base deployment of ${params.lookalike.symbol} (${params.lookalike.canonicalAddress}).`
    );
  }

  if (params.graph) {
    const g = params.graph;
    if (g.top10HoldersPercent !== null) {
      lines.push(
        `Holder concentration: top-10 wallets hold ${g.top10HoldersPercent}% of supply (vendor-reported holder list). Concentration alone does not prove coordination.`
      );
    }
    if (g.largestLinkedClusterPercent !== null) {
      lines.push(
        `Linked-cluster concentration: the largest cluster of holders linked by measured evidence holds ${g.largestLinkedClusterPercent}% of supply (${g.linkedClusters[0]?.linkBasis ?? "linked"}).`
      );
    } else if (g.fundingCheck.status === "NOT_MEASURED") {
      lines.push(
        "Holder linkage was NOT_MEASURED in this audit, so whether top holders act as one cluster is unknown — not assumed independent."
      );
    } else {
      lines.push(
        "No shared-funder or identity links were found among top holders in the bounded sample checked; that does not prove independence."
      );
    }
  }

  const missing = params.dataCompleteness.layers.filter((l) => l.status !== "MEASURED");
  lines.push(
    `Data completeness: ${params.dataCompleteness.measuredCount}/${params.dataCompleteness.totalCount} evidence layers measured (confidenceScore ${params.dataCompleteness.confidenceScore} reflects completeness only).` +
      (missing.length > 0
        ? ` Not measured: ${missing.map((l) => `${l.label} (${l.detail})`).join("; ")}. Conclusions above do not cover those layers.`
        : " All planned layers ran.")
  );
  return lines.join("\n");
}
