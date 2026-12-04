import { createHash } from "node:crypto";
import {
  type Address,
  type Hex,
  createPublicClient,
  encodeFunctionData,
  fallback,
  getAddress,
  http,
  keccak256,
  parseAbi,
  toBytes,
} from "viem";
import { base, baseSepolia } from "viem/chains";
import type { OracleCache } from "./cache.js";
import { BASE_NETWORKS, type SupportedBaseNetwork } from "./config.js";
import type {
  BatchRiskAuditResult,
  DeepHoneypotAuditResult,
  HoneypotAnalysis,
  LiquidityPoolSignal,
  RiskFinding,
  RiskVerdict,
  TokenRiskAuditResult,
  WalletComplianceResult,
} from "./schemas.js";
import {
  fetchExternalTokenIntel,
  fetchWalletComplianceIntel,
  type ExternalTokenIntel,
} from "./threat-intel.js";

// Standard EIP-1967 storage slots
const EIP1967_IMPLEMENTATION_SLOT: Hex =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN_SLOT: Hex =
  "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

const ZERO_ADDRESS: Address = "0x0000000000000000000000000000000000000000";
const DEAD_ADDRESS: Address = "0x000000000000000000000000000000000000dEaD";
const BASE_WETH_ADDRESS: Address = "0x4200000000000000000000000000000000000006";
const UNISWAP_V2_BASE_FACTORY: Address = "0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6";
const AERODROME_V2_BASE_FACTORY: Address = "0x420DD381b31aEf6683db6B902084cB0FFECe40Da";

const ERC20_INSPECT_ABI = parseAbi([
  "function name() view returns (string)",
  "function symbol() view returns (string)",
  "function decimals() view returns (uint8)",
  "function totalSupply() view returns (uint256)",
  "function owner() view returns (address)",
  "function balanceOf(address account) view returns (uint256)",
  "function transfer(address to, uint256 value) returns (bool)",
]);

const UNISWAP_V2_FACTORY_ABI = parseAbi([
  "function getPair(address tokenA, address tokenB) view returns (address)",
]);

const AERODROME_FACTORY_ABI = parseAbi([
  "function getPool(address tokenA, address tokenB, bool stable) view returns (address)",
]);

const V2_PAIR_ABI = parseAbi([
  "function token0() view returns (address)",
  "function getReserves() view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast)",
]);

// High-signal function signatures commonly associated with privileged token controls
const PRIVILEGED_SIGNATURES: Array<{
  signature: string;
  label: string;
  severity: RiskFinding["severity"];
  scoreImpact: number;
  detail: string;
}> = [
  {
    signature: "mint(address,uint256)",
    label: "mint(address,uint256)",
    severity: "MEDIUM",
    scoreImpact: 15,
    detail: "Contract exposes a mint selector; supply inflation may be possible by privileged accounts.",
  },
  {
    signature: "pause()",
    label: "pause()",
    severity: "LOW",
    scoreImpact: 8,
    detail: "Contract exposes pause() selector; transfers may be halted by an admin.",
  },
  {
    signature: "blacklist(address)",
    label: "blacklist(address)",
    severity: "MEDIUM",
    scoreImpact: 14,
    detail: "Contract exposes blacklist(address) selector; specific wallets can be frozen.",
  },
  {
    signature: "setFee(uint256)",
    label: "setFee(uint256)",
    severity: "HIGH",
    scoreImpact: 22,
    detail: "Contract exposes dynamic fee setter; honeypot/high-tax manipulation risk.",
  },
  {
    signature: "setTax(uint256)",
    label: "setTax(uint256)",
    severity: "HIGH",
    scoreImpact: 22,
    detail: "Contract exposes dynamic tax setter; honeypot/high-tax manipulation risk.",
  },
  {
    signature: "upgradeTo(address)",
    label: "upgradeTo(address)",
    severity: "MEDIUM",
    scoreImpact: 12,
    detail: "Contract exposes upgradeTo(address) selector; logic may be replaced post-deployment.",
  },
];

const PRIVILEGED_SELECTORS = PRIVILEGED_SIGNATURES.map((item) => ({
  ...item,
  selectorHex: keccak256(toBytes(item.signature)).slice(2, 10).toLowerCase(),
}));

export interface OnChainSnapshot {
  bytecode: Hex | undefined;
  implementationBytecode?: Hex | undefined;
  blockNumber: bigint | null;
  implementationSlot: Hex | null;
  adminSlot: Hex | null;
  name: string | null;
  symbol: string | null;
  decimals: number | null;
  totalSupply: string | null;
  owner: string | null;
  rpcReachable: boolean;
}

export interface DeepOnChainSnapshot {
  liquidityPools: LiquidityPoolSignal[];
  ownerBalanceRaw: string | null;
  burnedBalanceRaw: string | null;
  transferSimulationStatus: HoneypotAnalysis["transferSimulationStatus"];
  transferRevertReason: string | null;
}

export interface ChainInspector {
  inspect(address: Address, network: SupportedBaseNetwork): Promise<OnChainSnapshot>;
  inspectDeep?(
    address: Address,
    network: SupportedBaseNetwork,
    baseSnapshot: OnChainSnapshot
  ): Promise<DeepOnChainSnapshot>;
}

function extractAddressFromSlot(slotValue: Hex | null): string | null {
  if (!slotValue || slotValue.length < 66) return null;
  const candidate = `0x${slotValue.slice(-40)}`;
  if (candidate.toLowerCase() === ZERO_ADDRESS) return null;
  try {
    return getAddress(candidate);
  } catch {
    return null;
  }
}

/**
 * Parses EVM bytecode while skipping PUSH1..PUSH32 immediate data bytes so we
 * do not falsely trigger on opcode bytes that appear inside literal constants.
 */
export function scanBytecodeOpcodes(bytecodeHex: Hex): {
  hasSelfDestruct: boolean;
  hasDelegateCall: boolean;
  detectedSelectors: typeof PRIVILEGED_SELECTORS;
} {
  const clean = bytecodeHex.startsWith("0x") ? bytecodeHex.slice(2).toLowerCase() : bytecodeHex.toLowerCase();
  const bytes = Buffer.from(clean, "hex");

  let hasSelfDestruct = false;
  let hasDelegateCall = false;

  // Strip Solidity CBOR metadata tail if present (last 2 bytes encode metadata length)
  let codeLen = bytes.length;
  if (bytes.length > 4) {
    const metaLen = bytes.readUInt16BE(bytes.length - 2);
    if (metaLen > 0 && metaLen + 2 < bytes.length && bytes[bytes.length - metaLen - 2] === 0xa2) {
      codeLen = bytes.length - metaLen - 2;
    }
  }

  const matchedSelectorHexes = new Set<string>();

  for (let i = 0; i < codeLen; i++) {
    const op = bytes[i];
    if (op === 0xff) {
      hasSelfDestruct = true;
    } else if (op === 0xf4) {
      hasDelegateCall = true;
    } else if (op >= 0x60 && op <= 0x7f) {
      // PUSH1 (0x60) .. PUSH32 (0x7f)
      const pushBytes = op - 0x5f;
      if (op === 0x63 && i + 4 < codeLen) {
        // PUSH4: exact 4-byte immediate selector at instruction boundary
        const selHex = bytes.subarray(i + 1, i + 5).toString("hex").toLowerCase();
        matchedSelectorHexes.add(selHex);
      }
      i += pushBytes;
    }
  }

  const detectedSelectors = PRIVILEGED_SELECTORS.filter((sel) =>
    matchedSelectorHexes.has(sel.selectorHex)
  );

  return { hasSelfDestruct, hasDelegateCall, detectedSelectors };
}

const DEFAULT_FALLBACK_RPCS: Record<SupportedBaseNetwork, string[]> = {
  base: [
    "https://mainnet.base.org",
    "https://base-rpc.publicnode.com",
    "https://base.llamarpc.com",
  ],
  "base-sepolia": [
    "https://sepolia.base.org",
    "https://base-sepolia-rpc.publicnode.com",
  ],
};

function createBasePublicClient(
  network: SupportedBaseNetwork,
  customRpcUrl?: string,
  extraFallbacks: string[] = []
) {
  const meta = BASE_NETWORKS[network];
  const isCustomOverride = Boolean(customRpcUrl && customRpcUrl !== meta.defaultRpcUrl);
  const candidateUrls = isCustomOverride
    ? [customRpcUrl!, ...extraFallbacks]
    : [meta.defaultRpcUrl, ...extraFallbacks, ...DEFAULT_FALLBACK_RPCS[network]];
  const uniqueUrls = Array.from(new Set(candidateUrls.filter(Boolean)));
  const transports = uniqueUrls.map((url) => http(url, { timeout: 4_500, retryCount: 1 }));

  return createPublicClient({
    chain: network === "base" ? base : baseSepolia,
    transport: transports.length > 1 ? fallback(transports, { rank: false }) : transports[0],
  });
}

export function createViemChainInspector(
  rpcOverrides?: Partial<Record<SupportedBaseNetwork, string>>,
  fallbackRpcOverrides?: Partial<Record<SupportedBaseNetwork, string[]>>
): ChainInspector {
  const clients = new Map<SupportedBaseNetwork, ReturnType<typeof createBasePublicClient>>();

  function getClient(network: SupportedBaseNetwork) {
    let client = clients.get(network);
    if (!client) {
      client = createBasePublicClient(
        network,
        rpcOverrides?.[network],
        fallbackRpcOverrides?.[network] ?? []
      );
      clients.set(network, client);
    }
    return client;
  }

  async function safeRead<T>(fn: () => Promise<T>): Promise<T | null> {
    try {
      return await fn();
    } catch {
      return null;
    }
  }

  return {
    async inspect(address: Address, network: SupportedBaseNetwork): Promise<OnChainSnapshot> {
      const client = getClient(network);

      try {
        const [bytecode, blockNumber] = await Promise.all([
          client.getCode({ address }),
          safeRead(() => client.getBlockNumber()),
        ]);

        if (!bytecode || bytecode === "0x") {
          return {
            bytecode: undefined,
            blockNumber,
            implementationSlot: null,
            adminSlot: null,
            name: null,
            symbol: null,
            decimals: null,
            totalSupply: null,
            owner: null,
            rpcReachable: true,
          };
        }

        const [implementationSlot, adminSlot, name, symbol, decimals, totalSupply, owner] =
          await Promise.all([
            safeRead(() =>
              client.getStorageAt({ address, slot: EIP1967_IMPLEMENTATION_SLOT })
            ),
            safeRead(() => client.getStorageAt({ address, slot: EIP1967_ADMIN_SLOT })),
            safeRead(() =>
              client.readContract({ address, abi: ERC20_INSPECT_ABI, functionName: "name" })
            ),
            safeRead(() =>
              client.readContract({ address, abi: ERC20_INSPECT_ABI, functionName: "symbol" })
            ),
            safeRead(() =>
              client.readContract({ address, abi: ERC20_INSPECT_ABI, functionName: "decimals" })
            ),
            safeRead(() =>
              client.readContract({
                address,
                abi: ERC20_INSPECT_ABI,
                functionName: "totalSupply",
              })
            ),
            safeRead(() =>
              client.readContract({ address, abi: ERC20_INSPECT_ABI, functionName: "owner" })
            ),
          ]);

        let checksummedOwner: string | null = null;
        if (typeof owner === "string") {
          try {
            checksummedOwner = getAddress(owner);
          } catch {
            checksummedOwner = null;
          }
        }

        // Follow EIP-1967 proxy implementation slot to inspect actual logic bytecode
        const implAddr = extractAddressFromSlot(implementationSlot ?? null);
        const implementationBytecode = implAddr
          ? (await safeRead(() => client.getCode({ address: implAddr as Address }))) ?? undefined
          : undefined;

        return {
          bytecode,
          implementationBytecode:
            implementationBytecode && implementationBytecode !== "0x"
              ? implementationBytecode
              : undefined,
          blockNumber,
          implementationSlot: implementationSlot ?? null,
          adminSlot: adminSlot ?? null,
          name: typeof name === "string" ? name : null,
          symbol: typeof symbol === "string" ? symbol : null,
          decimals: typeof decimals === "number" ? decimals : null,
          totalSupply: typeof totalSupply === "bigint" ? totalSupply.toString() : null,
          owner: checksummedOwner,
          rpcReachable: true,
        };
      } catch {
        return {
          bytecode: undefined,
          implementationBytecode: undefined,
          blockNumber: null,
          implementationSlot: null,
          adminSlot: null,
          name: null,
          symbol: null,
          decimals: null,
          totalSupply: null,
          owner: null,
          rpcReachable: false,
        };
      }
    },

    async inspectDeep(
      address: Address,
      network: SupportedBaseNetwork,
      baseSnapshot: OnChainSnapshot
    ): Promise<DeepOnChainSnapshot> {
      const client = getClient(network);
      if (!baseSnapshot.rpcReachable || !baseSnapshot.bytecode || baseSnapshot.bytecode === "0x") {
        return {
          liquidityPools: [],
          ownerBalanceRaw: null,
          burnedBalanceRaw: null,
          transferSimulationStatus: "UNAVAILABLE",
          transferRevertReason: null,
        };
      }

      const netMeta = BASE_NETWORKS[network];
      const quotes: Array<{ symbol: "WETH" | "USDC"; address: Address }> = [
        { symbol: "WETH", address: BASE_WETH_ADDRESS },
        { symbol: "USDC", address: netMeta.usdcAddress },
      ];

      // 1. Check Uniswap V2 & Aerodrome V2 pools on Base Mainnet (on testnet, gracefully returns empty)
      const poolChecks: Array<Promise<LiquidityPoolSignal | null>> = [];
      for (const quote of quotes) {
        if (quote.address.toLowerCase() === address.toLowerCase()) continue;

        // Uniswap V2
        poolChecks.push(
          (async () => {
            const pairAddr = await safeRead(() =>
              client.readContract({
                address: UNISWAP_V2_BASE_FACTORY,
                abi: UNISWAP_V2_FACTORY_ABI,
                functionName: "getPair",
                args: [address, quote.address],
              })
            );
            if (!pairAddr || pairAddr.toLowerCase() === ZERO_ADDRESS) return null;
            const [token0, reserves] = await Promise.all([
              safeRead(() =>
                client.readContract({ address: pairAddr, abi: V2_PAIR_ABI, functionName: "token0" })
              ),
              safeRead(() =>
                client.readContract({
                  address: pairAddr,
                  abi: V2_PAIR_ABI,
                  functionName: "getReserves",
                })
              ),
            ]);
            if (!token0 || !reserves) return null;
            const isToken0 = token0.toLowerCase() === address.toLowerCase();
            const tokenReserve = isToken0 ? reserves[0] : reserves[1];
            const quoteReserve = isToken0 ? reserves[1] : reserves[0];
            return {
              dex: "uniswap-v2" as const,
              pairAddress: getAddress(pairAddr),
              quoteSymbol: quote.symbol,
              quoteAddress: quote.address,
              tokenReserveRaw: tokenReserve.toString(),
              quoteReserveRaw: quoteReserve.toString(),
              hasLiquidity: tokenReserve > 0n && quoteReserve > 0n,
            };
          })()
        );

        // Aerodrome V2 (volatile pool)
        poolChecks.push(
          (async () => {
            const pairAddr = await safeRead(() =>
              client.readContract({
                address: AERODROME_V2_BASE_FACTORY,
                abi: AERODROME_FACTORY_ABI,
                functionName: "getPool",
                args: [address, quote.address, false],
              })
            );
            if (!pairAddr || pairAddr.toLowerCase() === ZERO_ADDRESS) return null;
            const [token0, reserves] = await Promise.all([
              safeRead(() =>
                client.readContract({ address: pairAddr, abi: V2_PAIR_ABI, functionName: "token0" })
              ),
              safeRead(() =>
                client.readContract({
                  address: pairAddr,
                  abi: V2_PAIR_ABI,
                  functionName: "getReserves",
                })
              ),
            ]);
            if (!token0 || !reserves) return null;
            const isToken0 = token0.toLowerCase() === address.toLowerCase();
            const tokenReserve = isToken0 ? reserves[0] : reserves[1];
            const quoteReserve = isToken0 ? reserves[1] : reserves[0];
            return {
              dex: "aerodrome-v2" as const,
              pairAddress: getAddress(pairAddr),
              quoteSymbol: quote.symbol,
              quoteAddress: quote.address,
              tokenReserveRaw: tokenReserve.toString(),
              quoteReserveRaw: quoteReserve.toString(),
              hasLiquidity: tokenReserve > 0n && quoteReserve > 0n,
            };
          })()
        );
      }

      // 2. Owner & Burned supply concentration
      const [poolsRaw, ownerBal, deadBal, zeroBal] = await Promise.all([
        Promise.all(poolChecks),
        baseSnapshot.owner
          ? safeRead(() =>
              client.readContract({
                address,
                abi: ERC20_INSPECT_ABI,
                functionName: "balanceOf",
                args: [baseSnapshot.owner as Address],
              })
            )
          : Promise.resolve(null),
        safeRead(() =>
          client.readContract({
            address,
            abi: ERC20_INSPECT_ABI,
            functionName: "balanceOf",
            args: [DEAD_ADDRESS],
          })
        ),
        safeRead(() =>
          client.readContract({
            address,
            abi: ERC20_INSPECT_ABI,
            functionName: "balanceOf",
            args: [ZERO_ADDRESS],
          })
        ),
      ]);

      const liquidityPools = poolsRaw.filter((p): p is LiquidityPoolSignal => p !== null);
      const burnedTotal =
        deadBal !== null || zeroBal !== null ? (deadBal ?? 0n) + (zeroBal ?? 0n) : null;

      // 3. Live eth_call transfer simulation from an active holder (pool or owner)
      let holderForSim: Address | null = null;
      const activePool = liquidityPools.find((p) => p.hasLiquidity);
      if (activePool) {
        holderForSim = activePool.pairAddress as Address;
      } else if (baseSnapshot.owner && ownerBal !== null && ownerBal > 0n) {
        holderForSim = baseSnapshot.owner as Address;
      }

      let transferSimulationStatus: HoneypotAnalysis["transferSimulationStatus"] =
        "SKIPPED_NO_HOLDER";
      let transferRevertReason: string | null = null;

      if (holderForSim) {
        try {
          const data = encodeFunctionData({
            abi: ERC20_INSPECT_ABI,
            functionName: "transfer",
            args: [DEAD_ADDRESS, 1n],
          });
          await client.call({
            account: holderForSim,
            to: address,
            data,
          });
          transferSimulationStatus = "PASSED";
        } catch (err) {
          transferSimulationStatus = "REVERTED";
          transferRevertReason =
            err instanceof Error ? err.message.slice(0, 180) : "Transfer call reverted";
        }
      }

      return {
        liquidityPools,
        ownerBalanceRaw: ownerBal !== null ? ownerBal.toString() : null,
        burnedBalanceRaw: burnedTotal !== null ? burnedTotal.toString() : null,
        transferSimulationStatus,
        transferRevertReason,
      };
    },
  };
}

function classifyVerdict(score: number): {
  verdict: RiskVerdict;
  recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
} {
  if (score >= 70) return { verdict: "CRITICAL", recommendedAction: "BLOCK" };
  if (score >= 45) return { verdict: "HIGH_RISK", recommendedAction: "BLOCK" };
  if (score >= 20) return { verdict: "CAUTION", recommendedAction: "REQUIRE_MANUAL_REVIEW" };
  return { verdict: "SAFE", recommendedAction: "ALLOW" };
}

export async function auditContractRisk(params: {
  address: string;
  network: SupportedBaseNetwork;
  paymentNetwork?: SupportedBaseNetwork;
  includeBytecodeMetrics: boolean;
  priceUsd: string;
  payer: string | null;
  inspector: ChainInspector;
  cache?: OracleCache;
}): Promise<TokenRiskAuditResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const netMeta = BASE_NETWORKS[params.network];
  const cacheKey = `${params.network}:${checksummed.toLowerCase()}`;
  const cachedSnapshot = params.cache?.snapshots.get(cacheKey);
  const cacheHit = Boolean(cachedSnapshot);
  const snapshot =
    cachedSnapshot ?? (await params.inspector.inspect(checksummed, params.network));
  if (!cachedSnapshot && snapshot.rpcReachable) {
    params.cache?.snapshots.set(cacheKey, snapshot);
  }

  const findings: RiskFinding[] = [];
  let riskScore = 0;

  const hasCode = Boolean(snapshot.bytecode && snapshot.bytecode !== "0x");
  const accountType: "SMART_CONTRACT" | "EOA" = hasCode ? "SMART_CONTRACT" : "EOA";

  let isUpgradeableProxy = false;
  let eip1967Implementation: string | null = null;
  let eip1967Admin: string | null = null;
  let implementationScanned = false;
  let implementationBytecodeSizeBytes: number | null = null;
  let hasSelfDestructOpcode = false;
  let hasDelegateCallOpcode = false;
  let detectedPrivilegedSelectors: string[] = [];
  let bytecodeSizeBytes = 0;
  let bytecodeHash: string | null = null;

  if (!snapshot.rpcReachable) {
    riskScore += 50;
    findings.push({
      id: "RPC_UNAVAILABLE",
      severity: "HIGH",
      category: "ACCOUNT_TYPE",
      title: "On-chain RPC inspection unavailable",
      detail: "Base RPC node did not respond within timeout; treat unverified contract with caution.",
      scoreImpact: 50,
    });
  } else if (!hasCode) {
    riskScore += 25;
    findings.push({
      id: "EOA_NOT_CONTRACT",
      severity: "MEDIUM",
      category: "ACCOUNT_TYPE",
      title: "Address has no deployed bytecode (EOA)",
      detail: "Target address is an Externally Owned Account or undeployed contract, not an ERC-20 token.",
      scoreImpact: 25,
    });
  } else if (snapshot.bytecode) {
    const cleanHex = snapshot.bytecode.slice(2);
    bytecodeSizeBytes = cleanHex.length / 2;
    bytecodeHash = params.includeBytecodeMetrics
      ? `0x${createHash("sha256").update(Buffer.from(cleanHex, "hex")).digest("hex")}`
      : null;

    eip1967Implementation = extractAddressFromSlot(snapshot.implementationSlot);
    eip1967Admin = extractAddressFromSlot(snapshot.adminSlot);
    isUpgradeableProxy = Boolean(eip1967Implementation);

    if (isUpgradeableProxy) {
      riskScore += 18;
      findings.push({
        id: "EIP1967_PROXY",
        severity: "MEDIUM",
        category: "PROXY",
        title: "Upgradeable EIP-1967 proxy detected",
        detail: `Contract delegates execution to implementation ${eip1967Implementation}. Proxy admin can alter token behavior.`,
        scoreImpact: 18,
      });
    }

    const scan = scanBytecodeOpcodes(snapshot.bytecode);
    hasSelfDestructOpcode = scan.hasSelfDestruct;
    hasDelegateCallOpcode = scan.hasDelegateCall;
    const seenSelectorHexes = new Set(scan.detectedSelectors.map((s) => s.selectorHex));
    detectedPrivilegedSelectors = scan.detectedSelectors.map((s) => s.label);

    // If EIP-1967 proxy has implementation bytecode, scan the actual implementation too!
    if (isUpgradeableProxy && snapshot.implementationBytecode) {
      implementationScanned = true;
      implementationBytecodeSizeBytes = (snapshot.implementationBytecode.length - 2) / 2;
      const implScan = scanBytecodeOpcodes(snapshot.implementationBytecode);
      if (implScan.hasSelfDestruct && !hasSelfDestructOpcode) {
        hasSelfDestructOpcode = true;
      }
      for (const sel of implScan.detectedSelectors) {
        if (!seenSelectorHexes.has(sel.selectorHex)) {
          seenSelectorHexes.add(sel.selectorHex);
          detectedPrivilegedSelectors.push(sel.label);
          riskScore += sel.scoreImpact;
          findings.push({
            id: `IMPL_SELECTOR_${sel.selectorHex.toUpperCase()}`,
            severity: sel.severity,
            category: "PRIVILEGE",
            title: `Proxy implementation exposes privileged selector: ${sel.label}`,
            detail: `${sel.detail} (Detected inside EIP-1967 implementation ${eip1967Implementation})`,
            scoreImpact: sel.scoreImpact,
          });
        }
      }
    }

    if (hasSelfDestructOpcode) {
      riskScore += 35;
      findings.push({
        id: "OPCODE_SELFDESTRUCT",
        severity: "CRITICAL",
        category: "OPCODE",
        title: "SELFDESTRUCT (0xff) opcode detected in bytecode",
        detail: "Contract bytecode contains SELFDESTRUCT which could destroy contract state or drain ETH.",
        scoreImpact: 35,
      });
    }

    if (hasDelegateCallOpcode && !isUpgradeableProxy) {
      riskScore += 12;
      findings.push({
        id: "OPCODE_DELEGATECALL",
        severity: "LOW",
        category: "OPCODE",
        title: "DELEGATECALL (0xf4) opcode detected outside standard EIP-1967 proxy",
        detail: "Contract uses DELEGATECALL; verify target implementation cannot be arbitrarily swapped.",
        scoreImpact: 12,
      });
    }

    for (const sel of scan.detectedSelectors) {
      riskScore += sel.scoreImpact;
      findings.push({
        id: `SELECTOR_${sel.selectorHex.toUpperCase()}`,
        severity: sel.severity,
        category: "PRIVILEGE",
        title: `Privileged selector detected: ${sel.label}`,
        detail: sel.detail,
        scoreImpact: sel.scoreImpact,
      });
    }

    if (snapshot.owner && snapshot.owner.toLowerCase() !== ZERO_ADDRESS) {
      riskScore += 5;
      findings.push({
        id: "ACTIVE_OWNER",
        severity: "INFO",
        category: "PRIVILEGE",
        title: "Non-renounced contract owner",
        detail: `owner() returns active address ${snapshot.owner}.`,
        scoreImpact: 5,
      });
    }
  }

  const isErc20Compliant = Boolean(
    hasCode &&
      snapshot.symbol !== null &&
      snapshot.decimals !== null &&
      snapshot.totalSupply !== null
  );

  if (hasCode && !isErc20Compliant) {
    riskScore += 10;
    findings.push({
      id: "NON_STANDARD_ERC20",
      severity: "LOW",
      category: "ERC20",
      title: "Incomplete ERC-20 metadata interface",
      detail: "Contract did not respond to all standard ERC-20 view methods (symbol, decimals, totalSupply).",
      scoreImpact: 10,
    });
  }

  riskScore = Math.min(100, Math.max(0, riskScore));
  const { verdict, recommendedAction } = classifyVerdict(riskScore);

  const confidenceScore = !snapshot.rpcReachable
    ? 0.25
    : hasCode
      ? isErc20Compliant
        ? 0.96
        : 0.88
      : 0.99;

  const corePayload = {
    target: {
      address: checksummed,
      chain: params.network,
      chainId: netMeta.chainId,
      accountType,
    },
    risk: {
      score: riskScore,
      verdict,
      confidenceScore,
      recommendedAction,
    },
    tokenMetadata: {
      isErc20Compliant,
      name: snapshot.name,
      symbol: snapshot.symbol,
      decimals: snapshot.decimals,
      totalSupply: snapshot.totalSupply,
      owner: snapshot.owner,
    },
    securitySignals: {
      isUpgradeableProxy,
      eip1967Implementation,
      eip1967Admin,
      implementationScanned,
      implementationBytecodeSizeBytes,
      hasSelfDestructOpcode,
      hasDelegateCallOpcode,
      detectedPrivilegedSelectors,
      bytecodeSizeBytes,
      bytecodeHash,
    },
    findings,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      auditedAt: new Date().toISOString(),
      blockNumber: snapshot.blockNumber !== null ? snapshot.blockNumber.toString() : null,
    },
    billing: {
      protocol: "x402",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
      cacheHit,
    },
  };
}

function calcSupplyPercent(partRaw: string | null, totalRaw: string | null): number | null {
  if (!partRaw || !totalRaw) return null;
  try {
    const part = BigInt(partRaw);
    const total = BigInt(totalRaw);
    if (total <= 0n) return null;
    // Two decimal precision without floating-point overflow
    const basisPoints = Number((part * 10_000n) / total);
    return Math.round(basisPoints) / 100;
  } catch {
    return null;
  }
}

export async function auditDeepHoneypotRisk(params: {
  address: string;
  network: SupportedBaseNetwork;
  paymentNetwork?: SupportedBaseNetwork;
  includeBytecodeMetrics: boolean;
  priceUsd: string;
  payer: string | null;
  inspector: ChainInspector;
  cache?: OracleCache;
}): Promise<DeepHoneypotAuditResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const cacheKey = `${params.network}:${checksummed.toLowerCase()}`;
  const baseAudit = await auditContractRisk(params);

  const cachedDeep = params.cache?.deepSnapshots.get(cacheKey);
  const cacheHit = Boolean(baseAudit.billing.cacheHit && cachedDeep);

  const [deepSnap, externalIntel] = await Promise.all([
    (async (): Promise<DeepOnChainSnapshot> => {
      if (cachedDeep) return cachedDeep;
      if (!params.inspector.inspectDeep) {
        return {
          liquidityPools: [],
          ownerBalanceRaw: null,
          burnedBalanceRaw: null,
          transferSimulationStatus: "UNAVAILABLE",
          transferRevertReason: null,
        };
      }
      const cachedBase = params.cache?.snapshots.get(cacheKey);
      const baseSnapshot =
        cachedBase ?? (await params.inspector.inspect(checksummed, params.network));
      const fresh = await params.inspector.inspectDeep(checksummed, params.network, baseSnapshot);
      if (fresh.transferSimulationStatus !== "UNAVAILABLE") {
        params.cache?.deepSnapshots.set(cacheKey, fresh);
      }
      return fresh;
    })(),
    // Query live multi-source threat intel (GoPlus + Honeypot.is + DexScreener) on Base Mainnet
    params.network === "base"
      ? fetchExternalTokenIntel(checksummed, 8453)
      : Promise.resolve(undefined as ExternalTokenIntel | undefined),
  ]);

  const findings = [...baseAudit.findings];
  let score = baseAudit.risk.score;

  const hasActiveLiquidityPool = deepSnap.liquidityPools.some((p) => p.hasLiquidity);
  const ownerBalancePercent = calcSupplyPercent(
    deepSnap.ownerBalanceRaw,
    baseAudit.tokenMetadata.totalSupply
  );
  const burnedSupplyPercent = calcSupplyPercent(
    deepSnap.burnedBalanceRaw,
    baseAudit.tokenMetadata.totalSupply
  );

  let isLikelyHoneypot = false;

  if (deepSnap.transferSimulationStatus === "REVERTED") {
    isLikelyHoneypot = true;
    score += 45;
    findings.push({
      id: "HONEYPOT_TRANSFER_REVERTED",
      severity: "CRITICAL",
      category: "HONEYPOT",
      title: "Simulated ERC-20 transfer reverted (high honeypot probability)",
      detail: `Live eth_call transfer simulation reverted: ${deepSnap.transferRevertReason ?? "unknown revert"}`,
      scoreImpact: 45,
    });
  }

  if (baseAudit.target.accountType === "SMART_CONTRACT" && !hasActiveLiquidityPool) {
    score += 12;
    findings.push({
      id: "NO_ACTIVE_V2_LIQUIDITY",
      severity: "LOW",
      category: "LIQUIDITY",
      title: "No active Uniswap V2 / Aerodrome V2 liquidity pool detected",
      detail: "Token has no funded WETH/USDC V2 pool on checked Base DEX factories (may trade on V3 or be illiquid).",
      scoreImpact: 12,
    });
  }

  if (ownerBalancePercent !== null && ownerBalancePercent >= 20) {
    const impact = ownerBalancePercent >= 50 ? 25 : 15;
    score += impact;
    findings.push({
      id: "OWNER_SUPPLY_CONCENTRATION",
      severity: ownerBalancePercent >= 50 ? "HIGH" : "MEDIUM",
      category: "LIQUIDITY",
      title: `Owner holds ${ownerBalancePercent}% of total token supply`,
      detail: "High supply concentration in owner wallet creates severe rug-pull / dump risk.",
      scoreImpact: impact,
    });
  }

  // Merge live multi-source threat intel findings (GoPlus + Honeypot.is + DexScreener)
  if (externalIntel) {
    if (externalIntel.goPlus?.isHoneypot || externalIntel.honeypotIs?.isHoneypot) {
      isLikelyHoneypot = true;
      score += 55;
      findings.push({
        id: "EXTERNAL_CONFIRMED_HONEYPOT",
        severity: "CRITICAL",
        category: "HONEYPOT",
        title: "Confirmed honeypot by live swap simulation / GoPlus threat intel",
        detail:
          externalIntel.honeypotIs?.honeypotReason ||
          "Live external swap simulation flagged this token as unsellable (honeypot).",
        scoreImpact: 55,
      });
    }

    const maxSellTax = Math.max(
      externalIntel.goPlus?.sellTaxPercent ?? 0,
      externalIntel.honeypotIs?.sellTaxPercent ?? 0
    );
    const maxBuyTax = Math.max(
      externalIntel.goPlus?.buyTaxPercent ?? 0,
      externalIntel.honeypotIs?.buyTaxPercent ?? 0
    );
    if (maxSellTax >= 10 || maxBuyTax >= 10) {
      const impact = maxSellTax >= 30 ? 35 : 18;
      score += impact;
      findings.push({
        id: "HIGH_SWAP_TAX",
        severity: maxSellTax >= 30 ? "CRITICAL" : "HIGH",
        category: "HONEYPOT",
        title: `High swap tax detected (buy ${maxBuyTax}%, sell ${maxSellTax}%)`,
        detail: "Excessive buy/sell tax destroys trade execution value and signals potential honeypot.",
        scoreImpact: impact,
      });
    }

    if (externalIntel.goPlus?.ownerChangeBalance || externalIntel.goPlus?.cannotSellAll) {
      score += 30;
      findings.push({
        id: "OWNER_BALANCE_OR_SELL_TRAP",
        severity: "CRITICAL",
        category: "HONEYPOT",
        title: "Owner balance manipulation or cannotSellAll restriction detected",
        detail: "GoPlus Labs flagged owner_change_balance or cannot_sell_all trap behavior.",
        scoreImpact: 30,
      });
    }

    if (externalIntel.dexMarket?.flashloanManipulationRisk) {
      score += 18;
      findings.push({
        id: "FLASHLOAN_LIQUIDITY_TRAP",
        severity: "HIGH",
        category: "FLASHLOAN_TRAP",
        title: `Thin liquidity / flashloan manipulation trap risk ($${externalIntel.dexMarket.totalLiquidityUsd} USD liq)`,
        detail: `DexScreener reports $${externalIntel.dexMarket.totalLiquidityUsd} liquidity vs $${externalIntel.dexMarket.volume24hUsd} 24h volume across ${externalIntel.dexMarket.pairCount} Base pairs.`,
        scoreImpact: 18,
      });
    }

    const dep = externalIntel.deployerAndInsider;
    if (dep) {
      if (dep.creatorSanctionedOrIllicit || dep.creatorMaliciousContracts > 0) {
        score += 45;
        findings.push({
          id: "SERIAL_RUG_DEPLOYER",
          severity: "CRITICAL",
          category: "COMPLIANCE",
          title: `Deployer wallet flagged for illicit/malicious history (${dep.creatorMaliciousContracts} malicious contracts)`,
          detail: `Creator ${dep.creatorAddress ?? "unknown"} has prior malicious/honeypot/sanctioned activity on-chain.`,
          scoreImpact: 45,
        });
      }
      if (dep.top10HoldersPercent !== null && dep.top10HoldersPercent >= 55) {
        const impact = dep.top10HoldersPercent >= 80 ? 28 : 16;
        score += impact;
        findings.push({
          id: "INSIDER_BUNDLE_CONCENTRATION",
          severity: dep.top10HoldersPercent >= 80 ? "CRITICAL" : "HIGH",
          category: "LIQUIDITY",
          title: `Top 10 wallets hold ${dep.top10HoldersPercent}% of supply (${dep.bundleRiskLevel} bundle/insider risk)`,
          detail: `High top-holder concentration indicates potential insider bundle or coordinated dump risk. LP locked: ${dep.lpLockedPercent ?? "unknown"}%.`,
          scoreImpact: impact,
        });
      } else if (dep.isFreshDeployer) {
        score += 10;
        findings.push({
          id: "FRESH_DEPLOYER_WALLET",
          severity: "MEDIUM",
          category: "LIQUIDITY",
          title: `Fresh deployer wallet (${dep.creatorTxCount} total txs on Base)`,
          detail: `Token creator ${dep.creatorAddress ?? "unknown"} has minimal on-chain history; exercise heightened caution.`,
          scoreImpact: 10,
        });
      }
    }
  }

  score = Math.min(100, Math.max(0, score));
  const { verdict, recommendedAction } = classifyVerdict(score);

  const honeypotAnalysis: HoneypotAnalysis = {
    isLikelyHoneypot,
    transferSimulationStatus: deepSnap.transferSimulationStatus,
    transferRevertReason: deepSnap.transferRevertReason,
    hasActiveLiquidityPool,
    liquidityPools: deepSnap.liquidityPools,
    ownerBalancePercent,
    burnedSupplyPercent,
  };

  const corePayload = {
    tier: "deep-honeypot" as const,
    target: baseAudit.target,
    risk: {
      score,
      verdict,
      confidenceScore: baseAudit.risk.confidenceScore,
      recommendedAction,
    },
    tokenMetadata: baseAudit.tokenMetadata,
    securitySignals: baseAudit.securitySignals,
    honeypotAnalysis,
    ...(externalIntel ? { externalIntel } : {}),
    findings,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      ...baseAudit.attestation,
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    billing: {
      protocol: "x402",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
      cacheHit,
    },
  };
}

export async function auditBatchContractRisk(params: {
  addresses: string[];
  network: SupportedBaseNetwork;
  paymentNetwork?: SupportedBaseNetwork;
  includeBytecodeMetrics: boolean;
  priceUsd: string;
  payer: string | null;
  inspector: ChainInspector;
  cache?: OracleCache;
}): Promise<BatchRiskAuditResult> {
  const startedAt = Date.now();
  // Deduplicate case-insensitively while preserving order
  const seen = new Set<string>();
  const uniqueAddresses: string[] = [];
  for (const addr of params.addresses) {
    const key = addr.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      uniqueAddresses.push(addr);
    }
  }

  const results = await Promise.all(
    uniqueAddresses.map((address) =>
      auditContractRisk({
        address,
        network: params.network,
        paymentNetwork: params.paymentNetwork,
        includeBytecodeMetrics: params.includeBytecodeMetrics,
        priceUsd: params.priceUsd,
        payer: params.payer,
        inspector: params.inspector,
        cache: params.cache,
      })
    )
  );

  let safeCount = 0;
  let cautionCount = 0;
  let highRiskCount = 0;
  let criticalCount = 0;
  let cacheHits = 0;

  for (const r of results) {
    if (r.risk.verdict === "SAFE") safeCount += 1;
    else if (r.risk.verdict === "CAUTION") cautionCount += 1;
    else if (r.risk.verdict === "HIGH_RISK") highRiskCount += 1;
    else criticalCount += 1;
    if (r.billing.cacheHit) cacheHits += 1;
  }

  const corePayload = {
    tier: "batch-audit" as const,
    chain: params.network,
    summary: {
      totalAudited: results.length,
      safeCount,
      cautionCount,
      highRiskCount,
      criticalCount,
      cacheHits,
    },
    results,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    billing: {
      protocol: "x402",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
    },
  };
}

export async function auditWalletCompliance(params: {
  address: string;
  network: SupportedBaseNetwork;
  paymentNetwork?: SupportedBaseNetwork;
  priceUsd: string;
  payer: string | null;
}): Promise<WalletComplianceResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const netMeta = BASE_NETWORKS[params.network];
  const intel = await fetchWalletComplianceIntel(checksummed, netMeta.chainId);

  const findings: RiskFinding[] = [];
  let score = 0;

  if (intel.details.sanctioned) {
    score += 100;
    findings.push({
      id: "OFAC_SANCTIONED_WALLET",
      severity: "CRITICAL",
      category: "COMPLIANCE",
      title: "OFAC / Sanctioned wallet address detected",
      detail: "Counterparty address is flagged on sanctions lists; block all transactions immediately.",
      scoreImpact: 100,
    });
  }
  if (intel.details.stealingAttack || intel.details.phishingActivities || intel.details.cybercrime) {
    score += 75;
    findings.push({
      id: "ILLICIT_ATTACKER_WALLET",
      severity: "CRITICAL",
      category: "COMPLIANCE",
      title: "Wallet linked to phishing, cybercrime, or stealing attacks",
      detail: `Active threat flags: ${intel.riskFlags.join(", ")}`,
      scoreImpact: 75,
    });
  }
  if (intel.details.moneyLaundering || intel.details.mixer || intel.details.darkwebTransactions) {
    score += 55;
    findings.push({
      id: "AML_MIXER_EXPOSURE",
      severity: "HIGH",
      category: "COMPLIANCE",
      title: "Money laundering, mixer, or darkweb exposure detected",
      detail: `Active AML flags: ${intel.riskFlags.join(", ")}`,
      scoreImpact: 55,
    });
  }
  if (intel.details.honeypotRelatedAddress || intel.details.numberOfMaliciousContractsCreated > 0) {
    score += 60;
    findings.push({
      id: "MALICIOUS_DEPLOYER_WALLET",
      severity: "HIGH",
      category: "COMPLIANCE",
      title: "Wallet linked to honeypot or malicious contract deployments",
      detail: `Malicious contracts deployed: ${intel.details.numberOfMaliciousContractsCreated}`,
      scoreImpact: 60,
    });
  }

  score = Math.min(100, Math.max(0, score));
  const { verdict, recommendedAction } = classifyVerdict(score);

  const corePayload = {
    tier: "wallet-compliance" as const,
    target: {
      address: checksummed,
      chain: params.network,
      chainId: netMeta.chainId,
    },
    compliance: {
      score,
      verdict,
      recommendedAction,
      isSanctioned: intel.isSanctioned,
      riskFlags: intel.riskFlags,
      details: intel.details,
      sourcesSucceeded: intel.sourcesSucceeded,
    },
    findings,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    billing: {
      protocol: "x402",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
    },
  };
}
