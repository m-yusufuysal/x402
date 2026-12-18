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
import type { OracleCache } from "./cache.js";
import type { SupportedBaseNetwork } from "./config.js";
import {
  EVM_CHAIN_CONFIGS,
  getRpcPoolForChain,
  type SupportedEvmChain,
} from "./evm-chains.js";
export { getRpcPoolForChain };
import type {
  BatchRiskAuditResult,
  BuySellSimulation,
  DeepHoneypotAuditResult,
  GasShieldSignal,
  HoneypotAnalysis,
  LiquidityPoolSignal,
  MevAndFlashloanSignals,
  OwnerJustification,
  RiskFinding,
  RiskVerdict,
  SignalRiskLevel,
  TokenRiskAuditResult,
  WalletComplianceResult,
} from "./schemas.js";
import {
  fetchConsensusLayersIntel,
  fetchRecentFunders,
  fetchWalletComplianceIntel,
  type ConsensusLayersIntel,
} from "./threat-intel.js";
import {
  applyCanonicalScoreCap,
  authoritySignals,
  buildDetectiveNarrative,
  buildOwnershipGraph,
  CANONICAL_SCORE_CAP_DEEP,
  CANONICAL_SCORE_CAP_STANDARD,
  checkLookalike,
  computeDataCompleteness,
  ev,
  lpLockSignal,
  type EvidenceLayerStatus,
} from "./detective.js";
import { getDeployerArchive, type DeployerHistory } from "./deployer-archive.js";
import {
  interpretEvidenceWithAi,
  type AiInterpretationDeps,
} from "./ai-interpretation.js";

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
// Verified against Uniswap v2 deployments page + on-chain code presence
// 2026-12-16. Aerodrome router verified the same way (classic AMM router).
const UNISWAP_V2_BASE_ROUTER: Address = "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24";
const AERODROME_V2_BASE_ROUTER: Address = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43";
const SIMULATOR_ACCOUNT: Address = "0x000000000000000000000000000000000000bEEF";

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

const UNISWAP_V2_ROUTER_ABI = parseAbi([
  "function swapExactETHForTokensSupportingFeeOnTransferTokens(uint256 amountOutMin, address[] path, address to, uint256 deadline) payable",
  "function swapExactTokensForETHSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)",
]);

const AERODROME_ROUTER_ABI = parseAbi([
  "function swapExactETHForTokensSupportingFeeOnTransferTokens(uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) payable",
  "function swapExactTokensForETHSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline)",
]);

const TRADERJOE_V1_ROUTER_ABI = parseAbi([
  "function swapExactAVAXForTokensSupportingFeeOnTransferTokens(uint256 amountOutMin, address[] path, address to, uint256 deadline) payable",
  "function swapExactTokensForAVAXSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)",
]);

const ERC20_APPROVE_ABI = parseAbi([
  "function approve(address spender, uint256 amount) returns (bool)",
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

const CALLBACK_REENTRANCY_SELECTOR_HEXES = new Set(
  [
    "tokensReceived(address,address,address,uint256,bytes,bytes)",
    "onERC721Received(address,address,uint256,bytes)",
    "uniswapV2Call(address,uint256,uint256,bytes)",
    "uniswapV3SwapCallback(int256,int256,bytes)",
    "onFlashLoan(address,address,uint256,uint256,bytes)",
  ].map((sig) => keccak256(toBytes(sig)).slice(2, 10).toLowerCase())
);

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
  buySellSimulation?: BuySellSimulation;
}

export interface ChainInspector {
  inspect(address: Address, network: SupportedEvmChain): Promise<OnChainSnapshot>;
  inspectDeep?(
    address: Address,
    network: SupportedEvmChain,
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
  hasCallbackHook: boolean;
  detectedSelectors: typeof PRIVILEGED_SELECTORS;
} {
  const clean = bytecodeHex.startsWith("0x") ? bytecodeHex.slice(2).toLowerCase() : bytecodeHex.toLowerCase();
  const bytes = Buffer.from(clean, "hex");

  let hasSelfDestruct = false;
  let hasDelegateCall = false;
  let hasCallCode = false;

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
    } else if (op === 0xf2) {
      hasCallCode = true;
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
  let hasCallbackHook = hasCallCode;
  if (!hasCallbackHook) {
    for (const selHex of matchedSelectorHexes) {
      if (CALLBACK_REENTRANCY_SELECTOR_HEXES.has(selHex)) {
        hasCallbackHook = true;
        break;
      }
    }
  }

  return { hasSelfDestruct, hasDelegateCall, hasCallbackHook, detectedSelectors };
}

function createEvmPublicClient(
  network: SupportedEvmChain,
  customRpcUrl?: string,
  extraFallbacks: string[] = []
) {
  const cfg = EVM_CHAIN_CONFIGS[network];
  const defaultPrimary = cfg.rpcUrls[0];
  const isCustomOverride = Boolean(customRpcUrl && customRpcUrl !== defaultPrimary);
  const uniqueUrls = isCustomOverride
    ? Array.from(new Set([customRpcUrl!, ...extraFallbacks].filter(Boolean)))
    : getRpcPoolForChain(network, customRpcUrl, extraFallbacks);
  const transports = uniqueUrls.map((url) => http(url, { timeout: 4_500, retryCount: 1 }));

  return createPublicClient({
    chain: cfg.viemChain,
    transport: transports.length > 1 ? fallback(transports, { rank: false }) : transports[0],
  });
}


/**
 * Real buy→sell simulation via eth_simulateV1 with a state-override funded
 * simulator account: buy 0.001 ETH worth through the V2 router, approve,
 * then sell the full received amount back in the same simulated block
 * sequence. This exercises the actual swap path (pair, router, token
 * transfer restrictions/taxes) instead of inferring sellability from a
 * 1-wei transfer. Limits: V2 pools only (Uniswap V2 / Aerodrome classic),
 * one small size, current block state; a pass does not prove sellability
 * at size or after future admin changes.
 */
const SIMULATE_RPC_URLS = [
  "https://base-rpc.publicnode.com",
  "https://mainnet.base.org",
  "https://base.drpc.org",
];
const TRANSFER_TOPIC_HEX =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

interface SimulateCallResult {
  status?: string;
  logs?: Array<{ address?: string; topics?: string[]; data?: string }>;
  error?: { message?: string };
}

async function ethSimulateV1(
  calls: Array<Record<string, unknown>>,
  network: SupportedEvmChain = "base"
): Promise<SimulateCallResult[] | null> {
  const overrides: Record<string, { balance: string }> = {};
  overrides[SIMULATOR_ACCOUNT] = { balance: "0xde0b6b3a7640000" }; // 1 native coin (ETH/BNB/POL/AVAX)
  const rpcUrls = getRpcPoolForChain(
    network,
    undefined,
    network === "base" ? ["https://base.drpc.org"] : []
  );
  for (const url of rpcUrls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);
    try {
      const res = await fetch(url, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json", "User-Agent": "BaseGuard-x402-Oracle/1.0" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_simulateV1",
          params: [
            {
              blockStateCalls: [{ stateOverrides: overrides, calls }],
              traceTransfers: false,
              validation: false,
            },
            "latest",
          ],
        }),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as {
        result?: Array<{ calls?: SimulateCallResult[] }>;
        error?: unknown;
      };
      const simCalls = json.result?.[0]?.calls;
      if (Array.isArray(simCalls)) return simCalls;
    } catch {
      // try next RPC
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

function transferAmountTo(
  logs: SimulateCallResult["logs"],
  token: string,
  recipient: string
): bigint | null {
  let total: bigint | null = null;
  for (const log of logs ?? []) {
    if (
      log.address?.toLowerCase() === token.toLowerCase() &&
      log.topics?.[0]?.toLowerCase() === TRANSFER_TOPIC_HEX &&
      log.topics?.[2]?.toLowerCase().endsWith(recipient.slice(2).toLowerCase()) &&
      log.data
    ) {
      total = (total ?? 0n) + BigInt(log.data);
    }
  }
  return total;
}

export async function simulateBuySell(params: {
  tokenAddress: Address;
  pool: LiquidityPoolSignal;
  network?: SupportedEvmChain;
}): Promise<BuySellSimulation> {
  const network: SupportedEvmChain = params.network ?? "base";
  const netMeta = EVM_CHAIN_CONFIGS[network];
  const base: BuySellSimulation = {
    status: "UNAVAILABLE",
    dex: params.pool.dex,
    pairAddress: params.pool.pairAddress,
    buyEthAmount: "0.001",
    tokensReceivedRaw: null,
    tokensDeliveredToPairRaw: null,
    effectiveSellTaxPercent: null,
    detail: "",
  };
  const dexSpec = netMeta.v2Dexes.find((d) => d.dex === params.pool.dex);
  const style = dexSpec?.style ?? (params.pool.dex === "aerodrome-v2" ? "aerodrome-v2" : "uniswap-v2");
  const router =
    dexSpec?.router ??
    (style === "aerodrome-v2" ? AERODROME_V2_BASE_ROUTER : UNISWAP_V2_BASE_ROUTER);
  const factory =
    dexSpec?.factory ??
    (style === "aerodrome-v2" ? AERODROME_V2_BASE_FACTORY : UNISWAP_V2_BASE_FACTORY);
  const wrappedNative = netMeta.wrappedNativeAddress;
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  const buyData =
    style === "aerodrome-v2"
      ? encodeFunctionData({
          abi: AERODROME_ROUTER_ABI,
          functionName: "swapExactETHForTokensSupportingFeeOnTransferTokens",
          args: [
            0n,
            [
              {
                from: wrappedNative,
                to: params.tokenAddress,
                stable: false,
                factory,
              },
            ],
            SIMULATOR_ACCOUNT,
            deadline,
          ],
        })
      : style === "traderjoe-v1"
        ? encodeFunctionData({
            abi: TRADERJOE_V1_ROUTER_ABI,
            functionName: "swapExactAVAXForTokensSupportingFeeOnTransferTokens",
            args: [0n, [wrappedNative, params.tokenAddress], SIMULATOR_ACCOUNT, deadline],
          })
        : encodeFunctionData({
            abi: UNISWAP_V2_ROUTER_ABI,
            functionName: "swapExactETHForTokensSupportingFeeOnTransferTokens",
            args: [0n, [wrappedNative, params.tokenAddress], SIMULATOR_ACCOUNT, deadline],
          });
  const buyCall = {
    from: SIMULATOR_ACCOUNT,
    to: router,
    value: "0x38d7ea4c68000", // 0.001 native coin
    data: buyData,
  };

  const phase1 = await ethSimulateV1([buyCall], network);
  if (!phase1 || phase1.length < 1) {
    return {
      ...base,
      detail: `eth_simulateV1 unavailable on ${netMeta.displayName} RPC fallbacks; buy/sell not measured.`,
    };
  }
  if (phase1[0].status !== "0x1") {
    return {
      ...base,
      status: "BUY_REVERTED",
      detail: `Simulated 0.001 ${netMeta.nativeSymbol} buy through ${params.pool.dex} router on ${netMeta.displayName} reverted${phase1[0].error?.message ? `: ${phase1[0].error.message.slice(0, 160)}` : ""}.`,
    };
  }
  const received = transferAmountTo(phase1[0].logs, params.tokenAddress, SIMULATOR_ACCOUNT);
  if (received === null || received <= 0n) {
    return {
      ...base,
      status: "BUY_REVERTED",
      detail: "Simulated buy succeeded at router level but delivered zero tokens to the buyer (100% buy tax or transfer trap).",
    };
  }

  const approveCall = {
    from: SIMULATOR_ACCOUNT,
    to: params.tokenAddress,
    data: encodeFunctionData({
      abi: ERC20_APPROVE_ABI,
      functionName: "approve",
      args: [router, received],
    }),
  };
  const sellData =
    style === "aerodrome-v2"
      ? encodeFunctionData({
          abi: AERODROME_ROUTER_ABI,
          functionName: "swapExactTokensForETHSupportingFeeOnTransferTokens",
          args: [
            received,
            0n,
            [
              {
                from: params.tokenAddress,
                to: wrappedNative,
                stable: false,
                factory,
              },
            ],
            SIMULATOR_ACCOUNT,
            deadline,
          ],
        })
      : style === "traderjoe-v1"
        ? encodeFunctionData({
            abi: TRADERJOE_V1_ROUTER_ABI,
            functionName: "swapExactTokensForAVAXSupportingFeeOnTransferTokens",
            args: [received, 0n, [params.tokenAddress, wrappedNative], SIMULATOR_ACCOUNT, deadline],
          })
        : encodeFunctionData({
            abi: UNISWAP_V2_ROUTER_ABI,
            functionName: "swapExactTokensForETHSupportingFeeOnTransferTokens",
            args: [received, 0n, [params.tokenAddress, wrappedNative], SIMULATOR_ACCOUNT, deadline],
          });
  const sellCall = { from: SIMULATOR_ACCOUNT, to: router, data: sellData };

  const phase2 = await ethSimulateV1([buyCall, approveCall, sellCall], network);
  if (!phase2 || phase2.length < 3) {
    return {
      ...base,
      tokensReceivedRaw: received.toString(),
      detail: "Buy simulated but sell phase eth_simulateV1 unavailable; sellability not measured.",
    };
  }
  if (phase2[1].status !== "0x1" || phase2[2].status !== "0x1") {
    const failedStep = phase2[1].status !== "0x1" ? "approve" : "sell";
    const err = phase2[failedStep === "approve" ? 1 : 2].error?.message;
    return {
      ...base,
      status: "SELL_REVERTED",
      tokensReceivedRaw: received.toString(),
      detail: `Simulated buy delivered ${received.toString()} raw tokens, but the ${failedStep} step reverted${err ? `: ${err.slice(0, 160)}` : ""} — classic honeypot exit trap evidence.`,
    };
  }
  const delivered = transferAmountTo(phase2[2].logs, params.tokenAddress, params.pool.pairAddress);
  const effectiveSellTaxPercent =
    delivered !== null && received > 0n
      ? Number((((received - delivered) * 10_000n) / received).toString()) / 100
      : null;
  return {
    ...base,
    status: "PASSED",
    tokensReceivedRaw: received.toString(),
    tokensDeliveredToPairRaw: delivered?.toString() ?? null,
    effectiveSellTaxPercent,
    detail: `Simulated 0.001 ETH buy then full sell through ${params.pool.dex} router both succeeded (eth_simulateV1, state-override simulator). Effective sell tax ${effectiveSellTaxPercent ?? "unknown"}%. One small size at current block state; not proof of sellability at size.`,
  };
}

export function createViemChainInspector(
  rpcOverrides?: Partial<Record<SupportedEvmChain, string>>,
  fallbackRpcOverrides?: Partial<Record<SupportedEvmChain, string[]>>
): ChainInspector {
  const clients = new Map<SupportedEvmChain, ReturnType<typeof createEvmPublicClient>>();

  function getClient(network: SupportedEvmChain) {
    let client = clients.get(network);
    if (!client) {
      client = createEvmPublicClient(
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
    async inspect(address: Address, network: SupportedEvmChain): Promise<OnChainSnapshot> {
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
      network: SupportedEvmChain,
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

      const netMeta = EVM_CHAIN_CONFIGS[network];
      const quotes: Array<{ symbol: LiquidityPoolSignal["quoteSymbol"]; address: Address }> = [
        { symbol: netMeta.wrappedNativeSymbol, address: netMeta.wrappedNativeAddress },
        { symbol: "USDC", address: netMeta.usdcAddress },
      ];

      // 1. Check canonical V2 DEX pools across all 9 EVM mainnets
      const poolChecks: Array<Promise<LiquidityPoolSignal | null>> = [];
      for (const quote of netMeta.v2Dexes.length > 0 ? quotes : []) {
        if (quote.address.toLowerCase() === address.toLowerCase()) continue;

        for (const dexSpec of netMeta.v2Dexes) {
          poolChecks.push(
            (async () => {
              const pairAddr = await safeRead(() =>
                dexSpec.style === "aerodrome-v2"
                  ? client.readContract({
                      address: dexSpec.factory,
                      abi: AERODROME_FACTORY_ABI,
                      functionName: "getPool",
                      args: [address, quote.address, false],
                    })
                  : client.readContract({
                      address: dexSpec.factory,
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
                dex: dexSpec.dex,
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

      // 4. Real buy->sell simulation on the deepest wrapped-native-quoted V2 pool across all 9 EVM mainnets.
      const wethPool =
        liquidityPools.find((p) => p.hasLiquidity && p.quoteSymbol === netMeta.wrappedNativeSymbol) ?? null;
      const buySellSimulation: BuySellSimulation = wethPool
        ? await simulateBuySell({ tokenAddress: address, pool: wethPool, network })
        : {
            status: "NO_ACTIVE_POOL",
            dex: null,
            pairAddress: null,
            buyEthAmount: "0.001",
            tokensReceivedRaw: null,
            tokensDeliveredToPairRaw: null,
            effectiveSellTaxPercent: null,
            detail: `No active ${netMeta.wrappedNativeSymbol}-quoted V2 classic pool on ${netMeta.displayName}; buy/sell simulation not measured (may trade on V3/CLMM or be illiquid).`,
          };

      return {
        liquidityPools,
        ownerBalanceRaw: ownerBal !== null ? ownerBal.toString() : null,
        burnedBalanceRaw: burnedTotal !== null ? burnedTotal.toString() : null,
        transferSimulationStatus,
        transferRevertReason,
        buySellSimulation,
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

function computeGasShield(params: {
  tier: "standard" | "deep";
  rpcReachable: boolean;
  accountType: "SMART_CONTRACT" | "EOA";
  isErc20Compliant: boolean;
  hasSelfDestructOpcode: boolean;
  detectedPrivilegedSelectors: string[];
  recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
  transferSimulationStatus?: HoneypotAnalysis["transferSimulationStatus"];
  isLikelyHoneypot?: boolean;
  hasActiveLiquidityPool?: boolean;
  maxSellTaxPercent?: number;
  cannotSellAllOrBalanceTrap?: boolean;
  totalLiquidityUsd?: number | null;
}): GasShieldSignal {
  let prob = 0.02;
  const reasons: string[] = [];

  if (!params.rpcReachable) {
    prob = Math.max(prob, 0.55);
    reasons.push("RPC inspection unavailable");
  } else if (params.accountType === "EOA") {
    prob = Math.max(prob, 0.95);
    reasons.push("target is EOA (ERC-20 swap/transfer call will revert)");
  } else {
    if (!params.isErc20Compliant) {
      prob += 0.25;
      reasons.push("incomplete ERC-20 interface");
    }
    if (params.hasSelfDestructOpcode) {
      prob += 0.4;
      reasons.push("SELFDESTRUCT opcode present");
    }
    const highRevertSelectors = params.detectedPrivilegedSelectors.filter((s) =>
      /setTax|setFee|blacklist|pause/i.test(s)
    );
    if (highRevertSelectors.length > 0) {
      prob += Math.min(0.4, highRevertSelectors.length * 0.14);
      reasons.push(`privileged revert-capable selectors (${highRevertSelectors.join(", ")})`);
    }
  }

  if (params.tier === "deep") {
    if (params.transferSimulationStatus === "REVERTED" || params.isLikelyHoneypot) {
      prob = Math.max(prob, 0.98);
      reasons.push("L3_EVM_SIMULATION transfer/swap reverted");
    }
    if (params.cannotSellAllOrBalanceTrap) {
      prob = Math.max(prob, 0.92);
      reasons.push("sell-restriction or balance-mutation trap detected");
    }
    if ((params.maxSellTaxPercent ?? 0) >= 30) {
      prob += 0.35;
      reasons.push(`extreme sell tax (${params.maxSellTaxPercent}%)`);
    } else if ((params.maxSellTaxPercent ?? 0) >= 10) {
      prob += 0.15;
      reasons.push(`elevated sell tax (${params.maxSellTaxPercent}%)`);
    }
    if (
      params.accountType === "SMART_CONTRACT" &&
      params.hasActiveLiquidityPool === false &&
      (params.totalLiquidityUsd === null ||
        params.totalLiquidityUsd === undefined ||
        params.totalLiquidityUsd < 1_000)
    ) {
      prob += 0.28;
      reasons.push("no active V2 liquidity pool");
    }
  }

  const revertProbability = Number(Math.min(0.99, Math.max(0.01, prob)).toFixed(2));
  const blockFailedExecution =
    revertProbability >= 0.5 || params.recommendedAction === "BLOCK";
  const estimatedSavedGasUsd = blockFailedExecution
    ? params.tier === "deep"
      ? 1.85
      : 0.45
    : 0;

  return {
    revertProbability,
    estimatedSavedGasUsd,
    blockFailedExecution,
    reason:
      reasons.length > 0
        ? reasons.join("; ")
        : "Low revert probability; safe for pre-execution routing.",
  };
}

function computeMevAndFlashloanSignals(params: {
  riskScore: number;
  recommendedAction: "ALLOW" | "REQUIRE_MANUAL_REVIEW" | "BLOCK";
  hasDelegateCallOpcode: boolean;
  isUpgradeableProxy: boolean;
  hasCallbackHook: boolean;
  accountType: "SMART_CONTRACT" | "EOA";
  isErc20Compliant: boolean;
  hasActiveLiquidityPool?: boolean;
  totalLiquidityUsd?: number | null;
  volume24hUsd?: number | null;
  flashloanManipulationRisk?: boolean;
  maxTaxPercent?: number;
  top10HoldersPercent?: number | null;
}): MevAndFlashloanSignals {
  const liq = params.totalLiquidityUsd ?? null;
  const vol = params.volume24hUsd ?? null;
  const thinLiquidityTrap = Boolean(
    params.flashloanManipulationRisk ||
      (liq !== null && liq < 10_000) ||
      (params.hasActiveLiquidityPool === false && params.accountType === "SMART_CONTRACT")
  );
  const flashloanManipulationRisk = Boolean(
    params.flashloanManipulationRisk ||
      (liq !== null && liq > 0 && vol !== null && vol / liq > 25)
  );

  let poolImbalanceRisk: SignalRiskLevel = "LOW";
  if (flashloanManipulationRisk || (liq !== null && liq < 2_500)) {
    poolImbalanceRisk = "CRITICAL";
  } else if (thinLiquidityTrap || (params.top10HoldersPercent ?? 0) >= 60) {
    poolImbalanceRisk = "HIGH";
  } else if ((liq !== null && liq < 50_000) || params.riskScore >= 20) {
    poolImbalanceRisk = "MEDIUM";
  }

  let sandwichSlippageRisk: SignalRiskLevel = "LOW";
  if (
    params.recommendedAction === "BLOCK" ||
    flashloanManipulationRisk ||
    (params.maxTaxPercent ?? 0) >= 20
  ) {
    sandwichSlippageRisk = "CRITICAL";
  } else if (thinLiquidityTrap || (params.maxTaxPercent ?? 0) >= 8 || params.riskScore >= 45) {
    sandwichSlippageRisk = "HIGH";
  } else if (params.riskScore >= 20 || !params.isErc20Compliant) {
    sandwichSlippageRisk = "MEDIUM";
  }

  const delegateCallRisk = Boolean(params.hasDelegateCallOpcode);
  const callbackReentrancyRisk = Boolean(
    params.hasCallbackHook || (params.hasDelegateCallOpcode && !params.isUpgradeableProxy)
  );

  const recommendedMaxSlippageBps =
    params.recommendedAction === "BLOCK"
      ? 0
      : sandwichSlippageRisk === "HIGH"
        ? 100
        : sandwichSlippageRisk === "MEDIUM"
          ? 75
          : 50;

  return {
    thinLiquidityTrap,
    poolImbalanceRisk,
    sandwichSlippageRisk,
    delegateCallRisk,
    callbackReentrancyRisk,
    flashloanManipulationRisk,
    recommendedMaxSlippageBps,
  };
}

function buildOwnerJustification(params: {
  tier: "standard" | "deep" | "batch" | "compliance";
  costUsd: string;
  targetLabel: string;
  verdict: string;
  score: number;
  recommendedAction: string;
  attestationRef: string;
  gasSavedUsd?: number;
}): OwnerJustification {
  const protectedByTier: Record<typeof params.tier, string[]> = {
    standard: [
      "honeypot_bytecode",
      "upgradeable_proxy_backdoor",
      "selfdestruct_drain",
      "revert_gas_burn",
    ],
    deep: [
      "honeypot_unsellable_trap",
      "rug_pull_deployer",
      "holder_concentration_linked_clusters",
      "flashloan_liquidity_trap",
      "revert_gas_burn",
    ],
    batch: [
      "multi_token_honeypot",
      "upgradeable_proxy_backdoor",
      "selfdestruct_drain",
      "revert_gas_burn",
    ],
    compliance: [
      "ofac_sanctions_violation",
      "aml_mixer_exposure",
      "phishing_cybercrime_counterparty",
      "malicious_deployer_interaction",
    ],
  };

  const gasNote =
    params.gasSavedUsd && params.gasSavedUsd > 0
      ? ` Blocked likely failed execution (~$${params.gasSavedUsd.toFixed(2)} estimated gas/MEV burn avoided).`
      : "";

  const humanReadableReason =
    params.tier === "batch"
      ? `Paid ${params.costUsd} via BaseGuard Pre-Execution Risk Engine to batch-audit ${params.targetLabel} before routing capital (${params.verdict}). Verifiable SHA-256 attestation: ${params.attestationRef}.`
      : `Paid ${params.costUsd} via BaseGuard Pre-Execution Risk Engine to audit ${params.targetLabel} (verdict: ${params.verdict}, score: ${params.score}/100, action: ${params.recommendedAction}) prior to transaction execution.${gasNote} Verifiable SHA-256 attestation: ${params.attestationRef}.`;

  return {
    costUsd: params.costUsd,
    protectedAgainst: protectedByTier[params.tier],
    humanReadableReason,
    attestationRef: params.attestationRef,
    roiContext: `${params.costUsd} pre-execution verification vs. potential principal loss, OFAC compliance breach, or failed-transaction gas burn.`,
  };
}

const FINDING_EVIDENCE_SOURCE: Record<string, string> = {
  PROXY: "Chain RPC EIP-1967 storage slot read",
  PRIVILEGE: "BaseGuard bytecode selector scan (chain RPC)",
  OPCODE: "BaseGuard bytecode opcode scan (chain RPC)",
  ERC20: "Chain RPC ERC-20 view calls",
  ACCOUNT_TYPE: "Chain RPC eth_getCode",
  LIQUIDITY: "Chain RPC pool reserve reads / DexScreener API",
  HONEYPOT: "BaseGuard eth_call simulation / Honeypot.is API / GoPlus Token Security API",
  COMPLIANCE: "GoPlus Address Security API",
  FLASHLOAN_TRAP: "DexScreener API liquidity/volume aggregation",
  LOOKALIKE: "BaseGuard canonical-token registry (on-chain symbol verification)",
  AUTHORITY: "GoPlus Token Security API",
  OWNERSHIP_GRAPH: "GoPlus Token Security API (holders) + Blockscout API (bounded funder sample)",
};

/** Guarantees every finding carries at least one sourced evidence item. */
const FINDING_ID_EVIDENCE_SOURCE: Record<string, string> = {
  ACTIVE_OWNER: "Chain RPC owner() call",
  EIP1967_PROXY: "Chain RPC EIP-1967 storage slot read",
  RPC_UNAVAILABLE: "Chain RPC (no response within timeout)",
  EOA_NOT_CONTRACT: "Chain RPC eth_getCode (empty bytecode)",
  NON_STANDARD_ERC20: "Chain RPC ERC-20 view calls",
  HONEYPOT_TRANSFER_REVERTED: "BaseGuard 1-wei eth_call transfer simulation (chain RPC)",
  NO_ACTIVE_V2_LIQUIDITY: "BaseGuard Uniswap V2 / Aerodrome V2 factory + reserve reads (chain RPC)",
  OWNER_SUPPLY_CONCENTRATION: "Chain RPC balanceOf(owner) / totalSupply",
  HIGH_SWAP_TAX: "GoPlus Token Security API + Honeypot.is API",
  OWNER_BALANCE_OR_SELL_TRAP: "GoPlus Token Security API",
  FLASHLOAN_LIQUIDITY_TRAP: "DexScreener API liquidity/volume aggregation",
  SERIAL_RUG_DEPLOYER: "GoPlus Address Security API (creator wallet)",
  FRESH_DEPLOYER_WALLET: "Chain RPC eth_getTransactionCount (creator wallet nonce)",
};

function enrichFindingEvidence(findings: RiskFinding[], checkedAt: string): RiskFinding[] {
  return findings.map((f) =>
    f.evidence && f.evidence.length > 0
      ? f
      : {
          ...f,
          evidence: [
            ev(
              `finding.${f.id.toLowerCase()}`,
              f.title,
              FINDING_ID_EVIDENCE_SOURCE[f.id] ??
                FINDING_EVIDENCE_SOURCE[f.category] ??
                "BaseGuard deterministic checks",
              checkedAt
            ),
          ],
        }
  );
}

export async function auditContractRisk(params: {
  address: string;
  network: SupportedEvmChain;
  paymentNetwork?: SupportedBaseNetwork;
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
  includeBytecodeMetrics: boolean;
  priceUsd: string;
  payer: string | null;
  inspector: ChainInspector;
  cache?: OracleCache;
}): Promise<TokenRiskAuditResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const netMeta = EVM_CHAIN_CONFIGS[params.network];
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
  let hasCallbackHook = false;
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
      detail: "Chain RPC node did not respond within timeout; treat unverified contract with caution.",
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
    hasCallbackHook = scan.hasCallbackHook;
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
      if (implScan.hasCallbackHook) {
        hasCallbackHook = true;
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

  const checkedAt = new Date().toISOString();
  const chainDisplayName = EVM_CHAIN_CONFIGS[params.network].displayName;
  const lookalikeCheck = checkLookalike(snapshot.symbol, checksummed, params.network);
  if (lookalikeCheck.status === "LOOKALIKE_SYMBOL") {
    riskScore += 45;
    findings.push({
      id: "LOOKALIKE_CANONICAL_SYMBOL",
      severity: "CRITICAL",
      category: "LOOKALIKE",
      title: `Symbol ${snapshot.symbol} impersonates canonical ${lookalikeCheck.canonicalName} at a different address`,
      detail: `This contract uses the symbol ${snapshot.symbol}, whose canonical ${chainDisplayName} deployment is ${lookalikeCheck.canonicalAddress}. This address (${checksummed}) is not that contract.`,
      scoreImpact: 45,
      evidence: [
        ev("erc20.symbol", snapshot.symbol, `${chainDisplayName} RPC symbol() call`, checkedAt),
        ev("canonical.address", lookalikeCheck.canonicalAddress, "BaseGuard canonical-token registry (on-chain symbol verification)", checkedAt),
        ev("target.address", checksummed, "Audit request", checkedAt),
      ],
    });
  } else if (lookalikeCheck.status === "CANONICAL_MATCH") {
    findings.push({
      id: "CANONICAL_TOKEN_MATCH",
      severity: "INFO",
      category: "LOOKALIKE",
      title: `Canonical ${chainDisplayName} deployment of ${snapshot.symbol}`,
      detail: `Address matches the canonical ${lookalikeCheck.canonicalName} deployment on ${chainDisplayName}; no lookalike impersonation.`,
      scoreImpact: 0,
      evidence: [
        ev("canonical.address", lookalikeCheck.canonicalAddress, "BaseGuard canonical-token registry (on-chain symbol verification)", checkedAt),
      ],
    });
  }

  riskScore = Math.min(100, Math.max(0, riskScore));
  const canonicalCap = applyCanonicalScoreCap({
    score: riskScore,
    lookalike: lookalikeCheck,
    cap: CANONICAL_SCORE_CAP_STANDARD,
    checkedAt,
  });
  riskScore = canonicalCap.score;
  if (canonicalCap.capFinding) {
    findings.push({ ...canonicalCap.capFinding, category: "LOOKALIKE" });
  }
  const { verdict, recommendedAction } = classifyVerdict(riskScore);

  const enrichedFindings = enrichFindingEvidence(findings, checkedAt);
  const dataCompleteness = computeDataCompleteness(
    [
      {
        id: "bytecode_scan",
        label: "Bytecode/opcode/selector scan",
        status: snapshot.rpcReachable && hasCode ? "MEASURED" : snapshot.rpcReachable ? "MEASURED" : "FAILED",
        source: "BaseGuard scan over chain RPC eth_getCode",
        detail: snapshot.rpcReachable ? "bytecode read" : "Chain RPC unreachable",
      },
      {
        id: "proxy_inspection",
        label: "EIP-1967 proxy inspection",
        status: snapshot.rpcReachable ? "MEASURED" : "FAILED",
        source: "Chain RPC storage slot reads",
        detail: isUpgradeableProxy ? "proxy implementation inspected" : "no EIP-1967 proxy slot set",
      },
      {
        id: "erc20_metadata",
        label: "ERC-20 metadata + owner",
        status: snapshot.symbol !== null ? "MEASURED" : "NOT_MEASURED",
        source: "Chain RPC ERC-20 view calls",
        detail: snapshot.symbol !== null ? "symbol/decimals/supply read" : "metadata calls did not answer",
      },
      {
        id: "lookalike_check",
        label: "Canonical-token lookalike check",
        status: lookalikeCheck.status === "NOT_MEASURED" ? "NOT_MEASURED" : "MEASURED",
        source: "BaseGuard canonical-token registry",
        detail: lookalikeCheck.status,
      },
      {
        id: "transfer_simulation",
        label: "Transfer/swap simulation",
        status: "NOT_MEASURED",
        source: "Deep tier only (eth_call + Honeypot.is)",
        detail: "not part of the standard tier",
      },
      {
        id: "vendor_authority_flags",
        label: "Vendor authority/honeypot flags",
        status: "NOT_MEASURED",
        source: "Deep tier only (GoPlus)",
        detail: "not part of the standard tier",
      },
      {
        id: "liquidity_telemetry",
        label: "DEX liquidity telemetry",
        status: "NOT_MEASURED",
        source: "Deep tier only (DexScreener + V2 reserves)",
        detail: "not part of the standard tier",
      },
      {
        id: "ownership_graph",
        label: "Holder/deployer ownership graph",
        status: "NOT_MEASURED",
        source: "Deep tier only (GoPlus holders + Base RPC eth_getLogs)",
        detail: "not part of the standard tier",
      },
    ],
    snapshot.rpcReachable
  );
  const confidenceScore = dataCompleteness.confidenceScore;
  const detectiveNarrative = buildDetectiveNarrative({
    symbol: snapshot.symbol,
    address: checksummed,
    score: riskScore,
    verdict,
    recommendedAction,
    findings: enrichedFindings,
    dataCompleteness,
    lookalike: lookalikeCheck,
  });

  const gasShield = computeGasShield({
    tier: "standard",
    rpcReachable: snapshot.rpcReachable,
    accountType,
    isErc20Compliant,
    hasSelfDestructOpcode,
    detectedPrivilegedSelectors,
    recommendedAction,
  });

  const mevAndFlashloanSignals = computeMevAndFlashloanSignals({
    riskScore,
    recommendedAction,
    hasDelegateCallOpcode,
    isUpgradeableProxy,
    hasCallbackHook,
    accountType,
    isErc20Compliant,
  });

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
    gasShield,
    mevAndFlashloanSignals,
    findings: enrichedFindings,
    detectiveNarrative,
    dataCompleteness,
    lookalikeCheck,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  const ownerJustification = buildOwnerJustification({
    tier: "standard",
    costUsd: params.priceUsd,
    targetLabel: snapshot.symbol ? `${snapshot.symbol} (${checksummed})` : checksummed,
    verdict,
    score: riskScore,
    recommendedAction,
    attestationRef: payloadHash,
    gasSavedUsd: gasShield.estimatedSavedGasUsd,
  });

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
    ownerJustification,
    billing: {
      protocol: "x402",
      paymentRail: params.paymentRail ?? "x402-usdc",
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
  network: SupportedEvmChain;
  paymentNetwork?: SupportedBaseNetwork;
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
  includeBytecodeMetrics: boolean;
  priceUsd: string;
  payer: string | null;
  inspector: ChainInspector;
  cache?: OracleCache;
  /** Test/override hook for the optional DeepSeek narration layer. */
  aiInterpretationDeps?: AiInterpretationDeps;
}): Promise<DeepHoneypotAuditResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const chainCfg = EVM_CHAIN_CONFIGS[params.network];
  const cacheKey = `${params.network}:${checksummed.toLowerCase()}`;
  const baseAudit = await auditContractRisk(params);

  const cachedDeep = params.cache?.deepSnapshots.get(cacheKey);
  const cacheHit = Boolean(baseAudit.billing.cacheHit && cachedDeep);

  const [deepSnap, consensusLayers] = await Promise.all([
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
    // Query named third-party evidence sources on EVM mainnets (GoPlus, Honeypot.is, DexScreener)
    !chainCfg.isTestnet
      ? fetchConsensusLayersIntel(checksummed, chainCfg.chainId)
      : Promise.resolve(undefined as ConsensusLayersIntel | undefined),
  ]);

  const findings = [...baseAudit.findings];
  let score = baseAudit.risk.score;
  const checkedAtDeep = new Date().toISOString();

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
      title: "Simulated ERC-20 transfer reverted (unsellable-transfer evidence)",
      detail: `L3_EVM_SIMULATION eth_call transfer reverted: ${deepSnap.transferRevertReason ?? "unknown revert"}`,
      scoreImpact: 45,
    });
  }

  const buySell = deepSnap.buySellSimulation;
  if (buySell?.status === "SELL_REVERTED") {
    isLikelyHoneypot = true;
    // Same unsellable-exit event as a reverted transfer simulation: score
    // the increment only when that already fired (+45), else full weight.
    const impact = deepSnap.transferSimulationStatus === "REVERTED" ? 10 : 45;
    score += impact;
    findings.push({
      id: "BUY_SELL_SIMULATION_SELL_REVERTED",
      severity: "CRITICAL",
      category: "HONEYPOT",
      title: "Buy succeeded but simulated sell reverted (honeypot exit trap)",
      detail: buySell.detail,
      scoreImpact: impact,
      evidence: [
        ev("simulation.buy_sell_status", buySell.status, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
        ev("simulation.tokens_received_raw", buySell.tokensReceivedRaw, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
        ev("simulation.dex", buySell.dex, "BaseGuard V2 pool discovery (chain RPC)", checkedAtDeep),
      ],
    });
  } else if (buySell?.status === "BUY_REVERTED") {
    score += 25;
    findings.push({
      id: "BUY_SELL_SIMULATION_BUY_REVERTED",
      severity: "HIGH",
      category: "HONEYPOT",
      title: "Simulated buy reverted or delivered zero tokens",
      detail: buySell.detail,
      scoreImpact: 25,
      evidence: [
        ev("simulation.buy_sell_status", buySell.status, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
      ],
    });
  } else if (buySell?.status === "PASSED") {
    findings.push({
      id: "BUY_SELL_SIMULATION_PASSED",
      severity: "INFO",
      category: "HONEYPOT",
      title: `Buy->sell simulation passed (effective sell tax ${buySell.effectiveSellTaxPercent ?? "unknown"}%)`,
      detail: buySell.detail,
      scoreImpact: 0,
      evidence: [
        ev("simulation.buy_sell_status", buySell.status, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
        ev("simulation.effective_sell_tax_percent", buySell.effectiveSellTaxPercent, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
      ],
    });
    if ((buySell.effectiveSellTaxPercent ?? 0) >= 30) {
      score += 20;
      findings.push({
        id: "BUY_SELL_SIMULATION_HIGH_SELL_TAX",
        severity: "HIGH",
        category: "HONEYPOT",
        title: `Simulated sell delivered only ${100 - (buySell.effectiveSellTaxPercent ?? 0)}% of sold tokens to the pair`,
        detail: "Effective sell tax measured by BaseGuard's own buy->sell simulation, independent of vendor tax fields.",
        scoreImpact: 20,
        evidence: [
          ev("simulation.effective_sell_tax_percent", buySell.effectiveSellTaxPercent, "BaseGuard eth_simulateV1 buy->sell simulation (Base RPC, state override)", checkedAtDeep),
        ],
      });
    }
  }

  if (baseAudit.target.accountType === "SMART_CONTRACT" && !hasActiveLiquidityPool) {
    score += 12;
    findings.push({
      id: "NO_ACTIVE_V2_LIQUIDITY",
      severity: "LOW",
      category: "LIQUIDITY",
      title: "No active Uniswap V2 / Aerodrome V2 liquidity pool detected",
      detail: "L4_MEV_LIQUIDITY found no funded WETH/USDC V2 pool on checked Base DEX factories (may trade on V3 or be illiquid).",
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

  let maxSellTax = 0;
  let maxBuyTax = 0;
  let cannotSellAllOrBalanceTrap = false;

  // Merge third-party evidence findings (L3-L6); sources are named in each finding
  if (consensusLayers) {
    // Also record L1_BYTECODE_VM & L2_PROXY_IMPL as queried/succeeded in consensusLayers
    if (!consensusLayers.layersQueried.includes("L1_BYTECODE_VM")) {
      consensusLayers.layersQueried.unshift("L1_BYTECODE_VM", "L2_PROXY_IMPL");
    }
    if (!consensusLayers.layersSucceeded.includes("L1_BYTECODE_VM")) {
      consensusLayers.layersSucceeded.unshift("L1_BYTECODE_VM", "L2_PROXY_IMPL");
    }

    if (consensusLayers.contractTelemetry?.isHoneypot || consensusLayers.swapSimulation?.isHoneypot) {
      isLikelyHoneypot = true;
      // One event, one score: if our own transfer simulation already scored
      // the revert (+45), vendor honeypot flags corroborate it and only add
      // the increment to the combined honeypot weight (55 total).
      const ownRevertScored = deepSnap.transferSimulationStatus === "REVERTED";
      const impact = ownRevertScored ? 10 : 55;
      score += impact;
      findings.push({
        id: "VENDOR_CONFIRMED_HONEYPOT",
        severity: "CRITICAL",
        category: "HONEYPOT",
        title: "Honeypot reported by GoPlus and/or Honeypot.is simulation",
        detail:
          (consensusLayers.swapSimulation?.honeypotReason ||
            "GoPlus/Honeypot.is flagged this token as unsellable (honeypot).") +
          (ownRevertScored
            ? " BaseGuard's own transfer simulation already scored the same unsellable-transfer event (+45); this adds only the +10 corroboration increment, not a second full honeypot score."
            : ""),
        scoreImpact: impact,
        evidence: [
          ev("goplus.is_honeypot", consensusLayers.contractTelemetry?.isHoneypot ?? null, "GoPlus Token Security API", checkedAtDeep),
          ev("honeypot_is.isHoneypot", consensusLayers.swapSimulation?.isHoneypot ?? null, "Honeypot.is API", checkedAtDeep),
          ev("baseguard.transfer_simulation", deepSnap.transferSimulationStatus, "BaseGuard 1-wei eth_call transfer simulation (chain RPC)", checkedAtDeep),
        ],
      });
    }

    maxSellTax = Math.max(
      consensusLayers.contractTelemetry?.sellTaxPercent ?? 0,
      consensusLayers.swapSimulation?.sellTaxPercent ?? 0
    );
    maxBuyTax = Math.max(
      consensusLayers.contractTelemetry?.buyTaxPercent ?? 0,
      consensusLayers.swapSimulation?.buyTaxPercent ?? 0
    );
    if (maxSellTax >= 10 || maxBuyTax >= 10) {
      const impact = maxSellTax >= 30 ? 35 : 18;
      score += impact;
      findings.push({
        id: "HIGH_SWAP_TAX",
        severity: maxSellTax >= 30 ? "CRITICAL" : "HIGH",
        category: "HONEYPOT",
        title: `High swap tax detected (buy ${maxBuyTax}%, sell ${maxSellTax}%)`,
        detail: "L3_EVM_SIMULATION detected excessive buy/sell tax that destroys trade execution value.",
        scoreImpact: impact,
      });
    }

    if (
      consensusLayers.contractTelemetry?.ownerChangeBalance ||
      consensusLayers.contractTelemetry?.cannotSellAll
    ) {
      cannotSellAllOrBalanceTrap = true;
      score += 30;
      findings.push({
        id: "OWNER_BALANCE_OR_SELL_TRAP",
        severity: "CRITICAL",
        category: "HONEYPOT",
        title: "Owner balance manipulation or cannotSellAll restriction detected",
        detail: "L6_THREAT_CONSENSUS flagged balance-mutation or cannot-sell-all trap behavior.",
        scoreImpact: 30,
      });
    }

    if (consensusLayers.liquidityTelemetry?.flashloanManipulationRisk) {
      score += 18;
      findings.push({
        id: "FLASHLOAN_LIQUIDITY_TRAP",
        severity: "HIGH",
        category: "FLASHLOAN_TRAP",
        title: `Thin liquidity / flashloan manipulation trap risk ($${consensusLayers.liquidityTelemetry.totalLiquidityUsd} USD liq)`,
        detail: `L4_MEV_LIQUIDITY observed $${consensusLayers.liquidityTelemetry.totalLiquidityUsd} liquidity vs $${consensusLayers.liquidityTelemetry.volume24hUsd} 24h volume across ${consensusLayers.liquidityTelemetry.pairCount} Base pairs.`,
        scoreImpact: 18,
      });
    }

    const dep = consensusLayers.deployerGraph;
    if (dep) {
      if (dep.creatorSanctionedOrIllicit || dep.creatorMaliciousContracts > 0) {
        score += 45;
        findings.push({
          id: "SERIAL_RUG_DEPLOYER",
          severity: "CRITICAL",
          category: "COMPLIANCE",
          title: `Deployer wallet flagged for illicit/malicious history (${dep.creatorMaliciousContracts} malicious contracts)`,
          detail: `L5_DEPLOYER_GRAPH flagged creator ${dep.creatorAddress ?? "unknown"} for prior malicious/honeypot/sanctioned activity on-chain.`,
          scoreImpact: 45,
        });
      }
      if (dep.top10HoldersPercent !== null && dep.top10HoldersPercent >= 55) {
        const impact = dep.top10HoldersPercent >= 80 ? 28 : 16;
        score += impact;
        findings.push({
          id: "TOP10_HOLDER_CONCENTRATION",
          severity: dep.top10HoldersPercent >= 80 ? "CRITICAL" : "HIGH",
          category: "OWNERSHIP_GRAPH",
          title: `Top 10 wallets hold ${dep.top10HoldersPercent}% of supply (raw concentration)`,
          detail: `GoPlus holder list shows high top-holder concentration. Concentration alone does not prove the holders are coordinated; see ownershipGraph for measured linkage. LP locked: ${dep.lpLockedPercent ?? "unknown"}%.`,
          scoreImpact: impact,
          evidence: [
            ev("goplus.top10_holders_percent", dep.top10HoldersPercent, "GoPlus Token Security API (holders)", checkedAtDeep),
            ev("goplus.lp_locked_percent", dep.lpLockedPercent, "GoPlus Token Security API (lp_holders)", checkedAtDeep),
          ],
        });
      } else if (dep.isFreshDeployer) {
        score += 10;
        findings.push({
          id: "FRESH_DEPLOYER_WALLET",
          severity: "MEDIUM",
          category: "LIQUIDITY",
          title: `Fresh deployer wallet (${dep.creatorTxCount} total txs on Base)`,
          detail: `L5_DEPLOYER_GRAPH found minimal on-chain history for creator ${dep.creatorAddress ?? "unknown"}; exercise heightened caution.`,
          scoreImpact: 10,
        });
      }
    }
  }

  // Authority flags + LP lock: previously collected but never scored.
  if (consensusLayers?.contractTelemetry) {
    for (const signal of authoritySignals(
      consensusLayers.contractTelemetry,
      baseAudit.securitySignals.detectedPrivilegedSelectors,
      checkedAtDeep
    )) {
      score += signal.scoreImpact;
      findings.push({ ...signal, category: "AUTHORITY" });
    }
  }
  const lpSignal = lpLockSignal(
    consensusLayers?.deployerGraph?.lpLockedPercent ?? null,
    hasActiveLiquidityPool ||
      (consensusLayers?.liquidityTelemetry?.totalLiquidityUsd ?? 0) > 0,
    checkedAtDeep
  );
  if (lpSignal) {
    // Canonical issuer tokens (USDC, AERO, ...) routinely show 0% LP lock in
    // vendor data without that being a rug signal; report it, don't score it.
    const canonical = baseAudit.lookalikeCheck.status === "CANONICAL_MATCH";
    const impact = canonical && lpSignal.scoreImpact > 0 ? 0 : lpSignal.scoreImpact;
    score += impact;
    findings.push({
      ...lpSignal,
      category: "LIQUIDITY",
      scoreImpact: impact,
      detail: canonical
        ? `${lpSignal.detail} Not scored: this is the canonical deployment of a known issuer token, where unlocked LP in vendor data is not by itself a rug signal.`
        : lpSignal.detail,
    });
  }

  // Bounded ownership graph: top holders + deployer + owner, with a bounded
  // 1-hop shared-funder sample. Unmeasured linkage stays NOT_MEASURED.
  const topHolders = consensusLayers?.deployerGraph?.topHolders ?? [];
  const funderTargets = topHolders
    .filter((h) => h.isContract !== true)
    .slice(0, 5)
    .map((h) => h.address);
  const recentFunders =
    !EVM_CHAIN_CONFIGS[params.network].isTestnet && funderTargets.length >= 2
      ? await fetchRecentFunders(funderTargets, params.network)
      : null;
  const ownershipGraph = buildOwnershipGraph({
    tokenAddress: checksummed,
    holders: topHolders,
    deployerAddress: consensusLayers?.deployerGraph?.creatorAddress ?? null,
    ownerAddress: baseAudit.tokenMetadata.owner,
    top10HoldersPercent: consensusLayers?.deployerGraph?.top10HoldersPercent ?? null,
    recentFundersByAddress: recentFunders,
    checkedAt: checkedAtDeep,
  });
  if (
    ownershipGraph.largestLinkedClusterPercent !== null &&
    ownershipGraph.largestLinkedClusterPercent >= 55
  ) {
    const impact = ownershipGraph.largestLinkedClusterPercent >= 80 ? 10 : 6;
    score += impact;
    findings.push({
      id: "LINKED_HOLDER_CLUSTER",
      severity: ownershipGraph.largestLinkedClusterPercent >= 80 ? "CRITICAL" : "HIGH",
      category: "OWNERSHIP_GRAPH",
      title: `Linked holder cluster holds ${ownershipGraph.largestLinkedClusterPercent}% of supply`,
      detail: `Holders linked by measured evidence (${ownershipGraph.linkedClusters[0]?.linkBasis ?? "linked"}) jointly hold ${ownershipGraph.largestLinkedClusterPercent}% of supply. This scores the coordination evidence on top of raw concentration.`,
      scoreImpact: impact,
      evidence: [
        ev("graph.largest_linked_cluster_percent", ownershipGraph.largestLinkedClusterPercent, "BaseGuard ownership graph (GoPlus holders + Base RPC eth_getLogs bounded funder sample)", checkedAtDeep),
      ],
    });
  }

  score = Math.min(100, Math.max(0, score));
  const deepCanonicalCap = applyCanonicalScoreCap({
    score,
    lookalike: baseAudit.lookalikeCheck,
    cap: CANONICAL_SCORE_CAP_DEEP,
    checkedAt: checkedAtDeep,
    // Own-simulation honeypot evidence overrides the issuer cap.
    overrideEvidence:
      deepSnap.transferSimulationStatus === "REVERTED" ||
      buySell?.status === "SELL_REVERTED",
  });
  score = deepCanonicalCap.score;
  if (deepCanonicalCap.capFinding) {
    findings.push({ ...deepCanonicalCap.capFinding, category: "LOOKALIKE" });
  }
  const { verdict, recommendedAction } = classifyVerdict(score);

  // Prospective deployer archive (first-party longitudinal record).
  let deployerHistory: DeployerHistory;
  try {
    deployerHistory = getDeployerArchive().recordAndGetHistory({
      deployerAddress: consensusLayers?.deployerGraph?.creatorAddress ?? null,
      tokenAddress: checksummed,
      symbol: baseAudit.tokenMetadata.symbol,
      score,
      verdict,
    });
  } catch {
    deployerHistory = {
      status: "NOT_MEASURED",
      deployerAddress: consensusLayers?.deployerGraph?.creatorAddress ?? null,
      tokensSeenInArchive: 0,
      priorTokensSeen: 0,
      priorHighRiskOrCritical: 0,
      archiveStartedAt: "2026-12-16T00:00:00.000Z",
      note: "Deployer archive unavailable in this process; history not measured.",
      entries: [],
    };
  }
  if (deployerHistory.priorHighRiskOrCritical > 0) {
    findings.push({
      id: "DEPLOYER_ARCHIVE_PRIOR_HIGH_RISK",
      severity: "HIGH",
      category: "OWNERSHIP_GRAPH",
      title: `Deployer previously seen deploying ${deployerHistory.priorHighRiskOrCritical} HIGH_RISK/CRITICAL token(s) in BaseGuard archive`,
      detail: `${deployerHistory.note} Prior tokens seen: ${deployerHistory.priorTokensSeen}. Reported as evidence; not scored until the archive has calibration data.`,
      scoreImpact: 0,
      evidence: [
        ev("archive.prior_high_risk_tokens", deployerHistory.priorHighRiskOrCritical, "BaseGuard prospective deployer archive", checkedAtDeep),
        ev("archive.prior_tokens_seen", deployerHistory.priorTokensSeen, "BaseGuard prospective deployer archive", checkedAtDeep),
      ],
    });
  }

  const honeypotAnalysis: HoneypotAnalysis = {
    isLikelyHoneypot,
    transferSimulationStatus: deepSnap.transferSimulationStatus,
    transferRevertReason: deepSnap.transferRevertReason,
    hasActiveLiquidityPool,
    liquidityPools: deepSnap.liquidityPools,
    ownerBalancePercent,
    burnedSupplyPercent,
    buySellSimulation: buySell ?? {
      status: "NOT_MEASURED",
      dex: null,
      pairAddress: null,
      buyEthAmount: "0.001",
      tokensReceivedRaw: null,
      tokensDeliveredToPairRaw: null,
      effectiveSellTaxPercent: null,
      detail: "Buy/sell simulation not run by this inspector.",
    },
  };

  const gasShield = computeGasShield({
    tier: "deep",
    rpcReachable: baseAudit.dataCompleteness.layers[0]?.status === "MEASURED",
    accountType: baseAudit.target.accountType,
    isErc20Compliant: baseAudit.tokenMetadata.isErc20Compliant,
    hasSelfDestructOpcode: baseAudit.securitySignals.hasSelfDestructOpcode,
    detectedPrivilegedSelectors: baseAudit.securitySignals.detectedPrivilegedSelectors,
    recommendedAction,
    transferSimulationStatus: deepSnap.transferSimulationStatus,
    isLikelyHoneypot,
    hasActiveLiquidityPool,
    maxSellTaxPercent: maxSellTax,
    cannotSellAllOrBalanceTrap,
    totalLiquidityUsd: consensusLayers?.liquidityTelemetry?.totalLiquidityUsd ?? null,
  });

  const mevAndFlashloanSignals = computeMevAndFlashloanSignals({
    riskScore: score,
    recommendedAction,
    hasDelegateCallOpcode: baseAudit.securitySignals.hasDelegateCallOpcode,
    isUpgradeableProxy: baseAudit.securitySignals.isUpgradeableProxy,
    hasCallbackHook: baseAudit.mevAndFlashloanSignals.callbackReentrancyRisk,
    accountType: baseAudit.target.accountType,
    isErc20Compliant: baseAudit.tokenMetadata.isErc20Compliant,
    hasActiveLiquidityPool,
    totalLiquidityUsd: consensusLayers?.liquidityTelemetry?.totalLiquidityUsd ?? null,
    volume24hUsd: consensusLayers?.liquidityTelemetry?.volume24hUsd ?? null,
    flashloanManipulationRisk: consensusLayers?.liquidityTelemetry?.flashloanManipulationRisk,
    maxTaxPercent: Math.max(maxBuyTax, maxSellTax),
    top10HoldersPercent: consensusLayers?.deployerGraph?.top10HoldersPercent ?? null,
  });

  const enrichedFindings = enrichFindingEvidence(findings, checkedAtDeep);
  const rpcReachable = baseAudit.dataCompleteness.layers[0]?.status === "MEASURED";
  const deepLayers: EvidenceLayerStatus[] = baseAudit.dataCompleteness.layers.map((layer) => {
    switch (layer.id) {
      case "transfer_simulation":
        return {
          ...layer,
          status:
            buySell?.status === "PASSED" ||
            buySell?.status === "SELL_REVERTED" ||
            buySell?.status === "BUY_REVERTED" ||
            deepSnap.transferSimulationStatus === "PASSED" ||
            deepSnap.transferSimulationStatus === "REVERTED"
              ? ("MEASURED" as const)
              : ("NOT_MEASURED" as const),
          source: "BaseGuard eth_simulateV1 buy->sell + 1-wei eth_call transfer simulation + Honeypot.is",
          detail: `buy/sell simulation ${buySell?.status ?? "NOT_MEASURED"}; transfer simulation ${deepSnap.transferSimulationStatus}; Honeypot.is ${consensusLayers?.swapSimulation ? "answered" : "did not answer"}`,
        };
      case "vendor_authority_flags":
        return {
          ...layer,
          status: consensusLayers?.contractTelemetry ? ("MEASURED" as const) : ("NOT_MEASURED" as const),
          source: "GoPlus Token Security API",
          detail: consensusLayers?.contractTelemetry
            ? "authority/honeypot/tax flags read and scored"
            : "GoPlus did not answer for this token",
        };
      case "liquidity_telemetry":
        return {
          ...layer,
          status:
            consensusLayers?.liquidityTelemetry || deepSnap.liquidityPools.length > 0
              ? ("MEASURED" as const)
              : ("NOT_MEASURED" as const),
          source: "DexScreener API + BaseGuard V2 pool reserve reads",
          detail: consensusLayers?.liquidityTelemetry
            ? `${consensusLayers.liquidityTelemetry.pairCount} pairs, $${consensusLayers.liquidityTelemetry.totalLiquidityUsd} liquidity`
            : "no DEX liquidity telemetry returned",
        };
      case "ownership_graph":
        return {
          ...layer,
          status: ownershipGraph.status === "MEASURED" ? ("MEASURED" as const) : ("NOT_MEASURED" as const),
          source: "GoPlus holders/creator + Base RPC eth_getLogs bounded funder sample",
          detail: `graph ${ownershipGraph.status}; funding linkage ${ownershipGraph.fundingCheck.status}`,
        };
      default:
        return layer;
    }
  });
  const dataCompleteness = computeDataCompleteness(deepLayers, rpcReachable);
  const detectiveNarrative = buildDetectiveNarrative({
    symbol: baseAudit.tokenMetadata.symbol,
    address: checksummed,
    score,
    verdict,
    recommendedAction,
    findings: enrichedFindings,
    dataCompleteness,
    graph: ownershipGraph,
    lookalike: baseAudit.lookalikeCheck,
  });

  // Optional AI narration (deep tier only, fail-safe): narrates the evidence
  // chain; the score above is already final and never comes from the LLM.
  const aiInterpretation = await interpretEvidenceWithAi(
    {
      symbol: baseAudit.tokenMetadata.symbol,
      address: checksummed,
      score,
      verdict,
      recommendedAction,
      findings: enrichedFindings,
      dataCompleteness,
      ownershipGraph,
    },
    params.aiInterpretationDeps
  );

  const corePayload = {
    tier: "deep-honeypot" as const,
    target: baseAudit.target,
    risk: {
      score,
      verdict,
      confidenceScore: dataCompleteness.confidenceScore,
      recommendedAction,
    },
    tokenMetadata: baseAudit.tokenMetadata,
    securitySignals: baseAudit.securitySignals,
    gasShield,
    mevAndFlashloanSignals,
    honeypotAnalysis,
    ...(consensusLayers ? { consensusLayers } : {}),
    ownershipGraph,
    deployerHistory,
    findings: enrichedFindings,
    detectiveNarrative,
    dataCompleteness,
    lookalikeCheck: baseAudit.lookalikeCheck,
    aiInterpretation,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  const ownerJustification = buildOwnerJustification({
    tier: "deep",
    costUsd: params.priceUsd,
    targetLabel: baseAudit.tokenMetadata.symbol
      ? `${baseAudit.tokenMetadata.symbol} (${checksummed})`
      : checksummed,
    verdict,
    score,
    recommendedAction,
    attestationRef: payloadHash,
    gasSavedUsd: gasShield.estimatedSavedGasUsd,
  });

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      ...baseAudit.attestation,
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    ownerJustification,
    billing: {
      protocol: "x402",
      paymentRail: params.paymentRail ?? "x402-usdc",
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
  network: SupportedEvmChain;
  paymentNetwork?: SupportedBaseNetwork;
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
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
        paymentRail: params.paymentRail,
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

  const ownerJustification = buildOwnerJustification({
    tier: "batch",
    costUsd: params.priceUsd,
    targetLabel: `${results.length} Base contracts`,
    verdict: `${safeCount} SAFE, ${cautionCount} CAUTION, ${highRiskCount} HIGH_RISK, ${criticalCount} CRITICAL`,
    score: Math.max(0, ...results.map((r) => r.risk.score)),
    recommendedAction: highRiskCount + criticalCount > 0 ? "BLOCK_FLAGGED" : "ALLOW",
    attestationRef: payloadHash,
  });

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    ownerJustification,
    billing: {
      protocol: "x402",
      paymentRail: params.paymentRail ?? "x402-usdc",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
    },
  };
}

export async function auditWalletCompliance(params: {
  address: string;
  network: SupportedEvmChain;
  paymentNetwork?: SupportedBaseNetwork;
  paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx";
  priceUsd: string;
  payer: string | null;
}): Promise<WalletComplianceResult> {
  const startedAt = Date.now();
  const checksummed = getAddress(params.address);
  const netMeta = EVM_CHAIN_CONFIGS[params.network];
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
      detail: "L6_THREAT_CONSENSUS flagged counterparty address on sanctions lists; block all transactions immediately.",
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
      detail: `L6_THREAT_CONSENSUS active threat flags: ${intel.riskFlags.join(", ")}`,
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
      detail: `L6_THREAT_CONSENSUS active AML flags: ${intel.riskFlags.join(", ")}`,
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
      detail: `L6_THREAT_CONSENSUS malicious contracts deployed: ${intel.details.numberOfMaliciousContractsCreated}`,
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
      consensusLayersSucceeded: intel.layersSucceeded,
    },
    findings,
  };

  const payloadHash = `0x${createHash("sha256")
    .update(JSON.stringify(corePayload))
    .digest("hex")}`;

  const ownerJustification = buildOwnerJustification({
    tier: "compliance",
    costUsd: params.priceUsd,
    targetLabel: `wallet ${checksummed}`,
    verdict,
    score,
    recommendedAction,
    attestationRef: payloadHash,
  });

  return {
    schemaVersion: "1.0.0",
    deterministic: true,
    ...corePayload,
    attestation: {
      algorithm: "sha256",
      payloadHash,
      auditedAt: new Date().toISOString(),
    },
    ownerJustification,
    billing: {
      protocol: "x402",
      paymentRail: params.paymentRail ?? "x402-usdc",
      network: params.paymentNetwork ?? params.network,
      costUsd: params.priceUsd,
      latencyMs: Date.now() - startedAt,
      payer: params.payer,
    },
  };
}
