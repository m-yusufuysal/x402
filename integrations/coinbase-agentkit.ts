/**
 * Coinbase AgentKit Action Provider for BaseGuard (v1.7.0)
 *
 * Exposes ready-to-use AgentKit actions for BaseGuard's high-frequency micro-endpoints
 * ($0.001–$0.003 USDC) and pre-trade security firewall ($0.003–$0.05 USDC) via x402 on Base.
 *
 * Usage:
 *   npm i x402-fetch zod
 *   const provider = baseGuardActionProvider({
 *     buyerPrivateKey: process.env.BUYER_PRIVATE_KEY as `0x${string}`,
 *     network: "base",
 *   });
 *   const actions = provider.getActions();
 */
import { createSigner, wrapFetchWithPayment } from "x402-fetch";
import { z } from "zod";
import { BaseGuardClient, type BaseGuardChain, type BaseGuardFetchLike } from "../src/sdk/baseguard-client.js";

export interface AgentKitAction<TSchema extends z.ZodTypeAny = z.ZodTypeAny> {
  name: string;
  description: string;
  schema: TSchema;
  invoke: (args: z.infer<TSchema>) => Promise<string>;
}

export interface BaseGuardActionProviderConfig {
  baseUrl?: string;
  network?: BaseGuardChain;
  buyerPrivateKey?: `0x${string}`;
  /** Optional custom x402-enabled fetch implementation (overrides buyerPrivateKey) */
  fetchImpl?: BaseGuardFetchLike;
}

const EvmAddr = z.string().regex(/^0x[a-fA-F0-9]{40}$/, "Must be a 0x-prefixed 40-hex EVM address");

export class BaseGuardActionProvider {
  public readonly name = "baseguard-x402";
  private readonly config: BaseGuardActionProviderConfig;
  private clientPromise: Promise<BaseGuardClient> | null = null;

  constructor(config: BaseGuardActionProviderConfig = {}) {
    this.config = config;
  }

  supportsNetwork(network: { protocolFamily?: string; networkId?: string }): boolean {
    if (network.protocolFamily && network.protocolFamily !== "evm") return false;
    if (network.networkId) {
      return ["base", "base-mainnet", "base-sepolia", "eip155:8453", "eip155:84532"].includes(
        network.networkId.toLowerCase()
      );
    }
    return true;
  }

  private getClient(): Promise<BaseGuardClient> {
    if (!this.clientPromise) {
      this.clientPromise = (async () => {
        const network: BaseGuardChain = this.config.network ?? "base";
        let fetchImpl = this.config.fetchImpl;
        if (!fetchImpl && this.config.buyerPrivateKey) {
          const signer = await createSigner(network, this.config.buyerPrivateKey);
          fetchImpl = wrapFetchWithPayment(fetch, signer);
        }
        return new BaseGuardClient({
          baseUrl: this.config.baseUrl ?? process.env.BASEGUARD_API_URL ?? "https://baseguard.xyz",
          defaultChain: network,
          fetchImpl,
        });
      })();
    }
    return this.clientPromise;
  }

  getActions(): AgentKitAction[] {
    return [
      {
        name: "baseguard_basename_resolve",
        description:
          "Resolve a .base.eth basename to a 0x address or reverse-resolve a 0x address to its .base.eth name via Base L2Resolver ($0.001 USDC via x402).",
        schema: z.object({
          query: z.string().min(3).describe("A .base.eth basename (e.g. jesse.base.eth) or 0x... EVM address"),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.basenameResolve(args));
        },
      },
      {
        name: "baseguard_dex_liquidity_quote",
        description:
          "Estimate Base DEX pool depth, constant-product slippage (bps), price impact %, and execution risk before swapping ($0.002 USDC via x402).",
        schema: z.object({
          tokenAddress: EvmAddr.describe("Target Base ERC-20 token contract address"),
          tradeSizeUsd: z.number().min(1).max(10_000_000).optional().default(1000),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.dexLiquidityQuote(args));
        },
      },
      {
        name: "baseguard_whale_flow_signal",
        description:
          "Analyze real-time Base token 5m/1h/24h buy/sell pressure, volume-to-liquidity velocity, and whale accumulation vs distribution ($0.003 USDC via x402).",
        schema: z.object({
          tokenAddress: EvmAddr.describe("Target Base ERC-20 token contract address"),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.whaleFlowSignal(args));
        },
      },
      {
        name: "baseguard_arb_spread_scanner",
        description:
          "Scan cross-DEX Base arbitrage spreads across active pools (>= $5k liquidity) and get a permissionless Morpho Blue 0%-fee flashloan blueprint with 85%/15% profit share ($0.003 USDC via x402).",
        schema: z.object({
          tokenAddress: EvmAddr.describe("Target Base ERC-20 token contract address"),
          tradeSizeUsd: z.number().min(100).max(1_000_000).optional().default(5000),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.arbSpreadScanner(args));
        },
      },
      {
        name: "baseguard_quick_vet",
        description:
          "Run an ultra-fast pre-trade Base token safety gate returning ALLOW/CAUTION/BLOCK and proxy/mint/blacklist flags ($0.003 USDC via x402).",
        schema: z.object({
          address: EvmAddr.describe("Target Base ERC-20 token contract address"),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.quickVet(args));
        },
      },
      {
        name: "baseguard_base_gas_oracle",
        description:
          "Get live Base EIP-1559 baseFee, recommended priority fee, congestion level, and USD swap cost estimates ($0.002 USDC via x402).",
        schema: z.object({}),
        invoke: async () => {
          const client = await this.getClient();
          return JSON.stringify(await client.baseGasOracle());
        },
      },
      {
        name: "baseguard_tx_firewall",
        description:
          "Decode transaction calldata before signing to block unlimited MAX_UINT256 approvals, drainer spenders, and reverting swaps ($0.02 USDC via x402).",
        schema: z.object({
          to: EvmAddr.describe("Target contract address"),
          data: z.string().regex(/^0x[a-fA-F0-9]*$/).describe("0x-prefixed hex calldata"),
          from: EvmAddr.optional().describe("Optional sender wallet for eth_call revert simulation"),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.txFirewall(args));
        },
      },
      {
        name: "baseguard_deep_honeypot_audit",
        description:
          "Run BaseGuard's 6-layer deep honeypot, DEX reserve, MEV, and flashloan trap audit before high-value swaps ($0.05 USDC via x402).",
        schema: z.object({
          address: EvmAddr.describe("Target Base ERC-20 token contract address"),
        }),
        invoke: async (args) => {
          const client = await this.getClient();
          return JSON.stringify(await client.deepHoneypotAudit(args));
        },
      },
    ];
  }
}

export function baseGuardActionProvider(
  config: BaseGuardActionProviderConfig = {}
): BaseGuardActionProvider {
  return new BaseGuardActionProvider(config);
}
