import "dotenv/config";
import { createPublicClient, createWalletClient, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";
import { createSigner, wrapFetchWithPayment } from "x402-fetch";

const BASEGUARD_API = (process.env.BASEGUARD_API_URL || "https://baseguard.xyz").replace(/\/+$/, "");
const EXECUTOR_ADDRESS = "0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937" as const;
const DRY_RUN = process.env.DRY_RUN !== "false";

const WATCHLIST_TOKENS = (
  process.env.WATCHLIST_TOKENS ||
  "0x4200000000000000000000000000000000000006,0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

interface ArbSpreadScanResult {
  target: { tokenAddress: string; symbol: string };
  grossSpreadBps: number;
  estimatedNetSpreadBps: number;
  estimatedNetProfitUsd: number;
  actionable: boolean;
  bestBuy: { dex: string; pairAddress: string; priceUsd: number };
  bestSell: { dex: string; pairAddress: string; priceUsd: number };
  executionBlueprint: {
    executorContract: string | null;
    whitelistedRouters: Record<string, string>;
  };
}

interface ArbSimulateResult {
  simulation: {
    status: string;
    willRevert: boolean;
    revertReason: string | null;
    estimatedGasLimit: string | null;
    safeToBroadcast: boolean;
  };
  transaction: {
    to: `0x${string}`;
    from: `0x${string}`;
    value: string;
    data: Hex;
  };
}

async function runSearcherOnce() {
  const pk = process.env.SEARCHER_PRIVATE_KEY?.trim() as Hex | undefined;
  if (!pk) {
    throw new Error("Set SEARCHER_PRIVATE_KEY in .env (Base Mainnet wallet with USDC for x402 + ETH for gas).");
  }

  const signer = await createSigner("base", pk);
  const fetchWithPay = wrapFetchWithPayment(fetch, signer);
  const account = privateKeyToAccount(pk);
  const rpcUrl = process.env.BASE_RPC_URL || "https://mainnet.base.org";
  const publicClient = createPublicClient({ chain: base, transport: http(rpcUrl) });
  const walletClient = createWalletClient({ account, chain: base, transport: http(rpcUrl) });

  for (const tokenAddress of WATCHLIST_TOKENS) {
    const scanRes = await fetchWithPay(`${BASEGUARD_API}/api/v1/arb-spread-scanner`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tokenAddress, tradeSizeUsd: 5000, chain: "base" }),
    });
    if (!scanRes.ok) {
      console.warn(`[scan] ${tokenAddress} HTTP ${scanRes.status}`);
      continue;
    }

    const scan = (await scanRes.json()) as ArbSpreadScanResult;
    console.log(
      `[scan] ${scan.target.symbol}: gross=${scan.grossSpreadBps}bps net=${scan.estimatedNetSpreadBps}bps profit=$${scan.estimatedNetProfitUsd} actionable=${scan.actionable}`
    );

    if (!scan.actionable) continue;

    // Build & zero-revert simulate via BaseGuard /api/v1/arb-simulate ($0.001)
    const routers = Object.values(scan.executionBlueprint.whitelistedRouters);
    const simRes = await fetchWithPay(`${BASEGUARD_API}/api/v1/arb-simulate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        midToken: scan.target.tokenAddress,
        flashLoanAmountWei: "1000000000", // 1,000 USDC
        router1: routers[0],
        router2: routers[1] ?? routers[0],
        calldata1: (process.env.LEG1_CALLDATA || "0x") as Hex,
        calldata2: (process.env.LEG2_CALLDATA || "0x") as Hex,
        from: account.address,
        recipient: account.address,
        chain: "base",
      }),
    });

    const sim = (await simRes.json()) as ArbSimulateResult;
    console.log(
      `[simulate] status=${sim.simulation.status} safeToBroadcast=${sim.simulation.safeToBroadcast} reason=${sim.simulation.revertReason ?? "none"}`
    );

    if (sim.simulation.safeToBroadcast && !DRY_RUN) {
      const txHash = await walletClient.sendTransaction({
        to: EXECUTOR_ADDRESS,
        data: sim.transaction.data,
        value: 0n,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
      console.log(`[broadcast] tx=${txHash} status=${receipt.status}`);
    }
  }
}

runSearcherOnce().catch((err) => {
  console.error(err);
  process.exit(1);
});
