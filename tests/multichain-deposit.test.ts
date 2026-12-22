import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import {
  DEFAULT_SOLANA_TREASURY,
  ERC20_TRANSFER_TOPIC,
  SOLANA_USDC_MINT,
  SUPPORTED_DEPOSIT_TOKENS,
  getAcceptedMultiChainDepositMatrix,
  getAcceptedSolanaDepositEntry,
  verifyMultiChainEvmDepositTx,
  verifySolanaDepositTx,
  verifySolanaPayerOwnershipSignature,
} from "../src/multichain-deposit.js";

const COLD_WALLET = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
const PAYER = "0x1111111111111111111111111111111111111111";
const WRONG_RECIPIENT = "0x9999999999999999999999999999999999999999";
const TX_HASH = `0x${"ab".repeat(32)}`;
const TX_HASH_UPPER = `0x${"AB".repeat(32)}`;

function padAddressTopic(addr: string): string {
  return `0x${addr.toLowerCase().replace(/^0x/, "").padStart(64, "0")}`;
}

function toHexUint(val: bigint): string {
  return `0x${val.toString(16)}`;
}

function rpcJson(result: unknown): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

interface MockRpcOptions {
  receipt?: unknown;
  tx?: unknown;
  block?: unknown;
  blockHttpError?: boolean;
  defiLlamaPrices?: Record<string, { price: number }>;
}

function createMockFetch(opts: MockRpcOptions): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith("https://coins.llama.fi/prices/current/")) {
      if (opts.defiLlamaPrices) {
        return new Response(JSON.stringify({ coins: opts.defiLlamaPrices }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("unavailable", { status: 503 });
    }

    const body = typeof init?.body === "string" ? JSON.parse(init.body) : {};
    const method = body.method as string;

    if (method === "eth_getTransactionReceipt") {
      return rpcJson(opts.receipt ?? null);
    }
    if (method === "eth_getTransactionByHash") {
      return rpcJson(opts.tx ?? null);
    }
    if (method === "eth_getBlockByNumber") {
      if (opts.blockHttpError) {
        return new Response("rpc error", { status: 502 });
      }
      return rpcJson(opts.block ?? null);
    }
    return rpcJson(null);
  }) as typeof fetch;
}

describe("Multi-Chain EVM Deposit Verifier", () => {
  describe("getAcceptedMultiChainDepositMatrix()", () => {
    it("returns all 7 EVM mainnets with accurate canonical contract addresses and decimals", () => {
      const matrix = getAcceptedMultiChainDepositMatrix();
      expect(matrix).toHaveLength(9);

      const byChain = new Map(matrix.map((m) => [m.chain, m]));
      expect([...byChain.keys()]).toEqual([
        "base",
        "ethereum",
        "bsc",
        "arbitrum",
        "polygon",
        "optimism",
        "avalanche",
        "monad",
        "world",
      ]);

      // Base: USDC (6) + ETH (18), no USDT
      const base = byChain.get("base")!;
      expect(base.chainId).toBe(8453);
      expect(base.assets).toEqual([
        {
          asset: "usdc",
          symbol: "USDC",
          contractAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          decimals: 6,
        },
        {
          asset: "native",
          symbol: "ETH",
          contractAddress: null,
          decimals: 18,
        },
      ]);

      // BSC: USDC (18) + USDT (18) + BNB (18)
      const bsc = byChain.get("bsc")!;
      expect(bsc.chainId).toBe(56);
      expect(bsc.assets).toEqual([
        {
          asset: "usdc",
          symbol: "USDC",
          contractAddress: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
          decimals: 18,
        },
        {
          asset: "usdt",
          symbol: "USDT",
          contractAddress: "0x55d398326f99059fF775485246999027B3197955",
          decimals: 18,
        },
        {
          asset: "native",
          symbol: "BNB",
          contractAddress: null,
          decimals: 18,
        },
      ]);

      // Ethereum: USDC (6) + USDT (6) + ETH (18)
      const eth = byChain.get("ethereum")!;
      expect(eth.chainId).toBe(1);
      expect(eth.assets.find((a) => a.asset === "usdt")).toEqual({
        asset: "usdt",
        symbol: "USDT",
        contractAddress: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        decimals: 6,
      });

      // Arbitrum, Polygon, Optimism, Avalanche USDT addresses
      expect(byChain.get("arbitrum")!.assets.find((a) => a.asset === "usdt")?.contractAddress).toBe(
        "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"
      );
      expect(byChain.get("polygon")!.assets.find((a) => a.asset === "usdt")?.contractAddress).toBe(
        "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"
      );
      expect(byChain.get("optimism")!.assets.find((a) => a.asset === "usdt")?.contractAddress).toBe(
        "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"
      );
      expect(byChain.get("avalanche")!.assets.find((a) => a.asset === "usdt")?.contractAddress).toBe(
        "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7"
      );
    });
  });

  describe("ERC-20 stablecoin deposits (USDC & USDT)", () => {
    it("verifies BSC USDC (18 decimals) $5.00 deposit with exact 5_000_000 microUsd and paymentIdentity", async () => {
      const ts = nowSec() - 30;
      const fiveUsdc18 = 5n * 10n ** 18n;
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x2a",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.bsc.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(fiveUsdc18),
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(ts)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH_UPPER,
        chain: "bsc",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.chain).toBe("bsc");
        expect(res.asset).toBe("usdc");
        expect(res.symbol).toBe("USDC");
        expect(res.payer).toBe(PAYER.toLowerCase());
        expect(res.amountMicroUsd).toBe(5_000_000);
        expect(res.amountUsd).toBe(5);
        expect(res.blockNumber).toBe(42);
        expect(res.blockTimestamp).toBe(ts);
        expect(res.paymentIdentity).toBe(`bsc:usdc:${TX_HASH}`);
      }
    });

    it("verifies Ethereum USDT (6 decimals) $10.00 deposit with exact 10_000_000 microUsd", async () => {
      const ts = nowSec() - 60;
      const tenUsdt6 = 10_000_000n;
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x1388",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.ethereum.usdt!.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(tenUsdt6),
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(ts)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "ethereum",
        asset: "usdt",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.chain).toBe("ethereum");
        expect(res.asset).toBe("usdt");
        expect(res.symbol).toBe("USDT");
        expect(res.amountMicroUsd).toBe(10_000_000);
        expect(res.amountUsd).toBe(10);
        expect(res.paymentIdentity).toBe(`ethereum:usdt:${TX_HASH}`);
      }
    });

    it("verifies Arbitrum USDT (6 decimals) $10.00 deposit with exact 10_000_000 microUsd", async () => {
      const ts = nowSec() - 45;
      const tenUsdt6 = 10_000_000n;
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x7b",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.arbitrum.usdt!.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(tenUsdt6),
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(ts)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "arbitrum",
        asset: "usdt",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.chain).toBe("arbitrum");
        expect(res.asset).toBe("usdt");
        expect(res.symbol).toBe("USDT");
        expect(res.amountMicroUsd).toBe(10_000_000);
        expect(res.amountUsd).toBe(10);
        expect(res.paymentIdentity).toBe(`arbitrum:usdt:${TX_HASH}`);
      }
    });

    it("rejects USDT on Base (unsupported chain+asset pair)", async () => {
      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "usdt",
        expectedPayTo: COLD_WALLET,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("UNSUPPORTED_ASSET");
      }
    });
  });

  describe("Native coin deposits (BNB / ETH / AVAX / POL)", () => {
    it.each([
      {
        chain: "bsc" as const,
        symbol: "BNB",
        wei: 10n ** 17n, // 0.1 BNB
        spotUsd: 600,
        expectedMicroUsd: 60_000_000,
        expectedFormatted: "0.1",
      },
      {
        chain: "ethereum" as const,
        symbol: "ETH",
        wei: 5n * 10n ** 15n, // 0.005 ETH
        spotUsd: 3000,
        expectedMicroUsd: 15_000_000,
        expectedFormatted: "0.005",
      },
      {
        chain: "avalanche" as const,
        symbol: "AVAX",
        wei: 25n * 10n ** 16n, // 0.25 AVAX
        spotUsd: 40,
        expectedMicroUsd: 10_000_000,
        expectedFormatted: "0.25",
      },
      {
        chain: "polygon" as const,
        symbol: "POL",
        wei: 5n * 10n ** 18n, // 5 POL
        spotUsd: 0.5,
        expectedMicroUsd: 2_500_000,
        expectedFormatted: "5",
      },
    ])(
      "verifies native $symbol deposit on $chain via injected nativePriceLookup",
      async ({ chain, symbol, wei, spotUsd, expectedMicroUsd, expectedFormatted }) => {
        const ts = nowSec() - 120;
        const fetchImpl = createMockFetch({
          receipt: { status: "0x1", blockNumber: "0x100", logs: [] },
          tx: { from: PAYER, to: COLD_WALLET, value: toHexUint(wei) },
          block: { timestamp: toHexUint(BigInt(ts)) },
        });

        let requestedSymbol = "";
        const res = await verifyMultiChainEvmDepositTx({
          txHash: TX_HASH,
          chain,
          asset: "native",
          expectedPayTo: COLD_WALLET,
          fetchImpl,
          nativePriceLookup: async (sym) => {
            requestedSymbol = sym;
            return spotUsd;
          },
        });

        expect(requestedSymbol).toBe(symbol);
        expect(res.ok).toBe(true);
        if (res.ok) {
          expect(res.chain).toBe(chain);
          expect(res.asset).toBe("native");
          expect(res.symbol).toBe(symbol);
          expect(res.payer).toBe(PAYER.toLowerCase());
          expect(res.amountMicroUsd).toBe(expectedMicroUsd);
          expect(res.nativeAmountFormatted).toBe(expectedFormatted);
          expect(res.spotPriceUsd).toBe(spotUsd);
          expect(res.paymentIdentity).toBe(`${chain}:native:${TX_HASH}`);
        }
      }
    );

    it("uses DefiLlama spot price lookup by default when nativePriceLookup is omitted", async () => {
      const ts = nowSec() - 20;
      const fetchImpl = createMockFetch({
        receipt: { status: "0x1", blockNumber: "0x200", logs: [] },
        tx: { from: PAYER, to: COLD_WALLET, value: toHexUint(10n ** 16n) }, // 0.01 ETH
        block: { timestamp: toHexUint(BigInt(ts)) },
        defiLlamaPrices: { "coingecko:ethereum": { price: 2500 } },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "native",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.amountMicroUsd).toBe(25_000_000);
        expect(res.spotPriceUsd).toBe(2500);
        expect(res.nativeAmountFormatted).toBe("0.01");
      }
    });

    it("fails closed with PRICE_UNAVAILABLE when nativePriceLookup throws", async () => {
      const ts = nowSec() - 10;
      const fetchImpl = createMockFetch({
        receipt: { status: "0x1", blockNumber: "0x10", logs: [] },
        tx: { from: PAYER, to: COLD_WALLET, value: toHexUint(10n ** 17n) },
        block: { timestamp: toHexUint(BigInt(ts)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "bsc",
        asset: "native",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
        nativePriceLookup: async () => {
          throw new Error("price oracle offline");
        },
      });

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("PRICE_UNAVAILABLE");
      }
    });

    it("fails closed with PRICE_UNAVAILABLE when nativePriceLookup returns 0", async () => {
      const ts = nowSec() - 10;
      const fetchImpl = createMockFetch({
        receipt: { status: "0x1", blockNumber: "0x10", logs: [] },
        tx: { from: PAYER, to: COLD_WALLET, value: toHexUint(10n ** 17n) },
        block: { timestamp: toHexUint(BigInt(ts)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "ethereum",
        asset: "native",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
        nativePriceLookup: async () => 0,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("PRICE_UNAVAILABLE");
      }
    });
  });

  describe("Fail-closed security checks", () => {
    it("rejects reverted tx (status: 0x0)", async () => {
      const fetchImpl = createMockFetch({
        receipt: { status: "0x0", blockNumber: "0x10", logs: [] },
        block: { timestamp: toHexUint(BigInt(nowSec())) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("TX_REVERTED");
    });

    it("rejects ERC-20 transfer to wrong recipient", async () => {
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x10",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.base.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(WRONG_RECIPIENT),
              ],
              data: toHexUint(5_000_000n),
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(nowSec())) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("WRONG_RECIPIENT");
    });

    it("rejects native transfer to wrong recipient", async () => {
      const fetchImpl = createMockFetch({
        receipt: { status: "0x1", blockNumber: "0x10", logs: [] },
        tx: { from: PAYER, to: WRONG_RECIPIENT, value: toHexUint(10n ** 18n) },
        block: { timestamp: toHexUint(BigInt(nowSec())) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "bsc",
        asset: "native",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
        nativePriceLookup: async () => 600,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("WRONG_RECIPIENT");
    });

    it("rejects deposits under $1.00 minimum", async () => {
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x10",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.polygon.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(999_999n), // $0.999999
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(nowSec())) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "polygon",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("INSUFFICIENT_DEPOSIT");
    });

    it("rejects expired (>24h) transactions", async () => {
      const expiredTs = nowSec() - 86_401;
      const fetchImpl = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x10",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.optimism.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(5_000_000n),
            },
          ],
        },
        block: { timestamp: toHexUint(BigInt(expiredTs)) },
      });

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "optimism",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("TX_TOO_OLD");
    });

    it("fails closed when block timestamp is missing or block RPC fails", async () => {
      const missingTsFetch = createMockFetch({
        receipt: {
          status: "0x1",
          blockNumber: "0x10",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.base.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(5_000_000n),
            },
          ],
        },
        block: {},
      });

      const r1 = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl: missingTsFetch,
      });
      expect(r1.ok).toBe(false);
      if (!r1.ok) expect(r1.code).toBe("BLOCK_TIMESTAMP_UNAVAILABLE");

      const blockErrFetch = createMockFetch({
        receipt: { status: "0x1", blockNumber: "0x10", logs: [] },
        blockHttpError: true,
      });

      const r2 = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "base",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        fetchImpl: blockErrFetch,
      });
      expect(r2.ok).toBe(false);
      if (!r2.ok) expect(r2.code).toBe("BLOCK_TIMESTAMP_UNAVAILABLE");
    });

    it("fails over across the chain RPC pool when primary RPC fails", async () => {
      const seenUrls: string[] = [];
      const ts = nowSec() - 15;
      const fetchImpl = (async (u: string | URL | Request, init?: RequestInit) => {
        const url = String(u);
        seenUrls.push(url);
        if (url.includes("broken-primary.example")) {
          return new Response("bad gateway", { status: 502 });
        }
        const body = typeof init?.body === "string" ? JSON.parse(init.body) : {};
        if (body.method === "eth_getBlockByNumber") {
          return rpcJson({ timestamp: toHexUint(BigInt(ts)) });
        }
        return rpcJson({
          status: "0x1",
          blockNumber: "0x99",
          logs: [
            {
              address: SUPPORTED_DEPOSIT_TOKENS.bsc.usdc.address,
              topics: [
                ERC20_TRANSFER_TOPIC,
                padAddressTopic(PAYER),
                padAddressTopic(COLD_WALLET),
              ],
              data: toHexUint(2n * 10n ** 18n),
            },
          ],
        });
      }) as typeof fetch;

      const res = await verifyMultiChainEvmDepositTx({
        txHash: TX_HASH,
        chain: "bsc",
        asset: "usdc",
        expectedPayTo: COLD_WALLET,
        rpcUrlOverride: "https://broken-primary.example",
        fetchImpl,
      });

      expect(res.ok).toBe(true);
      if (res.ok) expect(res.amountMicroUsd).toBe(2_000_000);
      expect(seenUrls.some((u) => u.includes("broken-primary.example"))).toBe(true);
      expect(seenUrls.some((u) => u.includes("bsc-rpc.publicnode.com"))).toBe(true);
    });
  });

  describe("Solana SPL USDC & Native SOL Deposit Verifier + Ed25519 Ownership", () => {
    function encodeBase58(bytes: Uint8Array): string {
      const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      let num = 0n;
      for (const b of bytes) num = (num << 8n) + BigInt(b);
      let out = "";
      while (num > 0n) {
        out = ALPHABET[Number(num % 58n)] + out;
        num /= 58n;
      }
      for (const b of bytes) {
        if (b === 0) out = "1" + out;
        else break;
      }
      return out;
    }

    function makeSolKeypair() {
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
      const rawPub = spki.subarray(spki.length - 32);
      return { address: encodeBase58(rawPub), privateKey };
    }

    it("verifies Solana SPL USDC and native SOL deposits + real Ed25519 signatures via /api/v1/credits/topup", async () => {
      const kp = makeSolKeypair();
      const rogue = makeSolKeypair();
      const solSigUsdc = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" + "1".repeat(56);
      const solSigNative = "4eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" + "2".repeat(56);

      const solEntry = getAcceptedSolanaDepositEntry();
      expect(solEntry.payTo).toBe(DEFAULT_SOLANA_TREASURY);
      expect(solEntry.assets.map((a) => a.symbol)).toEqual(["USDC", "SOL"]);

      const mockFetch = (async (u: string | URL | Request, init?: RequestInit) => {
        const url = String(u);
        if (url.startsWith("https://coins.llama.fi/prices/current/") && url.includes("solana")) {
          return new Response(JSON.stringify({ coins: { "coingecko:solana": { price: 150 } } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        const body = typeof init?.body === "string" ? JSON.parse(init.body) : {};
        if (body.method === "getTransaction") {
          const txId = body.params?.[0];
          if (txId === solSigUsdc) {
            return rpcJson({
              slot: 300_000_001,
              blockTime: nowSec() - 30,
              meta: {
                err: null,
                preTokenBalances: [
                  {
                    accountIndex: 2,
                    mint: SOLANA_USDC_MINT,
                    owner: DEFAULT_SOLANA_TREASURY,
                    uiTokenAmount: { amount: "5000000", decimals: 6 },
                  },
                ],
                postTokenBalances: [
                  {
                    accountIndex: 2,
                    mint: SOLANA_USDC_MINT,
                    owner: DEFAULT_SOLANA_TREASURY,
                    uiTokenAmount: { amount: "15000000", decimals: 6 },
                  },
                ],
              },
              transaction: { message: { accountKeys: [kp.address, "Sysvar111", DEFAULT_SOLANA_TREASURY] } },
            });
          }
          if (txId === solSigNative) {
            return rpcJson({
              slot: 300_000_002,
              blockTime: nowSec() - 30,
              meta: {
                err: null,
                preBalances: [500_000_000, 100_000_000],
                postBalances: [399_995_000, 200_000_000], // +0.1 SOL @ $150 = $15.00
              },
              transaction: { message: { accountKeys: [kp.address, DEFAULT_SOLANA_TREASURY] } },
            });
          }
        }
        return rpcJson(null);
      }) as typeof fetch;

      const usdcRes = await verifySolanaDepositTx({
        txHash: solSigUsdc,
        asset: "usdc",
        expectedPayTo: DEFAULT_SOLANA_TREASURY,
        fetchImpl: mockFetch,
      });
      expect(usdcRes.ok).toBe(true);
      if (usdcRes.ok) {
        expect(usdcRes.amountMicroUsd).toBe(10_000_000);
        expect(usdcRes.payer).toBe(kp.address);
      }

      const solRes = await verifySolanaDepositTx({
        txHash: solSigNative,
        asset: "native",
        expectedPayTo: DEFAULT_SOLANA_TREASURY,
        fetchImpl: mockFetch,
      });
      expect(solRes.ok).toBe(true);
      if (solRes.ok) {
        expect(solRes.amountMicroUsd).toBe(15_000_000);
        expect(solRes.symbol).toBe("SOL");
        expect(solRes.nativeAmountFormatted).toBe("0.1");
      }

      // Ed25519 signature check (positive + rogue signer reject)
      const msg = `BaseGuard Credit Topup: ${solSigUsdc}:new`;
      const goodSigHex = `0x${cryptoSign(null, Buffer.from(msg, "utf8"), kp.privateKey).toString("hex")}`;
      const rogueSigHex = `0x${cryptoSign(null, Buffer.from(msg, "utf8"), rogue.privateKey).toString("hex")}`;
      expect(
        verifySolanaPayerOwnershipSignature({ payer: kp.address, txHash: solSigUsdc, signature: goodSigHex }).ok
      ).toBe(true);
      expect(
        verifySolanaPayerOwnershipSignature({ payer: kp.address, txHash: solSigUsdc, signature: rogueSigHex }).ok
      ).toBe(false);

      // E2E POST /api/v1/credits/topup + GET /api/v1/credits/plans
      const tmp = mkdtempSync(join(tmpdir(), "baseguard-sol-topup-"));
      let srv: Server | null = null;
      try {
        const cfg = loadConfig({
          PORT: "0",
          PUBLIC_BASE_URL: "https://baseguard.xyz",
          X402_PAY_TO: COLD_WALLET,
          X402_NETWORK: "base",
          METRICS_LOG_PATH: join(tmp, "metrics.jsonl"),
        });
        const { app } = createApp({ config: cfg, dataDir: tmp, outboundFetch: mockFetch });
        srv = await new Promise<Server>((resolve) => {
          const s = app.listen(0, "127.0.0.1", () => resolve(s));
        });
        const addr = srv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        const baseUrl = `http://127.0.0.1:${port}`;

        const plansRes = await fetch(`${baseUrl}/api/v1/credits/plans`);
        const plansJson = (await plansRes.json()) as { solanaPayTo?: string; acceptedSolanaDeposits?: { assets: unknown[] } };
        expect(plansJson.solanaPayTo).toBe(DEFAULT_SOLANA_TREASURY);
        expect(plansJson.acceptedSolanaDeposits?.assets).toHaveLength(2);

        const topupRes = await fetch(`${baseUrl}/api/v1/credits/topup`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chain: "solana",
            asset: "usdc",
            txHash: solSigUsdc,
            signature: goodSigHex,
            message: msg,
          }),
        });
        expect(topupRes.status).toBe(201);
        const topupJson = (await topupRes.json()) as {
          ok: boolean;
          apiKey: string;
          depositChain: string;
          depositSymbol: string;
          creditedUsd: string;
        };
        expect(topupJson.ok).toBe(true);
        expect(topupJson.apiKey).toMatch(/^bg_live_/);
        expect(topupJson.depositChain).toBe("solana");
        expect(topupJson.depositSymbol).toBe("USDC");
        expect(Number(topupJson.creditedUsd)).toBeCloseTo(10.5, 4);
      } finally {
        if (srv) await new Promise<void>((resolve) => srv!.close(() => resolve()));
        rmSync(tmp, { recursive: true, force: true });
      }
    });
  });
});
