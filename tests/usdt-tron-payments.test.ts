import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { keccak256, type Hex } from "viem";
import { createHash } from "node:crypto";
import {
  PINNED_TRON_PAY_TO,
  PINNED_EVM_PAY_TO,
  checkPinnedPayTo,
  assertPinnedPayTo,
  resolveTronPayTo,
} from "../src/payto-pin.js";
import { loadConfig } from "../src/config.js";
import {
  decodeTronBase58Check,
  getAcceptedTronDepositEntry,
  normalizeTronAddressHex,
  normalizeTronTxHash,
  tronHexToBase58,
  verifyTronPayerOwnershipSignature,
  verifyTronTrc20UsdtDepositTx,
  TRON_USDT_TRC20_CONTRACT,
} from "../src/tron-deposit.js";
import {
  SUPPORTED_DEPOSIT_TOKENS,
  getAcceptedMultiChainDepositMatrix,
  verifyMultiChainEvmDepositTx,
} from "../src/multichain-deposit.js";
import { buildWallPaymentRails, parseWallPaymentRail } from "../src/agent-wall.js";

const TX = "a".repeat(64);
const USDT_HEX = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";
const TREASURY_HEX = "03d5db495bee6b315e34212d1e8c5cd43f02a8a1";
const OTHER_HEX = "943beb1a2aa4d208f7ab342294b29c1b40987470";
const TRANSFER = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const topic = (hex20: string) => "0".repeat(24) + hex20;
const word = (n: bigint) => n.toString(16).padStart(64, "0");

interface TronMockOpts {
  info?: Record<string, unknown> | null;
  tx?: Record<string, unknown> | null;
  status?: number;
  throwError?: boolean;
  capture?: { headers: Record<string, string>[] };
}

function tronInfo(overrides: Record<string, unknown> = {}, logOverrides: Record<string, unknown> = {}) {
  return {
    id: TX,
    blockNumber: 89098444,
    blockTimeStamp: Date.now() - 60_000,
    contract_address: "41" + USDT_HEX,
    receipt: { result: "SUCCESS" },
    log: [
      {
        address: USDT_HEX,
        topics: [TRANSFER, topic(OTHER_HEX), topic(TREASURY_HEX)],
        data: word(10_000_000n),
        ...logOverrides,
      },
    ],
    ...overrides,
  };
}

function tronTx(overrides: Record<string, unknown> = {}) {
  return {
    txID: TX,
    ret: [{ contractRet: "SUCCESS" }],
    raw_data: {
      contract: [
        {
          type: "TriggerSmartContract",
          parameter: {
            value: {
              owner_address: "41" + OTHER_HEX,
              contract_address: "41" + USDT_HEX,
              data: "a9059cbb" + topic(TREASURY_HEX) + word(10_000_000n),
            },
          },
        },
      ],
    },
    ...overrides,
  };
}

function tronFetch(opts: TronMockOpts = {}): typeof fetch {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    if (opts.throwError) throw new Error("network down");
    opts.capture?.headers.push((init?.headers ?? {}) as Record<string, string>);
    if (opts.status && opts.status !== 200) return new Response("err", { status: opts.status });
    const u = String(url);
    const body = u.endsWith("/wallet/gettransactioninfobyid")
      ? opts.info === undefined ? tronInfo() : opts.info
      : opts.tx === undefined ? tronTx() : opts.tx;
    return new Response(JSON.stringify(body ?? {}), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
}

describe("TRON address & hash helpers", () => {
  it("decodes the pinned TRON treasury with a valid Base58Check checksum", () => {
    const payload = decodeTronBase58Check(PINNED_TRON_PAY_TO);
    expect(payload).not.toBeNull();
    expect(Buffer.from(payload!).toString("hex")).toBe("4103d5db495bee6b315e34212d1e8c5cd43f02a8a1");
    expect(tronHexToBase58(TREASURY_HEX)).toBe(PINNED_TRON_PAY_TO);
    expect(tronHexToBase58(USDT_HEX)).toBe(TRON_USDT_TRC20_CONTRACT);
  });

  it("normalizes Base58, 41-hex, 0x-hex, bare 20-byte and ABI-word encodings", () => {
    expect(normalizeTronAddressHex(PINNED_TRON_PAY_TO)).toBe(TREASURY_HEX);
    expect(normalizeTronAddressHex("4103d5db495bee6b315e34212d1e8c5cd43f02a8a1")).toBe(TREASURY_HEX);
    expect(normalizeTronAddressHex("0x03d5db495bee6b315e34212d1e8c5cd43f02a8a1")).toBe(TREASURY_HEX);
    expect(normalizeTronAddressHex(TREASURY_HEX.toUpperCase())).toBe(TREASURY_HEX);
    expect(normalizeTronAddressHex(topic(TREASURY_HEX))).toBe(TREASURY_HEX);
  });

  it("rejects bad checksums and malformed addresses", () => {
    expect(normalizeTronAddressHex("TAKVDehJmYpzLeseBbX1UtmmYGkAu63Y3v")).toBeNull();
    expect(normalizeTronAddressHex("1234")).toBeNull();
    expect(normalizeTronAddressHex("")).toBeNull();
  });

  it("validates 64-hex TRON tx hashes", () => {
    expect(normalizeTronTxHash(TX.toUpperCase())).toBe(TX);
    expect(normalizeTronTxHash("0x" + TX)).toBe(TX);
    expect(normalizeTronTxHash("abc")).toBeNull();
    expect(normalizeTronTxHash("g".repeat(64))).toBeNull();
  });
});

describe("payTo pin: TRON", () => {
  it("pins the TRON treasury and rejects any other TRON payTo", () => {
    expect(PINNED_TRON_PAY_TO).toBe("TAKVDehJmYpzLeseBbX1UtmmYGkAu63Y3u");
    expect(checkPinnedPayTo({ tronPayTo: PINNED_TRON_PAY_TO }).ok).toBe(true);
    expect(checkPinnedPayTo({ env: { TRON_PAY_TO: "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf" } as NodeJS.ProcessEnv }).ok).toBe(false);
    expect(checkPinnedPayTo({ env: { X402_TRON_PAY_TO: PINNED_TRON_PAY_TO.toLowerCase() } as NodeJS.ProcessEnv }).ok).toBe(false);
    expect(() => assertPinnedPayTo({ tronPayTo: "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf" })).toThrow(/SECURITY-ALARM/);
    expect(resolveTronPayTo(undefined)).toBe(PINNED_TRON_PAY_TO);
    expect(resolveTronPayTo("  ")).toBe(PINNED_TRON_PAY_TO);
  });

  it("loadConfig defaults tronPayTo to the pinned wallet and fails closed on tampering", () => {
    const cfg = loadConfig({ X402_NETWORK: "base", X402_PAY_TO: PINNED_EVM_PAY_TO });
    expect(cfg.tronPayTo).toBe(PINNED_TRON_PAY_TO);
    expect(() =>
      loadConfig({
        X402_NETWORK: "base",
        X402_PAY_TO: PINNED_EVM_PAY_TO,
        X402_TRON_PAY_TO: "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf",
        BASEGUARD_ENFORCE_PAYTO_PIN: "1",
      })
    ).toThrow(/SECURITY-ALARM/);
  });
});

describe("verifyTronTrc20UsdtDepositTx", () => {
  it("happy path: confirmed TRC-20 USDT transfer to the pinned treasury", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch() });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.amountMicroUsd).toBe(10_000_000);
    expect(res.amountUsd).toBe(10);
    expect(res.chain).toBe("tron");
    expect(res.symbol).toBe("USDT");
    expect(res.payer).toBe(tronHexToBase58(OTHER_HEX));
    expect(res.paymentIdentity).toBe(`tron:usdt:${TX}`);
  });

  it("accepts 0x-prefixed hashes and normalizes them", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({ txHash: "0x" + TX.toUpperCase(), fetchImpl: tronFetch() });
    expect(res.ok && res.txHash).toBe(TX);
  });

  it("matches recipients returned as 41-hex or Base58 in topics", async () => {
    const hex41 = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({}, { topics: [TRANSFER, topic(OTHER_HEX), "41" + TREASURY_HEX] }) }),
    });
    expect(hex41.ok).toBe(true);
    const b58 = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({}, { topics: [TRANSFER, "41" + OTHER_HEX, PINNED_TRON_PAY_TO], address: "41" + USDT_HEX }) }),
    });
    expect(b58.ok).toBe(true);
  });

  it("sends TRON-PRO-API-KEY when TRONGRID_API_KEY is configured", async () => {
    const capture = { headers: [] as Record<string, string>[] };
    await verifyTronTrc20UsdtDepositTx({ txHash: TX, apiKey: "k-test", fetchImpl: tronFetch({ capture }) });
    expect(capture.headers[0]["TRON-PRO-API-KEY"]).toBe("k-test");
  });

  it("rejects a transfer to a different recipient", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({}, { topics: [TRANSFER, topic(OTHER_HEX), topic(OTHER_HEX)] }) }),
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("WRONG_RECIPIENT");
  });

  it("rejects Transfer logs from a non-USDT TRC-20 contract", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({}, { address: "b".repeat(40) }) }),
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("INSUFFICIENT_DEPOSIT");
  });

  it("rejects failed transactions (receipt.result or contractRet not SUCCESS)", async () => {
    const reverted = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({ receipt: { result: "REVERT" } }) }),
    });
    expect(!reverted.ok && reverted.code).toBe("TX_REVERTED");
    const outOfEnergy = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ tx: tronTx({ ret: [{ contractRet: "OUT_OF_ENERGY" }] }) }),
    });
    expect(!outOfEnergy.ok && outOfEnergy.code).toBe("TX_REVERTED");
  });

  it("rejects insufficient amounts", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      minMicroUsd: 1_000_000,
      fetchImpl: tronFetch({ info: tronInfo({}, { data: word(500_000n) }) }),
    });
    expect(!res.ok && res.code).toBe("INSUFFICIENT_DEPOSIT");
  });

  it("rejects invalid tx hashes without calling TronGrid", async () => {
    let called = false;
    const res = await verifyTronTrc20UsdtDepositTx({
      txHash: "not-a-hash",
      fetchImpl: (async () => {
        called = true;
        return new Response("{}");
      }) as typeof fetch,
    });
    expect(!res.ok && res.code).toBe("INVALID_TX_HASH");
    expect(called).toBe(false);
  });

  it("reports not found for unknown or unconfirmed transactions", async () => {
    const missing = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch({ info: null }) });
    expect(!missing.ok && missing.code).toBe("TX_NOT_FOUND");
    const unconfirmed = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch({ info: tronInfo({ blockNumber: undefined }) }) });
    expect(!unconfirmed.ok && unconfirmed.code).toBe("TX_NOT_FOUND");
  });

  it("fails closed with a clear error when TronGrid is unavailable", async () => {
    const down = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch({ throwError: true }) });
    expect(!down.ok && down.code).toBe("RPC_UNAVAILABLE");
    if (!down.ok) expect(down.error).toMatch(/TronGrid/);
    const limited = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch({ status: 429 }) });
    expect(!limited.ok && limited.code).toBe("RPC_UNAVAILABLE");
  });

  it("rejects deposits older than the redemption window", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({
      txHash: TX,
      fetchImpl: tronFetch({ info: tronInfo({ blockTimeStamp: Date.now() - 48 * 3600_000 }) }),
    });
    expect(!res.ok && res.code).toBe("TX_TOO_OLD");
  });

  it("falls back to decoding direct transfer calldata when logs are absent", async () => {
    const res = await verifyTronTrc20UsdtDepositTx({ txHash: TX, fetchImpl: tronFetch({ info: tronInfo({ log: [] }) }) });
    expect(res.ok && res.amountMicroUsd).toBe(10_000_000);
  });

  it("exposes the TRON deposit entry for discovery", () => {
    const entry = getAcceptedTronDepositEntry();
    expect(entry.payTo).toBe(PINNED_TRON_PAY_TO);
    expect(entry.assets[0]).toMatchObject({ asset: "usdt", contractAddress: TRON_USDT_TRC20_CONTRACT, decimals: 6 });
  });
});

describe("TRON payer ownership signature", () => {
  const account = privateKeyToAccount(("0x" + "11".repeat(32)) as Hex);
  const payerBase58 = tronHexToBase58(account.address.slice(2).toLowerCase());

  async function tronSign(message: string): Promise<string> {
    const msg = Buffer.from(message, "utf8");
    const hash = keccak256(Uint8Array.from(Buffer.concat([Buffer.from("\x19TRON Signed Message:\n" + msg.length, "utf8"), msg])));
    return account.sign({ hash });
  }

  it("accepts a TronLink signMessageV2 signature from the USDT sender", async () => {
    const signature = await tronSign(`BaseGuard Credit Topup: ${TX}:new`);
    const res = await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: TX, signature });
    expect(res.ok).toBe(true);
  });

  it("accepts personal_sign (Ethereum prefix) signatures too", async () => {
    const signature = await account.signMessage({ message: `BaseGuard Credit Topup: ${TX}:new` });
    const res = await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: "0x" + TX, signature });
    expect(res.ok).toBe(true);
  });

  it("rejects a signature from another wallet or a missing signature", async () => {
    const other = privateKeyToAccount(("0x" + "22".repeat(32)) as Hex);
    const signature = await other.signMessage({ message: `BaseGuard Credit Topup: ${TX}:new` });
    const bad = await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: TX, signature });
    expect(!bad.ok && bad.code).toBe("INVALID_SIGNATURE");
    const missing = await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: TX, signature: "" });
    expect(!missing.ok && missing.code).toBe("SIGNATURE_REQUIRED");
  });

  it("binds the signature to the target API key", async () => {
    const key = "bg_live_abc";
    const target = createHash("sha256").update(key).digest("hex");
    const signature = await tronSign(`BaseGuard Credit Topup: ${TX}:${target}`);
    expect((await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: TX, signature, existingApiKey: key })).ok).toBe(true);
    expect((await verifyTronPayerOwnershipSignature({ payer: payerBase58, txHash: TX, signature })).ok).toBe(false);
  });
});

describe("EVM USDT deposits", () => {
  const EVM_TX = "0x" + "cd".repeat(32);
  const pad = (addr: string) => "0x" + addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  function evmFetch(token: string, amount: bigint, to = PINNED_EVM_PAY_TO): typeof fetch {
    return (async (_url: unknown, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? "{}")) as { method?: string };
      const result =
        req.method === "eth_getTransactionReceipt"
          ? {
              status: "0x1",
              blockNumber: "0x100",
              logs: [
                {
                  address: token,
                  topics: ["0x" + TRANSFER, pad("0x" + "12".repeat(20)), pad(to)],
                  data: "0x" + word(amount),
                },
              ],
            }
          : req.method === "eth_getBlockByNumber"
            ? { timestamp: "0x" + Math.floor(Date.now() / 1000 - 30).toString(16) }
            : null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
    }) as typeof fetch;
  }

  it("registers canonical USDT contracts with per-asset decimals", () => {
    const expected: Record<string, [string, number]> = {
      ethereum: ["0xdAC17F958D2ee523a2206206994597C13D831ec7", 6],
      arbitrum: ["0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", 6],
      polygon: ["0xc2132D05D31c914a87C6611C10748AEb04B58e8F", 6],
      optimism: ["0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", 6],
      bsc: ["0x55d398326f99059fF775485246999027B3197955", 18],
      avalanche: ["0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7", 6],
    };
    for (const [chain, [address, decimals]] of Object.entries(expected)) {
      const usdt = SUPPORTED_DEPOSIT_TOKENS[chain as keyof typeof SUPPORTED_DEPOSIT_TOKENS].usdt;
      expect(usdt?.address).toBe(address);
      expect(usdt?.decimals).toBe(decimals);
    }
    const matrix = getAcceptedMultiChainDepositMatrix();
    expect(matrix.find((m) => m.chain === "optimism")!.assets.find((a) => a.asset === "usdt")!.contractAddress).toBe(
      "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"
    );
  });

  it("verifies 6-decimal USDT (Ethereum) and 18-decimal USDT (BSC) to the pinned EVM wallet", async () => {
    const eth = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "ethereum",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch(SUPPORTED_DEPOSIT_TOKENS.ethereum.usdt!.address, 25_000_000n),
    });
    expect(eth.ok && eth.amountMicroUsd).toBe(25_000_000);

    const bsc = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "bsc",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch(SUPPORTED_DEPOSIT_TOKENS.bsc.usdt!.address, 25n * 10n ** 18n),
    });
    expect(bsc.ok && bsc.amountMicroUsd).toBe(25_000_000);
    expect(bsc.ok && bsc.paymentIdentity).toBe(`bsc:usdt:${EVM_TX}`);
  });

  it("does not treat 18-decimal BSC raw units as 6 decimals (underpayment stays underpaid)", async () => {
    const res = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "bsc",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch(SUPPORTED_DEPOSIT_TOKENS.bsc.usdt!.address, 500_000n),
    });
    expect(res.ok).toBe(false);
  });

  it("verifies Optimism USDT against the corrected canonical contract only", async () => {
    const good = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "optimism",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", 5_000_000n),
    });
    expect(good.ok && good.amountMicroUsd).toBe(5_000_000);
    const typo = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "optimism",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch("0x94b008aA00579c1307B0EF2c4B9aD98a8ce58e58", 5_000_000n),
    });
    expect(typo.ok).toBe(false);
  });

  it("rejects EVM USDT sent to a different recipient", async () => {
    const res = await verifyMultiChainEvmDepositTx({
      txHash: EVM_TX,
      chain: "arbitrum",
      asset: "usdt",
      expectedPayTo: PINNED_EVM_PAY_TO,
      fetchImpl: evmFetch(SUPPORTED_DEPOSIT_TOKENS.arbitrum.usdt!.address, 5_000_000n, "0x" + "34".repeat(20)),
    });
    expect(!res.ok && res.code).toBe("WRONG_RECIPIENT");
  });
});

describe("Agent Wall payment rails", () => {
  it("lists Base USDC first, EVM USDT rails and TRON TRC-20 USDT", () => {
    const rails = buildWallPaymentRails(PINNED_EVM_PAY_TO, PINNED_TRON_PAY_TO);
    expect(rails[0].id).toBe("base:usdc");
    const tron = rails.find((r) => r.id === "tron:usdt")!;
    expect(tron.payTo).toBe(PINNED_TRON_PAY_TO);
    expect(tron.tokenContract).toBe(TRON_USDT_TRC20_CONTRACT);
    expect(rails.find((r) => r.id === "bsc:usdt")!.decimals).toBe(18);
    expect(rails.find((r) => r.id === "base:usdt")).toBeUndefined();
    expect(rails.filter((r) => r.kind === "evm").every((r) => r.payTo === PINNED_EVM_PAY_TO)).toBe(true);
  });

  it("parses claim rails and defaults to Base USDC", () => {
    expect(parseWallPaymentRail(undefined, undefined)).toEqual({ ok: true, rail: { chain: "base", asset: "usdc", kind: "evm" } });
    expect(parseWallPaymentRail("tron", undefined)).toEqual({ ok: true, rail: { chain: "tron", asset: "usdt", kind: "tron" } });
    expect(parseWallPaymentRail("BSC", "USDT")).toEqual({ ok: true, rail: { chain: "bsc", asset: "usdt", kind: "evm" } });
    expect(parseWallPaymentRail("base", "usdt").ok).toBe(false);
    expect(parseWallPaymentRail("tron", "usdc").ok).toBe(false);
    expect(parseWallPaymentRail("dogecoin", undefined).ok).toBe(false);
  });
});
