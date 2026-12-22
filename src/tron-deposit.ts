/**
 * Non-custodial TRON (TRC-20 USDT) deposit verification for Agent Wall and
 * prepaid credits.
 *
 * Payments are verified directly against TRON mainnet through the public
 * TronGrid API (optional TRONGRID_API_KEY via the TRON-PRO-API-KEY header).
 * BaseGuard never holds keys or moves funds: buyers send TRC-20 USDT straight
 * to the pinned TRON treasury and submit the tx hash.
 *
 * Fail-closed: any RPC error, unconfirmed tx, failed execution, wrong token
 * contract, wrong recipient or short amount rejects the claim.
 */
import { createHash } from "node:crypto";
import { keccak256, recoverAddress, type Hex } from "viem";
import { decodeBase58 } from "./multichain-deposit.js";
import { PINNED_TRON_PAY_TO } from "./payto-pin.js";

export const TRON_CAIP2 = "tron:mainnet";
export const TRON_USDT_TRC20_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
export const TRON_USDT_DECIMALS = 6;
export const DEFAULT_TRONGRID_API_URL = "https://api.trongrid.io";
export const DEFAULT_TRON_MIN_TOPUP_MICRO_USD = 1_000_000; // $1.00
export const DEFAULT_TRON_MAX_DEPOSIT_AGE_SECONDS = 24 * 60 * 60;

const TRC20_TRANSFER_TOPIC = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TRANSFER_SELECTOR = "a9059cbb";
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export const TRON_TX_HASH_RE = /^(0x)?[a-fA-F0-9]{64}$/;

function sha256(buf: Uint8Array): Buffer {
  return createHash("sha256").update(buf).digest();
}

function encodeBase58(bytes: Uint8Array): string {
  let num = 0n;
  for (const b of bytes) num = (num << 8n) | BigInt(b);
  let out = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    out = BASE58_ALPHABET[rem] + out;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out;
}

/** Decode a Base58Check TRON address (T...) to its 21-byte 0x41 payload, or null. */
export function decodeTronBase58Check(address: string): Uint8Array | null {
  const decoded = decodeBase58(address);
  if (!decoded || decoded.length !== 25) return null;
  const payload = decoded.slice(0, 21);
  const checksum = decoded.slice(21);
  const expected = sha256(sha256(payload)).subarray(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) return null;
  }
  if (payload[0] !== 0x41) return null;
  return payload;
}

export function encodeTronBase58Check(payload21: Uint8Array): string {
  const checksum = sha256(sha256(payload21)).subarray(0, 4);
  return encodeBase58(Uint8Array.from([...payload21, ...checksum]));
}

/**
 * Normalize any TRON address encoding to the lowercase 20-byte hex body
 * (no 0x41 prefix): Base58Check "T...", hex "41..." (42 chars), "0x..." or a
 * bare 20-byte hex (as TronGrid returns in event log addresses / topics).
 * Returns null for malformed input or a bad Base58 checksum.
 */
export function normalizeTronAddressHex(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const s = input.trim();
  if (!s) return null;
  if (s.startsWith("T")) {
    const payload = decodeTronBase58Check(s);
    return payload ? Buffer.from(payload.slice(1)).toString("hex") : null;
  }
  const hex = s.replace(/^0x/i, "").toLowerCase();
  if (!/^[a-f0-9]+$/.test(hex)) return null;
  if (hex.length === 40) return hex;
  if (hex.length === 42 && hex.startsWith("41")) return hex.slice(2);
  // 32-byte ABI word (topic / calldata argument): 12 zero bytes + 20-byte address
  if (hex.length === 64 && /^0{24}/.test(hex)) return hex.slice(24);
  return null;
}

export function tronHexToBase58(hex20: string): string {
  return encodeTronBase58Check(Uint8Array.from([0x41, ...Buffer.from(hex20, "hex")]));
}

/** Validate and normalize a TRON tx hash to lowercase 64-hex (no 0x). */
export function normalizeTronTxHash(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const s = input.trim();
  if (!TRON_TX_HASH_RE.test(s)) return null;
  return s.replace(/^0x/i, "").toLowerCase();
}

/** Canonical cross-product replay identity for a TRON TRC-20 USDT payment. */
export function tronUsdtPaymentIdentity(txHash: string): string {
  return "tron:usdt:" + (normalizeTronTxHash(txHash) ?? txHash.trim().toLowerCase());
}

export type TronDepositErrorCode =
  | "INVALID_TX_HASH"
  | "INVALID_PAY_TO"
  | "RPC_UNAVAILABLE"
  | "TX_NOT_FOUND"
  | "TX_REVERTED"
  | "BLOCK_TIMESTAMP_UNAVAILABLE"
  | "TX_TOO_OLD"
  | "WRONG_RECIPIENT"
  | "INSUFFICIENT_DEPOSIT";

export interface TronDepositVerified {
  ok: true;
  txHash: string;
  chain: "tron";
  asset: "usdt";
  symbol: "USDT";
  payer: string;
  amountMicroUsd: number;
  amountUsd: number;
  blockNumber: number;
  blockTimestamp: number;
  paymentIdentity: string;
}

export interface TronDepositFailed {
  ok: false;
  code: TronDepositErrorCode;
  error: string;
}

export interface VerifyTronDepositInput {
  txHash: string;
  expectedPayTo?: string;
  minMicroUsd?: number;
  maxAgeSeconds?: number;
  apiUrlOverride?: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}

interface TronTxInfo {
  id?: string;
  blockNumber?: number;
  blockTimeStamp?: number;
  receipt?: { result?: string };
  result?: string; // "FAILED" when execution failed
  contract_address?: string;
  log?: Array<{ address?: string; topics?: string[]; data?: string }>;
}

interface TronTx {
  txID?: string;
  ret?: Array<{ contractRet?: string }>;
  raw_data?: {
    contract?: Array<{
      type?: string;
      parameter?: { value?: { contract_address?: string; data?: string; owner_address?: string } };
    }>;
  };
}

function tronGridHeaders(apiKey?: string): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
  const key = (apiKey ?? process.env.TRONGRID_API_KEY ?? "").trim();
  if (key) headers["TRON-PRO-API-KEY"] = key;
  return headers;
}

async function tronGridPost<T>(
  fetchFn: typeof fetch,
  baseUrl: string,
  path: string,
  body: unknown,
  apiKey?: string
): Promise<{ ok: true; result: T | null } | { ok: false; reason: string }> {
  let lastReason = "network error";
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetchFn(baseUrl.replace(/\/+$/, "") + path, {
        method: "POST",
        headers: tronGridHeaders(apiKey),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(6_000),
      });
      if (res.status === 429) {
        lastReason = "TronGrid rate limit (HTTP 429)";
        continue;
      }
      if (!res.ok) {
        lastReason = "TronGrid HTTP " + res.status;
        continue;
      }
      const json = (await res.json()) as T & { Error?: unknown };
      if (!json || typeof json !== "object") {
        lastReason = "malformed TronGrid response";
        continue;
      }
      if (json.Error) {
        lastReason = "TronGrid error response";
        continue;
      }
      if (Object.keys(json).length === 0) return { ok: true, result: null };
      return { ok: true, result: json };
    } catch (err) {
      lastReason =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")
          ? "TronGrid request timed out"
          : "TronGrid network error";
    }
  }
  return { ok: false, reason: lastReason };
}

export async function verifyTronTrc20UsdtDepositTx(
  input: VerifyTronDepositInput
): Promise<TronDepositVerified | TronDepositFailed> {
  const txHash = normalizeTronTxHash(input.txHash);
  if (!txHash) {
    return {
      ok: false,
      code: "INVALID_TX_HASH",
      error: "Provide a valid TRON transaction hash (64 hex characters, optional 0x prefix).",
    };
  }

  const expectedPayToRaw = (input.expectedPayTo ?? "").trim() || PINNED_TRON_PAY_TO;
  const expectedPayToHex = normalizeTronAddressHex(expectedPayToRaw);
  if (!expectedPayToHex) {
    return {
      ok: false,
      code: "INVALID_PAY_TO",
      error: "Configured TRON treasury address is not a valid TRON address.",
    };
  }
  const expectedPayToBase58 = tronHexToBase58(expectedPayToHex);
  const usdtHex = normalizeTronAddressHex(TRON_USDT_TRC20_CONTRACT)!;

  const minMicroUsd =
    typeof input.minMicroUsd === "number" && Number.isFinite(input.minMicroUsd) && input.minMicroUsd > 0
      ? Math.floor(input.minMicroUsd)
      : DEFAULT_TRON_MIN_TOPUP_MICRO_USD;
  const maxAgeSeconds =
    typeof input.maxAgeSeconds === "number" && Number.isFinite(input.maxAgeSeconds) && input.maxAgeSeconds > 0
      ? Math.floor(input.maxAgeSeconds)
      : DEFAULT_TRON_MAX_DEPOSIT_AGE_SECONDS;

  const fetchFn = input.fetchImpl ?? fetch;
  const baseUrl =
    input.apiUrlOverride?.trim() || process.env.TRONGRID_API_URL?.trim() || DEFAULT_TRONGRID_API_URL;

  // 1. Transaction info (receipt + event logs). Only confirmed txs have info.
  const infoCall = await tronGridPost<TronTxInfo>(
    fetchFn,
    baseUrl,
    "/wallet/gettransactioninfobyid",
    { value: txHash },
    input.apiKey
  );
  if (!infoCall.ok) {
    return {
      ok: false,
      code: "RPC_UNAVAILABLE",
      error: "TRON API (TronGrid) temporarily unavailable (" + infoCall.reason + "); retry shortly.",
    };
  }
  const info = infoCall.result;
  if (!info) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: "Transaction not found or not yet confirmed on TRON mainnet.",
    };
  }
  if (info.id && String(info.id).toLowerCase() !== txHash) {
    return { ok: false, code: "TX_NOT_FOUND", error: "TronGrid returned a different transaction id." };
  }
  if (typeof info.blockNumber !== "number" || !Number.isSafeInteger(info.blockNumber) || info.blockNumber <= 0) {
    return {
      ok: false,
      code: "TX_NOT_FOUND",
      error: "Transaction is not yet confirmed in a TRON block.",
    };
  }

  // 2. Transaction body: ret[0].contractRet must be SUCCESS.
  const txCall = await tronGridPost<TronTx>(
    fetchFn,
    baseUrl,
    "/wallet/gettransactionbyid",
    { value: txHash },
    input.apiKey
  );
  if (!txCall.ok) {
    return {
      ok: false,
      code: "RPC_UNAVAILABLE",
      error: "TRON API (TronGrid) temporarily unavailable (" + txCall.reason + "); retry shortly.",
    };
  }
  const tx = txCall.result;
  if (!tx) {
    return { ok: false, code: "TX_NOT_FOUND", error: "Transaction body not found on TRON mainnet." };
  }

  const receiptResult = info.receipt?.result;
  const contractRet = tx.ret?.[0]?.contractRet;
  const executionOk =
    receiptResult === "SUCCESS" &&
    (contractRet === undefined || contractRet === "SUCCESS") &&
    (info.result === undefined || info.result !== "FAILED");
  if (!executionOk) {
    return {
      ok: false,
      code: "TX_REVERTED",
      error:
        "TRON transaction did not execute successfully (receipt.result=" +
        String(receiptResult ?? "missing") +
        ", contractRet=" +
        String(contractRet ?? "missing") +
        ").",
    };
  }

  // 3. Block timestamp & redemption window (fail-closed). TronGrid returns ms.
  const tsMs = typeof info.blockTimeStamp === "number" ? info.blockTimeStamp : NaN;
  if (!Number.isFinite(tsMs) || tsMs <= 0) {
    return {
      ok: false,
      code: "BLOCK_TIMESTAMP_UNAVAILABLE",
      error: "TRON block timestamp missing; retry shortly.",
    };
  }
  const blockTimestamp = Math.floor(tsMs / 1000);
  const ageSeconds = Math.floor(Date.now() / 1000) - blockTimestamp;
  if (ageSeconds > maxAgeSeconds) {
    return {
      ok: false,
      code: "TX_TOO_OLD",
      error: "TRON deposit transaction is older than the " + Math.round(maxAgeSeconds / 3600) + "-hour redemption window.",
    };
  }

  // 4. Sum Transfer events emitted by the official USDT contract to the treasury.
  let totalRaw = 0n;
  let sawUsdtTransferElsewhere = false;
  let payerHex = "";
  for (const log of info.log ?? []) {
    if (normalizeTronAddressHex(log.address) !== usdtHex) continue;
    const topics = Array.isArray(log.topics) ? log.topics : [];
    if (topics.length < 3 || String(topics[0] ?? "").toLowerCase().replace(/^0x/, "") !== TRC20_TRANSFER_TOPIC) {
      continue;
    }
    const toHex = normalizeTronAddressHex(String(topics[2] ?? ""));
    if (toHex !== expectedPayToHex) {
      sawUsdtTransferElsewhere = true;
      continue;
    }
    let raw = 0n;
    try {
      raw = BigInt("0x" + String(log.data ?? "0").replace(/^0x/, ""));
    } catch {
      continue;
    }
    if (raw > 0n) {
      totalRaw += raw;
      payerHex = normalizeTronAddressHex(String(topics[1] ?? "")) ?? payerHex;
    }
  }

  // Fallback: some nodes omit logs; decode a direct transfer(address,uint256)
  // call on the USDT contract instead.
  if (totalRaw === 0n && !(info.log && info.log.length > 0)) {
    for (const c of tx.raw_data?.contract ?? []) {
      if (c.type !== "TriggerSmartContract") continue;
      const v = c.parameter?.value;
      if (!v || normalizeTronAddressHex(v.contract_address) !== usdtHex) continue;
      const data = String(v.data ?? "").toLowerCase().replace(/^0x/, "");
      if (!data.startsWith(TRANSFER_SELECTOR) || data.length < 8 + 64 + 64) continue;
      const toHex = normalizeTronAddressHex(data.slice(8, 8 + 64));
      if (toHex !== expectedPayToHex) {
        sawUsdtTransferElsewhere = true;
        continue;
      }
      try {
        const raw = BigInt("0x" + data.slice(8 + 64, 8 + 128));
        if (raw > 0n) {
          totalRaw += raw;
          payerHex = normalizeTronAddressHex(v.owner_address) ?? payerHex;
        }
      } catch {
        // ignore malformed calldata
      }
    }
  }

  if (totalRaw === 0n) {
    if (sawUsdtTransferElsewhere) {
      return {
        ok: false,
        code: "WRONG_RECIPIENT",
        error: "TRC-20 USDT transfer was not sent to the BaseGuard TRON treasury " + expectedPayToBase58 + ".",
      };
    }
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error:
        "No TRON TRC-20 USDT (" + TRON_USDT_TRC20_CONTRACT + ") transfer to " + expectedPayToBase58 + " found in this transaction.",
    };
  }

  // TRC-20 USDT has 6 decimals == micro-USD.
  if (totalRaw > BigInt(Number.MAX_SAFE_INTEGER)) {
    return { ok: false, code: "INSUFFICIENT_DEPOSIT", error: "Deposit amount exceeds safe numeric bounds." };
  }
  const amountMicroUsd = Number(totalRaw);
  if (amountMicroUsd < minMicroUsd) {
    return {
      ok: false,
      code: "INSUFFICIENT_DEPOSIT",
      error:
        "TRON TRC-20 USDT deposit of $" +
        (amountMicroUsd / 1_000_000).toFixed(6) +
        " is below the required $" +
        (minMicroUsd / 1_000_000).toFixed(6) +
        ".",
    };
  }

  return {
    ok: true,
    txHash,
    chain: "tron",
    asset: "usdt",
    symbol: "USDT",
    payer: payerHex ? tronHexToBase58(payerHex) : "",
    amountMicroUsd,
    amountUsd: Number((amountMicroUsd / 1_000_000).toFixed(6)),
    blockNumber: info.blockNumber,
    blockTimestamp,
    paymentIdentity: "tron:usdt:" + txHash,
  };
}

export interface AcceptedTronDepositEntry {
  chain: "tron";
  chainId: null;
  caip2: string;
  displayName: "TRON";
  payTo: string;
  assets: Array<{ asset: "usdt"; symbol: "USDT"; contractAddress: string; decimals: number; standard: "TRC-20" }>;
}

export function getAcceptedTronDepositEntry(payTo: string = PINNED_TRON_PAY_TO): AcceptedTronDepositEntry {
  return {
    chain: "tron",
    chainId: null,
    caip2: TRON_CAIP2,
    displayName: "TRON",
    payTo: (payTo ?? "").trim() || PINNED_TRON_PAY_TO,
    assets: [
      {
        asset: "usdt",
        symbol: "USDT",
        contractAddress: TRON_USDT_TRC20_CONTRACT,
        decimals: TRON_USDT_DECIMALS,
        standard: "TRC-20",
      },
    ],
  };
}

function tronSignedMessageHash(message: string, prefix: "TRON" | "Ethereum"): Hex {
  const msgBytes = Buffer.from(message, "utf8");
  const head = Buffer.from("\x19" + prefix + " Signed Message:\n" + msgBytes.length, "utf8");
  return keccak256(Uint8Array.from(Buffer.concat([head, msgBytes])));
}

/**
 * Ownership proof for prepaid-credit top-ups paid in TRC-20 USDT: the on-chain
 * USDT sender signs "BaseGuard Credit Topup: <lowercase_txHash>:<target>".
 * Accepts TronLink signMessageV2 ("\x19TRON Signed Message") and, for wallets
 * that reuse personal_sign, the Ethereum prefix. The payer may be given in
 * Base58 or hex form.
 */
export async function verifyTronPayerOwnershipSignature(input: {
  payer: string;
  txHash: string;
  signature: string;
  existingApiKey?: string;
  message?: string;
}): Promise<{ ok: true } | { ok: false; code: "SIGNATURE_REQUIRED" | "INVALID_SIGNATURE"; message: string }> {
  const sigTrimmed = input.signature?.trim() || "";
  if (!sigTrimmed) {
    return {
      ok: false,
      code: "SIGNATURE_REQUIRED",
      message: "TRON signature from the USDT sender wallet is required.",
    };
  }
  const sigHex = sigTrimmed.replace(/^0x/i, "");
  if (!/^[a-fA-F0-9]{130}$/.test(sigHex)) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: "Provide a valid 65-byte TRON message signature (130 hex chars).",
    };
  }
  const payerHex = normalizeTronAddressHex(input.payer);
  if (!payerHex) {
    return { ok: false, code: "INVALID_SIGNATURE", message: "On-chain TRON payer address is invalid." };
  }

  const txLower = normalizeTronTxHash(input.txHash) ?? input.txHash.trim().toLowerCase();
  const target = input.existingApiKey
    ? createHash("sha256").update(input.existingApiKey).digest("hex")
    : "new";
  const canonical = "BaseGuard Credit Topup: " + txLower + ":" + target;
  const provided = input.message?.trim();
  if (provided && provided !== canonical) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: 'Signed message mismatch. Sign exact message "' + canonical + '" with the TRON sending wallet.',
    };
  }

  const r = ("0x" + sigHex.slice(0, 64)) as Hex;
  const s = ("0x" + sigHex.slice(64, 128)) as Hex;
  let v = parseInt(sigHex.slice(128, 130), 16);
  if (v < 27) v += 27;
  if (v !== 27 && v !== 28) {
    return { ok: false, code: "INVALID_SIGNATURE", message: "Invalid TRON signature recovery id." };
  }

  for (const prefix of ["TRON", "Ethereum"] as const) {
    try {
      const recovered = await recoverAddress({
        hash: tronSignedMessageHash(canonical, prefix),
        signature: { r, s, v: BigInt(v) },
      });
      if (recovered.toLowerCase().slice(2) === payerHex) return { ok: true };
    } catch {
      // try next prefix
    }
  }
  return {
    ok: false,
    code: "INVALID_SIGNATURE",
    message: "TRON signature does not match the on-chain TRC-20 USDT sender wallet.",
  };
}
