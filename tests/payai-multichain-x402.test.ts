import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { DEFAULT_SOLANA_TREASURY, SOLANA_CAIP2, SOLANA_USDC_MINT } from "../src/multichain-deposit.js";
import {
  DEFAULT_PAYAI_SOLANA_FEE_PAYER,
  createPayAiFacilitatorClient,
  microUsdToAtomicAmount,
  parsePayAiPaymentHeader,
  type PayAiFacilitatorClient,
} from "../src/payai-facilitator.js";

function b64Json(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

describe("PayAI Multi-Chain x402 v2 Settlement (6 Networks)", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;
  const verifyMock = vi.fn();
  const settleMock = vi.fn();

  const mockPayAiClient: PayAiFacilitatorClient = {
    facilitatorUrl: "https://facilitator.payai.network",
    getCachedSolanaFeePayer: () => DEFAULT_PAYAI_SOLANA_FEE_PAYER,
    refreshSolanaFeePayer: async () => DEFAULT_PAYAI_SOLANA_FEE_PAYER,
    verify: verifyMock,
    settle: settleMock,
  };

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-payai-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5",
      X402_NETWORK: "base",
      SOLANA_PAY_TO: DEFAULT_SOLANA_TREASURY,
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });

    const { app } = createApp({
      config,
      keyless: { enabled: false },
      payAiFacilitator: mockPayAiClient,
      payAiEnabled: true,
      inspector: {
        inspect: async () => ({
          bytecode: "0x60806040",
          blockNumber: 25000000n,
          implementationSlot: null,
          adminSlot: null,
          name: "USD Coin",
          symbol: "USDC",
          decimals: 6,
          totalSupply: "1000000000000",
          owner: null,
          rpcReachable: true,
        }),
      },
    });

    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  beforeEach(() => {
    verifyMock.mockReset();
    settleMock.mockReset();
  });

  it("1. never intercepts Base (eip155:8453 / base / base-sepolia) headers — Base stays 100% on CDP", () => {
    for (const net of ["eip155:8453", "base", "eip155:84532", "base-sepolia"]) {
      const header = b64Json({
        x402Version: 2,
        accepted: { scheme: "exact", network: net },
        payload: { signature: "0x1234" },
      });
      expect(parsePayAiPaymentHeader({ paymentSignatureHeader: header })).toBeNull();
    }
    expect(microUsdToAtomicAmount(4000, 6)).toBe("4000");
    expect(microUsdToAtomicAmount(4000, 18)).toBe("4000000000000000");
  });

  it("2. advertises all 6 x402 v2 settlement networks in 402 PAYMENT-REQUIRED header (Base first, then Solana, Polygon, Arbitrum, Avalanche, BSC)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" }),
    });

    expect(res.status).toBe(402);
    const paymentRequiredB64 = res.headers.get("payment-required");
    expect(paymentRequiredB64).toBeTruthy();

    const decoded = JSON.parse(Buffer.from(paymentRequiredB64!, "base64").toString("utf8")) as {
      x402Version: number;
      chargeOnError: boolean;
      accepts: Array<{
        network: string;
        amount: string;
        asset: string;
        payTo: string;
        extra?: Record<string, unknown>;
      }>;
    };

    expect(decoded.x402Version).toBe(2);
    expect(decoded.chargeOnError).toBe(false);
    expect(decoded.accepts.map((a) => a.network)).toEqual([
      "eip155:8453",
      SOLANA_CAIP2,
      "eip155:137",
      "eip155:42161",
      "eip155:43114",
      "eip155:56",
      "eip155:1",
      "eip155:10",
      "eip155:143",
      "eip155:480",
    ]);

    // Solana entry checks
    const sol = decoded.accepts[1]!;
    expect(sol.asset).toBe(SOLANA_USDC_MINT);
    expect(sol.payTo).toBe(DEFAULT_SOLANA_TREASURY);
    expect(sol.amount).toBe("4000");
    expect(sol.extra?.feePayer).toBe(DEFAULT_PAYAI_SOLANA_FEE_PAYER);

    // BSC entry checks (18 decimals: $0.004 = 4000 * 10^12)
    const bsc = decoded.accepts[5]!;
    expect(bsc.asset).toBe("0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d");
    expect(bsc.amount).toBe("4000000000000000");
    expect(bsc.payTo).toBe("0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5");

    // Verify 402 JSON body ALSO exposes all 6 accepts & howToCall.supportedNetworks for v1/v2 clients
    const body = (await res.json()) as {
      accepts: Array<{ network: string; maxAmountRequired?: string; amount?: string }>;
      howToCall?: { supportedNetworks?: string[] };
    };
    expect(body.accepts.length).toBe(10);
    expect(body.accepts.map((a) => a.network)).toEqual([
      "base",
      SOLANA_CAIP2,
      "eip155:137",
      "eip155:42161",
      "eip155:43114",
      "eip155:56",
      "eip155:1",
      "eip155:10",
      "eip155:143",
      "eip155:480",
    ]);
    expect(body.howToCall?.supportedNetworks).toEqual([
      "eip155:8453",
      SOLANA_CAIP2,
      "eip155:137",
      "eip155:42161",
      "eip155:43114",
      "eip155:56",
      "eip155:1",
      "eip155:10",
      "eip155:143",
      "eip155:480",
    ]);
  });

  it("3. settles a Solana x402 v2 payment via PayAI on HTTP 200 and attaches PAYMENT-RESPONSE + X-PAYMENT-RAIL", async () => {
    verifyMock.mockResolvedValueOnce({
      isValid: true,
      payer: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
    });
    settleMock.mockResolvedValueOnce({
      success: true,
      transaction: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpMockSolTxSig",
      network: SOLANA_CAIP2,
      payer: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
    });

    const sigHeader = b64Json({
      x402Version: 2,
      accepted: { scheme: "exact", network: SOLANA_CAIP2 },
      payload: { transaction: "base64-mock-solana-tx" },
    });

    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": sigHeader,
      },
      body: JSON.stringify({
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        chain: "base",
      }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("x-payment-rail")).toBe("payai-x402-solana");
    expect(res.headers.get("x-payment-verified")).toBe("true");
    expect(res.headers.get("payment-response")).toBeTruthy();

    const payResp = JSON.parse(
      Buffer.from(res.headers.get("payment-response")!, "base64").toString("utf8")
    ) as { success: boolean; transaction: string; facilitator: string; network: string };
    expect(payResp.success).toBe(true);
    expect(payResp.facilitator).toBe("payai");
    expect(payResp.network).toBe(SOLANA_CAIP2);
    expect(payResp.transaction).toBe("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpMockSolTxSig");

    expect(verifyMock).toHaveBeenCalledTimes(1);
    expect(settleMock).toHaveBeenCalledTimes(1);
  });

  it("4. enforces Paid-on-Proof: 400 invalid body calls /verify ONLY and NEVER calls /settle ($0 charged)", async () => {
    verifyMock.mockResolvedValueOnce({
      isValid: true,
      payer: "0x1111111111111111111111111111111111111111",
    });

    const sigHeader = b64Json({
      x402Version: 2,
      accepted: { scheme: "exact", network: "eip155:42161" },
      payload: { signature: "0xmockarb" },
    });

    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": sigHeader,
      },
      body: JSON.stringify({ address: "not-a-valid-address" }),
    });

    expect(res.status).toBe(400);
    expect(verifyMock).toHaveBeenCalledTimes(1);
    expect(settleMock).toHaveBeenCalledTimes(0);
  });

  it("5. rejects invalid PayAI payments with 402 and never settles", async () => {
    verifyMock.mockResolvedValueOnce({
      isValid: false,
      invalidReason: "INSUFFICIENT_BALANCE",
    });

    const sigHeader = b64Json({
      x402Version: 2,
      accepted: { scheme: "exact", network: "eip155:137" },
      payload: { signature: "0xbadpoly" },
    });

    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": sigHeader,
      },
      body: JSON.stringify({
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        chain: "base",
      }),
    });

    expect(res.status).toBe(402);
    const body = (await res.json()) as { error: string; chargeOnError: boolean };
    expect(body.error).toBe("INSUFFICIENT_BALANCE");
    expect(body.chargeOnError).toBe(false);
    expect(settleMock).toHaveBeenCalledTimes(0);
  });

  it("6. blocks response delivery with 402 if PayAI /settle fails", async () => {
    verifyMock.mockResolvedValueOnce({
      isValid: true,
      payer: "0x2222222222222222222222222222222222222222",
    });
    settleMock.mockResolvedValueOnce({
      success: false,
      errorReason: "SETTLEMENT_REVERTED",
    });

    const sigHeader = b64Json({
      x402Version: 2,
      accepted: { scheme: "exact", network: "eip155:43114" },
      payload: { signature: "0xmockavax" },
    });

    const res = await fetch(`${baseUrl}/api/v1/token-risk-audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": sigHeader,
      },
      body: JSON.stringify({
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        chain: "base",
      }),
    });

    expect(res.status).toBe(402);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("SETTLEMENT_REVERTED");
  });

  it("7. refreshes Solana feePayer dynamically from /supported", async () => {
    const mockFetch = vi.fn(async () => ({
      ok: true,
      json: async () => ({
        kinds: [
          {
            x402Version: 2,
            network: SOLANA_CAIP2,
            extra: { feePayer: "FreshSolFeePayer111111111111111111111111111" },
          },
        ],
      }),
    })) as unknown as typeof fetch;

    const client = createPayAiFacilitatorClient({
      facilitatorUrl: "https://facilitator.payai.network",
      fetchImpl: mockFetch,
    });

    const refreshed = await client.refreshSolanaFeePayer();
    expect(refreshed).toBe("FreshSolFeePayer111111111111111111111111111");
    expect(client.getCachedSolanaFeePayer()).toBe("FreshSolFeePayer111111111111111111111111111");
  });
});
