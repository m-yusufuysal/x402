import { describe, expect, it } from "vitest";
import { BASE_USDC, fetchSellerPayments } from "../src/seller-verified.js";
import {
  bridgePaymentSignatureToV1,
  bridgeXPaymentIfV2,
  buildPaymentDiagnostics,
} from "../src/x402-payment-bridge.js";

const CANONICAL_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

describe("seller scorecard Base USDC address", () => {
  it("is a valid 20-byte (42-char) EVM address equal to canonical Base USDC", () => {
    expect(BASE_USDC).toHaveLength(42);
    expect(BASE_USDC).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(BASE_USDC.toLowerCase()).toBe(CANONICAL_BASE_USDC.toLowerCase());
  });

  it("queries eth_getLogs with the canonical Base USDC contract and returns payments", async () => {
    const seen: string[] = [];
    const seller = "0xae4b6b1cbdae767d27d2c5d906ff578f60b584d5";
    const fakeFetch = (async (_url: string, init: { body: string }) => {
      const body = JSON.parse(init.body) as { method: string; params: Array<{ address?: string }> };
      if (body.method === "eth_blockNumber") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x1000000" }), { status: 200 });
      }
      const addr = String(body.params[0]?.address ?? "");
      seen.push(addr);
      if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message: "Invalid params" } }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: [
            {
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x0000000000000000000000001111111111111111111111111111111111111111",
                "0x000000000000000000000000" + seller.slice(2),
              ],
              data: "0x2710",
              blockNumber: "0xffff00",
              transactionHash: "0x" + "ab".repeat(32),
            },
          ],
        }),
        { status: 200 }
      );
    }) as unknown as typeof fetch;
    const res = await fetchSellerPayments({ seller, windowDays: 7, fetchImpl: fakeFetch });
    expect(seen.length).toBeGreaterThan(0);
    for (const a of seen) expect(a).toHaveLength(42);
    expect(res.coverage.complete).toBe(true);
    expect(res.payments.length).toBe(seen.length);
  });
});

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64");
const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const SIG = "0x" + "11".repeat(65);
const inner = {
  signature: SIG,
  authorization: {
    from: "0x1111111111111111111111111111111111111111",
    to: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5",
    value: "3000",
    validAfter: "0",
    validBefore: "9999999999",
    nonce: "0x" + "22".repeat(32),
  },
};
const v2 = {
  x402Version: 2,
  accepted: {
    scheme: "exact",
    network: "eip155:8453",
    amount: "3000",
    asset: CANONICAL_BASE_USDC,
    payTo: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5",
    maxTimeoutSeconds: 60,
  },
  payload: inner,
};
const decode = (s: string) => JSON.parse(Buffer.from(s, "base64").toString("utf8"));

describe("x402 v2 -> v1 bridge", () => {
  it("bridges a standard v2 Base payload to the v1 envelope", () => {
    const r = bridgePaymentSignatureToV1(b64(v2), "base");
    expect(r.outcome).toBe("bridged_v2");
    expect(decode(r.xPayment!)).toEqual({ x402Version: 1, scheme: "exact", network: "base", payload: inner });
  });

  it("bridges base64url-encoded v2 headers", () => {
    const r = bridgePaymentSignatureToV1(b64url(v2), "base");
    expect(r.outcome).toBe("bridged_v2");
    expect(decode(r.xPayment!).network).toBe("base");
  });

  it("accepts string x402Version and missing x402Version with accepted", () => {
    expect(bridgePaymentSignatureToV1(b64({ ...v2, x402Version: "2" }), "base").outcome).toBe("bridged_v2");
    const { x402Version: _v, ...noVersion } = v2;
    expect(bridgePaymentSignatureToV1(b64(noVersion), "base").outcome).toBe("bridged_v2");
  });

  it("passes a v1 envelope sent in PAYMENT-SIGNATURE through unchanged", () => {
    const v1 = { x402Version: 1, scheme: "exact", network: "base", payload: inner };
    const r = bridgePaymentSignatureToV1(b64(v1), "base");
    expect(r.outcome).toBe("bridged_v1_passthrough");
    expect(decode(r.xPayment!)).toEqual(v1);
  });

  it("stringifies numeric authorization amounts", () => {
    const numeric = { ...v2, payload: { ...inner, authorization: { ...inner.authorization, value: 3000 } } };
    const r = bridgePaymentSignatureToV1(b64(numeric), "base");
    expect(decode(r.xPayment!).payload.authorization.value).toBe("3000");
  });

  it("translates a v2 envelope delivered in X-PAYMENT, leaves v1 X-PAYMENT alone", () => {
    expect(bridgeXPaymentIfV2(b64(v2), "base")?.outcome).toBe("bridged_v2");
    expect(bridgeXPaymentIfV2(b64({ x402Version: 1, scheme: "exact", network: "base", payload: inner }), "base")).toBeNull();
  });

  it("maps sepolia and falls back to configured network for unknown networks", () => {
    const sep = { ...v2, accepted: { ...v2.accepted, network: "eip155:84532" } };
    expect(decode(bridgePaymentSignatureToV1(b64(sep), "base").xPayment!).network).toBe("base-sepolia");
    const unk = { ...v2, accepted: { ...v2.accepted, network: "eip155:1" } };
    expect(decode(bridgePaymentSignatureToV1(b64(unk), "base").xPayment!).network).toBe("base");
  });

  it("rejects malformed headers without throwing", () => {
    expect(bridgePaymentSignatureToV1("%%%not-base64%%%", "base").outcome).toBe("not_bridged");
    expect(bridgePaymentSignatureToV1(b64({ x402Version: 2 }), "base").reason).toBe("MALFORMED_PAYMENT_SIGNATURE");
  });
});

describe("redacted payment diagnostics", () => {
  it("reports structural facts and never leaks signature or nonce", () => {
    const d = buildPaymentDiagnostics({
      route: "/api/v1/prediction-market-odds",
      method: "POST",
      status: 402,
      paymentSignature: b64(v2),
      bridgeOutcome: "bridged_v2",
      responseError: "invalid_payload",
    });
    expect(d.headerVersion).toBe("v2");
    expect(d.network).toBe("eip155:8453");
    expect(d.asset).toBe(CANONICAL_BASE_USDC);
    expect(d.scheme).toBe("exact");
    expect(d.error).toBe("invalid_payload");
    expect(d.signatureFormat).toBe("ecdsa65");
    const json = JSON.stringify(d);
    expect(json).not.toContain(SIG);
    expect(json).not.toContain(inner.authorization.nonce);
  });
});
