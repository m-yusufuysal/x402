import { describe, expect, it } from "vitest";
import { baseRpcUrls, verifyBaseUsdcDepositTx } from "../src/credits.js";

const TX = "0x" + "ab".repeat(32);
const PAY_TO = "0x0000000000000000000000000000000000000001";
const json = (result: unknown) =>
  new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
    status: 200, headers: { "Content-Type": "application/json" },
  });

describe("Base RPC fallback", () => {
  it("primary first, then at least two public fallbacks, deduped", () => {
    const urls = baseRpcUrls("https://primary.example");
    expect(urls[0]).toBe("https://primary.example");
    expect(urls).toContain("https://mainnet.base.org");
    expect(urls).toContain("https://base.drpc.org");
    expect(urls.length).toBeGreaterThanOrEqual(5);
    expect(new Set(urls).size).toBe(urls.length);
  });

  it("falls through failing/null RPCs to a working one (no RPC_UNAVAILABLE)", async () => {
    const seen: string[] = [];
    const fetchImpl = (async (u: string | URL | Request, init?: RequestInit) => {
      const url = String(u); seen.push(url);
      const body = typeof init?.body === "string" ? init.body : "";
      if (url.includes("primary.example")) return new Response("down", { status: 502 });
      if (url.includes("mainnet.base.org")) return json(null);
      if (body.includes("eth_getBlockByNumber"))
        return json({ timestamp: "0x" + Math.floor(Date.now() / 1000).toString(16) });
      return json({ status: "0x1", blockNumber: "0x501", logs: [] });
    }) as typeof fetch;
    const r = await verifyBaseUsdcDepositTx({ txHash: TX, payTo: PAY_TO, rpcUrl: "https://primary.example", fetchImpl });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("INSUFFICIENT_DEPOSIT"); // reached a working RPC
    expect(seen.some((u) => u.includes("publicnode"))).toBe(true);
  });

  it("fail-closed RPC_UNAVAILABLE only after every RPC fails", async () => {
    const fetchImpl = (async () => { throw new Error("network"); }) as typeof fetch;
    const r = await verifyBaseUsdcDepositTx({ txHash: TX, payTo: PAY_TO, fetchImpl });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("RPC_UNAVAILABLE");
  });

  it("all-null receipts yield TX_NOT_FOUND, not RPC_UNAVAILABLE", async () => {
    const fetchImpl = (async () => json(null)) as typeof fetch;
    const r = await verifyBaseUsdcDepositTx({ txHash: TX, payTo: PAY_TO, fetchImpl });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("TX_NOT_FOUND");
  });
});
