import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { PrepaidCreditStore } from "../src/credits.js";
import { buildAgentCard, buildLlmsTxt } from "../src/discovery.js";
import type { ChainInspector } from "../src/oracle.js";
import { reportSignMessage } from "../src/report-page.js";
import { SharedRedeemedTxStore } from "../src/storage.js";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "baseguard-p0-"));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe("P0-2 redeemDeposit cannot double-credit", () => {
  it("second redeem of the same tx throws and balance does not move", () => {
    const dir = makeTempDir();
    const shared = new SharedRedeemedTxStore(join(dir, "ledger.sqlite"));
    const credits = new PrepaidCreditStore(join(dir, "credits.json"), shared);
    const tx = "0x" + "ab".repeat(32);
    const first = credits.redeemDeposit({ txHash: tx, depositedMicroUsd: 10_000_000 });
    expect(first.balanceMicroUsd).toBe(10_500_000);
    expect(() =>
      credits.redeemDeposit({ txHash: tx, depositedMicroUsd: 10_000_000, existingApiKey: first.apiKey })
    ).toThrow("TX_ALREADY_REDEEMED");
    expect(credits.getAccount(first.apiKey)!.balanceMicroUsd).toBe(10_500_000);
    shared.close();
  });

  it("tx already redeemed for a report cannot be redeemed as credits", () => {
    const dir = makeTempDir();
    const shared = new SharedRedeemedTxStore(join(dir, "ledger.sqlite"));
    const credits = new PrepaidCreditStore(join(dir, "credits.json"), shared);
    const tx = "0x" + "cd".repeat(32);
    expect(shared.markRedeemed(tx, "report", "0xpayer", { amountMicroUsd: 29_000_000 })).toBe(true);
    expect(() => credits.redeemDeposit({ txHash: tx, depositedMicroUsd: 29_000_000 })).toThrow(
      "TX_ALREADY_REDEEMED"
    );
    expect(credits.getLiabilityReport().accountCount).toBe(0);
    // Report revenue is revenue, not prepaid-credit liability.
    const recon = shared.getPaymentLedger().getReconciliationReport();
    expect(recon.byAccount["revenue:report"]?.creditsMicroUsd).toBe(29_000_000);
    expect(recon.byAccount["liability:prepaid_credits"]).toBeUndefined();
    shared.close();
  });
});

describe("P0-1 report delivery store", () => {
  it("first write wins and survives reload", () => {
    const dir = makeTempDir();
    const path = join(dir, "ledger.sqlite");
    const tx = "0x" + "ef".repeat(32);
    const shared = new SharedRedeemedTxStore(path);
    const rec = {
      tier: "snapshot", address: "0x1111111111111111111111111111111111111111",
      chain: "base", payer: "0x2222222222222222222222222222222222222222",
      priceUsd: 29, deliveredAt: "2026-12-18T00:00:00.000Z", report: { risk: { score: 10 } },
    };
    expect(shared.storeReport(tx, rec).report).toEqual({ risk: { score: 10 } });
    const again = shared.storeReport(tx, { ...rec, report: { risk: { score: 99 } } });
    expect(again.report).toEqual({ risk: { score: 10 } });
    shared.close();
    const reloaded = new SharedRedeemedTxStore(path);
    expect(reloaded.getStoredReport(tx)?.report).toEqual({ risk: { score: 10 } });
    reloaded.close();
  });
});

describe("S1 manifest + llms honesty", () => {
  it("agent card advertises x402 payment version 2", () => {
    const config = loadConfig({ PUBLIC_BASE_URL: "https://baseguard.xyz" });
    expect(buildAgentCard(config).payment.version).toBe(2);
    const llms = buildLlmsTxt(config);
    expect(llms).toContain("$29");
    expect(llms).toContain("$79");
    expect(llms).toContain("/verify");
    expect(llms).toContain("/spec");
    expect(llms).toContain("NOT_MEASURED");
    expect(llms).toContain("uncalibrated");
  });
});

describe("P0-1 report purchase: generation failure does not burn the tx", () => {
  it("502 on generation failure, retry succeeds, second retry replays same report", async () => {
    const dir = makeTempDir();
    const payer = privateKeyToAccount(generatePrivateKey());
    const payTo = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    const token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const txHash = "0x" + "12".repeat(32);
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: payTo,
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(dir, "metrics.jsonl"),
    });

    let inspectCalls = 0;
    const inspector: ChainInspector = {
      async inspect() {
        inspectCalls += 1;
        if (inspectCalls === 1) throw new Error("simulated generation failure");
        return {
          bytecode: "0x60ff60005260206000f3" as `0x${string}`,
          blockNumber: 123456n,
          implementationSlot: null,
          adminSlot: null,
          name: "Safe Base Token",
          symbol: "SAFE",
          decimals: 18,
          totalSupply: "1000000000000000000000000",
          owner: null,
          rpcReachable: true,
        };
      },
    };

    const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    const pad = (addr: string) => "0x" + addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const outboundFetch = (async (_url: unknown, init?: { body?: string }) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { method?: string; id?: number };
      const result =
        body.method === "eth_getTransactionReceipt"
          ? {
              status: "0x1",
              blockNumber: "0x10",
              logs: [{
                address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                topics: [transferTopic, pad(payer.address), pad(payTo)],
                data: "0x" + (29_000_000).toString(16).padStart(64, "0"),
              }],
            }
          : body.method === "eth_getBlockByNumber"
            ? { timestamp: "0x" + Math.floor(Date.now() / 1000).toString(16) }
            : null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    const { app, sharedRedeemedTxStore } = createApp({
      config, inspector, outboundFetch,
    });
    const server: Server = await new Promise((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    try {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      const signature = await payer.signMessage({
        message: reportSignMessage("snapshot", token, txHash),
      });
      const payload = { tier: "snapshot", address: token, chain: "base", txHash, signature };
      const post = () =>
        fetch(`http://127.0.0.1:${port}/api/v1/report/purchase`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        });

      const failed = await post();
      expect(failed.status).toBe(502);
      expect(sharedRedeemedTxStore.isRedeemed(txHash)).toBe(false);
      expect(sharedRedeemedTxStore.getStoredReport(txHash)).toBeNull();

      const ok = await post();
      expect(ok.status).toBe(201);
      const okJson = (await ok.json()) as { report: unknown; deliveredAt: string };
      expect(sharedRedeemedTxStore.isRedeemed(txHash)).toBe(true);

      const replay = await post();
      expect(replay.status).toBe(200);
      const replayJson = (await replay.json()) as { report: unknown; deliveredAt: string; replayed: boolean };
      expect(replayJson.replayed).toBe(true);
      expect(replayJson.report).toEqual(okJson.report);
      expect(replayJson.deliveredAt).toBe(okJson.deliveredAt);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      sharedRedeemedTxStore.close();
    }
  });
});
