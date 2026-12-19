import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";

describe("agent discovery funnel: lite + facade", () => {
  let server: Server; let baseUrl: string; let tempDir: string;
  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-funnel-"));
    const config = loadConfig({ PORT: "0", PUBLIC_BASE_URL: "https://baseguard.xyz", X402_PAY_TO: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", X402_NETWORK: "base", METRICS_LOG_PATH: join(tempDir, "metrics.jsonl") });
    server = createApp({ config, dataDir: tempDir }).app.listen(0);
    await new Promise<void>((r) => server.once("listening", r));
    const addr = server.address(); if (!addr || typeof addr === "string") throw new Error("no addr");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });
  afterAll(async () => { await new Promise<void>((r) => server.close(() => r())); rmSync(tempDir, { recursive: true, force: true }); });

  it("facade lists 6 task-shaped intents", async () => {
    const res = await fetch(`${baseUrl}/api/v1/facade`); expect(res.status).toBe(200);
    const body = await res.json() as { tools: Array<{ intent: string; useWhen: string }> };
    expect(body.tools).toHaveLength(6);
    expect(body.tools[0].intent).toBe("before_buying_a_token");
    expect(body.tools.every((t) => t.useWhen.startsWith("Use "))).toBe(true);
  });
  it("lite rejects invalid address and unknown chain fail-closed", async () => {
    expect((await fetch(`${baseUrl}/api/v1/lite?address=nope`)).status).toBe(400);
    const res = await fetch(`${baseUrl}/api/v1/lite?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&chain=nosuch`);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("UNSUPPORTED_CHAIN");
  });
});
