import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { CATALOG_PAID_ENDPOINT_COUNT } from "../src/catalog.js";
import { loadConfig } from "../src/config.js";

type Accept = {
  scheme: string;
  network: string;
  asset: string;
  payTo: string;
  amount: string;
  maxAmountRequired?: string;
};

type ResourceEntry = {
  resource: string;
  url: string;
  method: string;
  description?: string;
  accepts: Accept[];
};


type Schema = {
  type?: string | string[];
  required?: string[];
  properties?: Record<string, Schema>;
  items?: Schema;
  enum?: unknown[];
  const?: unknown;
  pattern?: string;
  additionalProperties?: boolean | Schema;
};

/** Minimal JSON Schema check (type, required, properties, items, enum, const, pattern). */
function schemaErrors(schema: Schema | undefined, value: unknown, path = "$"): string[] {
  if (!schema || typeof schema !== "object") return [];
  const errs: string[] = [];
  const types = schema.type === undefined ? [] : Array.isArray(schema.type) ? schema.type : [schema.type];
  const actual = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
  if (types.length > 0 && !types.some((t) => t === actual || (t === "integer" && actual === "number" && Number.isInteger(value)))) {
    errs.push(`${path}: expected ${types.join("|")}, got ${actual}`);
    return errs;
  }
  if (schema.enum && !schema.enum.some((e) => JSON.stringify(e) === JSON.stringify(value))) errs.push(`${path}: not in enum`);
  if ("const" in schema && JSON.stringify(schema.const) !== JSON.stringify(value)) errs.push(`${path}: const mismatch`);
  if (schema.pattern && typeof value === "string" && !new RegExp(schema.pattern).test(value)) errs.push(`${path}: pattern`);
  if (actual === "object" && value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    for (const req of schema.required ?? []) if (!(req in obj)) errs.push(`${path}: missing required ${req}`);
    for (const [k, v] of Object.entries(obj)) {
      if (schema.properties && k in schema.properties) errs.push(...schemaErrors(schema.properties[k], v, `${path}.${k}`));
      else if (schema.additionalProperties === false) errs.push(`${path}: unexpected ${k}`);
    }
  }
  if (actual === "array" && schema.items) {
    (value as unknown[]).forEach((v, i) => errs.push(...schemaErrors(schema.items, v, `${path}[${i}]`)));
  }
  return errs;
}

describe("Nevermined catalog listing fixes", () => {
  let server: Server;
  let baseUrl: string;
  let tempDir: string;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "baseguard-nevermined-"));
    const config = loadConfig({
      PORT: "0",
      PUBLIC_BASE_URL: "https://baseguard.xyz",
      X402_PAY_TO: "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5",
      X402_NETWORK: "base",
      METRICS_LOG_PATH: join(tempDir, "metrics.jsonl"),
    });
    const { app } = createApp({ config, dataDir: tempDir });
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    baseUrl = "http://127.0.0.1:" + port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("serves /.well-known/x402 resources as objects with accepts (scheme, network, asset, payTo, amount)", async () => {
    for (const path of ["/.well-known/x402", "/.well-known/x402.json"]) {
      const res = await fetch(baseUrl + path);
      expect(res.status).toBe(200);
      const doc = (await res.json()) as { resources: ResourceEntry[]; resourceUrls: string[] };
      expect(doc.resources.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);
      expect(doc.resourceUrls.length).toBe(CATALOG_PAID_ENDPOINT_COUNT);
      for (const entry of doc.resources) {
        expect(typeof entry).toBe("object");
        expect(entry.resource).toMatch(/^https:\/\/baseguard\.xyz\/api\/v1\//);
        expect(entry.url).toBe(entry.resource);
        expect(["GET", "POST"]).toContain(entry.method);
        expect(Array.isArray(entry.accepts)).toBe(true);
        expect(entry.accepts.length).toBeGreaterThan(0);
        for (const a of entry.accepts) {
          expect(a.scheme).toBe("exact");
          expect(typeof a.network).toBe("string");
          expect(typeof a.asset).toBe("string");
          expect(typeof a.payTo).toBe("string");
          expect(a.amount).toMatch(/^\d+$/);
        }
        const base = entry.accepts[0];
        expect(base.network).toBe("base");
        expect(base.asset).toBe("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        expect(base.payTo.toLowerCase()).toBe("0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5".toLowerCase());
      }
      expect(doc.resources.map((r) => r.resource)).toEqual(doc.resourceUrls);
    }
  });

  it("matches the accepts advertised by the endpoint HTTP 402 response", async () => {
    const doc = (await (await fetch(baseUrl + "/.well-known/x402")).json()) as { resources: ResourceEntry[] };
    const entry = doc.resources.find((r) => r.resource.endsWith("/api/v1/token-risk-audit"));
    expect(entry).toBeDefined();
    const probe = await fetch(baseUrl + "/api/v1/token-risk-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(probe.status).toBe(402);
    const body = (await probe.json()) as { accepts: Array<{ network: string; asset: string; payTo: string; maxAmountRequired: string }> };
    const live = new Map(body.accepts.map((a) => [a.network, a]));
    expect(entry!.accepts.length).toBe(body.accepts.length);
    for (const a of entry!.accepts) {
      const l = live.get(a.network);
      expect(l, "network " + a.network).toBeDefined();
      expect(a.asset.toLowerCase()).toBe(l!.asset.toLowerCase());
      expect(a.payTo.toLowerCase()).toBe(l!.payTo.toLowerCase());
      expect(a.amount).toBe(l!.maxAmountRequired);
    }
  });

  it("gives every /api/v1 OpenAPI operation a request example that matches its schema", async () => {
    const spec = (await (await fetch(baseUrl + "/openapi.json")).json()) as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const methods = new Set(["get", "post", "put", "patch", "delete"]);
    let ops = 0;
    const missing: string[] = [];
    const invalid: string[] = [];
    for (const [path, item] of Object.entries(spec.paths)) {
      if (!path.startsWith("/api/v1")) continue;
      for (const [method, op] of Object.entries(item)) {
        if (!methods.has(method)) continue;
        ops++;
        if (method === "get" || method === "delete") {
          const params = (op.parameters as Array<{ name: string; example?: unknown; schema?: object }> | undefined) ?? [];
          if (!("x-example-request" in op) || params.some((p) => !("example" in p))) missing.push(method + " " + path);
          for (const p of params) {
            if (p.schema && "example" in p) {
              const e = schemaErrors(p.schema as Schema, p.example);
              if (e.length) invalid.push(method + " " + path + " ?" + p.name + ": " + e.join("; "));
            }
          }
        } else {
          const content = (op.requestBody as { content?: Record<string, { example?: unknown; schema?: object }> } | undefined)?.content ?? {};
          const media = Object.values(content)[0];
          if (!media || !("example" in media)) {
            missing.push(method + " " + path);
            continue;
          }
          if (media.schema) {
            const e = schemaErrors(media.schema as Schema, media.example);
            if (e.length) invalid.push(method + " " + path + ": " + e.join("; "));
          }
        }
      }
    }
    expect(ops).toBeGreaterThanOrEqual(74);
    expect(missing).toEqual([]);
    expect(invalid).toEqual([]);
  });

  it("allows ~120 consecutive anonymous paid-route probes without 429 (X-RateLimit-Limit 300)", async () => {
    let limited = 0;
    let headerLimit = "";
    for (let i = 0; i < 125; i++) {
      const res = await fetch(baseUrl + "/api/v1/echo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "probe" }),
      });
      headerLimit = res.headers.get("x-ratelimit-limit") ?? headerLimit;
      if (res.status === 429) limited++;
    }
    expect(headerLimit).toBe("300");
    expect(limited).toBe(0);
  });
});
