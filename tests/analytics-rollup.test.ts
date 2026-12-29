import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AnalyticsStore, type AnalyticsEvent } from "../src/analytics.js";
import { SYNCED_STATE_FILES } from "../src/state-sync.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function ev(store: AnalyticsStore, patch: Partial<AnalyticsEvent>): AnalyticsEvent {
  return {
    ts: new Date().toISOString(),
    path: "/wall",
    method: "GET",
    status: 200,
    durationMs: 5,
    eventType: "page_view",
    visitorClass: "human_candidate",
    uaFamily: "chrome",
    device: "desktop",
    referrerDomain: null,
    referrerPath: null,
    utmSource: null,
    utmMedium: null,
    utmCampaign: null,
    country: null,
    city: null,
    ipHash: store.hashIp("198.51.100.1"),
    sessionHash: store.hashSession("s1"),
    selfTest: false,
    ...patch,
  };
}

describe("analytics rollup persistence", () => {
  it("rollup file is in the KV state-sync list", () => {
    expect(SYNCED_STATE_FILES).toContain("visitor-analytics-rollup.json");
  });

  it("traffic counts survive a restart with only the rollup file restored", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bg-rollup-"));
    dirs.push(dir);
    const jsonl = join(dir, "visitor-analytics.jsonl");
    const store = new AnalyticsStore(jsonl, "salt");
    store.record(ev(store, { utmSource: "mail" }));
    store.record(ev(store, { utmSource: "mail" }));
    store.record(
      ev(store, { path: "/mcp", eventType: "mcp_call", visitorClass: "agent_api" })
    );
    store.record(
      ev(store, { path: "/api/v1/wall.json", eventType: "api_call", visitorClass: "sampler_monitor" })
    );
    store.record(ev(store, { selfTest: true }));
    await store.persistRollup();
    expect(existsSync(join(dir, "visitor-analytics-rollup.json"))).toBe(true);

    // Simulate ephemeral-host restart: raw JSONL wiped, rollup restored from KV.
    rmSync(jsonl, { force: true });
    const restarted = new AnalyticsStore(jsonl, "salt");
    const reach = restarted.publicWallReach(7);
    expect(reach.humanVisits).toBe(2);
    expect(reach.agentAndMcpRequests).toBe(1);
    expect(reach.samplersExcluded).toBe(1);
    expect(reach.sources.mail).toBe(2);
    expect(reach.sources.agent_mcp).toBe(1);
    expect(reach.discoveryReads).toBe(2); // two human /wall views
  });

  it("historical baseline is labeled, decaying, and sources stay separate", () => {
    const dir = mkdtempSync(join(tmpdir(), "bg-hist-"));
    dirs.push(dir);
    const store = new AnalyticsStore(join(dir, "visitor-analytics.jsonl"), "salt");
    store.setMigrationBaseline({
      capturedAtIso: new Date().toISOString(),
      label: "Recorded before counter reset on Dec 29, 2026",
      agentAndMcpRequests: 27384,
      humanVisits: 8192,
      discoveryReads: 668,
      samplersExcluded: 61946,
      sources: { mail: 38, direct: 4414, agent_mcp: 14581 },
    });
    store.record(ev(store, { utmSource: "mail" }));
    const reach = store.publicWallReach(7);
    expect(reach.historicalBaseline?.agentAndMcpRequests).toBe(27384);
    expect(reach.historicalBaseline?.sources.mail).toBe(38);
    expect(reach.historicalBaseline?.includedInTotalsAsDecayingBaseline).toBe(true);
    // Post-reset sources are separate: only the one new mail visit.
    expect(reach.sourcesSinceReset.mail).toBe(1);
    expect(reach.sources.mail).toBe(1);
    // Totals include the (barely decayed) baseline plus the new visit.
    expect(reach.humanVisits).toBeGreaterThan(8192);
    expect(reach.note).toContain("not live-measured");
  });
});
