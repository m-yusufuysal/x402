import { describe, expect, it, vi } from "vitest";
import {
  buildEvidenceIndex,
  interpretEvidenceWithAi,
  validateClaims,
  type AiInterpretationInput,
} from "../src/ai-interpretation.js";
import { computeDataCompleteness, buildOwnershipGraph } from "../src/detective.js";

const input: AiInterpretationInput = {
  symbol: "XYZ",
  address: "0x1111111111111111111111111111111111111111",
  score: 65,
  verdict: "HIGH_RISK",
  recommendedAction: "BLOCK",
  findings: [
    {
      id: "AUTHORITY_HIDDEN_OWNER",
      severity: "HIGH",
      title: "Hidden owner reported",
      scoreImpact: 25,
      evidence: [
        {
          type: "goplus.hiddenOwner",
          value: true,
          source: "GoPlus Token Security API",
          checkedAt: "2026-12-16T00:00:00.000Z",
        },
      ],
    },
    {
      id: "TOP10_HOLDER_CONCENTRATION",
      severity: "HIGH",
      title: "Top 10 wallets hold 72% of supply",
      scoreImpact: 16,
      evidence: [
        {
          type: "goplus.top10_holders_percent",
          value: 72,
          source: "GoPlus Token Security API (holders)",
          checkedAt: "2026-12-16T00:00:00.000Z",
        },
      ],
    },
  ],
  dataCompleteness: computeDataCompleteness(
    [{ id: "a", label: "Bytecode", status: "MEASURED", source: "s", detail: "d" }],
    true
  ),
  ownershipGraph: buildOwnershipGraph({
    tokenAddress: "0x1111111111111111111111111111111111111111",
    holders: [],
    deployerAddress: null,
    ownerAddress: null,
    top10HoldersPercent: 72,
    recentFundersByAddress: null,
    checkedAt: "2026-12-16T00:00:00.000Z",
  }),
};

function mockFetch(content: string, ok = true, status = 200) {
  return vi.fn(async () => ({
    ok,
    status,
    json: async () => ({ choices: [{ message: { content } }] }),
  })) as unknown as typeof fetch;
}

describe("AI interpretation layer", () => {
  it("is DISABLED without an API key and never calls the network", async () => {
    const fetchImpl = mockFetch("{}");
    const r = await interpretEvidenceWithAi(input, { apiKey: "", fetchImpl });
    expect(r.status).toBe("DISABLED");
    expect(r.narrative).toBeNull();
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(r.evidenceIndex.length).toBeGreaterThan(2);
  });

  it("keeps cited claims and drops uncited / invented-number claims", async () => {
    const index = buildEvidenceIndex(input);
    const hiddenOwnerId = index.find((i) => i.type === "goplus.hiddenOwner")!.id;
    const top10Id = index.find((i) => i.type === "goplus.top10_holders_percent")!.id;
    const content = JSON.stringify({
      claims: [
        { text: "A hidden owner is reported for this token.", evidenceIds: [hiddenOwnerId] },
        { text: "Top holders control 72% of supply.", evidenceIds: [top10Id] },
        { text: "The deployer drained 900000 dollars yesterday.", evidenceIds: [top10Id] },
        { text: "This token is a guaranteed scam.", evidenceIds: [] },
        { text: "Cited evidence does not exist.", evidenceIds: ["e999"] },
      ],
    });
    const r = await interpretEvidenceWithAi(input, {
      apiKey: "test-key-not-real",
      fetchImpl: mockFetch(content),
    });
    expect(r.status).toBe("OK");
    expect(r.claims).toHaveLength(2);
    expect(r.droppedClaimCount).toBe(3);
    expect(r.narrative).toContain(`[${hiddenOwnerId}]`);
    expect(r.narrative).not.toContain("900000");
  });

  it("validateClaims rejects numbers absent from cited evidence", () => {
    const index = buildEvidenceIndex(input);
    const { claims, dropped } = validateClaims(
      [{ text: "Score is 65.", evidenceIds: [index[1].id] }],
      index
    );
    // e2 is hiddenOwner evidence; 65 only appears in the score evidence (e1).
    expect(claims).toHaveLength(0);
    expect(dropped).toBe(1);
    const ok = validateClaims([{ text: "Score is 65.", evidenceIds: ["e1"] }], index);
    expect(ok.claims).toHaveLength(1);
  });

  it("fails safe on HTTP error, invalid JSON, and timeout", async () => {
    const http = await interpretEvidenceWithAi({ ...input, symbol: "HTTP429" }, {
      apiKey: "k",
      fetchImpl: mockFetch("", false, 429),
    });
    expect(http.status).toBe("UNAVAILABLE");
    expect(http.reason).toContain("429");

    const badJson = await interpretEvidenceWithAi({ ...input, symbol: "BADJSON" }, {
      apiKey: "k",
      fetchImpl: mockFetch("not json at all"),
    });
    expect(badJson.status).toBe("UNAVAILABLE");

    const hanging = vi.fn(
      (_url: string, init: { signal: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => {
            const err = new Error("aborted");
            err.name = "AbortError";
            reject(err);
          });
        })
    ) as unknown as typeof fetch;
    const timedOut = await interpretEvidenceWithAi({ ...input, symbol: "TIMEOUT" }, {
      apiKey: "k",
      fetchImpl: hanging,
      timeoutMs: 20,
    });
    expect(timedOut.status).toBe("UNAVAILABLE");
    expect(timedOut.reason).toContain("timeout");
  });

  it("sends bounded request: temperature 0, max_tokens cap, JSON mode", async () => {
    const fetchImpl = mockFetch(
      JSON.stringify({ claims: [{ text: "Score is 65.", evidenceIds: ["e1"] }] })
    );
    await interpretEvidenceWithAi(
      { ...input, symbol: "UNIQUE1" },
      { apiKey: "k", fetchImpl, maxTokens: 321 }
    );
    const [, init] = (fetchImpl as unknown as ReturnType<typeof vi.fn>).mock.calls[0];
    const body = JSON.parse(init.body);
    expect(body.temperature).toBe(0);
    expect(body.max_tokens).toBe(321);
    expect(body.response_format).toEqual({ type: "json_object" });
    expect(body.messages[0].content).toContain("evidenceIds");
  });
});
