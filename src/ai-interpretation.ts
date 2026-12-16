/**
 * Optional AI interpretation layer (DeepSeek) over the deterministic
 * evidence graph. Deep tier only.
 *
 * Hard rules:
 * - The score/verdict come from the rule/graph engine, never from the LLM.
 *   The model only narrates evidence that already exists.
 * - Every claim must cite evidence ids from the index we send. Claims with
 *   missing/unknown citations, or containing numbers that do not appear in
 *   the cited evidence, are dropped mechanically (hallucination guard).
 * - Fail-safe: no DEEPSEEK_API_KEY, timeout, HTTP error, or invalid JSON
 *   all return status DISABLED/UNAVAILABLE and the caller keeps the
 *   deterministic detectiveNarrative. The audit never fails because of AI.
 * - Cost/latency bounds: one call, temperature 0, max_tokens cap, hard
 *   timeout, in-memory cache keyed by evidence hash.
 */
import { createHash } from "node:crypto";
import type { DataCompleteness, FindingEvidence, OwnershipGraph } from "./detective.js";

export interface EvidenceIndexItem {
  id: string;
  type: string;
  value: string | number | boolean | null;
  source: string;
  context: string;
}

export interface AiClaim {
  text: string;
  evidenceIds: string[];
}

export interface AiInterpretation {
  status: "OK" | "DISABLED" | "UNAVAILABLE";
  /** Why the layer is off/unavailable; null when OK. Never contains secrets. */
  reason: string | null;
  model: string | null;
  /** Narrative assembled only from validated claims; null unless OK. */
  narrative: string | null;
  claims: AiClaim[];
  droppedClaimCount: number;
  evidenceIndex: EvidenceIndexItem[];
  generatedAt: string | null;
  cacheHit: boolean;
  disclaimer: string;
}

export const AI_INTERPRETATION_DISCLAIMER =
  "AI interpretation narrates the deterministic evidence chain only; it does not set the score or verdict. Every retained claim cites evidence ids from evidenceIndex; uncited or unverifiable claims are dropped mechanically.";

export const DEEPSEEK_PROMPT_TEMPLATE = `You are a forensic token-risk analyst writing a short detective narrative for an API response.

STRICT RULES:
- Use ONLY the evidence items provided. Never invent facts, numbers, addresses, percentages, or events.
- The risk score and verdict were computed by a deterministic rule engine. Do not recompute, question, or restate them as your own judgment; you may reference them only via their evidence ids.
- Every claim MUST cite at least one evidence id from the provided index, in "evidenceIds".
- Any number in a claim must appear verbatim in the cited evidence values.
- If evidence is missing or a layer was not measured, say so plainly instead of speculating.
- No probability language ("likely", "probably", "chance of rug"). Describe what the evidence shows and what remains unknown.
- Plain English, maximum 6 claims, each 1-2 sentences.

Respond with JSON only, exactly this shape:
{"claims":[{"text":"...","evidenceIds":["e1","e3"]}]}`;

export interface AiInterpretationInput {
  symbol: string | null;
  address: string;
  score: number;
  verdict: string;
  recommendedAction: string;
  findings: Array<{
    id: string;
    severity: string;
    title: string;
    scoreImpact: number;
    evidence?: FindingEvidence[];
  }>;
  dataCompleteness: DataCompleteness;
  ownershipGraph: OwnershipGraph;
}

/** Builds the citable evidence index: findings, score, completeness, graph. */
export function buildEvidenceIndex(input: AiInterpretationInput): EvidenceIndexItem[] {
  const items: EvidenceIndexItem[] = [];
  let n = 0;
  const push = (
    type: string,
    value: EvidenceIndexItem["value"],
    source: string,
    context: string
  ) => {
    n += 1;
    items.push({ id: `e${n}`, type, value, source, context });
  };
  push(
    "rule_engine.score",
    input.score,
    "BaseGuard deterministic rule rubric (uncalibrated)",
    `verdict=${input.verdict}; recommendedAction=${input.recommendedAction}; token=${input.symbol ?? "unknown"} ${input.address}`
  );
  for (const finding of input.findings) {
    for (const e of finding.evidence ?? []) {
      push(e.type, e.value, e.source, `${finding.id}: ${finding.title} (${finding.scoreImpact} pts, ${finding.severity})`);
    }
  }
  push(
    "data_completeness.measured_layers",
    `${input.dataCompleteness.measuredCount}/${input.dataCompleteness.totalCount}`,
    "BaseGuard evidence-layer accounting",
    input.dataCompleteness.layers
      .map((l) => `${l.label}=${l.status}`)
      .join("; ")
  );
  const g = input.ownershipGraph;
  push(
    "graph.top10_holders_percent",
    g.top10HoldersPercent,
    "GoPlus Token Security API (holders)",
    `graph status=${g.status}; funding linkage=${g.fundingCheck.status}`
  );
  push(
    "graph.largest_linked_cluster_percent",
    g.largestLinkedClusterPercent,
    "BaseGuard ownership graph (bounded funder sample)",
    g.linkedClusters[0]?.linkBasis ?? "no linked cluster measured"
  );
  // Cost bound: cap the citable index so input tokens stay predictable.
  return items.slice(0, 28);
}

function numbersIn(text: string): string[] {
  return (text.match(/\d+(?:\.\d+)?/g) ?? []).map((x) =>
    String(Number(x))
  );
}

/**
 * Mechanical claim validation. A claim survives only if:
 * - it cites >=1 evidence id and every cited id exists, and
 * - every number in the claim text appears in the cited evidence
 *   (value or context), so invented figures cannot pass.
 */
export function validateClaims(
  rawClaims: unknown,
  index: EvidenceIndexItem[]
): { claims: AiClaim[]; dropped: number } {
  if (!Array.isArray(rawClaims)) return { claims: [], dropped: 0 };
  const byId = new Map(index.map((i) => [i.id, i]));
  const claims: AiClaim[] = [];
  let dropped = 0;
  for (const raw of rawClaims.slice(0, 8)) {
    const text =
      raw && typeof raw === "object" && typeof (raw as { text?: unknown }).text === "string"
        ? ((raw as { text: string }).text.trim())
        : "";
    const ids =
      raw && typeof raw === "object" && Array.isArray((raw as { evidenceIds?: unknown }).evidenceIds)
        ? ((raw as { evidenceIds: unknown[] }).evidenceIds.filter(
            (x): x is string => typeof x === "string"
          ))
        : [];
    if (!text || text.length > 600 || ids.length === 0 || ids.some((id) => !byId.has(id))) {
      dropped += 1;
      continue;
    }
    const citedText = ids
      .map((id) => {
        const item = byId.get(id)!;
        return `${String(item.value)} ${item.context} ${item.type}`;
      })
      .join(" ");
    const citedNumbers = new Set(numbersIn(citedText));
    const claimNumbers = numbersIn(text);
    if (claimNumbers.some((num) => !citedNumbers.has(num))) {
      dropped += 1;
      continue;
    }
    claims.push({ text, evidenceIds: ids });
  }
  return { claims, dropped };
}

interface CacheEntry {
  at: number;
  result: AiInterpretation;
}
const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX = 200;

export interface AiInterpretationDeps {
  apiKey?: string;
  model?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxTokens?: number;
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

export async function interpretEvidenceWithAi(
  input: AiInterpretationInput,
  deps: AiInterpretationDeps = {}
): Promise<AiInterpretation> {
  const index = buildEvidenceIndex(input);
  const base: Omit<AiInterpretation, "status" | "reason"> = {
    model: null,
    narrative: null,
    claims: [],
    droppedClaimCount: 0,
    evidenceIndex: index,
    generatedAt: null,
    cacheHit: false,
    disclaimer: AI_INTERPRETATION_DISCLAIMER,
  };
  const apiKey = (deps.apiKey ?? process.env.DEEPSEEK_API_KEY ?? "").trim();
  if (!apiKey) {
    return {
      ...base,
      status: "DISABLED",
      reason: "DEEPSEEK_API_KEY is not configured; deterministic narrative only.",
    };
  }
  const model = deps.model ?? process.env.DEEPSEEK_MODEL ?? "deepseek-flash";
  const baseUrl = (deps.baseUrl ?? process.env.DEEPSEEK_BASE_URL ?? "https://api.deepseek.com")
    .replace(/\/$/, "");
  const timeoutMs = deps.timeoutMs ?? 6_000;
  const maxTokens = deps.maxTokens ?? 500;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const now = deps.now ?? (() => new Date());

  const cacheKey = createHash("sha256")
    .update(JSON.stringify({ model, index }))
    .digest("hex");
  const cached = cache.get(cacheKey);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) {
    return { ...cached.result, cacheHit: true };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${baseUrl}/chat/completions`, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0,
        max_tokens: maxTokens,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: DEEPSEEK_PROMPT_TEMPLATE },
          {
            role: "user",
            content: JSON.stringify({
              token: { symbol: input.symbol, address: input.address },
              evidence: index,
            }),
          },
        ],
      }),
    });
    if (!res.ok) {
      return {
        ...base,
        status: "UNAVAILABLE",
        reason: `DeepSeek API returned HTTP ${res.status}; deterministic narrative only.`,
        model,
      };
    }
    const payload = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const content = payload.choices?.[0]?.message?.content;
    if (!content) {
      return { ...base, status: "UNAVAILABLE", reason: "DeepSeek returned no content.", model };
    }
    let parsed: { claims?: unknown };
    try {
      parsed = JSON.parse(content) as { claims?: unknown };
    } catch {
      return {
        ...base,
        status: "UNAVAILABLE",
        reason: "DeepSeek output was not valid JSON; dropped entirely.",
        model,
      };
    }
    const { claims, dropped } = validateClaims(parsed.claims, index);
    if (claims.length === 0) {
      return {
        ...base,
        status: "UNAVAILABLE",
        reason: "No AI claim survived evidence validation; deterministic narrative only.",
        model,
        droppedClaimCount: dropped,
      };
    }
    const result: AiInterpretation = {
      ...base,
      status: "OK",
      reason: null,
      model,
      claims,
      droppedClaimCount: dropped,
      narrative: claims
        .map((c) => `${c.text} [${c.evidenceIds.join(", ")}]`)
        .join(" "),
      generatedAt: now().toISOString(),
    };
    if (cache.size >= CACHE_MAX) {
      const oldest = cache.keys().next().value;
      if (oldest) cache.delete(oldest);
    }
    cache.set(cacheKey, { at: Date.now(), result });
    return result;
  } catch (err) {
    const timedOut = err instanceof Error && err.name === "AbortError";
    return {
      ...base,
      status: "UNAVAILABLE",
      reason: timedOut
        ? `DeepSeek call exceeded ${timeoutMs}ms timeout; deterministic narrative only.`
        : "DeepSeek call failed; deterministic narrative only.",
      model,
    };
  } finally {
    clearTimeout(timer);
  }
}
