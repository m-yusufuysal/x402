/**
 * Mechanical prospective outcome labeler — the first caller of
 * ScoreLedger.attachOutcome. Implements OUTCOME_LABELING_SPEC (ledger.ts)
 * exactly as written, with no discretionary judgment:
 *
 * - CONFIRMED_RUG_OR_HONEYPOT: current DEX liquidity <= 10% of the baseline
 *   recorded at scoring time (>=90% drain), or the token is currently
 *   reported honeypot / cannot-sell-all / >=100% sell tax by GoPlus.
 * - CONFIRMED_SAFE_30D: full 30-day window elapsed, no qualifying rug
 *   evidence, and liquidity continuity is verifiable (pairs exist and, when
 *   a baseline was recorded, liquidity is above the drain threshold).
 * - INCONCLUSIVE: 30 days elapsed but the subject is untraceable
 *   (no pairs / no vendor data) without malicious evidence meeting the
 *   mechanical criteria — including zero liquidity with no recorded
 *   baseline, where a drain percentage cannot be computed honestly.
 * - Otherwise (window not elapsed, no rug evidence): no label yet.
 *
 * Labels are prospective only; nothing is backdated or fabricated.
 */
import type { OutcomeWatchEntry, ScoreLedger, ScoreOutcomeLabel } from "./ledger.js";
import { EVM_CHAIN_CONFIGS, normalizeEvmChain, type SupportedEvmChain } from "./evm-chains.js";

function resolveLabelableEvmChain(chain?: string): {
  chain: SupportedEvmChain;
  chainId: number;
  dexSlug: string;
} | null {
  const normalized = normalizeEvmChain(chain ?? "base");
  if (!normalized) return null;
  const cfg = EVM_CHAIN_CONFIGS[normalized];
  if (!cfg || cfg.isTestnet) return null;
  return {
    chain: cfg.chain,
    chainId: cfg.chainId,
    dexSlug: cfg.dexScreenerSlug,
  };
}

export interface OutcomeObservation {
  /** Current total DEX liquidity USD, null when unmeasurable. */
  liquidityUsd: number | null;
  pairCount: number | null;
  isHoneypot: boolean | null;
  cannotSellAll: boolean | null;
  sellTaxPercent: number | null;
  sourcesAnswered: string[];
}

export interface OutcomeDecision {
  label: ScoreOutcomeLabel | null;
  reason: string;
  evidenceUrlOrTx: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export function decideOutcome(
  watch: OutcomeWatchEntry,
  observation: OutcomeObservation,
  now: Date
): OutcomeDecision {
  const ageDays = (now.getTime() - Date.parse(watch.recordedAt)) / DAY_MS;
  const baseline = watch.baselineLiquidityUsd;
  const current = observation.liquidityUsd;
  const chainMeta = resolveLabelableEvmChain(watch.chain);
  const dexSlug = chainMeta?.dexSlug ?? "base";
  const evidence =
    `https://dexscreener.com/${dexSlug}/${watch.address}` +
    `#seq=${watch.seq};baselineLiquidityUsd=${baseline ?? "unknown"}` +
    `;currentLiquidityUsd=${current ?? "unknown"}` +
    `;pairCount=${observation.pairCount ?? "unknown"}` +
    `;goplusHoneypot=${observation.isHoneypot ?? "unknown"}` +
    `;sellTaxPercent=${observation.sellTaxPercent ?? "unknown"}` +
    `;sources=${observation.sourcesAnswered.join(",") || "none"}` +
    `;checkedAt=${now.toISOString()}`;

  const drained =
    baseline !== null && baseline > 0 && current !== null && current <= baseline * 0.1;
  const unsellable =
    observation.isHoneypot === true ||
    observation.cannotSellAll === true ||
    (observation.sellTaxPercent !== null && observation.sellTaxPercent >= 100);

  if (drained || unsellable) {
    return {
      label: "CONFIRMED_RUG_OR_HONEYPOT",
      reason: drained
        ? `LP drain >=90%: liquidity $${current} vs baseline $${baseline} at scoring time.`
        : "Token is currently unsellable per GoPlus (honeypot / cannot-sell-all / >=100% sell tax).",
      evidenceUrlOrTx: evidence,
    };
  }

  if (ageDays < 30) {
    return {
      label: null,
      reason: `Outcome window not elapsed (${ageDays.toFixed(1)}/30 days) and no rug evidence; still pending.`,
      evidenceUrlOrTx: evidence,
    };
  }

  const traceable =
    observation.sourcesAnswered.length > 0 &&
    observation.pairCount !== null &&
    observation.pairCount > 0 &&
    current !== null &&
    current > 0;
  if (traceable) {
    return {
      label: "CONFIRMED_SAFE_30D",
      reason:
        "Full 30-day window elapsed with verifiable liquidity continuity and no qualifying rug/honeypot evidence.",
      evidenceUrlOrTx: evidence,
    };
  }

  return {
    label: "INCONCLUSIVE",
    reason:
      baseline === null
        ? "30 days elapsed but no baseline liquidity was recorded and current liquidity is zero/untraceable, so a drain percentage cannot be computed honestly."
        : "30 days elapsed but the subject is untraceable (no pairs/vendor data) without malicious evidence meeting the mechanical criteria.",
    evidenceUrlOrTx: evidence,
  };
}

async function fetchJson<T>(url: string, timeoutMs = 4_000): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "BaseGuard-OutcomeLabeler/1.0" },
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function observeToken(
  address: string,
  chain: string = "base"
): Promise<OutcomeObservation> {
  const lower = address.toLowerCase();
  const chainMeta = resolveLabelableEvmChain(chain) ?? {
    chain: "base" as const,
    chainId: 8453,
    dexSlug: "base",
  };
  const [dex, goplus] = await Promise.all([
    fetchJson<{
      pairs?: Array<{ chainId?: string; liquidity?: { usd?: number } }>;
    }>(`https://api.dexscreener.com/latest/dex/tokens/${address}`),
    fetchJson<{ result?: Record<string, Record<string, unknown>> }>(
      `https://api.gopluslabs.io/api/v1/token_security/${chainMeta.chainId}?contract_addresses=${lower}`
    ),
  ]);
  const sourcesAnswered: string[] = [];
  let liquidityUsd: number | null = null;
  let pairCount: number | null = null;
  if (dex && Array.isArray(dex.pairs)) {
    sourcesAnswered.push("dexscreener");
    const chainPairs = dex.pairs.filter(
      (p) => !p.chainId || p.chainId.toLowerCase() === chainMeta.dexSlug
    );
    pairCount = chainPairs.length;
    liquidityUsd = chainPairs.reduce((sum, p) => sum + (Number(p.liquidity?.usd ?? 0) || 0), 0);
  }
  let isHoneypot: boolean | null = null;
  let cannotSellAll: boolean | null = null;
  let sellTaxPercent: number | null = null;
  const item = goplus?.result?.[lower];
  if (item && typeof item === "object") {
    sourcesAnswered.push("goplus");
    isHoneypot = item.is_honeypot === "1" ? true : item.is_honeypot === "0" ? false : null;
    cannotSellAll =
      item.cannot_sell_all === "1" ? true : item.cannot_sell_all === "0" ? false : null;
    const tax = Number(item.sell_tax);
    sellTaxPercent = Number.isFinite(tax) ? tax * 100 : null;
  }
  return { liquidityUsd, pairCount, isHoneypot, cannotSellAll, sellTaxPercent, sourcesAnswered };
}

export interface LabelingRunReport {
  checkedAt: string;
  unlabeledBefore: number;
  examined: number;
  labeled: Array<{ seq: number; address: string; label: ScoreOutcomeLabel; reason: string }>;
  pending: number;
  errors: Array<{ seq: number; error: string }>;
}

/**
 * One labeling pass over unlabeled EVM mainnet watch entries (7 chains, bounded batch).
 * Safe to run repeatedly: attachOutcome is idempotent for identical labels
 * and refuses silent overwrites.
 */
export async function runOutcomeLabeling(
  ledger: ScoreLedger,
  options?: {
    now?: Date;
    batchLimit?: number;
    observe?: (address: string, chain?: string) => Promise<OutcomeObservation>;
  }
): Promise<LabelingRunReport> {
  const now = options?.now ?? new Date();
  const observe = options?.observe ?? observeToken;
  const unlabeled = ledger.getUnlabeledWatch().filter((w) => resolveLabelableEvmChain(w.chain) !== null);
  const batch = unlabeled.slice(0, options?.batchLimit ?? 50);
  const report: LabelingRunReport = {
    checkedAt: now.toISOString(),
    unlabeledBefore: unlabeled.length,
    examined: 0,
    labeled: [],
    pending: 0,
    errors: [],
  };
  const observationCache = new Map<string, OutcomeObservation>();
  for (const watch of batch) {
    report.examined += 1;
    try {
      const cacheKey = `${watch.chain.toLowerCase()}:${watch.address.toLowerCase()}`;
      let observation = observationCache.get(cacheKey);
      if (!observation) {
        observation = await observe(watch.address, watch.chain);
        observationCache.set(cacheKey, observation);
      }
      const decision = decideOutcome(watch, observation, now);
      if (!decision.label) {
        report.pending += 1;
        continue;
      }
      ledger.attachOutcome({
        seq: watch.seq,
        outcome: decision.label,
        evidenceUrlOrTx: decision.evidenceUrlOrTx,
        observedAt: now.toISOString(),
      });
      report.labeled.push({
        seq: watch.seq,
        address: watch.address,
        label: decision.label,
        reason: decision.reason,
      });
    } catch (err) {
      report.errors.push({
        seq: watch.seq,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  return report;
}

/**
 * In-app outcome-labeling scheduler: runs one labeling pass shortly after
 * boot, then daily. Replaces the never-configured external cron hitting
 * POST /api/v1/ledger/label-outcomes (endpoint kept for manual runs).
 * attachOutcome is idempotent, so overlapping replicas cannot double-label;
 * a failed pass is logged and retried on the next tick, never fatal.
 */
export function startOutcomeLabelerScheduler(
  ledger: ScoreLedger,
  options?: { intervalMs?: number; initialDelayMs?: number }
): { stop: () => void } {
  const intervalMs = options?.intervalMs ?? 24 * 60 * 60 * 1000;
  const initialDelayMs = options?.initialDelayMs ?? 60_000;
  let running = false;
  const runPass = async () => {
    if (running) return;
    running = true;
    try {
      const report = await runOutcomeLabeling(ledger);
      console.log(
        `[outcome-labeler] examined=${report.examined} labeled=${report.labeled.length} pending=${report.pending} errors=${report.errors.length}`
      );
    } catch (err) {
      console.error(
        `[outcome-labeler] pass failed: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      running = false;
    }
  };
  const initial = setTimeout(() => void runPass(), initialDelayMs);
  initial.unref?.();
  const timer = setInterval(() => void runPass(), intervalMs);
  timer.unref?.();
  return {
    stop: () => {
      clearTimeout(initial);
      clearInterval(timer);
    },
  };
}
