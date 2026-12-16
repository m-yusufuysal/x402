/**
 * Deployer history archive: BaseGuard's own prospective record of which
 * tokens each deployer address has been seen deploying in deep audits,
 * with the verdict at the time. This is an archive that starts when the
 * feature ships (2026-12-16) — it is NOT a full on-chain deployment
 * history (that needs an indexer/explorer API; keyless explorer access
 * from datacenter IPs is blocked, see threat-intel.ts). Vendor creator
 * flags (GoPlus malicious-contract count) remain the historical signal;
 * this archive adds the longitudinal, first-party one that cannot be
 * recreated later.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { resolvePersistentFilePath } from "./storage.js";

export interface DeployerArchiveEntry {
  tokenAddress: string;
  symbol: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  lastScore: number;
  lastVerdict: string;
  auditCount: number;
}

export interface DeployerHistory {
  status: "MEASURED" | "NOT_MEASURED";
  deployerAddress: string | null;
  /** Distinct tokens by this deployer in BaseGuard's archive (incl. current). */
  tokensSeenInArchive: number;
  /** Prior distinct tokens (excluding the token being audited now). */
  priorTokensSeen: number;
  priorHighRiskOrCritical: number;
  archiveStartedAt: string;
  note: string;
  entries: DeployerArchiveEntry[];
}

interface ArchiveState {
  version: 1;
  startedAt: string;
  deployers: Record<string, Record<string, DeployerArchiveEntry>>;
}

const ARCHIVE_STARTED_AT = "2026-12-16T00:00:00.000Z";
const MAX_DEPLOYERS = 5_000;
const MAX_TOKENS_PER_DEPLOYER = 100;

export class DeployerArchive {
  private state: ArchiveState;
  private readonly path: string | null;

  constructor(path?: string | null) {
    this.path = path === undefined ? defaultArchivePath() : path;
    this.state = this.load();
  }

  private load(): ArchiveState {
    if (this.path && existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf8")) as ArchiveState;
        if (parsed && parsed.version === 1 && parsed.deployers) return parsed;
      } catch {
        // Corrupt archive must not crash audits; start fresh but keep the
        // original start date so the record never claims more than it has.
      }
    }
    return { version: 1, startedAt: ARCHIVE_STARTED_AT, deployers: {} };
  }

  private persist(): void {
    if (!this.path) return;
    try {
      mkdirSync(dirname(this.path), { recursive: true });
      const tmp = `${this.path}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.state));
      renameSync(tmp, this.path);
    } catch {
      // Archive persistence is best-effort; audit must not fail on it.
    }
  }

  /**
   * Records this audit against the deployer and returns the history
   * snapshot (prior tokens counted before recording the current one).
   */
  recordAndGetHistory(params: {
    deployerAddress: string | null;
    tokenAddress: string;
    symbol: string | null;
    score: number;
    verdict: string;
    now?: Date;
  }): DeployerHistory {
    const now = (params.now ?? new Date()).toISOString();
    if (!params.deployerAddress) {
      return {
        status: "NOT_MEASURED",
        deployerAddress: null,
        tokensSeenInArchive: 0,
        priorTokensSeen: 0,
        priorHighRiskOrCritical: 0,
        archiveStartedAt: this.state.startedAt,
        note: "Deployer address unknown for this token; archive lookup not measured.",
        entries: [],
      };
    }
    const deployer = params.deployerAddress.toLowerCase();
    const token = params.tokenAddress.toLowerCase();
    const existing = this.state.deployers[deployer] ?? {};
    const priorEntries = Object.values(existing).filter(
      (e) => e.tokenAddress.toLowerCase() !== token
    );
    const priorHighRiskOrCritical = priorEntries.filter(
      (e) => e.lastVerdict === "HIGH_RISK" || e.lastVerdict === "CRITICAL"
    ).length;

    const prev = existing[token];
    existing[token] = {
      tokenAddress: params.tokenAddress,
      symbol: params.symbol,
      firstSeenAt: prev?.firstSeenAt ?? now,
      lastSeenAt: now,
      lastScore: params.score,
      lastVerdict: params.verdict,
      auditCount: (prev?.auditCount ?? 0) + 1,
    };
    // Bounded growth: keep most recent tokens per deployer.
    const entries = Object.values(existing)
      .sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt))
      .slice(0, MAX_TOKENS_PER_DEPLOYER);
    this.state.deployers[deployer] = Object.fromEntries(
      entries.map((e) => [e.tokenAddress.toLowerCase(), e])
    );
    const deployerKeys = Object.keys(this.state.deployers);
    if (deployerKeys.length > MAX_DEPLOYERS) {
      // Drop deployers with the oldest last activity.
      const sorted = deployerKeys.sort((a, b) => {
        const lastA = Math.max(
          ...Object.values(this.state.deployers[a]).map((e) => Date.parse(e.lastSeenAt))
        );
        const lastB = Math.max(
          ...Object.values(this.state.deployers[b]).map((e) => Date.parse(e.lastSeenAt))
        );
        return lastA - lastB;
      });
      for (const key of sorted.slice(0, deployerKeys.length - MAX_DEPLOYERS)) {
        delete this.state.deployers[key];
      }
    }
    this.persist();

    return {
      status: "MEASURED",
      deployerAddress: params.deployerAddress,
      tokensSeenInArchive: entries.length,
      priorTokensSeen: priorEntries.length,
      priorHighRiskOrCritical,
      archiveStartedAt: this.state.startedAt,
      note: `BaseGuard prospective deployer archive since ${this.state.startedAt.slice(0, 10)}; not a full on-chain deployment history. Absence of prior tokens means not seen by BaseGuard, not first deployment.`,
      entries: entries.slice(0, 10),
    };
  }
}

function defaultArchivePath(): string | null {
  const override = process.env.BASEGUARD_DEPLOYER_ARCHIVE_PATH?.trim();
  if (override === ":memory:") return null;
  if (process.env.NODE_ENV === "test" || process.env.VITEST) return null;
  return resolvePersistentFilePath(override, "baseguard-deployer-archive.json");
}

let singleton: DeployerArchive | null = null;
export function getDeployerArchive(): DeployerArchive {
  if (!singleton) singleton = new DeployerArchive();
  return singleton;
}
