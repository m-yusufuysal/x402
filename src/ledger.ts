import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalizeJson } from "./attestation.js";
import { backupCorruptJsonFile, resolvePersistentFilePath } from "./storage.js";

export const LEDGER_FILENAME = "baseguard-score-ledger.json";
export const LEDGER_MAX_ENTRIES = 2_000;
export const GENESIS_PREV_HASH = "0".repeat(64);
export const LEDGER_METHODOLOGY_VERSION = "v2.5.0" as const;

export const LEDGER_METHODOLOGY_SPEC = [
  "BaseGuard Security Risk & Evaluation Methodology v2.5.0",
  "Services: token-risk-audit, deep-honeypot-audit, solana-token-audit, mcp-security-eval",
  "Risk Score Scale: 0 (lowest risk) to 100 (highest risk), deterministic weighted rubric over on-chain contract bytecode, transfer/tax simulation, liquidity depth, holder distribution, authority flags, and protocol manifest posture.",
  "Verdicts: SAFE, CAUTION, HIGH_RISK, CRITICAL (asset audits); PASS, WARN, FAIL (MCP security evaluations).",
  "Integrity: RFC 8785 JCS canonicalization with SHA-256 hash chaining: entryHash = SHA256(prevHash + ':' + canonicalJson(entryWithoutHashes)).",
  "Disclosure: Pre-committed append-only score log; retrospective outcome labels are added only when verifiable on-chain events occur.",
].join("\n");

export const LEDGER_DISCLAIMER =
  "Pre-committed append-only score log; retrospective outcome labels are added only when verifiable on-chain events occur.";

export const SCORE_LEDGER_SERVICES = [
  "token-risk-audit",
  "deep-honeypot-audit",
  "solana-token-audit",
  "mcp-security-eval",
] as const;

export type ScoreLedgerService = (typeof SCORE_LEDGER_SERVICES)[number];

export const SCORE_LEDGER_VERDICTS = [
  "SAFE",
  "CAUTION",
  "HIGH_RISK",
  "CRITICAL",
  "PASS",
  "WARN",
  "FAIL",
] as const;

export type ScoreLedgerVerdict = (typeof SCORE_LEDGER_VERDICTS)[number];

export type ScoreLedgerChain = "base" | "solana" | "ethereum" | "mcp" | (string & {});

export interface ScoreLedgerEntry {
  seq: number;
  timestamp: string;
  service: ScoreLedgerService;
  subjectHash: string;
  subjectLabel: string;
  chain: ScoreLedgerChain;
  riskScore: number;
  verdict: ScoreLedgerVerdict;
  methodologyVersion: typeof LEDGER_METHODOLOGY_VERSION;
  methodologyHash: string;
  inputHash: string;
  prevHash: string;
  entryHash: string;
}

export type ScoreLedgerEntryPayload = Omit<ScoreLedgerEntry, "prevHash" | "entryHash">;

export interface ScoreLedgerRecordInput {
  service: ScoreLedgerService;
  /** Raw subject identifier (e.g. token address or MCP server URL). Normalized & hashed automatically. */
  subject: string;
  /** Optional explicit redacted/public label. Derived safely from `subject` when omitted. */
  subjectLabel?: string;
  chain: ScoreLedgerChain;
  riskScore: number;
  verdict: ScoreLedgerVerdict;
  /** Raw request input object/value to hash with RFC 8785 JCS + SHA-256. */
  requestInput?: unknown;
  /** Optional precomputed 64-char hex SHA-256 inputHash (takes precedence over requestInput). */
  inputHash?: string;
  /** Optional ISO-8601 UTC timestamp (defaults to current UTC time). */
  timestamp?: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  headHash: string;
  firstBrokenSeq: number | null;
}

export interface ScoreLedgerSummary {
  methodologyVersion: typeof LEDGER_METHODOLOGY_VERSION;
  methodologyHash: string;
  totalRecorded: number;
  storedCount: number;
  genesisHash: string;
  chainValid: boolean;
  headHash: string;
  byService: Record<ScoreLedgerService, number>;
  byVerdict: Record<ScoreLedgerVerdict, number>;
  recentEntries: ScoreLedgerEntry[];
  disclaimer: string;
}

interface PersistedLedgerState {
  version: 1;
  totalRecorded: number;
  genesisHash: string;
  headHash: string;
  windowAnchorPrevHash: string;
  byService: Record<ScoreLedgerService, number>;
  byVerdict: Record<ScoreLedgerVerdict, number>;
  entries: ScoreLedgerEntry[];
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const SOLANA_ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export const LEDGER_METHODOLOGY_HASH = sha256Hex(LEDGER_METHODOLOGY_SPEC);

export function normalizeSubject(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "unknown";
  if (EVM_ADDRESS_RE.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const protocol = parsed.protocol.toLowerCase();
      const host = parsed.host.toLowerCase();
      const pathname = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : parsed.pathname;
      return `${protocol}//${host}${pathname}${parsed.search}`;
    } catch {
      return trimmed.toLowerCase();
    }
  }
  return trimmed;
}

export function hashSubject(raw: string): string {
  return sha256Hex(normalizeSubject(raw));
}

export function redactSubjectLabel(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "unknown";
  if (EVM_ADDRESS_RE.test(trimmed)) {
    return `0x${trimmed.slice(2, 6)}...${trimmed.slice(-4)}`;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      return parsed.hostname.toLowerCase();
    } catch {
      return trimmed.slice(0, 32);
    }
  }
  if (SOLANA_ADDRESS_RE.test(trimmed)) {
    return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`;
  }
  if (trimmed.length > 18) {
    return `${trimmed.slice(0, 6)}...${trimmed.slice(-4)}`;
  }
  return trimmed;
}

export function computeEntryHash(prevHash: string, entryWithoutHashes: ScoreLedgerEntryPayload): string {
  return sha256Hex(`${prevHash}:${canonicalizeJson(entryWithoutHashes)}`);
}

function stripEntryHashes(entry: ScoreLedgerEntry): ScoreLedgerEntryPayload {
  return {
    seq: entry.seq,
    timestamp: entry.timestamp,
    service: entry.service,
    subjectHash: entry.subjectHash,
    subjectLabel: entry.subjectLabel,
    chain: entry.chain,
    riskScore: entry.riskScore,
    verdict: entry.verdict,
    methodologyVersion: entry.methodologyVersion,
    methodologyHash: entry.methodologyHash,
    inputHash: entry.inputHash,
  };
}

function clampRiskScore(score: number): number {
  if (typeof score !== "number" || !Number.isFinite(score)) return 0;
  const clamped = Math.max(0, Math.min(100, score));
  return Math.round(clamped * 100) / 100;
}

function emptyServiceCounts(): Record<ScoreLedgerService, number> {
  return {
    "token-risk-audit": 0,
    "deep-honeypot-audit": 0,
    "solana-token-audit": 0,
    "mcp-security-eval": 0,
  };
}

function emptyVerdictCounts(): Record<ScoreLedgerVerdict, number> {
  return {
    SAFE: 0,
    CAUTION: 0,
    HIGH_RISK: 0,
    CRITICAL: 0,
    PASS: 0,
    WARN: 0,
    FAIL: 0,
  };
}

function isScoreLedgerService(value: unknown): value is ScoreLedgerService {
  return typeof value === "string" && (SCORE_LEDGER_SERVICES as readonly string[]).includes(value);
}

function isScoreLedgerVerdict(value: unknown): value is ScoreLedgerVerdict {
  return typeof value === "string" && (SCORE_LEDGER_VERDICTS as readonly string[]).includes(value);
}

function isValidLedgerEntry(value: unknown): value is ScoreLedgerEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.seq === "number" &&
    Number.isInteger(v.seq) &&
    v.seq >= 1 &&
    typeof v.timestamp === "string" &&
    isScoreLedgerService(v.service) &&
    typeof v.subjectHash === "string" &&
    typeof v.subjectLabel === "string" &&
    typeof v.chain === "string" &&
    typeof v.riskScore === "number" &&
    Number.isFinite(v.riskScore) &&
    isScoreLedgerVerdict(v.verdict) &&
    v.methodologyVersion === LEDGER_METHODOLOGY_VERSION &&
    typeof v.methodologyHash === "string" &&
    typeof v.inputHash === "string" &&
    typeof v.prevHash === "string" &&
    typeof v.entryHash === "string"
  );
}

/**
 * Atomic JSON file persistence helper with non-critical corrupt-file backup so
 * damaged state on disk never prevents server boot.
 */
export class JsonFileStore<T extends object> {
  private readonly filePath: string | null;
  private readonly storeName: string;
  private readonly critical: boolean;

  constructor(filePath: string | null, storeName: string, options?: { critical?: boolean }) {
    this.filePath = filePath?.trim() || null;
    this.storeName = storeName;
    this.critical = options?.critical ?? false;
  }

  get path(): string | null {
    return this.filePath;
  }

  load(): Partial<T> | null {
    if (!this.filePath || !existsSync(this.filePath)) return null;
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch {
      return null;
    }
    if (raw.trim().length === 0) return null;

    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Persisted JSON root is not an object");
      }
      return parsed as Partial<T>;
    } catch (err) {
      backupCorruptJsonFile(this.filePath, this.storeName, err, { critical: this.critical });
      return null;
    }
  }

  save(state: T): void {
    if (!this.filePath) return;
    try {
      mkdirSync(dirname(this.filePath), { recursive: true });
      const tmpPath = `${this.filePath}.tmp`;
      writeFileSync(tmpPath, JSON.stringify(state, null, 2), "utf8");
      renameSync(tmpPath, this.filePath);
    } catch {
      // Non-fatal in read-only or ephemeral container filesystems
    }
  }
}

export class ScoreLedger {
  private readonly store: JsonFileStore<PersistedLedgerState>;
  private readonly maxEntries: number;
  private entries: ScoreLedgerEntry[] = [];
  private totalRecorded = 0;
  private genesisHash = GENESIS_PREV_HASH;
  private headHash = GENESIS_PREV_HASH;
  private windowAnchorPrevHash = GENESIS_PREV_HASH;
  private byService: Record<ScoreLedgerService, number> = emptyServiceCounts();
  private byVerdict: Record<ScoreLedgerVerdict, number> = emptyVerdictCounts();

  constructor(persistPath?: string | null, options?: { maxEntries?: number }) {
    this.maxEntries = Math.max(1, Math.floor(options?.maxEntries ?? LEDGER_MAX_ENTRIES));
    this.store = new JsonFileStore<PersistedLedgerState>(
      persistPath ?? null,
      "ScoreLedger",
      { critical: false }
    );
    this.hydrate();
  }

  private hydrate(): void {
    const persisted = this.store.load();
    if (!persisted) return;

    const rawEntries = Array.isArray(persisted.entries) ? persisted.entries : [];
    const validEntries = rawEntries.filter(isValidLedgerEntry);
    const trimmed =
      validEntries.length > this.maxEntries
        ? validEntries.slice(validEntries.length - this.maxEntries)
        : validEntries;

    this.entries = trimmed;

    const lastEntry = trimmed[trimmed.length - 1];
    const firstEntry = trimmed[0];

    const persistedTotal =
      typeof persisted.totalRecorded === "number" &&
      Number.isInteger(persisted.totalRecorded) &&
      persisted.totalRecorded >= 0
        ? persisted.totalRecorded
        : 0;
    this.totalRecorded = Math.max(persistedTotal, lastEntry ? lastEntry.seq : 0);

    if (typeof persisted.genesisHash === "string" && HEX64_RE.test(persisted.genesisHash)) {
      this.genesisHash = persisted.genesisHash;
    } else if (firstEntry && firstEntry.seq === 1) {
      this.genesisHash = firstEntry.entryHash;
    } else {
      this.genesisHash = GENESIS_PREV_HASH;
    }

    if (typeof persisted.headHash === "string" && HEX64_RE.test(persisted.headHash)) {
      this.headHash = persisted.headHash;
    } else if (lastEntry) {
      this.headHash = lastEntry.entryHash;
    } else {
      this.headHash = GENESIS_PREV_HASH;
    }

    if (
      typeof persisted.windowAnchorPrevHash === "string" &&
      HEX64_RE.test(persisted.windowAnchorPrevHash)
    ) {
      this.windowAnchorPrevHash = persisted.windowAnchorPrevHash;
    } else if (firstEntry) {
      this.windowAnchorPrevHash = firstEntry.prevHash;
    } else {
      this.windowAnchorPrevHash = GENESIS_PREV_HASH;
    }

    const svcCounts = emptyServiceCounts();
    let hasPersistedServiceCounts = false;
    if (persisted.byService && typeof persisted.byService === "object") {
      for (const svc of SCORE_LEDGER_SERVICES) {
        const val = (persisted.byService as Record<string, unknown>)[svc];
        if (typeof val === "number" && Number.isInteger(val) && val >= 0) {
          svcCounts[svc] = val;
          hasPersistedServiceCounts = true;
        }
      }
    }
    if (!hasPersistedServiceCounts) {
      for (const entry of trimmed) {
        svcCounts[entry.service] += 1;
      }
    }
    this.byService = svcCounts;

    const verdictCounts = emptyVerdictCounts();
    let hasPersistedVerdictCounts = false;
    if (persisted.byVerdict && typeof persisted.byVerdict === "object") {
      for (const v of SCORE_LEDGER_VERDICTS) {
        const val = (persisted.byVerdict as Record<string, unknown>)[v];
        if (typeof val === "number" && Number.isInteger(val) && val >= 0) {
          verdictCounts[v] = val;
          hasPersistedVerdictCounts = true;
        }
      }
    }
    if (!hasPersistedVerdictCounts) {
      for (const entry of trimmed) {
        verdictCounts[entry.verdict] += 1;
      }
    }
    this.byVerdict = verdictCounts;
  }

  private persist(): void {
    this.store.save({
      version: 1,
      totalRecorded: this.totalRecorded,
      genesisHash: this.genesisHash,
      headHash: this.headHash,
      windowAnchorPrevHash: this.windowAnchorPrevHash,
      byService: { ...this.byService },
      byVerdict: { ...this.byVerdict },
      entries: this.entries,
    });
  }

  /**
   * Synchronously appends a new pre-committed score entry, links it to the
   * current hash-chain head, enforces the bounded ring-buffer window, and
   * persists atomically to disk.
   */
  record(input: ScoreLedgerRecordInput): ScoreLedgerEntry {
    const seq = this.totalRecorded + 1;
    const timestamp = input.timestamp?.trim() || new Date().toISOString();
    const prevHash = this.totalRecorded === 0 ? GENESIS_PREV_HASH : this.headHash;
    const normalizedSubj = normalizeSubject(input.subject);
    const subjectHash = sha256Hex(normalizedSubj);
    const subjectLabel = (input.subjectLabel?.trim() || redactSubjectLabel(input.subject)).slice(0, 128);
    const chain = (String(input.chain || "unknown").trim().toLowerCase() || "unknown") as ScoreLedgerChain;
    const riskScore = clampRiskScore(input.riskScore);
    const inputHash =
      input.inputHash && /^[0-9a-fA-F]{64}$/.test(input.inputHash)
        ? input.inputHash.toLowerCase()
        : sha256Hex(
            canonicalizeJson(
              input.requestInput !== undefined
                ? input.requestInput
                : { service: input.service, subject: normalizedSubj, chain }
            )
          );

    const payload: ScoreLedgerEntryPayload = {
      seq,
      timestamp,
      service: input.service,
      subjectHash,
      subjectLabel,
      chain,
      riskScore,
      verdict: input.verdict,
      methodologyVersion: LEDGER_METHODOLOGY_VERSION,
      methodologyHash: LEDGER_METHODOLOGY_HASH,
      inputHash,
    };

    const entryHash = computeEntryHash(prevHash, payload);
    const entry: ScoreLedgerEntry = {
      ...payload,
      prevHash,
      entryHash,
    };

    this.entries.push(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.splice(0, this.entries.length - this.maxEntries);
      this.windowAnchorPrevHash = this.entries[0].prevHash;
    }

    if (seq === 1) {
      this.genesisHash = entryHash;
      this.windowAnchorPrevHash = GENESIS_PREV_HASH;
    }

    this.totalRecorded = seq;
    this.headHash = entryHash;
    this.byService[entry.service] += 1;
    this.byVerdict[entry.verdict] += 1;

    this.persist();
    return { ...entry };
  }

  /**
   * Verifies every `prevHash` link and recomputes `entryHash` across the
   * entire stored window.
   */
  verifyChain(): ChainVerificationResult {
    if (this.entries.length === 0) {
      const emptyValid = this.totalRecorded === 0 && this.headHash === GENESIS_PREV_HASH;
      return {
        valid: emptyValid,
        checkedCount: 0,
        headHash: this.headHash,
        firstBrokenSeq: emptyValid ? null : 1,
      };
    }

    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];

      if (i === 0) {
        if (entry.seq === 1) {
          if (entry.prevHash !== GENESIS_PREV_HASH) {
            return {
              valid: false,
              checkedCount: i + 1,
              headHash: this.headHash,
              firstBrokenSeq: entry.seq,
            };
          }
        } else if (!HEX64_RE.test(entry.prevHash) || entry.prevHash !== this.windowAnchorPrevHash) {
          return {
            valid: false,
            checkedCount: i + 1,
            headHash: this.headHash,
            firstBrokenSeq: entry.seq,
          };
        }
      } else {
        const prev = this.entries[i - 1];
        if (entry.seq !== prev.seq + 1 || entry.prevHash !== prev.entryHash) {
          return {
            valid: false,
            checkedCount: i + 1,
            headHash: this.headHash,
            firstBrokenSeq: entry.seq,
          };
        }
      }

      const expectedHash = computeEntryHash(entry.prevHash, stripEntryHashes(entry));
      if (entry.entryHash !== expectedHash) {
        return {
          valid: false,
          checkedCount: i + 1,
          headHash: this.headHash,
          firstBrokenSeq: entry.seq,
        };
      }
    }

    const tail = this.entries[this.entries.length - 1];
    if (tail.entryHash !== this.headHash) {
      return {
        valid: false,
        checkedCount: this.entries.length,
        headHash: this.headHash,
        firstBrokenSeq: tail.seq,
      };
    }

    return {
      valid: true,
      checkedCount: this.entries.length,
      headHash: this.headHash,
      firstBrokenSeq: null,
    };
  }

  getEntryBySeq(seq: number): ScoreLedgerEntry | null {
    const found = this.entries.find((e) => e.seq === seq);
    return found ? { ...found } : null;
  }

  getEntries(limit = 50): ScoreLedgerEntry[] {
    const safeLimit = Math.max(0, Math.min(this.maxEntries, Math.floor(limit)));
    if (safeLimit === 0) return [];
    return this.entries
      .slice(-safeLimit)
      .reverse()
      .map((e) => ({ ...e }));
  }

  getSummary(limit = 50): ScoreLedgerSummary {
    const verification = this.verifyChain();
    return {
      methodologyVersion: LEDGER_METHODOLOGY_VERSION,
      methodologyHash: LEDGER_METHODOLOGY_HASH,
      totalRecorded: this.totalRecorded,
      storedCount: this.entries.length,
      genesisHash: this.genesisHash,
      chainValid: verification.valid,
      headHash: this.headHash,
      byService: { ...this.byService },
      byVerdict: { ...this.byVerdict },
      recentEntries: this.getEntries(limit),
      disclaimer: LEDGER_DISCLAIMER,
    };
  }
}

let defaultLedgerSingleton: ScoreLedger | null = null;

/**
 * Returns a ScoreLedger backed by `baseguard-score-ledger.json`.
 * - When `storageDir` is provided (e.g. per-app or test temp dir), returns a dedicated instance bound to that directory.
 * - When `storageDir` is omitted and no explicit env override is set, returns a process-wide singleton.
 */
export function createScoreLedger(storageDir?: string): ScoreLedger {
  const envOverride = process.env.BASEGUARD_SCORE_LEDGER_PATH?.trim();
  if (!storageDir && !envOverride) {
    if (!defaultLedgerSingleton) {
      const path = resolvePersistentFilePath(undefined, LEDGER_FILENAME);
      defaultLedgerSingleton = new ScoreLedger(path);
    }
    return defaultLedgerSingleton;
  }
  const path = resolvePersistentFilePath(envOverride, LEDGER_FILENAME, storageDir);
  return new ScoreLedger(path);
}

function esc(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortHash(hash: string, prefix = 10, suffix = 8): string {
  if (hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}...${hash.slice(-suffix)}`;
}

function verdictBadgeClass(verdict: ScoreLedgerVerdict): string {
  switch (verdict) {
    case "SAFE":
    case "PASS":
      return "pill-green";
    case "CAUTION":
    case "WARN":
      return "pill-gold";
    case "HIGH_RISK":
    case "CRITICAL":
    case "FAIL":
      return "pill-red";
  }
}

function safeInlineJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/**
 * Renders the public dark-themed HTML page for `GET /ledger`.
 * Escapes all dynamic content and includes an interactive hash-chain verifier.
 */
export function renderLedgerPageHtml(summary: ScoreLedgerSummary): string {
  const statusPill = summary.chainValid
    ? `<span class="pill pill-green"><span class="dot-live"></span>CHAIN VERIFIED</span>`
    : `<span class="pill pill-red">INTEGRITY ALERT</span>`;

  const serviceRows = SCORE_LEDGER_SERVICES.map((svc) => {
    const count = summary.byService[svc] ?? 0;
    return `
      <div class="stat-row">
        <span class="mono">${esc(svc)}</span>
        <span class="mono stat-val">${esc(String(count))}</span>
      </div>`;
  }).join("");

  const verdictRows = SCORE_LEDGER_VERDICTS.map((v) => {
    const count = summary.byVerdict[v] ?? 0;
    return `
      <div class="stat-row">
        <span class="pill ${verdictBadgeClass(v)}">${esc(v)}</span>
        <span class="mono stat-val">${esc(String(count))}</span>
      </div>`;
  }).join("");

  const tableRows =
    summary.recentEntries.length === 0
      ? `<tr><td colspan="9" class="empty-cell">No scores recorded in the ledger yet. Entries appear automatically as audits complete.</td></tr>`
      : summary.recentEntries
          .map(
            (entry) => `
          <tr>
            <td class="mono">#${esc(String(entry.seq))}</td>
            <td class="mono muted">${esc(entry.timestamp)}</td>
            <td class="mono">${esc(entry.service)}</td>
            <td class="mono uppercase">${esc(String(entry.chain))}</td>
            <td class="mono" title="subjectHash: ${esc(entry.subjectHash)}">${esc(entry.subjectLabel)}</td>
            <td class="mono score-cell">${esc(String(entry.riskScore))}</td>
            <td><span class="pill ${verdictBadgeClass(entry.verdict)}">${esc(entry.verdict)}</span></td>
            <td class="mono hash-cell" title="${esc(entry.entryHash)}">${esc(shortHash(entry.entryHash))}</td>
            <td class="mono hash-cell muted" title="${esc(entry.prevHash)}">${esc(shortHash(entry.prevHash))}</td>
          </tr>`
          )
          .join("");

  const embeddedEntriesJson = safeInlineJson(summary.recentEntries);
  const embeddedHeadHashJson = safeInlineJson(summary.headHash);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BaseGuard Public Score Ledger — Hash-Chained Audit Log</title>
  <meta name="description" content="Public pre-committed SHA-256 hash-chained score ledger for BaseGuard token security, honeypot, Solana, and MCP evaluations." />
  <meta name="robots" content="index, follow" />
  <link rel="icon" type="image/png" sizes="512x512" href="/logo.png?v=4" />
  <style>
    :root {
      --espresso-void: #040b08;
      --espresso-dark: #07140f;
      --siren-forest: #0d221a;
      --siren-panel: #112b21;
      --sbux-green: #00704a;
      --sbux-bright: #00a862;
      --matrix-glow: #00ff9d;
      --oat-cream: #f4f2ed;
      --mint-cream: #d6eae3;
      --muted-sage: #91b3a6;
      --caramel-gold: #cba258;
      --crimson-alert: #ff6363;
      --border: rgba(0, 168, 98, 0.24);
      --border-strong: rgba(0, 255, 157, 0.42);
      --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: radial-gradient(circle at 18% 0%, rgba(0, 112, 74, 0.18), transparent 46%), var(--espresso-void);
      color: var(--oat-cream);
      font-family: var(--font-sans);
      font-size: 15px;
      line-height: 1.58;
      -webkit-font-smoothing: antialiased;
      overflow-x: hidden;
    }
    .page-wrap { max-width: 1180px; margin: 0 auto; padding: 0 22px 84px; }
    a { color: var(--matrix-glow); text-decoration: none; transition: color 0.15s ease; }
    a:hover { color: var(--oat-cream); text-decoration: underline; }
    .mono { font-family: var(--font-mono); }
    .muted { color: var(--muted-sage); }
    .uppercase { text-transform: uppercase; }
    .status-strip {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding: 9px 16px;
      margin-top: 14px;
      background: rgba(13, 34, 26, 0.88);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      color: var(--mint-cream);
    }
    .dot-live {
      display: inline-block;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--matrix-glow);
      box-shadow: 0 0 8px var(--matrix-glow);
      margin-right: 6px;
      vertical-align: middle;
    }
    nav {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 18px 0 20px;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
      gap: 16px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 12px;
      font-weight: 800;
      font-size: 1.24rem;
      letter-spacing: 0.04em;
      color: var(--oat-cream);
    }
    .brand:hover { text-decoration: none; }
    .brand-mark {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 44px;
      height: 44px;
      border-radius: 11px;
      overflow: hidden;
      border: 1.5px solid rgba(203, 162, 88, 0.7);
      box-shadow: 0 0 18px rgba(0, 168, 98, 0.42);
      background: #040b08;
      flex-shrink: 0;
    }
    .brand-mark img { width: 44px; height: 44px; object-fit: cover; transform: scale(1.24); display: block; }
    .brand span.accent { color: var(--matrix-glow); }
    .nav-links { display: flex; gap: 14px; align-items: center; font-size: 0.86rem; font-weight: 500; flex-wrap: wrap; }
    .nav-links a { color: var(--mint-cream); padding: 4px 8px; border-radius: 6px; }
    .nav-links a:hover { color: var(--matrix-glow); text-decoration: none; }
    .nav-links a.active {
      background: rgba(0, 168, 98, 0.22);
      border: 1px solid var(--border-strong);
      color: var(--matrix-glow);
      font-weight: 700;
    }
    .hero {
      padding: 28px 0 18px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 18px;
    }
    .hero h1 { margin: 0 0 8px; font-size: 1.85rem; letter-spacing: -0.02em; }
    .hero p { margin: 0; color: var(--mint-cream); max-width: 720px; font-size: 0.94rem; }
    .hero-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 9px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }
    .pill-green { background: rgba(0, 168, 98, 0.2); border: 1px solid rgba(0, 255, 157, 0.45); color: var(--matrix-glow); }
    .pill-gold { background: rgba(203, 162, 88, 0.16); border: 1px solid rgba(203, 162, 88, 0.45); color: #f6d58c; }
    .pill-red { background: rgba(255, 99, 99, 0.16); border: 1px solid rgba(255, 99, 99, 0.45); color: #ff9c9c; }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      padding: 9px 15px;
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
      font-weight: 700;
      cursor: pointer;
      border: 1px solid var(--border-strong);
      background: linear-gradient(135deg, #00704a, #00a862);
      color: #03110b;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    .btn:hover { background: linear-gradient(135deg, #008a5b, #00c975); color: #020c08; }
    .btn:disabled { opacity: 0.6; cursor: not-allowed; }
    .disclaimer {
      margin: 10px 0 22px;
      padding: 12px 16px;
      border-radius: 9px;
      background: rgba(203, 162, 88, 0.1);
      border: 1px solid rgba(203, 162, 88, 0.36);
      color: #f6d58c;
      font-family: var(--font-mono);
      font-size: 0.78rem;
    }
    .verify-banner {
      display: none;
      margin: 0 0 20px;
      padding: 12px 16px;
      border-radius: 9px;
      font-family: var(--font-mono);
      font-size: 0.78rem;
    }
    .verify-banner.ok {
      display: block;
      background: rgba(0, 168, 98, 0.16);
      border: 1px solid rgba(0, 255, 157, 0.45);
      color: var(--matrix-glow);
    }
    .verify-banner.fail {
      display: block;
      background: rgba(255, 99, 99, 0.16);
      border: 1px solid rgba(255, 99, 99, 0.45);
      color: #ff9c9c;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .card {
      background: linear-gradient(160deg, rgba(17, 43, 33, 0.86), rgba(7, 20, 15, 0.95));
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.32);
    }
    .kpi-label {
      font-family: var(--font-mono);
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted-sage);
      margin-bottom: 6px;
    }
    .kpi-value {
      font-family: var(--font-mono);
      font-size: 1.45rem;
      font-weight: 800;
      color: var(--oat-cream);
    }
    .kpi-hash {
      font-family: var(--font-mono);
      font-size: 0.76rem;
      color: var(--matrix-glow);
      word-break: break-all;
      line-height: 1.45;
    }
    .split-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 16px;
      margin-bottom: 22px;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 0.95rem;
      font-family: var(--font-mono);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--mint-cream);
    }
    .stat-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 7px 0;
      border-bottom: 1px solid rgba(0, 168, 98, 0.14);
      font-size: 0.84rem;
    }
    .stat-row:last-child { border-bottom: none; }
    .stat-val { font-weight: 700; color: var(--oat-cream); }
    .table-wrap { overflow-x: auto; margin-top: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
    th {
      text-align: left;
      padding: 10px 10px;
      border-bottom: 1px solid var(--border-strong);
      font-family: var(--font-mono);
      font-size: 0.7rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted-sage);
      white-space: nowrap;
    }
    td {
      padding: 10px 10px;
      border-bottom: 1px solid rgba(0, 168, 98, 0.14);
      white-space: nowrap;
    }
    tr:hover td { background: rgba(0, 168, 98, 0.08); }
    .score-cell { font-weight: 700; color: var(--oat-cream); }
    .hash-cell { font-size: 0.74rem; }
    .empty-cell { text-align: center; padding: 28px 16px; color: var(--muted-sage); }
    footer {
      margin-top: 48px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--muted-sage);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
  </style>
</head>
<body>
  <div class="page-wrap">
    <div class="status-strip">
      <div><span class="dot-live"></span>BASEGUARD PUBLIC SCORE LEDGER // SHA-256 HASH-CHAINED</div>
      <div>METHODOLOGY ${esc(summary.methodologyVersion)} · RFC 8785 JCS · BOUNDED WINDOW ${esc(String(LEDGER_MAX_ENTRIES))}</div>
    </div>

    <nav>
      <a class="brand" href="/">
        <span class="brand-mark"><img src="/logo.png?v=4" alt="BaseGuard Logo" width="44" height="44" /></span>
        <span>BASE<span class="accent">GUARD</span></span>
      </a>
      <div class="nav-links">
        <a href="/">Home</a>
        <a href="/radar">Live Radar</a>
        <a href="/credits">Prepaid Credits</a>
        <a href="/ledger" class="active">Score Ledger</a>
      </div>
    </nav>

    <section class="hero">
      <div>
        <h1>Public Pre-Committed Score Ledger</h1>
        <p>Every recorded BaseGuard risk score is cryptographically linked to the previous entry via SHA-256 over RFC 8785 canonical JSON, preventing silent retroactive edits.</p>
      </div>
      <div class="hero-actions">
        ${statusPill}
        <button id="verifyBtn" class="btn" type="button">Verify Hash Chain</button>
      </div>
    </section>

    <div class="disclaimer">${esc(summary.disclaimer)}</div>
    <div id="verifyBanner" class="verify-banner" role="status" aria-live="polite"></div>

    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Total Recorded / Stored Window</div>
        <div class="kpi-value">${esc(String(summary.totalRecorded))} <span class="muted" style="font-size:0.9rem;">/ ${esc(String(summary.storedCount))} stored</span></div>
      </div>
      <div class="card">
        <div class="kpi-label">Live Head Hash (SHA-256)</div>
        <div class="kpi-hash">${esc(summary.headHash)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Methodology (${esc(summary.methodologyVersion)}) Hash</div>
        <div class="kpi-hash">${esc(summary.methodologyHash)}</div>
      </div>
    </section>

    <section class="split-grid">
      <div class="card">
        <h2>Audits by Service</h2>
        ${serviceRows}
      </div>
      <div class="card">
        <h2>Distribution by Verdict</h2>
        ${verdictRows}
      </div>
    </section>

    <section class="card">
      <h2>Recent Pre-Committed Entries</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>Timestamp (UTC)</th>
              <th>Service</th>
              <th>Chain</th>
              <th>Subject</th>
              <th>Score</th>
              <th>Verdict</th>
              <th>Entry Hash</th>
              <th>Prev Hash</th>
            </tr>
          </thead>
          <tbody>
            ${tableRows}
          </tbody>
        </table>
      </div>
    </section>

    <footer>
      <div>BASEGUARD // CRYPTOGRAPHICALLY VERIFIABLE AUDIT LOG</div>
      <div><a href="/api/v1/ledger">JSON Summary</a> · <a href="/api/v1/ledger/verify">Verify Endpoint</a> · <a href="/.well-known/jwks.json">JWKS</a></div>
    </footer>
  </div>

  <script>
    (function () {
      var btn = document.getElementById("verifyBtn");
      var banner = document.getElementById("verifyBanner");
      var recentEntries = ${embeddedEntriesJson};
      var expectedHeadHash = ${embeddedHeadHashJson};

      function showResult(ok, text) {
        banner.className = "verify-banner " + (ok ? "ok" : "fail");
        banner.textContent = text;
      }

      function canonicalize(value) {
        if (value === null || value === undefined) return "null";
        if (typeof value === "boolean") return value ? "true" : "false";
        if (typeof value === "number") return Number.isFinite(value) ? (Object.is(value, -0) ? "0" : JSON.stringify(value)) : "null";
        if (typeof value === "string") return JSON.stringify(value);
        if (Array.isArray(value)) return "[" + value.map(function (v) { return canonicalize(v === undefined ? null : v); }).join(",") + "]";
        if (typeof value === "object") {
          var keys = Object.keys(value).sort(function (a, b) { return a < b ? -1 : a > b ? 1 : 0; });
          var pairs = [];
          for (var i = 0; i < keys.length; i++) {
            var k = keys[i];
            if (value[k] === undefined) continue;
            pairs.push(JSON.stringify(k) + ":" + canonicalize(value[k]));
          }
          return "{" + pairs.join(",") + "}";
        }
        return "null";
      }

      async function sha256HexClient(str) {
        var data = new TextEncoder().encode(str);
        var digest = await crypto.subtle.digest("SHA-256", data);
        return Array.from(new Uint8Array(digest)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      }

      async function verifyClientSide() {
        var asc = recentEntries.slice().reverse();
        if (asc.length === 0) {
          return { valid: true, checkedCount: 0, headHash: expectedHeadHash, firstBrokenSeq: null };
        }
        for (var i = 0; i < asc.length; i++) {
          var e = asc[i];
          if (i > 0) {
            var prev = asc[i - 1];
            if (e.seq !== prev.seq + 1 || e.prevHash !== prev.entryHash) {
              return { valid: false, checkedCount: i + 1, headHash: expectedHeadHash, firstBrokenSeq: e.seq };
            }
          }
          var payload = {
            seq: e.seq,
            timestamp: e.timestamp,
            service: e.service,
            subjectHash: e.subjectHash,
            subjectLabel: e.subjectLabel,
            chain: e.chain,
            riskScore: e.riskScore,
            verdict: e.verdict,
            methodologyVersion: e.methodologyVersion,
            methodologyHash: e.methodologyHash,
            inputHash: e.inputHash
          };
          var recomputed = await sha256HexClient(e.prevHash + ":" + canonicalize(payload));
          if (recomputed !== e.entryHash) {
            return { valid: false, checkedCount: i + 1, headHash: expectedHeadHash, firstBrokenSeq: e.seq };
          }
        }
        var tail = asc[asc.length - 1];
        if (tail.entryHash !== expectedHeadHash) {
          return { valid: false, checkedCount: asc.length, headHash: expectedHeadHash, firstBrokenSeq: tail.seq };
        }
        return { valid: true, checkedCount: asc.length, headHash: expectedHeadHash, firstBrokenSeq: null };
      }

      btn.addEventListener("click", async function () {
        btn.disabled = true;
        btn.textContent = "Verifying...";
        try {
          var res = await fetch("/api/v1/ledger/verify", { headers: { Accept: "application/json" } });
          if (res.ok) {
            var data = await res.json();
            if (data && data.valid) {
              showResult(true, "SERVER + CHAIN VERIFIED: " + data.checkedCount + " entries verified. Head hash: " + data.headHash);
            } else {
              showResult(false, "INTEGRITY CHECK FAILED at seq #" + (data && data.firstBrokenSeq != null ? data.firstBrokenSeq : "unknown"));
            }
            return;
          }
          if (window.crypto && window.crypto.subtle) {
            var local = await verifyClientSide();
            if (local.valid) {
              showResult(true, "CLIENT-SIDE WEBCRYPTO VERIFIED: " + local.checkedCount + " rendered entries verified. Head hash: " + local.headHash);
            } else {
              showResult(false, "CLIENT-SIDE VERIFICATION FAILED at seq #" + local.firstBrokenSeq);
            }
          } else {
            showResult(false, "Verification endpoint unavailable (HTTP " + res.status + ").");
          }
        } catch (err) {
          if (window.crypto && window.crypto.subtle) {
            try {
              var fallback = await verifyClientSide();
              showResult(
                fallback.valid,
                fallback.valid
                  ? "CLIENT-SIDE WEBCRYPTO VERIFIED: " + fallback.checkedCount + " rendered entries verified. Head hash: " + fallback.headHash
                  : "CLIENT-SIDE VERIFICATION FAILED at seq #" + fallback.firstBrokenSeq
              );
            } catch {
              showResult(false, "Verification failed: unable to compute SHA-256 digest.");
            }
          } else {
            showResult(false, "Verification request failed.");
          }
        } finally {
          btn.disabled = false;
          btn.textContent = "Verify Hash Chain";
        }
      });
    })();
  </script>
</body>
</html>`;
}
