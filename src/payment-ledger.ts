import crypto from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import Database from "better-sqlite3";

export type PaymentRail =
  | "base_usdc"
  | "telegram_stars"
  | "x402_exact"
  | "solana_usdc"
  | "card_mor"
  | "multichain_deposit";

export type PaymentPurpose = "credits" | "telegram-pro" | "api_call" | "report" | "wall" | "wall-tip" | "spotlight";

export type PaymentClaimStatus = "claimed" | "settled" | "refunded" | "disputed";

export type ReconciliationStage = "authorized" | "payout" | "dispute_window_closed";

export type LedgerDirection = "DEBIT" | "CREDIT";

export interface PaymentClaimRecord {
  paymentIdentity: string;
  rail: PaymentRail;
  purpose: PaymentPurpose;
  beneficiary: string;
  amountMicroUsd: number;
  status: PaymentClaimStatus;
  reconciliationStage: ReconciliationStage;
  idempotencyKey: string | null;
  createdAt: string;
  updatedAt: string;
  metadata: Record<string, unknown> | null;
}

export interface ReportDeliveryRecord {
  paymentIdentity: string;
  txHash: string;
  tier: string;
  address: string;
  chain: string;
  payer: string;
  priceUsd: number;
  deliveredAt: string;
  report: unknown;
}

export interface LedgerEntryInput {
  account: string;
  direction: LedgerDirection;
  amountMicroUsd: number;
  note?: string;
}

export interface LedgerEntryRecord {
  id: number;
  txGroupId: string;
  paymentIdentity: string | null;
  account: string;
  direction: LedgerDirection;
  amountMicroUsd: number;
  createdAt: string;
  note: string | null;
}

export interface ClaimPaymentInput {
  paymentIdentity: string;
  rail: PaymentRail;
  purpose: PaymentPurpose;
  beneficiary: string;
  amountMicroUsd?: number;
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
}

export type ClaimPaymentResult =
  | { ok: true; paymentIdentity: string }
  | { ok: false; reason: "IN_PROGRESS" | "ALREADY_REDEEMED"; existingStatus: PaymentClaimStatus };

export interface FinalizePaymentInput {
  paymentIdentity: string;
  amountMicroUsd: number;
  reconciliationStage?: ReconciliationStage;
  entries: LedgerEntryInput[];
  txGroupId?: string;
  beneficiary?: string;
  purpose?: PaymentPurpose;
  metadata?: Record<string, unknown>;
}

export interface FinalizePaymentResult {
  ok: true;
  paymentIdentity: string;
  txGroupId: string;
  entryCount: number;
}

export interface RecordJournalEntryInput {
  txGroupId?: string;
  entries: LedgerEntryInput[];
  note?: string;
  paymentIdentity?: string | null;
}

export interface RecordJournalEntryResult {
  ok: true;
  txGroupId: string;
  entryCount: number;
}

export interface ReconciliationStageSummary {
  count: number;
  amountMicroUsd: number;
}

export interface ReconciliationAccountSummary {
  debitsMicroUsd: number;
  creditsMicroUsd: number;
  netMicroUsd: number;
}

export interface ReconciliationReport {
  balanced: boolean;
  totalDebitsMicroUsd: number;
  totalCreditsMicroUsd: number;
  totalClaims: number;
  byStage: {
    authorized: ReconciliationStageSummary;
    payout: ReconciliationStageSummary;
    dispute_window_closed: ReconciliationStageSummary;
  };
  byRail: Record<string, ReconciliationStageSummary>;
  byAccount: Record<string, ReconciliationAccountSummary>;
}

interface RawClaimRow {
  payment_identity: string;
  rail: string;
  purpose: string;
  beneficiary: string;
  amount_micro_usd: number;
  status: string;
  reconciliation_stage: string;
  idempotency_key: string | null;
  created_at: string;
  updated_at: string;
  metadata_json: string | null;
}

interface RawEntryRow {
  id: number;
  tx_group_id: string;
  payment_identity: string | null;
  account: string;
  direction: string;
  amount_micro_usd: number;
  created_at: string;
  note: string | null;
}

const VALID_STAGES: ReadonlySet<ReconciliationStage> = new Set([
  "authorized",
  "payout",
  "dispute_window_closed",
]);

/**
 * Normalizes a raw transaction hash, charge ID, or already-prefixed payment identity
 * into a canonical cross-rail payment identity.
 */
export function toCanonicalPaymentIdentity(rawId: string, rail?: PaymentRail): string {
  const s = rawId.trim().toLowerCase();
  if (!s) return s;
  if (
    s.startsWith("base:usdc:") ||
    s.startsWith("telegram:stars:") ||
    s.startsWith("x402:") ||
    s.startsWith("solana:usdc:") ||
    s.startsWith("card:mor:")
  ) {
    return s;
  }
  if (s.startsWith("stars:")) {
    return `telegram:stars:${s.slice("stars:".length)}`;
  }
  if (s.startsWith("0x")) {
    return rail === "x402_exact" ? `x402:base:${s}` : `base:usdc:${s}`;
  }
  if (rail === "telegram_stars") return `telegram:stars:${s}`;
  if (rail === "solana_usdc") return `solana:usdc:${s}`;
  if (rail === "card_mor") return `card:mor:${s}`;
  if (rail === "x402_exact") return `x402:base:${s}`;
  return s;
}

export function inferPaymentRail(rawId: string): PaymentRail {
  const s = rawId.trim().toLowerCase();
  if (s.startsWith("telegram:stars:") || s.startsWith("stars:")) return "telegram_stars";
  if (s.startsWith("x402:")) return "x402_exact";
  if (s.startsWith("solana:usdc:")) return "solana_usdc";
  if (s.startsWith("card:mor:")) return "card_mor";
  return "base_usdc";
}

function backupCorruptSqliteFiles(dbPath: string, err: unknown): string {
  const ts = Date.now();
  const backupBase = `${dbPath}.corrupt.${ts}`;
  try {
    if (existsSync(dbPath)) {
      renameSync(dbPath, backupBase);
    }
    if (existsSync(`${dbPath}-wal`)) {
      renameSync(`${dbPath}-wal`, `${backupBase}-wal`);
    }
    if (existsSync(`${dbPath}-shm`)) {
      renameSync(`${dbPath}-shm`, `${backupBase}-shm`);
    }
  } catch (backupErr) {
    console.error(
      `[CRITICAL][PaymentLedger] Failed while backing up corrupt SQLite database at ${dbPath}:`,
      backupErr
    );
  }
  console.error(
    `[CRITICAL][PaymentLedger] SQLite database at ${dbPath} failed integrity check or could not be opened. Backed up to ${backupBase}.`,
    err
  );
  return backupBase;
}

function mapClaimRow(row: RawClaimRow): PaymentClaimRecord {
  let metadata: Record<string, unknown> | null = null;
  if (row.metadata_json) {
    try {
      const parsed = JSON.parse(row.metadata_json) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        metadata = parsed as Record<string, unknown>;
      }
    } catch {
      metadata = null;
    }
  }
  return {
    paymentIdentity: row.payment_identity,
    rail: row.rail as PaymentRail,
    purpose: row.purpose as PaymentPurpose,
    beneficiary: row.beneficiary,
    amountMicroUsd: row.amount_micro_usd,
    status: row.status as PaymentClaimStatus,
    reconciliationStage: row.reconciliation_stage as ReconciliationStage,
    idempotencyKey: row.idempotency_key,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    metadata,
  };
}

function mapEntryRow(row: RawEntryRow): LedgerEntryRecord {
  return {
    id: row.id,
    txGroupId: row.tx_group_id,
    paymentIdentity: row.payment_identity,
    account: row.account,
    direction: row.direction as LedgerDirection,
    amountMicroUsd: row.amount_micro_usd,
    createdAt: row.created_at,
    note: row.note,
  };
}

/**
 * Transactional SQLite Double-Entry Multi-Rail Payment Ledger.
 *
 * Guarantees:
 * - WAL mode + synchronous=FULL + foreign_keys=ON + busy_timeout=5000
 * - Fail-closed on corrupt SQLite DB (backs up corrupt file + WAL/SHM and throws)
 * - Atomic BEGIN IMMEDIATE claim locks preventing concurrent double-spend races
 * - Strict double-entry bookkeeping (sum(DEBIT) === sum(CREDIT), >= 2 entries)
 * - 3-stage reconciliation lifecycle: authorized -> payout -> dispute_window_closed
 */
export class PaymentLedger {
  private readonly db: Database.Database;
  public readonly dbPath: string;

  constructor(dbPath: string = ":memory:") {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }

    let db: Database.Database | null = null;
    try {
      db = new Database(dbPath);
      db.pragma("busy_timeout = 5000");

      // Fail-closed integrity verification immediately on open
      const integrityRows = db.pragma("integrity_check") as Array<{ integrity_check?: string }>;
      const isOk =
        Array.isArray(integrityRows) &&
        integrityRows.length === 1 &&
        integrityRows[0]?.integrity_check === "ok";
      if (!isOk) {
        throw new Error(
          `SQLite integrity_check failed: ${JSON.stringify(integrityRows)}`
        );
      }

      db.pragma("journal_mode = WAL");
      db.pragma("synchronous = FULL");
      db.pragma("foreign_keys = ON");

      db.exec(`
        CREATE TABLE IF NOT EXISTS payment_claims (
          payment_identity TEXT PRIMARY KEY,
          rail TEXT NOT NULL,
          purpose TEXT NOT NULL,
          beneficiary TEXT NOT NULL,
          amount_micro_usd INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL CHECK(status IN ('claimed','settled','refunded','disputed')),
          reconciliation_stage TEXT NOT NULL DEFAULT 'authorized' CHECK(reconciliation_stage IN ('authorized','payout','dispute_window_closed')),
          idempotency_key TEXT UNIQUE,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          metadata_json TEXT
        );

        CREATE TABLE IF NOT EXISTS ledger_entries (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          tx_group_id TEXT NOT NULL,
          payment_identity TEXT REFERENCES payment_claims(payment_identity),
          account TEXT NOT NULL,
          direction TEXT NOT NULL CHECK(direction IN ('DEBIT','CREDIT')),
          amount_micro_usd INTEGER NOT NULL CHECK(amount_micro_usd >= 0),
          created_at TEXT NOT NULL,
          note TEXT
        );

        CREATE TABLE IF NOT EXISTS report_deliveries (
          payment_identity TEXT PRIMARY KEY,
          tx_hash TEXT NOT NULL,
          tier TEXT NOT NULL,
          address TEXT NOT NULL,
          chain TEXT NOT NULL,
          payer TEXT NOT NULL,
          price_usd REAL NOT NULL,
          delivered_at TEXT NOT NULL,
          report_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_payment_claims_stage ON payment_claims(reconciliation_stage);
        CREATE INDEX IF NOT EXISTS idx_payment_claims_rail ON payment_claims(rail);
        CREATE INDEX IF NOT EXISTS idx_ledger_entries_payment ON ledger_entries(payment_identity);
        CREATE INDEX IF NOT EXISTS idx_ledger_entries_account ON ledger_entries(account);
        CREATE INDEX IF NOT EXISTS idx_ledger_entries_tx_group ON ledger_entries(tx_group_id);
      `);
    } catch (err) {
      if (db) {
        try {
          db.close();
        } catch {
          // ignore close errors during corrupt teardown
        }
      }
      if (dbPath !== ":memory:") {
        const backupPath = backupCorruptSqliteFiles(dbPath, err);
        throw new Error(
          `[PaymentLedger] Fail-closed: corrupt or unreadable SQLite ledger at ${dbPath} (backed up to ${backupPath}): ${err instanceof Error ? err.message : String(err)}`
        );
      }
      throw err;
    }

    this.db = db;
  }

  private normalizeIdentity(paymentIdentity: string): string {
    return paymentIdentity.trim().toLowerCase();
  }

  claimPayment(input: ClaimPaymentInput): ClaimPaymentResult {
    const paymentIdentity = this.normalizeIdentity(input.paymentIdentity);
    if (!paymentIdentity) {
      throw new Error("[PaymentLedger] paymentIdentity must be non-empty");
    }
    const idempotencyKey = input.idempotencyKey?.trim() || null;
    const amountMicroUsd = Math.max(0, Math.round(input.amountMicroUsd ?? 0));
    const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;
    const now = new Date().toISOString();

    const selectByIdentity = this.db.prepare<[string], { status: string }>(
      "SELECT status FROM payment_claims WHERE payment_identity = ?"
    );
    const selectByIdempotency = this.db.prepare<[string], { status: string }>(
      "SELECT status FROM payment_claims WHERE idempotency_key = ?"
    );
    const insertClaim = this.db.prepare(
      `INSERT INTO payment_claims (
        payment_identity, rail, purpose, beneficiary, amount_micro_usd,
        status, reconciliation_stage, idempotency_key, created_at, updated_at, metadata_json
      ) VALUES (?, ?, ?, ?, ?, 'claimed', 'authorized', ?, ?, ?, ?)`
    );

    const txn = this.db.transaction((): ClaimPaymentResult => {
      const existing = selectByIdentity.get(paymentIdentity);
      if (existing) {
        const existingStatus = existing.status as PaymentClaimStatus;
        return {
          ok: false,
          reason: existingStatus === "claimed" ? "IN_PROGRESS" : "ALREADY_REDEEMED",
          existingStatus,
        };
      }

      if (idempotencyKey) {
        const existingIdemp = selectByIdempotency.get(idempotencyKey);
        if (existingIdemp) {
          const existingStatus = existingIdemp.status as PaymentClaimStatus;
          return {
            ok: false,
            reason: existingStatus === "claimed" ? "IN_PROGRESS" : "ALREADY_REDEEMED",
            existingStatus,
          };
        }
      }

      insertClaim.run(
        paymentIdentity,
        input.rail,
        input.purpose,
        input.beneficiary,
        amountMicroUsd,
        idempotencyKey,
        now,
        now,
        metadataJson
      );
      return { ok: true, paymentIdentity };
    });

    return txn.immediate();
  }

  private validateDoubleEntries(entries: LedgerEntryInput[], context: string): void {
    if (!Array.isArray(entries) || entries.length < 2) {
      throw new Error(
        `[PaymentLedger] Double-entry violation: ${context} requires at least 2 ledger entries`
      );
    }

    let debitSum = 0;
    let creditSum = 0;
    for (const entry of entries) {
      if (!entry.account || !entry.account.trim()) {
        throw new Error("[PaymentLedger] Double-entry violation: entry account must be non-empty");
      }
      if (entry.direction !== "DEBIT" && entry.direction !== "CREDIT") {
        throw new Error(`[PaymentLedger] Invalid ledger direction: ${String(entry.direction)}`);
      }
      if (
        typeof entry.amountMicroUsd !== "number" ||
        !Number.isFinite(entry.amountMicroUsd) ||
        !Number.isInteger(entry.amountMicroUsd) ||
        entry.amountMicroUsd < 0
      ) {
        throw new Error(
          `[PaymentLedger] Invalid entry amountMicroUsd (${String(entry.amountMicroUsd)}): must be a non-negative integer`
        );
      }
      if (entry.direction === "DEBIT") {
        debitSum += entry.amountMicroUsd;
      } else {
        creditSum += entry.amountMicroUsd;
      }
    }

    if (debitSum !== creditSum) {
      throw new Error(
        `[PaymentLedger] Double-entry imbalance: sum(DEBIT)=${debitSum} !== sum(CREDIT)=${creditSum}`
      );
    }
  }

  finalizePayment(input: FinalizePaymentInput): FinalizePaymentResult {
    const paymentIdentity = this.normalizeIdentity(input.paymentIdentity);
    if (!paymentIdentity) {
      throw new Error("[PaymentLedger] paymentIdentity must be non-empty");
    }
    const stage: ReconciliationStage = input.reconciliationStage ?? "authorized";
    if (!VALID_STAGES.has(stage)) {
      throw new Error(`[PaymentLedger] Invalid reconciliationStage: ${String(stage)}`);
    }

    const entries = input.entries;
    this.validateDoubleEntries(entries, "finalizePayment");

    const amountMicroUsd = Math.max(0, Math.round(input.amountMicroUsd));
    const txGroupId = input.txGroupId?.trim() || crypto.randomUUID();
    const now = new Date().toISOString();

    const selectClaim = this.db.prepare<[string], RawClaimRow>(
      "SELECT * FROM payment_claims WHERE payment_identity = ?"
    );
    const updateClaim = this.db.prepare(
      `UPDATE payment_claims
       SET status = 'settled',
           amount_micro_usd = ?,
           reconciliation_stage = ?,
           beneficiary = ?,
           purpose = ?,
           metadata_json = ?,
           updated_at = ?
       WHERE payment_identity = ?`
    );
    const insertEntry = this.db.prepare(
      `INSERT INTO ledger_entries (
        tx_group_id, payment_identity, account, direction, amount_micro_usd, created_at, note
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );

    const txn = this.db.transaction((): FinalizePaymentResult => {
      const existing = selectClaim.get(paymentIdentity);
      if (!existing) {
        throw new Error(
          `[PaymentLedger] Cannot finalize unknown payment claim: ${paymentIdentity}`
        );
      }
      if (existing.status === "settled") {
        throw new Error(
          `[PaymentLedger] Payment claim already settled: ${paymentIdentity}`
        );
      }

      const nextBeneficiary = input.beneficiary ?? existing.beneficiary;
      const nextPurpose = input.purpose ?? existing.purpose;
      const nextMetadataJson =
        input.metadata !== undefined ? JSON.stringify(input.metadata) : existing.metadata_json;

      updateClaim.run(
        amountMicroUsd,
        stage,
        nextBeneficiary,
        nextPurpose,
        nextMetadataJson,
        now,
        paymentIdentity
      );

      for (const entry of entries) {
        insertEntry.run(
          txGroupId,
          paymentIdentity,
          entry.account.trim(),
          entry.direction,
          entry.amountMicroUsd,
          now,
          entry.note ?? null
        );
      }

      return {
        ok: true,
        paymentIdentity,
        txGroupId,
        entryCount: entries.length,
      };
    });

    return txn.immediate();
  }

  /**
   * Records a standalone balanced double-entry journal transaction (e.g. prepaid
   * credit consumption: DEBIT liability:prepaid_credits / CREDIT revenue:api_usage)
   * without requiring a new `payment_claims` row.
   */
  recordJournalEntry(input: RecordJournalEntryInput): RecordJournalEntryResult {
    const entries = input.entries;
    this.validateDoubleEntries(entries, "recordJournalEntry");

    const txGroupId = input.txGroupId?.trim() || crypto.randomUUID();
    const paymentIdentity =
      typeof input.paymentIdentity === "string" && input.paymentIdentity.trim().length > 0
        ? this.normalizeIdentity(input.paymentIdentity)
        : null;
    const defaultNote =
      typeof input.note === "string" && input.note.trim().length > 0 ? input.note.trim() : null;
    const now = new Date().toISOString();

    const insertEntry = this.db.prepare(
      `INSERT INTO ledger_entries (
        tx_group_id, payment_identity, account, direction, amount_micro_usd, created_at, note
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );

    const txn = this.db.transaction((): RecordJournalEntryResult => {
      for (const entry of entries) {
        insertEntry.run(
          txGroupId,
          paymentIdentity,
          entry.account.trim(),
          entry.direction,
          entry.amountMicroUsd,
          now,
          entry.note ?? defaultNote
        );
      }
      return {
        ok: true,
        txGroupId,
        entryCount: entries.length,
      };
    });

    return txn.immediate();
  }

  getReportDelivery(paymentIdentity: string): ReportDeliveryRecord | null {
    const norm = this.normalizeIdentity(paymentIdentity);
    if (!norm) return null;
    const row = this.db
      .prepare<[string], {
        payment_identity: string; tx_hash: string; tier: string; address: string;
        chain: string; payer: string; price_usd: number; delivered_at: string; report_json: string;
      }>("SELECT * FROM report_deliveries WHERE payment_identity = ?")
      .get(norm);
    if (!row) return null;
    return {
      paymentIdentity: row.payment_identity,
      txHash: row.tx_hash,
      tier: row.tier,
      address: row.address,
      chain: row.chain,
      payer: row.payer,
      priceUsd: row.price_usd,
      deliveredAt: row.delivered_at,
      report: JSON.parse(row.report_json) as unknown,
    };
  }

  /**
   * Persists a generated report bound to its payment identity. First write
   * wins (INSERT OR IGNORE): a retry returns the originally delivered
   * report, never a regenerated one. Returns the stored record.
   */
  saveReportDelivery(input: Omit<ReportDeliveryRecord, "paymentIdentity"> & { paymentIdentity: string }): ReportDeliveryRecord {
    const norm = this.normalizeIdentity(input.paymentIdentity);
    this.db.prepare(
      `INSERT OR IGNORE INTO report_deliveries
        (payment_identity, tx_hash, tier, address, chain, payer, price_usd, delivered_at, report_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(norm, input.txHash.toLowerCase(), input.tier, input.address.toLowerCase(),
      input.chain, input.payer, input.priceUsd, input.deliveredAt, JSON.stringify(input.report));
    const stored = this.getReportDelivery(norm);
    if (!stored) throw new Error(`[PaymentLedger] Failed to persist report delivery for ${norm}`);
    return stored;
  }

  abortClaim(paymentIdentity: string): boolean {
    const norm = this.normalizeIdentity(paymentIdentity);
    if (!norm) return false;
    const stmt = this.db.prepare<[string]>(
      "DELETE FROM payment_claims WHERE payment_identity = ? AND status = 'claimed'"
    );
    const info = stmt.run(norm);
    return info.changes > 0;
  }

  advanceReconciliationStage(paymentIdentity: string, stage: ReconciliationStage): boolean {
    const norm = this.normalizeIdentity(paymentIdentity);
    if (!norm) return false;
    if (!VALID_STAGES.has(stage)) {
      throw new Error(`[PaymentLedger] Invalid reconciliation stage: ${String(stage)}`);
    }
    const now = new Date().toISOString();
    const stmt = this.db.prepare<[string, string, string]>(
      "UPDATE payment_claims SET reconciliation_stage = ?, updated_at = ? WHERE payment_identity = ?"
    );
    const info = stmt.run(stage, now, norm);
    return info.changes > 0;
  }

  getClaim(paymentIdentity: string): PaymentClaimRecord | null {
    const norm = this.normalizeIdentity(paymentIdentity);
    if (!norm) return null;
    const row = this.db
      .prepare<[string], RawClaimRow>("SELECT * FROM payment_claims WHERE payment_identity = ?")
      .get(norm);
    return row ? mapClaimRow(row) : null;
  }

  isSettled(paymentIdentity: string): boolean {
    const claim = this.getClaim(paymentIdentity);
    return claim !== null && claim.status === "settled";
  }

  getEntriesForPayment(paymentIdentity: string): LedgerEntryRecord[] {
    const norm = this.normalizeIdentity(paymentIdentity);
    if (!norm) return [];
    const rows = this.db
      .prepare<[string], RawEntryRow>(
        "SELECT * FROM ledger_entries WHERE payment_identity = ? ORDER BY id ASC"
      )
      .all(norm);
    return rows.map(mapEntryRow);
  }

  seedLegacyClaim(input: {
    paymentIdentity: string;
    rail?: PaymentRail;
    purpose: PaymentPurpose;
    beneficiary: string;
    amountMicroUsd?: number;
    redeemedAt?: string;
    metadata?: Record<string, unknown>;
  }): boolean {
    const norm = this.normalizeIdentity(input.paymentIdentity);
    if (!norm) return false;
    const ts = input.redeemedAt || new Date().toISOString();
    const rail = input.rail ?? inferPaymentRail(norm);
    const amountMicroUsd = Math.max(0, Math.round(input.amountMicroUsd ?? 0));
    const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;

    const stmt = this.db.prepare(
      `INSERT OR IGNORE INTO payment_claims (
        payment_identity, rail, purpose, beneficiary, amount_micro_usd,
        status, reconciliation_stage, idempotency_key, created_at, updated_at, metadata_json
      ) VALUES (?, ?, ?, ?, ?, 'settled', 'dispute_window_closed', NULL, ?, ?, ?)`
    );
    const info = stmt.run(
      norm,
      rail,
      input.purpose,
      input.beneficiary,
      amountMicroUsd,
      ts,
      ts,
      metadataJson
    );
    return info.changes > 0;
  }

  migrateLegacyRedeemedJson(
    jsonPath: string,
    onCorruptJson?: (filePath: string, err: unknown) => void
  ): { migrated: number; backupPath: string | null } {
    if (!jsonPath || !existsSync(jsonPath)) {
      return { migrated: 0, backupPath: null };
    }

    const raw = readFileSync(jsonPath, "utf8");
    if (raw.trim().length === 0) {
      return { migrated: 0, backupPath: null };
    }

    // Fail-closed: always create pre-SQLite backup BEFORE parsing/importing
    const backupPath = `${jsonPath}.pre-sqlite-backup.${Date.now()}`;
    try {
      copyFileSync(jsonPath, backupPath);
    } catch (err) {
      console.error(
        `[CRITICAL][PaymentLedger] Failed to create pre-SQLite backup of ${jsonPath} at ${backupPath}:`,
        err
      );
      throw new Error(
        `[PaymentLedger] Fail-closed: unable to create pre-SQLite backup at ${backupPath}: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    let parsed: {
      records?: Record<
        string,
        {
          txHash?: string;
          purpose?: string;
          redeemedAt?: string;
          beneficiary?: string;
          amountMicroUsd?: number;
        }
      >;
      redeemedTxHashes?: string[];
    };
    try {
      const json = JSON.parse(raw) as unknown;
      if (!json || typeof json !== "object" || Array.isArray(json)) {
        throw new Error("Legacy redeemed JSON root is not an object");
      }
      parsed = json as typeof parsed;
    } catch (err) {
      if (onCorruptJson) {
        onCorruptJson(jsonPath, err);
        return { migrated: 0, backupPath };
      }
      throw new Error(
        `[PaymentLedger] Legacy redeemed JSON at ${jsonPath} is corrupt (backup at ${backupPath}): ${err instanceof Error ? err.message : String(err)}`
      );
    }

    const insertLegacy = this.db.prepare(
      `INSERT OR IGNORE INTO payment_claims (
        payment_identity, rail, purpose, beneficiary, amount_micro_usd,
        status, reconciliation_stage, idempotency_key, created_at, updated_at, metadata_json
      ) VALUES (?, ?, ?, ?, ?, 'settled', 'dispute_window_closed', NULL, ?, ?, ?)`
    );

    const txn = this.db.transaction((): number => {
      let migrated = 0;

      if (parsed.records && typeof parsed.records === "object") {
        for (const [key, rec] of Object.entries(parsed.records)) {
          if (!rec || typeof rec !== "object") continue;
          const rawId = typeof rec.txHash === "string" && rec.txHash.trim() ? rec.txHash : key;
          const identity = toCanonicalPaymentIdentity(rawId);
          if (!identity) continue;
          const rail = inferPaymentRail(identity);
          const purpose: PaymentPurpose =
            rec.purpose === "telegram-pro"
              ? "telegram-pro"
              : rec.purpose === "api_call"
                ? "api_call"
                : "credits";
          const beneficiary = String(rec.beneficiary ?? "legacy");
          const redeemedAt =
            typeof rec.redeemedAt === "string" && rec.redeemedAt.trim()
              ? rec.redeemedAt
              : new Date().toISOString();
          const amountMicroUsd =
            typeof rec.amountMicroUsd === "number" && Number.isFinite(rec.amountMicroUsd)
              ? Math.max(0, Math.round(rec.amountMicroUsd))
              : 0;
          const info = insertLegacy.run(
            identity,
            rail,
            purpose,
            beneficiary,
            amountMicroUsd,
            redeemedAt,
            redeemedAt,
            JSON.stringify({ migratedFrom: jsonPath, legacyKey: key })
          );
          migrated += info.changes;
        }
      }

      if (Array.isArray(parsed.redeemedTxHashes)) {
        for (const h of parsed.redeemedTxHashes) {
          if (typeof h !== "string" || !h.trim()) continue;
          const identity = toCanonicalPaymentIdentity(h);
          const rail = inferPaymentRail(identity);
          const now = new Date().toISOString();
          const info = insertLegacy.run(
            identity,
            rail,
            "credits",
            "legacy",
            0,
            now,
            now,
            JSON.stringify({ migratedFrom: jsonPath, legacyKey: h })
          );
          migrated += info.changes;
        }
      }

      return migrated;
    });

    const migrated = txn.immediate();
    return { migrated, backupPath };
  }

  getReconciliationReport(): ReconciliationReport {
    const totalsRow = this.db
      .prepare<
        [],
        { total_debits: number | null; total_credits: number | null }
      >(
        `SELECT
          SUM(CASE WHEN direction = 'DEBIT' THEN amount_micro_usd ELSE 0 END) AS total_debits,
          SUM(CASE WHEN direction = 'CREDIT' THEN amount_micro_usd ELSE 0 END) AS total_credits
         FROM ledger_entries`
      )
      .get();

    const totalDebitsMicroUsd = Number(totalsRow?.total_debits ?? 0);
    const totalCreditsMicroUsd = Number(totalsRow?.total_credits ?? 0);

    const claimsCountRow = this.db
      .prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM payment_claims")
      .get();
    const totalClaims = Number(claimsCountRow?.cnt ?? 0);

    const byStage: ReconciliationReport["byStage"] = {
      authorized: { count: 0, amountMicroUsd: 0 },
      payout: { count: 0, amountMicroUsd: 0 },
      dispute_window_closed: { count: 0, amountMicroUsd: 0 },
    };

    const stageRows = this.db
      .prepare<[], { reconciliation_stage: string; cnt: number; total_amount: number | null }>(
        `SELECT reconciliation_stage, COUNT(*) AS cnt, SUM(amount_micro_usd) AS total_amount
         FROM payment_claims
         GROUP BY reconciliation_stage`
      )
      .all();

    for (const row of stageRows) {
      if (
        row.reconciliation_stage === "authorized" ||
        row.reconciliation_stage === "payout" ||
        row.reconciliation_stage === "dispute_window_closed"
      ) {
        byStage[row.reconciliation_stage] = {
          count: Number(row.cnt ?? 0),
          amountMicroUsd: Number(row.total_amount ?? 0),
        };
      }
    }

    const byRail: Record<string, ReconciliationStageSummary> = {};
    const railRows = this.db
      .prepare<[], { rail: string; cnt: number; total_amount: number | null }>(
        `SELECT rail, COUNT(*) AS cnt, SUM(amount_micro_usd) AS total_amount
         FROM payment_claims
         GROUP BY rail`
      )
      .all();

    for (const row of railRows) {
      byRail[row.rail] = {
        count: Number(row.cnt ?? 0),
        amountMicroUsd: Number(row.total_amount ?? 0),
      };
    }

    const byAccount: Record<string, ReconciliationAccountSummary> = {};
    const accountRows = this.db
      .prepare<
        [],
        { account: string; debits: number | null; credits: number | null }
      >(
        `SELECT
          account,
          SUM(CASE WHEN direction = 'DEBIT' THEN amount_micro_usd ELSE 0 END) AS debits,
          SUM(CASE WHEN direction = 'CREDIT' THEN amount_micro_usd ELSE 0 END) AS credits
         FROM ledger_entries
         GROUP BY account
         ORDER BY account ASC`
      )
      .all();

    for (const row of accountRows) {
      const debitsMicroUsd = Number(row.debits ?? 0);
      const creditsMicroUsd = Number(row.credits ?? 0);
      byAccount[row.account] = {
        debitsMicroUsd,
        creditsMicroUsd,
        netMicroUsd: debitsMicroUsd - creditsMicroUsd,
      };
    }

    return {
      balanced: totalDebitsMicroUsd === totalCreditsMicroUsd,
      totalDebitsMicroUsd,
      totalCreditsMicroUsd,
      totalClaims,
      byStage,
      byRail,
      byAccount,
    };
  }

  close(): void {
    if (this.db.open) {
      this.db.close();
    }
  }
}
