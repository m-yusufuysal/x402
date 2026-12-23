/**
 * Pinned settlement wallets (payTo integrity).
 *
 * The EVM and Solana payTo addresses are pinned in source code. If the
 * runtime environment is tampered with (e.g. a compromised Railway variable
 * pointing payments at an attacker's wallet), the server refuses to start
 * on mainnet instead of silently redirecting customer payments.
 *
 * Rotating a wallet is therefore a deliberate code change + PR review,
 * never an env-only change.
 */
export const PINNED_EVM_PAY_TO = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
export const PINNED_SOLANA_PAY_TO = "Dh8LkoTfsFDvZBHhknzSDEWmPNddzXrnFmLmvpJeidKz";
/** TRON mainnet treasury for TRC-20 USDT (Trust Wallet, Base58Check; hex 4103d5db495bee6b315e34212d1e8c5cd43f02a8a1). */
export const PINNED_TRON_PAY_TO = "TAKVDehJmYpzLeseBbX1UtmmYGkAu63Y3u";

export interface PayToPinCheck {
  ok: boolean;
  mismatches: string[];
}

export function checkPinnedPayTo(input: {
  evmPayTo?: string | null;
  solanaPayTo?: string | null;
  tronPayTo?: string | null;
  env?: NodeJS.ProcessEnv;
}): PayToPinCheck {
  const mismatches: string[] = [];
  const evm = (input.evmPayTo ?? "").trim();
  if (evm && evm.toLowerCase() !== PINNED_EVM_PAY_TO.toLowerCase()) {
    mismatches.push(`EVM payTo ${evm} does not match pinned ${PINNED_EVM_PAY_TO}`);
  }
  const solCandidates = [
    input.solanaPayTo,
    input.env?.SOLANA_PAY_TO,
    input.env?.X402_SOLANA_PAY_TO,
  ];
  for (const raw of solCandidates) {
    const sol = (raw ?? "").trim();
    if (sol && sol !== PINNED_SOLANA_PAY_TO) {
      mismatches.push(`Solana payTo ${sol} does not match pinned ${PINNED_SOLANA_PAY_TO}`);
    }
  }
  const tronCandidates = [input.tronPayTo, input.env?.TRON_PAY_TO, input.env?.X402_TRON_PAY_TO];
  for (const raw of tronCandidates) {
    const tron = (raw ?? "").trim();
    // Base58Check is case-sensitive: exact match only.
    if (tron && tron !== PINNED_TRON_PAY_TO) {
      mismatches.push(`TRON payTo ${tron} does not match pinned ${PINNED_TRON_PAY_TO}`);
    }
  }
  return { ok: mismatches.length === 0, mismatches: [...new Set(mismatches)] };
}

/** Fail-closed: log an alarm and throw so payments are never accepted. */
export function assertPinnedPayTo(input: {
  evmPayTo?: string | null;
  solanaPayTo?: string | null;
  tronPayTo?: string | null;
  env?: NodeJS.ProcessEnv;
}): void {
  const check = checkPinnedPayTo(input);
  if (!check.ok) {
    const message =
      `[SECURITY-ALARM] payTo pin mismatch — refusing to start / accept payments. ` +
      check.mismatches.join("; ") +
      `. If this rotation is intentional, change the pinned constants in src/payto-pin.ts via reviewed PR.`;
    console.error(message);
    throw new Error(message);
  }
}

/** Resolve the TRON settlement address: config value or the pinned wallet. */
export function resolveTronPayTo(configured?: string | null): string {
  return (configured ?? "").trim() || PINNED_TRON_PAY_TO;
}

/** Resolve the Solana settlement address: config value or the pinned wallet. */
export function resolveSolanaPayTo(configured?: string | null): string {
  return (configured ?? "").trim() || PINNED_SOLANA_PAY_TO;
}
