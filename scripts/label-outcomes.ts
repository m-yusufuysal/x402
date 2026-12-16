/**
 * Daily outcome-labeling cron entrypoint.
 *
 * Production mode (default): POSTs to the deployed admin endpoint so labels
 * attach to the production ledger volume:
 *   BASEGUARD_URL=https://baseguard.xyz ADMIN_API_KEY=... npm run label-outcomes
 *
 * Local mode (--local): runs the labeler against the local ledger file
 * (BASEGUARD_SCORE_LEDGER_PATH or the default persistent path). Only use
 * this where that file is the real ledger; two writers on one file will race.
 */
import { createScoreLedger } from "../src/ledger.js";
import { runOutcomeLabeling } from "../src/outcome-labeler.js";

async function main(): Promise<void> {
  if (process.argv.includes("--local")) {
    const report = await runOutcomeLabeling(createScoreLedger());
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  const baseUrl = (process.env.BASEGUARD_URL || "https://baseguard.xyz").replace(/\/$/, "");
  const adminKey = (process.env.ADMIN_API_KEY || "").trim();
  if (!adminKey) {
    console.error("ADMIN_API_KEY is required (or pass --local for a local ledger file).");
    process.exit(2);
  }
  const res = await fetch(`${baseUrl}/api/v1/ledger/label-outcomes`, {
    method: "POST",
    headers: { "x-admin-key": adminKey, Accept: "application/json" },
  });
  const body = await res.text();
  console.log(`HTTP ${res.status} ${body}`);
  if (!res.ok) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
