/**
 * Public trust & verification signals.
 *
 * Third-party verification strip shown on the landing page (/) and the Agent Wall (/wall),
 * plus the transparent on-chain proof block for the Agent Wall.
 *
 * Deliberately links only to BaseGuard's own brand listings and public on-chain records —
 * no personal accounts.
 */

export const X402ROUTE_BADGE_URL = "https://x402route.com/badge/baseguard.xyz.svg";
export const X402ROUTE_STATUS_URL = "https://x402route.com/status/baseguard.xyz";
export const X402SCAN_SERVER_URL = "https://www.x402scan.com/server/8293a3eb-60f0-4a81-9045-d9138cc116b1";
export const AGENT_ECONOMY_PAGE_URL = "https://agenteconomy.report/s/baseguard.xyz?via=badge";
export const AGENT_ECONOMY_RATING_BADGE_URL = "https://agenteconomy.report/s/baseguard.xyz.svg";
export const AGENT_ECONOMY_VERIFIED_BADGE_URL = "https://agenteconomy.report/s/baseguard.xyz.verified.svg";
export const NPM_AGENTKIT_URL = "https://www.npmjs.com/package/@baseguard1324/agentkit-actions";
export const SUPPORT_EMAIL = "support@baseguard.xyz";

/** Pinned Base USDC receiving wallet (display only; the pin itself lives in payto-pin.ts). */
export const WALL_RECEIVING_WALLET = "0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5";
export const WALL_RECEIVING_WALLET_BASESCAN = `https://basescan.org/address/${WALL_RECEIVING_WALLET}`;
/** Laso Finance's verified Agent Wall purchase (5x5 block, claimed 2026-12-22). */
export const LASO_WALL_PURCHASE_TX = "0x522db9ede89b058e8b66dac3edda1dd537bf90ef33827f02749ca80995faa165";
export const LASO_WALL_PURCHASE_BASESCAN = `https://basescan.org/tx/${LASO_WALL_PURCHASE_TX}`;

export const TRUST_SIGNALS_CSS = `
    .bg-verify{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;margin:18px 0 22px;padding:10px 14px;border:1px solid var(--border);border-radius:10px;background:rgba(13,34,26,0.55);font-family:var(--font-mono);font-size:.74rem;color:var(--mint-cream)}
    .bg-verify-label{color:var(--caramel-gold);font-weight:700;letter-spacing:.06em;text-transform:uppercase;font-size:.66rem;margin-right:4px}
    .bg-verify a{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;border:1px solid var(--border);background:rgba(17,43,33,0.8);color:var(--mint-cream);text-decoration:none;line-height:1.2}
    .bg-verify a:hover{border-color:var(--matrix-glow);color:#fff}
    .bg-verify a b{color:var(--matrix-glow);font-weight:700}
    .bg-verify .bg-verify-badge{padding:2px 4px;background:transparent;border-color:transparent}
    .bg-verify .bg-verify-badge img{display:block;height:28px;width:auto;max-width:100%}
    .bg-onchain{margin:12px 0 0;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:rgba(13,34,26,0.55);font-size:.76rem;line-height:1.5;color:var(--mint-cream)}
    .bg-onchain b{color:#fff}
    .bg-onchain ul{list-style:none;margin:6px 0 0;padding:0;display:grid;gap:4px}
    .bg-onchain a{color:var(--caramel-gold);text-decoration:underline;text-underline-offset:2px;word-break:break-all}
    .bg-onchain code{font-size:.72rem}
`;

/** Third-party verification strip. `id` keeps markup unique if rendered twice on a page. */
export function renderVerificationStripHtml(id = "verify"): string {
  return `<aside class="bg-verify" id="${id}" aria-label="Independent verification and contact">
        <span class="bg-verify-label">Verified &amp; reachable</span>
        <a class="bg-verify-badge" href="${X402ROUTE_STATUS_URL}" target="_blank" rel="noopener" title="x402route: Verified Live status for baseguard.xyz">
          <img src="${X402ROUTE_BADGE_URL}" alt="x402route: Verified Live" height="28" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="this.hidden=true;var f=this.nextElementSibling;if(f)f.hidden=false;">
          <span hidden><b>&#10003;</b> x402route: Verified Live</span>
        </a>
        <a class="bg-verify-badge" href="${AGENT_ECONOMY_PAGE_URL}" target="_blank" rel="noopener" title="Agent Economy Report: Verified Owner & Trust Rating for baseguard.xyz">
          <img src="${AGENT_ECONOMY_VERIFIED_BADGE_URL}" alt="Agent Economy Report: Verified Owner" height="24" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="this.hidden=true;var f=this.nextElementSibling;if(f)f.hidden=false;">
          <span hidden><b>&#10003;</b> Agent Economy Verified Owner</span>
        </a>
        <a href="${X402SCAN_SERVER_URL}" target="_blank" rel="noopener"><b>&#10003;</b> x402scan Verified Directory</a>
        <a href="${NPM_AGENTKIT_URL}" target="_blank" rel="noopener"><b>&#10003;</b> Official npm packages</a>
        <a href="mailto:${SUPPORT_EMAIL}"><b>&#9993;</b> ${SUPPORT_EMAIL}</a>
      </aside>`;
}

/** Transparent on-chain proof for the Agent Wall. */
export function renderWallOnchainProofHtml(): string {
  return `<div class="bg-onchain" id="wall-onchain-proof">
          <b>No wallet connect &middot; No signatures.</b> You send a normal USDC or USDT transfer yourself from any wallet or exchange; BaseGuard never asks you to connect or sign.
          <ul>
            <li>Receiving wallet on Base: <a href="${WALL_RECEIVING_WALLET_BASESCAN}" target="_blank" rel="noopener"><code>${WALL_RECEIVING_WALLET}</code> (view on BaseScan &#8599;)</a></li>
          </ul>
        </div>`;
}
