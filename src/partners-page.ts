import { buildAdminPitchMessage } from "./telegram-group.js";
import { renderShell } from "./web.js";

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/**
 * Unified partner revshare page (/partners) — one page, two audiences:
 *  1) Telegram group admins: free in-group detective bot, group code via
 *     /partner, 30% rising to 40% (10+ paid reports/mo) / 50% (25+).
 *  2) Launchpads, buy bots and token tools: embed a BaseGuard evidence
 *     summary (link/badge, preview API, or MCP/x402) at 30/40/50% by
 *     integration depth.
 * Attribution rides ?ref=<code> (legacy ?src= also accepted) through the
 * report checkout into the payment-ledger metadata. Terms here are the
 * public offer summary; rate + payout wallet are confirmed by email.
 */
export const PARTNER_REVSHARE_TIERS = [
  {
    id: "link",
    label: "Link / badge",
    pct: 30,
    detail:
      "Add a “Check with BaseGuard” link or badge on token pages, launch pages or bot messages. We run the preview, payment, report delivery and support.",
  },
  {
    id: "embed",
    label: "Embedded evidence summary",
    pct: 40,
    detail:
      "Show the headline verdict and evidence summary inside your own UI via the preview API, MCP tools or x402 endpoints, with the full $29/$79 report as the upsell.",
  },
  {
    id: "volume",
    label: "High-volume / co-marketing",
    pct: 50,
    detail:
      "For partners who bring sustained report volume or an exclusive placement plus co-marketing. Agreed in writing before launch; reviewed as volume grows.",
  },
] as const;

export const PARTNER_CONTACT_EMAIL = "support@baseguard.xyz";

export function partnerMailtoUrl(): string {
  const subject = "Partner revshare — [your product]";
  const body = [
    "Hi BaseGuard,",
    "",
    "Product / bot / launchpad / Telegram group:",
    "Attribution code if you have one (send /partner in your group): tg_",
    "Website or Telegram:",
    "Where the check would appear (token page / buy alert / other):",
    "Rough monthly token-page views or alerts:",
    "Preferred integration (link/badge, embedded API, MCP/x402):",
    "USDC payout wallet (Base):",
    "",
    "Please send my partner code and confirm the revshare rate.",
  ].join("\n");
  return `mailto:${PARTNER_CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

export function renderPartnersHtml(config: { publicBaseUrl: string; network?: string }): string {
  const tierCards = PARTNER_REVSHARE_TIERS.map(
    (tier) => `
      <section class="card${tier.id === "embed" ? " card-featured" : ""}">
        <span class="cat-tag">${tier.label}</span>
        <div class="price">${tier.pct}% <small>revshare</small></div>
        <p class="muted">${tier.detail}</p>
      </section>`
  ).join("\n");

  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Partner Program</span>
      <h1>Put an evidence-backed risk check in your group or product — <em>and earn 30–50% of every report</em></h1>
      <p class="lead">BaseGuard's detective engine checks a Base token contract and returns a headline verdict with the evidence behind it: authority flags, LP-lock scoring, holder/deployer ownership graph, canonical-token lookalike check and an evidence chain. Your users start with a free preview, then buy the full Snapshot ($29) or Ed25519-signed Report ($79) in USDC. You keep the distribution; we run the engine, payments, delivery and support — and share the revenue.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>30–50%</b> revenue share</span>
        <span class="trust-badge"><b>$0</b> upfront</span>
        <span class="trust-badge"><b>USDC</b> monthly payout</span>
        <span class="trust-badge"><b>1 email</b> to start</span>
      </div>
    </section>

    <div class="grid">
      <section class="card">
        <span class="cat-tag">Launchpads</span>
        <h3>A check on every launch page</h3>
        <p class="muted">Honeypot and authority status next to each new token, before your users ape in — and a signed report token teams can buy to show their work.</p>
      </section>
      <section class="card">
        <span class="cat-tag">Buy bots &amp; alert bots</span>
        <h3>Evidence inside the alert</h3>
        <p class="muted">Attach the headline verdict and top findings to buy alerts and group messages, with the full report one tap away when a token looks off.</p>
      </section>
      <section class="card">
        <span class="cat-tag">Token tools &amp; agents</span>
        <h3>API, MCP and x402 native</h3>
        <p class="muted">Call the same checks from your dashboard, scanner or agent over REST, Remote MCP tools or pay-per-call x402 — no new billing system to build.</p>
      </section>
    </div>

    <section class="card card-featured">
      <span class="cat-tag">What you embed</span>
      <h3>Three integration depths, one partner code</h3>
      <p class="muted"><b>1. Link / badge.</b> One anchor tag with your partner code. The free preview and checkout live on <a href="/report">baseguard.xyz/report</a>; your code is carried through checkout so the sale is attributed to you.</p>
      <pre>&lt;a href="${config.publicBaseUrl}/report?ref=YOUR_PARTNER_CODE"&gt;Check this token with BaseGuard&lt;/a&gt;</pre>
      <p class="muted"><b>2. Embedded evidence summary.</b> Call <code>POST /api/v1/report/preview</code> for the headline findings and render them in your own UI, then deep-link to the full report with your code. No API key needed for the preview.</p>
      <p class="muted"><b>3. MCP / x402.</b> For agent-native products, use the Remote MCP tools or pay-per-call x402 endpoints in the <a href="/directory">catalog</a> and offer the signed report as the paid upgrade.</p>
      <p class="muted">Every claim in a report cites its evidence and the score stays rule-based — the AI layer only narrates what the engine found. Reports are informational security data: no custody, no trade execution, no profit guarantee, no personalized investment advice, and never a “safe token” certification.</p>
    </section>

    
    <section class="card card-featured" id="telegram-groups">
      <span class="cat-tag">Telegram group admins</span>
      <h3>Free detective bot in your group — live in about a minute</h3>
      <p class="muted">Members paste a Base contract address, <a href="https://t.me/BaseGuardRadarBot?startgroup=true" target="_blank" rel="noopener">@BaseGuardRadarBot</a> replies with a free verdict plus the top evidence (honeypot, authority, LP-lock, lookalike checks). The full evidence-chain report sells on the web for $29 / $79 — payment happens on this website in USDC, never inside Telegram — and your group earns a share of every sale its link brings in.</p>
      <p class="muted">1. Add the bot to your group.<br>
      2. Make the bot an admin, or disable its privacy mode in BotFather — otherwise Telegram does not show it ordinary group messages, so posted addresses never reach it. Explicit <code>/scan 0x...</code> commands work either way.<br>
      3. Send <code>/partner</code> in the group: the bot replies with your group's attribution code and revenue-share link (<code>${config.publicBaseUrl}/report?ref=tg_…</code>).<br>
      4. Claim the code by email (button below) with your group link and Base USDC payout wallet, so payouts go to the real admin. Only claimed codes are paid.</p>
      <p class="muted">Group rate: <b>30%</b> standard · <b>40%</b> in any month with 10+ paid reports from your group · <b>50%</b> at 25+. Spam controls are built in: per-group and per-user rate limits, the same address is answered at most once per 10 minutes, and <code>/quiet on</code> (admins only) switches the bot to silent mode where it only answers explicit <code>/scan</code> commands. No ads, no unsolicited messages.</p>
      <p class="muted">Ready-to-send pitch for a group admin:</p>
      <pre id="pitch" style="white-space:pre-wrap;word-break:break-word;">${escapeHtml(buildAdminPitchMessage(config.publicBaseUrl))}</pre>
      <button id="copyPitch" type="button">Copy message</button>
      <script>
        document.getElementById("copyPitch").onclick = async () => {
          try { await navigator.clipboard.writeText(document.getElementById("pitch").textContent); document.getElementById("copyPitch").textContent = "Copied"; }
          catch (e) { document.getElementById("copyPitch").textContent = "Select and copy manually"; }
        };
      </script>
    </section>

    <div class="grid">
${tierCards}
    </div>

    <section class="card">
      <span class="cat-tag">Revshare terms</span>
      <h3>Plain terms, confirmed by email before you launch</h3>
      <table>
        <tr><th>Item</th><th>Terms</th></tr>
        <tr><td>Rate</td><td>30% link/badge · 40% embedded evidence summary · 50% high-volume / exclusive co-marketing, agreed in writing.</td></tr>
        <tr><td>Revenue base</td><td>Net USDC actually collected for Snapshot ($29) and Signed Report ($79) sales attributed to your partner code, excluding refunds, reversals and payment-network fees. Example: a $79 signed report at 40% pays you $31.60; a $29 snapshot at 30% pays $8.70.</td></tr>
        <tr><td>Attribution</td><td>Your <code>ref</code> partner code (legacy <code>src</code> also accepted) on the link or deep-link, carried through checkout and recorded with the payment transaction hash.</td></tr>
        <tr><td>Payout</td><td>Monthly in USDC on Base to your payout wallet (manual payout, 14-day hold for refunds; self-purchases and refunded sales do not count), with a statement listing each attributed sale and transaction hash. Balances under $25 roll over to the next month.</td></tr>
        <tr><td>Cost &amp; lock-in</td><td>No upfront fee, no minimum volume, no exclusivity unless we agree one for the 50% tier. Either side can end the partnership; revshare already accrued is still paid out.</td></tr>
        <tr><td>Honest presentation</td><td>Present BaseGuard as an evidence-backed risk check, not as a guarantee, endorsement or “verified safe” badge. We can pause a partner code that misrepresents the reports.</td></tr>
      </table>
      <p class="muted">This page is the public offer summary. Your rate, partner code and payout wallet are confirmed in writing by email before launch, and that confirmation is the binding agreement.</p>
    </section>

    <div class="flow-grid">
      <section class="flow-step"><div class="flow-num">Step 1</div><h3>Email us</h3><p class="muted">One email with your product, where the check would appear, and your payout wallet.</p></section>
      <section class="flow-step"><div class="flow-num">Step 2</div><h3>Get your code</h3><p class="muted">We reply with your partner code, confirmed rate and the exact snippet or API calls for your surface.</p></section>
      <section class="flow-step"><div class="flow-num">Step 3</div><h3>Embed</h3><p class="muted">Link, badge, embedded summary or MCP/x402 — most partners ship the link the same day.</p></section>
      <section class="flow-step"><div class="flow-num">Step 4</div><h3>Get paid</h3><p class="muted">Monthly USDC payout with a per-sale statement you can verify on-chain.</p></section>
    </div>

    <section class="card card-featured">
      <span class="cat-tag">Start now</span>
      <h3>One email is the whole application</h3>
      <p class="muted">Tell us what you run and where the check would sit. We reply with your partner code and confirmed revshare rate — no forms, no sales call required.</p>
      <p><a href="${partnerMailtoUrl()}"><button type="button">Email ${PARTNER_CONTACT_EMAIL}</button></a></p>
    </section>
    <style>
      @media (max-width: 640px) {
        .page-wrap { padding: 0 16px 64px; }
        .card button { width: 100%; }
        table { font-size: 0.82rem; }
        th, td { padding: 10px 8px; }
      }
    </style>
`;

  return renderShell({
    title: "Partners — Telegram Groups & Products Earn 30–50% Revshare | BaseGuard",
    description:
      "Launchpads, buy bots and token tools: embed BaseGuard's evidence-backed token risk check (free preview, $29 Snapshot, $79 signed report) and earn 30–50% revenue share, paid monthly in USDC. One email to start.",
    canonicalUrl: `${config.publicBaseUrl}/partners`,
    baseUrl: config.publicBaseUrl,
    network: config.network ?? "base",
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "WebPage",
        name: "BaseGuard Partner Program",
        url: `${config.publicBaseUrl}/partners`,
        description:
          "Embed an evidence-backed Base token risk check in a launchpad, buy bot or token tool and earn 30-50% of net report revenue, paid monthly in USDC.",
      },
    ],
    bodyHtml,
  });
}
