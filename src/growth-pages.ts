import { renderShell } from "./web.js";

/**
 * Growth surfaces (2026-12-19 max upgrade):
 * - /audit-mcp   MCP/x402 payment-flow audit, $499-$1,499 fixed price
 * - /brand-watch brand impersonation / phishing monitoring, $149-$299/mo
 * - /telegram    Telegram group bot landing (measurable, ?src= attribution)
 * - /x           X landing (@baseguardx)
 * All pages use the site shell and carry Product/Service + FAQ JSON-LD.
 * Honesty rules: no accuracy claim (calibration 0/457), no custody,
 * no trade execution, scores labeled uncalibrated where mentioned.
 */

const SUPPORT = "support@baseguard.xyz";

function serviceJsonLd(baseUrl: string, path: string, name: string, description: string, price: string) {
  return [
    {
      "@context": "https://schema.org",
      "@type": "Service",
      name,
      description,
      url: `${baseUrl}${path}`,
      provider: { "@type": "Organization", name: "BaseGuard", url: baseUrl, email: SUPPORT },
      offers: { "@type": "Offer", priceCurrency: "USD", price, availability: "https://schema.org/InStock" },
    },
    {
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: [
        {
          "@type": "Question",
          name: "How is payment handled?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "USDC on Base (or another supported network by agreement). No custody: BaseGuard never holds client funds or keys.",
          },
        },
        {
          "@type": "Question",
          name: "Does BaseGuard certify safety?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "No. Deliverables are evidence-linked findings and signed reports. Risk scores are an uncalibrated rule rubric until the labeled-outcome sample exists; a clean result is not a safety certification.",
          },
        },
      ],
    },
  ];
}

export function renderAuditMcpHtml(baseUrl: string): string {
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">MCP / x402 Audit</span>
      <h1>Payment-flow audit for <em>MCP servers and x402 APIs</em></h1>
      <p class="lead">A fixed-price, evidence-linked audit of how your MCP server or x402 API charges agents: 402 schema correctness, fail-closed behavior on bad input, double-charge and replay paths, catalog metadata quality, and receipt verifiability. Built by the team that runs 66 paid x402 endpoints and 42 MCP tools in production.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>$499-$1,499</b> fixed price</span>
        <span class="trust-badge"><b>Signed</b> report</span>
        <span class="trust-badge"><b>Retest</b> included</span>
        <span class="trust-badge"><b>No keys</b> requested</span>
      </div>
    </section>
    <div class="grid">
      <section class="card">
        <span class="cat-tag">Self-serve first</span>
        <div class="price">$0.25 <small>USDC / call</small></div>
        <h3>MCP security evaluation API</h3>
        <p class="muted">Automated grade of a public MCP/x402 endpoint: TLS/HSTS/CSP, discovery files, tool schema quality, fail-closed payment posture. Start here; escalate to the fixed-price audit for payment-flow depth.</p>
        <p><a href="/llms.txt">API reference (llms.txt)</a> · <code>POST /api/v1/mcp-security-eval</code></p>
      </section>
      <section class="card card-featured">
        <span class="cat-tag">Fixed-price audit</span>
        <div class="price">$499-$1,499 <small>USDC</small></div>
        <h3>Payment-flow audit + signed report</h3>
        <p class="muted">Scope agreed in writing before payment: 402 response schema, charge-on-error behavior, idempotency and replay, facilitator settlement checks, Bazaar/catalog metadata, receipt signing and verification. Findings cite reproducible requests; the report is Ed25519-signed and verifiable at <a href="/verify">/verify</a>. One retest of fixed findings included.</p>
        <p><a href="mailto:${SUPPORT}?subject=MCP%2Fx402%20payment-flow%20audit">Request scope &amp; quote — ${SUPPORT}</a></p>
      </section>
      <section class="card">
        <span class="cat-tag">Boundaries</span>
        <h3>What this is not</h3>
        <p class="muted">No custody, no key handling, no unauthorized testing: audits run against endpoints you own or authorize in writing, using public requests and your own test payments. A clean audit is evidence about the tested paths, not a safety certification.</p>
      </section>
    </div>
    <p class="muted">Related: <a href="/verified">Verified seller revenue</a> · <a href="/report">Token risk report</a> · <a href="/spec">Spec library</a></p>`;
  return renderShell({
    title: "MCP / x402 Payment-Flow Audit — BaseGuard",
    description: "Fixed-price $499-$1,499 audit of MCP server and x402 API payment flows: 402 schema, fail-closed charging, replay, catalog metadata, signed report with retest.",
    canonicalUrl: `${baseUrl}/audit-mcp`,
    baseUrl,
    network: "base",
    jsonLd: serviceJsonLd(baseUrl, "/audit-mcp", "MCP / x402 Payment-Flow Audit", "Fixed-price audit of MCP server and x402 API payment flows with signed report and retest.", "499"),
    bodyHtml,
  });
}

export function renderBrandWatchHtml(baseUrl: string): string {
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Brand Watch</span>
      <h1>Impersonation &amp; phishing monitoring for <em>crypto brands</em></h1>
      <p class="lead">Lookalike domains, fake token contracts and drainer pages that borrow your name — monitored continuously, reported with evidence, and packaged for takedown. The same lookalike detection that runs inside every BaseGuard token report, pointed at your brand.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>$149-$299</b> / month</span>
        <span class="trust-badge"><b>Evidence</b> packs</span>
        <span class="trust-badge"><b>$79</b> takedown pack</span>
        <span class="trust-badge"><b>Read-only</b> monitoring</span>
      </div>
    </section>
    <div class="grid">
      <section class="card card-featured">
        <span class="cat-tag">Monitoring</span>
        <div class="price">$149-$299 <small>USDC / month</small></div>
        <h3>Brand impersonation watch</h3>
        <p class="muted">Watchlist of your domains, token contracts and social handles. Alerts on lookalike domains, homograph variants, fake contracts using your symbol/name, and drainer-script pages. Each alert carries the evidence chain (DNS, certificate, contract and page signals), not just a screenshot.</p>
        <p><a href="mailto:${SUPPORT}?subject=Brand%20Watch%20monitoring">Start monitoring — ${SUPPORT}</a></p>
      </section>
      <section class="card">
        <span class="cat-tag">Takedown pack</span>
        <div class="price">$79 <small>USDC</small></div>
        <h3>Signed evidence pack</h3>
        <p class="muted">A signed, timestamped evidence bundle for a registrar, host or platform abuse desk: what impersonates you, where, and the on-chain/page proof. Evidence only — BaseGuard does not file legal claims on your behalf.</p>
      </section>
      <section class="card">
        <span class="cat-tag">Self-serve checks</span>
        <h3>Check a URL or domain now</h3>
        <p class="muted">Pay-per-call phishing URL check ($0.005) and domain intelligence ($0.015) via x402, no API key. See <a href="/llms.txt">llms.txt</a> for endpoints.</p>
      </section>
    </div>
    <p class="muted">Related: <a href="/alerts">Canary alerts</a> · <a href="/report">Token risk report</a> · <a href="/audit-mcp">MCP audit</a></p>`;
  return renderShell({
    title: "Brand Watch — Impersonation & Phishing Monitoring — BaseGuard",
    description: "$149-$299/mo monitoring for lookalike domains, fake token contracts and drainer pages impersonating your crypto brand, with signed evidence packs for takedown.",
    canonicalUrl: `${baseUrl}/brand-watch`,
    baseUrl,
    network: "base",
    jsonLd: serviceJsonLd(baseUrl, "/brand-watch", "Brand Watch Impersonation Monitoring", "Monitoring for lookalike domains, fake token contracts and drainer pages impersonating a crypto brand.", "149"),
    bodyHtml,
  });
}

export function renderTelegramHtml(baseUrl: string): string {
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Telegram</span>
      <h1>Token risk checks inside <em>your Telegram group</em></h1>
      <p class="lead">Add the BaseGuard bot to a group: paste a contract address and get a free detective summary — verdict plus the top evidence — with the full signed report one tap away. Group admins earn 30-50% revenue share on reports bought through their group.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>Free</b> group scans</span>
        <span class="trust-badge"><b>30-50%</b> admin revshare</span>
        <span class="trust-badge"><b>No in-bot</b> USDC sales</span>
      </div>
    </section>
    <div class="grid">
      <section class="card card-featured">
        <span class="cat-tag">Bot</span>
        <h3>@BaseGuardRadarBot</h3>
        <p class="muted">Open the bot, add it to your group, and make it an admin (or disable privacy mode via BotFather) so contract addresses posted in the group reach it. Full reports are sold on the web in USDC — never inside the bot.</p>
        <p><a href="https://t.me/BaseGuardRadarBot">t.me/BaseGuardRadarBot</a> · <a href="/partners">Partner revenue share</a></p>
      </section>
      <section class="card">
        <span class="cat-tag">Try it here</span>
        <h3>Free preview</h3>
        <p class="muted">The same headline check, in the browser: <a href="/report?src=telegram">/report</a>. Scores are an uncalibrated rule rubric; the evidence chain is the product.</p>
      </section>
    </div>`;
  return renderShell({
    title: "BaseGuard on Telegram — Group Token Risk Bot",
    description: "Add @BaseGuardRadarBot to your Telegram group for free token risk summaries; admins earn 30-50% revenue share on signed reports.",
    canonicalUrl: `${baseUrl}/telegram`,
    baseUrl,
    network: "base",
    jsonLd: serviceJsonLd(baseUrl, "/telegram", "BaseGuard Telegram Group Bot", "Free token risk summaries in Telegram groups with admin revenue share.", "0"),
    bodyHtml,
  });
}

export function renderXHtml(baseUrl: string): string {
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">X</span>
      <h1>BaseGuard on <em>X</em></h1>
      <p class="lead">Token-risk evidence notes, lookalike warnings and build-in-public updates from @baseguardx. For a check, use the free preview; for a shareable verdict, the signed report.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>@baseguardx</b></span>
        <span class="trust-badge"><b>Free</b> preview</span>
        <span class="trust-badge"><b>Signed</b> reports</span>
      </div>
    </section>
    <div class="grid">
      <section class="card card-featured">
        <span class="cat-tag">Follow</span>
        <h3>@baseguardx</h3>
        <p><a href="https://x.com/baseguardx">x.com/baseguardx</a></p>
        <p class="muted">Evidence-first posts: what fired, what was measured, what is NOT_MEASURED. No price calls, no profit promises.</p>
      </section>
      <section class="card">
        <span class="cat-tag">Check a token</span>
        <h3>Free preview</h3>
        <p class="muted"><a href="/report?src=x">Run the free headline check</a>, then $29 Snapshot or $79 Signed Report if you need the full evidence chain.</p>
      </section>
    </div>`;
  return renderShell({
    title: "BaseGuard on X — @baseguardx",
    description: "Token-risk evidence notes and lookalike warnings from @baseguardx, with free preview and signed reports at baseguard.xyz.",
    canonicalUrl: `${baseUrl}/x`,
    baseUrl,
    network: "base",
    jsonLd: serviceJsonLd(baseUrl, "/x", "BaseGuard on X", "Token-risk evidence notes from @baseguardx.", "0"),
    bodyHtml,
  });
}
