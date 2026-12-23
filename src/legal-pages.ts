function renderLegalShell(title: string, subtitle: string, bodyHtml: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title} — BaseGuard</title>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0a0d14; color: #e6edf3; line-height: 1.65; }
    .wrap { max-width: 820px; margin: 0 auto; padding: 48px 24px 72px; }
    .nav { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 32px; font-size: 14px; }
    .nav a { color: #79c0ff; text-decoration: none; }
    .nav a:hover { text-decoration: underline; }
    h1 { font-size: 32px; margin: 0 0 8px; color: #ffffff; }
    .sub { color: #8b949e; margin: 0 0 32px; font-size: 15px; }
    h2 { font-size: 20px; margin: 28px 0 10px; color: #f0f6fc; border-bottom: 1px solid #21262d; padding-bottom: 6px; }
    p, li { color: #c9d1d9; font-size: 15px; }
    ul { padding-left: 20px; }
    code { background: #161b22; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #a5d6ff; }
    .card { background: #111622; border: 1px solid #21262d; border-radius: 10px; padding: 18px 20px; margin: 18px 0; }
    .footer { margin-top: 48px; padding-top: 20px; border-top: 1px solid #21262d; font-size: 13px; color: #8b949e; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/">BaseGuard Home</a>
      <a href="/radar">Radar</a>
      <a href="/credits">Prepaid Credits</a>
      <a href="/ledger">Public Ledger</a>
      <a href="/security-audit">Security Audit</a>
      <a href="/methodology">Methodology</a>
      <a href="/privacy">Privacy</a>
      <a href="/terms">Terms</a>
      <a href="/refund">Refund Policy</a>
      <a href="/support">Support</a>
    </nav>
    <h1>${title}</h1>
    <p class="sub">${subtitle}</p>
    ${bodyHtml}
    <div class="footer">
      BaseGuard · Effective Date: December 15, 2026 · <a href="/terms" style="color:#79c0ff;">Terms</a> · <a href="/refund" style="color:#79c0ff;">Refund Policy</a> · <a href="/privacy" style="color:#79c0ff;">Privacy</a> · Support: <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a> · <a href="https://baseguard.xyz" style="color:#79c0ff;">https://baseguard.xyz</a>
    </div>
  </div>
</body>
</html>`;
}

export function renderPrivacyPolicyHtml(): string {
  return renderLegalShell(
    "Privacy Policy",
    "How BaseGuard handles API requests, MCP tool calls, Agent Wall purchases, and payment metadata.",
    `
    <div class="card">
      <strong>Summary:</strong> BaseGuard is a stateless, non-custodial API and Model Context Protocol (MCP) service. We do not collect personal identity profiles, do not custody user funds, and never request or store wallet private keys or seed phrases. BaseGuard never asks you to connect a wallet or sign a message, and we do not sell personal data.
    </div>

    <h2>1. Information Processed</h2>
    <ul>
      <li><strong>API &amp; MCP Request Inputs:</strong> Public blockchain addresses, token contract addresses, transaction calldata, market symbols, or public URLs submitted to perform the requested analysis. Inputs are processed in-memory to generate responses and are not sold to third parties.</li>
      <li><strong>Payment &amp; Billing Records:</strong> For x402 USDC payments or prepaid credit deposits, BaseGuard stores public on-chain transaction hashes, public payer wallet addresses, credit balances, and hashed API keys to prevent double-spend and enable balance lookups.</li>
      <li><strong>Public Score Ledger:</strong> Deterministic audit verdicts (<code>token-risk-audit</code>, <code>deep-honeypot-audit</code>, <code>solana-token-audit</code>, <code>mcp-security-eval</code>) append a SHA-256 subject hash, redacted identifier, risk score, and verdict to our public hash-chained ledger at <code>/ledger</code> for auditability.</li>
      <li><strong>Agent Wall Purchases:</strong> To publish a tile we store the public details you submit (name, link, tagline, optional logo), the public transaction hash, and the public payer wallet address. No wallet connection or signature is required.</li>
      <li><strong>Support Emails:</strong> If you email <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a>, we keep your message and email address only as long as needed to respond and handle your request.</li>
      <li><strong>Operational Telemetry:</strong> Aggregate, anonymized request counts, HTTP status codes, latency metrics, and optional <code>?src=</code> attribution tags used for abuse prevention, rate limiting, and reliability monitoring.</li>
      <li><strong>First-Party Visitor Analytics:</strong> We run our own privacy-conscious analytics (no third-party trackers, no advertising pixels, no fingerprinting). For each request we store the page/endpoint, timestamp, HTTP status, referrer domain, campaign (UTM) tags, approximate country when provided by our CDN (Cloudflare), a salted hash of the IP address (never the raw IP), and a random first-party session cookie (<code>bg_sid</code>) on browser page views. This is used only to understand traffic sources, separate human visitors from bots, and improve the service. Raw analytics events are retained for up to 90 days.</li>
    </ul>

    <h2>2. Data We Do Not Collect</h2>
    <ul>
      <li>Wallet connections or signatures: BaseGuard never asks you to connect a wallet or sign anything.</li>
      <li>Private keys, mnemonic phrases, or custody of digital assets.</li>
      <li>Credit card numbers or government identity documents on our servers.</li>
      <li>Cross-site advertising cookies or third-party tracking pixels.</li>
    </ul>
    <p><strong>We do not sell personal data</strong>, and we do not share it with third parties for advertising.</p>

    <h2>3. Server Logs &amp; Infrastructure</h2>
    <p>Like most websites, our hosting and CDN infrastructure (including Cloudflare) processes standard technical request data such as IP address, user agent, requested URL, and timestamps to deliver pages, secure the service, and prevent abuse. Our first-party analytics store only a salted hash of the IP address, as described above.</p>

    <h2>4. Retention &amp; Deletion</h2>
    <p>Transient request payloads are discarded after response generation (or short-lived in-memory SWR cache windows of 15–300 seconds). On-chain transaction replay-protection records are retained to maintain financial integrity. To inquire about data handling or request deletion of an optional support record, contact us via <a href="/support" style="color:#79c0ff;">/support</a> or email <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a>.</p>

    <h2>5. Security</h2>
    <p>All traffic is served over HTTPS/TLS. Outbound probes enforce strict SSRF protections blocking private/loopback networks. Cryptographic receipts are signed with Ed25519 (verifiable via <code>/.well-known/jwks.json</code>). See <a href="/security-audit" style="color:#79c0ff;">/security-audit</a> for our public security posture.</p>
    `
  );
}

export function renderTermsOfServiceHtml(): string {
  return renderLegalShell(
    "Terms of Service",
    "Terms governing use of BaseGuard HTTP APIs, Remote MCP server, the $1M Agent Wall, web apps, and bots.",
    `
    <div class="card">
      <strong>Important Risk Notice:</strong> BaseGuard provides automated technical analysis, on-chain heuristics, and market telemetry for informational purposes only. Nothing returned by BaseGuard constitutes financial, investment, legal, or trading advice.
    </div>

    <h2>1. Service Scope</h2>
    <p>BaseGuard provides pay-per-call HTTP APIs (x402 v2), prepaid USDC credit accounts, a Remote MCP server (<code>https://baseguard.xyz/mcp</code>), a public radar interface (<code>/radar</code>), the <a href="/wall" style="color:#79c0ff;">$1M Agent Wall</a> (<code>/wall</code>), and automated security evaluations. Services are provided "as is" and "as available".</p>

    <h2>2. Billing &amp; Paid-on-Proof Policy</h2>
    <ul>
      <li><strong>No Charge on Upstream Errors:</strong> Paid endpoints operate under a Paid-on-Proof policy (<code>chargeOnError: false</code>). Requests that fail input validation (<code>HTTP 400</code>) or upstream data availability (<code>HTTP 503</code>) settle <code>$0</code>.</li>
      <li><strong>Prepaid Credits:</strong> Prepaid USDC credits start at <code>$1.00 USDC</code>, have auto-recharge disabled by default, and never expire. Unused balances of <code>$5.00</code> or more are eligible for on-chain USDC refund upon signed wallet-owner request.</li>
      <li><strong>No Score Guarantees:</strong> Audit scores and verdicts are deterministic outputs of our published methodology (<a href="/methodology" style="color:#79c0ff;">/methodology</a>). Scores cannot be purchased, altered, or guaranteed.</li>
    </ul>

    <h2>3. $1M Agent Wall</h2>
    <ul>
      <li><strong>Sponsored display:</strong> Agent Wall tiles are sponsored advertising placements on <a href="/wall" style="color:#79c0ff;">baseguard.xyz/wall</a>, in <code>/api/v1/wall.json</code> and in <code>/llms.txt</code>. A purchased tile is intended to remain displayed permanently for the lifetime of the Agent Wall. Tiles have zero effect on BaseGuard risk scores, rankings, or verification outcomes.</li>
      <li><strong>Manual transfer:</strong> Tiles are purchased by reserving a tile and sending the exact amount shown by a manual transfer from any wallet or exchange, then claiming with the transaction hash. There is <strong>no wallet connect</strong> and no signature request.</li>
      <li><strong>No custody:</strong> BaseGuard does not hold, manage, or custody buyer funds. Payments are direct on-chain transfers to the published receiving wallet, which anyone can verify on a public block explorer.</li>
      <li><strong>Content:</strong> Names, logos, taglines, and links must not be unlawful, misleading, impersonating, or malicious (for example phishing or wallet-drainer links). Links are screened before publication, and BaseGuard may decline or remove placements that violate these terms.</li>
      <li><strong>Refunds:</strong> Tile purchases are generally final once published. If a payment cannot be matched to a reservation or a tile cannot be published because of an error on our side, contact <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a> and we will review it.</li>
    </ul>

    <h2>4. Acceptable Use</h2>
    <p>You agree not to use BaseGuard to conduct denial-of-service attacks, attempt SSRF against private infrastructure, scrape or resell raw credentials, bypass rate limits, or engage in unlawful activity. BaseGuard reserves the right to rate-limit or block abusive clients.</p>

    <h2>5. Limitation of Liability</h2>
    <p>Blockchain transactions and digital asset markets carry substantial risk of loss. Smart contract audits, honeypot simulations, and market spreads are point-in-time automated assessments and cannot guarantee safety or future execution prices. BaseGuard is not liable for trading losses, smart contract exploits, or indirect damages arising from use of the service.</p>

    <h2>6. Contact</h2>
    <p>Questions regarding these terms may be submitted through <a href="/support" style="color:#79c0ff;">https://baseguard.xyz/support</a> or by email to <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a>. Cancellations and refunds are governed by our <a href="/refund" style="color:#79c0ff;">Refund Policy</a>.</p>
    `
  );
}

export function renderRefundPolicyHtml(): string {
  return renderLegalShell(
    "Refund Policy",
    "Cancellation and refund terms for BaseGuard subscriptions, signed reports, and prepaid API credits.",
    `
    <div class="card">
      <strong>Summary:</strong> You can cancel a subscription at any time and keep access until the end of the paid period. Unused prepaid credits are refundable and are removed from your balance when a credit purchase is refunded. Signed reports are fully refundable before delivery; after delivery we review refund requests case by case. To request a refund, email <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a>.
    </div>

    <h2>1. Subscriptions (Alert / Alert + Radar)</h2>
    <ul>
      <li><strong>Cancellation:</strong> You may cancel your monthly subscription at any time. Cancellation stops future renewals; your access continues until the end of the current paid billing period. We do not charge cancellation fees.</li>
      <li><strong>Refunds:</strong> Subscription payments are generally non-refundable for periods already delivered, because alerts and dashboard access are provided continuously during the period. If you were charged in error, charged twice, or could not access the service due to a fault on our side, contact us within 14 days of the charge and we will refund the affected charge.</li>
      <li><strong>Renewals:</strong> If a renewal charge occurs after you cancelled, or you forgot to cancel and have not used the renewed period, contact us within 14 days and we will review and, where the period was unused, refund it.</li>
    </ul>

    <h2>2. Prepaid API Credits</h2>
    <ul>
      <li><strong>Unused credits:</strong> Prepaid credits that have not been consumed are refundable. When a credit purchase is refunded, the corresponding unused credits are removed from your balance.</li>
      <li><strong>Consumed credits:</strong> Credits already spent on API or MCP calls are not refundable, except where a call failed on our side; failed paid calls are not charged under our Paid-on-Proof policy (<code>chargeOnError: false</code>).</li>
      <li><strong>Account closure:</strong> If you close your account, unused credit balances are refundable on request to the original payment method or, for USDC top-ups, on-chain to the originating wallet after a signed wallet-owner request.</li>
      <li>Credits are non-transferable, can only be spent inside BaseGuard, and cannot be redeemed for cash other than through a refund of the original purchase as described here.</li>
    </ul>

    <h2>3. Signed Token-Risk Reports</h2>
    <ul>
      <li><strong>Before delivery:</strong> A signed report order that has not yet been delivered is fully refundable.</li>
      <li><strong>After delivery:</strong> Because a delivered report is a completed digital product, refunds after delivery are reviewed case by case — for example if the report was generated for the wrong token due to our error, is materially incomplete, or could not be verified. A report's risk score or conclusion, by itself, is not grounds for a refund; scores follow our published <a href="/methodology" style="color:#79c0ff;">methodology</a> and cannot be purchased or altered.</li>
    </ul>

    <h2>4. How Refunds Are Paid</h2>
    <ul>
      <li><strong>Method:</strong> Approved refunds are returned to the original payment method used for the purchase (for card payments, the original card via our payment provider; for USDC payments, on-chain to the originating wallet).</li>
      <li><strong>Timing:</strong> We review refund requests within 5 business days. Once approved, card refunds typically appear within 5–10 business days depending on your bank; on-chain USDC refunds are sent after wallet-ownership verification.</li>
      <li><strong>Fees:</strong> We do not charge refund processing fees. Network fees for on-chain refunds, if any, are disclosed before the refund is sent.</li>
    </ul>

    <h2>5. How to Request a Refund</h2>
    <p>Email <a href="mailto:support@baseguard.xyz" style="color:#79c0ff;">support@baseguard.xyz</a> with the email address or wallet used for the purchase, the date and amount of the charge, and a short description of the issue. We may ask for the order or transaction reference to locate the payment. Please contact us before initiating a chargeback so we can resolve the issue directly.</p>

    <h2>6. Fair Use</h2>
    <p>We may decline refund requests that are abusive or fraudulent, for example repeated refund requests after full use of a subscription period or consumption of credits. Nothing in this policy limits any non-waivable consumer rights you may have under applicable law.</p>
    `
  );
}

export function renderSupportPageHtml(): string {
  return renderLegalShell(
    "Support & Contact",
    "Technical support, bug reports, security disclosures, and MCP/x402 integration help.",
    `
    <div class="card">
      <strong>Service Status:</strong> Check live health at <a href="/health" style="color:#79c0ff;">/health</a>, public hash-chained audit ledger at <a href="/ledger" style="color:#79c0ff;">/ledger</a>, and security disclosures at <a href="/security-audit" style="color:#79c0ff;">/security-audit</a>.
    </div>

    <h2>Support Channels</h2>
    <ul>
      <li><strong>GitHub Issues (Bug Reports &amp; Feature Requests):</strong> <a href="https://github.com/m-yusufuysal/x402/issues" style="color:#79c0ff;">github.com/m-yusufuysal/x402/issues</a></li>
      <li><strong>Telegram Support &amp; Bot:</strong> <a href="https://t.me/BaseGuardRadarBot" style="color:#79c0ff;">@BaseGuardRadarBot</a></li>
      <li><strong>Agent Skills &amp; MCP Docs:</strong> <a href="https://github.com/m-yusufuysal/baseguard-skills" style="color:#79c0ff;">github.com/m-yusufuysal/baseguard-skills</a> · <a href="/SKILL.md" style="color:#79c0ff;">/SKILL.md</a></li>
    </ul>

    <h2>Responsible Security Disclosure</h2>
    <p>If you discover a security vulnerability in BaseGuard's API, MCP server, or payment verification flow, please report it privately via GitHub Security Advisories on <a href="https://github.com/m-yusufuysal/x402/security/advisories" style="color:#79c0ff;">m-yusufuysal/x402</a> before public disclosure. We acknowledge reports within 48 hours.</p>

    <h2>Prepaid Credit Refunds</h2>
    <p>Unused prepaid credit balances of <code>$5.00</code> or more can be refunded on-chain to the originating Base USDC wallet. Open a support ticket with your wallet address and an EIP-191 signed refund request message.</p>
    `
  );
}
