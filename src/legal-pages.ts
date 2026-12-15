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
      <a href="/support">Support</a>
    </nav>
    <h1>${title}</h1>
    <p class="sub">${subtitle}</p>
    ${bodyHtml}
    <div class="footer">
      BaseGuard · Effective Date: December 15, 2026 · <a href="https://baseguard.xyz" style="color:#79c0ff;">https://baseguard.xyz</a>
    </div>
  </div>
</body>
</html>`;
}

export function renderPrivacyPolicyHtml(): string {
  return renderLegalShell(
    "Privacy Policy",
    "How BaseGuard handles API requests, MCP tool calls, and payment metadata.",
    `
    <div class="card">
      <strong>Summary:</strong> BaseGuard is a stateless, non-custodial API and Model Context Protocol (MCP) service. We do not collect personal identity profiles, do not custody user funds, and never request or store wallet private keys or seed phrases.
    </div>

    <h2>1. Information Processed</h2>
    <ul>
      <li><strong>API &amp; MCP Request Inputs:</strong> Public blockchain addresses, token contract addresses, transaction calldata, market symbols, or public URLs submitted to perform the requested analysis. Inputs are processed in-memory to generate responses and are not sold to third parties.</li>
      <li><strong>Payment &amp; Billing Records:</strong> For x402 USDC payments or prepaid credit deposits, BaseGuard stores public on-chain transaction hashes, public payer wallet addresses, credit balances, and hashed API keys to prevent double-spend and enable balance lookups.</li>
      <li><strong>Public Score Ledger:</strong> Deterministic audit verdicts (<code>token-risk-audit</code>, <code>deep-honeypot-audit</code>, <code>solana-token-audit</code>, <code>mcp-security-eval</code>) append a SHA-256 subject hash, redacted identifier, risk score, and verdict to our public hash-chained ledger at <code>/ledger</code> for auditability.</li>
      <li><strong>Operational Telemetry:</strong> Aggregate, anonymized request counts, HTTP status codes, latency metrics, and optional <code>?src=</code> attribution tags used for abuse prevention, rate limiting, and reliability monitoring.</li>
    </ul>

    <h2>2. Data We Do Not Collect</h2>
    <ul>
      <li>Private keys, mnemonic phrases, or custody of digital assets.</li>
      <li>Credit card numbers or government identity documents on our servers.</li>
      <li>Cross-site advertising cookies or third-party tracking pixels.</li>
    </ul>

    <h2>3. Retention &amp; Deletion</h2>
    <p>Transient request payloads are discarded after response generation (or short-lived in-memory SWR cache windows of 15–300 seconds). On-chain transaction replay-protection records are retained to maintain financial integrity. To inquire about data handling or request deletion of an optional support record, contact us via <a href="/support" style="color:#79c0ff;">/support</a>.</p>

    <h2>4. Security</h2>
    <p>All traffic is served over HTTPS/TLS. Outbound probes enforce strict SSRF protections blocking private/loopback networks. Cryptographic receipts are signed with Ed25519 (verifiable via <code>/.well-known/jwks.json</code>). See <a href="/security-audit" style="color:#79c0ff;">/security-audit</a> for our public security posture.</p>
    `
  );
}

export function renderTermsOfServiceHtml(): string {
  return renderLegalShell(
    "Terms of Service",
    "Terms governing use of BaseGuard HTTP APIs, Remote MCP server, web apps, and bots.",
    `
    <div class="card">
      <strong>Important Risk Notice:</strong> BaseGuard provides automated technical analysis, on-chain heuristics, and market telemetry for informational purposes only. Nothing returned by BaseGuard constitutes financial, investment, legal, or trading advice.
    </div>

    <h2>1. Service Scope</h2>
    <p>BaseGuard provides pay-per-call HTTP APIs (x402 v2), prepaid USDC credit accounts, a Remote MCP server (<code>https://baseguard.xyz/mcp</code>), a public radar interface (<code>/radar</code>), and automated security evaluations. Services are provided "as is" and "as available".</p>

    <h2>2. Billing &amp; Paid-on-Proof Policy</h2>
    <ul>
      <li><strong>No Charge on Upstream Errors:</strong> Paid endpoints operate under a Paid-on-Proof policy (<code>chargeOnError: false</code>). Requests that fail input validation (<code>HTTP 400</code>) or upstream data availability (<code>HTTP 503</code>) settle <code>$0</code>.</li>
      <li><strong>Prepaid Credits:</strong> Prepaid USDC credits start at <code>$1.00 USDC</code>, have auto-recharge disabled by default, and never expire. Unused balances of <code>$5.00</code> or more are eligible for on-chain USDC refund upon signed wallet-owner request.</li>
      <li><strong>No Score Guarantees:</strong> Audit scores and verdicts are deterministic outputs of our published methodology (<a href="/methodology" style="color:#79c0ff;">/methodology</a>). Scores cannot be purchased, altered, or guaranteed.</li>
    </ul>

    <h2>3. Acceptable Use</h2>
    <p>You agree not to use BaseGuard to conduct denial-of-service attacks, attempt SSRF against private infrastructure, scrape or resell raw credentials, bypass rate limits, or engage in unlawful activity. BaseGuard reserves the right to rate-limit or block abusive clients.</p>

    <h2>4. Limitation of Liability</h2>
    <p>Blockchain transactions and digital asset markets carry substantial risk of loss. Smart contract audits, honeypot simulations, and market spreads are point-in-time automated assessments and cannot guarantee safety or future execution prices. BaseGuard is not liable for trading losses, smart contract exploits, or indirect damages arising from use of the service.</p>

    <h2>5. Contact</h2>
    <p>Questions regarding these terms may be submitted through <a href="/support" style="color:#79c0ff;">https://baseguard.xyz/support</a>.</p>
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
