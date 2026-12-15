# BaseGuard — Merchant of Record (MoR) Positioning & Refund-First Playbook

> **Status:** Draft & Sandbox-Only Preparation (`CARD_CHECKOUT_ENABLED=false` by default)
> **Applies to:** Card MoR Rail (Creem / Dodo), Base USDC (x402 & Direct), and Telegram Stars
> **Billing Descriptor:** `BASEGUARD API SECURITY` (22 chars, exact card-network limit)
> **Live Gate:** Live card checkout is strictly fail-closed until BOTH `CARD_MOR_CATEGORY_APPROVED=true` AND a live `CARD_CHECKOUT_WEBHOOK_SECRET` are configured after written MoR underwriting approval.

---

## 1. Creem & Dodo Product Positioning Draft

### 1.1 Business Category & One-Line Positioning
- **Category:** Automated Web3 & MCP Security Software / API (B2B/Developer SaaS)
- **Website:** `https://baseguard.xyz`
- **Public Legal & Trust Surfaces:**
  - Terms of Service: `https://baseguard.xyz/terms`
  - Privacy Policy: `https://baseguard.xyz/privacy`
  - Support & Refund Contact: `https://baseguard.xyz/support`
  - Security Posture: `https://baseguard.xyz/security-audit`
  - Methodology: `https://baseguard.xyz/methodology`

### 1.2 Explicit Non-Prohibited Scope (Underwriting Summary)
BaseGuard is a **non-custodial, read-only developer security software & API platform**:
- **Zero Custody / Zero Wallet Holding:** BaseGuard never custodies user funds, never requests private keys or seed phrases, and never executes trades or transfers on behalf of users.
- **Zero Token Sales / Zero Exchange / Zero Gambling:** BaseGuard does not sell cryptocurrencies, tokens, NFTs, or yield products, and does not operate an exchange, broker, or gambling/prediction platform.
- **Zero Stored-Value / Zero Escrow:** Prepaid API credit packs are **non-transferable service credits** strictly metered against BaseGuard API calls. They cannot be withdrawn as cash, transferred peer-to-peer, or used as general-purpose stored value.
- **Zero Human Consulting / Zero Financial Advice:** Signed security reports are **100% automated software outputs** produced by deterministic static analysis and on-chain heuristics, signed with Ed25519 for integrity verification. They are informational technical artifacts, not human consulting, legal advice, or investment advice.

### 1.3 Approved SKU Catalog (`CARD_CHECKOUT_PRODUCTS`)

| SKU ID | Product Name | Price | `productType` | Accounting Treatment |
|---|---|---|---|---|
| `credits_10` | BaseGuard API Credits — $10 Pack | $10 | `non_transferable_service_credit` | `CREDIT liability:prepaid_credits` (recognized as revenue upon API consumption) |
| `credits_25` | BaseGuard API Credits — $25 Pack | $25 | `non_transferable_service_credit` | `CREDIT liability:prepaid_credits` (recognized as revenue upon API consumption) |
| `credits_50` | BaseGuard API Credits — $50 Pack | $50 | `non_transferable_service_credit` | `CREDIT liability:prepaid_credits` (recognized as revenue upon API consumption) |
| `alerts_19` | BaseGuard Automated Security Alerts — Starter | $19/mo | `software_subscription` | `CREDIT revenue:software_subscription` |
| `alerts_29` | BaseGuard Automated Security Alerts — Pro | $29/mo | `software_subscription` | `CREDIT revenue:software_subscription` |
| `security_report_49` | BaseGuard Signed Security Report | $49 | `automated_security_report` | `CREDIT revenue:automated_security_report` |

---

## 2. Written Fee Verification Email Draft (Dodo Payments)

> **Action Required Before Applying/Going Live:** Send this email to Dodo Payments support/sales to resolve the discrepancy between the public pricing page (`4% + $0.40`) and the merchant agreement (`5% + $0.50`) in writing before signing or enabling `CARD_MOR_CATEGORY_APPROVED=true`.

```text
Subject: Written Fee Schedule & Category Confirmation — BaseGuard (https://baseguard.xyz)

Hello Dodo Payments Team,

We are evaluating Dodo Payments as our Merchant of Record for BaseGuard
(https://baseguard.xyz), an automated Web3 & MCP Security Software / API
platform for developers.

Before submitting our onboarding application, could you please confirm the
following two items in writing?

1. Product Category Eligibility:
   Our SKUs are strictly automated developer software products:
   - Non-transferable metered API service credit packs ($10, $25, $50)
   - Automated security alert SaaS subscriptions ($19/mo, $29/mo)
   - Automated Ed25519-signed technical security reports ($49 one-time)
   We do not custody user funds, sell tokens/crypto, operate an exchange, or
   provide human consulting or financial advice. Please confirm that this
   product category is explicitly permitted under your Acceptable Use Policy.

2. Exact Transaction Fee Schedule Clarification:
   We noticed a discrepancy between your public pricing page (4% + $0.40 per
   transaction) and the standard merchant agreement text (5% + $0.50 per
   transaction). Could you confirm in writing:
   - The exact base transaction fee rate that will apply to our account
   - Any international card, currency conversion (FX), or subscription fees
   - Payout fees and settlement schedule
   - Dispute / chargeback fee amounts and rolling reserve terms (if any)

Thank you in advance for your written confirmation.

Best regards,
BaseGuard Operations
https://baseguard.xyz
```

---

## 3. Per-Rail Refund-First Playbook

### Core Principle: Refund First, Zero Chargebacks
A single card chargeback costs **$15–$25 in non-refundable dispute fees** plus damages our merchant dispute ratio (card networks flag accounts above **0.75%–1.0%**). On `$10–$49` software SKUs, issuing an immediate, no-questions-asked refund is **always** cheaper and safer than contesting a borderline customer complaint.

| Payment Rail | Refund Window & Policy | Execution Flow | Double-Entry Ledger Reversal |
|---|---|---|---|
| **Card MoR (Creem / Dodo)** | **14-day No-Questions-Asked Refund-First** for unused credit packs, unconsumed reports, or first-cycle alert subscriptions. Auto-approve any request under $50 before it can escalate to a bank dispute. | 1. Invoke `CardCheckoutManager.requestNoQuestionsRefund({ eventId, reason })`<br>2. Trigger MoR refund API / dashboard refund<br>3. Revoke associated unused credits or subscription entitlement<br>4. Send confirmation email with refund reference & billing descriptor reminder | `DEBIT liability:prepaid_credits` (or `revenue:software_subscription` / `revenue:automated_security_report`)<br>`CREDIT asset:card_mor`<br>Plus release 5% reserve:<br>`DEBIT liability:dispute_reserve`<br>`CREDIT expense:dispute_reserve_provision` |
| **Base USDC (x402 & Direct)** | **Paid-on-Proof (`chargeOnError: false`):** HTTP 400 / 503 calls settle `$0`.<br>**Prepaid Credits:** Unused balances `>= $5.00` eligible for on-chain USDC refund to the original payer wallet upon EIP-191 signed wallet-owner request. | 1. Verify wallet signature matches original deposit `from` address<br>2. Lock & zero remaining refundable credit balance<br>3. Send USDC transfer on Base mainnet to original payer address<br>4. Record reversal journal entry in `PaymentLedger` | `DEBIT liability:prepaid_credits`<br>`CREDIT asset:base_usdc` |
| **Telegram Stars** | **Native Telegram Refund:** Eligible within Telegram's Stars refund window for accidental purchases or unconsumed Pro activations. | 1. Call Telegram Bot API `refundStarPayment(user_id, telegram_payment_charge_id)`<br>2. Revoke Telegram Pro chat entitlement<br>3. Update claim status to `refunded` & post reversal entry | `DEBIT revenue:telegram_pro`<br>`CREDIT asset:telegram_stars` |

---

## 4. Clear Billing Descriptor & Receipt Standards

- **Statement Descriptor:** `BASEGUARD API SECURITY` (exact 22 characters, all-caps ASCII, matches `DEFAULT_CARD_DESCRIPTOR` in `src/card-checkout.ts`).
- **Receipt Requirements:** Every checkout confirmation email and invoice MUST display:
  1. Exact statement descriptor (`"This charge will appear on your statement as BASEGUARD API SECURITY"`).
  2. Product name, SKU ID, `paymentIdentity`, and UTC timestamp.
  3. Direct 1-click cancellation link for subscriptions (`https://baseguard.xyz/billing` or MoR customer portal).
  4. Direct no-questions refund & support link (`https://baseguard.xyz/support`).

---

## 5. 1-Click Cancel Specification (Zero Dark Patterns)

All recurring alert subscriptions (`alerts_19`, `alerts_29`) MUST obey strict 1-click cancellation rules:
1. **No Retention Maze:** Zero mandatory exit surveys, zero "contact support to cancel" gates, zero hidden buttons.
2. **Single Action:** One authenticated `POST /subscriptions/:subscriptionId/cancel` request (or one click in the MoR portal) immediately transitions status to `"canceled"` (`cancelMethod: "one_click"`).
3. **Idempotent:** Repeated clicks return `HTTP 200` with `alreadyCanceled: true` instead of throwing confusing errors.
4. **Immediate Confirmation:** Display and email the cancellation timestamp immediately; stop all future renewal charges.

---

## 6. Dispute Evidence Checklist Template

Only contest a dispute if there is clear friendly fraud (e.g., heavy API consumption followed by "unauthorized transaction" claim) and the customer did not contact support first. Assemble this evidence bundle from `PaymentLedger` and request logs:

- [ ] **Order & Payment Identity:** `paymentIdentity` (`card:<provider>:<eventId>`), MoR session ID, UTC payment timestamp, amount, and currency.
- [ ] **Billing Descriptor Proof:** Copy of customer receipt showing `BASEGUARD API SECURITY` and `https://baseguard.xyz/support`.
- [ ] **Delivery & Usage Proof:**
  - For `non_transferable_service_credit`: API key issuance timestamp + redacted usage logs showing authenticated HTTP 200 responses consuming credits from the customer's account.
  - For `automated_security_report`: Delivery timestamp + Ed25519 signature & SHA-256 hash of the generated report artifact.
  - For `software_subscription`: Webhook/bot delivery logs showing active alerts delivered prior to dispute date.
- [ ] **Policy & Consent Proof:** Timestamped checkout acceptance of `https://baseguard.xyz/terms` and refund policy.
- [ ] **Support Correspondence Log:** Confirmation of whether the customer contacted `https://baseguard.xyz/support` prior to filing the dispute (and if so, full thread).

---

## 7. Rolling Dispute Reserve Formula (5%)

Every settled card checkout provisions a **5% (500 bps) rolling dispute reserve** in `PaymentLedger`:

```text
disputeReserveMicroUsd = Math.ceil(amountMicroUsd * 0.05)
```

### Lifecycle
1. **At Settlement (`reconciliation_stage = 'authorized'`):**
   - `DEBIT asset:card_mor` = `amountMicroUsd`
   - `CREDIT <liability:prepaid_credits | revenue:software_subscription | revenue:automated_security_report>` = `amountMicroUsd`
   - `DEBIT expense:dispute_reserve_provision` = `disputeReserveMicroUsd`
   - `CREDIT liability:dispute_reserve` = `disputeReserveMicroUsd`
2. **On Full Refund (`status = 'refunded'`):**
   - Reverses both the primary settlement entry AND releases the 5% reserve (`DEBIT liability:dispute_reserve` / `CREDIT expense:dispute_reserve_provision`), returning all affected accounts to net `$0`.
3. **At Dispute Window Closure (120 days post-settlement, `reconciliation_stage = 'dispute_window_closed'`):**
   - Unclaimed 5% reserve is released back (`DEBIT liability:dispute_reserve` / `CREDIT expense:dispute_reserve_provision`).

### Per-SKU Reserve Table

| SKU ID | Price | `amountMicroUsd` | 5% Reserve (`disputeReserveMicroUsd`) | 5% Reserve (USD) |
|---|---:|---:|---:|---:|
| `credits_10` | $10 | `10,000,000` | `500,000` | $0.50 |
| `alerts_19` | $19 | `19,000,000` | `950,000` | $0.95 |
| `credits_25` | $25 | `25,000,000` | `1,250,000` | $1.25 |
| `alerts_29` | $29 | `29,000,000` | `1,450,000` | $1.45 |
| `security_report_49` | $49 | `49,000,000` | `2,450,000` | $2.45 |
| `credits_50` | $50 | `50,000,000` | `2,500,000` | $2.50 |
