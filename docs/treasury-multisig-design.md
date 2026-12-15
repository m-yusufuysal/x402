# BaseGuard — Treasury Custody (2-of-3 Safe Multisig) & KYT Screening Design

> **Status:** Production Architecture Blueprint (Madde 15)
> **Network:** Base Mainnet (`eip155:8453`) · Primary Settlement Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
> **Custody Rule:** **ZERO private keys or multisig signer keys are ever generated, stored, or touched by AI agents, API servers, CI/CD pipelines, or cloud secret managers.** All multisig creation, hardware provisioning, and transaction signing belong strictly to the human owner.

---

## 1. Hot-Wallet Cap Policy & Address Separation

BaseGuard enforces strict blast-radius containment between revenue collection, operational hot liquidity, and cryptographic attestation signing:

| Wallet / Key Role | Custody Tier | Hard Cap | Purpose | Private Key Location |
|---|---|---|---|---|
| **Cold Treasury (`2-of-3 Safe`)** | Cold Multisig | Unlimited | Primary long-term treasury & x402 settlement destination | 3 physically separated human-held signers (see §3) |
| **`X402_PAY_TO` Settlement Address** | Receive-Only Cold | Unlimited (receive-only) | Receives x402 v2 USDC settlements directly on Base | Points directly to the 2-of-3 Safe multisig address (zero server signing capability) |
| **Operational Hot Wallet** *(optional, if needed for gas/refunds)* | Hot Operational | **$500 USDC max** (and `<= 0.02 ETH` gas) | Emergency micro-refunds or Base L2 gas top-ups | Dedicated human-controlled operational device; **never** holds treasury balances |
| **Ed25519 Attestation Key** | Application Signing Only | `$0` (non-custodial) | Signs BaseGuard API security receipts/offers (RFC 8785 JCS) | Isolated server secret; strictly enforced separate from `X402_PAY_TO` (`assertSigningKeySeparateFromPayTo`) |

### Core Hot-Wallet Rules
1. **Direct Cold Settlement:** `X402_PAY_TO` is configured to the **2-of-3 Safe multisig address** so x402 pay-per-call USDC revenue settles directly into cold custody without passing through any hot wallet.
2. **$500 USDC Hard Cap:** No hot operational address may ever hold more than **$500 USDC** at any point in time.
3. **Zero Autonomous Outbound Transfers:** No API route, MCP tool, or AI agent has permission or key material to initiate outbound USDC transfers from the treasury.

---

## 2. Automated / Scheduled Sweep Threshold & Rule

If an operational hot wallet or staging settlement address is used (for example, to handle refunds or bridge receipts before direct Safe routing):

### Sweep Thresholds & Alerts

| Balance Band (USDC) | Status | Automated / Scheduled Action |
|---|---|---|
| `$0 – $250` | Normal Working Float | No sweep required |
| `$250.01 – $349.99` | Scheduled Sweep Trigger | Included in weekly Sunday UTC 00:00 sweep batch down to `$100 USDC` target float |
| `$350.00 – $499.99` | Warning Alert | Immediate operator alert (Telegram/ops channel) to prepare sweep to 2-of-3 Safe |
| **`>= $500.00`** | **Hard-Cap Breach** | **Mandatory immediate sweep** of all surplus above `$100 USDC` to the 2-of-3 Safe multisig cold treasury; freeze further hot inflows until balance `< $500 USDC` |

### Sweep Execution Controls
- **Destination Allowlist:** Sweeps may ONLY transfer to the single verified 2-of-3 Safe multisig address on Base Mainnet.
- **Target Residual Float:** Each sweep leaves at most `$100 USDC` in the hot operational wallet.
- **No Unbounded Server Keys:** Any scheduled sweep monitor runs strictly as a **read-only balance watcher** (`balanceOf` via Base RPC) that emits signed alerts or prepares an unsigned transfer payload for human hardware confirmation. Treasury keys never reside on the watcher host.
- **Reconciliation:** Every completed sweep transaction hash is logged in the internal treasury ledger with UTC timestamp, pre-sweep balance, swept amount, and post-sweep Safe balance.

---

## 3. 2-of-3 Safe Multisig Signer Architecture

All cold treasury funds live in a **2-of-3 Safe smart account** on Base Mainnet (`threshold = 2`, `owners = 3`). Any treasury disbursement requires **2 independent signers** from **different physical locations and hardware classes**, eliminating both single points of failure (loss/damage) and single points of compromise (theft/malware).

### Signer Topology

| Signer | Device / Mechanism | Physical Location | Role & Usage Cadence |
|---|---|---|---|
| **Signer 1 (Primary)** | Primary Hardware Wallet (Vendor A, PIN + passphrase) | Founder primary residence / daily access | Primary proposer & co-signer for routine treasury sweeps/disbursements |
| **Signer 2 (Secondary)** | Secondary Hardware Wallet (Vendor B, distinct firmware/secure element) or hardware-backed Passkey | Separate secure physical location (distinct from Signer 1) | Co-signer for routine 2-of-3 approvals; eliminates single-vendor hardware risk |
| **Signer 3 (Cold Backup)** | Cold Backup Key (steel seed backup + air-gapped hardware device in tamper-evident bag) | **Dubai safe / bank vault** | Break-glass recovery signer & quarterly liveness rotation; never used for day-to-day browsing |

### Security Invariants
- **Zero AI / Server Custody:** Neither AI assistants, nor BaseGuard application servers, nor GitHub/Railway/cloud secret managers ever possess any of Signer 1, Signer 2, or Signer 3 keys or recovery phrases.
- **No Cloud Seed Backups:** Seed phrases are never typed into computers, photographed, or stored in password managers or cloud drives.
- **Pre-Sign Verification Protocol:** Before signing any Safe transaction on a hardware device, both co-signers independently verify:
  1. Chain ID is Base Mainnet (`8453`).
  2. Safe contract address matches the pinned canonical treasury address.
  3. Target contract is Base native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) or verified recipient.
  4. Recipient address and exact token amount match on the hardware screen (clear-signing / EIP-712 hash verification).
  5. Recipient address passes KYT/Sanctions screening (`action !== "HARD_BLOCK"`).

---

## 4. Quarterly Recovery Drill Checklist

To guarantee that the 2-of-3 Safe remains recoverable under real-world failure scenarios, the founder executes a **Quarterly Recovery Drill** every 90 days (first week of Q1, Q2, Q3, Q4).

### 4.1 Signer Pair Rotation Schedule
Rotate the active signing pair every quarter so **every signer is verified live at least twice per year**:
- **Q1:** Signer 1 + Signer 2
- **Q2:** Signer 1 + Signer 3 (Dubai safe)
- **Q3:** Signer 2 + Signer 3 (Dubai safe)
- **Q4:** Signer 1 + Signer 2

### 4.2 Step-by-Step Quarterly Drill Checklist
- [ ] **1. On-Chain Configuration Verification:** Query the Safe contract on Base Mainnet (`getOwners()`, `getThreshold()`, `nonce()`, `getGuard()`, `getModulesPaginated()`). Confirm `threshold === 2`, exact 3 expected owner addresses, and no unauthorized modules or guards.
- [ ] **2. Non-Destructive Test Sign:** Execute either:
  - A `$1.00 USDC` self-transfer (Safe -> Safe) on Base Mainnet using the scheduled quarter's 2-of-3 pair, **OR**
  - An EIP-1271 Safe message signature (`signMessage`) verified on-chain.
- [ ] **3. Hardware & Firmware Hygiene:** Confirm hardware wallets power on cleanly, PINs work, and firmware versions are reviewed against vendor security advisories (verify checksums before any update).
- [ ] **4. Physical Custody & Seal Inspection:** Verify physical presence and intact tamper-evident seals on Signer 2 (secondary location) and Signer 3 (Dubai safe). Confirm steel backup plates are legible and undamaged.
- [ ] **5. Hot-Wallet Cap Audit:** Verify all operational hot addresses hold `< $500 USDC` and that `X402_PAY_TO` still points to the canonical 2-of-3 Safe address.
- [ ] **6. Drill Log Entry:** Record drill date, signers tested, Base tx hash, and next due date in the offline ops log (never record PINs, passphrases, or seed words).

### 4.3 Lost or Compromised Signer Rotation Procedure
If any single signer (e.g., Signer 1) is lost, damaged, or suspected compromised:
1. **Immediate Escalation:** Do NOT panic—2 healthy signers remain, so funds are safe and cannot be moved by a single compromised key.
2. **Provision Replacement Signer:** Initialize a brand-new hardware wallet (`Signer_New`) with a freshly generated seed phrase (never reuse an old seed). Store its steel backup in the designated physical location.
3. **Execute Atomic `swapOwner`:** Using the **2 remaining healthy signers**, propose and execute Safe's `swapOwner(prevOwner, oldOwner, newOwner)` on Base Mainnet to atomically replace the lost/compromised address with `Signer_New` while keeping `threshold = 2`.
4. **Post-Rotation Verification:**
   - Verify `getOwners()` returns the 3 updated addresses and does NOT include `oldOwner`.
   - Verify `getThreshold() === 2`.
   - Perform a `$1.00 USDC` self-transfer test sign involving `Signer_New` + one existing healthy signer.
5. **Decommission:** Physically wipe/destroy the compromised device (if in possession) and document the rotation transaction hash in the ops log.

---

## 5. KYT & Sanctions Screening Policy (`src/kyt-screen.ts`)

BaseGuard screens interacting EVM (`0x...`) and Solana (Base58) wallet addresses via the `KytScreener` module (`src/kyt-screen.ts`) with a bounded in-memory TTL cache.

### 5.1 Core Policy Invariant (Zero False-Positive Freezes)

| Screening Result | Condition | Enforcement Action |
|---|---|---|
| **`HARD_BLOCK`** | `exactSanctionsMatch === true` (**exact confirmed match** against canonical OFAC SDN / authoritative sanctions list) | Reject request / refuse settlement interaction immediately |
| **`ALLOW_WITH_REVIEW_FLAG`** | `exactSanctionsMatch === false` AND `softFlags.length > 0` (e.g., `MIXER_ADJACENT`, `HIGH_RISK_CLUSTER`, or `KYT_LOOKUP_UNAVAILABLE`) | **Allow transaction/API call without interruption**; emit structured review flag for asynchronous human compliance review |
| **`ALLOW`** | `exactSanctionsMatch === false` AND `softFlags.length === 0` | Allow normally |

> **Hard Invariant:** `action === "HARD_BLOCK"` **IF AND ONLY IF** `exactSanctionsMatch === true`.
> Soft heuristics, unconfirmed cluster scores, mixer-adjacency, or transient upstream KYT lookup errors **MUST NEVER** trigger `HARD_BLOCK`. This eliminates false-positive freezes on legitimate developers and autonomous agents while strictly enforcing confirmed sanctions compliance.

### 5.2 Caching & Input Validation
- **TTL Cache:** Default `ttlMs = 6 hours` (`21,600,000 ms`), bounded to `maxEntries = 5,000` with LRU eviction. Cache statistics (`size`, `hits`, `misses`) are exposed via `getCacheStats()`.
- **Fail-Open on Upstream Errors:** If an external `lookupFn` throws or times out for an address not in the built-in canonical OFAC set, `KytScreener` returns `ALLOW_WITH_REVIEW_FLAG` with `softFlags: ["KYT_LOOKUP_UNAVAILABLE"]` and **does not cache** the transient failure so subsequent requests retry cleanly.
- **Strict Address Validation:** Only canonical EVM (`0x[a-fA-F0-9]{40}`, normalized to lowercase) and Solana Base58 (`[1-9A-HJ-NP-Za-km-z]{32,44}`, case-preserving) addresses are accepted. Malformed inputs are rejected immediately with `KytValidationError` (`code: "INVALID_ADDRESS"`) without invoking external lookups or polluting the cache.
- **Audit Logging:** Screening decisions log `{ address, chain, action, exactSanctionsMatch, softFlags, cached, screenedAt }` only—never private keys, cookies, or third-party vendor branding in public responses.
