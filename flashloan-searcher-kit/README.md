# Base 0%-Fee Morpho Flashloan Searcher Kit

Permissionless, zero-capital cross-DEX arbitrage searcher template for **Base Mainnet** powered by [`BaseGuardPublicArbExecutor`](https://repo.sourcify.dev/8453/0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937).

## Contract & Trust Proofs
- **Contract Address (Base Mainnet):** `0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937`
- **Sourcify v2 Verified (`exact_match`):** https://repo.sourcify.dev/8453/0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937
- **Blockscout Verified:** https://base.blockscout.com/address/0x0896cde48eC73D5d452d0F4946bE4FF0Af8bc937
- **Flashloan Liquidity:** Morpho Blue (`0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb`, **0% flashloan fee**)
- **Atomic Profit Split:** **85% to calling agent/searcher** (`recipient` or `msg.sender`), **15% protocol fee** (hard capped on-chain at `MAX_FEE_BPS = 2000`, reverts atomically if unprofitable).
- **Security Invariants:** EIP-1153 transient reentrancy lock, pre-balance dust isolation, zero-approval reset after each swap leg, and whitelisted Base DEX routers only (Uniswap v3, Aerodrome Slipstream, Aerodrome v2, KyberSwap, Odos v2).

## Quick Start
```bash
npm install
SEARCHER_PRIVATE_KEY=0xYOUR_KEY DRY_RUN=true npm run scan
```
