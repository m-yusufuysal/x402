# AI narration cost & pricing decision (2026-12-16)

## DeepSeek prices (checked 2026-12-16, multiple trackers of the official rate card)
Per 1M tokens, peak (01:00-04:00 & 06:00-10:00 UTC Mon-Fri), off-peak is half:
- deepseek-flash: input cache-miss $0.30, cache-hit $0.006, output $1.20
- deepseek-v4-pro: input cache-miss $1.32, cache-hit $0.044, output $3.96
- The old `deepseek-chat` alias was retired 2026-07-24; default model here is `deepseek-flash`.

## Per-call cost of the AI layer (deep tier only)
Bounds in code: evidence index capped at 28 items (~<=3k input tokens incl. prompt),
max_tokens=500, temperature 0, 6s timeout, 10-min in-memory cache per evidence hash.
- Worst case (flash, peak, cache miss): 3,000 x $0.30/1M + 500 x $1.20/1M = $0.0009 + $0.0006 = ~$0.0015
- Typical (flash, off-peak or partial cache hit, ~300 output tokens): ~$0.0004-0.0008
- Even deepseek-v4-pro worst case would be ~$0.0066; we do not use it by default.

## Other marginal costs
- Base RPC: public endpoints with fallbacks (no per-call fee at current volume).
- GoPlus / Honeypot.is / DexScreener / Blockscout: free public APIs at current volume
  (rate-limit risk exists; layers degrade to NOT_MEASURED instead of failing the audit).
- Railway hosting: fixed monthly cost, not per-call; x402/USDC settlement has no
  percentage fee (buyer pays gas). Card rails, if reopened, would add their own %.

## Pricing decision: no price change
- Deep x402 audit $0.01: AI worst case is ~15% of price, typical ~5-8%; gross margin
  stays >80% before fixed hosting. Raising the micro-price would cost more in
  catalog churn/conversion than it recovers. Revisit if deep volume x AI cost
  exceeds ~$30/mo or DeepSeek raises flash prices >3x.
- $29 Snapshot: standard tier, no AI call. AI cost $0.
- $79 Signed Report: deep tier + AI narration; worst-case AI cost is ~0.002% of price.
- Prepaid credits ($20 pack = $20 credit, no bonus): a deep call debits $0.01 of
  credit against ~$0.0015 worst-case AI cost; margin preserved without repricing.

## Activation
The layer is fail-safe OFF until `DEEPSEEK_API_KEY` is set in the production
environment (Railway service variables). A key held in an external vault does
not reach the Railway process by itself; it must be added as a Railway env var
(or injected at deploy). Optional: `DEEPSEEK_MODEL`, `DEEPSEEK_BASE_URL`.
