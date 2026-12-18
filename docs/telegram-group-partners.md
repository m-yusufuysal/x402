# Telegram Group Bot + Partner Revenue Share

Live surfaces: bot `@BaseGuardRadarBot`, partner page `https://baseguard.xyz/partners`,
full report `https://baseguard.xyz/report` ($29 Snapshot / $79 Signed, USDC on Base, web only —
the bot never sells inside Telegram; in-bot digital sales would require Telegram Stars).

## How group mode works

- A member posts a Base contract address (`0x...`) → bot replies with a free detective
  summary: verdict + rule score + top-3 evidence items, plus a **Full Report** button
  linking to `/report?address=0x...&ref=tg_<group>`.
- `/scan 0x...` works explicitly in any mode. Solana mints get the existing Solana scan.
- Spam protection: max 6 answered scans/group/minute, 3/user/minute, same address
  answered at most once per 10 minutes per group (explicit `/scan` bypasses the
  address cooldown, never the rate limits). Limit hits are silent — no error spam.
  Summaries are cached 10 minutes per address.
- `/quiet on|off|status` (group admins only, verified via `getChatMember`): silent mode
  ignores bare addresses; only explicit `/scan` (or an @mention) is answered.
- `/partner` in a group returns that group's attribution code (`tg_<base36 chat id>`)
  and revenue-share link. `/help` in a group explains the above.

### Privacy mode (the one manual step code cannot do)

Telegram bots with privacy mode ON only receive commands, replies and mentions in
groups — bare posted addresses never reach the webhook. For auto-scan, the group admin
must either **make the bot an admin** or the bot owner disables privacy mode in
BotFather (`/setprivacy` → Disable; then remove + re-add the bot to existing groups).
`/scan` works regardless. The bot's group `/help` message states this plainly.

## Revenue share terms (as published on /partners)

- 30% of net report revenue standard; 40% in a month with 10+ paid reports from the
  group; 50% at 25+. Net = collected after refunds; self-purchases/fake sales excluded.
- Attribution: `?ref=tg_<group>` is carried from the bot button through /report into the
  purchase request and recorded in the shared payment-ledger claim metadata
  (`metadata.ref`) plus the funnel tracker (`report_purchase_success` by source).
- Payouts: manual monthly USDC on Base, min $25 (rollover), 14-day refund hold.
  Only codes claimed by email (group link + code + payout wallet to
  support@baseguard.xyz) are paid — prevents code hijacking.
- Ops: monthly, read ledger claims with purpose `report`, group by `metadata.ref`,
  apply tier by count, pay claimed wallets, email statements on request. There is no
  automated payout or partner dashboard yet; do not promise one.

## Ready-to-send admin message (EN)

The canonical copy lives on https://baseguard.xyz/partners (copy button) and in
`buildAdminPitchMessage()` (`src/telegram-group.ts`).

## Hazır admin mesajı (TR)

> Merhaba — BaseGuard'u (baseguard.xyz) yönetiyorum; Base için token-risk dedektifi.
>
> Grubunuz için ücretsiz teklif: @BaseGuardRadarBot'u ekleyin, üyeler contract adresi
> paylaştığında anında ücretsiz hüküm + en güçlü kanıtlar gelsin (honeypot / authority /
> LP kilidi / sahte-token kontrolleri). Reklam yok, rate-limit var; adminler sessiz moda
> alabilir (`/quiet on`) — o zaman sadece açık `/scan` komutlarına cevap verir.
>
> Size gelir payı: üye grubunuzun linkinden tam raporu ($29 Snapshot / $79 Signed) alırsa
> net gelirin %30'u sizin; ayda 10+ satışta %40, 25+ satışta %50. Ödemeler aylık,
> Base üzerinde USDC (min $25). Grup kodunuz grupta `/partner` ile otomatik veriliyor.
>
> Detay + kod sahiplenme: https://baseguard.xyz/partners
> Kurulum bir dakika: botu ekleyin, admin yapın (veya BotFather'da privacy mode'u
> kapatın) ki paylaşılan adresleri görebilsin, sonra `/partner` gönderip gelir-pay
> linkinizi alın.

## Limits / honesty notes

- Free summary uses the standard deterministic audit (same engine as the $29 Snapshot
  headline); the deep tier's ownership graph, buy→sell simulation, DeepSeek narration
  and Ed25519 attestation stay paid. Score is an uncalibrated rule rubric — the bot
  message says so.
- Group settings (quiet, scan counts) persist in the Telegram state file on the Railway
  volume; rate-limit windows are in-memory and reset on deploy.
- Revshare accounting is ledger-metadata based and payouts are manual; claim
  verification is by email. No partner accounts/dashboard in this iteration.
