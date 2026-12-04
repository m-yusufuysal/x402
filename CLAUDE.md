# CLAUDE.md — BaseGuard x402 Token Risk Oracle

This repository powers **BaseGuard** (`https://baseguard.xyz`), an autonomous pay-per-call on-chain token security, honeypot, deployer rug-history, insider-bundle, and OFAC wallet compliance oracle on Base (`x402` USDC micro-payments, zero API keys).

## Using BaseGuard from Claude Code / Autonomous Agents
- **Remote MCP Server (Zero Install):** `https://baseguard.xyz/mcp`
- **Install Skill:** `npx skills add m-yusufuysal/x402` (or copy `skills/baseguard-x402/SKILL.md`)
- **Agent Docs:** `https://baseguard.xyz/llms.txt` and `https://baseguard.xyz/llms-full.txt`
- **Live Benchmarks:** `https://baseguard.xyz/benchmarks` and `https://baseguard.xyz/api/v1/benchmarks.json`

## Local Development Commands
- `npm run dev` — Run local API server on port `4021`
- `npm run build` — Compile TypeScript to `dist/`
- `npm test` — Run full Vitest E2E suite (HTTP 402, EIP-3009 signing, cache, batch, MCP stdio, GEO pages)
- `npm run test:buyer` — Run self-contained autonomous buyer agent simulation
- `npm run seo:ping` — Submit all BaseGuard URLs to IndexNow (Bing / ChatGPT Search / Perplexity)
