# Glama MCP servers listing — admin values

BaseGuard already has a Glama **connector** listing (remote endpoint).
The **servers** listing (`glama.ai/mcp/servers/m-yusufuysal/x402`) is a
separate, human-reviewed submission of this public repo; it gets a
quality score only after Glama builds and runs the stdio MCP server.

Already in repo root: `glama.json` (maintainer `m-yusufuysal`), MIT
`LICENSE`, stdio entrypoint `src/mcp-server.ts`
(`StdioServerTransport`, bin `baseguard-mcp` -> `dist/mcp-server.js`).
No secrets are needed to start or list tools.

## Submit (account owner, GitHub sign-in)

1. https://glama.ai/mcp/servers -> **Add MCP Server** ("Runs from source").
2. Repository: `https://github.com/m-yusufuysal/x402`
3. Name: `BaseGuard`
4. Description: `Security and market-risk data for AI agents: token contract risk checks, wallet/token safety warnings, liquidation/funding risk alerts, and signed timestamped reports. 42 MCP tools; paid calls settle in USDC via x402 on Base. No custody, no trade execution, no promised returns.`
5. After approval, claim the listing (GitHub sign-in matching
   `glama.json` maintainers), then Admin -> Dockerfile.

## Admin -> Dockerfile form values

Glama generates its own image from these fields; it does not read the
repo Dockerfile. `Dockerfile.glama` in this repo mirrors them for local
smoke tests. Do NOT point Railway at it: `railway.json` pins the
production build to `./Dockerfile` (HTTP API).

| Field | Value |
|---|---|
| Node.js version | `20` |
| Build steps | `npm ci && npm run build` |
| CMD arguments | `["node", "dist/mcp-server.js"]` |
| Environment variables | none (empty) |

Then Deploy / Build & Release from the listing admin page and wait for
Glama's test run (initialize + tools/list over stdio) to pass.

## Badge (after the servers listing exists)

`https://glama.ai/mcp/servers/m-yusufuysal/x402/badges/score.svg`
linking to `https://glama.ai/mcp/servers/m-yusufuysal/x402`
