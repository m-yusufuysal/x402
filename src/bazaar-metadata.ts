/**
 * Bazaar / CDP discovery metadata — task-language service names, tags and
 * plain descriptions for every paid route.
 *
 * Research basis (2026-12-19): CDP Bazaar search winners name the service
 * after the buyer's task ("Token Risk & Honeypot Check"), use task-word
 * tags (CDP truncates to 5), and describe verdict + price + "bad input
 * returns 400, no charge" in plain language. Imperative "use before…"
 * phrasing reads as an instruction to the buying agent and is treated as
 * a prompt-injection risk by catalog quality filters, so every string
 * here is declarative.
 */

export interface BazaarRouteMeta {
  serviceName: string;
  tags: string[];
  description: string;
}

const NO_CHARGE = "Bad input returns HTTP 400 with no charge; upstream failure returns 503 with no charge (Paid-on-Proof).";

function meta(serviceName: string, tags: string[], description: string): BazaarRouteMeta {
  return { serviceName, tags: tags.slice(0, 5), description: `${description} ${NO_CHARGE}` };
}

export const BAZAAR_ROUTE_META: Readonly<Record<string, BazaarRouteMeta>> = Object.freeze({
  "/api/v1/deep-research": meta(
    "Deep Research with Citations",
    ["deep-research", "research", "web-search", "citations", "ai"],
    "Deep research for a question: live web search, clean source extraction with prompt-injection screening and a concise cited synthesis with source excerpts. $0.05 USDC per call via x402, no API key."
  ),
  "/api/v1/chat/completions": meta(
    "OpenAI-Compatible LLM Chat Completions",
    ["llm", "chat-completions", "openai-compatible", "inference", "ai"],
    "OpenAI-compatible chat completions endpoint for agent frameworks: messages in, model completion and usage out, paid per call in USDC. $0.01 USDC per call via x402, no API key."
  ),
  "/api/v1/llm-chat": meta(
    "LLM Chat Inference",
    ["llm", "chat", "inference", "ai", "deepseek"],
    "LLM chat inference for agents: multi-provider routing (DeepSeek first when configured) returning completion content, model and token usage. $0.003 USDC per call via x402, no API key."
  ),
  "/api/v1/agent-web-search": meta(
    "Live Web Search for Agents",
    ["web-search", "search", "research", "rag", "ai"],
    "Live web search returning ranked results with title, URL, domain and snippet, formatted for research and RAG agents. $0.003 USDC per call via x402, no API key."
  ),
  "/api/v1/web-extract-md": meta(
    "Web Page to Markdown Extract",
    ["web-extract", "markdown", "scraping", "rag", "ai"],
    "Web page extraction to clean LLM-ready Markdown with headings, links, token-savings telemetry and prompt-injection screening. $0.002 USDC per call via x402, no API key."
  ),
  "/api/v1/scrape-structured": meta(
    "Structured Web Scraper for RAG",
    ["web-scrape", "structured-data", "markdown", "rag", "ai"],
    "Structured web scraping for a public URL: metadata, headings, links, clean Markdown content, token savings and prompt-injection risk flags. $0.02 USDC per call via x402, no API key."
  ),
  "/api/v1/perp-liquidation-radar": meta(
    "Perp Liquidation & Squeeze Radar",
    ["perpetuals", "liquidation", "funding", "open-interest", "market-data"],
    "Perpetual futures liquidation radar: funding, open interest, liquidation risk score, squeeze direction and estimated long/short liquidation clusters per symbol. $0.008 USDC per call via x402, no API key."
  ),
  "/api/v1/prediction-market-odds": meta(
    "Prediction Market Odds Search",
    ["prediction-markets", "odds", "forecasting", "probability", "market-data"],
    "Prediction market odds search: live implied yes/no probabilities and 24h volume for a topic query. $0.003 USDC per call via x402, no API key."
  ),
  "/api/v1/crypto-catalyst-signal": meta(
    "Crypto News Catalyst Signal",
    ["catalyst", "news", "sentiment", "market-data", "crypto"],
    "Crypto news catalyst signal: recent headlines classified by ticker, bullish/bearish direction, impact score and catalyst type. $0.008 USDC per call via x402, no API key."
  ),
  "/api/v1/token-risk-audit": meta(
    "Token Risk & Honeypot Check",
    ["honeypot", "rug-check", "token-safety", "token-risk", "base"],
    "Token risk check for an EVM contract address: honeypot and sell-tax signals, mint/blacklist authority, proxy implementation and holder concentration, returned as a 0-100 risk score with verdict (SAFE/CAUTION/HIGH_RISK/CRITICAL) and evidence. $0.004 USDC per call via x402, no API key."
  ),
  "/api/v1/deep-honeypot-audit": meta(
    "Deep Honeypot & Rug Pull Check",
    ["honeypot", "rug-check", "sell-tax", "liquidity", "token-safety"],
    "Deep honeypot check with live buy/sell simulation, DEX liquidity and LP-lock scoring, authority flags and a bounded holder/deployer ownership graph. Returns risk score, verdict and an evidence chain. $0.01 USDC per call via x402."
  ),
  "/api/v1/batch-risk-audit": meta(
    "Batch Token Risk Check (up to 10)",
    ["honeypot", "rug-check", "batch", "portfolio", "token-safety"],
    "Batch token risk check for 2-10 contract addresses in one call: per-token risk score, verdict and top findings. $0.02 USDC per call via x402."
  ),
  "/api/v1/quick-vet": meta(
    "Fast Token Safety Check",
    ["token-safety", "rug-check", "pre-trade", "honeypot", "base"],
    "Fast pre-trade token safety check: ALLOW/CAUTION/BLOCK verdict with proxy, mint and blacklist flags. $0.003 USDC per call via x402."
  ),
  "/api/v1/pre-trade-bundle": meta(
    "Pre-Trade Token Safety Bundle",
    ["pre-trade", "honeypot", "slippage", "token-safety", "base"],
    "Pre-trade bundle for a token: live price, honeypot/risk audit, DEX slippage estimate and whale flow in one call, with a combined verdict. $0.006 USDC per call via x402."
  ),
  "/api/v1/wallet-compliance-check": meta(
    "Wallet Sanctions & OFAC Check",
    ["ofac", "sanctions", "aml", "wallet-check", "compliance"],
    "Wallet sanctions check: OFAC lists, mixer and phishing flags for an EVM or Solana wallet, with verdict and evidence. $0.005 USDC per call via x402."
  ),
  "/api/v1/tx-firewall": meta(
    "Transaction & Approval Drainer Check",
    ["drainer", "approval", "permit", "tx-check", "simulation"],
    "Pre-sign transaction check: decodes approve/setApprovalForAll/permit calldata, flags unlimited approvals and known drainer spenders, and simulates reverts. $0.005 USDC per call via x402."
  ),
  "/api/v1/x402-trust-check": meta(
    "x402 Endpoint Trust Check",
    ["x402", "endpoint-trust", "payto-check", "agent-commerce", "verification"],
    "Trust check for a third-party x402 endpoint: HTTP 402 schema validity, liveness and payTo wallet sanctions screening, so an agent can verify a seller before paying. $0.005 USDC per call via x402."
  ),
  "/api/v1/mcp-security-eval": meta(
    "MCP Server Security Check",
    ["mcp", "security-audit", "x402", "tool-safety", "verification"],
    "Security evaluation of a public MCP server or x402 API: TLS/HSTS/CSP, discovery files, tool schema quality and fail-closed payment posture, with graded findings. $0.25 USDC per call via x402."
  ),
  "/api/v1/url-phishing-check": meta(
    "Phishing & Drainer URL Check",
    ["phishing", "drainer", "url-check", "brand-spoof", "web3-security"],
    "URL phishing check for Web3 sites: homograph brand spoofing, HTTPS/HSTS/CSP posture and wallet-drainer script signals. $0.005 USDC per call via x402."
  ),
  "/api/v1/domain-intel": meta(
    "Domain & Brand Impersonation Check",
    ["domain", "phishing", "brand-spoof", "dns", "email-auth"],
    "Domain intelligence check: DNS, email authentication (SPF/DKIM/DMARC), phishing and brand-impersonation signals. $0.015 USDC per call via x402."
  ),
  "/api/v1/company-intel": meta(
    "One-Call Company & Project Intel Bundle",
    ["enrichment", "company-intel", "research", "b2b", "domain"],
    "One-call B2B & Web3 company intelligence bundle: live DNS/SPF/DMARC, homepage scrape, AI agent-readiness, and cited deep research with Ed25519 attestation. $0.15 USDC via x402."
  ),
  "/api/v1/full-due-diligence": meta(
    "Institutional Pre-Trade Due-Diligence Dossier",
    ["due-diligence", "token-safety", "compliance", "ofac", "action-gate"],
    "One-call pre-trade due-diligence dossier across EVM & Solana: token/contract screening, OFAC compliance, optional domain phishing audit, and Ed25519-signed enforcement verdict. $0.25 USDC via x402."
  ),
  "/api/v1/solana-token-audit": meta(
    "Solana Token Risk & Freeze Check",
    ["solana", "honeypot", "freeze-authority", "rug-check", "token-safety"],
    "Solana SPL and Token-2022 risk check: mint/freeze authority, transfer-hook and permanent-delegate extensions, top-holder concentration. $0.004 USDC per call via x402."
  ),
  "/api/v1/launch-radar": meta(
    "New Token Launch Safety Radar",
    ["new-tokens", "launch", "rug-check", "liquidity", "base"],
    "New-token launch radar for Base: recently launched tokens with liquidity and trap screening. $0.008 USDC per call via x402."
  ),
  "/api/v1/live-token-price": meta(
    "Token Price & Liquidity Check",
    ["price", "liquidity", "dex", "market-data", "base"],
    "Live token price, 24h change/volume and deepest DEX liquidity for a Base token. $0.002 USDC per call via x402, no API key."
  ),
  "/api/v1/dex-liquidity-quote": meta(
    "DEX Slippage & Liquidity Quote",
    ["slippage", "liquidity", "price-impact", "dex", "base"],
    "DEX liquidity quote: pool depth, slippage in bps, price impact and execution risk for a planned trade size. $0.002 USDC per call via x402."
  ),
  "/api/v1/mev-slippage-simulator": meta(
    "MEV & Sandwich Risk Simulator",
    ["mev", "sandwich", "slippage", "simulation", "dex"],
    "MEV risk simulation for a DEX swap: price impact, sandwich exposure, risk tier and order-splitting advice. $0.008 USDC per call via x402."
  ),
  "/api/v1/wallet-alpha-profile": meta(
    "Wallet Activity Profile",
    ["wallet-profile", "whale", "smart-money", "base", "analytics"],
    "Wallet activity profile: whale/smart-account/fresh-wallet classification with balances, nonce and sanctions flags. $0.008 USDC per call via x402."
  ),
  "/api/v1/whale-flow-signal": meta(
    "Whale Buy/Sell Flow Signal",
    ["whale", "order-flow", "accumulation", "market-data", "base"],
    "Whale order-flow signal for a token: 5m/1h/24h buy-sell pressure and accumulation/distribution reading. $0.003 USDC per call via x402, no API key."
  ),
  "/api/v1/smart-money-pnl": meta(
    "Smart Money Wallet PnL Profile",
    ["smart-money", "pnl", "wallet-profile", "copy-trading", "analytics"],
    "Smart-money wallet profile with estimated performance and archetype classification. Heuristic, not a measured win rate. $0.015 USDC per call via x402."
  ),
  "/api/v1/signed-compliance-certificate": meta(
    "Signed Wallet Compliance Certificate",
    ["compliance", "certificate", "ofac", "signed", "attestation"],
    "Ed25519-signed wallet compliance certificate (15-minute validity): sanctions/AML screening with a verifiable receipt. $0.05 USDC per call via x402."
  ),
  "/api/v1/signed-price-attestation": meta(
    "Signed Price Attestation",
    ["price", "attestation", "signed", "oracle", "market-data"],
    "Ed25519-signed median price attestation for a symbol, verifiable against the published JWKS. $0.05 USDC per call via x402."
  ),
  "/api/v1/action-gate": meta(
    "Agent Action Safety Gate",
    ["agent-safety", "action-gate", "policy", "verification", "x402"],
    "Safety gate for a proposed agent action: policy checks with an ALLOW/DENY verdict and reasons. $0.01 USDC per call via x402."
  ),
  "/api/v1/inspect": meta(
    "Contract & Address Inspection",
    ["inspect", "contract", "address-check", "base", "verification"],
    "Inspection of a contract or address: code presence, proxy signals and basic risk flags. $0.005 USDC per call via x402."
  ),
});

const FALLBACK_TAGS: Record<string, string[]> = {
  price: ["price", "market-data", "crypto", "dex", "base"],
  arb: ["arbitrage", "spread", "dex", "market-data", "base"],
  perp: ["perpetuals", "funding", "liquidation", "market-data", "crypto"],
  prediction: ["prediction-markets", "odds", "forecasting", "market-data", "crypto"],
  polymarket: ["prediction-markets", "odds", "arbitrage", "market-data", "crypto"],
  search: ["web-search", "research", "ai", "utility", "x402"],
  extract: ["web-extract", "markdown", "research", "ai", "utility"],
  scrape: ["web-scrape", "structured-data", "research", "ai", "utility"],
  pdf: ["pdf", "markdown", "document", "ai", "utility"],
  llm: ["llm", "chat", "ai", "inference", "x402"],
  chat: ["llm", "chat", "ai", "inference", "x402"],
  ai: ["ai", "nlp", "utility", "text", "x402"],
  rpc: ["rpc", "blockchain", "read", "infrastructure", "x402"],
  gas: ["gas", "fee-oracle", "base", "market-data", "x402"],
  yield: ["defi", "yield", "apy", "market-data", "base"],
  catalyst: ["catalyst", "events", "market-data", "crypto", "signals"],
  macro: ["macro", "market-data", "crypto", "signals", "analytics"],
  technical: ["technical-analysis", "signals", "market-data", "crypto", "trading"],
  cex: ["cex", "arbitrage", "market-data", "crypto", "trading"],
  solana: ["solana", "market-data", "crypto", "analytics", "x402"],
  basename: ["basename", "ens", "identity", "resolver", "base"],
  research: ["research", "deep-research", "ai", "web", "x402"],
};

export function bazaarMetaForPath(path: string, priceUsd?: string): BazaarRouteMeta {
  const normalized = path.replace(/\/+$/, "");
  const known = BAZAAR_ROUTE_META[normalized];
  if (known) return known;
  const slug = normalized.split("/").pop() ?? "service";
  const title = slug
    .split("-")
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : w))
    .join(" ");
  const tagKey = Object.keys(FALLBACK_TAGS).find((k) => slug.includes(k));
  const tags = tagKey ? FALLBACK_TAGS[tagKey] : ["utility", "api", "x402", "agent", "crypto"];
  const price = priceUsd ? ` ${priceUsd} USDC per call via x402, no API key.` : " Pay-per-call via x402, no API key.";
  return meta(`${title} API`, tags, `${title} as a pay-per-call HTTP API for agents.${price}`);
}
