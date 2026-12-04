/**
 * IndexNow Search Engine Ping Script (Bing + ChatGPT Search + Perplexity + Yandex)
 *
 * Submits all BaseGuard URLs (/, /directory, /docs, /llms.txt, /llms-full.txt,
 * /openapi.json, /.well-known/x402.json, and all 25+ /token/0x... pages)
 * directly to api.indexnow.org for immediate crawling & AI search indexing.
 */
import { GEO_GUIDES } from "../src/guides.js";
import { FEATURED_BASE_TOKENS } from "../src/web.js";

const HOST = "baseguard.xyz";
const KEY = "baseguard-indexnow-key-2026";
const BASE_URL = `https://${HOST}`;

async function main() {
  const urlList = [
    `${BASE_URL}/`,
    `${BASE_URL}/directory`,
    `${BASE_URL}/docs`,
    `${BASE_URL}/guides`,
    `${BASE_URL}/benchmarks`,
    `${BASE_URL}/api/v1/benchmarks.json`,
    `${BASE_URL}/install`,
    `${BASE_URL}/skill.md`,
    `${BASE_URL}/trust`,
    ...GEO_GUIDES.map((g) => `${BASE_URL}/guides/${g.slug}`),
    `${BASE_URL}/llms.txt`,
    `${BASE_URL}/llms-full.txt`,
    `${BASE_URL}/openapi.json`,
    `${BASE_URL}/.well-known/agent-card.json`,
    `${BASE_URL}/.well-known/agent.json`,
    `${BASE_URL}/.well-known/mcp/server-card.json`,
    `${BASE_URL}/.well-known/x402.json`,
    `${BASE_URL}/.well-known/ai-plugin.json`,
    `${BASE_URL}/api/v1/bazaar.json`,
    `${BASE_URL}/feed/recent`,
    `${BASE_URL}/feed.xml`,
    `${BASE_URL}/mcp`,
    ...FEATURED_BASE_TOKENS.map((t) => `${BASE_URL}/token/${t.address}`),
  ];

  console.log(`📡 Submitting ${urlList.length} URLs for ${HOST} to IndexNow (Bing / ChatGPT Search / Perplexity)...`);
  const res = await fetch("https://api.indexnow.org/indexnow", {
    method: "POST",
    headers: { "Content-Type": "application/json; charset=utf-8" },
    body: JSON.stringify({
      host: HOST,
      key: KEY,
      keyLocation: `${BASE_URL}/${KEY}.txt`,
      urlList,
    }),
  });

  console.log(`✅ IndexNow HTTP ${res.status} ${res.statusText}`);
  const body = await res.text();
  if (body) console.log("Response:", body);
}

main().catch((err) => {
  console.error("IndexNow ping failed:", err);
  process.exit(1);
});
