import { inflateSync } from "node:zlib";
import { z } from "zod";
import { assertSafePublicUrlWithDns } from "./suite-services.js";

export const SOLANA_TOKEN_AUDIT_PATH = "/api/v1/solana-token-audit";
export const AGENT_WEB_SEARCH_PATH = "/api/v1/agent-web-search";
export const PDF_TO_MARKDOWN_PATH = "/api/v1/pdf-to-markdown";

export const SOLANA_TOKEN_AUDIT_DESCRIPTION =
  "Audit any Solana SPL / Token-2022 mint live via Solana Mainnet RPC: checks active mintAuthority (infinite mint risk), freezeAuthority (honeypot risk), top-10 holder concentration, supply, and deterministic rug-risk score (0-100).";
export const AGENT_WEB_SEARCH_DESCRIPTION =
  "API-key-free live web search for autonomous AI agents: returns clean structured search results (title, URL, domain, snippet) ready for RAG and citations.";
export const PDF_TO_MARKDOWN_DESCRIPTION =
  "SSRF-protected remote PDF-to-Markdown extractor: downloads any public PDF (up to 4MB), decodes text streams, and returns clean LLM-ready Markdown with word & page counts.";

export const SolanaTokenAuditRequestSchema = z.preprocess(
  (raw) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return raw;
    const obj = { ...(raw as Record<string, unknown>) };
    if (obj.mint === undefined) {
      for (const alias of ["mintAddress", "address", "tokenAddress", "token", "contractAddress"]) {
        if (obj[alias] !== undefined) {
          obj.mint = obj[alias];
          break;
        }
      }
    }
    return obj;
  },
  z.object({
    mint: z
      .string()
      .trim()
      .regex(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/, "Provide a valid Base58 Solana token mint address."),
  })
);

export const AgentWebSearchRequestSchema = z.object({
  query: z.string().trim().min(2).max(240),
  maxResults: z.number().int().min(1).max(10).optional().default(6),
});

export const PdfToMarkdownRequestSchema = z.object({
  url: z.string().trim().url(),
  maxChars: z.number().int().min(500).max(25000).optional().default(12000),
});

export const SOLANA_TOKEN_AUDIT_INPUT_SCHEMA = {
  bodyType: "json" as const,
  bodyFields: {
    mint: {
      type: "string",
      required: true,
      description: "Base58 Solana SPL / Token-2022 mint address (e.g. EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v).",
    },
  },
};

export const AGENT_WEB_SEARCH_INPUT_SCHEMA = {
  bodyType: "json" as const,
  bodyFields: {
    query: {
      type: "string",
      required: true,
      description: "Live search query string (2-240 chars).",
    },
    maxResults: {
      type: "number",
      required: false,
      description: "Number of results to return (1-10, default 6).",
    },
  },
};

export const PDF_TO_MARKDOWN_INPUT_SCHEMA = {
  bodyType: "json" as const,
  bodyFields: {
    url: {
      type: "string",
      required: true,
      description: "Public HTTPS URL of a PDF document (max 4MB).",
    },
    maxChars: {
      type: "number",
      required: false,
      description: "Maximum Markdown characters to return (500-25000, default 12000).",
    },
  },
};

async function solanaRpc(method: string, params: unknown[], fetchImpl: typeof fetch = fetch): Promise<unknown> {
  const pool = [
    process.env.SOLANA_RPC_URL,
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
  ].filter((u): u is string => Boolean(u?.trim()));
  let lastError: Error | null = null;
  for (const rpcUrl of Array.from(new Set(pool))) {
    try {
      return await solanaRpcOnce(rpcUrl, method, params, fetchImpl);
    } catch (err) {
      lastError = err instanceof Error ? err : new Error("SOLANA_RPC_ERROR");
    }
  }
  throw lastError ?? new Error("SOLANA_RPC_ERROR");
}

async function solanaRpcOnce(rpcUrl: string, method: string, params: unknown[], fetchImpl: typeof fetch): Promise<unknown> {
  const res = await fetchImpl(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`SOLANA_RPC_HTTP_${res.status}`);
  }
  const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
  if (json.error) {
    throw new Error(json.error.message || "SOLANA_RPC_ERROR");
  }
  return json.result;
}

export async function runSolanaTokenAudit(
  input: z.infer<typeof SolanaTokenAuditRequestSchema>,
  options?: { fetchImpl?: typeof fetch }
) {
  const fetcher = options?.fetchImpl ?? fetch;
  const [acctRes, largestRes] = await Promise.all([
    solanaRpc("getAccountInfo", [input.mint, { encoding: "jsonParsed" }], fetcher) as Promise<{
      value?: {
        owner?: string;
        data?: {
          program?: string;
          parsed?: {
            type?: string;
            info?: {
              decimals?: number;
              supply?: string;
              isInitialized?: boolean;
              mintAuthority?: string | null;
              freezeAuthority?: string | null;
              extensions?: Array<{ extension?: string }>;
            };
          };
        };
      } | null;
    }>,
    solanaRpc("getTokenLargestAccounts", [input.mint], fetcher).then((v) => ({ ...(v as object), measured: true })).catch(() => ({ value: [], measured: false })) as Promise<{
      value?: Array<{ address: string; amount: string; uiAmount: number | null; uiAmountString?: string }>;
      measured?: boolean;
    }>,
  ]);

  const val = acctRes?.value;
  const parsed = val?.data?.parsed;
  const info = parsed?.info;
  if (!val || !info || parsed?.type !== "mint") {
    throw new Error("NOT_A_SOLANA_SPL_MINT");
  }

  const decimals = Number(info.decimals ?? 0);
  const supplyRaw = BigInt(info.supply || "0");
  const totalUiSupply = Number(supplyRaw) / 10 ** decimals;
  const mintAuthority = info.mintAuthority ?? null;
  const freezeAuthority = info.freezeAuthority ?? null;
  const program = val.data?.program || "spl-token";
  const extensions = Array.isArray(info.extensions)
    ? info.extensions.map((e) => String(e.extension || "")).filter(Boolean)
    : [];

  const holdersMeasured = largestRes?.measured !== false && Array.isArray(largestRes?.value);
  const holders = holdersMeasured ? (largestRes?.value ?? []) : [];
  const pct = (n: number) =>
    supplyRaw > 0n
      ? Number(
          (
            (Number(
              holders
                .slice(0, n)
                .reduce((acc, h) => acc + BigInt(h.amount || "0"), 0n)
            ) /
              Number(supplyRaw)) *
            100
          ).toFixed(2)
        )
      : 0;

  const top1Pct = pct(1);
  const top5Pct = pct(5);
  const top10Pct = pct(10);

  let riskScore = 10;
  const flags: string[] = [];

  if (mintAuthority) {
    riskScore += 35;
    flags.push("ACTIVE_MINT_AUTHORITY");
  }
  if (freezeAuthority) {
    riskScore += 30;
    flags.push("ACTIVE_FREEZE_AUTHORITY");
  }
  if (top1Pct >= 50) {
    riskScore += 20;
    flags.push("SINGLE_HOLDER_DOMINANCE");
  } else if (top10Pct >= 75) {
    riskScore += 15;
    flags.push("HIGH_TOP10_CONCENTRATION");
  }
  if (extensions.some((e) => /permanentDelegate|transferHook/i.test(e))) {
    riskScore += 20;
    flags.push("TOKEN_2022_RESTRICTIVE_EXTENSION");
  }

  if (!holdersMeasured) flags.push("HOLDER_CONCENTRATION_NOT_MEASURED");
  const isCanonicalUsdc = input.mint === "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  riskScore = Math.min(100, riskScore);
  // Incomplete evidence can never read SAFE.
  const riskVerdict =
    riskScore >= 75 ? "CRITICAL" : riskScore >= 50 ? "HIGH" : riskScore >= 30 || !holdersMeasured ? "MEDIUM" : "SAFE";

  return {
    schemaVersion: "1.0.0",
    chain: "solana-mainnet",
    mint: input.mint,
    program,
    decimals,
    supplyRaw: supplyRaw.toString(),
    totalUiSupply,
    authorities: {
      mintAuthority,
      freezeAuthority,
      mintRevoked: mintAuthority === null,
      freezeRevoked: freezeAuthority === null,
    },
    token2022Extensions: extensions,
    canonical: { isCanonicalUsdcMint: isCanonicalUsdc },
    dataCompleteness: {
      mintAccount: "MEASURED",
      holderConcentration: holdersMeasured ? "MEASURED" : "NOT_MEASURED",
      symbolLookalike: "NOT_MEASURED",
    },
    evidence: [
      { check: "mint/freeze authority", source: "Solana RPC getAccountInfo (jsonParsed)", status: "MEASURED" },
      { check: "top-holder concentration", source: "Solana RPC getTokenLargestAccounts", status: holdersMeasured ? "MEASURED" : "NOT_MEASURED" },
      { check: "Token-2022 extensions", source: "Solana RPC mint extensions", status: "MEASURED" },
    ],
    holderConcentration: {
      measured: holdersMeasured,
      top1Pct: holdersMeasured ? top1Pct : null,
      top5Pct: holdersMeasured ? top5Pct : null,
      top10Pct: holdersMeasured ? top10Pct : null,
      topHoldersSample: holders.slice(0, 5).map((h) => ({
        account: h.address,
        uiAmount: h.uiAmount,
      })),
    },
    riskScore,
    riskVerdict,
    flags,
    auditedAt: new Date().toISOString(),
  };
}

function stripHtml(raw: string): string {
  return raw
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
}

export async function runAgentWebSearch(input: z.infer<typeof AgentWebSearchRequestSchema>) {
  const results: Array<{ rank: number; title: string; url: string; domain: string; snippet: string }> = [];

  try {
    const ddgUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(input.query)}`;
    const res = await fetch(ddgUrl, {
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; BaseGuardAgentSearch/1.0; +https://baseguard.xyz)",
        Accept: "text/html",
      },
      signal: AbortSignal.timeout(8_000),
    });
    if (res.ok) {
      const html = await res.text();
      const linkMatches = Array.from(
        html.matchAll(/<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi)
      );
      const snippetMatches = Array.from(
        html.matchAll(/<a[^>]*class="result__snippet"[^>]*>([\s\S]*?)<\/a>/gi)
      );

      for (let i = 0; i < linkMatches.length && results.length < input.maxResults; i++) {
        let href = linkMatches[i][1] || "";
        const uddg = href.match(/uddg=([^&]+)/);
        if (uddg) {
          href = decodeURIComponent(uddg[1]);
        }
        if (!href.startsWith("http")) continue;
        let domain = "";
        try {
          domain = new URL(href).hostname;
        } catch {
          continue;
        }
        results.push({
          rank: results.length + 1,
          title: stripHtml(linkMatches[i][2] || ""),
          url: href,
          domain,
          snippet: stripHtml(snippetMatches[i]?.[1] || ""),
        });
      }
    }
  } catch {
    // Fallback below
  }

  if (results.length === 0) {
    const wikiUrl = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(
      input.query
    )}&srlimit=${input.maxResults}&format=json`;
    const wRes = await fetch(wikiUrl, {
      headers: { "User-Agent": "BaseGuardAgentSearch/1.0 (+https://baseguard.xyz)" },
      signal: AbortSignal.timeout(8_000),
    });
    if (wRes.ok) {
      const wJson = (await wRes.json()) as {
        query?: { search?: Array<{ title: string; pageid: number; snippet: string }> };
      };
      for (const item of wJson.query?.search ?? []) {
        const pageUrl = `https://en.wikipedia.org/wiki/${encodeURIComponent(item.title.replace(/ /g, "_"))}`;
        results.push({
          rank: results.length + 1,
          title: item.title,
          url: pageUrl,
          domain: "en.wikipedia.org",
          snippet: stripHtml(item.snippet || ""),
        });
      }
    }
  }

  if (results.length === 0) {
    throw new Error("SEARCH_UPSTREAM_EMPTY");
  }

  return {
    schemaVersion: "1.0.0",
    query: input.query,
    resultCount: results.length,
    results,
    searchedAt: new Date().toISOString(),
  };
}

function extractTextFromPdfBuffer(buf: Buffer): { text: string; estimatedPages: number } {
  const latin = buf.toString("latin1");
  const pageMatches = latin.match(/\/Type\s*\/Page\b/g);
  const estimatedPages = Math.max(1, pageMatches ? pageMatches.length : 1);

  const chunks: string[] = [];
  const collectPdfStrings = (source: string) => {
    // Extract literal strings inside PDF text operators: (text) Tj or [(text) -10 (more)] TJ
    const re = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(source)) !== null) {
      const cleaned = m[1]
        .replace(/\\n/g, "\n")
        .replace(/\\r/g, " ")
        .replace(/\\t/g, " ")
        .replace(/\\\(/g, "(")
        .replace(/\\\)/g, ")")
        .replace(/\\\\/g, "\\")
        .replace(/[^\x20-\x7E\n]/g, " ")
        .trim();
      if (cleaned.length >= 2) chunks.push(cleaned);
    }
  };

  // Inflate FlateDecode streams
  let idx = 0;
  let streamsDecoded = 0;
  while (streamsDecoded < 80) {
    const sIdx = buf.indexOf("stream", idx, "latin1");
    if (sIdx === -1) break;
    let dataStart = sIdx + 6;
    if (buf[dataStart] === 0x0d && buf[dataStart + 1] === 0x0a) dataStart += 2;
    else if (buf[dataStart] === 0x0a) dataStart += 1;
    const eIdx = buf.indexOf("endstream", dataStart, "latin1");
    if (eIdx === -1) break;
    idx = eIdx + 9;
    const slice = buf.subarray(dataStart, eIdx);
    try {
      const inflated = inflateSync(slice).toString("latin1");
      if (inflated.includes("Tj") || inflated.includes("TJ") || inflated.includes("BT")) {
        collectPdfStrings(inflated);
        streamsDecoded += 1;
      }
    } catch {
      // Non-FlateDecode or image stream; skip
    }
  }

  if (chunks.length === 0) {
    collectPdfStrings(latin);
  }

  const text = chunks
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();

  return { text, estimatedPages };
}

export async function runPdfToMarkdown(input: z.infer<typeof PdfToMarkdownRequestSchema>) {
  const safeUrl = await assertSafePublicUrlWithDns(input.url);
  const res = await fetch(safeUrl.toString(), {
    headers: {
      "User-Agent": "BaseGuardPdfExtractor/1.0 (+https://baseguard.xyz)",
      Accept: "application/pdf,*/*",
    },
    redirect: "follow",
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) {
    throw new Error(`PDF_FETCH_HTTP_${res.status}`);
  }
  const contentLength = Number(res.headers.get("content-length") || 0);
  if (contentLength > 4 * 1024 * 1024) {
    throw new Error("PDF_TOO_LARGE_MAX_4MB");
  }
  const arrayBuf = await res.arrayBuffer();
  if (arrayBuf.byteLength > 4 * 1024 * 1024) {
    throw new Error("PDF_TOO_LARGE_MAX_4MB");
  }
  const buf = Buffer.from(arrayBuf);
  if (!buf.subarray(0, 8).toString("latin1").includes("%PDF")) {
    throw new Error("NOT_A_VALID_PDF");
  }

  const { text, estimatedPages } = extractTextFromPdfBuffer(buf);
  const truncated = text.length > input.maxChars;
  const markdown = text.slice(0, input.maxChars);
  const wordCount = markdown ? markdown.split(/\s+/).filter(Boolean).length : 0;

  return {
    schemaVersion: "1.0.0",
    url: safeUrl.toString(),
    contentBytes: buf.byteLength,
    estimatedPages,
    wordCount,
    truncated,
    markdown,
    extractedAt: new Date().toISOString(),
  };
}
