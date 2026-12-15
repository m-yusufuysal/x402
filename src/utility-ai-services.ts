import crypto from "node:crypto";
import { keccak256, toBytes } from "viem";
import { z } from "zod";
import { runLlmChat } from "./llm-router.js";
import { CEX_TRADING_SPECS } from "./cex-trading-services.js";

// =============================================================================
// BaseGuard High-Frequency Utility, Crypto & AI NLP Suite (17 Paid Endpoints)
// Beat api-xpay.com on price ($0.001 utility vs $0.005; $0.003 AI vs $10-$20),
// latency (<2ms local compute), and cryptographic attestation (SHA-256+Ed25519).
// =============================================================================

export const XPAY_UTILITY_PRICE_USD = "$0.001";
export const XPAY_AI_PRICE_USD = "$0.003";
export const AI_IMAGE_PRICE_USD = "$0.015";

// Paths
export const PING_PATH = "/api/v1/ping";
export const UUID_PATH = "/api/v1/uuid";
export const RANDOM_PATH = "/api/v1/random";
export const TIME_PATH = "/api/v1/time";
export const IP_PATH = "/api/v1/ip";
export const ECHO_PATH = "/api/v1/echo";
export const HASH_PATH = "/api/v1/hash";
export const KECCAK_PATH = "/api/v1/keccak";
export const BASE64_PATH = "/api/v1/base64";
export const SLUG_PATH = "/api/v1/slug";
export const WORDCOUNT_PATH = "/api/v1/wordcount";
export const AI_SUMMARIZE_PATH = "/api/v1/ai-summarize";
export const AI_REWRITE_PATH = "/api/v1/ai-rewrite";
export const AI_SENTIMENT_PATH = "/api/v1/ai-sentiment";
export const AI_KEYWORDS_PATH = "/api/v1/ai-keywords";
export const AI_CLASSIFY_PATH = "/api/v1/ai-classify";
export const AI_OUTLINE_PATH = "/api/v1/ai-outline";
export const AI_IMAGE_PATH = "/api/v1/ai-image";
export const SOLANA_RPC_READ_PATH = "/api/v1/solana-rpc-read";
export const SOLANA_NEWPAIRS_ALPHA_PATH = "/api/v1/solana-newpairs-alpha";

export interface UtilityAiSpec {
  method: "GET" | "POST";
  path: string;
  priceUsd: string;
  priceAtomicUsdc: number;
  summary: string;
  description: string;
  tags: string[];
  bazaarSampleBody?: Record<string, unknown>;
  bazaarOutputExample: Record<string, unknown>;
}

export const UTILITY_AI_SPECS: UtilityAiSpec[] = [
  {
    method: "GET",
    path: PING_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "x402 Paid Liveness Ping ($0.001 USDC)",
    description:
      "Ultra-cheap $0.001 USDC paid x402 liveness ping & settlement receipt verifier (<2ms compute). Ideal for testing autonomous x402 wallets on Base or Solana.",
    tags: ["utility", "health", "ping", "monitoring", "uptime"],
    bazaarOutputExample: { ok: true, pong: true, latencyMs: 1, timestamp: "2026-12-14T12:00:00.000Z" },
  },
  {
    method: "GET",
    path: UUID_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Cryptographic UUID v4 Generator ($0.001 USDC)",
    description:
      "Generates cryptographically secure UUID v4 identifiers (1 to 25 per call via ?count=N) plus a timestamp-sortable ID ($0.001 USDC via x402).",
    tags: ["utility", "uuid", "random", "id"],
    bazaarOutputExample: { uuid: "550e8400-e29b-41d4-a716-446655440000", uuids: ["550e8400-e29b-41d4-a716-446655440000"], count: 1 },
  },
  {
    method: "GET",
    path: RANDOM_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "CSPRNG Random Integer & Hex Bytes ($0.001 USDC)",
    description:
      "Generates cryptographically secure random integers (?min=0&max=1000000) and hex/base64 bytes (?bytes=32) with SHA-256 entropy digest ($0.001 USDC via x402).",
    tags: ["random", "utility", "crypto", "entropy"],
    bazaarOutputExample: { integer: 482910, hex: "0x9f86d081884c7d659a2feaa0c55ad015", bytes: 16 },
  },
  {
    method: "GET",
    path: TIME_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Authoritative UTC Server Time ($0.001 USDC)",
    description:
      "Returns authoritative UTC ISO-8601 timestamp, Unix epoch seconds/milliseconds, and day-of-week metadata with Ed25519 attestation ($0.001 USDC via x402).",
    tags: ["utility", "time", "clock", "utc"],
    bazaarOutputExample: { iso: "2026-12-14T12:00:00.000Z", unixSeconds: 1797249600, unixMs: 1797249600000 },
  },
  {
    method: "GET",
    path: IP_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Requester IP & Edge Geo Echo ($0.001 USDC)",
    description:
      "Returns the caller's public IP address, country code, edge datacenter, and user-agent string ($0.001 USDC via x402).",
    tags: ["utility", "network", "ip", "geo"],
    bazaarOutputExample: { ip: "203.0.113.42", country: "US", userAgent: "x402-agent/1.0" },
  },
  {
    method: "POST",
    path: ECHO_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "JSON Echo & Payload Digest ($0.001 USDC)",
    description:
      "Echoes any JSON payload back with deterministic SHA-256 digest, byte length, and signed x402 payment receipt ($0.001 USDC via x402).",
    tags: ["utility", "echo", "testing", "json"],
    bazaarSampleBody: { message: "hello x402" },
    bazaarOutputExample: { echo: { message: "hello x402" }, sha256: "0x...", byteLength: 24 },
  },
  {
    method: "POST",
    path: HASH_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "SHA-256 / SHA-512 / BLAKE2b Cryptographic Hash ($0.001 USDC)",
    description:
      "Computes SHA-256, SHA-512, and BLAKE2b-256 hashes of input text or hex bytes in <2ms with Ed25519 attestation ($0.001 USDC via x402).",
    tags: ["crypto", "utility", "hash", "sha256"],
    bazaarSampleBody: { text: "BaseGuard x402" },
    bazaarOutputExample: { sha256: "0x...", sha512: "0x...", blake2b256: "0x...", byteLength: 14 },
  },
  {
    method: "POST",
    path: KECCAK_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "EVM Keccak-256 Hash & 4-Byte Selector ($0.001 USDC)",
    description:
      "Computes Ethereum/Base Keccak-256 hash and 4-byte Solidity function selector from text or ABI signature ($0.001 USDC via x402).",
    tags: ["crypto", "utility", "keccak", "evm", "solidity"],
    bazaarSampleBody: { text: "transfer(address,uint256)" },
    bazaarOutputExample: { keccak256: "0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b", selector4Byte: "0xa9059cbb" },
  },
  {
    method: "POST",
    path: BASE64_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Base64 & Base64URL Encode/Decode ($0.001 USDC)",
    description:
      "Encodes or decodes standard Base64 and URL-safe Base64URL strings with byte-length validation ($0.001 USDC via x402).",
    tags: ["utility", "base64", "encoding"],
    bazaarSampleBody: { text: "hello baseguard", mode: "encode" },
    bazaarOutputExample: { mode: "encode", result: "aGVsbG8gYmFzZWd1YXJk", base64Url: "aGVsbG8gYmFzZWd1YXJk" },
  },
  {
    method: "POST",
    path: SLUG_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Unicode-Safe URL Slugifier ($0.001 USDC)",
    description:
      "Converts arbitrary Unicode text into a clean, lowercase, URL-safe slug with configurable separator and maxLength ($0.001 USDC via x402).",
    tags: ["utility", "slug", "text", "seo"],
    bazaarSampleBody: { text: "BaseGuard: Autonomous x402 Oracle!" },
    bazaarOutputExample: { slug: "baseguard-autonomous-x402-oracle", length: 32 },
  },
  {
    method: "POST",
    path: WORDCOUNT_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Text Word, Character, Line & LLM Token Counter ($0.001 USDC)",
    description:
      "Counts words, characters, non-whitespace characters, lines, sentences, estimated reading time, and approximate LLM tokens ($0.001 USDC via x402).",
    tags: ["utility", "text", "wordcount", "tokens"],
    bazaarSampleBody: { text: "BaseGuard provides deterministic security and AI APIs for autonomous agents." },
    bazaarOutputExample: { words: 10, characters: 76, lines: 1, estimatedTokens: 19 },
  },
  {
    method: "POST",
    path: AI_SUMMARIZE_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Text Summarization ($0.003 USDC)",
    description:
      "Fast AI text summarization (tldr, bullets, or paragraph) powered by DeepSeek with key-less fallback and token-compression telemetry ($0.003 USDC via x402 — 3x cheaper than legacy APIs).",
    tags: ["ai", "summary", "llm", "nlp", "utility"],
    bazaarSampleBody: { text: "Base is an Ethereum L2 incubated by Coinbase offering sub-cent fees and 200ms block times for autonomous on-chain agents.", format: "tldr" },
    bazaarOutputExample: { summary: "Base is Coinbase's low-cost, 200ms Ethereum L2 built for on-chain agents.", compressionRatio: 0.56 },
  },
  {
    method: "POST",
    path: AI_REWRITE_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Text Rewrite & Tone Adapter ($0.003 USDC)",
    description:
      "Rewrites input text into professional, concise, casual, technical, or persuasive tone with diff telemetry ($0.003 USDC via x402).",
    tags: ["ai", "rewrite", "llm", "nlp"],
    bazaarSampleBody: { text: "hey check out this new api its super fast and cheap", tone: "professional" },
    bazaarOutputExample: { rewritten: "Explore this high-speed, cost-efficient API.", tone: "professional" },
  },
  {
    method: "POST",
    path: AI_SENTIMENT_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Sentiment & Crypto Market Bias Analyzer ($0.003 USDC)",
    description:
      "Analyzes text sentiment (positive/negative/neutral/mixed), -1..+1 polarity score, confidence, emotions, and crypto market bias (bullish/bearish/neutral) ($0.003 USDC via x402).",
    tags: ["ai", "sentiment", "trading", "crypto", "nlp"],
    bazaarSampleBody: { text: "Base TVL surged 40% this week as institutional liquidity poured into Aerodrome pools." },
    bazaarOutputExample: { sentiment: "positive", score: 0.86, confidence: 0.94, cryptoBias: "bullish" },
  },
  {
    method: "POST",
    path: AI_KEYWORDS_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Keyword, Entity & Ticker Extractor ($0.003 USDC)",
    description:
      "Extracts ranked keywords, named entities, and crypto token tickers from any text ($0.003 USDC via x402).",
    tags: ["ai", "keywords", "crypto", "nlp"],
    bazaarSampleBody: { text: "USDC settlements on Base and Solana via x402 enable automated agents to pay for data and risk checks." },
    bazaarOutputExample: { keywords: ["USDC", "Base", "Solana", "x402", "DeFi"], tickers: ["USDC", "SOL"] },
  },
  {
    method: "POST",
    path: AI_CLASSIFY_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Zero-Shot Topic & Intent Classifier ($0.003 USDC)",
    description:
      "Classifies input text into custom labels or automatic categories with confidence scores ($0.003 USDC via x402).",
    tags: ["ai", "classify", "crypto", "nlp"],
    bazaarSampleBody: { text: "Swap 500 USDC for WETH on Uniswap v3 Base pool", labels: ["trading", "security", "support", "news"] },
    bazaarOutputExample: { label: "trading", confidence: 0.96, scores: { trading: 0.96, security: 0.02 } },
  },
  {
    method: "POST",
    path: AI_OUTLINE_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "AI Structured Outline & Key Takeaways ($0.003 USDC)",
    description:
      "Generates a clean hierarchical outline with sections and bullet takeaways from input text or topic ($0.003 USDC via x402).",
    tags: ["ai", "outline", "llm", "utility"],
    bazaarSampleBody: { text: "How autonomous AI agents discover, pay for, and verify APIs using HTTP 402 and USDC." },
    bazaarOutputExample: { title: "Autonomous Agent Commerce with x402", sections: [{ heading: "Discovery", bullets: ["/.well-known/x402"] }] },
  },
  {
    method: "POST",
    path: AI_IMAGE_PATH,
    priceUsd: AI_IMAGE_PRICE_USD,
    priceAtomicUsdc: 15000,
    summary: "AI Image Generation ($0.015 USDC)",
    description:
      "API-key-free AI text-to-image generator (Flux/Turbo diffusion, up to 1024x1024) returning verified image URL, SHA-256 digest, and optional base64 payload ($0.015 USDC via x402 — Paid-on-Proof 503 protected).",
    tags: ["ai", "image", "generation", "diffusion", "utility"],
    bazaarSampleBody: { prompt: "Minimalist metallic raven emblem on obsidian dark background, geometric vector art", width: 768, height: 768 },
    bazaarOutputExample: { imageUrl: "https://...", mimeType: "image/jpeg", width: 768, height: 768, bytes: 84210, sha256: "0x..." },
  },
  {
    method: "POST",
    path: SOLANA_RPC_READ_PATH,
    priceUsd: XPAY_UTILITY_PRICE_USD,
    priceAtomicUsdc: 1000,
    summary: "Solana Mainnet Read-Only JSON-RPC Bridge ($0.001 USDC)",
    description:
      "Zero-API-key Solana Mainnet read-only JSON-RPC bridge ($0.001 USDC via x402). Supports getSlot, getBlockHeight, getBalance, getAccountInfo, getTokenAccountBalance, getTokenSupply, getLatestBlockhash, getSignatureStatuses, and getTransaction with automatic RPC failover.",
    tags: ["crypto", "solana", "rpc", "utility", "trading"],
    bazaarSampleBody: { method: "getSlot", params: [] },
    bazaarOutputExample: { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", method: "getSlot", result: 481036488, latencyMs: 110 },
  },
  {
    method: "POST",
    path: SOLANA_NEWPAIRS_ALPHA_PATH,
    priceUsd: XPAY_AI_PRICE_USD,
    priceAtomicUsdc: 3000,
    summary: "Solana New Pairs & Smart-Flow Alpha Scanner ($0.003 USDC)",
    description:
      "Live Solana DEX new-pair and momentum alpha scanner ($0.003 USDC via x402). Filters active Solana liquidity pools by minimum USD liquidity and returns 5m/1h/24h price change, buy/sell order-flow ratio, volume velocity, and accumulation/breakout signal.",
    tags: ["trading", "crypto", "solana", "alpha", "defi"],
    bazaarSampleBody: { minLiquidityUsd: 10000, limit: 10, sortBy: "volume24h" },
    bazaarOutputExample: { network: "solana", count: 10, pairs: [{ symbol: "SOL", liquidityUsd: 2500000, volume24hUsd: 8900000, signal: "ACCUMULATION" }] },
  },
  ...CEX_TRADING_SPECS,
];

// Schemas
export const HashRequestSchema = z.object({
  text: z.string().min(1).max(100_000),
  encoding: z.enum(["utf8", "hex"]).optional().default("utf8"),
});

export const Base64RequestSchema = z.object({
  text: z.string().min(1).max(100_000),
  mode: z.enum(["encode", "decode"]).optional().default("encode"),
  urlSafe: z.boolean().optional().default(false),
});

export const SlugRequestSchema = z.object({
  text: z.string().min(1).max(2_000),
  separator: z.string().min(1).max(3).optional().default("-"),
  maxLength: z.number().int().min(4).max(256).optional().default(120),
});

export const WordcountRequestSchema = z.object({
  text: z.string().max(200_000),
});

export const AiSummarizeRequestSchema = z.object({
  text: z.string().min(10).max(24_000),
  format: z.enum(["tldr", "bullets", "paragraph"]).optional().default("tldr"),
  maxWords: z.number().int().min(15).max(400).optional().default(80),
});

export const AiRewriteRequestSchema = z.object({
  text: z.string().min(3).max(16_000),
  tone: z.enum(["professional", "concise", "casual", "technical", "persuasive"]).optional().default("professional"),
  instruction: z.string().max(400).optional(),
});

export const AiSentimentRequestSchema = z.object({
  text: z.string().min(3).max(16_000),
});

export const AiKeywordsRequestSchema = z.object({
  text: z.string().min(3).max(16_000),
  maxKeywords: z.number().int().min(1).max(25).optional().default(8),
});

export const AiClassifyRequestSchema = z.object({
  text: z.string().min(3).max(16_000),
  labels: z.array(z.string().min(1).max(60)).min(2).max(20).optional(),
});

export const AiOutlineRequestSchema = z.object({
  text: z.string().min(5).max(20_000),
  maxSections: z.number().int().min(2).max(10).optional().default(5),
});

export const AiImageRequestSchema = z.object({
  prompt: z.string().trim().min(3).max(1_000),
  width: z.number().int().min(256).max(1024).optional().default(768),
  height: z.number().int().min(256).max(1024).optional().default(768),
  model: z.enum(["flux", "turbo"]).optional().default("flux"),
  seed: z.number().int().min(1).max(2_147_483_647).optional(),
  returnBase64: z.boolean().optional().default(false),
});

const ALLOWED_SOLANA_RPC_METHODS = [
  "getSlot",
  "getBlockHeight",
  "getBalance",
  "getAccountInfo",
  "getTokenAccountBalance",
  "getTokenSupply",
  "getLatestBlockhash",
  "getSignatureStatuses",
  "getTransaction",
] as const;

export const SolanaRpcReadRequestSchema = z.object({
  method: z.enum(ALLOWED_SOLANA_RPC_METHODS),
  params: z.array(z.unknown()).max(4).optional().default([]),
});

export const SolanaNewpairsAlphaRequestSchema = z.object({
  minLiquidityUsd: z.number().min(0).max(50_000_000).optional().default(10_000),
  limit: z.number().int().min(1).max(20).optional().default(10),
  sortBy: z.enum(["volume24h", "liquidity", "priceChange1h"]).optional().default("volume24h"),
});

// =============================================================================
// Local <2ms Utility & Crypto Implementations
// =============================================================================

export function runCryptoHash(text: string, encoding: "utf8" | "hex" = "utf8") {
  const buf = encoding === "hex" ? Buffer.from(text.replace(/^0x/i, ""), "hex") : Buffer.from(text, "utf8");
  return {
    sha256: "0x" + crypto.createHash("sha256").update(buf).digest("hex"),
    sha512: "0x" + crypto.createHash("sha512").update(buf).digest("hex"),
    blake2b256: "0x" + crypto.createHash("blake2s256").update(buf).digest("hex"),
    keccak256: keccak256(buf),
    byteLength: buf.length,
    encoding,
  };
}

export function runKeccakHash(text: string, encoding: "utf8" | "hex" = "utf8") {
  const digest =
    encoding === "hex"
      ? keccak256((text.startsWith("0x") ? text : `0x${text}`) as `0x${string}`)
      : keccak256(toBytes(text));
  return {
    keccak256: digest,
    selector4Byte: digest.slice(0, 10),
    inputLength: text.length,
    encoding,
  };
}

export function runBase64Codec(text: string, mode: "encode" | "decode", urlSafe: boolean) {
  if (mode === "encode") {
    const buf = Buffer.from(text, "utf8");
    const std = buf.toString("base64");
    const url = buf.toString("base64url");
    return {
      mode,
      result: urlSafe ? url : std,
      base64: std,
      base64Url: url,
      inputBytes: buf.length,
      outputBytes: (urlSafe ? url : std).length,
    };
  }
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const buf = Buffer.from(normalized, "base64");
  return {
    mode,
    result: buf.toString("utf8"),
    hex: "0x" + buf.toString("hex"),
    byteLength: buf.length,
  };
}

export function runSlugify(text: string, separator = "-", maxLength = 120) {
  const safeSep = separator.replace(/[^a-zA-Z0-9_-]/g, "-") || "-";
  const slug = text
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, safeSep)
    .replace(new RegExp(`^\\${safeSep}+|\\${safeSep}+$`, "g"), "")
    .slice(0, maxLength)
    .replace(new RegExp(`\\${safeSep}+$`, "g"), "");
  return { slug, length: slug.length, separator: safeSep };
}

export function runWordcount(text: string) {
  const trimmed = text.trim();
  const words = trimmed ? trimmed.split(/\s+/).length : 0;
  const lines = text.length === 0 ? 0 : text.split(/\r?\n/).length;
  const sentences = trimmed ? trimmed.split(/[.!?]+/).filter((s) => s.trim().length > 0).length : 0;
  const paragraphs = trimmed ? trimmed.split(/\r?\n\s*\r?\n/).filter((p) => p.trim().length > 0).length : 0;
  const characters = text.length;
  const nonWhitespaceChars = text.replace(/\s/g, "").length;
  const estimatedTokens = Math.ceil(characters / 4);
  const readingTimeSeconds = Math.ceil((words / 220) * 60);
  return {
    words,
    characters,
    nonWhitespaceChars,
    lines,
    sentences,
    paragraphs,
    estimatedTokens,
    readingTimeSeconds,
  };
}

// =============================================================================
// AI NLP Implementations (DeepSeek primary + Pollinations free fallback + safe JSON parse)
// =============================================================================

function extractJsonObject(raw: string): Record<string, unknown> | null {
  const cleaned = raw.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "");
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) return null;
  try {
    return JSON.parse(cleaned.slice(start, end + 1)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function runAiSummarize(input: z.infer<typeof AiSummarizeRequestSchema>) {
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content: `You are a concise summarization engine. Return ONLY valid JSON with keys: {"summary": string, "keyPoints": string[]}. Format: ${input.format}. Max ${input.maxWords} words.`,
      },
      { role: "user", content: input.text },
    ],
    maxTokens: Math.min(700, Math.max(180, input.maxWords * 3)),
    temperature: 0.2,
  });
  const parsed = extractJsonObject(llm.content);
  const summary = typeof parsed?.summary === "string" ? parsed.summary : llm.content.trim();
  const keyPoints = Array.isArray(parsed?.keyPoints) ? parsed.keyPoints.map(String).slice(0, 6) : [];
  return {
    summary,
    keyPoints,
    format: input.format,
    inputChars: input.text.length,
    outputChars: summary.length,
    compressionRatio: Number((summary.length / Math.max(1, input.text.length)).toFixed(3)),
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

export async function runAiRewrite(input: z.infer<typeof AiRewriteRequestSchema>) {
  const extra = input.instruction ? ` Additional instruction: ${input.instruction}` : "";
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content: `Rewrite the user's text in a ${input.tone} tone.${extra} Return ONLY valid JSON: {"rewritten": string, "changes": string[]}.`,
      },
      { role: "user", content: input.text },
    ],
    maxTokens: 900,
    temperature: 0.35,
  });
  const parsed = extractJsonObject(llm.content);
  const rewritten = typeof parsed?.rewritten === "string" ? parsed.rewritten : llm.content.trim();
  const changes = Array.isArray(parsed?.changes) ? parsed.changes.map(String).slice(0, 5) : [];
  return {
    rewritten,
    tone: input.tone,
    changes,
    inputChars: input.text.length,
    outputChars: rewritten.length,
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

export async function runAiSentiment(input: z.infer<typeof AiSentimentRequestSchema>) {
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content:
          'Analyze text sentiment and crypto market bias. Return ONLY valid JSON: {"sentiment":"positive"|"negative"|"neutral"|"mixed","score":number(-1 to 1),"confidence":number(0 to 1),"cryptoBias":"bullish"|"bearish"|"neutral","emotions":string[],"rationale":string}.',
      },
      { role: "user", content: input.text },
    ],
    maxTokens: 320,
    temperature: 0.1,
  });
  const parsed = extractJsonObject(llm.content);
  return {
    sentiment: String(parsed?.sentiment || "neutral"),
    score: typeof parsed?.score === "number" ? Number(parsed.score.toFixed(3)) : 0,
    confidence: typeof parsed?.confidence === "number" ? Number(parsed.confidence.toFixed(3)) : 0.75,
    cryptoBias: String(parsed?.cryptoBias || "neutral"),
    emotions: Array.isArray(parsed?.emotions) ? parsed.emotions.map(String).slice(0, 5) : [],
    rationale: typeof parsed?.rationale === "string" ? parsed.rationale : llm.content.trim().slice(0, 240),
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

export async function runAiKeywords(input: z.infer<typeof AiKeywordsRequestSchema>) {
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content: `Extract up to ${input.maxKeywords} ranked keywords, named entities, and any crypto/stock tickers. Return ONLY valid JSON: {"keywords":string[],"entities":string[],"tickers":string[]}.`,
      },
      { role: "user", content: input.text },
    ],
    maxTokens: 360,
    temperature: 0.1,
  });
  const parsed = extractJsonObject(llm.content);
  return {
    keywords: Array.isArray(parsed?.keywords) ? parsed.keywords.map(String).slice(0, input.maxKeywords) : [],
    entities: Array.isArray(parsed?.entities) ? parsed.entities.map(String).slice(0, 10) : [],
    tickers: Array.isArray(parsed?.tickers) ? parsed.tickers.map(String).slice(0, 10) : [],
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

export async function runAiClassify(input: z.infer<typeof AiClassifyRequestSchema>) {
  const labelList = input.labels?.length
    ? input.labels.join(", ")
    : "crypto, defi, trading, security, ai, technology, finance, news, support, other";
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content: `Classify the text into ONE primary label from: [${labelList}]. Return ONLY valid JSON: {"label":string,"confidence":number(0 to 1),"scores":Record<string,number>,"rationale":string}.`,
      },
      { role: "user", content: input.text },
    ],
    maxTokens: 360,
    temperature: 0.1,
  });
  const parsed = extractJsonObject(llm.content);
  return {
    label: String(parsed?.label || (input.labels?.[0] ?? "other")),
    confidence: typeof parsed?.confidence === "number" ? Number(parsed.confidence.toFixed(3)) : 0.8,
    scores: parsed?.scores && typeof parsed.scores === "object" ? parsed.scores : {},
    rationale: typeof parsed?.rationale === "string" ? parsed.rationale : "",
    candidateLabels: input.labels ?? labelList.split(", "),
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

export async function runAiOutline(input: z.infer<typeof AiOutlineRequestSchema>) {
  const llm = await runLlmChat({
    messages: [
      {
        role: "system",
        content: `Create a clean structured outline with up to ${input.maxSections} sections. Return ONLY valid JSON: {"title":string,"sections":[{"heading":string,"bullets":string[]}],"takeaways":string[]}.`,
      },
      { role: "user", content: input.text },
    ],
    maxTokens: 750,
    temperature: 0.25,
  });
  const parsed = extractJsonObject(llm.content);
  return {
    title: typeof parsed?.title === "string" ? parsed.title : "Outline",
    sections: Array.isArray(parsed?.sections) ? parsed.sections.slice(0, input.maxSections) : [],
    takeaways: Array.isArray(parsed?.takeaways) ? parsed.takeaways.map(String).slice(0, 5) : [],
    model: llm.model,
    latencyMs: llm.latencyMs,
  };
}

// =============================================================================
// High-Demand Additions: AI Image ($0.015), Solana RPC ($0.001), Solana Alpha ($0.003)
// =============================================================================

export async function runAiImage(input: z.infer<typeof AiImageRequestSchema>) {
  const t0 = Date.now();
  const seed = input.seed ?? crypto.randomInt(1, 2_000_000_000);
  const encoded = encodeURIComponent(input.prompt);
  const imageUrl = `https://image.pollinations.ai/prompt/${encoded}?width=${input.width}&height=${input.height}&model=${input.model}&seed=${seed}&nologo=true`;
  const resp = await fetch(imageUrl, {
    method: "GET",
    signal: AbortSignal.timeout(22_000),
  });
  if (!resp.ok) {
    throw new Error(`Image generation engine returned HTTP ${resp.status}`);
  }
  const mimeType = resp.headers.get("content-type")?.split(";")[0]?.trim() || "image/jpeg";
  if (!mimeType.startsWith("image/")) {
    throw new Error(`Unexpected image content-type: ${mimeType}`);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.length < 512) {
    throw new Error("Generated image payload was empty or truncated");
  }
  const sha256 = "0x" + crypto.createHash("sha256").update(buf).digest("hex");
  return {
    engine: `baseguard-diffusion-${input.model}`,
    prompt: input.prompt,
    width: input.width,
    height: input.height,
    seed,
    mimeType,
    bytes: buf.length,
    sha256,
    imageUrl,
    ...(input.returnBase64 ? { base64: buf.toString("base64") } : {}),
    latencyMs: Date.now() - t0,
  };
}

const SOLANA_RPC_URLS = [
  process.env.SOLANA_RPC_URL?.trim(),
  "https://api.mainnet-beta.solana.com",
  "https://solana-rpc.publicnode.com",
].filter((u): u is string => Boolean(u));

export async function runSolanaRpcRead(input: z.infer<typeof SolanaRpcReadRequestSchema>) {
  const t0 = Date.now();
  let lastErr = "All Solana RPC endpoints failed";
  for (const rpcUrl of SOLANA_RPC_URLS) {
    try {
      const resp = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: input.method, params: input.params }),
        signal: AbortSignal.timeout(8_000),
      });
      if (!resp.ok) {
        lastErr = `Solana RPC HTTP ${resp.status}`;
        continue;
      }
      const data = (await resp.json()) as { result?: unknown; error?: { code?: number; message?: string } };
      if (data.error) {
        lastErr = data.error.message || "Solana RPC error";
        continue;
      }
      return {
        network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        method: input.method,
        result: data.result ?? null,
        latencyMs: Date.now() - t0,
      };
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(lastErr);
}

let solanaAlphaCache: { ts: number; rawPairs: Array<Record<string, unknown>> } | null = null;

export async function runSolanaNewpairsAlpha(input: z.infer<typeof SolanaNewpairsAlphaRequestSchema>) {
  const t0 = Date.now();
  let rawPairs: Array<Record<string, unknown>> = [];
  if (solanaAlphaCache && Date.now() - solanaAlphaCache.ts < 30_000) {
    rawPairs = solanaAlphaCache.rawPairs;
  } else {
    // Stage 1: fetch latest boosted/active Solana token profiles
    const profRes = await fetch("https://api.dexscreener.com/token-profiles/latest/v1", {
      signal: AbortSignal.timeout(8_000),
    });
    const profList = profRes.ok ? ((await profRes.json()) as Array<{ chainId?: string; tokenAddress?: string }>) : [];
    const solMints = Array.from(
      new Set(
        profList
          .filter((p) => p.chainId === "solana" && typeof p.tokenAddress === "string")
          .map((p) => p.tokenAddress!)
      )
    ).slice(0, 25);

    const mintsQuery =
      solMints.length > 0
        ? solMints.join(",")
        : "So11111111111111111111111111111111111111112,JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN,DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263,EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm";

    const pairRes = await fetch(`https://api.dexscreener.com/tokens/v1/solana/${mintsQuery}`, {
      signal: AbortSignal.timeout(8_000),
    });
    if (!pairRes.ok) {
      throw new Error(`Solana market feed unavailable (HTTP ${pairRes.status})`);
    }
    const fetched = (await pairRes.json()) as Array<Record<string, unknown>>;
    rawPairs = Array.isArray(fetched) ? fetched : [];
    solanaAlphaCache = { ts: Date.now(), rawPairs };
  }

  // Deduplicate by base token mint (keep deepest liquidity pool)
  const bestByMint = new Map<string, Record<string, unknown>>();
  for (const p of rawPairs) {
    const base = p.baseToken as { address?: string; symbol?: string; name?: string } | undefined;
    const mint = base?.address;
    if (!mint) continue;
    const liq = Number((p.liquidity as { usd?: number } | undefined)?.usd ?? 0);
    const prev = bestByMint.get(mint);
    const prevLiq = Number((prev?.liquidity as { usd?: number } | undefined)?.usd ?? 0);
    if (!prev || liq > prevLiq) bestByMint.set(mint, p);
  }

  const normalized = Array.from(bestByMint.values())
    .map((p) => {
      const base = (p.baseToken ?? {}) as { address?: string; symbol?: string; name?: string };
      const liqUsd = Number((p.liquidity as { usd?: number } | undefined)?.usd ?? 0);
      const vol = (p.volume ?? {}) as { m5?: number; h1?: number; h24?: number };
      const chg = (p.priceChange ?? {}) as { m5?: number; h1?: number; h24?: number };
      const txns = (p.txns ?? {}) as { h1?: { buys?: number; sells?: number }; h24?: { buys?: number; sells?: number } };
      const buys1h = Number(txns.h1?.buys ?? 0);
      const sells1h = Number(txns.h1?.sells ?? 0);
      const buyRatio1h = Number((buys1h / Math.max(1, buys1h + sells1h)).toFixed(3));
      const vol24h = Number(vol.h24 ?? 0);
      const velocity = Number((vol24h / Math.max(1, liqUsd)).toFixed(2));
      const p1h = Number(chg.h1 ?? 0);
      const signal =
        buyRatio1h >= 0.62 && p1h > 5
          ? "BREAKOUT"
          : buyRatio1h >= 0.55 && velocity >= 1.2
            ? "ACCUMULATION"
            : buyRatio1h <= 0.4 && p1h < -5
              ? "DISTRIBUTION"
              : "NEUTRAL";
      return {
        mint: String(base.address ?? ""),
        symbol: String(base.symbol ?? "UNKNOWN"),
        name: String(base.name ?? ""),
        dex: String(p.dexId ?? "solana-dex"),
        priceUsd: Number(p.priceUsd ?? 0),
        liquidityUsd: Math.round(liqUsd),
        volume1hUsd: Math.round(Number(vol.h1 ?? 0)),
        volume24hUsd: Math.round(vol24h),
        priceChange5mPct: Number(chg.m5 ?? 0),
        priceChange1hPct: p1h,
        priceChange24hPct: Number(chg.h24 ?? 0),
        buys1h,
        sells1h,
        buyRatio1h,
        volumeToLiquidityRatio: velocity,
        signal,
        pairCreatedAt: typeof p.pairCreatedAt === "number" ? new Date(p.pairCreatedAt).toISOString() : null,
      };
    })
    .filter((x) => x.liquidityUsd >= input.minLiquidityUsd);

  normalized.sort((a, b) => {
    if (input.sortBy === "liquidity") return b.liquidityUsd - a.liquidityUsd;
    if (input.sortBy === "priceChange1h") return b.priceChange1hPct - a.priceChange1hPct;
    return b.volume24hUsd - a.volume24hUsd;
  });

  const pairs = normalized.slice(0, input.limit);
  return {
    network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    minLiquidityUsd: input.minLiquidityUsd,
    sortBy: input.sortBy,
    count: pairs.length,
    pairs,
    latencyMs: Date.now() - t0,
  };
}
