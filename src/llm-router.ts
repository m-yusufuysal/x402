import { z } from "zod";

export const LLM_CHAT_PATH = "/api/v1/llm-chat";
export const LLM_CHAT_PRICE_USD = "$0.003";

export const LLM_CHAT_DESCRIPTION =
  "API-key-free multi-provider LLM inference router for AI agents (DeepSeek, Llama 3.3 70B, GPT-4o-mini, Claude Haiku via OpenRouter/Groq/DeepSeek). Protected by Paid-on-Proof HTTP 503 ($0 charged if upstream is unavailable).";

export const LLM_CHAT_INPUT_SCHEMA = {
  bodyType: "json" as const,
  bodyFields: {
    model: {
      type: "string",
      required: false,
      description:
        "Model ID (e.g. deepseek-chat, llama-3.3-70b-versatile, openai/gpt-4o-mini). Defaults to fast auto-selected model.",
    },
    messages: {
      type: "array",
      required: true,
      description: "Array of { role: 'system'|'user'|'assistant', content: string } chat messages.",
    },
    maxTokens: {
      type: "number",
      required: false,
      description: "Maximum completion tokens (16-2048, default 512).",
    },
    temperature: {
      type: "number",
      required: false,
      description: "Sampling temperature (0-1.5, default 0.2).",
    },
    referrerWallet: {
      type: "string",
      required: false,
      description: "Optional 0x wallet address to earn 10% referral cashback attribution.",
    },
  },
};

export const LlmChatRequestSchema = z.object({
  model: z.string().trim().min(2).max(120).optional(),
  messages: z
    .array(
      z.object({
        role: z.enum(["system", "user", "assistant"]),
        content: z.string().min(1).max(16000),
      })
    )
    .min(1)
    .max(24),
  maxTokens: z.number().int().min(16).max(2048).optional().default(512),
  temperature: z.number().min(0).max(1.5).optional().default(0.2),
  referrerWallet: z
    .string()
    .trim()
    .regex(/^0x[a-fA-F0-9]{40}$/)
    .optional(),
});

interface ResolvedProvider {
  provider: "openrouter" | "groq" | "deepseek" | "custom" | "pollinations";
  baseUrl: string;
  apiKey: string;
  defaultModel: string;
}

function resolveLlmProvider(requestedModel?: string): ResolvedProvider | null {
  const openRouterKey = process.env.OPENROUTER_API_KEY?.trim();
  const groqKey = process.env.GROQ_API_KEY?.trim();
  const deepSeekKey = process.env.DEEPSEEK_API_KEY?.trim();
  const customKey = process.env.LLM_ROUTER_API_KEY?.trim();
  const customUrl = process.env.LLM_ROUTER_BASE_URL?.trim();

  if (customKey && customUrl) {
    return {
      provider: "custom",
      baseUrl: customUrl.replace(/\/+$/, ""),
      apiKey: customKey,
      defaultModel: requestedModel || process.env.LLM_ROUTER_DEFAULT_MODEL || "deepseek-chat",
    };
  }
  if (groqKey && (!requestedModel || /llama|mixtral|gemma|qwen/i.test(requestedModel))) {
    return {
      provider: "groq",
      baseUrl: "https://api.groq.com/openai/v1",
      apiKey: groqKey,
      defaultModel: requestedModel || "llama-3.3-70b-versatile",
    };
  }
  if (deepSeekKey && (!requestedModel || /deepseek/i.test(requestedModel))) {
    return {
      provider: "deepseek",
      baseUrl: "https://api.deepseek.com/v1",
      apiKey: deepSeekKey,
      defaultModel: requestedModel || "deepseek-chat",
    };
  }
  if (openRouterKey) {
    return {
      provider: "openrouter",
      baseUrl: "https://openrouter.ai/api/v1",
      apiKey: openRouterKey,
      defaultModel: requestedModel || "openai/gpt-4o-mini",
    };
  }
  if (groqKey) {
    return {
      provider: "groq",
      baseUrl: "https://api.groq.com/openai/v1",
      apiKey: groqKey,
      defaultModel: "llama-3.3-70b-versatile",
    };
  }
  if (deepSeekKey) {
    return {
      provider: "deepseek",
      baseUrl: "https://api.deepseek.com/v1",
      apiKey: deepSeekKey,
      defaultModel: "deepseek-chat",
    };
  }
  return POLLINATIONS_FALLBACK;
}

// Free, key-less OpenAI-compatible fallback (always available)
const POLLINATIONS_FALLBACK: ResolvedProvider = {
  provider: "pollinations",
  baseUrl: "https://text.pollinations.ai/openai",
  apiKey: "",
  defaultModel: "openai",
};

async function callProvider(p: ResolvedProvider, input: z.infer<typeof LlmChatRequestSchema>) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (p.apiKey) headers.Authorization = `Bearer ${p.apiKey}`;
  if (p.provider === "openrouter") {
    headers["HTTP-Referer"] = "https://baseguard.xyz";
    headers["X-Title"] = "BaseGuard x402 LLM Router";
  }
  const url = p.provider === "pollinations" ? p.baseUrl : `${p.baseUrl}/chat/completions`;
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      model: p.defaultModel,
      messages: input.messages,
      max_tokens: input.maxTokens,
      temperature: input.temperature,
    }),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`LLM_UPSTREAM_HTTP_${res.status}: ${errText.slice(0, 160)}`);
  }
  return (await res.json()) as {
    model?: string;
    choices?: Array<{ message?: { content?: string }; finish_reason?: string }>;
    usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
  };
}

export async function runLlmChat(input: z.infer<typeof LlmChatRequestSchema>) {
  let resolved = resolveLlmProvider(input.model) ?? POLLINATIONS_FALLBACK;
  const t0 = Date.now();
  let data: Awaited<ReturnType<typeof callProvider>>;
  try {
    data = await callProvider(resolved, input);
    if (!data.choices?.[0]?.message?.content) throw new Error("LLM_UPSTREAM_EMPTY_COMPLETION");
  } catch (primaryErr) {
    if (resolved.provider === "pollinations") throw primaryErr;
    resolved = POLLINATIONS_FALLBACK;
    data = await callProvider(resolved, input);
  }
  const first = data.choices?.[0];
  const content = first?.message?.content ?? "";
  if (!content) {
    throw new Error("LLM_UPSTREAM_EMPTY_COMPLETION");
  }

  return {
    schemaVersion: "1.0.0",
    service: "llm-chat",
    provider: resolved.provider,
    model: data.model || resolved.defaultModel,
    content,
    finishReason: first?.finish_reason ?? "stop",
    usage: data.usage ?? null,
    latencyMs: Date.now() - t0,
    createdAt: new Date().toISOString(),
  };
}
