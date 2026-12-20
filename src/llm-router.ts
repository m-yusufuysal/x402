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
  provider: "openrouter" | "groq" | "deepseek" | "together" | "deepinfra" | "custom" | "pollinations";
  baseUrl: string;
  apiKey: string;
  defaultModel: string;
}

export interface OpenWeightModelInfo {
  id: string;
  object: "model";
  created: number;
  owned_by: string;
  license: string;
  price_usd_per_call: string;
  payment_protocol: "x402-v2";
  live: boolean;
  provider: string;
}

const OPEN_WEIGHT_ALIASES: Record<string, { deepseek?: string; openrouter?: string; groq?: string; together?: string; deepinfra?: string }> = {
  "deepseek-v3": { deepseek: "deepseek-chat", openrouter: "deepseek/deepseek-chat", together: "deepseek-ai/DeepSeek-V3", deepinfra: "deepseek-ai/DeepSeek-V3" },
  "deepseek/deepseek-chat": { deepseek: "deepseek-chat", openrouter: "deepseek/deepseek-chat" },
  "deepseek-chat": { deepseek: "deepseek-chat", openrouter: "deepseek/deepseek-chat" },
  "deepseek-r1": { deepseek: "deepseek-reasoner", openrouter: "deepseek/deepseek-r1", together: "deepseek-ai/DeepSeek-R1", deepinfra: "deepseek-ai/DeepSeek-R1" },
  "deepseek/deepseek-r1": { deepseek: "deepseek-reasoner", openrouter: "deepseek/deepseek-r1", together: "deepseek-ai/DeepSeek-R1", deepinfra: "deepseek-ai/DeepSeek-R1" },
  "deepseek-reasoner": { deepseek: "deepseek-reasoner", openrouter: "deepseek/deepseek-r1" },
  "llama-3.3-70b": { groq: "llama-3.3-70b-versatile", openrouter: "meta-llama/llama-3.3-70b-instruct", together: "meta-llama/Llama-3.3-70B-Instruct-Turbo", deepinfra: "meta-llama/Llama-3.3-70B-Instruct" },
  "qwen-2.5-72b": { openrouter: "qwen/qwen-2.5-72b-instruct", together: "Qwen/Qwen2.5-72B-Instruct-Turbo", deepinfra: "Qwen/Qwen2.5-72B-Instruct" },
  "mistral-large": { openrouter: "mistralai/mistral-large-2411" },
  "hermes-3-405b": { openrouter: "nousresearch/hermes-3-llama-3.1-405b" },
};

export function listOpenAiCompatibleModels(): { object: "list"; data: OpenWeightModelInfo[] } {
  const hasDeepSeek = Boolean(process.env.DEEPSEEK_API_KEY?.trim());
  const hasOpenRouter = Boolean(process.env.OPENROUTER_API_KEY?.trim());
  const hasGroq = Boolean(process.env.GROQ_API_KEY?.trim());
  const hasTogether = Boolean(process.env.TOGETHER_API_KEY?.trim());
  const hasDeepInfra = Boolean(process.env.DEEPINFRA_API_KEY?.trim());
  const created = 1766000000;

  const catalog: OpenWeightModelInfo[] = [
    {
      id: "deepseek-chat",
      object: "model",
      created,
      owned_by: "deepseek",
      license: "MIT (Open-Weight)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasDeepSeek || hasOpenRouter,
      provider: hasDeepSeek ? "deepseek" : hasOpenRouter ? "openrouter" : "pollinations-fallback",
    },
    {
      id: "deepseek-reasoner",
      object: "model",
      created,
      owned_by: "deepseek",
      license: "MIT (Open-Weight Reasoning R1)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasDeepSeek || hasOpenRouter || hasTogether || hasDeepInfra,
      provider: hasDeepSeek ? "deepseek" : hasOpenRouter ? "openrouter" : hasTogether ? "together" : "unconfigured",
    },
    {
      id: "deepseek-r1",
      object: "model",
      created,
      owned_by: "deepseek",
      license: "MIT (Open-Weight Alias -> deepseek-reasoner)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasDeepSeek || hasOpenRouter || hasTogether || hasDeepInfra,
      provider: hasDeepSeek ? "deepseek" : hasOpenRouter ? "openrouter" : "unconfigured",
    },
    {
      id: "llama-3.3-70b",
      object: "model",
      created,
      owned_by: "meta-llama",
      license: "Llama 3.3 Community (Open-Weight)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasGroq || hasOpenRouter || hasTogether || hasDeepInfra,
      provider: hasGroq ? "groq" : hasOpenRouter ? "openrouter" : hasTogether ? "together" : hasDeepInfra ? "deepinfra" : "requires-groq-or-openrouter-key",
    },
    {
      id: "qwen-2.5-72b",
      object: "model",
      created,
      owned_by: "qwen",
      license: "Apache-2.0 (Open-Weight)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasOpenRouter || hasTogether || hasDeepInfra,
      provider: hasOpenRouter ? "openrouter" : hasTogether ? "together" : hasDeepInfra ? "deepinfra" : "requires-openrouter-or-together-key",
    },
    {
      id: "hermes-3-405b",
      object: "model",
      created,
      owned_by: "nousresearch",
      license: "Llama 3.1 Open-Weight (Uncensored Reasoning)",
      price_usd_per_call: "$0.01",
      payment_protocol: "x402-v2",
      live: hasOpenRouter,
      provider: hasOpenRouter ? "openrouter" : "requires-openrouter-key",
    },
  ];

  return { object: "list", data: catalog.filter((m) => m.live) };
}

const OPENROUTER_ECONOMICAL_ALLOW_RE =
  /^(deepseek\/|meta-llama\/|qwen\/|mistralai\/|google\/gemma|google\/gemini-2(\.\d+)?-flash|nousresearch\/|openai\/gpt-4o-mini|anthropic\/claude-3(\.5)?-haiku|.*:free$)/i;

function sanitizeOpenRouterModel(requested?: string): string {
  const candidate = (requested || "").trim();
  if (!candidate) return "meta-llama/llama-3.3-70b-instruct:free";
  if (OPENROUTER_ECONOMICAL_ALLOW_RE.test(candidate)) return candidate;
  // Margin guard: prevent $0.01 fixed-price callers from invoking $0.10+/call flagship models
  return "meta-llama/llama-3.3-70b-instruct";
}

function resolveLlmProvider(requestedModel?: string): ResolvedProvider | null {
  const openRouterKey = process.env.OPENROUTER_API_KEY?.trim();
  const groqKey = process.env.GROQ_API_KEY?.trim();
  const deepSeekKey = process.env.DEEPSEEK_API_KEY?.trim();
  const togetherKey = process.env.TOGETHER_API_KEY?.trim();
  const deepInfraKey = process.env.DEEPINFRA_API_KEY?.trim();
  const customKey = process.env.LLM_ROUTER_API_KEY?.trim();
  const customUrl = process.env.LLM_ROUTER_BASE_URL?.trim();
  const normalizedReq = requestedModel?.trim().toLowerCase();
  const alias = normalizedReq ? OPEN_WEIGHT_ALIASES[normalizedReq] : undefined;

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
      defaultModel: alias?.groq || requestedModel || "llama-3.3-70b-versatile",
    };
  }
  if (deepSeekKey && (!requestedModel || /deepseek/i.test(requestedModel))) {
    return {
      provider: "deepseek",
      baseUrl: "https://api.deepseek.com/v1",
      apiKey: deepSeekKey,
      defaultModel: alias?.deepseek || requestedModel || "deepseek-chat",
    };
  }
  if (openRouterKey) {
    return {
      provider: "openrouter",
      baseUrl: "https://openrouter.ai/api/v1",
      apiKey: openRouterKey,
      defaultModel: sanitizeOpenRouterModel(alias?.openrouter || requestedModel),
    };
  }
  if (togetherKey) {
    return {
      provider: "together",
      baseUrl: "https://api.together.xyz/v1",
      apiKey: togetherKey,
      defaultModel: alias?.together || requestedModel || "deepseek-ai/DeepSeek-V3",
    };
  }
  if (deepInfraKey) {
    return {
      provider: "deepinfra",
      baseUrl: "https://api.deepinfra.com/v1/openai",
      apiKey: deepInfraKey,
      defaultModel: alias?.deepinfra || requestedModel || "deepseek-ai/DeepSeek-V3",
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
      defaultModel: alias?.deepseek || "deepseek-chat",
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
