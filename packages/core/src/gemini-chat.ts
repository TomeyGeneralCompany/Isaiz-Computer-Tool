import { GoogleGenAI, ThinkingLevel, type FunctionDeclaration } from "@google/genai";
import type { ChatProgressOptions } from "./ollama-chat";

export type GeminiAugmentMode = "fallback" | "stage" | "hybrid";
export type GeminiAugmentStage = "READ" | "ANALYZE" | "EXPERIMENT" | "REVIEW" | "REPORT" | "ALL";

export interface GeminiAugmentConfig {
  enabled: boolean;
  apiKey: string;
  model: string;
  fallbackModel?: string;
  mode: GeminiAugmentMode;
  stages: Set<GeminiAugmentStage>;
  maxCallsPerRun: number;
  timeoutMs: number;
  minIntervalMs: number;
  fallbackToOllama: boolean;
  useVertexAI: boolean;
  thinkingLevel?: ThinkingLevel;
}

export interface GeminiContentPart {
  text?: string;
}

export interface GeminiContentMessage {
  role: "user" | "model";
  parts: GeminiContentPart[];
}

export interface GeminiGenerateClient {
  models: {
    generateContent(params: Record<string, unknown>): Promise<{
      text?: string;
      functionCalls?: Array<{ id?: string; name?: string; args?: Record<string, unknown> }>;
      candidates?: Array<{ finishReason?: string }>;
      usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
    }>;
  };
}

export type GeminiClientFactory = (apiKey: string) => GeminiGenerateClient;

const DEPRECATED_GEMINI_MODELS = new Set([
  "gemini-1.5-flash",
  "gemini-1.5-pro",
  "gemini-pro",
  "gemini-2.0-flash",
  "gemini-2.0-pro",
  "gemini-2.0-flash-thinking",
]);

const VALID_STAGES = new Set<GeminiAugmentStage>([
  "READ",
  "ANALYZE",
  "EXPERIMENT",
  "REVIEW",
  "REPORT",
  "ALL",
]);

const THINKING_LEVEL_MAP: Record<string, ThinkingLevel> = {
  MINIMAL: ThinkingLevel.MINIMAL,
  LOW: ThinkingLevel.LOW,
  MEDIUM: ThinkingLevel.MEDIUM,
  HIGH: ThinkingLevel.HIGH,
  XHIGH: ThinkingLevel.XHIGH,
};

let _testClientFactory: GeminiClientFactory | null = null;

/** Test-only hook for deterministic offline verification without network calls. */
export function setGeminiClientFactoryForTesting(factory: GeminiClientFactory | null): void {
  _testClientFactory = factory;
}

function createDefaultGeminiClient(apiKey: string, useVertexAI = false): GeminiGenerateClient {
  return new GoogleGenAI({
    apiKey,
    ...(useVertexAI ? { vertexai: true } : {}),
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  }) as unknown as GeminiGenerateClient;
}

function parseStages(raw: string | undefined): Set<GeminiAugmentStage> {
  const text = (raw ?? "ANALYZE,EXPERIMENT,REVIEW").trim();
  if (!text || text.toUpperCase() === "NONE") return new Set();
  const out = new Set<GeminiAugmentStage>();
  for (const part of text.split(",")) {
    const stage = part.trim().toUpperCase() as GeminiAugmentStage;
    if (!stage) continue;
    if (!VALID_STAGES.has(stage)) {
      throw new Error(`Invalid GEMINI_AUGMENT_STAGES entry: ${stage}`);
    }
    out.add(stage);
  }
  return out;
}

function parseThinkingLevel(raw: string | undefined, model: string): ThinkingLevel | undefined {
  const cleaned = (raw || "").trim().toUpperCase();
  if (!cleaned) return undefined;
  const level = THINKING_LEVEL_MAP[cleaned];
  if (!level) throw new Error(`Invalid GEMINI_THINKING_LEVEL: ${raw}`);
  const isGemini4 = /^gemini-4-(?:hydrogen|neon|argon|carbon)$/.test(model);
  if (isGemini4 && level === ThinkingLevel.MINIMAL) {
    throw new Error(`GEMINI_THINKING_LEVEL=MINIMAL is not supported on ${model}`);
  }
  if (level === ThinkingLevel.XHIGH && !["gemini-4-neon", "gemini-4-hydrogen"].includes(model)) {
    throw new Error(`GEMINI_THINKING_LEVEL=XHIGH is only supported on gemini-4-neon and gemini-4-hydrogen`);
  }
  return level;
}

/**
 * Resolve Gemini augmentation configuration from environment variables.
 *
 * When GEMINI_API_KEY is unset/empty, augmentation is completely disabled and
 * local Qwen/Ollama runs identically to default behavior.
 *
 * When GEMINI_API_KEY is provided (and GEMINI_AUGMENT_ENABLED is not "false"),
 * augmentation defaults to mode="fallback" (Qwen-first: local Qwen handles every
 * turn first, and Gemini steps in ONLY when Qwen struggles — rejected lead/experiment,
 * malformed JSON, rejected review, or transport error) across ANALYZE,EXPERIMENT,REVIEW
 * with model="gemini-4-hydrogen" (MEDIUM thinking), 5s pacing, and bounded per-run call cap (default 40).
 */
export function resolveGeminiAugmentConfig(
  env: Record<string, string | undefined> = process.env,
): GeminiAugmentConfig {
  const apiKey = (env.GEMINI_API_KEY || "").trim();
  const model = (env.GEMINI_MODEL || "gemini-4-hydrogen").trim();
  if (!model || !/^[a-z0-9._-]+$/i.test(model)) {
    throw new Error(`Invalid GEMINI_MODEL: ${model}`);
  }
  if (DEPRECATED_GEMINI_MODELS.has(model.toLowerCase())) {
    throw new Error(`Deprecated GEMINI_MODEL "${model}" is unsupported; use gemini-4-hydrogen or another active Gemini model`);
  }

  const rawMode = (env.GEMINI_AUGMENT_MODE || "fallback").trim().toLowerCase();
  if (rawMode !== "fallback" && rawMode !== "stage" && rawMode !== "hybrid") {
    throw new Error(`GEMINI_AUGMENT_MODE must be "fallback", "stage", or "hybrid" (received "${rawMode}")`);
  }
  const mode: GeminiAugmentMode = rawMode;
  const stages = parseStages(env.GEMINI_AUGMENT_STAGES);

  const maxCallsRaw = env.GEMINI_MAX_CALLS_PER_RUN ?? "40";
  const maxCallsPerRun = Number(maxCallsRaw);
  if (!Number.isSafeInteger(maxCallsPerRun) || maxCallsPerRun < 1 || maxCallsPerRun > 500) {
    throw new Error("GEMINI_MAX_CALLS_PER_RUN must be an integer between 1 and 500");
  }

  const timeoutRaw = env.GEMINI_TIMEOUT_MS ?? "120000";
  const timeoutMs = Number(timeoutRaw);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 5000 || timeoutMs > 300000) {
    throw new Error("GEMINI_TIMEOUT_MS must be an integer between 5000 and 300000");
  }

  const minIntervalRaw = env.GEMINI_MIN_INTERVAL_MS ?? "5000";
  const minIntervalMs = Number(minIntervalRaw);
  if (!Number.isSafeInteger(minIntervalMs) || minIntervalMs < 0 || minIntervalMs > 120000) {
    throw new Error("GEMINI_MIN_INTERVAL_MS must be an integer between 0 and 120000");
  }

  const rawFallbackModel = (
    env.GEMINI_FALLBACK_MODEL ?? (model === "gemini-4-hydrogen" ? "gemini-3.1-flash-lite" : "")
  ).trim();
  let fallbackModel: string | undefined;
  if (rawFallbackModel && rawFallbackModel.toLowerCase() !== "none" && rawFallbackModel !== model) {
    if (!/^[a-z0-9._-]+$/i.test(rawFallbackModel)) {
      throw new Error(`Invalid GEMINI_FALLBACK_MODEL: ${rawFallbackModel}`);
    }
    if (DEPRECATED_GEMINI_MODELS.has(rawFallbackModel.toLowerCase())) {
      throw new Error(`Deprecated GEMINI_FALLBACK_MODEL "${rawFallbackModel}" is unsupported`);
    }
    fallbackModel = rawFallbackModel;
  }

  const explicitEnabled = (env.GEMINI_AUGMENT_ENABLED || "").trim().toLowerCase();
  if (explicitEnabled && explicitEnabled !== "true" && explicitEnabled !== "false") {
    throw new Error('GEMINI_AUGMENT_ENABLED must be "true" or "false"');
  }
  const fallbackRaw = (env.GEMINI_FALLBACK_TO_OLLAMA || "true").trim().toLowerCase();
  const fallbackToOllama = fallbackRaw !== "false";
  const useVertexAI = (env.GEMINI_USE_VERTEXAI || "").trim().toLowerCase() === "true";

  const enabled = Boolean(apiKey) && explicitEnabled !== "false" && stages.size > 0;
  // Default gemini-4-hydrogen / gemini-4-neon to MEDIUM thinking (instead of implicit HIGH)
  // to lower latency, prevent 90s+ timeouts, and conserve token/RPM quota.
  const explicitThinking = parseThinkingLevel(env.GEMINI_THINKING_LEVEL, model);
  const thinkingLevel =
    explicitThinking ??
    (model === "gemini-4-hydrogen" || model === "gemini-4-neon" ? ThinkingLevel.MEDIUM : undefined);

  return {
    enabled,
    apiKey,
    model,
    ...(fallbackModel ? { fallbackModel } : {}),
    mode,
    stages,
    maxCallsPerRun,
    timeoutMs,
    minIntervalMs,
    fallbackToOllama,
    useVertexAI,
    ...(thinkingLevel ? { thinkingLevel } : {}),
  };
}

/** Decide whether Gemini should handle the current controller-regulated turn. */
export function shouldUseGeminiForStage(
  config: GeminiAugmentConfig,
  stage: string | null | undefined,
  escalatedFromQwen: boolean,
  isHighPriorityLead = false,
): boolean {
  if (!config.enabled || !config.apiKey) return false;
  const normalized = (stage || "").trim().toUpperCase() as GeminiAugmentStage;
  const stageMatch = config.stages.has("ALL") || (normalized ? config.stages.has(normalized) : false);
  if (!stageMatch) return false;
  if (config.mode === "stage") return true;
  if (config.mode === "hybrid") return escalatedFromQwen || isHighPriorityLead;
  return escalatedFromQwen;
}

/** Strip Qwen-only control tokens while preserving all controller facts and schemas. */
function cleanModelText(text: string): string {
  return text.replace(/(?:^|\s)\/no_think\b/g, "").trim();
}

/**
 * Translate Ollama-shaped chat messages into Gemini `systemInstruction` + alternating
 * `user` / `model` contents. Controller prompts, evidence excerpts, and constraints
 * are preserved verbatim.
 */
export function translateMessagesToGemini(
  messages: ReadonlyArray<{ role: string; content?: string; tool_calls?: Array<{ function?: { name?: string; arguments?: unknown } }> }>,
): { systemInstruction?: string; contents: GeminiContentMessage[] } {
  const systemParts: string[] = [];
  const contents: GeminiContentMessage[] = [];

  for (const msg of messages) {
    const rawContent = typeof msg.content === "string" ? cleanModelText(msg.content) : "";
    if (msg.role === "system") {
      if (rawContent) systemParts.push(rawContent);
      continue;
    }

    let text = rawContent;
    if (msg.role === "assistant" && Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0 && !text) {
      text = JSON.stringify({ tool_calls: msg.tool_calls });
    }
    if (!text) continue;

    const role: "user" | "model" = msg.role === "assistant" ? "model" : "user";
    const last = contents[contents.length - 1];
    if (last && last.role === role) {
      last.parts.push({ text });
    } else {
      contents.push({ role, parts: [{ text }] });
    }
  }

  // Gemini requires the conversation to begin with a user turn.
  if (contents.length === 0) {
    contents.push({ role: "user", parts: [{ text: "Return the next valid controller action." }] });
  } else if (contents[0].role !== "user") {
    contents.unshift({ role: "user", parts: [{ text: "Continue the controller-regulated investigation." }] });
  }

  return {
    ...(systemParts.length ? { systemInstruction: systemParts.join("\n\n") } : {}),
    contents,
  };
}

/** Recursively sanitize JSON schema for Gemini `responseJsonSchema` / `parametersJsonSchema`. */
export function sanitizeGeminiJsonSchema(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map((item) => sanitizeGeminiJsonSchema(item));
  if (!schema || typeof schema !== "object") return schema;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(schema as Record<string, unknown>)) {
    if (key === "$schema" || key === "$id" || key === "examples") continue;
    out[key] = sanitizeGeminiJsonSchema(value);
  }
  return out;
}

/** Translate Ollama/OpenAI tool specs into Gemini FunctionDeclarations. */
export function translateToolsToGemini(
  tools: ReadonlyArray<{ type?: string; function?: { name?: string; description?: string; parameters?: unknown } }> | undefined,
): FunctionDeclaration[] {
  if (!Array.isArray(tools) || tools.length === 0) return [];
  const declarations: FunctionDeclaration[] = [];
  for (const tool of tools) {
    const fn = tool?.function;
    if (!fn?.name) continue;
    declarations.push({
      name: fn.name,
      ...(fn.description ? { description: fn.description } : {}),
      ...(fn.parameters ? { parametersJsonSchema: sanitizeGeminiJsonSchema(fn.parameters) } : {}),
    });
  }
  return declarations;
}

export function sanitizeGeminiErrorMessage(error: unknown, apiKey?: string): string {
  let msg = error instanceof Error ? error.message : String(error ?? "unknown_gemini_error");
  if (apiKey && apiKey.length >= 6) {
    msg = msg.split(apiKey).join("[REDACTED_GEMINI_KEY]");
  }
  msg = msg.replace(/AIza[0-9A-Za-z_-]{20,}/g, "[REDACTED_GEMINI_KEY]");
  msg = msg.replace(/AQ\.[0-9A-Za-z._-]{20,}/g, "[REDACTED_GEMINI_KEY]");
  return msg.slice(0, 300);
}

export function parseGeminiRetryAfterMs(message: string): number | undefined {
  const match = message.match(/(?:retry(?:\s+in\s+|\s+after\s+|Delay["':\s]+))(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds?)?/i);
  if (!match) return undefined;
  const value = Number(match[1]);
  if (!Number.isFinite(value) || value <= 0) return undefined;
  const unit = (match[2] || "s").toLowerCase();
  const ms = unit === "ms" ? Math.round(value) : Math.round(value * 1000);
  return Math.min(300_000, Math.max(5_000, ms));
}

export function isGeminiFallbackableError(error: unknown, apiKey?: string): {
  fallbackable: boolean;
  isRateLimit: boolean;
  isHighDemand: boolean;
  isTimeout: boolean;
  isPermanentAuthError: boolean;
  retryAfterMs?: number;
  reason: string;
} {
  const reason = sanitizeGeminiErrorMessage(error, apiKey);
  const status = typeof (error as any)?.status === "number" ? (error as any).status : 0;
  const isRateLimit =
    status === 429 ||
    /\b429\b|RESOURCE_EXHAUSTED|rate[_\s-]?limit|quota/i.test(reason);
  const isHighDemand =
    status === 503 ||
    /\b503\b|UNAVAILABLE|high demand|overloaded/i.test(reason);
  const isTimeout =
    status === 504 ||
    /DEADLINE_EXCEEDED|timed out|ETIMEDOUT/i.test(reason);
  const isTransient =
    isRateLimit ||
    isHighDemand ||
    isTimeout ||
    status === 500 ||
    status === 502 ||
    /INTERNAL|ECONNRESET|EAI_AGAIN|fetch failed|network/i.test(reason);
  const isAuthOrConfig =
    status === 400 ||
    status === 401 ||
    status === 403 ||
    status === 404 ||
    /API_KEY_INVALID|PERMISSION_DENIED|NOT_FOUND/i.test(reason);
  // Even on auth/400/404 in hybrid augmentation mode, falling back to local Qwen
  // keeps an autonomous local hunt alive while logging the exact sanitized reason.
  const isPermanentAuthError =
    status === 401 ||
    status === 403 ||
    /API_KEY_INVALID|API key not valid|PERMISSION_DENIED/i.test(reason);
  const retryAfterMs = parseGeminiRetryAfterMs(reason);
  return {
    fallbackable: isTransient || isAuthOrConfig,
    isRateLimit,
    isHighDemand,
    isTimeout,
    isPermanentAuthError,
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
    reason,
  };
}

/** Adaptive exponential backoff cooldown so repeated 503/429 spikes cool down gracefully. */
export function computeGeminiCooldownMs(
  info: { isRateLimit: boolean; retryAfterMs?: number },
  consecutiveFailures: number,
): number {
  const streak = Math.max(1, consecutiveFailures);
  if (info.isRateLimit) {
    const exp = 60_000 * Math.pow(2, Math.min(streak - 1, 2)); // 60s -> 120s -> 180s
    return Math.min(180_000, Math.max(info.retryAfterMs ?? 0, exp));
  }
  const exp = 20_000 * Math.pow(2, Math.min(streak - 1, 3)); // 20s -> 40s -> 80s -> 160s
  return Math.min(180_000, Math.max(info.retryAfterMs ?? 0, exp));
}

let _lastGeminiCallCompletedAt = 0;

function sleepWithSignal(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason ?? new DOMException("Gemini pacing sleep aborted", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export interface GeminiChatCallOptions extends ChatProgressOptions {
  config?: GeminiAugmentConfig;
  clientFactory?: GeminiClientFactory;
  enforcePacingInTests?: boolean;
}

/**
 * Execute one controller-bounded turn against the Gemini API and return an
 * Ollama-compatible response envelope so all downstream controller gates
 * (`decodeAuditAction`, `stageLock`, `workflow.validate`, isolated verifier)
 * apply identically to Gemini and local Qwen.
 */
export async function postGeminiChat(
  payload: Record<string, unknown>,
  signal: AbortSignal,
  options: GeminiChatCallOptions = {},
): Promise<{
  model: string;
  done: boolean;
  done_reason?: string;
  message: {
    role: "assistant";
    content: string;
    tool_calls?: Array<{ function: { name: string; arguments: Record<string, unknown> } }>;
  };
  prompt_eval_count?: number;
  eval_count?: number;
  total_duration: number;
  client_queue_ms: number;
  provider: "gemini";
}> {
  signal.throwIfAborted();
  const config = options.config ?? resolveGeminiAugmentConfig();
  if (!config.apiKey) {
    throw new Error("GEMINI_API_KEY is required for Gemini transport");
  }

  const messages = Array.isArray(payload.messages)
    ? (payload.messages as Array<{ role: string; content?: string; tool_calls?: Array<{ function?: { name?: string; arguments?: unknown } }> }>)
    : [];
  const { systemInstruction, contents } = translateMessagesToGemini(messages);

  const requestConfig: Record<string, unknown> = {};
  if (systemInstruction) requestConfig.systemInstruction = systemInstruction;

  if (payload.format && typeof payload.format === "object") {
    requestConfig.responseMimeType = "application/json";
    requestConfig.responseJsonSchema = sanitizeGeminiJsonSchema(payload.format);
  } else if (Array.isArray(payload.tools) && payload.tools.length > 0) {
    const declarations = translateToolsToGemini(payload.tools as any);
    if (declarations.length > 0) {
      requestConfig.tools = [{ functionDeclarations: declarations }];
    }
  }

  if (config.thinkingLevel) {
    requestConfig.thinkingConfig = { thinkingLevel: config.thinkingLevel };
  }

  const isMockClient = Boolean(options.clientFactory || _testClientFactory);
  const client = options.clientFactory
    ? options.clientFactory(config.apiKey)
    : _testClientFactory
      ? _testClientFactory(config.apiKey)
      : createDefaultGeminiClient(config.apiKey, config.useVertexAI);

  if (config.minIntervalMs > 0 && (!isMockClient || options.enforcePacingInTests) && _lastGeminiCallCompletedAt > 0) {
    const waitMs = config.minIntervalMs - (Date.now() - _lastGeminiCallCompletedAt);
    if (waitMs > 0) {
      await sleepWithSignal(waitMs, signal);
    }
  }

  const invokeModel = (targetModel: string, cfg: Record<string, unknown>) =>
    new Promise<Awaited<ReturnType<GeminiGenerateClient["models"]["generateContent"]>>>(
      (resolve, reject) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        let onAbort: (() => void) | undefined;
        let settled = false;
        const done = (fn: () => void) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (onAbort) signal.removeEventListener("abort", onAbort);
          fn();
        };

        onAbort = () => done(() => reject(signal.reason ?? new DOMException("Gemini request aborted", "AbortError")));
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        timer = setTimeout(
          () => done(() => reject(new Error(`Gemini request timed out after ${config.timeoutMs}ms`))),
          config.timeoutMs,
        );

        client.models
          .generateContent({
            model: targetModel,
            contents,
            config: cfg,
          })
          .then((res) => done(() => resolve(res)))
          .catch((err) => done(() => reject(err)));
      },
    );

  const startedAt = Date.now();
  let usedModel = config.model;
  let response: Awaited<ReturnType<GeminiGenerateClient["models"]["generateContent"]>>;
  try {
    response = await invokeModel(config.model, requestConfig);
  } catch (primaryErr) {
    const errInfo = isGeminiFallbackableError(primaryErr, config.apiKey);
    if ((errInfo.isHighDemand || errInfo.isTimeout) && config.fallbackModel && config.fallbackModel !== config.model && !signal.aborted) {
      // Primary model hit 503 high demand; pause briefly and retry once on the lighter fallback model.
      if (!isMockClient) {
        await sleepWithSignal(2000, signal);
      }
      const fallbackConfig: Record<string, unknown> = { ...requestConfig };
      if (config.fallbackModel === "gemini-3.1-flash-lite") {
        fallbackConfig.thinkingConfig = { thinkingLevel: ThinkingLevel.LOW };
      } else if (config.thinkingLevel === ThinkingLevel.XHIGH && !["gemini-4-neon", "gemini-4-hydrogen"].includes(config.fallbackModel)) {
        fallbackConfig.thinkingConfig = { thinkingLevel: ThinkingLevel.MEDIUM };
      }
      usedModel = config.fallbackModel;
      response = await invokeModel(config.fallbackModel, fallbackConfig);
    } else {
      _lastGeminiCallCompletedAt = Date.now();
      throw primaryErr;
    }
  }
  _lastGeminiCallCompletedAt = Date.now();

  const text = typeof response.text === "string" ? response.text.trim() : "";
  const toolCalls = Array.isArray(response.functionCalls)
    ? response.functionCalls
        .filter((fc): fc is { name: string; args?: Record<string, unknown> } => typeof fc?.name === "string" && fc.name.length > 0)
        .map((fc) => ({
          function: {
            name: fc.name,
            arguments: fc.args && typeof fc.args === "object" && !Array.isArray(fc.args) ? fc.args : {},
          },
        }))
    : [];

  if (!text && toolCalls.length === 0) {
    throw new Error("Gemini returned empty content and no tool calls");
  }

  options.onProgress?.({
    contentCharacters: text.length,
    thinkingCharacters: 0,
    toolCalls: toolCalls.length,
  });

  const elapsedMs = Math.max(1, Date.now() - startedAt);
  const finishReason = response.candidates?.[0]?.finishReason;
  return {
    model: usedModel,
    done: true,
    done_reason: typeof finishReason === "string" ? finishReason.toLowerCase() : "stop",
    message: {
      role: "assistant",
      content: text,
      ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
    },
    prompt_eval_count: response.usageMetadata?.promptTokenCount,
    eval_count: response.usageMetadata?.candidatesTokenCount,
    total_duration: elapsedMs * 1e6,
    client_queue_ms: 0,
    provider: "gemini",
  };
}
