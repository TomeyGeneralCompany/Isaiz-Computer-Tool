import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  resolveGeminiAugmentConfig,
  shouldUseGeminiForStage,
  translateMessagesToGemini,
  translateToolsToGemini,
  sanitizeGeminiJsonSchema,
  sanitizeGeminiErrorMessage,
  isGeminiFallbackableError,
  parseGeminiRetryAfterMs,
  computeGeminiCooldownMs,
  postGeminiChat,
  setGeminiClientFactoryForTesting,
} from "../packages/core/src/gemini-chat";
import { runLocalAudit } from "../packages/security-solver/src/local-ollama-runner";
import { runEvidenceOnlyReview } from "../packages/security-solver/src/evidence-only-review";

// 1. Config defaults & validation
{
  const disabled = resolveGeminiAugmentConfig({});
  assert.equal(disabled.enabled, false, "Gemini must stay disabled when GEMINI_API_KEY is unset");

  const pluggedIn = resolveGeminiAugmentConfig({ GEMINI_API_KEY: "test-placeholder-key" });
  assert.equal(pluggedIn.enabled, true, "Setting GEMINI_API_KEY must enable Qwen-first fallback augmentation by default");
  assert.equal(pluggedIn.model, "gemini-4-hydrogen");
  assert.equal(pluggedIn.mode, "fallback");
  assert.deepEqual([...pluggedIn.stages].sort(), ["ANALYZE", "EXPERIMENT", "REVIEW"]);
  assert.equal(pluggedIn.maxCallsPerRun, 40);
  assert.equal(pluggedIn.fallbackToOllama, true);

  // Default Qwen-first fallback mode: Qwen runs first; Gemini steps in only when Qwen struggles
  assert.equal(shouldUseGeminiForStage(pluggedIn, "ANALYZE", false), false);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "ANALYZE", true), true);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "EXPERIMENT", false), false);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "EXPERIMENT", true), true);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "REVIEW", false), false);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "REVIEW", true), true);
  assert.equal(shouldUseGeminiForStage(pluggedIn, "READ", true), false);

  // Explicit stage subset restricts escalation to configured stages
  const fallbackCfg = resolveGeminiAugmentConfig({
    GEMINI_API_KEY: "test-placeholder-key",
    GEMINI_AUGMENT_MODE: "fallback",
    GEMINI_AUGMENT_STAGES: "ANALYZE,EXPERIMENT",
  });
  assert.equal(shouldUseGeminiForStage(fallbackCfg, "ANALYZE", false), false);
  assert.equal(shouldUseGeminiForStage(fallbackCfg, "ANALYZE", true), true);
  assert.equal(shouldUseGeminiForStage(fallbackCfg, "EXPERIMENT", true), true);
  assert.equal(shouldUseGeminiForStage(fallbackCfg, "REVIEW", true), false);

  // Stage mode triggers directly in matching stages without waiting for Qwen failure
  const stageCfg = resolveGeminiAugmentConfig({
    GEMINI_API_KEY: "test-placeholder-key",
    GEMINI_AUGMENT_MODE: "stage",
    GEMINI_AUGMENT_STAGES: "EXPERIMENT,REVIEW",
  });
  assert.equal(shouldUseGeminiForStage(stageCfg, "EXPERIMENT", false), true);
  assert.equal(shouldUseGeminiForStage(stageCfg, "REVIEW", false), true);
  assert.equal(shouldUseGeminiForStage(stageCfg, "ANALYZE", true), false);

  // Explicit opt-out works even when key is present
  const optedOut = resolveGeminiAugmentConfig({
    GEMINI_API_KEY: "test-placeholder-key",
    GEMINI_AUGMENT_ENABLED: "false",
  });
  assert.equal(optedOut.enabled, false);

  // Deprecated models and unsupported thinking levels must be rejected
  assert.throws(() => resolveGeminiAugmentConfig({ GEMINI_API_KEY: "k", GEMINI_MODEL: "gemini-1.5-flash" }));
  assert.throws(() => resolveGeminiAugmentConfig({ GEMINI_API_KEY: "k", GEMINI_MODEL: "gemini-2.0-flash" }));
  assert.throws(() => resolveGeminiAugmentConfig({ GEMINI_API_KEY: "k", GEMINI_THINKING_LEVEL: "MINIMAL" }));
  const highThink = resolveGeminiAugmentConfig({ GEMINI_API_KEY: "k", GEMINI_THINKING_LEVEL: "LOW" });
  assert.equal(highThink.thinkingLevel, "LOW");
}

// 2. Message, schema, tool translation & secret redaction
{
  const translated = translateMessagesToGemini([
    { role: "system", content: "Controller rules" },
    { role: "user", content: "Read sample.ts /no_think" },
    { role: "user", content: "Stay strictly inside workspace /no_think" },
    { role: "assistant", content: '{"action":"read_file","path":"sample.ts"}' },
    { role: "tool", content: "export const x = 1;" },
  ]);
  assert.equal(translated.systemInstruction, "Controller rules");
  assert.equal(translated.contents.length, 3);
  assert.equal(translated.contents[0].role, "user");
  assert.equal(translated.contents[0].parts.length, 2);
  assert.ok(!translated.contents[0].parts[0].text?.includes("/no_think"));
  assert.equal(translated.contents[1].role, "model");
  assert.equal(translated.contents[2].role, "user");

  const sanitized = sanitizeGeminiJsonSchema({
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    required: ["action"],
    properties: { action: { type: "string", enum: ["read_file", "final"] } },
  }) as Record<string, unknown>;
  assert.equal("$schema" in sanitized, false);
  assert.deepEqual((sanitized.properties as any).action.enum, ["read_file", "final"]);

  const decls = translateToolsToGemini([
    {
      type: "function",
      function: {
        name: "read_file",
        description: "Read a workspace file",
        parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
      },
    },
  ]);
  assert.equal(decls.length, 1);
  assert.equal(decls[0].name, "read_file");
  assert.ok(decls[0].parametersJsonSchema);

  const redacted = sanitizeGeminiErrorMessage(
    new Error("Upstream rejected AIzaSyFakeSecretKey1234567890123456 and AQ.FakeVertexExpressKey1234567890_abc and my-secret-token"),
    "my-secret-token",
  );
  assert.ok(!redacted.includes("AIzaSyFakeSecretKey"));
  assert.ok(!redacted.includes("AQ.FakeVertexExpressKey"));
  assert.ok(!redacted.includes("my-secret-token"));
  assert.equal(isGeminiFallbackableError(new Error("429 RESOURCE_EXHAUSTED quota exceeded")).isRateLimit, true);
}

// 3. End-to-end controller-regulated runner tests
const dir = await mkdtemp(join(tmpdir(), "autohack-gemini-hook-"));
const savedEnv = {
  AUTOHACK_OLLAMA_URL: process.env.AUTOHACK_OLLAMA_URL,
  LOCAL_OLLAMA_TOOL_PROTOCOL: process.env.LOCAL_OLLAMA_TOOL_PROTOCOL,
  LOCAL_MODEL_ADAPTER: process.env.LOCAL_MODEL_ADAPTER,
  GEMINI_API_KEY: process.env.GEMINI_API_KEY,
  GEMINI_MODEL: process.env.GEMINI_MODEL,
  GEMINI_AUGMENT_ENABLED: process.env.GEMINI_AUGMENT_ENABLED,
  GEMINI_AUGMENT_MODE: process.env.GEMINI_AUGMENT_MODE,
  GEMINI_AUGMENT_STAGES: process.env.GEMINI_AUGMENT_STAGES,
  GEMINI_MAX_CALLS_PER_RUN: process.env.GEMINI_MAX_CALLS_PER_RUN,
  GEMINI_FALLBACK_TO_OLLAMA: process.env.GEMINI_FALLBACK_TO_OLLAMA,
};

let ollamaCalls = 0;
let failOllamaOnce = false;
const server = createServer(async (req, res) => {
  let body = "";
  for await (const chunk of req) body += chunk.toString();
  const data = JSON.parse(body);
  ollamaCalls++;
  if (failOllamaOnce) {
    res.statusCode = 503;
    res.end("ollama busy");
    return;
  }
  res.setHeader("content-type", "application/json");
  const hasFileContent = data.messages.some((m: any) => typeof m.content === "string" && m.content.includes("return a + b"));
  const reply = hasFileContent
    ? { action: "final", path: "", query: "", answer: "OLLAMA_FOUND_ADD" }
    : { action: "read_file", path: "sample.ts", query: "", answer: "" };
  res.end(JSON.stringify({ message: { role: "assistant", content: JSON.stringify(reply) } }));
});

try {
  await writeFile(join(dir, "sample.ts"), "export function add(a: number, b: number) { return a + b; }\n");
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  process.env.AUTOHACK_OLLAMA_URL = `http://127.0.0.1:${addr.port}/api/chat`;
  process.env.LOCAL_OLLAMA_TOOL_PROTOCOL = "json";
  process.env.LOCAL_MODEL_ADAPTER = "ollama";

  const limits = { maxTurns: 6, numPredict: 256, numCtx: 2048, numThreads: 4 };

  // Test A: stage mode invokes Gemini with controller JSON schema AND enforces workspace boundary locks on Gemini
  {
    let geminiCalls = 0;
    const seenSchemas: unknown[] = [];
    setGeminiClientFactoryForTesting(() => ({
      models: {
        async generateContent(params: Record<string, unknown>) {
          geminiCalls++;
          const cfg = params.config as Record<string, unknown>;
          assert.equal(params.model, "gemini-4-hydrogen");
          assert.equal(cfg.responseMimeType, "application/json");
          assert.ok(cfg.responseJsonSchema, "Controller JSON schema must be passed to Gemini");
          seenSchemas.push(cfg.responseJsonSchema);
          if (geminiCalls === 1) {
            // Gemini tries to escape workspace — controller MUST block this!
            return {
              text: JSON.stringify({ action: "read_file", path: "../outside-secret.ts", query: "", answer: "" }),
              usageMetadata: { promptTokenCount: 120, candidatesTokenCount: 25 },
            };
          }
          if (geminiCalls === 2) {
            return {
              text: JSON.stringify({ action: "read_file", path: "sample.ts", query: "", answer: "" }),
              usageMetadata: { promptTokenCount: 150, candidatesTokenCount: 22 },
            };
          }
          return {
            text: JSON.stringify({ action: "final", path: "", query: "", answer: "GEMINI_VERIFIED_ADD" }),
            usageMetadata: { promptTokenCount: 200, candidatesTokenCount: 18 },
          };
        },
      },
    }));

    ollamaCalls = 0;
    process.env.GEMINI_API_KEY = "AIzaSyTestSecretKeyNotReal1234567890";
    process.env.GEMINI_MODEL = "gemini-4-hydrogen";
    process.env.GEMINI_AUGMENT_ENABLED = "true";
    process.env.GEMINI_AUGMENT_MODE = "stage";
    process.env.GEMINI_AUGMENT_STAGES = "ANALYZE,EXPERIMENT,REVIEW";
    process.env.GEMINI_MAX_CALLS_PER_RUN = "5";

    const logA = join(dir, "stage-mode.log");
    const answerA = await runLocalAudit("Inspect sample.ts", logA, 15000, dir, "qwen3:4b", undefined, limits);
    assert.equal(answerA, "GEMINI_VERIFIED_ADD");
    assert.equal(geminiCalls, 3);
    assert.equal(ollamaCalls, 0);
    const transcriptA = await readFile(logA, "utf8");
    assert.match(transcriptA, /\[GEMINI_AUGMENT_CALL\]/);
    assert.match(transcriptA, /\[READ_OK\] sample\.ts/);
    assert.ok(!transcriptA.includes("AIzaSyTestSecretKeyNotReal1234567890"), "API key must never appear in audit logs");
  }

  // Test B: Gemini 429 rate-limit automatically falls back to local Qwen/Ollama without crashing
  {
    let geminiCalls = 0;
    setGeminiClientFactoryForTesting(() => ({
      models: {
        async generateContent() {
          geminiCalls++;
          const err: any = new Error("429 RESOURCE_EXHAUSTED: free tier RPM quota reached");
          err.status = 429;
          throw err;
        },
      },
    }));

    ollamaCalls = 0;
    failOllamaOnce = false;
    process.env.GEMINI_AUGMENT_MODE = "stage";
    process.env.GEMINI_AUGMENT_STAGES = "ALL";
    process.env.GEMINI_FALLBACK_TO_OLLAMA = "true";

    const logB = join(dir, "rate-limit-fallback.log");
    const answerB = await runLocalAudit("Inspect sample.ts", logB, 15000, dir, "qwen3:4b", undefined, limits);
    assert.equal(answerB, "OLLAMA_FOUND_ADD");
    assert.equal(geminiCalls, 1, "Cooldown after 429 must prevent hammering Gemini on immediately following turns");
    assert.equal(ollamaCalls, 2);
    const transcriptB = await readFile(logB, "utf8");
    assert.match(transcriptB, /\[GEMINI_AUGMENT_FALLBACK\].*"isRateLimit":true/);
  }

  // Test C: fallback mode leaves healthy Qwen untouched, and escalates to Gemini when Qwen transport fails
  {
    let geminiCalls = 0;
    setGeminiClientFactoryForTesting(() => ({
      models: {
        async generateContent(params: Record<string, unknown>) {
          geminiCalls++;
          const contents = params.contents as Array<{ parts: Array<{ text?: string }> }>;
          const sawCode = contents.some((c) => c.parts.some((p) => (p.text || "").includes("return a + b")));
          return {
            text: JSON.stringify(
              sawCode
                ? { action: "final", path: "", query: "", answer: "GEMINI_RESCUED_QWEN" }
                : { action: "read_file", path: "sample.ts", query: "", answer: "" },
            ),
          };
        },
      },
    }));

    // Healthy Qwen in fallback mode -> zero Gemini calls
    ollamaCalls = 0;
    failOllamaOnce = false;
    process.env.GEMINI_AUGMENT_MODE = "fallback";
    process.env.GEMINI_AUGMENT_STAGES = "ANALYZE,EXPERIMENT";
    process.env.GEMINI_MAX_CALLS_PER_RUN = "1";

    const logC1 = join(dir, "fallback-healthy-qwen.log");
    const ansC1 = await runLocalAudit("Inspect sample.ts", logC1, 15000, dir, "qwen3:4b", undefined, limits);
    assert.equal(ansC1, "OLLAMA_FOUND_ADD");
    assert.equal(geminiCalls, 0, "Fallback mode must not spend Gemini quota when Qwen succeeds");
    assert.equal(ollamaCalls, 2);

    // Failing Qwen transport -> escalates to Gemini on retry, and respects GEMINI_MAX_CALLS_PER_RUN=1
    ollamaCalls = 0;
    geminiCalls = 0;
    failOllamaOnce = true;
    const logC2 = join(dir, "fallback-escalate.log");
    // Turn 1: Ollama fails twice -> Gemini rescues with read_file (uses 1/1 Gemini budget);
    // Turn 2: restore Ollama so Qwen finishes the audit once Gemini budget is exhausted.
    const origFactory = () => ({
      models: {
        async generateContent() {
          geminiCalls++;
          failOllamaOnce = false;
          return {
            text: JSON.stringify({ action: "read_file", path: "sample.ts", query: "", answer: "" }),
          };
        },
      },
    });
    setGeminiClientFactoryForTesting(origFactory);
    const ansC2 = await runLocalAudit("Inspect sample.ts", logC2, 20000, dir, "qwen3:4b", undefined, limits);
    assert.equal(ansC2, "OLLAMA_FOUND_ADD");
    assert.equal(geminiCalls, 1);
    const transcriptC2 = await readFile(logC2, "utf8");
    assert.match(transcriptC2, /\[GEMINI_AUGMENT_CALL\].*"reason":"qwen_transport_error"/);
  }


  // Test D: evidence-only-review stays on Qwen by default (ANALYZE,EXPERIMENT),
  // and augments REVIEW on attempt 2 when REVIEW is included in GEMINI_AUGMENT_STAGES
  {
    let gemRevCalls = 0;
    setGeminiClientFactoryForTesting(() => ({
      models: {
        async generateContent() {
          gemRevCalls++;
          return {
            text: JSON.stringify({ verdict: "reject", recommendation: "dont_submit", reason: "Validated by Gemini reviewer" }),
          };
        },
      },
    }));

    const reviewSchema = {
      type: "object",
      required: ["verdict", "recommendation", "reason"],
      properties: {
        verdict: { type: "string", enum: ["approve", "reject"] },
        recommendation: { type: "string", enum: ["submit", "dont_submit"] },
        reason: { type: "string" },
      },
    };
    process.env.GEMINI_AUGMENT_MODE = "fallback";
    process.env.GEMINI_AUGMENT_STAGES = "ANALYZE,EXPERIMENT,REVIEW";
    const revLog = join(dir, "review-fallback.log");
    const ac = new AbortController();
    // Attempt 1 goes to local mock Ollama (which returns an audit action -> rejected by review validator);
    // Attempt 2 escalates to Gemini and passes schema + validator.
    const verdict = await runEvidenceOnlyReview({
      prompt: "Review recorded evidence.",
      schema: reviewSchema,
      model: "qwen3:4b",
      signal: ac.signal,
      logFile: revLog,
      numCtx: 2048,
      numPredict: 256,
      maxAttempts: 2,
      validate: (ans) => (JSON.parse(ans).verdict === "reject" ? null : "unexpected verdict"),
    });
    assert.equal(JSON.parse(verdict).verdict, "reject");
    assert.equal(gemRevCalls, 1, "Attempt 2 of evidence-only review must escalate to Gemini when REVIEW is enabled");
    const revTranscript = await readFile(revLog, "utf8");
    assert.match(revTranscript, /\[GEMINI_AUGMENT_CALL\].*"stage":"REVIEW"/);
  }

  // Test E: calm defaults (MEDIUM thinking, 120s timeout, 5s min interval, 503 fallback to gemini-3.1-flash-lite, adaptive backoff)
  {
    const calmCfg = resolveGeminiAugmentConfig({ GEMINI_API_KEY: "test-placeholder-key" });
    assert.equal(calmCfg.thinkingLevel, "MEDIUM");
    assert.equal(calmCfg.timeoutMs, 120000);
    assert.equal(calmCfg.minIntervalMs, 5000);
    assert.equal(calmCfg.fallbackModel, "gemini-3.1-flash-lite");
    assert.equal(parseGeminiRetryAfterMs("Please retry in 42s."), 42000);
    assert.equal(computeGeminiCooldownMs({ isRateLimit: false }, 1), 20000);
    assert.equal(computeGeminiCooldownMs({ isRateLimit: false }, 2), 40000);
    assert.equal(computeGeminiCooldownMs({ isRateLimit: false }, 3), 80000);
    assert.equal(computeGeminiCooldownMs({ isRateLimit: true, retryAfterMs: 90000 }, 1), 90000);
    assert.equal(computeGeminiCooldownMs({ isRateLimit: true }, 2), 120000);

    const attemptedModels: string[] = [];
    const res = await postGeminiChat(
      { messages: [{ role: "user", content: "Return JSON" }] },
      new AbortController().signal,
      {
        config: calmCfg,
        clientFactory: () => ({
          models: {
            async generateContent(params: Record<string, unknown>) {
              attemptedModels.push(String(params.model));
              if (params.model === "gemini-4-hydrogen") {
                const err: any = new Error('{"error":{"code":503,"message":"This model is currently experiencing high demand."}}');
                err.status = 503;
                throw err;
              }
              return { text: '{"ok":true}' };
            },
          },
        }),
      },
    );
    assert.deepEqual(attemptedModels, ["gemini-4-hydrogen", "gemini-3.1-flash-lite"]);
    assert.equal(res.model, "gemini-3.1-flash-lite");
    assert.equal(res.message.content, '{"ok":true}');
  }

  // Test F: hybrid mode routes high-priority financial leads and Qwen escalations to Gemini, while keeping standard leads on local Qwen
  {
    const hybridCfg = resolveGeminiAugmentConfig({
      GEMINI_API_KEY: "test-placeholder-key",
      GEMINI_AUGMENT_MODE: "hybrid",
      GEMINI_AUGMENT_STAGES: "ANALYZE,EXPERIMENT,REVIEW",
    });
    assert.equal(hybridCfg.enabled, true);
    assert.equal(hybridCfg.mode, "hybrid");
    assert.equal(shouldUseGeminiForStage(hybridCfg, "ANALYZE", false, false), false,
      "hybrid mode must keep routine/standard leads on local Qwen");
    assert.equal(shouldUseGeminiForStage(hybridCfg, "ANALYZE", false, true), true,
      "hybrid mode must route financial_high leads directly to Gemini");
    assert.equal(shouldUseGeminiForStage(hybridCfg, "ANALYZE", true, false), true,
      "hybrid mode must escalate to Gemini when Qwen struggles on a standard lead");
    assert.equal(shouldUseGeminiForStage(hybridCfg, "READ", false, true), false,
      "hybrid mode must respect GEMINI_AUGMENT_STAGES");
  }

  console.log("GEMINI_CONTROLLER_AUGMENT_HOOK_TESTS_PASSED");
} finally {
  setGeminiClientFactoryForTesting(null);
  server.close();
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  await rm(dir, { recursive: true, force: true });
}
