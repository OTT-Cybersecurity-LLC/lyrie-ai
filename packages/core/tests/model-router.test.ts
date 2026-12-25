/**
 * ModelRouter Tests
 *
 * Tests intelligent task routing to the correct model.
 * OTT Cybersecurity LLC
 */

import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import {
  ModelRouter,
  routerConfigFromLyrieConfig,
  type TaskType,
} from "../src/engine/model-router";
import { buildChatCompletionsUrl } from "../src/engine/providers/openai";
import {
  assertMinimalConfig,
  getConfig,
  getConfiguredProviders,
  resetConfig,
} from "../src/config";

describe("ModelRouter", () => {
  let router: ModelRouter;

  beforeEach(async () => {
    router = new ModelRouter();
    await router.initialize();
  });

  it("initializes with default models", () => {
    const models = router.availableModels();
    expect(models.length).toBeGreaterThan(0);
  });

  it("has both cloud and local models configured", () => {
    const models = router.availableModels();
    const cloudModels = models.filter((m) => !m.isLocal);
    const localModels = models.filter((m) => m.isLocal);

    expect(cloudModels.length).toBeGreaterThan(0);
    expect(localModels.length).toBeGreaterThan(0);
  });

  it("routes coding tasks to a coder model", async () => {
    const instance = await router.route("implement a REST API endpoint for user authentication");
    expect(instance.config.taskType).toBe("coder");
  });

  it("routes simple queries to a fast model", async () => {
    const instance = await router.route("what is the status of the server?");
    expect(instance.config.taskType).toBe("fast");
  });

  it("routes analysis tasks to a reasoning model", async () => {
    const instance = await router.route("analyze the architecture trade-offs between microservices and monolith");
    expect(instance.config.taskType).toBe("reasoning");
  });

  it("routes strategy tasks to the brain model", async () => {
    const instance = await router.route("design a launch strategy for our new product");
    expect(instance.config.taskType).toBe("brain");
  });

  it("routes bulk tasks to the bulk model", async () => {
    const instance = await router.route("generate 100 social media posts for our campaign");
    expect(instance.config.taskType).toBe("bulk");
  });

  it("returns a model instance with a complete function", async () => {
    const instance = await router.route("hello");
    expect(typeof instance.complete).toBe("function");
    expect(instance.config).toBeDefined();
    expect(instance.config.id).toBeTruthy();
  });

  it("prefers cloud models by default", async () => {
    router.setPreferLocal(false);
    const instance = await router.route("simple task");
    expect(instance.config.isLocal).toBe(false);
  });

  it("prefers local models when configured", async () => {
    router.setPreferLocal(true);
    // "check" matches the fast task type — there is a local fast model (Gemma 4 31B)
    const instance = await router.route("check the status of the server");
    expect(instance.config.isLocal).toBe(true);
  });

  it("all models have required fields", () => {
    const models = router.availableModels();
    for (const model of models) {
      expect(model.id).toBeTruthy();
      expect(model.name).toBeTruthy();
      expect(model.provider).toBeTruthy();
      expect(model.taskType).toBeTruthy();
      expect(model.contextWindow).toBeGreaterThan(0);
      expect(model.maxTokens).toBeGreaterThan(0);
      expect(typeof model.costPerMTokIn).toBe("number");
      expect(typeof model.costPerMTokOut).toBe("number");
    }
  });

  it("local models have zero cost", () => {
    const models = router.availableModels();
    const localModels = models.filter((m) => m.isLocal);
    for (const model of localModels) {
      expect(model.costPerMTokIn).toBe(0);
      expect(model.costPerMTokOut).toBe(0);
    }
  });

  it("bulk model is among the cheapest cloud models", () => {
    const models = router.availableModels();
    const cloudModels = models.filter((m) => !m.isLocal);
    const bulkModel = cloudModels.find((m) => m.taskType === "bulk");
    const avgCost = cloudModels.reduce((sum, m) => sum + m.costPerMTokIn, 0) / cloudModels.length;
    // Bulk model should be well below the average cloud cost
    expect(bulkModel).toBeDefined();
    expect(bulkModel!.costPerMTokIn).toBeLessThan(avgCost);
  });

  it("handles unknown/general input gracefully", async () => {
    const instance = await router.route("do the thing");
    expect(instance).toBeDefined();
    expect(instance.config.taskType).toBe("general");
  });
});

describe("Custom OpenAI-compatible endpoints, DeepSeek, OpenRouter, and LYRIE_MODEL (#133)", () => {
  const savedEnv: Record<string, string | undefined> = {};
  const envKeys = [
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
    "MINIMAX_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_BASE_URL",
    "DEEPSEEK_BASE_URL",
    "OPENROUTER_BASE_URL",
    "LYRIE_PROVIDER",
    "LYRIE_API_KEY",
    "LYRIE_BASE_URL",
    "LYRIE_MODEL",
    "LYRIE_PREFER_LOCAL",
    "LYRIE_MODE",
  ];
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    for (const key of envKeys) {
      savedEnv[key] = process.env[key];
      delete process.env[key];
    }
    resetConfig();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    for (const key of envKeys) {
      if (savedEnv[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = savedEnv[key];
      }
    }
    resetConfig();
  });

  it("normalizes chat/completions URLs without doubling /v1", () => {
    expect(buildChatCompletionsUrl("https://api.openai.com")).toBe(
      "https://api.openai.com/v1/chat/completions"
    );
    expect(buildChatCompletionsUrl("https://api.tokenrouter.io/v1")).toBe(
      "https://api.tokenrouter.io/v1/chat/completions"
    );
    expect(buildChatCompletionsUrl("https://api.tokenrouter.io/v1/")).toBe(
      "https://api.tokenrouter.io/v1/chat/completions"
    );
    expect(buildChatCompletionsUrl("https://proxy.example.com/v2")).toBe(
      "https://proxy.example.com/v2/chat/completions"
    );
    expect(
      buildChatCompletionsUrl("https://proxy.example.com/custom/v1/chat/completions")
    ).toBe("https://proxy.example.com/custom/v1/chat/completions");
  });

  it("loads and routes LYRIE_PROVIDER=openai-compatible with custom base URL and LYRIE_MODEL", async () => {
    process.env.LYRIE_PROVIDER = "openai-compatible";
    process.env.LYRIE_API_KEY = "tr_test_key";
    process.env.LYRIE_BASE_URL = "https://api.tokenrouter.io/v1";
    process.env.LYRIE_MODEL = "deepseek/deepseek-flash";

    const config = getConfig();
    expect(getConfiguredProviders(config)).toContain("openai-compatible");
    expect(() => assertMinimalConfig(config)).not.toThrow();

    let capturedUrl = "";
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: any = null;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      capturedBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({
          model: capturedBody.model,
          choices: [{ message: { content: "ok" }, finish_reason: "stop" }],
          usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    const customRouter = new ModelRouter();
    await customRouter.initialize(routerConfigFromLyrieConfig(config));
    const instance = await customRouter.route("implement a security scanner");

    expect(instance.config.provider).toBe("openai-compatible");
    expect(instance.config.id).toBe("deepseek/deepseek-flash");

    const res = await instance.complete({
      system: "Be concise.",
      messages: [{ role: "user", content: "hello" }],
    });

    expect(res.content).toBe("ok");
    expect(capturedUrl).toBe("https://api.tokenrouter.io/v1/chat/completions");
    expect(capturedHeaders.Authorization).toBe("Bearer tr_test_key");
    expect(capturedBody.model).toBe("deepseek/deepseek-flash");
  });

  it("supports unauthenticated local OpenAI-compatible endpoints (e.g. vLLM/LiteLLM)", async () => {
    process.env.LYRIE_PROVIDER = "openai-compatible";
    process.env.LYRIE_BASE_URL = "http://localhost:8000/v1";
    process.env.LYRIE_MODEL = "local-llm";

    const config = getConfig();
    expect(getConfiguredProviders(config)).toContain("openai-compatible");
    expect(() => assertMinimalConfig(config)).not.toThrow();

    let capturedHeaders: Record<string, string> = {};
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      return new Response(
        JSON.stringify({
          model: "local-llm",
          choices: [{ message: { content: "local-ok" }, finish_reason: "stop" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    const customRouter = new ModelRouter();
    await customRouter.initialize(routerConfigFromLyrieConfig(config));
    const instance = await customRouter.route("check status");

    expect(instance.config.isLocal).toBe(true);
    expect(instance.config.id).toBe("local-llm");
    const res = await instance.complete({ messages: [{ role: "user", content: "ping" }] });
    expect(res.content).toBe("local-ok");
    expect(capturedHeaders.Authorization).toBeUndefined();
  });

  it("wires DeepSeekProvider into full startup config and respects DEEPSEEK_BASE_URL + LYRIE_MODEL", async () => {
    process.env.DEEPSEEK_API_KEY = "ds_test_key";
    process.env.DEEPSEEK_BASE_URL = "https://deepseek-proxy.internal/v1";
    process.env.LYRIE_MODEL = "deepseek-v4-flash";

    const config = getConfig();
    expect(getConfiguredProviders(config)).toContain("deepseek");
    expect(() => assertMinimalConfig(config)).not.toThrow();

    let capturedUrl = "";
    let capturedBody: any = null;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({
          model: capturedBody.model,
          choices: [{ message: { content: "ds-ok" }, finish_reason: "stop" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    const customRouter = new ModelRouter();
    await customRouter.initialize(routerConfigFromLyrieConfig(config));
    const instance = await customRouter.route("analyze threat model");

    expect(instance.config.provider).toBe("deepseek");
    expect(instance.config.id).toBe("deepseek-v4-flash");
    const res = await instance.complete({ messages: [{ role: "user", content: "hi" }] });
    expect(res.content).toBe("ds-ok");
    expect(capturedUrl).toBe("https://deepseek-proxy.internal/v1/chat/completions");
    expect(capturedBody.model).toBe("deepseek-v4-flash");
  });

  it("wires OpenRouterProvider with OPENROUTER_API_KEY and custom model", async () => {
    process.env.OPENROUTER_API_KEY = "or_test_key";
    process.env.LYRIE_MODEL = "anthropic/claude-sonnet-4-6";

    const config = getConfig();
    expect(getConfiguredProviders(config)).toContain("openrouter");
    expect(() => assertMinimalConfig(config)).not.toThrow();

    let capturedUrl = "";
    let capturedBody: any = null;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({
          model: capturedBody.model,
          choices: [{ message: { content: "or-ok" }, finish_reason: "stop" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    const customRouter = new ModelRouter();
    await customRouter.initialize(routerConfigFromLyrieConfig(config));
    const instance = await customRouter.route("hello");

    expect(instance.config.provider).toBe("openrouter");
    expect(instance.config.id).toBe("anthropic/claude-sonnet-4-6");
    const res = await instance.complete({ messages: [{ role: "user", content: "hi" }] });
    expect(res.content).toBe("or-ok");
    expect(capturedUrl).toBe("https://openrouter.ai/api/v1/chat/completions");
    expect(capturedBody.model).toBe("anthropic/claude-sonnet-4-6");
  });

  it("applies LYRIE_MODEL override and OPENAI_BASE_URL to OpenAIProvider", async () => {
    process.env.OPENAI_API_KEY = "sk_test";
    process.env.OPENAI_BASE_URL = "https://gateway.corp.local/v1";
    process.env.LYRIE_MODEL = "gpt-4o-mini";

    const config = getConfig();
    let capturedUrl = "";
    let capturedBody: any = null;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({
          model: capturedBody.model,
          choices: [{ message: { content: "oa-ok" }, finish_reason: "stop" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    const customRouter = new ModelRouter();
    await customRouter.initialize(routerConfigFromLyrieConfig(config));
    const instance = await customRouter.route("hello");

    expect(instance.config.id).toBe("gpt-4o-mini");
    const res = await instance.complete({ messages: [{ role: "user", content: "hi" }] });
    expect(res.content).toBe("oa-ok");
    expect(capturedUrl).toBe("https://gateway.corp.local/v1/chat/completions");
    expect(capturedBody.model).toBe("gpt-4o-mini");
  });
});
