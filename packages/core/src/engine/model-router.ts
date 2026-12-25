/**
 * ModelRouter — Intelligent model routing for Lyrie Agent.
 * 
 * Routes each task to the optimal model based on:
 * - Task complexity (simple → fast model, complex → brain model)
 * - Task type (coding → coder model, reasoning → reasoning model)
 * - Cost optimization (cheapest model that can handle the task)
 * - User preference (local vs cloud)
 */

export type TaskType = "brain" | "coder" | "fast" | "reasoning" | "bulk" | "general";

export interface ModelConfig {
  id: string;
  name: string;
  provider: string;
  taskType: TaskType;
  costPerMTokIn: number;
  costPerMTokOut: number;
  contextWindow: number;
  maxTokens: number;
  isLocal: boolean;
}

export interface ModelInstance {
  config: ModelConfig;
  complete(prompt: any, options?: any): Promise<any>;
}

// Default model configurations — best models as of April 2026
const DEFAULT_MODELS: ModelConfig[] = [
  // Cloud models
  {
    id: "claude-opus-4-6",
    name: "Claude Opus 4.6",
    provider: "anthropic",
    taskType: "brain",
    costPerMTokIn: 15,
    costPerMTokOut: 75,
    contextWindow: 1000000,
    maxTokens: 16384,
    isLocal: false,
  },
  {
    id: "grok-4.20-0309-non-reasoning",
    name: "Grok 4.20",
    provider: "xai",
    taskType: "coder",
    costPerMTokIn: 2,
    costPerMTokOut: 6,
    contextWindow: 2000000,
    maxTokens: 16384,
    isLocal: false,
  },
  {
    id: "gemini-2.5-flash",
    name: "Gemini 3.1 Flash",
    provider: "google",
    taskType: "fast",
    costPerMTokIn: 0.075,
    costPerMTokOut: 0.3,
    contextWindow: 1000000,
    maxTokens: 8192,
    isLocal: false,
  },
  {
    id: "gemini-2.5-pro",
    name: "Gemini 3.1 Pro",
    provider: "google",
    taskType: "reasoning",
    costPerMTokIn: 1.25,
    costPerMTokOut: 5,
    contextWindow: 1000000,
    maxTokens: 16384,
    isLocal: false,
  },
  {
    id: "minimax-m2.7-highspeed",
    name: "MiniMax M2.7 HighSpeed",
    provider: "minimax",
    taskType: "bulk",
    costPerMTokIn: 0.08,
    costPerMTokOut: 0.8,
    contextWindow: 204800,
    maxTokens: 8192,
    isLocal: false,
  },
  {
    id: "gpt-5.4",
    name: "GPT-5.4",
    provider: "openai",
    taskType: "general",
    costPerMTokIn: 2.5,
    costPerMTokOut: 10,
    contextWindow: 200000,
    maxTokens: 16384,
    isLocal: false,
  },
  // Local models
  {
    id: "qwen3.5-max",
    name: "Qwen 3.5 Max",
    provider: "local",
    taskType: "brain",
    costPerMTokIn: 0,
    costPerMTokOut: 0,
    contextWindow: 131072,
    maxTokens: 8192,
    isLocal: true,
  },
  {
    id: "qwen3-coder-next",
    name: "Qwen3 Coder Next",
    provider: "local",
    taskType: "coder",
    costPerMTokIn: 0,
    costPerMTokOut: 0,
    contextWindow: 131072,
    maxTokens: 8192,
    isLocal: true,
  },
  {
    id: "gemma-4-31b",
    name: "Gemma 4 31B",
    provider: "local",
    taskType: "fast",
    costPerMTokIn: 0,
    costPerMTokOut: 0,
    contextWindow: 32768,
    maxTokens: 4096,
    isLocal: true,
  },
];

import { AnthropicProvider } from "./providers/anthropic";
import { OpenAIProvider } from "./providers/openai";
import { GoogleProvider } from "./providers/google";
import { XAIProvider } from "./providers/xai";
import { DeepSeekProvider, DEEPSEEK_MODELS } from "./providers/deepseek";
import { OpenRouterProvider } from "./providers/openrouter";
import type { LyrieConfig } from "../config";

export interface RouterConfig {
  anthropicApiKey?: string;
  openaiApiKey?: string;
  googleApiKey?: string;
  xaiApiKey?: string;
  minimaxApiKey?: string;
  deepseekApiKey?: string;
  openrouterApiKey?: string;
  openaiBaseUrl?: string;
  deepseekBaseUrl?: string;
  openrouterBaseUrl?: string;
  /** Explicit provider selection (e.g. "openai-compatible", "deepseek", "openrouter"). */
  provider?: string;
  /** Generic API key (LYRIE_API_KEY) for custom/selected providers. */
  apiKey?: string;
  /** Custom endpoint base URL (LYRIE_BASE_URL). */
  baseUrl?: string;
  /** Explicit model ID override (LYRIE_MODEL). */
  model?: string;
  preferLocal?: boolean;
}

export function routerConfigFromLyrieConfig(config: LyrieConfig): RouterConfig {
  return {
    anthropicApiKey: config.anthropicApiKey,
    openaiApiKey: config.openaiApiKey,
    googleApiKey: config.googleApiKey,
    xaiApiKey: config.xaiApiKey,
    minimaxApiKey: config.minimaxApiKey,
    deepseekApiKey: config.deepseekApiKey,
    openrouterApiKey: config.openrouterApiKey,
    openaiBaseUrl: config.openaiBaseUrl,
    deepseekBaseUrl: config.deepseekBaseUrl,
    openrouterBaseUrl: config.openrouterBaseUrl,
    provider: config.provider,
    apiKey: config.apiKey,
    baseUrl: config.baseUrl,
    model: config.model,
    preferLocal: config.preferLocal,
  };
}

function isLocalBaseUrl(url?: string): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return (
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "::1"
    );
  } catch {
    return false;
  }
}

export class ModelRouter {
  private models: ModelConfig[] = [];
  private preferLocal = false;
  private providers: Map<string, any> = new Map();
  private config: RouterConfig = {};

  async initialize(config?: RouterConfig): Promise<void> {
    this.models = [...DEFAULT_MODELS];
    this.providers.clear();
    this.config = config ? { ...config } : {};
    this.preferLocal = this.config.preferLocal || false;

    const explicitProvider = this.config.provider?.trim().toLowerCase();

    // Instantiate real providers with API keys and optional custom base URLs
    if (this.config.anthropicApiKey) {
      this.providers.set("anthropic", new AnthropicProvider({ apiKey: this.config.anthropicApiKey }));
      console.log("   ✓ Anthropic provider connected");
    }

    const openaiKey =
      this.config.openaiApiKey || (explicitProvider === "openai" ? this.config.apiKey : undefined);
    if (openaiKey) {
      const openaiBaseUrl =
        this.config.openaiBaseUrl || (explicitProvider === "openai" ? this.config.baseUrl : undefined);
      this.providers.set(
        "openai",
        new OpenAIProvider({ apiKey: openaiKey, baseUrl: openaiBaseUrl })
      );
      console.log("   ✓ OpenAI provider connected");
    }

    if (this.config.googleApiKey) {
      this.providers.set("google", new GoogleProvider({ apiKey: this.config.googleApiKey }));
      console.log("   ✓ Google provider connected");
    }

    if (this.config.xaiApiKey) {
      this.providers.set("xai", new XAIProvider({ apiKey: this.config.xaiApiKey }));
      console.log("   ✓ xAI provider connected");
    }

    const deepseekKey =
      this.config.deepseekApiKey || (explicitProvider === "deepseek" ? this.config.apiKey : undefined);
    if (deepseekKey) {
      const deepseekBaseUrl =
        this.config.deepseekBaseUrl || (explicitProvider === "deepseek" ? this.config.baseUrl : undefined);
      this.providers.set(
        "deepseek",
        new DeepSeekProvider({ apiKey: deepseekKey, baseUrl: deepseekBaseUrl })
      );
      this.models.push({
        id: DEEPSEEK_MODELS[0],
        name: "DeepSeek V4 Pro",
        provider: "deepseek",
        taskType: "reasoning",
        costPerMTokIn: 0.27,
        costPerMTokOut: 1.1,
        contextWindow: 1000000,
        maxTokens: 8192,
        isLocal: isLocalBaseUrl(deepseekBaseUrl),
      });
      console.log("   ✓ DeepSeek provider connected");
    }

    const openrouterKey =
      this.config.openrouterApiKey || (explicitProvider === "openrouter" ? this.config.apiKey : undefined);
    if (openrouterKey) {
      const openrouterBaseUrl =
        this.config.openrouterBaseUrl ||
        (explicitProvider === "openrouter" ? this.config.baseUrl : undefined);
      this.providers.set(
        "openrouter",
        new OpenRouterProvider({ apiKey: openrouterKey, baseUrl: openrouterBaseUrl })
      );
      this.models.push({
        id: this.config.model || "openai/gpt-4o",
        name: "OpenRouter",
        provider: "openrouter",
        taskType: "general",
        costPerMTokIn: 0,
        costPerMTokOut: 0,
        contextWindow: 128000,
        maxTokens: 8192,
        isLocal: isLocalBaseUrl(openrouterBaseUrl),
      });
      console.log("   ✓ OpenRouter provider connected");
    }

    const wantsOpenAICompatible =
      explicitProvider === "openai-compatible" ||
      (!!this.config.baseUrl &&
        !!this.config.apiKey &&
        (!explicitProvider || explicitProvider === "hermes"));
    if (wantsOpenAICompatible && (this.config.baseUrl || this.config.apiKey || this.config.openaiApiKey)) {
      const compatKey = this.config.apiKey ?? this.config.openaiApiKey ?? "";
      this.providers.set(
        "openai-compatible",
        new OpenAIProvider({
          apiKey: compatKey,
          baseUrl: this.config.baseUrl || this.config.openaiBaseUrl,
        })
      );
      const customModelId = this.config.model || "gpt-5.4";
      this.models.push({
        id: customModelId,
        name: `OpenAI-Compatible (${customModelId})`,
        provider: "openai-compatible",
        taskType: "general",
        costPerMTokIn: 0,
        costPerMTokOut: 0,
        contextWindow: 128000,
        maxTokens: 8192,
        isLocal: isLocalBaseUrl(this.config.baseUrl || this.config.openaiBaseUrl),
      });
      console.log("   ✓ OpenAI-compatible provider connected");
    }

    console.log(`   → ${this.models.length} models configured`);
    console.log(`   → Cloud: ${this.models.filter((m) => !m.isLocal).length} | Local: ${this.models.filter((m) => m.isLocal).length}`);
    console.log(`   → Active providers: ${Array.from(this.providers.keys()).join(", ") || "none"}`);
  }

  /**
   * Analyze the input and route to the best model.
   */
  async route(input: string): Promise<ModelInstance> {
    const taskType = this.classifyTask(input);
    const candidates = this.models.filter((m) => m.taskType === taskType);

    // Prefer local if configured, otherwise use cloud
    const selected = this.preferLocal
      ? candidates.find((m) => m.isLocal) || candidates[0]
      : candidates.find((m) => !m.isLocal) || candidates[0];

    const explicitProviderName = this.config.provider?.trim().toLowerCase();
    const explicitProvider = explicitProviderName
      ? this.providers.get(explicitProviderName)
      : undefined;

    let actualProvider: any;
    let baseModel: ModelConfig;

    if (explicitProvider && explicitProviderName) {
      actualProvider = explicitProvider;
      baseModel =
        this.models.find((m) => m.provider === explicitProviderName && m.taskType === taskType) ||
        this.models.find((m) => m.provider === explicitProviderName) || {
          ...selected,
          provider: explicitProviderName,
        };
    } else {
      const provider = this.providers.get(selected.provider);
      const firstEntry = this.providers.entries().next().value as [string, any] | undefined;
      actualProvider = provider || firstEntry?.[1];
      baseModel = provider
        ? selected
        : (firstEntry && this.models.find((m) => m.provider === firstEntry[0])) || selected;
    }

    const actualModel: ModelConfig = this.config.model
      ? { ...baseModel, id: this.config.model, name: this.config.model }
      : baseModel;

    if (!actualProvider) {
      // No providers at all — return empty stub
      console.warn("[ModelRouter] No providers available! Returning empty response.");
      return {
        config: actualModel,
        complete: async () => ({ content: "⚠️ No AI providers configured. Please set API keys in .env", toolCalls: [] }),
      };
    }

    return {
      config: actualModel,
      complete: async (prompt: any, options?: any) => {
        try {
          // Route to the correct provider API
          if (actualModel.provider === "anthropic" || actualProvider instanceof AnthropicProvider) {
            const anthropic = actualProvider as AnthropicProvider;
            const messages = (prompt.messages || []).filter((m: any) => m.role !== "system").map((m: any) => ({
              role: m.role as "user" | "assistant",
              content: m.content,
            }));
            const result = await anthropic.complete(actualModel.id, messages, {
              system: prompt.system,
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            console.log(`[ModelRouter] Anthropic response: content=${result.content?.substring(0, 100)}, toolCalls=${result.toolCalls?.length || 0}, stopReason=${result.stopReason}`);
            return { content: result.content, toolCalls: result.toolCalls };
          }

          if (
            actualModel.provider === "openai" ||
            actualModel.provider === "openai-compatible" ||
            actualProvider instanceof OpenAIProvider
          ) {
            const openai = actualProvider as OpenAIProvider;
            const messages = [
              ...(prompt.system ? [{ role: "system", content: prompt.system }] : []),
              ...(prompt.messages || []),
            ];
            const result = await openai.complete(actualModel.id, messages, {
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            return { content: result.content, toolCalls: result.toolCalls };
          }

          if (actualModel.provider === "deepseek" || actualProvider instanceof DeepSeekProvider) {
            const deepseek = actualProvider as DeepSeekProvider;
            const messages = [
              ...(prompt.system ? [{ role: "system", content: prompt.system }] : []),
              ...(prompt.messages || []),
            ];
            const result = await deepseek.complete(actualModel.id, messages, {
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            return { content: result.content, toolCalls: result.toolCalls };
          }

          if (actualModel.provider === "openrouter" || actualProvider instanceof OpenRouterProvider) {
            const openrouter = actualProvider as OpenRouterProvider;
            const messages = [
              ...(prompt.system ? [{ role: "system", content: prompt.system }] : []),
              ...(prompt.messages || []),
            ];
            const result = await openrouter.complete(actualModel.id, messages, {
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            return { content: result.content, toolCalls: result.toolCalls };
          }

          if (actualModel.provider === "google" || actualProvider instanceof GoogleProvider) {
            const google = actualProvider as GoogleProvider;
            const messages = (prompt.messages || []).filter((m: any) => m.role !== "system");
            const result = await google.complete(actualModel.id, messages, {
              systemInstruction: prompt.system,
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            return { content: result.content, toolCalls: result.toolCalls };
          }

          if (actualModel.provider === "xai" || actualProvider instanceof XAIProvider) {
            const xai = actualProvider as XAIProvider;
            const messages = [
              ...(prompt.system ? [{ role: "system", content: prompt.system }] : []),
              ...(prompt.messages || []),
            ];
            const result = await xai.complete(actualModel.id, messages, {
              maxTokens: options?.maxTokens || actualModel.maxTokens,
              temperature: 0.7,
            });
            return { content: result.content, toolCalls: result.toolCalls };
          }

          return { content: "⚠️ No matching provider for model: " + actualModel.id, toolCalls: [] };
        } catch (err: any) {
          console.error(`[ModelRouter] Provider error (${actualModel.provider}/${actualModel.id}):`, err.message);
          return { content: `⚠️ AI error: ${err.message}`, toolCalls: [] };
        }
      },
    };
  }

  /**
   * Classify a task into the appropriate type.
   */
  private classifyTask(input: string): TaskType {
    const lower = input.toLowerCase();

    // Coding patterns
    if (/\b(code|build|implement|refactor|debug|fix bug|function|class|api|deploy|git)\b/.test(lower)) {
      return "coder";
    }

    // Fast/simple patterns
    if (/\b(check|status|ping|list|search|find|what is|how many)\b/.test(lower)) {
      return "fast";
    }

    // Reasoning patterns
    if (/\b(analyze|reason|compare|evaluate|calculate|prove|explain why|architecture)\b/.test(lower)) {
      return "reasoning";
    }

    // Bulk patterns
    if (/\b(generate \d+|batch|bulk|mass|all articles|every page)\b/.test(lower)) {
      return "bulk";
    }

    // Strategy / brain patterns — high-level planning, design, system design
    if (/\b(strategy|strategic|plan|design (a|an|the)|launch|roadmap|architect|orchestrate|decide)\b/.test(lower)) {
      return "brain";
    }

    // Default: general
    return "general";
  }

  availableModels(): ModelConfig[] {
    return this.models;
  }

  setPreferLocal(prefer: boolean): void {
    this.preferLocal = prefer;
  }
}
