import type {
  AcpAgentDescriptor,
  AuthFlowMode,
  AuthFlowSpec,
  CacheEconomicsTelemetry,
  PromptCacheUsage,
  ProviderChoice,
  RateLimitTelemetry,
} from "./protocol";

export type ExecutionComplianceMode = "mode_a_interactive_acp" | "mode_b_autonomous";

export type ComplianceModeBadgeMeta = {
  mode: ExecutionComplianceMode;
  shortLabel: string;
  label: string;
  summary: string;
};

export const MODE_A_BADGE_META: ComplianceModeBadgeMeta = {
  mode: "mode_a_interactive_acp",
  shortLabel: "Mode A",
  label: "Mode A (Human-Driven Interactive ACP)",
  summary:
    "Human-initiated interactive sessions over official vendor ACP binaries (stdio JSON-RPC 2.0). Never extracts vendor OAuth tokens or runs inside autonomous background loops.",
};

export const MODE_B_BADGE_META: ComplianceModeBadgeMeta = {
  mode: "mode_b_autonomous",
  shortLabel: "Mode B",
  label: "Mode B (Autonomous API-Key / Local Runtime)",
  summary:
    "Autonomous multi-agent DAGs, background verification, and Swarm tasks using explicit API keys, Cloud IAM/ADC, enterprise OAuth, or local models.",
};

/**
 * Clean-room fallback AuthFlowSpec table aligned with `core/python/aegis/provider_registry.py`.
 * Used automatically when an older backend or preview mock omits `ProviderChoice.auth_flows`.
 */
export const DEFAULT_PROVIDER_AUTH_FLOWS: Record<string, AuthFlowSpec[]> = {
  anthropic: [
    { mode: "api_key", label: "Anthropic API Key", env_var_hint: "ANTHROPIC_API_KEY" },
    { mode: "cli_delegated", label: "Claude CLI Delegated Auth", cli_binary: "claude" },
  ],
  openrouter: [
    { mode: "api_key", label: "OpenRouter API Key", env_var_hint: "OPENROUTER_API_KEY" },
    {
      mode: "oauth2_pkce_loopback",
      label: "OpenRouter OAuth PKCE",
      authorization_endpoint: "https://openrouter.ai/auth",
      token_endpoint: "https://openrouter.ai/api/v1/auth/keys",
    },
  ],
  "google-gemini": [
    { mode: "api_key", label: "Gemini API Key", env_var_hint: "GEMINI_API_KEY" },
    {
      mode: "oauth2_pkce_loopback",
      label: "Google OAuth 2.0 PKCE (User Client ID)",
      authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
      token_endpoint: "https://oauth2.googleapis.com/token",
      default_scopes: [
        "openid",
        "https://www.googleapis.com/auth/generative-language.retriever",
      ],
      requires_user_client_id: true,
    },
    {
      mode: "cloud_adc_iam",
      label: "Google Cloud ADC / Workload Identity",
      env_var_hint: "GOOGLE_APPLICATION_CREDENTIALS",
      cli_binary: "gcloud",
    },
  ],
  groq: [{ mode: "api_key", label: "Groq API Key", env_var_hint: "GROQ_API_KEY" }],
  xai: [{ mode: "api_key", label: "xAI API Key", env_var_hint: "XAI_API_KEY" }],
  perplexity: [{ mode: "api_key", label: "Perplexity API Key", env_var_hint: "PERPLEXITY_API_KEY" }],
  "nvidia-nim": [{ mode: "api_key", label: "NVIDIA NIM API Key", env_var_hint: "NVIDIA_API_KEY" }],
  deepseek: [{ mode: "api_key", label: "DeepSeek API Key", env_var_hint: "DEEPSEEK_API_KEY" }],
  openai: [
    { mode: "api_key", label: "OpenAI API Key", env_var_hint: "OPENAI_API_KEY" },
    {
      mode: "oauth2_device_code",
      label: "OpenAI OAuth Device Flow (User Client ID)",
      device_authorization_endpoint: "https://auth.openai.com/oauth/device/code",
      token_endpoint: "https://auth.openai.com/oauth/token",
      requires_user_client_id: true,
    },
    { mode: "cli_delegated", label: "Codex CLI Delegated Auth", cli_binary: "codex" },
    { mode: "loopback_bridge", label: "Local Loopback Responses Bridge" },
  ],
  "openai-compatible": [{ mode: "api_key", label: "Compatible API Key" }],
};

/**
 * Canonical Mode A Interactive ACP agents (stdio JSON-RPC 2.0, zero token scraping).
 * Merged with live backend `acp_agents` when returned, and preserved cleanly on legacy backends.
 */
export const DEFAULT_MODE_A_ACP_AGENTS: AcpAgentDescriptor[] = [
  {
    agent_id: "antigravity-acp",
    label: "Google Antigravity ACP",
    command: "antigravity-acp",
    args: [],
    transport: "stdio",
    compliance_mode: "mode_a_interactive_acp",
    registry_source: "cdn.agentclientprotocol.com/registry (antigravity-acp)",
    policy_note: "Mode A interactive thin-client only. Automated Swarm/harness loops are blocked by policy.",
  },
  {
    agent_id: "gemini-acp",
    label: "Google Gemini CLI ACP",
    command: "gemini --acp",
    args: ["--acp"],
    transport: "stdio",
    compliance_mode: "mode_a_interactive_acp",
    registry_source: "cdn.agentclientprotocol.com/registry (gemini)",
    policy_note: "Interactive stdio ACP session; use GEMINI_API_KEY or Cloud ADC for Mode B autonomous tasks.",
  },
  {
    agent_id: "codex-acp",
    label: "OpenAI Codex ACP",
    command: "codex-acp",
    args: [],
    transport: "stdio",
    compliance_mode: "mode_a_interactive_acp",
    registry_source: "cdn.agentclientprotocol.com/registry (codex-acp)",
    policy_note: "Interactive ACP over codex app-server / codex-acp; Mode B autonomous runs use OPENAI_API_KEY.",
  },
  {
    agent_id: "claude-agent-acp",
    label: "Anthropic Claude Agent ACP",
    command: "claude-agent-acp",
    args: [],
    transport: "stdio",
    compliance_mode: "mode_a_interactive_acp",
    registry_source: "cdn.agentclientprotocol.com/registry (claude-acp)",
    policy_note: "Human-driven interactive ACP only. Consumer OAuth is prohibited in third-party autonomous loops.",
  },
  {
    agent_id: "copilot-acp",
    label: "GitHub Copilot CLI ACP",
    command: "copilot --acp --stdio",
    args: ["--acp", "--stdio"],
    transport: "stdio",
    compliance_mode: "mode_a_interactive_acp",
    registry_source: "cdn.agentclientprotocol.com/registry (github-copilot-cli)",
    policy_note: "Interactive ACP stdio session respecting per-seat licensing and workspace trust prompts.",
  },
];

/** Resolve clean-room auth flows for a selected provider, supporting legacy backends without `auth_flows`. */
export function resolveProviderAuthFlows(provider: ProviderChoice | null): AuthFlowSpec[] {
  if (!provider) return [];
  if (Array.isArray(provider.auth_flows) && provider.auth_flows.length > 0) {
    return provider.auth_flows;
  }
  const fallback = DEFAULT_PROVIDER_AUTH_FLOWS[provider.provider_kind.toLowerCase()];
  if (fallback && fallback.length > 0) {
    return fallback;
  }
  return [{ mode: "api_key", label: `${provider.provider_label} API Key` }];
}

/** Merge live ACP discovery records with canonical Mode A defaults without duplicating agent IDs. */
export function mergeAcpAgents(backendAgents?: AcpAgentDescriptor[] | null): AcpAgentDescriptor[] {
  if (!backendAgents || backendAgents.length === 0) {
    return DEFAULT_MODE_A_ACP_AGENTS;
  }
  const byId = new Map<string, AcpAgentDescriptor>();
  for (const agent of DEFAULT_MODE_A_ACP_AGENTS) {
    byId.set(agent.agent_id, agent);
  }
  for (const agent of backendAgents) {
    const existing = byId.get(agent.agent_id);
    byId.set(agent.agent_id, existing ? { ...existing, ...agent } : agent);
  }
  return [...byId.values()];
}

/** Classify whether an auth flow belongs to Mode A (Interactive ACP) or Mode B (Autonomous Runtime). */
export function authFlowComplianceBadge(mode: AuthFlowMode): ComplianceModeBadgeMeta {
  return mode === "cli_delegated" ? MODE_A_BADGE_META : MODE_B_BADGE_META;
}

export function authFlowModeShortLabel(mode: AuthFlowMode): string {
  switch (mode) {
    case "api_key":
      return "API Key";
    case "oauth2_pkce_loopback":
      return "OAuth2 PKCE";
    case "oauth2_device_code":
      return "Device Code";
    case "cloud_adc_iam":
      return "Cloud IAM / ADC";
    case "cli_delegated":
      return "Interactive CLI / ACP";
    case "loopback_bridge":
      return "Loopback Bridge";
  }
}

export type SessionTelemetryView = {
  hasUsage: boolean;
  inputTokens: number;
  cachedReadTokens: number;
  cacheWriteTokens: number;
  outputTokens: number;
  totalTokens: number;
  cacheStatus: "HIT" | "WRITE" | "UNKNOWN";
  cacheHitRatio: number | null;
  estimatedSavingsUsd: number | null;
  uncachedCostUsd: number | null;
  actualCostUsd: number | null;
  rateLimitSource: "response_headers" | "none";
  rateLimitStatus: "OK" | "THROTTLED" | "EXHAUSTED" | "UNKNOWN";
  remainingRequests: number | null;
  limitRequests: number | null;
  remainingTokens: number | null;
  limitTokens: number | null;
  resetCountdownSeconds: number | null;
  contextTokens: number | null;
  contextBudget: number | null;
};

/**
 * Derive compliant cockpit telemetry from official provider response usage, `cache_economics`,
 * and official response rate-limit headers. Returns zero/null metrics honestly when unpopulated.
 */
export function deriveSessionTelemetry(params: {
  usage: PromptCacheUsage | null;
  cacheEconomics?: CacheEconomicsTelemetry | null;
  rateLimit?: RateLimitTelemetry | null;
  contextTokens?: number | null;
  contextBudget?: number | null;
  nowMs?: number;
}): SessionTelemetryView {
  const { usage, cacheEconomics, rateLimit, contextTokens = null, contextBudget = null, nowMs = Date.now() } = params;
  const inputTokens = cacheEconomics?.total_input_tokens ?? usage?.provider_input_tokens ?? 0;
  const cachedReadTokens = cacheEconomics?.total_cached_read_tokens ?? usage?.cached_read_tokens ?? 0;
  const cacheWriteTokens = cacheEconomics?.total_cache_write_tokens ?? usage?.cache_write_tokens ?? 0;
  const outputTokens = cacheEconomics?.total_output_tokens ?? usage?.output_tokens ?? 0;
  const totalTokens = inputTokens + cachedReadTokens + cacheWriteTokens + outputTokens;
  const hasUsage = usage !== null || (cacheEconomics !== null && cacheEconomics !== undefined && totalTokens > 0);

  const denominator = inputTokens + cachedReadTokens;
  const derivedRatio = denominator > 0 ? cachedReadTokens / denominator : null;
  const cacheHitRatio =
    cacheEconomics?.cache_hit_ratio ?? usage?.cache_hit_ratio ?? derivedRatio;

  const estimatedSavingsUsd =
    cacheEconomics?.estimated_savings_usd ?? usage?.estimated_savings_usd ?? null;
  const uncachedCostUsd = cacheEconomics?.uncached_cost_usd ?? usage?.uncached_cost_usd ?? null;
  const actualCostUsd = cacheEconomics?.actual_cost_usd ?? usage?.actual_cost_usd ?? null;

  let resetCountdownSeconds: number | null = null;
  if (rateLimit?.reset_at_ms !== undefined && rateLimit.reset_at_ms !== null) {
    resetCountdownSeconds = Math.max(0, Math.ceil((rateLimit.reset_at_ms - nowMs) / 1000));
  } else if (rateLimit?.retry_after_seconds !== undefined && rateLimit.retry_after_seconds !== null) {
    resetCountdownSeconds = Math.max(0, Math.ceil(rateLimit.retry_after_seconds));
  }

  const remainingRequests = rateLimit?.remaining_requests ?? null;
  const limitRequests = rateLimit?.limit_requests ?? null;
  const remainingTokens = rateLimit?.remaining_tokens ?? null;
  const limitTokens = rateLimit?.limit_tokens ?? null;
  const rateLimitSource = rateLimit?.source ?? "none";

  let rateLimitStatus: SessionTelemetryView["rateLimitStatus"] = rateLimit?.status ?? "UNKNOWN";
  if (rateLimitStatus === "UNKNOWN" && rateLimitSource === "response_headers") {
    if (remainingRequests === 0 || remainingTokens === 0) {
      rateLimitStatus = "EXHAUSTED";
    } else if (resetCountdownSeconds !== null && resetCountdownSeconds > 0 && remainingRequests !== null && limitRequests !== null && remainingRequests / Math.max(1, limitRequests) <= 0.1) {
      rateLimitStatus = "THROTTLED";
    } else {
      rateLimitStatus = "OK";
    }
  }

  return {
    hasUsage,
    inputTokens,
    cachedReadTokens,
    cacheWriteTokens,
    outputTokens,
    totalTokens,
    cacheStatus: usage?.cache_status ?? (cachedReadTokens > 0 ? "HIT" : cacheWriteTokens > 0 ? "WRITE" : "UNKNOWN"),
    cacheHitRatio,
    estimatedSavingsUsd,
    uncachedCostUsd,
    actualCostUsd,
    rateLimitSource,
    rateLimitStatus,
    remainingRequests,
    limitRequests,
    remainingTokens,
    limitTokens,
    resetCountdownSeconds,
    contextTokens,
    contextBudget,
  };
}

export function formatCountdownSeconds(seconds: number | null): string {
  if (seconds === null || seconds < 0) return "—";
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
}

export function formatUsdSavings(usd: number | null): string {
  if (usd === null || !Number.isFinite(usd)) return "—";
  if (usd > 0 && usd < 0.01) return `$${usd.toFixed(4)}`;
  return `$${usd.toFixed(2)}`;
}

export function formatTelemetryPillLabel(telemetry: SessionTelemetryView): string {
  const parts: string[] = [];
  if (telemetry.hasUsage && telemetry.totalTokens > 0) {
    const compactTok = telemetry.totalTokens >= 1000
      ? `${(telemetry.totalTokens / 1000).toFixed(1)}k`
      : String(telemetry.totalTokens);
    parts.push(`${compactTok} tok`);
    if (telemetry.cacheHitRatio !== null) {
      parts.push(`${Math.round(telemetry.cacheHitRatio * 100)}% hit`);
    }
    if (telemetry.estimatedSavingsUsd !== null && telemetry.estimatedSavingsUsd > 0) {
      parts.push(`${formatUsdSavings(telemetry.estimatedSavingsUsd)} saved`);
    }
  } else if (telemetry.contextTokens !== null) {
    parts.push(`${telemetry.contextTokens.toLocaleString()} ctx`);
  } else {
    parts.push("Cockpit");
  }
  if (telemetry.rateLimitSource === "response_headers" && telemetry.resetCountdownSeconds !== null && telemetry.resetCountdownSeconds > 0 && (telemetry.rateLimitStatus === "THROTTLED" || telemetry.rateLimitStatus === "EXHAUSTED")) {
    parts.push(`RL ${formatCountdownSeconds(telemetry.resetCountdownSeconds)}`);
  }
  return parts.join(" · ");
}
