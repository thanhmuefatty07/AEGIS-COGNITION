import type { Conversation, DesktopSettings, ModelCatalogState, ModelDescriptor } from "./protocol";

export type Destination = "chat" | "settings" | "plugins";
export type WorkTab = "files" | "changes" | "map" | "activity" | "context";
export type Theme = "system" | "dark" | "light";
export type FontSizePreset = "Tall" | "Grande" | "Venti" | "Trenta";
export type ThinkingMode = DesktopSettings["thinking_default"];
export type SessionSort = "recent" | "oldest" | "name" | "created";
export type ProjectSort = "Recent" | "Name";

export type SettingsSelectOption = {
  value: string;
  label: string;
  description?: string;
};

export const PERMISSION_OPTIONS: SettingsSelectOption[] = [
  { value: "Ask every time", label: "Ask every time", description: "Confirm each local write or tool action." },
  { value: "Accept edits", label: "Workspace edits", description: "Allow non-destructive edits inside this project." },
  { value: "Auto", label: "Automatic", description: "Allow low-risk local actions; deletion stays blocked." },
];

export type McpDraft = {
  command: string;
  cwd: string;
  environment: string;
  endpoint: string;
  allowedHosts: string;
  headers: string;
  oauthClientId: string;
};

export const emptyMcpDraft: McpDraft = {
  command: "",
  cwd: "",
  environment: "{}",
  endpoint: "",
  allowedHosts: "",
  headers: "{}",
  oauthClientId: "",
};

// License: INTERNAL — Clean-room motion and English locale catalog for AEGIS Desktop.
export const AEGIS_MOTION_TOKENS = {
  easing: "cubic-bezier(0.23, 1, 0.32, 1)",
  pressScale: 0.97,
  durationFastMs: 140,
  durationNormalMs: 180,
} as const;

export const UI_LOCALE_EN = {
  skillLoadedFromLocalHost: (skillName: string) =>
    `Opened skill “${skillName}” from the local host.`,
  modelCatalogStateLabel: (state: ModelCatalogState | string | undefined) =>
    state === "CACHED"
      ? "using cached catalog"
      : state === "STALE"
        ? "using stale catalog because refresh failed"
        : state === "UNAVAILABLE"
          ? "model catalog unavailable"
          : "live catalog",
  providerKeySavedNotice: (providerLabel: string, catalogNote: string) =>
    `${providerLabel} saved the key for this session · ${catalogNote}. You can refresh models later.`,
  providerConnectedNotice: (providerLabel: string, modelCount: number, catalogNote: string) =>
    `${providerLabel} connected (${modelCount} models available, ${catalogNote}) — key is kept for this session only.`,
  providerConnectFailed: "Could not connect to the provider",
  localSkillCatalogScanned: "Scanned local skill catalog.",
  localMcpMetadataScanned: "Scanned local MCP metadata.",
} as const;

export const isMacOS =
  typeof navigator !== "undefined" && /mac/i.test(`${navigator.platform} ${navigator.userAgent}`);
export const primaryShortcutPrefix = isMacOS ? "⌘" : "Ctrl+";

export const SHORTCUT_DESCRIPTIONS: Record<string, string> = {
  "command-palette": "Search available workbench actions.",
  "quick-open": "Find a task, file, or settings page.",
  "new-task": "Start a separate task in this project.",
  "toggle-navigator": "Show or hide task navigation.",
  "find-in-project": "Search the project file list.",
  send: "Send or queue the composer message.",
  "stop-task": "Request a safe stop for the active task.",
  preferences: "Open application settings.",
  "focus-next-pane": "Move focus to the next workbench area.",
  "focus-previous-pane": "Move focus to the previous workbench area.",
};

export function hasPrimaryModifier(event: Pick<KeyboardEvent, "ctrlKey" | "metaKey">) {
  return isMacOS ? event.metaKey : event.ctrlKey;
}

const REASONING_LABELS: Record<string, string> = {
  none: "None",
  minimal: "Minimal",
  low: "Low",
  medium: "Medium",
  high: "High",
  xhigh: "Xhigh",
  max: "Max",
};

const PROVIDER_LABELS: Record<string, string> = {
  anthropic: "Anthropic",
  deepseek: "DeepSeek",
  groq: "Groq",
  "google-gemini": "Google Gemini",
  openai: "OpenAI",
  "openai-compatible": "Compatible provider",
  openrouter: "OpenRouter",
  perplexity: "Perplexity",
  "nvidia-nim": "NVIDIA NIM",
  xai: "xAI",
};

export function reasoningChoices(model: ModelDescriptor | undefined): ThinkingMode[] {
  return ["Auto", ...new Set(model?.reasoning_efforts ?? [])];
}

export function reasoningSelectionForModel(
  model: ModelDescriptor | undefined,
  value: ThinkingMode,
): ThinkingMode {
  if (value === "Auto" || value.toLowerCase() === "auto") return "Auto";
  const supported = model?.reasoning_efforts ?? [];
  return (
    supported.find((level) => level === value) ??
    supported.find((level) => level.toLowerCase() === value.toLowerCase()) ??
    "Auto"
  );
}

export function reasoningLabel(value: ThinkingMode): string {
  return REASONING_LABELS[value.toLowerCase()] ?? value;
}

export function providerLabelForKind(providerKind: string): string {
  return PROVIDER_LABELS[providerKind.toLowerCase()] ?? providerKind;
}

export function hasNativeWindow() {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function shortPath(value: string | null | undefined, length = 32) {
  if (!value) return "—";
  return value.length > length ? `…${value.slice(-length + 1)}` : value;
}

export function describeError(reason: unknown, fallback: string) {
  if (reason instanceof Error && reason.message.trim()) return reason.message;
  if (typeof reason === "string" && reason.trim()) return reason;
  if (typeof reason === "object" && reason !== null && "message" in reason) {
    const msg = (reason as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim()) return msg;
  }
  return fallback;
}

export function formatTime(value: number) {
  if (!value) return "—";
  return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(value);
}

export function displaySessionTitle(title: string) {
  return title === "New thread" ? "New task" : title;
}

export function isUnstartedConversation(conversation: Conversation) {
  return conversation.revision === 1;
}
