import { lazy, Suspense, useEffect, useMemo, useRef, useState, type CSSProperties, type ClipboardEvent as ReactClipboardEvent, type DragEvent as ReactDragEvent, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  desktopRequest,
  pickCloneDestination,
  parseExtensionCatalog,
  parseMcpActivation,
  parseMcpMetadata,
  parseMcpCatalog,
  parseMcpRegistrySearch,
  parseMcpPromptsList,
  parseMcpPromptResult,
  parseMcpSkillsList,
  parseMcpSkillState,
  parseMcpTest,
  parseConnectionList,
  parseConnectionConnectResult,
  parseConnectionRecordResult,
  parseCapabilityState,
  parseProjectList,
  parseProjectRemove,
  parseConversationList,
  parseConversationInspection,
  escapeBidirectionalControls,
  parseConversationSendResult,
  parseDesktopRunStatus,
  parseApprovalResolutionResult,
  parseToolCallReconciliationResult,
  parseConversationRecordResult,
  parseConversationSnapshot,
  parseMemorySearchResult,
  parseMemoryFileRelationsResult,
  parseMemoryFileRelationLinkResult,
  parseMemoryFileRelationUnlinkResult,
  parseModelDiscoveryResult,
  parseSourceSnapshot,
  parseWorkspaceChangesResult,
  parseWorkspaceDiffResult,
  parseWorkspaceFileResult,
  parseWorkspaceOpenExternalResult,
  parseSettingsResult,
  parseSkillLoadResult,
  parseSubagentCancelResult,
  parseSubagentEventPage,
  parseSubagentGraph,
  parseSubagentRunResult,
  parseSubagentStartResult,
  parseSubagentStatusResult,
  parseWorkspaceCloneResult,
  parseWorkspaceSnapshot,
  type ExtensionCatalogResult,
  type McpCatalogResult,
  type McpRegistryEnvironmentVariable,
  type McpRegistrySearchResult,
  type McpRegistryServer,
  type McpServerSummary,
  type McpTestResult,
  type McpPromptDescriptor,
  type McpPromptResult,
  type McpSkillsListResult,
  type McpSkillSummary,
  type McpSkillStateResult,
  type ProjectRecord,
  type SkillLoadResult,
  type Conversation,
  type DesktopRunStatus,
  type ConversationInspection,
  type PromptCacheUsage,
  type ConversationSnapshot,
  type ConnectionConnectResult,
  type ConnectionRecord,
  type ProviderChoice,
  type ModelDescriptor,
  type ModelCatalogState,
  type MemoryRecord,
  type MemoryFileRelationLinkRequest,
  type MemoryFileRelationListRequest,
  type MemoryFileRelationUnlinkRequest,
  type SourceSnapshot,
  type WorkspaceChangesResult,
  type WorkspaceDiffResult,
  type WorkspaceFileResult,
  type SubagentCancelResult,
  type SubagentEvent,
  type SubagentGraph,
  type SubagentRunResult,
  type SubagentStartResult,
  type SubagentStatusResult,
  type WorkspaceSnapshot,
  type DesktopSettings,
  type CapabilityStateResult,
  type AcpAgentDescriptor,
  type AuthFlowSpec,
  type CacheEconomicsTelemetry,
  type RateLimitTelemetry,
} from "./protocol";
import { deriveTaskState, interruptedDesktopRunStatus, isProjectSwitchBlocked, isTaskRunActive, popQueuedPromptForEdit, reorderTaskQueue, shouldDrainTaskQueue, taskStateLabel } from "./task_state.js";
import { resolveWorkbenchShortcut, workbenchCommands, workbenchInspectorCommands } from "./command_registry.js";
import type { WorkspaceGraph } from "./workspace_graph";
import AmbiguousToolCallReconciliation from "./AmbiguousToolCallReconciliation";
import ProviderContextDisclosure from "./ProviderContextDisclosure";
import { clipboardImageFiles } from "./clipboard_images.js";
import { findModelForConnectionAndId } from "./model_selection.js";
import { parseExtensionPackImport } from "./mcp_setup_suggestions.js";
import {
  findMcpRegistrySetupOption,
  getMcpRegistrySetupOptions,
  getSelectedMcpAutoRunHashes,
  missingRequiredEnvironment,
} from "./mcp_registry_selection.js";
import { AegisBrandLogo, Icon, type IconName } from "./components/DesktopIcon";
import { SettingsShell } from "./components/SettingsShell";
import { SwarmBoardView } from "./components/SwarmBoardView";
import { SidebarView } from "./components/SidebarView";
import { WorkingIndicator } from "./components/WorkingIndicator";
import { WorkPanelView } from "./components/WorkPanelView";
import type { SearchSettingTuple } from "./components/SearchOverlayModal";
import {
  AEGIS_MOTION_TOKENS,
  UI_LOCALE_EN,
  describeError,
  displaySessionTitle,
  emptyMcpDraft,
  formatTime,
  hasNativeWindow,
  hasPrimaryModifier,
  isMacOS,
  isUnstartedConversation,
  PERMISSION_OPTIONS,
  primaryShortcutPrefix,
  providerLabelForKind,
  reasoningChoices,
  reasoningLabel,
  reasoningSelectionForModel,
  shortPath,
  type Destination,
  type FontSizePreset,
  type McpDraft,
  type ProjectSort,
  type SessionSort,
  type Theme,
  type ThinkingMode,
  type WorkTab,
} from "./workbench_helpers";

const SettingsView = lazy(() => import("./components/SettingsView").then((m) => ({ default: m.SettingsView })));
const ExtensionsView = lazy(() => import("./components/ExtensionsView").then((m) => ({ default: m.ExtensionsView })));
const CockpitTelemetryPill = lazy(() => import("./components/CockpitTelemetryPill").then((m) => ({ default: m.CockpitTelemetryPill })));
const CommandPaletteModal = lazy(() => import("./components/CommandPaletteModal").then((m) => ({ default: m.CommandPaletteModal })));
const ProjectSwitcherPopover = lazy(() => import("./components/ProjectSwitcherPopover").then((m) => ({ default: m.ProjectSwitcherPopover })));
const SearchOverlayModal = lazy(() => import("./components/SearchOverlayModal").then((m) => ({ default: m.SearchOverlayModal })));

export { AEGIS_MOTION_TOKENS, UI_LOCALE_EN };
import {
  appShellStore,
  bindDesktopPushEvents,
  conversationStore,
  settingsMcpStore,
  swarmStore,
  useConversationStore,
  workspaceStore,
} from "./stores";

const SEARCH_SETTINGS_ITEMS: SearchSettingTuple[] = [
  ["General", "Appearance, font size, and workbench", "sliders"],
  ["AI", "Agent defaults and permissions", "cpu"],
  ["Shortcuts", "Keyboard shortcuts", "keyboard"],
  ["Instructions", "Global agent instructions", "files"],
  ["Models", "Model providers, OAuth/IAM, and Mode A ACP agents", "layers"],
  ["Skills", "Local skills", "skill"],
  ["MCP", "MCP servers", "server"],
  ["Plugins", "Installed extensions", "blocks"],
  ["Subagents", "Parallel workers", "bot"],
  ["Import", "Config and session import", "download"],
  ["Projects", "Archived projects", "folder"],
  ["Remote Hosts", "SSH and remote workspaces", "globe"],
  ["Info", "Version and runtime details", "info"],
];

const SUPPORTED_IMAGE_MIME_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const defaultEndpoint = "http://127.0.0.1:8080/v1";
const SIDEBAR_WIDTH_MIN = 240;
const SIDEBAR_WIDTH_DEFAULT = 343;
const SIDEBAR_WIDTH_MAX = 520;
const SIDEBAR_COLLAPSE_THRESHOLD = 160;
const SIDEBAR_RESIZE_STEP = 16;
const WORK_PANEL_WIDTH_MIN = 280;
const WORK_PANEL_WIDTH_DEFAULT = 320;
const WORK_PANEL_WIDTH_MAX = 400;
const WORK_PANEL_OVERLAY_BREAKPOINT = 1180;
const MODEL_CATALOG_REFRESH_INTERVAL_MS = 60_000;

async function loadConnectedModelCatalogs(connections: ConnectionRecord[]): Promise<{
  models: ModelDescriptor[];
  failedConnectionIds: string[];
  catalogStates: Map<string, ModelCatalogState>;
}> {
  const models: ModelDescriptor[] = [];
  const failedConnectionIds: string[] = [];
  const catalogStates = new Map<string, ModelCatalogState>();
  const concurrency = 4;
  for (let offset = 0; offset < connections.length; offset += concurrency) {
    const batch = connections.slice(offset, offset + concurrency);
    const results = await Promise.all(batch.map(async (connection) => {
      try {
        const catalog = await desktopRequest(
          "connections.discover",
          { connection_id: connection.connection_id },
          parseModelDiscoveryResult,
        );
        return {
          connectionId: connection.connection_id,
          models: catalog.models,
          state: catalog.model_catalog_state,
          failed: catalog.discovery_error !== null,
        };
      } catch {
        return { connectionId: connection.connection_id, models: null, state: "UNAVAILABLE" as const, failed: true };
      }
    }));
    for (const result of results) {
      catalogStates.set(result.connectionId, result.state);
      if (result.models !== null) models.push(...result.models);
      if (result.failed) failedConnectionIds.push(result.connectionId);
    }
  }
  return { models, failedConnectionIds, catalogStates };
}

// Keep the rail comfortable at small desktop sizes while preserving the
// reference proportion on large displays.
function responsiveSidebarMax(viewportWidth: number) {
  return Math.round(Math.max(SIDEBAR_WIDTH_MIN, Math.min(343, viewportWidth * 0.18)));
}

type PendingImage = {
  id: string;
  name: string;
  mimeType: string;
  data: string;
  dataUrl: string;
  sizeBytes: number;
};
type QueuedPrompt = {
  id: string;
  conversationId: string;
  message: string;
  mode: "mock" | "live";
  reasoningEffort: string;
  attachments: PendingImage[];
};

function clampSidebarWidth(value: number, max = SIDEBAR_WIDTH_MAX) {
  const upper = Math.max(SIDEBAR_WIDTH_MIN, Math.min(SIDEBAR_WIDTH_MAX, Math.round(max)));
  return Math.round(Math.min(upper, Math.max(SIDEBAR_WIDTH_MIN, value)));
}

const TOPBAR_TITLE_MAX_LENGTH = 48;

function truncateTopbarTitle(title: string) {
  const characters = Array.from(title);
  return characters.length > TOPBAR_TITLE_MAX_LENGTH
    ? `${characters.slice(0, TOPBAR_TITLE_MAX_LENGTH).join("")}…`
    : title;
}

function workspaceName(path: string | null | undefined) {
  if (!path) return null;
  const clean = path.replace(/[\\/]+$/, "");
  const parts = clean.split(/[\\/]/).filter(Boolean);
  return parts.at(-1) ?? clean;
}

type ComposerInputProps = {
  value: string;
  placeholder: string;
  disabled: boolean;
  enterToSend: boolean;
  onChange: (value: string) => void;
  onKeyDown?: (event: ReactKeyboardEvent<HTMLDivElement>) => boolean;
  onImageFiles?: (files: File[]) => void;
  onSubmit: () => void;
};

function setContentEditableCaretOffset(element: HTMLElement, targetOffset: number) {
  if (typeof window === "undefined") return;
  const selection = window.getSelection();
  if (!selection) return;
  const textNode = element.firstChild;
  const range = document.createRange();
  if (textNode && textNode.nodeType === Node.TEXT_NODE) {
    const length = textNode.textContent?.length ?? 0;
    const clamped = Math.max(0, Math.min(length, targetOffset));
    range.setStart(textNode, clamped);
    range.collapse(true);
  } else {
    range.selectNodeContents(element);
    range.collapse(false);
  }
  selection.removeAllRanges();
  selection.addRange(range);
}

/** Keep the AEGIS send callback at the composer boundary. */
function ComposerInput({ value, placeholder, disabled, enterToSend, onChange, onKeyDown, onImageFiles, onSubmit }: ComposerInputProps) {
  const inputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const element = inputRef.current;
    if (element && element.textContent !== value) {
      element.textContent = value;
      if (typeof window !== "undefined" && document.activeElement === element && value.length > 0) {
        setContentEditableCaretOffset(element, value.length);
      }
    }
  }, [value]);

  return (
    <div className="composer-input-wrap">
      <div className="composer-input-stage">
        <div
          ref={inputRef}
          className="composer-input"
          data-workbench-pane="composer"
          role="textbox"
          aria-label="Message"
          aria-multiline="true"
          aria-readonly={disabled}
          aria-busy={disabled}
          aria-placeholder={placeholder}
          contentEditable={!disabled}
          suppressContentEditableWarning
          spellCheck={false}
          autoCorrect="off"
          autoCapitalize="off"
          translate="no"
          onInput={(event) => onChange(event.currentTarget.textContent ?? "")}
          onPaste={(event: ReactClipboardEvent<HTMLDivElement>) => {
            const files = clipboardImageFiles(event.clipboardData);
            const pastedText = event.clipboardData.getData("text/plain");
            if (files.length > 0) {
              event.preventDefault();
              onImageFiles?.(files);
              if (pastedText) {
                const currentText = event.currentTarget.textContent ?? value;
                const separator = currentText.length > 0 && !/\s$/.test(currentText) ? "\n" : "";
                onChange(`${currentText}${separator}${pastedText}`);
              }
              return;
            }
            event.preventDefault();
            if (pastedText) {
              const element = event.currentTarget;
              const currentText = element.textContent ?? value;
              const selection = typeof window !== "undefined" ? window.getSelection() : null;
              let nextText = `${currentText}${pastedText}`;
              let nextCaretOffset = nextText.length;
              if (selection && selection.rangeCount > 0 && element.contains(selection.getRangeAt(0).startContainer)) {
                const range = selection.getRangeAt(0);
                const preRange = document.createRange();
                preRange.selectNodeContents(element);
                preRange.setEnd(range.startContainer, range.startOffset);
                const startOffset = preRange.toString().length;
                const postRange = document.createRange();
                postRange.selectNodeContents(element);
                postRange.setEnd(range.endContainer, range.endOffset);
                const endOffset = postRange.toString().length;
                nextText = `${currentText.slice(0, startOffset)}${pastedText}${currentText.slice(endOffset)}`;
                nextCaretOffset = startOffset + pastedText.length;
              }
              element.textContent = nextText;
              setContentEditableCaretOffset(element, nextCaretOffset);
              onChange(nextText);
            }
          }}
          onDragOver={(event: ReactDragEvent<HTMLDivElement>) => {
            if (Array.from(event.dataTransfer.items).some((item) => item.type.startsWith("image/"))) event.preventDefault();
          }}
          onDrop={(event: ReactDragEvent<HTMLDivElement>) => {
            const files = Array.from(event.dataTransfer.files).filter((file) => file.type.startsWith("image/"));
            if (files.length > 0) {
              event.preventDefault();
              onImageFiles?.(files);
            }
          }}
          onKeyDown={(event: ReactKeyboardEvent<HTMLDivElement>) => {
            if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            if (onKeyDown?.(event)) return;
            const submit = event.key === "Enter" && !event.shiftKey && (enterToSend || hasPrimaryModifier(event));
            if (submit) {
              event.preventDefault();
              onSubmit();
            }
          }}
        />
        {value.length === 0 && <span className="composer-placeholder" aria-hidden="true">{placeholder}</span>}
      </div>
    </div>
  );
}

type ComposerAutocompleteMode = "slash" | "file";

type ComposerSuggestion = {
  mode: ComposerAutocompleteMode;
  value: string;
  label: string;
  detail: string;
  icon: IconName;
  insertText: string;
};

function ComposerAutocomplete({
  mode,
  items,
  highlight,
  onHighlight,
  onAccept,
}: {
  mode: ComposerAutocompleteMode;
  items: ComposerSuggestion[];
  highlight: number;
  onHighlight: (index: number) => void;
  onAccept: (item: ComposerSuggestion) => void;
}) {
  return (
    <div className="composer-autocomplete" role="region" aria-label={mode === "file" ? "Files" : "Commands"}>
      {items.length > 0 ? (
        <div className="composer-ac-list" role="listbox" aria-label={mode === "file" ? "Files" : "Commands"}>
          {items.map((item, index) => (
            <button
              key={`${item.mode}:${item.value}`}
              className={`composer-ac-item${highlight === index ? " kb-active" : ""}`}
              type="button"
              role="option"
              tabIndex={-1}
              aria-selected={highlight === index}
              onMouseDown={(event) => event.preventDefault()}
              onMouseMove={() => onHighlight(index)}
              onClick={() => onAccept(item)}
            >
              <span className="composer-ac-icon"><Icon name={item.icon} size={14} /></span>
              <span className="composer-ac-name">{item.label}</span>
              <span className="composer-ac-desc">{item.detail}</span>
            </button>
          ))}
        </div>
      ) : (
        <div className="composer-model-empty" role="status" aria-live="polite">
          {mode === "file" ? "No matching files" : "No matching commands"}
        </div>
      )}
      <div className="composer-ac-footer">
        <span className="meta-inline-list"><span>↑↓ navigate</span><span>Enter select</span><span>Esc close</span></span>
        <span>{mode === "file" ? "Workspace files" : "AEGIS commands"}</span>
      </div>
    </div>
  );
}

export default function App() {
  const [workspace, setWorkspace] = useState<WorkspaceSnapshot | null>(null);
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [workspaceGraph, setWorkspaceGraph] = useState<WorkspaceGraph | null>(null);
  const [sourceSnapshot, setSourceSnapshot] = useState<SourceSnapshot | null>(null);
  const [selectedFileContent, setSelectedFileContent] = useState<WorkspaceFileResult | null>(null);
  const [fileReadError, setFileReadError] = useState<string | null>(null);
  const [fileOpenNotice, setFileOpenNotice] = useState<string | null>(null);
  const [workspaceChanges, setWorkspaceChanges] = useState<WorkspaceChangesResult | null>(null);
  const [changesRefreshKey, setChangesRefreshKey] = useState(0);
  const [selectedChangePath, setSelectedChangePath] = useState<string | null>(null);
  const [selectedChangeDiff, setSelectedChangeDiff] = useState<WorkspaceDiffResult | null>(null);
  const [changesError, setChangesError] = useState<string | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphError, setGraphError] = useState<string | null>(null);
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [conversationLoading, setConversationLoading] = useState(false);
  const [conversationError, setConversationError] = useState<string | null>(null);
  const [conversation, setConversation] = useState<ConversationSnapshot | null>(null);
  const [conversationInspection, setConversationInspection] = useState<ConversationInspection | null>(null);
  const [message, setMessage] = useState("");
  const [pendingImages, setPendingImages] = useState<PendingImage[]>([]);
  const [imageProcessing, setImageProcessing] = useState(false);
  const imageProcessingRef = useRef(false);
  const [mode, setMode] = useState<"mock" | "live">("mock");
  const [endpoint, setEndpoint] = useState(defaultEndpoint);
  const [modelId, setModelId] = useState("local-model");
  const [connectionSaved, setConnectionSaved] = useState(false);
  const [connectionMode, setConnectionMode] = useState<"local" | "api-key">("local");
  const [connectedProviders, setConnectedProviders] = useState<ConnectionRecord[]>([]);
  const [activeConnectionId, setActiveConnectionId] = useState<string | null>(null);
  const [disconnectConfirmationId, setDisconnectConfirmationId] = useState<string | null>(null);
  const [apiKeyDraft, setApiKeyDraft] = useState("");
  const [customProviderEndpoint, setCustomProviderEndpoint] = useState("");
  const [providerChoices, setProviderChoices] = useState<ProviderChoice[]>([]);
  const [selectedProviderKind, setSelectedProviderKind] = useState("");
  const [acpAgents, setAcpAgents] = useState<AcpAgentDescriptor[]>([]);
  const [selectedAuthFlowMode, setSelectedAuthFlowMode] = useState<AuthFlowSpec["mode"]>("api_key");
  const [oauthClientIdDraft, setOauthClientIdDraft] = useState("");
  const [connectionBusy, setConnectionBusy] = useState<"connect" | "disconnect" | null>(null);
  const [connectionNotice, setConnectionNotice] = useState<string | null>(null);
  const selectedProvider = providerChoices.find((item) => item.provider_kind === selectedProviderKind) ?? null;
  const [destination, setDestination] = useState<Destination>("chat");
  const [workTab, setWorkTab] = useState<WorkTab>("files");
  const [workPanelOpen, setWorkPanelOpen] = useState(false);
  const [workPanelWidth, setWorkPanelWidth] = useState(() => {
    const stored = typeof window === "undefined" ? null : window.localStorage.getItem("aegis-work-panel-width");
    const parsed = stored ? Number(stored) : NaN;
    return Number.isFinite(parsed) ? Math.max(WORK_PANEL_WIDTH_MIN, Math.min(WORK_PANEL_WIDTH_MAX, Math.round(parsed))) : WORK_PANEL_WIDTH_DEFAULT;
  });
  const [workPanelResizing, setWorkPanelResizing] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => typeof window !== "undefined" && window.innerWidth <= 1100);
  const [sidebarWidth, setSidebarWidth] = useState(() => {
    const stored = typeof window === "undefined" ? null : window.localStorage.getItem("aegis-sidebar-width");
    const parsed = stored ? Number(stored) : NaN;
    const viewport = typeof window === "undefined" ? 1920 : window.innerWidth;
    const responsiveMax = responsiveSidebarMax(viewport);
    return Number.isFinite(parsed) ? clampSidebarWidth(parsed, responsiveMax) : Math.min(SIDEBAR_WIDTH_DEFAULT, responsiveMax);
  });
  const [viewportWidth, setViewportWidth] = useState(() => typeof window === "undefined" ? 1280 : window.innerWidth);
  const workPanelVisible = destination === "chat" && workPanelOpen;
  const workPanelModal = workPanelVisible && viewportWidth <= WORK_PANEL_OVERLAY_BREAKPOINT;
  const [sidebarResizing, setSidebarResizing] = useState(false);
  const [sessionSort, setSessionSort] = useState<SessionSort>("recent");
  const [sessionSortOpen, setSessionSortOpen] = useState(false);
  const [sessionMenuOpen, setSessionMenuOpen] = useState<string | null>(null);
  const [projectMenuOpen, setProjectMenuOpen] = useState(false);
  const [homeActionsOpen, setHomeActionsOpen] = useState(false);
  const [projectSwitcherOpen, setProjectSwitcherOpen] = useState(false);
  const [projectSwitcherQuery, setProjectSwitcherQuery] = useState("");
  const [projectSwitcherView, setProjectSwitcherView] = useState<"list" | "clone">("list");
  const [projectCloneUrl, setProjectCloneUrl] = useState("");
  const [projectSwitcherBusy, setProjectSwitcherBusy] = useState(false);
  const [fileFilter, setFileFilter] = useState("");
  const [settingsSection, setSettingsSection] = useState("General");
  const [settingsQuery, setSettingsQuery] = useState("");
  const [fontSizePreset, setFontSizePreset] = useState<FontSizePreset>("Grande");
  const [thinkingMode, setThinkingMode] = useState<ThinkingMode>("Auto");
  const [contextUsage, setContextUsage] = useState<"Remaining" | "Used">("Remaining");
  const [permissionMode, setPermissionMode] = useState<DesktopSettings["permission_mode"]>("Ask every time");
  const [enterToSend, setEnterToSend] = useState(true);
  const [projectSort, setProjectSort] = useState<ProjectSort>("Recent");
  const [projectFilter, setProjectFilter] = useState("");
  const [composerMenuOpen, setComposerMenuOpen] = useState<"permission" | "model" | null>(null);
  const [composerModelView, setComposerModelView] = useState<"root" | "model" | "thinking">("root");
  const [composerModelQuery, setComposerModelQuery] = useState("");
  const [composerAutocompleteMode, setComposerAutocompleteMode] = useState<ComposerAutocompleteMode | null>(null);
  const [composerAutocompleteQuery, setComposerAutocompleteQuery] = useState("");
  const [composerAutocompleteHighlight, setComposerAutocompleteHighlight] = useState(0);
  const [availableModels, setAvailableModels] = useState<ModelDescriptor[]>([]);
  const [modelCatalogState, setModelCatalogState] = useState<ModelCatalogState>("UNAVAILABLE");
  const [lastPromptCacheUsage, setLastPromptCacheUsage] = useState<PromptCacheUsage | null>(null);
  const [lastCacheEconomics, setLastCacheEconomics] = useState<CacheEconomicsTelemetry | null>(null);
  const [lastRateLimit, setLastRateLimit] = useState<RateLimitTelemetry | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);
  const [capabilityQuery, setCapabilityQuery] = useState("");
  const [instructionsDraft, setInstructionsDraft] = useState("Use the local workspace context, preserve evidence boundaries, and report uncertainty explicitly.");
  const [instructionsNotice, setInstructionsNotice] = useState<string | null>(null);
  const [capabilityNotice, setCapabilityNotice] = useState<string | null>(null);
  const [parallelWorkersEnabled, setParallelWorkersEnabled] = useState(true);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchHighlight, setSearchHighlight] = useState(0);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [commandSearchQuery, setCommandSearchQuery] = useState("");
  const [commandHighlight, setCommandHighlight] = useState(0);
  const [workbenchV2Enabled, setWorkbenchV2Enabled] = useState(() => (
    typeof window === "undefined" || window.localStorage.getItem("aegis-workbench-v2") !== "disabled"
  ));
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = typeof window === "undefined" ? null : window.localStorage.getItem("aegis-theme");
    return stored === "light" || stored === "dark" || stored === "system" ? stored : "system";
  });
  const [selectedSkill, setSelectedSkill] = useState<string | null>(null);
  const [extensionQuery, setExtensionQuery] = useState("");
  const [extensionNotice, setExtensionNotice] = useState<string | null>(null);
  const [extensionCatalog, setExtensionCatalog] = useState<ExtensionCatalogResult | null>(null);
  const [mcpCatalog, setMcpCatalog] = useState<McpCatalogResult | null>(null);
  const [mcpRegistryQuery, setMcpRegistryQuery] = useState("");
  const [mcpRegistryResults, setMcpRegistryResults] = useState<McpRegistrySearchResult | null>(null);
  const [mcpRegistrySelection, setMcpRegistrySelection] = useState<McpRegistryServer | null>(null);
  const [mcpRegistryChoice, setMcpRegistryChoice] = useState("");
  const [mcpRegistryHints, setMcpRegistryHints] = useState<Record<string, string>>({});
  const [mcpRegistryEnvironmentVariables, setMcpRegistryEnvironmentVariables] = useState<Record<string, McpRegistryEnvironmentVariable[]>>({});
  const [mcpRegistryEnvironmentValues, setMcpRegistryEnvironmentValues] = useState<Record<string, Record<string, string>>>({});
  const [mcpRegistryBusy, setMcpRegistryBusy] = useState(false);
  const [mcpDrafts, setMcpDrafts] = useState<Record<string, McpDraft>>({});
  const [mcpImportedSetupDrafts, setMcpImportedSetupDrafts] = useState<Record<string, boolean>>({});
  const [mcpActivationBusy, setMcpActivationBusy] = useState<string | null>(null);
  const [mcpTestBusy, setMcpTestBusy] = useState<string | null>(null);
  const [mcpTestResults, setMcpTestResults] = useState<Record<string, McpTestResult>>({});
  const [mcpAutoRunReadOnly, setMcpAutoRunReadOnly] = useState<Record<string, Record<string, boolean>>>({});
  const [mcpPromptCatalogs, setMcpPromptCatalogs] = useState<Record<string, { prompts: McpPromptDescriptor[] }>>({});
  const [mcpPromptArguments, setMcpPromptArguments] = useState<Record<string, Record<string, Record<string, string>>>>({});
  const [mcpPromptResults, setMcpPromptResults] = useState<Record<string, Record<string, McpPromptResult>>>({});
  const [mcpPromptsBusy, setMcpPromptsBusy] = useState<string | null>(null);
  const [mcpSkillCatalogs, setMcpSkillCatalogs] = useState<Record<string, McpSkillsListResult>>({});
  const [mcpSkillsBusy, setMcpSkillsBusy] = useState<string | null>(null);
  const [mcpSkillBusyId, setMcpSkillBusyId] = useState<string | null>(null);
  const [mcpAddOpen, setMcpAddOpen] = useState(false);
  const [mcpNewId, setMcpNewId] = useState("");
  const [mcpNewDescription, setMcpNewDescription] = useState("");
  const [mcpNewTransport, setMcpNewTransport] = useState<"stdio" | "streamable-http">("stdio");
  const [capabilityState, setCapabilityState] = useState<CapabilityStateResult | null>(null);
  const [extensionBusy, setExtensionBusy] = useState(false);
  const [selectedSkillBody, setSelectedSkillBody] = useState<string | null>(null);
  const [skillLoadBusy, setSkillLoadBusy] = useState(false);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [approvalBusyId, setApprovalBusyId] = useState<string | null>(null);
  const [reconciliationNotice, setReconciliationNotice] = useState<string | null>(null);
  const [subagentBusy, setSubagentBusy] = useState(false);
  const conversationActionBusy = busy || subagentBusy || approvalBusyId !== null;
  const [subagentResult, setSubagentResult] = useState<SubagentRunResult | null>(null);
  const [subagentRunId, setSubagentRunId] = useState<string | null>(null);
  const [subagentStatus, setSubagentStatus] = useState<SubagentStatusResult | null>(null);
  const [subagentEvents, setSubagentEvents] = useState<SubagentEvent[]>([]);
  const [subagentGraph, setSubagentGraph] = useState<SubagentGraph | null>(null);
  const [desktopRunStatuses, setDesktopRunStatuses] = useState<Record<string, DesktopRunStatus>>({});
  const [queuedPrompts, setQueuedPrompts] = useState<QueuedPrompt[]>([]);
  const [queuedPromptsPaused, setQueuedPromptsPaused] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const liveConversationStore = useConversationStore();
  const hasPendingToolApproval = conversationInspection?.approvals.some(
    (approval) => approval.status === "REQUESTED" || approval.status === "AMBIGUOUS",
  ) ?? false;
  const activeDesktopRun = Object.values(desktopRunStatuses).find((run) => isTaskRunActive(run.status)) ?? null;
  const projectSwitchBlocked = isProjectSwitchBlocked(conversationActionBusy, activeDesktopRun !== null);
  const selectedDesktopRun = activeConversationId ? desktopRunStatuses[activeConversationId] ?? null : null;
  const selectedTaskState = deriveTaskState(conversation, selectedDesktopRun, hasPendingToolApproval);
  const activeDesktopRunIds = Object.values(desktopRunStatuses)
    .filter((run) => isTaskRunActive(run.status))
    .map((run) => run.run_id)
    .sort()
    .join(",");
  const searchRef = useRef<HTMLInputElement>(null);
  const globalSearchRef = useRef<HTMLInputElement>(null);
  const searchOpenerRef = useRef<HTMLElement | null>(null);
  const searchOpenRef = useRef(false);
  searchOpenRef.current = searchOpen;
  const wasSearchOpenRef = useRef(false);
  const commandPaletteInputRef = useRef<HTMLInputElement>(null);
  const commandPaletteOpenerRef = useRef<HTMLElement | null>(null);
  const commandPaletteOpenRef = useRef(false);
  commandPaletteOpenRef.current = commandPaletteOpen;
  const wasCommandPaletteOpenRef = useRef(false);
  const projectSwitcherInputRef = useRef<HTMLInputElement>(null);
  const projectSwitcherTriggerRef = useRef<HTMLButtonElement>(null);
  const projectSwitcherOpenerRef = useRef<HTMLElement | null>(null);
  const imageInputRef = useRef<HTMLInputElement>(null);
  const settingsRevisionRef = useRef(0);
  const settingsUpdateQueueRef = useRef<Promise<void>>(Promise.resolve());
  const bootstrapStarted = useRef(false);
  const catalogRefreshInFlightRef = useRef(false);
  const conversationLoadRevision = useRef(0);
  const graphLoadRevision = useRef(0);
  const workPanelRef = useRef<HTMLElement>(null);
  const fileReadRevision = useRef(0);
  const changesListRevision = useRef(0);
  const changesDiffRevision = useRef(0);
  const runQueueRef = useRef<QueuedPrompt[]>([]);
  const runQueueDrainRef = useRef(false);
  const sendingInFlightRef = useRef(false);
  const composerAutocompleteTriggerRangeRef = useRef<{ start: number; end: number } | null>(null);
  const activeConversationIdRef = useRef(activeConversationId);
  activeConversationIdRef.current = activeConversationId;
  const latestConversationRef = useRef(conversation);
  latestConversationRef.current = conversation;
  const subagentRunIdRef = useRef(subagentRunId);
  subagentRunIdRef.current = subagentRunId;
  const sidebarResizeRef = useRef<{ pointerId: number; startX: number; startWidth: number; currentWidth: number; handle: HTMLDivElement } | null>(null);
  const workPanelResizeRef = useRef<{ pointerId: number; startX: number; startWidth: number; currentWidth: number; handle: HTMLDivElement } | null>(null);
  const userCollapsedSidebarRef = useRef(false);
  const shortcutHandlerRef = useRef<(event: KeyboardEvent) => void>(() => {});
  const composerPermissionTriggerRef = useRef<HTMLButtonElement>(null);
  const composerModelTriggerRef = useRef<HTMLButtonElement>(null);

  function setSidebarCollapsedByUser(updater: boolean | ((current: boolean) => boolean)) {
    setSidebarCollapsed((current) => {
      const next = typeof updater === "function" ? updater(current) : updater;
      userCollapsedSidebarRef.current = next;
      return next;
    });
  }

  useEffect(() => {
    conversationStore.setState((prev) => ({
      ...prev,
      conversations,
      activeConversationId,
      conversation,
      conversationInspection,
      conversationLoading,
      conversationError,
      desktopRunStatuses,
    }));
  }, [conversations, activeConversationId, conversation, conversationInspection, conversationLoading, conversationError, desktopRunStatuses]);

  useEffect(() => {
    swarmStore.setState((prev) => ({
      ...prev,
      subagentBusy,
      subagentRunId,
      subagentStatus,
      subagentEvents,
      subagentGraph,
      subagentResult,
    }));
  }, [subagentBusy, subagentRunId, subagentStatus, subagentEvents, subagentGraph, subagentResult]);

  useEffect(() => {
    workspaceStore.setState((prev) => ({
      ...prev,
      workspace,
      projects,
      activeProjectId,
      workspaceGraph,
      sourceSnapshot,
      selectedFile,
      selectedFileContent,
      workspaceChanges,
      selectedChangePath,
      selectedChangeDiff,
      graphLoading,
      graphError,
    }));
  }, [
    workspace,
    projects,
    activeProjectId,
    workspaceGraph,
    sourceSnapshot,
    selectedFile,
    selectedFileContent,
    workspaceChanges,
    selectedChangePath,
    selectedChangeDiff,
    graphLoading,
    graphError,
  ]);

  useEffect(() => {
    settingsMcpStore.setState((prev) => ({
      ...prev,
      settingsSection,
      availableModels,
      modelCatalogState,
      connectedProviders,
      activeConnectionId,
      providerChoices,
      parallelWorkersEnabled,
      permissionMode,
      extensionCatalog,
      mcpCatalog,
      capabilityState,
    }));
  }, [
    settingsSection,
    availableModels,
    modelCatalogState,
    connectedProviders,
    activeConnectionId,
    providerChoices,
    parallelWorkersEnabled,
    permissionMode,
    extensionCatalog,
    mcpCatalog,
    capabilityState,
  ]);

  useEffect(() => {
    appShellStore.setState((prev) => ({
      ...prev,
      destination,
      workTab,
      workPanelOpen,
      sidebarCollapsed,
      viewportWidth,
      searchOpen,
      commandPaletteOpen,
      error,
    }));
  }, [destination, workTab, workPanelOpen, sidebarCollapsed, viewportWidth, searchOpen, commandPaletteOpen, error]);

  useEffect(() => {
    const unbind = bindDesktopPushEvents({
      onTerminalRun: (conversationId, runId, status) => {
        if (!hasNativeWindow()) return;
        setDesktopRunStatuses((previous) => {
          const existing = previous[conversationId];
          if (!existing || (runId && existing.run_id !== runId)) return previous;
          return {
            ...previous,
            [conversationId]: {
              ...existing,
              status: status as DesktopRunStatus["status"],
              thread_alive: false,
            },
          };
        });
        if (activeConversationIdRef.current === conversationId) {
          void loadConversation(conversationId, true);
        }
        void loadConversations();
      },
      onSwarmDelta: () => {
        if (!hasNativeWindow()) return;
        const activeSubRun = subagentRunIdRef.current;
        if (!activeSubRun) return;
        void Promise.all([
          desktopRequest("subagents.events", { run_id: activeSubRun, cursor: 0, max_messages: 64 }, parseSubagentEventPage),
          desktopRequest("subagents.status", { run_id: activeSubRun }, parseSubagentStatusResult),
          desktopRequest("subagents.graph", { run_id: activeSubRun }, parseSubagentGraph),
        ]).then(([page, status, graph]) => {
          setSubagentEvents(page.events.slice(-128));
          setSubagentStatus(status);
          setSubagentGraph(graph);
          if (status.result !== null || status.status !== "RUNNING") {
            setSubagentResult(status.result);
            setSubagentBusy(false);
            setSubagentRunId(null);
          }
        }).catch(() => undefined);
      },
      onEvent: (ev) => {
        if (!hasNativeWindow()) return;
        if (ev.event === "approval/requested" || ev.event === "approval/resolved") {
          const convId = typeof ev.payload.conversation_id === "string"
            ? ev.payload.conversation_id
            : (ev.conversation_id ?? null);
          if (convId && activeConversationIdRef.current === convId) {
            void loadConversation(convId, true);
          }
        }
      },
      onReplayError: (replayErr, context) => {
        if (!context.willRetry) {
          setError(`Desktop event replay failed: ${replayErr.message}`);
        }
      },
    });
    return unbind;
  }, []);

  useEffect(() => {
    if (bootstrapStarted.current) return;
    bootstrapStarted.current = true;
    void bootstrap();
  }, []);

  useEffect(() => {
    if (!connectionSaved || connectedProviders.length === 0) return;
    let current = true;
    const refreshStaleCatalogs = async () => {
      if (!current
        || document.visibilityState === "hidden"
        || connectionBusy !== null
        || busy
        || catalogRefreshInFlightRef.current) return;
      catalogRefreshInFlightRef.current = true;
      try {
        const { models, catalogStates } = await loadConnectedModelCatalogs(connectedProviders);
        if (!current) return;
        setAvailableModels(models);
        const selectedConnectionId = conversation?.conversation.connection_id ?? activeConnectionId;
        const selectedModelId = conversation?.conversation.model_id ?? modelId;
        const selectedModelStillAvailable = selectedConnectionId !== null
          && models.some((item) => item.connection_id === selectedConnectionId && item.model_id === selectedModelId);
        if (mode === "live" && selectedConnectionId !== null && !selectedModelStillAvailable) {
          setMode("mock");
          setConnectionNotice("The selected model is no longer available. Live mode was paused; choose an available model.");
        }
        setModelCatalogState(
          catalogStates.get(activeConnectionId ?? "") ?? (models.length > 0 ? "CACHED" : "UNAVAILABLE"),
        );
      } finally {
        catalogRefreshInFlightRef.current = false;
      }
    };
    const timer = window.setInterval(() => void refreshStaleCatalogs(), MODEL_CATALOG_REFRESH_INTERVAL_MS);
    window.addEventListener("focus", refreshStaleCatalogs);
    document.addEventListener("visibilitychange", refreshStaleCatalogs);
    return () => {
      current = false;
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshStaleCatalogs);
      document.removeEventListener("visibilitychange", refreshStaleCatalogs);
    };
  }, [connectionSaved, connectedProviders, activeConnectionId, connectionBusy, busy, conversation?.conversation.connection_id, conversation?.conversation.model_id, modelId, mode]);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: light)");
    const applyTheme = () => {
      const resolved = theme === "system" ? (media.matches ? "light" : "dark") : theme;
      document.documentElement.dataset.theme = resolved;
      document.documentElement.style.colorScheme = resolved;
      document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", resolved);
    };
    applyTheme();
    window.localStorage.setItem("aegis-theme", theme);
    if (theme !== "system") return;
    media.addEventListener("change", applyTheme);
    return () => media.removeEventListener("change", applyTheme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.dataset.workbenchV2 = String(workbenchV2Enabled);
    window.localStorage.setItem("aegis-workbench-v2", workbenchV2Enabled ? "enabled" : "disabled");
  }, [workbenchV2Enabled]);

  shortcutHandlerRef.current = (event: KeyboardEvent) => {
    if (event.defaultPrevented) return;
    if (event.key === "Escape") {
      if (sidebarResizeRef.current) finishSidebarResize(true);
      if (workPanelResizeRef.current) finishWorkPanelResize(true);
      commandPaletteOpenRef.current = false;
      setCommandPaletteOpen(false);
      searchOpenRef.current = false;
      setSearchOpen(false);
      setHomeActionsOpen(false);
      setSessionSortOpen(false);
      setSessionMenuOpen(null);
      setProjectMenuOpen(false);
      setProjectSwitcherOpen(false);
      setComposerMenuOpen(null);
      setComposerModelView("root");
      setComposerModelQuery("");
      setComposerAutocompleteMode(null);
      setComposerAutocompleteQuery("");
      searchRef.current?.blur();
      return;
    }
    const command = workbenchV2Enabled
      ? resolveWorkbenchShortcut(event, navigator.platform + " " + navigator.userAgent)
      : null;
    if (command) {
      event.preventDefault();
      switch (command) {
        case "command-palette":
          openCommandPalette();
          break;
        case "quick-open":
          openQuickOpen();
          break;
        case "new-task":
          startNewTask();
          break;
        case "toggle-navigator":
          setSidebarCollapsedByUser((current) => !current);
          break;
        case "find-in-project":
          openDestination("chat");
          setWorkTab("files");
          setWorkPanelOpen(true);
          window.requestAnimationFrame(() => searchRef.current?.focus());
          break;
        case "send":
          void sendMessage();
          break;
        case "stop-task":
          if (activeDesktopRun) void cancelDesktopRun(activeDesktopRun);
          else if (subagentRunId) void cancelSubagents();
          break;
        case "preferences":
          openDestination("settings");
          break;
        case "focus-next-pane":
          moveFocusToWorkbenchPane(false);
          break;
        case "focus-previous-pane":
          moveFocusToWorkbenchPane(true);
          break;
      }
      return;
    }
    if (!hasPrimaryModifier(event)) return;
    const key = event.key.toLowerCase();
    if (key === "k" || (key === "f" && !event.shiftKey && !event.altKey)) {
      event.preventDefault();
      openQuickOpen();
    } else if (key === "j") {
      event.preventDefault();
      setDestination("chat");
      setWorkPanelOpen((current) => !current);
    }
  };

  useEffect(() => {
    const onShortcut = (event: KeyboardEvent) => shortcutHandlerRef.current(event);
    window.addEventListener("keydown", onShortcut);
    return () => window.removeEventListener("keydown", onShortcut);
  }, []);

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    if (!activeDesktopRunIds || hasNativeWindow()) return;
    let current = true;
    let timer = 0;
    const runs = Object.values(desktopRunStatuses).filter((run) => isTaskRunActive(run.status));
    const poll = async () => {
      let stillActive = false;
      const terminalStatuses: DesktopRunStatus[] = [];
      for (const run of runs) {
        if (!current) return;
        try {
          const status = await desktopRequest("runs.inspect", {
            run_id: run.run_id,
            conversation_id: run.conversation_id,
          }, parseDesktopRunStatus);
          if (!current) return;
          if (isTaskRunActive(status.status)) {
            setDesktopRunStatuses((previous) => ({ ...previous, [status.conversation_id]: status }));
            stillActive = true;
            continue;
          }
          terminalStatuses.push(status);
          const [snapshot, inspection] = await Promise.all([
            desktopRequest("conversations.read", { conversation_id: run.conversation_id }, parseConversationSnapshot),
            desktopRequest("conversations.inspect", { conversation_id: run.conversation_id }, parseConversationInspection),
          ]);
          if (current && activeConversationIdRef.current === run.conversation_id) {
            setConversation(snapshot);
            setConversationInspection(inspection);
          }
          void loadConversations();
        } catch (reason) {
          const interrupted = interruptedDesktopRunStatus(run, reason);
          if (interrupted) {
            setDesktopRunStatuses((previous) => ({ ...previous, [run.conversation_id]: interrupted }));
            setQueuedPromptsPaused(runQueueRef.current.length > 0);
            if (activeConversationIdRef.current === run.conversation_id) void loadConversation(run.conversation_id, true);
            void loadConversations();
            if (current) setError("Task status is no longer available. The task is marked interrupted and queued messages are paused for review.");
            continue;
          }
          stillActive = true;
          if (current) setError(describeError(reason, "Task status could not be refreshed"));
        }
      }
      if (!current) return;
      if (terminalStatuses.length > 0) {
        setDesktopRunStatuses((previous) => {
          const updated = { ...previous };
          for (const status of terminalStatuses) {
            if (updated[status.conversation_id]?.run_id === status.run_id) {
              updated[status.conversation_id] = status;
            }
          }
          return updated;
        });
      }
      if (stillActive) {
        timer = window.setTimeout(() => void poll(), 500);
      }
    };
    timer = window.setTimeout(() => void poll(), 400);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [activeDesktopRunIds]);

  useEffect(() => {
    if (!shouldDrainTaskQueue(activeDesktopRunIds, runQueueRef.current.length, runQueueDrainRef.current, queuedPromptsPaused)) return;
    const [next, ...remaining] = runQueueRef.current;
    if (!next) return;
    runQueueDrainRef.current = true;
    updateQueuedPrompts(remaining);
    void startDesktopRun(next).finally(() => {
      runQueueDrainRef.current = false;
    });
  }, [activeDesktopRunIds, queuedPrompts.length, queuedPromptsPaused]);

  useEffect(() => {
    if (!workPanelVisible) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const frame = window.requestAnimationFrame(() => workPanelRef.current?.querySelector<HTMLButtonElement>('[role="tab"][aria-selected="true"]')?.focus());
    return () => {
      window.cancelAnimationFrame(frame);
      if (previous?.isConnected && previous !== document.body && previous.getClientRects().length && !previous.closest("[inert]")) previous.focus();
      else document.querySelector<HTMLElement>(".ct-detail-button, .app-work-panel-toggle, .chat-view [role=textbox]")?.focus();
    };
  }, [workPanelVisible]);

  const restoreOverlayFocus = (opener: HTMLElement | null) => {
    const canFocus = (element: HTMLElement | null): element is HTMLElement =>
      Boolean(
        element
        && element !== document.body
        && element !== document.documentElement
        && element.isConnected
        && element.getClientRects().length > 0
        && !element.closest("[inert]")
        && !element.hasAttribute("disabled")
        && element.getAttribute("aria-disabled") !== "true"
        && element.getAttribute("contenteditable") !== "false"
      );
    const fallback = () =>
      document.querySelector<HTMLElement>('.composer-input:not([contenteditable="false"])')
      ?? document.querySelector<HTMLElement>(".composer-input")
      ?? document.querySelector<HTMLElement>(".settings-nav button:not([disabled]), .app-frame button:not([disabled]), .app-frame input:not([disabled])");
    const target = canFocus(opener) ? opener : fallback();
    target?.focus();
    return target;
  };

  useEffect(() => {
    if (commandPaletteOpen) {
      wasCommandPaletteOpenRef.current = true;
      const frame = window.requestAnimationFrame(() => commandPaletteInputRef.current?.focus());
      return () => window.cancelAnimationFrame(frame);
    }
    if (!wasCommandPaletteOpenRef.current) return;
    wasCommandPaletteOpenRef.current = false;
    const opener = commandPaletteOpenerRef.current;
    commandPaletteOpenerRef.current = null;
    if (searchOpenRef.current) return;
    restoreOverlayFocus(opener);
    const frame = window.requestAnimationFrame(() => {
      if (commandPaletteOpenRef.current || searchOpenRef.current) return;
      const active = document.activeElement;
      if (!active || active === document.body || active === document.documentElement || !active.isConnected) {
        restoreOverlayFocus(opener);
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [commandPaletteOpen]);

  useEffect(() => {
    if (searchOpen) {
      wasSearchOpenRef.current = true;
      const frame = window.requestAnimationFrame(() => globalSearchRef.current?.focus());
      return () => window.cancelAnimationFrame(frame);
    }
    if (!wasSearchOpenRef.current) return;
    wasSearchOpenRef.current = false;
    const opener = searchOpenerRef.current;
    searchOpenerRef.current = null;
    if (commandPaletteOpenRef.current) return;
    restoreOverlayFocus(opener);
    const frame = window.requestAnimationFrame(() => {
      if (searchOpenRef.current || commandPaletteOpenRef.current) return;
      const active = document.activeElement;
      if (!active || active === document.body || active === document.documentElement || !active.isConnected) {
        restoreOverlayFocus(opener);
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [searchOpen]);

  useEffect(() => {
    if (viewportWidth <= 1100) {
      setSidebarCollapsed(true);
      setWorkPanelOpen(false);
    } else if (!userCollapsedSidebarRef.current) {
      setSidebarCollapsed(false);
    }
  }, [viewportWidth]);

  useEffect(() => {
    window.localStorage.setItem("aegis-sidebar-width", String(sidebarWidth));
  }, [sidebarWidth]);

  useEffect(() => {
    window.localStorage.setItem("aegis-work-panel-width", String(workPanelWidth));
  }, [workPanelWidth]);

  useEffect(() => {
    if (sidebarResizing) document.documentElement.dataset.sidebarResizing = "true";
    else delete document.documentElement.dataset.sidebarResizing;
    if (!sidebarResizing) return () => { delete document.documentElement.dataset.sidebarResizing; };
    const onCancel = () => finishSidebarResize(true);
    window.addEventListener("blur", onCancel);
    return () => {
      window.removeEventListener("blur", onCancel);
      delete document.documentElement.dataset.sidebarResizing;
    };
  }, [sidebarResizing]);

  useEffect(() => {
    if (workPanelResizing) document.documentElement.dataset.workPanelResizing = "true";
    else delete document.documentElement.dataset.workPanelResizing;
    if (!workPanelResizing) return () => { delete document.documentElement.dataset.workPanelResizing; };
    const onCancel = () => finishWorkPanelResize(true);
    window.addEventListener("blur", onCancel);
    return () => {
      window.removeEventListener("blur", onCancel);
      delete document.documentElement.dataset.workPanelResizing;
    };
  }, [workPanelResizing]);

  useEffect(() => {
    setCapabilityNotice(null);
    setInstructionsNotice(null);
    setProjectSwitcherOpen(false);
    document.querySelector<HTMLElement>(".settings-content")?.scrollTo(0, 0);
  }, [settingsSection]);

  useEffect(() => {
    if (!homeActionsOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Element | null;
      if (!target?.closest(".composer-enhance-btn, .home-actions-menu")) setHomeActionsOpen(false);
    };
    window.addEventListener("pointerdown", onPointerDown);
    return () => window.removeEventListener("pointerdown", onPointerDown);
  }, [homeActionsOpen]);

  useEffect(() => {
    if (!composerMenuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Element | null;
      if (!target?.closest(".composer-menu-anchor")) setComposerMenuOpen(null);
    };
    window.addEventListener("pointerdown", onPointerDown);
    return () => window.removeEventListener("pointerdown", onPointerDown);
  }, [composerMenuOpen]);

  useEffect(() => {
    // Destination pages share the document scroll container. Reset it when
    // switching routes so long utility pages cannot leave Settings clipped on entry.
    window.scrollTo({ top: 0, left: 0, behavior: "auto" });
    document.documentElement.scrollTop = 0;
    document.body.scrollTop = 0;
  }, [destination]);

  useEffect(() => {
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => {
      document.documentElement.dataset.reducedMotion = query.matches ? "true" : "false";
    };
    sync();
    query.addEventListener("change", sync);
    return () => {
      query.removeEventListener("change", sync);
      delete document.documentElement.dataset.reducedMotion;
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.fontSize = fontSizePreset.toLocaleLowerCase();
    return () => {
      delete document.documentElement.dataset.fontSize;
    };
  }, [fontSizePreset]);

  useEffect(() => {
    const runId = subagentRunId;
    if (!runId || hasNativeWindow()) return;
    let stopped = false;
    let cursor = 0;
    let timer: number | undefined;

    async function pollSubagent() {
      try {
        const page = await desktopRequest("subagents.events", {
          run_id: runId,
          cursor,
          max_messages: 64,
        }, parseSubagentEventPage);
        if (stopped) return;
        cursor = page.latest_cursor;
        setSubagentEvents((current) => {
          const merged = new Map<number, SubagentEvent>(page.resync_required ? [] : current.map((event) => [event.cursor, event]));
          page.events.forEach((event) => merged.set(event.cursor, event));
          return [...merged.values()].sort((left, right) => left.cursor - right.cursor).slice(-128);
        });
        const status = await desktopRequest("subagents.status", { run_id: runId }, parseSubagentStatusResult);
        if (stopped) return;
        setSubagentStatus(status);
        const graph = await desktopRequest("subagents.graph", { run_id: runId }, parseSubagentGraph);
        if (stopped) return;
        setSubagentGraph(graph);
        if (status.result !== null || status.status !== "RUNNING") {
          setSubagentResult(status.result);
          setSubagentBusy(false);
          setSubagentRunId(null);
          return;
        }
        timer = window.setTimeout(() => void pollSubagent(), 250);
      } catch (reason) {
        if (stopped) return;
        setError(reason instanceof Error ? reason.message : "The parallel run status could not be read");
        setSubagentBusy(false);
        setSubagentRunId(null);
      }
    }

    void pollSubagent();
    return () => {
      stopped = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [subagentRunId]);

  function applyDesktopSettings(settings: DesktopSettings) {
    setTheme(settings.theme);
    setFontSizePreset(settings.font_size_preset);
    setThinkingMode(settings.thinking_default);
    setContextUsage(settings.context_usage);
    setPermissionMode(settings.permission_mode);
    setEnterToSend(settings.enter_to_send);
    setInstructionsDraft(settings.instructions);
    setParallelWorkersEnabled(settings.parallel_workers_enabled);
  }

  async function loadSettings() {
    const result = await desktopRequest("settings.get", {}, parseSettingsResult);
    settingsRevisionRef.current = result.revision;
    applyDesktopSettings(result.settings);
  }

  function saveSettingsPatch(patch: Partial<DesktopSettings>, onSaved?: () => void) {
    const run = async () => {
      try {
        const result = await desktopRequest(
          "settings.update",
          { expected_revision: settingsRevisionRef.current, settings: patch },
          parseSettingsResult,
        );
        settingsRevisionRef.current = result.revision;
        applyDesktopSettings(result.settings);
        onSaved?.();
      } catch (reason) {
        setError(reason instanceof Error ? reason.message : "Desktop settings could not be saved");
        try {
          await loadSettings();
        } catch (reloadReason) {
          setError(reloadReason instanceof Error ? reloadReason.message : "Desktop settings could not be reloaded");
        }
      }
    };
    settingsUpdateQueueRef.current = settingsUpdateQueueRef.current.then(run, run);
    return settingsUpdateQueueRef.current;
  }

  async function bootstrap() {
    setError(null);
    try {
      await loadSettings();
    } catch (reason) {
      setError(`Unable to load desktop settings: ${describeError(reason, "the settings service did not respond")}`);
      return;
    }

    let snapshot: WorkspaceSnapshot;
    try {
      snapshot = await desktopRequest("workspace.open", {}, parseWorkspaceSnapshot);
    } catch (reason) {
      setError(`Unable to open the local workspace: ${describeError(reason, "the local host did not respond")}`);
      return;
    }
    setWorkspace(snapshot);
    // These surfaces are optional. A source-map or capability problem must
    // not make the usable chat shell look as if opening the workspace failed.
    const projectId = await loadProjects();
    await loadSourceSnapshot(projectId !== null);
    try {
      await configureConnection();
    } catch (reason) {
      setConnectionSaved(false);
      setConnectedProviders([]);
      setActiveConnectionId(null);
      setAvailableModels([]);
      setModelCatalogState("UNAVAILABLE");
      setConnectionNotice(`Provider state is unavailable: ${describeError(reason, "connect an API key again from Models")}`);
    }
    await loadExtensionCatalog();

    let records: Conversation[];
    try {
      records = await loadConversations();
    } catch (reason) {
      setError(`Unable to load conversations: ${describeError(reason, "the conversation store did not respond")}`);
      return;
    }
    try {
      const latestStartedConversation = records.find((record) => !isUnstartedConversation(record));
      if (latestStartedConversation) await selectConversation(latestStartedConversation.conversation_id);
      else startNewTask();
    } catch (reason) {
      setError(`Unable to start a conversation: ${describeError(reason, "the local conversation store did not respond")}`);
    }
  }

  async function activateWorkspace(workspacePath: string) {
    if (projectSwitchBlocked) throw new Error("Wait for the active task to finish before switching projects.");
    let approvedWorkspacePath = workspacePath;
    if (hasNativeWindow()) {
      // Every activation path (picker, project list, and clone) must pass
      // through the same native approval gate before the sidecar receives a
      // filesystem path.
      approvedWorkspacePath = await invoke<string>("approve_workspace_path", { path: workspacePath.trim() });
    }
    const snapshot = await desktopRequest("workspace.switch", { workspace_path: approvedWorkspacePath }, parseWorkspaceSnapshot);
    conversationLoadRevision.current += 1;
    graphLoadRevision.current += 1;
    setConversationLoading(false);
    setConversationError(null);
    setWorkspace(snapshot);
    setActiveProjectId(null);
    const projectId = await loadProjects();
    setSourceSnapshot(null);
    setWorkspaceGraph(null);
    setConversation(null);
    setConversationInspection(null);
    setReconciliationNotice(null);
    setActiveConversationId(null);
    setConversations([]);
    setMessage("");
    setPendingImages([]);
    setComposerMenuOpen(null);
    setComposerModelView("root");
    setComposerModelQuery("");
    setSelectedFile(null);
    setConnectionSaved(false);
    setConnectionMode("local");
    setConnectedProviders([]);
    setActiveConnectionId(null);
    setDisconnectConfirmationId(null);
    setMode("mock");
    setModelId("local-model");
    setEndpoint(defaultEndpoint);
    setApiKeyDraft("");
    setCustomProviderEndpoint("");
    setMcpDrafts({});
    setMcpImportedSetupDrafts({});
    setMcpRegistryEnvironmentVariables({});
    setMcpRegistryEnvironmentValues({});
    setMcpRegistryHints({});
    setMcpTestResults({});
    setMcpAutoRunReadOnly({});
    setMcpPromptCatalogs({});
    setMcpPromptArguments({});
    setMcpPromptResults({});
    setConnectionNotice(null);
    setAvailableModels([]);
    setModelCatalogState("UNAVAILABLE");
    await loadSourceSnapshot(projectId !== null);
    try {
      await configureConnection();
    } catch (reason) {
      setConnectionSaved(false);
      setConnectedProviders([]);
      setActiveConnectionId(null);
      setAvailableModels([]);
      setModelCatalogState("UNAVAILABLE");
      setConnectionNotice(`Provider state is unavailable: ${describeError(reason, "connect an API key again from Models")}`);
    }
    await loadExtensionCatalog();
    const records = await loadConversations();
    const latestStartedConversation = records.find((record) => !isUnstartedConversation(record));
    if (latestStartedConversation) await selectConversation(latestStartedConversation.conversation_id);
    else startNewTask();
  }

  async function switchWorkspace(workspacePath: string) {
    if (projectSwitcherBusy || projectSwitchBlocked || !workspacePath.trim()) return;
    setProjectSwitcherBusy(true);
    setError(null);
    try {
      await activateWorkspace(workspacePath.trim());
      setProjectSwitcherOpen(false);
      setProjectSwitcherView("list");
      setProjectCloneUrl("");
    } catch (reason) {
      setError(describeError(reason, "Unable to switch the workspace"));
    } finally {
      setProjectSwitcherBusy(false);
    }
  }

  async function openWorkspacePicker() {
    if (projectSwitcherBusy || projectSwitchBlocked) return;
    if (!hasNativeWindow()) {
      setError("Open project is available in the packaged desktop app.");
      return;
    }
    setProjectSwitcherBusy(true);
    setError(null);
    try {
      const workspacePath = await invoke<string | null>("pick_workspace");
      if (workspacePath) await activateWorkspace(workspacePath);
      setProjectSwitcherOpen(false);
      setProjectSwitcherView("list");
      setProjectCloneUrl("");
    } catch (reason) {
      setError(describeError(reason, "Unable to open the selected project"));
    } finally {
      setProjectSwitcherBusy(false);
    }
  }

  async function cloneWorkspace() {
    const cloneUrl = projectCloneUrl.trim();
    if (projectSwitcherBusy || projectSwitchBlocked || !cloneUrl) return;
    setProjectSwitcherBusy(true);
    setError(null);
    try {
      let payload: Record<string, unknown> = { clone_url: cloneUrl };
      if (hasNativeWindow()) {
        const destinationRoot = await pickCloneDestination();
        if (!destinationRoot) return;
        payload = { clone_url: cloneUrl, destination_root: destinationRoot };
      }
      const result = await desktopRequest("workspace.clone", payload, parseWorkspaceCloneResult);
      await activateWorkspace(result.workspace_path);
      setProjectSwitcherOpen(false);
      setProjectSwitcherView("list");
      setProjectCloneUrl("");
    } catch (reason) {
      setError(describeError(reason, "Unable to clone the selected project"));
    } finally {
      setProjectSwitcherBusy(false);
    }
  }

  async function loadSourceSnapshot(hasActiveProject: boolean) {
    const revision = ++graphLoadRevision.current;
    setGraphError(null);
    if (!hasActiveProject) {
      setSourceSnapshot(null);
      setWorkspaceGraph(null);
      setGraphLoading(false);
      return;
    }
    setGraphLoading(true);
    try {
      const snapshot = await desktopRequest("workspace.source_snapshot", {}, parseSourceSnapshot);
      if (revision !== graphLoadRevision.current) return;
      setSourceSnapshot(snapshot);
      setWorkspaceGraph((current) => current?.source_revision === snapshot.revision ? current : null);
    } catch (reason) {
      if (revision !== graphLoadRevision.current) return;
      setSourceSnapshot(null);
      setWorkspaceGraph(null);
      const detail = describeError(reason, "choose the project again to grant local access");
      setGraphError(detail);
      setError(`Unable to read the local workspace: ${detail}`);
    } finally {
      if (revision === graphLoadRevision.current) setGraphLoading(false);
    }
  }

  async function loadWorkspaceGraph(hasActiveProject: boolean, refreshSnapshot = false) {
    const revision = ++graphLoadRevision.current;
    setGraphError(null);
    if (!hasActiveProject) {
      setWorkspaceGraph(null);
      setGraphLoading(false);
      return;
    }
    setGraphLoading(true);
    try {
      let snapshot = sourceSnapshot;
      if (!snapshot || refreshSnapshot) {
        snapshot = await desktopRequest("workspace.source_snapshot", {}, parseSourceSnapshot);
        if (revision !== graphLoadRevision.current) return;
        setSourceSnapshot(snapshot);
      }
      const worker = new Worker(new URL("./workspace_graph.worker.ts", import.meta.url), { type: "module" });
      const graph = await new Promise<WorkspaceGraph>((resolve, reject) => {
        worker.onmessage = (event: MessageEvent<{ graph?: WorkspaceGraph; error?: string }>) => {
          if (event.data.graph) resolve(event.data.graph);
          else reject(new Error(event.data.error ?? "The source map could not be built"));
        };
        worker.onerror = () => reject(new Error("The source map worker failed"));
        worker.postMessage(snapshot);
      }).finally(() => worker.terminate());
      if (revision !== graphLoadRevision.current) return;
      setWorkspaceGraph(graph);
    } catch (reason) {
      if (revision !== graphLoadRevision.current) return;
      setWorkspaceGraph(null);
      const detail = describeError(reason, "choose the project again to grant local access");
      setGraphError(detail);
      setError(`Unable to read the local workspace: ${detail}`);
    } finally {
      if (revision === graphLoadRevision.current) setGraphLoading(false);
    }
  }

  useEffect(() => {
    if (destination === "chat" && workPanelOpen && workTab === "map" && activeProjectId && !workspaceGraph && !graphLoading && !graphError) {
      void loadWorkspaceGraph(true);
    }
  }, [destination, workPanelOpen, workTab, activeProjectId, workspaceGraph, graphLoading, graphError]);

  useEffect(() => {
    if (!selectedFile || !activeProjectId) {
      setSelectedFileContent(null);
      setFileReadError(null);
      return;
    }
    const revision = ++fileReadRevision.current;
    let current = true;
    setSelectedFileContent(null);
    setFileReadError(null);
    setFileOpenNotice(null);
    void desktopRequest("workspace.file_read", { relative_path: selectedFile }, parseWorkspaceFileResult)
      .then((file) => {
        if (current && revision === fileReadRevision.current) setSelectedFileContent(file);
      })
      .catch((reason) => {
        if (current && revision === fileReadRevision.current) setFileReadError(describeError(reason, "This file could not be opened"));
      });
    return () => { current = false; };
  }, [selectedFile, activeProjectId, sourceSnapshot?.revision]);

  useEffect(() => {
    if (destination !== "chat" || !workPanelOpen || workTab !== "changes" || !activeProjectId) return;
    const revision = ++changesListRevision.current;
    let current = true;
    setChangesError(null);
    setSelectedChangeDiff(null);
    void desktopRequest("workspace.changes", {}, parseWorkspaceChangesResult)
      .then((result) => {
        if (!current || revision !== changesListRevision.current) return;
        setWorkspaceChanges(result);
        if (!result.entries.some((entry) => entry.relative_path === selectedChangePath)) {
          setSelectedChangePath(result.entries[0]?.relative_path ?? null);
        }
      })
      .catch((reason) => {
        if (current && revision === changesListRevision.current) {
          setWorkspaceChanges(null);
          setChangesError(describeError(reason, "Tracked changes could not be read"));
        }
      });
    return () => { current = false; };
  }, [destination, workPanelOpen, workTab, activeProjectId, changesRefreshKey]);

  useEffect(() => {
    if (destination !== "chat" || !workPanelOpen || workTab !== "changes" || !selectedChangePath
      || !workspaceChanges?.entries.some((entry) => entry.relative_path === selectedChangePath)) {
      setSelectedChangeDiff(null);
      return;
    }
    const revision = ++changesDiffRevision.current;
    let current = true;
    setSelectedChangeDiff(null);
    void desktopRequest("workspace.changes", { relative_path: selectedChangePath }, parseWorkspaceDiffResult)
      .then((result) => {
        if (current && revision === changesDiffRevision.current) setSelectedChangeDiff(result);
      })
      .catch((reason) => {
        if (current && revision === changesDiffRevision.current) setChangesError(describeError(reason, "This diff could not be read"));
      });
    return () => { current = false; };
  }, [destination, workPanelOpen, workTab, selectedChangePath, workspaceChanges]);

  async function loadProjects(): Promise<string | null> {
    try {
      const result = await desktopRequest("projects.list", {}, parseProjectList);
      setProjects(result.projects);
      setActiveProjectId(result.active_project_id);
      return result.active_project_id;
    } catch (reason) {
      setProjects([]);
      setActiveProjectId(null);
      setError(reason instanceof Error ? reason.message : "Unable to load local projects");
      return null;
    }
  }

  async function removeProject(projectId: string) {
    try {
      const result = await desktopRequest("projects.remove", { project_id: projectId }, parseProjectRemove);
      if (result.removed) await loadProjects();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Project could not be removed from the list");
    }
  }

  async function loadCapabilityState() {
    try {
      const state = await desktopRequest("extensions.state", {}, parseCapabilityState);
      setCapabilityState(state);
    } catch (reason) {
      setCapabilityState(null);
      setCapabilityNotice(reason instanceof Error ? reason.message : "Capability state could not be loaded");
    }
  }

  async function setCapabilityActivation(
    kind: "skill" | "extension" | "mcp",
    id: string,
    descriptorHash: string,
    enabled: boolean,
    approved: boolean,
  ) {
    const current = capabilityState;
    if (!current) {
      await loadCapabilityState();
      return;
    }
    try {
      const state = await desktopRequest(
        "extensions.set_state",
        {
          kind,
          id,
          descriptor_hash: descriptorHash,
          enabled,
          approved,
          expected_revision: current.revision,
        },
        parseCapabilityState,
      );
      setCapabilityState(state);
      if (kind === "mcp") clearMcpTest(id);
      setCapabilityNotice(kind === "mcp" ? "Approval recorded. Configure the transport before starting it." : enabled ? "Capability enabled for this workspace." : "Capability disabled for this workspace.");
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "Capability state could not be changed");
      await loadCapabilityState();
    }
  }

  async function loadExtensionCatalog() {
    setExtensionBusy(true);
    try {
      const catalog = await desktopRequest("extensions.discover", {}, parseExtensionCatalog);
      setExtensionCatalog(catalog);
      setMcpCatalog({
        schema: "aegis-desktop-mcp-catalog-v1",
        servers: catalog.mcp_servers,
        activation: catalog.activation.mcp,
      });
      await loadCapabilityState();
      setExtensionNotice(null);
    } catch (reason) {
      setExtensionNotice(reason instanceof Error ? reason.message : "Local capability catalog could not be read");
    } finally {
      setExtensionBusy(false);
    }
  }

  async function importSkillFolder() {
    if (extensionBusy || !hasNativeWindow()) return;
    setExtensionBusy(true);
    try {
      const skillName = await invoke<string | null>("pick_and_import_skill");
      if (!skillName) return;
      const catalog = await desktopRequest("extensions.discover", {}, parseExtensionCatalog);
      setExtensionCatalog(catalog);
      setMcpCatalog({
        schema: "aegis-desktop-mcp-catalog-v1",
        servers: catalog.mcp_servers,
        activation: catalog.activation.mcp,
      });
      await loadCapabilityState();
      setExtensionNotice(`Imported “${skillName}”. It stays disabled until you enable it in Settings.`);
    } catch (reason) {
      setExtensionNotice(describeError(reason, "The selected skill could not be imported"));
    } finally {
      setExtensionBusy(false);
    }
  }

  async function importCapabilityPack(source: "folder" | "archive") {
    if (extensionBusy || !hasNativeWindow()) return;
    setExtensionBusy(true);
    try {
      const pickerCommand = source === "archive" ? "pick_and_import_extension_archive" : "pick_and_import_extension_pack";
      const rawImport = await invoke<unknown>(pickerCommand);
      if (!rawImport) return;
      const imported = parseExtensionPackImport(rawImport);
      if (!imported) throw new Error("The imported capability package returned an invalid setup summary.");
      const { extension_id: extensionId, mcp_setup_suggestions: setupSuggestions } = imported;
      if (setupSuggestions.length > 0) {
        setMcpDrafts((current) => ({
          ...current,
          ...Object.fromEntries(setupSuggestions.map((suggestion) => [suggestion.server_id, {
            ...emptyMcpDraft,
            ...(suggestion.transport === "stdio"
              ? { command: suggestion.command.join("\n"), cwd: suggestion.cwd ?? "" }
              : {}),
            ...(suggestion.transport === "streamable-http"
              ? { endpoint: suggestion.endpoint, allowedHosts: suggestion.allowed_host }
              : {}),
          }])),
        }));
        setMcpImportedSetupDrafts((current) => ({
          ...current,
          ...Object.fromEntries(setupSuggestions.map(({ server_id: serverId }) => [serverId, true])),
        }));
      }
      const catalog = await desktopRequest("extensions.discover", {}, parseExtensionCatalog);
      setExtensionCatalog(catalog);
      setMcpCatalog({
        schema: "aegis-desktop-mcp-catalog-v1",
        servers: catalog.mcp_servers,
        activation: catalog.activation.mcp,
      });
      await loadCapabilityState();
      setExtensionNotice(
        `Imported “${extensionId}”. Bundled scripts and hooks are not executed. Skills stay disabled; MCP servers stay unapproved and stopped; WASM tools require separate review and activation. ${setupSuggestions.length > 0 ? "Connection drafts are untrusted; review commands and URLs before testing. Environment and header values were not copied." : "No safe connection draft was available; configure it manually after approval."}`,
      );
    } catch (reason) {
      setExtensionNotice(describeError(reason, "The selected capability pack could not be imported"));
    } finally {
      setExtensionBusy(false);
    }
  }

  async function loadSkillBody(name: string) {
    setSkillLoadBusy(true);
    try {
      const result: SkillLoadResult = await desktopRequest("extensions.load_skill", { name }, parseSkillLoadResult);
      setSelectedSkillBody(result.body);
      setExtensionNotice(UI_LOCALE_EN.skillLoadedFromLocalHost(result.skill.name));
    } catch (reason) {
      setSelectedSkillBody(null);
      setExtensionNotice(reason instanceof Error ? reason.message : "Skill could not be loaded");
    } finally {
      setSkillLoadBusy(false);
    }
  }

  async function loadMcpCatalog() {
    setExtensionBusy(true);
    try {
      const catalog = await desktopRequest("extensions.mcp_preview", {}, parseMcpCatalog);
      setMcpCatalog(catalog);
      setExtensionNotice(null);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "Local MCP catalog could not be read");
    } finally {
      setExtensionBusy(false);
    }
  }

  async function searchMcpRegistry(cursor?: string) {
    const query = mcpRegistryQuery.trim();
    if (!query) {
      setCapabilityNotice("Enter a server name to search the public MCP directory.");
      return;
    }
    setMcpRegistryBusy(true);
    try {
      const page = await desktopRequest(
        "extensions.mcp_registry_search",
        { query, ...(cursor ? { cursor } : {}) },
        parseMcpRegistrySearch,
      );
      setMcpRegistryResults((current) => {
        if (!cursor || current?.query !== page.query) return page;
        const names = new Set(current.servers.map((server) => server.name.toLocaleLowerCase()));
        return {
          ...page,
          servers: [...current.servers, ...page.servers.filter((server) => !names.has(server.name.toLocaleLowerCase()))],
        };
      });
      setCapabilityNotice(null);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "The public MCP directory could not be searched.");
    } finally {
      setMcpRegistryBusy(false);
    }
  }

  function prepareMcpRegistryEntry(server: McpRegistryServer) {
    const options = getMcpRegistrySetupOptions(server);
    if (options.length === 0) {
      setCapabilityNotice("This entry has no transport AEGIS can configure yet. Nothing was installed or started.");
      return;
    }
    const safeId = server.name
      .toLocaleLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^[^a-z0-9]+/, "")
      .slice(0, 64)
      .replace(/[._-]+$/, "") || "mcp-server";
    setMcpRegistrySelection(server);
    setMcpRegistryChoice(options.length === 1 ? options[0].key : "");
    setMcpNewId(safeId);
    setMcpNewDescription(server.description || server.title || server.name);
    if (options.length === 1) setMcpNewTransport(options[0].transport);
    setMcpAddOpen(true);
    setCapabilityNotice(options.length === 1
      ? "Setup draft prepared. Review it before adding; the directory entry was not installed or started."
      : `Choose one of the ${options.length} directory options before adding metadata. Nothing was installed or started.`);
  }

  async function addMcpMetadata() {
    if (!mcpNewId.trim() || !mcpNewDescription.trim()) {
      setCapabilityNotice("Enter an id and description before adding MCP metadata.");
      return;
    }
    const selected = mcpRegistrySelection;
    const selectedOption = selected ? findMcpRegistrySetupOption(selected, mcpRegistryChoice) : undefined;
    if (selected && !selectedOption) {
      setCapabilityNotice("Choose one exact package or remote endpoint before adding metadata.");
      return;
    }
    const transport = selectedOption?.transport ?? mcpNewTransport;
    const packageInfo = selectedOption?.kind === "package" ? selectedOption.packageInfo : undefined;
    const environmentVariables = packageInfo?.environment_variables ?? [];
    setExtensionBusy(true);
    try {
      const result = await desktopRequest(
        "extensions.add_mcp_metadata",
        {
          server_id: mcpNewId.trim(),
          description: mcpNewDescription.trim(),
          transport,
          environment_variables: environmentVariables,
        },
        parseMcpMetadata,
      );
      const requiredInputs = environmentVariables.filter((item) => item.is_required).map((item) => item.name);
      const remote = selectedOption?.kind === "remote" ? selectedOption.remote : undefined;
      const endpoint = remote?.endpoint ?? "";
      let allowedHost = "";
      if (endpoint) {
        try {
          const parsed = new URL(endpoint);
          if (parsed.protocol === "https:" && !parsed.username && !parsed.password && !parsed.search && !parsed.hash) {
            allowedHost = parsed.hostname;
          }
        } catch {
          allowedHost = "";
        }
      }
      setMcpDrafts((current) => ({
        ...current,
        [result.server_id]: {
          ...emptyMcpDraft,
          ...(allowedHost ? { endpoint, allowedHosts: allowedHost } : {}),
        },
      }));
      setMcpRegistryEnvironmentVariables((current) => ({ ...current, [result.server_id]: environmentVariables }));
      setMcpRegistryEnvironmentValues((current) => ({
        ...current,
        [result.server_id]: Object.fromEntries(environmentVariables.map(({ name }) => [name, ""])),
      }));
      if (selected) {
        const hint = [
          `Unverified directory metadata: ${selected.name} (${selected.version})`,
          packageInfo ? `Selected package: ${packageInfo.registry_type} ${packageInfo.identifier}@${packageInfo.version}${packageInfo.runtime_hint ? ` (runtime hint ${packageInfo.runtime_hint})` : ""}` : "",
          remote ? `Selected remote: ${selectedOption?.label ?? "remote endpoint"}` : "",
          requiredInputs.length > 0 ? `Required environment names: ${requiredInputs.join(", ")}` : "",
          remote?.requires_headers ? "The remote entry declares headers; provide any credentials yourself in session-only settings." : "",
        ].filter(Boolean).join(" — ");
        setMcpRegistryHints((current) => ({ ...current, [result.server_id]: hint }));
      }
      setMcpRegistrySelection(null);
      setMcpRegistryChoice("");
      setMcpAddOpen(false);
      setMcpNewId("");
      setMcpNewDescription("");
      setCapabilityNotice(`${result.server_id} metadata added. Review and approve it before starting.`);
      await loadMcpCatalog();
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP metadata could not be added");
    } finally {
      setExtensionBusy(false);
    }
  }

  function updateMcpDraft(serverId: string, patch: Partial<McpDraft>) {
    setMcpDrafts((current) => ({
      ...current,
      [serverId]: { ...(current[serverId] ?? emptyMcpDraft), ...patch },
    }));
    clearMcpTest(serverId);
  }

  function clearMcpTest(serverId: string) {
    setMcpTestResults((current) => {
      if (!(serverId in current)) return current;
      const next = { ...current };
      delete next[serverId];
      return next;
    });
    setMcpAutoRunReadOnly((current) => {
      if (!(serverId in current)) return current;
      const next = { ...current };
      delete next[serverId];
      return next;
    });
  }

  function setMcpAutoRunTool(serverId: string, descriptorHash: string, enabled: boolean) {
    setMcpAutoRunReadOnly((current) => {
      const selected = { ...(current[serverId] ?? {}) };
      if (enabled) selected[descriptorHash] = true;
      else delete selected[descriptorHash];
      return { ...current, [serverId]: selected };
    });
  }

  async function loadMcpPrompts(server: McpServerSummary) {
    setMcpPromptsBusy(server.server_id);
    setMcpPromptCatalogs((current) => {
      const next = { ...current };
      delete next[server.server_id];
      return next;
    });
    setMcpPromptResults((current) => ({ ...current, [server.server_id]: {} }));
    setCapabilityNotice(null);
    try {
      const catalog = await desktopRequest(
        "extensions.mcp_prompts_list",
        { server_id: server.server_id },
        parseMcpPromptsList,
      );
      setMcpPromptCatalogs((current) => ({ ...current, [server.server_id]: { prompts: catalog.prompts } }));
      setMcpPromptResults((current) => ({ ...current, [server.server_id]: {} }));
      setCapabilityNotice(catalog.prompts.length > 0
        ? `Loaded ${catalog.prompts.length} prompt template${catalog.prompts.length === 1 ? "" : "s"} from ${server.server_id}. Nothing was sent to the model.`
        : `${server.server_id} does not currently advertise prompt templates.`);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP prompt templates could not be loaded");
    } finally {
      setMcpPromptsBusy(null);
    }
  }

  async function loadMcpSkills(server: McpServerSummary, cursor?: string | null) {
    setMcpSkillsBusy(server.server_id);
    setCapabilityNotice(null);
    try {
      const page = await desktopRequest(
        "extensions.mcp_skills_list",
        { server_id: server.server_id, ...(cursor ? { cursor } : {}) },
        parseMcpSkillsList,
      );
      setMcpSkillCatalogs((current) => {
        const previous = current[server.server_id];
        const byId = new Map<string, McpSkillSummary>();
        for (const skill of cursor ? previous?.skills ?? [] : []) byId.set(skill.id, skill);
        for (const skill of page.skills) byId.set(skill.id, skill);
        return {
          ...current,
          [server.server_id]: {
            ...page,
            skills: [...byId.values()],
          },
        };
      });
      setCapabilityState(page.state);
      setCapabilityNotice(!page.supports_skills
        ? server.server_id + " does not advertise MCP Skills."
        : page.skills.length > 0
          ? "Loaded " + page.skills.length + " Skill" + (page.skills.length === 1 ? "" : "s")
            + " from " + server.server_id + ". No instruction files were read."
          : "This server does not currently publish any Skills.");
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP Skills could not be loaded");
    } finally {
      setMcpSkillsBusy(null);
    }
  }

  async function setMcpSkillState(
    server: McpServerSummary,
    skill: McpSkillSummary,
    enabled: boolean,
    approved: boolean,
  ) {
    const state = capabilityState;
    const savedRecord = state?.records.find((item) => item.kind === "skill" && item.id === skill.id);
    const manifestHash = skill.manifest_hash ?? savedRecord?.descriptor_hash;
    if (!state || !manifestHash) {
      setCapabilityNotice("This dynamic Skill has no stable manifest and cannot be persistently approved.");
      return;
    }
    setMcpSkillBusyId(skill.id);
    try {
      const result: McpSkillStateResult = await desktopRequest(
        "extensions.mcp_skill_set_state",
        {
          server_id: server.server_id,
          uri: skill.uri,
          manifest_hash: manifestHash,
          enabled,
          approved,
          expected_revision: state.revision,
        },
        parseMcpSkillState,
      );
      setCapabilityState(result.state);
      setMcpSkillCatalogs((current) => {
        const catalog = current[server.server_id];
        if (!catalog) return current;
        return {
          ...current,
          [server.server_id]: {
            ...catalog,
            skills: catalog.skills.map((item) => item.id === skill.id
              ? { ...item, manifest_hash: result.manifest_hash, enabled: result.enabled, approved: result.approved }
              : item),
          },
        };
      });
      setCapabilityNotice(approved
        ? enabled ? skill.name + " is approved and enabled for this workspace."
          : skill.name + " is disabled; its approval is retained."
        : skill.name + " approval was revoked.");
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP Skill approval could not be changed");
      if (reason instanceof Error && reason.message.includes("changed")) {
        await loadMcpSkills(server);
      }
      await loadCapabilityState();
    } finally {
      setMcpSkillBusyId(null);
    }
  }

  async function renderMcpPrompt(server: McpServerSummary, prompt: McpPromptDescriptor) {
    const values = mcpPromptArguments[server.server_id]?.[prompt.name] ?? {};
    const missing = prompt.arguments.filter((argument) => argument.required && !(values[argument.name] ?? "").trim());
    if (missing.length > 0) {
      setCapabilityNotice(`Fill in the required prompt field${missing.length === 1 ? "" : "s"}: ${missing.map((item) => item.name).join(", ")}.`);
      return;
    }
    const argumentsValue = Object.fromEntries(
      prompt.arguments
        .filter((argument) => Object.prototype.hasOwnProperty.call(values, argument.name))
        .map((argument) => [argument.name, values[argument.name]]),
    );
    setMcpPromptsBusy(server.server_id);
    setCapabilityNotice("The selected values are being sent to this MCP server to render a preview; they are not being sent to the model.");
    try {
      const result = await desktopRequest(
        "extensions.mcp_prompts_get",
        { server_id: server.server_id, name: prompt.name, arguments: argumentsValue },
        parseMcpPromptResult,
      );
      setMcpPromptResults((current) => ({
        ...current,
        [server.server_id]: { ...(current[server.server_id] ?? {}), [prompt.name]: result },
      }));
      setCapabilityNotice("Preview loaded. Review its server-provided text before inserting anything into the chat.");
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "The selected MCP prompt could not be rendered");
    } finally {
      setMcpPromptsBusy(null);
    }
  }

  function insertMcpPrompt(serverId: string, promptName: string) {
    const result = mcpPromptResults[serverId]?.[promptName];
    if (!result || result.messages.length !== 1 || result.messages[0].role !== "user") return;
    const text = result.messages[0].text;
    setMessage((current) => current.trim() ? `${current}\n\n${text}` : text);
    openDestination("chat");
    setCapabilityNotice("Prompt text was added to the composer for your review. It has not been sent.");
  }

  function parseMcpObject(text: string, label: string): Record<string, string> {
    if (!text.trim()) return {};
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      throw new Error(`${label} must be valid JSON`);
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new Error(`${label} must be a JSON object`);
    }
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.some(([key, item]) => !key.trim() || typeof item !== "string")) {
      throw new Error(`${label} values must be non-empty strings`);
    }
    return Object.fromEntries(entries) as Record<string, string>;
  }

  async function activateMcp(server: McpServerSummary) {
    const state = capabilityState;
    const record = state?.records.find((item) => item.kind === "mcp" && item.id === server.server_id);
    if (!state || !record?.approved) {
      setCapabilityNotice("Approve this MCP server before starting it.");
      return;
    }
    let config: Record<string, unknown>;
    try {
      config = mcpConfigForServer(server);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP configuration is invalid");
      return;
    }
    const tested = mcpTestResults[server.server_id];
    if (!tested) {
      setCapabilityNotice("Test this exact MCP configuration before enabling tools.");
      return;
    }
    const selectedReadOnlyHashes = getSelectedMcpAutoRunHashes(
      tested.tools,
      mcpAutoRunReadOnly[server.server_id] ?? {},
    );
    setMcpActivationBusy(server.server_id);
    try {
      const result = await desktopRequest(
        "extensions.activate_mcp",
        {
          server_id: server.server_id,
          descriptor_hash: server.descriptor_hash,
          approved: true,
          expected_revision: state.revision,
          config,
          test_token: tested.test_token,
          ...(selectedReadOnlyHashes.length > 0
            ? { auto_run_tool_hashes: selectedReadOnlyHashes }
            : {}),
        },
        parseMcpActivation,
      );
      clearMcpTest(server.server_id);
      setMcpPromptCatalogs((current) => {
        const next = { ...current };
        delete next[server.server_id];
        return next;
      });
      setMcpPromptResults((current) => {
        const next = { ...current };
        delete next[server.server_id];
        return next;
      });
      setMcpPromptArguments((current) => {
        const next = { ...current };
        delete next[server.server_id];
        return next;
      });
      await loadCapabilityState();
      const grantNotice = selectedReadOnlyHashes.length > 0
        ? ` ${selectedReadOnlyHashes.length} reviewed, server-labeled read-only tool${selectedReadOnlyHashes.length === 1 ? "" : "s"} can run without repeated approval.`
        : " Tools will ask for approval when called.";
      setCapabilityNotice(`${server.server_id} started with ${result.tools.length} tool${result.tools.length === 1 ? "" : "s"}.${grantNotice}`);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP server could not be started");
      await loadCapabilityState();
    } finally {
      setMcpActivationBusy(null);
    }
  }

  function mcpConfigForServer(server: McpServerSummary): Record<string, unknown> {
    const draft = mcpDrafts[server.server_id] ?? emptyMcpDraft;
    if (server.transport.toLocaleLowerCase() === "stdio") {
      const command = draft.command.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
      if (command.length === 0) throw new Error("Enter one executable/argument per line");
      const environmentVariables = mcpRegistryEnvironmentVariables[server.server_id] ?? server.environment_variables;
      const allowedRegistryNames = new Set(environmentVariables.map(({ name }) => name));
      const registryValues = Object.fromEntries(
        Object.entries(mcpRegistryEnvironmentValues[server.server_id] ?? {}).filter(([name, value]) =>
          allowedRegistryNames.has(name) && typeof value === "string" && value.trim().length > 0),
      );
      const environment = { ...parseMcpObject(draft.environment, "Environment"), ...registryValues };
      const missingEnvironment = missingRequiredEnvironment(
        environmentVariables.filter((item) => item.is_required).map((item) => item.name),
        environment,
      );
      if (missingEnvironment.length > 0) {
        throw new Error(`Enter values for required environment variables: ${missingEnvironment.join(", ")}`);
      }
      return {
        command,
        ...(draft.cwd.trim() ? { cwd: draft.cwd.trim() } : {}),
        environment,
      };
    }
    const endpoint = draft.endpoint.trim();
    const allowedHosts = draft.allowedHosts.split(",").map((item) => item.trim()).filter(Boolean);
    if (!endpoint) throw new Error("Enter the MCP HTTPS endpoint");
    if (allowedHosts.length === 0) throw new Error("Enter the endpoint host in Allowed hosts");
    return {
      endpoint,
      allowed_hosts: allowedHosts,
      headers: parseMcpObject(draft.headers, "Headers"),
      allow_local: false,
      ...(draft.oauthClientId.trim() ? { oauth_client_id: draft.oauthClientId.trim() } : {}),
    };
  }

  async function testMcpConnection(server: McpServerSummary) {
    const state = capabilityState;
    const record = state?.records.find((item) => item.kind === "mcp" && item.id === server.server_id);
    if (!state || !record?.approved) {
      setCapabilityNotice("Approve this MCP server before testing its connection.");
      return;
    }
    let config: Record<string, unknown>;
    try {
      config = mcpConfigForServer(server);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP configuration is invalid");
      return;
    }
    setMcpTestBusy(server.server_id);
    clearMcpTest(server.server_id);
    setCapabilityNotice(null);
    try {
      const result = await desktopRequest(
        "extensions.test_mcp",
        {
          server_id: server.server_id,
          descriptor_hash: server.descriptor_hash,
          expected_revision: state.revision,
          config,
        },
        parseMcpTest,
      );
      setMcpTestResults((current) => ({ ...current, [server.server_id]: result }));
      setCapabilityNotice(
          result.tools_total > 0
          ? `Connection worked. Found ${result.tools_total} available capabilities${result.tools_truncated ? "; showing the first 64" : ""}. None were run and the server was closed.`
          : "Connection worked, but this server advertised no tools or readable resources. It was closed without running any tool.",
      );
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP connection test failed");
    } finally {
      setMcpTestBusy(null);
    }
  }

  async function deactivateMcp(server: McpServerSummary) {
    const state = capabilityState;
    if (!state) return;
    setMcpActivationBusy(server.server_id);
    try {
      await desktopRequest(
        "extensions.deactivate_mcp",
        {
          server_id: server.server_id,
          descriptor_hash: server.descriptor_hash,
          expected_revision: state.revision,
        },
        parseMcpActivation,
      );
      clearMcpTest(server.server_id);
      await loadCapabilityState();
      setCapabilityNotice(`${server.server_id} stopped. Its configuration remains session-only.`);
    } catch (reason) {
      setCapabilityNotice(reason instanceof Error ? reason.message : "MCP server could not be stopped");
      await loadCapabilityState();
    } finally {
      setMcpActivationBusy(null);
    }
  }

  async function configureConnection() {
    const connectionList = await desktopRequest("connections.list", {}, parseConnectionList);
    const records = connectionList.records;
    setProviderChoices(connectionList.providers);
    setAcpAgents(connectionList.acp_agents ?? []);
    setSelectedProviderKind((current) => connectionList.providers.some((item) => item.provider_kind === current) ? current : "");
    // A persisted record without a live session secret is intentionally not
    // treated as connected. Bootstrap must never create a synthetic provider
    // or model just to make the conversation header look ready.
    const usableConnections = records.filter((item) => item.enabled && Boolean(item.secret_ref));
    setConnectedProviders(usableConnections);
    setDisconnectConfirmationId(null);
    setConnectionSaved(usableConnections.length > 0);
    setConnectionMode(usableConnections.length > 0 ? "api-key" : "local");
    if (usableConnections.length === 0) {
      setActiveConnectionId(null);
      setAvailableModels([]);
      setModelCatalogState("UNAVAILABLE");
      setMode("mock");
      setModelId("local-model");
      setEndpoint(defaultEndpoint);
      return;
    }
    const { models, failedConnectionIds, catalogStates } = await loadConnectedModelCatalogs(usableConnections);
    const activeConnection = usableConnections.find((item) => item.connection_id === activeConnectionId)
      ?? usableConnections.find((item) => item.connection_id === conversation?.conversation.connection_id)
      ?? usableConnections[0];
    setActiveConnectionId(activeConnection.connection_id);
    setEndpoint(activeConnection.endpoint);
    setAvailableModels(models);
    setModelCatalogState(catalogStates.get(activeConnection.connection_id) ?? (models.length > 0 ? "CACHED" : "UNAVAILABLE"));
    const currentConversationModelIsAvailable = conversation && models.some(
      (item) => item.connection_id === conversation.conversation.connection_id
        && item.model_id === conversation.conversation.model_id,
    );
    if (!currentConversationModelIsAvailable) {
      const activeModel = models.find((item) => item.connection_id === activeConnection.connection_id);
      if (activeModel) setModelId(activeModel.model_id);
    }
    if (failedConnectionIds.length > 0) {
      setConnectionNotice(`Could not refresh ${failedConnectionIds.length} provider catalog(s); cached models are shown where available.`);
    }
  }

  async function refreshModelCatalog() {
    if (!connectionSaved || !activeConnectionId) {
      setConnectionNotice("Connect an API key before refreshing the model catalog.");
      setSettingsSection("Models");
      return;
    }
    setConnectionBusy("connect");
    setConnectionNotice(null);
    try {
      const result = await desktopRequest(
        "connections.discover",
        { connection_id: activeConnectionId, refresh_models: true },
        parseModelDiscoveryResult,
      );
      setAvailableModels((current) => [
        ...current.filter((item) => item.connection_id !== activeConnectionId),
        ...result.models,
      ]);
      setModelCatalogState(result.model_catalog_state);
      const conversationUsesRefreshedConnection = conversation?.conversation.connection_id === activeConnectionId;
      const currentCatalogModel = result.models.find(
        (item) => item.connection_id === activeConnectionId && item.model_id === conversation?.conversation.model_id,
      );
      if (result.models.length === 0 && conversationUsesRefreshedConnection) {
        setMode("mock");
      } else if (result.models.length > 0 && conversationUsesRefreshedConnection && !currentCatalogModel) {
        const fallback = result.models[0];
        setModelId(fallback.model_id);
        if (conversation) {
          const switched = await switchConversationModel(fallback, result.models, true);
          if (!switched) setMode("mock");
        } else {
          setMode("live");
        }
      } else if (!conversation && result.models.length > 0) {
        const activeModel = findModelForConnectionAndId(result.models, activeConnectionId, modelId) ?? result.models[0];
        setModelId(activeModel.model_id);
      }
      setConnectionNotice(result.discovery_error ?? `Catalog refreshed · ${result.models.length} model${result.models.length === 1 ? "" : "s"}.`);
    } catch (reason) {
      setConnectionNotice(reason instanceof Error ? reason.message : "Model catalog could not be refreshed");
    } finally {
      setConnectionBusy(null);
    }
  }

  async function disconnectProvider(connection: ConnectionRecord) {
    setConnectionBusy("disconnect");
    setConnectionNotice(null);
    try {
      await desktopRequest(
        "connections.disable",
        { connection_id: connection.connection_id, expected_revision: connection.revision },
        parseConnectionRecordResult,
      );
      const remaining = connectedProviders.filter((item) => item.connection_id !== connection.connection_id);
      setConnectedProviders(remaining);
      setAvailableModels((current) => current.filter((item) => item.connection_id !== connection.connection_id));
      setConnectionSaved(remaining.length > 0);
      setDisconnectConfirmationId(null);
      if (activeConnectionId === connection.connection_id) {
        const next = remaining[0];
        setActiveConnectionId(next?.connection_id ?? null);
        setEndpoint(next?.endpoint ?? defaultEndpoint);
        setConnectionMode(next ? "api-key" : "local");
        if (next) {
          const nextModel = availableModels.find((item) => item.connection_id === next.connection_id);
          if (nextModel) setModelId(nextModel.model_id);
        }
      }
      if (conversation?.conversation.connection_id === connection.connection_id) setMode("mock");
      setConnectionNotice(`${connection.provider_kind} disconnected. Its session key was cleared.`);
    } catch (reason) {
      setConnectionNotice(reason instanceof Error ? reason.message : "Provider could not be disconnected");
    } finally {
      setConnectionBusy(null);
    }
  }

  async function connectApiKey() {
    const key = apiKeyDraft.trim();
    if (!key || connectionBusy || !workspace || !selectedProvider) return;
    const selectedEndpoint = selectedProvider.requires_endpoint ? customProviderEndpoint.trim() : selectedProvider.endpoint;
    if (!selectedEndpoint) {
      setConnectionNotice("Enter the selected provider's HTTPS-compatible endpoint before connecting.");
      return;
    }
    setConnectionBusy("connect");
    setConnectionNotice(null);
    try {
      const connectionId = `api:${selectedProvider.provider_kind}:${crypto.randomUUID()}`;
      const payload: Record<string, unknown> = {
        api_key: key,
        provider_kind: selectedProvider.provider_kind,
        connection_id: connectionId,
      };
      if (selectedProvider.requires_endpoint) payload.endpoint = selectedEndpoint;
      const result: ConnectionConnectResult = await desktopRequest("connections.connect", payload, parseConnectionConnectResult);
      setApiKeyDraft("");
      setConnectedProviders((current) => [
        ...current.filter((item) => item.connection_id !== result.record.connection_id),
        result.record,
      ]);
      setActiveConnectionId(result.record.connection_id);
      setEndpoint(result.record.endpoint);
      setAvailableModels((current) => [
        ...current.filter((item) => item.connection_id !== result.record.connection_id),
        ...result.models,
      ]);
      setModelCatalogState(result.model_catalog_state);
      setConnectionSaved(true);
      setConnectionMode("api-key");
      if (result.models[0]) {
        const selected = result.models[0];
        const latestConversation = latestConversationRef.current;
        if (latestConversation) {
          const switched = await switchConversationModel(selected, result.models, true, latestConversation);
          if (!switched) {
            // Keep the canonical conversation/model pair authoritative.  A
            // failed switch must not leave the renderer claiming Live while
            // the backend would still invoke the old preview model.
            setModelId((latestConversationRef.current ?? latestConversation).conversation.model_id);
            setMode("mock");
          }
        } else {
          setModelId(selected.model_id);
          setMode("live");
        }
      } else {
        setModelId("");
        setMode("mock");
      }
      const catalogNote = result.model_catalog_state === "CACHED"
        ? UI_LOCALE_EN.modelCatalogStateLabel("CACHED")
        : result.model_catalog_state === "STALE"
          ? UI_LOCALE_EN.modelCatalogStateLabel("STALE")
          : result.model_catalog_state === "UNAVAILABLE"
            ? UI_LOCALE_EN.modelCatalogStateLabel("UNAVAILABLE")
            : UI_LOCALE_EN.modelCatalogStateLabel("LIVE");
      setConnectionNotice(result.discovery_error
        ? UI_LOCALE_EN.providerKeySavedNotice(result.identity.provider_label, catalogNote)
        : UI_LOCALE_EN.providerConnectedNotice(result.identity.provider_label, result.models.length, catalogNote));
      setApiKeyDraft("");
    } catch (reason) {
      setConnectionNotice(reason instanceof Error ? reason.message : UI_LOCALE_EN.providerConnectFailed);
    } finally {
      setConnectionBusy(null);
    }
  }

  async function addImageFiles(files: File[]) {
    const candidates = files.filter((file) => SUPPORTED_IMAGE_MIME_TYPES.has(file.type.toLowerCase()));
    const unsupportedImage = files.some((file) => file.type.startsWith("image/") && !SUPPORTED_IMAGE_MIME_TYPES.has(file.type.toLowerCase()));
    if (unsupportedImage) setError("Only PNG, JPEG, GIF, and WebP images are supported.");
    if (candidates.length === 0) return;
    if (imageProcessingRef.current) {
      setError("An image is still being prepared. Wait for it to finish before adding another.");
      return;
    }
    imageProcessingRef.current = true;
    setImageProcessing(true);
    try {
      await readAndAddImageFiles(candidates, unsupportedImage);
    } finally {
      imageProcessingRef.current = false;
      setImageProcessing(false);
    }
  }

  async function readAndAddImageFiles(candidates: File[], unsupportedImage: boolean) {
    const selectedModel = findModelForConnectionAndId(
      availableModels,
      conversation?.conversation.connection_id ?? activeConnectionId,
      modelId,
    );
    if (mode === "live" && !selectedModel?.supports_vision) {
      setError("The selected model has no verified image-input capability. Choose an image-capable model first.");
      return;
    }
    const imageLimit = selectedModel?.max_image_inputs ?? 4;
    const availableSlots = imageLimit - pendingImages.length;
    if (availableSlots <= 0) {
      setError(`This model accepts up to ${imageLimit} images per message.`);
      return;
    }
    const tooManyImages = candidates.length > availableSlots;
    const accepted: PendingImage[] = [];
    let readFailure = false;
    let totalBytes = pendingImages.reduce((sum, item) => sum + item.sizeBytes, 0);
    for (const file of candidates.slice(0, availableSlots)) {
      if (file.size <= 0 || file.size > 8 * 1024 * 1024 || totalBytes + file.size > 8 * 1024 * 1024) {
        setError("Images must be non-empty and the combined size must be at most 8 MB.");
        continue;
      }
      const image = await new Promise<PendingImage | null>((resolve) => {
        const reader = new FileReader();
        reader.onerror = () => resolve(null);
        reader.onload = () => {
          const dataUrl = typeof reader.result === "string" ? reader.result : "";
          const separator = dataUrl.indexOf(",");
          if (separator < 0) {
            resolve(null);
            return;
          }
          resolve({
            id: crypto.randomUUID(),
            name: file.name || "image",
            mimeType: file.type,
            data: dataUrl.slice(separator + 1),
            dataUrl,
            sizeBytes: file.size,
          });
        };
        reader.readAsDataURL(file);
      });
      if (image) {
        accepted.push(image);
        totalBytes += image.sizeBytes;
      } else {
        readFailure = true;
      }
    }
    if (accepted.length > 0) {
      setPendingImages((current) => [...current, ...accepted].slice(0, 4));
    }
    setError(unsupportedImage
      ? "Only PNG, JPEG, GIF, and WebP images are supported."
      : readFailure
        ? "Could not read one of the selected images."
        : tooManyImages
          ? `This model accepts up to ${imageLimit} images per message. Extra images were not added.`
        : null);
  }

  function removePendingImage(id: string) {
    setPendingImages((current) => current.filter((item) => item.id !== id));
  }

  async function openComposerModelMenu() {
    if (!connectionSaved || availableModels.length === 0) {
      setSettingsSection("Models");
      setConnectionNotice(connectionSaved ? "The provider is connected, but no verified model catalog is available yet." : null);
      openDestination("settings");
      return;
    }
    const opening = composerMenuOpen !== "model";
    setComposerModelView("root");
    setComposerModelQuery("");
    setComposerMenuOpen(opening ? "model" : null);
  }

  async function switchConversationModel(
    model: ModelDescriptor,
    catalog: ModelDescriptor[] = availableModels,
    allowFreshConnection = false,
    targetConversation: ConversationSnapshot | null = latestConversationRef.current ?? conversation,
  ): Promise<boolean> {
    if ((!allowFreshConnection && !connectionSaved) || !catalog.some((item) => item.connection_id === model.connection_id && item.model_id === model.model_id) || busy || subagentBusy || hasPendingToolApproval) return false;
    if (pendingImages.length > 0 && !model.supports_vision) {
      setError("Remove the attached images or choose an image-capable model before switching.");
      return false;
    }
    const imageLimit = model.max_image_inputs ?? 4;
    if (pendingImages.length > imageLimit) {
      setError(`This model accepts up to ${imageLimit} images. Remove extra images before switching.`);
      return false;
    }
    if (!targetConversation) {
      const selectedConnection = connectedProviders.find((item) => item.connection_id === model.connection_id);
      setModelId(model.model_id);
      setActiveConnectionId(model.connection_id);
      if (selectedConnection) setEndpoint(selectedConnection.endpoint);
      setMode("live");
      setComposerMenuOpen(null);
      setComposerModelView("root");
      return true;
    }
    try {
      setError(null);
      const record = await desktopRequest("conversations.switch_model", {
        conversation_id: targetConversation.conversation.conversation_id,
        connection_id: model.connection_id,
        model_id: model.model_id,
        expected_revision: targetConversation.conversation.revision,
      }, parseConversationRecordResult);
      setConversation((current) => current ? { ...current, conversation: record } : current);
      setConversations((current) => current.map((item) => item.conversation_id === record.conversation_id ? record : item));
      setModelId(record.model_id);
      setActiveConnectionId(record.connection_id);
      const selectedConnection = connectedProviders.find((item) => item.connection_id === record.connection_id);
      if (selectedConnection) setEndpoint(selectedConnection.endpoint);
      setMode("live");
      setConnectionSaved(true);
      setComposerMenuOpen(null);
      setComposerModelView("root");
      return true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The model could not be selected");
      return false;
    }
  }

  async function loadConversations(): Promise<Conversation[]> {
    const records = await desktopRequest("conversations.list", {}, parseConversationList);
    const sorted = [...records].sort((left, right) => right.updated_at_ms - left.updated_at_ms);
    setConversations(sorted);
    return sorted;
  }

  function openCommandPalette() {
    if (!commandPaletteOpenRef.current) {
      const activeEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      commandPaletteOpenerRef.current = activeEl && activeEl !== document.body && activeEl !== document.documentElement ? activeEl : null;
    }
    commandPaletteOpenRef.current = true;
    setCommandSearchQuery("");
    setCommandHighlight(0);
    setCommandPaletteOpen(true);
  }

  function openQuickOpen(explicitOpener?: HTMLElement | null) {
    if (!searchOpenRef.current) {
      const activeEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const paletteOpener = commandPaletteOpenRef.current ? commandPaletteOpenerRef.current : null;
      searchOpenerRef.current = explicitOpener
        ?? paletteOpener
        ?? (activeEl && activeEl !== document.body && activeEl !== document.documentElement ? activeEl : null);
    }
    searchOpenRef.current = true;
    commandPaletteOpenRef.current = false;
    setCommandPaletteOpen(false);
    setSearchQuery("");
    setSearchHighlight(0);
    setSearchOpen(true);
  }

  function executeWorkbenchCommand(commandId: string) {
    const opener = commandPaletteOpenerRef.current;
    commandPaletteOpenerRef.current = null;
    const focusFallbackOrOpener = () => {
      if (
        opener
        && opener !== document.body
        && opener !== document.documentElement
        && opener.isConnected
        && opener.getClientRects().length > 0
        && !opener.closest("[inert]")
      ) {
        opener.focus();
        return;
      }
      const fallback = document.querySelector<HTMLElement>(".composer-input")
        ?? document.querySelector<HTMLElement>(".settings-nav button:not([disabled]), .app-frame button:not([disabled]), .app-frame input:not([disabled])");
      fallback?.focus();
    };
    const restoreOpenerFocus = () => {
      focusFallbackOrOpener();
      window.requestAnimationFrame(focusFallbackOrOpener);
    };
    commandPaletteOpenRef.current = false;
    setCommandPaletteOpen(false);
    switch (commandId) {
      case "command-palette":
        openCommandPalette();
        break;
      case "quick-open":
        openQuickOpen(opener);
        break;
      case "new-task":
        startNewTask();
        restoreOpenerFocus();
        window.requestAnimationFrame(() => {
          const composerEl = document.querySelector<HTMLElement>(".composer-input");
          if (composerEl) composerEl.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "toggle-navigator":
        setSidebarCollapsedByUser((current) => !current);
        restoreOpenerFocus();
        break;
      case "find-in-project":
      case "open-files":
        openDestination("chat");
        setWorkTab("files");
        setWorkPanelOpen(true);
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = searchRef.current ?? workPanelRef.current?.querySelector<HTMLButtonElement>("#inspector-tab-files");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "open-changes":
        openDestination("chat");
        setWorkTab("changes");
        setWorkPanelOpen(true);
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = workPanelRef.current?.querySelector<HTMLButtonElement>("#inspector-tab-changes");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "open-map":
        openDestination("chat");
        setWorkTab("map");
        setWorkPanelOpen(true);
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = workPanelRef.current?.querySelector<HTMLButtonElement>("#inspector-tab-map");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "open-activity":
        openDestination("chat");
        setWorkTab("activity");
        setWorkPanelOpen(true);
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = workPanelRef.current?.querySelector<HTMLButtonElement>("#inspector-tab-activity");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "open-context":
        openDestination("chat");
        setWorkTab("context");
        setWorkPanelOpen(true);
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = workPanelRef.current?.querySelector<HTMLButtonElement>("#inspector-tab-context");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "send":
        void sendMessage();
        restoreOpenerFocus();
        break;
      case "stop-task":
        if (activeDesktopRun) void cancelDesktopRun(activeDesktopRun);
        else if (subagentRunId) void cancelSubagents();
        restoreOpenerFocus();
        break;
      case "preferences":
        openDestination("settings");
        focusFallbackOrOpener();
        window.requestAnimationFrame(() => {
          const target = document.querySelector<HTMLElement>(".settings-nav button.active, .settings-nav button:not([disabled])");
          if (target) target.focus();
          else focusFallbackOrOpener();
        });
        break;
      case "focus-next-pane":
        moveFocusToWorkbenchPane(false);
        break;
      case "focus-previous-pane":
        moveFocusToWorkbenchPane(true);
        break;
    }
  }

  function renderCommandPalette() {
    if (!workbenchV2Enabled || !commandPaletteOpen) return null;
    const commands = [
      ...workbenchCommands.filter((command) => command.id !== "command-palette").map((command) => ({
        id: command.id,
        label: command.label,
        keys: isMacOS ? command.keys.mac : command.keys.other,
      })),
      ...workbenchInspectorCommands.map((command) => ({
        id: command.id,
        label: command.label,
        keys: "",
      })),
    ];
    return (
      <Suspense fallback={null}>
        <CommandPaletteModal
          open={commandPaletteOpen}
          commands={commands}
          query={commandSearchQuery}
          highlightIndex={commandHighlight}
          inputRef={commandPaletteInputRef}
          onQueryChange={setCommandSearchQuery}
          onHighlightChange={setCommandHighlight}
          onExecute={executeWorkbenchCommand}
          onClose={() => {
            commandPaletteOpenRef.current = false;
            setCommandPaletteOpen(false);
          }}
        />
      </Suspense>
    );
  }

  function moveFocusToWorkbenchPane(reverse: boolean) {
    const panes = ["navigator", "work-surface", "inspector", "composer"]
      .map((name) => document.querySelector<HTMLElement>(`[data-workbench-pane="${name}"]`))
      .filter((pane): pane is HTMLElement => pane !== null && pane.getClientRects().length > 0 && !pane.closest("[inert]"));
    if (panes.length === 0) return;
    const focusedPaneIndex = panes.findIndex((pane) => pane === document.activeElement);
    const activeIndex = focusedPaneIndex >= 0
      ? focusedPaneIndex
      : panes.findIndex((pane) => pane.contains(document.activeElement));
    const nextIndex = activeIndex < 0
      ? (reverse ? panes.length - 1 : 0)
      : (activeIndex + (reverse ? -1 : 1) + panes.length) % panes.length;
    const pane = panes[nextIndex];
    const target = pane.matches("[contenteditable=true]")
      ? pane
      : pane.querySelector<HTMLElement>('button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [role="textbox"], [tabindex="0"]')
        ?? pane;
    target.focus();
  }

  function updateQueuedPrompts(next: QueuedPrompt[]) {
    runQueueRef.current = next;
    setQueuedPrompts(next);
    if (next.length === 0) setQueuedPromptsPaused(false);
  }

  function moveQueuedPrompt(promptId: string, delta: -1 | 1) {
    const next = reorderTaskQueue(runQueueRef.current, promptId, delta, activeConversationId, queuedPromptsPaused);
    if (next !== runQueueRef.current) {
      updateQueuedPrompts(next);
    }
  }

  function editQueuedPrompt(promptId: string) {
    const popped = popQueuedPromptForEdit(runQueueRef.current, promptId, message, pendingImages);
    if (!popped) return;
    updateQueuedPrompts(popped.queue);
    setMessage(popped.message);
    setPendingImages(popped.attachments);
    const focusComposer = () => {
      document.querySelector<HTMLElement>('[data-workbench-pane="composer"][role="textbox"], .chat-view [role="textbox"]')?.focus();
    };
    focusComposer();
    queueMicrotask(focusComposer);
  }

  function enqueuePrompt(prompt: QueuedPrompt) {
    if (runQueueRef.current.length >= 4) {
      setError("The task queue is full. Wait for a queued message to start, then try again.");
      return false;
    }
    updateQueuedPrompts([...runQueueRef.current, prompt]);
    setError(null);
    return true;
  }

  async function startDesktopRun(prompt: QueuedPrompt): Promise<boolean> {
    setBusy(true);
    try {
      setError(null);
      const result = await desktopRequest("runs.start", {
        conversation_id: prompt.conversationId,
        message: prompt.message,
        mode: prompt.mode,
        reasoning_effort: prompt.reasoningEffort,
        attachments: prompt.attachments.map((item) => ({
          name: item.name,
          mime_type: item.mimeType,
          data: item.data,
        })),
      }, parseDesktopRunStatus);
      setDesktopRunStatuses((current) => ({ ...current, [prompt.conversationId]: result }));
      return true;
    } catch (reason) {
      const detail = describeError(reason, "The task could not be started");
      setError(detail);
      if (activeConversationIdRef.current === prompt.conversationId) {
        setMessage(prompt.message);
        setPendingImages(prompt.attachments);
      }
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function cancelDesktopRun(run: DesktopRunStatus) {
    try {
      setError(null);
      const result = await desktopRequest("runs.cancel", {
        run_id: run.run_id,
        conversation_id: run.conversation_id,
      }, parseDesktopRunStatus);
      setDesktopRunStatuses((current) => ({ ...current, [run.conversation_id]: result }));
    } catch (reason) {
      setError(describeError(reason, "The task could not be stopped"));
    }
  }

  function startNewTask() {
    if (!workspace || conversationActionBusy || projectSwitcherBusy) return;
    conversationLoadRevision.current += 1;
    setConversationLoading(false);
    setConversationError(null);
    openDestination("chat");
    setActiveConversationId(null);
    setConversation(null);
    setConversationInspection(null);
    setLastPromptCacheUsage(null);
    setLastCacheEconomics(null);
    setLastRateLimit(null);
    setSubagentResult(null);
    setSubagentRunId(null);
    setSubagentStatus(null);
    setSubagentEvents([]);
    setSubagentGraph(null);
    setReconciliationNotice(null);
    setError(null);
    setComposerMenuOpen(null);
    setComposerModelView("root");
    setComposerModelQuery("");
    const selectedModel = findModelForConnectionAndId(availableModels, activeConnectionId, modelId);
    setMode(connectionSaved && selectedModel ? "live" : "mock");
  }

  async function createConversation(firstMessage: string): Promise<string | null> {
    if (!workspace) return null;
    const id = `desktop-${crypto.randomUUID()}`;
    const selectedModel = availableModels.find(
      (item) => item.connection_id === activeConnectionId && item.model_id === modelId,
    );
    const record = await desktopRequest("conversations.create", {
      conversation_id: id,
      title: firstMessage.replace(/\s+/g, " ").slice(0, 72) || "Image conversation",
      connection_id: selectedModel?.connection_id ?? "preview",
      model_id: selectedModel?.model_id ?? "preview-model",
    }, parseConversationRecordResult);
    setConversations((current) => [record, ...current.filter((item) => item.conversation_id !== id)]);
    setActiveConversationId(id);
    openDestination("chat");
    return id;
  }

  async function selectConversation(id: string) {
    if (conversationActionBusy || projectSwitcherBusy) return false;
    openDestination("chat");
    setActiveConversationId(id);
    setConversation(null);
    setConversationInspection(null);
    setLastPromptCacheUsage(null);
    setLastCacheEconomics(null);
    setLastRateLimit(null);
    setSubagentResult(null);
    setSubagentRunId(null);
    setSubagentStatus(null);
    setSubagentEvents([]);
    setSubagentGraph(null);
    setPendingImages([]);
    setReconciliationNotice(null);
    return loadConversation(id);
  }

  async function inspectConversation(id: string, tab: WorkTab) {
    setSessionMenuOpen(null);
    if (!await selectConversation(id)) return;
    setWorkTab(tab);
    setWorkPanelOpen(true);
  }

  async function loadConversation(id: string, preserveMode = false) {
    const revision = ++conversationLoadRevision.current;
    setConversationLoading(true);
    setConversationError(null);
    try {
      const [snapshot, inspection, runStatus] = await Promise.all([
        desktopRequest("conversations.read", { conversation_id: id }, parseConversationSnapshot),
        desktopRequest("conversations.inspect", { conversation_id: id }, parseConversationInspection),
        desktopRequest("runs.inspect", { conversation_id: id }, parseDesktopRunStatus).catch(() => null),
      ]);
      if (revision !== conversationLoadRevision.current) return false;
      setConversation(snapshot);
      setConversationInspection(inspection);
      if (runStatus) setDesktopRunStatuses((current) => ({ ...current, [id]: runStatus }));
      setModelId(snapshot.conversation.model_id);
      const selectedConnection = connectedProviders.find(
        (item) => item.connection_id === snapshot.conversation.connection_id,
      );
      if (selectedConnection) {
        setActiveConnectionId(selectedConnection.connection_id);
        setEndpoint(selectedConnection.endpoint);
      }
      if (!preserveMode) {
        const hasLiveCatalogEntry = availableModels.some(
          (item) => item.connection_id === snapshot.conversation.connection_id && item.model_id === snapshot.conversation.model_id,
        );
        setMode(connectionSaved && hasLiveCatalogEntry ? "live" : "mock");
      }
      return true;
    } catch (reason) {
      if (revision !== conversationLoadRevision.current) return false;
      setConversation(null);
      setConversationInspection(null);
      const detail = describeError(reason, "Unable to open this conversation");
      setConversationError(detail);
      setError(detail);
      return false;
    } finally {
      if (revision === conversationLoadRevision.current) setConversationLoading(false);
    }
  }

  async function resolveToolApproval(approvalId: string, decision: "approve" | "deny") {
    const inspection = conversationInspection;
    if (!inspection || busy || approvalBusyId !== null) return;
    const approval = inspection.approvals.find((item) => item.approval_id === approvalId);
    if (!approval?.can_resolve) return;
    setApprovalBusyId(approvalId);
    setError(null);
    try {
      const result = await desktopRequest("approvals.resolve", {
        conversation_id: inspection.conversation_id,
        approval_id: approvalId,
        decision,
        expected_revision: inspection.revision,
      }, parseApprovalResolutionResult);
      setConversation(result.snapshot);
      await loadConversation(inspection.conversation_id);
      await loadConversations();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The tool approval could not be resolved");
      await loadConversation(inspection.conversation_id);
    } finally {
      setApprovalBusyId(null);
    }
  }

  async function reconcileAmbiguousToolCall(callId: string) {
    const inspection = conversationInspection;
    if (!inspection || busy || approvalBusyId !== null) return;
    const approval = inspection.approvals.find((item) => item.approval_id === callId);
    if (approval?.status !== "AMBIGUOUS" || !approval.can_reconcile) return;
    setApprovalBusyId(callId);
    setError(null);
    try {
      await desktopRequest("tool_calls.reconcile", {
        conversation_id: inspection.conversation_id,
        call_id: callId,
        confirmed_not_applied: true,
        expected_revision: inspection.revision,
      }, parseToolCallReconciliationResult);
      setReconciliationNotice(
        "Your confirmation was recorded. AEGIS did not independently verify or undo the external action.",
      );
      await loadConversation(inspection.conversation_id);
      await loadConversations();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The unresolved tool call could not be reconciled");
      await loadConversation(inspection.conversation_id);
    } finally {
      setApprovalBusyId(null);
    }
  }

  async function sendMessage() {
    if (sendingInFlightRef.current) return;
    const text = message.trim();
    if (imageProcessingRef.current) {
      setError("Wait for the attached image to finish preparing before sending.");
      return;
    }
    if ((!text && pendingImages.length === 0) || conversationActionBusy || projectSwitcherBusy || conversationLoading || conversationError) return;
    const liveReady = connectionSaved && Boolean(findModelForConnectionAndId(
      availableModels,
      conversation?.conversation.connection_id ?? activeConnectionId,
      conversation?.conversation.model_id ?? modelId,
    ));
    if (mode === "live" && !liveReady) {
      setConnectionNotice(connectionSaved ? "Connect a provider model before using live mode." : "Connect an API key before using a live provider.");
      setSettingsSection("Models");
      openDestination("settings");
      return;
    }
    const selectedModel = findModelForConnectionAndId(
      availableModels,
      conversation?.conversation.connection_id ?? activeConnectionId,
      conversation?.conversation.model_id ?? modelId,
    );
    if (mode === "live" && pendingImages.length > 0 && !selectedModel?.supports_vision) {
      setError("The selected model has no verified image-input capability. Choose an image-capable model first.");
      return;
    }
    sendingInFlightRef.current = true;
    try {
      let conversationId = activeConversationIdRef.current ?? activeConversationId;
      if (!conversationId) {
        conversationId = await createConversation(text || "Image task");
        if (conversationId) activeConversationIdRef.current = conversationId;
      }
      if (!conversationId) return;
      const selectedReasoning = reasoningSelectionForModel(selectedModel, thinkingMode);
      const prompt: QueuedPrompt = {
        id: crypto.randomUUID(),
        conversationId,
        message: text,
        mode,
        reasoningEffort: selectedReasoning === "Auto" ? "auto" : selectedReasoning,
        attachments: [...pendingImages],
      };
      if (!workbenchV2Enabled) {
        setBusy(true);
        try {
          setError(null);
          const result = await desktopRequest("conversations.send", {
            conversation_id: conversationId,
            message: text,
            mode,
            reasoning_effort: prompt.reasoningEffort,
            attachments: prompt.attachments.map((item) => ({ name: item.name, mime_type: item.mimeType, data: item.data })),
          }, parseConversationSendResult);
          setMessage("");
          setPendingImages([]);
          setConversation(result.snapshot);
          setLastPromptCacheUsage(result.prompt_cache_usage);
          setLastCacheEconomics(result.cache_economics ?? null);
          setLastRateLimit(result.rate_limit ?? null);
          const inspection = await desktopRequest("conversations.inspect", { conversation_id: conversationId }, parseConversationInspection);
          setConversationInspection(inspection);
          void loadConversations();
        } catch (reason) {
          setError(describeError(reason, "The message could not be sent"));
        } finally {
          setBusy(false);
        }
        return;
      }
      if (activeDesktopRun) {
        if (enqueuePrompt(prompt)) {
          setMessage("");
          setPendingImages([]);
        }
        return;
      }
      if (hasPendingToolApproval) {
        setError("Resolve the pending approval before starting another task message.");
        return;
      }
      if (await startDesktopRun(prompt)) {
        setMessage("");
        setPendingImages([]);
        await loadConversation(conversationId, true);
        void loadConversations();
      }
    } finally {
      sendingInFlightRef.current = false;
    }
  }

  async function loadMemoriesForFile(node: { path: string | null }, query?: string): Promise<MemoryRecord[]> {
    const searchText = (query === undefined ? node.path : query)?.trim();
    if (!searchText) return [];
    return desktopRequest("memory.search", { query: searchText, top_k: 6, scope_kind: "USER_PRIVATE" }, parseMemorySearchResult);
  }

  async function loadFileMemoryRelations(request: MemoryFileRelationListRequest) {
    return desktopRequest("memory.file_relations.list", request, parseMemoryFileRelationsResult);
  }

  async function linkMemoryToFile(request: MemoryFileRelationLinkRequest) {
    return desktopRequest("memory.file_relation.link", request, parseMemoryFileRelationLinkResult);
  }

  async function unlinkFileMemoryRelation(request: MemoryFileRelationUnlinkRequest) {
    const result = await desktopRequest("memory.file_relation.unlink", request, parseMemoryFileRelationUnlinkResult);
    return result.removed;
  }

  async function openSelectedFileExternally() {
    if (!selectedFile || !hasNativeWindow()) return;
    setFileOpenNotice(null);
    try {
      const result = await desktopRequest("workspace.open_external", { relative_path: selectedFile }, parseWorkspaceOpenExternalResult);
      setFileOpenNotice(result.requested ? `Asked the operating system to open ${result.relative_path}.` : null);
    } catch (reason) {
      setFileReadError(describeError(reason, "The operating system could not open this file"));
    }
  }

  async function runSubagents() {
    const task = message.trim() || "Inspect this workspace in parallel and summarize the relevant evidence.";
    if (mode !== "live" || !parallelWorkersEnabled || conversationActionBusy || projectSwitcherBusy || conversationLoading || hasPendingToolApproval || !activeConversationId || !runtimeReady || !connectionSaved || !findModelForConnectionAndId(availableModels, conversation?.conversation.connection_id ?? activeConnectionId, modelId)) return;
    setSubagentBusy(true);
    let started = false;
    try {
      setError(null);
      const result = await desktopRequest("subagents.start", {
        task,
        conversation_id: activeConversationId,
        max_concurrency: 4,
      }, parseSubagentStartResult);
      setSubagentResult(null);
      setSubagentStatus({
        schema: "aegis-desktop-subagents-status-v1",
        run_id: result.run_id,
        status: result.status,
        event_cursor: result.event_cursor,
        started_at_ms: Date.now(),
        finished_at_ms: null,
        cancel_requested_at_ms: null,
        cancel_supported: true,
        thread_alive: true,
        result: null,
        error: null,
      });
      setSubagentEvents([]);
      setSubagentRunId(result.run_id);
      setMessage("");
      started = true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The parallel run failed");
    } finally {
      if (!started) setSubagentBusy(false);
    }
  }

  async function cancelSubagents() {
    if (!subagentRunId) return;
    try {
      const result = await desktopRequest<SubagentCancelResult>(
        "subagents.cancel",
        { run_id: subagentRunId },
        parseSubagentCancelResult,
      );
      setSubagentStatus((current) => current ? { ...current, status: result.status, event_cursor: result.event_cursor } : current);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The parallel run could not be cancelled");
    }
  }

  function closeComposerAutocomplete() {
    composerAutocompleteTriggerRangeRef.current = null;
    setComposerAutocompleteMode(null);
    setComposerAutocompleteQuery("");
    setComposerAutocompleteHighlight(0);
  }

  function handleComposerChange(value: string) {
    setMessage(value);
    let caretOffset = value.length;
    if (typeof window !== "undefined") {
      const root = document.querySelector<HTMLElement>(".composer-input");
      const selection = window.getSelection();
      if (root && selection && selection.rangeCount > 0 && root.contains(selection.getRangeAt(0).endContainer)) {
        const range = selection.getRangeAt(0);
        const prefixRange = document.createRange();
        prefixRange.selectNodeContents(root);
        prefixRange.setEnd(range.endContainer, range.endOffset);
        caretOffset = Math.max(0, Math.min(value.length, prefixRange.toString().length));
      }
    }
    const textBeforeCaret = value.slice(0, caretOffset);
    const slashTrigger = /(^|\s)(\/)([^\s]*)$/.exec(textBeforeCaret);
    const fileTrigger = /(^|[\s([{<"'`])(@)([^\s)\]}]*)$/.exec(textBeforeCaret);
    const trigger = slashTrigger ?? fileTrigger;
    if (!trigger) {
      closeComposerAutocomplete();
      return;
    }
    const start = trigger.index + trigger[1].length;
    composerAutocompleteTriggerRangeRef.current = { start, end: caretOffset };
    setComposerAutocompleteMode(trigger[2] === "/" ? "slash" : "file");
    setComposerAutocompleteQuery(trigger[3] ?? "");
    setComposerAutocompleteHighlight(0);
  }

  function acceptComposerSuggestion(item: ComposerSuggestion) {
    const range = composerAutocompleteTriggerRangeRef.current;
    if (range) {
      const prefix = message.slice(0, range.start);
      const suffix = message.slice(range.end);
      const insert = item.insertText.endsWith(" ") && suffix.startsWith(" ")
        ? item.insertText.slice(0, -1)
        : item.insertText;
      const nextMessage = `${prefix}${insert}${suffix}`;
      const nextCaretOffset = prefix.length + insert.length;
      if (typeof document !== "undefined") {
        const root = document.querySelector<HTMLElement>(".composer-input");
        if (root) {
          root.textContent = nextMessage;
          setContentEditableCaretOffset(root, nextCaretOffset);
        }
      }
      setMessage(nextMessage);
      closeComposerAutocomplete();
      return;
    }
    const trigger = /(^|\s)([\/@])([^\s]*)$/.exec(message);
    const start = trigger?.index === undefined ? message.length : trigger.index + trigger[1].length;
    setMessage(`${message.slice(0, start)}${item.insertText}`);
    closeComposerAutocomplete();
  }

  function handleComposerKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    if (!composerAutocompleteMode) return false;
    if (event.key === "Escape") {
      event.preventDefault();
      closeComposerAutocomplete();
      return true;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      if (composerSuggestions.length === 0) return false;
      event.preventDefault();
      const delta = event.key === "ArrowDown" ? 1 : -1;
      setComposerAutocompleteHighlight((current) => (current + delta + composerSuggestions.length) % composerSuggestions.length);
      return true;
    }
    if ((event.key === "Enter" || event.key === "Tab") && !event.shiftKey && composerSuggestions.length > 0) {
      event.preventDefault();
      acceptComposerSuggestion(composerSuggestions[composerAutocompleteHighlight] ?? composerSuggestions[0]);
      return true;
    }
    return false;
  }

  const previewMode = workspace?.preview_mode === true;
  const runtimeReady = previewMode || workspace?.native_runtime_available === true;
  const selectedProject = activeProjectId
    ? projects.find((item) => item.project_id === activeProjectId) ?? null
    : null;
  const activeProjectPath = activeProjectId
    ? selectedProject?.path ?? workspace?.workspace_path ?? null
    : null;
  const activeProjectName = selectedProject?.name ?? (activeProjectId ? workspaceName(activeProjectPath) : null);
  const activeTitle = conversation?.conversation.title ?? "New thread";
  const displayActiveTitle = activeTitle === "New thread" ? "New task" : activeTitle;
  const topbarTitle = truncateTopbarTitle(displayActiveTitle);
  const activeConversation = conversations.find((item) => item.conversation_id === activeConversationId);
  const sidebarConversations = useMemo(() => conversations.filter((item) => {
    return !isUnstartedConversation(item);
  }).sort((left, right) => {
    if (sessionSort === "name") return left.title.localeCompare(right.title);
    if (sessionSort === "oldest") return left.created_at_ms - right.created_at_ms;
    if (sessionSort === "created") return right.created_at_ms - left.created_at_ms;
    return right.updated_at_ms - left.updated_at_ms;
  }), [conversations, sessionSort]);
  const filteredFiles = useMemo(() => {
    const query = fileFilter.trim().toLowerCase();
    return (sourceSnapshot?.files ?? [])
      .filter((file) => !query || file.relative_path.toLowerCase().includes(query))
      .sort((left, right) => left.relative_path.localeCompare(right.relative_path))
      .slice(0, 120);
  }, [fileFilter, sourceSnapshot]);
  const composerSuggestions = useMemo<ComposerSuggestion[]>(() => {
    const query = composerAutocompleteQuery.trim().toLowerCase();
    if (composerAutocompleteMode === "slash") {
      const commands: ComposerSuggestion[] = [
        { mode: "slash", value: "summarize", label: "/summarize", detail: "Summarize this workspace", icon: "spark", insertText: "Summarize this workspace" },
        { mode: "slash", value: "inspect", label: "/inspect", detail: "Inspect the current project", icon: "search", insertText: "Inspect the current project" },
        { mode: "slash", value: "focus", label: "/focus", detail: "Inspect the Focus Graph", icon: "map", insertText: "Inspect the Focus Graph" },
        { mode: "slash", value: "workers", label: "/workers", detail: "Run parallel workers", icon: "extensions", insertText: "Run parallel workers" },
        { mode: "slash", value: "files", label: "/files", detail: "Open project files", icon: "files", insertText: "Inspect the project files" },
      ];
      return commands.filter((item) => !query || `${item.value} ${item.detail}`.toLowerCase().includes(query));
    }
    if (composerAutocompleteMode === "file") {
      return (sourceSnapshot?.files ?? [])
        .filter((file) => !query || file.relative_path.toLowerCase().includes(query))
        .sort((left, right) => left.relative_path.localeCompare(right.relative_path))
        .slice(0, 24)
        .map((file) => ({
          mode: "file" as const,
          value: file.relative_path,
          label: `@${file.relative_path}`,
          detail: file.language || "workspace file",
          icon: "file" as const,
          insertText: `@${file.relative_path} `,
        }));
    }
    return [];
  }, [composerAutocompleteMode, composerAutocompleteQuery, sourceSnapshot]);
  const activityItems = useMemo(() => {
    const items: Array<{ icon: IconName; title: string; detail: string; timestamp: number }> = [];
    if (conversation) {
      for (const execution of conversation.executions) {
        items.push({
          icon: execution.status === "COMPLETED" ? "check" : "activity",
          title: `Provider execution ${execution.status.toLowerCase()}`,
          detail: `${execution.model_id} · checkpoint ${execution.checkpoint_seq}`,
          timestamp: execution.finished_at_ms ?? execution.started_at_ms,
        });
      }
      for (const checkpoint of conversation.checkpoints) {
        items.push({
          icon: "activity",
          title: `Checkpoint ${checkpoint.state.toLowerCase()}`,
          detail: `Sequence ${checkpoint.sequence} · execution ${checkpoint.execution_id.slice(-12)}`,
          timestamp: checkpoint.created_at_ms,
        });
      }
      for (const toolCall of conversation.tool_calls) {
        items.push({
          icon: toolCall.status === "COMPLETED" ? "check" : "activity",
          title: `Tool ${toolCall.status.toLowerCase()}`,
          detail: `${toolCall.tool_name} · ${toolCall.call_id.slice(-12)}`,
          timestamp: toolCall.completed_at_ms ?? toolCall.created_at_ms,
        });
      }
    }
    return items
      .filter((item) => item.timestamp > 0)
      .sort((left, right) => right.timestamp - left.timestamp)
      .slice(0, 8);
  }, [conversation]);
  const sidebarWidthMax = useMemo(() => {
    // Below the compact breakpoint the panel is a fixed overlay, so it
    // does not consume grid width and must not falsely clamp the sidebar to
    // its minimum while the panel is open.
    const panelOverlays = viewportWidth <= WORK_PANEL_OVERLAY_BREAKPOINT;
    const panelWidth = destination === "chat" && workPanelOpen && !panelOverlays ? workPanelWidth : 0;
    return Math.max(SIDEBAR_WIDTH_MIN, Math.min(SIDEBAR_WIDTH_MAX, responsiveSidebarMax(viewportWidth), viewportWidth - 450 - panelWidth - 1));
  }, [destination, viewportWidth, workPanelOpen, workPanelWidth]);

  useEffect(() => {
    const responsiveMax = Math.min(sidebarWidthMax, responsiveSidebarMax(viewportWidth));
    if (sidebarWidth > responsiveMax) setSidebarWidth(responsiveMax);
  }, [sidebarWidth, sidebarWidthMax, viewportWidth]);

  const workPanelWidthMax = useMemo(() => {
    const leftWidth = sidebarCollapsed ? 0 : sidebarWidth;
    const compactViewport = viewportWidth < leftWidth + 450 + WORK_PANEL_WIDTH_MIN;
    const available = compactViewport ? viewportWidth - leftWidth : viewportWidth - leftWidth - 450;
    return Math.max(WORK_PANEL_WIDTH_MIN, Math.min(WORK_PANEL_WIDTH_MAX, available));
  }, [sidebarCollapsed, sidebarWidth, viewportWidth]);

  function openDestination(next: Destination) {
    setDestination(next);
    if (viewportWidth <= 1100) setSidebarCollapsed(true);
    setSearchOpen(false);
    setProjectSwitcherOpen(false);
    setSessionSortOpen(false);
    setSessionMenuOpen(null);
    setCapabilityNotice(null);
    setInstructionsNotice(null);
    setExtensionNotice(null);
    if (next !== "chat") setWorkTab("files");
  }

  function chooseSearchResult(kind: "conversation" | "file" | "destination" | "setting", value: string) {
    searchOpenRef.current = false;
    setSearchOpen(false);
    setSearchQuery("");
    if (kind === "conversation") {
      setDestination("chat");
      void selectConversation(value);
      return;
    }
    if (kind === "file") {
      setDestination("chat");
      setWorkTab("files");
      setWorkPanelOpen(true);
      setFileFilter(value);
      return;
    }
    if (kind === "setting") {
      setSettingsSection(value);
      setDestination("settings");
      return;
    }
    openDestination(value as Destination);
  }

  function finishSidebarResize(cancelled: boolean) {
    const state = sidebarResizeRef.current;
    if (!state) return;
    if (cancelled) setSidebarWidth(state.startWidth);
    else setSidebarWidth(state.currentWidth);
    if (state.handle.hasPointerCapture(state.pointerId)) state.handle.releasePointerCapture(state.pointerId);
    sidebarResizeRef.current = null;
    setSidebarResizing(false);
  }

  function startSidebarResize(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || sidebarResizeRef.current) return;
    event.preventDefault();
    event.stopPropagation();
    event.currentTarget.focus({ preventScroll: true });
    const startWidth = clampSidebarWidth(sidebarWidth, sidebarWidthMax);
    sidebarResizeRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startWidth,
      currentWidth: startWidth,
      handle: event.currentTarget,
    };
    setSidebarResizing(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function moveSidebarResize(event: ReactPointerEvent<HTMLDivElement>) {
    const state = sidebarResizeRef.current;
    if (!state || state.pointerId !== event.pointerId) return;
    const rawWidth = state.startWidth + event.clientX - state.startX;
    if (rawWidth < SIDEBAR_COLLAPSE_THRESHOLD) {
      finishSidebarResize(true);
      setSidebarCollapsedByUser(true);
      return;
    }
    state.currentWidth = clampSidebarWidth(rawWidth, sidebarWidthMax);
    setSidebarWidth(state.currentWidth);
  }

  function endSidebarResize(event: ReactPointerEvent<HTMLDivElement>) {
    if (sidebarResizeRef.current?.pointerId === event.pointerId) finishSidebarResize(false);
  }

  function resizeSidebarWithKeyboard(event: ReactKeyboardEvent<HTMLDivElement>) {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    event.stopPropagation();
    const current = clampSidebarWidth(sidebarWidth, sidebarWidthMax);
    const next = event.key === "Home"
      ? SIDEBAR_WIDTH_MIN
      : event.key === "End"
        ? sidebarWidthMax
        : clampSidebarWidth(current + (event.key === "ArrowRight" ? SIDEBAR_RESIZE_STEP : -SIDEBAR_RESIZE_STEP), sidebarWidthMax);
    setSidebarWidth(next);
  }

  function finishWorkPanelResize(cancelled: boolean) {
    const state = workPanelResizeRef.current;
    if (!state) return;
    if (cancelled) setWorkPanelWidth(state.startWidth);
    else setWorkPanelWidth(state.currentWidth);
    if (state.handle.hasPointerCapture(state.pointerId)) state.handle.releasePointerCapture(state.pointerId);
    workPanelResizeRef.current = null;
    setWorkPanelResizing(false);
  }

  function startWorkPanelResize(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || workPanelResizeRef.current) return;
    event.preventDefault();
    event.stopPropagation();
    event.currentTarget.focus({ preventScroll: true });
    const startWidth = Math.max(WORK_PANEL_WIDTH_MIN, Math.min(workPanelWidthMax, workPanelWidth));
    workPanelResizeRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startWidth,
      currentWidth: startWidth,
      handle: event.currentTarget,
    };
    setWorkPanelResizing(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function moveWorkPanelResize(event: ReactPointerEvent<HTMLDivElement>) {
    const state = workPanelResizeRef.current;
    if (!state || state.pointerId !== event.pointerId) return;
    // The separator lives on the panel's left edge: dragging left widens it.
    state.currentWidth = Math.max(WORK_PANEL_WIDTH_MIN, Math.min(workPanelWidthMax, Math.round(state.startWidth - (event.clientX - state.startX))));
    setWorkPanelWidth(state.currentWidth);
  }

  function endWorkPanelResize(event: ReactPointerEvent<HTMLDivElement>) {
    if (workPanelResizeRef.current?.pointerId === event.pointerId) finishWorkPanelResize(false);
  }

  function resizeWorkPanelWithKeyboard(event: ReactKeyboardEvent<HTMLDivElement>) {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    event.stopPropagation();
    const current = Math.max(WORK_PANEL_WIDTH_MIN, Math.min(workPanelWidthMax, workPanelWidth));
    const next = event.key === "Home"
      ? WORK_PANEL_WIDTH_MIN
      : event.key === "End"
        ? workPanelWidthMax
        : Math.max(WORK_PANEL_WIDTH_MIN, Math.min(workPanelWidthMax, current + (event.key === "ArrowLeft" ? SIDEBAR_RESIZE_STEP : -SIDEBAR_RESIZE_STEP)));
    setWorkPanelWidth(next);
  }

  function renderSearchOverlay() {
    if (!searchOpen) return null;
    return (
      <Suspense fallback={null}>
        <SearchOverlayModal
          open={searchOpen}
          query={searchQuery}
          highlightIndex={searchHighlight}
          workspace={workspace}
          conversation={conversation}
          conversations={conversations}
          sourceSnapshot={sourceSnapshot}
          conversationActionBusy={conversationActionBusy}
          projectSwitcherBusy={projectSwitcherBusy}
          settingsItems={SEARCH_SETTINGS_ITEMS}
          inputRef={globalSearchRef}
          isUnstartedConversation={isUnstartedConversation}
          displaySessionTitle={displaySessionTitle}
          formatTime={formatTime}
          shortPath={shortPath}
          onQueryChange={setSearchQuery}
          onHighlightChange={setSearchHighlight}
          onClose={() => {
            searchOpenRef.current = false;
            setSearchOpen(false);
          }}
          onStartNewTask={startNewTask}
          onChooseResult={chooseSearchResult}
          onJumpToTurn={(turnId) => {
            searchOpenRef.current = false;
            setSearchOpen(false);
            openDestination("chat");
            window.requestAnimationFrame(() => {
              document.getElementById(`turn-${turnId}`)?.scrollIntoView?.({ block: "center" });
            });
          }}
        />
      </Suspense>
    );
  }

  function prepareProjectSwitcher(trigger: HTMLElement) {
    projectSwitcherOpenerRef.current = trigger;
    setProjectSwitcherQuery("");
    setProjectSwitcherView("list");
  }

  function toggleProjectSwitcher(trigger: HTMLElement) {
    prepareProjectSwitcher(trigger);
    setProjectSwitcherOpen((current) => !current);
  }

  function openProjectSwitcher(trigger: HTMLElement | null) {
    if (!trigger) return;
    prepareProjectSwitcher(trigger);
    setProjectSwitcherOpen(true);
  }

  function renderSidebar() {
    return (
      <SidebarView
        sidebarCollapsed={sidebarCollapsed}
        workPanelModal={workPanelModal}
        destination={destination}
        workspace={workspace}
        conversationActionBusy={conversationActionBusy}
        projectSwitcherBusy={projectSwitcherBusy}
        activeProjectId={activeProjectId}
        activeProjectName={activeProjectName}
        activeProjectPath={activeProjectPath}
        projectSwitcherOpen={projectSwitcherOpen}
        projectMenuOpen={projectMenuOpen}
        projectSwitcherTriggerRef={projectSwitcherTriggerRef}
        sidebarConversations={sidebarConversations}
        activeConversationId={activeConversationId}
        conversation={conversation}
        desktopRunStatuses={desktopRunStatuses}
        sessionMenuOpen={sessionMenuOpen}
        sidebarResizing={sidebarResizing}
        sidebarWidthMin={SIDEBAR_WIDTH_MIN}
        sidebarWidthMax={sidebarWidthMax}
        clampedSidebarWidth={clampSidebarWidth(sidebarWidth, sidebarWidthMax)}
        displaySessionTitle={displaySessionTitle}
        formatTime={formatTime}
        onOpenDestination={openDestination}
        onOpenQuickOpen={() => openQuickOpen()}
        onStartNewTask={startNewTask}
        onToggleSidebar={() => setSidebarCollapsedByUser((current) => !current)}
        onToggleProjectSwitcher={toggleProjectSwitcher}
        onToggleProjectMenu={() => setProjectMenuOpen((current) => !current)}
        onSwitchProjectFromMenu={() => {
          setProjectMenuOpen(false);
          openProjectSwitcher(projectSwitcherTriggerRef.current);
        }}
        onOpenProjectSettings={() => {
          setProjectMenuOpen(false);
          setSettingsSection("Projects");
          openDestination("settings");
        }}
        onSelectConversation={(id) => void selectConversation(id)}
        onToggleSessionMenu={(id) => setSessionMenuOpen((current) => (current === id ? null : id))}
        onCloseSessionMenu={() => setSessionMenuOpen(null)}
        onCloseProjectMenu={() => setProjectMenuOpen(false)}
        onInspectConversation={(id, tab) => void inspectConversation(id, tab)}
        onPointerDownResize={startSidebarResize}
        onPointerMoveResize={moveSidebarResize}
        onPointerUpResize={endSidebarResize}
        onPointerCancelResize={(pointerId) => {
          if (sidebarResizeRef.current?.pointerId === pointerId) finishSidebarResize(true);
        }}
        onLostPointerCaptureResize={() => {
          if (sidebarResizeRef.current) finishSidebarResize(true);
        }}
        onKeyDownResize={resizeSidebarWithKeyboard}
      />
    );
  }

  function renderConversation() {
    function renderTurnContent(turn: ConversationSnapshot["turns"][number]) {
      const parts = conversation?.parts.filter((part) => part.turn_id === turn.turn_id) ?? [];
      if (parts.length === 0) return <p>{turn.content || "…"}</p>;
      return (
        <div className="message-parts">
          {parts.map((part) => part.kind === "TEXT" ? (
            <p key={`${part.turn_id}-${part.part_index}`}>{part.content}</p>
          ) : (
            <div className="message-part-record" key={`${part.turn_id}-${part.part_index}`}>
              <span>{part.kind}</span>
              <code>{part.content}</code>
            </div>
          ))}
        </div>
      );
    }

    function renderSubagentActivity() {
      return (
        <SwarmBoardView
          subagentRunId={subagentRunId}
          subagentStatus={subagentStatus}
          subagentEvents={subagentEvents}
          subagentGraph={subagentGraph}
          onCancel={() => void cancelSubagents()}
        />
      );
    }

    const isHome = !activeConversationId || (!conversationLoading && !conversationError && !conversation?.turns.length);
    const selectedModelForComposer = findModelForConnectionAndId(
      availableModels,
      conversation?.conversation.connection_id ?? activeConnectionId,
      modelId,
    );
    const conversationModelReady = conversation
      ? availableModels.some(
        (item) => item.connection_id === conversation.conversation.connection_id && item.model_id === conversation.conversation.model_id,
      )
      : selectedModelForComposer !== null;
    const modelReady = connectionSaved && conversationModelReady;
    const imageInputReady = mode === "mock" || selectedModelForComposer?.supports_vision === true;
    const permissionLabels: Record<DesktopSettings["permission_mode"], string> = {
      "Ask every time": "Ask",
      "Accept edits": "Workspace",
      Auto: "Auto",
    };
    const permissionOptions = PERMISSION_OPTIONS;
    const contextTokenCount = conversationInspection?.context.token_count;
    const contextTokenBudget = conversationInspection?.context.token_budget;
    const contextReadout = contextUsage === "Used"
      ? `Estimated context tokens used: ${contextTokenCount ?? "—"}`
      : contextTokenBudget !== null && contextTokenBudget !== undefined && contextTokenCount !== null && contextTokenCount !== undefined
        ? `Estimated context tokens remaining: ${Math.max(0, contextTokenBudget - contextTokenCount)}`
        : "Context remaining unavailable";

    function renderModelControl() {
      if (!connectionSaved || availableModels.length === 0) {
        return (
          <button
            className="ct-model-button ct-model-unconfigured"
            type="button"
            onClick={() => { setSettingsSection("Models"); openDestination("settings"); }}
            title={!connectionSaved ? "Open Models to connect a provider" : "Open Models to load a verified model catalog"}
          >
            <Icon name="layers" size={14} />
            <span className="ct-model-label">{!connectionSaved ? "Connect provider" : "Load models"}</span>
            <Icon name="chevron-right" size={12} />
          </button>
        );
      }
      const modelOptions = availableModels.length > 0
        ? availableModels
        : [{
          connection_id: conversation?.conversation.connection_id ?? activeConnectionId ?? "preview",
          model_id: modelId,
          family: null,
          capabilities: [],
          context_limit: null,
          output_limit: null,
          source: "current",
          revision: 0,
          observed_at_ms: 0,
          reasoning_efforts: [],
          supports_vision: false,
          input_modalities: ["text"],
          max_image_inputs: null,
        } satisfies ModelDescriptor];
      const selectedModel = findModelForConnectionAndId(
        modelOptions,
        conversation?.conversation.connection_id ?? activeConnectionId,
        modelId,
      );
      const supportedThinking = reasoningChoices(selectedModel);
      const visibleThinkingMode = reasoningSelectionForModel(selectedModel, thinkingMode);
      const filteredModelOptions = modelOptions.filter((model) => model.model_id.toLocaleLowerCase().includes(composerModelQuery.trim().toLocaleLowerCase()));
      return (
        <div className="composer-menu-anchor ct-model-control">
          <button ref={composerModelTriggerRef} className={`ct-model-button ${composerMenuOpen === "model" ? "active" : ""}`} type="button" onClick={() => void openComposerModelMenu()} aria-haspopup="dialog" aria-expanded={composerMenuOpen === "model"} title={`${selectedModel ? modelId : "Choose model"} · ${reasoningLabel(visibleThinkingMode)}`}>
            <Icon name="layers" size={14} /><span className="ct-model-label">{selectedModel ? modelId : "Choose model"}</span><span className="ct-model-reasoning">{reasoningLabel(visibleThinkingMode)}</span><Icon name="chevron-down" size={12} />
          </button>
          {composerMenuOpen === "model" && <div className="composer-menu composer-model-menu composer-model-thinking-menu ct-model-menu" role="dialog" aria-label="Model and reasoning" onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              event.stopPropagation();
              setComposerMenuOpen(null);
              setComposerModelView("root");
              composerModelTriggerRef.current?.focus();
            }
          }}>
            {composerModelView === "root" ? <div className="composer-menu-root" role="menu" aria-label="Model and reasoning sections">
              <button className="composer-menu-entry" type="button" role="menuitem" onClick={() => setComposerModelView("model")}><Icon name="layers" size={14} /><span className="composer-menu-entry-label">Model</span><span className="composer-menu-entry-value" title={modelId}>{modelId}</span><Icon name="chevron-right" size={14} /></button>
              <button className="composer-menu-entry" type="button" role="menuitem" onClick={() => setComposerModelView("thinking")}><Icon name="cpu" size={14} /><span className="composer-menu-entry-label">Reasoning</span><span className="composer-menu-entry-value">{reasoningLabel(visibleThinkingMode)}</span><Icon name="chevron-right" size={14} /></button>
            </div> : <>
              <button className="composer-menu-back" type="button" onClick={() => setComposerModelView("root")}><Icon name="chevron-left" size={14} /><span>{composerModelView === "model" ? "Model" : "Reasoning"}</span></button>
              <div className="composer-menu-separator" role="separator" />
              {composerModelView === "model" ? <>
                <label className="composer-model-search"><Icon name="search" size={14} /><input value={composerModelQuery} onChange={(event) => setComposerModelQuery(event.target.value)} placeholder="Search models" aria-label="Search models" /></label>
                {filteredModelOptions.length > 0 ? <div className="composer-model-list" role="listbox" aria-label="Models">
                  {filteredModelOptions.map((model) => {
                    const selected = model.connection_id === (conversation?.conversation.connection_id ?? activeConnectionId)
                      && model.model_id === modelId;
                    const provider = connectedProviders.find((item) => item.connection_id === model.connection_id);
                    return <button key={`${model.connection_id}:${model.model_id}`} type="button" role="option" aria-selected={selected} className={selected ? "active" : ""} onClick={() => void switchConversationModel(model)}><span className="composer-model-option-main"><span className="truncate">{model.model_id}</span><span className="composer-model-option-meta meta-inline-list"><span>{provider?.provider_kind ?? model.family ?? "Provider model"}</span><span>{model.supports_vision ? "image" : "image unverified"}</span><span>{model.reasoning_efforts.length > 0 ? "reasoning" : "effort unverified"}</span></span></span>{selected && <Icon name="check" size={14} />}</button>;
                  })}
                </div> : <div className="composer-model-empty" role="status" aria-live="polite">No matching models</div>}
                <button className="composer-menu-secondary" type="button" onClick={() => { setComposerMenuOpen(null); setComposerModelView("root"); setDestination("settings"); setSettingsSection("Models"); }}>Configure model<Icon name="chevron-right" size={14} /></button>
              </> : <>
                <div className="composer-thinking-heading" id="composer-thinking-heading">Reasoning effort</div>
                <div className="composer-thinking-list" role="listbox" aria-labelledby="composer-thinking-heading">{supportedThinking.map((level) => <button key={level} className={`composer-plus-item ${visibleThinkingMode === level ? "active" : ""}`} type="button" role="option" aria-selected={visibleThinkingMode === level} onClick={() => { void setThinkingMode(level); void saveSettingsPatch({ thinking_default: level }); setComposerMenuOpen(null); setComposerModelView("root"); composerModelTriggerRef.current?.focus(); }}>{reasoningLabel(level)}{visibleThinkingMode === level && <Icon name="check" size={14} />}</button>)}</div>
              </>}
            </>}
          </div>}
        </div>
      );
    }

    function renderComposer(home: boolean) {
      const approvalPending = !home && (conversationInspection?.approvals.some(
        (approval) => approval.status === "REQUESTED" || approval.status === "AMBIGUOUS",
      ) ?? false);
      const composerConnectionId = conversation?.conversation.connection_id ?? activeConnectionId;
      const composerProvider = connectedProviders.find((item) => item.connection_id === composerConnectionId);
      const composerProviderLabel = composerProvider
        ? providerLabelForKind(composerProvider.provider_kind)
        : "selected provider";
      const taskQueue = queuedPromptsPaused ? queuedPrompts : queuedPrompts.filter((item) => item.conversationId === activeConversationId);
      return (
        <div className={home ? "home-composer-wrap" : "composer-wrap"}>
          {home && homeActionsOpen && <div className="home-actions-menu" role="menu" aria-label="Workspace actions"><button type="button" role="menuitem" disabled={!activeProjectId} onClick={() => { setHomeActionsOpen(false); setMessage("Summarize this workspace"); }}><Icon name="files" size={14} /><span>Summarize workspace</span></button><button type="button" role="menuitem" disabled={!activeProjectId} onClick={() => { setHomeActionsOpen(false); setMessage("Inspect the current project"); }}><Icon name="search" size={14} /><span>Inspect project</span></button></div>}
          {taskQueue.length > 0 && <div className={`task-queue ${queuedPromptsPaused ? "is-paused" : ""}`} role="region" aria-label="Queued task messages">
            {queuedPromptsPaused && <div className="task-queue-paused" role="status"><strong>Queue paused for review</strong><span>The previous task status is unavailable. These messages were not started; copy any you still need into a new task or clear the queue.</span></div>}
            {taskQueue.map((item, index) => <div className="task-queue-item" key={item.id}>
              <span className="task-queue-number">{index + 1}</span>
              <span className="task-queue-copy"><small>{item.conversationId === activeConversationId ? "This task" : conversations.find((conversation) => conversation.conversation_id === item.conversationId)?.title ?? "Another task"}</small>{item.message || "Image attachment"}</span>
              {taskQueue.length > 1 && <>
                <button type="button" disabled={index === 0} onClick={() => moveQueuedPrompt(item.id, -1)} aria-label="Move queued message up" title="Move up"><Icon name="arrow-up" size={14} /></button>
                <button type="button" disabled={index === taskQueue.length - 1} onClick={() => moveQueuedPrompt(item.id, 1)} aria-label="Move queued message down" title="Move down"><Icon name="chevron-down" size={14} /></button>
              </>}
              <button type="button" onClick={() => editQueuedPrompt(item.id)} aria-label="Edit queued message" title="Edit queued message"><Icon name="sliders" size={14} /></button>
              <button type="button" onClick={() => updateQueuedPrompts(runQueueRef.current.filter((queued) => queued.id !== item.id))} aria-label="Remove queued message" title="Remove from queue"><Icon name="close" size={14} /></button>
            </div>)}
            {queuedPromptsPaused ? <button className="task-queue-clear" type="button" onClick={() => updateQueuedPrompts([])}>Clear queued messages</button> : <p>Sent in order after the active task finishes.</p>}
          </div>}
          <div className={`composer-dock composer-dock-${home ? "home" : "docked"}`} data-composer-dock={home ? "home" : "docked"}>
            <div className="composer-stack">
              {composerAutocompleteMode && <ComposerAutocomplete mode={composerAutocompleteMode} items={composerSuggestions} highlight={composerAutocompleteHighlight} onHighlight={setComposerAutocompleteHighlight} onAccept={acceptComposerSuggestion} />}
              <div className="composer-shell">
                <input
                  ref={imageInputRef}
                  className="composer-image-input"
                  type="file"
                  accept="image/png,image/jpeg,image/gif,image/webp"
                  multiple
                  tabIndex={-1}
                  aria-hidden="true"
                  onChange={(event) => {
                    const files = Array.from(event.currentTarget.files ?? []);
                    event.currentTarget.value = "";
                    void addImageFiles(files);
                  }}
                />
                <ComposerInput
                  value={message}
                  placeholder={home && activeProjectName ? `Ask about ${activeProjectName}` : "Ask anything"}
                  disabled={conversationActionBusy || projectSwitcherBusy || conversationLoading || Boolean(conversationError) || !workspace}
                  enterToSend={enterToSend}
                  onChange={handleComposerChange}
                  onKeyDown={handleComposerKeyDown}
                  onImageFiles={(files) => void addImageFiles(files)}
                  onSubmit={() => void sendMessage()}
                />
                <ProviderContextDisclosure
                  active={mode === "live" && modelReady}
                  endpoint={composerProvider?.endpoint ?? null}
                  placement="composer"
                  providerLabel={composerProviderLabel}
                />
                {pendingImages.length > 0 && <div className="composer-attachments" role="group" aria-label="Attached images">
                  {pendingImages.map((image) => <div className="composer-attachment" key={image.id}>
                    <img className="composer-attachment-thumb" src={image.dataUrl} alt="" />
                    <span title={image.name}>{image.name}</span>
                    <button type="button" className="composer-attachment-remove" onClick={() => removePendingImage(image.id)} aria-label={"Remove " + image.name} title="Remove image"><Icon name="close" size={12} /></button>
                  </div>)}
                </div>}
                <div className="composer-toolbar">
                  <div className="composer-left">
                    <div className="composer-plus"><button className="icon-btn icon-btn-square composer-tool" type="button" onClick={() => imageInputRef.current?.click()} aria-label="Attach image" title={imageInputReady ? "Attach image" : "Choose an image-capable model first"} disabled={conversationActionBusy || projectSwitcherBusy || approvalPending || !imageInputReady}><Icon name="plus" size={16} /></button></div>
                    {modelReady ? <button className="icon-btn mode-chip composer-mode-chip" type="button" onClick={() => { if (mode === "mock" && pendingImages.length > 0 && !selectedModelForComposer?.supports_vision) { setError("Choose an image-capable model before enabling live mode with an image attached."); return; } setComposerMenuOpen(null); setMode(mode === "mock" ? "live" : "mock"); }} aria-label={`Execution mode · ${mode === "mock" ? "demo" : "live provider"}`} title={mode === "mock" ? "Demo · simulated replies. Switch to Live" : "Live provider · switch to Demo"}><span className="composer-mode-chip-face"><Icon name="terminal" size={14} /><span className="composer-mode-chip-label text-sm">{mode === "mock" ? "Demo" : "Live"}</span></span></button> : <span className="mode-chip composer-mode-chip composer-mode-chip-static" title="Demo uses simulated replies. Connect a provider to use a live model."><span className="composer-mode-chip-face"><Icon name="terminal" size={14} /><span className="composer-mode-chip-label text-sm">{mode === "mock" ? "Demo" : "Live unavailable"}</span></span></span>}
                    <div className="composer-menu-anchor composer-permission-anchor">
                      <button ref={composerPermissionTriggerRef} className={`icon-btn permission-chip ${composerMenuOpen === "permission" ? "active" : ""}`} type="button" onClick={() => setComposerMenuOpen((current) => current === "permission" ? null : "permission")} aria-haspopup="dialog" aria-expanded={composerMenuOpen === "permission"} aria-label={`Local access · ${permissionMode}`} title="Choose local access level"><Icon name="shield" size={14} /><span>{permissionLabels[permissionMode]}</span><Icon name="chevron-down" size={12} /></button>
                      {composerMenuOpen === "permission" && <div className="composer-menu composer-permission-menu" role="dialog" aria-label="Local access level" onKeyDown={(event) => {
                        if (event.key === "Escape") {
                          event.preventDefault();
                          event.stopPropagation();
                          setComposerMenuOpen(null);
                          composerPermissionTriggerRef.current?.focus();
                        }
                      }}>
                        <div className="composer-permission-heading" id="composer-permission-heading">Local access</div>
                        <div role="listbox" aria-labelledby="composer-permission-heading">
                          {permissionOptions.map((option) => <button key={option.value} type="button" role="option" aria-selected={option.value === permissionMode} className={option.value === permissionMode ? "active" : ""} onClick={() => { void saveSettingsPatch({ permission_mode: option.value as DesktopSettings["permission_mode"] }); setComposerMenuOpen(null); composerPermissionTriggerRef.current?.focus(); }}><span className="composer-permission-copy"><strong>{option.label}</strong><small>{option.description}</small></span>{option.value === permissionMode && <Icon name="check" size={14} />}</button>)}
                        </div>
                        <div className="composer-permission-note">Only the selected project is in scope. Destructive deletion is not available from the desktop host.</div>
                      </div>}
                    </div>
                    <div className="composer-model-slot">{renderModelControl()}</div>
                  </div>
                  <div className="composer-right">
                    <button className="icon-btn composer-tool composer-enhance-btn" type="button" onClick={() => conversation?.turns.length ? void runSubagents() : setHomeActionsOpen((current) => !current)} disabled={conversation?.turns.length ? mode !== "live" || conversationActionBusy || conversationLoading || approvalPending || !runtimeReady || !modelReady || !activeConversationId || !parallelWorkersEnabled : !activeProjectId || conversationActionBusy} aria-label={conversation?.turns.length ? "Run parallel workers" : "Workspace actions"} aria-expanded={conversation?.turns.length ? undefined : homeActionsOpen} title={conversation?.turns.length ? "Run parallel workers with your live model" : "Workspace actions"}><Icon name="workflow" size={16} /></button>
                    {activeDesktopRun && activeDesktopRun.status !== "WAITING_PERMISSION" && <button className="run-stop-button" type="button" onClick={() => void cancelDesktopRun(activeDesktopRun)} disabled={activeDesktopRun.status === "CANCELLING" || !activeDesktopRun.cancel_supported} aria-label={activeDesktopRun.status === "CANCELLING" ? "Stop requested" : "Stop active task"} title={activeDesktopRun.status === "CANCELLING" ? "Waiting for a safe stop point" : "Request a safe stop"}>{activeDesktopRun.status === "CANCELLING" ? "Stopping…" : "Stop"}</button>}
                    <button className="send-btn send-button" type="button" onClick={() => void sendMessage()} aria-label={imageProcessing ? "Preparing image" : activeDesktopRun ? "Queue message" : "Send message"} title={imageProcessing ? "Preparing image…" : activeDesktopRun ? "Queue after the active task" : "Send message"} aria-busy={imageProcessing} disabled={conversationActionBusy || projectSwitcherBusy || conversationLoading || Boolean(conversationError) || imageProcessing || (!message.trim() && pendingImages.length === 0) || !workspace}>{busy || subagentBusy ? <span className="send-loading" /> : <Icon name={activeDesktopRun ? "plus" : "arrow-up"} size={16} />}</button>
                  </div>
                </div>
              </div>
              <div className="composer-status" role="group" aria-label="Workspace environment">
                <button className="composer-under-action" type="button" onClick={(event) => toggleProjectSwitcher(event.currentTarget)} aria-haspopup="dialog" aria-expanded={projectSwitcherOpen}><Icon name="folder" size={14} /><span>{activeProjectName ?? "Choose project"}</span></button>
                <span className="composer-under-spacer" />
                {activeDesktopRun ? <span className="composer-working-status" role="status"><WorkingIndicator /><span>{taskStateLabel(activeDesktopRun.status)}</span></span> : busy || subagentBusy ? <span className="composer-working-status" role="status"><WorkingIndicator /><span>{subagentBusy ? "Workers starting" : "Starting task"}</span></span> : <span className="composer-runtime-state"><Icon name="server" size={12} /><span>{runtimeReady ? "Local" : "Opening runtime"}</span>{sourceSnapshot?.identity.branch && <span className="branch-status"><Icon name="branch" size={12} />{shortPath(sourceSnapshot.identity.branch, 24)}</span>}</span>}
              </div>
              {!home && mode === "mock" && <p className="composer-mode-note">Demo replies are simulated. Connect a provider for live AI.</p>}
            </div>
          </div>
        </div>
      );
    }

    const homeProjectName = activeProjectName;

    return (
      <section data-workbench-pane="work-surface" tabIndex={-1} className={`chat-view ${isHome ? "home-view" : "thread-view"}`} aria-label="Conversation" inert={workPanelModal}>
        {!isHome && (
          <header className={`conversation-topbar${sidebarCollapsed ? " ct-collapsed" : ""}${workPanelOpen ? " ct-work-panel-open" : ""}`} data-tauri-drag-region="true" role="toolbar" aria-label="Conversation">
            <div className="ct-left">
              <div className="ct-lead" aria-hidden={!sidebarCollapsed}>
                <button className="ct-icon-btn" type="button" tabIndex={sidebarCollapsed ? undefined : -1} onClick={() => setSidebarCollapsedByUser(false)} aria-label="Expand sidebar" title="Expand sidebar"><Icon name="sidebar" size={16} /></button>
              </div>
              <div className="ct-title-wrap" title={homeProjectName ? `${homeProjectName} · ${displayActiveTitle}` : displayActiveTitle}>
                <span className="ct-title">{topbarTitle}</span>
                {activeConversationId && <span className={`task-state-badge state-${String(selectedTaskState).toLowerCase()}`} role="status">{taskStateLabel(selectedTaskState)}</span>}
              </div>
            </div>
            <div className="ct-right">
              <div className="ct-actions">
                {homeProjectName && <span className="ct-project-label" title={homeProjectName}><Icon name="folder" size={12} />{homeProjectName}</span>}
                <Suspense fallback={null}>
                  <CockpitTelemetryPill
                    usage={lastPromptCacheUsage}
                    cacheEconomics={lastCacheEconomics ?? conversationInspection?.context.cache_economics ?? null}
                    rateLimit={lastRateLimit ?? conversationInspection?.context.rate_limit ?? null}
                    contextTokens={conversationInspection?.context.token_count ?? null}
                    contextBudget={conversationInspection?.context.token_budget ?? null}
                    onOpenContextTab={() => {
                      setWorkTab("context");
                      setWorkPanelOpen(true);
                    }}
                  />
                </Suspense>
                <button className="ct-detail-button" type="button" onClick={() => { setWorkTab("context"); setWorkPanelOpen((current) => !current); }} aria-expanded={workPanelOpen} title={activeProjectName ? "Show project details" : "Show chat details"}><Icon name="panel" size={14} /><span>Details</span></button>
                <button className="ct-icon-btn" type="button" onClick={startNewTask} disabled={!workspace || conversationActionBusy || projectSwitcherBusy} aria-label="New chat" title="New chat"><Icon name="new-chat" size={16} /></button>
                <button className="ct-icon-btn" type="button" onClick={() => openQuickOpen()} aria-label="Search" title="Search"><Icon name="search" size={16} /></button>
              </div>
            </div>
          </header>
        )}
        {error && <div className="error" role="alert"><span className="error-mark">!</span>{error}</div>}
        {isHome ? (
            <div className="home-main-content">
              {sidebarCollapsed && <button className="home-collapsed-nav no-drag" type="button" onClick={() => setSidebarCollapsedByUser(false)} aria-label="Open navigation" title="Open navigation"><AegisBrandLogo /><Icon name="sidebar" size={14} /></button>}
              <div className="home-scroll">
              <div className="home-stack-inner">
                <div className="empty-hero">
                  <h1>What are you working on?</h1>
                  <p>Describe a task. AEGIS keeps its progress, project files, approvals, and reviewable changes close at hand.</p>
                </div>
                {renderComposer(true)}
                <div className="home-footer-bar">
                  <div className="home-readiness"><Icon name={modelReady ? "check" : "info"} size={14} /><span>{modelReady ? "Live model ready." : "Demo replies are simulated."}</span></div>
                  <div className="home-quick-actions" role="group" aria-label="Getting started">
                    <button className="home-quick-action" type="button" onClick={(event) => { if (activeProjectId) { setWorkTab("files"); setWorkPanelOpen(true); } else toggleProjectSwitcher(event.currentTarget); }}><Icon name="folder" size={14} /><span>{activeProjectId ? "Browse project" : "Open a project"}</span></button>
                    <button className="home-quick-action" type="button" onClick={() => { setSettingsSection("Models"); openDestination("settings"); }}><Icon name="layers" size={14} /><span>{modelReady ? "Manage models" : "Connect a model"}</span></button>
                    <button className="home-quick-action" type="button" onClick={() => openDestination("plugins")}><Icon name="utilities" size={14} /><span>Explore utilities</span></button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <>
            <div className="chat-scroll thread-surface" tabIndex={0} role="region" aria-label="Conversation messages">
              <div className="chat-column">
                {conversationLoading && <div className="panel-empty-state" role="status"><h3>Opening conversation</h3><p>Loading messages and their context.</p></div>}
                {conversationError && <div className="panel-empty-state" role="alert"><h3>Unable to open this chat</h3><p>{conversationError}</p><button className="settings-secondary" type="button" onClick={() => activeConversationId && void loadConversation(activeConversationId)}><Icon name="refresh" size={14} />Try again</button></div>}
                {conversation && <div className="chat-intro"><div className="intro-mark"><Icon name="cpu" size={18} /></div><div><strong>{mode === "mock" ? "Demo conversation" : "Live conversation"}</strong><span className="meta-inline-list"><span>{mode === "mock" ? "Replies are simulated" : "Using your provider"}</span><span>{conversationInspection?.context.item_count ?? 0} context items</span><span>{contextReadout}</span></span></div><span className="context-chip">{runtimeReady ? "Local" : "Opening"}</span></div>}
                {conversation && selectedTaskState === "INTERRUPTED" && <div className="task-interrupted-banner" role="status"><div><strong>This task was interrupted.</strong><span>Its previous run is no longer active. Start a new task with the last user message to continue.</span></div><button className="settings-secondary" type="button" onClick={() => { const previousMessage = [...conversation.turns].reverse().find((turn) => turn.role === "user")?.content ?? ""; startNewTask(); setMessage(previousMessage); }}><Icon name="plus" size={14} />Start a new task</button></div>}
                {renderSubagentActivity()}
                {subagentResult && <article className="subagent-result" aria-label="Subagent run result"><div className="subagent-result-header"><div><span className="eyebrow">Parallel run</span><strong>{subagentResult.status}</strong></div><span className="status-chip"><i /> {subagentResult.child_results.length} workers</span></div><p>{subagentResult.root_output}</p><div className="subagent-workers">{subagentResult.child_results.map((worker) => <span className={`worker-chip ${worker.status.toLowerCase()}`} key={`${worker.task_id}-${worker.packet_hash}`}><i />Worker {worker.task_id} · {worker.status}</span>)}</div><small>Graph {shortPath(subagentResult.graph_hash, 18)} · {subagentResult.graph_authority}</small></article>}
                {reconciliationNotice && <p className="approval-reconciliation-feedback" role="status">{reconciliationNotice}</p>}
                {conversationInspection?.approvals.map((approval) => <article className="approval-card" key={approval.approval_id} aria-label={approval.status === "AMBIGUOUS" ? "External action outcome unclear" : "Approval required"}>
                  <div><span className="eyebrow">Review required</span><strong>{escapeBidirectionalControls(approval.tool_name)}</strong></div>
                  <span className="status-chip warning"><i />{approval.status}</span>
                  <p>{approval.status === "AMBIGUOUS"
                    ? "The previous session ended before the result was confirmed. The action may or may not have happened; AEGIS will not run it again automatically."
                    : "This action is paused. Review the safe argument preview, then approve this call once or decline it."}</p>
                  {approval.argument_preview.length > 0 && <div className="approval-arguments" role="region" aria-label="Safe argument preview">
                    {approval.argument_preview.map((item, index) => <div key={`${item.key}-${index}`}><code>{escapeBidirectionalControls(item.key)}</code><span dir="auto">{escapeBidirectionalControls(item.value)}</span></div>)}
                  </div>}
                  <small className="meta-inline-list"><span>Effect {approval.effect_class.replaceAll("_", " ")}</span><span>{approval.argument_keys.length} argument keys</span><span>sensitive values hidden</span></small>
                  {approval.can_resolve && <div className="approval-actions">
                    <button type="button" className="approval-decline" disabled={busy || approvalBusyId !== null} onClick={() => void resolveToolApproval(approval.approval_id, "deny")}>Decline</button>
                    <button type="button" className="approval-approve" disabled={busy || approvalBusyId !== null} onClick={() => void resolveToolApproval(approval.approval_id, "approve")}>{approvalBusyId === approval.approval_id ? "Working…" : "Run once"}</button>
                  </div>}
                  {approval.status === "AMBIGUOUS" && <AmbiguousToolCallReconciliation
                    canReconcile={approval.can_reconcile}
                    busy={busy || approvalBusyId !== null}
                    onReconcile={() => void reconcileAmbiguousToolCall(approval.approval_id)}
                  />}
                  {!approval.can_resolve && approval.status !== "AMBIGUOUS" && <small>This request is no longer actionable in the current session. Refresh the conversation before continuing.</small>}
                </article>)}
                {conversation?.turns.map((turn) => (
                  <article className={`message-row ${turn.role}`} id={`turn-${turn.turn_id}`} key={turn.turn_id}>
                    <div className="message-avatar">{turn.role === "user" ? "Y" : "A"}</div>
                    <div className="message-content"><div className="message-meta"><strong>{turn.role === "user" ? "You" : "AEGIS"}</strong><span>r{turn.revision}</span></div>{renderTurnContent(turn)}</div>
                  </article>
                ))}
                {activeConversationId && liveConversationStore.streamingTextByConversation[activeConversationId] && (
                  <article className="message-row assistant streaming" aria-live="polite">
                    <div className="message-avatar">A</div>
                    <div className="message-content">
                      <div className="message-meta"><strong>AEGIS</strong><span>streaming</span></div>
                      <div className="message-parts"><p>{liveConversationStore.streamingTextByConversation[activeConversationId]}</p></div>
                    </div>
                  </article>
                )}
              </div>
            </div>
            {renderComposer(false)}
          </>
        )}
      </section>
    );
  }

  function renderWorkPanel() {
    return (
      <WorkPanelView
        workPanelRef={workPanelRef}
        searchRef={searchRef}
        workPanelModal={workPanelModal}
        workPanelResizing={workPanelResizing}
        workPanelWidth={workPanelWidth}
        workPanelWidthMin={WORK_PANEL_WIDTH_MIN}
        workPanelWidthMax={workPanelWidthMax}
        workbenchV2Enabled={workbenchV2Enabled}
        workTab={workTab}
        activeProjectId={activeProjectId}
        graphLoading={graphLoading}
        graphError={graphError}
        sourceSnapshot={sourceSnapshot}
        filteredFiles={filteredFiles}
        fileFilter={fileFilter}
        selectedFile={selectedFile}
        selectedFileContent={selectedFileContent}
        fileReadError={fileReadError}
        fileOpenNotice={fileOpenNotice}
        workspaceChanges={workspaceChanges}
        changesError={changesError}
        selectedChangePath={selectedChangePath}
        selectedChangeDiff={selectedChangeDiff}
        workspaceGraph={workspaceGraph}
        conversation={conversation}
        conversationInspection={conversationInspection}
        conversationLoading={conversationLoading}
        conversationError={conversationError}
        activeConversationId={activeConversationId}
        selectedTaskState={selectedTaskState}
        activityItems={activityItems}
        lastPromptCacheUsage={lastPromptCacheUsage}
        lastCacheEconomics={lastCacheEconomics}
        lastRateLimit={lastRateLimit}
        nativeWindowAvailable={hasNativeWindow()}
        shortPath={shortPath}
        onSetWorkTab={setWorkTab}
        onClosePanel={() => setWorkPanelOpen(false)}
        onToggleProjectSwitcher={toggleProjectSwitcher}
        onReloadGraph={(force, reset) => void loadWorkspaceGraph(Boolean(force), Boolean(reset))}
        onFileFilterChange={setFileFilter}
        onSelectFile={setSelectedFile}
        onOpenSelectedExternal={() => void openSelectedFileExternally()}
        onRefreshChanges={() => {
          setWorkspaceChanges(null);
          setChangesRefreshKey((current) => current + 1);
        }}
        onSelectChangePath={setSelectedChangePath}
        onLoadMemoriesForFile={loadMemoriesForFile}
        onLoadFileMemoryRelations={loadFileMemoryRelations}
        onLinkMemoryToFile={linkMemoryToFile}
        onUnlinkFileMemoryRelation={unlinkFileMemoryRelation}
        onPointerDownResize={startWorkPanelResize}
        onPointerMoveResize={moveWorkPanelResize}
        onPointerUpResize={endWorkPanelResize}
        onPointerCancelResize={(pointerId) => {
          if (workPanelResizeRef.current?.pointerId === pointerId) finishWorkPanelResize(true);
        }}
        onLostPointerCaptureResize={() => {
          if (workPanelResizeRef.current) finishWorkPanelResize(true);
        }}
        onKeyDownResize={resizeWorkPanelWithKeyboard}
      />
    );
  }

  function renderSettingsLazy() {
    return (
      <SettingsShell
        settingsSection={settingsSection}
        settingsQuery={settingsQuery}
        onOpenDestination={openDestination}
        onSelectSection={setSettingsSection}
        onQueryChange={setSettingsQuery}
      >
        <Suspense fallback={<div className="panel-empty-state" role="status">Loading settings…</div>}>
          <SettingsView
            settingsSection={settingsSection}
          settingsQuery={settingsQuery}
          theme={theme}
          fontSizePreset={fontSizePreset}
          workbenchV2Enabled={workbenchV2Enabled}
          enterToSend={enterToSend}
          thinkingMode={thinkingMode}
          contextUsage={contextUsage}
          permissionMode={permissionMode}
          instructionsDraft={instructionsDraft}
          instructionsNotice={instructionsNotice}
          capabilityQuery={capabilityQuery}
          capabilityNotice={capabilityNotice}
          parallelWorkersEnabled={parallelWorkersEnabled}
          projectSort={projectSort}
          projectFilter={projectFilter}
          projects={projects}
          activeProjectId={activeProjectId}
          activeConnectionId={activeConnectionId}
          sidebarConversationsCount={sidebarConversations.length}
          availableModels={availableModels}
          modelCatalogState={modelCatalogState}
          connectedProviders={connectedProviders}
          disconnectConfirmationId={disconnectConfirmationId}
          selectedProviderKind={selectedProviderKind}
          selectedProvider={selectedProvider}
          providerChoices={providerChoices}
          customProviderEndpoint={customProviderEndpoint}
          selectedAuthFlowMode={selectedAuthFlowMode}
          oauthClientIdDraft={oauthClientIdDraft}
          apiKeyDraft={apiKeyDraft}
          connectionBusy={connectionBusy}
          connectionNotice={connectionNotice}
          connectionSaved={connectionSaved}
          acpAgents={acpAgents}
          conversation={conversation}
          modelId={modelId}
          busy={busy}
          subagentBusy={subagentBusy}
          approvalBusyId={approvalBusyId}
          activeDesktopRun={activeDesktopRun}
          runtimeReady={runtimeReady}
          previewMode={previewMode}
          projectSwitcherOpen={projectSwitcherOpen}
          projectSwitcherBusy={projectSwitcherBusy}
          projectSwitchBlocked={projectSwitchBlocked}
          sourceSnapshot={sourceSnapshot}
          workspace={workspace}
          extensionCatalog={extensionCatalog}
          extensionBusy={extensionBusy}
          extensionNotice={extensionNotice}
          skillLoadBusy={skillLoadBusy}
          selectedSkill={selectedSkill}
          capabilityState={capabilityState}
          mcpCatalog={mcpCatalog}
          mcpRegistryQuery={mcpRegistryQuery}
          mcpRegistryResults={mcpRegistryResults}
          mcpRegistrySelection={mcpRegistrySelection}
          mcpRegistryChoice={mcpRegistryChoice}
          mcpRegistryHints={mcpRegistryHints}
          mcpRegistryEnvironmentVariables={mcpRegistryEnvironmentVariables}
          mcpRegistryEnvironmentValues={mcpRegistryEnvironmentValues}
          mcpRegistryBusy={mcpRegistryBusy}
          mcpDrafts={mcpDrafts}
          mcpImportedSetupDrafts={mcpImportedSetupDrafts}
          mcpActivationBusy={mcpActivationBusy}
          mcpTestBusy={mcpTestBusy}
          mcpTestResults={mcpTestResults}
          mcpAutoRunReadOnly={mcpAutoRunReadOnly}
          mcpPromptCatalogs={mcpPromptCatalogs}
          mcpPromptArguments={mcpPromptArguments}
          mcpPromptResults={mcpPromptResults}
          mcpPromptsBusy={mcpPromptsBusy}
          mcpSkillCatalogs={mcpSkillCatalogs}
          mcpSkillsBusy={mcpSkillsBusy}
          mcpSkillBusyId={mcpSkillBusyId}
          mcpAddOpen={mcpAddOpen}
          mcpNewId={mcpNewId}
          mcpNewDescription={mcpNewDescription}
          mcpNewTransport={mcpNewTransport}
          importNotice={importNotice}
          onOpenDestination={openDestination}
          onSelectSection={setSettingsSection}
          onQueryChange={setSettingsQuery}
          onSaveSettingsPatch={saveSettingsPatch}
          onSetWorkbenchV2Enabled={setWorkbenchV2Enabled}
          onCloseCommandPalette={() => setCommandPaletteOpen(false)}
          onSetWorkTab={setWorkTab}
          onSetWorkPanelOpen={setWorkPanelOpen}
          onInstructionsDraftChange={setInstructionsDraft}
          onInstructionsNoticeChange={setInstructionsNotice}
          onCapabilityQueryChange={setCapabilityQuery}
          onCapabilityNoticeChange={setCapabilityNotice}
          onProjectSortChange={setProjectSort}
          onProjectFilterChange={setProjectFilter}
          onOpenWorkspacePicker={openWorkspacePicker}
          onToggleProjectSwitcher={toggleProjectSwitcher}
          onSwitchWorkspace={switchWorkspace}
          onRemoveProject={removeProject}
          onSetSelectedProviderKind={setSelectedProviderKind}
          onSetCustomProviderEndpoint={setCustomProviderEndpoint}
          onSetSelectedAuthFlowMode={setSelectedAuthFlowMode}
          onSetOauthClientIdDraft={setOauthClientIdDraft}
          onSetApiKeyDraft={setApiKeyDraft}
          onSetConnectionNotice={setConnectionNotice}
          onConnectApiKey={connectApiKey}
          onDisconnectProvider={disconnectProvider}
          onSetDisconnectConfirmationId={setDisconnectConfirmationId}
          onRefreshModelCatalog={refreshModelCatalog}
          onSwitchConversationModel={async (model) => {
            await switchConversationModel(model);
          }}
          onImportSkillFolder={importSkillFolder}
          onLoadExtensionCatalog={loadExtensionCatalog}
          onSetCapabilityActivation={setCapabilityActivation}
          onSetSelectedSkill={setSelectedSkill}
          onLoadSkillBody={loadSkillBody}
          onLoadMcpCatalog={loadMcpCatalog}
          onSetMcpRegistryQuery={setMcpRegistryQuery}
          onSetMcpRegistryResults={setMcpRegistryResults}
          onSearchMcpRegistry={searchMcpRegistry}
          onPrepareMcpRegistryEntry={prepareMcpRegistryEntry}
          onSetMcpRegistrySelection={setMcpRegistrySelection}
          onSetMcpRegistryChoice={setMcpRegistryChoice}
          onSetMcpAddOpen={setMcpAddOpen}
          onSetMcpNewTransport={setMcpNewTransport}
          onSetMcpNewId={setMcpNewId}
          onSetMcpNewDescription={setMcpNewDescription}
          onAddMcpMetadata={addMcpMetadata}
          onUpdateMcpDraft={updateMcpDraft}
          onSetMcpRegistryEnvironmentValue={(serverId, name, value) => {
            setMcpRegistryEnvironmentValues((current) => ({
              ...current,
              [serverId]: { ...(current[serverId] ?? {}), [name]: value },
            }));
            clearMcpTest(serverId);
          }}
          onTestMcpConnection={testMcpConnection}
          onActivateMcp={activateMcp}
          onDeactivateMcp={deactivateMcp}
          onSetMcpAutoRunTool={setMcpAutoRunTool}
          onLoadMcpPrompts={loadMcpPrompts}
          onSetMcpPromptArgument={(serverId, promptName, argName, value) => {
            setMcpPromptArguments((current) => ({
              ...current,
              [serverId]: {
                ...(current[serverId] ?? {}),
                [promptName]: { ...(current[serverId]?.[promptName] ?? {}), [argName]: value },
              },
            }));
            setMcpPromptResults((current) => {
              const serverResults = { ...(current[serverId] ?? {}) };
              delete serverResults[promptName];
              return { ...current, [serverId]: serverResults };
            });
          }}
          onRenderMcpPrompt={renderMcpPrompt}
          onInsertMcpPrompt={insertMcpPrompt}
          onLoadMcpSkills={loadMcpSkills}
          onSetMcpSkillState={setMcpSkillState}
          onSetImportNotice={setImportNotice}
        />
        </Suspense>
      </SettingsShell>
    );
  }

  function renderExtensions() {
    return (
      <Suspense fallback={<div className="panel-empty-state" role="status">Loading utilities…</div>}>
        <ExtensionsView
          sidebarCollapsed={sidebarCollapsed}
          runtimeReady={runtimeReady}
          connectionSaved={connectionSaved}
          activeProjectId={activeProjectId}
          availableModels={availableModels}
          activeConnectionId={activeConnectionId}
          modelId={modelId}
          workspaceGraphPresent={Boolean(workspaceGraph)}
          sourceSnapshotPresent={Boolean(sourceSnapshot)}
          workspaceOpen={Boolean(workspace?.open)}
          parallelWorkersEnabled={parallelWorkersEnabled}
          extensionCatalog={extensionCatalog}
          mcpCatalog={mcpCatalog}
          capabilityState={capabilityState}
          extensionQuery={extensionQuery}
          extensionNotice={extensionNotice}
          extensionBusy={extensionBusy}
          selectedSkill={selectedSkill}
          selectedSkillBody={selectedSkillBody}
          nativeWindowAvailable={hasNativeWindow()}
          onExpandSidebar={() => setSidebarCollapsedByUser(false)}
          onImportCapabilityPack={(source) => void importCapabilityPack(source)}
          onImportSkillFolder={() => void importSkillFolder()}
          onScanExtensionCatalog={() => void loadExtensionCatalog()}
          onQueryChange={setExtensionQuery}
          onOpenSettingsSection={(section) => {
            setSettingsSection(section);
            openDestination("settings");
          }}
          onOpenChat={(opts) => {
            openDestination("chat");
            if (opts?.openMapPanel) {
              setWorkTab("map");
              setWorkPanelOpen(true);
            }
          }}
          onShowDetails={(title, target) => {
            setSelectedSkill(title);
            setSelectedSkillBody(null);
            if (target === "skill") void loadSkillBody(title);
          }}
          onClearDetails={() => {
            setSelectedSkill(null);
            setSelectedSkillBody(null);
          }}
          onSetCapabilityActivation={(kind, id, descriptorHash, enabled, approved) =>
            void setCapabilityActivation(kind, id, descriptorHash, enabled, approved)
          }
        />
      </Suspense>
    );
  }

  const shellSidebarWidth = clampSidebarWidth(sidebarWidth, sidebarWidthMax);
  const shellStyle = { "--aegis-sidebar-width": `${shellSidebarWidth}px`, "--work-width": `${workPanelWidth}px` } as CSSProperties;
  return <div style={shellStyle} className={`app-frame ${destination !== "chat" ? "destination-frame" : ""} ${destination === "settings" ? "settings-frame" : ""} ${sidebarCollapsed ? "sidebar-is-collapsed" : ""} ${workPanelOpen && destination === "chat" ? "work-panel-open" : ""}`}>
    {destination !== "settings" && !sidebarCollapsed && renderSidebar()}
    {projectSwitcherOpen && (
      <Suspense fallback={null}>
        <ProjectSwitcherPopover
          open={projectSwitcherOpen}
          view={projectSwitcherView}
          query={projectSwitcherQuery}
          cloneUrl={projectCloneUrl}
          busy={projectSwitcherBusy}
          switchBlocked={projectSwitchBlocked}
          projects={projects}
          activeProjectId={activeProjectId}
          activeProjectPath={activeProjectPath}
          activeProjectName={activeProjectName}
          anchorRef={projectSwitcherOpenerRef}
          inputRef={projectSwitcherInputRef}
          shortPath={shortPath}
          onOpenChange={(nextOpen) => {
            setProjectSwitcherOpen(nextOpen);
            if (!nextOpen) setProjectSwitcherView("list");
          }}
          onViewChange={setProjectSwitcherView}
          onQueryChange={setProjectSwitcherQuery}
          onCloneUrlChange={setProjectCloneUrl}
          onSwitchWorkspace={(path) => void switchWorkspace(path)}
          onCloneWorkspace={() => void cloneWorkspace()}
          onOpenWorkspacePicker={() => void openWorkspacePicker()}
        />
      </Suspense>
    )}
    {destination === "chat" ? <>{renderConversation()}{workPanelOpen && renderWorkPanel()}{!workPanelOpen && !activeConversationId && <button className="app-work-panel-toggle no-drag" type="button" onClick={() => setWorkPanelOpen(true)} aria-label="Open project details" aria-expanded={false} title="Open project details"><Icon name="panel" size={16} /></button>}</> : destination === "settings" ? renderSettingsLazy() : renderExtensions()}
    {renderCommandPalette()}
    {renderSearchOverlay()}
  </div>;
}
