import { lazy, Suspense, useEffect, useRef, useState, type ReactNode } from "react";
import type {
  AcpAgentDescriptor,
  AuthFlowSpec,
  CapabilityStateResult,
  ConnectionRecord,
  ConversationSnapshot,
  DesktopRunStatus,
  DesktopSettings,
  ExtensionCatalogResult,
  McpCatalogResult,
  McpPromptDescriptor,
  McpPromptResult,
  McpRegistryEnvironmentVariable,
  McpRegistrySearchResult,
  McpRegistryServer,
  McpServerSummary,
  McpSkillSummary,
  McpSkillsListResult,
  McpTestResult,
  ModelCatalogState,
  ModelDescriptor,
  ProjectRecord,
  ProviderChoice,
  SourceSnapshot,
  WorkspaceSnapshot,
} from "../protocol";
import { workbenchCommands } from "../command_registry.js";
import ProviderContextDisclosure, { providerDestinationHost } from "../ProviderContextDisclosure";
import { findModelForConnectionAndId } from "../model_selection.js";
import { findMcpRegistrySetupOption, getMcpRegistrySetupOptions } from "../mcp_registry_selection.js";
import { MODE_B_BADGE_META } from "../cockpit_control_plane";
import {
  PERMISSION_OPTIONS,
  SHORTCUT_DESCRIPTIONS,
  UI_LOCALE_EN,
  emptyMcpDraft,
  formatTime,
  hasNativeWindow,
  isMacOS,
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
  type SettingsSelectOption,
  type Theme,
  type ThinkingMode,
  type WorkTab,
} from "../workbench_helpers";
const AcpAgentsSection = lazy(() => import("./AcpAgentsSection").then((m) => ({ default: m.AcpAgentsSection })));
const ProviderAuthFlowsPanel = lazy(() => import("./AcpAgentsSection").then((m) => ({ default: m.ProviderAuthFlowsPanel })));
import { Icon } from "./DesktopIcon";

function SettingsSelect({
  value,
  options,
  onChange,
  ariaLabel,
}: {
  value: string;
  options: SettingsSelectOption[];
  onChange: (value: string) => void;
  ariaLabel: string;
}) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const anchorRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const selectedIndex = Math.max(0, options.findIndex((option) => option.value === value));
  const selected = options[selectedIndex];

  useEffect(() => {
    if (!open) return;
    setActiveIndex(selectedIndex);
    optionRefs.current[selectedIndex]?.focus();
    const onPointerDown = (event: PointerEvent) => {
      if (!anchorRef.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      } else if (event.key === "Tab") {
        setOpen(false);
      }
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, selectedIndex]);

  return (
    <div className="settings-select-anchor" ref={anchorRef}>
      <button
        ref={triggerRef}
        className="aegis-settings-select-value"
        type="button"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        onKeyDown={(event) => {
          if (!open && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
            event.preventDefault();
            setOpen(true);
          }
        }}
        onClick={() => setOpen((current) => !current)}
      >
        <span>{selected?.label ?? value}</span>
        <Icon name="chevron-down" size={14} />
      </button>
      {open && (
        <div
          className="settings-select-menu"
          role="listbox"
          aria-label={ariaLabel}
          onKeyDown={(event) => {
            if (options.length === 0) return;
            let nextIndex: number | null = null;
            if (event.key === "ArrowDown") nextIndex = Math.min(options.length - 1, activeIndex + 1);
            else if (event.key === "ArrowUp") nextIndex = Math.max(0, activeIndex - 1);
            else if (event.key === "Home") nextIndex = 0;
            else if (event.key === "End") nextIndex = options.length - 1;
            if (nextIndex !== null) {
              event.preventDefault();
              setActiveIndex(nextIndex);
              optionRefs.current[nextIndex]?.focus();
            }
          }}
        >
          {options.map((option, index) => (
            <button
              ref={(element) => {
                optionRefs.current[index] = element;
              }}
              key={option.value}
              type="button"
              role="option"
              tabIndex={activeIndex === index ? 0 : -1}
              aria-selected={option.value === value}
              className={option.value === value ? "active" : ""}
              onClick={() => {
                onChange(option.value);
                setOpen(false);
                triggerRef.current?.focus();
              }}
            >
              <span className="settings-select-option-copy">
                <strong>{option.label}</strong>
                {option.description && <small>{option.description}</small>}
              </span>
              {option.value === value && <Icon name="check" size={14} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export type SettingsViewProps = {
  settingsSection: string;
  settingsQuery: string;
  theme: Theme;
  fontSizePreset: FontSizePreset;
  workbenchV2Enabled: boolean;
  enterToSend: boolean;
  thinkingMode: ThinkingMode;
  contextUsage: "Remaining" | "Used";
  permissionMode: DesktopSettings["permission_mode"];
  instructionsDraft: string;
  instructionsNotice: string | null;
  capabilityQuery: string;
  capabilityNotice: string | null;
  parallelWorkersEnabled: boolean;
  projectSort: ProjectSort;
  projectFilter: string;
  projects: ProjectRecord[];
  activeProjectId: string | null;
  activeConnectionId: string | null;
  sidebarConversationsCount: number;
  availableModels: ModelDescriptor[];
  modelCatalogState: ModelCatalogState;
  connectedProviders: ConnectionRecord[];
  disconnectConfirmationId: string | null;
  selectedProviderKind: string;
  selectedProvider: ProviderChoice | null;
  providerChoices: ProviderChoice[];
  customProviderEndpoint: string;
  selectedAuthFlowMode: AuthFlowSpec["mode"];
  oauthClientIdDraft: string;
  apiKeyDraft: string;
  connectionBusy: "connect" | "disconnect" | null;
  connectionNotice: string | null;
  connectionSaved: boolean;
  acpAgents: AcpAgentDescriptor[];
  conversation: ConversationSnapshot | null;
  modelId: string;
  busy: boolean;
  subagentBusy: boolean;
  approvalBusyId: string | null;
  activeDesktopRun: DesktopRunStatus | null;
  runtimeReady: boolean;
  previewMode: boolean;
  projectSwitcherOpen: boolean;
  projectSwitcherBusy: boolean;
  projectSwitchBlocked: boolean;
  sourceSnapshot: SourceSnapshot | null;
  workspace: WorkspaceSnapshot | null;
  extensionCatalog: ExtensionCatalogResult | null;
  extensionBusy: boolean;
  extensionNotice: string | null;
  skillLoadBusy: boolean;
  selectedSkill: string | null;
  capabilityState: CapabilityStateResult | null;
  mcpCatalog: McpCatalogResult | null;
  mcpRegistryQuery: string;
  mcpRegistryResults: McpRegistrySearchResult | null;
  mcpRegistrySelection: McpRegistryServer | null;
  mcpRegistryChoice: string;
  mcpRegistryHints: Record<string, string>;
  mcpRegistryEnvironmentVariables: Record<string, McpRegistryEnvironmentVariable[]>;
  mcpRegistryEnvironmentValues: Record<string, Record<string, string>>;
  mcpRegistryBusy: boolean;
  mcpDrafts: Record<string, McpDraft>;
  mcpImportedSetupDrafts: Record<string, boolean>;
  mcpActivationBusy: string | null;
  mcpTestBusy: string | null;
  mcpTestResults: Record<string, McpTestResult>;
  mcpAutoRunReadOnly: Record<string, Record<string, boolean>>;
  mcpPromptCatalogs: Record<string, { prompts: McpPromptDescriptor[] }>;
  mcpPromptArguments: Record<string, Record<string, Record<string, string>>>;
  mcpPromptResults: Record<string, Record<string, McpPromptResult>>;
  mcpPromptsBusy: string | null;
  mcpSkillCatalogs: Record<string, McpSkillsListResult>;
  mcpSkillsBusy: string | null;
  mcpSkillBusyId: string | null;
  mcpAddOpen: boolean;
  mcpNewId: string;
  mcpNewDescription: string;
  mcpNewTransport: "stdio" | "streamable-http";
  importNotice: string | null;
  onOpenDestination: (next: Destination) => void;
  onSelectSection: (section: string) => void;
  onQueryChange: (query: string) => void;
  onSaveSettingsPatch: (patch: Partial<DesktopSettings>, onSaved?: () => void) => Promise<void>;
  onSetWorkbenchV2Enabled: (enabled: boolean) => void;
  onCloseCommandPalette: () => void;
  onSetWorkTab: (tab: WorkTab) => void;
  onSetWorkPanelOpen: (open: boolean) => void;
  onInstructionsDraftChange: (value: string) => void;
  onInstructionsNoticeChange: (notice: string | null) => void;
  onCapabilityQueryChange: (value: string) => void;
  onCapabilityNoticeChange: (notice: string | null) => void;
  onProjectSortChange: (sort: ProjectSort) => void;
  onProjectFilterChange: (value: string) => void;
  onOpenWorkspacePicker: () => Promise<void>;
  onToggleProjectSwitcher: (trigger: HTMLElement) => void;
  onSwitchWorkspace: (path: string) => Promise<void>;
  onRemoveProject: (projectId: string) => Promise<void>;
  onSetSelectedProviderKind: (kind: string) => void;
  onSetCustomProviderEndpoint: (endpoint: string) => void;
  onSetSelectedAuthFlowMode: (mode: AuthFlowSpec["mode"]) => void;
  onSetOauthClientIdDraft: (value: string) => void;
  onSetApiKeyDraft: (value: string) => void;
  onSetConnectionNotice: (notice: string | null) => void;
  onConnectApiKey: () => Promise<void>;
  onDisconnectProvider: (provider: ConnectionRecord) => Promise<void>;
  onSetDisconnectConfirmationId: (id: string | null) => void;
  onRefreshModelCatalog: () => Promise<void>;
  onSwitchConversationModel: (model: ModelDescriptor) => Promise<void>;
  onImportSkillFolder: () => Promise<void>;
  onLoadExtensionCatalog: () => Promise<void>;
  onSetCapabilityActivation: (
    kind: "skill" | "extension" | "mcp",
    id: string,
    hash: string,
    enabled: boolean,
    approved: boolean,
  ) => Promise<void>;
  onSetSelectedSkill: (name: string | null) => void;
  onLoadSkillBody: (name: string) => Promise<void>;
  onLoadMcpCatalog: () => Promise<void>;
  onSetMcpRegistryQuery: (query: string) => void;
  onSetMcpRegistryResults: (results: McpRegistrySearchResult | null) => void;
  onSearchMcpRegistry: (cursor?: string) => Promise<void>;
  onPrepareMcpRegistryEntry: (server: McpRegistryServer) => void;
  onSetMcpRegistrySelection: (server: McpRegistryServer | null) => void;
  onSetMcpRegistryChoice: (choice: string) => void;
  onSetMcpAddOpen: (open: boolean) => void;
  onSetMcpNewTransport: (transport: "stdio" | "streamable-http") => void;
  onSetMcpNewId: (id: string) => void;
  onSetMcpNewDescription: (description: string) => void;
  onAddMcpMetadata: () => Promise<void>;
  onUpdateMcpDraft: (serverId: string, patch: Partial<McpDraft>) => void;
  onSetMcpRegistryEnvironmentValue: (serverId: string, name: string, value: string) => void;
  onTestMcpConnection: (server: McpServerSummary) => Promise<void>;
  onActivateMcp: (server: McpServerSummary) => Promise<void>;
  onDeactivateMcp: (server: McpServerSummary) => Promise<void>;
  onSetMcpAutoRunTool: (serverId: string, toolHash: string, checked: boolean) => void;
  onLoadMcpPrompts: (server: McpServerSummary) => Promise<void>;
  onSetMcpPromptArgument: (serverId: string, promptName: string, argName: string, value: string) => void;
  onRenderMcpPrompt: (server: McpServerSummary, prompt: McpPromptDescriptor) => Promise<void>;
  onInsertMcpPrompt: (serverId: string, promptName: string) => void;
  onLoadMcpSkills: (server: McpServerSummary, cursor?: string | null) => Promise<void>;
  onSetMcpSkillState: (
    server: McpServerSummary,
    skill: McpSkillSummary,
    enabled: boolean,
    approved: boolean,
  ) => Promise<void>;
  onSetImportNotice: (notice: string | null) => void;
};

/** Code-split Settings destination rendering Preferences, Agent, Workspace, and System panels. */
export function SettingsView({
  settingsSection,
  settingsQuery,
  theme,
  fontSizePreset,
  workbenchV2Enabled,
  enterToSend,
  thinkingMode,
  contextUsage,
  permissionMode,
  instructionsDraft,
  instructionsNotice,
  capabilityQuery,
  capabilityNotice,
  parallelWorkersEnabled,
  projectSort,
  projectFilter,
  projects,
  activeProjectId,
  activeConnectionId,
  sidebarConversationsCount,
  availableModels,
  modelCatalogState,
  connectedProviders,
  disconnectConfirmationId,
  selectedProviderKind,
  selectedProvider,
  providerChoices,
  customProviderEndpoint,
  selectedAuthFlowMode,
  oauthClientIdDraft,
  apiKeyDraft,
  connectionBusy,
  connectionNotice,
  connectionSaved,
  acpAgents,
  conversation,
  modelId,
  busy,
  subagentBusy,
  approvalBusyId,
  activeDesktopRun,
  runtimeReady,
  previewMode,
  projectSwitcherOpen,
  projectSwitcherBusy,
  projectSwitchBlocked,
  sourceSnapshot,
  workspace,
  extensionCatalog,
  extensionBusy,
  extensionNotice,
  skillLoadBusy,
  selectedSkill,
  capabilityState,
  mcpCatalog,
  mcpRegistryQuery,
  mcpRegistryResults,
  mcpRegistrySelection,
  mcpRegistryChoice,
  mcpRegistryHints,
  mcpRegistryEnvironmentVariables,
  mcpRegistryEnvironmentValues,
  mcpRegistryBusy,
  mcpDrafts,
  mcpImportedSetupDrafts,
  mcpActivationBusy,
  mcpTestBusy,
  mcpTestResults,
  mcpAutoRunReadOnly,
  mcpPromptCatalogs,
  mcpPromptArguments,
  mcpPromptResults,
  mcpPromptsBusy,
  mcpSkillCatalogs,
  mcpSkillsBusy,
  mcpSkillBusyId,
  mcpAddOpen,
  mcpNewId,
  mcpNewDescription,
  mcpNewTransport,
  importNotice,
  onOpenDestination,
  onSelectSection,
  onQueryChange,
  onSaveSettingsPatch,
  onSetWorkbenchV2Enabled,
  onCloseCommandPalette,
  onSetWorkTab,
  onSetWorkPanelOpen,
  onInstructionsDraftChange,
  onInstructionsNoticeChange,
  onCapabilityQueryChange,
  onCapabilityNoticeChange,
  onProjectSortChange,
  onProjectFilterChange,
  onOpenWorkspacePicker,
  onToggleProjectSwitcher,
  onSwitchWorkspace,
  onRemoveProject,
  onSetSelectedProviderKind,
  onSetCustomProviderEndpoint,
  onSetSelectedAuthFlowMode,
  onSetOauthClientIdDraft,
  onSetApiKeyDraft,
  onSetConnectionNotice,
  onConnectApiKey,
  onDisconnectProvider,
  onSetDisconnectConfirmationId,
  onRefreshModelCatalog,
  onSwitchConversationModel,
  onImportSkillFolder,
  onLoadExtensionCatalog,
  onSetCapabilityActivation,
  onSetSelectedSkill,
  onLoadSkillBody,
  onLoadMcpCatalog,
  onSetMcpRegistryQuery,
  onSetMcpRegistryResults,
  onSearchMcpRegistry,
  onPrepareMcpRegistryEntry,
  onSetMcpRegistrySelection,
  onSetMcpRegistryChoice,
  onSetMcpAddOpen,
  onSetMcpNewTransport,
  onSetMcpNewId,
  onSetMcpNewDescription,
  onAddMcpMetadata,
  onUpdateMcpDraft,
  onSetMcpRegistryEnvironmentValue,
  onTestMcpConnection,
  onActivateMcp,
  onDeactivateMcp,
  onSetMcpAutoRunTool,
  onLoadMcpPrompts,
  onSetMcpPromptArgument,
  onRenderMcpPrompt,
  onInsertMcpPrompt,
  onLoadMcpSkills,
  onSetMcpSkillState,
  onSetImportNotice,
}: SettingsViewProps) {
  const row = (title: string, description: string, value: ReactNode, onClick?: () => void) => (
    <div className={`aegis-settings-row ${onClick ? "is-action" : ""}`}>
      <div><strong>{title}</strong><span>{description}</span></div>
      {onClick ? <button type="button" onClick={onClick}>{value}<Icon name="chevron-down" size={14} /></button> : <span className="aegis-settings-value">{value}</span>}
    </div>
  );
  const selectRow = (title: string, description: string, value: string, options: SettingsSelectOption[], onChange: (value: string) => void) => (
    <div className="aegis-settings-row aegis-settings-select-row">
      <div><strong>{title}</strong><span>{description}</span></div>
      <SettingsSelect value={value} options={options} onChange={onChange} ariaLabel={title} />
    </div>
  );

  const fontScaleLabel = ({ Tall: "92%", Grande: "100%", Venti: "108%", Trenta: "116%" } as const)[fontSizePreset];
  const normalizedProjectFilter = projectFilter.trim().toLocaleLowerCase();
  const visibleProjectArchive = projects
    .filter((project) => !normalizedProjectFilter || `${project.name} ${project.path}`.toLocaleLowerCase().includes(normalizedProjectFilter))
    .sort((left, right) => projectSort === "Recent"
      ? right.last_opened_at_ms - left.last_opened_at_ms || left.name.localeCompare(right.name)
      : left.name.localeCompare(right.name) || left.path.localeCompare(right.path));
  const capabilitySearch = capabilityQuery.trim().toLocaleLowerCase();
  const subagentCapabilities = [
    ["Research worker", "Bounded evidence-gathering worker using the native task graph.", "research"],
    ["Code worker", "Workspace-aware implementation worker with hash-bound result packets.", "code"],
    ["Review worker", "Independent verification worker for tests, contracts, and regressions.", "review"],
  ] as const;
  const visibleSubagents = subagentCapabilities.filter(([name, description]) => !capabilitySearch || `${name} ${description}`.toLocaleLowerCase().includes(capabilitySearch));
  const discoveredSkills = extensionCatalog?.skills ?? [];
  const visibleSkills = discoveredSkills.filter((skill) => !capabilitySearch || `${skill.name} ${skill.description} ${skill.keywords.join(" ")}`.toLocaleLowerCase().includes(capabilitySearch));
  const visibleMcpServers = (mcpCatalog?.servers ?? []).filter((server) => !capabilitySearch || `${server.server_id} ${server.description} ${server.transport}`.toLocaleLowerCase().includes(capabilitySearch));
  const capabilityRecordFor = (kind: "skill" | "extension" | "mcp", id: string) => capabilityState?.records.find((record) => record.kind === kind && record.id === id);
  const permissionOptions = PERMISSION_OPTIONS;
  const settingsModel = findModelForConnectionAndId(
    availableModels,
    conversation?.conversation.connection_id ?? activeConnectionId,
    modelId,
  );
  const reasoningOptions: SettingsSelectOption[] = reasoningChoices(settingsModel).map((level) => ({ value: level, label: level }));
  const activeModelVerified = connectionSaved
    && conversation !== null
    && availableModels.some(
      (item) => item.connection_id === conversation.conversation.connection_id && item.model_id === conversation.conversation.model_id,
    );
  const selectedProviderEndpoint = selectedProvider
    ? (selectedProvider.requires_endpoint ? customProviderEndpoint.trim() || null : selectedProvider.endpoint)
    : null;
  const selectedProviderDestination = selectedProvider
    ? selectedProviderEndpoint
      ? providerDestinationHost(selectedProviderEndpoint) ?? "Destination host unavailable"
      : "Enter a compatible endpoint below"
    : null;

  const content = settingsSection === "General" ? (
    <div className="aegis-settings-stack">
      <section className="aegis-settings-group"><h2>Appearance</h2><div className="aegis-settings-card">
        {selectRow("Theme", "Follow system, light, or dark.", theme, [{ value: "system", label: "System" }, { value: "dark", label: "Dark" }, { value: "light", label: "Light" }], (value) => void onSaveSettingsPatch({ theme: value as Theme }))}
        <div className="aegis-settings-row aegis-settings-font-size-row">
          <div><strong>Font size</strong><span>Scale the interface while keeping the layout proportional.</span></div>
          <div className="font-size-control">
            <div className="font-size-options" role="group" aria-label="Font size preset">
              {(["Tall", "Grande", "Venti", "Trenta"] as const).map((preset) => (
                <button
                  key={preset}
                  className={fontSizePreset === preset ? "active" : ""}
                  type="button"
                  aria-pressed={fontSizePreset === preset}
                  onClick={() => void onSaveSettingsPatch({ font_size_preset: preset })}
                >
                  {preset}
                </button>
              ))}
            </div>
            <div className="font-size-slider-row"><input type="range" min="0" max="3" step="1" value={["Tall", "Grande", "Venti", "Trenta"].indexOf(fontSizePreset)} onChange={(event) => void onSaveSettingsPatch({ font_size_preset: (["Tall", "Grande", "Venti", "Trenta"] as const)[Number(event.target.value)] })} aria-label="Font size" /><span>{fontScaleLabel}</span></div>
          </div>
        </div>
      </div></section>
      <section className="aegis-settings-group"><h2>Workbench</h2><div className="aegis-settings-card"><div className="aegis-settings-row"><div><strong>Workbench V2</strong><span>{workbenchV2Enabled ? "Background runs, queued messages, review surfaces, and command shortcuts are enabled." : "Messages use the original synchronous send path; Workbench V2 commands and review tab are disabled."}</span></div><button className={`settings-toggle ${workbenchV2Enabled ? "on" : ""}`} type="button" role="switch" aria-checked={workbenchV2Enabled} aria-label="Enable Workbench V2" disabled={busy || activeDesktopRun !== null || subagentBusy || approvalBusyId !== null} onClick={() => { const enabled = !workbenchV2Enabled; onSetWorkbenchV2Enabled(enabled); if (!enabled) { onCloseCommandPalette(); onSetWorkTab("files"); onSetWorkPanelOpen(false); } }}><span /></button></div></div></section>
    </div>
  ) : settingsSection === "AI" ? (
    <div className="ai-settings-page">
      <section className="aegis-settings-group"><h2>Defaults</h2><div className="aegis-settings-card">
        {selectRow("Reasoning effort", "Only levels declared by the model catalog or verified for this exact provider and model are available.", reasoningSelectionForModel(settingsModel, thinkingMode), reasoningOptions.map((option) => ({ ...option, label: reasoningLabel(option.value) })), (value) => void onSaveSettingsPatch({ thinking_default: value as DesktopSettings["thinking_default"] }))}
        {selectRow("Context usage readout", "Choose the value shown near the conversation.", contextUsage, [{ value: "Remaining", label: "Remaining" }, { value: "Used", label: "Used" }], (value) => void onSaveSettingsPatch({ context_usage: value as DesktopSettings["context_usage"] }))}
        {selectRow("Local access", "Choose how local writes and tool actions are approved.", permissionMode, permissionOptions, (value) => void onSaveSettingsPatch({ permission_mode: value as DesktopSettings["permission_mode"] }))}
        <div className="aegis-settings-row"><div><strong>Enter to send</strong><span>{enterToSend ? "Press Enter to submit a message." : `Press ${primaryShortcutPrefix}Enter to submit a message.`}</span></div><button className={`settings-toggle ${enterToSend ? "on" : ""}`} type="button" role="switch" aria-checked={enterToSend} aria-label="Enter to send" onClick={() => void onSaveSettingsPatch({ enter_to_send: !enterToSend })}><span /></button></div>
      </div></section>
    </div>
  ) : settingsSection === "Shortcuts" ? (
    <div className="shortcut-settings-page"><section className="shortcut-settings-card"><div className="shortcut-settings-header"><div><h2>Keyboard shortcuts</h2><p>Shortcuts come from the Workbench command registry.</p></div></div>{workbenchCommands.map((command) => <div className="shortcut-settings-row" key={command.id}><div><strong>{command.label}</strong><span>{SHORTCUT_DESCRIPTIONS[command.id]}</span></div><span className="shortcut-settings-binding">{isMacOS ? command.keys.mac : command.keys.other}</span></div>)}<div className="shortcut-settings-row"><div><strong>Send message</strong><span>Submit the current composer prompt.</span></div><span className="shortcut-settings-binding">{enterToSend ? "Enter" : `${primaryShortcutPrefix}Enter`}</span></div></section></div>
  ) : settingsSection === "Instructions" ? (
    <div className="instruction-settings-page"><section className="instruction-settings-card"><div className="instruction-settings-heading"><div><h2>Global instructions</h2><p>Instructions applied to new AEGIS conversations.</p><span>Stored in the local profile; secrets and provider responses are excluded.</span></div><span className="instruction-file-label">profile instructions</span></div><textarea value={instructionsDraft} onChange={(event) => { onInstructionsDraftChange(event.target.value); onInstructionsNoticeChange(null); }} aria-label="Global instructions" spellCheck={false} /><div className="instruction-settings-actions"><button className="settings-primary" type="button" onClick={() => void onSaveSettingsPatch({ instructions: instructionsDraft }, () => onInstructionsNoticeChange("Instructions saved to the local profile."))}><Icon name="check" size={14} state={instructionsNotice ? "active" : "idle"} />Save instructions</button>{instructionsNotice && <span role="status">{instructionsNotice}</span>}</div></section></div>
  ) : settingsSection === "Models" ? (
    <div className="model-configuration-page">
      <section className="model-section model-onboarding-section">
        <div className="model-section-heading"><div><h2>Connect a model provider</h2><p>Choose the provider and connection flow first. Mode B autonomous runs use explicit API keys, Cloud IAM/ADC, or OAuth PKCE/Device Flow; human-driven Mode A ACP agents stay isolated below.</p></div><div className="model-badge-group"><span className="mode-badge mode-badge-b" title={MODE_B_BADGE_META.summary}><Icon name="shield" size={12} />{MODE_B_BADGE_META.shortLabel} · Autonomous</span><span className="model-security-badge"><Icon name="shield" size={12} />Host boundary</span></div></div>
        <label className="model-key-field"><span>Provider</span><select aria-label="Provider" value={selectedProviderKind} onChange={(event) => { onSetSelectedProviderKind(event.target.value); onSetCustomProviderEndpoint(""); onSetSelectedAuthFlowMode("api_key"); onSetOauthClientIdDraft(""); onSetConnectionNotice(null); }} disabled={connectionBusy !== null}><option value="">Choose a provider…</option>{providerChoices.map((provider) => <option key={provider.provider_kind} value={provider.provider_kind}>{provider.provider_label}</option>)}</select></label>
        {selectedProvider && <div className="provider-selection-card" role="status"><div><strong>{selectedProvider.provider_label}</strong><span>Selected by you</span></div><small>Destination: <strong>{selectedProviderDestination}</strong></small></div>}
        {selectedProvider && <Suspense fallback={<div className="panel-empty-state" role="status">Loading provider options…</div>}><ProviderAuthFlowsPanel
          provider={selectedProvider}
          selectedMode={selectedAuthFlowMode}
          onSelectMode={(nextMode) => { onSetSelectedAuthFlowMode(nextMode); onSetConnectionNotice(null); }}
          oauthClientId={oauthClientIdDraft}
          onOauthClientIdChange={onSetOauthClientIdDraft}
          onPrepareNonKeyFlow={(flow) => {
            const target = flow.authorization_endpoint ?? flow.device_authorization_endpoint ?? flow.env_var_hint ?? selectedProvider.endpoint ?? "local loopback";
            onSetConnectionNotice(`${flow.label} ready (${target}). Connect via explicit session token or run the official CLI/IAM setup on host.`);
          }}
          onJumpToAcp={() => {
            document.getElementById("aegis-acp-agents")?.scrollIntoView?.({ behavior: "auto", block: "start" });
          }}
        /></Suspense>}
        {selectedProvider?.requires_endpoint && <label className="model-key-field"><span>Compatible provider endpoint</span><input aria-label="Custom provider endpoint" aria-required value={customProviderEndpoint} onChange={(event) => { onSetCustomProviderEndpoint(event.target.value); onSetConnectionNotice(null); }} placeholder="https://…" inputMode="url" disabled={connectionBusy !== null} /></label>}
        {selectedProvider && <ProviderContextDisclosure
          active
          endpoint={selectedProvider.requires_endpoint ? customProviderEndpoint.trim() || null : selectedProvider.endpoint}
          placement="setup"
          providerLabel={selectedProvider.provider_label}
        />}
        {(!selectedProvider || selectedAuthFlowMode === "api_key") && <>
          <label className="model-key-field"><span>API key</span><input aria-label="API key" type="password" value={apiKeyDraft} onChange={(event) => { onSetApiKeyDraft(event.target.value); onSetConnectionNotice(null); }} placeholder="Paste API key" autoComplete="new-password" spellCheck={false} disabled={connectionBusy !== null} /></label>
          <div className="model-onboarding-actions"><button className="settings-primary" type="button" onClick={() => void onConnectApiKey()} disabled={!apiKeyDraft.trim() || !workspace || !selectedProvider || Boolean(selectedProvider.requires_endpoint && !customProviderEndpoint.trim()) || connectionBusy !== null}><Icon name="plug" size={14} state={connectionBusy === "connect" ? "loading" : "idle"} />{connectionBusy === "connect" ? "Connecting…" : "Connect & discover models"}</button></div>
          <p className="model-secret-note"><Icon name="shield" size={12} />When you connect, the key is sent to the destination shown above for model discovery and provider requests. It stays in local session memory and is not saved to the project database or application logs.</p>
        </>}
        {connectionNotice && <div className="model-connection-notice" role="status">{connectionNotice}</div>}
      </section>
      <Suspense fallback={<div className="panel-empty-state" role="status">Loading provider options…</div>}><AcpAgentsSection backendAgents={acpAgents} /></Suspense>
      <section className="model-section"><h2>Defaults</h2><div className="model-default-row"><div><strong>Default model</strong><span>{activeModelVerified ? conversation?.conversation.model_id : "No model selected"}</span></div>{!activeModelVerified && <button className="settings-secondary" type="button" onClick={() => { onSelectSection("Models"); onSetConnectionNotice(connectionSaved ? "Choose a verified model for this conversation." : "Paste an API key to load the provider model catalog."); }}><Icon name="sliders" size={14} />Configure provider</button>}</div><p className="model-section-note">The selected model must come from the authenticated provider catalog. Manual model IDs are disabled so the UI cannot advertise an unverified model.</p></section>
      <section className="model-section">
        <div className="model-section-heading"><h2>Connected providers {connectedProviders.length > 0 && <span>{connectedProviders.length}</span>}</h2></div>
        {connectedProviders.length === 0
          ? <div className="model-vendor-empty">Connect an API key above to load models available to that account.</div>
          : connectedProviders.map((provider) => {
            const modelCount = availableModels.filter((model) => model.connection_id === provider.connection_id).length;
            const isActive = provider.connection_id === activeConnectionId;
            const confirmingDisconnect = disconnectConfirmationId === provider.connection_id;
            return <div className="model-provider-row" key={provider.connection_id}>
              <div>
                <strong>{providerLabelForKind(provider.provider_kind)}</strong>
                <span>{shortPath(provider.endpoint, 42)} · {modelCount} model{modelCount === 1 ? "" : "s"}</span>
              </div>
              {isActive && <span className="model-provider-default">Active</span>}
              {confirmingDisconnect
                ? <>
                  <span className="model-provider-state">Clears this session key</span>
                  <button type="button" disabled={connectionBusy !== null} onClick={() => onSetDisconnectConfirmationId(null)}>Cancel</button>
                  <button type="button" disabled={connectionBusy !== null} aria-label={`Confirm disconnect ${providerLabelForKind(provider.provider_kind)}`} onClick={() => void onDisconnectProvider(provider)}><Icon name="close" size={14} state={connectionBusy === "disconnect" ? "loading" : "idle"} />{connectionBusy === "disconnect" ? "Disconnecting…" : "Disconnect"}</button>
                </>
                : <button type="button" disabled={connectionBusy !== null} aria-label={`Disconnect ${providerLabelForKind(provider.provider_kind)}`} onClick={() => onSetDisconnectConfirmationId(provider.connection_id)}><Icon name="close" size={14} />Disconnect</button>}
            </div>;
          })}
      </section>
      <div className="model-catalog-row"><span>{availableModels.length > 0 ? `${availableModels.length} model${availableModels.length === 1 ? "" : "s"} · ${modelCatalogState.toLocaleLowerCase()} catalog` : "No model catalog loaded"}</span><button type="button" onClick={() => void onRefreshModelCatalog()} disabled={connectionBusy !== null || !connectionSaved}><Icon name="refresh" size={14} state={connectionBusy === "connect" ? "loading" : "idle"} />Refresh catalog</button></div>
      {availableModels.length > 0 && <section className="model-catalog-list" aria-label="Verified models">
        {availableModels.map((model) => {
          const selected = conversation?.conversation.connection_id === model.connection_id && conversation.conversation.model_id === model.model_id;
          const modelReasoning = model.reasoning_efforts.length > 0 ? model.reasoning_efforts.join(", ") : "No verified effort levels";
          return <div className={`model-catalog-item ${selected ? "active" : ""}`} key={`${model.connection_id}:${model.model_id}`}>
            <div className="model-catalog-item-copy"><strong>{model.model_id}</strong><span className="meta-inline-list"><span>{model.family || "Provider model"}</span><span>{model.supports_vision ? "Text + image" : "Image input not verified"}</span><span>Reasoning: {modelReasoning}</span></span></div>
            <button className="settings-secondary" type="button" disabled={selected || connectionBusy !== null || busy || subagentBusy} onClick={() => void onSwitchConversationModel(model)}><Icon name={selected ? "check" : "arrow-up"} size={14} state={selected ? "active" : "idle"} />{selected ? "Selected" : "Use model"}</button>
          </div>;
        })}
        <p className="model-section-note">Only capabilities returned or conservatively verified for this provider endpoint are shown. Models without an exact reasoning contract stay on Auto.</p>
      </section>}
    </div>
  ) : settingsSection === "Skills" ? (
    <div className="capability-settings-page">
      <div className="capability-settings-toolbar">
        <label><Icon name="search" size={14} /><input value={capabilityQuery} onChange={(event) => onCapabilityQueryChange(event.target.value)} placeholder="Search skills" aria-label="Search skills" /></label>
        <div>
          <button className="settings-secondary" type="button" onClick={() => void onImportSkillFolder()} disabled={extensionBusy || !hasNativeWindow()}><Icon name="skill" size={14} />Import skill</button>
          <button className="settings-primary" type="button" onClick={() => void onLoadExtensionCatalog()} disabled={extensionBusy}><Icon name="refresh" size={14} state={extensionBusy ? "loading" : "idle"} />{extensionBusy ? "Scanning…" : "Scan local skills"}</button>
        </div>
      </div>
      <p className="capability-settings-help">The skill stays disabled until enabled, and bundled scripts are never run by import.</p>
      <div className="capability-settings-group"><div className="capability-settings-group-heading"><strong>Discovered skills</strong>{visibleSkills.length > 0 && <span>{visibleSkills.length}</span>}</div>{visibleSkills.length > 0 ? visibleSkills.map((skill) => { const state = capabilityRecordFor("skill", skill.name); return <div className="capability-settings-row" key={skill.name}><span className="capability-settings-glyph"><Icon name="skill" size={16} /></span><div><strong>{skill.name}</strong><span>{skill.description}</span><small className="meta-inline-list"><span>{skill.version}</span><span>sha256 {skill.content_hash.slice(0, 12)}</span><span>{state?.enabled ? "Enabled" : "Available"}</span></small></div><button type="button" onClick={() => void onSetCapabilityActivation("skill", skill.name, skill.content_hash, !state?.enabled, false)}><Icon name={state?.enabled ? "close" : "check"} size={14} state={state?.enabled ? "active" : "idle"} />{state?.enabled ? "Disable" : "Enable"}</button><button type="button" onClick={() => { onSetSelectedSkill(skill.name); void onLoadSkillBody(skill.name); }}>{skillLoadBusy && selectedSkill === skill.name ? "Opening…" : "View details"} <Icon name="chevron-right" size={14} state={skillLoadBusy && selectedSkill === skill.name ? "loading" : "idle"} /></button></div>; }) : <div className="capability-settings-empty"><span>No local skills found. Add a <code>SKILL.md</code> to a project or profile skills folder, then scan.</span></div>}</div>
      {extensionNotice && <div className="capability-settings-notice" role="status">{extensionNotice}</div>}
    </div>
  ) : settingsSection === "Plugins" ? (
    <div className="aegis-settings-stack"><section className="aegis-settings-group"><h2>Utilities</h2><div className="aegis-settings-card"><div className="aegis-settings-row"><div><strong>Local capability catalog</strong><span>Inspect connected skills, plugins, and MCP metadata.</span></div><button className="settings-primary" type="button" onClick={() => onOpenDestination("plugins")}><Icon name="utilities" size={14} />Open utilities</button></div></div></section></div>
  ) : settingsSection === "MCP" ? (
    <div className="capability-settings-page">
      <div className="capability-settings-toolbar">
        <label><Icon name="search" size={14} /><input value={capabilityQuery} onChange={(event) => onCapabilityQueryChange(event.target.value)} placeholder="Search MCP servers" aria-label="Search MCP servers" /></label>
        <div><button className="settings-secondary" type="button" onClick={() => { if (mcpAddOpen) { onSetMcpRegistrySelection(null); onSetMcpRegistryChoice(""); } onSetMcpAddOpen(!mcpAddOpen); }}><Icon name={mcpAddOpen ? "close" : "plus"} size={14} />{mcpAddOpen ? "Cancel" : "Add MCP metadata"}</button><button className="settings-primary" type="button" onClick={() => void onLoadMcpCatalog()} disabled={extensionBusy}><Icon name="refresh" size={14} state={extensionBusy ? "loading" : "idle"} />{extensionBusy ? "Scanning…" : "Scan local MCP"}</button></div>
      </div>
      <section className="mcp-registry-search" aria-labelledby="mcp-registry-title">
        <div className="mcp-registry-search-heading"><div><h2 id="mcp-registry-title">Public MCP directory</h2><p>Search the official public directory (read-only metadata; nothing is installed or started).</p></div></div>
        <form className="mcp-registry-search-form" aria-busy={mcpRegistryBusy} onSubmit={(event) => { event.preventDefault(); void onSearchMcpRegistry(); }}>
          <label className="mcp-registry-search-input">
            <Icon name="search" size={14} />
            <input
              aria-label="Search the public MCP directory"
              disabled={mcpRegistryBusy}
              value={mcpRegistryQuery}
              onChange={(event) => { onSetMcpRegistryQuery(event.target.value); onSetMcpRegistryResults(null); onCapabilityNoticeChange(null); }}
              placeholder="Search public MCP servers"
            />
          </label>
          <button className="settings-secondary" type="submit" disabled={mcpRegistryBusy}><Icon name="search" size={14} state={mcpRegistryBusy ? "loading" : "idle"} />{mcpRegistryBusy ? "Searching…" : "Search directory"}</button>
        </form>
        {mcpRegistryResults && <div className="mcp-registry-results">
          <div className="mcp-registry-results-heading" role="status"><strong>Results for “{mcpRegistryResults.query}”</strong>{mcpRegistryResults.servers.length > 0 && <span>{mcpRegistryResults.servers.length}</span>}</div>
          {mcpRegistryResults.servers.length > 0 ? mcpRegistryResults.servers.map((server) => {
            const setupOptions = getMcpRegistrySetupOptions(server);
            const stdioCount = setupOptions.filter((option) => option.kind === "package").length;
            const remoteCount = setupOptions.filter((option) => option.kind === "remote").length;
            const hasSetup = setupOptions.length > 0;
            const availableOptions = [
              stdioCount ? `${stdioCount} local package${stdioCount === 1 ? "" : "s"}` : "",
              remoteCount ? `${remoteCount} remote endpoint${remoteCount === 1 ? "" : "s"}` : "",
            ].filter(Boolean).join(" · ");
            return <article className="mcp-registry-result-card" key={`${server.name}@${server.version}`}>
              <div className="mcp-registry-result-copy">
                <strong>{server.title || server.name}</strong>
                <span>{server.name} · {server.version}</span>
                {server.description && <p>{server.description}</p>}
                <small>{availableOptions || "No supported transport details"}</small>
              </div>
              <button className="settings-secondary" type="button" aria-label={`Review ${setupOptions.length} setup option${setupOptions.length === 1 ? "" : "s"} for ${server.name}`} disabled={!hasSetup} onClick={() => onPrepareMcpRegistryEntry(server)}><Icon name="sliders" size={14} />Review setup options</button>
            </article>;
          }) : <p className="mcp-registry-empty">No matching public servers on this page.</p>}
          {mcpRegistryResults.next_cursor && <button className="settings-secondary mcp-registry-more" type="button" disabled={mcpRegistryBusy} onClick={() => void onSearchMcpRegistry(mcpRegistryResults.next_cursor ?? undefined)}><Icon name="chevron-down" size={14} state={mcpRegistryBusy ? "loading" : "idle"} />{mcpRegistryBusy ? "Loading…" : "Load more"}</button>}
        </div>}
      </section>
      {mcpAddOpen && <section className="mcp-add-card">
        <div><h2>{mcpRegistrySelection ? "Review setup draft" : "Add a local MCP server"}</h2><p>{mcpRegistrySelection ? "Registry metadata is untrusted. Review these fields; setup only adds local metadata and never installs or starts code." : "This creates metadata only. It does not start the program or connect to the network."}</p></div>
        {mcpRegistrySelection && (() => {
          const options = getMcpRegistrySetupOptions(mcpRegistrySelection);
          return <label><span>Package or remote endpoint</span><select aria-label="Choose MCP package or remote endpoint" value={mcpRegistryChoice} onChange={(event) => {
            const option = findMcpRegistrySetupOption(mcpRegistrySelection, event.target.value);
            onSetMcpRegistryChoice(event.target.value);
            if (option) onSetMcpNewTransport(option.transport);
          }}>
            {options.length > 1 && <option value="">Choose one option</option>}
            {options.map((option) => <option key={option.key} value={option.key}>{option.label}</option>)}
          </select><small>Choose the exact source to configure. AEGIS will not install or run it.</small></label>;
        })()}
        <label><span>Server id</span><input value={mcpNewId} onChange={(event) => onSetMcpNewId(event.target.value)} placeholder="my-server" /></label>
        <label><span>Description</span><input value={mcpNewDescription} onChange={(event) => onSetMcpNewDescription(event.target.value)} placeholder="What this server does" /></label>
        {!mcpRegistrySelection && <label><span>Transport</span><select value={mcpNewTransport} onChange={(event) => onSetMcpNewTransport(event.target.value as "stdio" | "streamable-http")}><option value="stdio">Local command (stdio)</option><option value="streamable-http">Remote HTTPS</option></select></label>}
        <button className="settings-primary" type="button" onClick={() => void onAddMcpMetadata()} disabled={extensionBusy || (mcpRegistrySelection !== null && !mcpRegistryChoice)}><Icon name="plus" size={14} state={extensionBusy ? "loading" : "idle"} />{extensionBusy ? "Adding…" : "Add metadata"}</button>
      </section>}
      <p className="capability-settings-help">Discovery is read-only. Approve a server first, then configure its session-only transport.</p>
      <div className="capability-settings-group">
        <div className="capability-settings-group-heading"><strong>Discovered servers</strong>{visibleMcpServers.length > 0 && <span>{visibleMcpServers.length}</span>}</div>
        {visibleMcpServers.length > 0 ? visibleMcpServers.map((server) => {
          const state = capabilityRecordFor("mcp", server.server_id);
          const draft = mcpDrafts[server.server_id] ?? emptyMcpDraft;
          const active = state?.enabled === true;
          const approved = state?.approved === true;
          const rowBusyState = mcpActivationBusy === server.server_id;
          const isStdio = server.transport.toLocaleLowerCase() === "stdio";
          const environmentVariables = mcpRegistryEnvironmentVariables[server.server_id] ?? server.environment_variables;
          const environmentValues = mcpRegistryEnvironmentValues[server.server_id] ?? {};
          const testResult = mcpTestResults[server.server_id];
          const readOnlyToolCount = testResult?.tools.filter((tool) => tool.read_only_candidate).length ?? 0;
          const selectedAutoRunTools = mcpAutoRunReadOnly[server.server_id] ?? {};
          return <div className="capability-settings-row mcp-capability-row" key={server.server_id}>
            <span className="capability-settings-glyph"><Icon name="server" size={16} /></span>
            <div className="mcp-capability-copy"><strong>{server.server_id}</strong><span>{server.description}</span><small>{server.transport} · {active ? "Active" : approved ? "Approved" : "Approval required"}</small>{mcpRegistryHints[server.server_id] && <small>{mcpRegistryHints[server.server_id]}</small>}</div>
            <div className="mcp-capability-actions">
              <button type="button" disabled={active || rowBusyState} onClick={() => void onSetCapabilityActivation("mcp", server.server_id, server.descriptor_hash, false, !approved)}>{approved ? active ? "Stop first" : "Revoke approval" : "Approve metadata"}</button>
              {approved && !active && <div className="mcp-config-fields">
                {mcpImportedSetupDrafts[server.server_id] && <p className="mcp-config-explainer" role="note">This connection draft came from an imported package and is untrusted. Review every command, argument, and URL before testing; no process was started during import.</p>}
                <p className="mcp-config-explainer">Testing starts the command or contacts the HTTPS endpoint to read tool and resource catalogs, then closes it without running a tool or reading resource contents. By default, every tool call asks for approval. You can opt in per tool when the server claims it is read-only; AEGIS cannot verify that claim, and read-only calls may still send data to the server. Host-managed resource tools are limited to resources the server advertises, but their content is still untrusted. Local commands run with your account’s normal permissions and are not sandboxed.</p>
                {isStdio ? <>
                  <label><span>Command and arguments, one per line</span><textarea value={draft.command} onChange={(event) => onUpdateMcpDraft(server.server_id, { command: event.target.value })} placeholder={'python\nserver.py'} rows={2} /></label>
                  <label><span>Working directory (optional)</span><input value={draft.cwd} onChange={(event) => onUpdateMcpDraft(server.server_id, { cwd: event.target.value })} placeholder="C:\\path\\to\\server" /></label>
                  {environmentVariables.length > 0 ? <>
                    <p className="mcp-environment-note">Connection values stay in memory for this app session. Directory defaults and saved secrets are never used.</p>
                    <div className="mcp-environment-fields">
                      {environmentVariables.map((item) => <label key={item.name}>
                        <span>{item.name} ({item.is_required ? "Required" : "Optional"}{item.is_secret ? ", Secret" : ""})</span>
                        {item.description && <small>{item.description}</small>}
                        <input
                          type={item.is_secret ? "password" : "text"}
                          value={environmentValues[item.name] ?? ""}
                          onChange={(event) => onSetMcpRegistryEnvironmentValue(server.server_id, item.name, event.target.value)}
                          aria-label={`${item.name}${item.is_required ? ", required" : ", optional"}${item.is_secret ? ", secret" : ""}`}
                          aria-required={item.is_required}
                          autoComplete={item.is_secret ? "new-password" : "off"}
                          spellCheck={false}
                        />
                      </label>)}
                    </div>
                    <details className="mcp-environment-advanced">
                      <summary>Additional environment values · advanced</summary>
                      <p className="mcp-environment-note">This JSON is visible while editing. Use the named secret fields above for credentials.</p>
                      <label><span>Environment JSON (session-only)</span><textarea value={draft.environment} onChange={(event) => onUpdateMcpDraft(server.server_id, { environment: event.target.value })} placeholder={'{"EXTRA_OPTION":"value"}'} rows={3} spellCheck={false} /></label>
                    </details>
                  </> : <label><span>Environment JSON (session-only)</span><textarea value={draft.environment} onChange={(event) => onUpdateMcpDraft(server.server_id, { environment: event.target.value })} placeholder={'{"API_KEY":"…"}'} rows={3} spellCheck={false} /></label>}
                </> : <>
                  <label><span>HTTPS endpoint</span><input value={draft.endpoint} onChange={(event) => onUpdateMcpDraft(server.server_id, { endpoint: event.target.value })} placeholder="https://mcp.example.com" inputMode="url" /></label>
                  <label><span>Allowed hosts, comma-separated</span><input value={draft.allowedHosts} onChange={(event) => onUpdateMcpDraft(server.server_id, { allowedHosts: event.target.value })} placeholder="mcp.example.com" /></label>
                  <label><span>OAuth Client ID (only if requested)</span><input value={draft.oauthClientId} onChange={(event) => onUpdateMcpDraft(server.server_id, { oauthClientId: event.target.value })} placeholder="Leave blank for automatic registration" autoComplete="off" spellCheck={false} /></label>
                  <label><span>Headers JSON (optional, session-only)</span><input value={draft.headers} onChange={(event) => onUpdateMcpDraft(server.server_id, { headers: event.target.value })} placeholder={'{"Authorization":"Bearer …"}'} /></label>
                  <small>Leave this blank to let AEGIS reuse a saved Client ID or try automatic registration when needed. If the server requires a pre-registered Client ID, enter it here; AEGIS uses that ID directly and skips automatic registration. Sign-in opens your system browser; tokens stay in the OS secure store. Do not also set an Authorization header.</small>
                </>}
                <div className="mcp-config-actions">
                  {readOnlyToolCount > 0 && <p className="mcp-readonly-grant-note">Auto-run is off by default. Choose each tool below; its read-only label is the server’s claim, not a verified guarantee.</p>}
                  {!testResult && <p className="mcp-config-explainer" role="note">Test this exact connection before enabling. Any configuration change clears the test and requires another check.</p>}
                  <button className="settings-secondary" type="button" disabled={rowBusyState || mcpTestBusy !== null} onClick={() => void onTestMcpConnection(server)}><Icon name="activity" size={14} state={mcpTestBusy === server.server_id ? "loading" : "idle"} />{mcpTestBusy === server.server_id ? "Testing…" : "Test connection"}</button>
                  <button className="settings-primary" type="button" disabled={rowBusyState || mcpTestBusy !== null || !testResult} onClick={() => void onActivateMcp(server)}><Icon name="check" size={14} state={rowBusyState ? "loading" : "idle"} />{rowBusyState ? "Starting…" : "Enable tools"}</button>
                </div>
              </div>}
              {active && <button className="settings-secondary" type="button" disabled={rowBusyState} onClick={() => void onDeactivateMcp(server)}><Icon name="close" size={14} state={rowBusyState ? "loading" : "idle"} />{rowBusyState ? "Stopping…" : "Stop server"}</button>}
              {testResult && <div className="mcp-test-tool-list" role="group" aria-label="MCP tool permissions">
                <strong>Available capabilities · up to 64</strong>
                {testResult.tools.map((tool) => {
                  const selected = selectedAutoRunTools[tool.mcp_descriptor_hash] === true;
                  return <div className="mcp-test-tool-row" key={tool.mcp_descriptor_hash}>
                    <div className="mcp-test-tool-copy">
                      <span>{tool.name}</span>
                      <small>{tool.description}</small>
                      <small>{tool.host_managed_read_only
                        ? selected
                          ? "Selected · AEGIS limits reads to resources/templates advertised by this server; returned content is untrusted and sent to the model."
                          : "Not selected · asks before reading. AEGIS limits reads to resources/templates advertised by this server."
                        : tool.read_only_candidate
                          ? selected
                            ? "Selected · server claims read-only; AEGIS cannot verify behavior."
                            : "Not selected · still asks before running. Server’s claim is unverified."
                          : "Approval required before every use."}</small>
                      <small>{tool.host_managed_read_only
                        ? "This reads approved-server data into the model context; it may contain unsafe instructions."
                        : tool.open_world_hint
                          ? "Server says this tool may interact outside its domain; unverified."
                          : "Server says this tool stays within a closed domain; unverified."}</small>
                    </div>
                    {tool.read_only_candidate
                      ? <label className="mcp-tool-auto-run-grant">
                          <input
                            type="checkbox"
                            checked={selected}
                            aria-label={`Run automatically: ${tool.name}`}
                            onChange={(event) => onSetMcpAutoRunTool(server.server_id, tool.mcp_descriptor_hash, event.target.checked)}
                          />
                          <span>Run automatically</span>
                        </label>
                      : <span className="mcp-tool-approval-status">Approval required</span>}
                  </div>;
                })}
                {testResult.tools_truncated && <small>Only the first 64 tools are shown; unlisted tools do not receive automatic access.</small>}
              </div>}
              {active && <section className="mcp-prompt-panel" aria-label={`Prompt templates from ${server.server_id}`}>
                <div className="mcp-prompt-heading">
                  <div><strong>MCP prompt templates</strong><small>When you render a preview, your values are sent to this approved server. Its text is untrusted; it reaches the model only if you insert it and send the chat.</small></div>
                  <button className="settings-secondary" type="button" disabled={mcpPromptsBusy !== null} onClick={() => void onLoadMcpPrompts(server)}>
                    {mcpPromptsBusy === server.server_id ? "Loading…" : "Browse prompts"}
                  </button>
                </div>
                {mcpPromptCatalogs[server.server_id] && (mcpPromptCatalogs[server.server_id].prompts.length > 0
                  ? <div className="mcp-prompt-list">{mcpPromptCatalogs[server.server_id].prompts.map((prompt) => {
                    const values = mcpPromptArguments[server.server_id]?.[prompt.name] ?? {};
                    const preview = mcpPromptResults[server.server_id]?.[prompt.name];
                    const canInsert = preview?.messages.length === 1 && preview.messages[0].role === "user";
                    return <details className="mcp-prompt-card" key={prompt.name}>
                      <summary>{prompt.title || prompt.name}<small>{prompt.description || "No description provided by server"}</small></summary>
                      {prompt.arguments.length > 0 && <div className="mcp-prompt-fields">{prompt.arguments.map((argument) => <label key={argument.name}>
                        <span>{argument.name}{argument.required ? " · Required" : " · Optional"}</span>
                        {argument.description && <small>{argument.description}</small>}
                        <textarea
                          rows={2}
                          maxLength={8_192}
                          value={values[argument.name] ?? ""}
                          aria-label={`${argument.name}${argument.required ? ", required" : ", optional"}`}
                          onChange={(event) => onSetMcpPromptArgument(server.server_id, prompt.name, argument.name, event.target.value)}
                        />
                      </label>)}</div>}
                      <button className="settings-secondary" type="button" disabled={mcpPromptsBusy !== null} onClick={() => void onRenderMcpPrompt(server, prompt)}>
                        {mcpPromptsBusy === server.server_id ? "Loading…" : "Render preview"}
                      </button>
                      {preview && <div className="mcp-prompt-preview" role="region" aria-label={`Preview of ${prompt.name}`}>
                        <small>{preview.trust_notice}</small>
                        {preview.description && <p>{preview.description}</p>}
                        {preview.messages.map((item, index) => <article key={`${item.role}-${index}`}>
                          <strong>{item.role === "user" ? "User message" : "Assistant example"}</strong>
                          <pre>{item.text}</pre>
                        </article>)}
                        {canInsert
                          ? <button className="settings-primary" type="button" onClick={() => onInsertMcpPrompt(server.server_id, prompt.name)}>Insert into composer</button>
                          : <small>This template contains multiple messages. AEGIS shows the roles faithfully but will not flatten them into one chat message.</small>}
                      </div>}
                    </details>;
                  })}</div>
                  : <p className="mcp-prompt-empty">This approved server currently advertises no prompt templates.</p>)}
              </section>}
              {(active || mcpSkillCatalogs[server.server_id]) && <section className="mcp-prompt-panel mcp-skills-panel" aria-label={"Skills from " + server.server_id}>
                <div className="mcp-prompt-heading">
                  <div>
                    <strong>MCP Skills · {server.server_id}</strong>
                    <small>Browse metadata first. Each Skill needs separate approval; this list never fetches instruction files.</small>
                  </div>
                  <button
                    className="settings-secondary"
                    type="button"
                    disabled={!active || mcpSkillsBusy !== null || mcpSkillBusyId !== null}
                    onClick={() => void onLoadMcpSkills(server)}
                  >
                    {mcpSkillsBusy === server.server_id ? "Loading…" : "Browse Skills"}
                  </button>
                </div>
                {mcpSkillCatalogs[server.server_id] && <>
                  {!active && <p className="mcp-prompt-empty">The server is stopped. This is a cached list; it cannot be used or refreshed until the server is enabled again.</p>}
                  {!mcpSkillCatalogs[server.server_id].supports_skills
                    ? <p className="mcp-prompt-empty">This server does not advertise the MCP Skills extension.</p>
                    : mcpSkillCatalogs[server.server_id].skills.length > 0
                      ? <div className="mcp-skill-list">
                        {mcpSkillCatalogs[server.server_id].skills.map((skill) => {
                          const saved = capabilityState?.records.find((item) => item.kind === "skill" && item.id === skill.id);
                          const rowBusy = mcpSkillBusyId === skill.id;
                          const status = skill.dynamic
                            ? "Dynamic content (approval unavailable)"
                            : !active
                              ? "Server stopped (cached metadata)"
                              : skill.enabled
                                ? "Enabled"
                                : skill.approved
                                  ? "Approved (disabled)"
                                  : "Approval required";
                          return <div className="mcp-skill-row" key={skill.id}>
                            <div className="mcp-skill-copy">
                              <strong>{skill.name}</strong>
                              <span>{skill.description || "No description provided by server."}</span>
                              <small className="mcp-skill-uri" title={skill.uri}>{skill.uri}</small>
                              <small className="meta-inline-list"><span>{status}</span><span>{skill.resource_count === null ? "dynamic files" : skill.resource_count + (skill.resource_count === 1 ? " file" : " files")}</span>{skill.manifest_hash && <span>sha256 {skill.manifest_hash.slice(0, 12)}</span>}</small>
                            </div>
                            <div className="mcp-skill-actions">
                              {skill.dynamic
                                ? <span className="mcp-skill-state">Cannot approve dynamic content</span>
                                : active
                                  ? <>
                                    <button
                                      className={skill.approved ? "settings-secondary" : "settings-primary"}
                                      type="button"
                                      disabled={rowBusy || mcpSkillsBusy !== null}
                                      onClick={() => void onSetMcpSkillState(server, skill, !skill.enabled, true)}
                                    >
                                      {rowBusy ? "Saving…" : skill.enabled ? "Disable" : skill.approved ? "Enable" : "Approve & enable"}
                                    </button>
                                    {skill.approved && <button
                                      className="settings-secondary"
                                      type="button"
                                      disabled={rowBusy || mcpSkillsBusy !== null}
                                      onClick={() => void onSetMcpSkillState(server, skill, false, false)}
                                    >Revoke</button>}
                                  </>
                                  : saved?.approved === true && <button
                                    className="settings-secondary"
                                    type="button"
                                    disabled={rowBusy}
                                    onClick={() => void onSetMcpSkillState(server, skill, false, false)}
                                  >Revoke approval</button>}
                            </div>
                          </div>;
                        })}
                        {mcpSkillCatalogs[server.server_id].next_cursor && <button
                          className="settings-secondary mcp-skills-more"
                          type="button"
                          disabled={!active || mcpSkillsBusy !== null || mcpSkillBusyId !== null}
                          onClick={() => void onLoadMcpSkills(server, mcpSkillCatalogs[server.server_id].next_cursor)}
                        >{mcpSkillsBusy === server.server_id ? "Loading…" : "Load more Skills"}</button>}
                      </div>
                      : <p className="mcp-prompt-empty">This server currently publishes no Skills.</p>}
                </>}
              </section>}
            </div>
          </div>;
        }) : <div className="capability-settings-empty"><span>No local MCP servers configured. Search the directory above or add server metadata to begin.</span></div>}
      </div>
      {capabilityNotice && <div className="capability-settings-notice" role="status">{capabilityNotice}</div>}
    </div>
  ) : settingsSection === "Subagents" ? (
    <div className="capability-settings-page">
      <div className="aegis-settings-card"><div className="aegis-settings-row"><div><strong>Parallel workers</strong><span>Allow worker runs from an active conversation. A connected model is required.</span></div><button className={`settings-toggle ${parallelWorkersEnabled ? "on" : ""}`} type="button" role="switch" aria-checked={parallelWorkersEnabled} aria-label="Enable parallel workers" onClick={() => void onSaveSettingsPatch({ parallel_workers_enabled: !parallelWorkersEnabled })}><span /></button></div></div>
      <div className="capability-settings-toolbar"><label><Icon name="search" size={14} /><input value={capabilityQuery} onChange={(event) => onCapabilityQueryChange(event.target.value)} placeholder="Search subagents" aria-label="Search subagents" /></label></div>
      <div className="capability-settings-group"><div className="capability-settings-group-heading"><strong>Built-in workers</strong>{visibleSubagents.length > 0 && <span>{visibleSubagents.length}</span>}</div>{visibleSubagents.length > 0 ? visibleSubagents.map(([name, description, role]) => <div className="capability-settings-row" key={name}><span className="capability-settings-glyph"><Icon name="bot" size={16} /></span><div><strong>{name}</strong><span>{description}</span><small className="meta-inline-list"><span>AEGIS local</span><span>{role}</span><span>run-scoped</span></small></div><span className="extension-scope-chip">Built-in</span></div>) : <div className="capability-settings-empty"><span>No subagents match this search.</span></div>}</div>
      {capabilityNotice && <div className="capability-settings-notice" role="status">{capabilityNotice}</div>}
    </div>
  ) : settingsSection === "Remote Hosts" ? (
    <div className="remote-hosts-settings-page"><section className="aegis-settings-group"><h2>Remote hosts</h2><div className="aegis-settings-card"><div className="aegis-settings-row"><div><strong>Pair a remote AEGIS host</strong><span>Remote execution is disabled until a host adapter is connected.</span></div><span className="aegis-settings-value">Not connected</span></div></div></section></div>
  ) : settingsSection === "Info" ? (
    <div className="aegis-settings-stack"><section className="aegis-settings-group"><h2>Application</h2><div className="aegis-settings-card">
      {row("AEGIS", "Local desktop agent.", "Local")}
      {row("Protocol", "Renderer-to-host command contract.", "v1")}
      {row("Runtime", "Desktop host status.", previewMode ? "Browser demo" : runtimeReady ? "Online" : "Opening")}
    </div></section></div>
  ) : settingsSection === "Import" ? (
    <div className="import-configuration-page">
      {importNotice && <div className="import-notice" role="status">{importNotice}</div>}
      <section className="import-settings-card">
        <div className="import-settings-heading">
          <div>
            <h2>Open a project folder</h2>
            <p>Choose a folder on this device. AEGIS opens it in place and adds it to Projects; it does not copy or upload the folder.</p>
          </div>
          <button type="button" onClick={() => void onOpenWorkspacePicker()} disabled={projectSwitcherBusy || !hasNativeWindow()}>
            <Icon name="folder" size={14} state={projectSwitcherBusy ? "loading" : "idle"} />{projectSwitcherBusy ? "Opening…" : "Choose folder"}
          </button>
        </div>
        <div className="import-settings-empty">
          {hasNativeWindow()
            ? "Project files stay on this computer. Workspace state is stored locally in the selected project."
            : "Folder selection is available in the packaged desktop app."}
        </div>
      </section>
      {(["Import from other tools", "Model configuration", "Skills", "MCP servers"] as const).map((title) => <section className="import-settings-card" key={title}><div className="import-settings-heading"><div><h2>{title}</h2><p>{title === "Import from other tools" ? "Session import is not available in this local-first build." : title === "Model configuration" ? "Find local provider and model settings." : title === "Skills" ? "Scan local skill directories." : "Scan local MCP server configurations."}</p></div>{title === "Import from other tools" ? <span className="aegis-settings-value">Not available</span> : <button type="button" disabled={title !== "Model configuration" && extensionBusy} onClick={() => { if (title === "Model configuration") onSelectSection("Models"); else if (title === "Skills") { void onLoadExtensionCatalog(); onSetImportNotice(UI_LOCALE_EN.localSkillCatalogScanned); } else { void onLoadMcpCatalog(); onSetImportNotice(UI_LOCALE_EN.localMcpMetadataScanned); } }}><Icon name={title === "Model configuration" ? "sliders" : "refresh"} size={14} state={title !== "Model configuration" && extensionBusy ? "loading" : "idle"} />{title === "Model configuration" ? "Open" : "Scan"}</button>}</div><div className="import-settings-empty">{title === "Skills" ? (extensionCatalog?.skills.length ? `${extensionCatalog.skills.length} local ${extensionCatalog.skills.length === 1 ? "skill" : "skills"} discovered.` : "No local skills discovered yet. Scan after adding a SKILL.md.") : title === "MCP servers" ? (mcpCatalog?.servers.length ? `${mcpCatalog.servers.length} local MCP ${mcpCatalog.servers.length === 1 ? "server" : "servers"} discovered.` : "No local MCP servers discovered yet. Scan or add metadata in MCP.") : title === "Import from other tools" ? "No local session importer is configured." : "Configure local and remote provider endpoints in Models."}</div></section>)}
    </div>
  ) : settingsSection === "Projects" ? (
    <div className="project-archive-page">
      <p className="project-archive-subtitle">Opened folders and their chats.</p>
      <div className="project-archive-toolbar">
        <div className="project-sort-control" role="group" aria-label="Project sort">
          {(["Recent", "Name"] as const).map((sort) => (
            <button
              key={sort}
              className={projectSort === sort ? "active" : ""}
              type="button"
              aria-pressed={projectSort === sort}
              onClick={() => onProjectSortChange(sort)}
            >
              {sort}
            </button>
          ))}
        </div>
        <label className="project-search-control"><Icon name="search" size={14} /><input value={projectFilter} onChange={(event) => onProjectFilterChange(event.target.value)} placeholder="Search projects" aria-label="Search projects" /></label>
        <button className="project-add-button" type="button" aria-haspopup={!hasNativeWindow() ? "dialog" : undefined} aria-expanded={!hasNativeWindow() ? projectSwitcherOpen : undefined} onClick={(event) => hasNativeWindow() ? void onOpenWorkspacePicker() : onToggleProjectSwitcher(event.currentTarget)}><Icon name="plus" size={14} />Add project</button>
      </div>
      <div className="project-archive-label">All projects {visibleProjectArchive.length > 0 && <span>{visibleProjectArchive.length}</span>}</div>
      {visibleProjectArchive.length > 0 ? <div className="project-archive-list">{visibleProjectArchive.map((project) => {
        const isCurrent = project.project_id === activeProjectId;
        const sessionCount = sidebarConversationsCount;
        const sessionLabel = isCurrent ? `${sessionCount} chat${sessionCount === 1 ? "" : "s"}` : "Open to view chats";
        return <div className={`project-archive-row ${isCurrent ? "is-current" : ""}`} key={project.project_id}>
          <button className="project-archive-open" type="button" disabled={project.status === "MISSING" || projectSwitcherBusy || projectSwitchBlocked} onClick={() => void onSwitchWorkspace(project.path)} aria-label={`Open ${project.name}`}>
            <span className="project-archive-chevron"><Icon name="chevron-right" size={14} /></span><span className="project-archive-icon"><Icon name="folder" size={16} /></span><span className="project-archive-main"><strong>{project.name}</strong><span>{shortPath(project.path, 66)} · {sessionLabel}</span></span>
          </button>
          <span className="project-archive-status">{project.status === "MISSING" ? "Missing" : isCurrent ? "Open" : "Available"}</span>
          <span className="project-archive-time">{projectSort === "Recent" ? formatTime(project.last_opened_at_ms) : project.name}</span>
          {!isCurrent && project.project_id.startsWith("project:") && <button className="project-archive-remove" type="button" onClick={() => void onRemoveProject(project.project_id)} aria-label={`Remove ${project.name} from projects`} title="Remove from project list"><Icon name="close" size={14} />Remove</button>}
        </div>;
      })}</div> : <div className="project-archive-empty"><span>{normalizedProjectFilter ? "No matching projects. Try another search." : "No projects yet. Add a project folder above to begin."}</span></div>}
    </div>
  ) : (
    <div className="aegis-settings-stack"><section className="aegis-settings-group"><h2>{settingsSection}</h2><div className="aegis-settings-card"><div className="aegis-settings-row"><div><strong>{settingsSection === "Projects" ? shortPath(workspace?.workspace_path, 42) : "AEGIS local workspace"}</strong><span>{settingsSection === "Projects" ? "Project state is owned by the local host." : "This destination is available in the local-first shell."}</span></div>{settingsSection === "Projects" && <span className="aegis-settings-value">{sourceSnapshot?.files.length ?? "—"} files</span>}</div></div></section></div>
  );

  return <>{content}</>;
}
