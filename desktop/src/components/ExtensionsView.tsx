import type { CapabilityStateResult, ExtensionCatalogResult, McpCatalogResult, ModelDescriptor } from "../protocol";
import { findModelForConnectionAndId } from "../model_selection.js";
import { Icon, type IconName } from "./DesktopIcon";

export type ExtensionsViewProps = {
  sidebarCollapsed: boolean;
  runtimeReady: boolean;
  connectionSaved: boolean;
  activeProjectId: string | null;
  availableModels: ModelDescriptor[];
  activeConnectionId: string | null;
  modelId: string;
  workspaceGraphPresent: boolean;
  sourceSnapshotPresent: boolean;
  workspaceOpen: boolean;
  parallelWorkersEnabled: boolean;
  extensionCatalog: ExtensionCatalogResult | null;
  mcpCatalog: McpCatalogResult | null;
  capabilityState: CapabilityStateResult | null;
  extensionQuery: string;
  extensionNotice: string | null;
  extensionBusy: boolean;
  selectedSkill: string | null;
  selectedSkillBody: string | null;
  nativeWindowAvailable: boolean;
  onExpandSidebar: () => void;
  onImportCapabilityPack: (source: "folder" | "archive") => void;
  onImportSkillFolder: () => void;
  onScanExtensionCatalog: () => void;
  onQueryChange: (value: string) => void;
  onOpenSettingsSection: (section: string) => void;
  onOpenChat: (options?: { openMapPanel?: boolean }) => void;
  onShowDetails: (title: string, target: string) => void;
  onClearDetails: () => void;
  onSetCapabilityActivation: (
    kind: "extension",
    id: string,
    descriptorHash: string,
    enabled: boolean,
    approved: boolean,
  ) => void;
};

/** Utilities & Extensions catalog view (skills, WASM capability packs, and MCP servers). */
export function ExtensionsView(props: ExtensionsViewProps) {
  const {
    sidebarCollapsed,
    runtimeReady,
    connectionSaved,
    activeProjectId,
    availableModels,
    activeConnectionId,
    modelId,
    workspaceGraphPresent,
    sourceSnapshotPresent,
    workspaceOpen,
    parallelWorkersEnabled,
    extensionCatalog,
    mcpCatalog,
    capabilityState,
    extensionQuery,
    extensionNotice,
    extensionBusy,
    selectedSkill,
    selectedSkillBody,
    nativeWindowAvailable,
    onExpandSidebar,
    onImportCapabilityPack,
    onImportSkillFolder,
    onScanExtensionCatalog,
    onQueryChange,
    onOpenSettingsSection,
    onOpenChat,
    onShowDetails,
    onClearDetails,
    onSetCapabilityActivation,
  } = props;

  const extensionIcon = (title: string): IconName => {
    if (title === "Source map") return "map";
    if (title === "Memory") return "shield";
    if (title === "Conversations") return "sessions";
    if (title === "Provider adapter") return "layers";
    if (title === "Browser research" || title === "Reddit adapter") return "search";
    if (title === "Vision capture") return "files";
    if (title === "Code reuse") return "file";
    return "bot";
  };

  const selectedModel = findModelForConnectionAndId(availableModels, activeConnectionId, modelId);
  const providerReady = runtimeReady && connectionSaved && Boolean(selectedModel);
  const projectReady = Boolean(activeProjectId) && runtimeReady;
  const mapReady = projectReady && workspaceGraphPresent && sourceSnapshotPresent;
  const providerStatus = !runtimeReady
    ? "Runtime unavailable"
    : !connectionSaved
      ? "Connect provider"
      : !selectedModel
        ? "Choose model"
        : "Ready";

  const discoveredSkillCards = (extensionCatalog?.skills ?? []).map((skill) => [
    skill.name,
    skill.description,
    capabilityState?.records.some((record) => record.kind === "skill" && record.id === skill.name && record.enabled)
      ? "Enabled"
      : "Disabled",
    "skill",
  ]);

  const discoveredExtensionCards = (extensionCatalog?.extensions ?? []).map((extension) => {
    const state = capabilityState?.records.find(
      (record) => record.kind === "extension" && record.id === extension.extension_id,
    );
    const approved =
      extension.wasm_plugin === true &&
      state?.descriptor_hash === extension.descriptor_hash &&
      state?.approved === true;
    const enabled = approved && state?.enabled === true;
    return [extension.extension_id, extension.description, enabled ? "Enabled" : approved ? "Approved" : "Available", "extension"];
  });

  const discoveredMcpCards = (mcpCatalog?.servers ?? []).map((server) => {
    const state = capabilityState?.records.find((record) => record.kind === "mcp" && record.id === server.server_id);
    return [
      server.server_id,
      `${server.description} · ${server.transport}`,
      state?.enabled ? "Enabled" : state?.approved ? "Approved" : "Metadata only",
      "mcp",
    ];
  });

  const installedCards = [
    [
      "Source map",
      "Explore your project’s files, symbols, and dependencies.",
      mapReady ? "Available" : !activeProjectId ? "Choose project" : !runtimeReady ? "Runtime unavailable" : "Index unavailable",
      "map",
    ],
    [
      "Memory",
      "Select a file in the project map to find related local memories.",
      mapReady ? "Available" : !activeProjectId ? "Choose project" : !runtimeReady ? "Runtime unavailable" : "Index unavailable",
      "memory",
    ],
    ["Conversations", "Continue chats saved in the current workspace.", workspaceOpen ? "Available" : "Workspace unavailable", "chat"],
    ["Provider adapter", "Choose the provider and model used for live replies.", providerStatus, "models"],
    ["Subagents", "Run parallel workers from a chat and follow their progress.", !parallelWorkersEnabled ? "Disabled" : providerReady ? "Ready" : providerStatus, "subagents"],
    ...discoveredSkillCards,
    ...discoveredExtensionCards,
    ...discoveredMcpCards,
  ];

  const isConfigured = (status: string) => status === "Available" || status === "Ready" || status === "Enabled";
  const readyCount = installedCards.filter(([, , status]) => isConfigured(status)).length;
  const discoveredSummaryParts = [
    extensionCatalog?.skills.length ? `${extensionCatalog.skills.length} ${extensionCatalog.skills.length === 1 ? "skill" : "skills"}` : null,
    extensionCatalog?.extensions.length ? `${extensionCatalog.extensions.length} ${extensionCatalog.extensions.length === 1 ? "plugin" : "plugins"}` : null,
    mcpCatalog?.servers.length ? `${mcpCatalog.servers.length} MCP` : null,
  ].filter((part): part is string => Boolean(part));

  const normalizedExtensionQuery = extensionQuery.trim().toLocaleLowerCase();
  const visibleCards = installedCards.filter(
    ([title, description]) => !normalizedExtensionQuery || `${title} ${description}`.toLocaleLowerCase().includes(normalizedExtensionQuery),
  );
  const selected = installedCards.find(([title]) => title === selectedSkill);
  const readyCards = visibleCards.filter(([, , status]) => isConfigured(status));
  const setupCards = visibleCards.filter(([, , status]) => !isConfigured(status));

  const openCapability = (title: string, target: string, status: string) => {
    if (target === "models") onOpenSettingsSection("Models");
    else if (target === "subagents") onOpenSettingsSection("Subagents");
    else if (target === "mcp") onOpenSettingsSection("MCP");
    else if (target === "skill") {
      if (status === "Enabled") onShowDetails(title, target);
      else onOpenSettingsSection("Skills");
    } else if (target === "extension") onShowDetails(title, target);
    else if ((target === "map" || target === "memory") && !activeProjectId) onOpenSettingsSection("Projects");
    else onOpenChat({ openMapPanel: target === "map" || target === "memory" });
  };

  const renderInstalledRow = ([title, description, status, target]: string[]) => (
    <div className={`extension-installed-row ${isConfigured(status) ? "active" : "attention"}`} key={`${target}:${title}`}>
      <span className="extension-installed-glyph">
        <Icon
          name={target === "mcp" ? "server" : target === "skill" ? "skill" : target === "extension" ? "blocks" : extensionIcon(title)}
          size={16}
        />
      </span>
      <div className="extension-installed-copy">
        <div className="extension-installed-title">
          <strong>{title}</strong>
          <span className="extension-local-tag">{status}</span>
        </div>
        <p className="extension-installed-note">{description}</p>
        {target === "extension" &&
          (() => {
            const plugin = extensionCatalog?.extensions.find((item) => item.extension_id === title && item.wasm_plugin === true);
            return plugin ? (
              <div className="extension-installed-details meta-inline-list">
                <span>Compute-only WASM</span>
                <span>
                  {plugin.tool_names.length} {plugin.tool_names.length === 1 ? "tool" : "tools"}
                </span>
                <span>no direct network or file access</span>
                <span>SHA-256 {plugin.module_sha256?.slice(0, 12) ?? "unavailable"}</span>
              </div>
            ) : (
              <div className="extension-installed-details">Metadata only; no executable tools are attached.</div>
            );
          })()}
        {target === "mcp" && (
          <div className="extension-installed-details">
            {status === "Enabled"
              ? "Tools enabled. Check the server connection in MCP settings."
              : status === "Approved"
                ? "Approved for setup. Configure and test the connection in MCP settings."
                : "Review this server in MCP settings before enabling its tools."}
          </div>
        )}
      </div>
      <div className="extension-installed-actions">
        <span className="extension-scope-chip">Local</span>
        {target === "extension" &&
          (() => {
            const plugin = extensionCatalog?.extensions.find((item) => item.extension_id === title && item.wasm_plugin === true);
            const hash = plugin?.descriptor_hash;
            if (!plugin || !hash) return null;
            const record = capabilityState?.records.find(
              (item) => item.kind === "extension" && item.id === title && item.descriptor_hash === hash,
            );
            const approved = record?.approved === true;
            const enabled = approved && record?.enabled === true;
            return (
              <>
                <button type="button" onClick={() => onSetCapabilityActivation("extension", title, hash, !enabled, true)}>
                  <Icon name={enabled ? "close" : "check"} size={14} state={enabled ? "active" : "idle"} />
                  {enabled ? "Disable" : approved ? "Enable" : "Approve & enable"}
                </button>
                {approved && !enabled && (
                  <button type="button" onClick={() => onSetCapabilityActivation("extension", title, hash, false, false)}>
                    Revoke
                  </button>
                )}
              </>
            );
          })()}
        <button type="button" disabled={target === "chat" && !workspaceOpen} onClick={() => openCapability(title, target, status)}>
          <Icon
            name={
              target === "extension" || (target === "skill" && status === "Enabled")
                ? "info"
                : (target === "map" || target === "memory") && !activeProjectId
                  ? "folder"
                  : target === "models" || target === "subagents" || target === "mcp" || target === "skill"
                    ? "sliders"
                    : "arrow-up"
            }
            size={14}
          />
          {target === "extension" || (target === "skill" && status === "Enabled")
            ? "Details"
            : (target === "map" || target === "memory") && !activeProjectId
              ? "Choose project"
              : target === "models" || target === "subagents" || target === "mcp" || target === "skill"
                ? isConfigured(status)
                  ? "Manage"
                  : "Set up"
                : "Open"}
        </button>
        <button
          className="extension-row-more"
          type="button"
          onClick={() => onShowDetails(title, target)}
          aria-label={`Details for ${title}`}
          title="Details"
        >
          <Icon name="more" size={16} />
        </button>
      </div>
    </div>
  );

  return (
    <main className="destination-page extensions-page">
      <header className="destination-header extension-header">
        <div className="extension-heading">
          {sidebarCollapsed && (
            <button className="icon-btn" type="button" onClick={onExpandSidebar} aria-label="Open navigation" title="Open navigation">
              <Icon name="sidebar" size={16} />
            </button>
          )}
          <div>
            <h1>Utilities</h1>
          </div>
        </div>
        <div className="extension-actions">
          <button
            className="settings-secondary"
            type="button"
            onClick={() => onImportCapabilityPack("folder")}
            disabled={extensionBusy || !nativeWindowAvailable}
          >
            <Icon name="folder" size={14} />
            Import folder
          </button>
          <button
            className="settings-secondary"
            type="button"
            onClick={() => onImportCapabilityPack("archive")}
            disabled={extensionBusy || !nativeWindowAvailable}
          >
            <Icon name="download" size={14} />
            Import ZIP
          </button>
          <button
            className="settings-secondary"
            type="button"
            onClick={onImportSkillFolder}
            disabled={extensionBusy || !nativeWindowAvailable}
          >
            <Icon name="skill" size={14} />
            Import skill
          </button>
          <button className="primary-extension-action" type="button" onClick={onScanExtensionCatalog} disabled={extensionBusy}>
            <Icon name="refresh" size={14} state={extensionBusy ? "loading" : "idle"} />
            {extensionBusy ? "Scanning…" : "Scan local catalog"}
          </button>
        </div>
      </header>
      <p className="capability-settings-help">Import copies and validates files without running code.</p>
      {extensionNotice && (
        <div className="extension-notice" role="status">
          {extensionNotice}
        </div>
      )}
      <div className="extension-toolbar">
        <div className="extension-local-summary">
          <strong>Local capabilities</strong>
          <span className="meta-inline-list">
            <span>
              {readyCount} {readyCount === 1 ? "capability" : "capabilities"} ready
            </span>
            {discoveredSummaryParts.map((part) => (
              <span key={part}>{part}</span>
            ))}
          </span>
        </div>
        <label className="extension-search">
          <Icon name="search" size={14} />
          <input
            value={extensionQuery}
            onChange={(event) => onQueryChange(event.target.value)}
            placeholder="Search local capabilities"
            aria-label="Search local capabilities"
          />
        </label>
      </div>
      {selected && (
        <article className="skill-detail">
          <div>
            <span className="eyebrow">Capability details</span>
            <h2>{selected[0]}</h2>
            <p>{selected[1]}</p>
            <small>{selected[2]}</small>
            {selected[3] === "skill" && selectedSkillBody && <pre className="skill-detail-body">{selectedSkillBody}</pre>}
          </div>
          <button type="button" onClick={onClearDetails} aria-label="Close capability details">
            <Icon name="close" size={14} />
            Close
          </button>
        </article>
      )}
      <div className="extension-installed-list">
        {setupCards.length > 0 && (
          <section className="extension-installed-group">
            <div className="extension-installed-group-label">
              Setup and details <span>{setupCards.length}</span>
            </div>
            {setupCards.map(renderInstalledRow)}
          </section>
        )}
        {readyCards.length > 0 && (
          <section className="extension-installed-group">
            <div className="extension-installed-group-label">
              Available and enabled <span>{readyCards.length}</span>
            </div>
            {readyCards.map(renderInstalledRow)}
          </section>
        )}
        {visibleCards.length === 0 && <div className="extension-installed-empty">No matching capabilities</div>}
      </div>
    </main>
  );
}
