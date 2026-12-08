import { lazy, Suspense, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, type ReactNode, type RefObject } from "react";
import type {
  ConversationInspection,
  ConversationSnapshot,
  MemoryFileRelation,
  MemoryFileRelationLinkRequest,
  MemoryFileRelationListRequest,
  MemoryFileRelationPage,
  MemoryFileRelationUnlinkRequest,
  MemoryRecord,
  PromptCacheUsage,
  RateLimitTelemetry,
  CacheEconomicsTelemetry,
  SourceSnapshot,
  WorkspaceChangesResult,
  WorkspaceDiffResult,
  WorkspaceFileResult,
} from "../protocol";
import {
  deriveSessionTelemetry,
  formatCountdownSeconds,
  formatUsdSavings,
} from "../cockpit_control_plane";
import type { WorkspaceGraph } from "../workspace_graph";
import VirtualizedTimeline from "../VirtualizedTimeline";
import { taskStateLabel } from "../task_state.js";
import { Icon, type IconName } from "./DesktopIcon";

const WorkspaceGraphView = lazy(() => import("../WorkspaceGraphView"));

export type WorkTab = "files" | "changes" | "map" | "activity" | "context";

export type ActivityTimelineItem = {
  icon: IconName;
  title: string;
  detail: string;
  timestamp: number;
};

export type WorkPanelViewProps = {
  workPanelRef: RefObject<HTMLElement | null>;
  searchRef: RefObject<HTMLInputElement | null>;
  workPanelModal: boolean;
  workPanelResizing: boolean;
  workPanelWidth: number;
  workPanelWidthMin: number;
  workPanelWidthMax: number;
  workbenchV2Enabled: boolean;
  workTab: WorkTab;
  activeProjectId: string | null;
  graphLoading: boolean;
  graphError: string | null;
  sourceSnapshot: SourceSnapshot | null;
  filteredFiles: SourceSnapshot["files"];
  fileFilter: string;
  selectedFile: string | null;
  selectedFileContent: WorkspaceFileResult | null;
  fileReadError: string | null;
  fileOpenNotice: string | null;
  workspaceChanges: WorkspaceChangesResult | null;
  changesError: string | null;
  selectedChangePath: string | null;
  selectedChangeDiff: WorkspaceDiffResult | null;
  workspaceGraph: WorkspaceGraph | null;
  conversation: ConversationSnapshot | null;
  conversationInspection: ConversationInspection | null;
  conversationLoading: boolean;
  conversationError: string | null;
  activeConversationId: string | null;
  selectedTaskState: string;
  activityItems: ActivityTimelineItem[];
  lastPromptCacheUsage: PromptCacheUsage | null;
  lastCacheEconomics?: CacheEconomicsTelemetry | null;
  lastRateLimit?: RateLimitTelemetry | null;
  nativeWindowAvailable: boolean;
  shortPath: (value: string | null | undefined, length?: number) => string;
  onSetWorkTab: (tab: WorkTab) => void;
  onClosePanel: () => void;
  onToggleProjectSwitcher: (trigger: HTMLElement) => void;
  onReloadGraph: (force?: boolean, reset?: boolean) => void;
  onFileFilterChange: (value: string) => void;
  onSelectFile: (relativePath: string) => void;
  onOpenSelectedExternal: () => void;
  onRefreshChanges: () => void;
  onSelectChangePath: (relativePath: string) => void;
  onLoadMemoriesForFile: (node: { path: string | null }, query?: string) => Promise<MemoryRecord[]>;
  onLoadFileMemoryRelations: (request: MemoryFileRelationListRequest) => Promise<MemoryFileRelationPage>;
  onLinkMemoryToFile: (request: MemoryFileRelationLinkRequest) => Promise<MemoryFileRelation>;
  onUnlinkFileMemoryRelation: (request: MemoryFileRelationUnlinkRequest) => Promise<boolean>;
  onPointerDownResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerMoveResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerUpResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerCancelResize: (pointerId: number) => void;
  onLostPointerCaptureResize: () => void;
  onKeyDownResize: (event: ReactKeyboardEvent<HTMLDivElement>) => void;
};

/** Right-side inspector pane for Files, Tracked Changes, Focus Graph, Task Activity, and Context Cockpit. */
export function WorkPanelView(props: WorkPanelViewProps) {
  const {
    workPanelRef,
    searchRef,
    workPanelModal,
    workPanelResizing,
    workPanelWidth,
    workPanelWidthMin,
    workPanelWidthMax,
    workbenchV2Enabled,
    workTab,
    activeProjectId,
    graphLoading,
    graphError,
    sourceSnapshot,
    filteredFiles,
    fileFilter,
    selectedFile,
    selectedFileContent,
    fileReadError,
    fileOpenNotice,
    workspaceChanges,
    changesError,
    selectedChangePath,
    selectedChangeDiff,
    workspaceGraph,
    conversation,
    conversationInspection,
    conversationLoading,
    conversationError,
    activeConversationId,
    selectedTaskState,
    activityItems,
    lastPromptCacheUsage,
    lastCacheEconomics = null,
    lastRateLimit = null,
    nativeWindowAvailable,
    shortPath,
    onSetWorkTab,
    onClosePanel,
    onToggleProjectSwitcher,
    onReloadGraph,
    onFileFilterChange,
    onSelectFile,
    onOpenSelectedExternal,
    onRefreshChanges,
    onSelectChangePath,
    onLoadMemoriesForFile,
    onLoadFileMemoryRelations,
    onLinkMemoryToFile,
    onUnlinkFileMemoryRelation,
    onPointerDownResize,
    onPointerMoveResize,
    onPointerUpResize,
    onPointerCancelResize,
    onLostPointerCaptureResize,
    onKeyDownResize,
  } = props;

  const selected = sourceSnapshot?.files.find((file) => file.relative_path === selectedFile);
  const selectedDiff = selectedChangeDiff;
  const telemetry = deriveSessionTelemetry({
    usage: lastPromptCacheUsage,
    cacheEconomics: lastCacheEconomics ?? conversationInspection?.context.cache_economics ?? null,
    rateLimit: lastRateLimit ?? conversationInspection?.context.rate_limit ?? null,
    contextTokens: conversationInspection?.context.token_count ?? null,
    contextBudget: conversationInspection?.context.token_budget ?? null,
  });
  const cacheUsageSummary = lastPromptCacheUsage
    ? `${lastPromptCacheUsage.cache_status} (${lastPromptCacheUsage.cached_read_tokens.toLocaleString()} read, ${lastPromptCacheUsage.cache_write_tokens.toLocaleString()} written, ${lastPromptCacheUsage.provider_input_tokens.toLocaleString()} provider input)`
    : null;
  const workTabLabels: Record<WorkTab, string> = {
    files: "Files",
    changes: "Changes",
    map: "Focus Graph",
    activity: "Activity",
    context: "Context",
  };
  const projectEmptyState = !activeProjectId ? (
    <div className="panel-empty-state">
      <Icon name="folder" size={14} />
      <h3>Bring a project into scope</h3>
      <p>Choose a project to explore its files and source map.</p>
      <button className="settings-secondary" type="button" onClick={(event) => onToggleProjectSwitcher(event.currentTarget)}>
        <Icon name="folder" size={14} />
        Choose project
      </button>
    </div>
  ) : graphLoading ? (
    <div className="panel-empty-state" role="status">
      <Icon name="refresh" size={14} state="loading" />
      <h3>Reading project files</h3>
      <p>Opening local index…</p>
    </div>
  ) : graphError ? (
    <div className="panel-empty-state" role="alert">
      <Icon name="info" size={14} />
      <h3>Unable to read this project</h3>
      <p>{graphError}</p>
      <button className="settings-secondary" type="button" onClick={() => onReloadGraph(true)}>
        <Icon name="refresh" size={14} />
        Try again
      </button>
    </div>
  ) : null;

  type FileTreeFolder = {
    folders: Map<string, FileTreeFolder>;
    files: SourceSnapshot["files"];
  };
  const fileTreeRoot: FileTreeFolder = { folders: new Map(), files: [] };
  for (const file of filteredFiles) {
    const parts = file.relative_path.split(/[\\/]/).filter(Boolean);
    let folder = fileTreeRoot;
    for (const part of parts.slice(0, -1)) {
      let child = folder.folders.get(part);
      if (!child) {
        child = { folders: new Map(), files: [] };
        folder.folders.set(part, child);
      }
      folder = child;
    }
    folder.files.push(file);
  }
  const [collapsedFolders, setCollapsedFolders] = useState<Record<string, boolean>>({});
  const renderFileTree = (folder: FileTreeFolder, depth = 0, prefix = ""): ReactNode => (
    <>
      {[...folder.folders.entries()]
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([name, child]) => {
          const folderKey = prefix ? `${prefix}/${name}` : name;
          const collapsed = !fileFilter.trim() && Boolean(collapsedFolders[folderKey]);
          return (
            <div key={folderKey}>
              <button
                type="button"
                className="file-tree-row file-tree-folder"
                aria-expanded={!collapsed}
                style={{ paddingLeft: 12 + depth * 14 }}
                onClick={() =>
                  setCollapsedFolders((prev) => ({
                    ...prev,
                    [folderKey]: !prev[folderKey],
                  }))
                }
              >
                <Icon name={collapsed ? "chevron-right" : "chevron-down"} size={12} />
                <Icon name="folder" size={14} />
                <span className="file-tree-name">{name}</span>
              </button>
              {!collapsed && renderFileTree(child, depth + 1, folderKey)}
            </div>
          );
        })}
      {folder.files
        .slice()
        .sort((left, right) => left.relative_path.localeCompare(right.relative_path))
        .map((file) => (
          <button
            className={`file-tree-row ${selectedFile === file.relative_path ? "active" : ""}`}
            style={{ paddingLeft: 12 + depth * 14 + 16 }}
            key={file.relative_path}
            type="button"
            title={file.relative_path}
            onClick={() => onSelectFile(file.relative_path)}
          >
            <Icon name="file" size={14} />
            <span className="file-tree-name">{file.relative_path.split(/[\\/]/).filter(Boolean).at(-1) ?? file.relative_path}</span>
          </button>
        ))}
    </>
  );

  return (
    <aside
      data-workbench-pane="inspector"
      ref={workPanelRef}
      className="work-panel"
      role={workPanelModal ? "dialog" : undefined}
      aria-modal={workPanelModal ? true : undefined}
      aria-label="Workspace panel"
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          onClosePanel();
          return;
        }
        if (!workPanelModal || event.key !== "Tab") return;
        const controls = Array.from(
          event.currentTarget.querySelectorAll<HTMLElement>(
            'button:not([disabled]):not([tabindex="-1"]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex="0"]',
          ),
        ).filter((element) => element.getClientRects().length > 0);
        const first = controls[0];
        const last = controls[controls.length - 1];
        if ((event.shiftKey && document.activeElement === first) || (!event.shiftKey && document.activeElement === last)) {
          event.preventDefault();
          (event.shiftKey ? last : first)?.focus();
        }
      }}
    >
      <div
        className={`work-panel-resize no-drag${workPanelResizing ? " is-resizing" : ""}`}
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize workspace panel"
        aria-valuemin={workPanelWidthMin}
        aria-valuemax={workPanelWidthMax}
        aria-valuenow={Math.max(workPanelWidthMin, Math.min(workPanelWidthMax, workPanelWidth))}
        aria-valuetext={`${Math.max(workPanelWidthMin, Math.min(workPanelWidthMax, workPanelWidth))} pixels`}
        tabIndex={0}
        onPointerDown={onPointerDownResize}
        onPointerMove={onPointerMoveResize}
        onPointerUp={onPointerUpResize}
        onPointerCancel={(event) => onPointerCancelResize(event.pointerId)}
        onLostPointerCapture={onLostPointerCaptureResize}
        onKeyDown={onKeyDownResize}
      />
      <div className="work-panel-main">
        <div className="work-panel-header" data-tauri-drag-region="true">
          <div
            className="work-panel-direct-tabs no-drag"
            role="tablist"
            aria-label="Workspace panel tabs"
            onKeyDown={(event) => {
              const tabs = (Object.keys(workTabLabels) as WorkTab[]).filter((tab) => workbenchV2Enabled || tab !== "changes");
              const current = tabs.indexOf(workTab);
              const next =
                event.key === "ArrowRight"
                  ? (current + 1) % tabs.length
                  : event.key === "ArrowLeft"
                    ? (current - 1 + tabs.length) % tabs.length
                    : event.key === "Home"
                      ? 0
                      : event.key === "End"
                        ? tabs.length - 1
                        : -1;
              if (next < 0) return;
              event.preventDefault();
              onSetWorkTab(tabs[next]);
              event.currentTarget.querySelectorAll<HTMLButtonElement>("[role=tab]")[next]?.focus();
            }}
          >
            {(Object.keys(workTabLabels) as WorkTab[])
              .filter((tab) => workbenchV2Enabled || tab !== "changes")
              .map((tab) => (
                <button
                  key={tab}
                  id={`inspector-tab-${tab}`}
                  className={`work-panel-tab-button ${tab === workTab ? "active" : ""}`}
                  type="button"
                  role="tab"
                  aria-selected={tab === workTab}
                  aria-controls="inspector-panel"
                  tabIndex={tab === workTab ? 0 : -1}
                  onClick={() => onSetWorkTab(tab)}
                >
                  <span>{workTabLabels[tab]}</span>
                </button>
              ))}
          </div>
          <button
            className="work-panel-close no-drag"
            type="button"
            onClick={onClosePanel}
            aria-label="Close details"
            title="Close details"
          >
            <Icon name="close" size={16} />
          </button>
        </div>

        <div id="inspector-panel" className="work-panel-body" role="tabpanel" aria-labelledby={`inspector-tab-${workTab}`} tabIndex={0}>
          {workTab === "files" &&
            (projectEmptyState ?? (
              <div className="file-panel">
                <div className="panel-title">
                  <div>
                    <span className="eyebrow">Explorer</span>
                    <strong>Project files</strong>
                  </div>
                  <span className="file-count">{sourceSnapshot?.files.length ?? "—"}</span>
                </div>
                <label className="file-search">
                  <Icon name="search" size={14} />
                  <input
                    ref={searchRef}
                    value={fileFilter}
                    onChange={(event) => onFileFilterChange(event.target.value)}
                    placeholder="Search files"
                    aria-label="Search files"
                  />
                </label>
                <div className="file-tree">
                  {filteredFiles.length ? (
                    renderFileTree(fileTreeRoot)
                  ) : (
                    <p className="panel-empty">{fileFilter.trim() ? "No files match this search." : "No files have been indexed in this project."}</p>
                  )}
                </div>
                {selected && (
                  <div className="source-viewer">
                    <div className="source-viewer-header">
                      <div>
                        <span className="eyebrow">Source</span>
                        <strong title={selected.relative_path}>{selected.relative_path}</strong>
                      </div>
                      <button
                        className="settings-secondary"
                        type="button"
                        onClick={onOpenSelectedExternal}
                        disabled={!nativeWindowAvailable}
                        title={nativeWindowAvailable ? "Open in the operating system’s default editor" : "Available in the desktop app"}
                      >
                        <Icon name="external" size={14} />
                        Open externally
                      </button>
                    </div>
                    <div className="source-viewer-meta">
                      <span>{selected.language || "Plain text"}</span>
                      <span>{selectedFileContent?.size_bytes.toLocaleString() ?? Math.round(selected.size_bytes)} bytes</span>
                    </div>
                    {selectedFileContent?.source === "PREVIEW_ONLY" && (
                      <p className="preview-data-note" role="note">
                        Preview only · local file contents are not available in the browser.
                      </p>
                    )}
                    {fileReadError ? (
                      <p className="panel-error" role="alert">
                        {fileReadError}
                      </p>
                    ) : selectedFileContent ? (
                      <pre className="source-viewer-content" role="region" tabIndex={0} aria-label={`Source contents of ${selected.relative_path}`}>
                        {selectedFileContent.content}
                      </pre>
                    ) : (
                      <p className="panel-empty" role="status">
                        Opening file…
                      </p>
                    )}
                    {fileOpenNotice && (
                      <p className="panel-notice" role="status">
                        {fileOpenNotice}
                      </p>
                    )}
                  </div>
                )}
              </div>
            ))}

          {workTab === "changes" &&
            (projectEmptyState ?? (
              <div className="changes-panel">
                <div className="panel-title">
                  <div>
                    <span className="eyebrow">Review</span>
                    <strong>Tracked changes</strong>
                  </div>
                  <button className="settings-secondary" type="button" onClick={onRefreshChanges}>
                    <Icon name="refresh" size={14} />
                    Refresh
                  </button>
                </div>
                <p className="changes-source-note">Compared with the current Git HEAD. Untracked files are not included.</p>
                {workspaceChanges?.source === "PREVIEW_ONLY" && (
                  <p className="preview-data-note" role="note">
                    Preview only · open the desktop app to inspect local Git changes.
                  </p>
                )}
                {workspaceChanges?.truncated && (
                  <p className="panel-notice" role="status">
                    The list is capped at 200 tracked files.
                  </p>
                )}
                {changesError ? (
                  <p className="panel-error" role="alert">
                    {changesError}
                  </p>
                ) : workspaceChanges ? (
                  workspaceChanges.entries.length ? (
                    <div className="changes-layout">
                      <ul className="changes-list" aria-label="Changed files">
                        {workspaceChanges.entries.map((entry) => (
                          <li key={entry.relative_path}>
                            <button
                              className={`changes-file ${selectedChangePath === entry.relative_path ? "active" : ""}`}
                              type="button"
                              aria-current={selectedChangePath === entry.relative_path ? "true" : undefined}
                              onClick={() => onSelectChangePath(entry.relative_path)}
                            >
                              <Icon name="file" size={14} />
                              <span>{entry.relative_path}</span>
                            </button>
                          </li>
                        ))}
                      </ul>
                      <section className="changes-diff" aria-label="Selected file diff">
                        <div className="changes-diff-heading">
                          <strong title={selectedDiff?.relative_path ?? selectedChangePath ?? ""}>
                            {selectedDiff?.relative_path ?? selectedChangePath}
                          </strong>
                          <span>{selectedDiff?.source}</span>
                        </div>
                        {selectedDiff?.truncated && (
                          <p className="panel-notice" role="status">
                            This diff is truncated at 256 KiB.
                          </p>
                        )}
                        {selectedDiff ? (
                          <pre tabIndex={0}>{selectedDiff.diff || "No textual diff is available for this file."}</pre>
                        ) : (
                          <p className="panel-empty" role="status">
                            Loading diff…
                          </p>
                        )}
                      </section>
                    </div>
                  ) : (
                    <div className="panel-empty-state">
                      <Icon name="check" size={14} />
                      <span>No tracked changes against HEAD.</span>
                    </div>
                  )
                ) : (
                  <div className="panel-empty-state" role="status">
                    <Icon name="refresh" size={14} state="loading" />
                    <span>Checking workspace against HEAD…</span>
                  </div>
                )}
              </div>
            ))}

          {workTab === "map" &&
            (projectEmptyState ?? (
              <div className="map-panel">
                {workspaceGraph && sourceSnapshot ? (
                  <Suspense
                    fallback={
                      <div className="panel-empty-state" role="status">
                        <Icon name="refresh" size={14} state="loading" />
                        <span>Loading Focus Graph…</span>
                      </div>
                    }
                  >
                    <WorkspaceGraphView
                      graph={workspaceGraph}
                      loadMemories={onLoadMemoriesForFile}
                      loadFileRelations={onLoadFileMemoryRelations}
                      linkMemoryToFile={onLinkMemoryToFile}
                      unlinkFileRelation={onUnlinkFileMemoryRelation}
                    />
                  </Suspense>
                ) : (
                  <div className="panel-empty-state">
                    <Icon name="map" size={14} />
                    <span>{graphLoading ? "Preparing local source map…" : "No source map indexed yet."}</span>
                    {!graphLoading && (
                      <button className="settings-secondary" type="button" onClick={() => onReloadGraph(true, true)}>
                        <Icon name="refresh" size={14} state={graphLoading ? "loading" : "idle"} />
                        Reload index
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}

          {workTab === "activity" && (
            <div className="activity-panel">
              <div className="panel-title">
                <div>
                  <span className="eyebrow">Task timeline</span>
                  <strong>Activity</strong>
                </div>
                {conversation && (
                  <span className="status-chip">
                    <i />
                    {selectedTaskState === "RUNNING" || selectedTaskState === "CANCELLING"
                      ? taskStateLabel(selectedTaskState)
                      : "Idle"}
                  </span>
                )}
              </div>
              {conversationInspection?.timeline.length ? (
                <VirtualizedTimeline items={[...conversationInspection.timeline].reverse()} />
              ) : activityItems.length ? (
                activityItems.map((item) => (
                  <div className="activity-item" key={`${item.title}-${item.timestamp}-${item.detail}`}>
                    <span className="activity-icon">
                      <Icon name={item.icon} size={14} />
                    </span>
                    <div>
                      <strong>{item.title}</strong>
                      <small>{item.detail}</small>
                    </div>
                  </div>
                ))
              ) : (
                <div className="panel-empty-state">
                  <Icon name="activity" size={14} />
                  <span>
                    {conversationError ??
                      (conversationLoading
                        ? "Loading activity…"
                        : activeConversationId
                          ? "No activity recorded yet."
                          : "Open a chat to inspect its timeline.")}
                  </span>
                </div>
              )}
            </div>
          )}

          {workTab === "context" && (
            <div className="context-panel">
              <div className="panel-title">
                <div>
                  <span className="eyebrow">Context cockpit</span>
                  <strong>What AEGIS used</strong>
                </div>
                <span className="status-chip">{conversationInspection?.context.status ?? "Unknown"}</span>
              </div>
              {conversationInspection ? (
                <>
                  <div className="context-metrics">
                    <div>
                      <span>Selected items</span>
                      <strong>
                        {conversationInspection.context.inclusion?.selected_count ??
                          conversationInspection.context.item_count ??
                          0}
                      </strong>
                    </div>
                    <div>
                      <span title="Rendered UTF-8 byte heuristic; this is not provider billing usage.">Estimated tokens</span>
                      <strong>{conversationInspection.context.token_count ?? "—"}</strong>
                    </div>
                    <div>
                      <span>Saved history turns</span>
                      <strong>{conversationInspection.context.history_turn_count}</strong>
                    </div>
                  </div>
                  {conversationInspection.context.inclusion && (
                    <section className="context-delivery" aria-label="Final context inclusion">
                      <div className="context-detail">
                        <span>Prompt length</span>
                        <code>
                          {conversationInspection.context.inclusion.prompt_chars.toLocaleString()} /{" "}
                          {conversationInspection.context.inclusion.prompt_limit_chars.toLocaleString()} chars
                        </code>
                      </div>
                      <div className="context-detail">
                        <span>Included / omitted</span>
                        <code>
                          {conversationInspection.context.inclusion.included_count} /{" "}
                          {conversationInspection.context.inclusion.omitted_count}
                        </code>
                      </div>
                      {conversationInspection.context.inclusion.deduplicated_turn_count > 0 && (
                        <div className="context-detail">
                          <span>Exact transcript overlap</span>
                          <code>{conversationInspection.context.inclusion.deduplicated_turn_count} turns removed</code>
                        </div>
                      )}
                      {conversationInspection.context.inclusion.omitted_reasons.length > 0 && (
                        <p className="context-redaction" role="status">
                          Omitted because the rendered prompt reached its local character limit.
                        </p>
                      )}
                      <div className="context-detail">
                        <span>Adapter payload</span>
                        <code>
                          {conversationInspection.context.request_attempt
                            ? `Dispatch attempted (${conversationInspection.context.request_attempt.payload_bytes.toLocaleString()} B) · ${shortPath(
                                conversationInspection.context.request_attempt.payload_sha256,
                                22,
                              )}`
                            : "Prepared · no dispatch captured"}
                        </code>
                      </div>
                      {conversationInspection.context.request_attempt && (
                        <p className="context-redaction" role="status">
                          Dispatch was attempted; provider receipt and model use are unknown.
                        </p>
                      )}
                    </section>
                  )}
                  <div className="context-detail">
                    <span>Source revision</span>
                    <code>{shortPath(conversationInspection.context.source_revision, 22)}</code>
                  </div>
                  <div className="context-detail">
                    <span>Selected manifest</span>
                    <code>{shortPath(conversationInspection.context.context_manifest_hash, 22)}</code>
                  </div>
                  <div className="context-detail">
                    <span>Selector</span>
                    <code>{conversationInspection.context.selection_backend ?? "—"}</code>
                  </div>
                  {cacheUsageSummary && (
                    <div className="context-detail">
                      <span>Last response cache</span>
                      <code>{cacheUsageSummary}</code>
                    </div>
                  )}
                  {telemetry.cacheHitRatio !== null && (
                    <div className="context-detail">
                      <span>Cache hit ratio &amp; savings</span>
                      <code>
                        {Math.round(telemetry.cacheHitRatio * 100)}% hit
                        {telemetry.estimatedSavingsUsd !== null
                          ? ` · ${formatUsdSavings(telemetry.estimatedSavingsUsd)} saved`
                          : ""}
                      </code>
                    </div>
                  )}
                  {telemetry.rateLimitSource === "response_headers" && (
                    <div className="context-detail">
                      <span>API rate limit</span>
                      <code>
                        {telemetry.rateLimitStatus}
                        {telemetry.remainingRequests !== null
                          ? ` · ${telemetry.remainingRequests} req left`
                          : ""}
                        {telemetry.resetCountdownSeconds !== null
                          ? ` · resets ${formatCountdownSeconds(telemetry.resetCountdownSeconds)}`
                          : ""}
                      </code>
                    </div>
                  )}
                  <p className="context-redaction">
                    Prompts, tool arguments, provider output, and serialized payloads remain hidden. Included context does not confirm provider receipt or model use.
                  </p>
                </>
              ) : (
                <div className="panel-empty-state">
                  <Icon name="layers" size={14} />
                  <span>
                    {conversationError ??
                      (conversationLoading
                        ? "Loading context…"
                        : activeConversationId
                          ? "Context manifest loads with the active chat."
                          : "Open a chat to inspect its context manifest.")}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
