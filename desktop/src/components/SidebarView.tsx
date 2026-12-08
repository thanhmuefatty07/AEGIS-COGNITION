import { lazy, Suspense, useRef, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, type RefObject } from "react";
import type { Conversation, ConversationSnapshot, DesktopRunStatus, WorkspaceSnapshot } from "../protocol";
import { deriveTaskState, taskStateLabel } from "../task_state.js";
import { AegisBrandLogo, Icon } from "./DesktopIcon";

const SidebarActionMenu = lazy(() =>
  import("./SidebarActionMenu").then((m) => ({ default: m.SidebarActionMenu })),
);

export type SidebarViewProps = {
  sidebarCollapsed: boolean;
  workPanelModal: boolean;
  destination: "chat" | "settings" | "plugins";
  workspace: WorkspaceSnapshot | null;
  conversationActionBusy: boolean;
  projectSwitcherBusy: boolean;
  activeProjectId: string | null;
  activeProjectName: string | null;
  activeProjectPath: string | null;
  projectSwitcherOpen: boolean;
  projectMenuOpen: boolean;
  projectSwitcherTriggerRef: RefObject<HTMLButtonElement | null>;
  sidebarConversations: Conversation[];
  activeConversationId: string | null;
  conversation: ConversationSnapshot | null;
  desktopRunStatuses: Record<string, DesktopRunStatus>;
  sessionMenuOpen: string | null;
  sidebarResizing: boolean;
  sidebarWidthMin: number;
  sidebarWidthMax: number;
  clampedSidebarWidth: number;
  displaySessionTitle: (title: string) => string;
  formatTime: (value: number) => string;
  onOpenDestination: (next: "chat" | "settings" | "plugins") => void;
  onOpenQuickOpen: () => void;
  onStartNewTask: () => void;
  onToggleSidebar: () => void;
  onToggleProjectSwitcher: (trigger: HTMLElement) => void;
  onToggleProjectMenu: () => void;
  onSwitchProjectFromMenu: () => void;
  onOpenProjectSettings: () => void;
  onSelectConversation: (id: string) => void;
  onToggleSessionMenu: (id: string) => void;
  onCloseSessionMenu?: () => void;
  onCloseProjectMenu?: () => void;
  onInspectConversation: (id: string, tab: "activity" | "context") => void;
  onPointerDownResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerMoveResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerUpResize: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerCancelResize: (pointerId: number) => void;
  onLostPointerCaptureResize: () => void;
  onKeyDownResize: (event: ReactKeyboardEvent<HTMLDivElement>) => void;
};

/** Left navigation rail for projects, tasks, Utilities, Settings, and resizable width handle. */
export function SidebarView({
  sidebarCollapsed,
  workPanelModal,
  destination,
  workspace,
  conversationActionBusy,
  projectSwitcherBusy,
  activeProjectId,
  activeProjectName,
  activeProjectPath,
  projectSwitcherOpen,
  projectMenuOpen,
  projectSwitcherTriggerRef,
  sidebarConversations,
  activeConversationId,
  conversation,
  desktopRunStatuses,
  sessionMenuOpen,
  sidebarResizing,
  sidebarWidthMin,
  sidebarWidthMax,
  clampedSidebarWidth,
  displaySessionTitle,
  formatTime,
  onOpenDestination,
  onOpenQuickOpen,
  onStartNewTask,
  onToggleSidebar,
  onToggleProjectSwitcher,
  onToggleProjectMenu,
  onSwitchProjectFromMenu,
  onOpenProjectSettings,
  onSelectConversation,
  onToggleSessionMenu,
  onCloseSessionMenu,
  onCloseProjectMenu,
  onInspectConversation,
  onPointerDownResize,
  onPointerMoveResize,
  onPointerUpResize,
  onPointerCancelResize,
  onLostPointerCaptureResize,
  onKeyDownResize,
}: SidebarViewProps) {
  const sessionMenuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const projectMenuTriggerRef = useRef<HTMLButtonElement | null>(null);

  const renderSessionRow = (item: Conversation) => {
    const run = desktopRunStatuses[item.conversation_id] ?? null;
    const taskState = deriveTaskState(
      item.conversation_id === activeConversationId ? conversation : null,
      run,
    );
    const showTaskState = run !== null || (item.conversation_id === activeConversationId && conversation !== null);
    return (
      <div
        className={`session-row-wrap thread-item ${item.conversation_id === activeConversationId ? "active" : ""}`}
        data-sidebar-session-row
        key={item.conversation_id}
      >
        <button
          className="session-row thread-item-main"
          type="button"
          aria-current={item.conversation_id === activeConversationId ? "true" : undefined}
          disabled={conversationActionBusy || projectSwitcherBusy}
          onClick={() => onSelectConversation(item.conversation_id)}
        >
          <span className="session-info">
            <strong className="thread-item-title">{displaySessionTitle(item.title)}</strong>
            <small>{formatTime(item.updated_at_ms)}</small>
          </span>
          {showTaskState && (
            <span className={`task-state-badge task-state-${taskState.toLocaleLowerCase()}`}>
              {taskStateLabel(taskState)}
            </span>
          )}
        </button>
        <button
          ref={sessionMenuOpen === item.conversation_id ? sessionMenuTriggerRef : undefined}
          className="session-row-action thread-item-more"
          type="button"
          disabled={conversationActionBusy || projectSwitcherBusy}
          aria-haspopup="menu"
          aria-expanded={sessionMenuOpen === item.conversation_id}
          aria-label={`More actions for ${displaySessionTitle(item.title)}`}
          title="More actions"
          onClick={(event) => {
            sessionMenuTriggerRef.current = event.currentTarget;
            onToggleSessionMenu(item.conversation_id);
          }}
        >
          <Icon name="more" size={16} />
        </button>
        {sessionMenuOpen === item.conversation_id && (
          <Suspense fallback={null}>
            <SidebarActionMenu
              className="session-row-menu"
              anchorRef={sessionMenuTriggerRef}
              items={[
                { label: "Open activity", onSelect: () => onInspectConversation(item.conversation_id, "activity") },
                { label: "Inspect context", onSelect: () => onInspectConversation(item.conversation_id, "context") },
              ]}
              onClose={() => {
                if (onCloseSessionMenu) onCloseSessionMenu();
                else if (sessionMenuOpen === item.conversation_id) onToggleSessionMenu(item.conversation_id);
              }}
            />
          </Suspense>
        )}
      </div>
    );
  };

  return (
    <aside
      data-workbench-pane="navigator"
      className={`sidebar sidebar-surface ${sidebarCollapsed ? "collapsed" : ""}`}
      aria-label="Task navigation"
      inert={workPanelModal}
    >
      <div className="sidebar-header sidebar-brand" data-tauri-drag-region="true">
        <button className="brand no-drag" type="button" onClick={() => onOpenDestination("chat")} aria-label="Home" title="Home">
          <AegisBrandLogo />
          {!sidebarCollapsed && <span>AEGIS</span>}
        </button>
        <div className="sidebar-header-actions no-drag">
          {!sidebarCollapsed && (
            <button
              className="sidebar-toolbar-button sidebar-header-action"
              type="button"
              onClick={onOpenQuickOpen}
              aria-label="Search"
              title="Search"
            >
              <Icon name="search" size={16} />
            </button>
          )}
          {sidebarCollapsed && (
            <button
              className="new-task compact-new-task"
              type="button"
              onClick={onStartNewTask}
              disabled={!workspace || conversationActionBusy || projectSwitcherBusy}
              aria-label="New chat"
              title="New chat"
            >
              <Icon name="plus" size={16} />
            </button>
          )}
          <button className="sidebar-toggle" type="button" onClick={onToggleSidebar} aria-label="Toggle sidebar" aria-expanded={!sidebarCollapsed}>
            <Icon name="sidebar" size={16} />
          </button>
        </div>
      </div>

      <div className="sidebar-body sidebar-scroll no-drag">
        {!sidebarCollapsed && (
          <nav className="reference-primary-nav" aria-label="Primary navigation">
            <button
              className="reference-nav-item new-chat-command"
              type="button"
              onClick={onStartNewTask}
              disabled={!workspace || conversationActionBusy || projectSwitcherBusy}
            >
              <span className="reference-nav-icon">
                <Icon name="new-chat" size={14} />
              </span>
              <span>New chat</span>
            </button>
            <button
              className={`reference-nav-item ${destination === "plugins" ? "active" : ""}`}
              type="button"
              aria-current={destination === "plugins" ? "page" : undefined}
              onClick={() => onOpenDestination("plugins")}
            >
              <span className="reference-nav-icon">
                <Icon name="utilities" size={14} />
              </span>
              <span>Utilities</span>
            </button>
          </nav>
        )}

        <div className="sidebar-group project-group">
          {!sidebarCollapsed && (
            <div className="sidebar-list-toolbar sidebar-label-with-action" data-sidebar-section="projects">
              <span className="sidebar-list-label sidebar-label">Project</span>
              <span className="project-switcher-anchor">
                <button
                  ref={projectSwitcherTriggerRef}
                  className="sidebar-toolbar-button project-switcher-trigger"
                  type="button"
                  onClick={(event) => onToggleProjectSwitcher(event.currentTarget)}
                  aria-label={activeProjectId ? "Switch project" : "Choose project"}
                  aria-haspopup="dialog"
                  aria-expanded={projectSwitcherOpen}
                  title={activeProjectId ? "Switch project" : "Choose project"}
                >
                  <Icon name="new-project" size={16} />
                </button>
              </span>
            </div>
          )}

          {activeProjectId ? (
            <div className="project-row-wrap sidebar-session-group-header">
              <button
                className="project-row sidebar-session-group-title project-switcher-trigger"
                type="button"
                onClick={(event) => onToggleProjectSwitcher(event.currentTarget)}
                title={activeProjectPath ?? "Switch project"}
                aria-haspopup="dialog"
                aria-expanded={projectSwitcherOpen}
              >
                <span className="project-chevron">
                  <Icon name="chevron-down" size={12} />
                </span>
                <span className="project-icon">
                  <Icon name="folder" size={14} />
                </span>
                {!sidebarCollapsed && <span className="project-name">{activeProjectName ?? "Project"}</span>}
              </button>
              {!sidebarCollapsed && (
                <span className="project-menu-anchor">
                  <button
                    ref={projectMenuTriggerRef}
                    className="project-row-action project-menu-button"
                    type="button"
                    onClick={onToggleProjectMenu}
                    aria-label="More project actions"
                    aria-haspopup="menu"
                    aria-expanded={projectMenuOpen}
                    title="More project actions"
                  >
                    <Icon name="more" size={16} />
                  </button>
                  {projectMenuOpen && (
                    <Suspense fallback={null}>
                      <SidebarActionMenu
                        className="project-row-menu"
                        anchorRef={projectMenuTriggerRef}
                        groupLabel="Project actions"
                        items={[
                          { label: "Switch project", onSelect: onSwitchProjectFromMenu },
                          { label: "Project settings", onSelect: onOpenProjectSettings },
                        ]}
                        onClose={() => {
                          if (onCloseProjectMenu) onCloseProjectMenu();
                          else if (projectMenuOpen) onToggleProjectMenu();
                        }}
                      />
                    </Suspense>
                  )}
                </span>
              )}
            </div>
          ) : (
            !sidebarCollapsed && (
              <button
                className="project-row project-row-empty"
                type="button"
                onClick={(event) => onToggleProjectSwitcher(event.currentTarget)}
                aria-haspopup="dialog"
                aria-expanded={projectSwitcherOpen}
              >
                <Icon name="folder" size={14} />
                <span>Choose a project</span>
              </button>
            )
          )}
        </div>

        <div className="sidebar-group project-group sidebar-session-group">
          {!sidebarCollapsed && (
            <div className="sidebar-list-toolbar">
              <span className="sidebar-list-label sidebar-label">{activeProjectId ? "Project tasks" : "Local tasks"}</span>
            </div>
          )}
          {!sidebarCollapsed && (
            <div className="sidebar-session-group-body">
              <div className="sidebar-session-group-list">
                {sidebarConversations.length === 0 ? <div className="project-subrow">No tasks yet</div> : sidebarConversations.map(renderSessionRow)}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="sidebar-footer sidebar-bottom no-drag">
        <div className="footer-actions">
          <button
            className={`footer-action utility-row ${destination === "settings" ? "active" : ""}`}
            type="button"
            aria-current={destination === "settings" ? "page" : undefined}
            onClick={() => onOpenDestination("settings")}
            title="Settings"
            aria-label="Settings"
          >
            <span>
              <Icon name="settings" size={14} />
            </span>
            {!sidebarCollapsed && <span className="utility-label">Settings</span>}
          </button>
          {sidebarCollapsed && (
            <button
              className={`footer-action utility-row ${destination === "plugins" ? "active" : ""}`}
              type="button"
              aria-current={destination === "plugins" ? "page" : undefined}
              onClick={() => onOpenDestination("plugins")}
              title="Utilities"
              aria-label="Utilities"
            >
              <span>
                <Icon name="utilities" size={14} />
              </span>
            </button>
          )}
        </div>
        {!sidebarCollapsed && <div className="footer-build sidebar-version" aria-hidden="true" />}
      </div>

      <div
        className={`sidebar-resize-handle no-drag${sidebarResizing ? " is-resizing" : ""}`}
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize sidebar"
        aria-valuemin={sidebarWidthMin}
        aria-valuemax={sidebarWidthMax}
        aria-valuenow={clampedSidebarWidth}
        aria-valuetext={`${clampedSidebarWidth} pixels`}
        tabIndex={0}
        onPointerDown={onPointerDownResize}
        onPointerMove={onPointerMoveResize}
        onPointerUp={onPointerUpResize}
        onPointerCancel={(event) => onPointerCancelResize(event.pointerId)}
        onLostPointerCapture={onLostPointerCaptureResize}
        onKeyDown={onKeyDownResize}
      />
    </aside>
  );
}
