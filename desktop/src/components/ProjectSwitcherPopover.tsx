import { useEffect, useState, type RefObject } from "react";
import { Popover } from "@base-ui/react/popover";
import type { ProjectRecord } from "../protocol";
import { Icon } from "./DesktopIcon";

export type ProjectSwitcherPopoverProps = {
  open: boolean;
  view: "list" | "clone";
  query: string;
  cloneUrl: string;
  busy: boolean;
  switchBlocked: boolean;
  projects: ProjectRecord[];
  activeProjectId: string | null;
  activeProjectPath: string | null;
  activeProjectName: string | null;
  anchorRef: RefObject<HTMLElement | null>;
  inputRef: RefObject<HTMLInputElement | null>;
  shortPath: (value: string | null | undefined, length?: number) => string;
  onOpenChange: (open: boolean) => void;
  onViewChange: (view: "list" | "clone") => void;
  onQueryChange: (value: string) => void;
  onCloneUrlChange: (value: string) => void;
  onSwitchWorkspace: (path: string) => void;
  onCloneWorkspace: () => void;
  onOpenWorkspacePicker: () => void;
};

/** Accessible floating project switcher and clone popover anchored outside fixed scroll/zoom stacking traps. */
export function ProjectSwitcherPopover({
  open,
  view,
  query,
  cloneUrl,
  busy,
  switchBlocked,
  projects,
  activeProjectId,
  activeProjectPath,
  activeProjectName,
  anchorRef,
  inputRef,
  shortPath,
  onOpenChange,
  onViewChange,
  onQueryChange,
  onCloneUrlChange,
  onSwitchWorkspace,
  onCloneWorkspace,
  onOpenWorkspacePicker,
}: ProjectSwitcherPopoverProps) {
  const [highlightIndex, setHighlightIndex] = useState(0);

  const currentPath = activeProjectPath ?? "";
  const knownProjects = [...projects];
  if (activeProjectId && currentPath && !knownProjects.some((project) => project.path === currentPath)) {
    knownProjects.unshift({
      project_id: activeProjectId,
      path: currentPath,
      name: activeProjectName ?? "Workspace",
      parent_path: currentPath.replace(/[\\/][^\\/]*$/, "") || currentPath,
      last_opened_at_ms: 0,
      open_count: 1,
      status: "AVAILABLE",
    });
  }

  const projectQuery = query.trim().toLocaleLowerCase();
  const visibleProjects = knownProjects.filter(
    (project) => !projectQuery || `${project.name} ${project.path}`.toLocaleLowerCase().includes(projectQuery),
  );
  const selectableIndices = visibleProjects
    .map((project, index) => (project.status !== "MISSING" ? index : -1))
    .filter((index) => index >= 0);
  const safeHighlight =
    visibleProjects.length > 0 ? Math.min(highlightIndex, visibleProjects.length - 1) : -1;
  const activeOptionId =
    open && view === "list" && safeHighlight >= 0
      ? `project-switcher-option-${visibleProjects[safeHighlight].project_id}`
      : undefined;

  useEffect(() => {
    if (!open || view !== "list") return;
    const currentIndex = visibleProjects.findIndex((project) => project.path === currentPath);
    setHighlightIndex(currentIndex >= 0 ? currentIndex : 0);
  }, [open, view, projectQuery, currentPath, visibleProjects.length]);

  useEffect(() => {
    if (!activeOptionId) return;
    document.getElementById(activeOptionId)?.scrollIntoView?.({ block: "nearest" });
  }, [activeOptionId]);

  const moveHighlight = (delta: number) => {
    if (selectableIndices.length === 0) return;
    const pos = selectableIndices.indexOf(safeHighlight);
    const nextPos =
      pos < 0
        ? (delta > 0 ? 0 : selectableIndices.length - 1)
        : (pos + delta + selectableIndices.length) % selectableIndices.length;
    setHighlightIndex(selectableIndices[nextPos]);
  };

  return (
    <Popover.Root
      open={open}
      modal="trap-focus"
      onOpenChange={(nextOpen) => onOpenChange(nextOpen)}
    >
      <Popover.Portal>
        <Popover.Positioner
          anchor={anchorRef}
          side="bottom"
          align="start"
          sideOffset={8}
          collisionPadding={12}
          style={{ zIndex: "var(--z-popover)" }}
        >
          <Popover.Popup
            className="home-project-switcher-menu project-switcher-popover is-open"
            role="dialog"
            aria-label="Switch project"
            initialFocus={inputRef}
            finalFocus={anchorRef}
            onClick={(event) => event.stopPropagation()}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                event.preventDefault();
                event.stopPropagation();
                onOpenChange(false);
              }
            }}
          >
            <Popover.Close type="button" className="sr-only" aria-label="Close project switcher">
              Close
            </Popover.Close>
            {view === "clone" ? (
              <div className="home-project-switcher-clone">
                <button
                  className="home-project-switcher-item"
                  type="button"
                  disabled={busy || switchBlocked}
                  onClick={() => onViewChange("list")}
                >
                  <Icon name="chevron-left" size={14} />
                  <span className="home-project-switcher-item-name">Clone project</span>
                </button>
                <label className="home-project-switcher-search">
                  <Icon name="branch" size={14} />
                  <span className="sr-only">Repository URL</span>
                  <input
                    ref={inputRef}
                    value={cloneUrl}
                    onChange={(event) => onCloneUrlChange(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") {
                        event.preventDefault();
                        onCloneWorkspace();
                      }
                    }}
                    placeholder="https://github.com/owner/repository"
                    aria-label="Repository URL"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={busy || switchBlocked}
                  />
                </label>
                <p className="home-project-switcher-clone-hint">Clone into the local AEGIS projects directory.</p>
                <button
                  className="home-project-switcher-clone-submit"
                  type="button"
                  disabled={busy || switchBlocked || !cloneUrl.trim()}
                  onClick={onCloneWorkspace}
                >
                  {busy ? "Cloning…" : "Clone"}
                </button>
              </div>
            ) : (
              <>
                <label className="home-project-switcher-search">
                  <Icon name="search" size={14} />
                  <input
                    ref={inputRef}
                    role="combobox"
                    aria-expanded={visibleProjects.length > 0}
                    aria-controls="project-switcher-listbox"
                    aria-activedescendant={activeOptionId}
                    value={query}
                    onChange={(event) => {
                      onQueryChange(event.target.value);
                      setHighlightIndex(0);
                    }}
                    onKeyDown={(event) => {
                      if (event.key === "ArrowDown") {
                        event.preventDefault();
                        moveHighlight(1);
                      } else if (event.key === "ArrowUp") {
                        event.preventDefault();
                        moveHighlight(-1);
                      } else if (event.key === "Home" && selectableIndices.length > 0) {
                        event.preventDefault();
                        setHighlightIndex(selectableIndices[0]);
                      } else if (event.key === "End" && selectableIndices.length > 0) {
                        event.preventDefault();
                        setHighlightIndex(selectableIndices[selectableIndices.length - 1]);
                      } else if (event.key === "Enter" && safeHighlight >= 0) {
                        const target = visibleProjects[safeHighlight];
                        if (target && !busy && !switchBlocked && target.status !== "MISSING") {
                          event.preventDefault();
                          onSwitchWorkspace(target.path);
                        }
                      }
                    }}
                    placeholder="Search projects"
                    aria-label="Search projects"
                    spellCheck={false}
                    disabled={busy || switchBlocked}
                  />
                </label>
                <div
                  id="project-switcher-listbox"
                  className="home-project-switcher-list"
                  role="listbox"
                  aria-label="Projects"
                >
                  {visibleProjects.map((project, index) => {
                    const isCurrent = project.path === currentPath;
                    const isHighlighted = index === safeHighlight;
                    return (
                      <button
                        id={`project-switcher-option-${project.project_id}`}
                        className={`home-project-switcher-item ${isCurrent ? "is-current" : ""} ${isHighlighted ? "is-active" : ""}`}
                        type="button"
                        role="option"
                        tabIndex={-1}
                        aria-selected={isCurrent}
                        key={project.project_id}
                        disabled={busy || switchBlocked || project.status === "MISSING"}
                        onMouseEnter={() => setHighlightIndex(index)}
                        onClick={() => onSwitchWorkspace(project.path)}
                      >
                        <Icon name="folder" size={14} />
                        <span className="home-project-switcher-item-name">{project.name}</span>
                        <span className="home-project-switcher-item-meta" title={project.path}>
                          {project.status === "MISSING" ? "Missing" : shortPath(project.path, 26)}
                        </span>
                        {isCurrent && <Icon name="check" size={14} />}
                      </button>
                    );
                  })}
                </div>
                {visibleProjects.length === 0 && (
                  <div className="home-project-switcher-empty" role="status" aria-live="polite">
                    {projectQuery ? "No matching projects" : "No projects yet"}
                  </div>
                )}
                <div className="home-project-switcher-divider" />
                <button
                  className="home-project-switcher-item"
                  type="button"
                  disabled={busy || switchBlocked}
                  onClick={() => {
                    onCloneUrlChange("");
                    onViewChange("clone");
                  }}
                >
                  <Icon name="branch" size={14} />
                  <span className="home-project-switcher-item-name">Clone project</span>
                </button>
                <button
                  className="home-project-switcher-item"
                  type="button"
                  disabled={busy || switchBlocked}
                  onClick={onOpenWorkspacePicker}
                >
                  <Icon name="new-project" size={14} />
                  <span className="home-project-switcher-item-name">Open project</span>
                </button>
              </>
            )}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
