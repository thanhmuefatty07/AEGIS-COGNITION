import type { ReactNode } from "react";
import type { Destination } from "../workbench_helpers";
import { Icon, type IconName } from "./DesktopIcon";

const SETTINGS_GROUPS = [
  { label: "Preferences", items: [["General", "sliders"], ["AI", "cpu"], ["Shortcuts", "keyboard"]] },
  { label: "Agent", items: [["Instructions", "files"], ["Models", "layers"], ["Skills", "skill"], ["MCP", "server"], ["Plugins", "blocks"], ["Subagents", "bot"]] },
  { label: "Workspace", items: [["Import", "download"], ["Projects", "folder"]] },
  { label: "System", items: [["Remote Hosts", "globe"], ["Info", "info"]] },
] as const;

const SETTINGS_ICONS: Record<string, IconName> = {
  General: "sliders",
  AI: "cpu",
  Shortcuts: "keyboard",
  Instructions: "files",
  Models: "layers",
  Skills: "skill",
  MCP: "server",
  Plugins: "blocks",
  Subagents: "bot",
  Import: "download",
  Projects: "folder",
  Info: "info",
  "Remote Hosts": "globe",
};

const SETTINGS_SEARCH_TEXT: Record<string, string> = {
  General: "appearance theme color light dark font size accessibility",
  AI: "agent defaults reasoning effort context usage enter send",
  Shortcuts: "keyboard hotkeys search sidebar project details send",
  Instructions: "global prompt system instructions profile behavior",
  Models: "api key provider model reasoning endpoint connection catalog",
  Skills: "local skill instructions enable disable capability",
  MCP: "model context protocol server transport tools approval",
  Plugins: "extensions utilities local capability",
  Subagents: "parallel workers research code review mailbox",
  Import: "import sessions model configuration skills MCP",
  Projects: "project folder workspace archive recent",
  "Remote Hosts": "remote host pairing",
  Info: "version protocol runtime diagnostics",
};

export type SettingsShellProps = {
  settingsSection: string;
  settingsQuery: string;
  onOpenDestination: (next: Destination) => void;
  onSelectSection: (section: string) => void;
  onQueryChange: (query: string) => void;
  children: ReactNode;
};

/** Synchronous Settings navigation chrome framing the lazy-loaded Settings section body. */
export function SettingsShell({
  settingsSection,
  settingsQuery,
  onOpenDestination,
  onSelectSection,
  onQueryChange,
  children,
}: SettingsShellProps) {
  const settingsSearch = settingsQuery.trim().toLocaleLowerCase();
  const visibleGroups = SETTINGS_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter(([section]) => {
      if (!settingsSearch) return true;
      const haystack = `${group.label} ${section} ${SETTINGS_SEARCH_TEXT[section] ?? ""}`.toLocaleLowerCase();
      return haystack.includes(settingsSearch);
    }),
  })).filter((group) => group.items.length > 0);

  const settingsTitle =
    settingsSection === "Projects"
      ? "Project archive"
      : settingsSection === "Models"
        ? "Model configuration"
        : settingsSection;

  return (
    <main className="destination-page settings-page">
      <aside className="settings-nav" aria-label="Settings sections">
        <div className="settings-nav-scroll">
          <button className="settings-back" type="button" onClick={() => onOpenDestination("chat")}>
            <Icon name="chevron-left" size={14} />
            Back to app
          </button>
          <label className="settings-search">
            <Icon name="search" size={14} />
            <input
              value={settingsQuery}
              onChange={(event) => onQueryChange(event.target.value)}
              placeholder="Search settings…"
              aria-label="Search settings"
            />
          </label>
          {visibleGroups.map((group) => (
            <div className="settings-nav-block" key={group.label}>
              <span className="settings-nav-group">{group.label}</span>
              {group.items.map(([section]) => (
                <button
                  className={settingsSection === section ? "active" : ""}
                  key={section}
                  type="button"
                  aria-current={settingsSection === section ? "page" : undefined}
                  onClick={() => onSelectSection(section)}
                >
                  <span className="settings-nav-item-label">
                    <Icon name={SETTINGS_ICONS[section]} size={14} />
                    {section}
                  </span>
                </button>
              ))}
            </div>
          ))}
          {settingsSearch && visibleGroups.length === 0 && (
            <p className="settings-search-empty">No matching settings</p>
          )}
        </div>
      </aside>
      <section className="settings-content" tabIndex={0} aria-label={`${settingsTitle} settings`}>
        <div className="settings-content-inner">
          <h1 className="settings-section-title">{settingsTitle}</h1>
          {children}
        </div>
      </section>
    </main>
  );
}
