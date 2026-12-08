import { useEffect, type RefObject } from "react";
import { Dialog } from "@base-ui/react/dialog";
import type { Conversation, ConversationSnapshot, SourceSnapshot, WorkspaceSnapshot } from "../protocol";
import { Icon, type IconName } from "./DesktopIcon";

export type SearchSettingTuple = [string, string, IconName];

export type SearchOverlayModalProps = {
  open: boolean;
  query: string;
  highlightIndex: number;
  workspace: WorkspaceSnapshot | null;
  conversation: ConversationSnapshot | null;
  conversations: Conversation[];
  sourceSnapshot: SourceSnapshot | null;
  conversationActionBusy: boolean;
  projectSwitcherBusy: boolean;
  settingsItems: SearchSettingTuple[];
  inputRef: RefObject<HTMLInputElement | null>;
  isUnstartedConversation: (conv: Conversation) => boolean;
  displaySessionTitle: (title: string) => string;
  formatTime: (value: number) => string;
  shortPath: (value: string | null | undefined, length?: number) => string;
  onQueryChange: (value: string) => void;
  onHighlightChange: (updater: (current: number) => number) => void;
  onClose: () => void;
  onStartNewTask: () => void;
  onChooseResult: (kind: "conversation" | "file" | "destination" | "setting", value: string) => void;
  onJumpToTurn: (turnId: string) => void;
};

/** Global quick-open search overlay across sessions, messages, files, pages, and Settings sections. */
export function SearchOverlayModal({
  open,
  query,
  highlightIndex,
  workspace,
  conversation,
  conversations,
  sourceSnapshot,
  conversationActionBusy,
  projectSwitcherBusy,
  settingsItems,
  inputRef,
  isUnstartedConversation,
  displaySessionTitle,
  formatTime,
  shortPath,
  onQueryChange,
  onHighlightChange,
  onClose,
  onStartNewTask,
  onChooseResult,
  onJumpToTurn,
}: SearchOverlayModalProps) {
  const trimmed = query.trim().toLocaleLowerCase();
  const matches = (value: string) => !trimmed || value.toLocaleLowerCase().includes(trimmed);
  const messageResults = trimmed
    ? (conversation?.turns ?? []).filter((turn) => matches(turn.content)).slice(0, 6)
    : [];
  const sessionResults = conversations
    .filter((item) => !isUnstartedConversation(item) && matches(item.title))
    .slice(0, 6);
  const fileResults = (sourceSnapshot?.files ?? [])
    .filter((item) => matches(item.relative_path))
    .slice(0, 8);
  const destinations: Array<[string, string, IconName]> = [
    ["Settings", "settings", "settings"],
    ["Utilities", "plugins", "utilities"],
  ];
  const pageResults = destinations.filter(([label]) => matches(label));
  const settingResults = settingsItems.filter(([label, description]) => matches(`${label} ${description}`));
  const hasResults =
    messageResults.length > 0 ||
    sessionResults.length > 0 ||
    fileResults.length > 0 ||
    pageResults.length > 0 ||
    settingResults.length > 0;
  const totalOptions =
    1 +
    sessionResults.length +
    messageResults.length +
    fileResults.length +
    pageResults.length +
    settingResults.length;
  const noMatchQuery = Boolean(trimmed) && !hasResults && !"new chat".includes(trimmed);
  const activeIdx = noMatchQuery ? -1 : Math.min(highlightIndex, Math.max(0, totalOptions - 1));
  const activeOptionId = open && activeIdx >= 0 ? `search-result-option-${activeIdx}` : undefined;

  useEffect(() => {
    if (!activeOptionId) return;
    document.getElementById(activeOptionId)?.scrollIntoView?.({ block: "nearest" });
  }, [activeOptionId]);

  let optionCounter = 0;
  const nextOptionProps = () => {
    const idx = optionCounter++;
    return {
      id: `search-result-option-${idx}`,
      tabIndex: -1 as const,
      className: `search-item${idx === activeIdx ? " active is-active" : ""}`,
      "aria-selected": idx === activeIdx,
      onMouseEnter: () => onHighlightChange(() => idx),
    };
  };

  const newChatProps = nextOptionProps();

  return (
    <Dialog.Root
      open={open}
      modal={true}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Viewport className="search-overlay">
          <Dialog.Popup
            className="search-dialog search-card"
            aria-label="Search"
            initialFocus={inputRef}
            finalFocus={false}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                event.preventDefault();
                event.stopPropagation();
                onClose();
                return;
              }
              if (event.key === "Tab") {
                const focusables = Array.from(
                  event.currentTarget.querySelectorAll<HTMLElement>(
                    'input:not([disabled]), button:not([disabled]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"])',
                  ),
                );
                if (focusables.length > 0) {
                  const first = focusables[0];
                  const last = focusables[focusables.length - 1];
                  const active = document.activeElement as HTMLElement | null;
                  if (event.shiftKey && (!active || active === first || !event.currentTarget.contains(active))) {
                    event.preventDefault();
                    last.focus();
                    return;
                  }
                  if (!event.shiftKey && (!active || active === last || !event.currentTarget.contains(active))) {
                    event.preventDefault();
                    first.focus();
                    return;
                  }
                }
                return;
              }
              if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
              event.preventDefault();
              if (totalOptions <= 0 || noMatchQuery) return;
              onHighlightChange((current) => {
                const clamped = Math.min(Math.max(0, current), totalOptions - 1);
                return event.key === "ArrowDown"
                  ? (clamped + 1) % totalOptions
                  : (clamped - 1 + totalOptions) % totalOptions;
              });
              inputRef.current?.focus();
            }}
          >
            <div className="search-input-row">
              <Icon name="search" size={14} />
              <input
                ref={inputRef}
                className="search-input"
                role="combobox"
                aria-expanded={totalOptions > 0}
                aria-controls="aegis-search-results"
                aria-activedescendant={activeOptionId}
                aria-label="Search"
                placeholder="Search sessions, files, pages, and settings…"
                value={query}
                maxLength={500}
                spellCheck={false}
                onChange={(event) => {
                  const next = event.target.value;
                  onQueryChange(next);
                  onHighlightChange(() => (next.trim() ? 1 : 0));
                }}
                onKeyDown={(event) => {
                  if (event.key === "Escape") {
                    event.preventDefault();
                    event.stopPropagation();
                    onClose();
                  } else if (event.key === "Enter") {
                    event.preventDefault();
                    document.querySelector<HTMLButtonElement>("#aegis-search-results .search-item.active")?.click();
                  }
                }}
              />
              <Dialog.Close type="button" className="sr-only" aria-label="Close search">
                Close
              </Dialog.Close>
            </div>
            <div id="aegis-search-results" className="search-results" role="listbox" aria-label="Search results">
              <button
                {...newChatProps}
                type="button"
                role="option"
                disabled={!workspace || conversationActionBusy || projectSwitcherBusy}
                onClick={onStartNewTask}
              >
                <Icon name="new-chat" size={14} />
                <span className="search-item-title">New chat</span>
              </button>
              {sessionResults.length > 0 && (
                <div role="group" aria-labelledby="search-group-sessions">
                  <div id="search-group-sessions" className="search-group-label" aria-hidden="true">Sessions</div>
                  {sessionResults.map((item) => {
                    const optionProps = nextOptionProps();
                    return (
                      <button
                        {...optionProps}
                        type="button"
                        role="option"
                        key={item.conversation_id}
                        onClick={() => onChooseResult("conversation", item.conversation_id)}
                      >
                        <Icon name="new-chat" size={14} />
                        <span className="search-item-title">{displaySessionTitle(item.title)}</span>
                        <span className="search-item-meta">{formatTime(item.updated_at_ms)}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              {messageResults.length > 0 && (
                <div role="group" aria-labelledby="search-group-messages">
                  <div id="search-group-messages" className="search-group-label" aria-hidden="true">Messages</div>
                  {messageResults.map((turn) => {
                    const optionProps = nextOptionProps();
                    return (
                      <button
                        {...optionProps}
                        type="button"
                        role="option"
                        key={`msg-${turn.turn_id}`}
                        onClick={() => onJumpToTurn(turn.turn_id)}
                      >
                        <Icon name="sessions" size={14} />
                        <span className="search-item-title">
                          {shortPath(turn.content.replace(/\s+/g, " ").trim(), 68)}
                        </span>
                        <span className="search-item-meta">{turn.role === "user" ? "You" : "AEGIS"}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              {fileResults.length > 0 && (
                <div role="group" aria-labelledby="search-group-files">
                  <div id="search-group-files" className="search-group-label" aria-hidden="true">Files</div>
                  {fileResults.map((item) => {
                    const optionProps = nextOptionProps();
                    return (
                      <button
                        {...optionProps}
                        type="button"
                        role="option"
                        key={item.relative_path}
                        onClick={() => onChooseResult("file", item.relative_path)}
                      >
                        <Icon name="file" size={14} />
                        <span className="search-item-title">{item.relative_path}</span>
                        <span className="search-item-meta">{item.language || "file"}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              {pageResults.length > 0 && (
                <div role="group" aria-labelledby="search-group-pages">
                  <div id="search-group-pages" className="search-group-label" aria-hidden="true">Pages</div>
                  {pageResults.map(([label, value, icon]) => {
                    const optionProps = nextOptionProps();
                    return (
                      <button
                        {...optionProps}
                        type="button"
                        role="option"
                        key={value}
                        onClick={() => onChooseResult("destination", value)}
                      >
                        <Icon name={icon} size={14} />
                        <span className="search-item-title">{label}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              {settingResults.length > 0 && (
                <div role="group" aria-labelledby="search-group-settings">
                  <div id="search-group-settings" className="search-group-label" aria-hidden="true">Settings</div>
                  {settingResults.map(([label, description, icon]) => {
                    const optionProps = nextOptionProps();
                    return (
                      <button
                        {...optionProps}
                        type="button"
                        role="option"
                        key={label}
                        onClick={() => onChooseResult("setting", label)}
                      >
                        <Icon name={icon} size={14} />
                        <span className="search-item-title">{label}</span>
                        <span className="search-item-meta">{description}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
            {!hasResults && trimmed && (
              <div className="search-empty" role="status" aria-live="polite">
                No matching results
              </div>
            )}
          </Dialog.Popup>
        </Dialog.Viewport>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
