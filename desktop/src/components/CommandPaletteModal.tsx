import type { RefObject } from "react";
import { Icon } from "./DesktopIcon";

export type PaletteCommandEntry = {
  id: string;
  label: string;
  keys: string;
};

export type CommandPaletteModalProps = {
  open: boolean;
  commands: PaletteCommandEntry[];
  query: string;
  highlightIndex: number;
  inputRef: RefObject<HTMLInputElement | null>;
  onQueryChange: (value: string) => void;
  onHighlightChange: (updater: (current: number) => number) => void;
  onExecute: (commandId: string) => void;
  onClose: () => void;
};

/** Accessible command palette modal preserving shortcut discoverability and focus return. */
export function CommandPaletteModal({
  open,
  commands,
  query,
  highlightIndex,
  inputRef,
  onQueryChange,
  onHighlightChange,
  onExecute,
  onClose,
}: CommandPaletteModalProps) {
  if (!open) return null;
  const normalizedQuery = query.trim().toLocaleLowerCase();
  const filtered = commands.filter(
    (command) => !normalizedQuery || command.label.toLocaleLowerCase().includes(normalizedQuery),
  );
  const highlight = filtered.length > 0 ? highlightIndex % filtered.length : 0;
  const activeOptionId = filtered[highlight] ? `command-palette-option-${filtered[highlight].id}` : undefined;

  return (
    <div
      className="command-palette-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <section
        className="command-palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            event.stopPropagation();
            onClose();
          } else if (event.key === "ArrowDown" && filtered.length > 0) {
            event.preventDefault();
            onHighlightChange((current) => (current + 1) % filtered.length);
          } else if (event.key === "ArrowUp" && filtered.length > 0) {
            event.preventDefault();
            onHighlightChange((current) => (current - 1 + filtered.length) % filtered.length);
          } else if (event.key === "Enter" && filtered.length > 0) {
            event.preventDefault();
            onExecute(filtered[highlight].id);
          } else if (event.key === "Tab") {
            const controls = Array.from(
              event.currentTarget.querySelectorAll<HTMLElement>("input:not([disabled]),button:not([disabled])"),
            );
            const first = controls[0];
            const last = controls.at(-1);
            if (event.shiftKey && document.activeElement === first) {
              event.preventDefault();
              last?.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
              event.preventDefault();
              first?.focus();
            }
          }
        }}
      >
        <label className="command-palette-search">
          <Icon name="search" size={14} />
          <input
            ref={inputRef}
            role="combobox"
            aria-expanded="true"
            aria-controls="workbench-command-results"
            aria-activedescendant={activeOptionId}
            aria-label="Search commands"
            placeholder="Type a command…"
            value={query}
            onChange={(event) => {
              onQueryChange(event.target.value);
              onHighlightChange(() => 0);
            }}
          />
          <kbd>Esc</kbd>
        </label>
        <div id="workbench-command-results" className="command-palette-results" role="listbox" aria-label="Commands">
          {filtered.map((command, index) => (
            <button
              id={`command-palette-option-${command.id}`}
              key={command.id}
              type="button"
              role="option"
              aria-selected={index === highlight}
              className={index === highlight ? "active" : ""}
              onMouseEnter={() => onHighlightChange(() => index)}
              onClick={() => onExecute(command.id)}
            >
              <span>{command.label}</span>
              {command.keys && <kbd>{command.keys}</kbd>}
            </button>
          ))}
          {filtered.length === 0 && <p className="command-palette-empty">No matching commands.</p>}
        </div>
      </section>
    </div>
  );
}
