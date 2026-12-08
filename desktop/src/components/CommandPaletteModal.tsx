import { useEffect, type RefObject } from "react";
import { Dialog } from "@base-ui/react/dialog";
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
  const normalizedQuery = query.trim().toLocaleLowerCase();
  const filtered = commands.filter(
    (command) => !normalizedQuery || command.label.toLocaleLowerCase().includes(normalizedQuery),
  );
  const highlight = filtered.length > 0 ? highlightIndex % filtered.length : 0;
  const activeOptionId = open && filtered[highlight] ? `command-palette-option-${filtered[highlight].id}` : undefined;

  useEffect(() => {
    if (!activeOptionId) return;
    document.getElementById(activeOptionId)?.scrollIntoView?.({ block: "nearest" });
  }, [activeOptionId]);

  return (
    <Dialog.Root
      open={open}
      modal={true}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Viewport className="command-palette-backdrop">
          <Dialog.Popup
            className="command-palette"
            aria-label="Command Palette"
            initialFocus={inputRef}
            finalFocus={false}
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
              }
            }}
          >
            <label className="command-palette-search">
              <Icon name="search" size={14} />
              <input
                ref={inputRef}
                role="combobox"
                aria-expanded={filtered.length > 0}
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
              <Dialog.Close
                type="button"
                className="sr-only"
                aria-label="Close command palette"
              >
                Close
              </Dialog.Close>
              <kbd>Esc</kbd>
            </label>
            <div id="workbench-command-results" className="command-palette-results" role="listbox" aria-label="Commands">
              {filtered.map((command, index) => (
                <button
                  id={`command-palette-option-${command.id}`}
                  key={command.id}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={index === highlight}
                  className={index === highlight ? "active" : ""}
                  onMouseEnter={() => onHighlightChange(() => index)}
                  onClick={() => onExecute(command.id)}
                >
                  <span>{command.label}</span>
                  {command.keys && <kbd>{command.keys}</kbd>}
                </button>
              ))}
            </div>
            {filtered.length === 0 && (
              <p className="command-palette-empty" role="status" aria-live="polite">
                No matching commands.
              </p>
            )}
          </Dialog.Popup>
        </Dialog.Viewport>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
