import type { RefObject } from "react";
import { Menu } from "@base-ui/react/menu";

export type SidebarActionMenuItem = {
  label: string;
  onSelect: () => void;
};

export type SidebarActionMenuProps = {
  className: string;
  anchorRef: RefObject<HTMLElement | null>;
  groupLabel?: string;
  items: SidebarActionMenuItem[];
  onClose: () => void;
};

/** On-demand lazy Base UI Menu for sidebar session and project actions. */
export function SidebarActionMenu({
  className,
  anchorRef,
  groupLabel,
  items,
  onClose,
}: SidebarActionMenuProps) {
  const renderedItems = items.map((item) => (
    <Menu.Item
      key={item.label}
      render={<button type="button" />}
      nativeButton={true}
      onClick={item.onSelect}
    >
      {item.label}
    </Menu.Item>
  ));

  return (
    <Menu.Root
      open={true}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <Menu.Portal>
        <Menu.Positioner
          anchor={anchorRef}
          side="bottom"
          align="end"
          sideOffset={6}
          collisionPadding={12}
          style={{ zIndex: "var(--z-popover)" }}
        >
          <Menu.Popup className={className} finalFocus={anchorRef}>
            {groupLabel ? (
              <Menu.Group>
                <Menu.GroupLabel className="sidebar-mini-menu-title">{groupLabel}</Menu.GroupLabel>
                {renderedItems}
              </Menu.Group>
            ) : (
              renderedItems
            )}
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}
