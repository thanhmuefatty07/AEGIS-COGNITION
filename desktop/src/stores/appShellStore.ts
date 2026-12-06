import { createExternalStore, useExternalStore } from "./desktopStore";

export type Destination = "chat" | "settings" | "plugins";
export type WorkTab = "files" | "changes" | "map" | "activity" | "context";
export type Theme = "system" | "dark" | "light";

export type AppShellState = {
  destination: Destination;
  workTab: WorkTab;
  workPanelOpen: boolean;
  sidebarCollapsed: boolean;
  viewportWidth: number;
  searchOpen: boolean;
  commandPaletteOpen: boolean;
  sidecarRestarts: number;
  pushConnected: boolean;
  pushReplayError: string | null;
  error: string | null;
};

const initialAppShellState: AppShellState = {
  destination: "chat",
  workTab: "files",
  workPanelOpen: false,
  sidebarCollapsed: typeof window !== "undefined" && window.innerWidth <= 1100,
  viewportWidth: typeof window === "undefined" ? 1280 : window.innerWidth,
  searchOpen: false,
  commandPaletteOpen: false,
  sidecarRestarts: 0,
  pushConnected: false,
  pushReplayError: null,
  error: null,
};

export const appShellStore = createExternalStore<AppShellState>(initialAppShellState);

export function useAppShellStore(): AppShellState {
  return useExternalStore(appShellStore);
}

export function noteSidecarRestarted(): void {
  appShellStore.setState((prev) => ({
    ...prev,
    sidecarRestarts: prev.sidecarRestarts + 1,
    pushReplayError: null,
  }));
}

export function notePushReplayError(message: string | null): void {
  appShellStore.setState((prev) => ({
    ...prev,
    pushReplayError: message,
  }));
}

export function resetAppShellStore(): void {
  appShellStore.setState(initialAppShellState);
}
