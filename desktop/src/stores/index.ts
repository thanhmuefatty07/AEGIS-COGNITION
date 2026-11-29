import { subscribeDesktopEvents, type DesktopPushEvent } from "../protocol";
import { appShellStore, noteSidecarRestarted, useAppShellStore } from "./appShellStore";
import {
  applyConversationPushEvent,
  conversationStore,
  useConversationStore,
} from "./conversationStore";
import { createExternalStore, useExternalStore } from "./desktopStore";
import { settingsMcpStore, useSettingsMcpStore } from "./settingsMcpStore";
import { applySwarmPushEvent, swarmStore, useSwarmStore } from "./swarmStore";
import { workspaceStore, useWorkspaceStore } from "./workspaceStore";

export {
  appShellStore,
  applyConversationPushEvent,
  applySwarmPushEvent,
  conversationStore,
  createExternalStore,
  settingsMcpStore,
  swarmStore,
  useAppShellStore,
  useConversationStore,
  useExternalStore,
  useSettingsMcpStore,
  useSwarmStore,
  useWorkspaceStore,
  workspaceStore,
};

/** Bind Tauri `aegis://event` (and preview push events) directly to external stores. */
export function bindDesktopPushEvents(options?: {
  onTerminalRun?: (conversationId: string, runId: string | null, status: string) => void;
  onSwarmDelta?: (event: DesktopPushEvent) => void;
  onEvent?: (event: DesktopPushEvent) => void;
}): () => void {
  appShellStore.setState((prev) => ({ ...prev, pushConnected: true }));
  const unsub = subscribeDesktopEvents((event) => {
    if (event.event === "sidecar/restarted") {
      noteSidecarRestarted();
    }
    applyConversationPushEvent(event, options?.onTerminalRun);
    if (event.event === "team/board_delta") {
      applySwarmPushEvent(event);
      options?.onSwarmDelta?.(event);
    }
    options?.onEvent?.(event);
  });
  return () => {
    unsub();
    appShellStore.setState((prev) => ({ ...prev, pushConnected: false }));
  };
}
