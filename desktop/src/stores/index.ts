import { subscribeDesktopEvents, type DesktopEventReplayErrorContext, type DesktopPushEvent } from "../protocol";
import { appShellStore, notePushReplayError, noteSidecarRestarted, useAppShellStore } from "./appShellStore";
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
  onReplayError?: (error: Error, context: DesktopEventReplayErrorContext) => void;
}): () => void {
  appShellStore.setState((prev) => ({ ...prev, pushConnected: true, pushReplayError: null }));
  const unsub = subscribeDesktopEvents(
    (event) => {
      notePushReplayError(null);
      if (event.event === "sidecar/restarted") {
        noteSidecarRestarted();
      }
      applyConversationPushEvent(event, options?.onTerminalRun);
      if (event.event === "team/board_delta") {
        applySwarmPushEvent(event);
        options?.onSwarmDelta?.(event);
      }
      options?.onEvent?.(event);
    },
    {
      onReplayError: (error, context) => {
        notePushReplayError(
          context.willRetry
            ? `Event replay retrying (attempt ${context.attempt}): ${error.message}`
            : `Event replay failed: ${error.message}`,
        );
        options?.onReplayError?.(error, context);
      },
    },
  );
  return () => {
    unsub();
    appShellStore.setState((prev) => ({ ...prev, pushConnected: false }));
  };
}
