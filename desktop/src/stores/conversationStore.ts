import { createExternalStore, useExternalStore } from "./desktopStore";
import type {
  Conversation,
  ConversationInspection,
  ConversationSnapshot,
  DesktopPushEvent,
  DesktopRunStatus,
} from "../protocol";

export type PendingApprovalBanner = {
  approvalId: string;
  conversationId: string;
  toolName: string;
  effectClass: string;
};

export type ConversationStoreState = {
  conversations: Conversation[];
  activeConversationId: string | null;
  conversation: ConversationSnapshot | null;
  conversationInspection: ConversationInspection | null;
  conversationLoading: boolean;
  conversationError: string | null;
  desktopRunStatuses: Record<string, DesktopRunStatus>;
  streamingTextByConversation: Record<string, string>;
  roundPhaseByConversation: Record<string, { phase: string; round?: number; toolCount?: number }>;
  pendingApprovalsByConversation: Record<string, PendingApprovalBanner[]>;
  lastEventSeq: number;
};

const initialConversationState: ConversationStoreState = {
  conversations: [],
  activeConversationId: null,
  conversation: null,
  conversationInspection: null,
  conversationLoading: false,
  conversationError: null,
  desktopRunStatuses: {},
  streamingTextByConversation: {},
  roundPhaseByConversation: {},
  pendingApprovalsByConversation: {},
  lastEventSeq: 0,
};

export const conversationStore = createExternalStore<ConversationStoreState>(initialConversationState);

export function useConversationStore(): ConversationStoreState {
  return useExternalStore(conversationStore);
}

/** Update live streaming deltas, progress phases, and approval banners from Tauri push events. */
export function applyConversationPushEvent(
  ev: DesktopPushEvent,
  onTerminalRun?: (conversationId: string, runId: string | null, status: string) => void,
): void {
  const convId = typeof ev.payload.conversation_id === "string"
    ? ev.payload.conversation_id
    : (ev.conversation_id ?? null);

  conversationStore.setState((prev) => {
    const nextSeq = Math.max(prev.lastEventSeq, ev.seq);

    if (ev.event === "item/delta" && convId) {
      const delta = typeof ev.payload.delta === "string" ? ev.payload.delta : "";
      const done = ev.payload.done === true;
      const existing = prev.streamingTextByConversation[convId] ?? "";
      const updatedText = done ? "" : existing + delta;
      const nextStreaming = { ...prev.streamingTextByConversation };
      if (updatedText) {
        nextStreaming[convId] = updatedText;
      } else {
        delete nextStreaming[convId];
      }
      return {
        ...prev,
        streamingTextByConversation: nextStreaming,
        lastEventSeq: nextSeq,
      };
    }

    if (ev.event === "turn/progress" && convId) {
      const phase = typeof ev.payload.phase === "string" ? ev.payload.phase : "running";
      const status = typeof ev.payload.status === "string" ? ev.payload.status : null;
      const runId = typeof ev.payload.run_id === "string" ? ev.payload.run_id : (ev.run_id ?? null);
      const existingRun = prev.desktopRunStatuses[convId];
      const nextRunStatuses = { ...prev.desktopRunStatuses };
      if (status && existingRun && (!runId || existingRun.run_id === runId)) {
        nextRunStatuses[convId] = {
          ...existingRun,
          status: status as DesktopRunStatus["status"],
          error_code: typeof ev.payload.error_code === "string" ? ev.payload.error_code : existingRun.error_code,
        };
      }
      const nextPhases = {
        ...prev.roundPhaseByConversation,
        [convId]: {
          phase,
          round: typeof ev.payload.round === "number" ? ev.payload.round : undefined,
          toolCount: typeof ev.payload.tool_count === "number" ? ev.payload.tool_count : undefined,
        },
      };
      if (status && status !== "RUNNING" && status !== "CANCELLING") {
        delete nextPhases[convId];
        if (onTerminalRun) {
          queueMicrotask(() => onTerminalRun(convId, runId, status));
        }
      }
      return {
        ...prev,
        desktopRunStatuses: nextRunStatuses,
        roundPhaseByConversation: nextPhases,
        lastEventSeq: nextSeq,
      };
    }

    if (ev.event === "approval/requested" && convId) {
      const approvalId = String(ev.payload.approval_id ?? "");
      if (!approvalId) {
        return { ...prev, lastEventSeq: nextSeq };
      }
      const currentList = prev.pendingApprovalsByConversation[convId] ?? [];
      if (currentList.some((item) => item.approvalId === approvalId)) {
        return { ...prev, lastEventSeq: nextSeq };
      }
      return {
        ...prev,
        pendingApprovalsByConversation: {
          ...prev.pendingApprovalsByConversation,
          [convId]: [
            ...currentList,
            {
              approvalId,
              conversationId: convId,
              toolName: String(ev.payload.tool_name ?? "tool"),
              effectClass: String(ev.payload.effect_class ?? "state_write"),
            },
          ],
        },
        lastEventSeq: nextSeq,
      };
    }

    if (ev.event === "approval/resolved" && convId) {
      const approvalId = String(ev.payload.approval_id ?? "");
      const remaining = (prev.pendingApprovalsByConversation[convId] ?? [])
        .filter((item) => item.approvalId !== approvalId);
      const nextApprovals = { ...prev.pendingApprovalsByConversation };
      if (remaining.length > 0) {
        nextApprovals[convId] = remaining;
      } else {
        delete nextApprovals[convId];
      }
      return {
        ...prev,
        pendingApprovalsByConversation: nextApprovals,
        lastEventSeq: nextSeq,
      };
    }

    return {
      ...prev,
      lastEventSeq: nextSeq,
    };
  });
}

export function resetConversationStore(): void {
  conversationStore.setState(initialConversationState);
}
