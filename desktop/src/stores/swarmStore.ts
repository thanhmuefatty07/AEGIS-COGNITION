import { createExternalStore, useExternalStore } from "./desktopStore";
import type {
  DesktopPushEvent,
  SubagentEvent,
  SubagentGraph,
  SubagentRunResult,
  SubagentStatusResult,
} from "../protocol";

export type SwarmBoardState = {
  subagentBusy: boolean;
  subagentRunId: string | null;
  subagentStatus: SubagentStatusResult | null;
  subagentEvents: SubagentEvent[];
  subagentGraph: SubagentGraph | null;
  subagentResult: SubagentRunResult | null;
  boardMessages: Array<{
    seq: number;
    sender: string;
    recipient: string;
    kind: string;
    text: string;
    timestampMs?: number;
  }>;
  lastEventSeq: number;
};

const initialSwarmState: SwarmBoardState = {
  subagentBusy: false,
  subagentRunId: null,
  subagentStatus: null,
  subagentEvents: [],
  subagentGraph: null,
  subagentResult: null,
  boardMessages: [],
  lastEventSeq: 0,
};

export const swarmStore = createExternalStore<SwarmBoardState>(initialSwarmState);

export function useSwarmStore(): SwarmBoardState {
  return useExternalStore(swarmStore);
}

/** Update the Swarm/Subagent store from an incoming `team/board_delta` push frame. */
export function applySwarmPushEvent(ev: DesktopPushEvent): void {
  if (ev.event !== "team/board_delta") {
    return;
  }
  const payload = ev.payload;
  const runId = typeof payload.run_id === "string" ? payload.run_id : ev.run_id ?? null;

  swarmStore.setState((prev) => {
    if (runId && prev.subagentRunId && runId !== prev.subagentRunId) {
      return prev;
    }
    const boardMsg = typeof payload.text === "string"
      ? {
          seq: typeof payload.seq === "number" ? payload.seq : ev.seq,
          sender: String(payload.sender ?? "coordinator"),
          recipient: String(payload.recipient ?? "@all"),
          kind: String(payload.kind ?? payload.message_kind ?? "BOARD_POST"),
          text: payload.text,
          timestampMs: typeof payload.timestamp_ms === "number" ? payload.timestamp_ms : undefined,
        }
      : null;

    const nextBoardMessages = boardMsg
      ? [...prev.boardMessages.filter((item) => item.seq !== boardMsg.seq), boardMsg].slice(-128)
      : prev.boardMessages;

    const statusStr = typeof payload.status === "string" ? payload.status : null;
    const isTerminal = statusStr !== null && statusStr !== "RUNNING";
    const nextStatus = statusStr && prev.subagentStatus
      ? {
          ...prev.subagentStatus,
          status: statusStr,
          thread_alive: !isTerminal,
        }
      : prev.subagentStatus;

    let nextGraph = prev.subagentGraph;
    if (typeof payload.task_id === "number" && nextGraph) {
      const updatedNodes = nextGraph.nodes.map((node) => (
        node.task_id === payload.task_id
          ? {
              ...node,
              status: statusStr ?? node.status,
            }
          : node
      ));
      nextGraph = { ...nextGraph, nodes: updatedNodes };
    }

    return {
      ...prev,
      subagentStatus: nextStatus,
      subagentGraph: nextGraph,
      subagentBusy: isTerminal ? false : prev.subagentBusy,
      subagentRunId: isTerminal ? null : prev.subagentRunId,
      boardMessages: nextBoardMessages,
      lastEventSeq: Math.max(prev.lastEventSeq, ev.seq),
    };
  });
}

export function resetSwarmStore(): void {
  swarmStore.setState(initialSwarmState);
}
