// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { act, render, screen } from "@testing-library/react";
import {
  emitPreviewDesktopEvent,
  replayDesktopEvents,
  resetPreviewDesktopEvents,
  subscribeDesktopEvents,
  type DesktopPushEvent,
} from "../src/protocol";
import {
  bindDesktopPushEvents,
  conversationStore,
  swarmStore,
  useConversationStore,
} from "../src/stores";
import { resetConversationStore } from "../src/stores/conversationStore";
import { resetSwarmStore } from "../src/stores/swarmStore";
import { SwarmBoardView } from "../src/components/SwarmBoardView";

function StreamingTestProbe({ conversationId }: { conversationId: string }) {
  const convState = useConversationStore();
  const streamText = convState.streamingTextByConversation[conversationId] ?? "";
  const approvals = convState.pendingApprovalsByConversation[conversationId] ?? [];
  return (
    <div>
      <span data-testid="stream-text">{streamText}</span>
      <span data-testid="approval-count">{approvals.length}</span>
    </div>
  );
}

describe("Async desktop push event stream and useSyncExternalStore stores", () => {
  afterEach(() => {
    resetPreviewDesktopEvents();
    resetConversationStore();
    resetSwarmStore();
  });

  it("delivers typed push events, replays missed events by seq, and tracks pending approvals", async () => {
    const received: DesktopPushEvent[] = [];
    const unsubscribe = subscribeDesktopEvents((event) => {
      received.push(event);
    });

    const ev1 = emitPreviewDesktopEvent("turn/progress", { conversation_id: "c1", phase: "round_started" });
    const ev2 = emitPreviewDesktopEvent("approval/requested", {
      conversation_id: "c1",
      approval_id: "appr-1",
      tool_name: "filesystem.write",
      effect_class: "state_write",
    });

    expect(received.map((item) => item.seq)).toEqual([ev1.seq, ev2.seq]);
    unsubscribe();

    const ev3 = emitPreviewDesktopEvent("item/delta", {
      conversation_id: "c1",
      delta: "chunk-after-disconnect",
      done: false,
    });

    const replay = await replayDesktopEvents(ev1.seq);
    expect(replay.latest_seq).toBe(ev3.seq);
    expect(replay.events.map((item) => item.seq)).toEqual([ev2.seq, ev3.seq]);
    expect(replay.pending_approvals).toHaveLength(1);
    expect(replay.pending_approvals[0].payload.approval_id).toBe("appr-1");

    emitPreviewDesktopEvent("approval/resolved", {
      conversation_id: "c1",
      approval_id: "appr-1",
      decision: "approve",
    });
    const afterResolve = await replayDesktopEvents(ev2.seq);
    expect(afterResolve.pending_approvals).toHaveLength(0);
  });

  it("updates SwarmBoardView and streaming UI via React useSyncExternalStore without polling", () => {
    const unbind = bindDesktopPushEvents();
    render(
      <>
        <StreamingTestProbe conversationId="c-live" />
        <SwarmBoardView
          subagentRunId={null}
          subagentStatus={null}
          subagentEvents={[]}
          subagentGraph={null}
          onCancel={() => {}}
        />
      </>,
    );

    act(() => {
      emitPreviewDesktopEvent("item/delta", {
        conversation_id: "c-live",
        delta: "Hello ",
        done: false,
      });
      emitPreviewDesktopEvent("item/delta", {
        conversation_id: "c-live",
        delta: "Swarm!",
        done: false,
      });
      emitPreviewDesktopEvent("approval/requested", {
        conversation_id: "c-live",
        approval_id: "appr-42",
        tool_name: "shell.exec",
        effect_class: "state_write",
      });
      emitPreviewDesktopEvent(
        "team/board_delta",
        {
          seq: 10,
          sender: "worker:researcher",
          recipient: "@coordinator",
          kind: "BOARD_POST",
          text: "[done] verified module dependencies",
        },
        { run_id: "swarm-r1" },
      );
    });

    expect(screen.getByTestId("stream-text").textContent).toBe("Hello Swarm!");
    expect(screen.getByTestId("approval-count").textContent).toBe("1");
    expect(screen.getByLabelText("Swarm message board").textContent).toContain("[done] verified module dependencies");
    expect(conversationStore.getSnapshot().lastEventSeq).toBeGreaterThanOrEqual(4);
    expect(swarmStore.getSnapshot().boardMessages).toHaveLength(1);

    unbind();
  });
});
