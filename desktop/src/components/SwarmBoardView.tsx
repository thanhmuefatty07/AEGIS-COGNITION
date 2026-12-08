import type { SubagentEvent, SubagentGraph, SubagentStatusResult } from "../protocol";
import { useSwarmStore } from "../stores";
import { Icon } from "./DesktopIcon";

export type SwarmBoardViewProps = {
  subagentRunId: string | null;
  subagentStatus: SubagentStatusResult | null;
  subagentEvents: SubagentEvent[];
  subagentGraph: SubagentGraph | null;
  onCancel: () => void;
};

/** Feature view rendering live parallel subagent progress, DAG nodes, and Swarm board deltas. */
export function SwarmBoardView({
  subagentRunId,
  subagentStatus,
  subagentEvents,
  subagentGraph,
  onCancel,
}: SwarmBoardViewProps) {
  const swarmState = useSwarmStore();
  const effectiveRunId = subagentRunId ?? swarmState.subagentRunId;
  const effectiveStatus = subagentStatus ?? swarmState.subagentStatus;
  const effectiveEvents = subagentEvents.length > 0 ? subagentEvents : swarmState.subagentEvents;
  const effectiveGraph = subagentGraph ?? swarmState.subagentGraph;
  const boardMessages = swarmState.boardMessages;

  if (!effectiveRunId && effectiveEvents.length === 0 && boardMessages.length === 0) {
    return null;
  }

  const status = effectiveStatus?.status ?? "RUNNING";

  return (
    <article className="subagent-live" aria-label="Live subagent activity">
      <div className="subagent-result-header">
        <div>
          <span className="eyebrow">Live workflow</span>
          <strong>{status}</strong>
        </div>
        <div className="subagent-live-actions">
          <span className="status-chip">
            <i /> {effectiveEvents.length} events
          </span>
          {status === "RUNNING" && (
            <button className="subagent-cancel" type="button" onClick={onCancel}>
              Stop
            </button>
          )}
        </div>
      </div>

      <div className="subagent-event-list">
        {effectiveEvents.slice(-8).map((event) => {
          const payload = event.payload;
          const summary = typeof payload.summary === "string" ? payload.summary : "worker admitted";
          const detail = event.message_kind === "TASK_REQUEST"
            ? `Worker ${event.task_id} started · ${String(payload.role ?? "task")}`
            : `Worker ${event.task_id} · ${String(payload.status ?? "result")}`;
          return (
            <div className="subagent-event" key={event.cursor}>
              <span className="activity-icon">
                <Icon name={event.message_kind === "TASK_RESULT" ? "check" : "activity"} size={12} />
              </span>
              <div>
                <strong>{detail}</strong>
                <small>{summary.slice(0, 180)}</small>
              </div>
            </div>
          );
        })}
      </div>

      {boardMessages.length > 0 && (
        <div className="subagent-event-list" role="log" aria-label="Swarm message board">
          {boardMessages.slice(-6).map((msg) => (
            <div className="subagent-event" key={`board-${msg.seq}`}>
              <span className="activity-icon">
                <Icon name="sessions" size={12} />
              </span>
              <div>
                <strong>#{msg.seq} {msg.sender} → {msg.recipient} ({msg.kind})</strong>
                <small>{msg.text.slice(0, 180)}</small>
              </div>
            </div>
          ))}
        </div>
      )}

      {effectiveGraph && effectiveGraph.nodes.length > 0 && (
        <div className="subagent-graph" role="region" aria-label="Subagent task graph">
          <div className="eyebrow">Task graph</div>
          {effectiveGraph.nodes.map((node) => (
            <div className="subagent-graph-row" key={node.task_id}>
              <span className={`worker-dot ${node.status.toLowerCase()}`} />
              <strong>Worker {node.task_id}</strong>
              <span>{node.role || "task"}</span>
              <em>{node.status}</em>
            </div>
          ))}
        </div>
      )}
    </article>
  );
}
