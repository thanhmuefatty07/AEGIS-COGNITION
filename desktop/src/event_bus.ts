export const EVENT_SCHEMA = "aegis-desktop-event-v1" as const;

export type DesktopPushEvent = {
  schema: typeof EVENT_SCHEMA;
  seq: number;
  event: string;
  conversation_id?: string | null;
  run_id?: string | null;
  payload: Record<string, unknown>;
};

export type DesktopEventReplay = {
  schema: string;
  latest_seq: number;
  oldest_seq?: number;
  resync_required: boolean;
  events: DesktopPushEvent[];
  pending_approvals: DesktopPushEvent[];
};

const PREVIEW_EVENT_BUFFER_CAP = 2048;
let previewLatestSeq = 0;
const previewEventBuffer: DesktopPushEvent[] = [];
const previewPendingApprovals = new Map<string, DesktopPushEvent>();
const previewEventListeners = new Set<(event: DesktopPushEvent) => void>();

/** Emit a typed desktop push event in preview/test mode and append to replay ring buffer. */
export function emitPreviewDesktopEvent(
  eventType: string,
  payload: Record<string, unknown>,
  scope?: { conversation_id?: string | null; run_id?: string | null },
): DesktopPushEvent {
  previewLatestSeq += 1;
  const event: DesktopPushEvent = {
    schema: EVENT_SCHEMA,
    seq: previewLatestSeq,
    event: eventType,
    conversation_id: scope?.conversation_id ?? null,
    run_id: scope?.run_id ?? null,
    payload,
  };
  if (eventType === "approval/requested" && typeof payload.approval_id === "string") {
    previewPendingApprovals.set(payload.approval_id, event);
  } else if (eventType === "approval/resolved" && typeof payload.approval_id === "string") {
    previewPendingApprovals.delete(payload.approval_id);
  }
  previewEventBuffer.push(event);
  while (previewEventBuffer.length > PREVIEW_EVENT_BUFFER_CAP) {
    previewEventBuffer.shift();
  }
  for (const listener of previewEventListeners) {
    listener(event);
  }
  return event;
}

export function replayPreviewBufferSince(sinceSeq: number): DesktopEventReplay {
  const oldest = previewEventBuffer[0]?.seq ?? previewLatestSeq + 1;
  const resyncRequired = previewEventBuffer.length > 0 && sinceSeq < Math.max(0, oldest - 1);
  return {
    schema: "aegis-desktop-event-replay-v1",
    latest_seq: previewLatestSeq,
    oldest_seq: oldest,
    resync_required: resyncRequired,
    events: previewEventBuffer.filter((item) => item.seq > sinceSeq),
    pending_approvals: [...previewPendingApprovals.values()],
  };
}

export function addPreviewEventListener(listener: (event: DesktopPushEvent) => void): () => void {
  previewEventListeners.add(listener);
  return () => {
    previewEventListeners.delete(listener);
  };
}

export function resetPreviewDesktopEvents(): void {
  previewLatestSeq = 0;
  previewEventBuffer.length = 0;
  previewPendingApprovals.clear();
}
