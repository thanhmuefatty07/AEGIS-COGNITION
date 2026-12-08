import { useEffect, useMemo, useRef, useState, type UIEvent } from "react";
import { CapabilityIcon } from "./capability-icons";
import type { ConversationInspection } from "./protocol";
import { virtualWindow } from "./virtual_window.js";

const BASE_ROW_HEIGHT = 64;

function measureScaledRowHeight(): number {
  if (typeof window === "undefined" || typeof document === "undefined") return BASE_ROW_HEIGHT;
  const rootSize = Number.parseFloat(window.getComputedStyle(document.documentElement).fontSize || "16");
  const scale = Number.isFinite(rootSize) && rootSize > 0 ? rootSize / 16 : 1;
  return Math.max(48, Math.round(BASE_ROW_HEIGHT * scale));
}

type TimelineItem = ConversationInspection["timeline"][number];

export default function VirtualizedTimeline({ items }: { items: TimelineItem[] }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(360);
  const [rowHeight, setRowHeight] = useState(measureScaledRowHeight);
  const windowState = useMemo(
    () => virtualWindow(items.length, scrollTop, viewportHeight, rowHeight, 6),
    [items.length, scrollTop, viewportHeight, rowHeight],
  );

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const measureViewport = () => {
      setViewportHeight(element.clientHeight > 0 ? element.clientHeight : 360);
      setRowHeight(measureScaledRowHeight());
    };
    measureViewport();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      measureViewport();
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  function updateScroll(event: UIEvent<HTMLDivElement>) {
    setScrollTop(event.currentTarget.scrollTop);
    setViewportHeight(event.currentTarget.clientHeight > 0 ? event.currentTarget.clientHeight : 360);
  }

  return (
    <div ref={containerRef} className="activity-feed" role="list" aria-label="Task timeline" tabIndex={0} onScroll={updateScroll}>
      <div className="activity-feed-spacer" style={{ height: windowState.totalHeight }}>
        {items.slice(windowState.start, windowState.end).map((item, offset) => {
          const index = windowState.start + offset;
          return (
            <article
              className="activity-feed-row"
              role="listitem"
              aria-posinset={index + 1}
              aria-setsize={items.length}
              key={item.event_id}
              style={{ top: index * rowHeight, height: rowHeight }}
            >
              <span className="activity-icon"><CapabilityIcon name={item.status === "COMPLETED" ? "check" : "activity"} size={14} /></span>
              <div>
                <strong title={item.title}>{item.title} · {item.status}</strong>
                <small title={item.detail}>{item.detail}</small>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
