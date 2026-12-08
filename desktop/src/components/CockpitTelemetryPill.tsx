import { useEffect, useRef, useState } from "react";
import { Popover } from "@base-ui/react/popover";
import {
  deriveSessionTelemetry,
  formatCountdownSeconds,
  formatTelemetryPillLabel,
  formatUsdSavings,
} from "../cockpit_control_plane";
import type { CacheEconomicsTelemetry, PromptCacheUsage, RateLimitTelemetry } from "../protocol";
import { Icon } from "./DesktopIcon";

export type CockpitTelemetryPillProps = {
  usage: PromptCacheUsage | null;
  cacheEconomics?: CacheEconomicsTelemetry | null;
  rateLimit?: RateLimitTelemetry | null;
  contextTokens?: number | null;
  contextBudget?: number | null;
  onOpenContextTab?: () => void;
};

/**
 * Glanceable Session Cockpit Telemetry Pill + Quick Inspector popover.
 * Strictly clean-room: surfaces only official provider response usage, `cache_economics`,
 * and response rate-limit headers without scraping vendor IDE state or cookies.
 */
export function CockpitTelemetryPill({
  usage,
  cacheEconomics = null,
  rateLimit = null,
  contextTokens = null,
  contextBudget = null,
  onOpenContextTab,
}: CockpitTelemetryPillProps) {
  const [open, setOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const buttonRef = useRef<HTMLButtonElement | null>(null);

  const hasCountdown =
    rateLimit?.source === "response_headers" &&
    ((typeof rateLimit.reset_at_ms === "number" && rateLimit.reset_at_ms > nowMs) ||
      (typeof rateLimit.retry_after_seconds === "number" && rateLimit.retry_after_seconds > 0));

  useEffect(() => {
    if (!open && !hasCountdown) return;
    if (!hasCountdown) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [open, hasCountdown]);

  useEffect(() => {
    if (!open) return;
    const onWindowKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    };
    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, [open]);

  const telemetry = deriveSessionTelemetry({
    usage,
    cacheEconomics,
    rateLimit,
    contextTokens,
    contextBudget,
    nowMs,
  });
  const pillLabel = formatTelemetryPillLabel(telemetry);
  const statusTone =
    telemetry.rateLimitStatus === "EXHAUSTED"
      ? "is-exhausted"
      : telemetry.rateLimitStatus === "THROTTLED"
        ? "is-throttled"
        : telemetry.cacheStatus === "HIT"
          ? "is-hit"
          : "";

  return (
    <div className="cockpit-pill-anchor">
      <Popover.Root
        open={open}
        modal="trap-focus"
        onOpenChange={(nextOpen) => {
          if (nextOpen) setNowMs(Date.now());
          setOpen(nextOpen);
        }}
      >
        <Popover.Trigger
          ref={buttonRef}
          type="button"
          className={`ct-cockpit-pill ${statusTone} ${open ? "active" : ""}`}
          aria-label={`Session cockpit telemetry: ${pillLabel}`}
          title="Inspect session tokens, prompt-cache savings, and official rate limits"
        >
          <Icon name="activity" size={14} />
          <span className="ct-cockpit-pill-label">{pillLabel}</span>
        </Popover.Trigger>

        <Popover.Portal>
          <Popover.Positioner
            side="bottom"
            align="end"
            sideOffset={8}
            collisionPadding={12}
            style={{ zIndex: "var(--z-popover)" }}
          >
            <Popover.Popup
              className="cockpit-popover"
              role="dialog"
              aria-label="Session telemetry inspector"
              finalFocus={buttonRef}
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.stopPropagation();
                }
              }}
            >
              <div className="cockpit-popover-header">
                <div>
                  <strong>Session Cockpit</strong>
                  <span className="cockpit-compliance-chip">
                    <Icon name="shield" size={12} />
                    Official headers only
                  </span>
                </div>
                <Popover.Close
                  type="button"
                  className="cockpit-popover-close"
                  aria-label="Close telemetry inspector"
                >
                  <Icon name="close" size={14} />
                </Popover.Close>
              </div>

              <section className="cockpit-section" aria-label="Session tokens and cache economics">
                <div className="cockpit-section-title">
                  <span>Token &amp; cache economics</span>
                  <span className={`cockpit-status-tag ${telemetry.cacheStatus === "HIT" ? "is-hit" : ""}`}>
                    {telemetry.cacheStatus}
                  </span>
                </div>
                {telemetry.hasUsage ? (
                  <div className="cockpit-grid">
                    <div>
                      <span>Total tokens</span>
                      <strong>{telemetry.totalTokens.toLocaleString()}</strong>
                    </div>
                    <div>
                      <span>Cache hit ratio</span>
                      <strong>
                        {telemetry.cacheHitRatio !== null
                          ? `${Math.round(telemetry.cacheHitRatio * 100)}%`
                          : "—"}
                      </strong>
                    </div>
                    <div>
                      <span>USD savings</span>
                      <strong>{formatUsdSavings(telemetry.estimatedSavingsUsd)}</strong>
                    </div>
                    <div>
                      <span>Uncached input</span>
                      <strong>{telemetry.inputTokens.toLocaleString()}</strong>
                    </div>
                    <div>
                      <span>Cached read</span>
                      <strong>{telemetry.cachedReadTokens.toLocaleString()}</strong>
                    </div>
                    <div>
                      <span>Output</span>
                      <strong>{telemetry.outputTokens.toLocaleString()}</strong>
                    </div>
                  </div>
                ) : (
                  <p className="cockpit-empty">
                    No provider response usage captured in this session yet.
                  </p>
                )}
              </section>

              <section className="cockpit-section" aria-label="Official API rate limits">
                <div className="cockpit-section-title">
                  <span>API rate limits</span>
                  <span className={`cockpit-status-tag ${statusTone}`}>
                    {telemetry.rateLimitSource === "response_headers"
                      ? telemetry.rateLimitStatus
                      : "STANDBY"}
                  </span>
                </div>
                {telemetry.rateLimitSource === "response_headers" ? (
                  <div className="cockpit-grid">
                    <div>
                      <span>Requests left</span>
                      <strong>
                        {telemetry.remainingRequests !== null
                          ? telemetry.limitRequests !== null
                            ? `${telemetry.remainingRequests} / ${telemetry.limitRequests}`
                            : telemetry.remainingRequests.toLocaleString()
                          : "—"}
                      </strong>
                    </div>
                    <div>
                      <span>Tokens left</span>
                      <strong>
                        {telemetry.remainingTokens !== null
                          ? telemetry.limitTokens !== null
                            ? `${telemetry.remainingTokens.toLocaleString()} / ${telemetry.limitTokens.toLocaleString()}`
                            : telemetry.remainingTokens.toLocaleString()
                          : "—"}
                      </strong>
                    </div>
                    <div>
                      <span>Reset window</span>
                      <strong>{formatCountdownSeconds(telemetry.resetCountdownSeconds)}</strong>
                    </div>
                  </div>
                ) : (
                  <p className="cockpit-empty">
                    Waiting for official <code>x-ratelimit-*</code> / <code>retry-after</code> response headers.
                  </p>
                )}
              </section>

              <div className="cockpit-popover-footer">
                <p className="cockpit-compliance-note">
                  Telemetry comes strictly from API response usage &amp; headers. Zero IDE SQLite, cookie, or CDP scraping.
                </p>
                {onOpenContextTab && (
                  <button
                    type="button"
                    className="settings-secondary cockpit-context-btn"
                    onClick={() => {
                      setOpen(false);
                      onOpenContextTab();
                    }}
                  >
                    <Icon name="layers" size={14} />
                    Open Context panel
                  </button>
                )}
              </div>
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </div>
  );
}
