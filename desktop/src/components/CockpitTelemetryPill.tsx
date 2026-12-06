import { useEffect, useRef, useState } from "react";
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
  const containerRef = useRef<HTMLDivElement | null>(null);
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
    const onPointerDown = (event: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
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
    <div className="cockpit-pill-anchor" ref={containerRef}>
      <button
        ref={buttonRef}
        type="button"
        className={`ct-cockpit-pill ${statusTone} ${open ? "active" : ""}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={`Session cockpit telemetry: ${pillLabel}`}
        title="Inspect session tokens, prompt-cache savings, and official rate limits"
        onClick={() => {
          setNowMs(Date.now());
          setOpen((current) => !current);
        }}
      >
        <Icon name="activity" size={14} />
        <span className="ct-cockpit-pill-label">{pillLabel}</span>
      </button>

      {open && (
        <div className="cockpit-popover" role="dialog" aria-label="Session telemetry inspector">
          <div className="cockpit-popover-header">
            <div>
              <strong>Session Cockpit</strong>
              <span className="cockpit-compliance-chip">
                <Icon name="shield" size={12} />
                Official headers only
              </span>
            </div>
            <button
              type="button"
              className="cockpit-popover-close"
              aria-label="Close telemetry inspector"
              onClick={() => {
                setOpen(false);
                buttonRef.current?.focus();
              }}
            >
              <Icon name="close" size={14} />
            </button>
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
        </div>
      )}
    </div>
  );
}
