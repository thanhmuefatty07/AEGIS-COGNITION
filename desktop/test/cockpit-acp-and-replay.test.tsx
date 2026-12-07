// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";

const { mockInvoke, mockListen } = vi.hoisted(() => ({
  mockInvoke: vi.fn(),
  mockListen: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: mockListen,
}));

import {
  EVENT_SCHEMA,
  parseConnectionList,
  parseConversationInspection,
  parseConversationSendResult,
  subscribeDesktopEvents,
  type DesktopPushEvent,
} from "../src/protocol";
import {
  deriveSessionTelemetry,
  formatCountdownSeconds,
  mergeAcpAgents,
  resolveProviderAuthFlows,
} from "../src/cockpit_control_plane";
import { CockpitTelemetryPill } from "../src/components/CockpitTelemetryPill";
import { AcpAgentsSection, ProviderAuthFlowsPanel } from "../src/components/AcpAgentsSection";

describe("S3B-13: subscribeDesktopEvents replay error handling & bounded retry", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("catches initial and sidecar/restarted replay rejections and retries boundedly without unhandled rejections", async () => {
    vi.useFakeTimers();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};

    let listenerCallback: ((ev: { payload: DesktopPushEvent }) => void) | null = null;
    const unlistenSpy = vi.fn();
    mockListen.mockImplementation(async (_channel: string, cb: (ev: { payload: DesktopPushEvent }) => void) => {
      listenerCallback = cb;
      return unlistenSpy;
    });

    // Fail first initial replay, succeed on retry; then fail sidecar/restarted replay permanently.
    mockInvoke
      .mockRejectedValueOnce(new Error("sidecar warming up"))
      .mockResolvedValueOnce({
        schema: "aegis-desktop-event-replay-v1",
        latest_seq: 3,
        oldest_seq: 1,
        resync_required: false,
        events: [
          {
            schema: EVENT_SCHEMA,
            seq: 3,
            event: "turn/progress",
            payload: { conversation_id: "c1", phase: "recovered" },
          },
        ],
        pending_approvals: [],
      })
      .mockRejectedValue(new Error("sidecar unavailable"));

    const received: DesktopPushEvent[] = [];
    const replayErrors: Array<{ message: string; reason: string; attempt: number; willRetry: boolean }> = [];

    const unsub = subscribeDesktopEvents((ev) => received.push(ev), {
      initialSinceSeq: 0,
      maxReplayRetries: 1,
      replayRetryDelayMs: 50,
      onReplayError: (err, ctx) => {
        replayErrors.push({ message: err.message, ...ctx });
      },
    });

    // Flush initial microtasks -> first replay rejects, schedules retry #1.
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(replayErrors).toEqual([
      { message: "sidecar warming up", reason: "initial", attempt: 1, willRetry: true },
    ]);

    // Advance timer -> retry #1 runs and succeeds with missed event seq=3.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(received.map((item) => item.seq)).toEqual([3]);

    // Trigger sidecar/restarted -> replay fails twice (attempt 1 willRetry:true, attempt 2 willRetry:false).
    await act(async () => {
      listenerCallback?.({
        payload: {
          schema: EVENT_SCHEMA,
          seq: 0,
          event: "sidecar/restarted",
          payload: { restarts: 1, pending_approvals: [] },
        },
      });
      await Promise.resolve();
      await Promise.resolve();
      await vi.advanceTimersByTimeAsync(60);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(replayErrors.slice(1)).toEqual([
      { message: "sidecar unavailable", reason: "sidecar_restarted", attempt: 1, willRetry: true },
      { message: "sidecar unavailable", reason: "sidecar_restarted", attempt: 2, willRetry: false },
    ]);

    unsub();
    expect(unlistenSpy).toHaveBeenCalledTimes(1);
  });
});

describe("Compliant Cockpit Telemetry, Auth Flows & Mode A ACP UI", () => {
  it("preserves backward compatibility when legacy backends omit optional RPC fields", () => {
    const legacyConnections = parseConnectionList({
      records: [],
      providers: [
        {
          provider_kind: "openai",
          provider_label: "OpenAI",
          endpoint: "https://api.openai.com/v1",
          protocol: "openai-responses",
          requires_endpoint: false,
        },
      ],
    });
    expect(legacyConnections.acp_agents).toBeUndefined();
    expect(legacyConnections.providers[0]?.auth_flows).toBeUndefined();
    expect(resolveProviderAuthFlows(legacyConnections.providers[0] ?? null).map((f) => f.mode)).toEqual([
      "api_key",
      "oauth2_device_code",
      "cli_delegated",
      "loopback_bridge",
    ]);
    expect(mergeAcpAgents(legacyConnections.acp_agents)).toHaveLength(5);

    const legacySend = parseConversationSendResult({
      conversation: {
        conversation_id: "c1",
        owner_id: "u1",
        title: "Legacy",
        connection_id: "local",
        model_id: "gpt-4o",
        status: "OPEN",
        revision: 1,
        created_at_ms: 1,
        updated_at_ms: 2,
      },
      turns: [],
    });
    expect(legacySend.prompt_cache_usage).toBeNull();
    expect(legacySend.cache_economics).toBeUndefined();
    expect(legacySend.rate_limit).toBeUndefined();

    const enrichedSend = parseConversationSendResult({
      conversation: {
        conversation_id: "c1",
        owner_id: "u1",
        title: "Enriched",
        connection_id: "local",
        model_id: "claude-sonnet-4-5",
        status: "OPEN",
        revision: 2,
        created_at_ms: 1,
        updated_at_ms: 2,
      },
      turns: [],
      prompt_cache: {
        usage: {
          provider_input_tokens: 200,
          cached_read_tokens: 800,
          cache_write_tokens: 0,
          output_tokens: 150,
          cache_status: "HIT",
          cache_hit_ratio: 0.8,
          estimated_savings_usd: 0.00216,
        },
      },
      rate_limit: {
        source: "response_headers",
        remaining_requests: 42,
        limit_requests: 50,
        remaining_tokens: 85000,
        limit_tokens: 100000,
        retry_after_seconds: 18,
        status: "OK",
      },
    });
    expect(enrichedSend.prompt_cache_usage?.cache_hit_ratio).toBe(0.8);
    expect(enrichedSend.rate_limit?.remaining_requests).toBe(42);

    const legacyInspection = parseConversationInspection({
      schema: "aegis-desktop-conversation-inspection-v1",
      conversation_id: "c1",
      revision: 1,
      context: {
        schema: "aegis-desktop-context-inspection-v1",
        status: "NOT_CAPTURED",
        source_revision: null,
        context_manifest_hash: null,
        prompt_hash: null,
        token_budget: null,
        token_count: null,
        item_count: null,
        selection_backend: null,
        history_turn_count: 0,
        sensitive_content: "REDACTED",
      },
      timeline: [],
      approvals: [],
      redaction: "redacted",
    });
    expect(legacyInspection.context.cache_economics).toBeUndefined();
    expect(legacyInspection.context.rate_limit).toBeUndefined();
  });

  it("renders CockpitTelemetryPill metrics, cache savings, official rate limits, and Escape dismissal", () => {
    const telemetry = deriveSessionTelemetry({
      usage: {
        provider_input_tokens: 200,
        cached_read_tokens: 800,
        cache_write_tokens: 0,
        output_tokens: 150,
        cache_status: "HIT",
        estimated_savings_usd: 0.012,
      },
      rateLimit: {
        source: "response_headers",
        remaining_requests: 4,
        limit_requests: 50,
        remaining_tokens: 9000,
        limit_tokens: 100000,
        retry_after_seconds: 75,
        status: "THROTTLED",
      },
    });
    expect(telemetry.cacheHitRatio).toBeCloseTo(0.8);
    expect(formatCountdownSeconds(telemetry.resetCountdownSeconds)).toBe("1m 15s");

    const onOpenContextTab = vi.fn();
    render(
      <CockpitTelemetryPill
        usage={{
          provider_input_tokens: 200,
          cached_read_tokens: 800,
          cache_write_tokens: 0,
          output_tokens: 150,
          cache_status: "HIT",
          estimated_savings_usd: 0.012,
        }}
        rateLimit={{
          source: "response_headers",
          remaining_requests: 4,
          limit_requests: 50,
          remaining_tokens: 9000,
          limit_tokens: 100000,
          retry_after_seconds: 75,
          status: "THROTTLED",
        }}
        onOpenContextTab={onOpenContextTab}
      />,
    );

    const pillButton = screen.getByRole("button", { name: /Session cockpit telemetry/i });
    expect(pillButton.textContent).toContain("1.1k tok · 80% hit · $0.01 saved · RL 1m 15s");

    fireEvent.click(pillButton);
    const dialog = screen.getByRole("dialog", { name: "Session telemetry inspector" });
    expect(dialog.textContent).toContain("Official headers only");
    expect(dialog.textContent).toContain("4 / 50");
    expect(dialog.textContent).toContain("1m 15s");
    expect(dialog.textContent).toContain("Zero IDE SQLite, cookie, or CDP scraping");

    fireEvent.click(screen.getByRole("button", { name: /Open Context panel/i }));
    expect(onOpenContextTab).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog", { name: "Session telemetry inspector" })).toBeNull();

    // Re-open and verify Escape dismisses cleanly
    fireEvent.click(pillButton);
    expect(screen.getByRole("dialog", { name: "Session telemetry inspector" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Session telemetry inspector" })).toBeNull();
  });

  it("renders provider OAuth/IAM/ACP flows and all 5 Mode A Interactive ACP agents with Dual-Mode badges", () => {
    const onSelectMode = vi.fn();
    const onPrepare = vi.fn();
    const geminiProvider = {
      provider_kind: "google-gemini",
      provider_label: "Google Gemini",
      endpoint: "https://generativelanguage.googleapis.com/v1beta/openai",
      protocol: "chat-completions",
      requires_endpoint: false,
    };

    const { rerender } = render(
      <>
        <ProviderAuthFlowsPanel
          provider={geminiProvider}
          selectedMode="oauth2_pkce_loopback"
          onSelectMode={onSelectMode}
          oauthClientId=""
          onOauthClientIdChange={() => {}}
          onPrepareNonKeyFlow={onPrepare}
        />
        <AcpAgentsSection />
      </>,
    );

    expect(screen.getByRole("tab", { name: "API Key" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "OAuth2 PKCE" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("tab", { name: "Cloud IAM / ADC" })).toBeTruthy();

    // User Client ID required before preparing Google OAuth2 PKCE
    const pkceBtn = screen.getByRole("button", { name: /Check PKCE configuration/i }) as HTMLButtonElement;
    expect(pkceBtn.disabled).toBe(true);

    rerender(
      <>
        <ProviderAuthFlowsPanel
          provider={geminiProvider}
          selectedMode="oauth2_pkce_loopback"
          onSelectMode={onSelectMode}
          oauthClientId="my-client-id"
          onOauthClientIdChange={() => {}}
          onPrepareNonKeyFlow={onPrepare}
        />
        <AcpAgentsSection />
      </>,
    );
    const enabledPkceBtn = screen.getByRole("button", { name: /Check PKCE configuration/i }) as HTMLButtonElement;
    expect(enabledPkceBtn.disabled).toBe(false);
    fireEvent.click(enabledPkceBtn);
    expect(onPrepare).toHaveBeenCalledTimes(1);

    // All 5 Mode A Interactive ACP agents must appear with Dual-Mode compliance boundary
    const acpList = screen.getByRole("list", { name: "Supported ACP agents" });
    for (const expectedCmd of [
      "antigravity-acp",
      "gemini --acp",
      "codex-acp",
      "claude-agent-acp",
      "copilot --acp --stdio",
    ]) {
      expect(acpList.textContent).toContain(expectedCmd);
    }
    expect(screen.getByLabelText("Dual-mode compliance boundary").textContent).toContain(
      "Mode A (Human-Driven Interactive ACP)",
    );
    expect(screen.getByLabelText("Dual-mode compliance boundary").textContent).toContain(
      "Mode B (Autonomous API-Key / Local Runtime)",
    );
  });
});
