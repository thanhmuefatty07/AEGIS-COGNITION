import { useState } from "react";
import { Tabs } from "@base-ui/react/tabs";
import {
  MODE_A_BADGE_META,
  MODE_B_BADGE_META,
  authFlowComplianceBadge,
  authFlowModeShortLabel,
  mergeAcpAgents,
  resolveProviderAuthFlows,
} from "../cockpit_control_plane";
import type { AcpAgentDescriptor, AuthFlowSpec, ProviderChoice } from "../protocol";
import { Icon } from "./DesktopIcon";

export type ProviderAuthFlowsPanelProps = {
  provider: ProviderChoice | null;
  selectedMode: AuthFlowSpec["mode"];
  onSelectMode: (mode: AuthFlowSpec["mode"]) => void;
  oauthClientId: string;
  onOauthClientIdChange: (value: string) => void;
  onPrepareNonKeyFlow?: (flow: AuthFlowSpec) => void;
  onJumpToAcp?: () => void;
};

/**
 * Surfaces `provider_registry.py` clean-room authentication flows (API Keys, OAuth2 PKCE,
 * Device Code, Cloud IAM/ADC, CLI Delegated ACP, Loopback Bridge) with Dual-Mode badges.
 */
export function ProviderAuthFlowsPanel({
  provider,
  selectedMode,
  onSelectMode,
  oauthClientId,
  onOauthClientIdChange,
  onPrepareNonKeyFlow,
  onJumpToAcp,
}: ProviderAuthFlowsPanelProps) {
  const flows = resolveProviderAuthFlows(provider);
  if (!provider || flows.length === 0) return null;

  const activeFlow = flows.find((flow) => flow.mode === selectedMode) ?? flows[0];
  const compliance = authFlowComplianceBadge(activeFlow.mode);

  return (
    <div className="auth-flow-container">
      <div className="auth-flow-header">
        <span>Connection method</span>
        <span
          className={
            compliance.mode === "mode_a_interactive_acp" ? "mode-badge mode-badge-a" : "mode-badge mode-badge-b"
          }
          title={compliance.summary}
        >
          <Icon name={compliance.mode === "mode_a_interactive_acp" ? "bot" : "shield"} size={12} />
          {compliance.label}
        </span>
      </div>

      <Tabs.Root
        value={activeFlow.mode}
        onValueChange={(value) => {
          if (typeof value === "string") {
            onSelectMode(value as AuthFlowSpec["mode"]);
          }
        }}
      >
        <Tabs.List className="auth-flow-tabs" aria-label="Provider connection flows">
          {flows.map((flow) => {
            const active = flow.mode === activeFlow.mode;
            return (
              <Tabs.Tab
                key={flow.mode}
                value={flow.mode}
                className={`auth-flow-tab ${active ? "active" : ""}`}
              >
                {authFlowModeShortLabel(flow.mode)}
              </Tabs.Tab>
            );
          })}
        </Tabs.List>

        {activeFlow.mode === "api_key" ? (
          <Tabs.Panel
            value="api_key"
            className="auth-flow-panel"
            aria-label="Provider credential method"
            render={(panelProps) => {
              const { "aria-labelledby": _unusedLabelledBy, ...rest } = panelProps as Record<string, unknown>;
              return <div {...rest} />;
            }}
          >
            <div className="auth-flow-panel-copy">
              <strong>{activeFlow.label}</strong>
              <p>
                Store an API key locally via your operating system credential manager or keyring.
              </p>
              {activeFlow.env_var_hint && (
                <small className="auth-flow-meta">
                  Env hint: <code>{activeFlow.env_var_hint}</code>
                </small>
              )}
            </div>
          </Tabs.Panel>
        ) : (
          <Tabs.Panel value={activeFlow.mode} className="auth-flow-panel">
            <div className="auth-flow-panel-copy">
              <strong>{activeFlow.label}</strong>
              {activeFlow.mode === "oauth2_pkce_loopback" && (
                <>
                  <p>
                    Clean-room OAuth 2.0 PKCE (S256) via system browser &amp; loopback redirect. Zero embedded client secrets or cookie scraping.
                  </p>
                  {activeFlow.authorization_endpoint && (
                    <small className="auth-flow-meta">
                      Authorize: <code>{activeFlow.authorization_endpoint}</code>
                    </small>
                  )}
                  {activeFlow.token_endpoint && (
                    <small className="auth-flow-meta">
                      Token: <code>{activeFlow.token_endpoint}</code>
                    </small>
                  )}
                </>
              )}
              {activeFlow.mode === "oauth2_device_code" && (
                <>
                  <p>
                    RFC 8628 Device Authorization flow. Sign in on the vendor verification page using your own client configuration.
                  </p>
                  {activeFlow.device_authorization_endpoint && (
                    <small className="auth-flow-meta">
                      Device endpoint: <code>{activeFlow.device_authorization_endpoint}</code>
                    </small>
                  )}
                </>
              )}
              {activeFlow.mode === "cloud_adc_iam" && (
                <>
                  <p>
                    Uses Workload Identity or local Application Default Credentials for autonomous Mode B runtime calls.
                  </p>
                  <small className="auth-flow-meta">
                    Env: <code>{activeFlow.env_var_hint ?? "GOOGLE_APPLICATION_CREDENTIALS"}</code>
                    {activeFlow.cli_binary ? (
                      <>
                        {" "}
                        · CLI: <code>{activeFlow.cli_binary} auth application-default login</code>
                      </>
                    ) : null}
                  </small>
                </>
              )}
              {activeFlow.mode === "cli_delegated" && (
                <>
                  <p>
                    Consumer CLI login (<code>{activeFlow.cli_binary ?? "cli"}</code>) is strictly limited to{" "}
                    <strong>Mode A (Human-Driven Interactive ACP)</strong>. AEGIS never extracts vendor OAuth tokens or routes consumer sessions into Swarm loops.
                  </p>
                </>
              )}
              {activeFlow.mode === "loopback_bridge" && (
                <p>
                  Connects only to an explicit local loopback Responses endpoint (<code>127.0.0.1</code>) without reading vendor storage or cookies.
                </p>
              )}
              {activeFlow.env_var_hint && activeFlow.mode !== "cloud_adc_iam" && (
                <small className="auth-flow-meta">
                  Env hint: <code>{activeFlow.env_var_hint}</code>
                </small>
              )}
              {activeFlow.default_scopes && activeFlow.default_scopes.length > 0 && (
                <small className="auth-flow-meta">
                  Scopes: <code>{activeFlow.default_scopes.join(" ")}</code>
                </small>
              )}
            </div>

            {activeFlow.requires_user_client_id && (
              <label className="model-key-field">
                <span>User OAuth Client ID (required by provider policy)</span>
                <input
                  aria-label="User OAuth Client ID"
                  value={oauthClientId}
                  onChange={(event) => onOauthClientIdChange(event.target.value)}
                  placeholder="Enter your registered OAuth Client ID"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
            )}

            <div className="model-onboarding-actions">
              {activeFlow.mode === "cli_delegated" && onJumpToAcp ? (
                <button type="button" className="settings-secondary" onClick={onJumpToAcp}>
                  <Icon name="terminal" size={14} />
                  Open Mode A ACP Agents
                </button>
              ) : (
                onPrepareNonKeyFlow && (
                  <button
                    type="button"
                    className="settings-secondary"
                    disabled={Boolean(activeFlow.requires_user_client_id && !oauthClientId.trim())}
                    onClick={() => onPrepareNonKeyFlow(activeFlow)}
                  >
                    <Icon name="plug" size={14} />
                    {activeFlow.mode === "oauth2_pkce_loopback"
                      ? "Check PKCE configuration"
                      : activeFlow.mode === "oauth2_device_code"
                        ? "Check Device Flow configuration"
                        : activeFlow.mode === "cloud_adc_iam"
                          ? "Verify Cloud IAM / ADC setup"
                          : "Verify loopback bridge setup"}
                  </button>
                )
              )}
            </div>
          </Tabs.Panel>
        )}
      </Tabs.Root>
    </div>
  );
}

export type AcpAgentsSectionProps = {
  backendAgents?: AcpAgentDescriptor[] | null;
  sectionId?: string;
};

/**
 * Displays Mode A (Human-Driven Interactive ACP) agents alongside the Dual-Mode compliance boundary.
 */
export function AcpAgentsSection({ backendAgents, sectionId = "aegis-acp-agents" }: AcpAgentsSectionProps) {
  const agents = mergeAcpAgents(backendAgents);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const selectedAgent = agents.find((agent) => agent.agent_id === selectedAgentId) ?? null;

  return (
    <section className="model-section acp-agents-section" id={sectionId} aria-label="Mode A Interactive ACP Agents">
      <div className="model-section-heading">
        <div>
          <h2>Mode A Interactive ACP Agents</h2>
          <p>
            Official human-driven ACP thin-client transports over <code>stdio</code> JSON-RPC 2.0. Auth stays inside the official vendor binary; automated Swarm/delegation loops require Mode B.
          </p>
        </div>
        <span className="mode-badge mode-badge-a">
          <Icon name="bot" size={12} />
          {MODE_A_BADGE_META.label}
        </span>
      </div>

      <div className="dual-mode-legend" role="note" aria-label="Dual-mode compliance boundary">
        <div className="dual-mode-card">
          <span className="mode-badge mode-badge-a">
            <Icon name="bot" size={12} />
            {MODE_A_BADGE_META.label}
          </span>
          <p>{MODE_A_BADGE_META.summary}</p>
        </div>
        <div className="dual-mode-card">
          <span className="mode-badge mode-badge-b">
            <Icon name="shield" size={12} />
            {MODE_B_BADGE_META.label}
          </span>
          <p>{MODE_B_BADGE_META.summary}</p>
        </div>
      </div>

      <div className="acp-agent-list" role="list" aria-label="Supported ACP agents">
        {agents.map((agent) => {
          const expanded = selectedAgent?.agent_id === agent.agent_id;
          const availabilityText =
            agent.available === true
              ? agent.version
                ? `Detected · ${agent.version}`
                : "Detected locally"
              : agent.available === false
                ? "Not detected on PATH"
                : "Standby · stdio on demand";
          return (
            <div className={`acp-agent-card ${expanded ? "active" : ""}`} role="listitem" key={agent.agent_id}>
              <div className="acp-agent-main">
                <div className="acp-agent-copy">
                  <div className="acp-agent-title-row">
                    <strong>{agent.label}</strong>
                    <span className="mode-badge mode-badge-a">
                      <Icon name="terminal" size={12} />
                      Mode A · ACP
                    </span>
                  </div>
                  <span className="meta-inline-list">
                    <code>{agent.command}</code>
                    <span>{agent.transport}</span>
                    <span>{availabilityText}</span>
                  </span>
                  {agent.policy_note && <small className="acp-agent-policy">{agent.policy_note}</small>}
                </div>
                <button
                  type="button"
                  className="settings-secondary"
                  aria-expanded={expanded}
                  onClick={() => setSelectedAgentId((current) => (current === agent.agent_id ? null : agent.agent_id))}
                >
                  <Icon name="sliders" size={14} />
                  {expanded ? "Hide setup" : "Inspect ACP"}
                </button>
              </div>
              {expanded && (
                <div className="acp-agent-details">
                  <div className="context-detail">
                    <span>Launch command</span>
                    <code>{agent.command}</code>
                  </div>
                  {agent.registry_source && (
                    <div className="context-detail">
                      <span>ACP registry</span>
                      <code>{agent.registry_source}</code>
                    </div>
                  )}
                  <div className="context-detail">
                    <span>Compliance rule</span>
                    <span>Human-initiated interactive turns only; fs/* &amp; terminal/* stay workspace-confined.</span>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
