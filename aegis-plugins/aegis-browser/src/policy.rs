use crate::{BrowserCommand, BrowserError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use url::Url;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PolicyDecision {
    Allow,
    Deny,
    Confirm,
}

/// Fail-closed browser action policy inspired by `vercel-labs/agent-browser` + CDT kill switches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActionPolicy {
    pub allow_js_eval: bool,
    pub allow_file_urls: bool,
    pub require_https: bool,
    pub allowed_hosts: BTreeSet<String>,
    pub confirm_hosts: BTreeSet<String>,
}

impl Default for ActionPolicy {
    fn default() -> Self {
        Self {
            allow_js_eval: false,
            allow_file_urls: false,
            require_https: true,
            allowed_hosts: BTreeSet::new(),
            confirm_hosts: BTreeSet::new(),
        }
    }
}

impl ActionPolicy {
    pub fn with_allowed_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_hosts.insert(host.into().to_ascii_lowercase());
        self
    }

    pub fn evaluate_url(&self, raw_url: &str) -> PolicyDecision {
        let Ok(parsed) = Url::parse(raw_url) else {
            return PolicyDecision::Deny;
        };
        let scheme = parsed.scheme().to_ascii_lowercase();
        match scheme.as_str() {
            "https" => {}
            "http" => {
                if self.require_https {
                    let is_loopback = parsed
                        .host_str()
                        .map(|h| matches!(h, "127.0.0.1" | "localhost" | "::1"))
                        .unwrap_or(false);
                    if !is_loopback {
                        return PolicyDecision::Deny;
                    }
                }
            }
            "file" => {
                return if self.allow_file_urls {
                    PolicyDecision::Confirm
                } else {
                    PolicyDecision::Deny
                };
            }
            _ => return PolicyDecision::Deny,
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return PolicyDecision::Deny;
        }
        let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
            return PolicyDecision::Deny;
        };
        if self.confirm_hosts.contains(&host) {
            return PolicyDecision::Confirm;
        }
        if !self.allowed_hosts.is_empty() && !self.allowed_hosts.contains(&host) {
            return PolicyDecision::Deny;
        }
        PolicyDecision::Allow
    }

    pub fn evaluate_command(&self, command: &BrowserCommand) -> PolicyDecision {
        match command {
            BrowserCommand::Navigate { url } => self.evaluate_url(url),
            BrowserCommand::ExecuteJs { .. } => {
                if self.allow_js_eval {
                    PolicyDecision::Confirm
                } else {
                    PolicyDecision::Deny
                }
            }
            BrowserCommand::Click { selector }
            | BrowserCommand::TypeText { selector, .. }
            | BrowserCommand::ExtractText { selector }
            | BrowserCommand::WaitFor { selector, .. } => {
                if selector.trim().is_empty() || selector.len() > 1024 {
                    PolicyDecision::Deny
                } else {
                    PolicyDecision::Allow
                }
            }
            BrowserCommand::ExtractLinks | BrowserCommand::Screenshot => PolicyDecision::Allow,
        }
    }
}

/// Fail-closed CSPRNG nonce delimiter wrapping untrusted browser output (enabled by default).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentBoundary {
    pub enabled: bool,
    nonce: String,
}

impl ContentBoundary {
    /// Generate a fresh per-session 128-bit CSPRNG nonce via OS entropy.
    pub fn new() -> Result<Self, BrowserError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|err| BrowserError::Driver(format!("CSPRNG failed: {err}")))?;
        let mut nonce = String::with_capacity(32);
        for b in bytes {
            let _ = write!(&mut nonce, "{b:02x}");
        }
        Ok(Self {
            enabled: true,
            nonce,
        })
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn wrap(&self, origin: &str, untrusted_content: &str) -> String {
        let safe_origin: String = origin
            .chars()
            .filter(|c| !c.is_control() && *c != ' ')
            .take(256)
            .collect();
        let sanitized = untrusted_content
            .replace("AEGIS_PAGE_CONTENT", "AEGIS_PAGE_CONTENT_ESCAPED")
            .replace(&self.nonce, "[REDACTED_NONCE]");
        if !self.enabled {
            return sanitized;
        }
        format!(
            "--- AEGIS_PAGE_CONTENT nonce={nonce} origin={origin} ---\n{body}\n--- END_AEGIS_PAGE_CONTENT nonce={nonce} ---",
            nonce = self.nonce,
            origin = if safe_origin.is_empty() {
                "unknown"
            } else {
                &safe_origin
            },
            body = sanitized
        )
    }
}
