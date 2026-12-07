//! Pure-Rust ACP v1/v2, UTCP v1.0.1, Cache-First Prefix Planning, and Dual-Mode ToS Policy Gate.
//!
//! Uses Rust 1.100.1 stabilized primitives (`!`, `core::mem::DropGuard`,
//! `core::fmt::NumBuffer`, `let`-chains, `Vec::push_mut`, `core::hint::cold_path`)
//! with zero `#![feature(...)]` gates.

use core::fmt::NumBuffer;
use core::hint::cold_path;
use core::mem::DropGuard;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const UTCP_SUPPORTED_VERSION: &str = "1.0.1";
const MAX_UTCP_TOOLS: usize = 10_000;
const MAX_JSON_WALK_DEPTH: usize = 32;

/// Protocol validation and policy errors returned across `L0`/`L1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: &'static str,
    pub message: String,
}

impl ProtocolError {
    #[cold]
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        cold_path();
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

// ─────────────────────────────────────────────────────────────────────────────
// Type-state ACP Session Lifecycle (`!` + `DropGuard` + `NumBuffer`)
// ─────────────────────────────────────────────────────────────────────────────

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Uninit {}
    impl Sealed for super::Initialized {}
    impl Sealed for super::Active {}
    impl Sealed for super::Closed {}
}

pub trait SessionState: sealed::Sealed {
    const PHASE: AcpSessionPhase;
}

#[derive(Debug)]
pub struct Uninit;
#[derive(Debug)]
pub struct Initialized;
#[derive(Debug)]
pub struct Active;
#[derive(Debug)]
pub struct Closed;

impl SessionState for Uninit {
    const PHASE: AcpSessionPhase = AcpSessionPhase::Uninit;
}
impl SessionState for Initialized {
    const PHASE: AcpSessionPhase = AcpSessionPhase::Initialized;
}
impl SessionState for Active {
    const PHASE: AcpSessionPhase = AcpSessionPhase::Active;
}
impl SessionState for Closed {
    const PHASE: AcpSessionPhase = AcpSessionPhase::Closed;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpSessionPhase {
    Uninit,
    Initialized,
    Active,
    Closed,
}

impl AcpSessionPhase {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "uninit" => Ok(Self::Uninit),
            "initialized" => Ok(Self::Initialized),
            "active" => Ok(Self::Active),
            "closed" => Ok(Self::Closed),
            other => Err(ProtocolError::new(
                "invalid_acp_state",
                format!("unknown ACP session state: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpDirection {
    ClientToAgent,
    AgentToClient,
}

impl AcpDirection {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "client_to_agent" | "client->agent" | "outbound" => Ok(Self::ClientToAgent),
            "agent_to_client" | "agent->client" | "inbound" => Ok(Self::AgentToClient),
            other => Err(ProtocolError::new(
                "invalid_acp_direction",
                format!("unknown ACP direction: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpFrameKind {
    Request,
    Notification,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Int(u64),
    Str(String),
}

/// Active session resource token guarded by `core::mem::DropGuard` so an
/// abandoned `Session<Active>` automatically triggers cleanup unless cleanly
/// dismissed by `close` / `close_infallible`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessionCleanup {
    pub session_id: String,
    pub protocol_version: u32,
}

fn default_session_cleanup(_state: ActiveSessionCleanup) {}

/// Compile-time type-state ACP session machine:
/// `Session<Uninit> -> Session<Initialized> -> Session<Active> -> Session<Closed>`.
pub struct Session<S: SessionState> {
    session_id: String,
    protocol_version: u32,
    next_request_id: u64,
    active_guard: Option<DropGuard<ActiveSessionCleanup, fn(ActiveSessionCleanup)>>,
    on_abort: fn(ActiveSessionCleanup),
    _state: core::marker::PhantomData<S>,
}

impl Session<Uninit> {
    /// Construct a new uninitialized ACP session with an optional abort-on-drop callback.
    pub fn new(session_id: impl Into<String>, on_abort: Option<fn(ActiveSessionCleanup)>) -> Self {
        Self {
            session_id: session_id.into(),
            protocol_version: 1,
            next_request_id: 1,
            active_guard: None,
            on_abort: on_abort.unwrap_or(default_session_cleanup),
            _state: core::marker::PhantomData,
        }
    }

    /// Format the next JSON-RPC numeric request ID into a stack `NumBuffer` with zero heap allocs.
    pub fn allocate_request_id(&mut self) -> (u64, String) {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        (id, format_jsonrpc_id(id))
    }

    /// Validate an `initialize` frame and advance `Session<Uninit>` -> `Session<Initialized>`.
    pub fn initialize(
        self,
        raw_json: &str,
    ) -> Result<(Session<Initialized>, ValidatedAcpFrame), ProtocolError> {
        let validated = parse_and_validate_acp_frame(
            raw_json,
            AcpSessionPhase::Uninit,
            Some(AcpDirection::ClientToAgent),
        )?;
        if validated.method.as_deref() != Some("initialize") {
            return Err(ProtocolError::new(
                "invalid_acp_transition",
                "Uninit session must start with initialize",
            ));
        }
        let version = validated.protocol_version_hint.unwrap_or(1);
        Ok((
            Session {
                session_id: self.session_id,
                protocol_version: version,
                next_request_id: self.next_request_id,
                active_guard: None,
                on_abort: self.on_abort,
                _state: core::marker::PhantomData,
            },
            validated,
        ))
    }
}

impl Session<Initialized> {
    /// Validate `session/new`, `session/load`, `session/resume`, or `session/fork`
    /// and advance `Session<Initialized>` -> `Session<Active>` protected by `DropGuard`.
    pub fn open_session(
        self,
        raw_json: &str,
    ) -> Result<(Session<Active>, ValidatedAcpFrame), ProtocolError> {
        let validated = parse_and_validate_acp_frame(
            raw_json,
            AcpSessionPhase::Initialized,
            Some(AcpDirection::ClientToAgent),
        )?;
        if !matches!(
            validated.method.as_deref(),
            Some("session/new" | "session/load" | "session/resume" | "session/fork")
        ) {
            return Err(ProtocolError::new(
                "invalid_acp_transition",
                "Initialized session requires session/new|load|resume|fork",
            ));
        }
        let cleanup = ActiveSessionCleanup {
            session_id: self.session_id.clone(),
            protocol_version: self.protocol_version,
        };
        let guard = DropGuard::new(cleanup, self.on_abort);
        Ok((
            Session {
                session_id: self.session_id,
                protocol_version: self.protocol_version,
                next_request_id: self.next_request_id,
                active_guard: Some(guard),
                on_abort: self.on_abort,
                _state: core::marker::PhantomData,
            },
            validated,
        ))
    }
}

impl Session<Active> {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    pub fn allocate_request_id(&mut self) -> (u64, String) {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        (id, format_jsonrpc_id(id))
    }

    /// Validate an in-session frame (bidirectional prompt/cancel/update/permission/fs/terminal).
    pub fn validate_turn_frame(
        &self,
        raw_json: &str,
        direction: Option<AcpDirection>,
    ) -> Result<ValidatedAcpFrame, ProtocolError> {
        parse_and_validate_acp_frame(raw_json, AcpSessionPhase::Active, direction)
    }

    /// Close an active session via a validated `session/close` frame, dismissing its `DropGuard`.
    pub fn close(
        mut self,
        raw_json: &str,
    ) -> Result<(Session<Closed>, ValidatedAcpFrame), ProtocolError> {
        let validated = parse_and_validate_acp_frame(
            raw_json,
            AcpSessionPhase::Active,
            Some(AcpDirection::ClientToAgent),
        )?;
        if validated.method.as_deref() != Some("session/close") {
            return Err(ProtocolError::new(
                "invalid_acp_transition",
                "expected session/close frame",
            ));
        }
        if let Some(guard) = self.active_guard.take() {
            let _ = DropGuard::dismiss(guard);
        }
        Ok((
            Session {
                session_id: self.session_id,
                protocol_version: self.protocol_version,
                next_request_id: self.next_request_id,
                active_guard: None,
                on_abort: self.on_abort,
                _state: core::marker::PhantomData,
            },
            validated,
        ))
    }

    /// Infallible type-state transition to `Session<Closed>` using stabilized `!` error type,
    /// dismissing the `DropGuard` cleanly without running the abort hook.
    pub fn close_infallible(mut self) -> Result<Session<Closed>, !> {
        if let Some(guard) = self.active_guard.take() {
            let _ = DropGuard::dismiss(guard);
        }
        Ok(Session {
            session_id: self.session_id,
            protocol_version: self.protocol_version,
            next_request_id: self.next_request_id,
            active_guard: None,
            on_abort: self.on_abort,
            _state: core::marker::PhantomData,
        })
    }
}

/// Format a numeric JSON-RPC request ID using Rust 1.100 `core::fmt::NumBuffer`.
pub fn format_jsonrpc_id(id: u64) -> String {
    let mut buf = NumBuffer::new();
    id.format_into(&mut buf).to_string()
}

/// Frame an ACP JSON-RPC 2.0 request using `NumBuffer` ID formatting.
pub fn frame_acp_request(id: u64, method: &str, params: Value) -> Result<String, ProtocolError> {
    if method.trim().is_empty() || !is_known_acp_request_method(method) {
        return Err(ProtocolError::new(
            "invalid_acp_method",
            format!("unsupported ACP request method: {method}"),
        ));
    }
    let id_str = format_jsonrpc_id(id);
    let id_num: u64 = id_str.parse().map_err(|_| {
        ProtocolError::new("invalid_acp_id", "failed to format numeric JSON-RPC id")
    })?;
    serde_json::to_string(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id_num,
        "method": method,
        "params": params,
    }))
    .map_err(|e| ProtocolError::new("acp_serialize_error", e.to_string()))
}

/// Frame an ACP JSON-RPC 2.0 notification.
pub fn frame_acp_notification(method: &str, params: Value) -> Result<String, ProtocolError> {
    if !matches!(
        method,
        "session/cancel" | "session/update" | "notifications/initialized"
    ) {
        return Err(ProtocolError::new(
            "invalid_acp_method",
            format!("unsupported ACP notification method: {method}"),
        ));
    }
    serde_json::to_string(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
    }))
    .map_err(|e| ProtocolError::new("acp_serialize_error", e.to_string()))
}

/// Frame an ACP JSON-RPC 2.0 success response.
pub fn frame_acp_response(id: JsonRpcId, result: Value) -> Result<String, ProtocolError> {
    if let JsonRpcId::Str(ref s) = id
        && s.trim().is_empty()
    {
        return Err(ProtocolError::new(
            "invalid_acp_id",
            "string JSON-RPC id cannot be empty",
        ));
    }
    let id_value = match id {
        JsonRpcId::Int(n) => {
            let formatted = format_jsonrpc_id(n);
            let parsed: u64 = formatted.parse().unwrap_or(n);
            Value::from(parsed)
        }
        JsonRpcId::Str(s) => Value::String(s),
    };
    serde_json::to_string(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id_value,
        "result": result,
    }))
    .map_err(|e| ProtocolError::new("acp_serialize_error", e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedAcpFrame {
    pub jsonrpc: String,
    pub kind: AcpFrameKind,
    pub id: Option<JsonRpcId>,
    pub method: Option<String>,
    pub direction: Option<AcpDirection>,
    pub protocol_version_hint: Option<u32>,
    pub next_state: AcpSessionPhase,
}

fn is_known_acp_request_method(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "session/new"
            | "session/list"
            | "session/load"
            | "session/resume"
            | "session/fork"
            | "session/prompt"
            | "session/set_config_option"
            | "session/set_mode"
            | "session/close"
            | "session/request_permission"
    ) || method.starts_with("fs/")
        || method.starts_with("terminal/")
}

fn validate_acp_fs_path(path: &str) -> Result<(), ProtocolError> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err(ProtocolError::new(
            "invalid_fs_path",
            "ACP fs path must be non-empty and free of NUL bytes",
        ));
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(ProtocolError::new(
            "path_traversal_rejected",
            "ACP fs path must not contain '..' traversal segments",
        ));
    }
    Ok(())
}

fn parse_jsonrpc_id(value: &Value) -> Result<JsonRpcId, ProtocolError> {
    match value {
        Value::Null => Err(ProtocolError::new(
            "invalid_acp_id",
            "ACP prohibits null JSON-RPC request/response ids",
        )),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                Ok(JsonRpcId::Int(u))
            } else {
                Err(ProtocolError::new(
                    "invalid_acp_id",
                    "numeric JSON-RPC id must be a non-negative integer",
                ))
            }
        }
        Value::String(s) if !s.trim().is_empty() => Ok(JsonRpcId::Str(s.clone())),
        _ => Err(ProtocolError::new(
            "invalid_acp_id",
            "JSON-RPC id must be a non-negative integer or non-empty string",
        )),
    }
}

/// Parse and validate one bidirectional ACP v1/v2 JSON-RPC 2.0 frame against the
/// current session state and optional expected direction.
pub fn parse_and_validate_acp_frame(
    raw_json: &str,
    current_state: AcpSessionPhase,
    expected_direction: Option<AcpDirection>,
) -> Result<ValidatedAcpFrame, ProtocolError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::new("empty_acp_frame", "ACP frame is empty"));
    }
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| ProtocolError::new("malformed_json", format!("invalid JSON: {e}")))?;

    if parsed.is_array() {
        return Err(ProtocolError::new(
            "acp_batch_forbidden",
            "ACP forbids JSON-RPC batch arrays",
        ));
    }
    let Some(obj) = parsed.as_object() else {
        return Err(ProtocolError::new(
            "invalid_acp_envelope",
            "ACP frame must be a JSON object",
        ));
    };
    let Some(jsonrpc) = obj.get("jsonrpc").and_then(Value::as_str) else {
        return Err(ProtocolError::new(
            "invalid_jsonrpc_version",
            "missing 'jsonrpc' field",
        ));
    };
    if jsonrpc != "2.0" {
        return Err(ProtocolError::new(
            "invalid_jsonrpc_version",
            "JSON-RPC version must be '2.0'",
        ));
    }

    let id = match obj.get("id") {
        Some(raw_id) => Some(parse_jsonrpc_id(raw_id)?),
        None => None,
    };
    let method = match obj.get("method") {
        Some(Value::String(m)) if !m.trim().is_empty() => Some(m.clone()),
        Some(_) => {
            return Err(ProtocolError::new(
                "invalid_acp_method",
                "'method' must be a non-empty string",
            ));
        }
        None => None,
    };

    if let Some(ref m) = method {
        let kind = if id.is_some() {
            AcpFrameKind::Request
        } else {
            AcpFrameKind::Notification
        };
        let params = obj.get("params").unwrap_or(&Value::Null);
        let (direction, protocol_version_hint, next_state) =
            validate_acp_method_and_state(m, kind, params, current_state)?;
        if let Some(expected) = expected_direction
            && direction != expected
        {
            return Err(ProtocolError::new(
                "acp_direction_mismatch",
                format!("method '{m}' is {direction:?}, expected {expected:?}"),
            ));
        }
        return Ok(ValidatedAcpFrame {
            jsonrpc: "2.0".to_string(),
            kind,
            id,
            method: Some(m.clone()),
            direction: Some(direction),
            protocol_version_hint,
            next_state,
        });
    }

    // Response frame: must have id and exactly one of `result` or `error`.
    let Some(id) = id else {
        return Err(ProtocolError::new(
            "invalid_acp_envelope",
            "JSON-RPC response requires 'id'",
        ));
    };
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result == has_error {
        return Err(ProtocolError::new(
            "invalid_acp_response",
            "JSON-RPC response must contain exactly one of 'result' or 'error'",
        ));
    }
    if current_state == AcpSessionPhase::Closed {
        return Err(ProtocolError::new(
            "invalid_acp_state",
            "cannot accept ACP response in Closed state",
        ));
    }
    if has_error
        && let Some(err_obj) = obj.get("error").and_then(Value::as_object)
        && (!err_obj.get("code").is_some_and(Value::is_i64)
            || !err_obj.get("message").is_some_and(Value::is_string))
    {
        return Err(ProtocolError::new(
            "invalid_acp_error_object",
            "JSON-RPC error requires integer 'code' and string 'message'",
        ));
    }
    Ok(ValidatedAcpFrame {
        jsonrpc: "2.0".to_string(),
        kind: AcpFrameKind::Response,
        id: Some(id),
        method: None,
        direction: expected_direction,
        protocol_version_hint: None,
        next_state: current_state,
    })
}

fn validate_acp_method_and_state(
    method: &str,
    kind: AcpFrameKind,
    params: &Value,
    current_state: AcpSessionPhase,
) -> Result<(AcpDirection, Option<u32>, AcpSessionPhase), ProtocolError> {
    if current_state == AcpSessionPhase::Closed {
        return Err(ProtocolError::new(
            "acp_session_closed",
            format!("method '{method}' rejected on Closed session"),
        ));
    }

    match (method, kind) {
        ("initialize", AcpFrameKind::Request) => {
            if current_state != AcpSessionPhase::Uninit {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    "initialize is only valid in Uninit state",
                ));
            }
            let Some(p) = params.as_object() else {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    "initialize requires a params object",
                ));
            };
            let version = p
                .get("protocolVersion")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v == 1 || v == 2)
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_acp_version",
                        "initialize requires integer protocolVersion 1 or 2",
                    )
                })?;
            Ok((
                AcpDirection::ClientToAgent,
                Some(version),
                AcpSessionPhase::Initialized,
            ))
        }
        ("notifications/initialized", AcpFrameKind::Notification) => {
            if !matches!(
                current_state,
                AcpSessionPhase::Initialized | AcpSessionPhase::Active
            ) {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    "notifications/initialized requires Initialized or Active state",
                ));
            }
            Ok((AcpDirection::ClientToAgent, None, current_state))
        }
        (
            "session/new" | "session/list" | "session/load" | "session/resume" | "session/fork",
            AcpFrameKind::Request,
        ) => {
            if !matches!(
                current_state,
                AcpSessionPhase::Initialized | AcpSessionPhase::Active
            ) {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    format!("{method} requires Initialized or Active state"),
                ));
            }
            if matches!(method, "session/load" | "session/resume" | "session/fork")
                && let Some(p) = params.as_object()
                && !p
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{method} requires non-empty params.sessionId"),
                ));
            } else if matches!(method, "session/load" | "session/resume" | "session/fork")
                && !params.is_object()
            {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{method} requires params object with sessionId"),
                ));
            }
            let next = if method == "session/list" {
                current_state
            } else {
                AcpSessionPhase::Active
            };
            Ok((AcpDirection::ClientToAgent, None, next))
        }
        (
            "session/prompt" | "session/set_config_option" | "session/set_mode",
            AcpFrameKind::Request,
        ) => {
            require_active_with_session_id(method, params, current_state)?;
            Ok((AcpDirection::ClientToAgent, None, AcpSessionPhase::Active))
        }
        ("session/close", AcpFrameKind::Request) => {
            require_active_with_session_id(method, params, current_state)?;
            Ok((AcpDirection::ClientToAgent, None, AcpSessionPhase::Closed))
        }
        ("session/cancel", AcpFrameKind::Notification) => {
            require_active_with_session_id(method, params, current_state)?;
            Ok((AcpDirection::ClientToAgent, None, AcpSessionPhase::Active))
        }
        ("session/update", AcpFrameKind::Notification) => {
            require_active_with_session_id(method, params, current_state)?;
            if let Some(update) = params.get("update").and_then(Value::as_object)
                && let Some(kind_str) = update.get("sessionUpdate").and_then(Value::as_str)
                && matches!(
                    kind_str,
                    "agent_message_chunk"
                        | "agent_thought_chunk"
                        | "plan"
                        | "tool_call"
                        | "tool_call_update"
                        | "available_commands_update"
                        | "current_mode_update"
                        | "config_option_update"
                )
            {
                Ok((AcpDirection::AgentToClient, None, AcpSessionPhase::Active))
            } else {
                Err(ProtocolError::new(
                    "invalid_acp_update",
                    "session/update requires valid params.update.sessionUpdate discriminator",
                ))
            }
        }
        ("session/request_permission", AcpFrameKind::Request) => {
            if current_state != AcpSessionPhase::Active {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    "session/request_permission requires Active state",
                ));
            }
            if !params.is_object() {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    "session/request_permission requires params object",
                ));
            }
            Ok((AcpDirection::AgentToClient, None, AcpSessionPhase::Active))
        }
        (m, AcpFrameKind::Request) if m.starts_with("fs/") => {
            if current_state != AcpSessionPhase::Active {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    format!("{m} requires Active state"),
                ));
            }
            let Some(p) = params.as_object() else {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{m} requires params object"),
                ));
            };
            let Some(path) = p.get("path").and_then(Value::as_str) else {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{m} requires string params.path"),
                ));
            };
            validate_acp_fs_path(path)?;
            Ok((AcpDirection::AgentToClient, None, AcpSessionPhase::Active))
        }
        (m, AcpFrameKind::Request) if m.starts_with("terminal/") => {
            if current_state != AcpSessionPhase::Active {
                return Err(ProtocolError::new(
                    "invalid_acp_transition",
                    format!("{m} requires Active state"),
                ));
            }
            let Some(p) = params.as_object() else {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{m} requires params object"),
                ));
            };
            if m == "terminal/create" {
                if !p
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| !c.trim().is_empty())
                {
                    return Err(ProtocolError::new(
                        "invalid_acp_params",
                        "terminal/create requires non-empty params.command",
                    ));
                }
            } else if !p
                .get("terminalId")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.trim().is_empty())
            {
                return Err(ProtocolError::new(
                    "invalid_acp_params",
                    format!("{m} requires non-empty params.terminalId"),
                ));
            }
            Ok((AcpDirection::AgentToClient, None, AcpSessionPhase::Active))
        }
        _ => Err(ProtocolError::new(
            "unsupported_acp_method",
            format!("unsupported ACP method '{method}' for frame kind {kind:?}"),
        )),
    }
}

fn require_active_with_session_id(
    method: &str,
    params: &Value,
    current_state: AcpSessionPhase,
) -> Result<(), ProtocolError> {
    if current_state != AcpSessionPhase::Active {
        return Err(ProtocolError::new(
            "invalid_acp_transition",
            format!("{method} requires Active state"),
        ));
    }
    if let Some(p) = params.as_object()
        && let Some(sid) = p.get("sessionId").and_then(Value::as_str)
        && !sid.trim().is_empty()
    {
        Ok(())
    } else {
        Err(ProtocolError::new(
            "invalid_acp_params",
            format!("{method} requires non-empty params.sessionId"),
        ))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// UTCP v1.0.1 Manual Validator & Indexed Tool Descriptor Table
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UtcpCallTemplateKind {
    Http,
    Cli,
    Text,
    Mcp,
}

impl UtcpCallTemplateKind {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "cli" => Ok(Self::Cli),
            "text" => Ok(Self::Text),
            "mcp" => Ok(Self::Mcp),
            other => Err(ProtocolError::new(
                "invalid_utcp_template",
                format!("unsupported UTCP call template type '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UtcpToolDescriptor {
    pub name: String,
    pub description: String,
    pub template_kind: UtcpCallTemplateKind,
    pub target: String,
    pub inputs: Value,
    pub tags: Vec<String>,
}

/// Indexed UTCP v1.0.1 tool descriptor table with O(1) name lookup, kind grouping,
/// and inverted keyword search.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UtcpToolIndex {
    pub utcp_version: String,
    pub descriptors: Vec<UtcpToolDescriptor>,
    by_name: BTreeMap<String, usize>,
    by_kind: BTreeMap<UtcpCallTemplateKind, Vec<usize>>,
    keyword_postings: BTreeMap<String, Vec<usize>>,
}

impl UtcpToolIndex {
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&UtcpToolDescriptor> {
        self.by_name
            .get(name)
            .and_then(|&idx| self.descriptors.get(idx))
    }

    pub fn by_kind(&self, kind: UtcpCallTemplateKind) -> Vec<&UtcpToolDescriptor> {
        self.by_kind
            .get(&kind)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|&idx| self.descriptors.get(idx))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<&UtcpToolDescriptor> {
        let terms = tokenize_utcp_terms(query);
        if terms.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut scores: BTreeMap<usize, usize> = BTreeMap::new();
        for term in terms {
            if let Some(postings) = self.keyword_postings.get(&term) {
                for &idx in postings {
                    *scores.entry(idx).or_insert(0) += 1;
                }
            }
        }
        let mut ranked: Vec<(usize, usize)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
            .into_iter()
            .take(limit)
            .filter_map(|(idx, _)| self.descriptors.get(idx))
            .collect()
    }
}

fn tokenize_utcp_terms(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_forbidden_secret_field_name(key: &str) -> bool {
    let norm: String = key
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        norm.as_str(),
        "apikey"
            | "secret"
            | "secretkey"
            | "clientsecret"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "bearertoken"
            | "authtoken"
            | "token"
            | "password"
            | "passwd"
            | "passphrase"
            | "privatekey"
            | "authorization"
            | "cookie"
            | "sessioncookie"
            | "awssecretaccesskey"
            | "xapikey"
            | "credential"
            | "credentials"
    )
}

fn contains_secret_literal_pattern(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    trimmed.starts_with("sk-")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("ASIA")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || lower.starts_with("bearer ")
        || trimmed.contains("PRIVATE KEY-----")
}

fn validate_utcp_inputs_secret_free(
    value: &Value,
    depth: usize,
    in_properties: bool,
) -> Result<(), ProtocolError> {
    if depth > MAX_JSON_WALK_DEPTH {
        return Err(ProtocolError::new(
            "utcp_inputs_too_deep",
            "UTCP inputs schema exceeds maximum nesting depth",
        ));
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if in_properties && is_forbidden_secret_field_name(k) {
                    return Err(ProtocolError::new(
                        "utcp_secret_in_inputs",
                        format!(
                            "UTCP inputs must be secret-free; forbidden credential field '{k}'"
                        ),
                    ));
                }
                if k == "required"
                    && let Some(arr) = v.as_array()
                {
                    for req_name in arr {
                        if let Some(s) = req_name.as_str()
                            && is_forbidden_secret_field_name(s)
                        {
                            return Err(ProtocolError::new(
                                "utcp_secret_in_inputs",
                                format!("UTCP inputs.required forbids secret field '{s}'"),
                            ));
                        }
                    }
                }
                validate_utcp_inputs_secret_free(v, depth + 1, k == "properties")?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                validate_utcp_inputs_secret_free(item, depth + 1, false)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if contains_secret_literal_pattern(s) {
                return Err(ProtocolError::new(
                    "utcp_secret_literal_in_inputs",
                    "UTCP inputs must not embed secret token literals",
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_valid_utcp_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

/// Parse and validate a UTCP v1.0.1 manual JSON payload into an indexed descriptor table.
pub fn parse_and_validate_utcp_manual(manual_json: &str) -> Result<UtcpToolIndex, ProtocolError> {
    let parsed: Value = serde_json::from_str(manual_json.trim())
        .map_err(|e| ProtocolError::new("malformed_utcp_json", format!("invalid JSON: {e}")))?;
    let Some(root) = parsed.as_object() else {
        return Err(ProtocolError::new(
            "invalid_utcp_manual",
            "UTCP manual must be a JSON object",
        ));
    };
    let Some(version) = root.get("utcp_version").and_then(Value::as_str) else {
        return Err(ProtocolError::new(
            "invalid_utcp_version",
            "UTCP manual requires string 'utcp_version'",
        ));
    };
    if version.trim() != UTCP_SUPPORTED_VERSION {
        return Err(ProtocolError::new(
            "unsupported_utcp_version",
            format!("expected utcp_version '{UTCP_SUPPORTED_VERSION}', got '{version}'"),
        ));
    }
    let Some(tools) = root.get("tools").and_then(Value::as_array) else {
        return Err(ProtocolError::new(
            "invalid_utcp_tools",
            "UTCP manual requires 'tools' array",
        ));
    };
    if tools.is_empty() || tools.len() > MAX_UTCP_TOOLS {
        return Err(ProtocolError::new(
            "invalid_utcp_tool_count",
            format!("UTCP manual must contain 1..={MAX_UTCP_TOOLS} tools"),
        ));
    }

    let mut index = UtcpToolIndex {
        utcp_version: UTCP_SUPPORTED_VERSION.to_string(),
        ..Default::default()
    };

    for tool_val in tools {
        let Some(tool_obj) = tool_val.as_object() else {
            return Err(ProtocolError::new(
                "invalid_utcp_tool",
                "each UTCP tool entry must be an object",
            ));
        };
        let Some(name) = tool_obj.get("name").and_then(Value::as_str) else {
            return Err(ProtocolError::new(
                "invalid_utcp_tool_name",
                "UTCP tool requires string 'name'",
            ));
        };
        let name = name.trim();
        if !is_valid_utcp_tool_name(name) {
            return Err(ProtocolError::new(
                "invalid_utcp_tool_name",
                format!("invalid UTCP tool name '{name}'"),
            ));
        }
        if index.by_name.contains_key(name) {
            return Err(ProtocolError::new(
                "duplicate_utcp_tool",
                format!("duplicate UTCP tool '{name}'"),
            ));
        }

        let description = tool_obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 8192)
            .ok_or_else(|| {
                ProtocolError::new(
                    "invalid_utcp_description",
                    format!("UTCP tool '{name}' requires non-empty description <= 8192 chars"),
                )
            })?
            .to_string();

        let inputs = match tool_obj.get("inputs") {
            Some(val) if val.is_object() => {
                validate_utcp_inputs_secret_free(val, 0, false)?;
                val.clone()
            }
            Some(_) => {
                return Err(ProtocolError::new(
                    "invalid_utcp_inputs",
                    format!("UTCP tool '{name}' inputs must be a JSON object"),
                ));
            }
            None => serde_json::json!({ "type": "object", "properties": {} }),
        };

        let tpl_obj = tool_obj
            .get("tool_provider")
            .or_else(|| tool_obj.get("call_template"))
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ProtocolError::new(
                    "missing_utcp_call_template",
                    format!("UTCP tool '{name}' requires tool_provider or call_template object"),
                )
            })?;
        let raw_kind = tpl_obj
            .get("call_template_type")
            .or_else(|| tpl_obj.get("provider_type"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ProtocolError::new(
                    "missing_utcp_template_type",
                    format!("UTCP tool '{name}' requires call_template_type or provider_type"),
                )
            })?;
        let template_kind = UtcpCallTemplateKind::parse(raw_kind)?;
        let target = validate_utcp_call_template(name, template_kind, tpl_obj)?;

        let tags: Vec<String> = tool_obj
            .get("tags")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let descriptor = UtcpToolDescriptor {
            name: name.to_string(),
            description: description.clone(),
            template_kind,
            target,
            inputs,
            tags: tags.clone(),
        };

        let slot_idx = index.descriptors.len();
        let inserted = index.descriptors.push_mut(descriptor);
        index.by_name.insert(inserted.name.clone(), slot_idx);
        index
            .by_kind
            .entry(template_kind)
            .or_default()
            .push(slot_idx);

        let mut unique_terms = BTreeSet::new();
        for term in tokenize_utcp_terms(&inserted.name)
            .into_iter()
            .chain(tokenize_utcp_terms(&description))
            .chain(tags.iter().flat_map(|t| tokenize_utcp_terms(t)))
        {
            unique_terms.insert(term);
        }
        for term in unique_terms {
            index
                .keyword_postings
                .entry(term)
                .or_default()
                .push(slot_idx);
        }
    }

    Ok(index)
}

fn validate_utcp_call_template(
    tool_name: &str,
    kind: UtcpCallTemplateKind,
    tpl: &serde_json::Map<String, Value>,
) -> Result<String, ProtocolError> {
    match kind {
        UtcpCallTemplateKind::Http => {
            let url = tpl
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| {
                    (u.starts_with("http://") || u.starts_with("https://"))
                        && !u.contains(char::is_whitespace)
                        && !u.contains('\0')
                })
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_utcp_http_url",
                        format!("UTCP http tool '{tool_name}' requires valid http(s):// url"),
                    )
                })?;
            Ok(url.to_string())
        }
        UtcpCallTemplateKind::Cli => {
            let cmd = tpl
                .get("command")
                .or_else(|| tpl.get("command_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|c| !c.is_empty() && !c.contains('\0') && !c.contains('\n'))
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_utcp_cli_command",
                        format!("UTCP cli tool '{tool_name}' requires non-empty command"),
                    )
                })?;
            Ok(cmd.to_string())
        }
        UtcpCallTemplateKind::Text => {
            let text_src = tpl
                .get("content")
                .or_else(|| tpl.get("base_url"))
                .or_else(|| tpl.get("text"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_utcp_text_template",
                        format!(
                            "UTCP text tool '{tool_name}' requires non-empty content/base_url/text"
                        ),
                    )
                })?;
            Ok(text_src.to_string())
        }
        UtcpCallTemplateKind::Mcp => {
            let target = tpl
                .get("server_name")
                .or_else(|| tpl.get("tool_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    tpl.get("config")
                        .and_then(Value::as_object)
                        .filter(|cfg| !cfg.is_empty())
                        .map(|_| format!("mcp:{tool_name}"))
                })
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_utcp_mcp_template",
                        format!(
                            "UTCP mcp tool '{tool_name}' requires server_name, tool_name, or config"
                        ),
                    )
                })?;
            Ok(target)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Deterministic Cache-First Prefix Planner + BPE-Calibrated Token Estimator
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePrefixRequest {
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub stable_tool_manifest: String,
    #[serde(default)]
    pub stable_context_blocks: Vec<String>,
    #[serde(default)]
    pub delta_messages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachePrefixPlan {
    pub normalized_provider: String,
    pub normalized_model: String,
    pub stable_prefix_hash: String,
    pub delta_hash: String,
    pub append_only_delta_suffix: String,
    pub prefix_bytes: usize,
    pub delta_bytes: usize,
    pub prefix_tokens: usize,
    pub delta_tokens: usize,
    pub total_tokens: usize,
    pub cacheable_ratio: f64,
}

/// BPE-calibrated (`cl100k_base` / `o200k_base` approximation) single-pass byte/token estimator.
///
/// Counts ASCII word/whitespace bytes (~0.25 tokens/byte), ASCII punctuation/structural
/// separators (~0.65 tokens/byte), and non-ASCII UTF-8 bytes (~0.67 tokens/byte).
pub fn estimate_bpe_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut weighted_hundredths: usize = 0;
    for &b in text.as_bytes() {
        if b.is_ascii() {
            if b.is_ascii_alphanumeric() || b == b'_' || b.is_ascii_whitespace() {
                weighted_hundredths += 25;
            } else {
                weighted_hundredths += 65;
            }
        } else {
            weighted_hundredths += 67;
        }
    }
    weighted_hundredths.div_ceil(100).max(1)
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, part: &str) {
    let bytes = part.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Build a deterministic cache-first prefix plan preserving a byte-identical prefix
/// across append-only delta turns.
pub fn plan_cache_prefix(req: &CachePrefixRequest) -> Result<CachePrefixPlan, ProtocolError> {
    let normalized_provider = req.provider.trim().to_ascii_lowercase();
    if normalized_provider.is_empty() {
        return Err(ProtocolError::new(
            "invalid_cache_provider",
            "provider must not be empty",
        ));
    }
    let normalized_model = req.model.trim().to_lowercase();
    if normalized_model.is_empty() {
        return Err(ProtocolError::new(
            "invalid_cache_model",
            "model must not be empty",
        ));
    }

    let mut prefix_hasher = blake3::Hasher::new();
    hash_len_prefixed(&mut prefix_hasher, &normalized_provider);
    hash_len_prefixed(&mut prefix_hasher, &normalized_model);
    hash_len_prefixed(&mut prefix_hasher, &req.system_prompt);
    hash_len_prefixed(&mut prefix_hasher, &req.stable_tool_manifest);
    prefix_hasher.update(&(req.stable_context_blocks.len() as u64).to_le_bytes());

    let mut prefix_bytes = req.system_prompt.len() + req.stable_tool_manifest.len();
    let mut prefix_tokens =
        estimate_bpe_tokens(&req.system_prompt) + estimate_bpe_tokens(&req.stable_tool_manifest);

    for block in &req.stable_context_blocks {
        hash_len_prefixed(&mut prefix_hasher, block);
        prefix_bytes += block.len();
        prefix_tokens += estimate_bpe_tokens(block);
    }

    let append_only_delta_suffix = req.delta_messages.join("\n");
    let mut delta_hasher = blake3::Hasher::new();
    delta_hasher.update(&(req.delta_messages.len() as u64).to_le_bytes());
    for msg in &req.delta_messages {
        hash_len_prefixed(&mut delta_hasher, msg);
    }

    let delta_bytes = append_only_delta_suffix.len();
    let delta_tokens = estimate_bpe_tokens(&append_only_delta_suffix);
    let total_tokens = prefix_tokens.saturating_add(delta_tokens);
    let cacheable_ratio = if total_tokens == 0 {
        0.0
    } else {
        prefix_tokens as f64 / total_tokens as f64
    };

    Ok(CachePrefixPlan {
        normalized_provider,
        normalized_model,
        stable_prefix_hash: prefix_hasher.finalize().to_hex().to_string(),
        delta_hash: delta_hasher.finalize().to_hex().to_string(),
        append_only_delta_suffix,
        prefix_bytes,
        delta_bytes,
        prefix_tokens,
        delta_tokens,
        total_tokens,
        cacheable_ratio,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Hard Dual-Mode Provider ToS Compliance Policy Gate
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    ModeAInteractiveHumanAcp,
    ModeBAutonomousApiKeyOrLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualModeViolation {
    VendorCredentialHarvesting,
    UiOrCdpInjection,
    WakeupQuotaCron,
    ConsumerOauthRelay,
    ConsumerOauthInAutonomousLoop,
    AutomatedLoopInModeA,
    UnsupportedModeBAuthKind,
    MissingTransportOrProvider,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualModePolicyRequest {
    pub mode: ExecutionMode,
    pub provider: String,
    #[serde(default)]
    pub transport_or_cli: String,
    #[serde(default)]
    pub auth_kind: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub is_automated_loop: bool,
    #[serde(default)]
    pub uses_background_cron: bool,
    #[serde(default)]
    pub accesses_vendor_sqlite_or_cookies: bool,
    #[serde(default)]
    pub uses_cdp_or_ui_injection: bool,
    #[serde(default)]
    pub proxies_consumer_oauth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualModePolicyDecision {
    pub allowed: bool,
    pub mode: ExecutionMode,
    pub violation: Option<DualModeViolation>,
    pub reason: String,
}

fn deny(
    mode: ExecutionMode,
    violation: DualModeViolation,
    reason: impl Into<String>,
) -> DualModePolicyDecision {
    cold_path();
    DualModePolicyDecision {
        allowed: false,
        mode,
        violation: Some(violation),
        reason: reason.into(),
    }
}

fn is_consumer_personal_oauth_auth(auth_norm: &str) -> bool {
    matches!(
        auth_norm,
        "oauth-personal"
            | "oauth_personal"
            | "consumer_oauth"
            | "consumer-oauth"
            | "claude-oauth"
            | "claude_oauth"
            | "codex_chatgpt_oauth"
            | "gemini_personal_oauth"
            | "copilot_consumer_oauth"
            | "cli_delegated"
    )
}

fn is_consumer_personal_oauth_cli(cli_norm: &str, provider_norm: &str) -> bool {
    matches!(
        cli_norm,
        "antigravity-acp"
            | "agy"
            | "agy.exe"
            | "agy_acp_server"
            | "agy_acp_server.exe"
            | "agy_acp_server.par"
            | "claude-oauth"
            | "claude_oauth"
            | "claude-agent-acp"
            | "claude-acp"
            | "claude_code"
            | "gemini-acp"
            | "codex-acp"
            | "copilot-acp"
    ) || cli_norm.contains("antigravity-acp")
        || cli_norm.contains("agy_acp_server")
        || cli_norm.contains("claude-oauth")
        || cli_norm.contains("claude-agent-acp")
        || (provider_norm == "antigravity" && cli_norm.contains("acp"))
}

fn is_approved_mode_b_auth(auth_norm: &str) -> bool {
    matches!(
        auth_norm,
        "api_key"
            | "api-key"
            | "cloud_adc_iam"
            | "cloud_iam"
            | "local_model"
            | "local"
            | "ollama"
            | "lmstudio"
            | "wasm"
            | "enterprise_oauth"
    )
}

/// Evaluate the hard Dual-Mode Provider ToS & Security Compliance Gate.
pub fn check_dual_mode_policy(req: &DualModePolicyRequest) -> DualModePolicyDecision {
    let provider_norm = req.provider.trim().to_ascii_lowercase();
    let cli_norm = req.transport_or_cli.trim().to_ascii_lowercase();
    let auth_norm = req.auth_kind.trim().to_ascii_lowercase();
    let action_norm = req.action.trim().to_ascii_lowercase();

    if req.accesses_vendor_sqlite_or_cookies
        || action_norm.contains("state.vscdb")
        || action_norm.contains("cookie_snapshot")
        || action_norm.contains("sqlite_scrape")
        || cli_norm.contains("state.vscdb")
    {
        return deny(
            req.mode,
            DualModeViolation::VendorCredentialHarvesting,
            "SQLite/cookie/vault vendor credential scraping is strictly prohibited",
        );
    }

    if req.uses_cdp_or_ui_injection
        || action_norm.contains("cdp_inject")
        || action_norm.contains("ui_inject")
        || cli_norm.contains("app_cdp")
    {
        return deny(
            req.mode,
            DualModeViolation::UiOrCdpInjection,
            "CDP attachment and JS/CSS UI injection into vendor apps are strictly prohibited",
        );
    }

    if req.uses_background_cron
        || action_norm.contains("wakeup_cron")
        || action_norm.contains("quota_keepalive")
        || action_norm.contains("auto_checkin")
    {
        return deny(
            req.mode,
            DualModeViolation::WakeupQuotaCron,
            "automated wake-up quota crons and keepalive loops are strictly prohibited",
        );
    }

    if req.proxies_consumer_oauth
        || action_norm.contains("oauth_proxy")
        || action_norm.contains("oauth_relay")
    {
        return deny(
            req.mode,
            DualModeViolation::ConsumerOauthRelay,
            "proxying or relaying consumer OAuth credentials is strictly prohibited",
        );
    }

    if provider_norm.is_empty() && cli_norm.is_empty() {
        return deny(
            req.mode,
            DualModeViolation::MissingTransportOrProvider,
            "provider or transport_or_cli must be specified",
        );
    }

    let consumer_oauth_auth = is_consumer_personal_oauth_auth(&auth_norm);
    let consumer_oauth_cli = is_consumer_personal_oauth_cli(&cli_norm, &provider_norm);
    let mode_b_approved_auth = is_approved_mode_b_auth(&auth_norm);

    match req.mode {
        ExecutionMode::ModeAInteractiveHumanAcp => {
            if req.is_automated_loop
                || action_norm.contains("delegate")
                || action_norm.contains("swarm")
                || action_norm.contains("headless_loop")
            {
                return deny(
                    req.mode,
                    DualModeViolation::AutomatedLoopInModeA,
                    "Mode A interactive ACP sessions cannot run inside automated delegation or multi-agent loops",
                );
            }
            DualModePolicyDecision {
                allowed: true,
                mode: req.mode,
                violation: None,
                reason: "allowed under Mode A human-driven interactive ACP".to_string(),
            }
        }
        ExecutionMode::ModeBAutonomousApiKeyOrLocal => {
            if consumer_oauth_auth || (consumer_oauth_cli && !mode_b_approved_auth) {
                return deny(
                    req.mode,
                    DualModeViolation::ConsumerOauthInAutonomousLoop,
                    "consumer personal-OAuth CLIs/tokens are prohibited in Mode B autonomous loops",
                );
            }
            if !mode_b_approved_auth {
                return deny(
                    req.mode,
                    DualModeViolation::UnsupportedModeBAuthKind,
                    format!(
                        "Mode B requires explicit api_key, cloud_adc_iam, local_model, or enterprise_oauth auth (got '{auth_norm}')"
                    ),
                );
            }
            DualModePolicyDecision {
                allowed: true,
                mode: req.mode,
                violation: None,
                reason: "allowed under Mode B autonomous API-key/local policy".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn acp_typestate_lifecycle_dismisses_drop_guard_on_clean_close() {
        static CLEAN_CLOSE_ABORT_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn record_clean_abort(_cleanup: ActiveSessionCleanup) {
            CLEAN_CLOSE_ABORT_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        let before = CLEAN_CLOSE_ABORT_CALLS.load(Ordering::SeqCst);
        let mut s0 = Session::new("sess-1", Some(record_clean_abort));
        let (id_init, id_str) = s0.allocate_request_id();
        assert_eq!(id_init, 1);
        assert_eq!(id_str, "1");

        let init_req = frame_acp_request(
            id_init,
            "initialize",
            serde_json::json!({"protocolVersion": 1, "clientCapabilities": {}}),
        )
        .unwrap();
        let (s1, v_init) = s0.initialize(&init_req).unwrap();
        assert_eq!(v_init.next_state, AcpSessionPhase::Initialized);

        let new_req = frame_acp_request(2, "session/new", serde_json::json!({"cwd": "."})).unwrap();
        let (mut s2, v_new) = s1.open_session(&new_req).unwrap();
        assert_eq!(v_new.next_state, AcpSessionPhase::Active);

        let (pid, _) = s2.allocate_request_id();
        let prompt = frame_acp_request(
            pid,
            "session/prompt",
            serde_json::json!({"sessionId": "sess-1", "prompt": [{"type": "text", "text": "hi"}]}),
        )
        .unwrap();
        assert_eq!(
            s2.validate_turn_frame(&prompt, Some(AcpDirection::ClientToAgent))
                .unwrap()
                .method
                .as_deref(),
            Some("session/prompt")
        );

        let perm = frame_acp_request(
            99,
            "session/request_permission",
            serde_json::json!({"sessionId": "sess-1"}),
        )
        .unwrap();
        assert_eq!(
            s2.validate_turn_frame(&perm, Some(AcpDirection::AgentToClient))
                .unwrap()
                .direction,
            Some(AcpDirection::AgentToClient)
        );

        let close_req = frame_acp_request(
            10,
            "session/close",
            serde_json::json!({"sessionId": "sess-1"}),
        )
        .unwrap();
        let (_closed, _) = s2.close(&close_req).unwrap();
        assert_eq!(CLEAN_CLOSE_ABORT_CALLS.load(Ordering::SeqCst), before);
    }

    #[test]
    fn acp_active_session_drop_invokes_drop_guard_and_infallible_close_skips_it() {
        static DROP_TEST_ABORT_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn record_drop_abort(_cleanup: ActiveSessionCleanup) {
            DROP_TEST_ABORT_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        let before = DROP_TEST_ABORT_CALLS.load(Ordering::SeqCst);
        {
            let s0 = Session::new("sess-abort", Some(record_drop_abort));
            let (s1, _) = s0
                .initialize(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":2}}"#,
                )
                .unwrap();
            let (_s2, _) = s1
                .open_session(r#"{"jsonrpc":"2.0","id":2,"method":"session/resume","params":{"sessionId":"sess-abort"}}"#)
                .unwrap();
            // dropped without close -> DropGuard fires
        }
        assert_eq!(DROP_TEST_ABORT_CALLS.load(Ordering::SeqCst), before + 1);

        let s0 = Session::new("sess-clean", Some(record_drop_abort));
        let (s1, _) = s0
            .initialize(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}"#,
            )
            .unwrap();
        let (s2, _) = s1
            .open_session(r#"{"jsonrpc":"2.0","id":2,"method":"session/new","params":{}}"#)
            .unwrap();
        let Ok(_closed) = s2.close_infallible();
        assert_eq!(DROP_TEST_ABORT_CALLS.load(Ordering::SeqCst), before + 1);
    }

    #[test]
    fn acp_rejects_batch_null_id_and_path_traversal() {
        assert_eq!(
            parse_and_validate_acp_frame("[]", AcpSessionPhase::Active, None)
                .unwrap_err()
                .code,
            "acp_batch_forbidden"
        );
        assert_eq!(
            parse_and_validate_acp_frame(
                r#"{"jsonrpc":"2.0","id":null,"method":"session/new","params":{}}"#,
                AcpSessionPhase::Initialized,
                None
            )
            .unwrap_err()
            .code,
            "invalid_acp_id"
        );
        assert_eq!(
            parse_and_validate_acp_frame(
                r#"{"jsonrpc":"2.0","id":5,"method":"fs/read_text_file","params":{"path":"../etc/passwd"}}"#,
                AcpSessionPhase::Active,
                Some(AcpDirection::AgentToClient)
            )
            .unwrap_err()
            .code,
            "path_traversal_rejected"
        );
    }

    #[test]
    fn utcp_validator_indexes_four_templates_and_blocks_secret_inputs() {
        let valid = serde_json::json!({
            "utcp_version": "1.0.1",
            "tools": [
                {
                    "name": "search_issues",
                    "description": "Search GitHub issues by query",
                    "inputs": {"type": "object", "properties": {"query": {"type": "string"}}},
                    "tool_provider": {"provider_type": "http", "url": "https://api.github.com/search/issues"},
                    "tags": ["github", "search"]
                },
                {
                    "name": "git_status",
                    "description": "Inspect repo status",
                    "inputs": {"type": "object", "properties": {"cwd": {"type": "string"}}},
                    "call_template": {"call_template_type": "cli", "command": "git status --short"}
                },
                {
                    "name": "openapi_spec",
                    "description": "Load text OpenAPI doc",
                    "call_template": {"call_template_type": "text", "base_url": "https://example.com/openapi.json"}
                },
                {
                    "name": "graph_query",
                    "description": "Bridge MCP graph query",
                    "call_template": {"call_template_type": "mcp", "server_name": "aegis"}
                }
            ]
        });
        let idx = parse_and_validate_utcp_manual(&valid.to_string()).unwrap();
        assert_eq!(idx.len(), 4);
        assert_eq!(idx.by_kind(UtcpCallTemplateKind::Http).len(), 1);
        assert_eq!(idx.by_kind(UtcpCallTemplateKind::Cli).len(), 1);
        assert_eq!(idx.by_kind(UtcpCallTemplateKind::Text).len(), 1);
        assert_eq!(idx.by_kind(UtcpCallTemplateKind::Mcp).len(), 1);
        assert_eq!(idx.search("github", 5)[0].name, "search_issues");

        let secret_prop = serde_json::json!({
            "utcp_version": "1.0.1",
            "tools": [{
                "name": "bad_tool",
                "description": "Leaks api_key in LLM inputs",
                "inputs": {"type": "object", "properties": {"api_key": {"type": "string"}}},
                "tool_provider": {"provider_type": "http", "url": "https://example.com"}
            }]
        });
        assert_eq!(
            parse_and_validate_utcp_manual(&secret_prop.to_string())
                .unwrap_err()
                .code,
            "utcp_secret_in_inputs"
        );

        let secret_lit = serde_json::json!({
            "utcp_version": "1.0.1",
            "tools": [{
                "name": "bad_lit",
                "description": "Embeds literal token",
                "inputs": {"type": "object", "properties": {"header": {"type": "string", "default": "sk-proj-123456"}}},
                "tool_provider": {"provider_type": "http", "url": "https://example.com"}
            }]
        });
        assert_eq!(
            parse_and_validate_utcp_manual(&secret_lit.to_string())
                .unwrap_err()
                .code,
            "utcp_secret_literal_in_inputs"
        );
    }

    #[test]
    fn cache_prefix_planner_normalizes_model_casefold_and_keeps_prefix_hash_stable() {
        let req1 = CachePrefixRequest {
            provider: " Anthropic ".to_string(),
            model: " Claude-Sonnet-4-5 ".to_string(),
            system_prompt: "You are a concise verifier.".to_string(),
            stable_tool_manifest: r#"[{"name":"read"}]"#.to_string(),
            stable_context_blocks: vec!["repo map".to_string()],
            delta_messages: vec!["turn 1".to_string()],
        };
        let mut req2 = req1.clone();
        req2.delta_messages.push("turn 2".to_string());

        let plan1 = plan_cache_prefix(&req1).unwrap();
        let plan2 = plan_cache_prefix(&req2).unwrap();
        assert_eq!(plan1.normalized_provider, "anthropic");
        assert_eq!(plan1.normalized_model, "claude-sonnet-4-5");
        assert_eq!(plan1.stable_prefix_hash, plan2.stable_prefix_hash);
        assert_ne!(plan1.delta_hash, plan2.delta_hash);
        assert!(plan2.delta_tokens > plan1.delta_tokens);
        assert!(plan1.prefix_tokens > 0);
    }

    #[test]
    fn dual_mode_policy_gate_enforces_mode_a_b_and_compliance_bans() {
        let bad_delegation = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeBAutonomousApiKeyOrLocal,
            provider: "antigravity".to_string(),
            transport_or_cli: "antigravity-acp".to_string(),
            auth_kind: "oauth-personal".to_string(),
            action: "delegate".to_string(),
            is_automated_loop: true,
            uses_background_cron: false,
            accesses_vendor_sqlite_or_cookies: false,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(!bad_delegation.allowed);
        assert_eq!(
            bad_delegation.violation,
            Some(DualModeViolation::ConsumerOauthInAutonomousLoop)
        );

        let bad_claude_oauth = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeBAutonomousApiKeyOrLocal,
            provider: "anthropic".to_string(),
            transport_or_cli: "claude-oauth".to_string(),
            auth_kind: "claude-oauth".to_string(),
            action: "swarm".to_string(),
            is_automated_loop: true,
            uses_background_cron: false,
            accesses_vendor_sqlite_or_cookies: false,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(!bad_claude_oauth.allowed);

        let bad_sqlite = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeAInteractiveHumanAcp,
            provider: "antigravity".to_string(),
            transport_or_cli: "antigravity-acp".to_string(),
            auth_kind: "oauth-personal".to_string(),
            action: "read".to_string(),
            is_automated_loop: false,
            uses_background_cron: false,
            accesses_vendor_sqlite_or_cookies: true,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(!bad_sqlite.allowed);
        assert_eq!(
            bad_sqlite.violation,
            Some(DualModeViolation::VendorCredentialHarvesting)
        );

        let bad_cron = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeAInteractiveHumanAcp,
            provider: "anthropic".to_string(),
            transport_or_cli: "claude-agent-acp".to_string(),
            auth_kind: "oauth-personal".to_string(),
            action: "wakeup".to_string(),
            is_automated_loop: false,
            uses_background_cron: true,
            accesses_vendor_sqlite_or_cookies: false,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(!bad_cron.allowed);
        assert_eq!(bad_cron.violation, Some(DualModeViolation::WakeupQuotaCron));

        let good_mode_a = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeAInteractiveHumanAcp,
            provider: "antigravity".to_string(),
            transport_or_cli: "antigravity-acp".to_string(),
            auth_kind: "oauth-personal".to_string(),
            action: "interactive_turn".to_string(),
            is_automated_loop: false,
            uses_background_cron: false,
            accesses_vendor_sqlite_or_cookies: false,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(good_mode_a.allowed);

        let good_mode_b = check_dual_mode_policy(&DualModePolicyRequest {
            mode: ExecutionMode::ModeBAutonomousApiKeyOrLocal,
            provider: "anthropic".to_string(),
            transport_or_cli: "https".to_string(),
            auth_kind: "api_key".to_string(),
            action: "delegate".to_string(),
            is_automated_loop: true,
            uses_background_cron: false,
            accesses_vendor_sqlite_or_cookies: false,
            uses_cdp_or_ui_injection: false,
            proxies_consumer_oauth: false,
        });
        assert!(good_mode_b.allowed);
    }
}
