use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DAEMON_CONNECTIONS: usize = 32;
pub const SERVICE_SHUTDOWN_GRACE: Duration = Duration::from_secs(12);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const SERVICE_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(25);
const RESPAWN_INITIAL_BACKOFF_MS: u64 = 150;
const RESPAWN_MAX_BACKOFF_MS: u64 = 5_000;
const MAX_WS_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const READY_SCHEMA: &str = "aegis-desktop-ready-v1";
pub const RESPONSE_SCHEMA: &str = "aegis-desktop-response-v1";
pub const EVENT_SCHEMA: &str = "aegis-desktop-event-v1";
pub const PROTOCOL_VERSION: u64 = 1;
const EVENT_BUFFER_CAPACITY: usize = 2_048;

pub type PendingResponder = tauri::async_runtime::Sender<Result<String, String>>;
pub type DaemonRequestAuthorizer = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

pub fn generate_daemon_auth_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        // SAFETY: `bytes` is a valid mutable 32-byte buffer matching `cb_buffer = 32`.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!(
                "CSPRNG BCryptGenRandom failed with status {status}"
            ));
        }
    }
    #[cfg(unix)]
    {
        let mut urandom = std::fs::File::open("/dev/urandom")
            .map_err(|error| format!("failed to open /dev/urandom for daemon token: {error}"))?;
        urandom
            .read_exact(&mut bytes)
            .map_err(|error| format!("failed to read CSPRNG daemon token: {error}"))?;
    }
    #[cfg(not(any(windows, unix)))]
    {
        return Err("no OS CSPRNG available for daemon auth token".to_string());
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err("OS CSPRNG returned all-zero daemon auth token".to_string());
    }
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

enum WriterMsg {
    Frame(String),
    Shutdown,
}

#[derive(Clone, Default)]
pub struct EventReplayState {
    inner: Arc<Mutex<EventReplayInner>>,
}

#[derive(Default)]
struct EventReplayInner {
    latest_seq: u64,
    buffer: VecDeque<Value>,
    pending_approvals: HashMap<String, Value>,
    ws_subscribers: Vec<std::sync::mpsc::Sender<String>>,
}

impl EventReplayState {
    pub fn record_and_broadcast(&self, event: Value) -> u64 {
        let mut guard = lock_or_recover(&self.inner);
        let incoming_seq = event
            .get("seq")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| guard.latest_seq.saturating_add(1));
        guard.latest_seq = guard.latest_seq.max(incoming_seq);

        if let Some(event_name) = event.get("event").and_then(Value::as_str) {
            match event_name {
                "approval/requested" => {
                    if let Some(id) = event
                        .pointer("/payload/approval_id")
                        .and_then(Value::as_str)
                    {
                        guard
                            .pending_approvals
                            .insert(id.to_string(), event.clone());
                    }
                }
                "approval/resolved" => {
                    if let Some(id) = event
                        .pointer("/payload/approval_id")
                        .and_then(Value::as_str)
                    {
                        guard.pending_approvals.remove(id);
                    }
                }
                _ => {}
            }
        }

        guard.buffer.push_back(event.clone());
        while guard.buffer.len() > EVENT_BUFFER_CAPACITY {
            guard.buffer.pop_front();
        }

        if let Ok(encoded) = serde_json::to_string(&event) {
            guard
                .ws_subscribers
                .retain(|tx| tx.send(encoded.clone()).is_ok());
        }
        guard.latest_seq
    }

    pub fn replay_since(&self, since_seq: u64) -> Value {
        let guard = lock_or_recover(&self.inner);
        let oldest = guard
            .buffer
            .front()
            .and_then(|v| v.get("seq"))
            .and_then(Value::as_u64)
            .unwrap_or(guard.latest_seq.saturating_add(1));
        let resync_required = !guard.buffer.is_empty() && since_seq < oldest.saturating_sub(1);
        let events: Vec<Value> = guard
            .buffer
            .iter()
            .filter(|v| v.get("seq").and_then(Value::as_u64).unwrap_or(0) > since_seq)
            .cloned()
            .collect();
        let pending_approvals: Vec<Value> = guard.pending_approvals.values().cloned().collect();
        serde_json::json!({
            "schema": "aegis-desktop-event-replay-v1",
            "latest_seq": guard.latest_seq,
            "oldest_seq": oldest,
            "resync_required": resync_required,
            "events": events,
            "pending_approvals": pending_approvals,
        })
    }

    pub fn subscribe_ws(&self) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut guard = lock_or_recover(&self.inner);
        guard.ws_subscribers.push(tx);
        rx
    }
}

pub fn parse_bounded_json_line(bytes: usize, mut line: Vec<u8>) -> Result<Value, String> {
    if bytes == 0 {
        return Err("desktop service closed its output".to_string());
    }
    if line.len() > MAX_FRAME_BYTES + 1
        || (line.len() == MAX_FRAME_BYTES + 1 && line.last() != Some(&b'\n'))
    {
        return Err("desktop service response exceeded the frame limit".to_string());
    }
    if line.last() != Some(&b'\n') {
        return Err("desktop service closed its output".to_string());
    }
    while matches!(line.last(), Some(b'\r' | b'\n')) {
        line.pop();
    }
    serde_json::from_slice(&line)
        .map_err(|_| "desktop service response was invalid JSON".to_string())
}

pub fn read_bounded_json_line<R: BufRead>(reader: &mut R) -> Result<Value, String> {
    let mut line = Vec::with_capacity(4096);
    let bytes = reader
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)
        .map_err(|error| format!("desktop service read failed: {error}"))?;
    parse_bounded_json_line(bytes, line)
}

pub fn wait_for_service_exit(child: &mut Child, grace_period: Duration) -> bool {
    let deadline = Instant::now() + grace_period;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                std::thread::sleep(remaining.min(SERVICE_SHUTDOWN_POLL_INTERVAL));
            }
            Err(_) => return false,
        }
    }
}

/// Validates outbound request frame and extracts `request_id`.
pub fn validate_outbound_frame(frame: &str) -> Result<String, String> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err("desktop request exceeded the frame limit".to_string());
    }
    let request: Value =
        serde_json::from_str(frame).map_err(|_| "desktop request was invalid JSON".to_string())?;
    if request.get("schema").and_then(Value::as_str) != Some("aegis-desktop-command-v1") {
        return Err("desktop request schema is unsupported".to_string());
    }
    if request.get("protocol_version").and_then(Value::as_u64) != Some(PROTOCOL_VERSION) {
        return Err("desktop request used an unsupported protocol version".to_string());
    }
    let request_id = request
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "desktop request has no request id".to_string())?;
    if request_id.trim().is_empty() || request_id.len() > 128 {
        return Err("desktop request id is invalid".to_string());
    }
    Ok(request_id.to_string())
}

/// Demuxes one incoming sidecar JSON frame into either a pending request channel or event hub.
pub fn demux_incoming_frame(
    frame_val: Value,
    pending: &Mutex<HashMap<String, PendingResponder>>,
    replay: &EventReplayState,
    app_handle: Option<&AppHandle>,
) {
    let schema = frame_val.get("schema").and_then(Value::as_str);
    if schema == Some(EVENT_SCHEMA) {
        replay.record_and_broadcast(frame_val.clone());
        if let Some(app) = app_handle {
            let _ = app.emit("aegis://event", frame_val);
        }
        return;
    }

    if schema == Some(RESPONSE_SCHEMA)
        && frame_val.get("protocol_version").and_then(Value::as_u64) == Some(PROTOCOL_VERSION)
    {
        if let Some(request_id) = frame_val.get("request_id").and_then(Value::as_str) {
            let tx_opt = {
                let mut guard = lock_or_recover(pending);
                guard.remove(request_id)
            };
            if let Some(tx) = tx_opt {
                let serialized = serde_json::to_string(&frame_val)
                    .map_err(|_| "desktop response could not be serialized".to_string());
                let _ = tx.try_send(serialized);
            }
        }
    }
}

fn daemon_denied_reply(frame: &str, message: &str) -> String {
    let req_id = serde_json::from_str::<Value>(frame)
        .ok()
        .and_then(|v| {
            v.get("request_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "daemon-denied".to_string());
    serde_json::json!({
        "schema": RESPONSE_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "request_id": req_id,
        "status": "error",
        "error": {
            "code": "WORKSPACE_AUTHORITY_DENIED",
            "message": message,
        }
    })
    .to_string()
}

const DEFAULT_UDS_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Eq, PartialEq)]
struct TimeoutEntry {
    deadline: Instant,
    seq: u64,
    timeout_ms: u128,
    request_id: String,
}

impl Ord for TimeoutEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.request_id.cmp(&other.request_id))
    }
}

impl PartialOrd for TimeoutEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct TimeoutQueueInner {
    next_seq: u64,
    heap: BinaryHeap<Reverse<TimeoutEntry>>,
}

#[derive(Default)]
struct TimeoutQueue {
    inner: Mutex<TimeoutQueueInner>,
    cvar: Condvar,
}

impl TimeoutQueue {
    fn schedule(&self, request_id: String, timeout: Duration) {
        let mut guard = lock_or_recover(&self.inner);
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);
        guard.heap.push(Reverse(TimeoutEntry {
            deadline: Instant::now() + timeout,
            seq,
            timeout_ms: timeout.as_millis(),
            request_id,
        }));
        self.cvar.notify_one();
    }

    fn notify_shutdown(&self) {
        let mut guard = lock_or_recover(&self.inner);
        guard.heap.clear();
        self.cvar.notify_all();
    }
}

struct PendingCleanupGuard<'a> {
    pending: &'a Mutex<HashMap<String, PendingResponder>>,
    request_id: Option<String>,
}

impl<'a> PendingCleanupGuard<'a> {
    fn disarm(&mut self) {
        self.request_id = None;
    }
}

impl Drop for PendingCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(request_id) = self.request_id.take() {
            let mut guard = lock_or_recover(self.pending);
            guard.remove(&request_id);
        }
    }
}

/// Async multiplexed sidecar supervisor supporting non-blocking requests, `aegis://event` push,
/// reconnect replay, authenticated loopback WebSocket/UDS daemon endpoints, and crash/restart recovery.
pub struct AsyncSidecarClient {
    pending: Arc<Mutex<HashMap<String, PendingResponder>>>,
    writer_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<WriterMsg>>>>,
    shutting_down: Arc<AtomicBool>,
    child_holder: Arc<Mutex<Option<Child>>>,
    timeouts: Arc<TimeoutQueue>,
    request_timeout: Duration,
    daemon_auth_token: String,
    daemon_authorizer: Option<DaemonRequestAuthorizer>,
    pub replay: EventReplayState,
    pub daemon_ws_addr: Mutex<Option<SocketAddr>>,
    #[cfg(unix)]
    pub daemon_uds_path: Mutex<Option<std::path::PathBuf>>,
    #[cfg(unix)]
    daemon_uds_dir: Mutex<Option<std::path::PathBuf>>,
    #[cfg(unix)]
    uds_auth_timeout: Duration,
    pub restart_count: AtomicU64,
    active_daemon_connections: Arc<AtomicUsize>,
}

struct DaemonConnectionSlot(Arc<AtomicUsize>);

impl DaemonConnectionSlot {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < MAX_DAEMON_CONNECTIONS {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .ok()
            .map(|_| Self(Arc::clone(counter)))
    }
}

impl Drop for DaemonConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl AsyncSidecarClient {
    #[cfg(test)]
    pub fn start_with_command<F>(
        command_builder: F,
        app_handle: Option<AppHandle>,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn() -> Result<Command, String> + Send + Sync + 'static,
    {
        Self::start_with_command_and_authorizer(command_builder, app_handle, None)
    }

    pub fn start_with_command_and_authorizer<F>(
        command_builder: F,
        app_handle: Option<AppHandle>,
        daemon_authorizer: Option<DaemonRequestAuthorizer>,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn() -> Result<Command, String> + Send + Sync + 'static,
    {
        Self::start_inner(
            command_builder,
            app_handle,
            daemon_authorizer,
            DEFAULT_UDS_AUTH_TIMEOUT,
        )
    }

    #[cfg(all(test, unix))]
    pub fn start_with_command_authorizer_and_uds_timeout<F>(
        command_builder: F,
        app_handle: Option<AppHandle>,
        daemon_authorizer: Option<DaemonRequestAuthorizer>,
        uds_auth_timeout: Duration,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn() -> Result<Command, String> + Send + Sync + 'static,
    {
        Self::start_inner(
            command_builder,
            app_handle,
            daemon_authorizer,
            uds_auth_timeout,
        )
    }

    fn start_inner<F>(
        command_builder: F,
        app_handle: Option<AppHandle>,
        daemon_authorizer: Option<DaemonRequestAuthorizer>,
        uds_auth_timeout: Duration,
    ) -> Result<Arc<Self>, String>
    where
        F: Fn() -> Result<Command, String> + Send + Sync + 'static,
    {
        #[cfg(not(unix))]
        let _ = uds_auth_timeout;
        let daemon_auth_token = generate_daemon_auth_token()?;
        let pending: Arc<Mutex<HashMap<String, PendingResponder>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let writer_tx_holder: Arc<Mutex<Option<std::sync::mpsc::Sender<WriterMsg>>>> =
            Arc::new(Mutex::new(None));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let child_holder: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let timeouts = Arc::new(TimeoutQueue::default());
        let replay = EventReplayState::default();

        let (stdin, stdout, child) = spawn_and_handshake(&command_builder)?;
        *lock_or_recover(&child_holder) = Some(child);

        let (w_tx, w_rx) = std::sync::mpsc::channel::<WriterMsg>();
        *lock_or_recover(&writer_tx_holder) = Some(w_tx);

        let client = Arc::new(Self {
            pending: pending.clone(),
            writer_tx: writer_tx_holder.clone(),
            shutting_down: shutting_down.clone(),
            child_holder: child_holder.clone(),
            timeouts: timeouts.clone(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            daemon_auth_token,
            daemon_authorizer,
            replay: replay.clone(),
            daemon_ws_addr: Mutex::new(None),
            #[cfg(unix)]
            daemon_uds_path: Mutex::new(None),
            #[cfg(unix)]
            daemon_uds_dir: Mutex::new(None),
            #[cfg(unix)]
            uds_auth_timeout,
            restart_count: AtomicU64::new(0),
            active_daemon_connections: Arc::new(AtomicUsize::new(0)),
        });

        spawn_writer_thread(stdin, w_rx);
        spawn_timeout_thread(Arc::downgrade(&client), timeouts, shutting_down);

        // Hold Weak<AsyncSidecarClient> in background threads so Drop::drop() is never blocked
        // by an Arc reference cycle (`S3B-05`).
        let supervisor_weak = Arc::downgrade(&client);
        let builder_arc = Arc::new(command_builder);
        std::thread::Builder::new()
            .name("aegis-sidecar-reader".to_string())
            .spawn(move || {
                let mut current_stdout = stdout;
                let mut consecutive_failures: u32 = 0;
                loop {
                    let mut reader = BufReader::new(current_stdout);
                    loop {
                        // Never hold a strong Arc across blocking `read_bounded_json_line`.
                        let read_res = read_bounded_json_line(&mut reader);
                        let Some(supervisor_client) = supervisor_weak.upgrade() else {
                            return;
                        };
                        match read_res {
                            Ok(val) => {
                                demux_incoming_frame(
                                    val,
                                    &supervisor_client.pending,
                                    &supervisor_client.replay,
                                    app_handle.as_ref(),
                                );
                            }
                            Err(err) => {
                                let waiters: Vec<PendingResponder> = {
                                    let mut guard = lock_or_recover(&supervisor_client.pending);
                                    guard.drain().map(|(_, tx)| tx).collect()
                                };
                                for tx in waiters {
                                    let _ = tx.try_send(Err(err.clone()));
                                }
                                break;
                            }
                        }
                    }

                    let Some(supervisor_client) = supervisor_weak.upgrade() else {
                        break;
                    };
                    if supervisor_client.shutting_down.load(Ordering::Acquire) {
                        break;
                    }

                    // Unexpected EOF -> clean up old child and recover with bounded exponential backoff.
                    if let Some(mut old_child) =
                        lock_or_recover(&supervisor_client.child_holder).take()
                    {
                        if !wait_for_service_exit(&mut old_child, Duration::from_millis(500)) {
                            let _ = old_child.kill();
                            let _ = old_child.wait();
                        }
                    }
                    drop(supervisor_client);

                    loop {
                        let Some(supervisor_client) = supervisor_weak.upgrade() else {
                            return;
                        };
                        if supervisor_client.shutting_down.load(Ordering::Acquire) {
                            return;
                        }
                        drop(supervisor_client);

                        let delay_ms = if consecutive_failures == 0 {
                            RESPAWN_INITIAL_BACKOFF_MS
                        } else {
                            RESPAWN_INITIAL_BACKOFF_MS
                                .saturating_mul(1u64 << consecutive_failures.min(5))
                                .min(RESPAWN_MAX_BACKOFF_MS)
                        };
                        let deadline = Instant::now() + Duration::from_millis(delay_ms);
                        while Instant::now() < deadline {
                            let Some(supervisor_client) = supervisor_weak.upgrade() else {
                                return;
                            };
                            if supervisor_client.shutting_down.load(Ordering::Acquire) {
                                return;
                            }
                            drop(supervisor_client);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        let Some(supervisor_client) = supervisor_weak.upgrade() else {
                            return;
                        };
                        if supervisor_client.shutting_down.load(Ordering::Acquire) {
                            return;
                        }
                        drop(supervisor_client);

                        match spawn_and_handshake(&*builder_arc) {
                            Ok((new_stdin, new_stdout, mut new_child)) => {
                                let Some(supervisor_client) = supervisor_weak.upgrade() else {
                                    let _ = new_child.kill();
                                    let _ = new_child.wait();
                                    return;
                                };
                                if supervisor_client.shutting_down.load(Ordering::Acquire) {
                                    let _ = new_child.kill();
                                    let _ = new_child.wait();
                                    return;
                                }
                                consecutive_failures = 0;
                                *lock_or_recover(&supervisor_client.child_holder) = Some(new_child);
                                let (new_w_tx, new_w_rx) = std::sync::mpsc::channel::<WriterMsg>();
                                *lock_or_recover(&supervisor_client.writer_tx) = Some(new_w_tx);
                                spawn_writer_thread(new_stdin, new_w_rx);
                                let restarts = supervisor_client
                                    .restart_count
                                    .fetch_add(1, Ordering::Relaxed)
                                    + 1;
                                let pending_approvals = supervisor_client
                                    .replay
                                    .replay_since(0)
                                    .get("pending_approvals")
                                    .cloned()
                                    .unwrap_or_else(|| serde_json::json!([]));
                                let restart_event = serde_json::json!({
                                    "schema": EVENT_SCHEMA,
                                    "seq": 0,
                                    "event": "sidecar/restarted",
                                    "payload": {
                                        "restarts": restarts,
                                        "pending_approvals": pending_approvals,
                                    }
                                });
                                supervisor_client
                                    .replay
                                    .record_and_broadcast(restart_event.clone());
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit("aegis://event", restart_event);
                                }
                                current_stdout = new_stdout;
                                break;
                            }
                            Err(_) => {
                                consecutive_failures = consecutive_failures.saturating_add(1);
                                let Some(supervisor_client) = supervisor_weak.upgrade() else {
                                    return;
                                };
                                let failed_event = serde_json::json!({
                                    "schema": EVENT_SCHEMA,
                                    "seq": 0,
                                    "event": "sidecar/restart_failed",
                                    "payload": {
                                        "attempt": consecutive_failures,
                                        "next_backoff_ms": RESPAWN_INITIAL_BACKOFF_MS
                                            .saturating_mul(1u64 << consecutive_failures.min(5))
                                            .min(RESPAWN_MAX_BACKOFF_MS),
                                    }
                                });
                                supervisor_client
                                    .replay
                                    .record_and_broadcast(failed_event.clone());
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit("aegis://event", failed_event);
                                }
                            }
                        }
                    }
                }
            })
            .map_err(|error| format!("failed to spawn desktop sidecar reader: {error}"))?;

        client.start_loopback_daemon();
        Ok(client)
    }

    pub fn daemon_auth_token(&self) -> &str {
        &self.daemon_auth_token
    }

    pub fn authorize_daemon_frame(&self, frame: &str) -> Result<(), String> {
        if let Some(ref authorizer) = self.daemon_authorizer {
            return authorizer(frame);
        }
        // Fail closed when no host WorkspaceAuthority authorizer is configured (`SEC-L3CI-002`).
        let _ = frame;
        Err("daemon workspace authority is not configured".to_string())
    }

    #[cfg(test)]
    pub fn pending_request_count(&self) -> usize {
        lock_or_recover(&self.pending).len()
    }

    pub async fn request(&self, frame: &str) -> Result<String, String> {
        self.request_with_timeout(frame, self.request_timeout).await
    }

    pub async fn request_with_timeout(
        &self,
        frame: &str,
        timeout: Duration,
    ) -> Result<String, String> {
        let request_id = validate_outbound_frame(frame)?;
        let bounded_timeout = timeout.max(Duration::from_millis(1));
        let (tx, mut rx) = tauri::async_runtime::channel::<Result<String, String>>(1);
        {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| "desktop pending request map poisoned".to_string())?;
            if guard.contains_key(&request_id) {
                return Err("duplicate active desktop request_id".to_string());
            }
            guard.insert(request_id.clone(), tx);
        }

        let mut cleanup = PendingCleanupGuard {
            pending: &self.pending,
            request_id: Some(request_id.clone()),
        };

        let send_res = {
            let guard = self
                .writer_tx
                .lock()
                .map_err(|_| "desktop writer state poisoned".to_string())?;
            match guard.as_ref() {
                Some(w_tx) => w_tx
                    .send(WriterMsg::Frame(frame.to_string()))
                    .map_err(|_| "desktop service writer channel closed".to_string()),
                None => Err("desktop service writer is not connected".to_string()),
            }
        };

        send_res?;

        self.timeouts.schedule(request_id, bounded_timeout);

        match rx.recv().await {
            Some(result) => {
                cleanup.disarm();
                result
            }
            None => Err("desktop service dropped request before replying".to_string()),
        }
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.timeouts.notify_shutdown();
        let waiters: Vec<PendingResponder> = {
            let mut guard = lock_or_recover(&self.pending);
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in waiters {
            let _ = tx.try_send(Err("desktop service is shutting down".to_string()));
        }
        let shutdown_frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "host-shutdown",
            "command": "service.shutdown",
            "payload": {}
        })
        .to_string();
        if let Some(w_tx) = lock_or_recover(&self.writer_tx).take() {
            let _ = w_tx.send(WriterMsg::Frame(shutdown_frame));
            let _ = w_tx.send(WriterMsg::Shutdown);
        }
        if let Some(mut child) = lock_or_recover(&self.child_holder).take() {
            if !wait_for_service_exit(&mut child, SERVICE_SHUTDOWN_GRACE) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(addr) = lock_or_recover(&self.daemon_ws_addr).take() {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        }
        #[cfg(unix)]
        {
            if let Some(sock_path) = lock_or_recover(&self.daemon_uds_path).take() {
                let _ = std::os::unix::net::UnixStream::connect(&sock_path);
                let _ = std::fs::remove_file(&sock_path);
            }
            if let Some(priv_dir) = lock_or_recover(&self.daemon_uds_dir).take() {
                let _ = std::fs::remove_dir_all(&priv_dir);
            }
        }
    }

    fn start_loopback_daemon(self: &Arc<Self>) {
        if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = listener.local_addr() {
                *lock_or_recover(&self.daemon_ws_addr) = Some(addr);
                let client_weak = Arc::downgrade(self);
                let ws_port = addr.port();
                let _ = std::thread::Builder::new()
                    .name("aegis-daemon-ws".to_string())
                    .spawn(move || {
                        for stream_res in listener.incoming() {
                            let Some(client) = client_weak.upgrade() else {
                                break;
                            };
                            if client.shutting_down.load(Ordering::Acquire) {
                                break;
                            }
                            if let Ok(mut stream) = stream_res {
                                let Some(slot) =
                                    DaemonConnectionSlot::try_acquire(&client.active_daemon_connections)
                                else {
                                    drop(client);
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n",
                                    );
                                    let _ = stream.flush();
                                    continue;
                                };
                                let conn_weak = Arc::downgrade(&client);
                                drop(client);
                                std::thread::spawn(move || {
                                    let _slot_guard = slot;
                                    let _ = handle_ws_connection(conn_weak, stream, ws_port);
                                });
                            }
                        }
                    });
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            // Canonicalize the system temp directory so macOS `/tmp -> /private/tmp`
            // (and `/var -> /private/var`) symlinks resolve to the real system directory
            // before creating our exclusive `0o700` opaque subdir (`SEC-L3CI-019`).
            let Ok(mut temp_root) = std::fs::canonicalize(std::env::temp_dir()) else {
                return;
            };
            if !std::fs::symlink_metadata(&temp_root)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                return;
            }
            // Use an independent CSPRNG directory suffix (never a slice of `daemon_auth_token`)
            // so world-listable temp dirs never disclose any token entropy (`SEC-L3CI-019`).
            let Ok(dir_suffix) = generate_opaque_uds_dir_suffix() else {
                return;
            };
            let dir_name = format!("aegis-uds-{}-{}", std::process::id(), dir_suffix);
            // Respect macOS's 104-byte `sockaddr_un.sun_path` ceiling: if `$TMPDIR` is too
            // deeply nested, fall back to canonicalized `/tmp` (`/private/tmp`).
            if temp_root
                .join(&dir_name)
                .join("daemon.sock")
                .as_os_str()
                .len()
                >= 100
            {
                let Ok(short_tmp) = std::fs::canonicalize("/tmp") else {
                    return;
                };
                if !std::fs::symlink_metadata(&short_tmp)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    return;
                }
                temp_root = short_tmp;
            }
            let priv_dir = temp_root.join(&dir_name);
            if std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&priv_dir)
                .is_err()
            {
                return;
            }
            if !std::fs::symlink_metadata(&priv_dir)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                return;
            }
            let _ = std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700));
            let sock_path = priv_dir.join("daemon.sock");
            if std::fs::symlink_metadata(&sock_path).is_ok_and(|m| m.file_type().is_symlink()) {
                let _ = std::fs::remove_dir_all(&priv_dir);
                return;
            }
            let _ = std::fs::remove_file(&sock_path);
            if let Ok(uds) = std::os::unix::net::UnixListener::bind(&sock_path) {
                let _ =
                    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
                *lock_or_recover(&self.daemon_uds_dir) = Some(priv_dir);
                *lock_or_recover(&self.daemon_uds_path) = Some(sock_path);
                let client_weak = Arc::downgrade(self);
                let _ = std::thread::Builder::new()
                    .name("aegis-daemon-uds".to_string())
                    .spawn(move || {
                        for stream_res in uds.incoming() {
                            let Some(client) = client_weak.upgrade() else {
                                break;
                            };
                            if client.shutting_down.load(Ordering::Acquire) {
                                break;
                            }
                            if let Ok(stream) = stream_res {
                                let Some(slot) = DaemonConnectionSlot::try_acquire(
                                    &client.active_daemon_connections,
                                ) else {
                                    drop(client);
                                    continue;
                                };
                                let conn_weak = Arc::downgrade(&client);
                                drop(client);
                                std::thread::spawn(move || {
                                    let _slot_guard = slot;
                                    handle_uds_connection(conn_weak, stream);
                                });
                            }
                        }
                    });
            } else {
                let _ = std::fs::remove_dir_all(&priv_dir);
            }
        }
    }
}

#[cfg(unix)]
fn generate_opaque_uds_dir_suffix() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    let mut urandom = std::fs::File::open("/dev/urandom")
        .map_err(|error| format!("failed to open /dev/urandom for UDS dir suffix: {error}"))?;
    urandom
        .read_exact(&mut bytes)
        .map_err(|error| format!("failed to read CSPRNG UDS dir suffix: {error}"))?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[cfg(unix)]
fn handle_uds_connection(
    client_weak: Weak<AsyncSidecarClient>,
    stream: std::os::unix::net::UnixStream,
) {
    let Some(client) = client_weak.upgrade() else {
        return;
    };
    // Enforce bounded auth handshake timeout (10s default, configurable in tests) (`SEC-L3CI-019`).
    let _ = stream.set_read_timeout(Some(client.uds_auth_timeout));
    let _ = stream.set_write_timeout(Some(client.uds_auth_timeout));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut writer = stream;

    let Ok(auth_frame) = read_bounded_json_line(&mut reader) else {
        let _ = writer.shutdown(std::net::Shutdown::Both);
        return;
    };
    let is_auth = auth_frame.get("type").and_then(Value::as_str) == Some("auth");
    let token = auth_frame
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_auth || !constant_time_eq(token.as_bytes(), client.daemon_auth_token().as_bytes()) {
        let deny = serde_json::json!({
            "schema": "aegis-desktop-auth-v1",
            "status": "error",
            "error": {"code": "UNAUTHORIZED", "message": "invalid or missing daemon auth token"}
        })
        .to_string();
        let _ = writer.write_all(deny.as_bytes());
        let _ = writer.write_all(b"\n");
        let _ = writer.flush();
        let _ = writer.shutdown(std::net::Shutdown::Both);
        return;
    }
    let ok_reply =
        serde_json::json!({"schema": "aegis-desktop-auth-v1", "status": "ok"}).to_string();
    if writer.write_all(ok_reply.as_bytes()).is_err()
        || writer.write_all(b"\n").is_err()
        || writer.flush().is_err()
    {
        return;
    }
    // Clear auth handshake read timeout once authenticated; keep connection responsive.
    let _ = reader.get_ref().set_read_timeout(None);
    let _ = writer.set_write_timeout(None);

    let uds_writer = Arc::new(Mutex::new(writer));
    let event_rx = client.replay.subscribe_ws();
    drop(client);
    let writer_for_events = Arc::clone(&uds_writer);
    std::thread::spawn(move || {
        while let Ok(msg) = event_rx.recv() {
            let mut guard = lock_or_recover(&writer_for_events);
            if guard.write_all(msg.as_bytes()).is_err()
                || guard.write_all(b"\n").is_err()
                || guard.flush().is_err()
            {
                break;
            }
        }
    });

    while let Ok(val) = read_bounded_json_line(&mut reader) {
        let Some(client) = client_weak.upgrade() else {
            break;
        };
        if val.get("type").and_then(Value::as_str) == Some("replay") {
            let since_seq = val.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
            let replay_json = client.replay.replay_since(since_seq).to_string();
            drop(client);
            let mut guard = lock_or_recover(&uds_writer);
            if guard.write_all(replay_json.as_bytes()).is_err()
                || guard.write_all(b"\n").is_err()
                || guard.flush().is_err()
            {
                break;
            }
            continue;
        }
        if let Ok(raw) = serde_json::to_string(&val) {
            let reply = match client.authorize_daemon_frame(&raw) {
                Ok(()) => tauri::async_runtime::block_on(client.request(&raw))
                    .unwrap_or_else(|e| serde_json::json!({"error": e}).to_string()),
                Err(msg) => daemon_denied_reply(&raw, &msg),
            };
            drop(client);
            let mut guard = lock_or_recover(&uds_writer);
            if guard.write_all(reply.as_bytes()).is_err()
                || guard.write_all(b"\n").is_err()
                || guard.flush().is_err()
            {
                break;
            }
        }
    }
}

impl Drop for AsyncSidecarClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_and_handshake<F>(builder: &F) -> Result<(ChildStdin, ChildStdout, Child), String>
where
    F: Fn() -> Result<Command, String>,
{
    let mut command = builder()?;
    if !command.get_args().any(|arg| arg == "--exact") {
        command.arg("--async-events");
    }
    command
        .env("AEGIS_DESKTOP_ASYNC_EVENTS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("unable to start the bundled desktop service: {error}"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "desktop service stdin unavailable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "desktop service stdout unavailable".to_string())?;
    let mut reader = BufReader::new(stdout);
    let ready = read_bounded_json_line(&mut reader)?;
    if ready.get("schema").and_then(Value::as_str) != Some(READY_SCHEMA)
        || ready.get("protocol_version").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err("desktop service handshake is invalid".to_string());
    }
    Ok((stdin, reader.into_inner(), child))
}

fn spawn_timeout_thread(
    client_weak: Weak<AsyncSidecarClient>,
    timeouts: Arc<TimeoutQueue>,
    shutting_down: Arc<AtomicBool>,
) {
    let _ = std::thread::Builder::new()
        .name("aegis-sidecar-timeouts".to_string())
        .spawn(move || {
            let mut guard = lock_or_recover(&timeouts.inner);
            loop {
                if shutting_down.load(Ordering::Acquire) || client_weak.strong_count() == 0 {
                    guard.heap.clear();
                    break;
                }
                let now = Instant::now();
                let mut expired = Vec::new();
                while let Some(Reverse(top)) = guard.heap.peek() {
                    if top.deadline <= now {
                        if let Some(Reverse(entry)) = guard.heap.pop() {
                            expired.push((entry.request_id, entry.timeout_ms));
                        }
                    } else {
                        break;
                    }
                }
                if !expired.is_empty() {
                    let has_more = !guard.heap.is_empty();
                    drop(guard);
                    let Some(client) = client_weak.upgrade() else {
                        break;
                    };
                    {
                        let mut pending_guard = lock_or_recover(&client.pending);
                        for (request_id, timeout_ms) in expired {
                            if let Some(tx) = pending_guard.remove(&request_id) {
                                let _ = tx.try_send(Err(format!(
                                    "desktop request '{request_id}' timed out after {timeout_ms}ms"
                                )));
                            }
                        }
                    }
                    drop(client);
                    guard = lock_or_recover(&timeouts.inner);
                    if shutting_down.load(Ordering::Acquire) {
                        guard.heap.clear();
                        break;
                    }
                    if has_more {
                        continue;
                    }
                }
                if let Some(Reverse(top)) = guard.heap.peek() {
                    let wait_for = top.deadline.saturating_duration_since(Instant::now());
                    if !wait_for.is_zero() {
                        let (next_guard, _) = timeouts
                            .cvar
                            .wait_timeout(guard, wait_for)
                            .unwrap_or_else(PoisonError::into_inner);
                        guard = next_guard;
                    }
                } else {
                    guard = timeouts
                        .cvar
                        .wait(guard)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        });
}

fn spawn_writer_thread(mut stdin: ChildStdin, rx: std::sync::mpsc::Receiver<WriterMsg>) {
    let _ = std::thread::Builder::new()
        .name("aegis-sidecar-writer".to_string())
        .spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    WriterMsg::Frame(frame) => {
                        if stdin.write_all(frame.as_bytes()).is_err()
                            || stdin.write_all(b"\n").is_err()
                            || stdin.flush().is_err()
                        {
                            break;
                        }
                    }
                    WriterMsg::Shutdown => break,
                }
            }
        });
}

// --- Zero-dep RFC 6455 loopback WebSocket endpoint (pure std SHA-1 + Base64) ---

pub fn websocket_accept_key(sec_key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(sec_key.len() + GUID.len());
    input.extend_from_slice(sec_key.trim().as_bytes());
    input.extend_from_slice(GUID.as_bytes());
    let digest = sha1_bytes(&input);
    base64_encode(&digest)
}

fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut offset = 0usize;
    while offset + 64 <= msg.len() {
        let chunk = &msg[offset..offset + 64];
        offset += 64;
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn write_ws_text_frame(stream: &mut TcpStream, text: &str) -> std::io::Result<()> {
    let payload = text.as_bytes();
    let mut header = Vec::with_capacity(10);
    header.push(0x81); // FIN + text frame
    if payload.len() < 126 {
        header.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_single_ws_frame(stream: &mut impl Read) -> std::io::Result<Option<(bool, u8, Vec<u8>)>> {
    let mut head = [0u8; 2];
    if stream.read_exact(&mut head).is_err() {
        return Ok(None);
    }
    let fin = (head[0] & 0x80) != 0;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    if !masked {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "RFC 6455 requires client websocket frames to be masked",
        ));
    }
    let mut len = (head[1] & 0x7F) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext)?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext)?;
        len = u64::from_be_bytes(ext);
    }
    if len > MAX_FRAME_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask)?;
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload)?;
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    Ok(Some((fin, opcode, payload)))
}

fn read_ws_frame(stream: &mut impl Read) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let Some((mut fin, first_opcode, mut payload)) = read_single_ws_frame(stream)? else {
        return Ok(None);
    };
    if first_opcode >= 0x8 {
        if !fin {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control websocket frame must not be fragmented",
            ));
        }
        return Ok(Some((first_opcode, payload)));
    }
    while !fin {
        let Some((next_fin, next_opcode, mut fragment)) = read_single_ws_frame(stream)? else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF during fragmented websocket frame",
            ));
        };
        if next_opcode != 0x0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected continuation opcode 0x0 in fragmented websocket frame",
            ));
        }
        if payload.len().saturating_add(fragment.len()) > MAX_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "fragmented websocket payload exceeds MAX_FRAME_BYTES",
            ));
        }
        payload.append(&mut fragment);
        fin = next_fin;
    }
    Ok(Some((first_opcode, payload)))
}

pub fn validate_ws_handshake_headers(
    req_text: &str,
    ws_port: u16,
    expected_token: &str,
) -> Result<String, &'static str> {
    let mut sec_key: Option<String> = None;
    let mut origins: Vec<String> = Vec::new();
    let mut auth_tokens: Vec<String> = Vec::new();

    for line in req_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_val = value.trim();
            if trimmed_name.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                sec_key = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("Origin") {
                origins.push(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("Authorization") {
                if let Some((scheme, cred)) = trimmed_val.split_once(' ') {
                    if scheme.eq_ignore_ascii_case("Bearer") {
                        auth_tokens.push(cred.trim().to_string());
                    } else {
                        return Err("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nConnection: close\r\n\r\n");
                    }
                } else {
                    return Err("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nConnection: close\r\n\r\n");
                }
            } else if trimmed_name.eq_ignore_ascii_case("X-Aegis-Daemon-Token") {
                auth_tokens.push(trimmed_val.to_string());
            }
        }
    }

    if !origins.is_empty() {
        let local_ip_origin = format!("http://127.0.0.1:{ws_port}");
        let localhost_origin = format!("http://localhost:{ws_port}");
        let all_allowed = origins.len() == 1
            && origins.iter().all(|origin| {
                origin == "tauri://localhost"
                    || origin == "https://tauri.localhost"
                    || origin == "http://tauri.localhost"
                    || origin == &local_ip_origin
                    || origin == &localhost_origin
            });
        if !all_allowed {
            return Err("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        }
    }

    if auth_tokens.is_empty()
        || !auth_tokens
            .iter()
            .all(|candidate| constant_time_eq(candidate.as_bytes(), expected_token.as_bytes()))
    {
        return Err(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nConnection: close\r\n\r\n",
        );
    }

    let Some(key) = sec_key.filter(|k| !k.is_empty()) else {
        return Err("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    };
    Ok(websocket_accept_key(&key))
}

fn read_ws_http_request(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    let mut raw = Vec::with_capacity(2048);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Ok(None);
        }
        raw.push(byte[0]);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
        if raw.len() >= MAX_WS_HTTP_HEADER_BYTES {
            return Ok(None);
        }
    }
    Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
}

fn handle_ws_connection(
    client_weak: Weak<AsyncSidecarClient>,
    mut stream: TcpStream,
    ws_port: u16,
) -> std::io::Result<()> {
    let Some(client) = client_weak.upgrade() else {
        return Ok(());
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Some(req_text) = read_ws_http_request(&mut stream)? else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return Ok(());
    };
    let _ = stream.set_read_timeout(None);

    let accept = match validate_ws_handshake_headers(&req_text, ws_port, client.daemon_auth_token())
    {
        Ok(accept) => accept,
        Err(http_err) => {
            let _ = stream.write_all(http_err.as_bytes());
            let _ = stream.flush();
            return Ok(());
        }
    };

    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes())?;
    stream.flush()?;

    let cloned_stream = stream.try_clone()?;
    let ws_writer = Arc::new(Mutex::new(cloned_stream));
    let event_rx = client.replay.subscribe_ws();
    drop(client);
    let writer_for_events = Arc::clone(&ws_writer);
    std::thread::spawn(move || {
        while let Ok(msg) = event_rx.recv() {
            let mut guard = lock_or_recover(&writer_for_events);
            if write_ws_text_frame(&mut guard, &msg).is_err() {
                break;
            }
        }
    });

    while let Some((opcode, payload)) = read_ws_frame(&mut stream)? {
        if opcode == 0x8 {
            break;
        }
        if opcode == 0x9 {
            // Pong
            let _ = lock_or_recover(&ws_writer).write_all(&[0x8A, 0x00]);
            continue;
        }
        if opcode == 0x1 {
            let Some(client) = client_weak.upgrade() else {
                break;
            };
            let text = String::from_utf8_lossy(&payload).into_owned();
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                if parsed.get("type").and_then(Value::as_str) == Some("replay") {
                    let since_seq = parsed.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
                    let replay_json = client.replay.replay_since(since_seq).to_string();
                    drop(client);
                    let mut guard = lock_or_recover(&ws_writer);
                    write_ws_text_frame(&mut guard, &replay_json)?;
                    continue;
                }
            }
            let reply = match client.authorize_daemon_frame(&text) {
                Ok(()) => tauri::async_runtime::block_on(client.request(&text))
                    .unwrap_or_else(|e| serde_json::json!({"error": e}).to_string()),
                Err(msg) => daemon_denied_reply(&text, &msg),
            };
            drop(client);
            let mut guard = lock_or_recover(&ws_writer);
            write_ws_text_frame(&mut guard, &reply)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encode_masked_ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        assert!(payload.len() < 126);
        out.push(0x80 | (payload.len() as u8));
        let mask = [0x11, 0x22, 0x33, 0x44];
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(*b ^ mask[i % 4]);
        }
        out
    }

    #[test]
    fn ws_frame_rejects_unmasked_and_assembles_fragmented_frames() {
        // Unmasked client frame must fail closed (RFC 6455).
        let unmasked = vec![0x81, 0x03, b'a', b'b', b'c'];
        let mut cur_unmasked = Cursor::new(unmasked);
        assert!(read_ws_frame(&mut cur_unmasked).is_err());

        // Fragmented FIN=0 text frame + FIN=1 continuation frame must reassemble.
        let mut fragmented = encode_masked_ws_frame(false, 0x1, b"hello ");
        fragmented.extend_from_slice(&encode_masked_ws_frame(true, 0x0, b"aegis"));
        let mut cur_frag = Cursor::new(fragmented);
        let parsed = read_ws_frame(&mut cur_frag)
            .expect("fragmented masked frame should succeed")
            .expect("frame present");
        assert_eq!(parsed.0, 0x1);
        assert_eq!(parsed.1, b"hello aegis");
    }

    #[test]
    fn daemon_connection_slot_enforces_ceiling_and_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut slots = Vec::new();
        for _ in 0..MAX_DAEMON_CONNECTIONS {
            slots.push(DaemonConnectionSlot::try_acquire(&counter).expect("slot under cap"));
        }
        assert!(
            DaemonConnectionSlot::try_acquire(&counter).is_none(),
            "connection slot above MAX_DAEMON_CONNECTIONS must be refused"
        );
        drop(slots.pop());
        assert!(
            DaemonConnectionSlot::try_acquire(&counter).is_some(),
            "releasing a slot must allow a subsequent connection"
        );
    }
}
