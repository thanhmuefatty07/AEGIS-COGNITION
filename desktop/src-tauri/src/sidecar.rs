use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const SERVICE_SHUTDOWN_GRACE: Duration = Duration::from_secs(12);
const SERVICE_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(25);
pub const READY_SCHEMA: &str = "aegis-desktop-ready-v1";
pub const RESPONSE_SCHEMA: &str = "aegis-desktop-response-v1";
pub const EVENT_SCHEMA: &str = "aegis-desktop-event-v1";
pub const PROTOCOL_VERSION: u64 = 1;
const EVENT_BUFFER_CAPACITY: usize = 2_048;

pub type PendingResponder = tauri::async_runtime::Sender<Result<String, String>>;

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
        let seq = {
            let mut guard = self.inner.lock().expect("event replay mutex poisoned");
            let incoming_seq = event
                .get("seq")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| guard.latest_seq.saturating_add(1));
            guard.latest_seq = guard.latest_seq.max(incoming_seq);

            if let Some(event_name) = event.get("event").and_then(Value::as_str) {
                match event_name {
                    "approval/requested" => {
                        if let Some(id) = event.pointer("/payload/approval_id").and_then(Value::as_str) {
                            guard.pending_approvals.insert(id.to_string(), event.clone());
                        }
                    }
                    "approval/resolved" => {
                        if let Some(id) = event.pointer("/payload/approval_id").and_then(Value::as_str) {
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
        };
        seq
    }

    pub fn replay_since(&self, since_seq: u64) -> Value {
        let guard = self.inner.lock().expect("event replay mutex poisoned");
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
        let mut guard = self.inner.lock().expect("event replay mutex poisoned");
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
    serde_json::from_slice(&line).map_err(|_| "desktop service response was invalid JSON".to_string())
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
                let mut guard = pending.lock().expect("pending request map poisoned");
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

/// Async multiplexed sidecar supervisor supporting non-blocking requests, `aegis://event` push,
/// reconnect replay, local loopback WebSocket daemon endpoint, and crash/restart recovery.
pub struct AsyncSidecarClient {
    pending: Arc<Mutex<HashMap<String, PendingResponder>>>,
    writer_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<WriterMsg>>>>,
    shutting_down: Arc<AtomicBool>,
    child_holder: Arc<Mutex<Option<Child>>>,
    pub replay: EventReplayState,
    pub daemon_ws_addr: Mutex<Option<SocketAddr>>,
    #[cfg(unix)]
    pub daemon_uds_path: Mutex<Option<std::path::PathBuf>>,
    pub restart_count: AtomicU64,
}

impl AsyncSidecarClient {
    pub fn start_with_command<F>(command_builder: F, app_handle: Option<AppHandle>) -> Result<Arc<Self>, String>
    where
        F: Fn() -> Result<Command, String> + Send + Sync + 'static,
    {
        let pending: Arc<Mutex<HashMap<String, PendingResponder>>> = Arc::new(Mutex::new(HashMap::new()));
        let writer_tx_holder: Arc<Mutex<Option<std::sync::mpsc::Sender<WriterMsg>>>> =
            Arc::new(Mutex::new(None));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let child_holder: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let replay = EventReplayState::default();

        let (stdin, stdout, child) = spawn_and_handshake(&command_builder)?;
        *child_holder.lock().unwrap() = Some(child);

        let (w_tx, w_rx) = std::sync::mpsc::channel::<WriterMsg>();
        *writer_tx_holder.lock().unwrap() = Some(w_tx);

        let client = Arc::new(Self {
            pending: pending.clone(),
            writer_tx: writer_tx_holder.clone(),
            shutting_down: shutting_down.clone(),
            child_holder: child_holder.clone(),
            replay: replay.clone(),
            daemon_ws_addr: Mutex::new(None),
            #[cfg(unix)]
            daemon_uds_path: Mutex::new(None),
            restart_count: AtomicU64::new(0),
        });

        spawn_writer_thread(stdin, w_rx);

        let supervisor_client = Arc::clone(&client);
        let builder_arc = Arc::new(command_builder);
        std::thread::Builder::new()
            .name("aegis-sidecar-reader".to_string())
            .spawn(move || {
                let mut current_stdout = stdout;
                loop {
                    let mut reader = BufReader::new(current_stdout);
                    loop {
                        match read_bounded_json_line(&mut reader) {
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
                                    let mut guard = supervisor_client.pending.lock().unwrap();
                                    guard.drain().map(|(_, tx)| tx).collect()
                                };
                                for tx in waiters {
                                    let _ = tx.try_send(Err(err.clone()));
                                }
                                break;
                            }
                        }
                    }

                    if supervisor_client.shutting_down.load(Ordering::Acquire) {
                        break;
                    }

                    // Unexpected EOF -> clean up old child and recover seamlessly.
                    if let Some(mut old_child) = supervisor_client.child_holder.lock().unwrap().take() {
                        if !wait_for_service_exit(&mut old_child, Duration::from_millis(500)) {
                            let _ = old_child.kill();
                            let _ = old_child.wait();
                        }
                    }
                    std::thread::sleep(Duration::from_millis(150));
                    if supervisor_client.shutting_down.load(Ordering::Acquire) {
                        break;
                    }

                    match spawn_and_handshake(&*builder_arc) {
                        Ok((new_stdin, new_stdout, new_child)) => {
                            *supervisor_client.child_holder.lock().unwrap() = Some(new_child);
                            let (new_w_tx, new_w_rx) = std::sync::mpsc::channel::<WriterMsg>();
                            *supervisor_client.writer_tx.lock().unwrap() = Some(new_w_tx);
                            spawn_writer_thread(new_stdin, new_w_rx);
                            let restarts = supervisor_client.restart_count.fetch_add(1, Ordering::Relaxed) + 1;
                            let restart_event = serde_json::json!({
                                "schema": EVENT_SCHEMA,
                                "seq": 0,
                                "event": "sidecar/restarted",
                                "payload": {
                                    "restarts": restarts,
                                    "pending_approvals": supervisor_client.replay.replay_since(0)
                                        .get("pending_approvals").cloned().unwrap_or_else(|| serde_json::json!([])),
                                }
                            });
                            supervisor_client.replay.record_and_broadcast(restart_event.clone());
                            if let Some(ref app) = app_handle {
                                let _ = app.emit("aegis://event", restart_event);
                            }
                            current_stdout = new_stdout;
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(500));
                            break;
                        }
                    }
                }
            })
            .map_err(|error| format!("failed to spawn desktop sidecar reader: {error}"))?;

        client.start_loopback_daemon();
        Ok(client)
    }

    pub async fn request(&self, frame: &str) -> Result<String, String> {
        let request_id = validate_outbound_frame(frame)?;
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

        if let Err(err) = send_res {
            let mut guard = self.pending.lock().unwrap();
            guard.remove(&request_id);
            return Err(err);
        }

        match rx.recv().await {
            Some(result) => result,
            None => {
                let mut guard = self.pending.lock().unwrap();
                guard.remove(&request_id);
                Err("desktop service dropped request before replying".to_string())
            }
        }
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let shutdown_frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "host-shutdown",
            "command": "service.shutdown",
            "payload": {}
        })
        .to_string();
        if let Some(w_tx) = self.writer_tx.lock().unwrap().as_ref() {
            let _ = w_tx.send(WriterMsg::Frame(shutdown_frame));
            let _ = w_tx.send(WriterMsg::Shutdown);
        }
        if let Some(mut child) = self.child_holder.lock().unwrap().take() {
            if !wait_for_service_exit(&mut child, SERVICE_SHUTDOWN_GRACE) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn start_loopback_daemon(self: &Arc<Self>) {
        if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = listener.local_addr() {
                *self.daemon_ws_addr.lock().unwrap() = Some(addr);
                let client = Arc::clone(self);
                let _ = std::thread::Builder::new()
                    .name("aegis-daemon-ws".to_string())
                    .spawn(move || {
                        for stream_res in listener.incoming() {
                            if client.shutting_down.load(Ordering::Acquire) {
                                break;
                            }
                            if let Ok(stream) = stream_res {
                                let conn_client = Arc::clone(&client);
                                std::thread::spawn(move || {
                                    let _ = handle_ws_connection(conn_client, stream);
                                });
                            }
                        }
                    });
            }
        }

        #[cfg(unix)]
        {
            let sock_path = std::env::temp_dir().join(format!("aegis-desktop-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock_path);
            if let Ok(uds) = std::os::unix::net::UnixListener::bind(&sock_path) {
                *self.daemon_uds_path.lock().unwrap() = Some(sock_path);
                let client = Arc::clone(self);
                let _ = std::thread::Builder::new()
                    .name("aegis-daemon-uds".to_string())
                    .spawn(move || {
                        for stream_res in uds.incoming() {
                            if client.shutting_down.load(Ordering::Acquire) {
                                break;
                            }
                            if let Ok(stream) = stream_res {
                                let conn_client = Arc::clone(&client);
                                std::thread::spawn(move || {
                                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                                    let mut writer = stream;
                                    while let Ok(val) = read_bounded_json_line(&mut reader) {
                                        if let Ok(raw) = serde_json::to_string(&val) {
                                            let res = tauri::async_runtime::block_on(conn_client.request(&raw));
                                            if let Ok(reply) = res {
                                                let _ = writer.write_all(reply.as_bytes());
                                                let _ = writer.write_all(b"\n");
                                                let _ = writer.flush();
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    });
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
    command
        .arg("--async-events")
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
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3F) as usize] as char } else { '=' });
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

fn read_ws_frame(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 2];
    if stream.read_exact(&mut head).is_err() {
        return Ok(None);
    }
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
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
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

fn handle_ws_connection(client: Arc<AsyncSidecarClient>, mut stream: TcpStream) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf)?;
    if n == 0 {
        return Ok(());
    }
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let mut sec_key: Option<String> = None;
    for line in req_text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") {
                sec_key = Some(value.trim().to_string());
                break;
            }
        }
    }
    let Some(key) = sec_key else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return Ok(());
    };
    let accept = websocket_accept_key(&key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes())?;
    stream.flush()?;

    let ws_writer = Arc::new(Mutex::new(stream.try_clone()?));
    let event_rx = client.replay.subscribe_ws();
    let writer_for_events = Arc::clone(&ws_writer);
    std::thread::spawn(move || {
        while let Ok(msg) = event_rx.recv() {
            let mut guard = writer_for_events.lock().unwrap();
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
            let _ = ws_writer.lock().unwrap().write_all(&[0x8A, 0x00]);
            continue;
        }
        if opcode == 0x1 {
            let text = String::from_utf8_lossy(&payload).into_owned();
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                if parsed.get("type").and_then(Value::as_str) == Some("replay") {
                    let since_seq = parsed.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
                    let replay_json = client.replay.replay_since(since_seq).to_string();
                    let mut guard = ws_writer.lock().unwrap();
                    write_ws_text_frame(&mut guard, &replay_json)?;
                    continue;
                }
            }
            let reply = tauri::async_runtime::block_on(client.request(&text))
                .unwrap_or_else(|e| serde_json::json!({"error": e}).to_string());
            let mut guard = ws_writer.lock().unwrap();
            write_ws_text_frame(&mut guard, &reply)?;
        }
    }
    Ok(())
}
