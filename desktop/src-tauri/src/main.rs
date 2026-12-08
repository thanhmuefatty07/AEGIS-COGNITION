#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod sidecar;

use serde_json::Value;
use sidecar::{AsyncSidecarClient, DaemonRequestAuthorizer, PROTOCOL_VERSION};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{Manager, State};

static NEXT_SKILL_IMPORT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EXTENSION_PACK_IMPORT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct WorkspaceAuthority {
    approved_roots: HashSet<PathBuf>,
}

impl WorkspaceAuthority {
    fn approve_picker_result(&mut self, path: PathBuf) -> Result<String, String> {
        let canonical = canonical_directory(&path, "native folder picker")?;
        self.approved_roots.insert(canonical.clone());
        Ok(canonical.to_string_lossy().into_owned())
    }

    fn approve_matching_picker_result(
        &mut self,
        selected: PathBuf,
        requested: &Path,
    ) -> Result<String, String> {
        let selected = canonical_directory(&selected, "native reapproval picker")?;
        let requested = canonical_directory(requested, "workspace reapproval request")?;
        if selected != requested {
            return Err("the selected folder did not match the requested project".to_string());
        }
        self.approved_roots.insert(requested.clone());
        Ok(requested.to_string_lossy().into_owned())
    }

    fn authorize_existing(&self, raw_path: &str) -> Result<(), String> {
        let canonical =
            canonical_directory(Path::new(raw_path), "workspace command authorization")?;
        if self.is_within_approved_root(&canonical) {
            Ok(())
        } else {
            Err("choose the folder with Open project before using local access".to_string())
        }
    }

    fn authorize_destination(&self, raw_path: &str) -> Result<(), String> {
        if raw_path.trim().is_empty() || raw_path.contains('\0') {
            return Err("clone destination path must be non-empty".to_string());
        }
        let mut candidate = PathBuf::new();
        for component in Path::new(raw_path).components() {
            match component {
                Component::ParentDir => {
                    return Err(
                        "clone destination must not contain parent-directory components"
                            .to_string(),
                    );
                }
                Component::CurDir => {}
                other => candidate.push(other.as_os_str()),
            }
        }
        if candidate.as_os_str().is_empty() {
            return Err("clone destination path must be non-empty".to_string());
        }
        // Walk ancestors using `symlink_metadata` (never following links/junctions) so dangling
        // symlinks and Windows NTFS junctions cannot be popped and bypassed (`SEC-L3CI-003`).
        let existing_dir = loop {
            match fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    if is_symlink_or_reparse_point(&meta) {
                        return Err(
                            "clone destination must not traverse symlinks or junctions".to_string()
                        );
                    }
                    if !meta.is_dir() {
                        return Err("clone destination parent must be a directory".to_string());
                    }
                    break candidate;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if !candidate.pop() {
                        return Err(
                            "clone destination is not inside an approved folder".to_string()
                        );
                    }
                }
                Err(err) => {
                    return Err(format!("clone destination could not be verified: {err}"));
                }
            }
        };
        let canonical = fs::canonicalize(&existing_dir)
            .map_err(|error| format!("clone destination could not be verified: {error}"))?;
        if self.is_within_approved_root(&canonical) {
            Ok(())
        } else {
            Err("choose the clone parent folder with Open project before cloning".to_string())
        }
    }

    fn is_within_approved_root(&self, candidate: &Path) -> bool {
        self.approved_roots
            .iter()
            .any(|root| candidate == root || candidate.starts_with(root))
    }
}

#[cfg(windows)]
fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn canonical_directory(path: &Path, operation: &str) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(path).map_err(|error| {
        format!(
            "workspace folder could not be verified during {operation} (path: {}): {error}",
            path.display()
        )
    })?;
    if !canonical.is_dir() {
        return Err(format!(
            "workspace access during {operation} requires a directory (path: {})",
            path.display()
        ));
    }
    Ok(canonical)
}

#[cfg(target_os = "windows")]
const BUNDLED_SERVICE_NAME: &str = "aegis-desktop-service.exe";
#[cfg(not(target_os = "windows"))]
const BUNDLED_SERVICE_NAME: &str = "aegis-desktop-service";

fn bundled_service_path_for_executable(executable: &Path) -> Option<PathBuf> {
    let exe_dir = executable.parent()?;
    let mut candidates = vec![exe_dir.join("resources").join(BUNDLED_SERVICE_NAME)];
    if exe_dir.file_name().and_then(|name| name.to_str()) == Some("MacOS") {
        if let Some(contents_dir) = exe_dir.parent() {
            if contents_dir.file_name().and_then(|name| name.to_str()) == Some("Contents") {
                candidates.push(
                    contents_dir
                        .join("Resources")
                        .join("resources")
                        .join(BUNDLED_SERVICE_NAME),
                );
                candidates.push(contents_dir.join("Resources").join(BUNDLED_SERVICE_NAME));
            }
        }
    }
    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn bundled_service_path() -> Option<PathBuf> {
    let executable = env::current_exe().ok()?;
    bundled_service_path_for_executable(&executable)
}

#[cfg(debug_assertions)]
fn development_service_command() -> Result<Command, String> {
    let repository_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let local_python = if cfg!(target_os = "windows") {
        repository_root
            .join(".venv")
            .join("Scripts")
            .join("python.exe")
    } else {
        repository_root.join(".venv").join("bin").join("python")
    };
    let python = if local_python.is_file() {
        local_python
    } else if cfg!(target_os = "windows") {
        PathBuf::from("python")
    } else {
        PathBuf::from("python3")
    };
    let mut command = Command::new(python);
    command
        .args(["-m", "desktop.packaging.sidecar_entry"])
        .current_dir(repository_root);
    Ok(command)
}

#[cfg(not(debug_assertions))]
fn development_service_command() -> Result<Command, String> {
    Err(format!(
        "desktop service resource {BUNDLED_SERVICE_NAME} is missing; set AEGIS_DESKTOP_SERVICE to a valid sidecar"
    ))
}

fn resolve_service_program_with_precedence(
    env_override: Option<std::ffi::OsString>,
    bundled: Option<PathBuf>,
    is_release: bool,
) -> Option<PathBuf> {
    if is_release {
        bundled.or_else(|| env_override.map(PathBuf::from))
    } else {
        env_override.map(PathBuf::from).or(bundled)
    }
}

fn build_service_command() -> Result<Command, String> {
    let is_release = !cfg!(debug_assertions);
    if let Some(program) = resolve_service_program_with_precedence(
        env::var_os("AEGIS_DESKTOP_SERVICE"),
        bundled_service_path(),
        is_release,
    ) {
        Ok(Command::new(program))
    } else {
        development_service_command()
    }
}

const MAIN_WINDOW_LABEL: &str = "main";

fn validate_ipc_caller_window_label(label: &str) -> Result<(), String> {
    if label == MAIN_WINDOW_LABEL {
        Ok(())
    } else {
        Err(format!(
            "unauthorized IPC caller window label '{label}'; only '{MAIN_WINDOW_LABEL}' is permitted"
        ))
    }
}

#[tauri::command]
async fn desktop_request(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
    authority: State<'_, Arc<Mutex<WorkspaceAuthority>>>,
    frame: String,
) -> Result<String, String> {
    validate_ipc_caller_window_label(window.label())?;
    {
        let authority_guard = authority
            .lock()
            .map_err(|_| "workspace authority is poisoned".to_string())?;
        authorize_workspace_request(&frame, &authority_guard)?;
    }
    state.request(&frame).await
}

#[tauri::command]
fn desktop_replay_events(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
    since_seq: u64,
) -> Result<Value, String> {
    validate_ipc_caller_window_label(window.label())?;
    Ok(state.replay.replay_since(since_seq))
}

#[tauri::command]
fn desktop_daemon_info(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
) -> Result<Value, String> {
    validate_ipc_caller_window_label(window.label())?;
    let ws_url = state
        .daemon_ws_addr
        .lock()
        .map_err(|_| "daemon state poisoned".to_string())?
        .map(|addr| format!("ws://{addr}"));
    #[cfg(unix)]
    let uds_path = state
        .daemon_uds_path
        .lock()
        .map_err(|_| "daemon state poisoned".to_string())?
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    #[cfg(not(unix))]
    let uds_path: Option<String> = None;
    Ok(serde_json::json!({
        "ws_url": ws_url,
        "uds_path": uds_path,
        "auth_token": state.daemon_auth_token(),
        "restarts": state.restart_count.load(Ordering::Relaxed),
    }))
}

fn authorize_workspace_request(frame: &str, authority: &WorkspaceAuthority) -> Result<(), String> {
    let request: Value = serde_json::from_str(frame)
        .map_err(|_| "desktop request was not valid JSON".to_string())?;
    let command = request
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = request.get("payload").and_then(Value::as_object);
    match command {
        // Privileged capability import/approval/activation & external OS launch commands are
        // denied over raw renderer/daemon RPC and require native host mediation (`SEC-L3CI-002`).
        "extensions.import_skill"
        | "extensions.import_pack"
        | "extensions.import_archive" => {
            Err("capability imports must use the native folder picker".to_string())
        }
        "extensions.add_mcp_metadata"
        | "extensions.set_state"
        | "extensions.test_mcp"
        | "extensions.activate_mcp"
        | "extensions.mcp_skill_set_state" => Err(
            "MCP capability registration, approval, and activation require host-mediated confirmation"
                .to_string(),
        ),
        "workspace.open_external" => {
            Err("external file opening requires host-mediated confirmation".to_string())
        }
        "service.shutdown" => {
            Err("service lifecycle control is reserved for the native desktop host".to_string())
        }
        "workspace.open" | "workspace.switch" => {
            if let Some(path) = payload
                .and_then(|value| value.get("workspace_path"))
                .and_then(Value::as_str)
            {
                authority.authorize_existing(path)?;
            }
            Ok(())
        }
        "workspace.clone" => {
            let Some(path) = payload
                .and_then(|value| value.get("destination_root"))
                .and_then(Value::as_str)
            else {
                return Err("workspace.clone requires a destination_root path".to_string());
            };
            authority.authorize_destination(path)
        }
        // Explicit allowlist of non-privileged desktop UI commands (fail-closed default deny).
        "workspace.snapshot"
        | "workspace.source_snapshot"
        | "workspace.file_read"
        | "workspace.changes"
        | "projects.list"
        | "projects.remove"
        | "settings.get"
        | "settings.update"
        | "connections.list"
        | "connections.identify"
        | "connections.connect"
        | "connections.save"
        | "connections.discover"
        | "connections.disable"
        | "models.list"
        | "extensions.discover"
        | "extensions.load_skill"
        | "extensions.mcp_preview"
        | "extensions.mcp_registry_search"
        | "extensions.state"
        | "extensions.deactivate_mcp"
        | "extensions.mcp_prompts_list"
        | "extensions.mcp_prompts_get"
        | "extensions.mcp_skills_list"
        | "conversations.create"
        | "conversations.list"
        | "conversations.read"
        | "conversations.inspect"
        | "conversations.send"
        | "conversations.switch_model"
        | "runs.start"
        | "runs.inspect"
        | "runs.cancel"
        | "approvals.resolve"
        | "subagents.run"
        | "subagents.start"
        | "subagents.cancel"
        | "subagents.status"
        | "subagents.events"
        | "subagents.graph"
        | "memory.search"
        | "memory.inspect"
        | "memory.capture"
        | "memory.validate"
        | "memory.correct"
        | "memory.forget"
        | "memory.restore"
        | "memory.purge"
        | "memory.file_relations.list"
        | "memory.file_relation.link"
        | "memory.file_relation.unlink"
        | "tool_calls.reconcile"
        | "verification.inspect_project"
        | "verification.create_contract"
        | "verification.start_session"
        | "verification.get_agent_packet"
        | "verification.observe_change"
        | "verification.get_feedback"
        | "verification.propose_test_change"
        | "verification.evaluate_test_change"
        | "verification.apply_test_change"
        | "verification.request_deep_run"
        | "verification.inspect_run"
        | "verification.cancel_run"
        | "verification.resume_session"
        | "verification.read_report" => Ok(()),
        other => Err(format!(
            "unauthorized or unknown desktop command '{other}'"
        )),
    }
}

#[tauri::command]
fn pick_workspace(
    window: tauri::Window,
    authority: State<'_, Arc<Mutex<WorkspaceAuthority>>>,
) -> Result<Option<String>, String> {
    validate_ipc_caller_window_label(window.label())?;
    let Some(path) = rfd::FileDialog::new()
        .set_title("Open project")
        .pick_folder()
    else {
        return Ok(None);
    };
    let mut authority = authority
        .lock()
        .map_err(|_| "workspace authority is poisoned".to_string())?;
    authority.approve_picker_result(path).map(Some)
}

#[tauri::command]
async fn pick_and_import_skill(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
) -> Result<Option<String>, String> {
    validate_ipc_caller_window_label(window.label())?;
    let Some(path) = rfd::FileDialog::new()
        .set_title("Import a skill folder containing SKILL.md")
        .pick_folder()
    else {
        return Ok(None);
    };
    let source_path = path
        .to_str()
        .ok_or_else(|| "the selected folder path cannot be represented safely".to_string())?;
    let request_id = format!(
        "native-skill-import-{}",
        NEXT_SKILL_IMPORT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
    );
    let frame = serde_json::json!({
        "schema": "aegis-desktop-command-v1",
        "protocol_version": PROTOCOL_VERSION,
        "request_id": request_id,
        "command": "extensions.import_skill",
        "payload": {"source_path": source_path}
    });
    let response = state.request(&frame.to_string()).await?;
    let response: Value = serde_json::from_str(&response)
        .map_err(|_| "desktop service returned an invalid skill import result".to_string())?;
    if response.get("status").and_then(Value::as_str) == Some("ok") {
        return response
            .pointer("/result/skill/name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .map(Some)
            .ok_or_else(|| "desktop service returned an invalid imported skill".to_string());
    }
    let code = response
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("SKILL_IMPORT_FAILED");
    let message = response
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("the selected skill could not be imported safely");
    Err(format!("{code}: {message}"))
}

#[tauri::command]
async fn pick_and_import_extension_pack(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
) -> Result<Option<Value>, String> {
    validate_ipc_caller_window_label(window.label())?;
    let Some(path) = rfd::FileDialog::new()
        .set_title("Import a capability pack containing extension.toml")
        .pick_folder()
    else {
        return Ok(None);
    };
    import_extension_pack_path(&state, &path).await.map(Some)
}

#[tauri::command]
async fn pick_and_import_extension_archive(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
) -> Result<Option<Value>, String> {
    validate_ipc_caller_window_label(window.label())?;
    let Some(path) = rfd::FileDialog::new()
        .add_filter("ZIP package", &["zip"])
        .set_title("Import a capability pack from a ZIP file")
        .pick_file()
    else {
        return Ok(None);
    };
    import_extension_pack_path(&state, &path).await.map(Some)
}

async fn import_extension_pack_path(
    state: &AsyncSidecarClient,
    path: &Path,
) -> Result<Value, String> {
    let source_path = path
        .to_str()
        .ok_or_else(|| "the selected package path cannot be represented safely".to_string())?;
    let request_id = format!(
        "native-extension-pack-import-{}",
        NEXT_EXTENSION_PACK_IMPORT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
    );
    let frame = serde_json::json!({
        "schema": "aegis-desktop-command-v1",
        "protocol_version": PROTOCOL_VERSION,
        "request_id": request_id,
        "command": "extensions.import_pack",
        "payload": {"source_path": source_path}
    });
    let response = state.request(&frame.to_string()).await?;
    let response: Value = serde_json::from_str(&response).map_err(|_| {
        "desktop service returned an invalid capability pack import result".to_string()
    })?;
    if response.get("status").and_then(Value::as_str) == Some("ok") {
        return response.get("result").cloned().ok_or_else(|| {
            "desktop service returned an invalid imported capability pack".to_string()
        });
    }
    let code = response
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("EXTENSION_PACK_FAILED");
    let message = response
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("the selected capability pack could not be imported safely");
    Err(format!("{code}: {message}"))
}

#[tauri::command]
fn approve_workspace_path(
    window: tauri::Window,
    authority: State<'_, Arc<Mutex<WorkspaceAuthority>>>,
    path: String,
) -> Result<String, String> {
    validate_ipc_caller_window_label(window.label())?;
    let requested = canonical_directory(Path::new(&path), "project activation")?;
    {
        let authority = authority
            .lock()
            .map_err(|_| "workspace authority is poisoned".to_string())?;
        if authority.is_within_approved_root(&requested) {
            return Ok(requested.to_string_lossy().into_owned());
        }
    }

    let mut dialog = rfd::FileDialog::new().set_title("Confirm project access");
    if let Some(parent) = requested.parent() {
        dialog = dialog.set_directory(parent);
    }
    let Some(selected) = dialog.pick_folder() else {
        return Err("project access was not confirmed".to_string());
    };
    let mut authority = authority
        .lock()
        .map_err(|_| "workspace authority is poisoned".to_string())?;
    authority.approve_matching_picker_result(selected, &requested)
}

fn validate_host_mediated_extension_frame(frame: &str) -> Result<(String, String), String> {
    let request: Value = serde_json::from_str(frame)
        .map_err(|_| "desktop request was not valid JSON".to_string())?;
    let command = request
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match command {
        "extensions.add_mcp_metadata"
        | "extensions.set_state"
        | "extensions.test_mcp"
        | "extensions.activate_mcp"
        | "extensions.mcp_skill_set_state" => {}
        other => {
            return Err(format!(
                "command '{other}' is not eligible for host-mediated extension confirmation"
            ));
        }
    }
    let payload = request.get("payload").and_then(Value::as_object);
    let subject = payload
        .and_then(|p| {
            p.get("server_id")
                .or_else(|| p.get("capability_id"))
                .or_else(|| p.get("id"))
                .or_else(|| p.get("name"))
                .or_else(|| p.get("skill_name"))
                .and_then(Value::as_str)
        })
        .unwrap_or("extension capability");
    Ok((command.to_string(), subject.chars().take(120).collect()))
}

#[tauri::command]
async fn host_confirm_extension_action(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
    frame: String,
) -> Result<String, String> {
    validate_ipc_caller_window_label(window.label())?;
    let (command, subject) = validate_host_mediated_extension_frame(&frame)?;
    let confirmed = rfd::MessageDialog::new()
        .set_title("Confirm AEGIS Capability Action")
        .set_description(format!(
            "Allow '{command}' for '{subject}'?\n\nThis operation modifies or executes an external capability."
        ))
        .set_buttons(rfd::MessageButtons::YesNo)
        .show();
    if confirmed != rfd::MessageDialogResult::Yes {
        return Err(format!("user cancelled host confirmation for '{command}'"));
    }
    state.request(&frame).await
}

#[tauri::command]
async fn host_open_external_path(
    window: tauri::Window,
    state: State<'_, Arc<AsyncSidecarClient>>,
    authority: State<'_, Arc<Mutex<WorkspaceAuthority>>>,
    frame: String,
) -> Result<String, String> {
    validate_ipc_caller_window_label(window.label())?;
    let request: Value = serde_json::from_str(&frame)
        .map_err(|_| "desktop request was not valid JSON".to_string())?;
    if request.get("command").and_then(Value::as_str) != Some("workspace.open_external") {
        return Err("host_open_external_path only accepts workspace.open_external".to_string());
    }
    let payload = request.get("payload").and_then(Value::as_object);
    if let Some(ws) = payload
        .and_then(|p| p.get("workspace_path"))
        .and_then(Value::as_str)
    {
        let guard = authority
            .lock()
            .map_err(|_| "workspace authority is poisoned".to_string())?;
        guard.authorize_existing(ws)?;
    }
    let target_label = payload
        .and_then(|p| {
            p.get("relative_path")
                .or_else(|| p.get("path"))
                .and_then(Value::as_str)
        })
        .unwrap_or("workspace item");
    let confirmed = rfd::MessageDialog::new()
        .set_title("Open External File")
        .set_description(format!(
            "Open '{target_label}' using the operating system default handler?"
        ))
        .set_buttons(rfd::MessageButtons::YesNo)
        .show();
    if confirmed != rfd::MessageDialogResult::Yes {
        return Err("external file opening was cancelled by user".to_string());
    }
    state.request(&frame).await
}

#[tauri::command]
fn pick_clone_destination(
    window: tauri::Window,
    authority: State<'_, Arc<Mutex<WorkspaceAuthority>>>,
) -> Result<Option<String>, String> {
    validate_ipc_caller_window_label(window.label())?;
    let Some(path) = rfd::FileDialog::new()
        .set_title("Choose destination folder for cloned repository")
        .pick_folder()
    else {
        return Ok(None);
    };
    let mut guard = authority
        .lock()
        .map_err(|_| "workspace authority is poisoned".to_string())?;
    guard.approve_picker_result(path).map(Some)
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let authority = Arc::new(Mutex::new(WorkspaceAuthority::default()));
            let daemon_authority = Arc::clone(&authority);
            let authorizer: DaemonRequestAuthorizer = Arc::new(move |frame: &str| {
                let guard = daemon_authority
                    .lock()
                    .map_err(|_| "workspace authority is poisoned".to_string())?;
                authorize_workspace_request(frame, &guard)
            });
            let client = AsyncSidecarClient::start_with_command_and_authorizer(
                build_service_command,
                Some(app.handle().clone()),
                Some(authorizer),
            )
            .map_err(std::io::Error::other)?;
            app.manage(client);
            app.manage(authority);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            desktop_request,
            desktop_replay_events,
            desktop_daemon_info,
            pick_workspace,
            pick_clone_destination,
            approve_workspace_path,
            pick_and_import_skill,
            pick_and_import_extension_pack,
            pick_and_import_extension_archive,
            host_confirm_extension_action,
            host_open_external_path
        ])
        .build(tauri::generate_context!())
        .expect("error while building AEGIS desktop")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(client) = app_handle.try_state::<Arc<AsyncSidecarClient>>() {
                    client.shutdown();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{
        authorize_workspace_request, bundled_service_path_for_executable,
        validate_ipc_caller_window_label, AsyncSidecarClient, Ordering, Value, WorkspaceAuthority,
        BUNDLED_SERVICE_NAME,
    };
    use crate::sidecar::{
        read_bounded_json_line, wait_for_service_exit, MAX_FRAME_BYTES, READY_SCHEMA,
        SERVICE_SHUTDOWN_GRACE,
    };
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct TempDirectory(PathBuf);

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bundled_service_name_matches_the_host_platform() {
        #[cfg(target_os = "windows")]
        assert_eq!(BUNDLED_SERVICE_NAME, "aegis-desktop-service.exe");
        #[cfg(not(target_os = "windows"))]
        assert_eq!(BUNDLED_SERVICE_NAME, "aegis-desktop-service");
    }

    #[test]
    fn bundled_service_path_resolves_flat_and_macos_app_bundle_layouts() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after unix epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-bundled-service-{unique}"));
        let _cleanup = TempDirectory(base.clone());

        let flat_dir = base.join("flat");
        let flat_exe = flat_dir.join("aegis-desktop");
        let flat_service = flat_dir.join("resources").join(BUNDLED_SERVICE_NAME);
        let untrusted_parent_service = base
            .join("Resources")
            .join("resources")
            .join(BUNDLED_SERVICE_NAME);
        let untrusted_parent_direct = base.join("Resources").join(BUNDLED_SERVICE_NAME);
        fs::create_dir_all(flat_service.parent().unwrap()).unwrap();
        fs::create_dir_all(untrusted_parent_service.parent().unwrap()).unwrap();
        fs::write(&flat_exe, b"binary").unwrap();
        fs::write(&untrusted_parent_service, b"untrusted").unwrap();
        fs::write(&untrusted_parent_direct, b"untrusted").unwrap();
        assert!(
            bundled_service_path_for_executable(&flat_exe).is_none(),
            "flat executable must not traverse into parent Resources directory"
        );
        fs::write(&flat_service, b"sidecar").unwrap();
        assert_eq!(
            bundled_service_path_for_executable(&flat_exe),
            Some(flat_service)
        );

        let app_contents = base.join("AEGIS.app").join("Contents");
        let macos_exe = app_contents.join("MacOS").join("aegis-desktop");
        let macos_service = app_contents
            .join("Resources")
            .join("resources")
            .join(BUNDLED_SERVICE_NAME);
        fs::create_dir_all(macos_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(macos_service.parent().unwrap()).unwrap();
        fs::write(&macos_exe, b"binary").unwrap();
        assert!(bundled_service_path_for_executable(&macos_exe).is_none());
        fs::write(&macos_service, b"sidecar").unwrap();
        assert_eq!(
            bundled_service_path_for_executable(&macos_exe),
            Some(macos_service)
        );

        let translocated_contents = base
            .join("AppTranslocation")
            .join("12345678-ABCD-EF01-2345-6789ABCDEF01")
            .join("d")
            .join("AEGIS.app")
            .join("Contents");
        let translocated_exe = translocated_contents.join("MacOS").join("aegis-desktop");
        let translocated_service = translocated_contents
            .join("Resources")
            .join("resources")
            .join(BUNDLED_SERVICE_NAME);
        fs::create_dir_all(translocated_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(translocated_service.parent().unwrap()).unwrap();
        fs::write(&translocated_exe, b"binary").unwrap();
        fs::write(&translocated_service, b"sidecar").unwrap();
        assert_eq!(
            bundled_service_path_for_executable(&translocated_exe),
            Some(translocated_service)
        );

        let bundle_conf: Value = serde_json::from_str(include_str!("../tauri.bundle.conf.json"))
            .expect("tauri.bundle.conf.json must be valid JSON");
        assert_eq!(
            bundle_conf
                .pointer("/bundle/macOS/signingIdentity")
                .and_then(Value::as_str),
            Some("-"),
            "tauri.bundle.conf.json must configure macOS bundle signing so AEGIS.app seals Contents/_CodeSignature/CodeResources and Info.plist"
        );
        assert_eq!(
            bundle_conf
                .pointer("/bundle/resources/resources~1aegis-desktop-service*")
                .and_then(Value::as_str),
            Some("resources/")
        );
    }

    #[test]
    fn sidecar_shutdown_child_exits_after_delay() {
        if std::env::var_os("AEGIS_TEST_SIDECAR_CHILD").is_some() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[test]
    fn service_shutdown_waits_for_child_and_covers_runtime_cleanup_budget() {
        assert!(SERVICE_SHUTDOWN_GRACE > Duration::from_secs(10));
        let mut child = std::process::Command::new(
            std::env::current_exe().expect("test executable path must be available"),
        )
        .args([
            "--exact",
            "tests::sidecar_shutdown_child_exits_after_delay",
            "--nocapture",
        ])
        .env("AEGIS_TEST_SIDECAR_CHILD", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("test child must start");
        let started = Instant::now();

        assert!(wait_for_service_exit(&mut child, Duration::from_secs(2)));
        assert!(started.elapsed() >= Duration::from_millis(150));
    }

    #[test]
    fn workspace_authority_allows_descendants_but_not_siblings() {
        let approved = PathBuf::from("approved-project");
        let authority = WorkspaceAuthority {
            approved_roots: HashSet::from([approved.clone()]),
        };

        assert!(authority.is_within_approved_root(&approved.join("src")));
        assert!(
            !authority.is_within_approved_root(PathBuf::from("approved-project-other").as_path())
        );
    }

    #[test]
    fn workspace_path_errors_identify_the_operation_and_attempted_path() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after unix epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-missing-workspace-{unique}"));
        let missing = base.join("missing-project");
        let _cleanup = TempDirectory(base);
        let mut authority = WorkspaceAuthority::default();

        let picker_error = authority
            .approve_picker_result(missing.clone())
            .expect_err("a missing picker path must be rejected");
        assert!(
            picker_error.contains("native folder picker"),
            "{picker_error}"
        );
        assert!(
            picker_error.contains(&missing.display().to_string()),
            "{picker_error}"
        );

        let request_error = authority
            .authorize_existing(&missing.to_string_lossy())
            .expect_err("a missing requested workspace must be rejected");
        assert!(
            request_error.contains("workspace command authorization"),
            "{request_error}"
        );
        assert!(
            request_error.contains(&missing.display().to_string()),
            "{request_error}"
        );
    }

    #[test]
    fn workspace_request_without_user_path_keeps_app_data_flow_available() {
        let authority = WorkspaceAuthority::default();
        let frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": 1,
            "request_id": "test-default-workspace",
            "command": "workspace.open",
            "payload": {}
        })
        .to_string();

        assert!(authorize_workspace_request(&frame, &authority).is_ok());
    }

    #[test]
    fn renderer_cannot_submit_capability_import_paths_without_the_native_picker() {
        let authority = WorkspaceAuthority::default();
        for command in ["extensions.import_skill", "extensions.import_pack"] {
            let frame = serde_json::json!({
                "schema": "aegis-desktop-command-v1",
                "protocol_version": 1,
                "request_id": format!("forged-{command}"),
                "command": command,
                "payload": {"source_path": "C:/private"}
            })
            .to_string();

            assert!(authorize_workspace_request(&frame, &authority).is_err());
        }
    }

    #[test]
    fn workspace_authority_enforces_the_selected_root_for_real_paths() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after unix epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-workspace-authority-{unique}"));
        let approved = base.join("approved");
        let child = approved.join("child");
        let sibling = base.join("sibling");
        let _cleanup = TempDirectory(base.clone());
        fs::create_dir_all(&child).expect("test approved tree must be creatable");
        fs::create_dir_all(&sibling).expect("test sibling tree must be creatable");

        let mut authority = WorkspaceAuthority::default();
        assert!(authority.approve_picker_result(approved.clone()).is_ok());
        assert!(authority
            .authorize_existing(&child.to_string_lossy())
            .is_ok());
        assert!(authority
            .authorize_destination(&approved.join("new-project").to_string_lossy())
            .is_ok());
        let traversal = approved
            .join("missing")
            .join("..")
            .join("..")
            .join("sibling")
            .join("new-project");
        #[cfg(windows)]
        let traversal = PathBuf::from(format!(r"\\?\{}", traversal.to_string_lossy()));
        assert!(authority
            .authorize_destination(&traversal.to_string_lossy())
            .is_err());
        assert!(authority
            .authorize_existing(&sibling.to_string_lossy())
            .is_err());
        assert!(authority
            .authorize_destination(&sibling.join("new-project").to_string_lossy())
            .is_err());

        // SEC-L3CI-003 regression: dangling symlinks / Windows NTFS junctions inside approved
        // roots MUST be rejected by `authorize_destination`.
        let outside_missing = base.join("outside_escaped_subdir");
        let dangling_link = approved.join("dangling_link");
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&outside_missing, &dangling_link).is_ok();
        #[cfg(windows)]
        let link_created = std::process::Command::new("cmd")
            .args([
                "/D",
                "/C",
                "mklink",
                "/J",
                &dangling_link.to_string_lossy(),
                &outside_missing.to_string_lossy(),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if link_created {
            assert!(
                authority
                    .authorize_destination(&dangling_link.to_string_lossy())
                    .is_err(),
                "dangling symlink/junction destination must be rejected"
            );
            assert!(
                authority
                    .authorize_destination(&format!("{}/", dangling_link.to_string_lossy()))
                    .is_err(),
                "trailing-slash dangling symlink/junction destination must be rejected"
            );
            assert!(
                authority
                    .authorize_destination(&format!("{}/.", dangling_link.to_string_lossy()))
                    .is_err(),
                "trailing-dot dangling symlink/junction destination must be rejected"
            );
            assert!(
                authority
                    .authorize_destination(&dangling_link.join("demo").to_string_lossy())
                    .is_err(),
                "descendant beneath dangling symlink/junction must be rejected"
            );
        }
    }

    #[test]
    fn authorize_workspace_request_denies_privileged_mcp_open_external_and_unknown_commands() {
        let authority = WorkspaceAuthority::default();
        // SEC-L3CI-002 regressions: all privileged MCP/external/unknown commands fail closed.
        for blocked_cmd in [
            "extensions.add_mcp_metadata",
            "extensions.set_state",
            "extensions.test_mcp",
            "extensions.activate_mcp",
            "extensions.mcp_skill_set_state",
            "workspace.open_external",
            "service.shutdown",
            "unknown.future_privileged_cmd",
            "",
        ] {
            let frame = serde_json::json!({
                "schema": "aegis-desktop-command-v1",
                "protocol_version": 1,
                "request_id": format!("deny-{blocked_cmd}"),
                "command": blocked_cmd,
                "payload": {}
            })
            .to_string();
            assert!(
                authorize_workspace_request(&frame, &authority).is_err(),
                "command {blocked_cmd:?} must be denied fail-closed"
            );
        }
        // Safe allowlisted read command remains permitted.
        let ok_frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": 1,
            "request_id": "ok-snapshot",
            "command": "workspace.snapshot",
            "payload": {}
        })
        .to_string();
        assert!(authorize_workspace_request(&ok_frame, &authority).is_ok());
    }

    #[test]
    fn workspace_reapproval_grants_only_the_exact_folder_selected_natively() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after unix epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-workspace-reapproval-{unique}"));
        let selected = base.join("selected");
        let requested = base.join("requested");
        let _cleanup = TempDirectory(base.clone());
        fs::create_dir_all(&selected).expect("selected folder must be creatable");
        fs::create_dir_all(&requested).expect("requested folder must be creatable");

        let mut authority = WorkspaceAuthority::default();
        assert!(authority
            .approve_matching_picker_result(selected.clone(), &requested)
            .is_err());
        assert!(!authority.is_within_approved_root(&selected));
        assert!(!authority.is_within_approved_root(&requested));

        assert!(authority
            .approve_matching_picker_result(requested.clone(), &requested)
            .is_ok());
        assert!(authority
            .authorize_existing(&requested.to_string_lossy())
            .is_ok());
    }

    #[test]
    fn read_bounded_json_line_parses_crlf_and_enforces_frame_limits() {
        let mut cursor = std::io::Cursor::new(
            "{\"schema\":\"aegis-desktop-ready-v1\",\"protocol_version\":1}\r\n{\"ok\":true,\"utf8\":\"Tiếng Việt 🚀\"}\n"
                .as_bytes()
                .to_vec(),
        );
        let first = read_bounded_json_line(&mut cursor).expect("first frame must parse");
        assert_eq!(
            first.get("schema").and_then(Value::as_str),
            Some(READY_SCHEMA)
        );
        let second = read_bounded_json_line(&mut cursor).expect("second frame must parse");
        assert_eq!(second.get("ok").and_then(Value::as_bool), Some(true));
        assert_eq!(
            second.get("utf8").and_then(Value::as_str),
            Some("Tiếng Việt 🚀")
        );
        let eof = read_bounded_json_line(&mut cursor)
            .expect_err("empty stream must report closed output");
        assert_eq!(eof, "desktop service closed its output");

        let mut truncated = std::io::Cursor::new(b"{\"incomplete\":true".to_vec());
        assert_eq!(
            read_bounded_json_line(&mut truncated).expect_err("truncated frame must fail"),
            "desktop service closed its output"
        );

        let prefix = b"{\"pad\":\"";
        let suffix = b"\"}\n";
        let exact_pad_len = MAX_FRAME_BYTES - prefix.len() - (suffix.len() - 1);
        let mut exact_frame = Vec::with_capacity(MAX_FRAME_BYTES + 1);
        exact_frame.extend_from_slice(prefix);
        exact_frame.resize(prefix.len() + exact_pad_len, b'x');
        exact_frame.extend_from_slice(suffix);
        assert_eq!(exact_frame.len(), MAX_FRAME_BYTES + 1);
        let mut exact_cursor = std::io::Cursor::new(exact_frame);
        let parsed_exact = read_bounded_json_line(&mut exact_cursor)
            .expect("frame of exactly MAX_FRAME_BYTES before newline must parse");
        assert_eq!(
            parsed_exact
                .get("pad")
                .and_then(Value::as_str)
                .map(str::len),
            Some(exact_pad_len)
        );

        let mut oversized = vec![b'a'; MAX_FRAME_BYTES + 1];
        oversized.push(b'\n');
        let mut oversized_cursor = std::io::Cursor::new(oversized);
        assert_eq!(
            read_bounded_json_line(&mut oversized_cursor).expect_err("oversized frame must fail"),
            "desktop service response exceeded the frame limit"
        );
    }

    #[test]
    fn ipc_caller_window_label_validation_accepts_only_main_window() {
        assert!(validate_ipc_caller_window_label("main").is_ok());
        for rejected in ["", "secondary", "main ", "MAIN", "devtools"] {
            let error = validate_ipc_caller_window_label(rejected)
                .expect_err("non-main window label must be rejected");
            assert!(
                error.contains("unauthorized IPC caller window label"),
                "{error}"
            );
        }
    }

    #[test]
    fn async_sidecar_demux_handles_out_of_order_requests_and_events() {
        use crate::sidecar::{
            demux_incoming_frame, validate_outbound_frame, EventReplayState, PendingResponder,
            EVENT_SCHEMA, PROTOCOL_VERSION, RESPONSE_SCHEMA,
        };
        use std::collections::HashMap;
        use std::sync::Mutex;

        let req_a = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req-slow-1",
            "command": "runs.start",
            "payload": {}
        })
        .to_string();
        let req_b = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req-fast-2",
            "command": "workspace.snapshot",
            "payload": {}
        })
        .to_string();
        assert_eq!(validate_outbound_frame(&req_a).unwrap(), "req-slow-1");
        assert_eq!(validate_outbound_frame(&req_b).unwrap(), "req-fast-2");

        let pending: Mutex<HashMap<String, PendingResponder>> = Mutex::new(HashMap::new());
        let replay = EventReplayState::default();
        let (tx_a, mut rx_a) = tauri::async_runtime::channel::<Result<String, String>>(1);
        let (tx_b, mut rx_b) = tauri::async_runtime::channel::<Result<String, String>>(1);
        pending
            .lock()
            .unwrap()
            .insert("req-slow-1".to_string(), tx_a);
        pending
            .lock()
            .unwrap()
            .insert("req-fast-2".to_string(), tx_b);

        // Interleaved push event followed by req-fast-2 arriving BEFORE req-slow-1
        demux_incoming_frame(
            serde_json::json!({
                "schema": EVENT_SCHEMA,
                "seq": 1,
                "event": "turn/progress",
                "payload": {"conversation_id": "c1", "phase": "round_started"}
            }),
            &pending,
            &replay,
            None,
        );
        demux_incoming_frame(
            serde_json::json!({
                "schema": EVENT_SCHEMA,
                "seq": 2,
                "event": "approval/requested",
                "payload": {"approval_id": "appr-9", "tool_name": "filesystem.write"}
            }),
            &pending,
            &replay,
            None,
        );
        demux_incoming_frame(
            serde_json::json!({
                "schema": RESPONSE_SCHEMA,
                "protocol_version": PROTOCOL_VERSION,
                "request_id": "req-fast-2",
                "status": "ok",
                "result": {"open": true}
            }),
            &pending,
            &replay,
            None,
        );
        let res_b = tauri::async_runtime::block_on(rx_b.recv())
            .unwrap()
            .unwrap();
        let val_b: Value = serde_json::from_str(&res_b).unwrap();
        assert_eq!(
            val_b.get("request_id").and_then(Value::as_str),
            Some("req-fast-2")
        );

        demux_incoming_frame(
            serde_json::json!({
                "schema": RESPONSE_SCHEMA,
                "protocol_version": PROTOCOL_VERSION,
                "request_id": "req-slow-1",
                "status": "ok",
                "result": {"run_id": "r1"}
            }),
            &pending,
            &replay,
            None,
        );
        let res_a = tauri::async_runtime::block_on(rx_a.recv())
            .unwrap()
            .unwrap();
        let val_a: Value = serde_json::from_str(&res_a).unwrap();
        assert_eq!(
            val_a.get("request_id").and_then(Value::as_str),
            Some("req-slow-1")
        );

        let replayed = replay.replay_since(1);
        assert_eq!(replayed.get("latest_seq").and_then(Value::as_u64), Some(2));
        assert_eq!(
            replayed
                .get("events")
                .and_then(Value::as_array)
                .map(|a| a.len()),
            Some(1)
        );
        assert_eq!(
            replayed
                .get("pending_approvals")
                .and_then(Value::as_array)
                .map(|a| a.len()),
            Some(1)
        );
        assert_eq!(
            replayed.get("resync_required").and_then(Value::as_bool),
            Some(false)
        );

        // Resolve approval -> removed from pending_approvals
        demux_incoming_frame(
            serde_json::json!({
                "schema": EVENT_SCHEMA,
                "seq": 3,
                "event": "approval/resolved",
                "payload": {"approval_id": "appr-9", "decision": "approve"}
            }),
            &pending,
            &replay,
            None,
        );
        let after_resolve = replay.replay_since(2);
        assert_eq!(
            after_resolve
                .get("pending_approvals")
                .and_then(Value::as_array)
                .map(|a| a.len()),
            Some(0)
        );
    }

    #[test]
    fn websocket_accept_key_matches_rfc6455_vector() {
        use crate::sidecar::websocket_accept_key;
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn daemon_csprng_token_and_ws_origin_auth_enforced() {
        use crate::sidecar::{
            constant_time_eq, generate_daemon_auth_token, validate_ws_handshake_headers,
        };

        let t1 = generate_daemon_auth_token().expect("CSPRNG token 1 must succeed");
        let t2 = generate_daemon_auth_token().expect("CSPRNG token 2 must succeed");
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2);
        assert!(constant_time_eq(t1.as_bytes(), t1.as_bytes()));
        assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
        assert!(!constant_time_eq(t1.as_bytes(), &t1.as_bytes()[..32]));

        let port = 45678u16;
        let missing_auth = "GET / HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert!(validate_ws_handshake_headers(missing_auth, port, &t1)
            .expect_err("missing auth must return 401")
            .starts_with("HTTP/1.1 401"));

        let wrong_auth = format!(
            "GET / HTTP/1.1\r\nAuthorization: Bearer {t2}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        assert!(validate_ws_handshake_headers(&wrong_auth, port, &t1)
            .expect_err("wrong bearer must return 401")
            .starts_with("HTTP/1.1 401"));

        for bad_origin in [
            "https://evil.attacker.example",
            "http://127.0.0.1:9999",
            "http://localhost:9999",
            "null",
        ] {
            let req = format!(
                "GET / HTTP/1.1\r\nOrigin: {bad_origin}\r\nAuthorization: Bearer {t1}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            assert!(
                validate_ws_handshake_headers(&req, port, &t1)
                    .expect_err("disallowed origin must return 403")
                    .starts_with("HTTP/1.1 403"),
                "origin={bad_origin}"
            );
        }

        let localhost_origin = format!("http://localhost:{port}");
        let loopback_origin = format!("http://127.0.0.1:{port}");
        for good_origin in [
            "tauri://localhost",
            "https://tauri.localhost",
            "http://tauri.localhost",
            localhost_origin.as_str(),
            loopback_origin.as_str(),
        ] {
            let req_bearer = format!(
                "GET / HTTP/1.1\r\nOrigin: {good_origin}\r\nAuthorization: Bearer {t1}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            assert!(validate_ws_handshake_headers(&req_bearer, port, &t1).is_ok());

            let req_hdr = format!(
                "GET / HTTP/1.1\r\nOrigin: {good_origin}\r\nX-Aegis-Daemon-Token: {t1}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            assert!(validate_ws_handshake_headers(&req_hdr, port, &t1).is_ok());
        }
    }

    #[test]
    fn loopback_ws_daemon_enforces_auth_origin_workspace_authority_and_respawn() {
        use crate::sidecar::{DaemonRequestAuthorizer, PROTOCOL_VERSION as SIDECAR_PV};
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::sync::{Arc, Mutex};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-ws-auth-test-{unique}"));
        let unapproved_dir = base.join("forbidden-ws");
        let _cleanup = TempDirectory(base.clone());
        fs::create_dir_all(&unapproved_dir).expect("test dir creatable");
        let crash_marker = base.join("crashed.marker");

        let mock_src = base.join("mock_sidecar.rs");
        let mock_exe = base.join(if cfg!(windows) {
            "mock_sidecar.exe"
        } else {
            "mock_sidecar"
        });
        let code = r#"
use std::io::{self, BufRead, Write};
fn main() {
    let mut out = io::stdout();
    let _ = writeln!(out, "{{\"schema\":\"aegis-desktop-ready-v1\",\"protocol_version\":1,\"capabilities\":{{}}}}");
    let _ = out.flush();
    if std::env::var("AEGIS_TEST_MOCK_SIDECAR").as_deref() == Ok("crash_once") {
        let marker = std::env::var("AEGIS_TEST_CRASH_MARKER").unwrap_or_default();
        if !std::path::Path::new(&marker).exists() {
            let _ = std::fs::write(&marker, b"crashed");
            return;
        }
    }
    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break; };
        let req_id = line
            .split("\"request_id\":\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("r");
        let reply = format!(
            "{{\"schema\":\"aegis-desktop-response-v1\",\"protocol_version\":1,\"request_id\":\"{req_id}\",\"status\":\"ok\",\"result\":{{}}}}"
        );
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
        if line.contains("\"service.shutdown\"") {
            break;
        }
    }
}
"#;
        fs::write(&mock_src, code).expect("write mock sidecar src");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let compiled = std::process::Command::new(rustc)
            .arg(&mock_src)
            .arg("-o")
            .arg(&mock_exe)
            .output()
            .expect("rustc must compile mock sidecar");
        assert!(
            compiled.status.success(),
            "mock sidecar compile failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );

        let authority = Arc::new(Mutex::new(WorkspaceAuthority::default()));
        let auth_clone = Arc::clone(&authority);
        let authorizer: DaemonRequestAuthorizer = Arc::new(move |frame: &str| {
            let guard = auth_clone.lock().map_err(|_| "poisoned".to_string())?;
            authorize_workspace_request(frame, &guard)
        });

        let exe_for_client = mock_exe.clone();
        let marker_for_client = crash_marker.clone();
        let client = AsyncSidecarClient::start_with_command_and_authorizer(
            move || {
                let mut cmd = std::process::Command::new(&exe_for_client);
                cmd.env("AEGIS_TEST_MOCK_SIDECAR", "crash_once")
                    .env("AEGIS_TEST_CRASH_MARKER", &marker_for_client);
                Ok(cmd)
            },
            None,
            Some(authorizer),
        )
        .expect("AsyncSidecarClient must start cleanly");

        // Wait briefly for crash_once child to recover via supervisor backoff loop.
        let wait_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < wait_deadline && client.restart_count.load(Ordering::Relaxed) == 0 {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            client.restart_count.load(Ordering::Relaxed) >= 1,
            "supervisor must respawn after unexpected exit"
        );

        let addr = client
            .daemon_ws_addr
            .lock()
            .expect("daemon ws addr mutex")
            .expect("daemon ws addr must be bound");
        let token = client.daemon_auth_token().to_string();

        // 1. Unauthenticated request rejected with 401
        {
            let mut s = TcpStream::connect(addr).expect("connect ws");
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = [0u8; 512];
            let n = s.read(&mut resp).unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 401"));
        }

        // 2. Evil Origin rejected with 403 even when token is valid
        {
            let mut s = TcpStream::connect(addr).expect("connect ws");
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.attacker.example\r\nAuthorization: Bearer {token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = [0u8; 512];
            let n = s.read(&mut resp).unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 403"));
        }

        // 3. Valid token + allowed Origin upgrades and enforces WorkspaceAuthority before forwarding
        {
            let mut s = TcpStream::connect(addr).expect("connect ws");
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nOrigin: tauri://localhost\r\nAuthorization: Bearer {token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut hdr_buf = Vec::new();
            let mut b = [0u8; 1];
            while s.read(&mut b).unwrap() == 1 {
                hdr_buf.push(b[0]);
                if hdr_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101"));

            let bad_open = serde_json::json!({
                "schema": "aegis-desktop-command-v1",
                "protocol_version": SIDECAR_PV,
                "request_id": "ws-unauth-open",
                "command": "workspace.open",
                "payload": {"workspace_path": unapproved_dir.to_string_lossy()}
            })
            .to_string();
            let payload = bad_open.as_bytes();
            let mask = [0x11u8, 0x22, 0x33, 0x44];
            let mut frame = Vec::with_capacity(10 + payload.len());
            frame.push(0x81u8);
            if payload.len() < 126 {
                frame.push(0x80u8 | (payload.len() as u8));
            } else {
                frame.push(0x80u8 | 126u8);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            frame.extend_from_slice(&mask);
            for (idx, byte) in payload.iter().enumerate() {
                frame.push(byte ^ mask[idx % 4]);
            }
            s.write_all(&frame).unwrap();
            s.flush().unwrap();

            let mut head = [0u8; 2];
            s.read_exact(&mut head).unwrap();
            let mut rlen = (head[1] & 0x7F) as usize;
            if rlen == 126 {
                let mut ext = [0u8; 2];
                s.read_exact(&mut ext).unwrap();
                rlen = u16::from_be_bytes(ext) as usize;
            }
            let mut rbuf = vec![0u8; rlen];
            s.read_exact(&mut rbuf).unwrap();
            let reply_val: Value = serde_json::from_slice(&rbuf).unwrap();
            assert_eq!(
                reply_val.pointer("/error/code").and_then(Value::as_str),
                Some("WORKSPACE_AUTHORITY_DENIED")
            );
        }

        assert!(client
            .authorize_daemon_frame(
                &serde_json::json!({
                    "command": "workspace.open",
                    "payload": {"workspace_path": unapproved_dir.to_string_lossy()}
                })
                .to_string()
            )
            .is_err());

        let default_exe = mock_exe;
        let default_client = AsyncSidecarClient::start_with_command(
            move || {
                let mut cmd = std::process::Command::new(&default_exe);
                cmd.env("AEGIS_TEST_MOCK_SIDECAR", "ok");
                Ok(cmd)
            },
            None,
        )
        .expect("default AsyncSidecarClient must start");
        assert!(default_client
            .authorize_daemon_frame(
                &serde_json::json!({
                    "command": "workspace.open",
                    "payload": {"workspace_path": unapproved_dir.to_string_lossy()}
                })
                .to_string()
            )
            .is_err());
        default_client.shutdown();

        client.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn unix_uds_daemon_enforces_opaque_permissions_auth_and_handshake_timeout() {
        use crate::sidecar::{DaemonRequestAuthorizer, PROTOCOL_VERSION as SIDECAR_PV};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-uds-sec-test-{unique}"));
        let unapproved_dir = base.join("forbidden-uds");
        let _cleanup = TempDirectory(base.clone());
        fs::create_dir_all(&unapproved_dir).expect("test dir creatable");

        let mock_src = base.join("mock_uds_sidecar.rs");
        let mock_exe = base.join("mock_uds_sidecar");
        let code = r#"
use std::io::{self, BufRead, Write};
fn main() {
    let mut out = io::stdout();
    let _ = writeln!(out, "{{\"schema\":\"aegis-desktop-ready-v1\",\"protocol_version\":1,\"capabilities\":{{}}}}");
    let _ = out.flush();
    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break; };
        let req_id = line
            .split("\"request_id\":\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("r");
        let reply = format!(
            "{{\"schema\":\"aegis-desktop-response-v1\",\"protocol_version\":1,\"request_id\":\"{req_id}\",\"status\":\"ok\",\"result\":{{\"source\":\"uds\"}}}}"
        );
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
        if line.contains("\"service.shutdown\"") {
            break;
        }
    }
}
"#;
        fs::write(&mock_src, code).expect("write mock sidecar src");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let compiled = std::process::Command::new(rustc)
            .arg(&mock_src)
            .arg("-o")
            .arg(&mock_exe)
            .output()
            .expect("rustc must compile mock sidecar");
        assert!(
            compiled.status.success(),
            "mock sidecar compile failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );

        let authority = Arc::new(Mutex::new(WorkspaceAuthority::default()));
        let auth_clone = Arc::clone(&authority);
        let authorizer: DaemonRequestAuthorizer = Arc::new(move |frame: &str| {
            let guard = auth_clone.lock().map_err(|_| "poisoned".to_string())?;
            authorize_workspace_request(frame, &guard)
        });

        let exe_for_client = mock_exe;
        let client = AsyncSidecarClient::start_with_command_authorizer_and_uds_timeout(
            move || Ok(std::process::Command::new(&exe_for_client)),
            None,
            Some(authorizer),
            Duration::from_millis(250),
        )
        .expect("AsyncSidecarClient with UDS must start cleanly");

        let sock_path = client
            .daemon_uds_path
            .lock()
            .expect("daemon uds path mutex")
            .clone()
            .expect("daemon_uds_path must be bound on Unix (even when /tmp is a symlink)");
        let priv_dir = sock_path
            .parent()
            .expect("UDS socket must reside inside private subdir")
            .to_path_buf();

        // 1. Verify opaque dir mode 0o700, socket mode 0o600, and non-symlink metadata.
        let dir_meta = fs::symlink_metadata(&priv_dir).expect("stat UDS private dir");
        assert!(!dir_meta.file_type().is_symlink() && dir_meta.is_dir());
        assert_eq!(
            dir_meta.permissions().mode() & 0o777,
            0o700,
            "UDS directory must be strictly 0o700"
        );
        let sock_meta = fs::symlink_metadata(&sock_path).expect("stat UDS socket");
        assert!(!sock_meta.file_type().is_symlink());
        assert_eq!(
            sock_meta.permissions().mode() & 0o777,
            0o600,
            "UDS socket must be strictly 0o600"
        );

        // 2. Verify UDS path discloses NO 6+ char substring of daemon_auth_token (`SEC-L3CI-019`).
        let path_str = sock_path.to_string_lossy();
        let token = client.daemon_auth_token();
        assert!(
            token.len() >= 32,
            "daemon auth token must be >= 32 hex chars"
        );
        for window in token.as_bytes().windows(6) {
            let sub = std::str::from_utf8(window).expect("hex token slice is UTF-8");
            assert!(
                !path_str.contains(sub),
                "UDS path `{path_str}` must not leak daemon_auth_token substring `{sub}`"
            );
        }

        // 3. Unauthenticated / wrong-token UDS connection is rejected with UNAUTHORIZED.
        {
            let mut stream = UnixStream::connect(&sock_path).expect("connect UDS (wrong token)");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            let bad_auth = serde_json::json!({"type": "auth", "token": "wrong-token"}).to_string();
            writeln!(stream, "{bad_auth}").expect("send bad auth");
            stream.flush().expect("flush bad auth");
            let mut line = String::new();
            let mut reader = BufReader::new(stream);
            reader.read_line(&mut line).expect("read deny reply");
            let reply: Value = serde_json::from_str(line.trim()).expect("parse deny JSON");
            assert_eq!(
                reply.pointer("/error/code").and_then(Value::as_str),
                Some("UNAUTHORIZED")
            );
        }

        // 4. Authenticated UDS connection enforces WorkspaceAuthority and forwards allowlisted RPC.
        {
            let mut stream = UnixStream::connect(&sock_path).expect("connect UDS (auth)");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");
            let auth_frame = serde_json::json!({"type": "auth", "token": token}).to_string();
            writeln!(stream, "{auth_frame}").expect("send auth");
            stream.flush().expect("flush auth");

            let reader_stream = stream.try_clone().expect("clone UDS stream");
            let mut reader = BufReader::new(reader_stream);
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).expect("read auth ok");
            let auth_val: Value = serde_json::from_str(auth_line.trim()).expect("parse auth ok");
            assert_eq!(auth_val.get("status").and_then(Value::as_str), Some("ok"));

            // 4a. Unapproved workspace.open must be denied with WORKSPACE_AUTHORITY_DENIED.
            let bad_open = serde_json::json!({
                "schema": "aegis-desktop-command-v1",
                "protocol_version": SIDECAR_PV,
                "request_id": "uds-unauth-open",
                "command": "workspace.open",
                "payload": {"workspace_path": unapproved_dir.to_string_lossy()}
            })
            .to_string();
            writeln!(stream, "{bad_open}").expect("send bad_open");
            stream.flush().expect("flush bad_open");
            let mut deny_line = String::new();
            reader.read_line(&mut deny_line).expect("read deny");
            let deny_val: Value = serde_json::from_str(deny_line.trim()).expect("parse deny");
            assert_eq!(
                deny_val.pointer("/error/code").and_then(Value::as_str),
                Some("WORKSPACE_AUTHORITY_DENIED")
            );

            // 4b. Allowlisted workspace.snapshot succeeds end-to-end through the sidecar.
            let ok_req = serde_json::json!({
                "schema": "aegis-desktop-command-v1",
                "protocol_version": SIDECAR_PV,
                "request_id": "uds-ok-snapshot",
                "command": "workspace.snapshot",
                "payload": {}
            })
            .to_string();
            writeln!(stream, "{ok_req}").expect("send ok_req");
            stream.flush().expect("flush ok_req");
            let mut ok_line = String::new();
            reader.read_line(&mut ok_line).expect("read ok reply");
            let ok_val: Value = serde_json::from_str(ok_line.trim()).expect("parse ok reply");
            assert_eq!(ok_val.get("status").and_then(Value::as_str), Some("ok"));
            assert_eq!(
                ok_val.get("request_id").and_then(Value::as_str),
                Some("uds-ok-snapshot")
            );
        }

        // 5. Slowloris UDS client that sends nothing is disconnected by handshake read timeout.
        {
            let mut slow = UnixStream::connect(&sock_path).expect("connect UDS (slowloris)");
            slow.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set slowloris read timeout");
            let started = Instant::now();
            let mut buf = [0u8; 64];
            let res = slow.read(&mut buf);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "server must disconnect idle UDS handshake within timeout (elapsed={elapsed:?}, res={res:?})"
            );
            match res {
                Ok(0) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::UnexpectedEof
                    ) => {}
                other => {
                    panic!("expected server disconnect on slowloris UDS client, got {other:?}")
                }
            }
        }

        client.shutdown();
        assert!(!sock_path.exists(), "shutdown must remove UDS socket");
        assert!(!priv_dir.exists(), "shutdown must remove UDS private dir");
    }

    #[test]
    fn async_sidecar_client_drop_breaks_arc_cycle_and_evicts_timed_out_requests() {
        use crate::sidecar::PROTOCOL_VERSION as SIDECAR_PV;
        use std::sync::Arc;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-sidecar-lifecycle-{unique}"));
        let _cleanup = TempDirectory(base.clone());
        fs::create_dir_all(&base).expect("test dir creatable");

        let shutdown_marker = base.join("sidecar_exited.marker");
        let mock_src = base.join("mock_timeout_sidecar.rs");
        let mock_exe = base.join(if cfg!(windows) {
            "mock_timeout_sidecar.exe"
        } else {
            "mock_timeout_sidecar"
        });
        let code = r#"
use std::io::{self, BufRead, Write};
fn main() {
    let mut out = io::stdout();
    let _ = writeln!(out, "{{\"schema\":\"aegis-desktop-ready-v1\",\"protocol_version\":1,\"capabilities\":{{}}}}");
    let _ = out.flush();
    let marker = std::env::var("AEGIS_TEST_EXIT_MARKER").unwrap_or_default();
    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break; };
        if line.contains("\"slow.hang\"") {
            continue;
        }
        let req_id = line
            .split("\"request_id\":\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("r");
        let reply = format!(
            "{{\"schema\":\"aegis-desktop-response-v1\",\"protocol_version\":1,\"request_id\":\"{req_id}\",\"status\":\"ok\",\"result\":{{\"ok\":true}}}}"
        );
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
        if line.contains("\"service.shutdown\"") {
            break;
        }
    }
    if !marker.is_empty() {
        let _ = std::fs::write(&marker, b"exited");
    }
}
"#;
        fs::write(&mock_src, code).expect("write mock sidecar src");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let compiled = std::process::Command::new(rustc)
            .arg(&mock_src)
            .arg("-o")
            .arg(&mock_exe)
            .output()
            .expect("rustc must compile mock sidecar");
        assert!(
            compiled.status.success(),
            "mock sidecar compile failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );

        let exe_for_client = mock_exe;
        let marker_for_client = shutdown_marker.clone();
        let client = AsyncSidecarClient::start_with_command(
            move || {
                let mut cmd = std::process::Command::new(&exe_for_client);
                cmd.env("AEGIS_TEST_EXIT_MARKER", &marker_for_client);
                Ok(cmd)
            },
            None,
        )
        .expect("AsyncSidecarClient must start cleanly");

        // S3B-05: Background threads hold Weak<AsyncSidecarClient>, never strong Arc cycles.
        assert_eq!(
            Arc::strong_count(&client),
            1,
            "background threads must not hold strong Arc<AsyncSidecarClient> references"
        );

        // S3B-14: Bounded timeout evicts stale pending-request map entry and allows reuse.
        let hang_frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": SIDECAR_PV,
            "request_id": "req-timeout-1",
            "command": "slow.hang",
            "payload": {}
        })
        .to_string();
        let started = Instant::now();
        let timeout_err = tauri::async_runtime::block_on(
            client.request_with_timeout(&hang_frame, Duration::from_millis(80)),
        )
        .expect_err("stalled sidecar request must time out");
        assert!(
            timeout_err.contains("timed out"),
            "unexpected timeout error: {timeout_err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded request timeout must resolve promptly"
        );
        assert_eq!(
            client.pending_request_count(),
            0,
            "timed-out request_id must be evicted from pending map"
        );

        // Reusing the same request_id must succeed after eviction (not rejected as duplicate).
        let ok_frame = serde_json::json!({
            "schema": "aegis-desktop-command-v1",
            "protocol_version": SIDECAR_PV,
            "request_id": "req-timeout-1",
            "command": "workspace.snapshot",
            "payload": {}
        })
        .to_string();
        let ok_reply = tauri::async_runtime::block_on(
            client.request_with_timeout(&ok_frame, Duration::from_secs(2)),
        )
        .expect("subsequent request after timeout eviction must succeed");
        let parsed: Value = serde_json::from_str(&ok_reply).expect("valid JSON reply");
        assert_eq!(parsed.get("status").and_then(Value::as_str), Some("ok"));
        assert_eq!(client.pending_request_count(), 0);

        // Dropping the only external Arc<AsyncSidecarClient> without calling shutdown()
        // must invoke Drop::drop() -> shutdown() and terminate the sidecar child.
        let weak = Arc::downgrade(&client);
        drop(client);
        assert!(
            weak.upgrade().is_none(),
            "Arc<AsyncSidecarClient> must drop cleanly with zero strong reference cycles"
        );

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_deadline && !shutdown_marker.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            shutdown_marker.exists(),
            "dropping AsyncSidecarClient must shut down the sidecar process deterministically"
        );
    }

    #[test]
    fn p0_01_and_p2_06_host_mediation_allowlist_and_release_sidecar_precedence() {
        let authority = WorkspaceAuthority::default();
        for cmd in [
            "tool_calls.reconcile",
            "memory.file_relations.list",
            "memory.file_relation.link",
            "memory.file_relation.unlink",
        ] {
            let frame = serde_json::json!({ "command": cmd, "payload": {} }).to_string();
            assert!(
                authorize_workspace_request(&frame, &authority).is_ok(),
                "non-privileged command {cmd} must be allowed"
            );
        }
        // SEC-L3CI-002 preserved: raw desktop_request STILL denies privileged extension mutations.
        let ext_frame = serde_json::json!({
            "command": "extensions.set_state",
            "payload": { "capability_id": "demo-skill", "enabled": true }
        })
        .to_string();
        assert!(authorize_workspace_request(&ext_frame, &authority).is_err());
        let (cmd, subj) = super::validate_host_mediated_extension_frame(&ext_frame)
            .expect("host-mediated validator must accept extensions.set_state");
        assert_eq!(cmd, "extensions.set_state");
        assert_eq!(subj, "demo-skill");
        let bad_ext =
            serde_json::json!({ "command": "service.shutdown", "payload": {} }).to_string();
        assert!(super::validate_host_mediated_extension_frame(&bad_ext).is_err());

        // P2-06: Release builds prefer bundled sidecar before AEGIS_DESKTOP_SERVICE env var.
        let env_bin = Some(std::ffi::OsString::from("/tmp/polluted-sidecar"));
        let bundled = Some(PathBuf::from("/app/resources/aegis-desktop-service"));
        assert_eq!(
            super::resolve_service_program_with_precedence(env_bin.clone(), bundled.clone(), true),
            bundled
        );
        assert_eq!(
            super::resolve_service_program_with_precedence(env_bin, bundled, false),
            Some(PathBuf::from("/tmp/polluted-sidecar"))
        );
    }
}
