use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("code violates sandbox policy: {0}")]
    Policy(String),
    #[error("invalid state key")]
    InvalidStateKey,
    #[error("state io failed: {0}")]
    StateIo(String),
    #[error("serialization failed: {0}")]
    Serde(String),
    #[error("execution backend failed: {0}")]
    Backend(String),
    #[error("sandbox code was not executed: {0}")]
    ExecutionUnsupported(String),
    #[error("sandbox execution timed out after {0}ms")]
    Timeout(u64),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub timeout_ms: u64,
    pub memory_bytes: u64,
    pub max_stdout_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub allowed_imports: BTreeSet<String>,
    pub blocked_tokens: BTreeSet<String>,
    pub limits: ResourceLimits,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    pub code: String,
    pub entrypoint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub accepted: bool,
    pub code_executed: bool,
    pub stdout: String,
    pub stderr: String,
    pub report_hash: [u8; 32],
}

pub trait SandboxBackend {
    fn execute(
        &self,
        request: &ExecutionRequest,
        policy: &SandboxPolicy,
        state_root: &Path,
    ) -> Result<ExecutionReport, SandboxError>;
}

#[derive(Clone, Debug)]
pub struct PolicyOnlyBackend;

#[derive(Clone, Debug)]
pub struct SandboxRuntime<B> {
    policy: SandboxPolicy,
    state: SandboxStateStore,
    backend: B,
}

#[derive(Clone, Debug)]
pub struct SandboxStateStore {
    root: PathBuf,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 5_000,
            memory_bytes: 256 * 1024 * 1024,
            max_stdout_bytes: 256 * 1024,
        }
    }
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            allowed_imports: [
                "aegis_search_sdk",
                "aegis_browser",
                "json",
                "math",
                "statistics",
                "datetime",
                "re",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            blocked_tokens: [
                "__import__",
                "subprocess",
                "socket",
                "os.",
                "sys.",
                "open(",
                "eval(",
                "exec(",
                "compile(",
                "ctypes",
                "multiprocessing",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            limits: ResourceLimits::default(),
        }
    }
}

impl SandboxPolicy {
    pub fn validate_code(&self, code: &str) -> Result<(), SandboxError> {
        if code.trim().is_empty() {
            return Err(SandboxError::Policy("empty code".to_string()));
        }
        let normalized = normalize_line_continuations(code);
        for token in &self.blocked_tokens {
            if code.contains(token) || normalized.contains(token) {
                return Err(SandboxError::Policy(format!("blocked token `{token}`")));
            }
        }
        for stmt in split_python_statements(&normalized) {
            let trimmed = strip_comment_outside_strings(&stmt).trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = strip_keyword_prefix(&trimmed, "import") {
                for clause in rest.split(',') {
                    let module = clause.split_whitespace().next().unwrap_or_default();
                    self.validate_import(module)?;
                }
            } else if let Some(rest) = strip_keyword_prefix(&trimmed, "from") {
                let module = rest.split_whitespace().next().unwrap_or_default();
                self.validate_import(module)?;
            }
            for ident in extract_identifiers_outside_strings(&trimmed) {
                if is_blocked_identifier(ident.as_str()) {
                    return Err(SandboxError::Policy(format!(
                        "blocked identifier `{ident}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_import(&self, module: &str) -> Result<(), SandboxError> {
        let root = module.split('.').next().unwrap_or_default();
        if root.is_empty() || !self.allowed_imports.contains(root) {
            return Err(SandboxError::Policy(format!(
                "import `{module}` not allowed"
            )));
        }
        Ok(())
    }
}

fn normalize_line_continuations(code: &str) -> String {
    code.replace("\\\r\n", "").replace("\\\n", "")
}

fn strip_comment_outside_strings(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return &line[..idx];
        }
    }
    line
}

fn split_python_statements(code: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut paren_depth: usize = 0;

    for ch in code.chars() {
        if escaped {
            escaped = false;
            current.push(ch);
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            current.push(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            match ch {
                '(' | '[' | '{' => paren_depth = paren_depth.saturating_add(1),
                ')' | ']' | '}' => paren_depth = paren_depth.saturating_sub(1),
                '\n' | '\r' if paren_depth == 0 => {
                    statements.push(std::mem::take(&mut current));
                    continue;
                }
                ';' => {
                    statements.push(std::mem::take(&mut current));
                    continue;
                }
                _ => {}
            }
        }
        current.push(ch);
    }
    if !current.trim().is_empty() {
        statements.push(current);
    }
    statements
}

fn strip_keyword_prefix<'a>(stmt: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = stmt.strip_prefix(keyword)?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn extract_identifiers_outside_strings(stmt: &str) -> Vec<String> {
    let mut idents = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in stmt.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else if !current.is_empty() {
            idents.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        idents.push(current);
    }
    idents
}

fn is_blocked_identifier(ident: &str) -> bool {
    matches!(
        ident,
        "__import__"
            | "__builtins__"
            | "builtins"
            | "importlib"
            | "getattr"
            | "setattr"
            | "delattr"
            | "globals"
            | "locals"
            | "vars"
            | "eval"
            | "exec"
            | "compile"
            | "breakpoint"
            | "open"
            | "subprocess"
            | "os"
            | "sys"
            | "socket"
            | "ctypes"
            | "cffi"
            | "multiprocessing"
            | "shutil"
            | "pathlib"
            | "tempfile"
            | "urllib"
            | "pickle"
            | "marshal"
            | "runpy"
            | "pty"
    )
}

impl<B: SandboxBackend> SandboxRuntime<B> {
    pub fn new(policy: SandboxPolicy, state: SandboxStateStore, backend: B) -> Self {
        Self {
            policy,
            state,
            backend,
        }
    }

    pub fn execute(&self, request: ExecutionRequest) -> Result<ExecutionReport, SandboxError> {
        self.policy.validate_code(&request.code)?;
        self.backend
            .execute(&request, &self.policy, self.state.root())
    }

    /// Fail-closed execution entrypoint requiring genuine backend code execution.
    pub fn execute_verified(
        &self,
        request: ExecutionRequest,
    ) -> Result<ExecutionReport, SandboxError> {
        let report = self.execute(request)?;
        if !report.code_executed || !report.accepted || !report.is_valid() {
            return Err(SandboxError::ExecutionUnsupported(
                if report.stderr.is_empty() {
                    "backend did not execute code cleanly".to_string()
                } else {
                    report.stderr.clone()
                },
            ));
        }
        Ok(report)
    }

    pub fn state(&self) -> &SandboxStateStore {
        &self.state
    }
}

impl SandboxBackend for PolicyOnlyBackend {
    fn execute(
        &self,
        request: &ExecutionRequest,
        policy: &SandboxPolicy,
        _state_root: &Path,
    ) -> Result<ExecutionReport, SandboxError> {
        policy.validate_code(&request.code)?;
        Ok(ExecutionReport::new(
            false,
            false,
            String::new(),
            "NOT_EXECUTED: PolicyOnlyBackend validates policy only and does not execute code"
                .to_string(),
        ))
    }
}

/// Real bounded Python subprocess backend with stripped environment and hard timeout.
#[derive(Clone, Debug, Default)]
pub struct SubprocessSandboxBackend {
    python_executable: Option<PathBuf>,
}

impl SubprocessSandboxBackend {
    pub fn new() -> Self {
        Self {
            python_executable: None,
        }
    }

    pub fn with_python(python_executable: impl Into<PathBuf>) -> Self {
        Self {
            python_executable: Some(python_executable.into()),
        }
    }

    fn resolve_python(&self) -> Result<PathBuf, SandboxError> {
        if let Some(path) = &self.python_executable {
            if path.is_file() {
                return Ok(path.clone());
            }
            return Err(SandboxError::Backend(format!(
                "configured python executable not found: {}",
                path.display()
            )));
        }
        for candidate in ["python3", "python"] {
            if let Some(found) = find_working_python(candidate) {
                return Ok(found);
            }
        }
        Err(SandboxError::Backend(
            "no working python executable found on PATH".to_string(),
        ))
    }
}

fn is_windows_store_alias(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\windowsapps\\") || lower.contains("/windowsapps/")
}

fn probe_python_binary(candidate: &Path) -> bool {
    if !candidate.is_file() || is_windows_store_alias(candidate) {
        return false;
    }
    std::process::Command::new(candidate)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn find_working_python(executable: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(executable);
        if probe_python_binary(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{executable}.exe"));
            if probe_python_binary(&with_exe) {
                return Some(with_exe);
            }
        }
    }
    None
}

impl SandboxBackend for SubprocessSandboxBackend {
    fn execute(
        &self,
        request: &ExecutionRequest,
        policy: &SandboxPolicy,
        state_root: &Path,
    ) -> Result<ExecutionReport, SandboxError> {
        use std::io::Read;
        use std::process::{Command, Stdio};
        use std::time::Instant;

        policy.validate_code(&request.code)?;
        let python = self.resolve_python()?;
        let mut cmd = Command::new(&python);
        cmd.arg("-I")
            .arg("-c")
            .arg(&request.code)
            .current_dir(state_root)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for key in ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.env("PYTHONIOENCODING", "utf-8");

        let mut child = cmd
            .spawn()
            .map_err(|err| SandboxError::Backend(format!("failed to spawn sandbox: {err}")))?;

        let max_bytes = policy.limits.max_stdout_bytes;
        let stdout_handle = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut limited = (&mut pipe).take((max_bytes as u64).saturating_add(1));
                let _ = limited.read_to_end(&mut buf);
                buf
            })
        });
        let stderr_handle = child.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut limited = (&mut pipe).take((max_bytes as u64).saturating_add(1));
                let _ = limited.read_to_end(&mut buf);
                buf
            })
        });

        let timeout = Duration::from_millis(policy.limits.timeout_ms.max(1));
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = stdout_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        return Err(SandboxError::Timeout(policy.limits.timeout_ms));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    return Err(SandboxError::Backend(format!("wait failed: {err}")));
                }
            }
        };

        let mut stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        stdout_bytes.truncate(max_bytes);
        let mut stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        stderr_bytes.truncate(max_bytes);

        Ok(ExecutionReport::new(
            status.success(),
            true,
            String::from_utf8_lossy(&stdout_bytes).into_owned(),
            String::from_utf8_lossy(&stderr_bytes).into_owned(),
        ))
    }
}

impl ExecutionReport {
    pub fn new(accepted: bool, code_executed: bool, stdout: String, stderr: String) -> Self {
        let mut report = Self {
            accepted,
            code_executed,
            stdout,
            stderr,
            report_hash: [0; 32],
        };
        report.report_hash = report.compute_hash();
        report
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aegis-sandbox-execution-report-v3");
        hasher.update(&[u8::from(self.accepted), u8::from(self.code_executed)]);
        let stdout = self.stdout.as_bytes();
        hasher.update(&(stdout.len() as u64).to_le_bytes());
        hasher.update(stdout);
        let stderr = self.stderr.as_bytes();
        hasher.update(&(stderr.len() as u64).to_le_bytes());
        hasher.update(stderr);
        *hasher.finalize().as_bytes()
    }

    pub fn is_valid(&self) -> bool {
        self.report_hash == self.compute_hash() && self.report_hash.iter().any(|byte| *byte != 0)
    }

    pub fn is_verified(&self) -> bool {
        self.is_valid() && self.accepted && self.code_executed
    }
}

impl SandboxStateStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, SandboxError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|error| SandboxError::StateIo(error.to_string()))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn save_state<T: Serialize>(&self, key: &str, value: &T) -> Result<(), SandboxError> {
        let path = self.path_for_key(key)?;
        let payload = serde_json::to_vec_pretty(value)
            .map_err(|error| SandboxError::Serde(error.to_string()))?;
        fs::write(path, payload).map_err(|error| SandboxError::StateIo(error.to_string()))
    }

    pub fn load_state<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Result<T, SandboxError> {
        let path = self.path_for_key(key)?;
        let payload = fs::read(path).map_err(|error| SandboxError::StateIo(error.to_string()))?;
        serde_json::from_slice(&payload).map_err(|error| SandboxError::Serde(error.to_string()))
    }

    pub fn list_states(&self) -> Result<Vec<String>, SandboxError> {
        let mut keys = Vec::new();
        for entry in
            fs::read_dir(&self.root).map_err(|error| SandboxError::StateIo(error.to_string()))?
        {
            let entry = entry.map_err(|error| SandboxError::StateIo(error.to_string()))?;
            if entry.path().extension().is_some_and(|ext| ext == "json")
                && let Some(stem) = entry.path().file_stem().and_then(|stem| stem.to_str())
            {
                keys.push(stem.to_string());
            }
        }
        keys.sort();
        Ok(keys)
    }

    pub fn cleanup_older_than(&self, age: Duration) -> Result<usize, SandboxError> {
        use std::time::SystemTime;

        let now = SystemTime::now();
        let mut removed = 0usize;
        for entry in
            fs::read_dir(&self.root).map_err(|error| SandboxError::StateIo(error.to_string()))?
        {
            let entry = entry.map_err(|error| SandboxError::StateIo(error.to_string()))?;
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let metadata =
                fs::metadata(&path).map_err(|error| SandboxError::StateIo(error.to_string()))?;
            let modified = metadata
                .modified()
                .map_err(|error| SandboxError::StateIo(error.to_string()))?;
            let expired = age.is_zero()
                || now
                    .duration_since(modified)
                    .is_ok_and(|elapsed| elapsed >= age);
            if expired {
                fs::remove_file(&path).map_err(|error| SandboxError::StateIo(error.to_string()))?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn path_for_key(&self, key: &str) -> Result<PathBuf, SandboxError> {
        if key.is_empty()
            || key.contains(['/', '\\'])
            || Path::new(key)
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(SandboxError::InvalidStateKey);
        }
        Ok(self.root.join(format!("{key}.json")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn policy_rejects_blocked_imports_and_tokens() {
        let policy = SandboxPolicy::default();
        assert!(policy.validate_code("import json\nx = 1").is_ok());
        assert!(policy.validate_code("import os").is_err());
        assert!(policy.validate_code("open('secret')").is_err());
        assert!(policy.validate_code("x = 1; import shutil").is_err());
        assert!(policy.validate_code("eval ('1+1')").is_err());
        assert!(
            policy
                .validate_code("from math import sqrt\ngetattr({}, 'get')")
                .is_err()
        );
        assert!(policy.validate_code("im\\\nport os").is_err());
        assert!(policy.validate_code("x = 'eval(1)'").is_err());
        assert!(
            policy
                .validate_code("import json # benign\nx = {'ok': 1}")
                .is_ok()
        );
    }

    #[test]
    fn state_store_persists_json_without_path_escape_and_cleans_expired() {
        let dir = tempfile::tempdir().unwrap();
        let store = SandboxStateStore::new(dir.path()).unwrap();
        let mut value = BTreeMap::new();
        value.insert("count", 3);
        store.save_state("turn_state", &value).unwrap();
        let loaded: BTreeMap<String, i32> = store.load_state("turn_state").unwrap();
        assert_eq!(loaded.get("count"), Some(&3));
        assert_eq!(store.list_states().unwrap(), vec!["turn_state".to_string()]);
        assert!(store.save_state("../escape", &value).is_err());

        assert_eq!(
            store.cleanup_older_than(Duration::from_secs(3600)).unwrap(),
            0
        );
        assert_eq!(store.cleanup_older_than(Duration::ZERO).unwrap(), 1);
        assert!(store.list_states().unwrap().is_empty());
    }

    #[test]
    fn policy_only_backend_never_claims_accepted_without_execution() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = SandboxRuntime::new(
            SandboxPolicy::default(),
            SandboxStateStore::new(dir.path()).unwrap(),
            PolicyOnlyBackend,
        );
        let report = runtime
            .execute(ExecutionRequest {
                code: "import json\nresult = {'ok': True}".to_string(),
                entrypoint: None,
            })
            .unwrap();
        assert!(!report.accepted);
        assert!(!report.code_executed);
        assert!(report.stderr.contains("NOT_EXECUTED"));
        assert!(report.is_valid());
        assert!(!report.is_verified());
        let verified_err = runtime
            .execute_verified(ExecutionRequest {
                code: "import json\nresult = {'ok': True}".to_string(),
                entrypoint: None,
            })
            .unwrap_err();
        assert!(matches!(
            verified_err,
            SandboxError::ExecutionUnsupported(_)
        ));
        let serialized = serde_json::to_value(&report).unwrap();
        assert_eq!(
            serialized.get("code_executed"),
            Some(&serde_json::Value::Bool(false))
        );
        let mut tampered = report.clone();
        tampered.code_executed = true;
        assert!(!tampered.is_valid());

        let left = ExecutionReport::new(true, false, "ab".to_string(), "c".to_string());
        let right = ExecutionReport::new(true, false, "a".to_string(), "bc".to_string());
        assert_ne!(left.report_hash, right.report_hash);
    }

    #[test]
    fn subprocess_backend_executes_bounded_code_if_python_available() {
        let backend = SubprocessSandboxBackend::new();
        if backend.resolve_python().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let runtime = SandboxRuntime::new(
            SandboxPolicy::default(),
            SandboxStateStore::new(dir.path()).unwrap(),
            backend,
        );
        let report = runtime
            .execute_verified(ExecutionRequest {
                code: "import json\nprint(json.dumps({'ok': 42}))".to_string(),
                entrypoint: None,
            })
            .unwrap();
        assert!(report.is_verified());
        assert!(report.stdout.contains("\"ok\": 42"));
    }
}
