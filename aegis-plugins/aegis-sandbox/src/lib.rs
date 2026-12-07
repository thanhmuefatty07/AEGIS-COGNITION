use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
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
        if code.contains('\0') {
            return Err(SandboxError::Policy(
                "null byte not allowed in sandbox code".to_string(),
            ));
        }
        let normalized = normalize_line_continuations(code);
        for token in &self.blocked_tokens {
            if code.contains(token) || normalized.contains(token) {
                return Err(SandboxError::Policy(format!("blocked token `{token}`")));
            }
        }
        // Reject any non-ASCII code point outside strings/comments to close PEP 3131 NFKC
        // homoglyph/fullwidth identifier normalization bypasses (e.g. `ｅｖａｌ`, `ｉｍｐｏｒｔ`).
        reject_non_ascii_outside_strings_and_comments(&normalized)?;

        for stmt in split_python_statements(&normalized) {
            let trimmed = strip_comment_outside_strings(&stmt).trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            let mut validated_import_stmt = false;
            if let Some(rest) = strip_keyword_prefix(&trimmed, "import") {
                validated_import_stmt = true;
                for clause in rest.split(',') {
                    let mut parts = clause.split_whitespace();
                    let module = parts.next().unwrap_or_default();
                    self.validate_import(module)?;
                    if let Some(kw) = parts.next() {
                        if kw == "as" {
                            if let Some(alias) = parts.next()
                                && is_blocked_identifier(alias)
                            {
                                return Err(SandboxError::Policy(format!(
                                    "blocked identifier `{alias}`"
                                )));
                            }
                        } else {
                            return Err(SandboxError::Policy(format!(
                                "malformed import clause `{clause}`"
                            )));
                        }
                    }
                }
            } else if let Some(rest) = strip_keyword_prefix(&trimmed, "from") {
                validated_import_stmt = true;
                let mut parts = rest.split_whitespace();
                let module = parts.next().unwrap_or_default();
                if module.starts_with('.') {
                    return Err(SandboxError::Policy(format!(
                        "relative import `{module}` not allowed"
                    )));
                }
                self.validate_import(module)?;
                if parts.next() != Some("import") {
                    return Err(SandboxError::Policy(format!(
                        "malformed from-import statement `{trimmed}`"
                    )));
                }
            }
            let idents = extract_identifiers_outside_strings(&trimmed);
            for ident in &idents {
                if !validated_import_stmt && ident == "import" {
                    return Err(SandboxError::Policy(format!(
                        "compound or unvalidated import statement `{trimmed}`"
                    )));
                }
                if is_blocked_identifier(ident.as_str()) {
                    return Err(SandboxError::Policy(format!(
                        "blocked identifier `{ident}`"
                    )));
                }
            }
        }
        validate_fstrings_in_code(&normalized)?;
        Ok(())
    }

    fn validate_import(&self, module: &str) -> Result<(), SandboxError> {
        if module.is_empty() || module.starts_with('.') {
            return Err(SandboxError::Policy(format!(
                "import `{module}` not allowed"
            )));
        }
        let root = module.split('.').next().unwrap_or_default();
        if root.is_empty()
            || !self.allowed_imports.contains(root)
            || module.split('.').any(is_blocked_identifier)
        {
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum QuoteState {
    None,
    Single,
    Double,
    TripleSingle,
    TripleDouble,
}

fn advance_quote_state(bytes: &[u8], i: usize, state: &mut QuoteState) -> usize {
    match *state {
        QuoteState::None => {
            if bytes[i..].starts_with(b"'''") {
                *state = QuoteState::TripleSingle;
                3
            } else if bytes[i..].starts_with(b"\"\"\"") {
                *state = QuoteState::TripleDouble;
                3
            } else if bytes[i] == b'\'' {
                *state = QuoteState::Single;
                1
            } else if bytes[i] == b'"' {
                *state = QuoteState::Double;
                1
            } else {
                0
            }
        }
        QuoteState::Single => {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                2
            } else if bytes[i] == b'\'' {
                *state = QuoteState::None;
                1
            } else {
                1
            }
        }
        QuoteState::Double => {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                2
            } else if bytes[i] == b'"' {
                *state = QuoteState::None;
                1
            } else {
                1
            }
        }
        QuoteState::TripleSingle => {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                2
            } else if bytes[i..].starts_with(b"'''") {
                *state = QuoteState::None;
                3
            } else {
                1
            }
        }
        QuoteState::TripleDouble => {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                2
            } else if bytes[i..].starts_with(b"\"\"\"") {
                *state = QuoteState::None;
                3
            } else {
                1
            }
        }
    }
}

fn reject_non_ascii_outside_strings_and_comments(code: &str) -> Result<(), SandboxError> {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut state = QuoteState::None;
    let mut in_comment = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        let step = advance_quote_state(bytes, i, &mut state);
        if step > 0 {
            i += step;
            continue;
        }
        if state == QuoteState::None {
            if b == b'#' {
                in_comment = true;
                i += 1;
                continue;
            }
            if !b.is_ascii() {
                return Err(SandboxError::Policy(
                    "non-ASCII character outside string literal or comment not allowed (PEP 3131 NFKC defense)".to_string(),
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

fn strip_comment_outside_strings(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut state = QuoteState::None;
    while i < bytes.len() {
        let step = advance_quote_state(bytes, i, &mut state);
        if step > 0 {
            i += step;
            continue;
        }
        if state == QuoteState::None && bytes[i] == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn split_python_statements(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut statements = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut state = QuoteState::None;
    let mut in_comment = false;
    let mut paren_depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
                if paren_depth == 0 {
                    statements.push(code[start..i].to_string());
                    start = i + 1;
                }
            }
            i += 1;
            continue;
        }
        let step = advance_quote_state(bytes, i, &mut state);
        if step > 0 {
            i += step;
            continue;
        }
        if state == QuoteState::None {
            match b {
                b'#' => {
                    in_comment = true;
                }
                b'(' | b'[' | b'{' => paren_depth = paren_depth.saturating_add(1),
                b')' | b']' | b'}' => paren_depth = paren_depth.saturating_sub(1),
                b'\n' | b'\r' if paren_depth == 0 => {
                    statements.push(code[start..i].to_string());
                    start = i + 1;
                }
                b';' | b':' if paren_depth == 0 => {
                    statements.push(code[start..i].to_string());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < code.len() && !code[start..].trim().is_empty() {
        statements.push(code[start..].to_string());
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
    let bytes = stmt.as_bytes();
    let mut idents = Vec::new();
    let mut current = String::new();
    let mut i = 0usize;
    let mut state = QuoteState::None;

    while i < bytes.len() {
        let step = advance_quote_state(bytes, i, &mut state);
        if step > 0 {
            if !current.is_empty() {
                idents.push(std::mem::take(&mut current));
            }
            i += step;
            continue;
        }
        if state == QuoteState::None {
            let b = bytes[i];
            if b.is_ascii_alphanumeric() || b == b'_' {
                current.push(b as char);
            } else if !current.is_empty() {
                idents.push(std::mem::take(&mut current));
            }
        }
        i += 1;
    }
    if !current.is_empty() {
        idents.push(current);
    }
    idents
}

fn has_fstring_prefix(bytes: &[u8], quote_idx: usize) -> bool {
    for prefix_len in [2usize, 1usize] {
        if quote_idx < prefix_len {
            continue;
        }
        let start = quote_idx - prefix_len;
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            continue;
        }
        let prefix = &bytes[start..quote_idx];
        let is_f = match prefix {
            [a] => a.eq_ignore_ascii_case(&b'f'),
            [a, b] => {
                (a.eq_ignore_ascii_case(&b'f') && b.eq_ignore_ascii_case(&b'r'))
                    || (a.eq_ignore_ascii_case(&b'r') && b.eq_ignore_ascii_case(&b'f'))
            }
            _ => false,
        };
        if is_f {
            return true;
        }
    }
    false
}

fn extract_fstring_expressions(code: &str) -> Result<Vec<&str>, SandboxError> {
    let bytes = code.as_bytes();
    let mut exprs = Vec::new();
    let mut i = 0usize;
    let mut state = QuoteState::None;
    let mut in_comment = false;
    let mut in_fstring = false;

    while i < bytes.len() {
        if in_comment {
            if bytes[i] == b'\n' || bytes[i] == b'\r' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if state == QuoteState::None {
            if bytes[i] == b'#' {
                in_comment = true;
                i += 1;
                continue;
            }
            let prev_state = state;
            let step = advance_quote_state(bytes, i, &mut state);
            if step > 0 {
                if prev_state == QuoteState::None && state != QuoteState::None {
                    in_fstring = has_fstring_prefix(bytes, i);
                }
                i += step;
                continue;
            }
            i += 1;
            continue;
        }

        // Inside string literal.
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if in_fstring {
            if bytes[i] == b'{' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                let expr_start = i + 1;
                let mut j = expr_start;
                let mut brace_depth = 1usize;
                let mut inner_state = QuoteState::None;
                let mut inner_comment = false;
                let mut closed = false;
                while j < bytes.len() {
                    if inner_comment {
                        if bytes[j] == b'\n' || bytes[j] == b'\r' {
                            inner_comment = false;
                        }
                        j += 1;
                        continue;
                    }
                    let step = advance_quote_state(bytes, j, &mut inner_state);
                    if step > 0 {
                        j += step;
                        continue;
                    }
                    if inner_state == QuoteState::None {
                        match bytes[j] {
                            b'#' => inner_comment = true,
                            b'{' => brace_depth += 1,
                            b'}' => {
                                brace_depth -= 1;
                                if brace_depth == 0 {
                                    exprs.push(&code[expr_start..j]);
                                    i = j + 1;
                                    closed = true;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    j += 1;
                }
                if !closed {
                    return Err(SandboxError::Policy(
                        "unterminated f-string expression".to_string(),
                    ));
                }
                continue;
            }
            if bytes[i] == b'}' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    i += 2;
                    continue;
                }
                return Err(SandboxError::Policy(
                    "unmatched '}' in f-string".to_string(),
                ));
            }
        }

        let step = advance_quote_state(bytes, i, &mut state);
        if state == QuoteState::None {
            in_fstring = false;
        }
        i += step.max(1);
    }
    Ok(exprs)
}

fn validate_fstrings_in_code(code: &str) -> Result<(), SandboxError> {
    for expr in extract_fstring_expressions(code)? {
        reject_non_ascii_outside_strings_and_comments(expr)?;
        validate_fstrings_in_code(expr)?;
        for ident in extract_identifiers_outside_strings(expr) {
            if ident == "import" || is_blocked_identifier(&ident) {
                return Err(SandboxError::Policy(format!(
                    "blocked identifier `{ident}` in f-string expression"
                )));
            }
        }
    }
    Ok(())
}

fn is_blocked_identifier(ident: &str) -> bool {
    // Reject all dunder and name-mangled private attributes (closes object-graph introspection
    // such as `().__class__.__bases__[0].__subclasses__()` and `__globals__`/`__builtins__`).
    if ident.starts_with("__") {
        return true;
    }
    matches!(
        ident,
        "builtins"
            | "importlib"
            | "getattr"
            | "setattr"
            | "delattr"
            | "hasattr"
            | "globals"
            | "locals"
            | "vars"
            | "dir"
            | "type"
            | "object"
            | "super"
            | "memoryview"
            | "eval"
            | "exec"
            | "compile"
            | "breakpoint"
            | "input"
            | "open"
            | "format"
            | "format_map"
            | "gi_frame"
            | "gi_code"
            | "gi_yieldfrom"
            | "gi_running"
            | "gi_suspended"
            | "cr_frame"
            | "cr_code"
            | "cr_await"
            | "cr_origin"
            | "cr_running"
            | "cr_suspended"
            | "ag_frame"
            | "ag_code"
            | "ag_await"
            | "ag_running"
            | "ag_suspended"
            | "tb_frame"
            | "tb_next"
            | "tb_lineno"
            | "tb_lasti"
            | "f_back"
            | "f_builtins"
            | "f_globals"
            | "f_locals"
            | "f_code"
            | "f_trace"
            | "f_trace_lines"
            | "f_trace_opcodes"
            | "func_globals"
            | "func_code"
            | "func_closure"
            | "func_defaults"
            | "im_func"
            | "im_self"
            | "im_class"
            | "co_code"
            | "co_consts"
            | "co_names"
            | "co_varnames"
            | "co_freevars"
            | "co_cellvars"
            | "cell_contents"
            | "mro"
            | "subclasses"
            | "bases"
            | "base"
            | "class"
            | "yield"
            | "async"
            | "await"
            | "global"
            | "nonlocal"
            | "subprocess"
            | "os"
            | "sys"
            | "io"
            | "codecs"
            | "socket"
            | "ctypes"
            | "cffi"
            | "multiprocessing"
            | "shutil"
            | "pathlib"
            | "tempfile"
            | "urllib"
            | "http"
            | "ssl"
            | "pickle"
            | "marshal"
            | "runpy"
            | "pty"
            | "inspect"
            | "gc"
            | "signal"
            | "resource"
            | "threading"
            | "asyncio"
            | "posix"
            | "nt"
            | "_io"
            | "_os"
            | "_posixsubprocess"
            | "_winapi"
            | "msvcrt"
            | "winreg"
            | "sqlite3"
            | "tarfile"
            | "zipfile"
            | "webbrowser"
            | "code"
            | "codeop"
            | "pdb"
            | "bdb"
            | "linecache"
            | "tokenize"
            | "pkgutil"
            | "zipimport"
            | "sysconfig"
            | "site"
            | "platform"
            | "glob"
            | "fnmatch"
            | "atexit"
            | "faulthandler"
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

#[cfg(windows)]
mod windows_job {
    use super::SandboxError;
    use std::os::windows::io::AsRawHandle;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0800;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    unsafe extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *const core::ffi::c_void,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn SetInformationJobObject(
            h_job: *mut core::ffi::c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const core::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            h_job: *mut core::ffi::c_void,
            h_process: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }

    pub(super) struct JobGuard(*mut core::ffi::c_void);

    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn enforce_memory_limit(
        child: &std::process::Child,
        memory_bytes: u64,
    ) -> Result<JobGuard, SandboxError> {
        let mem_limit = usize::try_from(memory_bytes).map_err(|_| {
            SandboxError::Backend("memory limit exceeds Windows process address width".to_string())
        })?;
        let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        if job.is_null() {
            return Err(SandboxError::Backend(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let guard = JobGuard(job);
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        info.process_memory_limit = mem_limit;
        info.job_memory_limit = mem_limit;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&raw const info).cast(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            return Err(SandboxError::Backend(format!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) };
        if assigned == 0 {
            return Err(SandboxError::Backend(format!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(guard)
    }
}

fn reap_and_join_child(
    child: &mut std::process::Child,
    stdout_handle: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_handle: Option<std::thread::JoinHandle<Vec<u8>>>,
) {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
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
        let allowed_imports_json = serde_json::to_string(&policy.allowed_imports)
            .map_err(|err| SandboxError::Serde(err.to_string()))?;
        let bootstrap = build_python_sandbox_bootstrap();
        let mut cmd = Command::new(&python);
        cmd.arg("-I")
            .arg("-c")
            .arg(bootstrap)
            .arg(&request.code)
            .arg(&allowed_imports_json)
            .arg(policy.limits.memory_bytes.to_string())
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

        #[cfg(windows)]
        let _job_guard = if policy.limits.memory_bytes > 0 {
            match windows_job::enforce_memory_limit(&child, policy.limits.memory_bytes) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    reap_and_join_child(&mut child, None, None);
                    return Err(err);
                }
            }
        } else {
            None
        };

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
                        reap_and_join_child(&mut child, stdout_handle, stderr_handle);
                        return Err(SandboxError::Timeout(policy.limits.timeout_ms));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    reap_and_join_child(&mut child, stdout_handle, stderr_handle);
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

fn build_python_sandbox_bootstrap() -> &'static str {
    r#"
import ast, json, sys, types

code = sys.argv[1]
allowed = frozenset(json.loads(sys.argv[2]))
mem_limit = int(sys.argv[3])

_darwin_mem_check = False
_darwin_rss_base = 0
if mem_limit > 0 and sys.platform != "win32":
    import resource
    if sys.platform == "darwin":
        import tracemalloc
        tracemalloc.start()
        _darwin_rss_base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        _darwin_mem_check = True
    else:
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        target = mem_limit if hard == resource.RLIM_INFINITY else min(mem_limit, hard)
        resource.setrlimit(resource.RLIMIT_AS, (target, hard))

tree = ast.parse(code, filename="<sandbox>", mode="exec")
blocked_names = frozenset({
    "__import__", "__builtins__", "builtins", "importlib", "getattr", "setattr", "delattr",
    "hasattr", "globals", "locals", "vars", "dir", "type", "object", "super", "memoryview",
    "eval", "exec", "compile", "breakpoint", "input", "open", "format", "format_map",
    "gi_frame", "gi_code", "gi_yieldfrom", "gi_running", "gi_suspended",
    "cr_frame", "cr_code", "cr_await", "cr_origin", "cr_running", "cr_suspended",
    "ag_frame", "ag_code", "ag_await", "ag_running", "ag_suspended",
    "tb_frame", "tb_next", "tb_lineno", "tb_lasti",
    "f_back", "f_builtins", "f_globals", "f_locals", "f_code",
    "f_trace", "f_trace_lines", "f_trace_opcodes",
    "func_globals", "func_code", "func_closure", "func_defaults",
    "im_func", "im_self", "im_class",
    "co_code", "co_consts", "co_names", "co_varnames", "co_freevars", "co_cellvars",
    "cell_contents", "mro", "subclasses", "bases", "base", "class",
    "subprocess", "os", "sys", "io", "codecs", "socket", "ctypes", "cffi",
    "multiprocessing", "shutil", "pathlib", "tempfile", "urllib", "http", "ssl",
    "pickle", "marshal", "runpy", "pty", "inspect", "gc", "signal", "resource", "tracemalloc",
    "threading", "asyncio", "posix", "nt", "_io", "_os", "_posixsubprocess", "_winapi",
    "msvcrt", "winreg", "sqlite3", "tarfile", "zipfile", "webbrowser", "code", "codeop",
    "pdb", "bdb", "linecache", "tokenize", "pkgutil", "zipimport", "sysconfig", "site",
    "platform", "glob", "fnmatch", "atexit", "faulthandler",
})

_disallowed_list = [
    ast.GeneratorExp, ast.Yield, ast.YieldFrom,
    ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith, ast.Await,
    ast.ClassDef, ast.With, ast.Delete, ast.Raise, ast.Global, ast.Nonlocal,
]
for _node_name in ("Match", "pattern", "TryStar"):
    _cls = getattr(ast, _node_name, None)
    if _cls is not None:
        _disallowed_list.append(_cls)
_disallowed_nodes = tuple(_disallowed_list)

def _check_ident(name, kind):
    if not isinstance(name, str):
        return
    if (name.startswith("_") and name != "_") or name in blocked_names:
        raise PermissionError(f"{kind} {name!r} denied")

for node in ast.walk(tree):
    if isinstance(node, _disallowed_nodes):
        raise PermissionError(f"syntax node {type(node).__name__} denied")
    if isinstance(node, ast.Import):
        for alias in node.names:
            parts = alias.name.split(".")
            root = parts[0]
            if root not in allowed or any(p.startswith("_") or p in blocked_names for p in parts):
                raise PermissionError(f"import {alias.name!r} denied")
            if alias.asname is not None:
                _check_ident(alias.asname, "import alias")
    elif isinstance(node, ast.ImportFrom):
        if node.level and node.level > 0:
            raise PermissionError("relative import denied")
        mod_parts = (node.module or "").split(".")
        root = mod_parts[0]
        if root not in allowed or any(p.startswith("_") or p in blocked_names for p in mod_parts):
            raise PermissionError(f"from-import {node.module!r} denied")
        for alias in node.names:
            if alias.name == "*" or alias.name.startswith("_") or alias.name in blocked_names:
                raise PermissionError(f"from-import symbol {alias.name!r} denied")
            if alias.asname is not None:
                _check_ident(alias.asname, "import alias")
    elif isinstance(node, ast.Attribute):
        if node.attr.startswith("_") or node.attr in blocked_names:
            raise PermissionError(f"attribute {node.attr!r} denied")
    elif isinstance(node, ast.Name):
        _check_ident(node.id, "identifier")
    elif isinstance(node, ast.FunctionDef):
        _check_ident(node.name, "function")
    elif isinstance(node, ast.arg):
        _check_ident(node.arg, "argument")
    elif isinstance(node, ast.keyword):
        if node.arg is not None:
            _check_ident(node.arg, "keyword")
    elif isinstance(node, ast.ExceptHandler):
        if node.name is not None:
            _check_ident(node.name, "exception handler")

class _SafeModule:
    __slots__ = ("_name", "_exports")
    def __init__(self, name, exports):
        object.__setattr__(self, "_name", name)
        object.__setattr__(self, "_exports", dict(exports))
    def __getattribute__(self, item):
        if item.startswith("_") or item in blocked_names:
            raise AttributeError(f"attribute {item!r} denied")
        exports = object.__getattribute__(self, "_exports")
        if item in exports:
            return exports[item]
        raise AttributeError(
            f"module {object.__getattribute__(self, '_name')!r} has no attribute {item!r}"
        )
    def __setattr__(self, item, value):
        raise PermissionError("sandbox module is immutable")
    def __delattr__(self, item):
        raise PermissionError("sandbox module is immutable")
    def __dir__(self):
        return sorted(object.__getattribute__(self, "_exports").keys())

def _wrap_module(name, mod, allowlist=None):
    exports = {}
    keys = allowlist if allowlist is not None else dir(mod)
    for k in keys:
        if k.startswith("_") or k in blocked_names:
            continue
        if not hasattr(mod, k):
            continue
        v = getattr(mod, k)
        if isinstance(v, types.ModuleType):
            continue
        exports[k] = v
    return _SafeModule(name, exports)

_STDLIB_ALLOWLISTS = {
    "json": ("loads", "dumps", "JSONDecodeError"),
    "math": None,
    "statistics": (
        "mean", "fmean", "geometric_mean", "harmonic_mean", "median",
        "median_low", "median_high", "median_grouped", "mode", "multimode",
        "pstdev", "pvariance", "stdev", "variance", "quantiles",
        "covariance", "correlation", "linear_regression", "NormalDist",
        "StatisticsError",
    ),
    "datetime": ("date", "time", "datetime", "timedelta", "timezone", "UTC"),
    "re": (
        "match", "search", "fullmatch", "findall", "finditer", "sub", "subn",
        "split", "escape", "IGNORECASE", "MULTILINE", "DOTALL", "ASCII",
        "VERBOSE", "error",
    ),
}

_real_import = __import__
_safe_modules = {}
for _mod_name, _allow_keys in _STDLIB_ALLOWLISTS.items():
    if _mod_name in allowed:
        _safe_modules[_mod_name] = _wrap_module(
            _mod_name, _real_import(_mod_name), _allow_keys
        )

def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0:
        raise PermissionError("relative import denied")
    parts = name.split(".")
    root = parts[0]
    if root not in allowed or any(p.startswith("_") or p in blocked_names for p in parts):
        raise PermissionError(f"import {name!r} denied")
    if name in _safe_modules:
        return _safe_modules[name]
    if root in _STDLIB_ALLOWLISTS:
        raise PermissionError(f"submodule import {name!r} denied")
    raw = _real_import(name, None, None, (), 0)
    wrapped = _wrap_module(name, raw)
    _safe_modules[name] = wrapped
    return wrapped

safe_builtins = {
    "__import__": _guarded_import,
    "abs": abs, "all": all, "any": any, "ascii": ascii, "bin": bin, "bool": bool,
    "bytearray": bytearray, "bytes": bytes, "chr": chr, "complex": complex,
    "dict": dict, "divmod": divmod, "enumerate": enumerate, "filter": filter,
    "float": float, "frozenset": frozenset, "hash": hash,
    "hex": hex, "int": int, "isinstance": isinstance, "issubclass": issubclass,
    "iter": iter, "len": len, "list": list, "map": map, "max": max, "min": min,
    "next": next, "oct": oct, "ord": ord, "pow": pow, "print": print,
    "range": range, "repr": repr, "reversed": reversed, "round": round,
    "set": set, "slice": slice, "sorted": sorted, "str": str, "sum": sum,
    "tuple": tuple, "zip": zip, "True": True, "False": False, "None": None,
    "Exception": Exception, "ValueError": ValueError, "TypeError": TypeError,
    "KeyError": KeyError, "IndexError": IndexError, "RuntimeError": RuntimeError,
    "ZeroDivisionError": ZeroDivisionError,
}

compiled = compile(tree, "<sandbox>", "exec")
_allowed_root_code = compiled

def _sandbox_audit_hook(event, args):
    if event == "exec":
        if args and args[0] is _allowed_root_code:
            return
        raise PermissionError("dynamic exec denied by sandbox audit hook")
    if event == "import":
        mod_name = args[0] if args else ""
        root = mod_name.split(".", 1)[0] if isinstance(mod_name, str) else ""
        if root not in allowed or root in blocked_names:
            raise PermissionError(f"import {mod_name!r} denied by sandbox audit hook")
        return
    if (
        event == "open"
        or event in (
            "compile",
            "code.__new__",
            "sys._getframe",
            "sys._current_frames",
            "sys.settrace",
            "sys.setprofile",
            "sys.addaudithook",
            "gc.get_objects",
            "gc.get_referrers",
            "gc.get_referents",
        )
        or event.startswith((
            "os.", "subprocess.", "socket.", "ctypes.", "shutil.", "tempfile.",
            "winreg.", "msvcrt.", "webbrowser.", "urllib.", "http.", "ftplib.",
            "smtplib.", "poplib.", "imaplib.", "telnetlib.", "sqlite3.",
            "pickle.", "marshal.", "signal.", "resource.", "pty.", "fcntl.",
            "mmap.", "glob.", "pathlib.", "importlib.", "runpy.", "zipimport.",
        ))
    ):
        raise PermissionError(f"audit event {event!r} denied by sandbox")

sys.addaudithook(_sandbox_audit_hook)
exec(compiled, {"__builtins__": safe_builtins})
if _darwin_mem_check:
    _cur_mem, _peak_mem = tracemalloc.get_traced_memory()
    _rss_delta = max(0, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - _darwin_rss_base)
    if _peak_mem > mem_limit or _rss_delta > mem_limit:
        raise MemoryError(f"sandbox memory limit exceeded: peak={_peak_mem} rss_delta={_rss_delta} limit={mem_limit}")
"#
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
            || key == "."
            || key == ".."
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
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
        // SEC-L0-001 regressions: compound imports, PEP 3131 NFKC fullwidth identifiers, dunder introspection,
        // generator/coroutine/traceback frame escapes, and str.format/format_map attribute traversal.
        assert!(policy.validate_code("if True: import io").is_err());
        assert!(
            policy
                .validate_code("for _ in [1]: from io import BytesIO")
                .is_err()
        );
        assert!(
            policy
                .validate_code("try: import os\nexcept Exception: pass")
                .is_err()
        );
        assert!(
            policy
                .validate_code("print(\u{ff45}\u{ff56}\u{ff41}\u{ff4c}('40+2'))")
                .is_err()
        );
        assert!(
            policy
                .validate_code("print(().__class__.__bases__[0].__subclasses__())")
                .is_err()
        );
        assert!(
            policy
                .validate_code("import json\nprint(json.codecs)")
                .is_err()
        );
        for escape_payload in [
            "g = (x for x in [1])\nnext(g)\nprint(g.gi_frame.f_back.f_builtins)",
            "import json\nprint('{0.codecs.sys.modules[os]}'.format(json))",
            "import json\nprint('{x.codecs}'.format_map({'x': json}))",
            "print(format(42))",
            "def f():\n    yield 1",
            "async def f():\n    return 1",
            "class Escape:\n    pass",
            "x = a.cr_frame",
            "x = a.ag_frame",
            "x = a.tb_frame",
            "x = a.f_globals",
            "x = a.f_locals",
            "x = a.func_globals",
            "x = a.mro()",
        ] {
            assert!(
                policy.validate_code(escape_payload).is_err(),
                "SEC-L0-001 policy must reject escape payload: {escape_payload}"
            );
        }
        // Non-ASCII inside string literals and safe stdlib usage remain allowed.
        assert!(
            policy
                .validate_code("import json, math, re\nprint(json.dumps('caf\u{00e9}'), math.sqrt(9), re.match(r'a+', 'aaa') is not None)")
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
                code: "import json, math, re, statistics, datetime\nprint(json.dumps({'ok': 42, 's': int(math.sqrt(16)), 'm': statistics.mean([2, 4]), 'r': re.findall(r'\\d+', 'a1b2'), 'd': datetime.date(2026, 12, 3).isoformat()}))".to_string(),
                entrypoint: None,
            })
            .unwrap();
        assert!(report.is_verified());
        assert!(report.stdout.contains("\"ok\": 42"));
        assert!(report.stdout.contains("\"s\": 4"));
        assert!(report.stdout.contains("\"d\": \"2026-12-03\""));
    }

    #[test]
    fn subprocess_backend_blocks_sec_l0_001_genexpr_frame_and_format_escapes() {
        let backend = SubprocessSandboxBackend::new();
        let Ok(python) = backend.resolve_python() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy::default();
        let runtime = SandboxRuntime::new(
            policy.clone(),
            SandboxStateStore::new(dir.path()).unwrap(),
            backend.clone(),
        );

        let genexpr_escape = concat!(
            "g = (g.gi_frame.f_back.f_builtins['__' + 'import' + '__']('o' + 's').name ",
            "for _ in [1])\n",
            "print('ESCAPED_VIA_GENEXPR_GI_FRAME:', next(g))"
        );
        let format_escape = concat!(
            "import json\n",
            "print('{0.codecs.sys.modules[os]}'.format(json))"
        );
        let format_map_escape = concat!(
            "import json\n",
            "print('{j.codecs}'.format_map({'j': json}))"
        );

        // 1. End-to-end SubprocessSandboxBackend::execute must reject all escape payloads fail-closed.
        for payload in [genexpr_escape, format_escape, format_map_escape] {
            let err = runtime
                .execute(ExecutionRequest {
                    code: payload.to_string(),
                    entrypoint: None,
                })
                .expect_err("SEC-L0-001 escape payload must be denied by SubprocessSandboxBackend");
            assert!(matches!(err, SandboxError::Policy(_)), "{err:?}");
        }

        // 2. Defense-in-depth: even if `validate_code` were bypassed completely and payloads were
        //    passed directly to `build_python_sandbox_bootstrap()`, Python AST + safe module proxies
        //    + audit hook must still deny every single escape vector.
        let allowed_json = serde_json::to_string(&policy.allowed_imports).unwrap();
        let bootstrap = build_python_sandbox_bootstrap();
        for direct_payload in [
            genexpr_escape,
            format_escape,
            format_map_escape,
            "print(format(123))",
            "g = (x for x in [1])\nprint(list(g))",
            "def g():\n    yield 1\nprint(list(g()))",
            "async def f():\n    return 1",
            "class X:\n    pass",
            "match 1:\n    case 1:\n        print('matched')",
            "import json\nprint(json.codecs)",
            "from json import codecs",
            "from json import *",
        ] {
            let output = std::process::Command::new(&python)
                .arg("-I")
                .arg("-c")
                .arg(bootstrap)
                .arg(direct_payload)
                .arg(&allowed_json)
                .arg("0")
                .output()
                .expect("run python bootstrap");
            assert!(
                !output.status.success(),
                "bootstrap must deny direct payload `{direct_payload}`; stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains("ESCAPED"),
                "bootstrap leaked escape output for `{direct_payload}`"
            );
        }
    }

    #[test]
    fn policy_validates_fstring_ast_and_state_store_blocks_ntfs_ads_and_memory_limit_enforced() {
        let policy = SandboxPolicy::default();
        // S3A-CR-13 (a): f-string embedded AST expressions must be validated.
        for bad_fstring in [
            "x = f'{__builtins__}'",
            "x = F\"{getattr(1, 'real')}\"",
            "x = rf'{eval(\"1+1\")}'",
            "x = f\"{f'{__import__}'}\"",
            "x = f\"{\u{ff45}\u{ff56}\u{ff41}\u{ff4c}('1')}\"",
        ] {
            assert!(
                policy.validate_code(bad_fstring).is_err(),
                "f-string expression must be rejected: {bad_fstring}"
            );
        }
        // Benign f-strings and escaped literal braces remain allowed.
        assert!(
            policy
                .validate_code("name = 'aegis'\nprint(f'hello {{world}} {name}')")
                .is_ok()
        );

        // S3A-CR-13 (d): NTFS ADS ':' and non-whitelist state keys must be rejected.
        let dir = tempfile::tempdir().unwrap();
        let store = SandboxStateStore::new(dir.path()).unwrap();
        let val = BTreeMap::from([("k", 1)]);
        for bad_key in ["foo:ads", "C:drive", ".", "..", "a/b", "a\\b", "bad key"] {
            assert!(
                matches!(
                    store.save_state(bad_key, &val),
                    Err(SandboxError::InvalidStateKey)
                ),
                "key must be rejected: {bad_key}"
            );
        }
        assert!(store.save_state("valid_key-1.0", &val).is_ok());

        // S3A-CR-13 (b): memory limit is enforced by Windows Job Object / Unix RLIMIT_AS when Python is available.
        let backend = SubprocessSandboxBackend::new();
        if backend.resolve_python().is_ok() {
            let mut tight_policy = SandboxPolicy::default();
            tight_policy.limits.memory_bytes = 32 * 1024 * 1024;
            let runtime = SandboxRuntime::new(
                tight_policy,
                SandboxStateStore::new(dir.path()).unwrap(),
                backend,
            );
            let res = runtime.execute(ExecutionRequest {
                code: "buf = bytearray(128 * 1024 * 1024)\nprint(len(buf))".to_string(),
                entrypoint: None,
            });
            if let Ok(report) = res {
                assert!(
                    !report.accepted,
                    "128 MiB allocation under 32 MiB limit must fail closed"
                );
            }
        }
    }
}
