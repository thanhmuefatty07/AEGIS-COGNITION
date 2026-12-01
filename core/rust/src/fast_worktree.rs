//! Fast Copy-on-Write (`FastWorktree`) workspace isolation for parallel workers.
//!
//! Creates detached Git worktrees via `git worktree add --no-checkout`, populates
//! tracked files using OS-native CoW primitives (`clonefile` on macOS, `FICLONE`
//! on Linux, parallel isolated copy or explicit hardlink fallback on Windows),
//! applies `.worktreeinclude` allowlist entries while hard-blocking secrets/keys/
//! credentials, locks active worktrees via `git worktree lock`, and reclaims
//! stale unlocked pool worktrees via idle GC.

use std::collections::{BTreeSet, HashMap, VecDeque};
#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::fs::{self, Metadata};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FAST_WORKTREE_LOCK_REASON_PREFIX: &str = "aegis-fast-worktree:";
pub const MAX_WORKTREE_ID_LEN: usize = 64;
pub const MAX_POOL_IDLE_CAPACITY: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CloneBackend {
    Clonefile,
    Ficlone,
    Hardlink,
    Copy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClonePolicy {
    /// Prefer APFS `clonefile` / Linux `FICLONE`, falling back to byte copy (isolating writes on Windows).
    CowOrCopy,
    /// Prefer APFS `clonefile` / Linux `FICLONE`, falling back to hardlink on Windows (with cross-volume copy fallback).
    CowOrHardlink,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FastWorktreeStats {
    pub tracked_files: usize,
    pub included_files: usize,
    pub blocked_files: usize,
    pub cow_cloned_files: usize,
    pub hardlinked_files: usize,
    pub copied_files: usize,
    pub pool_hit: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FastWorktreeHandle {
    pub worktree_id: String,
    pub worktree_path: PathBuf,
    pub base_ref: String,
    pub lock_reason: String,
    pub locked: bool,
    pub created_at_ms: u64,
    pub stats: FastWorktreeStats,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PooledWorktree {
    base_ref: String,
    worktree_path: PathBuf,
    idle_since_ms: u64,
    stats: FastWorktreeStats,
}

#[derive(Debug, Error)]
pub enum FastWorktreeError {
    #[error("invalid repository root: {0}")]
    InvalidRepository(String),
    #[error("invalid worktree argument: {0}")]
    InvalidArgument(String),
    #[error("worktree path rejected by safety policy: {0}")]
    PathPolicy(String),
    #[error("git command failed ({command}): {detail}")]
    GitCommand { command: String, detail: String },
    #[error("worktree filesystem error: {0}")]
    Io(#[from] io::Error),
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn validate_identifier(
    value: &str,
    label: &str,
    max_len: usize,
) -> Result<String, FastWorktreeError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(FastWorktreeError::InvalidArgument(format!(
            "{label} must be bounded identifier text"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(FastWorktreeError::InvalidArgument(format!(
            "{label} contains unsupported characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_git_ref(base_ref: &str) -> Result<String, FastWorktreeError> {
    let trimmed = base_ref.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(FastWorktreeError::InvalidArgument(
            "base_ref must be a safe non-empty Git ref".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Hard security filter guarding both `.worktreeinclude` and cloned worktree paths.
/// Always blocks `.env*secret*`, `*secret*`, `*credential*`, SSH keys, certs/keystores,
/// cloud/package credentials, `.git`, symlinks/traversal, and NUL bytes.
pub fn is_worktree_path_allowed(relative_path: &str) -> bool {
    if relative_path.is_empty()
        || relative_path.len() > 1_024
        || relative_path.contains('\0')
        || relative_path.starts_with('/')
        || relative_path.starts_with('\\')
    {
        return false;
    }
    // Reject Windows drive prefixes like C:\foo
    if relative_path.as_bytes().get(1) == Some(&b':') {
        return false;
    }

    let normalized = relative_path.replace('\\', "/");
    let path = Path::new(&normalized);
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().to_ascii_lowercase();
                if s.is_empty() {
                    return false;
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    if parts.is_empty() {
        return false;
    }

    for (idx, seg) in parts.iter().enumerate() {
        let is_leaf = idx + 1 == parts.len();
        if matches!(
            seg.as_str(),
            ".git" | ".ssh" | ".aws" | ".gnupg" | ".netrc" | ".npmrc" | ".pypirc"
        ) {
            return false;
        }
        if seg.contains("secret") || seg.contains("credential") || seg.contains("password") {
            return false;
        }
        if (seg == ".env" || seg.starts_with(".env"))
            && !(is_leaf
                && matches!(
                    seg.as_str(),
                    ".env.example" | ".env.sample" | ".env.template"
                ))
        {
            return false;
        }
        if seg.starts_with("id_rsa")
            || seg.starts_with("id_ed25519")
            || seg.starts_with("id_ecdsa")
            || seg.starts_with("id_dsa")
            || matches!(
                seg.as_str(),
                "authorized_keys"
                    | "known_hosts"
                    | "service-account.json"
                    | "token.json"
                    | "credentials.json"
            )
        {
            return false;
        }
        if is_leaf {
            for ext in [
                ".pem",
                ".key",
                ".p12",
                ".pfx",
                ".jks",
                ".keystore",
                ".p7b",
                ".p7c",
            ] {
                if seg.ends_with(ext) {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Clone a single regular file using OS Copy-on-Write (`clonefile` / `FICLONE`) with safe fallback.
pub fn cow_clone_file(src: &Path, dst: &Path, policy: ClonePolicy) -> io::Result<CloneBackend> {
    let meta = fs::symlink_metadata(src)?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cow_clone_file refuses non-regular files, symlinks, and junctions",
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().to_string_lossy().as_bytes()),
            CString::new(dst.as_os_str().to_string_lossy().as_bytes()),
        ) {
            if dst.exists() {
                let _ = fs::remove_file(dst);
            }
            let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(CloneBackend::Clonefile);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // Linux FS_IOC_FIEMAP/FICLONE ioctl constant (0x40049409)
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;
        if let Ok(src_file) = File::open(src) {
            if let Ok(dst_file) = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(dst)
            {
                let rc =
                    unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
                if rc == 0 {
                    let _ = dst_file.set_permissions(meta.permissions());
                    return Ok(CloneBackend::Ficlone);
                }
            }
        }
    }

    if dst.exists() {
        let _ = fs::remove_file(dst);
    }

    if matches!(policy, ClonePolicy::CowOrHardlink) && fs::hard_link(src, dst).is_ok() {
        return Ok(CloneBackend::Hardlink);
    }

    fs::copy(src, dst)?;
    let _ = fs::set_permissions(dst, meta.permissions());
    Ok(CloneBackend::Copy)
}

fn parse_worktreeinclude(repo_root: &Path) -> io::Result<Vec<String>> {
    let path = repo_root.join(".worktreeinclude");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(Vec::new());
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > 256 * 1024 {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)?;
    let mut patterns = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        patterns.push(
            trimmed
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned(),
        );
    }
    Ok(patterns)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn pattern_matches_relative_path(pattern: &str, rel_path: &str) -> bool {
    let clean_pat = pattern.trim_end_matches('/');
    if clean_pat.is_empty() {
        return false;
    }
    if rel_path == clean_pat || rel_path.starts_with(&format!("{clean_pat}/")) {
        return true;
    }
    if let Some(prefix) = clean_pat.strip_suffix("/**") {
        if rel_path == prefix || rel_path.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    if !clean_pat.contains('/') {
        if let Some(name) = Path::new(rel_path).file_name().and_then(|s| s.to_str()) {
            if wildcard_match(clean_pat, name) {
                return true;
            }
        }
    }
    wildcard_match(clean_pat, rel_path)
}

fn run_git(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, FastWorktreeError> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(FastWorktreeError::GitCommand {
            command: format!("git {}", args.join(" ")),
            detail: stderr,
        });
    }
    Ok(output.stdout)
}

fn run_git_with_stdin(
    repo_root: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<Vec<u8>, FastWorktreeError> {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(FastWorktreeError::GitCommand {
            command: format!("git {}", args.join(" ")),
            detail: stderr,
        });
    }
    Ok(output.stdout)
}

fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
            return Ok(PathBuf::from(format!(r"\\{stripped}")));
        }
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
    }
    Ok(canon)
}

fn ensure_safe_scratch_dir(path: &Path) -> Result<PathBuf, FastWorktreeError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) {
            return Err(FastWorktreeError::PathPolicy(
                "scratch root must not be a symlink or junction".to_owned(),
            ));
        }
    }
    fs::create_dir_all(path)?;
    let canon = canonicalize_clean(path)?;
    Ok(canon)
}

/// Manages detached Copy-on-Write Git worktrees with `.worktreeinclude` allowlisting,
/// `git worktree lock`, pre-warmed pool reuse, and stale idle pool GC.
#[derive(Debug)]
pub struct FastWorktreeManager {
    repo_root: PathBuf,
    scratch_root: PathBuf,
    tracked_clone_policy: ClonePolicy,
    include_clone_policy: ClonePolicy,
    max_pool_size: usize,
    seq_counter: u64,
    active_leases: HashMap<PathBuf, FastWorktreeHandle>,
    idle_pool: VecDeque<PooledWorktree>,
    included_paths_by_wt: HashMap<PathBuf, BTreeSet<String>>,
}

impl FastWorktreeManager {
    pub fn new(
        repo_root: impl AsRef<Path>,
        scratch_root: Option<PathBuf>,
    ) -> Result<Self, FastWorktreeError> {
        let raw_repo = canonicalize_clean(repo_root.as_ref())
            .map_err(|e| FastWorktreeError::InvalidRepository(e.to_string()))?;
        let top_bytes = run_git(&raw_repo, &["rev-parse", "--show-toplevel"])?;
        let top_str = String::from_utf8_lossy(&top_bytes).trim().to_owned();
        if top_str.is_empty() {
            return Err(FastWorktreeError::InvalidRepository(
                "repository is not a Git worktree".to_owned(),
            ));
        }
        let repo_canon = canonicalize_clean(Path::new(&top_str))?;

        let raw_scratch = match scratch_root {
            Some(path) => path,
            None => repo_canon.join(".local").join("tmp").join("fast-worktrees"),
        };
        let scratch_canon = ensure_safe_scratch_dir(&raw_scratch)?;

        Ok(Self {
            repo_root: repo_canon,
            scratch_root: scratch_canon,
            tracked_clone_policy: ClonePolicy::CowOrCopy,
            include_clone_policy: ClonePolicy::CowOrHardlink,
            max_pool_size: 4,
            seq_counter: 0,
            active_leases: HashMap::new(),
            idle_pool: VecDeque::new(),
            included_paths_by_wt: HashMap::new(),
        })
    }

    pub fn with_policies(
        mut self,
        tracked_clone_policy: ClonePolicy,
        include_clone_policy: ClonePolicy,
        max_pool_size: usize,
    ) -> Self {
        self.tracked_clone_policy = tracked_clone_policy;
        self.include_clone_policy = include_clone_policy;
        self.max_pool_size = max_pool_size.min(MAX_POOL_IDLE_CAPACITY);
        self
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn scratch_root(&self) -> &Path {
        &self.scratch_root
    }

    pub fn idle_pool_len(&self) -> usize {
        self.idle_pool.len()
    }

    pub fn active_lease_count(&self) -> usize {
        self.active_leases.len()
    }

    fn is_worktree_clean(&self, wt_path: &Path) -> Result<bool, FastWorktreeError> {
        let status = run_git(
            wt_path,
            &["status", "--porcelain", "-z", "--untracked-files=all"],
        )?;
        if status.is_empty() {
            return Ok(true);
        }
        let canon = canonicalize_clean(wt_path).unwrap_or_else(|_| wt_path.to_path_buf());
        let allowed_includes = self
            .included_paths_by_wt
            .get(&canon)
            .or_else(|| self.included_paths_by_wt.get(wt_path));
        for entry in status.split(|b| *b == 0) {
            if entry.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(entry);
            let Some(rel) = text.strip_prefix("?? ") else {
                return Ok(false);
            };
            if !allowed_includes.is_some_and(|set| set.contains(rel)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn collect_include_candidates(
        &self,
        patterns: &[String],
        tracked_set: &BTreeSet<String>,
    ) -> Result<(Vec<String>, usize), FastWorktreeError> {
        if patterns.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let mut allowed = Vec::new();
        let mut blocked = 0usize;
        let mut stack = vec![(self.repo_root.clone(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if rel == ".git" || rel.starts_with(".git/") || rel == ".local/tmp/fast-worktrees" {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if is_symlink_or_reparse(&meta) {
                    if patterns
                        .iter()
                        .any(|p| pattern_matches_relative_path(p, &rel))
                    {
                        blocked += 1;
                    }
                    continue;
                }
                if meta.is_dir() {
                    if is_worktree_path_allowed(&rel) {
                        stack.push((path, rel));
                    } else if patterns
                        .iter()
                        .any(|p| pattern_matches_relative_path(p, &rel))
                    {
                        blocked += 1;
                    }
                    continue;
                }
                if meta.is_file()
                    && patterns
                        .iter()
                        .any(|p| pattern_matches_relative_path(p, &rel))
                {
                    if !is_worktree_path_allowed(&rel) {
                        blocked += 1;
                        continue;
                    }
                    if !tracked_set.contains(&rel) {
                        allowed.push(rel);
                    }
                }
            }
        }
        allowed.sort();
        allowed.dedup();
        Ok((allowed, blocked))
    }

    pub fn acquire(
        &mut self,
        base_ref: &str,
        lease_id: &str,
        reason: &str,
    ) -> Result<FastWorktreeHandle, FastWorktreeError> {
        let valid_ref = validate_git_ref(base_ref)?;
        let valid_lease = validate_identifier(lease_id, "lease_id", 40)?;
        let lock_reason = format!(
            "{FAST_WORKTREE_LOCK_REASON_PREFIX}{valid_lease}:{}",
            reason.trim()
        );

        // Fast path: reuse clean unlocked pooled worktree matching the same base_ref.
        if let Some(pos) = self.idle_pool.iter().position(|p| p.base_ref == valid_ref) {
            if let Some(pooled) = self.idle_pool.remove(pos) {
                if pooled.worktree_path.exists()
                    && self
                        .is_worktree_clean(&pooled.worktree_path)
                        .unwrap_or(false)
                {
                    let wt_arg = pooled.worktree_path.to_string_lossy().into_owned();
                    run_git(
                        &self.repo_root,
                        &["worktree", "lock", "--reason", &lock_reason, &wt_arg],
                    )?;
                    let mut stats = pooled.stats;
                    stats.pool_hit = true;
                    let handle = FastWorktreeHandle {
                        worktree_id: valid_lease,
                        worktree_path: pooled.worktree_path.clone(),
                        base_ref: valid_ref,
                        lock_reason,
                        locked: true,
                        created_at_ms: now_epoch_ms(),
                        stats,
                    };
                    self.active_leases
                        .insert(handle.worktree_path.clone(), handle.clone());
                    return Ok(handle);
                }
                let _ = self.force_remove_path(&pooled.worktree_path);
            }
        }

        self.seq_counter = self.seq_counter.saturating_add(1);
        let worktree_id = format!("{valid_lease}-{}", self.seq_counter);
        let wt_dir_name = format!("wt-{worktree_id}");
        let wt_path = self.scratch_root.join(wt_dir_name);
        if wt_path.exists() {
            return Err(FastWorktreeError::PathPolicy(
                "worktree target path already exists".to_owned(),
            ));
        }

        let wt_str = wt_path.to_string_lossy().into_owned();
        run_git(
            &self.repo_root,
            &[
                "worktree",
                "add",
                "--no-checkout",
                "--detach",
                &wt_str,
                &valid_ref,
            ],
        )?;

        if let Err(err) = self.populate_locked_worktree(&wt_path, &wt_str, &valid_ref, &lock_reason)
        {
            let _ = self.force_remove_path(&wt_path);
            return Err(err);
        }

        let stats = self.clone_files_and_includes(&wt_path, &valid_ref)?;
        let _ = run_git(&wt_path, &["update-index", "--refresh", "-q"]);
        let handle = FastWorktreeHandle {
            worktree_id,
            worktree_path: canonicalize_clean(&wt_path)?,
            base_ref: valid_ref,
            lock_reason,
            locked: true,
            created_at_ms: now_epoch_ms(),
            stats,
        };
        self.active_leases
            .insert(handle.worktree_path.clone(), handle.clone());
        Ok(handle)
    }

    fn populate_locked_worktree(
        &self,
        wt_path: &Path,
        wt_str: &str,
        base_ref: &str,
        lock_reason: &str,
    ) -> Result<(), FastWorktreeError> {
        run_git(
            &self.repo_root,
            &["worktree", "lock", "--reason", lock_reason, wt_str],
        )?;
        let tree_spec = format!("{base_ref}^{{tree}}");
        if let Ok(tree_out) = run_git(&self.repo_root, &["rev-parse", "--verify", &tree_spec]) {
            let tree_oid = String::from_utf8_lossy(&tree_out).trim().to_owned();
            if !tree_oid.is_empty() {
                run_git(wt_path, &["read-tree", &tree_oid])?;
            }
        }
        Ok(())
    }

    fn clone_files_and_includes(
        &mut self,
        wt_path: &Path,
        base_ref: &str,
    ) -> Result<FastWorktreeStats, FastWorktreeError> {
        let mut stats = FastWorktreeStats {
            tracked_files: 0,
            included_files: 0,
            blocked_files: 0,
            cow_cloned_files: 0,
            hardlinked_files: 0,
            copied_files: 0,
            pool_hit: false,
        };

        let head_oid = run_git(&self.repo_root, &["rev-parse", "HEAD"])
            .ok()
            .map(|b| String::from_utf8_lossy(&b).trim().to_owned());
        let ref_oid = run_git(&self.repo_root, &["rev-parse", base_ref])
            .ok()
            .map(|b| String::from_utf8_lossy(&b).trim().to_owned());
        let matches_head = head_oid.is_some() && head_oid == ref_oid;

        let tree_spec = format!("{base_ref}^{{tree}}");
        let tracked_raw =
            if run_git(&self.repo_root, &["rev-parse", "--verify", &tree_spec]).is_ok() {
                run_git(
                    &self.repo_root,
                    &["ls-tree", "-r", "-z", "--name-only", base_ref],
                )?
            } else {
                Vec::new()
            };
        let mut tracked_paths: Vec<String> = Vec::new();
        let mut blocked_paths: Vec<String> = Vec::new();
        let mut tracked_set: BTreeSet<String> = BTreeSet::new();
        for slice in tracked_raw.split(|b| *b == 0) {
            if slice.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(slice).into_owned();
            if !is_worktree_path_allowed(&rel) {
                stats.blocked_files += 1;
                blocked_paths.push(rel);
                continue;
            }
            tracked_set.insert(rel.clone());
            tracked_paths.push(rel);
        }

        let mut fallback_paths: Vec<String> = Vec::new();
        if matches_head {
            for rel in &tracked_paths {
                let src = self.repo_root.join(rel);
                let dst = wt_path.join(rel);
                if let Ok(meta) = fs::symlink_metadata(&src) {
                    if !is_symlink_or_reparse(&meta) && meta.is_file() {
                        match cow_clone_file(&src, &dst, self.tracked_clone_policy)? {
                            CloneBackend::Clonefile | CloneBackend::Ficlone => {
                                stats.cow_cloned_files += 1
                            }
                            CloneBackend::Hardlink => stats.hardlinked_files += 1,
                            CloneBackend::Copy => stats.copied_files += 1,
                        }
                        stats.tracked_files += 1;
                        continue;
                    }
                }
                fallback_paths.push(rel.clone());
            }
        } else {
            fallback_paths.extend(tracked_paths.iter().cloned());
        }

        if !fallback_paths.is_empty() {
            let mut stdin_bytes = Vec::new();
            for rel in &fallback_paths {
                stdin_bytes.extend_from_slice(rel.as_bytes());
                stdin_bytes.push(0);
            }
            run_git_with_stdin(
                wt_path,
                &["checkout-index", "-q", "-f", "-z", "--stdin"],
                &stdin_bytes,
            )?;
            stats.tracked_files += fallback_paths.len();
        }
        if !blocked_paths.is_empty() {
            let mut skip_bytes = Vec::new();
            for rel in &blocked_paths {
                skip_bytes.extend_from_slice(rel.as_bytes());
                skip_bytes.push(0);
            }
            let _ = run_git_with_stdin(
                wt_path,
                &["update-index", "--skip-worktree", "-z", "--stdin"],
                &skip_bytes,
            );
        }

        let patterns = parse_worktreeinclude(&self.repo_root)?;
        let mut include_skip_set = tracked_set;
        if let Ok(index_raw) = run_git(&self.repo_root, &["ls-files", "-z"]) {
            for slice in index_raw.split(|b| *b == 0) {
                if !slice.is_empty() {
                    include_skip_set.insert(String::from_utf8_lossy(slice).into_owned());
                }
            }
        }
        let (include_paths, blocked_includes) =
            self.collect_include_candidates(&patterns, &include_skip_set)?;
        stats.blocked_files += blocked_includes;
        let mut inc_set = BTreeSet::new();
        for rel in include_paths {
            let src = self.repo_root.join(&rel);
            let dst = wt_path.join(&rel);
            match cow_clone_file(&src, &dst, self.include_clone_policy)? {
                CloneBackend::Clonefile | CloneBackend::Ficlone => stats.cow_cloned_files += 1,
                CloneBackend::Hardlink => stats.hardlinked_files += 1,
                CloneBackend::Copy => stats.copied_files += 1,
            }
            stats.included_files += 1;
            inc_set.insert(rel);
        }
        let canon_wt = canonicalize_clean(wt_path)?;
        self.included_paths_by_wt.insert(canon_wt, inc_set);
        Ok(stats)
    }

    pub fn release(
        &mut self,
        handle: &FastWorktreeHandle,
        pool_reclaim: bool,
    ) -> Result<(), FastWorktreeError> {
        self.active_leases.remove(&handle.worktree_path);
        let wt_arg = handle.worktree_path.to_string_lossy().into_owned();
        if handle.locked {
            let _ = run_git(&self.repo_root, &["worktree", "unlock", &wt_arg]);
        }
        if pool_reclaim
            && self.idle_pool.len() < self.max_pool_size
            && handle.worktree_path.exists()
            && self
                .is_worktree_clean(&handle.worktree_path)
                .unwrap_or(false)
        {
            self.idle_pool.push_back(PooledWorktree {
                base_ref: handle.base_ref.clone(),
                worktree_path: handle.worktree_path.clone(),
                idle_since_ms: now_epoch_ms(),
                stats: handle.stats.clone(),
            });
            return Ok(());
        }
        self.force_remove_path(&handle.worktree_path)
    }

    /// Reclaim idle unlocked pool entries older than `max_idle_ms` without ever touching locked active leases.
    pub fn gc_idle_pool(
        &mut self,
        max_idle_ms: u64,
        now_ms: Option<u64>,
    ) -> Result<usize, FastWorktreeError> {
        let now = now_ms.unwrap_or_else(now_epoch_ms);
        let mut retained = VecDeque::new();
        let mut removed = 0usize;
        while let Some(pooled) = self.idle_pool.pop_front() {
            if now.saturating_sub(pooled.idle_since_ms) >= max_idle_ms {
                self.force_remove_path(&pooled.worktree_path)?;
                removed += 1;
            } else {
                retained.push_back(pooled);
            }
        }
        self.idle_pool = retained;
        let _ = run_git(&self.repo_root, &["worktree", "prune"]);
        Ok(removed)
    }

    fn force_remove_path(&mut self, wt_path: &Path) -> Result<(), FastWorktreeError> {
        let canon_opt = canonicalize_clean(wt_path).ok();
        if let Some(ref canon) = canon_opt {
            if !canon.starts_with(&self.scratch_root) {
                return Err(FastWorktreeError::PathPolicy(
                    "refusing to remove worktree outside scratch_root".to_owned(),
                ));
            }
            self.included_paths_by_wt.remove(canon);
        }
        self.included_paths_by_wt.remove(wt_path);
        let wt_arg = wt_path.to_string_lossy().into_owned();
        let _ = run_git(&self.repo_root, &["worktree", "unlock", &wt_arg]);
        if let Err(err) = run_git(&self.repo_root, &["worktree", "remove", "--force", &wt_arg]) {
            if wt_path.exists() {
                fs::remove_dir_all(wt_path)?;
                let _ = run_git(&self.repo_root, &["worktree", "prune"]);
            } else {
                return Err(err);
            }
        }
        if wt_path.exists() {
            fs::remove_dir_all(wt_path)?;
        }
        Ok(())
    }
}

impl Drop for FastWorktreeManager {
    fn drop(&mut self) {
        let active: Vec<FastWorktreeHandle> = self.active_leases.values().cloned().collect();
        for handle in active {
            let _ = self.release(&handle, false);
        }
        while let Some(pooled) = self.idle_pool.pop_front() {
            let _ = self.force_remove_path(&pooled.worktree_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn make_temp_git_repo() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("aegis_fast_wt_test_{}_{}", std::process::id(), id));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(dir.join("src")).expect("create test repo");
        run_git(&dir, &["init"]).expect("git init");
        run_git(&dir, &["config", "user.name", "Test Bot"]).expect("git config name");
        run_git(&dir, &["config", "user.email", "test@aegis.local"]).expect("git config email");
        fs::write(dir.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n")
            .expect("write tracked file");
        run_git(&dir, &["add", "src/lib.rs"]).expect("git add");
        run_git(&dir, &["commit", "-m", "init"]).expect("git commit");
        dir
    }

    #[test]
    fn worktree_path_guard_hard_blocks_secrets_ssh_and_credentials() {
        assert!(is_worktree_path_allowed("src/lib.rs"));
        assert!(is_worktree_path_allowed(".env.example"));
        assert!(is_worktree_path_allowed(".env.sample"));
        assert!(is_worktree_path_allowed(".env.template"));
        assert!(is_worktree_path_allowed("config/.env.example"));
        assert!(is_worktree_path_allowed("config/local.toml"));
        assert!(!is_worktree_path_allowed(".env"));
        assert!(!is_worktree_path_allowed(".ENV"));
        assert!(!is_worktree_path_allowed(".env.local"));
        assert!(!is_worktree_path_allowed(".env.production"));
        assert!(!is_worktree_path_allowed("config/.env.dev"));
        assert!(!is_worktree_path_allowed(".envrc"));
        assert!(!is_worktree_path_allowed(".env.secret"));
        assert!(!is_worktree_path_allowed(".env.prod.secret"));
        assert!(!is_worktree_path_allowed("secrets/api.env"));
        assert!(!is_worktree_path_allowed(".ssh/id_rsa"));
        assert!(!is_worktree_path_allowed("keys/id_ed25519"));
        assert!(!is_worktree_path_allowed("deploy/server.pem"));
        assert!(!is_worktree_path_allowed("deploy/private.key"));
        assert!(!is_worktree_path_allowed("auth/credentials.json"));
        assert!(!is_worktree_path_allowed(".aws/config"));
        assert!(!is_worktree_path_allowed("../outside.txt"));
        assert!(!is_worktree_path_allowed(".git/config"));
    }

    #[test]
    fn fast_worktree_blocks_env_wildcards_and_non_head_ref_tracked_secrets() {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let repo = std::env::temp_dir().join(format!(
            "aegis_fast_wt_ref_test_{}_{}",
            std::process::id(),
            id
        ));
        if repo.exists() {
            let _ = fs::remove_dir_all(&repo);
        }
        fs::create_dir_all(repo.join("src")).expect("create test repo");
        run_git(&repo, &["init"]).expect("git init");
        run_git(&repo, &["config", "user.name", "Test Bot"]).expect("git config name");
        run_git(&repo, &["config", "user.email", "test@aegis.local"]).expect("git config email");
        fs::write(repo.join("src/app.rs"), "pub fn v() -> u32 { 1 }\n").expect("write c1 app");
        fs::write(repo.join("deploy.pem"), "PRIVATE_PEM_MATERIAL\n").expect("write c1 pem");
        run_git(&repo, &["add", "src/app.rs", "deploy.pem"]).expect("git add c1");
        run_git(&repo, &["commit", "-m", "c1"]).expect("git commit c1");

        fs::write(repo.join("src/v2.rs"), "pub fn v2() -> u32 { 2 }\n").expect("write c2 v2");
        run_git(&repo, &["add", "src/v2.rs"]).expect("git add c2");
        run_git(&repo, &["commit", "-m", "c2"]).expect("git commit c2");

        // Adversarial .worktreeinclude with wildcards trying to pull .env* and keys
        fs::write(
            repo.join(".worktreeinclude"),
            "*\n.env*\nkeys/**\n.ssh/**\n",
        )
        .expect("write include");
        fs::write(repo.join(".env"), "DB_PASS=secret\n").expect("write .env");
        fs::write(repo.join(".env.local"), "LOCAL_SECRET=1\n").expect("write .env.local");
        fs::write(repo.join(".env.example"), "PORT=8080\n").expect("write .env.example");
        fs::write(repo.join(".env.sample"), "HOST=localhost\n").expect("write .env.sample");
        fs::write(repo.join(".env.template"), "LOG=info\n").expect("write .env.template");

        let mut manager = FastWorktreeManager::new(&repo, None).expect("manager");
        let head_wt = manager
            .acquire("HEAD", "worker-head", "env-test")
            .expect("acquire HEAD");
        assert!(head_wt.worktree_path.join("src/v2.rs").is_file());
        assert!(head_wt.worktree_path.join(".env.example").is_file());
        assert!(head_wt.worktree_path.join(".env.sample").is_file());
        assert!(head_wt.worktree_path.join(".env.template").is_file());
        assert!(!head_wt.worktree_path.join(".env").exists());
        assert!(!head_wt.worktree_path.join(".env.local").exists());
        assert!(!head_wt.worktree_path.join("deploy.pem").exists());

        // Non-HEAD ref (`HEAD~1`) must NEVER invoke `checkout-index -a` or extract tracked `deploy.pem`
        let c1_wt = manager
            .acquire("HEAD~1", "worker-c1", "non-head-test")
            .expect("acquire c1");
        assert!(c1_wt.worktree_path.join("src/app.rs").is_file());
        assert!(!c1_wt.worktree_path.join("src/v2.rs").exists());
        assert!(!c1_wt.worktree_path.join("deploy.pem").exists());
        assert!(c1_wt.stats.blocked_files >= 1);
        assert!(
            manager
                .is_worktree_clean(&c1_wt.worktree_path)
                .expect("clean check")
        );

        drop(manager);
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn fast_worktree_acquire_lock_include_isolation_pool_and_gc() {
        let repo = make_temp_git_repo();
        fs::write(
            repo.join(".worktreeinclude"),
            ".tool-versions\n.env.secret\nauth/credentials.json\n",
        )
        .expect("include");
        fs::write(repo.join(".tool-versions"), "rust 1.90\n").expect("tool-versions");
        fs::write(repo.join(".env.secret"), "API_KEY=do_not_copy\n").expect("secret");
        fs::create_dir_all(repo.join("auth")).expect("auth dir");
        fs::write(repo.join("auth/credentials.json"), "{\"secret\":true}\n").expect("creds");

        let mut manager = FastWorktreeManager::new(&repo, None).expect("manager");
        let handle = manager
            .acquire("HEAD", "worker-1", "test-run")
            .expect("acquire worktree");
        assert!(handle.locked);
        assert!(handle.worktree_path.join("src/lib.rs").is_file());
        assert!(handle.worktree_path.join(".tool-versions").is_file());
        assert!(!handle.worktree_path.join(".env.secret").exists());
        assert!(!handle.worktree_path.join("auth/credentials.json").exists());
        assert!(handle.stats.blocked_files >= 2);

        // Verify git worktree lock actually prevents forced removal without unlock!
        let list_out = String::from_utf8_lossy(
            &run_git(&repo, &["worktree", "list", "--porcelain"]).expect("list"),
        )
        .into_owned();
        assert!(list_out.contains("locked"));

        // Edits inside worktree must NOT mutate primary repo!
        fs::write(
            handle.worktree_path.join("src/lib.rs"),
            "pub fn answer() -> u32 { 99 }\n",
        )
        .expect("edit wt");
        assert_eq!(
            fs::read_to_string(repo.join("src/lib.rs")).expect("read primary"),
            "pub fn answer() -> u32 { 42 }\n"
        );
        // Dirty worktree is NOT returned to idle pool
        manager.release(&handle, true).expect("release dirty");
        assert_eq!(manager.idle_pool_len(), 0);

        // Clean worktree IS pooled and reused as a pool hit, then GC'd when expired!
        let clean_handle = manager
            .acquire("HEAD", "worker-2", "pool-test")
            .expect("acquire 2");
        assert!(!clean_handle.stats.pool_hit);
        let first_path = clean_handle.worktree_path.clone();
        manager.release(&clean_handle, true).expect("pool release");
        assert_eq!(manager.idle_pool_len(), 1);

        let reused = manager
            .acquire("HEAD", "worker-3", "reuse-test")
            .expect("acquire 3");
        assert!(reused.stats.pool_hit);
        assert_eq!(reused.worktree_path, first_path);
        manager.release(&reused, true).expect("re-pool");
        assert_eq!(manager.idle_pool_len(), 1);

        let future_ms = now_epoch_ms().saturating_add(60_000);
        let evicted = manager.gc_idle_pool(1_000, Some(future_ms)).expect("gc");
        assert_eq!(evicted, 1);
        assert_eq!(manager.idle_pool_len(), 0);
        assert!(!first_path.exists());

        drop(manager);
        let _ = fs::remove_dir_all(&repo);
    }
}
