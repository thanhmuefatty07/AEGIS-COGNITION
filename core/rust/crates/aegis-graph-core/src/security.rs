//! O_NOFOLLOW / Windows reparse-point workspace containment & .gitignore walker.

use crate::model::Lang;
use ignore::WalkBuilder;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_MAX_FILES: usize = 25_000;
pub const DEFAULT_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;

const IGNORED_DIRS: &[&str] = &[
    ".aegis",
    ".cache",
    ".git",
    ".hg",
    ".local",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "target",
    "vendor",
];

/// Bounded workspace traversal limits.
#[derive(Clone, Copy, Debug)]
pub struct WalkLimits {
    pub max_files: usize,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

#[derive(Debug, Error)]
pub enum ContainmentError {
    #[error("unsafe or unnormalized workspace path: {0}")]
    UnsafePath(String),
    #[error("workspace path contains a symlink or reparse point: {0}")]
    ReparseOrSymlink(String),
    #[error("workspace file exceeds byte limit ({0} bytes)")]
    TooLarge(u64),
    #[error("workspace traversal limit exceeded")]
    LimitExceeded,
    #[error("workspace file is not a valid regular UTF-8 text file")]
    UnsupportedContent,
    #[error("workspace I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Verified contained file read.
#[derive(Clone, Debug)]
pub struct ContainedRead {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub blake3_hash: [u8; 32],
}

/// Walked workspace file ready for AST extraction.
#[derive(Clone, Debug)]
pub struct WalkedFile {
    pub rel_path: String,
    pub lang: Lang,
    pub blake3_hash: [u8; 32],
    pub text: String,
}

/// Output of full contained workspace walk.
#[derive(Clone, Debug)]
pub struct WalkResult {
    pub files: Vec<WalkedFile>,
    pub merkle_root: [u8; 32],
    pub overflowed: bool,
}

/// Validate and normalize a repo-relative POSIX path without touching disk.
pub fn normalize_rel_path(raw: &str) -> Result<String, ContainmentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
    {
        return Err(ContainmentError::UnsafePath(raw.to_owned()));
    }
    if trimmed.as_bytes().get(1) == Some(&b':') {
        return Err(ContainmentError::UnsafePath(raw.to_owned()));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ContainmentError::UnsafePath(raw.to_owned()));
        }
        if seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case(".aegis") {
            return Err(ContainmentError::UnsafePath(raw.to_owned()));
        }
        parts.push(seg);
    }
    let filename = parts.last().copied().unwrap_or("");
    if is_secret_filename(filename) {
        return Err(ContainmentError::UnsafePath(raw.to_owned()));
    }
    Ok(parts.join("/"))
}

fn is_ignored_dir_name(name: &str) -> bool {
    IGNORED_DIRS
        .iter()
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
}

fn is_secret_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

/// Compute BLAKE3 Merkle root over sorted `(relative_path, file_blake3)` pairs.
pub fn compute_merkle_root<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a [u8; 32])>,
) -> [u8; 32] {
    let mut sorted: BTreeMap<&'a str, &'a [u8; 32]> = BTreeMap::new();
    for (path, hash) in entries {
        sorted.insert(path, hash);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aegis-graph-merkle-v1\0");
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for (path, hash) in sorted {
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update(hash);
    }
    *hasher.finalize().as_bytes()
}

/// Read one workspace file strictly beneath `root` without following symlinks or reparse points.
pub fn read_contained_file(
    root: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> Result<ContainedRead, ContainmentError> {
    let normalized = normalize_rel_path(rel_path)?;
    let segments: Vec<&str> = normalized.split('/').collect();
    let bytes = read_segments_no_follow(root, &segments, max_bytes)?;
    let blake3_hash = *blake3::hash(&bytes).as_bytes();
    Ok(ContainedRead {
        rel_path: normalized,
        bytes,
        blake3_hash,
    })
}

fn is_text_utf8(bytes: &[u8]) -> Option<String> {
    let probe = &bytes[..bytes.len().min(8192)];
    if probe.contains(&0u8) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// Walk workspace root respecting `.gitignore` and strict no-follow containment.
pub fn walk_workspace_files(
    root: &Path,
    limits: WalkLimits,
) -> Result<WalkResult, ContainmentError> {
    let canon_root = validate_root_dir(root)?;
    let mut walker = WalkBuilder::new(&canon_root);
    walker
        .follow_links(false)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .parents(false)
        .require_git(false)
        .sort_by_file_path(|a, b| a.cmp(b))
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            if entry.depth() > 0 {
                if is_reparse_or_symlink_entry(entry) {
                    return false;
                }
                if entry.file_type().is_some_and(|ft| ft.is_dir()) && is_ignored_dir_name(&name) {
                    return false;
                }
                if entry.file_type().is_some_and(|ft| ft.is_file()) && is_secret_filename(&name) {
                    return false;
                }
            }
            true
        });

    let mut files = Vec::new();
    let mut total_bytes = 0usize;
    let mut overflowed = false;

    for result in walker.build() {
        let Ok(entry) = result else {
            continue;
        };
        if entry.depth() == 0 || !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if is_reparse_or_symlink_entry(&entry) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&canon_root) else {
            continue;
        };
        let rel_str = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let Some(lang) = Lang::from_path(&rel_str) else {
            continue;
        };
        if files.len() >= limits.max_files {
            overflowed = true;
            break;
        }
        let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
        let read_cap = limits.max_file_bytes.min(remaining);
        if read_cap == 0 {
            overflowed = true;
            break;
        }
        let Ok(contained) = read_contained_file(&canon_root, &rel_str, read_cap) else {
            continue;
        };
        total_bytes = total_bytes.saturating_add(contained.bytes.len());
        let Some(text) = is_text_utf8(&contained.bytes) else {
            continue;
        };
        files.push(WalkedFile {
            rel_path: contained.rel_path,
            lang,
            blake3_hash: contained.blake3_hash,
            text,
        });
    }

    let merkle_root =
        compute_merkle_root(files.iter().map(|f| (f.rel_path.as_str(), &f.blake3_hash)));
    Ok(WalkResult {
        files,
        merkle_root,
        overflowed,
    })
}

pub fn validate_root_dir(root: &Path) -> Result<PathBuf, ContainmentError> {
    let meta = std::fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ContainmentError::ReparseOrSymlink(
            root.display().to_string(),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ContainmentError::ReparseOrSymlink(
                root.display().to_string(),
            ));
        }
    }
    Ok(std::fs::canonicalize(root)?)
}

fn is_reparse_or_symlink_entry(entry: &ignore::DirEntry) -> bool {
    if entry.path_is_symlink() {
        return true;
    }
    if let Ok(meta) = std::fs::symlink_metadata(entry.path()) {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
fn read_segments_no_follow(
    root: &Path,
    segments: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, ContainmentError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let canon_root = validate_root_dir(root)?;
    let root_c = CString::new(canon_root.as_os_str().as_bytes())
        .map_err(|_| ContainmentError::UnsafePath(canon_root.display().to_string()))?;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `root_c` is a NUL-terminated path validated as a non-symlink directory.
    let mut dir_fd = unsafe { libc::open(root_c.as_ptr(), dir_flags) };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    for &seg in &segments[..segments.len().saturating_sub(1)] {
        let seg_c = match CString::new(seg.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                // SAFETY: `dir_fd` is an open descriptor owned by this scope.
                unsafe { libc::close(dir_fd) };
                return Err(ContainmentError::UnsafePath(seg.to_owned()));
            }
        };
        // SAFETY: `dir_fd` is valid and `seg_c` is NUL-terminated; O_NOFOLLOW blocks symlinks.
        let next_fd = unsafe { libc::openat(dir_fd, seg_c.as_ptr(), dir_flags) };
        // SAFETY: close parent directory descriptor immediately.
        unsafe { libc::close(dir_fd) };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ContainmentError::ReparseOrSymlink(seg.to_owned()));
            }
            return Err(err.into());
        }
        dir_fd = next_fd;
    }

    let last = segments.last().ok_or_else(|| {
        // SAFETY: `dir_fd` is open.
        unsafe { libc::close(dir_fd) };
        ContainmentError::UnsafePath(String::new())
    })?;
    let file_c = match CString::new(last.as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            // SAFETY: `dir_fd` is open.
            unsafe { libc::close(dir_fd) };
            return Err(ContainmentError::UnsafePath((*last).to_owned()));
        }
    };
    let file_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is valid, `file_c` is NUL-terminated, `O_NOFOLLOW` forbids symlinks.
    let file_fd = unsafe { libc::openat(dir_fd, file_c.as_ptr(), file_flags) };
    // SAFETY: `dir_fd` is no longer needed.
    unsafe { libc::close(dir_fd) };
    if file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ContainmentError::ReparseOrSymlink((*last).to_owned()));
        }
        return Err(err.into());
    }

    // SAFETY: `file_fd` is an open file descriptor owned exclusively by `file`.
    let mut file = unsafe { File::from_raw_fd(file_fd) };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ContainmentError::UnsupportedContent);
    }
    #[allow(clippy::useless_conversion)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(ContainmentError::ReparseOrSymlink((*last).to_owned()));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(ContainmentError::TooLarge(meta.len()));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    (&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ContainmentError::TooLarge(buf.len() as u64));
    }
    Ok(buf)
}

#[cfg(windows)]
fn read_segments_no_follow(
    root: &Path,
    segments: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, ContainmentError> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING,
    };

    const MAX_PATH_BUF: usize = 32_768;

    fn win_path_key(path: &Path) -> String {
        let s = path.to_string_lossy();
        let stripped = s
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| s.strip_prefix(r"\\?\").map(str::to_owned))
            .unwrap_or_else(|| s.into_owned());
        stripped.replace('/', "\\").to_ascii_lowercase()
    }

    fn check_handle_non_reparse_and_path(
        handle: HANDLE,
        expected: &Path,
        expect_dir: bool,
    ) -> Result<u64, ContainmentError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is an open Win32 file handle and `info` is valid writable memory.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ContainmentError::ReparseOrSymlink(
                expected.display().to_string(),
            ));
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_dir != expect_dir {
            return Err(ContainmentError::UnsupportedContent);
        }
        if !expect_dir && info.nNumberOfLinks != 1 {
            return Err(ContainmentError::ReparseOrSymlink(
                expected.display().to_string(),
            ));
        }
        let mut stack_buf = [0u16; 512];
        // SAFETY: `handle` is open and `stack_buf` has 512 u16 elements.
        let len = unsafe {
            GetFinalPathNameByHandleW(handle, stack_buf.as_mut_ptr(), stack_buf.len() as u32, 0)
        };
        if len == 0 {
            return Err(ContainmentError::UnsafePath(expected.display().to_string()));
        }
        let actual = if (len as usize) < stack_buf.len() {
            PathBuf::from(String::from_utf16_lossy(&stack_buf[..len as usize]))
        } else {
            let mut heap_buf = vec![0u16; MAX_PATH_BUF];
            // SAFETY: `handle` is open and `heap_buf` has `MAX_PATH_BUF` u16 elements.
            let hlen = unsafe {
                GetFinalPathNameByHandleW(handle, heap_buf.as_mut_ptr(), heap_buf.len() as u32, 0)
            };
            if hlen == 0 || (hlen as usize) >= heap_buf.len() {
                return Err(ContainmentError::UnsafePath(expected.display().to_string()));
            }
            PathBuf::from(String::from_utf16_lossy(&heap_buf[..hlen as usize]))
        };
        if win_path_key(&actual) != win_path_key(expected) {
            return Err(ContainmentError::ReparseOrSymlink(
                expected.display().to_string(),
            ));
        }
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        Ok(size)
    }

    let canon_root = validate_root_dir(root)?;
    let mut cur = canon_root.clone();
    for &seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(ContainmentError::ReparseOrSymlink(
                cur.display().to_string(),
            ));
        }
        if !meta.is_dir() {
            return Err(ContainmentError::UnsafePath(cur.display().to_string()));
        }
        let wide: Vec<u16> = cur.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT` prevents traversing junctions.
        let dir_h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if dir_h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let check = check_handle_non_reparse_and_path(dir_h, &cur, true);
        // SAFETY: close intermediate directory handle.
        unsafe { CloseHandle(dir_h) };
        check?;
    }

    let last = segments
        .last()
        .ok_or_else(|| ContainmentError::UnsafePath(String::new()))?;
    cur.push(last);
    let file_meta = std::fs::symlink_metadata(&cur)?;
    if file_meta.file_type().is_symlink()
        || file_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(ContainmentError::ReparseOrSymlink(
            cur.display().to_string(),
        ));
    }
    let wide: Vec<u16> = cur.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT` opens reparse target directly for attribute check.
    let file_h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if file_h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    let file_size = match check_handle_non_reparse_and_path(file_h, &cur, false) {
        Ok(sz) => sz,
        Err(err) => {
            // SAFETY: close handle on verification failure.
            unsafe { CloseHandle(file_h) };
            return Err(err);
        }
    };
    if file_size > max_bytes as u64 {
        // SAFETY: close handle when exceeding max_bytes.
        unsafe { CloseHandle(file_h) };
        return Err(ContainmentError::TooLarge(file_size));
    }
    // SAFETY: `file_h` is valid and non-reparse; ownership transfers to `File`.
    let mut file = unsafe { File::from_raw_handle(file_h as _) };
    let mut buf = Vec::with_capacity((file_size as usize).min(max_bytes));
    (&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ContainmentError::TooLarge(buf.len() as u64));
    }
    Ok(buf)
}
