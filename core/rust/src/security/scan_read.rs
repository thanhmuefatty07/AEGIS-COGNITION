//! OS-native TOCTOU-safe file reader bounded strictly beneath a root directory.
//!
//! Clean-room scan-read confinement primitives for `AEGIS-COGNITION`:
//! - Linux: atomic `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with
//!   component-by-component `openat(O_NOFOLLOW | O_CLOEXEC)` fallback.
//! - macOS/BSD: component-by-component `openat(O_NOFOLLOW | O_CLOEXEC)` walk
//!   + `fstat` regular-file verification.
//! - Windows: handle-verified component walk using `CreateFileW` with
//!   `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFileInformationByHandle` reparse-point
//!   rejection, and `GetFinalPathNameByHandleW` root-prefix confinement check.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path};

pub const DEFAULT_SCAN_READ_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SCAN_READ_CAP_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanReadOptions {
    pub max_bytes: usize,
    pub reject_hardlinks: bool,
}

impl Default for ScanReadOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_SCAN_READ_MAX_BYTES,
            reject_hardlinks: false,
        }
    }
}

impl ScanReadOptions {
    pub const fn strict(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            reject_hardlinks: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanReadResult {
    pub bytes: Vec<u8>,
    pub blake3_hex: String,
    pub mechanism: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ScanReadError {
    #[error("invalid scan_read path: {0}")]
    InvalidPath(&'static str),
    #[error("path escapes or violates root boundary: {0}")]
    BoundaryViolation(&'static str),
    #[error("hardlinked file forbidden (link count {link_count} != 1)")]
    HardlinkForbidden { link_count: u64 },
    #[error("target is not a regular file")]
    NotRegularFile,
    #[error("file exceeds maximum allowed read cap ({limit} bytes)")]
    FileTooLarge { limit: usize },
    #[error("I/O error: {0}")]
    Io(String),
}

fn validate_relative_components(rel_path: &Path) -> Result<Vec<&OsStr>, ScanReadError> {
    let raw = rel_path.as_os_str().to_string_lossy();
    if raw.is_empty() {
        return Err(ScanReadError::InvalidPath("empty relative path"));
    }
    if raw.contains('\0') {
        return Err(ScanReadError::InvalidPath("NUL byte in path"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ScanReadError::BoundaryViolation("absolute path forbidden"));
    }

    let mut comps = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s.contains('/') || s.contains('\\') || s.contains(':') {
                    return Err(ScanReadError::InvalidPath("malformed path component"));
                }
                if s.ends_with(' ') || s.ends_with('.') {
                    return Err(ScanReadError::InvalidPath(
                        "trailing dot or space in path component",
                    ));
                }
                if is_windows_reserved_device(&s) {
                    return Err(ScanReadError::InvalidPath("reserved device name"));
                }
                comps.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ScanReadError::BoundaryViolation(
                    "parent traversal (..) forbidden",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ScanReadError::BoundaryViolation(
                    "root or drive prefix forbidden",
                ));
            }
        }
    }
    if comps.is_empty() {
        return Err(ScanReadError::InvalidPath("path resolves to root itself"));
    }
    Ok(comps)
}

fn is_windows_reserved_device(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn read_bounded(
    file: &mut std::fs::File,
    max_bytes: usize,
    mechanism: &'static str,
) -> Result<ScanReadResult, ScanReadError> {
    let mut buf = Vec::new();
    let take_limit = (max_bytes as u64).saturating_add(1);
    file.take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|e| ScanReadError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(ScanReadError::FileTooLarge { limit: max_bytes });
    }
    let digest = blake3::hash(&buf);
    Ok(ScanReadResult {
        bytes: buf,
        blake3_hex: digest.to_hex().to_string(),
        mechanism,
    })
}

/// Safely read `rel_path` strictly beneath `root` without following symlinks,
/// NTFS junctions, or escaping the root directory, enforcing `max_bytes`.
pub fn scan_read_beneath(
    root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<ScanReadResult, ScanReadError> {
    scan_read_beneath_with_options(
        root,
        rel_path,
        ScanReadOptions {
            max_bytes,
            reject_hardlinks: false,
        },
    )
}

/// Safely read `rel_path` strictly beneath `root` with explicit policy options
/// (including strict `nlink == 1` hardlink rejection).
pub fn scan_read_beneath_with_options(
    root: &Path,
    rel_path: &Path,
    options: ScanReadOptions,
) -> Result<ScanReadResult, ScanReadError> {
    if options.max_bytes == 0 || options.max_bytes > MAX_SCAN_READ_CAP_BYTES {
        return Err(ScanReadError::InvalidPath(
            "max_bytes out of [1, 32 MiB] bounds",
        ));
    }
    let components = validate_relative_components(rel_path)?;
    scan_read_platform(root, &components, options)
}

#[cfg(unix)]
fn scan_read_platform(
    root: &Path,
    components: &[&OsStr],
    options: ScanReadOptions,
) -> Result<ScanReadResult, ScanReadError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::RawFd;

    struct OwnedFd(RawFd);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `OwnedFd` exclusively owns this valid Unix file descriptor.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| ScanReadError::InvalidPath("NUL in root path"))?;
    // SAFETY: Valid NUL-terminated path pointer passed to `open`.
    let root_fd_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd_raw < 0 {
        return Err(ScanReadError::Io(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let root_fd = OwnedFd(root_fd_raw);

    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        let joined: Vec<u8> = components
            .iter()
            .map(|c| c.as_bytes())
            .collect::<Vec<_>>()
            .join(&b'/');
        if let Ok(rel_c) = CString::new(joined) {
            let how = OpenHow {
                flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
            };
            // SAFETY: Valid fd, C-string pointer, and `OpenHow` struct matching Linux ABI.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    root_fd.0,
                    rel_c.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if fd >= 0 {
                return verify_and_read_unix_fd(fd as RawFd, options, "linux_openat2_beneath");
            }
            let err = std::io::Error::last_os_error();
            let raw_errno = err.raw_os_error().unwrap_or(0);
            if raw_errno != libc::ENOSYS && raw_errno != libc::EPERM {
                return Err(map_unix_open_error(raw_errno, err));
            }
        }
    }

    // Portable POSIX component-by-component `openat(O_NOFOLLOW | O_CLOEXEC)` walk.
    let mut cur_fd = root_fd;
    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let comp_c = CString::new(comp.as_bytes())
            .map_err(|_| ScanReadError::InvalidPath("NUL in path component"))?;
        let flags = if is_last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: `cur_fd.0` is an open directory fd and `comp_c` is NUL-terminated.
        let next_raw = unsafe { libc::openat(cur_fd.0, comp_c.as_ptr(), flags) };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            let raw_errno = err.raw_os_error().unwrap_or(0);
            // macOS/BSD returns ENOTDIR (not ELOOP) when O_DIRECTORY|O_NOFOLLOW hits a symlink.
            if !is_last && raw_errno == libc::ENOTDIR {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `cur_fd.0` is open and `comp_c` is NUL-terminated.
                if unsafe {
                    libc::fstatat(
                        cur_fd.0,
                        comp_c.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                {
                    return Err(ScanReadError::BoundaryViolation(
                        "symlink or mount boundary crossed",
                    ));
                }
            }
            return Err(map_unix_open_error(raw_errno, err));
        }
        if is_last {
            return verify_and_read_unix_fd(next_raw, options, "posix_openat_nofollow");
        }
        cur_fd = OwnedFd(next_raw);
    }
    Err(ScanReadError::InvalidPath("empty path components"))
}

#[cfg(unix)]
fn map_unix_open_error(errno: i32, err: std::io::Error) -> ScanReadError {
    if errno == libc::ELOOP || errno == libc::EXDEV {
        ScanReadError::BoundaryViolation("symlink or mount boundary crossed")
    } else if errno == libc::EISDIR || errno == libc::ENOTDIR {
        ScanReadError::NotRegularFile
    } else {
        ScanReadError::Io(err.to_string())
    }
}

#[cfg(unix)]
fn verify_and_read_unix_fd(
    fd: std::os::unix::io::RawFd,
    options: ScanReadOptions,
    mechanism: &'static str,
) -> Result<ScanReadResult, ScanReadError> {
    use std::os::unix::io::FromRawFd;

    // SAFETY: Caller transfers sole ownership of an open valid file descriptor.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is owned by `file` and remains open for the duration of `fstat`.
    if unsafe { libc::fstat(fd, &mut stat_buf) } != 0 {
        return Err(ScanReadError::Io(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    if (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(ScanReadError::NotRegularFile);
    }
    let link_count = stat_buf.st_nlink as u64;
    if options.reject_hardlinks && link_count != 1 {
        return Err(ScanReadError::HardlinkForbidden { link_count });
    }
    if stat_buf.st_size < 0 || (stat_buf.st_size as u64) > (options.max_bytes as u64) {
        return Err(ScanReadError::FileTooLarge {
            limit: options.max_bytes,
        });
    }
    read_bounded(&mut file, options.max_bytes, mechanism)
}

#[cfg(windows)]
fn scan_read_platform(
    root: &Path,
    components: &[&OsStr],
    options: ScanReadOptions,
) -> Result<ScanReadResult, ScanReadError> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
        GetFinalPathNameByHandleW, OPEN_EXISTING,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `OwnedHandle` exclusively owns this Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn open_no_reparse(
        path: &Path,
        access: u32,
        share_delete: bool,
    ) -> Result<OwnedHandle, ScanReadError> {
        let wide = to_wide_nul(path);
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let share = if share_delete {
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        };
        // SAFETY: Valid NUL-terminated UTF-16 path passed to `CreateFileW`.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(ScanReadError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(OwnedHandle(handle))
    }

    fn handle_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, ScanReadError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is an open Win32 handle and `info` is valid writable memory.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(ScanReadError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(info)
    }

    fn final_path_lower(handle: HANDLE) -> Result<String, ScanReadError> {
        // SAFETY: Query required buffer length for normalized final path name.
        let needed = unsafe {
            GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED)
        };
        if needed == 0 {
            return Err(ScanReadError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let mut buf = vec![0u16; needed as usize + 1];
        // SAFETY: Buffer has capacity >= `needed`.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if written == 0 || (written as usize) >= buf.len() {
            return Err(ScanReadError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(String::from_utf16_lossy(&buf[..written as usize]).to_lowercase())
    }

    let root_handle = open_no_reparse(root, 0, true)?;
    let root_info = handle_info(root_handle.0)?;
    if (root_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(ScanReadError::BoundaryViolation(
            "root directory must not be a reparse point",
        ));
    }
    if (root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(ScanReadError::InvalidPath("root is not a directory"));
    }
    let mut root_canonical = final_path_lower(root_handle.0)?;
    if !root_canonical.ends_with('\\') {
        root_canonical.push('\\');
    }

    let mut pinned_dirs: Vec<OwnedHandle> = Vec::with_capacity(components.len());
    let mut cur_path = PathBuf::from(root);
    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        cur_path.push(comp);
        if !is_last {
            let dir_h = open_no_reparse(&cur_path, 0, false)?;
            let dir_info = handle_info(dir_h.0)?;
            if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(ScanReadError::BoundaryViolation(
                    "intermediate directory is a symlink or junction",
                ));
            }
            if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(ScanReadError::NotRegularFile);
            }
            let dir_final = final_path_lower(dir_h.0)?;
            if !dir_final.starts_with(&root_canonical) {
                return Err(ScanReadError::BoundaryViolation(
                    "intermediate directory escaped root",
                ));
            }
            pinned_dirs.push(dir_h);
        } else {
            let leaf_h = match open_no_reparse(&cur_path, FILE_GENERIC_READ, true) {
                Ok(h) => h,
                Err(_) => {
                    // Fallback to attribute-only open so directories / junctions are classified
                    // deterministically instead of collapsing to generic Access Denied I/O errors.
                    let meta_h = open_no_reparse(&cur_path, 0, true)?;
                    let meta_info = handle_info(meta_h.0)?;
                    if (meta_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Err(ScanReadError::BoundaryViolation(
                            "target is a symlink or reparse point",
                        ));
                    }
                    if (meta_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        return Err(ScanReadError::NotRegularFile);
                    }
                    return Err(ScanReadError::Io(
                        "target file could not be opened for reading".into(),
                    ));
                }
            };
            // SAFETY: `leaf_h.0` is an open Win32 handle.
            if unsafe { GetFileType(leaf_h.0) } != FILE_TYPE_DISK {
                return Err(ScanReadError::NotRegularFile);
            }
            let leaf_info = handle_info(leaf_h.0)?;
            if (leaf_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(ScanReadError::BoundaryViolation(
                    "target file is a symlink or reparse point",
                ));
            }
            if (leaf_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(ScanReadError::NotRegularFile);
            }
            if options.reject_hardlinks && leaf_info.nNumberOfLinks != 1 {
                return Err(ScanReadError::HardlinkForbidden {
                    link_count: u64::from(leaf_info.nNumberOfLinks),
                });
            }
            let leaf_final = final_path_lower(leaf_h.0)?;
            if !leaf_final.starts_with(&root_canonical) {
                return Err(ScanReadError::BoundaryViolation(
                    "target file escaped root boundary",
                ));
            }
            let size = ((leaf_info.nFileSizeHigh as u64) << 32) | (leaf_info.nFileSizeLow as u64);
            if size > options.max_bytes as u64 {
                return Err(ScanReadError::FileTooLarge {
                    limit: options.max_bytes,
                });
            }
            let raw_handle = leaf_h.0 as RawHandle;
            std::mem::forget(leaf_h);
            // SAFETY: Ownership of `raw_handle` is transferred exclusively to `File`.
            let mut file = unsafe { std::fs::File::from_raw_handle(raw_handle) };
            let result = read_bounded(
                &mut file,
                options.max_bytes,
                "windows_reparse_verified_handle",
            );
            drop(pinned_dirs);
            return result;
        }
    }
    Err(ScanReadError::InvalidPath("empty path components"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn scan_read_reads_regular_nested_file_and_rejects_escapes_and_oversize() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("src/nested")).unwrap();
        fs::write(root.join("src/nested/mod.rs"), b"pub fn safe() {}\n").unwrap();
        let outside = dir.path().join("outside_secret.txt");
        fs::write(&outside, b"TOP_SECRET_OUTSIDE").unwrap();

        let ok = scan_read_beneath(&root, Path::new("src/nested/mod.rs"), 4096).unwrap();
        assert_eq!(ok.bytes, b"pub fn safe() {}\n");
        assert_eq!(ok.blake3_hex.len(), 64);

        // Parent traversal must fail closed
        assert!(matches!(
            scan_read_beneath(&root, Path::new("../outside_secret.txt"), 4096),
            Err(ScanReadError::BoundaryViolation(_))
        ));

        // Absolute path must fail closed
        assert!(matches!(
            scan_read_beneath(&root, &outside, 4096),
            Err(ScanReadError::BoundaryViolation(_))
        ));

        // Directory target must fail closed
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/nested"), 4096),
            Err(ScanReadError::NotRegularFile)
        ));

        // Oversized file must fail closed
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/nested/mod.rs"), 4),
            Err(ScanReadError::FileTooLarge { limit: 4 })
        ));

        // Reserved device name, trailing dot/space, & NTFS alternate data stream rejected
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/NUL"), 4096),
            Err(ScanReadError::InvalidPath(_))
        ));
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/nested/mod.rs."), 4096),
            Err(ScanReadError::InvalidPath(_))
        ));
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/nested/mod.rs "), 4096),
            Err(ScanReadError::InvalidPath(_))
        ));
        assert!(matches!(
            scan_read_beneath(&root, Path::new("src/nested/mod.rs:evil"), 4096),
            Err(ScanReadError::InvalidPath(_))
        ));
    }

    #[test]
    fn scan_read_strict_rejects_hardlinks_and_accepts_single_link_regular_file() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("outside_original.txt");
        fs::write(&outside, b"HARDLINK_CANARY").unwrap();
        let linked = root.join("hardlinked.txt");
        fs::hard_link(&outside, &linked).unwrap();
        fs::write(root.join("single.txt"), b"SINGLE_LINK_OK").unwrap();

        // Default scan_read_beneath preserves backward compatibility for existing callers
        let legacy = scan_read_beneath(&root, Path::new("hardlinked.txt"), 4096).unwrap();
        assert_eq!(legacy.bytes, b"HARDLINK_CANARY");

        // Strict option rejects hardlinked file (nlink == 2)
        assert!(matches!(
            scan_read_beneath_with_options(
                &root,
                Path::new("hardlinked.txt"),
                ScanReadOptions::strict(4096)
            ),
            Err(ScanReadError::HardlinkForbidden { link_count: 2 })
        ));

        // Strict option accepts regular file with nlink == 1
        let single = scan_read_beneath_with_options(
            &root,
            Path::new("single.txt"),
            ScanReadOptions::strict(4096),
        )
        .unwrap();
        assert_eq!(single.bytes, b"SINGLE_LINK_OK");
    }

    #[cfg(unix)]
    #[test]
    fn scan_read_blocks_symlink_file_and_directory_escape_on_unix() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        let outside_dir = dir.path().join("outside_dir");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let secret = outside_dir.join("secret.env");
        fs::write(&secret, b"SECRET=1").unwrap();

        symlink(&secret, root.join("link_file.env")).unwrap();
        symlink(&outside_dir, root.join("link_dir")).unwrap();

        assert!(matches!(
            scan_read_beneath(&root, Path::new("link_file.env"), 4096),
            Err(ScanReadError::BoundaryViolation(_))
        ));
        assert!(matches!(
            scan_read_beneath(&root, Path::new("link_dir/secret.env"), 4096),
            Err(ScanReadError::BoundaryViolation(_))
        ));

        // Named pipe (FIFO) must fail closed immediately via O_NONBLOCK without hanging
        let fifo_path = root.join("trap.fifo");
        let c_fifo = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed in tempdir");
        assert!(matches!(
            scan_read_beneath(&root, Path::new("trap.fifo"), 4096),
            Err(ScanReadError::NotRegularFile)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn scan_read_blocks_ntfs_junction_escape_on_windows() {
        use std::process::Command;

        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        let outside_dir = dir.path().join("outside_dir");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("secret.env"), b"SECRET=1").unwrap();

        let junction = root.join("junc_dir");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status();
        if status.is_ok_and(|s| s.success()) {
            assert!(matches!(
                scan_read_beneath(&root, Path::new("junc_dir/secret.env"), 4096),
                Err(ScanReadError::BoundaryViolation(_))
            ));
            assert!(matches!(
                scan_read_beneath(&root, Path::new("junc_dir"), 4096),
                Err(ScanReadError::BoundaryViolation(_))
            ));
        }
    }
}
