//! Cross-platform parent-owned artifact promotion and cryptographic sealing.
//!
//! Single canonical TOCTOU-hardened artifact sealer for `AEGIS-COGNITION`:
//! - Enforces disjoint scratch/artifacts roots, explicit relative-path allowlist,
//!   Windows reserved device / NTFS ADS / forbidden-char / trailing-dot/space
//!   rejection, strict per-file byte cap (`<= 32 MiB`), and optional cumulative
//!   batch budget (`total_budget_bytes`).
//! - POSIX: `dir_fd` (`O_CLOEXEC | O_NOFOLLOW`) anchors to `scratch/` and
//!   `artifacts/`, component-by-component `openat(O_NOFOLLOW)`, pre-read &
//!   post-read `fstat` TOCTOU verification (`S_ISREG`, `st_nlink == 1`, device &
//!   inode stability), bounded handle read + BLAKE3 & SHA-256, parent-owned
//!   staging file (`O_CREAT | O_EXCL`), and exclusive promotion via
//!   `renameat2(RENAME_NOREPLACE)` (Linux) / `renameatx_np(RENAME_EXCL)` (macOS)
//!   / atomic `linkat` + `unlinkat` fallback.
//! - Windows: `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT, share=0)` ->
//!   pre-read & post-read `GetFileInformationByHandle` (`nNumberOfLinks == 1`,
//!   no `FILE_ATTRIBUTE_REPARSE_POINT`, not directory, volume/index/size
//!   stability) -> `GetFinalPathNameByHandleW` root confinement -> bounded handle
//!   read + BLAKE3 & SHA-256 -> exclusive `CREATE_NEW` parent staging +
//!   `FlushFileBuffers` -> exclusive `MoveFileExW` without
//!   `MOVEFILE_REPLACE_EXISTING` (rejecting any pre-existing target).

use crate::security::scan_read::{DEFAULT_SCAN_READ_MAX_BYTES, MAX_SCAN_READ_CAP_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(1);

const MAX_REL_PATH_BYTES: usize = 512;

fn default_nlink_one() -> u64 {
    1
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArtifactPromotionPolicy {
    pub allowed_rel_paths: Vec<String>,
    pub max_bytes: usize,
    pub reject_hardlinks: bool,
    #[serde(default)]
    pub total_budget_bytes: Option<u64>,
}

impl ArtifactPromotionPolicy {
    pub fn allow_exact(rel_paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_rel_paths: rel_paths.into_iter().map(Into::into).collect(),
            max_bytes: DEFAULT_SCAN_READ_MAX_BYTES,
            reject_hardlinks: true,
            total_budget_bytes: None,
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn with_reject_hardlinks(mut self, reject_hardlinks: bool) -> Self {
        self.reject_hardlinks = reject_hardlinks;
        self
    }

    pub fn with_total_budget_bytes(mut self, total_budget_bytes: u64) -> Self {
        self.total_budget_bytes = Some(total_budget_bytes);
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SealedArtifactRecord {
    pub rel_path: String,
    pub byte_len: usize,
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub mechanism: String,
    pub hardlink_checked: bool,
    pub exclusive_promoted: bool,
    pub promoted_path: String,
    #[serde(default = "default_nlink_one")]
    pub source_nlink: u64,
    #[serde(default = "default_nlink_one")]
    pub dest_nlink: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SealedArtifactBatch {
    pub records: Vec<SealedArtifactRecord>,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ArtifactSealError {
    #[error("artifact promotion policy denied: {0}")]
    PolicyDenied(String),
    #[error("invalid artifact path: {0}")]
    InvalidPath(&'static str),
    #[error("artifact boundary violation: {0}")]
    BoundaryViolation(&'static str),
    #[error("hardlinked scratch artifact forbidden (link count {link_count} != 1)")]
    HardlinkForbidden { link_count: u64 },
    #[error("scratch target is not a regular file")]
    NotRegularFile,
    #[error("artifact exceeds maximum allowed byte cap ({limit} bytes)")]
    FileTooLarge { limit: usize },
    #[error("cumulative artifact promotion budget exceeded ({total_bytes} > {cap_bytes} byte cap)")]
    TotalBudgetExceeded { total_bytes: u64, cap_bytes: u64 },
    #[error("TOCTOU metadata mutation boundary violation detected on '{0}'")]
    TocTouMutation(String),
    #[error("destination artifact already exists (exclusive promotion required): {0}")]
    TargetAlreadyExists(String),
    #[error("artifact promotion I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FileIdentitySnapshot {
    pub dev_or_volume: u64,
    pub ino_or_index: u64,
    pub size_bytes: u64,
    pub nlink: u64,
    pub is_regular: bool,
    pub is_reparse_or_link: bool,
}

impl FileIdentitySnapshot {
    pub(crate) fn verify_static_regular_single_link(
        &self,
        reject_hardlinks: bool,
    ) -> Result<(), ArtifactSealError> {
        if self.is_reparse_or_link {
            return Err(ArtifactSealError::BoundaryViolation(
                "file handle resolved to a symlink or reparse point",
            ));
        }
        if !self.is_regular {
            return Err(ArtifactSealError::NotRegularFile);
        }
        if reject_hardlinks && self.nlink != 1 {
            return Err(ArtifactSealError::HardlinkForbidden {
                link_count: self.nlink,
            });
        }
        Ok(())
    }

    pub(crate) fn verify_unchanged_against(
        &self,
        after: &Self,
        expected_read_bytes: u64,
        reject_hardlinks: bool,
        path_label: &str,
    ) -> Result<(), ArtifactSealError> {
        after.verify_static_regular_single_link(reject_hardlinks)?;
        if self.dev_or_volume != after.dev_or_volume
            || self.ino_or_index != after.ino_or_index
            || self.size_bytes != after.size_bytes
            || self.nlink != after.nlink
            || after.size_bytes != expected_read_bytes
        {
            return Err(ArtifactSealError::TocTouMutation(path_label.to_string()));
        }
        Ok(())
    }
}

fn is_windows_reserved_device(segment: &str) -> bool {
    let stem = segment
        .trim_end_matches([' ', '.'])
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

pub(crate) fn normalize_and_validate_rel_path(
    rel_path: &Path,
) -> Result<(String, Vec<String>), ArtifactSealError> {
    let raw = rel_path.as_os_str().to_string_lossy();
    if raw.is_empty() || raw.len() > MAX_REL_PATH_BYTES {
        return Err(ArtifactSealError::InvalidPath(
            "relative path must be 1..=512 bytes",
        ));
    }
    if raw.contains('\0') || raw.chars().any(|ch| ch.is_control()) {
        return Err(ArtifactSealError::InvalidPath(
            "control or NUL character in path",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ArtifactSealError::BoundaryViolation(
            "absolute path forbidden",
        ));
    }

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s.contains('/')
                    || s.contains('\\')
                    || s.contains(':')
                    || s.chars().any(|ch| "<>\"|?*".contains(ch))
                {
                    return Err(ArtifactSealError::InvalidPath(
                        "malformed or forbidden character in path component",
                    ));
                }
                if s.ends_with(' ') || s.ends_with('.') {
                    return Err(ArtifactSealError::InvalidPath(
                        "trailing dot or space in path component",
                    ));
                }
                if is_windows_reserved_device(&s) {
                    return Err(ArtifactSealError::InvalidPath("reserved device name"));
                }
                segments.push(s.into_owned());
            }
            Component::CurDir => {
                return Err(ArtifactSealError::InvalidPath(
                    "dot (.) segment forbidden in canonical artifact path",
                ));
            }
            Component::ParentDir => {
                return Err(ArtifactSealError::BoundaryViolation(
                    "parent traversal (..) forbidden",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ArtifactSealError::BoundaryViolation(
                    "root or drive prefix forbidden",
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(ArtifactSealError::InvalidPath(
            "path resolves to root itself",
        ));
    }
    let normalized = segments.join("/");
    Ok((normalized, segments))
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn read_bounded_bytes(
    file: &mut std::fs::File,
    max_bytes: usize,
) -> Result<Vec<u8>, ArtifactSealError> {
    let mut buf = Vec::new();
    let take_limit = (max_bytes as u64).saturating_add(1);
    file.take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|e| ArtifactSealError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(ArtifactSealError::FileTooLarge { limit: max_bytes });
    }
    Ok(buf)
}

fn check_cumulative_budget(
    prior_total_bytes: u64,
    additional_bytes: u64,
    total_budget_bytes: Option<u64>,
) -> Result<u64, ArtifactSealError> {
    let Some(cap_bytes) = total_budget_bytes else {
        return Ok(prior_total_bytes.saturating_add(additional_bytes));
    };
    let next_total = prior_total_bytes.checked_add(additional_bytes).ok_or(
        ArtifactSealError::TotalBudgetExceeded {
            total_bytes: u64::MAX,
            cap_bytes,
        },
    )?;
    if next_total > cap_bytes {
        return Err(ArtifactSealError::TotalBudgetExceeded {
            total_bytes: next_total,
            cap_bytes,
        });
    }
    Ok(next_total)
}

fn validate_policy(
    policy: &ArtifactPromotionPolicy,
) -> Result<BTreeSet<String>, ArtifactSealError> {
    if policy.max_bytes == 0 || policy.max_bytes > MAX_SCAN_READ_CAP_BYTES {
        return Err(ArtifactSealError::PolicyDenied(
            "max_bytes out of [1, 32 MiB] bounds".to_string(),
        ));
    }
    if let Some(budget) = policy.total_budget_bytes {
        if budget == 0 {
            return Err(ArtifactSealError::PolicyDenied(
                "total_budget_bytes must be positive".to_string(),
            ));
        }
        if (policy.max_bytes as u64) > budget {
            return Err(ArtifactSealError::PolicyDenied(
                "max_bytes cannot exceed total_budget_bytes".to_string(),
            ));
        }
    }
    if policy.allowed_rel_paths.is_empty() {
        return Err(ArtifactSealError::PolicyDenied(
            "artifact allowlist must be non-empty".to_string(),
        ));
    }
    let mut normalized_allowlist = BTreeSet::new();
    for raw_allowed in &policy.allowed_rel_paths {
        if let Ok((norm_allowed, _)) = normalize_and_validate_rel_path(Path::new(raw_allowed)) {
            normalized_allowlist.insert(norm_allowed);
        }
    }
    Ok(normalized_allowlist)
}

fn next_staging_filename(leaf_name: &str) -> String {
    let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".aegis-seal-{}-{seq}-{leaf_name}.tmp", std::process::id())
}

/// Parent-owned promotion of a scratch artifact beneath `scratch_root` to an
/// exclusive, never-overwriting destination beneath `artifacts_root`.
pub fn promote_scratch_artifact(
    scratch_root: &Path,
    artifacts_root: &Path,
    rel_path: &Path,
    policy: &ArtifactPromotionPolicy,
) -> Result<SealedArtifactRecord, ArtifactSealError> {
    let normalized_allowlist = validate_policy(policy)?;
    let (normalized_rel, segments) = normalize_and_validate_rel_path(rel_path)?;
    if !normalized_allowlist.contains(&normalized_rel) {
        return Err(ArtifactSealError::PolicyDenied(format!(
            "artifact path '{normalized_rel}' is not in the promotion allowlist"
        )));
    }

    let comp_refs: Vec<&OsStr> = segments.iter().map(|s| OsStr::new(s.as_str())).collect();
    promote_platform(
        scratch_root,
        artifacts_root,
        &normalized_rel,
        &comp_refs,
        policy,
        0,
    )
}

/// Parent-owned promotion of a deterministic batch of allowlisted scratch
/// artifacts beneath `scratch_root` into `artifacts_root`, enforcing optional
/// cumulative `policy.total_budget_bytes` across the entire batch.
pub fn promote_scratch_artifacts_batch(
    scratch_root: &Path,
    artifacts_root: &Path,
    rel_paths: &[PathBuf],
    policy: &ArtifactPromotionPolicy,
) -> Result<SealedArtifactBatch, ArtifactSealError> {
    let normalized_allowlist = validate_policy(policy)?;
    if rel_paths.is_empty() {
        return Err(ArtifactSealError::PolicyDenied(
            "requested artifact batch must be non-empty".to_string(),
        ));
    }

    let mut ordered: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    for rel_path in rel_paths {
        let (normalized_rel, segments) = normalize_and_validate_rel_path(rel_path)?;
        if !normalized_allowlist.contains(&normalized_rel) {
            return Err(ArtifactSealError::PolicyDenied(format!(
                "artifact path '{normalized_rel}' is not in the promotion allowlist"
            )));
        }
        ordered.insert((normalized_rel, segments));
    }

    let mut total_bytes: u64 = 0;
    let mut records = Vec::with_capacity(ordered.len());
    for (normalized_rel, segments) in ordered {
        let comp_refs: Vec<&OsStr> = segments.iter().map(|s| OsStr::new(s.as_str())).collect();
        let record = promote_platform(
            scratch_root,
            artifacts_root,
            &normalized_rel,
            &comp_refs,
            policy,
            total_bytes,
        )?;
        total_bytes = check_cumulative_budget(
            total_bytes,
            record.byte_len as u64,
            policy.total_budget_bytes,
        )?;
        records.push(record);
    }

    Ok(SealedArtifactBatch {
        records,
        total_bytes,
    })
}

#[cfg(unix)]
fn promote_platform(
    scratch_root: &Path,
    artifacts_root: &Path,
    normalized_rel: &str,
    components: &[&OsStr],
    policy: &ArtifactPromotionPolicy,
    prior_total_bytes: u64,
) -> Result<SealedArtifactRecord, ArtifactSealError> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

    struct OwnedFd(RawFd);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `OwnedFd` exclusively owns this Unix fd.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    fn inspect_fd(fd: RawFd) -> Result<FileIdentitySnapshot, ArtifactSealError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a live open descriptor.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(ArtifactSealError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let file_type = st.st_mode & libc::S_IFMT;
        Ok(FileIdentitySnapshot {
            dev_or_volume: st.st_dev as u64,
            ino_or_index: st.st_ino as u64,
            size_bytes: u64::try_from(st.st_size).unwrap_or(0),
            nlink: st.st_nlink as u64,
            is_regular: file_type == libc::S_IFREG,
            is_reparse_or_link: file_type == libc::S_IFLNK,
        })
    }

    fn open_root_dir(path: &Path) -> Result<OwnedFd, ArtifactSealError> {
        let path_c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| ArtifactSealError::InvalidPath("NUL in root directory path"))?;
        // SAFETY: Valid NUL-terminated path pointer passed to `open`.
        let fd = unsafe {
            libc::open(
                path_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::ELOOP || raw == libc::ENOTDIR {
                return Err(ArtifactSealError::BoundaryViolation(
                    "root directory is a symlink or not a directory",
                ));
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
        Ok(OwnedFd(fd))
    }

    let scratch_dir_fd = open_root_dir(scratch_root)?;
    let artifacts_dir_fd = open_root_dir(artifacts_root)?;

    let scratch_root_stat = inspect_fd(scratch_dir_fd.0)?;
    let artifacts_root_stat = inspect_fd(artifacts_dir_fd.0)?;
    if scratch_root_stat.dev_or_volume == artifacts_root_stat.dev_or_volume
        && scratch_root_stat.ino_or_index == artifacts_root_stat.ino_or_index
    {
        return Err(ArtifactSealError::PolicyDenied(
            "scratch_root and artifacts_root must be disjoint directories".to_string(),
        ));
    }
    let canonical_scratch =
        std::fs::canonicalize(scratch_root).map_err(|e| ArtifactSealError::Io(e.to_string()))?;
    let canonical_artifacts =
        std::fs::canonicalize(artifacts_root).map_err(|e| ArtifactSealError::Io(e.to_string()))?;
    if canonical_artifacts == canonical_scratch
        || canonical_artifacts.starts_with(&canonical_scratch)
        || canonical_scratch.starts_with(&canonical_artifacts)
    {
        return Err(ArtifactSealError::PolicyDenied(
            "scratch_root and artifacts_root must be disjoint directories".to_string(),
        ));
    }

    // 1. Walk `scratch/` strictly using dir_fd + O_NOFOLLOW + O_CLOEXEC.
    let mut cur_fd = scratch_dir_fd;
    let mut leaf_file: Option<std::fs::File> = None;
    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let comp_c = CString::new(comp.as_bytes())
            .map_err(|_| ArtifactSealError::InvalidPath("NUL in component"))?;
        let flags = if is_last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: `cur_fd.0` is an open dir_fd and `comp_c` is NUL-terminated.
        let next_raw = unsafe { libc::openat(cur_fd.0, comp_c.as_ptr(), flags) };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::ELOOP || raw == libc::EXDEV {
                return Err(ArtifactSealError::BoundaryViolation(
                    "symlink or mount boundary crossed in scratch",
                ));
            }
            if !is_last && raw == libc::ENOTDIR {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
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
                    return Err(ArtifactSealError::BoundaryViolation(
                        "symlink directory in scratch",
                    ));
                }
            }
            if raw == libc::EISDIR || raw == libc::ENOTDIR {
                return Err(ArtifactSealError::NotRegularFile);
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
        if is_last {
            // SAFETY: Transfers exclusive ownership of `next_raw`.
            leaf_file = Some(unsafe { std::fs::File::from_raw_fd(next_raw) });
            break;
        }
        cur_fd = OwnedFd(next_raw);
    }

    let mut src_file = leaf_file.ok_or(ArtifactSealError::InvalidPath("missing leaf"))?;
    let pre_stat = inspect_fd(src_file.as_raw_fd())?;
    pre_stat.verify_static_regular_single_link(policy.reject_hardlinks)?;
    if pre_stat.size_bytes > policy.max_bytes as u64 {
        return Err(ArtifactSealError::FileTooLarge {
            limit: policy.max_bytes,
        });
    }
    check_cumulative_budget(
        prior_total_bytes,
        pre_stat.size_bytes,
        policy.total_budget_bytes,
    )?;

    let bytes = read_bounded_bytes(&mut src_file, policy.max_bytes)?;
    let post_stat = inspect_fd(src_file.as_raw_fd())?;
    pre_stat.verify_unchanged_against(
        &post_stat,
        bytes.len() as u64,
        policy.reject_hardlinks,
        normalized_rel,
    )?;
    check_cumulative_budget(
        prior_total_bytes,
        bytes.len() as u64,
        policy.total_budget_bytes,
    )?;

    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    let sha256_hex = sha256_hex(&bytes);

    // 2. Walk/create parent directories beneath `artifacts_dir_fd` rejecting symlinks.
    let mut dst_dir_fd = artifacts_dir_fd;
    for comp in &components[..components.len() - 1] {
        let comp_c = CString::new(comp.as_bytes())
            .map_err(|_| ArtifactSealError::InvalidPath("NUL in target dir component"))?;
        // SAFETY: `dst_dir_fd.0` is an open dir_fd.
        let mk = unsafe { libc::mkdirat(dst_dir_fd.0, comp_c.as_ptr(), 0o700) };
        if mk != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(ArtifactSealError::Io(err.to_string()));
            }
        }
        let next_dir = unsafe {
            libc::openat(
                dst_dir_fd.0,
                comp_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_dir < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::ELOOP || raw == libc::ENOTDIR {
                return Err(ArtifactSealError::BoundaryViolation(
                    "target parent directory is a symlink or not a directory",
                ));
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
        dst_dir_fd = OwnedFd(next_dir);
    }

    let leaf_os = components[components.len() - 1];
    let leaf_str = leaf_os.to_string_lossy();
    let target_c = CString::new(leaf_os.as_bytes())
        .map_err(|_| ArtifactSealError::InvalidPath("NUL in target filename"))?;
    let staging_name = next_staging_filename(&leaf_str);
    let staging_c = CString::new(staging_name.as_bytes())
        .map_err(|_| ArtifactSealError::InvalidPath("NUL in staging filename"))?;

    // 3. Create parent-owned staging file exclusively inside `dst_dir_fd`.
    let staging_fd_raw = unsafe {
        libc::openat(
            dst_dir_fd.0,
            staging_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if staging_fd_raw < 0 {
        return Err(ArtifactSealError::Io(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let dest_nlink = {
        // SAFETY: Exclusively owns `staging_fd_raw`.
        let mut staging_file = unsafe { std::fs::File::from_raw_fd(staging_fd_raw) };
        let staging_stat = inspect_fd(staging_file.as_raw_fd())?;
        if let Err(err) = staging_stat.verify_static_regular_single_link(true) {
            drop(staging_file);
            unsafe {
                libc::unlinkat(dst_dir_fd.0, staging_c.as_ptr(), 0);
            }
            return Err(err);
        }
        if let Err(err) = staging_file
            .write_all(&bytes)
            .and_then(|_| staging_file.sync_all())
        {
            drop(staging_file);
            unsafe {
                libc::unlinkat(dst_dir_fd.0, staging_c.as_ptr(), 0);
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
        staging_stat.nlink
    };

    // 4. Exclusive promotion (`renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)`).
    let (promote_rc, mechanism) = exclusive_rename_unix(dst_dir_fd.0, &staging_c, &target_c);
    if promote_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dst_dir_fd.0, staging_c.as_ptr(), 0);
        }
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(ArtifactSealError::TargetAlreadyExists(
                normalized_rel.to_string(),
            ));
        }
        return Err(ArtifactSealError::Io(err.to_string()));
    }

    let promoted_path = artifacts_root.join(normalized_rel);
    Ok(SealedArtifactRecord {
        rel_path: normalized_rel.to_string(),
        byte_len: bytes.len(),
        blake3_hex,
        sha256_hex,
        mechanism: mechanism.to_string(),
        hardlink_checked: policy.reject_hardlinks,
        exclusive_promoted: true,
        promoted_path: promoted_path.to_string_lossy().into_owned(),
        source_nlink: post_stat.nlink,
        dest_nlink,
    })
}

#[cfg(unix)]
fn exclusive_rename_unix(
    dir_fd: std::os::unix::io::RawFd,
    src_c: &std::ffi::CString,
    dst_c: &std::ffi::CString,
) -> (i32, &'static str) {
    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        // SAFETY: Valid dir_fd and NUL-terminated CStrings for Linux `renameat2`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                src_c.as_ptr(),
                dir_fd,
                dst_c.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return (0, "linux_renameat2_noreplace");
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno != libc::ENOSYS && errno != libc::EINVAL {
            return (-1, "linux_renameat2_noreplace");
        }
    }

    #[cfg(target_os = "macos")]
    {
        const RENAME_EXCL: libc::c_uint = 0x0000_0004;
        unsafe extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        // SAFETY: Valid dir_fd and NUL-terminated CStrings for macOS `renameatx_np`.
        let rc =
            unsafe { renameatx_np(dir_fd, src_c.as_ptr(), dir_fd, dst_c.as_ptr(), RENAME_EXCL) };
        if rc == 0 {
            return (0, "macos_renameatx_np_excl");
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno != libc::ENOTSUP && errno != libc::ENOSYS && errno != libc::EINVAL {
            return (-1, "macos_renameatx_np_excl");
        }
    }

    // Portable POSIX exclusive fallback: atomic `linkat` (fails with EEXIST if dst exists) + `unlinkat`.
    let link_rc = unsafe { libc::linkat(dir_fd, src_c.as_ptr(), dir_fd, dst_c.as_ptr(), 0) };
    if link_rc == 0 {
        unsafe {
            libc::unlinkat(dir_fd, src_c.as_ptr(), 0);
        }
        (0, "posix_linkat_exclusive")
    } else {
        (-1, "posix_linkat_exclusive")
    }
}

#[cfg(windows)]
fn promote_platform(
    scratch_root: &Path,
    artifacts_root: &Path,
    normalized_rel: &str,
    components: &[&OsStr],
    policy: &ArtifactPromotionPolicy,
    prior_total_bytes: u64,
) -> Result<SealedArtifactRecord, ArtifactSealError> {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FlushFileBuffers,
        GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW, MoveFileExW,
        OPEN_EXISTING,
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
        share: u32,
        disposition: u32,
        extra_flags: u32,
    ) -> Result<OwnedHandle, ArtifactSealError> {
        let wide = to_wide_nul(path);
        // SAFETY: Valid NUL-terminated UTF-16 path passed to `CreateFileW`.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                std::ptr::null(),
                disposition,
                FILE_FLAG_OPEN_REPARSE_POINT | extra_flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(ArtifactSealError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(OwnedHandle(handle))
    }

    fn handle_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, ArtifactSealError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(ArtifactSealError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(info)
    }

    fn inspect_handle(handle: HANDLE) -> Result<FileIdentitySnapshot, ArtifactSealError> {
        let file_type = unsafe { GetFileType(handle) };
        let info = handle_info(handle)?;
        let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let size_bytes = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        let ino_or_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Ok(FileIdentitySnapshot {
            dev_or_volume: u64::from(info.dwVolumeSerialNumber),
            ino_or_index,
            size_bytes,
            nlink: u64::from(info.nNumberOfLinks),
            is_regular: file_type == FILE_TYPE_DISK && !is_dir && !is_reparse,
            is_reparse_or_link: is_reparse,
        })
    }

    fn final_path_lower(handle: HANDLE) -> Result<String, ArtifactSealError> {
        let needed = unsafe {
            GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED)
        };
        if needed == 0 {
            return Err(ArtifactSealError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if written == 0 || (written as usize) >= buf.len() {
            return Err(ArtifactSealError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(String::from_utf16_lossy(&buf[..written as usize]).to_lowercase())
    }

    fn verify_dir_root(
        root: &Path,
        label: &'static str,
    ) -> Result<(OwnedHandle, String), ArtifactSealError> {
        let share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = open_no_reparse(
            root,
            0,
            share_all,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
        )?;
        let info = handle_info(handle.0)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ArtifactSealError::BoundaryViolation(label));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(ArtifactSealError::InvalidPath(label));
        }
        let mut canonical = final_path_lower(handle.0)?;
        if !canonical.ends_with('\\') {
            canonical.push('\\');
        }
        Ok((handle, canonical))
    }

    // 1. Anchor both roots (rejecting reparse points and overlapping/nested roots).
    let (_scratch_root_h, scratch_canonical) = verify_dir_root(
        scratch_root,
        "scratch root must be a real non-reparse directory",
    )?;
    let (_artifacts_root_h, artifacts_canonical) = verify_dir_root(
        artifacts_root,
        "artifacts root must be a real non-reparse directory",
    )?;
    if scratch_canonical == artifacts_canonical
        || artifacts_canonical.starts_with(&scratch_canonical)
        || scratch_canonical.starts_with(&artifacts_canonical)
    {
        return Err(ArtifactSealError::PolicyDenied(
            "scratch_root and artifacts_root must be disjoint directories".to_string(),
        ));
    }

    // 2. Walk scratch intermediate dirs (pinning handles against swap) and open leaf with share=0.
    let mut pinned_scratch_dirs: Vec<OwnedHandle> = Vec::with_capacity(components.len());
    let mut src_cur = PathBuf::from(scratch_root);
    let mut verified_source: Option<(Vec<u8>, u64)> = None;

    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        src_cur.push(comp);
        if !is_last {
            let dir_h = open_no_reparse(
                &src_cur,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
            )?;
            let dir_info = handle_info(dir_h.0)?;
            if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(ArtifactSealError::BoundaryViolation(
                    "intermediate scratch directory is a symlink or junction",
                ));
            }
            if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(ArtifactSealError::NotRegularFile);
            }
            let dir_final = final_path_lower(dir_h.0)?;
            if !dir_final.starts_with(&scratch_canonical) {
                return Err(ArtifactSealError::BoundaryViolation(
                    "intermediate scratch directory escaped scratch root",
                ));
            }
            pinned_scratch_dirs.push(dir_h);
        } else {
            // Open exclusively (`share = 0`) with `FILE_FLAG_OPEN_REPARSE_POINT` so no writer
            // can mutate or replace the scratch file while we validate and hash it.
            let leaf_h = match open_no_reparse(&src_cur, FILE_GENERIC_READ, 0, OPEN_EXISTING, 0) {
                Ok(h) => h,
                Err(primary_err) => {
                    // Classify reparse point / directory deterministically if metadata open succeeds.
                    if let Ok(meta_h) = open_no_reparse(
                        &src_cur,
                        0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS,
                    ) {
                        if let Ok(meta_info) = handle_info(meta_h.0) {
                            if (meta_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                                return Err(ArtifactSealError::BoundaryViolation(
                                    "scratch target is a symlink or reparse point",
                                ));
                            }
                            if (meta_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                                return Err(ArtifactSealError::NotRegularFile);
                            }
                        }
                    }
                    return Err(primary_err);
                }
            };
            let pre_stat = inspect_handle(leaf_h.0)?;
            pre_stat.verify_static_regular_single_link(policy.reject_hardlinks)?;
            let leaf_final = final_path_lower(leaf_h.0)?;
            if !leaf_final.starts_with(&scratch_canonical) {
                return Err(ArtifactSealError::BoundaryViolation(
                    "scratch target escaped scratch root boundary",
                ));
            }
            if pre_stat.size_bytes > policy.max_bytes as u64 {
                return Err(ArtifactSealError::FileTooLarge {
                    limit: policy.max_bytes,
                });
            }
            check_cumulative_budget(
                prior_total_bytes,
                pre_stat.size_bytes,
                policy.total_budget_bytes,
            )?;

            let raw_handle = leaf_h.0 as RawHandle;
            std::mem::forget(leaf_h);
            // SAFETY: Transfers sole ownership of `raw_handle` to `std::fs::File`.
            let mut file = unsafe { std::fs::File::from_raw_handle(raw_handle) };
            let read_bytes = read_bounded_bytes(&mut file, policy.max_bytes)?;
            let post_stat = inspect_handle(file.as_raw_handle() as HANDLE)?;
            pre_stat.verify_unchanged_against(
                &post_stat,
                read_bytes.len() as u64,
                policy.reject_hardlinks,
                normalized_rel,
            )?;
            check_cumulative_budget(
                prior_total_bytes,
                read_bytes.len() as u64,
                policy.total_budget_bytes,
            )?;
            verified_source = Some((read_bytes, post_stat.nlink));
        }
    }
    drop(pinned_scratch_dirs);

    let (bytes, source_nlink) =
        verified_source.ok_or(ArtifactSealError::InvalidPath("missing scratch leaf"))?;
    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    let sha256_hex = sha256_hex(&bytes);

    // 3. Walk/create target parent dirs beneath `artifacts_root` verifying confinement & no reparse points.
    let mut dst_parent = PathBuf::from(artifacts_root);
    let mut pinned_dst_dirs: Vec<OwnedHandle> = Vec::with_capacity(components.len());
    for comp in &components[..components.len() - 1] {
        dst_parent.push(comp);
        if let Err(err) = std::fs::create_dir(&dst_parent) {
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(ArtifactSealError::Io(err.to_string()));
            }
        }
        let dir_h = open_no_reparse(
            &dst_parent,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
        )?;
        let dir_info = handle_info(dir_h.0)?;
        if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ArtifactSealError::BoundaryViolation(
                "destination parent directory is a symlink or junction",
            ));
        }
        if (dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(ArtifactSealError::NotRegularFile);
        }
        let dir_final = final_path_lower(dir_h.0)?;
        if !dir_final.starts_with(&artifacts_canonical) {
            return Err(ArtifactSealError::BoundaryViolation(
                "destination parent directory escaped artifacts root",
            ));
        }
        pinned_dst_dirs.push(dir_h);
    }

    let leaf_os = components[components.len() - 1];
    let target_path = dst_parent.join(leaf_os);
    // Reject pre-existing destination (file, dir, or reparse point) before staging.
    if let Ok(existing_h) = open_no_reparse(
        &target_path,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
    ) {
        if let Ok(info) = handle_info(existing_h.0) {
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(ArtifactSealError::BoundaryViolation(
                    "destination target is an existing symlink or reparse point",
                ));
            }
        }
        return Err(ArtifactSealError::TargetAlreadyExists(
            normalized_rel.to_string(),
        ));
    }

    // 4. Write verified bytes to parent-owned exclusive staging file inside `dst_parent`.
    let staging_path = dst_parent.join(next_staging_filename(&leaf_os.to_string_lossy()));
    let staging_wide = to_wide_nul(&staging_path);
    let staging_h = open_no_reparse(
        &staging_path,
        FILE_GENERIC_WRITE | FILE_GENERIC_READ,
        0,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
    )?;
    let staging_final = final_path_lower(staging_h.0)?;
    if !staging_final.starts_with(&artifacts_canonical) {
        drop(staging_h);
        unsafe {
            DeleteFileW(staging_wide.as_ptr());
        }
        return Err(ArtifactSealError::BoundaryViolation(
            "staging file escaped artifacts root",
        ));
    }
    let staging_stat = inspect_handle(staging_h.0)?;
    if let Err(err) = staging_stat.verify_static_regular_single_link(true) {
        drop(staging_h);
        unsafe {
            DeleteFileW(staging_wide.as_ptr());
        }
        return Err(err);
    }
    let dest_nlink = staging_stat.nlink;
    {
        let raw_h = staging_h.0 as RawHandle;
        std::mem::forget(staging_h);
        // SAFETY: Sole ownership transferred to `std::fs::File`.
        let mut staging_file = unsafe { std::fs::File::from_raw_handle(raw_h) };
        if let Err(err) = staging_file.write_all(&bytes) {
            drop(staging_file);
            unsafe {
                DeleteFileW(staging_wide.as_ptr());
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
        let flush_ok = unsafe { FlushFileBuffers(staging_file.as_raw_handle()) };
        if flush_ok == 0 {
            let err = std::io::Error::last_os_error();
            drop(staging_file);
            unsafe {
                DeleteFileW(staging_wide.as_ptr());
            }
            return Err(ArtifactSealError::Io(err.to_string()));
        }
    }

    // 5. Exclusive move WITHOUT `MOVEFILE_REPLACE_EXISTING` (`dwFlags = 0`).
    let target_wide = to_wide_nul(&target_path);
    let moved = unsafe { MoveFileExW(staging_wide.as_ptr(), target_wide.as_ptr(), 0) };
    drop(pinned_dst_dirs);
    if moved == 0 {
        let last_err = unsafe { GetLastError() };
        let io_err = std::io::Error::from_raw_os_error(last_err as i32);
        unsafe {
            DeleteFileW(staging_wide.as_ptr());
        }
        if last_err == ERROR_ALREADY_EXISTS || last_err == ERROR_FILE_EXISTS {
            return Err(ArtifactSealError::TargetAlreadyExists(
                normalized_rel.to_string(),
            ));
        }
        return Err(ArtifactSealError::Io(io_err.to_string()));
    }

    Ok(SealedArtifactRecord {
        rel_path: normalized_rel.to_string(),
        byte_len: bytes.len(),
        blake3_hex,
        sha256_hex,
        mechanism: "windows_handle_verified_exclusive_move".to_string(),
        hardlink_checked: policy.reject_hardlinks,
        exclusive_promoted: true,
        promoted_path: target_path.to_string_lossy().into_owned(),
        source_nlink,
        dest_nlink,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_tempdir() -> tempfile::TempDir {
        let root = std::env::var_os("AEGIS_TEST_SCRATCH_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp/evaluator")
            });
        fs::create_dir_all(&root).expect("create test scratch parent");
        tempfile::Builder::new()
            .prefix("artifact-sealer-")
            .tempdir_in(root)
            .expect("create tempdir")
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn promote_scratch_artifact_seals_regular_file_and_rejects_overwrite_hardlink_oversize_and_denylist()
     {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(scratch.join("reports")).unwrap();
        fs::create_dir_all(&artifacts).unwrap();

        let payload = b"{\"status\":\"PASS\",\"tests\":3}\n";
        fs::write(scratch.join("reports/junit.json"), payload).unwrap();

        let policy = ArtifactPromotionPolicy::allow_exact(["reports/junit.json", "hardlinked.txt"])
            .with_max_bytes(4096)
            .with_reject_hardlinks(true);

        // Positive control: promotes allowlisted regular file with exact BLAKE3 + SHA-256
        let sealed = promote_scratch_artifact(
            &scratch,
            &artifacts,
            Path::new("reports/junit.json"),
            &policy,
        )
        .unwrap();
        assert_eq!(sealed.rel_path, "reports/junit.json");
        assert_eq!(sealed.byte_len, payload.len());
        assert_eq!(sealed.blake3_hex, blake3::hash(payload).to_hex().as_str());
        assert_eq!(sealed.sha256_hex, sha256_hex(payload));
        assert!(sealed.hardlink_checked);
        assert!(sealed.exclusive_promoted);
        assert_eq!(sealed.source_nlink, 1);
        assert_eq!(sealed.dest_nlink, 1);
        assert_eq!(
            fs::read(artifacts.join("reports/junit.json")).unwrap(),
            payload
        );

        // Exclusive promotion: second promotion to same target MUST fail closed and preserve content
        fs::write(scratch.join("reports/junit.json"), b"OVERWRITE_ATTEMPT").unwrap();
        let dup = promote_scratch_artifact(
            &scratch,
            &artifacts,
            Path::new("reports/junit.json"),
            &policy,
        );
        assert!(matches!(
            dup,
            Err(ArtifactSealError::TargetAlreadyExists(_))
        ));
        assert_eq!(
            fs::read(artifacts.join("reports/junit.json")).unwrap(),
            payload
        );

        // Unlisted file rejected by allowlist
        fs::write(scratch.join("unlisted.txt"), b"nope").unwrap();
        assert!(matches!(
            promote_scratch_artifact(&scratch, &artifacts, Path::new("unlisted.txt"), &policy),
            Err(ArtifactSealError::PolicyDenied(_))
        ));
        assert!(!artifacts.join("unlisted.txt").exists());

        // Hardlink rejected when nlink > 1
        let outside = dir.path().join("outside_secret.txt");
        fs::write(&outside, b"SECRET_PAYLOAD").unwrap();
        fs::hard_link(&outside, scratch.join("hardlinked.txt")).unwrap();
        assert!(matches!(
            promote_scratch_artifact(&scratch, &artifacts, Path::new("hardlinked.txt"), &policy),
            Err(ArtifactSealError::HardlinkForbidden { link_count: 2 })
        ));
        assert!(!artifacts.join("hardlinked.txt").exists());

        // Exact size cap boundary: size == limit succeeds, size == limit + 1 fails closed
        fs::write(scratch.join("exact.bin"), b"1234").unwrap();
        fs::write(scratch.join("over.bin"), b"12345").unwrap();
        let exact_policy =
            ArtifactPromotionPolicy::allow_exact(["exact.bin", "over.bin"]).with_max_bytes(4);
        let exact_ok =
            promote_scratch_artifact(&scratch, &artifacts, Path::new("exact.bin"), &exact_policy)
                .expect("size == max_bytes must succeed");
        assert_eq!(exact_ok.byte_len, 4);
        assert!(matches!(
            promote_scratch_artifact(&scratch, &artifacts, Path::new("over.bin"), &exact_policy),
            Err(ArtifactSealError::FileTooLarge { limit: 4 })
        ));
        assert!(!artifacts.join("over.bin").exists());

        // Path traversal, ADS, forbidden chars, trailing dot/space, and Windows reserved devices rejected
        for bad_boundary in ["../outside_secret.txt", "/etc/passwd", "\\\\server\\share"] {
            assert!(
                matches!(
                    promote_scratch_artifact(
                        &scratch,
                        &artifacts,
                        Path::new(bad_boundary),
                        &policy
                    ),
                    Err(ArtifactSealError::BoundaryViolation(_))
                ),
                "expected BoundaryViolation for {bad_boundary:?}"
            );
        }
        for bad_path in [
            "",
            ".",
            "CON",
            "CON.json",
            "nul.txt",
            "LPT9.log",
            "COM1",
            "CONIN$",
            "report.json:ads",
            "report.json.",
            "report.json ",
            "bad<name>.json",
            "bad|name.json",
            "bad?name.json",
            "bad*name.json",
            "bad\nname.json",
        ] {
            assert!(
                matches!(
                    promote_scratch_artifact(&scratch, &artifacts, Path::new(bad_path), &policy),
                    Err(ArtifactSealError::InvalidPath(_))
                ),
                "expected InvalidPath for {bad_path:?}"
            );
        }
    }

    #[test]
    fn batch_promotion_enforces_cumulative_total_budget_and_disjoint_roots() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&artifacts).unwrap();

        fs::write(scratch.join("a.bin"), b"123456").unwrap(); // 6 bytes
        fs::write(scratch.join("b.bin"), b"7890").unwrap(); // 4 bytes
        fs::write(scratch.join("c.bin"), b"x").unwrap(); // 1 byte

        // Overlapping / nested roots MUST fail closed
        let nested_artifacts = scratch.join("nested_out");
        fs::create_dir_all(&nested_artifacts).unwrap();
        let overlap_policy = ArtifactPromotionPolicy::allow_exact(["a.bin"]);
        assert!(matches!(
            promote_scratch_artifact(&scratch, &scratch, Path::new("a.bin"), &overlap_policy),
            Err(ArtifactSealError::PolicyDenied(_))
        ));
        assert!(matches!(
            promote_scratch_artifact(
                &scratch,
                &nested_artifacts,
                Path::new("a.bin"),
                &overlap_policy
            ),
            Err(ArtifactSealError::PolicyDenied(_))
        ));

        // Exact cumulative budget == 10 succeeds for a.bin (6) + b.bin (4)
        let exact_budget = ArtifactPromotionPolicy::allow_exact(["a.bin", "b.bin", "c.bin"])
            .with_max_bytes(8)
            .with_total_budget_bytes(10);
        let batch = promote_scratch_artifacts_batch(
            &scratch,
            &artifacts,
            &[PathBuf::from("b.bin"), PathBuf::from("a.bin")],
            &exact_budget,
        )
        .expect("exact total budget must succeed");
        assert_eq!(batch.total_bytes, 10);
        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.records[0].rel_path, "a.bin");
        assert_eq!(batch.records[1].rel_path, "b.bin");

        // Adding c.bin (11 > 10) into fresh artifacts dir fails closed BEFORE writing c.bin
        let artifacts2 = dir.path().join("artifacts2");
        fs::create_dir_all(&artifacts2).unwrap();
        let over_budget = promote_scratch_artifacts_batch(
            &scratch,
            &artifacts2,
            &[
                PathBuf::from("a.bin"),
                PathBuf::from("b.bin"),
                PathBuf::from("c.bin"),
            ],
            &exact_budget,
        );
        assert!(matches!(
            over_budget,
            Err(ArtifactSealError::TotalBudgetExceeded {
                total_bytes: 11,
                cap_bytes: 10
            })
        ));
        assert!(!artifacts2.join("c.bin").exists());

        // Policy invariant: total_budget_bytes < max_bytes or == 0 rejected
        let invalid_budget = ArtifactPromotionPolicy::allow_exact(["a.bin"])
            .with_max_bytes(16)
            .with_total_budget_bytes(8);
        assert!(matches!(
            promote_scratch_artifact(&scratch, &artifacts2, Path::new("a.bin"), &invalid_budget),
            Err(ArtifactSealError::PolicyDenied(_))
        ));
    }

    #[test]
    fn toctou_identity_snapshot_rejects_dev_inode_size_nlink_reparse_and_read_mismatch() {
        let base = FileIdentitySnapshot {
            dev_or_volume: 7,
            ino_or_index: 42,
            size_bytes: 16,
            nlink: 1,
            is_regular: true,
            is_reparse_or_link: false,
        };
        assert!(
            base.verify_unchanged_against(&base, 16, true, "ok.bin")
                .is_ok()
        );
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot {
                    dev_or_volume: 8,
                    ..base
                },
                16,
                true,
                "dev.bin"
            ),
            Err(ArtifactSealError::TocTouMutation(_))
        ));
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot {
                    ino_or_index: 43,
                    ..base
                },
                16,
                true,
                "ino.bin"
            ),
            Err(ArtifactSealError::TocTouMutation(_))
        ));
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot {
                    size_bytes: 17,
                    ..base
                },
                16,
                true,
                "size.bin"
            ),
            Err(ArtifactSealError::TocTouMutation(_))
        ));
        assert!(matches!(
            base.verify_unchanged_against(&base, 15, true, "short_read.bin"),
            Err(ArtifactSealError::TocTouMutation(_))
        ));
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot { nlink: 2, ..base },
                16,
                true,
                "nlink.bin"
            ),
            Err(ArtifactSealError::HardlinkForbidden { link_count: 2 })
        ));
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot {
                    is_reparse_or_link: true,
                    ..base
                },
                16,
                true,
                "link.bin"
            ),
            Err(ArtifactSealError::BoundaryViolation(_))
        ));
        assert!(matches!(
            base.verify_unchanged_against(
                &FileIdentitySnapshot {
                    is_regular: false,
                    ..base
                },
                16,
                true,
                "dir.bin"
            ),
            Err(ArtifactSealError::NotRegularFile)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn promote_scratch_artifact_blocks_symlink_in_scratch_or_artifacts() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("leak.json"), b"{}").unwrap();

        std::os::unix::fs::symlink(&outside, scratch.join("linked_dir")).unwrap();
        let policy = ArtifactPromotionPolicy::allow_exact(["linked_dir/leak.json"]);
        assert!(matches!(
            promote_scratch_artifact(
                &scratch,
                &artifacts,
                Path::new("linked_dir/leak.json"),
                &policy
            ),
            Err(ArtifactSealError::BoundaryViolation(_))
        ));
        assert!(!artifacts.join("linked_dir/leak.json").exists());

        // Symlink inside artifacts destination parent must also be rejected
        fs::create_dir_all(scratch.join("dst_link")).unwrap();
        fs::write(scratch.join("dst_link/out.json"), b"{\"ok\":true}").unwrap();
        std::os::unix::fs::symlink(&outside, artifacts.join("dst_link")).unwrap();
        let dst_policy = ArtifactPromotionPolicy::allow_exact(["dst_link/out.json"]);
        assert!(matches!(
            promote_scratch_artifact(
                &scratch,
                &artifacts,
                Path::new("dst_link/out.json"),
                &dst_policy
            ),
            Err(ArtifactSealError::BoundaryViolation(_))
        ));
        assert!(!outside.join("out.json").exists());
    }

    #[cfg(windows)]
    #[test]
    fn promote_scratch_artifact_blocks_ntfs_junction_in_scratch_or_artifacts() {
        use std::process::Command;

        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("leak.json"), b"{}").unwrap();

        let strip_unc = |p: &Path| -> String {
            fs::canonicalize(p)
                .unwrap()
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string()
        };
        let win_scratch = strip_unc(&scratch);
        let win_artifacts = strip_unc(&artifacts);
        let win_outside = strip_unc(&outside);

        let scratch_junc = format!("{win_scratch}\\junc");
        let status = Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J", &scratch_junc, &win_outside])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J for scratch junction failed");

        let policy = ArtifactPromotionPolicy::allow_exact(["junc/leak.json"]);
        assert!(matches!(
            promote_scratch_artifact(&scratch, &artifacts, Path::new("junc/leak.json"), &policy),
            Err(ArtifactSealError::BoundaryViolation(_))
        ));
        assert!(!artifacts.join("junc/leak.json").exists());

        // Junction inside artifacts root must also be rejected!
        fs::create_dir_all(scratch.join("dst_junc")).unwrap();
        fs::write(scratch.join("dst_junc/out.json"), b"{\"ok\":true}").unwrap();
        let dst_junc = format!("{win_artifacts}\\dst_junc");
        let dst_status = Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J", &dst_junc, &win_outside])
            .status()
            .expect("invoke mklink /J");
        assert!(
            dst_status.success(),
            "mklink /J for artifacts junction failed"
        );

        let dst_policy = ArtifactPromotionPolicy::allow_exact(["dst_junc/out.json"]);
        assert!(matches!(
            promote_scratch_artifact(
                &scratch,
                &artifacts,
                Path::new("dst_junc/out.json"),
                &dst_policy
            ),
            Err(ArtifactSealError::BoundaryViolation(_))
        ));
        assert!(!outside.join("out.json").exists());
    }
}
