//! Cross-platform 11-step race-safe (`O_NOFOLLOW` / Win32 reparse-point) artifact promotion
//! and Tri-OS kernel containment profile constructors.
//!
//! Artifacts generated inside untrusted verification/PoC scratch directories are
//! treated as attacker-controlled until validated, read from a single-link
//! non-reparse regular file handle, re-checked for TOCTOU mutation after read,
//! and copied exclusively into a verified destination under predeclared relative
//! paths and strict byte caps.

use blake3::Hasher as Blake3Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const ARTIFACT_PROMOTION_SCHEMA_V1: &str = "aegis-artifact-promotion-v1";
pub const TRI_OS_SANDBOX_PROFILE_SCHEMA_V1: &str = "aegis-tri-os-sandbox-profile-v1";
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_PROMOTED_FILES: usize = 256;

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, Error)]
pub enum PromotionError {
    #[error("invalid promotion policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid artifact relative path `{0}`: {1}")]
    InvalidRelativePath(String, &'static str),
    #[error("relative path `{0}` is not in predeclared promotion allowlist")]
    PathNotAllowlisted(String),
    #[error("symlink, junction, or reparse point rejected at `{0}`")]
    SymlinkOrReparseRejected(String),
    #[error("non-regular file or special node rejected at `{0}`")]
    NonRegularFile(String),
    #[error("hardlinked file rejected (`nlink` = {nlink}) at `{path}`")]
    HardlinkRejected { path: String, nlink: u64 },
    #[error("artifact `{path}` exceeds byte cap ({size_bytes} > {cap_bytes})")]
    SizeCapExceeded {
        path: String,
        size_bytes: u64,
        cap_bytes: u64,
    },
    #[error("cumulative promotion budget exceeded ({total_bytes} > {cap_bytes})")]
    TotalBudgetExceeded { total_bytes: u64, cap_bytes: u64 },
    #[error("TOCTOU metadata mutation detected on `{0}` during promotion")]
    TocTouMutation(String),
    #[error("destination artifact already exists at `{0}`")]
    DestinationExists(String),
    #[error("filesystem error at `{0}`: {1}")]
    Io(String, #[source] io::Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromotionPolicy {
    pub scratch_root: PathBuf,
    pub artifacts_root: PathBuf,
    pub allowed_relative_paths: BTreeSet<String>,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl PromotionPolicy {
    pub fn new(
        scratch_root: impl Into<PathBuf>,
        artifacts_root: impl Into<PathBuf>,
        allowed_relative_paths: BTreeSet<String>,
    ) -> Self {
        Self {
            scratch_root: scratch_root.into(),
            artifacts_root: artifacts_root.into(),
            allowed_relative_paths,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }

    pub fn validate(&self) -> Result<(), PromotionError> {
        if self.max_file_bytes == 0 || self.max_total_bytes == 0 {
            return Err(PromotionError::InvalidPolicy(
                "byte caps must be positive".to_string(),
            ));
        }
        if self.max_file_bytes > self.max_total_bytes {
            return Err(PromotionError::InvalidPolicy(
                "max_file_bytes cannot exceed max_total_bytes".to_string(),
            ));
        }
        if self.allowed_relative_paths.is_empty()
            || self.allowed_relative_paths.len() > DEFAULT_MAX_PROMOTED_FILES
        {
            return Err(PromotionError::InvalidPolicy(
                "allowed_relative_paths must contain 1..=256 entries".to_string(),
            ));
        }
        for rel in &self.allowed_relative_paths {
            validate_relative_artifact_path(rel)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromotedArtifactRecord {
    pub relative_path: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub nlink_source: u64,
    pub nlink_destination: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromotionReceipt {
    pub schema: String,
    pub promoted_files: Vec<PromotedArtifactRecord>,
    pub total_bytes: u64,
    pub bundle_blake3: String,
    pub receipt_hash: String,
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
        path_label: &str,
    ) -> Result<(), PromotionError> {
        if self.is_reparse_or_link {
            return Err(PromotionError::SymlinkOrReparseRejected(
                path_label.to_string(),
            ));
        }
        if !self.is_regular {
            return Err(PromotionError::NonRegularFile(path_label.to_string()));
        }
        if self.nlink != 1 {
            return Err(PromotionError::HardlinkRejected {
                path: path_label.to_string(),
                nlink: self.nlink,
            });
        }
        Ok(())
    }

    pub(crate) fn verify_unchanged_against(
        &self,
        after: &Self,
        expected_read_bytes: u64,
        path_label: &str,
    ) -> Result<(), PromotionError> {
        after.verify_static_regular_single_link(path_label)?;
        if self.dev_or_volume != after.dev_or_volume
            || self.ino_or_index != after.ino_or_index
            || self.size_bytes != after.size_bytes
            || self.nlink != after.nlink
            || after.size_bytes != expected_read_bytes
        {
            return Err(PromotionError::TocTouMutation(path_label.to_string()));
        }
        Ok(())
    }
}

/// Validate a predeclared relative artifact path against traversal, control
/// characters, Windows reserved device names, and hidden dot segments.
pub fn validate_relative_artifact_path(relative: &str) -> Result<Vec<String>, PromotionError> {
    if relative.is_empty() || relative.len() > 512 {
        return Err(PromotionError::InvalidRelativePath(
            relative.to_string(),
            "path length must be within 1..=512 bytes",
        ));
    }
    if relative.starts_with('/') || relative.contains('\\') || relative.contains('\0') {
        return Err(PromotionError::InvalidRelativePath(
            relative.to_string(),
            "path must be POSIX-relative without NUL or backslashes",
        ));
    }
    let mut parts = Vec::new();
    for part in relative.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.starts_with('.')
            || part.ends_with('.')
            || part.ends_with(' ')
        {
            return Err(PromotionError::InvalidRelativePath(
                relative.to_string(),
                "invalid path segment",
            ));
        }
        if part
            .chars()
            .any(|ch| (ch as u32) < 0x20 || "<>:\"|?*".contains(ch))
        {
            return Err(PromotionError::InvalidRelativePath(
                relative.to_string(),
                "control or forbidden path character",
            ));
        }
        let stem = part
            .trim_end_matches([' ', '.'])
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if WINDOWS_RESERVED_DEVICES.contains(&stem.as_str()) {
            return Err(PromotionError::InvalidRelativePath(
                relative.to_string(),
                "Windows reserved device name",
            ));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// Execute the 11-step race-safe artifact promotion from untrusted `scratch_root`
/// into trusted `artifacts_root` for the specified predeclared relative paths.
pub fn promote_artifacts(
    policy: &PromotionPolicy,
    requested_relative_paths: &[String],
) -> Result<PromotionReceipt, PromotionError> {
    policy.validate()?;
    if requested_relative_paths.is_empty()
        || requested_relative_paths.len() > DEFAULT_MAX_PROMOTED_FILES
    {
        return Err(PromotionError::InvalidPolicy(
            "requested_relative_paths must contain 1..=256 entries".to_string(),
        ));
    }

    let mut ordered_paths = BTreeSet::new();
    for raw in requested_relative_paths {
        validate_relative_artifact_path(raw)?;
        if !policy.allowed_relative_paths.contains(raw) {
            return Err(PromotionError::PathNotAllowlisted(raw.clone()));
        }
        ordered_paths.insert(raw.clone());
    }

    // Step 1: Retain non-following handles to scratch_root and artifacts_root,
    // rejecting root symlinks/junctions and overlapping roots.
    let scratch_dir = platform::open_verified_root_dir(&policy.scratch_root)?;
    let artifacts_dir = platform::open_verified_root_dir(&policy.artifacts_root)?;
    let canonical_scratch = std::fs::canonicalize(&policy.scratch_root)
        .map_err(|err| PromotionError::Io(policy.scratch_root.display().to_string(), err))?;
    let canonical_artifacts = std::fs::canonicalize(&policy.artifacts_root)
        .map_err(|err| PromotionError::Io(policy.artifacts_root.display().to_string(), err))?;
    if canonical_artifacts == canonical_scratch
        || canonical_artifacts.starts_with(&canonical_scratch)
        || canonical_scratch.starts_with(&canonical_artifacts)
    {
        return Err(PromotionError::InvalidPolicy(
            "scratch_root and artifacts_root must be disjoint directories".to_string(),
        ));
    }

    let mut total_bytes: u64 = 0;
    let mut promoted = Vec::with_capacity(ordered_paths.len());
    let mut bundle_hasher = Blake3Hasher::new();
    bundle_hasher.update(ARTIFACT_PROMOTION_SCHEMA_V1.as_bytes());

    for rel_path in ordered_paths {
        // Step 2: Validate relative segments.
        let segments = validate_relative_artifact_path(&rel_path)?;
        let (parent_segments, leaf_name) = segments.split_at(segments.len() - 1);
        let leaf = &leaf_name[0];

        // Step 3: Walk scratch parents no-follow from retained scratch dir handle.
        let scratch_parent =
            platform::open_existing_dir_no_follow(&scratch_dir, parent_segments, &rel_path)?;

        // Step 4: Open leaf with O_NOFOLLOW | O_NONBLOCK (Unix) / FILE_FLAG_OPEN_REPARSE_POINT + exclusive read lock (Windows).
        let mut src_file = platform::open_leaf_read_no_follow(&scratch_parent, leaf, &rel_path)?;

        // Step 5: fstat / GetFileInformationByHandle verify regular file, nlink == 1, and size cap.
        let pre_stat = platform::inspect_open_file(&src_file, &rel_path)?;
        pre_stat.verify_static_regular_single_link(&rel_path)?;
        if pre_stat.size_bytes > policy.max_file_bytes {
            return Err(PromotionError::SizeCapExceeded {
                path: rel_path,
                size_bytes: pre_stat.size_bytes,
                cap_bytes: policy.max_file_bytes,
            });
        }
        let next_total = total_bytes.checked_add(pre_stat.size_bytes).ok_or(
            PromotionError::TotalBudgetExceeded {
                total_bytes: u64::MAX,
                cap_bytes: policy.max_total_bytes,
            },
        )?;
        if next_total > policy.max_total_bytes {
            return Err(PromotionError::TotalBudgetExceeded {
                total_bytes: next_total,
                cap_bytes: policy.max_total_bytes,
            });
        }

        // Step 6: Read bounded bytes from the verified file handle.
        let max_read = usize::try_from(policy.max_file_bytes)
            .unwrap_or(usize::MAX - 1)
            .saturating_add(1);
        let mut buffer = Vec::with_capacity(
            usize::try_from(pre_stat.size_bytes)
                .unwrap_or(0)
                .min(1024 * 1024),
        );
        (&mut src_file)
            .take(max_read as u64)
            .read_to_end(&mut buffer)
            .map_err(|err| PromotionError::Io(rel_path.clone(), err))?;
        if buffer.len() as u64 > policy.max_file_bytes {
            return Err(PromotionError::SizeCapExceeded {
                path: rel_path,
                size_bytes: buffer.len() as u64,
                cap_bytes: policy.max_file_bytes,
            });
        }

        // Step 7: Repeat fstat / handle identity check and reject any TOCTOU mutation.
        let post_stat = platform::inspect_open_file(&src_file, &rel_path)?;
        pre_stat.verify_unchanged_against(&post_stat, buffer.len() as u64, &rel_path)?;

        // Step 8: Walk destination parents no-follow from retained artifacts_root, creating dirs exclusively.
        let dest_parent =
            platform::ensure_dirs_no_follow(&artifacts_dir, parent_segments, &rel_path)?;

        // Step 9: Create destination leaf exclusively (O_CREAT | O_EXCL | O_NOFOLLOW / CREATE_NEW).
        let mut dest_file =
            platform::create_leaf_exclusive_no_follow(&dest_parent, leaf, &rel_path)?;

        // Step 10: Verify destination fd is regular and nlink == 1.
        let dest_stat = platform::inspect_open_file(&dest_file, &rel_path)?;
        dest_stat.verify_static_regular_single_link(&rel_path)?;

        // Step 11: Copy verified bytes from source buffer, sync, and hash.
        dest_file
            .write_all(&buffer)
            .map_err(|err| PromotionError::Io(rel_path.clone(), err))?;
        dest_file
            .sync_all()
            .map_err(|err| PromotionError::Io(rel_path.clone(), err))?;

        let file_hash = blake3::hash(&buffer).to_hex().to_string();
        let written_bytes = buffer.len() as u64;
        total_bytes =
            total_bytes
                .checked_add(written_bytes)
                .ok_or(PromotionError::TotalBudgetExceeded {
                    total_bytes: u64::MAX,
                    cap_bytes: policy.max_total_bytes,
                })?;
        if total_bytes > policy.max_total_bytes {
            return Err(PromotionError::TotalBudgetExceeded {
                total_bytes,
                cap_bytes: policy.max_total_bytes,
            });
        }

        bundle_hasher.update(rel_path.as_bytes());
        bundle_hasher.update(b"\0");
        bundle_hasher.update(&written_bytes.to_le_bytes());
        bundle_hasher.update(file_hash.as_bytes());

        promoted.push(PromotedArtifactRecord {
            relative_path: rel_path,
            size_bytes: written_bytes,
            blake3_hex: file_hash,
            nlink_source: post_stat.nlink,
            nlink_destination: dest_stat.nlink,
        });
    }

    let bundle_blake3 = bundle_hasher.finalize().to_hex().to_string();
    let mut receipt_hasher = Blake3Hasher::new();
    receipt_hasher.update(ARTIFACT_PROMOTION_SCHEMA_V1.as_bytes());
    receipt_hasher.update(&total_bytes.to_le_bytes());
    receipt_hasher.update(bundle_blake3.as_bytes());
    let receipt_hash = receipt_hasher.finalize().to_hex().to_string();

    Ok(PromotionReceipt {
        schema: ARTIFACT_PROMOTION_SCHEMA_V1.to_string(),
        promoted_files: promoted,
        total_bytes,
        bundle_blake3,
        receipt_hash,
    })
}

/// Tri-OS sandbox write-deny profile specification derived from trusted host
/// path roots (never from model-controlled strings).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TriOsSandboxProfile {
    pub schema: String,
    pub os_family: String,
    pub target_read_root: String,
    pub toolchain_read_root: String,
    pub scratch_write_root: String,
    pub network_outbound_denied: bool,
    pub linux_namespaces: Vec<String>,
    pub linux_landlock_rules: Vec<LandlockRuleSpec>,
    pub linux_seccomp_blocked_syscalls: Vec<String>,
    pub macos_seatbelt_sbpl: String,
    pub windows_acl_grants: BTreeMap<String, String>,
    pub profile_blake3: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LandlockRuleSpec {
    pub path: String,
    pub access: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostContainmentCapabilities {
    pub os_family: String,
    pub network_isolation_supported: bool,
    pub filesystem_write_deny_supported: bool,
    pub memory_termination_supported: bool,
    pub details: Vec<String>,
}

fn validate_sandbox_root_for_profile(path: &Path, label: &str) -> Result<String, PromotionError> {
    let text = path.to_string_lossy().to_string();
    if text.trim().is_empty()
        || text.contains(['"', '\\', '\n', '\r', '\0']) && cfg!(not(windows))
        || text.contains(['"', '\n', '\r', '\0'])
        || text.chars().any(|c| (c as u32) < 0x20)
    {
        return Err(PromotionError::InvalidPolicy(format!(
            "{label} contains unsafe characters for OS sandbox profile"
        )));
    }
    Ok(text)
}

fn escape_sbpl_path(path: &str) -> Result<String, PromotionError> {
    if path.contains(['"', '\\', '\n', '\r', '\0', '(', ')'])
        || path.chars().any(|c| (c as u32) < 0x20)
    {
        return Err(PromotionError::InvalidPolicy(
            "SBPL path contains forbidden metacharacters".to_string(),
        ));
    }
    Ok(path.to_string())
}

/// Build deterministic Tri-OS kernel write-deny containment profiles for
/// Linux (unshare + Landlock + seccomp-bpf), macOS (Seatbelt SBPL), and
/// Windows (AppContainer / Restricted Token ACLs + Job Object).
pub fn build_tri_os_sandbox_profile(
    target_read_root: &Path,
    toolchain_read_root: &Path,
    scratch_write_root: &Path,
) -> Result<TriOsSandboxProfile, PromotionError> {
    let target_str = validate_sandbox_root_for_profile(target_read_root, "target_read_root")?;
    let toolchain_str =
        validate_sandbox_root_for_profile(toolchain_read_root, "toolchain_read_root")?;
    let scratch_str = validate_sandbox_root_for_profile(scratch_write_root, "scratch_write_root")?;

    let sbpl_target = escape_sbpl_path(&target_str.replace('\\', "/"))?;
    let sbpl_toolchain = escape_sbpl_path(&toolchain_str.replace('\\', "/"))?;
    let sbpl_scratch = escape_sbpl_path(&scratch_str.replace('\\', "/"))?;

    let macos_seatbelt_sbpl = format!(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow process-exec process-fork)\n\
         (allow file-read* (subpath \"{sbpl_target}\") (subpath \"{sbpl_toolchain}\") (subpath \"{sbpl_scratch}\"))\n\
         (allow file-write* (subpath \"{sbpl_scratch}\"))\n\
         (deny network-outbound)\n\
         (allow network-outbound (remote ip \"localhost:*\"))\n"
    );

    let linux_namespaces = vec![
        "CLONE_NEWNET".to_string(),
        "CLONE_NEWNS".to_string(),
        "CLONE_NEWUSER".to_string(),
        "CLONE_NEWPID".to_string(),
    ];
    let linux_landlock_rules = vec![
        LandlockRuleSpec {
            path: target_str.clone(),
            access: "READ_EXEC".to_string(),
        },
        LandlockRuleSpec {
            path: toolchain_str.clone(),
            access: "READ_EXEC".to_string(),
        },
        LandlockRuleSpec {
            path: scratch_str.clone(),
            access: "READ_WRITE_CREATE".to_string(),
        },
    ];
    let linux_seccomp_blocked_syscalls = vec![
        "kexec_load".to_string(),
        "kexec_file_load".to_string(),
        "mount".to_string(),
        "umount2".to_string(),
        "pivot_root".to_string(),
        "ptrace".to_string(),
        "init_module".to_string(),
        "finit_module".to_string(),
        "bpf".to_string(),
        "userfaultfd".to_string(),
    ];

    let mut windows_acl_grants = BTreeMap::new();
    windows_acl_grants.insert(
        target_str.clone(),
        "GENERIC_READ|GENERIC_EXECUTE".to_string(),
    );
    windows_acl_grants.insert(
        toolchain_str.clone(),
        "GENERIC_READ|GENERIC_EXECUTE".to_string(),
    );
    windows_acl_grants.insert(
        scratch_str.clone(),
        "GENERIC_READ|GENERIC_WRITE|DELETE".to_string(),
    );

    let os_family = std::env::consts::OS.to_string();
    let mut hasher = Blake3Hasher::new();
    hasher.update(TRI_OS_SANDBOX_PROFILE_SCHEMA_V1.as_bytes());
    hasher.update(target_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(toolchain_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(scratch_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(macos_seatbelt_sbpl.as_bytes());
    let profile_blake3 = hasher.finalize().to_hex().to_string();

    Ok(TriOsSandboxProfile {
        schema: TRI_OS_SANDBOX_PROFILE_SCHEMA_V1.to_string(),
        os_family,
        target_read_root: target_str,
        toolchain_read_root: toolchain_str,
        scratch_write_root: scratch_str,
        network_outbound_denied: true,
        linux_namespaces,
        linux_landlock_rules,
        linux_seccomp_blocked_syscalls,
        macos_seatbelt_sbpl,
        windows_acl_grants,
        profile_blake3,
    })
}

/// Probe what kernel-enforced containment controls are available on the host OS.
/// Missing controls remain `false` so callers fail closed instead of faking isolation.
pub fn probe_host_containment_capabilities() -> HostContainmentCapabilities {
    #[cfg(target_os = "linux")]
    {
        let has_userns = Path::new("/proc/self/ns/user").exists();
        let has_netns = Path::new("/proc/self/ns/net").exists();
        let has_cgroup2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let has_seccomp = std::fs::read_to_string("/proc/self/status")
            .map(|s| s.contains("Seccomp:"))
            .unwrap_or(false);
        HostContainmentCapabilities {
            os_family: "linux".to_string(),
            network_isolation_supported: has_userns && has_netns,
            filesystem_write_deny_supported: has_userns || has_seccomp,
            memory_termination_supported: has_cgroup2,
            details: vec![
                format!("userns={has_userns}"),
                format!("netns={has_netns}"),
                format!("cgroup2={has_cgroup2}"),
                format!("seccomp={has_seccomp}"),
            ],
        }
    }
    #[cfg(target_os = "windows")]
    {
        HostContainmentCapabilities {
            os_family: "windows".to_string(),
            network_isolation_supported: false,
            filesystem_write_deny_supported: false,
            memory_termination_supported: true,
            details: vec![
                "windows_job_object=true".to_string(),
                "appcontainer_not_bound_in_process_lane=true".to_string(),
            ],
        }
    }
    #[cfg(target_os = "macos")]
    {
        let has_sandbox_exec = Path::new("/usr/bin/sandbox-exec").is_file();
        HostContainmentCapabilities {
            os_family: "macos".to_string(),
            network_isolation_supported: has_sandbox_exec,
            filesystem_write_deny_supported: has_sandbox_exec,
            memory_termination_supported: false,
            details: vec![
                format!("sandbox_exec={has_sandbox_exec}"),
                "macos_kernel_memory_limit_requires_vm=true".to_string(),
            ],
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        HostContainmentCapabilities {
            os_family: std::env::consts::OS.to_string(),
            network_isolation_supported: false,
            filesystem_write_deny_supported: false,
            memory_termination_supported: false,
            details: vec!["unsupported_os=true".to_string()],
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::{FileIdentitySnapshot, PromotionError};
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub(super) struct DirHandle {
        fd: OwnedFd,
    }

    fn path_cstring(path: &Path, label: &str) -> Result<CString, PromotionError> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| PromotionError::InvalidRelativePath(label.to_string(), "NUL byte in path"))
    }

    fn str_cstring(segment: &str, label: &str) -> Result<CString, PromotionError> {
        CString::new(segment.as_bytes()).map_err(|_| {
            PromotionError::InvalidRelativePath(label.to_string(), "NUL byte in segment")
        })
    }

    fn map_open_err(label: &str, err: io::Error) -> PromotionError {
        if err.raw_os_error() == Some(libc::ELOOP) {
            PromotionError::SymlinkOrReparseRejected(label.to_string())
        } else if err.kind() == io::ErrorKind::AlreadyExists {
            PromotionError::DestinationExists(label.to_string())
        } else {
            PromotionError::Io(label.to_string(), err)
        }
    }

    fn map_openat_dir_err(
        parent_fd: std::os::fd::RawFd,
        c_seg: &CString,
        label: &str,
        err: io::Error,
    ) -> PromotionError {
        if err.raw_os_error() == Some(libc::ENOTDIR) {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    parent_fd,
                    c_seg.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
            {
                return PromotionError::SymlinkOrReparseRejected(label.to_string());
            }
        }
        map_open_err(label, err)
    }

    pub(super) fn open_verified_root_dir(path: &Path) -> Result<DirHandle, PromotionError> {
        let label = path.display().to_string();
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| PromotionError::Io(label.clone(), err))?;
        if meta.file_type().is_symlink() {
            return Err(PromotionError::SymlinkOrReparseRejected(label));
        }
        let c_path = path_cstring(path, &label)?;
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(map_open_err(&label, io::Error::last_os_error()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(DirHandle { fd })
    }

    pub(super) fn open_existing_dir_no_follow(
        root: &DirHandle,
        segments: &[String],
        label: &str,
    ) -> Result<DirHandle, PromotionError> {
        let mut current = root
            .fd
            .try_clone()
            .map_err(|err| PromotionError::Io(label.to_string(), err))?;
        for seg in segments {
            let c_seg = str_cstring(seg, label)?;
            let next_raw = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(map_openat_dir_err(
                    current.as_raw_fd(),
                    &c_seg,
                    label,
                    io::Error::last_os_error(),
                ));
            }
            current = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }
        Ok(DirHandle { fd: current })
    }

    pub(super) fn ensure_dirs_no_follow(
        root: &DirHandle,
        segments: &[String],
        label: &str,
    ) -> Result<DirHandle, PromotionError> {
        let mut current = root
            .fd
            .try_clone()
            .map_err(|err| PromotionError::Io(label.to_string(), err))?;
        for seg in segments {
            let c_seg = str_cstring(seg, label)?;
            let mk = unsafe { libc::mkdirat(current.as_raw_fd(), c_seg.as_ptr(), 0o750) };
            if mk < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(PromotionError::Io(label.to_string(), err));
                }
            }
            let next_raw = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(map_openat_dir_err(
                    current.as_raw_fd(),
                    &c_seg,
                    label,
                    io::Error::last_os_error(),
                ));
            }
            current = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }
        Ok(DirHandle { fd: current })
    }

    pub(super) fn open_leaf_read_no_follow(
        parent: &DirHandle,
        leaf: &str,
        label: &str,
    ) -> Result<File, PromotionError> {
        let c_leaf = str_cstring(leaf, label)?;
        let raw = unsafe {
            libc::openat(
                parent.fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(map_open_err(label, io::Error::last_os_error()));
        }
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    pub(super) fn create_leaf_exclusive_no_follow(
        parent: &DirHandle,
        leaf: &str,
        label: &str,
    ) -> Result<File, PromotionError> {
        let c_leaf = str_cstring(leaf, label)?;
        let raw = unsafe {
            libc::openat(
                parent.fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o640,
            )
        };
        if raw < 0 {
            return Err(map_open_err(label, io::Error::last_os_error()));
        }
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    pub(super) fn inspect_open_file(
        file: &File,
        label: &str,
    ) -> Result<FileIdentitySnapshot, PromotionError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } < 0 {
            return Err(PromotionError::Io(
                label.to_string(),
                io::Error::last_os_error(),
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
}

#[cfg(windows)]
mod platform {
    use super::{FileIdentitySnapshot, PromotionError};
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{ERROR_FILE_EXISTS, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, OPEN_EXISTING,
    };

    pub(super) struct DirHandle {
        _handle: OwnedHandle,
        path: PathBuf,
    }

    fn wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn open_dir_handle_no_reparse(path: &Path, label: &str) -> Result<OwnedHandle, PromotionError> {
        let wide = wide_null(path);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(PromotionError::Io(
                label.to_string(),
                io::Error::last_os_error(),
            ));
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
            return Err(PromotionError::Io(
                label.to_string(),
                io::Error::last_os_error(),
            ));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PromotionError::SymlinkOrReparseRejected(label.to_string()));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(PromotionError::NonRegularFile(label.to_string()));
        }
        Ok(handle)
    }

    pub(super) fn open_verified_root_dir(path: &Path) -> Result<DirHandle, PromotionError> {
        let label = path.display().to_string();
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| PromotionError::Io(label.clone(), err))?;
        if meta.file_type().is_symlink() {
            return Err(PromotionError::SymlinkOrReparseRejected(label));
        }
        let handle = open_dir_handle_no_reparse(path, &label)?;
        Ok(DirHandle {
            _handle: handle,
            path: path.to_path_buf(),
        })
    }

    pub(super) fn open_existing_dir_no_follow(
        root: &DirHandle,
        segments: &[String],
        label: &str,
    ) -> Result<DirHandle, PromotionError> {
        let mut current_path = root.path.clone();
        let mut current_handle = open_dir_handle_no_reparse(&current_path, label)?;
        for seg in segments {
            current_path.push(seg);
            current_handle = open_dir_handle_no_reparse(&current_path, label)?;
        }
        Ok(DirHandle {
            _handle: current_handle,
            path: current_path,
        })
    }

    pub(super) fn ensure_dirs_no_follow(
        root: &DirHandle,
        segments: &[String],
        label: &str,
    ) -> Result<DirHandle, PromotionError> {
        let mut current_path = root.path.clone();
        let mut current_handle = open_dir_handle_no_reparse(&current_path, label)?;
        for seg in segments {
            current_path.push(seg);
            match std::fs::create_dir(&current_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(PromotionError::Io(label.to_string(), err)),
            }
            current_handle = open_dir_handle_no_reparse(&current_path, label)?;
        }
        Ok(DirHandle {
            _handle: current_handle,
            path: current_path,
        })
    }

    pub(super) fn open_leaf_read_no_follow(
        parent: &DirHandle,
        leaf: &str,
        label: &str,
    ) -> Result<File, PromotionError> {
        let full_path = parent.path.join(leaf);
        let wide = wide_null(&full_path);
        // Share read only (`FILE_SHARE_READ`) so untrusted processes cannot
        // truncate/replace content underneath our handle while reading.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(PromotionError::Io(
                label.to_string(),
                io::Error::last_os_error(),
            ));
        }
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    pub(super) fn create_leaf_exclusive_no_follow(
        parent: &DirHandle,
        leaf: &str,
        label: &str,
    ) -> Result<File, PromotionError> {
        let full_path = parent.path.join(leaf);
        let wide = wide_null(&full_path);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_WRITE | FILE_GENERIC_READ,
                0,
                null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let code = unsafe { GetLastError() };
            let err = io::Error::last_os_error();
            if code == ERROR_FILE_EXISTS || err.kind() == io::ErrorKind::AlreadyExists {
                return Err(PromotionError::DestinationExists(label.to_string()));
            }
            return Err(PromotionError::Io(label.to_string(), err));
        }
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    pub(super) fn inspect_open_file(
        file: &File,
        label: &str,
    ) -> Result<FileIdentitySnapshot, PromotionError> {
        let file_type = unsafe { GetFileType(file.as_raw_handle()) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(PromotionError::Io(
                label.to_string(),
                io::Error::last_os_error(),
            ));
        }
        let is_reparse = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        let index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Ok(FileIdentitySnapshot {
            dev_or_volume: info.dwVolumeSerialNumber as u64,
            ino_or_index: index,
            size_bytes: size,
            nlink: info.nNumberOfLinks as u64,
            is_regular: file_type == FILE_TYPE_DISK && !is_dir && !is_reparse,
            is_reparse_or_link: is_reparse,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_tempdir() -> tempfile::TempDir {
        let root = std::env::var_os("AEGIS_TEST_SCRATCH_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp/evaluator")
            });
        std::fs::create_dir_all(&root).expect("create test scratch parent");
        tempfile::Builder::new()
            .prefix("artifact-promotion-")
            .tempdir_in(root)
            .expect("create tempdir")
    }

    #[test]
    fn promotes_predeclared_artifacts_with_valid_digests() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir_all(scratch.join("nested")).unwrap();
        std::fs::create_dir_all(&artifacts).unwrap();
        std::fs::write(scratch.join("report.json"), b"{\"ok\":true}").unwrap();
        std::fs::write(scratch.join("nested/trace.log"), b"step1\nstep2\n").unwrap();

        let allow = ["report.json".to_string(), "nested/trace.log".to_string()]
            .into_iter()
            .collect();
        let policy = PromotionPolicy::new(&scratch, &artifacts, allow);
        let receipt = promote_artifacts(
            &policy,
            &["report.json".to_string(), "nested/trace.log".to_string()],
        )
        .expect("valid promotion");

        assert_eq!(receipt.promoted_files.len(), 2);
        assert_eq!(receipt.total_bytes, 23);
        assert_eq!(
            std::fs::read(artifacts.join("report.json")).unwrap(),
            b"{\"ok\":true}"
        );
        assert_eq!(
            std::fs::read(artifacts.join("nested/trace.log")).unwrap(),
            b"step1\nstep2\n"
        );
        assert!(
            receipt
                .promoted_files
                .iter()
                .all(|rec| rec.nlink_source == 1 && rec.nlink_destination == 1)
        );
    }

    #[test]
    fn rejects_traversal_reserved_names_unlisted_and_existing_destination() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&artifacts).unwrap();
        std::fs::write(scratch.join("allowed.txt"), b"hello").unwrap();
        std::fs::write(scratch.join("extra.txt"), b"sneaky").unwrap();

        for bad in [
            "../escape.txt",
            "/abs.txt",
            "a\\b.txt",
            "CON",
            "nul.txt",
            ".hidden",
        ] {
            assert!(matches!(
                validate_relative_artifact_path(bad),
                Err(PromotionError::InvalidRelativePath(_, _))
            ));
        }

        let policy = PromotionPolicy::new(
            &scratch,
            &artifacts,
            ["allowed.txt".to_string()].into_iter().collect(),
        );
        assert!(matches!(
            promote_artifacts(&policy, &["extra.txt".to_string()]),
            Err(PromotionError::PathNotAllowlisted(_))
        ));

        promote_artifacts(&policy, &["allowed.txt".to_string()]).expect("first promote ok");
        assert!(matches!(
            promote_artifacts(&policy, &["allowed.txt".to_string()]),
            Err(PromotionError::DestinationExists(_))
        ));
    }

    #[test]
    fn rejects_hardlinks_and_size_caps() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&artifacts).unwrap();

        let target = dir.path().join("host_secret.txt");
        std::fs::write(&target, b"secret-data").unwrap();
        std::fs::hard_link(&target, scratch.join("hardlink.txt")).unwrap();
        std::fs::write(scratch.join("big.bin"), vec![b'x'; 32]).unwrap();

        let mut policy = PromotionPolicy::new(
            &scratch,
            &artifacts,
            ["hardlink.txt".to_string(), "big.bin".to_string()]
                .into_iter()
                .collect(),
        );
        policy.max_file_bytes = 16;

        assert!(matches!(
            promote_artifacts(&policy, &["hardlink.txt".to_string()]),
            Err(PromotionError::HardlinkRejected { nlink: 2, .. })
        ));
        assert!(!artifacts.join("hardlink.txt").exists());

        assert!(matches!(
            promote_artifacts(&policy, &["big.bin".to_string()]),
            Err(PromotionError::SizeCapExceeded { .. })
        ));
        assert!(!artifacts.join("big.bin").exists());
    }

    #[test]
    fn rejects_symlink_or_junction_reparse_point_in_scratch() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        let external_dir = dir.path().join("external");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&artifacts).unwrap();
        std::fs::create_dir_all(&external_dir).unwrap();
        std::fs::write(external_dir.join("leak.txt"), b"sensitive").unwrap();

        let created = {
            #[cfg(unix)]
            {
                let link_dir = scratch.join("linked_dir");
                std::os::unix::fs::symlink(&external_dir, &link_dir).is_ok()
            }
            #[cfg(windows)]
            {
                // Directory junctions work on Windows NTFS without requiring admin privilege.
                // Strip any `\\?\` extended-length prefix and avoid forward slashes so `cmd /C mklink /J`
                // never misparses path separators as option switches.
                let canonical_scratch = std::fs::canonicalize(&scratch).unwrap();
                let canonical_target = std::fs::canonicalize(&external_dir).unwrap();
                let win_link = canonical_scratch
                    .join("linked_dir")
                    .to_string_lossy()
                    .trim_start_matches(r"\\?\")
                    .to_string();
                let win_target = canonical_target
                    .to_string_lossy()
                    .trim_start_matches(r"\\?\")
                    .to_string();
                std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J", &win_link, &win_target])
                    .status()
                    .is_ok_and(|s| s.success())
            }
        };
        assert!(created, "test requires symlink or NTFS junction creation");

        let policy = PromotionPolicy::new(
            &scratch,
            &artifacts,
            ["linked_dir/leak.txt".to_string()].into_iter().collect(),
        );
        let result = promote_artifacts(&policy, &["linked_dir/leak.txt".to_string()]);
        assert!(
            matches!(result, Err(PromotionError::SymlinkOrReparseRejected(_))),
            "expected SymlinkOrReparseRejected, got {result:?}"
        );
        assert!(!artifacts.join("linked_dir/leak.txt").exists());
    }

    #[test]
    fn toctou_snapshot_guard_rejects_size_inode_and_nlink_mutations() {
        let base = FileIdentitySnapshot {
            dev_or_volume: 1,
            ino_or_index: 100,
            size_bytes: 12,
            nlink: 1,
            is_regular: true,
            is_reparse_or_link: false,
        };
        assert!(base.verify_unchanged_against(&base, 12, "file.txt").is_ok());

        let swapped_inode = FileIdentitySnapshot {
            ino_or_index: 101,
            ..base
        };
        assert!(matches!(
            base.verify_unchanged_against(&swapped_inode, 12, "file.txt"),
            Err(PromotionError::TocTouMutation(_))
        ));

        let grown_file = FileIdentitySnapshot {
            size_bytes: 20,
            ..base
        };
        assert!(matches!(
            base.verify_unchanged_against(&grown_file, 12, "file.txt"),
            Err(PromotionError::TocTouMutation(_))
        ));

        let truncated_read = FileIdentitySnapshot { ..base };
        assert!(matches!(
            base.verify_unchanged_against(&truncated_read, 11, "file.txt"),
            Err(PromotionError::TocTouMutation(_))
        ));
    }

    #[test]
    fn builds_tri_os_write_deny_profile_and_rejects_sbpl_injection() {
        let profile = build_tri_os_sandbox_profile(
            Path::new("/work/target"),
            Path::new("/opt/rust"),
            Path::new("/work/scratch"),
        )
        .expect("valid profile");
        assert!(profile.network_outbound_denied);
        assert!(profile.macos_seatbelt_sbpl.contains("(deny default)"));
        assert!(
            profile
                .macos_seatbelt_sbpl
                .contains("(deny network-outbound)")
        );
        assert!(
            profile
                .linux_namespaces
                .contains(&"CLONE_NEWNET".to_string())
        );
        assert_eq!(
            profile
                .windows_acl_grants
                .get("/work/scratch")
                .map(String::as_str),
            Some("GENERIC_READ|GENERIC_WRITE|DELETE")
        );

        let injected = build_tri_os_sandbox_profile(
            Path::new("/work/target\" (allow network-outbound)"),
            Path::new("/opt/rust"),
            Path::new("/work/scratch"),
        );
        assert!(matches!(injected, Err(PromotionError::InvalidPolicy(_))));
    }
}
