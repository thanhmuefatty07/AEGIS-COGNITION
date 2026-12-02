//! Cross-platform race-safe artifact promotion facade and Tri-OS kernel containment
//! profile constructors.
//!
//! All race-safe TOCTOU-hardened artifact sealing and promotion delegates to the
//! single canonical implementation in [`crate::security::artifact_sealer`], and host
//! containment capability probing / Linux Landlock policy definitions delegate to
//! [`crate::resource_platform`].

use crate::resource_platform::{linux_policy, probe_static_host_containment};
use crate::security::artifact_sealer::{
    ArtifactPromotionPolicy, ArtifactSealError, promote_scratch_artifacts_batch,
};
use crate::security::scan_read::MAX_SCAN_READ_CAP_BYTES;
use blake3::Hasher as Blake3Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const ARTIFACT_PROMOTION_SCHEMA_V1: &str = "aegis-artifact-promotion-v1";
pub const TRI_OS_SANDBOX_PROFILE_SCHEMA_V1: &str = "aegis-tri-os-sandbox-profile-v1";
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_PROMOTED_FILES: usize = 256;

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "com1", "com2", "com3", "com4", "com5",
    "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8",
    "lpt9",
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
        if self.max_file_bytes > MAX_SCAN_READ_CAP_BYTES as u64 {
            return Err(PromotionError::InvalidPolicy(format!(
                "max_file_bytes exceeds canonical sealer limit ({MAX_SCAN_READ_CAP_BYTES} bytes)"
            )));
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

#[cfg(test)]
pub(crate) use crate::security::artifact_sealer::FileIdentitySnapshot;

/// Validate a predeclared relative artifact path against traversal, control
/// characters, Windows reserved device names, ADS/forbidden chars, and hidden
/// dot segments.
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
            .any(|ch| (ch as u32) < 0x20 || ch.is_control() || "<>:\"|?*".contains(ch))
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
    // Cross-validate against canonical sealer path normalization as defense-in-depth.
    crate::security::artifact_sealer::normalize_and_validate_rel_path(Path::new(relative))
        .map_err(|err| match err {
            ArtifactSealError::InvalidPath(reason)
            | ArtifactSealError::BoundaryViolation(reason) => {
                PromotionError::InvalidRelativePath(relative.to_string(), reason)
            }
            other => PromotionError::InvalidPolicy(other.to_string()),
        })?;
    Ok(parts)
}

fn map_sealer_error(err: ArtifactSealError, path_context: &str) -> PromotionError {
    match err {
        ArtifactSealError::PolicyDenied(msg) => PromotionError::InvalidPolicy(msg),
        ArtifactSealError::InvalidPath(reason) => {
            PromotionError::InvalidRelativePath(path_context.to_string(), reason)
        }
        ArtifactSealError::BoundaryViolation(reason) => {
            PromotionError::SymlinkOrReparseRejected(format!("{path_context}: {reason}"))
        }
        ArtifactSealError::HardlinkForbidden { link_count } => PromotionError::HardlinkRejected {
            path: path_context.to_string(),
            nlink: link_count,
        },
        ArtifactSealError::NotRegularFile => {
            PromotionError::NonRegularFile(path_context.to_string())
        }
        ArtifactSealError::FileTooLarge { limit } => PromotionError::SizeCapExceeded {
            path: path_context.to_string(),
            size_bytes: (limit as u64).saturating_add(1),
            cap_bytes: limit as u64,
        },
        ArtifactSealError::TotalBudgetExceeded {
            total_bytes,
            cap_bytes,
        } => PromotionError::TotalBudgetExceeded {
            total_bytes,
            cap_bytes,
        },
        ArtifactSealError::TocTouMutation(p) => PromotionError::TocTouMutation(p),
        ArtifactSealError::TargetAlreadyExists(p) => PromotionError::DestinationExists(p),
        ArtifactSealError::Io(msg) => {
            PromotionError::Io(path_context.to_string(), io::Error::other(msg))
        }
    }
}

/// Execute race-safe artifact promotion from untrusted `scratch_root` into
/// trusted `artifacts_root` for the specified predeclared relative paths by
/// delegating directly to the canonical [`crate::security::artifact_sealer`].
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

    let max_bytes = usize::try_from(policy.max_file_bytes).map_err(|_| {
        PromotionError::InvalidPolicy("max_file_bytes exceeds platform usize".to_string())
    })?;
    let sealer_policy = ArtifactPromotionPolicy::allow_exact(policy.allowed_relative_paths.iter())
        .with_max_bytes(max_bytes)
        .with_reject_hardlinks(true)
        .with_total_budget_bytes(policy.max_total_bytes);

    let req_paths: Vec<PathBuf> = ordered_paths.iter().map(PathBuf::from).collect();
    let batch_label = ordered_paths.iter().cloned().collect::<Vec<_>>().join(",");
    let batch = promote_scratch_artifacts_batch(
        &policy.scratch_root,
        &policy.artifacts_root,
        &req_paths,
        &sealer_policy,
    )
    .map_err(|err| map_sealer_error(err, &batch_label))?;

    let mut promoted = Vec::with_capacity(batch.records.len());
    let mut bundle_hasher = Blake3Hasher::new();
    bundle_hasher.update(ARTIFACT_PROMOTION_SCHEMA_V1.as_bytes());

    for record in batch.records {
        let written_bytes = record.byte_len as u64;
        bundle_hasher.update(record.rel_path.as_bytes());
        bundle_hasher.update(b"\0");
        bundle_hasher.update(&written_bytes.to_le_bytes());
        bundle_hasher.update(record.blake3_hex.as_bytes());

        promoted.push(PromotedArtifactRecord {
            relative_path: record.rel_path,
            size_bytes: written_bytes,
            blake3_hex: record.blake3_hex,
            nlink_source: record.source_nlink,
            nlink_destination: record.dest_nlink,
        });
    }

    let total_bytes = batch.total_bytes;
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
/// Linux (unshare + Landlock + seccomp-bpf via [`crate::resource_platform::linux_policy`]),
/// macOS (Seatbelt SBPL), and Windows (AppContainer / Restricted Token ACLs + Job Object).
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

    // Derive Landlock ruleset structure via canonical `resource_platform::linux_policy`.
    let landlock_spec = linux_policy::LinuxLandlockRulesetSpec {
        abi_version: 5,
        handled_access_fs: linux_policy::handled_fs_access_for_abi(5),
        read_only_paths: vec![PathBuf::from(&target_str), PathBuf::from(&toolchain_str)],
        read_write_paths: vec![PathBuf::from(&scratch_str)],
    };
    let linux_namespaces = vec![
        "CLONE_NEWNET".to_string(),
        "CLONE_NEWNS".to_string(),
        "CLONE_NEWUSER".to_string(),
        "CLONE_NEWPID".to_string(),
    ];
    let mut linux_landlock_rules = Vec::with_capacity(
        landlock_spec.read_only_paths.len() + landlock_spec.read_write_paths.len(),
    );
    for ro in &landlock_spec.read_only_paths {
        linux_landlock_rules.push(LandlockRuleSpec {
            path: ro.to_string_lossy().into_owned(),
            access: "READ_EXEC".to_string(),
        });
    }
    for rw in &landlock_spec.read_write_paths {
        linux_landlock_rules.push(LandlockRuleSpec {
            path: rw.to_string_lossy().into_owned(),
            access: "READ_WRITE_CREATE".to_string(),
        });
    }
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

/// Probe what kernel-enforced containment controls are available on the host OS
/// by delegating to [`crate::resource_platform::probe_static_host_containment`].
/// Missing or unverified controls remain `false` so callers fail closed.
pub fn probe_host_containment_capabilities() -> HostContainmentCapabilities {
    let summary = probe_static_host_containment();
    HostContainmentCapabilities {
        os_family: summary.os_family,
        network_isolation_supported: summary.network_isolation_supported,
        filesystem_write_deny_supported: summary.filesystem_write_deny_supported,
        memory_termination_supported: summary.memory_termination_supported,
        details: summary.details,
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
    fn rejects_traversal_reserved_names_ads_unlisted_and_existing_destination() {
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
            "CONIN$",
            "nul.txt",
            "LPT1.log",
            "report.txt:ads",
            "bad<name>.txt",
            "trailing. ",
            "trailing.",
            ".hidden",
        ] {
            assert!(
                matches!(
                    validate_relative_artifact_path(bad),
                    Err(PromotionError::InvalidRelativePath(_, _))
                ),
                "expected InvalidRelativePath for {bad:?}"
            );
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
        std::fs::write(scratch.join("allowed.txt"), b"tampered").unwrap();
        assert!(matches!(
            promote_artifacts(&policy, &["allowed.txt".to_string()]),
            Err(PromotionError::DestinationExists(_))
        ));
        assert_eq!(
            std::fs::read(artifacts.join("allowed.txt")).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn rejects_hardlinks_size_caps_total_budget_and_overlapping_roots() {
        let dir = scratch_tempdir();
        let scratch = dir.path().join("scratch");
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&artifacts).unwrap();

        let target = dir.path().join("host_secret.txt");
        std::fs::write(&target, b"secret-data").unwrap();
        std::fs::hard_link(&target, scratch.join("hardlink.txt")).unwrap();
        std::fs::write(scratch.join("big.bin"), vec![b'x'; 32]).unwrap();
        std::fs::write(scratch.join("part1.bin"), vec![b'a'; 12]).unwrap();
        std::fs::write(scratch.join("part2.bin"), vec![b'b'; 12]).unwrap();

        let mut policy = PromotionPolicy::new(
            &scratch,
            &artifacts,
            [
                "hardlink.txt".to_string(),
                "big.bin".to_string(),
                "part1.bin".to_string(),
                "part2.bin".to_string(),
            ]
            .into_iter()
            .collect(),
        );
        policy.max_file_bytes = 16;
        policy.max_total_bytes = 20;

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

        // Cumulative total budget (12 + 12 = 24 > 20) fails closed before writing part2.bin
        assert!(matches!(
            promote_artifacts(&policy, &["part1.bin".to_string(), "part2.bin".to_string()]),
            Err(PromotionError::TotalBudgetExceeded {
                total_bytes: 24,
                cap_bytes: 20
            })
        ));
        assert!(!artifacts.join("part2.bin").exists());

        // Overlapping roots fail closed
        let overlap_policy = PromotionPolicy::new(
            &scratch,
            &scratch,
            ["part1.bin".to_string()].into_iter().collect(),
        );
        assert!(matches!(
            promote_artifacts(&overlap_policy, &["part1.bin".to_string()]),
            Err(PromotionError::InvalidPolicy(_))
        ));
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
                    .args(["/D", "/C", "mklink", "/J", &win_link, &win_target])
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
        assert!(
            base.verify_unchanged_against(&base, 12, true, "file.txt")
                .is_ok()
        );

        let swapped_inode = FileIdentitySnapshot {
            ino_or_index: 101,
            ..base
        };
        assert!(matches!(
            base.verify_unchanged_against(&swapped_inode, 12, true, "file.txt")
                .map_err(|e| map_sealer_error(e, "file.txt")),
            Err(PromotionError::TocTouMutation(_))
        ));

        let grown_file = FileIdentitySnapshot {
            size_bytes: 20,
            ..base
        };
        assert!(matches!(
            base.verify_unchanged_against(&grown_file, 12, true, "file.txt")
                .map_err(|e| map_sealer_error(e, "file.txt")),
            Err(PromotionError::TocTouMutation(_))
        ));

        let truncated_read = FileIdentitySnapshot { ..base };
        assert!(matches!(
            base.verify_unchanged_against(&truncated_read, 11, true, "file.txt")
                .map_err(|e| map_sealer_error(e, "file.txt")),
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

        let caps = probe_host_containment_capabilities();
        assert_eq!(caps.os_family, std::env::consts::OS);
        assert!(!caps.details.is_empty());
    }
}
