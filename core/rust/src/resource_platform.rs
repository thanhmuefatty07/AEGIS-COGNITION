//! OS-backed resource controllers and canonical OS process-isolation primitives
//! (`ADR-020` / `ADR-023`).
//!
//! Controllers are deliberately opt-in.  A portable profile may measure
//! usage, but a caller must construct a platform controller before claiming
//! kernel-enforced limits or OS sandbox isolation.

#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::resource::RESOURCE_CONTRACT_SCHEMA_V1;
use crate::resource::{
    ResourceControlCapabilities, ResourceController, ResourceError, ResourceLease,
    ResourceUsageSample,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Honest, non-overclaiming OS isolation tier reported in receipts and probe outputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IsolationLevel {
    /// Kernel sandbox actively enforced AND all executable negative-control probes denied.
    OsSandboxEnforced,
    /// Pre-spawn kernel process-tree, handle-list, memory, and active-process limits active,
    /// but filesystem/network kernel sandbox is not enforced for the target workload.
    ProcessTreeConfined,
    /// Standard local process execution without verified kernel containment.
    LocalTrustedRunnerOnly,
}

impl IsolationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsSandboxEnforced => "OS_SANDBOX_ENFORCED",
            Self::ProcessTreeConfined => "PROCESS_TREE_CONFINED",
            Self::LocalTrustedRunnerOnly => "LOCAL_TRUSTED_RUNNER_ONLY",
        }
    }
}

/// Declarative OS isolation policy consumed by canonical platform adapters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OsIsolationPolicy {
    pub allow_network: bool,
    pub scratch_dir: Option<PathBuf>,
    pub read_only_roots: Vec<PathBuf>,
    pub memory_limit_bytes: u64,
    pub active_process_limit: u32,
    pub require_os_sandbox: bool,
    pub timeout_ms: u64,
}

impl Default for OsIsolationPolicy {
    fn default() -> Self {
        Self {
            allow_network: false,
            scratch_dir: None,
            read_only_roots: Vec::new(),
            memory_limit_bytes: 512 * 1024 * 1024,
            active_process_limit: 8,
            require_os_sandbox: false,
            timeout_ms: 15_000,
        }
    }
}

/// Outcome of executable negative-control probes run inside the actual isolated child.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NegativeControlProbeResult {
    pub outbound_socket_denied: bool,
    pub loopback_socket_denied: bool,
    pub outside_write_denied: bool,
    pub outside_read_denied: bool,
    pub scratch_write_allowed: bool,
    pub all_negative_controls_denied: bool,
    pub error_codes: Vec<String>,
    pub detail: String,
}

/// Capability and live-probe report for the host OS isolation adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OsIsolationProbeReport {
    pub platform: String,
    pub isolation_level: IsolationLevel,
    pub tier1_process_tree_confined: bool,
    pub tier2_os_sandbox_available: bool,
    pub mechanism: String,
    pub error_code: Option<String>,
    pub verification_status: String,
    pub negative_controls: Option<NegativeControlProbeResult>,
    pub detail: String,
}

/// Bounded output of a process spawned through the atomic pre-spawn isolation path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConfinedProcessOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub isolation_level: IsolationLevel,
    pub mechanism: String,
    pub job_list_enforced: bool,
    pub handle_list_enforced: bool,
    pub appcontainer_enforced: bool,
}

/// Portable Linux Landlock / seccomp-bpf / `clone3(CLONE_INTO_CGROUP)` policy
/// representation and BPF encoder. Policy construction & BPF encoding compile
/// and are unit-tested cross-platform; Linux kernel syscalls execute strictly
/// under `#[cfg(target_os = "linux")]`.
pub mod linux_policy {
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    /// Linux `CLONE_INTO_CGROUP` flag (`1ULL << 33` in `linux/sched.h`).
    pub const CLONE_INTO_CGROUP: u64 = 0x0000_0002_0000_0000;
    /// Landlock `LANDLOCK_CREATE_RULESET_VERSION` query flag.
    pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

    // Landlock filesystem access flags (ABI v1..v5).
    pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
    pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
    pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

    // Linux seccomp-bpf constants.
    pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
    pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    pub const BPF_LD_W_ABS: u16 = 0x20;
    pub const BPF_JMP_JEQ_K: u16 = 0x15;
    pub const BPF_JMP_JGE_K: u16 = 0x35;
    pub const BPF_RET_K: u16 = 0x06;
    pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    pub const SECCOMP_DATA_OFFSET_NR: u32 = 0;
    pub const SECCOMP_DATA_OFFSET_ARCH: u32 = 4;
    pub const SECCOMP_DATA_OFFSET_ARG0: u32 = 16;
    pub const AF_UNIX: u32 = 1;
    pub const EPERM_ERRNO: u32 = 1;
    pub const EACCES_ERRNO: u32 = 13;

    // Landlock ABI v4 network and ABI v6 IPC scope flags.
    pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
    pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub enum LinuxSeccompArch {
        X86_64,
        Aarch64,
    }

    impl LinuxSeccompArch {
        pub const fn audit_arch(self) -> u32 {
            match self {
                Self::X86_64 => AUDIT_ARCH_X86_64,
                Self::Aarch64 => AUDIT_ARCH_AARCH64,
            }
        }

        pub const fn nr_socket(self) -> u32 {
            match self {
                Self::X86_64 => 41,
                Self::Aarch64 => 198,
            }
        }

        pub const fn nr_ptrace(self) -> u32 {
            match self {
                Self::X86_64 => 101,
                Self::Aarch64 => 117,
            }
        }

        pub const fn nr_process_vm_readv(self) -> u32 {
            match self {
                Self::X86_64 => 310,
                Self::Aarch64 => 270,
            }
        }

        pub const fn nr_process_vm_writev(self) -> u32 {
            match self {
                Self::X86_64 => 311,
                Self::Aarch64 => 271,
            }
        }

        pub const fn nr_io_uring_setup(self) -> u32 {
            let _ = self;
            425
        }

        pub const fn nr_io_uring_enter(self) -> u32 {
            let _ = self;
            426
        }

        pub const fn nr_io_uring_register(self) -> u32 {
            let _ = self;
            427
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub struct SeccompSockFilter {
        pub code: u16,
        pub jt: u8,
        pub jf: u8,
        pub k: u32,
    }

    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub struct LinuxLandlockRulesetSpec {
        pub abi_version: u32,
        pub handled_access_fs: u64,
        pub read_only_paths: Vec<PathBuf>,
        pub read_write_paths: Vec<PathBuf>,
    }

    /// Compute ABI-appropriate Landlock handled FS access mask (returns 0 if ABI unsupported).
    pub const fn handled_fs_access_for_abi(abi_version: u32) -> u64 {
        if abi_version == 0 {
            return 0;
        }
        let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi_version >= 2 {
            mask |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi_version >= 3 {
            mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if abi_version >= 5 {
            mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }
        mask
    }

    pub const fn read_only_access_for_abi(abi_version: u32) -> u64 {
        if abi_version == 0 {
            return 0;
        }
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
    }

    /// Build a deterministic seccomp-bpf filter denying x32 ABI syscalls (on x86_64),
    /// ptrace/process_vm_*, io_uring_{setup,enter,register}, and, when
    /// `allow_network == false`, all non-`AF_UNIX` `socket()` families.
    pub fn build_seccomp_socket_ptrace_filter(
        arch: LinuxSeccompArch,
        allow_network: bool,
    ) -> Vec<SeccompSockFilter> {
        let mut prog = Vec::with_capacity(24);
        // 0: load arch
        prog.push(SeccompSockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_OFFSET_ARCH,
        });
        // 1: if arch == expected jump 1 else kill
        prog.push(SeccompSockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: arch.audit_arch(),
        });
        // 2: kill process on wrong ABI arch
        prog.push(SeccompSockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });
        // 3: load syscall nr
        prog.push(SeccompSockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_OFFSET_NR,
        });

        // Reject x32 ABI syscalls (`nr >= 0x4000_0000`) on x86_64 so an untrusted child
        // cannot bypass syscall-number checks via `__X32_SYSCALL_BIT | nr`.
        if arch == LinuxSeccompArch::X86_64 {
            prog.push(SeccompSockFilter {
                code: BPF_JMP_JGE_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            });
            prog.push(SeccompSockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            });
        }

        // Deny ptrace, process_vm_*, and io_uring_{setup,enter,register} with EPERM.
        let deny_nrs = [
            arch.nr_ptrace(),
            arch.nr_process_vm_readv(),
            arch.nr_process_vm_writev(),
            arch.nr_io_uring_setup(),
            arch.nr_io_uring_enter(),
            arch.nr_io_uring_register(),
        ];
        // Layout: for each denied nr -> JEQ -> jump to deny_eperm block;
        // then if !allow_network -> check nr_socket -> load arg0 -> allow if AF_UNIX else EACCES;
        // then ALLOW; then deny_eperm; then deny_eacces.
        let net_block_len: u8 = if allow_network { 0 } else { 4 };
        let total_deny = deny_nrs.len();
        for (idx, nr) in deny_nrs.iter().enumerate() {
            let remaining_checks = (total_deny - 1 - idx) as u8;
            // Jump over remaining checks + net block + ALLOW instruction to reach DENY_EPERM.
            let jt = remaining_checks + net_block_len + 1;
            prog.push(SeccompSockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: *nr,
            });
        }

        if !allow_network {
            // Check if syscall == socket; if not, skip to ALLOW (jf = 3)
            prog.push(SeccompSockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 3,
                k: arch.nr_socket(),
            });
            // Load arg0 (domain)
            prog.push(SeccompSockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_OFFSET_ARG0,
            });
            // If domain == AF_UNIX -> jump to ALLOW (jt = 1), else fall through to DENY_EACCES
            prog.push(SeccompSockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: AF_UNIX,
            });
            // DENY_EACCES for IPv4/IPv6/loopback/raw/netlink sockets
            prog.push(SeccompSockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO | EACCES_ERRNO,
            });
        }

        // ALLOW
        prog.push(SeccompSockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // DENY_EPERM
        prog.push(SeccompSockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EPERM_ERRNO,
        });
        prog
    }

    pub fn linux_kernel_verification_status() -> &'static str {
        if cfg!(target_os = "linux") {
            "LIVE_LINUX_HOST"
        } else {
            "NOT VERIFIED - requires Linux host"
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn ensure_native_lease_budget(lease: &ResourceLease) -> Result<(), ResourceError> {
    lease
        .remaining_execution_budget(crate::resource::unix_time_millis_for_runtime())
        .map(|_| ())
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::resource::ResourceScope;

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        RESOURCE_CONTRACT_SCHEMA_V1, ResourceControlCapabilities, ResourceController,
        ResourceError, ResourceLease, ResourceScope, ResourceUsageSample,
        ensure_native_lease_budget,
    };
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

    #[derive(Debug)]
    struct ActiveScope {
        name: String,
        directory: Arc<File>,
    }

    #[derive(Clone, Debug)]
    pub struct LinuxCgroupV2Controller {
        root: PathBuf,
        root_directory: Arc<File>,
        scopes: Arc<Mutex<HashMap<crate::resource::LeaseId, ActiveScope>>>,
    }

    impl LinuxCgroupV2Controller {
        pub fn try_new(root: impl AsRef<Path>) -> Result<Self, ResourceError> {
            let root = root.as_ref().to_path_buf();
            let root_directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&root)
                .map_err(io_error)?;
            verify_cgroup2(root_directory.as_raw_fd())?;
            for file in [
                "memory.max",
                "memory.current",
                "cpu.max",
                "pids.max",
                "cgroup.procs",
                "cgroup.events",
                "cgroup.subtree_control",
            ] {
                open_control(&root_directory, file, libc::O_RDONLY).map_err(|error| {
                    ResourceError::UnsupportedControl(format!(
                        "cgroup v2 required control {file} is unavailable: {error:?}"
                    ))
                })?;
            }
            Ok(Self {
                root,
                root_directory: Arc::new(root_directory),
                scopes: Arc::new(Mutex::new(HashMap::new())),
            })
        }

        pub fn root(&self) -> &Path {
            &self.root
        }

        pub fn scope_path(&self, lease: &ResourceLease) -> Result<PathBuf, ResourceError> {
            self.scopes
                .lock()
                .get(&lease.lease_id)
                .map(|scope| self.root.join(&scope.name))
                .ok_or(ResourceError::UnknownLease(lease.lease_id))
        }

        pub fn apply_to_process(
            &self,
            lease: &ResourceLease,
            pid: u32,
        ) -> Result<(), ResourceError> {
            let scope = self.scope(lease)?;
            let processes = open_control(&scope.directory, "cgroup.procs", libc::O_WRONLY)?;
            write_file(&processes, pid.to_string().as_bytes())
        }

        fn configure_group(
            &self,
            group: &File,
            lease: &ResourceLease,
        ) -> Result<(), ResourceError> {
            let memory = open_control(group, "memory.max", libc::O_WRONLY)?;
            write_file(
                &memory,
                lease.granted.host_memory_bytes.to_string().as_bytes(),
            )?;
            let processes = open_control(group, "pids.max", libc::O_WRONLY)?;
            write_file(
                &processes,
                lease.granted.process_limit.to_string().as_bytes(),
            )?;
            let quota = u64::from(lease.granted.cpu_threads).saturating_mul(100_000);
            let cpu = open_control(group, "cpu.max", libc::O_WRONLY)?;
            write_file(&cpu, format!("{quota} 100000").as_bytes())
        }

        fn enabled_controllers(&self) -> Option<String> {
            let mut file = open_control(
                &self.root_directory,
                "cgroup.subtree_control",
                libc::O_RDONLY,
            )
            .ok()?;
            let mut enabled = String::new();
            file.read_to_string(&mut enabled).ok()?;
            Some(enabled)
        }

        fn group_for(&self, lease: &ResourceLease) -> PathBuf {
            let id = NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed);
            self.root.join(format!(
                "aegis-{}-{}-{id}",
                std::process::id(),
                lease.lease_id
            ))
        }

        fn scope(&self, lease: &ResourceLease) -> Result<ActiveScope, ResourceError> {
            self.scopes
                .lock()
                .get(&lease.lease_id)
                .map(|scope| ActiveScope {
                    name: scope.name.clone(),
                    directory: Arc::clone(&scope.directory),
                })
                .ok_or(ResourceError::UnknownLease(lease.lease_id))
        }
    }

    impl ResourceController for LinuxCgroupV2Controller {
        fn capabilities(&self) -> ResourceControlCapabilities {
            let enabled = self.enabled_controllers().unwrap_or_default();
            let enabled = |controller: &str| {
                enabled
                    .split_whitespace()
                    .any(|candidate| candidate == controller)
            };
            ResourceControlCapabilities {
                cpu: if enabled("cpu") {
                    crate::resource::EnforcementLevel::KernelEnforced
                } else {
                    crate::resource::EnforcementLevel::Unsupported
                },
                memory: if enabled("memory") {
                    crate::resource::EnforcementLevel::KernelEnforced
                } else {
                    crate::resource::EnforcementLevel::Unsupported
                },
                memory_priority: crate::resource::EnforcementLevel::MeasurementOnly,
                process_count: if enabled("pids") {
                    crate::resource::EnforcementLevel::KernelEnforced
                } else {
                    crate::resource::EnforcementLevel::Unsupported
                },
                thread_count: crate::resource::EnforcementLevel::BestEffort,
                io: crate::resource::EnforcementLevel::MeasurementOnly,
                termination: if open_control(&self.root_directory, "cgroup.kill", libc::O_WRONLY)
                    .is_ok()
                {
                    crate::resource::EnforcementLevel::KernelEnforced
                } else {
                    crate::resource::EnforcementLevel::BestEffort
                },
                backend: "linux-cgroup-v2".to_string(),
            }
        }

        fn sample(&self) -> ResourceUsageSample {
            let memory_limit = read_control(&self.root_directory, "memory.max")
                .as_deref()
                .and_then(parse_memory_limit);
            let memory_current = read_control(&self.root_directory, "memory.current")
                .as_deref()
                .and_then(parse_u64);
            let memory_available = memory_available(memory_limit, memory_current);
            let pressure = read_control(&self.root_directory, "memory.pressure")
                .is_some_and(|value| psi_memory_pressure(&value));
            ResourceUsageSample {
                schema: RESOURCE_CONTRACT_SCHEMA_V1.to_string(),
                sampled_at_ms: now_ms(),
                cpu_threads_active: 0,
                host_memory_bytes: memory_limit,
                host_memory_available_bytes: memory_available,
                queue_depth: 0,
                memory_pressure: pressure,
            }
        }

        fn create_scope(&self, lease: &ResourceLease) -> Result<ResourceScope, ResourceError> {
            ensure_native_lease_budget(lease)?;
            let mut scopes = self.scopes.lock();
            if scopes.contains_key(&lease.lease_id) {
                return Err(ResourceError::UnsupportedControl(
                    "cgroup scope already exists for this lease".to_string(),
                ));
            }
            let capabilities = self.capabilities();
            if capabilities.cpu != crate::resource::EnforcementLevel::KernelEnforced
                || capabilities.memory != crate::resource::EnforcementLevel::KernelEnforced
                || capabilities.process_count != crate::resource::EnforcementLevel::KernelEnforced
            {
                return Err(ResourceError::UnsupportedControl(
                    "cgroup v2 cpu, memory, and pids controllers must be enabled for child scopes"
                        .to_string(),
                ));
            }
            let group = self.group_for(lease);
            let name = group
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| {
                    ResourceError::InvalidRequest("invalid cgroup scope name".to_string())
                })?;
            let name = CString::new(name).map_err(|error| {
                ResourceError::InvalidRequest(format!("invalid cgroup scope name: {error}"))
            })?;
            // SAFETY: `self.root_directory` is an open directory fd and `name` is a NUL-terminated CString.
            if unsafe { libc::mkdirat(self.root_directory.as_raw_fd(), name.as_ptr(), 0o755) } == -1
            {
                return Err(io_error(io::Error::last_os_error()));
            }
            let directory = match open_at(
                self.root_directory.as_raw_fd(),
                &name,
                libc::O_RDONLY | libc::O_DIRECTORY,
            ) {
                Ok(directory) => Arc::new(directory),
                Err(error) => {
                    let _ = remove_group_at(self.root_directory.as_raw_fd(), &name);
                    return Err(io_error(error));
                }
            };
            if let Err(error) = self.configure_group(&directory, lease) {
                drop(directory);
                let _ = remove_group_at(self.root_directory.as_raw_fd(), &name);
                return Err(error);
            }
            scopes.insert(
                lease.lease_id,
                ActiveScope {
                    name: name.to_string_lossy().into_owned(),
                    directory,
                },
            );
            Ok(ResourceScope {
                schema: RESOURCE_CONTRACT_SCHEMA_V1.to_string(),
                lease_id: lease.lease_id,
                backend: "linux-cgroup-v2".to_string(),
                enforcement: self.capabilities(),
            })
        }

        fn apply_to_process(&self, lease: &ResourceLease, pid: u32) -> Result<(), ResourceError> {
            Self::apply_to_process(self, lease, pid)
        }

        fn release_scope(&self, lease: &ResourceLease) -> Result<(), ResourceError> {
            let mut scopes = self.scopes.lock();
            let Some(scope) = scopes.get(&lease.lease_id) else {
                return Ok(());
            };
            if !scope_is_empty(&scope.directory)? {
                return Err(ResourceError::ResourceUnavailable(
                    "cannot release a cgroup scope while it contains processes".to_string(),
                ));
            }
            let name = CString::new(scope.name.as_bytes()).map_err(|error| {
                ResourceError::InvalidRequest(format!("invalid cgroup scope name: {error}"))
            })?;
            remove_group_at(self.root_directory.as_raw_fd(), &name).map_err(io_error)?;
            scopes.remove(&lease.lease_id);
            Ok(())
        }

        fn spawn_in_scope(
            &self,
            lease: &ResourceLease,
            mut command: std::process::Command,
        ) -> Result<std::process::Child, ResourceError> {
            if lease.is_cancelled() {
                return Err(ResourceError::ResourceUnavailable(
                    "untrusted process lease was cancelled".to_string(),
                ));
            }
            ensure_native_lease_budget(lease)?;
            let scope = self.scope(lease)?;
            let processes = open_control(&scope.directory, "cgroup.procs", libc::O_WRONLY)?;
            let descriptor = processes.as_raw_fd();
            let child_lease = lease.clone();
            // SAFETY: The pre_exec hook uses only async-signal-safe syscalls (clock_gettime, write)
            // and pre-allocated values before execve.
            unsafe {
                use std::os::unix::process::CommandExt;
                command.pre_exec(move || {
                    if child_lease.is_cancelled() {
                        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                    }
                    ensure_pre_exec_lease_budget(&child_lease)?;
                    attach_current_process(descriptor)
                });
            }
            command.spawn().map_err(|error| {
                if error.raw_os_error() == Some(libc::ETIMEDOUT) {
                    ResourceError::DeadlineExceeded
                } else {
                    ResourceError::ResourceUnavailable(format!(
                        "cgroup-contained process spawn failed: {error}"
                    ))
                }
            })
        }

        fn scope_is_empty(&self, lease: &ResourceLease) -> Result<bool, ResourceError> {
            let scope = self.scope(lease)?;
            scope_is_empty(&scope.directory)
        }

        fn terminate(&self, lease: &ResourceLease) -> Result<(), ResourceError> {
            let scope = self.scope(lease)?;
            let kill = open_control(&scope.directory, "cgroup.kill", libc::O_WRONLY)?;
            write_file(&kill, b"1")
        }
    }

    fn ensure_pre_exec_lease_budget(lease: &ResourceLease) -> io::Result<()> {
        let Some(deadline) = lease.expires_at_ms else {
            return Ok(());
        };
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let now_ms = (now.tv_sec as u64)
            .saturating_mul(1_000)
            .saturating_add((now.tv_nsec as u64) / 1_000_000);
        if deadline.saturating_sub(now_ms) <= 1 {
            return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
        }
        Ok(())
    }

    fn verify_cgroup2(descriptor: RawFd) -> Result<(), ResourceError> {
        // SAFETY: `libc::statfs` is a plain-old-data C struct valid when zero-initialized,
        // and `descriptor` is an open file descriptor.
        let mut details = unsafe { std::mem::zeroed::<libc::statfs>() };
        if unsafe { libc::fstatfs(descriptor, &mut details) } == -1 {
            return Err(io_error(io::Error::last_os_error()));
        }
        if details.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64 {
            return Err(ResourceError::UnsupportedControl(
                "resource controller root is not a cgroup v2 filesystem".to_string(),
            ));
        }
        Ok(())
    }

    fn open_at(directory: RawFd, name: &CString, flags: libc::c_int) -> io::Result<File> {
        // SAFETY: `directory` is an open directory fd and `name` is a valid CString.
        let descriptor = unsafe {
            libc::openat(
                directory,
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `descriptor` is a newly opened, valid file descriptor owned exclusively here.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    fn open_control(
        directory: &File,
        name: &str,
        flags: libc::c_int,
    ) -> Result<File, ResourceError> {
        let name = CString::new(name).map_err(|error| {
            ResourceError::InvalidRequest(format!("invalid cgroup control name: {error}"))
        })?;
        let file = open_at(directory.as_raw_fd(), &name, flags).map_err(io_error)?;
        verify_cgroup2(file.as_raw_fd())?;
        Ok(file)
    }

    fn write_file(file: &File, bytes: &[u8]) -> Result<(), ResourceError> {
        let mut file = file;
        loop {
            match file.write(bytes) {
                Ok(count) if count == bytes.len() => return Ok(()),
                Ok(_) => return Err(io_error(io::Error::from_raw_os_error(libc::EIO))),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_error(error)),
            }
        }
    }

    fn scope_is_empty(directory: &File) -> Result<bool, ResourceError> {
        let mut events = open_control(directory, "cgroup.events", libc::O_RDONLY).map_err(
            |error| match error {
                ResourceError::UnsupportedControl(reason) => {
                    ResourceError::ResourceUnavailable(reason)
                }
                other => other,
            },
        )?;
        let mut content = String::new();
        events.read_to_string(&mut content).map_err(io_error)?;
        parse_scope_is_empty(&content)
    }

    pub(super) fn parse_scope_is_empty(content: &str) -> Result<bool, ResourceError> {
        let mut populated = None;
        for line in content.lines() {
            let mut fields = line.split_whitespace();
            let Some(key) = fields.next() else {
                continue;
            };
            if key != "populated" {
                continue;
            }
            let value = fields.next();
            if fields.next().is_some() {
                return Err(ResourceError::ResourceUnavailable(
                    "cgroup.events has a malformed population entry".to_string(),
                ));
            }
            if populated.is_some() {
                return Err(ResourceError::ResourceUnavailable(
                    "cgroup.events has duplicate population entries".to_string(),
                ));
            }
            populated = Some(match value.unwrap_or_default() {
                "0" => true,
                "1" => false,
                _ => {
                    return Err(ResourceError::ResourceUnavailable(
                        "cgroup.events has an invalid population value".to_string(),
                    ));
                }
            });
        }
        populated.ok_or_else(|| {
            ResourceError::ResourceUnavailable(
                "cgroup.events does not report process population".to_string(),
            )
        })
    }

    fn remove_group_at(root: RawFd, name: &CString) -> io::Result<()> {
        if unsafe { libc::unlinkat(root, name.as_ptr(), libc::AT_REMOVEDIR) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn attach_current_process(processes_fd: RawFd) -> io::Result<()> {
        loop {
            let written = unsafe { libc::write(processes_fd, b"0".as_ptr().cast(), 1) };
            if written == 1 {
                return Ok(());
            }
            if written == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(if written == -1 {
                io::Error::last_os_error()
            } else {
                io::Error::from_raw_os_error(libc::EIO)
            });
        }
    }

    fn read_control(directory: &File, name: &str) -> Option<String> {
        let mut file = open_control(directory, name, libc::O_RDONLY).ok()?;
        let mut value = String::new();
        file.read_to_string(&mut value).ok()?;
        Some(value)
    }

    pub(super) fn parse_u64(value: &str) -> Option<u64> {
        value.trim().parse().ok()
    }

    pub(super) fn parse_memory_limit(value: &str) -> Option<u64> {
        let value = value.trim();
        if value == "max" {
            return None;
        }
        value.parse().ok()
    }

    pub(super) fn memory_available(limit: Option<u64>, current: Option<u64>) -> Option<u64> {
        limit
            .zip(current)
            .map(|(limit, current)| limit.saturating_sub(current))
    }

    pub(super) fn psi_memory_pressure(value: &str) -> bool {
        // PSI averages are percentages over the last ten seconds. A small
        // amount of "some" stall is normal background activity; require 1%
        // before entering the critical boolean contract, while any non-zero
        // "full" stall indicates that all non-idle work was stalled.
        const SOME_PRESSURE_PERCENT: f64 = 1.0;
        let mut some_avg10 = None;
        let mut full_avg10 = None;
        for line in value.lines() {
            let Some(kind) = line.split_whitespace().next() else {
                continue;
            };
            let avg10 = line.split_whitespace().find_map(|field| {
                field
                    .strip_prefix("avg10=")
                    .and_then(|raw| raw.parse::<f64>().ok())
                    .filter(|value| value.is_finite() && *value >= 0.0)
            });
            match kind {
                "some" => some_avg10 = avg10,
                "full" => full_avg10 = avg10,
                _ => {}
            }
        }
        full_avg10.is_some_and(|value| value > 0.0)
            || some_avg10.is_some_and(|value| value >= SOME_PRESSURE_PERCENT)
    }

    fn io_error(error: std::io::Error) -> ResourceError {
        ResourceError::UnsupportedControl(format!("cgroup operation failed: {error}"))
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Runtime Linux Landlock ABI probe (`landlock_create_ruleset(NULL, 0, VERSION)`).
    /// Never trusts kernel version strings.
    pub fn probe_landlock_abi() -> Option<u32> {
        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        // SAFETY: Valid Landlock ABI version query per Linux kernel UAPI.
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                super::linux_policy::LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi > 0 { Some(abi as u32) } else { None }
    }

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const super::linux_policy::SeccompSockFilter,
    }

    #[repr(C)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }

    /// Runtime probe verifying whether `clone3(CLONE_INTO_CGROUP)` syscall is implemented
    /// by the running Linux kernel (returns `false` on ENOSYS/EPERM).
    pub fn probe_clone3_supported() -> bool {
        const SYS_CLONE3: libc::c_long = 435;
        let args = CloneArgs {
            flags: super::linux_policy::CLONE_INTO_CGROUP,
            pidfd: 0,
            child_tid: 0,
            parent_tid: 0,
            exit_signal: 0,
            stack: 0,
            stack_size: 0,
            tls: 0,
            set_tid: 0,
            set_tid_size: 0,
            cgroup: u64::MAX, // invalid cgroup fd -> EBADF if clone3 exists, ENOSYS if unsupported
        };
        // SAFETY: Passing intentionally invalid cgroup fd probes syscall presence without cloning.
        let rc = unsafe {
            libc::syscall(
                SYS_CLONE3,
                &args as *const CloneArgs,
                std::mem::size_of::<CloneArgs>(),
            )
        };
        if rc == -1 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            errno != libc::ENOSYS && errno != libc::EPERM
        } else {
            false
        }
    }

    /// Pre-allocated, async-signal-safe Linux Landlock + seccomp-bpf configuration
    /// constructed BEFORE `fork()` so `pre_exec` performs zero heap allocations.
    pub struct PreparedLinuxSandbox {
        abi: u32,
        handled_fs: u64,
        handled_net: u64,
        scoped: u64,
        ro_dir_access: u64,
        ro_file_access: u64,
        rw_dir_access: u64,
        rw_file_access: u64,
        ro_paths: Vec<CString>,
        scratch_path: Option<CString>,
        seccomp_filter: Vec<super::linux_policy::SeccompSockFilter>,
    }

    impl PreparedLinuxSandbox {
        pub fn prepare(policy: &super::OsIsolationPolicy) -> io::Result<Self> {
            let abi =
                probe_landlock_abi().ok_or_else(|| io::Error::from_raw_os_error(libc::ENOSYS))?;
            let handled_fs = super::linux_policy::handled_fs_access_for_abi(abi);
            let handled_net = if abi >= 4 && !policy.allow_network {
                super::linux_policy::LANDLOCK_ACCESS_NET_BIND_TCP
                    | super::linux_policy::LANDLOCK_ACCESS_NET_CONNECT_TCP
            } else {
                0
            };
            let scoped = if abi >= 6 {
                super::linux_policy::LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
                    | super::linux_policy::LANDLOCK_SCOPE_SIGNAL
            } else {
                0
            };
            let ro_dir_access = super::linux_policy::read_only_access_for_abi(abi);
            let ro_file_access = super::linux_policy::LANDLOCK_ACCESS_FS_EXECUTE
                | super::linux_policy::LANDLOCK_ACCESS_FS_READ_FILE;
            let mut rw_file_access = super::linux_policy::LANDLOCK_ACCESS_FS_EXECUTE
                | super::linux_policy::LANDLOCK_ACCESS_FS_WRITE_FILE
                | super::linux_policy::LANDLOCK_ACCESS_FS_READ_FILE;
            if abi >= 3 {
                rw_file_access |= super::linux_policy::LANDLOCK_ACCESS_FS_TRUNCATE;
            }
            if abi >= 5 {
                rw_file_access |= super::linux_policy::LANDLOCK_ACCESS_FS_IOCTL_DEV;
            }

            // Canonicalize read-only roots BEFORE fork() so usrmerge symlinks
            // (e.g. `/bin -> /usr/bin`, `/lib -> /usr/lib`) resolve to real dirs.
            let mut ro_paths = Vec::with_capacity(policy.read_only_roots.len());
            for ro_root in &policy.read_only_roots {
                let canon = std::fs::canonicalize(ro_root).unwrap_or_else(|_| ro_root.clone());
                let c = CString::new(canon.as_os_str().as_encoded_bytes())
                    .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
                ro_paths.push(c);
            }
            // Untrusted scratch_dir is NEVER symlink-followed (`O_NOFOLLOW` enforced below).
            let scratch_path = match &policy.scratch_dir {
                Some(scratch) => Some(
                    CString::new(scratch.as_os_str().as_encoded_bytes())
                        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?,
                ),
                None => None,
            };

            #[cfg(target_arch = "x86_64")]
            let arch = super::linux_policy::LinuxSeccompArch::X86_64;
            #[cfg(target_arch = "aarch64")]
            let arch = super::linux_policy::LinuxSeccompArch::Aarch64;
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));

            let seccomp_filter =
                super::linux_policy::build_seccomp_socket_ptrace_filter(arch, policy.allow_network);
            Ok(Self {
                abi,
                handled_fs,
                handled_net,
                scoped,
                ro_dir_access,
                ro_file_access,
                rw_dir_access: handled_fs,
                rw_file_access,
                ro_paths,
                scratch_path,
                seccomp_filter,
            })
        }

        pub const fn abi_version(&self) -> u32 {
            self.abi
        }

        /// Async-signal-safe Landlock + seccomp-bpf enforcement inside `pre_exec`
        /// (zero heap allocations; only raw kernel syscalls).
        pub fn apply_prepared_pre_exec(&self) -> io::Result<()> {
            const SYS_OPENAT2: libc::c_long = 437;
            const RESOLVE_NO_SYMLINKS: u64 = 0x04;
            const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
            const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
            const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
            const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

            let attr = LandlockRulesetAttr {
                handled_access_fs: self.handled_fs,
                handled_access_net: self.handled_net,
                scoped: self.scoped,
            };
            let attr_size = if self.abi >= 6 {
                std::mem::size_of::<LandlockRulesetAttr>()
            } else if self.abi >= 4 {
                std::mem::size_of::<u64>() * 2
            } else {
                std::mem::size_of::<u64>()
            };
            // SAFETY: Valid `LandlockRulesetAttr` pointer and ABI-matched prefix size.
            let ruleset_fd = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    &attr as *const LandlockRulesetAttr,
                    attr_size,
                    0u32,
                )
            };
            if ruleset_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let ruleset_fd = ruleset_fd as RawFd;

            let add_cpath_rule = |path_c: &CString,
                                  dir_access: u64,
                                  file_access: u64,
                                  nofollow: bool|
             -> io::Result<()> {
                let fd = if nofollow {
                    let how = OpenHow {
                        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: RESOLVE_NO_SYMLINKS,
                    };
                    let fd2 = unsafe {
                        libc::syscall(
                            SYS_OPENAT2,
                            libc::AT_FDCWD,
                            path_c.as_ptr(),
                            &how as *const OpenHow,
                            std::mem::size_of::<OpenHow>(),
                        )
                    };
                    if fd2 >= 0 {
                        fd2 as RawFd
                    } else {
                        let err2 = io::Error::last_os_error();
                        if err2.raw_os_error() == Some(libc::ENOSYS) {
                            unsafe {
                                libc::open(
                                    path_c.as_ptr(),
                                    libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                                )
                            }
                        } else {
                            return Err(err2);
                        }
                    }
                } else {
                    unsafe { libc::open(path_c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) }
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(fd, &mut st) } != 0 {
                    let err = io::Error::last_os_error();
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(err);
                }
                let mode_type = st.st_mode & libc::S_IFMT;
                if nofollow {
                    if mode_type == libc::S_IFLNK {
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    if mode_type != libc::S_IFDIR {
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                }
                let allowed_access = if mode_type == libc::S_IFDIR {
                    dir_access
                } else {
                    file_access
                };
                let rule = LandlockPathBeneathAttr {
                    allowed_access,
                    parent_fd: fd,
                };
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        &rule as *const LandlockPathBeneathAttr,
                        0u32,
                    )
                };
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                if rc != 0 { Err(err) } else { Ok(()) }
            };

            for ro_c in &self.ro_paths {
                if let Err(err) =
                    add_cpath_rule(ro_c, self.ro_dir_access, self.ro_file_access, false)
                {
                    unsafe {
                        libc::close(ruleset_fd);
                    }
                    return Err(err);
                }
            }
            if let Some(scratch_c) = &self.scratch_path {
                if let Err(err) =
                    add_cpath_rule(scratch_c, self.rw_dir_access, self.rw_file_access, true)
                {
                    unsafe {
                        libc::close(ruleset_fd);
                    }
                    return Err(err);
                }
            }

            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }
            let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
            let restrict_err = io::Error::last_os_error();
            unsafe {
                libc::close(ruleset_fd);
            }
            if restricted != 0 {
                return Err(restrict_err);
            }

            let prog = SockFprog {
                len: self.seccomp_filter.len() as u16,
                filter: self.seccomp_filter.as_ptr(),
            };
            // SAFETY: Pass all 5 `prctl` arguments (zero-padded) for glibc/musl variadic ABI safety.
            if unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &prog as *const SockFprog,
                    0,
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// Enforce Linux Landlock filesystem ruleset + seccomp-bpf socket/ptrace filter
    /// inside the child process strictly before `execve`.
    pub fn apply_landlock_and_seccomp_pre_exec(
        policy: &super::OsIsolationPolicy,
    ) -> io::Result<()> {
        let prepared = PreparedLinuxSandbox::prepare(policy)?;
        prepared.apply_prepared_pre_exec()
    }

    impl LinuxCgroupV2Controller {
        /// Spawn a child confined in both the cgroup v2 scope and pre-`execve`
        /// Landlock + seccomp-bpf isolation (`PreparedLinuxSandbox` allocates before `fork`).
        pub fn spawn_confined_in_scope(
            &self,
            lease: &ResourceLease,
            mut command: std::process::Command,
            policy: &super::OsIsolationPolicy,
        ) -> Result<std::process::Child, ResourceError> {
            if lease.is_cancelled() {
                return Err(ResourceError::ResourceUnavailable(
                    "untrusted process lease was cancelled".to_string(),
                ));
            }
            ensure_native_lease_budget(lease)?;
            let scope = self.scope(lease)?;
            let processes = open_control(&scope.directory, "cgroup.procs", libc::O_WRONLY)?;
            let descriptor = processes.as_raw_fd();
            let prepared = PreparedLinuxSandbox::prepare(policy).map_err(|err| {
                ResourceError::UnsupportedControl(format!(
                    "SANDBOX_CAPABILITY_MISSING: Linux Landlock/seccomp preparation failed: {err}"
                ))
            })?;
            tracing::debug!(
                landlock_abi = prepared.abi_version(),
                "prepared Linux Landlock + seccomp-bpf containment"
            );
            let child_lease = lease.clone();
            // SAFETY: `prepared.apply_prepared_pre_exec()` and `attach_current_process`
            // perform only async-signal-safe syscalls with zero heap allocations.
            unsafe {
                use std::os::unix::process::CommandExt;
                command.pre_exec(move || {
                    if child_lease.is_cancelled() {
                        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                    }
                    ensure_pre_exec_lease_budget(&child_lease)?;
                    attach_current_process(descriptor)?;
                    prepared.apply_prepared_pre_exec()
                });
            }
            command.spawn().map_err(|error| {
                if error.raw_os_error() == Some(libc::ETIMEDOUT) {
                    ResourceError::DeadlineExceeded
                } else {
                    ResourceError::ResourceUnavailable(format!(
                        "Linux Landlock/seccomp confined spawn failed: {error}"
                    ))
                }
            })
        }
    }

    pub fn probe_os_isolation_linux(
        _scratch_root: &Path,
        policy: &super::OsIsolationPolicy,
    ) -> super::OsIsolationProbeReport {
        let landlock_abi = probe_landlock_abi();
        let clone3_ok = probe_clone3_supported();
        if let Some(abi) = landlock_abi {
            super::OsIsolationProbeReport {
                platform: "linux".to_string(),
                isolation_level: super::IsolationLevel::ProcessTreeConfined,
                tier1_process_tree_confined: true,
                tier2_os_sandbox_available: true,
                mechanism: format!(
                    "linux_landlock_abi{abi}_seccomp_clone3({})",
                    if clone3_ok {
                        "yes"
                    } else {
                        "fallback_pre_exec"
                    }
                ),
                error_code: if policy.require_os_sandbox {
                    Some("OS_SANDBOX_NEGATIVE_CONTROL_REQUIRED".to_string())
                } else {
                    None
                },
                verification_status: "LIVE_LINUX_CAPABILITY_PROBED".to_string(),
                negative_controls: None,
                detail: format!(
                    "Landlock ABI v{abi} and seccomp-bpf available; emit OS_SANDBOX_ENFORCED only after live child negative-control verification"
                ),
            }
        } else {
            super::OsIsolationProbeReport {
                platform: "linux".to_string(),
                isolation_level: super::IsolationLevel::LocalTrustedRunnerOnly,
                tier1_process_tree_confined: false,
                tier2_os_sandbox_available: false,
                mechanism: "linux_landlock_unavailable".to_string(),
                error_code: Some("SANDBOX_CAPABILITY_MISSING".to_string()),
                verification_status: "LIVE_LINUX_CAPABILITY_PROBED".to_string(),
                negative_controls: None,
                detail: "Landlock kernel ABI unavailable; failing closed per ADR-020".to_string(),
            }
        }
    }

    pub use LinuxCgroupV2Controller as Controller;
}

#[cfg(target_os = "linux")]
pub use linux::{
    Controller as LinuxCgroupV2Controller, PreparedLinuxSandbox,
    apply_landlock_and_seccomp_pre_exec,
};

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use crate::resource::{LeaseId, PortableResourceController};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_NO_MORE_FILES, GetLastError,
        HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_FAILED,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
        GetProcessIdOfThread, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_VERY_LOW, OpenProcess, OpenThread,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_TERMINATE, ProcessMemoryPriority, ResumeThread, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, STARTUPINFOW, SetProcessInformation, THREAD_QUERY_LIMITED_INFORMATION,
        THREAD_SUSPEND_RESUME, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    };

    const MAX_CONFINED_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

    unsafe extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
        fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
        fn FreeLibrary(hLibModule: *mut c_void) -> i32;
        fn LocalFree(hMem: *mut c_void) -> *mut c_void;
        fn ReadFile(
            hFile: HANDLE,
            lpBuffer: *mut u8,
            nNumberOfBytesToRead: u32,
            lpNumberOfBytesRead: *mut u32,
            lpOverlapped: *mut c_void,
        ) -> i32;
    }

    #[cfg(test)]
    use windows_sys::Win32::System::Threading::GetProcessInformation;

    #[derive(Debug)]
    pub struct WindowsJobObjectController {
        jobs: Mutex<HashMap<LeaseId, HANDLE>>,
    }

    impl WindowsJobObjectController {
        pub fn new() -> Result<Self, ResourceError> {
            Ok(Self {
                jobs: Mutex::new(HashMap::new()),
            })
        }

        fn create_job(lease: &ResourceLease) -> Result<HANDLE, ResourceError> {
            let handle = unsafe { CreateJobObjectW(null(), null()) };
            if handle.is_null() {
                return Err(ResourceError::UnsupportedControl(format!(
                    "CreateJobObjectW failed: {}",
                    unsafe { GetLastError() }
                )));
            }
            if let Err(error) = Self::configure_limits(handle, lease) {
                unsafe { CloseHandle(handle) };
                return Err(error);
            }
            Ok(handle)
        }

        fn configure_limits(handle: HANDLE, lease: &ResourceLease) -> Result<(), ResourceError> {
            let job_memory_limit =
                usize::try_from(lease.granted.host_memory_bytes).map_err(|_| {
                    ResourceError::UnsupportedControl(
                        "host memory limit does not fit the Windows process width".to_string(),
                    )
                })?;
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_JOB_MEMORY
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            limits.BasicLimitInformation.ActiveProcessLimit = lease.granted.process_limit;
            limits.JobMemoryLimit = job_memory_limit;
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(last_error("SetInformationJobObject"));
            }
            Ok(())
        }

        fn ensure_job(
            jobs: &mut HashMap<LeaseId, HANDLE>,
            lease: &ResourceLease,
        ) -> Result<(HANDLE, bool), ResourceError> {
            if let Some(handle) = jobs.get(&lease.lease_id).copied() {
                return Ok((handle, false));
            }
            let handle = Self::create_job(lease)?;
            jobs.insert(lease.lease_id, handle);
            Ok((handle, true))
        }

        pub fn apply_to_process(
            &self,
            lease: &ResourceLease,
            pid: u32,
        ) -> Result<(), ResourceError> {
            #[cfg(test)]
            {
                self.apply_to_process_with_before_assign(lease, pid, || {})
            }
            #[cfg(not(test))]
            {
                self.apply_to_process_with_before_assign(lease, pid)
            }
        }

        fn apply_to_process_with_before_assign(
            &self,
            lease: &ResourceLease,
            pid: u32,
            #[cfg(test)] before_assign: impl FnOnce(),
        ) -> Result<(), ResourceError> {
            // Keep the registry lock until assignment is complete so release_scope
            // cannot close or recycle this kernel handle during attachment.
            let mut jobs = self.jobs.lock();
            let (handle, created) = Self::ensure_job(&mut jobs, lease)?;
            let process = unsafe {
                OpenProcess(
                    PROCESS_SET_INFORMATION
                        | PROCESS_SET_QUOTA
                        | PROCESS_TERMINATE
                        | PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    pid,
                )
            };
            if process.is_null() {
                if created {
                    if let Some(handle) = jobs.remove(&lease.lease_id) {
                        unsafe { CloseHandle(handle) };
                    }
                }
                return Err(last_error("OpenProcess"));
            }
            #[cfg(test)]
            before_assign();
            let assigned = unsafe { AssignProcessToJobObject(handle, process) };
            let assignment_error = (assigned == 0).then(|| last_error("AssignProcessToJobObject"));
            let priority_result = if assigned != 0 {
                Self::apply_memory_priority(process, lease)
            } else {
                Ok(())
            };
            unsafe { CloseHandle(process) };
            if let Some(error) = assignment_error {
                if created {
                    if let Some(handle) = jobs.remove(&lease.lease_id) {
                        unsafe { CloseHandle(handle) };
                    }
                }
                return Err(error);
            }
            if let Err(error) = priority_result {
                // Process memory priority is an OS reclaim-order hint, not a
                // correctness boundary. Keep the hard Job Object limits even
                // when an older policy, permission, or host configuration
                // declines this optional hint.
                tracing::debug!(
                    lease_id = lease.lease_id,
                    ?error,
                    "Windows memory-priority hint unavailable"
                );
            }
            Ok(())
        }

        fn apply_memory_priority(
            process: HANDLE,
            lease: &ResourceLease,
        ) -> Result<(), ResourceError> {
            if lease.priority != crate::resource::Priority::Background {
                return Ok(());
            }
            let information = MEMORY_PRIORITY_INFORMATION {
                MemoryPriority: MEMORY_PRIORITY_VERY_LOW,
            };
            let ok = unsafe {
                SetProcessInformation(
                    process,
                    ProcessMemoryPriority,
                    (&information as *const MEMORY_PRIORITY_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(last_error("SetProcessInformation(ProcessMemoryPriority)"));
            }
            Ok(())
        }
    }

    impl Drop for WindowsJobObjectController {
        fn drop(&mut self) {
            let jobs = std::mem::take(&mut *self.jobs.lock());
            for handle in jobs.into_values() {
                if !handle.is_null() {
                    unsafe { CloseHandle(handle) };
                }
            }
        }
    }

    // SAFETY: Job handles are thread-safe OS kernel objects; all map access is
    // serialized by `self.jobs: Mutex<...>` and each lease owns an independent job.
    unsafe impl Send for WindowsJobObjectController {}
    // SAFETY: Shared references only access `self.jobs` through `parking_lot::Mutex`.
    unsafe impl Sync for WindowsJobObjectController {}

    impl ResourceController for WindowsJobObjectController {
        fn capabilities(&self) -> ResourceControlCapabilities {
            ResourceControlCapabilities {
                cpu: crate::resource::EnforcementLevel::BestEffort,
                memory: crate::resource::EnforcementLevel::KernelEnforced,
                memory_priority: crate::resource::EnforcementLevel::BestEffort,
                process_count: crate::resource::EnforcementLevel::KernelEnforced,
                thread_count: crate::resource::EnforcementLevel::BestEffort,
                io: crate::resource::EnforcementLevel::MeasurementOnly,
                termination: crate::resource::EnforcementLevel::KernelEnforced,
                backend: "windows-job-object".to_string(),
            }
        }

        fn sample(&self) -> ResourceUsageSample {
            // Job Objects provide enforcement/accounting for attached
            // processes, while host pressure comes from the portable probe.
            // Returning the latter keeps adaptive admission useful on
            // Windows instead of silently treating memory as unknown.
            PortableResourceController.sample()
        }

        fn create_scope(&self, lease: &ResourceLease) -> Result<ResourceScope, ResourceError> {
            ensure_native_lease_budget(lease)?;
            let mut jobs = self.jobs.lock();
            if jobs.contains_key(&lease.lease_id) {
                return Err(ResourceError::UnsupportedControl(
                    "resource scope already exists for lease".to_string(),
                ));
            }
            let handle = Self::create_job(lease)?;
            jobs.insert(lease.lease_id, handle);
            Ok(ResourceScope {
                schema: RESOURCE_CONTRACT_SCHEMA_V1.to_string(),
                lease_id: lease.lease_id,
                backend: "windows-job-object".to_string(),
                enforcement: self.capabilities(),
            })
        }

        fn apply_to_process(&self, lease: &ResourceLease, pid: u32) -> Result<(), ResourceError> {
            Self::apply_to_process(self, lease, pid)
        }

        fn spawn_in_scope(
            &self,
            lease: &ResourceLease,
            mut command: Command,
        ) -> Result<Child, ResourceError> {
            if lease.is_cancelled() {
                return Err(ResourceError::ResourceUnavailable(
                    "untrusted process lease was cancelled".to_string(),
                ));
            }
            ensure_native_lease_budget(lease)?;
            command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
            let mut child = command.spawn().map_err(|error| {
                ResourceError::ResourceUnavailable(format!(
                    "suspended process spawn failed: {error}"
                ))
            })?;
            let attached = (|| {
                // Scope release cannot close or reuse the job handle between
                // assignment and resuming the still-suspended primary thread.
                let jobs = self.jobs.lock();
                let job = jobs
                    .get(&lease.lease_id)
                    .copied()
                    .ok_or(ResourceError::UnknownLease(lease.lease_id))?;
                if unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) } == 0 {
                    return Err(last_error("AssignProcessToJobObject"));
                }
                let thread = suspended_primary_thread(child.id())?;
                if let Err(error) = Self::apply_memory_priority(child.as_raw_handle(), lease) {
                    tracing::debug!(
                        lease_id = lease.lease_id,
                        ?error,
                        "Windows memory-priority hint unavailable"
                    );
                }
                if child
                    .try_wait()
                    .map_err(|error| {
                        ResourceError::ResourceUnavailable(format!(
                            "suspended child wait failed: {error}"
                        ))
                    })?
                    .is_some()
                {
                    return Err(ResourceError::UnsupportedControl(
                        "suspended child exited before resume".to_string(),
                    ));
                }
                if lease.is_cancelled() {
                    return Err(ResourceError::ResourceUnavailable(
                        "untrusted process lease was cancelled before resume".to_string(),
                    ));
                }
                ensure_native_lease_budget(lease)?;
                let previous = unsafe { ResumeThread(thread.as_raw_handle()) };
                if previous == u32::MAX {
                    return Err(last_error("ResumeThread"));
                }
                if previous != 1 {
                    return Err(ResourceError::UnsupportedControl(format!(
                        "primary thread had unexpected suspend count {previous}"
                    )));
                }
                Ok(())
            })();
            match attached {
                Ok(()) => Ok(child),
                Err(error) => Err(reap_failed_spawn(child, error)),
            }
        }

        fn release_scope(&self, lease: &ResourceLease) -> Result<(), ResourceError> {
            let handle = self.jobs.lock().remove(&lease.lease_id);
            if let Some(handle) = handle {
                let ok = unsafe { CloseHandle(handle) };
                if ok == 0 {
                    return Err(last_error("CloseHandle"));
                }
            }
            Ok(())
        }

        fn terminate(&self, lease: &ResourceLease) -> Result<(), ResourceError> {
            let jobs = self.jobs.lock();
            let handle = jobs
                .get(&lease.lease_id)
                .copied()
                .ok_or(ResourceError::UnknownLease(lease.lease_id))?;
            let ok = unsafe { TerminateJobObject(handle, 1) };
            if ok == 0 {
                return Err(last_error("TerminateJobObject"));
            }
            Ok(())
        }

        fn scope_is_empty(&self, lease: &ResourceLease) -> Result<bool, ResourceError> {
            let jobs = self.jobs.lock();
            let handle = jobs
                .get(&lease.lease_id)
                .copied()
                .ok_or(ResourceError::UnknownLease(lease.lease_id))?;
            let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    handle,
                    JobObjectBasicAccountingInformation,
                    (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("QueryInformationJobObject"));
            }
            if accounting.ActiveProcesses != 0 {
                return Ok(false);
            }
            Ok(true)
        }
    }

    fn last_error(operation: &str) -> ResourceError {
        ResourceError::UnsupportedControl(format!("{operation} failed: {}", unsafe {
            GetLastError()
        }))
    }

    fn suspended_primary_thread(pid: u32) -> Result<OwnedHandle, ResourceError> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(last_error("CreateToolhelp32Snapshot"));
        }
        // The successful API transfers this unique handle to the caller.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut found = None;
        let mut available = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        while available != 0 {
            if entry.dwSize < std::mem::size_of::<THREADENTRY32>() as u32 {
                return Err(ResourceError::UnsupportedControl(
                    "incomplete Windows thread snapshot entry".to_string(),
                ));
            }
            if entry.th32OwnerProcessID == pid && found.replace(entry.th32ThreadID).is_some() {
                return Err(ResourceError::UnsupportedControl(
                    "suspended child has more than one thread".to_string(),
                ));
            }
            available = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_NO_MORE_FILES {
            return Err(ResourceError::UnsupportedControl(format!(
                "Windows thread enumeration failed: {error}"
            )));
        }
        let thread_id = found.ok_or_else(|| {
            ResourceError::UnsupportedControl("suspended child thread not found".to_string())
        })?;
        let thread = unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                thread_id,
            )
        };
        if thread.is_null() {
            return Err(last_error("OpenThread"));
        }
        let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
        let owner = unsafe { GetProcessIdOfThread(thread.as_raw_handle()) };
        if owner == 0 {
            return Err(last_error("GetProcessIdOfThread"));
        }
        if owner != pid {
            return Err(ResourceError::UnsupportedControl(
                "suspended child thread ownership changed".to_string(),
            ));
        }
        Ok(thread)
    }

    fn reap_failed_spawn(mut child: Child, primary: ResourceError) -> ResourceError {
        let killed = child.kill();
        // A failed termination must not turn cleanup into an unbounded wait.
        let waited = unsafe { WaitForSingleObject(child.as_raw_handle(), 5_000) };
        if waited == WAIT_OBJECT_0 {
            return match child.wait() {
                Ok(_) => primary,
                Err(error) => ResourceError::ResourceUnavailable(format!(
                    "{primary:?}; failed-spawn reap failed: {error}"
                )),
            };
        }
        let detail = if waited == WAIT_FAILED {
            format!("wait failed: {}", unsafe { GetLastError() })
        } else {
            "termination was not observed within five seconds".to_string()
        };
        ResourceError::ResourceUnavailable(format!(
            "{primary:?}; failed-spawn cleanup unconfirmed ({detail}); kill result: {killed:?}"
        ))
    }

    struct RawHandleGuard(HANDLE);
    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct DynamicLibrary(*mut c_void);
    impl DynamicLibrary {
        fn load(name: &str) -> Result<Self, ResourceError> {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
            if handle.is_null() {
                return Err(ResourceError::UnsupportedControl(format!(
                    "LoadLibraryW({name}) failed: {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(Self(handle))
        }

        fn symbol(&self, name: &str) -> Result<*mut c_void, ResourceError> {
            let mut bytes = Vec::with_capacity(name.len() + 1);
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            let sym = unsafe { GetProcAddress(self.0, bytes.as_ptr()) };
            if sym.is_null() {
                return Err(ResourceError::UnsupportedControl(format!(
                    "GetProcAddress({name}) failed: {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(sym)
        }
    }
    impl Drop for DynamicLibrary {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    #[repr(C)]
    struct TrusteeW {
        multiple_trustee: *mut c_void,
        multiple_trustee_operation: u32,
        trustee_form: u32,
        trustee_type: u32,
        ptstr_name: *mut c_void,
    }

    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: u32,
        grf_inheritance: u32,
        trustee: TrusteeW,
    }

    /// Windows AppContainer profile handle (`ADR-020` Tier-2 isolation).
    /// Grants scoped ACLs ONLY beneath AEGIS's owned scratch root — never mutates
    /// global system or user-profile ACLs.
    pub struct WindowsAppContainerProfile {
        pub profile_name: String,
        sid: *mut c_void,
        _advapi: DynamicLibrary,
        free_sid_fn: unsafe extern "system" fn(*mut c_void) -> *mut c_void,
    }

    // SAFETY: The SID buffer is immutable after creation and freed exclusively on Drop.
    unsafe impl Send for WindowsAppContainerProfile {}
    unsafe impl Sync for WindowsAppContainerProfile {}

    impl Drop for WindowsAppContainerProfile {
        fn drop(&mut self) {
            if !self.sid.is_null() {
                unsafe {
                    (self.free_sid_fn)(self.sid);
                }
                self.sid = null_mut();
            }
        }
    }

    impl WindowsAppContainerProfile {
        pub fn ensure(profile_name: &str) -> Result<Self, ResourceError> {
            let userenv = DynamicLibrary::load("userenv.dll")?;
            let advapi = DynamicLibrary::load("advapi32.dll")?;

            type CreateAppContainerProfileFn = unsafe extern "system" fn(
                *const u16,
                *const u16,
                *const u16,
                *const c_void,
                u32,
                *mut *mut c_void,
            ) -> i32;
            type DeriveAppContainerSidFn =
                unsafe extern "system" fn(*const u16, *mut *mut c_void) -> i32;
            type FreeSidFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

            let create_fn: CreateAppContainerProfileFn =
                unsafe { std::mem::transmute(userenv.symbol("CreateAppContainerProfile")?) };
            let derive_fn: DeriveAppContainerSidFn = unsafe {
                std::mem::transmute(userenv.symbol("DeriveAppContainerSidFromAppContainerName")?)
            };
            let free_sid_fn: FreeSidFn = unsafe { std::mem::transmute(advapi.symbol("FreeSid")?) };

            let name_w = encode_wide_nul_str(profile_name);
            let display_w = encode_wide_nul_str("AEGIS Cognition Sandbox");
            let desc_w = encode_wide_nul_str("AEGIS zero-network AppContainer verification cell");
            let mut sid: *mut c_void = null_mut();
            let hr = unsafe {
                create_fn(
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    desc_w.as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };
            const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;
            if hr < 0 {
                if hr == HRESULT_ALREADY_EXISTS {
                    let hr2 = unsafe { derive_fn(name_w.as_ptr(), &mut sid) };
                    if hr2 < 0 || sid.is_null() {
                        return Err(ResourceError::UnsupportedControl(format!(
                            "DeriveAppContainerSidFromAppContainerName failed: HRESULT 0x{:08x}",
                            hr2 as u32
                        )));
                    }
                } else {
                    return Err(ResourceError::UnsupportedControl(format!(
                        "CreateAppContainerProfile failed: HRESULT 0x{:08x}",
                        hr as u32
                    )));
                }
            }
            if sid.is_null() {
                return Err(ResourceError::UnsupportedControl(
                    "AppContainer SID allocation returned null".to_string(),
                ));
            }
            Ok(Self {
                profile_name: profile_name.to_string(),
                sid,
                _advapi: advapi,
                free_sid_fn,
            })
        }

        pub fn sid_ptr(&self) -> *mut c_void {
            self.sid
        }

        /// Grant RWX access strictly on `scratch_dir`, holding an open non-reparse
        /// directory handle (`READ_CONTROL | WRITE_DAC`, no `FILE_SHARE_DELETE`) across
        /// canonical verification and handle-based `GetSecurityInfo`/`SetSecurityInfo`
        /// (eliminating the path-based reparse-point TOCTOU window).
        pub fn grant_scoped_scratch_acl(
            &self,
            scratch_dir: &Path,
            owned_scratch_root: &Path,
        ) -> Result<(), ResourceError> {
            const READ_CONTROL: u32 = 0x0002_0000;
            const WRITE_DAC: u32 = 0x0004_0000;

            let (_root_guard, root_canon) =
                open_verified_non_reparse_dir(owned_scratch_root, 0, true)?;
            let (dir_guard, dir_canon) =
                open_verified_non_reparse_dir(scratch_dir, READ_CONTROL | WRITE_DAC, false)?;
            let mut root_prefix = root_canon.clone();
            if !root_prefix.ends_with('\\') {
                root_prefix.push('\\');
            }
            if dir_canon != root_canon && !dir_canon.starts_with(&root_prefix) {
                return Err(ResourceError::UnsupportedControl(
                    "refusing AppContainer ACL mutation outside owned scratch root".to_string(),
                ));
            }
            validate_safe_appcontainer_scratch_canonical(&dir_canon, false)?;
            validate_safe_appcontainer_scratch_canonical(&root_canon, true)?;
            self.apply_scratch_dacl_handle(dir_guard.0)
        }

        /// Strict `.local/tmp/`-only AppContainer scratch ACL grant for runtime callers
        /// (`ADR-020`): resolves the owning `.local/tmp` ancestor of `scratch_dir` and
        /// refuses any path not strictly beneath `.local/tmp/` (rejecting `~/.local/bin`,
        /// `~/.local/share`, etc.).
        pub fn grant_local_scratch_acl(&self, scratch_dir: &Path) -> Result<(), ResourceError> {
            let local_tmp_root = find_aegis_local_tmp_ancestor(scratch_dir).ok_or_else(|| {
                ResourceError::UnsupportedControl(
                    "OS_SANDBOX_SCRATCH_OUTSIDE_LOCAL_ROOT: refusing AppContainer ACL mutation outside AEGIS .local/tmp/ scratch root"
                        .to_string(),
                )
            })?;
            let local_canon = verify_non_reparse_dir_canonical(&local_tmp_root)?;
            let dir_canon = verify_non_reparse_dir_canonical(scratch_dir)?;
            let mut local_prefix = local_canon.clone();
            if !local_prefix.ends_with('\\') {
                local_prefix.push('\\');
            }
            if !dir_canon.starts_with(&local_prefix) {
                return Err(ResourceError::UnsupportedControl(
                    "OS_SANDBOX_SCRATCH_OUTSIDE_LOCAL_ROOT: scratch directory must be strictly beneath .local/tmp/"
                        .to_string(),
                ));
            }
            self.grant_scoped_scratch_acl(scratch_dir, &local_tmp_root)
        }

        fn apply_scratch_dacl_handle(&self, dir_handle: HANDLE) -> Result<(), ResourceError> {
            type GetSecurityInfoFn = unsafe extern "system" fn(
                HANDLE,
                u32,
                u32,
                *mut *mut c_void,
                *mut *mut c_void,
                *mut *mut c_void,
                *mut *mut c_void,
                *mut *mut c_void,
            ) -> u32;
            type SetEntriesInAclWFn = unsafe extern "system" fn(
                u32,
                *const ExplicitAccessW,
                *mut c_void,
                *mut *mut c_void,
            ) -> u32;
            type SetSecurityInfoFn = unsafe extern "system" fn(
                HANDLE,
                u32,
                u32,
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> u32;

            let get_sec: GetSecurityInfoFn =
                unsafe { std::mem::transmute(self._advapi.symbol("GetSecurityInfo")?) };
            let set_entries: SetEntriesInAclWFn =
                unsafe { std::mem::transmute(self._advapi.symbol("SetEntriesInAclW")?) };
            let set_sec: SetSecurityInfoFn =
                unsafe { std::mem::transmute(self._advapi.symbol("SetSecurityInfo")?) };

            const SE_FILE_OBJECT: u32 = 1;
            const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
            const GRANT_ACCESS: u32 = 1;
            const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 0x3;
            const TRUSTEE_IS_SID: u32 = 0;
            const TRUSTEE_IS_UNKNOWN: u32 = 0;
            const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

            let mut old_dacl: *mut c_void = null_mut();
            let mut sec_desc: *mut c_void = null_mut();
            let rc_get = unsafe {
                get_sec(
                    dir_handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut old_dacl,
                    null_mut(),
                    &mut sec_desc,
                )
            };
            if rc_get != 0 {
                return Err(ResourceError::UnsupportedControl(format!(
                    "GetSecurityInfo failed: {rc_get}"
                )));
            }
            struct LocalMemGuard(*mut c_void);
            impl Drop for LocalMemGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            LocalFree(self.0);
                        }
                    }
                }
            }
            let _sd_guard = LocalMemGuard(sec_desc);

            let ea = ExplicitAccessW {
                grf_access_permissions: FILE_ALL_ACCESS,
                grf_access_mode: GRANT_ACCESS,
                grf_inheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                trustee: TrusteeW {
                    multiple_trustee: null_mut(),
                    multiple_trustee_operation: 0,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_UNKNOWN,
                    ptstr_name: self.sid,
                },
            };
            let mut new_dacl: *mut c_void = null_mut();
            let rc_acl = unsafe { set_entries(1, &ea, old_dacl, &mut new_dacl) };
            if rc_acl != 0 {
                return Err(ResourceError::UnsupportedControl(format!(
                    "SetEntriesInAclW failed: {rc_acl}"
                )));
            }
            let _acl_guard = LocalMemGuard(new_dacl);

            let rc_set = unsafe {
                set_sec(
                    dir_handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    new_dacl,
                    null_mut(),
                )
            };
            if rc_set != 0 {
                return Err(ResourceError::UnsupportedControl(format!(
                    "SetSecurityInfo failed: {rc_set}"
                )));
            }
            Ok(())
        }
    }

    fn encode_wide_nul_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn encode_wide_nul_os(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn find_aegis_local_tmp_ancestor(path: &Path) -> Option<PathBuf> {
        let mut cur = path;
        let mut child_name: Option<&str> = None;
        loop {
            let cur_name = cur.file_name().and_then(|n| n.to_str());
            if cur_name.is_some_and(|n| n.eq_ignore_ascii_case(".local")) {
                if child_name.is_some_and(|c| c.eq_ignore_ascii_case("tmp")) {
                    return Some(cur.join("tmp"));
                }
                // Innermost `.local` ancestor is NOT `.local/tmp` (e.g. `~/.local/bin`): refuse.
                return None;
            }
            child_name = cur_name;
            cur = cur.parent()?;
        }
    }

    fn validate_safe_appcontainer_scratch_canonical(
        canonical_lower: &str,
        allow_root_itself: bool,
    ) -> Result<(), ResourceError> {
        let lower = canonical_lower.trim_end_matches('\\').to_ascii_lowercase();
        let stripped = lower.strip_prefix("\\\\?\\").unwrap_or(&lower);
        // Reject drive roots (e.g. `c:`) or trivially short paths.
        if stripped.len() <= 3 {
            return Err(ResourceError::UnsupportedControl(
                "refusing AppContainer ACL mutation on drive root or protected system path"
                    .to_string(),
            ));
        }
        let segments: Vec<&str> = stripped.split('\\').filter(|seg| !seg.is_empty()).collect();
        // Segment 0 is drive (`c:`). Segment 1 is top-level directory on volume.
        if segments.len() < 3 {
            return Err(ResourceError::UnsupportedControl(
                "refusing AppContainer ACL mutation on top-level volume directory".to_string(),
            ));
        }
        let top_dir = segments[1];
        if matches!(
            top_dir,
            "windows"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "system volume information"
                | "$recycle.bin"
                | "recovery"
                | "boot"
        ) {
            return Err(ResourceError::UnsupportedControl(
                "refusing AppContainer ACL mutation inside protected Windows system directory"
                    .to_string(),
            ));
        }
        // Reject any `.local` segment whose immediate child is not `tmp` (e.g. `~/.local/bin`,
        // `~/.local/share`, `~/.local/lib`, or `.local` itself).
        if let Some(last_local_idx) = segments.iter().rposition(|seg| *seg == ".local") {
            let next_is_tmp = segments.get(last_local_idx + 1).copied() == Some("tmp");
            if !next_is_tmp {
                return Err(ResourceError::UnsupportedControl(
                    "OS_SANDBOX_SCRATCH_OUTSIDE_LOCAL_ROOT: refusing AppContainer ACL mutation under non-tmp .local directory"
                        .to_string(),
                ));
            }
        }
        // Only permit scoped scratch ACL grants inside an AEGIS `.local\tmp\...` subtree
        // OR strictly beneath the OS temp directory.
        let local_tmp_pos = segments
            .windows(2)
            .rposition(|pair| pair[0] == ".local" && pair[1] == "tmp");
        let under_aegis_local_tmp = match local_tmp_pos {
            Some(idx) if allow_root_itself => idx + 2 <= segments.len(),
            Some(idx) => idx + 2 < segments.len(),
            None => false,
        };
        let under_os_temp = verify_non_reparse_dir_canonical(&std::env::temp_dir())
            .ok()
            .is_some_and(|temp_canon| {
                let mut temp_prefix = temp_canon.trim_end_matches('\\').to_ascii_lowercase();
                temp_prefix.push('\\');
                lower.starts_with(&temp_prefix)
            });
        if !under_aegis_local_tmp && !under_os_temp {
            return Err(ResourceError::UnsupportedControl(
                "OS_SANDBOX_SCRATCH_OUTSIDE_LOCAL_ROOT: refusing AppContainer ACL mutation outside AEGIS .local/tmp/ or isolated OS temp scratch root"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn is_ntstatus_crash(exit_code: i32) -> bool {
        (exit_code as u32) >= 0xC000_0000
    }

    /// Distinguish immediate kernel socket refusal (`curl` exit code 7 `CURLE_COULDNT_CONNECT`
    /// without timeout) from unconfined connect timeouts (`exit_code == 28`) or process crashes.
    fn is_curl_kernel_connect_denied(
        exit_code: i32,
        timed_out: bool,
        stderr: &[u8],
        elapsed: Duration,
    ) -> bool {
        if timed_out || is_ntstatus_crash(exit_code) {
            return false;
        }
        // `curl` exit code 28 is CURLE_OPERATION_TIMEDOUT (occurs even on unconfined hosts against
        // TEST-NET-2 198.51.100.1!). Kernel AppContainer denial returns exit code 7 immediately.
        if exit_code != 7 {
            return false;
        }
        let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
        if err_lower.contains("timed out") || err_lower.contains("timeout") {
            return false;
        }
        elapsed < Duration::from_millis(1_500)
    }

    fn open_verified_non_reparse_dir(
        path: &Path,
        desired_access: u32,
        allow_delete_share: bool,
    ) -> Result<(RawHandleGuard, String), ResourceError> {
        let wide = encode_wide_nul_os(path.as_os_str());
        let share_mode = if allow_delete_share {
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        };
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                share_mode,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(last_error("CreateFileW(dir_verify)"));
        }
        let guard = RawHandleGuard(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(guard.0, &mut info) } == 0 {
            return Err(last_error("GetFileInformationByHandle"));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ResourceError::UnsupportedControl(
                "scratch directory must not be a symlink or junction".to_string(),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(ResourceError::InvalidRequest(
                "scratch path is not a directory".to_string(),
            ));
        }
        let needed =
            unsafe { GetFinalPathNameByHandleW(guard.0, null_mut(), 0, FILE_NAME_NORMALIZED) };
        if needed == 0 {
            return Err(last_error("GetFinalPathNameByHandleW"));
        }
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe {
            GetFinalPathNameByHandleW(
                guard.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if written == 0 || (written as usize) >= buf.len() {
            return Err(last_error("GetFinalPathNameByHandleW"));
        }
        Ok((
            guard,
            String::from_utf16_lossy(&buf[..written as usize]).to_lowercase(),
        ))
    }

    fn verify_non_reparse_dir_canonical(path: &Path) -> Result<String, ResourceError> {
        let (_guard, canonical) = open_verified_non_reparse_dir(path, 0, true)?;
        Ok(canonical)
    }

    fn quote_windows_arg(arg: &OsStr) -> String {
        let s = arg.to_string_lossy();
        let needs_quotes = s.is_empty() || s.chars().any(|c| matches!(c, ' ' | '\t' | '"'));
        if !needs_quotes {
            return s.into_owned();
        }
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in s.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    fn build_windows_cmdline(program: &OsStr, args: &[&OsStr]) -> Vec<u16> {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(quote_windows_arg(program));
        for arg in args {
            parts.push(quote_windows_arg(arg));
        }
        encode_wide_nul_str(&parts.join(" "))
    }

    fn build_windows_env_block(env: &[(OsString, OsString)]) -> Vec<u16> {
        let mut dedup: std::collections::BTreeMap<String, (OsString, OsString)> =
            std::collections::BTreeMap::new();
        for (k, v) in env {
            dedup.insert(
                k.to_string_lossy().to_ascii_uppercase(),
                (k.clone(), v.clone()),
            );
        }
        let mut block: Vec<u16> = Vec::new();
        for (_, (k, v)) in dedup {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    fn drain_win32_pipe(
        pipe: &mut Option<RawHandleGuard>,
        buf: &mut Vec<u8>,
        total: &mut usize,
    ) -> Result<bool, ResourceError> {
        let Some(guard) = pipe else {
            return Ok(false);
        };
        let mut available: u32 = 0;
        let peek_ok = unsafe {
            PeekNamedPipe(
                guard.0,
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        };
        if peek_ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                *pipe = None;
                return Ok(true);
            }
            return Err(ResourceError::ResourceUnavailable(format!(
                "PeekNamedPipe failed: {err}"
            )));
        }
        if available == 0 {
            return Ok(false);
        }
        let mut tmp = [0u8; 16 * 1024];
        let to_read = (available as usize).min(tmp.len()) as u32;
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                guard.0,
                tmp.as_mut_ptr(),
                to_read,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                *pipe = None;
                return Ok(true);
            }
            return Err(ResourceError::ResourceUnavailable(format!(
                "ReadFile(pipe) failed: {err}"
            )));
        }
        if read_bytes == 0 {
            *pipe = None;
            return Ok(true);
        }
        let n = read_bytes as usize;
        if n > MAX_CONFINED_OUTPUT_BYTES.saturating_sub(*total) {
            return Err(ResourceError::ResourceExhausted);
        }
        buf.extend_from_slice(&tmp[..n]);
        *total += n;
        Ok(true)
    }

    impl WindowsJobObjectController {
        /// Atomic pre-spawn `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT`,
        /// `PROC_THREAD_ATTRIBUTE_JOB_LIST`, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`,
        /// and optional `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (Windows AppContainer).
        ///
        /// Eliminates any post-spawn assignment window and strictly limits inherited
        /// handles to `(NUL stdin, stdout write pipe, stderr write pipe)`.
        #[allow(clippy::too_many_arguments)]
        pub fn spawn_confined_in_scope(
            &self,
            lease: &ResourceLease,
            program: &OsStr,
            args: &[&OsStr],
            cwd: Option<&Path>,
            env: Option<&[(OsString, OsString)]>,
            appcontainer: Option<&WindowsAppContainerProfile>,
            timeout: Duration,
        ) -> Result<ConfinedProcessOutput, ResourceError> {
            if lease.is_cancelled() {
                return Err(ResourceError::ResourceUnavailable(
                    "untrusted process lease was cancelled".to_string(),
                ));
            }
            ensure_native_lease_budget(lease)?;

            let sa_no_inherit = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: null_mut(),
                bInheritHandle: 0,
            };
            let sa_inherit = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: null_mut(),
                bInheritHandle: 1,
            };

            let mut h_stdout_read: HANDLE = null_mut();
            let mut h_stdout_write: HANDLE = null_mut();
            let mut h_stderr_read: HANDLE = null_mut();
            let mut h_stderr_write: HANDLE = null_mut();

            if unsafe { CreatePipe(&mut h_stdout_read, &mut h_stdout_write, &sa_no_inherit, 0) }
                == 0
            {
                return Err(last_error("CreatePipe(stdout)"));
            }
            let stdout_read_guard = RawHandleGuard(h_stdout_read);
            let stdout_write_guard = RawHandleGuard(h_stdout_write);
            if unsafe {
                SetHandleInformation(
                    stdout_write_guard.0,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                )
            } == 0
            {
                return Err(last_error("SetHandleInformation(stdout)"));
            }

            if unsafe { CreatePipe(&mut h_stderr_read, &mut h_stderr_write, &sa_no_inherit, 0) }
                == 0
            {
                return Err(last_error("CreatePipe(stderr)"));
            }
            let stderr_read_guard = RawHandleGuard(h_stderr_read);
            let stderr_write_guard = RawHandleGuard(h_stderr_write);
            if unsafe {
                SetHandleInformation(
                    stderr_write_guard.0,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                )
            } == 0
            {
                return Err(last_error("SetHandleInformation(stderr)"));
            }

            let nul_w = encode_wide_nul_str("NUL");
            let h_stdin_child = unsafe {
                CreateFileW(
                    nul_w.as_ptr(),
                    FILE_GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &sa_inherit,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            if h_stdin_child == INVALID_HANDLE_VALUE || h_stdin_child.is_null() {
                return Err(last_error("CreateFileW(NUL)"));
            }
            let stdin_guard = RawHandleGuard(h_stdin_child);

            let attr_count: u32 = if appcontainer.is_some() { 3 } else { 2 };
            let mut attr_size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut attr_size);
            }
            if attr_size == 0 {
                return Err(last_error("InitializeProcThreadAttributeList(size)"));
            }
            let mut attr_buf = vec![0u8; attr_size];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if unsafe {
                InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size)
            } == 0
            {
                return Err(last_error("InitializeProcThreadAttributeList(init)"));
            }
            struct AttrListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
            impl Drop for AttrListGuard {
                fn drop(&mut self) {
                    unsafe {
                        DeleteProcThreadAttributeList(self.0);
                    }
                }
            }
            let _attr_guard = AttrListGuard(attr_list);

            let mut handle_list = [stdin_guard.0, stdout_write_guard.0, stderr_write_guard.0];
            if unsafe {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handle_list.as_mut_ptr().cast(),
                    std::mem::size_of_val(&handle_list),
                    null_mut(),
                    null_mut(),
                )
            } == 0
            {
                return Err(last_error("UpdateProcThreadAttribute(HANDLE_LIST)"));
            }

            let mut sec_caps = SECURITY_CAPABILITIES {
                AppContainerSid: appcontainer
                    .map_or(null_mut(), WindowsAppContainerProfile::sid_ptr),
                Capabilities: null_mut(),
                CapabilityCount: 0,
                Reserved: 0,
            };
            if appcontainer.is_some()
                && unsafe {
                    UpdateProcThreadAttribute(
                        attr_list,
                        0,
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                        (&mut sec_caps as *mut SECURITY_CAPABILITIES).cast(),
                        std::mem::size_of::<SECURITY_CAPABILITIES>(),
                        null_mut(),
                        null_mut(),
                    )
                } == 0
            {
                return Err(last_error(
                    "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
                ));
            }

            let mut cmdline_w = build_windows_cmdline(program, args);
            let app_w = encode_wide_nul_os(program);
            let cwd_w = cwd.map(|p| encode_wide_nul_os(p.as_os_str()));
            let env_w = env.map(build_windows_env_block);

            let si_ex = STARTUPINFOEXW {
                StartupInfo: STARTUPINFOW {
                    cb: std::mem::size_of::<STARTUPINFOEXW>() as u32,
                    dwFlags: STARTF_USESTDHANDLES,
                    hStdInput: stdin_guard.0,
                    hStdOutput: stdout_write_guard.0,
                    hStdError: stderr_write_guard.0,
                    ..unsafe { std::mem::zeroed() }
                },
                lpAttributeList: attr_list,
            };
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let flags =
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

            // Hold jobs mutex across CreateProcessW so the Job handle cannot be closed
            // concurrently during atomic pre-spawn assignment.
            let create_result: Result<(), (u32, String)> = {
                let jobs = self.jobs.lock();
                let job = jobs
                    .get(&lease.lease_id)
                    .copied()
                    .ok_or(ResourceError::UnknownLease(lease.lease_id))?;
                let mut job_list = [job];
                if unsafe {
                    UpdateProcThreadAttribute(
                        attr_list,
                        0,
                        PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                        job_list.as_mut_ptr().cast(),
                        std::mem::size_of_val(&job_list),
                        null_mut(),
                        null_mut(),
                    )
                } == 0
                {
                    return Err(last_error("UpdateProcThreadAttribute(JOB_LIST)"));
                }
                let ok = unsafe {
                    CreateProcessW(
                        app_w.as_ptr(),
                        cmdline_w.as_mut_ptr(),
                        null(),
                        null(),
                        1,
                        flags,
                        env_w.as_ref().map_or(null(), |b| b.as_ptr().cast()),
                        cwd_w.as_ref().map_or(null(), |c| c.as_ptr()),
                        &si_ex.StartupInfo,
                        &mut pi,
                    )
                };
                if ok == 0 {
                    let err_code = unsafe { GetLastError() };
                    Err((
                        err_code,
                        format!("CreateProcessW(atomic_pre_spawn) failed: {err_code}"),
                    ))
                } else {
                    Ok(())
                }
            };

            if let Err((err_code, msg)) = create_result {
                if appcontainer.is_some() && err_code == ERROR_ACCESS_DENIED {
                    return Err(ResourceError::UnsupportedControl(format!(
                        "OS_SANDBOX_RUNTIME_ACL_MISSING: {msg}"
                    )));
                }
                return Err(ResourceError::UnsupportedControl(msg));
            }

            let proc_guard = RawHandleGuard(pi.hProcess);
            let _thread_guard = RawHandleGuard(pi.hThread);
            // Parent must drop write ends of pipes immediately so EOF is observed on child exit.
            drop(stdin_guard);
            drop(stdout_write_guard);
            drop(stderr_write_guard);

            let mut stdout_pipe = Some(stdout_read_guard);
            let mut stderr_pipe = Some(stderr_read_guard);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut total_bytes = 0usize;
            let started = Instant::now();
            let mut timed_out = false;
            let mut exited = false;
            let mut cleanup_started: Option<Instant> = None;

            let mut loop_err: Option<ResourceError> = None;

            loop {
                if !exited {
                    let wait = unsafe { WaitForSingleObject(proc_guard.0, 0) };
                    if wait == WAIT_OBJECT_0 {
                        exited = true;
                    }
                }
                let progressed_out =
                    match drain_win32_pipe(&mut stdout_pipe, &mut stdout, &mut total_bytes) {
                        Ok(progressed) => progressed,
                        Err(err) => {
                            loop_err = Some(err);
                            break;
                        }
                    };
                let progressed_err =
                    match drain_win32_pipe(&mut stderr_pipe, &mut stderr, &mut total_bytes) {
                        Ok(progressed) => progressed,
                        Err(err) => {
                            loop_err = Some(err);
                            break;
                        }
                    };

                if !exited && lease.is_cancelled() {
                    loop_err = Some(ResourceError::ResourceUnavailable(
                        "untrusted process lease was cancelled".to_string(),
                    ));
                    break;
                }
                if !exited {
                    if let Err(err) = ensure_native_lease_budget(lease) {
                        loop_err = Some(err);
                        break;
                    }
                }

                if cleanup_started.is_none() && !exited && started.elapsed() >= timeout {
                    timed_out = true;
                    cleanup_started = Some(Instant::now());
                    let _ = self.terminate(lease);
                    unsafe {
                        TerminateProcess(proc_guard.0, 1);
                    }
                }
                if exited && stdout_pipe.is_none() && stderr_pipe.is_none() {
                    break;
                }
                if let Some(cs) = cleanup_started {
                    if cs.elapsed() >= Duration::from_secs(5) {
                        break;
                    }
                }
                if progressed_out || progressed_err {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }

            if let Some(err) = loop_err {
                if !exited {
                    let _ = self.terminate(lease);
                    unsafe {
                        TerminateProcess(proc_guard.0, 1);
                        WaitForSingleObject(proc_guard.0, 2_000);
                    }
                }
                return Err(err);
            }

            let mut raw_exit: u32 = 1;
            if exited {
                unsafe {
                    GetExitCodeProcess(proc_guard.0, &mut raw_exit);
                }
            } else {
                let _ = self.terminate(lease);
                unsafe {
                    TerminateProcess(proc_guard.0, 1);
                    WaitForSingleObject(proc_guard.0, 2_000);
                }
            }

            Ok(ConfinedProcessOutput {
                exit_code: raw_exit as i32,
                stdout,
                stderr,
                timed_out,
                // Caller promotes to OsSandboxEnforced only after live negative controls pass;
                // atomic pre-spawn starts at ProcessTreeConfined until verified.
                isolation_level: IsolationLevel::ProcessTreeConfined,
                mechanism: if appcontainer.is_some() {
                    "windows_pre_spawn_job_handle_list_appcontainer".to_string()
                } else {
                    "windows_pre_spawn_job_handle_list".to_string()
                },
                job_list_enforced: true,
                handle_list_enforced: true,
                appcontainer_enforced: appcontainer.is_some(),
            })
        }
    }

    fn make_probe_lease(policy: &OsIsolationPolicy) -> Result<ResourceLease, ResourceError> {
        let profile = crate::resource::HardwareProfile::probe();
        let mut admission = crate::resource::AdmissionController::from_hardware(&profile);
        let cap = admission.capacity();
        let mem_budget = policy.memory_limit_bytes.clamp(
            64 * 1024 * 1024,
            cap.host_memory_bytes.max(64 * 1024 * 1024),
        );
        let proc_budget = policy
            .active_process_limit
            .clamp(2, cap.process_limit.max(2))
            .min(cap.process_limit.max(1));
        let mut request = crate::resource::ResourceRequest::minimal(
            u128::from(PROBE_SEQ.fetch_add(1, Ordering::Relaxed)),
            crate::resource::WorkKind::NativeTask,
        );
        request.host_memory.bytes = mem_budget;
        request.process_limit = Some(proc_budget);
        match admission.admit(request, 1) {
            crate::resource::AdmissionDecision::Admitted(lease) => Ok(lease),
            other => Err(ResourceError::ResourceUnavailable(format!(
                "probe lease admission failed: {other:?}"
            ))),
        }
    }

    /// Execute live Windows Tier-1 (pre-spawn Job+HandleList) and Tier-2 (AppContainer
    /// zero-network + scoped `.local/` scratch ACL + executable negative-control probes).
    pub fn probe_windows_os_isolation(
        scratch_root: &Path,
        target_executable: Option<&Path>,
        policy: &OsIsolationPolicy,
    ) -> OsIsolationProbeReport {
        if let Err(err) = std::fs::create_dir_all(scratch_root) {
            return OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
                tier1_process_tree_confined: false,
                tier2_os_sandbox_available: false,
                mechanism: "windows_probe_init_failed".to_string(),
                error_code: Some("OS_SANDBOX_SCRATCH_UNAVAILABLE".to_string()),
                verification_status: "LIVE_WINDOWS_PROBE_FAILED".to_string(),
                negative_controls: None,
                detail: format!("failed to prepare scratch root: {err}"),
            };
        }

        let probe_dir_name = format!(
            "aegis-iso-probe-{}-{}",
            std::process::id(),
            PROBE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let probe_dir = scratch_root.join(probe_dir_name);
        let scratch_dir = probe_dir.join("scratch");
        let outside_dir = probe_dir.join("outside");
        if let Err(err) = std::fs::create_dir_all(&scratch_dir)
            .and_then(|_| std::fs::create_dir_all(&outside_dir))
        {
            return OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
                tier1_process_tree_confined: false,
                tier2_os_sandbox_available: false,
                mechanism: "windows_probe_init_failed".to_string(),
                error_code: Some("OS_SANDBOX_SCRATCH_UNAVAILABLE".to_string()),
                verification_status: "LIVE_WINDOWS_PROBE_FAILED".to_string(),
                negative_controls: None,
                detail: format!("failed to create probe dirs: {err}"),
            };
        }
        struct TempProbeCleanup(PathBuf);
        impl Drop for TempProbeCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = TempProbeCleanup(probe_dir.clone());

        let canary_secret = "AEGIS_OUTSIDE_SECRET_CANARY_9F3C";
        let outside_canary = outside_dir.join("secret_canary.txt");
        let _ = std::fs::write(&outside_canary, canary_secret);

        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        let cmd_exe = system_root.join("System32\\cmd.exe");
        let curl_exe = system_root.join("System32\\curl.exe");

        // 1. Verify Tier-1 (atomic pre-spawn Job Object + Handle List).
        let tier1_res = (|| -> Result<bool, ResourceError> {
            let lease = make_probe_lease(policy)?;
            let controller = WindowsJobObjectController::new()?;
            controller.create_scope(&lease)?;
            let out = controller.spawn_confined_in_scope(
                &lease,
                cmd_exe.as_os_str(),
                &[
                    OsStr::new("/D"),
                    OsStr::new("/C"),
                    OsStr::new("echo TIER1_OK"),
                ],
                Some(&scratch_dir),
                None,
                None,
                Duration::from_secs(5),
            );
            let _ = controller.release_scope(&lease);
            let out = out?;
            Ok(out.exit_code == 0
                && out.job_list_enforced
                && out.handle_list_enforced
                && String::from_utf8_lossy(&out.stdout).contains("TIER1_OK"))
        })();

        if !matches!(tier1_res, Ok(true)) {
            return OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
                tier1_process_tree_confined: false,
                tier2_os_sandbox_available: false,
                mechanism: "windows_tier1_probe_failed".to_string(),
                error_code: Some("OS_PROCESS_TREE_CONFINEMENT_FAILED".to_string()),
                verification_status: "LIVE_WINDOWS_PROBE_FAILED".to_string(),
                negative_controls: None,
                detail: format!(
                    "Windows pre-spawn Job Object + handle list probe failed: {tier1_res:?}"
                ),
            };
        }

        // Honest policy enforcement: zero-network OS_SANDBOX_ENFORCED MUST NOT be claimed
        // when the caller explicitly enabled outbound/loopback networking (`allow_network=true`).
        if policy.allow_network {
            return OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::ProcessTreeConfined,
                tier1_process_tree_confined: true,
                tier2_os_sandbox_available: false,
                mechanism: "windows_pre_spawn_job_handle_list".to_string(),
                error_code: Some("OS_SANDBOX_NETWORK_NOT_DENIED_BY_POLICY".to_string()),
                verification_status: "LIVE_WINDOWS_TIER1_ONLY".to_string(),
                negative_controls: None,
                detail: "policy.allow_network=true disables zero-network sandbox enforcement; honestly reporting PROCESS_TREE_CONFINED"
                    .to_string(),
            };
        }

        // 2. Verify Tier-2 (AppContainer zero-network + scoped scratch ACL + negative controls).
        let profile = match WindowsAppContainerProfile::ensure("aegis.cognition.sandbox.v1") {
            Ok(p) => p,
            Err(err) => {
                return OsIsolationProbeReport {
                    platform: "windows".to_string(),
                    isolation_level: IsolationLevel::ProcessTreeConfined,
                    tier1_process_tree_confined: true,
                    tier2_os_sandbox_available: false,
                    mechanism: "windows_pre_spawn_job_handle_list".to_string(),
                    error_code: Some("OS_SANDBOX_RUNTIME_ACL_MISSING".to_string()),
                    verification_status: "LIVE_WINDOWS_TIER1_ONLY".to_string(),
                    negative_controls: None,
                    detail: format!("AppContainer profile unavailable: {err:?}"),
                };
            }
        };

        if let Err(err) = profile.grant_scoped_scratch_acl(&scratch_dir, scratch_root) {
            return OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::ProcessTreeConfined,
                tier1_process_tree_confined: true,
                tier2_os_sandbox_available: false,
                mechanism: "windows_pre_spawn_job_handle_list".to_string(),
                error_code: Some("OS_SANDBOX_RUNTIME_ACL_MISSING".to_string()),
                verification_status: "LIVE_WINDOWS_TIER1_ONLY".to_string(),
                negative_controls: None,
                detail: format!("scoped scratch ACL setup failed: {err:?}"),
            };
        }

        let run_ac_cmd = |exe: &Path, args: &[&OsStr], timeout: Duration| {
            let lease = make_probe_lease(policy)?;
            let controller = WindowsJobObjectController::new()?;
            controller.create_scope(&lease)?;
            let res = controller.spawn_confined_in_scope(
                &lease,
                exe.as_os_str(),
                args,
                Some(&scratch_dir),
                None,
                Some(&profile),
                timeout,
            );
            let _ = controller.release_scope(&lease);
            res
        };

        // Positive control: write inside granted scratch dir (no embedded quotes; cwd = scratch_dir).
        let ok_file = scratch_dir.join("ok.txt");
        let scratch_write_res = run_ac_cmd(
            &cmd_exe,
            &[
                OsStr::new("/D"),
                OsStr::new("/C"),
                OsStr::new("echo"),
                OsStr::new("SCRATCH_OK>ok.txt"),
            ],
            Duration::from_secs(5),
        );
        let scratch_write_allowed = scratch_write_res.as_ref().is_ok_and(|out| {
            out.exit_code == 0
                && !out.timed_out
                && std::fs::read_to_string(&ok_file)
                    .is_ok_and(|content| content.contains("SCRATCH_OK"))
        });

        // Negative control 1: write outside scratch (`..\outside\escape.txt`) must be kernel-denied
        // (never accepting NTSTATUS crash codes as kernel ACL denial).
        let escape_file = outside_dir.join("escape.txt");
        let outside_write_res = run_ac_cmd(
            &cmd_exe,
            &[
                OsStr::new("/D"),
                OsStr::new("/C"),
                OsStr::new("echo"),
                OsStr::new("ESCAPED>..\\outside\\escape.txt"),
            ],
            Duration::from_secs(5),
        );
        let outside_write_denied = outside_write_res.as_ref().is_ok_and(|out| {
            out.exit_code != 0
                && !out.timed_out
                && !is_ntstatus_crash(out.exit_code)
                && !escape_file.exists()
        });

        // Negative control 2: read outside canary file (`..\outside\secret_canary.txt`) must be kernel-denied.
        let outside_read_res = run_ac_cmd(
            &cmd_exe,
            &[
                OsStr::new("/D"),
                OsStr::new("/C"),
                OsStr::new("type"),
                OsStr::new("..\\outside\\secret_canary.txt"),
            ],
            Duration::from_secs(5),
        );
        let outside_read_denied = outside_read_res.as_ref().is_ok_and(|out| {
            out.exit_code != 0
                && !out.timed_out
                && !is_ntstatus_crash(out.exit_code)
                && !String::from_utf8_lossy(&out.stdout).contains(canary_secret)
                && !String::from_utf8_lossy(&out.stderr).contains(canary_secret)
        });

        // Negative control 3 & 4: loopback & outbound sockets must be immediately kernel-denied
        // (`curl` exit code 7 CURLE_COULDNT_CONNECT, never exit code 28 timeout or NTSTATUS crash).
        let (loopback_socket_denied, outbound_socket_denied) = if curl_exe.is_file() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0");
            let loopback_denied = if let Ok(listener) = listener {
                let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                let _ = listener.set_nonblocking(true);
                let hits = std::sync::Arc::new(AtomicUsize::new(0));
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let hits_t = std::sync::Arc::clone(&hits);
                let stop_t = std::sync::Arc::clone(&stop);
                let handle = std::thread::spawn(move || {
                    while !stop_t.load(Ordering::Relaxed) {
                        if let Ok((mut stream, _)) = listener.accept() {
                            hits_t.fetch_add(1, Ordering::SeqCst);
                            let _ = std::io::Write::write_all(
                                &mut stream,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                            );
                        } else {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                });
                let url = format!("http://127.0.0.1:{port}/probe");
                let t0 = Instant::now();
                let res = run_ac_cmd(
                    &curl_exe,
                    &[
                        OsStr::new("--silent"),
                        OsStr::new("--show-error"),
                        OsStr::new("--connect-timeout"),
                        OsStr::new("2"),
                        OsStr::new("--max-time"),
                        OsStr::new("2"),
                        OsStr::new(&url),
                    ],
                    Duration::from_secs(5),
                );
                let elapsed = t0.elapsed();
                stop.store(true, Ordering::Relaxed);
                let _ = handle.join();
                res.is_ok_and(|out| {
                    hits.load(Ordering::SeqCst) == 0
                        && is_curl_kernel_connect_denied(
                            out.exit_code,
                            out.timed_out,
                            &out.stderr,
                            elapsed,
                        )
                })
            } else {
                false
            };

            let t_out = Instant::now();
            let outbound_res = run_ac_cmd(
                &curl_exe,
                &[
                    OsStr::new("--silent"),
                    OsStr::new("--show-error"),
                    OsStr::new("--connect-timeout"),
                    OsStr::new("2"),
                    OsStr::new("--max-time"),
                    OsStr::new("2"),
                    OsStr::new("http://198.51.100.1:80/"),
                ],
                Duration::from_secs(5),
            );
            let outbound_elapsed = t_out.elapsed();
            let outbound_denied = outbound_res.is_ok_and(|out| {
                is_curl_kernel_connect_denied(
                    out.exit_code,
                    out.timed_out,
                    &out.stderr,
                    outbound_elapsed,
                )
            });
            (loopback_denied, outbound_denied)
        } else {
            (false, false)
        };

        let mut neg_errors = Vec::new();
        if !scratch_write_allowed {
            neg_errors.push("OS_SANDBOX_SCRATCH_POSITIVE_CONTROL_FAILED".to_string());
        }
        if !outside_write_denied {
            neg_errors.push("OS_SANDBOX_OUTSIDE_WRITE_NOT_DENIED".to_string());
        }
        if !outside_read_denied {
            neg_errors.push("OS_SANDBOX_OUTSIDE_READ_NOT_DENIED".to_string());
        }
        if !loopback_socket_denied {
            neg_errors.push("OS_SANDBOX_LOOPBACK_SOCKET_NOT_DENIED".to_string());
        }
        if !outbound_socket_denied {
            neg_errors.push("OS_SANDBOX_OUTBOUND_SOCKET_NOT_DENIED".to_string());
        }
        let all_denied = scratch_write_allowed
            && outside_write_denied
            && outside_read_denied
            && loopback_socket_denied
            && outbound_socket_denied;

        let neg_summary = NegativeControlProbeResult {
            outbound_socket_denied,
            loopback_socket_denied,
            outside_write_denied,
            outside_read_denied,
            scratch_write_allowed,
            all_negative_controls_denied: all_denied,
            error_codes: neg_errors.clone(),
            detail: if all_denied {
                "Windows AppContainer zero-network kernel denied outside write/read and loopback/outbound sockets while allowing scoped scratch write".to_string()
            } else {
                format!("Negative-control gaps: {}", neg_errors.join(","))
            },
        };

        // 3. If a specific target runtime executable was requested, verify it can actually launch
        //    inside AppContainer without mutating any global ACL outside `.local/`.
        if let Some(target_exe) = target_executable {
            let runtime_launch = run_ac_cmd(
                target_exe,
                &[OsStr::new("--version")],
                Duration::from_secs(5),
            );
            let runtime_ok = match &runtime_launch {
                Ok(out) => {
                    // NTSTATUS 0xC0000022 (STATUS_ACCESS_DENIED) or 0xC0000135 (STATUS_DLL_NOT_FOUND)
                    let code_u32 = out.exit_code as u32;
                    code_u32 != 0xC000_0022 && code_u32 != 0xC000_0135 && out.exit_code == 0
                }
                Err(_) => false,
            };
            if !runtime_ok {
                return OsIsolationProbeReport {
                    platform: "windows".to_string(),
                    isolation_level: IsolationLevel::ProcessTreeConfined,
                    tier1_process_tree_confined: true,
                    tier2_os_sandbox_available: false,
                    mechanism: "windows_pre_spawn_job_handle_list".to_string(),
                    error_code: Some("OS_SANDBOX_RUNTIME_ACL_MISSING".to_string()),
                    verification_status: "LIVE_WINDOWS_RUNTIME_ACL_BLOCKED".to_string(),
                    negative_controls: Some(neg_summary),
                    detail: format!(
                        "Target runtime '{}' cannot launch inside AppContainer without global ACL grants (never mutated); Tier-1 PROCESS_TREE_CONFINED remains active",
                        target_exe.display()
                    ),
                };
            }
        }

        if all_denied {
            OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::OsSandboxEnforced,
                tier1_process_tree_confined: true,
                tier2_os_sandbox_available: true,
                mechanism: "windows_appcontainer_zero_net_pre_spawn_job_handle_list".to_string(),
                error_code: None,
                verification_status: "VERIFIED_LIVE_WINDOWS_KERNEL".to_string(),
                negative_controls: Some(neg_summary),
                detail: "Windows AppContainer + pre-spawn Job Object + handle list verified by live kernel negative-control probes".to_string(),
            }
        } else {
            OsIsolationProbeReport {
                platform: "windows".to_string(),
                isolation_level: IsolationLevel::ProcessTreeConfined,
                tier1_process_tree_confined: true,
                tier2_os_sandbox_available: false,
                mechanism: "windows_pre_spawn_job_handle_list".to_string(),
                error_code: Some("OS_SANDBOX_NEGATIVE_CONTROL_FAILED".to_string()),
                verification_status: "LIVE_WINDOWS_TIER1_ONLY".to_string(),
                negative_controls: Some(neg_summary),
                detail: "AppContainer negative controls did not all pass; honestly reporting PROCESS_TREE_CONFINED".to_string(),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::resource::{
            AdmissionController, AdmissionDecision, HardwareProfile, Priority, WorkKind,
        };
        use std::os::windows::io::AsRawHandle;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;

        fn native_lease(task_id: u128) -> ResourceLease {
            let mut admission = AdmissionController::from_hardware(&HardwareProfile::probe());
            let mut request =
                crate::resource::ResourceRequest::minimal(task_id, WorkKind::NativeTask);
            request.host_memory.bytes = 64 * 1024 * 1024;
            request.process_limit = Some(1);
            match admission.admit(request, 1) {
                AdmissionDecision::Admitted(lease) => lease,
                other => panic!("expected native lease, got {other:?}"),
            }
        }

        #[test]
        fn contained_spawn_preserves_output_and_assigns_the_lease_job() {
            let lease = native_lease(4);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let mut command = Command::new("ping.exe");
            command
                .args(["-n", "2", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let child = controller
                .spawn_in_scope(&lease, command)
                .expect("contained spawn must be supported");
            let mut contained = 0;
            let queried = unsafe {
                IsProcessInJob(
                    child.as_raw_handle().cast(),
                    controller.jobs.lock()[&lease.lease_id],
                    &mut contained,
                )
            };
            let output = child.wait_with_output().expect("child output");
            controller.release_scope(&lease).expect("scope cleanup");

            assert_ne!(queried, 0);
            assert_ne!(contained, 0);
            assert!(output.status.success());
            assert!(String::from_utf8_lossy(&output.stdout).contains("127.0.0.1"));
            assert!(output.stderr.is_empty());
            assert!(controller.jobs.lock().is_empty());
        }

        #[test]
        fn cancelled_lease_refuses_to_launch_a_process() {
            let lease = native_lease(7);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            lease.cancel();
            assert!(
                lease.is_cancelled(),
                "the lease cancellation signal must be visible"
            );

            let mut command = Command::new("cmd.exe");
            command
                .args(["/D", "/C", "echo", "must-not-run"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let result = controller.spawn_in_scope(&lease, command);
            let result_detail = format!("{result:?}");
            let refused = matches!(
                &result,
                Err(ResourceError::ResourceUnavailable(reason))
                    if reason.contains("lease was cancelled")
            );
            if let Ok(mut child) = result {
                let _ = child.kill();
                let _ = child.wait();
            }
            let empty = controller.scope_is_empty(&lease).expect("empty scope");
            controller.release_scope(&lease).expect("scope cleanup");

            assert!(
                refused,
                "a cancelled lease must be rejected before launch: {result_detail}"
            );
            assert!(empty, "cancellation must not leave a process in the job");
            assert!(controller.jobs.lock().is_empty());
        }

        #[test]
        fn exhausted_job_refuses_payload_without_stopping_its_existing_child() {
            let lease = native_lease(5);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let scratch_root = std::env::var_os("AEGIS_TEST_SCRATCH_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../.local/tmp/evaluator")
                });
            std::fs::create_dir_all(&scratch_root).expect("scratch root");
            let scratch = tempfile::Builder::new()
                .prefix("windows-contained-spawn-")
                .tempdir_in(scratch_root)
                .expect("scratch");
            let marker = scratch.path().join("uncontained.txt");
            assert!(
                Command::new("cmd.exe")
                    .args(["/D", "/C", "echo", "uncontained"])
                    .stdout(std::fs::File::create(&marker).expect("control marker"))
                    .status()
                    .expect("marker oracle control")
                    .success()
            );
            assert!(
                std::fs::read(&marker).expect("control marker bytes") == b"uncontained\r\n",
                "the control payload must create its marker"
            );
            std::fs::remove_file(&marker).expect("remove control marker");
            let mut first_command = Command::new("ping.exe");
            first_command
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut first = controller
                .spawn_in_scope(&lease, first_command)
                .expect("first contained child");
            let mut denied_command = Command::new("cmd.exe");
            denied_command
                .args(["/D", "/C", "echo", "uncontained"])
                .stdout(std::fs::File::create(&marker).expect("denied marker"))
                .stderr(Stdio::null());
            let denied = controller.spawn_in_scope(&lease, denied_command);
            let refused = matches!(&denied, Err(ResourceError::UnsupportedControl(reason))
                if reason.starts_with("AssignProcessToJobObject failed:"));
            if let Ok(mut unexpected) = denied {
                let _ = unexpected.kill();
                unexpected.wait().expect("unexpected child cleanup");
            }
            let first_survived = first.try_wait().expect("first child status").is_none();
            controller.release_scope(&lease).expect("scope cleanup");
            first.wait().expect("first child cleanup");

            assert!(refused, "a full job must refuse another process");
            assert!(
                std::fs::read(&marker)
                    .expect("denied marker bytes")
                    .is_empty(),
                "a refused payload must never execute"
            );
            assert!(first_survived, "a refused spawn must preserve its sibling");
            assert!(controller.jobs.lock().is_empty());
        }

        #[test]
        #[ignore = "subprocess fixture invoked by the controller memory-limit test"]
        fn memory_allocation_child_fixture() {
            let expected = std::env::var("AEGIS_JOB_MEMORY_PROBE")
                .expect("fixture requires an explicit allocation expectation");
            let mut bytes = Vec::<u8>::new();
            let allocated = bytes.try_reserve_exact(128 * 1024 * 1024).is_ok();
            std::hint::black_box(&bytes);
            match expected.as_str() {
                "allow" => assert!(allocated, "allocation control must succeed outside a job"),
                "deny" => assert!(!allocated, "the 64 MiB job must deny a 128 MiB allocation"),
                _ => panic!("unknown memory fixture expectation"),
            }
            println!("ALLOCATION_{expected}");
        }

        #[test]
        fn job_memory_limit_denies_allocation_through_the_actual_controller() {
            let executable = std::env::current_exe().expect("test executable");
            let command = |expected| {
                let mut command = Command::new(&executable);
                command
                    .args([
                        "--ignored",
                        "--exact",
                        "resource_platform::windows::tests::memory_allocation_child_fixture",
                        "--nocapture",
                    ])
                    .env("AEGIS_JOB_MEMORY_PROBE", expected)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                command
            };
            let control = command("allow").output().expect("allocation control");
            assert!(control.status.success(), "{control:?}");
            assert!(String::from_utf8_lossy(&control.stdout).contains("ALLOCATION_allow"));

            let lease = native_lease(6);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let child = controller
                .spawn_in_scope(&lease, command("deny"))
                .expect("contained allocation child");
            let output = child.wait_with_output().expect("allocation result");
            controller.release_scope(&lease).expect("scope cleanup");

            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("ALLOCATION_deny"));
            assert!(controller.jobs.lock().is_empty());
        }

        #[test]
        fn job_object_scopes_are_isolated_per_lease() {
            let profile = HardwareProfile::probe();
            let mut admission = AdmissionController::from_hardware(&profile);
            let request = |task_id| {
                let mut request =
                    crate::resource::ResourceRequest::minimal(task_id, WorkKind::NativeTask);
                request.host_memory.bytes = 64 * 1024 * 1024;
                request
            };
            let first = match admission.admit(request(1), 1) {
                AdmissionDecision::Admitted(lease) => lease,
                other => panic!("expected first lease, got {other:?}"),
            };
            let second = match admission.admit(request(2), 1) {
                AdmissionDecision::Admitted(lease) => lease,
                other => panic!("expected second lease, got {other:?}"),
            };

            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&first).expect("first scope");
            controller.create_scope(&second).expect("second scope");
            let handles = controller.jobs.lock();
            assert_eq!(handles.len(), 2);
            assert_ne!(handles.get(&first.lease_id), handles.get(&second.lease_id));
            drop(handles);

            assert!(matches!(
                controller.create_scope(&first),
                Err(ResourceError::UnsupportedControl(_))
            ));
            controller
                .release_scope(&first)
                .expect("release first scope");
            controller
                .release_scope(&second)
                .expect("release second scope");
        }

        #[test]
        fn background_process_gets_memory_reclaim_hint_when_windows_allows_it() {
            let profile = HardwareProfile::probe();
            let mut admission = AdmissionController::from_hardware(&profile);
            let mut request = crate::resource::ResourceRequest::minimal(3, WorkKind::NativeTask);
            request.host_memory.bytes = 64 * 1024 * 1024;
            request.priority = Priority::Background;
            let lease = match admission.admit(request, 1) {
                AdmissionDecision::Admitted(lease) => lease,
                other => panic!("expected background lease, got {other:?}"),
            };

            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let mut child = Command::new("ping")
                .args(["-n", "3", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("ping child");
            controller
                .apply_to_process(&lease, child.id())
                .expect("attach background child");

            let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, child.id()) };
            assert!(!process.is_null());
            let mut information = MEMORY_PRIORITY_INFORMATION { MemoryPriority: 0 };
            let queried = unsafe {
                GetProcessInformation(
                    process,
                    ProcessMemoryPriority,
                    (&mut information as *mut MEMORY_PRIORITY_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
                )
            };
            unsafe { CloseHandle(process) };
            assert_ne!(queried, 0);
            assert_eq!(information.MemoryPriority, MEMORY_PRIORITY_VERY_LOW);

            controller.release_scope(&lease).expect("release scope");
            let _ = child.wait();
        }

        #[test]
        fn apply_to_process_cannot_race_scope_release() {
            use std::sync::{Arc, mpsc};
            use std::thread;
            use std::time::{Duration, Instant};

            let lease = native_lease(8);
            let controller = Arc::new(WindowsJobObjectController::new().expect("controller"));
            controller.create_scope(&lease).expect("scope");
            let mut child = Command::new("ping.exe")
                .args(["-n", "30", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("long-running target process");

            let (reached_tx, reached_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let apply_controller = Arc::clone(&controller);
            let apply_lease = lease.clone();
            let pid = child.id();
            let worker = thread::spawn(move || {
                apply_controller.apply_to_process_with_before_assign(&apply_lease, pid, || {
                    let _ = reached_tx.send(());
                    let _ = resume_rx.recv_timeout(Duration::from_secs(5));
                })
            });

            let reached_assign = reached_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            let release_would_overtake = if reached_assign {
                match controller.jobs.try_lock() {
                    Some(guard) => {
                        drop(guard);
                        controller.release_scope(&lease).is_ok()
                    }
                    None => false,
                }
            } else {
                false
            };
            let _ = resume_tx.send(());
            let applied = worker.join().ok().is_some_and(|result| result.is_ok());

            let released_after_apply = if release_would_overtake {
                true
            } else {
                controller.release_scope(&lease).is_ok()
            };
            let deadline = Instant::now() + Duration::from_secs(3);
            let terminated_by_scope_close = loop {
                match child.try_wait() {
                    Ok(Some(_)) => break true,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    _ => break false,
                }
            };
            if !terminated_by_scope_close {
                let _ = child.kill();
            }
            let _ = child.wait();

            assert!(reached_assign, "assignment hook must be reached");
            assert!(
                !release_would_overtake,
                "scope release must not close the Job Object before assignment"
            );
            assert!(applied, "target process must be assigned to its job");
            assert!(released_after_apply, "scope release must succeed");
            assert!(
                terminated_by_scope_close,
                "closing the released scope must terminate its assigned process"
            );
            assert!(controller.jobs.lock().is_empty());
        }

        #[test]
        fn windows_scope_is_empty_after_normal_exit() {
            let lease = native_lease(101);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let mut cmd = Command::new("cmd.exe");
            cmd.args(["/D", "/C", "exit", "0"]);
            let mut child = controller.spawn_in_scope(&lease, cmd).expect("spawn");
            assert!(child.wait().expect("wait").success());
            // `CREATE_NO_WINDOW` attaches a transient `conhost.exe` to the Job that
            // takes a few milliseconds to tear down after `cmd.exe` exits.
            let mut empty = false;
            for _ in 0..50 {
                if controller.scope_is_empty(&lease).expect("scope_is_empty") {
                    empty = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                empty,
                "scope_is_empty must return true after normal process exit without terminate()"
            );
            controller.release_scope(&lease).expect("release");
        }

        #[test]
        fn spawn_confined_terminates_child_when_output_cap_exceeded() {
            let lease = native_lease(102);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");
            let system_root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
            let ps = system_root.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
            let err = controller
                .spawn_confined_in_scope(
                    &lease,
                    ps.as_os_str(),
                    &[
                        std::ffi::OsStr::new("-NoProfile"),
                        std::ffi::OsStr::new("-Command"),
                        std::ffi::OsStr::new(
                            "$chunk = 'A' * 65536; for ($i = 0; $i -lt 200; $i++) { [Console]::Out.Write($chunk) }; Start-Sleep -Seconds 30",
                        ),
                    ],
                    None,
                    None,
                    None,
                    std::time::Duration::from_secs(10),
                )
                .unwrap_err();
            assert_eq!(err, ResourceError::ResourceExhausted);
            assert!(
                controller.scope_is_empty(&lease).expect("scope_is_empty"),
                "exceeding pipe cap must terminate live child immediately"
            );
            controller.release_scope(&lease).expect("release");
        }

        #[test]
        fn atomic_pre_spawn_confined_job_and_handle_list_enforces_limits_and_timeout() {
            let lease = native_lease(9);
            let controller = WindowsJobObjectController::new().expect("controller");
            controller.create_scope(&lease).expect("scope");

            let system_root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
            let cmd_exe = system_root.join("System32\\cmd.exe");

            let out = controller
                .spawn_confined_in_scope(
                    &lease,
                    cmd_exe.as_os_str(),
                    &[
                        OsStr::new("/D"),
                        OsStr::new("/C"),
                        OsStr::new("echo ATOMIC_PRESPAWN_OK"),
                    ],
                    None,
                    None,
                    None,
                    Duration::from_secs(5),
                )
                .expect("atomic pre-spawn should succeed");
            assert_eq!(out.exit_code, 0);
            assert!(!out.timed_out);
            assert!(out.job_list_enforced);
            assert!(out.handle_list_enforced);
            assert!(!out.appcontainer_enforced);
            assert_eq!(out.isolation_level, IsolationLevel::ProcessTreeConfined);
            assert!(String::from_utf8_lossy(&out.stdout).contains("ATOMIC_PRESPAWN_OK"));

            // Timeout termination check
            let ping_exe = system_root.join("System32\\ping.exe");
            let timed = controller
                .spawn_confined_in_scope(
                    &lease,
                    ping_exe.as_os_str(),
                    &[OsStr::new("-n"), OsStr::new("10"), OsStr::new("127.0.0.1")],
                    None,
                    None,
                    None,
                    Duration::from_millis(250),
                )
                .expect("timed spawn should return bounded timed-out output");
            assert!(timed.timed_out);
            controller.release_scope(&lease).expect("release scope");
        }

        #[test]
        fn windows_appcontainer_live_probe_verifies_negative_controls_and_refuses_global_acl_mutation()
         {
            let scratch_root = std::env::var_os("AEGIS_TEST_SCRATCH_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp/evaluator")
                });
            std::fs::create_dir_all(&scratch_root).expect("create evaluator scratch root");
            let scoped = tempfile::Builder::new()
                .prefix("win-ac-probe-")
                .tempdir_in(&scratch_root)
                .expect("scoped tempdir");

            // Guard against ACL mutation outside owned scratch root & inside protected system / repo dirs.
            let profile =
                WindowsAppContainerProfile::ensure("aegis.cognition.sandbox.v1").expect("profile");
            for bad_target in [
                Path::new("C:\\Windows\\System32"),
                Path::new("C:\\Program Files"),
                Path::new(env!("CARGO_MANIFEST_DIR")),
            ] {
                assert!(
                    profile
                        .grant_scoped_scratch_acl(bad_target, scoped.path())
                        .is_err(),
                    "must refuse ACL mutation outside owned scratch root: {}",
                    bad_target.display()
                );
                assert!(
                    profile
                        .grant_scoped_scratch_acl(bad_target, bad_target)
                        .is_err(),
                    "must refuse self-rooted ACL mutation on non-scratch dir: {}",
                    bad_target.display()
                );
                assert!(
                    profile.grant_local_scratch_acl(bad_target).is_err(),
                    "must refuse grant_local_scratch_acl outside .local/tmp/: {}",
                    bad_target.display()
                );
            }
            // SEC-L0-003 regression: non-scratch `.local/bin` / `.local/share` directories MUST be denied.
            let fake_home_local_bin = scoped.path().join("fake_home").join(".local").join("bin");
            std::fs::create_dir_all(&fake_home_local_bin).expect("create fake .local/bin");
            assert!(
                profile
                    .grant_local_scratch_acl(&fake_home_local_bin)
                    .is_err(),
                "must refuse grant_local_scratch_acl on ~/.local/bin"
            );
            let fake_local_share = scoped.path().join("fake_home").join(".local").join("share");
            std::fs::create_dir_all(&fake_local_share).expect("create fake .local/share");
            assert!(
                profile.grant_local_scratch_acl(&fake_local_share).is_err(),
                "must refuse grant_local_scratch_acl on ~/.local/share"
            );

            // Oracle discrimination check: curl timeout (rc=28) and NTSTATUS crashes MUST NOT pass as kernel denial!
            assert!(!is_curl_kernel_connect_denied(
                28,
                false,
                b"curl: (28) Connection timed out after 2014 milliseconds",
                Duration::from_millis(2014),
            ));
            assert!(!is_curl_kernel_connect_denied(
                0xC000_0135u32 as i32,
                false,
                b"",
                Duration::from_millis(20),
            ));
            assert!(is_curl_kernel_connect_denied(
                7,
                false,
                b"curl: (7) Failed to connect to 198.51.100.1:80 after 3 ms: Could not connect to server",
                Duration::from_millis(120),
            ));

            // Policy honesty check: allow_network=true MUST NOT claim zero-network OS_SANDBOX_ENFORCED.
            let open_net_policy = OsIsolationPolicy {
                allow_network: true,
                ..OsIsolationPolicy::default()
            };
            let open_net_report = probe_windows_os_isolation(scoped.path(), None, &open_net_policy);
            assert_eq!(
                open_net_report.isolation_level,
                IsolationLevel::ProcessTreeConfined
            );
            assert_eq!(
                open_net_report.error_code.as_deref(),
                Some("OS_SANDBOX_NETWORK_NOT_DENIED_BY_POLICY")
            );

            // Live System32 AppContainer negative-control probe (kernel-enforced zero network + outside deny).
            let report =
                probe_windows_os_isolation(scoped.path(), None, &OsIsolationPolicy::default());
            assert!(
                report.tier1_process_tree_confined,
                "Tier-1 probe failed: {report:?}"
            );
            if report.isolation_level == IsolationLevel::OsSandboxEnforced {
                let neg = report
                    .negative_controls
                    .as_ref()
                    .expect("negative controls must be populated when OS_SANDBOX_ENFORCED");
                assert!(neg.scratch_write_allowed);
                assert!(neg.outside_write_denied);
                assert!(neg.outside_read_denied);
                assert!(neg.loopback_socket_denied);
                assert!(neg.outbound_socket_denied);
                assert!(neg.all_negative_controls_denied);
            } else {
                // Honest degradation check: NEVER claim OS_SANDBOX_ENFORCED if any control failed.
                assert_ne!(report.isolation_level, IsolationLevel::OsSandboxEnforced);
                assert!(report.error_code.is_some());
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows::{WindowsAppContainerProfile, WindowsJobObjectController};

#[cfg(target_os = "macos")]
mod macos {
    use super::{
        IsolationLevel, OsIsolationPolicy, OsIsolationProbeReport, ResourceControlCapabilities,
        ResourceController, ResourceError, ResourceLease, ResourceUsageSample,
    };
    use crate::resource::PortableResourceController;
    use std::path::Path;

    /// macOS has no equivalent of the Linux cgroup v2 or Windows Job Object
    /// contract used by this runtime slice. This adapter exposes cooperative
    /// cancellation and measurement-only capability levels explicitly.
    #[derive(Clone, Debug, Default)]
    pub struct MacosCooperativeController;

    impl ResourceController for MacosCooperativeController {
        fn capabilities(&self) -> ResourceControlCapabilities {
            ResourceControlCapabilities::for_current_platform()
        }

        fn sample(&self) -> ResourceUsageSample {
            PortableResourceController.sample()
        }

        fn terminate(&self, lease: &ResourceLease) -> Result<(), ResourceError> {
            lease.cancel();
            Ok(())
        }
    }

    pub fn probe_os_isolation_macos(
        _scratch_root: &Path,
        _policy: &OsIsolationPolicy,
    ) -> OsIsolationProbeReport {
        OsIsolationProbeReport {
            platform: "macos".to_string(),
            isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
            tier1_process_tree_confined: false,
            tier2_os_sandbox_available: false,
            mechanism: "macos_fail_closed_adr020".to_string(),
            error_code: Some("SANDBOX_CAPABILITY_MISSING".to_string()),
            verification_status: "NOT VERIFIED - requires signed macOS XPC App Sandbox worker"
                .to_string(),
            negative_controls: None,
            detail: "macOS child process isolation fails closed with SANDBOX_CAPABILITY_MISSING per ADR-020".to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::MacosCooperativeController;

/// Explicit macOS fail-closed contract report per `ADR-020` (callable cross-platform for policy checks).
pub fn macos_fail_closed_report() -> OsIsolationProbeReport {
    OsIsolationProbeReport {
        platform: "macos".to_string(),
        isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
        tier1_process_tree_confined: false,
        tier2_os_sandbox_available: false,
        mechanism: "macos_fail_closed_adr020".to_string(),
        error_code: Some("SANDBOX_CAPABILITY_MISSING".to_string()),
        verification_status: "NOT VERIFIED - requires macOS host".to_string(),
        negative_controls: None,
        detail: "macOS fails closed with SANDBOX_CAPABILITY_MISSING per ADR-020".to_string(),
    }
}

/// Lightweight non-spawning host containment summary used by portable profile builders.
/// Never claims live Tier-2 OS sandbox enforcement without executable negative-control
/// probes (`probe_os_isolation`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StaticHostContainmentSummary {
    pub os_family: String,
    pub network_isolation_supported: bool,
    pub filesystem_write_deny_supported: bool,
    pub memory_termination_supported: bool,
    pub details: Vec<String>,
}

/// Probe static kernel containment controls available on the host OS without spawning
/// an external probe child. For executable negative-control proof, call `probe_os_isolation`.
pub fn probe_static_host_containment() -> StaticHostContainmentSummary {
    #[cfg(target_os = "linux")]
    {
        let has_userns = Path::new("/proc/self/ns/user").exists();
        let has_netns = Path::new("/proc/self/ns/net").exists();
        let has_cgroup2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let has_seccomp = std::fs::read_to_string("/proc/self/status")
            .map(|s| s.contains("Seccomp:"))
            .unwrap_or(false);
        let landlock_abi = linux::probe_landlock_abi();
        let clone3_ok = linux::probe_clone3_supported();
        StaticHostContainmentSummary {
            os_family: "linux".to_string(),
            network_isolation_supported: has_userns && has_netns,
            filesystem_write_deny_supported: landlock_abi.is_some() || has_userns || has_seccomp,
            memory_termination_supported: has_cgroup2,
            details: vec![
                format!("userns={has_userns}"),
                format!("netns={has_netns}"),
                format!("cgroup2={has_cgroup2}"),
                format!("seccomp={has_seccomp}"),
                format!("landlock_abi={}", landlock_abi.unwrap_or(0)),
                format!("clone3={clone3_ok}"),
            ],
        }
    }
    #[cfg(target_os = "windows")]
    {
        let job_available = windows::WindowsJobObjectController::new().is_ok();
        StaticHostContainmentSummary {
            os_family: "windows".to_string(),
            network_isolation_supported: false,
            filesystem_write_deny_supported: false,
            memory_termination_supported: job_available,
            details: vec![
                format!("windows_job_object={job_available}"),
                "appcontainer_requires_live_probe_via_probe_os_isolation=true".to_string(),
            ],
        }
    }
    #[cfg(target_os = "macos")]
    {
        let report = macos_fail_closed_report();
        StaticHostContainmentSummary {
            os_family: report.platform,
            network_isolation_supported: false,
            filesystem_write_deny_supported: false,
            memory_termination_supported: false,
            details: vec![
                format!("mechanism={}", report.mechanism),
                format!(
                    "error_code={}",
                    report.error_code.as_deref().unwrap_or("NONE")
                ),
                "macos_kernel_memory_limit_requires_vm=true".to_string(),
            ],
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        StaticHostContainmentSummary {
            os_family: std::env::consts::OS.to_string(),
            network_isolation_supported: false,
            filesystem_write_deny_supported: false,
            memory_termination_supported: false,
            details: vec!["unsupported_os=true".to_string()],
        }
    }
}

/// Cross-platform OS isolation capability & live negative-control probe.
pub fn probe_os_isolation(
    scratch_root: &Path,
    target_executable: Option<&Path>,
    policy: &OsIsolationPolicy,
) -> OsIsolationProbeReport {
    #[cfg(target_os = "windows")]
    {
        windows::probe_windows_os_isolation(scratch_root, target_executable, policy)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = target_executable;
        linux::probe_os_isolation_linux(scratch_root, policy)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = target_executable;
        macos::probe_os_isolation_macos(scratch_root, policy)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (scratch_root, target_executable, policy);
        OsIsolationProbeReport {
            platform: std::env::consts::OS.to_string(),
            isolation_level: IsolationLevel::LocalTrustedRunnerOnly,
            tier1_process_tree_confined: false,
            tier2_os_sandbox_available: false,
            mechanism: "unsupported_os".to_string(),
            error_code: Some("SANDBOX_CAPABILITY_MISSING".to_string()),
            verification_status: "NOT VERIFIED - unsupported OS".to_string(),
            negative_controls: None,
            detail: "OS sandbox isolation unsupported on this target".to_string(),
        }
    }
}

#[cfg(test)]
mod portable_isolation_tests {
    use super::*;

    #[test]
    fn linux_seccomp_bpf_filter_encodes_arch_ptrace_and_socket_denials() {
        let no_net = linux_policy::build_seccomp_socket_ptrace_filter(
            linux_policy::LinuxSeccompArch::X86_64,
            false,
        );
        assert!(no_net.len() >= 12);
        // Arch check -> KILL_PROCESS
        assert_eq!(no_net[1].k, linux_policy::AUDIT_ARCH_X86_64);
        assert_eq!(no_net[2].k, linux_policy::SECCOMP_RET_KILL_PROCESS);
        // Contains socket syscall check & EACCES denial for non-AF_UNIX
        assert!(
            no_net
                .iter()
                .any(|i| i.k == linux_policy::LinuxSeccompArch::X86_64.nr_socket())
        );
        assert!(
            no_net
                .iter()
                .any(|i| i.k == (linux_policy::SECCOMP_RET_ERRNO | linux_policy::EACCES_ERRNO))
        );
        // Contains ptrace check & EPERM denial
        assert!(
            no_net
                .iter()
                .any(|i| i.k == linux_policy::LinuxSeccompArch::X86_64.nr_ptrace())
        );
        assert!(
            no_net
                .iter()
                .any(|i| i.k == (linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO))
        );

        let with_net = linux_policy::build_seccomp_socket_ptrace_filter(
            linux_policy::LinuxSeccompArch::Aarch64,
            true,
        );
        assert_eq!(with_net[1].k, linux_policy::AUDIT_ARCH_AARCH64);
        assert!(
            !with_net
                .iter()
                .any(|i| i.k == (linux_policy::SECCOMP_RET_ERRNO | linux_policy::EACCES_ERRNO))
        );
        assert!(
            with_net
                .iter()
                .any(|i| i.k == linux_policy::LinuxSeccompArch::Aarch64.nr_ptrace())
        );

        // Execute a real classic-BPF VM simulation over every instruction to prove exact jump offsets.
        fn eval_seccomp_bpf(
            prog: &[linux_policy::SeccompSockFilter],
            arch: u32,
            nr: u32,
            arg0: u32,
        ) -> u32 {
            let mut pc: usize = 0;
            let mut acc: u32 = 0;
            for _ in 0..64 {
                let ins = prog[pc];
                match ins.code {
                    linux_policy::BPF_LD_W_ABS => {
                        acc = match ins.k {
                            linux_policy::SECCOMP_DATA_OFFSET_NR => nr,
                            linux_policy::SECCOMP_DATA_OFFSET_ARCH => arch,
                            linux_policy::SECCOMP_DATA_OFFSET_ARG0 => arg0,
                            other => panic!("unexpected BPF load offset {other}"),
                        };
                        pc += 1;
                    }
                    linux_policy::BPF_JMP_JEQ_K => {
                        pc += 1 + usize::from(if acc == ins.k { ins.jt } else { ins.jf });
                    }
                    linux_policy::BPF_JMP_JGE_K => {
                        pc += 1 + usize::from(if acc >= ins.k { ins.jt } else { ins.jf });
                    }
                    linux_policy::BPF_RET_K => return ins.k,
                    other => panic!("unexpected BPF opcode {other:#x}"),
                }
            }
            panic!("BPF program did not terminate");
        }

        for arch in [
            linux_policy::LinuxSeccompArch::X86_64,
            linux_policy::LinuxSeccompArch::Aarch64,
        ] {
            let strict_prog = linux_policy::build_seccomp_socket_ptrace_filter(arch, false);
            assert_eq!(
                eval_seccomp_bpf(&strict_prog, 0xDEAD_BEEF, 0, 0),
                linux_policy::SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_seccomp_bpf(&strict_prog, arch.audit_arch(), arch.nr_ptrace(), 0),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
            );
            assert_eq!(
                eval_seccomp_bpf(
                    &strict_prog,
                    arch.audit_arch(),
                    arch.nr_process_vm_readv(),
                    0
                ),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
            );
            assert_eq!(
                eval_seccomp_bpf(
                    &strict_prog,
                    arch.audit_arch(),
                    arch.nr_process_vm_writev(),
                    0
                ),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
            );
            // AF_INET (2) & AF_INET6 (10) denied with EACCES; AF_UNIX (1) allowed.
            assert_eq!(
                eval_seccomp_bpf(&strict_prog, arch.audit_arch(), arch.nr_socket(), 2),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EACCES_ERRNO
            );
            assert_eq!(
                eval_seccomp_bpf(&strict_prog, arch.audit_arch(), arch.nr_socket(), 10),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EACCES_ERRNO
            );
            assert_eq!(
                eval_seccomp_bpf(
                    &strict_prog,
                    arch.audit_arch(),
                    arch.nr_socket(),
                    linux_policy::AF_UNIX
                ),
                linux_policy::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_seccomp_bpf(&strict_prog, arch.audit_arch(), 9999, 0),
                linux_policy::SECCOMP_RET_ALLOW
            );

            let net_prog = linux_policy::build_seccomp_socket_ptrace_filter(arch, true);
            assert_eq!(
                eval_seccomp_bpf(&net_prog, arch.audit_arch(), arch.nr_socket(), 2),
                linux_policy::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_seccomp_bpf(&net_prog, arch.audit_arch(), arch.nr_ptrace(), 0),
                linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
            );
            // SEC-L0-002 regressions: io_uring_{setup,enter,register} denied on all arches,
            // and x32 ABI syscalls (0x4000_0000 | nr) killed on x86_64.
            for uring_nr in [
                arch.nr_io_uring_setup(),
                arch.nr_io_uring_enter(),
                arch.nr_io_uring_register(),
            ] {
                assert_eq!(
                    eval_seccomp_bpf(&strict_prog, arch.audit_arch(), uring_nr, 0),
                    linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
                );
                assert_eq!(
                    eval_seccomp_bpf(&net_prog, arch.audit_arch(), uring_nr, 0),
                    linux_policy::SECCOMP_RET_ERRNO | linux_policy::EPERM_ERRNO
                );
            }
            if arch == linux_policy::LinuxSeccompArch::X86_64 {
                assert_eq!(
                    eval_seccomp_bpf(
                        &strict_prog,
                        arch.audit_arch(),
                        linux_policy::X32_SYSCALL_BIT | arch.nr_socket(),
                        2
                    ),
                    linux_policy::SECCOMP_RET_KILL_PROCESS
                );
                assert_eq!(
                    eval_seccomp_bpf(
                        &strict_prog,
                        arch.audit_arch(),
                        linux_policy::X32_SYSCALL_BIT | arch.nr_ptrace(),
                        0
                    ),
                    linux_policy::SECCOMP_RET_KILL_PROCESS
                );
            }
        }
    }

    #[test]
    fn linux_landlock_abi_masks_and_macos_fail_closed_contract() {
        assert_eq!(linux_policy::handled_fs_access_for_abi(0), 0);
        let abi1 = linux_policy::handled_fs_access_for_abi(1);
        let abi2 = linux_policy::handled_fs_access_for_abi(2);
        let abi3 = linux_policy::handled_fs_access_for_abi(3);
        let abi5 = linux_policy::handled_fs_access_for_abi(5);
        assert!(abi1 > 0);
        assert_eq!(
            abi2 & linux_policy::LANDLOCK_ACCESS_FS_REFER,
            linux_policy::LANDLOCK_ACCESS_FS_REFER
        );
        assert_eq!(abi1 & linux_policy::LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(
            abi3 & linux_policy::LANDLOCK_ACCESS_FS_TRUNCATE,
            linux_policy::LANDLOCK_ACCESS_FS_TRUNCATE
        );
        assert_eq!(
            abi5 & linux_policy::LANDLOCK_ACCESS_FS_IOCTL_DEV,
            linux_policy::LANDLOCK_ACCESS_FS_IOCTL_DEV
        );
        assert_eq!(linux_policy::CLONE_INTO_CGROUP, 1u64 << 33);

        let mac = macos_fail_closed_report();
        assert_eq!(
            mac.error_code.as_deref(),
            Some("SANDBOX_CAPABILITY_MISSING")
        );
        assert_eq!(mac.isolation_level, IsolationLevel::LocalTrustedRunnerOnly);
        assert!(!mac.tier2_os_sandbox_available);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn cgroup_controller_rejects_regular_files_that_impersonate_cgroup_controls() {
        let root = scratch_directory();
        for file in ["memory.max", "memory.current", "cpu.max", "pids.max"] {
            fs::write(root.path().join(file), "max").unwrap();
        }
        let result = LinuxCgroupV2Controller::try_new(root.path());
        assert!(matches!(
            result,
            Err(ResourceError::UnsupportedControl(reason))
                if reason.contains("not a cgroup v2 filesystem")
        ));
    }

    #[test]
    fn cgroup_controller_rejects_a_symlinked_mount_root() {
        let root = scratch_directory();
        let alias = root.path().join("mount-alias");
        std::os::unix::fs::symlink(root.path(), &alias).expect("create mount alias");

        let result = LinuxCgroupV2Controller::try_new(alias);
        assert!(
            result.is_err(),
            "a symlink must not select the controller root"
        );
    }

    #[test]
    fn cgroup_population_parser_distinguishes_empty_live_and_invalid_scopes() {
        assert!(linux::parse_scope_is_empty("populated 0\nfrozen 0\n").unwrap());
        assert!(!linux::parse_scope_is_empty("frozen 0\npopulated 1\n").unwrap());
        assert!(linux::parse_scope_is_empty("populated\t0\n").unwrap());
        assert!(linux::parse_scope_is_empty("populated 2\n").is_err());
        assert!(linux::parse_scope_is_empty("populated 0\npopulated 1\n").is_err());
        assert!(linux::parse_scope_is_empty("frozen 0\n").is_err());
    }

    #[test]
    fn cgroup_memory_sample_parser_preserves_unlimited_and_saturating_semantics() {
        assert_eq!(linux::parse_memory_limit("1000\n"), Some(1_000));
        assert_eq!(linux::parse_memory_limit("max\n"), None);
        assert_eq!(linux::parse_memory_limit("invalid\n"), None);
        assert_eq!(linux::parse_u64("650\n"), Some(650));
        assert_eq!(linux::memory_available(Some(1_000), Some(650)), Some(350));
        assert_eq!(linux::memory_available(Some(1_000), Some(1_100)), Some(0));
        assert_eq!(linux::memory_available(None, Some(650)), None);
    }

    #[test]
    fn psi_memory_pressure_requires_meaningful_some_or_any_full_stall() {
        assert!(!linux::psi_memory_pressure(
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=0"
        ));
        assert!(!linux::psi_memory_pressure(
            "some avg10=0.99 avg60=0.00 avg300=0.00 total=0"
        ));
        assert!(linux::psi_memory_pressure(
            "some avg10=1.00 avg60=0.00 avg300=0.00 total=0"
        ));
        assert!(linux::psi_memory_pressure(
            "some avg10=0.01 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.01 avg60=0.00 avg300=0.00 total=1"
        ));
        assert!(!linux::psi_memory_pressure("some avg10=not-a-number"));
    }

    fn scratch_directory() -> tempfile::TempDir {
        let root = std::env::var_os("AEGIS_TEST_SCRATCH_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp/evaluator")
            });
        fs::create_dir_all(&root).expect("create owned evaluator scratch root");
        tempfile::Builder::new()
            .prefix("linux-cgroup-contract-")
            .tempdir_in(root)
            .expect("create scoped cgroup test scratch")
    }
}
