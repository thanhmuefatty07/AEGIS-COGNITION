use crate::BenchError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::process::Command;
use std::sync::OnceLock;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostSampleV3 {
    pub load_avg: Option<f64>,
    pub median_cpu_mhz: Option<f64>,
    pub thermal_state: Option<String>,
    pub cpu_steal_jiffies: Option<(u64, u64)>,
    pub virtualization: Option<String>,
}

impl HostSampleV3 {
    pub fn capture() -> Self {
        Self {
            load_avg: probe_load_avg(),
            median_cpu_mhz: probe_median_cpu_mhz(),
            thermal_state: probe_darwin_thermal_state(),
            cpu_steal_jiffies: probe_linux_steal_jiffies(),
            virtualization: probe_virtualization(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentFingerprintV3 {
    pub git_sha: String,
    pub worktree_clean: bool,
    pub cpu_model: String,
    pub cpu_governor: String,
    pub pinned_cores: String,
    pub logical_cpus: usize,
    pub physical_cpus: Option<usize>,
    pub ram_bytes: u64,
    pub os_kernel: String,
    pub rustc_version: String,
    pub python_version: String,
    pub allocator: String,
    pub locale: String,
    pub network_policy: String,
    pub pre_run_load_avg: Option<f64>,
    pub post_run_load_avg: Option<f64>,
    pub baseline_cpu_mhz: Option<f64>,
    pub measured_cpu_mhz: Option<f64>,
    #[serde(default)]
    pub thermal_state: Option<String>,
    #[serde(default)]
    pub cpu_steal_ratio: Option<f64>,
    #[serde(default)]
    pub virtualization: Option<String>,
    pub fs_leak_detected: bool,
    pub sandbox_leak_detected: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContaminationVerdict {
    Clean,
    Contaminated,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentCheckReport {
    pub verdict: ContaminationVerdict,
    pub cpu_frequency_drop_ratio: Option<f64>,
    pub load_threshold: f64,
    pub reasons: Vec<String>,
}

impl EnvironmentFingerprintV3 {
    pub fn evaluate_contamination(&self, enforce_clean_worktree: bool) -> EnvironmentCheckReport {
        let mut reasons = Vec::new();
        let mut unavailable = Vec::new();
        if self.physical_cpus == Some(0) || self.logical_cpus == 0 {
            reasons.push("invalid_cpu_topology".to_string());
        }
        let load_threshold = 0.25 * self.logical_cpus.max(1) as f64;
        for (phase, load) in [
            ("pre", self.pre_run_load_avg),
            ("post", self.post_run_load_avg),
        ] {
            match load {
                None => unavailable.push(format!("{phase}_run_load_avg_unavailable")),
                Some(value) if !value.is_finite() || value < 0.0 => {
                    reasons.push(format!("{phase}_run_load_avg_invalid"))
                }
                Some(value) if value > load_threshold => {
                    reasons.push(format!("{phase}_run_load_avg_exceeded"))
                }
                Some(_) => {}
            }
        }
        let invalid_frequency = [self.baseline_cpu_mhz, self.measured_cpu_mhz]
            .into_iter()
            .flatten()
            .any(|frequency| !frequency.is_finite() || frequency < 0.0);
        let freq_drop = if invalid_frequency {
            reasons.push("cpu_mhz_invalid".to_string());
            None
        } else {
            self.baseline_cpu_mhz
                .zip(self.measured_cpu_mhz)
                .filter(|(before, after)| *before > 0.0 && *after > 0.0)
                .map(|(before, after)| ((before - after) / before).max(0.0))
        };

        let mut thermal_satisfied = false;
        if let Some(ratio) = freq_drop {
            thermal_satisfied = true;
            if ratio > 0.10 {
                reasons.push("cpu_frequency_drop_gt_10pct".to_string());
            }
        }

        if let Some(ref state) = self.thermal_state {
            let norm = state.trim().to_ascii_lowercase();
            match norm.as_str() {
                "nominal" => {
                    thermal_satisfied = true;
                }
                "fair" | "serious" | "critical" => {
                    thermal_satisfied = true;
                    reasons.push(format!("thermal_pressure_elevated:{norm}"));
                }
                _ => {
                    reasons.push("thermal_state_invalid".to_string());
                }
            }
        }

        if let Some(steal) = self.cpu_steal_ratio {
            if !steal.is_finite() || !(0.0..=1.0).contains(&steal) {
                reasons.push("cpu_steal_ratio_invalid".to_string());
            } else {
                if steal > 0.01 {
                    reasons.push("kvm_cpu_steal_gt_1pct".to_string());
                }
                if self.virtualization.as_deref().is_some_and(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "kvm" | "gce" | "qemu" | "hypervisor"
                    )
                }) {
                    thermal_satisfied = true;
                }
            }
        }

        if !invalid_frequency && !thermal_satisfied {
            unavailable.push("cpu_frequency_unavailable".to_string());
        }
        if self.fs_leak_detected {
            reasons.push("fs_leak_detected".to_string());
        }
        if self.sandbox_leak_detected {
            reasons.push("sandbox_leak_detected".to_string());
        }
        if enforce_clean_worktree && !self.worktree_clean {
            reasons.push("dirty_worktree_in_strict_run".to_string());
        }
        for (field_name, value) in [
            ("git_sha", self.git_sha.as_str()),
            ("cpu_model", self.cpu_model.as_str()),
            ("os_kernel", self.os_kernel.as_str()),
            ("rustc_version", self.rustc_version.as_str()),
            ("allocator", self.allocator.as_str()),
            ("network_policy", self.network_policy.as_str()),
        ] {
            if value.trim().is_empty() {
                reasons.push(format!("missing_{field_name}"));
            }
        }
        let verdict = if !reasons.is_empty() {
            ContaminationVerdict::Contaminated
        } else if !unavailable.is_empty() {
            ContaminationVerdict::Unknown
        } else {
            ContaminationVerdict::Clean
        };
        reasons.extend(unavailable);
        EnvironmentCheckReport {
            verdict,
            cpu_frequency_drop_ratio: freq_drop,
            load_threshold,
            reasons,
        }
    }

    pub fn require_clean(
        &self,
        enforce_clean_worktree: bool,
    ) -> Result<EnvironmentCheckReport, BenchError> {
        let report = self.evaluate_contamination(enforce_clean_worktree);
        match report.verdict {
            ContaminationVerdict::Clean => Ok(report),
            ContaminationVerdict::Contaminated => {
                Err(BenchError::Contaminated(report.reasons.join(",")))
            }
            ContaminationVerdict::Unknown => {
                Err(BenchError::IncompleteEnvironment(report.reasons.join(",")))
            }
        }
    }

    fn capture_metadata(network_policy: String) -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(0);
        let os_kernel = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let (git_sha, worktree_clean) = probe_git_state();
        let (cpu_model, physical_cpus, ram_bytes) = probe_cpu_and_ram();
        let cpu_governor = probe_cpu_governor();
        let pinned_cores = probe_pinned_cores();
        let virtualization = probe_virtualization();
        let rustc_version = std::env::var("AEGIS_RUSTC_VERSION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| option_env!("AEGIS_RUSTC_VERSION").map(str::to_string))
            .unwrap_or_else(|| "rustc-workspace".to_string());
        let python_version = probe_python_version();
        let allocator = probe_allocator();
        let locale = std::env::var("LC_ALL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("LANG").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "C".to_string());
        Self {
            git_sha,
            worktree_clean,
            cpu_model,
            cpu_governor,
            pinned_cores,
            logical_cpus,
            physical_cpus,
            ram_bytes,
            os_kernel,
            rustc_version,
            python_version,
            allocator,
            locale,
            network_policy,
            pre_run_load_avg: None,
            post_run_load_avg: None,
            baseline_cpu_mhz: None,
            measured_cpu_mhz: None,
            thermal_state: None,
            cpu_steal_ratio: None,
            virtualization,
            fs_leak_detected: false,
            sandbox_leak_detected: false,
        }
    }

    pub fn capture_local_best_effort(network_policy: impl Into<String>) -> Self {
        let mut env = Self::capture_metadata(network_policy.into());
        env.pre_run_load_avg = probe_load_avg();
        env.baseline_cpu_mhz = probe_median_cpu_mhz();
        env.thermal_state = probe_darwin_thermal_state();
        env
    }

    pub fn capture_interval(
        before: &HostSampleV3,
        after: &HostSampleV3,
        network_policy: impl Into<String>,
    ) -> Self {
        let mut env = Self::capture_metadata(network_policy.into());
        env.pre_run_load_avg = before.load_avg;
        env.post_run_load_avg = after.load_avg;
        env.baseline_cpu_mhz = before.median_cpu_mhz;
        env.measured_cpu_mhz = after.median_cpu_mhz;
        env.thermal_state = worst_thermal_state(
            before.thermal_state.as_deref(),
            after.thermal_state.as_deref(),
        );
        env.cpu_steal_ratio =
            compute_steal_ratio(before.cpu_steal_jiffies, after.cpu_steal_jiffies);
        env.virtualization = after
            .virtualization
            .clone()
            .or_else(|| before.virtualization.clone())
            .or(env.virtualization);
        env
    }
}

fn thermal_rank(state: &str) -> Option<u8> {
    match state.trim().to_ascii_lowercase().as_str() {
        "nominal" => Some(0),
        "fair" => Some(1),
        "serious" => Some(2),
        "critical" => Some(3),
        _ => None,
    }
}

fn worst_thermal_state(before: Option<&str>, after: Option<&str>) -> Option<String> {
    match (before, after) {
        (Some(a), Some(b)) => match (thermal_rank(a), thermal_rank(b)) {
            (Some(ra), Some(rb)) => Some(if rb >= ra { b } else { a }.to_ascii_lowercase()),
            _ => Some(b.to_string()),
        },
        (Some(a), None) => Some(a.to_ascii_lowercase()),
        (None, Some(b)) => Some(b.to_ascii_lowercase()),
        (None, None) => None,
    }
}

pub fn compute_steal_ratio(before: Option<(u64, u64)>, after: Option<(u64, u64)>) -> Option<f64> {
    let ((s0, t0), (s1, t1)) = (before?, after?);
    let dt = t1.checked_sub(t0)?;
    if dt == 0 {
        return Some(0.0);
    }
    let ds = s1.saturating_sub(s0).min(dt);
    Some((ds as f64) / (dt as f64))
}

fn run_trimmed(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn probe_git_state() -> (String, bool) {
    let sha = option_env!("AEGIS_GIT_SHA")
        .map(str::to_string)
        .or_else(|| run_trimmed("git", &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_string());
    let clean = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .is_some_and(|stdout| stdout.trim().is_empty());
    (sha, clean)
}

/// Format a sorted or unsorted list of CPU indices into compact Linux range notation (e.g. `"0-3,6"`).
pub fn format_cpu_list(cpus: &[usize]) -> String {
    if cpus.is_empty() {
        return "unpinned".to_string();
    }
    let mut sorted: Vec<usize> = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &cpu in &sorted[1..] {
        if cpu == prev.saturating_add(1) {
            prev = cpu;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}-{prev}"));
            }
            start = cpu;
            prev = cpu;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}-{prev}"));
    }
    parts.join(",")
}

/// Parse `Cpus_allowed_list:` from Linux `/proc/self/status`.
pub fn parse_linux_cpus_allowed_list(proc_status: &str) -> Option<String> {
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parse `"Python 3.14.7"` CLI output into `"3.14.7"`.
pub fn parse_python_version_output(output: &str) -> Option<String> {
    let trimmed = output.trim();
    let rest = trimmed
        .strip_prefix("Python ")
        .or_else(|| trimmed.strip_prefix("python "))?;
    let token = rest.split_whitespace().next()?.trim();
    if token.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(token.to_string())
    } else {
        None
    }
}

/// Detect active allocator from explicit override, preload library list, or platform default.
pub fn detect_allocator_from_env(
    explicit: Option<&str>,
    preload: Option<&str>,
    malloc_conf: Option<&str>,
) -> String {
    if let Some(val) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return val.to_string();
    }
    if let Some(pre) = preload {
        let lower = pre.to_ascii_lowercase();
        if lower.contains("jemalloc") {
            return "jemalloc".to_string();
        }
        if lower.contains("mimalloc") {
            return "mimalloc".to_string();
        }
        if lower.contains("tcmalloc") {
            return "tcmalloc".to_string();
        }
        if lower.contains("snmalloc") {
            return "snmalloc".to_string();
        }
    }
    if malloc_conf.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return "jemalloc".to_string();
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        "glibc-malloc".to_string()
    }
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        "musl-malloc".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "libmalloc-darwin".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "ucrt-heap".to_string()
    }
    #[cfg(not(any(
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl"),
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        "system".to_string()
    }
}

/// Compute Unix-equivalent load average (busy logical CPUs) from two Windows `GetSystemTimes` samples.
pub fn compute_windows_load_avg(
    idle0: u64,
    kernel0: u64,
    user0: u64,
    idle1: u64,
    kernel1: u64,
    user1: u64,
    logical_cpus: usize,
) -> Option<f64> {
    if logical_cpus == 0 {
        return None;
    }
    let d_idle = idle1.checked_sub(idle0)?;
    let d_kernel = kernel1.checked_sub(kernel0)?;
    let d_user = user1.checked_sub(user0)?;
    let d_total = d_kernel.saturating_add(d_user);
    if d_total == 0 {
        return None;
    }
    // Windows `kernel_time` includes `idle_time`, so `busy = (kernel + user) - idle`.
    let d_busy = d_total.saturating_sub(d_idle);
    let busy_fraction = ((d_busy as f64) / (d_total as f64)).clamp(0.0, 1.0);
    Some(busy_fraction * (logical_cpus as f64))
}

/// Count unique physical `(physical id, core id)` pairs from Linux `/proc/cpuinfo`.
pub fn parse_linux_physical_cores_from_cpuinfo(cpuinfo: &str) -> Option<usize> {
    let mut pairs: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut fallback_cores: BTreeSet<(u32, usize)> = BTreeSet::new();
    let mut cur_phys: Option<u32> = None;
    let mut cur_core: Option<u32> = None;
    let mut cur_cpu_cores: Option<usize> = None;

    let flush = |phys: &mut Option<u32>,
                 core: &mut Option<u32>,
                 cpu_cores: &mut Option<usize>,
                 pairs: &mut BTreeSet<(u32, u32)>,
                 fallback: &mut BTreeSet<(u32, usize)>| {
        if let Some(c) = *core {
            pairs.insert((phys.unwrap_or(0), c));
        } else if let Some(n) = *cpu_cores
            && n > 0
        {
            fallback.insert((phys.unwrap_or(0), n));
        }
        *phys = None;
        *core = None;
        *cpu_cores = None;
    };

    for line in cpuinfo.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut cur_phys,
                &mut cur_core,
                &mut cur_cpu_cores,
                &mut pairs,
                &mut fallback_cores,
            );
            continue;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let k = key.trim();
            let v = val.trim();
            match k {
                "physical id" => {
                    if let Ok(parsed) = v.parse::<u32>() {
                        cur_phys = Some(parsed);
                    }
                }
                "core id" => {
                    if let Ok(parsed) = v.parse::<u32>() {
                        cur_core = Some(parsed);
                    }
                }
                "cpu cores" => {
                    if let Ok(parsed) = v.parse::<usize>() {
                        cur_cpu_cores = Some(parsed);
                    }
                }
                _ => {}
            }
        }
    }
    flush(
        &mut cur_phys,
        &mut cur_core,
        &mut cur_cpu_cores,
        &mut pairs,
        &mut fallback_cores,
    );

    if !pairs.is_empty() {
        return Some(pairs.len());
    }
    if !fallback_cores.is_empty() {
        let total: usize = fallback_cores.iter().map(|&(_, n)| n).sum();
        if total > 0 {
            return Some(total);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn probe_linux_sched_affinity() -> Option<Vec<usize>> {
    // SAFETY: `libc::cpu_set_t` is a C POD bitmask valid when zero-initialized;
    // `CPU_ZERO` initializes the local stack buffer `set`.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_ZERO(&mut set) };
    // SAFETY: `set` is a valid `cpu_set_t` buffer of exact size `size_of::<cpu_set_t>()`
    // passed to `sched_getaffinity` for the current process (`pid = 0`).
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc != 0 {
        return None;
    }
    let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
    let mut cpus = Vec::new();
    for cpu in 0..max_cpus {
        // SAFETY: `cpu < max_cpus` is within the valid bit range of `set`.
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            cpus.push(cpu);
        }
    }
    if cpus.is_empty() { None } else { Some(cpus) }
}

fn probe_pinned_cores() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Some(cpus) = probe_linux_sched_affinity() {
            return format_cpu_list(&cpus);
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(list) = parse_linux_cpus_allowed_list(&status)
        {
            return list;
        }
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessAffinityMask};
        let mut proc_mask: usize = 0;
        let mut sys_mask: usize = 0;
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and both mask
        // out-pointers reference initialized stack variables.
        if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut proc_mask, &mut sys_mask) }
            != 0
            && proc_mask != 0
        {
            let mut cpus = Vec::new();
            for bit in 0..(usize::BITS as usize) {
                if (proc_mask & (1usize << bit)) != 0 {
                    cpus.push(bit);
                }
            }
            if !cpus.is_empty() {
                return format_cpu_list(&cpus);
            }
        }
    }
    if let Ok(env_val) = std::env::var("AEGIS_PINNED_CORES") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unpinned".to_string()
}

fn probe_python_version_cli(program: &str) -> Option<String> {
    let output = Command::new(program).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Some(ver) = parse_python_version_output(&stdout) {
        return Some(ver);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_python_version_output(&stderr)
}

fn probe_python_version() -> String {
    if let Ok(val) = std::env::var("AEGIS_PYTHON_VERSION") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(val) = option_env!("AEGIS_PYTHON_VERSION") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    static CACHED_PYTHON_VERSION: OnceLock<String> = OnceLock::new();
    CACHED_PYTHON_VERSION
        .get_or_init(|| {
            let candidates: &[&str] = if cfg!(windows) {
                &["python", "py"]
            } else {
                &["python3", "python"]
            };
            for candidate in candidates {
                if let Some(ver) = probe_python_version_cli(candidate) {
                    return ver;
                }
            }
            "unknown".to_string()
        })
        .clone()
}

fn probe_allocator() -> String {
    let explicit = std::env::var("AEGIS_ALLOCATOR")
        .ok()
        .or_else(|| option_env!("AEGIS_ALLOCATOR").map(str::to_string));
    let preload = std::env::var("LD_PRELOAD")
        .ok()
        .or_else(|| std::env::var("DYLD_INSERT_LIBRARIES").ok());
    let malloc_conf = std::env::var("MALLOC_CONF").ok();
    detect_allocator_from_env(
        explicit.as_deref(),
        preload.as_deref(),
        malloc_conf.as_deref(),
    )
}

#[cfg(unix)]
fn probe_load_avg() -> Option<f64> {
    let mut loads = [0.0f64; 3];
    // SAFETY: `getloadavg` writes up to `nelem` (`3`) finite `c_double` entries into `loads`.
    let rc = unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) };
    if rc >= 1 && loads[0].is_finite() && loads[0] >= 0.0 {
        Some(loads[0])
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn probe_load_avg() -> Option<f64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    #[inline]
    fn ft_to_u64(ft: FILETIME) -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    let logical_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(0);
    if logical_cpus == 0 {
        return None;
    }
    let mut idle0 = FILETIME::default();
    let mut kernel0 = FILETIME::default();
    let mut user0 = FILETIME::default();
    // SAFETY: valid mutable `FILETIME` pointers for synchronous Win32 query.
    if unsafe { GetSystemTimes(&mut idle0, &mut kernel0, &mut user0) } == 0 {
        return None;
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut idle1 = FILETIME::default();
    let mut kernel1 = FILETIME::default();
    let mut user1 = FILETIME::default();
    // SAFETY: valid mutable `FILETIME` pointers for synchronous Win32 query.
    if unsafe { GetSystemTimes(&mut idle1, &mut kernel1, &mut user1) } == 0 {
        return None;
    }
    compute_windows_load_avg(
        ft_to_u64(idle0),
        ft_to_u64(kernel0),
        ft_to_u64(user0),
        ft_to_u64(idle1),
        ft_to_u64(kernel1),
        ft_to_u64(user1),
        logical_cpus,
    )
}

#[cfg(not(any(unix, target_os = "windows")))]
fn probe_load_avg() -> Option<f64> {
    None
}

#[cfg(target_os = "linux")]
fn probe_median_cpu_mhz() -> Option<f64> {
    let cpufreq = std::path::Path::new("/sys/devices/system/cpu/cpufreq");
    let entries = std::fs::read_dir(cpufreq).ok()?;
    let mut khz = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("policy") {
            continue;
        }
        let dir = entry.path();
        let raw = std::fs::read_to_string(dir.join("cpuinfo_cur_freq"))
            .or_else(|_| std::fs::read_to_string(dir.join("scaling_cur_freq")))
            .ok();
        if let Some(val) = raw.and_then(|s| s.trim().parse::<u64>().ok())
            && val > 0
        {
            khz.push(val);
        }
    }
    if khz.is_empty() {
        return None;
    }
    khz.sort_unstable();
    let mid = khz.len() / 2;
    let median_khz = if khz.len() % 2 == 1 {
        khz[mid] as f64
    } else {
        (khz[mid - 1] as f64 + khz[mid] as f64) * 0.5
    };
    Some(median_khz / 1_000.0)
}

#[cfg(target_os = "windows")]
fn probe_median_cpu_mhz() -> Option<f64> {
    use windows_sys::Win32::System::Power::{
        CallNtPowerInformation, PROCESSOR_POWER_INFORMATION, ProcessorInformation,
    };

    let n_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(0);
    if n_cpus == 0 {
        return None;
    }
    let mut infos = vec![PROCESSOR_POWER_INFORMATION::default(); n_cpus];
    let byte_len = u32::try_from(
        infos
            .len()
            .checked_mul(std::mem::size_of::<PROCESSOR_POWER_INFORMATION>())?,
    )
    .ok()?;
    // SAFETY: `infos` is a contiguous writable buffer sized to `n_cpus` entries of
    // `PROCESSOR_POWER_INFORMATION` as required by `CallNtPowerInformation(ProcessorInformation)`.
    let status = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            std::ptr::null(),
            0,
            infos.as_mut_ptr().cast(),
            byte_len,
        )
    };
    if status != 0 {
        return None;
    }
    let mut mhz: Vec<u32> = infos
        .iter()
        .map(|info| {
            if info.CurrentMhz > 0 {
                info.CurrentMhz
            } else {
                info.MaxMhz
            }
        })
        .filter(|&v| v > 0)
        .collect();
    if mhz.is_empty() {
        return None;
    }
    mhz.sort_unstable();
    let mid = mhz.len() / 2;
    let median = if mhz.len() % 2 == 1 {
        mhz[mid] as f64
    } else {
        (mhz[mid - 1] as f64 + mhz[mid] as f64) * 0.5
    };
    Some(median)
}

#[cfg(target_os = "macos")]
fn probe_median_cpu_mhz() -> Option<f64> {
    let hz = run_trimmed("sysctl", &["-n", "hw.cpufrequency"])
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)?;
    Some((hz as f64) / 1_000_000.0)
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn probe_median_cpu_mhz() -> Option<f64> {
    None
}

#[cfg(target_os = "linux")]
fn probe_linux_steal_jiffies() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_steal(&stat)
}

#[cfg(not(target_os = "linux"))]
fn probe_linux_steal_jiffies() -> Option<(u64, u64)> {
    None
}

pub fn parse_proc_stat_steal(proc_stat: &str) -> Option<(u64, u64)> {
    let line = proc_stat.lines().find(|l| l.starts_with("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|tok| tok.parse::<u64>().ok())
        .collect();
    if fields.len() < 8 {
        return None;
    }
    let steal = fields[7];
    let total: u64 = fields.iter().copied().sum();
    Some((steal, total))
}

#[cfg(target_os = "macos")]
fn probe_darwin_thermal_state() -> Option<String> {
    if let Some(out) = run_trimmed("pmset", &["-g", "therm"])
        && let Some(parsed) = parse_darwin_pmset_therm(&out)
    {
        return Some(parsed);
    }
    if let Some(level) = run_trimmed("sysctl", &["-n", "machdep.xcpm.cpu_thermal_level"])
        && let Ok(val) = level.parse::<u32>()
    {
        return Some(
            match val {
                0 => "nominal",
                1..=30 => "fair",
                31..=70 => "serious",
                _ => "critical",
            }
            .to_string(),
        );
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn probe_darwin_thermal_state() -> Option<String> {
    None
}

pub fn parse_darwin_pmset_therm(output: &str) -> Option<String> {
    let lower = output.to_ascii_lowercase();
    for line in lower.lines() {
        if let Some(rest) = line.split("cpu_speed_limit").nth(1)
            && let Some(num) = rest
                .split(|c: char| !c.is_ascii_digit())
                .find(|tok| !tok.is_empty())
                .and_then(|tok| tok.parse::<u32>().ok())
        {
            return Some(
                match num {
                    100.. => "nominal",
                    80..=99 => "fair",
                    50..=79 => "serious",
                    _ => "critical",
                }
                .to_string(),
            );
        }
    }
    if lower.contains("no thermal warning") {
        return Some("nominal".to_string());
    }
    if lower.contains("thermal") && lower.contains("warning") {
        return Some("serious".to_string());
    }
    None
}

fn probe_virtualization() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(product) = std::fs::read_to_string("/sys/class/dmi/id/product_name") {
            let lower = product.trim().to_ascii_lowercase();
            if lower.contains("google compute engine") {
                return Some("gce".to_string());
            }
            if lower.contains("kvm") || lower.contains("qemu") {
                return Some("kvm".to_string());
            }
        }
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo")
            && cpuinfo.contains("hypervisor")
        {
            return Some("hypervisor".to_string());
        }
    }
    None
}

fn probe_cpu_governor() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(gov) =
            std::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        {
            let trimmed = gov.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        return "apple-pmu".to_string();
    }
    #[allow(unreachable_code)]
    "unknown".to_string()
}

#[cfg(target_os = "linux")]
fn probe_linux_physical_cpus(cpuinfo: Option<&str>) -> Option<usize> {
    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
        let mut pairs: BTreeSet<(u32, u32)> = BTreeSet::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let Some(suffix) = name_str.strip_prefix("cpu") else {
                continue;
            };
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let topology = entry.path().join("topology");
            let Ok(core_raw) = std::fs::read_to_string(topology.join("core_id")) else {
                continue;
            };
            let Ok(core_id) = core_raw.trim().parse::<u32>() else {
                continue;
            };
            let pkg_id = std::fs::read_to_string(topology.join("physical_package_id"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            pairs.insert((pkg_id, core_id));
        }
        if !pairs.is_empty() {
            return Some(pairs.len());
        }
    }
    cpuinfo.and_then(parse_linux_physical_cores_from_cpuinfo)
}

fn probe_cpu_and_ram() -> (String, Option<usize>, u64) {
    #[cfg(target_os = "macos")]
    {
        let model = run_trimmed("sysctl", &["-n", "machdep.cpu.brand_string"])
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let physical =
            run_trimmed("sysctl", &["-n", "hw.physicalcpu"]).and_then(|s| s.parse::<usize>().ok());
        let ram = run_trimmed("sysctl", &["-n", "hw.memsize"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        (model, physical, ram)
    }
    #[cfg(target_os = "linux")]
    {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok();
        let model = cpuinfo
            .as_deref()
            .and_then(|txt| {
                txt.lines()
                    .find(|l| l.starts_with("model name") || l.starts_with("Hardware"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let physical = probe_linux_physical_cpus(cpuinfo.as_deref());
        let ram = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|txt| {
                txt.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .map(|kb| kb.saturating_mul(1024))
            })
            .unwrap_or(0);
        (model, physical, ram)
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::SystemInformation::{
            GetLogicalProcessorInformation, GlobalMemoryStatusEx, MEMORYSTATUSEX,
            RelationProcessorCore, SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
        };
        let model = std::env::var("PROCESSOR_IDENTIFIER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let ram = {
            let mut status = MEMORYSTATUSEX {
                dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                dwMemoryLoad: 0,
                ullTotalPhys: 0,
                ullAvailPhys: 0,
                ullTotalPageFile: 0,
                ullAvailPageFile: 0,
                ullTotalVirtual: 0,
                ullAvailVirtual: 0,
                ullAvailExtendedVirtual: 0,
            };
            // SAFETY: `status` is initialized with exact struct size for synchronous Win32 query.
            if unsafe { GlobalMemoryStatusEx(&mut status) } != 0 {
                status.ullTotalPhys
            } else {
                0
            }
        };
        let physical = {
            let mut returned_bytes: u32 = 0;
            // SAFETY: probing required buffer size with null pointer and zero length.
            unsafe {
                let _ = GetLogicalProcessorInformation(std::ptr::null_mut(), &mut returned_bytes);
            }
            let elem_size = std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>();
            if (returned_bytes as usize) >= elem_size {
                let count = (returned_bytes as usize).div_ceil(elem_size);
                // SAFETY: `SYSTEM_LOGICAL_PROCESSOR_INFORMATION` is a C POD struct valid when zeroed.
                let mut entries: Vec<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> =
                    vec![unsafe { std::mem::zeroed() }; count];
                // SAFETY: `entries` has `count * elem_size >= returned_bytes` writable bytes.
                if unsafe {
                    GetLogicalProcessorInformation(entries.as_mut_ptr(), &mut returned_bytes)
                } != 0
                {
                    let valid = (returned_bytes as usize) / elem_size;
                    let cores = entries[..valid]
                        .iter()
                        .filter(|info| info.Relationship == RelationProcessorCore)
                        .count();
                    if cores > 0 { Some(cores) } else { None }
                } else {
                    None
                }
            } else {
                None
            }
        };
        (model, physical, ram)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        (std::env::consts::ARCH.to_string(), None, 0)
    }
}
