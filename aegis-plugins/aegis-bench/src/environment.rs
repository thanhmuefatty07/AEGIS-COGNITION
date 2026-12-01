use crate::BenchError;
use serde::{Deserialize, Serialize};
use std::process::Command;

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
            median_cpu_mhz: probe_linux_median_cpu_mhz(),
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

    pub fn capture_local_best_effort(network_policy: impl Into<String>) -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(0);
        let os_kernel = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let (git_sha, worktree_clean) = probe_git_state();
        let (cpu_model, physical_cpus, ram_bytes) = probe_cpu_and_ram();
        let cpu_governor = probe_cpu_governor();
        let virtualization = probe_virtualization();
        Self {
            git_sha,
            worktree_clean,
            cpu_model,
            cpu_governor,
            pinned_cores: "unpinned".to_string(),
            logical_cpus,
            physical_cpus,
            ram_bytes,
            os_kernel,
            rustc_version: option_env!("AEGIS_RUSTC_VERSION")
                .unwrap_or("rustc-workspace")
                .to_string(),
            python_version: "unknown".to_string(),
            allocator: "system".to_string(),
            locale: std::env::var("LANG").unwrap_or_else(|_| "C".to_string()),
            network_policy: network_policy.into(),
            pre_run_load_avg: probe_load_avg(),
            post_run_load_avg: None,
            baseline_cpu_mhz: probe_linux_median_cpu_mhz(),
            measured_cpu_mhz: None,
            thermal_state: probe_darwin_thermal_state(),
            cpu_steal_ratio: None,
            virtualization,
            fs_leak_detected: false,
            sandbox_leak_detected: false,
        }
    }

    pub fn capture_interval(
        before: &HostSampleV3,
        after: &HostSampleV3,
        network_policy: impl Into<String>,
    ) -> Self {
        let mut env = Self::capture_local_best_effort(network_policy);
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

#[cfg(not(unix))]
fn probe_load_avg() -> Option<f64> {
    None
}

#[cfg(target_os = "linux")]
fn probe_linux_median_cpu_mhz() -> Option<f64> {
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

#[cfg(not(target_os = "linux"))]
fn probe_linux_median_cpu_mhz() -> Option<f64> {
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
        return (model, physical, ram);
    }
    #[cfg(target_os = "linux")]
    {
        let model = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|txt| {
                txt.lines()
                    .find(|l| l.starts_with("model name") || l.starts_with("Hardware"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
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
        return (model, None, ram);
    }
    #[allow(unreachable_code)]
    (
        std::env::var("PROCESSOR_IDENTIFIER")
            .unwrap_or_else(|_| std::env::consts::ARCH.to_string()),
        None,
        0,
    )
}
