//! Canonical V3 benchmark harness: paired AB/BA randomized execution, HDR logging,
//! BCa bootstrap + Holm-Bonferroni correction, peak RSS probing, zero-host-path
//! sanitization, and CSV/JSON summary matrix writers.

use aegis_bench::{
    ContaminationVerdict, DEFAULT_BOOTSTRAP_RESAMPLES, DistributionV3, EffectDirection,
    EnvironmentCheckReport, EnvironmentFingerprintV3, EstimandKind, HdrHistogramLog,
    InLoopOutputAccumulator, LatencyPercentiles, MIN_DEV_BOOTSTRAP_RESAMPLES, MetricDirection,
    OpenLoopReport, PairedComparisonV3, SensitivitySelfTestReport, SesoiPolicy, SutCanaryReport,
    apply_holm_bonferroni_to_comparisons, evaluate_paired_comparison_v3_configured, sha256_hex,
};
use aegis_bench_datasets::{DatasetManifest, IrMetrics, ScaleTier, SplitMix64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

pub const SUITE_REPORT_SCHEMA_V3: &str = "aegis-bench-suite-v3";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HardwareTier {
    H0,
    H1,
    H2,
}

impl HardwareTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H0 => "H0",
            Self::H1 => "H1",
            Self::H2 => "H2",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "H0" => Ok(Self::H0),
            "H1" => Ok(Self::H1),
            "H2" => Ok(Self::H2),
            other => Err(format!(
                "invalid hardware tier '{other}' (expected H0|H1|H2)"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SuiteRunConfig {
    pub tier: HardwareTier,
    pub ci_mode: bool,
    pub proven_requested: bool,
    pub seed: u64,
    pub resamples: usize,
    pub alpha: f64,
    pub warmup_iters: usize,
    pub paired_blocks: usize,
    pub repo_root: Option<std::path::PathBuf>,
}

impl SuiteRunConfig {
    pub fn new(
        tier: HardwareTier,
        ci_mode: bool,
        proven_requested: bool,
        seed: u64,
        repo_root: Option<std::path::PathBuf>,
    ) -> Self {
        let resamples = if ci_mode || proven_requested {
            DEFAULT_BOOTSTRAP_RESAMPLES
        } else {
            MIN_DEV_BOOTSTRAP_RESAMPLES
        };
        let paired_blocks = match (tier, ci_mode || proven_requested) {
            (_, true) => 40,
            (HardwareTier::H0, false) => 36,
            _ => 24,
        };
        Self {
            tier,
            ci_mode,
            proven_requested,
            seed,
            resamples,
            alpha: 0.05,
            warmup_iters: 6,
            paired_blocks,
            repo_root,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComparatorCrateInfo {
    pub crate_name: String,
    pub version: String,
    pub license: String,
    pub pillar: String,
}

pub fn external_comparator_inventory() -> Vec<ComparatorCrateInfo> {
    vec![
        ComparatorCrateInfo {
            crate_name: "serde_json".into(),
            version: "1.0".into(),
            license: "MIT OR Apache-2.0".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "simd-json".into(),
            version: "0.14".into(),
            license: "Apache-2.0 OR MIT".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "rkyv".into(),
            version: "0.8".into(),
            license: "MIT".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "flatbuffers".into(),
            version: "25.12".into(),
            license: "Apache-2.0".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "postcard".into(),
            version: "1.1".into(),
            license: "MIT OR Apache-2.0".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "bincode".into(),
            version: "1.3".into(),
            license: "MIT".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "prost".into(),
            version: "0.13".into(),
            license: "Apache-2.0".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "ciborium".into(),
            version: "0.2.2".into(),
            license: "Apache-2.0".into(),
            pillar: "serialization".into(),
        },
        ComparatorCrateInfo {
            crate_name: "rusqlite".into(),
            version: "0.42".into(),
            license: "MIT".into(),
            pillar: "storage_replay,search_hybrid".into(),
        },
        ComparatorCrateInfo {
            crate_name: "redb".into(),
            version: "2.6".into(),
            license: "MIT OR Apache-2.0".into(),
            pillar: "storage_replay".into(),
        },
        ComparatorCrateInfo {
            crate_name: "fjall".into(),
            version: "2.11".into(),
            license: "MIT OR Apache-2.0".into(),
            pillar: "storage_replay".into(),
        },
        ComparatorCrateInfo {
            crate_name: "arrow".into(),
            version: "60".into(),
            license: "Apache-2.0".into(),
            pillar: "storage_replay".into(),
        },
        ComparatorCrateInfo {
            crate_name: "tantivy".into(),
            version: "0.22".into(),
            license: "MIT".into(),
            pillar: "search_hybrid".into(),
        },
        ComparatorCrateInfo {
            crate_name: "instant-distance".into(),
            version: "0.6".into(),
            license: "MIT".into(),
            pillar: "search_hybrid".into(),
        },
        ComparatorCrateInfo {
            crate_name: "wasmtime".into(),
            version: "50.0.4".into(),
            license: "Apache-2.0 WITH LLVM-exception".into(),
            pillar: "sandbox_os".into(),
        },
    ]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HdrLogArtifact {
    pub arm_id: String,
    pub pillar: String,
    pub scale: ScaleTier,
    pub summary: LatencyPercentiles,
    pub quantiles_ns: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComparatorArmResult {
    pub arm_id: String,
    pub pillar: String,
    pub workload: String,
    pub scale: ScaleTier,
    pub is_aegis: bool,
    pub samples: usize,
    pub latency: LatencyPercentiles,
    pub distribution: Option<DistributionV3>,
    pub throughput_ops_per_sec: f64,
    pub throughput_mib_per_sec: Option<f64>,
    pub wire_bytes: Option<u64>,
    pub peak_rss_kib: Option<u64>,
    pub build_time_ms: Option<f64>,
    pub quality_metrics: Option<IrMetrics>,
    pub output_digest: String,
    pub distinct_output_digests: usize,
    pub validator_passed: bool,
    pub hdr_log_rel_path: Option<String>,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairedWinnerRow {
    pub pillar: String,
    pub scale: ScaleTier,
    pub comparison_id: String,
    pub baseline_arm: String,
    pub challenger_arm: String,
    pub baseline_p50_ns: f64,
    pub challenger_p50_ns: f64,
    pub p50_speedup_x: f64,
    pub baseline_p99_ns: f64,
    pub challenger_p99_ns: f64,
    pub raw_p_value: f64,
    pub adjusted_p_value: f64,
    pub cliffs_delta: f64,
    pub matched_rank_biserial: f64,
    pub effect_direction: EffectDirection,
    pub practical_improvement_proven: bool,
    pub winner: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PillarReportV3 {
    pub pillar: String,
    pub scale: ScaleTier,
    pub dataset_manifests: Vec<DatasetManifest>,
    pub arms: Vec<ComparatorArmResult>,
    pub paired_comparisons: Vec<PairedComparisonV3>,
    pub winner_rows: Vec<PairedWinnerRow>,
    pub open_loop_reports: Vec<OpenLoopReport>,
    pub extra_metrics: BTreeMap<String, serde_json::Value>,
    pub passed: bool,
    pub notes: Vec<String>,
    #[serde(skip)]
    pub hdr_artifacts: Vec<(String, HdrLogArtifact)>,
}

impl PillarReportV3 {
    pub fn new(pillar: impl Into<String>, scale: ScaleTier) -> Self {
        Self {
            pillar: pillar.into(),
            scale,
            dataset_manifests: Vec::new(),
            arms: Vec::new(),
            paired_comparisons: Vec::new(),
            winner_rows: Vec::new(),
            open_loop_reports: Vec::new(),
            extra_metrics: BTreeMap::new(),
            passed: true,
            notes: Vec::new(),
            hdr_artifacts: Vec::new(),
        }
    }

    /// Apply Holm-Bonferroni correction across ALL paired comparisons in this pillar
    /// and populate the structured [`PairedWinnerRow`] table.
    pub fn finalize_holm_and_winners(&mut self, pair_labels: &[(String, String)]) {
        if self.paired_comparisons.is_empty() {
            return;
        }
        if let Err(err) = apply_holm_bonferroni_to_comparisons(&mut self.paired_comparisons) {
            self.notes.push(format!("holm_bonferroni_warning: {err}"));
            return;
        }
        self.winner_rows.clear();
        for (idx, comp) in self.paired_comparisons.iter().enumerate() {
            let (base_name, chal_name) = pair_labels
                .get(idx)
                .cloned()
                .unwrap_or_else(|| ("baseline".to_string(), "challenger".to_string()));
            let base_p50 = comp.arm_a.p50_ns;
            let chal_p50 = comp.arm_b.p50_ns;
            let speedup = if chal_p50 > 0.0 {
                base_p50 / chal_p50
            } else {
                0.0
            };
            let winner = match comp.effect_direction {
                EffectDirection::Improvement => chal_name.clone(),
                EffectDirection::Regression => base_name.clone(),
                EffectDirection::NoSignificantChange => "TIE_NO_SIG_DIFF".to_string(),
            };
            self.winner_rows.push(PairedWinnerRow {
                pillar: self.pillar.clone(),
                scale: self.scale,
                comparison_id: comp.metric_name.clone(),
                baseline_arm: base_name,
                challenger_arm: chal_name,
                baseline_p50_ns: base_p50,
                challenger_p50_ns: chal_p50,
                p50_speedup_x: speedup,
                baseline_p99_ns: comp.arm_a.p99_ns,
                challenger_p99_ns: comp.arm_b.p99_ns,
                raw_p_value: comp.raw_p_value,
                adjusted_p_value: comp.adjusted_p_value,
                cliffs_delta: comp.cliffs_delta.delta,
                matched_rank_biserial: comp.matched_rank_biserial,
                effect_direction: comp.effect_direction,
                practical_improvement_proven: comp.practical_improvement_proven,
                winner,
            });
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuiteReportV3 {
    pub schema: String,
    pub hardware_tier: HardwareTier,
    pub ci_mode: bool,
    pub proven_requested: bool,
    pub verdict_label: String,
    pub verdict_reasons: Vec<String>,
    pub git_sha: String,
    pub environment: EnvironmentFingerprintV3,
    pub environment_check: EnvironmentCheckReport,
    pub canary_self_test: Option<SensitivitySelfTestReport>,
    pub sut_canary: Option<SutCanaryReport>,
    pub scales_executed: Vec<ScaleTier>,
    pub pillars_executed: Vec<String>,
    pub comparator_crates: Vec<ComparatorCrateInfo>,
    pub pillars: Vec<PillarReportV3>,
    pub winner_table: Vec<PairedWinnerRow>,
    pub artifact_sha256: String,
}

/// Measure a single benchmark arm cleanly:
/// - runs `warmup` untimed iterations
/// - times ONLY the SUT closure (`Instant::elapsed()` stops BEFORE `InLoopOutputAccumulator::fold_iteration`)
/// - records every iteration into `HdrHistogramLog` and returns raw sample vector + `ComparatorArmResult`.
#[allow(clippy::too_many_arguments)]
pub fn measure_single_arm<F>(
    pillar: &str,
    workload: &str,
    arm_id: &str,
    scale: ScaleTier,
    is_aegis: bool,
    bytes_per_op: Option<u64>,
    wire_bytes: Option<u64>,
    cfg: &SuiteRunConfig,
    mut op: F,
) -> (ComparatorArmResult, Vec<f64>, HdrLogArtifact)
where
    F: FnMut(usize) -> Result<Vec<u8>, String>,
{
    for w in 0..cfg.warmup_iters {
        if let Ok(out) = op(w) {
            std::hint::black_box(out);
        }
    }

    let n = cfg.paired_blocks.max(12);
    let mut samples_ns = Vec::with_capacity(n);
    let mut hist = HdrHistogramLog::new();
    let mut acc = InLoopOutputAccumulator::new();
    let mut validator_passed = true;

    for iter in 0..n {
        let t0 = Instant::now();
        let res = std::hint::black_box(op(iter));
        let elapsed_ns = t0.elapsed().as_nanos().max(1) as f64;
        match res {
            Ok(out_bytes) => {
                if out_bytes.is_empty() {
                    validator_passed = false;
                }
                acc.fold_iteration(iter, arm_id, &out_bytes);
            }
            Err(_) => {
                validator_passed = false;
                acc.fold_iteration(iter, arm_id, b"ERR");
            }
        }
        hist.record_ns(elapsed_ns.round().max(1.0) as u64);
        samples_ns.push(elapsed_ns);
    }

    let latency = hist.summary();
    let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let dist = match DistributionV3::from_samples(
        &format!("{pillar}::{workload}::{arm_id}"),
        &samples_ns,
        cfg.alpha,
        cfg.resamples,
        cfg.seed ^ (n as u64),
    ) {
        Ok(summary) => Some(summary),
        Err(err) => {
            validator_passed = false;
            extra.insert(
                "distribution_v3_error".to_string(),
                serde_json::json!(err.to_string()),
            );
            None
        }
    };

    let throughput_ops_per_sec = if latency.p50_ns > 0.0 {
        1_000_000_000.0 / latency.p50_ns
    } else {
        0.0
    };
    let throughput_mib_per_sec = bytes_per_op.map(|b| {
        if latency.p50_ns > 0.0 {
            ((b as f64) / (1024.0 * 1024.0)) / (latency.p50_ns / 1_000_000_000.0)
        } else {
            0.0
        }
    });

    let hdr_rel = format!("hdr/{pillar}_{}_{arm_id}.hdr.json", scale.as_str());
    let hdr_artifact = build_hdr_artifact(arm_id, pillar, scale, &hist);

    let arm = ComparatorArmResult {
        arm_id: arm_id.to_string(),
        pillar: pillar.to_string(),
        workload: workload.to_string(),
        scale,
        is_aegis,
        samples: n,
        latency,
        distribution: dist,
        throughput_ops_per_sec,
        throughput_mib_per_sec,
        wire_bytes,
        peak_rss_kib: current_peak_rss_kib(),
        build_time_ms: None,
        quality_metrics: None,
        output_digest: acc.digest().to_string(),
        distinct_output_digests: acc.distinct_digest_count(),
        validator_passed,
        hdr_log_rel_path: Some(hdr_rel),
        extra,
    };

    (arm, samples_ns, hdr_artifact)
}

/// Paired AB/BA randomized interleaved comparison between `arm_a` (baseline) and `arm_b`
/// (challenger/AEGIS) on identical inputs, eliminating drift and thermal order bias.
#[allow(clippy::too_many_arguments, dead_code)]
pub fn run_paired_ab_ba<FA, FB>(
    pillar: &str,
    comparison_id: &str,
    scale: ScaleTier,
    cfg: &SuiteRunConfig,
    mut op_a: FA,
    mut op_b: FB,
) -> Result<(Vec<f64>, Vec<f64>, PairedComparisonV3), String>
where
    FA: FnMut(usize) -> Result<Vec<u8>, String>,
    FB: FnMut(usize) -> Result<Vec<u8>, String>,
{
    for w in 0..cfg.warmup_iters {
        if let Ok(a) = op_a(w) {
            std::hint::black_box(a);
        }
        if let Ok(b) = op_b(w) {
            std::hint::black_box(b);
        }
    }

    let blocks = cfg.paired_blocks.max(12);
    let mut rng = SplitMix64::from_label(cfg.seed, comparison_id, blocks as u64);
    let mut samples_a = Vec::with_capacity(blocks);
    let mut samples_b = Vec::with_capacity(blocks);
    let mut acc_a = InLoopOutputAccumulator::new();
    let mut acc_b = InLoopOutputAccumulator::new();

    for blk in 0..blocks {
        let run_a_first = (rng.next_u64() & 1) == 0;
        if run_a_first {
            let t0 = Instant::now();
            let ra = std::hint::black_box(op_a(blk));
            let dt_a = t0.elapsed().as_nanos().max(1) as f64;
            if let Ok(bytes) = ra {
                acc_a.fold_iteration(blk, "A", &bytes);
            }
            samples_a.push(dt_a);

            let t1 = Instant::now();
            let rb = std::hint::black_box(op_b(blk));
            let dt_b = t1.elapsed().as_nanos().max(1) as f64;
            if let Ok(bytes) = rb {
                acc_b.fold_iteration(blk, "B", &bytes);
            }
            samples_b.push(dt_b);
        } else {
            let t1 = Instant::now();
            let rb = std::hint::black_box(op_b(blk));
            let dt_b = t1.elapsed().as_nanos().max(1) as f64;
            if let Ok(bytes) = rb {
                acc_b.fold_iteration(blk, "B", &bytes);
            }
            samples_b.push(dt_b);

            let t0 = Instant::now();
            let ra = std::hint::black_box(op_a(blk));
            let dt_a = t0.elapsed().as_nanos().max(1) as f64;
            if let Ok(bytes) = ra {
                acc_a.fold_iteration(blk, "A", &bytes);
            }
            samples_a.push(dt_a);
        }
    }

    let comp = evaluate_paired_comparison_v3_configured(
        &format!("{pillar}::{}_{comparison_id}", scale.as_str()),
        &samples_a,
        &samples_b,
        cfg.alpha,
        cfg.resamples,
        &SesoiPolicy::default(),
        cfg.seed ^ (blocks as u64),
        EstimandKind::P50,
        MetricDirection::LowerIsBetter,
        None,
        false,
    )
    .map_err(|e| format!("paired comparison failed for {comparison_id}: {e}"))?;

    Ok((samples_a, samples_b, comp))
}

/// Evaluate paired V3 comparison from pre-collected paired sample vectors (when both arms
/// were measured across identical trial blocks).
pub fn compare_collected_samples(
    pillar: &str,
    comparison_id: &str,
    scale: ScaleTier,
    samples_a: &[f64],
    samples_b: &[f64],
    cfg: &SuiteRunConfig,
) -> Result<PairedComparisonV3, String> {
    let n = samples_a.len().min(samples_b.len());
    evaluate_paired_comparison_v3_configured(
        &format!("{pillar}::{}_{comparison_id}", scale.as_str()),
        &samples_a[..n],
        &samples_b[..n],
        cfg.alpha,
        cfg.resamples,
        &SesoiPolicy::default(),
        cfg.seed ^ (n as u64),
        EstimandKind::P50,
        MetricDirection::LowerIsBetter,
        None,
        false,
    )
    .map_err(|e| format!("paired comparison failed for {comparison_id}: {e}"))
}

pub fn build_hdr_artifact(
    arm_id: &str,
    pillar: &str,
    scale: ScaleTier,
    hist: &HdrHistogramLog,
) -> HdrLogArtifact {
    let mut quantiles_ns = BTreeMap::new();
    for (label, q) in [
        ("p01", 0.01),
        ("p10", 0.10),
        ("p25", 0.25),
        ("p50", 0.50),
        ("p75", 0.75),
        ("p90", 0.90),
        ("p95", 0.95),
        ("p99", 0.99),
        ("p99_9", 0.999),
        ("p100", 1.00),
    ] {
        quantiles_ns.insert(label.to_string(), hist.quantile(q));
    }
    HdrLogArtifact {
        arm_id: arm_id.to_string(),
        pillar: pillar.to_string(),
        scale,
        summary: hist.summary(),
        quantiles_ns,
    }
}

/// Query current process peak RSS in KiB cleanly across Linux, macOS, and fallback targets.
pub fn current_peak_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|tok| tok.parse::<u64>().ok());
                    if kb.is_some() {
                        return kb;
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: `rusage` is a plain C POD struct valid when zero-initialized.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        if rc == 0 && usage.ru_maxrss > 0 {
            let raw = usage.ru_maxrss as u64;
            // macOS reports `ru_maxrss` in bytes; Linux/BSD report KiB.
            #[cfg(target_os = "macos")]
            {
                return Some(raw / 1024);
            }
            #[cfg(not(target_os = "macos"))]
            {
                return Some(raw);
            }
        }
    }
    None
}

/// Touch every 4 KiB OS memory page in `buf` with stride-4096 to force real page-table
/// residency and defeat lazy zero-page / page-cache benchmarking illusions.
#[inline]
pub fn touch_all_pages_stride_4096(buf: &[u8]) -> u64 {
    let mut acc = 0u64;
    let mut offset = 0usize;
    while offset < buf.len() {
        acc = acc.wrapping_add(u64::from(buf[offset]));
        offset += 4096;
    }
    if let Some(&last) = buf.last() {
        acc = acc.wrapping_add(u64::from(last));
    }
    std::hint::black_box(acc)
}

/// Verify emitted report text contains ZERO host-specific absolute user paths or private archive markers.
pub fn verify_zero_host_paths(text: &str) -> Result<(), String> {
    let forbidden_markers = [
        concat!("C:", "\\Users\\"),
        concat!("c:", "\\users\\"),
        concat!("C:", "/Users/"),
        concat!("D:", "\\AEGIS-COGNITION"),
        concat!("/", "Users/"),
        concat!(".local", "-private"),
        concat!(".gemini", "/antigravity"),
        concat!(".gemini", "\\antigravity"),
    ];
    for marker in forbidden_markers {
        if text.contains(marker) {
            return Err(format!(
                "anti-leak violation: output artifact contained forbidden host path marker '{marker}'"
            ));
        }
    }
    Ok(())
}

/// Emit `suite_report_v3.json`, `summary_matrix.csv`, `paired_winners.csv`, and per-arm HDR logs.
pub fn write_suite_outputs(output_dir: &Path, report: &mut SuiteReportV3) -> Result<(), String> {
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("failed to create output directory: {e}"))?;
    let hdr_dir = output_dir.join("hdr");
    fs::create_dir_all(&hdr_dir)
        .map_err(|e| format!("failed to create hdr output directory: {e}"))?;

    // Write HDR artifacts first
    for pillar in &report.pillars {
        for (rel_path, artifact) in &pillar.hdr_artifacts {
            let full = output_dir.join(rel_path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating hdr parent dir: {e}"))?;
            }
            let json = serde_json::to_string_pretty(artifact)
                .map_err(|e| format!("failed serializing hdr artifact: {e}"))?;
            verify_zero_host_paths(&json)?;
            fs::write(&full, json).map_err(|e| format!("failed writing hdr artifact: {e}"))?;
        }
    }

    // Compute canonical artifact SHA-256 over report body
    report.artifact_sha256.clear();
    let canonical_pre = serde_json::to_string(report)
        .map_err(|e| format!("failed serializing canonical V3 report: {e}"))?;
    report.artifact_sha256 = sha256_hex(canonical_pre.as_bytes());

    let report_json = serde_json::to_string_pretty(report)
        .map_err(|e| format!("failed formatting V3 JSON report: {e}"))?;
    verify_zero_host_paths(&report_json)?;
    fs::write(output_dir.join("suite_report_v3.json"), &report_json)
        .map_err(|e| format!("failed writing suite_report_v3.json: {e}"))?;

    // Summary CSV matrix
    let mut csv = String::from(
        "pillar,scale,workload,arm_id,is_aegis,samples,p50_ns,p95_ns,p99_ns,mean_ns,ops_per_sec,mib_per_sec,wire_bytes,peak_rss_kib,build_time_ms,ndcg_at_10,mrr,recall_at_10,validator_passed\n",
    );
    for pillar in &report.pillars {
        for arm in &pillar.arms {
            let mib = arm
                .throughput_mib_per_sec
                .map(|v| format!("{v:.3}"))
                .unwrap_or_default();
            let wb = arm.wire_bytes.map(|v| v.to_string()).unwrap_or_default();
            let rss = arm.peak_rss_kib.map(|v| v.to_string()).unwrap_or_default();
            let bms = arm
                .build_time_ms
                .map(|v| format!("{v:.3}"))
                .unwrap_or_default();
            let (ndcg, mrr, rec) = match arm.quality_metrics {
                Some(q) => (
                    format!("{:.4}", q.ndcg_at_10),
                    format!("{:.4}", q.mrr),
                    format!("{:.4}", q.recall_at_10),
                ),
                None => (String::new(), String::new(), String::new()),
            };
            csv.push_str(&format!(
                "{},{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{},{},{},{},{},{}\n",
                arm.pillar,
                arm.scale.as_str(),
                arm.workload,
                arm.arm_id,
                arm.is_aegis,
                arm.samples,
                arm.latency.p50_ns,
                arm.latency.p95_ns,
                arm.latency.p99_ns,
                arm.latency.mean_ns,
                arm.throughput_ops_per_sec,
                mib,
                wb,
                rss,
                bms,
                ndcg,
                mrr,
                rec,
                arm.validator_passed
            ));
        }
    }
    verify_zero_host_paths(&csv)?;
    fs::write(output_dir.join("summary_matrix.csv"), &csv)
        .map_err(|e| format!("failed writing summary_matrix.csv: {e}"))?;

    // Paired AB/BA Holm-Bonferroni winner table CSV
    let mut winners_csv = String::from(
        "pillar,scale,comparison_id,baseline_arm,challenger_arm,baseline_p50_ns,challenger_p50_ns,p50_speedup_x,baseline_p99_ns,challenger_p99_ns,raw_p_value,adjusted_p_value,cliffs_delta,matched_rank_biserial,effect_direction,practical_improvement_proven,winner\n",
    );
    for row in &report.winner_table {
        winners_csv.push_str(&format!(
            "{},{},{},{},{},{:.2},{:.2},{:.4},{:.2},{:.2},{:.6e},{:.6e},{:.4},{:.4},{:?},{},{}\n",
            row.pillar,
            row.scale.as_str(),
            row.comparison_id,
            row.baseline_arm,
            row.challenger_arm,
            row.baseline_p50_ns,
            row.challenger_p50_ns,
            row.p50_speedup_x,
            row.baseline_p99_ns,
            row.challenger_p99_ns,
            row.raw_p_value,
            row.adjusted_p_value,
            row.cliffs_delta,
            row.matched_rank_biserial,
            row.effect_direction,
            row.practical_improvement_proven,
            row.winner,
        ));
    }
    verify_zero_host_paths(&winners_csv)?;
    fs::write(output_dir.join("paired_winners.csv"), &winners_csv)
        .map_err(|e| format!("failed writing paired_winners.csv: {e}"))?;

    Ok(())
}

/// Evaluate strict honest verdict label (`PROVEN` vs `MEASURED` vs `NOT_VERIFIED`).
pub fn compute_honest_verdict(
    proven_requested: bool,
    env_check: &EnvironmentCheckReport,
    canary_ok: bool,
    all_pillars_passed: bool,
) -> (String, Vec<String>) {
    let mut reasons = Vec::new();
    if !all_pillars_passed {
        reasons.push("one_or_more_pillars_failed".to_string());
    }
    if !canary_ok {
        reasons.push("sut_or_sensitivity_canary_failed".to_string());
    }
    if env_check.verdict != ContaminationVerdict::Clean {
        reasons.push(format!("environment_verdict_{:?}", env_check.verdict));
        reasons.extend(env_check.reasons.clone());
    }

    if !all_pillars_passed || !canary_ok {
        return ("NOT_VERIFIED".to_string(), reasons);
    }
    if proven_requested {
        if env_check.verdict == ContaminationVerdict::Clean {
            ("PROVEN".to_string(), reasons)
        } else {
            ("NOT_VERIFIED".to_string(), reasons)
        }
    } else {
        ("MEASURED".to_string(), reasons)
    }
}
