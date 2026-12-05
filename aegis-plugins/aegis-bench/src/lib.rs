pub mod environment;
pub mod open_loop;
pub mod stats;

pub use environment::{
    ContaminationVerdict, EnvironmentCheckReport, EnvironmentFingerprintV3, HostSampleV3,
    compute_steal_ratio, compute_windows_load_avg, detect_allocator_from_env, format_cpu_list,
    parse_darwin_pmset_therm, parse_linux_cpus_allowed_list,
    parse_linux_physical_cores_from_cpuinfo, parse_proc_stat_steal, parse_python_version_output,
};
pub use open_loop::{
    HDR_MAX_VALUE_NS, HdrHistogramLog, LatencyPercentiles, OpenLoopCalibration, OpenLoopConfig,
    OpenLoopHarness, OpenLoopMode, OpenLoopQueueSimulation, OpenLoopReport,
    OpenLoopUtilizationPoint, QueueRejectionReason, generate_poisson_arrivals_ns,
    simulate_open_loop_queue,
};
pub use stats::{
    BcaConfidenceInterval, CliffMagnitude, CliffsDeltaResult, DEFAULT_BOOTSTRAP_RESAMPLES,
    DistributionV3, EffectDirection, EnforcedBenchAttestation, EstimandKind,
    InLoopOutputAccumulator, JACKKNIFE_BLOCK_COUNT, MIN_DEV_BOOTSTRAP_RESAMPLES, MannWhitneyResult,
    McNemarResult, MetricDirection, NewcombeWilsonDiffCi, PairedComparisonV3,
    PairedEstimandComparisonV3, SensitivitySelfTestReport, SesoiPolicy, SutCanaryReport,
    WilcoxonResult, WilsonScoreCi, apply_holm_bonferroni_to_comparisons, bca_confidence_interval,
    bca_confidence_interval_with_min_resamples, blake2b_256_hex, cliffs_delta,
    compute_sut_canary_attestation_hash, evaluate_paired_comparison_v3,
    evaluate_paired_comparison_v3_configured, evaluate_paired_comparison_v3_enforced,
    exact_mcnemar_test, hodges_lehmann_pseudomedian, holm_bonferroni, lemire_bounded_index,
    mann_whitney_u_test, matched_rank_biserial, newcombe_wilson_diff_ci, normal_cdf,
    normal_inv_cdf, pass_at_k_with_bca_ci, quantile_type7_sorted, run_canary_sensitivity_self_test,
    run_sut_canary_check, seed_from_label, sha256_hex, splitmix64_next, unbiased_pass_at_k,
    wilcoxon_signed_rank_test, wilson_score_ci,
};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BenchError {
    #[error("metric missing: {0}")]
    MissingMetric(String),
    #[error("empty sample slice for metric: {0}")]
    EmptySamples(String),
    #[error("invalid sample value for metric: {0}")]
    InvalidSample(String),
    #[error("performance gate failed: {0}")]
    GateFailed(String),
    #[error("insufficient samples for {metric}: required {required}, got {actual}")]
    InsufficientSamples {
        metric: String,
        required: usize,
        actual: usize,
    },
    #[error("invalid benchmark parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("benchmark environment contaminated: {0}")]
    Contaminated(String),
    #[error("benchmark environment observations unavailable: {0}")]
    IncompleteEnvironment(String),
    #[error("benchmark sensitivity check failed: {0}")]
    SensitivityCheckFailed(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EmpiricalDistribution {
    pub sample_count: usize,
    pub mean_ns: f64,
    pub stddev_ns: f64,
    pub min_ns: f64,
    pub p50_ns: f64,
    pub p95_ns: f64,
    pub p99_ns: f64,
    pub max_ns: f64,
    pub bootstrap_p95_ci_low_ns: f64,
    pub bootstrap_p95_ci_high_ns: f64,
}

impl EmpiricalDistribution {
    /// Compute empirical quantiles (`p50`, `p95`, `p99`) and a deterministic
    /// 95% BCa bootstrap confidence interval for `p95_ns` (`resamples >= 200`,
    /// defaulting higher in V3 via `DistributionV3::from_samples`).
    pub fn from_samples(
        metric_name: &str,
        samples_ns: &[f64],
        bootstrap_resamples: usize,
    ) -> Result<Self, BenchError> {
        if samples_ns.is_empty() {
            return Err(BenchError::EmptySamples(metric_name.to_string()));
        }
        if samples_ns.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(BenchError::InvalidSample(metric_name.to_string()));
        }
        let mut sorted = samples_ns.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let n = sorted.len();
        let mean_ns = sorted.iter().sum::<f64>() / (n as f64);
        let variance = if n > 1 {
            sorted
                .iter()
                .map(|x| {
                    let d = *x - mean_ns;
                    d * d
                })
                .sum::<f64>()
                / ((n - 1) as f64)
        } else {
            0.0
        };
        let stddev_ns = variance.sqrt();
        let min_ns = sorted[0];
        let max_ns = sorted[n - 1];
        let p50_ns = quantile_type7_sorted(&sorted, 0.50);
        let p95_ns = quantile_type7_sorted(&sorted, 0.95);
        let p99_ns = quantile_type7_sorted(&sorted, 0.99);

        let (bootstrap_p95_ci_low_ns, bootstrap_p95_ci_high_ns) = if n < 2 {
            (p95_ns, p95_ns)
        } else {
            let resamples = bootstrap_resamples.max(200);
            let ci = bca_confidence_interval_with_min_resamples(
                metric_name,
                samples_ns,
                EstimandKind::P95,
                0.05,
                resamples,
                200,
                0xAE61_5BEE,
            )?;
            (ci.ci_low, ci.ci_high)
        };

        Ok(Self {
            sample_count: n,
            mean_ns,
            stddev_ns,
            min_ns,
            p50_ns,
            p95_ns,
            p99_ns,
            max_ns,
            bootstrap_p95_ci_low_ns,
            bootstrap_p95_ci_high_ns,
        })
    }
}

/// Measure a real closure over `warmup` + `iterations` trials using `Instant::now()`
/// and return its empirical latency distribution (`p50/p95/p99` + 95% BCa CI).
pub fn measure_closure_distribution<F>(
    metric_name: &str,
    warmup: usize,
    iterations: usize,
    mut op: F,
) -> Result<EmpiricalDistribution, BenchError>
where
    F: FnMut(),
{
    let trials = iterations.max(1);
    for _ in 0..warmup {
        std::hint::black_box(&op);
        op();
    }
    let mut samples = Vec::with_capacity(trials);
    for _ in 0..trials {
        let start = std::time::Instant::now();
        op();
        samples.push(start.elapsed().as_secs_f64() * 1_000_000_000.0);
    }
    EmpiricalDistribution::from_samples(metric_name, &samples, MIN_DEV_BOOTSTRAP_RESAMPLES)
}

fn format_payload_tag(idx: usize, buf: &mut [u8; 24]) -> &str {
    buf[0] = b'p';
    if idx == 0 {
        buf[1] = b'0';
        return std::str::from_utf8(&buf[..2]).unwrap_or("p0");
    }
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    let mut value = idx;
    while value > 0 {
        pos -= 1;
        digits[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let len = digits.len() - pos;
    buf[1..1 + len].copy_from_slice(&digits[pos..]);
    std::str::from_utf8(&buf[..1 + len]).unwrap_or("p")
}

/// Measure a real closure while folding every iteration's output bytes into an in-loop
/// SHA-256 accumulator, preventing timing-vs-validation split and dead-code elimination.
pub fn measure_closure_with_output_digest<F>(
    metric_name: &str,
    warmup: usize,
    payloads: &[&[u8]],
    mut op: F,
) -> Result<(EmpiricalDistribution, String, usize), BenchError>
where
    F: FnMut(&[u8]) -> Vec<u8>,
{
    if payloads.is_empty() {
        return Err(BenchError::EmptySamples(metric_name.to_string()));
    }
    for i in 0..warmup {
        let out = op(payloads[i % payloads.len()]);
        std::hint::black_box(out);
    }
    let mut acc = InLoopOutputAccumulator::new();
    let mut samples = Vec::with_capacity(payloads.len());
    let mut tag_buf = [0u8; 24];
    for (idx, payload) in payloads.iter().enumerate() {
        let start = std::time::Instant::now();
        let out = std::hint::black_box(op(payload));
        let elapsed_ns = start.elapsed().as_secs_f64() * 1_000_000_000.0;
        let tag = format_payload_tag(idx, &mut tag_buf);
        acc.fold_iteration(idx, tag, &out);
        samples.push(elapsed_ns);
    }
    let dist =
        EmpiricalDistribution::from_samples(metric_name, &samples, MIN_DEV_BOOTSTRAP_RESAMPLES)?;
    Ok((dist, acc.digest().to_string(), acc.distinct_digest_count()))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchMetric {
    pub name: String,
    pub estimate_ns: f64,
    pub threshold_ns: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub suite_name: String,
    pub metrics: Vec<BenchMetric>,
}

#[derive(Clone, Debug, Default)]
pub struct PerformanceGates {
    thresholds_ns: BTreeMap<String, f64>,
}

impl BenchMetric {
    pub fn passes(&self) -> bool {
        self.estimate_ns <= self.threshold_ns
    }
}

impl PerformanceGates {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_gate(mut self, name: impl Into<String>, threshold_ns: f64) -> Self {
        self.thresholds_ns.insert(name.into(), threshold_ns);
        self
    }

    pub fn plugin_defaults() -> Self {
        Self::new()
            .with_gate("search_single_operation_p95", 50_000_000.0)
            .with_gate("browser_dom_interaction_p95", 100_000_000.0)
            .with_gate("sandbox_startup_p95", 100_000_000.0)
            .with_gate("evidence_binding_verify_p95", 1_000_000.0)
            .with_gate("skill_injection_p95", 5_000_000.0)
    }

    pub fn evaluate(
        &self,
        measurements: &BTreeMap<String, f64>,
    ) -> Result<BenchReport, BenchError> {
        let mut metrics = Vec::new();
        for (name, threshold_ns) in &self.thresholds_ns {
            let estimate_ns = measurements
                .get(name)
                .copied()
                .ok_or_else(|| BenchError::MissingMetric(name.clone()))?;
            let metric = BenchMetric {
                name: name.clone(),
                estimate_ns,
                threshold_ns: *threshold_ns,
            };
            if !metric.passes() {
                return Err(BenchError::GateFailed(name.clone()));
            }
            metrics.push(metric);
        }
        Ok(BenchReport {
            suite_name: "AEGIS Plugin Gates".to_string(),
            metrics,
        })
    }

    /// Evaluate gates directly against raw trial sample vectors, gating on empirical
    /// `p95_ns` (and returning the full `EmpiricalDistribution` map alongside `BenchReport`).
    pub fn evaluate_sample_distributions(
        &self,
        raw_samples: &BTreeMap<String, Vec<f64>>,
        gate_on_ci_upper: bool,
    ) -> Result<(BenchReport, BTreeMap<String, EmpiricalDistribution>), BenchError> {
        let mut metrics = Vec::with_capacity(self.thresholds_ns.len());
        let mut distributions = BTreeMap::new();
        for (name, threshold_ns) in &self.thresholds_ns {
            let samples = raw_samples
                .get(name)
                .ok_or_else(|| BenchError::MissingMetric(name.clone()))?;
            let dist =
                EmpiricalDistribution::from_samples(name, samples, MIN_DEV_BOOTSTRAP_RESAMPLES)?;
            let estimate_ns = if gate_on_ci_upper {
                dist.bootstrap_p95_ci_high_ns
            } else {
                dist.p95_ns
            };
            let metric = BenchMetric {
                name: name.clone(),
                estimate_ns,
                threshold_ns: *threshold_ns,
            };
            if !metric.passes() {
                return Err(BenchError::GateFailed(name.clone()));
            }
            distributions.insert(name.clone(), dist);
            metrics.push(metric);
        }
        Ok((
            BenchReport {
                suite_name: "AEGIS Empirical Plugin Gates".to_string(),
                metrics,
            },
            distributions,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gates_pass_with_bounded_measurements() {
        let gates = PerformanceGates::plugin_defaults();
        let measurements = BTreeMap::from([
            ("search_single_operation_p95".to_string(), 10_000_000.0),
            ("browser_dom_interaction_p95".to_string(), 10_000_000.0),
            ("sandbox_startup_p95".to_string(), 10_000_000.0),
            ("evidence_binding_verify_p95".to_string(), 500_000.0),
            ("skill_injection_p95".to_string(), 1_000_000.0),
        ]);
        let report = gates.evaluate(&measurements).unwrap();
        assert_eq!(report.metrics.len(), 5);
    }

    #[test]
    fn normal_cdf_and_inv_cdf_match_reference_precision() {
        assert!((normal_cdf(0.0) - 0.5).abs() < 1e-15);
        assert!((normal_cdf(1.959963984540054) - 0.975).abs() < 1e-12);
        assert!((normal_cdf(-2.5758293035489004) - 0.005).abs() < 1e-12);
        for p in [0.001, 0.025, 0.1, 0.5, 0.9, 0.975, 0.999] {
            let z = normal_inv_cdf(p);
            assert!((normal_cdf(z) - p).abs() < 1e-12, "p={p}, z={z}");
        }
    }

    #[test]
    fn lemire_unbiased_sampler_covers_range_uniformly() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let bound = 7usize;
        let mut counts = [0usize; 7];
        for _ in 0..70_000 {
            let idx = lemire_bounded_index(&mut state, bound);
            counts[idx] += 1;
        }
        for (i, &c) in counts.iter().enumerate() {
            assert!(
                c > 9_400 && c < 10_600,
                "bucket {i} deviated from uniform 10000: {c}"
            );
        }
    }

    #[test]
    fn bca_honors_alpha_and_detects_non_zero_variance() {
        let samples: Vec<f64> = (1..=250)
            .map(|i| {
                let x = i as f64;
                100.0 + 0.05 * x * x
            })
            .collect();
        let ci_99 = bca_confidence_interval(
            "skewed",
            &samples,
            EstimandKind::P95,
            0.01,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            7,
        )
        .unwrap();
        let ci_90 = bca_confidence_interval(
            "skewed",
            &samples,
            EstimandKind::P95,
            0.10,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            7,
        )
        .unwrap();
        assert_eq!(ci_99.ci_method, "bca");
        assert!(ci_99.ci_low < ci_99.estimate && ci_99.estimate < ci_99.ci_high);
        assert!(
            (ci_99.ci_high - ci_99.ci_low) > (ci_90.ci_high - ci_90.ci_low),
            "99% CI must be wider than 90% CI"
        );
    }

    #[test]
    fn bca_degenerate_zero_variance_vs_bc_zero_accel() {
        let const_samples = vec![42.0; 40];
        let zero_var = bca_confidence_interval(
            "const",
            &const_samples,
            EstimandKind::Mean,
            0.05,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            1,
        )
        .unwrap();
        assert_eq!(zero_var.ci_method, "degenerate_zero_variance");
        assert_eq!(zero_var.ci_low, 42.0);
        assert_eq!(zero_var.ci_high, 42.0);

        // Symmetric data gives a_hat == 0 => bc_zero_accel, non-degenerate interval
        let sym: Vec<f64> = (0..60).map(|i| (i % 10) as f64 + 1.0).collect();
        let sym_ci = bca_confidence_interval(
            "sym",
            &sym,
            EstimandKind::Mean,
            0.05,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            9,
        )
        .unwrap();
        assert!(sym_ci.ci_high > sym_ci.ci_low);
    }

    #[test]
    fn wilcoxon_exact_and_normal_plus_hodges_lehmann_match_analytical_values() {
        // Known paired differences: [1, 2, 3, 4, 5, 6] => W+ = 21, exact 2-sided p = 2*(1/64) = 0.03125
        let a = [10.0, 10.0, 10.0, 10.0, 10.0, 10.0];
        let b = [11.0, 12.0, 13.0, 14.0, 15.0, 16.0];
        let res = wilcoxon_signed_rank_test(&a, &b).unwrap();
        assert!(res.exact);
        assert_eq!(res.w_plus, 21.0);
        assert!((res.p_value - 0.03125).abs() < 1e-12);
        assert!((res.hodges_lehmann_pseudomedian - 3.5).abs() < 1e-12);

        // Large n > 25 triggers tie/zero-corrected normal approx
        let a_big: Vec<f64> = (0..40).map(|i| i as f64).collect();
        let b_big: Vec<f64> = (0..40).map(|i| i as f64 + 2.0).collect();
        let res_big = wilcoxon_signed_rank_test(&a_big, &b_big).unwrap();
        assert!(!res_big.exact);
        assert!(res_big.p_value < 1e-6);
        assert!((res_big.hodges_lehmann_pseudomedian - 2.0).abs() < 1e-12);

        // Verify exact HL matches direct algorithm even on n = 600 > 512 branch
        let diffs_big: Vec<f64> = (1..=600).map(|i| (i as f64) * 0.5).collect();
        let hl_big = hodges_lehmann_pseudomedian(&diffs_big).unwrap();
        // Symmetric around median (0.5 + 300.0)/2 = 150.25
        assert!((hl_big - 150.25).abs() < 1e-9, "hl_big={hl_big}");
    }

    #[test]
    fn mann_whitney_mcnemar_wilson_newcombe_pass_at_k_cliffs_holm_verified() {
        let a = [1.0, 2.0, 3.0, 4.0, 5.0];
        let b = [6.0, 7.0, 8.0, 9.0, 10.0];
        let mw = mann_whitney_u_test(&a, &b).unwrap();
        assert_eq!(mw.u_statistic, 0.0);
        assert!(mw.p_value < 0.02);

        let w = wilson_score_ci(18, 20, 0.05).unwrap();
        assert!((w.proportion - 0.9).abs() < 1e-12);
        assert!(w.ci_low > 0.68 && w.ci_high < 0.99);

        // Exact McNemar: n01=12, n10=1 => 2 * (1 + 13) / 2^13 = 28 / 8192 = 0.00341796875
        let mc = exact_mcnemar_test(12, 1);
        assert!((mc.p_value - (28.0 / 8192.0)).abs() < 1e-12);

        let nw = newcombe_wilson_diff_ci(40, 2, 14, 44, 0.05).unwrap();
        assert!((nw.diff - 0.12).abs() < 1e-12);
        assert!(nw.ci_low > 0.0 && nw.ci_low < nw.diff && nw.diff < nw.ci_high);

        // unbiased pass@k: n=5, c=2, k=2 => 1 - C(3,2)/C(5,2) = 1 - 3/10 = 0.7
        let pk = unbiased_pass_at_k(5, 2, 2).unwrap();
        assert!((pk - 0.7).abs() < 1e-12);

        let cd = cliffs_delta(&a, &b).unwrap();
        assert!((cd.delta - 1.0).abs() < 1e-12);
        assert_eq!(cd.magnitude, CliffMagnitude::Large);

        let adj = holm_bonferroni(&[0.01, 0.04, 0.03]).unwrap();
        assert!((adj[0] - 0.03).abs() < 1e-12);
        assert!((adj[2] - 0.06).abs() < 1e-12);
        assert!((adj[1] - 0.06).abs() < 1e-12);
    }

    #[test]
    fn open_loop_queue_exposes_coordinated_omission_and_hdr_accuracy() {
        let mut hist = HdrHistogramLog::new();
        for v in 1..=10_000u64 {
            hist.record_ns(v * 1_000);
        }
        let s = hist.summary();
        // Relative error within < 0.2% across all quantiles
        assert!((s.p50_ns - 5_000_000.0).abs() / 5_000_000.0 < 0.002);
        assert!((s.p95_ns - 9_500_000.0).abs() / 9_500_000.0 < 0.002);
        assert!((s.p99_ns - 9_900_000.0).abs() / 9_900_000.0 < 0.002);

        // Periodic stall in open-loop service creates queueing pile-up visible in sojourn_p99 >> service_p99
        let mut svc = vec![50_000u64; 1_000];
        svc[200] = 20_000_000; // 20ms stall!
        let sim = simulate_open_loop_queue(&svc, 15_000.0, 1, 2_000, 5_000_000_000, 42).unwrap();
        assert_eq!(sim.admitted, 1_000);
        assert_eq!(sim.completed, 1_000);
        assert_eq!(sim.rejected_queue_full, 0);
        assert!(sim.queued > 50);
        assert!(sim.sojourn_hist.quantile(0.99) > sim.service_hist.quantile(0.99) * 10.0);

        // Full queue triggers explicit rejection counts instead of silent drops
        let sim2 = simulate_open_loop_queue(&svc, 50_000.0, 1, 4, 5_000_000_000, 42).unwrap();
        assert!(sim2.rejected_queue_full > 0 && sim2.admitted + sim2.rejected_queue_full == 1_000);

        // Timed-out slow request must STILL advance worker occupancy (no timeout-teleport backlog erasure)
        let mut overload_svc = vec![50_000u64; 101];
        overload_svc[0] = 20_000_000; // 20ms stall > 10ms timeout
        let sim_to =
            simulate_open_loop_queue(&overload_svc, 5_000.0, 1, 500, 10_000_000, 42).unwrap();
        assert_eq!(
            sim_to.admitted + sim_to.rejected_queue_full,
            overload_svc.len()
        );
        assert!(
            sim_to.queued > 30,
            "timeout-teleport erased overload queueing: queued={}, timed_out={}",
            sim_to.queued,
            sim_to.timed_out
        );
        assert!(
            sim_to.timed_out > 20,
            "timeout-teleport erased subsequent timeouts: timed_out={}, completed={}",
            sim_to.timed_out,
            sim_to.completed
        );
    }

    #[test]
    fn environment_contamination_gate_and_canary_self_test() {
        let mut env = EnvironmentFingerprintV3::capture_local_best_effort("offline");
        env.pre_run_load_avg = None;
        env.post_run_load_avg = None;
        env.baseline_cpu_mhz = None;
        env.measured_cpu_mhz = None;
        env.thermal_state = None;
        env.cpu_steal_ratio = None;
        let incomplete = env.evaluate_contamination(false);
        assert_eq!(incomplete.verdict, ContaminationVerdict::Unknown);
        assert!(incomplete.cpu_frequency_drop_ratio.is_none());
        assert!(matches!(
            env.require_clean(false),
            Err(BenchError::IncompleteEnvironment(_))
        ));
        env.baseline_cpu_mhz = Some(3_600.0);
        env.measured_cpu_mhz = Some(3_500.0);
        env.pre_run_load_avg = Some(0.05);
        env.post_run_load_avg = Some(0.05);
        assert!(env.require_clean(false).is_ok());

        let mut throttled = env.clone();
        throttled.measured_cpu_mhz = Some(2_800.0);
        let err = throttled.require_clean(false).unwrap_err();
        assert!(matches!(err, BenchError::Contaminated(_)));

        let mut overloaded = env.clone();
        overloaded.post_run_load_avg = Some(env.logical_cpus as f64 * 0.5);
        assert!(matches!(
            overloaded.require_clean(false).unwrap_err(),
            BenchError::Contaminated(_)
        ));

        let sensitivity = run_canary_sensitivity_self_test().unwrap();
        assert!(sensitivity.passed);
        assert!(sensitivity.adjusted_p_value <= 0.05);
        assert!(sensitivity.cliffs_delta >= 0.33);
    }

    #[test]
    fn darwin_thermal_and_kvm_steal_telemetry_evaluate_clean_or_contaminated() {
        assert_eq!(
            parse_darwin_pmset_therm("Note: No thermal warning level has been recorded").as_deref(),
            Some("nominal")
        );
        assert_eq!(
            parse_darwin_pmset_therm(
                "Note: No thermal warning level has been recorded\nCPU_Speed_Limit = 70"
            )
            .as_deref(),
            Some("serious")
        );
        assert_eq!(parse_darwin_pmset_therm("pmset: permission denied"), None);
        let s0 = parse_proc_stat_steal("cpu  1000 0 200 8800 0 0 0 10 0 0").unwrap();
        let s1 = parse_proc_stat_steal("cpu  2000 0 400 17600 0 0 0 15 0 0").unwrap();
        let ratio = compute_steal_ratio(Some(s0), Some(s1)).unwrap();
        assert!(ratio < 0.002);

        let before = HostSampleV3 {
            load_avg: Some(0.1),
            median_cpu_mhz: None,
            thermal_state: Some("nominal".to_string()),
            cpu_steal_jiffies: None,
            virtualization: None,
        };
        let after = HostSampleV3 {
            load_avg: Some(0.1),
            median_cpu_mhz: None,
            thermal_state: Some("nominal".to_string()),
            cpu_steal_jiffies: None,
            virtualization: None,
        };
        let darwin_env = EnvironmentFingerprintV3::capture_interval(&before, &after, "offline");
        assert!(darwin_env.require_clean(false).is_ok());

        let mut hot = darwin_env.clone();
        hot.thermal_state = Some("serious".to_string());
        assert!(matches!(
            hot.require_clean(false),
            Err(BenchError::Contaminated(_))
        ));

        let kvm_before = HostSampleV3 {
            load_avg: Some(0.1),
            median_cpu_mhz: None,
            thermal_state: None,
            cpu_steal_jiffies: Some((10, 10_000)),
            virtualization: Some("gce".to_string()),
        };
        let kvm_after_clean = HostSampleV3 {
            load_avg: Some(0.1),
            median_cpu_mhz: None,
            thermal_state: None,
            cpu_steal_jiffies: Some((15, 20_000)),
            virtualization: Some("gce".to_string()),
        };
        let kvm_env =
            EnvironmentFingerprintV3::capture_interval(&kvm_before, &kvm_after_clean, "offline");
        assert!(kvm_env.require_clean(false).is_ok());

        let kvm_after_noisy = HostSampleV3 {
            load_avg: Some(0.1),
            median_cpu_mhz: None,
            thermal_state: None,
            cpu_steal_jiffies: Some((500, 20_000)),
            virtualization: Some("gce".to_string()),
        };
        let noisy_env =
            EnvironmentFingerprintV3::capture_interval(&kvm_before, &kvm_after_noisy, "offline");
        assert!(matches!(
            noisy_env.require_clean(false),
            Err(BenchError::Contaminated(_))
        ));
    }

    #[test]
    fn phase2_paired_v3_direction_rank_biserial_holm_rehash_enforced_and_canary() {
        // 1. FIPS 180-4 SHA-256 NIST reference vector
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // 2. Regression vs Improvement direction & matched rank-biserial + Holm artifact rehash
        let arm_a: Vec<f64> = (0..40).map(|i| 1_000.0 + (i as f64) * 5.0).collect();
        let arm_b_faster: Vec<f64> = arm_a.iter().map(|v| v * 0.75).collect();
        let arm_b_slower: Vec<f64> = arm_a.iter().map(|v| v * 1.25).collect();

        let att = EnforcedBenchAttestation {
            recorded_warmups: 10,
            recorded_paired_blocks: 40,
            output_digest: sha256_hex(b"real-in-loop-output"),
            per_iteration_digest_count: 40,
            distinct_output_digests: 40,
            validator_passed: true,
            sut_provenance_hash: sha256_hex(b"sut-source-v1"),
            canary_attestation_hash: sha256_hex(b"canary-pass-v1"),
        };

        let mut imp = evaluate_paired_comparison_v3_enforced(
            "latency_ns",
            &arm_a,
            &arm_b_faster,
            0.05,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            &SesoiPolicy::default(),
            0x42,
            EstimandKind::P50,
            MetricDirection::LowerIsBetter,
            &att,
        )
        .unwrap();
        let pre_holm_hash = imp.artifact_hash.clone();
        assert!(!imp.holm_applied);
        assert!(!imp.practical_improvement_proven);
        assert!(imp.enforced_gate_passed);
        assert!(imp.unverified_gates.is_empty());
        assert_eq!(imp.primary_estimand, "p50");
        assert!((imp.matched_rank_biserial - (-1.0)).abs() < 1e-12);
        assert_eq!(imp.effect_direction, EffectDirection::Improvement);
        assert!(imp.direction_improved);

        let mut reg = evaluate_paired_comparison_v3_enforced(
            "latency_ns_reg",
            &arm_a,
            &arm_b_slower,
            0.05,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            &SesoiPolicy::default(),
            0x43,
            EstimandKind::P50,
            MetricDirection::LowerIsBetter,
            &att,
        )
        .unwrap();
        assert_eq!(reg.effect_direction, EffectDirection::Regression);
        assert!(!reg.direction_improved);
        assert!((reg.matched_rank_biserial - 1.0).abs() < 1e-12);

        let mut family = vec![imp, reg];
        apply_holm_bonferroni_to_comparisons(&mut family).unwrap();
        imp = family.remove(0);
        reg = family.remove(0);
        assert!(imp.holm_applied);
        assert_eq!(imp.holm_family_size, 2);
        assert_ne!(imp.artifact_hash, pre_holm_hash);
        assert!(imp.practical_improvement_proven);
        assert!(!reg.practical_improvement_proven);
        assert_eq!(reg.effect_direction, EffectDirection::Regression);

        // 3. Enforced mode fails closed on failed validator or unbacked declarative counts
        let mut bad_att = att.clone();
        bad_att.validator_passed = false;
        assert!(matches!(
            evaluate_paired_comparison_v3_enforced(
                "bad_val",
                &arm_a,
                &arm_b_faster,
                0.05,
                MIN_DEV_BOOTSTRAP_RESAMPLES,
                &SesoiPolicy::default(),
                0x44,
                EstimandKind::P50,
                MetricDirection::LowerIsBetter,
                &bad_att,
            ),
            Err(BenchError::GateFailed(msg)) if msg.contains("BENCH_VALIDATOR_FAILED")
        ));

        let mut unbacked = att.clone();
        unbacked.recorded_paired_blocks = 5;
        assert!(matches!(
            evaluate_paired_comparison_v3_enforced(
                "unbacked",
                &arm_a,
                &arm_b_faster,
                0.05,
                MIN_DEV_BOOTSTRAP_RESAMPLES,
                &SesoiPolicy::default(),
                0x45,
                EstimandKind::P50,
                MetricDirection::LowerIsBetter,
                &unbacked,
            ),
            Err(BenchError::GateFailed(msg)) if msg.contains("unbacked_declarative_counts")
        ));

        // 4. SUT canary catches memoization, catches rubber-stamp validator, passes real scaling SUT
        let payload_n = vec![3u8; 4096];
        let payload_2n = vec![3u8; 16_384];
        let fresh_a = b"fresh-input-alpha";
        let fresh_b = b"fresh-input-beta";
        let real_sut = |input: &[u8]| -> Vec<u8> {
            let mut acc = 0u64;
            for (idx, &b) in input.iter().enumerate() {
                for _ in 0..8 {
                    acc = acc
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(u64::from(b) ^ (idx as u64));
                }
            }
            acc.to_le_bytes().to_vec()
        };
        let strict_validator =
            |input: &[u8], out: &[u8], _digest: &str| -> bool { out == real_sut(input).as_slice() };
        let canary_ok = run_sut_canary_check(
            b"sut-code-bytes",
            &payload_n,
            &payload_2n,
            &[fresh_a, fresh_b],
            16,
            1.15,
            real_sut,
            strict_validator,
        )
        .unwrap();
        assert!(canary_ok.passed, "expected canary pass: {canary_ok:?}");
        assert!(canary_ok.scaling_detected);
        assert!(canary_ok.input_sensitivity_passed);
        assert!(canary_ok.corrupted_output_rejected);

        // Memoized constant output triggers BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE
        let memo_canary = run_sut_canary_check(
            b"sut-code-bytes",
            &payload_n,
            &payload_2n,
            &[fresh_a, fresh_b],
            12,
            1.15,
            |_input: &[u8]| vec![0xAA; 8],
            |_i: &[u8], out: &[u8], _d: &str| out == [0xAA; 8],
        )
        .unwrap();
        assert!(!memo_canary.passed);
        assert!(
            memo_canary
                .error_codes
                .contains(&"BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE".to_string())
        );

        // 5. Custom strict SesoiPolicy MUST be honored by apply_holm_bonferroni_to_comparisons
        let strict_sesoi = SesoiPolicy {
            min_abs_cliffs_delta: 0.50,
            min_relative_delta: 0.40, // arm_b_faster is only 25% faster (< 40%)
        };
        let strict_imp = evaluate_paired_comparison_v3_enforced(
            "strict_sesoi_metric",
            &arm_a,
            &arm_b_faster,
            0.05,
            MIN_DEV_BOOTSTRAP_RESAMPLES,
            &strict_sesoi,
            0x46,
            EstimandKind::P50,
            MetricDirection::LowerIsBetter,
            &att,
        )
        .unwrap();
        assert_eq!(strict_imp.output_digest, att.output_digest);
        assert_eq!(strict_imp.sut_provenance_hash, att.sut_provenance_hash);
        assert_eq!(
            strict_imp.canary_attestation_hash,
            att.canary_attestation_hash
        );
        let mut strict_fam = vec![strict_imp];
        apply_holm_bonferroni_to_comparisons(&mut strict_fam).unwrap();
        assert!(
            !strict_fam[0].practical_improvement_proven,
            "custom strict SESOI (40%) was silently overridden by default 5%"
        );

        // 6. Enforced mode MUST reject memoized constant-output attestation (distinct_output_digests == 1)
        let mut memo_att = att.clone();
        memo_att.distinct_output_digests = 1;
        assert!(matches!(
            evaluate_paired_comparison_v3_enforced(
                "memo_att",
                &arm_a,
                &arm_b_faster,
                0.05,
                MIN_DEV_BOOTSTRAP_RESAMPLES,
                &SesoiPolicy::default(),
                0x47,
                EstimandKind::P50,
                MetricDirection::LowerIsBetter,
                &memo_att,
            ),
            Err(BenchError::GateFailed(msg)) if msg.contains("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")
        ));

        // 7. SUT canary MUST catch split-cheating SUT (valid on fresh_payloads, bogus on payload_2n)
        let split_canary = run_sut_canary_check(
            b"sut-code-bytes",
            &payload_n,
            &payload_2n,
            &[fresh_a, fresh_b],
            12,
            1.15,
            |input: &[u8]| {
                if input.len() == payload_2n.len() {
                    let _ = real_sut(input);
                    vec![0xDE, 0xAD, 0xBE, 0xEF]
                } else {
                    real_sut(input)
                }
            },
            strict_validator,
        )
        .unwrap();
        assert!(!split_canary.passed);
        assert!(!split_canary.valid_output_accepted);
        assert!(
            split_canary
                .error_codes
                .contains(&"BENCH_VALIDATOR_FAILED".to_string())
        );

        // Rubber-stamp validator accepting corrupted output triggers BENCH_VALIDATOR_FAILED
        let rubber_canary = run_sut_canary_check(
            b"sut-code-bytes",
            &payload_n,
            &payload_2n,
            &[fresh_a, fresh_b],
            12,
            1.15,
            real_sut,
            |_i: &[u8], _out: &[u8], _d: &str| true,
        )
        .unwrap();
        assert!(!rubber_canary.passed);
        assert!(!rubber_canary.corrupted_output_rejected);
        assert!(
            rubber_canary
                .error_codes
                .contains(&"BENCH_VALIDATOR_FAILED".to_string())
        );

        // 5. Open-loop mode labeling + in-loop digest measurement
        let sim =
            simulate_open_loop_queue(&[50_000u64; 40], 1_000.0, 1, 64, 5_000_000_000, 1).unwrap();
        assert_eq!(sim.execution_mode, OpenLoopMode::OpenLoopQueueSimulation);
        let (_dist, digest, distinct) =
            measure_closure_with_output_digest("m", 2, &[fresh_a, fresh_b], real_sut).unwrap();
        assert_eq!(digest.len(), 64);
        assert_eq!(distinct, 2);
    }

    #[test]
    fn darwin_thermal_and_kvm_steal_fail_closed_parsing() {
        assert_eq!(
            parse_darwin_pmset_therm(
                "Note: No thermal warning level has been recorded\nCPU_Speed_Limit = 100"
            ),
            Some("nominal".to_string())
        );
        assert_eq!(
            parse_darwin_pmset_therm("No thermal warning\nCPU_Speed_Limit = 70"),
            Some("serious".to_string())
        );
        assert_eq!(
            parse_darwin_pmset_therm("unrecognized garbage output"),
            None
        );
        assert_eq!(
            parse_proc_stat_steal("cpu  100 0 50 800 10 0 20 20 0 0"),
            Some((20, 1000))
        );
        let ratio = compute_steal_ratio(Some((20, 1000)), Some((25, 2000))).unwrap();
        assert!((ratio - 0.005).abs() < 1e-9);
    }

    #[test]
    fn blake2b_256_and_sut_canary_hash_match_python_benchmark_gate_golden_vectors() {
        // RFC 7693 BLAKE2b-256 standard vectors
        assert_eq!(
            blake2b_256_hex(b""),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            blake2b_256_hex(b"abc"),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        // Multi-block input (>128 bytes) produces deterministic 64-hex digest
        let multi = vec![0x42u8; 300];
        let multi_dig = blake2b_256_hex(&multi);
        assert_eq!(multi_dig.len(), 64);
        assert_ne!(multi_dig, blake2b_256_hex(&multi[..299]));

        // Independent golden hashes computed by scripts/benchmark_gate.py::_expected_canary_attestation_hash
        let h1 = compute_sut_canary_attestation_hash(
            "WORKLOAD_SCALING",
            &"1".repeat(64),
            true,
            2.125,
            &["a".repeat(64), "b".repeat(64)],
            true,
            true,
            Some(&"c".repeat(64)),
            Some(&"d".repeat(64)),
        );
        assert_eq!(
            h1,
            "50f20ead974a07d75ddb242fb38f69e5b12582eff02eef81b132d3795dd79b23"
        );

        let h2 = compute_sut_canary_attestation_hash(
            "WORKLOAD_SCALING",
            &"2".repeat(64),
            false,
            0.000015,
            &["e".repeat(64), "f".repeat(64)],
            true,
            false,
            Some(&"3".repeat(64)),
            Some(&"4".repeat(64)),
        );
        assert_eq!(
            h2,
            "d8bc8260fe662ae8a7396db32de69d5381040e91672b98fe59e29ebb8dabd452"
        );

        let h3 = compute_sut_canary_attestation_hash(
            "WORKTREE_SUT_PERTURBATION",
            &"5".repeat(64),
            true,
            2.0,
            &["6".repeat(64), "7".repeat(64)],
            true,
            true,
            None,
            None,
        );
        assert_eq!(
            h3,
            "b14d922ef2143fa104e493f6ba5772274bcd18c4e5729709bdfccd0708fdb1b3"
        );

        // Live run_sut_canary_check populates unified schema/mode/acc_*_digest and self-consistent BLAKE2b hash
        let payload_n = vec![7u8; 4096];
        let payload_2n = vec![7u8; 16_384];
        let fresh_a: &[u8] = b"canary-fresh-alpha";
        let fresh_b: &[u8] = b"canary-fresh-beta";
        let kernel = |input: &[u8]| -> Vec<u8> {
            let mut acc = 0u64;
            for (idx, &b) in input.iter().enumerate() {
                for _ in 0..8 {
                    acc = acc
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(u64::from(b) ^ (idx as u64));
                }
            }
            acc.to_le_bytes().to_vec()
        };
        let report = run_sut_canary_check(
            b"sut-v3-bytes",
            &payload_n,
            &payload_2n,
            &[fresh_a, fresh_b],
            12,
            1.15,
            kernel,
            |inp, out, _dig| out == kernel(inp).as_slice(),
        )
        .unwrap();
        assert_eq!(report.schema, "aegis-sut-canary-report-v3");
        assert_eq!(report.mode, "WORKLOAD_SCALING");
        assert_eq!(report.acc_n_digest.len(), 64);
        assert_eq!(report.acc_2n_digest.len(), 64);
        assert_ne!(report.acc_n_digest, report.acc_2n_digest);
        let recomputed = compute_sut_canary_attestation_hash(
            &report.mode,
            &report.sut_provenance_hash,
            report.passed,
            report.scaling_ratio,
            &report.fresh_input_digests,
            report.valid_output_accepted,
            report.corrupted_output_rejected,
            Some(&report.acc_n_digest),
            Some(&report.acc_2n_digest),
        );
        assert_eq!(report.canary_attestation_hash, recomputed);
    }

    #[test]
    fn measure_closure_with_output_digest_matches_zero_alloc_tags_and_excludes_hash_from_timer() {
        let payloads: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];
        let sut = |input: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(input.len());
            for &b in input {
                out.push(b.wrapping_add(1));
            }
            out
        };
        let (dist, digest, distinct) =
            measure_closure_with_output_digest("tag_parity", 1, &payloads, sut).unwrap();
        assert_eq!(dist.sample_count, 3);
        assert_eq!(distinct, 3);

        // Verify exact tag sequence "p0", "p1", "p2" parity with InLoopOutputAccumulator
        let mut expected_acc = InLoopOutputAccumulator::new();
        for (idx, payload) in payloads.iter().enumerate() {
            let out = sut(payload);
            let tag = format!("p{idx}");
            expected_acc.fold_iteration(idx, &tag, &out);
        }
        assert_eq!(digest, expected_acc.digest());
    }

    #[test]
    fn open_loop_sharded_workers_hdr_merge_and_concurrent_calibration() {
        // 1. HdrHistogramLog::merge preserves exact counts, sum, min, max, and quantiles
        let mut h1 = HdrHistogramLog::new();
        let mut h2 = HdrHistogramLog::new();
        let mut combined_direct = HdrHistogramLog::new();
        for v in 1..=500u64 {
            let ns = v * 1_000;
            h1.record_ns(ns);
            combined_direct.record_ns(ns);
        }
        for v in 501..=1_000u64 {
            let ns = v * 1_000;
            h2.record_ns(ns);
            combined_direct.record_ns(ns);
        }
        h1.merge(&h2);
        let merged_summary = h1.summary();
        let direct_summary = combined_direct.summary();
        assert_eq!(merged_summary.count, direct_summary.count);
        assert!((merged_summary.mean_ns - direct_summary.mean_ns).abs() < 1e-9);
        assert!((merged_summary.p50_ns - direct_summary.p50_ns).abs() < 1e-9);
        assert!((merged_summary.p99_ns - direct_summary.p99_ns).abs() < 1e-9);
        assert_eq!(merged_summary.max_ns, direct_summary.max_ns);

        // 2. Real concurrent multi-worker calibration succeeds and tracks worker concurrency
        let cal = OpenLoopHarness::calibrate_capacity_concurrent(128, 4, || {
            let mut st = 0x1234_5678u64;
            move || {
                let mut acc = 0u64;
                for _ in 0..32 {
                    acc ^= splitmix64_next(&mut st);
                }
                std::hint::black_box(acc);
            }
        })
        .unwrap();
        assert!(cal.stable);
        assert!(cal.mu_max_ops_per_sec > 0.0);
        assert_eq!(cal.peak_queue_depth, 4);
        assert!(cal.probe_requests >= 128);

        // 3. Multi-worker lock-free sharded sweep completes cleanly without losing accounting
        let cfg = OpenLoopConfig {
            utilization_levels: vec![0.25],
            requests_per_point: 40,
            epochs: 4,
            queue_capacity: 64,
            worker_threads: 4,
            request_timeout_ns: 5_000_000_000,
            bootstrap_resamples: 200,
            alpha: 0.05,
            seed: 0xAE61_500E,
        };
        let report = OpenLoopHarness::sweep_closure("sharded_4w", &cfg, || {
            let mut st = 0xBEEF_u64;
            move || {
                let mut acc = 0u64;
                for _ in 0..64 {
                    acc ^= splitmix64_next(&mut st);
                }
                std::hint::black_box(acc);
            }
        })
        .unwrap();
        assert_eq!(report.execution_mode, OpenLoopMode::LiveConcurrentOpenLoop);
        assert_eq!(report.points.len(), 1);
        let pt = &report.points[0];
        assert_eq!(pt.offered, 40);
        assert_eq!(pt.admitted + pt.rejected_queue_full, 40);
        assert_eq!(pt.completed + pt.timed_out, pt.admitted);
        assert!(pt.completed > 0);
        assert_eq!(pt.service_latency.count, pt.completed as u64);
        assert_eq!(pt.sojourn_latency.count, pt.completed as u64);
    }

    #[test]
    fn environment_probes_parse_linux_windows_allocator_and_python_version() {
        assert_eq!(format_cpu_list(&[]), "unpinned");
        assert_eq!(format_cpu_list(&[3]), "3");
        assert_eq!(format_cpu_list(&[0, 1, 2, 3]), "0-3");
        assert_eq!(format_cpu_list(&[5, 0, 2, 3, 2, 7, 8]), "0,2-3,5,7-8");

        let proc_status = "Name:\taegis\nCpus_allowed:\t0000000f\nCpus_allowed_list:\t0-3,8\n";
        assert_eq!(
            parse_linux_cpus_allowed_list(proc_status).as_deref(),
            Some("0-3,8")
        );
        assert_eq!(parse_linux_cpus_allowed_list("Name:\taegis\n"), None);

        let cpuinfo_ht = concat!(
            "processor\t: 0\nphysical id\t: 0\ncore id\t\t: 0\n\n",
            "processor\t: 1\nphysical id\t: 0\ncore id\t\t: 0\n\n",
            "processor\t: 2\nphysical id\t: 0\ncore id\t\t: 1\n\n",
            "processor\t: 3\nphysical id\t: 1\ncore id\t\t: 0\n",
        );
        assert_eq!(parse_linux_physical_cores_from_cpuinfo(cpuinfo_ht), Some(3));
        assert_eq!(parse_linux_physical_cores_from_cpuinfo(""), None);

        assert_eq!(
            parse_python_version_output("Python 3.14.7\r\n").as_deref(),
            Some("3.14.7")
        );
        assert_eq!(parse_python_version_output("not python"), None);

        assert_eq!(
            detect_allocator_from_env(Some("custom-alloc"), None, None),
            "custom-alloc"
        );
        assert_eq!(
            detect_allocator_from_env(None, Some("/usr/lib/libjemalloc.so.2"), None),
            "jemalloc"
        );
        assert_eq!(
            detect_allocator_from_env(None, Some("libmimalloc.so"), None),
            "mimalloc"
        );
        assert_eq!(
            detect_allocator_from_env(None, None, Some("background_thread:true")),
            "jemalloc"
        );
        let default_alloc = detect_allocator_from_env(None, None, None);
        assert!(!default_alloc.is_empty());
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        assert_ne!(default_alloc, "system");

        // Windows GetSystemTimes math: 50% busy on 4 logical CPUs => load_avg = 2.0
        let load = compute_windows_load_avg(100, 200, 100, 300, 500, 200, 4).unwrap();
        assert!((load - 2.0).abs() < 1e-12, "load={load}");
        // Counter rollback or zero delta fails closed to None
        assert!(compute_windows_load_avg(200, 200, 100, 100, 200, 100, 4).is_none());
        assert!(compute_windows_load_avg(100, 200, 100, 100, 200, 100, 4).is_none());

        let env = EnvironmentFingerprintV3::capture_local_best_effort("offline");
        assert!(env.logical_cpus > 0);
        assert!(!env.allocator.trim().is_empty());
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        assert_ne!(env.pinned_cores, "unpinned");
    }
}
