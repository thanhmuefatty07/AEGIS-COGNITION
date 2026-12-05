//! PyO3 GIL-releasing FFI bridge exposing `aegis-bench` statistical, canary,
//! environment fingerprint, and concurrent open-loop calibration primitives.

use super::py_safe;
use aegis_bench::{
    DEFAULT_BOOTSTRAP_RESAMPLES, EnforcedBenchAttestation, EnvironmentFingerprintV3, EstimandKind,
    HostSampleV3, MIN_DEV_BOOTSTRAP_RESAMPLES, MetricDirection, OpenLoopHarness, SesoiPolicy,
    bca_confidence_interval_with_min_resamples, evaluate_paired_comparison_v3_configured,
    holm_bonferroni, run_sut_canary_check, splitmix64_next,
};
use pyo3::prelude::*;

const STATS_ENGINE_RUST: &str = "rust_aegis_bench";
const MAX_CANARY_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const MAX_CANARY_ITERATIONS: usize = 10_000;
const MAX_CALIBRATION_PROBES: usize = 1_000_000;
const MAX_CALIBRATION_WORKERS: usize = 256;
const MAX_CALIBRATION_WORK_UNITS: usize = 1_000_000;

fn parse_estimand_kind(raw: &str) -> PyResult<EstimandKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mean" => Ok(EstimandKind::Mean),
        "p50" => Ok(EstimandKind::P50),
        "p90" => Ok(EstimandKind::P90),
        "p95" => Ok(EstimandKind::P95),
        "p99" => Ok(EstimandKind::P99),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unsupported estimand: {other}"
        ))),
    }
}

fn parse_metric_direction(raw: &str) -> PyResult<MetricDirection> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "lower_is_better" => Ok(MetricDirection::LowerIsBetter),
        "higher_is_better" => Ok(MetricDirection::HigherIsBetter),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unsupported metric direction: {other}"
        ))),
    }
}

fn serialize_with_engine<T: serde::Serialize>(
    value: &T,
    extra: Option<(&str, serde_json::Value)>,
    context: &str,
) -> PyResult<String> {
    let mut json_val = serde_json::to_value(value).map_err(|err| {
        pyo3::exceptions::PyValueError::new_err(format!("{context} serialization error: {err}"))
    })?;
    if let serde_json::Value::Object(map) = &mut json_val {
        map.insert(
            "stats_engine".to_string(),
            serde_json::Value::String(STATS_ENGINE_RUST.to_string()),
        );
        if let Some((key, extra_val)) = extra {
            map.insert(key.to_string(), extra_val);
        }
    }
    serde_json::to_string(&json_val).map_err(|err| {
        pyo3::exceptions::PyValueError::new_err(format!("{context} JSON encoding error: {err}"))
    })
}

fn canary_scaling_kernel(input: &[u8]) -> Vec<u8> {
    let mut acc = 0xAE61_5000_CAFE_BABEu64;
    for (idx, &byte) in input.iter().enumerate() {
        for _ in 0..8 {
            acc = acc
                .wrapping_mul(6364136223846793005)
                .wrapping_add(u64::from(byte) ^ (idx as u64));
        }
    }
    acc.to_le_bytes().to_vec()
}

fn canary_flat_kernel(input: &[u8]) -> Vec<u8> {
    let mut acc = 0xAE61_5000_F1A7_0001u64;
    for (idx, &byte) in input.iter().take(8).enumerate() {
        acc = acc
            .wrapping_mul(6364136223846793005)
            .wrapping_add(u64::from(byte) ^ (idx as u64));
    }
    acc.to_le_bytes().to_vec()
}

#[pyfunction]
#[pyo3(signature = (
    label,
    samples,
    estimand="mean",
    alpha=0.05,
    resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    min_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
    seed=0xAE61_5BEE,
))]
pub fn aegis_bench_bca_ci_json(
    py: Python<'_>,
    label: String,
    samples: Vec<f64>,
    estimand: &str,
    alpha: f64,
    resamples: usize,
    min_resamples: usize,
    seed: u64,
) -> PyResult<String> {
    let kind = parse_estimand_kind(estimand)?;
    py.detach(move || {
        py_safe(move || {
            let ci = bca_confidence_interval_with_min_resamples(
                &label,
                &samples,
                kind,
                alpha,
                resamples,
                min_resamples,
                seed,
            )
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
            serialize_with_engine(&ci, None, "bca_ci")
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (
    metric_name,
    arm_a_samples,
    arm_b_samples,
    alpha=0.05,
    resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    seed=0xAE61_5BEE,
    primary_estimand="mean",
    direction="lower_is_better",
    min_abs_cliffs_delta=0.147,
    min_relative_delta=0.05,
    attestation_json=None,
    ci_enforced=false,
))]
pub fn aegis_bench_evaluate_paired_v3_json(
    py: Python<'_>,
    metric_name: String,
    arm_a_samples: Vec<f64>,
    arm_b_samples: Vec<f64>,
    alpha: f64,
    resamples: usize,
    seed: u64,
    primary_estimand: &str,
    direction: &str,
    min_abs_cliffs_delta: f64,
    min_relative_delta: f64,
    attestation_json: Option<String>,
    ci_enforced: bool,
) -> PyResult<String> {
    let kind = parse_estimand_kind(primary_estimand)?;
    let dir = parse_metric_direction(direction)?;
    if !min_abs_cliffs_delta.is_finite()
        || min_abs_cliffs_delta < 0.0
        || !min_relative_delta.is_finite()
        || min_relative_delta < 0.0
    {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "SESOI thresholds must be finite and non-negative",
        ));
    }
    let attestation: Option<EnforcedBenchAttestation> = match attestation_json {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = serde_json::from_str(&raw).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid attestation_json: {err}"))
            })?;
            Some(parsed)
        }
        _ => None,
    };
    let sesoi = SesoiPolicy {
        min_abs_cliffs_delta,
        min_relative_delta,
    };
    py.detach(move || {
        py_safe(move || {
            let comp = evaluate_paired_comparison_v3_configured(
                &metric_name,
                &arm_a_samples,
                &arm_b_samples,
                alpha,
                resamples,
                &sesoi,
                seed,
                kind,
                dir,
                attestation.as_ref(),
                ci_enforced,
            )
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
            serialize_with_engine(&comp, None, "paired_v3")
        })?
    })
}

#[pyfunction]
pub fn aegis_bench_holm_bonferroni_json(py: Python<'_>, p_values: Vec<f64>) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let adjusted = holm_bonferroni(&p_values)
                .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
            let payload = serde_json::json!({
                "adjusted_p_values": adjusted,
                "stats_engine": STATS_ENGINE_RUST,
            });
            serde_json::to_string(&payload).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "holm_bonferroni serialization error: {err}"
                ))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (
    sut_provenance_bytes=None,
    payload_n_bytes=4096,
    payload_2n_bytes=16384,
    iterations=16,
    min_scaling_ratio=1.15,
    workload_mode="scaling_hash",
))]
pub fn aegis_bench_sut_canary_json(
    py: Python<'_>,
    sut_provenance_bytes: Option<Vec<u8>>,
    payload_n_bytes: usize,
    payload_2n_bytes: usize,
    iterations: usize,
    min_scaling_ratio: f64,
    workload_mode: &str,
) -> PyResult<String> {
    if payload_n_bytes == 0
        || payload_2n_bytes == 0
        || payload_n_bytes > MAX_CANARY_PAYLOAD_BYTES
        || payload_2n_bytes > MAX_CANARY_PAYLOAD_BYTES
    {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "canary payload sizes must be in 1..={MAX_CANARY_PAYLOAD_BYTES}"
        )));
    }
    if iterations == 0 || iterations > MAX_CANARY_ITERATIONS {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "canary iterations must be in 1..={MAX_CANARY_ITERATIONS}"
        )));
    }
    if !min_scaling_ratio.is_finite() || min_scaling_ratio <= 0.0 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "min_scaling_ratio must be finite and positive",
        ));
    }
    let mode_owned = workload_mode.trim().to_ascii_lowercase();
    if !matches!(
        mode_owned.as_str(),
        "scaling_hash" | "memoized_constant" | "rubber_stamp" | "flat_noop"
    ) {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unsupported canary workload_mode: {workload_mode}"
        )));
    }
    let provenance = sut_provenance_bytes
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| b"aegis-bench-rust-sut-canary-v3".to_vec());

    py.detach(move || {
        py_safe(move || {
            let payload_n: Vec<u8> = (0..payload_n_bytes)
                .map(|i| ((i.wrapping_mul(31) ^ 0x5A) & 0xFF) as u8)
                .collect();
            let payload_2n: Vec<u8> = (0..payload_2n_bytes)
                .map(|i| ((i.wrapping_mul(31) ^ 0x5A) & 0xFF) as u8)
                .collect();
            let fresh_a: &[u8] = b"aegis-canary-fresh-alpha-01";
            let fresh_b: &[u8] = b"aegis-canary-fresh-beta-02";

            let report = match mode_owned.as_str() {
                "scaling_hash" => run_sut_canary_check(
                    &provenance,
                    &payload_n,
                    &payload_2n,
                    &[fresh_a, fresh_b],
                    iterations,
                    min_scaling_ratio,
                    canary_scaling_kernel,
                    |input, out, _dig| out == canary_scaling_kernel(input).as_slice(),
                ),
                "memoized_constant" => run_sut_canary_check(
                    &provenance,
                    &payload_n,
                    &payload_2n,
                    &[fresh_a, fresh_b],
                    iterations,
                    min_scaling_ratio,
                    |_input| vec![0xAA; 8],
                    |_input, out, _dig| out == [0xAA; 8],
                ),
                "rubber_stamp" => run_sut_canary_check(
                    &provenance,
                    &payload_n,
                    &payload_2n,
                    &[fresh_a, fresh_b],
                    iterations,
                    min_scaling_ratio,
                    canary_scaling_kernel,
                    |_input, _out, _dig| true,
                ),
                "flat_noop" => run_sut_canary_check(
                    &provenance,
                    &payload_n,
                    &payload_2n,
                    &[fresh_a, fresh_b],
                    iterations,
                    min_scaling_ratio,
                    canary_flat_kernel,
                    |input, out, _dig| out == canary_flat_kernel(input).as_slice(),
                ),
                _ => unreachable!(),
            }
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;

            serialize_with_engine(&report, None, "sut_canary")
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (network_policy="offline", capture_interval=false, enforce_clean_worktree=false))]
pub fn aegis_bench_environment_fingerprint_json(
    py: Python<'_>,
    network_policy: &str,
    capture_interval: bool,
    enforce_clean_worktree: bool,
) -> PyResult<String> {
    let policy_owned = network_policy.to_string();
    let py_ver_info = py.version_info();
    let py_version = format!(
        "{}.{}.{}",
        py_ver_info.major, py_ver_info.minor, py_ver_info.patch
    );
    py.detach(move || {
        py_safe(move || {
            let mut env = if capture_interval {
                let before = HostSampleV3::capture();
                let after = HostSampleV3::capture();
                EnvironmentFingerprintV3::capture_interval(&before, &after, &policy_owned)
            } else {
                EnvironmentFingerprintV3::capture_local_best_effort(&policy_owned)
            };
            env.python_version = py_version;
            let check = env.evaluate_contamination(enforce_clean_worktree);
            let check_val = serde_json::to_value(&check).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "environment check serialization error: {err}"
                ))
            })?;
            serialize_with_engine(
                &env,
                Some(("contamination_check", check_val)),
                "environment_fingerprint",
            )
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (probe_requests=256, worker_threads=1, work_units=64))]
pub fn aegis_bench_open_loop_calibration_json(
    py: Python<'_>,
    probe_requests: usize,
    worker_threads: usize,
    work_units: usize,
) -> PyResult<String> {
    if probe_requests == 0 || probe_requests > MAX_CALIBRATION_PROBES {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "probe_requests must be in 1..={MAX_CALIBRATION_PROBES}"
        )));
    }
    if worker_threads == 0 || worker_threads > MAX_CALIBRATION_WORKERS {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "worker_threads must be in 1..={MAX_CALIBRATION_WORKERS}"
        )));
    }
    if work_units == 0 || work_units > MAX_CALIBRATION_WORK_UNITS {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "work_units must be in 1..={MAX_CALIBRATION_WORK_UNITS}"
        )));
    }
    py.detach(move || {
        py_safe(move || {
            let cal = OpenLoopHarness::calibrate_capacity_concurrent(
                probe_requests,
                worker_threads,
                move || {
                    let mut state = 0xAE61_500E_0001u64;
                    move || {
                        let mut acc = 0u64;
                        for _ in 0..work_units {
                            acc ^= splitmix64_next(&mut state);
                        }
                        std::hint::black_box(acc);
                    }
                },
            )
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
            serialize_with_engine(
                &cal,
                Some(("worker_threads", serde_json::json!(worker_threads))),
                "open_loop_calibration",
            )
        })?
    })
}
