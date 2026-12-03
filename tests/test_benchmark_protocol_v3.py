from __future__ import annotations

import math
from dataclasses import replace
from pathlib import Path

import pytest

from aegis_cognition.benchmark import (
    DEFAULT_BOOTSTRAP_RESAMPLES,
    MIN_DEV_BOOTSTRAP_RESAMPLES,
    BenchmarkProtocolV2,
    BenchmarkProtocolV3,
    DistributionV3,
    EnvironmentFingerprintV3,
    HdrHistogramLog,
    OpenLoopHarness,
    PairedBenchmarkComparisonV3,
    SesoiPolicy,
    apply_holm_bonferroni_v3,
    bca_confidence_interval,
    cliffs_delta,
    evaluate_benchmark,
    evaluate_benchmark_v3,
    evaluate_paired_benchmark_v3,
    exact_mcnemar_test,
    hodges_lehmann_pseudomedian,
    holm_bonferroni,
    lemire_bounded_index,
    mann_whitney_u_test,
    newcombe_wilson_diff_ci,
    normal_cdf,
    normal_inv_cdf,
    pass_at_k_with_bca_ci,
    quantile_type7_sorted,
    run_canary_sensitivity_self_test,
    simulate_open_loop_queue,
    unbiased_pass_at_k,
    wilcoxon_signed_rank_test,
    wilson_score_ci,
)


def _clean_env() -> EnvironmentFingerprintV3:
    return EnvironmentFingerprintV3.capture(
        network_policy="offline",
        rustc_version="1.100.1",
        cpu_governor="performance",
        pinned_cores="0-3",
        pre_run_load_avg=0.05,
        post_run_load_avg=0.05,
        baseline_cpu_mhz=3600.0,
        measured_cpu_mhz=3550.0,
    )


def _v3_protocol(
    *,
    name: str = "suite",
    metric: str = "latency_ns",
    direction: str = "lower_is_better",
    alpha: float = 0.05,
    min_trials: int = 30,
    warmups: int = 10,
    paired_blocks: int = 30,
    bootstrap_resamples: int = MIN_DEV_BOOTSTRAP_RESAMPLES,
    ci_enforced: bool = False,
    percentile: int | None = None,
) -> BenchmarkProtocolV3:
    return BenchmarkProtocolV3(
        name=name,
        metric=metric,
        direction=direction,
        alpha=alpha,
        min_trials=min_trials,
        warmups=warmups,
        paired_blocks=paired_blocks,
        bootstrap_resamples=bootstrap_resamples,
        ci_enforced=ci_enforced,
        preregistered_seeds=(101, 202, 303, 404, 505),
        frozen_split_hash="split-v3-sha",
        contamination_checks=("load_avg", "thermal", "leak"),
        percentile=percentile,
        sesoi=SesoiPolicy(),
    )


def test_normal_cdf_inv_cdf_and_lemire_bounded_sampling() -> None:
    assert abs(normal_cdf(0.0) - 0.5) < 1e-15
    assert abs(normal_cdf(1.959963984540054) - 0.975) < 1e-12
    for p in (0.001, 0.025, 0.1, 0.5, 0.9, 0.975, 0.999):
        z = normal_inv_cdf(p)
        assert abs(normal_cdf(z) - p) < 1e-12

    state = 0x1234_5678_9ABC_DEF0
    counts = [0] * 7
    for _ in range(35_000):
        state, idx = lemire_bounded_index(state, 7)
        counts[idx] += 1
    for cnt in counts:
        assert 4_600 < cnt < 5_400


def test_bca_bootstrap_honors_alpha_and_block_jackknife_and_zero_variance_distinction() -> None:
    samples = [100.0 + 0.05 * (i * i) for i in range(1, 251)]
    ci_99 = bca_confidence_interval("skew", samples, estimand="p95", alpha=0.01, resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    ci_90 = bca_confidence_interval("skew", samples, estimand="p95", alpha=0.10, resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    assert ci_99.ci_method == "bca"
    assert ci_99.ci_low < ci_99.estimate < ci_99.ci_high
    assert (ci_99.ci_high - ci_99.ci_low) > (ci_90.ci_high - ci_90.ci_low)

    dist = DistributionV3.from_samples(
        "skew",
        samples,
        alpha=0.05,
        resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
    )
    assert dist.p50 == quantile_type7_sorted(sorted(samples), 0.50)
    assert dist.p90 == quantile_type7_sorted(sorted(samples), 0.90)
    assert dist.p95 == quantile_type7_sorted(sorted(samples), 0.95)
    assert dist.p99 == quantile_type7_sorted(sorted(samples), 0.99)
    assert dist.mean_ci.ci_low < dist.mean < dist.mean_ci.ci_high
    assert dist.p95_ci.ci_low < dist.p95 < dist.p95_ci.ci_high

    const_ci = bca_confidence_interval("const", [42.0] * 40, estimand="mean", resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    assert const_ci.ci_method == "degenerate_zero_variance"
    assert const_ci.ci_low == 42.0 and const_ci.ci_high == 42.0

    sym = [float((i % 10) + 1) for i in range(60)]
    sym_ci = bca_confidence_interval("sym", sym, estimand="mean", resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    assert sym_ci.ci_high > sym_ci.ci_low


def test_v2_evaluate_benchmark_honors_alpha_and_percentile_cis() -> None:
    proto_p95_strict = BenchmarkProtocolV2(
        name="p95-alpha-test",
        metric="throughput",
        direction="higher_is_better",
        alpha=0.01,
        min_trials=30,
        warmups=10,
        paired_blocks=30,
        preregistered_seeds=(1, 2, 3, 4, 5),
        frozen_split_hash="sha-v2",
        contamination_checks=("seed",),
        percentile=95,
    )
    proto_p95_loose = BenchmarkProtocolV2(
        name="p95-alpha-test",
        metric="throughput",
        direction="higher_is_better",
        alpha=0.10,
        min_trials=30,
        warmups=10,
        paired_blocks=30,
        preregistered_seeds=(1, 2, 3, 4, 5),
        frozen_split_hash="sha-v2",
        contamination_checks=("seed",),
        percentile=95,
    )
    trials = [100.0 + float(i * i) for i in range(1, 31)]
    r_strict = evaluate_benchmark(proto_p95_strict, trials, environment_hash="env-1")
    r_loose = evaluate_benchmark(proto_p95_loose, trials, environment_hash="env-1")
    assert r_strict.status == "PASS"
    assert r_strict.ci_low is not None and r_strict.ci_high is not None
    assert r_strict.ci_high > r_strict.ci_low
    assert r_loose.ci_low is not None and r_loose.ci_high is not None
    assert (r_strict.ci_high - r_strict.ci_low) > (r_loose.ci_high - r_loose.ci_low)


def test_nonparametric_tests_binary_outcomes_pass_at_k_cliffs_and_holm() -> None:
    # Exact Wilcoxon signed-rank on [1, 2, 3, 4, 5, 6] => W+=21, exact p = 2/64 = 0.03125
    w_res = wilcoxon_signed_rank_test([10.0] * 6, [11.0, 12.0, 13.0, 14.0, 15.0, 16.0])
    assert w_res.exact is True
    assert w_res.w_plus == 21.0
    assert abs(w_res.p_value - 0.03125) < 1e-12
    assert abs(w_res.hodges_lehmann_pseudomedian - 3.5) < 1e-12

    # Ties + zeros exact Wilcoxon (n_nonzero = 6, ranks: two 1s -> 1.5, 2 -> 3, etc.)
    w_ties = wilcoxon_signed_rank_test([5.0, 5.0, 5.0, 5.0, 5.0, 5.0], [5.0, 6.0, 7.0, 8.0, 6.0, 9.0])
    assert w_ties.exact is True
    assert w_ties.n_nonzero == 5
    assert 0.0 < w_ties.p_value <= 0.125

    # Large-n > 25 normal approx + tie/large HL selector (> 400 elements)
    hl_big = hodges_lehmann_pseudomedian([0.5 * i for i in range(1, 501)])
    assert abs(hl_big - 125.25) < 1e-9
    w_big = wilcoxon_signed_rank_test([float(i) for i in range(40)], [float(i) + 2.0 for i in range(40)])
    assert w_big.exact is False
    assert w_big.p_value < 1e-6

    mw = mann_whitney_u_test([1.0, 2.0, 3.0, 4.0, 5.0], [6.0, 7.0, 8.0, 9.0, 10.0])
    assert mw.u_statistic == 0.0
    assert mw.p_value < 0.02

    ws = wilson_score_ci(18, 20, alpha=0.05)
    assert abs(ws.proportion - 0.9) < 1e-12
    assert 0.68 < ws.ci_low < ws.proportion < ws.ci_high < 0.99

    mc = exact_mcnemar_test(12, 1)
    assert abs(mc.p_value - (28.0 / 8192.0)) < 1e-12

    nw = newcombe_wilson_diff_ci(40, 2, 14, 44, alpha=0.05)
    assert abs(nw.diff - 0.12) < 1e-12
    assert 0.0 < nw.ci_low < nw.diff < nw.ci_high

    assert abs(unbiased_pass_at_k(5, 2, 2) - 0.7) < 1e-12
    pk_ci = pass_at_k_with_bca_ci([(5, 2), (5, 3), (5, 4), (5, 1)], k=2, resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    assert pk_ci.ci_low < pk_ci.estimate < pk_ci.ci_high

    cd = cliffs_delta([1.0, 2.0, 3.0], [10.0, 11.0, 12.0])
    assert cd.delta == 1.0 and cd.magnitude == "large"

    adj = holm_bonferroni([0.01, 0.04, 0.03])
    assert abs(adj[0] - 0.03) < 1e-12
    assert abs(adj[2] - 0.06) < 1e-12
    assert abs(adj[1] - 0.06) < 1e-12


def test_v3_rejects_implicit_warmups_contamination_and_low_ci_resamples() -> None:
    proto_ci = _v3_protocol(ci_enforced=True, bootstrap_resamples=2000)
    with pytest.raises(ValueError, match="bootstrap_resamples"):
        proto_ci.validate()

    proto_default = _v3_protocol(ci_enforced=True, bootstrap_resamples=DEFAULT_BOOTSTRAP_RESAMPLES)
    proto_default.validate()

    # Insufficient warmups/paired_blocks must be rejected (no fabrication)
    bad = evaluate_benchmark_v3(
        _v3_protocol(),
        [100.0 + float(i) for i in range(30)],
        warmups=0,
        paired_blocks=10,
        environment=_clean_env(),
    )
    assert bad.status == "REJECTED"
    assert "insufficient_warmups" in bad.failure_reasons
    assert "insufficient_paired_blocks" in bad.failure_reasons

    # Thermal drop > 10% marks CONTAMINATED fail-closed
    throttled_env = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        rustc_version="1.100.1",
        pre_run_load_avg=0.05,
        post_run_load_avg=0.05,
        baseline_cpu_mhz=4000.0,
        measured_cpu_mhz=3400.0,
    )
    contam = evaluate_benchmark_v3(
        _v3_protocol(),
        [100.0 + float(i) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=throttled_env,
    )
    assert contam.status == "CONTAMINATED"
    assert contam.contamination_verdict == "CONTAMINATED"
    assert "CONTAMINATED:cpu_frequency_drop_gt_10pct" in contam.failure_reasons


def test_v3_rejects_invalid_contamination_checks_when_host_load_is_missing() -> None:
    protocol = replace(_v3_protocol(), contamination_checks=None)
    samples = [100.0 + index for index in range(30)]
    environment = replace(_clean_env(), pre_run_load_avg=None)
    single = evaluate_benchmark_v3(protocol, samples, warmups=10, paired_blocks=30, environment=environment)
    paired = evaluate_paired_benchmark_v3(
        protocol,
        samples,
        samples,
        warmups=10,
        paired_blocks=30,
        environment=environment,
        execution_order=["AB", "BA"] * 15,
    )

    for comparison in (single, paired):
        assert comparison.status == "REJECTED"
        assert "protocol_invalid:ValueError" in comparison.failure_reasons


def test_paired_v3_preserves_correlation_and_checks_counterbalance_and_canary() -> None:
    # Shared block variance cancels out when paired block resampling is used vs unpaired noise
    arm_a = [500.0 + 40.0 * math.sin(i * 0.7) for i in range(40)]
    arm_b = [v + 25.0 for v in arm_a]
    order = ["AB" if i % 2 == 0 else "BA" for i in range(40)]

    comp = evaluate_paired_benchmark_v3(
        _v3_protocol(min_trials=40, paired_blocks=40),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=40,
        environment=_clean_env(),
        execution_order=order,
    )
    assert comp.status == "PASS"
    assert abs(comp.estimands[0].delta_estimate - 25.0) < 1e-9
    assert comp.estimands[0].delta_ci.ci_low > 20.0
    assert comp.statistically_significant is True

    # Family-wise Holm-Bonferroni correction updates adjusted_p_value
    adjusted_family = apply_holm_bonferroni_v3([comp, comp])
    assert all(item.adjusted_p_value == min(1.0, (comp.raw_p_value or 0.0) * 2.0) for item in adjusted_family)

    # Non-counterbalanced order fails closed
    bad_order = evaluate_paired_benchmark_v3(
        _v3_protocol(min_trials=40, paired_blocks=40),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=40,
        environment=_clean_env(),
        execution_order=["AB"] * 40,
    )
    assert bad_order.status == "REJECTED"
    assert "non_counterbalanced_ab_ba_order" in bad_order.failure_reasons

    # Canary +25% regression sensitivity self-test passes with required thresholds
    canary = run_canary_sensitivity_self_test(resamples=MIN_DEV_BOOTSTRAP_RESAMPLES, ci_enforced=False)
    assert canary.passed is True
    assert canary.quarantine_status == "SENSITIVE_OK"
    assert canary.adjusted_p_value <= 0.05
    assert abs(canary.cliffs_delta) >= 0.33


@pytest.mark.parametrize(
    "execution_order",
    [None, ["AB"] * 29 + ["BA"]],
    ids=("missing", "imbalanced"),
)
def test_paired_v3_rejects_missing_or_imbalanced_execution_order(execution_order: list[str] | None) -> None:
    arm_a = [100.0 + float(index) for index in range(30)]
    arm_b = [value + 25.0 for value in arm_a]

    comparison = evaluate_paired_benchmark_v3(
        _v3_protocol(),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=execution_order,
    )

    assert comparison.status == "REJECTED"
    assert "non_counterbalanced_ab_ba_order" in comparison.failure_reasons


def test_paired_v3_artifact_hash_binds_observed_samples() -> None:
    arm_a = [100.0 + index for index in range(30)]
    environment = _clean_env()

    def evaluate(delta: float) -> PairedBenchmarkComparisonV3:
        return evaluate_paired_benchmark_v3(
            _v3_protocol(),
            arm_a,
            [value + delta for value in arm_a],
            warmups=10,
            paired_blocks=30,
            environment=environment,
            execution_order=["AB", "BA"] * 15,
        )

    lower_delta = evaluate(20.0)
    higher_delta = evaluate(40.0)
    assert lower_delta.status == higher_delta.status == "PASS"
    assert lower_delta.estimands[0].delta_estimate == 20.0
    assert higher_delta.estimands[0].delta_estimate == 40.0
    assert lower_delta.raw_p_value == higher_delta.raw_p_value
    assert lower_delta.artifact_hash != higher_delta.artifact_hash
    assert lower_delta.artifact_hash == evaluate(20.0).artifact_hash


def test_paired_v3_artifact_hash_binds_contaminated_host_measurements() -> None:
    samples = [100.0 + index for index in range(30)]
    environment = replace(_clean_env(), logical_cpus=4)

    def evaluate(load_avg: float) -> PairedBenchmarkComparisonV3:
        return evaluate_paired_benchmark_v3(
            _v3_protocol(),
            samples,
            samples,
            warmups=10,
            paired_blocks=30,
            environment=replace(environment, pre_run_load_avg=load_avg),
            execution_order=["AB", "BA"] * 15,
        )

    overloaded = evaluate(2.0)
    heavily_overloaded = evaluate(3.0)
    assert overloaded.status == heavily_overloaded.status == "CONTAMINATED"
    assert overloaded.contamination_flags == heavily_overloaded.contamination_flags == ("pre_run_load_avg_exceeded",)
    assert overloaded.observations_hash == heavily_overloaded.observations_hash
    assert overloaded.environment_hash != heavily_overloaded.environment_hash
    assert overloaded.artifact_hash != heavily_overloaded.artifact_hash


def test_paired_v3_rejects_declared_block_count_different_from_observations() -> None:
    arm_a = [100.0 + float(index) for index in range(30)]
    comparison = evaluate_paired_benchmark_v3(
        _v3_protocol(),
        arm_a,
        [value + 25.0 for value in arm_a],
        warmups=10,
        paired_blocks=31,
        environment=_clean_env(),
        execution_order=["AB" if index % 2 == 0 else "BA" for index in range(30)],
    )

    assert comparison.status == "REJECTED"
    assert "paired_block_observation_mismatch" in comparison.failure_reasons


def test_paired_v3_rejects_additional_blocks_beyond_the_registered_count() -> None:
    comparison = evaluate_paired_benchmark_v3(
        _v3_protocol(),
        [100.0] * 32,
        [125.0] * 32,
        warmups=10,
        paired_blocks=32,
        environment=_clean_env(),
        execution_order=["AB", "BA"] * 16,
    )

    assert comparison.status == "REJECTED"
    assert "paired_blocks_exceed_preregistered_count" in comparison.failure_reasons


def test_paired_v3_rejects_balanced_order_that_differs_from_registered_schedule() -> None:
    comparison = evaluate_paired_benchmark_v3(
        _v3_protocol(),
        [100.0] * 30,
        [125.0] * 30,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=["AB"] * 15 + ["BA"] * 15,
    )

    assert comparison.status == "REJECTED"
    assert "execution_order_mismatch" in comparison.failure_reasons


def test_paired_v3_identical_arms_do_not_prove_an_effect() -> None:
    arm = [100.0 + index for index in range(30)]
    comparison = evaluate_paired_benchmark_v3(
        _v3_protocol(),
        arm,
        list(arm),
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=["AB", "BA"] * 15,
    )

    assert comparison.status == "PASS"
    assert comparison.estimands[0].delta_ci.ci_low == comparison.estimands[0].delta_ci.ci_high == 0
    assert not comparison.practical_change_proven


def test_v3_missing_required_host_observations_stays_exploratory() -> None:
    protocol = _v3_protocol()
    env = replace(_clean_env(), measured_cpu_mhz=None, pre_run_load_avg=None)
    arm_a = [100.0] * 30
    arm_b = [150.0] * 30

    single = evaluate_benchmark_v3(protocol, arm_a, warmups=10, paired_blocks=30, environment=env)
    paired = evaluate_paired_benchmark_v3(
        protocol,
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=30,
        environment=env,
        execution_order=["AB", "BA"] * 15,
    )

    assert single.status == paired.status == "EXPLORATORY"
    assert single.contamination_verdict == paired.contamination_verdict == "UNKNOWN"
    assert single.distribution is not None
    assert paired.estimands[0].delta_estimate == 50.0
    assert {"load_avg_unavailable", "cpu_frequency_unavailable"} <= set(paired.contamination_flags)
    assert not apply_holm_bonferroni_v3([paired])[0].practical_change_proven


def test_open_loop_hdrhistogram_and_coordinated_omission_detection() -> None:
    hist = HdrHistogramLog()
    for val in range(1, 10_001):
        hist.record_ns(val * 1_000)
    summary = hist.summary()
    assert abs(summary.p50_ns - 5_000_000.0) / 5_000_000.0 < 0.002
    assert abs(summary.p95_ns - 9_500_000.0) / 9_500_000.0 < 0.002
    assert abs(summary.p99_ns - 9_900_000.0) / 9_900_000.0 < 0.002

    svc_times = [50_000] * 1_000
    svc_times[200] = 20_000_000  # 20ms pause causing queueing collapse
    svc_h, soj_h, admitted, queued, completed, rejected, _timed_out = simulate_open_loop_queue(
        svc_times,
        15_000.0,
        workers=1,
        queue_capacity=2_000,
    )
    assert admitted == 1_000 and completed == 1_000 and rejected == 0
    assert queued > 50
    assert soj_h.quantile(0.99) > svc_h.quantile(0.99) * 10.0

    # Calibration probe runs real callable
    calls = 0

    def _work() -> None:
        nonlocal calls
        calls += 1

    mu_max = OpenLoopHarness.calibrate_capacity(64, _work)
    assert mu_max > 0.0 and calls >= 80


def test_darwin_thermal_and_kvm_steal_contamination_v3() -> None:
    from aegis_cognition.benchmark import _parse_darwin_pmset_therm, _parse_proc_stat_steal, _compute_steal_ratio

    assert _parse_darwin_pmset_therm("Note: No thermal warning\nCPU_Speed_Limit = 100") == "nominal"
    assert _parse_darwin_pmset_therm("No thermal warning\nCPU_Speed_Limit = 70") == "serious"
    assert _parse_darwin_pmset_therm("unrecognized output") is None
    assert _parse_proc_stat_steal("cpu  100 0 50 800 10 0 20 20 0 0") == (20, 1000)
    assert _compute_steal_ratio((20, 1000), (25, 2000)) == 0.005

    kvm_env = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        pre_run_load_avg=0.2,
        post_run_load_avg=0.3,
        cpu_steal_ratio=0.002,
        virtualization="gce",
    )
    verdict, reasons = kvm_env.evaluate_contamination(enforce_clean_worktree=False)
    assert verdict == "CLEAN", reasons

    darwin_hot = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        pre_run_load_avg=0.2,
        post_run_load_avg=0.3,
        thermal_state="serious",
    )
    verdict2, reasons2 = darwin_hot.evaluate_contamination(enforce_clean_worktree=False)
    assert verdict2 == "CONTAMINATED"
    assert "thermal_pressure_elevated:serious" in reasons2


def test_v3_darwin_thermal_and_kvm_steal_telemetry_and_gcp_quota_guard() -> None:
    from aegis_cognition.benchmark import (
        BenchmarkHostSample,
        _parse_darwin_pmset_therm,
        _parse_proc_stat_steal,
    )
    from scripts.cloud_m8.gcp_spot_orchestrator import GCPSpotOrchestrator, SpotVMConfig

    assert _parse_darwin_pmset_therm("Note: No thermal warning level has been recorded") == "nominal"
    assert _parse_darwin_pmset_therm("CPU_Speed_Limit = 65") == "serious"
    assert _parse_darwin_pmset_therm("No thermal warning\nCPU_Speed_Limit = 70") == "serious"
    assert _parse_darwin_pmset_therm("pmset: unexpected format") is None
    s0 = _parse_proc_stat_steal("cpu  1000 0 200 8800 0 0 0 10 0 0")
    s1 = _parse_proc_stat_steal("cpu  2000 0 400 17600 0 0 0 15 0 0")
    assert s0 == (10, 10010) and s1 == (15, 20015)

    before_mac = BenchmarkHostSample(0.1, (), 100, thermal_state="nominal")
    after_mac = BenchmarkHostSample(0.12, (), 100, thermal_state="nominal")
    env_mac = EnvironmentFingerprintV3.capture_host(before_mac, network_policy="offline", after=after_mac)
    assert env_mac.evaluate_contamination()[0] == "CLEAN"

    env_hot = replace(env_mac, thermal_state="serious")
    verdict_hot, flags_hot = env_hot.evaluate_contamination()
    assert verdict_hot == "CONTAMINATED"
    assert "thermal_pressure_elevated:serious" in flags_hot

    before_kvm = BenchmarkHostSample(0.1, (), 100, cpu_steal_jiffies=s0, virtualization="gce")
    after_kvm = BenchmarkHostSample(0.12, (), 100, cpu_steal_jiffies=s1, virtualization="gce")
    env_kvm = EnvironmentFingerprintV3.capture_host(before_kvm, network_policy="offline", after=after_kvm)
    assert env_kvm.evaluate_contamination()[0] == "CLEAN"

    noisy_kvm = replace(env_kvm, cpu_steal_ratio=0.05)
    verdict_noisy, flags_noisy = noisy_kvm.evaluate_contamination()
    assert verdict_noisy == "CONTAMINATED"
    assert "kvm_cpu_steal_gt_1pct" in flags_noisy

    cfg = SpotVMConfig(
        project_id="test-proj", zone="asia-southeast1-a", provisioning_model="SPOT", max_runtime_seconds=900
    )
    assert cfg.region == "asia-southeast1"
    orch = GCPSpotOrchestrator()
    cmd = orch.build_create_command(cfg, Path("scripts/cloud_m8/startup_compute.sh"))
    assert any("max_runtime_sec=900" in item for item in cmd)


def test_paired_v3_direction_rank_biserial_holm_rehash_and_ci_enforced(tmp_path: Path) -> None:
    from aegis_cognition.benchmark import (
        InLoopOutputAccumulator,
        compute_sut_provenance_hash,
        matched_rank_biserial,
        run_sut_canary_check,
        run_verified_timed_loop,
        wilcoxon_signed_rank_test,
    )

    # 1. Regression vs Improvement direction (lower_is_better, p50 primary estimand with 30 blocks)
    proto_low = replace(_v3_protocol(), direction="lower_is_better", percentile=50)
    base_arm = [200.0 + (i % 5) for i in range(30)]
    faster_arm = [140.0 + (i % 5) for i in range(30)]
    slower_arm = [260.0 + (i % 5) for i in range(30)]
    order = ["AB", "BA"] * 15

    imp = evaluate_paired_benchmark_v3(
        proto_low,
        base_arm,
        faster_arm,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=order,
    )
    reg = evaluate_paired_benchmark_v3(
        proto_low,
        base_arm,
        slower_arm,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=order,
    )

    assert imp.effect_direction == "IMPROVEMENT"
    assert imp.direction_improved is True
    assert imp.primary_estimand == "p50"
    assert imp.holm_applied is False
    assert imp.practical_improvement_proven is False  # Requires post-Holm!
    assert imp.enforced_gate_passed is False
    assert "unbacked_declarative_counts" in imp.unverified_gates

    assert reg.effect_direction == "REGRESSION"
    assert reg.direction_improved is False
    assert reg.practical_improvement_proven is False
    # Backward compat: practical_change_proven reflects significant magnitude regardless of sign
    assert reg.practical_change_proven is True

    # Matched rank-biserial matches Wilcoxon W+ / W- formula
    w_imp = wilcoxon_signed_rank_test(base_arm, faster_arm)
    assert imp.matched_rank_biserial == pytest.approx(matched_rank_biserial(w_imp))
    assert imp.matched_rank_biserial < -0.9
    assert reg.matched_rank_biserial > 0.9

    # 2. Holm-Bonferroni MUST recompute artifact_hash binding adjusted_p_value & holm_family_size
    pre_hash_imp = imp.artifact_hash
    adjusted = apply_holm_bonferroni_v3([imp, reg])
    adj_imp, adj_reg = adjusted
    assert adj_imp.holm_applied is True
    assert adj_imp.holm_family_size == 2
    assert adj_imp.artifact_hash != pre_hash_imp
    assert adj_imp.practical_improvement_proven is True
    assert adj_reg.practical_improvement_proven is False  # Regression MUST NEVER prove practical improvement!

    # 3. ci_enforced=True MUST reject declarative warmups/paired_blocks without real attestation
    proto_enforced = replace(proto_low, ci_enforced=True, bootstrap_resamples=DEFAULT_BOOTSTRAP_RESAMPLES)
    rejected_unbacked = evaluate_paired_benchmark_v3(
        proto_enforced,
        base_arm,
        faster_arm,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=order,
    )
    assert rejected_unbacked.status == "REJECTED"
    assert rejected_unbacked.enforced_gate_passed is False
    assert "unbacked_declarative_counts" in rejected_unbacked.failure_reasons

    # 4. Real in-loop output accumulator + verified timed loop + SUT canary -> passes ci_enforced=True!
    sut_file = tmp_path / "sut_kernel.py"
    sut_file.write_text(
        "def kernel(x: int) -> int:\n    return sum((i * x) & 0xFF for i in range(500))\n", encoding="utf-8"
    )
    sut_prov = compute_sut_provenance_hash([sut_file], workspace_root=tmp_path)

    def _sut(payload: tuple[str, int]) -> int:
        tag, n = payload
        seed = sum(ord(ch) for ch in tag) & 0xFF
        acc = seed
        for i in range(n * 3_000):
            acc = (acc * 1_103_515_245 + 12_345 + i + seed) & 0x7FFF_FFFF
        return acc

    def _validator(payload: object, output: object, _digest: str) -> bool:
        return type(output) is int and isinstance(payload, tuple) and output == _sut(payload)

    canary = run_sut_canary_check(
        sut_fn=_sut,
        payload_n=("canary", 1),
        payload_2n=("canary", 2),
        fresh_payloads=(("alpha", 1), ("beta", 1)),
        validator_fn=_validator,
        sut_paths=[sut_file],
        workspace_root=tmp_path,
        iterations=10,
        min_scaling_ratio=1.15,
    )
    assert canary.passed is True
    assert canary.input_sensitivity_passed is True
    assert canary.valid_output_accepted is True
    assert canary.corrupted_output_rejected is True
    assert canary.scaling_detected is True
    assert canary.sut_provenance_hash == sut_prov

    acc = InLoopOutputAccumulator()
    d0 = acc.fold_iteration(0, "p0", 12345)
    d1 = acc.fold_iteration(1, "p1", 67890)
    assert d0 != d1 and acc.distinct_digest_count == 2 and acc.iteration_count == 2

    samples_ns, attestation = run_verified_timed_loop(
        _sut,
        [("iter-a", 1), ("iter-b", 1), ("iter-c", 1)] * 10,
        warmups=10,
        validator_fn=_validator,
        sut_paths=[sut_file],
        workspace_root=tmp_path,
        canary_attestation_hash=canary.canary_attestation_hash,
    )
    assert len(samples_ns) == 30
    assert attestation.validator_passed is True
    assert attestation.distinct_output_digests >= 2

    enforced = evaluate_paired_benchmark_v3(
        proto_enforced,
        base_arm,
        faster_arm,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=order,
        execution_attestation=attestation,
    )
    assert enforced.status == "PASS"
    assert enforced.enforced_gate_passed is True
    assert enforced.unverified_gates == ()

    # 5. Open-loop mode labeling: simulation vs live concurrent worker pacer
    from aegis_cognition.benchmark import OpenLoopConfig

    fast_cfg = OpenLoopConfig(
        utilization_levels=(0.5,),
        requests_per_point=32,
        worker_threads=2,
        queue_capacity=64,
        epochs=4,
        bootstrap_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        min_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
    )
    sim_report = OpenLoopHarness.sweep_callable("sim-check", lambda: lambda: None, config=fast_cfg)
    assert sim_report.execution_mode == "OPEN_LOOP_QUEUE_SIMULATION"

    live_report = OpenLoopHarness.sweep_concurrent("live-check", lambda: lambda: None, config=fast_cfg)
    assert live_report.execution_mode == "LIVE_CONCURRENT_OPEN_LOOP"
    assert live_report.points[0].completed == 32


def test_sec_aese_010_attestation_override_subsampling_and_noop_contamination(tmp_path: Path) -> None:
    import sys

    from aegis_cognition.benchmark import (
        BenchmarkExecutionAttestation,
        run_verified_timed_loop,
    )

    # 1. Failed execution_attestation MUST NEVER be overridden by caller kwarg validator_passed=True.
    failed_att = BenchmarkExecutionAttestation(
        recorded_warmups=10,
        recorded_paired_blocks=30,
        output_digest="a" * 64,
        per_iteration_digest_count=30,
        distinct_output_digests=30,
        validator_command=("validator",),
        validator_exit_code=1,
        validator_passed=False,
        sut_provenance_hash="b" * 64,
        canary_attestation_hash="c" * 64,
    )
    proto = _v3_protocol()
    env = _clean_env()
    single = evaluate_benchmark_v3(
        proto,
        [100.0 + float(i % 5) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=env,
        validator_passed=True,
        execution_attestation=failed_att,
    )
    assert single.status != "PASS"
    assert single.enforced_gate_passed is False
    assert "BENCH_VALIDATOR_FAILED" in single.unverified_gates

    paired = evaluate_paired_benchmark_v3(
        proto,
        [100.0 + float(i % 5) for i in range(30)],
        [130.0 + float(i % 5) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=env,
        execution_order=["AB", "BA"] * 15,
        validator_passed=True,
        execution_attestation=failed_att,
    )
    assert paired.status != "PASS"
    assert paired.enforced_gate_passed is False
    assert "BENCH_VALIDATOR_FAILED" in paired.unverified_gates

    # 2. run_verified_timed_loop with validator_command MUST validate 100% of iterations at N=128 (no subsampling).
    val_script = tmp_path / "strict_val.py"
    val_script.write_text(
        "import json, sys\n"
        "doc = json.load(sys.stdin)\n"
        "iters = doc.get('iterations', [])\n"
        "if len(iters) != 128:\n"
        "    sys.exit(2)\n"
        "for item in iters:\n"
        "    if item['output'] != item['payload'] * 2:\n"
        "        sys.exit(1)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )

    def _corrupt_odd_sut(x: int) -> int:
        return (x * 2) if (x % 2 == 0) else -999

    _, att_corrupt = run_verified_timed_loop(
        _corrupt_odd_sut,
        list(range(128)),
        warmups=2,
        validator_command=(sys.executable, str(val_script)),
        workspace_root=tmp_path,
        canary_attestation_hash="c" * 64,
    )
    assert att_corrupt.validator_passed is False
    assert att_corrupt.validator_exit_code != 0

    _, att_clean = run_verified_timed_loop(
        lambda x: x * 2,
        list(range(128)),
        warmups=2,
        validator_command=(sys.executable, str(val_script)),
        workspace_root=tmp_path,
        canary_attestation_hash="c" * 64,
    )
    assert att_clean.validator_passed is True
    assert att_clean.validator_exit_code == 0

    # 3. BenchmarkProtocolV3 rejects arbitrary/unrecognized contamination_checks=('noop',).
    with pytest.raises(ValueError, match="contamination_checks"):
        replace(_v3_protocol(), contamination_checks=("noop",)).validate()
    with pytest.raises(ValueError, match="host telemetry"):
        replace(_v3_protocol(), contamination_checks=("leak",)).validate()
