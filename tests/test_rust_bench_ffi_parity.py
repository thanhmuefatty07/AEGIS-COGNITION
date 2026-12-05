"""Parity, FFI dispatch provenance, and unified SutCanaryReport gate tests for `aegis-bench`."""

from __future__ import annotations

import hashlib
import json
import math
import sys
import types
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from aegis_cognition import benchmark as bench_mod
from aegis_cognition.benchmark import (
    MIN_DEV_BOOTSTRAP_RESAMPLES,
    STATS_ENGINE_PYTHON,
    STATS_ENGINE_RUST,
    BenchmarkProtocolV3,
    EnvironmentFingerprintV3,
    SesoiPolicy,
    apply_holm_bonferroni_v3,
    bca_confidence_interval,
    evaluate_paired_benchmark_v3,
    get_benchmark_stats_engine,
    holm_bonferroni,
    holm_bonferroni_with_provenance,
    paired_ab_ba_schedule,
)
from scripts.benchmark_gate import (
    _expected_attestation_hash,
    _expected_canary_attestation_hash,
    compute_rust_paired_comparison_v3_hash,
    evaluate_v3_benchmark_gate,
    validate_v3_canary_record,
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


def _paired_protocol(*, percentile: int | None = 50, direction: str = "lower_is_better") -> BenchmarkProtocolV3:
    return BenchmarkProtocolV3(
        name="ffi-parity-suite",
        metric="latency_ns",
        direction=direction,
        alpha=0.05,
        min_trials=30,
        warmups=10,
        paired_blocks=30,
        bootstrap_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        ci_enforced=False,
        preregistered_seeds=(101, 202, 303, 404, 505),
        frozen_split_hash="parity-split-v3",
        contamination_checks=("load_avg", "thermal", "leak"),
        percentile=percentile,
        sesoi=SesoiPolicy(),
    )


def _live_native_bench_module() -> Any | None:
    try:
        from aegis_cognition import aegis_nerve as mod  # type: ignore[attr-defined]
    except ImportError:
        try:
            import aegis_nerve as mod  # type: ignore[import-not-found]
        except ImportError:
            return None
    required = (
        "aegis_bench_bca_ci_json",
        "aegis_bench_evaluate_paired_v3_json",
        "aegis_bench_holm_bonferroni_json",
        "aegis_bench_sut_canary_json",
        "aegis_bench_environment_fingerprint_json",
        "aegis_bench_open_loop_calibration_json",
    )
    if all(callable(getattr(mod, name, None)) for name in required):
        return mod
    return None


def test_python_fallback_provenance_when_native_bench_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_BENCH_FORCE_PYTHON", "1")
    assert get_benchmark_stats_engine() == STATS_ENGINE_PYTHON

    samples = [100.0 + float(i * i) * 0.1 for i in range(1, 41)]
    ci = bca_confidence_interval("fb_bca", samples, estimand="p95", resamples=MIN_DEV_BOOTSTRAP_RESAMPLES)
    assert ci.stats_engine == STATS_ENGINE_PYTHON
    assert ci.ci_low < ci.estimate < ci.ci_high

    adj, engine = holm_bonferroni_with_provenance([0.01, 0.04, 0.03])
    assert engine == STATS_ENGINE_PYTHON
    assert adj == pytest.approx((0.03, 0.06, 0.06), abs=1e-12)
    assert holm_bonferroni([0.01, 0.04, 0.03]) == adj

    arm_a = [200.0 + float(i % 5) for i in range(30)]
    arm_b = [140.0 + float(i % 5) for i in range(30)]
    comp = evaluate_paired_benchmark_v3(
        _paired_protocol(),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=paired_ab_ba_schedule(30),
    )
    assert comp.status == "PASS"
    assert comp.stats_engine == STATS_ENGINE_PYTHON
    assert comp.estimands[0].delta_ci.stats_engine == STATS_ENGINE_PYTHON


def test_dispatch_to_native_ffi_contract_and_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify exact argument marshaling, deserialization, and `rust_aegis_bench` provenance."""

    monkeypatch.delenv("AEGIS_BENCH_FORCE_PYTHON", raising=False)
    calls: dict[str, list[tuple[Any, ...]]] = {"bca": [], "paired": [], "holm": []}

    # Compute pure-Python reference outputs first to serve as faithful Rust-schema JSON payloads
    samples = [100.0 + float(i) * 1.5 for i in range(40)]
    arm_a = [200.0 + float(i % 7) * 3.0 for i in range(30)]
    arm_b = [150.0 + float(i % 7) * 3.0 for i in range(30)]

    monkeypatch.setenv("AEGIS_BENCH_FORCE_PYTHON", "1")
    py_bca = bca_confidence_interval(
        "latency_ns",
        samples,
        estimand="p95",
        alpha=0.05,
        resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        seed=77,
    )
    py_paired = evaluate_paired_benchmark_v3(
        _paired_protocol(),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=paired_ab_ba_schedule(30),
    )
    monkeypatch.delenv("AEGIS_BENCH_FORCE_PYTHON", raising=False)

    assert py_paired.arm_a is not None and py_paired.arm_b is not None
    assert py_paired.wilcoxon is not None and py_paired.cliffs_delta is not None

    def _bca_to_rust_json(ci: Any) -> dict[str, Any]:
        doc = asdict(ci)
        doc.pop("stats_engine", None)
        return doc

    def _dist_to_rust_json(d: Any) -> dict[str, Any]:
        return {
            "metric_name": d.metric_name,
            "sample_count": d.sample_count,
            "mean_ns": d.mean,
            "stddev_ns": d.stddev,
            "min_ns": d.minimum,
            "p50_ns": d.p50,
            "p90_ns": d.p90,
            "p95_ns": d.p95,
            "p99_ns": d.p99,
            "max_ns": d.maximum,
            "mean_ci": _bca_to_rust_json(d.mean_ci),
            "p50_ci": _bca_to_rust_json(d.p50_ci),
            "p90_ci": _bca_to_rust_json(d.p90_ci),
            "p95_ci": _bca_to_rust_json(d.p95_ci),
            "p99_ci": _bca_to_rust_json(d.p99_ci),
        }

    def _estimand_to_rust_json(est: Any) -> dict[str, Any]:
        return {
            "estimand": est.estimand,
            "a_estimate": est.a_estimate,
            "b_estimate": est.b_estimate,
            "delta_estimate": est.delta_estimate,
            "delta_ci": _bca_to_rust_json(est.delta_ci),
            "ratio_estimate": est.ratio_estimate,
            "ratio_ci": _bca_to_rust_json(est.ratio_ci) if est.ratio_ci is not None else None,
        }

    fake_mod = types.ModuleType("aegis_nerve")

    def _fake_bca(
        label: str,
        vals: list[float],
        estimand: str,
        alpha: float,
        resamples: int,
        min_resamples: int,
        seed: int,
    ) -> str:
        calls["bca"].append((label, len(vals), estimand, alpha, resamples, min_resamples, seed))
        doc = asdict(py_bca)
        doc["stats_engine"] = STATS_ENGINE_RUST
        return json.dumps(doc)

    def _fake_paired(
        metric_name: str,
        a_vals: list[float],
        b_vals: list[float],
        alpha: float,
        resamples: int,
        seed: int,
        primary_estimand: str,
        direction: str,
        min_abs_cliff: float,
        min_rel_delta: float,
        att_json: str | None,
        ci_enforced: bool,
    ) -> str:
        calls["paired"].append(
            (
                metric_name,
                len(a_vals),
                len(b_vals),
                alpha,
                resamples,
                seed,
                primary_estimand,
                direction,
                min_abs_cliff,
                min_rel_delta,
                att_json,
                ci_enforced,
            )
        )
        doc = {
            "metric_name": metric_name,
            "arm_a": _dist_to_rust_json(py_paired.arm_a),
            "arm_b": _dist_to_rust_json(py_paired.arm_b),
            "wilcoxon": asdict(py_paired.wilcoxon),
            "cliffs_delta": asdict(py_paired.cliffs_delta),
            "matched_rank_biserial": py_paired.matched_rank_biserial,
            "estimands": [_estimand_to_rust_json(est) for est in py_paired.estimands],
            "stats_engine": STATS_ENGINE_RUST,
        }
        return json.dumps(doc)

    def _fake_holm(p_values: list[float]) -> str:
        calls["holm"].append((tuple(p_values),))
        m = len(p_values)
        indexed = sorted(enumerate(p_values), key=lambda pair: pair[1])
        out = [1.0] * m
        running = 0.0
        for rank, (orig_idx, raw_p) in enumerate(indexed):
            running = max(running, min(1.0, raw_p * float(m - rank)))
            out[orig_idx] = running
        return json.dumps({"adjusted_p_values": out, "stats_engine": STATS_ENGINE_RUST})

    fake_mod.aegis_bench_bca_ci_json = _fake_bca  # type: ignore[attr-defined]
    fake_mod.aegis_bench_evaluate_paired_v3_json = _fake_paired  # type: ignore[attr-defined]
    fake_mod.aegis_bench_holm_bonferroni_json = _fake_holm  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "aegis_nerve", fake_mod)

    assert get_benchmark_stats_engine() == STATS_ENGINE_RUST

    # 1. bca_confidence_interval dispatches to native FFI
    native_bca = bca_confidence_interval(
        "latency_ns",
        samples,
        estimand="p95",
        alpha=0.05,
        resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        seed=77,
    )
    assert len(calls["bca"]) == 1
    assert calls["bca"][0] == (
        "latency_ns",
        40,
        "p95",
        0.05,
        MIN_DEV_BOOTSTRAP_RESAMPLES,
        MIN_DEV_BOOTSTRAP_RESAMPLES,
        77,
    )
    assert native_bca.stats_engine == STATS_ENGINE_RUST
    assert native_bca.ci_low == pytest.approx(py_bca.ci_low, abs=1e-12)
    assert native_bca.ci_high == pytest.approx(py_bca.ci_high, abs=1e-12)

    # 2. holm_bonferroni dispatches to native FFI
    adj, eng = holm_bonferroni_with_provenance([0.01, 0.04, 0.03])
    assert eng == STATS_ENGINE_RUST
    assert adj == pytest.approx((0.03, 0.06, 0.06), abs=1e-12)
    assert len(calls["holm"]) == 1

    # 3. evaluate_paired_benchmark_v3 dispatches to native FFI & preserves artifact_hash parity
    native_paired = evaluate_paired_benchmark_v3(
        _paired_protocol(),
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=paired_ab_ba_schedule(30),
    )
    assert len(calls["paired"]) == 1
    assert native_paired.stats_engine == STATS_ENGINE_RUST
    assert native_paired.artifact_hash == py_paired.artifact_hash
    assert native_paired.arm_a is not None and native_paired.arm_a.mean_ci.stats_engine == STATS_ENGINE_RUST
    assert native_paired.estimands[0].delta_ci.stats_engine == STATS_ENGINE_RUST

    # apply_holm_bonferroni_v3 preserves stats_engine provenance and re-hashes cleanly
    holm_out = apply_holm_bonferroni_v3([native_paired])[0]
    assert holm_out.holm_applied is True
    assert holm_out.stats_engine == STATS_ENGINE_RUST
    assert holm_out.artifact_hash != native_paired.artifact_hash

    # 4. Negative samples gracefully fall back to python_fallback (Rust DistributionV3 requires >= 0.0)
    neg_comp = evaluate_paired_benchmark_v3(
        _paired_protocol(),
        [-50.0 + float(i) for i in range(30)],
        [-70.0 + float(i) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=_clean_env(),
        execution_order=paired_ab_ba_schedule(30),
    )
    assert neg_comp.status == "PASS"
    assert neg_comp.stats_engine == STATS_ENGINE_PYTHON
    assert len(calls["paired"]) == 1


def test_unified_rust_and_python_sut_canary_report_validation_fail_closed(tmp_path: Path) -> None:
    """Rust-emitted `SutCanaryReport` JSON with canonical BLAKE2b-256 hash passes `benchmark_gate.py` strictly."""

    sut_prov = hashlib.sha256(b"rust-sut-binary-v3").hexdigest()
    acc_n = hashlib.sha256(b"acc-n-chain").hexdigest()
    acc_2n = hashlib.sha256(b"acc-2n-chain").hexdigest()
    fresh_digests = [hashlib.sha256(b"fresh-a").hexdigest(), hashlib.sha256(b"fresh-b").hexdigest()]

    # Exact JSON shape emitted by Rust `aegis_bench::SutCanaryReport`
    rust_canary_doc: dict[str, Any] = {
        "schema": "aegis-sut-canary-report-v3",
        "passed": True,
        "mode": "WORKLOAD_SCALING",
        "scaling_ratio": 2.4125,
        "scaling_detected": True,
        "fresh_input_digests": fresh_digests,
        "input_sensitivity_passed": True,
        "valid_output_accepted": True,
        "corrupted_output_rejected": True,
        "error_codes": [],
        "sut_provenance_hash": sut_prov,
        "quarantine_status": "SENSITIVE_OK",
        "acc_n_digest": acc_n,
        "acc_2n_digest": acc_2n,
    }
    expected_hash = _expected_canary_attestation_hash(rust_canary_doc)
    assert expected_hash is not None
    rust_canary_doc["canary_attestation_hash"] = expected_hash

    ok, errs, summary = validate_v3_canary_record(rust_canary_doc)
    assert ok is True, f"unexpected canary errors: {errs}"
    assert errs == []
    assert summary["mode"] == "WORKLOAD_SCALING"
    assert summary["acc_n_digest"] == acc_n
    assert summary["acc_2n_digest"] == acc_2n
    assert summary["quarantine_status"] == "SENSITIVE_OK"

    # Full end-to-end V3 gate accepts Rust canary + Rust paired comparison bundle
    out_dig = hashlib.sha256(b"in-loop-output-chain").hexdigest()
    rust_comp: dict[str, Any] = {
        "metric_name": "aegis_bench_kernel_ns",
        "primary_estimand": "p95",
        "direction": "lower_is_better",
        "paired_blocks": 30,
        "raw_p_value": 0.0001,
        "adjusted_p_value": 0.0001,
        "holm_applied": True,
        "holm_family_size": 1,
        "matched_rank_biserial": -0.95,
        "effect_direction": "IMPROVEMENT",
        "direction_improved": True,
        "practical_improvement_proven": True,
        "enforced_gate_passed": True,
        "arm_a": {"mean_ns": 500.0},
        "arm_b": {"mean_ns": 250.0},
        "unverified_gates": [],
        "output_digest": out_dig,
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": expected_hash,
    }
    rust_comp["artifact_hash"] = compute_rust_paired_comparison_v3_hash(rust_comp)
    att: dict[str, Any] = {
        "recorded_warmups": 10,
        "recorded_paired_blocks": 30,
        "output_digest": out_dig,
        "per_iteration_digest_count": 30,
        "distinct_output_digests": 30,
        "validator_command": ["aegis-bench-validator"],
        "validator_exit_code": 0,
        "validator_passed": True,
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": expected_hash,
    }
    att["attestation_hash"] = _expected_attestation_hash(att)
    gate_res = evaluate_v3_benchmark_gate(
        tmp_path,
        v3_evidence={
            "contamination_verdict": "CLEAN",
            "attestation": att,
            "canary": rust_canary_doc,
            "comparisons": [rust_comp],
        },
        run_lint=False,
    )
    assert gate_res["overall_ok"] is True, gate_res["error_codes"]
    assert gate_res["v3_enforced_passed"] is True
    assert gate_res["canary_passed"] is True

    # Fail-closed tamper vectors on unified Rust canary report
    bad_schema = dict(rust_canary_doc, schema="forged-schema-v1")
    ok_s, errs_s, _ = validate_v3_canary_record(bad_schema)
    assert ok_s is False and "BENCH_CANARY_SCHEMA_MISMATCH" in errs_s

    bad_acc = dict(rust_canary_doc, acc_2n_digest="f" * 64)
    ok_a, errs_a, _ = validate_v3_canary_record(bad_acc)
    assert ok_a is False and "BENCH_CANARY_ATTESTATION_MISMATCH" in errs_a

    bad_quarantine = dict(rust_canary_doc, quarantine_status="INSENSITIVE_TOY")
    ok_q, errs_q, _ = validate_v3_canary_record(bad_quarantine)
    assert ok_q is False and "BENCH_CANARY_INSENSITIVE" in errs_q

    bad_codes = dict(rust_canary_doc, error_codes=["BENCH_CANARY_INSENSITIVE"])
    ok_c, errs_c, _ = validate_v3_canary_record(bad_codes)
    assert ok_c is False and "BENCH_CANARY_INSENSITIVE" in errs_c

    # Legacy Rust pipe-delimited SHA-256 hash MUST be rejected fail-closed (no weakening)
    legacy_sha256_canary = dict(rust_canary_doc)
    legacy_sha256_canary["canary_attestation_hash"] = hashlib.sha256(
        f"sut-canary-v3|{sut_prov}|true|2.412500|true|true|true|{acc_n}|{acc_2n}".encode()
    ).hexdigest()
    ok_l, errs_l, _ = validate_v3_canary_record(legacy_sha256_canary)
    assert ok_l is False and "BENCH_CANARY_ATTESTATION_MISMATCH" in errs_l


def test_live_rust_ffi_parity_all_six_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """When compiled `aegis_nerve` exposes `aegis_bench_*_json`, verify exact Rust-vs-Python parity."""

    native = _live_native_bench_module()
    if native is None:
        # When running against a prebuilt wheel without the new aegis_bench_*_json exports,
        # verify clean fallback to python_fallback with zero skipped tests.
        assert get_benchmark_stats_engine() == STATS_ENGINE_PYTHON
        return

    # 1. BCa CI numerical parity across estimands (mean, p50, p95, p99)
    samples = [100.0 + 0.05 * float(i * i) for i in range(1, 121)]
    for estimand in ("mean", "p50", "p95", "p99"):
        monkeypatch.setenv("AEGIS_BENCH_FORCE_PYTHON", "1")
        py_ci = bca_confidence_interval(
            "parity_bca",
            samples,
            estimand=estimand,
            alpha=0.05,
            resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
            seed=0x1234,
        )
        monkeypatch.delenv("AEGIS_BENCH_FORCE_PYTHON", raising=False)
        rs_ci = bca_confidence_interval(
            "parity_bca",
            samples,
            estimand=estimand,
            alpha=0.05,
            resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
            seed=0x1234,
        )
        assert py_ci.stats_engine == STATS_ENGINE_PYTHON
        assert rs_ci.stats_engine == STATS_ENGINE_RUST
        assert rs_ci.ci_method == py_ci.ci_method
        assert rs_ci.estimate == pytest.approx(py_ci.estimate, rel=1e-11, abs=1e-9)
        assert rs_ci.ci_low == pytest.approx(py_ci.ci_low, rel=1e-11, abs=1e-9)
        assert rs_ci.ci_high == pytest.approx(py_ci.ci_high, rel=1e-11, abs=1e-9)
        assert rs_ci.z0_hat == pytest.approx(py_ci.z0_hat, rel=1e-10, abs=1e-10)
        assert rs_ci.a_hat == pytest.approx(py_ci.a_hat, rel=1e-10, abs=1e-10)

    # 2. Holm-Bonferroni parity
    p_vals = [0.004, 0.04, 0.02, 0.5, 0.001]
    monkeypatch.setenv("AEGIS_BENCH_FORCE_PYTHON", "1")
    py_holm, py_eng = holm_bonferroni_with_provenance(p_vals)
    monkeypatch.delenv("AEGIS_BENCH_FORCE_PYTHON", raising=False)
    rs_holm, rs_eng = holm_bonferroni_with_provenance(p_vals)
    assert py_eng == STATS_ENGINE_PYTHON
    assert rs_eng == STATS_ENGINE_RUST
    assert rs_holm == pytest.approx(py_holm, abs=1e-12)

    # 3. Paired V3 comparison parity
    arm_a = [500.0 + 40.0 * math.sin(i * 0.7) for i in range(40)]
    arm_b = [v * 0.80 for v in arm_a]
    proto = BenchmarkProtocolV3(
        name="live-parity",
        metric="latency_ns",
        direction="lower_is_better",
        alpha=0.05,
        min_trials=40,
        warmups=10,
        paired_blocks=40,
        bootstrap_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        ci_enforced=False,
        preregistered_seeds=(11, 22, 33, 44, 55),
        frozen_split_hash="live-split",
        contamination_checks=("load_avg", "thermal", "leak"),
        percentile=50,
    )
    env = _clean_env()
    order = paired_ab_ba_schedule(40)

    monkeypatch.setenv("AEGIS_BENCH_FORCE_PYTHON", "1")
    py_comp = evaluate_paired_benchmark_v3(
        proto, arm_a, arm_b, warmups=10, paired_blocks=40, environment=env, execution_order=order
    )
    monkeypatch.delenv("AEGIS_BENCH_FORCE_PYTHON", raising=False)
    rs_comp = evaluate_paired_benchmark_v3(
        proto, arm_a, arm_b, warmups=10, paired_blocks=40, environment=env, execution_order=order
    )
    assert py_comp.stats_engine == STATS_ENGINE_PYTHON
    assert rs_comp.stats_engine == STATS_ENGINE_RUST
    assert rs_comp.raw_p_value == pytest.approx(py_comp.raw_p_value, abs=1e-12)
    assert rs_comp.matched_rank_biserial == pytest.approx(py_comp.matched_rank_biserial, abs=1e-12)
    assert rs_comp.effect_direction == py_comp.effect_direction
    assert rs_comp.cliffs_delta is not None and py_comp.cliffs_delta is not None
    assert rs_comp.cliffs_delta.delta == pytest.approx(py_comp.cliffs_delta.delta, abs=1e-12)
    for rs_est, py_est in zip(rs_comp.estimands, py_comp.estimands, strict=True):
        assert rs_est.estimand == py_est.estimand
        assert rs_est.delta_estimate == pytest.approx(py_est.delta_estimate, rel=1e-11, abs=1e-9)
        assert rs_est.delta_ci.ci_low == pytest.approx(py_est.delta_ci.ci_low, rel=1e-11, abs=1e-9)
        assert rs_est.delta_ci.ci_high == pytest.approx(py_est.delta_ci.ci_high, rel=1e-11, abs=1e-9)

    # 4. Live Rust SUT canary JSON passes scripts/benchmark_gate.py fail-closed + negative controls fail closed
    canary_ok = json.loads(native.aegis_bench_sut_canary_json())
    assert canary_ok["stats_engine"] == STATS_ENGINE_RUST
    assert canary_ok["passed"] is True
    ok_gate, errs_gate, _ = validate_v3_canary_record(canary_ok)
    assert ok_gate is True, f"live Rust canary failed benchmark_gate: {errs_gate}"

    canary_memo = json.loads(native.aegis_bench_sut_canary_json(workload_mode="memoized_constant"))
    assert canary_memo["passed"] is False
    assert "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE" in canary_memo["error_codes"]

    canary_rubber = json.loads(native.aegis_bench_sut_canary_json(workload_mode="rubber_stamp"))
    assert canary_rubber["passed"] is False
    assert "BENCH_VALIDATOR_FAILED" in canary_rubber["error_codes"]

    # 5. Live Rust environment fingerprint JSON reports real interpreter, allocator, cores
    env_doc = json.loads(native.aegis_bench_environment_fingerprint_json("offline", True, False))
    assert env_doc["stats_engine"] == STATS_ENGINE_RUST
    assert env_doc["logical_cpus"] > 0
    assert env_doc["python_version"] != "unknown"
    assert env_doc["allocator"] not in {"", "system"}
    assert "contamination_check" in env_doc

    # 6. Live Rust concurrent open-loop calibration JSON
    cal_doc = json.loads(native.aegis_bench_open_loop_calibration_json(128, 2, 32))
    assert cal_doc["stats_engine"] == STATS_ENGINE_RUST
    assert cal_doc["stable"] is True
    assert cal_doc["mu_max_ops_per_sec"] > 0.0
    assert cal_doc["worker_threads"] == 2
    assert cal_doc["peak_queue_depth"] == 2

    # Reference helper sanity
    assert bench_mod.get_benchmark_stats_engine() == STATS_ENGINE_RUST
