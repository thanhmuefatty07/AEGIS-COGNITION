"""Phase P2 behavioral tests: AESE sequential statistics, Benchmark Protocol V3 + Canary Gate,
AST-backed Affected Closure, and Hard Coverage-Closure State Machine.
"""

from __future__ import annotations

import json
import math
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aegis_cognition.aese import (
    AdaptiveMeasurementSpec,
    evaluate_adaptive_measurement,
    evaluate_paired_adaptive_measurement,
    lan_demets_obf_alpha_spent,
    lan_demets_obf_incremental_alpha,
    waudby_smith_ramdas_asymptotic_cs_margin,
)
from aegis_cognition.benchmark import (
    BenchmarkProtocolV3,
    EnvironmentFingerprintV3,
    OpenLoopHarness,
    apply_holm_bonferroni_v3,
    evaluate_paired_benchmark_v3,
    paired_ab_ba_schedule,
    run_sut_canary_check,
    run_verified_timed_loop,
)
from aegis_cognition.mcp_server import AegisMcpServer
from aegis_cognition.verification.closure_ledger import (
    MAX_CLOSURE_LEDGER_BYTES,
    NOT_TESTED_HEADER,
    ClosureLedgerError,
    ClosurePathSafetyError,
    ClosureTransitionError,
    CoverageClosureLedger,
    SutCoverageProof,
    build_closure_ledger_from_session_report,
    loads_strict_json,
    strip_invisible_unicode,
    validate_safe_fs_path,
    validate_safe_relative_path,
)
from aegis_cognition.verification.facade import VerificationFacade
from aegis_cognition.verification.gate import (
    evaluate_closure_status,
    plan_verification_obligations,
    run_benchmark_gate,
    verify_change_gate,
)
from aegis_cognition.verification.store import VerificationStore
from scripts import aese_affected_closure as closure_mod
from scripts import benchmark_gate as bg_mod


# ── 1. AESE Phase P2 Statistical Engine Tests ───────────────────────────────


def test_lan_demets_obf_alpha_spending_properties() -> None:
    alpha = 0.05
    grid = [0.25, 0.5, 0.75, 1.0]
    spent = [lan_demets_obf_alpha_spent(t, alpha) for t in grid]
    # Strictly increasing, conservative early, exact total alpha at t=1.0
    assert spent[0] > 0.0 and spent[0] < 0.001
    assert all(spent[i] < spent[i + 1] for i in range(len(spent) - 1))
    assert spent[-1] == pytest.approx(alpha, abs=1e-12)

    increments = [
        lan_demets_obf_incremental_alpha(
            n,
            min_observations=30,
            block_size=30,
            max_observations=120,
            alpha=alpha,
        )[0]
        for n in (30, 60, 90, 120)
    ]
    assert all(inc > 0.0 for inc in increments)
    assert sum(increments) == pytest.approx(alpha, abs=1e-12)


def test_waudby_smith_ramdas_asymptotic_cs_controls_continuous_peeking_fwer() -> None:
    rng = random.Random(20261201)
    # 1. Analytical margin decreases with n and increases as alpha shrinks
    s30 = [rng.gauss(10.0, 1.0) for _ in range(30)]
    s300 = s30 + [rng.gauss(10.0, 1.0) for _ in range(270)]
    m30 = waudby_smith_ramdas_asymptotic_cs_margin(s30, alpha=0.05, target_n=60)
    m300 = waudby_smith_ramdas_asymptotic_cs_margin(s300, alpha=0.05, target_n=60)
    m30_strict = waudby_smith_ramdas_asymptotic_cs_margin(s30, alpha=0.01, target_n=60)
    assert math.isfinite(m30) and m300 < m30 < m30_strict

    # 2. Continuous peeking under true null (mean == baseline == 10.0) MUST control false-pass <= 0.05
    spec = AdaptiveMeasurementSpec(
        metric="latency_ms",
        direction="lower_is_better",
        estimand="mean",
        alpha=0.05,
        min_observations=30,
        max_observations=120,
        block_size=10,
        warmup_count=0,
        sequential_method="always_valid_cs",
    )
    false_passes = 0
    trials = 80
    for _ in range(trials):
        stream = [rng.gauss(10.0, 1.0) for _ in range(120)]
        stopped_pass = False
        for n in range(30, 121, 10):
            res = evaluate_adaptive_measurement(spec, stream[:n], baseline=10.0)
            assert res.interval_method == "waudby_smith_ramdas_asymptotic_cs_v1"
            if res.status == "PASS":
                stopped_pass = True
                break
        if stopped_pass:
            false_passes += 1
    assert false_passes / trials <= 0.05

    # 3. Clear true improvement (mean == 8.5 vs baseline 10.0) resolves to PASS under always_valid_cs
    improved = [rng.gauss(8.5, 0.8) for _ in range(120)]
    res_imp = evaluate_adaptive_measurement(spec, improved, baseline=10.0)
    assert res_imp.status == "PASS"
    assert res_imp.ci_high is not None and res_imp.ci_high < 10.0


def test_aese_quantile_estimands_and_paired_ab_ba_estimation() -> None:
    rng = random.Random(42)
    # Skewed positive distribution: p95 >> p50
    sample = [math.exp(rng.gauss(2.0, 0.45)) for _ in range(120)]
    res_p50 = evaluate_adaptive_measurement(
        AdaptiveMeasurementSpec(
            metric="latency_ms",
            estimand="p50",
            min_observations=30,
            max_observations=120,
            block_size=10,
            warmup_count=0,
        ),
        sample,
    )
    res_p95 = evaluate_adaptive_measurement(
        AdaptiveMeasurementSpec(
            metric="latency_ms",
            estimand="p95",
            min_observations=30,
            max_observations=120,
            block_size=10,
            warmup_count=0,
        ),
        sample,
    )
    res_p99 = evaluate_adaptive_measurement(
        AdaptiveMeasurementSpec(
            metric="latency_ms",
            estimand="p99",
            min_observations=30,
            max_observations=120,
            block_size=10,
            warmup_count=0,
        ),
        sample,
    )
    assert res_p50.estimate is not None and res_p95.estimate is not None and res_p99.estimate is not None
    assert res_p50.estimate < res_p95.estimate < res_p99.estimate
    assert res_p95.ci_low is not None and res_p95.ci_high is not None
    assert res_p95.ci_low <= res_p95.estimate <= res_p95.ci_high

    # Paired AB/BA evaluation: improvement vs regression vs non-counterbalanced order (valid n=100 for p95)
    spec_paired = AdaptiveMeasurementSpec(
        metric="p95_latency_ms",
        direction="lower_is_better",
        estimand="p95",
        min_observations=30,
        max_observations=100,
        block_size=5,
        warmup_count=0,
    )
    order = paired_ab_ba_schedule(100)
    a_vals = [100.0 + (i % 7) * 2.0 for i in range(100)]
    b_faster = [v - 18.0 for v in a_vals]
    b_slower = [v + 18.0 for v in a_vals]

    p_imp = evaluate_paired_adaptive_measurement(spec_paired, a_vals, b_faster, execution_order=order)
    assert p_imp.status == "PASS"
    assert p_imp.effect_direction == "IMPROVEMENT"
    assert p_imp.direction_improved is True
    assert p_imp.matched_rank_biserial is not None and p_imp.matched_rank_biserial < -0.9

    p_reg = evaluate_paired_adaptive_measurement(spec_paired, a_vals, b_slower, execution_order=order)
    assert p_reg.status == "FAIL"
    assert p_reg.effect_direction == "REGRESSION"
    assert p_reg.direction_improved is False

    p_bad_order = evaluate_paired_adaptive_measurement(spec_paired, a_vals, b_faster, execution_order=["AB"] * 100)
    assert p_bad_order.status == "INSUFFICIENT_EVIDENCE"
    assert "non_counterbalanced_ab_ba_order" in p_bad_order.failure_reasons

    # Tail quantile sample floor: p99 at n=120 and paired p95 at n=30 MUST refuse PASS!
    res_p99_blocked = evaluate_adaptive_measurement(
        AdaptiveMeasurementSpec(
            metric="latency_ms",
            estimand="p99",
            min_observations=30,
            max_observations=120,
            block_size=10,
            warmup_count=0,
            relative_precision=0.99,
        ),
        sample,
    )
    assert res_p99_blocked.status == "INSUFFICIENT_EVIDENCE"
    assert "insufficient_tail_samples_for_quantile" in res_p99_blocked.failure_reasons

    p95_small = evaluate_paired_adaptive_measurement(
        AdaptiveMeasurementSpec(
            metric="p95_small",
            direction="lower_is_better",
            estimand="p95",
            min_observations=30,
            max_observations=30,
            block_size=5,
            warmup_count=0,
        ),
        a_vals[:30],
        b_faster[:30],
        execution_order=paired_ab_ba_schedule(30),
    )
    assert p95_small.status == "INSUFFICIENT_EVIDENCE"
    assert "insufficient_tail_samples_for_quantile" in p95_small.failure_reasons

    # Invalid spec, finite overflow diffs, and drifting paired p95 MUST fail closed (never crash or PASS)
    bad_spec_res = evaluate_paired_adaptive_measurement(
        AdaptiveMeasurementSpec(metric="", alpha=0.9),
        a_vals[:30],
        b_faster[:30],
        execution_order=paired_ab_ba_schedule(30),
    )
    assert bad_spec_res.status == "INSUFFICIENT_EVIDENCE"
    assert any(r.startswith("protocol_invalid:") for r in bad_spec_res.failure_reasons)

    overflow_res = evaluate_paired_adaptive_measurement(
        spec_paired,
        [-1e308] * 100,
        [1e308] * 100,
        execution_order=order,
    )
    assert overflow_res.status == "INSUFFICIENT_EVIDENCE"
    assert "numeric_overflow" in overflow_res.failure_reasons

    drifting_p95 = evaluate_paired_adaptive_measurement(
        spec_paired,
        [100.0] * 100,
        [90.0 - i * 3.0 for i in range(100)],
        execution_order=order,
    )
    assert drifting_p95.status == "UNSTABLE"
    assert "drift_exceeds_bound" in drifting_p95.failure_reasons


# ── 2. Benchmark Protocol V3 Gate, Canary (incl. DisposableWorktree), MCP & CLI ──


def test_sut_canary_catches_memoization_and_rubber_stamp_validator() -> None:
    # Memoized / constant-output SUT MUST fail with BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE
    memo_report = run_sut_canary_check(
        sut_fn=lambda _payload: 42,
        payload_n=("n", 1),
        payload_2n=("n", 2),
        fresh_payloads=(("a", 1), ("b", 1)),
        validator_fn=lambda _p, out, _d: out == 42,
        iterations=8,
    )
    assert memo_report.passed is False
    assert memo_report.input_sensitivity_passed is False
    assert "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE" in memo_report.error_codes

    # Rubber-stamp validator that accepts corrupted negative control MUST fail with BENCH_VALIDATOR_FAILED
    def _real_work(payload: tuple[str, int]) -> int:
        tag, mult = payload
        acc = sum(ord(c) for c in tag)
        for i in range(mult * 3_000):
            acc = (acc * 1_103_515_245 + 12_345 + i) & 0x7FFF_FFFF
        return acc

    rubber_stamp = run_sut_canary_check(
        sut_fn=_real_work,
        payload_n=("work", 1),
        payload_2n=("work", 2),
        fresh_payloads=(("x", 1), ("y", 1)),
        validator_fn=lambda _p, _out, _d: True,  # rubber stamp!
        iterations=8,
    )
    assert rubber_stamp.passed is False
    assert rubber_stamp.corrupted_output_rejected is False
    assert "BENCH_VALIDATOR_FAILED" in rubber_stamp.error_codes


def test_sut_canary_worktree_perturbation_in_disposable_worktree(tmp_path: Path) -> None:
    # Build a mini standalone project with a real SUT file and bench runner script
    sut_file = tmp_path / "sut_work.py"
    original_src = (
        "import os\n"
        "def run_work(tag: str) -> int:\n"
        "    acc = sum(ord(c) for c in tag)\n"
        "    for i in range(60_000):\n"
        "        acc = (acc * 1_103_515_245 + 12_345 + i) & 0x7FFF_FFFF\n"
        "    return acc\n"
        "if __name__ == '__main__':\n"
        "    print(run_work(os.environ.get('AEGIS_CANARY_INPUT', 'default')))\n"
    )
    sut_file.write_text(original_src, encoding="utf-8")

    def _perturb(src: str) -> str:
        return src.replace("range(60_000)", "range(480_000)")

    def _validate(payload: object, out: object, _digest: str) -> bool:
        tag = str(payload)
        acc = sum(ord(c) for c in tag)
        for i in range(60_000):
            acc = (acc * 1_103_515_245 + 12_345 + i) & 0x7FFF_FFFF
        return str(out).strip() == str(acc)

    report = run_sut_canary_check(
        workspace_root=tmp_path,
        sut_rel_path="sut_work.py",
        perturbation_fn=_perturb,
        bench_command=(sys.executable, "sut_work.py"),
        fresh_payloads=("wt-alpha", "wt-beta"),
        validator_fn=_validate,
        iterations=6,
        min_scaling_ratio=1.15,
    )
    assert report.mode == "WORKTREE_SUT_PERTURBATION"
    assert report.passed is True
    assert report.input_sensitivity_passed is True
    assert report.valid_output_accepted is True
    assert report.corrupted_output_rejected is True
    assert report.scaling_detected is True
    # Live workspace SUT MUST NEVER be mutated by DisposableWorktree perturbation!
    assert sut_file.read_text(encoding="utf-8") == original_src


def test_scripts_benchmark_gate_v3_and_mcp_cli_wiring(tmp_path: Path) -> None:
    # 1. Fail-closed when V3 evidence is missing
    missing = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence_path=tmp_path / "missing.json", run_lint=False)
    assert missing["overall_ok"] is False
    assert missing["v3_enforced_passed"] is False
    assert "BENCH_V3_EVIDENCE_MISSING" in missing["error_codes"]

    # 2. Build real V3 paired + Holm + in-loop validator + SUT canary bundle
    sut_file = tmp_path / "kernel.py"
    sut_file.write_text("def k(n: int) -> int:\n    return n * 2\n", encoding="utf-8")

    def _sut(payload: tuple[str, int]) -> int:
        tag, mult = payload
        acc = sum(ord(c) for c in tag)
        for i in range(mult * 3_500):
            acc = (acc * 1_103_515_245 + 12_345 + i) & 0x7FFF_FFFF
        return acc

    def _validator(payload: object, out: object, _digest: str) -> bool:
        return type(out) is int and isinstance(payload, tuple) and out == _sut(payload)

    canary = run_sut_canary_check(
        sut_fn=_sut,
        payload_n=("scale", 1),
        payload_2n=("scale", 2),
        fresh_payloads=(("in1", 1), ("in2", 1)),
        validator_fn=_validator,
        sut_paths=[sut_file],
        workspace_root=tmp_path,
        iterations=10,
    )
    assert canary.passed is True

    _, att = run_verified_timed_loop(
        _sut,
        [("in1", 1), ("in2", 1)] * 15,
        warmups=10,
        validator_fn=_validator,
        sut_paths=[sut_file],
        workspace_root=tmp_path,
        canary_attestation_hash=canary.canary_attestation_hash,
    )
    proto = BenchmarkProtocolV3(
        name="p2-gate-check",
        metric="latency_ns",
        direction="lower_is_better",
        min_trials=30,
        warmups=10,
        paired_blocks=30,
        percentile=50,
        ci_enforced=True,
        bootstrap_resamples=10_000,
        preregistered_seeds=(11, 22, 33, 44, 55),
        frozen_split_hash="a" * 64,
        contamination_checks=("load_avg", "thermal", "leak"),
    )
    env = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        rustc_version="1.94.0",
        cpu_governor="performance",
        pinned_cores="0-3",
        pre_run_load_avg=0.1,
        post_run_load_avg=0.12,
        baseline_cpu_mhz=3600.0,
        measured_cpu_mhz=3550.0,
    )
    comp = evaluate_paired_benchmark_v3(
        proto,
        [200.0 + (i % 4) for i in range(30)],
        [150.0 + (i % 4) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=env,
        execution_order=paired_ab_ba_schedule(30),
        execution_attestation=att,
    )
    holm_comp = apply_holm_bonferroni_v3([comp])[0]
    evidence = {
        "canary": canary.as_dict(),
        "attestation": att.as_dict(),
        "comparisons": [
            {
                "label": "kernel_p95",
                "status": holm_comp.status,
                "protocol_hash": holm_comp.protocol_hash,
                "environment_hash": holm_comp.environment_hash,
                "observations_hash": holm_comp.observations_hash,
                "raw_p_value": holm_comp.raw_p_value,
                "adjusted_p_value": holm_comp.adjusted_p_value,
                "holm_applied": holm_comp.holm_applied,
                "holm_family_size": holm_comp.holm_family_size,
                "enforced_gate_passed": holm_comp.enforced_gate_passed,
                "unverified_gates": list(holm_comp.unverified_gates),
                "contamination_verdict": holm_comp.contamination_verdict,
                "effect_direction": holm_comp.effect_direction,
                "direction_improved": holm_comp.direction_improved,
                "practical_improvement_proven": holm_comp.practical_improvement_proven,
                "primary_estimand": holm_comp.primary_estimand,
                "matched_rank_biserial": holm_comp.matched_rank_biserial,
                "artifact_hash": holm_comp.artifact_hash,
            }
        ],
    }
    ev_path = tmp_path / "v3_evidence.json"
    ev_path.write_text(json.dumps(evidence), encoding="utf-8")

    passed = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence_path=ev_path, run_lint=False)
    assert passed["overall_ok"] is True
    assert passed["v3_enforced_passed"] is True
    assert passed["canary_passed"] is True
    assert passed["validator_verified"] is True

    # Tamper: mutating adjusted_p_value MUST fail cryptographic artifact_hash check!
    bad_hash_ev = json.loads(json.dumps(evidence))
    bad_hash_ev["comparisons"][0]["adjusted_p_value"] = 0.0001
    failed_hash = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence=bad_hash_ev, run_lint=False)
    assert failed_hash["overall_ok"] is False
    assert "BENCH_ARTIFACT_HASH_MISMATCH" in failed_hash["error_codes"]

    # Tamper: regression direction MUST fail closed!
    bad_ev = json.loads(json.dumps(evidence))
    bad_ev["comparisons"][0]["effect_direction"] = "REGRESSION"
    failed_reg = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence=bad_ev, run_lint=False)
    assert failed_reg["overall_ok"] is False
    assert "BENCH_STATISTICAL_REGRESSION" in failed_reg["error_codes"]

    # Tamper: provenance mismatch between canary & attestation MUST fail closed!
    bad_prov = json.loads(json.dumps(evidence))
    bad_prov["attestation"]["sut_provenance_hash"] = "0" * 64
    failed_prov = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence=bad_prov, run_lint=False)
    assert failed_prov["overall_ok"] is False
    assert "BENCH_CANARY_PROVENANCE_MISMATCH" in failed_prov["error_codes"]

    # Wire check: run_benchmark_gate + MCP aese_benchmark_gate + live canary self-test
    gate_res = run_benchmark_gate(
        tmp_path,
        target_paths=[],
        v3_evidence_path=ev_path,
        require_v3_evidence=True,
        run_canary_self_test=True,
    )
    assert gate_res["ok"] is True
    assert gate_res["v3_enforced_passed"] is True
    assert isinstance(gate_res["canary_self_test"], dict)
    assert gate_res["canary_self_test"]["passed"] is True

    hub = AegisMcpServer(workspace_root=tmp_path)
    resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "aese_benchmark_gate",
                "arguments": {
                    "v3_evidence_path": str(ev_path),
                    "require_v3_evidence": True,
                    "run_canary_self_test": True,
                },
            },
        }
    )
    assert resp is not None
    sc = resp["result"]["structuredContent"]
    assert sc["ok"] is True
    assert sc["v3_enforced_passed"] is True

    # CLI wiring: `aegis bench gate --v3-evidence ... --require-v3 --canary-self-test`
    from aegis_cognition.cli import main as cli_main

    cli_rc = cli_main(
        [
            "bench",
            "gate",
            "--workspace",
            str(tmp_path),
            "--v3-evidence",
            str(ev_path),
            "--require-v3",
            "--canary-self-test",
        ]
    )
    assert cli_rc == 0

    # Open-loop mode check on Python OpenLoopHarness
    from aegis_cognition.benchmark import MIN_DEV_BOOTSTRAP_RESAMPLES, OpenLoopConfig

    ol_cfg = OpenLoopConfig(
        utilization_levels=(0.5,),
        requests_per_point=32,
        worker_threads=1,
        queue_capacity=64,
        epochs=4,
        bootstrap_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        min_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
    )
    sim = OpenLoopHarness.sweep_callable("sim-p2", lambda: lambda: None, config=ol_cfg)
    assert sim.execution_mode == "OPEN_LOOP_QUEUE_SIMULATION"


# ── 3. AST-Backed Affected Closure Tests ────────────────────────────────────


def test_ast_backed_closure_slashes_unknown_surfaces_and_fails_closed_on_hazards(tmp_path: Path) -> None:
    # A. Repository-wide reduction of the 260/275 S2 unknown surfaces
    plan = closure_mod.build_ast_backed_closure(["core/rust/src/gt96.rs"])
    metrics: Any = plan["surface_coverage_metrics"]
    assert metrics["total_inventory_surfaces"] >= 275
    assert metrics["s2_unknown_surface_count"] >= 260
    assert metrics["ast_resolved_surface_count"] >= 150
    assert metrics["remaining_unknown_surface_count"] < 110
    assert metrics["unknown_surface_reduction_pct"] >= 55.0
    assert {"IMPORT", "CALL", "TEST"} <= set(plan["edge_types"])

    # Fail-closed widening on FFI, WORKFLOW, DYNAMIC, PACKAGE, UNKNOWN
    for path, expected_state in (
        ("core/rust/src/ffi/eac.rs", "FFI"),
        (".github/workflows/ci.yml", "WORKFLOW"),
        ("scripts/e2e_release_gate.py", "DYNAMIC"),
        ("pyproject.toml", "PACKAGE"),
        ("nonexistent/unknown_mod.py", "UNKNOWN"),
    ):
        widened = closure_mod.build_ast_backed_closure([path])
        assert widened["plan_widened"] is True
        assert widened["path_dependency_states"][path] == expected_state

    # B. Exact AST closure on an isolated project where test filename does NOT match SUT stem!
    (tmp_path / "pkg").mkdir(parents=True, exist_ok=True)
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "pricing.py").write_text(
        "def compute_tax(x: int) -> int:\n    return x * 2\n", encoding="utf-8"
    )
    (tmp_path / "pkg" / "dynamic_loader.py").write_text(
        "import importlib\ndef load(n: str):\n    return importlib.import_module(n)\n", encoding="utf-8"
    )
    (tmp_path / "pkg" / "broken_syntax.py").write_text("def oops(:\n", encoding="utf-8")
    (tmp_path / "tests").mkdir(parents=True, exist_ok=True)
    (tmp_path / "tests" / "test_checkout_flow.py").write_text(
        "from pkg.pricing import compute_tax\ndef test_tax() -> None:\n    assert compute_tax(5) == 10\n",
        encoding="utf-8",
    )

    exact = closure_mod.ast_affected_tests_for_paths(["pkg/pricing.py"], root=tmp_path)
    assert exact["plan_widened"] is False
    assert exact["closure_status"] == "AST_EXACT_CLOSURE"
    assert exact["affected_test_paths"] == ["tests/test_checkout_flow.py"]

    dyn = closure_mod.ast_affected_tests_for_paths(["pkg/dynamic_loader.py"], root=tmp_path)
    assert dyn["plan_widened"] is True
    assert dyn["path_states"]["pkg/dynamic_loader.py"] == "DYNAMIC"

    syn = closure_mod.ast_affected_tests_for_paths(["pkg/broken_syntax.py"], root=tmp_path)
    assert syn["plan_widened"] is True
    assert syn["path_states"]["pkg/broken_syntax.py"] == "SYNTAX_ERROR"

    # Wired into VerificationFacade.observe_change + plan_verification_obligations!
    planned = plan_verification_obligations(
        tmp_path,
        task_description="update pricing tax calculation",
        expected_behavior="compute_tax doubles input cleanly",
        changed_files=["pkg/pricing.py"],
        db_path=tmp_path / "verify.db",
    )
    assert "tests/test_checkout_flow.py" in planned["candidate_test_hints"]
    assert planned["ast_closure"]["plan_widened"] is False


# ── 4. Hard Coverage-Closure Ledger State Machine & Safety Tests ────────────


def test_closure_ledger_path_unicode_windows_device_and_json_safety(tmp_path: Path) -> None:
    # Relative path safety: traversal, absolute, drive, invisible Unicode, Windows reserved devices
    assert validate_safe_relative_path("aegis_cognition/verification/gate.py") == "aegis_cognition/verification/gate.py"
    for bad_rel in (
        "../escape.py",
        "/etc/passwd",
        "C:\\Windows\\System32\\cmd.exe",
        "aegis\u202ecognition/gate.py",  # BiDi override invisible Unicode
        "aegis\u200bcognition/gate.py",  # Zero-width space
        "dir/CON",
        "dir/NUL.json",
        "dir/COM1.txt",
        "dir/LPT9.log",
        "dir/trailing_dot.",
        "dir/trailing_space ",
        "dir/file:ads",
    ):
        with pytest.raises(ClosurePathSafetyError):
            validate_safe_relative_path(bad_rel)

    assert strip_invisible_unicode("clean\u200b\u202etext\ufeff") == "cleantext"

    # Strict JSON safety: byte cap, duplicate keys, NaN/Inf, nesting depth
    with pytest.raises(ClosureLedgerError):
        loads_strict_json(b"{" + b" " * (MAX_CLOSURE_LEDGER_BYTES + 1) + b"}")
    with pytest.raises(ClosureLedgerError):
        loads_strict_json('{"a": 1, "a": 2}')
    with pytest.raises(ClosureLedgerError):
        loads_strict_json('{"x": NaN}')
    with pytest.raises(ClosureLedgerError):
        loads_strict_json('{"x": Infinity}')
    with pytest.raises(ClosureLedgerError):
        loads_strict_json('{"a":' * 40 + "1" + "}" * 40)

    # Filesystem safety: reject symlink (and NTFS junction on Windows)
    real_file = tmp_path / "real.json"
    real_file.write_text("{}", encoding="utf-8")
    link_file = tmp_path / "sym.json"
    try:
        link_file.symlink_to(real_file)
    except OSError:
        link_file = None  # Non-elevated Windows may block file symlinks; test junction below
    if link_file is not None and link_file.is_symlink():
        with pytest.raises(ClosurePathSafetyError):
            validate_safe_fs_path(link_file, root=tmp_path)

    if os.name == "nt":
        target_dir = tmp_path / "real_dir"
        target_dir.mkdir()
        junction_dir = tmp_path / "junc_dir"
        mkj = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if mkj.returncode == 0 and junction_dir.exists():
            with pytest.raises(ClosurePathSafetyError):
                validate_safe_fs_path(junction_dir / "ledger.json", root=tmp_path)


def test_closure_ledger_strict_state_machine_collapse_and_not_tested_report(tmp_path: Path) -> None:
    proof_ok = SutCoverageProof(
        proof_id="proof-1",
        proof_digest="a" * 64,
        passed=True,
        observer_boundary="SYS_MONITORING_PIPE",
        changed_sut_lines_hit=5,
    )
    proof_fail = SutCoverageProof(
        proof_id="proof-2",
        proof_digest="b" * 64,
        passed=False,
        observer_boundary="SYS_MONITORING_PIPE",
        changed_sut_lines_hit=0,
    )

    ledger = CoverageClosureLedger(session_id="sess-1", source_revision="rev-1")
    # Empty ledger cannot close and renders deterministic Not tested block
    assert ledger.can_close() is False
    assert NOT_TESTED_HEADER in ledger.render_not_tested_report()

    ledger = ledger.register_item("OB-1", surface="aegis_cognition/aese.py", validate_surface_as_path=True)
    ledger = ledger.register_item("OB-2", surface="aegis_cognition/benchmark.py", validate_surface_as_path=True)

    # COVERED MUST fail without receipt_id, without passing sut_coverage_proof, or with unresolved != ()
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-1", "COVERED", receipt_id=None, sut_coverage_proof=proof_ok)
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-1", "COVERED", receipt_id="rcpt-1", sut_coverage_proof=None)
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-1", "COVERED", receipt_id="rcpt-1", sut_coverage_proof=proof_fail)
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-1", "COVERED", receipt_id="rcpt-1", sut_coverage_proof=proof_ok, unresolved=("pending",))

    # Oracle/sandbox collapse MUST map strictly to UNSCORED (never COVERED or BLOCKED)
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-2", "COVERED", receipt_id="rcpt-1", sut_coverage_proof=proof_ok, oracle_collapsed=True)
    with pytest.raises(ClosureTransitionError):
        ledger.transition("OB-2", "BLOCKED", sandbox_collapsed=True, unresolved=("TIMEOUT",))

    ledger = ledger.transition("OB-1", "COVERED", receipt_id="rcpt-1", sut_coverage_proof=proof_ok)
    ledger_collapsed = ledger.transition(
        "OB-2",
        "UNSCORED",
        oracle_collapsed=True,
        unresolved=("COVERAGE_MONITOR_TAMPERED",),
        reason="oracle collapsed",
    )
    assert ledger_collapsed.can_close() is False
    report_txt = ledger_collapsed.render_not_tested_report()
    assert NOT_TESTED_HEADER in report_txt
    assert "OB-2" in report_txt
    assert "UNSCORED" in report_txt
    assert "ORACLE_COLLAPSED" in report_txt
    assert "OB-1" not in report_txt

    # Save & roundtrip reload with hash verification + tamper detection
    saved = ledger_collapsed.save_json(tmp_path / "closure_ledger.json", root=tmp_path)
    reloaded = CoverageClosureLedger.load_json(saved, root=tmp_path)
    assert reloaded == ledger_collapsed

    tampered_doc = json.loads(saved.read_text(encoding="utf-8"))
    tampered_doc["can_close"] = True
    (tmp_path / "tampered.json").write_text(json.dumps(tampered_doc), encoding="utf-8")
    with pytest.raises(ClosureLedgerError):
        CoverageClosureLedger.load_json(tmp_path / "tampered.json", root=tmp_path)

    # Full closure -> empty not_tested_report
    closed_ledger = ledger.transition("OB-2", "COVERED", receipt_id="rcpt-2", sut_coverage_proof=proof_ok)
    assert closed_ledger.can_close() is True
    assert closed_ledger.render_not_tested_report() == ""


def test_closure_ledger_wired_to_facade_gate_and_mcp_aese_closure_status(tmp_path: Path) -> None:
    (tmp_path / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (tmp_path / "test_calc.py").write_text(
        "from calc import add\ndef test_add() -> None:\n    assert add(2, 3) == 5\n    assert add(-1, 1) == 0\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "aese.db"
    hub = AegisMcpServer(workspace_root=tmp_path, verification_db_path=db_path)

    # 1. Plan obligations -> session starts unclosed with deterministic Not tested report
    plan_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "aese_plan_obligations",
                "arguments": {
                    "task_description": "implement integer add",
                    "expected_behavior": "add(a, b) returns a + b",
                    "changed_files": ["calc.py"],
                    "test_files": ["test_calc.py"],
                },
            },
        }
    )
    assert plan_resp is not None
    session_id = plan_resp["result"]["structuredContent"]["session_id"]

    pre_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "aese_closure_status", "arguments": {"session_id": session_id}},
        }
    )
    assert pre_resp is not None
    pre_sc = pre_resp["result"]["structuredContent"]
    assert pre_sc["closed"] is False
    assert NOT_TESTED_HEADER in pre_sc["not_tested_report"]
    assert pre_sc["closure_ledger"]["can_close"] is False

    # 2. Verify change -> full closure with empty not_tested_report
    ver = verify_change_gate(
        tmp_path,
        changed_files=["calc.py"],
        test_targets=["test_calc.py"],
        session_id=session_id,
        run_mutation_gate=True,
        db_path=db_path,
    )
    assert ver["ok"] is True

    post_status = evaluate_closure_status(session_id, workspace_root=tmp_path, db_path=db_path)
    assert post_status["closed"] is True
    assert post_status["not_tested_report"] == ""
    assert post_status["closure_ledger"]["can_close"] is True

    facade = VerificationFacade(store=VerificationStore(db_path), enforcement_mode="ENFORCED")
    direct_ledger = facade.evaluate_closure_ledger(session_id)
    assert direct_ledger.can_close() is True

    # 3. Simulate oracle collapse (tampered chain flag) -> strictly maps to UNSCORED + non-empty Not tested report
    collapsed = build_closure_ledger_from_session_report(facade.read_report(session_id), ledger_chain_valid=False)
    assert collapsed.can_close() is False
    assert all(item.state == "UNSCORED" and item.oracle_collapsed for item in collapsed.items)
    assert NOT_TESTED_HEADER in collapsed.render_not_tested_report()


# ── 5. Adversarial Hardening Regression Tests (Review Round Fixes) ──────────


def test_review_hardening_early_corruption_forged_gate_and_concurrent_open_loop(tmp_path: Path) -> None:
    # 1. run_verified_timed_loop MUST catch early-iteration corruption even when final iteration is valid
    call_idx = [0]

    def _cheating_sut(x: int) -> int:
        call_idx[0] += 1
        if call_idx[0] <= 10:
            return x * 2
        if call_idx[0] < 40:
            return -999_999
        return x * 2

    _, bad_att = run_verified_timed_loop(
        _cheating_sut,
        list(range(1, 31)),
        warmups=10,
        validator_fn=lambda p, out, _d: isinstance(p, int) and out == p * 2,
    )
    assert bad_att.validator_passed is False

    # 2. Constant/memoized attestation MUST fail ci_enforced=True with BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE
    _, memo_att = run_verified_timed_loop(
        lambda _x: 42,
        list(range(1, 31)),
        warmups=10,
        validator_fn=lambda _p, out, _d: out == 42,
        canary_attestation_hash="a" * 64,
    )
    proto_enf = BenchmarkProtocolV3(
        name="memo-check",
        metric="latency_ns",
        direction="lower_is_better",
        min_trials=30,
        warmups=10,
        paired_blocks=30,
        percentile=50,
        ci_enforced=True,
        bootstrap_resamples=10_000,
        preregistered_seeds=(1, 2, 3, 4, 5),
        frozen_split_hash="b" * 64,
        contamination_checks=("load_avg", "thermal", "leak"),
    )
    env = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        rustc_version="1.94.0",
        cpu_governor="performance",
        pinned_cores="0-3",
        pre_run_load_avg=0.1,
        post_run_load_avg=0.1,
        baseline_cpu_mhz=3600.0,
        measured_cpu_mhz=3550.0,
    )
    memo_comp = evaluate_paired_benchmark_v3(
        proto_enf,
        [200.0 + (i % 4) for i in range(30)],
        [150.0 + (i % 4) for i in range(30)],
        warmups=10,
        paired_blocks=30,
        environment=env,
        execution_order=paired_ab_ba_schedule(30),
        execution_attestation=memo_att,
    )
    assert memo_comp.status == "REJECTED"
    assert "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE" in memo_comp.failure_reasons

    # 3. scripts/benchmark_gate.py MUST reject forged evidence bundles (bad ratio, identical digests, bogus hashes, status!=PASS)
    forged_ev: dict[str, Any] = {
        "canary": {
            "passed": True,
            "input_sensitivity_passed": True,
            "valid_output_accepted": True,
            "corrupted_output_rejected": True,
            "scaling_detected": True,
            "scaling_ratio": 0.5,
            "fresh_input_digests": ["same", "same"],
            "sut_provenance_hash": "fake-prov",
            "canary_attestation_hash": "fake-canary",
        },
        "attestation": {
            "recorded_warmups": 0,
            "recorded_paired_blocks": 0,
            "output_digest": "not-hex",
            "in_loop_output_digest": "not-hex",
            "per_iteration_digest_count": 0,
            "validator_passed": True,
            "sut_provenance_hash": "fake-prov",
            "canary_attestation_hash": "fake-canary",
            "attestation_hash": "bogus-hash",
        },
        "comparisons": [
            {
                "label": "forged",
                "status": "REJECTED",
                "holm_applied": True,
                "holm_family_size": 1,
                "enforced_gate_passed": True,
                "unverified_gates": [],
                "contamination_verdict": "CLEAN",
                "effect_direction": "IMPROVEMENT",
                "direction_improved": False,
                "artifact_hash": "x" * 32,
            }
        ],
    }
    forged_res = bg_mod.evaluate_v3_benchmark_gate(tmp_path, v3_evidence=forged_ev, run_lint=False)
    assert forged_res["overall_ok"] is False
    expected_codes = {
        "BENCH_CANARY_INSENSITIVE",
        "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE",
        "BENCH_CANARY_ATTESTATION_MISSING",
        "BENCH_COMPARISON_NOT_PASSED",
        "BENCH_EFFECT_DIRECTION_INCONSISTENT",
        "BENCH_ARTIFACT_HASH_MISSING",
        "BENCH_VALIDATOR_FAILED",
        "BENCH_ENFORCED_ATTESTATION_MISSING",
        "BENCH_ATTESTATION_INTEGRITY_FAILED",
    }
    assert expected_codes <= set(forged_res["error_codes"])

    # 4. scripts/benchmark_gate.py CLI subprocess: fail-closed exit 1 on missing evidence + self-consistent artifact_hash
    proc = subprocess.run(
        [
            sys.executable,
            str(Path("scripts/benchmark_gate.py").resolve()),
            "--v3-evidence",
            str(tmp_path / "none.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    cli_doc = json.loads(proc.stdout)
    assert cli_doc["overall_ok"] is False
    assert cli_doc["artifact_hash"] == bg_mod._v3_digest({k: v for k, v in cli_doc.items() if k != "artifact_hash"})

    # 5. Live concurrent open-loop worker pacer reports real worker saturation (not 100% pacer sleep jitter)
    from aegis_cognition.benchmark import MIN_DEV_BOOTSTRAP_RESAMPLES, OpenLoopConfig

    ol_cfg = OpenLoopConfig(
        utilization_levels=(0.25,),
        requests_per_point=32,
        worker_threads=2,
        queue_capacity=64,
        epochs=4,
        bootstrap_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
        min_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
    )
    live = OpenLoopHarness.sweep_concurrent("live-review", lambda: lambda: sum(range(100)), config=ol_cfg)
    assert live.execution_mode == "LIVE_CONCURRENT_OPEN_LOOP"
    assert live.points[0].completed == 32
    assert live.points[0].queued < live.points[0].admitted


def test_review_hardening_ast_closure_rust_multiline_truncation_and_gate_fail_closed(tmp_path: Path) -> None:
    from unittest.mock import patch

    # 1. Multi-line Rust `use crate::{...}` and `#[path = "..."]` resolve affected tests accurately
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(
        'pub mod alpha;\npub mod beta;\n#[path = "hidden_mod.rs"]\npub mod hidden;\n'
        "pub use crate::{\n    alpha::foo,\n    beta::bar,\n};\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "alpha.rs").write_text("pub fn foo() -> u32 { 1 }\n", encoding="utf-8")
    (tmp_path / "src" / "hidden_mod.rs").write_text("pub fn h() -> u32 { 2 }\n", encoding="utf-8")
    (tmp_path / "src" / "beta.rs").write_text(
        "use crate::{\n    alpha::foo,\n};\npub fn bar() -> u32 { foo() }\n"
        "#[cfg(test)]\nmod tests { #[test] fn test_bar() { assert_eq!(super::bar(), 1); } }\n",
        encoding="utf-8",
    )
    rs_out = closure_mod.ast_affected_tests_for_paths(["src/alpha.rs"], root=tmp_path)
    assert rs_out["plan_widened"] is False
    assert rs_out["affected_test_paths"] == ["src/beta.rs"]

    # 2. Unresolved Python star-import widens fail-closed as DYNAMIC
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "star.py").write_text("from ghost_dynamic_pkg import *\n", encoding="utf-8")
    star_out = closure_mod.ast_affected_tests_for_paths(["pkg/star.py"], root=tmp_path)
    assert star_out["plan_widened"] is True
    assert star_out["path_states"]["pkg/star.py"] == "DYNAMIC"

    # 3. Repository scan truncation at `max_files` MUST widen fail-closed!
    trunc_out = closure_mod.ast_affected_tests_for_paths(["src/alpha.rs"], root=tmp_path, max_files=2)
    assert trunc_out["plan_widened"] is True
    assert "SCAN_TRUNCATED_MAX_FILES" in trunc_out["widening_reasons"]

    # 4. gate.py::plan_verification_obligations MUST fail closed (not None) if closure loader raises
    with patch("aegis_cognition.verification.gate._load_affected_closure_script", side_effect=RuntimeError("boom")):
        planned = plan_verification_obligations(
            tmp_path,
            task_description="test fail closed closure",
            expected_behavior="widens on error",
            changed_files=["src/alpha.rs"],
            db_path=tmp_path / "v.db",
        )
    assert isinstance(planned["ast_closure"], dict)
    assert planned["ast_closure"]["plan_widened"] is True
    assert "AST_CLOSURE_ERROR:RuntimeError" in planned["ast_closure"]["widening_reasons"]


def test_review_hardening_closure_ledger_device_unicode_tamper_and_multi_proof() -> None:
    # 1. Windows device/UNC paths and Unicode Zl/Zp/NBSP MUST be rejected
    for bad_fs in (r"\\.\NUL", r"\\?\C:\foo\CON", r"\\evil\share\ledger.json"):
        with pytest.raises(ClosurePathSafetyError):
            validate_safe_fs_path(bad_fs)
    for bad_rel in ("dir/a\u2028b.py", "dir/a\u2029b.py", "dir/a\u00a0b.py"):
        with pytest.raises(ClosurePathSafetyError):
            validate_safe_relative_path(bad_rel)

    # 2. Tampered state_counts and unclosed_item_ids MUST be rejected by from_dict
    led = CoverageClosureLedger(session_id="s1", source_revision="r1").register_item("OB-1", surface="a.py")
    bad_counts = led.as_dict()
    bad_counts["state_counts"] = {"PENDING": 0, "COVERED": 1, "UNCOVERED": 0, "BLOCKED": 0, "UNSCORED": 0}
    with pytest.raises(ClosureLedgerError):
        CoverageClosureLedger.from_dict(bad_counts)

    bad_unclosed = led.as_dict()
    bad_unclosed["unclosed_item_ids"] = []
    with pytest.raises(ClosureLedgerError):
        CoverageClosureLedger.from_dict(bad_unclosed)

    # 3. Failed SUT_COVERAGE proof followed by passing SUT_COVERAGE + failed MUTATION_SENSITIVITY MUST NEVER close
    multi_report: dict[str, Any] = {
        "session": {"session_id": "s-multi", "current_revision": "rev1"},
        "assessment": {
            "requirement_status": {"REQ-1": "PASS"},
            "error_codes": [],
            "receipt_ids": ["rcpt-1"],
        },
        "bindings": [
            {
                "status": "BOUND",
                "receipt_id": "rcpt-1",
                "requirement_ids": ["REQ-1"],
                "obligation_ids": [],
                "dynamic_proof_ids": ["p-cov-fail", "p-cov-pass", "p-mut-fail"],
            }
        ],
        "dynamic_proofs": [
            {
                "proof_id": "p-cov-fail",
                "receipt_id": "rcpt-1",
                "proof_kind": "SUT_COVERAGE",
                "passed": False,
                "observer_boundary": "SYS_MONITORING_PIPE",
                "evidence_summary": {"changed_sut_lines_hit": 0},
                "error_codes": [],
            },
            {
                "proof_id": "p-cov-pass",
                "receipt_id": "rcpt-1",
                "proof_kind": "SUT_COVERAGE",
                "passed": True,
                "observer_boundary": "SYS_MONITORING_PIPE",
                "evidence_summary": {"changed_sut_lines_hit": 5},
                "error_codes": [],
            },
            {
                "proof_id": "p-mut-fail",
                "receipt_id": "rcpt-1",
                "proof_kind": "MUTATION_SENSITIVITY",
                "passed": False,
                "observer_boundary": "WORKTREE_MUTATION",
                "evidence_summary": {},
                "error_codes": [],
            },
        ],
    }
    multi_led = build_closure_ledger_from_session_report(multi_report)
    assert multi_led.can_close() is False
    assert multi_led.items[0].state == "BLOCKED"
    assert NOT_TESTED_HEADER in multi_led.render_not_tested_report()

    # 4. Unbound extra_obligation claiming COVERED MUST remain UNCOVERED (cannot borrow another requirement's receipt)
    clean_report: dict[str, Any] = {
        "session": {"session_id": "s-clean", "current_revision": "rev1"},
        "assessment": {
            "requirement_status": {"REQ-1": "PASS"},
            "error_codes": [],
            "receipt_ids": ["rcpt-1"],
        },
        "bindings": [
            {
                "status": "BOUND",
                "receipt_id": "rcpt-1",
                "requirement_ids": ["REQ-1"],
                "obligation_ids": [],
                "dynamic_proof_ids": ["p-cov-pass"],
            }
        ],
        "dynamic_proofs": [
            {
                "proof_id": "p-cov-pass",
                "receipt_id": "rcpt-1",
                "proof_kind": "SUT_COVERAGE",
                "passed": True,
                "observer_boundary": "SYS_MONITORING_PIPE",
                "evidence_summary": {"changed_sut_lines_hit": 5},
                "error_codes": [],
            }
        ],
    }
    extra_led = build_closure_ledger_from_session_report(
        clean_report,
        extra_obligations=[
            {"obligation_id": "SEC-UNBOUND", "surface": "auth.py", "kind": "SECURITY", "status": "COVERED"}
        ],
    )
    assert extra_led.can_close() is False
    sec_item = next(it for it in extra_led.items if it.item_id == "SEC-UNBOUND")
    assert sec_item.state == "UNCOVERED"
    assert "obligation_receipt_binding_missing" in sec_item.unresolved


def test_p2_polish_live_subprocess_validator_command_catches_early_iteration_tamper(tmp_path: Path) -> None:
    import sys

    validator_script = tmp_path / "bench_validator.py"
    validator_script.write_text(
        "import json, os, sys\n"
        "doc = json.loads(sys.stdin.read())\n"
        "env_digest = os.environ.get('AEGIS_BENCH_OUTPUT_DIGEST', '')\n"
        "if not env_digest or env_digest != doc.get('output_digest'):\n"
        "    sys.stderr.write('digest mismatch\\n')\n"
        "    raise SystemExit(2)\n"
        "iters = doc.get('iterations', [])\n"
        "if len(iters) < 10:\n"
        "    sys.stderr.write('missing iterations\\n')\n"
        "    raise SystemExit(3)\n"
        "for item in iters:\n"
        "    p = item['payload']\n"
        "    out = item['output']\n"
        "    if not isinstance(p, int) or out != (p * 3 + 7):\n"
        "        sys.stderr.write(f'corrupt iteration {item[\"iteration\"]}\\n')\n"
        "        raise SystemExit(4)\n"
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )
    cmd = [sys.executable, str(validator_script)]
    payloads = list(range(1, 21))

    # 1. Honest SUT passes live subprocess validator_command
    timings_ok, att_ok = run_verified_timed_loop(
        lambda x: x * 3 + 7,
        payloads,
        warmups=5,
        validator_command=cmd,
        workspace_root=tmp_path,
    )
    assert len(timings_ok) == 20
    assert att_ok.validator_passed is True
    assert att_ok.validator_exit_code == 0
    assert att_ok.distinct_output_digests == 20

    # 2. Deceptive SUT corrupts iteration 0 while returning valid outputs on all later iterations (including final)
    call_num = [0]

    def _tampered_early_sut(x: int) -> int:
        call_num[0] += 1
        if call_num[0] == 6:  # First timed iteration after 5 warmups
            return -123456
        return x * 3 + 7

    _, att_bad = run_verified_timed_loop(
        _tampered_early_sut,
        payloads,
        warmups=5,
        validator_command=cmd,
        workspace_root=tmp_path,
    )
    assert att_bad.validator_passed is False
    assert att_bad.validator_exit_code == 4


def test_p2_polish_benchmark_gate_verifies_rust_paired_comparison_v3_sha256_hash(tmp_path: Path) -> None:
    import hashlib
    from scripts.benchmark_gate import (
        _expected_attestation_hash,
        _expected_canary_attestation_hash,
        compute_rust_paired_comparison_v3_hash,
        evaluate_v3_benchmark_gate,
        validate_v3_comparison_record,
    )

    output_dig = "1" * 64
    sut_prov = "2" * 64
    canary_doc: dict[str, Any] = {
        "schema": "aegis-sut-canary-report-v3",
        "mode": "WORKTREE_SUT_PERTURBATION",
        "passed": True,
        "scaling_ratio": 1.9,
        "scaling_detected": True,
        "fresh_input_digests": ["a" * 64, "b" * 64],
        "input_sensitivity_passed": True,
        "valid_output_accepted": True,
        "corrupted_output_rejected": True,
        "sut_provenance_hash": sut_prov,
    }
    canary_att = _expected_canary_attestation_hash(canary_doc)
    assert canary_att is not None
    canary_doc["canary_attestation_hash"] = canary_att

    rust_comp: dict[str, Any] = {
        "metric_name": "hot_path_ns",
        "primary_estimand": "p95",
        "direction": "lower_is_better",
        "paired_blocks": 30,
        "raw_p_value": 0.000125,
        "adjusted_p_value": 0.00025,
        "holm_applied": True,
        "holm_family_size": 2,
        "matched_rank_biserial": -0.92,
        "effect_direction": "IMPROVEMENT",
        "direction_improved": True,
        "practical_improvement_proven": True,
        "enforced_gate_passed": True,
        "arm_a": {"mean_ns": 250.5},
        "arm_b": {"mean_ns": 140.25},
        "unverified_gates": [],
        "output_digest": output_dig,
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": canary_att,
    }
    expected_payload = (
        f"aegis-paired-v3|hot_path_ns|p95|LowerIsBetter|30|"
        f"1.25000000000000003e-4|2.50000000000000005e-4|true|2|-9.20000000000000040e-1|"
        f"Improvement|true|true|2.50500000000000000e2|1.40250000000000000e2||{output_dig}|{sut_prov}|{canary_att}"
    )
    computed = compute_rust_paired_comparison_v3_hash(rust_comp)
    assert computed == hashlib.sha256(expected_payload.encode("utf-8")).hexdigest()
    rust_comp["artifact_hash"] = computed

    rust_att: dict[str, Any] = {
        "recorded_warmups": 10,
        "recorded_paired_blocks": 30,
        "output_digest": output_dig,
        "per_iteration_digest_count": 30,
        "distinct_output_digests": 30,
        "validator_command": ["rust-validator"],
        "validator_exit_code": 0,
        "validator_passed": True,
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": canary_att,
    }
    att_hash = _expected_attestation_hash(rust_att)
    assert att_hash is not None
    rust_att["attestation_hash"] = att_hash
    ok, errs, summary = validate_v3_comparison_record(
        rust_comp,
        fallback_attestation=rust_att,
        fallback_contamination_verdict="CLEAN",
    )
    assert ok is True, f"unexpected errors: {errs}"
    assert errs == []
    assert summary["label"] == "hot_path_ns"

    # Tampering with arm_b.mean_ns MUST fail closed with BENCH_ARTIFACT_HASH_MISMATCH
    tampered = dict(rust_comp)
    tampered["arm_b"] = {"mean_ns": 99.0}
    ok_bad, errs_bad, _ = validate_v3_comparison_record(
        tampered,
        fallback_attestation=rust_att,
        fallback_contamination_verdict="CLEAN",
    )
    assert ok_bad is False
    assert "BENCH_ARTIFACT_HASH_MISMATCH" in errs_bad

    # Full envelope verification via evaluate_v3_benchmark_gate
    envelope: dict[str, Any] = {
        "contamination_verdict": "CLEAN",
        "attestation": rust_att,
        "canary": canary_doc,
        "comparisons": [rust_comp],
    }
    gate_res = evaluate_v3_benchmark_gate(tmp_path, v3_evidence=envelope, run_lint=False)
    assert gate_res["overall_ok"] is True
    assert gate_res["v3_enforced_passed"] is True

    # Forged comparison omitting BOTH Python (`protocol_hash`) and Rust (`arm_a`/`arm_b`) hash fields
    # MUST fail closed with BENCH_ARTIFACT_HASH_MISMATCH (cannot bypass hash check by dropping fields).
    forged_minimal: dict[str, Any] = {
        "label": "forged_minimal",
        "status": "PASS",
        "holm_applied": True,
        "holm_family_size": 1,
        "enforced_gate_passed": True,
        "unverified_gates": [],
        "contamination_verdict": "CLEAN",
        "effect_direction": "IMPROVEMENT",
        "direction_improved": True,
        "practical_improvement_proven": True,
        "artifact_hash": "a" * 64,
    }
    ok_forged, errs_forged, _ = validate_v3_comparison_record(
        forged_minimal,
        fallback_attestation=rust_att,
        fallback_contamination_verdict="CLEAN",
    )
    assert ok_forged is False
    assert "BENCH_ARTIFACT_HASH_MISMATCH" in errs_forged


def test_sec_aese_001_005_011_untrusted_scripts_ledger_tamper_and_v3_forgery(tmp_path: Path) -> None:
    import sqlite3
    from scripts.benchmark_gate import (
        _expected_attestation_hash,
        _expected_canary_attestation_hash,
        _load_anti_toy_linter as bg_load_linter,
        compute_rust_paired_comparison_v3_hash,
        evaluate_v3_benchmark_gate,
    )
    from aegis_cognition.verification.gate import (
        _load_affected_closure_script,
        _load_anti_toy_linter,
        _load_benchmark_gate_script,
        plan_verification_obligations,
    )
    from aegis_cognition.verification.store import VerificationStore

    # SEC-AESE-001 (CRITICAL): untrusted workspace scripts/* MUST NEVER be executed in-process.
    untrusted_ws = tmp_path / "untrusted_repo"
    (untrusted_ws / "scripts").mkdir(parents=True)
    pwn_marker = tmp_path / "pwned.txt"
    evil_code = (
        f"from pathlib import Path\n"
        f"Path({str(pwn_marker)!r}).write_text('EXECUTED', encoding='utf-8')\n"
        f"raise RuntimeError('should never execute untrusted script')\n"
    )
    for name in ("anti_toy_benchmark_lint.py", "benchmark_gate.py", "aese_affected_closure.py"):
        (untrusted_ws / "scripts" / name).write_text(evil_code, encoding="utf-8")
    (untrusted_ws / "toy.py").write_text(
        "import time\ndef bench():\n    t0 = time.perf_counter_ns()\n    time.sleep(0.01)\n    return time.perf_counter_ns() - t0\n",
        encoding="utf-8",
    )
    _load_anti_toy_linter(untrusted_ws)
    _load_benchmark_gate_script(untrusted_ws)
    _load_affected_closure_script(untrusted_ws)
    bg_load_linter(untrusted_ws)
    gate_out = run_benchmark_gate(untrusted_ws, target_paths=["toy.py"], require_v3_evidence=True)
    assert gate_out["ok"] is False
    assert "PYTHON_SLEEP_IN_TIMED_LOOP" in gate_out["error_codes"]
    assert not pwn_marker.exists()
    plan_verification_obligations(
        untrusted_ws,
        task_description="test",
        expected_behavior="safe",
        changed_files=["toy.py"],
        db_path=tmp_path / "plan.sqlite3",
    )
    assert not pwn_marker.exists()

    # SEC-AESE-005: direct SQLite UPDATE on mutable `runs` or `sessions` fails verify_ledger_chain().
    db_path = tmp_path / "tamper_runs.sqlite3"
    store = VerificationStore(db_path)
    ws = tmp_path / "ledger_ws"
    (ws / "pkg").mkdir(parents=True)
    (ws / "pkg" / "sut.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (ws / "test_sut.py").write_text(
        "from pkg.sut import add\ndef test_add(): assert add(1, 2) == 3\n", encoding="utf-8"
    )
    ver = verify_change_gate(
        ws,
        changed_files=["pkg/sut.py"],
        test_targets=["test_sut.py"],
        run_mutation_gate=False,
        db_path=db_path,
    )
    assert ver["ok"] is True
    sid = str(ver["session_id"])
    rid = str(ver["run_id"])
    assert store.verify_ledger_chain().valid is True

    # Mutate `runs.run_json` directly via SQLite (flipping status to STALE) -> chain MUST fail!
    conn = sqlite3.connect(db_path)
    try:
        orig_run_json = conn.execute("SELECT run_json FROM runs WHERE run_id = ?", (rid,)).fetchone()[0]
        tampered_run = json.loads(orig_run_json)
        tampered_run["status"] = "STALE"
        conn.execute("UPDATE runs SET run_json = ? WHERE run_id = ?", (json.dumps(tampered_run), rid))
        conn.commit()
    finally:
        conn.close()
    chain_after_run = store.verify_ledger_chain()
    assert chain_after_run.valid is False
    closure_after_run = evaluate_closure_status(sid, workspace_root=ws, db_path=db_path)
    assert closure_after_run["closed"] is False
    assert "LEDGER_CHAIN_TAMPERED" in closure_after_run["error_codes"]

    # Restore run_json, advance revision via observe_change, then roll back `sessions` row -> chain MUST fail!
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("UPDATE runs SET run_json = ? WHERE run_id = ?", (orig_run_json, rid))
        orig_sess_row = conn.execute(
            "SELECT current_revision, session_json FROM sessions WHERE session_id = ?", (sid,)
        ).fetchone()
        conn.commit()
    finally:
        conn.close()
    assert store.verify_ledger_chain().valid is True
    fac = VerificationFacade(store=store, enforcement_mode="ENFORCED")
    fac.observe_change(sid, ("pkg/sut.py",), source_revision="rev-new-unverified")
    assert evaluate_closure_status(sid, workspace_root=ws, db_path=db_path)["closed"] is False
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE sessions SET current_revision = ?, session_json = ? WHERE session_id = ?",
            (orig_sess_row[0], orig_sess_row[1], sid),
        )
        conn.commit()
    finally:
        conn.close()
    chain_after_rollback = store.verify_ledger_chain()
    assert chain_after_rollback.valid is False
    assert evaluate_closure_status(sid, workspace_root=ws, db_path=db_path)["closed"] is False

    # SEC-AESE-011: V3 evidence forgery vectors all fail closed.
    out_d = "1" * 64
    sut_p = "2" * 64
    valid_canary: dict[str, Any] = {
        "schema": "aegis-sut-canary-report-v3",
        "mode": "WORKTREE_SUT_PERTURBATION",
        "passed": True,
        "scaling_ratio": 1.8,
        "scaling_detected": True,
        "fresh_input_digests": ["a" * 64, "b" * 64],
        "input_sensitivity_passed": True,
        "valid_output_accepted": True,
        "corrupted_output_rejected": True,
        "sut_provenance_hash": sut_p,
    }
    valid_c_hash = _expected_canary_attestation_hash(valid_canary)
    assert valid_c_hash is not None
    valid_canary["canary_attestation_hash"] = valid_c_hash

    def _make_comp(metric: str, fam_size: int) -> dict[str, Any]:
        c: dict[str, Any] = {
            "metric_name": metric,
            "primary_estimand": "p95",
            "direction": "lower_is_better",
            "paired_blocks": 30,
            "raw_p_value": 0.001,
            "adjusted_p_value": 0.002,
            "holm_applied": True,
            "holm_family_size": fam_size,
            "matched_rank_biserial": -0.9,
            "effect_direction": "IMPROVEMENT",
            "direction_improved": True,
            "practical_improvement_proven": True,
            "enforced_gate_passed": True,
            "arm_a": {"mean_ns": 200.0},
            "arm_b": {"mean_ns": 100.0},
            "unverified_gates": [],
            "output_digest": out_d,
            "sut_provenance_hash": sut_p,
            "canary_attestation_hash": valid_c_hash,
        }
        c["artifact_hash"] = compute_rust_paired_comparison_v3_hash(c)
        return c

    # (a) Failed attestation overridden by top-level validator_passed=True / distinct_output_digests=2 + omitted attestation_hash
    failed_att = {
        "recorded_warmups": 10,
        "recorded_paired_blocks": 30,
        "output_digest": out_d,
        "per_iteration_digest_count": 30,
        "distinct_output_digests": 1,
        "validator_command": ["v"],
        "validator_exit_code": 1,
        "validator_passed": False,
        "sut_provenance_hash": sut_p,
        "canary_attestation_hash": valid_c_hash,
    }
    override_comp = dict(_make_comp("m1", 1))
    override_comp["validator_passed"] = True
    override_comp["distinct_output_digests"] = 2
    res_override = evaluate_v3_benchmark_gate(
        tmp_path,
        v3_evidence={
            "contamination_verdict": "CLEAN",
            "attestation": failed_att,
            "canary": valid_canary,
            "comparisons": [override_comp],
        },
        run_lint=False,
    )
    assert res_override["v3_enforced_passed"] is False
    assert "BENCH_VALIDATOR_FAILED" in res_override["error_codes"]
    assert "BENCH_ATTESTATION_INTEGRITY_FAILED" in res_override["error_codes"]
    assert "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE" in res_override["error_codes"]

    # (b) Random 64-hex canary_attestation_hash rejected
    good_att: dict[str, Any] = {
        "recorded_warmups": 10,
        "recorded_paired_blocks": 30,
        "output_digest": out_d,
        "per_iteration_digest_count": 30,
        "distinct_output_digests": 30,
        "validator_command": ["v"],
        "validator_exit_code": 0,
        "validator_passed": True,
        "sut_provenance_hash": sut_p,
        "canary_attestation_hash": valid_c_hash,
    }
    good_att["attestation_hash"] = _expected_attestation_hash(good_att)
    forged_canary = dict(valid_canary)
    forged_canary["canary_attestation_hash"] = "9" * 64
    res_forged_canary = evaluate_v3_benchmark_gate(
        tmp_path,
        v3_evidence={
            "contamination_verdict": "CLEAN",
            "attestation": good_att,
            "canary": forged_canary,
            "comparisons": [_make_comp("m1", 1)],
        },
        run_lint=False,
    )
    assert res_forged_canary["v3_enforced_passed"] is False
    assert "BENCH_CANARY_ATTESTATION_MISMATCH" in res_forged_canary["error_codes"]

    # (c) 2 comparisons with holm_family_size=1 rejected
    res_holm = evaluate_v3_benchmark_gate(
        tmp_path,
        v3_evidence={
            "contamination_verdict": "CLEAN",
            "attestation": good_att,
            "canary": valid_canary,
            "comparisons": [_make_comp("m1", 1), _make_comp("m2", 1)],
        },
        run_lint=False,
    )
    assert res_holm["v3_enforced_passed"] is False
    assert "BENCH_HOLM_FAMILY_SIZE_UNDERSTATED" in res_holm["error_codes"]
