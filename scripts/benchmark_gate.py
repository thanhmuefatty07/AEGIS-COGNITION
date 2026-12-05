from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import importlib.util
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
import sys
from typing import Any, Final, cast


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = ROOT / "artifacts"
REPORT_PATH = ARTIFACTS_DIR / "benchmark_gate_report.json"
DEFAULT_V3_EVIDENCE_PATH = ARTIFACTS_DIR / "benchmark_v3_evidence.json"
V3_GATE_SCHEMA: Final[str] = "aegis-benchmark-gate-v3"
BENCHMARK_SUITE_NAME = "Micro-Path Benchmarks (Core Primitives)"
BENCHMARK_PROFILE_RELEASE = "release"
BENCHMARK_PROFILE_INNOVATION = "innovation"
BENCHMARK_PROFILE_MULTIPLIERS = {
    BENCHMARK_PROFILE_RELEASE: 1.0,
    BENCHMARK_PROFILE_INNOVATION: 3.0,
}
ADVISORY_BENCHMARK_SURFACES = ("provider_route_admission_proof",)
BENCHMARK_SCOPE_WARNING = (
    "These estimates cover isolated CPU-bound primitives, bounded TaskLedger ready "
    "queue cache-hit and recompute paths, bounded context-governor activation, QuickJS ABI packet "
    "preparation, linear-memory write, normal Wasmtime cached-module execution, "
    "and Wasmtime host bridge validation, "
    "hash-bound goal intake risk classification and initial TypedToolIR proof construction, "
    "PAV registered AST edit-distance measurement, "
    "bounded LLM loop circuit-breaker observation, "
    "hash-bound context fold record construction, "
    "budgeted generational-slab handle lookup and O(1) layout accounting, "
    "mmap-backed Rust/Python payload view access, mmap-verified Wasmtime bridge execution, "
    "Wasmtime/PAV-gated skill admission record validation, registry commit binding, "
    "and replay-sealed skill-admission handoff proof validation, "
    "bounded replay mmap materialized readback, fixed binary replay readback, "
    "segmented Arrow audit append/flush, proof scan, mmap column proof scan, physical manifest recovery, "
    "two-pass determinism proof, "
    "shift-manager next-action binding, and crash-safe compaction, "
    "hash-bound browser witness proof validation, collector artifact-envelope "
    "minting into browser observation packets, file-backed collector artifact "
    "envelope hashing into browser observation packets, collector-bound browser "
    "observation packet validation, Browser-Use-style browser action plan binding "
    "into observation packets, Browser-Use-style zero-LLM page-search candidate "
    "record minting, and file-backed gateway ingestion, "
    "browser packet gateway ingestion into replay-bound tool evidence, "
    "deterministic Datalog-style policy closure proof binding, "
    "non-materializing binary replay verification/recovery, "
    "accelerated 100h replay-endurance "
    "report self-verification, schema-only hot lexical "
    "candidate retrieval, artifact-bound Aho-Corasick hot evidence retrieval, "
    "artifact-bound AST-signature hot evidence lookup, "
    "RAM-direct Hot Engine SIMD BLAKE3 hashing and in-memory arena commit/release, "
    "bounded Search-as-Code evidence primitive orchestration, "
    "SaC SDK-run replay binding, append, and sealed handoff proof construction, "
    "deterministic artifact-bound cold-vector retrieval, "
    "deterministic cluster work-envelope hashing, worker lease acquisition, "
    "and single-writer distributed candidate admission, "
    "index-epoch replay record binding, cold-vector expansion "
    "replay record binding, sorted-Vec hot bitmap filter intersections, and sorted-Vec "
    "hot term prefix expansion only; they do not "
    "measure end-to-end platform latency including mutable Arrow writer "
    "semantics, full QuickJS interpreter execution/cold-start, browser evidence, or "
    "LLM network RTT; zero-copy Arrow observability is proven only for the "
    "bounded segmented mmap column proof scan."
)


THRESHOLDS_NS = {
    "descriptor_validation": 5.0,
    "goal_intake_classify_packet": 25_000.0,
    "layout_validation": 2.0,
    "message_to_zero_copy": 100.0,
    "zero_copy_roundtrip": 250.0,
    "zero_copy_validation": 150.0,
    "runtime_ingest": 1_000.0,
    "runtime_ingest_batch": 20_000.0,
    "runtime_latest_summary": 1_000.0,
    "runtime_is_ready": 1_000.0,
    "generational_slab_get_hot": 25.0,
    "generational_slab_len": 10.0,
    "llm_route": 100.0,
    "llm_runtime_checkpoint": 3_000.0,
    "inference_route_contract_proof": 25_000.0,
    "prefix_cache_broker_hit_proof": 25_000.0,
    "structured_output_proof": 50_000.0,
    "continuous_batch_fairness_proof": 25_000.0,
    "speculative_decode_equivalence_proof": 25_000.0,
    "llm_loop_circuit_breaker_observe": 2_000.0,
    "quickjs_invocation_abi_prepare": 10_000.0,
    "quickjs_linear_memory_write": 10_000.0,
    "wasmtime_execute_cached_module": 25_000.0,
    "skill_admission_record_validate": 10_000.0,
    "skill_registry_commit_admitted_skill": 15_000.0,
    "skill_admission_replay_binding_hash": 5_000.0,
    "skill_admission_replay_append": 20_000.0,
    "skill_admission_handoff_proof_hash": 5_000.0,
    "skill_admission_handoff_validate": 15_000.0,
    "skill_registry_activate_replay_sealed_skill": 20_000.0,
    "skill_active_wasm_execution_proof": 50_000.0,
    "skill_execution_handoff_seal": 25_000_000.0,
    "quickjs_wasmtime_bridge_validate": 400_000.0,
    "pav_ast_distance_registered": 100.0,
    "mmap_bridge_payload_view": 2_000_000.0,
    "mmap_wasm_bridge_execute": 250_000.0,
    "replay_io_mmap_materialized": 12_000_000.0,
    "replay_segmented_arrow_append": 35_000_000.0,
    "replay_segmented_arrow_proof": 20_000_000.0,
    "replay_segmented_arrow_column_scan_proof": 20_000_000.0,
    "replay_segmented_arrow_manifest_recover": 20_000_000.0,
    "replay_determinism_proof": 25_000_000.0,
    "replay_segmented_arrow_compact": 100_000_000.0,
    "replay_shift_manager_next_action": 10_000.0,
    "browser_witness_proof_validate": 5_000.0,
    "browser_witness_packet_validate": 15_000.0,
    "browser_collector_envelope_mint_packet": 20_000.0,
    "browser_file_artifact_envelope_mint_packet": 1_000_000.0,
    "browser_live_collector_run_write_manifest": 100_000_000.0,
    "browser_tool_gateway_ingest": 25_000.0,
    "browser_file_artifact_gateway_ingest": 1_500_000.0,
    "browser_live_collector_manifest_gateway_ingest": 1_500_000.0,
    "browser_action_plan_live_manifest_gateway_ingest": 1_500_000.0,
    "browser_action_plan_file_artifact_gateway_ingest": 1_500_000.0,
    "browser_action_plan_bind_packet": 25_000.0,
    "browser_page_search_candidate_record": 25_000.0,
    "policy_datalog_closure_proof": 10_000.0,
    "replay_io_binary_mmap_fixed": 5_000_000.0,
    "replay_io_binary_mmap_verify": 2_000_000.0,
    "replay_io_binary_mmap_recover_prefix": 5_000_000.0,
    "replay_endurance_report_verify_100h": 5_000.0,
    "context_governor_activated_pack": 2_000_000.0,
    "context_fold_record": 2_000_000.0,
    "task_ledger_ready_queue_10k": 500.0,
    "task_ledger_ready_queue_10k_recompute": 250_000.0,
    "hot_lexical_index_top_k": 200_000.0,
    "hot_evidence_index_exact_aho": 4_500_000.0,
    "hot_evidence_index_ast_signature_lookup": 50_000.0,
    "hot_engine_simd_blake3_hash": 10_000.0,
    "hot_engine_arena_commit": 25_000.0,
    "agentic_evidence_program_execute": 3_500_000.0,
    "agentic_evidence_ast_signature_program_execute": 750_000.0,
    "agentic_evidence_sdk_run": 3_750_000.0,
    "agentic_evidence_sdk_run_replay_binding_hash": 10_000.0,
    "agentic_evidence_sdk_run_replay_append": 25_000.0,
    "agentic_evidence_sdk_run_handoff_seal": 25_000_000.0,
    "agentic_evidence_sdk_run_handoff_context_pack": 250_000.0,
    "candidate_state_capsule_roundtrip": 250_000.0,
    "index_epoch_replay_record": 10_000.0,
    "cold_vector_expansion_replay_record": 15_000.0,
    "cold_vector_index_query": 10_000_000.0,
    "hot_bitmap_filter_intersection": 150_000.0,
    "hot_term_dictionary_prefix_expand": 25_000.0,
    "cluster_work_envelope": 25_000.0,
    "work_lease_acquire": 15_000.0,
    "single_writer_cluster_commit": 75_000.0,
}


@dataclass(frozen=True)
class BenchmarkGateCheck:
    name: str
    ok: bool
    estimate_ns: float | None
    threshold_ns: float
    detail: str


@dataclass(frozen=True)
class BenchmarkGateReport:
    suite_name: str
    scope_warning: str
    overall_ok: bool
    passed: int
    failed: int
    checks: list[BenchmarkGateCheck]

    @property
    def benchmark_class(self) -> str:
        return "THRESHOLD_ASSERTION_GATE"


def _estimate_path(root: Path, name: str) -> Path:
    return root / "target" / "criterion" / name / "new" / "estimates.json"


def _read_estimate_ns(path: Path) -> float:
    data = json.loads(path.read_text(encoding="utf-8"))
    estimate = data.get("slope") or data.get("mean") or data.get("median")
    if not estimate or "point_estimate" not in estimate:
        raise ValueError("missing point_estimate")
    return float(estimate["point_estimate"])


def thresholds_for_profile(profile: str) -> dict[str, float]:
    if profile not in BENCHMARK_PROFILE_MULTIPLIERS:
        raise ValueError(f"unknown benchmark profile: {profile}")
    multiplier = BENCHMARK_PROFILE_MULTIPLIERS[profile]
    return {name: threshold * multiplier for name, threshold in THRESHOLDS_NS.items()}


def evaluate_benchmarks(
    root: str | Path,
    thresholds: dict[str, float] | None = None,
    profile: str = BENCHMARK_PROFILE_RELEASE,
) -> BenchmarkGateReport:
    root_path = Path(root)
    active_thresholds = thresholds or thresholds_for_profile(profile)
    checks: list[BenchmarkGateCheck] = []

    for name, threshold_ns in active_thresholds.items():
        path = _estimate_path(root_path, name)
        if not path.exists():
            checks.append(BenchmarkGateCheck(name, False, None, threshold_ns, f"missing {path}"))
            continue
        try:
            estimate_ns = _read_estimate_ns(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            checks.append(BenchmarkGateCheck(name, False, None, threshold_ns, str(exc)))
            continue
        checks.append(
            BenchmarkGateCheck(
                name=name,
                ok=estimate_ns <= threshold_ns,
                estimate_ns=estimate_ns,
                threshold_ns=threshold_ns,
                detail=f"{estimate_ns:.3f} ns <= {threshold_ns:.3f} ns",
            )
        )

    passed = sum(1 for check in checks if check.ok)
    failed = len(checks) - passed
    return BenchmarkGateReport(
        BENCHMARK_SUITE_NAME,
        BENCHMARK_SCOPE_WARNING,
        failed == 0,
        passed,
        failed,
        checks,
    )


def report_to_dict(report: BenchmarkGateReport) -> dict[str, Any]:
    measurements = [
        {
            "name": check.name,
            "metric": "criterion_point_estimate_ns",
            "estimate_ns": check.estimate_ns,
            "threshold_ns": check.threshold_ns,
            "baseline_available": False,
            "candidate_available": check.estimate_ns is not None,
            "delta_available": False,
            "p50_available": False,
            "p95_available": False,
            "p99_available": False,
        }
        for check in report.checks
    ]
    return {
        "schema": "aegis-benchmark-gate-v2",
        "truth_claim": False,
        "claim_scope": "LOCAL_CHECKOUT_ONLY",
        "claim_label": "MEASURED LOCAL ONLY",
        "independent_verification": "NOT VERIFIED",
        "benchmark_class": report.benchmark_class,
        "suite_name": report.suite_name,
        "scope_warning": report.scope_warning,
        "overall_ok": report.overall_ok,
        "v3_enforced_passed": False,
        "unverified_gates": [
            "v3_paired_evidence",
            "in_loop_output_validator",
            "sut_canary_check",
        ],
        "passed": report.passed,
        "failed": report.failed,
        "benchmark_checks": {
            "executed": len(report.checks),
            "passed": report.passed,
            "failed": report.failed,
            "interpretation": "Criterion point-estimate threshold assertions; not a baseline comparison.",
        },
        "performance_measurements": measurements,
        "performance_claim": (
            "This gate makes no baseline, delta, p50, p95, p99, end-to-end latency, or network RTT claim."
        ),
        "checks": [
            {
                "name": check.name,
                "ok": check.ok,
                "estimate_ns": check.estimate_ns,
                "threshold_ns": check.threshold_ns,
                "detail": check.detail,
            }
            for check in report.checks
        ],
    }


def _v3_digest(payload: object) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _benchmark_blake2b_digest(payload: object) -> str:
    """Match `aegis_cognition.benchmark._digest` (canonical JSON + BLAKE2b-256)."""

    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.blake2b(encoded, digest_size=32).hexdigest()


def _is_sha256_hex(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and value == value.lower()
        and all(ch in "0123456789abcdef" for ch in value)
        and any(ch != "0" for ch in value)
    )


def _is_exact_int(value: object) -> bool:
    return type(value) is int and not isinstance(value, bool)


def _check_json_depth(value: object, depth: int = 0) -> None:
    if depth > 32:
        raise ValueError("JSON nesting depth exceeds 32")
    if isinstance(value, dict):
        for v in cast(dict[object, object], value).values():
            _check_json_depth(v, depth + 1)
    elif isinstance(value, list):
        for item in cast(list[object], value):
            _check_json_depth(item, depth + 1)


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _loads_strict_v3_json(raw_bytes: bytes, *, max_bytes: int = 4 * 1024 * 1024) -> dict[str, Any]:
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"V3 evidence exceeds byte cap ({len(raw_bytes)} > {max_bytes})")
    text = raw_bytes.decode("utf-8")
    parsed = json.loads(text, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_non_finite)
    if type(parsed) is not dict:
        raise ValueError("V3 evidence JSON root must be an object")
    typed = cast(dict[str, Any], parsed)
    _check_json_depth(typed)
    return typed


def _expected_attestation_hash(att: Mapping[str, object]) -> str | None:
    req_keys = (
        "recorded_warmups",
        "recorded_paired_blocks",
        "output_digest",
        "per_iteration_digest_count",
        "distinct_output_digests",
        "validator_command",
        "validator_exit_code",
        "validator_passed",
        "sut_provenance_hash",
        "canary_attestation_hash",
    )
    if any(k not in att for k in req_keys):
        return None
    val_cmd = att["validator_command"]
    if not isinstance(val_cmd, (list, tuple)):
        return None
    payload = {
        "schema": "aegis-bench-execution-attestation-v3",
        "recorded_warmups": att["recorded_warmups"],
        "recorded_paired_blocks": att["recorded_paired_blocks"],
        "output_digest": att["output_digest"],
        "per_iteration_digest_count": att["per_iteration_digest_count"],
        "distinct_output_digests": att["distinct_output_digests"],
        "validator_command": [str(x) for x in cast(Sequence[object], val_cmd)],
        "validator_exit_code": att["validator_exit_code"],
        "validator_passed": att["validator_passed"],
        "sut_provenance_hash": att["sut_provenance_hash"],
        "canary_attestation_hash": att["canary_attestation_hash"],
    }
    return _benchmark_blake2b_digest(payload)


def _is_safe_evidence_file(path: Path, root: Path) -> bool:
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return False
    cur = path
    seen: set[str] = set()
    while True:
        key = str(cur).casefold()
        if key in seen:
            break
        seen.add(key)
        if cur.is_symlink() or getattr(cur, "is_junction", lambda: False)():
            return False
        if cur.parent == cur:
            break
        cur = cur.parent
    resolved = path.resolve(strict=False)
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return False
    return resolved.is_file()


def _load_anti_toy_linter(_root: Path) -> Any:
    """Load the trusted harness anti-toy benchmark linter strictly from `ROOT`, never untrusted workspaces."""

    scripts_dir = (ROOT / "scripts").resolve()
    if (ROOT / "scripts").is_symlink() or getattr(ROOT / "scripts", "is_junction", lambda: False)():
        raise RuntimeError("trusted scripts directory must not be a symlink or junction")
    script_path = scripts_dir / "anti_toy_benchmark_lint.py"
    if script_path.is_symlink() or getattr(script_path, "is_junction", lambda: False)():
        raise RuntimeError("trusted anti_toy_benchmark_lint.py must not be a symlink or junction")
    resolved = script_path.resolve(strict=False)
    if resolved.parent != scripts_dir or not resolved.is_file():
        raise FileNotFoundError("trusted scripts/anti_toy_benchmark_lint.py not found")
    spec = importlib.util.spec_from_file_location("aegis_bench_gate_anti_toy_lint", resolved)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load anti_toy_benchmark_lint from {resolved}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["aegis_bench_gate_anti_toy_lint"] = module
    spec.loader.exec_module(module)
    return module


def _rust_f64_sci17(value: float) -> str:
    """Format an IEEE-754 f64 identically to Rust's `{:.17e}` (`fmt::LowerExp` without `+` or padded exponent)."""

    raw = f"{float(value):.17e}"
    mantissa, exp_str = raw.split("e", 1)
    return f"{mantissa}e{int(exp_str)}"


def _rust_metric_direction_debug(raw: object) -> str | None:
    text = str(raw or "").strip()
    mapping = {
        "lower_is_better": "LowerIsBetter",
        "LowerIsBetter": "LowerIsBetter",
        "LOWER_IS_BETTER": "LowerIsBetter",
        "higher_is_better": "HigherIsBetter",
        "HigherIsBetter": "HigherIsBetter",
        "HIGHER_IS_BETTER": "HigherIsBetter",
    }
    return mapping.get(text)


def _rust_effect_direction_debug(raw: object) -> str | None:
    text = str(raw or "").strip()
    mapping = {
        "IMPROVEMENT": "Improvement",
        "Improvement": "Improvement",
        "REGRESSION": "Regression",
        "Regression": "Regression",
        "NO_SIGNIFICANT_CHANGE": "NoSignificantChange",
        "NoSignificantChange": "NoSignificantChange",
    }
    return mapping.get(text)


def compute_rust_paired_comparison_v3_hash(record: Mapping[str, object]) -> str | None:
    """Recompute `aegis-bench::stats::compute_paired_comparison_artifact_hash` (SHA-256) for a Rust V3 record."""

    req_keys = (
        "metric_name",
        "primary_estimand",
        "direction",
        "paired_blocks",
        "raw_p_value",
        "adjusted_p_value",
        "holm_applied",
        "holm_family_size",
        "matched_rank_biserial",
        "effect_direction",
        "practical_improvement_proven",
        "enforced_gate_passed",
        "arm_a",
        "arm_b",
        "unverified_gates",
    )
    if any(k not in record for k in req_keys):
        return None
    arm_a = record["arm_a"]
    arm_b = record["arm_b"]
    if not isinstance(arm_a, Mapping) or not isinstance(arm_b, Mapping):
        return None
    if "mean_ns" not in arm_a or "mean_ns" not in arm_b:
        return None
    dir_dbg = _rust_metric_direction_debug(record["direction"])
    eff_dbg = _rust_effect_direction_debug(record["effect_direction"])
    if dir_dbg is None or eff_dbg is None:
        return None
    raw_unverified = record["unverified_gates"]
    if not isinstance(raw_unverified, (list, tuple)):
        return None
    try:
        unverified_joined = ",".join(str(x) for x in cast(Sequence[object], raw_unverified))
        payload = "|".join(
            [
                "aegis-paired-v3",
                str(record["metric_name"]),
                str(record["primary_estimand"]),
                dir_dbg,
                str(int(cast(int, record["paired_blocks"]))),
                _rust_f64_sci17(float(cast(int | float, record["raw_p_value"]))),
                _rust_f64_sci17(float(cast(int | float, record["adjusted_p_value"]))),
                "true" if bool(record["holm_applied"]) else "false",
                str(int(cast(int, record["holm_family_size"]))),
                _rust_f64_sci17(float(cast(int | float, record["matched_rank_biserial"]))),
                eff_dbg,
                "true" if bool(record["practical_improvement_proven"]) else "false",
                "true" if bool(record["enforced_gate_passed"]) else "false",
                _rust_f64_sci17(float(cast(int | float, arm_a["mean_ns"]))),
                _rust_f64_sci17(float(cast(int | float, arm_b["mean_ns"]))),
                unverified_joined,
                str(record.get("output_digest", "")),
                str(record.get("sut_provenance_hash", "")),
                str(record.get("canary_attestation_hash", "")),
            ]
        )
    except TypeError, ValueError:
        return None
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_v3_comparison_record(
    record: Mapping[str, object],
    *,
    fallback_attestation: Mapping[str, object] | None = None,
    fallback_contamination_verdict: str | None = None,
) -> tuple[bool, list[str], dict[str, object]]:
    """Validate one serialized PairedComparisonV3 record (Python or Rust aegis-bench) fail-closed."""

    errors: list[str] = []
    label = str(
        record.get("label")
        or record.get("metric_name")
        or record.get("metric")
        or record.get("name")
        or "unnamed_comparison"
    )
    if "status" in record and str(record.get("status", "")).upper() != "PASS":
        errors.append("BENCH_COMPARISON_NOT_PASSED")

    holm_applied = record.get("holm_applied")
    holm_family_size = record.get("holm_family_size")
    if holm_applied is not True or not _is_exact_int(holm_family_size) or int(cast(int, holm_family_size)) < 1:
        errors.append("BENCH_HOLM_NOT_APPLIED")

    enforced_passed = record.get("enforced_gate_passed")
    raw_unverified = record.get("unverified_gates")
    unverified_list = (
        [str(u) for u in cast(Sequence[object], raw_unverified)]
        if isinstance(raw_unverified, (list, tuple))
        else ["unverified_gates_missing"]
    )
    if enforced_passed is not True or unverified_list:
        errors.append("BENCH_ENFORCED_ATTESTATION_MISSING")

    contamination_verdict = str(record.get("contamination_verdict") or fallback_contamination_verdict or "").upper()
    if contamination_verdict != "CLEAN":
        errors.append("BENCH_CONTAMINATED")

    effect_direction = str(record.get("effect_direction", "")).upper()
    if effect_direction not in {"IMPROVEMENT", "REGRESSION", "NO_SIGNIFICANT_CHANGE"}:
        errors.append("BENCH_EFFECT_DIRECTION_MISSING")
    elif effect_direction == "REGRESSION":
        errors.append("BENCH_STATISTICAL_REGRESSION")
    if (
        effect_direction == "IMPROVEMENT"
        and "direction_improved" in record
        and record.get("direction_improved") is not True
    ):
        errors.append("BENCH_EFFECT_DIRECTION_INCONSISTENT")
    if record.get("practical_improvement_proven") is True and (
        effect_direction != "IMPROVEMENT" or record.get("direction_improved") is not True or holm_applied is not True
    ):
        errors.append("BENCH_EFFECT_DIRECTION_INCONSISTENT")

    artifact_hash = record.get("artifact_hash")
    if not _is_sha256_hex(artifact_hash):
        errors.append("BENCH_ARTIFACT_HASH_MISSING")

    att_obj = record.get("attestation")
    att: Mapping[str, object] | None = (
        cast(Mapping[str, object], att_obj) if isinstance(att_obj, Mapping) else fallback_attestation
    )
    rec_digest = str(record.get("in_loop_output_digest") or record.get("output_digest") or "").strip()
    rec_sut_prov = str(record.get("sut_provenance_hash") or "").strip()
    rec_canary_att = str(record.get("canary_attestation_hash") or "").strip()
    att_digest = (
        str(att.get("in_loop_output_digest") or att.get("output_digest") or "").strip() if att is not None else ""
    )
    att_sut_prov = str(att.get("sut_provenance_hash") or "").strip() if att is not None else ""
    att_canary_att = str(att.get("canary_attestation_hash") or "").strip() if att is not None else ""

    # Attestation fields are authoritative; top-level comparison fields may NEVER override a failed
    # or disagreeing attestation record.
    in_loop_digest = att_digest or rec_digest
    sut_prov = att_sut_prov or rec_sut_prov
    canary_att = att_canary_att or rec_canary_att

    if att is not None:
        if rec_digest and att_digest and rec_digest != att_digest:
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")
        if rec_sut_prov and att_sut_prov and rec_sut_prov != att_sut_prov:
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")
        if rec_canary_att and att_canary_att and rec_canary_att != att_canary_att:
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")

        att_val_passed = att.get("validator_passed")
        att_val_rc = att.get("validator_exit_code")
        rec_val_passed = record.get("validator_passed") if "validator_passed" in record else None
        validator_passed: bool | None = (
            att_val_passed is True
            and _is_exact_int(att_val_rc)
            and int(cast(int, att_val_rc)) == 0
            and rec_val_passed is not False
        )
        if rec_val_passed is True and att_val_passed is not True:
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")

        att_distinct = att.get("distinct_output_digests")
        rec_distinct = record.get("distinct_output_digests") if "distinct_output_digests" in record else None
        if (
            rec_distinct is not None
            and _is_exact_int(rec_distinct)
            and _is_exact_int(att_distinct)
            and int(cast(int, rec_distinct)) != int(cast(int, att_distinct))
        ):
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")
        distinct_digests = att_distinct
    else:
        validator_passed = False
        distinct_digests = None

    if not _is_sha256_hex(in_loop_digest) or validator_passed is not True:
        errors.append("BENCH_VALIDATOR_FAILED")
    if not _is_sha256_hex(sut_prov) or not _is_sha256_hex(canary_att):
        errors.append("BENCH_ENFORCED_ATTESTATION_MISSING")
    if not _is_exact_int(distinct_digests) or int(cast(int, distinct_digests)) < 2:
        errors.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")

    if att is not None:
        rec_warmups = att.get("recorded_warmups")
        rec_blocks = att.get("recorded_paired_blocks")
        rec_iters = att.get("per_iteration_digest_count")
        if (
            not _is_exact_int(rec_warmups)
            or int(cast(int, rec_warmups)) <= 0
            or not _is_exact_int(rec_blocks)
            or int(cast(int, rec_blocks)) < 2
            or not _is_exact_int(rec_iters)
            or int(cast(int, rec_iters)) < int(cast(int, rec_blocks))
        ):
            errors.append("BENCH_ENFORCED_ATTESTATION_MISSING")
        # Require cryptographic `attestation_hash` unconditionally (never skip when absent).
        att_hash_val = att.get("attestation_hash")
        expected_att = _expected_attestation_hash(att)
        if not _is_sha256_hex(att_hash_val) or expected_att is None or att_hash_val != expected_att:
            errors.append("BENCH_ATTESTATION_INTEGRITY_FAILED")
    else:
        errors.append("BENCH_ENFORCED_ATTESTATION_MISSING")

    # If full Python V3 hash-binding fields are supplied, cryptographically verify BLAKE2b artifact_hash.
    if _is_sha256_hex(artifact_hash) and all(
        k in record
        for k in ("protocol_hash", "environment_hash", "observations_hash", "raw_p_value", "adjusted_p_value")
    ):
        hash_payload: dict[str, object] = {
            "schema": str(record.get("artifact_hash_schema") or "aegis-paired-v3-observations-v1"),
            "protocol": record["protocol_hash"],
            "environment": record["environment_hash"],
            "observations": record["observations_hash"],
            "p": record["raw_p_value"],
            "adjusted_p_value": record["adjusted_p_value"],
            "holm_applied": bool(holm_applied is True),
            "holm_family_size": int(cast(int, holm_family_size)) if _is_exact_int(holm_family_size) else 1,
            "effect_direction": effect_direction,
            "practical_improvement_proven": bool(record.get("practical_improvement_proven", False)),
            "enforced_gate_passed": bool(enforced_passed is True),
        }
        if in_loop_digest:
            hash_payload["output_digest"] = in_loop_digest
        if sut_prov:
            hash_payload["sut_provenance_hash"] = sut_prov
        if canary_att:
            hash_payload["canary_attestation_hash"] = canary_att
        if _benchmark_blake2b_digest(hash_payload) != artifact_hash:
            errors.append("BENCH_ARTIFACT_HASH_MISMATCH")
    elif _is_sha256_hex(artifact_hash) and "metric_name" in record and "arm_a" in record and "arm_b" in record:
        # Rust `aegis-bench::stats::PairedComparisonV3` SHA-256 artifact hash verification.
        expected_rust_hash = compute_rust_paired_comparison_v3_hash(record)
        if expected_rust_hash is None or expected_rust_hash != artifact_hash:
            errors.append("BENCH_ARTIFACT_HASH_MISMATCH")
    elif _is_sha256_hex(artifact_hash):
        # Fail closed: never accept an arbitrary 64-hex `artifact_hash` when neither Python
        # BLAKE2b nor Rust SHA-256 hash-binding fields are present to verify it.
        errors.append("BENCH_ARTIFACT_HASH_MISMATCH")

    dedup_errors = list(dict.fromkeys(errors))
    summary: dict[str, object] = {
        "label": label,
        "ok": not dedup_errors,
        "effect_direction": effect_direction or "MISSING",
        "direction_improved": bool(record.get("direction_improved", False)),
        "practical_improvement_proven": bool(record.get("practical_improvement_proven", False)),
        "primary_estimand": str(record.get("primary_estimand", "UNKNOWN")),
        "matched_rank_biserial": record.get("matched_rank_biserial"),
        "holm_applied": bool(holm_applied is True),
        "holm_family_size": int(cast(int, holm_family_size)) if _is_exact_int(holm_family_size) else 0,
        "enforced_gate_passed": bool(enforced_passed is True),
        "contamination_verdict": contamination_verdict or "MISSING",
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": canary_att,
        "in_loop_output_digest": in_loop_digest,
        "artifact_hash": artifact_hash if type(artifact_hash) is str else "",
        "error_codes": dedup_errors,
    }
    return (not dedup_errors, dedup_errors, summary)


def _expected_canary_attestation_hash(canary: Mapping[str, object]) -> str | None:
    """Recompute the canonical BLAKE2b-256 canary attestation hash shared by Python & Rust `run_sut_canary_check`."""

    mode = str(canary.get("mode", "")).strip()
    if mode not in {"WORKLOAD_SCALING", "WORKTREE_SUT_PERTURBATION"}:
        return None
    sut_prov = str(canary.get("sut_provenance_hash", "")).strip()
    if not _is_sha256_hex(sut_prov):
        return None
    raw_ratio = canary.get("scaling_ratio")
    if (
        type(raw_ratio) not in (int, float)
        or isinstance(raw_ratio, bool)
        or not math.isfinite(float(cast(int | float, raw_ratio)))
    ):
        return None
    raw_fresh = canary.get("fresh_input_digests")
    if not isinstance(raw_fresh, (list, tuple)):
        return None
    fresh_list = [str(d) for d in cast(Sequence[object], raw_fresh) if type(d) is str]
    if len(fresh_list) != len(cast(Sequence[object], raw_fresh)):
        return None
    payload: dict[str, object] = {
        "schema": "aegis-sut-canary-attestation-v3",
        "mode": mode,
        "sut_provenance_hash": sut_prov,
        "passed": bool(canary.get("passed") is True),
        "scaling_ratio": round(float(cast(int | float, raw_ratio)), 6),
        "fresh_input_digests": fresh_list,
        "valid_output_accepted": bool(canary.get("valid_output_accepted") is True),
        "corrupted_output_rejected": bool(canary.get("corrupted_output_rejected") is True),
    }
    if mode == "WORKLOAD_SCALING":
        acc_n = str(canary.get("acc_n_digest", "")).strip()
        acc_2n = str(canary.get("acc_2n_digest", "")).strip()
        if not (_is_sha256_hex(acc_n) and _is_sha256_hex(acc_2n)):
            return None
        payload["acc_n_digest"] = acc_n
        payload["acc_2n_digest"] = acc_2n
    return _benchmark_blake2b_digest(payload)


def validate_v3_canary_record(
    canary: Mapping[str, object],
    *,
    min_scaling_ratio: float = 1.15,
) -> tuple[bool, list[str], dict[str, object]]:
    """Validate one serialized SutCanaryReport (Python or Rust aegis-bench) fail-closed."""

    errors: list[str] = []
    if "schema" in canary and str(canary.get("schema", "")).strip() != "aegis-sut-canary-report-v3":
        errors.append("BENCH_CANARY_SCHEMA_MISMATCH")
    if canary.get("passed") is not True:
        raw_codes = canary.get("error_codes")
        if isinstance(raw_codes, (list, tuple)) and raw_codes:
            errors.extend(str(c) for c in cast(Sequence[object], raw_codes) if str(c).strip())
        else:
            errors.append("BENCH_CANARY_INSENSITIVE")
    else:
        raw_codes = canary.get("error_codes")
        if isinstance(raw_codes, (list, tuple)) and any(str(c).strip() for c in cast(Sequence[object], raw_codes)):
            errors.append("BENCH_CANARY_INSENSITIVE")
        if "quarantine_status" in canary and str(canary.get("quarantine_status", "")).strip() != "SENSITIVE_OK":
            errors.append("BENCH_CANARY_INSENSITIVE")
    if canary.get("input_sensitivity_passed") is not True:
        errors.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")

    raw_fresh = canary.get("fresh_input_digests")
    if isinstance(raw_fresh, (list, tuple)):
        fresh_list = [str(d).strip() for d in cast(Sequence[object], raw_fresh) if type(d) is str and d.strip()]
        if len(fresh_list) < 2 or len(set(fresh_list)) < 2:
            errors.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")
    else:
        errors.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")

    if canary.get("valid_output_accepted") is not True or canary.get("corrupted_output_rejected") is not True:
        errors.append("BENCH_VALIDATOR_FAILED")
    if canary.get("scaling_detected") is not True:
        errors.append("BENCH_CANARY_INSENSITIVE")
    raw_ratio = canary.get("scaling_ratio")
    if (
        type(raw_ratio) not in (int, float)
        or isinstance(raw_ratio, bool)
        or not math.isfinite(float(cast(int | float, raw_ratio)))
        or float(cast(int | float, raw_ratio)) < min_scaling_ratio
    ):
        errors.append("BENCH_CANARY_INSENSITIVE")

    sut_prov = str(canary.get("sut_provenance_hash", "")).strip()
    canary_att = str(canary.get("canary_attestation_hash", "")).strip()
    if not _is_sha256_hex(sut_prov) or not _is_sha256_hex(canary_att):
        errors.append("BENCH_CANARY_ATTESTATION_MISSING")
    else:
        expected_canary = _expected_canary_attestation_hash(canary)
        if expected_canary is None or canary_att != expected_canary:
            errors.append("BENCH_CANARY_ATTESTATION_MISMATCH")

    dedup_errors = list(dict.fromkeys(errors))
    mode = str(canary.get("mode", "UNKNOWN"))
    summary: dict[str, object] = {
        "ok": not dedup_errors,
        "schema": str(canary.get("schema", "aegis-sut-canary-report-v3")),
        "mode": mode,
        "scaling_ratio": float(cast(int | float, raw_ratio))
        if type(raw_ratio) in (int, float) and not isinstance(raw_ratio, bool)
        else None,
        "input_sensitivity_passed": bool(canary.get("input_sensitivity_passed") is True),
        "valid_output_accepted": bool(canary.get("valid_output_accepted") is True),
        "corrupted_output_rejected": bool(canary.get("corrupted_output_rejected") is True),
        "scaling_detected": bool(canary.get("scaling_detected") is True),
        "sut_provenance_hash": sut_prov,
        "canary_attestation_hash": canary_att,
        "acc_n_digest": str(canary.get("acc_n_digest", "")).strip(),
        "acc_2n_digest": str(canary.get("acc_2n_digest", "")).strip(),
        "quarantine_status": str(canary.get("quarantine_status", "")).strip(),
        "error_codes": dedup_errors,
    }
    return (not dedup_errors, dedup_errors, summary)


def evaluate_v3_benchmark_gate(
    root: str | Path,
    *,
    v3_evidence_path: str | Path | None = None,
    v3_evidence: Mapping[str, object] | None = None,
    target_paths: Sequence[str] | None = None,
    include_criterion_thresholds: bool = False,
    profile: str = BENCHMARK_PROFILE_RELEASE,
    run_lint: bool = True,
) -> dict[str, Any]:
    """Enforce Benchmark Protocol V3: paired Holm-corrected comparisons + in-loop validator + SUT canary + anti-toy lint."""

    root_path = Path(root).expanduser().resolve()
    error_codes: list[str] = []
    unverified_gates: list[str] = []

    lint_ok = True
    lint_summary: dict[str, object] | None = None
    if run_lint:
        linter = _load_anti_toy_linter(root_path)
        lint_report = linter.run_lint(root_path, target_paths=target_paths)
        findings = [asdict(f) for f in lint_report.findings]
        lint_ok = len(findings) == 0
        lint_summary = {
            "ok": lint_ok,
            "schema": str(lint_report.schema),
            "rust_engine": str(lint_report.rust_engine),
            "rust_files_checked": int(lint_report.rust_files_checked),
            "python_files_checked": int(lint_report.python_files_checked),
            "finding_count": len(findings),
            "findings": findings,
        }
        for item in findings:
            rid = str(item["rule_id"])
            if rid not in error_codes:
                error_codes.append(rid)

    evidence_doc: Mapping[str, object] | None = v3_evidence
    evidence_source = "inline" if v3_evidence is not None else "none"
    if evidence_doc is None and v3_evidence_path is not None:
        ev_path = Path(v3_evidence_path)
        if not ev_path.is_absolute():
            ev_path = root_path / ev_path
        evidence_source = str(ev_path)
        if not _is_safe_evidence_file(ev_path, root_path):
            error_codes.append("BENCH_V3_EVIDENCE_MISSING")
            unverified_gates.extend(["v3_paired_evidence", "in_loop_output_validator", "sut_canary_check"])
        else:
            try:
                max_ev_bytes = 4 * 1024 * 1024
                with ev_path.open("rb") as fh:
                    raw_ev = fh.read(max_ev_bytes + 1)
                loaded = _loads_strict_v3_json(raw_ev, max_bytes=max_ev_bytes)
                evidence_doc = cast(Mapping[str, object], loaded)
            except OSError, json.JSONDecodeError, ValueError, UnicodeDecodeError:
                error_codes.append("BENCH_V3_EVIDENCE_MALFORMED")
                unverified_gates.extend(["v3_paired_evidence", "in_loop_output_validator", "sut_canary_check"])
    elif evidence_doc is None:
        error_codes.append("BENCH_V3_EVIDENCE_MISSING")
        unverified_gates.extend(["v3_paired_evidence", "in_loop_output_validator", "sut_canary_check"])

    comparison_summaries: list[dict[str, object]] = []
    canary_summary: dict[str, object] | None = None
    comparisons_passed = 0
    canary_passed = False
    validator_verified = False

    if evidence_doc is not None:
        raw_att = evidence_doc.get("attestation")
        shared_att: Mapping[str, object] | None = (
            cast(Mapping[str, object], raw_att) if isinstance(raw_att, Mapping) else None
        )
        raw_env_contam = evidence_doc.get("contamination_verdict")
        env_contam = str(raw_env_contam).strip() if isinstance(raw_env_contam, str) and raw_env_contam.strip() else None

        raw_canary = evidence_doc.get("canary") or evidence_doc.get("canary_report")
        if isinstance(raw_canary, Mapping):
            canary_ok, c_errs, canary_summary = validate_v3_canary_record(cast(Mapping[str, object], raw_canary))
            canary_passed = canary_ok
            error_codes.extend(c_errs)
        else:
            error_codes.append("BENCH_CANARY_EVIDENCE_MISSING")
            unverified_gates.append("sut_canary_check")

        raw_comparisons = evidence_doc.get("comparisons") or evidence_doc.get("paired_comparisons")
        if isinstance(raw_comparisons, (list, tuple)) and len(cast(Sequence[object], raw_comparisons)) > 0:
            typed_comparisons = cast(Sequence[object], raw_comparisons)
            expected_holm_family_size = len(typed_comparisons)
            all_validators_ok = True
            for raw_comp in typed_comparisons:
                if not isinstance(raw_comp, Mapping):
                    error_codes.append("BENCH_V3_EVIDENCE_MALFORMED")
                    all_validators_ok = False
                    continue
                comp_ok, comp_errs, comp_sum = validate_v3_comparison_record(
                    cast(Mapping[str, object], raw_comp),
                    fallback_attestation=shared_att,
                    fallback_contamination_verdict=env_contam,
                )
                comp_family = comp_sum.get("holm_family_size")
                if not _is_exact_int(comp_family) or int(cast(int, comp_family)) < expected_holm_family_size:
                    comp_ok = False
                    if "BENCH_HOLM_FAMILY_SIZE_UNDERSTATED" not in comp_errs:
                        comp_errs.append("BENCH_HOLM_FAMILY_SIZE_UNDERSTATED")
                    if "BENCH_HOLM_NOT_APPLIED" not in comp_errs:
                        comp_errs.append("BENCH_HOLM_NOT_APPLIED")
                    comp_sum["ok"] = False
                    comp_sum["error_codes"] = list(dict.fromkeys(comp_errs))
                comparison_summaries.append(comp_sum)
                if comp_ok:
                    comparisons_passed += 1
                else:
                    error_codes.extend(comp_errs)
                if "BENCH_VALIDATOR_FAILED" in comp_errs:
                    all_validators_ok = False
                if canary_summary is not None:
                    c_prov = str(canary_summary.get("sut_provenance_hash", ""))
                    c_att = str(canary_summary.get("canary_attestation_hash", ""))
                    comp_prov = str(comp_sum.get("sut_provenance_hash", ""))
                    comp_att = str(comp_sum.get("canary_attestation_hash", ""))
                    if c_prov and comp_prov and c_prov != comp_prov:
                        error_codes.append("BENCH_CANARY_PROVENANCE_MISMATCH")
                    if c_att and comp_att and c_att != comp_att:
                        error_codes.append("BENCH_CANARY_PROVENANCE_MISMATCH")
            validator_verified = all_validators_ok and len(comparison_summaries) > 0 and canary_passed
        else:
            error_codes.append("BENCH_V3_PAIRED_COMPARISONS_MISSING")
            unverified_gates.extend(["v3_paired_evidence", "in_loop_output_validator"])

    legacy_criterion_summary: dict[str, Any] | None = None
    if include_criterion_thresholds:
        crit_report = evaluate_benchmarks(root_path, profile=profile)
        legacy_criterion_summary = report_to_dict(crit_report)
        if not crit_report.overall_ok:
            error_codes.append("BENCH_CRITERION_THRESHOLD_FAILED")

    dedup_errors = list(dict.fromkeys(error_codes))
    dedup_unverified = list(dict.fromkeys(unverified_gates))
    v3_enforced_passed = (
        not dedup_errors
        and not dedup_unverified
        and lint_ok
        and canary_passed
        and validator_verified
        and len(comparison_summaries) > 0
        and comparisons_passed == len(comparison_summaries)
    )
    overall_ok = v3_enforced_passed and (
        legacy_criterion_summary is None or bool(legacy_criterion_summary.get("overall_ok", False))
    )

    payload: dict[str, Any] = {
        "schema": V3_GATE_SCHEMA,
        "benchmark_class": "PAIRED_V3_VALIDATED_CANARY_GATE",
        "profile": profile,
        "claim_scope": "LOCAL_CHECKOUT_ONLY",
        "evidence_source": evidence_source,
        "overall_ok": overall_ok,
        "status": "PASS" if overall_ok else "FAIL",
        "v3_enforced_passed": v3_enforced_passed,
        "comparisons_checked": len(comparison_summaries),
        "comparisons_passed": comparisons_passed,
        "canary_passed": canary_passed,
        "validator_verified": validator_verified,
        "lint_ok": lint_ok,
        "error_codes": dedup_errors,
        "unverified_gates": dedup_unverified,
        "comparisons": comparison_summaries,
        "canary": canary_summary,
        "lint": lint_summary,
        "legacy_criterion": legacy_criterion_summary,
    }
    payload["artifact_hash"] = _v3_digest(payload)
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Enforce AEGIS Benchmark Protocol V3 (paired Holm stats + in-loop validator + SUT canary + anti-toy lint)."
    )
    parser.add_argument(
        "--profile",
        choices=sorted(BENCHMARK_PROFILE_MULTIPLIERS),
        default=BENCHMARK_PROFILE_RELEASE,
    )
    parser.add_argument(
        "--v3-evidence",
        type=Path,
        default=DEFAULT_V3_EVIDENCE_PATH,
        help="Path to V3 paired benchmark + in-loop validator + SUT canary evidence JSON.",
    )
    parser.add_argument(
        "--include-criterion",
        action="store_true",
        help="Also enforce legacy Criterion micro-path point-estimate thresholds alongside V3 evidence.",
    )
    parser.add_argument(
        "--legacy-criterion-only",
        action="store_true",
        help="Legacy threshold-only mode (explicitly marks v3_enforced_passed=False).",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=None,
        help="Optional specific benchmark file paths for anti-toy linting.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.legacy_criterion_only:
        report = evaluate_benchmarks(ROOT, profile=args.profile)
        payload = report_to_dict(report)
        payload["profile"] = args.profile
        payload["threshold_multiplier"] = BENCHMARK_PROFILE_MULTIPLIERS[args.profile]
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if report.overall_ok else 1

    v3_payload = evaluate_v3_benchmark_gate(
        ROOT,
        v3_evidence_path=args.v3_evidence,
        target_paths=args.target,
        include_criterion_thresholds=bool(args.include_criterion),
        profile=args.profile,
    )
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(v3_payload, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(v3_payload, indent=2, sort_keys=True))
    return 0 if bool(v3_payload["overall_ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
