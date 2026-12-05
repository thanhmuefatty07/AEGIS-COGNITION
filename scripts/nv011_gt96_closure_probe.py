#!/usr/bin/env python3
"""Fail-closed NV-011 (GT96-001..GT96-035) requirement closure verifier.

Executes the owning Rust (`core/rust`) and Python (`tests/` + `core/python/tests.py`)
test suites directly, parses real per-test execution outcomes (never trusting exit
codes alone), verifies all 35 GT96 requirements against live passed test symbols,
and emits a sanitized, host-path-free, SHA-256-sealed closure receipt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "docs" / "architecture" / "evidence" / "current.json"
TRACEABILITY_MD = ROOT / "docs" / "architecture" / "GT96_TRACEABILITY.md"
TRACEABILITY_DETAIL_MD = ROOT / "docs" / "architecture" / "GT96_TRACEABILITY_DETAIL.md"

GT96_ID_RE = re.compile(r"\|\s*(GT96-\d{3})\s*\|")
RUST_TEST_LINE_RE = re.compile(r"^test\s+([^\s]+)\s+\.\.\.\s+(ok|FAILED|ignored)\b")
NEXTEST_LINE_RE = re.compile(r"^\s*(PASS|FAIL|SKIP|IGNORED)\s+\[[^\]]+\]\s+(?:\([^)]+\)\s+)?(?:\S+\s+)?([^\s]+)\s*$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
XML_FORBIDDEN_ENTITY_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
DEFAULT_SUBPROCESS_TIMEOUT_SECONDS = 900
MAX_DIAGNOSTIC_EXCERPT_CHARS = 1200
HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+"),
    re.compile(r"/Users/[^/\s\"']+"),
    re.compile(r"/home/[^/\s\"']+"),
)

# Authoritative 35-row executable test symbol oracle mapping for GT96-001..GT96-035.
# Every tuple entry is (suite, symbol_suffix) where suite is "rust" or "python".
GT96_REQUIREMENT_ORACLES: dict[str, tuple[tuple[str, str], ...]] = {
    "GT96-001": (("rust", "goal_intake_classifies_financial_destructive_goal_as_r4_and_mints_root_task_ir"),),
    "GT96-002": (
        ("rust", "typed_tool_ir_requires_approval_and_staging_by_risk"),
        ("rust", "typed_tool_ir_rejects_underclassified_side_effects"),
    ),
    "GT96-003": (("rust", "runtime_instance_graph_rejects_orphans_and_illegal_transitions"),),
    "GT96-004": (
        ("rust", "progress_cannot_be_verified_without_validated_evidence_and_closes_explicitly"),
        ("rust", "native_explicit_goal_completion_requires_successful_retained_verification"),
        ("python", "test_independent_goal_verification_is_event_bound_and_restorable"),
    ),
    "GT96-005": (("rust", "budget_never_spends_the_finalization_or_recovery_reserve_for_exploration"),),
    "GT96-006": (
        ("rust", "no_progress_and_cycle_detectors_require_state_evidence"),
        ("rust", "finalization_boundary_blocks_exploration_and_allows_explicit_reopen"),
    ),
    "GT96-007": (
        ("rust", "sorted_evidence_set_deduplicates_and_intersects_deterministically"),
        ("rust", "cognitive_folding_reinforces_active_and_deduplicates_edges"),
    ),
    "GT96-008": (("rust", "retry_disposition_is_bounded_by_effect_semantics"),),
    "GT96-009": (("rust", "result_evidence_and_cache_identity_are_separate_and_complete"),),
    "GT96-010": (
        ("rust", "native_goal_verification_record_requires_typed_receipt"),
        ("rust", "native_explicit_goal_completion_requires_successful_retained_verification"),
        ("python", "test_independent_goal_verification_is_event_bound_and_restorable"),
    ),
    "GT96-011": (
        ("rust", "progress_cannot_be_verified_without_validated_evidence_and_closes_explicitly"),
        ("rust", "validator_proof_binds_artifact_to_exact_criterion_and_contract"),
    ),
    "GT96-012": (
        ("rust", "state_machine_supports_retry_and_fenced_attempts"),
        ("rust", "cooperative_admission_stale_generation_is_fenced"),
        ("rust", "expired_lease_is_reaped_as_timeout_and_capacity_is_reclaimed"),
    ),
    "GT96-013": (("rust", "provider_capabilities_degrade_without_claiming_unsupported_features"),),
    "GT96-014": (
        ("rust", "lane_registry_prevents_oversubscription"),
        ("rust", "admission_is_bounded_and_release_reclaims_capacity"),
    ),
    "GT96-015": (
        ("rust", "cancellation_exposes_cancelling_transition_before_release"),
        ("rust", "queued_cancellation_removes_work_without_a_lease"),
    ),
    "GT96-016": (
        ("rust", "expired_lease_is_reaped_as_timeout_and_capacity_is_reclaimed"),
        ("rust", "task_ledger_deadline_pressure_uses_explicit_timestamp"),
    ),
    "GT96-017": (
        ("rust", "admission_is_bounded_and_release_reclaims_capacity"),
        ("rust", "cooperative_admission_unknown_capacity_path_and_spill_fail_closed"),
    ),
    "GT96-018": (
        ("rust", "queued_task_is_released_and_re_admitted_through_the_ledger"),
        ("rust", "queue_poll_preserves_other_admissions_and_retries_pending_work"),
    ),
    "GT96-019": (
        ("rust", "native_goal_verification_record_requires_typed_receipt"),
        ("rust", "native_explicit_goal_completion_requires_successful_retained_verification"),
        ("python", "test_explicit_goal_completion_without_verification_is_rejected_atomically"),
    ),
    "GT96-020": (
        ("rust", "finalization_boundary_blocks_exploration_and_allows_explicit_reopen"),
        ("rust", "budget_never_spends_the_finalization_or_recovery_reserve_for_exploration"),
    ),
    "GT96-021": (
        ("rust", "typed_tool_ir_rejects_unsupported_schema_before_policy_allow"),
        ("rust", "typed_tool_ir_requires_approval_and_staging_by_risk"),
    ),
    "GT96-022": (
        ("rust", "context_governor_activates_only_two_hops_and_required_evidence"),
        ("rust", "context_governor_enforces_activation_cap"),
    ),
    "GT96-023": (
        ("rust", "typed_file_memory_edges_change_selection_without_becoming_candidates"),
        ("rust", "file_relation_rejects_stale_memory_revision_or_hash"),
        ("rust", "pending_index_rebuilds_after_source_commit"),
    ),
    "GT96-024": (
        ("rust", "message_frame_validates_and_converts"),
        ("rust", "zero_copy_roundtrip_rebuilds_message"),
        ("rust", "integration_probe_roundtrips_runtime_message"),
        ("rust", "json_boundary_rejects_wrong_schema_and_preserves_correlation"),
    ),
    "GT96-025": (("rust", "test_cache_invalidation"),),
    "GT96-026": (
        ("rust", "pending_index_rebuilds_after_source_commit"),
        ("rust", "file_relation_rejects_stale_memory_revision_or_hash"),
    ),
    "GT96-027": (
        ("rust", "invalid_correlation_is_rejected_before_recording"),
        ("rust", "json_boundary_rejects_wrong_schema_and_preserves_correlation"),
        ("rust", "telemetry_envelope_requires_redaction_and_payload_hash"),
    ),
    "GT96-028": (
        ("rust", "retry_budget_counts_the_initial_attempt_and_stops_at_three"),
        ("rust", "retry_backoff_is_two_then_four_seconds_and_due_time_is_inclusive"),
        ("rust", "retry_is_not_scheduled_when_backoff_reaches_or_exceeds_deadline"),
    ),
    "GT96-029": (
        ("rust", "state_machine_supports_retry_and_fenced_attempts"),
        ("rust", "cooperative_admission_stale_generation_is_fenced"),
        ("rust", "expired_lease_is_reaped_as_timeout_and_capacity_is_reclaimed"),
    ),
    "GT96-030": (
        ("rust", "runtime_instance_graph_rejects_orphans_and_illegal_transitions"),
        ("rust", "state_machine_supports_retry_and_fenced_attempts"),
    ),
    "GT96-031": (
        ("rust", "binary_archive_schema_migration_matrix_is_explicit_and_fail_closed"),
        ("rust", "binary_archive_recovery_preserves_committed_prefix_and_rejects_invalid_header"),
    ),
    "GT96-032": (
        ("rust", "binary_run_event_segment_recovers_last_valid_prefix_after_tail_damage"),
        ("rust", "binary_archive_recovery_preserves_committed_prefix_and_rejects_invalid_header"),
    ),
    "GT96-033": (
        ("python", "test_python_mmap_bridge_exposes_payload_memoryview_without_copy"),
        ("python", "test_python_mmap_bridge_writer_rejects_noncontiguous_memoryview"),
        ("python", "test_python_mmap_bridge_writer_streams_bounded_chunks_into_rust"),
    ),
    "GT96-034": (
        ("python", "test_explicit_catalog_efforts_override_stale_provider_profile"),
        ("python", "test_reasoning_picker_exposes_only_explicit_provider_capabilities"),
    ),
    "GT96-035": (("rust", "semantic_cache_cannot_be_promoted_to_authoritative_result"),),
}

PYTHON_GT96_TARGETS: tuple[str, ...] = (
    "tests/test_goal_contract.py",
    "tests/test_lab_runtime.py",
    "tests/test_connections.py",
    "core/python/tests.py",
)


def sanitize_value(value: Any) -> Any:
    """Recursively strip host-specific paths so receipts never leak user directories."""
    if isinstance(value, str):
        out = value
        for pattern in HOST_PATH_PATTERNS:
            out = pattern.sub("<REDACTED_HOST_PATH>", out)
        return out
    if isinstance(value, dict):
        return {str(k): sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_value(v) for v in value]
    return value


def lint_receipt_host_paths(payload: Any) -> list[str]:
    """Return any host-path leak matches inside a serialized JSON receipt."""
    text = json.dumps(payload, sort_keys=True)
    leaks: list[str] = []
    for pattern in HOST_PATH_PATTERNS:
        leaks.extend(pattern.findall(text))
    return leaks


def load_manifest_gt96_ids(
    manifest_path: Path = MANIFEST_PATH,
    traceability_path: Path = TRACEABILITY_MD,
    detail_path: Path = TRACEABILITY_DETAIL_MD,
) -> tuple[list[str], list[str]]:
    """Return `(ordered_ids, parity_errors)` across JSON manifest and both MD tables."""
    errors: list[str] = []
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    req_ids = sorted(
        str(item["id"])
        for item in data.get("requirements", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].startswith("GT96-")
    )
    if len(req_ids) != 35:
        errors.append(f"expected 35 GT96 requirements in manifest, observed {len(req_ids)}")
    for label, md_path in (("GT96_TRACEABILITY.md", traceability_path), ("GT96_TRACEABILITY_DETAIL.md", detail_path)):
        md_ids = sorted(set(GT96_ID_RE.findall(md_path.read_text(encoding="utf-8"))))
        if md_ids != req_ids:
            errors.append(
                f"{label} GT96 IDs mismatch manifest: missing={sorted(set(req_ids) - set(md_ids))}, "
                f"extra={sorted(set(md_ids) - set(req_ids))}"
            )
    oracle_ids = sorted(GT96_REQUIREMENT_ORACLES)
    if oracle_ids != req_ids:
        errors.append(
            f"oracle table mismatch manifest: missing={sorted(set(req_ids) - set(oracle_ids))}, "
            f"extra={sorted(set(oracle_ids) - set(req_ids))}"
        )
    return req_ids, errors


def parse_rust_test_output(stdout_text: str) -> dict[str, str]:
    """Parse `cargo test` or `cargo nextest` output lines into `{test_path: outcome}`."""
    outcomes: dict[str, str] = {}
    for raw_line in stdout_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).strip()
        match = RUST_TEST_LINE_RE.match(line)
        if match:
            test_name, raw_status = match.group(1), match.group(2)
            if raw_status == "ok":
                outcomes[test_name] = "passed"
            elif raw_status == "FAILED":
                outcomes[test_name] = "failed"
            else:
                outcomes[test_name] = "ignored"
            continue
        nx_match = NEXTEST_LINE_RE.match(line)
        if nx_match:
            raw_status, test_name = nx_match.group(1), nx_match.group(2)
            if raw_status == "PASS":
                outcomes[test_name] = "passed"
            elif raw_status == "FAIL":
                outcomes[test_name] = "failed"
            else:
                outcomes[test_name] = "ignored"
    return outcomes


def parse_junit_xml(xml_path: Path) -> dict[str, str]:
    """Parse pytest JUnit XML into `{test_name: outcome}` (`passed`/`failed`/`skipped`).

    Rejects XML documents containing `<!DOCTYPE` or `<!ENTITY` declarations fail-closed
    to prevent XXE / entity-expansion attacks without introducing external dependencies.
    """
    raw_xml = xml_path.read_text(encoding="utf-8")
    if XML_FORBIDDEN_ENTITY_RE.search(raw_xml):
        raise ValueError("Refusing to parse JUnit XML containing DOCTYPE or ENTITY declarations")
    outcomes: dict[str, str] = {}
    root = ET.fromstring(raw_xml)  # nosec B314 - local pytest temp file, DOCTYPE/ENTITY rejected above
    for tc in root.iter("testcase"):
        name = tc.attrib.get("name", "").strip()
        classname = tc.attrib.get("classname", "").strip()
        key = f"{classname}::{name}" if classname else name
        if tc.find("failure") is not None or tc.find("error") is not None:
            outcomes[key] = "failed"
        elif tc.find("skipped") is not None:
            outcomes[key] = "skipped"
        else:
            outcomes[key] = "passed"
    return outcomes


def _match_symbol(outcomes: Mapping[str, str], symbol: str) -> tuple[str | None, str]:
    """Find a unique or exact suffix match for `symbol` in `outcomes`."""
    exact_matches = [
        (name, status)
        for name, status in outcomes.items()
        if name == symbol or name.endswith(f"::{symbol}") or name.split("[", 1)[0].endswith(f"::{symbol}")
    ]
    if not exact_matches:
        return None, "missing"
    # Fail closed if any matching invocation failed or was skipped/ignored.
    for name, status in exact_matches:
        if status != "passed":
            return name, status
    return exact_matches[0]


def evaluate_gt96_closure(
    manifest_ids: Sequence[str],
    rust_outcomes: Mapping[str, str],
    python_outcomes: Mapping[str, str],
    *,
    commit_sha: str,
    head_sha_before: str | None = None,
    head_sha_after: str | None = None,
    worktree_clean: bool | None = None,
    require_clean_worktree: bool = False,
    parity_errors: Sequence[str] = (),
    rust_exit_code: int = 0,
    python_exit_code: int = 0,
    rust_timed_out: bool = False,
    python_timed_out: bool = False,
    rust_diagnostic: str = "",
    python_diagnostic: str = "",
    deep_run_id: int | None = None,
    deep_conclusion: str | None = None,
    deep_head_sha: str | None = None,
    ci_run_id: int | None = None,
    ci_conclusion: str | None = None,
    ci_head_sha: str | None = None,
    require_deep_ci: bool = False,
) -> dict[str, Any]:
    """Evaluate 35/35 GT96 requirement closure strictly fail-closed."""
    rows: list[dict[str, Any]] = []
    missing_or_failed: list[str] = []

    for req_id in sorted(manifest_ids):
        oracles = GT96_REQUIREMENT_ORACLES.get(req_id, ())
        oracle_results: list[dict[str, Any]] = []
        row_ok = bool(oracles)
        for suite, symbol in oracles:
            pool = rust_outcomes if suite == "rust" else python_outcomes
            matched_name, status = _match_symbol(pool, symbol)
            oracle_results.append(
                {
                    "suite": suite,
                    "symbol": symbol,
                    "matched_test": matched_name,
                    "outcome": status,
                }
            )
            if status != "passed":
                row_ok = False
        if not row_ok:
            missing_or_failed.append(req_id)
        rows.append(
            {
                "id": req_id,
                "status": "PROVEN" if row_ok else "NOT VERIFIED",
                "oracles": oracle_results,
            }
        )

    rust_passed_total = sum(1 for v in rust_outcomes.values() if v == "passed")
    rust_failed_total = sum(1 for v in rust_outcomes.values() if v == "failed")
    python_passed_total = sum(1 for v in python_outcomes.values() if v == "passed")
    python_failed_total = sum(1 for v in python_outcomes.values() if v == "failed")
    python_skipped_total = sum(1 for v in python_outcomes.values() if v == "skipped")

    blockers: list[str] = list(parity_errors)
    if head_sha_before and head_sha_after and head_sha_before != head_sha_after:
        blockers.append(f"head_changed_during_run(before={head_sha_before},after={head_sha_after})")
    if head_sha_before and commit_sha != head_sha_before:
        blockers.append(f"commit_sha_mismatch_head(commit_sha={commit_sha},head={head_sha_before})")
    if require_clean_worktree and worktree_clean is not True:
        blockers.append("dirty_worktree_not_allowed")
    if rust_timed_out:
        blockers.append("rust_suite_timed_out")
    if python_timed_out:
        blockers.append("python_suite_timed_out")
    if rust_exit_code != 0:
        blockers.append(f"rust_suite_exit_code={rust_exit_code}")
    if python_exit_code != 0:
        blockers.append(f"python_suite_exit_code={python_exit_code}")
    if rust_failed_total > 0:
        blockers.append(f"rust_failed_total={rust_failed_total}")
    if python_failed_total > 0:
        blockers.append(f"python_failed_total={python_failed_total}")
    if python_skipped_total > 0:
        blockers.append(f"python_skipped_total={python_skipped_total}")
    if missing_or_failed:
        blockers.append(f"unverified_gt96_rows={missing_or_failed}")
    if ci_head_sha and ci_head_sha != commit_sha:
        blockers.append(f"ci_head_sha_mismatch(ci={ci_head_sha},commit={commit_sha})")
    if deep_head_sha and deep_head_sha != commit_sha:
        blockers.append(f"deep_head_sha_mismatch(deep={deep_head_sha},commit={commit_sha})")

    both_remote_ci_green = bool(
        deep_run_id and deep_conclusion == "success" and ci_run_id and ci_conclusion == "success"
    )
    if require_deep_ci:
        if not deep_run_id or deep_conclusion != "success":
            blockers.append(f"deep_evidence_not_green(run_id={deep_run_id},conclusion={deep_conclusion})")
        if not ci_run_id or ci_conclusion != "success":
            blockers.append(f"ci_not_green(run_id={ci_run_id},conclusion={ci_conclusion})")

    verified = len(rows) == 35 and not blockers
    status = (
        "LIVE VERIFIED (RUST + PYTHON + DEEP CI)"
        if (verified and both_remote_ci_green)
        else ("LIVE VERIFIED (LOCAL RUST + PYTHON)" if verified else "NOT VERIFIED")
    )

    receipt: dict[str, Any] = {
        "schema": "aegis-nv011-gt96-closure-v1",
        "nv_id": "NV-011",
        "captured_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "commit_sha": commit_sha,
        "worktree_clean": worktree_clean,
        "platform": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "status": status,
        "verified": verified,
        "gt96_total": len(rows),
        "gt96_verified": sum(1 for r in rows if r["status"] == "PROVEN"),
        "blockers": blockers,
        "suite_summary": {
            "rust": {
                "exit_code": rust_exit_code,
                "timed_out": rust_timed_out,
                "passed": rust_passed_total,
                "failed": rust_failed_total,
                "ignored": sum(1 for v in rust_outcomes.values() if v == "ignored"),
                "diagnostic_excerpt": rust_diagnostic[:MAX_DIAGNOSTIC_EXCERPT_CHARS] if rust_diagnostic else "",
            },
            "python": {
                "exit_code": python_exit_code,
                "timed_out": python_timed_out,
                "passed": python_passed_total,
                "failed": python_failed_total,
                "skipped": python_skipped_total,
                "diagnostic_excerpt": python_diagnostic[:MAX_DIAGNOSTIC_EXCERPT_CHARS] if python_diagnostic else "",
            },
        },
        "remote_ci": {
            "ci_run_id": ci_run_id,
            "ci_conclusion": ci_conclusion,
            "ci_head_sha": ci_head_sha,
            "deep_run_id": deep_run_id,
            "deep_conclusion": deep_conclusion,
            "deep_head_sha": deep_head_sha,
        },
        "requirements": rows,
    }
    return sanitize_value(receipt)


def _tail_diagnostic(stdout_text: str, stderr_text: str) -> str:
    combined = ANSI_ESCAPE_RE.sub("", f"{stderr_text}\n{stdout_text}".strip())
    if len(combined) <= MAX_DIAGNOSTIC_EXCERPT_CHARS:
        return combined
    return combined[-MAX_DIAGNOSTIC_EXCERPT_CHARS:]


def _run_rust_gt96_suite(
    timeout_seconds: int = DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, str], bool, str]:
    env = dict(os.environ)
    env["PYO3_PYTHON"] = sys.executable
    py_dirs = [
        str(Path(sys.executable).resolve().parent),
        str(Path(sys.base_prefix).resolve()),
        str(Path(sys.prefix).resolve()),
    ]
    existing_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join([*py_dirs, existing_path]) if existing_path else os.pathsep.join(py_dirs)

    if shutil.which("cargo-nextest"):
        cmd = [
            "cargo",
            "nextest",
            "run",
            "--manifest-path",
            str(ROOT / "core" / "rust" / "Cargo.toml"),
            "--lib",
            "--no-default-features",
            "--status-level",
            "all",
            "--final-status-level",
            "all",
            "--color",
            "never",
        ]
    else:
        cmd = [
            "cargo",
            "test",
            "--manifest-path",
            str(ROOT / "core" / "rust" / "Cargo.toml"),
            "--lib",
            "--no-default-features",
            "--",
            "--test-threads=1",
        ]
    try:
        proc = subprocess.run(  # nosec B603 - fixed static cargo argv, shell=False
            cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=timeout_seconds
        )
    except subprocess.TimeoutExpired as exc:
        out_str = exc.stdout if isinstance(exc.stdout, str) else ""
        err_str = exc.stderr if isinstance(exc.stderr, str) else ""
        return 124, {}, True, _tail_diagnostic(out_str, err_str)
    combined = f"{proc.stdout}\n{proc.stderr}"
    outcomes = parse_rust_test_output(combined)
    diag = "" if proc.returncode == 0 else _tail_diagnostic(proc.stdout, proc.stderr)
    return proc.returncode, outcomes, False, diag


def _run_python_gt96_suite(
    timeout_seconds: int = DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, str], bool, str]:
    python_symbols = sorted(
        {symbol for pairs in GT96_REQUIREMENT_ORACLES.values() for suite, symbol in pairs if suite == "python"}
    )
    k_expr = " or ".join(python_symbols)
    env = dict(os.environ)
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(var, None)
    with tempfile.TemporaryDirectory(prefix="aegis-nv011-junit-") as tmpdir:
        junit_path = Path(tmpdir) / "python_gt96.xml"
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            *PYTHON_GT96_TARGETS,
            "-k",
            k_expr,
            "-q",
            f"--junitxml={junit_path}",
        ]
        try:
            proc = subprocess.run(  # nosec B603 - fixed static pytest argv, shell=False
                cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=timeout_seconds
            )
        except subprocess.TimeoutExpired as exc:
            out_str = exc.stdout if isinstance(exc.stdout, str) else ""
            err_str = exc.stderr if isinstance(exc.stderr, str) else ""
            return 124, {}, True, _tail_diagnostic(out_str, err_str)
        outcomes = parse_junit_xml(junit_path) if junit_path.is_file() else {}
        diag = "" if proc.returncode == 0 else _tail_diagnostic(proc.stdout, proc.stderr)
        return proc.returncode, outcomes, False, diag


def _resolve_head_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30).strip()


def _is_worktree_clean() -> bool:
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True, timeout=30)
    return not status.strip()


def _atomic_write_bytes(destination: Path, data: bytes) -> None:
    """Write receipt atomically via temp file + fsync + os.replace to prevent corruption."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, destination)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify NV-011 GT96-001..GT96-035 closure fail-closed.")
    parser.add_argument("--output", type=Path, required=True, help="Destination JSON receipt path.")
    parser.add_argument("--commit-sha", type=str, default=None, help="Explicit commit SHA (defaults to HEAD).")
    parser.add_argument("--ci-run-id", type=int, default=None, help="GitHub Actions CI run ID.")
    parser.add_argument("--ci-conclusion", type=str, default=None, help="GitHub Actions CI conclusion.")
    parser.add_argument("--ci-head-sha", type=str, default=None, help="GitHub Actions CI head SHA.")
    parser.add_argument("--deep-run-id", type=int, default=None, help="GitHub Actions Deep evidence run ID.")
    parser.add_argument("--deep-conclusion", type=str, default=None, help="GitHub Actions Deep evidence conclusion.")
    parser.add_argument("--deep-head-sha", type=str, default=None, help="GitHub Actions Deep evidence head SHA.")
    parser.add_argument(
        "--require-deep-ci", action="store_true", help="Fail closed unless CI and Deep evidence passed."
    )
    parser.add_argument(
        "--require-clean-worktree", action="store_true", help="Fail closed when the checked-out worktree is dirty."
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
        help="Per-suite subprocess timeout in seconds.",
    )
    args = parser.parse_args(argv)

    head_before = _resolve_head_sha()
    worktree_clean = _is_worktree_clean()
    commit_sha = args.commit_sha or head_before
    manifest_ids, parity_errors = load_manifest_gt96_ids()
    rust_rc, rust_outcomes, rust_timed_out, rust_diag = _run_rust_gt96_suite(args.timeout_seconds)
    python_rc, python_outcomes, python_timed_out, python_diag = _run_python_gt96_suite(args.timeout_seconds)
    head_after = _resolve_head_sha()

    receipt = evaluate_gt96_closure(
        manifest_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha=commit_sha,
        head_sha_before=head_before,
        head_sha_after=head_after,
        worktree_clean=worktree_clean,
        require_clean_worktree=args.require_clean_worktree,
        parity_errors=parity_errors,
        rust_exit_code=rust_rc,
        python_exit_code=python_rc,
        rust_timed_out=rust_timed_out,
        python_timed_out=python_timed_out,
        rust_diagnostic=rust_diag,
        python_diagnostic=python_diag,
        deep_run_id=args.deep_run_id,
        deep_conclusion=args.deep_conclusion,
        deep_head_sha=args.deep_head_sha,
        ci_run_id=args.ci_run_id,
        ci_conclusion=args.ci_conclusion,
        ci_head_sha=args.ci_head_sha,
        require_deep_ci=args.require_deep_ci,
    )
    leaks = lint_receipt_host_paths(receipt)
    if leaks:
        receipt["verified"] = False
        receipt["status"] = "NOT VERIFIED"
        receipt["blockers"].append(f"host_path_leak_detected={len(leaks)}")

    encoded = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    _atomic_write_bytes(args.output, encoded)
    if not receipt["verified"]:
        if rust_diag:
            sys.stderr.write(f"[rust diagnostic]\n{sanitize_value(rust_diag)}\n")
        if python_diag:
            sys.stderr.write(f"[python diagnostic]\n{sanitize_value(python_diag)}\n")
    print(
        json.dumps(
            {
                "status": receipt["status"],
                "verified": receipt["verified"],
                "gt96_verified": receipt["gt96_verified"],
                "gt96_total": receipt["gt96_total"],
                "blockers": receipt["blockers"],
                "receipt_sha256": digest,
                "closing_evidence_id": f"EV-NV-011-{digest[:16].upper()}",
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if receipt["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
