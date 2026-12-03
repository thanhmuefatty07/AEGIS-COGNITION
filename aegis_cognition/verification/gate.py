"""Unified AESE mechanical enforcement gate shared by MCP tools and CLI subcommands."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, datetime
import importlib.util
import math
import os
from pathlib import Path
import sys
from typing import Any, Literal, cast

from .closure_ledger import (
    CoverageClosureLedger,
    NOT_TESTED_HEADER,
    build_closure_ledger_from_session_report,
)
from .dynamic_oracle import (
    build_semantic_boundary_matrix,
    collect_rust_sut_coverage,
    run_delta_mutation_gate,
    run_python_sut_coverage,
    run_red_green_check,
)
from .facade import VerificationFacade, _is_test_scoped_path
from .junit_parity import (
    compare_execution_inventories,
    parse_junit_xml_inventory,
)
from .security_harness import evaluate_security_boundaries
from .store import VerificationStore, default_verification_db_path


_TRUSTED_HARNESS_ROOT = Path(__file__).resolve().parents[2]
_MAX_WORKSPACE_TEXT_BYTES = 4 * 1024 * 1024
_MAX_BASELINE_JUNIT_BYTES = 16 * 1024 * 1024


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _is_redirected_fs_node(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if bool(is_junction()):
                return True
        except OSError:
            return True
    return False


def _resolve_confined_workspace_path(
    root: Path,
    raw_path: str | Path,
    *,
    allow_absolute: bool = False,
) -> Path | None:
    """Resolve a path strictly inside `root`, rejecting traversal, drive-relative paths, and ancestor symlinks/junctions."""

    resolved_root = root.expanduser().resolve()
    raw_text = str(raw_path).strip()
    if not raw_text or "\x00" in raw_text:
        return None
    normalized_text = raw_text.replace("\\", "/")
    candidate_raw = Path(raw_path)
    # Reject Windows drive-relative paths (e.g., `C:relative.py` where drive is set without root).
    if candidate_raw.drive and not candidate_raw.root:
        return None
    if not allow_absolute and (candidate_raw.is_absolute() or normalized_text.startswith("/")):
        return None
    if ".." in candidate_raw.parts or ".." in Path(normalized_text).parts:
        return None
    if candidate_raw.is_absolute():
        norm_root_parts = tuple(os.path.normcase(p) for p in resolved_root.parts)
        norm_cand_parts = tuple(os.path.normcase(p) for p in candidate_raw.parts)
        if len(norm_cand_parts) < len(norm_root_parts) or norm_cand_parts[: len(norm_root_parts)] != norm_root_parts:
            return None
        rel_parts = candidate_raw.parts[len(resolved_root.parts) :]
    else:
        rel_parts = candidate_raw.parts
    if ".." in rel_parts:
        return None
    # Walk every ancestor component inside `resolved_root` and fail closed on any symlink or NTFS junction.
    cursor = resolved_root
    for part in rel_parts:
        cursor = cursor / part
        if _is_redirected_fs_node(cursor):
            return None
    try:
        resolved = cursor.resolve(strict=False)
        resolved.relative_to(resolved_root)
    except OSError, ValueError:
        return None
    return resolved


def _safe_read_workspace_file(root: Path, rel_path: str) -> str | None:
    resolved = _resolve_confined_workspace_path(root, rel_path, allow_absolute=False)
    if resolved is None or not resolved.is_file():
        return None
    try:
        if resolved.stat().st_size > _MAX_WORKSPACE_TEXT_BYTES:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _load_repo_script(_workspace_root: Path, script_name: str, module_name: str) -> Any:
    """Load a trusted AEGIS harness script exclusively from the harness root, never from untrusted workspaces."""

    if not script_name or Path(script_name).name != script_name or not script_name.endswith(".py"):
        raise ValueError(f"invalid harness script name: {script_name!r}")
    trusted_scripts_dir = (_TRUSTED_HARNESS_ROOT / "scripts").resolve()
    if _is_redirected_fs_node(_TRUSTED_HARNESS_ROOT / "scripts"):
        raise RuntimeError("trusted harness scripts directory must not be a symlink or junction")
    script_path = trusted_scripts_dir / script_name
    if _is_redirected_fs_node(script_path):
        raise RuntimeError(f"trusted harness script must not be a symlink or junction: {script_name}")
    resolved_script = script_path.resolve(strict=False)
    if resolved_script.parent != trusted_scripts_dir or not resolved_script.is_file():
        raise FileNotFoundError(f"trusted scripts/{script_name} not found")
    repo_root_str = str(_TRUSTED_HARNESS_ROOT)
    scripts_dir_str = str(trusted_scripts_dir)
    added_paths: list[str] = []
    for candidate_dir in (repo_root_str, scripts_dir_str):
        if candidate_dir not in sys.path:
            sys.path.insert(0, candidate_dir)
            added_paths.append(candidate_dir)
    try:
        spec = importlib.util.spec_from_file_location(module_name, resolved_script)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"unable to load script module from {resolved_script}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for p in added_paths:
            if p in sys.path:
                sys.path.remove(p)


def _load_anti_toy_linter(workspace_root: Path) -> Any:
    return _load_repo_script(workspace_root, "anti_toy_benchmark_lint.py", "aegis_anti_toy_benchmark_lint")


def _load_benchmark_gate_script(workspace_root: Path) -> Any:
    return _load_repo_script(workspace_root, "benchmark_gate.py", "aegis_benchmark_gate_v3_script")


def _load_affected_closure_script(workspace_root: Path) -> Any:
    return _load_repo_script(workspace_root, "aese_affected_closure.py", "aegis_aese_affected_closure_script")


def check_security_boundaries(
    workspace_root: Path | str,
    changed_files: Sequence[str],
    *,
    test_files: Sequence[str] = (),
    check_cargo_config: bool = True,
    run_adversarial_corpus: bool = True,
    run_canary_leak_guard: bool = True,
    telemetry_surfaces: Mapping[str, object] | None = None,
    canary_secret: str | None = None,
) -> dict[str, object]:
    """Classify touched security boundaries, run offline adversarial corpus & canary leak guard."""

    return evaluate_security_boundaries(
        workspace_root,
        changed_files,
        test_files=test_files,
        check_cargo_config=check_cargo_config,
        run_adversarial_corpus=run_adversarial_corpus,
        run_canary_leak_guard=run_canary_leak_guard,
        telemetry_surfaces=telemetry_surfaces,
        canary_secret=canary_secret,
    )


def plan_verification_obligations(
    workspace_root: Path | str,
    *,
    task_description: str,
    expected_behavior: str,
    changed_files: Sequence[str] = (),
    test_files: Sequence[str] = (),
    enforcement_mode: Literal["SHADOW", "ENFORCED"] = "ENFORCED",
    db_path: Path | str | None = None,
) -> dict[str, object]:
    """Create a durable verification session and compute semantic + security obligations."""

    root = Path(workspace_root).expanduser().resolve()
    resolved_db = Path(db_path) if db_path is not None else default_verification_db_path(root)
    facade = VerificationFacade(db_path=resolved_db, enforcement_mode=enforcement_mode)
    profile = facade.inspect_project(root)
    requirements = facade.create_contract(
        task_description,
        expected_behavior=expected_behavior,
        source_revision=profile.source_revision,
        policy_hash=profile.policy_hash,
    )
    session = facade.start_session(profile, requirements)
    facade.get_agent_packet(session.session_id)
    change_decision: dict[str, object] | None = None
    if changed_files:
        change_decision = facade.observe_change(
            session.session_id,
            tuple(changed_files),
            source_revision=profile.source_revision,
        )

    sut_sources: dict[str, str] = {}
    test_sources: dict[str, str] = {}
    for rel in changed_files:
        src = _safe_read_workspace_file(root, rel)
        if src is None:
            continue
        if _is_test_scoped_path(rel):
            test_sources[rel.replace("\\", "/")] = src
        else:
            sut_sources[rel.replace("\\", "/")] = src
    for trel in test_files:
        src = _safe_read_workspace_file(root, trel)
        if src is not None:
            test_sources[trel.replace("\\", "/")] = src

    semantic_matrix = build_semantic_boundary_matrix(sut_sources, test_sources)
    security_check = check_security_boundaries(
        root,
        changed_files,
        test_files=test_files,
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )

    ast_closure_info: dict[str, object] | None = None
    merged_hints: list[str] = (
        list(cast(tuple[str, ...], change_decision.get("candidate_test_hints", ()))) if change_decision else []
    )
    if changed_files:
        try:
            closure_mod = _load_affected_closure_script(root)
            ast_closure_info = cast(
                dict[str, object],
                closure_mod.ast_affected_tests_for_paths(tuple(changed_files), root=root),
            )
            for test_path in cast(Sequence[object], ast_closure_info.get("affected_test_paths", ())):
                tp = str(test_path)
                if tp and tp not in merged_hints:
                    merged_hints.append(tp)
        except Exception as exc:
            ast_closure_info = {
                "schema": "aese-ast-affected-closure-v2",
                "changed_paths": list(changed_files),
                "plan_widened": True,
                "closure_status": "WIDENED_FAIL_CLOSED",
                "widening_reasons": [f"AST_CLOSURE_ERROR:{type(exc).__name__}"],
                "path_states": {p.replace("\\", "/"): "UNKNOWN" for p in changed_files},
                "affected_test_paths": [],
                "traversed_edge_count": 0,
            }

    return {
        "session_id": session.session_id,
        "db_path": str(resolved_db),
        "enforcement_mode": enforcement_mode,
        "source_revision": profile.source_revision,
        "plan_hash": session.plan_hash,
        "requirements": [req.as_dict() for req in requirements],
        "candidate_test_hints": merged_hints[:24],
        "ast_closure": ast_closure_info,
        "semantic_matrix": semantic_matrix.as_dict(),
        "security_boundaries": security_check,
    }


def verify_change_gate(
    workspace_root: Path | str,
    *,
    changed_files: Sequence[str],
    test_targets: Sequence[str],
    changed_lines: Mapping[str, Sequence[int]] | None = None,
    session_id: str | None = None,
    task_description: str = "verify changed code behavior",
    expected_behavior: str = "tests execute changed SUT lines, kill delta mutants, and pass with zero skips",
    run_mutation_gate: bool = True,
    run_red_green: bool = False,
    base_ref: str = "HEAD",
    baseline_junit_xml: str | Path | None = None,
    run_rust_coverage: bool = False,
    cargo_args: Sequence[str] = (),
    max_mutants: int = 12,
    timeout_seconds: float = 60.0,
    enforcement_mode: Literal["SHADOW", "ENFORCED"] = "ENFORCED",
    db_path: Path | str | None = None,
    python_executable: str = sys.executable,
) -> dict[str, object]:
    """Execute the full mechanical Phase P1 verification gate and persist receipts/bindings/proofs."""

    root = Path(workspace_root).expanduser().resolve()
    resolved_db = Path(db_path) if db_path is not None else default_verification_db_path(root)
    facade = VerificationFacade(db_path=resolved_db, enforcement_mode=enforcement_mode)
    profile = facade.inspect_project(root)

    if session_id is None:
        requirements = facade.create_contract(
            task_description,
            expected_behavior=expected_behavior,
            source_revision=profile.source_revision,
            policy_hash=profile.policy_hash,
        )
        session = facade.start_session(profile, requirements)
        active_session_id = session.session_id
        facade.get_agent_packet(active_session_id)
    else:
        active_session_id = session_id

    if changed_files:
        facade.observe_change(
            active_session_id,
            tuple(changed_files),
            source_revision=profile.source_revision,
        )
    run_info = facade.request_deep_run(active_session_id, reason="aese_verify_change_gate")
    run_id = str(run_info["run_id"])
    report_before = facade.read_report(active_session_id)
    req_ids = tuple(cast(list[str], cast(dict[str, object], report_before["session"])["requirement_ids"]))

    # Partition changed SUT files into Python vs Rust maps.
    py_sut_map: dict[str, Sequence[int]] = {}
    rs_sut_map: dict[str, Sequence[int]] = {}
    raw_line_map = changed_lines or {}
    for rel in changed_files:
        clean = rel.replace("\\", "/").strip()
        if _is_test_scoped_path(clean):
            continue
        lines = raw_line_map.get(clean, raw_line_map.get(rel, ()))
        if clean.casefold().endswith(".py"):
            py_sut_map[clean] = tuple(int(x) for x in lines)
        elif clean.casefold().endswith(".rs"):
            rs_sut_map[clean] = tuple(int(x) for x in lines)

    rust_only_change = bool(rs_sut_map and not py_sut_map)
    effective_run_rust_cov = run_rust_coverage or bool(rs_sut_map)
    started_at = _utc_now()
    sut_cov = (
        collect_rust_sut_coverage(
            root,
            rs_sut_map,
            cargo_args=cargo_args,
            timeout_seconds=timeout_seconds,
        )
        if rust_only_change and not test_targets
        else run_python_sut_coverage(
            root,
            py_sut_map,
            test_targets,
            python_executable=python_executable,
            timeout_seconds=timeout_seconds,
        )
    )
    finished_at = _utc_now()

    receipt_status = "PASS"
    if "SKIP_DISALLOWED" in sut_cov.error_codes:
        receipt_status = "INCOMPLETE_SKIPPED"
    elif "ZERO_TESTS" in sut_cov.error_codes:
        receipt_status = "ZERO_TESTS"
    elif "TIMEOUT" in sut_cov.error_codes:
        receipt_status = "TIMEOUT"
    elif "MALFORMED_RESULT" in sut_cov.error_codes:
        receipt_status = "MALFORMED"
    elif sut_cov.tests_failed > 0 or (sut_cov.exit_code is not None and sut_cov.exit_code != 0):
        receipt_status = "FAIL"
    elif any(c.startswith("CAPABILITY_MISSING:") for c in sut_cov.error_codes):
        receipt_status = "ERROR"

    is_rust_primary = rust_only_change and not test_targets
    exec_payload: dict[str, object] = {
        "source_revision": profile.source_revision,
        "command_id": "aese-verify-gate",
        "adapter": "rust-cargo" if is_rust_primary else "python-pytest",
        "framework": "cargo" if is_rust_primary else "pytest",
        "toolchain": "cargo-llvm-cov" if is_rust_primary else sys.version.split()[0],
        "platform": sys.platform,
        "executable": "cargo" if is_rust_primary else python_executable,
        "argv": ("llvm-cov", "--json", *cargo_args) if is_rust_primary else ("-m", "pytest", "--", *test_targets),
        "working_directory": str(root),
        "environment_fingerprint": {} if is_rust_primary else {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        "timeout_seconds": float(timeout_seconds),
        "cancellation_requested": False,
        "exit_code": sut_cov.exit_code,
        "exit_semantics": "TIMEOUT" if receipt_status == "TIMEOUT" else "PROCESS_EXIT",
        "status": receipt_status,
        "failure_class": sut_cov.error_codes[0] if sut_cov.error_codes else None,
        "discovered": sut_cov.tests_discovered,
        "passed": sut_cov.tests_passed,
        "failed": sut_cov.tests_failed,
        "skipped": sut_cov.tests_skipped,
        "filtered": 0,
        "ignored": 0,
        "started_at": started_at,
        "finished_at": finished_at,
    }
    facade.record_execution_result(active_session_id, run_id, exec_payload)
    receipt_id = facade.latest_receipt_id(active_session_id, run_id=run_id)
    assert receipt_id is not None

    proof_ids: list[str] = []
    all_errors: list[str] = list(sut_cov.error_codes)

    cov_proof = facade.record_dynamic_proof(
        active_session_id,
        receipt_id,
        proof_kind="SUT_COVERAGE",
        observer_boundary=sut_cov.observer_boundary,
        passed=sut_cov.passed,
        evidence_summary=sut_cov.as_dict(),
        requirement_ids=req_ids,
        error_codes=sut_cov.error_codes,
    )
    proof_ids.append(cov_proof.proof_id)

    rust_cov_dict: dict[str, object] | None = sut_cov.as_dict() if is_rust_primary else None
    rust_cov_passed = True
    if effective_run_rust_cov and rs_sut_map and not is_rust_primary:
        rs_cov = collect_rust_sut_coverage(
            root,
            rs_sut_map,
            cargo_args=cargo_args,
            timeout_seconds=timeout_seconds,
        )
        rust_cov_dict = rs_cov.as_dict()
        rust_cov_passed = rs_cov.passed
        rs_errors = tuple(rs_cov.error_codes) or (() if rs_cov.passed else ("RUST_SUT_COVERAGE_FAILED",))
        rs_proof = facade.record_dynamic_proof(
            active_session_id,
            receipt_id,
            proof_kind="SUT_COVERAGE",
            observer_boundary=rs_cov.observer_boundary,
            passed=rs_cov.passed,
            evidence_summary=rust_cov_dict,
            requirement_ids=req_ids,
            error_codes=rs_errors,
        )
        proof_ids.append(rs_proof.proof_id)
        for code in rs_errors:
            if code not in all_errors:
                all_errors.append(code)

    junit_parity_dict: dict[str, object] | None = None
    if baseline_junit_xml is not None:
        is_inline_xml = isinstance(baseline_junit_xml, str) and baseline_junit_xml.lstrip().startswith("<")
        confined_base_path: Path | None = None
        if not is_inline_xml:
            confined_base_path = _resolve_confined_workspace_path(root, baseline_junit_xml, allow_absolute=True)
            if confined_base_path is None or not confined_base_path.is_file():
                parity_err = "PATH_ESCAPE_REJECTED" if confined_base_path is None else "BASELINE_JUNIT_MISSING"
                junit_parity_dict = {"ok": False, "error_codes": [parity_err]}
                parity_proof = facade.record_dynamic_proof(
                    active_session_id,
                    receipt_id,
                    proof_kind="JUNIT_PARITY",
                    observer_boundary="STATIC_AND_HOST_REPORT",
                    passed=False,
                    evidence_summary=junit_parity_dict,
                    requirement_ids=req_ids,
                    error_codes=(parity_err,),
                )
                proof_ids.append(parity_proof.proof_id)
                if parity_err not in all_errors:
                    all_errors.append(parity_err)
            else:
                try:
                    if confined_base_path.stat().st_size > _MAX_BASELINE_JUNIT_BYTES:
                        junit_parity_dict = {"ok": False, "error_codes": ["BASELINE_JUNIT_TOO_LARGE"]}
                        parity_proof = facade.record_dynamic_proof(
                            active_session_id,
                            receipt_id,
                            proof_kind="JUNIT_PARITY",
                            observer_boundary="STATIC_AND_HOST_REPORT",
                            passed=False,
                            evidence_summary=junit_parity_dict,
                            requirement_ids=req_ids,
                            error_codes=("BASELINE_JUNIT_TOO_LARGE",),
                        )
                        proof_ids.append(parity_proof.proof_id)
                        if "BASELINE_JUNIT_TOO_LARGE" not in all_errors:
                            all_errors.append("BASELINE_JUNIT_TOO_LARGE")
                        confined_base_path = None
                except OSError:
                    junit_parity_dict = {"ok": False, "error_codes": ["BASELINE_JUNIT_MISSING"]}
                    confined_base_path = None
                    if "BASELINE_JUNIT_MISSING" not in all_errors:
                        all_errors.append("BASELINE_JUNIT_MISSING")
        if junit_parity_dict is None:
            if sut_cov.junit_xml is None:
                if "MALFORMED_RESULT" not in all_errors:
                    all_errors.append("MALFORMED_RESULT")
                junit_parity_dict = {"ok": False, "error_codes": ["MALFORMED_RESULT"]}
            else:
                base_src: str | Path = (
                    cast(str, baseline_junit_xml) if is_inline_xml else cast(Path, confined_base_path)
                )
                base_inv = parse_junit_xml_inventory(base_src)
                cand_inv = parse_junit_xml_inventory(sut_cov.junit_xml)
                parity = compare_execution_inventories(base_inv, cand_inv, allow_skips=False)
                junit_parity_dict = parity.as_dict()
                parity_proof = facade.record_dynamic_proof(
                    active_session_id,
                    receipt_id,
                    proof_kind="JUNIT_PARITY",
                    observer_boundary="STATIC_AND_HOST_REPORT",
                    passed=parity.ok,
                    evidence_summary=junit_parity_dict,
                    requirement_ids=req_ids,
                    error_codes=parity.error_codes,
                )
                proof_ids.append(parity_proof.proof_id)
                for code in parity.error_codes:
                    if code not in all_errors:
                        all_errors.append(code)

    mutation_dict: dict[str, object] | None = None
    combined_sut_map: dict[str, Sequence[int]] = {**py_sut_map, **rs_sut_map}
    if run_mutation_gate and combined_sut_map and sut_cov.passed:
        mut_report = run_delta_mutation_gate(
            root,
            combined_sut_map,
            test_targets,
            max_mutants=max_mutants,
            timeout_seconds=timeout_seconds,
            python_executable=python_executable,
            cargo_args=cargo_args,
        )
        mutation_dict = mut_report.as_dict()
        mut_proof = facade.record_dynamic_proof(
            active_session_id,
            receipt_id,
            proof_kind="MUTATION_SENSITIVITY",
            observer_boundary=mut_report.observer_boundary,
            passed=mut_report.passed,
            evidence_summary=mutation_dict,
            requirement_ids=req_ids,
            error_codes=mut_report.error_codes,
        )
        proof_ids.append(mut_proof.proof_id)
        for code in mut_report.error_codes:
            if code not in all_errors:
                all_errors.append(code)

    red_green_dict: dict[str, object] | None = None
    if run_red_green:
        rg_report = run_red_green_check(
            root,
            test_targets,
            base_ref=base_ref,
            candidate_sut_files=tuple(combined_sut_map.keys()),
            timeout_seconds=timeout_seconds,
            python_executable=python_executable,
        )
        red_green_dict = rg_report.as_dict()
        rg_proof = facade.record_dynamic_proof(
            active_session_id,
            receipt_id,
            proof_kind="RED_GREEN",
            observer_boundary=rg_report.observer_boundary,
            passed=rg_report.passed,
            evidence_summary=red_green_dict,
            requirement_ids=req_ids,
            error_codes=rg_report.error_codes,
        )
        proof_ids.append(rg_proof.proof_id)
        for code in rg_report.error_codes:
            if code not in all_errors:
                all_errors.append(code)

    sut_sources = {rel: src for rel in combined_sut_map if (src := _safe_read_workspace_file(root, rel)) is not None}
    test_sources = {
        t.split("::", 1)[0]: src
        for t in test_targets
        if (src := _safe_read_workspace_file(root, t.split("::", 1)[0])) is not None
    }
    semantic_matrix = build_semantic_boundary_matrix(sut_sources, test_sources)
    test_file_paths = tuple(dict.fromkeys(t.split("::", 1)[0] for t in test_targets))
    security_boundary_report = check_security_boundaries(
        root,
        changed_files,
        test_files=test_file_paths,
        check_cargo_config=bool(rs_sut_map) or any(".cargo" in p.replace("\\", "/") for p in changed_files),
        run_adversarial_corpus=True,
        run_canary_leak_guard=True,
        telemetry_surfaces={
            "sut_coverage": sut_cov.as_dict(),
            "exec_payload": exec_payload,
        },
    )
    sec_obligations = cast(list[dict[str, object]], security_boundary_report.get("obligations", []))
    if bool(security_boundary_report.get("security_sensitive", False)) or not bool(
        security_boundary_report.get("ok", True)
    ):
        sec_errors = tuple(str(c) for c in cast(Sequence[object], security_boundary_report.get("error_codes", ())))
        sec_proof = facade.record_dynamic_proof(
            active_session_id,
            receipt_id,
            proof_kind="SECURITY_BOUNDARY",
            observer_boundary="STATIC_AND_HOST_REPORT",
            passed=bool(security_boundary_report.get("ok", False)),
            evidence_summary=security_boundary_report,
            requirement_ids=req_ids,
            error_codes=sec_errors,
        )
        proof_ids.append(sec_proof.proof_id)
        for code in sec_errors:
            if code not in all_errors:
                all_errors.append(code)

    # Only bind COVERED semantic and security obligations to the passing receipt; never falsely bind UNCOVERED partitions.
    obligation_ids = tuple(
        dict.fromkeys(
            [
                *(o.obligation_id for o in semantic_matrix.obligations if o.applicable and o.status == "COVERED"),
                *(
                    str(ob["obligation_id"])
                    for ob in sec_obligations
                    if str(ob.get("status", "")).upper() == "COVERED" and ob.get("obligation_id")
                ),
            ]
        )
    )

    binding = facade.bind_receipt_obligations(
        active_session_id,
        receipt_id,
        requirement_ids=req_ids,
        obligation_ids=obligation_ids,
        dynamic_proof_ids=proof_ids,
    )
    final_report = facade.read_report(active_session_id)
    assessment = cast(dict[str, object], final_report["assessment"])
    for code in cast(list[str], assessment.get("error_codes", [])):
        if code not in all_errors:
            all_errors.append(code)

    ok = (
        not all_errors
        and sut_cov.passed
        and rust_cov_passed
        and (
            bool(assessment.get("final_assurance", False))
            if enforcement_mode == "ENFORCED"
            else all(
                v == "PROVISIONAL_PASS" for v in cast(dict[str, str], assessment.get("requirement_status", {})).values()
            )
        )
    )
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "enforcement_mode": enforcement_mode,
        "session_id": active_session_id,
        "db_path": str(resolved_db),
        "run_id": run_id,
        "receipt_id": receipt_id,
        "binding_id": binding.binding_id,
        "proof_ids": proof_ids,
        "observer_boundary": sut_cov.observer_boundary,
        "error_codes": all_errors,
        "assessment": assessment,
        "sut_coverage": sut_cov.as_dict(),
        "rust_coverage": rust_cov_dict,
        "junit_parity": junit_parity_dict,
        "mutation_report": mutation_dict,
        "red_green_report": red_green_dict,
        "semantic_matrix": semantic_matrix.as_dict(),
        "security_boundaries": security_boundary_report,
    }


def evaluate_closure_status(
    session_id: str,
    *,
    workspace_root: Path | str | None = None,
    db_path: Path | str | None = None,
    require_enforced: bool = True,
    extra_obligations: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    """Verify durable ledger integrity and hard coverage-closure state machine for a session."""

    resolved_db = Path(db_path) if db_path is not None else default_verification_db_path(workspace_root)
    if not resolved_db.is_file():
        empty_ledger = CoverageClosureLedger(session_id=session_id, source_revision="UNKNOWN").register_item(
            "verification_store_missing",
            surface="verification_store",
            obligation_kind="LEDGER_STORE",
            reason="verification SQLite store file is missing",
        )
        empty_ledger = empty_ledger.transition(
            "verification_store_missing",
            "UNSCORED",
            unresolved=("verification_store_missing",),
            oracle_collapsed=True,
            reason="verification store missing; closure cannot be scored",
        )
        return {
            "closed": False,
            "status": "CLOSURE_INCOMPLETE",
            "session_id": session_id,
            "ledger_chain_valid": False,
            "unclosed_obligations": ["verification_store_missing"],
            "unclosed_item_ids": [item.item_id for item in empty_ledger.not_tested_items()],
            "closure_ledger": empty_ledger.as_dict(),
            "not_tested_report": empty_ledger.render_not_tested_report(),
            "error_codes": ["CLOSURE_INCOMPLETE"],
        }
    store = VerificationStore(resolved_db)
    chain = store.verify_ledger_chain()
    mode: Literal["SHADOW", "ENFORCED"] = "ENFORCED" if require_enforced else "SHADOW"
    facade = VerificationFacade(store=store, enforcement_mode=mode)
    report = facade.read_report(session_id)
    assessment = cast(dict[str, object], report["assessment"])
    req_status = cast(dict[str, str], assessment.get("requirement_status", {}))
    target_status = "PASS" if require_enforced else "PROVISIONAL_PASS"
    unclosed = [rid for rid, st in req_status.items() if st != target_status]
    merged_extra_obligations: list[Mapping[str, object]] = list(extra_obligations)
    seen_ob_ids: set[str] = {
        str(ob.get("obligation_id", "")).strip() for ob in merged_extra_obligations if ob.get("obligation_id")
    }
    for raw_proof in reversed(tuple(cast(Sequence[object], report.get("dynamic_proofs", ())))):
        if not isinstance(raw_proof, Mapping):
            continue
        pmap = cast(Mapping[str, object], raw_proof)
        if str(pmap.get("proof_kind", "")) != "SECURITY_BOUNDARY":
            continue
        summary = pmap.get("evidence_summary")
        if not isinstance(summary, Mapping):
            continue
        raw_sec_obs = cast(Mapping[str, object], summary).get("obligations", ())
        if not isinstance(raw_sec_obs, Sequence) or isinstance(raw_sec_obs, (str, bytes)):
            continue
        for raw_ob in cast(Sequence[object], raw_sec_obs):
            if not isinstance(raw_ob, Mapping):
                continue
            ob_map = cast(Mapping[str, object], raw_ob)
            ob_id = str(ob_map.get("obligation_id", "")).strip()
            if ob_id and ob_id not in seen_ob_ids:
                seen_ob_ids.add(ob_id)
                merged_extra_obligations.append(ob_map)
    closure_ledger = build_closure_ledger_from_session_report(
        report,
        ledger_chain_valid=chain.valid,
        require_enforced=require_enforced,
        extra_obligations=merged_extra_obligations,
    )
    not_tested_report = closure_ledger.render_not_tested_report()
    unclosed_item_ids = [item.item_id for item in closure_ledger.not_tested_items()]
    error_codes: list[str] = list(cast(list[str], assessment.get("error_codes", [])))
    if not chain.valid:
        error_codes.append("LEDGER_CHAIN_TAMPERED")
    if not closure_ledger.can_close() and "CLOSURE_INCOMPLETE" not in error_codes:
        error_codes.append("CLOSURE_INCOMPLETE")
    if (unclosed or not chain.valid or error_codes) and "CLOSURE_INCOMPLETE" not in error_codes:
        error_codes.append("CLOSURE_INCOMPLETE")
    closed = not error_codes and not unclosed and chain.valid and closure_ledger.can_close()
    return {
        "closed": closed,
        "status": "CLOSED" if closed else "CLOSURE_INCOMPLETE",
        "session_id": session_id,
        "enforcement_mode": mode,
        "ledger_chain": chain.as_dict(),
        "ledger_chain_valid": chain.valid,
        "requirement_status": req_status,
        "unclosed_obligations": unclosed,
        "unclosed_item_ids": unclosed_item_ids,
        "final_assurance": bool(assessment.get("final_assurance", False)),
        "closure_ledger": closure_ledger.as_dict(),
        "not_tested_report": not_tested_report,
        "not_tested_header": NOT_TESTED_HEADER,
        "error_codes": list(dict.fromkeys(error_codes)),
        "assessment": assessment,
    }


def _execute_v3_canary_self_test() -> dict[str, object]:
    """Execute a live N -> 2N SUT canary + corrupted-output negative control against the V3 benchmark engine."""

    from ..benchmark import run_sut_canary_check

    def _sut(payload: object) -> int:
        if isinstance(payload, tuple):
            pair = cast(tuple[object, ...], payload)
            tag = str(pair[0]) if len(pair) >= 1 else ""
            scale = pair[1] if len(pair) >= 2 and type(pair[1]) is int else 1
        else:
            tag, scale = str(payload), 1
        seed = sum(ord(ch) for ch in tag) & 0xFFFF
        acc = seed
        # CPU work scales linearly with `scale` (N -> 2N), deterministic and input-sensitive.
        steps = max(1, scale) * 4_000
        for i in range(steps):
            acc = (acc * 1_103_515_245 + 12_345 + i + seed) & 0x7FFF_FFFF
        return acc

    def _validator(payload: object, output: object, _digest: str) -> bool:
        return type(output) is int and output == _sut(payload)

    canary = run_sut_canary_check(
        sut_fn=_sut,
        payload_n=("canary-scale", 1),
        payload_2n=("canary-scale", 2),
        fresh_payloads=(("canary-self-alpha", 1), ("canary-self-beta", 1)),
        validator_fn=_validator,
        iterations=12,
        min_scaling_ratio=1.15,
    )
    return canary.as_dict()


def run_benchmark_gate(
    workspace_root: Path | str,
    *,
    target_paths: Sequence[str] | None = None,
    validator_exit_code: int | None = None,
    canary_ratio: float | None = None,
    output_digests: Sequence[str] | None = None,
    v3_evidence_path: str | Path | None = None,
    v3_evidence: Mapping[str, object] | None = None,
    require_v3_evidence: bool = False,
    run_canary_self_test: bool = False,
) -> dict[str, object]:
    """Run anti-toy benchmark linting plus Benchmark Protocol V3 paired/validator/SUT-canary gates."""

    root = Path(workspace_root).expanduser().resolve()
    linter = _load_anti_toy_linter(root)
    confined_targets: list[str] | None = None
    escaped_target_findings: list[dict[str, object]] = []
    if target_paths is not None:
        confined_targets = []
        for raw_target in target_paths:
            resolved_target = _resolve_confined_workspace_path(root, raw_target, allow_absolute=True)
            if resolved_target is None:
                escaped_target_findings.append(
                    {
                        "file": str(raw_target),
                        "line": 1,
                        "rule_id": "BENCH_TARGET_PATH_ESCAPE",
                        "message": "target_paths entry escapes workspace_root or traverses a symlink/junction",
                    }
                )
            else:
                confined_targets.append(str(resolved_target.relative_to(root).as_posix()))
    lint_report = linter.run_lint(root, target_paths=confined_targets)
    findings = [*escaped_target_findings, *(asdict(f) for f in lint_report.findings)]
    error_codes: list[str] = []
    for item in findings:
        rid = str(item["rule_id"])
        if rid not in error_codes:
            error_codes.append(rid)

    if validator_exit_code is not None and int(validator_exit_code) != 0:
        error_codes.append("BENCH_VALIDATOR_FAILED")
    if canary_ratio is not None:
        ratio_val = float(canary_ratio)
        if not math.isfinite(ratio_val) or ratio_val < 1.15:
            error_codes.append("BENCH_CANARY_INSENSITIVE")
    if output_digests is not None:
        cleaned_digests = [str(d).strip() for d in output_digests]
        if any(not d for d in cleaned_digests):
            error_codes.append("BENCH_VALIDATOR_FAILED")
        if len(cleaned_digests) >= 2 and len(set(cleaned_digests)) <= 1:
            error_codes.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")

    v3_gate_result: dict[str, object] | None = None
    v3_enforced_passed = False
    unverified_gates: list[str] = ["v3_paired_evidence", "in_loop_output_validator", "sut_canary_check"]
    if require_v3_evidence or v3_evidence_path is not None or v3_evidence is not None:
        bg_script = _load_benchmark_gate_script(root)
        v3_gate_result = cast(
            dict[str, object],
            bg_script.evaluate_v3_benchmark_gate(
                root,
                v3_evidence_path=v3_evidence_path,
                v3_evidence=v3_evidence,
                target_paths=target_paths,
                run_lint=False,
            ),
        )
        v3_enforced_passed = bool(v3_gate_result.get("v3_enforced_passed", False)) and not findings
        unverified_gates = [str(u) for u in cast(Sequence[object], v3_gate_result.get("unverified_gates", ()))]
        for code in cast(Sequence[object], v3_gate_result.get("error_codes", ())):
            sc = str(code)
            if sc not in error_codes:
                error_codes.append(sc)

    canary_self_test_result: dict[str, object] | None = None
    if run_canary_self_test:
        canary_self_test_result = _execute_v3_canary_self_test()
        if canary_self_test_result.get("passed") is not True:
            for code in cast(
                Sequence[object], canary_self_test_result.get("error_codes", ("BENCH_CANARY_INSENSITIVE",))
            ):
                sc = str(code)
                if sc not in error_codes:
                    error_codes.append(sc)

    dedup_errors = list(dict.fromkeys(error_codes))
    ok = not dedup_errors
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "schema": str(lint_report.schema),
        "rust_engine": str(lint_report.rust_engine),
        "rust_files_checked": int(lint_report.rust_files_checked),
        "python_files_checked": int(lint_report.python_files_checked),
        "finding_count": len(findings),
        "findings": findings,
        "v3_enforced_passed": v3_enforced_passed,
        "unverified_gates": unverified_gates,
        "v3_gate": v3_gate_result,
        "canary_self_test": canary_self_test_result,
        "error_codes": dedup_errors,
    }


__all__ = [
    "check_security_boundaries",
    "evaluate_closure_status",
    "plan_verification_obligations",
    "run_benchmark_gate",
    "verify_change_gate",
]
