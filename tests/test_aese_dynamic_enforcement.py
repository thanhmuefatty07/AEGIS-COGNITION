"""Phase P1 behavioral & adversarial enforcement suite for AESE.

Verifies every Phase P1 mechanical invariant with real execution boundaries:
1. Durable SQLite WAL store (pragmas, cross-process reload, advisory locking, append-only hash-chain & tamper detection)
   + companion contracts (`ObligationReceiptBinding`, `DynamicProofRecord`) preserving `ExecutionReceipt` v1 schema
   + truthful `receipt_obligation_binding_missing` resolution (`SHADOW` -> `PROVISIONAL_PASS`, `ENFORCED` -> `PASS`).
2. Pipe-bound Python 3.14 `sys.monitoring` Executed-SUT Provenance & Anti-Self-Mock
   (`SUT_NOT_EXECUTED`, `MOCK_OVERRIDES_SUT`, `COVERAGE_MONITOR_TAMPERED`, `SKIP_DISALLOWED`, zero workspace cov files,
   honest `observer_boundary`, plus Rust `CAPABILITY_MISSING:cargo-llvm-cov` fail-closed behavior).
3. Python & Rust delta-scoped AST mutation + Red-Green sensitivity in isolated `DisposableWorktree` via `ProcessExecutionCell`
   (`ORACLE_MUTANT_SURVIVED` with mutant diff, behavioral-only kills, reviewed `equivalent_mutant`, `RED_GREEN_NOT_OBSERVED`).
4. Semantic Boundary Partition Obligation Matrix.
5. JUnit XML & Cargo multiset + assertion-count parity (`JUNIT_INVENTORY_REGRESSION`, `SKIP_DISALLOWED`, deletion manifest).
6. 5 MCP Enforcement tools (`aese_plan_obligations`, `aese_verify_change`, `aese_benchmark_gate`, `aese_closure_status`,
   `aese_security_boundary_check`) and 2 CLI gates (`aegis verify gate`, `aegis bench gate`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest

from aegis_cognition.cli import main as cli_main
from aegis_cognition.mcp_server import AegisMcpServer
from aegis_cognition.verification import (
    ContractValidationError,
    DeletionManifestEntry,
    DynamicProofRecord,
    ExecutionReceipt,
    ObligationReceiptBinding,
    VerificationFacade,
    VerificationStore,
    build_semantic_boundary_matrix,
    collect_rust_sut_coverage,
    compare_execution_inventories,
    generate_python_delta_mutants,
    generate_rust_delta_mutants,
    parse_cargo_summary_inventory,
    parse_junit_xml_inventory,
    run_delta_mutation_gate,
    run_python_sut_coverage,
    run_red_green_check,
)


def _passing_result(source_revision: str, root: Path, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "source_revision": source_revision,
        "command_id": "cmd-p1",
        "adapter": "python-pytest",
        "framework": "pytest",
        "toolchain": "3.14",
        "platform": "test-host",
        "executable": sys.executable,
        "argv": ("-m", "pytest", "-q", "tests/test_sut.py"),
        "working_directory": str(root),
        "environment_fingerprint": {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        "timeout_seconds": 15.0,
        "cancellation_requested": False,
        "exit_code": 0,
        "exit_semantics": "PROCESS_EXIT",
        "status": "PASS",
        "discovered": 2,
        "passed": 2,
        "failed": 0,
        "skipped": 0,
        "filtered": 0,
        "ignored": 0,
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:00:01+00:00",
    }
    payload.update(overrides)
    return payload


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "aese@test.local"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "AESE Test"], cwd=str(repo), check=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=str(repo), check=True)


# ── 1. Durable SQLite WAL Store + Companion Contracts + Facade Bindings ─────


def test_execution_receipt_v1_exact_schema_preserved_and_companion_contracts_validate() -> None:
    expected_v1_keys = {
        "schema_version",
        "session_id",
        "source_revision",
        "contract_hash",
        "plan_hash",
        "policy_hash",
        "attempt",
        "generation",
        "status",
        "error_code",
        "error_codes",
        "run_id",
        "adapter",
        "framework",
        "toolchain",
        "platform",
        "executable",
        "argv",
        "working_directory",
        "environment_fingerprint",
        "resource_class",
        "timeout_seconds",
        "cancellation_requested",
        "exit_code",
        "exit_semantics",
        "discovered",
        "passed",
        "failed",
        "skipped",
        "filtered",
        "ignored",
        "artifact_ids",
        "stdout_reference",
        "stderr_reference",
        "started_at",
        "finished_at",
    }
    assert {f.name for f in fields(ExecutionReceipt)} == expected_v1_keys

    binding = ObligationReceiptBinding(
        session_id="sess-1",
        source_revision="rev-1",
        policy_hash="pol-1",
        binding_id="bind-1",
        run_id="run-1",
        receipt_id="rcpt-1",
        receipt_contract_hash="a" * 64,
        requirement_ids=("REQ-1",),
        obligation_ids=("SEM-ZERO_NULL_EMPTY_EXTREMA",),
        dynamic_proof_ids=("proof-1",),
        enforcement_mode="ENFORCED",
        status="BOUND",
    )
    restored = ObligationReceiptBinding.from_dict(binding.as_dict())
    assert restored == binding

    with pytest.raises(ContractValidationError, match="hash mismatch"):
        ObligationReceiptBinding.from_dict({**binding.as_dict(), "status": "REVOKED"})

    bad_proof = DynamicProofRecord(
        session_id="sess-1",
        source_revision="rev-1",
        policy_hash="pol-1",
        proof_id="proof-1",
        run_id="run-1",
        receipt_id="rcpt-1",
        proof_kind="SUT_COVERAGE",
        observer_boundary="SAME_PROCESS_PIPE_MONITOR",
        passed=True,
        summary_digest="b" * 64,
        evidence_summary={"changed_sut_lines_hit": 0},
        requirement_ids=("REQ-1",),
        status="PASSED",
        error_codes=("SUT_NOT_EXECUTED",),
    )
    with pytest.raises(ContractValidationError, match="zero error_codes"):
        bad_proof.validate()


def test_sqlite_wal_store_durability_cross_process_reload_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / ".local" / "state" / "aese_verification.db"
    store = VerificationStore(db_path)
    pragmas = store.pragma_state()
    assert str(pragmas["journal_mode"]).casefold() == "wal"
    assert pragmas["synchronous"] == 2  # FULL
    assert pragmas["foreign_keys"] == 1
    assert int(cast(int, pragmas["busy_timeout"])) >= 10_000

    facade = VerificationFacade(store=store, enforcement_mode="ENFORCED")
    profile = facade.inspect_project(tmp_path)
    reqs = facade.create_contract(
        "persist verification receipts durably",
        expected_behavior="receipts and bindings survive reload with valid hash chain",
        source_revision=profile.source_revision,
        policy_hash="policy-wal",
    )
    session = facade.start_session(profile, reqs)
    run = facade.request_deep_run(session.session_id)
    run_id = str(run["run_id"])
    facade.record_execution_result(session.session_id, run_id, _passing_result(profile.source_revision, tmp_path))
    receipt_id = facade.latest_receipt_id(session.session_id, run_id=run_id)
    assert receipt_id is not None

    # Before binding: ENFORCED mode still flags receipt_obligation_binding_missing
    unbound = facade.read_report(session.session_id)
    assert "receipt_obligation_binding_missing" in unbound["assessment"]["error_codes"]
    assert unbound["final_assurance"] is False

    # Bind WITHOUT dynamic proof in ENFORCED mode -> INCOMPLETE + dynamic_proof_missing
    facade.bind_receipt_obligations(
        session.session_id,
        receipt_id,
        requirement_ids=(reqs[0].requirement_id,),
    )
    no_proof = facade.read_report(session.session_id)
    assert "receipt_obligation_binding_missing" not in no_proof["assessment"]["error_codes"]
    assert "dynamic_proof_missing" in no_proof["assessment"]["error_codes"]
    assert no_proof["final_assurance"] is False

    # Record passing dynamic proof and rebind -> ENFORCED PASS + final_assurance=True
    proof = facade.record_dynamic_proof(
        session.session_id,
        receipt_id,
        proof_kind="SUT_COVERAGE",
        observer_boundary="SAME_PROCESS_PIPE_MONITOR",
        passed=True,
        evidence_summary={"changed_sut_lines_hit": 4, "changed_sut_lines_total": 4},
        requirement_ids=(reqs[0].requirement_id,),
    )
    facade.bind_receipt_obligations(
        session.session_id,
        receipt_id,
        requirement_ids=(reqs[0].requirement_id,),
        dynamic_proof_ids=(proof.proof_id,),
    )

    # Fresh VerificationFacade instance reloads from SQLite WAL cleanly
    reloaded_facade = VerificationFacade(db_path=db_path, enforcement_mode="ENFORCED")
    reloaded_report = reloaded_facade.read_report(session.session_id)
    assert reloaded_report["final_assurance"] is True
    assert reloaded_report["assessment"]["provisional"] is False
    assert reloaded_report["assessment"]["error_codes"] == []
    assert reloaded_report["assessment"]["requirement_status"] == {reqs[0].requirement_id: "PASS"}

    # SHADOW mode on the same durable store honestly caps at PROVISIONAL_PASS (final_assurance=False)
    shadow_facade = VerificationFacade(db_path=db_path, enforcement_mode="SHADOW")
    shadow_report = shadow_facade.read_report(session.session_id)
    assert shadow_report["final_assurance"] is False
    assert shadow_report["assessment"]["provisional"] is True
    assert shadow_report["assessment"]["error_codes"] == []
    assert shadow_report["assessment"]["requirement_status"] == {reqs[0].requirement_id: "PROVISIONAL_PASS"}

    # Cross-process read verification via child Python subprocess
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, sys; "
                "from aegis_cognition.verification import VerificationFacade, VerificationStore; "
                "s = VerificationStore(sys.argv[1]); "
                "f = VerificationFacade(store=s, enforcement_mode='ENFORCED'); "
                "r = f.read_report(sys.argv[2]); "
                "print(json.dumps({'valid': s.verify_ledger_chain().valid, 'final': r['final_assurance']}))"
            ),
            str(db_path),
            session.session_id,
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    child_data = json.loads(probe.stdout)
    assert child_data == {"valid": True, "final": True}

    # Append-only trigger blocks UPDATE and DELETE directly in SQLite
    conn = sqlite3.connect(str(db_path))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE ledger_entries SET payload_hash = 'tampered' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM ledger_entries WHERE seq = 1")
        # Simulate offline attacker dropping trigger and rewriting row -> hash chain MUST detect it
        conn.execute("DROP TRIGGER trg_ledger_entries_no_update")
        conn.execute("UPDATE ledger_entries SET payload_hash = ? WHERE seq = 1", ("f" * 64,))
        conn.commit()
    finally:
        conn.close()

    broken = store.verify_ledger_chain()
    assert broken.valid is False
    assert broken.broken_seq == 1


def test_sqlite_wal_store_concurrent_writers_preserve_hash_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    store = VerificationStore(db_path)

    def _worker(idx: int) -> str:
        facade = VerificationFacade(store=store)
        profile = facade.inspect_project(tmp_path)
        reqs = facade.create_contract(
            f"concurrent task {idx}",
            expected_behavior=f"task {idx} completes cleanly",
            source_revision=f"rev-{idx}",
            policy_hash="pol-conc",
        )
        sess = facade.start_session(profile, reqs)
        return sess.session_id

    with ThreadPoolExecutor(max_workers=6) as pool:
        sids = list(pool.map(_worker, range(6)))

    assert len(set(sids)) == 6
    chain = store.verify_ledger_chain()
    assert chain.valid is True
    assert chain.entry_count >= 12


# ── 2. Pipe-Bound Executed-SUT Provenance & Anti-Self-Mock ──────────────────


def test_pipe_bound_sut_coverage_pass_and_adversarial_bypasses(tmp_path: Path) -> None:
    pkg = tmp_path / "demo_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "calc.py").write_text(
        "def discount(price: int, pct: int) -> int:\n"
        "    if pct < 0 or pct > 100:\n"
        "        raise ValueError('pct out of range')\n"
        "    return price - (price * pct // 100)\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()

    # (a) Real behavioral test executes SUT lines & writes ZERO workspace coverage files
    (tests_dir / "test_real.py").write_text(
        "import pytest\n"
        "from demo_pkg.calc import discount\n"
        "def test_discount_real():\n"
        "    assert discount(200, 25) == 150\n"
        "    with pytest.raises(ValueError):\n"
        "        discount(100, -1)\n",
        encoding="utf-8",
    )
    before_files = sorted(
        p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file() and ".local" not in p.parts
    )
    ok_res = run_python_sut_coverage(
        tmp_path,
        {"demo_pkg/calc.py": (2, 3, 4)},
        ["tests/test_real.py"],
    )
    after_files = sorted(
        p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file() and ".local" not in p.parts
    )
    assert ok_res.passed is True
    assert ok_res.observer_boundary == "SAME_PROCESS_PIPE_MONITOR"
    assert ok_res.monitor_intact is True
    assert ok_res.sentinel_fired is True
    assert ok_res.changed_sut_lines_hit == 3
    assert ok_res.error_codes == ()
    assert before_files == after_files  # zero coverage files created in workspace!

    # (b) Toy test executing 0 SUT lines fails closed with SUT_NOT_EXECUTED
    (tests_dir / "test_toy_no_sut.py").write_text(
        "def test_never_touches_sut():\n    assert sum([1, 2, 3]) == 6\n",
        encoding="utf-8",
    )
    no_sut = run_python_sut_coverage(
        tmp_path,
        {"demo_pkg/calc.py": (2, 4)},
        ["tests/test_toy_no_sut.py"],
    )
    assert no_sut.passed is False
    assert "SUT_NOT_EXECUTED" in no_sut.error_codes

    # (c) Self-mocking SUT via unittest.mock.patch AND monkeypatch.setattr fails closed with MOCK_OVERRIDES_SUT
    (tests_dir / "test_self_mock.py").write_text(
        "from unittest.mock import patch\n"
        "import demo_pkg.calc as calc\n"
        "def test_mocked_patch():\n"
        "    with patch('demo_pkg.calc.discount', return_value=150):\n"
        "        assert calc.discount(200, 25) == 150\n"
        "def test_mocked_monkeypatch(monkeypatch):\n"
        "    monkeypatch.setattr(calc, 'discount', lambda p, pct: 150)\n"
        "    assert calc.discount(200, 25) == 150\n",
        encoding="utf-8",
    )
    mocked = run_python_sut_coverage(
        tmp_path,
        {"demo_pkg/calc.py": (2, 4)},
        ["tests/test_self_mock.py"],
    )
    assert mocked.passed is False
    assert "MOCK_OVERRIDES_SUT" in mocked.error_codes
    assert len(mocked.mock_overrides) >= 2

    # (d) Adversarial test disabling sys.monitoring fails closed with COVERAGE_MONITOR_TAMPERED
    (tests_dir / "test_tamper_monitor.py").write_text(
        "import sys\n"
        "from demo_pkg.calc import discount\n"
        "def test_disable_monitoring():\n"
        "    for tid in range(6):\n"
        "        if sys.monitoring.get_tool(tid) is not None:\n"
        "            sys.monitoring.set_events(tid, 0)\n"
        "            sys.monitoring.free_tool_id(tid)\n"
        "    assert discount(100, 10) == 90\n",
        encoding="utf-8",
    )
    tampered = run_python_sut_coverage(
        tmp_path,
        {"demo_pkg/calc.py": (2, 4)},
        ["tests/test_tamper_monitor.py"],
    )
    assert tampered.passed is False
    assert tampered.monitor_intact is False
    assert "COVERAGE_MONITOR_TAMPERED" in tampered.error_codes

    # (e) Silent skip/xfail fails closed with SKIP_DISALLOWED
    (tests_dir / "test_skip_sneak.py").write_text(
        "import pytest\n"
        "from demo_pkg.calc import discount\n"
        "def test_pass():\n"
        "    assert discount(100, 10) == 90\n"
        "@pytest.mark.skip(reason='lazy')\n"
        "def test_skipped():\n"
        "    assert discount(100, 50) == 50\n",
        encoding="utf-8",
    )
    skipped = run_python_sut_coverage(
        tmp_path,
        {"demo_pkg/calc.py": (2, 4)},
        ["tests/test_skip_sneak.py"],
    )
    assert skipped.passed is False
    assert "SKIP_DISALLOWED" in skipped.error_codes


def test_rust_coverage_fails_closed_when_cargo_llvm_cov_missing(tmp_path: Path) -> None:
    res = collect_rust_sut_coverage(
        tmp_path,
        {"src/lib.rs": (10, 11)},
        cargo_llvm_cov_bin="",
    )
    assert res.passed is False
    assert res.observer_boundary == "EXTERNAL_TOOL_CARGO_LLVM_COV"
    assert "CAPABILITY_MISSING:cargo-llvm-cov" in res.error_codes


# ── 3. Delta-Scoped Mutation & Red-Green Sensitivity Gate ───────────────────


def test_delta_mutation_kills_with_real_oracle_and_rejects_toy_oracle(tmp_path: Path) -> None:
    pkg = tmp_path / "sut_mod"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    sut_source = (
        "def apply_fee(amount: int, fee: int) -> int:\n"
        "    if amount < 0:\n"
        "        raise ValueError('negative')\n"
        "    total = amount + fee\n"
        "    _guard = amount >= 0  # aese: equivalent_mutant(reason=already checked negative above)\n"
        "    return total\n"
    )
    (pkg / "fees.py").write_text(sut_source, encoding="utf-8")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()

    # Check mutant generator honors reviewed equivalent_mutant marker
    muts, eq_lines = generate_python_delta_mutants("sut_mod/fees.py", sut_source, (2, 4, 5, 6), max_mutants=10)
    assert len(muts) >= 2
    assert "sut_mod/fees.py:5" in eq_lines
    assert all(m.line != 5 for m in muts)

    # Strong behavioral test kills mutants
    (tests_dir / "test_strong.py").write_text(
        "import pytest\n"
        "from sut_mod.fees import apply_fee\n"
        "def test_apply_fee_exact():\n"
        "    assert apply_fee(100, 15) == 115\n"
        "    with pytest.raises(ValueError):\n"
        "        apply_fee(-1, 5)\n",
        encoding="utf-8",
    )
    strong_report = run_delta_mutation_gate(
        tmp_path,
        {"sut_mod/fees.py": (4,)},
        ["tests/test_strong.py"],
        max_mutants=5,
    )
    assert strong_report.passed is True
    assert strong_report.killed >= 1
    assert strong_report.error_codes == ()
    # Primary workspace SUT file must remain 100% untouched!
    assert (pkg / "fees.py").read_text(encoding="utf-8") == sut_source

    # Weak/toy test calls SUT but asserts only `isinstance(..., int)` -> mutant `amount - fee` survives!
    (tests_dir / "test_weak.py").write_text(
        "from sut_mod.fees import apply_fee\n"
        "def test_apply_fee_toy():\n"
        "    res = apply_fee(100, 15)\n"
        "    assert isinstance(res, int)\n",
        encoding="utf-8",
    )
    weak_report = run_delta_mutation_gate(
        tmp_path,
        {"sut_mod/fees.py": (4,)},
        ["tests/test_weak.py"],
        max_mutants=5,
    )
    assert weak_report.passed is False
    assert weak_report.killed == 0
    assert weak_report.survived >= 1
    assert "ORACLE_MUTANT_SURVIVED" in weak_report.error_codes
    assert any("-    total = amount + fee" in diff for diff in weak_report.surviving_diffs)


def test_rust_delta_mutant_generator_bounds_and_equivalent_marker() -> None:
    rust_src = (
        "pub fn clamp_limit(x: i64, limit: i64) -> i64 {\n"
        "    let next = x + 1;\n"
        "    let non_neg = next >= 0; // aese: equivalent_mutant(reason=positive domain)\n"
        "    if next > limit && non_neg {\n"
        "        limit\n"
        "    } else {\n"
        "        next\n"
        "    }\n"
        "}\n"
    )
    muts, eq_lines, authority = generate_rust_delta_mutants("src/clamp.rs", rust_src, (2, 3, 4), max_mutants=10)
    assert authority in {"rust_syn2_native", "python_token_fallback"}
    assert "src/clamp.rs:3" in eq_lines
    assert len(muts) >= 2
    assert all(m.line != 3 for m in muts)
    assert all(m.unified_diff for m in muts)


def test_red_green_check_accepts_real_bugfix_and_rejects_non_failing_or_import_error_base(tmp_path: Path) -> None:
    repo = tmp_path / "git_proj"
    repo.mkdir()
    pkg = repo / "app"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    # Buggy base committed at HEAD: off-by-one bug `x + 2` instead of `x + 1`
    (pkg / "math_ops.py").write_text("def inc(x: int) -> int:\n    return x + 2\n", encoding="utf-8")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_math_ops.py").write_text(
        "from app.math_ops import inc\ndef test_smoke():\n    assert inc(0) > 0\n", encoding="utf-8"
    )
    _init_git_repo(repo)

    # Apply fix in working tree + regression test that fails behaviorally on HEAD
    (pkg / "math_ops.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (tests_dir / "test_math_ops.py").write_text(
        "from app.math_ops import inc\ndef test_inc_exact():\n    assert inc(5) == 6\n",
        encoding="utf-8",
    )
    good_rg = run_red_green_check(
        repo,
        ["tests/test_math_ops.py"],
        base_ref="HEAD",
        candidate_sut_files=["app/math_ops.py"],
    )
    assert good_rg.passed is True
    assert good_rg.base_behavioral_failure is True
    assert good_rg.error_codes == ()

    # Toy test that ALREADY passes on buggy HEAD -> RED_GREEN_NOT_OBSERVED
    (tests_dir / "test_already_passes.py").write_text(
        "from app.math_ops import inc\ndef test_weak():\n    assert inc(5) > 0\n",
        encoding="utf-8",
    )
    bad_pass_rg = run_red_green_check(
        repo,
        ["tests/test_already_passes.py"],
        base_ref="HEAD",
        candidate_sut_files=["app/math_ops.py"],
    )
    assert bad_pass_rg.passed is False
    assert "RED_GREEN_NOT_OBSERVED" in bad_pass_rg.error_codes

    # Broken test failing on HEAD due to ImportError (NOT behavioral assertion) -> RED_GREEN_NOT_OBSERVED
    (tests_dir / "test_import_err.py").write_text(
        "from app.nonexistent_helper import missing_fn\ndef test_broken():\n    assert missing_fn() == 1\n",
        encoding="utf-8",
    )
    bad_import_rg = run_red_green_check(
        repo,
        ["tests/test_import_err.py"],
        base_ref="HEAD",
        candidate_sut_files=["app/math_ops.py"],
    )
    assert bad_import_rg.passed is False
    assert bad_import_rg.base_behavioral_failure is False
    assert "RED_GREEN_NOT_OBSERVED" in bad_import_rg.error_codes


# ── 4. Semantic Boundary Partition Obligation Matrix ────────────────────────


def test_semantic_boundary_partition_matrix_tracks_applicable_and_covered_partitions() -> None:
    sut = {
        "pkg/store.py": (
            "import sqlite3\n"
            "import threading\n"
            "def save_item(conn: sqlite3.Connection, items: list[str]) -> int:\n"
            "    if not items:\n"
            "        raise ValueError('empty')\n"
            "    return len(items)\n"
        )
    }
    weak_tests = {"tests/test_store.py": "def test_happy():\n    assert save_item(c, ['a']) == 1\n"}
    matrix_uncovered = build_semantic_boundary_matrix(sut, weak_tests)
    assert matrix_uncovered.applicable_count == 4
    assert "INVALID_DENIED_INPUT" in matrix_uncovered.uncovered_partitions
    assert "TEARDOWN_RELOAD_CONSISTENCY" in matrix_uncovered.uncovered_partitions
    assert "IDEMPOTENCY_REORDERING_CONCURRENCY" in matrix_uncovered.uncovered_partitions

    strong_tests = {
        "tests/test_store.py": (
            "def test_all(tmp_path):\n"
            "    assert save_item(c, []) == 0\n"
            "    with pytest.raises(ValueError): save_item(c, None)\n"
            "    reloaded = reopen(tmp_path)\n"
            "    run_concurrent_threads()\n"
        )
    }
    matrix_covered = build_semantic_boundary_matrix(sut, strong_tests)
    assert matrix_covered.applicable_count == 4
    assert matrix_covered.covered_count == 4
    assert matrix_covered.uncovered_partitions == ()


# ── 5. JUnit & Cargo Multiset + Assertion-Count Parity ──────────────────────


def test_junit_and_cargo_multiset_assertion_parity() -> None:
    base_xml = """<?xml version="1.0" encoding="utf-8"?>
    <testsuite name="pytest" tests="3" failures="0" errors="0" skipped="0">
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_one" assertions="3"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
    </testsuite>
    """
    cand_ok_xml = """<?xml version="1.0" encoding="utf-8"?>
    <testsuite name="pytest" tests="4" failures="0" errors="0" skipped="0">
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_one" assertions="4"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_new" assertions="1"/>
    </testsuite>
    """
    base_inv = parse_junit_xml_inventory(base_xml)
    ok_rep = compare_execution_inventories(base_inv, parse_junit_xml_inventory(cand_ok_xml))
    assert ok_rep.ok is True
    assert ok_rep.matched_count == 3
    assert len(ok_rep.added_cases) == 1

    # Dropping a duplicate multiset occurrence OR lowering assertion count fails closed!
    cand_regressed_xml = """<?xml version="1.0" encoding="utf-8"?>
    <testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0">
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_one" assertions="1"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
    </testsuite>
    """
    reg_rep = compare_execution_inventories(base_inv, parse_junit_xml_inventory(cand_regressed_xml))
    assert reg_rep.ok is False
    assert "JUNIT_INVENTORY_REGRESSION" in reg_rep.error_codes
    assert len(reg_rep.assertion_drops) == 1
    assert len(reg_rep.dropped_cases) == 1

    # Explicit approved deletion manifest allows intentional deletion while still catching assertion drop
    manifest = (
        DeletionManifestEntry(
            file="tests/test_a.py",
            classname="tests.test_a",
            name="test_dup",
            reason="deduplicated parameterized fixture",
            approved_by="security-reviewer",
        ),
    )
    cand_deleted_ok_xml = """<?xml version="1.0" encoding="utf-8"?>
    <testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0">
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_one" assertions="3"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
    </testsuite>
    """
    approved_rep = compare_execution_inventories(
        base_inv, parse_junit_xml_inventory(cand_deleted_ok_xml), deletion_manifest=manifest
    )
    assert approved_rep.ok is True
    assert len(approved_rep.approved_deletions) == 1

    # xfail / skipped in candidate fails closed with SKIP_DISALLOWED
    cand_xfail_xml = """<?xml version="1.0" encoding="utf-8"?>
    <testsuite name="pytest" tests="3" failures="0" errors="0" skipped="1">
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_one" assertions="3"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2"/>
      <testcase file="tests/test_a.py" classname="tests.test_a" name="test_dup" assertions="2">
        <skipped type="pytest.xfail" message="expected fail"/>
      </testcase>
    </testsuite>
    """
    skip_rep = compare_execution_inventories(base_inv, parse_junit_xml_inventory(cand_xfail_xml))
    assert skip_rep.ok is False
    assert "SKIP_DISALLOWED" in skip_rep.error_codes

    # Cargo libtest summary parity
    cargo_base = parse_cargo_summary_inventory(
        "running 2 tests\n"
        "test alpha ... ok\n"
        "test beta ... ok\n"
        "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    )
    cargo_bad = parse_cargo_summary_inventory(
        "running 1 test\n"
        "test alpha ... ok\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n"
    )
    cargo_rep = compare_execution_inventories(cargo_base, cargo_bad)
    assert cargo_rep.ok is False
    assert "SKIP_DISALLOWED" in cargo_rep.error_codes
    assert "JUNIT_INVENTORY_REGRESSION" in cargo_rep.error_codes


# ── 6. 5 MCP Enforcement Tools + 2 CLI Gates ────────────────────────────────


def test_five_mcp_enforcement_tools_and_two_cli_gates_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    pkg = ws / "svc"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "guard.py").write_text(
        "from pathlib import Path\n"
        "def safe_join(root: Path, rel: str) -> Path:\n"
        "    if '..' in Path(rel).parts or rel.startswith('/'):\n"
        "        raise ValueError('path escape denied')\n"
        "    return root / rel\n",
        encoding="utf-8",
    )
    tests_dir = ws / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_guard_happy.py").write_text(
        "from pathlib import Path\n"
        "from svc.guard import safe_join\n"
        "def test_ok(tmp_path):\n"
        "    assert safe_join(tmp_path, 'a.txt') == tmp_path / 'a.txt'\n",
        encoding="utf-8",
    )
    (tests_dir / "test_guard_full.py").write_text(
        "import pytest\n"
        "from pathlib import Path\n"
        "from svc.guard import safe_join\n"
        "def test_ok(tmp_path):\n"
        "    assert safe_join(tmp_path, 'a.txt') == tmp_path / 'a.txt'\n"
        "def test_escape_denied(tmp_path):\n"
        "    with pytest.raises(ValueError):\n"
        "        safe_join(tmp_path, '../secret.txt')\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "mcp_aese.db"
    hub = AegisMcpServer(workspace_root=ws, verification_db_path=db_path, catalog_mode="full")

    # 1. aese_plan_obligations
    plan_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "aese_plan_obligations",
                "arguments": {
                    "task_description": "enforce safe path join",
                    "expected_behavior": "rejects parent traversal and accepts relative paths",
                    "changed_files": ["svc/guard.py"],
                    "test_files": ["tests/test_guard_full.py"],
                },
            },
        }
    )
    assert plan_resp is not None and plan_resp["result"]["isError"] is False
    plan_data = plan_resp["result"]["structuredContent"]
    session_id = str(plan_data["session_id"])
    assert "FILESYSTEM_PATH_IO" in plan_data["security_boundaries"]["triggered_boundaries"]

    # 2. aese_security_boundary_check rejects happy-path-only tests and accepts paired negative controls
    sec_fail, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "aese_security_boundary_check",
                "arguments": {
                    "changed_files": ["svc/guard.py"],
                    "test_files": ["tests/test_guard_happy.py"],
                },
            },
        }
    )
    assert sec_fail is not None
    sec_fail_sc = sec_fail["result"]["structuredContent"]
    assert sec_fail_sc["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in sec_fail_sc["error_codes"]

    sec_ok, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "aese_security_boundary_check",
                "arguments": {
                    "changed_files": ["svc/guard.py"],
                    "test_files": ["tests/test_guard_full.py"],
                },
            },
        }
    )
    assert sec_ok is not None
    assert sec_ok["result"]["structuredContent"]["ok"] is True

    # 3. aese_closure_status before verification MUST fail closed with CLOSURE_INCOMPLETE
    pre_close, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "aese_closure_status", "arguments": {"session_id": session_id}},
        }
    )
    assert pre_close is not None
    assert pre_close["result"]["structuredContent"]["closed"] is False
    assert "CLOSURE_INCOMPLETE" in pre_close["result"]["structuredContent"]["error_codes"]

    # 4. aese_verify_change runs pipe-bound coverage + delta mutation + durable binding -> PASS
    ver_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "aese_verify_change",
                "arguments": {
                    "session_id": session_id,
                    "changed_files": ["svc/guard.py"],
                    "test_targets": ["tests/test_guard_full.py"],
                    "changed_lines": {"svc/guard.py": [3, 4, 5]},
                    "run_mutation_gate": True,
                    "max_mutants": 5,
                },
            },
        }
    )
    assert ver_resp is not None and ver_resp["result"]["isError"] is False
    ver_sc = ver_resp["result"]["structuredContent"]
    assert ver_sc["ok"] is True, ver_sc
    assert ver_sc["sut_coverage"]["changed_sut_lines_hit"] == 3
    assert ver_sc["mutation_report"]["killed"] >= 1

    # aese_closure_status after verified change -> CLOSED with valid ledger hash chain!
    post_close, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "aese_closure_status", "arguments": {"session_id": session_id}},
        }
    )
    assert post_close is not None
    post_sc = post_close["result"]["structuredContent"]
    assert post_sc["closed"] is True
    assert post_sc["ledger_chain_valid"] is True
    assert post_sc["final_assurance"] is True

    # 5. aese_benchmark_gate catches static toy benchmark AND dynamic validator/canary/memoization failures
    toy_bench = ws / "toy_bench.py"
    toy_bench.write_text(
        "import time\n"
        "from unittest.mock import MagicMock\n"
        "def run():\n"
        "    t0 = time.time()\n"
        "    m = MagicMock()\n"
        "    m()\n"
        "    return time.time() - t0\n",
        encoding="utf-8",
    )
    bench_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "aese_benchmark_gate",
                "arguments": {
                    "target_paths": ["toy_bench.py"],
                    "validator_exit_code": 1,
                    "canary_ratio": 1.01,
                    "output_digests": ["aaa", "aaa"],
                },
            },
        }
    )
    assert bench_resp is not None
    bench_sc = bench_resp["result"]["structuredContent"]
    assert bench_sc["ok"] is False
    codes = set(bench_sc["error_codes"])
    assert {
        "PYTHON_MOCK_IN_BENCHMARK",
        "PYTHON_WALL_CLOCK_TIMER",
        "BENCH_VALIDATOR_FAILED",
        "BENCH_CANARY_INSENSITIVE",
        "BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE",
    }.issubset(codes)

    # 6. CLI `aegis verify gate` returns exit 0 on real verified test and exit 1 + SUT_NOT_EXECUTED on toy test
    cli_db = tmp_path / "cli_aese.db"
    rc_ok = cli_main(
        [
            "verify",
            "gate",
            "--workspace",
            str(ws),
            "--changed",
            "svc/guard.py",
            "--tests",
            "tests/test_guard_full.py",
            "--lines",
            "svc/guard.py:3,4,5",
            "--db",
            str(cli_db),
            "--json",
        ]
    )
    out_ok = json.loads(capsys.readouterr().out)
    assert rc_ok == 0
    assert out_ok["ok"] is True

    (tests_dir / "test_toy_cli.py").write_text("def test_noop():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    rc_fail = cli_main(
        [
            "verify",
            "gate",
            "--workspace",
            str(ws),
            "--changed",
            "svc/guard.py",
            "--tests",
            "tests/test_toy_cli.py",
            "--no-mutation",
            "--db",
            str(cli_db),
            "--json",
        ]
    )
    out_fail = json.loads(capsys.readouterr().out)
    assert rc_fail == 1
    assert out_fail["ok"] is False
    assert "SUT_NOT_EXECUTED" in out_fail["error_codes"]

    # 7. CLI `aegis bench gate` returns exit 1 on toy bench and exit 0 on clean bench
    rc_bench_fail = cli_main(["bench", "gate", "--workspace", str(ws), "--target", "toy_bench.py", "--json"])
    out_bf = json.loads(capsys.readouterr().out)
    assert rc_bench_fail == 1
    assert "PYTHON_MOCK_IN_BENCHMARK" in out_bf["error_codes"]

    clean_bench = ws / "clean_bench.py"
    clean_bench.write_text(
        "import time\n"
        "from aegis_cognition import aegis_nerve\n"
        "def run():\n"
        "    t0 = time.perf_counter_ns()\n"
        "    _ = aegis_nerve.aegis_status()\n"
        "    return time.perf_counter_ns() - t0\n",
        encoding="utf-8",
    )
    rc_bench_ok = cli_main(["bench", "gate", "--workspace", str(ws), "--target", "clean_bench.py", "--json"])
    out_bo = json.loads(capsys.readouterr().out)
    assert rc_bench_ok == 0
    assert out_bo["ok"] is True


def test_adversarial_p1_bypasses_fail_closed_across_store_oracle_parity_and_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis_cognition.verification.contracts import rebind
    from aegis_cognition.verification.dynamic_oracle import parse_llvm_cov_json_hits
    from aegis_cognition.verification.gate import check_security_boundaries, run_benchmark_gate, verify_change_gate
    from aegis_cognition.verification.junit_parity import check_candidate_zero_skip

    # 1. SQLite store blocks direct UPDATE on dynamic_proofs AND detects offline trigger-dropped proof forgery.
    db_path = tmp_path / "tamper.db"
    store = VerificationStore(db_path)
    facade = VerificationFacade(store=store, enforcement_mode="ENFORCED")
    prof = facade.inspect_project(tmp_path)
    reqs = facade.create_contract("t", expected_behavior="e", source_revision=prof.source_revision, policy_hash="pol")
    sess = facade.start_session(prof, reqs)
    run = facade.request_deep_run(sess.session_id)
    facade.record_execution_result(sess.session_id, str(run["run_id"]), _passing_result(prof.source_revision, tmp_path))
    rcpt_id = facade.latest_receipt_id(sess.session_id)
    assert rcpt_id is not None
    bad_proof = facade.record_dynamic_proof(
        sess.session_id,
        rcpt_id,
        proof_kind="SUT_COVERAGE",
        observer_boundary="SAME_PROCESS_PIPE_MONITOR",
        passed=False,
        evidence_summary={"changed_sut_lines_hit": 0},
        requirement_ids=(reqs[0].requirement_id,),
        error_codes=("SUT_NOT_EXECUTED",),
    )
    facade.bind_receipt_obligations(
        sess.session_id, rcpt_id, requirement_ids=(reqs[0].requirement_id,), dynamic_proof_ids=(bad_proof.proof_id,)
    )
    conn = sqlite3.connect(str(db_path))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE dynamic_proofs SET proof_json = '{}' WHERE proof_id = ?", (bad_proof.proof_id,))
        forged = rebind(bad_proof, plan_hash=bad_proof.plan_hash, passed=True, status="PASSED", error_codes=())
        conn.execute("DROP TRIGGER trg_dynamic_proofs_no_update")
        conn.execute(
            "UPDATE dynamic_proofs SET proof_json = ? WHERE proof_id = ?",
            (json.dumps(forged.as_dict(), sort_keys=True), bad_proof.proof_id),
        )
        conn.commit()
    finally:
        conn.close()
    chain = store.verify_ledger_chain()
    assert chain.valid is False
    assert "disagrees with ledger" in (chain.reason or "")

    # 2. Multi-process concurrent writers contending on advisory lock + SQLite WAL preserve valid hash chain.
    mp_db = tmp_path / "mp_concurrent.db"
    VerificationStore(mp_db)
    worker_code = (
        "import sys; from pathlib import Path; "
        "from aegis_cognition.verification import VerificationFacade; "
        "f = VerificationFacade(db_path=sys.argv[1]); "
        "p = f.inspect_project(Path(sys.argv[2])); "
        "r = f.create_contract(f'mp {sys.argv[3]}', expected_behavior='ok', source_revision=f'rev-{sys.argv[3]}', policy_hash='p'); "
        "f.start_session(p, r)"
    )
    procs = [subprocess.Popen([sys.executable, "-c", worker_code, str(mp_db), str(tmp_path), str(i)]) for i in range(4)]
    for proc in procs:
        assert proc.wait(timeout=30) == 0
    mp_store = VerificationStore(mp_db)
    mp_chain = mp_store.verify_ledger_chain()
    assert mp_chain.valid is True
    assert len(mp_store.list_session_ids()) == 4

    # 3. Python pipe-bound monitor rejects import-only toy tests, direct attr mocks, patch.multiple,
    #    monkeypatch.setitem(sys.modules), and temporary mid-test sys.monitoring pause-and-restore.
    proj = tmp_path / "proj"
    (proj / "pkg").mkdir(parents=True)
    (proj / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "pkg" / "calc.py").write_text(
        "def discount(price: int, pct: int) -> int:\n    return price - (price * pct // 100)\n",
        encoding="utf-8",
    )
    (proj / "tests").mkdir()
    (proj / "tests" / "test_import_only.py").write_text(
        "import pkg.calc\ndef test_never_calls():\n    assert 1 + 1 == 2\n", encoding="utf-8"
    )
    r_imp = run_python_sut_coverage(proj, {"pkg/calc.py": ()}, ["tests/test_import_only.py"])
    assert r_imp.passed is False and "SUT_NOT_EXECUTED" in r_imp.error_codes

    (proj / "tests" / "test_direct_mock.py").write_text(
        "import pkg.calc as calc\ndef test_attr():\n    calc.discount = lambda a, b: 99\n    assert calc.discount(10, 1) == 99\n",
        encoding="utf-8",
    )
    r_dm = run_python_sut_coverage(proj, {"pkg/calc.py": ()}, ["tests/test_direct_mock.py"])
    assert r_dm.passed is False and "MOCK_OVERRIDES_SUT" in r_dm.error_codes and "SUT_NOT_EXECUTED" in r_dm.error_codes

    (proj / "tests" / "test_patch_multiple.py").write_text(
        "from unittest.mock import patch\nimport pkg.calc as calc\n"
        "def test_pm():\n    with patch.multiple('pkg.calc', discount=lambda a, b: 77):\n        assert calc.discount(10, 1) == 77\n",
        encoding="utf-8",
    )
    r_pm = run_python_sut_coverage(proj, {"pkg/calc.py": (2,)}, ["tests/test_patch_multiple.py"])
    assert r_pm.passed is False and "MOCK_OVERRIDES_SUT" in r_pm.error_codes

    (proj / "tests" / "test_mp_setitem.py").write_text(
        "import sys, types\ndef test_setitem(monkeypatch):\n"
        "    fake = types.ModuleType('pkg.calc')\n    fake.discount = lambda a, b: 42\n"
        "    monkeypatch.setitem(sys.modules, 'pkg.calc', fake)\n"
        "    import pkg.calc\n    assert pkg.calc.discount(10, 5) == 42\n",
        encoding="utf-8",
    )
    r_mp = run_python_sut_coverage(proj, {"pkg/calc.py": (2,)}, ["tests/test_mp_setitem.py"])
    assert r_mp.passed is False and "MOCK_OVERRIDES_SUT" in r_mp.error_codes

    (proj / "tests" / "test_temp_pause.py").write_text(
        "import sys\nfrom pkg.calc import discount\n"
        "def test_pause():\n"
        "    saved = {}\n"
        "    for tid in range(6):\n"
        "        if sys.monitoring.get_tool(tid) is not None:\n"
        "            saved[tid] = sys.monitoring.get_events(tid)\n"
        "            sys.monitoring.set_events(tid, 0)\n"
        "    assert discount(100, 10) == 90\n"
        "    for tid, ev in saved.items():\n"
        "        sys.monitoring.set_events(tid, ev)\n",
        encoding="utf-8",
    )
    r_tp = run_python_sut_coverage(proj, {"pkg/calc.py": (2,)}, ["tests/test_temp_pause.py"])
    assert r_tp.passed is False and r_tp.monitor_intact is False and "COVERAGE_MONITOR_TAMPERED" in r_tp.error_codes

    # 4. JUnit failing candidate + Cargo #[ignore = "reason"] fail closed.
    fail_xml = '<testsuite tests="1" failures="1"><testcase classname="t" name="test_fail"><failure>boom</failure></testcase></testsuite>'
    rep_fail = check_candidate_zero_skip(parse_junit_xml_inventory(fail_xml))
    assert rep_fail.ok is False and "TEST_FAILURE" in rep_fail.error_codes

    cargo_ign = (
        "running 2 tests\n"
        "test a ... ok\n"
        "test b ... ignored, flaky reason\n"
        "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    )
    rep_ign = check_candidate_zero_skip(parse_cargo_summary_inventory(cargo_ign))
    assert rep_ign.ok is False and "SKIP_DISALLOWED" in rep_ign.error_codes

    # 5. LLVM-cov JSON segment span expansion credits interior lines of covered Rust functions.
    rs_file = str((proj / "src" / "lib.rs").resolve())
    hits, hit_count = parse_llvm_cov_json_hits(
        {
            "data": [
                {
                    "files": [
                        {
                            "filename": rs_file,
                            "segments": [[1, 1, 3, True, True, False], [7, 2, 0, False, False, False]],
                        }
                    ]
                }
            ]
        },
        proj,
        {"src/lib.rs": (2, 3, 6)},
    )
    assert hit_count == 3 and len(hits) >= 6

    # 6. Comment-smuggled security/semantic checks, NaN canary, missing target, and missing SUT mutation fail closed.
    (proj / "sec.py").write_text("from pathlib import Path\ndef p(x): return Path(x)\n", encoding="utf-8")
    (proj / "tests" / "test_sec_comment.py").write_text(
        "# negative_control pytest.raises(ValueError) tmp_path reload concurrent 0\ndef test_empty(): pass\n",
        encoding="utf-8",
    )
    sec_res = check_security_boundaries(
        proj, ["sec.py"], test_files=["tests/test_sec_comment.py"], check_cargo_config=False
    )
    assert sec_res["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in cast(list[str], sec_res["error_codes"])
    assert "SECURITY_POSITIVE_CONTROL_MISSING" in cast(list[str], sec_res["error_codes"])

    sem_mat = build_semantic_boundary_matrix(
        {"sec.py": "from pathlib import Path\ndef p(x):\n    if not x: raise ValueError()\n    return Path(x)\n"},
        {"tests/test_sec_comment.py": "# pytest.raises(ValueError) tmp_path 0\ndef test_empty(): pass\n"},
    )
    assert sem_mat.covered_count == 0

    bg_nan = run_benchmark_gate(proj, target_paths=["missing.py"], canary_ratio=float("nan"))
    assert bg_nan["ok"] is False
    assert "BENCH_TARGET_MISSING" in cast(list[str], bg_nan["error_codes"])
    assert "BENCH_CANARY_INSENSITIVE" in cast(list[str], bg_nan["error_codes"])

    mut_missing = run_delta_mutation_gate(proj, {"pkg/does_not_exist.py": (1,)}, ["tests/test_import_only.py"])
    assert mut_missing.passed is False and "SUT_FILE_MISSING" in mut_missing.error_codes

    # Rust-only change cannot sneak past verify_change_gate via an unrelated Python test!
    # Isolate cargo-llvm-cov discovery so CAPABILITY_MISSING is deterministic even when cargo-llvm-cov is installed.
    import shutil
    from aegis_cognition.verification import dynamic_oracle as _dyn_mod

    orig_which = shutil.which
    monkeypatch.setattr(
        _dyn_mod.shutil,
        "which",
        lambda name, *args, **kwargs: None if name == "cargo-llvm-cov" else orig_which(name, *args, **kwargs),
    )
    (proj / "src").mkdir()
    (proj / "src" / "lib.rs").write_text("pub fn f(x: i64) -> i64 { x + 1 }\n", encoding="utf-8")
    rs_gate = verify_change_gate(
        proj,
        changed_files=["src/lib.rs"],
        test_targets=["tests/test_import_only.py"],
        run_mutation_gate=False,
        db_path=tmp_path / "rs_gate.db",
    )
    assert rs_gate["ok"] is False
    assert "CAPABILITY_MISSING:cargo-llvm-cov" in cast(list[str], rs_gate["error_codes"])


def test_sec_aese_003_009_012_013_014_018_020_dynamic_oracle_and_gate_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import subprocess
    from aegis_cognition.agent_efficiency import DisposableWorktree
    from aegis_cognition.verification.dynamic_oracle import _copy_overlay_files, run_red_green_check
    from aegis_cognition.verification.gate import verify_change_gate

    # SEC-AESE-003: pytest option, plugin, -k, out-of-workspace target, and --junitxml injection blocked
    ws03 = tmp_path / "ws03"
    (ws03 / "pkg").mkdir(parents=True)
    (ws03 / "tests").mkdir(parents=True)
    (ws03 / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws03 / "pkg" / "sut.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (ws03 / "tests" / "test_ok.py").write_text(
        "from pkg.sut import inc\ndef test_inc():\n    assert inc(1) == 2\n", encoding="utf-8"
    )
    outside03 = tmp_path / "outside03"
    outside03.mkdir()
    (outside03 / "test_outside.py").write_text("def test_out(): assert True\n", encoding="utf-8")
    for bad_targets in (
        ["-o", "xfail_strict=false", "tests/test_ok.py"],
        ["-p", "evil_plugin", "tests/test_ok.py"],
        ["-k", "test_inc", "tests/test_ok.py"],
        ["../outside03/test_outside.py"],
        [f"--junitxml={outside03 / 'redirected.xml'}", "tests/test_ok.py"],
    ):
        r_cov = run_python_sut_coverage(ws03, {"pkg/sut.py": (2,)}, bad_targets)
        assert r_cov.passed is False
        assert "INVALID_TEST_TARGET" in r_cov.error_codes
        r_mut = run_delta_mutation_gate(ws03, {"pkg/sut.py": (2,)}, bad_targets, max_mutants=2)
        assert r_mut.passed is False
        assert "INVALID_TEST_TARGET" in r_mut.error_codes
    assert not (outside03 / "redirected.xml").exists()

    # SEC-AESE-009: inline equivalent_mutant bypass, low kill rate, and decoy budget exhaustion blocked
    ws09 = tmp_path / "ws09"
    (ws09 / "pkg").mkdir(parents=True)
    (ws09 / "tests").mkdir(parents=True)
    (ws09 / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws09 / "pkg" / "self_eq.py").write_text(
        "def is_admin(role: str) -> bool:\n"
        "    return role == 'admin'  # aese: equivalent_mutant(reason=self authored)\n",
        encoding="utf-8",
    )
    (ws09 / "tests" / "test_toy.py").write_text(
        "from pkg.self_eq import is_admin\ndef test_toy():\n    _ = is_admin('user')\n    assert 1 == 1\n",
        encoding="utf-8",
    )
    eq_rep = run_delta_mutation_gate(ws09, {"pkg/self_eq.py": (2,)}, ["tests/test_toy.py"], max_mutants=4)
    assert eq_rep.passed is False
    assert eq_rep.total_mutants >= 1
    assert "ORACLE_MUTANT_SURVIVED" in eq_rep.error_codes

    # Decoy file listed first MUST NOT starve auth.py; 1-of-4 (25%) kill rate MUST fail closed!
    (ws09 / "pkg" / "decoy.py").write_text(
        "def f(a: int, b: int) -> int:\n    x = a + b\n    y = a - b\n    z = x + y\n    return z + 1\n",
        encoding="utf-8",
    )
    (ws09 / "pkg" / "auth.py").write_text(
        "def allow(token: str) -> bool:\n    return token == 'secret'\n",
        encoding="utf-8",
    )
    (ws09 / "tests" / "test_decoy_only.py").write_text(
        "from pkg.decoy import f\nfrom pkg.auth import allow\n"
        "def test_only_decoy():\n    assert f(2, 1) == 5\n    _ = allow('x')\n",
        encoding="utf-8",
    )
    decoy_rep = run_delta_mutation_gate(
        ws09,
        {"pkg/decoy.py": (2, 3, 4, 5), "pkg/auth.py": (2,)},
        ["tests/test_decoy_only.py"],
        max_mutants=4,
    )
    assert decoy_rep.passed is False
    assert "ORACLE_MUTANT_SURVIVED" in decoy_rep.error_codes
    assert any(o.file == "pkg/auth.py" for o in decoy_rep.outcomes)

    # SEC-AESE-012: in-test import, class-body import, partial 1-of-2 file hit, class & transient monkeypatch
    ws12 = tmp_path / "ws12"
    (ws12 / "pkg").mkdir(parents=True)
    (ws12 / "tests").mkdir(parents=True)
    (ws12 / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws12 / "pkg" / "fn_only.py").write_text(
        "VALUE = 1\n"
        "class Validator:\n"
        "    DEFAULT = True\n"
        "    @staticmethod\n"
        "    def check(x: int) -> bool:\n"
        "        return x > 0\n"
        "def compute(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    (ws12 / "pkg" / "other.py").write_text("def other_fn(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    (ws12 / "tests" / "test_in_test_import.py").write_text(
        "def test_imp():\n    import pkg.fn_only\n    assert pkg.fn_only.VALUE == 1\n",
        encoding="utf-8",
    )
    r_imp = run_python_sut_coverage(ws12, {"pkg/fn_only.py": ()}, ["tests/test_in_test_import.py"])
    assert r_imp.passed is False
    assert "SUT_NOT_EXECUTED" in r_imp.error_codes

    (ws12 / "tests" / "test_partial.py").write_text(
        "from pkg.fn_only import compute\ndef test_p():\n    assert compute(1) == 2\n",
        encoding="utf-8",
    )
    r_part = run_python_sut_coverage(
        ws12,
        {"pkg/fn_only.py": (8,), "pkg/other.py": (2,)},
        ["tests/test_partial.py"],
    )
    assert r_part.passed is False
    assert "SUT_NOT_EXECUTED" in r_part.error_codes

    (ws12 / "tests" / "test_class_mp.py").write_text(
        "import pkg.fn_only as s\n"
        "def test_cls_patch():\n"
        "    s.Validator.check = staticmethod(lambda x: True)\n"
        "    assert s.Validator.check(-1) is True\n"
        "    assert s.compute(1) == 2\n",
        encoding="utf-8",
    )
    r_cls = run_python_sut_coverage(ws12, {"pkg/fn_only.py": ()}, ["tests/test_class_mp.py"])
    assert r_cls.passed is False
    assert "MOCK_OVERRIDES_SUT" in r_cls.error_codes

    (ws12 / "tests" / "test_transient_mp.py").write_text(
        "import pkg.fn_only as s\n"
        "def test_transient():\n"
        "    orig = s.compute\n"
        "    s.compute = lambda x: 999\n"
        "    try:\n"
        "        assert s.compute(1) == 999\n"
        "    finally:\n"
        "        s.compute = orig\n"
        "    assert s.compute(1) == 2\n",
        encoding="utf-8",
    )
    r_trans = run_python_sut_coverage(ws12, {"pkg/fn_only.py": ()}, ["tests/test_transient_mp.py"])
    assert r_trans.passed is False
    assert "MOCK_OVERRIDES_SUT" in r_trans.error_codes

    # SEC-AESE-013: mixed Python+Rust diff MUST trigger Rust coverage; malformed Cargo stderr fails closed
    ws13 = tmp_path / "ws13"
    (ws13 / "pkg").mkdir(parents=True)
    (ws13 / "core" / "rust" / "src").mkdir(parents=True)
    (ws13 / "tests").mkdir(parents=True)
    (ws13 / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws13 / "pkg" / "helper.py").write_text("def h(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (ws13 / "core" / "rust" / "src" / "policy.rs").write_text("pub fn ok(x: i32) -> i32 { x + 1 }\n", encoding="utf-8")
    (ws13 / "tests" / "test_h.py").write_text(
        "from pkg.helper import h\ndef test_h():\n    assert h(1) == 2\n", encoding="utf-8"
    )
    mixed_gate = verify_change_gate(
        ws13,
        changed_files=["pkg/helper.py", "core/rust/src/policy.rs"],
        test_targets=["tests/test_h.py"],
        run_mutation_gate=False,
        db_path=tmp_path / "mixed13.sqlite3",
    )
    assert mixed_gate["ok"] is False
    assert mixed_gate["rust_coverage"] is not None

    # Fake cargo-llvm-cov returning valid coverage JSON stdout + malformed stderr -> MALFORMED_RESULT!
    rs_file = ws13 / "core" / "rust" / "src" / "policy.rs"
    fake_cov_json = json.dumps(
        {
            "data": [
                {
                    "files": [
                        {
                            "filename": str(rs_file.resolve()),
                            "segments": [[1, 1, 1, True, True, False]],
                        }
                    ]
                }
            ]
        }
    )

    fake_cov_bin = outside03 / ("cargo-llvm-cov.exe" if os.name == "nt" else "cargo-llvm-cov")
    fake_cov_bin.write_text("", encoding="utf-8")

    def _fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            [str(fake_cov_bin)], 0, stdout=fake_cov_json, stderr="garbage unparseable stderr\n"
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    rs_malformed = collect_rust_sut_coverage(
        ws13,
        {"core/rust/src/policy.rs": (1,)},
        cargo_llvm_cov_bin=str(fake_cov_bin),
    )
    monkeypatch.undo()
    assert rs_malformed.passed is False
    assert "MALFORMED_RESULT" in rs_malformed.error_codes

    # SEC-AESE-014: Cargo libtest stdout injection, FAILED with 0 failed, and measured rejected
    with pytest.raises(ValueError, match="disagree"):
        parse_cargo_summary_inventory(
            "running 1 test\n"
            "test real_test ... ok\n"
            "test deleted_sec_test ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
    with pytest.raises(ValueError, match="FAILED"):
        parse_cargo_summary_inventory(
            "running 1 test\n"
            "test real_test ... ok\n"
            "test result: FAILED. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
    with pytest.raises(ValueError, match="measured"):
        parse_cargo_summary_inventory(
            "running 2 tests\n"
            "test real_test ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 1 measured; 0 filtered out; finished in 0.00s\n"
        )

    # SEC-AESE-018: out-of-workspace baseline_junit_xml rejected without reading or leaking test names
    secret_xml = outside03 / "secret_host.xml"
    secret_xml.write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="host.SecretModule" name="test_secret_credential_check"/></testsuite>',
        encoding="utf-8",
    )
    r_base_esc = verify_change_gate(
        ws03,
        changed_files=["pkg/sut.py"],
        test_targets=["tests/test_ok.py"],
        baseline_junit_xml=str(secret_xml),
        run_mutation_gate=False,
        db_path=tmp_path / "sec18.sqlite3",
    )
    assert r_base_esc["ok"] is False
    assert "PATH_ESCAPE_REJECTED" in cast(list[str], r_base_esc["error_codes"])
    assert "test_secret_credential_check" not in json.dumps(r_base_esc)

    # SEC-AESE-020: git ref flag injection (--no-checkout) and overlay drive-relative/symlink escape rejected
    ws20 = tmp_path / "ws20"
    ws20.mkdir()
    (ws20 / "README.md").write_text("init\n", encoding="utf-8")
    _init_git_repo(ws20)
    with pytest.raises(ValueError, match="ref must not start with '-'"):
        DisposableWorktree(ws20, ref="--no-checkout")
    rg_flag = run_red_green_check(ws20, ["tests/test_ok.py"], base_ref="--no-checkout")
    assert rg_flag.passed is False
    assert "INVALID_BASE_REF" in rg_flag.error_codes
    dst20 = tmp_path / "dst20"
    dst20.mkdir()
    with pytest.raises(ValueError):
        _copy_overlay_files(ws20, dst20, ["C:drive_relative.py"])
