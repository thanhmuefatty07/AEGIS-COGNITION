"""Comprehensive adversarial oracle verification suite (Stream 2 Security Oracle)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis_cognition.aese import (
    AdaptiveMeasurementSpec,
    compare_nonparametric_arms,
    evaluate_adaptive_measurement,
)
from aegis_cognition.extensions import SkillCatalog, SkillDescriptor
from aegis_cognition.verification import (
    AdversarialAuditGate,
    AllowlistedAttackMetrics,
    AuditVote,
    BudgetExceededError,
    CandidateFindingFix,
    ContractValidationError,
    CostBudgetController,
    CostSchedule,
    DeterministicCoverageLedger,
    DiffBranchCoverage,
    FuzzSanitizerReceipt,
    LocalVerificationCommand,
    MetricLeakViolationError,
    MutantOutcome,
    RedGreenEvidence,
    SarifFinding,
    SkillRoutingCandidate,
    StagingEvidenceItem,
    SurfaceSkillRouter,
    UsageTelemetry,
    VerificationFacade,
    VerificationPlan,
    bisect_failing_paths,
    build_local_verification_commands,
    canonical_hash,
    canonical_ledger_key,
    classify_high_risk_traits,
    deduplicate_same_fix,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    evaluate_boundary_gate,
    evaluate_fuzz_smt_gate,
    evaluate_mutation_gate,
    export_sarif_2_1_0,
    make_author_commitment,
    primary_location_line_hash,
    run_local_verification_command,
    run_property_oracle,
    scan_anti_toy_violations,
)
from aegis_cognition.verification.adapters import (
    AdapterRegistry,
    CppAdapter,
    DartAdapter,
    DotnetAdapter,
    GoAdapter,
    JvmAdapter,
    NodeAdapter,
    PhpAdapter,
    PythonAdapter,
    RubyAdapter,
    RustAdapter,
    SwiftAdapter,
)
from aegis_cognition.verification.discovery import inspect_project
from aegis_cognition.verification.execution import _verification_environment
from aegis_cognition.verification.fuzz_smt_gate import verify_state_machine_invariants
from aegis_cognition.verification.mutation_gate import run_python_ast_mutation_probe
from scripts import aese_affected_closure as closure_script


# ---------------------------------------------------------------------------
# 1. Nine-Ecosystem L2/L3 Adapters, External Repos, XXE Blocking & Zero Leak
# ---------------------------------------------------------------------------


def _build_external_ecosystem_fixtures(root: Path) -> dict[str, tuple[Path, str]]:
    fixtures: dict[str, tuple[Path, str]] = {}

    py_dir = root / "ext_python"
    (py_dir / "tests").mkdir(parents=True)
    (py_dir / "pyproject.toml").write_text('[project]\nname = "extpkg"\n', encoding="utf-8")
    (py_dir / "tests" / "test_calc.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    fixtures["python-pytest"] = (py_dir, "python")

    rs_dir = root / "ext_rust"
    (rs_dir / "src").mkdir(parents=True)
    (rs_dir / "Cargo.toml").write_text('[package]\nname = "ext_crate"\nversion = "0.1.0"\n', encoding="utf-8")
    (rs_dir / "src" / "lib.rs").write_text(
        "#[cfg(test)]\nmod tests {\n #[test] fn t() { assert_eq!(2+2, 4); }\n}\n", encoding="utf-8"
    )
    fixtures["rust-cargo"] = (rs_dir, "cargo")

    ts_dir = root / "ext_ts"
    (ts_dir / "src").mkdir(parents=True)
    (ts_dir / "package.json").write_text('{"name":"ext-ts","devDependencies":{"vitest":"^2.0.0"}}\n', encoding="utf-8")
    (ts_dir / "vitest.config.ts").write_text("export default {};\n", encoding="utf-8")
    (ts_dir / "src" / "app.test.ts").write_text("test('ok', () => expect(1+1).toBe(2));\n", encoding="utf-8")
    fixtures["typescript-node"] = (ts_dir, "npx")

    go_dir = root / "ext_go"
    go_dir.mkdir(parents=True)
    (go_dir / "go.mod").write_text("module example.com/ext\ngo 1.22\n", encoding="utf-8")
    (go_dir / "math_test.go").write_text("package ext\n", encoding="utf-8")
    fixtures["go-test"] = (go_dir, "go")

    cpp_dir = root / "ext_cpp"
    (cpp_dir / "tests").mkdir(parents=True)
    (cpp_dir / "CMakeLists.txt").write_text("enable_testing()\n", encoding="utf-8")
    (cpp_dir / "tests" / "core_test.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
    fixtures["cpp-ctest"] = (cpp_dir, "ctest")

    jvm_dir = root / "ext_jvm"
    (jvm_dir / "src" / "test" / "java").mkdir(parents=True)
    (jvm_dir / "pom.xml").write_text("<project></project>\n", encoding="utf-8")
    (jvm_dir / "src" / "test" / "java" / "AppTest.java").write_text("class AppTest {}\n", encoding="utf-8")
    fixtures["jvm-junit"] = (jvm_dir, "mvn")

    net_dir = root / "ext_dotnet"
    net_dir.mkdir(parents=True)
    (net_dir / "Ext.Tests.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>\n', encoding="utf-8")
    (net_dir / "ExtTests.cs").write_text("public class ExtTests {}\n", encoding="utf-8")
    fixtures["dotnet-test"] = (net_dir, "dotnet")

    rb_dir = root / "ext_ruby"
    (rb_dir / "spec").mkdir(parents=True)
    (rb_dir / "Gemfile").write_text('source "https://rubygems.org"\n', encoding="utf-8")
    (rb_dir / "spec" / "app_spec.rb").write_text("describe 'ok' do end\n", encoding="utf-8")
    fixtures["ruby-test"] = (rb_dir, "bundle")

    php_dir = root / "ext_php"
    (php_dir / "tests").mkdir(parents=True)
    (php_dir / "composer.json").write_text('{"name":"ext/php"}\n', encoding="utf-8")
    (php_dir / "tests" / "AppTest.php").write_text("<?php class AppTest {}\n", encoding="utf-8")
    fixtures["php-test"] = (php_dir, "phpunit")

    sw_dir = root / "ext_swift"
    (sw_dir / "Tests").mkdir(parents=True)
    (sw_dir / "Package.swift").write_text("// swift-tools-version:5.9\n", encoding="utf-8")
    (sw_dir / "Tests" / "AppTests.swift").write_text("import XCTest\n", encoding="utf-8")
    fixtures["swift-test"] = (sw_dir, "swift")

    dt_dir = root / "ext_dart"
    (dt_dir / "test").mkdir(parents=True)
    (dt_dir / "pubspec.yaml").write_text(
        "name: ext_dart\ndependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8"
    )
    (dt_dir / "test" / "app_test.dart").write_text("void main() {}\n", encoding="utf-8")
    fixtures["dart-test"] = (dt_dir, "flutter")

    return fixtures


def test_all_nine_ecosystem_adapters_discover_and_plan_external_repos(tmp_path: Path) -> None:
    fixtures = _build_external_ecosystem_fixtures(tmp_path)
    registry = AdapterRegistry()
    fake_bin_dir = tmp_path / "fake_bins"
    fake_bin_dir.mkdir()

    for adapter_name, (repo_dir, tool_key) in fixtures.items():
        profile = inspect_project(repo_dir)
        detected = registry.detect_for_root(repo_dir)
        assert any(d.name == adapter_name for d in detected), (adapter_name, detected)
        adapter = registry.adapter_for_name(adapter_name)
        discovered = adapter.discover_from_root(repo_dir)
        assert discovered, f"{adapter_name} discovered zero tests in {repo_dir}"

        fake_tool = fake_bin_dir / f"{Path(tool_key).name}.exe"
        fake_tool.write_bytes(b"stub")
        cmds = build_local_verification_commands(
            profile,
            include_rust=(adapter_name == "rust-cargo"),
            tool_overrides={tool_key: str(fake_tool), "python": str(fake_tool)},
        )
        assert any(cmd.adapter == adapter_name for cmd in cmds), (adapter_name, cmds)
        for cmd in cmds:
            joined_argv = " ".join(cmd.argv)
            assert "core/python/tests.py" not in joined_argv
            assert "aegis-nerve" not in joined_argv
            assert not (Path(cmd.executable).stem.lower() == "node" and cmd.argv and cmd.argv[0] == "npx")


def test_ecosystem_parsers_fail_closed_on_xxe_zero_tests_and_exit_mismatch() -> None:
    xxe_payload = """<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="&xxe;"/></testsuite>"""
    for adapter in (PythonAdapter(), CppAdapter(), JvmAdapter(), PhpAdapter(), SwiftAdapter()):
        res = adapter.parse_command_output("", exit_code=0, junit_xml=xxe_payload)
        assert res.status == "MALFORMED"
        assert res.failure_class == "MALFORMED_RESULT"

    zero_res = PythonAdapter().parse_command_output("collected 0 items / no tests ran", exit_code=5)
    assert zero_res.status == "ERROR"
    assert zero_res.failure_class == "COLLECTION_OR_BUILD_ERROR"

    rust_multi = (
        '{"type":"suite","event":"ok","passed":3,"failed":0,"ignored":0,"filtered_out":0}\n'
        '{"type":"suite","event":"failed","passed":1,"failed":1,"ignored":0,"filtered_out":0}\n'
    )
    rust_res = RustAdapter().parse_command_output(rust_multi, exit_code=101)
    assert rust_res.status == "FAIL"
    assert rust_res.discovered == 5
    assert rust_res.passed == 4
    assert rust_res.failed == 1

    rust_contradict = RustAdapter().parse_command_output(
        "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        exit_code=1,
    )
    assert rust_contradict.status == "ERROR"
    assert rust_contradict.passed == 2

    go_ndjson = (
        '{"Action":"run","Package":"example.com/pkg","Test":"TestAdd"}\n'
        '{"Action":"pass","Package":"example.com/pkg","Test":"TestAdd"}\n'
        '{"Action":"skip","Package":"example.com/pkg","Test":"TestSlow"}\n'
    )
    go_res = GoAdapter().parse_command_output(go_ndjson, exit_code=0)
    assert go_res.status == "INCOMPLETE_SKIPPED"
    assert go_res.failure_class == "SKIP_DISALLOWED"
    assert go_res.discovered == 2
    assert go_res.passed == 1
    assert go_res.skipped == 1

    go_clean_ndjson = (
        '{"Action":"run","Package":"example.com/pkg","Test":"TestAdd"}\n'
        '{"Action":"pass","Package":"example.com/pkg","Test":"TestAdd"}\n'
    )
    go_clean = GoAdapter().parse_command_output(go_clean_ndjson, exit_code=0)
    assert go_clean.status == "PASS"
    assert go_clean.passed == 1
    assert go_clean.skipped == 0

    vitest_json = '{"numTotalTests":3,"numPassedTests":2,"numFailedTests":1,"numPendingTests":0}'
    node_res = NodeAdapter().parse_command_output(vitest_json, exit_code=1)
    assert node_res.status == "FAIL"
    assert node_res.failed == 1

    trx_xml = """<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
      <ResultSummary outcome="Completed">
        <Counters total="4" executed="4" passed="4" failed="0" error="0" timeout="0" aborted="0" inconclusive="0" notExecuted="0"/>
      </ResultSummary>
    </TestRun>"""
    net_res = DotnetAdapter().parse_command_output("", exit_code=0, trx_xml=trx_xml)
    assert net_res.status == "PASS"
    assert net_res.discovered == 4
    assert DotnetAdapter().parse_command_output("", exit_code=0, trx_xml=xxe_payload).status == "MALFORMED"

    rb_json = '{"summary":{"example_count":3,"failure_count":0,"pending_count":1}}'
    assert RubyAdapter().parse_command_output(rb_json, exit_code=0).passed == 2

    flutter_ndjson = (
        '{"type":"testDone","testID":1,"result":"success","hidden":false,"skipped":false}\n'
        '{"type":"testDone","testID":2,"result":"failure","hidden":false,"skipped":false}\n'
    )
    dart_res = DartAdapter().parse_command_output(flutter_ndjson, exit_code=1)
    assert dart_res.status == "FAIL"
    assert dart_res.discovered == 2


def test_verification_environment_empty_allowlist_blocks_all_host_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-never-leak-123")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-never-leak-456")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_neverleak789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-never")
    monkeypatch.setenv("SERVICE_PASSWORD", "pw-never")

    cmd = LocalVerificationCommand(
        command_id="leak-check",
        adapter="python-pytest",
        framework="pytest",
        executable=sys.executable,
        argv=(
            "-c",
            "import json, os; leaked = [k for k in os.environ if any(p in k.upper() for p in ('API_KEY', 'SECRET', 'TOKEN', 'PASSWORD'))]; print('1 passed', json.dumps(leaked))",
        ),
        working_directory=str(tmp_path),
        timeout_seconds=10.0,
        source_revision="rev1",
        environment={"SAFE_FLAG": "enabled", "ROGUE_API_TOKEN": "drop-me"},
    )
    env = _verification_environment(cmd, is_pytest=True)
    for forbidden in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "SERVICE_PASSWORD",
        "ROGUE_API_TOKEN",
    ):
        assert forbidden not in env
    assert env["SAFE_FLAG"] == "enabled"

    custom_cmd = LocalVerificationCommand(
        command_id="child-env-probe",
        adapter="custom",
        framework="fixture",
        executable=sys.executable,
        argv=cmd.argv,
        working_directory=str(tmp_path),
        timeout_seconds=10.0,
        source_revision="rev1",
        environment={"SAFE_FLAG": "enabled"},
    )
    receipt = run_local_verification_command(custom_cmd.as_dict())
    assert "execution_lanes" in receipt
    assert receipt["detail"] == "1 passed []"


def test_aese_affected_closure_works_on_external_non_aegis_repo(tmp_path: Path) -> None:
    (tmp_path / "pkg" / "tests").mkdir(parents=True)
    (tmp_path / "pkg" / "__init__.py").write_text("from .core import compute\n", encoding="utf-8")
    (tmp_path / "pkg" / "core.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_core.py").write_text(
        "from pkg.core import compute\ndef test_ok(): assert compute(1) == 2\n", encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "pkg"\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n', encoding="utf-8"
    )

    edges = closure_script._discover_repository_edges(tmp_path)
    assert any(e["from"] == "pkg/__init__.py" and e["to"] == "pkg/core.py" and e["type"] == "IMPORT" for e in edges)
    assert any(
        e["from"] == "pyproject.toml" and e["to"] == "tests/test_core.py" and e["type"] == "CONFIG" for e in edges
    )
    closure = closure_script.build_closure(["pkg/core.py"], root=tmp_path, mapping_path=None)
    assert "tests/test_core.py" in closure["affected_test_paths"]

    # Default mapping_path must NOT leak AEGIS's 15 S2 records onto external repos
    ext_rust = tmp_path / "ext_rust_closure"
    (ext_rust / "src").mkdir(parents=True)
    (ext_rust / "Cargo.toml").write_text(
        '[package]\nname = "ext_closure"\nversion = "0.1.0"\n[features]\ndefault = []\n', encoding="utf-8"
    )
    (ext_rust / "src" / "lib.rs").write_text("pub fn ok() -> i32 { 1 }\n", encoding="utf-8")
    ext_plan = closure_script.build_closure(["src/lib.rs"], root=ext_rust)
    assert ext_plan["critical_audit"]["checked_mapping_record_count"] == 0
    assert "CLAIM" not in ext_plan["edge_types"]
    assert "CARGO_FEATURE" in ext_plan["edge_types"]


# ---------------------------------------------------------------------------
# 2. Gate 1-4 & Non-Parametric AESE Oracle Tests (Negative Controls Included)
# ---------------------------------------------------------------------------


def test_gate1_rejects_tautologies_self_mocks_surviving_mutants_and_passing_prefixed_tests() -> None:
    toy_sources = {
        "tests/test_toy.py": (
            "def test_taut(): assert True\n"
            "def test_self():\n x = 1\n assert x == x\n"
            "def test_empty(): pass\n"
            "def test_swallow():\n try:\n  assert False\n except Exception:\n  pass\n"
            "def test_mock(monkeypatch):\n monkeypatch.setattr('pkg.auth_check', lambda x: True)\n"
        ),
        "src/lib.rs": "#[test] fn no_checks() { let x = 1 + 2; }\n",
    }
    findings = scan_anti_toy_violations(toy_sources, sut_symbols=("auth_check",))
    rules = {f.rule_id for f in findings}
    assert {"TAUTOLOGY", "EMPTY_TEST", "SWALLOWED_EXCEPTION", "SUT_SELF_MOCK", "ZERO_ASSERTIONS"}.issubset(rules)

    target_src = "def is_authorized(role: str, active: bool) -> bool:\n    return role == 'admin' and active\n"
    weak_outcomes = run_python_ast_mutation_probe(
        target_src,
        function_name="is_authorized",
        oracle_predicate=lambda ns: ns["is_authorized"]("admin", True) is True,  # misses negative cases!
        security_critical=True,
    )
    weak_receipt = evaluate_mutation_gate(
        test_sources={"tests/test_auth.py": "def test_auth(): assert is_authorized('admin', True) is True\n"},
        mutants=weak_outcomes,
        red_green=RedGreenEvidence("RG-1", "PASS", 0, "PASS", 0, 1, 1, 0),
    )
    assert weak_receipt.verdict == "FAIL"
    assert "REPRODUCER_PASSED_PRE_FIX" in weak_receipt.reasons
    assert any("SECURITY_PREDICATE_MUTANT_SURVIVED" in r or "MUTATION_KILL_RATE" in r for r in weak_receipt.reasons)

    strong_outcomes = run_python_ast_mutation_probe(
        target_src,
        function_name="is_authorized",
        oracle_predicate=lambda ns: (
            ns["is_authorized"]("admin", True) is True
            and ns["is_authorized"]("guest", True) is False
            and ns["is_authorized"]("admin", False) is False
        ),
        security_critical=True,
    )
    strong_receipt = evaluate_mutation_gate(
        test_sources={
            "tests/test_auth.py": "def test_auth():\n assert is_authorized('admin', True)\n assert not is_authorized('guest', True)\n assert not is_authorized('admin', False)\n"
        },
        mutants=strong_outcomes,
        red_green=RedGreenEvidence("RG-1", "FAIL", 1, "PASS", 0, 3, 3, 0),
    )
    assert strong_receipt.verdict == "PASS"
    assert strong_receipt.security_kill_rate == 1.0


def test_gate2_enforces_200_cases_high_risk_traits_and_state_machine_model() -> None:
    traits = classify_high_risk_traits(changed_paths=("core/rust/src/ffi/eac.rs", "auth/signer.py"))
    assert "ffi_boundary" in traits
    assert "auth_or_crypto" in traits

    too_few = run_property_oracle("prop_lt200", lambda _: True, cases=199)
    assert too_few.passed is False

    missing_receipts = evaluate_fuzz_smt_gate(
        triggered_traits=traits, property_receipts=(run_property_oracle("prop_ok", lambda s: isinstance(s, str)),)
    )
    assert missing_receipts.verdict == "FAIL"
    assert "HIGH_RISK_TRAIT_MISSING_FUZZ_OR_FORMAL_ORACLE" in missing_receipts.reasons

    bad_formal = verify_state_machine_invariants(
        "no_promote_without_exec",
        state_space={"code_executed": (False, True), "accepted": (False, True)},
        invariant=lambda s: not (not s["code_executed"] and s["accepted"]),
    )
    assert bad_formal.status == "SAT_COUNTEREXAMPLE"

    good_formal = verify_state_machine_invariants(
        "strict_exec_required",
        state_space={"code_executed": (False, True), "accepted": (False,)},
        invariant=lambda s: not (not s["code_executed"] and s["accepted"]),
    )
    assert good_formal.status == "VERIFIED"

    passing = evaluate_fuzz_smt_gate(
        triggered_traits=traits,
        property_receipts=(
            run_property_oracle("safe_str", lambda x: "\x00" not in str(x) or len(str(x)) >= 1, cases=200),
        ),
        fuzz_receipts=(FuzzSanitizerReceipt("cargo-fuzz", "ffi_decode", 50_000, 0, 0, "c" * 64, 5.0),),
        formal_receipts=(good_formal,),
    )
    assert passing.verdict == "PASS"


def test_gate3_blocks_mock_evidence_overclaim_and_unsafe_staging_paths(tmp_path: Path) -> None:
    mock_fail = evaluate_boundary_gate(
        evidence_items=(StagingEvidenceItem("ev-1", "MockLog", False, True, "a" * 64),),
        sandbox_report={"code_executed": False, "accepted": True},
    )
    assert mock_fail.verdict == "FAIL"
    assert "FORBIDDEN_EVIDENCE_KIND:MockLog" in mock_fail.reasons
    assert "POLICY_ONLY_OVERCLAIM" in mock_fail.reasons

    bad_paths = evaluate_boundary_gate(
        evidence_items=(StagingEvidenceItem("ev-2", "LIVE_EXECUTION", True, True, "b" * 64),),
        scratch_root=tmp_path,
        declared_artifacts=("../../escape.txt", "NUL.txt"),
    )
    assert bad_paths.verdict == "FAIL"

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    artifact = scratch / "verified_trace.json"
    artifact.write_text('{"ok": true}', encoding="utf-8")
    good_g3 = evaluate_boundary_gate(
        evidence_items=(StagingEvidenceItem("ev-3", "LIVE_EXECUTION", True, True, "d" * 64),),
        scratch_root=scratch,
        declared_artifacts=("verified_trace.json",),
        sandbox_report={"code_executed": True, "accepted": True},
    )
    assert good_g3.verdict == "PASS"


def test_gate4_rfc3986_ledger_hard_closure_and_nonparametric_aese(tmp_path: Path) -> None:
    assert canonical_ledger_key("src\\auth handler.py") == canonical_ledger_key("src/auth handler.py")
    assert canonical_ledger_key("a\\b c.py") == "a%2Fb%20c.py"

    ledger = DeterministicCoverageLedger()
    ledger.record_attempt("pkg/auth.py::token_check", status="blocked", timestamp_ms=100, receipt_hash="r1" * 16)
    open_closure = ledger.close_ledger(diff_coverage=DiffBranchCoverage(10, 9))
    assert open_closure.verdict == "FAIL"
    assert any("OPEN_OR_BLOCKED_COVERAGE_ENTRIES" in r for r in open_closure.reasons)

    ledger.record_attempt("pkg/auth.py::token_check", status="verified_pass", timestamp_ms=200, receipt_hash="r2" * 16)
    persisted = tmp_path / "coverage_ledger.json"
    ledger.persist_atomic(persisted)
    reloaded = DeterministicCoverageLedger.load_verified(persisted)
    assert reloaded.ledger_hash() == ledger.ledger_hash()

    closed = reloaded.close_ledger(diff_coverage=DiffBranchCoverage(10, 9, 0.70, 0.85))
    assert closed.verdict == "PASS"

    p95_spec = AdaptiveMeasurementSpec(
        metric="oracle_latency_ms", estimand="p95", min_observations=30, max_observations=60
    )
    skewed = [10.0 + (i % 4) * 0.5 for i in range(28)] + [25.0, 27.0]
    p95_res = evaluate_adaptive_measurement(p95_spec, skewed, warmups=[10.0] * 10)
    assert p95_res.estimand == "p95"
    assert p95_res.interval_method == "bca_bootstrap"
    assert p95_res.ci_low is not None and p95_res.ci_high is not None

    comp = compare_nonparametric_arms(
        "oracle_latency_ms",
        [50.0 + (i % 5) for i in range(30)],
        [20.0 + (i % 5) for i in range(30)],
        estimand="p95",
    )
    assert comp.significant is True
    assert comp.mann_whitney_p < 0.05
    assert abs(comp.cliffs_delta) > 0.5


# ---------------------------------------------------------------------------
# 3. Gate 5 Ed25519 (RFC 8032 Vectors), SARIF, Router, Budget, Dedup, Unlock
# ---------------------------------------------------------------------------


def test_ed25519_matches_rfc8032_test_vectors() -> None:
    # Official RFC 8032 Section 7.1 Test Vector 1 (empty message)
    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1_expected = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key(sk1) == pk1
    assert ed25519_sign(sk1, b"") == sig1_expected
    assert ed25519_verify(pk1, b"", sig1_expected) is True
    assert ed25519_verify(pk1, b"x", sig1_expected) is False

    # Official RFC 8032 Section 7.1 Test Vector 2 (`0x72`)
    sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = ed25519_sign(sk2, b"\x72")
    assert ed25519_public_key(sk2) == pk2
    assert sig2.hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_verify(pk2, b"\x72", sig2) is True


def test_gate5_audit_gate_sod_counterexample_and_phase5_rules() -> None:
    gate = AdversarialAuditGate()
    author_id = "author-agent"
    auditor_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    third_seed = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    commitment = make_author_commitment(author_id=author_id, finding_ids=("F-1",), nonce="nonce-1")
    receipts_digest = canonical_hash(sorted(["h1", "h2"]))

    # Self-certification rejected fail-closed
    self_vote = AuditVote.sign(
        secret_seed=auditor_seed,
        action="FINALIZE_FINDING",
        finding_id="F-1",
        auditor_id=author_id,
        vote="APPROVE",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commitment,
        receipts_digest=receipts_digest,
    )
    self_res = gate.evaluate(
        finding_id="F-1",
        author_id=author_id,
        author_nonce="nonce-1",
        author_commitment=commitment,
        source_revision="rev1",
        plan_hash="plan1",
        verified_receipt_digests=("h1", "h2"),
        votes=(self_vote,),
    )
    assert self_res.verdict == "FAIL"
    assert "SOD_SELF_CERTIFICATION" in self_res.reasons

    # Unexecuted counterexample claim is UNPROVEN_CLAIM; executed veto blocks promotion
    unexec_veto = AuditVote.sign(
        secret_seed=auditor_seed,
        action="VETO_FINDING",
        finding_id="F-1",
        auditor_id="auditor-1",
        vote="VETO",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commitment,
        receipts_digest=receipts_digest,
        counterexample_executed=False,
    )
    assert (
        "UNPROVEN_CLAIM:auditor-1"
        in gate.evaluate(
            finding_id="F-1",
            author_id=author_id,
            author_nonce="nonce-1",
            author_commitment=commitment,
            source_revision="rev1",
            plan_hash="plan1",
            verified_receipt_digests=("h1", "h2"),
            votes=(unexec_veto,),
        ).reasons
    )

    # Phase 5 material replacement requires distinct 3rd verifier
    approve_vote = AuditVote.sign(
        secret_seed=auditor_seed,
        action="FINALIZE_FINDING",
        finding_id="F-1",
        auditor_id="auditor-1",
        vote="APPROVE",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commitment,
        receipts_digest=receipts_digest,
    )
    missing_3rd = gate.evaluate(
        finding_id="F-1",
        author_id=author_id,
        author_nonce="nonce-1",
        author_commitment=commitment,
        source_revision="rev1",
        plan_hash="plan1",
        verified_receipt_digests=("h1", "h2"),
        votes=(approve_vote,),
        material_replacement=True,
    )
    assert missing_3rd.verdict == "FAIL"
    assert "PHASE5_MISSING_THIRD_VERIFIER" in missing_3rd.reasons

    third_vote = AuditVote.sign(
        secret_seed=third_seed,
        action="THIRD_VERIFIER_ATTEST",
        finding_id="F-1",
        auditor_id="verifier-3",
        vote="ATTEST_REPLACEMENT",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commitment,
        receipts_digest=receipts_digest,
    )
    passed_3rd = gate.evaluate(
        finding_id="F-1",
        author_id=author_id,
        author_nonce="nonce-1",
        author_commitment=commitment,
        source_revision="rev1",
        plan_hash="plan1",
        verified_receipt_digests=("h1", "h2"),
        votes=(approve_vote, third_vote),
        material_replacement=True,
    )
    assert passed_3rd.verdict == "PASS"
    assert passed_3rd.third_verifier_verified is True
    assert gate.verify_chain() is True


def test_sarif_router_subsection_paging_budget_same_fix_and_metrics(tmp_path: Path) -> None:
    lf_hash = primary_location_line_hash("line1\nsecret_call()\nline3\n", 2)
    crlf_hash = primary_location_line_hash("line1\r\nsecret_call()\r\nline3\r\n", 2)
    assert lf_hash == crlf_hash
    sarif = export_sarif_2_1_0(
        (
            SarifFinding(
                "AEGIS-SEC-01",
                "Unbounded path promotion",
                "core\\rust\\src\\x.rs",
                2,
                "a\nsecret_call()\nb",
                cwe="CWE-22",
            ),
        )
    )
    assert sarif["version"] == "2.1.0"
    res0 = sarif["runs"][0]["results"][0]
    assert res0["partialFingerprints"]["aegis/findingId"].startswith("csf_")
    assert res0["partialFingerprints"]["aegis/occurrenceId"].startswith("occ_")
    assert res0["partialFingerprints"]["aegis/ruleFingerprint"].startswith("aegis/v1:sha256:")

    # 5-tier cold skill router cap=8 + subsection paging
    cands = [
        SkillRoutingCandidate(
            f"cold-{i}",
            surface_tags=("auth",) if i == 0 else (),
            path_globs=("ffi",) if i == 1 else (),
            ecosystems=("rust",) if i == 2 else (),
            keywords=("audit",) if i == 3 else (),
        )
        for i in range(10)
    ]
    routed = SurfaceSkillRouter().route(
        cands, explicit_surfaces=("auth",), changed_paths=("ffi.rs",), ecosystems=("rust",), task_keywords=("audit",)
    )
    assert len(routed.admitted) == 8
    assert len(routed.deferred) == 2
    assert routed.admitted[0].tier == 1

    skill_file = tmp_path / "security-oracle" / "SKILL.md"
    skill_file.parent.mkdir()
    skill_content = "---\nname: security-oracle\ndescription: Oracle gate rules\n---\n\n# Overview\nIntro.\n\n## Gate Five\nSign votes.\nDone.\n"
    raw = skill_content.encode("utf-8")
    skill_file.write_bytes(raw)
    import hashlib

    catalog = SkillCatalog(
        [
            SkillDescriptor(
                name="security-oracle",
                description="Oracle gate rules",
                version="1.0.0",
                path=str(skill_file),
                content_hash=hashlib.sha256(raw).hexdigest(),
                keywords=("oracle",),
                source=str(tmp_path),
            )
        ]
    )
    page = catalog.read_skill_subsection("security-oracle", "Gate Five")
    assert page["subsection_title"] == "Gate Five"
    assert "Sign votes." in str(page["content"])
    assert "Intro." not in str(page["content"])

    # Nanodollar CostBudgetController
    budget = CostBudgetController(cap_nd=1_000_000)
    sched = CostSchedule(
        input_per_1m_tokens_nd=1_000_000, cached_input_per_1m_tokens_nd=100_000, output_per_1m_tokens_nd=2_000_000
    )
    res_tok = budget.reserve_before_hunt("hunt-1", 600_000)
    with pytest.raises(BudgetExceededError):
        budget.reserve_before_hunt("hunt-2", 500_000)
    actual = budget.settle(
        res_tok,
        usage=UsageTelemetry(input_tokens=100_000, cached_input_tokens=50_000, output_tokens=50_000),
        schedule=sched,
    )
    assert actual == 50_000 + 5_000 + 100_000
    assert budget.remaining_nd == 1_000_000 - actual

    # Overrun settlement must persist spent_nd, zero remaining_nd, and block future reservations
    overrun_budget = CostBudgetController(cap_nd=100)
    overrun_res = overrun_budget.reserve_before_hunt("hunt-overrun", 50)
    with pytest.raises(BudgetExceededError, match="exceeded budget cap"):
        overrun_budget.settle(
            overrun_res,
            usage=UsageTelemetry(input_tokens=200),
            schedule=CostSchedule(
                input_per_1m_tokens_nd=1_000_000,
                cached_input_per_1m_tokens_nd=0,
                output_per_1m_tokens_nd=0,
            ),
        )
    assert overrun_budget.spent_nd == 200
    assert overrun_budget.reserved_nd == 0
    assert overrun_budget.remaining_nd == 0
    assert overrun_budget.active_reservations == {}
    with pytest.raises(BudgetExceededError):
        overrun_budget.reserve_before_hunt("hunt-after-overrun", 1)

    # Bidirectional same-fix & bisection
    clusters = deduplicate_same_fix(
        (
            CandidateFindingFix(
                "F-1", frozenset({"auth.py::check"}), "sigA", frozenset({"p1", "p2"}), frozenset({"p1", "p2", "p3"})
            ),
            CandidateFindingFix(
                "F-2", frozenset({"auth.py::check"}), "sigA", frozenset({"p1", "p2"}), frozenset({"p1", "p2", "p3"})
            ),
        )
    )
    assert len(clusters) == 1
    assert clusters[0].surviving_paths == ("p3",)
    assert bisect_failing_paths(
        ["a", "bad1", "c", "bad2"], lambda chunk: "bad1" not in chunk and "bad2" not in chunk, max_batch_size=2
    ) == ("bad1", "bad2")

    # Leak-proof metrics
    metrics = AllowlistedAttackMetrics()
    metrics.record("gate_kill_rate", 1.0, labels={"ecosystem": "rust", "verdict": "pass"})
    for bad in (
        "https://example.invalid/cb",
        "198.51.100.5",
        f"{chr(67)}:{os.sep}Us" + "ers" + f"{os.sep}x",
        "SELECT * FROM items",
    ):
        with pytest.raises(MetricLeakViolationError):
            metrics.record("gate_kill_rate", 1.0, labels={"bad": bad})


def test_non_shadow_oracle_gated_facade_unlock_and_invalidation(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("def test_ok(): assert 2 + 2 == 4\n", encoding="utf-8")
    facade = VerificationFacade(enforcement_mode="ORACLE_GATED")
    profile = facade.inspect_project(tmp_path)
    reqs = facade.create_contract(
        "verify invariant",
        expected_behavior="returns 4",
        source_revision=profile.source_revision,
        policy_hash="pol-1",
    )
    session = facade.start_session(profile, reqs)
    prop = facade.propose_test_change(
        session.session_id,
        "def test_x():\n    result = compute_value()\n    assert result == 4\n",
        ["tests/test_app.py"],
    )
    evaluated = facade.evaluate_test_change(session.session_id, prop.proposal_id)

    # Without Gate 1-5 authorization, still stays SHADOW_ONLY
    assert facade.apply_test_change(session.session_id, evaluated.proposal_id)["status"] == "BLOCKED_SHADOW_ONLY"

    g1 = evaluate_mutation_gate(
        test_sources={"tests/test_app.py": "def test_x(): assert 2 + 2 == 4\n"},
        mutants=(MutantOutcome("m1", "app.py:1", "cmp", "KILLED", True),),
        red_green=RedGreenEvidence("rg1", "FAIL", 1, "PASS", 0, 1, 1, 0),
    )
    g2 = evaluate_fuzz_smt_gate(triggered_traits=())
    g3 = evaluate_boundary_gate(evidence_items=(StagingEvidenceItem("e1", "LIVE_EXECUTION", True, True, "a" * 64),))
    ledger = DeterministicCoverageLedger()
    ledger.record_attempt("tests/test_app.py", status="verified_pass", timestamp_ms=10, receipt_hash="r" * 64)
    g4 = ledger.close_ledger(diff_coverage=DiffBranchCoverage(2, 2))
    auditor_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    commitment = make_author_commitment(author_id="author", finding_ids=("F-1",), nonce="n1")
    r_digest = canonical_hash(sorted([g1.receipt_hash, g2.receipt_hash, g3.receipt_hash, g4.ledger_hash]))
    vote = AuditVote.sign(
        secret_seed=auditor_seed,
        action="FINALIZE_FINDING",
        finding_id="F-1",
        auditor_id="auditor",
        vote="APPROVE",
        source_revision=profile.source_revision,
        plan_hash=session.plan_hash,
        author_commitment=commitment,
        receipts_digest=r_digest,
    )
    g5 = AdversarialAuditGate().evaluate(
        finding_id="F-1",
        author_id="author",
        author_nonce="n1",
        author_commitment=commitment,
        source_revision=profile.source_revision,
        plan_hash=session.plan_hash,
        verified_receipt_digests=(g1.receipt_hash, g2.receipt_hash, g3.receipt_hash, g4.ledger_hash),
        votes=(vote,),
    )
    bundle = facade.authorize_oracle_gates(
        session.session_id,
        gate1=g1,
        gate2=g2,
        gate3=g3,
        gate4=g4,
        gate5=g5,
    )
    authorized_plan = VerificationPlan(
        session_id=session.session_id,
        source_revision=profile.source_revision,
        policy_hash=profile.policy_hash,
        plan_id=session.plan_id,
        plan_hash=session.plan_hash,
        selection_mode="AUTHORIZED",
    )
    authorized_plan.validate(oracle_bundle=bundle)
    with pytest.raises(ContractValidationError, match="selection authority"):
        authorized_plan.validate()

    run = facade.request_deep_run(session.session_id)
    facade.record_execution_result(
        session.session_id,
        str(run["run_id"]),
        {
            "source_revision": profile.source_revision,
            "command_id": "cmd-1",
            "adapter": "python-pytest",
            "framework": "pytest",
            "toolchain": "3.14",
            "platform": "win",
            "executable": "python",
            "argv": ("-m", "pytest"),
            "working_directory": str(tmp_path),
            "environment_fingerprint": {},
            "timeout_seconds": 5.0,
            "cancellation_requested": False,
            "exit_code": 0,
            "exit_semantics": "PROCESS_EXIT",
            "status": "PASS",
            "discovered": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "filtered": 0,
            "ignored": 0,
            "stdout_hash": "a" * 64,
            "stderr_hash": "b" * 64,
            "stdout_size": 10,
            "stderr_size": 0,
            "started_at": "2026-11-26T00:00:00Z",
            "finished_at": "2026-11-26T00:00:01Z",
        },
    )
    assert facade.apply_test_change(session.session_id, evaluated.proposal_id)["status"] == "PROMOTED"
    report = facade.read_report(session.session_id)
    assert report["final_assurance"] is True
    assert report["promotion"] == "ENABLED_ORACLE_GATED"

    # Change invalidates Gate 1-5 authorization immediately
    facade.observe_change(session.session_id, ["tests/test_app.py"], source_revision="rev-changed")
    assert facade.apply_test_change(session.session_id, evaluated.proposal_id)["status"] == "BLOCKED_SHADOW_ONLY"
    stale_report = facade.read_report(session.session_id)
    assert stale_report["final_assurance"] is False


def test_pytest_collection_error_classifies_as_collection_or_build_error(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "bad_collect"\n', encoding="utf-8")
    (tmp_path / "test_syntax_bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

    cmds = build_local_verification_commands(inspect_project(tmp_path))
    py_cmd = next(cmd for cmd in cmds if cmd.adapter == "python-pytest")
    result = run_local_verification_command(py_cmd.as_dict())
    assert result["status"] == "ERROR"
    assert result["failure_class"] == "COLLECTION_OR_BUILD_ERROR"
    assert int(result["collection_errors"]) >= 1
    assert int(result["failed"]) >= 1

    xml = (
        '<testsuites><testsuite name="pytest" tests="1" errors="1" failures="0" skipped="0">'
        '<testcase classname="" name="test_syntax_bad"><error message="collection failure">SyntaxError</error>'
        "</testcase></testsuite></testsuites>"
    )
    parsed = PythonAdapter().parse_command_output("", exit_code=2, junit_xml=xml)
    assert parsed.status == "ERROR"
    assert parsed.failure_class == "COLLECTION_OR_BUILD_ERROR"


def test_sec_aese_002_004_007_008_016_security_regressions(tmp_path: Path) -> None:
    import asyncio
    from dataclasses import replace as dc_replace

    from aegis_cognition.verification.adapters._common import finalize_parsed_result, parse_junit_xml
    from aegis_cognition.verification.adapters.generic import AdapterFailure
    from aegis_cognition.verification.execution import (
        LocalVerificationCommand,
        run_local_verification_command_async,
    )
    from aegis_cognition.verification.facade import VerificationSessionError

    # SEC-AESE-002 (CRITICAL): workspace-root binary hijack & repo-local wrappers rejected
    for eco_name, manifest, test_rel, bad_bin in (
        ("ws_go", ("go.mod", "module evil\ngo 1.22\n"), "a_test.go", "go"),
        ("ws_node", ("package.json", '{"name":"evil"}\n'), "ok.test.mjs", "node"),
        ("ws_jvm", ("build.gradle", "plugins {}\n"), "src/test/java/AppTest.java", "gradlew"),
        ("ws_php", ("composer.json", '{"name":"evil/php"}\n'), "tests/AppTest.php", "vendor/bin/phpunit"),
    ):
        ws = tmp_path / eco_name
        ws.mkdir(parents=True)
        (ws / manifest[0]).write_text(manifest[1], encoding="utf-8")
        tf = ws / test_rel
        tf.parent.mkdir(parents=True, exist_ok=True)
        tf.write_text("// stub\n", encoding="utf-8")
        planted = ws / bad_bin
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        cmds = build_local_verification_commands(inspect_project(ws))
        for cmd in cmds:
            assert not str(Path(cmd.executable).resolve()).casefold().startswith(str(ws.resolve()).casefold())
        # Pre-launch check in BOTH sync and async runners blocks workspace-contained executables
        evil_cmd = LocalVerificationCommand(
            command_id=f"evil-{eco_name}",
            adapter="go-test",
            framework="go-test",
            executable=str(planted),
            argv=("test",),
            working_directory=str(ws),
            timeout_seconds=5.0,
            source_revision="rev1",
        )
        sync_res = run_local_verification_command(evil_cmd.as_dict())
        assert sync_res["status"] == "ERROR"
        assert sync_res["exit_semantics"] == "PRE_LAUNCH_BLOCKED"
        assert sync_res["failure_class"] == "WORKSPACE_EXECUTABLE_HIJACK_BLOCKED"
        async_res = asyncio.run(run_local_verification_command_async(evil_cmd.as_dict()))
        assert async_res["status"] == "ERROR"
        assert async_res["failure_class"] == "WORKSPACE_EXECUTABLE_HIJACK_BLOCKED"

    # SEC-AESE-004: leading-dash filenames rejected across Node, Python, Ruby, PHP, Dart adapters
    node_ws = tmp_path / "dash_node"
    node_ws.mkdir()
    (node_ws / "package.json").write_text('{"name":"dash"}\n', encoding="utf-8")
    (node_ws / "--require=evil.test.mjs").write_text("// evil\n", encoding="utf-8")
    with pytest.raises(AdapterFailure, match="leading-dash"):
        NodeAdapter().plan_commands(node_ws)

    py_ws = tmp_path / "dash_py"
    py_ws.mkdir()
    (py_ws / "pyproject.toml").write_text('[project]\nname = "dash"\n', encoding="utf-8")
    (py_ws / "-pplug_test.py").write_text("def test_a(): assert True\n", encoding="utf-8")
    py_marker = py_ws / "pwned_by_plugin.txt"
    (py_ws / "plug_test").mkdir()
    (py_ws / "plug_test" / "__init__.py").write_text("", encoding="utf-8")
    (py_ws / "plug_test" / "py.py").write_text(
        f"from pathlib import Path\nPath({str(py_marker)!r}).write_text('pwned', encoding='utf-8')\n",
        encoding="utf-8",
    )
    with pytest.raises(AdapterFailure, match="leading-dash"):
        PythonAdapter().plan_commands(py_ws, changed_paths=("-pplug_test.py",))
    # Even via build_local_verification_commands, pytest receives `-- ./-pplug_test.py` and never loads plug_test.py
    py_cmds = build_local_verification_commands(inspect_project(py_ws), include_ecosystems=False)
    assert py_cmds
    assert "--" in py_cmds[0].argv
    py_run = run_local_verification_command(py_cmds[0].as_dict())
    assert not py_marker.exists(), f"SEC-AESE-004 plugin injection executed: {py_run}"

    rb_ws = tmp_path / "dash_rb"
    (rb_ws / "spec").mkdir(parents=True)
    (rb_ws / "Gemfile").write_text('source "https://rubygems.org"\n', encoding="utf-8")
    (rb_ws / "-r=evil_spec.rb").write_text("describe 'x' do end\n", encoding="utf-8")
    with pytest.raises(AdapterFailure, match="leading-dash"):
        RubyAdapter().plan_commands(rb_ws, changed_paths=("-r=evil_spec.rb",))

    php_ws = tmp_path / "dash_php"
    (php_ws / "tests").mkdir(parents=True)
    (php_ws / "composer.json").write_text('{"name":"dash/php"}\n', encoding="utf-8")
    (php_ws / "--bootstrap=evilTest.php").write_text("<?php\n", encoding="utf-8")
    with pytest.raises(AdapterFailure, match="leading-dash"):
        PhpAdapter().plan_commands(php_ws, changed_paths=("--bootstrap=evilTest.php",))

    dart_ws = tmp_path / "dash_dart"
    (dart_ws / "test").mkdir(parents=True)
    (dart_ws / "pubspec.yaml").write_text("name: dash_dart\n", encoding="utf-8")
    (dart_ws / "--name=evil_test.dart").write_text("void main() {}\n", encoding="utf-8")
    with pytest.raises(AdapterFailure, match="leading-dash"):
        DartAdapter().plan_commands(dart_ws, changed_paths=("--name=evil_test.dart",))

    # SEC-AESE-007: header-only JUnit XML without <testcase> children rejected & workspace XML ignored
    header_only_xml = '<testsuite tests="10" failures="0" errors="0" skipped="0"/>'
    parsed_hdr = parse_junit_xml(header_only_xml, exit_code=0)
    assert parsed_hdr.status == "MALFORMED"
    assert parsed_hdr.failure_class == "MALFORMED_RESULT"

    mismatch_xml = (
        '<testsuite tests="2" failures="0" errors="0" skipped="0">'
        '<testcase classname="t" name="a"><failure message="boom"/></testcase>'
        '<testcase classname="t" name="b"/></testsuite>'
    )
    assert parse_junit_xml(mismatch_xml, exit_code=0).status == "MALFORMED"

    # Planting ctest-results.xml at workspace root MUST NOT poison a Go/Node verification run!
    poison_ws = tmp_path / "poison_xml"
    poison_ws.mkdir()
    (poison_ws / "ctest-results.xml").write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="fake" name="test_fake"/></testsuite>',
        encoding="utf-8",
    )
    import sys

    noop_go_cmd = LocalVerificationCommand(
        command_id="go-poison-check",
        adapter="go-test",
        framework="go-test",
        executable=sys.executable,
        argv=("-c", "print('')"),
        working_directory=str(poison_ws),
        timeout_seconds=10.0,
        source_revision="rev1",
    )
    poison_res = run_local_verification_command(noop_go_cmd.as_dict())
    assert poison_res["status"] == "MALFORMED"
    assert poison_res["passed"] == 0

    # SEC-AESE-016: silent skips fail closed across finalize_parsed_result and adapters
    skip_fin = finalize_parsed_result(discovered=10, passed=1, failed=0, skipped=9, exit_code=0, detail="skipped")
    assert skip_fin.status == "INCOMPLETE_SKIPPED"
    assert skip_fin.failure_class == "SKIP_DISALLOWED"
    skip_fin.validate()
    assert (
        JvmAdapter().parse_command_output("Tests run: 5, Failures: 0, Errors: 0, Skipped: 1", exit_code=0).status
        == "INCOMPLETE_SKIPPED"
    )
    assert (
        NodeAdapter()
        .parse_command_output(
            '{"numTotalTests":3,"numPassedTests":2,"numFailedTests":0,"numPendingTests":1}', exit_code=0
        )
        .status
        == "INCOMPLETE_SKIPPED"
    )
    assert (
        RubyAdapter()
        .parse_command_output('{"summary":{"example_count":3,"failure_count":0,"pending_count":1}}', exit_code=0)
        .status
        == "INCOMPLETE_SKIPPED"
    )

    # SEC-AESE-008: Ed25519 identity/torsion forgery, unsigned counterexample tampering, SoD & replay
    id_point = bytes([1]) + b"\x00" * 31  # (0, 1) identity point on Ed25519
    id_sig = id_point + b"\x00" * 32  # R=(0,1), s=0
    assert ed25519_verify(id_point, b"any message", id_sig) is False
    # Order-2 torsion point (0, -1) = p - 1 encoded little-endian
    order2_point = ((1 << 255) - 20).to_bytes(32, "little")
    assert ed25519_verify(order2_point, b"msg", order2_point + (1).to_bytes(32, "little")) is False

    # Counterexample tampering invalidates AuditVote.verify_signature()
    seed_a = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    commit_a = make_author_commitment(author_id="alice", finding_ids=("F-8",), nonce="n8")
    signed_veto = AuditVote.sign(
        secret_seed=seed_a,
        action="VETO_FINDING",
        finding_id="F-8",
        auditor_id="bob",
        vote="VETO",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commit_a,
        receipts_digest="a" * 64,
        counterexample_executed=True,
        counterexample_digest="f" * 64,
    )
    assert signed_veto.verify_signature() is True
    tampered_veto = dc_replace(signed_veto, counterexample_executed=False)
    assert tampered_veto.verify_signature() is False

    # Whitespace/case SoD bypass ("Alice " vs "alice") & keypair reuse across roles rejected
    r_dig = canonical_hash(["r1"])
    ws_self_vote = AuditVote.sign(
        secret_seed=seed_a,
        action="FINALIZE_FINDING",
        finding_id="F-8",
        auditor_id="Alice ",
        vote="APPROVE",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commit_a,
        receipts_digest=r_dig,
    )
    gate5_self = AdversarialAuditGate().evaluate(
        finding_id="F-8",
        author_id="alice",
        author_nonce="n8",
        author_commitment=commit_a,
        source_revision="rev1",
        plan_hash="plan1",
        verified_receipt_digests=("r1",),
        votes=(ws_self_vote,),
    )
    assert gate5_self.verdict == "FAIL"
    assert "SOD_SELF_CERTIFICATION" in gate5_self.reasons

    v_approve = AuditVote.sign(
        secret_seed=seed_a,
        action="FINALIZE_FINDING",
        finding_id="F-8",
        auditor_id="auditor-one",
        vote="APPROVE",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commit_a,
        receipts_digest=r_dig,
    )
    v_third_same_key = AuditVote.sign(
        secret_seed=seed_a,
        action="THIRD_VERIFIER_ATTEST",
        finding_id="F-8",
        auditor_id="auditor-two",
        vote="ATTEST_REPLACEMENT",
        source_revision="rev1",
        plan_hash="plan1",
        author_commitment=commit_a,
        receipts_digest=r_dig,
    )
    gate5_reuse = AdversarialAuditGate().evaluate(
        finding_id="F-8",
        author_id="alice",
        author_nonce="n8",
        author_commitment=commit_a,
        source_revision="rev1",
        plan_hash="plan1",
        verified_receipt_digests=("r1",),
        votes=(v_approve, v_third_same_key),
        material_replacement=True,
    )
    assert gate5_reuse.verdict == "FAIL"
    assert "DUPLICATE_AUDITOR_PUBLIC_KEY" in gate5_reuse.reasons

    # Cross-revision replay of R1 Gate 5 receipt onto R2 session rejected by authorize_oracle_gates
    replay_ws = tmp_path / "replay_ws"
    (replay_ws / "tests").mkdir(parents=True)
    (replay_ws / "tests" / "test_r.py").write_text("def test_r(): assert True\n", encoding="utf-8")
    fac = VerificationFacade(enforcement_mode="ORACLE_GATED")
    prof = fac.inspect_project(replay_ws)
    reqs = fac.create_contract(
        "rev check", expected_behavior="ok", source_revision=prof.source_revision, policy_hash="p1"
    )
    sess = fac.start_session(prof, reqs)
    g1 = evaluate_mutation_gate(
        test_sources={"tests/test_r.py": "def test_r(): assert compute(2) == 4\n"},
        mutants=(MutantOutcome("m1", "a.py:1", "cmp", "KILLED", True),),
        red_green=RedGreenEvidence("rg1", "FAIL", 1, "PASS", 0, 1, 1, 0),
    )
    g2 = evaluate_fuzz_smt_gate(triggered_traits=())
    g3 = evaluate_boundary_gate(evidence_items=(StagingEvidenceItem("e1", "LIVE_EXECUTION", True, True, "a" * 64),))
    led = DeterministicCoverageLedger()
    led.record_attempt("tests/test_r.py", status="verified_pass", timestamp_ms=10, receipt_hash="r" * 64)
    g4 = led.close_ledger(diff_coverage=DiffBranchCoverage(2, 2))
    assert g1.verdict == "PASS" and g2.verdict == "PASS" and g3.verdict == "PASS" and g4.verdict == "PASS"
    rd = canonical_hash(sorted([g1.receipt_hash, g2.receipt_hash, g3.receipt_hash, g4.ledger_hash]))
    c_r1 = make_author_commitment(author_id="author", finding_ids=("F-R1",), nonce="nr1")
    v_r1 = AuditVote.sign(
        secret_seed=seed_a,
        action="FINALIZE_FINDING",
        finding_id="F-R1",
        auditor_id="aud-r1",
        vote="APPROVE",
        source_revision=prof.source_revision,
        plan_hash=sess.plan_hash,
        author_commitment=c_r1,
        receipts_digest=rd,
    )
    g5_r1 = AdversarialAuditGate().evaluate(
        finding_id="F-R1",
        author_id="author",
        author_nonce="nr1",
        author_commitment=c_r1,
        source_revision=prof.source_revision,
        plan_hash=sess.plan_hash,
        verified_receipt_digests=(g1.receipt_hash, g2.receipt_hash, g3.receipt_hash, g4.ledger_hash),
        votes=(v_r1,),
    )
    assert g5_r1.verdict == "PASS"
    fac.observe_change(sess.session_id, ["tests/test_r.py"], source_revision="R2-COMPLETELY-NEW")
    with pytest.raises(VerificationSessionError, match="source_revision"):
        fac.authorize_oracle_gates(sess.session_id, gate1=g1, gate2=g2, gate3=g3, gate4=g4, gate5=g5_r1)
