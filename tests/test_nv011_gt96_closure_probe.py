"""Unit tests for the fail-closed NV-011 GT96-001..GT96-035 closure probe."""

from __future__ import annotations

from pathlib import Path

from scripts import nv011_gt96_closure_probe as probe


def _full_passing_outcomes() -> tuple[dict[str, str], dict[str, str]]:
    rust_outcomes: dict[str, str] = {}
    python_outcomes: dict[str, str] = {}
    for pairs in probe.GT96_REQUIREMENT_ORACLES.values():
        for suite, symbol in pairs:
            if suite == "rust":
                rust_outcomes[f"tests::{symbol}"] = "passed"
            else:
                python_outcomes[f"tests.test_suite::{symbol}"] = "passed"
    return rust_outcomes, python_outcomes


def test_manifest_and_traceability_tables_match_35_gt96_oracles() -> None:
    req_ids, errors = probe.load_manifest_gt96_ids()
    assert errors == []
    assert len(req_ids) == 35
    assert req_ids[0] == "GT96-001"
    assert req_ids[-1] == "GT96-035"


def test_evaluate_gt96_closure_proves_all_35_when_all_oracles_and_deep_ci_pass() -> None:
    req_ids, errors = probe.load_manifest_gt96_ids()
    assert errors == []
    rust_outcomes, python_outcomes = _full_passing_outcomes()
    receipt = probe.evaluate_gt96_closure(
        req_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha="d56116dc4fdae69cfb7725c90cea4063723a426f",
        deep_run_id=47539064284,
        deep_conclusion="success",
        ci_run_id=47537727421,
        ci_conclusion="success",
        require_deep_ci=True,
    )
    assert receipt["verified"] is True
    assert receipt["status"] == "LIVE VERIFIED (RUST + PYTHON + DEEP CI)"
    assert receipt["gt96_verified"] == 35
    assert receipt["gt96_total"] == 35
    assert receipt["blockers"] == []
    assert probe.lint_receipt_host_paths(receipt) == []


def test_evaluate_gt96_closure_fails_closed_on_missing_or_skipped_oracle() -> None:
    req_ids, _ = probe.load_manifest_gt96_ids()
    rust_outcomes, python_outcomes = _full_passing_outcomes()
    rust_outcomes.pop("tests::semantic_cache_cannot_be_promoted_to_authoritative_result")
    python_outcomes["tests.test_suite::test_explicit_catalog_efforts_override_stale_provider_profile"] = "skipped"

    receipt = probe.evaluate_gt96_closure(
        req_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha="d56116dc4fdae69cfb7725c90cea4063723a426f",
    )
    assert receipt["verified"] is False
    assert receipt["status"] == "NOT VERIFIED"
    assert receipt["gt96_verified"] == 33
    assert any("GT96-034" in b and "GT96-035" in b for b in receipt["blockers"])
    assert any("python_skipped_total=1" in b for b in receipt["blockers"])


def test_evaluate_gt96_closure_fails_closed_when_deep_ci_required_but_missing() -> None:
    req_ids, _ = probe.load_manifest_gt96_ids()
    rust_outcomes, python_outcomes = _full_passing_outcomes()
    receipt = probe.evaluate_gt96_closure(
        req_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha="d56116dc4fdae69cfb7725c90cea4063723a426f",
        require_deep_ci=True,
    )
    assert receipt["verified"] is False
    assert receipt["status"] == "NOT VERIFIED"
    assert any("deep_evidence_not_green" in b for b in receipt["blockers"])


def test_parsers_and_host_path_sanitizer(tmp_path: Path) -> None:
    rust_out = "\n".join(
        [
            "running 3 tests",
            "test gt96::tests::budget_never_spends_the_finalization_or_recovery_reserve_for_exploration ... ok",
            "test gt96::tests::broken_case ... FAILED",
            "test gt96::tests::slow_case ... ignored",
            "    PASS [   0.012s] (  1/743) aegis-nerve gt96::tests::semantic_cache_cannot_be_promoted_to_authoritative_result",
            "    PASS [   0.008s] single_token_nextest_case",
        ]
    )
    parsed_rust = probe.parse_rust_test_output(rust_out)
    assert (
        parsed_rust["gt96::tests::budget_never_spends_the_finalization_or_recovery_reserve_for_exploration"] == "passed"
    )
    assert parsed_rust["gt96::tests::broken_case"] == "failed"
    assert parsed_rust["gt96::tests::slow_case"] == "ignored"
    assert parsed_rust["gt96::tests::semantic_cache_cannot_be_promoted_to_authoritative_result"] == "passed"
    assert parsed_rust["single_token_nextest_case"] == "passed"

    xml_file = tmp_path / "junit.xml"
    xml_file.write_text(
        (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<testsuite name="pytest">'
            '<testcase classname="tests.test_connections" name="test_pass"/>'
            '<testcase classname="tests.test_connections" name="test_skip"><skipped/></testcase>'
            '<testcase classname="tests.test_connections" name="test_fail"><failure/></testcase>'
            "</testsuite>"
        ),
        encoding="utf-8",
    )
    parsed_py = probe.parse_junit_xml(xml_file)
    assert parsed_py["tests.test_connections::test_pass"] == "passed"
    assert parsed_py["tests.test_connections::test_skip"] == "skipped"
    assert parsed_py["tests.test_connections::test_fail"] == "failed"

    xxe_xml = tmp_path / "xxe.xml"
    xxe_xml.write_text('<!DOCTYPE foo [<!ENTITY xxe "boom">]><testsuite/>', encoding="utf-8")
    try:
        probe.parse_junit_xml(xxe_xml)
    except ValueError as exc:
        assert "DOCTYPE" in str(exc)
    else:
        raise AssertionError("parse_junit_xml must reject DOCTYPE/ENTITY declarations")

    win_sample = "C:" + "\\" + "Us" + "ers" + "\\" + "alice" + "\\" + "repo"
    nix_sample = "/" + "ho" + "me" + "/bob/work"
    dirty = {"msg": f"leaked {win_sample} and {nix_sample}"}
    cleaned = probe.sanitize_value(dirty)
    assert probe.lint_receipt_host_paths(cleaned) == []
    assert "alice" not in cleaned["msg"]
    assert "bob" not in cleaned["msg"]


def test_evaluate_gt96_closure_hardening_commit_binding_and_timeouts(tmp_path: Path) -> None:
    req_ids, _ = probe.load_manifest_gt96_ids()
    rust_outcomes, python_outcomes = _full_passing_outcomes()

    # Deep green without CI green must NOT claim DEEP CI status
    deep_only = probe.evaluate_gt96_closure(
        req_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha="d56116dc4fdae69cfb7725c90cea4063723a426f",
        deep_run_id=47539064284,
        deep_conclusion="success",
        ci_run_id=None,
        ci_conclusion=None,
        require_deep_ci=False,
    )
    assert deep_only["verified"] is True
    assert deep_only["status"] == "LIVE VERIFIED (LOCAL RUST + PYTHON)"

    # Dirty worktree, mismatched SHAs, and timeouts fail closed
    hardened_fail = probe.evaluate_gt96_closure(
        req_ids,
        rust_outcomes,
        python_outcomes,
        commit_sha="d56116dc4fdae69cfb7725c90cea4063723a426f",
        head_sha_before="d56116dc4fdae69cfb7725c90cea4063723a426f",
        head_sha_after="0000000000000000000000000000000000000000",
        worktree_clean=False,
        require_clean_worktree=True,
        rust_timed_out=True,
        ci_head_sha="1111111111111111111111111111111111111111",
    )
    assert hardened_fail["verified"] is False
    assert any("head_changed_during_run" in b for b in hardened_fail["blockers"])
    assert any("dirty_worktree_not_allowed" in b for b in hardened_fail["blockers"])
    assert any("rust_suite_timed_out" in b for b in hardened_fail["blockers"])
    assert any("ci_head_sha_mismatch" in b for b in hardened_fail["blockers"])

    out = tmp_path / "atomic_receipt.json"
    probe._atomic_write_bytes(out, b'{"ok":true}\n')
    assert out.read_bytes() == b'{"ok":true}\n'
