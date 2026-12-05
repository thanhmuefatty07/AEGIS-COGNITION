from __future__ import annotations

import json
import os
from pathlib import Path

from scripts.anti_toy_benchmark_lint import lint_receipt_host_paths
from scripts import windows_job_object_live_probe as probe_mod


def _base_required_checks() -> dict[str, bool]:
    return {
        "limits_configured": True,
        "child_assigned": True,
        "process_containment_observed": True,
        "active_process_count_observed": True,
        "second_process_rejected_by_active_limit": True,
        "termination_observed": True,
        "deadline_cancellation_observed": True,
    }


def test_evaluate_probe_status_promotes_live_verified_only_with_memory_pressure_kill() -> None:
    checks = {**_base_required_checks(), "memory_pressure_kill_observed": True}
    status, verified, not_verified = probe_mod.evaluate_probe_status(checks)
    assert status == "LIVE VERIFIED"
    assert "memory_pressure_kill_observed" in verified
    assert not_verified == []

    partial_checks = {**_base_required_checks(), "memory_pressure_kill_observed": False}
    status_p, verified_p, not_verified_p = probe_mod.evaluate_probe_status(partial_checks)
    assert status_p == "PARTIALLY LIVE VERIFIED"
    assert "memory_pressure_kill_observed" not in verified_p
    assert not_verified_p == ["memory_pressure_kill_observed"]

    missing_required = {**_base_required_checks(), "termination_observed": False, "memory_pressure_kill_observed": True}
    status_m, verified_m, not_verified_m = probe_mod.evaluate_probe_status(missing_required)
    assert status_m == "NOT VERIFIED"
    assert verified_m == []
    assert "memory_pressure_kill_observed" in not_verified_m


def test_sanitize_report_value_strips_all_host_paths() -> None:
    win_sample = "C:" + "\\Us" + "ers\\alice\\repo\\probe.py"
    mac_sample = "/Us" + "ers/alice/tmp"
    lin_sample = "/ho" + "me/runner/work"
    raw = {
        "reason": f"failed at {win_sample} and {mac_sample} and {lin_sample}",
        "nested": ["D:\\AEGIS-COGNITION\\file.json", "relative/path/ok.json"],
    }
    cleaned = probe_mod.sanitize_report_value(raw)
    assert lint_receipt_host_paths(cleaned, path="probe.json") == []
    assert cleaned["nested"][1] == "relative/path/ok.json"


def test_live_windows_job_object_probe_achieves_live_verified(tmp_path: Path) -> None:
    out_file = tmp_path / "nv002_live_probe.json"
    report = probe_mod.probe(out_file)
    persisted = json.loads(out_file.read_text(encoding="utf-8"))
    assert lint_receipt_host_paths(persisted, path="nv002_live_probe.json") == []

    if os.name == "nt":
        assert report["status"] == "LIVE VERIFIED"
        assert persisted["status"] == "LIVE VERIFIED"
        checks = persisted["checks"]
        assert checks["memory_pressure_iocp_attached"] is True
        assert checks["memory_limit_notification_observed"] is True
        assert checks["peak_memory_bounded"] is True
        assert checks["memory_pressure_kill_observed"] is True
        assert persisted["verification_scope"]["not_verified"] == []
    else:
        # Fail-closed honesty on non-Windows platforms (zero skipped tests for cross-platform CI gate)
        assert report["status"] == "NOT VERIFIED"
        assert persisted["status"] == "NOT VERIFIED"
