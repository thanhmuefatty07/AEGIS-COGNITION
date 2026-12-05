from __future__ import annotations

import errno
import json
import sys
from pathlib import Path

import pytest

from core.python.aegis.native import native_module
from scripts import extreme_testing_suite as suite


def _passing_results() -> dict[str, dict[str, dict[str, str]]]:
    return {
        "load": {
            "backpressure_flood": {"status": "PASS"},
            "memory_soak": {"status": "PASS"},
        },
        "fuzz": {
            "fuzz_mmap": {"status": "PASS"},
            "fuzz_wasm": {"status": "PASS"},
            "ffi_injection": {"status": "PASS"},
        },
        "chaos": {
            "sigkill": {"status": "PASS"},
            "disk_full": {"status": "PASS"},
        },
        "security": {
            "crypto_tamper": {"status": "PASS"},
            "trust_bypass": {"status": "PASS"},
        },
    }


def test_determine_exit_code_passes_only_when_every_subcheck_passes() -> None:
    results = _passing_results()
    assert suite.collect_failed_checks(results, []) == []
    assert suite.determine_exit_code(results, []) == 0


@pytest.mark.parametrize(
    ("phase", "subcheck"),
    [
        ("load", "backpressure_flood"),
        ("load", "memory_soak"),
        ("fuzz", "fuzz_mmap"),
        ("fuzz", "ffi_injection"),
        ("chaos", "sigkill"),
        ("chaos", "disk_full"),
        ("security", "crypto_tamper"),
    ],
)
def test_determine_exit_code_fails_closed_on_any_phase_failure(phase: str, subcheck: str) -> None:
    results = _passing_results()
    results[phase][subcheck]["status"] = "FAILED"
    failed = suite.collect_failed_checks(results, [])
    assert f"{phase}.{subcheck}:FAILED" in failed
    assert suite.determine_exit_code(results, []) == 1


def test_determine_exit_code_fails_closed_on_empty_crashes_or_vulnerabilities() -> None:
    assert suite.determine_exit_code({}, []) == 1

    with_crashes = _passing_results()
    with_crashes["crashes"] = [{"case": "bad_frame", "error": "mismatch"}]  # type: ignore[assignment]
    assert suite.determine_exit_code(with_crashes, []) == 1

    with_vulns = _passing_results()
    assert suite.determine_exit_code(with_vulns, [{"id": "SEC-001", "severity": "CRITICAL"}]) == 1


def test_main_returns_nonzero_when_chaos_subcheck_fails_without_vulnerabilities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_path = tmp_path / "extreme_fail.json"
    monkeypatch.setattr(
        suite.ChaosRunner,
        "test_sigkill_during_write",
        lambda self: {"test": "sigkill_during_write", "status": "PASS"},
    )
    monkeypatch.setattr(
        suite.ChaosRunner,
        "test_disk_full_simulation",
        lambda self: {"test": "enospc_and_sigkill_binary_segment_crash_recovery", "status": "FAILED"},
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["extreme_testing_suite.py", "--phase", "chaos", "--quick", "--output", str(out_path)],
    )

    rc = suite.main()
    assert rc == 1
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["overall_ok"] is False
    assert "chaos.disk_full:FAILED" in report["failed_checks"]


def test_bounded_storage_enospc_and_prefix_recovery_rejects_partial_and_tampered_tail(tmp_path: Path) -> None:
    native = native_module()
    run_id = 0xAE61_9901
    seg_path = tmp_path / "bounded.aegbin"
    committed = 4
    partial_tail = 37
    quota = suite.BINARY_RUN_EVENT_HEADER_BYTES + committed * suite.BINARY_RUN_EVENT_RECORD_BYTES + partial_tail

    raised_errno: int | None = None
    with seg_path.open("wb") as fh:
        writer = suite.BoundedStorageWriter(fh, max_bytes=quota)
        writer.write_synced(suite._encode_binary_run_event_header(native, run_id, 10))
        prev = b"\x00" * 32
        for idx in range(1, 11):
            p = suite._blake3_bytes(native, f"p-{idx}".encode())
            s = suite._blake3_bytes(native, f"s-{idx}".encode())
            rec, ev_hash = suite._encode_binary_run_event_record(
                native,
                event_id=idx,
                run_id=run_id,
                subject_id=idx,
                primary_hash=p,
                secondary_hash=s,
                previous_event_hash=prev,
            )
            try:
                writer.write_synced(rec)
                prev = ev_hash
            except OSError as exc:
                raised_errno = exc.errno
                break

    assert raised_errno == errno.ENOSPC
    rec_report = suite.recover_binary_run_event_segment_prefix(seg_path, native)
    assert rec_report["recovered_event_count"] == committed
    assert rec_report["trailing_partial_bytes"] == partial_tail
    assert rec_report["last_valid_event_id"] == committed

    # Corrupt 1 bit inside record #3 -> must stop recovery at record #2.
    raw = bytearray(seg_path.read_bytes())
    raw[suite.BINARY_RUN_EVENT_HEADER_BYTES + 2 * suite.BINARY_RUN_EVENT_RECORD_BYTES + 50] ^= 0x80
    tampered = tmp_path / "tampered.aegbin"
    tampered.write_bytes(bytes(raw))
    tamper_report = suite.recover_binary_run_event_segment_prefix(tampered, native)
    assert tamper_report["recovered_event_count"] == 2

    # Corrupt magic header -> must fail closed.
    bad_magic = tmp_path / "bad_magic.aegbin"
    bad_magic.write_bytes(b"BADMAGIC" + bytes(raw[8:]))
    with pytest.raises(ValueError, match="magic"):
        suite.recover_binary_run_event_segment_prefix(bad_magic, native)
