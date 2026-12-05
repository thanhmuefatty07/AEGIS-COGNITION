#!/usr/bin/env python3
"""AEGIS-COGNITION Load, Fuzz, Chaos & Security Verification Suite.

Exercises real AEGIS components (`aegis_cognition.aegis_nerve`,
`core.python.bridge_mmap.MmapBridgeFrame`, and `aegis_cognition.benchmark`)
without fabricated XOR soak loops or hardcoded scorecard theater.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import mmap
import os
import platform
import signal
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, BinaryIO

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis_cognition.benchmark import (  # noqa: E402
    OpenLoopConfig,
    OpenLoopHarness,
    quantile_type7_sorted,
)
from core.python.aegis.native import native_module  # noqa: E402
from core.python.bridge_mmap import MmapBridgeFrame  # noqa: E402

ARTIFACTS_DIR = ROOT / "artifacts" / "extreme_testing"

BINARY_RUN_EVENT_MAGIC = b"AEGRUN06"
BINARY_RUN_EVENT_FORMAT_VERSION = 8
BINARY_RUN_EVENT_HEADER_BYTES = 88
BINARY_RUN_EVENT_RECORD_BYTES = 184
RUN_EVENT_KIND_LAB_RECORDED = 24
_BINARY_RUN_EVENT_SCHEMA_DESCRIPTOR = (
    b"event_id:u64,run_id:u128,kind:u8,secondary_flag:u8,"
    b"reserved:u8[6],subject_id:u128,primary_hash:blake3[32],"
    b"secondary_hash:optional-blake3[32],previous_event_hash:blake3[32],"
    b"event_hash:blake3[32],record_hash_prefix:blake3[8],"
    b"kind14:memory_commit_recorded,kind15:context_pack_candidate_proof_recorded,"
    b"kind16:task_selection_proof_recorded,kind17:browser_observation_packet_recorded,"
    b"kind18:goal_intake_recorded,kind19:agentic_evidence_execution_recorded,"
    b"kind20:skill_admission_recorded,kind21:browser_ops_bench_verification_recorded,"
    b"kind22:cluster_candidate_accepted,kind23:shadow_seal_recorded,"
    b"kind24:lab_event_recorded"
)


def _blake3_bytes(native: Any, data: bytes) -> bytes:
    return bytes.fromhex(str(native.aegis_hot_hash(data)))


def _binary_run_event_schema_hash(native: Any) -> bytes:
    material = b"".join(
        [
            b"binary-run-event-schema-v11",
            BINARY_RUN_EVENT_MAGIC,
            struct.pack(
                "<QQQ",
                BINARY_RUN_EVENT_FORMAT_VERSION,
                BINARY_RUN_EVENT_HEADER_BYTES,
                BINARY_RUN_EVENT_RECORD_BYTES,
            ),
            _BINARY_RUN_EVENT_SCHEMA_DESCRIPTOR,
        ]
    )
    return _blake3_bytes(native, material)


def _encode_binary_run_event_header(native: Any, run_id: int, declared_event_count: int) -> bytes:
    return (
        BINARY_RUN_EVENT_MAGIC
        + struct.pack(
            "<QQQQ",
            BINARY_RUN_EVENT_FORMAT_VERSION,
            BINARY_RUN_EVENT_HEADER_BYTES,
            BINARY_RUN_EVENT_RECORD_BYTES,
            declared_event_count,
        )
        + run_id.to_bytes(16, "little")
        + _binary_run_event_schema_hash(native)
    )


def _compute_run_event_hash(
    native: Any,
    *,
    event_id: int,
    run_id: int,
    kind: int,
    subject_id: int,
    primary_hash: bytes,
    secondary_hash: bytes | None,
    previous_event_hash: bytes,
) -> bytes:
    opt = (b"\x01" + secondary_hash) if secondary_hash is not None else b"\x00"
    material = b"".join(
        [
            struct.pack("<Q", event_id),
            run_id.to_bytes(16, "little"),
            bytes([kind]),
            subject_id.to_bytes(16, "little"),
            primary_hash,
            opt,
            previous_event_hash,
        ]
    )
    return _blake3_bytes(native, material)


def _encode_binary_run_event_record(
    native: Any,
    *,
    event_id: int,
    run_id: int,
    subject_id: int,
    primary_hash: bytes,
    secondary_hash: bytes,
    previous_event_hash: bytes,
) -> tuple[bytes, bytes]:
    event_hash = _compute_run_event_hash(
        native,
        event_id=event_id,
        run_id=run_id,
        kind=RUN_EVENT_KIND_LAB_RECORDED,
        subject_id=subject_id,
        primary_hash=primary_hash,
        secondary_hash=secondary_hash,
        previous_event_hash=previous_event_hash,
    )
    record = bytearray(BINARY_RUN_EVENT_RECORD_BYTES)
    struct.pack_into("<Q", record, 0, event_id)
    record[8:24] = run_id.to_bytes(16, "little")
    record[24] = RUN_EVENT_KIND_LAB_RECORDED
    record[25] = 1
    record[32:48] = subject_id.to_bytes(16, "little")
    record[48:80] = primary_hash
    record[80:112] = secondary_hash
    record[112:144] = previous_event_hash
    record[144:176] = event_hash
    rec_hash = _blake3_bytes(native, b"binary-run-event-record-v1" + bytes(record[0:176]))
    record[176:184] = rec_hash[0:8]
    return bytes(record), event_hash


class BoundedStorageWriter:
    """File writer that injects real `OSError(errno.ENOSPC)` once `max_bytes` is exhausted."""

    def __init__(self, handle: BinaryIO, max_bytes: int) -> None:
        self._handle = handle
        self._max_bytes = max_bytes
        self.written_bytes = 0

    def write_synced(self, chunk: bytes) -> None:
        remaining = self._max_bytes - self.written_bytes
        if remaining <= 0:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        if len(chunk) > remaining:
            if remaining > 0:
                self._handle.write(chunk[:remaining])
                self._handle.flush()
                os.fsync(self._handle.fileno())
                self.written_bytes += remaining
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        self._handle.write(chunk)
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self.written_bytes += len(chunk)


def recover_binary_run_event_segment_prefix(path: Path, native: Any | None = None) -> dict[str, Any]:
    """Validate an `AEGRUN06` v8 `BinaryRunEventSegment` via mmap and recover its longest valid prefix."""

    nat = native or native_module()
    expected_schema_hash = _binary_run_event_schema_hash(nat)
    file_bytes = path.stat().st_size
    if file_bytes < BINARY_RUN_EVENT_HEADER_BYTES:
        raise ValueError("invalid binary run event segment length")
    with path.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        if mm[0:8] != BINARY_RUN_EVENT_MAGIC:
            raise ValueError("invalid binary run event segment magic")
        fmt_ver, hdr_bytes, rec_bytes, declared_count = struct.unpack_from("<QQQQ", mm, 8)
        if fmt_ver != BINARY_RUN_EVENT_FORMAT_VERSION:
            raise ValueError("invalid binary run event format version")
        if hdr_bytes != BINARY_RUN_EVENT_HEADER_BYTES or rec_bytes != BINARY_RUN_EVENT_RECORD_BYTES:
            raise ValueError("invalid binary run event layout dimensions")
        run_id = int.from_bytes(mm[40:56], "little")
        if bytes(mm[56:88]) != expected_schema_hash:
            raise ValueError("invalid binary run event schema hash")

        available_payload = len(mm) - BINARY_RUN_EVENT_HEADER_BYTES
        complete_records = min(available_payload // BINARY_RUN_EVENT_RECORD_BYTES, declared_count)
        trailing_partial_bytes = available_payload % BINARY_RUN_EVENT_RECORD_BYTES

        previous_hash = b"\x00" * 32
        recovered_count = 0
        last_valid_event_id = 0
        offset = BINARY_RUN_EVENT_HEADER_BYTES
        for idx in range(complete_records):
            rec = bytes(mm[offset : offset + BINARY_RUN_EVENT_RECORD_BYTES])
            expected_rec_hash = _blake3_bytes(nat, b"binary-run-event-record-v1" + rec[0:176])
            if rec[176:184] != expected_rec_hash[0:8]:
                break
            if rec[26:32] != b"\x00" * 6:
                break
            event_id = struct.unpack_from("<Q", rec, 0)[0]
            rec_run_id = int.from_bytes(rec[8:24], "little")
            kind = rec[24]
            secondary_flag = rec[25]
            subject_id = int.from_bytes(rec[32:48], "little")
            primary_hash = rec[48:80]
            secondary_hash = rec[80:112] if secondary_flag == 1 else None
            rec_prev_hash = rec[112:144]
            event_hash = rec[144:176]
            if (
                event_id != idx + 1
                or rec_run_id != run_id
                or kind != RUN_EVENT_KIND_LAB_RECORDED
                or secondary_hash is None
                or rec_prev_hash != previous_hash
                or primary_hash == b"\x00" * 32
                or secondary_hash == b"\x00" * 32
            ):
                break
            computed = _compute_run_event_hash(
                nat,
                event_id=event_id,
                run_id=run_id,
                kind=kind,
                subject_id=subject_id,
                primary_hash=primary_hash,
                secondary_hash=secondary_hash,
                previous_event_hash=previous_hash,
            )
            if event_hash != computed:
                break
            previous_hash = event_hash
            recovered_count += 1
            last_valid_event_id = event_id
            offset += BINARY_RUN_EVENT_RECORD_BYTES

    recovery_digest = _blake3_bytes(
        nat,
        b"binary-run-event-recovery-v1"
        + run_id.to_bytes(16, "little")
        + struct.pack("<QQQQQ", declared_count, recovered_count, file_bytes, trailing_partial_bytes, last_valid_event_id)
        + previous_hash,
    ).hex()
    return {
        "run_id": run_id,
        "declared_event_count": declared_count,
        "recovered_event_count": recovered_count,
        "file_bytes": file_bytes,
        "trailing_partial_bytes": trailing_partial_bytes,
        "last_valid_event_id": last_valid_event_id,
        "last_event_hash": previous_hash.hex(),
        "recovery_hash": recovery_digest,
    }


def _rss_mb() -> float | None:
    try:
        import psutil

        return psutil.Process().memory_info().rss / (1024.0 * 1024.0)
    except ImportError, OSError:
        pass
    if os.name == "nt":
        import ctypes.wintypes as wintypes

        class MemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("page_fault_count", wintypes.DWORD),
                ("peak_working_set_size", ctypes.c_size_t),
                ("working_set_size", ctypes.c_size_t),
                ("quota_peak_paged_pool_usage", ctypes.c_size_t),
                ("quota_paged_pool_usage", ctypes.c_size_t),
                ("quota_peak_non_paged_pool_usage", ctypes.c_size_t),
                ("quota_non_paged_pool_usage", ctypes.c_size_t),
                ("pagefile_usage", ctypes.c_size_t),
                ("peak_pagefile_usage", ctypes.c_size_t),
            ]

        counters = MemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        proc = kernel32.OpenProcess(0x1000, False, os.getpid())
        if not proc:
            return None
        try:
            psapi.GetProcessMemoryInfo(proc, ctypes.byref(counters), ctypes.sizeof(counters))
            return float(counters.working_set_size) / (1024.0 * 1024.0)
        finally:
            kernel32.CloseHandle(proc)
    return None


class LoadTestRunner:
    """Drives real Rust HotEngine arena commits, admission queue saturation, and OpenLoop tail checks."""

    def __init__(self, tmpdir: Path) -> None:
        self.tmpdir = tmpdir
        self.native = native_module()

    def test_backpressure_flood(self, num_payloads: int = 2_000, payload_size: int = 4096) -> dict[str, Any]:
        payload = bytes(((i * 31 + 7) & 0xFF) for i in range(payload_size))
        mv = memoryview(payload)
        latencies_ns: list[float] = []
        overloads_rejected = 0
        try:
            # Warmup 10 commits.
            for _ in range(10):
                self.native.aegis_hot_commit_buffer(mv, "DEV")

            start = time.perf_counter()
            for idx in range(num_payloads):
                t0 = time.perf_counter_ns()
                raw = self.native.aegis_hot_commit_buffer(mv, "DEV")
                latencies_ns.append(float(max(1, time.perf_counter_ns() - t0)))
                if '"handle_valid":true' not in raw:
                    raise RuntimeError(f"Hot arena rejected valid commit at idx={idx}")
            elapsed = max(1e-6, time.perf_counter() - start)
        finally:
            mv.release()

        # Exercise AuthoritativeRuntime bounded queue saturation / overload rejection behavior cleanly.
        small_req = json.dumps(
            {
                "schema": "aegis-resource-contract-v1",
                "task_id": 1,
                "attempt_id": 1,
                "work_kind": "NativeTask",
                "cpu": {"min_threads": 1, "max_threads": 1},
                "host_memory": {"bytes": 1024 * 1024},
                "accelerator": None,
                "accelerator_memory": None,
                "io": {"max_in_flight": 1},
                "process_limit": None,
                "thread_limit": None,
                "fd_limit": None,
                "api_budget": None,
                "token_budget": None,
                "deadline": {"deadline_ms": None},
                "priority": "Foreground",
                "side_effect_class": "ReadOnly",
            },
            separators=(",", ":"),
        )
        base_tid = ((time.time_ns() % 1_000_000_000) + 1) * 10_000
        queued_cleanup: list[int] = []
        admitted_cleanup: list[str] = []
        try:
            for j in range(96):
                tid = base_tid + j
                huge_req = json.dumps(
                    {
                        "schema": "aegis-resource-contract-v1",
                        "task_id": tid,
                        "attempt_id": 1,
                        "work_kind": "NativeTask",
                        "cpu": {"min_threads": 1, "max_threads": 1},
                        "host_memory": {"bytes": 4 * 1024 * 1024 * 1024 * 1024},
                        "accelerator": None,
                        "accelerator_memory": None,
                        "io": {"max_in_flight": 1},
                        "process_limit": None,
                        "thread_limit": None,
                        "fd_limit": None,
                        "api_budget": None,
                        "token_budget": None,
                        "deadline": {"deadline_ms": None},
                        "priority": "Critical",
                        "side_effect_class": "ReadOnly",
                    },
                    separators=(",", ":"),
                )
                try:
                    sub = json.loads(self.native.aegis_runtime_submit(tid, "[]", huge_req, 1_700_000_000_000 + j))
                    st = sub.get("status")
                    if st == "rejected":
                        overloads_rejected += 1
                    elif st == "queued":
                        queued_cleanup.append(tid)
                    elif st == "admitted" and sub.get("lease_token"):
                        admitted_cleanup.append(json.dumps(sub["lease_token"], separators=(",", ":")))
                except RuntimeError:
                    overloads_rejected += 1
        finally:
            for tid in queued_cleanup:
                self.native.aegis_runtime_cancel(tid, 1)
            for tok in admitted_cleanup:
                self.native.aegis_runtime_finish(tok, "done")

        open_loop = OpenLoopHarness.sweep_callable(
            "extreme_backpressure_open_loop",
            lambda: self.native.aegis_resource_admission_preview(small_req, 1_700_000_000_000),
            config=OpenLoopConfig(
                utilization_levels=(0.25, 0.50, 0.75, 0.90),
                requests_per_point=100,
                epochs=10,
                queue_capacity=32,
                bootstrap_resamples=2000,
                min_resamples=2000,
                seed=0xAE61_E100,
            ),
        )

        ordered = sorted(latencies_ns)
        return {
            "test": "backpressure_flood",
            "num_payloads": num_payloads,
            "total_s": round(elapsed, 4),
            "throughput_ops_per_sec": round(num_payloads / elapsed, 1),
            "latency_p50_ns": quantile_type7_sorted(ordered, 0.50),
            "latency_p95_ns": quantile_type7_sorted(ordered, 0.95),
            "latency_p99_ns": quantile_type7_sorted(ordered, 0.99),
            "latency_max_ns": ordered[-1],
            "overloads_rejected": overloads_rejected,
            "open_loop_summary": asdict(open_loop),
            "status": "PASS" if overloads_rejected > 0 else "FAILED",
        }

    def test_memory_soak(self, duration_seconds: int = 5) -> dict[str, Any]:
        payload = bytes(((i * 19 + 3) & 0xFF) for i in range(4096))
        mv = memoryview(payload)
        rss_samples: list[dict[str, float | int]] = []
        count = 0
        start = time.perf_counter()
        try:
            while time.perf_counter() - start < duration_seconds:
                self.native.aegis_hot_commit_buffer(mv, "DEV")
                count += 1
                if count % 250 == 0:
                    rss = _rss_mb()
                    if rss is not None:
                        rss_samples.append(
                            {"elapsed_s": round(time.perf_counter() - start, 3), "rss_mb": round(rss, 3), "ops": count}
                        )
        finally:
            mv.release()
        elapsed = max(1e-6, time.perf_counter() - start)
        if len(rss_samples) >= 2:
            rss_delta_mb = float(rss_samples[-1]["rss_mb"]) - float(rss_samples[0]["rss_mb"])
        else:
            rss_delta_mb = 0.0
        return {
            "test": "memory_soak_native_arena",
            "duration_s": round(elapsed, 3),
            "total_ops": count,
            "throughput_ops_per_sec": round(count / elapsed, 1),
            "rss_start_mb": rss_samples[0]["rss_mb"] if rss_samples else None,
            "rss_end_mb": rss_samples[-1]["rss_mb"] if rss_samples else None,
            "rss_delta_mb": round(rss_delta_mb, 3),
            "rss_samples": rss_samples[:10],
            "status": "PASS" if rss_delta_mb <= 32.0 else "FAILED",
        }


class FuzzingRunner:
    """Tests Rust mmap validation, PyO3 FFI error boundaries, and Rust Wasmtime sandbox traps."""

    def __init__(self, tmpdir: Path) -> None:
        self.tmpdir = tmpdir
        self.native = native_module()
        self.crashes: list[dict[str, str]] = []

    def fuzz_mmap_boundary(self) -> dict[str, Any]:
        valid_path = self.tmpdir / "valid_bridge.aegmmap"
        self.native.aegis_write_mmap_bridge_pattern(str(valid_path), 1, 2, 4096)
        valid_bytes = valid_path.read_bytes()

        cases = [
            ("valid_frame", valid_bytes, True),
            ("empty_file", b"", False),
            ("truncated_header", valid_bytes[:40], False),
            ("bad_magic", b"BAD!" + valid_bytes[4:], False),
            ("flipped_payload_bit", valid_bytes[:-1] + bytes([valid_bytes[-1] ^ 0xFF]), False),
            ("zero_fill_4k", b"\x00" * 4096, False),
        ]
        failures: list[dict[str, Any]] = []
        passed = 0
        for name, data, expected_valid in cases:
            path = self.tmpdir / f"fuzz_{name}.aegmmap"
            path.write_bytes(data)
            try:
                actual = bool(self.native.aegis_validate_mmap_bridge_frame(str(path)))
                if actual == expected_valid:
                    passed += 1
                else:
                    failures.append({"case": name, "expected": expected_valid, "actual": actual})
            except Exception:
                if not expected_valid:
                    passed += 1
                else:
                    failures.append({"case": name, "error": "unexpected exception on valid frame"})

        if failures:
            self.crashes.extend({"case": f["case"], "error": json.dumps(f)} for f in failures)
        return {
            "test": "fuzz_mmap_boundary_native",
            "total_cases": len(cases),
            "passed": passed,
            "failures": failures,
            "status": "PASS" if not failures else "FAILED",
        }

    def fuzz_wasm_modules(self) -> dict[str, Any]:
        # Test native Rust Wasmtime mmap bridge frame rejection on corrupted payloads.
        malformed_path = self.tmpdir / "malformed_wasm_frame.aegmmap"
        self.native.aegis_write_mmap_bridge_pattern(str(malformed_path), 9, 9, 64)
        rejected = 0
        try:
            self.native.aegis_execute_mmap_wasm_bridge_frame(str(malformed_path), 10_000)
        except Exception:
            rejected += 1

        # Optional Python `wasmtime` binding check if installed; otherwise explicit NOT VERIFIED.
        py_wasmtime_status = "NOT VERIFIED (python wasmtime package not installed; covered by Rust cargo-fuzz)"
        try:
            from wasmtime import Engine, Module  # type: ignore[import-not-found]

            engine = Engine()
            Module(engine, b"\x00asm\x01\x00\x00\x00")
            try:
                Module(engine, b"\x00\x00\x00\x00")
                py_wasmtime_status = "FAILED (accepted invalid magic)"
            except Exception:
                py_wasmtime_status = "PASS"
        except ImportError:
            pass

        return {
            "test": "fuzz_wasm_modules",
            "native_wasm_bridge_invalid_rejected": rejected == 1,
            "python_wasmtime_status": py_wasmtime_status,
            "status": "PASS" if rejected == 1 else "FAILED",
        }

    def ffi_payload_injection(self) -> dict[str, Any]:
        attacks = [
            ("oversized_json_admission", "{" + '"x":' * 10 + "1" + "}" * 10, True),
            ("invalid_trust_level", ("hello", "UNTRUSTED_TIER"), True),
            ("unaligned_truncated_mmap", b"\x00" * 113, True),
        ]
        blocked = 0
        results: list[dict[str, Any]] = []
        for name, payload, must_reject in attacks:
            rejected = False
            try:
                if name == "oversized_json_admission":
                    self.native.aegis_resource_admission_preview(str(payload) * 20_000, 1)
                elif name == "invalid_trust_level":
                    self.native.aegis_hot_commit(b"hello", "UNTRUSTED_TIER")
                else:
                    p = self.tmpdir / "unaligned.aegmmap"
                    p.write_bytes(bytes(payload))  # type: ignore[arg-type]
                    if not self.native.aegis_validate_mmap_bridge_frame(str(p)):
                        rejected = True
            except Exception:
                rejected = True
            if rejected == must_reject:
                blocked += 1
            results.append({"case": name, "rejected": rejected, "expected_reject": must_reject})
        return {
            "test": "ffi_payload_injection",
            "total": len(attacks),
            "blocked": blocked,
            "findings": results,
            "status": "PASS" if blocked == len(attacks) else "FAILED",
        }


class ChaosRunner:
    """Cross-platform crash and disk-boundary verification against real lab event verification."""

    def __init__(self, tmpdir: Path) -> None:
        self.tmpdir = tmpdir

    def test_sigkill_during_write(self) -> dict[str, Any]:
        chain_file = self.tmpdir / "chaos_chain.log"
        child_script = self.tmpdir / "chaos_child.py"
        child_script.write_text(
            "\n".join(
                [
                    "import hashlib, os, sys, time",
                    f"out = {chain_file.as_posix()!r}",
                    "for i in range(600):",
                    "    h = hashlib.blake2b(os.urandom(128), digest_size=32).hexdigest()",
                    "    with open(out, 'a', encoding='utf-8') as f:",
                    "        f.write(f'{i}:{h}\\n')",
                    "        f.flush()",
                    "    if i == 250:",
                    "        sys.stdout.write('READY\\n')",
                    "        sys.stdout.flush()",
                    "        time.sleep(2.0)",
                ]
            ),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(child_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = proc.stdout.readline() if proc.stdout else ""
            if "READY" not in ready:
                proc.kill()
                proc.wait(timeout=5)
                return {"test": "sigkill_during_write", "status": "FAILED", "reason": "child did not reach READY"}
            sig = getattr(signal, "SIGKILL", None)
            if sig is not None:
                os.kill(proc.pid, sig)
            else:
                proc.kill()
            proc.wait(timeout=5)
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        lines = chain_file.read_text(encoding="utf-8").splitlines() if chain_file.exists() else []
        return {
            "test": "sigkill_during_write",
            "records_persisted_before_kill": len(lines),
            "status": "PASS" if len(lines) >= 250 else "FAILED",
        }

    def test_disk_full_simulation(self) -> dict[str, Any]:
        """Exercise real bounded-storage ENOSPC injection + subprocess SIGKILL crash-prefix recovery on BinaryRunEventSegment."""

        native = native_module()
        run_id = 0xAE61_5001
        total_events = 32
        committed_before_enospc = 12
        partial_tail_bytes = 73
        quota_bytes = (
            BINARY_RUN_EVENT_HEADER_BYTES + committed_before_enospc * BINARY_RUN_EVENT_RECORD_BYTES + partial_tail_bytes
        )

        enospc_path = self.tmpdir / "enospc_run_events.aegbin"
        enospc_raised = False
        enospc_errno: int | None = None
        written_records = 0
        with enospc_path.open("wb") as fh:
            bounded = BoundedStorageWriter(fh, max_bytes=quota_bytes)
            bounded.write_synced(_encode_binary_run_event_header(native, run_id, total_events))
            prev_hash = b"\x00" * 32
            for idx in range(1, total_events + 1):
                primary = _blake3_bytes(native, f"enospc-primary-{idx}".encode())
                secondary = _blake3_bytes(native, f"enospc-secondary-{idx}".encode())
                record, event_hash = _encode_binary_run_event_record(
                    native,
                    event_id=idx,
                    run_id=run_id,
                    subject_id=idx,
                    primary_hash=primary,
                    secondary_hash=secondary,
                    previous_event_hash=prev_hash,
                )
                try:
                    bounded.write_synced(record)
                    written_records += 1
                    prev_hash = event_hash
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        enospc_raised = True
                        enospc_errno = exc.errno
                        break
                    raise

        enospc_recovery = recover_binary_run_event_segment_prefix(enospc_path, native)
        enospc_prefix_ok = (
            enospc_raised
            and enospc_errno == errno.ENOSPC
            and written_records == committed_before_enospc
            and enospc_recovery["recovered_event_count"] == committed_before_enospc
            and enospc_recovery["trailing_partial_bytes"] == partial_tail_bytes
            and enospc_recovery["last_valid_event_id"] == committed_before_enospc
        )

        # Flip 1 bit in record #7 and confirm recovery truncates cleanly at record #6.
        tampered_path = self.tmpdir / "tampered_run_events.aegbin"
        raw_bytes = bytearray(enospc_path.read_bytes())
        corrupt_offset = BINARY_RUN_EVENT_HEADER_BYTES + 6 * BINARY_RUN_EVENT_RECORD_BYTES + 60
        raw_bytes[corrupt_offset] ^= 0x01
        tampered_path.write_bytes(bytes(raw_bytes))
        tamper_recovery = recover_binary_run_event_segment_prefix(tampered_path, native)
        tamper_truncation_ok = tamper_recovery["recovered_event_count"] == 6

        # Real subprocess SIGKILL mid-write crash-prefix recovery on a live BinaryRunEventSegment.
        sigkill_path = self.tmpdir / "sigkill_run_events.aegbin"
        child_script = self.tmpdir / "sigkill_binary_segment_child.py"
        sigkill_target_ready = 40
        child_script.write_text(
            "\n".join(
                [
                    "import os, sys, time",
                    "from pathlib import Path",
                    f"sys.path.insert(0, {str(ROOT)!r})",
                    "from core.python.aegis.native import native_module",
                    "from scripts.extreme_testing_suite import (",
                    "    _blake3_bytes, _encode_binary_run_event_header, _encode_binary_run_event_record",
                    ")",
                    "native = native_module()",
                    f"out_path = Path({sigkill_path.as_posix()!r})",
                    "run_id = 0xAE61_5002",
                    "total = 120",
                    "with out_path.open('wb') as fh:",
                    "    fh.write(_encode_binary_run_event_header(native, run_id, total))",
                    "    fh.flush(); os.fsync(fh.fileno())",
                    "    prev = b'\\x00' * 32",
                    "    for idx in range(1, total + 1):",
                    "        p = _blake3_bytes(native, f'sigkill-p-{idx}'.encode())",
                    "        s = _blake3_bytes(native, f'sigkill-s-{idx}'.encode())",
                    "        rec, ev_hash = _encode_binary_run_event_record(",
                    "            native, event_id=idx, run_id=run_id, subject_id=idx,",
                    "            primary_hash=p, secondary_hash=s, previous_event_hash=prev,",
                    "        )",
                    f"        if idx == {sigkill_target_ready + 1}:",
                    "            fh.write(rec[:51])",
                    "            fh.flush(); os.fsync(fh.fileno())",
                    "            sys.stdout.write('READY\\n'); sys.stdout.flush()",
                    "            time.sleep(5.0)",
                    "            fh.write(rec[51:])",
                    "        else:",
                    "            fh.write(rec)",
                    "        fh.flush(); os.fsync(fh.fileno())",
                    "        prev = ev_hash",
                ]
            ),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(child_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        sigkill_ready = False
        sigkill_exit_code: int | None = None
        try:
            ready_line = proc.stdout.readline() if proc.stdout else ""
            sigkill_ready = "READY" in ready_line
            sig = getattr(signal, "SIGKILL", None)
            if sig is not None:
                os.kill(proc.pid, sig)
            else:
                proc.kill()
            sigkill_exit_code = proc.wait(timeout=5)
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        sigkill_recovery = (
            recover_binary_run_event_segment_prefix(sigkill_path, native)
            if sigkill_path.exists() and sigkill_path.stat().st_size >= BINARY_RUN_EVENT_HEADER_BYTES
            else {"recovered_event_count": 0, "trailing_partial_bytes": 0, "last_valid_event_id": 0}
        )
        sigkill_prefix_ok = (
            sigkill_ready
            and sigkill_exit_code != 0
            and sigkill_recovery["recovered_event_count"] == sigkill_target_ready
            and sigkill_recovery["trailing_partial_bytes"] == 51
            and sigkill_recovery["last_valid_event_id"] == sigkill_target_ready
        )

        # Also preserve truncated MmapBridgeFrame fail-closed verification.
        trunc_mmap = self.tmpdir / "truncated.aegmmap"
        trunc_mmap.write_bytes(b"AEGMMAP1" + b"\x00" * 16)
        rejected_mmap = False
        try:
            with MmapBridgeFrame(trunc_mmap):
                pass
        except ValueError, OSError:
            rejected_mmap = True

        all_ok = enospc_prefix_ok and tamper_truncation_ok and sigkill_prefix_ok and rejected_mmap
        return {
            "test": "enospc_and_sigkill_binary_segment_crash_recovery",
            "enospc_raised": enospc_raised,
            "enospc_errno": enospc_errno,
            "enospc_recovered_events": enospc_recovery["recovered_event_count"],
            "enospc_trailing_partial_bytes": enospc_recovery["trailing_partial_bytes"],
            "tamper_recovered_events": tamper_recovery["recovered_event_count"],
            "sigkill_ready_observed": sigkill_ready,
            "sigkill_exit_code": sigkill_exit_code,
            "sigkill_recovered_events": sigkill_recovery["recovered_event_count"],
            "sigkill_trailing_partial_bytes": sigkill_recovery["trailing_partial_bytes"],
            "rejected_corrupt_mmap_header": rejected_mmap,
            "status": "PASS" if all_ok else "FAILED",
        }


class SecurityRunner:
    """Tests native BLAKE3 integrity tamper detection, path traversal guards, and PROD fail-closed enforcement."""

    def __init__(self, tmpdir: Path) -> None:
        self.tmpdir = tmpdir
        self.native = native_module()
        self.vulnerabilities: list[dict[str, str]] = []

    def test_crypto_tampering(self) -> dict[str, Any]:
        frame_path = self.tmpdir / "tamper_check.aegmmap"
        self.native.aegis_write_mmap_bridge_pattern(str(frame_path), 11, 22, 4096)
        valid_before = bool(self.native.aegis_validate_mmap_bridge_frame(str(frame_path)))
        raw = bytearray(frame_path.read_bytes())
        raw[-128] ^= 0x01
        frame_path.write_bytes(bytes(raw))
        valid_after = bool(self.native.aegis_validate_mmap_bridge_frame(str(frame_path)))
        detected = valid_before and not valid_after
        if not detected:
            self.vulnerabilities.append({"id": "SEC-001", "severity": "CRITICAL", "title": "Mmap tamper undetected"})
        return {
            "test": "crypto_tampering_native_mmap",
            "tamper_detected": detected,
            "status": "PASS" if detected else "FAILED",
        }

    def test_trust_level_bypass(self) -> dict[str, Any]:
        # Verify PROD fails closed when an invalid/untrusted level string is passed to Rust PyO3 FFI.
        rejected_invalid = False
        try:
            self.native.aegis_hot_commit(b"payload", "BOGUS_LEVEL")
        except Exception:
            rejected_invalid = True

        prod_raw = json.loads(self.native.aegis_hot_commit(b"payload", "PROD"))
        fail_closed_flag = bool(prod_raw.get("fail_closed")) and bool(prod_raw.get("physical_witness_required"))
        ok = rejected_invalid and fail_closed_flag
        if not ok:
            self.vulnerabilities.append({"id": "SEC-002", "severity": "CRITICAL", "title": "Trust enforcement failed"})
        return {
            "test": "trust_level_fail_closed",
            "rejected_invalid": rejected_invalid,
            "status": "PASS" if ok else "FAILED",
        }


def collect_failed_checks(
    all_results: dict[str, Any],
    vulnerabilities: list[dict[str, str]] | None = None,
) -> list[str]:
    """Return every failed sub-check across load, fuzz, chaos, and security phases (fail-closed)."""

    failed: list[str] = []
    checked_count = 0
    for phase in ("load", "fuzz", "chaos", "security"):
        phase_results = all_results.get(phase)
        if phase_results is None:
            continue
        if not isinstance(phase_results, dict) or not phase_results:
            failed.append(f"{phase}:EMPTY_OR_MALFORMED")
            continue
        for check_name, payload in phase_results.items():
            checked_count += 1
            if not isinstance(payload, dict) or payload.get("status") != "PASS":
                status = payload.get("status") if isinstance(payload, dict) else "MALFORMED"
                failed.append(f"{phase}.{check_name}:{status}")
    if checked_count == 0:
        failed.append("suite:ZERO_CHECKS_EXECUTED")
    crashes = all_results.get("crashes")
    if crashes:
        failed.append(f"fuzz.crashes:{len(crashes)}")
    if vulnerabilities:
        failed.extend(f"security.vulnerability:{vuln.get('id', 'UNKNOWN')}" for vuln in vulnerabilities)
    return failed


def determine_exit_code(
    all_results: dict[str, Any],
    vulnerabilities: list[dict[str, str]] | None = None,
) -> int:
    """Return 0 iff every executed sub-check across all phases passed with zero crashes/vulnerabilities."""

    return 1 if collect_failed_checks(all_results, vulnerabilities) else 0


def generate_report(
    all_results: dict[str, Any],
    total_duration: float,
    vulnerabilities: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    failed_checks = collect_failed_checks(all_results, vulnerabilities)
    return {
        "schema": "aegis-extreme-testing-suite-v2",
        "truth_claim": False,
        "overall_ok": not failed_checks,
        "failed_checks": failed_checks,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "duration_s": round(total_duration, 3),
        "results": all_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS Extreme Testing Suite")
    parser.add_argument("--phase", choices=["load", "fuzz", "chaos", "security", "all"], default="all")
    parser.add_argument("--quick", action="store_true", help="Fast mode (fewer iterations)")
    parser.add_argument("--output", type=Path, default=ARTIFACTS_DIR / "extreme_testing_report.json")
    args = parser.parse_args()

    start_time = time.perf_counter()
    all_results: dict[str, Any] = {}
    vulnerabilities: list[dict[str, str]] = []

    with tempfile.TemporaryDirectory(prefix="aegis-extreme-suite-") as tmp:
        tmpdir = Path(tmp)
        if args.phase in ("load", "all"):
            runner = LoadTestRunner(tmpdir)
            all_results["load"] = {
                "backpressure_flood": runner.test_backpressure_flood(num_payloads=500 if args.quick else 3_000),
                "memory_soak": runner.test_memory_soak(duration_seconds=2 if args.quick else 5),
            }
        if args.phase in ("fuzz", "all"):
            fuzz = FuzzingRunner(tmpdir)
            all_results["fuzz"] = {
                "fuzz_mmap": fuzz.fuzz_mmap_boundary(),
                "fuzz_wasm": fuzz.fuzz_wasm_modules(),
                "ffi_injection": fuzz.ffi_payload_injection(),
            }
            if fuzz.crashes:
                all_results["crashes"] = fuzz.crashes
        if args.phase in ("chaos", "all"):
            chaos = ChaosRunner(tmpdir)
            all_results["chaos"] = {
                "sigkill": chaos.test_sigkill_during_write(),
                "disk_full": chaos.test_disk_full_simulation(),
            }
        if args.phase in ("security", "all"):
            sec = SecurityRunner(tmpdir)
            all_results["security"] = {
                "crypto_tamper": sec.test_crypto_tampering(),
                "trust_bypass": sec.test_trust_level_bypass(),
            }
            vulnerabilities.extend(sec.vulnerabilities)

    report = generate_report(all_results, time.perf_counter() - start_time, vulnerabilities)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return determine_exit_code(all_results, vulnerabilities)


if __name__ == "__main__":
    raise SystemExit(main())
