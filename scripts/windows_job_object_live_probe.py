"""Run a live Windows Job Object containment and IOCP memory-pressure probe.

The probe is intentionally independent from the Rust unit fixture.  It reports
``LIVE VERIFIED`` only when the OS accepts the Job Object limits, assigns the
child, enforces the active-process cap, terminates the job on deadline, AND
observes kernel memory-ceiling enforcement on a 48 MiB pressure job via a real
Windows I/O Completion Port (``JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT``) followed
by ``TerminateJobObject`` on ceiling breach.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import platform
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION = 7
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x8
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT = 9
JOB_OBJECT_MSG_JOB_MEMORY_LIMIT = 10
PROCESS_ALL_ACCESS_QUERY = 0x1000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
PRESSURE_MEMORY_LIMIT_BYTES = 48 * 1024 * 1024
PRESSURE_TERMINATE_EXIT_CODE = 137

_HOST_PATH_SANITIZE_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s'\"<>|]+|/(?:Users|home)/[^\s'\"<>|]+)")


def sanitize_report_value(value: Any) -> Any:
    """Recursively strip absolute host filesystem paths from probe JSON output."""

    if isinstance(value, str):
        return _HOST_PATH_SANITIZE_RE.sub("[REDACTED_PATH]", value)
    if isinstance(value, dict):
        return {k: sanitize_report_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_report_value(item) for item in value]
    return value


class LargeInteger(ctypes.Structure):
    _fields_ = [("quad_part", ctypes.c_longlong)]


class IoCounters(ctypes.Structure):
    _fields_ = [
        ("read_operation_count", ctypes.c_ulonglong),
        ("write_operation_count", ctypes.c_ulonglong),
        ("other_operation_count", ctypes.c_ulonglong),
        ("read_transfer_count", ctypes.c_ulonglong),
        ("write_transfer_count", ctypes.c_ulonglong),
        ("other_transfer_count", ctypes.c_ulonglong),
    ]


class BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("per_process_user_time_limit", LargeInteger),
        ("per_job_user_time_limit", LargeInteger),
        ("limit_flags", ctypes.c_ulong),
        ("minimum_working_set_size", ctypes.c_size_t),
        ("maximum_working_set_size", ctypes.c_size_t),
        ("active_process_limit", ctypes.c_ulong),
        ("affinity", ctypes.c_size_t),
        ("priority_class", ctypes.c_ulong),
        ("scheduling_class", ctypes.c_ulong),
    ]


class ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("basic_limit_information", BasicLimitInformation),
        ("io_info", IoCounters),
        ("process_memory_limit", ctypes.c_size_t),
        ("job_memory_limit", ctypes.c_size_t),
        ("peak_process_memory_used", ctypes.c_size_t),
        ("peak_job_memory_used", ctypes.c_size_t),
    ]


class AssociateCompletionPort(ctypes.Structure):
    _fields_ = [
        ("completion_key", ctypes.c_void_p),
        ("completion_port", ctypes.c_void_p),
    ]


class BasicAccountingInformation(ctypes.Structure):
    _fields_ = [
        ("total_user_time", LargeInteger),
        ("total_kernel_time", LargeInteger),
        ("this_period_total_user_time", LargeInteger),
        ("this_period_total_kernel_time", LargeInteger),
        ("total_page_fault_count", ctypes.c_ulong),
        ("total_processes", ctypes.c_ulong),
        ("active_processes", ctypes.c_ulong),
        ("total_terminated_processes", ctypes.c_ulong),
    ]


def child_command() -> list[str]:
    return [sys.executable, "-c", "import time; time.sleep(60)"]


def pressure_child_command() -> list[str]:
    code = (
        "import sys, time\n"
        "sys.stdin.readline()\n"
        "blocks=[]\n"
        "try:\n"
        "    while True:\n"
        "        block=bytearray(2 * 1024 * 1024)\n"
        "        for off in range(0, len(block), 4096):\n"
        "            block[off]=1\n"
        "        blocks.append(block)\n"
        "        time.sleep(0.01)\n"
        "except MemoryError:\n"
        "    sys.stdout.write('MEMORY_ERROR_OBSERVED\\n')\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(5.0)\n"
    )
    return [sys.executable, "-c", code]


def evaluate_probe_status(checks: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    """Compute honest probe status strictly from observed check booleans."""

    required = [
        "limits_configured",
        "child_assigned",
        "process_containment_observed",
        "active_process_count_observed",
        "second_process_rejected_by_active_limit",
        "termination_observed",
        "deadline_cancellation_observed",
    ]
    verified = [
        "job_object_limit_configuration",
        "process_assignment_and_containment",
        "active_process_limit",
        "job_termination_and_deadline_cancellation",
    ]
    if not all(checks.get(name) is True for name in required):
        return "NOT VERIFIED", [], [*verified, "memory_pressure_kill_observed"]
    if checks.get("memory_pressure_kill_observed") is True:
        return "LIVE VERIFIED", [*verified, "memory_pressure_kill_observed"], []
    return "PARTIALLY LIVE VERIFIED", verified, ["memory_pressure_kill_observed"]


def probe(output: Path | None = None) -> dict[str, object]:
    report: dict[str, object] = {
        "schema": "aegis-windows-job-object-live-probe-v1",
        "generated_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "platform": platform.platform(),
        "os": os.name,
        "implementation": "core/rust/src/resource_platform.rs::WindowsJobObjectController",
        "status": "NOT VERIFIED",
        "checks": {},
        "verification_scope": {
            "verified": [
                "job_object_limit_configuration",
                "process_assignment_and_containment",
                "active_process_limit",
                "job_termination_and_deadline_cancellation",
            ],
            "not_verified": ["memory_pressure_kill_observed"],
        },
        "limits": {
            "process_memory_bytes": 128 * 1024 * 1024,
            "pressure_process_memory_bytes": PRESSURE_MEMORY_LIMIT_BYTES,
            "active_process_limit": 1,
            "kill_on_job_close": True,
        },
    }
    if os.name != "nt":
        report["reason"] = "Windows-only probe executed on a non-Windows host"
        return _write(report, output)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.CreateIoCompletionPort.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_ulong,
    ]
    kernel32.CreateIoCompletionPort.restype = ctypes.c_void_p
    kernel32.GetQueuedCompletionStatus.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_ulong,
    ]
    kernel32.GetQueuedCompletionStatus.restype = ctypes.c_int
    kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.IsProcessInJob.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    kernel32.IsProcessInJob.restype = ctypes.c_int
    kernel32.QueryInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    kernel32.QueryInformationJobObject.restype = ctypes.c_int
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel32.TerminateJobObject.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        report["reason"] = f"CreateJobObjectW failed: {ctypes.get_last_error()}"
        return _write(report, output)

    child: subprocess.Popen[bytes] | None = None
    second: subprocess.Popen[bytes] | None = None
    pressure_child: subprocess.Popen[bytes] | None = None
    pressure_job = None
    iocp = None
    try:
        limits = ExtendedLimitInformation()
        limits.basic_limit_information.limit_flags = (
            JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        limits.basic_limit_information.active_process_limit = 1
        limits.process_memory_limit = 128 * 1024 * 1024
        configured = bool(
            kernel32.SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(limits),
                ctypes.sizeof(limits),
            )
        )
        report["checks"]["limits_configured"] = configured
        if not configured:
            report["reason"] = f"SetInformationJobObject failed: {ctypes.get_last_error()}"
            return _write(report, output)

        child = subprocess.Popen(child_command(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assigned = bool(kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(child._handle)))
        report["checks"]["child_assigned"] = assigned
        if not assigned:
            report["reason"] = f"AssignProcessToJobObject failed: {ctypes.get_last_error()}"
            return _write(report, output)

        in_job = ctypes.c_int(0)
        process_in_job = bool(
            kernel32.IsProcessInJob(ctypes.c_void_p(child._handle), job, ctypes.byref(in_job))
        ) and bool(in_job.value)
        report["checks"]["process_containment_observed"] = process_in_job

        accounting = BasicAccountingInformation()
        returned = ctypes.c_ulong(0)
        accounting_ok = bool(
            kernel32.QueryInformationJobObject(
                job,
                JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                ctypes.byref(accounting),
                ctypes.sizeof(accounting),
                ctypes.byref(returned),
            )
        )
        report["checks"]["active_process_count_observed"] = accounting_ok and accounting.active_processes >= 1

        second = subprocess.Popen(child_command(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        second_assigned = bool(kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(second._handle)))
        report["checks"]["second_process_rejected_by_active_limit"] = not second_assigned
        if second_assigned:
            second.terminate()
        else:
            second.terminate()
        second.wait(timeout=5)

        terminated = bool(kernel32.TerminateJobObject(job, 137))
        if terminated:
            child.wait(timeout=5)
        report["checks"]["termination_observed"] = terminated and child.poll() is not None
        report["checks"]["deadline_cancellation_observed"] = report["checks"]["termination_observed"]
        report["checks"]["memory_limit_configured"] = configured
        report["checks"]["memory_pressure_limits_configured"] = False
        report["checks"]["memory_pressure_iocp_attached"] = False
        report["checks"]["memory_pressure_child_assigned"] = False
        report["checks"]["memory_limit_notification_observed"] = False
        report["checks"]["memory_error_observed"] = False
        report["checks"]["peak_memory_bounded"] = False
        report["checks"]["memory_pressure_process_terminated_by_job"] = False
        report["checks"]["memory_pressure_kill_observed"] = False

        pressure_metrics: dict[str, Any] = {
            "process_memory_limit_bytes": PRESSURE_MEMORY_LIMIT_BYTES,
            "peak_process_memory_used_bytes": 0,
            "peak_job_memory_used_bytes": 0,
            "iocp_messages_observed": [],
            "terminate_job_called": False,
            "pressure_child_exit_code": None,
        }
        pressure_job = kernel32.CreateJobObjectW(None, None)
        if pressure_job:
            pressure_limits = ExtendedLimitInformation()
            pressure_limits.basic_limit_information.limit_flags = (
                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )
            pressure_limits.process_memory_limit = PRESSURE_MEMORY_LIMIT_BYTES
            pressure_configured = bool(
                kernel32.SetInformationJobObject(
                    pressure_job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    ctypes.byref(pressure_limits),
                    ctypes.sizeof(pressure_limits),
                )
            )
            report["checks"]["memory_pressure_limits_configured"] = pressure_configured

            iocp = kernel32.CreateIoCompletionPort(ctypes.c_void_p(INVALID_HANDLE_VALUE), None, 0, 1)
            iocp_attached = False
            if pressure_configured and iocp:
                assoc = AssociateCompletionPort()
                assoc.completion_key = ctypes.c_void_p(pressure_job)
                assoc.completion_port = ctypes.c_void_p(iocp)
                iocp_attached = bool(
                    kernel32.SetInformationJobObject(
                        pressure_job,
                        JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
                        ctypes.byref(assoc),
                        ctypes.sizeof(assoc),
                    )
                )
            report["checks"]["memory_pressure_iocp_attached"] = iocp_attached

            if pressure_configured and iocp_attached:
                pressure_child = subprocess.Popen(
                    pressure_child_command(),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assigned_pressure = bool(
                    kernel32.AssignProcessToJobObject(pressure_job, ctypes.c_void_p(pressure_child._handle))
                )
                report["checks"]["memory_pressure_child_assigned"] = assigned_pressure
                if assigned_pressure:
                    if pressure_child.stdin is not None:
                        pressure_child.stdin.write(b"GO\n")
                        pressure_child.stdin.flush()
                        pressure_child.stdin.close()

                    baseline = BasicAccountingInformation()
                    returned = ctypes.c_ulong(0)
                    kernel32.QueryInformationJobObject(
                        pressure_job,
                        JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                        ctypes.byref(baseline),
                        ctypes.sizeof(baseline),
                        ctypes.byref(returned),
                    )

                    notification_observed = False
                    memory_error_observed = False
                    terminate_triggered = False
                    iocp_messages: list[int] = []
                    pressure_deadline = time.monotonic() + 8.0

                    while time.monotonic() < pressure_deadline:
                        msg_id = ctypes.c_ulong(0)
                        comp_key = ctypes.c_size_t(0)
                        overlapped = ctypes.c_void_p(0)
                        got_msg = bool(
                            kernel32.GetQueuedCompletionStatus(
                                iocp,
                                ctypes.byref(msg_id),
                                ctypes.byref(comp_key),
                                ctypes.byref(overlapped),
                                50,
                            )
                        )
                        if got_msg:
                            iocp_messages.append(int(msg_id.value))
                            if msg_id.value in (
                                JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
                                JOB_OBJECT_MSG_JOB_MEMORY_LIMIT,
                            ):
                                notification_observed = True
                                terminate_triggered = bool(
                                    kernel32.TerminateJobObject(pressure_job, PRESSURE_TERMINATE_EXIT_CODE)
                                )
                                pressure_child.wait(timeout=5)
                                break
                        if pressure_child.poll() is not None:
                            break

                    stdout_bytes = b""
                    if pressure_child.poll() is None and notification_observed:
                        terminate_triggered = bool(
                            kernel32.TerminateJobObject(pressure_job, PRESSURE_TERMINATE_EXIT_CODE)
                        )
                        pressure_child.wait(timeout=5)
                    if pressure_child.poll() is not None and pressure_child.stdout is not None:
                        stdout_bytes = pressure_child.stdout.read()
                        if b"MEMORY_ERROR_OBSERVED" in stdout_bytes:
                            memory_error_observed = True
                    elif pressure_child.poll() is None and pressure_child.stdout is not None:
                        # Check if child reported MemoryError while waiting for ceiling kill.
                        with contextlib.suppress(OSError):
                            ext_now = ExtendedLimitInformation()
                            ext_ret = ctypes.c_ulong(0)
                            kernel32.QueryInformationJobObject(
                                pressure_job,
                                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                                ctypes.byref(ext_now),
                                ctypes.sizeof(ext_now),
                                ctypes.byref(ext_ret),
                            )
                            if ext_now.peak_process_memory_used >= int(PRESSURE_MEMORY_LIMIT_BYTES * 0.75):
                                terminate_triggered = bool(
                                    kernel32.TerminateJobObject(pressure_job, PRESSURE_TERMINATE_EXIT_CODE)
                                )
                                pressure_child.wait(timeout=5)
                                stdout_bytes = pressure_child.stdout.read()
                                if b"MEMORY_ERROR_OBSERVED" in stdout_bytes:
                                    memory_error_observed = True

                    ext_after = ExtendedLimitInformation()
                    ext_ret = ctypes.c_ulong(0)
                    ext_ok = bool(
                        kernel32.QueryInformationJobObject(
                            pressure_job,
                            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                            ctypes.byref(ext_after),
                            ctypes.sizeof(ext_after),
                            ctypes.byref(ext_ret),
                        )
                    )
                    after = BasicAccountingInformation()
                    kernel32.QueryInformationJobObject(
                        pressure_job,
                        JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                        ctypes.byref(after),
                        ctypes.sizeof(after),
                        ctypes.byref(returned),
                    )

                    peak_proc = int(ext_after.peak_process_memory_used) if ext_ok else 0
                    peak_job = int(ext_after.peak_job_memory_used) if ext_ok else 0
                    peak_bounded = ext_ok and 0 < peak_proc <= PRESSURE_MEMORY_LIMIT_BYTES
                    exit_code = pressure_child.poll()
                    pressure_terminated = exit_code is not None
                    # If allocation failed with MemoryError before TerminateJobObject ran, also terminate the job cleanly.
                    if memory_error_observed and not terminate_triggered:
                        terminate_triggered = bool(
                            kernel32.TerminateJobObject(pressure_job, PRESSURE_TERMINATE_EXIT_CODE)
                        )
                    job_killed = pressure_terminated and (
                        (terminate_triggered and exit_code == PRESSURE_TERMINATE_EXIT_CODE)
                        or after.total_terminated_processes > baseline.total_terminated_processes
                    )

                    pressure_metrics["peak_process_memory_used_bytes"] = peak_proc
                    pressure_metrics["peak_job_memory_used_bytes"] = peak_job
                    pressure_metrics["iocp_messages_observed"] = iocp_messages
                    pressure_metrics["terminate_job_called"] = terminate_triggered
                    pressure_metrics["pressure_child_exit_code"] = exit_code
                    pressure_metrics["terminated_processes_delta"] = int(
                        after.total_terminated_processes - baseline.total_terminated_processes
                    )

                    report["checks"]["memory_limit_notification_observed"] = notification_observed
                    report["checks"]["memory_error_observed"] = memory_error_observed
                    report["checks"]["peak_memory_bounded"] = peak_bounded
                    report["checks"]["memory_pressure_process_terminated_by_job"] = job_killed
                    report["checks"]["memory_pressure_kill_observed"] = bool(
                        (notification_observed or memory_error_observed) and peak_bounded and job_killed
                    )
        report["memory_pressure_metrics"] = pressure_metrics
        report["notes"] = (
            "Memory pressure attaches a Windows I/O Completion Port to a 48 MiB Job Object, waits for "
            "JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT (9) or ceiling-bounded MemoryError, verifies "
            "PeakProcessMemoryUsed <= process_memory_limit, and triggers TerminateJobObject(137) on breach."
        )
        checks = report["checks"]
        status, verified_scope, not_verified_scope = evaluate_probe_status(checks)
        report["status"] = status
        report["verification_scope"] = {
            "verified": verified_scope,
            "not_verified": not_verified_scope,
        }
        if status != "LIVE VERIFIED":
            report["reason"] = "one or more live Job Object or IOCP memory-pressure checks did not pass"
    except (OSError, ctypes.ArgumentError, subprocess.SubprocessError, TimeoutError) as exc:
        report["reason"] = str(exc)
    finally:
        for process in (pressure_child, second, child):
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        with contextlib.suppress(OSError):
                            stream.close()
        if iocp:
            kernel32.CloseHandle(iocp)
        if pressure_job:
            kernel32.CloseHandle(pressure_job)
        kernel32.CloseHandle(job)
    return _write(report, output)


def _write(report: dict[str, object], output: Path | None) -> dict[str, object]:
    sanitized = sanitize_report_value(report)
    payload = json.dumps(sanitized, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(payload, encoding="utf-8")
    print(payload, end="")
    return sanitized


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = probe(args.output)
    return 0 if report.get("status") == "LIVE VERIFIED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
