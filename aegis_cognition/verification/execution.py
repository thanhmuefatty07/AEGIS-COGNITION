"""Lab-bound local verification command construction and execution helpers.

This module deliberately does not expose a general shell.  It builds bounded
argv vectors from discovered project metadata and is intended to be invoked by
the existing Lab ``tool_call`` execution cell.  The worker is therefore an
edge adapter, not a second scheduler or evidence authority.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import importlib.util
import math
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import tomllib
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, cast
from xml.etree import ElementTree

from .. import runtime as runtime_module
from ..agent_efficiency import managed_scratch_dir
from .adapters import AdapterFailure, AdapterRegistry, PythonAdapter
from .adapters._common import ManifestDrivenAdapter
from .contracts import ProjectProfile

_REAL_SUBPROCESS_POPEN = subprocess.Popen
_REAL_CREATE_SUBPROCESS_EXEC = asyncio.create_subprocess_exec
_MAX_CARGO_CONFIG_BYTES = 1024 * 1024
_MAX_CARGO_CONFIG_FILES = 128

_PROCESS_EXECUTION_CELL_ACTIVE: ContextVar[bool] = ContextVar("aegis_process_execution_cell_active", default=False)
_EXECUTION_LANE_LOCK = threading.Lock()
_EXECUTION_LANE_SEMAPHORES: dict[int, threading.Semaphore] = {}


def _rust_execution_lanes_snapshot() -> dict[str, object]:
    """Query the Rust ExecutionLanes runtime bridge (or fail-closed conservative limits)."""
    raw: dict[str, object]
    try:
        raw = cast(dict[str, object], runtime_module.execution_lanes())
    except Exception:
        raw = {"schema": "aegis.resource.v1", "authoritative": False, "lanes": dict[str, object]()}
    lanes_val = raw.get("lanes")
    concurrency = max(1, min(4, os.cpu_count() or 1))
    clean_lanes: dict[str, object] = {}
    if isinstance(lanes_val, dict):
        lanes_map = cast(dict[str, object], lanes_val)
        clean_lanes = dict(lanes_map)
        for candidate_key in ("local_verification", "local_cpu", "cpu", "foreground"):
            lane_val = lanes_map.get(candidate_key)
            if isinstance(lane_val, dict):
                lane_cfg = cast(dict[str, object], lane_val)
                cap = lane_cfg.get("max_concurrency") or lane_cfg.get("concurrency") or lane_cfg.get("slots")
                if type(cap) is int and cap > 0:
                    concurrency = cap
                    break
    return {
        "schema": str(raw.get("schema", "aegis.resource.v1")),
        "authoritative": bool(raw.get("authoritative", False)),
        "concurrency_limit": concurrency,
        "lanes": clean_lanes,
    }


@contextmanager
def _verification_lane_slot() -> Generator[dict[str, object]]:
    """Bind local verification execution to the Rust ExecutionLanes concurrency budget."""
    snapshot = _rust_execution_lanes_snapshot()
    limit = max(1, int(cast(int, snapshot.get("concurrency_limit", 1))))
    with _EXECUTION_LANE_LOCK:
        semaphore = _EXECUTION_LANE_SEMAPHORES.get(limit)
        if semaphore is None:
            semaphore = threading.Semaphore(limit)
            _EXECUTION_LANE_SEMAPHORES[limit] = semaphore
    semaphore.acquire()
    try:
        yield snapshot
    finally:
        semaphore.release()


@contextmanager
def process_execution_cell_scope() -> Generator[None]:
    token = _PROCESS_EXECUTION_CELL_ACTIVE.set(True)
    try:
        yield
    finally:
        _PROCESS_EXECUTION_CELL_ACTIVE.reset(token)


_MAX_OUTPUT_BYTES = 256 * 1024
_MAX_CAPTURE_BYTES = 8 * 1024 * 1024
_OUTPUT_READ_CHUNK_BYTES = 64 * 1024
_MAX_JUNIT_XML_BYTES = 64 * 1024 * 1024
_MAX_CARGO_OUTPUT_BYTES = 64 * 1024 * 1024
_MAX_TIMEOUT_SECONDS = 3_600.0
_MAX_COMMAND_ARGUMENTS = 512


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _bounded_text(data: bytes) -> str:
    if len(data) <= _MAX_OUTPUT_BYTES:
        return data.decode("utf-8", errors="replace")
    clipped = data[:_MAX_OUTPUT_BYTES]
    return clipped.decode("utf-8", errors="replace") + "\n[AESE_OUTPUT_TRUNCATED]"


class _BoundedOutputCapture:
    def __init__(self, stdout_file: Any, stderr_file: Any) -> None:
        self.stdout_file = stdout_file
        self.stderr_file = stderr_file
        self.captured_bytes = 0
        self.exceeded = False
        self.failed = False
        self._lock = threading.Lock()

    def append(self, stream: str, chunk: bytes) -> bool:
        target = self.stdout_file if stream == "stdout" else self.stderr_file
        with self._lock:
            remaining = max(0, _MAX_CAPTURE_BYTES - self.captured_bytes)
            captured = min(len(chunk), remaining)
            if captured:
                target.write(chunk[:captured])
                self.captured_bytes += captured
            if captured < len(chunk):
                self.exceeded = True
            return self.exceeded

    def mark_failed(self) -> None:
        with self._lock:
            self.failed = True


class _SettableEvent(Protocol):
    def set(self) -> None: ...


def _capture_sync_pipe(
    pipe: Any,
    *,
    stream: str,
    capture: _BoundedOutputCapture,
    limit_reached: _SettableEvent,
) -> None:
    try:
        while True:
            chunk = pipe.read(_OUTPUT_READ_CHUNK_BYTES)
            if not chunk:
                return
            if capture.append(stream, chunk):
                limit_reached.set()
    except OSError, ValueError:
        capture.mark_failed()
        limit_reached.set()
    finally:
        with contextlib.suppress(OSError, ValueError):
            pipe.close()


async def _capture_async_pipe(
    pipe: asyncio.StreamReader,
    *,
    stream: str,
    capture: _BoundedOutputCapture,
    limit_reached: asyncio.Event,
) -> None:
    try:
        while True:
            chunk = await pipe.read(_OUTPUT_READ_CHUNK_BYTES)
            if not chunk:
                return
            if capture.append(stream, chunk):
                limit_reached.set()
    except OSError, ValueError:
        capture.mark_failed()
        limit_reached.set()


def _read_artifact(handle: Any) -> tuple[str, int, str]:
    """Hash a temporary output file and return only bounded text to memory."""

    handle.seek(0)
    digest = hashlib.sha256()
    size = 0
    prefix = bytearray()
    while True:
        chunk = handle.read(64 * 1024)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
        if len(prefix) < _MAX_OUTPUT_BYTES:
            prefix.extend(chunk[: _MAX_OUTPUT_BYTES - len(prefix)])
    text = _bounded_text(bytes(prefix))
    if size > _MAX_OUTPUT_BYTES:
        text += "\n[AESE_OUTPUT_TRUNCATED]"
    return digest.hexdigest(), size, text


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _relative_existing_paths(root: Path, candidates: list[Path]) -> tuple[str, ...]:
    selected: list[str] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if not _path_is_within(resolved, root) or not resolved.exists():
            continue
        selected.append(resolved.relative_to(root).as_posix())
    return tuple(dict.fromkeys(selected))


@dataclass(frozen=True, slots=True)
class _PytestJUnitSummary:
    discovered: int
    passed: int
    failed: int
    skipped: int
    test_ids: tuple[str, ...]
    report_sha256: str
    report_size: int
    collection_errors: int = 0


@dataclass(frozen=True, slots=True)
class _CargoTestSummary:
    discovered: int
    passed: int
    failed: int
    ignored: int
    filtered: int
    report_sha256: str
    report_size: int
    summary: str
    skipped: int = 0
    test_ids: tuple[str, ...] = ()


_CARGO_RUNNING_RE = re.compile(r"^running (?P<count>\d+) tests?$", re.ASCII)
_CARGO_RESULT_RE = re.compile(
    r"^test result: (?P<result>ok|FAILED)\. "
    r"(?P<passed>\d+) passed; (?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; (?P<measured>\d+) measured; "
    r"(?P<filtered>\d+) filtered out; finished in (?P<duration>\d+(?:\.\d+)?s)$",
    re.ASCII,
)
_CARGO_CASE_RE = re.compile(r"^test (?P<name>.+) \.\.\. (?P<result>ok|FAILED|ignored)$")


def _parse_cargo_test_report(report_file: Any) -> _CargoTestSummary:
    report_file.seek(0)
    payload = report_file.read(_MAX_CARGO_OUTPUT_BYTES + 1)
    if len(payload) > _MAX_CARGO_OUTPUT_BYTES:
        raise ValueError("Cargo test output exceeds the size limit")
    if not payload:
        raise ValueError("Cargo test output is empty")

    pending_run_count: int | None = None
    pending_case_counts = {"ok": 0, "FAILED": 0, "ignored": 0}
    pending_test_ids: list[str] = []
    pending_test_id_set: set[str] = set()
    reading_failure_details = False
    summary_counts = {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "discovered": 0}
    test_ids: list[str] = []
    summary_lines: list[str] = []
    summary_count = 0
    for line in payload.decode("utf-8", errors="replace").splitlines():
        if line.startswith("running "):
            match = _CARGO_RUNNING_RE.fullmatch(line)
            if match is None or pending_run_count is not None:
                raise ValueError("Cargo test run header is malformed or incomplete")
            pending_run_count = int(match.group("count"), 10)
            pending_case_counts = {"ok": 0, "FAILED": 0, "ignored": 0}
            pending_test_ids = []
            pending_test_id_set = set()
            reading_failure_details = False
            continue

        if line.startswith("test result:"):
            match = _CARGO_RESULT_RE.fullmatch(line)
            if match is None or pending_run_count is None:
                raise ValueError("Cargo test result summary is malformed or unbound")
            counts = {
                name: int(match.group(name), 10) for name in ("passed", "failed", "ignored", "measured", "filtered")
            }
            if counts["measured"]:
                raise ValueError("Cargo measured benchmark results are unsupported")
            executed = counts["passed"] + counts["failed"] + counts["ignored"]
            if pending_run_count != executed:
                raise ValueError("Cargo running count does not match the test result summary")
            expected_case_counts = {
                "ok": counts["passed"],
                "FAILED": counts["failed"],
                "ignored": counts["ignored"],
            }
            if pending_case_counts != expected_case_counts:
                raise ValueError("Cargo test case lines do not match the result summary")
            expected_result = "FAILED" if counts["failed"] else "ok"
            if match.group("result") != expected_result:
                raise ValueError("Cargo summary status does not match its failure count")
            summary_counts["passed"] += counts["passed"]
            summary_counts["failed"] += counts["failed"]
            summary_counts["ignored"] += counts["ignored"]
            summary_counts["filtered"] += counts["filtered"]
            summary_counts["discovered"] += executed + counts["filtered"]
            suite_prefix = f"cargo-suite-{summary_count + 1}::"
            test_ids.extend(f"{suite_prefix}{test_id}" for test_id in pending_test_ids)
            summary_lines.append(line)
            summary_count += 1
            pending_run_count = None
            reading_failure_details = False
            continue

        if pending_run_count is not None and line.strip():
            if line == "failures:":
                reading_failure_details = True
                continue
            if reading_failure_details:
                continue
            match = _CARGO_CASE_RE.fullmatch(line)
            if match is None:
                raise ValueError("Cargo test output contains an unrecognized case result")
            test_id = match.group("name")
            if test_id in pending_test_id_set:
                raise ValueError("Cargo test output contains duplicate case identities")
            pending_test_id_set.add(test_id)
            pending_test_ids.append(test_id)
            pending_case_counts[match.group("result")] += 1

    if pending_run_count is not None:
        raise ValueError("Cargo test output ended before the result summary")
    if summary_count == 0:
        raise ValueError("Cargo test output contains no result summary")
    return _CargoTestSummary(
        discovered=summary_counts["discovered"],
        passed=summary_counts["passed"],
        failed=summary_counts["failed"],
        ignored=summary_counts["ignored"],
        filtered=summary_counts["filtered"],
        report_sha256=hashlib.sha256(payload).hexdigest(),
        report_size=len(payload),
        summary=summary_lines[-1],
        test_ids=tuple(test_ids),
    )


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _junit_count(root: ElementTree.Element, name: str) -> int | None:
    raw_value = root.attrib.get(name)
    if raw_value is None:
        return None
    try:
        value = int(raw_value, 10)
    except ValueError as error:
        raise ValueError(f"JUnit {name} count is malformed") from error
    if value < 0:
        raise ValueError(f"JUnit {name} count is negative")
    return value


def _junit_total(root: ElementTree.Element, suites: tuple[ElementTree.Element, ...], name: str) -> int | None:
    total = _junit_count(root, name)
    if total is not None:
        return total
    if _xml_local_name(root.tag) == "testsuite":
        return None
    if not suites:
        return 0
    suite_counts = tuple(_junit_count(suite, name) for suite in suites)
    if any(count is None for count in suite_counts):
        return None
    return sum(cast(int, count) for count in suite_counts)


def _parse_pytest_junit_report(report_path: Path) -> _PytestJUnitSummary:
    try:
        with report_path.open("rb") as report_file:
            payload = report_file.read(_MAX_JUNIT_XML_BYTES + 1)
        if len(payload) > _MAX_JUNIT_XML_BYTES:
            raise ValueError("JUnit report exceeds the size limit")
    except OSError as error:
        raise ValueError("JUnit report is unavailable") from error
    report_size = len(payload)
    if not payload:
        raise ValueError("JUnit report is empty")
    if payload.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00<", b"<\x00")):
        raise ValueError("JUnit report must be UTF-8 XML")
    try:
        xml_text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("JUnit report is not valid UTF-8 XML") from error
    lowered_xml = xml_text.casefold()
    if "<!doctype" in lowered_xml or "<!entity" in lowered_xml:
        raise ValueError("JUnit report declarations are unsupported")
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as error:
        raise ValueError("JUnit report is malformed XML") from error
    if _xml_local_name(root.tag) not in {"testsuite", "testsuites"}:
        raise ValueError("JUnit report root is not a test suite")
    suites = (
        (root,)
        if _xml_local_name(root.tag) == "testsuite"
        else tuple(child for child in root if _xml_local_name(child.tag) == "testsuite")
    )

    test_ids: list[str] = []
    outcomes = {"failure": 0, "error": 0, "skipped": 0}
    collection_errors = 0
    allowed_case_children = {
        "failure",
        "error",
        "skipped",
        "system-out",
        "system-err",
        "properties",
        "rerunFailure",
        "flakyFailure",
    }
    failure_tags = {"failure", "rerunFailure", "flakyFailure"}
    seen_test_ids: set[str] = set()
    for test_case in (node for node in root.iter() if _xml_local_name(node.tag) == "testcase"):
        classname = test_case.attrib.get("classname", "")
        name = test_case.attrib.get("name", "")
        child_tags = [_xml_local_name(child.tag) for child in test_case]
        if any(tag not in allowed_case_children for tag in child_tags):
            raise ValueError("JUnit test case contains an unknown result element")
        case_outcomes = [tag for tag in child_tags if tag in outcomes or tag in failure_tags]
        if len(case_outcomes) > 1:
            raise ValueError("JUnit test case has conflicting outcomes")
        is_collection_error = not classname.strip() and bool(name.strip()) and "error" in case_outcomes
        if not is_collection_error and (not classname.strip() or not name.strip()):
            raise ValueError("JUnit test case identity is incomplete")
        test_id = f"<collection>::{name}" if is_collection_error else f"{classname}::{name}"
        if test_id in seen_test_ids:
            raise ValueError("JUnit test case identities are not unique")
        seen_test_ids.add(test_id)
        test_ids.append(test_id)
        if is_collection_error:
            collection_errors += 1
        if case_outcomes:
            outcome = case_outcomes[0]
            if outcome in failure_tags:
                outcomes["failure"] += 1
            else:
                outcomes[outcome] += 1

    declared_tests = _junit_total(root, suites, "tests")
    if declared_tests is None:
        if test_ids:
            raise ValueError("JUnit report omits the collected test count")
        declared_tests = 0
    if declared_tests != len(test_ids):
        raise ValueError("JUnit collected test count does not match test cases")
    for name, actual in outcomes.items():
        declared = _junit_total(root, suites, name if name != "failure" else "failures")
        if declared is not None and declared != actual:
            raise ValueError(f"JUnit {name} count does not match test case outcomes")

    failed = outcomes["failure"] + outcomes["error"]
    return _PytestJUnitSummary(
        discovered=declared_tests,
        passed=declared_tests - failed - outcomes["skipped"],
        failed=failed,
        skipped=outcomes["skipped"],
        test_ids=tuple(sorted(test_ids)),
        report_sha256=hashlib.sha256(payload).hexdigest(),
        report_size=report_size,
        collection_errors=collection_errors,
    )


def _resolve_rustup_tool(tool: str, *, cwd: Path) -> str | None:
    """Resolve one Rust tool through rustup without invoking a shell."""

    discovered = shutil.which(tool)
    if discovered is None:
        return None
    rustup = shutil.which("rustup")
    if rustup is None:
        return str(Path(discovered))
    try:
        resolved = subprocess.run(
            (rustup, "which", tool),
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            cwd=cwd,
            shell=False,
        )
    except OSError, subprocess.SubprocessError:
        return str(Path(discovered))
    candidate_text = resolved.stdout.strip().splitlines()[-1] if resolved.stdout.strip() else ""
    if not candidate_text:
        return str(Path(discovered))
    candidate = Path(candidate_text).expanduser()
    if candidate.is_file() and candidate.name.casefold() in {tool, f"{tool}.exe"}:
        return str(candidate)
    return str(Path(discovered))


def _resolve_cargo_executable(*, cwd: Path) -> str | None:
    """Resolve Cargo's real toolchain binary when rustup exposes a shim.

    Windows can execute the rustup-managed ``cargo.exe`` shim from an
    interactive shell but fail when the same shim is passed directly to a
    spawned process.  Resolving through rustup keeps command construction
    shell-free while giving Lab a stable executable path.
    """

    return _resolve_rustup_tool("cargo", cwd=cwd)


def _require_active_cargo_executable(command: LocalVerificationCommand, *, cwd: Path) -> None:
    if command.adapter != "rust-cargo" or command.framework != "cargo":
        return
    expected = _resolve_cargo_executable(cwd=cwd)
    if expected is None:
        raise ValueError("Cargo adapter cannot resolve the active toolchain executable")
    actual_path = os.path.normcase(str(Path(command.executable).expanduser().resolve()))
    expected_path = os.path.normcase(str(Path(expected).expanduser().resolve()))
    if actual_path != expected_path:
        raise ValueError("Cargo adapter executable does not match the active toolchain binary")
    for variable, tool, required in (("RUSTC", "rustc", True), ("RUSTDOC", "rustdoc", False)):
        expected_tool = _resolve_rustup_tool(tool, cwd=cwd)
        configured_tool = command.environment.get(variable)
        if expected_tool is None:
            if required or configured_tool is not None:
                raise ValueError(f"Cargo adapter cannot bind its active {tool} executable")
            continue
        if configured_tool is None:
            raise ValueError(f"Cargo adapter must bind the active {tool} executable")
        configured_path = os.path.normcase(str(Path(configured_tool).expanduser().resolve()))
        expected_tool_path = os.path.normcase(str(Path(expected_tool).expanduser().resolve()))
        if configured_path != expected_tool_path:
            raise ValueError(f"Cargo adapter {tool} does not match the active toolchain binary")


def _rustc_toolchain_version(environment: Mapping[str, str], *, cwd: Path) -> str:
    executable = environment.get("RUSTC")
    if executable is None:
        return "UNKNOWN"
    try:
        result = subprocess.run(
            (executable, "--version"),
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            cwd=cwd,
            env=dict(environment),
            shell=False,
        )
    except OSError, subprocess.SubprocessError:
        return "UNKNOWN"
    version = result.stdout.strip()
    if not version.startswith("rustc ") or len(version) > 128 or "\n" in version:
        return "UNKNOWN"
    return version


def _python_runtime_dll_directory() -> Path | None:
    """Find the active Python runtime directory for native extension loads."""

    major_minor = f"{sys.version_info.major}{sys.version_info.minor}"
    dot_major_minor = f"{sys.version_info.major}.{sys.version_info.minor}"
    dll_names = (
        f"python{major_minor}.dll",
        f"python{major_minor}t.dll",
        f"libpython{dot_major_minor}.dylib",
        f"libpython{dot_major_minor}t.dylib",
        f"libpython{dot_major_minor}.so",
        f"libpython{dot_major_minor}t.so",
        f"libpython{dot_major_minor}.so.1.0",
    )
    raw_candidates = [
        Path(sys.base_prefix),
        Path(sys.prefix),
        Path(sys.base_prefix) / "lib",
        Path(sys.prefix) / "lib",
        Path(sys.executable).parent,
        Path(sys.executable).parent.parent,
    ]
    libdir = sysconfig.get_config_var("LIBDIR")
    if isinstance(libdir, str) and libdir:
        raw_candidates.insert(0, Path(libdir))
    for candidate in dict.fromkeys(path.expanduser().resolve() for path in raw_candidates):
        if any((candidate / dll_name).is_file() for dll_name in dll_names):
            return candidate
    return None


@dataclass(frozen=True, slots=True)
class LocalVerificationCommand:
    """One generated, shell-free command admitted through Lab."""

    command_id: str
    adapter: str
    framework: str
    executable: str
    argv: tuple[str, ...]
    working_directory: str
    timeout_seconds: float
    source_revision: str
    environment: Mapping[str, str] = field(default_factory=lambda: dict[str, str]())
    strict_zero_skip: bool = False

    def validate(self) -> None:
        if any(
            type(value) is not str or not value.strip() or "\x00" in value
            for value in (
                self.command_id,
                self.adapter,
                self.framework,
                self.executable,
                self.working_directory,
                self.source_revision,
            )
        ):
            raise ValueError("local verification command identity is invalid")
        if type(self.argv) not in (tuple, list) or not self.argv or len(self.argv) > _MAX_COMMAND_ARGUMENTS:
            raise ValueError("local verification command argv is invalid")
        if any(type(argument) is not str or "\x00" in argument for argument in self.argv):
            raise ValueError("local verification command argv contains invalid text")
        if (
            type(self.timeout_seconds) not in (int, float)
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(float(self.timeout_seconds))
            or not 0 < float(self.timeout_seconds) <= _MAX_TIMEOUT_SECONDS
        ):
            raise ValueError("local verification timeout is outside the bounded range")
        root = Path(self.working_directory).expanduser().resolve()
        if not root.is_dir():
            raise ValueError("local verification working directory is not a directory")
        executable = Path(self.executable).expanduser().resolve()
        if not executable.is_file():
            raise ValueError("local verification executable is not an existing file")
        if any(
            type(key) is not str or type(value) is not str or not key.strip() or "\x00" in key or "\x00" in value
            for key, value in self.environment.items()
        ):
            raise ValueError("local verification environment is invalid")
        if type(self.strict_zero_skip) is not bool:
            raise ValueError("local verification strict_zero_skip must be boolean")

    def as_dict(self) -> dict[str, object]:
        self.validate()
        payload: dict[str, object] = {
            "command_id": self.command_id,
            "adapter": self.adapter,
            "framework": self.framework,
            "executable": self.executable,
            "argv": tuple(self.argv),
            "working_directory": self.working_directory,
            "timeout_seconds": float(self.timeout_seconds),
            "source_revision": self.source_revision,
            "environment": dict(self.environment),
        }
        if self.strict_zero_skip:
            payload["strict_zero_skip"] = True
        return payload

    @classmethod
    def from_mapping(cls, value: object) -> LocalVerificationCommand:
        if not isinstance(value, Mapping):
            raise ValueError("local verification command payload is not a mapping")
        typed = cast(Mapping[str, object], value)
        raw_argv = typed.get("argv")
        if type(raw_argv) not in (list, tuple):
            raise ValueError("local verification command argv payload is invalid")
        raw_environment = typed.get("environment", {})
        if not isinstance(raw_environment, Mapping):
            raise ValueError("local verification command environment payload is invalid")
        environment_items = tuple(cast(Mapping[object, object], raw_environment).items())
        if any(type(key) is not str or type(item) is not str for key, item in environment_items):
            raise ValueError("local verification command environment values are invalid")
        raw_strict = typed.get("strict_zero_skip", False)
        if type(raw_strict) is not bool:
            raise ValueError("local verification strict_zero_skip payload is invalid")
        command = cls(
            command_id=cast(str, typed.get("command_id", "")),
            adapter=cast(str, typed.get("adapter", "")),
            framework=cast(str, typed.get("framework", "")),
            executable=cast(str, typed.get("executable", "")),
            argv=tuple(cast(list[Any] | tuple[Any, ...], raw_argv)),
            working_directory=cast(str, typed.get("working_directory", "")),
            timeout_seconds=cast(float, typed.get("timeout_seconds", 0.0)),
            source_revision=cast(str, typed.get("source_revision", "")),
            environment={cast(str, key): cast(str, item) for key, item in environment_items},
            strict_zero_skip=raw_strict,
        )
        command.validate()
        return command


def _pytest_manifest_testpaths(root: Path) -> tuple[str, ...]:
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        data: dict[str, object]
        try:
            data = cast(dict[str, object], tomllib.loads(pyproject.read_text(encoding="utf-8", errors="replace")))
        except OSError, tomllib.TOMLDecodeError:
            data = {}
        tool_obj = data.get("tool")
        tool = cast(dict[str, object], tool_obj) if isinstance(tool_obj, dict) else None
        pytest_obj = tool.get("pytest") if tool is not None else None
        pytest_cfg = cast(dict[str, object], pytest_obj) if isinstance(pytest_obj, dict) else None
        ini_obj = pytest_cfg.get("ini_options") if pytest_cfg is not None else None
        ini_opts = cast(dict[str, object], ini_obj) if isinstance(ini_obj, dict) else None
        raw_testpaths = ini_opts.get("testpaths") if ini_opts is not None else None
        if isinstance(raw_testpaths, list):
            candidates = [
                root / item for item in cast(list[object], raw_testpaths) if isinstance(item, str) and item.strip()
            ]
            resolved = _relative_existing_paths(root, candidates)
            if resolved:
                return resolved
    for ini_name in ("pytest.ini", "setup.cfg"):
        ini_path = root / ini_name
        if not ini_path.is_file():
            continue
        import configparser

        parser = configparser.ConfigParser()
        try:
            parser.read(ini_path, encoding="utf-8")
        except configparser.Error, OSError:
            continue
        for section in ("pytest", "tool:pytest"):
            if parser.has_option(section, "testpaths"):
                raw = parser.get(section, "testpaths")
                items = [root / token for token in raw.split() if token.strip()]
                resolved = _relative_existing_paths(root, items)
                if resolved:
                    return resolved
    return ()


def _python_test_paths(
    root: Path,
    *,
    deep: bool,
    changed_paths: tuple[str, ...] = (),
) -> tuple[str, ...]:
    configured = _pytest_manifest_testpaths(root)
    if deep:
        if configured:
            return configured
        tests_root = root / "tests"
        if tests_root.is_dir():
            return _relative_existing_paths(root, [tests_root])
        return PythonAdapter().discover_from_root(root, changed_paths=changed_paths)

    discovered = PythonAdapter().discover_from_root(root, changed_paths=changed_paths)
    if changed_paths and discovered:
        changed_stems = {Path(p).stem for p in changed_paths}
        matched = tuple(
            path
            for path in discovered
            if path in changed_paths or any(stem in path for stem in changed_stems if len(stem) >= 3)
        )
        if matched:
            return matched[:32]
    if configured:
        return configured
    tests_root = root / "tests"
    if tests_root.is_dir():
        return _relative_existing_paths(root, [tests_root])
    return discovered[:32]


def _discover_rust_primary_crate(root: Path) -> str | None:
    manifest = root / "Cargo.toml"
    if not manifest.is_file():
        return None
    data: dict[str, object]
    try:
        data = cast(dict[str, object], tomllib.loads(manifest.read_text(encoding="utf-8", errors="replace")))
    except OSError, tomllib.TOMLDecodeError:
        return None
    pkg_obj = data.get("package")
    if isinstance(pkg_obj, dict):
        pkg_name = cast(dict[str, object], pkg_obj).get("name")
        if isinstance(pkg_name, str) and pkg_name.strip():
            return pkg_name.strip()
    ws_obj = data.get("workspace")
    members = cast(dict[str, object], ws_obj).get("members") if isinstance(ws_obj, dict) else None
    if isinstance(members, list):
        for member in cast(list[object], members):
            if not isinstance(member, str) or not member.strip():
                continue
            member_toml = root / member / "Cargo.toml"
            if member_toml.is_file():
                sub: dict[str, object]
                try:
                    sub = cast(
                        dict[str, object], tomllib.loads(member_toml.read_text(encoding="utf-8", errors="replace"))
                    )
                except OSError, tomllib.TOMLDecodeError:
                    continue
                sub_pkg = sub.get("package")
                if isinstance(sub_pkg, dict):
                    sub_name = cast(dict[str, object], sub_pkg).get("name")
                    if isinstance(sub_name, str) and sub_name.strip():
                        return sub_name.strip()
    return None


def _is_path_inside_directory(candidate: Path, directory: Path) -> bool:
    """Return True if `candidate` (either lexically or after resolving symlinks) sits inside `directory`."""

    resolved_dir = directory.expanduser().resolve(strict=False)
    norm_dir = os.path.normcase(str(resolved_dir))
    for form in (Path(os.path.abspath(str(candidate.expanduser()))), candidate.expanduser().resolve(strict=False)):
        norm_form = os.path.normcase(str(form))
        try:
            if os.path.commonpath((norm_dir, norm_form)) == norm_dir:
                return True
        except ValueError:
            continue
    return False


def _trusted_system_path(root: Path) -> str:
    """Return PATH stripped of empty/dot entries and any directory residing inside untrusted `root`."""

    raw_path = os.environ.get("PATH", "")
    kept: list[str] = []
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned or cleaned in {".", "./", ".\\"}:
            continue
        entry_path = Path(cleaned)
        if not entry_path.is_absolute():
            continue
        if _is_path_inside_directory(entry_path, root):
            continue
        kept.append(cleaned)
    return os.pathsep.join(kept)


def _is_untrusted_workspace_executable(executable: str, *, root: Path, adapter: str = "") -> bool:
    """Fail-closed check blocking execution of binaries residing inside the untrusted workspace root."""

    raw = executable.strip()
    if not raw or "\x00" in raw:
        return True
    resolved_root = root.expanduser().resolve(strict=False)
    exec_path = Path(raw)
    if exec_path.is_absolute():
        resolved_exec = exec_path.expanduser().resolve(strict=False)
        # Permit the host's own running Python interpreter even when verifying this repository checkout itself.
        if adapter == "python-pytest":
            try:
                if os.path.normcase(str(resolved_exec)) == os.path.normcase(str(Path(sys.executable).resolve())):
                    return False
            except OSError:
                pass
        return _is_path_inside_directory(exec_path, resolved_root)
    # Relative paths with separators (e.g., `./gradlew`, `vendor/bin/phpunit`) are repo-local and forbidden.
    if "/" in raw or "\\" in raw or (exec_path.drive and not exec_path.root):
        return True
    # Bare executable names must resolve strictly via trusted PATH outside `root` (never Windows CWD lookup).
    resolved = shutil.which(raw, path=_trusted_system_path(resolved_root))
    if not resolved:
        return True
    return _is_path_inside_directory(Path(resolved), resolved_root)


def _resolve_tool_executable(
    executable_name: str,
    *,
    root: Path,
    tool_overrides: Mapping[str, str] | None = None,
) -> str | None:
    if not executable_name or "\x00" in executable_name:
        return None
    if tool_overrides and executable_name in tool_overrides:
        override = Path(tool_overrides[executable_name]).expanduser().resolve()
        if _is_path_inside_directory(override, root):
            return None
        return str(override) if override.is_file() else None
    # Never execute repo-local wrappers or paths containing separators from the untrusted workspace.
    if "/" in executable_name or "\\" in executable_name:
        return None
    resolved = shutil.which(executable_name, path=_trusted_system_path(root))
    if not resolved:
        return None
    resolved_path = Path(resolved).resolve()
    if _is_path_inside_directory(resolved_path, root):
        return None
    return str(resolved_path)


def _safe_positional_path_arg(path_str: str) -> str:
    """Prefix leading-dash relative paths with `./` so runners never parse filenames as CLI options."""

    return f"./{path_str}" if path_str.startswith("-") else path_str


def build_local_verification_commands(
    profile: ProjectProfile,
    *,
    deep: bool = False,
    include_rust: bool = False,
    include_ecosystems: bool = True,
    changed_paths: tuple[str, ...] = (),
    tool_overrides: Mapping[str, str] | None = None,
) -> tuple[LocalVerificationCommand, ...]:
    """Build manifest-driven, shell-free verification commands for any project."""

    profile.validate()
    root = Path(profile.root_path).expanduser().resolve()
    commands: list[LocalVerificationCommand] = []
    if "python" in profile.languages and ("pytest" in profile.frameworks or "unittest" in profile.frameworks):
        test_paths = _python_test_paths(root, deep=deep, changed_paths=changed_paths)
        executable = Path(
            os.path.abspath(
                os.path.expanduser(
                    tool_overrides["python"] if tool_overrides and "python" in tool_overrides else sys.executable
                )
            )
        )
        if (
            test_paths
            and executable.is_file()
            and not _is_untrusted_workspace_executable(str(executable), root=root, adapter="python-pytest")
        ):
            use_pytest = "pytest" in profile.frameworks
            safe_test_paths = tuple(_safe_positional_path_arg(p) for p in test_paths)
            argv = ("-m", "pytest", "-q", "--", *safe_test_paths) if use_pytest else ("-m", "unittest", "discover")
            command = LocalVerificationCommand(
                command_id=f"python-{'pytest' if use_pytest else 'unittest'}-{'deep' if deep else 'fast'}",
                adapter="python-pytest",
                framework="pytest" if use_pytest else "unittest",
                executable=str(executable),
                argv=argv,
                working_directory=str(root),
                timeout_seconds=900.0 if deep else 300.0,
                source_revision=profile.source_revision,
                environment={"PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
                strict_zero_skip=True,
            )
            command.validate()
            commands.append(command)

    if include_rust and "rust" in profile.languages and "cargo" in profile.frameworks:
        cargo = (
            str(Path(tool_overrides["cargo"]).resolve())
            if tool_overrides
            and "cargo" in tool_overrides
            and Path(tool_overrides["cargo"]).is_file()
            and not _is_path_inside_directory(Path(tool_overrides["cargo"]), root)
            else _resolve_cargo_executable(cwd=root)
        )
        if cargo is not None and _is_path_inside_directory(Path(cargo), root):
            cargo = None
        if cargo is not None:
            primary_crate = None if deep else _discover_rust_primary_crate(root)
            argv: tuple[str, ...] = (
                ("test", "--workspace", "--no-default-features")
                if deep
                else ("test", "-p", primary_crate, "--lib", "--no-default-features")
                if primary_crate
                else ("test", "--lib", "--no-default-features")
            )
            rust_environment: dict[str, str] = {}
            rustc = _resolve_rustup_tool("rustc", cwd=root)
            rustdoc = _resolve_rustup_tool("rustdoc", cwd=root)
            if rustc is not None:
                rust_environment["RUSTC"] = rustc
            if rustdoc is not None:
                rust_environment["RUSTDOC"] = rustdoc
            command = LocalVerificationCommand(
                command_id="rust-cargo-deep" if deep else "rust-cargo-fast",
                adapter="rust-cargo",
                framework="cargo",
                executable=cargo,
                argv=argv,
                working_directory=str(root),
                timeout_seconds=1_800.0 if deep else 600.0,
                source_revision=profile.source_revision,
                environment=rust_environment,
                strict_zero_skip=True,
            )
            command.validate()
            commands.append(command)

    if include_ecosystems:
        registry = AdapterRegistry()
        for descriptor in registry.detect(languages=profile.languages, frameworks=profile.frameworks):
            if descriptor.name in {"python-pytest", "rust-cargo", "custom"}:
                continue
            adapter = registry.adapter(descriptor)
            if not isinstance(adapter, ManifestDrivenAdapter):
                continue
            if not adapter.discover_from_root(root, changed_paths=changed_paths):
                continue
            try:
                planned_list = adapter.plan_commands(root, changed_paths=changed_paths)
            except AdapterFailure as err:
                err_text = str(err)
                if (
                    "leading-dash" in err_text
                    or "unsafe discovered test target" in err_text
                    or "malformed discovered test target" in err_text
                ):
                    raise
                continue
            except Exception:
                continue
            for idx, planned in enumerate(planned_list):
                resolved_exec = _resolve_tool_executable(planned.executable, root=root, tool_overrides=tool_overrides)
                if resolved_exec is None:
                    continue
                framework = descriptor.frameworks[0] if descriptor.frameworks else adapter.ecosystem
                command = LocalVerificationCommand(
                    command_id=f"{descriptor.name}-{idx}-{'deep' if deep else 'fast'}",
                    adapter=descriptor.name,
                    framework=framework,
                    executable=resolved_exec,
                    argv=planned.argv,
                    working_directory=planned.working_directory,
                    timeout_seconds=float(planned.timeout_seconds),
                    source_revision=profile.source_revision,
                    environment=dict(planned.environment),
                    strict_zero_skip=True,
                )
                command.validate()
                commands.append(command)

    return tuple(commands)


def _terminate_child(process: subprocess.Popen[Any]) -> None:
    try:
        if os.name == "nt":
            if process.poll() is not None:
                return
            taskkill = shutil.which("taskkill")
            if taskkill is not None and process.pid > 0:
                subprocess.run(
                    (taskkill, "/PID", str(process.pid), "/T", "/F"),
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                )
            else:
                process.kill()
        else:
            if _PROCESS_EXECUTION_CELL_ACTIVE.get():
                # The cell owns the shared worker group. Stop this command
                # here; the cell tears down its full group after the runner
                # returns the timeout receipt.
                with contextlib.suppress(ProcessLookupError):
                    process.terminate()
                try:
                    process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        process.wait(timeout=2.0)
            else:
                # Keep the leader unreaped until the group is escalated. A
                # completed leader can leave descendants that still need the
                # same process-group kill.
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                time.sleep(1.0)
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=2.0)
    except OSError, subprocess.SubprocessError:
        with contextlib.suppress(OSError):
            process.kill()


_VERIFICATION_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        # Portable runtime essentials
        "path",
        "home",
        "userprofile",
        "homedrive",
        "homepath",
        "tmp",
        "temp",
        "tmpdir",
        "lang",
        "lc_all",
        "lc_ctype",
        "tz",
        "term",
        "no_color",
        "ci",
        "xdg_cache_home",
        "xdg_config_home",
        "xdg_data_home",
        # Windows OS essentials
        "systemroot",
        "windir",
        "comspec",
        "pathext",
        "os",
        "processor_architecture",
        "number_of_processors",
        "appdata",
        "localappdata",
        "programdata",
        "programfiles",
        "programfiles(x86)",
        "commonprogramfiles",
        "commonprogramfiles(x86)",
        "systemdrive",
        "userdomain",
        "username",
        # Python venv / TLS essentials
        "virtual_env",
        "pythonutf8",
        "pythonioencoding",
        "pythonhashseed",
        "ssl_cert_file",
        "ssl_cert_dir",
    }
)

_CARGO_EXTRA_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "cargo_home",
        "rustup_home",
        "rustup_toolchain",
        "cargo_target_dir",
        "cargo_incremental",
        "cargo_net_offline",
        "vcinstalldir",
        "vctoolsinstalldir",
        "windowssdkdir",
        "windowssdkversion",
        "include",
        "lib",
        "libpath",
        "ucrtversion",
        "vscmd_arg_tgt_arch",
        "cc",
        "cxx",
        "ar",
        "link",
    }
)

_SCRUBBED_VERIFICATION_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ld_preload",
        "ld_audit",
        "dyld_insert_libraries",
        "dyld_force_flat_namespace",
        "pythonpath",
        "pythonhome",
        "pythonuserbase",
        "pythonstartup",
        "pythoninspect",
        "pythonbreakpointhook",
        "pythondevmode",
        "rustc_wrapper",
        "rustc_workspace_wrapper",
        "cargo_build_rustc",
        "cargo_build_rustc_wrapper",
        "cargo_build_rustc_workspace_wrapper",
        "rustflags",
        "cargo_encoded_rustflags",
        "cargo_build_rustflags",
        "rustdocflags",
        "cargo_build_rustdoc",
        "cargo_build_rustdocflags",
        "cargo_encoded_rustdocflags",
        "node_options",
        "perllib",
        "perl5opt",
        "rubyopt",
        "bash_env",
        "env",
        "cdpath",
    }
)
_BASELINE_ALLOWLIST_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "TMP",
        "TEMP",
        "TMPDIR",
        "HOME",
        "LANG",
        "LC_ALL",
        "TZ",
        "TERM",
        "CI",
        "NUMBER_OF_PROCESSORS",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "GOPATH",
        "GOCACHE",
        "DOTNET_CLI_HOME",
        *(
            (
                "SYSTEMROOT",
                "WINDIR",
                "COMSPEC",
                "PATHEXT",
                "OS",
                "PROCESSOR_ARCHITECTURE",
                "PROGRAMFILES",
                "PROGRAMFILES(X86)",
                "PROGRAMW6432",
                "COMMONPROGRAMFILES",
                "COMMONPROGRAMFILES(X86)",
                "PROGRAMDATA",
                "LOCALAPPDATA",
                "APPDATA",
                "USERPROFILE",
                "HOMEDRIVE",
                "HOMEPATH",
            )
            if os.name == "nt"
            else ()
        ),
    }
)
_SECRET_ENV_PATTERNS: tuple[str, ...] = (
    "api_key",
    "secret",
    "token",
    "password",
    "credential",
    "private_key",
    "access_key",
    "auth_header",
)


def _is_secret_env_key(key: str) -> bool:
    folded = key.casefold()
    return any(pattern in folded for pattern in _SECRET_ENV_PATTERNS)


def _is_denied_verification_env_key(key: str, *, is_pytest: bool) -> bool:
    lowered = key.casefold()
    if lowered in _SCRUBBED_VERIFICATION_ENV_KEYS or _is_secret_env_key(key):
        return True
    if is_pytest and lowered in {"pytest_addopts", "pytest_plugins"}:
        return True
    return lowered.startswith("cargo_target_") and (
        lowered.endswith("_runner") or lowered.endswith("_rustflags") or lowered.endswith("_linker")
    )


def _is_denied_cargo_config_env_key(key: str) -> bool:
    """Deny any `[env]` key in `.cargo/config.toml` that can redirect compiler, linker, rustdoc, or runner execution."""

    lowered = key.casefold().strip()
    if _is_denied_verification_env_key(lowered, is_pytest=False):
        return True
    if lowered in {
        "rustc",
        "rustdoc",
        "rustdocflags",
        "cargo_build_rustdoc",
        "cargo_build_rustdocflags",
        "cargo_encoded_rustdocflags",
        "cc",
        "cxx",
        "ar",
        "ld",
        "linker",
    }:
        return True
    return lowered.startswith("cargo_target_") and (
        lowered.endswith("_runner") or lowered.endswith("_rustflags") or lowered.endswith("_linker")
    )


def _verification_environment(
    command: LocalVerificationCommand,
    *,
    is_pytest: bool,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an explicit allowlisted child environment with zero ambient secret inheritance."""
    source_env: Mapping[str, str] = os.environ if base_env is None else base_env
    base_allowed = _VERIFICATION_ENV_ALLOWLIST | frozenset(k.casefold() for k in _BASELINE_ALLOWLIST_ENV_KEYS)
    allowed = base_allowed | _CARGO_EXTRA_ENV_ALLOWLIST if command.adapter == "rust-cargo" else base_allowed
    environment: dict[str, str] = {
        key: value
        for key, value in source_env.items()
        if key.casefold() in allowed and not _is_denied_verification_env_key(key, is_pytest=is_pytest)
    }
    environment.update(
        {
            key: value
            for key, value in command.environment.items()
            if not _is_denied_verification_env_key(key, is_pytest=is_pytest)
        }
    )
    for key in tuple(environment):
        if _is_denied_verification_env_key(key, is_pytest=is_pytest):
            environment.pop(key, None)
    if is_pytest or command.adapter == "python-pytest":
        environment.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    if is_pytest:
        # Disable ambient third-party pytest entry-point plugin autoloading and prevent
        # `__pycache__` writes from mutating clean workspaces during verification.
        environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
    if command.adapter == "rust-cargo":
        python_runtime = _python_runtime_dll_directory()
        if python_runtime is not None:
            inherited_path = environment.get("PATH", "")
            environment["PATH"] = os.pathsep.join(value for value in (str(python_runtime), inherited_path) if value)
            if sys.platform == "darwin":
                for variable in ("DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"):
                    inherited = environment.get(variable, "")
                    environment[variable] = os.pathsep.join(
                        value for value in (str(python_runtime), inherited) if value
                    )
            elif os.name != "nt":
                inherited = environment.get("LD_LIBRARY_PATH", "")
                environment["LD_LIBRARY_PATH"] = os.pathsep.join(
                    value for value in (str(python_runtime), inherited) if value
                )
    return environment


def load_cargo_config_documents(config_paths: Sequence[Path]) -> list[dict[str, object]] | None:
    """Recursively load Cargo config TOML documents (including `include` directives), failing closed."""

    documents: list[dict[str, object]] = []
    visited: set[str] = set()
    active: set[str] = set()

    def load(path: Path, *, optional: bool = False, depth: int = 0) -> list[dict[str, object]] | None:
        if depth > 32 or len(visited) >= _MAX_CARGO_CONFIG_FILES:
            return None
        try:
            identity = os.path.normcase(str(path.resolve(strict=False)))
        except OSError:
            return None
        if identity in active:
            return None
        if identity in visited:
            return []
        try:
            with path.open("rb") as config_file:
                payload = config_file.read(_MAX_CARGO_CONFIG_BYTES + 1)
        except FileNotFoundError:
            return [] if optional else None
        except OSError:
            return None
        if len(payload) > _MAX_CARGO_CONFIG_BYTES:
            return None
        try:
            config = cast(dict[str, object], tomllib.loads(payload.decode("utf-8")))
        except UnicodeDecodeError, tomllib.TOMLDecodeError:
            return None
        includes = config.pop("include", [])
        if not isinstance(includes, list):
            return None
        typed_includes = cast(list[object], includes)
        active.add(identity)
        result: list[dict[str, object]] = [config]
        for include in reversed(typed_includes):
            include_optional = False
            include_path: object = None
            if isinstance(include, str):
                include_path = include
            elif isinstance(include, dict):
                include_map = cast(dict[str, object], include)
                include_path = include_map.get("path")
                raw_optional = include_map.get("optional", False)
                if not isinstance(raw_optional, bool):
                    active.remove(identity)
                    return None
                include_optional = raw_optional
            else:
                active.remove(identity)
                return None
            if not isinstance(include_path, str) or Path(include_path).suffix.casefold() != ".toml":
                active.remove(identity)
                return None
            included = load(path.parent / include_path, optional=include_optional, depth=depth + 1)
            if included is None:
                active.remove(identity)
                return None
            result.extend(included)
        active.remove(identity)
        visited.add(identity)
        return result

    for config_path in config_paths:
        loaded = load(config_path, optional=True)
        if loaded is None:
            return None
        documents.extend(loaded)
    return documents


def detect_cargo_runner_override(
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    test_runner: str | None = "cargo-test",
    subprocess_run: Callable[..., Any] = subprocess.run,
) -> bool:
    """Return True (fail-closed) when Cargo may execute tests via an overridden target runner."""

    index = 0
    if not command:
        return False

    def executable_at(position: int) -> str:
        return command[position].replace("\\", "/").rsplit("/", 1)[-1].lower()

    if executable_at(0) in {"uv", "uv.exe"}:
        if list(command[1:2]) != ["run"]:
            return False
        index = 2
        while index < len(command):
            if command[index] in {"--locked", "--no-sync", "--no-project", "--offline", "--frozen"}:
                index += 1
            elif command[index] in {"--extra", "--python"} and index + 1 < len(command):
                index += 2
            elif command[index] == "--":
                index += 1
                break
            else:
                break
    if index >= len(command) or executable_at(index) not in {
        "cargo",
        "cargo.exe",
        "cargo-llvm-cov",
        "cargo-llvm-cov.exe",
        "cargo-nextest",
        "cargo-nextest.exe",
    }:
        return False

    cargo_index = index
    cargo_basename = executable_at(cargo_index)
    argument_index = index + 1
    if argument_index < len(command) and command[argument_index].startswith("+"):
        argument_index += 1
    cargo_arguments = list(command[argument_index:])
    cargo_options = cargo_arguments[: cargo_arguments.index("--")] if "--" in cargo_arguments else cargo_arguments
    if any(option == "--config" or option.startswith("--config=") for option in cargo_options):
        return True

    def cargo_host_target() -> str | None:
        if cargo_basename in {"cargo-llvm-cov", "cargo-llvm-cov.exe", "cargo-nextest", "cargo-nextest.exe"}:
            cargo_bin = shutil.which("cargo") or "cargo"
            probe = [cargo_bin, "-Vv"]
        else:
            probe = [*command[: cargo_index + 1], "-Vv"]
            if argument_index == cargo_index + 2:
                probe.insert(cargo_index + 1, command[cargo_index + 1])
        try:
            result = subprocess_run(probe, capture_output=True, text=True, check=False, timeout=5)
        except OSError, subprocess.TimeoutExpired:
            return None
        if getattr(result, "returncode", 1) != 0:
            return None
        combined_out = f"{getattr(result, 'stdout', '')}{getattr(result, 'stderr', '')}"
        match = re.search(r"(?m)^host:\s*([^\r\n]+)$", combined_out)
        return match.group(1).strip() if match is not None else None

    target_override_variables = {
        name.upper()
        for name in environment
        if name.upper().startswith("CARGO_TARGET_")
        and (
            name.upper().endswith("_RUNNER") or name.upper().endswith("_LINKER") or name.upper().endswith("_RUSTFLAGS")
        )
    }
    workspace_config_paths: list[Path] = []
    current = cwd.expanduser().resolve()
    for directory in (current, *current.parents):
        legacy_config = directory / ".cargo" / "config"
        workspace_config_paths.append(legacy_config if legacy_config.exists() else directory / ".cargo" / "config.toml")
    cargo_home = environment.get("CARGO_HOME")
    cargo_home_path = Path(cargo_home) if cargo_home else Path.home() / ".cargo"
    legacy_home_config = cargo_home_path / "config"
    home_config_paths: list[Path] = [
        legacy_home_config if legacy_home_config.exists() else cargo_home_path / "config.toml"
    ]
    workspace_configs = load_cargo_config_documents(workspace_config_paths)
    home_configs = load_cargo_config_documents(home_config_paths)
    if workspace_configs is None or home_configs is None:
        return True
    configs = [*workspace_configs, *home_configs]

    configured_targets: set[str] = set()
    has_cfg_runner = False
    for is_workspace_cfg, cfg_group in ((True, workspace_configs), (False, home_configs)):
        for config in cfg_group:
            build_table = config.get("build")
            if isinstance(build_table, dict):
                typed_build = cast(dict[str, object], build_table)
                for forbidden_build_key in (
                    "rustc",
                    "rustc-wrapper",
                    "rustc-workspace-wrapper",
                    "rustflags",
                    "rustdoc",
                    "rustdocflags",
                ):
                    if forbidden_build_key in typed_build:
                        return True
            env_table = config.get("env")
            if isinstance(env_table, dict):
                for env_key in cast(dict[str, object], env_table):
                    if _is_denied_cargo_config_env_key(str(env_key)):
                        return True
            target_table = config.get("target")
            if isinstance(target_table, dict):
                for target_name, target_settings in cast(dict[str, object], target_table).items():
                    if not isinstance(target_settings, dict):
                        continue
                    typed_target = cast(dict[str, object], target_settings)
                    has_hijack_key = any(k in typed_target for k in ("runner", "linker", "rustflags"))
                    if not has_hijack_key:
                        continue
                    # Any untrusted workspace `.cargo/config*` setting linker or rustflags fails closed unconditionally.
                    if is_workspace_cfg and ("linker" in typed_target or "rustflags" in typed_target):
                        return True
                    target_key = str(target_name).strip().casefold()
                    if re.match(r"cfg\s*\(", target_key):
                        has_cfg_runner = True
                    else:
                        configured_targets.add(target_key)

    build_targets: list[str] = []
    build_target_kind: Literal["str", "list"] | None = None
    for config in configs:
        build_table = config.get("build")
        if not isinstance(build_table, dict) or "target" not in cast(dict[str, object], build_table):
            continue
        value = cast(dict[str, object], build_table)["target"]
        if isinstance(value, str):
            if build_target_kind == "list":
                return True
            if build_target_kind is None:
                build_target_kind = "str"
                build_targets.append(value)
        elif isinstance(value, list) and all(isinstance(target, str) for target in cast(list[object], value)):
            if build_target_kind == "str":
                return True
            build_target_kind = "list"
            build_targets.extend(cast(list[str], value))
        else:
            return True

    if not target_override_variables and not configured_targets and not has_cfg_runner:
        return False
    if has_cfg_runner:
        return True

    selected_targets: list[str] = []
    host_target: str | None = None
    explicit_targets: list[str] = []
    for position, option in enumerate(cargo_options):
        if option == "--target" and position + 1 < len(cargo_options):
            explicit_targets.append(cargo_options[position + 1])
        elif option.startswith("--target="):
            explicit_targets.append(option.split("=", 1)[1])
    if explicit_targets:
        selected_targets = explicit_targets
    elif environment.get("CARGO_BUILD_TARGET"):
        selected_targets = [environment["CARGO_BUILD_TARGET"]]
    elif build_targets:
        selected_targets = build_targets
    else:
        host_target = cargo_host_target()
        if host_target is None:
            return True
        selected_targets = [host_target]
    if test_runner == "cargo-nextest":
        host_target = host_target or cargo_host_target()
        if host_target is None:
            return True
        selected_targets.append(host_target)

    target_names: set[str] = set()
    host_tuple_requested = False
    for target in selected_targets:
        if target.casefold() == "host-tuple":
            host_tuple_requested = True
            continue
        normalized = target.replace("\\", "/")
        basename = normalized.rsplit("/", 1)[-1]
        target_names.add(normalized.casefold())
        target_names.add(basename.casefold())
        if basename.lower().endswith(".json"):
            target_names.add(basename[:-5].casefold())
        environment_target = re.sub(r"[-.]", "_", basename).upper()
        for suffix in ("_RUNNER", "_LINKER", "_RUSTFLAGS"):
            if f"CARGO_TARGET_{environment_target}{suffix}" in target_override_variables:
                return True
        if basename.lower().endswith(".json"):
            environment_target = re.sub(r"[-.]", "_", basename[:-5]).upper()
            for suffix in ("_RUNNER", "_LINKER", "_RUSTFLAGS"):
                if f"CARGO_TARGET_{environment_target}{suffix}" in target_override_variables:
                    return True
    if host_tuple_requested:
        host_target = host_target or cargo_host_target()
        if host_target is None:
            return True
        target_names.add(host_target.casefold())
        environment_target = re.sub(r"[-.]", "_", host_target).upper()
        for suffix in ("_RUNNER", "_LINKER", "_RUSTFLAGS"):
            if f"CARGO_TARGET_{environment_target}{suffix}" in target_override_variables:
                return True
    return bool(target_names & configured_targets)


def _pre_launch_blocked_result(
    command: LocalVerificationCommand,
    *,
    root: Path,
    environment: Mapping[str, str],
    started_at: str,
    execution_argv: tuple[str, ...],
    failure_class: str,
    detail: str,
) -> dict[str, object]:
    empty_hash = hashlib.sha256(b"").hexdigest()
    is_pytest = command.adapter == "python-pytest" and command.framework == "pytest"
    is_cargo = command.adapter == "rust-cargo" and command.framework == "cargo"
    return {
        "command_id": command.command_id,
        "source_revision": command.source_revision,
        "adapter": command.adapter,
        "framework": command.framework,
        "toolchain": sys.version.split()[0]
        if is_pytest
        else _rustc_toolchain_version(environment, cwd=root)
        if is_cargo
        else "UNKNOWN",
        "platform": platform.platform(aliased=True),
        "executable": command.executable,
        "argv": execution_argv,
        "working_directory": str(root),
        "environment_fingerprint": {
            "PYTHONHASHSEED": environment.get("PYTHONHASHSEED", ""),
            "PYTHONIOENCODING": environment.get("PYTHONIOENCODING", ""),
            "PYTEST_ADDOPTS": environment.get("PYTEST_ADDOPTS", "") if is_pytest else "",
            "PYTEST_PLUGINS": environment.get("PYTEST_PLUGINS", "") if is_pytest else "",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": environment.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "")
            if is_pytest
            else "",
            "RUSTC": environment.get("RUSTC", ""),
            "RUSTDOC": environment.get("RUSTDOC", ""),
        },
        "resource_class": "LOCAL_PROCESS_CELL_BOUNDED_WALL_TIME",
        "timeout_seconds": float(command.timeout_seconds),
        "cancellation_requested": False,
        "exit_code": None,
        "exit_semantics": "PRE_LAUNCH_BLOCKED",
        "status": "ERROR",
        "failure_class": failure_class,
        "detail": detail[:512],
        "discovered": 0,
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "filtered": 0,
        "ignored": 0,
        "zero_skip_compliant": True,
        "collector": "pytest-junitxml-xunit2" if is_pytest else "cargo-libtest-summary" if is_cargo else "unsupported",
        "collected_test_ids": (),
        "collection_report_sha256": "",
        "collection_report_size": 0,
        "stdout_hash": empty_hash,
        "stderr_hash": empty_hash,
        "stdout_size": 0,
        "stderr_size": 0,
        "output_truncated": False,
        "output_limit_bytes": _MAX_CAPTURE_BYTES,
        "started_at": started_at,
        "finished_at": _utc_now(),
    }


def _resolve_working_directory(path: str) -> Path:
    return Path(path).expanduser().resolve()


def _requires_vitest_json_report(command: LocalVerificationCommand) -> bool:
    return (
        command.adapter == "typescript-node"
        and any(
            Path(arg).name.casefold() in {"vitest", "vitest.mjs", "vitest.js", "vitest.cjs"} for arg in command.argv[:3]
        )
        and "--reporter=json" in command.argv
        and not any(arg == "--outputFile" or arg.startswith("--outputFile=") for arg in command.argv)
    )


def _pytest_plugin_allowlist_args(command: LocalVerificationCommand) -> tuple[str, ...]:
    """Build explicit `-p` plugin allowlist args when `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` is active."""

    argv = command.argv
    if any(arg == "pytest_asyncio" or arg == "-ppytest_asyncio" for arg in argv):
        return ()
    try:
        same_python = Path(command.executable).expanduser().resolve() == Path(sys.executable).resolve()
    except OSError:
        same_python = False
    if same_python and importlib.util.find_spec("pytest_asyncio") is not None:
        return ("-p", "pytest_asyncio")
    return ()


def _requires_managed_xml_report(command: LocalVerificationCommand) -> bool:
    argv = command.argv
    if command.adapter == "cpp-ctest" and "--output-junit" in argv:
        return True
    if command.adapter == "dotnet-test" and any("LogFileName=test-results.trx" in arg for arg in argv):
        return True
    if command.adapter == "php-test" and "--log-junit" in argv:
        return True
    return command.adapter == "swift-test" and "--xunit-output" in argv


def _rewrite_managed_xml_report_argv(
    command: LocalVerificationCommand,
    execution_argv: tuple[str, ...],
    report_directory: Path,
) -> tuple[tuple[str, ...], Path | None]:
    """Redirect adapter XML/TRX report flags strictly into the private per-run harness scratch directory."""

    args = list(execution_argv)
    if command.adapter == "cpp-ctest":
        for idx in range(len(args) - 1):
            if args[idx] == "--output-junit" and args[idx + 1] == "ctest-results.xml":
                target = report_directory / "ctest-results.xml"
                args[idx + 1] = str(target)
                return tuple(args), target
    if command.adapter == "dotnet-test":
        for arg in args:
            if "LogFileName=test-results.trx" in arg:
                target = report_directory / "test-results.trx"
                if "--results-directory" not in args:
                    args.extend(("--results-directory", str(report_directory)))
                return tuple(args), target
    if command.adapter == "php-test":
        for idx in range(len(args) - 1):
            if args[idx] == "--log-junit" and args[idx + 1] == "phpunit-junit.xml":
                target = report_directory / "phpunit-junit.xml"
                args[idx + 1] = str(target)
                return tuple(args), target
    if command.adapter == "swift-test":
        for idx in range(len(args) - 1):
            if args[idx] == "--xunit-output" and args[idx + 1] == "swift-results.xml":
                target = report_directory / "swift-results.xml"
                args[idx + 1] = str(target)
                return tuple(args), target
    return execution_argv, None


def _verification_argv(
    command: LocalVerificationCommand,
    *,
    is_pytest: bool,
    report_directory: str | None,
) -> tuple[tuple[str, ...], Path | None]:
    execution_argv = tuple(command.argv)
    if not is_pytest:
        if report_directory is not None and _requires_vitest_json_report(command):
            report_path = Path(report_directory) / "vitest.json"
            return (*execution_argv, f"--outputFile={report_path}"), report_path
        if report_directory is not None and _requires_managed_xml_report(command):
            return _rewrite_managed_xml_report_argv(command, execution_argv, Path(report_directory))
        return execution_argv, None
    plugin_args = _pytest_plugin_allowlist_args(command)
    extra_args: list[str] = [*plugin_args, "-o", "addopts=", "-o", "xfail_strict=true"]
    report_path: Path | None = None
    if report_directory is not None:
        report_dir = Path(report_directory)
        report_path = report_dir / "junit.xml"
        extra_args.extend(
            (
                "-o",
                f"cache_dir={report_dir / 'pytest_cache'}",
                "-o",
                "junit_family=xunit2",
                f"--junitxml={report_path}",
            )
        )
    if "--" in execution_argv:
        sep_idx = execution_argv.index("--")
        return (*execution_argv[:sep_idx], *extra_args, *execution_argv[sep_idx:]), report_path
    return (*execution_argv, *extra_args), report_path


def _build_local_verification_result(
    command: LocalVerificationCommand,
    *,
    root: Path,
    is_pytest: bool,
    environment: dict[str, str],
    started_at: str,
    timed_out: bool,
    output_limited: bool,
    output_capture_failed: bool,
    process_tree_remains: bool = False,
    return_code: int | None,
    execution_argv: tuple[str, ...],
    stdout_file: Any,
    stderr_file: Any,
    report_path: Path | None,
    execution_lanes: Mapping[str, object] | None = None,
) -> dict[str, object]:
    stdout_hash, stdout_size, stdout_text = _read_artifact(stdout_file)
    stderr_hash, stderr_size, stderr_text = _read_artifact(stderr_file)
    is_cargo = command.adapter == "rust-cargo" and command.framework == "cargo"
    report_summary: _PytestJUnitSummary | _CargoTestSummary | None = None
    report_error: str | None = None
    ecosystem_parsed: Any = None
    if is_pytest and not timed_out and report_path is not None:
        try:
            report_summary = _parse_pytest_junit_report(report_path)
        except ValueError as error:
            report_error = str(error)
    elif is_cargo and not timed_out:
        try:
            report_summary = _parse_cargo_test_report(stdout_file)
        except ValueError as error:
            report_error = str(error)
    elif command.adapter != "custom":
        try:
            adapter = AdapterRegistry().adapter_for_name(command.adapter)
        except KeyError:
            adapter = None
        if isinstance(adapter, ManifestDrivenAdapter):
            xml_text: str | None = None
            report_json_text: str | None = None
            report_read_blocked = False
            # Never read pre-existing workspace-root XML/TRX files; only read fresh harness-owned `report_path`.
            if report_path is not None:
                is_redir = report_path.is_symlink() or bool(getattr(report_path, "is_junction", lambda: False)())
                if is_redir:
                    report_read_blocked = True
                elif report_path.is_file():
                    try:
                        if report_path.stat().st_size > _MAX_CAPTURE_BYTES:
                            report_read_blocked = True
                        elif report_path.suffix == ".json":
                            report_json_text = report_path.read_text(encoding="utf-8", errors="replace")
                        else:
                            xml_text = report_path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        report_read_blocked = True
            if report_read_blocked:
                report_error = "managed adapter report path was redirected or exceeded size cap"
                ecosystem_parsed = None
            else:
                raw_stream = (
                    report_json_text
                    if report_json_text is not None and report_json_text.strip()
                    else stdout_text
                    if stdout_text.strip()
                    else f"{stdout_text}\n{stderr_text}"
                )
                ecosystem_parsed = adapter.parse_command_output(
                    raw_stream,
                    exit_code=return_code,
                    timed_out=timed_out,
                    junit_xml=xml_text,
                )

    combined = f"{stdout_text}\n{stderr_text}"
    discovered = (
        ecosystem_parsed.discovered
        if ecosystem_parsed is not None
        else report_summary.discovered
        if report_summary is not None
        else 0
    )
    passed = (
        ecosystem_parsed.passed
        if ecosystem_parsed is not None
        else report_summary.passed
        if report_summary is not None
        else 0
    )
    failed = (
        ecosystem_parsed.failed
        if ecosystem_parsed is not None
        else report_summary.failed
        if report_summary is not None
        else 0
    )
    skipped = (
        ecosystem_parsed.skipped
        if ecosystem_parsed is not None
        else report_summary.skipped
        if isinstance(report_summary, _PytestJUnitSummary)
        else 0
    )
    filtered = (
        ecosystem_parsed.filtered
        if ecosystem_parsed is not None
        else report_summary.filtered
        if isinstance(report_summary, _CargoTestSummary)
        else 0
    )
    ignored = (
        ecosystem_parsed.ignored
        if ecosystem_parsed is not None
        else report_summary.ignored
        if isinstance(report_summary, _CargoTestSummary)
        else 0
    )
    collection_errors = (
        report_summary.collection_errors
        if isinstance(report_summary, _PytestJUnitSummary)
        else (
            1 if ecosystem_parsed is not None and ecosystem_parsed.failure_class == "COLLECTION_OR_BUILD_ERROR" else 0
        )
    )
    zero_skip_compliant = skipped == 0 and filtered == 0 and ignored == 0
    if timed_out:
        status = "TIMEOUT"
        failure_class = "TIMEOUT"
        detail = "verification command timed out"
    elif output_limited:
        status = "ERROR"
        failure_class = "OUTPUT_LIMIT"
        detail = f"verification output exceeded the {_MAX_CAPTURE_BYTES}-byte capture limit"
    elif output_capture_failed:
        status = "ERROR"
        failure_class = "OUTPUT_CAPTURE_FAILED"
        detail = "verification output could not be captured completely"
    elif process_tree_remains:
        status = "ERROR"
        failure_class = "PROCESS_TREE_REMAINS"
        detail = "verification command left background processes running"
    elif ecosystem_parsed is not None:
        status = ecosystem_parsed.status
        failure_class = ecosystem_parsed.failure_class
        detail = ecosystem_parsed.detail
        if status == "PASS" and not zero_skip_compliant:
            status = "INCOMPLETE_SKIPPED"
            failure_class = "SKIP_DISALLOWED"
            detail = (
                f"silent skips, ignores, or filters disallowed "
                f"(skipped={skipped}, filtered={filtered}, ignored={ignored})"
            )
    elif not (is_pytest or is_cargo):
        status = "ERROR"
        failure_class = "UNSUPPORTED_RESULT_FORMAT"
        detail = next(
            (line.strip() for line in reversed(combined.splitlines()) if line.strip()),
            f"no structured test collector for {command.adapter}/{command.framework}",
        )
    elif report_summary is None:
        status = "MALFORMED"
        failure_class = "MALFORMED_RESULT"
        detail = report_error or (
            "JUnit report was not produced" if is_pytest else "Cargo test output was not produced"
        )
    elif isinstance(report_summary, _PytestJUnitSummary) and (
        report_summary.collection_errors > 0 or (discovered == 0 and return_code in (2, 3, 4, 5))
    ):
        status = "ERROR"
        failure_class = "COLLECTION_OR_BUILD_ERROR"
        collection_errors = max(report_summary.collection_errors, 1)
        detail = next(
            (line.strip() for line in reversed(combined.splitlines()) if line.strip()),
            f"pytest collection error ({collection_errors})",
        )
    elif discovered == 0 or (passed == 0 and failed == 0):
        status = "ZERO_TESTS"
        failure_class = "ZERO_TESTS"
        detail = "no test case passed in the collected result"
    elif return_code == 0 and failed == 0:
        if command.strict_zero_skip and not zero_skip_compliant:
            status = "INCOMPLETE_SKIPPED"
            failure_class = "SKIP_DISALLOWED"
            detail = (
                f"silent skips, ignores, or filters disallowed "
                f"(skipped={skipped}, ignored={ignored}, filtered={filtered})"
            )
        else:
            status = "PASS"
            failure_class = None
            detail = (
                report_summary.summary
                if isinstance(report_summary, _CargoTestSummary)
                else next(
                    (line.strip() for line in reversed(combined.splitlines()) if line.strip()), "pytest completed"
                )
            )
    elif return_code != 0 and failed > 0:
        status = "FAIL"
        failure_class = "TEST_FAILURE"
        detail = (
            report_summary.summary
            if isinstance(report_summary, _CargoTestSummary)
            else next(
                (line.strip() for line in reversed(combined.splitlines()) if line.strip()), "pytest reported failures"
            )
        )
    else:
        status = "ERROR"
        failure_class = "RESULT_CONTRADICTS_PROCESS_EXIT"
        detail = "JUnit outcomes and process exit code disagree"
    lanes_info = dict(execution_lanes) if execution_lanes is not None else _rust_execution_lanes_snapshot()
    return {
        "command_id": command.command_id,
        "source_revision": command.source_revision,
        "adapter": command.adapter,
        "framework": command.framework,
        "toolchain": sys.version.split()[0]
        if is_pytest
        else _rustc_toolchain_version(environment, cwd=root)
        if is_cargo
        else "UNKNOWN",
        "platform": platform.platform(aliased=True),
        "executable": command.executable,
        "argv": execution_argv,
        "working_directory": str(root),
        "environment_fingerprint": {
            "PYTHONHASHSEED": environment.get("PYTHONHASHSEED", ""),
            "PYTHONIOENCODING": environment.get("PYTHONIOENCODING", ""),
            "PYTEST_ADDOPTS": environment.get("PYTEST_ADDOPTS", "") if is_pytest else "",
            "PYTEST_PLUGINS": environment.get("PYTEST_PLUGINS", "") if is_pytest else "",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": environment.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "")
            if is_pytest
            else "",
            "RUSTC": environment.get("RUSTC", ""),
            "RUSTDOC": environment.get("RUSTDOC", ""),
        },
        "execution_lanes": lanes_info,
        "resource_class": "LOCAL_PROCESS_CELL_BOUNDED_WALL_TIME",
        "timeout_seconds": float(command.timeout_seconds),
        "cancellation_requested": False,
        "exit_code": return_code,
        "exit_semantics": "TIMEOUT" if timed_out else "PROCESS_EXIT",
        "status": status,
        "failure_class": failure_class,
        "detail": detail[:512],
        "discovered": discovered,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "filtered": filtered,
        "ignored": ignored,
        "collection_errors": collection_errors,
        "zero_skip_compliant": zero_skip_compliant,
        "collector": (
            f"{command.adapter}-structured"
            if ecosystem_parsed is not None
            else "pytest-junitxml-xunit2"
            if is_pytest
            else "cargo-libtest-summary"
            if is_cargo
            else "unsupported"
        ),
        "collected_test_ids": report_summary.test_ids if report_summary is not None else (),
        "collection_report_sha256": report_summary.report_sha256 if report_summary is not None else "",
        "collection_report_size": report_summary.report_size if report_summary is not None else 0,
        "stdout_hash": stdout_hash,
        "stderr_hash": stderr_hash,
        "stdout_size": stdout_size,
        "stderr_size": stderr_size,
        "output_truncated": output_limited,
        "output_limit_bytes": _MAX_CAPTURE_BYTES,
        "started_at": started_at,
        "finished_at": _utc_now(),
    }


def _windows_process_creation_filetime(pid: int, *, require_active: bool = True) -> int | None:
    if os.name != "nt" or pid <= 0:
        return None
    import ctypes
    from ctypes import wintypes

    class FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        if require_active:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) or exit_code.value != 259:
                return None
        creation = FileTime()
        exit_time = FileTime()
        kernel_time = FileTime()
        user_time = FileTime()
        if not kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            return None
        return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
    finally:
        kernel32.CloseHandle(handle)


class _WindowsVerificationJob:
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

    def __init__(self) -> None:
        self._handle: int = 0
        if os.name != "nt":
            return
        import ctypes
        from ctypes import wintypes

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimitInformation()
        limits.BasicLimitInformation.LimitFlags = self._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            wintypes.HANDLE(handle),
            self._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            error = ctypes.get_last_error()
            kernel32.CloseHandle(wintypes.HANDLE(handle))
            raise ctypes.WinError(error)
        self._handle = int(handle)

    @property
    def handle(self) -> int:
        return self._handle

    def assign_tree(self, root_pid: int) -> None:
        if os.name != "nt" or not self._handle or root_pid <= 0:
            return
        import ctypes
        from ctypes import wintypes

        class ProcessEntry32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        def _assign_single(pid: int) -> None:
            proc_handle = kernel32.OpenProcess(0x0100 | 0x0001 | 0x1000, False, pid)
            if not proc_handle:
                return
            try:
                kernel32.AssignProcessToJobObject(wintypes.HANDLE(self._handle), proc_handle)
            finally:
                kernel32.CloseHandle(proc_handle)

        _assign_single(root_pid)
        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if snapshot == wintypes.HANDLE(-1).value or not snapshot:
            return
        children_by_parent: dict[int, list[int]] = {}
        try:
            entry = ProcessEntry32W()
            entry.dwSize = ctypes.sizeof(ProcessEntry32W)
            has_entry = bool(kernel32.Process32FirstW(snapshot, ctypes.byref(entry)))
            while has_entry:
                pid = int(entry.th32ProcessID)
                parent_pid = int(entry.th32ParentProcessID)
                if pid > 0 and pid != root_pid:
                    children_by_parent.setdefault(parent_pid, []).append(pid)
                has_entry = bool(kernel32.Process32NextW(snapshot, ctypes.byref(entry)))
        finally:
            kernel32.CloseHandle(snapshot)
        queue = list(children_by_parent.get(root_pid, ()))
        seen: set[int] = set()
        while queue:
            candidate = queue.pop(0)
            if candidate in seen:
                continue
            seen.add(candidate)
            _assign_single(candidate)
            queue.extend(children_by_parent.get(candidate, ()))

    @staticmethod
    def _is_msvc_linker_helper_process(pid: int) -> bool:
        """Return True only for known Microsoft MSVC linker daemons (vctip.exe / mspdbsrv.exe) under Visual Studio."""

        if os.name != "nt" or pid <= 0:
            return False
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return False
            image_path = Path(buf.value)
            if image_path.name.casefold() not in {"vctip.exe", "mspdbsrv.exe"}:
                return False
            norm_image = os.path.normcase(str(image_path))
            trusted_roots: list[str] = []
            for env_key in ("VCToolsInstallDir", "VCINSTALLDIR"):
                raw = os.environ.get(env_key, "").strip()
                if raw:
                    trusted_roots.append(os.path.normcase(str(Path(raw).resolve(strict=False))))
            for pf_key in ("ProgramFiles(x86)", "ProgramFiles"):
                pf = os.environ.get(pf_key, "").strip()
                if pf:
                    trusted_roots.append(os.path.normcase(str(Path(pf) / "Microsoft Visual Studio")))
            return any(norm_image.startswith(root) for root in trusted_roots if root)
        finally:
            kernel32.CloseHandle(handle)

    def reap_remaining_descendants(self, *, exclude_pid: int = 0, ignore_msvc_helpers: bool = False) -> bool:
        if os.name != "nt" or not self._handle:
            return False
        import ctypes
        from ctypes import wintypes

        class JobObjectBasicProcessIdList(ctypes.Structure):
            _fields_ = [
                ("NumberOfAssignedProcesses", wintypes.DWORD),
                ("NumberOfProcessIdsInList", wintypes.DWORD),
                ("ProcessIdList", ctypes.c_size_t * 512),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPDWORD,
        ]
        kernel32.QueryInformationJobObject.restype = wintypes.BOOL
        info = JobObjectBasicProcessIdList()
        if not kernel32.QueryInformationJobObject(
            wintypes.HANDLE(self._handle),
            3,
            ctypes.byref(info),
            ctypes.sizeof(info),
            None,
        ):
            return False
        count = min(int(info.NumberOfProcessIdsInList), 512)
        remaining: list[int] = []
        for idx in range(count):
            pid = int(info.ProcessIdList[idx])
            if (
                pid > 0
                and pid != exclude_pid
                and _windows_process_creation_filetime(pid, require_active=True) is not None
            ):
                remaining.append(pid)
        if not remaining:
            return False
        unauthorized = [
            pid for pid in remaining if not (ignore_msvc_helpers and self._is_msvc_linker_helper_process(pid))
        ]
        # Always close/terminate the Job Object so even MSVC telemetry daemons never linger.
        self.close()
        return bool(unauthorized)

    def close(self) -> None:
        if os.name != "nt" or not self._handle:
            return
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = self._handle
        self._handle = 0
        try:
            kernel32.TerminateJobObject(wintypes.HANDLE(handle), 1)
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(handle))


def _windows_reap_remaining_descendants(root_pid: int, min_creation_filetime: int) -> bool:
    if os.name != "nt" or root_pid <= 0:
        return False
    import ctypes
    from ctypes import wintypes

    class ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if snapshot == wintypes.HANDLE(-1).value or not snapshot:
        return False
    children_by_parent: dict[int, list[int]] = {}
    try:
        entry = ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(ProcessEntry32W)
        has_entry = bool(kernel32.Process32FirstW(snapshot, ctypes.byref(entry)))
        while has_entry:
            pid = int(entry.th32ProcessID)
            parent_pid = int(entry.th32ParentProcessID)
            if pid > 0 and pid != root_pid:
                children_by_parent.setdefault(parent_pid, []).append(pid)
            has_entry = bool(kernel32.Process32NextW(snapshot, ctypes.byref(entry)))
    finally:
        kernel32.CloseHandle(snapshot)

    queue = list(children_by_parent.get(root_pid, ()))
    seen: set[int] = set()
    live_descendants: list[int] = []
    while queue:
        candidate = queue.pop(0)
        if candidate in seen:
            continue
        seen.add(candidate)
        creation_time = _windows_process_creation_filetime(candidate, require_active=True)
        if creation_time is not None and creation_time >= min_creation_filetime:
            live_descendants.append(candidate)
            queue.extend(children_by_parent.get(candidate, ()))

    if not live_descendants:
        return False
    for pid in reversed(live_descendants):
        handle = kernel32.OpenProcess(0x0001 | 0x00100000, False, pid)
        if handle:
            try:
                kernel32.TerminateProcess(handle, 1)
                kernel32.WaitForSingleObject(handle, 2000)
            finally:
                kernel32.CloseHandle(handle)
    return True


def _posix_process_group_exists(process_group_id: int) -> bool:
    killpg: Callable[[int, int], None] | None = getattr(os, "killpg", None)
    if killpg is None:
        return False
    try:
        killpg(process_group_id, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def _wait_for_posix_process_group_exit(process_group_id: int, timeout_seconds: float) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    while _posix_process_group_exists(process_group_id):
        remaining = deadline - loop.time()
        if remaining <= 0:
            return False
        await asyncio.sleep(min(0.02, remaining))
    return True


async def _terminate_async_child(process: asyncio.subprocess.Process) -> None:
    process_id = process.pid
    if os.name == "nt":
        taskkill = shutil.which("taskkill")
        if taskkill is not None and process.returncode is None:
            killer = await asyncio.create_subprocess_exec(
                taskkill,
                "/PID",
                str(process_id),
                "/T",
                "/F",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.wait_for(killer.wait(), timeout=3.0)
            except TimeoutError:
                killer.kill()
                await killer.wait()
        if process.returncode is None:
            process.kill()
            await process.wait()
        await asyncio.to_thread(_windows_reap_remaining_descendants, process_id, 0)
        return

    killpg: Callable[[int, int], None] | None = getattr(os, "killpg", None)
    sigterm: int = getattr(signal, "SIGTERM", 15)
    sigkill: int = getattr(signal, "SIGKILL", 9)
    if killpg is not None:
        with contextlib.suppress(ProcessLookupError):
            killpg(process_id, sigterm)
        if not await _wait_for_posix_process_group_exit(process_id, 1.0):
            with contextlib.suppress(ProcessLookupError):
                killpg(process_id, sigkill)
            await _wait_for_posix_process_group_exit(process_id, 1.0)
    if process.returncode is None:
        try:
            await asyncio.wait_for(process.wait(), timeout=2.0)
        except TimeoutError:
            process.kill()
            await process.wait()


async def _await_task_to_completion(task: asyncio.Task[Any]) -> Any:
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    return task.result()


async def _terminate_async_child_resilient(process: asyncio.subprocess.Process) -> None:
    cleanup = asyncio.create_task(_terminate_async_child(process))
    try:
        await asyncio.shield(cleanup)
    except asyncio.CancelledError:
        await _await_task_to_completion(cleanup)
        raise


async def _build_local_verification_result_async(
    command: LocalVerificationCommand,
    *,
    root: Path,
    is_pytest: bool,
    environment: dict[str, str],
    started_at: str,
    timed_out: bool,
    output_limited: bool,
    output_capture_failed: bool,
    process_tree_remains: bool = False,
    return_code: int | None,
    execution_argv: tuple[str, ...],
    stdout_file: Any,
    stderr_file: Any,
    report_path: Path | None,
    execution_lanes: Mapping[str, object] | None = None,
) -> dict[str, object]:
    build = asyncio.create_task(
        asyncio.to_thread(
            _build_local_verification_result,
            command,
            root=root,
            is_pytest=is_pytest,
            environment=environment,
            started_at=started_at,
            timed_out=timed_out,
            output_limited=output_limited,
            output_capture_failed=output_capture_failed,
            process_tree_remains=process_tree_remains,
            return_code=return_code,
            execution_argv=execution_argv,
            stdout_file=stdout_file,
            stderr_file=stderr_file,
            report_path=report_path,
            execution_lanes=execution_lanes,
        )
    )
    try:
        return await asyncio.shield(build)
    except asyncio.CancelledError:
        await _await_task_to_completion(build)
        raise


class _WindowsConfinedProcess:
    """Process spawned atomically into a Windows Job Object with an explicit handle allowlist."""

    def __init__(
        self,
        *,
        pid: int,
        process_handle: int,
        stdout: Any,
        stderr: Any,
        cmd: Sequence[str],
    ) -> None:
        self.pid = pid
        self._process_handle = process_handle
        self.stdout = stdout
        self.stderr = stderr
        self._cmd = list(cmd)
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if sys.platform != "win32" or self.returncode is not None or not self._process_handle:
            return self.returncode
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        wait_res = int(kernel32.WaitForSingleObject(wintypes.HANDLE(self._process_handle), 0))
        if wait_res == 0:
            code = wintypes.DWORD(0)
            if kernel32.GetExitCodeProcess(wintypes.HANDLE(self._process_handle), ctypes.byref(code)):
                self.returncode = int(code.value)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is not None:
            return self.returncode
        if not self._process_handle:
            return 0 if self.returncode is None else self.returncode
        if sys.platform != "win32":
            raise OSError("_WindowsConfinedProcess.wait is only supported on Windows")
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        timeout_ms = (
            0xFFFFFFFF
            if timeout is None or not math.isfinite(timeout)
            else min(0xFFFFFFFE, max(0, math.ceil(timeout * 1000.0)))
        )
        wait_res = int(kernel32.WaitForSingleObject(wintypes.HANDLE(self._process_handle), timeout_ms))
        if wait_res == 0x00000102:
            raise subprocess.TimeoutExpired(self._cmd, timeout or 0.0)
        if wait_res != 0:
            raise OSError(f"WaitForSingleObject failed with status {wait_res:#x}")
        code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(wintypes.HANDLE(self._process_handle), ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.returncode = int(code.value)
        return self.returncode

    def kill(self) -> None:
        if sys.platform != "win32" or not self._process_handle or self.poll() is not None:
            return
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.TerminateProcess(wintypes.HANDLE(self._process_handle), 1)

    def close(self) -> None:
        handle = self._process_handle
        if not handle:
            return
        self._process_handle = 0
        if sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(handle))

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()


def _spawn_windows_confined_process(
    executable: str,
    argv: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    win_job: _WindowsVerificationJob,
) -> _WindowsConfinedProcess:
    """Spawn a Windows child atomically in `win_job` with strict `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`."""

    if sys.platform != "win32":
        raise OSError("_spawn_windows_confined_process is only supported on Windows")

    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class StartupInfoW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class StartupInfoExW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", StartupInfoW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class ProcessInformation(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.CreatePipe.restype = wintypes.BOOL
    kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    kernel32.SetHandleInformation.restype = wintypes.BOOL
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle_flag_inherit = 0x00000001
    startf_usestdhandles = 0x00000100
    create_new_process_group = 0x00000200
    create_unicode_environment = 0x00000400
    extended_startupinfo_present = 0x00080000
    proc_thread_attribute_handle_list = 0x00020002
    proc_thread_attribute_job_list = 0x0002000D
    generic_read = 0x80000000
    file_share_rw = 0x00000003
    open_existing = 3
    file_attribute_normal = 0x80
    invalid_handle_value = wintypes.HANDLE(-1).value

    sa_no_inherit = SecurityAttributes(ctypes.sizeof(SecurityAttributes), None, False)
    sa_inherit = SecurityAttributes(ctypes.sizeof(SecurityAttributes), None, True)
    h_stdout_read = wintypes.HANDLE(0)
    h_stdout_write = wintypes.HANDLE(0)
    h_stderr_read = wintypes.HANDLE(0)
    h_stderr_write = wintypes.HANDLE(0)
    h_stdin_child = wintypes.HANDLE(0)
    h_process = wintypes.HANDLE(0)
    stdout_fd: int | None = None
    stderr_fd: int | None = None
    stdout_stream: Any = None
    stderr_stream: Any = None
    attr_list_initialized = False
    attr_buf: Any = None
    succeeded = False

    def _safe_close(handle: wintypes.HANDLE) -> None:
        if handle.value and handle.value != invalid_handle_value:
            kernel32.CloseHandle(handle)

    try:
        # Create pipe pairs non-inheritable first, then grant inheritance ONLY on child write ends.
        if not kernel32.CreatePipe(
            ctypes.byref(h_stdout_read), ctypes.byref(h_stdout_write), ctypes.byref(sa_no_inherit), 0
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.SetHandleInformation(h_stdout_write, handle_flag_inherit, handle_flag_inherit):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.CreatePipe(
            ctypes.byref(h_stderr_read), ctypes.byref(h_stderr_write), ctypes.byref(sa_no_inherit), 0
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.SetHandleInformation(h_stderr_write, handle_flag_inherit, handle_flag_inherit):
            raise ctypes.WinError(ctypes.get_last_error())
        h_stdin_child = wintypes.HANDLE(
            kernel32.CreateFileW(
                "NUL",
                generic_read,
                file_share_rw,
                ctypes.byref(sa_inherit),
                open_existing,
                file_attribute_normal,
                None,
            )
        )
        if not h_stdin_child.value or h_stdin_child.value == invalid_handle_value:
            raise ctypes.WinError(ctypes.get_last_error())

        attr_count = 2 if win_job.handle else 1
        attr_size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, attr_count, 0, ctypes.byref(attr_size))
        if attr_size.value == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        if not kernel32.InitializeProcThreadAttributeList(attr_buf, attr_count, 0, ctypes.byref(attr_size)):
            raise ctypes.WinError(ctypes.get_last_error())
        attr_list_initialized = True

        # Keep handle_array and job_array alive until CreateProcessW completes.
        handle_array = (wintypes.HANDLE * 3)(h_stdin_child, h_stdout_write, h_stderr_write)
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            proc_thread_attribute_handle_list,
            ctypes.byref(handle_array),
            ctypes.sizeof(handle_array),
            None,
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        job_array = (wintypes.HANDLE * 1)(wintypes.HANDLE(win_job.handle))
        if win_job.handle and not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            proc_thread_attribute_job_list,
            ctypes.byref(job_array),
            ctypes.sizeof(job_array),
            None,
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        si_ex = StartupInfoExW()
        si_ex.StartupInfo.cb = ctypes.sizeof(StartupInfoExW)
        si_ex.StartupInfo.dwFlags = startf_usestdhandles
        si_ex.StartupInfo.hStdInput = h_stdin_child
        si_ex.StartupInfo.hStdOutput = h_stdout_write
        si_ex.StartupInfo.hStdError = h_stderr_write
        si_ex.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)

        dedup_env: dict[str, tuple[str, str]] = {}
        for k, v in environment.items():
            dedup_env[k.upper()] = (k, v)
        env_text = "".join(f"{k}={v}\0" for _, (k, v) in sorted(dedup_env.items())) + "\0"
        if not dedup_env:
            env_text = "\0\0"
        env_raw = env_text.encode("utf-16-le")
        env_buf = ctypes.create_string_buffer(env_raw, len(env_raw))

        full_cmd = [executable, *argv]
        cmdline_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(full_cmd))
        pi = ProcessInformation()
        flags = create_new_process_group | create_unicode_environment | extended_startupinfo_present
        created = kernel32.CreateProcessW(
            executable,
            cmdline_buf,
            None,
            None,
            True,
            flags,
            ctypes.cast(env_buf, ctypes.c_void_p),
            str(cwd),
            ctypes.byref(si_ex),
            ctypes.byref(pi),
        )
        if not created:
            raise ctypes.WinError(ctypes.get_last_error())

        h_process = wintypes.HANDLE(int(cast(int, pi.hProcess)))
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        stdout_fd = msvcrt.open_osfhandle(int(cast(int, h_stdout_read.value)), os.O_RDONLY)
        h_stdout_read = wintypes.HANDLE(0)
        stderr_fd = msvcrt.open_osfhandle(int(cast(int, h_stderr_read.value)), os.O_RDONLY)
        h_stderr_read = wintypes.HANDLE(0)
        stdout_stream = os.fdopen(stdout_fd, "rb", buffering=0)
        stdout_fd = None
        stderr_stream = os.fdopen(stderr_fd, "rb", buffering=0)
        stderr_fd = None
        proc = _WindowsConfinedProcess(
            pid=int(pi.dwProcessId),
            process_handle=int(cast(int, h_process.value)),
            stdout=stdout_stream,
            stderr=stderr_stream,
            cmd=full_cmd,
        )
        succeeded = True
        return proc
    finally:
        if attr_list_initialized and attr_buf is not None:
            kernel32.DeleteProcThreadAttributeList(attr_buf)
        _safe_close(h_stdin_child)
        _safe_close(h_stdout_write)
        _safe_close(h_stderr_write)
        if not succeeded:
            if stdout_stream is not None:
                with contextlib.suppress(OSError):
                    stdout_stream.close()
            if stderr_stream is not None:
                with contextlib.suppress(OSError):
                    stderr_stream.close()
            if stdout_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(stdout_fd)
            if stderr_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(stderr_fd)
            _safe_close(h_stdout_read)
            _safe_close(h_stderr_read)
            if h_process.value and h_process.value != invalid_handle_value:
                kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
                kernel32.TerminateProcess.restype = wintypes.BOOL
                kernel32.TerminateProcess(h_process, 1)
                _safe_close(h_process)


class _ThreadBridgeEvent:
    """Thread-safe Event adapter that notifies both a threading.Event and an asyncio.Event."""

    def __init__(self, loop: asyncio.AbstractEventLoop, async_event: asyncio.Event) -> None:
        self._loop = loop
        self._async_event = async_event
        self._thread_event = threading.Event()

    def set(self) -> None:
        self._thread_event.set()
        with contextlib.suppress(RuntimeError):
            self._loop.call_soon_threadsafe(self._async_event.set)

    def is_set(self) -> bool:
        return self._thread_event.is_set()


async def _run_windows_confined_async(
    command: LocalVerificationCommand,
    *,
    root: Path,
    is_pytest: bool,
    environment: dict[str, str],
    started_at: str,
    execution_argv: tuple[str, ...],
    stdout_file: Any,
    stderr_file: Any,
    report_path: Path | None,
) -> dict[str, object]:
    capture = _BoundedOutputCapture(stdout_file, stderr_file)
    loop = asyncio.get_running_loop()
    output_limit_reached = asyncio.Event()
    bridge_event = _ThreadBridgeEvent(loop, output_limit_reached)
    win_job = _WindowsVerificationJob()
    process: _WindowsConfinedProcess | None = None
    capture_threads: tuple[threading.Thread, ...] = ()

    def _join_capture() -> bool:
        for thread in capture_threads:
            thread.join(timeout=2.0)
        return any(thread.is_alive() for thread in capture_threads)

    try:
        spawn_task = asyncio.create_task(
            asyncio.to_thread(
                _spawn_windows_confined_process,
                command.executable,
                execution_argv,
                cwd=root,
                environment=environment,
                win_job=win_job,
            )
        )
        try:
            spawned = await asyncio.shield(spawn_task)
            process = spawned
        except asyncio.CancelledError:
            win_job.close()
            with contextlib.suppress(Exception):
                cancelled_proc = cast(_WindowsConfinedProcess, await _await_task_to_completion(spawn_task))
                process = cancelled_proc
            if process is not None:
                process.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    process.wait(timeout=2.0)
                with contextlib.suppress(OSError):
                    process.stdout.close()
                with contextlib.suppress(OSError):
                    process.stderr.close()
            raise

        leader_creation_time = _windows_process_creation_filetime(spawned.pid, require_active=False) or 0
        capture_threads = (
            threading.Thread(
                target=_capture_sync_pipe,
                args=(spawned.stdout,),
                kwargs={"stream": "stdout", "capture": capture, "limit_reached": bridge_event},
                daemon=True,
            ),
            threading.Thread(
                target=_capture_sync_pipe,
                args=(spawned.stderr,),
                kwargs={"stream": "stderr", "capture": capture, "limit_reached": bridge_event},
                daemon=True,
            ),
        )
        for thread in capture_threads:
            thread.start()

        stop_polling = threading.Event()

        def _wait_process(proc: _WindowsConfinedProcess) -> int | None:
            while not stop_polling.is_set():
                try:
                    return proc.wait(timeout=0.02)
                except subprocess.TimeoutExpired:
                    continue
            return proc.poll()

        timed_out = False
        output_limited = False
        output_capture_failed = False
        process_tree_remains = False
        return_code: int | None = None

        process_wait = asyncio.create_task(asyncio.to_thread(_wait_process, spawned))
        limit_wait = asyncio.create_task(output_limit_reached.wait())
        try:
            completed, _ = await asyncio.wait(
                (process_wait, limit_wait),
                timeout=float(command.timeout_seconds),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not completed:
                timed_out = True
                stop_polling.set()
                win_job.close()
                spawned.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    await asyncio.to_thread(spawned.wait, 2.0)
            elif output_limit_reached.is_set():
                output_limited = capture.exceeded
                stop_polling.set()
                win_job.close()
                spawned.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    await asyncio.to_thread(spawned.wait, 2.0)
            else:
                return_code = process_wait.result()
                job_reaped = win_job.reap_remaining_descendants(
                    exclude_pid=spawned.pid,
                    ignore_msvc_helpers=(command.adapter == "rust-cargo" and command.framework == "cargo"),
                )
                snap_reaped = await asyncio.to_thread(
                    _windows_reap_remaining_descendants, spawned.pid, leader_creation_time
                )
                process_tree_remains = job_reaped or snap_reaped

            stop_polling.set()
            await asyncio.gather(process_wait, return_exceptions=True)

            if await asyncio.to_thread(_join_capture):
                output_capture_failed = True
                win_job.close()
                spawned.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    await asyncio.to_thread(spawned.wait, 2.0)
                await asyncio.to_thread(_join_capture)
            output_limited = output_limited or capture.exceeded
            output_capture_failed = output_capture_failed or capture.failed
            return_code = spawned.returncode if return_code is None else return_code
            return await _build_local_verification_result_async(
                command,
                root=root,
                is_pytest=is_pytest,
                environment=environment,
                started_at=started_at,
                timed_out=timed_out,
                output_limited=output_limited,
                output_capture_failed=output_capture_failed,
                process_tree_remains=process_tree_remains,
                return_code=return_code,
                execution_argv=execution_argv,
                stdout_file=stdout_file,
                stderr_file=stderr_file,
                report_path=report_path,
            )
        except asyncio.CancelledError:
            stop_polling.set()
            win_job.close()
            spawned.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                spawned.wait(timeout=2.0)
            await asyncio.gather(process_wait, return_exceptions=True)
            _join_capture()
            raise
        except Exception:
            stop_polling.set()
            win_job.close()
            spawned.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                spawned.wait(timeout=2.0)
            await asyncio.gather(process_wait, return_exceptions=True)
            _join_capture()
            raise
        finally:
            stop_polling.set()
            for task in (process_wait, limit_wait):
                if not task.done():
                    task.cancel()
            await asyncio.gather(process_wait, limit_wait, return_exceptions=True)
    finally:
        win_job.close()
        if process is not None:
            if process.poll() is None:
                process.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    process.wait(timeout=2.0)
            if capture_threads:
                _join_capture()
            process.close()


async def run_local_verification_command_async(payload: object) -> dict[str, object]:
    """Run and supervise a verification process group in the application process."""

    command = LocalVerificationCommand.from_mapping(payload)
    root = await asyncio.to_thread(_resolve_working_directory, command.working_directory)
    await asyncio.to_thread(_require_active_cargo_executable, command, cwd=root)
    lane_snapshot = await asyncio.to_thread(_rust_execution_lanes_snapshot)
    is_pytest = command.adapter == "python-pytest" and command.framework == "pytest"
    is_cargo = command.adapter == "rust-cargo" and command.framework == "cargo"
    environment = _verification_environment(command, is_pytest=is_pytest)
    started_at = _utc_now()
    needs_report = is_pytest or _requires_vitest_json_report(command) or _requires_managed_xml_report(command)
    report_context = (
        managed_scratch_dir("verification", prefix="aese-pytest-report-" if is_pytest else "aese-adapter-report-")
        if needs_report
        else contextlib.nullcontext(None)
    )
    with report_context as report_directory:
        execution_argv, report_path = _verification_argv(
            command,
            is_pytest=is_pytest,
            report_directory=str(report_directory) if report_directory is not None else None,
        )
        if _is_untrusted_workspace_executable(command.executable, root=root, adapter=command.adapter):
            return _pre_launch_blocked_result(
                command,
                root=root,
                environment=environment,
                started_at=started_at,
                execution_argv=execution_argv,
                failure_class="WORKSPACE_EXECUTABLE_HIJACK_BLOCKED",
                detail="refusing to execute verification binary resolved inside untrusted workspace root",
            )
        if is_cargo and await asyncio.to_thread(
            detect_cargo_runner_override,
            [command.executable, *execution_argv],
            cwd=root,
            environment=environment,
            test_runner="cargo-test",
        ):
            return _pre_launch_blocked_result(
                command,
                root=root,
                environment=environment,
                started_at=started_at,
                execution_argv=execution_argv,
                failure_class="CARGO_RUNNER_HIJACK_DETECTED",
                detail="Cargo target runner override detected in .cargo/config.toml, CLI flags, or environment",
            )
        with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
            if os.name == "nt" and asyncio.create_subprocess_exec is _REAL_CREATE_SUBPROCESS_EXEC:
                return await _run_windows_confined_async(
                    command,
                    root=root,
                    is_pytest=is_pytest,
                    environment=environment,
                    started_at=started_at,
                    execution_argv=execution_argv,
                    stdout_file=stdout_file,
                    stderr_file=stderr_file,
                    report_path=report_path,
                )
            capture = _BoundedOutputCapture(stdout_file, stderr_file)
            output_limit_reached = asyncio.Event()
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
            creation = asyncio.create_task(
                asyncio.create_subprocess_exec(
                    command.executable,
                    *execution_argv,
                    cwd=root,
                    env=environment,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=(os.name != "nt" and not _PROCESS_EXECUTION_CELL_ACTIVE.get()),
                    creationflags=creationflags,
                )
            )
            win_job = _WindowsVerificationJob()
            try:
                try:
                    process = await asyncio.shield(creation)
                except asyncio.CancelledError:
                    process = await _await_task_to_completion(creation)
                    await _terminate_async_child_resilient(process)
                    raise

                win_job.assign_tree(process.pid)
                leader_creation_time = _windows_process_creation_filetime(process.pid, require_active=False) or 0
                timed_out = False
                output_limited = False
                output_capture_failed = False
                process_tree_remains = False
                return_code: int | None = None
                if process.stdout is None or process.stderr is None:
                    await _terminate_async_child_resilient(process)
                    raise RuntimeError("verification output pipes were not created")
                capture_tasks = (
                    asyncio.create_task(
                        _capture_async_pipe(
                            process.stdout,
                            stream="stdout",
                            capture=capture,
                            limit_reached=output_limit_reached,
                        )
                    ),
                    asyncio.create_task(
                        _capture_async_pipe(
                            process.stderr,
                            stream="stderr",
                            capture=capture,
                            limit_reached=output_limit_reached,
                        )
                    ),
                )
                process_wait = asyncio.create_task(process.wait())
                limit_wait = asyncio.create_task(output_limit_reached.wait())
                try:
                    completed, _ = await asyncio.wait(
                        (process_wait, limit_wait),
                        timeout=float(command.timeout_seconds),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not completed:
                        timed_out = True
                        await _terminate_async_child_resilient(process)
                    elif output_limit_reached.is_set():
                        output_limited = capture.exceeded
                        await _terminate_async_child_resilient(process)
                    else:
                        return_code = process_wait.result()
                        if os.name == "nt":
                            job_reaped = win_job.reap_remaining_descendants(
                                exclude_pid=process.pid, ignore_msvc_helpers=is_cargo
                            )
                            snap_reaped = await asyncio.to_thread(
                                _windows_reap_remaining_descendants, process.pid, leader_creation_time
                            )
                            process_tree_remains = job_reaped or snap_reaped
                        elif not _PROCESS_EXECUTION_CELL_ACTIVE.get() and _posix_process_group_exists(process.pid):
                            process_tree_remains = True
                            await _terminate_async_child_resilient(process)

                    _, pending_capture = await asyncio.wait(
                        capture_tasks,
                        timeout=2.0,
                        return_when=asyncio.ALL_COMPLETED,
                    )
                    if pending_capture:
                        output_capture_failed = True
                        await _terminate_async_child_resilient(process)
                        for task in pending_capture:
                            task.cancel()
                        await asyncio.gather(*pending_capture, return_exceptions=True)
                    output_limited = output_limited or capture.exceeded
                    output_capture_failed = output_capture_failed or capture.failed
                    return_code = process.returncode if return_code is None else return_code
                    return await _build_local_verification_result_async(
                        command,
                        root=root,
                        is_pytest=is_pytest,
                        environment=environment,
                        started_at=started_at,
                        timed_out=timed_out,
                        output_limited=output_limited,
                        output_capture_failed=output_capture_failed,
                        process_tree_remains=process_tree_remains,
                        return_code=return_code,
                        execution_argv=execution_argv,
                        stdout_file=stdout_file,
                        stderr_file=stderr_file,
                        report_path=report_path,
                        execution_lanes=lane_snapshot,
                    )
                except asyncio.CancelledError:
                    await _terminate_async_child_resilient(process)
                    raise
                except Exception:
                    await _terminate_async_child_resilient(process)
                    raise
                finally:
                    for task in (process_wait, limit_wait):
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(process_wait, limit_wait, return_exceptions=True)
            finally:
                win_job.close()


def run_local_verification_command(payload: object) -> dict[str, object]:
    """Run one validated command inside the Lab-provided process cell.

    The function is top-level and argument-only so ``ProcessExecutionCell``
    can spawn it on Windows and POSIX without serializing a live Lab object.
    """

    command = LocalVerificationCommand.from_mapping(payload)
    root = Path(command.working_directory).expanduser().resolve()
    _require_active_cargo_executable(command, cwd=root)
    is_pytest = command.adapter == "python-pytest" and command.framework == "pytest"
    is_cargo = command.adapter == "rust-cargo" and command.framework == "cargo"
    environment = _verification_environment(command, is_pytest=is_pytest)
    started_at = _utc_now()
    timed_out = False
    process_tree_remains = False
    return_code: int | None = None
    needs_report = is_pytest or _requires_vitest_json_report(command) or _requires_managed_xml_report(command)
    report_context = (
        managed_scratch_dir("verification", prefix="aese-pytest-report-" if is_pytest else "aese-adapter-report-")
        if needs_report
        else contextlib.nullcontext(None)
    )
    with _verification_lane_slot() as lane_snapshot, report_context as report_directory:
        execution_argv, report_path = _verification_argv(
            command,
            is_pytest=is_pytest,
            report_directory=str(report_directory) if report_directory is not None else None,
        )
        if _is_untrusted_workspace_executable(command.executable, root=root, adapter=command.adapter):
            return _pre_launch_blocked_result(
                command,
                root=root,
                environment=environment,
                started_at=started_at,
                execution_argv=execution_argv,
                failure_class="WORKSPACE_EXECUTABLE_HIJACK_BLOCKED",
                detail="refusing to execute verification binary resolved inside untrusted workspace root",
            )
        if is_cargo and detect_cargo_runner_override(
            [command.executable, *execution_argv],
            cwd=root,
            environment=environment,
            test_runner="cargo-test",
        ):
            return _pre_launch_blocked_result(
                command,
                root=root,
                environment=environment,
                started_at=started_at,
                execution_argv=execution_argv,
                failure_class="CARGO_RUNNER_HIJACK_DETECTED",
                detail="Cargo target runner override detected in .cargo/config.toml, CLI flags, or environment",
            )
        with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
            capture = _BoundedOutputCapture(stdout_file, stderr_file)
            output_limit_reached = threading.Event()
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
            process_options: dict[str, Any] = {}
            if os.name != "nt":
                process_options["start_new_session"] = not _PROCESS_EXECUTION_CELL_ACTIVE.get()
            win_job = _WindowsVerificationJob()
            confined_win_process: _WindowsConfinedProcess | None = None
            process: Any = None
            capture_threads: tuple[threading.Thread, ...] = ()
            try:
                if os.name == "nt" and subprocess.Popen is _REAL_SUBPROCESS_POPEN:
                    confined_win_process = _spawn_windows_confined_process(
                        command.executable,
                        execution_argv,
                        cwd=root,
                        environment=environment,
                        win_job=win_job,
                    )
                    process = confined_win_process
                else:
                    process = subprocess.Popen(
                        [command.executable, *execution_argv],
                        cwd=root,
                        env=environment,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        shell=False,
                        creationflags=creationflags,
                        **process_options,
                    )
                    win_job.assign_tree(process.pid)
                leader_creation_time = _windows_process_creation_filetime(process.pid, require_active=False) or 0
                if process.stdout is None or process.stderr is None:
                    _terminate_child(process)
                    raise RuntimeError("verification output pipes were not created")
                capture_threads = (
                    threading.Thread(
                        target=_capture_sync_pipe,
                        args=(process.stdout,),
                        kwargs={"stream": "stdout", "capture": capture, "limit_reached": output_limit_reached},
                        daemon=True,
                    ),
                    threading.Thread(
                        target=_capture_sync_pipe,
                        args=(process.stderr,),
                        kwargs={"stream": "stderr", "capture": capture, "limit_reached": output_limit_reached},
                        daemon=True,
                    ),
                )
                for thread in capture_threads:
                    thread.start()
                deadline = time.monotonic() + float(command.timeout_seconds)
                while True:
                    if output_limit_reached.is_set():
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    try:
                        return_code = process.wait(timeout=min(0.02, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        continue
                if timed_out or output_limit_reached.is_set():
                    if os.name == "nt":
                        win_job.close()
                    _terminate_child(process)
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        process.wait(timeout=2.0)
                elif os.name == "nt":
                    job_reaped = win_job.reap_remaining_descendants(
                        exclude_pid=process.pid, ignore_msvc_helpers=is_cargo
                    )
                    snap_reaped = _windows_reap_remaining_descendants(process.pid, leader_creation_time)
                    process_tree_remains = job_reaped or snap_reaped
                elif not _PROCESS_EXECUTION_CELL_ACTIVE.get() and _posix_process_group_exists(process.pid):
                    process_tree_remains = True
                    _terminate_child(process)
                for thread in capture_threads:
                    thread.join(timeout=2.0)
                output_capture_failed = any(thread.is_alive() for thread in capture_threads) or capture.failed
                output_limited = capture.exceeded
                return_code = process.returncode if return_code is None else return_code
                result = _build_local_verification_result(
                    command,
                    root=root,
                    is_pytest=is_pytest,
                    environment=environment,
                    started_at=started_at,
                    timed_out=timed_out,
                    output_limited=output_limited,
                    output_capture_failed=output_capture_failed,
                    process_tree_remains=process_tree_remains,
                    return_code=return_code,
                    execution_argv=execution_argv,
                    stdout_file=stdout_file,
                    stderr_file=stderr_file,
                    report_path=report_path,
                    execution_lanes=lane_snapshot,
                )
            finally:
                win_job.close()
                if process is not None and process.poll() is None:
                    _terminate_child(process)
                    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                        process.wait(timeout=2.0)
                for thread in capture_threads:
                    if thread.is_alive():
                        thread.join(timeout=2.0)
                if confined_win_process is not None:
                    confined_win_process.close()
    return result


__all__ = [
    "LocalVerificationCommand",
    "build_local_verification_commands",
    "detect_cargo_runner_override",
    "load_cargo_config_documents",
    "process_execution_cell_scope",
    "run_local_verification_command",
    "run_local_verification_command_async",
]
