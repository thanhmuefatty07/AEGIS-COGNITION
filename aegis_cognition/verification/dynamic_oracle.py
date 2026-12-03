"""Dynamic anti-toy verification engine: pipe-bound SUT provenance, delta mutation, Red-Green, and semantic partitions.

Design & epistemological boundaries:
- Python Executed-SUT Provenance uses Python 3.14 ``sys.monitoring`` injected by
  the parent process and streams nonce-authenticated execution records over an
  inherited write-only OS pipe FD (never a workspace file), guarded by a teardown
  self-integrity sentinel (``COVERAGE_MONITOR_TAMPERED``).  Receipts explicitly
  label ``observer_boundary = "SAME_PROCESS_PIPE_MONITOR"`` rather than claiming
  kernel address-space isolation.
- Rust Executed-SUT Provenance uses ``cargo-llvm-cov`` and fails closed with
  ``CAPABILITY_MISSING:cargo-llvm-cov`` if unavailable.
- Delta-scoped AST mutation (Python ``ast`` and Rust ``syn 2.0``/fallback) and
  Red-Green checks execute inside isolated ``DisposableWorktree`` checkouts via
  Lab ``ProcessExecutionCell`` (sharing ``CARGO_TARGET_DIR`` for Rust).  Only
  behavioral assertion failures count as kills; import/syntax/compile/collection
  errors are classified as ``INVALID_MUTANT`` and never inflate kill counts.
- Semantic Boundary Partition Obligation Matrices complement syntactic mutation
  to close the ~27% uncoupled-fault gap (Just et al., FSE 2014).
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import copy
import difflib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import tokenize
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast
from xml.etree import ElementTree

from ..agent_efficiency import DisposableWorktree, managed_scratch_dir
from .closure_ledger import ClosurePathSafetyError, validate_safe_relative_path
from .execution import (
    LocalVerificationCommand,
    _WindowsVerificationJob,
    _is_denied_verification_env_key,
    _pytest_plugin_allowlist_args,
    _resolve_cargo_executable,
    _resolve_rustup_tool,
    _terminate_child,
    _verification_environment,
    detect_cargo_runner_override,
    run_local_verification_command,
)
from .facade import _analyze_python_ast_hazards_detailed, _is_test_scoped_path, _sut_module_prefixes
from .junit_parity import parse_cargo_summary_inventory, parse_junit_xml_inventory


_MAX_PIPE_BYTES = 4 * 1024 * 1024
_EQUIVALENT_MARKER_RE = re.compile(
    r"(?:#|//)\s*aese\s*:\s*equivalent_mutant\s*\(\s*(?:reason\s*=\s*)?([^)]+?)\s*\)",
    flags=re.IGNORECASE,
)
_NON_BEHAVIORAL_ERROR_TYPES = frozenset(
    {
        "SyntaxError",
        "IndentationError",
        "TabError",
        "ImportError",
        "ModuleNotFoundError",
        "NameError",
        "UnboundLocalError",
        "CollectError",
        "UsageError",
    }
)


@dataclass(frozen=True, slots=True)
class SutLineHit:
    file: str
    line: int
    func_name: str

    def as_dict(self) -> dict[str, object]:
        return {"file": self.file, "line": self.line, "func_name": self.func_name}


@dataclass(frozen=True, slots=True)
class SutCoverageResult:
    passed: bool
    observer_boundary: str
    exit_code: int | None
    executed_sut_lines: tuple[SutLineHit, ...]
    changed_sut_lines_hit: int
    changed_sut_lines_total: int
    monitor_intact: bool
    sentinel_fired: bool
    mock_overrides: tuple[str, ...]
    tests_discovered: int
    tests_passed: int
    tests_failed: int
    tests_skipped: int
    error_codes: tuple[str, ...]
    detail: str
    junit_xml: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "observer_boundary": self.observer_boundary,
            "exit_code": self.exit_code,
            "executed_sut_line_count": len(self.executed_sut_lines),
            "executed_sut_lines": [hit.as_dict() for hit in self.executed_sut_lines[:64]],
            "changed_sut_lines_hit": self.changed_sut_lines_hit,
            "changed_sut_lines_total": self.changed_sut_lines_total,
            "monitor_intact": self.monitor_intact,
            "sentinel_fired": self.sentinel_fired,
            "mock_overrides": list(self.mock_overrides),
            "tests_discovered": self.tests_discovered,
            "tests_passed": self.tests_passed,
            "tests_failed": self.tests_failed,
            "tests_skipped": self.tests_skipped,
            "error_codes": list(self.error_codes),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class DeltaMutant:
    mutant_id: str
    language: Literal["python", "rust"]
    file: str
    line: int
    operator: str
    mutated_source: str
    unified_diff: str

    def as_dict(self) -> dict[str, object]:
        return {
            "mutant_id": self.mutant_id,
            "language": self.language,
            "file": self.file,
            "line": self.line,
            "operator": self.operator,
            "unified_diff": self.unified_diff,
        }


@dataclass(frozen=True, slots=True)
class MutantOutcome:
    mutant_id: str
    file: str
    line: int
    operator: str
    classification: Literal["KILLED", "SURVIVED", "INVALID_MUTANT", "TIMEOUT"]
    detail: str
    unified_diff: str

    def as_dict(self) -> dict[str, object]:
        return {
            "mutant_id": self.mutant_id,
            "file": self.file,
            "line": self.line,
            "operator": self.operator,
            "classification": self.classification,
            "detail": self.detail,
            "unified_diff": self.unified_diff,
        }


@dataclass(frozen=True, slots=True)
class MutationSensitivityReport:
    passed: bool
    observer_boundary: str
    engine_authority: str
    total_mutants: int
    killed: int
    survived: int
    invalid_mutants: int
    timed_out: int
    equivalent_mutant_lines: tuple[str, ...]
    outcomes: tuple[MutantOutcome, ...]
    surviving_diffs: tuple[str, ...]
    error_codes: tuple[str, ...]
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "observer_boundary": self.observer_boundary,
            "engine_authority": self.engine_authority,
            "total_mutants": self.total_mutants,
            "killed": self.killed,
            "survived": self.survived,
            "invalid_mutants": self.invalid_mutants,
            "timed_out": self.timed_out,
            "equivalent_mutant_lines": list(self.equivalent_mutant_lines),
            "outcomes": [o.as_dict() for o in self.outcomes],
            "surviving_diffs": list(self.surviving_diffs),
            "error_codes": list(self.error_codes),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class RedGreenReport:
    passed: bool
    observer_boundary: str
    base_ref: str
    base_status: str
    base_behavioral_failure: bool
    candidate_status: str
    error_codes: tuple[str, ...]
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "observer_boundary": self.observer_boundary,
            "base_ref": self.base_ref,
            "base_status": self.base_status,
            "base_behavioral_failure": self.base_behavioral_failure,
            "candidate_status": self.candidate_status,
            "error_codes": list(self.error_codes),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class SemanticPartitionObligation:
    obligation_id: str
    partition: str
    applicable: bool
    status: Literal["COVERED", "UNCOVERED", "NOT_APPLICABLE"]
    trigger_evidence: tuple[str, ...]
    test_evidence: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "obligation_id": self.obligation_id,
            "partition": self.partition,
            "applicable": self.applicable,
            "status": self.status,
            "trigger_evidence": list(self.trigger_evidence),
            "test_evidence": list(self.test_evidence),
        }


@dataclass(frozen=True, slots=True)
class SemanticBoundaryMatrix:
    obligations: tuple[SemanticPartitionObligation, ...]
    applicable_count: int
    covered_count: int
    uncovered_partitions: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "obligations": [o.as_dict() for o in self.obligations],
            "applicable_count": self.applicable_count,
            "covered_count": self.covered_count,
            "uncovered_partitions": list(self.uncovered_partitions),
        }


def _normalize_fs_path(path: str | Path) -> str:
    return os.path.normcase(str(Path(path).resolve(strict=False))).replace("\\", "/")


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


def _validate_confined_relative_path(root: Path, rel_path: str) -> Path:
    """Validate `rel_path` as a safe repo-relative path with zero ancestor symlinks or junctions."""

    resolved_root = root.expanduser().resolve()
    try:
        clean = validate_safe_relative_path(rel_path)
    except ClosurePathSafetyError as exc:
        raise ValueError(f"invalid workspace path {rel_path!r}: {exc}") from exc
    cursor = resolved_root
    for part in Path(clean).parts:
        cursor = cursor / part
        if _is_redirected_fs_node(cursor):
            raise ValueError(f"redirected symlink/junction path rejected: {rel_path!r}")
    try:
        resolved = cursor.resolve(strict=False)
        resolved.relative_to(resolved_root)
    except (OSError, ValueError) as exc:
        raise ValueError(f"path escapes workspace root: {rel_path!r}") from exc
    return resolved


def _validate_and_normalize_test_targets(root: Path, test_targets: Sequence[str]) -> tuple[str, ...]:
    """Validate pytest `test_targets` against option injection, traversal, and workspace escape."""

    resolved_root = root.expanduser().resolve()
    norm_root_parts = tuple(os.path.normcase(p) for p in resolved_root.parts)
    normalized: list[str] = []
    for raw in test_targets:
        if type(raw) is not str:
            raise ValueError(f"test target must be a string: {raw!r}")
        stripped = raw.strip()
        if not stripped or "\x00" in stripped or any(ord(ch) < 0x20 or ch == "\x7f" for ch in stripped):
            raise ValueError(f"malformed test target rejected: {raw!r}")
        if stripped.startswith("-"):
            raise ValueError(f"option-like test target rejected: {raw!r}")
        file_part, sep, nodeid_suffix = stripped.partition("::")
        if not file_part or file_part.startswith("-"):
            raise ValueError(f"invalid test target file prefix: {raw!r}")
        cand_raw = Path(file_part)
        if cand_raw.drive and not cand_raw.root:
            raise ValueError(f"drive-relative test target rejected: {raw!r}")
        if ".." in cand_raw.parts or ".." in Path(file_part.replace("\\", "/")).parts:
            raise ValueError(f"path traversal in test target rejected: {raw!r}")
        if cand_raw.is_absolute():
            norm_cand_parts = tuple(os.path.normcase(p) for p in cand_raw.parts)
            if (
                len(norm_cand_parts) < len(norm_root_parts)
                or norm_cand_parts[: len(norm_root_parts)] != norm_root_parts
            ):
                raise ValueError(f"out-of-workspace test target rejected: {raw!r}")
            rel_parts = cand_raw.parts[len(resolved_root.parts) :]
            if not rel_parts:
                raise ValueError(f"test target cannot be workspace root itself: {raw!r}")
            rel_str = "/".join(rel_parts)
        else:
            rel_str = file_part.replace("\\", "/")
        resolved_target = _validate_confined_relative_path(resolved_root, rel_str)
        rel_posix = resolved_target.relative_to(resolved_root).as_posix()
        if not rel_posix or rel_posix.startswith("-"):
            raise ValueError(f"normalized test target cannot start with '-': {raw!r}")
        if sep:
            if not nodeid_suffix or "\x00" in nodeid_suffix or nodeid_suffix.startswith("-"):
                raise ValueError(f"invalid pytest nodeid suffix: {raw!r}")
            normalized.append(f"{rel_posix}::{nodeid_suffix}")
        else:
            normalized.append(rel_posix)
    return tuple(normalized)


def _collect_python_class_scopes(
    root: Path,
    rel_paths: Sequence[str],
) -> dict[str, tuple[set[int], dict[str, set[int]]]]:
    """Identify import-time Python class-body lines and class-scope frames outside callable bodies."""

    result: dict[str, tuple[set[int], dict[str, set[int]]]] = {}
    for rel in rel_paths:
        clean = rel.replace("\\", "/").strip()
        if not clean.casefold().endswith(".py"):
            continue
        try:
            full = _validate_confined_relative_path(root, clean)
        except ValueError:
            continue
        if not full.is_file():
            continue
        try:
            tree = ast.parse(full.read_text(encoding="utf-8", errors="replace"), filename=clean)
        except OSError, SyntaxError:
            continue
        class_lines: set[int] = set()
        callable_body_lines: set[int] = set()
        class_scope_lines: dict[str, set[int]] = {}
        func_body_lines_by_name: dict[str, set[int]] = {}
        for node in ast.walk(tree):
            start = getattr(node, "lineno", None)
            end = getattr(node, "end_lineno", None) or start
            if not isinstance(start, int) or not isinstance(end, int):
                continue
            if isinstance(node, ast.ClassDef):
                span = set(range(start, end + 1))
                class_lines.update(span)
                class_scope_lines.setdefault(node.name, set()).update(span)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Only lines inside `node.body` execute when the callable is invoked;
                # decorators and the `def ...:` header execute in the enclosing module/class body.
                fn_body_span: set[int] = set()
                for body_stmt in node.body:
                    b_start = getattr(body_stmt, "lineno", None)
                    b_end = getattr(body_stmt, "end_lineno", None) or b_start
                    if isinstance(b_start, int) and isinstance(b_end, int):
                        fn_body_span.update(range(b_start, b_end + 1))
                callable_body_lines.update(fn_body_span)
                func_body_lines_by_name.setdefault(node.name, set()).update(fn_body_span)
            elif isinstance(node, ast.Lambda):
                b_start = getattr(node.body, "lineno", None)
                b_end = getattr(node.body, "end_lineno", None) or b_start
                if isinstance(b_start, int) and isinstance(b_end, int):
                    callable_body_lines.update(range(b_start, b_end + 1))
        for cls_name, span in list(class_scope_lines.items()):
            same_named_fn_lines = func_body_lines_by_name.get(cls_name)
            if same_named_fn_lines:
                span.difference_update(same_named_fn_lines)
        body_only = class_lines - callable_body_lines
        if body_only or class_scope_lines:
            result[clean] = (body_only, class_scope_lines)
    return result


def _validate_git_base_ref(root: Path, base_ref: str) -> str:
    """Validate and resolve a git base ref to a verified commit SHA (rejecting flag injection)."""

    if type(base_ref) is not str:
        raise ValueError("base_ref must be a string")
    cleaned = base_ref.strip()
    if (
        not cleaned
        or "\x00" in cleaned
        or cleaned.startswith("-")
        or any(ord(ch) < 0x20 or ch == "\x7f" or ch.isspace() for ch in cleaned)
    ):
        raise ValueError(f"invalid git base_ref rejected: {base_ref!r}")
    try:
        proc = subprocess.run(
            ("git", "rev-parse", "--verify", "--end-of-options", f"{cleaned}^{{commit}}"),
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"failed to resolve git base_ref {cleaned!r}: {exc}") from exc
    resolved = proc.stdout.strip()
    if (
        proc.returncode != 0
        or len(resolved) not in {40, 64}
        or any(ch not in "0123456789abcdefABCDEF" for ch in resolved)
    ):
        raise ValueError(f"base_ref does not resolve to a valid commit: {cleaned!r}")
    return resolved


def _has_reviewed_equivalent_marker(line: str) -> bool:
    match = _EQUIVALENT_MARKER_RE.search(line)
    if match is None:
        return False
    reason = match.group(1).strip().strip('"').strip("'")
    return bool(reason)


def _unified_diff(path: str, original: str, mutated: str) -> str:
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            mutated.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=1,
        )
    )


# ── Pipe-Bound Python 3.14 sys.monitoring Bootstrap ─────────────────────────

_PY_MONITOR_BOOTSTRAP = r"""
import builtins, json, os, sys, unittest.mock

def _aese_bootstrap_main() -> int:
    nonce = os.environ.pop("AEGIS_SUT_NONCE", "")
    pipe_handle_raw = os.environ.pop("AEGIS_SUT_PIPE_HANDLE", "")
    pipe_fd_raw = os.environ.pop("AEGIS_SUT_PIPE_FD", "")
    cfg_raw = os.environ.pop("AEGIS_SUT_CONFIG_JSON", "{}")
    if not nonce:
        return 97
    cfg = json.loads(cfg_raw)
    target_files = set(cfg.get("target_files", ()))
    sut_prefixes = tuple(cfg.get("sut_prefixes", ()))
    repo_root = str(cfg.get("repo_root", ""))
    test_files_set = set(cfg.get("test_files", ()))
    pytest_args = list(cfg.get("pytest_args", ()))

    if repo_root and repo_root not in sys.path:
        sys.path.insert(0, repo_root)

    if os.name == "nt":
        import msvcrt
        pipe_fd = msvcrt.open_osfhandle(int(pipe_handle_raw), os.O_WRONLY)
    else:
        pipe_fd = int(pipe_fd_raw)

    def _write_frame(line: str) -> None:
        data = (line + "\n").encode("utf-8", errors="replace")
        view = memoryview(data)
        while view:
            written = os.write(pipe_fd, view)
            if written <= 0:
                break
            view = view[written:]

    def _norm(p: str) -> str:
        return os.path.normcase(os.path.abspath(p)).replace("\\", "/")

    repo_root_norm = _norm(repo_root).rstrip("/") + "/" if repo_root else ""

    mon = sys.monitoring
    ev = mon.events
    tool_id = None
    tool_name = f"aese_sut_{nonce[:12]}"
    for candidate in (5, 4, 3, 2, 1, 0):
        try:
            if mon.get_tool(candidate) is None:
                mon.use_tool_id(candidate, tool_name)
                tool_id = candidate
                break
        except ValueError:
            continue
    if tool_id is None:
        _write_frame(f"END\t{nonce}\t0\t0\t0")
        os.close(pipe_fd)
        return 98

    hits: set[tuple[str, int, str, int]] = set()
    mock_overrides: list[str] = []
    sentinel_state = {"line_fired": False, "start_fired": False}
    phase_state = {"in_test": False, "tampered": False, "teardown": False, "auditing": False}
    norm_cache: dict[str, str] = {}

    def _aese_teardown_sentinel() -> int:
        val = 1
        return val + 1

    sentinel_code = _aese_teardown_sentinel.__code__

    def _matches_sut(target: str) -> bool:
        cleaned = target.strip()
        if not cleaned:
            return False
        return any(cleaned == pref or cleaned.startswith(pref + ".") for pref in sut_prefixes)

    sut_attr_baselines: dict[str, dict[str, object]] = {}
    sut_class_baselines: dict[str, tuple[type, str, dict[str, object]]] = {}

    def _unwrap_callable_code(obj: object):
        if isinstance(obj, (staticmethod, classmethod)):
            obj = obj.__func__
        elif isinstance(obj, property):
            obj = obj.fget
        return getattr(obj, "__code__", None)

    def _is_sut_target_object(obj: object) -> str | None:
        if isinstance(obj, type):
            mod_name = getattr(obj, "__module__", "")
            if isinstance(mod_name, str) and _matches_sut(mod_name):
                mod_obj = sys.modules.get(mod_name)
                mod_file = getattr(mod_obj, "__file__", None) if mod_obj is not None else None
                if isinstance(mod_file, str) and _norm(mod_file) in target_files:
                    return f"{mod_name}.{obj.__qualname__}"
        else:
            mod_name = getattr(obj, "__name__", "")
            mod_file = getattr(obj, "__file__", None)
            if isinstance(mod_name, str) and isinstance(mod_file, str) and _norm(mod_file) in target_files:
                return mod_name
        return None

    def _audit_sut_modules() -> None:
        if not target_files or not sut_prefixes or phase_state["auditing"]:
            return
        phase_state["auditing"] = True
        try:
            for mod_name, mod_obj in list(sys.modules.items()):
                if not isinstance(mod_name, str) or not _matches_sut(mod_name):
                    continue
                mod_file_raw = getattr(mod_obj, "__file__", None)
                if not isinstance(mod_file_raw, str) or not mod_file_raw:
                    if isinstance(mod_obj, unittest.mock.NonCallableMock) or (
                        not hasattr(mod_obj, "__path__") and mod_name in sut_prefixes
                    ):
                        mock_overrides.append(f"sys.modules_override:{mod_name}")
                    continue
                mod_norm = _norm(mod_file_raw)
                if mod_norm not in target_files:
                    if mod_name in sut_prefixes and not mod_norm.endswith("/__init__.py"):
                        mock_overrides.append(f"sys.modules_override:{mod_name}")
                    continue
                cur_dict = getattr(mod_obj, "__dict__", None)
                if not isinstance(cur_dict, dict):
                    continue
                baseline = sut_attr_baselines.get(mod_name)
                if baseline is None:
                    baseline = {}
                    for k, v in cur_dict.items():
                        if k.startswith("__"):
                            continue
                        if isinstance(v, unittest.mock.NonCallableMock):
                            mock_overrides.append(f"runtime_sut_attr_override:{mod_name}.{k}")
                        else:
                            code_obj = _unwrap_callable_code(v)
                            if code_obj is not None and not code_obj.co_filename.startswith("<"):
                                if _norm(code_obj.co_filename) in test_files_set:
                                    mock_overrides.append(f"runtime_sut_attr_override:{mod_name}.{k}")
                        baseline[k] = v
                        if isinstance(v, type) and getattr(v, "__module__", None) == mod_name:
                            cls_key = f"{mod_name}.{v.__qualname__}"
                            cls_base: dict[str, object] = {}
                            for mk, mv in v.__dict__.items():
                                if (
                                    mk.startswith("__")
                                    and mk.endswith("__")
                                    and mk not in {"__call__", "__init__", "__new__", "__enter__", "__exit__"}
                                ):
                                    continue
                                if isinstance(mv, unittest.mock.NonCallableMock):
                                    mock_overrides.append(f"runtime_sut_class_attr_override:{cls_key}.{mk}")
                                else:
                                    m_code = _unwrap_callable_code(mv)
                                    if m_code is not None and not m_code.co_filename.startswith("<"):
                                        if _norm(m_code.co_filename) in test_files_set:
                                            mock_overrides.append(f"runtime_sut_class_attr_override:{cls_key}.{mk}")
                                cls_base[mk] = mv
                            sut_class_baselines[cls_key] = (v, mod_norm, cls_base)
                    sut_attr_baselines[mod_name] = baseline
                    continue
                for attr_name, orig_val in baseline.items():
                    cur_val = cur_dict.get(attr_name)
                    if cur_val is not orig_val:
                        if isinstance(cur_val, unittest.mock.NonCallableMock):
                            mock_overrides.append(f"runtime_sut_attr_override:{mod_name}.{attr_name}")
                        elif (
                            callable(orig_val)
                            or callable(cur_val)
                            or isinstance(orig_val, (staticmethod, classmethod, property))
                        ):
                            code_obj = _unwrap_callable_code(cur_val)
                            fn_file = (
                                _norm(code_obj.co_filename)
                                if code_obj and not code_obj.co_filename.startswith("<")
                                else ""
                            )
                            if fn_file != mod_norm:
                                mock_overrides.append(f"runtime_sut_attr_override:{mod_name}.{attr_name}")
            for cls_key, (cls_obj, mod_norm, cls_base) in list(sut_class_baselines.items()):
                cur_cls_dict = cls_obj.__dict__
                for meth_name, orig_m in cls_base.items():
                    cur_m = cur_cls_dict.get(meth_name)
                    if cur_m is not orig_m:
                        if isinstance(cur_m, unittest.mock.NonCallableMock):
                            mock_overrides.append(f"runtime_sut_class_attr_override:{cls_key}.{meth_name}")
                        elif (
                            callable(orig_m)
                            or callable(cur_m)
                            or isinstance(orig_m, (staticmethod, classmethod, property))
                            or isinstance(cur_m, (staticmethod, classmethod, property))
                        ):
                            m_code = _unwrap_callable_code(cur_m)
                            m_file = (
                                _norm(m_code.co_filename)
                                if m_code and not m_code.co_filename.startswith("<")
                                else ""
                            )
                            if m_file != mod_norm:
                                mock_overrides.append(f"runtime_sut_class_attr_override:{cls_key}.{meth_name}")
        finally:
            phase_state["auditing"] = False

    orig_builtin_setattr = builtins.setattr
    orig_builtin_delattr = builtins.delattr

    def _guarded_builtin_setattr(obj, name, value):
        sut_label = _is_sut_target_object(obj)
        if sut_label is not None and phase_state["in_test"]:
            mock_overrides.append(f"builtins.setattr:{sut_label}.{name}")
        return orig_builtin_setattr(obj, name, value)

    def _guarded_builtin_delattr(obj, name):
        sut_label = _is_sut_target_object(obj)
        if sut_label is not None and phase_state["in_test"]:
            mock_overrides.append(f"builtins.delattr:{sut_label}.{name}")
        return orig_builtin_delattr(obj, name)

    builtins.setattr = _guarded_builtin_setattr
    builtins.delattr = _guarded_builtin_delattr

    def _on_line(code, line_number):
        if code is sentinel_code:
            sentinel_state["line_fired"] = True
            return None
        fn = code.co_filename
        normed = norm_cache.get(fn)
        if normed is None:
            if fn.startswith("<"):
                normed = ""
            else:
                normed = _norm(fn)
            norm_cache[fn] = normed
        if normed in target_files:
            hits.add((normed, int(line_number), code.co_name, 1 if phase_state["in_test"] else 0))
        if phase_state["in_test"] and normed and (
            normed in test_files_set or (repo_root_norm and normed.startswith(repo_root_norm))
        ):
            _audit_sut_modules()
        return None

    def _on_start(code, offset):
        if code is sentinel_code:
            sentinel_state["start_fired"] = True
            return None
        if phase_state["in_test"]:
            fn = code.co_filename
            normed = norm_cache.get(fn)
            if normed is None:
                normed = "" if fn.startswith("<") else _norm(fn)
                norm_cache[fn] = normed
            if normed and (normed in test_files_set or (repo_root_norm and normed.startswith(repo_root_norm))):
                _audit_sut_modules()
        return None

    mask = ev.LINE | ev.PY_START
    mon.register_callback(tool_id, ev.LINE, _on_line)
    mon.register_callback(tool_id, ev.PY_START, _on_start)
    mon.set_events(tool_id, mask)

    # Guard sys.monitoring mutators against temporary mid-test pause-and-restore tampering.
    orig_set_events = mon.set_events
    orig_free_tool_id = mon.free_tool_id
    orig_register_callback = mon.register_callback

    def _guarded_set_events(tid, events):
        if tid == tool_id and not phase_state["teardown"] and (int(events) & mask) != mask:
            phase_state["tampered"] = True
        return orig_set_events(tid, events)

    def _guarded_free_tool_id(tid):
        if tid == tool_id and not phase_state["teardown"]:
            phase_state["tampered"] = True
        return orig_free_tool_id(tid)

    def _guarded_register_callback(tid, event, func):
        if tid == tool_id and not phase_state["teardown"]:
            phase_state["tampered"] = True
        return orig_register_callback(tid, event, func)

    try:
        mon.set_events = _guarded_set_events
        mon.free_tool_id = _guarded_free_tool_id
        mon.register_callback = _guarded_register_callback
    except Exception:
        pass

    # Runtime anti-self-mock hooks on unittest.mock.patch* and pytest MonkeyPatch.*.
    orig_patch = unittest.mock.patch
    orig_patch_object = unittest.mock.patch.object
    orig_patch_dict = unittest.mock.patch.dict
    orig_patch_multiple = unittest.mock.patch.multiple

    def _guarded_patch(target, *args, **kwargs):
        if isinstance(target, str) and _matches_sut(target):
            mock_overrides.append(f"unittest.mock.patch:{target}")
        return orig_patch(target, *args, **kwargs)

    def _guarded_patch_object(target, attribute, *args, **kwargs):
        mod_name = getattr(target, "__name__", None) or getattr(target, "__module__", "")
        full = f"{mod_name}.{attribute}" if mod_name else str(attribute)
        if _matches_sut(full) or (isinstance(mod_name, str) and _matches_sut(mod_name)):
            mock_overrides.append(f"unittest.mock.patch.object:{full}")
        return orig_patch_object(target, attribute, *args, **kwargs)

    def _guarded_patch_dict(in_dict, *args, **kwargs):
        if isinstance(in_dict, str) and _matches_sut(in_dict):
            mock_overrides.append(f"unittest.mock.patch.dict:{in_dict}")
        elif in_dict is sys.modules:
            values = args[0] if args else kwargs.get("values", {})
            if isinstance(values, dict):
                for key in values:
                    if isinstance(key, str) and _matches_sut(key):
                        mock_overrides.append(f"unittest.mock.patch.dict:sys.modules[{key}]")
            for key in kwargs:
                if key != "clear" and _matches_sut(key):
                    mock_overrides.append(f"unittest.mock.patch.dict:sys.modules[{key}]")
        return orig_patch_dict(in_dict, *args, **kwargs)

    def _guarded_patch_multiple(target, *args, **kwargs):
        if isinstance(target, str) and _matches_sut(target):
            mock_overrides.append(f"unittest.mock.patch.multiple:{target}")
        else:
            mod_name = getattr(target, "__name__", None) or getattr(target, "__module__", "")
            if isinstance(mod_name, str) and _matches_sut(mod_name):
                mock_overrides.append(f"unittest.mock.patch.multiple:{mod_name}")
        return orig_patch_multiple(target, *args, **kwargs)

    _guarded_patch.object = _guarded_patch_object
    _guarded_patch.dict = _guarded_patch_dict
    _guarded_patch.multiple = _guarded_patch_multiple
    _guarded_patch.stopall = orig_patch.stopall
    unittest.mock.patch = _guarded_patch

    import pytest
    from _pytest.monkeypatch import MonkeyPatch

    orig_setattr = MonkeyPatch.setattr
    orig_delattr = MonkeyPatch.delattr
    orig_setitem = MonkeyPatch.setitem

    def _guarded_mp_setattr(self, target, name, *args, **kwargs):
        if isinstance(target, str) and _matches_sut(target):
            mock_overrides.append(f"monkeypatch.setattr:{target}")
        else:
            mod_name = getattr(target, "__name__", None) or getattr(target, "__module__", "")
            full = f"{mod_name}.{name}" if (mod_name and isinstance(name, str)) else str(mod_name)
            if _matches_sut(full) or (isinstance(mod_name, str) and _matches_sut(mod_name)):
                mock_overrides.append(f"monkeypatch.setattr:{full}")
        return orig_setattr(self, target, name, *args, **kwargs)

    def _guarded_mp_delattr(self, target, name, *args, **kwargs):
        if isinstance(target, str) and _matches_sut(target):
            mock_overrides.append(f"monkeypatch.delattr:{target}")
        else:
            mod_name = getattr(target, "__name__", None) or getattr(target, "__module__", "")
            full = f"{mod_name}.{name}" if (mod_name and isinstance(name, str)) else str(mod_name)
            if _matches_sut(full) or (isinstance(mod_name, str) and _matches_sut(mod_name)):
                mock_overrides.append(f"monkeypatch.delattr:{full}")
        return orig_delattr(self, target, name, *args, **kwargs)

    def _guarded_mp_setitem(self, dic, name, value):
        if dic is sys.modules and isinstance(name, str) and _matches_sut(name):
            mock_overrides.append(f"monkeypatch.setitem:sys.modules[{name}]")
        return orig_setitem(self, dic, name, value)

    MonkeyPatch.setattr = _guarded_mp_setattr
    MonkeyPatch.delattr = _guarded_mp_delattr
    MonkeyPatch.setitem = _guarded_mp_setitem

    def _check_monitor_live() -> None:
        try:
            active_name = mon.get_tool(tool_id)
            active_events = mon.get_events(tool_id)
            sentinel_state["line_fired"] = False
            sentinel_state["start_fired"] = False
            _aese_teardown_sentinel()
            if (
                active_name != tool_name
                or (active_events & mask) != mask
                or not sentinel_state["line_fired"]
                or not sentinel_state["start_fired"]
            ):
                phase_state["tampered"] = True
        except Exception:
            phase_state["tampered"] = True

    class _AeseRuntimePlugin:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_setup(self, item):
            _audit_sut_modules()
            _check_monitor_live()
            prev_in_test = phase_state["in_test"]
            phase_state["in_test"] = True
            try:
                yield
            finally:
                phase_state["in_test"] = prev_in_test
                _audit_sut_modules()
                _check_monitor_live()

        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_call(self, item):
            _audit_sut_modules()
            _check_monitor_live()
            phase_state["in_test"] = True
            try:
                yield
            finally:
                phase_state["in_test"] = False
                _audit_sut_modules()
                _check_monitor_live()

    rc = 1
    try:
        rc = int(pytest.main(pytest_args, plugins=[_AeseRuntimePlugin()]))
    finally:
        phase_state["teardown"] = True
        builtins.setattr = orig_builtin_setattr
        builtins.delattr = orig_builtin_delattr
        try:
            mon.set_events = orig_set_events
            mon.free_tool_id = orig_free_tool_id
            mon.register_callback = orig_register_callback
        except Exception:
            pass
        tool_intact = False
        sentinel_ok = False
        try:
            _audit_sut_modules()
            active_name = mon.get_tool(tool_id)
            active_events = mon.get_events(tool_id)
            sentinel_state["line_fired"] = False
            sentinel_state["start_fired"] = False
            _aese_teardown_sentinel()
            prev_line_cb = orig_register_callback(tool_id, ev.LINE, None)
            prev_start_cb = orig_register_callback(tool_id, ev.PY_START, None)
            sentinel_ok = sentinel_state["line_fired"] and sentinel_state["start_fired"]
            tool_intact = (
                not phase_state["tampered"]
                and active_name == tool_name
                and (active_events & mask) == mask
                and prev_line_cb is _on_line
                and prev_start_cb is _on_start
            )
        except Exception:
            tool_intact = False
            sentinel_ok = False

        try:
            for item_file, item_line, item_fn, in_test in sorted(hits):
                _write_frame(f"HIT\t{nonce}\t{item_file}\t{item_line}\t{item_fn}\t{in_test}")
            for mock_hit in sorted(set(mock_overrides)):
                _write_frame(f"MOCK\t{nonce}\t{mock_hit}")
            _write_frame(
                f"END\t{nonce}\t{1 if sentinel_ok else 0}\t{1 if tool_intact else 0}\t{len(hits)}"
            )
        finally:
            try:
                orig_set_events(tool_id, 0)
                orig_free_tool_id(tool_id)
            except Exception:
                pass
            os.close(pipe_fd)
    return rc

raise SystemExit(_aese_bootstrap_main())
"""


def _drain_stream_bounded(stream: Any, out: bytearray, limit: int) -> None:
    try:
        while True:
            chunk = stream.read(32_768)
            if not chunk:
                return
            remaining = limit - len(out)
            if remaining > 0:
                out.extend(chunk[:remaining])
    except OSError, ValueError:
        return
    finally:
        with contextlib.suppress(OSError, ValueError):
            stream.close()


def _spawn_windows_with_extra_pipe(
    executable: str,
    argv: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    win_job: _WindowsVerificationJob,
) -> tuple[Any, Any]:
    """Spawn a Windows child in a Job Object with an inherited write-only telemetry pipe."""

    if sys.platform != "win32":
        raise OSError("_spawn_windows_with_extra_pipe is only supported on Windows")

    import ctypes
    import msvcrt
    from ctypes import wintypes
    from .execution import _WindowsConfinedProcess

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
    h_cov_read = wintypes.HANDLE(0)
    h_cov_write = wintypes.HANDLE(0)
    h_stdin_child = wintypes.HANDLE(0)
    h_process = wintypes.HANDLE(0)
    attr_list_initialized = False
    attr_buf: Any = None
    succeeded = False

    def _safe_close(handle: wintypes.HANDLE) -> None:
        if handle.value and handle.value != invalid_handle_value:
            kernel32.CloseHandle(handle)

    try:
        for h_r, h_w in ((h_stdout_read, h_stdout_write), (h_stderr_read, h_stderr_write), (h_cov_read, h_cov_write)):
            if not kernel32.CreatePipe(ctypes.byref(h_r), ctypes.byref(h_w), ctypes.byref(sa_no_inherit), 0):
                raise ctypes.WinError(ctypes.get_last_error())
            if not kernel32.SetHandleInformation(h_w, handle_flag_inherit, handle_flag_inherit):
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
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        if not kernel32.InitializeProcThreadAttributeList(attr_buf, attr_count, 0, ctypes.byref(attr_size)):
            raise ctypes.WinError(ctypes.get_last_error())
        attr_list_initialized = True

        handle_array = (wintypes.HANDLE * 4)(h_stdin_child, h_stdout_write, h_stderr_write, h_cov_write)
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

        env_with_handle = dict(environment)
        env_with_handle["AEGIS_SUT_PIPE_HANDLE"] = str(int(cast(int, h_cov_write.value)))
        dedup_env: dict[str, tuple[str, str]] = {}
        for k, v in env_with_handle.items():
            dedup_env[k.upper()] = (k, v)
        env_text = "".join(f"{k}={v}\0" for _, (k, v) in sorted(dedup_env.items())) + "\0"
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
        cov_fd = msvcrt.open_osfhandle(int(cast(int, h_cov_read.value)), os.O_RDONLY)
        h_cov_read = wintypes.HANDLE(0)
        proc = _WindowsConfinedProcess(
            pid=int(pi.dwProcessId),
            process_handle=int(cast(int, h_process.value)),
            stdout=os.fdopen(stdout_fd, "rb", buffering=0),
            stderr=os.fdopen(stderr_fd, "rb", buffering=0),
            cmd=full_cmd,
        )
        cov_stream = os.fdopen(cov_fd, "rb", buffering=0)
        succeeded = True
        return proc, cov_stream
    finally:
        if attr_list_initialized and attr_buf is not None:
            kernel32.DeleteProcThreadAttributeList(attr_buf)
        _safe_close(h_stdin_child)
        _safe_close(h_stdout_write)
        _safe_close(h_stderr_write)
        _safe_close(h_cov_write)
        if not succeeded:
            _safe_close(h_stdout_read)
            _safe_close(h_stderr_read)
            _safe_close(h_cov_read)
            if h_process.value and h_process.value != invalid_handle_value:
                kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
                kernel32.TerminateProcess.restype = wintypes.BOOL
                kernel32.TerminateProcess(h_process, 1)
                _safe_close(h_process)


def run_python_sut_coverage(
    repo_root: Path | str,
    changed_sut_lines: Mapping[str, Sequence[int]],
    test_targets: Sequence[str],
    *,
    python_executable: str = sys.executable,
    timeout_seconds: float = 60.0,
) -> SutCoverageResult:
    """Run pytest under parent-injected Python 3.14 ``sys.monitoring`` streaming over a write-only pipe FD."""

    root = Path(repo_root).expanduser().resolve()
    if not test_targets:
        return SutCoverageResult(
            passed=False,
            observer_boundary="SAME_PROCESS_PIPE_MONITOR",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=sum(len(v) for v in changed_sut_lines.values()),
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("ZERO_TESTS",),
            detail="no test targets were supplied",
        )

    try:
        safe_targets = _validate_and_normalize_test_targets(root, test_targets)
    except ValueError as exc:
        return SutCoverageResult(
            passed=False,
            observer_boundary="SAME_PROCESS_PIPE_MONITOR",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=sum(len(v) for v in changed_sut_lines.values()),
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("INVALID_TEST_TARGET",),
            detail=str(exc),
        )

    norm_to_rel: dict[str, str] = {}
    target_line_sets: dict[str, set[int]] = {}
    for rel_path, lines in changed_sut_lines.items():
        clean_rel = rel_path.replace("\\", "/").strip()
        abs_norm = _normalize_fs_path(root / clean_rel)
        norm_to_rel[abs_norm] = clean_rel
        target_line_sets[clean_rel] = {int(ln) for ln in lines if int(ln) > 0}

    class_scopes = _collect_python_class_scopes(root, tuple(target_line_sets.keys()))
    sut_prefixes = sorted(_sut_module_prefixes(changed_sut_lines.keys()))
    nonce = secrets.token_hex(32)

    dummy_cmd = LocalVerificationCommand(
        command_id="aese-sut-cov",
        adapter="python-pytest",
        framework="pytest",
        executable=python_executable,
        argv=("-m", "pytest", "--", *safe_targets),
        working_directory=str(root),
        timeout_seconds=timeout_seconds,
        source_revision="LIVE",
    )
    plugin_args = _pytest_plugin_allowlist_args(dummy_cmd)
    env = _verification_environment(dummy_cmd, is_pytest=True)

    # Static AST defense-in-depth self-mock check on executed Python test files.
    static_mock_hits: list[str] = []
    test_file_norms: set[str] = set()
    for target in safe_targets:
        target_file_str = target.split("::", 1)[0]
        candidate = (root / target_file_str).resolve(strict=False)
        test_file_norms.add(_normalize_fs_path(candidate))
        if changed_sut_lines and candidate.is_file() and candidate.suffix.casefold() == ".py":
            try:
                src = candidate.read_text(encoding="utf-8", errors="replace")
                hazards = _analyze_python_ast_hazards_detailed(src, observed_sut_paths=tuple(changed_sut_lines.keys()))
                if hazards.has_sut_self_mock:
                    static_mock_hits.append(f"ast_self_mock:{target_file_str}")
            except OSError:
                pass

    with managed_scratch_dir("evaluator", prefix="aese-sut-cov-", retain_on_failure=False) as report_dir:
        junit_path = report_dir / "junit.xml"
        cache_dir = report_dir / "pytest_cache"
        pytest_args = [
            *plugin_args,
            "-o",
            "addopts=",
            "-o",
            "xfail_strict=true",
            "-o",
            f"cache_dir={cache_dir}",
            "-o",
            "junit_family=xunit2",
            f"--junitxml={junit_path}",
            "--",
            *safe_targets,
        ]
        cfg_json = json.dumps(
            {
                "target_files": sorted(norm_to_rel.keys()),
                "sut_prefixes": sut_prefixes,
                "repo_root": str(root),
                "test_files": sorted(test_file_norms),
                "pytest_args": pytest_args,
            },
            separators=(",", ":"),
        )
        env["AEGIS_SUT_NONCE"] = nonce
        env["AEGIS_SUT_CONFIG_JSON"] = cfg_json

        argv = ("-c", _PY_MONITOR_BOOTSTRAP)
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        cov_buf = bytearray()
        exit_code: int | None = None
        timed_out = False

        if os.name == "nt":
            win_job = _WindowsVerificationJob()
            proc = None
            cov_stream = None
            cov_thread_started = False
            try:
                proc, cov_stream = _spawn_windows_with_extra_pipe(
                    python_executable,
                    argv,
                    cwd=root,
                    environment=env,
                    win_job=win_job,
                )
                t_out = threading.Thread(
                    target=_drain_stream_bounded, args=(proc.stdout, stdout_buf, _MAX_PIPE_BYTES), daemon=True
                )
                t_err = threading.Thread(
                    target=_drain_stream_bounded, args=(proc.stderr, stderr_buf, _MAX_PIPE_BYTES), daemon=True
                )
                t_cov = threading.Thread(
                    target=_drain_stream_bounded, args=(cov_stream, cov_buf, _MAX_PIPE_BYTES), daemon=True
                )
                t_out.start()
                t_err.start()
                t_cov.start()
                cov_thread_started = True
                try:
                    exit_code = int(proc.wait(timeout=timeout_seconds))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    proc.kill()
                    win_job.close()
                    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                        proc.wait(timeout=2.0)
                t_out.join(timeout=3.0)
                t_err.join(timeout=3.0)
                t_cov.join(timeout=3.0)
            finally:
                if cov_stream is not None and not cov_thread_started:
                    with contextlib.suppress(OSError, ValueError):
                        cov_stream.close()
                if proc is not None:
                    proc.close()
                win_job.close()
        else:
            r_fd, w_fd = os.pipe()
            proc_posix = None
            try:
                os.set_inheritable(w_fd, True)
                env["AEGIS_SUT_PIPE_FD"] = str(w_fd)
                proc_posix = subprocess.Popen(
                    [python_executable, *argv],
                    cwd=str(root),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    pass_fds=(w_fd,),
                    start_new_session=True,
                )
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(r_fd)
                with contextlib.suppress(OSError):
                    os.close(w_fd)
                raise
            os.close(w_fd)
            cov_stream_posix = os.fdopen(r_fd, "rb", buffering=0)
            t_out = threading.Thread(
                target=_drain_stream_bounded, args=(proc_posix.stdout, stdout_buf, _MAX_PIPE_BYTES), daemon=True
            )
            t_err = threading.Thread(
                target=_drain_stream_bounded, args=(proc_posix.stderr, stderr_buf, _MAX_PIPE_BYTES), daemon=True
            )
            t_cov = threading.Thread(
                target=_drain_stream_bounded, args=(cov_stream_posix, cov_buf, _MAX_PIPE_BYTES), daemon=True
            )
            t_out.start()
            t_err.start()
            t_cov.start()
            try:
                exit_code = int(proc_posix.wait(timeout=timeout_seconds))
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_child(proc_posix)
            t_out.join(timeout=3.0)
            t_err.join(timeout=3.0)
            t_cov.join(timeout=3.0)

        junit_xml_text: str | None = None
        tests_discovered = 0
        tests_passed = 0
        tests_failed = 0
        tests_skipped = 0
        junit_error: str | None = None
        if junit_path.is_file():
            try:
                junit_xml_text = junit_path.read_text(encoding="utf-8")
                inv = parse_junit_xml_inventory(junit_xml_text)
                tests_discovered = inv.total
                tests_passed = inv.passed
                tests_failed = inv.failed + inv.errors
                tests_skipped = inv.skipped + inv.xfailed
            except (OSError, ValueError) as exc:
                junit_error = str(exc)

    # Parse pipe-bound coverage frames with strict nonce validation.
    hits: list[SutLineHit] = []
    # Distinguish active test/callable execution from import-time `<module>` lines so
    # an import-only toy test (`import pkg.sut; def test_noop(): assert 1 == 1`) fails closed.
    executable_hits: list[SutLineHit] = []
    runtime_mocks: list[str] = []
    end_seen = False
    sentinel_fired = False
    monitor_intact = False
    nonce_tampered = False

    for raw_line in cov_buf.decode("utf-8", errors="replace").splitlines():
        if not raw_line.strip():
            continue
        parts = raw_line.split("\t")
        if len(parts) < 2 or parts[1] != nonce:
            nonce_tampered = True
            continue
        tag = parts[0]
        if tag == "HIT" and len(parts) in {5, 6}:
            norm_file = parts[2]
            rel = norm_to_rel.get(norm_file)
            if rel is not None:
                try:
                    ln = int(parts[3], 10)
                    in_test = int(parts[5], 10) == 1 if len(parts) == 6 else True
                except ValueError:
                    nonce_tampered = True
                    continue
                func_name = parts[4]
                hit_obj = SutLineHit(file=rel, line=ln, func_name=func_name)
                hits.append(hit_obj)
                # Exclude collection/import-time execution (`in_test == False`), module-level `<module>`
                # lines, and class-definition body/header execution even when triggered inside a test.
                cls_body_only, cls_scope_frames = class_scopes.get(rel, (set(), {}))
                if (
                    in_test
                    and func_name != "<module>"
                    and ln not in cls_body_only
                    and ln not in cls_scope_frames.get(func_name, ())
                ):
                    executable_hits.append(hit_obj)
        elif tag == "MOCK" and len(parts) == 3:
            runtime_mocks.append(parts[2])
        elif tag == "END" and len(parts) == 5:
            end_seen = True
            sentinel_fired = parts[2] == "1"
            monitor_intact = parts[3] == "1"
        else:
            nonce_tampered = True

    all_mock_overrides = tuple(sorted(set((*runtime_mocks, *static_mock_hits))))

    # Compute executed changed-SUT lines intersection using real callable execution only,
    # requiring EVERY changed SUT file to have executed lines.
    executed_by_file: dict[str, set[int]] = {}
    for hit in executable_hits:
        executed_by_file.setdefault(hit.file, set()).add(hit.line)

    changed_total = 0
    changed_hit = 0
    uncovered_sut_files: list[str] = []
    for rel_file, expected_lines in target_line_sets.items():
        hit_lines = executed_by_file.get(rel_file, set())
        if expected_lines:
            changed_total += len(expected_lines)
            file_hits = len(expected_lines & hit_lines)
            changed_hit += file_hits
            if file_hits == 0:
                uncovered_sut_files.append(rel_file)
        else:
            changed_total += 1
            if hit_lines:
                changed_hit += 1
            else:
                uncovered_sut_files.append(rel_file)

    error_codes: list[str] = []
    details: list[str] = []
    if timed_out:
        error_codes.append("TIMEOUT")
        details.append("pytest coverage run timed out")
    if not end_seen or nonce_tampered or not sentinel_fired or not monitor_intact:
        error_codes.append("COVERAGE_MONITOR_TAMPERED")
        details.append(
            f"monitor integrity check failed (end={end_seen}, sentinel={sentinel_fired}, intact={monitor_intact}, nonce_tampered={nonce_tampered})"
        )
    if all_mock_overrides:
        error_codes.append("MOCK_OVERRIDES_SUT")
        details.append(f"mock/monkeypatch overrode changed SUT: {', '.join(all_mock_overrides)}")
    if junit_error is not None:
        error_codes.append("MALFORMED_RESULT")
        details.append(f"JUnit parse failed: {junit_error}")
    elif tests_discovered == 0:
        error_codes.append("ZERO_TESTS")
        details.append("zero tests discovered/executed")
    if tests_skipped > 0:
        error_codes.append("SKIP_DISALLOWED")
        details.append(f"{tests_skipped} skipped/xfailed tests disallowed")
    if tests_failed > 0 or (exit_code is not None and exit_code != 0):
        error_codes.append("TEST_FAILURE")
        details.append(f"pytest failed (exit_code={exit_code}, failed={tests_failed})")
    if changed_sut_lines and (changed_hit == 0 or uncovered_sut_files):
        error_codes.append("SUT_NOT_EXECUTED")
        if uncovered_sut_files:
            details.append(f"0 changed SUT lines were executed in: {', '.join(uncovered_sut_files)}")
        else:
            details.append("0 changed SUT lines were executed by the test run")

    passed = not error_codes
    return SutCoverageResult(
        passed=passed,
        observer_boundary="SAME_PROCESS_PIPE_MONITOR",
        exit_code=exit_code,
        executed_sut_lines=tuple(hits),
        changed_sut_lines_hit=changed_hit,
        changed_sut_lines_total=changed_total,
        monitor_intact=monitor_intact and end_seen and not nonce_tampered,
        sentinel_fired=sentinel_fired,
        mock_overrides=all_mock_overrides,
        tests_discovered=tests_discovered,
        tests_passed=tests_passed,
        tests_failed=tests_failed,
        tests_skipped=tests_skipped,
        error_codes=tuple(dict.fromkeys(error_codes)),
        detail="; ".join(details) if details else f"executed {changed_hit}/{changed_total} changed SUT lines",
        junit_xml=junit_xml_text,
    )


def _has_llvm_tools_in_sysroot(rustc_bin: str | None) -> bool:
    """Return True only if ``llvm-profdata`` and ``llvm-cov`` are locally installed (zero network)."""

    env_cov = os.environ.get("LLVM_COV", "").strip()
    env_prof = os.environ.get("LLVM_PROFDATA", "").strip()
    if env_cov and env_prof and Path(env_cov).is_file() and Path(env_prof).is_file():
        return True
    if not rustc_bin:
        return False
    try:
        proc = subprocess.run(
            (rustc_bin, "--print", "sysroot"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return False
    if proc.returncode != 0:
        return False
    sysroot = Path(proc.stdout.strip())
    rustlib = sysroot / "lib" / "rustlib"
    if not rustlib.is_dir():
        return False
    prof_name = "llvm-profdata.exe" if os.name == "nt" else "llvm-profdata"
    cov_name = "llvm-cov.exe" if os.name == "nt" else "llvm-cov"
    has_prof = any(rustlib.rglob(prof_name))
    has_cov = any(rustlib.rglob(cov_name))
    return has_prof and has_cov


def parse_llvm_cov_json_hits(
    payload: Mapping[str, Any],
    repo_root: Path | str,
    changed_sut_lines: Mapping[str, Sequence[int]],
) -> tuple[tuple[SutLineHit, ...], int]:
    """Expand ``llvm-cov export --json`` segment spans into executed SUT line hits."""

    root = Path(repo_root).expanduser().resolve()
    norm_to_rel = {_normalize_fs_path(root / rel): rel.replace("\\", "/") for rel in changed_sut_lines}
    target_line_sets = {
        rel.replace("\\", "/"): {int(ln) for ln in lines if int(ln) > 0} for rel, lines in changed_sut_lines.items()
    }
    hits: list[SutLineHit] = []
    hit_by_file: dict[str, set[int]] = {}
    for entry in cast(list[dict[str, Any]], payload.get("data", [])):
        for file_rec in cast(list[dict[str, Any]], entry.get("files", [])):
            fname = _normalize_fs_path(str(file_rec.get("filename", "")))
            rel = norm_to_rel.get(fname)
            if rel is None:
                continue
            segments = cast(list[list[Any]], file_rec.get("segments", []))
            seen_lines = hit_by_file.setdefault(rel, set())
            for idx, seg in enumerate(segments):
                if len(seg) < 4:
                    continue
                is_gap = len(seg) >= 6 and bool(seg[5])
                if not bool(seg[3]) or int(seg[2]) <= 0 or is_gap:
                    continue
                start_line = int(seg[0])
                if idx + 1 < len(segments) and len(segments[idx + 1]) >= 2:
                    next_line = int(segments[idx + 1][0])
                    next_col = int(segments[idx + 1][1])
                    end_line = next_line - 1 if next_col <= 1 and next_line > start_line else next_line
                else:
                    end_line = start_line
                if end_line < start_line:
                    end_line = start_line
                for ln in range(start_line, end_line + 1):
                    if ln > 0 and ln not in seen_lines:
                        seen_lines.add(ln)
                        hits.append(SutLineHit(file=rel, line=ln, func_name="<rust>"))

    changed_hit = 0
    for rel, expected in target_line_sets.items():
        observed = hit_by_file.get(rel, set())
        if expected:
            changed_hit += len(expected & observed)
        elif observed:
            changed_hit += 1
    return tuple(hits), changed_hit


def collect_rust_sut_coverage(
    repo_root: Path | str,
    changed_sut_lines: Mapping[str, Sequence[int]],
    *,
    cargo_args: Sequence[str] = (),
    timeout_seconds: float = 300.0,
    cargo_llvm_cov_bin: str | None = None,
) -> SutCoverageResult:
    """Collect executed Rust SUT line coverage via ``cargo-llvm-cov``, failing closed if absent."""

    root = Path(repo_root).expanduser().resolve()
    resolved_cov = cargo_llvm_cov_bin if cargo_llvm_cov_bin is not None else shutil.which("cargo-llvm-cov")
    cargo_bin = _resolve_cargo_executable(cwd=root) or shutil.which("cargo")
    rustc_bin = _resolve_rustup_tool("rustc", cwd=root) or shutil.which("rustc")
    total_changed = sum(len(v) if v else 1 for v in changed_sut_lines.values())
    if not resolved_cov or not Path(resolved_cov).exists() or not cargo_bin:
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("CAPABILITY_MISSING:cargo-llvm-cov",),
            detail="cargo-llvm-cov is not installed or unavailable on PATH; failing closed",
        )
    if cargo_llvm_cov_bin is None and not _has_llvm_tools_in_sysroot(rustc_bin):
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("CAPABILITY_MISSING:cargo-llvm-cov",),
            detail=(
                "Rust llvm-tools-preview (llvm-profdata/llvm-cov) is not installed in the active "
                "toolchain sysroot; failing closed offline without triggering rustup downloads"
            ),
        )

    cmd = (
        [resolved_cov, "llvm-cov", "--json", *cargo_args]
        if cargo_llvm_cov_bin is not None
        else [cargo_bin, "llvm-cov", "--json", *cargo_args]
    )
    clean_env = {k: v for k, v in os.environ.items() if not _is_denied_verification_env_key(k, is_pytest=False)}
    if rustc_bin:
        clean_env["RUSTC"] = rustc_bin
    if detect_cargo_runner_override(cmd, cwd=root, environment=clean_env):
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("CARGO_RUNNER_HIJACK_DETECTED",),
            detail="Cargo runner override detected before launching cargo-llvm-cov",
        )

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("TIMEOUT",),
            detail="cargo-llvm-cov timed out",
        )
    except OSError as exc:
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=None,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("CAPABILITY_MISSING:cargo-llvm-cov",),
            detail=f"failed to execute cargo-llvm-cov: {exc}",
        )

    if proc.returncode != 0:
        err_out = proc.stderr.strip()
        is_missing_llvm = "llvm-tools" in err_out.casefold() or "llvm-profdata" in err_out.casefold()
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=proc.returncode,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("CAPABILITY_MISSING:cargo-llvm-cov",) if is_missing_llvm else ("TEST_FAILURE",),
            detail=f"cargo llvm-cov exited with code {proc.returncode}: {err_out[:256]}",
        )

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return SutCoverageResult(
            passed=False,
            observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
            exit_code=proc.returncode,
            executed_sut_lines=(),
            changed_sut_lines_hit=0,
            changed_sut_lines_total=total_changed,
            monitor_intact=False,
            sentinel_fired=False,
            mock_overrides=(),
            tests_discovered=0,
            tests_passed=0,
            tests_failed=0,
            tests_skipped=0,
            error_codes=("MALFORMED_RESULT",),
            detail=f"cargo llvm-cov produced invalid JSON: {exc}",
        )

    hits, changed_hit = parse_llvm_cov_json_hits(payload, root, changed_sut_lines)

    # Parse actual Cargo libtest summary from stderr; fail closed if stderr summary is malformed or absent.
    tests_discovered = 0
    tests_passed = 0
    tests_failed = 0
    tests_skipped = 0
    tests_filtered = 0
    cargo_summary_parsed = False
    cargo_summary_error: str | None = None
    if proc.stderr.strip():
        try:
            inv = parse_cargo_summary_inventory(proc.stderr)
            tests_discovered = inv.total
            tests_passed = inv.passed
            tests_failed = inv.failed
            tests_skipped = inv.skipped
            tests_filtered = inv.filtered
            cargo_summary_parsed = True
        except ValueError as exc:
            cargo_summary_parsed = False
            cargo_summary_error = str(exc)

    err_list: list[str] = []
    if cargo_summary_parsed:
        if tests_discovered == 0:
            err_list.append("ZERO_TESTS")
        if tests_skipped > 0 or tests_filtered > 0:
            err_list.append("SKIP_DISALLOWED")
        if tests_failed > 0:
            err_list.append("TEST_FAILURE")
    elif cargo_summary_error is not None:
        err_list.append("MALFORMED_RESULT")
    else:
        err_list.append("MALFORMED_RESULT" if hits else "ZERO_TESTS")
    if changed_sut_lines and changed_hit == 0:
        err_list.append("SUT_NOT_EXECUTED")

    error_codes = tuple(dict.fromkeys(err_list))
    return SutCoverageResult(
        passed=not error_codes,
        observer_boundary="EXTERNAL_TOOL_CARGO_LLVM_COV",
        exit_code=proc.returncode,
        executed_sut_lines=hits,
        changed_sut_lines_hit=changed_hit,
        changed_sut_lines_total=total_changed,
        monitor_intact=True,
        sentinel_fired=True,
        mock_overrides=(),
        tests_discovered=tests_discovered,
        tests_passed=tests_passed,
        tests_failed=tests_failed,
        tests_skipped=tests_skipped + tests_filtered,
        error_codes=error_codes,
        detail=f"cargo-llvm-cov hit {changed_hit}/{total_changed} changed Rust SUT lines",
    )


# ── Python & Rust Delta-Scoped AST Mutation Generators ──────────────────────


def generate_python_delta_mutants(
    rel_path: str,
    source: str,
    changed_lines: Sequence[int] | None = None,
    *,
    max_mutants: int = 12,
    allow_inline_equivalent_markers: bool = True,
    reviewed_equivalent_lines: Sequence[int] | None = None,
) -> tuple[tuple[DeltaMutant, ...], tuple[str, ...]]:
    """Generate bounded AST mutations (up to 15) strictly inside changed Python lines."""

    limit = max(1, min(15, int(max_mutants)))
    tree = ast.parse(source, filename=rel_path)
    raw_lines = source.splitlines()
    target_lines = (
        {int(ln) for ln in changed_lines if 1 <= int(ln) <= len(raw_lines)}
        if changed_lines
        else set(range(1, len(raw_lines) + 1))
    )

    reviewed_set = {int(ln) for ln in (reviewed_equivalent_lines or ()) if int(ln) > 0}
    equivalent_markers: list[str] = []
    skipped_eq_lines: set[int] = set()
    for ln in sorted(target_lines):
        if ln in reviewed_set or (
            allow_inline_equivalent_markers and _has_reviewed_equivalent_marker(raw_lines[ln - 1])
        ):
            skipped_eq_lines.add(ln)
            equivalent_markers.append(f"{rel_path}:{ln}")

    # Collect deterministic AST mutation descriptors: (node_index, line, operator_name, mutator_fn)
    all_nodes = list(ast.walk(tree))
    candidates: list[tuple[int, int, str]] = []
    for idx, node in enumerate(all_nodes):
        lineno = getattr(node, "lineno", None)
        if not isinstance(lineno, int) or lineno not in target_lines or lineno in skipped_eq_lines:
            continue
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(
                op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Is, ast.IsNot)
            ):
                candidates.append((idx, lineno, f"CMP_{type(op).__name__}"))
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            candidates.append((idx, lineno, f"BOOLOP_{type(node.op).__name__}"))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv)):
            candidates.append((idx, lineno, f"BINOP_{type(node.op).__name__}"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            candidates.append((idx, lineno, f"BOOL_{node.value}"))
        elif (
            isinstance(node, ast.Return)
            and node.value is not None
            and not (isinstance(node.value, ast.Constant) and node.value.value is None)
        ):
            candidates.append((idx, lineno, "RETURN_NONE"))
        elif isinstance(node, ast.If):
            candidates.append((idx, lineno, "NEGATE_IF"))

    mutants: list[DeltaMutant] = []
    seen_sources: set[str] = set()
    for target_idx, lineno, op_name in candidates:
        if len(mutants) >= limit:
            break
        cloned = copy.deepcopy(tree)
        cloned_nodes = list(ast.walk(cloned))
        target = cloned_nodes[target_idx]

        if isinstance(target, ast.Compare) and len(target.ops) == 1:
            op = target.ops[0]
            swap_cmp: dict[type[ast.cmpop], ast.cmpop] = {
                ast.Eq: ast.NotEq(),
                ast.NotEq: ast.Eq(),
                ast.Lt: ast.LtE(),
                ast.LtE: ast.Lt(),
                ast.Gt: ast.GtE(),
                ast.GtE: ast.Gt(),
                ast.In: ast.NotIn(),
                ast.NotIn: ast.In(),
                ast.Is: ast.IsNot(),
                ast.IsNot: ast.Is(),
            }
            replacement_cmp = swap_cmp.get(type(op))
            if replacement_cmp is None:
                continue
            target.ops[0] = replacement_cmp
        elif isinstance(target, ast.BoolOp):
            target.op = ast.Or() if isinstance(target.op, ast.And) else ast.And()
        elif isinstance(target, ast.BinOp):
            swap_bin: dict[type[ast.operator], ast.operator] = {
                ast.Add: ast.Sub(),
                ast.Sub: ast.Add(),
                ast.Mult: ast.FloorDiv(),
                ast.FloorDiv: ast.Mult(),
            }
            replacement_bin = swap_bin.get(type(target.op))
            if replacement_bin is None:
                continue
            target.op = replacement_bin
        elif isinstance(target, ast.Constant) and isinstance(target.value, bool):
            target.value = not target.value
        elif isinstance(target, ast.Return):
            target.value = ast.Constant(value=None)
        elif isinstance(target, ast.If):
            target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
        else:
            continue

        ast.fix_missing_locations(cloned)
        try:
            mutated_source = ast.unparse(cloned) + "\n"
            ast.parse(mutated_source, filename=rel_path)
        except Exception:
            continue
        if mutated_source == source or mutated_source in seen_sources:
            continue
        seen_sources.add(mutated_source)
        mutants.append(
            DeltaMutant(
                mutant_id=f"py-mut-{len(mutants) + 1}-{lineno}-{op_name}",
                language="python",
                file=rel_path,
                line=lineno,
                operator=op_name,
                mutated_source=mutated_source,
                unified_diff=_unified_diff(rel_path, source, mutated_source),
            )
        )

    return tuple(mutants), tuple(equivalent_markers)


def _rust_mutants_python_fallback(
    rel_path: str,
    source: str,
    changed_lines: Sequence[int] | None,
    max_mutants: int,
    *,
    allow_inline_equivalent_markers: bool = True,
    reviewed_equivalent_lines: Sequence[int] | None = None,
) -> tuple[tuple[DeltaMutant, ...], tuple[str, ...]]:
    limit = max(1, min(15, int(max_mutants)))
    raw_lines = source.splitlines()
    target_lines = (
        sorted({int(ln) for ln in changed_lines if 1 <= int(ln) <= len(raw_lines)})
        if changed_lines
        else list(range(1, len(raw_lines) + 1))
    )
    reviewed_set = {int(ln) for ln in (reviewed_equivalent_lines or ()) if int(ln) > 0}
    operators: tuple[tuple[str, str, str], ...] = (
        ("EQ_TO_NE", "==", "!="),
        ("NE_TO_EQ", "!=", "=="),
        ("LE_TO_LT", "<=", "<"),
        ("GE_TO_GT", ">=", ">"),
        ("LT_TO_LE", " < ", " <= "),
        ("GT_TO_GE", " > ", " >= "),
        ("AND_TO_OR", "&&", "||"),
        ("OR_TO_AND", "||", "&&"),
        ("ADD_TO_SUB", " + ", " - "),
        ("SUB_TO_ADD", " - ", " + "),
        ("TRUE_TO_FALSE", "true", "false"),
        ("FALSE_TO_TRUE", "false", "true"),
    )
    mutants: list[DeltaMutant] = []
    eq_markers: list[str] = []
    seen: set[str] = set()

    for lineno in target_lines:
        if len(mutants) >= limit:
            break
        orig = raw_lines[lineno - 1]
        if lineno in reviewed_set or (allow_inline_equivalent_markers and _has_reviewed_equivalent_marker(orig)):
            eq_markers.append(f"{rel_path}:{lineno}")
            continue
        code_part = orig.split("//", 1)[0]
        stripped = code_part.strip()
        if not stripped or stripped.startswith(("use ", "#[", "pub mod ", "mod ")):
            continue
        for op_name, src_tok, dst_tok in operators:
            if len(mutants) >= limit:
                break
            if src_tok in {"true", "false"}:
                m = re.search(rf"\b{src_tok}\b", code_part)
                if m is None:
                    continue
                col = m.start()
            else:
                col = code_part.find(src_tok)
                if col < 0:
                    continue
            mutated_line = orig[:col] + dst_tok + orig[col + len(src_tok) :]
            updated = list(raw_lines)
            updated[lineno - 1] = mutated_line
            mutated_src = "\n".join(updated) + ("\n" if source.endswith("\n") else "")
            if mutated_src in seen or mutated_src == source:
                continue
            seen.add(mutated_src)
            mutants.append(
                DeltaMutant(
                    mutant_id=f"rust-mut-{lineno}-{op_name}",
                    language="rust",
                    file=rel_path,
                    line=lineno,
                    operator=op_name,
                    mutated_source=mutated_src,
                    unified_diff=_unified_diff(rel_path, source, mutated_src),
                )
            )
    return tuple(mutants), tuple(eq_markers)


def generate_rust_delta_mutants(
    rel_path: str,
    source: str,
    changed_lines: Sequence[int] | None = None,
    *,
    max_mutants: int = 12,
    allow_inline_equivalent_markers: bool = True,
    reviewed_equivalent_lines: Sequence[int] | None = None,
) -> tuple[tuple[DeltaMutant, ...], tuple[str, ...], str]:
    """Generate bounded Rust delta mutants preferring native ``syn 2.0`` PyO3 FFI with deterministic fallback."""

    limit = max(1, min(15, int(max_mutants)))
    reviewed_set = {int(ln) for ln in (reviewed_equivalent_lines or ()) if int(ln) > 0}
    lines_arg = [int(ln) for ln in (changed_lines or ()) if int(ln) > 0 and int(ln) not in reviewed_set]
    native_source = source
    if not allow_inline_equivalent_markers:
        # Neutralize self-authored inline equivalent_mutant comments on unreviewed lines before calling syn.
        sanitized_lines: list[str] = []
        for idx_ln, raw_ln in enumerate(source.splitlines(), start=1):
            if idx_ln not in reviewed_set and _has_reviewed_equivalent_marker(raw_ln):
                sanitized_lines.append(_EQUIVALENT_MARKER_RE.sub("// [unreviewed-marker-ignored]", raw_ln))
            else:
                sanitized_lines.append(raw_ln)
        native_source = "\n".join(sanitized_lines) + ("\n" if source.endswith("\n") else "")
    try:
        from core.python.aegis.native import native_module

        native = native_module()
        fn = getattr(native, "aegis_generate_rust_mutants_json", None)
        if callable(fn):
            raw_json = str(fn(native_source, lines_arg, limit))
            parsed = cast(dict[str, Any], json.loads(raw_json))
            if not parsed.get("valid_ast", False):
                raise ValueError(str(parsed.get("error", "invalid Rust AST")))
            mutants = tuple(
                DeltaMutant(
                    mutant_id=str(item["mutant_id"]),
                    language="rust",
                    file=rel_path,
                    line=int(item["line"]),
                    operator=str(item["operator"]),
                    mutated_source=str(item["mutated_source"]),
                    unified_diff=_unified_diff(rel_path, source, str(item["mutated_source"])),
                )
                for item in cast(list[dict[str, Any]], parsed.get("mutants", []))
            )
            eq_lines = tuple(
                dict.fromkeys(
                    [
                        *(f"{rel_path}:{ln}" for ln in sorted(reviewed_set)),
                        *(
                            f"{rel_path}:{int(ln)}"
                            for ln in cast(list[int], parsed.get("equivalent_mutant_lines", []))
                            if allow_inline_equivalent_markers or int(ln) in reviewed_set
                        ),
                    ]
                )
            )
            return mutants, eq_lines, "rust_syn2_native"
    except Exception:
        pass

    mutants, eq_lines = _rust_mutants_python_fallback(
        rel_path,
        source,
        changed_lines,
        limit,
        allow_inline_equivalent_markers=allow_inline_equivalent_markers,
        reviewed_equivalent_lines=reviewed_equivalent_lines,
    )
    return mutants, eq_lines, "python_token_fallback"


# ── Top-Level Picklable Cell Worker for Isolated Mutant & Red-Green Runs ────


def _classify_junit_behavioral_failure(junit_xml: str) -> tuple[bool, str]:
    """Return ``(is_behavioral_assertion_failure, detail)`` from JUnit XML."""

    try:
        root = ElementTree.fromstring(junit_xml)
    except ElementTree.ParseError as exc:
        return False, f"malformed junit xml: {exc}"

    has_behavioral_failure = False
    has_non_behavioral_error = False
    reasons: list[str] = []
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "error":
            has_non_behavioral_error = True
            msg = node.attrib.get("message", "") or (node.text or "")
            reasons.append(f"error:{msg[:120]}")
        elif tag == "failure":
            ftype = node.attrib.get("type", "")
            msg = node.attrib.get("message", "")
            body = node.text or ""
            combined = f"{ftype}\n{msg}\n{body}"
            if any(err in combined for err in _NON_BEHAVIORAL_ERROR_TYPES) and "AssertionError" not in combined:
                has_non_behavioral_error = True
                reasons.append(f"non_behavioral:{msg[:120]}")
            else:
                has_behavioral_failure = True
                reasons.append(f"behavioral:{msg[:120]}")
    if has_behavioral_failure:
        return True, "; ".join(reasons[:3])
    if has_non_behavioral_error:
        return False, "; ".join(reasons[:3])
    return False, "no behavioral failure element found"


def _run_classified_verification_worker(payload: dict[str, object]) -> dict[str, object]:
    """Top-level picklable worker executed inside Lab ``ProcessExecutionCell``."""

    cmd_payload = cast(dict[str, object], payload["command"])
    is_pytest = str(cmd_payload.get("adapter", "")) == "python-pytest"
    root = Path(str(cmd_payload["working_directory"])).expanduser().resolve()
    if is_pytest:
        with managed_scratch_dir("evaluator", prefix="aese-mut-junit-", retain_on_failure=False) as tmp_dir:
            junit_path = tmp_dir / "junit.xml"
            cache_dir = tmp_dir / "pytest_cache"
            cmd = LocalVerificationCommand.from_mapping(cmd_payload)
            env = _verification_environment(cmd, is_pytest=True)
            plugin_args = _pytest_plugin_allowlist_args(cmd)
            extra_args = [
                *plugin_args,
                "-o",
                "addopts=",
                "-o",
                "xfail_strict=true",
                "-o",
                f"cache_dir={cache_dir}",
                "-o",
                "junit_family=xunit2",
                f"--junitxml={junit_path}",
            ]
            if "--" in cmd.argv:
                sep_idx = cmd.argv.index("--")
                full_argv = [cmd.executable, *cmd.argv[:sep_idx], *extra_args, *cmd.argv[sep_idx:]]
            else:
                full_argv = [cmd.executable, *cmd.argv, *extra_args]
            try:
                proc = subprocess.run(
                    full_argv,
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=cmd.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"classification": "TIMEOUT", "status": "TIMEOUT", "detail": "pytest timed out"}
            if not junit_path.is_file():
                return {
                    "classification": "INVALID_MUTANT",
                    "status": "MALFORMED",
                    "detail": f"pytest produced no junit xml (rc={proc.returncode}): {proc.stderr[:200]}",
                }
            xml_text = junit_path.read_text(encoding="utf-8", errors="replace")
            try:
                inv = parse_junit_xml_inventory(xml_text)
            except ValueError as exc:
                return {"classification": "INVALID_MUTANT", "status": "MALFORMED", "detail": str(exc)}
            if inv.total == 0:
                return {"classification": "INVALID_MUTANT", "status": "ZERO_TESTS", "detail": "zero tests collected"}
            if proc.returncode == 0 and inv.failed == 0 and inv.errors == 0 and inv.skipped == 0 and inv.xfailed == 0:
                return {"classification": "SURVIVED", "status": "PASS", "detail": f"{inv.passed} tests passed"}
            is_behavioral, detail = _classify_junit_behavioral_failure(xml_text)
            if is_behavioral:
                return {"classification": "KILLED", "status": "FAIL", "detail": detail}
            return {"classification": "INVALID_MUTANT", "status": "ERROR", "detail": detail}

    # Rust Cargo path via canonical local verification runner
    result = run_local_verification_command(cmd_payload)
    status = str(result.get("status", "ERROR"))
    failed = int(cast(int, result.get("failed", 0)))
    detail = str(result.get("detail", ""))
    if status == "TIMEOUT":
        return {"classification": "TIMEOUT", "status": status, "detail": detail}
    if status == "PASS":
        return {"classification": "SURVIVED", "status": status, "detail": detail}
    if status == "FAIL" and failed > 0:
        return {"classification": "KILLED", "status": status, "detail": detail}
    return {"classification": "INVALID_MUTANT", "status": status, "detail": detail}


def _copy_overlay_files(source_root: Path, dest_root: Path, rel_paths: Sequence[str]) -> None:
    resolved_src_root = source_root.expanduser().resolve()
    resolved_dst_root = dest_root.expanduser().resolve()
    for rel in rel_paths:
        src = _validate_confined_relative_path(resolved_src_root, rel)
        dst = _validate_confined_relative_path(resolved_dst_root, rel)
        if src.is_file():
            # Create intermediate directories under `resolved_dst_root` checking every component for redirection.
            rel_parts = dst.relative_to(resolved_dst_root).parts
            cursor = resolved_dst_root
            for part in rel_parts[:-1]:
                cursor = cursor / part
                if _is_redirected_fs_node(cursor):
                    raise ValueError(f"refusing symlink/junction ancestor in overlay destination: {rel!r}")
                cursor.mkdir(exist_ok=True)
                if _is_redirected_fs_node(cursor):
                    raise ValueError(f"refusing symlink/junction ancestor in overlay destination: {rel!r}")
            if _is_redirected_fs_node(dst):
                raise ValueError(f"refusing symlink/junction overlay destination file: {rel!r}")
            shutil.copy2(src, dst)


def _run_in_process_cell(payload: dict[str, object], *, timeout_seconds: float) -> dict[str, object]:
    from ..lab import ProcessExecutionCell

    cell = ProcessExecutionCell(
        _run_classified_verification_worker,
        timeout_seconds=min(3_600.0, timeout_seconds + 10.0),
    )

    async def _invoke() -> dict[str, object]:
        return cast(dict[str, object], await cell(payload))

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_invoke())
    # If invoked from inside an active event loop, run the isolated coroutine in a dedicated worker thread.
    result_box: list[dict[str, object]] = []
    err_box: list[BaseException] = []

    def _runner() -> None:
        try:
            result_box.append(asyncio.run(_invoke()))
        except BaseException as exc:
            err_box.append(exc)

    thread = threading.Thread(target=_runner, daemon=True)
    thread.start()
    thread.join()
    if err_box:
        raise err_box[0]
    return result_box[0]


def run_delta_mutation_gate(
    repo_root: Path | str,
    changed_sut_lines: Mapping[str, Sequence[int]],
    test_targets: Sequence[str],
    *,
    overlay_files: Sequence[str] = (),
    max_mutants: int = 12,
    timeout_seconds: float = 60.0,
    python_executable: str = sys.executable,
    cargo_args: Sequence[str] = (),
    allow_inline_equivalent_markers: bool = False,
    reviewed_equivalent_sites: Mapping[str, Sequence[int]] | None = None,
    min_kill_rate: float = 0.80,
) -> MutationSensitivityReport:
    """Execute bounded Python and/or Rust delta-scoped AST mutations inside an isolated ``DisposableWorktree``."""

    root = Path(repo_root).expanduser().resolve()
    try:
        safe_targets = _validate_and_normalize_test_targets(root, test_targets)
    except ValueError as exc:
        return MutationSensitivityReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            engine_authority="none",
            total_mutants=0,
            killed=0,
            survived=0,
            invalid_mutants=0,
            timed_out=0,
            equivalent_mutant_lines=(),
            outcomes=(),
            surviving_diffs=(),
            error_codes=("INVALID_TEST_TARGET",),
            detail=str(exc),
        )

    mutants: list[DeltaMutant] = []
    eq_markers: list[str] = []
    authorities: set[str] = set()
    budget = max(1, min(15, int(max_mutants)))
    reviewed_map = reviewed_equivalent_sites or {}

    missing_sut_files: list[str] = []
    syntax_errors: list[str] = []
    per_file_candidates: list[tuple[str, list[DeltaMutant]]] = []
    for rel_path, lines in changed_sut_lines.items():
        clean = rel_path.replace("\\", "/").strip()
        try:
            full = _validate_confined_relative_path(root, clean)
        except ValueError:
            missing_sut_files.append(clean)
            continue
        if not full.is_file():
            missing_sut_files.append(clean)
            continue
        src = full.read_text(encoding="utf-8", errors="replace")
        file_reviewed = reviewed_map.get(clean, reviewed_map.get(rel_path, ()))
        if clean.casefold().endswith(".py"):
            try:
                py_muts, py_eq = generate_python_delta_mutants(
                    clean,
                    src,
                    lines,
                    max_mutants=budget,
                    allow_inline_equivalent_markers=allow_inline_equivalent_markers,
                    reviewed_equivalent_lines=file_reviewed,
                )
            except SyntaxError as exc:
                syntax_errors.append(f"{clean}: {exc}")
                continue
            per_file_candidates.append((clean, list(py_muts)))
            eq_markers.extend(py_eq)
            authorities.add("python_ast")
        elif clean.casefold().endswith(".rs"):
            try:
                rs_muts, rs_eq, auth = generate_rust_delta_mutants(
                    clean,
                    src,
                    lines,
                    max_mutants=budget,
                    allow_inline_equivalent_markers=allow_inline_equivalent_markers,
                    reviewed_equivalent_lines=file_reviewed,
                )
            except ValueError as exc:
                syntax_errors.append(f"{clean}: {exc}")
                continue
            per_file_candidates.append((clean, list(rs_muts)))
            eq_markers.extend(rs_eq)
            authorities.add(auth)

    # Fair round-robin budget allocation across ALL changed SUT files so a decoy file
    # listed first cannot starve subsequent changed files of mutation coverage.
    files_with_candidates = [(f, cand) for f, cand in per_file_candidates if cand]
    round_idx = 0
    while len(mutants) < budget and files_with_candidates:
        progressed = False
        for _rel_file, cand_list in files_with_candidates:
            if round_idx < len(cand_list):
                mutants.append(cand_list[round_idx])
                progressed = True
                if len(mutants) >= budget:
                    break
        if not progressed:
            break
        round_idx += 1

    mutated_files_selected = {m.file for m in mutants}
    starved_mutable_files = [f for f, _cand in files_with_candidates if f not in mutated_files_selected]

    authority_str = "+".join(sorted(authorities)) if authorities else "none"
    if missing_sut_files or syntax_errors:
        fail_codes: list[str] = []
        if missing_sut_files:
            fail_codes.append("SUT_FILE_MISSING")
        if syntax_errors:
            fail_codes.append("SUT_SYNTAX_INVALID")
        return MutationSensitivityReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            engine_authority=authority_str,
            total_mutants=0,
            killed=0,
            survived=0,
            invalid_mutants=0,
            timed_out=0,
            equivalent_mutant_lines=tuple(eq_markers),
            outcomes=(),
            surviving_diffs=(),
            error_codes=tuple(fail_codes),
            detail="; ".join(
                [
                    *(f"missing SUT file: {p}" for p in missing_sut_files),
                    *(f"syntax error: {e}" for e in syntax_errors),
                ]
            ),
        )
    if not mutants:
        if eq_markers:
            if not reviewed_map:
                return MutationSensitivityReport(
                    passed=False,
                    observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
                    engine_authority=authority_str,
                    total_mutants=0,
                    killed=0,
                    survived=0,
                    invalid_mutants=0,
                    timed_out=0,
                    equivalent_mutant_lines=tuple(eq_markers),
                    outcomes=(),
                    surviving_diffs=(),
                    error_codes=("EQUIVALENT_MARKER_UNREVIEWED",),
                    detail="all candidate mutation sites were suppressed without out-of-band reviewer attestation",
                )
            return MutationSensitivityReport(
                passed=True,
                observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
                engine_authority=authority_str,
                total_mutants=0,
                killed=0,
                survived=0,
                invalid_mutants=0,
                timed_out=0,
                equivalent_mutant_lines=tuple(eq_markers),
                outcomes=(),
                surviving_diffs=(),
                error_codes=(),
                detail="all candidate mutation sites carried independently reviewed equivalent_mutant attestations",
            )
        return MutationSensitivityReport(
            passed=True,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            engine_authority=authority_str,
            total_mutants=0,
            killed=0,
            survived=0,
            invalid_mutants=0,
            timed_out=0,
            equivalent_mutant_lines=(),
            outcomes=(),
            surviving_diffs=(),
            error_codes=(),
            detail="no mutable operators found inside changed SUT hunks",
        )

    outcomes: list[MutantOutcome] = []
    surviving_diffs: list[str] = []
    shared_cargo_target = (root / "target").resolve()
    all_overlays = tuple(
        dict.fromkeys((*changed_sut_lines.keys(), *(t.split("::", 1)[0] for t in safe_targets), *overlay_files))
    )

    with DisposableWorktree(root) as sandbox:
        _copy_overlay_files(root, sandbox, all_overlays)
        for mutant in mutants:
            target_file = sandbox / mutant.file
            if not target_file.is_file():
                continue
            original_content = target_file.read_text(encoding="utf-8", errors="replace")
            try:
                target_file.write_text(mutant.mutated_source, encoding="utf-8")
                if mutant.language == "python":
                    cmd = LocalVerificationCommand(
                        command_id=mutant.mutant_id,
                        adapter="python-pytest",
                        framework="pytest",
                        executable=python_executable,
                        argv=("-m", "pytest", "--", *safe_targets),
                        working_directory=str(sandbox),
                        timeout_seconds=timeout_seconds,
                        source_revision="MUTANT",
                    )
                else:
                    cargo_bin = _resolve_cargo_executable(cwd=sandbox) or shutil.which("cargo") or "cargo"
                    rust_env: dict[str, str] = {
                        # Disable debug PDB generation during mutant builds so MSVC link.exe
                        # does not spawn lingering mspdbsrv.exe daemons inside the Job Object.
                        "CARGO_PROFILE_DEV_DEBUG": "0",
                        "CARGO_PROFILE_TEST_DEBUG": "0",
                    }
                    rustc_bin = _resolve_rustup_tool("rustc", cwd=sandbox)
                    rustdoc_bin = _resolve_rustup_tool("rustdoc", cwd=sandbox)
                    if rustc_bin is not None:
                        rust_env["RUSTC"] = rustc_bin
                    if rustdoc_bin is not None:
                        rust_env["RUSTDOC"] = rustdoc_bin
                    if shared_cargo_target.is_dir():
                        rust_env["CARGO_TARGET_DIR"] = str(shared_cargo_target)
                    cmd = LocalVerificationCommand(
                        command_id=mutant.mutant_id,
                        adapter="rust-cargo",
                        framework="cargo",
                        executable=cargo_bin,
                        argv=("test", *cargo_args),
                        working_directory=str(sandbox),
                        timeout_seconds=max(timeout_seconds, 120.0),
                        source_revision="MUTANT",
                        environment=rust_env,
                    )
                worker_out = _run_in_process_cell({"command": cmd.as_dict()}, timeout_seconds=cmd.timeout_seconds)
                classification = cast(
                    Literal["KILLED", "SURVIVED", "INVALID_MUTANT", "TIMEOUT"],
                    str(worker_out.get("classification", "INVALID_MUTANT")),
                )
                detail = str(worker_out.get("detail", ""))
                outcomes.append(
                    MutantOutcome(
                        mutant_id=mutant.mutant_id,
                        file=mutant.file,
                        line=mutant.line,
                        operator=mutant.operator,
                        classification=classification,
                        detail=detail,
                        unified_diff=mutant.unified_diff,
                    )
                )
                if classification == "SURVIVED":
                    surviving_diffs.append(mutant.unified_diff)
            finally:
                target_file.write_text(original_content, encoding="utf-8")

    killed = sum(1 for o in outcomes if o.classification == "KILLED")
    survived = sum(1 for o in outcomes if o.classification == "SURVIVED")
    invalid = sum(1 for o in outcomes if o.classification == "INVALID_MUTANT")
    timed_out = sum(1 for o in outcomes if o.classification == "TIMEOUT")
    evaluated = killed + survived
    kill_rate = (killed / evaluated) if evaluated > 0 else 0.0

    # Enforce per-file kill coverage across every mutated file so a decoy file cannot mask
    # zero-kill survival on another changed file.
    per_file_killed: dict[str, int] = {}
    per_file_survived: dict[str, int] = {}
    for outcome in outcomes:
        if outcome.classification == "KILLED":
            per_file_killed[outcome.file] = per_file_killed.get(outcome.file, 0) + 1
        elif outcome.classification == "SURVIVED":
            per_file_survived[outcome.file] = per_file_survived.get(outcome.file, 0) + 1
    zero_kill_files = sorted(
        f for f, surv_cnt in per_file_survived.items() if surv_cnt > 0 and per_file_killed.get(f, 0) == 0
    )

    error_codes: list[str] = []
    if (killed == 0 and survived > 0) or (evaluated > 0 and kill_rate < float(min_kill_rate)) or zero_kill_files:
        error_codes.append("ORACLE_MUTANT_SURVIVED")
    elif killed == 0 and len(outcomes) > 0:
        if timed_out > 0:
            error_codes.append("TIMEOUT")
        error_codes.append("MUTATION_HARNESS_INVALID")
    if starved_mutable_files:
        error_codes.append("MUTATION_FILE_UNCOVERED")

    passed = not error_codes
    failure_label = (
        f"ORACLE_MUTANT_SURVIVED: kill_rate={kill_rate:.2%} < {min_kill_rate:.0%} "
        f"(killed={killed}, survived={survived}, zero_kill_files={zero_kill_files})"
        if "ORACLE_MUTANT_SURVIVED" in error_codes
        else f"MUTATION_FILE_UNCOVERED: budget exhausted before covering {starved_mutable_files}"
        if "MUTATION_FILE_UNCOVERED" in error_codes
        else f"MUTATION_HARNESS_INVALID: 0 mutants killed ({invalid} invalid, {timed_out} timed_out)"
    )
    return MutationSensitivityReport(
        passed=passed,
        observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
        engine_authority=authority_str,
        total_mutants=len(outcomes),
        killed=killed,
        survived=survived,
        invalid_mutants=invalid,
        timed_out=timed_out,
        equivalent_mutant_lines=tuple(eq_markers),
        outcomes=tuple(outcomes),
        surviving_diffs=tuple(surviving_diffs),
        error_codes=tuple(dict.fromkeys(error_codes)),
        detail=(
            f"killed={killed}, survived={survived}, invalid={invalid}, timed_out={timed_out}, kill_rate={kill_rate:.2%}"
            if passed
            else failure_label
        ),
    )


def run_red_green_check(
    repo_root: Path | str,
    test_targets: Sequence[str],
    *,
    base_ref: str = "HEAD",
    candidate_sut_files: Sequence[str] = (),
    timeout_seconds: float = 60.0,
    python_executable: str = sys.executable,
) -> RedGreenReport:
    """Verify a regression test fails behaviorally on unpatched ``base_ref`` (RED) and passes on candidate (GREEN)."""

    root = Path(repo_root).expanduser().resolve()
    try:
        safe_targets = _validate_and_normalize_test_targets(root, test_targets)
    except ValueError as exc:
        return RedGreenReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            base_ref=str(base_ref),
            base_status="ERROR",
            base_behavioral_failure=False,
            candidate_status="NOT_RUN",
            error_codes=("INVALID_TEST_TARGET",),
            detail=str(exc),
        )
    try:
        verified_commit = _validate_git_base_ref(root, base_ref)
    except ValueError as exc:
        return RedGreenReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            base_ref=str(base_ref),
            base_status="ERROR",
            base_behavioral_failure=False,
            candidate_status="NOT_RUN",
            error_codes=("INVALID_BASE_REF",),
            detail=str(exc),
        )
    test_files = tuple(dict.fromkeys(t.split("::", 1)[0].replace("\\", "/") for t in safe_targets))

    # 1. RED phase: unpatched base_ref worktree + candidate test files ONLY.
    with DisposableWorktree(root, ref=verified_commit) as base_sandbox:
        _copy_overlay_files(root, base_sandbox, test_files)
        base_cmd = LocalVerificationCommand(
            command_id="aese-red-base",
            adapter="python-pytest",
            framework="pytest",
            executable=python_executable,
            argv=("-m", "pytest", "--", *safe_targets),
            working_directory=str(base_sandbox),
            timeout_seconds=timeout_seconds,
            source_revision=verified_commit,
        )
        base_out = _run_in_process_cell({"command": base_cmd.as_dict()}, timeout_seconds=timeout_seconds)

    base_cls = str(base_out.get("classification", "INVALID_MUTANT"))
    base_status = str(base_out.get("status", "ERROR"))
    base_behavioral = base_cls == "KILLED"

    if not base_behavioral:
        reason = (
            "regression test passed on unpatched base revision"
            if base_cls == "SURVIVED"
            else f"base failure was non-behavioral ({base_cls}): {base_out.get('detail', '')}"
        )
        return RedGreenReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            base_ref=base_ref,
            base_status=base_status,
            base_behavioral_failure=False,
            candidate_status="NOT_RUN",
            error_codes=("RED_GREEN_NOT_OBSERVED",),
            detail=reason,
        )

    # 2. GREEN phase: isolated worktree with candidate tests + candidate SUT files.
    with DisposableWorktree(root, ref=verified_commit) as cand_sandbox:
        _copy_overlay_files(root, cand_sandbox, (*test_files, *candidate_sut_files))
        cand_cmd = LocalVerificationCommand(
            command_id="aese-green-cand",
            adapter="python-pytest",
            framework="pytest",
            executable=python_executable,
            argv=("-m", "pytest", "--", *safe_targets),
            working_directory=str(cand_sandbox),
            timeout_seconds=timeout_seconds,
            source_revision="CANDIDATE",
        )
        cand_out = _run_in_process_cell({"command": cand_cmd.as_dict()}, timeout_seconds=timeout_seconds)

    cand_cls = str(cand_out.get("classification", "INVALID_MUTANT"))
    cand_status = str(cand_out.get("status", "ERROR"))
    if cand_cls != "SURVIVED" or cand_status != "PASS":
        return RedGreenReport(
            passed=False,
            observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
            base_ref=base_ref,
            base_status=base_status,
            base_behavioral_failure=True,
            candidate_status=cand_status,
            error_codes=("RED_GREEN_NOT_OBSERVED", "TEST_FAILURE"),
            detail=f"candidate did not reach GREEN: {cand_out.get('detail', '')}",
        )

    return RedGreenReport(
        passed=True,
        observer_boundary="ISOLATED_WORKTREE_PROCESS_CELL",
        base_ref=base_ref,
        base_status=base_status,
        base_behavioral_failure=True,
        candidate_status=cand_status,
        error_codes=(),
        detail="observed behavioral RED on unpatched base and GREEN on candidate",
    )


# ── Semantic Boundary Partition Obligation Matrix ───────────────────────────

_PARTITION_SPECS: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = (
    (
        "ZERO_NULL_EMPTY_EXTREMA",
        re.compile(r"\b(?:len|range|None|null|empty|max|min|limit|cap|usize|Vec|Option|str|int|float)\b"),
        re.compile(r"(?:\b0\b|None|\"\"|''|\[\]|\{\}|empty|zero|boundary|max_|min_|extrema|negative)"),
    ),
    (
        "INVALID_DENIED_INPUT",
        re.compile(
            r"\b(?:raise|Err\(|ValueError|TypeError|PermissionError|validate|parse|reject|deny|forbid|escape|auth|policy|url)\b"
        ),
        re.compile(
            r"(?:pytest\.raises|assertRaises|is_err\(\)|Err\(|REJECTED|denied|invalid|forbid|tamper|malformed|escape)"
        ),
    ),
    (
        "TEARDOWN_RELOAD_CONSISTENCY",
        re.compile(
            r"\b(?:sqlite3|open\(|Path|close\(|__exit__|Drop|unlink|rmtree|worktree|lock|db_path|persist|save_|load_)\b"
        ),
        re.compile(
            r"(?:reload|reopen|persist|close|cleanup|teardown|not\s+\w+\.exists\(\)|tmp_path|tempdir|WAL|restart)"
        ),
    ),
    (
        "IDEMPOTENCY_REORDERING_CONCURRENCY",
        re.compile(
            r"\b(?:async\s+def|Lock|RLock|threading|Thread|concurrent|queue|upsert|replay|idempot|Atomic|flock|msvcrt)\b"
        ),
        re.compile(r"(?:concurrent|thread|Thread|asyncio|duplicate|idempot|repeat|reorder|race|parallel|twice)"),
    ),
)


def _strip_test_comments(path: str, source: str) -> str:
    """Strip source comments while preserving exact token spacing so commented keywords cannot fake coverage."""

    if path.casefold().endswith(".py"):
        lines = source.splitlines(keepends=True)
        try:
            comment_spans: list[tuple[int, int, int]] = []
            for tok in tokenize.generate_tokens(io.StringIO(source).readline):
                if tok.type == tokenize.COMMENT:
                    line_idx = tok.start[0] - 1
                    comment_spans.append((line_idx, tok.start[1], tok.end[1]))
            for line_idx, start_col, end_col in comment_spans:
                if 0 <= line_idx < len(lines):
                    line = lines[line_idx]
                    lines[line_idx] = line[:start_col] + (" " * max(0, end_col - start_col)) + line[end_col:]
            return "".join(lines)
        except tokenize.TokenError, IndentationError:
            pass
    # Fallback for Rust / C-like / unparseable sources: strip `//`, `/* ... */`, and `#` comments.
    no_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    out_lines: list[str] = []
    for line in no_block.splitlines():
        cleaned = line.split("//", 1)[0]
        if path.casefold().endswith(".py"):
            cleaned = cleaned.split("#", 1)[0]
        out_lines.append(cleaned)
    return "\n".join(out_lines)


def build_semantic_boundary_matrix(
    sut_sources: Mapping[str, str],
    test_sources: Mapping[str, str],
) -> SemanticBoundaryMatrix:
    """Compute the Semantic Boundary Partition Obligation Matrix for changed SUT code and candidate tests."""

    obligations: list[SemanticPartitionObligation] = []
    uncovered: list[str] = []
    applicable_count = 0
    covered_count = 0
    stripped_tests = {tpath: _strip_test_comments(tpath, tsrc) for tpath, tsrc in sorted(test_sources.items())}

    for partition_name, trigger_re, test_re in _PARTITION_SPECS:
        triggers: list[str] = []
        for path, src in sorted(sut_sources.items()):
            if _is_test_scoped_path(path):
                continue
            hit = trigger_re.search(src)
            if hit is not None:
                triggers.append(f"{path}:{hit.group(0)}")
        applicable = bool(triggers)
        if not applicable:
            obligations.append(
                SemanticPartitionObligation(
                    obligation_id=f"SEM-{partition_name}",
                    partition=partition_name,
                    applicable=False,
                    status="NOT_APPLICABLE",
                    trigger_evidence=(),
                    test_evidence=(),
                )
            )
            continue

        applicable_count += 1
        evidence: list[str] = []
        for tpath, tsrc in stripped_tests.items():
            for match in test_re.finditer(tsrc):
                token = f"{tpath}:{match.group(0)}"
                if token not in evidence:
                    evidence.append(token)
                if len(evidence) >= 6:
                    break
            if len(evidence) >= 6:
                break

        if evidence:
            covered_count += 1
            status: Literal["COVERED", "UNCOVERED", "NOT_APPLICABLE"] = "COVERED"
        else:
            status = "UNCOVERED"
            uncovered.append(partition_name)

        obligations.append(
            SemanticPartitionObligation(
                obligation_id=f"SEM-{partition_name}",
                partition=partition_name,
                applicable=True,
                status=status,
                trigger_evidence=tuple(triggers[:8]),
                test_evidence=tuple(evidence),
            )
        )

    return SemanticBoundaryMatrix(
        obligations=tuple(obligations),
        applicable_count=applicable_count,
        covered_count=covered_count,
        uncovered_partitions=tuple(uncovered),
    )


__all__ = [
    "DeltaMutant",
    "MutantOutcome",
    "MutationSensitivityReport",
    "RedGreenReport",
    "SemanticBoundaryMatrix",
    "SemanticPartitionObligation",
    "SutCoverageResult",
    "SutLineHit",
    "build_semantic_boundary_matrix",
    "collect_rust_sut_coverage",
    "generate_python_delta_mutants",
    "generate_rust_delta_mutants",
    "parse_llvm_cov_json_hits",
    "run_delta_mutation_gate",
    "run_python_sut_coverage",
    "run_red_green_check",
]
