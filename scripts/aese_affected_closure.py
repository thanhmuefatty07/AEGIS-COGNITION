"""Build a deterministic, fail-closed AESE affected-test closure.

The closure is an evidence/planning artifact only.  It does not execute a
test, skip a test, promote evidence, or replace the retained legacy runner.
Edges are deliberately explicit and typed; an unknown path or dynamic edge
widens to every retained inventory item.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tomllib
from collections import deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast

try:
    from scripts import aese_claim_graph as _claim_graph
    from scripts import aese_inventory as _inventory
except ImportError:  # Direct ``python scripts/aese_affected_closure.py`` from repository root.
    import aese_claim_graph as _claim_graph
    import aese_inventory as _inventory

ROOT = _inventory.ROOT
DEFAULT_OUTPUT: Final[Path] = ROOT / "quality" / "registry" / "current_affected_closure.json"
DEFAULT_MAPPING: Final[Path] = ROOT / "quality" / "registry" / "current_s2_mapping.json"
SCHEMA: Final[str] = "aese-affected-closure-v1"
PHASE: Final[str] = "PHASE_3_DETERMINISTIC_AFFECTED_CLOSURE"
MODE: Final[str] = "SHADOW"
UNKNOWN_POLICY: Final[str] = "WIDEN_TO_RETAINED_SUITE"
CRITICAL_VALUES: Final[frozenset[str]] = frozenset({"CRITICAL", "HIGH", "CRITICAL_NOW", "RELEASE_CRITICAL"})
EDGE_TYPES: Final[tuple[str, ...]] = (
    "IMPORT",
    "CALL",
    "FFI",
    "SERIALIZATION",
    "CONFIG",
    "SCHEMA",
    "PACKAGE",
    "ENTRY_POINT",
    "CARGO_FEATURE",
    "WORKFLOW",
    "GENERATOR",
    "VALIDATOR",
    "CLAIM",
    "TEST",
)
_DYNAMIC_MARKERS: Final[tuple[str, ...]] = (
    "importlib.import_module",
    "importlib.util",
    "from importlib import",
    "import_module(",
    "__import__(",
    "dlopen(",
    "libloading::",
    "eval(",
    "exec(",
)


def _normalize(path: str) -> str:
    normalized = path.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _subject_path(subject: str) -> str:
    return _normalize(subject.split("::", 1)[0])


def _stable_hash(value: object) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _git_ref(ref: str) -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--verify", ref],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except OSError, subprocess.CalledProcessError:
        return "NOT_AVAILABLE"


def _load_json(path: Path) -> dict[str, object]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if type(raw) is not dict:
        raise ValueError(f"{path} must contain a canonical object")
    return cast(dict[str, object], raw)


def _edge(from_path: str, to_path: str, edge_type: str, evidence: str) -> dict[str, str]:
    if edge_type not in EDGE_TYPES:
        raise ValueError(f"unsupported edge type: {edge_type}")
    return {
        "from": _normalize(from_path),
        "to": _normalize(to_path),
        "type": edge_type,
        "evidence": evidence,
    }


def _mapping_edges(mapping: dict[str, object]) -> list[dict[str, str]]:
    records = mapping.get("records")
    if type(records) is not list:
        raise ValueError("S2 mapping records must be a list")
    edges: list[dict[str, str]] = []
    for raw_record in cast(list[object], records):
        if type(raw_record) is not dict:
            raise ValueError("S2 mapping records must be objects")
        record = cast(dict[str, object], raw_record)
        sources = record.get("source_subjects")
        tests = record.get("test_subjects")
        surface_id = str(record.get("surface_id", "UNKNOWN_SURFACE"))
        if type(sources) is not list or type(tests) is not list or not sources or not tests:
            raise ValueError(f"mapping record {surface_id} lacks concrete source/test subjects")
        source_paths = sorted({_subject_path(str(item)) for item in cast(list[object], sources)})
        test_paths = sorted({_subject_path(str(item)) for item in cast(list[object], tests)})
        for source_path in source_paths:
            for test_path in test_paths:
                edges.append(_edge(source_path, test_path, "TEST", f"S2:{surface_id}"))
                if source_path != test_path:
                    edges.append(_edge(test_path, source_path, "CLAIM", f"S2:{surface_id}:reverse"))
    return edges


_IGNORED_SCAN_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "__pycache__",
        ".local",
        "dist",
        "build",
        "artifacts",
        ".build",
        ".benchmarks",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".aegis",
        ".agents",
        ".cursor",
        ".serena",
        ".sixth",
        ".vscode",
        ".idea",
        ".pyinstaller-build",
        "test-results",
        ".wheel-smoke",
        "graphify-out",
        "htmlcov",
    }
)
_TEST_FILE_SUFFIXES: Final[tuple[str, ...]] = (
    "_test.py",
    "_test.go",
    "_test.rs",
    "_test.dart",
    "_spec.rb",
    "Test.java",
    "Tests.java",
    "Test.kt",
    "Tests.cs",
    "Test.cs",
    "Test.php",
    "Tests.swift",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".spec.ts",
    ".spec.js",
)


def _iter_repo_files_with_stats(root: Path) -> tuple[set[str], tuple[tuple[str, int, int], ...]]:
    paths: set[str] = set()
    stats: list[tuple[str, int, int]] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                sorted_entries = sorted(entries, key=lambda e: e.name)
        except OSError:
            continue
        for entry in sorted_entries:
            name = entry.name
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                if name not in _IGNORED_SCAN_DIRS and not name.startswith((".venv-", "target_")):
                    stack.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                rel = _normalize(Path(entry.path).relative_to(root).as_posix())
                paths.add(rel)
                try:
                    st = entry.stat(follow_symlinks=False)
                    stats.append((rel, int(st.st_size), int(st.st_mtime_ns)))
                except OSError:
                    stats.append((rel, -1, -1))
    stats.sort()
    return paths, tuple(stats)


def _iter_repo_files(root: Path) -> set[str]:
    paths, _ = _iter_repo_files_with_stats(root)
    return paths


def _read_bounded_text(path: Path, *, max_bytes: int = 512 * 1024) -> str:
    try:
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _resolve_python_module_path(module_name: str, src_rel: str, level: int, repo_files: set[str]) -> str | None:
    if level > 0:
        parts = list(Path(src_rel).parts[:-1])
        up = level - 1
        if up > len(parts):
            return None
        base_parts = parts[: len(parts) - up] if up else parts
        rel_parts = [p for p in module_name.split(".") if p] if module_name else []
        full_parts = base_parts + rel_parts
    else:
        full_parts = [p for p in module_name.split(".") if p]
    if not full_parts:
        return None
    joined = "/".join(full_parts)
    for candidate in (f"{joined}.py", f"{joined}/__init__.py"):
        if candidate in repo_files:
            return candidate
    return None


def _build_json_lookup(repo_files: set[str]) -> dict[str, list[str]]:
    by_basename: dict[str, list[str]] = {}
    for item in sorted(repo_files):
        if item.endswith(".json"):
            by_basename.setdefault(Path(item).name, []).append(item)
    return by_basename


def _resolve_json_reference(
    literal: str,
    repo_files: set[str],
    json_by_basename: dict[str, list[str]] | None = None,
) -> str | None:
    norm = _normalize(literal)
    if norm in repo_files:
        return norm
    basename = Path(norm).name
    candidates = (
        json_by_basename.get(basename, [])
        if json_by_basename is not None
        else [item for item in repo_files if item.endswith(".json") and Path(item).name == basename]
    )
    matches = [item for item in candidates if item.endswith(f"/{norm}") or Path(item).name == basename]
    if len(matches) == 1:
        return matches[0]
    preferred = [item for item in matches if "registry" in item or "schema" in item]
    if len(preferred) == 1:
        return preferred[0]
    return None


def _extract_dynamic_import_target(node: ast.Call, rel: str, repo_files: set[str]) -> str | None:
    is_import_module = (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module") or (
        isinstance(node.func, ast.Name) and node.func.id == "import_module"
    )
    if not is_import_module or not node.args:
        return None
    arg = node.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        mod_spec = arg.value
        if mod_spec.startswith("."):
            dots = len(mod_spec) - len(mod_spec.lstrip("."))
            return _resolve_python_module_path(mod_spec.lstrip("."), rel, dots, repo_files)
        return _resolve_python_module_path(mod_spec, rel, 0, repo_files)
    if isinstance(arg, ast.JoinedStr):
        suffix_parts: list[str] = []
        has_pkg_expr = False
        for part in arg.values:
            if (
                isinstance(part, ast.FormattedValue)
                and isinstance(part.value, ast.Name)
                and part.value.id == "__name__"
            ):
                has_pkg_expr = True
            elif isinstance(part, ast.Constant) and isinstance(part.value, str):
                suffix_parts.append(part.value)
            else:
                return None
        suffix = "".join(suffix_parts).lstrip(".")
        if has_pkg_expr and suffix:
            level = 1 if rel.endswith("/__init__.py") else 0
            return _resolve_python_module_path(suffix, rel, level, repo_files)
    return None


def _discover_python_edges(
    root: Path,
    repo_files: set[str],
    texts: dict[str, str],
) -> list[dict[str, str]]:
    edges: list[dict[str, str]] = []
    script_by_stem = {
        Path(path).stem: path for path in sorted(repo_files) if path.startswith("scripts/") and path.endswith(".py")
    }
    json_by_basename = _build_json_lookup(repo_files)
    direct_imports_by_file: dict[str, set[str]] = {}
    facade_delegates: list[tuple[str, str]] = []

    for rel in sorted(repo_files):
        if not rel.endswith(".py"):
            continue
        source = texts.get(rel)
        if source is None:
            source = _read_bounded_text(root / rel)
            texts[rel] = source
        if not source:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        is_validator_file = (
            "validate_" in source or "_load_json" in source or "build_graph" in source or "build_inventory" in source
        )
        is_generator_file = "write_text(" in source or "json.dump" in source or "DEFAULT_OUTPUT" in source
        is_lazy_facade = rel.endswith("/__init__.py") and ("__all__" in source or "globals()[" in source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                base_mod = node.module or ""
                candidates: list[tuple[str | None, str]] = [
                    (_resolve_python_module_path(base_mod, rel, node.level, repo_files), base_mod or ".")
                ]
                for alias in node.names:
                    combined = f"{base_mod}.{alias.name}" if base_mod else alias.name
                    candidates.append((_resolve_python_module_path(combined, rel, node.level, repo_files), combined))
                for target, label in candidates:
                    if target and target != rel:
                        stmt = f"from {label} import" if node.level == 0 else f"from .{label} import"
                        edges.append(_edge(rel, target, "IMPORT", stmt))
                        direct_imports_by_file.setdefault(rel, set()).add(target)
                        if rel.startswith("scripts/") and target.startswith("scripts/"):
                            edges.append(_edge(rel, target, "CALL", f"{Path(target).stem}()"))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    target = _resolve_python_module_path(alias.name, rel, 0, repo_files)
                    if target is None and rel.startswith("scripts/"):
                        target = _resolve_python_module_path(f"scripts.{alias.name}", rel, 0, repo_files)
                    if target and target != rel:
                        edges.append(_edge(rel, target, "IMPORT", f"import {alias.name}"))
                        direct_imports_by_file.setdefault(rel, set()).add(target)
                        if rel.startswith("scripts/") and target.startswith("scripts/"):
                            edges.append(_edge(rel, target, "CALL", f"{Path(target).stem}()"))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith(".json"):
                target = _resolve_json_reference(node.value, repo_files, json_by_basename)
                if target:
                    if is_generator_file and ("DEFAULT_OUTPUT" in source or "write_text" in source):
                        edges.append(_edge(rel, target, "GENERATOR", Path(target).name))
                    if is_validator_file:
                        edges.append(_edge(rel, target, "VALIDATOR", Path(target).name))
            elif isinstance(node, ast.Call):
                dyn_target = _extract_dynamic_import_target(node, rel, repo_files)
                if dyn_target and dyn_target != rel:
                    edges.append(_edge(rel, dyn_target, "IMPORT", "importlib.import_module"))
                    direct_imports_by_file.setdefault(rel, set()).add(dyn_target)
                    if is_lazy_facade:
                        facade_delegates.append((rel, dyn_target))
                if script_by_stem and isinstance(node.func, ast.Attribute):
                    cur: ast.expr = node.func.value
                    while isinstance(cur, ast.Attribute):
                        target_script = script_by_stem.get(cur.attr)
                        if target_script and target_script != rel:
                            edges.append(_edge(rel, target_script, "CALL", f"{cur.attr}.{node.func.attr}()"[:48]))
                        cur = cur.value
                    if isinstance(cur, ast.Name):
                        target_script = script_by_stem.get(cur.id)
                        if target_script and target_script != rel:
                            edges.append(_edge(rel, target_script, "CALL", f"{cur.id}.{node.func.attr}()"[:48]))
    for facade_rel, delegate_rel in facade_delegates:
        edges.extend(
            _edge(facade_rel, reexported, "IMPORT", f"re-export:{Path(delegate_rel).stem}")
            for reexported in sorted(direct_imports_by_file.get(delegate_rel, set()))
            if reexported != facade_rel
        )
    return edges


def _discover_rust_and_ffi_edges(
    root: Path,
    repo_files: set[str],
    texts: dict[str, str],
) -> list[dict[str, str]]:
    edges: list[dict[str, str]] = []
    cargo_manifests = sorted(p for p in repo_files if Path(p).name == "Cargo.toml")
    crate_dirs: dict[str, str] = {}
    for manifest in cargo_manifests:
        raw = texts.setdefault(manifest, _read_bounded_text(root / manifest))
        if not raw:
            continue
        parsed: dict[str, object]
        try:
            parsed = cast(dict[str, object], tomllib.loads(raw))
        except tomllib.TOMLDecodeError:
            parsed = {}
        parent_dir = str(Path(manifest).parent).replace("\\", "/")
        crate_dir = "" if parent_dir == "." else parent_dir
        pkg_obj = parsed.get("package")
        if isinstance(pkg_obj, dict):
            pkg_map = cast(dict[str, object], pkg_obj)
            pkg_name = pkg_map.get("name")
            if isinstance(pkg_name, str):
                crate_dirs[pkg_name.replace("-", "_")] = crate_dir
        ws_obj = parsed.get("workspace")
        if isinstance(ws_obj, dict):
            members_obj = cast(dict[str, object], ws_obj).get("members")
            if isinstance(members_obj, list):
                for member in cast(list[object], members_obj):
                    if isinstance(member, str):
                        member_toml = _normalize(
                            f"{crate_dir}/{member}/Cargo.toml" if crate_dir else f"{member}/Cargo.toml"
                        )
                        if member_toml in repo_files:
                            edges.append(_edge(manifest, member_toml, "PACKAGE", member))
        if "features" in parsed:
            lib_rs = f"{crate_dir}/src/lib.rs" if crate_dir else "src/lib.rs"
            if lib_rs in repo_files:
                edges.append(_edge(manifest, lib_rs, "CARGO_FEATURE", "[features]"))

    mod_re = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", re.MULTILINE)
    pub_use_re = re.compile(r"pub\s+use\s+([A-Za-z_][A-Za-z0-9_]*)::[A-Za-z0-9_]+\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
    ffi_symbol_re = re.compile(r"\b(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    ffi_sources: dict[str, set[str]] = {}
    serde_files_by_crate: dict[str, list[str]] = {}
    schema_files_by_crate: dict[str, list[str]] = {}

    for rel in sorted(repo_files):
        if not rel.endswith((".rs", ".c", ".h", ".go")):
            continue
        text = texts.setdefault(rel, _read_bounded_text(root / rel))
        if not text:
            continue
        if rel.endswith(".rs"):
            parent = str(Path(rel).parent).replace("\\", "/")
            stem = Path(rel).stem
            for mod_name in mod_re.findall(text):
                for cand in (
                    f"{parent}/{stem}/{mod_name}.rs",
                    f"{parent}/{stem}/{mod_name}/mod.rs",
                    f"{parent}/{mod_name}.rs",
                    f"{parent}/{mod_name}/mod.rs",
                ):
                    norm = _normalize(cand)
                    if norm in repo_files:
                        edges.append(_edge(rel, norm, "IMPORT", f"mod {mod_name}"))
                        break

            crate_prefix = rel.split("/src/", 1)[0] if "/src/" in rel else ""
            if "serde::Serialize" in text or "serde::{" in text:
                serde_files_by_crate.setdefault(crate_prefix, []).append(rel)
            if Path(rel).stem == "schema" or "SchemaRegistry" in text or "BinarySchemaId" in text:
                schema_files_by_crate.setdefault(crate_prefix, []).append(rel)

            if "fn main(" in text:
                lib_rs = f"{crate_prefix}/src/lib.rs" if crate_prefix else "src/lib.rs"
                lib_text = texts.setdefault(lib_rs, _read_bounded_text(root / lib_rs)) if lib_rs in repo_files else ""
                aliases = {alias: target_mod for target_mod, alias in pub_use_re.findall(lib_text)}
                for fn_name, target_mod in aliases.items():
                    if fn_name in text:
                        for cand in (f"{crate_prefix}/src/{target_mod}/mod.rs", f"{crate_prefix}/src/{target_mod}.rs"):
                            norm = _normalize(cand)
                            if norm in repo_files:
                                edges.append(_edge(rel, norm, "ENTRY_POINT", "fn main"))
                                break
                if not aliases:
                    for mod_name in mod_re.findall(text):
                        for cand in (f"{crate_prefix}/src/{mod_name}/mod.rs", f"{crate_prefix}/src/{mod_name}.rs"):
                            norm = _normalize(cand)
                            if norm in repo_files:
                                edges.append(_edge(rel, norm, "ENTRY_POINT", "fn main"))

        is_ffi = (
            "/ffi" in rel
            or "#[pyfunction]" in text
            or "#[no_mangle]" in text
            or 'extern "C"' in text
            or 'import "C"' in text
        )
        if is_ffi:
            syms = {
                sym
                for sym in ffi_symbol_re.findall(text)
                if sym.startswith(("aegis_", "ffi_")) or "#[pyfunction]" in text or 'extern "C"' in text
            }
            for const_match in re.findall(r"\b(ffi_[a-zA-Z0-9_]+|aegis_[a-zA-Z0-9_]+)\b", text):
                syms.add(const_match)
            if syms:
                ffi_sources[rel] = {s for s in syms if len(s) >= 6 and s not in {"new", "default", "run"}}

    for crate_prefix, serde_files in serde_files_by_crate.items():
        schemas = schema_files_by_crate.get(crate_prefix, [])
        for sfile in serde_files:
            for schfile in schemas:
                if sfile != schfile:
                    edges.append(_edge(sfile, schfile, "SERIALIZATION", "serde::"))
                    edges.append(_edge(schfile, sfile, "SCHEMA", "serde::Serialize"))

    if ffi_sources:
        for caller in sorted(repo_files):
            if not caller.endswith((".py", ".ts", ".js", ".go")) or caller.startswith("tests/"):
                continue
            caller_text = texts.setdefault(caller, _read_bounded_text(root / caller))
            if not caller_text:
                continue
            for ffi_file, syms in ffi_sources.items():
                for sym in sorted(syms):
                    if sym in caller_text:
                        edges.append(_edge(caller, ffi_file, "FFI", sym))
                        break
    return edges


def _discover_manifest_and_workflow_edges(
    root: Path,
    repo_files: set[str],
    texts: dict[str, str],
) -> list[dict[str, str]]:
    edges: list[dict[str, str]] = []
    if "pyproject.toml" in repo_files:
        raw = texts.setdefault("pyproject.toml", _read_bounded_text(root / "pyproject.toml"))
        cfg: dict[str, object]
        try:
            cfg = cast(dict[str, object], tomllib.loads(raw)) if raw else {}
        except tomllib.TOMLDecodeError:
            cfg = {}
        proj_obj = cfg.get("project")
        proj_map = cast(dict[str, object], proj_obj) if isinstance(proj_obj, dict) else {}
        pkg_raw = str(proj_map.get("name", ""))
        pkg_dir = pkg_raw.replace("-", "_")
        if pkg_dir:
            edges.extend(
                _edge("pyproject.toml", rel, "PACKAGE", pkg_raw)
                for rel in sorted(repo_files)
                if rel.startswith(f"{pkg_dir}/") and rel.endswith(".py") and rel.count("/") == 1
            )
        tool_obj = cfg.get("tool")
        tool_map = cast(dict[str, object], tool_obj) if isinstance(tool_obj, dict) else {}
        pytest_obj = tool_map.get("pytest")
        pytest_map = cast(dict[str, object], pytest_obj) if isinstance(pytest_obj, dict) else {}
        ini_obj = pytest_map.get("ini_options")
        ini_map = cast(dict[str, object], ini_obj) if isinstance(ini_obj, dict) else {}
        testpaths_obj = ini_map.get("testpaths")
        if isinstance(testpaths_obj, list):
            for tp in cast(list[object], testpaths_obj):
                if isinstance(tp, str):
                    tp_norm = _normalize(tp).rstrip("/")
                    edges.extend(
                        _edge("pyproject.toml", rel, "CONFIG", "[tool.pytest")
                        for rel in sorted(repo_files)
                        if rel.startswith(f"{tp_norm}/") and rel.endswith(".py")
                    )

    for manifest in sorted(repo_files):
        name = Path(manifest).name
        if name == "package.json":
            raw = texts.setdefault(manifest, _read_bounded_text(root / manifest))
            pkg_obj: object
            try:
                pkg_obj = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                pkg_obj = {}
            if isinstance(pkg_obj, dict):
                pkg_map = cast(dict[str, object], pkg_obj)
                parent = str(Path(manifest).parent).replace("\\", "/")
                prefix = "" if parent == "." else f"{parent}/"
                main_entry = pkg_map.get("main")
                if isinstance(main_entry, str):
                    candidate = _normalize(f"{prefix}{main_entry}")
                    if candidate in repo_files:
                        edges.append(_edge(manifest, candidate, "PACKAGE", str(pkg_map.get("name", "node"))))
                edges.extend(
                    _edge(manifest, rel, "CONFIG", "scripts.test")
                    for rel in sorted(repo_files)
                    if rel.startswith(prefix) and rel.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js"))
                )
        elif name == "go.mod":
            parent = str(Path(manifest).parent).replace("\\", "/")
            prefix = "" if parent == "." else f"{parent}/"
            edges.extend(
                _edge(manifest, rel, "TEST", "go test")
                for rel in sorted(repo_files)
                if rel.startswith(prefix) and rel.endswith("_test.go")
            )

    for wf in sorted(repo_files):
        if not wf.startswith(".github/workflows/") or not wf.endswith((".yml", ".yaml")):
            continue
        wf_text = texts.setdefault(wf, _read_bounded_text(root / wf))
        if "pytest" in wf_text:
            edges.extend(
                _edge(wf, rel, "WORKFLOW", "pytest tests")
                for rel in sorted(repo_files)
                if rel.startswith("tests/") and rel.endswith(".py")
            )
        if "cargo test" in wf_text:
            edges.extend(
                _edge(wf, rel, "WORKFLOW", "cargo test")
                for rel in sorted(repo_files)
                if rel.endswith(".rs")
                and ("/tests/" in rel or "#[cfg(test)]" in texts.setdefault(rel, _read_bounded_text(root / rel)))
            )
    return edges


_DISCOVERY_CACHE: dict[tuple[str, tuple[tuple[str, int, int], ...]], list[dict[str, str]]] = {}


def _discover_repository_edges(root: Path) -> list[dict[str, str]]:
    repo_files, stats_key = _iter_repo_files_with_stats(root)
    cache_key = (str(root), stats_key)
    cached = _DISCOVERY_CACHE.get(cache_key)
    if cached is not None:
        return [dict(edge) for edge in cached]
    texts: dict[str, str] = {}
    edges: list[dict[str, str]] = []
    edges.extend(_discover_python_edges(root, repo_files, texts))
    edges.extend(_discover_rust_and_ffi_edges(root, repo_files, texts))
    edges.extend(_discover_manifest_and_workflow_edges(root, repo_files, texts))
    if len(_DISCOVERY_CACHE) >= 8:
        _DISCOVERY_CACHE.clear()
    _DISCOVERY_CACHE[cache_key] = [dict(edge) for edge in edges]
    return edges


def _declared_edges(mapping: dict[str, object], *, root: Path = ROOT) -> list[dict[str, str]]:
    """Return edges backed by S2 mapping records plus discovered repository seams."""

    edges = _mapping_edges(mapping)
    edges.extend(_discover_repository_edges(root))
    deduplicated = {(edge["from"], edge["to"], edge["type"], edge["evidence"]): edge for edge in edges}
    return [deduplicated[key] for key in sorted(deduplicated)]


def _path_set(
    inventory: dict[str, object], graph: dict[str, object], edges: list[dict[str, str]], *, root: Path = ROOT
) -> tuple[set[str], set[str]]:
    known: set[str] = set()
    retained: set[str] = set()
    items_obj = inventory.get("items", [])
    if type(items_obj) is list:
        for raw_item in cast(list[object], items_obj):
            if type(raw_item) is dict:
                item = cast(dict[str, object], raw_item)
                path = _normalize(str(item.get("path", "")))
                if path:
                    known.add(path)
                    retained.add(path)
    for section in ("code", "surfaces"):
        values_obj = graph.get(section, [])
        if type(values_obj) is list:
            for raw_value in cast(list[object], values_obj):
                if type(raw_value) is dict:
                    path = _normalize(str(cast(dict[str, object], raw_value).get("path", "")))
                    if path:
                        known.add(path)
    candidate_paths = {_normalize(edge[key]) for edge in edges for key in ("from", "to")} - known
    for path in candidate_paths:
        if path and (root / path).exists():
            known.add(path)
    return known, retained


def _surface_dependency_snapshot(
    inventory: dict[str, object], mapping: dict[str, object]
) -> tuple[dict[str, list[str]], set[str], set[str], list[str]]:
    """Return path-to-surfaces plus mapped/unknown IDs from the S2 report.

    Inventory membership only establishes that a surface is retained.  A
    surface is dependency-mapped only when its S2 record is verified; every
    other inventory ID is conservatively unknown, including stale or omitted
    entries in the mapping artifact.
    """

    path_to_ids: dict[str, list[str]] = {}
    inventory_ids: set[str] = set()
    inv_items = inventory.get("items", [])
    if isinstance(inv_items, list):
        for raw_item in cast(list[object], inv_items):
            if type(raw_item) is not dict:
                continue
            item = cast(dict[str, object], raw_item)
            surface_id = str(item.get("stable_id", ""))
            path = _normalize(str(item.get("path", "")))
            if not surface_id or not path:
                continue
            inventory_ids.add(surface_id)
            path_to_ids.setdefault(path, []).append(surface_id)

    mapped_ids: set[str] = set()
    records_obj = mapping.get("records", [])
    if type(records_obj) is list:
        for raw_record in cast(list[object], records_obj):
            if type(raw_record) is not dict:
                continue
            record = cast(dict[str, object], raw_record)
            surface_id = str(record.get("surface_id", ""))
            if surface_id in inventory_ids and record.get("verification_status") == "VERIFIED":
                mapped_ids.add(surface_id)

    unknown_list = mapping.get("unknown_surface_ids", [])
    declared_unknown: set[str] = (
        {value for value in cast(list[object], unknown_list) if isinstance(value, str)}
        if isinstance(unknown_list, list)
        else set()
    )
    unknown_ids = (inventory_ids - mapped_ids) | (declared_unknown & inventory_ids)
    unknown_paths = sorted(path for path, ids in path_to_ids.items() if set(ids) & unknown_ids)
    for ids in path_to_ids.values():
        ids.sort()
    return path_to_ids, mapped_ids, unknown_ids, unknown_paths


def _path_dependency_states(
    paths: list[str],
    path_to_ids: dict[str, list[str]],
    unknown_ids: set[str],
    dynamic_paths: set[str],
) -> dict[str, str]:
    states: dict[str, str] = {}
    for path in paths:
        if path in dynamic_paths:
            states[path] = "DYNAMIC"
            continue
        surface_ids = set(path_to_ids.get(path, []))
        if not surface_ids:
            states[path] = "NOT_IN_INVENTORY"
        elif surface_ids & unknown_ids:
            states[path] = "PARTIALLY_MAPPED" if surface_ids - unknown_ids else "UNMAPPED"
        else:
            states[path] = "MAPPED"
    return states


def _dynamic_edge_paths(paths: list[str], *, root: Path = ROOT) -> list[str]:
    dynamic: list[str] = []
    for path in paths:
        absolute = root / path
        if not absolute.is_file():
            continue
        try:
            text = absolute.read_text(encoding="utf-8")
        except OSError, UnicodeError:
            dynamic.append(path)
            continue
        if any(marker in text for marker in _DYNAMIC_MARKERS):
            dynamic.append(path)
    return sorted(dynamic)


def _adjacency(edges: list[dict[str, str]]) -> dict[str, list[dict[str, str]]]:
    adjacency: dict[str, list[dict[str, str]]] = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge)
    return {
        path: sorted(values, key=lambda item: (item["to"], item["type"], item["evidence"]))
        for path, values in adjacency.items()
    }


def _reach(seed_paths: list[str], adjacency: dict[str, list[dict[str, str]]]) -> tuple[list[str], list[dict[str, str]]]:
    visited = set(seed_paths)
    queue: deque[str] = deque(seed_paths)
    traversed: list[dict[str, str]] = []
    while queue:
        current = queue.popleft()
        for edge in adjacency.get(current, []):
            traversed.append(edge)
            target = edge["to"]
            if target not in visited:
                visited.add(target)
                queue.append(target)
    return sorted(visited), sorted(
        traversed, key=lambda item: (item["from"], item["to"], item["type"], item["evidence"])
    )


def _critical_audit(mapping: dict[str, object], adjacency: dict[str, list[dict[str, str]]]) -> dict[str, object]:
    records = mapping.get("records", [])
    checked: list[str] = []
    false_negatives: list[dict[str, object]] = []
    if type(records) is not list:
        return {
            "status": "NOT_EVALUATED_INVALID_MAPPING",
            "structural_critical_reachability_status": "NOT_EVALUATED_INVALID_MAPPING",
            "checked_mapping_record_count": 0,
            "checked_surface_ids": [],
            "scope": "DECLARED_CRITICAL_HIGH_RECORDS",
            "unknown_surfaces_excluded_from_structural_audit": True,
            "unknown_surfaces_fail_closed_by_widen": True,
            "false_negatives": [],
        }
    for raw_record in cast(list[object], records):
        if type(raw_record) is not dict:
            continue
        record = cast(dict[str, object], raw_record)
        values = {
            str(record.get(key, "UNKNOWN")).upper() for key in ("risk", "security_criticality", "release_criticality")
        }
        if not values.intersection(CRITICAL_VALUES):
            continue
        surface_id = str(record.get("surface_id", "UNKNOWN_SURFACE"))
        checked.append(surface_id)
        sources = record.get("source_subjects", [])
        tests = record.get("test_subjects", [])
        source_paths = (
            sorted({_subject_path(str(item)) for item in cast(list[object], sources)})
            if isinstance(sources, list)
            else []
        )
        test_paths = (
            sorted({_subject_path(str(item)) for item in cast(list[object], tests)}) if isinstance(tests, list) else []
        )
        reachable: set[str] = set()
        for source_path in source_paths:
            reached, _ = _reach([source_path], adjacency)
            reachable.update(reached)
        missing = sorted(set(test_paths) - reachable)
        if missing:
            false_negatives.append({"surface_id": surface_id, "missing_test_paths": missing})
    status = "COMPLETE_ZERO_MAPPED_SCOPE" if not false_negatives else "CRITICAL_FALSE_NEGATIVE_MAPPED_SCOPE"
    return {
        # ``status`` remains as a compatibility alias; the scoped field is the
        # authoritative name and cannot be read as an observed FN result.
        "status": status,
        "structural_critical_reachability_status": status,
        "checked_mapping_record_count": len(checked),
        "checked_surface_ids": sorted(checked),
        "scope": "DECLARED_CRITICAL_HIGH_RECORDS",
        "unknown_surfaces_excluded_from_structural_audit": True,
        "unknown_surfaces_fail_closed_by_widen": True,
        "false_negatives": false_negatives,
    }


def _is_test_or_bench_path(root: Path, rel_path: str) -> bool:
    norm = _normalize(rel_path)
    name = Path(norm).name
    parts = set(Path(norm).parts)
    if parts & {"tests", "test", "__tests__", "spec", "benches", "Tests"}:
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(_TEST_FILE_SUFFIXES):
        return True
    if norm.endswith(".rs"):
        snippet = _read_bounded_text(root / norm)
        return "#[cfg(test)]" in snippet
    return False


def _synthesize_external_inventory_and_graph(
    root: Path,
    repo_files: set[str],
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    items = [{"stable_id": f"EXT-{idx:04d}", "path": rel, "kind": "FILE"} for idx, rel in enumerate(sorted(repo_files))]
    inventory: dict[str, object] = {
        "source_head": "EXTERNAL_WORKSPACE",
        "source_tree_sha256": _stable_hash(sorted(repo_files)),
        "items": items,
    }
    graph: dict[str, object] = {
        "source_tree_sha256": inventory["source_tree_sha256"],
        "code": sorted(repo_files),
        "surfaces": [],
    }
    mapping: dict[str, object] = {
        "records": [],
        "unknown_surface_ids": [],
        "artifact_hash": _stable_hash({"external_root": str(root.name)}),
    }
    return inventory, graph, mapping


def build_closure(
    changed_paths: list[str] | tuple[str, ...] = (),
    mapping_path: Path | None = DEFAULT_MAPPING,
    inventory: dict[str, object] | None = None,
    *,
    root: Path = ROOT,
) -> dict[str, object]:
    resolved_root = root.expanduser().resolve()
    if resolved_root == ROOT and inventory is None and mapping_path is not None:
        inventory = _inventory.build_inventory()
        graph = _claim_graph.build_graph(inventory=inventory)
        mapping = _load_json(mapping_path)
    elif resolved_root == ROOT and inventory is not None and mapping_path is not None:
        graph = _claim_graph.build_graph(inventory=inventory)
        mapping = _load_json(mapping_path)
    else:
        repo_files = _iter_repo_files(resolved_root)
        syn_inv, syn_graph, syn_map = _synthesize_external_inventory_and_graph(resolved_root, repo_files)
        inventory = syn_inv if inventory is None else inventory
        graph = syn_graph
        external_mapping_candidate: Path | None
        if mapping_path is None:
            external_mapping_candidate = None
        elif mapping_path.expanduser().resolve() == DEFAULT_MAPPING.expanduser().resolve():
            candidate = resolved_root / "quality/registry/current_s2_mapping.json"
            external_mapping_candidate = candidate if candidate.is_file() else None
        else:
            external_mapping_candidate = mapping_path if mapping_path.is_file() else None
        mapping = _load_json(external_mapping_candidate) if external_mapping_candidate is not None else syn_map
    edges = _declared_edges(mapping, root=resolved_root)
    known_paths, retained_paths = _path_set(inventory, graph, edges, root=resolved_root)
    path_to_ids, _mapped_surface_ids, unknown_surface_ids, unknown_surface_paths = _surface_dependency_snapshot(
        inventory, mapping
    )
    paths = sorted({_normalize(path) for path in changed_paths if path.strip()})
    dynamic_paths = _dynamic_edge_paths(paths, root=resolved_root)
    path_dependency_states = _path_dependency_states(paths, path_to_ids, unknown_surface_ids, set(dynamic_paths))
    unknown_repository_paths = sorted(path for path in paths if path not in path_to_ids)
    unknown_paths = unknown_repository_paths
    changed_unmapped_surface_ids = sorted(
        surface_id
        for path in paths
        if path_dependency_states.get(path) in {"UNMAPPED", "PARTIALLY_MAPPED"}
        for surface_id in path_to_ids.get(path, [])
        if surface_id in unknown_surface_ids
    )
    changed_unmapped_surface_paths = sorted(
        path for path, state in path_dependency_states.items() if state in {"UNMAPPED", "PARTIALLY_MAPPED"}
    )
    adjacency = _adjacency(edges)
    reached_paths, traversed_edges = _reach(paths, adjacency)
    widened = bool(unknown_repository_paths or dynamic_paths or changed_unmapped_surface_paths or not paths)
    if widened:
        closure_paths = sorted(retained_paths)
        traversed_edges = []
        closure_status = "WIDENED_ALL_RETAINED"
    else:
        closure_paths = sorted(set(reached_paths) & known_paths)
        closure_status = "EXACT_CONTRACT_CLOSURE_SHADOW"
    critical_audit = _critical_audit(mapping, adjacency)
    test_paths = sorted(path for path in closure_paths if _is_test_or_bench_path(resolved_root, path))
    payload: dict[str, object] = {
        "schema": SCHEMA,
        "phase": PHASE,
        "mode": MODE,
        "status": "AFFECTED_CLOSURE_PLAN_ONLY_SELECTION_DISABLED",
        "direct_cutover": "PROHIBITED",
        "source_head": str(inventory["source_head"]),
        "source_tree_sha256": str(graph["source_tree_sha256"]),
        "changed_paths": paths,
        "known_paths": sorted(known_paths),
        "unknown_paths": unknown_paths,
        "unknown_repository_paths": unknown_repository_paths,
        "unknown_surface_ids": sorted(unknown_surface_ids),
        "unknown_surface_paths": unknown_surface_paths,
        "changed_unmapped_surface_ids": changed_unmapped_surface_ids,
        "changed_unmapped_surface_paths": changed_unmapped_surface_paths,
        "path_dependency_states": path_dependency_states,
        "dynamic_edge_paths": dynamic_paths,
        "closure_status": closure_status,
        "unknown_dependency_policy": UNKNOWN_POLICY,
        "plan_widened": widened,
        "closure_paths": closure_paths,
        "affected_test_paths": test_paths,
        "traversed_edges": traversed_edges,
        "edge_types": sorted({edge["type"] for edge in edges}),
        "critical_audit": critical_audit,
        "shadow_selection": {
            "would_run_item_ids": sorted(
                str(cast(dict[str, object], item)["stable_id"])
                for item in cast(list[object], inventory.get("items", []))
                if isinstance(item, dict) and _normalize(str(cast(dict[str, object], item)["path"])) in closure_paths
            ),
            "would_reuse_item_ids": [],
            "would_skip_item_ids": [],
            "execution": "NOT_EXECUTED",
            "authority": "RETAINED_LEGACY_AUTHORITY",
        },
        "provenance": {
            "source_sha": str(inventory["source_head"]),
            "origin_main_sha": _git_ref("origin/main"),
            "inventory_source_tree_sha256": str(inventory["source_tree_sha256"]),
            "claim_graph_source_tree_sha256": str(graph["source_tree_sha256"]),
            "mapping_artifact_hash": str(mapping.get("artifact_hash", "NOT_AVAILABLE")),
            "edge_digest": _stable_hash(edges),
            "environment": {
                "python": platform.python_version(),
                "implementation": platform.python_implementation(),
                "os": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "executable": Path(sys.executable).name,
            },
            "validator": "scripts/aese_affected_closure.py",
            "evidence_class": "PLANNING_ONLY",
            "claim_scope": "LOCAL_CHECKOUT_ONLY",
            "promotion": "DISABLED_IN_SHADOW",
        },
        "limitations": [
            "This is a deterministic shadow closure; it never controls execution.",
            "Unknown repository paths, unmapped inventory surfaces and dynamic edges widen to every retained inventory item.",
            "Structural critical reachability covers only declared mapped records; observed test false negatives are not measured here.",
        ],
    }
    payload["reproducible_hash"] = _stable_hash(
        {
            "source_tree_sha256": payload["source_tree_sha256"],
            "mapping_artifact_hash": mapping.get("artifact_hash", "NOT_AVAILABLE"),
            "changed_paths": paths,
            "closure_status": closure_status,
            "closure_paths": closure_paths,
            "traversed_edges": traversed_edges,
            "critical_audit": critical_audit,
        }
    )
    payload["artifact_hash"] = _stable_hash({key: value for key, value in payload.items() if key != "artifact_hash"})
    return payload


def validate_closure(actual: dict[str, object], expected: dict[str, object]) -> list[str]:
    if type(actual) is not dict or type(expected) is not dict:
        return ["closure plans must be canonical dictionaries"]
    errors: list[str] = []
    if set(actual) != set(expected):
        errors.append("root schema keys differ")
    # A recorded plan is historical evidence.  Checkout commit, environment,
    # and worktree provenance may legitimately change after a docs-only commit;
    # stable closure inputs/outputs must not.  Keep the provenance in the
    # artifact and verify its own content hash independently.
    volatile = {"artifact_hash", "source_head", "provenance"}
    errors.extend(f"{key} differs" for key in expected if key not in volatile and actual.get(key) != expected.get(key))
    recorded_hash = actual.get("artifact_hash")
    recomputed_hash = _stable_hash({key: value for key, value in actual.items() if key != "artifact_hash"})
    if recorded_hash != recomputed_hash:
        errors.append("artifact_hash is not self-consistent")
    critical_audit = actual.get("critical_audit")
    if not isinstance(critical_audit, dict):
        errors.append("structural critical reachability audit is missing")
    elif (
        cast(dict[str, object], critical_audit).get("structural_critical_reachability_status")
        != "COMPLETE_ZERO_MAPPED_SCOPE"
    ):
        errors.append("structural critical reachability audit is not complete for mapped scope")
    if actual.get("plan_widened") and actual.get("closure_status") != "WIDENED_ALL_RETAINED":
        errors.append("widened plan is not explicitly widened")
    if actual.get("changed_unmapped_surface_paths") and actual.get("plan_widened") is not True:
        errors.append("changed unmapped surfaces must widen")
    if actual.get("unknown_repository_paths") and actual.get("plan_widened") is not True:
        errors.append("unknown repository paths must widen")
    return sorted(set(errors))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", action="append", default=[], help="changed repository path (repeatable)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="write the closure plan JSON")
    parser.add_argument(
        "--ast-backed",
        action="store_true",
        help="build the AST-backed affected closure (IMPORT/CALL/TEST with fail-closed widening on DYNAMIC/FFI/CONFIG/UNKNOWN)",
    )
    args = parser.parse_args()
    changed_paths = args.path or ["core/rust/src/gt96.rs"]
    plan = build_ast_backed_closure(changed_paths) if args.ast_backed else build_closure(changed_paths)
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": plan["status"],
                "closure_status": plan["closure_status"],
                "plan_widened": plan["plan_widened"],
                "critical_audit": cast(dict[str, object], plan["critical_audit"])["status"],
                "reproducible_hash": plan["reproducible_hash"],
                "artifact_hash": plan["artifact_hash"],
            },
            sort_keys=True,
        )
    )
    return 0


# ── Phase P2 AST-Backed Affected Closure (IMPORT/CALL/TEST + Fail-Closed Widening) ──

AST_CLOSURE_SCHEMA: Final[str] = "aese-ast-affected-closure-v2"
_WIDEN_ALWAYS_CATEGORIES: Final[frozenset[str]] = frozenset(
    {"DYNAMIC", "FFI", "CONFIG", "WORKFLOW", "SCHEMA", "CARGO_FEATURE", "PACKAGE", "SYNTAX_ERROR", "UNKNOWN"}
)
_RUST_USE_STMT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[;\n{}])\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+([^;]+);",
    flags=re.MULTILINE,
)
_RUST_MOD_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
_RUST_PATH_ATTR_RE: Final[re.Pattern[str]] = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')
_RUST_BLOCK_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"/\*.*?\*/", flags=re.DOTALL)
_RUST_LINE_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"//[^\n]*")
_RUST_FFI_MARKERS: Final[tuple[str, ...]] = (
    "#[pyfunction]",
    "#[pymodule]",
    "#[pymethods]",
    "#[pyclass]",
    'extern "C"',
    "#[no_mangle]",
    "PyResult<",
)
_PY_FFI_MODULES: Final[frozenset[str]] = frozenset({"aegis_nerve", "ctypes", "cffi"})
_AST_SCAN_IGNORED_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "target",
        "node_modules",
        ".local",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "artifacts",
        "graphify-out",
        "htmlcov",
        "test-results",
    }
)


def _classify_non_code_widen_category(rel_path: str) -> str | None:
    norm = _normalize(rel_path)
    lower = norm.casefold()
    if lower.startswith(".github/workflows/") or lower.endswith((".yml", ".yaml")):
        return "WORKFLOW" if ".github/workflows/" in lower else "CONFIG"
    if lower.endswith("cargo.toml") or lower.endswith("cargo.lock"):
        return "CARGO_FEATURE" if lower.endswith("cargo.toml") else "PACKAGE"
    if lower in {"pyproject.toml", "setup.py", "setup.cfg", "package.json", "package-lock.json", "uv.lock"}:
        return "PACKAGE"
    if lower.endswith((".toml", ".ini", ".cfg", ".env")):
        return "CONFIG"
    if "schema" in lower and lower.endswith(".json"):
        return "SCHEMA"
    if lower.endswith(".json"):
        return "CONFIG"
    return None


def _is_ast_test_or_bench_path(rel_path: str) -> bool:
    norm = _normalize(rel_path).casefold()
    parts = norm.split("/")
    name = parts[-1] if parts else ""
    if any(seg in {"tests", "test", "benches", "fuzz"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith(("_test.py", "_tests.py", "_test.rs", "_bench.rs"))


def _iter_workspace_source_files(root: Path, *, max_files: int = 1200) -> tuple[list[str], bool]:
    """Deterministically enumerate repository Python and Rust files under `root`.

    Returns `(sorted_relative_paths, truncated)` so callers fail closed if `max_files` is hit.
    """

    resolved_root = root.resolve()
    collected: list[str] = []
    truncated = False
    stack: list[Path] = [resolved_root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        dirs_to_visit: list[Path] = []
        for entry in entries:
            if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                continue
            if entry.is_dir():
                if entry.name in _AST_SCAN_IGNORED_DIRS or entry.name.startswith((".", "target_")):
                    continue
                dirs_to_visit.append(entry)
            elif entry.is_file() and entry.suffix.casefold() in {".py", ".rs"}:
                if len(collected) >= max_files:
                    truncated = True
                    return sorted(collected), True
                rel = _normalize(entry.relative_to(resolved_root).as_posix())
                collected.append(rel)
        stack.extend(reversed(dirs_to_visit))
    return sorted(collected), truncated


def _resolve_python_module_to_file(
    module_name: str,
    *,
    importer_rel: str,
    level: int,
    py_file_set: set[str],
    module_index: dict[str, str],
) -> str | None:
    """Resolve an import target (absolute or relative) to an existing repo-relative `.py` file."""

    candidates: list[str] = []
    if level > 0:
        importer_parts = _normalize(importer_rel).split("/")
        # Package directory parts of importer
        pkg_parts = importer_parts[:-1]
        up = level - 1
        if up > len(pkg_parts):
            return None
        base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
        rel_parts = [seg for seg in module_name.split(".") if seg] if module_name else []
        full_parts = [*base_parts, *rel_parts]
        if full_parts:
            joined = "/".join(full_parts)
            candidates.extend((f"{joined}.py", f"{joined}/__init__.py"))
            if len(full_parts) >= 2:
                parent_joined = "/".join(full_parts[:-1])
                candidates.extend((f"{parent_joined}.py", f"{parent_joined}/__init__.py"))
    else:
        clean = module_name.strip(".")
        if not clean:
            return None
        if clean in module_index:
            return module_index[clean]
        # Walk prefixes (e.g., `aegis_cognition.verification.gate.verify_change_gate` -> `.../gate.py`)
        parts = clean.split(".")
        for end in range(len(parts), 0, -1):
            prefix = ".".join(parts[:end])
            if prefix in module_index:
                return module_index[prefix]
            slash = "/".join(parts[:end])
            candidates.extend(
                (
                    f"{slash}.py",
                    f"{slash}/__init__.py",
                    f"core/python/{slash}.py",
                    f"core/python/{slash}/__init__.py",
                    f"scripts/{slash}.py",
                )
            )
    for cand in candidates:
        norm_cand = _normalize(cand)
        if norm_cand in py_file_set:
            return norm_cand
    return None


def _build_python_module_index(py_files: Sequence[str]) -> dict[str, str]:
    index: dict[str, str] = {}
    for rel in py_files:
        norm = _normalize(rel)
        if not norm.endswith(".py"):
            continue
        no_ext = norm[:-3]
        if no_ext.endswith("/__init__"):
            mod_dotted = no_ext[: -len("/__init__")].replace("/", ".")
        else:
            mod_dotted = no_ext.replace("/", ".")
        if mod_dotted:
            index[mod_dotted] = norm
        if norm.startswith("core/python/"):
            sub = norm[len("core/python/") : -3]
            sub_mod = sub[: -len("/__init__")].replace("/", ".") if sub.endswith("/__init__") else sub.replace("/", ".")
            if sub_mod:
                index.setdefault(sub_mod, norm)
        if norm.startswith("scripts/") and "/" not in norm[len("scripts/") :]:
            script_stem = norm[len("scripts/") : -3]
            if script_stem:
                index.setdefault(f"scripts.{script_stem}", norm)
                index.setdefault(script_stem, norm)
    return index


def _strip_rust_comments(text: str) -> str:
    no_block = _RUST_BLOCK_COMMENT_RE.sub(" ", text)
    return _RUST_LINE_COMMENT_RE.sub("", no_block)


def _split_top_level_commas(expr: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in expr:
        if ch == "{":
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _expand_rust_use_tree(expr: str) -> list[list[str]]:
    """Recursively expand multi-line Rust `use` trees (`a::{b, c::{d, e as f}}`) into segment paths."""

    cleaned = " ".join(expr.split())
    if not cleaned:
        return []
    brace_open = cleaned.find("{")
    if brace_open == -1:
        no_alias = cleaned.split(" as ", 1)[0].strip()
        segs = [s.strip() for s in no_alias.split("::") if s.strip()]
        return [segs] if segs else []
    brace_close = cleaned.rfind("}")
    if brace_close <= brace_open:
        prefix = cleaned[:brace_open].rstrip(":").strip()
        segs = [s.strip() for s in prefix.split("::") if s.strip()]
        return [segs] if segs else []
    prefix_raw = cleaned[:brace_open].rstrip(":").strip()
    prefix_segs = [s.strip() for s in prefix_raw.split("::") if s.strip()]
    inner = cleaned[brace_open + 1 : brace_close]
    expanded: list[list[str]] = []
    for child in _split_top_level_commas(inner):
        expanded.extend([*prefix_segs, *child_segs] for child_segs in _expand_rust_use_tree(child))
    return expanded


def _discover_rust_crate_roots(rs_files: Sequence[str]) -> dict[str, str]:
    roots: dict[str, str] = {
        "aegis_nerve": "core/rust/src",
        "aegis_bench": "aegis-plugins/aegis-bench/src",
    }
    for rel in rs_files:
        norm = _normalize(rel)
        if "/src/" in norm:
            crate_dir = norm.split("/src/", 1)[0]
            crate_slug = crate_dir.rsplit("/", 1)[-1].replace("-", "_")
            if crate_slug:
                roots.setdefault(crate_slug, f"{crate_dir}/src")
    return roots


def _resolve_rust_module_to_file(
    crate_root_prefix: str,
    segments: Sequence[str],
    *,
    current_rel: str,
    origin: str,
    rs_file_set: set[str],
    crate_roots: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve `use crate::foo::bar`, `use super::...`, `use local_mod::...`, or workspace crate paths."""

    cleaned = [s for s in segments if s and s not in {"*", "self"}]
    if origin == "super":
        cur_parts = _normalize(current_rel).split("/")
        base_dir = cur_parts[:-2] if len(cur_parts) >= 2 else []
        target_parts = [*base_dir, *cleaned]
        for end in range(len(target_parts), 0, -1):
            joined = "/".join(target_parts[:end])
            for cand in (f"{joined}.rs", f"{joined}/mod.rs"):
                if cand in rs_file_set:
                    return cand
        return None
    if origin == "self":
        cur_parts = _normalize(current_rel).split("/")
        base_dir = cur_parts[:-1]
        if cur_parts and cur_parts[-1] not in {"mod.rs", "lib.rs", "main.rs"}:
            base_dir = [*base_dir, cur_parts[-1][:-3]]
        target_parts = [*base_dir, *cleaned]
        for end in range(len(target_parts), 0, -1):
            joined = "/".join(target_parts[:end])
            for cand in (f"{joined}.rs", f"{joined}/mod.rs"):
                if cand in rs_file_set:
                    return cand
        return None
    if origin == "crate":
        prefix = crate_root_prefix
    elif crate_roots and origin in crate_roots:
        prefix = crate_roots[origin]
    else:
        # Try sibling/local module inside the same crate (valid in Rust 2018+ e.g. `use stats::...;` inside lib.rs)
        local_segs = [origin, *cleaned]
        for end in range(len(local_segs), 0, -1):
            joined = "/".join(local_segs[:end])
            for cand in (
                f"{crate_root_prefix}/{joined}.rs" if crate_root_prefix else f"{joined}.rs",
                f"{crate_root_prefix}/{joined}/mod.rs" if crate_root_prefix else f"{joined}/mod.rs",
            ):
                norm_c = _normalize(cand)
                if norm_c in rs_file_set:
                    return norm_c
        return None
    for end in range(len(cleaned), 0, -1):
        joined = "/".join(cleaned[:end])
        for cand in (
            f"{prefix}/{joined}.rs" if prefix else f"{joined}.rs",
            f"{prefix}/{joined}/mod.rs" if prefix else f"{joined}/mod.rs",
        ):
            norm_c = _normalize(cand)
            if norm_c in rs_file_set:
                return norm_c
    lib_cand = _normalize(f"{prefix}/lib.rs" if prefix else "lib.rs")
    if lib_cand in rs_file_set:
        return lib_cand
    return None


def _rust_crate_src_prefix(rel_path: str) -> str:
    norm = _normalize(rel_path)
    if "/src/" in norm:
        return norm.split("/src/", 1)[0] + "/src"
    if norm.startswith("core/rust/"):
        return "core/rust/src"
    if norm.startswith("fuzz/"):
        return "core/rust/src"
    return norm.rsplit("/", 1)[0] if "/" in norm else ""


_AST_CLOSURE_CACHE: dict[
    tuple[str, int, tuple[tuple[str, int, int], ...]],
    tuple[list[dict[str, str]], dict[str, str], dict[str, object]],
] = {}


def _source_files_stat_key(root: Path, rel_paths: Sequence[str]) -> tuple[tuple[str, int, int], ...]:
    stats: list[tuple[str, int, int]] = []
    for rel in rel_paths:
        try:
            st = (root / rel).stat()
            stats.append((rel, int(st.st_size), int(st.st_mtime_ns)))
        except OSError:
            stats.append((rel, -1, -1))
    return tuple(stats)


def extract_ast_closure_edges(
    root: Path = ROOT,
    *,
    max_files: int = 1200,
) -> tuple[list[dict[str, str]], dict[str, str], dict[str, object]]:
    """Extract canonical `IMPORT`, `CALL`, and `TEST` edges from real Python/Rust AST + HypergraphEngine.

    Returns `(edges, path_hazards, stats)` where `path_hazards` maps paths with
    `DYNAMIC`, `FFI`, or `SYNTAX_ERROR` hazards so callers always widen fail-closed.
    """

    resolved_root = root.resolve()
    source_files, scan_truncated = _iter_workspace_source_files(resolved_root, max_files=max_files)
    cache_key = (str(resolved_root), max_files, _source_files_stat_key(resolved_root, source_files))
    cached = _AST_CLOSURE_CACHE.get(cache_key)
    if cached is not None:
        cached_edges, cached_hazards, cached_stats = cached
        return [dict(e) for e in cached_edges], dict(cached_hazards), dict(cached_stats)
    py_files = [p for p in source_files if p.endswith(".py")]
    rs_files = [p for p in source_files if p.endswith(".rs")]
    py_file_set = set(py_files)
    rs_file_set = set(rs_files)
    rust_crate_roots = _discover_rust_crate_roots(rs_files)
    module_index = _build_python_module_index(py_files)

    edges: list[dict[str, str]] = []
    path_hazards: dict[str, str] = {}
    py_defined_symbols: dict[str, set[str]] = {}
    py_imported_symbols: dict[str, dict[str, str]] = {}
    py_raw_calls: dict[str, set[tuple[str, str | None]]] = {}

    # 1. Optional HypergraphEngine cross-check (only EXTRACTED edges to avoid speculative name collisions)
    hypergraph_edges_added = 0
    hypergraph_backend = "python_ast_extractor"
    try:
        from aegis_cognition.hypergraph import build_workspace_hypergraph

        hg = build_workspace_hypergraph(
            resolved_root,
            include_globs=("aegis_cognition/**/*.py", "core/python/**/*.py", "core/rust/src/**/*.rs"),
            max_files=min(max_files, 400),
        )
        hypergraph_backend = "hypergraph_engine_ast_v1"
        for hedge in hg.hyperedges.values():
            if hedge.relation not in {"imports", "calls"} or hedge.provenance != "EXTRACTED":
                continue
            canonical_type = "IMPORT" if hedge.relation == "imports" else "CALL"
            for src_id in hedge.sources:
                src_node = hg.nodes.get(src_id)
                if src_node is None or not src_node.source_file:
                    continue
                src_file = _normalize(src_node.source_file)
                for tgt_id in hedge.targets:
                    tgt_node = hg.nodes.get(tgt_id)
                    if tgt_node is None or not tgt_node.source_file:
                        continue
                    tgt_file = _normalize(tgt_node.source_file)
                    if src_file == tgt_file:
                        continue
                    if canonical_type == "IMPORT":
                        edges.append(_edge(tgt_file, src_file, "IMPORT", f"hypergraph:{hedge.relation}"))
                    else:
                        edges.append(_edge(tgt_file, src_file, "CALL", f"hypergraph:{tgt_node.label}"))
                    hypergraph_edges_added += 1
        del hg
    except Exception:
        hypergraph_backend = "python_ast_extractor_only"

    # 2. Streaming Python AST pass across aegis_cognition/, core/python/, scripts/, tests/
    #    (never retains parsed ast.Module trees across files to keep peak RAM bounded)
    for rel in py_files:
        abs_path = resolved_root / rel
        try:
            text = abs_path.read_text(encoding="utf-8")
        except OSError, UnicodeError:
            path_hazards[rel] = "SYNTAX_ERROR"
            continue
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            path_hazards[rel] = "SYNTAX_ERROR"
            continue
        defined: set[str] = set()
        imported_syms: dict[str, str] = {}
        raw_calls: set[tuple[str, str | None]] = set()
        has_dynamic = False
        has_ffi = False
        is_test_file = _is_ast_test_or_bench_path(rel)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
        py_defined_symbols[rel] = defined

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".", 1)[0]
                    if top_mod in _PY_FFI_MODULES:
                        has_ffi = True
                    target = _resolve_python_module_to_file(
                        alias.name,
                        importer_rel=rel,
                        level=0,
                        py_file_set=py_file_set,
                        module_index=module_index,
                    )
                    if target is not None and target != rel:
                        # Direction: change in `target` (dependency) affects `rel` (dependent/test).
                        edge_kind = "TEST" if is_test_file else "IMPORT"
                        edges.append(_edge(target, rel, edge_kind, f"py_ast:import {alias.name}"))
                        bind_name = alias.asname or alias.name.split(".", 1)[0]
                        imported_syms[bind_name] = target
            elif isinstance(node, ast.ImportFrom):
                mod_name = node.module or ""
                top_mod = mod_name.split(".", 1)[0] if mod_name else ""
                if top_mod in _PY_FFI_MODULES:
                    has_ffi = True
                if mod_name == "importlib" and any(a.name == "import_module" for a in node.names):
                    has_dynamic = True
                base_target = _resolve_python_module_to_file(
                    mod_name,
                    importer_rel=rel,
                    level=node.level,
                    py_file_set=py_file_set,
                    module_index=module_index,
                )
                for alias in node.names:
                    # Handle `from pkg import submodule` as well as `from pkg.mod import symbol`.
                    sub_mod = f"{mod_name}.{alias.name}" if mod_name else alias.name
                    sub_target = (
                        _resolve_python_module_to_file(
                            sub_mod,
                            importer_rel=rel,
                            level=node.level,
                            py_file_set=py_file_set,
                            module_index=module_index,
                        )
                        if alias.name != "*"
                        else None
                    )
                    resolved_target = sub_target or base_target
                    if resolved_target is not None and resolved_target != rel:
                        edge_kind = "TEST" if is_test_file else "IMPORT"
                        edges.append(
                            _edge(resolved_target, rel, edge_kind, f"py_ast:from {mod_name or '.'} import {alias.name}")
                        )
                        if alias.name != "*":
                            imported_syms[alias.asname or alias.name] = resolved_target
                    elif alias.name == "*" and resolved_target is None:
                        # Unresolved star-import hides transitive bindings -> widen fail-closed.
                        has_dynamic = True
            elif isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    raw_calls.add((fn.id, None))
                elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                    raw_calls.add((fn.value.id, fn.attr))
                if (isinstance(fn, ast.Name) and fn.id in {"__import__", "eval", "exec"}) or (
                    isinstance(fn, ast.Attribute) and fn.attr in {"import_module", "spec_from_file_location"}
                ):
                    has_dynamic = True
        py_imported_symbols[rel] = imported_syms
        if raw_calls:
            py_raw_calls[rel] = raw_calls
        del tree
        del text

        if has_dynamic:
            path_hazards[rel] = "DYNAMIC"
        elif has_ffi and not is_test_file:
            path_hazards[rel] = "FFI"

        # If a test file defines pytest tests, record self-TEST anchor so test-only edits map cleanly.
        if is_test_file and any(name.startswith("test_") for name in defined):
            edges.append(_edge(rel, rel, "TEST", "py_ast:def test_*"))

    # Second pass: concrete AST CALL edges only for resolved imported symbols (no blind global name matching).
    for rel, raw_calls in py_raw_calls.items():
        imported_syms = py_imported_symbols.get(rel, {})
        if not imported_syms:
            continue
        is_test_file = _is_ast_test_or_bench_path(rel)
        seen_calls: set[tuple[str, str]] = set()
        for base_name, attr_name in raw_calls:
            if attr_name is None:
                if base_name in imported_syms:
                    target = imported_syms[base_name]
                    if target != rel and (target, base_name) not in seen_calls:
                        seen_calls.add((target, base_name))
                        edges.append(_edge(target, rel, "CALL", f"py_ast:call {base_name}"))
                        if is_test_file:
                            edges.append(_edge(target, rel, "TEST", f"py_ast:test_call {base_name}"))
            elif base_name in imported_syms:
                target = imported_syms[base_name]
                if (
                    target != rel
                    and attr_name in py_defined_symbols.get(target, set())
                    and (target, attr_name) not in seen_calls
                ):
                    seen_calls.add((target, attr_name))
                    edges.append(_edge(target, rel, "CALL", f"py_ast:call {base_name}.{attr_name}"))
                    if is_test_file:
                        edges.append(_edge(target, rel, "TEST", f"py_ast:test_call {base_name}.{attr_name}"))

    # 3. Rust structural AST/use/mod/test extraction across core/rust, fuzz, aegis-plugins
    for rel in rs_files:
        abs_path = resolved_root / rel
        try:
            text = abs_path.read_text(encoding="utf-8")
        except OSError, UnicodeError:
            path_hazards[rel] = "SYNTAX_ERROR"
            continue
        is_test_or_bench = _is_ast_test_or_bench_path(rel)
        is_ffi_path = "/ffi/" in rel or rel.endswith("/ffi.rs") or any(m in text for m in _RUST_FFI_MARKERS)
        is_dynamic = "libloading::" in text or "dlopen(" in text
        if is_dynamic:
            path_hazards[rel] = "DYNAMIC"
        elif is_ffi_path and not is_test_or_bench:
            path_hazards[rel] = "FFI"

        crate_prefix = _rust_crate_src_prefix(rel)
        has_inline_tests = "#[test]" in text or "#[cfg(test)]" in text
        if has_inline_tests or is_test_or_bench:
            edges.append(_edge(rel, rel, "TEST", "rs_ast:colocated_or_target_test"))

        stripped_rs = _strip_rust_comments(text)
        parent_dir = rel.rsplit("/", 1)[0] if "/" in rel else ""

        # Resolve #[path = "..."] module attributes (or fail-closed DYNAMIC if target unresolved)
        for pm in _RUST_PATH_ATTR_RE.finditer(stripped_rs):
            raw_attr_path = pm.group(1).strip().replace("\\", "/")
            joined_attr = _normalize(f"{parent_dir}/{raw_attr_path}" if parent_dir else raw_attr_path)
            if joined_attr in rs_file_set and joined_attr != rel:
                edge_kind = "TEST" if is_test_or_bench else "IMPORT"
                edges.append(_edge(joined_attr, rel, edge_kind, f"rs_ast:#[path={raw_attr_path}]"))
            else:
                path_hazards[rel] = "DYNAMIC"

        # Multi-line Rust `use` statements with recursive brace expansion
        for um in _RUST_USE_STMT_RE.finditer(stripped_rs):
            raw_tree = um.group(1).strip()
            for expanded_segs in _expand_rust_use_tree(raw_tree):
                if not expanded_segs:
                    continue
                origin = expanded_segs[0]
                tail_segs = expanded_segs[1:]
                target = _resolve_rust_module_to_file(
                    crate_prefix,
                    tail_segs,
                    current_rel=rel,
                    origin=origin,
                    rs_file_set=rs_file_set,
                    crate_roots=rust_crate_roots,
                )
                if target is not None and target != rel:
                    edge_kind = "TEST" if is_test_or_bench else "IMPORT"
                    evidence_tail = "::".join(expanded_segs)[:56]
                    edges.append(_edge(target, rel, edge_kind, f"rs_ast:use {evidence_tail}"))

        for line in stripped_rs.splitlines():
            mm = _RUST_MOD_RE.match(line)
            if mm:
                mod_name = mm.group(1)
                stem = rel.rsplit("/", 1)[-1][:-3]
                mod_candidates = [
                    f"{parent_dir}/{mod_name}.rs" if parent_dir else f"{mod_name}.rs",
                    f"{parent_dir}/{mod_name}/mod.rs" if parent_dir else f"{mod_name}/mod.rs",
                ]
                if stem not in {"lib", "main", "mod"}:
                    mod_candidates.extend(
                        [
                            f"{parent_dir}/{stem}/{mod_name}.rs" if parent_dir else f"{stem}/{mod_name}.rs",
                            f"{parent_dir}/{stem}/{mod_name}/mod.rs" if parent_dir else f"{stem}/{mod_name}/mod.rs",
                        ]
                    )
                for cand in mod_candidates:
                    norm_c = _normalize(cand)
                    if norm_c in rs_file_set and norm_c != rel:
                        edges.append(_edge(norm_c, rel, "IMPORT", f"rs_ast:mod {mod_name}"))
                        break

    dedup = {(e["from"], e["to"], e["type"], e["evidence"]): e for e in edges}
    unique_edges = [dedup[k] for k in sorted(dedup)]
    edge_counts_by_type: dict[str, int] = {}
    for edge in unique_edges:
        edge_counts_by_type[edge["type"]] = edge_counts_by_type.get(edge["type"], 0) + 1
    stats: dict[str, object] = {
        "extractor_backend": hypergraph_backend,
        "python_files_parsed": len(py_defined_symbols),
        "rust_files_parsed": len(rs_files),
        "scan_truncated": scan_truncated,
        "hypergraph_edges_added": hypergraph_edges_added,
        "total_ast_edges": len(unique_edges),
        "edge_counts_by_type": edge_counts_by_type,
        "hazard_counts": {
            kind: sum(1 for v in path_hazards.values() if v == kind) for kind in sorted(set(path_hazards.values()))
        },
    }
    if len(_AST_CLOSURE_CACHE) >= 4:
        _AST_CLOSURE_CACHE.clear()
    _AST_CLOSURE_CACHE[cache_key] = ([dict(e) for e in unique_edges], dict(path_hazards), dict(stats))
    return unique_edges, path_hazards, stats


def ast_affected_tests_for_paths(
    changed_paths: Sequence[str],
    *,
    root: Path = ROOT,
    max_files: int = 1200,
) -> dict[str, object]:
    """Compute AST-backed affected tests for arbitrary workspace `root` with fail-closed widening."""

    resolved_root = root.resolve()
    paths = sorted({_normalize(p) for p in changed_paths if p.strip()})
    ast_edges, path_hazards, stats = extract_ast_closure_edges(resolved_root, max_files=max_files)
    adjacency = _adjacency(ast_edges)
    connected_paths = {e["from"] for e in ast_edges} | {e["to"] for e in ast_edges}
    self_test_anchors = {e["from"] for e in ast_edges if e["from"] == e["to"] and e["type"] == "TEST"}

    path_states: dict[str, str] = {}
    widening_reasons: list[str] = []
    if bool(stats.get("scan_truncated", False)):
        widening_reasons.append("SCAN_TRUNCATED_MAX_FILES")
    for path in paths:
        non_code_cat = _classify_non_code_widen_category(path)
        if non_code_cat is not None:
            path_states[path] = non_code_cat
            widening_reasons.append(f"{non_code_cat}:{path}")
            continue
        if path in path_hazards:
            hazard = path_hazards[path]
            path_states[path] = hazard
            widening_reasons.append(f"{hazard}:{path}")
            continue
        abs_p = resolved_root / path
        if not abs_p.is_file():
            path_states[path] = "UNKNOWN"
            widening_reasons.append(f"UNKNOWN:{path}")
            continue
        if path in connected_paths:
            path_states[path] = "AST_MAPPED"
        else:
            path_states[path] = "UNKNOWN"
            widening_reasons.append(f"UNKNOWN:{path}")

    reached, traversed = _reach(paths, adjacency)
    # Also widen if any traversed edge hits a DYNAMIC or FFI boundary path.
    for rp in reached:
        if rp in path_hazards and path_hazards[rp] in {"DYNAMIC", "FFI", "SYNTAX_ERROR"}:
            reason = f"{path_hazards[rp]}:{rp}"
            if reason not in widening_reasons:
                widening_reasons.append(reason)

    plan_widened = bool(widening_reasons or not paths)
    affected_tests = sorted(p for p in reached if _is_ast_test_or_bench_path(p) or p in self_test_anchors)
    return {
        "schema": AST_CLOSURE_SCHEMA,
        "changed_paths": paths,
        "plan_widened": plan_widened,
        "closure_status": "WIDENED_FAIL_CLOSED" if plan_widened else "AST_EXACT_CLOSURE",
        "widening_reasons": sorted(set(widening_reasons)),
        "path_states": path_states,
        "affected_test_paths": affected_tests,
        "traversed_edge_count": len(traversed),
        "extractor_stats": stats,
    }


def build_ast_backed_closure(
    changed_paths: list[str] | tuple[str, ...] = (),
    *,
    root: Path = ROOT,
    mapping_path: Path = DEFAULT_MAPPING,
    inventory: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build AST-backed affected closure sharply reducing S2's 260/275 UNKNOWN surfaces while failing closed.

    Preserves `build_closure()` untouched for S3 artifact compatibility, and layers
    real Python/Rust AST + HypergraphEngine `IMPORT`/`CALL`/`TEST` edges on top of
    declared S2 contract edges. Any `DYNAMIC`, `FFI`, `CONFIG`, `WORKFLOW`, `SCHEMA`,
    `CARGO_FEATURE`, `PACKAGE`, `SYNTAX_ERROR`, or `UNKNOWN` path still strictly widens.
    """

    inventory = _inventory.build_inventory() if inventory is None else inventory
    graph = _claim_graph.build_graph(inventory=inventory)
    mapping = _load_json(mapping_path)
    declared = _declared_edges(mapping)
    ast_edges, path_hazards, ast_stats = extract_ast_closure_edges(root)

    combined_dedup = {(e["from"], e["to"], e["type"], e["evidence"]): e for e in (*declared, *ast_edges)}
    edges = [combined_dedup[k] for k in sorted(combined_dedup)]
    known_paths, retained_paths = _path_set(inventory, graph, edges)
    path_to_ids, s2_mapped_ids, s2_unknown_ids, _ = _surface_dependency_snapshot(inventory, mapping)

    ast_connected_paths = {e["from"] for e in ast_edges} | {e["to"] for e in ast_edges}
    ast_resolved_surface_ids: set[str] = set()
    remaining_unknown_surface_ids: set[str] = set()
    surface_resolution_by_id: dict[str, str] = {}

    for path, surface_ids in path_to_ids.items():
        non_code_cat = _classify_non_code_widen_category(path)
        hazard = path_hazards.get(path)
        for sid in surface_ids:
            if sid in s2_mapped_ids:
                surface_resolution_by_id[sid] = "S2_VERIFIED"
                continue
            if non_code_cat is not None:
                surface_resolution_by_id[sid] = non_code_cat
                remaining_unknown_surface_ids.add(sid)
            elif hazard is not None:
                surface_resolution_by_id[sid] = hazard
                remaining_unknown_surface_ids.add(sid)
            elif path in ast_connected_paths:
                surface_resolution_by_id[sid] = "AST_MAPPED"
                ast_resolved_surface_ids.add(sid)
            else:
                surface_resolution_by_id[sid] = "UNKNOWN"
                remaining_unknown_surface_ids.add(sid)

    paths = sorted({_normalize(path) for path in changed_paths if path.strip()})
    dynamic_paths = sorted(set(_dynamic_edge_paths(paths)) | {p for p in paths if path_hazards.get(p) == "DYNAMIC"})
    widening_reasons: list[str] = []
    if bool(ast_stats.get("scan_truncated", False)):
        widening_reasons.append("SCAN_TRUNCATED_MAX_FILES")
    path_dependency_states: dict[str, str] = {}

    for path in paths:
        non_code_cat = _classify_non_code_widen_category(path)
        if non_code_cat is not None:
            path_dependency_states[path] = non_code_cat
            widening_reasons.append(f"{non_code_cat}:{path}")
            continue
        if path in dynamic_paths:
            path_dependency_states[path] = "DYNAMIC"
            widening_reasons.append(f"DYNAMIC:{path}")
            continue
        if path in path_hazards:
            hz = path_hazards[path]
            path_dependency_states[path] = hz
            widening_reasons.append(f"{hz}:{path}")
            continue
        surface_ids = set(path_to_ids.get(path, []))
        if surface_ids:
            if surface_ids & remaining_unknown_surface_ids:
                path_dependency_states[path] = (
                    "PARTIALLY_MAPPED" if (surface_ids - remaining_unknown_surface_ids) else "UNKNOWN"
                )
                widening_reasons.append(f"UNKNOWN:{path}")
            elif surface_ids <= s2_mapped_ids:
                path_dependency_states[path] = "S2_VERIFIED"
            else:
                path_dependency_states[path] = "AST_MAPPED"
        elif path in ast_connected_paths:
            path_dependency_states[path] = "AST_MAPPED"
        else:
            path_dependency_states[path] = "UNKNOWN"
            widening_reasons.append(f"UNKNOWN:{path}")

    adjacency = _adjacency(edges)
    reached_paths, traversed_edges = _reach(paths, adjacency)
    for edge in traversed_edges:
        if edge["type"] in {"FFI", "CONFIG", "WORKFLOW", "SCHEMA", "CARGO_FEATURE", "PACKAGE"}:
            reason = f"{edge['type']}:{edge['to']}"
            if reason not in widening_reasons:
                widening_reasons.append(reason)
    for rp in reached_paths:
        if rp in path_hazards and path_hazards[rp] in {"DYNAMIC", "FFI", "SYNTAX_ERROR"}:
            reason = f"{path_hazards[rp]}:{rp}"
            if reason not in widening_reasons:
                widening_reasons.append(reason)

    widened = bool(widening_reasons or not paths)
    if widened:
        closure_paths = sorted(retained_paths)
        closure_status = "WIDENED_ALL_RETAINED"
    else:
        closure_paths = sorted(set(reached_paths) & known_paths)
        closure_status = "AST_BACKED_EXACT_CLOSURE"

    critical_audit = _critical_audit(mapping, adjacency)
    test_paths = sorted(
        p
        for p in closure_paths
        if p.startswith("tests/") or "/tests/" in p or "/benches/" in p or p.startswith("core/rust/src/")
    )
    s2_unknown_count = len(s2_unknown_ids)
    ast_resolved_count = len(ast_resolved_surface_ids)
    remaining_unknown_count = len(remaining_unknown_surface_ids)
    reduction_pct = round((100.0 * ast_resolved_count / s2_unknown_count), 2) if s2_unknown_count else 0.0

    payload: dict[str, object] = {
        "schema": AST_CLOSURE_SCHEMA,
        "phase": "PHASE_P2_AST_BACKED_AFFECTED_CLOSURE",
        "mode": MODE,
        "status": "AST_AFFECTED_CLOSURE_PLAN_ONLY",
        "source_head": str(inventory["source_head"]),
        "source_tree_sha256": str(graph["source_tree_sha256"]),
        "changed_paths": paths,
        "path_dependency_states": path_dependency_states,
        "dynamic_edge_paths": dynamic_paths,
        "widening_reasons": sorted(set(widening_reasons)),
        "closure_status": closure_status,
        "unknown_dependency_policy": UNKNOWN_POLICY,
        "plan_widened": widened,
        "closure_paths": closure_paths,
        "affected_test_paths": test_paths,
        "traversed_edges": traversed_edges,
        "edge_types": sorted({e["type"] for e in edges}),
        "critical_audit": critical_audit,
        "surface_coverage_metrics": {
            "total_inventory_surfaces": len(s2_mapped_ids) + s2_unknown_count,
            "s2_verified_surface_count": len(s2_mapped_ids),
            "s2_unknown_surface_count": s2_unknown_count,
            "ast_resolved_surface_count": ast_resolved_count,
            "remaining_unknown_surface_count": remaining_unknown_count,
            "unknown_surface_reduction_pct": reduction_pct,
        },
        "ast_resolved_surface_ids": sorted(ast_resolved_surface_ids),
        "remaining_unknown_surface_ids": sorted(remaining_unknown_surface_ids),
        "extractor_stats": ast_stats,
    }
    payload["reproducible_hash"] = _stable_hash(
        {
            "source_tree_sha256": payload["source_tree_sha256"],
            "changed_paths": paths,
            "closure_status": closure_status,
            "closure_paths": closure_paths,
            "widening_reasons": payload["widening_reasons"],
            "surface_coverage_metrics": payload["surface_coverage_metrics"],
        }
    )
    payload["artifact_hash"] = _stable_hash({k: v for k, v in payload.items() if k != "artifact_hash"})
    return payload


if __name__ == "__main__":
    raise SystemExit(main())
