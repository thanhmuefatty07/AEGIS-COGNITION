"""JavaScript/TypeScript L3 adapters (`vitest`, `jest`, `node --test`, `stryker`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from ._common import (
    ManifestDrivenAdapter,
    extract_json_object,
    finalize_parsed_result,
    parse_junit_xml,
    safe_walk_files,
    validate_positional_targets,
)
from .generic import AdapterFailure, BoundedCommand, GenericBoundedAdapter, ParsedTestResult

_TAP_COUNT_RE = re.compile(r"^(?:#|\u2139)\s+(tests|pass|fail|skipped|todo)\s+(\d+)\s*$", re.MULTILINE)
_COLLECTION_OR_RUNNER_FAILURE_RE = re.compile(
    r"npx canceled due to missing packages|Cannot find module|ERR_MODULE_NOT_FOUND|"
    r"command not found|SyntaxError:|ReferenceError:|TypeError:|Failed to load url",
    re.IGNORECASE,
)


class NodeAdapter(ManifestDrivenAdapter):
    name = "typescript-node"
    ecosystem = "node"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("javascript", "typescript")
    frameworks = ("node", "vitest", "jest", "stryker")
    supported_manifests = (
        "package.json",
        "tsconfig.json",
        "vitest.config.ts",
        "vitest.config.js",
        "vitest.config.mts",
        "jest.config.ts",
        "jest.config.js",
        "jest.config.mjs",
    )
    test_globs = (
        "*.test.ts",
        "*.spec.ts",
        "*.test.tsx",
        "*.test.js",
        "*.spec.js",
        "*.test.mjs",
        "*.test.cjs",
        "__tests__/**/*",
        "test/**/*.mjs",
        "test/**/*.js",
        "tests/**/*.ts",
    )
    default_executable = "node"

    def _detect_framework(self, root: Path, files: tuple[str, ...]) -> str:
        names = {Path(item).name for item in files}
        if any(name.startswith("vitest.config.") for name in names):
            return "vitest"
        if any(name.startswith("jest.config.") for name in names):
            return "jest"
        pkg_path = root / "package.json"
        if pkg_path.is_file():
            try:
                raw: object = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
            except OSError, json.JSONDecodeError:
                raw = None
            if isinstance(raw, dict):
                pkg = cast(dict[str, object], raw)
                deps: set[str] = set()
                for sec in ("devDependencies", "dependencies"):
                    sec_val = pkg.get(sec)
                    if isinstance(sec_val, dict):
                        deps.update(str(k) for k in cast(dict[str, object], sec_val))
                if "vitest" in deps:
                    return "vitest"
                if "jest" in deps:
                    return "jest"
        return "node"

    def _split_discovered_targets(
        self,
        root: Path,
        *,
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        discovered = self.discover_from_root(root, changed_paths=changed_paths)
        if not changed_paths:
            discovered = tuple(item for item in discovered if "/e2e/" not in item and not item.startswith("e2e/"))
        mjs_targets = tuple(item for item in discovered if item.endswith((".test.mjs", ".test.cjs")))
        runner_targets = tuple(item for item in discovered if item not in mjs_targets)
        return mjs_targets[:64], runner_targets[:64]

    def _command_specs(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
        executable: str | None = None,
    ) -> tuple[tuple[str, tuple[str, ...]], ...]:
        framework = self._detect_framework(root, files)
        raw_mjs, raw_runner = self._split_discovered_targets(root, changed_paths=changed_paths)
        mjs_targets = validate_positional_targets(raw_mjs)
        runner_targets = validate_positional_targets(raw_runner)
        specs: list[tuple[str, tuple[str, ...]]] = []
        if mjs_targets:
            specs.append(((executable or "node").strip(), ("--test", "--", *mjs_targets)))
        if framework == "vitest" and (runner_targets or not mjs_targets):
            vitest_cli = root / "node_modules" / "vitest" / "vitest.mjs"
            vitest_targets = ("--", *runner_targets) if runner_targets else ()
            if vitest_cli.is_file():
                specs.append(
                    (
                        (executable or "node").strip(),
                        ("node_modules/vitest/vitest.mjs", "run", "--reporter=json", *vitest_targets),
                    )
                )
            else:
                specs.append(
                    (
                        (executable or "npx").strip(),
                        ("--no-install", "vitest", "run", "--reporter=json", *vitest_targets),
                    )
                )
        elif framework == "jest" and (runner_targets or not mjs_targets):
            jest_cli = root / "node_modules" / "jest" / "bin" / "jest.js"
            jest_targets = ("--", *runner_targets) if runner_targets else ()
            if jest_cli.is_file():
                specs.append(
                    (
                        (executable or "node").strip(),
                        ("node_modules/jest/bin/jest.js", "--json", *jest_targets),
                    )
                )
            else:
                specs.append(
                    (
                        (executable or "npx").strip(),
                        ("--no-install", "jest", "--json", *jest_targets),
                    )
                )
        elif not specs:
            fallback_targets = runner_targets if changed_paths else ()
            specs.append(
                (
                    (executable or "node").strip(),
                    ("--test", "--", *fallback_targets) if fallback_targets else ("--test",),
                )
            )
        return tuple(specs)

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        return tuple(argv for _, argv in self._command_specs(root, files=files, changed_paths=changed_paths))

    def plan_commands(
        self,
        root: Path,
        *,
        changed_paths: tuple[str, ...] = (),
        executable: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> tuple[BoundedCommand, ...]:
        resolved = root.expanduser().resolve()
        if not resolved.is_dir():
            raise AdapterFailure(f"project root does not exist: {root}")
        files = safe_walk_files(resolved)
        if not self.detect(files):
            return ()
        specs = self._command_specs(resolved, files=files, changed_paths=changed_paths, executable=executable)
        if any(not selected_exec for selected_exec, _ in specs):
            raise AdapterFailure(f"missing executable for adapter {self.name}")
        return tuple(
            self.build_command(
                executable=selected_exec,
                argv=args,
                working_directory=str(resolved),
                timeout_seconds=timeout_seconds,
            )
            for selected_exec, args in specs
        )

    def parse_command_output(
        self,
        output: str,
        *,
        exit_code: int | None,
        timed_out: bool = False,
        cancelled: bool = False,
        junit_xml: str | None = None,
    ) -> ParsedTestResult:
        if junit_xml is not None:
            return parse_junit_xml(
                junit_xml,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
            )
        if timed_out or cancelled:
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
                detail="node verification interrupted",
                raw_output=output,
            )
        summary = extract_json_object(output)
        if summary is not None and "numTotalTests" in summary:
            total = summary.get("numTotalTests")
            passed = summary.get("numPassedTests", 0)
            failed = summary.get("numFailedTests", 0)
            pending = summary.get("numPendingTests", 0)
            todo = summary.get("numTodoTests", 0)
            if not all(type(val) is int and val >= 0 for val in (total, passed, failed, pending, todo)):
                return GenericBoundedAdapter._malformed("malformed Jest/Vitest JSON counters")
            return finalize_parsed_result(
                discovered=cast(int, total),
                passed=cast(int, passed),
                failed=cast(int, failed),
                skipped=cast(int, pending) + cast(int, todo),
                exit_code=exit_code,
                detail=f"Vitest/Jest JSON parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        cleaned_output = re.sub(r"\x1b\[[0-9;]*m", "", output)
        tap_counts = {k.lower(): int(v) for k, v in _TAP_COUNT_RE.findall(cleaned_output)}
        if "tests" in tap_counts:
            total = tap_counts["tests"]
            passed = tap_counts.get("pass", 0)
            failed = tap_counts.get("fail", 0)
            skipped = tap_counts.get("skipped", 0) + tap_counts.get("todo", 0)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"node --test TAP parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        if exit_code not in (None, 0) and _COLLECTION_OR_RUNNER_FAILURE_RE.search(output):
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                detail="node/vitest runner failed before running tests",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing Vitest/Jest JSON or node TAP summary")


class JavaScriptNodeAdapter(NodeAdapter):
    """Compatibility alias referencing `NodeAdapter` without duplicate registration."""

    name = "typescript-node"


__all__ = ["JavaScriptNodeAdapter", "NodeAdapter"]
