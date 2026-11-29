"""JavaScript/TypeScript L3 adapters (`vitest`, `jest`, `node --test`, `stryker`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from ._common import ManifestDrivenAdapter, extract_json_object, finalize_parsed_result, parse_junit_xml
from .generic import GenericBoundedAdapter, ParsedTestResult

_TAP_COUNT_RE = re.compile(r"^#\s+(tests|pass|fail|skipped|todo)\s+(\d+)\s*$", re.MULTILINE)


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
        "__tests__/**/*",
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

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        framework = self._detect_framework(root, files)
        targets = self.discover_from_root(root, changed_paths=changed_paths)[:64] if changed_paths else ()
        if framework == "vitest":
            return (("npx", "vitest", "run", "--reporter=json", *targets),)
        if framework == "jest":
            return (("npx", "jest", "--json", *targets),)
        if targets:
            return (("--test", *targets),)
        return (("--test",),)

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
        tap_counts = {k.lower(): int(v) for k, v in _TAP_COUNT_RE.findall(output)}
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
        return GenericBoundedAdapter._malformed("missing Vitest/Jest JSON or node TAP summary")


class JavaScriptNodeAdapter(NodeAdapter):
    name = "javascript-node"
    languages = ("javascript",)


__all__ = ["JavaScriptNodeAdapter", "NodeAdapter"]
