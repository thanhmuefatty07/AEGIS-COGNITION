"""C/C++ ecosystem L2 adapter (`ctest`, GoogleTest, Catch2, JUnit XML)."""

from __future__ import annotations

import re
from pathlib import Path

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml
from .generic import GenericBoundedAdapter, ParsedTestResult

_CTEST_SUMMARY_RE = re.compile(
    r"\d+%\s+tests\s+passed,\s+(\d+)\s+tests?\s+failed\s+out\s+of\s+(\d+)",
    re.IGNORECASE,
)
_CTEST_ZERO_RE = re.compile(r"No tests were found", re.IGNORECASE)


class CppAdapter(ManifestDrivenAdapter):
    name = "cpp-ctest"
    ecosystem = "cpp"
    adapter_level = "L2"
    adapter_status = "L2_STRUCTURED"
    languages = ("cpp",)
    frameworks = ("ctest", "gtest", "catch2")
    supported_manifests = ("CMakeLists.txt", "CMakePresets.json", "meson.build", "Makefile")
    test_globs = ("*_test.cpp", "*_test.cc", "*_test.c", "test_*.cpp", "tests/**/*.cpp", "tests/**/*.cc")
    default_executable = "ctest"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = (root, files)
        base_args = ("--output-on-failure", "--output-junit", "ctest-results.xml")
        if changed_paths:
            stems = [
                Path(p).stem
                for p in changed_paths
                if p.endswith((".c", ".cc", ".cpp", ".h", ".hpp")) and Path(p).stem and not Path(p).stem.startswith("-")
            ]
            if stems:
                pattern = "|".join(re.escape(stem) for stem in stems[:16])
                return ((*base_args, "-R", pattern),)
        return (base_args,)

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
                detail="ctest command interrupted",
                raw_output=output,
            )
        if _CTEST_ZERO_RE.search(output):
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                detail="ctest found zero tests",
                raw_output=output,
            )
        match = _CTEST_SUMMARY_RE.search(output)
        if match:
            failed = int(match.group(1))
            total = int(match.group(2))
            passed = max(0, total - failed)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                exit_code=exit_code,
                detail=f"ctest summary parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing ctest summary or JUnit XML")


__all__ = ["CppAdapter"]
