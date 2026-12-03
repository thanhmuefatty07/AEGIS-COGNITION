"""Python ecosystem L3 adapter (`pytest`, `unittest`, `hypothesis`, `mutmut`)."""

from __future__ import annotations

import re
from pathlib import Path

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml, validate_positional_targets
from .generic import ParsedTestResult

_PYTEST_PART_RE = re.compile(
    r"(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed|deselected)",
    re.IGNORECASE,
)
_PYTEST_ZERO_RE = re.compile(r"no tests ran|collected\s+0\s+items", re.IGNORECASE)
_UNITTEST_RAN_RE = re.compile(r"Ran\s+(\d+)\s+tests?\s+in\s+[\d.]+s", re.IGNORECASE)
_UNITTEST_COUNTS_RE = re.compile(r"(failures|errors|skipped)=(\d+)", re.IGNORECASE)


class PythonAdapter(ManifestDrivenAdapter):
    name = "python-pytest"
    ecosystem = "python"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("python",)
    frameworks = ("pytest", "unittest", "hypothesis", "mutmut")
    supported_manifests = ("pyproject.toml", "pytest.ini", "setup.cfg", "setup.py", "conftest.py")
    test_globs = ("test_*.py", "*_test.py", "tests/*.py", "tests/**/*.py")
    default_executable = "python"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        discovered = self.discover_from_root(root, changed_paths=changed_paths)
        targets = validate_positional_targets(discovered[:64]) if changed_paths else ()
        if any(Path(item).name in {"pytest.ini", "pyproject.toml", "conftest.py"} for item in files) or discovered:
            if targets:
                return (("-m", "pytest", "-q", "--", *targets),)
            return (("-m", "pytest", "-q"),)
        return (("-m", "unittest", "discover"),)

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
                detail="python test command interrupted",
                raw_output=output,
            )
        if _PYTEST_ZERO_RE.search(output):
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                detail="pytest reported zero collected items",
                raw_output=output,
            )
        unittest_match = _UNITTEST_RAN_RE.search(output)
        if unittest_match:
            total = int(unittest_match.group(1))
            detail_counts = {k.lower(): int(v) for k, v in _UNITTEST_COUNTS_RE.findall(output)}
            failed = detail_counts.get("failures", 0) + detail_counts.get("errors", 0)
            skipped = detail_counts.get("skipped", 0)
            passed = max(0, total - failed - skipped)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"unittest summary parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        summary_lines = [line for line in output.splitlines() if _PYTEST_PART_RE.search(line)]
        if summary_lines:
            counts: dict[str, int] = {}
            for num, label in _PYTEST_PART_RE.findall(summary_lines[-1]):
                key = label.lower().rstrip("s")
                counts[key] = counts.get(key, 0) + int(num)
            passed = counts.get("passed", 0) + counts.get("xpassed", 0)
            failed = counts.get("failed", 0) + counts.get("error", 0)
            skipped = counts.get("skipped", 0) + counts.get("xfailed", 0)
            filtered = counts.get("deselected", 0)
            discovered = passed + failed + skipped + filtered
            return finalize_parsed_result(
                discovered=discovered,
                passed=passed,
                failed=failed,
                skipped=skipped,
                filtered=filtered,
                exit_code=exit_code,
                detail=f"pytest summary parsed ({passed}/{discovered} passed)",
                raw_output=output,
            )
        return super().parse_command_output(
            output,
            exit_code=exit_code,
            timed_out=timed_out,
            cancelled=cancelled,
            junit_xml=junit_xml,
        )


__all__ = ["PythonAdapter"]
