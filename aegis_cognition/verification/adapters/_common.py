"""Shared XXE-safe output parsers and manifest-driven adapter base classes."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import cast

from .generic import (
    AdapterCapabilities,
    AdapterFailure,
    BoundedCommand,
    GenericBoundedAdapter,
    ParsedTestResult,
)

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "__pycache__",
        ".local",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)
_DTD_OR_ENTITY_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", re.IGNORECASE)


def local_xml_tag(tag: str) -> str:
    """Return local XML element name without namespace URI."""
    return tag.rsplit("}", 1)[-1]


def safe_xml_root(xml_text: str) -> ET.Element | None:
    """Parse XML strictly rejecting DTD/entity declarations (XXE defense)."""
    if not xml_text.strip() or "\x00" in xml_text:
        return None
    if _DTD_OR_ENTITY_RE.search(xml_text):
        return None
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError:
        return None


def validate_positional_targets(targets: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Validate discovered workspace test paths strictly against CLI option injection and traversal."""

    validated: list[str] = []
    for raw in targets:
        clean = str(raw).replace("\\", "/").strip()
        if not clean or "\x00" in clean or any(ord(ch) < 0x20 or ch == "\x7f" for ch in clean):
            raise AdapterFailure(f"malformed discovered test target rejected: {raw!r}")
        parts = Path(clean).parts
        if ".." in parts or clean.startswith("/"):
            raise AdapterFailure(f"unsafe discovered test target traversal rejected: {raw!r}")
        if any(part.startswith("-") for part in parts):
            raise AdapterFailure(f"leading-dash test path rejected (CLI flag injection defense): {raw!r}")
        validated.append(clean)
    return tuple(validated)


def parse_non_negative_int(raw: str | None) -> int | None:
    """Parse a non-negative integer attribute strictly."""
    if raw is None:
        return 0
    stripped = raw.strip()
    if not stripped or not stripped.isdigit():
        return None
    return int(stripped)


def finalize_parsed_result(
    *,
    discovered: int,
    passed: int,
    failed: int,
    skipped: int = 0,
    filtered: int = 0,
    ignored: int = 0,
    exit_code: int | None,
    timed_out: bool = False,
    cancelled: bool = False,
    detail: str,
    raw_output: str = "",
) -> ParsedTestResult:
    """Enforce fail-closed invariants across counts, status, and process exit codes."""
    if cancelled:
        return ParsedTestResult(
            status="ERROR",
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="CANCELLATION",
            detail=detail or "verification command cancelled",
        )
    if timed_out:
        return ParsedTestResult(
            status="ERROR",
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="TIMEOUT",
            detail=detail or "verification command timed out",
        )
    if (
        discovered < 0
        or passed < 0
        or failed < 0
        or skipped < 0
        or filtered < 0
        or ignored < 0
        or passed + failed + skipped + filtered + ignored > discovered
    ):
        return GenericBoundedAdapter._malformed("inconsistent test result counts")
    if discovered == 0:
        if exit_code not in (None, 0):
            return ParsedTestResult(
                status="ERROR",
                discovered=0,
                passed=0,
                failed=0,
                skipped=0,
                filtered=0,
                ignored=0,
                failure_class="COLLECTION_OR_BUILD_ERROR",
                detail=detail or f"command failed before running tests (exit {exit_code})",
            )
        return ParsedTestResult(
            status="ZERO_TESTS",
            discovered=0,
            passed=0,
            failed=0,
            skipped=0,
            filtered=0,
            ignored=0,
            failure_class="ZERO_TESTS",
            detail=detail or "no runnable tests were discovered",
        )
    accounted = passed + failed + skipped + filtered + ignored
    if accounted != discovered:
        return GenericBoundedAdapter._malformed("incomplete test outcome accounting")
    if failed > 0:
        return ParsedTestResult(
            status="FAIL",
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="TEST_FAILURE",
            detail=detail,
        )
    if exit_code is None:
        return GenericBoundedAdapter._malformed("missing process exit code")
    if exit_code != 0:
        return ParsedTestResult(
            status="ERROR",
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="COLLECTION_OR_BUILD_ERROR"
            if re.search(r"compile|build|collect|discovery|panic", raw_output, re.IGNORECASE)
            else "RUNNER_ERROR",
            detail=f"{detail} (non-zero exit_code={exit_code} without recorded failures)",
        )
    if passed == 0:
        res_zero = ParsedTestResult(
            status="ZERO_TESTS",
            discovered=discovered,
            passed=0,
            failed=0,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="ZERO_TESTS",
            detail=detail or "all discovered tests were skipped/ignored",
        )
        res_zero.validate()
        return res_zero
    if skipped > 0 or filtered > 0 or ignored > 0:
        res_skip = ParsedTestResult(
            status="INCOMPLETE_SKIPPED",
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            filtered=filtered,
            ignored=ignored,
            failure_class="SKIP_DISALLOWED",
            detail=(
                f"{detail} (silent skips/ignores/filters disallowed: "
                f"skipped={skipped}, filtered={filtered}, ignored={ignored})"
            ),
        )
        res_skip.validate()
        return res_skip
    res_pass = ParsedTestResult(
        status="PASS",
        discovered=discovered,
        passed=passed,
        failed=failed,
        skipped=skipped,
        filtered=filtered,
        ignored=ignored,
        failure_class=None,
        detail=detail,
    )
    res_pass.validate()
    return res_pass


def parse_junit_xml(
    xml_text: str,
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    cancelled: bool = False,
) -> ParsedTestResult:
    """Parse JUnit XML strictly with XXE/DTD blocking."""
    root = safe_xml_root(xml_text)
    if root is None:
        return GenericBoundedAdapter._malformed("invalid or unsafe JUnit XML")

    root_tag = local_xml_tag(root.tag)
    if root_tag == "testsuites":
        suites = [child for child in root if local_xml_tag(child.tag) == "testsuite"]
    elif root_tag == "testsuite":
        suites = [root]
    else:
        return GenericBoundedAdapter._malformed(f"unexpected JUnit root tag `{root_tag}`")

    if not suites:
        tests_attr = parse_non_negative_int(root.attrib.get("tests"))
        if tests_attr == 0:
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
                detail="JUnit report contained zero suites",
                raw_output=xml_text,
            )
        return GenericBoundedAdapter._malformed("JUnit testsuites root has no testsuite children")

    total_discovered = 0
    total_failed = 0
    total_skipped = 0
    collection_errors = 0

    for suite in suites:
        testcases = [node for node in suite if local_xml_tag(node.tag) == "testcase"]
        case_failed = 0
        case_skipped = 0
        for case in testcases:
            classname = case.attrib.get("classname", "")
            child_tags = {local_xml_tag(child.tag) for child in case}
            if not classname.strip() and "error" in child_tags:
                collection_errors += 1
            if "failure" in child_tags or "error" in child_tags:
                case_failed += 1
            elif "skipped" in child_tags:
                case_skipped += 1
        tests_attr = suite.attrib.get("tests")
        if tests_attr is not None:
            tests = parse_non_negative_int(tests_attr)
            failures = parse_non_negative_int(suite.attrib.get("failures"))
            errors = parse_non_negative_int(suite.attrib.get("errors"))
            skipped = parse_non_negative_int(suite.attrib.get("skipped") or suite.attrib.get("disabled"))
            if tests is None or failures is None or errors is None or skipped is None:
                return GenericBoundedAdapter._malformed("non-integer JUnit testsuite counters")
            suite_failed = failures + errors
            if suite_failed + skipped > tests:
                return GenericBoundedAdapter._malformed("JUnit suite failure+skipped exceeds tests")
            # Fail closed when header claims tests > 0 without matching <testcase> children,
            # or when <testcase> failure/skip tallies disagree with header attributes.
            if tests > 0 and len(testcases) != tests:
                return GenericBoundedAdapter._malformed(
                    f"JUnit suite header tests={tests} disagrees with <testcase> count ({len(testcases)})"
                )
            if testcases and (case_failed != suite_failed or case_skipped != skipped):
                return GenericBoundedAdapter._malformed(
                    "JUnit <testcase> failure/skip tallies disagree with testsuite header"
                )
            total_discovered += tests
            total_failed += suite_failed
            total_skipped += skipped
        else:
            total_discovered += len(testcases)
            total_failed += case_failed
            total_skipped += case_skipped

    if collection_errors > 0:
        return ParsedTestResult(
            status="ERROR",
            discovered=total_discovered,
            passed=0,
            failed=total_failed,
            skipped=total_skipped,
            filtered=0,
            ignored=0,
            failure_class="COLLECTION_OR_BUILD_ERROR",
            detail=f"JUnit collection error ({collection_errors} collection error(s))",
        )

    total_passed = max(0, total_discovered - total_failed - total_skipped)
    return finalize_parsed_result(
        discovered=total_discovered,
        passed=total_passed,
        failed=total_failed,
        skipped=total_skipped,
        exit_code=exit_code,
        timed_out=timed_out,
        cancelled=cancelled,
        detail=f"JUnit XML parsed ({total_passed}/{total_discovered} passed)",
        raw_output=xml_text,
    )


def parse_trx_xml(
    xml_text: str,
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    cancelled: bool = False,
) -> ParsedTestResult:
    """Parse Microsoft Visual Studio .trx XML strictly with XXE blocking."""
    root = safe_xml_root(xml_text)
    if root is None or local_xml_tag(root.tag) != "TestRun":
        return GenericBoundedAdapter._malformed("invalid or unsafe TRX XML")

    counters: ET.Element | None = None
    for elem in root.iter():
        if local_xml_tag(elem.tag) == "Counters":
            counters = elem
            break
    if counters is None:
        return GenericBoundedAdapter._malformed("TRX report missing Counters element")

    total = parse_non_negative_int(counters.attrib.get("total"))
    passed = parse_non_negative_int(counters.attrib.get("passed"))
    failed = parse_non_negative_int(counters.attrib.get("failed"))
    error = parse_non_negative_int(counters.attrib.get("error"))
    timeout_cnt = parse_non_negative_int(counters.attrib.get("timeout"))
    aborted = parse_non_negative_int(counters.attrib.get("aborted"))
    not_executed = parse_non_negative_int(counters.attrib.get("notExecuted"))
    inconclusive = parse_non_negative_int(counters.attrib.get("inconclusive"))
    if any(val is None for val in (total, passed, failed, error, timeout_cnt, aborted, not_executed, inconclusive)):
        return GenericBoundedAdapter._malformed("non-integer TRX Counters attributes")

    assert total is not None and passed is not None and failed is not None and error is not None
    assert timeout_cnt is not None and aborted is not None and not_executed is not None and inconclusive is not None
    total_failed = failed + error + timeout_cnt + aborted + inconclusive
    skipped = not_executed
    return finalize_parsed_result(
        discovered=total,
        passed=passed,
        failed=total_failed,
        skipped=skipped,
        exit_code=exit_code,
        timed_out=timed_out,
        cancelled=cancelled,
        detail=f"TRX XML parsed ({passed}/{total} passed)",
        raw_output=xml_text,
    )


def extract_json_object(output: str) -> dict[str, object] | None:
    """Extract a single JSON summary object from clean or mixed stdout."""
    stripped = output.strip()
    if not stripped:
        return None
    try:
        parsed: object = json.loads(stripped)
        if isinstance(parsed, dict):
            return cast(dict[str, object], parsed)
    except json.JSONDecodeError:
        pass
    first = stripped.find("{")
    last = stripped.rfind("}")
    if first != -1 and last > first:
        try:
            parsed_slice: object = json.loads(stripped[first : last + 1])
            if isinstance(parsed_slice, dict):
                return cast(dict[str, object], parsed_slice)
        except json.JSONDecodeError:
            return None
    return None


def safe_walk_files(root: Path, *, max_files: int = 20_000) -> tuple[str, ...]:
    """Walk workspace files safely without following symlinks."""
    resolved = root.expanduser().resolve()
    if not resolved.is_dir():
        return ()
    results: list[str] = []
    for current, dirs, files in os.walk(resolved, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS)
        for name in sorted(files):
            if len(results) >= max_files:
                return tuple(results)
            candidate = Path(current) / name
            if not candidate.is_symlink():
                results.append(candidate.relative_to(resolved).as_posix())
    return tuple(results)


class ManifestDrivenAdapter(GenericBoundedAdapter):
    """L2/L3 manifest-driven verification adapter base (never runs shell subprocesses)."""

    name: str = "custom"
    ecosystem: str = "generic"
    adapter_level: str = "L2"
    adapter_status: str = "MANIFEST_DRIVEN"
    languages: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    supported_manifests: tuple[str, ...] = ()
    test_globs: tuple[str, ...] = ()
    default_executable: str = ""

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            adapter=self.name,
            level=self.adapter_level,
            structured_discovery=self.adapter_level in {"L2", "L3"},
            structured_results=True,
            impact_aware_planning=self.adapter_level == "L3",
            quality_assessment=self.adapter_level == "L3",
        )

    @staticmethod
    def _matches_glob(rel_path: str, pattern: str) -> bool:
        expanded = (pattern, pattern.replace("/**/", "/")) if "/**/" in pattern else (pattern,)
        basename = Path(rel_path).name
        return any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(basename, pat) for pat in expanded)

    def detect(self, project_files: tuple[str, ...] | list[str]) -> bool:
        normalized = [item.replace("\\", "/") for item in project_files]
        basenames = {Path(item).name for item in normalized}
        if basenames.intersection(self.supported_manifests):
            return True
        return any(self._matches_glob(item, pattern) for item in normalized for pattern in self.test_globs)

    def discover_from_root(self, root: Path, *, changed_paths: tuple[str, ...] = ()) -> tuple[str, ...]:
        files = safe_walk_files(root)
        matches = sorted(
            item for item in files if any(self._matches_glob(item, pattern) for pattern in self.test_globs)
        )
        if not changed_paths:
            return tuple(matches)
        changed_stems = {Path(path).stem for path in changed_paths}
        prioritized = [
            item
            for item in matches
            if item in changed_paths or any(stem in item for stem in changed_stems if len(stem) >= 3)
        ]
        remainder = [item for item in matches if item not in set(prioritized)]
        return tuple(prioritized + remainder)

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
        selected_exec = (executable or self.default_executable).strip()
        if not selected_exec:
            raise AdapterFailure(f"missing executable for adapter {self.name}")
        argv = self._build_argv(resolved, files=files, changed_paths=changed_paths)
        return tuple(
            self.build_command(
                executable=selected_exec,
                argv=args,
                working_directory=str(resolved),
                timeout_seconds=timeout_seconds,
            )
            for args in argv
        )

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = (root, files, changed_paths)
        return ()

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
        return GenericBoundedAdapter._malformed(f"{self.name}: structured test report required")
