"""Clean-room JUnit XML & Cargo test-summary multiset and assertion-count parity gate.

Compares baseline vs candidate test execution inventories by multiset identity
``(file, classname, name, status, assertions)`` to enforce No-Regression Subset
Parity, zero silent skips/xfails/ignores/filters, and zero assertion drops.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Literal
from xml.etree import ElementTree


_MAX_REPORT_BYTES = 64 * 1024 * 1024

CaseStatus = Literal["passed", "failed", "error", "skipped", "xfailed"]

_CARGO_RUNNING_RE = re.compile(r"^running (?P<count>\d+) tests?$", re.ASCII)
_CARGO_RESULT_RE = re.compile(
    r"^test result: (?P<result>ok|FAILED)\. "
    r"(?P<passed>\d+) passed; (?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; (?P<measured>\d+) measured; "
    r"(?P<filtered>\d+) filtered out; finished in (?P<duration>\d+(?:\.\d+)?s)$",
    re.ASCII,
)
_CARGO_CASE_RE = re.compile(r"^test (?P<name>.+) \.\.\. (?P<result>ok|FAILED|ignored)(?:,\s+.*)?$")


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _normalize_rel_file(raw: str) -> str:
    return raw.strip().replace("\\", "/")


@dataclass(frozen=True, slots=True)
class TestCaseRecord:
    file: str
    classname: str
    name: str
    status: CaseStatus
    assertions: int | None = None

    @property
    def identity_tuple(self) -> tuple[str, str, str]:
        return (self.file, self.classname, self.name)

    @property
    def display_key(self) -> str:
        prefix = f"{self.file}::" if self.file else ""
        return f"{prefix}{self.classname}::{self.name}" if self.classname else f"{prefix}{self.name}"

    def as_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "classname": self.classname,
            "name": self.name,
            "status": self.status,
            "assertions": self.assertions,
        }


@dataclass(frozen=True, slots=True)
class ExecutionInventory:
    format: Literal["junit-xml", "cargo-libtest"]
    cases: tuple[TestCaseRecord, ...]
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int
    xfailed: int
    filtered: int
    report_sha256: str

    def as_dict(self) -> dict[str, object]:
        return {
            "format": self.format,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "errors": self.errors,
            "skipped": self.skipped,
            "xfailed": self.xfailed,
            "filtered": self.filtered,
            "report_sha256": self.report_sha256,
            "case_count": len(self.cases),
        }


@dataclass(frozen=True, slots=True)
class DeletionManifestEntry:
    file: str
    classname: str
    name: str
    reason: str
    approved_by: str

    def validate(self) -> None:
        if not self.name.strip():
            raise ValueError("deletion manifest entry requires a non-empty test name")
        if not self.reason.strip():
            raise ValueError("deletion manifest entry requires a non-empty reason")
        if not self.approved_by.strip():
            raise ValueError("deletion manifest entry requires a non-empty approved_by")

    @property
    def identity_tuple(self) -> tuple[str, str, str]:
        return (_normalize_rel_file(self.file), self.classname.strip(), self.name.strip())


@dataclass(frozen=True, slots=True)
class ParityViolation:
    code: str
    test_key: str
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "test_key": self.test_key,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ParityReport:
    ok: bool
    baseline_count: int
    candidate_count: int
    matched_count: int
    added_cases: tuple[str, ...]
    dropped_cases: tuple[str, ...]
    regressed_cases: tuple[str, ...]
    assertion_drops: tuple[str, ...]
    skipped_cases: tuple[str, ...]
    approved_deletions: tuple[str, ...]
    error_codes: tuple[str, ...]
    violations: tuple[ParityViolation, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "baseline_count": self.baseline_count,
            "candidate_count": self.candidate_count,
            "matched_count": self.matched_count,
            "added_cases": list(self.added_cases),
            "dropped_cases": list(self.dropped_cases),
            "regressed_cases": list(self.regressed_cases),
            "assertion_drops": list(self.assertion_drops),
            "skipped_cases": list(self.skipped_cases),
            "approved_deletions": list(self.approved_deletions),
            "error_codes": list(self.error_codes),
            "violations": [v.as_dict() for v in self.violations],
        }


def _read_bounded_bytes(source: str | bytes | Path) -> bytes:
    if isinstance(source, Path):
        if source.is_symlink() or getattr(source, "is_junction", lambda: False)():
            raise ValueError(f"test report refuses symlink/junction path: {source}")
        with source.open("rb") as handle:
            raw = handle.read(_MAX_REPORT_BYTES + 1)
    elif isinstance(source, bytes):
        raw = source
    else:
        raw = source.encode("utf-8")
    if len(raw) > _MAX_REPORT_BYTES:
        raise ValueError("test report exceeds the 64 MiB size limit")
    if not raw:
        raise ValueError("test report is empty")
    return raw


def _parse_non_negative_int(raw: str | None, field_name: str) -> int | None:
    if raw is None or not raw.strip():
        return None
    try:
        value = int(raw.strip(), 10)
    except ValueError as error:
        raise ValueError(f"invalid integer for {field_name}: {raw!r}") from error
    if value < 0:
        raise ValueError(f"negative integer for {field_name}: {value}")
    return value


def _extract_case_assertions(case_elem: ElementTree.Element) -> int | None:
    direct = _parse_non_negative_int(case_elem.attrib.get("assertions"), "assertions")
    if direct is not None:
        return direct
    for child in case_elem:
        if _xml_local_name(child.tag) == "properties":
            for prop in child:
                if _xml_local_name(prop.tag) == "property" and prop.attrib.get("name") in {
                    "aese.assertions",
                    "assertions",
                }:
                    parsed = _parse_non_negative_int(prop.attrib.get("value"), "aese.assertions")
                    if parsed is not None:
                        return parsed
    return None


def parse_junit_xml_inventory(source: str | bytes | Path) -> ExecutionInventory:
    """Parse a JUnit XML report into a multiset `ExecutionInventory`."""

    payload = _read_bounded_bytes(source)
    if payload.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00<", b"<\x00")):
        raise ValueError("JUnit XML must be UTF-8 encoded")
    try:
        xml_text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("JUnit XML is not valid UTF-8") from error
    lowered = xml_text.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("JUnit XML DOCTYPE/ENTITY declarations are forbidden")
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as error:
        raise ValueError("JUnit XML is malformed") from error
    root_name = _xml_local_name(root.tag)
    if root_name not in {"testsuite", "testsuites"}:
        raise ValueError("JUnit XML root must be <testsuite> or <testsuites>")

    cases: list[TestCaseRecord] = []
    passed = 0
    failed = 0
    errors = 0
    skipped = 0
    xfailed = 0
    header_failures = 0
    header_errors = 0
    header_skipped = 0
    for node in root.iter():
        local_tag = _xml_local_name(node.tag)
        if local_tag == "testsuite":
            header_failures += _parse_non_negative_int(node.attrib.get("failures"), "failures") or 0
            header_errors += _parse_non_negative_int(node.attrib.get("errors"), "errors") or 0
            header_skipped += _parse_non_negative_int(node.attrib.get("skipped"), "skipped") or 0
            continue
        if local_tag != "testcase":
            continue
        classname = node.attrib.get("classname", "").strip()
        name = node.attrib.get("name", "").strip()
        if not name:
            raise ValueError("JUnit <testcase> missing non-empty name attribute")
        file_attr = _normalize_rel_file(node.attrib.get("file", ""))
        assertions = _extract_case_assertions(node)

        # Evaluate all child outcome tags with strict severity precedence:
        # error > failed > xfailed > skipped > passed.
        status_rank: dict[CaseStatus, int] = {
            "passed": 0,
            "skipped": 1,
            "xfailed": 2,
            "failed": 3,
            "error": 4,
        }
        status: CaseStatus = "passed"
        for child in node:
            local = _xml_local_name(child.tag)
            candidate_status: CaseStatus | None = None
            if local == "error":
                candidate_status = "error"
            elif local in {"failure", "rerunFailure", "flakyFailure"}:
                candidate_status = "failed"
            elif local == "skipped":
                skip_type = (child.attrib.get("type", "") + " " + child.attrib.get("message", "")).casefold()
                candidate_status = "xfailed" if "xfail" in skip_type else "skipped"
            if candidate_status is not None and status_rank[candidate_status] > status_rank[status]:
                status = candidate_status

        if status == "passed":
            passed += 1
        elif status == "failed":
            failed += 1
        elif status == "error":
            errors += 1
        elif status == "xfailed":
            xfailed += 1
        else:
            skipped += 1

        cases.append(
            TestCaseRecord(
                file=file_attr,
                classname=classname,
                name=name,
                status=status,
                assertions=assertions,
            )
        )

    effective_failed = max(failed, header_failures)
    effective_errors = max(errors, header_errors)
    extra_skipped = max(0, header_skipped - (skipped + xfailed))
    effective_skipped = skipped + extra_skipped

    return ExecutionInventory(
        format="junit-xml",
        cases=tuple(cases),
        total=max(len(cases), passed + effective_failed + effective_errors + effective_skipped + xfailed),
        passed=passed,
        failed=effective_failed,
        errors=effective_errors,
        skipped=effective_skipped,
        xfailed=xfailed,
        filtered=0,
        report_sha256=hashlib.sha256(payload).hexdigest(),
    )


def parse_cargo_summary_inventory(source: str | bytes | Path) -> ExecutionInventory:
    """Parse Cargo libtest stdout output into a multiset `ExecutionInventory`."""

    payload = _read_bounded_bytes(source)
    text = payload.decode("utf-8", errors="replace")
    cases: list[TestCaseRecord] = []
    suite_cases: list[TestCaseRecord] = []
    suite_index = 0
    pending_run_count: int | None = None
    reading_failures = False
    passed = 0
    failed = 0
    skipped = 0
    filtered = 0
    summary_seen = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("running "):
            match = _CARGO_RUNNING_RE.fullmatch(line)
            if match is None or pending_run_count is not None:
                raise ValueError("Cargo libtest header is malformed or overlapping")
            pending_run_count = int(match.group("count"), 10)
            suite_index += 1
            suite_cases = []
            reading_failures = False
            continue
        if line.startswith("test result:"):
            match = _CARGO_RESULT_RE.fullmatch(line)
            if match is None or pending_run_count is None:
                raise ValueError("Cargo libtest result summary is malformed or unbound")
            summary_result = match.group("result")
            c_passed = int(match.group("passed"), 10)
            c_failed = int(match.group("failed"), 10)
            c_ignored = int(match.group("ignored"), 10)
            c_measured = int(match.group("measured"), 10)
            c_filtered = int(match.group("filtered"), 10)
            if c_passed + c_failed + c_ignored + c_measured != pending_run_count:
                raise ValueError("Cargo libtest running count disagrees with summary")
            if summary_result == "FAILED" and c_failed == 0:
                raise ValueError("Cargo libtest summary reported FAILED with 0 failed tests")
            if summary_result == "ok" and c_failed > 0:
                raise ValueError("Cargo libtest summary reported ok with non-zero failed tests")
            if c_measured > 0:
                raise ValueError("Cargo libtest summary contains unverified measured entries")
            if suite_cases:
                itemized_passed = sum(1 for item in suite_cases if item.status == "passed")
                itemized_failed = sum(1 for item in suite_cases if item.status == "failed")
                itemized_skipped = sum(1 for item in suite_cases if item.status == "skipped")
                if (
                    len(suite_cases) != pending_run_count
                    or itemized_passed != c_passed
                    or itemized_failed != c_failed
                    or itemized_skipped != c_ignored
                ):
                    raise ValueError("Cargo libtest itemized test cases disagree with suite summary counts")
            elif pending_run_count > 0:
                raise ValueError("Cargo libtest summary is missing itemized test case lines")
            cases.extend(suite_cases)
            passed += c_passed
            failed += c_failed
            skipped += c_ignored
            filtered += c_filtered
            summary_seen += 1
            pending_run_count = None
            suite_cases = []
            reading_failures = False
            continue
        if pending_run_count is not None and line:
            if line == "failures:":
                reading_failures = True
                continue
            if reading_failures:
                continue
            case_match = _CARGO_CASE_RE.fullmatch(line)
            if case_match is None:
                continue
            raw_res = case_match.group("result")
            status: CaseStatus = "passed" if raw_res == "ok" else "failed" if raw_res == "FAILED" else "skipped"
            suite_cases.append(
                TestCaseRecord(
                    file="",
                    classname=f"cargo-suite-{suite_index}",
                    name=case_match.group("name").strip(),
                    status=status,
                    assertions=None,
                )
            )

    if pending_run_count is not None or summary_seen == 0:
        raise ValueError("Cargo libtest output is incomplete or missing test result summary")

    return ExecutionInventory(
        format="cargo-libtest",
        cases=tuple(cases),
        total=passed + failed + skipped,
        passed=passed,
        failed=failed,
        errors=0,
        skipped=skipped,
        xfailed=0,
        filtered=filtered,
        report_sha256=hashlib.sha256(payload).hexdigest(),
    )


def _format_identity(identity: tuple[str, str, str]) -> str:
    file_path, classname, name = identity
    prefix = f"{file_path}::" if file_path else ""
    return f"{prefix}{classname}::{name}" if classname else f"{prefix}{name}"


def compare_execution_inventories(
    baseline: ExecutionInventory,
    candidate: ExecutionInventory,
    *,
    deletion_manifest: Sequence[DeletionManifestEntry] = (),
    allow_skips: bool = False,
) -> ParityReport:
    """Enforce No-Regression Subset Parity, zero skips/xfails, and assertion-count monotonicity."""

    approved_counter: Counter[tuple[str, str, str]] = Counter()
    for entry in deletion_manifest:
        entry.validate()
        approved_counter[entry.identity_tuple] += 1

    violations: list[ParityViolation] = []
    error_codes: list[str] = []

    def _add_error(code: str) -> None:
        if code not in error_codes:
            error_codes.append(code)

    skipped_cases: list[str] = []
    if not allow_skips:
        for case in candidate.cases:
            if case.status in {"skipped", "xfailed"}:
                skipped_cases.append(case.display_key)
                _add_error("SKIP_DISALLOWED")
                violations.append(
                    ParityViolation(
                        code="SKIP_DISALLOWED",
                        test_key=case.display_key,
                        detail=f"candidate test has disallowed status {case.status!r}",
                    )
                )
        aggregate_skips = candidate.skipped + candidate.xfailed
        if aggregate_skips > len(skipped_cases):
            _add_error("SKIP_DISALLOWED")
            violations.append(
                ParityViolation(
                    code="SKIP_DISALLOWED",
                    test_key="<inventory-skipped>",
                    detail=(
                        f"candidate summary reported {aggregate_skips} skipped/ignored/xfailed tests "
                        f"({len(skipped_cases)} itemized)"
                    ),
                )
            )
        if candidate.filtered > 0:
            _add_error("SKIP_DISALLOWED")
            violations.append(
                ParityViolation(
                    code="SKIP_DISALLOWED",
                    test_key="<cargo-filtered>",
                    detail=f"candidate filtered out {candidate.filtered} tests",
                )
            )

    failed_or_error_cases = [case for case in candidate.cases if case.status in {"failed", "error"}]
    for case in failed_or_error_cases:
        _add_error("TEST_FAILURE")
        violations.append(
            ParityViolation(
                code="TEST_FAILURE",
                test_key=case.display_key,
                detail=f"candidate test ended with non-passing status {case.status!r}",
            )
        )
    aggregate_failures = candidate.failed + candidate.errors
    if aggregate_failures > len(failed_or_error_cases):
        _add_error("TEST_FAILURE")
        violations.append(
            ParityViolation(
                code="TEST_FAILURE",
                test_key="<inventory-failures>",
                detail=(
                    f"candidate summary reported {aggregate_failures} failed/error tests "
                    f"({len(failed_or_error_cases)} itemized)"
                ),
            )
        )

    if candidate.total == 0:
        _add_error("ZERO_TESTS")
        _add_error("JUNIT_INVENTORY_REGRESSION")
        violations.append(
            ParityViolation(
                code="ZERO_TESTS",
                test_key="<inventory>",
                detail="candidate executed zero tests",
            )
        )

    baseline_by_id: dict[tuple[str, str, str], list[TestCaseRecord]] = defaultdict(list)
    for case in baseline.cases:
        baseline_by_id[case.identity_tuple].append(case)

    candidate_by_id: dict[tuple[str, str, str], list[TestCaseRecord]] = defaultdict(list)
    for case in candidate.cases:
        candidate_by_id[case.identity_tuple].append(case)

    dropped_cases: list[str] = []
    regressed_cases: list[str] = []
    assertion_drops: list[str] = []
    approved_deletions: list[str] = []
    matched_count = 0

    for identity, base_records in sorted(baseline_by_id.items()):
        key_str = _format_identity(identity)
        base_passed = [rec for rec in base_records if rec.status == "passed"]
        if not base_passed:
            continue
        cand_records = list(candidate_by_id.get(identity, ()))
        cand_passed = [rec for rec in cand_records if rec.status == "passed"]
        cand_non_passed = [rec for rec in cand_records if rec.status != "passed"]

        # Match passing baseline occurrences to passing candidate occurrences first.
        base_sorted = sorted(base_passed, key=lambda r: (r.assertions is not None, r.assertions or 0), reverse=True)
        cand_passed_sorted = sorted(
            cand_passed, key=lambda r: (r.assertions is not None, r.assertions or 0), reverse=True
        )
        paired = min(len(base_sorted), len(cand_passed_sorted))
        for idx in range(paired):
            matched_count += 1
            b_rec = base_sorted[idx]
            c_rec = cand_passed_sorted[idx]
            if b_rec.assertions is not None and (c_rec.assertions is None or c_rec.assertions < b_rec.assertions):
                assertion_drops.append(key_str)
                _add_error("JUNIT_INVENTORY_REGRESSION")
                violations.append(
                    ParityViolation(
                        code="JUNIT_INVENTORY_REGRESSION",
                        test_key=key_str,
                        detail=(
                            f"assertion count dropped from baseline={b_rec.assertions} to candidate={c_rec.assertions}"
                        ),
                    )
                )

        remaining_base = len(base_sorted) - paired
        if remaining_base > 0:
            # Check if remaining baseline passed tests regressed to failed/error/skipped/xfailed.
            regressed_here = min(remaining_base, len(cand_non_passed))
            for idx in range(regressed_here):
                regressed_cases.append(key_str)
                _add_error("JUNIT_INVENTORY_REGRESSION")
                violations.append(
                    ParityViolation(
                        code="JUNIT_INVENTORY_REGRESSION",
                        test_key=key_str,
                        detail=f"baseline passed test regressed to {cand_non_passed[idx].status!r}",
                    )
                )
            still_missing = remaining_base - regressed_here
            for _ in range(still_missing):
                if approved_counter[identity] > 0:
                    approved_counter[identity] -= 1
                    approved_deletions.append(key_str)
                else:
                    dropped_cases.append(key_str)
                    _add_error("JUNIT_INVENTORY_REGRESSION")
                    violations.append(
                        ParityViolation(
                            code="JUNIT_INVENTORY_REGRESSION",
                            test_key=key_str,
                            detail="baseline passed test was silently dropped without an approved deletion manifest",
                        )
                    )

    # Identify newly added candidate test identities (including multiplicity increases).
    added_cases: list[str] = []
    for identity, cand_records in sorted(candidate_by_id.items()):
        extra = len(cand_records) - len(baseline_by_id.get(identity, ()))
        if extra > 0:
            key_str = _format_identity(identity)
            added_cases.extend([key_str] * extra)

    return ParityReport(
        ok=not violations,
        baseline_count=baseline.total,
        candidate_count=candidate.total,
        matched_count=matched_count,
        added_cases=tuple(added_cases),
        dropped_cases=tuple(dropped_cases),
        regressed_cases=tuple(regressed_cases),
        assertion_drops=tuple(assertion_drops),
        skipped_cases=tuple(skipped_cases),
        approved_deletions=tuple(approved_deletions),
        error_codes=tuple(error_codes),
        violations=tuple(violations),
    )


def check_candidate_zero_skip(
    candidate: ExecutionInventory,
    *,
    required_test_keys: Iterable[str] = (),
) -> ParityReport:
    """Validate a single candidate inventory without a baseline (zero skips + non-empty + required keys)."""

    empty_baseline = ExecutionInventory(
        format=candidate.format,
        cases=(),
        total=0,
        passed=0,
        failed=0,
        errors=0,
        skipped=0,
        xfailed=0,
        filtered=0,
        report_sha256="0" * 64,
    )
    report = compare_execution_inventories(empty_baseline, candidate, allow_skips=False)
    present_keys = {case.display_key for case in candidate.cases if case.status == "passed"}
    missing = [key for key in required_test_keys if key not in present_keys]
    if not missing:
        return report
    extra_violations = [
        ParityViolation(
            code="JUNIT_INVENTORY_REGRESSION",
            test_key=key,
            detail="required test did not pass in candidate inventory",
        )
        for key in missing
    ]
    merged_codes = tuple(dict.fromkeys((*report.error_codes, "JUNIT_INVENTORY_REGRESSION")))
    return ParityReport(
        ok=False,
        baseline_count=report.baseline_count,
        candidate_count=report.candidate_count,
        matched_count=report.matched_count,
        added_cases=report.added_cases,
        dropped_cases=tuple((*report.dropped_cases, *missing)),
        regressed_cases=report.regressed_cases,
        assertion_drops=report.assertion_drops,
        skipped_cases=report.skipped_cases,
        approved_deletions=report.approved_deletions,
        error_codes=merged_codes,
        violations=tuple((*report.violations, *extra_violations)),
    )


__all__ = [
    "CaseStatus",
    "DeletionManifestEntry",
    "ExecutionInventory",
    "ParityReport",
    "ParityViolation",
    "TestCaseRecord",
    "check_candidate_zero_skip",
    "compare_execution_inventories",
    "parse_cargo_summary_inventory",
    "parse_junit_xml_inventory",
]
