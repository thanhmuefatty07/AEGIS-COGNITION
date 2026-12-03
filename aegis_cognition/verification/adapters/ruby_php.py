"""Ruby & PHP ecosystem L2 adapters (`rspec`, `minitest`, `phpunit`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import cast

from ._common import (
    ManifestDrivenAdapter,
    extract_json_object,
    finalize_parsed_result,
    parse_junit_xml,
    validate_positional_targets,
)
from .generic import GenericBoundedAdapter, ParsedTestResult

_RSPEC_SUMMARY_RE = re.compile(
    r"(\d+)\s+examples?,\s+(\d+)\s+failures?(?:,\s+(\d+)\s+pending)?",
    re.IGNORECASE,
)
_PHPUNIT_OK_RE = re.compile(r"OK\s*\((\d+)\s+tests?,\s+\d+\s+assertions?\)", re.IGNORECASE)
_PHPUNIT_FAIL_RE = re.compile(
    r"Tests:\s*(\d+),\s*Assertions:\s*\d+(?:,\s*Failures:\s*(\d+))?(?:,\s*Errors:\s*(\d+))?(?:,\s*Skipped:\s*(\d+))?",
    re.IGNORECASE,
)


class RubyAdapter(ManifestDrivenAdapter):
    name = "ruby-test"
    ecosystem = "ruby"
    adapter_level = "L2"
    adapter_status = "L2_STRUCTURED"
    languages = ("ruby",)
    frameworks = ("rspec", "minitest")
    supported_manifests = ("Gemfile", "Rakefile", ".rspec")
    test_globs = ("spec/**/*_spec.rb", "test/**/*_test.rb", "*_spec.rb", "*_test.rb")
    default_executable = "bundle"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        targets = (
            validate_positional_targets(self.discover_from_root(root, changed_paths=changed_paths)[:64])
            if changed_paths
            else ()
        )
        if any("spec" in f for f in files):
            if targets:
                return (("exec", "rspec", "--format", "json", "--", *targets),)
            return (("exec", "rspec", "--format", "json"),)
        return (("exec", "rake", "test"),)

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
            return parse_junit_xml(junit_xml, exit_code=exit_code, timed_out=timed_out, cancelled=cancelled)
        if timed_out or cancelled:
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
                detail="ruby test interrupted",
                raw_output=output,
            )
        json_obj = extract_json_object(output)
        if json_obj is not None and isinstance(json_obj.get("summary"), dict):
            summary = cast(dict[str, object], json_obj["summary"])
            total = summary.get("example_count")
            failed = summary.get("failure_count", 0)
            pending = summary.get("pending_count", 0)
            if type(total) is int and type(failed) is int and type(pending) is int:
                passed = max(0, total - failed - pending)
                return finalize_parsed_result(
                    discovered=total,
                    passed=passed,
                    failed=failed,
                    skipped=pending,
                    exit_code=exit_code,
                    detail=f"RSpec JSON parsed ({passed}/{total} passed)",
                    raw_output=output,
                )
        match = _RSPEC_SUMMARY_RE.search(output)
        if match:
            total = int(match.group(1))
            failed = int(match.group(2))
            pending = int(match.group(3) or 0)
            passed = max(0, total - failed - pending)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=pending,
                exit_code=exit_code,
                detail=f"RSpec text parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing RSpec JSON or JUnit XML")


class PhpAdapter(ManifestDrivenAdapter):
    name = "php-test"
    ecosystem = "php"
    adapter_level = "L2"
    adapter_status = "L2_STRUCTURED"
    languages = ("php",)
    frameworks = ("phpunit", "pest")
    supported_manifests = ("composer.json", "phpunit.xml", "phpunit.xml.dist")
    test_globs = ("tests/**/*Test.php", "*Test.php")
    default_executable = "phpunit"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = files
        targets = (
            validate_positional_targets(self.discover_from_root(root, changed_paths=changed_paths)[:64])
            if changed_paths
            else ()
        )
        if targets:
            return (("--log-junit", "phpunit-junit.xml", "--", *targets),)
        return (("--log-junit", "phpunit-junit.xml"),)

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
            return parse_junit_xml(junit_xml, exit_code=exit_code, timed_out=timed_out, cancelled=cancelled)
        if timed_out or cancelled:
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
                detail="phpunit interrupted",
                raw_output=output,
            )
        ok_match = _PHPUNIT_OK_RE.search(output)
        if ok_match:
            total = int(ok_match.group(1))
            return finalize_parsed_result(
                discovered=total,
                passed=total,
                failed=0,
                exit_code=exit_code,
                detail=f"PHPUnit parsed ({total}/{total} passed)",
                raw_output=output,
            )
        fail_match = _PHPUNIT_FAIL_RE.search(output)
        if fail_match:
            total = int(fail_match.group(1))
            failed = int(fail_match.group(2) or 0) + int(fail_match.group(3) or 0)
            skipped = int(fail_match.group(4) or 0)
            passed = max(0, total - failed - skipped)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"PHPUnit summary parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing PHPUnit JUnit XML or summary")


__all__ = ["PhpAdapter", "RubyAdapter"]
