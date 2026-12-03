"""Go ecosystem L2/L3 adapter (`go test -json`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml
from .generic import GenericBoundedAdapter, ParsedTestResult


class GoAdapter(ManifestDrivenAdapter):
    name = "go-test"
    ecosystem = "go"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("go",)
    frameworks = ("go-test",)
    supported_manifests = ("go.mod", "go.work")
    test_globs = ("*_test.go", "**/*_test.go")
    default_executable = "go"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        if changed_paths:
            pkgs = sorted({str(Path(p).parent).replace("\\", "/") for p in changed_paths if p.endswith(".go")})
            pkg_specs = [
                f"./{p}" if p != "." else "." for p in pkgs if not any(part.startswith("-") for part in Path(p).parts)
            ]
            if pkg_specs:
                return (("test", "-json", "--", *pkg_specs[:32]),)
        return (("test", "-json", "--", "./..."),)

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
                detail="go test interrupted",
                raw_output=output,
            )
        outcomes: dict[tuple[str, str], str] = {}
        build_failed = False
        saw_json = False
        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if not (stripped.startswith("{") and stripped.endswith("}")):
                return GenericBoundedAdapter._malformed("non-JSON line in `go test -json` stream")
            try:
                raw: object = json.loads(stripped)
            except json.JSONDecodeError:
                return GenericBoundedAdapter._malformed("malformed JSON in `go test -json` stream")
            if not isinstance(raw, dict):
                return GenericBoundedAdapter._malformed("non-object JSON line in `go test -json`")
            saw_json = True
            event = cast(dict[str, object], raw)
            action = event.get("Action")
            pkg = str(event.get("Package", ""))
            test_name = event.get("Test")
            if action == "build-fail":
                build_failed = True
            if isinstance(test_name, str) and test_name and action in {"pass", "fail", "skip"}:
                # Subtests contain `/`; only count leaf outcomes or distinct recorded tests cleanly.
                outcomes[(pkg, test_name)] = cast(str, action)

        if not saw_json:
            return GenericBoundedAdapter._malformed("empty `go test -json` output")
        if build_failed:
            return finalize_parsed_result(
                discovered=0,
                passed=0,
                failed=0,
                exit_code=exit_code if exit_code not in (None, 0) else 2,
                detail="go test reported build-fail",
                raw_output=output,
            )
        passed = sum(1 for v in outcomes.values() if v == "pass")
        failed = sum(1 for v in outcomes.values() if v == "fail")
        skipped = sum(1 for v in outcomes.values() if v == "skip")
        discovered = len(outcomes)
        return finalize_parsed_result(
            discovered=discovered,
            passed=passed,
            failed=failed,
            skipped=skipped,
            exit_code=exit_code,
            detail=f"go test -json parsed ({passed}/{discovered} passed)",
            raw_output=output,
        )


__all__ = ["GoAdapter"]
