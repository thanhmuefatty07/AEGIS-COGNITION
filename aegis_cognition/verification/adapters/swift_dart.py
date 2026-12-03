"""Swift & Dart/Flutter ecosystem L2 adapters (`swift test`, `dart test`, `flutter test`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml, validate_positional_targets
from .generic import BoundedCommand, GenericBoundedAdapter, ParsedTestResult

_XCTEST_RE = re.compile(r"Executed\s+(\d+)\s+tests?,\s+with\s+(\d+)\s+failures?", re.IGNORECASE)


class SwiftAdapter(ManifestDrivenAdapter):
    name = "swift-test"
    ecosystem = "swift"
    adapter_level = "L2"
    adapter_status = "L2_STRUCTURED"
    languages = ("swift",)
    frameworks = ("xctest", "swift-testing")
    supported_manifests = ("Package.swift",)
    test_globs = ("Tests/**/*.swift", "*Tests.swift")
    default_executable = "swift"

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = (root, files)
        args = ["test", "--xunit-output", "swift-results.xml"]
        if changed_paths:
            stems = [
                Path(p).stem
                for p in changed_paths
                if p.endswith(".swift") and Path(p).stem and not Path(p).stem.startswith("-")
            ]
            if stems:
                args.append(f"--filter={'|'.join(re.escape(s) for s in stems[:16])}")
        return (tuple(args),)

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
                detail="swift test interrupted",
                raw_output=output,
            )
        matches = _XCTEST_RE.findall(output)
        if matches:
            total, failed = int(matches[-1][0]), int(matches[-1][1])
            passed = max(0, total - failed)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                exit_code=exit_code,
                detail=f"swift test parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing Swift xunit XML or XCTest summary")


class DartAdapter(ManifestDrivenAdapter):
    name = "dart-test"
    ecosystem = "dart"
    adapter_level = "L2"
    adapter_status = "L2_STRUCTURED"
    languages = ("dart",)
    frameworks = ("dart-test", "flutter-test")
    supported_manifests = ("pubspec.yaml",)
    test_globs = ("test/**/*_test.dart", "*_test.dart")
    default_executable = "dart"

    def _is_flutter(self, root: Path) -> bool:
        pubspec = root / "pubspec.yaml"
        if not pubspec.is_file():
            return False
        try:
            text = pubspec.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return "sdk: flutter" in text or "flutter:" in text

    def plan_commands(
        self,
        root: Path,
        *,
        changed_paths: tuple[str, ...] = (),
        executable: str | None = None,
        timeout_seconds: float = 90.0,
    ) -> tuple[BoundedCommand, ...]:
        resolved = root.expanduser().resolve()
        selected = executable or ("flutter" if self._is_flutter(resolved) else "dart")
        return super().plan_commands(
            root,
            changed_paths=changed_paths,
            executable=selected,
            timeout_seconds=timeout_seconds,
        )

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = (root, files)
        targets = (
            validate_positional_targets(self.discover_from_root(root, changed_paths=changed_paths)[:64])
            if changed_paths
            else ()
        )
        if self._is_flutter(root):
            return (("test", "--machine", "--", *targets),) if targets else (("test", "--machine"),)
        return (("test", "--reporter", "json", "--", *targets),) if targets else (("test", "--reporter", "json"),)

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
                detail="dart/flutter test interrupted",
                raw_output=output,
            )
        passed = 0
        failed = 0
        skipped = 0
        saw_done = False
        for line in output.splitlines():
            stripped = line.strip()
            if not (stripped.startswith("{") and stripped.endswith("}")):
                continue
            try:
                raw: object = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            ev = cast(dict[str, object], raw)
            if ev.get("type") == "testDone":
                if ev.get("hidden") is True:
                    continue
                saw_done = True
                if ev.get("skipped") is True:
                    skipped += 1
                elif ev.get("result") == "success":
                    passed += 1
                else:
                    failed += 1
        if saw_done:
            discovered = passed + failed + skipped
            return finalize_parsed_result(
                discovered=discovered,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"Dart/Flutter machine JSON parsed ({passed}/{discovered} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing Dart/Flutter machine JSON testDone events")


__all__ = ["DartAdapter", "SwiftAdapter"]
