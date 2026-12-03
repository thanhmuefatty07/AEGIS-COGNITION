"""JVM ecosystem L3 adapter (Maven Surefire & Gradle JUnit XML)."""

from __future__ import annotations

import re
from pathlib import Path

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml, validate_positional_targets
from .generic import BoundedCommand, GenericBoundedAdapter, ParsedTestResult

_SUREFIRE_RE = re.compile(
    r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+),\s*Skipped:\s*(\d+)",
    re.IGNORECASE,
)


class JvmAdapter(ManifestDrivenAdapter):
    name = "jvm-junit"
    ecosystem = "jvm"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("jvm",)
    frameworks = ("junit-maven", "junit-gradle")
    supported_manifests = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    test_globs = ("*Test.java", "*Tests.java", "*Test.kt", "src/test/**/*.java", "src/test/**/*.kt")
    default_executable = "mvn"

    def plan_commands(
        self,
        root: Path,
        *,
        changed_paths: tuple[str, ...] = (),
        executable: str | None = None,
        timeout_seconds: float = 120.0,
    ) -> tuple[BoundedCommand, ...]:
        resolved = root.expanduser().resolve()
        has_gradle = any((resolved / name).is_file() for name in ("build.gradle", "build.gradle.kts"))
        # Never execute untrusted repo-local `./gradlew`; always require trusted system `gradle` or `mvn`.
        selected_exec = executable or ("gradle" if has_gradle else "mvn")
        return super().plan_commands(
            root,
            changed_paths=changed_paths,
            executable=selected_exec,
            timeout_seconds=timeout_seconds,
        )

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = root
        names = {Path(item).name for item in files}
        targets = (
            validate_positional_targets(self.discover_from_root(root, changed_paths=changed_paths)[:32])
            if changed_paths
            else ()
        )
        test_classes = [Path(t).stem for t in targets if Path(t).stem and not Path(t).stem.startswith("-")]
        if "build.gradle" in names or "build.gradle.kts" in names:
            args = ["test", *(f"--tests={cls}" for cls in test_classes)]
            return (tuple(args),)
        args = ["test", "-B"]
        if test_classes:
            args.append(f"-Dtest={','.join(test_classes)}")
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
                detail="jvm test interrupted",
                raw_output=output,
            )
        matches = _SUREFIRE_RE.findall(output)
        if matches:
            # Prefer summary lines or sum distinct module lines when present cleanly
            total = int(matches[-1][0])
            failed = int(matches[-1][1]) + int(matches[-1][2])
            skipped = int(matches[-1][3])
            passed = max(0, total - failed - skipped)
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"JVM test summary parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing JVM JUnit XML or Surefire summary")


__all__ = ["JvmAdapter"]
