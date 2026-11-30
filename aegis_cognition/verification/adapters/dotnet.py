""".NET ecosystem L3 adapter (`dotnet test --logger trx`)."""

from __future__ import annotations

import re
from pathlib import Path

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml, parse_trx_xml
from .generic import GenericBoundedAdapter, ParsedTestResult

_DOTNET_TOTAL_RE = re.compile(
    r"Total:\s*(\d+),\s*Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+)",
    re.IGNORECASE,
)


class DotnetAdapter(ManifestDrivenAdapter):
    name = "dotnet-test"
    ecosystem = "dotnet"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("dotnet",)
    frameworks = ("xunit", "nunit", "mstest")
    supported_manifests = ("global.json", "Directory.Build.props")
    test_globs = ("*.csproj", "*.sln", "*Tests.cs", "*Test.cs", "tests/**/*.cs")
    default_executable = "dotnet"

    def detect(self, project_files: tuple[str, ...] | list[str]) -> bool:
        if any(str(item).lower().endswith((".csproj", ".sln", ".fsproj")) for item in project_files):
            return True
        return super().detect(project_files)

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        _ = (root, files)
        args = ["test", "--nologo", "--logger", "trx;LogFileName=test-results.trx"]
        if changed_paths:
            stems = [Path(p).stem for p in changed_paths if p.endswith((".cs", ".fs"))]
            if stems:
                filt = "|".join(f"FullyQualifiedName~{stem}" for stem in stems[:12])
                args.extend(["--filter", filt])
        return (tuple(args),)

    def parse_command_output(
        self,
        output: str,
        *,
        exit_code: int | None,
        timed_out: bool = False,
        cancelled: bool = False,
        junit_xml: str | None = None,
        trx_xml: str | None = None,
    ) -> ParsedTestResult:
        if trx_xml is not None:
            return parse_trx_xml(
                trx_xml,
                exit_code=exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
            )
        if junit_xml is not None:
            stripped = junit_xml.lstrip()
            if "<TestRun" in stripped[:256]:
                return parse_trx_xml(
                    junit_xml,
                    exit_code=exit_code,
                    timed_out=timed_out,
                    cancelled=cancelled,
                )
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
                detail="dotnet test interrupted",
                raw_output=output,
            )
        match = _DOTNET_TOTAL_RE.search(output)
        if match:
            total, failed, passed, skipped = (int(match.group(i)) for i in range(1, 5))
            return finalize_parsed_result(
                discovered=total,
                passed=passed,
                failed=failed,
                skipped=skipped,
                exit_code=exit_code,
                detail=f"dotnet test summary parsed ({passed}/{total} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing dotnet TRX XML or summary")


__all__ = ["DotnetAdapter"]
