"""Rust ecosystem L3 adapter (`cargo test`, `cargo nextest`, `cargo-mutants`, `proptest`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from ._common import ManifestDrivenAdapter, finalize_parsed_result, parse_junit_xml
from .generic import GenericBoundedAdapter, ParsedTestResult

_CARGO_RESULT_RE = re.compile(
    r"test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out",
    re.IGNORECASE,
)


class RustAdapter(ManifestDrivenAdapter):
    name = "rust-cargo"
    ecosystem = "rust"
    adapter_level = "L3"
    adapter_status = "L3_VERIFIED"
    languages = ("rust",)
    frameworks = ("cargo", "nextest", "proptest", "cargo-mutants")
    supported_manifests = ("Cargo.toml",)
    test_globs = ("tests/*.rs", "tests/**/*.rs", "*_test.rs", "src/**/*.rs")
    default_executable = "cargo"

    def discover_from_root(self, root: Path, *, changed_paths: tuple[str, ...] = ()) -> tuple[str, ...]:
        candidates = super().discover_from_root(root, changed_paths=changed_paths)
        resolved = root.expanduser().resolve()
        verified: list[str] = []
        for rel in candidates:
            if rel.startswith("tests/") or "/tests/" in rel or rel.endswith("_test.rs"):
                verified.append(rel)
                continue
            if rel.endswith(".rs"):
                try:
                    if "#[cfg(test)]" in (resolved / rel).read_text(encoding="utf-8", errors="ignore"):
                        verified.append(rel)
                except OSError:
                    continue
        return tuple(verified)

    def _build_argv(
        self,
        root: Path,
        *,
        files: tuple[str, ...],
        changed_paths: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        cargo_manifests = [item for item in files if Path(item).name == "Cargo.toml"]
        if any(Path(item).name == "nextest.toml" for item in files):
            return (("nextest", "run", "--locked"),)
        if changed_paths and len(cargo_manifests) > 1:
            changed_crates = self._affected_manifests(cargo_manifests, changed_paths)
            safe_crates = [m for m in changed_crates if not any(part.startswith("-") for part in Path(m).parts)]
            if safe_crates:
                return tuple(("test", "--locked", f"--manifest-path={manifest}") for manifest in safe_crates)
        return (("test", "--locked", "--workspace"),)

    @staticmethod
    def _affected_manifests(manifests: list[str], changed_paths: tuple[str, ...]) -> list[str]:
        roots = sorted(
            (str(Path(item).parent).replace("\\", "/") for item in manifests),
            key=len,
            reverse=True,
        )
        matched: list[str] = []
        for changed in changed_paths:
            norm = changed.replace("\\", "/")
            for crate_dir in roots:
                if crate_dir == "." or norm.startswith(f"{crate_dir}/"):
                    manifest = "Cargo.toml" if crate_dir == "." else f"{crate_dir}/Cargo.toml"
                    if manifest not in matched:
                        matched.append(manifest)
                    break
        return matched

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
                detail="cargo test command interrupted",
                raw_output=output,
            )
        json_res = self._parse_libtest_json(output, exit_code=exit_code)
        if json_res is not None:
            return json_res
        matches = _CARGO_RESULT_RE.findall(output)
        if matches:
            passed = sum(int(m[0]) for m in matches)
            failed = sum(int(m[1]) for m in matches)
            ignored = sum(int(m[2]) for m in matches)
            filtered = sum(int(m[4]) for m in matches)
            discovered = passed + failed + ignored + filtered
            return finalize_parsed_result(
                discovered=discovered,
                passed=passed,
                failed=failed,
                ignored=ignored,
                filtered=filtered,
                exit_code=exit_code,
                detail=f"cargo test parsed across {len(matches)} suite(s) ({passed}/{discovered} passed)",
                raw_output=output,
            )
        return GenericBoundedAdapter._malformed("missing cargo test structured output")

    @staticmethod
    def _parse_libtest_json(output: str, *, exit_code: int | None) -> ParsedTestResult | None:
        suites = 0
        passed = 0
        failed = 0
        ignored = 0
        filtered = 0
        saw_json_event = False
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
            event_obj = cast(dict[str, object], raw)
            if event_obj.get("type") == "suite" and event_obj.get("event") in {"ok", "failed"}:
                saw_json_event = True
                suites += 1
                p = event_obj.get("passed", 0)
                f = event_obj.get("failed", 0)
                ig = event_obj.get("ignored", 0)
                fl = event_obj.get("filtered_out", 0)
                if not all(type(x) is int and x >= 0 for x in (p, f, ig, fl)):
                    return GenericBoundedAdapter._malformed("malformed cargo suite JSON counters")
                passed += cast(int, p)
                failed += cast(int, f)
                ignored += cast(int, ig)
                filtered += cast(int, fl)
        if not saw_json_event:
            return None
        discovered = passed + failed + ignored + filtered
        return finalize_parsed_result(
            discovered=discovered,
            passed=passed,
            failed=failed,
            ignored=ignored,
            filtered=filtered,
            exit_code=exit_code,
            detail=f"cargo libtest JSON parsed ({suites} suite(s), {passed}/{discovered} passed)",
            raw_output=output,
        )


__all__ = ["RustAdapter"]
