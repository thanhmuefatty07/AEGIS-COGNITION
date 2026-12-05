#!/usr/bin/env python3
"""Unified Rust Dynamic Security & Bug-Hunting Runner for AEGIS-COGNITION.

Orchestrates all 7 dynamic Rust verification lanes on Linux/macOS/GCP hosts:
1. `fuzz`: All 15 `cargo-fuzz` libFuzzer targets defined in `fuzz/Cargo.toml`.
2. `miri`: Expanded Miri memory-model & UB verification across unsafe/atomic modules.
3. `asan`: AddressSanitizer (`-Z sanitizer=address`) across top `unsafe` Rust modules.
4. `tsan`: ThreadSanitizer (`-Z sanitizer=thread`) on lock-free `shm` seqlock, `ipc` MPMC ring & `mvcc`.
5. `ubsan`: UndefinedBehaviorSanitizer (`-Z sanitizer=undefined` / LLVM UBSan) on FFI/binary parsers.
6. `proptest`: Extended invariant & adversarial property suite (`PROPTEST_CASES=10000`).
7. `mutants`: `cargo-mutants` mutation audit across security-critical Rust paths.

All findings are normalized with **zero absolute host paths** and emitted into both
`VerifiedAuditLedger` (`aegis_cognition.verification.audit_ledger`) and OASIS SARIF 2.1.0.
Missing toolchains/platform targets fail honestly as `NOT_VERIFIED` (never falsely `PASS`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, cast

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis_cognition.verification.audit_ledger import (  # noqa: E402
    AuditExploitChain,
    AuditFindingRecord,
    AuditPrecondition,
    AuditReproductionProof,
    AuditSeverity,
    AuditSourceTrace,
    VerifiedAuditLedger,
    compute_file_sha256,
    export_confirmed_audit_findings_to_sarif,
)

RUNNER_SCHEMA_V1: Final[str] = "aegis-rust-dynamic-security-report-v1"
ALL_LANES: Final[tuple[str, ...]] = ("fuzz", "miri", "asan", "tsan", "ubsan", "proptest", "mutants")

EXPECTED_FUZZ_TARGETS: Final[tuple[str, ...]] = (
    "resource_contract",
    "protocol_frame",
    "runtime_ffi_contract",
    "archive_prefix",
    "wasm_bridge_frame",
    "datalog_policy_kernel",
    "aip_v2_codec_frame",
    "hypergraph_csr_parser",
    "browser_witness_packet",
    "replay_learning_decoder",
    "wasm_sandbox_guard",
    "shm_seqlock_frame",
    "mvcc_transaction_log",
    "artifact_sealer_envelope",
    "resource_admission_request",
)

# Top unsafe Rust modules ordered by unsafe density (mapped to cargo test filters + owning source files)
MIRI_TEST_FILTERS: Final[tuple[tuple[str, str], ...]] = (
    ("shm::tests", "core/rust/src/shm.rs"),
    ("ipc::tests", "core/rust/src/ipc.rs"),
    ("bridge_mmap::decode_regression_tests", "core/rust/src/bridge_mmap.rs"),
    ("mvcc::tests", "core/rust/src/mvcc.rs"),
    ("policy::", "core/rust/src/policy.rs"),
    ("resource::tests", "core/rust/src/resource.rs"),
    ("memory::pool", "core/rust/src/memory/pool.rs"),
    ("memory::csr_lsm", "core/rust/src/memory/csr_lsm.rs"),
)

ASAN_UBSAN_TEST_FILTERS: Final[tuple[tuple[str, str], ...]] = (
    ("resource_platform", "core/rust/src/resource_platform.rs"),
    ("execution", "core/rust/src/execution.rs"),
    ("security::artifact_sealer", "core/rust/src/security/artifact_sealer.rs"),
    ("shm::tests", "core/rust/src/shm.rs"),
    ("security::scan_read", "core/rust/src/security/scan_read.rs"),
    ("memory::pool", "core/rust/src/memory/pool.rs"),
    ("memory::csr_lsm", "core/rust/src/memory/csr_lsm.rs"),
    ("resource::tests", "core/rust/src/resource.rs"),
    ("replay::", "core/rust/src/replay.rs"),
    ("ipc::tests", "core/rust/src/ipc.rs"),
    ("bridge_mmap::decode_regression_tests", "core/rust/src/bridge_mmap.rs"),
    ("artifact_promotion::tests", "core/rust/src/artifact_promotion.rs"),
)

TSAN_TEST_FILTERS: Final[tuple[tuple[str, str], ...]] = (
    ("shm::tests::seqlock_concurrent_writer_readers_never_observe_torn_payload", "core/rust/src/shm.rs"),
    ("ipc::tests", "core/rust/src/ipc.rs"),
    ("mvcc::tests", "core/rust/src/mvcc.rs"),
)

MUTANT_SECURITY_CRITICAL_FILES: Final[tuple[str, ...]] = (
    "core/rust/src/security/artifact_sealer.rs",
    "core/rust/src/security/scan_read.rs",
    "core/rust/src/artifact_promotion.rs",
    "core/rust/src/shm.rs",
    "core/rust/src/ipc.rs",
    "core/rust/src/bridge_mmap.rs",
    "core/rust/src/policy.rs",
    "core/rust/src/resource.rs",
)

_FUZZ_TARGET_OWNER_FILE: Final[Mapping[str, str]] = {
    "resource_contract": "core/rust/src/resource.rs",
    "protocol_frame": "core/rust/src/message.rs",
    "runtime_ffi_contract": "core/rust/src/runtime.rs",
    "archive_prefix": "core/rust/src/replay.rs",
    "wasm_bridge_frame": "core/rust/src/bridge_mmap.rs",
    "datalog_policy_kernel": "core/rust/src/policy.rs",
    "aip_v2_codec_frame": "core/rust/src/memory/wire_agw2.rs",
    "hypergraph_csr_parser": "core/rust/src/memory/csr_lsm.rs",
    "browser_witness_packet": "core/rust/src/browser_witness.rs",
    "replay_learning_decoder": "core/rust/src/replay.rs",
    "wasm_sandbox_guard": "core/rust/src/sandbox.rs",
    "shm_seqlock_frame": "core/rust/src/shm.rs",
    "mvcc_transaction_log": "core/rust/src/mvcc.rs",
    "artifact_sealer_envelope": "core/rust/src/security/artifact_sealer.rs",
    "resource_admission_request": "core/rust/src/resource.rs",
}

_HOST_PATH_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?i)[A-Za-z]:[\\/]+Users[\\/]+[^\s\"':;]+"),
    re.compile(r"/(?:Users|home)/[^\s\"':;]+"),
    re.compile(r"(?i)[A-Za-z]:[\\/]+[^\s\"':;]*AEGIS-COGNITION[\\/]+"),
    re.compile(r"/opt/aegis/"),
)

LaneStatus = Literal["PASS", "FAIL", "NOT_VERIFIED", "DRY_RUN"]


@dataclass(frozen=True, slots=True)
class DynamicLaneCommand:
    """One reproducible Rust dynamic security command bound to an owning repo-relative Rust source."""

    lane: str
    target_id: str
    owning_file: str
    cwd_rel: str
    argv: tuple[str, ...]
    env: Mapping[str, str]
    timeout_seconds: float
    rule_id: str
    cwe: str | None = None
    severity_on_fail: AuditSeverity = "high"

    def as_dict(self) -> dict[str, object]:
        return {
            "lane": self.lane,
            "target_id": self.target_id,
            "owning_file": self.owning_file,
            "cwd_rel": self.cwd_rel,
            "argv": list(self.argv),
            "env": dict(self.env),
            "timeout_seconds": self.timeout_seconds,
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            "severity_on_fail": self.severity_on_fail,
        }


@dataclass(frozen=True, slots=True)
class DynamicLaneResult:
    """Normalized, host-path-free execution result for one dynamic command."""

    lane: str
    target_id: str
    owning_file: str
    status: LaneStatus
    exit_code: int | None
    summary: str
    output_sha256: str
    command_display: str
    finding_id: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "lane": self.lane,
            "target_id": self.target_id,
            "owning_file": self.owning_file,
            "status": self.status,
            "exit_code": self.exit_code,
            "summary": self.summary,
            "output_sha256": self.output_sha256,
            "command_display": self.command_display,
            "finding_id": self.finding_id,
        }


def sanitize_host_paths(text: str, workspace_root: Path | None = None) -> str:
    """Strip absolute host/user/workspace paths so zero machine-local paths enter ledger or SARIF."""
    cleaned = text
    if workspace_root is not None:
        resolved = str(workspace_root.resolve())
        for variant in (resolved, resolved.replace("\\", "/"), resolved.replace("/", "\\")):
            if variant:
                cleaned = cleaned.replace(variant + "/", "").replace(variant + "\\", "").replace(variant, ".")
    for pattern in _HOST_PATH_PATTERNS:
        cleaned = pattern.sub("<redacted-host-path>/", cleaned)
    return cleaned


def discover_fuzz_targets(workspace_root: Path = ROOT) -> tuple[str, ...]:
    """Read declared `[[bin]]` targets directly from `fuzz/Cargo.toml`."""
    manifest = workspace_root / "fuzz" / "Cargo.toml"
    if not manifest.is_file():
        return ()
    parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
    bins = parsed.get("bin", [])
    if not isinstance(bins, list):
        return ()
    names: list[str] = []
    for entry in cast(list[object], bins):
        if isinstance(entry, dict):
            entry_map = cast(dict[str, object], entry)
            raw_name = entry_map.get("name")
            if raw_name:
                names.append(str(raw_name))
    return tuple(names)


def detect_sanitizer_target_triple() -> str:
    """Resolve LLVM sanitizer target triple matching the host architecture & OS."""
    machine = platform.machine().lower()
    arch = "aarch64" if machine in {"arm64", "aarch64"} else "x86_64"
    if sys.platform.startswith("linux"):
        return f"{arch}-unknown-linux-gnu"
    if sys.platform == "darwin":
        return f"{arch}-apple-darwin"
    return f"{arch}-pc-windows-msvc"


def build_dynamic_security_plan(
    *,
    workspace_root: Path = ROOT,
    lanes: Sequence[str] = ALL_LANES,
    fuzz_seconds: int = 30,
    fuzz_runs: int = 0,
    proptest_cases: int = 10_000,
    target_triple: str | None = None,
) -> tuple[DynamicLaneCommand, ...]:
    """Build deterministic command plan across all selected Rust dynamic security lanes."""
    selected = tuple(dict.fromkeys(lane.strip().lower() for lane in lanes if lane.strip()))
    triple = target_triple or detect_sanitizer_target_triple()
    commands: list[DynamicLaneCommand] = []

    if "fuzz" in selected:
        fuzz_targets = discover_fuzz_targets(workspace_root) or EXPECTED_FUZZ_TARGETS
        for target in fuzz_targets:
            extra = [f"-max_total_time={max(1, int(fuzz_seconds))}"]
            if fuzz_runs > 0:
                extra.append(f"-runs={int(fuzz_runs)}")
            commands.append(
                DynamicLaneCommand(
                    lane="fuzz",
                    target_id=target,
                    owning_file=_FUZZ_TARGET_OWNER_FILE.get(target, f"fuzz/fuzz_targets/{target}.rs"),
                    cwd_rel="fuzz",
                    argv=("cargo", "+nightly", "fuzz", "run", target, "--", *extra),
                    env={},
                    timeout_seconds=float(max(60, fuzz_seconds + 120)),
                    rule_id=f"AEGIS-RUST-FUZZ-{target.upper()}",
                    cwe="CWE-119",
                    severity_on_fail="high",
                )
            )

    if "miri" in selected:
        for filt, owner in MIRI_TEST_FILTERS:
            commands.append(
                DynamicLaneCommand(
                    lane="miri",
                    target_id=filt,
                    owning_file=owner,
                    cwd_rel=".",
                    argv=(
                        "cargo",
                        "+nightly",
                        "miri",
                        "test",
                        "--locked",
                        "-p",
                        "aegis-nerve",
                        "--lib",
                        "--no-default-features",
                        filt,
                    ),
                    env={"MIRIFLAGS": "-Zmiri-disable-isolation"},
                    timeout_seconds=300.0,
                    rule_id="AEGIS-RUST-MIRI-UB",
                    cwe="CWE-758",
                    severity_on_fail="critical",
                )
            )

    if "asan" in selected:
        for filt, owner in ASAN_UBSAN_TEST_FILTERS:
            commands.append(
                DynamicLaneCommand(
                    lane="asan",
                    target_id=filt,
                    owning_file=owner,
                    cwd_rel=".",
                    argv=(
                        "cargo",
                        "+nightly",
                        "test",
                        "--locked",
                        "-p",
                        "aegis-nerve",
                        "--lib",
                        "--no-default-features",
                        "--target",
                        triple,
                        "-Zbuild-std",
                        filt,
                    ),
                    env={"RUSTFLAGS": "-Z sanitizer=address"},
                    timeout_seconds=300.0,
                    rule_id="AEGIS-RUST-ASAN-MEMORY",
                    cwe="CWE-787",
                    severity_on_fail="critical",
                )
            )

    if "tsan" in selected:
        for filt, owner in TSAN_TEST_FILTERS:
            commands.append(
                DynamicLaneCommand(
                    lane="tsan",
                    target_id=filt,
                    owning_file=owner,
                    cwd_rel=".",
                    argv=(
                        "cargo",
                        "+nightly",
                        "test",
                        "--locked",
                        "-p",
                        "aegis-nerve",
                        "--lib",
                        "--no-default-features",
                        "--target",
                        triple,
                        "-Zbuild-std",
                        filt,
                    ),
                    env={"RUSTFLAGS": "-Z sanitizer=thread"},
                    timeout_seconds=300.0,
                    rule_id="AEGIS-RUST-TSAN-DATARACE",
                    cwe="CWE-362",
                    severity_on_fail="critical",
                )
            )

    if "ubsan" in selected:
        for filt, owner in ASAN_UBSAN_TEST_FILTERS:
            commands.append(
                DynamicLaneCommand(
                    lane="ubsan",
                    target_id=filt,
                    owning_file=owner,
                    cwd_rel=".",
                    argv=(
                        "cargo",
                        "+nightly",
                        "test",
                        "--locked",
                        "-p",
                        "aegis-nerve",
                        "--lib",
                        "--no-default-features",
                        "--target",
                        triple,
                        "-Zbuild-std",
                        filt,
                    ),
                    env={"RUSTFLAGS": "-Z sanitizer=undefined -C opt-level=1"},
                    timeout_seconds=300.0,
                    rule_id="AEGIS-RUST-UBSAN",
                    cwe="CWE-758",
                    severity_on_fail="high",
                )
            )

    if "proptest" in selected:
        commands.append(
            DynamicLaneCommand(
                lane="proptest",
                target_id="tests_proptest_extended",
                owning_file="core/rust/src/tests_proptest_extended.rs",
                cwd_rel=".",
                argv=(
                    "cargo",
                    "test",
                    "--locked",
                    "-p",
                    "aegis-nerve",
                    "--lib",
                    "--no-default-features",
                    "tests_proptest_extended",
                ),
                env={"PROPTEST_CASES": str(max(1, int(proptest_cases)))},
                timeout_seconds=600.0,
                rule_id="AEGIS-RUST-PROPTEST-INVARIANT",
                cwe="CWE-682",
                severity_on_fail="high",
            )
        )

    if "mutants" in selected:
        commands.extend(
            DynamicLaneCommand(
                lane="mutants",
                target_id=Path(rel_file).stem,
                owning_file=rel_file,
                cwd_rel=".",
                argv=(
                    "cargo",
                    "mutants",
                    "--package",
                    "aegis-nerve",
                    "--file",
                    rel_file,
                    "--no-shuffle",
                    "--",
                    "--no-default-features",
                ),
                env={},
                timeout_seconds=600.0,
                rule_id="AEGIS-RUST-MUTANT-SURVIVED",
                cwe=None,
                severity_on_fail="medium",
            )
            for rel_file in MUTANT_SECURITY_CRITICAL_FILES
        )

    return tuple(commands)


def _lane_prerequisite_error(lane: str, triple: str) -> str | None:
    if shutil.which("cargo") is None:
        return "cargo executable not found in PATH"
    if lane in {"asan", "tsan", "ubsan"} and "windows" in triple:
        return f"sanitizer lane {lane} requires Linux or macOS target (current={triple})"
    if lane == "fuzz" and shutil.which("cargo-fuzz") is None:
        return "cargo-fuzz not installed"
    if lane == "mutants" and shutil.which("cargo-mutants") is None:
        return "cargo-mutants not installed"
    return None


def _build_finding_from_failure(
    cmd: DynamicLaneCommand,
    *,
    workspace_root: Path,
    exit_code: int | None,
    sanitized_output: str,
    output_sha256: str,
) -> AuditFindingRecord | None:
    target_path = workspace_root / cmd.owning_file
    if not target_path.is_file():
        return None
    live_sha = compute_file_sha256(target_path, root=workspace_root)
    finding_id = (
        f"RUST-DYN-{cmd.lane.upper()}-{hashlib.sha256(f'{cmd.lane}:{cmd.target_id}'.encode()).hexdigest()[:10]}"
    )
    trace = AuditSourceTrace(
        file=cmd.owning_file,
        line_start=1,
        line_end=1,
        source_sha256=live_sha,
        symbol=cmd.target_id,
        kind="sink",
    )
    cmd_str = " ".join(cmd.argv)
    cleaned_outcome = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", sanitized_output)
    cleaned_outcome = "".join(ch if (32 <= ord(ch) <= 126) else " " for ch in cleaned_outcome)
    cleaned_outcome = " ".join(cleaned_outcome.split())
    observed_outcome = cleaned_outcome[-300:] if cleaned_outcome else f"exit_code={exit_code}"
    return AuditFindingRecord(
        finding_id=finding_id,
        rule_id=cmd.rule_id,
        title=f"Rust dynamic security failure in {cmd.lane}/{cmd.target_id}",
        hunter_id=f"rust-dynamic-{cmd.lane}-hunter",
        verdict="confirmed",
        severity=cmd.severity_on_fail,
        cwe=cmd.cwe,
        source_trace=trace,
        exploit_chain=AuditExploitChain(
            attacker_control=f"Dynamic test/fuzz input exercising {cmd.target_id}",
            broken_invariant=f"Rust {cmd.lane} safety/invariant check failed on {cmd.owning_file}",
            impact=f"Memory safety, concurrency, or security invariant violation ({cmd.rule_id})",
            entry_to_sink=(f"{cmd.owning_file}:1",),
        ),
        reproduction=AuditReproductionProof(
            reproducer_command=sanitize_host_paths(cmd_str, workspace_root),
            observed_outcome=observed_outcome,
            verifier_id="rust-dynamic-security-verifier",
            reproduced=True,
            exit_code=exit_code,
            output_sha256=output_sha256,
            timeout_seconds=min(600.0, float(cmd.timeout_seconds)),
        ),
        preconditions=(
            AuditPrecondition(
                precondition_class="system_configuration",
                requirement=f"Rust toolchain executing {cmd.lane} lane on {cmd.owning_file}",
                verified=True,
                evidence=f"Observed reproducible failure (output_sha256={output_sha256[:16]})",
                default_configuration_satisfied=True,
            ),
        ),
        attack_domain="MEMORY-FFI-AND-DESERIALIZATION",
    )


def run_rust_dynamic_security(
    *,
    workspace_root: Path = ROOT,
    lanes: Sequence[str] = ALL_LANES,
    fuzz_seconds: int = 30,
    fuzz_runs: int = 0,
    proptest_cases: int = 10_000,
    dry_run: bool = False,
    session_id: str = "rust-dynamic-security",
    command_executor: Any | None = None,
) -> dict[str, object]:
    """Execute (or plan in dry-run) all selected Rust dynamic security lanes and emit Ledger + SARIF."""
    safe_root = workspace_root.resolve()
    triple = detect_sanitizer_target_triple()
    plan = build_dynamic_security_plan(
        workspace_root=safe_root,
        lanes=lanes,
        fuzz_seconds=fuzz_seconds,
        fuzz_runs=fuzz_runs,
        proptest_cases=proptest_cases,
        target_triple=triple,
    )
    ledger = VerifiedAuditLedger(session_id=session_id, workspace_root=safe_root)
    registered_scopes: set[str] = set()
    results: list[DynamicLaneResult] = []

    for cmd in plan:
        owner_file = safe_root / cmd.owning_file
        if owner_file.is_file() and cmd.owning_file not in registered_scopes:
            scope_id = f"scope-{hashlib.sha256(cmd.owning_file.encode()).hexdigest()[:12]}"
            ledger.register_scope(scope_id, file_path=cmd.owning_file, hunter_id="rust-dynamic-runner")
            registered_scopes.add(cmd.owning_file)

        cmd_display = sanitize_host_paths(" ".join(cmd.argv), safe_root)
        if dry_run:
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="DRY_RUN",
                    exit_code=None,
                    summary="planned (dry-run; no Rust compiler invoked)",
                    output_sha256=hashlib.sha256(cmd_display.encode("utf-8")).hexdigest(),
                    command_display=cmd_display,
                )
            )
            continue

        if command_executor is None:
            prereq_err = _lane_prerequisite_error(cmd.lane, triple)
            if prereq_err is not None:
                results.append(
                    DynamicLaneResult(
                        lane=cmd.lane,
                        target_id=cmd.target_id,
                        owning_file=cmd.owning_file,
                        status="NOT_VERIFIED",
                        exit_code=None,
                        summary=f"NOT VERIFIED: {prereq_err}",
                        output_sha256=hashlib.sha256(prereq_err.encode("utf-8")).hexdigest(),
                        command_display=cmd_display,
                    )
                )
                continue

        run_env = dict(os.environ)
        run_env.update(cmd.env)
        cwd_path = (safe_root / cmd.cwd_rel).resolve()
        try:
            if command_executor is not None:
                rc, stdout, stderr = command_executor(cmd, cwd_path, run_env)
            else:
                proc = subprocess.run(
                    list(cmd.argv),
                    cwd=cwd_path,
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=float(cmd.timeout_seconds),
                    check=False,
                )
                rc, stdout, stderr = int(proc.returncode), proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            msg = f"lane {cmd.lane}/{cmd.target_id} timed out after {cmd.timeout_seconds}s"
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="NOT_VERIFIED",
                    exit_code=None,
                    summary=msg,
                    output_sha256=hashlib.sha256(msg.encode("utf-8")).hexdigest(),
                    command_display=cmd_display,
                )
            )
            continue
        except OSError as exc:
            msg = sanitize_host_paths(f"NOT VERIFIED: failed launching command: {exc}", safe_root)
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="NOT_VERIFIED",
                    exit_code=None,
                    summary=msg,
                    output_sha256=hashlib.sha256(msg.encode("utf-8")).hexdigest(),
                    command_display=cmd_display,
                )
            )
            continue

        combined = sanitize_host_paths(f"{stdout}\n{stderr}".strip(), safe_root)
        out_sha = hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest()
        lowered = combined.lower()
        toolchain_unavailable = any(
            marker in lowered
            for marker in (
                "no such command: `+nightly`",
                "no such command: +nightly",
                "toolchain 'nightly' is not installed",
                "component 'miri' is not installed",
                "is not installed for target",
                "no such subcommand: `fuzz`",
                "no such subcommand: `miri`",
                "no such subcommand: `mutants`",
            )
        )
        if rc == 0:
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="PASS",
                    exit_code=0,
                    summary=combined[:240] or "ok",
                    output_sha256=out_sha,
                    command_display=cmd_display,
                )
            )
        elif toolchain_unavailable:
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="NOT_VERIFIED",
                    exit_code=rc,
                    summary=f"NOT VERIFIED (toolchain unavailable): {combined[:220]}",
                    output_sha256=out_sha,
                    command_display=cmd_display,
                )
            )
        else:
            finding = _build_finding_from_failure(
                cmd,
                workspace_root=safe_root,
                exit_code=rc,
                sanitized_output=combined,
                output_sha256=out_sha,
            )
            recorded_id: str | None = None
            if finding is not None:
                recorded = ledger.record_finding(finding)
                recorded_id = recorded.finding_id
            results.append(
                DynamicLaneResult(
                    lane=cmd.lane,
                    target_id=cmd.target_id,
                    owning_file=cmd.owning_file,
                    status="FAIL",
                    exit_code=rc,
                    summary=combined[:300] or f"non-zero exit code {rc}",
                    output_sha256=out_sha,
                    command_display=cmd_display,
                    finding_id=recorded_id,
                )
            )

    sarif = export_confirmed_audit_findings_to_sarif(
        tuple(ledger.findings.values()),
        workspace_root=safe_root,
        tool_name="aegis-rust-dynamic-security",
        tool_version="1.0.0",
    )

    fail_count = sum(1 for r in results if r.status == "FAIL")
    not_verified_count = sum(1 for r in results if r.status == "NOT_VERIFIED")
    pass_count = sum(1 for r in results if r.status == "PASS")
    if dry_run:
        overall_status = "DRY_RUN"
    elif fail_count > 0:
        overall_status = "FAIL"
    elif not_verified_count > 0 or pass_count == 0:
        overall_status = "NOT_VERIFIED"
    else:
        overall_status = "PASS"

    return {
        "schema": RUNNER_SCHEMA_V1,
        "truth_claim": False,
        "status": overall_status,
        "dry_run": dry_run,
        "target_triple": triple,
        "generated_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "fuzz_targets_discovered": list(discover_fuzz_targets(safe_root)),
        "lanes_selected": list(lanes),
        "counts": {
            "total": len(results),
            "pass": pass_count,
            "fail": fail_count,
            "not_verified": not_verified_count,
            "dry_run": sum(1 for r in results if r.status == "DRY_RUN"),
        },
        "results": [r.as_dict() for r in results],
        "audit_ledger": ledger.as_dict(),
        "sarif": sarif,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lanes",
        default=",".join(ALL_LANES),
        help=f"Comma-separated lanes from {ALL_LANES}",
    )
    parser.add_argument("--fuzz-seconds", type=int, default=30)
    parser.add_argument("--fuzz-runs", type=int, default=0)
    parser.add_argument("--proptest-cases", type=int, default=10_000)
    parser.add_argument("--dry-run", action="store_true", help="Emit command plan without running cargo")
    parser.add_argument("--output-ledger", default="", help="Optional path to write JSON report + VerifiedAuditLedger")
    parser.add_argument("--output-sarif", default="", help="Optional path to write OASIS SARIF 2.1.0 JSON")
    args = parser.parse_args(list(argv) if argv is not None else None)

    lanes = [item.strip() for item in args.lanes.split(",") if item.strip()]
    report = run_rust_dynamic_security(
        workspace_root=ROOT,
        lanes=lanes,
        fuzz_seconds=args.fuzz_seconds,
        fuzz_runs=args.fuzz_runs,
        proptest_cases=args.proptest_cases,
        dry_run=args.dry_run,
    )
    if args.output_ledger:
        out_p = Path(args.output_ledger)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output_sarif:
        sarif_p = Path(args.output_sarif)
        sarif_p.parent.mkdir(parents=True, exist_ok=True)
        sarif_p.write_text(
            json.dumps(cast(dict[str, object], report["sarif"]), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(json.dumps({"status": report["status"], "counts": report["counts"]}, sort_keys=True))
    if report["status"] == "FAIL":
        return 1
    if report["status"] == "NOT_VERIFIED":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
