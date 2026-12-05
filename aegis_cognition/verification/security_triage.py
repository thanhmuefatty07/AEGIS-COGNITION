"""BugHunter-inspired 7-Question Triage Gate & Attack Surface Regression-Diff Hunting.

Synthesizes defensive triage rigor inspired by ``elementalsouls/Claude-BugHunter``:
1. Deterministic **7-Question Triage Gate** producing strict 4-way outcomes:
   ``PASS | KILL | CHAIN-REQUIRED | DOWNGRADE``, backed by concrete exploit-chain
   and typed ``entrypoint -> propagation -> sink`` trace validation.
2. **AttackSurfaceSnapshot** & ``diff_attack_surfaces(before, after)`` regression-diff
   hunting detecting newly exposed HTTP, MCP, PyO3 FFI, and Tauri RPC entrypoints,
   security policy relaxations, and newly introduced ``unsafe`` Rust blocks.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, cast

from .audit_ledger import (
    AuditExploitChain,
    AuditFindingRecord,
    AuditPrecondition,
    AuditSeverity,
    AuditSourceTrace,
)
from .closure_ledger import ClosurePathSafetyError, validate_safe_fs_path, validate_safe_relative_path
from .contracts import canonical_hash

ATTACK_SURFACE_SCHEMA_V1: Final[str] = "aegis-attack-surface-snapshot-v1"
TRIAGE_GATE_SCHEMA_V1: Final[str] = "aegis-seven-question-triage-v1"

TriageOutcome = Literal["PASS", "KILL", "CHAIN-REQUIRED", "DOWNGRADE"]
TRIAGE_OUTCOMES: Final[frozenset[str]] = frozenset({"PASS", "KILL", "CHAIN-REQUIRED", "DOWNGRADE"})
EntrypointKind = Literal["http", "mcp", "ffi", "tauri"]

_SEVERITY_DOWNGRADE_MAP: Final[dict[AuditSeverity, AuditSeverity]] = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "low",
}

_SKIP_SCAN_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "target",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".local",
        "graphify-out",
        "dist",
        "build",
    }
)

# ---------------------------------------------------------------------------
# 1. Seven-Question Triage Gate (PASS | KILL | CHAIN-REQUIRED | DOWNGRADE)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SevenQuestionAssessment:
    """Explicit answers to the 7 BugHunter triage questions."""

    q1_attacker_controlled_input: bool
    q2_reachable_production_path: bool
    q3_security_boundary_crossed: bool
    q4_mitigations_bypassed: bool
    q5_preconditions_realistic: bool
    q6_standalone_impact: bool
    q7_reproducible_evidence: bool
    required_chain_primitives: tuple[str, ...] = ()
    notes: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "q1_attacker_controlled_input": self.q1_attacker_controlled_input,
            "q2_reachable_production_path": self.q2_reachable_production_path,
            "q3_security_boundary_crossed": self.q3_security_boundary_crossed,
            "q4_mitigations_bypassed": self.q4_mitigations_bypassed,
            "q5_preconditions_realistic": self.q5_preconditions_realistic,
            "q6_standalone_impact": self.q6_standalone_impact,
            "q7_reproducible_evidence": self.q7_reproducible_evidence,
            "required_chain_primitives": list(self.required_chain_primitives),
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class ExploitChainValidation:
    """Mechanical validation result of a finding's exploit chain, traces, and preconditions."""

    valid: bool
    has_entrypoint: bool
    has_sink: bool
    has_propagation: bool
    all_preconditions_verified: bool
    non_default_preconditions: tuple[str, ...]
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "has_entrypoint": self.has_entrypoint,
            "has_sink": self.has_sink,
            "has_propagation": self.has_propagation,
            "all_preconditions_verified": self.all_preconditions_verified,
            "non_default_preconditions": list(self.non_default_preconditions),
            "errors": list(self.errors),
        }


@dataclass(frozen=True, slots=True)
class TriageVerdict:
    """Deterministic 4-way triage gate verdict bound by canonical SHA-256."""

    finding_id: str
    outcome: TriageOutcome
    original_severity: AuditSeverity | None
    effective_severity: AuditSeverity | None
    question_results: dict[str, bool]
    chain_validation: ExploitChainValidation
    required_chain_primitives: tuple[str, ...]
    rationale: tuple[str, ...]
    triage_hash: str = ""

    def __post_init__(self) -> None:
        if self.outcome not in TRIAGE_OUTCOMES:
            raise ValueError(f"invalid triage outcome: {self.outcome}")
        if not self.triage_hash:
            object.__setattr__(self, "triage_hash", canonical_hash(self._hash_body()))

    def _hash_body(self) -> dict[str, object]:
        return {
            "schema": TRIAGE_GATE_SCHEMA_V1,
            "finding_id": self.finding_id,
            "outcome": self.outcome,
            "original_severity": self.original_severity,
            "effective_severity": self.effective_severity,
            "question_results": dict(sorted(self.question_results.items())),
            "chain_validation": self.chain_validation.as_dict(),
            "required_chain_primitives": list(self.required_chain_primitives),
            "rationale": list(self.rationale),
        }

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["triage_hash"] = self.triage_hash
        return body


def validate_exploit_chain_bundle(
    exploit_chain: AuditExploitChain | None,
    *,
    traces: Sequence[AuditSourceTrace] = (),
    preconditions: Sequence[AuditPrecondition] = (),
) -> ExploitChainValidation:
    """Mechanically validate exploit chain completeness, trace progression, and preconditions."""
    errors: list[str] = []
    if exploit_chain is None:
        errors.append("MISSING_EXPLOIT_CHAIN")
    else:
        try:
            exploit_chain.validate()
        except Exception as exc:
            errors.append(f"INVALID_EXPLOIT_CHAIN:{exc}")
        if len(exploit_chain.attacker_control.strip()) < 4:
            errors.append("WEAK_ATTACKER_CONTROL_SPEC")
        if len(exploit_chain.broken_invariant.strip()) < 4:
            errors.append("WEAK_BROKEN_INVARIANT_SPEC")
        if len(exploit_chain.impact.strip()) < 4:
            errors.append("WEAK_IMPACT_SPEC")

    kinds: set[str] = set()
    for trace in traces:
        try:
            trace.validate()
            kinds.add(trace.kind)
        except Exception as exc:
            errors.append(f"INVALID_SOURCE_TRACE:{exc}")

    has_entrypoint = "entrypoint" in kinds
    has_propagation = "propagation" in kinds
    has_sink = "sink" in kinds
    if traces and not (has_entrypoint and has_sink):
        errors.append("INCOMPLETE_ENTRYPOINT_TO_SINK_TRACE")

    all_pre_verified = True
    non_default: list[str] = []
    for pre in preconditions:
        try:
            pre.validate()
        except Exception as exc:
            errors.append(f"INVALID_PRECONDITION:{exc}")
            all_pre_verified = False
            continue
        if not pre.verified:
            all_pre_verified = False
        if not pre.default_configuration_satisfied:
            non_default.append(f"{pre.precondition_class}:{pre.requirement}")

    return ExploitChainValidation(
        valid=not errors,
        has_entrypoint=has_entrypoint,
        has_sink=has_sink,
        has_propagation=has_propagation,
        all_preconditions_verified=all_pre_verified,
        non_default_preconditions=tuple(non_default),
        errors=tuple(errors),
    )


def evaluate_seven_question_triage(
    finding: AuditFindingRecord,
    assessment: SevenQuestionAssessment,
    *,
    require_entrypoint_to_sink: bool = True,
) -> TriageVerdict:
    """Run the fail-closed 7-Question Triage Gate producing PASS | KILL | CHAIN-REQUIRED | DOWNGRADE."""
    all_traces = (finding.source_trace, *finding.source_traces)
    chain_val = validate_exploit_chain_bundle(
        finding.exploit_chain,
        traces=all_traces,
        preconditions=finding.preconditions,
    )
    q_map = {
        "q1_attacker_controlled_input": bool(assessment.q1_attacker_controlled_input),
        "q2_reachable_production_path": bool(assessment.q2_reachable_production_path),
        "q3_security_boundary_crossed": bool(assessment.q3_security_boundary_crossed),
        "q4_mitigations_bypassed": bool(assessment.q4_mitigations_bypassed),
        "q5_preconditions_realistic": bool(assessment.q5_preconditions_realistic),
        "q6_standalone_impact": bool(assessment.q6_standalone_impact),
        "q7_reproducible_evidence": bool(assessment.q7_reproducible_evidence),
    }

    rationale: list[str] = []
    # Hard KILL gates: Q1 (attacker control), Q2 (reachability), Q3 (boundary crossed), Q4 (mitigations bypassed)
    if not assessment.q1_attacker_controlled_input:
        rationale.append("KILL:Q1_NO_ATTACKER_CONTROLLED_INPUT")
    if not assessment.q2_reachable_production_path:
        rationale.append("KILL:Q2_UNREACHABLE_OR_TEST_ONLY_PATH")
    if not assessment.q3_security_boundary_crossed:
        rationale.append("KILL:Q3_NO_SECURITY_BOUNDARY_CROSSED")
    if not assessment.q4_mitigations_bypassed:
        rationale.append("KILL:Q4_MITIGATIONS_HOLD")
    if finding.verdict == "rejected":
        rationale.append("KILL:ALREADY_DISPROVED_IN_LEDGER")

    if rationale:
        return TriageVerdict(
            finding_id=finding.finding_id,
            outcome="KILL",
            original_severity=finding.severity,
            effective_severity=None,
            question_results=q_map,
            chain_validation=chain_val,
            required_chain_primitives=assessment.required_chain_primitives,
            rationale=tuple(rationale),
        )

    # Exploit-chain requirement: missing chain, non-standalone impact, or explicit chained primitives
    if not assessment.q6_standalone_impact or assessment.required_chain_primitives:
        if not assessment.q6_standalone_impact:
            rationale.append("CHAIN-REQUIRED:Q6_NO_STANDALONE_IMPACT")
        if assessment.required_chain_primitives:
            rationale.append("CHAIN-REQUIRED:EXPLICIT_PRIMITIVE_DEPENDENCY")
        if not chain_val.valid:
            rationale.extend(f"CHAIN-REQUIRED:{err}" for err in chain_val.errors)
        eff_sev = _SEVERITY_DOWNGRADE_MAP[finding.severity] if finding.severity is not None else None
        return TriageVerdict(
            finding_id=finding.finding_id,
            outcome="CHAIN-REQUIRED",
            original_severity=finding.severity,
            effective_severity=eff_sev,
            question_results=q_map,
            chain_validation=chain_val,
            required_chain_primitives=assessment.required_chain_primitives,
            rationale=tuple(rationale),
        )

    # Missing exploit chain completely without reproducibility -> KILL (speculative)
    if finding.exploit_chain is None and not assessment.q7_reproducible_evidence:
        return TriageVerdict(
            finding_id=finding.finding_id,
            outcome="KILL",
            original_severity=finding.severity,
            effective_severity=None,
            question_results=q_map,
            chain_validation=chain_val,
            required_chain_primitives=assessment.required_chain_primitives,
            rationale=("KILL:MISSING_EXPLOIT_CHAIN_AND_REPRODUCTION",),
        )

    # DOWNGRADE triggers: unrealistic/non-default preconditions, missing reproducer, or partial trace
    downgrade_reasons: list[str] = []
    if not assessment.q5_preconditions_realistic:
        downgrade_reasons.append("DOWNGRADE:Q5_NON_DEFAULT_OR_UNREALISTIC_PRECONDITIONS")
    if not assessment.q7_reproducible_evidence:
        downgrade_reasons.append("DOWNGRADE:Q7_REPRODUCTION_NOT_YET_OBSERVED")
    if require_entrypoint_to_sink and not (chain_val.has_entrypoint and chain_val.has_sink):
        downgrade_reasons.append("DOWNGRADE:INCOMPLETE_ENTRYPOINT_TO_SINK_TRACE")
    if finding.preconditions and not chain_val.all_preconditions_verified:
        downgrade_reasons.append("DOWNGRADE:UNVERIFIED_PRECONDITIONS")
    if finding.stale_invalidated:
        downgrade_reasons.append("DOWNGRADE:STALE_SOURCE_SHA256")
    if not chain_val.valid:
        downgrade_reasons.extend(
            f"DOWNGRADE:{err}" for err in chain_val.errors if err != "INCOMPLETE_ENTRYPOINT_TO_SINK_TRACE"
        )

    if downgrade_reasons:
        eff_sev = _SEVERITY_DOWNGRADE_MAP[finding.severity] if finding.severity is not None else None
        return TriageVerdict(
            finding_id=finding.finding_id,
            outcome="DOWNGRADE",
            original_severity=finding.severity,
            effective_severity=eff_sev,
            question_results=q_map,
            chain_validation=chain_val,
            required_chain_primitives=assessment.required_chain_primitives,
            rationale=tuple(dict.fromkeys(downgrade_reasons)),
        )

    return TriageVerdict(
        finding_id=finding.finding_id,
        outcome="PASS",
        original_severity=finding.severity,
        effective_severity=finding.severity,
        question_results=q_map,
        chain_validation=chain_val,
        required_chain_primitives=(),
        rationale=("PASS:ALL_7_TRIAGE_GATES_SATISFIED",),
    )


# ---------------------------------------------------------------------------
# 2. Attack Surface Snapshot & Regression-Diff Hunting
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AttackSurfaceEntrypoint:
    """Exposed HTTP, MCP, PyO3 FFI, or Tauri RPC entrypoint discovered in source."""

    kind: EntrypointKind
    file: str
    symbol: str
    line: int
    signature_hash: str

    def identity_key(self) -> tuple[str, str, str]:
        return (self.kind, self.file, self.symbol)

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "file": self.file,
            "symbol": self.symbol,
            "line": self.line,
            "signature_hash": self.signature_hash,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AttackSurfaceEntrypoint:
        return cls(
            kind=cast(EntrypointKind, str(payload["kind"])),
            file=str(payload["file"]),
            symbol=str(payload["symbol"]),
            line=int(cast(int, payload["line"])),
            signature_hash=str(payload["signature_hash"]),
        )


@dataclass(frozen=True, slots=True)
class PolicyPostureRecord:
    """Tracked security policy setting captured in a source or deployment file."""

    file: str
    policy_key: str
    value: str
    line: int
    strictness_rank: int  # higher = stricter; decrease between before -> after = relaxation!

    def identity_key(self) -> tuple[str, str]:
        return (self.file, self.policy_key)

    def as_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "policy_key": self.policy_key,
            "value": self.value,
            "line": self.line,
            "strictness_rank": self.strictness_rank,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> PolicyPostureRecord:
        return cls(
            file=str(payload["file"]),
            policy_key=str(payload["policy_key"]),
            value=str(payload["value"]),
            line=int(cast(int, payload["line"])),
            strictness_rank=int(cast(int, payload["strictness_rank"])),
        )


@dataclass(frozen=True, slots=True)
class UnsafeBlockRecord:
    """Tracked Rust `unsafe` block / `unsafe fn` / `unsafe impl` occurrence."""

    file: str
    kind: Literal["unsafe_block", "unsafe_fn", "unsafe_impl", "unsafe_extern"]
    line: int
    context_symbol: str
    snippet_hash: str

    def identity_key(self) -> tuple[str, str, str]:
        return (self.file, self.kind, self.snippet_hash)

    def as_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "kind": self.kind,
            "line": self.line,
            "context_symbol": self.context_symbol,
            "snippet_hash": self.snippet_hash,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> UnsafeBlockRecord:
        return cls(
            file=str(payload["file"]),
            kind=cast(Literal["unsafe_block", "unsafe_fn", "unsafe_impl", "unsafe_extern"], str(payload["kind"])),
            line=int(cast(int, payload["line"])),
            context_symbol=str(payload["context_symbol"]),
            snippet_hash=str(payload["snippet_hash"]),
        )


@dataclass(frozen=True, slots=True)
class PolicyRelaxationFinding:
    """Detected security policy downgrade between two AttackSurfaceSnapshots."""

    file: str
    policy_key: str
    before_value: str
    after_value: str
    before_rank: int
    after_rank: int
    reason: str

    def as_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "policy_key": self.policy_key,
            "before_value": self.before_value,
            "after_value": self.after_value,
            "before_rank": self.before_rank,
            "after_rank": self.after_rank,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class AttackSurfaceSnapshot:
    """Point-in-time inventory of exposed entrypoints, security policies, and Rust unsafe blocks."""

    revision: str
    entrypoints: tuple[AttackSurfaceEntrypoint, ...] = ()
    policies: tuple[PolicyPostureRecord, ...] = ()
    unsafe_blocks: tuple[UnsafeBlockRecord, ...] = ()
    files_scanned: int = 0
    snapshot_hash: str = ""

    def __post_init__(self) -> None:
        if not self.snapshot_hash:
            object.__setattr__(self, "snapshot_hash", canonical_hash(self._hash_body()))

    def _hash_body(self) -> dict[str, object]:
        return {
            "schema": ATTACK_SURFACE_SCHEMA_V1,
            "revision": self.revision,
            "files_scanned": self.files_scanned,
            "entrypoints": [e.as_dict() for e in self.entrypoints],
            "policies": [p.as_dict() for p in self.policies],
            "unsafe_blocks": [u.as_dict() for u in self.unsafe_blocks],
        }

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["snapshot_hash"] = self.snapshot_hash
        return body

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AttackSurfaceSnapshot:
        raw_ep = payload.get("entrypoints", ())
        raw_pol = payload.get("policies", ())
        raw_uns = payload.get("unsafe_blocks", ())
        return cls(
            revision=str(payload.get("revision", "")),
            entrypoints=tuple(
                AttackSurfaceEntrypoint.from_dict(cast(Mapping[str, object], item))
                for item in cast(list[object], raw_ep)
                if isinstance(item, Mapping)
            )
            if isinstance(raw_ep, list)
            else (),
            policies=tuple(
                PolicyPostureRecord.from_dict(cast(Mapping[str, object], item))
                for item in cast(list[object], raw_pol)
                if isinstance(item, Mapping)
            )
            if isinstance(raw_pol, list)
            else (),
            unsafe_blocks=tuple(
                UnsafeBlockRecord.from_dict(cast(Mapping[str, object], item))
                for item in cast(list[object], raw_uns)
                if isinstance(item, Mapping)
            )
            if isinstance(raw_uns, list)
            else (),
            files_scanned=int(cast(int, payload.get("files_scanned", 0))),
            snapshot_hash=str(payload.get("snapshot_hash", "")),
        )


@dataclass(frozen=True, slots=True)
class AttackSurfaceDiff:
    """Structured regression diff between two AttackSurfaceSnapshots."""

    before_revision: str
    after_revision: str
    added_entrypoints: tuple[AttackSurfaceEntrypoint, ...]
    removed_entrypoints: tuple[AttackSurfaceEntrypoint, ...]
    policy_relaxations: tuple[PolicyRelaxationFinding, ...]
    added_unsafe_blocks: tuple[UnsafeBlockRecord, ...]
    removed_unsafe_blocks: tuple[UnsafeBlockRecord, ...]
    has_security_regression: bool
    diff_hash: str = ""

    def __post_init__(self) -> None:
        if not self.diff_hash:
            object.__setattr__(self, "diff_hash", canonical_hash(self._hash_body()))

    def _hash_body(self) -> dict[str, object]:
        return {
            "before_revision": self.before_revision,
            "after_revision": self.after_revision,
            "added_entrypoints": [e.as_dict() for e in self.added_entrypoints],
            "removed_entrypoints": [e.as_dict() for e in self.removed_entrypoints],
            "policy_relaxations": [p.as_dict() for p in self.policy_relaxations],
            "added_unsafe_blocks": [u.as_dict() for u in self.added_unsafe_blocks],
            "removed_unsafe_blocks": [u.as_dict() for u in self.removed_unsafe_blocks],
            "has_security_regression": self.has_security_regression,
        }

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["diff_hash"] = self.diff_hash
        body["summary"] = {
            "added_entrypoints": len(self.added_entrypoints),
            "added_http_entrypoints": sum(1 for e in self.added_entrypoints if e.kind == "http"),
            "added_mcp_entrypoints": sum(1 for e in self.added_entrypoints if e.kind == "mcp"),
            "added_ffi_entrypoints": sum(1 for e in self.added_entrypoints if e.kind == "ffi"),
            "added_tauri_entrypoints": sum(1 for e in self.added_entrypoints if e.kind == "tauri"),
            "policy_relaxations": len(self.policy_relaxations),
            "added_unsafe_blocks": len(self.added_unsafe_blocks),
        }
        return body


_PY_HTTP_METHODS: Final[frozenset[str]] = frozenset(
    {"do_GET", "do_POST", "do_PUT", "do_DELETE", "do_PATCH", "do_HEAD", "do_OPTIONS"}
)
_PY_ROUTE_DECORATOR_ATTRS: Final[frozenset[str]] = frozenset({"route", "get", "post", "put", "delete", "patch"})
_PY_POLICY_BOOL_STRICT_TRUE: Final[frozenset[str]] = frozenset(
    {
        "require_os_sandbox",
        "reject_hardlinks",
        "no_address",
        "private_google_access",
        "verify_env_redaction",
        "check_cargo_config",
    }
)
_PY_POLICY_BOOL_STRICT_FALSE: Final[frozenset[str]] = frozenset(
    {
        "allow_network",
        "allow_loopback",
        "allow_unauthenticated",
        "skip_verification",
    }
)
_PY_POLICY_STRING_RANKS: Final[dict[str, dict[str, int]]] = {
    "enforcement_mode": {"ENFORCED": 2, "SHADOW": 1, "DISABLED": 0},
    "AESE_MODE": {"ENFORCED": 2, "SHADOW": 1, "DISABLED": 0},
    "TEST_SKIPPING_AUTHORITY": {"DISABLED": 2, "LIMITED": 1, "ENABLED": 0},
}

_RUST_PYO3_ATTR_RE: Final[re.Pattern[str]] = re.compile(r"#\[\s*(?:pyo3::)?(pyfunction|pymodule|pymethods)\b")
_RUST_TAURI_ATTR_RE: Final[re.Pattern[str]] = re.compile(r"#\[\s*tauri::command\b")
_RUST_FN_DECL_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_RUST_IMPL_DECL_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+([A-Za-z0-9_:<>\s]+?)\s*(?:where|\{)"
)
_RUST_UNSAFE_FN_RE: Final[re.Pattern[str]] = re.compile(
    r"\bunsafe\s+(?:extern\s+\"[^\"]+\"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_RUST_UNSAFE_IMPL_RE: Final[re.Pattern[str]] = re.compile(r"\bunsafe\s+impl\b")
_RUST_UNSAFE_EXTERN_RE: Final[re.Pattern[str]] = re.compile(r"\bunsafe\s+extern\b")
_RUST_UNSAFE_BLOCK_RE: Final[re.Pattern[str]] = re.compile(r"\bunsafe\s*\{")
_MCP_TOOL_REG_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?:register_tool|ToolDescriptor|mcp\.tool)\s*\(\s*(?:name\s*=\s*)?["']([a-zA-Z0-9_.:/-]+)["']"""
)
_TAURI_TS_INVOKE_RE: Final[re.Pattern[str]] = re.compile(
    r"""\binvoke\s*(?:<[^>]+>)?\s*\(\s*["']([a-zA-Z0-9_.:-]+)["']"""
)
_CLOUD_FLAG_POLICIES: Final[tuple[tuple[str, re.Pattern[str], str, int], ...]] = (
    ("cloud_run_auth", re.compile(r"--no-allow-unauthenticated\b"), "no-allow-unauthenticated", 2),
    ("cloud_run_auth", re.compile(r"--allow-unauthenticated\b"), "allow-unauthenticated", 0),
    ("vm_network_address", re.compile(r"--no-address\b"), "no-address", 2),
    ("gcp_iam_scopes", re.compile(r"--scopes=cloud-platform\b"), "cloud-platform", 0),
    ("firewall_cidr", re.compile(r"0\.0\.0\.0/0"), "0.0.0.0/0", 0),
)


def _line_digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16]


def _scan_python_file(
    rel_path: str,
    source: str,
    entrypoints: list[AttackSurfaceEntrypoint],
    policies: list[PolicyPostureRecord],
) -> None:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return

    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            line_text = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else node.name
            if node.name in _PY_HTTP_METHODS:
                entrypoints.append(
                    AttackSurfaceEntrypoint("http", rel_path, node.name, node.lineno, _line_digest(line_text))
                )
            for dec in node.decorator_list:
                dec_name = (
                    dec.func.attr
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    else dec.attr
                    if isinstance(dec, ast.Attribute)
                    else ""
                )
                if dec_name in _PY_ROUTE_DECORATOR_ATTRS:
                    entrypoints.append(
                        AttackSurfaceEntrypoint("http", rel_path, node.name, node.lineno, _line_digest(line_text))
                    )
                elif dec_name == "tool":
                    entrypoints.append(
                        AttackSurfaceEntrypoint("mcp", rel_path, node.name, node.lineno, _line_digest(line_text))
                    )
            if node.name in {"handle_jsonrpc_message", "handle_rpc", "dispatch_rpc"}:
                kind: EntrypointKind = "mcp" if "mcp" in rel_path.casefold() else "tauri"
                entrypoints.append(
                    AttackSurfaceEntrypoint(kind, rel_path, node.name, node.lineno, _line_digest(line_text))
                )
            # Detect default boolean/string policy parameters on functions/dataclasses
            args_list = [*node.args.args, *node.args.kwonlyargs]
            defaults_map: dict[str, ast.expr] = {}
            for arg, default_expr in zip(
                node.args.args[len(node.args.args) - len(node.args.defaults) :],
                node.args.defaults,
                strict=False,
            ):
                defaults_map[arg.arg] = default_expr
            for arg, kw_def in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=False):
                if kw_def is not None:
                    defaults_map[arg.arg] = kw_def
            for arg in args_list:
                d_expr = defaults_map.get(arg.arg)
                if isinstance(d_expr, ast.Constant):
                    _record_py_policy_const(rel_path, f"{node.name}.{arg.arg}", d_expr.value, node.lineno, policies)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant):
                _record_py_policy_const(rel_path, node.targets[0].id, node.value.value, node.lineno, policies)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Constant)
        ):
            _record_py_policy_const(rel_path, node.target.id, node.value.value, node.lineno, policies)

    for lineno, line in enumerate(lines, start=1):
        entrypoints.extend(
            AttackSurfaceEntrypoint("mcp", rel_path, match.group(1), lineno, _line_digest(line))
            for match in _MCP_TOOL_REG_RE.finditer(line)
        )
        _scan_cloud_flag_policies(rel_path, lineno, line, policies)


def _record_py_policy_const(
    rel_path: str,
    policy_key: str,
    value: object,
    lineno: int,
    policies: list[PolicyPostureRecord],
) -> None:
    leaf_key = policy_key.rsplit(".", 1)[-1]
    if leaf_key in _PY_POLICY_BOOL_STRICT_TRUE and type(value) is bool:
        policies.append(PolicyPostureRecord(rel_path, policy_key, str(value), lineno, 2 if value else 0))
    elif leaf_key in _PY_POLICY_BOOL_STRICT_FALSE and type(value) is bool:
        policies.append(PolicyPostureRecord(rel_path, policy_key, str(value), lineno, 0 if value else 2))
    elif leaf_key in _PY_POLICY_STRING_RANKS and isinstance(value, str):
        ranks = _PY_POLICY_STRING_RANKS[leaf_key]
        upper = value.upper()
        if upper in ranks:
            policies.append(PolicyPostureRecord(rel_path, policy_key, upper, lineno, ranks[upper]))


def _scan_cloud_flag_policies(
    rel_path: str,
    lineno: int,
    line: str,
    policies: list[PolicyPostureRecord],
) -> None:
    stripped = line.strip()
    if stripped.startswith("#"):
        return
    for policy_key, pattern, val_label, rank in _CLOUD_FLAG_POLICIES:
        if pattern.search(line):
            policies.append(PolicyPostureRecord(rel_path, f"{policy_key}@{lineno}", val_label, lineno, rank))


def _scan_rust_file(
    rel_path: str,
    source: str,
    entrypoints: list[AttackSurfaceEntrypoint],
    unsafe_blocks: list[UnsafeBlockRecord],
) -> None:
    lines = source.splitlines()
    pending_kind: EntrypointKind | None = None
    current_symbol = "<module>"
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        fn_match = _RUST_FN_DECL_RE.match(line)
        impl_match = _RUST_IMPL_DECL_RE.match(line)
        if fn_match:
            current_symbol = fn_match.group(1)
            if pending_kind is not None:
                entrypoints.append(
                    AttackSurfaceEntrypoint(pending_kind, rel_path, current_symbol, lineno, _line_digest(line))
                )
                pending_kind = None
        elif impl_match and pending_kind == "ffi":
            current_symbol = impl_match.group(1).strip()
            entrypoints.append(
                AttackSurfaceEntrypoint("ffi", rel_path, f"impl:{current_symbol}", lineno, _line_digest(line))
            )
            pending_kind = None

        if _RUST_PYO3_ATTR_RE.search(line):
            pending_kind = "ffi"
        elif _RUST_TAURI_ATTR_RE.search(line):
            pending_kind = "tauri"

        ufn = _RUST_UNSAFE_FN_RE.search(line)
        if ufn:
            unsafe_blocks.append(UnsafeBlockRecord(rel_path, "unsafe_fn", lineno, ufn.group(1), _line_digest(line)))
        elif _RUST_UNSAFE_IMPL_RE.search(line):
            unsafe_blocks.append(UnsafeBlockRecord(rel_path, "unsafe_impl", lineno, current_symbol, _line_digest(line)))
        elif _RUST_UNSAFE_EXTERN_RE.search(line):
            unsafe_blocks.append(
                UnsafeBlockRecord(rel_path, "unsafe_extern", lineno, current_symbol, _line_digest(line))
            )
        elif _RUST_UNSAFE_BLOCK_RE.search(line):
            window = "\n".join(lines[lineno - 1 : min(len(lines), lineno + 3)])
            unsafe_blocks.append(
                UnsafeBlockRecord(rel_path, "unsafe_block", lineno, current_symbol, _line_digest(window))
            )


def _scan_ts_or_shell_file(
    rel_path: str,
    source: str,
    entrypoints: list[AttackSurfaceEntrypoint],
    policies: list[PolicyPostureRecord],
) -> None:
    for lineno, line in enumerate(source.splitlines(), start=1):
        if rel_path.endswith((".ts", ".tsx", ".js", ".jsx")):
            entrypoints.extend(
                AttackSurfaceEntrypoint("tauri", rel_path, f"invoke:{match.group(1)}", lineno, _line_digest(line))
                for match in _TAURI_TS_INVOKE_RE.finditer(line)
            )
        else:
            _scan_cloud_flag_policies(rel_path, lineno, line, policies)


def capture_attack_surface_snapshot(
    workspace_root: Path | str,
    *,
    revision: str = "working-tree",
    include_paths: Sequence[str] | None = None,
) -> AttackSurfaceSnapshot:
    """Scan workspace sources safely (no symlinks, relative POSIX paths only) into an AttackSurfaceSnapshot."""
    safe_root = validate_safe_fs_path(Path(workspace_root))
    candidate_rel_paths: list[str] = []
    if include_paths is not None:
        for raw in include_paths:
            try:
                norm = validate_safe_relative_path(raw)
                target = validate_safe_fs_path(safe_root / norm, root=safe_root)
                if target.is_file():
                    candidate_rel_paths.append(norm)
            except ClosurePathSafetyError:
                continue
    else:
        for current_dir, subdirs, filenames in os.walk(safe_root):
            cur = Path(current_dir)
            subdirs[:] = sorted(
                d
                for d in subdirs
                if d not in _SKIP_SCAN_DIRS
                and not (cur / d).is_symlink()
                and not (callable(getattr(cur / d, "is_junction", None)) and (cur / d).is_junction())
            )
            for fname in sorted(filenames):
                if not fname.endswith((".py", ".rs", ".ts", ".tsx", ".sh")):
                    continue
                fpath = cur / fname
                if fpath.is_symlink():
                    continue
                try:
                    rel = fpath.relative_to(safe_root).as_posix()
                    candidate_rel_paths.append(validate_safe_relative_path(rel))
                except ValueError, ClosurePathSafetyError:
                    continue

    entrypoints: list[AttackSurfaceEntrypoint] = []
    policies: list[PolicyPostureRecord] = []
    unsafe_blocks: list[UnsafeBlockRecord] = []
    scanned = 0
    for rel in sorted(dict.fromkeys(candidate_rel_paths)):
        full = safe_root / rel
        try:
            if full.stat().st_size > 4 * 1024 * 1024:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        if rel.endswith(".py"):
            _scan_python_file(rel, text, entrypoints, policies)
        elif rel.endswith(".rs"):
            _scan_rust_file(rel, text, entrypoints, unsafe_blocks)
        elif rel.endswith((".ts", ".tsx", ".js", ".jsx", ".sh")):
            _scan_ts_or_shell_file(rel, text, entrypoints, policies)

    entrypoints_sorted = tuple(sorted(set(entrypoints), key=lambda e: (e.kind, e.file, e.line, e.symbol)))
    policies_sorted = tuple(sorted(set(policies), key=lambda p: (p.file, p.policy_key, p.line)))
    unsafe_sorted = tuple(sorted(set(unsafe_blocks), key=lambda u: (u.file, u.line, u.kind, u.snippet_hash)))
    return AttackSurfaceSnapshot(
        revision=revision,
        entrypoints=entrypoints_sorted,
        policies=policies_sorted,
        unsafe_blocks=unsafe_sorted,
        files_scanned=scanned,
    )


def diff_attack_surfaces(before: AttackSurfaceSnapshot, after: AttackSurfaceSnapshot) -> AttackSurfaceDiff:
    """Detect newly exposed entrypoints, security policy relaxations, and new Rust `unsafe` blocks."""
    before_ep_keys = {ep.identity_key(): ep for ep in before.entrypoints}
    after_ep_keys = {ep.identity_key(): ep for ep in after.entrypoints}
    added_eps = tuple(after_ep_keys[k] for k in sorted(after_ep_keys.keys() - before_ep_keys.keys()))
    removed_eps = tuple(before_ep_keys[k] for k in sorted(before_ep_keys.keys() - after_ep_keys.keys()))

    before_pol_map: dict[tuple[str, str], PolicyPostureRecord] = {}
    for pol in before.policies:
        norm_key = (pol.file, pol.policy_key.split("@", 1)[0])
        prev = before_pol_map.get(norm_key)
        if prev is None or pol.strictness_rank < prev.strictness_rank:
            before_pol_map[norm_key] = pol

    after_pol_map: dict[tuple[str, str], PolicyPostureRecord] = {}
    for pol in after.policies:
        norm_key = (pol.file, pol.policy_key.split("@", 1)[0])
        prev = after_pol_map.get(norm_key)
        if prev is None or pol.strictness_rank < prev.strictness_rank:
            after_pol_map[norm_key] = pol

    relaxations: list[PolicyRelaxationFinding] = []
    for key in sorted(set(before_pol_map) | set(after_pol_map)):
        b_pol = before_pol_map.get(key)
        a_pol = after_pol_map.get(key)
        if b_pol is not None and a_pol is not None:
            if a_pol.strictness_rank < b_pol.strictness_rank:
                relaxations.append(
                    PolicyRelaxationFinding(
                        file=key[0],
                        policy_key=key[1],
                        before_value=b_pol.value,
                        after_value=a_pol.value,
                        before_rank=b_pol.strictness_rank,
                        after_rank=a_pol.strictness_rank,
                        reason=f"POLICY_DOWNGRADED:{b_pol.value}->{a_pol.value}",
                    )
                )
        elif b_pol is not None and a_pol is None and b_pol.strictness_rank >= 2:
            relaxations.append(
                PolicyRelaxationFinding(
                    file=key[0],
                    policy_key=key[1],
                    before_value=b_pol.value,
                    after_value="<removed>",
                    before_rank=b_pol.strictness_rank,
                    after_rank=0,
                    reason=f"STRICT_POLICY_GUARD_REMOVED:{b_pol.value}",
                )
            )
        elif b_pol is None and a_pol is not None and a_pol.strictness_rank == 0:
            relaxations.append(
                PolicyRelaxationFinding(
                    file=key[0],
                    policy_key=key[1],
                    before_value="<absent>",
                    after_value=a_pol.value,
                    before_rank=2,
                    after_rank=0,
                    reason=f"PERMISSIVE_POLICY_INTRODUCED:{a_pol.value}",
                )
            )

    before_unsafe = {u.identity_key(): u for u in before.unsafe_blocks}
    after_unsafe = {u.identity_key(): u for u in after.unsafe_blocks}
    added_unsafe = tuple(after_unsafe[k] for k in sorted(after_unsafe.keys() - before_unsafe.keys()))
    removed_unsafe = tuple(before_unsafe[k] for k in sorted(before_unsafe.keys() - after_unsafe.keys()))

    has_regression = bool(added_eps or relaxations or added_unsafe)
    return AttackSurfaceDiff(
        before_revision=before.revision,
        after_revision=after.revision,
        added_entrypoints=added_eps,
        removed_entrypoints=removed_eps,
        policy_relaxations=tuple(relaxations),
        added_unsafe_blocks=added_unsafe,
        removed_unsafe_blocks=removed_unsafe,
        has_security_regression=has_regression,
    )


__all__ = [
    "ATTACK_SURFACE_SCHEMA_V1",
    "TRIAGE_GATE_SCHEMA_V1",
    "TRIAGE_OUTCOMES",
    "AttackSurfaceDiff",
    "AttackSurfaceEntrypoint",
    "AttackSurfaceSnapshot",
    "EntrypointKind",
    "ExploitChainValidation",
    "PolicyPostureRecord",
    "PolicyRelaxationFinding",
    "SevenQuestionAssessment",
    "TriageOutcome",
    "TriageVerdict",
    "UnsafeBlockRecord",
    "capture_attack_surface_snapshot",
    "diff_attack_surfaces",
    "evaluate_seven_question_triage",
    "validate_exploit_chain_bundle",
]
