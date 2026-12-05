"""Clean-room Verified Audit Ledger with strict 3-way verdicts, stale-source invalidation,
SARIF 2.1.0 confirmed-only export, and SQLite WAL hash-chained persistence.

Design invariants (fail-closed):
- Verdicts are strictly 3-way: ``confirmed``, ``needs_validation``, ``rejected``.
- ``confirmed`` requires:
  1. Complete source trace (safe relative ``file``, ``line_start..line_end``, 64-hex ``source_sha256``),
  2. Concrete exploit chain (``attacker_control`` -> ``broken_invariant`` -> ``impact``),
  3. Bounded observed reproduction/PoC proof verified by an independent identity
     (``reproduction.verifier_id != hunter_id``),
  4. Non-stale live file hash matching ``source_sha256``.
- ``needs_validation`` MUST specify an exact ``unresolved_fact`` and MUST have
  ``severity is None`` (zero inflated or fabricated severity on unconfirmed items).
- ``rejected`` MUST record ``disprover_id`` plus explicit ``counter_evidence`` and
  ``disproof_rationale``, with ``severity is None``.
- Stale-source invalidation: if the live file SHA-256 differs from ``source_sha256``
  (or the file is missing/unsafe), a ``confirmed`` finding automatically fails closed
  and downgrades to ``needs_validation`` with ``severity=None`` and ``stale_invalidated=True``.
- SARIF 2.1.0 export emits scored alerts ONLY for live-valid ``confirmed`` findings.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, cast

from .closure_ledger import (
    ClosurePathSafetyError,
    has_invisible_unicode,
    validate_safe_fs_path,
    validate_safe_relative_path,
)
from .contracts import canonical_hash
from .sarif_export import SarifFinding, export_sarif_2_1_0
from .store import VerificationStore

AUDIT_LEDGER_SCHEMA: Final[str] = "aegis-verified-audit-ledger-v1"
AUDIT_COVERAGE_LEDGER_SCHEMA: Final[str] = "aegis-audit-coverage-ledger-v1"
AUDIT_VERDICTS: Final[frozenset[str]] = frozenset({"confirmed", "needs_validation", "rejected"})
AUDIT_SEVERITIES: Final[frozenset[str]] = frozenset({"critical", "high", "medium", "low"})
AUDIT_SCOPE_STATES: Final[frozenset[str]] = frozenset({"OPEN", "CLEAN", "MARKED", "STALE", "BLOCKED"})
AUDIT_TRACE_KINDS: Final[frozenset[str]] = frozenset({"entrypoint", "propagation", "sink"})
AUDIT_PRECONDITION_CLASSES: Final[frozenset[str]] = frozenset(
    {
        "authentication_level",
        "authorization_role",
        "user_interaction",
        "system_configuration",
        "network_routing",
        "environmental_dependency",
        "data_state",
        "timing_dependency",
        "third_party_dependency",
    }
)
COVERAGE_ENTRY_STATES: Final[frozenset[str]] = frozenset(
    {"in_progress", "gap", "audited_with_findings", "audited_clean"}
)
_COVERAGE_STATE_RANK: Final[dict[str, int]] = {
    "in_progress": 0,
    "gap": 1,
    "audited_with_findings": 2,
    "audited_clean": 3,
}
MAX_REPRODUCER_TIMEOUT_SECONDS: Final[float] = 600.0

AuditVerdict = Literal["confirmed", "needs_validation", "rejected"]
AuditSeverity = Literal["critical", "high", "medium", "low"]
AuditScopeState = Literal["OPEN", "CLEAN", "MARKED", "STALE", "BLOCKED"]
AuditTraceKind = Literal["entrypoint", "propagation", "sink"]
AuditPreconditionClass = Literal[
    "authentication_level",
    "authorization_role",
    "user_interaction",
    "system_configuration",
    "network_routing",
    "environmental_dependency",
    "data_state",
    "timing_dependency",
    "third_party_dependency",
]
CoverageEntryState = Literal["in_progress", "gap", "audited_with_findings", "audited_clean"]
CoverageGapSeverity = Literal["blocking", "advisory"]


class AuditLedgerError(ValueError):
    """Fail-closed error raised when an audit finding, scope, or store invariant is violated."""

    def __init__(self, error_code: str, detail: str) -> None:
        self.error_code = error_code
        self.detail = detail
        super().__init__(f"{error_code}: {detail}")


def _validate_sha256_hex(value: object, field_name: str) -> str:
    if type(value) is not str or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise AuditLedgerError("AUDIT_INVALID_SHA256", f"{field_name} must be a 64-char lowercase hex SHA-256")
    return value


def _validate_non_empty(value: object, field_name: str, *, error_code: str = "AUDIT_EMPTY_FIELD") -> str:
    if type(value) is not str or not value.strip() or has_invisible_unicode(value):
        raise AuditLedgerError(error_code, f"{field_name} must be a non-empty clean string")
    return value.strip()


def compute_file_sha256(path: Path, *, root: Path | None = None) -> str:
    """Compute live SHA-256 of a regular non-symlink/non-reparse file."""
    try:
        safe = validate_safe_fs_path(path, root=root)
    except ClosurePathSafetyError as exc:
        raise AuditLedgerError("AUDIT_UNSAFE_SOURCE_PATH", str(exc)) from exc
    if not safe.is_file():
        raise AuditLedgerError("AUDIT_SOURCE_MISSING", f"source file does not exist: {path}")
    return hashlib.sha256(safe.read_bytes()).hexdigest()


def _live_file_sha256_or_none(workspace_root: Path, rel_path: str) -> str | None:
    try:
        safe_rel = validate_safe_relative_path(rel_path)
        safe_root = validate_safe_fs_path(workspace_root)
        target = validate_safe_fs_path(safe_root / safe_rel, root=safe_root)
        if not target.is_file():
            return None
        return hashlib.sha256(target.read_bytes()).hexdigest()
    except ClosurePathSafetyError, OSError:
        return None


def _severity_to_sarif_level(severity: AuditSeverity) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def compute_snippet_sha256(snippet: str) -> str:
    """Compute canonical normalized-LF SHA-256 hex digest of a traced source snippet."""
    if type(snippet) is not str:
        raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "snippet must be a string")
    normalized = snippet.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class AuditSourceTrace:
    """Exact source span bound cryptographically to a live file SHA-256 and trace role."""

    file: str
    line_start: int
    line_end: int
    source_sha256: str
    symbol: str = ""
    kind: AuditTraceKind = "sink"
    snippet_hash: str = ""

    @property
    def line_range(self) -> tuple[int, int]:
        """Return `(line_start, line_end)` tuple for structured trace consumers."""
        return (self.line_start, self.line_end)

    def validate(self) -> None:
        try:
            normalized = validate_safe_relative_path(self.file)
        except ClosurePathSafetyError as exc:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", str(exc)) from exc
        if normalized != self.file.replace("\\", "/"):
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "file path must be normalized POSIX relative")
        if type(self.line_start) is not int or self.line_start < 1:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "line_start must be an integer >= 1")
        if type(self.line_end) is not int or self.line_end < self.line_start:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "line_end must be an integer >= line_start")
        _validate_sha256_hex(self.source_sha256, "source_sha256")
        if type(self.symbol) is not str or has_invisible_unicode(self.symbol):
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "symbol must be a clean string")
        if self.kind not in AUDIT_TRACE_KINDS:
            raise AuditLedgerError(
                "AUDIT_INVALID_SOURCE_TRACE",
                f"kind must be one of {sorted(AUDIT_TRACE_KINDS)}",
            )
        if type(self.snippet_hash) is not str:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "snippet_hash must be a string")
        if self.snippet_hash:
            _validate_sha256_hex(self.snippet_hash, "snippet_hash")

    def matches_live_workspace(self, workspace_root: Path) -> bool:
        live = _live_file_sha256_or_none(workspace_root, self.file)
        return live is not None and live == self.source_sha256

    @classmethod
    def from_snippet(
        cls,
        *,
        kind: AuditTraceKind,
        file: str,
        symbol: str,
        line_range: tuple[int, int],
        snippet: str,
        source_sha256: str | None = None,
        workspace_root: Path | None = None,
    ) -> AuditSourceTrace:
        """Construct a validated typed trace (`entrypoint | propagation | sink`) with snippet digest."""
        if len(line_range) != 2:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "line_range must be a 2-tuple (start, end)")
        resolved_sha = source_sha256
        if resolved_sha is None:
            if workspace_root is None:
                raise AuditLedgerError("AUDIT_MISSING_SHA256", "source_sha256 or workspace_root is required")
            resolved_sha = compute_file_sha256(workspace_root / file, root=workspace_root)
        trace = cls(
            file=file,
            line_start=line_range[0],
            line_end=line_range[1],
            source_sha256=resolved_sha,
            symbol=symbol,
            kind=kind,
            snippet_hash=compute_snippet_sha256(snippet),
        )
        trace.validate()
        return trace

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "file": self.file,
            "symbol": self.symbol,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "line_range": [self.line_start, self.line_end],
            "source_sha256": self.source_sha256,
            "snippet_hash": self.snippet_hash,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditSourceTrace:
        line_start = payload.get("line_start")
        line_end = payload.get("line_end")
        raw_range = payload.get("line_range")
        if (line_start is None or line_end is None) and isinstance(raw_range, (list, tuple)):
            seq_range = cast(Sequence[object], raw_range)
            if len(seq_range) == 2:
                line_start = seq_range[0]
                line_end = seq_range[1]
        if type(line_start) is not int or type(line_end) is not int:
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "line_start and line_end must be integers")
        raw_kind = payload.get("kind", "sink")
        trace = cls(
            file=str(payload.get("file", "")),
            line_start=line_start,
            line_end=line_end,
            source_sha256=str(payload.get("source_sha256", "")),
            symbol=str(payload.get("symbol", "")),
            kind=cast(AuditTraceKind, str(raw_kind)),
            snippet_hash=str(payload.get("snippet_hash", "")),
        )
        trace.validate()
        return trace


@dataclass(frozen=True, slots=True)
class AuditPrecondition:
    """Typed exploit precondition classified across Cloudflare's 9 canonical precondition classes."""

    precondition_class: AuditPreconditionClass
    requirement: str
    verified: bool = False
    evidence: str = ""
    default_configuration_satisfied: bool = False

    def validate(self) -> None:
        if self.precondition_class not in AUDIT_PRECONDITION_CLASSES:
            raise AuditLedgerError(
                "AUDIT_INVALID_PRECONDITION",
                f"precondition_class must be one of {sorted(AUDIT_PRECONDITION_CLASSES)}",
            )
        _validate_non_empty(self.requirement, "requirement", error_code="AUDIT_INVALID_PRECONDITION")
        if type(self.verified) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_PRECONDITION", "verified must be a boolean")
        if type(self.default_configuration_satisfied) is not bool:
            raise AuditLedgerError(
                "AUDIT_INVALID_PRECONDITION",
                "default_configuration_satisfied must be a boolean",
            )
        if type(self.evidence) is not str or has_invisible_unicode(self.evidence):
            raise AuditLedgerError("AUDIT_INVALID_PRECONDITION", "evidence must be a clean string")
        if self.verified and not self.evidence.strip():
            raise AuditLedgerError(
                "AUDIT_PRECONDITION_EVIDENCE_REQUIRED",
                "verified precondition requires non-empty evidence",
            )

    def as_dict(self) -> dict[str, object]:
        return {
            "precondition_class": self.precondition_class,
            "requirement": self.requirement,
            "verified": self.verified,
            "evidence": self.evidence,
            "default_configuration_satisfied": self.default_configuration_satisfied,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditPrecondition:
        raw_verified = payload.get("verified", False)
        raw_default = payload.get("default_configuration_satisfied", False)
        if type(raw_verified) is not bool or type(raw_default) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_PRECONDITION", "boolean flags expected on AuditPrecondition")
        pre = cls(
            precondition_class=cast(AuditPreconditionClass, str(payload.get("precondition_class", ""))),
            requirement=str(payload.get("requirement", "")),
            verified=raw_verified,
            evidence=str(payload.get("evidence", "")),
            default_configuration_satisfied=raw_default,
        )
        pre.validate()
        return pre


@dataclass(frozen=True, slots=True)
class AuditExploitChain:
    """Concrete attacker control -> broken invariant -> impact causal chain."""

    attacker_control: str
    broken_invariant: str
    impact: str
    entry_to_sink: tuple[str, ...] = ()

    def validate(self) -> None:
        _validate_non_empty(self.attacker_control, "attacker_control", error_code="AUDIT_INCOMPLETE_EXPLOIT_CHAIN")
        _validate_non_empty(self.broken_invariant, "broken_invariant", error_code="AUDIT_INCOMPLETE_EXPLOIT_CHAIN")
        _validate_non_empty(self.impact, "impact", error_code="AUDIT_INCOMPLETE_EXPLOIT_CHAIN")
        for step in self.entry_to_sink:
            _validate_non_empty(step, "entry_to_sink step", error_code="AUDIT_INCOMPLETE_EXPLOIT_CHAIN")

    def as_dict(self) -> dict[str, object]:
        return {
            "attacker_control": self.attacker_control,
            "broken_invariant": self.broken_invariant,
            "impact": self.impact,
            "entry_to_sink": list(self.entry_to_sink),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditExploitChain:
        raw_steps = payload.get("entry_to_sink", ())
        steps: tuple[str, ...] = (
            tuple(str(item) for item in cast(list[object], raw_steps)) if isinstance(raw_steps, list) else ()
        )
        chain = cls(
            attacker_control=str(payload.get("attacker_control", "")),
            broken_invariant=str(payload.get("broken_invariant", "")),
            impact=str(payload.get("impact", "")),
            entry_to_sink=steps,
        )
        chain.validate()
        return chain


@dataclass(frozen=True, slots=True)
class AuditReproductionProof:
    """Bounded observed PoC/reproduction evidence attested by an independent verifier."""

    reproducer_command: str
    observed_outcome: str
    verifier_id: str
    reproduced: bool
    exit_code: int | None = None
    output_sha256: str = ""
    timeout_seconds: float = 30.0

    def validate(self) -> None:
        _validate_non_empty(self.reproducer_command, "reproducer_command", error_code="AUDIT_INVALID_REPRODUCTION")
        _validate_non_empty(self.observed_outcome, "observed_outcome", error_code="AUDIT_INVALID_REPRODUCTION")
        _validate_non_empty(self.verifier_id, "verifier_id", error_code="AUDIT_INVALID_REPRODUCTION")
        if type(self.reproduced) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_REPRODUCTION", "reproduced must be a boolean")
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise AuditLedgerError("AUDIT_INVALID_REPRODUCTION", "exit_code must be an integer or None")
        if self.output_sha256:
            _validate_sha256_hex(self.output_sha256, "output_sha256")
        if (
            type(self.timeout_seconds) not in (int, float)
            or not math.isfinite(float(self.timeout_seconds))
            or not (0.0 < float(self.timeout_seconds) <= MAX_REPRODUCER_TIMEOUT_SECONDS)
        ):
            raise AuditLedgerError(
                "AUDIT_UNBOUNDED_REPRODUCTION",
                f"timeout_seconds must be finite within (0, {MAX_REPRODUCER_TIMEOUT_SECONDS}]",
            )

    def as_dict(self) -> dict[str, object]:
        return {
            "reproducer_command": self.reproducer_command,
            "observed_outcome": self.observed_outcome,
            "verifier_id": self.verifier_id,
            "reproduced": self.reproduced,
            "exit_code": self.exit_code,
            "output_sha256": self.output_sha256,
            "timeout_seconds": float(self.timeout_seconds),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditReproductionProof:
        raw_reproduced = payload.get("reproduced")
        if type(raw_reproduced) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_REPRODUCTION", "reproduced must be a boolean")
        raw_exit = payload.get("exit_code")
        exit_code = raw_exit if type(raw_exit) is int else None
        raw_timeout = payload.get("timeout_seconds", 30.0)
        timeout = float(cast(int | float, raw_timeout)) if type(raw_timeout) in (int, float) else -1.0
        proof = cls(
            reproducer_command=str(payload.get("reproducer_command", "")),
            observed_outcome=str(payload.get("observed_outcome", "")),
            verifier_id=str(payload.get("verifier_id", "")),
            reproduced=raw_reproduced,
            exit_code=exit_code,
            output_sha256=str(payload.get("output_sha256", "")),
            timeout_seconds=timeout,
        )
        proof.validate()
        return proof


@dataclass(frozen=True, slots=True)
class AuditFindingRecord:
    """Structured security audit finding enforcing strict 3-way fail-closed verdicts."""

    finding_id: str
    rule_id: str
    title: str
    hunter_id: str
    verdict: AuditVerdict
    source_trace: AuditSourceTrace
    severity: AuditSeverity | None = None
    cwe: str | None = None
    exploit_chain: AuditExploitChain | None = None
    reproduction: AuditReproductionProof | None = None
    unresolved_fact: str | None = None
    disprover_id: str | None = None
    disproof_rationale: str | None = None
    counter_evidence: str | None = None
    stale_invalidated: bool = False
    record_hash: str = ""
    source_traces: tuple[AuditSourceTrace, ...] = ()
    preconditions: tuple[AuditPrecondition, ...] = ()
    attack_domain: str | None = None

    def __post_init__(self) -> None:
        self.validate()
        expected_hash = canonical_hash(self._hash_body())
        if self.record_hash:
            if self.record_hash != expected_hash:
                raise AuditLedgerError(
                    "AUDIT_RECORD_HASH_MISMATCH", "record_hash does not match canonical finding body"
                )
        else:
            object.__setattr__(self, "record_hash", expected_hash)

    def _hash_body(self) -> dict[str, object]:
        body: dict[str, object] = {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "hunter_id": self.hunter_id,
            "verdict": self.verdict,
            "source_trace": self.source_trace.as_dict(),
            "severity": self.severity,
            "cwe": self.cwe,
            "exploit_chain": self.exploit_chain.as_dict() if self.exploit_chain is not None else None,
            "reproduction": self.reproduction.as_dict() if self.reproduction is not None else None,
            "unresolved_fact": self.unresolved_fact,
            "disprover_id": self.disprover_id,
            "disproof_rationale": self.disproof_rationale,
            "counter_evidence": self.counter_evidence,
            "stale_invalidated": self.stale_invalidated,
        }
        if self.source_traces:
            body["source_traces"] = [tr.as_dict() for tr in self.source_traces]
        if self.preconditions:
            body["preconditions"] = [pre.as_dict() for pre in self.preconditions]
        if self.attack_domain is not None:
            body["attack_domain"] = self.attack_domain
        return body

    @property
    def has_entrypoint_to_sink_trace(self) -> bool:
        """Return True when typed source traces cover at least an entrypoint and a sink."""
        all_traces = (self.source_trace, *self.source_traces)
        kinds = {tr.kind for tr in all_traces}
        return "entrypoint" in kinds and "sink" in kinds

    def validate(self) -> None:
        _validate_non_empty(self.finding_id, "finding_id")
        _validate_non_empty(self.rule_id, "rule_id")
        _validate_non_empty(self.title, "title")
        hunter = _validate_non_empty(self.hunter_id, "hunter_id")
        if self.verdict not in AUDIT_VERDICTS:
            raise AuditLedgerError("AUDIT_INVALID_VERDICT", f"verdict must be one of {sorted(AUDIT_VERDICTS)}")
        if type(self.stale_invalidated) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_FIELD", "stale_invalidated must be a boolean")
        self.source_trace.validate()
        for extra_trace in self.source_traces:
            extra_trace.validate()
        for precondition in self.preconditions:
            precondition.validate()
        if self.attack_domain is not None:
            _validate_non_empty(self.attack_domain, "attack_domain")

        if self.cwe is not None:
            _validate_non_empty(self.cwe, "cwe")

        if self.verdict == "confirmed":
            if self.stale_invalidated:
                raise AuditLedgerError(
                    "AUDIT_STALE_CONFIRMED_FORBIDDEN",
                    "stale-invalidated finding cannot hold verdict 'confirmed'",
                )
            if self.severity not in AUDIT_SEVERITIES:
                raise AuditLedgerError(
                    "AUDIT_CONFIRMED_REQUIRES_SEVERITY",
                    f"confirmed finding requires severity in {sorted(AUDIT_SEVERITIES)}",
                )
            if self.exploit_chain is None:
                raise AuditLedgerError(
                    "AUDIT_CONFIRMED_REQUIRES_EXPLOIT_CHAIN",
                    "confirmed finding requires concrete attacker control -> broken invariant -> impact chain",
                )
            self.exploit_chain.validate()
            if self.reproduction is None:
                raise AuditLedgerError(
                    "AUDIT_CONFIRMED_REQUIRES_REPRODUCTION",
                    "confirmed finding requires bounded observed reproduction proof",
                )
            self.reproduction.validate()
            if not self.reproduction.reproduced:
                raise AuditLedgerError(
                    "AUDIT_CONFIRMED_REQUIRES_REPRODUCTION",
                    "confirmed finding requires reproduction.reproduced=True",
                )
            verifier = _validate_non_empty(self.reproduction.verifier_id, "reproduction.verifier_id")
            if verifier.casefold() == hunter.casefold():
                raise AuditLedgerError(
                    "AUDIT_SELF_VERIFICATION_FORBIDDEN",
                    "confirmed finding requires independent verifier_id != hunter_id",
                )
        elif self.verdict == "needs_validation":
            if self.severity is not None:
                raise AuditLedgerError(
                    "AUDIT_UNVERIFIED_SEVERITY_FORBIDDEN",
                    "needs_validation finding MUST have severity=None (zero inflated severity)",
                )
            _validate_non_empty(
                self.unresolved_fact,
                "unresolved_fact",
                error_code="AUDIT_NEEDS_VALIDATION_REQUIRES_UNRESOLVED_FACT",
            )
            if self.exploit_chain is not None:
                self.exploit_chain.validate()
            if self.reproduction is not None:
                self.reproduction.validate()
        else:  # rejected
            if self.severity is not None:
                raise AuditLedgerError(
                    "AUDIT_REJECTED_SEVERITY_FORBIDDEN",
                    "rejected finding MUST have severity=None",
                )
            disprover = _validate_non_empty(
                self.disprover_id,
                "disprover_id",
                error_code="AUDIT_REJECTED_REQUIRES_DISPROVER",
            )
            if disprover.casefold() == hunter.casefold():
                raise AuditLedgerError(
                    "AUDIT_SELF_REJECTION_FORBIDDEN",
                    "rejected finding requires independent disprover_id != hunter_id",
                )
            _validate_non_empty(
                self.disproof_rationale,
                "disproof_rationale",
                error_code="AUDIT_REJECTED_REQUIRES_COUNTER_EVIDENCE",
            )
            _validate_non_empty(
                self.counter_evidence,
                "counter_evidence",
                error_code="AUDIT_REJECTED_REQUIRES_COUNTER_EVIDENCE",
            )

    def revalidate_against_workspace(self, workspace_root: Path) -> AuditFindingRecord:
        """Fail closed if any traced workspace file SHA-256 differs from its recorded digest."""
        drifted_trace: AuditSourceTrace | None = None
        drifted_live_sha: str | None = None
        for candidate_trace in (self.source_trace, *self.source_traces):
            live_sha = _live_file_sha256_or_none(workspace_root, candidate_trace.file)
            if live_sha is None or live_sha != candidate_trace.source_sha256:
                drifted_trace = candidate_trace
                drifted_live_sha = live_sha
                break
        if drifted_trace is None:
            return self
        live_label = drifted_live_sha[:12] if drifted_live_sha is not None else "MISSING_OR_UNSAFE"
        stale_fact = (
            f"STALE_SOURCE_SHA256: live file {drifted_trace.file} drifted "
            f"(recorded={drifted_trace.source_sha256[:12]}, live={live_label})"
        )
        if self.verdict == "confirmed":
            return AuditFindingRecord(
                finding_id=self.finding_id,
                rule_id=self.rule_id,
                title=self.title,
                hunter_id=self.hunter_id,
                verdict="needs_validation",
                source_trace=self.source_trace,
                severity=None,
                cwe=self.cwe,
                exploit_chain=self.exploit_chain,
                reproduction=self.reproduction,
                unresolved_fact=stale_fact,
                disprover_id=self.disprover_id,
                disproof_rationale=self.disproof_rationale,
                counter_evidence=self.counter_evidence,
                stale_invalidated=True,
                source_traces=self.source_traces,
                preconditions=self.preconditions,
                attack_domain=self.attack_domain,
            )
        if self.verdict == "needs_validation":
            combined_fact = (
                self.unresolved_fact
                if self.unresolved_fact and "STALE_SOURCE_SHA256" in self.unresolved_fact
                else f"{self.unresolved_fact}; {stale_fact}"
                if self.unresolved_fact
                else stale_fact
            )
            return AuditFindingRecord(
                finding_id=self.finding_id,
                rule_id=self.rule_id,
                title=self.title,
                hunter_id=self.hunter_id,
                verdict="needs_validation",
                source_trace=self.source_trace,
                severity=None,
                cwe=self.cwe,
                exploit_chain=self.exploit_chain,
                reproduction=self.reproduction,
                unresolved_fact=combined_fact,
                stale_invalidated=True,
                source_traces=self.source_traces,
                preconditions=self.preconditions,
                attack_domain=self.attack_domain,
            )
        # rejected findings remain rejected, but are marked stale_invalidated for auditability
        if self.stale_invalidated:
            return self
        return AuditFindingRecord(
            finding_id=self.finding_id,
            rule_id=self.rule_id,
            title=self.title,
            hunter_id=self.hunter_id,
            verdict="rejected",
            source_trace=self.source_trace,
            severity=None,
            cwe=self.cwe,
            exploit_chain=self.exploit_chain,
            reproduction=self.reproduction,
            disprover_id=self.disprover_id,
            disproof_rationale=self.disproof_rationale,
            counter_evidence=self.counter_evidence,
            stale_invalidated=True,
            source_traces=self.source_traces,
            preconditions=self.preconditions,
            attack_domain=self.attack_domain,
        )

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["record_hash"] = self.record_hash
        return body

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditFindingRecord:
        raw_trace = payload.get("source_trace")
        if not isinstance(raw_trace, Mapping):
            raise AuditLedgerError("AUDIT_INVALID_SOURCE_TRACE", "source_trace must be a mapping")
        trace = AuditSourceTrace.from_dict(cast(Mapping[str, object], raw_trace))
        raw_traces = payload.get("source_traces", ())
        extra_traces: tuple[AuditSourceTrace, ...] = ()
        if isinstance(raw_traces, list):
            extra_traces = tuple(
                AuditSourceTrace.from_dict(cast(Mapping[str, object], item))
                for item in cast(list[object], raw_traces)
                if isinstance(item, Mapping)
            )
        raw_preconditions = payload.get("preconditions", ())
        preconditions: tuple[AuditPrecondition, ...] = ()
        if isinstance(raw_preconditions, list):
            preconditions = tuple(
                AuditPrecondition.from_dict(cast(Mapping[str, object], item))
                for item in cast(list[object], raw_preconditions)
                if isinstance(item, Mapping)
            )
        raw_domain = payload.get("attack_domain")
        attack_domain = raw_domain if isinstance(raw_domain, str) else None
        raw_chain = payload.get("exploit_chain")
        chain = (
            AuditExploitChain.from_dict(cast(Mapping[str, object], raw_chain))
            if isinstance(raw_chain, Mapping)
            else None
        )
        raw_repro = payload.get("reproduction")
        repro = (
            AuditReproductionProof.from_dict(cast(Mapping[str, object], raw_repro))
            if isinstance(raw_repro, Mapping)
            else None
        )
        raw_sev = payload.get("severity")
        severity = cast(AuditSeverity, raw_sev) if isinstance(raw_sev, str) else None
        raw_cwe = payload.get("cwe")
        cwe = raw_cwe if isinstance(raw_cwe, str) else None
        raw_fact = payload.get("unresolved_fact")
        unresolved_fact = raw_fact if isinstance(raw_fact, str) else None
        raw_disprover = payload.get("disprover_id")
        disprover_id = raw_disprover if isinstance(raw_disprover, str) else None
        raw_rationale = payload.get("disproof_rationale")
        disproof_rationale = raw_rationale if isinstance(raw_rationale, str) else None
        raw_counter = payload.get("counter_evidence")
        counter_evidence = raw_counter if isinstance(raw_counter, str) else None
        raw_stale = payload.get("stale_invalidated", False)
        if type(raw_stale) is not bool:
            raise AuditLedgerError("AUDIT_INVALID_FIELD", "stale_invalidated must be boolean")
        return cls(
            finding_id=str(payload.get("finding_id", "")),
            rule_id=str(payload.get("rule_id", "")),
            title=str(payload.get("title", "")),
            hunter_id=str(payload.get("hunter_id", "")),
            verdict=cast(AuditVerdict, str(payload.get("verdict", ""))),
            source_trace=trace,
            severity=severity,
            cwe=cwe,
            exploit_chain=chain,
            reproduction=repro,
            unresolved_fact=unresolved_fact,
            disprover_id=disprover_id,
            disproof_rationale=disproof_rationale,
            counter_evidence=counter_evidence,
            stale_invalidated=raw_stale,
            record_hash=str(payload.get("record_hash", "")),
            source_traces=extra_traces,
            preconditions=preconditions,
            attack_domain=attack_domain,
        )


@dataclass(frozen=True, slots=True)
class AuditScopeEntry:
    """Machine-readable audit coverage ledger entry for one audited file/scope."""

    scope_id: str
    file_path: str
    source_sha256: str
    hunter_id: str
    state: AuditScopeState = "OPEN"
    verifier_id: str | None = None
    finding_ids: tuple[str, ...] = ()
    note: str = ""
    scope_hash: str = ""

    def __post_init__(self) -> None:
        self.validate()
        expected = canonical_hash(self._hash_body())
        if self.scope_hash:
            if self.scope_hash != expected:
                raise AuditLedgerError("AUDIT_SCOPE_HASH_MISMATCH", "scope_hash does not match canonical scope body")
        else:
            object.__setattr__(self, "scope_hash", expected)

    def _hash_body(self) -> dict[str, object]:
        return {
            "scope_id": self.scope_id,
            "file_path": self.file_path,
            "source_sha256": self.source_sha256,
            "hunter_id": self.hunter_id,
            "state": self.state,
            "verifier_id": self.verifier_id,
            "finding_ids": list(self.finding_ids),
            "note": self.note,
        }

    def validate(self) -> None:
        _validate_non_empty(self.scope_id, "scope_id")
        try:
            normalized = validate_safe_relative_path(self.file_path)
        except ClosurePathSafetyError as exc:
            raise AuditLedgerError("AUDIT_INVALID_SCOPE_PATH", str(exc)) from exc
        if normalized != self.file_path.replace("\\", "/"):
            raise AuditLedgerError("AUDIT_INVALID_SCOPE_PATH", "file_path must be normalized POSIX relative")
        _validate_sha256_hex(self.source_sha256, "source_sha256")
        hunter = _validate_non_empty(self.hunter_id, "hunter_id")
        if self.state not in AUDIT_SCOPE_STATES:
            raise AuditLedgerError("AUDIT_INVALID_SCOPE_STATE", f"invalid scope state: {self.state}")
        if self.state == "CLEAN":
            verifier = _validate_non_empty(
                self.verifier_id,
                "verifier_id",
                error_code="AUDIT_CLEAN_SCOPE_REQUIRES_VERIFIER",
            )
            if verifier.casefold() == hunter.casefold():
                raise AuditLedgerError(
                    "AUDIT_SELF_VERIFICATION_FORBIDDEN",
                    "CLEAN scope requires independent verifier_id != hunter_id",
                )
            if self.finding_ids:
                raise AuditLedgerError(
                    "AUDIT_CLEAN_SCOPE_HAS_FINDINGS",
                    "scope with open or confirmed findings cannot be closed CLEAN",
                )
        if self.state == "MARKED" and not self.finding_ids:
            raise AuditLedgerError("AUDIT_MARKED_SCOPE_EMPTY", "MARKED scope requires at least one finding_id")

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["scope_hash"] = self.scope_hash
        return body

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> AuditScopeEntry:
        raw_ids = payload.get("finding_ids", ())
        finding_ids = tuple(str(x) for x in cast(list[object], raw_ids)) if isinstance(raw_ids, list) else ()
        raw_verifier = payload.get("verifier_id")
        verifier_id = raw_verifier if isinstance(raw_verifier, str) else None
        return cls(
            scope_id=str(payload.get("scope_id", "")),
            file_path=str(payload.get("file_path", "")),
            source_sha256=str(payload.get("source_sha256", "")),
            hunter_id=str(payload.get("hunter_id", "")),
            state=cast(AuditScopeState, str(payload.get("state", "OPEN"))),
            verifier_id=verifier_id,
            finding_ids=finding_ids,
            note=str(payload.get("note", "")),
            scope_hash=str(payload.get("scope_hash", "")),
        )


def export_confirmed_audit_findings_to_sarif(
    findings: Sequence[AuditFindingRecord],
    *,
    workspace_root: Path | None = None,
    tool_name: str = "aegis-verified-audit-ledger",
    tool_version: str = "1.0.0",
) -> dict[str, object]:
    """Export ONLY live-validated ``confirmed`` audit findings to strict OASIS SARIF 2.1.0.

    ``needs_validation``, ``rejected``, and stale-invalidated findings are mechanically
    excluded so unverified or drifted findings never emit scored SARIF alerts.
    """
    sarif_items: list[SarifFinding] = []
    for raw_finding in findings:
        finding = (
            raw_finding.revalidate_against_workspace(workspace_root) if workspace_root is not None else raw_finding
        )
        if finding.verdict != "confirmed" or finding.stale_invalidated or finding.severity is None:
            continue
        source_text = ""
        if workspace_root is not None:
            try:
                safe_root = validate_safe_fs_path(workspace_root)
                target = validate_safe_fs_path(safe_root / finding.source_trace.file, root=safe_root)
                if target.is_file():
                    source_text = target.read_text(encoding="utf-8", errors="replace")
            except ClosurePathSafetyError, OSError:
                continue
        chain = finding.exploit_chain
        repro = finding.reproduction
        assert chain is not None and repro is not None
        detail_msg = (
            f"{finding.title} | control={chain.attacker_control} -> "
            f"invariant={chain.broken_invariant} -> impact={chain.impact} "
            f"(verified_by={repro.verifier_id})"
        )
        sarif_items.append(
            SarifFinding(
                rule_id=finding.rule_id,
                message=detail_msg,
                artifact_uri=finding.source_trace.file,
                start_line=finding.source_trace.line_start,
                source_text=source_text,
                level=_severity_to_sarif_level(finding.severity),
                cwe=finding.cwe,
                verified=True,
            )
        )
    return export_sarif_2_1_0(sarif_items, tool_name=tool_name, tool_version=tool_version)


@dataclass
class VerifiedAuditLedger:
    """Machine-readable verified audit ledger with stale invalidation, SARIF export & SQLite WAL backing."""

    session_id: str
    workspace_root: Path | None = None
    store: VerificationStore | None = None
    scopes: dict[str, AuditScopeEntry] = field(default_factory=lambda: dict[str, AuditScopeEntry]())
    findings: dict[str, AuditFindingRecord] = field(default_factory=lambda: dict[str, AuditFindingRecord]())

    def __post_init__(self) -> None:
        _validate_non_empty(self.session_id, "session_id")
        if self.workspace_root is not None:
            self.workspace_root = validate_safe_fs_path(self.workspace_root)

    def register_scope(
        self,
        scope_id: str,
        *,
        file_path: str,
        hunter_id: str,
        source_sha256: str | None = None,
        note: str = "",
    ) -> AuditScopeEntry:
        """Register an audited scope bound to its live SHA-256."""
        resolved_sha = source_sha256
        if resolved_sha is None:
            if self.workspace_root is None:
                raise AuditLedgerError("AUDIT_MISSING_SHA256", "source_sha256 is required without workspace_root")
            resolved_sha = compute_file_sha256(self.workspace_root / file_path, root=self.workspace_root)
        existing_active = tuple(
            fid
            for fid, rec in self.findings.items()
            if rec.source_trace.file == file_path and rec.verdict in {"confirmed", "needs_validation"}
        )
        entry = AuditScopeEntry(
            scope_id=scope_id,
            file_path=file_path,
            source_sha256=resolved_sha,
            hunter_id=hunter_id,
            state="MARKED" if existing_active else "OPEN",
            finding_ids=existing_active,
            note=note,
        )
        self.scopes[entry.scope_id] = entry
        if self.store is not None:
            self.store.save_audit_scope(
                session_id=self.session_id,
                scope_id=entry.scope_id,
                state=entry.state,
                scope_hash=entry.scope_hash,
                scope_payload=entry.as_dict(),
            )
        return entry

    def close_scope_clean(
        self,
        scope_id: str,
        *,
        verifier_id: str,
        note: str = "",
    ) -> AuditScopeEntry:
        """Mark a registered scope CLEAN only with independent verifier and matching live SHA-256."""
        existing = self.scopes.get(scope_id)
        if existing is None:
            raise AuditLedgerError("AUDIT_SCOPE_NOT_FOUND", f"unknown scope_id: {scope_id}")
        if self.workspace_root is not None:
            live_sha = _live_file_sha256_or_none(self.workspace_root, existing.file_path)
            if live_sha != existing.source_sha256:
                stale_entry = AuditScopeEntry(
                    scope_id=existing.scope_id,
                    file_path=existing.file_path,
                    source_sha256=existing.source_sha256,
                    hunter_id=existing.hunter_id,
                    state="STALE",
                    finding_ids=existing.finding_ids,
                    note="STALE_SOURCE_SHA256: file drifted before clean closure",
                )
                self.scopes[scope_id] = stale_entry
                if self.store is not None:
                    self.store.save_audit_scope(
                        session_id=self.session_id,
                        scope_id=stale_entry.scope_id,
                        state=stale_entry.state,
                        scope_hash=stale_entry.scope_hash,
                        scope_payload=stale_entry.as_dict(),
                    )
                raise AuditLedgerError(
                    "AUDIT_STALE_SOURCE_SHA256",
                    f"scope {scope_id} drifted on disk and cannot be closed CLEAN",
                )
        active_findings = tuple(
            dict.fromkeys(
                [
                    *(
                        fid
                        for fid in existing.finding_ids
                        if fid in self.findings and self.findings[fid].verdict in {"confirmed", "needs_validation"}
                    ),
                    *(
                        fid
                        for fid, rec in self.findings.items()
                        if rec.source_trace.file == existing.file_path
                        and rec.verdict in {"confirmed", "needs_validation"}
                    ),
                ]
            )
        )
        if active_findings:
            raise AuditLedgerError(
                "AUDIT_SCOPE_HAS_ACTIVE_FINDINGS",
                f"scope {scope_id} has active findings {active_findings} and cannot be closed CLEAN",
            )
        clean_entry = AuditScopeEntry(
            scope_id=existing.scope_id,
            file_path=existing.file_path,
            source_sha256=existing.source_sha256,
            hunter_id=existing.hunter_id,
            state="CLEAN",
            verifier_id=verifier_id,
            finding_ids=(),
            note=note or existing.note,
        )
        self.scopes[scope_id] = clean_entry
        if self.store is not None:
            self.store.save_audit_scope(
                session_id=self.session_id,
                scope_id=clean_entry.scope_id,
                state=clean_entry.state,
                scope_hash=clean_entry.scope_hash,
                scope_payload=clean_entry.as_dict(),
            )
        return clean_entry

    def record_finding(
        self,
        finding: AuditFindingRecord,
        *,
        scope_id: str | None = None,
        verify_live_source: bool = True,
    ) -> AuditFindingRecord:
        """Record an audit finding, auto-downgrading confirmed findings on stale live SHA-256."""
        finding.validate()
        effective = (
            finding.revalidate_against_workspace(self.workspace_root)
            if verify_live_source and self.workspace_root is not None
            else finding
        )
        existing_finding = self.findings.get(effective.finding_id)
        if (
            existing_finding is not None
            and existing_finding.verdict == "confirmed"
            and existing_finding.record_hash != effective.record_hash
        ):
            raise AuditLedgerError(
                "AUDIT_CONFIRMED_OVERWRITE_FORBIDDEN",
                f"confirmed finding {effective.finding_id} cannot be overwritten via record_finding",
            )
        self.findings[effective.finding_id] = effective
        if self.store is not None:
            self.store.save_audit_finding(
                session_id=self.session_id,
                finding_id=effective.finding_id,
                verdict=effective.verdict,
                record_hash=effective.record_hash,
                finding_payload=effective.as_dict(),
            )

        matching_scope_ids: list[str] = []
        if scope_id is not None and scope_id in self.scopes:
            matching_scope_ids.append(scope_id)
        for sid, entry in self.scopes.items():
            if entry.file_path == effective.source_trace.file and sid not in matching_scope_ids:
                matching_scope_ids.append(sid)
        for target_scope_id in matching_scope_ids:
            entry = self.scopes[target_scope_id]
            merged_ids = tuple(dict.fromkeys((*entry.finding_ids, effective.finding_id)))
            next_state: AuditScopeState
            if effective.stale_invalidated:
                next_state = "STALE"
            elif effective.verdict in {"confirmed", "needs_validation"}:
                next_state = "MARKED"
            else:
                next_state = entry.state if entry.state != "CLEAN" else "OPEN"
            updated_scope = AuditScopeEntry(
                scope_id=entry.scope_id,
                file_path=entry.file_path,
                source_sha256=entry.source_sha256,
                hunter_id=entry.hunter_id,
                state=next_state,
                verifier_id=None,
                finding_ids=merged_ids,
                note=entry.note,
            )
            self.scopes[target_scope_id] = updated_scope
            if self.store is not None:
                self.store.save_audit_scope(
                    session_id=self.session_id,
                    scope_id=updated_scope.scope_id,
                    state=updated_scope.state,
                    scope_hash=updated_scope.scope_hash,
                    scope_payload=updated_scope.as_dict(),
                )
        return effective

    def revalidate_sources(self, workspace_root: Path | None = None) -> tuple[str, ...]:
        """Re-hash every scope and finding against the live workspace; auto-downgrade stale records."""
        root = workspace_root if workspace_root is not None else self.workspace_root
        if root is None:
            return ()
        safe_root = validate_safe_fs_path(root)
        invalidated: list[str] = []

        for fid in sorted(self.findings):
            current = self.findings[fid]
            updated = current.revalidate_against_workspace(safe_root)
            if updated.record_hash != current.record_hash:
                self.findings[fid] = updated
                invalidated.append(fid)
                if self.store is not None:
                    self.store.save_audit_finding(
                        session_id=self.session_id,
                        finding_id=updated.finding_id,
                        verdict=updated.verdict,
                        record_hash=updated.record_hash,
                        finding_payload=updated.as_dict(),
                    )

        for sid in sorted(self.scopes):
            entry = self.scopes[sid]
            live_sha = _live_file_sha256_or_none(safe_root, entry.file_path)
            if live_sha != entry.source_sha256 and entry.state != "STALE":
                stale_entry = AuditScopeEntry(
                    scope_id=entry.scope_id,
                    file_path=entry.file_path,
                    source_sha256=entry.source_sha256,
                    hunter_id=entry.hunter_id,
                    state="STALE",
                    verifier_id=None,
                    finding_ids=entry.finding_ids,
                    note="STALE_SOURCE_SHA256: live file hash changed",
                )
                self.scopes[sid] = stale_entry
                invalidated.append(sid)
                if self.store is not None:
                    self.store.save_audit_scope(
                        session_id=self.session_id,
                        scope_id=stale_entry.scope_id,
                        state=stale_entry.state,
                        scope_hash=stale_entry.scope_hash,
                        scope_payload=stale_entry.as_dict(),
                    )
        return tuple(invalidated)

    def confirmed_findings(self, *, workspace_root: Path | None = None) -> tuple[AuditFindingRecord, ...]:
        """Return only live-valid confirmed findings (auto-revalidating stale sources first)."""
        root = workspace_root if workspace_root is not None else self.workspace_root
        if root is not None:
            self.revalidate_sources(root)
        return tuple(
            self.findings[fid]
            for fid in sorted(self.findings)
            if self.findings[fid].verdict == "confirmed" and not self.findings[fid].stale_invalidated
        )

    def can_close(self, *, workspace_root: Path | None = None) -> tuple[bool, tuple[str, ...]]:
        """Fail closed unless all scopes are CLEAN, no active/unverified findings remain, and WAL chain is valid."""
        root = workspace_root if workspace_root is not None else self.workspace_root
        if root is not None:
            self.revalidate_sources(root)
        reasons: list[str] = []
        if not self.scopes:
            reasons.append("AUDIT_EMPTY_SCOPE_LEDGER")
        for sid in sorted(self.scopes):
            entry = self.scopes[sid]
            if entry.state != "CLEAN":
                reasons.append(f"AUDIT_SCOPE_NOT_CLEAN:{sid}:{entry.state}")
        for fid in sorted(self.findings):
            finding = self.findings[fid]
            if finding.verdict == "confirmed":
                reasons.append(f"AUDIT_UNREMEDIATED_CONFIRMED_FINDING:{fid}")
            elif finding.verdict == "needs_validation":
                reasons.append(f"AUDIT_UNRESOLVED_FINDING:{fid}")
        if self.store is not None:
            chain = self.store.verify_ledger_chain()
            if not chain.valid:
                reasons.append(f"AUDIT_STORE_CHAIN_BROKEN:{chain.reason}")
        return not reasons, tuple(reasons)

    def export_sarif(
        self,
        *,
        workspace_root: Path | None = None,
        tool_name: str = "aegis-verified-audit-ledger",
        tool_version: str = "1.0.0",
    ) -> dict[str, object]:
        """Export only live-valid confirmed findings to OASIS SARIF 2.1.0."""
        root = workspace_root if workspace_root is not None else self.workspace_root
        if root is not None:
            self.revalidate_sources(root)
        return export_confirmed_audit_findings_to_sarif(
            tuple(self.findings[fid] for fid in sorted(self.findings)),
            workspace_root=root,
            tool_name=tool_name,
            tool_version=tool_version,
        )

    def persist_to_store(self, store: VerificationStore | None = None) -> int:
        """Persist all current scopes and findings to the SQLite WAL hash-chained store."""
        target_store = store if store is not None else self.store
        if target_store is None:
            raise AuditLedgerError("AUDIT_STORE_UNAVAILABLE", "no VerificationStore attached")
        written = 0
        for sid in sorted(self.scopes):
            entry = self.scopes[sid]
            target_store.save_audit_scope(
                session_id=self.session_id,
                scope_id=entry.scope_id,
                state=entry.state,
                scope_hash=entry.scope_hash,
                scope_payload=entry.as_dict(),
            )
            written += 1
        for fid in sorted(self.findings):
            finding = self.findings[fid]
            target_store.save_audit_finding(
                session_id=self.session_id,
                finding_id=finding.finding_id,
                verdict=finding.verdict,
                record_hash=finding.record_hash,
                finding_payload=finding.as_dict(),
            )
            written += 1
        return written

    @classmethod
    def load_from_store(
        cls,
        store: VerificationStore,
        *,
        session_id: str,
        workspace_root: Path | None = None,
    ) -> VerifiedAuditLedger:
        """Reload a VerifiedAuditLedger from SQLite WAL after verifying the append-only hash chain."""
        chain = store.verify_ledger_chain()
        if not chain.valid:
            raise AuditLedgerError("AUDIT_STORE_CHAIN_BROKEN", chain.reason or "SQLite WAL ledger chain invalid")
        ledger = cls(session_id=session_id, workspace_root=workspace_root, store=store)
        for raw_scope in store.load_audit_scopes(session_id=session_id):
            entry = AuditScopeEntry.from_dict(raw_scope)
            ledger.scopes[entry.scope_id] = entry
        for raw_finding in store.load_audit_findings(session_id=session_id):
            finding = AuditFindingRecord.from_dict(raw_finding)
            ledger.findings[finding.finding_id] = finding
        if workspace_root is not None:
            ledger.revalidate_sources(workspace_root)
        return ledger

    def as_dict(self) -> dict[str, object]:
        body: dict[str, object] = {
            "schema": AUDIT_LEDGER_SCHEMA,
            "session_id": self.session_id,
            "scopes": [self.scopes[sid].as_dict() for sid in sorted(self.scopes)],
            "findings": [self.findings[fid].as_dict() for fid in sorted(self.findings)],
        }
        body["ledger_hash"] = canonical_hash(body)
        return body


@dataclass(frozen=True, slots=True)
class CoverageGap:
    """Explicit gap recorded or inferred in an incremental audit coverage ledger."""

    domain: str
    reason: str
    file_path: str | None = None
    severity: CoverageGapSeverity = "blocking"

    def validate(self) -> None:
        _validate_non_empty(self.domain, "domain", error_code="AUDIT_INVALID_COVERAGE_GAP")
        _validate_non_empty(self.reason, "reason", error_code="AUDIT_INVALID_COVERAGE_GAP")
        if self.file_path is not None:
            try:
                normalized = validate_safe_relative_path(self.file_path)
            except ClosurePathSafetyError as exc:
                raise AuditLedgerError("AUDIT_INVALID_COVERAGE_GAP", str(exc)) from exc
            if normalized != self.file_path.replace("\\", "/"):
                raise AuditLedgerError("AUDIT_INVALID_COVERAGE_GAP", "file_path must be normalized POSIX relative")
        if self.severity not in {"blocking", "advisory"}:
            raise AuditLedgerError("AUDIT_INVALID_COVERAGE_GAP", "severity must be 'blocking' or 'advisory'")

    def as_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "file_path": self.file_path,
            "reason": self.reason,
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> CoverageGap:
        raw_fp = payload.get("file_path")
        gap = cls(
            domain=str(payload.get("domain", "")),
            file_path=str(raw_fp) if isinstance(raw_fp, str) else None,
            reason=str(payload.get("reason", "")),
            severity=cast(CoverageGapSeverity, str(payload.get("severity", "blocking"))),
        )
        gap.validate()
        return gap


@dataclass(frozen=True, slots=True)
class CoverageAuditRecord:
    """Single additive audit record binding `(domain, file_path)` to its SHA-256 and auditor."""

    domain: str
    file_path: str
    source_sha256: str
    auditor_id: str
    state: CoverageEntryState = "audited_clean"
    finding_ids: tuple[str, ...] = ()
    notes: str = ""
    entry_hash: str = ""

    def __post_init__(self) -> None:
        self.validate()
        expected = canonical_hash(self._hash_body())
        if self.entry_hash:
            if self.entry_hash != expected:
                raise AuditLedgerError(
                    "AUDIT_COVERAGE_HASH_MISMATCH",
                    "entry_hash does not match canonical coverage entry body",
                )
        else:
            object.__setattr__(self, "entry_hash", expected)

    def _hash_body(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "file_path": self.file_path,
            "source_sha256": self.source_sha256,
            "auditor_id": self.auditor_id,
            "state": self.state,
            "finding_ids": list(self.finding_ids),
            "notes": self.notes,
        }

    def validate(self) -> None:
        _validate_non_empty(self.domain, "domain", error_code="AUDIT_INVALID_COVERAGE_ENTRY")
        try:
            normalized = validate_safe_relative_path(self.file_path)
        except ClosurePathSafetyError as exc:
            raise AuditLedgerError("AUDIT_INVALID_COVERAGE_ENTRY", str(exc)) from exc
        if normalized != self.file_path.replace("\\", "/"):
            raise AuditLedgerError("AUDIT_INVALID_COVERAGE_ENTRY", "file_path must be normalized POSIX relative")
        _validate_sha256_hex(self.source_sha256, "source_sha256")
        _validate_non_empty(self.auditor_id, "auditor_id", error_code="AUDIT_INVALID_COVERAGE_ENTRY")
        if self.state not in COVERAGE_ENTRY_STATES:
            raise AuditLedgerError(
                "AUDIT_INVALID_COVERAGE_ENTRY",
                f"state must be one of {sorted(COVERAGE_ENTRY_STATES)}",
            )
        if self.state == "audited_with_findings" and not self.finding_ids:
            raise AuditLedgerError(
                "AUDIT_INVALID_COVERAGE_ENTRY",
                "audited_with_findings requires at least one finding_id",
            )
        if type(self.notes) is not str or has_invisible_unicode(self.notes):
            raise AuditLedgerError("AUDIT_INVALID_COVERAGE_ENTRY", "notes must be a clean string")

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["entry_hash"] = self.entry_hash
        return body

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> CoverageAuditRecord:
        raw_ids = payload.get("finding_ids", ())
        finding_ids = tuple(str(item) for item in cast(list[object], raw_ids)) if isinstance(raw_ids, list) else ()
        return cls(
            domain=str(payload.get("domain", "")),
            file_path=str(payload.get("file_path", "")),
            source_sha256=str(payload.get("source_sha256", "")),
            auditor_id=str(payload.get("auditor_id", "")),
            state=cast(CoverageEntryState, str(payload.get("state", "audited_clean"))),
            finding_ids=finding_ids,
            notes=str(payload.get("notes", "")),
            entry_hash=str(payload.get("entry_hash", "")),
        )


@dataclass
class CoverageLedger:
    """Incremental, strictly additive coverage ledger tracking audited files, domains, and gaps.

    Modeled after Cloudflare's security-audit-skill coverage tracking: records cannot be
    silently deleted or downgraded in-place; multi-pass audits merge additively and surface
    exact unaudited domains, unaudited files, explicit gaps, and drifted live SHA-256 digests.
    """

    session_id: str
    expected_domains: tuple[str, ...] = ()
    expected_files: tuple[str, ...] = ()
    entries: dict[tuple[str, str], CoverageAuditRecord] = field(
        default_factory=lambda: dict[tuple[str, str], CoverageAuditRecord]()
    )
    recorded_gaps: list[CoverageGap] = field(default_factory=lambda: list[CoverageGap]())

    def __post_init__(self) -> None:
        _validate_non_empty(self.session_id, "session_id")
        clean_domains = tuple(
            dict.fromkeys(_validate_non_empty(dom, "expected_domains[]") for dom in self.expected_domains)
        )
        clean_files: list[str] = []
        for raw_file in self.expected_files:
            try:
                norm = validate_safe_relative_path(raw_file)
            except ClosurePathSafetyError as exc:
                raise AuditLedgerError("AUDIT_INVALID_COVERAGE_ENTRY", str(exc)) from exc
            if norm not in clean_files:
                clean_files.append(norm)
        self.expected_domains = clean_domains
        self.expected_files = tuple(clean_files)

    def add_expected_scope(
        self,
        *,
        domains: Sequence[str] = (),
        files: Sequence[str] = (),
    ) -> None:
        """Add expected domains/files incrementally (never removes previously registered scope)."""
        merged_domains = list(self.expected_domains)
        for dom in domains:
            clean = _validate_non_empty(dom, "domain")
            if clean not in merged_domains:
                merged_domains.append(clean)
        merged_files = list(self.expected_files)
        for fp in files:
            try:
                norm = validate_safe_relative_path(fp)
            except ClosurePathSafetyError as exc:
                raise AuditLedgerError("AUDIT_INVALID_COVERAGE_ENTRY", str(exc)) from exc
            if norm not in merged_files:
                merged_files.append(norm)
        self.expected_domains = tuple(merged_domains)
        self.expected_files = tuple(merged_files)

    def record_audit(
        self,
        *,
        domain: str,
        file_path: str,
        auditor_id: str,
        source_sha256: str | None = None,
        workspace_root: Path | None = None,
        state: CoverageEntryState = "audited_clean",
        finding_ids: Sequence[str] = (),
        notes: str = "",
    ) -> CoverageAuditRecord:
        """Record an audited `(domain, file_path)` pair incrementally without erasing prior findings."""
        resolved_sha = source_sha256
        if resolved_sha is None:
            if workspace_root is None:
                raise AuditLedgerError(
                    "AUDIT_MISSING_SHA256",
                    "source_sha256 or workspace_root is required for CoverageLedger.record_audit",
                )
            resolved_sha = compute_file_sha256(workspace_root / file_path, root=workspace_root)
        key = (domain.strip(), validate_safe_relative_path(file_path))
        existing = self.entries.get(key)
        merged_findings = tuple(
            dict.fromkeys(
                [
                    *(existing.finding_ids if existing is not None else ()),
                    *(str(fid) for fid in finding_ids if str(fid).strip()),
                ]
            )
        )
        effective_state: CoverageEntryState = state
        if existing is not None:
            # Never silently regress a completed audit entry on the same unchanged file SHA.
            if (
                existing.source_sha256 == resolved_sha
                and _COVERAGE_STATE_RANK[state] < _COVERAGE_STATE_RANK[existing.state]
            ):
                raise AuditLedgerError(
                    "AUDIT_COVERAGE_REGRESSION_FORBIDDEN",
                    f"cannot downgrade coverage state for {key} from {existing.state} to {state}",
                )
            if merged_findings and effective_state == "audited_clean":
                effective_state = "audited_with_findings"
        record = CoverageAuditRecord(
            domain=key[0],
            file_path=key[1],
            source_sha256=resolved_sha,
            auditor_id=auditor_id,
            state=effective_state,
            finding_ids=merged_findings,
            notes=notes or (existing.notes if existing is not None else ""),
        )
        self.entries[key] = record
        return record

    def record_gap(
        self,
        *,
        domain: str,
        reason: str,
        file_path: str | None = None,
        severity: CoverageGapSeverity = "blocking",
    ) -> CoverageGap:
        """Append an explicit coverage gap (e.g., blocked by missing fixture or platform tool)."""
        gap = CoverageGap(domain=domain, file_path=file_path, reason=reason, severity=severity)
        gap.validate()
        if gap not in self.recorded_gaps:
            self.recorded_gaps.append(gap)
        return gap

    def merge(self, other: CoverageLedger) -> CoverageLedger:
        """Return a new CoverageLedger combining both ledgers additively without losing coverage."""
        merged = CoverageLedger(
            session_id=self.session_id,
            expected_domains=tuple(dict.fromkeys((*self.expected_domains, *other.expected_domains))),
            expected_files=tuple(dict.fromkeys((*self.expected_files, *other.expected_files))),
        )
        for key, rec in self.entries.items():
            merged.entries[key] = rec
        for key, rec in other.entries.items():
            existing = merged.entries.get(key)
            if existing is None:
                merged.entries[key] = rec
                continue
            combined_ids = tuple(dict.fromkeys((*existing.finding_ids, *rec.finding_ids)))
            higher = rec if _COVERAGE_STATE_RANK[rec.state] >= _COVERAGE_STATE_RANK[existing.state] else existing
            final_state: CoverageEntryState = (
                "audited_with_findings" if combined_ids and higher.state == "audited_clean" else higher.state
            )
            merged.entries[key] = CoverageAuditRecord(
                domain=higher.domain,
                file_path=higher.file_path,
                source_sha256=higher.source_sha256,
                auditor_id=higher.auditor_id,
                state=final_state,
                finding_ids=combined_ids,
                notes=higher.notes or existing.notes,
            )
        for gap in (*self.recorded_gaps, *other.recorded_gaps):
            if gap not in merged.recorded_gaps:
                merged.recorded_gaps.append(gap)
        return merged

    def audited_domains(self) -> frozenset[str]:
        return frozenset(
            rec.domain for rec in self.entries.values() if rec.state in {"audited_clean", "audited_with_findings"}
        )

    def audited_files(self) -> frozenset[str]:
        return frozenset(
            rec.file_path for rec in self.entries.values() if rec.state in {"audited_clean", "audited_with_findings"}
        )

    def compute_coverage_gaps(self, *, workspace_root: Path | None = None) -> tuple[CoverageGap, ...]:
        """Compute all unaudited domains, unaudited files, explicit gaps, and drifted files."""
        gaps: list[CoverageGap] = list(self.recorded_gaps)
        done_domains = self.audited_domains()
        done_files = self.audited_files()
        gaps.extend(
            CoverageGap(domain=dom, reason="UNAUDITED_DOMAIN", severity="blocking")
            for dom in self.expected_domains
            if dom not in done_domains
        )
        gaps.extend(
            CoverageGap(
                domain="UNASSIGNED",
                file_path=fp,
                reason="UNAUDITED_FILE",
                severity="blocking",
            )
            for fp in self.expected_files
            if fp not in done_files
        )
        for key in sorted(self.entries):
            rec = self.entries[key]
            if rec.state in {"in_progress", "gap"}:
                gaps.append(
                    CoverageGap(
                        domain=rec.domain,
                        file_path=rec.file_path,
                        reason=f"INCOMPLETE_AUDIT_STATE:{rec.state}",
                        severity="blocking",
                    )
                )
            if workspace_root is not None:
                live_sha = _live_file_sha256_or_none(workspace_root, rec.file_path)
                if live_sha != rec.source_sha256:
                    gaps.append(
                        CoverageGap(
                            domain=rec.domain,
                            file_path=rec.file_path,
                            reason="STALE_COVERAGE_SOURCE_SHA256",
                            severity="blocking",
                        )
                    )
        return tuple(dict.fromkeys(gaps))

    def summary(self, *, workspace_root: Path | None = None) -> dict[str, object]:
        gaps = self.compute_coverage_gaps(workspace_root=workspace_root)
        done_domains = self.audited_domains()
        done_files = self.audited_files()
        return {
            "session_id": self.session_id,
            "expected_domains_count": len(self.expected_domains),
            "audited_domains_count": len(done_domains),
            "expected_files_count": len(self.expected_files),
            "audited_files_count": len(done_files),
            "total_entries": len(self.entries),
            "blocking_gaps_count": sum(1 for g in gaps if g.severity == "blocking"),
            "advisory_gaps_count": sum(1 for g in gaps if g.severity == "advisory"),
            "complete": not any(g.severity == "blocking" for g in gaps),
        }

    def as_dict(self) -> dict[str, object]:
        body: dict[str, object] = {
            "schema": AUDIT_COVERAGE_LEDGER_SCHEMA,
            "session_id": self.session_id,
            "expected_domains": list(self.expected_domains),
            "expected_files": list(self.expected_files),
            "entries": [self.entries[k].as_dict() for k in sorted(self.entries)],
            "recorded_gaps": [g.as_dict() for g in self.recorded_gaps],
        }
        body["ledger_hash"] = canonical_hash(body)
        return body

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> CoverageLedger:
        if payload.get("schema") != AUDIT_COVERAGE_LEDGER_SCHEMA:
            raise AuditLedgerError("AUDIT_INVALID_COVERAGE_SCHEMA", "unexpected CoverageLedger schema")
        raw_domains = payload.get("expected_domains", ())
        raw_files = payload.get("expected_files", ())
        ledger = cls(
            session_id=str(payload.get("session_id", "")),
            expected_domains=tuple(str(d) for d in cast(list[object], raw_domains))
            if isinstance(raw_domains, list)
            else (),
            expected_files=tuple(str(f) for f in cast(list[object], raw_files)) if isinstance(raw_files, list) else (),
        )
        raw_entries = payload.get("entries", ())
        if isinstance(raw_entries, list):
            for item in cast(list[object], raw_entries):
                if isinstance(item, Mapping):
                    rec = CoverageAuditRecord.from_dict(cast(Mapping[str, object], item))
                    ledger.entries[(rec.domain, rec.file_path)] = rec
        raw_gaps = payload.get("recorded_gaps", ())
        if isinstance(raw_gaps, list):
            for item in cast(list[object], raw_gaps):
                if isinstance(item, Mapping):
                    ledger.recorded_gaps.append(CoverageGap.from_dict(cast(Mapping[str, object], item)))
        expected_hash = payload.get("ledger_hash")
        if expected_hash and expected_hash != ledger.as_dict()["ledger_hash"]:
            raise AuditLedgerError(
                "AUDIT_COVERAGE_HASH_MISMATCH",
                "CoverageLedger ledger_hash verification failed",
            )
        return ledger


__all__ = [
    "AUDIT_COVERAGE_LEDGER_SCHEMA",
    "AUDIT_LEDGER_SCHEMA",
    "AUDIT_PRECONDITION_CLASSES",
    "AUDIT_SCOPE_STATES",
    "AUDIT_SEVERITIES",
    "AUDIT_TRACE_KINDS",
    "AUDIT_VERDICTS",
    "COVERAGE_ENTRY_STATES",
    "MAX_REPRODUCER_TIMEOUT_SECONDS",
    "AuditExploitChain",
    "AuditFindingRecord",
    "AuditLedgerError",
    "AuditPrecondition",
    "AuditPreconditionClass",
    "AuditReproductionProof",
    "AuditScopeEntry",
    "AuditScopeState",
    "AuditSeverity",
    "AuditSourceTrace",
    "AuditTraceKind",
    "AuditVerdict",
    "CoverageAuditRecord",
    "CoverageEntryState",
    "CoverageGap",
    "CoverageGapSeverity",
    "CoverageLedger",
    "VerifiedAuditLedger",
    "compute_file_sha256",
    "compute_snippet_sha256",
    "export_confirmed_audit_findings_to_sarif",
]
