"""Gate 3: Real-execution boundary oracle (StagingEvidenceKind, SUT_SELF_MOCK, promotion & containment)."""

from __future__ import annotations

import os
import platform
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .contracts import canonical_hash

ALLOWED_STAGING_EVIDENCE_KINDS = frozenset(
    {
        "LIVE_EXECUTION",
        "KERNEL_SANDBOX_TRACE",
        "REPLAY_PROOF",
        "ARTIFACT_PROMOTION_RECEIPT",
        "DIFF_COVERAGE_REPORT",
        "STATIC_AST_SCAN",
    }
)
FORBIDDEN_MOCK_EVIDENCE_KINDS = frozenset(
    {
        "MockLog",
        "LlmGeneratedText",
        "SyntheticEstimate",
        "UnverifiedClaim",
        "PolicyOnlyNoExec",
    }
)
_WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


@dataclass(frozen=True)
class StagingEvidenceItem:
    evidence_id: str
    kind: str
    code_executed: bool
    accepted: bool
    digest_sha256: str
    sut_mocked: bool = False
    stdout_or_trace_present: bool = True

    def validate(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.kind in FORBIDDEN_MOCK_EVIDENCE_KINDS:
            reasons.append(f"FORBIDDEN_EVIDENCE_KIND:{self.kind}")
        elif self.kind not in ALLOWED_STAGING_EVIDENCE_KINDS:
            reasons.append(f"UNKNOWN_EVIDENCE_KIND:{self.kind}")
        if self.sut_mocked:
            reasons.append("SUT_SELF_MOCK")
        if self.kind in {"LIVE_EXECUTION", "KERNEL_SANDBOX_TRACE"}:
            if not self.code_executed:
                reasons.append("CLAIM_WITHOUT_EXECUTION")
            if not self.stdout_or_trace_present:
                reasons.append("MISSING_EXECUTION_TRACE")
        if not self.code_executed and self.accepted:
            reasons.append("OVERCLAIM_ACCEPTED_WITHOUT_EXECUTION")
        if len(self.digest_sha256) < 32:
            reasons.append("MISSING_EVIDENCE_DIGEST")
        return not reasons, tuple(reasons)


@dataclass(frozen=True)
class BoundaryGateReceipt:
    verdict: str
    evidence_count: int
    promoted_artifacts: tuple[str, ...]
    containment_profile: dict[str, object]
    reasons: tuple[str, ...]
    receipt_hash: str

    def as_dict(self) -> dict[str, object]:
        return {
            "gate": "GATE_3_REAL_EXECUTION_BOUNDARY",
            "verdict": self.verdict,
            "evidence_count": self.evidence_count,
            "promoted_artifacts": list(self.promoted_artifacts),
            "containment_profile": self.containment_profile,
            "reasons": list(self.reasons),
            "receipt_hash": self.receipt_hash,
        }


def validate_artifact_relative_path(raw: str) -> tuple[bool, str]:
    """Enforce cross-platform fail-closed path safety matching core/rust/src/artifact_promotion.rs."""
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        return False, "INVALID_ARTIFACT_PATH_SYNTAX"
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        return False, "DRIVE_PREFIX_FORBIDDEN"
    parts = PurePosixPath(raw).parts
    if not parts:
        return False, "EMPTY_ARTIFACT_PATH"
    for comp in parts:
        if comp in {"", ".", ".."} or comp.endswith((" ", ".")) or ":" in comp:
            return False, f"TRAVERSAL_OR_FORBIDDEN_COMPONENT:{comp}"
        stem = comp.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_DEVICES:
            return False, f"RESERVED_DEVICE_NAME:{comp}"
    return True, "OK"


def validate_staging_artifact_paths(
    scratch_root: Path,
    declared_paths: Sequence[str],
) -> tuple[bool, tuple[str, ...]]:
    """Verify staged artifacts exist, are regular non-reparse/non-symlink single-link files."""
    reasons: list[str] = []
    resolved_root = scratch_root.expanduser().resolve()
    if not resolved_root.is_dir():
        return False, ("SCRATCH_ROOT_MISSING",)
    for rel in declared_paths:
        ok, msg = validate_artifact_relative_path(rel)
        if not ok:
            reasons.append(msg)
            continue
        cursor = resolved_root
        reparse_blocked = False
        for part in PurePosixPath(rel).parts:
            cursor = cursor / part
            try:
                st = os.lstat(cursor)
            except OSError:
                reasons.append(f"ARTIFACT_NOT_FOUND:{rel}")
                reparse_blocked = True
                break
            reparse_attr = getattr(st, "st_file_attributes", 0)
            is_reparse = bool(reparse_attr & 0x0400) or cursor.is_symlink()
            if is_reparse:
                reasons.append(f"SYMLINK_OR_REPARSE_REJECTED:{rel}")
                reparse_blocked = True
                break
        if reparse_blocked:
            continue
        if not cursor.is_file():
            reasons.append(f"NON_REGULAR_ARTIFACT:{rel}")
            continue
        st_final = os.lstat(cursor)
        if getattr(st_final, "st_nlink", 1) > 1:
            reasons.append(f"HARDLINK_REJECTED:{rel}")
    return not reasons, tuple(reasons)


def inspect_containment_profile(sandbox_report: Mapping[str, object] | None = None) -> dict[str, object]:
    """Summarize OS containment metadata and reject unexecuted PolicyOnly overclaims."""
    sys_name = platform.system().lower()
    mechanism = (
        "win32_job_object_restricted_token"
        if sys_name == "windows"
        else "darwin_sandbox_exec_sbpl"
        if sys_name == "darwin"
        else "linux_seccomp_rlimit_unshare"
    )
    policy_overclaim = False
    if sandbox_report is not None:
        code_exec = sandbox_report.get("code_executed")
        accepted = sandbox_report.get("accepted")
        if code_exec is False and accepted is True:
            policy_overclaim = True
    return {
        "os": sys_name,
        "mechanism": mechanism,
        "policy_overclaim_detected": policy_overclaim,
        "code_executed": None if sandbox_report is None else sandbox_report.get("code_executed"),
    }


def evaluate_boundary_gate(
    *,
    evidence_items: Sequence[StagingEvidenceItem],
    scratch_root: Path | None = None,
    declared_artifacts: Sequence[str] = (),
    sandbox_report: Mapping[str, object] | None = None,
) -> BoundaryGateReceipt:
    """Enforce Gate 3 fail-closed execution boundary, artifact promotion safety, and containment."""
    reasons: list[str] = []
    if not evidence_items:
        reasons.append("NO_REAL_EXECUTION_EVIDENCE")
    for item in evidence_items:
        ok, item_reasons = item.validate()
        if not ok:
            reasons.extend(item_reasons)

    if sandbox_report is not None and (
        sandbox_report.get("code_executed") is not True or sandbox_report.get("accepted") is not True
    ):
        reasons.append("SANDBOX_REPORT_NOT_EXECUTED_OR_REJECTED")

    promoted: tuple[str, ...] = tuple(declared_artifacts)
    if scratch_root is not None and declared_artifacts:
        ok_paths, path_reasons = validate_staging_artifact_paths(scratch_root, declared_artifacts)
        if not ok_paths:
            reasons.extend(path_reasons)
            promoted = ()

    containment = inspect_containment_profile(sandbox_report)
    if containment["policy_overclaim_detected"]:
        reasons.append("POLICY_ONLY_OVERCLAIM")

    verdict = "PASS" if not reasons else "FAIL"
    body = {
        "verdict": verdict,
        "evidence_ids": [e.evidence_id for e in evidence_items],
        "promoted_artifacts": list(promoted),
        "reasons": reasons,
    }
    return BoundaryGateReceipt(
        verdict=verdict,
        evidence_count=len(evidence_items),
        promoted_artifacts=promoted,
        containment_profile=containment,
        reasons=tuple(reasons),
        receipt_hash=canonical_hash(body),
    )


__all__ = [
    "ALLOWED_STAGING_EVIDENCE_KINDS",
    "FORBIDDEN_MOCK_EVIDENCE_KINDS",
    "BoundaryGateReceipt",
    "StagingEvidenceItem",
    "evaluate_boundary_gate",
    "inspect_containment_profile",
    "validate_artifact_relative_path",
    "validate_staging_artifact_paths",
]
