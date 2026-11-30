"""Gate 4: Cross-platform RFC 3986 deterministic coverage ledger & diff branch delta gate."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast
from urllib.parse import quote

from .contracts import canonical_hash

LEDGER_STATES = frozenset(
    {
        "planned",
        "in_progress",
        "verified_pass",
        "verified_fail",
        "waived",
        "stale",
        "blocked",
        "deferred",
    }
)
CLOSURE_OPEN_STATES = frozenset({"planned", "in_progress", "verified_fail", "stale", "blocked", "deferred"})
CLOSED_TERMINAL_STATES = frozenset({"verified_pass", "waived"})


def canonical_ledger_key(subject: str) -> str:
    """Produce a cross-platform RFC 3986 percent-encoded key invariant across Windows/POSIX."""
    normalized = subject.strip().replace("\\", "/")
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    return quote(normalized, safe="-._~")


@dataclass(frozen=True)
class LedgerAttempt:
    attempt_seq: int
    timestamp_ms: int
    status: str
    receipt_hash: str
    detail: str = ""

    def validate(self) -> None:
        if self.attempt_seq < 1 or self.timestamp_ms < 0:
            raise ValueError("ledger attempt sequence/timestamp invalid")
        if self.status not in LEDGER_STATES:
            raise ValueError(f"invalid coverage ledger state: {self.status}")
        if not self.receipt_hash.strip():
            raise ValueError("ledger attempt requires non-empty receipt_hash")

    def as_dict(self) -> dict[str, object]:
        return {
            "attempt_seq": self.attempt_seq,
            "timestamp_ms": self.timestamp_ms,
            "status": self.status,
            "receipt_hash": self.receipt_hash,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CoverageLedgerEntry:
    raw_key: str
    canonical_key: str
    state: str
    attempts: tuple[LedgerAttempt, ...]
    waiver_reason: str | None = None
    approver_id: str | None = None
    author_id: str | None = None

    def validate(self) -> None:
        if self.canonical_key != canonical_ledger_key(self.raw_key):
            raise ValueError("canonical_key does not match RFC 3986 normalized raw_key")
        if self.state not in LEDGER_STATES:
            raise ValueError(f"invalid ledger state: {self.state}")
        if not self.attempts:
            raise ValueError("coverage entry must contain at least one attempt")
        prev_seq = 0
        prev_ts = -1
        for attempt in self.attempts:
            attempt.validate()
            if attempt.attempt_seq <= prev_seq or attempt.timestamp_ms < prev_ts:
                raise ValueError("attempts must have strictly monotonic sequence and non-decreasing timestamps")
            prev_seq = attempt.attempt_seq
            prev_ts = attempt.timestamp_ms
        if self.attempts[-1].status != self.state:
            raise ValueError("entry state must equal latest attempt state")
        if self.state == "waived":
            if not self.waiver_reason or not self.waiver_reason.strip():
                raise ValueError("waived entry requires non-empty waiver_reason")
            if not self.approver_id or self.approver_id == self.author_id:
                raise ValueError("waived entry requires independent approver_id != author_id")

    def as_dict(self) -> dict[str, object]:
        return {
            "raw_key": self.raw_key,
            "canonical_key": self.canonical_key,
            "state": self.state,
            "attempts": [a.as_dict() for a in self.attempts],
            "waiver_reason": self.waiver_reason,
            "approver_id": self.approver_id,
            "author_id": self.author_id,
        }


@dataclass(frozen=True)
class DiffBranchCoverage:
    changed_branches: int
    covered_branches: int
    baseline_coverage_ratio: float = 0.0
    post_coverage_ratio: float = 0.0
    min_diff_branch_coverage: float = 0.80

    def evaluate(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.changed_branches < 0 or self.covered_branches < 0 or self.covered_branches > self.changed_branches:
            reasons.append("INVALID_BRANCH_COUNTS")
            return False, tuple(reasons)
        ratio = self.covered_branches / self.changed_branches if self.changed_branches > 0 else 1.0
        if self.changed_branches > 0 and ratio < self.min_diff_branch_coverage:
            reasons.append(f"DIFF_BRANCH_COVERAGE_BELOW_FLOOR:{ratio:.3f}<{self.min_diff_branch_coverage:.3f}")
        if self.post_coverage_ratio < self.baseline_coverage_ratio - 1e-6:
            reasons.append("COVERAGE_DELTA_REGRESSION")
        return not reasons, tuple(reasons)


@dataclass(frozen=True)
class CoverageClosureReceipt:
    verdict: str
    total_entries: int
    closed_entries: int
    open_blocking_keys: tuple[str, ...]
    diff_branch_ratio: float
    reasons: tuple[str, ...]
    ledger_hash: str

    def as_dict(self) -> dict[str, object]:
        return {
            "gate": "GATE_4_COVERAGE_LEDGER_CLOSURE",
            "verdict": self.verdict,
            "total_entries": self.total_entries,
            "closed_entries": self.closed_entries,
            "open_blocking_keys": list(self.open_blocking_keys),
            "diff_branch_ratio": self.diff_branch_ratio,
            "reasons": list(self.reasons),
            "ledger_hash": self.ledger_hash,
        }


@dataclass
class DeterministicCoverageLedger:
    """Append-only deterministic cross-platform coverage ledger (Windows & POSIX safe)."""

    entries: dict[str, CoverageLedgerEntry] = field(default_factory=lambda: dict[str, CoverageLedgerEntry]())

    def record_attempt(
        self,
        raw_key: str,
        *,
        status: str,
        timestamp_ms: int,
        receipt_hash: str,
        detail: str = "",
        waiver_reason: str | None = None,
        approver_id: str | None = None,
        author_id: str | None = None,
    ) -> CoverageLedgerEntry:
        ckey = canonical_ledger_key(raw_key)
        existing = self.entries.get(ckey)
        prior_attempts = existing.attempts if existing is not None else ()
        next_seq = len(prior_attempts) + 1
        attempt = LedgerAttempt(
            attempt_seq=next_seq,
            timestamp_ms=timestamp_ms,
            status=status,
            receipt_hash=receipt_hash,
            detail=detail,
        )
        updated = CoverageLedgerEntry(
            raw_key=raw_key if existing is None else existing.raw_key,
            canonical_key=ckey,
            state=status,
            attempts=(*prior_attempts, attempt),
            waiver_reason=waiver_reason
            if waiver_reason is not None
            else (existing.waiver_reason if existing else None),
            approver_id=approver_id if approver_id is not None else (existing.approver_id if existing else None),
            author_id=author_id if author_id is not None else (existing.author_id if existing else None),
        )
        updated.validate()
        self.entries[ckey] = updated
        return updated

    def ledger_hash(self) -> str:
        canonical = {k: self.entries[k].as_dict() for k in sorted(self.entries)}
        return canonical_hash(canonical)

    def persist_atomic(self, target_path: Path) -> None:
        """Persist ledger atomically without following symlinks/reparse destinations."""
        resolved_parent = target_path.parent.expanduser().resolve()
        resolved_parent.mkdir(parents=True, exist_ok=True)
        if target_path.exists() and target_path.is_symlink():
            raise OSError("refusing to write coverage ledger over symlink")
        payload = json.dumps(
            {
                "schema": "aegis-coverage-ledger-v1",
                "ledger_hash": self.ledger_hash(),
                "entries": [self.entries[k].as_dict() for k in sorted(self.entries)],
            },
            indent=2,
            sort_keys=True,
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".coverage-ledger-", suffix=".tmp", dir=str(resolved_parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @classmethod
    def load_verified(cls, source_path: Path) -> DeterministicCoverageLedger:
        if source_path.is_symlink():
            raise ValueError("refusing to load coverage ledger from symlink")
        raw_obj: object = json.loads(source_path.read_text(encoding="utf-8"))
        if not isinstance(raw_obj, dict):
            raise ValueError("coverage ledger payload must be a JSON object")
        raw = cast(dict[str, object], raw_obj)
        ledger = cls()
        raw_entries = raw.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError("coverage ledger entries must be a list")
        for item_obj in cast(list[object], raw_entries):
            if not isinstance(item_obj, dict):
                raise ValueError("ledger entry must be an object")
            item = cast(dict[str, object], item_obj)
            raw_attempts = item.get("attempts")
            if not isinstance(raw_attempts, list):
                raise ValueError("ledger entry attempts must be a list")
            parsed_attempts: list[LedgerAttempt] = []
            for a_obj in cast(list[object], raw_attempts):
                if not isinstance(a_obj, dict):
                    raise ValueError("ledger attempt must be an object")
                a = cast(dict[str, object], a_obj)
                seq_raw = a.get("attempt_seq")
                ts_raw = a.get("timestamp_ms")
                if type(seq_raw) is not int or type(ts_raw) is not int:
                    raise ValueError("ledger attempt sequence/timestamp must be integers")
                parsed_attempts.append(
                    LedgerAttempt(
                        attempt_seq=seq_raw,
                        timestamp_ms=ts_raw,
                        status=str(a.get("status", "")),
                        receipt_hash=str(a.get("receipt_hash", "")),
                        detail=str(a.get("detail", "")),
                    )
                )
            waiver = item.get("waiver_reason")
            approver = item.get("approver_id")
            author = item.get("author_id")
            entry = CoverageLedgerEntry(
                raw_key=str(item.get("raw_key", "")),
                canonical_key=str(item.get("canonical_key", "")),
                state=str(item.get("state", "")),
                attempts=tuple(parsed_attempts),
                waiver_reason=str(waiver) if isinstance(waiver, str) else None,
                approver_id=str(approver) if isinstance(approver, str) else None,
                author_id=str(author) if isinstance(author, str) else None,
            )
            entry.validate()
            ledger.entries[entry.canonical_key] = entry
        if raw.get("ledger_hash") != ledger.ledger_hash():
            raise ValueError("coverage ledger hash verification failed")
        return ledger

    def close_ledger(
        self,
        *,
        diff_coverage: DiffBranchCoverage | None = None,
        prior_attempt_counts: Sequence[tuple[str, int]] = (),
    ) -> CoverageClosureReceipt:
        """Fail closed if any item is blocked/deferred/planned/in_progress/stale/failed or diff coverage drops."""
        reasons: list[str] = []
        if not self.entries:
            reasons.append("EMPTY_COVERAGE_LEDGER")
        prior_map = dict(prior_attempt_counts)
        open_blocking: list[str] = []
        closed_count = 0
        for ckey in sorted(self.entries):
            entry = self.entries[ckey]
            entry.validate()
            if len(entry.attempts) < prior_map.get(ckey, 0):
                reasons.append(f"ATTEMPT_HISTORY_TRUNCATED:{ckey}")
            if entry.state in CLOSURE_OPEN_STATES:
                open_blocking.append(ckey)
            elif entry.state in CLOSED_TERMINAL_STATES:
                closed_count += 1
        if open_blocking:
            reasons.append(f"OPEN_OR_BLOCKED_COVERAGE_ENTRIES:{len(open_blocking)}")

        ratio = 1.0
        if diff_coverage is not None:
            ok_diff, diff_reasons = diff_coverage.evaluate()
            if not ok_diff:
                reasons.extend(diff_reasons)
            ratio = (
                diff_coverage.covered_branches / diff_coverage.changed_branches
                if diff_coverage.changed_branches > 0
                else 1.0
            )

        verdict = "PASS" if not reasons else "FAIL"
        return CoverageClosureReceipt(
            verdict=verdict,
            total_entries=len(self.entries),
            closed_entries=closed_count,
            open_blocking_keys=tuple(open_blocking),
            diff_branch_ratio=ratio,
            reasons=tuple(reasons),
            ledger_hash=self.ledger_hash(),
        )


__all__ = [
    "CLOSED_TERMINAL_STATES",
    "CLOSURE_OPEN_STATES",
    "LEDGER_STATES",
    "CoverageClosureReceipt",
    "CoverageLedgerEntry",
    "DeterministicCoverageLedger",
    "DiffBranchCoverage",
    "LedgerAttempt",
    "canonical_ledger_key",
]
