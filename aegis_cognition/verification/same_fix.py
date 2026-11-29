"""Bidirectional narrow-fix equivalence deduplication & context-overflow bisection."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .contracts import canonical_hash


@dataclass(frozen=True)
class CandidateFindingFix:
    finding_id: str
    fix_targets: frozenset[str]
    patch_signature: str
    fixed_paths: frozenset[str]
    vulnerable_paths: frozenset[str]

    @property
    def surviving_paths(self) -> tuple[str, ...]:
        return tuple(sorted(self.vulnerable_paths - self.fixed_paths))


@dataclass(frozen=True)
class SameFixCluster:
    canonical_id: str
    member_finding_ids: tuple[str, ...]
    fix_targets: tuple[str, ...]
    surviving_paths: tuple[str, ...]
    cluster_hash: str


def fixes_bidirectionally_equivalent(left: CandidateFindingFix, right: CandidateFindingFix) -> bool:
    """Return True iff fix_A resolves right's resolved scope and fix_B resolves left's resolved scope."""
    if not left.fix_targets or not right.fix_targets:
        return False
    if left.fix_targets != right.fix_targets and left.patch_signature != right.patch_signature:
        return False
    left_resolved = left.vulnerable_paths & left.fixed_paths
    right_resolved = right.vulnerable_paths & right.fixed_paths
    if not left_resolved or not right_resolved:
        return False
    return (
        left_resolved <= right.fixed_paths
        and right_resolved <= left.fixed_paths
        and left.vulnerable_paths == right.vulnerable_paths
    )


def deduplicate_same_fix(candidates: Sequence[CandidateFindingFix]) -> tuple[SameFixCluster, ...]:
    """Group findings that share bidirectional fix equivalence while retaining any surviving paths."""
    clusters: list[list[CandidateFindingFix]] = []
    for cand in sorted(candidates, key=lambda c: c.finding_id):
        placed = False
        for group in clusters:
            if all(fixes_bidirectionally_equivalent(cand, member) for member in group):
                group.append(cand)
                placed = True
                break
        if not placed:
            clusters.append([cand])

    result: list[SameFixCluster] = []
    for group in clusters:
        member_ids = tuple(sorted(item.finding_id for item in group))
        targets = tuple(sorted({t for item in group for t in item.fix_targets}))
        all_vuln = {p for item in group for p in item.vulnerable_paths}
        all_fixed = {p for item in group for p in item.fixed_paths}
        surviving = tuple(sorted(all_vuln - all_fixed))
        result.append(
            SameFixCluster(
                canonical_id=member_ids[0],
                member_finding_ids=member_ids,
                fix_targets=targets,
                surviving_paths=surviving,
                cluster_hash=canonical_hash(
                    {"members": list(member_ids), "targets": list(targets), "surviving": list(surviving)}
                ),
            )
        )
    return tuple(result)


def bisect_failing_paths(
    items: Sequence[str],
    check_batch: Callable[[tuple[str, ...]], bool],
    *,
    max_batch_size: int = 8,
) -> tuple[str, ...]:
    """Deterministically isolate minimal failing items via binary bisection without context overflow."""
    if not items:
        return ()
    ordered = tuple(sorted(set(items)))

    def _recurse(chunk: tuple[str, ...]) -> list[str]:
        if len(chunk) > max_batch_size:
            mid = len(chunk) // 2
            return _recurse(chunk[:mid]) + _recurse(chunk[mid:])
        if check_batch(chunk):
            return []
        if len(chunk) == 1:
            return [chunk[0]]
        mid = len(chunk) // 2
        return _recurse(chunk[:mid]) + _recurse(chunk[mid:])

    return tuple(_recurse(ordered))


__all__ = [
    "CandidateFindingFix",
    "SameFixCluster",
    "bisect_failing_paths",
    "deduplicate_same_fix",
    "fixes_bidirectionally_equivalent",
]
