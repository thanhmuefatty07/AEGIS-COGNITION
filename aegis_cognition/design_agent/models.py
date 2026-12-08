"""Data contracts for AEGIS Autonomous UI/UX Design Agent.

Strict Q13 posture: zero subjective 0-10 scores or arbitrary percentages.
Every audit/critique outcome uses severity levels (`P0`..`P3`), explicit
behavioral oracles, file/line references, and deterministic token metrics.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

SurfaceMode = Literal["operate", "read", "market", "play"]
SURFACE_MODES: frozenset[str] = frozenset({"operate", "read", "market", "play"})

Severity = Literal["P0", "P1", "P2", "P3"]
SEVERITIES: frozenset[str] = frozenset({"P0", "P1", "P2", "P3"})

FindingCategory = Literal["security", "a11y", "layout", "token", "motion", "anti_slop", "visual", "protocol"]


def _require_non_empty(value: str, field_name: str, max_len: int = 256) -> str:
    if type(value) is not str or not value.strip() or "\x00" in value or len(value) > max_len:
        raise ValueError(f"{field_name} must be non-empty bounded text")
    return value.strip()


def validate_surface_mode(mode: str) -> SurfaceMode:
    if mode not in SURFACE_MODES:
        raise ValueError(f"unsupported surface mode {mode!r}; expected one of {sorted(SURFACE_MODES)}")
    return mode  # type: ignore[return-value]


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def estimate_word_tokens(text: str) -> int:
    return len(re.findall(r"\S+", text))


@dataclass(frozen=True, slots=True)
class DesignToken:
    """Single semantic token compatible with CSS custom properties and W3C DTCG JSON."""

    name: str
    value: str
    token_type: str = "color"
    theme: Literal["dark", "light", "shared"] = "shared"
    description: str = ""

    def validate(self) -> None:
        _require_non_empty(self.name, "token.name", 128)
        _require_non_empty(self.value, "token.value", 512)
        if self.theme not in {"dark", "light", "shared"}:
            raise ValueError(f"invalid token theme {self.theme!r}")

    def css_var_name(self) -> str:
        clean = self.name.strip()
        return clean if clean.startswith("--") else f"--{clean}"

    def as_dtcg(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"$value": self.value, "$type": self.token_type}
        if self.description:
            payload["$description"] = self.description
        return payload


@dataclass(frozen=True, slots=True)
class DesignSystemSpec:
    """Canonical `DESIGN.md` semantic design system specification."""

    name: str
    surface_mode: SurfaceMode
    tokens: tuple[DesignToken, ...]
    rules: tuple[str, ...] = ()
    anti_patterns: tuple[str, ...] = ()

    def validate(self) -> None:
        _require_non_empty(self.name, "design_system.name", 128)
        validate_surface_mode(self.surface_mode)
        for token in self.tokens:
            token.validate()

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "surface_mode": self.surface_mode,
            "token_count": len(self.tokens),
            "tokens": [
                {
                    "name": t.css_var_name(),
                    "value": t.value,
                    "type": t.token_type,
                    "theme": t.theme,
                    "description": t.description,
                }
                for t in self.tokens
            ],
            "rules": list(self.rules),
            "anti_patterns": list(self.anti_patterns),
        }


@dataclass(frozen=True, slots=True)
class SkillDescriptor:
    """Supply-chain-aware skill record indexed by the external BM25 router."""

    name: str
    description: str
    content: str
    source: str = "local"
    commit: str = "pinned"
    skill_path: str = "SKILL.md"
    modes: tuple[SurfaceMode, ...] = ("operate", "read", "market", "play")
    sha256: str = ""

    def resolved_sha256(self) -> str:
        return self.sha256 or sha256_text(self.content.strip())

    def word_count(self) -> int:
        return estimate_word_tokens(self.content)


@dataclass(frozen=True, slots=True)
class SkillSectionSlice:
    skill_name: str
    heading: str
    body: str
    estimated_tokens: int
    score: float
    content_sha256: str


@dataclass(frozen=True, slots=True)
class SkillRoutePacket:
    query: str
    surface_mode: SurfaceMode
    budget_tokens: int
    used_tokens: int
    dedup_skipped: int
    stub_skipped: int
    blocked_skills: tuple[str, ...]
    slices: tuple[SkillSectionSlice, ...]
    conflict_resolutions: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "surface_mode": self.surface_mode,
            "budget_tokens": self.budget_tokens,
            "used_tokens": self.used_tokens,
            "dedup_skipped": self.dedup_skipped,
            "stub_skipped": self.stub_skipped,
            "blocked_skills": list(self.blocked_skills),
            "conflict_resolutions": list(self.conflict_resolutions),
            "slices": [
                {
                    "skill_name": s.skill_name,
                    "heading": s.heading,
                    "body": s.body,
                    "estimated_tokens": s.estimated_tokens,
                    "score": round(s.score, 4),
                    "content_sha256": s.content_sha256,
                }
                for s in self.slices
            ],
        }


@dataclass(frozen=True, slots=True)
class StaticAuditFinding:
    rule_id: str
    severity: Severity
    category: FindingCategory
    oracle: str
    message: str
    file_path: str = ""
    line: int = 0
    evidence: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "oracle": self.oracle,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class VisualDiffResult:
    width: int
    height: int
    compared_pixels: int
    total_diff_pixels: int
    max_window_diff: int
    diff_ratio: float
    approved_baseline_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "width": self.width,
            "height": self.height,
            "compared_pixels": self.compared_pixels,
            "total_diff_pixels": self.total_diff_pixels,
            "max_window_diff": self.max_window_diff,
            "diff_ratio": round(self.diff_ratio, 6),
            "approved_baseline_sha256": self.approved_baseline_sha256,
        }


@dataclass(frozen=True, slots=True)
class VisualCritiqueFinding:
    severity: Severity
    category: FindingCategory
    summary: str
    selector_or_region: str = ""
    epistemic_tag: Literal["INFERRED", "MEASURED"] = "INFERRED"


@dataclass(frozen=True, slots=True)
class VisualCritiqueReport:
    surface_mode: SurfaceMode
    findings: tuple[VisualCritiqueFinding, ...]
    artifact_digests: tuple[str, ...] = ()
    summary_text: str = ""
    author_blinded: bool = True

    def blocking_count(self) -> int:
        return sum(1 for f in self.findings if f.severity in {"P0", "P1"})

    def as_dict(self) -> dict[str, Any]:
        return {
            "surface_mode": self.surface_mode,
            "author_blinded": self.author_blinded,
            "blocking_count": self.blocking_count(),
            "artifact_digests": list(self.artifact_digests),
            "summary_text": self.summary_text,
            "findings": [
                {
                    "severity": f.severity,
                    "category": f.category,
                    "summary": f.summary,
                    "selector_or_region": f.selector_or_region,
                    "epistemic_tag": f.epistemic_tag,
                }
                for f in self.findings
            ],
        }


@dataclass(frozen=True, slots=True)
class RefinementIteration:
    iteration: int
    accepted: bool
    reason: str
    p0_count: int
    p1_count: int
    p2_count: int
    report_digest: str


def _empty_metadata() -> dict[str, object]:
    return {}


@dataclass(frozen=True, slots=True)
class DesignAgentRunReport:
    surface_mode: SurfaceMode
    target: str
    stopped_reason: str
    iterations: tuple[RefinementIteration, ...]
    final_findings: tuple[StaticAuditFinding, ...] = ()
    metadata: Mapping[str, object] = field(default_factory=_empty_metadata)

    def passed(self) -> bool:
        return all(f.severity not in {"P0", "P1"} for f in self.final_findings) and (
            bool(self.iterations) and self.iterations[-1].accepted
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "surface_mode": self.surface_mode,
            "target": self.target,
            "passed": self.passed(),
            "stopped_reason": self.stopped_reason,
            "iterations": [
                {
                    "iteration": it.iteration,
                    "accepted": it.accepted,
                    "reason": it.reason,
                    "p0_count": it.p0_count,
                    "p1_count": it.p1_count,
                    "p2_count": it.p2_count,
                    "report_digest": it.report_digest,
                }
                for it in self.iterations
            ],
            "final_findings": [f.as_dict() for f in self.final_findings],
            "metadata": dict(self.metadata),
        }
