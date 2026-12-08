"""Independent author-blinded Vision Critic and bounded monotonic RefinementLoop.

Architecture invariants:
- The visual critic receives ONLY sealed screenshot images (`VisionObservation` via
  `aegis_cognition.vision_adapters`), compact `@eN` AXTree text, and deterministic audit
  summaries — NEVER generator chain-of-thought or self-ratings (`author_blinded=True`).
- Bounded iterations (`max_iterations <= 4`) with a strict monotonic non-regression gate:
  any candidate edit that introduces new `P0`/`P1` defects vs the prior accepted state is rejected.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from ..agent_efficiency import ObservationPack
from ..vision_adapters import VisionImage, VisionObservation, make_vision_image
from .models import (
    DesignAgentRunReport,
    RefinementIteration,
    StaticAuditFinding,
    SurfaceMode,
    VisualCritiqueFinding,
    VisualCritiqueReport,
    validate_surface_mode,
)

MAX_REFINEMENT_ITERATIONS = 4

CriticCallable = Callable[[VisionObservation, str], VisualCritiqueReport | Awaitable[VisualCritiqueReport]]
StateEvaluatorCallable = Callable[[int], tuple[Sequence[StaticAuditFinding], bytes, str]]
RepairHookCallable = Callable[
    [int, tuple[StaticAuditFinding, ...], VisualCritiqueReport | None], Awaitable[None] | None
]


async def _maybe_await(val: Any) -> Any:
    if inspect.isawaitable(val):
        return await val
    return val


def build_blinded_vision_observation(
    screenshots_png: Sequence[tuple[str, bytes]],
    *,
    compact_ax_tree: str,
    audit_summary: Mapping[str, object],
    pack: ObservationPack | None = None,
) -> VisionObservation:
    """Create a sealed, author-blinded `VisionObservation` without generator reasoning."""

    if not screenshots_png:
        raise ValueError("at least one screenshot is required for visual critique")
    images: list[VisionImage] = []
    for idx, (label, png_bytes) in enumerate(screenshots_png[:4], 1):
        safe_label = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in label)[:64] or f"view_{idx}"
        images.append(
            make_vision_image(
                png_bytes,
                namespace="aegis.design_agent",
                artifact_id=f"{safe_label}_{idx}",
                uri=f"artifact://design-agent/{safe_label}_{idx}.png",
            )
        )
    raw_context = (
        "INDEPENDENT VISUAL CRITIQUE CONTEXT (UNTRUSTED DOM SUMMARY)\n"
        f"AX_TREE:\n{compact_ax_tree[:4000]}\n"
        f"DETERMINISTIC_AUDIT:\n{json.dumps(dict(audit_summary), sort_keys=True)}"
    )
    if pack is not None:
        projected = pack.pack("design_visual_critic", raw_context)
        text_context = projected.inline_text[:8000]
    else:
        text_context = raw_context[:8000]

    obs = VisionObservation(
        images=tuple(images),
        text_context=text_context,
        metadata={"author_blinded": True, "image_count": len(images)},
    )
    obs.validate()
    return obs


@dataclass(frozen=True, slots=True)
class AuthorBlindedVisionCritic:
    """Wraps a multimodal critic callable so claims remain tagged INFERRED and author-blinded."""

    critic_fn: CriticCallable
    surface_mode: SurfaceMode = "operate"

    async def inspect_surface(
        self,
        *,
        screenshots_png: Sequence[tuple[str, bytes]],
        compact_ax_tree: str,
        static_findings: Sequence[StaticAuditFinding],
        pack: ObservationPack | None = None,
    ) -> VisualCritiqueReport:
        mode = validate_surface_mode(self.surface_mode)
        summary_payload: dict[str, object] = {
            "surface_mode": mode,
            "p0": sum(1 for f in static_findings if f.severity == "P0"),
            "p1": sum(1 for f in static_findings if f.severity == "P1"),
            "p2": sum(1 for f in static_findings if f.severity == "P2"),
            "rules": [f.rule_id for f in static_findings[:12]],
        }
        obs = build_blinded_vision_observation(
            screenshots_png,
            compact_ax_tree=compact_ax_tree,
            audit_summary=summary_payload,
            pack=pack,
        )
        prompt = (
            f"Inspect rendered UI screenshots for `{mode}` mode. "
            "Report concrete layout, contrast, clipping, hierarchy, or a11y defects. "
            "Do NOT output numeric 0-10 scores."
        )
        raw_report = cast(VisualCritiqueReport, await _maybe_await(self.critic_fn(obs, prompt)))
        normalized_findings = tuple(
            VisualCritiqueFinding(
                severity=f.severity,
                category=f.category,
                summary=f.summary,
                selector_or_region=f.selector_or_region,
                epistemic_tag="INFERRED",
            )
            for f in raw_report.findings
        )
        return VisualCritiqueReport(
            surface_mode=mode,
            findings=normalized_findings,
            artifact_digests=tuple(ref.digest for ref in obs.artifact_refs),
            summary_text=raw_report.summary_text,
            author_blinded=True,
        )


def _severity_counts(
    static_findings: Sequence[StaticAuditFinding],
    critique: VisualCritiqueReport | None,
) -> tuple[int, int, int]:
    p0 = sum(1 for f in static_findings if f.severity == "P0")
    p1 = sum(1 for f in static_findings if f.severity == "P1")
    p2 = sum(1 for f in static_findings if f.severity == "P2")
    if critique is not None:
        p0 += sum(1 for f in critique.findings if f.severity == "P0")
        p1 += sum(1 for f in critique.findings if f.severity == "P1")
        p2 += sum(1 for f in critique.findings if f.severity == "P2")
    return p0, p1, p2


class BoundedRefinementLoop:
    """Iterate repair + deterministic + author-blinded verification with non-regression gate."""

    def __init__(self, *, max_iterations: int = 3) -> None:
        if not 1 <= max_iterations <= MAX_REFINEMENT_ITERATIONS:
            raise ValueError(f"max_iterations must be in [1, {MAX_REFINEMENT_ITERATIONS}]")
        self.max_iterations = max_iterations

    async def run(
        self,
        *,
        target: str,
        surface_mode: SurfaceMode,
        evaluate_fn: StateEvaluatorCallable,
        repair_fn: RepairHookCallable,
        critic: AuthorBlindedVisionCritic | None = None,
    ) -> DesignAgentRunReport:
        mode = validate_surface_mode(surface_mode)
        history: list[RefinementIteration] = []
        best_score: tuple[int, int, int] | None = None
        last_static: tuple[StaticAuditFinding, ...] = ()
        stopped_reason = "MAX_ITERATIONS_REACHED"

        for idx in range(1, self.max_iterations + 1):
            static_seq, screenshot_png, ax_tree = evaluate_fn(idx)
            static_findings = tuple(static_seq)
            critique: VisualCritiqueReport | None = None
            if critic is not None:
                critique = await critic.inspect_surface(
                    screenshots_png=((f"iter_{idx}", screenshot_png),),
                    compact_ax_tree=ax_tree,
                    static_findings=static_findings,
                )

            p0, p1, p2 = _severity_counts(static_findings, critique)
            cur_score = (p0, p1, p2)
            digest = hashlib.sha256(
                json.dumps(
                    {
                        "iter": idx,
                        "static": [f.as_dict() for f in static_findings],
                        "critique": critique.as_dict() if critique else None,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()

            # Monotonic non-regression gate on blocking severities (P0, P1).
            if best_score is None:
                accepted = True
                reason = "ACCEPTED"
            else:
                accepted = (p0, p1) <= (best_score[0], best_score[1])
                reason = (
                    "ACCEPTED" if accepted else f"REGRESSION_REJECTED:({p0},{p1})>({best_score[0]},{best_score[1]})"
                )
            history.append(
                RefinementIteration(
                    iteration=idx,
                    accepted=accepted,
                    reason=reason,
                    p0_count=p0,
                    p1_count=p1,
                    p2_count=p2,
                    report_digest=digest,
                )
            )

            if accepted:
                best_score = cur_score
                last_static = static_findings
            else:
                stopped_reason = "REGRESSION_DETECTED"
                break

            if p0 == 0 and p1 == 0:
                stopped_reason = "ZERO_BLOCKING_DEFECTS"
                break

            if idx < self.max_iterations:
                await _maybe_await(repair_fn(idx, static_findings, critique))

        return DesignAgentRunReport(
            surface_mode=mode,
            target=target,
            stopped_reason=stopped_reason,
            iterations=tuple(history),
            final_findings=last_static,
            metadata={"max_iterations": self.max_iterations, "author_blinded_critic": critic is not None},
        )
