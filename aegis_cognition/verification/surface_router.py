"""5-tier `@surf:*` SurfaceSkillRouter with cold-skill cap=8 & subsection paging."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

MAX_COLD_SKILLS = 8
SURFACE_TIERS = (1, 2, 3, 4, 5)


@dataclass(frozen=True)
class SkillRoutingCandidate:
    name: str
    surface_tags: tuple[str, ...] = ()
    path_globs: tuple[str, ...] = ()
    ecosystems: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    subsection_heading: str | None = None
    is_cold: bool = True


@dataclass(frozen=True)
class RoutedSkillItem:
    name: str
    tier: int
    reason: str
    subsection_heading: str | None


@dataclass(frozen=True)
class SurfaceRoutingPlan:
    admitted: tuple[RoutedSkillItem, ...]
    deferred: tuple[RoutedSkillItem, ...]
    cold_cap: int = MAX_COLD_SKILLS

    def as_dict(self) -> dict[str, object]:
        return {
            "cold_cap": self.cold_cap,
            "admitted": [
                {"name": item.name, "tier": item.tier, "reason": item.reason, "subsection": item.subsection_heading}
                for item in self.admitted
            ],
            "deferred": [
                {"name": item.name, "tier": item.tier, "reason": item.reason, "subsection": item.subsection_heading}
                for item in self.deferred
            ],
        }


class SurfaceSkillRouter:
    """Route `@surf:*` skills deterministically across 5 precedence tiers capping cold skills at 8."""

    def __init__(self, *, cold_cap: int = MAX_COLD_SKILLS) -> None:
        if cold_cap < 1 or cold_cap > MAX_COLD_SKILLS:
            raise ValueError(f"cold_cap must be in [1, {MAX_COLD_SKILLS}]")
        self.cold_cap = cold_cap

    def route(
        self,
        candidates: Sequence[SkillRoutingCandidate],
        *,
        explicit_surfaces: Sequence[str] = (),
        changed_paths: Sequence[str] = (),
        ecosystems: Sequence[str] = (),
        task_keywords: Sequence[str] = (),
    ) -> SurfaceRoutingPlan:
        explicit_norm = {s.strip().casefold() for s in explicit_surfaces if s.strip()}
        changed_norm = [p.replace("\\", "/").casefold() for p in changed_paths]
        eco_norm = {e.strip().casefold() for e in ecosystems if e.strip()}
        kw_norm = {k.strip().casefold() for k in task_keywords if k.strip()}

        scored: list[tuple[int, str, RoutedSkillItem, bool]] = []
        for cand in candidates:
            surf_set = {s.strip().casefold() for s in cand.surface_tags}
            cand_ecos = {e.strip().casefold() for e in cand.ecosystems}
            cand_kws = {k.strip().casefold() for k in cand.keywords}

            tier: int
            reason: str
            if explicit_norm & surf_set:
                tier = 1
                reason = "explicit_surface_tag"
            elif any(
                glob.strip("/").casefold() in path for glob in cand.path_globs if glob.strip() for path in changed_norm
            ):
                tier = 2
                reason = "changed_path_pattern"
            elif eco_norm & cand_ecos:
                tier = 3
                reason = "ecosystem_manifest_match"
            elif kw_norm & cand_kws:
                tier = 4
                reason = "keyword_match"
            else:
                tier = 5
                reason = "default_fallback"

            scored.append(
                (
                    tier,
                    cand.name,
                    RoutedSkillItem(
                        name=cand.name,
                        tier=tier,
                        reason=reason,
                        subsection_heading=cand.subsection_heading,
                    ),
                    cand.is_cold,
                )
            )

        scored.sort(key=lambda item: (item[0], item[1]))
        admitted: list[RoutedSkillItem] = []
        deferred: list[RoutedSkillItem] = []
        cold_used = 0
        for _tier, _name, item, is_cold in scored:
            if not is_cold:
                admitted.append(item)
            elif cold_used < self.cold_cap:
                admitted.append(item)
                cold_used += 1
            else:
                deferred.append(item)
        return SurfaceRoutingPlan(
            admitted=tuple(admitted),
            deferred=tuple(deferred),
            cold_cap=self.cold_cap,
        )


__all__ = [
    "MAX_COLD_SKILLS",
    "SURFACE_TIERS",
    "RoutedSkillItem",
    "SkillRoutingCandidate",
    "SurfaceRoutingPlan",
    "SurfaceSkillRouter",
]
