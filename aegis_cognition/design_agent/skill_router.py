"""External BM25 skill router, L3 progressive section slicer, and supply-chain gate.

Implements findings from our 35-repo corpus benchmark (`mac-tailscale`):
- Canonical SHA-256 deduplication removes mirror bloat (lifting Hit@3 -> 100%).
- Thin stub filtering prevents aggregator stubs from skewing BM25 length norm.
- Heading-level L3 section slicing keeps loaded prompt context <= 2,000 tokens
  (~99.90% savings over monolithic 1.95M-token canonical skill dumps).
- Fail-closed integration with `verification.skill_supply_chain_audit.check_skills`
  and `skills-lock.json` schema v2 SHA-256 pinning.
"""

from __future__ import annotations

import json
import math
import re
import tempfile
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from ..verification.skill_supply_chain_audit import check_skills
from .models import (
    SkillDescriptor,
    SkillRoutePacket,
    SkillSectionSlice,
    SurfaceMode,
    estimate_word_tokens,
    validate_surface_mode,
)

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")

# Directives that conflict with `operate`/`read` desktop restraint (Conflicts C1-C6).
_OPERATE_CONFLICT_LINE_RE = re.compile(
    r"(?:infinite\s+loop|continuous\s+animate|always\s+bounce|hover\s+scale\s+1\.1|"
    r"never\s+use\s+system-ui|ban\s+system-ui|score\s+0\s*[-\u2013]\s*10|"
    r"npx\s+skills\s+add\b|--permission-mode\s+bypassPermissions|curl\s+.*\|\s*(?:sh|bash))",
    re.IGNORECASE,
)


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def verify_skill_supply_chain(
    skill: SkillDescriptor,
    *,
    lockfile: Mapping[str, Any] | None = None,
    require_lock: bool = False,
) -> tuple[bool, str]:
    """Verify a skill via SHA-256 lockfile pinning and static supply-chain audit."""

    if not skill.name.strip() or not skill.content.strip():
        return False, "INVALID_EMPTY_SKILL"

    if lockfile is not None:
        if lockfile.get("schema_version") != 2 and lockfile.get("version") != 2:
            return False, "LOCKFILE_UNSUPPORTED_VERSION"
        skills_map = lockfile.get("skills")
        if not isinstance(skills_map, Mapping):
            return False, "LOCKFILE_MISSING_SKILLS_MAP"
        skills_map_typed = cast(Mapping[str, Any], skills_map)
        entry = skills_map_typed.get(skill.name)
        if entry is None:
            if require_lock:
                return False, f"LOCKFILE_MISSING_ENTRY:{skill.name}"
        elif isinstance(entry, Mapping):
            entry_map = cast(Mapping[str, Any], entry)
            expected = str(entry_map.get("computedHash") or entry_map.get("computed_hash") or "").strip().lower()
            actual = skill.resolved_sha256().lower()
            if not expected or expected != actual:
                return False, f"LOCKFILE_SHA256_MISMATCH:{skill.name}"
        else:
            return False, f"LOCKFILE_MALFORMED_ENTRY:{skill.name}"
    elif require_lock:
        return False, "LOCKFILE_REQUIRED"

    # Run AEGIS static supply-chain auditor on an isolated clean temp directory.
    # Resolve the temp dir so OS firmware symlinks (e.g. macOS `/var` -> `/private/var`)
    # do not trip the discovery-root symlink-chain check.
    with tempfile.TemporaryDirectory(prefix="aegis_skill_audit_") as tmp_dir:
        resolved_dir = Path(tmp_dir).resolve()
        tmp_path = resolved_dir / "SKILL.md"
        tmp_path.write_text(skill.content, encoding="utf-8")
        report = check_skills([tmp_path], allowed_discovery_roots=[resolved_dir], fail_on_review=False)
        if report.verdict == "BLOCK" or report.verdict == "INCOMPLETE":
            reasons = ",".join(f.rule_id for f in report.findings[:4]) or ",".join(report.errors[:2])
            return False, f"SUPPLY_CHAIN_{report.verdict}:{reasons or 'blocked'}"
    return True, "PASS"


def _strip_conflicting_directives(body: str, mode: SurfaceMode) -> tuple[str, list[str]]:
    resolutions: list[str] = []
    if mode in {"operate", "read"}:
        kept_lines: list[str] = []
        for line in body.splitlines():
            if _OPERATE_CONFLICT_LINE_RE.search(line):
                resolutions.append(f"filtered_for_{mode}: {line.strip()[:80]}")
                continue
            kept_lines.append(line)
        return "\n".join(kept_lines).strip(), resolutions
    return body.strip(), resolutions


def slice_markdown_sections(
    content: str,
    query: str,
    *,
    skill_name: str,
    content_sha256: str,
    max_tokens: int,
    surface_mode: SurfaceMode = "operate",
) -> tuple[list[SkillSectionSlice], list[str]]:
    """Split Markdown by H1-H3 headings and pack highest-scoring sections within `max_tokens`."""

    if max_tokens <= 0 or not content.strip():
        return [], []

    sections: list[tuple[str, str]] = []
    cur_heading = "Overview"
    cur_lines: list[str] = []
    for line in content.splitlines():
        m = _HEADING_RE.match(line)
        if m:
            body_text = "\n".join(cur_lines).strip()
            if body_text:
                sections.append((cur_heading, body_text))
            cur_heading = m.group(2).strip()
            cur_lines = []
        else:
            cur_lines.append(line)
    trailing = "\n".join(cur_lines).strip()
    if trailing:
        sections.append((cur_heading, trailing))

    if not sections:
        sections = [("Overview", content.strip())]

    query_terms = set(_tokenize(query))
    resolutions: list[str] = []
    scored: list[tuple[int, float, str, str, int]] = []
    for idx, (heading, raw_body) in enumerate(sections):
        filtered_body, res = _strip_conflicting_directives(raw_body, surface_mode)
        resolutions.extend(res)
        if not filtered_body:
            continue
        sec_terms = _tokenize(f"{heading} {filtered_body}")
        overlap = sum(1 for t in sec_terms if t in query_terms)
        heading_bonus = 2.0 * sum(1 for t in _tokenize(heading) if t in query_terms)
        score = float(overlap) + heading_bonus + (0.5 if idx == 0 else 0.0)
        toks = max(1, estimate_word_tokens(heading) + estimate_word_tokens(filtered_body))
        scored.append((idx, score, heading, filtered_body, toks))

    scored.sort(key=lambda item: (-item[1], item[0]))

    chosen: list[SkillSectionSlice] = []
    used = 0
    for _, score, heading, body, toks in scored:
        if used + toks <= max_tokens:
            used += toks
            chosen.append(
                SkillSectionSlice(
                    skill_name=skill_name,
                    heading=heading,
                    body=body,
                    estimated_tokens=toks,
                    score=score,
                    content_sha256=content_sha256,
                )
            )
        elif not chosen:
            h_toks = estimate_word_tokens(heading)
            allow = max(1, max_tokens - h_toks)
            clamped_words = body.split()[:allow]
            clamped_body = " ".join(clamped_words)
            chosen.append(
                SkillSectionSlice(
                    skill_name=skill_name,
                    heading=heading,
                    body=clamped_body,
                    estimated_tokens=min(max_tokens, h_toks + len(clamped_words)),
                    score=score,
                    content_sha256=content_sha256,
                )
            )
            break
    return chosen, list(dict.fromkeys(resolutions))


class ProgressiveSkillRouter:
    """External Okapi BM25 router with deduplication, stub filtering, and mode conflict guards."""

    def __init__(
        self,
        *,
        min_words: int = 20,
        lockfile: Mapping[str, Any] | None = None,
        require_lock: bool = False,
    ) -> None:
        if min_words < 0:
            raise ValueError("min_words must be non-negative")
        self._min_words = min_words
        self._lockfile = lockfile
        self._require_lock = require_lock
        self._seen_hashes: set[str] = set()
        self._docs: list[tuple[SkillDescriptor, list[str], str]] = []
        self._df: Counter[str] = Counter()
        self._avg_dl = 0.0
        self.dedup_skipped = 0
        self.stub_skipped = 0
        self.blocked_skills: list[str] = []

    @property
    def indexed_count(self) -> int:
        return len(self._docs)

    def register(self, skill: SkillDescriptor) -> bool:
        """Index one skill after supply-chain gate, stub filter, and SHA-256 deduplication."""

        ok, reason = verify_skill_supply_chain(skill, lockfile=self._lockfile, require_lock=self._require_lock)
        if not ok:
            self.blocked_skills.append(f"{skill.name}:{reason}")
            return False

        if skill.word_count() < self._min_words:
            self.stub_skipped += 1
            return False

        digest = skill.resolved_sha256()
        if digest in self._seen_hashes:
            self.dedup_skipped += 1
            return False
        self._seen_hashes.add(digest)

        terms = _tokenize(f"{skill.name} {skill.description} {skill.content}")
        if not terms:
            return False
        self._docs.append((skill, terms, digest))
        for term in set(terms):
            self._df[term] += 1
        self._avg_dl = sum(len(d[1]) for d in self._docs) / len(self._docs)
        return True

    def register_directory(self, root: Path, *, pattern: str = "SKILL.md") -> int:
        """Discover and safely register skills under a trusted local directory."""

        added = 0
        if not root.exists():
            return 0
        for path in sorted(root.rglob(pattern)):
            if path.is_symlink():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            name = path.parent.name if path.parent != root else path.stem
            desc = ""
            for line in text.splitlines():
                if line.lower().startswith("description:"):
                    desc = line.split(":", 1)[1].strip().strip("\"'")
                    break
            skill = SkillDescriptor(
                name=name,
                description=desc or f"Skill from {path.name}",
                content=text,
                source=str(root.name),
                skill_path=str(path.relative_to(root)).replace("\\", "/"),
            )
            if self.register(skill):
                added += 1
        return added

    def route(
        self,
        query: str,
        *,
        surface_mode: SurfaceMode = "operate",
        top_k: int = 3,
        budget_tokens: int = 2_000,
    ) -> SkillRoutePacket:
        """Route external skills via Okapi BM25 and progressively slice matched sections."""

        mode = validate_surface_mode(surface_mode)
        if budget_tokens < 1:
            raise ValueError("budget_tokens must be >= 1")
        q_terms = _tokenize(query)
        if not q_terms or not self._docs or top_k <= 0:
            return SkillRoutePacket(
                query=query,
                surface_mode=mode,
                budget_tokens=budget_tokens,
                used_tokens=0,
                dedup_skipped=self.dedup_skipped,
                stub_skipped=self.stub_skipped,
                blocked_skills=tuple(self.blocked_skills),
                slices=(),
            )

        n = float(len(self._docs))
        avg_dl = max(1.0, self._avg_dl)
        k1, b = 1.2, 0.75

        ranked: list[tuple[float, SkillDescriptor, str]] = []
        for skill, doc_terms, digest in self._docs:
            if mode not in skill.modes:
                continue
            tf_counts = Counter(doc_terms)
            dl = max(1.0, float(len(doc_terms)))
            score = 0.0
            for qt in q_terms:
                tf = float(tf_counts.get(qt, 0))
                if tf <= 0.0:
                    continue
                df = float(self._df.get(qt, 0))
                idf = math.log((n - df + 0.5) / (df + 0.5) + 1.0)
                score += idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl))))
            if score > 0.0:
                ranked.append((score, skill, digest))

        ranked.sort(key=lambda item: (-item[0], item[1].name))
        top_matches = ranked[:top_k]

        all_slices: list[SkillSectionSlice] = []
        resolutions: list[str] = []
        remaining = budget_tokens
        for idx, (bm25_score, skill, digest) in enumerate(top_matches):
            if remaining <= 0:
                break
            per_skill_cap = (
                remaining if idx == len(top_matches) - 1 else max(256, remaining // (len(top_matches) - idx))
            )
            slices, res = slice_markdown_sections(
                skill.content,
                query,
                skill_name=skill.name,
                content_sha256=digest,
                max_tokens=min(remaining, per_skill_cap),
                surface_mode=mode,
            )
            resolutions.extend(res)
            for s in slices:
                if s.estimated_tokens <= remaining:
                    all_slices.append(
                        SkillSectionSlice(
                            skill_name=s.skill_name,
                            heading=s.heading,
                            body=s.body,
                            estimated_tokens=s.estimated_tokens,
                            score=bm25_score + s.score,
                            content_sha256=s.content_sha256,
                        )
                    )
                    remaining -= s.estimated_tokens

        used = budget_tokens - remaining
        return SkillRoutePacket(
            query=query,
            surface_mode=mode,
            budget_tokens=budget_tokens,
            used_tokens=used,
            dedup_skipped=self.dedup_skipped,
            stub_skipped=self.stub_skipped,
            blocked_skills=tuple(self.blocked_skills),
            slices=tuple(all_slices),
            conflict_resolutions=tuple(dict.fromkeys(resolutions)),
        )


def load_lockfile(path: Path) -> Mapping[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("skills-lock.json must be a JSON object")
    return cast(Mapping[str, Any], raw)
