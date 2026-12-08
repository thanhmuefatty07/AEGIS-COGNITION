"""Deterministic Browser Inspection, CSPRNG ContentBoundary, @eN AXTree & OKLab Pixelmatch QA.

Extracts the strongest verified mechanisms from Group E:
- `vercel-labs/agent-browser`: CSPRNG per-session nonce content boundaries (DEFAULT ON),
  compact `@eN` interactive AXTree snapshotter (`-i -c -d`), and line-level snapshot diff.
- `ChromeDevTools/chrome-devtools-mcp`: redundant `StaticText` child pruning &
  Reference-over-Value semantic summaries.
- `browserbase/stagehand`: fail-closed snapshot generation epoch ID (`STALE_SNAPSHOT_ID_ERROR`).
- `mapbox/pixelmatch` v8: clean-room OKLab + HyAB + NxN `window_size` + `ignore_mask`
  gated strictly on an approved baseline (`desktop/AGENTS.md`).
- `dequelabs/axe-core`: violations-only projection (~470 tokens vs 2.13M raw JSON).
"""

from __future__ import annotations

import difflib
import hashlib
import math
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from .models import VisualDiffResult

_INTERACTIVE_ROLES: frozenset[str] = frozenset(
    {
        "button",
        "link",
        "textbox",
        "searchbox",
        "combobox",
        "listbox",
        "option",
        "checkbox",
        "radio",
        "switch",
        "slider",
        "tab",
        "menuitem",
        "menuitemradio",
    }
)
_STRUCTURAL_WRAPPERS: frozenset[str] = frozenset({"generic", "none", "presentation", "group"})

# Lightweight sub-500ms CDP runtime probes replacing 30-60s Lighthouse overhead inside inner loops.
CDP_PERF_PROBE_JS: str = """(() => {
  const domNodes = document.querySelectorAll('*').length;
  const imgs = Array.from(document.images);
  const brokenImages = imgs.filter(img => img.complete && img.naturalWidth === 0).length;
  const docOverflowPx = Math.max(0, document.documentElement.scrollWidth - window.innerWidth);
  const nav = performance.getEntriesByType('navigation')[0];
  return {
    domNodes,
    brokenImages,
    docOverflowPx,
    domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : 0,
    loadEventMs: nav ? Math.round(nav.loadEventEnd) : 0
  };
})()"""


class ContentBoundary:
    """Fail-closed CSPRNG nonce boundary wrapping untrusted DOM/AXTree text (default ON)."""

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled
        self.nonce = secrets.token_hex(16)

    def wrap(self, origin: str, untrusted_text: str) -> str:
        safe_origin = "".join(ch for ch in origin if ch.isprintable() and not ch.isspace())[:256] or "unknown"
        sanitized = untrusted_text.replace("AEGIS_PAGE_CONTENT", "AEGIS_PAGE_CONTENT_ESCAPED").replace(
            self.nonce, "[REDACTED_NONCE]"
        )
        if not self.enabled:
            return sanitized
        return (
            f"--- AEGIS_PAGE_CONTENT nonce={self.nonce} origin={safe_origin} ---\n"
            f"{sanitized}\n"
            f"--- END_AEGIS_PAGE_CONTENT nonce={self.nonce} ---"
        )


@dataclass(frozen=True, slots=True)
class CompactSnapshot:
    epoch: int
    origin: str
    refs: dict[str, str]
    lines: tuple[str, ...]

    def render(self) -> str:
        return "\n".join(self.lines)

    def resolve_ref(self, expected_epoch: int, ref_id: str) -> str:
        if expected_epoch != self.epoch:
            raise ValueError(f"STALE_SNAPSHOT_ID_ERROR: expected epoch {expected_epoch}, current epoch {self.epoch}")
        if ref_id not in self.refs:
            raise KeyError(f"UNKNOWN_SNAPSHOT_REF: {ref_id}")
        return self.refs[ref_id]


def format_compact_snapshot(
    ax_tree: Mapping[str, Any],
    *,
    origin: str,
    epoch: int,
    interactive_only: bool = True,
    compact: bool = True,
    max_depth: int = 12,
) -> CompactSnapshot:
    """Render compact `@eN` interactive AXTree refs, pruning wrappers & redundant StaticText."""

    lines: list[str] = []
    refs: dict[str, str] = {}
    counter = 0

    def _walk(node: Mapping[str, Any], depth: int, parent_name: str) -> None:
        nonlocal counter
        if depth > max_depth:
            return
        role = str(node.get("role") or "generic").strip().lower()
        name = str(node.get("name") or "").strip()
        value = node.get("value")
        children = node.get("children") or ()

        if role == "statictext" and parent_name and name.casefold() == parent_name.casefold():
            return

        if compact and role in _STRUCTURAL_WRAPPERS and not name:
            for child in children:
                if isinstance(child, Mapping):
                    _walk(cast(Mapping[str, Any], child), depth, parent_name)
            return

        is_inter = bool(node.get("interactive")) or role in _INTERACTIVE_ROLES
        include = is_inter if interactive_only else (is_inter or bool(name) or value is not None)
        if include:
            indent = "  " * min(depth, 8)
            clean_name = name.replace("\r", " ").replace("\n", " ")
            if is_inter:
                counter += 1
                ref_id = f"@e{counter}"
                hint = str(node.get("selector_hint") or f'{role}[name="{clean_name}"]')
                refs[ref_id] = hint
                val_part = f' value="{str(value).replace(chr(10), " ")}"' if value is not None else ""
                lines.append(f'{indent}- {role} "{clean_name}" [ref={ref_id}]{val_part}')
            else:
                lines.append(f'{indent}- {role} "{clean_name}"')

        next_parent = name or parent_name
        for child in children:
            if isinstance(child, Mapping):
                _walk(cast(Mapping[str, Any], child), depth + (1 if include else 0), next_parent)

    _walk(ax_tree, 0, "")
    return CompactSnapshot(epoch=epoch, origin=origin, refs=refs, lines=tuple(lines))


def diff_snapshot_lines(before: Sequence[str], after: Sequence[str]) -> list[str]:
    """Emit compact line delta between consecutive AXTree snapshots."""

    return [line for line in difflib.ndiff(before, after) if line.startswith(("- ", "+ "))]


def project_axe_violations(raw_axe_report: Mapping[str, Any]) -> dict[str, Any]:
    """Project massive raw axe JSON (~2.1M tokens) to concise violation records (~470 tokens)."""

    raw_violations = raw_axe_report.get("violations")
    violations: list[Any] = cast(list[Any], raw_violations) if isinstance(raw_violations, list) else []
    raw_incomplete = raw_axe_report.get("incomplete")
    incomplete_count = (
        len(cast(Sequence[Any], raw_incomplete))
        if isinstance(raw_incomplete, Sequence) and not isinstance(raw_incomplete, (str, bytes))
        else 0
    )
    projected_violations: list[dict[str, Any]] = []
    for v in violations:
        if not isinstance(v, Mapping):
            continue
        v_map = cast(Mapping[str, Any], v)
        raw_nodes = v_map.get("nodes")
        nodes: list[Any] = cast(list[Any], raw_nodes) if isinstance(raw_nodes, list) else []
        targets: list[Any] = []
        for n in nodes[:5]:
            if isinstance(n, Mapping):
                n_map = cast(Mapping[str, Any], n)
                t = n_map.get("target")
                if t:
                    targets.append(t)
        projected_violations.append(
            {
                "id": v_map.get("id"),
                "impact": v_map.get("impact"),
                "help": v_map.get("help"),
                "node_count": len(nodes),
                "sample_targets": targets,
            }
        )
    return {
        "violation_count": len(projected_violations),
        "incomplete_count": incomplete_count,
        "violations": projected_violations,
    }


def _srgb_to_linear(c: int) -> float:
    v = c / 255.0
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def _oklab_hyab_abs(r1: int, g1: int, b1: int, a1: int, r2: int, g2: int, b2: int, a2: int) -> float:
    def _oklab(r: int, g: int, b: int, a: int) -> tuple[float, float, float]:
        af = a / 255.0
        lr = _srgb_to_linear(r) * af + (1.0 - af)
        lg = _srgb_to_linear(g) * af + (1.0 - af)
        lb = _srgb_to_linear(b) * af + (1.0 - af)
        l_ = (0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb) ** (1.0 / 3.0)
        m_ = (0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb) ** (1.0 / 3.0)
        s_ = (0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb) ** (1.0 / 3.0)
        return (
            0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
            1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
            0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
        )

    l1, ca1, cb1 = _oklab(r1, g1, b1, a1)
    l2, ca2, cb2 = _oklab(r2, g2, b2, a2)
    return abs(l1 - l2) + math.hypot(ca1 - ca2, cb1 - cb2)


def pixelmatch_rgba_bytes(
    baseline_rgba: bytes,
    candidate_rgba: bytes,
    width: int,
    height: int,
    *,
    approved_baseline_sha256: str,
    threshold: float = 0.1,
    window_size: int = 16,
    ignore_mask: Sequence[int] | None = None,
) -> VisualDiffResult:
    """Perceptual OKLab+HyAB pixel diff with NxN local-defect window & approved-baseline gate."""

    if not approved_baseline_sha256 or not approved_baseline_sha256.strip():
        raise ValueError("approved_baseline_sha256 is required (no ungrounded pixel parity claims)")
    actual_sha = hashlib.sha256(baseline_rgba).hexdigest()
    if actual_sha.lower() != approved_baseline_sha256.strip().lower():
        raise ValueError("baseline RGBA digest does not match approved_baseline_sha256")
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    total_pixels = width * height
    expected_len = total_pixels * 4
    if len(baseline_rgba) != expected_len or len(candidate_rgba) != expected_len:
        raise ValueError("RGBA buffer byte length mismatch")
    if ignore_mask is not None and len(ignore_mask) != total_pixels:
        raise ValueError("ignore_mask length mismatch")

    max_delta = threshold * 0.45
    diff_grid = [0] * total_pixels
    compared = 0
    total_diff = 0

    for idx in range(total_pixels):
        if ignore_mask is not None and ignore_mask[idx]:
            continue
        compared += 1
        pos = idx * 4
        b_slice = baseline_rgba[pos : pos + 4]
        c_slice = candidate_rgba[pos : pos + 4]
        if b_slice == c_slice:
            continue
        delta = _oklab_hyab_abs(
            b_slice[0],
            b_slice[1],
            b_slice[2],
            b_slice[3],
            c_slice[0],
            c_slice[1],
            c_slice[2],
            c_slice[3],
        )
        if delta > max_delta:
            diff_grid[idx] = 1
            total_diff += 1

    max_win = 0
    if window_size > 0 and total_diff > 0:
        win = max(1, min(window_size, width, height))
        stride = width + 1
        prefix = [0] * ((width + 1) * (height + 1))
        for y in range(height):
            row_sum = 0
            row_off = y * width
            p_cur = (y + 1) * stride
            p_prev = y * stride
            for x in range(width):
                row_sum += diff_grid[row_off + x]
                prefix[p_cur + x + 1] = prefix[p_prev + x + 1] + row_sum
        for y in range(height - win + 1):
            p_bot = (y + win) * stride
            p_top = y * stride
            for x in range(width - win + 1):
                cnt = prefix[p_bot + x + win] + prefix[p_top + x] - prefix[p_bot + x] - prefix[p_top + x + win]
                if cnt > max_win:
                    max_win = cnt

    return VisualDiffResult(
        width=width,
        height=height,
        compared_pixels=compared,
        total_diff_pixels=total_diff,
        max_window_diff=max_win,
        diff_ratio=(total_diff / compared) if compared else 0.0,
        approved_baseline_sha256=actual_sha,
    )
