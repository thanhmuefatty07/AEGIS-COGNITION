"""Mode-aware static TSX/CSS/HTML craft-floor, accessibility, anti-slop & security auditor.

Combines rules verified across `impeccable/crates/core`, `emilkowalski/skills`,
`addyosmani/agent-skills`, `frankxai/slop-scan.mjs`, and `cloudflare/CLIENT-SIDE.md`,
with explicit `operate`/`read` vs `market`/`play` conflict resolution (C1-C6) and
AEGIS's 24-defect desktop audit patterns.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from .design_memory import audit_css_tokens, parse_design_md
from .models import DesignSystemSpec, StaticAuditFinding, SurfaceMode, validate_surface_mode

_DANGEROUS_HTML_RE = re.compile(r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|eval\s*\(|new\s+Function\s*\()")
_EXTERNAL_CDN_RE = re.compile(
    r"https?://(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|cdn\.magicui\.design)",
    re.IGNORECASE,
)
_TARGET_BLANK_RE = re.compile(r"""target\s*=\s*["']_blank["']""")
_BUTTON_LISTITEM_RE = re.compile(r"""<button\b[^>]*role\s*=\s*["']listitem["']""")
_DIV_ARIA_LABEL_RE = re.compile(r"""<div\b(?![^>]*\brole\s*=)[^>]*\baria-label\s*=""")
_INFINITE_ANIM_RE = re.compile(r"animation(?:-iteration-count)?\s*:[^;]*\binfinite\b", re.IGNORECASE)
_SLOP_COPY_RE = re.compile(
    r"\b(?:supercharge\s+your|unlock\s+the\s+power|revolutionize\s+your|seamlessly\s+orchestrate|"
    r"next-generation\s+ai-powered)\b",
    re.IGNORECASE,
)
_SLOP_PALETTE_RE = re.compile(r"(?:from-indigo-500\s+.*to-purple-600|#D97757)", re.IGNORECASE)
_SMALL_CSS_TARGET_RE = re.compile(
    r"([.#][a-zA-Z0-9_-]*(?:btn|button|tab|chip|input|close)[^{]*)\{[^}]*?\b(?:height|min-height|width|min-width)\s*:\s*([0-9]+(?:\.[0-9]+)?)px\s*;",
    re.DOTALL | re.IGNORECASE,
)
_ROLE_MENU_OR_LISTBOX_RE = re.compile(
    r"""role\s*=\s*["'](?P<role>menu|listbox)["'][^>]*>(?P<body>.*?)</div>""",
    re.DOTALL,
)


def audit_source_texts(
    sources: Mapping[str, str],
    *,
    surface_mode: SurfaceMode = "operate",
    design_spec: DesignSystemSpec | None = None,
) -> list[StaticAuditFinding]:
    """Run deterministic static audits over UI source files (`.tsx/.ts/.jsx/.js/.css/.html`)."""

    mode = validate_surface_mode(surface_mode)
    findings: list[StaticAuditFinding] = []
    css_sources: dict[str, str] = {}
    has_reduced_motion_rule = False

    for path, content in sources.items():
        lower_path = path.lower()
        if lower_path.endswith(".css"):
            css_sources[path] = content
            if "prefers-reduced-motion" in content:
                has_reduced_motion_rule = True

        lines = content.splitlines()
        for lineno, line in enumerate(lines, 1):
            if _DANGEROUS_HTML_RE.search(line) and "verification" not in lower_path:
                findings.append(
                    StaticAuditFinding(
                        rule_id="SEC-UNSAFE-HTML-EVAL",
                        severity="P0",
                        category="security",
                        oracle="Zero dangerouslySetInnerHTML, innerHTML assignments, eval, or new Function",
                        message="Unsafe HTML/script sink detected in UI code",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if _EXTERNAL_CDN_RE.search(line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="SEC-EXTERNAL-CDN-CSP",
                        severity="P1" if mode in {"operate", "read"} else "P2",
                        category="security",
                        oracle="Zero external CDN runtime assets under strict local CSP",
                        message="External CDN URL conflicts with zero-egress local desktop CSP",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if _TARGET_BLANK_RE.search(line) and "noopener" not in line:
                findings.append(
                    StaticAuditFinding(
                        rule_id="SEC-TARGET-BLANK-OPENER",
                        severity="P2",
                        category="security",
                        oracle="Every target=_blank anchor includes rel='noopener noreferrer'",
                        message="External link with target='_blank' missing noopener guard",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if _BUTTON_LISTITEM_RE.search(line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="A11Y-BUTTON-ROLE-LISTITEM",
                        severity="P1",
                        category="a11y",
                        oracle="Use <li><button> instead of overriding button semantics with role='listitem'",
                        message="<button role='listitem'> destroys interactive button role for screen readers",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if _DIV_ARIA_LABEL_RE.search(line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="A11Y-DIV-ARIA-PROHIBITED",
                        severity="P2",
                        category="a11y",
                        oracle="Generic <div> with aria-label must declare a valid landmark/group/status role",
                        message="aria-label on generic <div> without explicit ARIA role (axe aria-prohibited-attr)",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if (
                mode in {"operate", "read"}
                and _INFINITE_ANIM_RE.search(line)
                and "spin" not in line.lower()
                and "loading" not in line.lower()
                and "indicator" not in line.lower()
            ):
                findings.append(
                    StaticAuditFinding(
                        rule_id="MOTION-DECORATIVE-INFINITE-LOOP",
                        severity="P1",
                        category="motion",
                        oracle="Operate/Read surfaces prohibit non-progress infinite animations (C1 resolution)",
                        message="Infinite decorative CSS animation violates operate-mode motion restraint",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if _SLOP_COPY_RE.search(line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="SLOP-COPY-CLICHE",
                        severity="P3",
                        category="anti_slop",
                        oracle="Operator/product copy remains direct and cliché-free",
                        message="Generic AI marketing cliché copy detected",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )
            if mode in {"market", "play"} and _SLOP_PALETTE_RE.search(line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="SLOP-WAVE-PALETTE-CLICHE",
                        severity="P2",
                        category="anti_slop",
                        oracle="Creative surface avoids Wave-1 indigo/purple or Wave-2 terracotta clichés",
                        message="Overused AI palette signature detected",
                        file_path=path,
                        line=lineno,
                        evidence=line.strip()[:120],
                    )
                )

        # Multi-line ARIA child sanity (`<input` inside `role="menu"` or `role="listbox"`).
        if lower_path.endswith((".tsx", ".jsx", ".html")):
            for match in _ROLE_MENU_OR_LISTBOX_RE.finditer(content):
                body = match.group("body")
                if "<input" in body and "combobox" not in body:
                    line_no = content[: match.start()].count("\n") + 1
                    findings.append(
                        StaticAuditFinding(
                            rule_id="A11Y-ARIA-REQUIRED-CHILDREN",
                            severity="P1",
                            category="a11y",
                            oracle="WAI-ARIA menu/listbox contains only menuitem/option/group children",
                            message=f"<input> placed directly inside role='{match.group('role')}' (use Popover + Listbox/Combobox)",
                            file_path=path,
                            line=line_no,
                            evidence=body.strip()[:100],
                        )
                    )

        # CSS target size floor check (WCAG 2.2 AA SC 2.5.8 >= 24px).
        if lower_path.endswith(".css"):
            for m in _SMALL_CSS_TARGET_RE.finditer(content):
                selector = m.group(1).strip()
                if re.search(r"(?:\s+(?:i|svg|span)\b|::?(?:before|after)|\.dot\b)", selector, re.IGNORECASE):
                    continue
                px = float(m.group(2))
                if 0.0 < px < 24.0:
                    line_no = content[: m.start()].count("\n") + 1
                    findings.append(
                        StaticAuditFinding(
                            rule_id="A11Y-TARGET-UNDER-24PX",
                            severity="P1",
                            category="a11y",
                            oracle="WCAG 2.2 AA SC 2.5.8 interactive target dimension >= 24px (C5 resolution)",
                            message=f"Selector `{selector}` sets {px:g}px (< 24px WCAG 2.2 AA floor)",
                            file_path=path,
                            line=line_no,
                            evidence=m.group(0)[:120],
                        )
                    )

    if css_sources and not has_reduced_motion_rule:
        findings.append(
            StaticAuditFinding(
                rule_id="MOTION-REDUCED-MOTION-MISSING",
                severity="P1",
                category="motion",
                oracle="CSS includes @media (prefers-reduced-motion: reduce) fallback",
                message="Stylesheets lack `@media (prefers-reduced-motion: reduce)` handling",
            )
        )

    if css_sources:
        findings.extend(audit_css_tokens(css_sources, design_spec=design_spec))

    return findings


def audit_directory(
    root: Path,
    *,
    surface_mode: SurfaceMode = "operate",
    design_md_path: Path | None = None,
) -> list[StaticAuditFinding]:
    """Collect `.tsx/.ts/.jsx/.js/.css/.html` files under `root` and run `audit_source_texts`."""

    resolved_root = root.resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(f"audit target not found: {resolved_root}")

    spec: DesignSystemSpec | None = None
    candidate_design_md = design_md_path or (resolved_root / "DESIGN.md")
    if not candidate_design_md.is_file() and resolved_root.parent != resolved_root:
        alt = resolved_root.parent / "DESIGN.md"
        if alt.is_file():
            candidate_design_md = alt
    if candidate_design_md.is_file():
        spec = parse_design_md(candidate_design_md.read_text(encoding="utf-8", errors="replace"))

    exts = {".tsx", ".ts", ".jsx", ".js", ".css", ".html"}
    sources: dict[str, str] = {}
    if resolved_root.is_file():
        sources[resolved_root.name] = resolved_root.read_text(encoding="utf-8", errors="replace")
    else:
        for file_path in sorted(resolved_root.rglob("*")):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            if any(part in {"node_modules", "dist", "target", ".git", "test"} for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in exts:
                continue
            rel = str(file_path.relative_to(resolved_root)).replace("\\", "/")
            sources[rel] = file_path.read_text(encoding="utf-8", errors="replace")

    return audit_source_texts(sources, surface_mode=surface_mode, design_spec=spec)
