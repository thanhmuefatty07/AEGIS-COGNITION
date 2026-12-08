"""Persistent `DESIGN.md` design memory, W3C DTCG token mapping, and CSS integrity auditor.

Synthesizes patterns from:
- `penpot/penpot` W3C DTCG token model (`$value`, `$type`, `$description`)
- `ant-design` `@google/design.md` semantic validation
- `desktop/AGENTS.md` + baseline desktop audit findings (undefined vars, dark luminance
  inversion `--text-faint` > `--text-muted`, `#root { zoom }` portal misalignment,
  light-theme parity leaks, and z-index layering collisions).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from .models import DesignSystemSpec, DesignToken, StaticAuditFinding, validate_surface_mode

_CSS_DECL_RE = re.compile(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;{}]+);")
_CSS_VAR_USE_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9_-]+)")
_HEX_RE = re.compile(r"^#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})$")
_Z_INDEX_RE = re.compile(r"([^{};]+)\{[^{}]*?z-index\s*:\s*([0-9]+)\s*;[^{}]*?\}", re.DOTALL)
_ZOOM_RE = re.compile(r"zoom\s*:\s*(?:var\(|[0-9])", re.IGNORECASE)
_IMPORTANT_RE = re.compile(r"!important\b")


def hex_to_relative_luminance(hex_color: str) -> float | None:
    """Compute WCAG 2.x relative luminance in `[0.0, 1.0]` for `#rgb` or `#rrggbb`."""

    m = _HEX_RE.match(hex_color.strip())
    if not m:
        return None
    raw = m.group(1)
    if len(raw) == 3:
        raw = "".join(ch * 2 for ch in raw)
    r, g, b = (int(raw[0:2], 16) / 255.0, int(raw[2:4], 16) / 255.0, int(raw[4:6], 16) / 255.0)

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float | None:
    l1 = hex_to_relative_luminance(fg_hex)
    l2 = hex_to_relative_luminance(bg_hex)
    if l1 is None or l2 is None:
        return None
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def export_dtcg_json(spec: DesignSystemSpec) -> dict[str, Any]:
    """Export semantic tokens in W3C Design Tokens Community Group (DTCG) format."""

    spec.validate()
    tree: dict[str, Any] = {
        "$schema": "https://tr.designtokens.org/format/",
        "$metadata": {"name": spec.name, "surface_mode": spec.surface_mode},
        "shared": {},
        "dark": {},
        "light": {},
    }
    for tok in spec.tokens:
        clean = tok.css_var_name().lstrip("-")
        tree[tok.theme][clean] = tok.as_dtcg()
    return tree


def emit_css_tokens(spec: DesignSystemSpec) -> str:
    """Emit `@layer tokens` CSS variables matching `DESIGN.md`."""

    spec.validate()
    shared = [t for t in spec.tokens if t.theme == "shared"]
    dark = [t for t in spec.tokens if t.theme == "dark"]
    light = [t for t in spec.tokens if t.theme == "light"]

    parts = ["@layer tokens {", "  :root {"]
    for t in shared + dark:
        parts.append(f"    {t.css_var_name()}: {t.value};")
    parts.append("  }")
    if dark:
        parts.append('  :root[data-theme="dark"] {')
        for t in dark:
            parts.append(f"    {t.css_var_name()}: {t.value};")
        parts.append("  }")
    if light:
        parts.append('  :root[data-theme="light"] {')
        for t in light:
            parts.append(f"    {t.css_var_name()}: {t.value};")
        parts.append("  }")
    parts.append("}")
    return "\n".join(parts) + "\n"


def parse_design_md(text: str) -> DesignSystemSpec:
    """Parse structured `DESIGN.md` markdown (token table + mode metadata)."""

    name = "AEGIS Design System"
    mode: str = "operate"
    tokens: list[DesignToken] = []
    rules: list[str] = []
    anti_patterns: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# ") and name == "AEGIS Design System":
            name = stripped[2:].strip()
        elif stripped.lower().startswith("- **surface mode:**") or stripped.lower().startswith("surface_mode:"):
            candidate = stripped.split(":", 1)[1].strip(" `*").split()[0].lower()
            mode = validate_surface_mode(candidate)
        elif stripped.startswith("| `--") or stripped.startswith("| `--"):
            cols = [c.strip().strip("`") for c in stripped.strip("|").split("|")]
            if len(cols) >= 3 and cols[0].startswith("--"):
                tok_name = cols[0]
                tok_val = cols[1]
                tok_type = cols[2] if len(cols) >= 3 else "color"
                tok_theme = cols[3].lower() if len(cols) >= 4 and cols[3].lower() in {"dark", "light", "shared"} else "shared"
                tok_desc = cols[4] if len(cols) >= 5 else ""
                if tok_val and not tok_val.startswith("---"):
                    tokens.append(
                        DesignToken(
                            name=tok_name,
                            value=tok_val,
                            token_type=tok_type,
                            theme=tok_theme,  # type: ignore[arg-type]
                            description=tok_desc,
                        )
                    )
        elif stripped.startswith("- RULE:"):
            rules.append(stripped[7:].strip())
        elif stripped.startswith("- ANTI:"):
            anti_patterns.append(stripped[7:].strip())

    # Also ingest inline CSS custom-property blocks inside fenced CSS blocks if table rows absent.
    if not tokens:
        for var_name, var_val in _CSS_DECL_RE.findall(text):
            tokens.append(DesignToken(name=var_name, value=var_val.strip()))

    spec = DesignSystemSpec(
        name=name,
        surface_mode=validate_surface_mode(mode),
        tokens=tuple(tokens),
        rules=tuple(rules),
        anti_patterns=tuple(anti_patterns),
    )
    spec.validate()
    return spec


def audit_css_tokens(
    css_sources: Mapping[str, str],
    *,
    design_spec: DesignSystemSpec | None = None,
) -> list[StaticAuditFinding]:
    """Audit CSS stylesheets for undefined vars, luminance inversions, zoom, and z-index sprawl."""

    findings: list[StaticAuditFinding] = []
    defined_vars: set[str] = set()
    theme_vars: dict[Literal["dark", "light"], dict[str, str]] = {"dark": {}, "light": {}}

    if design_spec is not None:
        for tok in design_spec.tokens:
            defined_vars.add(tok.css_var_name())
            if tok.theme in ("dark", "light"):
                theme_vars[tok.theme][tok.css_var_name()] = tok.value

    for _, content in css_sources.items():
        current_theme: Literal["dark", "light", "shared"] = "shared"
        brace_depth = 0
        theme_exit_depth = 0
        for raw_line in content.splitlines():
            if 'data-theme="light"' in raw_line:
                current_theme = "light"
                theme_exit_depth = brace_depth
            elif 'data-theme="dark"' in raw_line or ":root" in raw_line and "light" not in raw_line:
                current_theme = "dark"
                theme_exit_depth = brace_depth
            brace_depth += raw_line.count("{") - raw_line.count("}")
            if brace_depth <= theme_exit_depth and "}" in raw_line:
                current_theme = "shared"
            for var_name, var_val in _CSS_DECL_RE.findall(raw_line):
                defined_vars.add(var_name)
                if current_theme in ("dark", "light"):
                    theme_vars[current_theme][var_name] = var_val.strip()

    # 1. Check undefined `var(--*)` usages and zoom/important/z-index issues per file.
    distinct_z: dict[int, list[str]] = {}
    for file_path, content in css_sources.items():
        for lineno, raw_line in enumerate(content.splitlines(), 1):
            for used in _CSS_VAR_USE_RE.findall(raw_line):
                if used not in defined_vars:
                    findings.append(
                        StaticAuditFinding(
                            rule_id="TOK-UNDEFINED-VAR",
                            severity="P1",
                            category="token",
                            oracle="CSS var(--*) resolves to declared token",
                            message=f"Undefined CSS custom property `{used}`",
                            file_path=file_path,
                            line=lineno,
                            evidence=raw_line.strip()[:120],
                        )
                    )
            if _ZOOM_RE.search(raw_line):
                findings.append(
                    StaticAuditFinding(
                        rule_id="TOK-ZOOM-PORTAL-HAZARD",
                        severity="P1",
                        category="layout",
                        oracle="Use :root font-size rem scaling instead of CSS zoom on #root",
                        message="CSS `zoom` misaligns fixed/portaled overlays rendered on document.body",
                        file_path=file_path,
                        line=lineno,
                        evidence=raw_line.strip()[:120],
                    )
                )

        important_count = len(_IMPORTANT_RE.findall(content))
        if important_count > 10:
            findings.append(
                StaticAuditFinding(
                    rule_id="TOK-EXCESSIVE-IMPORTANT",
                    severity="P2",
                    category="token",
                    oracle="<= 10 !important declarations per stylesheet via @layer ordering",
                    message=f"Stylesheet contains {important_count} `!important` overrides",
                    file_path=file_path,
                    line=1,
                    evidence=f"count={important_count}",
                )
            )

        for sel_raw, z_val_raw in _Z_INDEX_RE.findall(content):
            z_val = int(z_val_raw)
            distinct_z.setdefault(z_val, []).append(f"{file_path}:{sel_raw.strip().splitlines()[-1][:50]}")

    if len(distinct_z) > 6:
        findings.append(
            StaticAuditFinding(
                rule_id="TOK-ZINDEX-SPRAWL",
                severity="P2",
                category="layout",
                oracle="<= 6 discrete z-index layers defined via --z-* tokens",
                message=f"Found {len(distinct_z)} disconnected numeric z-index tiers: {sorted(distinct_z.keys())}",
                evidence=json.dumps(sorted(distinct_z.keys())),
            )
        )

    # 2. Check dark/light text luminance hierarchy (`primary` > `secondary` > `muted` > `faint` in dark).
    dark = theme_vars["dark"]
    if "--text-muted" in dark and "--text-faint" in dark:
        lum_muted = hex_to_relative_luminance(dark["--text-muted"])
        lum_faint = hex_to_relative_luminance(dark["--text-faint"])
        if lum_muted is not None and lum_faint is not None and lum_faint > lum_muted:
            findings.append(
                StaticAuditFinding(
                    rule_id="TOK-DARK-LUMINANCE-INVERSION",
                    severity="P2",
                    category="token",
                    oracle="Dark theme --text-faint luminance <= --text-muted luminance",
                    message=f"Dark `--text-faint` ({dark['--text-faint']}, L={lum_faint:.3f}) is brighter than `--text-muted` ({dark['--text-muted']}, L={lum_muted:.3f})",
                    evidence=f"--text-faint={dark['--text-faint']}, --text-muted={dark['--text-muted']}",
                )
            )
    if "--text-primary" in dark and "--surface-0" in dark:
        cr = wcag_contrast_ratio(dark["--text-primary"], dark["--surface-0"])
        if cr is not None and cr < 4.5:
            findings.append(
                StaticAuditFinding(
                    rule_id="TOK-PRIMARY-CONTRAST-LOW",
                    severity="P1",
                    category="a11y",
                    oracle="WCAG 2.1 AA >= 4.5:1 primary text contrast",
                    message=f"Dark primary text contrast {cr:.2f}:1 is below 4.5:1",
                    evidence=f"fg={dark['--text-primary']} bg={dark['--surface-0']}",
                )
            )

    return findings


def validate_design_system_path(target: Path) -> list[StaticAuditFinding]:
    """Validate a `DESIGN.md` file or directory of CSS/DESIGN files."""

    target = target.resolve()
    spec: DesignSystemSpec | None = None
    css_sources: dict[str, str] = {}
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if target.name.lower().endswith(".md"):
            spec = parse_design_md(text)
            css_sources[str(target.name)] = emit_css_tokens(spec)
        else:
            css_sources[str(target.name)] = text
    elif target.is_dir():
        design_md = target / "DESIGN.md"
        if design_md.is_file():
            spec = parse_design_md(design_md.read_text(encoding="utf-8", errors="replace"))
        for css_file in sorted(target.rglob("*.css")):
            if "node_modules" in css_file.parts or "dist" in css_file.parts:
                continue
            css_sources[str(css_file.relative_to(target)).replace("\\", "/")] = css_file.read_text(
                encoding="utf-8", errors="replace"
            )
    else:
        raise FileNotFoundError(f"design target does not exist: {target}")
    return audit_css_tokens(css_sources, design_spec=spec)
