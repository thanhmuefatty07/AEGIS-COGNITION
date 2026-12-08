"""Bounded A2UI v1.0 declarative surface validator (`google/A2UI` Apache-2.0 contract).

Enforces host-pinned static catalog allowlists, CWE-400 bounds (`MAX_GLOBAL_DEPTH=16`,
`MAX_COMPONENTS=256`, `MAX_EXPRESSION_TEMPLATE_LENGTH=10_000`), required
`AccessibilityAttributes` on interactive controls, and script/HTML URI blocking.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, cast

MAX_A2UI_GLOBAL_DEPTH = 16
MAX_A2UI_COMPONENTS = 256
MAX_A2UI_EXPRESSION_TEMPLATE_LENGTH = 10_000
MAX_A2UI_PAYLOAD_BYTES = 262_144

DEFAULT_A2UI_CATALOG_ID = "aegis-workbench-v1"
DEFAULT_ALLOWED_COMPONENTS: frozenset[str] = frozenset(
    {
        "Alert",
        "Badge",
        "Button",
        "Card",
        "Checkbox",
        "Input",
        "List",
        "Metric",
        "Modal",
        "Select",
        "Stack",
        "Table",
        "Tabs",
        "Text",
    }
)
_INTERACTIVE_KINDS: frozenset[str] = frozenset({"Button", "Checkbox", "Input", "Modal", "Select", "Tabs"})


class A2uiValidationError(ValueError):
    """Raised when an A2UI surface proposal violates catalog, a11y, or CWE-400 bounds."""


def _validate_value(val: Any, depth: int) -> None:
    if depth > MAX_A2UI_GLOBAL_DEPTH:
        raise A2uiValidationError(f"A2UI props exceeded MAX_GLOBAL_DEPTH ({MAX_A2UI_GLOBAL_DEPTH})")
    if isinstance(val, str):
        if len(val) > MAX_A2UI_EXPRESSION_TEMPLATE_LENGTH:
            raise A2uiValidationError(
                f"A2UI string exceeds MAX_EXPRESSION_TEMPLATE_LENGTH ({MAX_A2UI_EXPRESSION_TEMPLATE_LENGTH})"
            )
        lower = val.lstrip().lower()
        if lower.startswith(("javascript:", "vbscript:", "data:text/html")):
            raise A2uiValidationError("A2UI props rejected unsafe script/data URI")
        return
    if isinstance(val, list):
        items = cast(list[Any], val)
        for item in items:
            _validate_value(item, depth + 1)
        return
    if isinstance(val, Mapping):
        mapping_val = cast(Mapping[Any, Any], val)
        for k, v in mapping_val.items():
            if not isinstance(k, str):
                raise A2uiValidationError("A2UI prop keys must be strings")
            if k.lower() in {"dangerouslysetinnerhtml", "innerhtml"}:
                raise A2uiValidationError("A2UI props rejected raw HTML injection key")
            _validate_value(v, depth + 1)


def validate_a2ui_envelope(
    envelope: Mapping[str, Any],
    *,
    allowed_catalogs: frozenset[str] = frozenset({DEFAULT_A2UI_CATALOG_ID}),
    allowed_components: frozenset[str] = DEFAULT_ALLOWED_COMPONENTS,
) -> int:
    """Validate an A2UI v1.0 declarative JSON envelope fail-closed, returning node count."""

    try:
        encoded = json.dumps(envelope, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise A2uiValidationError(f"A2UI envelope is not valid JSON: {exc}") from exc
    if len(encoded) > MAX_A2UI_PAYLOAD_BYTES:
        raise A2uiValidationError(f"A2UI payload exceeds MAX_PAYLOAD_BYTES ({MAX_A2UI_PAYLOAD_BYTES})")

    if envelope.get("schema_version") != "a2ui-v1.0":
        raise A2uiValidationError(f"unsupported A2UI schema_version {envelope.get('schema_version')!r}")
    catalog_id = envelope.get("catalog_id")
    if not isinstance(catalog_id, str) or catalog_id not in allowed_catalogs:
        raise A2uiValidationError(f"untrusted A2UI catalog_id {catalog_id!r}")
    surface_id = envelope.get("surface_id")
    if not isinstance(surface_id, str) or not surface_id.strip() or len(surface_id) > 128:
        raise A2uiValidationError("invalid A2UI surface_id")

    root = envelope.get("root")
    if not isinstance(root, Mapping):
        raise A2uiValidationError("A2UI envelope requires root component mapping")

    seen_ids: set[str] = set()
    count = 0

    def _walk(node: Mapping[str, Any], depth: int) -> None:
        nonlocal count
        if depth > MAX_A2UI_GLOBAL_DEPTH:
            raise A2uiValidationError(f"A2UI tree depth exceeded MAX_GLOBAL_DEPTH ({MAX_A2UI_GLOBAL_DEPTH})")
        count += 1
        if count > MAX_A2UI_COMPONENTS:
            raise A2uiValidationError(f"A2UI component count exceeded MAX_COMPONENTS ({MAX_A2UI_COMPONENTS})")

        comp_id = node.get("id")
        if not isinstance(comp_id, str) or not comp_id.strip() or comp_id in seen_ids:
            raise A2uiValidationError(f"duplicate or empty A2UI component id {comp_id!r}")
        seen_ids.add(comp_id)

        kind = node.get("kind")
        if not isinstance(kind, str) or kind not in allowed_components:
            raise A2uiValidationError(f"disallowed A2UI component kind {kind!r}")

        if kind in _INTERACTIVE_KINDS:
            a11y = node.get("accessibility")
            label = cast(Mapping[str, Any], a11y).get("label") if isinstance(a11y, Mapping) else None
            if not isinstance(label, str) or not label.strip():
                raise A2uiValidationError(
                    f"interactive A2UI component {comp_id!r} ({kind}) missing accessibility.label"
                )

        props = node.get("props")
        if props is not None:
            _validate_value(props, depth + 1)

        raw_children = node.get("children")
        if raw_children is None:
            children_list: list[Any] = []
        elif isinstance(raw_children, list):
            children_list = cast(list[Any], raw_children)
        else:
            raise A2uiValidationError("A2UI component children must be a list")
        for child in children_list:
            if not isinstance(child, Mapping):
                raise A2uiValidationError("A2UI child must be a mapping")
            _walk(cast(Mapping[str, Any], child), depth + 1)

    _walk(cast(Mapping[str, Any], root), 1)
    return count
