"""Manifest-driven 9-ecosystem L2/L3 adapter registry.

Every registered ecosystem adapter parses structured outputs fail-closed and
plans bounded verification commands directly from project manifests without
hardcoded repository paths.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ._common import ManifestDrivenAdapter, safe_walk_files
from .cpp import CppAdapter
from .dotnet import DotnetAdapter
from .generic import AdapterCapabilities, GenericBoundedAdapter
from .go import GoAdapter
from .jvm import JvmAdapter
from .node import NodeAdapter
from .python import PythonAdapter
from .ruby_php import PhpAdapter, RubyAdapter
from .rust import RustAdapter
from .swift_dart import DartAdapter, SwiftAdapter


@dataclass(frozen=True)
class AdapterDescriptor:
    name: str
    languages: tuple[str, ...]
    frameworks: tuple[str, ...]
    level: str
    status: str


def _make_adapters() -> dict[str, GenericBoundedAdapter]:
    ecosystem_adapters: tuple[ManifestDrivenAdapter, ...] = (
        PythonAdapter(),
        RustAdapter(),
        NodeAdapter(),
        GoAdapter(),
        DotnetAdapter(),
        JvmAdapter(),
        CppAdapter(),
        RubyAdapter(),
        PhpAdapter(),
        SwiftAdapter(),
        DartAdapter(),
    )
    adapters: dict[str, GenericBoundedAdapter] = {adapter.name: adapter for adapter in ecosystem_adapters}
    adapters["custom"] = GenericBoundedAdapter()
    return adapters


def _build_descriptors(adapters: dict[str, GenericBoundedAdapter]) -> tuple[AdapterDescriptor, ...]:
    descriptors: list[AdapterDescriptor] = []
    for name, adapter in adapters.items():
        if isinstance(adapter, ManifestDrivenAdapter):
            descriptors.append(
                AdapterDescriptor(
                    name=name,
                    languages=adapter.languages,
                    frameworks=adapter.frameworks,
                    level=adapter.adapter_level,
                    status=adapter.adapter_status,
                )
            )
        else:
            descriptors.append(AdapterDescriptor("custom", (), (), "L1", "BOUNDED_COMMAND_ONLY"))
    return tuple(descriptors)


_DEFAULT_ADAPTERS = _make_adapters()
_DESCRIPTORS = _build_descriptors(_DEFAULT_ADAPTERS)


_IMPLEMENTED_CONFORMANCE_LEVELS: dict[str, tuple[str, str]] = {
    "python-pytest": ("L1", "BOUNDED_COMMAND_WITH_STRUCTURED_COUNTS"),
    "rust-cargo": ("L1", "BOUNDED_COMMAND_WITH_STRUCTURED_COUNTS"),
    "custom": ("L1", "BOUNDED_COMMAND_ONLY"),
}


class AdapterRegistry:
    """Select L2/L3 manifest-driven adapters without executing subprocesses."""

    def __init__(self) -> None:
        self._adapters: dict[str, GenericBoundedAdapter] = _make_adapters()
        self._descriptors: tuple[AdapterDescriptor, ...] = _build_descriptors(self._adapters)

    def descriptors(self) -> tuple[AdapterDescriptor, ...]:
        return self._descriptors

    def implemented_descriptor(self, name: str) -> AdapterDescriptor:
        """Return the descriptor synchronized with implemented L1 vertical-slice evidence."""

        for descriptor in self._descriptors:
            if descriptor.name == name:
                override = _IMPLEMENTED_CONFORMANCE_LEVELS.get(name)
                if override is None:
                    return descriptor
                return AdapterDescriptor(
                    name=descriptor.name,
                    languages=descriptor.languages,
                    frameworks=descriptor.frameworks,
                    level=override[0],
                    status=override[1],
                )
        raise KeyError("adapter is not registered")

    def detect(self, *, languages: tuple[str, ...], frameworks: tuple[str, ...]) -> tuple[AdapterDescriptor, ...]:
        language_set = set(languages)
        framework_set = set(frameworks)
        matches = tuple(
            descriptor
            for descriptor in self._descriptors
            if descriptor.name != "custom"
            and language_set.intersection(descriptor.languages)
            and (not descriptor.frameworks or not framework_set or framework_set.intersection(descriptor.frameworks))
        )
        return matches or (next(descriptor for descriptor in self._descriptors if descriptor.name == "custom"),)

    def detect_for_root(self, root: Path) -> tuple[AdapterDescriptor, ...]:
        files = safe_walk_files(root)
        matches = tuple(
            descriptor
            for descriptor in self._descriptors
            if descriptor.name != "custom" and self._adapters[descriptor.name].detect(files)
        )
        return matches or (next(descriptor for descriptor in self._descriptors if descriptor.name == "custom"),)

    def adapter(self, descriptor: AdapterDescriptor) -> GenericBoundedAdapter:
        if descriptor.name not in self._adapters:
            raise KeyError("adapter is not registered")
        return self._adapters[descriptor.name]

    def adapter_for_name(self, name: str) -> GenericBoundedAdapter:
        if name not in self._adapters:
            raise KeyError(f"adapter `{name}` is not registered")
        return self._adapters[name]

    def capabilities(self, descriptor: AdapterDescriptor) -> AdapterCapabilities:
        base = self.adapter(descriptor).capabilities()
        return AdapterCapabilities(
            adapter=descriptor.name,
            level=descriptor.level,
            structured_discovery=base.structured_discovery and descriptor.level in {"L2", "L3"},
            structured_results=base.structured_results,
            impact_aware_planning=descriptor.level == "L3",
            quality_assessment=descriptor.level == "L3",
        )

    def capability_report(self) -> dict[str, dict[str, object]]:
        """Unified L0-L3 adapter capability summary shared across CLI, Desktop, and agents."""
        report: dict[str, dict[str, object]] = {}
        for descriptor in self._descriptors:
            caps = self.capabilities(descriptor)
            report[descriptor.name] = {
                "adapter": caps.adapter,
                "level": caps.level,
                "status": descriptor.status,
                "languages": list(descriptor.languages),
                "frameworks": list(descriptor.frameworks),
                "structured_discovery": caps.structured_discovery,
                "structured_results": caps.structured_results,
                "impact_aware_planning": caps.impact_aware_planning,
                "quality_assessment": caps.quality_assessment,
            }
        return report


__all__ = ["AdapterDescriptor", "AdapterRegistry"]
