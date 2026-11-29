"""Memory lifecycle, file relations, and hypergraph blast-radius domain service."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any


class MemoryHypergraphServiceModule:
    """Async-capable facade over memory search/capture/lifecycle and workspace file relations."""

    def __init__(self, host: Any) -> None:
        self._host = host

    def search(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._search_memories(payload)

    def inspect(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._inspect_memory(payload)

    def capture(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._capture_memory(payload)

    def validate(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._validate_memory(payload)

    def correct(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._correct_memory(payload)

    def forget(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._forget_memory(payload)

    def restore(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._restore_memory(payload)

    def purge(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._purge_memory(payload)

    def list_file_relations(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._list_memory_file_relations(payload)

    def link_file_relation(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._link_memory_file_relation(payload)

    def unlink_file_relation(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._unlink_memory_file_relation(payload)

    async def asearch(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.search, payload)


__all__ = ["MemoryHypergraphServiceModule"]
