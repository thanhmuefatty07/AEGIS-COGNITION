"""Workspace, project registry, source map, and safe code-read/search domain service."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from core.python.aegis.code_intelligence import (
    CodeIntelligenceError,
    SourceFileReadError,
    SourceSnapshot,
    build_repository_map,
    read_file_beneath_root,
)

SUPPORTED_SOURCE_LANGUAGES = frozenset({"python", "rust", "typescript", "javascript"})
ALLOWED_SOURCE_EXTRACTION_STATUSES = frozenset({"EXTRACTED", "LEXICAL_CANDIDATE"})


def is_readable_indexed_source(record: Any, *, path_allowed: bool) -> bool:
    """Allow extracted and lexical-candidate Python/Rust/TS/JS source files while blocking binary/secrets."""

    if not path_allowed or getattr(record, "content_hash", None) is None:
        return False
    language = str(getattr(record, "language", "")).strip().casefold()
    status = str(getattr(record, "extraction_status", "")).strip()
    if status == "EXTRACTED":
        return True
    return bool(status == "LEXICAL_CANDIDATE" and (not language or language in SUPPORTED_SOURCE_LANGUAGES))


class WorkspaceServiceModule:
    """Async-capable facade over DesktopService workspace, clone, snapshot, and code-read handlers."""

    def __init__(self, host: Any) -> None:
        self._host = host

    def open_workspace(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._open_workspace(payload)

    def switch_workspace(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._switch_workspace(payload)

    def clone_workspace(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._clone_workspace(payload)

    def workspace_snapshot(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._workspace_snapshot(payload)

    def source_snapshot(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._workspace_source_snapshot(payload)

    def file_read(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._workspace_file_read(payload)

    def changes(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._workspace_changes(payload)

    def open_external(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._workspace_open_external(payload)

    def list_projects(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._list_projects(payload)

    def remove_project(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._remove_project(payload)

    async def aopen_workspace(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.open_workspace, payload)

    async def aread_code(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self._host._read_provider_code, payload)

    async def asearch_code(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self._host._search_provider_code, payload)

    @staticmethod
    def check_source_record_readable(
        record: Any,
        *,
        path_allowed: bool,
        max_bytes: int,
        root: Path,
        source_revision: str,
    ) -> tuple[str, bytes]:
        """Validate source eligibility and return bounded canonical bytes beneath `root`."""

        if not is_readable_indexed_source(record, path_allowed=path_allowed):
            raise ValueError("source is unavailable for provider code read")
        canonical_path = str(record.relative_path)
        _resolved, raw = read_file_beneath_root(root, canonical_path, max_bytes=max_bytes)
        if hashlib.sha256(raw).hexdigest() != record.content_hash:
            raise SourceFileReadError("changed", f"source hash diverged at revision {source_revision}")
        return canonical_path, raw

    @staticmethod
    def filter_searchable_entries(
        snapshot: SourceSnapshot,
        *,
        query: str,
        token_budget: int = 4_096,
        max_files: int = 32,
        path_allowed_fn: Any,
    ) -> tuple[Any, list[Any]]:
        try:
            repository_map = build_repository_map(snapshot, query=query, token_budget=token_budget, max_files=max_files)
        except (CodeIntelligenceError, ValueError) as exc:
            raise ValueError("bounded local source map is unavailable") from exc
        eligible = [
            entry
            for entry in repository_map.entries
            if is_readable_indexed_source(entry, path_allowed=bool(path_allowed_fn(entry.relative_path)))
            and len(entry.relative_path) <= 1_024
        ]
        return repository_map, eligible


__all__ = [
    "ALLOWED_SOURCE_EXTRACTION_STATUSES",
    "SUPPORTED_SOURCE_LANGUAGES",
    "WorkspaceServiceModule",
    "is_readable_indexed_source",
]
