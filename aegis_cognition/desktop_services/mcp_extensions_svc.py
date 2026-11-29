"""MCP hub, extension packs, BM25+Snowball tool discovery, and unified session contract module."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Iterable, Mapping
from typing import Any

from ..extensions import ToolSpec
from ..mcp_server import AegisMcpServer, _tokenize_bm25


class McpExtensionsServiceModule:
    """Async-capable facade over extensions, skills, MCP servers, BM25 discovery, and unified session contracts."""

    def __init__(self, host: Any) -> None:
        self._host = host
        self._embedded_hub: AegisMcpServer | None = None

    def rank_tools_bm25(self, query: str, specs: Iterable[ToolSpec], *, limit: int = 16) -> tuple[ToolSpec, ...]:
        """Rank provider ToolSpecs using stateless BM25 + Snowball stemming."""

        candidates = list(specs)
        if not candidates:
            return ()
        q_tokens = _tokenize_bm25(query)
        if not q_tokens:
            return tuple(candidates[:limit])
        docs = [
            [
                *_tokenize_bm25(spec.name),
                *_tokenize_bm25(spec.name),
                *_tokenize_bm25(spec.description),
            ]
            for spec in candidates
        ]
        n_docs = len(docs)
        avgdl = sum(len(doc) for doc in docs) / max(1, n_docs)
        df: dict[str, int] = {}
        for doc in docs:
            for stem in set(doc):
                df[stem] = df.get(stem, 0) + 1
        k1 = 1.5
        b = 0.75
        q_lower = query.casefold().strip()
        scored: list[tuple[float, int, str, ToolSpec]] = []
        for spec, doc in zip(candidates, docs, strict=True):
            dl = max(1, len(doc))
            tf_counts: dict[str, int] = {}
            for stem in doc:
                tf_counts[stem] = tf_counts.get(stem, 0) + 1
            score = 0.0
            for q_stem in q_tokens:
                tf = tf_counts.get(q_stem, 0)
                if tf == 0:
                    continue
                doc_freq = df.get(q_stem, 0)
                idf = math.log(1.0 + (n_docs - doc_freq + 0.5) / (doc_freq + 0.5))
                denom = tf + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
                score += idf * ((tf * (k1 + 1.0)) / denom)
            exact_bonus = 1 if q_lower and q_lower in f"{spec.name} {spec.description}".casefold() else 0
            if score > 0.0 or exact_bonus:
                scored.append((score + exact_bonus * 2.0, exact_bonus, spec.name, spec))
        scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
        return tuple(item[3] for item in scored[:limit])

    def mcp_hub(self) -> AegisMcpServer:
        if self._embedded_hub is None:
            workspace_root = getattr(self._host, "_opened_root", None)
            swarm_svc = getattr(self._host, "swarm_svc", None)
            self._embedded_hub = AegisMcpServer(
                workspace_root=workspace_root,
                task_board=swarm_svc.task_board if swarm_svc is not None else None,
                catalog_mode="hot-cold",
            )
        return self._embedded_hub

    def session_contract_snapshot(self) -> dict[str, Any]:
        """Unified CLI / Desktop / MCP session contract summary."""

        budgets = self._host.session_budgets
        opened = getattr(self._host, "_opened_root", None)
        return {
            "schema": "aegis-unified-session-contract-v1",
            "profile_id": self._host.profile_id,
            "trust_level": self._host.trust_level,
            "trust_policy_hash": self._host.trust_policy_hash,
            "workspace_root": str(opened) if opened is not None else None,
            "catalog_mode": "hot-cold",
            "budgets": budgets.as_dict(),
            "event_seq": self._host.event_hub.latest_seq,
        }

    def discover_extensions(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._discover_extensions(payload)

    def import_skill(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._import_skill(payload)

    def import_extension_pack(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._import_extension_pack(payload)

    def load_skill(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._load_skill(payload)

    def preview_mcp(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._preview_mcp(payload)

    def search_mcp_registry(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._search_mcp_registry(payload)

    def add_mcp_metadata(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._add_mcp_metadata(payload)

    def get_capability_state(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._get_capability_state(payload)

    def set_capability_state(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._set_capability_state(payload)

    def test_mcp(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._test_mcp(payload)

    def activate_mcp(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._activate_mcp(payload)

    def deactivate_mcp(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._deactivate_mcp(payload)

    def list_mcp_prompts(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._list_mcp_prompts(payload)

    def get_mcp_prompt(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._get_mcp_prompt(payload)

    def list_mcp_skills(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._list_mcp_skills(payload)

    def set_mcp_skill_state(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._set_mcp_skill_state(payload)

    async def aactivate_mcp(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.activate_mcp, payload)


__all__ = ["McpExtensionsServiceModule"]
