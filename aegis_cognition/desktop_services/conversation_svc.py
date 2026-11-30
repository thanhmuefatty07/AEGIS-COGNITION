"""Conversation turns, provider tool loops, GoalRoundDriver, ToolResultPruner, and streaming progress."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

from ..agent_efficiency import ObservationPack
from ..team_protocol import GoalRoundAnchor, GoalRoundDriver, ToolResultPruner, compact_conversation_history


class ConversationServiceModule:
    """Async-capable conversation & run orchestration module with anti-drift & context compaction."""

    def __init__(self, host: Any) -> None:
        self._host = host
        self.goal_drivers: dict[str, GoalRoundDriver] = {}
        self.pruner = ToolResultPruner(max_inline_bytes=8_192, head_bytes=3_072, tail_bytes=4_096)
        self.observation_pack = ObservationPack(threshold_bytes=4_096, full_sends=2, excerpt_bytes=1_024)

    def driver_for_conversation(self, conversation_id: str, *, objective: str = "") -> GoalRoundDriver:
        existing = self.goal_drivers.get(conversation_id)
        if existing is not None:
            if objective and objective.strip() and existing.current_anchor.objective != objective.strip():
                existing.revise_goal(objective.strip())
            return existing
        goal_text = objective.strip() or f"Desktop conversation {conversation_id}"
        created = GoalRoundDriver(f"goal:{conversation_id}", goal_text)
        self.goal_drivers[conversation_id] = created
        return created

    def advance_goal_round(self, conversation_id: str, *, objective: str = "") -> GoalRoundAnchor:
        driver = self.driver_for_conversation(conversation_id, objective=objective)
        anchor = driver.advance_round()
        self._host._emit_desktop_event(
            "turn/progress",
            {
                "phase": "goal_round_advanced",
                "goal_id": anchor.goal_id,
                "revision": anchor.revision,
                "round": anchor.round_index,
                "objective_digest": anchor.objective_digest,
            },
            conversation_id=conversation_id,
        )
        return anchor

    def compact_tool_output(self, raw_text: str) -> tuple[str, str | None]:
        """Apply UTF-8 40/60 head-tail pruning and spill full payloads to content-addressed `@art:` handle."""

        pruned = self.pruner.prune(raw_text)
        if pruned.pruned and pruned.handle:
            return pruned.compact_text, pruned.handle
        return raw_text, None

    def resolve_pruned_artifact(self, handle: str) -> str | None:
        return self.pruner.resolve(handle)

    def build_observation_pack(
        self,
        *,
        query: str,
        records: list[Mapping[str, Any]],
        max_items: int = 8,
    ) -> dict[str, Any]:
        """Compile bounded verified `ObservationPack` projection instead of raw transcript dumps."""

        projections: list[dict[str, object]] = []
        for idx, rec in enumerate(records[:max_items]):
            call_id = str(rec.get("call_id", rec.get("path", f"item:{idx}")))[:128]
            snippet = str(rec.get("summary", rec.get("content", "")))
            if not snippet.strip():
                snippet = "{}"
            proj = self.observation_pack.pack(call_id, snippet, successful_text=bool(rec.get("verified", True)))
            projections.append(proj.as_dict())
        return {
            "schema": "aegis-observation-pack-batch-v1",
            "query": query,
            "count": len(projections),
            "projections": projections,
        }

    @staticmethod
    def compact_history(
        messages: list[Mapping[str, object]], *, keep_recent: int = 8, anchor: GoalRoundAnchor | None = None
    ) -> list[dict[str, object]]:
        return [
            dict(item)
            for item in compact_conversation_history(messages, keep_recent_messages=keep_recent, goal_anchor=anchor)
        ]

    def create(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._create_conversation(payload)

    def list(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._list_conversations(payload)

    def read(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._read_conversation(payload)

    def inspect(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._inspect_conversation(payload)

    def send(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._send_message(payload)

    def start_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._start_desktop_run(payload)

    def inspect_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._inspect_desktop_run(payload)

    def cancel_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._cancel_desktop_run(payload)

    def switch_model(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._switch_model(payload)

    def resolve_approval(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._resolve_tool_approval(payload)

    def reconcile_tool_call(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._reconcile_tool_call(payload)

    async def asend(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.send, payload)

    async def astart_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.start_run, payload)


__all__ = ["ConversationServiceModule"]
