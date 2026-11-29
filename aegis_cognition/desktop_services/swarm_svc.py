"""Desktop Swarm, SharedTaskDeltaBoard, FastWorktree pool, and lossless child evidence module."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from ..agent_efficiency import FastWorktreeManager
from ..subagents import AgentResultPacket, HeartbeatWatchdog, Principal, SwarmBoard
from ..team_protocol import AdversarialAuditGate, SharedTaskDeltaBoard, ToolResultPruner


class SwarmServiceModule:
    """Integrates `SharedTaskDeltaBoard`, `SwarmBoard`, `FastWorktreeManager`, and `ToolResultPruner` for Desktop."""

    def __init__(self, host: Any) -> None:
        self._host = host
        self._lock = threading.RLock()
        self.task_board = SharedTaskDeltaBoard()
        self.swarm_board = SwarmBoard()
        self.watchdog = HeartbeatWatchdog()
        self.pruner = ToolResultPruner(max_inline_bytes=8_192, head_bytes=3_072, tail_bytes=4_096)
        self.patch_store: dict[str, bytes] = {}
        self._worktree_managers: dict[Path, FastWorktreeManager] = {}
        self.audit_gate = AdversarialAuditGate()

    def worktree_manager_for(self, root: Path) -> FastWorktreeManager | None:
        resolved = root.expanduser().resolve()
        with self._lock:
            existing = self._worktree_managers.get(resolved)
            if existing is not None:
                return existing
            try:
                created = FastWorktreeManager(resolved)
            except Exception:
                return None
            self._worktree_managers[resolved] = created
            return created

    def close(self) -> None:
        with self._lock:
            managers = list(self._worktree_managers.values())
            self._worktree_managers.clear()
        for manager in managers:
            try:
                manager.close()
            except Exception:
                continue

    def publish_board_post(
        self,
        *,
        sender: str,
        text: str,
        recipient: str = "@all",
        mentions: Iterable[str] = (),
        run_id: str = "desktop-swarm",
    ) -> dict[str, Any]:
        entry = self.swarm_board.post(
            Principal.parse(sender),
            "BOARD_POST",
            text,
            recipient=recipient,
            mentions=mentions,
            run_id=run_id,
        )
        payload = entry.as_dict()
        self._host._emit_desktop_event("team/board_delta", payload, run_id=run_id)
        return payload

    def interject_worker(
        self, *, target_agent_id: str, instruction: str, sender: str = "human:desktop"
    ) -> dict[str, Any]:
        entry = self.swarm_board.interject(Principal.parse(sender), target_agent_id, instruction)
        payload = entry.as_dict()
        self._host._emit_desktop_event("team/board_delta", {"kind": "interjection", **payload}, run_id=entry.run_id)
        return payload

    def upsert_task_delta(
        self,
        *,
        task_id: int,
        status: str,
        owner_agent: str | None = None,
        blocked_by: Iterable[int] = (),
        exclusive_resources: Iterable[str] = (),
        compact_handles: Iterable[str] = (),
    ) -> dict[str, Any]:
        rec = self.task_board.upsert_task(
            task_id,
            status=status,
            owner_agent=owner_agent,
            blocked_by=blocked_by,
            exclusive_resources=exclusive_resources,
            compact_handles=compact_handles,
        )
        as_dict = rec.as_dict()
        self._host._emit_desktop_event("team/board_delta", {"kind": "task_delta", "task": as_dict})
        return as_dict

    def project_subagent_evidence(
        self,
        packets: tuple[AgentResultPacket, ...],
        *,
        summary_budget_chars: int = 4_096,
        max_payload_chars: int = 24_576,
    ) -> str:
        """Project child evidence without lossy 384-char dropping; spills oversized bodies to `@art:`."""

        def clean_text(value: str, limit: int) -> str:
            safe = "".join(ch for ch in value if ch in "\n\t" or ord(ch) >= 0x20)
            if len(safe) <= limit:
                return safe
            pruned = self.pruner.prune(safe)
            if pruned.pruned and pruned.handle:
                head_len = max(64, int(limit * 0.40))
                tail_len = max(64, limit - head_len - len(pruned.handle) - 16)
                return f"{safe[:head_len]}...[artifact {pruned.handle}]...{safe[-tail_len:] if tail_len > 0 else ''}"
            return safe[:limit]

        children: list[dict[str, object]] = []
        for packet in packets:
            summary = clean_text(packet.summary, summary_budget_chars)
            spill_handle: str | None = None
            if len(packet.summary.encode("utf-8")) > summary_budget_chars:
                pruned = self.pruner.prune(packet.summary)
                spill_handle = pruned.handle
            children.append(
                {
                    "task_id": packet.task_id,
                    "status": packet.status,
                    "summary": summary,
                    "artifact_handle": spill_handle,
                    "claims": [
                        {
                            "statement": clean_text(claim.statement, 512),
                            "evidence_class": claim.evidence_class,
                            "evidence_refs": [clean_text(ref, 256) for ref in claim.evidence_refs[:4]],
                        }
                        for claim in packet.claims[:6]
                    ],
                    "uncertainty": [clean_text(item, 256) for item in packet.uncertainty[:3]],
                    "blockers": [clean_text(item, 256) for item in packet.blockers[:3]],
                    "tokens_in": packet.tokens_in,
                    "tokens_out": packet.tokens_out,
                }
            )
        payload: dict[str, object] = {
            "schema": "aegis-agent-evidence-packets-v2",
            "children": children,
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(encoded) > max_payload_chars:
            pruned_full = self.pruner.prune(encoded)
            payload = {
                "schema": "aegis-agent-evidence-packets-v2",
                "artifact_handle": pruned_full.handle,
                "compact_preview": pruned_full.compact_text,
                "child_count": len(children),
            }
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return encoded

    def run_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._run_subagents(payload)

    def start_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._start_subagents(payload)

    def cancel_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._cancel_subagents(payload)

    def status_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._subagent_status(payload)

    def events_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._read_subagent_events(payload)

    def graph_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._subagent_graph(payload)

    async def arun_subagents(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.run_subagents, payload)


__all__ = ["SwarmServiceModule"]
