"""Modular async-capable domain services backing `DesktopService`."""

from __future__ import annotations

import asyncio
import os
import queue
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .conversation_svc import ConversationServiceModule
from .mcp_extensions_svc import McpExtensionsServiceModule
from .memory_hypergraph_svc import MemoryHypergraphServiceModule
from .swarm_svc import SwarmServiceModule
from .verification_svc import VerificationServiceModule
from .workspace_svc import WorkspaceServiceModule

DESKTOP_EVENT_SCHEMA_V1 = "aegis-desktop-event-v1"

DEFAULT_DESKTOP_PROVIDER_TOOLS = 32
DEFAULT_DESKTOP_PROVIDER_TOOL_ROUNDS = 24
DEFAULT_DESKTOP_PROVIDER_TOOL_CALLS = 96
DEFAULT_DESKTOP_DELEGATIONS_PER_TURN = 8
DEFAULT_PROVIDER_SUBAGENT_WORKERS = 12
DEFAULT_SUBAGENT_SUMMARY_CHARS = 4_096


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    norm = raw.strip().casefold()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    return default


@dataclass(slots=True)
class DesktopSessionBudgets:
    """Configurable per-session execution budgets replacing legacy static toy caps."""

    max_provider_tools: int = DEFAULT_DESKTOP_PROVIDER_TOOLS
    max_provider_tool_rounds: int = DEFAULT_DESKTOP_PROVIDER_TOOL_ROUNDS
    max_provider_tool_calls: int = DEFAULT_DESKTOP_PROVIDER_TOOL_CALLS
    max_delegations_per_turn: int = DEFAULT_DESKTOP_DELEGATIONS_PER_TURN
    max_provider_subagent_workers: int = DEFAULT_PROVIDER_SUBAGENT_WORKERS
    max_subagent_summary_chars: int = DEFAULT_SUBAGENT_SUMMARY_CHARS
    allow_dynamic_plans: bool = True
    allow_worktree_coding_workers: bool = True
    max_tool_result_bytes: int = 16_384

    @classmethod
    def from_env(cls) -> DesktopSessionBudgets:
        return cls(
            max_provider_tools=_env_int(
                "AEGIS_DESKTOP_MAX_PROVIDER_TOOLS",
                DEFAULT_DESKTOP_PROVIDER_TOOLS,
                minimum=1,
                maximum=128,
            ),
            max_provider_tool_rounds=_env_int(
                "AEGIS_DESKTOP_MAX_TOOL_ROUNDS",
                DEFAULT_DESKTOP_PROVIDER_TOOL_ROUNDS,
                minimum=1,
                maximum=200,
            ),
            max_provider_tool_calls=_env_int(
                "AEGIS_DESKTOP_MAX_TOOL_CALLS",
                DEFAULT_DESKTOP_PROVIDER_TOOL_CALLS,
                minimum=1,
                maximum=512,
            ),
            max_delegations_per_turn=_env_int(
                "AEGIS_DESKTOP_MAX_DELEGATIONS_PER_TURN",
                DEFAULT_DESKTOP_DELEGATIONS_PER_TURN,
                minimum=1,
                maximum=32,
            ),
            max_provider_subagent_workers=_env_int(
                "AEGIS_DESKTOP_MAX_SUBAGENT_WORKERS",
                DEFAULT_PROVIDER_SUBAGENT_WORKERS,
                minimum=2,
                maximum=32,
            ),
            max_subagent_summary_chars=_env_int(
                "AEGIS_DESKTOP_MAX_SUBAGENT_SUMMARY_CHARS",
                DEFAULT_SUBAGENT_SUMMARY_CHARS,
                minimum=256,
                maximum=32_768,
            ),
            allow_dynamic_plans=_env_bool("AEGIS_DESKTOP_ALLOW_DYNAMIC_PLANS", True),
            allow_worktree_coding_workers=_env_bool("AEGIS_DESKTOP_ALLOW_WORKTREE_WORKERS", True),
            max_tool_result_bytes=_env_int(
                "AEGIS_DESKTOP_MAX_TOOL_RESULT_BYTES",
                16_384,
                minimum=1_024,
                maximum=131_072,
            ),
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "max_provider_tools": self.max_provider_tools,
            "max_provider_tool_rounds": self.max_provider_tool_rounds,
            "max_provider_tool_calls": self.max_provider_tool_calls,
            "max_delegations_per_turn": self.max_delegations_per_turn,
            "max_provider_subagent_workers": self.max_provider_subagent_workers,
            "max_subagent_summary_chars": self.max_subagent_summary_chars,
            "allow_dynamic_plans": self.allow_dynamic_plans,
            "allow_worktree_coding_workers": self.allow_worktree_coding_workers,
            "max_tool_result_bytes": self.max_tool_result_bytes,
        }


class DesktopEventHub:
    """Thread-safe monotonic event hub supporting live push delivery and reconnect replay."""

    def __init__(self, *, max_events: int = 4_096) -> None:
        self._lock = threading.RLock()
        self._seq = 0
        self._buffer: deque[dict[str, Any]] = deque(maxlen=max(64, max_events))
        self._sinks: list[Callable[[dict[str, Any]], None]] = []
        self._loop_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
        self._subscriptions: dict[str, tuple[queue.Queue[dict[str, Any]], Callable[[dict[str, Any]], None]]] = {}

    @property
    def latest_seq(self) -> int:
        with self._lock:
            return self._seq

    def register_sink(self, sink: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._sinks.append(sink)

    def unregister_sink(self, sink: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._sinks = [item for item in self._sinks if item is not sink]

    def subscribe(self) -> tuple[str, queue.Queue[dict[str, Any]]]:
        sub_id = f"sub-{uuid.uuid4().hex[:12]}"
        q: queue.Queue[dict[str, Any]] = queue.Queue()

        def _sink(frame: dict[str, Any]) -> None:
            q.put(frame)

        with self._lock:
            self._subscriptions[sub_id] = (q, _sink)
            self._sinks.append(_sink)
        return sub_id, q

    def unsubscribe(self, sub_id: str) -> None:
        with self._lock:
            entry = self._subscriptions.pop(sub_id, None)
            if entry is not None:
                _, sink = entry
                self._sinks = [item for item in self._sinks if item is not sink]

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        conversation_id: str | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            frame: dict[str, Any] = {
                "schema": DESKTOP_EVENT_SCHEMA_V1,
                "seq": self._seq,
                "event": event_type,
                "timestamp_ms": int(time.time() * 1000),
                "payload": dict(payload),
            }
            if conversation_id is not None:
                frame["conversation_id"] = conversation_id
            if run_id is not None:
                frame["run_id"] = run_id
            self._buffer.append(frame)
            sinks = list(self._sinks)
            waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
            for loop, event in self._loop_waiters:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(event.set)
                    waiters.append((loop, event))
            self._loop_waiters = waiters
        for sink in sinks:
            try:
                sink(frame)
            except Exception:
                continue
        return frame

    def events_since(self, since_seq: int = 0, *, limit: int = 256) -> dict[str, Any]:
        bounded_since = max(0, int(since_seq))
        bounded_limit = max(1, min(1_024, int(limit)))
        with self._lock:
            oldest = int(self._buffer[0]["seq"]) if self._buffer else self._seq + 1
            resync_required = bool(self._buffer and bounded_since < oldest - 1)
            events = [dict(item) for item in self._buffer if int(item["seq"]) > bounded_since][:bounded_limit]
            return {
                "schema": "aegis-desktop-event-replay-v1",
                "latest_seq": self._seq,
                "oldest_seq": oldest,
                "resync_required": resync_required,
                "events": events,
            }


__all__ = [
    "DEFAULT_DESKTOP_DELEGATIONS_PER_TURN",
    "DEFAULT_DESKTOP_PROVIDER_TOOLS",
    "DEFAULT_DESKTOP_PROVIDER_TOOL_CALLS",
    "DEFAULT_DESKTOP_PROVIDER_TOOL_ROUNDS",
    "DEFAULT_PROVIDER_SUBAGENT_WORKERS",
    "DEFAULT_SUBAGENT_SUMMARY_CHARS",
    "DESKTOP_EVENT_SCHEMA_V1",
    "ConversationServiceModule",
    "DesktopEventHub",
    "DesktopSessionBudgets",
    "McpExtensionsServiceModule",
    "MemoryHypergraphServiceModule",
    "SwarmServiceModule",
    "VerificationServiceModule",
    "WorkspaceServiceModule",
]
