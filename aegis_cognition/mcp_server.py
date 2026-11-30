"""Bidirectional `aegis-mcp` Hub Server & Isolated Multi-Harness Delegation Adapters.

Exposes AEGIS-COGNITION's Memory Hypergraph, `AIP-v2` Multi-Agent Team Bus,
`<goal_round>` anti-drift driver, `AdversarialAuditGate`, and isolated
`DisposableWorktree` harness delegation over standard MCP `stdio` and
loopback-only `streamable-http` (`127.0.0.1` / `::1`).
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass, field
import http.server
import io
import ipaddress
import json
import math
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Literal, TextIO, cast
import uuid

from .agent_efficiency import DisposableWorktree
from .extensions import (
    COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES,
    MCP_INTEROP_PROTOCOL_VERSIONS,
    ExtensionError,
    attach_untrusted_target_provenance,
    compact_mcp_tool_schema,
    dump_cordis_yaml_preserving_js_tags,
    validate_mcp_tool_schema_budget,
)
from .hypergraph import (
    HypergraphEdgeSpec,
    HypergraphEngine,
    HypergraphNodeSpec,
    NodeKindLiteral,
    ProvenanceKind,
)
from .team_protocol import (
    AdversarialAuditGate,
    AgentCoordinationError,
    AuditVote,
    BlindedAuditPacket,
    ChallengeFinding,
    GoalRoundDriver,
    ReconstructionObligationLedger,
    SharedTaskDeltaBoard,
    ToolResultPruner,
    make_compact_handle,
    validate_compact_handle,
)


AEGIS_MCP_SERVER_NAME = "aegis-cognition-mcp"
AEGIS_MCP_SERVER_VERSION = "0.2.0"
CLAUDE_CODE_RESPONSE_BYTES = 80 * 1024
CODE_MODE_TOOL_NAME = "aegis.code_mode"
CODE_MODE_MAX_CALLS = 50

_HOT_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "aegis_discover_tools",
        "aegis_hypergraph_query",
        "aegis_team_delta_sync",
        "aegis_goal_round_status",
        CODE_MODE_TOOL_NAME,
    }
)

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "in",
        "into",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "with",
    }
)


def _snowball_stem(token: str) -> str:
    """Deterministic lightweight Snowball/Porter suffix stemmer with zero dependencies."""

    word = token.lower().strip()
    if len(word) <= 3:
        return word
    if len(word) > 4 and word.endswith(("ies", "ied")):
        word = word[:-3] + "y"
    elif word.endswith("sses") and len(word) > 5:
        word = word[:-2]
    elif word.endswith("s") and not word.endswith(("ss", "us", "is")) and len(word) > 3:
        word = word[:-1]
    for suffix, min_stem in (
        ("ational", 3),
        ("ization", 3),
        ("fulness", 3),
        ("iveness", 3),
        ("ousness", 3),
        ("ement", 3),
        ("ation", 3),
        ("ingly", 3),
        ("edly", 3),
        ("able", 3),
        ("ible", 3),
        ("ment", 3),
        ("ness", 3),
        ("ing", 3),
        ("ion", 4),
        ("ize", 3),
        ("ise", 3),
        ("ity", 3),
        ("ful", 3),
        ("ed", 3),
        ("ly", 3),
        ("er", 3),
    ):
        if word.endswith(suffix) and len(word) - len(suffix) >= min_stem:
            word = word[: -len(suffix)]
            break
    if word.endswith("es") and len(word) > 4:
        word = word[:-2]
    return word


def _tokenize_bm25(text: str) -> list[str]:
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    raw_tokens = re.findall(r"[A-Za-z0-9]+", split_camel)
    stems: list[str] = []
    for raw in raw_tokens:
        lowered = raw.lower()
        if lowered in _STOPWORDS:
            continue
        stems.append(_snowball_stem(lowered))
    return stems


@dataclass(frozen=True, slots=True)
class HubToolDefinition:
    """Validated outbound MCP tool with compact (`<= 13 KiB`) JSON Schema."""

    name: str
    description: str
    input_schema: dict[str, Any]
    hot: bool
    read_only: bool
    handler: Callable[[Mapping[str, Any], _McpSessionState], dict[str, Any]]

    def mcp_descriptor(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": False,
                "openWorldHint": False,
            },
        }


@dataclass(slots=True)
class _McpSessionState:
    session_id: str
    negotiated_version: str = "2025-11-25"
    client_name: str = ""
    response_budget_bytes: int = 8_192
    activated_cold_tools: set[str] = field(default_factory=cast(Callable[[], set[str]], set))
    pending_notifications: list[dict[str, Any]] = field(default_factory=cast(Callable[[], list[dict[str, Any]]], list))


class ProgressiveToolCatalog:
    """Stateless BM25 + Snowball progressive tool catalog returning inline schemas on hits."""

    def __init__(self, mode: Literal["full", "hot-cold"] = "hot-cold") -> None:
        if mode not in {"full", "hot-cold"}:
            raise ValueError("catalog mode must be 'full' or 'hot-cold'")
        self.mode = mode
        self._tools: dict[str, HubToolDefinition] = {}

    def register(
        self,
        *,
        name: str,
        description: str,
        input_schema: Mapping[str, Any],
        handler: Callable[[Mapping[str, Any], _McpSessionState], dict[str, Any]],
        hot: bool = False,
        read_only: bool = True,
    ) -> None:
        compacted = compact_mcp_tool_schema(
            input_schema,
            max_serialized_bytes=COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES,
            profile="compact",
        )
        validate_mcp_tool_schema_budget(
            compacted,
            max_serialized_bytes=COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES,
            profile="compact",
        )
        self._tools[name] = HubToolDefinition(
            name=name,
            description=description.strip()[:512],
            input_schema=compacted,
            hot=hot or (name in _HOT_TOOL_NAMES),
            read_only=read_only,
            handler=handler,
        )

    @property
    def all_tools(self) -> tuple[HubToolDefinition, ...]:
        return tuple(self._tools[k] for k in sorted(self._tools))

    def visible_descriptors(self, session: _McpSessionState) -> list[dict[str, Any]]:
        if self.mode == "full":
            return [tool.mcp_descriptor() for tool in self.all_tools]
        return [
            tool.mcp_descriptor() for tool in self.all_tools if tool.hot or tool.name in session.activated_cold_tools
        ]

    @staticmethod
    def _tool_document_tokens(tool: HubToolDefinition) -> list[str]:
        props = tool.input_schema.get("properties", {})
        prop_text = ""
        if isinstance(props, Mapping):
            props_map = cast(Mapping[object, object], props)
            prop_text = " ".join(
                f"{k} {cast(Mapping[object, object], v).get('description', '') if isinstance(v, Mapping) else ''}"
                for k, v in props_map.items()
            )
        name_tokens = _tokenize_bm25(tool.name)
        desc_tokens = _tokenize_bm25(f"{tool.description} {prop_text}")
        return [*name_tokens, *name_tokens, *desc_tokens]

    def search_bm25(self, query: str, *, top_k: int = 8) -> list[tuple[HubToolDefinition, float]]:
        tools = list(self.all_tools)
        if not tools:
            return []
        q_tokens = _tokenize_bm25(query)
        if not q_tokens:
            return [(tool, 1.0) for tool in tools[:top_k]]
        docs = [self._tool_document_tokens(tool) for tool in tools]
        n_docs = len(docs)
        avgdl = sum(len(d) for d in docs) / max(1, n_docs)
        df: dict[str, int] = {}
        for doc in docs:
            for stem in set(doc):
                df[stem] = df.get(stem, 0) + 1
        k1 = 1.5
        b = 0.75
        q_lower = query.casefold().strip()
        scored: list[tuple[float, int, str, HubToolDefinition]] = []
        for tool, doc in zip(tools, docs, strict=True):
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
            exact_bonus = 1 if q_lower and q_lower in f"{tool.name} {tool.description}".casefold() else 0
            if score > 0.0 or exact_bonus:
                scored.append((score + exact_bonus * 2.0, exact_bonus, tool.name, tool))
        scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
        return [(item[3], round(item[0], 6)) for item in scored[:top_k]]

    def discover_detailed(
        self,
        query: str,
        session: _McpSessionState,
        *,
        top_k: int = 8,
    ) -> list[dict[str, Any]]:
        hits = self.search_bm25(query, top_k=top_k)
        newly_activated: list[str] = []
        detailed: list[dict[str, Any]] = []
        for tool, score in hits:
            if not tool.hot and tool.name not in session.activated_cold_tools:
                session.activated_cold_tools.add(tool.name)
                newly_activated.append(tool.name)
            detailed.append(
                {
                    **tool.mcp_descriptor(),
                    "bm25Score": score,
                }
            )
        if newly_activated and self.mode == "hot-cold":
            session.pending_notifications.append(
                {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}}
            )
        return detailed

    def discover_and_activate(self, query: str, session: _McpSessionState, *, top_k: int = 16) -> list[str]:
        return [item["name"] for item in self.discover_detailed(query, session, top_k=top_k)]

    def get(self, name: str) -> HubToolDefinition | None:
        direct = self._tools.get(name)
        if direct is not None:
            return direct
        if name == "aegis_code_mode":
            return self._tools.get(CODE_MODE_TOOL_NAME)
        return None


def _head_tail_40_60(max_inline_bytes: int) -> tuple[int, int]:
    overhead = min(256, max(64, max_inline_bytes // 8))
    usable = max(64, max_inline_bytes - overhead)
    head_b = max(32, int(usable * 0.40))
    tail_b = max(32, usable - head_b)
    if head_b + tail_b >= max_inline_bytes:
        tail_b = max(32, max_inline_bytes - head_b - 1)
    return head_b, tail_b


class SlimMcpResponse:
    """Compact JSON formatter + UTF-8 head/tail handle pruner + client-aware 80 KiB cap."""

    def __init__(self, *, max_inline_bytes: int = 8_192) -> None:
        self._default_max_bytes = max(512, int(max_inline_bytes))
        head_b, tail_b = _head_tail_40_60(self._default_max_bytes)
        self._pruner = ToolResultPruner(
            max_inline_bytes=self._default_max_bytes,
            head_bytes=head_b,
            tail_bytes=tail_b,
        )
        self._extra_artifacts: dict[str, str] = {}

    def resolve_artifact(self, handle: str) -> str | None:
        if handle in self._extra_artifacts:
            return self._extra_artifacts[handle]
        try:
            return self._pruner.resolve(handle)
        except KeyError, AgentCoordinationError:
            return None

    def store_artifact(self, text: str) -> str:
        handle = make_compact_handle("art", text.encode("utf-8"))
        self._extra_artifacts[handle] = text
        return handle

    def format(
        self,
        payload: Mapping[str, Any],
        *,
        untrusted: bool = False,
        max_total_bytes: int | None = None,
    ) -> dict[str, Any]:
        body: Mapping[str, Any] = (
            attach_untrusted_target_provenance(payload, untrusted_content=True, source="aegis_mcp_hub")
            if untrusted
            else dict(payload)
        )
        compact_json = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        budget = max_total_bytes if max_total_bytes is not None else self._default_max_bytes
        # Leave margin because MCP envelopes carry both text content + structuredContent.
        if max_total_bytes is not None and len(compact_json.encode("utf-8")) * 2 > budget:
            effective_inline = max(512, (budget - 512) // 2)
            head_b, tail_b = _head_tail_40_60(effective_inline)
            local_pruner = ToolResultPruner(max_inline_bytes=effective_inline, head_bytes=head_b, tail_bytes=tail_b)
            pruned = local_pruner.prune(compact_json)
            if pruned.handle:
                self._extra_artifacts[pruned.handle] = compact_json
        else:
            pruned = self._pruner.prune(compact_json)
        structured: dict[str, Any] = dict(body)
        if pruned.pruned:
            structured = {
                "pruned": True,
                "artifact_handle": pruned.handle,
                "original_bytes": pruned.original_bytes,
                "browse_hint": "Call aegis_artifact_read(handle) to page the spilled artifact.",
            }
        return {
            "content": [{"type": "text", "text": pruned.compact_text}],
            "structuredContent": structured,
            "isError": False,
        }


@dataclass(frozen=True, slots=True)
class HarnessDelegationResult:
    """Outcome of running an external CLI harness inside an isolated disposable worktree."""

    harness: str
    command: tuple[str, ...]
    exit_code: int
    patch_handle: str
    diff_bytes: int
    changed_files: tuple[str, ...]
    stdout_excerpt: str
    isolated_worktree_cleaned: bool
    patch_persisted: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "command": list(self.command),
            "exit_code": self.exit_code,
            "patch_handle": self.patch_handle,
            "diff_bytes": self.diff_bytes,
            "changed_files": list(self.changed_files),
            "stdout_excerpt": self.stdout_excerpt,
            "isolated_worktree_cleaned": self.isolated_worktree_cleaned,
            "patch_persisted": self.patch_persisted,
        }


class HarnessDelegationAdapter:
    """Builds non-interactive/ACP CLI invocations, persists `@patch:` artifacts, and cleans isolated worktrees."""

    SUPPORTED: tuple[str, ...] = ("claude_code", "codex", "antigravity", "dsh", "cursor", "grok_build", "hermes", "acp")

    def __init__(
        self,
        repo_root: Path,
        *,
        runner: Callable[[Sequence[str], Path, float], tuple[int, str, str]] | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self._runner = runner or self._default_subprocess_runner
        self._lock = threading.RLock()
        self._patch_store: dict[str, bytes] = {}

    def get_patch(self, patch_handle: str) -> bytes | None:
        with self._lock:
            return self._patch_store.get(patch_handle)

    @staticmethod
    def build_cli_command(harness: str, prompt: str, *, executable_override: str | None = None) -> tuple[str, ...]:
        norm = harness.strip().casefold()
        if norm not in HarnessDelegationAdapter.SUPPORTED:
            raise ExtensionError(f"unsupported delegation harness: {harness!r}")
        if not prompt.strip() or "\x00" in prompt or len(prompt) > 16_384:
            raise ExtensionError("delegation prompt must be bounded non-empty text")
        if norm == "claude_code":
            exe = executable_override or "claude"
            return (exe, "-p", prompt, "--output-format", "json")
        if norm == "codex":
            exe = executable_override or "codex"
            return (exe, "exec", "--json", "--ephemeral", prompt)
        if norm == "antigravity":
            exe = executable_override or "agy"
            return (exe, "-p", prompt)
        if norm == "cursor":
            exe = executable_override or "agent"
            return (exe, "-p", prompt, "--output-format", "json")
        if norm == "grok_build":
            exe = executable_override or "grok"
            return (exe, "agent", "--no-leader", "stdio")
        if norm == "hermes":
            exe = executable_override or "hermes"
            return (exe, "acp")
        if norm == "acp":
            exe = executable_override or "aegis"
            return (exe, "acp-serve")
        exe = executable_override or "dsh"
        return (exe, "run", "--non-interactive", prompt)

    @staticmethod
    def _default_subprocess_runner(
        command: Sequence[str],
        cwd: Path,
        timeout_seconds: float,
    ) -> tuple[int, str, str]:
        resolved_exe = shutil.which(command[0])
        if resolved_exe is None:
            return (127, "", f"executable not found on PATH: {command[0]}")
        proc = subprocess.run(
            [resolved_exe, *command[1:]],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return (proc.returncode, proc.stdout, proc.stderr)

    def delegate(
        self,
        harness: str,
        prompt: str,
        *,
        timeout_seconds: float = 60.0,
        executable_override: str | None = None,
    ) -> HarnessDelegationResult:
        if not 1.0 <= timeout_seconds <= 600.0:
            raise ExtensionError("timeout_seconds must be within [1.0, 600.0]")
        norm = harness.strip().casefold()
        cmd = self.build_cli_command(norm, prompt, executable_override=executable_override)
        with DisposableWorktree(self.repo_root, lock_worktree=True, use_worktreeinclude=True) as sandbox:
            if norm in {"grok_build", "hermes", "acp"} and self._runner is self._default_subprocess_runner:
                acp_client = AegisAcpClient(cmd, cwd=sandbox)
                acp_res = acp_client.run_prompt(prompt, timeout_seconds=timeout_seconds)
                exit_code = int(acp_res.get("exit_code", 0))
                stdout = json.dumps(acp_res, ensure_ascii=False)
                stderr = ""
            else:
                exit_code, stdout, stderr = self._runner(cmd, sandbox, timeout_seconds)
            diff_proc = subprocess.run(
                ["git", "diff", "--binary", "HEAD"],
                cwd=str(sandbox),
                capture_output=True,
                check=False,
                timeout=15,
            )
            diff_bytes_raw = diff_proc.stdout if diff_proc.returncode == 0 else b""
            status_proc = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(sandbox),
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            changed_files = tuple(
                sorted(
                    line[3:].strip()
                    for line in (status_proc.stdout.splitlines() if status_proc.returncode == 0 else ())
                    if len(line) > 3
                )
            )
            patch_handle = make_compact_handle("patch", diff_bytes_raw or b"empty")
            with self._lock:
                self._patch_store[patch_handle] = diff_bytes_raw
        cleaned = not sandbox.exists()
        combined_out = (stdout or stderr).strip()[:1_024]
        return HarnessDelegationResult(
            harness=norm,
            command=cmd,
            exit_code=exit_code,
            patch_handle=patch_handle,
            diff_bytes=len(diff_bytes_raw),
            changed_files=changed_files,
            stdout_excerpt=combined_out,
            isolated_worktree_cleaned=cleaned,
            patch_persisted=True,
        )


class AegisAcpServer:
    """Native Agent Client Protocol (ACP) JSON-RPC server (`initialize`, `session/new`, `session/set_config_option`, `session/prompt`, `session/cancel`)."""

    def __init__(
        self,
        *,
        prompt_handler: Callable[[str, str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
        mcp_hub: AegisMcpServer | None = None,
    ) -> None:
        self._prompt_handler = prompt_handler
        self._mcp_hub = mcp_hub
        self._lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def handle_message(self, request: Mapping[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        params: Mapping[str, object] = cast(Mapping[str, object], raw_params) if isinstance(raw_params, Mapping) else {}
        if type(method) is not str:
            return ({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "invalid method"}}, [])

        if method == "initialize":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": 1,
                        "agentCapabilities": {"loadSession": False, "mcpCapabilities": {"stdio": True}},
                        "agentInfo": {"name": AEGIS_MCP_SERVER_NAME, "version": AEGIS_MCP_SERVER_VERSION},
                    },
                },
                [],
            )

        if method == "session/new":
            sid = f"acp-{uuid.uuid4().hex[:12]}"
            mcp_servers: object = params.get("mcpServers", [])
            servers_list = (
                list(cast(Sequence[object], mcp_servers))
                if isinstance(mcp_servers, Sequence) and not isinstance(mcp_servers, (str, bytes))
                else []
            )
            with self._lock:
                self._sessions[sid] = {
                    "cwd": str(params.get("cwd", "")),
                    "mcpServers": servers_list,
                    "config": {},
                    "cancelled": False,
                }
            return ({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}}, [])

        if method == "session/set_config_option":
            sid = str(params.get("sessionId", ""))
            with self._lock:
                sess = self._sessions.get(sid)
                if sess is None:
                    return (
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "unknown sessionId"}},
                        [],
                    )
                config_id = str(params.get("configId", ""))
                if config_id:
                    sess["config"][config_id] = params.get("value")
            return ({"jsonrpc": "2.0", "id": req_id, "result": {"updated": True}}, [])

        if method == "session/cancel":
            sid = str(params.get("sessionId", ""))
            with self._lock:
                sess = self._sessions.get(sid)
                if sess is not None:
                    sess["cancelled"] = True
            return (None if req_id is None else {"jsonrpc": "2.0", "id": req_id, "result": {"cancelled": True}}, [])

        if method == "session/prompt":
            sid = str(params.get("sessionId", ""))
            with self._lock:
                sess = self._sessions.get(sid)
                if sess is None:
                    return (
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "unknown sessionId"}},
                        [],
                    )
                sess["cancelled"] = False
                sess_copy = dict(sess)
            prompt_blocks: object = params.get("prompt", [])
            prompt_text = (
                "\n".join(
                    str(cast(Mapping[object, object], b).get("text", ""))
                    for b in cast(Sequence[object], prompt_blocks)
                    if isinstance(b, Mapping)
                )
                if isinstance(prompt_blocks, Sequence) and not isinstance(prompt_blocks, (str, bytes))
                else str(prompt_blocks)
            )
            if self._prompt_handler is not None:
                output = dict(self._prompt_handler(sid, prompt_text, sess_copy))
                text_out = str(output.get("text", json.dumps(output)))
            else:
                text_out = f"AEGIS ACP accepted prompt ({len(prompt_text)} chars) for session {sid}."
            note = {
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text_out}},
                },
            }
            return (
                {"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn", "text": text_out}},
                [note],
            )

        return (
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unknown ACP method: {method}"}},
            [],
        )

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw in in_stream:
            line = raw.strip()
            if not line:
                continue
            try:
                decoded = json.loads(line)
            except json.JSONDecodeError:
                out_stream.write('{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}\n')
                out_stream.flush()
                continue
            if not isinstance(decoded, Mapping):
                continue
            resp, notes = self.handle_message(cast(Mapping[str, Any], decoded))
            for note in notes:
                out_stream.write(json.dumps(note, ensure_ascii=False, separators=(",", ":")) + "\n")
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()


class AegisAcpClient:
    """Native ACP JSON-RPC client speaking `initialize` -> `session/new` -> `session/set_config_option` -> `session/prompt`."""

    def __init__(self, command: Sequence[str], *, cwd: Path | None = None) -> None:
        self.command = tuple(command)
        self.cwd = (cwd or Path.cwd()).resolve()

    @staticmethod
    def build_stdio_mcp_entry(server_id: str, command: str, args: Sequence[str]) -> dict[str, Any]:
        # Grok ACP requires explicit `"type": "stdio"` on MCP server entries.
        return {"name": server_id, "type": "stdio", "command": command, "args": list(args), "env": []}

    def run_prompt(
        self,
        prompt: str,
        *,
        mcp_servers: Sequence[Mapping[str, Any]] = (),
        config_options: Mapping[str, Any] | None = None,
        in_process_server: AegisAcpServer | None = None,
        timeout_seconds: float = 60.0,
    ) -> dict[str, Any]:
        req_seq = 0

        def next_req(method: str, params: Mapping[str, Any]) -> dict[str, Any]:
            nonlocal req_seq
            req_seq += 1
            return {"jsonrpc": "2.0", "id": req_seq, "method": method, "params": dict(params)}

        if in_process_server is not None:
            init_resp, _ = in_process_server.handle_message(next_req("initialize", {"protocolVersion": 1}))
            new_resp, _ = in_process_server.handle_message(
                next_req("session/new", {"cwd": str(self.cwd), "mcpServers": list(mcp_servers)})
            )
            sid = str(cast(Mapping[str, Any], new_resp or {}).get("result", {}).get("sessionId", ""))
            for cid, cval in (config_options or {}).items():
                in_process_server.handle_message(
                    next_req("session/set_config_option", {"sessionId": sid, "configId": cid, "value": cval})
                )
            prompt_resp, notes = in_process_server.handle_message(
                next_req(
                    "session/prompt",
                    {"sessionId": sid, "prompt": [{"type": "text", "text": prompt}]},
                )
            )
            return {
                "exit_code": 0,
                "initialize": init_resp,
                "session_id": sid,
                "notifications": notes,
                "result": (prompt_resp or {}).get("result", {}),
            }

        resolved = shutil.which(self.command[0])
        if resolved is None:
            return {"exit_code": 127, "error": f"ACP executable not found on PATH: {self.command[0]}"}
        msgs: list[dict[str, Any]] = [
            next_req("initialize", {"protocolVersion": 1}),
            next_req("session/new", {"cwd": str(self.cwd), "mcpServers": list(mcp_servers)}),
        ]
        # Note: stdio subprocess batch communicates sequentially or via interactive pipes
        proc = subprocess.Popen(
            [resolved, *self.command[1:]],
            cwd=str(self.cwd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(json.dumps(msgs[0], separators=(",", ":")) + "\n")
            proc.stdin.write(json.dumps(msgs[1], separators=(",", ":")) + "\n")
            proc.stdin.flush()
            init_line = proc.stdout.readline()
            new_line = proc.stdout.readline()
            raw_decoded: object = json.loads(new_line) if new_line.strip() else {}
            new_decoded: Mapping[str, object] = (
                cast(Mapping[str, object], raw_decoded) if isinstance(raw_decoded, Mapping) else {}
            )
            raw_result: object = new_decoded.get("result")
            sid = (
                str(cast(Mapping[str, object], raw_result).get("sessionId", "acp-default"))
                if isinstance(raw_result, Mapping)
                else "acp-default"
            )
            for cid, cval in (config_options or {}).items():
                proc.stdin.write(
                    json.dumps(
                        next_req("session/set_config_option", {"sessionId": sid, "configId": cid, "value": cval}),
                        separators=(",", ":"),
                    )
                    + "\n"
                )
            prompt_req = next_req(
                "session/prompt",
                {"sessionId": sid, "prompt": [{"type": "text", "text": prompt}]},
            )
            target_id = prompt_req["id"]
            proc.stdin.write(json.dumps(prompt_req, separators=(",", ":")) + "\n")
            proc.stdin.flush()
            proc.stdin.close()
            notes: list[dict[str, Any]] = []
            final_res: dict[str, Any] = {}
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                decoded = json.loads(line)
                if decoded.get("id") == target_id:
                    final_res = dict(decoded.get("result", {}))
                    break
                if "method" in decoded:
                    notes.append(decoded)
            rc = proc.wait(timeout=5.0)
            return {
                "exit_code": rc,
                "initialize": json.loads(init_line) if init_line.strip() else {},
                "session_id": sid,
                "notifications": notes,
                "result": final_res,
            }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)


def render_harness_mcp_config_snippet(
    harness: str,
    *,
    server_id: str = "aegis-cognition",
    python_executable: str | None = None,
) -> str:
    """Generate an exact, valid MCP client configuration snippet for supported harnesses."""

    norm = harness.strip().casefold()
    py_cmd = python_executable or "aegis"
    args = ["mcp-serve"] if py_cmd == "aegis" else ["-m", "aegis_cognition.cli", "mcp-serve"]
    if norm in {"claude_code", "antigravity", "cursor", "grok_build", "hermes"}:
        server_obj: dict[str, Any] = {"command": py_cmd, "args": args}
        if norm in {"grok_build", "hermes"}:
            server_obj["type"] = "stdio"
        return json.dumps(
            {"mcpServers": {server_id: server_obj}},
            indent=2,
            sort_keys=True,
        )
    if norm == "codex":
        escaped_cmd = json.dumps(py_cmd)
        escaped_args = json.dumps(args)
        return f"[mcp_servers.{server_id}]\ncommand = {escaped_cmd}\nargs = {escaped_args}\n"
    if norm == "dsh":
        cfg_doc: dict[str, object] = {
            "mcpServers": {
                server_id: {
                    "command": py_cmd,
                    "args": args,
                }
            }
        }
        # Serialize sequence-root Cordis patch YAML cleanly
        lines = ["- insert:", "    - plugin: '@deepseek-ai/dsh-mcp-client'", "      config:"]
        cfg_yaml = dump_cordis_yaml_preserving_js_tags(cfg_doc)
        lines.extend(f"        {line}" for line in cfg_yaml.splitlines())
        return "\n".join(lines) + "\n"
    raise ExtensionError(f"unsupported harness for snippet generation: {harness!r}")


class AegisMcpServer:
    """Bidirectional MCP Hub Server supporting `stdio` and loopback `streamable-http`."""

    def __init__(
        self,
        *,
        workspace_root: Path | None = None,
        hypergraph: HypergraphEngine | None = None,
        task_board: SharedTaskDeltaBoard | None = None,
        goal_driver: GoalRoundDriver | None = None,
        audit_ledger: ReconstructionObligationLedger | None = None,
        delegation_adapter: HarnessDelegationAdapter | None = None,
        catalog_mode: Literal["full", "hot-cold"] = "hot-cold",
    ) -> None:
        self.workspace_root = (workspace_root or Path.cwd()).resolve()
        self.hypergraph = hypergraph or HypergraphEngine()
        self.task_board = task_board or SharedTaskDeltaBoard()
        self.goal_driver = goal_driver or GoalRoundDriver(
            "aegis-root-goal",
            "Maintain coherent multi-agent verification and hypergraph memory invariants.",
        )
        self.audit_ledger = audit_ledger or ReconstructionObligationLedger()
        self.delegation_adapter = delegation_adapter or HarnessDelegationAdapter(self.workspace_root)
        self.catalog = ProgressiveToolCatalog(mode=catalog_mode)
        self.slim = SlimMcpResponse()
        self._sessions: dict[str, _McpSessionState] = {}
        self._audit_packets: dict[str, tuple[BlindedAuditPacket, dict[str, AuditVote], int]] = {}
        self._external_to_int_id: dict[str, int] = {}
        self._int_to_external_id: dict[int, str] = {}
        self._next_node_id = max(self.hypergraph.nodes.keys(), default=0) + 1
        self._next_edge_id = max(self.hypergraph.hyperedges.keys(), default=0) + 1
        self._lock = threading.RLock()
        self._register_builtin_tools()

    def _resolve_or_assign_node_id(self, ext_id: str) -> int:
        key = ext_id.strip()
        if not key:
            raise ExtensionError("node_id must be non-empty")
        existing = self._external_to_int_id.get(key)
        if existing is not None:
            return existing
        if key.isdigit() and int(key) > 0 and int(key) not in self._int_to_external_id:
            assigned = int(key)
            self._next_node_id = max(self._next_node_id, assigned + 1)
        else:
            while self._next_node_id in self.hypergraph.nodes or self._next_node_id in self._int_to_external_id:
                self._next_node_id += 1
            assigned = self._next_node_id
            self._next_node_id += 1
        self._external_to_int_id[key] = assigned
        self._int_to_external_id[assigned] = key
        return assigned

    def _get_or_create_session(self, session_id: str | None = None) -> _McpSessionState:
        with self._lock:
            sid = session_id or "default"
            session = self._sessions.get(sid)
            if session is None:
                session = _McpSessionState(session_id=sid)
                self._sessions[sid] = session
            return session

    def _register_builtin_tools(self) -> None:
        self.catalog.register(
            name="aegis_discover_tools",
            description="Search and progressively activate cold tools on this AEGIS MCP session.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string", "maxLength": 256}},
                "required": ["query"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            handler=self._tool_discover,
        )
        self.catalog.register(
            name="aegis_hypergraph_ingest",
            description="Ingest nodes and edges into the shared AEGIS Memory Hypergraph with 10-stage deduplication.",
            input_schema={
                "type": "object",
                "properties": {
                    "nodes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "node_id": {"type": "string"},
                                "label": {"type": "string"},
                                "kind": {"type": "string"},
                                "source_file": {"type": "string"},
                                "content": {"type": "string"},
                                "corroboration_count": {"type": "integer", "minimum": 1},
                            },
                            "required": ["node_id", "label"],
                        },
                    },
                    "edges": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "source": {"type": "string"},
                                "target": {"type": "string"},
                                "relation": {"type": "string"},
                                "provenance": {"type": "string", "enum": ["EXTRACTED", "INFERRED", "AMBIGUOUS"]},
                            },
                            "required": ["source", "target", "relation"],
                        },
                    },
                },
                "required": ["nodes"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_hypergraph_ingest,
        )
        self.catalog.register(
            name="aegis_hypergraph_query",
            description="Run hybrid BM25 + quantized cosine + Personalized PageRank + reflect query on the Memory Hypergraph.",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            handler=self._tool_hypergraph_query,
        )
        self.catalog.register(
            name="aegis_hypergraph_blast_radius",
            description="Compute repo-relative affected_nodes blast radius, god_nodes, and surprising_connections.",
            input_schema={
                "type": "object",
                "properties": {
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "max_hops": {"type": "integer", "minimum": 1, "maximum": 6},
                },
                "required": ["changed_files"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_hypergraph_blast_radius,
        )
        self.catalog.register(
            name="aegis_team_task_upsert",
            description="Claim or update a shared multi-agent task with hierarchical path/file/symbol lease conflict checks.",
            input_schema={
                "type": "object",
                "properties": {
                    "task_id": {"type": "integer", "minimum": 1},
                    "status": {
                        "type": "string",
                        "enum": ["pending", "in_progress", "blocked", "completed", "failed"],
                    },
                    "owner_agent": {"type": "string"},
                    "blocked_by": {"type": "array", "items": {"type": "integer", "minimum": 1}},
                    "exclusive_resources": {"type": "array", "items": {"type": "string"}},
                    "compact_handles": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["task_id", "status"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_team_task_upsert,
        )
        self.catalog.register(
            name="aegis_team_delta_sync",
            description="Fetch compact incremental multi-agent task/lease deltas since `since_seq`.",
            input_schema={
                "type": "object",
                "properties": {"since_seq": {"type": "integer", "minimum": 0}},
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            handler=self._tool_team_delta_sync,
        )
        self.catalog.register(
            name="aegis_goal_round_status",
            description="Read or validate the active `<goal_round>` anti-drift anchor `(goal_id, revision, round)`.",
            input_schema={
                "type": "object",
                "properties": {
                    "expected_revision": {"type": "integer", "minimum": 1},
                },
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            handler=self._tool_goal_round_status,
        )
        self.catalog.register(
            name=CODE_MODE_TOOL_NAME,
            description=(
                "Programmatic Tool Calling (PTC): run an isolated read-only Python script "
                "using `call_tool(name, args)` across up to 50 hub calls, returning 40/60 "
                "head-tail output with an `@art:` spill handle on overflow."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "script": {"type": "string", "minLength": 1, "maxLength": 16_384},
                    "max_calls": {"type": "integer", "minimum": 1, "maximum": CODE_MODE_MAX_CALLS},
                    "max_inline_bytes": {"type": "integer", "minimum": 256, "maximum": 32_768},
                    "timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 10.0},
                },
                "required": ["script"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            handler=self._tool_code_mode,
        )
        self.catalog.register(
            name="aegis_artifact_read",
            description="Page or resolve a spilled content-addressed `@art:` artifact handle.",
            input_schema={
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 32_768},
                },
                "required": ["handle"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_artifact_read,
        )
        self.catalog.register(
            name="aegis_patch_read",
            description="Retrieve the persisted unified diff bytes for a delegated `@patch:` handle.",
            input_schema={
                "type": "object",
                "properties": {"patch_handle": {"type": "string"}},
                "required": ["patch_handle"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_patch_read,
        )
        self.catalog.register(
            name="aegis_audit_open_packet",
            description="Open a blinded adversarial audit packet (`author_agent_id` stripped) and register obligations.",
            input_schema={
                "type": "object",
                "properties": {
                    "spec_text": {"type": "string"},
                    "diff_hunks": {"type": "array", "items": {"type": "string"}},
                    "evidence_handles": {"type": "array", "items": {"type": "string"}},
                    "raw_claims": {"type": "array", "items": {"type": "string"}},
                    "author_agent_id": {"type": "string"},
                    "total_auditors": {"type": "integer", "minimum": 1},
                    "obligations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "description": {"type": "string"},
                                "required_receipt_ids": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["description", "required_receipt_ids"],
                        },
                    },
                    "verified_receipts": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "receipt_id": {"type": "string"},
                                "output_digest": {"type": "string"},
                            },
                            "required": ["receipt_id", "output_digest"],
                        },
                    },
                },
                "required": ["spec_text", "total_auditors"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_audit_open_packet,
        )
        self.catalog.register(
            name="aegis_audit_cast_vote",
            description=(
                "Cast a role-scoped, Ed25519-signed vote against an open audit packet with "
                "verified receipt digests and proof-backed FATAL_COUNTEREXAMPLE validation."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "packet_id": {"type": "string"},
                    "auditor_id": {"type": "string"},
                    "voter_role": {"type": "string", "enum": ["auditor", "challenger", "verifier"]},
                    "approved": {"type": "boolean"},
                    "verified_receipt_ids": {"type": "array", "items": {"type": "string"}},
                    "verified_receipt_digests": {"type": "object"},
                    "auditor_pubkey_hex": {"type": "string"},
                    "signature_hex": {"type": "string"},
                    "fatal_counterexample": {"type": "string"},
                    "reproducible_check": {"type": "string"},
                    "exit_code": {"type": "integer"},
                    "output_digest": {"type": "string"},
                },
                "required": [
                    "packet_id",
                    "auditor_id",
                    "voter_role",
                    "approved",
                    "auditor_pubkey_hex",
                    "signature_hex",
                ],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_audit_cast_vote,
        )
        self.catalog.register(
            name="aegis_audit_evaluate",
            description="Run blinded adversarial audit consensus with single-counterexample veto and floor(2N/3)+1 quorum.",
            input_schema={
                "type": "object",
                "properties": {
                    "spec_text": {"type": "string"},
                    "diff_hunks": {"type": "array", "items": {"type": "string"}},
                    "evidence_handles": {"type": "array", "items": {"type": "string"}},
                    "raw_claims": {"type": "array", "items": {"type": "string"}},
                    "author_agent_id": {"type": "string"},
                    "total_auditors": {"type": "integer", "minimum": 1},
                    "votes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "auditor_id": {"type": "string"},
                                "approved": {"type": "boolean"},
                                "verified_receipt_ids": {"type": "array", "items": {"type": "string"}},
                                "verified_receipt_digests": {"type": "object"},
                                "auditor_pubkey_hex": {"type": "string"},
                                "signature_hex": {"type": "string"},
                                "fatal_counterexample": {"type": "string"},
                                "reproducible_check": {"type": "string"},
                                "exit_code": {"type": "integer"},
                                "output_digest": {"type": "string"},
                            },
                            "required": ["auditor_id", "approved"],
                        },
                    },
                },
                "required": ["spec_text", "total_auditors", "votes"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_audit_evaluate,
        )
        self.catalog.register(
            name="aegis_harness_config_snippet",
            description="Render MCP configuration snippet for claude_code, codex, antigravity, cursor, grok_build, hermes, or dsh.",
            input_schema={
                "type": "object",
                "properties": {
                    "harness": {
                        "type": "string",
                        "enum": list(HarnessDelegationAdapter.SUPPORTED),
                    },
                    "server_id": {"type": "string"},
                },
                "required": ["harness"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_harness_snippet,
        )
        self.catalog.register(
            name="aegis_delegate_harness",
            description="Delegate a bounded task to an isolated worktree harness (claude_code, codex, antigravity, cursor, grok_build, hermes, dsh, acp).",
            input_schema={
                "type": "object",
                "properties": {
                    "harness": {
                        "type": "string",
                        "enum": list(HarnessDelegationAdapter.SUPPORTED),
                    },
                    "prompt": {"type": "string", "minLength": 1, "maxLength": 8192},
                    "timeout_seconds": {"type": "number", "minimum": 1.0, "maximum": 600.0},
                },
                "required": ["harness", "prompt"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_delegate_harness,
        )

    def _tool_discover(self, args: Mapping[str, Any], session: _McpSessionState) -> dict[str, Any]:
        query = str(args.get("query", ""))
        top_k = max(1, min(32, int(args.get("top_k", 16))))
        detailed = self.catalog.discover_detailed(query, session, top_k=top_k)
        matched = [item["name"] for item in detailed]
        return {
            "matched_tools": matched,
            "tools": detailed,
            "visible_count": len(self.catalog.visible_descriptors(session)),
        }

    def _tool_hypergraph_ingest(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        raw_nodes = cast(Sequence[object], args.get("nodes", []))
        raw_edges = cast(Sequence[object], args.get("edges", []))
        valid_kinds = {"symbol", "file", "module", "concept", "memory", "session", "task", "evidence"}
        with self._lock:
            ingested_nodes = 0
            for item_raw in raw_nodes:
                if not isinstance(item_raw, Mapping) or "node_id" not in item_raw or "label" not in item_raw:
                    continue
                item = cast(Mapping[str, Any], item_raw)
                nid = self._resolve_or_assign_node_id(str(item["node_id"]))
                raw_kind = str(item.get("kind", "concept")).strip().casefold()
                kind = cast(NodeKindLiteral, raw_kind if raw_kind in valid_kinds else "concept")
                src_file = str(item.get("source_file", "")).strip() or None
                self.hypergraph.upsert_node(
                    HypergraphNodeSpec(
                        node_id=nid,
                        label=str(item["label"]),
                        kind=kind,
                        summary=str(item.get("content", item["label"])),
                        source_file=src_file,
                    )
                )
                corr = int(cast(int | float | str, item.get("corroboration_count", 0)))
                for step in range(max(0, min(corr, 8))):
                    self.hypergraph.record_reflect(nid, supporting=True, observed_at_ms=1_700_000_000_000 + step)
                ingested_nodes += 1

            ingested_edges = 0
            for edge_raw in raw_edges:
                if (
                    not isinstance(edge_raw, Mapping)
                    or "source" not in edge_raw
                    or "target" not in edge_raw
                    or "relation" not in edge_raw
                ):
                    continue
                edge = cast(Mapping[str, Any], edge_raw)
                src_id = self._resolve_or_assign_node_id(str(edge["source"]))
                tgt_id = self._resolve_or_assign_node_id(str(edge["target"]))
                if src_id == tgt_id or src_id not in self.hypergraph.nodes or tgt_id not in self.hypergraph.nodes:
                    continue
                raw_prov = str(edge.get("provenance", "EXTRACTED")).strip().upper()
                prov = cast(
                    ProvenanceKind, raw_prov if raw_prov in {"EXTRACTED", "INFERRED", "AMBIGUOUS"} else "EXTRACTED"
                )
                eid = self._next_edge_id
                self._next_edge_id += 1
                self.hypergraph.upsert_edge(
                    HypergraphEdgeSpec(
                        hyperedge_id=eid,
                        relation=str(edge["relation"]),
                        sources=(src_id,),
                        targets=(tgt_id,),
                        provenance=prov,
                    )
                )
                ingested_edges += 1

            report = self.hypergraph.analyze(deduplicate=True, cluster_leiden=True)
            return {
                "ingested": True,
                "ingested_nodes": ingested_nodes,
                "ingested_edges": ingested_edges,
                "active_node_count": report["node_count"],
                "active_hyperedge_count": report["hyperedge_count"],
                "authority": report.get("authority", "python_fallback"),
            }

    def _tool_hypergraph_query(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        query = str(args["query"])
        top_k = int(args.get("top_k", 8))
        with self._lock:
            report = self.hypergraph.analyze(
                deduplicate=True,
                cluster_leiden=True,
                query=query,
                top_k=top_k,
            )
            hits_raw = report.get("retrieval_hits", [])
            return {
                "authority": report.get("authority", "python_fallback"),
                "hits": [
                    {
                        "node_id": self._int_to_external_id.get(int(h["node_id"]), str(h["node_id"])),
                        "label": h["label"],
                        "score": round(float(h.get("fused_score", 0.0)), 6),
                        "origin_tier": h.get("origin_tier", "HybridFused"),
                        "reflect_disposition": h.get("reflect_disposition", "NEUTRAL_UNVERIFIED"),
                    }
                    for h in hits_raw
                ],
            }

    def _tool_hypergraph_blast_radius(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        changed = [str(p) for p in args.get("changed_files", [])]
        max_hops = int(args.get("max_hops", 2))
        with self._lock:
            report = self.hypergraph.analyze(
                deduplicate=True,
                cluster_leiden=True,
                changed_paths=changed,
                blast_max_hops=max_hops,
                top_k=5,
            )
            return {
                "affected_nodes": [
                    self._int_to_external_id.get(int(a["node_id"]), str(a["node_id"]))
                    for a in report.get("affected_nodes", [])
                ],
                "god_nodes": [
                    self._int_to_external_id.get(int(g["node_id"]), str(g["node_id"]))
                    for g in report.get("god_nodes", [])
                ],
                "surprising_count": len(report.get("surprising_connections", [])),
            }

    def _tool_team_task_upsert(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        rec = self.task_board.upsert_task(
            int(args["task_id"]),
            status=str(args["status"]),
            owner_agent=cast(str | None, args.get("owner_agent")),
            blocked_by=[int(x) for x in args.get("blocked_by", [])],
            exclusive_resources=[str(x) for x in args.get("exclusive_resources", [])],
            compact_handles=[str(x) for x in args.get("compact_handles", [])],
        )
        return rec.as_dict()

    def _tool_team_delta_sync(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        since_seq = int(args.get("since_seq", 0))
        delta = self.task_board.delta_since(since_seq)
        return {
            "latest_seq": delta.latest_seq,
            "resync_required": delta.resync_required,
            "changed_tasks": [t.as_dict() for t in delta.changed_tasks],
        }

    def _tool_goal_round_status(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        anchor = self.goal_driver.current_anchor
        expected_rev = args.get("expected_revision")
        if expected_rev is not None:
            self.goal_driver.validate_agent_turn(
                goal_id=anchor.goal_id,
                revision=int(expected_rev),
                round_index=anchor.round_index,
            )
        return {
            "goal_id": anchor.goal_id,
            "revision": anchor.revision,
            "round": anchor.round_index,
            "objective_digest": anchor.objective_digest,
            "tag": anchor.render_tag(),
        }

    def _validate_code_mode_ast(self, script: str) -> ast.Module:
        tree = ast.parse(script, mode="exec")
        banned_calls = frozenset(
            {
                "__import__",
                "breakpoint",
                "classmethod",
                "compile",
                "delattr",
                "dir",
                "eval",
                "exec",
                "format",
                "getattr",
                "globals",
                "hasattr",
                "input",
                "locals",
                "object",
                "open",
                "property",
                "setattr",
                "staticmethod",
                "super",
                "type",
                "vars",
            }
        )
        banned_attrs = frozenset(
            {
                "format",
                "format_map",
                "mro",
                "subclasses",
                "globals",
                "builtins",
                "code",
                "closure",
                "frame",
                "back",
                "locals",
                "gi_frame",
                "gi_code",
                "cr_frame",
                "cr_code",
                "ag_frame",
                "ag_code",
                "f_globals",
                "f_locals",
                "f_builtins",
                "f_back",
                "tb_frame",
                "tb_next",
                "func_globals",
                "func_code",
                "_getframe",
            }
        )
        for node in ast.walk(tree):
            if isinstance(
                node,
                (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef, ast.Await),
            ):
                raise ExtensionError(f"aegis.code_mode disallows AST node {type(node).__name__}")
            if isinstance(node, ast.Attribute) and (node.attr.startswith("__") or node.attr in banned_attrs):
                raise ExtensionError(f"aegis.code_mode disallows attribute access {node.attr!r}")
            if isinstance(node, ast.Name) and (node.id.startswith("__") or node.id in banned_calls):
                raise ExtensionError(f"aegis.code_mode disallows identifier {node.id}")
            if isinstance(node, ast.FormattedValue) and node.format_spec is not None:
                if "{" in ast.unparse(node.format_spec):
                    raise ExtensionError("aegis.code_mode disallows dynamic/braced format_spec")
                if isinstance(node.format_spec, ast.JoinedStr):
                    for part in node.format_spec.values:
                        if isinstance(part, ast.FormattedValue) or (
                            isinstance(part, ast.Constant) and isinstance(part.value, str) and "{" in part.value
                        ):
                            raise ExtensionError("aegis.code_mode disallows dynamic/braced format_spec")
        return tree

    def _tool_code_mode(self, args: Mapping[str, Any], session: _McpSessionState) -> dict[str, Any]:
        script = str(args.get("script", ""))
        if not script.strip() or len(script) > 16_384 or "\x00" in script:
            raise ExtensionError("script must be bounded non-empty Python code")
        max_calls = max(1, min(CODE_MODE_MAX_CALLS, int(args.get("max_calls", CODE_MODE_MAX_CALLS))))
        max_inline = max(256, min(32_768, int(args.get("max_inline_bytes", 4_096))))
        timeout_s = max(0.1, min(10.0, float(args.get("timeout_seconds", 5.0))))
        compiled = compile(self._validate_code_mode_ast(script), "<aegis.code_mode>", "exec")

        call_log: list[str] = []

        def sandboxed_call_tool(tool_name: str, tool_args: Mapping[str, Any] | None = None) -> dict[str, Any]:
            if len(call_log) >= max_calls:
                raise ExtensionError(f"aegis.code_mode call limit ({max_calls}) exceeded")
            if tool_name in {CODE_MODE_TOOL_NAME, "aegis.code_mode", "aegis_code_mode"}:
                raise ExtensionError("recursive aegis.code_mode calls are forbidden")
            tool_def = self.catalog.get(tool_name)
            if tool_def is None:
                raise ExtensionError(f"unknown hub tool in code_mode: {tool_name}")
            if not tool_def.read_only:
                raise ExtensionError(f"aegis.code_mode only permits read-only hub tools, rejected {tool_name}")
            call_log.append(tool_name)
            return tool_def.handler(dict(tool_args or {}), session)

        safe_builtins = {
            "abs": abs,
            "all": all,
            "any": any,
            "bool": bool,
            "dict": dict,
            "enumerate": enumerate,
            "float": float,
            "int": int,
            "isinstance": isinstance,
            "len": len,
            "list": list,
            "max": max,
            "min": min,
            "print": print,
            "range": range,
            "round": round,
            "set": set,
            "sorted": sorted,
            "str": str,
            "sum": sum,
            "tuple": tuple,
            "zip": zip,
        }
        sandbox_globals: dict[str, Any] = {
            "__builtins__": safe_builtins,
            "call_tool": sandboxed_call_tool,
            "json": json,
            "math": math,
            "re": re,
        }
        result_box: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

        def run_cell() -> None:
            stdout_buf = io.StringIO()
            try:
                with redirect_stdout(stdout_buf):
                    exec(compiled, sandbox_globals, sandbox_globals)
                out_obj = sandbox_globals.get("result", sandbox_globals.get("output"))
                result_box.put((True, (stdout_buf.getvalue(), out_obj)))
            except Exception as exc:
                result_box.put((False, f"{type(exc).__name__}: {exc}"))

        worker = threading.Thread(target=run_cell, name="aegis-code-mode-cell", daemon=True)
        worker.start()
        worker.join(timeout=timeout_s)
        if worker.is_alive():
            raise ExtensionError(f"aegis.code_mode timed out after {timeout_s}s")
        ok, outcome = result_box.get_nowait()
        if not ok:
            raise ExtensionError(str(outcome))
        stdout_text, out_obj = cast(tuple[str, object], outcome)

        combined_payload = json.dumps(
            {"stdout": stdout_text, "result": out_obj, "calls": call_log},
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        head_bytes, tail_bytes = _head_tail_40_60(max_inline)
        pruner = ToolResultPruner(max_inline_bytes=max_inline, head_bytes=head_bytes, tail_bytes=tail_bytes)
        pruned = pruner.prune(combined_payload)
        spill_handle = pruned.handle
        if pruned.pruned and spill_handle:
            self.slim._extra_artifacts[spill_handle] = combined_payload
        return {
            "schema": "aegis-code-mode-result-v1",
            "tool_calls": call_log,
            "call_count": len(call_log),
            "stdout": stdout_text[:4096],
            "result": out_obj if not pruned.pruned else None,
            "pruned": pruned.pruned,
            "artifact_handle": spill_handle,
            "compact_output": pruned.compact_text,
            "head_tail_ratio": "40/60",
            "original_bytes": pruned.original_bytes,
        }

    def _tool_artifact_read(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        handle = validate_compact_handle(args.get("handle"), "artifact handle")
        raw = self.slim.resolve_artifact(handle)
        if raw is None:
            raise ExtensionError(f"artifact handle not found: {handle}")
        offset = max(0, int(args.get("offset", 0)))
        limit = max(1, min(32_768, int(args.get("limit", 8_192))))
        chunk = raw[offset : offset + limit]
        return {
            "handle": handle,
            "offset": offset,
            "total_chars": len(raw),
            "has_more": offset + limit < len(raw),
            "content": chunk,
        }

    def _tool_patch_read(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        handle = validate_compact_handle(args.get("patch_handle"), "patch_handle")
        raw = self.delegation_adapter.get_patch(handle)
        if raw is None:
            raise ExtensionError(f"patch handle not found: {handle}")
        return {
            "patch_handle": handle,
            "diff_bytes": len(raw),
            "diff_text": raw.decode("utf-8", errors="replace"),
        }

    def _tool_audit_open_packet(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        for raw_rcpt in cast(Sequence[object], args.get("verified_receipts", [])):
            if isinstance(raw_rcpt, Mapping):
                rcpt_map = cast(Mapping[str, object], raw_rcpt)
                self.audit_ledger.record_verified_receipt(
                    str(rcpt_map["receipt_id"]),
                    output_digest=str(rcpt_map["output_digest"]),
                )
        for raw_obl in cast(Sequence[object], args.get("obligations", [])):
            if isinstance(raw_obl, Mapping):
                obl_map = cast(Mapping[str, object], raw_obl)
                self.audit_ledger.register_obligation(
                    str(obl_map["description"]),
                    required_receipt_ids=[
                        str(r) for r in cast(Sequence[object], obl_map.get("required_receipt_ids", []))
                    ],
                )
        packet = AdversarialAuditGate.blind_submission(
            spec_text=str(args["spec_text"]),
            diff_hunks=[str(x) for x in cast(Sequence[object], args.get("diff_hunks", []))],
            evidence_handles=[str(x) for x in cast(Sequence[object], args.get("evidence_handles", []))],
            raw_claims=[str(x) for x in cast(Sequence[object], args.get("raw_claims", []))],
            author_agent_id=cast(str | None, args.get("author_agent_id")),
        )
        total_auditors = int(args["total_auditors"])
        packet_id = f"pkt_{packet.submission_digest[:16]}_{uuid.uuid4().hex[:8]}"
        with self._lock:
            self._audit_packets[packet_id] = (packet, {}, total_auditors)
        return {
            "packet_id": packet_id,
            "submission_digest": packet.submission_digest,
            "spec_digest": packet.spec_digest,
            "diff_hunks": list(packet.diff_hunks),
            "evidence_handles": list(packet.evidence_handles),
            "sanitized_claims": list(packet.sanitized_claims),
            "total_auditors": total_auditors,
        }

    def _parse_audit_vote_payload(self, vote_map: Mapping[str, Any], submission_digest: str) -> AuditVote:
        findings: list[ChallengeFinding] = []
        fatal_ce = str(vote_map.get("fatal_counterexample", "")).strip()
        if fatal_ce:
            exit_code_val = vote_map.get("exit_code")
            findings.append(
                ChallengeFinding(
                    severity="FATAL_COUNTEREXAMPLE",
                    description=fatal_ce,
                    reproducible_check=str(vote_map.get("reproducible_check", "")),
                    exit_code=int(exit_code_val) if exit_code_val is not None else None,
                    output_digest=str(vote_map.get("output_digest", "")),
                )
            )
        raw_digests: object = vote_map.get("verified_receipt_digests", {})
        digest_pairs: list[tuple[str, str]] = []
        if isinstance(raw_digests, Mapping):
            digest_pairs = sorted((str(k), str(v)) for k, v in cast(Mapping[object, object], raw_digests).items())
        raw_role = str(vote_map.get("voter_role", "unspecified"))
        role = cast(
            Literal["auditor", "challenger", "verifier", "unspecified"],
            raw_role if raw_role in {"auditor", "challenger", "verifier"} else "unspecified",
        )
        return AuditVote(
            auditor_id=str(vote_map["auditor_id"]),
            submission_digest=submission_digest,
            approved=bool(vote_map["approved"]),
            verified_receipt_ids=tuple(
                str(r) for r in cast(Sequence[object], vote_map.get("verified_receipt_ids", []))
            ),
            findings=tuple(findings),
            verified_receipt_digests=tuple(digest_pairs),
            auditor_pubkey_hex=str(vote_map.get("auditor_pubkey_hex", "")),
            signature_hex=str(vote_map.get("signature_hex", "")),
            voter_role=role,
        )

    def _tool_audit_cast_vote(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        packet_id = str(args["packet_id"])
        voter_role = str(args["voter_role"])
        if voter_role not in {"auditor", "challenger", "verifier"}:
            raise ExtensionError("voter_role must be auditor, challenger, or verifier")
        with self._lock:
            entry = self._audit_packets.get(packet_id)
            if entry is None:
                raise ExtensionError(f"unknown audit packet_id: {packet_id}")
            packet, vote_map, total_auditors = entry
            vote = self._parse_audit_vote_payload(args, packet.submission_digest)
            if packet.is_author(vote.auditor_id):
                raise ExtensionError("author cannot vote on their own submission packet")
            vote.validate()
            candidate_votes = {**vote_map, vote.auditor_id: vote}
            verdict = self.audit_ledger.evaluate_consensus(
                packet=packet,
                votes=list(candidate_votes.values()),
                total_auditors=total_auditors,
                require_receipt_digests=True,
                require_structured_counterexample=True,
                require_signed_votes=True,
                require_distinct_author=True,
            )
            self._audit_packets[packet_id] = (packet, candidate_votes, total_auditors)
        return {
            "packet_id": packet_id,
            "vote_recorded_for": vote.auditor_id,
            "voter_role": vote.voter_role,
            "status": verdict.status,
            "admitted": verdict.admitted,
            "required_quorum": verdict.required_quorum,
            "approved_votes": verdict.approved_votes,
            "missing_obligations": list(verdict.missing_obligation_ids),
            "ledger_digest": verdict.ledger_digest,
        }

    def _tool_audit_evaluate(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        packet = AdversarialAuditGate.blind_submission(
            spec_text=str(args["spec_text"]),
            diff_hunks=[str(x) for x in cast(Sequence[object], args.get("diff_hunks", []))],
            evidence_handles=[str(x) for x in cast(Sequence[object], args.get("evidence_handles", []))],
            raw_claims=[str(x) for x in cast(Sequence[object], args.get("raw_claims", []))],
            author_agent_id=cast(str | None, args.get("author_agent_id")),
        )
        votes: list[AuditVote] = []
        for raw_vote in cast(Sequence[object], args.get("votes", [])):
            if not isinstance(raw_vote, Mapping):
                continue
            votes.append(self._parse_audit_vote_payload(cast(Mapping[str, Any], raw_vote), packet.submission_digest))
        verdict = self.audit_ledger.evaluate_consensus(
            packet=packet,
            votes=votes,
            total_auditors=int(args["total_auditors"]),
        )
        return {
            "status": verdict.status,
            "admitted": verdict.admitted,
            "required_quorum": verdict.required_quorum,
            "approved_votes": verdict.approved_votes,
            "missing_obligations": list(verdict.missing_obligation_ids),
            "ledger_digest": verdict.ledger_digest,
        }

    def _tool_harness_snippet(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        harness = str(args["harness"])
        server_id = str(args.get("server_id", "aegis-cognition"))
        return {
            "harness": harness,
            "config_snippet": render_harness_mcp_config_snippet(harness, server_id=server_id),
        }

    def _tool_delegate_harness(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        outcome = self.delegation_adapter.delegate(
            str(args["harness"]),
            str(args["prompt"]),
            timeout_seconds=float(args.get("timeout_seconds", 60.0)),
        )
        return outcome.as_dict()

    def handle_jsonrpc_message(
        self,
        request: Mapping[str, Any],
        *,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Process one JSON-RPC 2.0 request/notification and return `(response_or_none, notifications)`."""

        session = self._get_or_create_session(session_id)
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        params: Mapping[str, Any] = cast(Mapping[str, Any], raw_params) if isinstance(raw_params, Mapping) else {}
        if type(method) is not str:
            if req_id is None:
                return (None, [])
            return (
                {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "invalid JSON-RPC method"}},
                [],
            )

        # Notifications (no `id`)
        if req_id is None:
            return (None, [])

        if method == "initialize":
            requested_version = str(params.get("protocolVersion", "2025-11-25"))
            selected_version = (
                requested_version
                if requested_version in MCP_INTEROP_PROTOCOL_VERSIONS
                else MCP_INTEROP_PROTOCOL_VERSIONS[0]
            )
            session.negotiated_version = selected_version
            client_info: object = params.get("clientInfo")
            if isinstance(client_info, Mapping):
                cname = str(cast(Mapping[object, object], client_info).get("name", "")).strip()
                session.client_name = cname[:128]
                if "claude" in cname.casefold():
                    session.response_budget_bytes = CLAUDE_CODE_RESPONSE_BYTES
                else:
                    session.response_budget_bytes = 256 * 1024
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": selected_version,
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {
                            "name": AEGIS_MCP_SERVER_NAME,
                            "version": AEGIS_MCP_SERVER_VERSION,
                        },
                    },
                },
                [],
            )

        if method == "ping":
            return ({"jsonrpc": "2.0", "id": req_id, "result": {}}, [])

        if method == "tools/list":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self.catalog.visible_descriptors(session)},
                },
                [],
            )

        if method == "tools/call":
            tool_name = params.get("name")
            raw_args = params.get("arguments", {})
            if type(tool_name) is not str or not isinstance(raw_args, Mapping):
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "invalid tools/call parameters"},
                    },
                    [],
                )
            tool_def = self.catalog.get(tool_name)
            if tool_def is None:
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"unknown tool: {tool_name}"},
                    },
                    [],
                )
            try:
                output = tool_def.handler(cast(Mapping[str, Any], raw_args), session)
                cap_override = (
                    session.response_budget_bytes
                    if session.client_name and "claude" in session.client_name.casefold()
                    else None
                )
                formatted = self.slim.format(output, max_total_bytes=cap_override)
            except Exception as error:
                formatted = {
                    "content": [{"type": "text", "text": f"{type(error).__name__}: {error}"}],
                    "isError": True,
                }
            notifications = list(session.pending_notifications)
            session.pending_notifications.clear()
            return ({"jsonrpc": "2.0", "id": req_id, "result": formatted}, notifications)

        return (
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"method not found: {method}"},
            },
            [],
        )

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        """Run synchronous newline-delimited JSON-RPC MCP loop over `stdio`."""

        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        session_id = f"stdio-{uuid.uuid4().hex[:12]}"
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                decoded = json.loads(line)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
                out_stream.write(json.dumps(err, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue
            if not isinstance(decoded, Mapping):
                continue
            response, notifications = self.handle_jsonrpc_message(
                cast(Mapping[str, Any], decoded), session_id=session_id
            )
            for note in notifications:
                out_stream.write(json.dumps(note, ensure_ascii=False, separators=(",", ":")) + "\n")
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()

    @contextmanager
    def serve_loopback_http(self, *, host: str = "127.0.0.1", port: int = 0) -> Generator[str]:
        """Start a bounded loopback-only Streamable HTTP MCP endpoint, yielding its URL."""

        try:
            addr = ipaddress.ip_address(host)
        except ValueError as error:
            raise ExtensionError("MCP HTTP server host must be an explicit IP literal") from error
        if not addr.is_loopback:
            raise ExtensionError("AegisMcpServer HTTP transport is restricted to loopback addresses")

        hub = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_DELETE(self) -> None:
                self.send_response(204)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 4 * 1024 * 1024:
                    self.send_response(400)
                    self.end_headers()
                    return
                body = self.rfile.read(length)
                try:
                    payload = json.loads(body.decode("utf-8"))
                except UnicodeDecodeError, json.JSONDecodeError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if not isinstance(payload, Mapping):
                    self.send_response(400)
                    self.end_headers()
                    return
                sid = self.headers.get("Mcp-Session-Id") or f"http-{uuid.uuid4().hex[:12]}"
                response, _notes = hub.handle_jsonrpc_message(cast(Mapping[str, Any], payload), session_id=sid)
                if response is None:
                    self.send_response(202)
                    self.send_header("Mcp-Session-Id", sid)
                    self.end_headers()
                    return
                encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Mcp-Session-Id", sid)
                self.end_headers()
                self.wfile.write(encoded)

        httpd = http.server.ThreadingHTTPServer((host, port), _Handler)
        bound_host, bound_port = httpd.server_address[:2]
        thread = threading.Thread(target=httpd.serve_forever, name="aegis-mcp-http", daemon=True)
        thread.start()
        try:
            yield f"http://{bound_host}:{bound_port}/mcp"
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2.0)


__all__ = [
    "AEGIS_MCP_SERVER_NAME",
    "AEGIS_MCP_SERVER_VERSION",
    "CLAUDE_CODE_RESPONSE_BYTES",
    "CODE_MODE_TOOL_NAME",
    "AegisAcpClient",
    "AegisAcpServer",
    "AegisMcpServer",
    "HarnessDelegationAdapter",
    "HarnessDelegationResult",
    "HubToolDefinition",
    "ProgressiveToolCatalog",
    "SlimMcpResponse",
    "render_harness_mcp_config_snippet",
]
