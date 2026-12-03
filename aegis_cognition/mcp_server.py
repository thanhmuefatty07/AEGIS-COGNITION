"""Bidirectional `aegis-mcp` Hub Server & Isolated Multi-Harness Delegation Adapters.

Exposes AEGIS-COGNITION's Memory Hypergraph, `AIP-v2` Multi-Agent Team Bus,
`<goal_round>` anti-drift driver, `AdversarialAuditGate`, and isolated
`DisposableWorktree` harness delegation over standard MCP `stdio` and
loopback-only `streamable-http` (`127.0.0.1` / `::1`).
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
import hmac
import http.server
import ipaddress
import json
import math
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Literal, TextIO, cast
from urllib.parse import urlsplit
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
    Agw2Mode,
    HypergraphEdgeSpec,
    HypergraphEngine,
    HypergraphNodeSpec,
    NodeKindLiteral,
    ProvenanceKind,
)
from .subagents import AgentCoordinationError
from .team_protocol import (
    AdversarialAuditGate,
    AuditCoverageLedger,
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
from .verification.gate import (
    check_security_boundaries,
    evaluate_closure_status,
    plan_verification_obligations,
    run_benchmark_gate,
    verify_change_gate,
)
from .verification.store import default_verification_db_path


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
        "graph_query",
        "graph_impact",
        "graph_path",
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
    untrusted: bool = False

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
        untrusted: bool = False,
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
            untrusted=untrusted,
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
        if norm in {"claude_code", "antigravity", "cursor"} and prompt.lstrip().startswith("-"):
            raise ExtensionError(f"delegation prompt for {norm} must not begin with '-' option prefix")
        if norm == "claude_code":
            exe = executable_override or "claude"
            return (exe, "-p", prompt, "--output-format", "json")
        if norm == "codex":
            exe = executable_override or "codex"
            return (exe, "exec", "--json", "--ephemeral", "--", prompt)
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
        return (exe, "run", "--non-interactive", "--", prompt)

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


class _SafeCodeModeNamespace:
    """Immutable allowlisted helper namespace that exposes zero live Python module objects."""

    __slots__ = ("_entries",)

    def __init__(self, entries: Mapping[str, object]) -> None:
        object.__setattr__(self, "_entries", dict(entries))

    def __getattr__(self, name: str) -> object:
        if name.startswith("_"):
            raise AttributeError(f"private attribute access denied: {name!r}")
        entries = cast(dict[str, object], object.__getattribute__(self, "_entries"))
        if name not in entries:
            raise AttributeError(f"disallowed helper attribute: {name!r}")
        return entries[name]

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("sandbox namespace is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("sandbox namespace is immutable")

    def __dir__(self) -> list[str]:
        entries = cast(dict[str, object], object.__getattribute__(self, "_entries"))
        return sorted(entries)


_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^][A-Za-z0-9._/\-~^]{0,127}$")
_CARGO_FLAG_WITH_VALUE = frozenset({"-p", "--package", "--test", "--bin", "--features", "-j", "--jobs", "--build-jobs"})
_CARGO_FLAG_NO_VALUE = frozenset(
    {
        "--lib",
        "--bins",
        "--tests",
        "--doc",
        "--no-default-features",
        "--all-features",
        "--locked",
        "--offline",
        "--workspace",
        "--release",
        "--",
    }
)
_CARGO_FORBIDDEN_PREFIXES = (
    "--manifest-path",
    "--output-path",
    "--config",
    "--target-dir",
    "--out-dir",
    "--lcov",
    "--html",
    "--json",
    "--cobertura",
    "--text",
    "--rustc",
    "--rustdoc",
    "-Z",
    "--remap-path-prefix",
)


def _validate_loopback_host_header(raw_hosts: list[str] | None, bound_port: int) -> bool:
    if not raw_hosts or len(raw_hosts) != 1:
        return False
    value = raw_hosts[0].strip()
    if not value or any(ch.isspace() or ch in "/\\@?" for ch in value):
        return False
    if value.startswith("["):
        if "]" not in value:
            return False
        host_part, rest = value[1:].split("]", 1)
        if host_part != "::1":
            return False
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return False
            return int(rest[1:]) == bound_port
        return True
    if ":" in value:
        host_part, port_part = value.rsplit(":", 1)
        if not port_part.isdigit() or int(port_part) != bound_port:
            return False
    else:
        host_part = value
    return host_part.casefold() in {"127.0.0.1", "localhost"}


def _validate_loopback_origin_header(raw_origins: list[str] | None, bound_port: int) -> bool:
    if not raw_origins:
        return True
    if len(raw_origins) != 1:
        return False
    origin = raw_origins[0].strip()
    if not origin or origin.casefold() == "null":
        return False
    parsed = urlsplit(origin)
    if parsed.scheme != "http" or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").casefold()
    if hostname not in {"127.0.0.1", "localhost", "::1"}:
        return False
    return parsed.port == bound_port


def _validate_workspace_confined_path(
    workspace_root: Path,
    raw_path: str,
    *,
    field_name: str,
    allow_absolute_inside: bool = False,
) -> str:
    text = raw_path.strip()
    if not text or "\x00" in text or "\n" in text or "\r" in text:
        raise ExtensionError(f"{field_name} must be a non-empty single-line path")
    if text.startswith("-"):
        raise ExtensionError(f"{field_name} must not start with '-' option prefix: {text!r}")
    candidate = Path(text)
    if candidate.is_absolute():
        if not allow_absolute_inside:
            raise ExtensionError(f"{field_name} must be workspace-relative: {text!r}")
        full_path = candidate
    else:
        if any(part == ".." for part in candidate.parts) or ":" in candidate.parts[0]:
            raise ExtensionError(f"{field_name} must not traverse outside workspace: {text!r}")
        full_path = workspace_root / candidate
    # Reject symlinks anywhere along the target path inside the workspace
    if full_path.is_symlink():
        raise ExtensionError(f"{field_name} must not be a symlink: {text!r}")
    try:
        resolved = full_path.resolve()
        ws_resolved = workspace_root.resolve()
    except OSError as error:
        raise ExtensionError(f"{field_name} cannot be resolved safely: {text!r}") from error
    if not resolved.is_relative_to(ws_resolved):
        raise ExtensionError(f"{field_name} escapes workspace_root: {text!r}")
    rel = resolved.relative_to(ws_resolved).as_posix()
    return rel or "."


def _validate_pytest_target_arg(workspace_root: Path, raw_target: str) -> str:
    text = raw_target.strip()
    if not text or "\x00" in text or "\n" in text or "\r" in text:
        raise ExtensionError("test_target must be non-empty single-line text")
    if text.startswith("-"):
        raise ExtensionError(f"test_target must not inject CLI flags: {text!r}")
    path_part, sep, node_part = text.partition("::")
    if not path_part or path_part.startswith("-"):
        raise ExtensionError(f"test_target path must be non-empty and not a flag: {text!r}")
    if sep and (not node_part or node_part.startswith("-") or "\x00" in node_part):
        raise ExtensionError(f"test_target nodeid is invalid: {text!r}")
    rel_path = _validate_workspace_confined_path(workspace_root, path_part, field_name="test_target")
    return f"{rel_path}::{node_part}" if sep else rel_path


def _validate_cargo_args_list(raw_args: Sequence[str]) -> list[str]:
    validated: list[str] = []
    expect_value = False
    after_double_dash = False
    for item in raw_args:
        arg = item.strip()
        if not arg or "\x00" in arg or "\n" in arg or "\r" in arg:
            raise ExtensionError("cargo_args entries must be non-empty single-line strings")
        lower = arg.casefold()
        for bad in _CARGO_FORBIDDEN_PREFIXES:
            if lower == bad.casefold() or lower.startswith(bad.casefold() + "="):
                raise ExtensionError(f"disallowed cargo flag in cargo_args: {arg!r}")
        if after_double_dash:
            if arg.startswith("-"):
                raise ExtensionError(f"disallowed test-runner flag after '--' in cargo_args: {arg!r}")
            if ".." in Path(arg).parts or Path(arg).is_absolute():
                raise ExtensionError(f"invalid filter token in cargo_args: {arg!r}")
            validated.append(arg)
            continue
        if expect_value:
            if arg.startswith("-") or ".." in Path(arg).parts or Path(arg).is_absolute():
                raise ExtensionError(f"invalid value in cargo_args: {arg!r}")
            validated.append(arg)
            expect_value = False
            continue
        if arg == "--":
            after_double_dash = True
            validated.append(arg)
            continue
        if arg in _CARGO_FLAG_NO_VALUE:
            validated.append(arg)
            continue
        if arg in _CARGO_FLAG_WITH_VALUE:
            validated.append(arg)
            expect_value = True
            continue
        if "=" in arg:
            flag, val = arg.split("=", 1)
            if flag in _CARGO_FLAG_WITH_VALUE and val and not val.startswith("-") and ".." not in Path(val).parts:
                validated.append(arg)
                continue
        raise ExtensionError(f"disallowed or unsupported cargo_args token: {arg!r}")
    if expect_value:
        raise ExtensionError("cargo_args ends with a flag expecting a value")
    return validated


def _validate_git_base_ref(raw_ref: str) -> str:
    ref = raw_ref.strip()
    if (
        not ref
        or ref.startswith("-")
        or ".." in ref
        or "//" in ref
        or "@{" in ref
        or not _SAFE_GIT_REF_RE.fullmatch(ref)
    ):
        raise ExtensionError(f"invalid git base_ref: {raw_ref!r}")
    return ref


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
        audit_coverage: AuditCoverageLedger | None = None,
        delegation_adapter: HarnessDelegationAdapter | None = None,
        catalog_mode: Literal["full", "hot-cold"] = "hot-cold",
        verification_db_path: Path | None = None,
        trusted_auditor_keys: Mapping[str, str] | None = None,
    ) -> None:
        self.workspace_root = (workspace_root or Path.cwd()).resolve()
        self.verification_db_path = (
            verification_db_path.expanduser().resolve()
            if verification_db_path is not None
            else default_verification_db_path(self.workspace_root)
        )
        self.hypergraph = hypergraph or HypergraphEngine()
        self.task_board = task_board or SharedTaskDeltaBoard()
        self.goal_driver = goal_driver or GoalRoundDriver(
            "aegis-root-goal",
            "Maintain coherent multi-agent verification and hypergraph memory invariants.",
        )
        self.audit_ledger = audit_ledger or ReconstructionObligationLedger()
        self.audit_coverage = audit_coverage or AuditCoverageLedger()
        self.delegation_adapter = delegation_adapter or HarnessDelegationAdapter(self.workspace_root)
        self.catalog = ProgressiveToolCatalog(mode=catalog_mode)
        self.slim = SlimMcpResponse()
        self._sessions: dict[str, _McpSessionState] = {}
        self._audit_packets: dict[str, tuple[BlindedAuditPacket, dict[str, AuditVote], int]] = {}
        self._audit_submissions: dict[str, dict[str, Any]] = {}
        self._trusted_auditor_keys: dict[str, str] = {}
        self._pinned_auditor_pubkeys: dict[str, str] = {}
        if trusted_auditor_keys:
            for aid, pk_hex in trusted_auditor_keys.items():
                self.register_trusted_auditor_key(aid, pk_hex)
        self._external_to_int_id: dict[str, int] = {}
        self._int_to_external_id: dict[int, str] = {}
        self._next_node_id = max(self.hypergraph.nodes.keys(), default=0) + 1
        self._next_edge_id = max(self.hypergraph.hyperedges.keys(), default=0) + 1
        self._lock = threading.RLock()
        self._register_builtin_tools()

    def register_trusted_auditor_key(self, auditor_id: str, pubkey_hex: str) -> None:
        """Pin an auditor identity to a server-trusted Ed25519 public key (host-only API)."""

        clean_id = auditor_id.strip().casefold()
        clean_pk = pubkey_hex.strip().casefold()
        if not clean_id or len(clean_pk) != 64 or any(c not in "0123456789abcdef" for c in clean_pk):
            raise ExtensionError("trusted auditor key requires non-empty auditor_id and 64-hex Ed25519 pubkey")
        self._trusted_auditor_keys[clean_id] = clean_pk
        self._pinned_auditor_pubkeys[clean_id] = clean_pk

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
            untrusted=True,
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
            untrusted=True,
            handler=self._tool_hypergraph_blast_radius,
        )
        # Hot-3 agent-only @agw2 graph tools (< 1.8 KiB total schema)
        self.catalog.register(
            name="graph_query",
            description="Query memory graph and return compact zero-visualization @agw2 subgraph.",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 50},
                    "depth": {"type": "integer", "minimum": 0, "maximum": 4},
                    "mode": {"type": "string", "enum": ["compact", "full"]},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32768},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_query,
        )
        self.catalog.register(
            name="graph_impact",
            description="Compute blast radius for changed files as @agw2 subgraph.",
            input_schema={
                "type": "object",
                "properties": {
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "max_hops": {"type": "integer", "minimum": 1, "maximum": 6},
                    "mode": {"type": "string", "enum": ["compact", "full"]},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32768},
                },
                "required": ["changed_files"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_impact,
        )
        self.catalog.register(
            name="graph_path",
            description="Find shortest provenance-valid path between two graph nodes as @agw2.",
            input_schema={
                "type": "object",
                "properties": {
                    "source_id": {"type": "string"},
                    "target_id": {"type": "string"},
                    "max_hops": {"type": "integer", "minimum": 1, "maximum": 12},
                    "mode": {"type": "string", "enum": ["compact", "full"]},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32768},
                },
                "required": ["source_id", "target_id"],
                "additionalProperties": False,
            },
            hot=True,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_path,
        )
        # Cold-6 agent-only @agw2 graph tools (activated on demand via aegis_discover_tools)
        self.catalog.register(
            name="graph_node",
            description="Inspect a single graph node metadata record by ID.",
            input_schema={
                "type": "object",
                "properties": {"node_id": {"type": "string"}},
                "required": ["node_id"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_node,
        )
        self.catalog.register(
            name="graph_neighbors",
            description="Return k-hop neighborhood around a graph node in @agw2 wire format.",
            input_schema={
                "type": "object",
                "properties": {
                    "node_id": {"type": "string"},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 4},
                    "mode": {"type": "string", "enum": ["compact", "full"]},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32768},
                },
                "required": ["node_id"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_neighbors,
        )
        self.catalog.register(
            name="graph_community",
            description="Return a Leiden community subgraph in @agw2 wire format.",
            input_schema={
                "type": "object",
                "properties": {
                    "community_id": {"type": "integer", "minimum": 1},
                    "mode": {"type": "string", "enum": ["compact", "full"]},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32768},
                },
                "required": ["community_id"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_community,
        )
        self.catalog.register(
            name="graph_sync",
            description="Incrementally sync workspace AST files into the stateful memory graph.",
            input_schema={
                "type": "object",
                "properties": {
                    "exclude_globs": {"type": "array", "items": {"type": "string"}},
                    "max_files": {"type": "integer", "minimum": 1, "maximum": 10000},
                    "changed_paths": {"type": "array", "items": {"type": "string"}},
                },
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            untrusted=True,
            handler=self._tool_graph_sync,
        )
        self.catalog.register(
            name="graph_reflect",
            description="Record corroborating, contradicting, or query-scoped dead_end reflection on a graph node.",
            input_schema={
                "type": "object",
                "properties": {
                    "node_id": {"type": "string"},
                    "supporting": {"type": "boolean"},
                    "query": {"type": "string"},
                    "dead_end": {"type": "boolean"},
                },
                "required": ["node_id", "supporting"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            untrusted=True,
            handler=self._tool_graph_reflect,
        )
        self.catalog.register(
            name="graph_stats",
            description="Return compact graph node, edge, community, and reflection counts.",
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            untrusted=True,
            handler=self._tool_graph_stats,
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
                    "coverage_scopes": {"type": "array", "items": {"type": "string"}},
                    "promotion_mode": {"type": "boolean"},
                    "total_auditors": {"type": "integer", "minimum": 1},
                    "votes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "auditor_id": {"type": "string"},
                                "approved": {"type": "boolean"},
                                "scope_id": {"type": "string"},
                                "verified_receipt_ids": {"type": "array", "items": {"type": "string"}},
                                "verified_receipt_digests": {
                                    "type": "object",
                                    "additionalProperties": {"type": "string"},
                                },
                                "auditor_pubkey_hex": {"type": "string"},
                                "signature_hex": {"type": "string"},
                                "fatal_counterexample": {"type": "string"},
                                "reproducible_check": {"type": "string"},
                                "exit_code": {"type": "integer"},
                                "output_digest": {"type": "string"},
                                "findings": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "severity": {"type": "string"},
                                            "description": {"type": "string"},
                                            "reproducible_check": {"type": "string"},
                                            "verdict": {"type": "string"},
                                            "fingerprint": {"type": "string"},
                                            "scope_id": {"type": "string"},
                                            "trace": {"type": "array", "items": {"type": "string"}},
                                            "conditions": {"type": "array", "items": {"type": "string"}},
                                        },
                                    },
                                },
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
            name="aegis_audit_submit",
            description="Register a blinded submission bound to the author session for independent auditor voting.",
            input_schema={
                "type": "object",
                "properties": {
                    "spec_text": {"type": "string"},
                    "diff_hunks": {"type": "array", "items": {"type": "string"}},
                    "evidence_handles": {"type": "array", "items": {"type": "string"}},
                    "raw_claims": {"type": "array", "items": {"type": "string"}},
                    "author_agent_id": {"type": "string"},
                    "total_auditors": {"type": "integer", "minimum": 2},
                },
                "required": ["spec_text", "author_agent_id", "total_auditors"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_audit_submit,
        )
        self.catalog.register(
            name="aegis_audit_vote",
            description="Record an independent auditor vote (auditor_session_id != author_session_id) on a submission.",
            input_schema={
                "type": "object",
                "properties": {
                    "submission_id": {"type": "string"},
                    "auditor_id": {"type": "string"},
                    "approved": {"type": "boolean"},
                    "verified_receipt_ids": {"type": "array", "items": {"type": "string"}},
                    "verified_receipt_digests": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    },
                    "fatal_counterexample": {"type": "string"},
                    "reproducible_check": {"type": "string"},
                },
                "required": ["submission_id", "auditor_id", "approved"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_audit_vote,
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
        # 5 AESE Mechanical Enforcement Gateway Tools (ENFORCED by default, compact schemas <= 13 KiB)
        self.catalog.register(
            name="aese_plan_obligations",
            description="Create a durable AESE verification session and plan semantic + security obligations for changed files.",
            input_schema={
                "type": "object",
                "properties": {
                    "task_description": {"type": "string", "minLength": 1, "maxLength": 2048},
                    "expected_behavior": {"type": "string", "minLength": 1, "maxLength": 2048},
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "test_files": {"type": "array", "items": {"type": "string"}},
                    "enforcement_mode": {"type": "string", "enum": ["ENFORCED", "SHADOW"]},
                },
                "required": ["task_description", "expected_behavior"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_aese_plan_obligations,
        )
        self.catalog.register(
            name="aese_verify_change",
            description="Run pipe-bound SUT coverage, zero-skip, delta-mutation, optional Red-Green & JUnit parity, and persist proofs.",
            input_schema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "task_description": {"type": "string"},
                    "expected_behavior": {"type": "string"},
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "test_targets": {"type": "array", "items": {"type": "string"}},
                    "changed_lines": {
                        "type": "object",
                        "additionalProperties": {"type": "array", "items": {"type": "integer", "minimum": 1}},
                    },
                    "run_mutation_gate": {"type": "boolean"},
                    "run_red_green": {"type": "boolean"},
                    "run_rust_coverage": {"type": "boolean"},
                    "cargo_args": {"type": "array", "items": {"type": "string"}},
                    "base_ref": {"type": "string"},
                    "baseline_junit_xml": {"type": "string"},
                    "max_mutants": {"type": "integer", "minimum": 1, "maximum": 15},
                    "timeout_seconds": {"type": "number", "minimum": 1.0, "maximum": 600.0},
                    "enforcement_mode": {"type": "string", "enum": ["ENFORCED", "SHADOW"]},
                },
                "required": ["changed_files", "test_targets"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=False,
            handler=self._tool_aese_verify_change,
        )
        self.catalog.register(
            name="aese_benchmark_gate",
            description="Run anti-toy Python/Rust benchmark linter plus Benchmark Protocol V3 paired/validator/SUT-canary checks.",
            input_schema={
                "type": "object",
                "properties": {
                    "target_paths": {"type": "array", "items": {"type": "string"}},
                    "validator_exit_code": {"type": "integer"},
                    "canary_ratio": {"type": "number"},
                    "output_digests": {"type": "array", "items": {"type": "string"}},
                    "v3_evidence_path": {"type": "string"},
                    "v3_evidence": {"type": "object"},
                    "require_v3_evidence": {"type": "boolean"},
                    "run_canary_self_test": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_aese_benchmark_gate,
        )
        self.catalog.register(
            name="aese_closure_status",
            description="Verify durable SQLite WAL ledger hash chain and fail-closed requirement/obligation closure for a session.",
            input_schema={
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "minLength": 1},
                    "require_enforced": {"type": "boolean"},
                },
                "required": ["session_id"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_aese_closure_status,
        )
        self.catalog.register(
            name="aese_security_boundary_check",
            description="Check changed files for security boundaries, offline adversarial vectors, canary leak guard, Cargo hijacks, and paired tests.",
            input_schema={
                "type": "object",
                "properties": {
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "test_files": {"type": "array", "items": {"type": "string"}},
                    "check_cargo_config": {"type": "boolean"},
                    "run_adversarial_corpus": {"type": "boolean"},
                    "run_canary_leak_guard": {"type": "boolean"},
                },
                "required": ["changed_files"],
                "additionalProperties": False,
            },
            hot=False,
            read_only=True,
            handler=self._tool_aese_security_boundary_check,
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
            added_nodes: list[HypergraphNodeSpec] = []
            reflect_steps: list[tuple[int, int, int]] = []
            for item_raw in raw_nodes:
                if not isinstance(item_raw, Mapping) or "node_id" not in item_raw or "label" not in item_raw:
                    continue
                item = cast(Mapping[str, Any], item_raw)
                nid = self._resolve_or_assign_node_id(str(item["node_id"]))
                raw_kind = str(item.get("kind", "concept")).strip().casefold()
                kind = cast(NodeKindLiteral, raw_kind if raw_kind in valid_kinds else "concept")
                src_file = str(item.get("source_file", "")).strip() or None
                spec = HypergraphNodeSpec(
                    node_id=nid,
                    label=str(item["label"]),
                    kind=kind,
                    summary=str(item.get("content", item["label"])),
                    source_file=src_file,
                )
                self.hypergraph.upsert_node(spec)
                added_nodes.append(spec)
                corr = int(cast(int | float | str, item.get("corroboration_count", 0)))
                now_ms = int(time.time() * 1000)
                capped_corr = max(0, min(corr, 8))
                for step in range(capped_corr):
                    self.hypergraph.record_reflect(nid, supporting=True, observed_at_ms=now_ms + step)
                if capped_corr > 0:
                    reflect_steps.append((nid, capped_corr, now_ms))
                ingested_nodes += 1

            ingested_edges = 0
            added_edges: list[HypergraphEdgeSpec] = []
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
                edge_spec = HypergraphEdgeSpec(
                    hyperedge_id=eid,
                    relation=str(edge["relation"]),
                    sources=(src_id,),
                    targets=(tgt_id,),
                    provenance=prov,
                )
                self.hypergraph.upsert_edge(edge_spec)
                added_edges.append(edge_spec)
                ingested_edges += 1

            if self.hypergraph.has_native_handle and (added_nodes or added_edges):
                self.hypergraph.upsert_delta_native(
                    nodes=added_nodes,
                    edges=added_edges,
                    deduplicate=True,
                    recluster=True,
                )
                for nid, count, base_ms in reflect_steps:
                    for step in range(count):
                        self.hypergraph.record_reflect_native(nid, supporting=True, observed_at_ms=base_ms + step)

            # Persist canonical dedup + Leiden cluster state ONCE on ingest
            report = self.hypergraph.analyze(deduplicate=True, cluster_leiden=True)
            for comm in report.get("communities", []):
                cid = int(comm["community_id"])
                for member_id in comm.get("node_ids", []):
                    node_obj = self.hypergraph.nodes.get(int(member_id))
                    if node_obj is not None:
                        node_obj.community_id = cid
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
                deduplicate=False,
                cluster_leiden=False,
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
                deduplicate=False,
                cluster_leiden=False,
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

    def _parse_agw2_mode(self, raw: object) -> Agw2Mode:
        return "full" if str(raw or "compact").strip().lower() in {"f", "full"} else "compact"

    def _resolve_existing_node_id(self, raw_id: str) -> int:
        key = raw_id.strip()
        if key in self._external_to_int_id:
            return self._external_to_int_id[key]
        if key.isdigit():
            cand = int(key)
            if cand in self.hypergraph.nodes:
                return cand
            if self.hypergraph.has_native_handle and self.hypergraph.node_native(cand) is not None:
                return cand
        raise ExtensionError(f"unknown graph node_id: {raw_id!r}")

    def _tool_graph_query(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        query = str(args["query"])
        top_k = int(args.get("top_k", 8))
        depth = int(args.get("depth", 1))
        mode = self._parse_agw2_mode(args.get("mode", "compact"))
        max_tokens_raw = args.get("max_tokens")
        max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        with self._lock:
            return self.hypergraph.query_agw2(
                query,
                top_k=top_k,
                depth=depth,
                mode=mode,
                max_tokens=max_tokens,
            )

    def _tool_graph_impact(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        changed = [str(p) for p in args.get("changed_files", [])]
        max_hops = int(args.get("max_hops", 3))
        mode = self._parse_agw2_mode(args.get("mode", "compact"))
        max_tokens_raw = args.get("max_tokens")
        max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        with self._lock:
            return self.hypergraph.impact_agw2(
                changed,
                max_hops=max_hops,
                mode=mode,
                max_tokens=max_tokens,
            )

    def _tool_graph_path(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        max_hops = int(args.get("max_hops", 6))
        mode = self._parse_agw2_mode(args.get("mode", "compact"))
        max_tokens_raw = args.get("max_tokens")
        max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        with self._lock:
            src = self._resolve_existing_node_id(str(args["source_id"]))
            dst = self._resolve_existing_node_id(str(args["target_id"]))
            return self.hypergraph.path_agw2(
                src,
                dst,
                max_hops=max_hops,
                mode=mode,
                max_tokens=max_tokens,
            )

    def _tool_graph_node(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        with self._lock:
            nid = self._resolve_existing_node_id(str(args["node_id"]))
            info = self.hypergraph.node_native(nid)
            if info is None:
                raise ExtensionError(f"unknown graph node_id: {args['node_id']!r}")
            return {
                "node_id": self._int_to_external_id.get(nid, str(nid)),
                "label": info["label"],
                "kind": info["kind"],
                "source_file": info.get("source_file"),
                "summary": info.get("summary", ""),
                "community_id": info.get("community_id"),
                "lifecycle_rank": info.get("lifecycle_rank", 1),
                "authority": info.get("authority", "python_fallback"),
            }

    def _tool_graph_neighbors(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        depth = int(args.get("depth", 1))
        mode = self._parse_agw2_mode(args.get("mode", "compact"))
        max_tokens_raw = args.get("max_tokens")
        max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        with self._lock:
            nid = self._resolve_existing_node_id(str(args["node_id"]))
            return self.hypergraph.neighbors_agw2_native(
                nid,
                depth=depth,
                mode=mode,
                max_tokens=max_tokens,
            )

    def _tool_graph_community(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        cid = int(args["community_id"])
        mode = self._parse_agw2_mode(args.get("mode", "compact"))
        max_tokens_raw = args.get("max_tokens")
        max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        with self._lock:
            return self.hypergraph.community_agw2_native(
                cid,
                mode=mode,
                max_tokens=max_tokens,
            )

    def _tool_graph_sync(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        excludes = [str(g) for g in cast(Sequence[object], args.get("exclude_globs", []))]
        max_files = int(args.get("max_files", 2_000))
        changed_raw = args.get("changed_paths")
        changed_paths = (
            [str(p) for p in cast(Sequence[object], changed_raw)]
            if isinstance(changed_raw, Sequence) and not isinstance(changed_raw, (str, bytes))
            else None
        )
        with self._lock:
            return self.hypergraph.sync_workspace_native(
                self.workspace_root,
                exclude_globs=excludes,
                max_files=max_files,
                changed_paths=changed_paths,
            )

    def _tool_graph_reflect(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        with self._lock:
            nid = self._resolve_existing_node_id(str(args["node_id"]))
            supporting = bool(args["supporting"])
            query = cast(str | None, args.get("query"))
            dead_end = bool(args.get("dead_end", False))
            return self.hypergraph.record_reflect_native(
                nid,
                supporting=supporting,
                query=query,
                dead_end=dead_end,
            )

    def _tool_graph_stats(self, _args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        with self._lock:
            return self.hypergraph.stats_native()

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
                "bytearray",
                "bytes",
                "callable",
                "classmethod",
                "compile",
                "copyright",
                "credits",
                "delattr",
                "dir",
                "eval",
                "exec",
                "exit",
                "format",
                "getattr",
                "globals",
                "hasattr",
                "help",
                "id",
                "input",
                "issubclass",
                "license",
                "locals",
                "memoryview",
                "object",
                "open",
                "property",
                "quit",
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
                "codecs",
                "sys",
                "os",
                "modules",
            }
        )
        disallowed_nodes = (
            ast.Import,
            ast.ImportFrom,
            ast.Global,
            ast.Nonlocal,
            ast.ClassDef,
            ast.AsyncFunctionDef,
            ast.Await,
            ast.AsyncFor,
            ast.AsyncWith,
            ast.With,
            ast.Delete,
            ast.Yield,
            ast.YieldFrom,
            ast.Match,
            ast.MatchClass,
            ast.MatchAs,
            ast.MatchMapping,
            ast.MatchSequence,
            ast.MatchStar,
            ast.MatchOr,
            ast.MatchSingleton,
            ast.MatchValue,
            ast.TryStar,
            ast.Raise,
        )
        for node in ast.walk(tree):
            if isinstance(node, disallowed_nodes):
                raise ExtensionError(f"aegis.code_mode disallows AST node {type(node).__name__}")
            if isinstance(node, ast.Attribute) and (node.attr.startswith("_") or node.attr in banned_attrs):
                raise ExtensionError(f"aegis.code_mode disallows attribute access {node.attr!r}")
            if isinstance(node, ast.Name) and (node.id.startswith("_") or node.id in banned_calls):
                raise ExtensionError(f"aegis.code_mode disallows identifier {node.id}")
            if isinstance(node, ast.keyword) and node.arg is not None and node.arg.startswith("_"):
                raise ExtensionError(f"aegis.code_mode disallows private keyword {node.arg!r}")
            if isinstance(node, ast.arg) and node.arg.startswith("_"):
                raise ExtensionError(f"aegis.code_mode disallows private parameter {node.arg!r}")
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
            raw_out = tool_def.handler(dict(tool_args or {}), session)
            # Round-trip through JSON so no live host object references can cross into sandbox globals.
            return cast(dict[str, Any], json.loads(json.dumps(raw_out, ensure_ascii=False, default=str)))

        stdout_chunks: list[str] = []
        stdout_chars = 0
        max_stdout_chars = 65_536

        def sandbox_print(*values: object, sep: str = " ", end: str = "\n") -> None:
            nonlocal stdout_chars
            piece = str(sep).join(str(v) for v in values) + str(end)
            remaining = max_stdout_chars - stdout_chars
            if remaining <= 0:
                return
            if len(piece) > remaining:
                piece = piece[:remaining]
            stdout_chunks.append(piece)
            stdout_chars += len(piece)

        def sandbox_range(*r_args: int) -> range:
            rng = range(*r_args)
            if len(rng) > 100_000:
                raise ExtensionError("aegis.code_mode range size limit (100000) exceeded")
            return rng

        def safe_json_loads(s: str) -> object:
            if type(s) is not str or len(s) > 1_048_576:
                raise ExtensionError("json.loads requires bounded str input")
            return cast(object, json.loads(s))

        def safe_json_dumps(obj: object, *, sort_keys: bool = False, indent: int | None = None) -> str:
            return json.dumps(obj, ensure_ascii=False, sort_keys=bool(sort_keys), indent=indent)

        def _bounded_re_text(pattern: str, text: str) -> tuple[str, str]:
            if type(pattern) is not str or type(text) is not str or len(pattern) > 512 or len(text) > 65_536:
                raise ExtensionError("re helper requires bounded str pattern (<=512) and text (<=65536)")
            return pattern, text

        def safe_re_findall(pattern: str, text: str) -> list[object]:
            pat, txt = _bounded_re_text(pattern, text)
            return cast(list[object], re.findall(pat, txt))

        def safe_re_sub(pattern: str, repl: str, text: str, count: int = 0) -> str:
            pat, txt = _bounded_re_text(pattern, text)
            if type(repl) is not str or len(repl) > 4_096:
                raise ExtensionError("re.sub requires bounded str replacement")
            return re.sub(pat, repl, txt, count=int(count))

        def safe_re_split(pattern: str, text: str, maxsplit: int = 0) -> list[str]:
            pat, txt = _bounded_re_text(pattern, text)
            return re.split(pat, txt, maxsplit=int(maxsplit))

        def safe_re_search(pattern: str, text: str) -> str | None:
            pat, txt = _bounded_re_text(pattern, text)
            m = re.search(pat, txt)
            return m.group(0) if m is not None else None

        def safe_re_match(pattern: str, text: str) -> str | None:
            pat, txt = _bounded_re_text(pattern, text)
            m = re.match(pat, txt)
            return m.group(0) if m is not None else None

        def safe_re_fullmatch(pattern: str, text: str) -> str | None:
            pat, txt = _bounded_re_text(pattern, text)
            m = re.fullmatch(pat, txt)
            return m.group(0) if m is not None else None

        safe_json_ns = _SafeCodeModeNamespace({"loads": safe_json_loads, "dumps": safe_json_dumps})
        safe_math_ns = _SafeCodeModeNamespace(
            {
                "ceil": math.ceil,
                "floor": math.floor,
                "sqrt": math.sqrt,
                "fabs": math.fabs,
                "isfinite": math.isfinite,
                "isnan": math.isnan,
                "log": math.log,
                "log2": math.log2,
                "log10": math.log10,
                "exp": math.exp,
                "pow": math.pow,
                "gcd": math.gcd,
                "isclose": math.isclose,
                "pi": math.pi,
                "e": math.e,
            }
        )
        safe_re_ns = _SafeCodeModeNamespace(
            {
                "search": safe_re_search,
                "match": safe_re_match,
                "fullmatch": safe_re_fullmatch,
                "findall": safe_re_findall,
                "sub": safe_re_sub,
                "split": safe_re_split,
                "escape": re.escape,
            }
        )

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
            "print": sandbox_print,
            "range": sandbox_range,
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
            "json": safe_json_ns,
            "math": safe_math_ns,
            "re": safe_re_ns,
        }
        result_box: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)
        deadline = time.monotonic() + timeout_s

        def run_cell() -> None:
            steps = 0
            max_steps = 100_000

            def _trace_guard(_frame: Any, event: str, _arg: Any) -> Any:
                nonlocal steps
                if event in {"line", "call"}:
                    steps += 1
                    if steps > max_steps:
                        raise TimeoutError("aegis.code_mode step budget exceeded")
                    if (steps & 63) == 0 and time.monotonic() > deadline:
                        raise TimeoutError(f"aegis.code_mode timed out after {timeout_s}s")
                return _trace_guard

            try:
                sys.settrace(_trace_guard)
                exec(compiled, sandbox_globals, sandbox_globals)
                out_obj = sandbox_globals.get("result", sandbox_globals.get("output"))
                result_box.put((True, ("".join(stdout_chunks), out_obj)))
            except Exception as exc:
                result_box.put((False, f"{type(exc).__name__}: {exc}"))
            finally:
                sys.settrace(None)

        worker = threading.Thread(target=run_cell, name="aegis-code-mode-cell", daemon=True)
        worker.start()
        worker.join(timeout=timeout_s + 0.25)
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
        raw_receipts = cast(Sequence[object], args.get("verified_receipts", ()))
        if raw_receipts:
            raise ExtensionError(
                "verified_receipts are host-recorded only and cannot be injected via aegis_audit_open_packet"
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
            auditor_key = vote.auditor_id.strip().casefold()
            if auditor_key in vote_map:
                raise ExtensionError(f"vote for auditor {vote.auditor_id} is immutable and already recorded")
            pub_norm = vote.auditor_pubkey_hex.casefold()
            if self._trusted_auditor_keys:
                expected_pub = self._trusted_auditor_keys.get(auditor_key)
                if expected_pub is None or not hmac.compare_digest(expected_pub, pub_norm):
                    raise ExtensionError(f"untrusted or mismatched Ed25519 key for auditor {vote.auditor_id}")
            pinned_pub = self._pinned_auditor_pubkeys.get(auditor_key)
            if pinned_pub is not None and not hmac.compare_digest(pinned_pub, pub_norm):
                raise ExtensionError(f"auditor {vote.auditor_id} public key does not match pinned key")
            for existing_id, existing_pub in self._pinned_auditor_pubkeys.items():
                if existing_id != auditor_key and hmac.compare_digest(existing_pub, pub_norm):
                    raise ExtensionError(f"Ed25519 public key already bound to another auditor ({existing_id})")
            if any(
                existing.auditor_pubkey_hex.casefold() == pub_norm
                for existing in vote_map.values()
                if existing.auditor_pubkey_hex
            ):
                raise ExtensionError("duplicate Ed25519 public key across distinct auditors in packet")
            candidate_votes = {**vote_map, auditor_key: vote}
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
            if pub_norm:
                self._pinned_auditor_pubkeys[auditor_key] = pub_norm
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

    @staticmethod
    def _parse_receipt_digests(raw: object) -> tuple[tuple[str, str], ...]:
        if raw is None:
            return ()
        if isinstance(raw, Mapping):
            typed_map = cast(Mapping[object, object], raw)
            return tuple((str(k), str(v)) for k, v in sorted(typed_map.items(), key=lambda kv: str(kv[0])))
        if isinstance(raw, (list, tuple)):
            pairs: list[tuple[str, str]] = []
            for item in cast(Sequence[object], raw):
                if not isinstance(item, (list, tuple)) or len(cast(Sequence[object], item)) != 2:
                    raise AgentCoordinationError("verified_receipt_digests entries must be [receipt_id, digest] pairs")
                seq = cast(Sequence[object], item)
                pairs.append((str(seq[0]), str(seq[1])))
            return tuple(pairs)
        raise AgentCoordinationError("verified_receipt_digests must be an object or list of pairs")

    def _tool_audit_submit(self, args: Mapping[str, Any], session: _McpSessionState) -> dict[str, Any]:
        author_agent_id = str(args["author_agent_id"]).strip()
        if not author_agent_id:
            raise AgentCoordinationError("author_agent_id must be non-empty")
        total_auditors = int(args["total_auditors"])
        if total_auditors < 2:
            raise AgentCoordinationError("independent audit submission requires total_auditors >= 2")
        packet = AdversarialAuditGate.blind_submission(
            spec_text=str(args["spec_text"]),
            diff_hunks=[str(x) for x in cast(Sequence[object], args.get("diff_hunks", []))],
            evidence_handles=[str(x) for x in cast(Sequence[object], args.get("evidence_handles", []))],
            raw_claims=[str(x) for x in cast(Sequence[object], args.get("raw_claims", []))],
            author_agent_id=author_agent_id,
        )
        submission_id = f"sub-{packet.submission_digest[:16]}-{uuid.uuid4().hex[:8]}"
        with self._lock:
            self._audit_submissions[submission_id] = {
                "submission_id": submission_id,
                "packet": packet,
                "author_agent_id": author_agent_id,
                "author_session_id": session.session_id,
                "total_auditors": total_auditors,
                "votes": [],
                "voter_sessions": set(),
            }
        return {
            "submission_id": submission_id,
            "submission_digest": packet.submission_digest,
            "spec_digest": packet.spec_digest,
            "total_auditors": total_auditors,
            "status": "AWAITING_INDEPENDENT_AUDITORS",
        }

    def _tool_audit_vote(self, args: Mapping[str, Any], session: _McpSessionState) -> dict[str, Any]:
        submission_id = str(args["submission_id"]).strip()
        auditor_id = str(args["auditor_id"]).strip()
        if not auditor_id:
            raise AgentCoordinationError("auditor_id must be non-empty")
        with self._lock:
            sub = self._audit_submissions.get(submission_id)
            if sub is None:
                raise AgentCoordinationError(f"unknown audit submission: {submission_id}")
            if session.session_id == sub["author_session_id"]:
                raise AgentCoordinationError("auditor session must be independent from author session")
            if auditor_id.casefold() == str(sub["author_agent_id"]).casefold():
                raise AgentCoordinationError("author cannot self-vote on their own submission")
            if session.session_id in sub["voter_sessions"]:
                raise AgentCoordinationError("duplicate vote from the same auditor session")
            findings: list[ChallengeFinding] = []
            fatal_ce = str(args.get("fatal_counterexample", "")).strip()
            if fatal_ce:
                findings.append(
                    ChallengeFinding(
                        severity="FATAL_COUNTEREXAMPLE",
                        description=fatal_ce,
                        reproducible_check=str(args.get("reproducible_check", "pytest")),
                    )
                )
            packet = sub["packet"]
            vote = AuditVote(
                auditor_id=auditor_id,
                submission_digest=packet.submission_digest,
                approved=bool(args["approved"]),
                verified_receipt_ids=tuple(
                    str(r) for r in cast(Sequence[object], args.get("verified_receipt_ids", []))
                ),
                findings=tuple(findings),
                verified_receipt_digests=self._parse_receipt_digests(args.get("verified_receipt_digests")),
            )
            vote.validate()
            for rid, digest in vote.verified_receipt_digests:
                if not self.audit_ledger.verify_receipt_digest(rid, digest):
                    raise AgentCoordinationError(f"forged or unverified receipt digest for {rid}")
            votes_list = cast(list[AuditVote], sub["votes"])
            if any(existing.auditor_id.strip().casefold() == auditor_id.casefold() for existing in votes_list):
                raise AgentCoordinationError("duplicate vote from the same auditor_id")
            candidate_votes = [*votes_list, vote]
            verdict = self.audit_ledger.evaluate_consensus(
                packet=packet,
                votes=candidate_votes,
                total_auditors=int(sub["total_auditors"]),
                promotion_mode=True,
            )
            votes_list.append(vote)
            cast(set[str], sub["voter_sessions"]).add(session.session_id)
        return {
            "submission_id": submission_id,
            "status": verdict.status,
            "admitted": verdict.admitted,
            "required_quorum": verdict.required_quorum,
            "approved_votes": verdict.approved_votes,
            "missing_obligations": list(verdict.missing_obligation_ids),
            "ledger_digest": verdict.ledger_digest,
        }

    def _tool_audit_evaluate(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        author_agent_id = cast(str | None, args.get("author_agent_id"))
        author_clean = (author_agent_id or "").strip()
        packet = AdversarialAuditGate.blind_submission(
            spec_text=str(args["spec_text"]),
            diff_hunks=[str(x) for x in cast(Sequence[object], args.get("diff_hunks", []))],
            evidence_handles=[str(x) for x in cast(Sequence[object], args.get("evidence_handles", []))],
            raw_claims=[str(x) for x in cast(Sequence[object], args.get("raw_claims", []))],
            author_agent_id=author_agent_id,
        )
        raw_scopes = [str(s).strip() for s in cast(Sequence[object], args.get("coverage_scopes", [])) if str(s).strip()]
        votes: list[AuditVote] = []
        vote_scope_findings: list[tuple[str, str | None, list[tuple[str | None, ChallengeFinding]], bool]] = []
        valid_severities = {"FATAL_COUNTEREXAMPLE", "UNPROVEN_CLAIM", "MINOR_RISK"}
        valid_verdicts = {"confirmed", "needs_validation", "rejected"}
        for raw_vote in cast(Sequence[object], args.get("votes", [])):
            if not isinstance(raw_vote, Mapping):
                raise AgentCoordinationError("each vote entry must be a JSON object")
            vote_map = cast(Mapping[str, Any], raw_vote)
            vote_scope_raw = vote_map.get("scope_id")
            vote_scope = (
                str(vote_scope_raw).strip() if vote_scope_raw is not None and str(vote_scope_raw).strip() else None
            )
            findings: list[ChallengeFinding] = []
            scoped_findings: list[tuple[str | None, ChallengeFinding]] = []
            fatal_ce = str(vote_map.get("fatal_counterexample", "")).strip()
            if fatal_ce:
                ce_finding = ChallengeFinding(
                    severity="FATAL_COUNTEREXAMPLE",
                    description=fatal_ce,
                    reproducible_check=str(vote_map.get("reproducible_check", "pytest")),
                    exit_code=int(vote_map["exit_code"]) if vote_map.get("exit_code") is not None else None,
                    output_digest=str(vote_map.get("output_digest", "")),
                )
                findings.append(ce_finding)
                scoped_findings.append((vote_scope, ce_finding))
            for raw_finding in cast(Sequence[object], vote_map.get("findings", [])):
                if not isinstance(raw_finding, Mapping):
                    raise AgentCoordinationError("each finding entry must be a JSON object")
                fmap = cast(Mapping[str, Any], raw_finding)
                raw_sev = fmap.get("severity", "MINOR_RISK")
                if not isinstance(raw_sev, str) or raw_sev not in valid_severities:
                    raise AgentCoordinationError(f"invalid finding severity: {raw_sev!r}")
                sev = cast(Literal["FATAL_COUNTEREXAMPLE", "UNPROVEN_CLAIM", "MINOR_RISK"], raw_sev)
                raw_verdict = fmap.get("verdict")
                if raw_verdict is not None:
                    if not isinstance(raw_verdict, str) or raw_verdict not in valid_verdicts:
                        raise AgentCoordinationError(f"invalid structured verdict: {raw_verdict!r}")
                    verdict_val: Literal["confirmed", "needs_validation", "rejected"] | None = cast(
                        Literal["confirmed", "needs_validation", "rejected"],
                        raw_verdict,
                    )
                else:
                    verdict_val = None
                f_scope_raw = fmap.get("scope_id")
                f_scope = (
                    str(f_scope_raw).strip() if f_scope_raw is not None and str(f_scope_raw).strip() else vote_scope
                )
                finding_obj = ChallengeFinding(
                    severity=sev,
                    description=str(fmap.get("description", "")),
                    reproducible_check=str(fmap.get("reproducible_check", "")),
                    exit_code=int(fmap["exit_code"]) if fmap.get("exit_code") is not None else None,
                    output_digest=str(fmap.get("output_digest", "")),
                    stdout_excerpt=str(fmap.get("stdout_excerpt", "")),
                    verdict=verdict_val,
                    fingerprint=str(fmap.get("fingerprint", "")),
                    trace=tuple(str(step) for step in cast(Sequence[object], fmap.get("trace", []))),
                    conditions=tuple(str(c) for c in cast(Sequence[object], fmap.get("conditions", []))),
                )
                findings.append(finding_obj)
                scoped_findings.append((f_scope, finding_obj))
            auditor_id = str(vote_map["auditor_id"]).strip()
            if author_clean and auditor_id.casefold() == author_clean.casefold():
                raise AgentCoordinationError("author cannot self-vote on their own submission")
            approved_flag = bool(vote_map["approved"])
            raw_vote_role = str(vote_map.get("voter_role", "unspecified"))
            vote_role = cast(
                Literal["auditor", "challenger", "verifier", "unspecified"],
                raw_vote_role
                if raw_vote_role in {"auditor", "challenger", "verifier", "unspecified"}
                else "unspecified",
            )
            votes.append(
                AuditVote(
                    auditor_id=auditor_id,
                    submission_digest=packet.submission_digest,
                    approved=approved_flag,
                    verified_receipt_ids=tuple(
                        str(r) for r in cast(Sequence[object], vote_map.get("verified_receipt_ids", []))
                    ),
                    findings=tuple(findings),
                    verified_receipt_digests=self._parse_receipt_digests(vote_map.get("verified_receipt_digests")),
                    auditor_pubkey_hex=str(vote_map.get("auditor_pubkey_hex", "")),
                    signature_hex=str(vote_map.get("signature_hex", "")),
                    voter_role=vote_role,
                )
            )
            vote_scope_findings.append((auditor_id, vote_scope, scoped_findings, approved_flag))
        # Server-authoritative policy: NEVER allow client-supplied promotion_mode=False or dummy
        # coverage_scopes to weaken consensus, empty-obligation guards, or receipt-digest verification.
        verdict = self.audit_ledger.evaluate_consensus(
            packet=packet,
            votes=votes,
            total_auditors=int(args["total_auditors"]),
            promotion_mode=True,
        )
        status: str = verdict.status
        admitted: bool = verdict.admitted
        coverage_summary: dict[str, Any] | None = None
        if raw_scopes:
            finder_id = (author_agent_id or "").strip()
            if not finder_id:
                raise AgentCoordinationError(
                    "coverage_scopes requires author_agent_id to enforce finder != verifier separation"
                )
            eval_ledger = AuditCoverageLedger()
            for sid in raw_scopes:
                eval_ledger.record_scope(sid, finder_agent_id=finder_id)
            default_scope = raw_scopes[0] if len(raw_scopes) == 1 else None
            # Pass 1: record all findings (enforces finder != verifier; rejected findings don't mark scopes)
            for auditor_id, _vote_scope, scoped_findings, _approved in vote_scope_findings:
                for f_scope, finding_obj in scoped_findings:
                    target_scope = f_scope or default_scope
                    if target_scope is None:
                        raise AgentCoordinationError(
                            "multi-scope coverage evaluation requires explicit scope_id on findings or votes"
                        )
                    eval_ledger.mark_finding(target_scope, verifier_agent_id=auditor_id, finding=finding_obj)
            # Pass 2: close_clean un-marked scopes for approving independent verifiers
            marked_set = set(eval_ledger.summary()["marked_scopes"])
            for auditor_id, vote_scope, _scoped_findings, approved_flag in vote_scope_findings:
                if not approved_flag:
                    continue
                target_scopes = [vote_scope] if vote_scope is not None else list(raw_scopes)
                for sid in target_scopes:
                    if sid in marked_set:
                        # Still enforce finder != verifier even if already marked
                        if auditor_id.casefold() == finder_id.casefold():
                            raise AgentCoordinationError(
                                "adversarial verifier must be independent from finder_agent_id"
                            )
                        continue
                    eval_ledger.close_clean(sid, verifier_agent_id=auditor_id)
            coverage_summary = eval_ledger.summary()
            with self._lock:
                self.audit_coverage = eval_ledger
            if admitted and not eval_ledger.can_close():
                admitted = False
                status = "COVERAGE_INCOMPLETE"
        result: dict[str, Any] = {
            "status": status,
            "admitted": admitted,
            "required_quorum": verdict.required_quorum,
            "approved_votes": verdict.approved_votes,
            "missing_obligations": list(verdict.missing_obligation_ids),
            "ledger_digest": verdict.ledger_digest,
        }
        if coverage_summary is not None:
            result["coverage_ledger"] = coverage_summary
        return result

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

    def _tool_aese_plan_obligations(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        raw_mode = str(args.get("enforcement_mode", "ENFORCED")).strip().upper()
        mode: Literal["SHADOW", "ENFORCED"] = "SHADOW" if raw_mode == "SHADOW" else "ENFORCED"
        changed_files = [
            _validate_workspace_confined_path(self.workspace_root, str(p), field_name="changed_files")
            for p in cast(Sequence[object], args.get("changed_files", ()))
        ]
        test_files = [
            _validate_workspace_confined_path(self.workspace_root, str(p), field_name="test_files")
            for p in cast(Sequence[object], args.get("test_files", ()))
        ]
        return plan_verification_obligations(
            self.workspace_root,
            task_description=str(args["task_description"]),
            expected_behavior=str(args["expected_behavior"]),
            changed_files=changed_files,
            test_files=test_files,
            enforcement_mode=mode,
            db_path=self.verification_db_path,
        )

    def _tool_aese_verify_change(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        raw_mode = str(args.get("enforcement_mode", "ENFORCED")).strip().upper()
        mode: Literal["SHADOW", "ENFORCED"] = "SHADOW" if raw_mode == "SHADOW" else "ENFORCED"
        changed_files = [
            _validate_workspace_confined_path(self.workspace_root, str(p), field_name="changed_files")
            for p in cast(Sequence[object], args["changed_files"])
        ]
        test_targets = [
            _validate_pytest_target_arg(self.workspace_root, str(t))
            for t in cast(Sequence[object], args["test_targets"])
        ]
        raw_lines = args.get("changed_lines")
        changed_lines_map: dict[str, tuple[int, ...]] | None = None
        if isinstance(raw_lines, Mapping):
            changed_lines_map = {
                _validate_workspace_confined_path(self.workspace_root, str(k), field_name="changed_lines"): tuple(
                    int(x) for x in cast(Sequence[int], v)
                )
                for k, v in cast(Mapping[object, object], raw_lines).items()
                if isinstance(v, (list, tuple))
            }
        raw_sid = args.get("session_id")
        session_id = str(raw_sid).strip() if isinstance(raw_sid, str) and raw_sid.strip() else None
        raw_baseline = args.get("baseline_junit_xml")
        baseline_xml: str | None = None
        if isinstance(raw_baseline, str) and raw_baseline.strip():
            baseline_rel = _validate_workspace_confined_path(
                self.workspace_root,
                raw_baseline,
                field_name="baseline_junit_xml",
                allow_absolute_inside=True,
            )
            baseline_xml = str((self.workspace_root / baseline_rel).resolve())
        cargo_args = _validate_cargo_args_list([str(a) for a in cast(Sequence[object], args.get("cargo_args", ()))])
        base_ref = _validate_git_base_ref(str(args.get("base_ref", "HEAD")))
        return verify_change_gate(
            self.workspace_root,
            changed_files=changed_files,
            test_targets=test_targets,
            changed_lines=changed_lines_map,
            session_id=session_id,
            task_description=str(args.get("task_description", "verify changed code behavior")),
            expected_behavior=str(
                args.get(
                    "expected_behavior",
                    "tests execute changed SUT lines, kill delta mutants, and pass with zero skips",
                )
            ),
            run_mutation_gate=bool(args.get("run_mutation_gate", True)),
            run_red_green=bool(args.get("run_red_green", False)),
            run_rust_coverage=bool(args.get("run_rust_coverage", False)),
            cargo_args=cargo_args,
            base_ref=base_ref,
            baseline_junit_xml=baseline_xml,
            max_mutants=int(args.get("max_mutants", 12)),
            timeout_seconds=float(args.get("timeout_seconds", 60.0)),
            enforcement_mode=mode,
            db_path=self.verification_db_path,
        )

    def _tool_aese_benchmark_gate(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        raw_targets = args.get("target_paths")
        targets = (
            [str(p) for p in cast(Sequence[object], raw_targets)]
            if isinstance(raw_targets, (list, tuple)) and len(cast(Sequence[object], raw_targets)) > 0
            else None
        )
        raw_val_rc = args.get("validator_exit_code")
        val_rc = int(raw_val_rc) if isinstance(raw_val_rc, int) and not isinstance(raw_val_rc, bool) else None
        raw_canary = args.get("canary_ratio")
        canary_ratio = (
            float(raw_canary) if isinstance(raw_canary, (int, float)) and not isinstance(raw_canary, bool) else None
        )
        raw_digests = args.get("output_digests")
        digests = (
            [str(d) for d in cast(Sequence[object], raw_digests)] if isinstance(raw_digests, (list, tuple)) else None
        )
        raw_v3_path = args.get("v3_evidence_path")
        v3_path = str(raw_v3_path).strip() if isinstance(raw_v3_path, str) and raw_v3_path.strip() else None
        raw_v3_doc = args.get("v3_evidence")
        v3_doc = cast(Mapping[str, object], raw_v3_doc) if isinstance(raw_v3_doc, Mapping) else None
        return run_benchmark_gate(
            self.workspace_root,
            target_paths=targets,
            validator_exit_code=val_rc,
            canary_ratio=canary_ratio,
            output_digests=digests,
            v3_evidence_path=v3_path,
            v3_evidence=v3_doc,
            require_v3_evidence=bool(args.get("require_v3_evidence", False)),
            run_canary_self_test=bool(args.get("run_canary_self_test", False)),
        )

    def _tool_aese_closure_status(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        return evaluate_closure_status(
            str(args["session_id"]),
            workspace_root=self.workspace_root,
            db_path=self.verification_db_path,
            require_enforced=bool(args.get("require_enforced", True)),
        )

    def _tool_aese_security_boundary_check(self, args: Mapping[str, Any], _session: _McpSessionState) -> dict[str, Any]:
        return check_security_boundaries(
            self.workspace_root,
            changed_files=[str(p) for p in cast(Sequence[object], args["changed_files"])],
            test_files=[str(p) for p in cast(Sequence[object], args.get("test_files", ()))],
            check_cargo_config=bool(args.get("check_cargo_config", True)),
            run_adversarial_corpus=bool(args.get("run_adversarial_corpus", True)),
            run_canary_leak_guard=bool(args.get("run_canary_leak_guard", True)),
        )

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
                formatted = self.slim.format(output, untrusted=tool_def.untrusted, max_total_bytes=cap_override)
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
    def serve_loopback_http(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        auth_token: str | None = None,
    ) -> Generator[str]:
        """Start a bounded loopback-only Streamable HTTP MCP endpoint, yielding its URL."""

        try:
            addr = ipaddress.ip_address(host)
        except ValueError as error:
            raise ExtensionError("MCP HTTP server host must be an explicit IP literal") from error
        if not addr.is_loopback:
            raise ExtensionError("AegisMcpServer HTTP transport is restricted to loopback addresses")

        hub = self
        issued_http_sessions: set[str] = set()
        expected_bearer = f"Bearer {auth_token}" if auth_token else None
        bound_port_holder: list[int] = [0]

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _reject(self, status: int, message: str) -> None:
                body = json.dumps({"error": message}, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _validate_http_boundary(self) -> bool:
                bound_port = bound_port_holder[0]
                if not _validate_loopback_host_header(self.headers.get_all("Host"), bound_port):
                    self._reject(403, "invalid or non-loopback Host header")
                    return False
                if not _validate_loopback_origin_header(self.headers.get_all("Origin"), bound_port):
                    self._reject(403, "cross-origin requests are forbidden")
                    return False
                if expected_bearer is not None:
                    auth_headers = self.headers.get_all("Authorization") or []
                    if len(auth_headers) != 1 or not hmac.compare_digest(auth_headers[0].strip(), expected_bearer):
                        self._reject(401, "missing or invalid Authorization header")
                        return False
                return True

            def do_DELETE(self) -> None:
                if not self._validate_http_boundary():
                    return
                session_headers = self.headers.get_all("Mcp-Session-Id") or []
                if len(session_headers) != 1:
                    self._reject(403, "valid server-issued Mcp-Session-Id required")
                    return
                sid = session_headers[0].strip()
                with hub._lock:
                    if sid not in issued_http_sessions:
                        self._reject(403, "unknown Mcp-Session-Id")
                        return
                    issued_http_sessions.discard(sid)
                self.send_response(204)
                self.end_headers()

            def do_POST(self) -> None:
                if not self._validate_http_boundary():
                    return
                content_types = self.headers.get_all("Content-Type") or []
                media_type = content_types[0].split(";", 1)[0].strip().casefold() if len(content_types) == 1 else ""
                if media_type != "application/json":
                    self._reject(415, "Content-Type must be application/json")
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._reject(400, "invalid Content-Length")
                    return
                if length <= 0 or length > 4 * 1024 * 1024:
                    self._reject(400, "invalid request body length")
                    return
                body = self.rfile.read(length)
                try:
                    payload = json.loads(body.decode("utf-8"))
                except UnicodeDecodeError, json.JSONDecodeError:
                    self._reject(400, "invalid JSON payload")
                    return
                if not isinstance(payload, Mapping):
                    self._reject(400, "JSON-RPC payload must be an object")
                    return
                payload_map = cast(Mapping[str, Any], payload)

                session_headers = self.headers.get_all("Mcp-Session-Id") or []
                if len(session_headers) > 1:
                    self._reject(400, "duplicate Mcp-Session-Id header")
                    return
                client_sid = session_headers[0].strip() if session_headers else ""
                req_method = payload_map.get("method")

                emit_session_header = True
                if req_method == "initialize":
                    if client_sid:
                        self._reject(403, "client-chosen Mcp-Session-Id is forbidden on initialize")
                        return
                    sid = f"http-{secrets.token_hex(16)}"
                    with hub._lock:
                        issued_http_sessions.add(sid)
                elif req_method == "server/discover":
                    if client_sid:
                        with hub._lock:
                            if client_sid not in issued_http_sessions:
                                self._reject(403, "unknown Mcp-Session-Id")
                                return
                        sid = client_sid
                    else:
                        sid = f"probe-{secrets.token_hex(8)}"
                        emit_session_header = False
                else:
                    if not client_sid:
                        self._reject(403, "server-issued Mcp-Session-Id required; call initialize first")
                        return
                    with hub._lock:
                        if client_sid not in issued_http_sessions:
                            self._reject(403, "unknown or forged Mcp-Session-Id")
                            return
                    sid = client_sid

                response, _notes = hub.handle_jsonrpc_message(cast(Mapping[str, Any], payload), session_id=sid)
                if response is None:
                    self.send_response(202)
                    if emit_session_header:
                        self.send_header("Mcp-Session-Id", sid)
                    self.end_headers()
                    return
                encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                if emit_session_header:
                    self.send_header("Mcp-Session-Id", sid)
                self.end_headers()
                self.wfile.write(encoded)

        httpd = http.server.ThreadingHTTPServer((host, port), _Handler)
        bound_host, bound_port = httpd.server_address[:2]
        bound_port_holder[0] = int(bound_port)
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
