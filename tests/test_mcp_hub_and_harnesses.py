"""End-to-end and adversarial tests for the Bidirectional AEGIS MCP Hub & 4-Harness Integration."""

from __future__ import annotations

import asyncio
import http.server
import io
import json
from pathlib import Path
import threading
import pytest

from aegis_cognition.cli import main as cli_main
from aegis_cognition.extensions import (
    COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES,
    MCP_INTEROP_PROTOCOL_VERSIONS,
    ExtensionError,
    ExtensionManifest,
    ExtensionRegistry,
    McpHttpConfig,
    McpHttpProvider,
    ToolExecutionError,
    ToolSpec,
    compact_mcp_tool_schema,
    dump_cordis_yaml_preserving_js_tags,
    format_canonical_mcp_tool_id,
    load_cordis_patch_preserving_js_tags,
    parse_mcp_harness_config,
    resolve_mcp_harness_config_paths,
    validate_mcp_tool_schema_budget,
)
from aegis_cognition.mcp_server import (
    AegisMcpServer,
    HarnessDelegationAdapter,
    render_harness_mcp_config_snippet,
)


def test_mcp_compact_schema_budget_canonical_id_and_policy_gate() -> None:
    assert COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES == 13_312
    assert MCP_INTEROP_PROTOCOL_VERSIONS[0] == "2025-11-25"
    assert "2024-11-05" in MCP_INTEROP_PROTOCOL_VERSIONS

    # Canonical tool ID scrubs embedded URL userinfo credentials & normalizes punctuation
    tid = format_canonical_mcp_tool_id("https://alice:supersecret@mcp.example.local:8443/v1", "Run.Query-Fast")
    assert "alice" not in tid and "supersecret" not in tid
    assert tid == "mcp__url__run_query-fast"

    # Compact schema strips verbose descriptions/examples to fit <= 13 KiB
    bloated_schema = {
        "type": "object",
        "description": "A" * 20_000,
        "examples": [{"query": "B" * 5_000}],
        "properties": {
            "query": {
                "type": "string",
                "description": "C" * 8_000,
            }
        },
        "required": ["query"],
    }
    with pytest.raises(ExtensionError, match="serialized"):
        validate_mcp_tool_schema_budget(bloated_schema, profile="compact")

    compacted = compact_mcp_tool_schema(bloated_schema, profile="compact")
    validate_mcp_tool_schema_budget(compacted, profile="compact")
    assert len(json.dumps(compacted, separators=(",", ":")).encode("utf-8")) <= COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES

    # ExtensionRegistry policy_gate blocks unauthorized invocations fail-closed
    decisions: list[tuple[str, object]] = []

    def _deny_drop(spec: ToolSpec, arguments: object) -> None:
        decisions.append((spec.name, arguments))
        if isinstance(arguments, dict) and arguments.get("action") == "drop":
            raise ToolExecutionError("blocked by policy gate")

    reg = ExtensionRegistry(policy_gate=_deny_drop)
    spec = ToolSpec(
        name="db_admin",
        description="Admin tool",
        input_schema={
            "type": "object",
            "properties": {"action": {"type": "string"}},
            "required": ["action"],
            "additionalProperties": False,
        },
        extension_id="ext.admin",
    )
    reg.register(
        ExtensionManifest(
            extension_id="ext.admin",
            version="1",
            description="Admin test extension",
            tool_names=("db_admin",),
            source="test",
            trusted=True,
        ),
        ((spec, lambda payload: {"executed": payload}),),
    )

    async def _exercise_gate() -> None:
        ok = await reg.invoke("db_admin", {"action": "status"})
        assert ok == {"executed": {"action": "status"}}
        with pytest.raises(ToolExecutionError, match="blocked by policy gate"):
            await reg.invoke("db_admin", {"action": "drop"})

    asyncio.run(_exercise_gate())
    assert len(decisions) == 2


def test_http_200_minus_32601_legacy_fallback_and_initialize_first_mode(tmp_path: Path) -> None:
    seen_methods: list[str] = []

    class _TrackingMcpServer(AegisMcpServer):
        def handle_jsonrpc_message(
            self,
            request: dict[str, object],
            *,
            session_id: str = "default",
        ) -> tuple[dict[str, object] | None, list[dict[str, object]]]:
            seen_methods.append(str(request.get("method", "")))
            return super().handle_jsonrpc_message(request, session_id=session_id)

    hub = _TrackingMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold")
    with hub.serve_loopback_http(host="127.0.0.1", port=0) as endpoint_url:

        async def _exercise_auto_and_init_first() -> None:
            # 1. `auto` mode sends `server/discover`, receives HTTP 200 JSON-RPC -32601,
            #    and automatically falls back to `initialize` + `notifications/initialized`!
            auto_cfg = McpHttpConfig(
                endpoint=endpoint_url,
                allowed_hosts=("127.0.0.1",),
                allow_local=True,
                handshake_mode="auto",
                protocol_version="2024-11-05",
                accepted_protocol_versions=MCP_INTEROP_PROTOCOL_VERSIONS,
            )
            async with McpHttpProvider(auto_cfg) as client:
                tools = await client.list_tools()
                assert any(t.name == "aegis_hypergraph_query" for t in tools)
            assert seen_methods[:3] == ["server/discover", "initialize", "notifications/initialized"]

            # 2. `initialize-first` mode skips `server/discover` completely!
            seen_methods.clear()
            init_first_cfg = McpHttpConfig(
                endpoint=endpoint_url,
                allowed_hosts=("127.0.0.1",),
                allow_local=True,
                handshake_mode="initialize-first",
                protocol_version="2025-03-26",
                accepted_protocol_versions=MCP_INTEROP_PROTOCOL_VERSIONS,
            )
            async with McpHttpProvider(init_first_cfg) as client2:
                tools2 = await client2.list_tools()
                assert any(t.name == "aegis_discover_tools" for t in tools2)
            assert seen_methods[:2] == ["initialize", "notifications/initialized"]
            assert "server/discover" not in seen_methods

        asyncio.run(_exercise_auto_and_init_first())

    # 3. Broken server returning HTTP 200 -32601 even on `initialize` MUST fail closed in `initialize-first` mode
    class _BrokenHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = json.loads(self.rfile.read(length).decode("utf-8"))
            resp = {
                "jsonrpc": "2.0",
                "id": raw.get("id", 1),
                "error": {"code": -32601, "message": "initialize unsupported"},
            }
            encoded = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BrokenHandler)
    b_host, b_port = httpd.server_address[:2]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        broken_cfg = McpHttpConfig(
            endpoint=f"http://{b_host}:{b_port}/mcp",
            allowed_hosts=("127.0.0.1",),
            allow_local=True,
            handshake_mode="initialize-first",
            accepted_protocol_versions=MCP_INTEROP_PROTOCOL_VERSIONS,
        )

        async def _try_broken() -> None:
            async with McpHttpProvider(broken_cfg):
                pass

        with pytest.raises(ExtensionError):
            asyncio.run(_try_broken())
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)


def test_four_harness_configs_cordis_sequence_patch_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Sequence-root cordis.patch.yml with !js/regexp and !js/function tags preserved
    cordis_patch_text = """
- insert:
    - plugin: '@deepseek-ai/dsh-mcp-client'
      config:
        allowPattern: !js/regexp /^aegis_/i
        transform: !js/function (x) => x
        mcpServers:
          aegis-hub:
            command: aegis
            args:
              - mcp-serve
"""
    parsed_patch = load_cordis_patch_preserving_js_tags(cordis_patch_text)
    assert isinstance(parsed_patch, list)
    insert_ops = parsed_patch[0]["insert"]
    assert isinstance(insert_ops, list)
    roundtripped_yaml = dump_cordis_yaml_preserving_js_tags(insert_ops[0]["config"])
    assert "js/regexp" in roundtripped_yaml
    assert "js/function" in roundtripped_yaml

    entries = parse_mcp_harness_config("dsh", cordis_patch_text)
    assert len(entries) == 1
    assert entries[0].server_id == "aegis-hub"
    assert entries[0].to_stdio_config().command == ("aegis", "mcp-serve")

    # 2. All 4 rendered snippets parse back cleanly through parse_mcp_harness_config
    for harness in ("claude_code", "codex", "antigravity", "dsh"):
        snippet = render_harness_mcp_config_snippet(harness, server_id="aegis-cognition")
        parsed_entries = parse_mcp_harness_config(harness, snippet)
        assert len(parsed_entries) == 1
        assert parsed_entries[0].server_id == "aegis-cognition"
        stdio_cfg = parsed_entries[0].to_stdio_config()
        assert stdio_cfg.command == ("aegis", "mcp-serve")

    # 3. Environment variable path overrides (CLAUDE_CONFIG_DIR, CODEX_HOME, DSH_HOME)
    claude_dir = tmp_path / "custom-claude"
    codex_dir = tmp_path / "custom-codex"
    dsh_dir = tmp_path / "custom-dsh"
    ws_dir = tmp_path / "workspace"
    for d in (claude_dir, codex_dir, dsh_dir, ws_dir):
        d.mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    monkeypatch.setenv("CODEX_HOME", str(codex_dir))
    monkeypatch.setenv("DSH_HOME", str(dsh_dir))

    c_paths = resolve_mcp_harness_config_paths("claude_code", workspace=ws_dir, home=tmp_path)
    assert claude_dir / ".claude.json" in c_paths
    assert ws_dir / ".mcp.json" in c_paths

    x_paths = resolve_mcp_harness_config_paths("codex", workspace=ws_dir, home=tmp_path)
    assert codex_dir / "config.toml" in x_paths

    d_paths = resolve_mcp_harness_config_paths("dsh", workspace=ws_dir, home=tmp_path)
    assert dsh_dir / "cordis.patch.yml" in d_paths
    assert ws_dir / "cordis.patch.yml" in d_paths

    a_paths = resolve_mcp_harness_config_paths("antigravity", workspace=ws_dir, home=tmp_path)
    assert tmp_path / ".gemini" / "config" / "mcp_config.json" in a_paths


def test_bidirectional_aegis_mcp_server_loopback_http_stdio_and_cli(tmp_path: Path) -> None:
    # Non-loopback bind MUST fail closed
    hub = AegisMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold")
    with pytest.raises(ExtensionError, match="loopback"), hub.serve_loopback_http(host="0.0.0.0", port=0):
        pass

    # Real loopback HTTP round-trip using McpHttpProvider -> AegisMcpServer!
    with hub.serve_loopback_http(host="127.0.0.1", port=0) as endpoint_url:

        async def _run_client_flow() -> None:
            cfg = McpHttpConfig(
                endpoint=endpoint_url,
                allowed_hosts=("127.0.0.1",),
                allow_local=True,
                handshake_mode="initialize-first",
                accepted_protocol_versions=MCP_INTEROP_PROTOCOL_VERSIONS,
            )
            async with McpHttpProvider(cfg) as client:
                tools_initial = await client.list_tools()
                initial_names = {t.name for t in tools_initial}
                # In hot-cold mode, only hot tools are exposed initially
                assert "aegis_discover_tools" in initial_names
                assert "aegis_hypergraph_query" in initial_names
                assert "aegis_hypergraph_ingest" not in initial_names

                # Progressively activate hypergraph cold tools via aegis_discover_tools
                disc = await client.call_tool("aegis_discover_tools", {"query": "hypergraph"})
                assert "aegis_hypergraph_ingest" in json.dumps(disc)
                tools_after = {t.name for t in await client.list_tools()}
                assert "aegis_hypergraph_ingest" in tools_after
                assert "aegis_hypergraph_blast_radius" in tools_after

                # Ingest -> Query -> Blast Radius over live loopback MCP HTTP!
                ingest_out = await client.call_tool(
                    "aegis_hypergraph_ingest",
                    {
                        "nodes": [
                            {
                                "node_id": "sym:seqlock_write",
                                "label": "seqlock_write_stripe",
                                "kind": "symbol",
                                "source_file": "core/rust/src/shm.rs",
                                "content": "Per-stripe seqlock writer with Acquire/Release fences",
                                "corroboration_count": 3,
                            },
                            {
                                "node_id": "sym:mmap_reader",
                                "label": "mmap_bridge_reader",
                                "kind": "symbol",
                                "source_file": "core/rust/src/bridge_mmap.rs",
                                "content": "Zero-copy mmap reader validating seqlock epochs",
                                "corroboration_count": 2,
                            },
                        ],
                        "edges": [
                            {
                                "source": "sym:mmap_reader",
                                "target": "sym:seqlock_write",
                                "relation": "calls",
                                "provenance": "EXTRACTED",
                            }
                        ],
                    },
                )
                assert "ingested" in json.dumps(ingest_out)

                query_out = await client.call_tool(
                    "aegis_hypergraph_query",
                    {"query": "seqlock stripe writer", "top_k": 3},
                )
                assert "sym:seqlock_write" in json.dumps(query_out)

                blast_out = await client.call_tool(
                    "aegis_hypergraph_blast_radius",
                    {"changed_files": ["core\\rust\\src\\shm.rs"], "max_hops": 2},
                )
                blast_str = json.dumps(blast_out)
                assert "sym:seqlock_write" in blast_str
                assert "sym:mmap_reader" in blast_str

        asyncio.run(_run_client_flow())

    # Stdio JSON-RPC transport + list_changed notification emission
    in_buf = io.StringIO(
        "\n".join(
            [
                json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "aegis_discover_tools", "arguments": {"query": "audit"}},
                    }
                ),
            ]
        )
        + "\n"
    )
    out_buf = io.StringIO()
    stdio_hub = AegisMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold")
    stdio_hub.serve_stdio(stdin=in_buf, stdout=out_buf)
    stdio_lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert stdio_lines[0]["result"]["protocolVersion"] == "2025-03-26"
    assert any(msg.get("method") == "notifications/tools/list_changed" for msg in stdio_lines)

    # CLI dry-run and --print-config exit 0
    assert cli_main(["mcp-serve", "--dry-run", "--catalog", "hot-cold", "--workspace", str(tmp_path)]) == 0
    assert cli_main(["mcp-serve", "--print-config", "codex"]) == 0


def test_harness_delegation_adapter_isolates_and_cleans_disposable_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    primary_file = repo / "main.py"
    primary_file.write_text("print('untouched primary tree')\n", encoding="utf-8")

    seen_sandbox: list[Path] = []

    def _fake_runner(cmd: object, cwd: Path, timeout_s: float) -> tuple[int, str, str]:
        assert isinstance(cmd, tuple)
        assert timeout_s == 30.0
        seen_sandbox.append(cwd)
        # Mutate file ONLY inside disposable sandbox
        (cwd / "main.py").write_text("print('mutated inside disposable sandbox')\n", encoding="utf-8")
        return (0, '{"status":"ok"}', "")

    adapter = HarnessDelegationAdapter(repo, runner=_fake_runner)
    for harness in ("codex", "dsh", "grok_build"):
        outcome = adapter.delegate(harness, "Refactor main.py safely", timeout_seconds=30.0)
        assert outcome.exit_code == 0
        assert outcome.patch_handle.startswith("@patch:")
        assert outcome.isolated_worktree_cleaned is True

    for blocked_harness in ("claude_code", "antigravity", "copilot", "claude_acp", "antigravity_acp"):
        with pytest.raises(ExtensionError, match="Dual-Mode ToS Policy Gate"):
            adapter.delegate(blocked_harness, "Refactor main.py safely", timeout_seconds=30.0)

    # Primary working tree MUST remain 100% untouched and sandbox directories removed!
    assert primary_file.read_text(encoding="utf-8") == "print('untouched primary tree')\n"
    assert all(not p.exists() for p in seen_sandbox)


def test_agent_only_agw2_hot3_cold6_graph_tools_schema_budget_and_untrusted_provenance(tmp_path: Path) -> None:
    hub = AegisMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold")
    list_resp, _ = hub.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    hot_tools = {t["name"]: t for t in list_resp["result"]["tools"]}
    # Hot-3 @agw2 graph tools are visible immediately and total <= 1.8 KiB schema bytes
    assert {"graph_query", "graph_impact", "graph_path"}.issubset(hot_tools.keys())
    hot_graph_schema_bytes = sum(
        len(json.dumps(hot_tools[name], separators=(",", ":")).encode("utf-8"))
        for name in ("graph_query", "graph_impact", "graph_path")
    )
    assert hot_graph_schema_bytes <= 1_843

    # Cold-6 graph tools are hidden until discovered
    cold_graph_names = {
        "graph_node",
        "graph_neighbors",
        "graph_community",
        "graph_sync",
        "graph_reflect",
        "graph_stats",
    }
    assert cold_graph_names.isdisjoint(hot_tools.keys())
    disc_resp, notes = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "aegis_discover_tools", "arguments": {"query": "graph"}},
        }
    )
    assert disc_resp is not None
    assert any(n.get("method") == "notifications/tools/list_changed" for n in notes)
    list_after, _ = hub.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert list_after is not None
    assert cold_graph_names.issubset({t["name"] for t in list_after["result"]["tools"]})

    # Ingest sample graph and call hot-3 graph_query / graph_impact / graph_path
    hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "aegis_hypergraph_ingest",
                "arguments": {
                    "nodes": [
                        {"node_id": "sym:a", "label": "AuthGateway", "kind": "symbol", "source_file": "src/auth.py"},
                        {"node_id": "sym:b", "label": "TokenKeeper", "kind": "symbol", "source_file": "src/keeper.py"},
                    ],
                    "edges": [{"source": "sym:a", "target": "sym:b", "relation": "calls", "provenance": "EXTRACTED"}],
                },
            },
        }
    )
    q_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "graph_query", "arguments": {"query": "AuthGateway", "max_tokens": 512}},
        }
    )
    assert q_resp is not None
    q_struct = q_resp["result"]["structuredContent"]
    assert q_struct["wire"].startswith("@agw2|m=c|")
    # Every graph tool payload MUST be marked untrusted via _meta.provenance!
    assert q_struct["_meta"]["provenance"]["untrusted_content"] is True

    p_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "graph_path", "arguments": {"source_id": "sym:a", "target_id": "sym:b"}},
        }
    )
    assert p_resp is not None
    p_struct = p_resp["result"]["structuredContent"]
    assert p_struct["found"] is True
    assert p_struct["hop_count"] == 1
    assert p_struct["_meta"]["provenance"]["untrusted_content"] is True

    # End-to-end graph_sync -> graph_query(full) -> graph_node -> graph_neighbors -> graph_reflect
    sync_ws = tmp_path / "sync_repo"
    (sync_ws / "aegis_cognition").mkdir(parents=True)
    (sync_ws / "aegis_cognition" / "alpha.py").write_text(
        "def verify_alpha_token() -> bool:\n    return True\n", encoding="utf-8"
    )
    (sync_ws / "aegis_cognition" / "beta.py").write_text(
        "from aegis_cognition.alpha import verify_alpha_token\ndef run_beta() -> bool:\n    return verify_alpha_token()\n",
        encoding="utf-8",
    )
    sync_hub = AegisMcpServer(workspace_root=sync_ws, catalog_mode="full")
    s_resp, _ = sync_hub.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "graph_sync", "arguments": {}}}
    )
    assert s_resp is not None and s_resp["result"]["isError"] is False
    assert s_resp["result"]["structuredContent"]["node_count"] >= 4

    sq_resp, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "graph_query",
                "arguments": {"query": "verify_alpha_token", "mode": "full", "max_tokens": 1024},
            },
        }
    )
    assert sq_resp is not None and sq_resp["result"]["isError"] is False
    from aegis_cognition.hypergraph import decode_agw2

    decoded_sync = decode_agw2(sq_resp["result"]["structuredContent"]["wire"])
    assert len(decoded_sync["nodes"]) >= 1
    first_nid = decoded_sync["nodes"][0]["id"]

    node_resp, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "graph_node", "arguments": {"node_id": first_nid}},
        }
    )
    assert node_resp is not None and node_resp["result"]["isError"] is False
    assert node_resp["result"]["structuredContent"]["label"] == decoded_sync["nodes"][0]["label"]

    nbr_resp, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "graph_neighbors", "arguments": {"node_id": first_nid, "depth": 1}},
        }
    )
    assert nbr_resp is not None and nbr_resp["result"]["isError"] is False
    assert nbr_resp["result"]["structuredContent"]["wire"].startswith("@agw2|m=c|")

    refl_resp, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "graph_reflect",
                "arguments": {
                    "node_id": first_nid,
                    "supporting": False,
                    "query": "verify_alpha_token",
                    "dead_end": True,
                },
            },
        }
    )
    assert refl_resp is not None and refl_resp["result"]["isError"] is False
    assert refl_resp["result"]["structuredContent"]["dead_end_recorded"] is True

    # Targeted graph_sync(changed_paths=[...]) reindexes only the specified file
    (sync_ws / "aegis_cognition" / "alpha.py").write_text(
        "def verify_alpha_token() -> bool:\n    return True\ndef rotate_alpha_token() -> bool:\n    return True\n",
        encoding="utf-8",
    )
    targeted_resp, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "graph_sync",
                "arguments": {"changed_paths": ["aegis_cognition/alpha.py", "../forbidden.py"]},
            },
        }
    )
    assert targeted_resp is not None and targeted_resp["result"]["isError"] is False
    targeted_sc = targeted_resp["result"]["structuredContent"]
    if targeted_sc.get("authority") == "rust_stateful":
        assert targeted_sc["files_scanned"] == 1
        assert targeted_sc["files_reindexed"] == 1
    rot_q, _ = sync_hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {"name": "graph_query", "arguments": {"query": "rotate_alpha_token", "max_tokens": 512}},
        }
    )
    assert rot_q is not None and rot_q["result"]["isError"] is False
    assert "rotate_alpha_token" in rot_q["result"]["structuredContent"]["wire"]


def test_mcp_aese_enforcement_tools_registration_budget_and_invocation(tmp_path: Path) -> None:
    expected_tools = {
        "aese_plan_obligations",
        "aese_verify_change",
        "aese_benchmark_gate",
        "aese_closure_status",
        "aese_security_boundary_check",
    }

    # In hot-cold mode, all 5 AESE tools are cold (preserving hot token budget) and discoverable.
    db_path = tmp_path / "aese_mcp.db"
    hub_hc = AegisMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold", verification_db_path=db_path)
    hot_resp, _ = hub_hc.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 100, "method": "tools/list", "params": {}})
    assert hot_resp is not None
    hot_names = {t["name"] for t in hot_resp["result"]["tools"]}
    assert hot_names.isdisjoint(expected_tools)

    disc_resp, _ = hub_hc.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "aegis_discover_tools", "arguments": {"query": "aese"}},
        }
    )
    assert disc_resp is not None and disc_resp["result"]["isError"] is False
    discovered = set(disc_resp["result"]["structuredContent"]["matched_tools"])
    assert expected_tools.issubset(discovered)

    # In full mode, all 5 AESE tools appear and every schema stays within compact budget <= 13 KiB.
    hub_full = AegisMcpServer(workspace_root=tmp_path, catalog_mode="full", verification_db_path=db_path)
    full_resp, _ = hub_full.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 102, "method": "tools/list", "params": {}})
    assert full_resp is not None
    tools_by_name = {t["name"]: t for t in full_resp["result"]["tools"]}
    assert expected_tools.issubset(set(tools_by_name))
    for name in expected_tools:
        schema = tools_by_name[name]["inputSchema"]
        validate_mcp_tool_schema_budget(schema, profile="compact")
        assert (
            len(json.dumps(schema, separators=(",", ":")).encode("utf-8")) <= COMPACT_MCP_TOOL_SCHEMA_SERIALIZED_BYTES
        )

    # Live call: aese_plan_obligations creates a persisted session + semantic boundary matrix
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "auth.py").write_text(
        "def authorize(token: str) -> bool:\n    return bool(token)\n", encoding="utf-8"
    )
    plan_resp, _ = hub_full.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "aese_plan_obligations",
                "arguments": {
                    "task_description": "Validate auth token boundary in pkg/auth.py",
                    "expected_behavior": "check_token rejects empty string and accepts non-empty token",
                    "changed_files": ["pkg/auth.py"],
                    "enforcement_mode": "ENFORCED",
                },
            },
        }
    )
    assert plan_resp is not None and plan_resp["result"]["isError"] is False
    plan_sc = plan_resp["result"]["structuredContent"]
    session_id = str(plan_sc["session_id"])
    assert session_id
    assert len(plan_sc["semantic_matrix"]["obligations"]) >= 1

    # Live call: aese_closure_status reports CLOSURE_INCOMPLETE before evidence is recorded
    closure_resp, _ = hub_full.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "aese_closure_status",
                "arguments": {"session_id": session_id, "require_enforced": True},
            },
        }
    )
    assert closure_resp is not None and closure_resp["result"]["isError"] is False
    closure_sc = closure_resp["result"]["structuredContent"]
    assert closure_sc["closed"] is False
    assert "CLOSURE_INCOMPLETE" in closure_sc["error_codes"]
    assert closure_sc["ledger_chain_valid"] is True

    # Live call: aese_security_boundary_check flags missing negative control for security-sensitive auth.py
    sec_resp, _ = hub_full.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "aese_security_boundary_check",
                "arguments": {"changed_files": ["pkg/auth.py"]},
            },
        }
    )
    assert sec_resp is not None and sec_resp["result"]["isError"] is False
    sec_sc = sec_resp["result"]["structuredContent"]
    assert sec_sc["ok"] is False
    assert sec_sc["security_sensitive"] is True
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in sec_sc["error_codes"]


def test_code_mode_blocks_module_escape_matchclass_format_and_infinite_loop(tmp_path: Path) -> None:
    """SEC-SDK-001: aegis.code_mode blocks stdlib escape, MatchClass, format, private attrs, and runaway loops."""

    import sys

    srv = AegisMcpServer(workspace_root=tmp_path)

    def _run_code(script: str, *, timeout_seconds: float = 5.0) -> dict[str, object]:
        resp, _ = srv.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "aegis.code_mode",
                    "arguments": {"script": script, "timeout_seconds": timeout_seconds},
                },
            }
        )
        assert resp is not None
        return dict(resp["result"])

    # Case A: live stdlib module escape via json.codecs.sys.modules must fail closed
    res_mod = _run_code("result = sorted(json.codecs.sys.modules.keys())[:5]")
    assert res_mod["isError"] is True

    # Case B: PEP 634 ast.MatchClass dunder extraction must be rejected at AST validation
    res_match = _run_code("x = 'hi'\nmatch x:\n  case str(__class__=cls_obj):\n    result = str(cls_obj)\n")
    assert res_match["isError"] is True

    # Case C: str.format / format_map attribute traversal and leading-underscore identifiers rejected
    res_fmt = _run_code("result = '{0.__class__}'.format(0)")
    assert res_fmt["isError"] is True
    res_priv = _run_code("_secret = 1\nresult = _secret")
    assert res_priv["isError"] is True

    # Case D: infinite loop terminates via per-thread step/time budget instead of hanging
    res_loop = _run_code("while True:\n  pass\n", timeout_seconds=0.2)
    assert res_loop["isError"] is True

    # Positive control + stdout isolation: safe helpers work and host sys.stdout is never mutated
    orig_stdout = sys.stdout
    res_ok = _run_code(
        "data = json.loads('{\"n\": 9}')\n"
        "print('isolated-out', int(math.sqrt(data['n'])))\n"
        "result = {'vals': re.findall(r'\\d+', 'a12b34'), 'dumped': json.dumps(data, sort_keys=True)}\n"
    )
    assert sys.stdout is orig_stdout
    assert res_ok["isError"] is False
    sc = dict(res_ok["structuredContent"])  # type: ignore[arg-type]
    assert sc["stdout"] == "isolated-out 3\n"
    assert sc["result"] == {"vals": ["12", "34"], "dumped": '{"n": 9}'}


def test_loopback_http_mcp_rejects_dns_rebinding_csrf_and_forged_sessions(tmp_path: Path) -> None:
    """SEC-SDK-002: loopback HTTP MCP enforces Host, Origin, Content-Type, Bearer auth, and server-minted sessions."""

    import http.client
    from urllib.parse import urlsplit

    srv = AegisMcpServer(workspace_root=tmp_path)
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "sec-test"}},
        }
    ).encode("utf-8")
    list_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8")

    with srv.serve_loopback_http(auth_token="bound-token-abc") as url:
        parsed = urlsplit(url)
        assert parsed.hostname and parsed.port
        host_port = f"{parsed.hostname}:{parsed.port}"

        def _raw_req(
            method: str,
            headers: dict[str, str],
            body: bytes | None = None,
        ) -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
            try:
                conn.putrequest(method, parsed.path, skip_host=True)
                for k, v in headers.items():
                    conn.putheader(k, v)
                if body is not None:
                    conn.putheader("Content-Length", str(len(body)))
                conn.endheaders()
                if body is not None:
                    conn.send(body)
                resp = conn.getresponse()
                return resp.status, dict(resp.getheaders()), resp.read()
            finally:
                conn.close()

        auth_hdr = {"Authorization": "Bearer bound-token-abc"}

        # Non-loopback Host (DNS rebinding) -> 403
        st, _, _ = _raw_req(
            "POST",
            {"Host": f"untrusted.example:{parsed.port}", "Content-Type": "application/json", **auth_hdr},
            init_body,
        )
        assert st == 403

        # Cross-origin Origin -> 403
        st, _, _ = _raw_req(
            "POST",
            {
                "Host": host_port,
                "Origin": "https://untrusted.example",
                "Content-Type": "application/json",
                **auth_hdr,
            },
            init_body,
        )
        assert st == 403

        # Null Origin -> 403
        st, _, _ = _raw_req(
            "POST",
            {"Host": host_port, "Origin": "null", "Content-Type": "application/json", **auth_hdr},
            init_body,
        )
        assert st == 403

        # CORS simple POST with text/plain -> 415
        st, _, _ = _raw_req("POST", {"Host": host_port, "Content-Type": "text/plain", **auth_hdr}, init_body)
        assert st == 415

        # Missing / wrong bearer token -> 401
        st, _, _ = _raw_req("POST", {"Host": host_port, "Content-Type": "application/json"}, init_body)
        assert st == 401

        # Uninitialized tools/list without Mcp-Session-Id -> 403
        st, _, _ = _raw_req("POST", {"Host": host_port, "Content-Type": "application/json", **auth_hdr}, list_body)
        assert st == 403

        # Client-chosen Mcp-Session-Id on initialize -> 403
        st, _, _ = _raw_req(
            "POST",
            {
                "Host": host_port,
                "Content-Type": "application/json",
                "Mcp-Session-Id": "client-forged-sid",
                **auth_hdr,
            },
            init_body,
        )
        assert st == 403

        # Forged Mcp-Session-Id on tools/list -> 403
        st, _, _ = _raw_req(
            "POST",
            {
                "Host": host_port,
                "Content-Type": "application/json",
                "Mcp-Session-Id": "sess-forged-1",
                **auth_hdr,
            },
            list_body,
        )
        assert st == 403

        # Valid initialize mints server-issued Mcp-Session-Id
        st, hdrs, _ = _raw_req("POST", {"Host": host_port, "Content-Type": "application/json", **auth_hdr}, init_body)
        assert st == 200
        minted_sid = hdrs.get("Mcp-Session-Id", "")
        assert minted_sid.startswith("http-")

        # Subsequent tools/list with minted Mcp-Session-Id succeeds
        st, _, _ = _raw_req(
            "POST",
            {"Host": host_port, "Content-Type": "application/json", "Mcp-Session-Id": minted_sid, **auth_hdr},
            list_body,
        )
        assert st == 200

        # DELETE with unknown session fails closed (403); valid session returns 204 and invalidates session
        st, _, _ = _raw_req("DELETE", {"Host": host_port, "Mcp-Session-Id": "sess-forged-1", **auth_hdr})
        assert st == 403
        st, _, _ = _raw_req("DELETE", {"Host": host_port, "Mcp-Session-Id": minted_sid, **auth_hdr})
        assert st == 204
        st, _, _ = _raw_req(
            "POST",
            {"Host": host_port, "Content-Type": "application/json", "Mcp-Session-Id": minted_sid, **auth_hdr},
            list_body,
        )
        assert st == 403


def test_audit_consensus_blocks_receipt_poisoning_veto_overwrite_case_self_vote_and_key_reuse(
    tmp_path: Path,
) -> None:
    """SEC-SDK-004 & SEC-SDK-008: reject caller receipts, veto overwrite, case self-vote, key reuse, and downgrade."""

    from aegis_cognition.team_protocol import AuditVote, ChallengeFinding, generate_ed25519_keypair

    srv = AegisMcpServer(workspace_root=tmp_path)
    srv.audit_ledger.register_obligation("verify auth boundary", required_receipt_ids=("rcpt_real",))

    def _call(name: str, arguments: dict[str, object]) -> dict[str, object]:
        resp, _ = srv.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 301, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        )
        assert resp is not None
        return dict(resp["result"])

    # 1. Caller-supplied verified_receipts in aegis_audit_open_packet must be rejected
    poison_res = _call(
        "aegis_audit_open_packet",
        {
            "spec_text": "Verify auth boundary",
            "diff_hunks": ["+ check()"],
            "evidence_handles": ["@patch:" + "a" * 32],
            "author_agent_id": "Author-A",
            "total_auditors": 2,
            "verified_receipts": {"rcpt_real": "b" * 64},
        },
    )
    assert poison_res["isError"] is True

    # 2. Open valid blinded packet
    open_res = _call(
        "aegis_audit_open_packet",
        {
            "spec_text": "Verify auth boundary",
            "diff_hunks": ["+ check()"],
            "evidence_handles": ["@patch:" + "a" * 32],
            "author_agent_id": "Author-A",
            "total_auditors": 2,
        },
    )
    assert open_res["isError"] is False
    opened = dict(open_res["structuredContent"])  # type: ignore[arg-type]
    packet_id = str(opened["packet_id"])
    digest = str(opened["submission_digest"])

    # 3. Honest aud-1 records a FATAL_COUNTEREXAMPLE veto (must use host-registered trusted key)
    priv_1, pub_1 = generate_ed25519_keypair()
    srv.register_trusted_auditor_key("aud-1", pub_1)
    veto_finding = ChallengeFinding(
        severity="FATAL_COUNTEREXAMPLE",
        description="bypass found",
        reproducible_check="pytest -q",
        exit_code=1,
        output_digest="a" * 64,
    )
    veto_vote = AuditVote.signed(
        auditor_id="aud-1",
        submission_digest=digest,
        approved=False,
        private_key_hex=priv_1,
        voter_role="auditor",
        findings=(veto_finding,),
    )
    res_veto = _call(
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "aud-1",
            "voter_role": "auditor",
            "approved": False,
            "auditor_pubkey_hex": pub_1,
            "signature_hex": veto_vote.signature_hex,
            "fatal_counterexample": veto_finding.description,
            "reproducible_check": veto_finding.reproducible_check,
            "exit_code": veto_finding.exit_code,
            "output_digest": veto_finding.output_digest,
        },
    )
    assert res_veto["isError"] is False
    assert dict(res_veto["structuredContent"])["status"] == "VETOED_COUNTEREXAMPLE"  # type: ignore[arg-type]

    # 4. Attacker cannot overwrite aud-1's recorded veto with a fresh approving vote
    priv_atk, pub_atk = generate_ed25519_keypair()
    overwrite_vote = AuditVote.signed(
        auditor_id="aud-1",
        submission_digest=digest,
        approved=True,
        private_key_hex=priv_atk,
        voter_role="auditor",
    )
    res_overwrite = _call(
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "aud-1",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": pub_atk,
            "signature_hex": overwrite_vote.signature_hex,
        },
    )
    assert res_overwrite["isError"] is True

    # 5. Case-variant self-vote ('author-a' vs 'Author-A') must be rejected
    self_vote = AuditVote.signed(
        auditor_id="author-a",
        submission_digest=digest,
        approved=True,
        private_key_hex=priv_atk,
        voter_role="auditor",
    )
    res_self = _call(
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "author-a",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": pub_atk,
            "signature_hex": self_vote.signature_hex,
        },
    )
    assert res_self["isError"] is True

    # 6. Reusing one Ed25519 pubkey across two distinct auditor_ids must be rejected
    srv.register_trusted_auditor_key("aud-2", pub_atk)
    v_a = AuditVote.signed(
        auditor_id="aud-2",
        submission_digest=digest,
        approved=True,
        private_key_hex=priv_atk,
        voter_role="auditor",
    )
    res_a = _call(
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "aud-2",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": pub_atk,
            "signature_hex": v_a.signature_hex,
        },
    )
    assert res_a["isError"] is False
    srv.register_trusted_auditor_key("aud-3", pub_atk)
    v_b = AuditVote.signed(
        auditor_id="aud-3",
        submission_digest=digest,
        approved=True,
        private_key_hex=priv_atk,
        voter_role="verifier",
    )
    res_b = _call(
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "aud-3",
            "voter_role": "verifier",
            "approved": True,
            "auditor_pubkey_hex": pub_atk,
            "signature_hex": v_b.signature_hex,
        },
    )
    assert res_b["isError"] is True

    # 7. Host-configured trusted_auditor_keys enforces server-pinned pubkeys
    priv_t, pub_t = generate_ed25519_keypair()
    pinned_srv = AegisMcpServer(workspace_root=tmp_path, trusted_auditor_keys={"aud-trusted": pub_t})
    p_open_r, _ = pinned_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_open_packet",
                "arguments": {
                    "spec_text": "Pinned key check",
                    "diff_hunks": ["+ ok"],
                    "evidence_handles": ["@patch:" + "c" * 32],
                    "author_agent_id": "author-z",
                    "total_auditors": 1,
                },
            },
        }
    )
    assert p_open_r is not None
    p_sc = dict(p_open_r["result"]["structuredContent"])
    unreg_vote = AuditVote.signed(
        auditor_id="aud-rogue",
        submission_digest=str(p_sc["submission_digest"]),
        approved=True,
        private_key_hex=priv_atk,
        voter_role="auditor",
    )
    r_unreg, _ = pinned_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_cast_vote",
                "arguments": {
                    "packet_id": p_sc["packet_id"],
                    "auditor_id": "aud-rogue",
                    "voter_role": "auditor",
                    "approved": True,
                    "auditor_pubkey_hex": pub_atk,
                    "signature_hex": unreg_vote.signature_hex,
                },
            },
        }
    )
    assert r_unreg is not None and r_unreg["result"]["isError"] is True
    reg_vote = AuditVote.signed(
        auditor_id="aud-trusted",
        submission_digest=str(p_sc["submission_digest"]),
        approved=True,
        private_key_hex=priv_t,
        voter_role="auditor",
    )
    r_reg, _ = pinned_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 304,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_cast_vote",
                "arguments": {
                    "packet_id": p_sc["packet_id"],
                    "auditor_id": "aud-trusted",
                    "voter_role": "auditor",
                    "approved": True,
                    "auditor_pubkey_hex": pub_t,
                    "signature_hex": reg_vote.signature_hex,
                },
            },
        }
    )
    assert r_reg is not None and r_reg["result"]["isError"] is False

    # 8. SEC-SDK-008: dummy coverage_scopes + promotion_mode=False cannot downgrade aegis_audit_evaluate
    from aegis_cognition.team_protocol import AdversarialAuditGate

    eval_srv = AegisMcpServer(workspace_root=tmp_path)
    p1, k1 = generate_ed25519_keypair()
    p2, k2 = generate_ed25519_keypair()
    eval_spec = "Verify server-authoritative promotion mode"
    eval_hunks = ["+ enforce_promotion()"]
    eval_handles = ["@patch:" + "d" * 32]
    eval_packet = AdversarialAuditGate.blind_submission(
        spec_text=eval_spec,
        diff_hunks=eval_hunks,
        evidence_handles=eval_handles,
        raw_claims=[],
        author_agent_id="author-1",
    )
    sub_digest = eval_packet.submission_digest
    ev1 = AuditVote.signed(auditor_id="v1", submission_digest=sub_digest, approved=True, private_key_hex=p1)
    ev2 = AuditVote.signed(auditor_id="v2", submission_digest=sub_digest, approved=True, private_key_hex=p2)
    eval_resp, _ = eval_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 305,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": eval_spec,
                    "diff_hunks": eval_hunks,
                    "evidence_handles": eval_handles,
                    "author_agent_id": "author-1",
                    "total_auditors": 2,
                    "promotion_mode": False,
                    "coverage_scopes": ["dummy"],
                    "votes": [
                        {
                            "auditor_id": "v1",
                            "voter_role": "auditor",
                            "approved": True,
                            "auditor_pubkey_hex": k1,
                            "signature_hex": ev1.signature_hex,
                        },
                        {
                            "auditor_id": "v2",
                            "voter_role": "auditor",
                            "approved": True,
                            "auditor_pubkey_hex": k2,
                            "signature_hex": ev2.signature_hex,
                        },
                    ],
                },
            },
        }
    )
    assert eval_resp is not None and eval_resp["result"]["isError"] is False
    eval_sc = dict(eval_resp["result"]["structuredContent"])
    assert eval_sc["admitted"] is False
    assert eval_sc["status"] == "UNVERIFIED_OBLIGATIONS"
    assert "no_registered_obligations" in eval_sc["missing_obligations"]

    # Registered obligation without verified receipt digest must still fail closed even with dummy coverage_scopes
    req_oid = eval_srv.audit_ledger.register_obligation("verify required receipt", required_receipt_ids=("rcpt_req",))
    eval_srv.audit_ledger.record_verified_receipt("rcpt_req", output_digest="e" * 64)
    ev1_r = AuditVote.signed(
        auditor_id="v1",
        submission_digest=sub_digest,
        approved=True,
        private_key_hex=p1,
        verified_receipt_ids=("rcpt_req",),
    )
    ev2_r = AuditVote.signed(
        auditor_id="v2",
        submission_digest=sub_digest,
        approved=True,
        private_key_hex=p2,
        verified_receipt_ids=("rcpt_req",),
    )
    eval_resp2, _ = eval_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 306,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": eval_spec,
                    "diff_hunks": eval_hunks,
                    "evidence_handles": eval_handles,
                    "author_agent_id": "author-1",
                    "total_auditors": 2,
                    "promotion_mode": False,
                    "coverage_scopes": ["dummy"],
                    "votes": [
                        {
                            "auditor_id": "v1",
                            "voter_role": "auditor",
                            "approved": True,
                            "auditor_pubkey_hex": k1,
                            "signature_hex": ev1_r.signature_hex,
                            "verified_receipt_ids": ["rcpt_req"],
                        },
                        {
                            "auditor_id": "v2",
                            "voter_role": "auditor",
                            "approved": True,
                            "auditor_pubkey_hex": k2,
                            "signature_hex": ev2_r.signature_hex,
                            "verified_receipt_ids": ["rcpt_req"],
                        },
                    ],
                },
            },
        }
    )
    assert eval_resp2 is not None and eval_resp2["result"]["isError"] is False
    eval_sc2 = dict(eval_resp2["result"]["structuredContent"])
    assert eval_sc2["admitted"] is False
    assert eval_sc2["status"] == "UNVERIFIED_OBLIGATIONS"
    assert req_oid in eval_sc2["missing_obligations"]


def test_aese_verify_change_blocks_cli_flag_injection_and_workspace_escapes(tmp_path: Path) -> None:
    """SEC-SDK-006: aese_verify_change blocks pytest flag injection, outside paths, cargo overrides, and git flags."""

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (ws / "test_app.py").write_text(
        "from app import add\ndef test_ok():\n    assert add(1, 2) == 3\n", encoding="utf-8"
    )

    outside_xml = tmp_path / "outside_junit.xml"
    outside_py = tmp_path / "outside_exec.py"
    outside_py.write_text("raise AssertionError('must never execute')\n", encoding="utf-8")
    outside_baseline = tmp_path / "outside_baseline.xml"
    outside_baseline.write_text('<testsuite><testcase name="secret_case"/></testsuite>', encoding="utf-8")

    srv = AegisMcpServer(workspace_root=ws, verification_db_path=ws / "v.db")

    def _verify(extra: dict[str, object]) -> dict[str, object]:
        base: dict[str, object] = {
            "changed_files": ["app.py"],
            "test_targets": ["test_app.py"],
            "run_mutation_gate": False,
        }
        base.update(extra)
        resp, _ = srv.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 401,
                "method": "tools/call",
                "params": {"name": "aese_verify_change", "arguments": base},
            }
        )
        assert resp is not None
        return dict(resp["result"])

    # Pytest flag injection (--junitxml outside workspace, -o xfail_strict=false)
    assert _verify({"test_targets": ["test_app.py", f"--junitxml={outside_xml}"]})["isError"] is True
    assert not outside_xml.exists()
    assert _verify({"test_targets": ["-o", "xfail_strict=false", "test_app.py"]})["isError"] is True

    # Out-of-workspace test targets and traversal
    assert _verify({"test_targets": [str(outside_py)]})["isError"] is True
    assert _verify({"test_targets": ["../outside_exec.py"]})["isError"] is True

    # Out-of-workspace baseline JUnit XML read
    assert _verify({"baseline_junit_xml": str(outside_baseline)})["isError"] is True

    # Disallowed cargo_args flags
    assert _verify({"cargo_args": ["--manifest-path=/tmp/evil/Cargo.toml"]})["isError"] is True
    assert _verify({"cargo_args": ["--output-path=/tmp/evil.json"]})["isError"] is True
    assert _verify({"cargo_args": ["--config=build.rustc=sh"]})["isError"] is True

    # Disallowed git base_ref option flag
    assert _verify({"base_ref": "--no-checkout"})["isError"] is True


def test_harness_delegation_terminates_positional_prompt_options() -> None:
    """S3B-01: positional harnesses emit '--' and ALL harnesses reject leading '-' prompts."""

    import argparse

    codex_cmd = HarnessDelegationAdapter.build_cli_command("codex", "Refactor auth safely")
    assert codex_cmd == ("codex", "exec", "--json", "--ephemeral", "--", "Refactor auth safely")

    dsh_cmd = HarnessDelegationAdapter.build_cli_command("dsh", "Refactor auth safely")
    assert dsh_cmd == ("dsh", "run", "--non-interactive", "--", "Refactor auth safely")

    # Verify standard CLI parser treats payload after '--' strictly as positional prompt
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--ephemeral", action="store_true")
    parser.add_argument("--config", default=None)
    parser.add_argument("prompt")
    parsed = parser.parse_args(list(codex_cmd[2:]))
    assert parsed.config is None
    assert parsed.prompt == "Refactor auth safely"

    for harness in HarnessDelegationAdapter.SUPPORTED:
        with pytest.raises(ExtensionError, match="option prefix"):
            HarnessDelegationAdapter.build_cli_command(harness, "--dangerously-skip-permissions")
