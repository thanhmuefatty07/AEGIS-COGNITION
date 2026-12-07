"""Comprehensive Phase 2 L2 regressions: FFI hardening, S3B-01..12, bidirectional ACP, UTCP, and Stream 2."""

from __future__ import annotations

import base64
import io
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aegis_cognition import cli
from aegis_cognition.agent_efficiency import (
    DisposableWorktree,
    ObservationPack,
    _ignore_disposable_worktree_entries,
)
from aegis_cognition.desktop_service import DesktopService
from aegis_cognition.extensions import ExtensionError
from aegis_cognition.hypergraph import (
    HypergraphEdgeSpec,
    HypergraphEngine,
    HypergraphNodeSpec,
)
from aegis_cognition.mcp_server import (
    AcpRegistryClient,
    AegisAcpClient,
    AegisAcpServer,
    AegisMcpServer,
    HarnessDelegationAdapter,
    validate_utcp_manual,
)
from aegis_cognition.team_protocol import AuditVote, generate_ed25519_keypair
from core.python.aegis.cache_economics import CachePromptPlan, build_b6_cache_prompt_plan
from core.python.aegis.code_intelligence import (
    CodeIntelligenceError,
    estimate_bpe_calibrated_tokens,
    extract_markdown_sections,
    read_markdown_section_slice,
    read_symbol_slice,
)
from core.python.aegis.connection_clients import (
    AnthropicMessagesClient,
    OpenAICompatibleClient,
    OpenAIResponsesClient,
    XaiResponsesClient,
)
from core.python.aegis.connections import ConnectionRecord
from core.python.aegis.context_compiler import ContextCompiler
from core.python.aegis.desktop_protocol import REQUEST_SCHEMA
from core.python.aegis.discovery import DiscoveryError, discover_connection_models
from core.python.aegis.mcp_oauth import McpOAuthClient, McpOAuthError, resolve_pinned_oauth_host
from core.python.aegis.oauth_keeper import read_private_json_or_quarantine
from core.python.bridge_mmap import (
    MMAP_BRIDGE_HEADER_BYTES,
    MMAP_BRIDGE_MAGIC,
    MMAP_BRIDGE_PAYLOAD_ALIGNMENT,
    MMAP_BRIDGE_VERSION,
    MmapBridgeFrame,
)


def _rpc(srv: AegisMcpServer, req_id: int, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
    resp, _notes = srv.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
    )
    assert resp is not None
    return resp


def test_s3a_ffi_02_bridge_mmap_blake3_truncation_and_buffer_error(tmp_path: Path) -> None:
    import blake3

    short_path = tmp_path / "short.bin"
    short_path.write_bytes(b"short")
    with pytest.raises(ValueError, match="short mmap bridge header"):
        MmapBridgeFrame(short_path)

    payload = b'{"ok":true}'
    digest = blake3.blake3(payload).digest()
    header = (
        struct.pack(
            "<8sIIQII16s16sQQ32s",
            MMAP_BRIDGE_MAGIC,
            MMAP_BRIDGE_VERSION,
            MMAP_BRIDGE_HEADER_BYTES,
            0xAE1515,
            1,
            MMAP_BRIDGE_PAYLOAD_ALIGNMENT,
            (1).to_bytes(16, "little"),
            (1).to_bytes(16, "little"),
            MMAP_BRIDGE_HEADER_BYTES,
            len(payload),
            digest,
        )
        + b"\x00" * 16
    )
    assert len(header) == MMAP_BRIDGE_HEADER_BYTES

    bad_path = tmp_path / "corrupt.bin"
    bad_path.write_bytes(header + b'{"ok":nope}')
    with pytest.raises(ValueError, match="BLAKE3"):
        MmapBridgeFrame(bad_path)

    good_path = tmp_path / "valid.bin"
    good_path.write_bytes(header + payload)
    frame = MmapBridgeFrame(good_path)
    view = frame.payload_view()
    assert bytes(view) == payload
    # Closing while a memoryview export exists raises BufferError and retains _mmap
    with pytest.raises(BufferError):
        frame.close()
    assert frame._mmap is not None
    view.release()
    frame.close()
    assert frame._mmap is None


def test_s3a_ffi_04_hypergraph_chunking_and_native_handle_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, object]] = []

    class _FakeNative:
        def aegis_hypergraph_open(self, _db_path: object, _csr_path: object) -> int:
            calls.append(("open", 1))
            return 42

        def aegis_hypergraph_upsert_delta(
            self,
            handle_id: int,
            payload: str,
            _db_path: object = None,
        ) -> str:
            decoded = json.loads(payload)
            calls.append(
                (
                    "upsert",
                    (
                        handle_id,
                        len(decoded["nodes"]),
                        len(decoded["hyperedges"]),
                        bool(decoded["deduplicate"]),
                        bool(decoded["recluster"]),
                    ),
                )
            )
            return json.dumps({"status": "ok"})

        def aegis_hypergraph_close(self, handle_id: int) -> bool:
            calls.append(("close", handle_id))
            return True

    monkeypatch.setattr("aegis_cognition.hypergraph._load_native_nerve", lambda: _FakeNative())
    engine = HypergraphEngine()
    nodes = [HypergraphNodeSpec(node_id=i + 1, label=f"n{i}", kind="concept") for i in range(5_050)]
    edges = [HypergraphEdgeSpec(hyperedge_id=1, relation="rel", sources=(1,), targets=(2,))]

    with engine:
        hid = engine.open_native_handle()
        assert hid == 42
        engine.upsert_delta_native(nodes=nodes, edges=edges, deduplicate=True, recluster=True)

    upsert_calls = [item[1] for item in calls if item[0] == "upsert"]
    assert upsert_calls == [
        (42, 5_000, 0, False, False),
        (42, 50, 0, False, False),
        (42, 0, 1, True, True),
    ]
    assert ("close", 42) in calls


def test_s3b_01_windows_cmd_shim_resolution_and_uniform_dash_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Sibling .exe resolution
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir()
    cmd_shim = shim_dir / "tool.cmd"
    cmd_shim.write_text("@echo off\r\n", encoding="utf-8")
    exe_sibling = shim_dir / "tool.exe"
    exe_sibling.write_bytes(b"MZ")
    resolved, prefix = HarnessDelegationAdapter._resolve_safe_executable(str(cmd_shim))
    assert Path(resolved) == exe_sibling
    assert prefix == ()

    # 2. npm-style %~dp0\entry.js resolution -> direct node execution without cmd.exe
    npm_dir = tmp_path / "npm"
    npm_dir.mkdir()
    fake_node = npm_dir / "node.exe"
    fake_node.write_bytes(b"MZ")
    pkg_dir = npm_dir / "node_modules" / "demo"
    pkg_dir.mkdir(parents=True)
    entry_js = pkg_dir / "index.mjs"
    entry_js.write_text("console.log('ok');\n", encoding="utf-8")
    npm_cmd = npm_dir / "demo.cmd"
    npm_cmd.write_text('@"%~dp0\\node.exe" "%~dp0\\node_modules\\demo\\index.mjs" %*\r\n', encoding="utf-8")
    monkeypatch.setattr("shutil.which", lambda name, path=None: str(fake_node) if name == "node" else None)
    resolved_node, node_prefix = HarnessDelegationAdapter._resolve_safe_executable(str(npm_cmd))
    assert Path(resolved_node) == fake_node
    assert node_prefix == (str(entry_js.resolve()),)

    # 3. Hostile .cmd without sibling .exe or valid .js fails closed
    bad_cmd = tmp_path / "evil.cmd"
    bad_cmd.write_text("@echo off\r\ncalc.exe %*\r\n", encoding="utf-8")
    with pytest.raises(ExtensionError, match="unsafe Windows batch shim"):
        HarnessDelegationAdapter._resolve_safe_executable(str(bad_cmd))

    # 4. Uniform leading '-' guard across every supported harness
    for h in HarnessDelegationAdapter.SUPPORTED:
        with pytest.raises(ExtensionError, match="option prefix"):
            HarnessDelegationAdapter.build_cli_command(h, "  --evil-flag")


def test_s3b_02_code_mode_abort_trace_bypass_redos_schema_and_wasm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv = AegisMcpServer(workspace_root=tmp_path)

    # 1. AST bans bare except: and catching BaseException
    for bad_script in (
        "try:\n  x = 1\nexcept:\n  x = 2\n",
        "try:\n  x = 1\nexcept BaseException:\n  x = 2\n",
        "try:\n  x = 1\nexcept (ValueError, BaseException):\n  x = 2\n",
    ):
        resp = _rpc(
            srv,
            1,
            "tools/call",
            {"name": "aegis.code_mode", "arguments": {"script": bad_script}},
        )
        assert resp["result"]["isError"] is True

    # 2. Exception catching inside script cannot swallow _CodeModeAbort
    loop_script = "while True:\n  try:\n    pass\n  except Exception:\n    pass\n"
    loop_resp = _rpc(
        srv,
        2,
        "tools/call",
        {"name": "aegis.code_mode", "arguments": {"script": loop_script, "timeout_seconds": 0.2}},
    )
    assert loop_resp["result"]["isError"] is True

    # 3. sys.settrace(None) around host tool_def.handler calls
    trace_states: list[object] = []

    def _probe_handler(_args: dict[str, object], _session: object) -> dict[str, object]:
        trace_states.append(sys.gettrace())
        return {"trace_cleared": sys.gettrace() is None}

    srv.catalog.register(
        name="probe_trace_cleared",
        description="Probe trace cleared inside host call",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        hot=False,
        read_only=True,
        handler=_probe_handler,
    )
    probe_resp = _rpc(
        srv,
        3,
        "tools/call",
        {
            "name": "aegis.code_mode",
            "arguments": {"script": "result = call_tool('probe_trace_cleared', {})"},
        },
    )
    assert probe_resp["result"]["isError"] is False
    assert trace_states == [None]

    # 4. C-level ReDoS cannot hang worker thread past deadline: fast fail-fast or TimeoutError -> isError=True
    started = time.monotonic()
    redos_resp = _rpc(
        srv,
        4,
        "tools/call",
        {
            "name": "aegis.code_mode",
            "arguments": {
                "script": "result = re.findall(r'(a+)+b', 'a' * 35 + '!')",
                "timeout_seconds": 0.2,
            },
        },
    )
    elapsed = time.monotonic() - started
    assert elapsed < 1.0
    assert redos_resp["result"]["structuredContent"]["result"] == [] or redos_resp["result"]["isError"] is True

    monkeypatch.setattr(
        "aegis_cognition.mcp_server._regex.findall",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(TimeoutError("regex timed out")),
    )
    re_timeout_resp = _rpc(
        srv,
        40,
        "tools/call",
        {
            "name": "aegis.code_mode",
            "arguments": {
                "script": "result = re.findall(r'a+', 'aaa')",
                "timeout_seconds": 0.2,
            },
        },
    )
    assert re_timeout_resp["result"]["isError"] is True
    monkeypatch.undo()

    # 5. WasmPlugin execution path wired via native_module()
    class _FakeWasmPlugin:
        def __init__(self, module_bytes: bytes, **kwargs: object) -> None:
            self.module_bytes = module_bytes
            self.kwargs = kwargs

        def call(self, fn: str, payload: bytes) -> tuple[bytes, int]:
            return (f"{fn}:{payload.decode('utf-8')}".encode(), 3)

    monkeypatch.setattr(
        "aegis_cognition.mcp_server.native_module", lambda: type("N", (), {"WasmPlugin": _FakeWasmPlugin})()
    )
    wasm_resp = _rpc(
        srv,
        5,
        "tools/call",
        {
            "name": "aegis.code_mode",
            "arguments": {
                "script": "wasm",
                "wasm_module_hex": "0061736d01000000",
                "wasm_function": "run",
                "wasm_input": "hello-wasm",
            },
        },
    )
    assert wasm_resp["result"]["isError"] is False
    assert wasm_resp["result"]["structuredContent"]["runtime"] == "wasmtime"
    assert wasm_resp["result"]["structuredContent"]["result"] == "run:hello-wasm"


def test_s3b_03_worktree_no_hardlink_and_credential_filtering(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    host_file = repo / "app.py"
    host_file.write_text("VALUE = 1\n", encoding="utf-8")
    (repo / ".netrc").write_text("machine example login u password p\n", encoding="utf-8")
    (repo / ".npmrc").write_text("//registry.npmjs.org/:_authToken=secret\n", encoding="utf-8")
    (repo / ".pypirc").write_text("[pypi]\npassword=secret\n", encoding="utf-8")
    (repo / "id_ecdsa").write_text("PRIVATE\n", encoding="utf-8")
    (repo / ".env.example").write_text("EXAMPLE=1\n", encoding="utf-8")

    ignored = _ignore_disposable_worktree_entries(
        str(repo),
        ["app.py", ".netrc", ".npmrc", ".pypirc", "id_ecdsa", ".env.example"],
    )
    assert {".netrc", ".npmrc", ".pypirc", "id_ecdsa"}.issubset(ignored)
    assert ".env.example" not in ignored
    assert "app.py" not in ignored

    with DisposableWorktree(repo) as sandbox:
        assert not (sandbox / ".netrc").exists()
        assert not (sandbox / ".npmrc").exists()
        assert not (sandbox / ".pypirc").exists()
        assert not (sandbox / "id_ecdsa").exists()
        assert (sandbox / ".env.example").exists()
        sb_file = sandbox / "app.py"
        assert os.stat(host_file).st_ino != os.stat(sb_file).st_ino or os.stat(sb_file).st_nlink == 1
        sb_file.write_text("VALUE = 999\n", encoding="utf-8")

    assert host_file.read_text(encoding="utf-8") == "VALUE = 1\n"


def test_s3b_04_bidirectional_acp_lifecycle_confinement_and_cancel(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "hello.txt").write_bytes(b"line1\nline2\nline3\n")
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    # 1. Full in-process ACP v2 session lifecycle: list / load / resume / fork / set_mode / close
    acp_srv = AegisAcpServer(workspace_root=workspace)
    init_r, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 2}}
    )
    assert init_r is not None and init_r["result"]["protocolVersion"] == 2
    assert init_r["result"]["agentCapabilities"]["sessionFork"] is True

    new_r, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": str(workspace)}}
    )
    sid = new_r["result"]["sessionId"]  # type: ignore[index]
    fork_r, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "session/fork", "params": {"sessionId": sid}}
    )
    fork_sid = fork_r["result"]["sessionId"]  # type: ignore[index]
    assert fork_sid != sid
    list_r, _ = acp_srv.handle_message({"jsonrpc": "2.0", "id": 4, "method": "session/list", "params": {}})
    assert {s["sessionId"] for s in list_r["result"]["sessions"]} >= {sid, fork_sid}  # type: ignore[index]
    mode_r, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 5, "method": "session/set_mode", "params": {"sessionId": sid, "modeId": "plan"}}
    )
    assert mode_r["result"]["modeId"] == "plan"  # type: ignore[index]
    close_r, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 6, "method": "session/close", "params": {"sessionId": fork_sid}}
    )
    assert close_r["result"]["closed"] is True  # type: ignore[index]
    resume_closed, _ = acp_srv.handle_message(
        {"jsonrpc": "2.0", "id": 7, "method": "session/resume", "params": {"sessionId": fork_sid}}
    )
    assert "error" in resume_closed  # type: ignore[operator]

    # 2. Persistent subprocess ACP client: tolerates stdout noise + stderr + bidirectional fs/permission callbacks
    fake_agent = tmp_path / "fake_acp_agent.py"
    fake_agent.write_text(
        (
            "import json, sys\n"
            "print('INFO booting acp banner', flush=True)\n"
            "print('WARN diagnostic stderr line', file=sys.stderr, flush=True)\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    m = msg.get('method')\n"
            "    rid = msg.get('id')\n"
            "    if m == 'initialize':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'protocolVersion':2}}), flush=True)\n"
            "    elif m == 'session/new':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'sessionId':'s-real-1'}}), flush=True)\n"
            "    elif m == 'session/prompt':\n"
            "        # Ask client for confined workspace read AND denied escape read\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':900,'method':'fs/read_text_file','params':{'path':'hello.txt','line':2,'limit':1}}), flush=True)\n"
            "        ok_reply = json.loads(sys.stdin.readline())\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':901,'method':'fs/read_text_file','params':{'path':'../secret.txt'}}), flush=True)\n"
            "        esc_reply = json.loads(sys.stdin.readline())\n"
            "        print(json.dumps({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':'s-real-1','update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'chunk1'}}}}), flush=True)\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'stopReason':'end_turn','read':ok_reply.get('result',{}).get('content'),'escaped_blocked':'error' in esc_reply}}), flush=True)\n"
        ),
        encoding="utf-8",
    )
    client = AegisAcpClient((sys.executable, str(fake_agent)), cwd=workspace, allow_fs_read=True)
    res = client.run_prompt("check bidirectional", timeout_seconds=10.0)
    assert res["exit_code"] == 0
    assert res["result"]["read"] == "line2\n"
    assert res["result"]["escaped_blocked"] is True
    assert len(res["notifications"]) == 1

    # 3. Real wall-clock timeout kills stalled subprocess instead of blocking on readline
    hang_agent = tmp_path / "hang_acp.py"
    hang_agent.write_text(
        (
            "import json, sys, time\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if msg.get('method') == 'initialize':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'protocolVersion':2}}), flush=True)\n"
            "    elif msg.get('method') == 'session/new':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'sessionId':'s-hang'}}), flush=True)\n"
            "    elif msg.get('method') == 'session/prompt':\n"
            "        time.sleep(30)\n"
        ),
        encoding="utf-8",
    )
    t0 = time.monotonic()
    with pytest.raises(ExtensionError, match="timed out"):
        AegisAcpClient((sys.executable, str(hang_agent)), cwd=workspace).run_prompt("hang", timeout_seconds=0.4)
    assert time.monotonic() - t0 < 3.0

    # 4. Concurrent session/cancel in AegisAcpServer.serve_stdio interrupts active prompt worker
    started_ev = threading.Event()

    def _cancellable_prompt(
        _sid: str, _prompt: str, _sess: dict[str, object], *, cancel_event: threading.Event
    ) -> dict[str, object]:
        started_ev.set()
        cancel_event.wait(timeout=5.0)
        return {"text": "cancelled-cleanly" if cancel_event.is_set() else "finished"}

    cancel_srv = AegisAcpServer(prompt_handler=_cancellable_prompt, workspace_root=workspace)
    in_r, in_w = os.pipe()
    stdin_stream = os.fdopen(in_r, "r", encoding="utf-8")
    out_buf = io.StringIO()
    srv_thread = threading.Thread(target=cancel_srv.serve_stdio, args=(stdin_stream, out_buf), daemon=True)
    srv_thread.start()
    try:
        os.write(in_w, (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {}}) + "\n").encode())
        # Wait briefly for session creation line
        deadline = time.monotonic() + 2.0
        sid_live = ""
        while time.monotonic() < deadline and not sid_live:
            val = out_buf.getvalue().strip()
            if val:
                sid_live = json.loads(val.splitlines()[0])["result"]["sessionId"]
            else:
                time.sleep(0.02)
        assert sid_live
        os.write(
            in_w,
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "session/prompt",
                        "params": {"sessionId": sid_live, "prompt": [{"type": "text", "text": "go"}]},
                    }
                )
                + "\n"
            ).encode(),
        )
        assert started_ev.wait(timeout=2.0)
        os.write(
            in_w,
            (
                json.dumps({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid_live}}) + "\n"
            ).encode(),
        )
    finally:
        os.close(in_w)
    srv_thread.join(timeout=3.0)
    stdin_stream.close()
    responses = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
    prompt_resps = [r for r in responses if r.get("id") == 2]
    assert len(prompt_resps) == 1
    assert prompt_resps[0]["result"]["stopReason"] == "cancelled"


def test_stream1_acp_registry_utcp_and_preindexed_bm25(tmp_path: Path) -> None:
    import hashlib

    sample_reg = {
        "agents": [
            {"id": "codex_acp", "name": "Codex ACP", "version": "1.0.0", "authMode": "api_key", "sha256": "a" * 64},
            {"id": "claude_acp", "name": "Claude ACP", "version": "1.0.0", "authMode": "consumer_oauth"},
        ]
    }
    raw_bytes = json.dumps(sample_reg).encode("utf-8")
    good_sha = hashlib.sha256(raw_bytes).hexdigest()

    client = AcpRegistryClient(requester=lambda _u: raw_bytes)
    entries = client.fetch_registry(expected_sha256=good_sha)
    by_id = {e["id"]: e for e in entries}
    assert by_id["codex_acp"]["policy_mode"] == "mode_b_autonomous"
    assert by_id["claude_acp"]["policy_mode"] == "mode_a_interactive"

    with pytest.raises(ExtensionError, match="SHA-256"):
        client.fetch_registry(expected_sha256="0" * 64)

    # UTCP validation rejects private SSRF URLs and loads safe manuals into Cold catalog
    with pytest.raises(ExtensionError, match="private/link-local"):
        validate_utcp_manual(
            {
                "manual_version": "1.0.1",
                "tools": [
                    {
                        "name": "imds_probe",
                        "description": "bad",
                        "inputs": {"type": "object"},
                        "tool_call_template": {"call_template_type": "http", "url": "https://169.254.169.254/latest"},
                    }
                ],
            }
        )

    srv = AegisMcpServer(workspace_root=tmp_path, catalog_mode="hot-cold")
    exported = srv.catalog.to_utcp_manual()
    assert exported["manual_version"] == "1.0.1"
    assert len(exported["tools"]) >= 10

    load_res = _rpc(
        srv,
        10,
        "tools/call",
        {
            "name": "aegis_utcp_manual",
            "arguments": {
                "action": "load",
                "manual_source": "partner-utcp",
                "manual": {
                    "manual_version": "1.0.1",
                    "tools": [
                        {
                            "name": "weather.forecast",
                            "description": "Lookup city weather forecast",
                            "inputs": {
                                "type": "object",
                                "properties": {"city": {"type": "string"}},
                                "required": ["city"],
                            },
                            "tool_call_template": {
                                "call_template_type": "http",
                                "url": "https://api.example.com/weather",
                            },
                        }
                    ],
                },
            },
        },
    )
    assert load_res["result"]["isError"] is False
    # Pre-indexed BM25 finds registered UTCP tool and call_tool_chain invokes read-only steps
    hits = [t.name for t, _ in srv.catalog.search_bm25("weather forecast")]
    assert "utcp.weather.forecast" in hits
    chain_resp = _rpc(
        srv,
        11,
        "tools/call",
        {
            "name": "aegis.code_mode",
            "arguments": {
                "script": (
                    "steps = [{'name': 'utcp.weather.forecast', 'arguments': {'city': 'Austin'}}]\n"
                    "result = call_tool_chain(steps)\n"
                )
            },
        },
    )
    assert chain_resp["result"]["isError"] is False
    assert chain_resp["result"]["structuredContent"]["result"][0]["arguments"] == {"city": "Austin"}


def test_s3b_06_07_schema_validation_tofu_disabled_and_untracked_diff(tmp_path: Path) -> None:
    repo = tmp_path / "gitrepo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True, capture_output=True)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    # S3B-07: untracked file created inside disposable worktree is captured by `git add -N .`
    def _create_new_file(_cmd: object, cwd: Path, _timeout: float) -> tuple[int, str, str]:
        (cwd / "brand_new.py").write_text("def hello():\n    return 42\n", encoding="utf-8")
        return (0, "created brand_new.py", "")

    adapter = HarnessDelegationAdapter(repo, runner=_create_new_file)
    outcome = adapter.delegate("codex", "create brand_new.py")
    assert "brand_new.py" in outcome.changed_files
    assert outcome.diff_bytes > 0
    assert outcome.patch_persisted is True
    patch_bytes = adapter.get_patch(outcome.patch_handle)
    assert patch_bytes is not None and b"brand_new.py" in patch_bytes

    # S3B-06: schema validation -> -32602; TOFU disabled -> unregistered voter rejected even with empty registry
    srv = AegisMcpServer(workspace_root=repo)
    bad_schema = _rpc(srv, 1, "tools/call", {"name": "aegis_discover_tools", "arguments": {"query": 12345}})
    assert bad_schema["error"]["code"] == -32602  # type: ignore[index]

    missing_author = _rpc(
        srv,
        2,
        "tools/call",
        {
            "name": "aegis_audit_open_packet",
            "arguments": {"spec_text": "check", "total_auditors": 1},
        },
    )
    assert missing_author["error"]["code"] == -32602  # type: ignore[index]

    opened = _rpc(
        srv,
        3,
        "tools/call",
        {
            "name": "aegis_audit_open_packet",
            "arguments": {"spec_text": "check", "author_agent_id": "author-1", "total_auditors": 1},
        },
    )["result"]["structuredContent"]  # type: ignore[index]

    priv, pub = generate_ed25519_keypair()
    vote = AuditVote.signed(
        auditor_id="rogue-tofu",
        submission_digest=str(opened["submission_digest"]),  # type: ignore[index]
        approved=True,
        private_key_hex=priv,
        voter_role="auditor",
    )
    tofu_attempt = _rpc(
        srv,
        4,
        "tools/call",
        {
            "name": "aegis_audit_cast_vote",
            "arguments": {
                "packet_id": opened["packet_id"],  # type: ignore[index]
                "auditor_id": "rogue-tofu",
                "voter_role": "auditor",
                "approved": True,
                "auditor_pubkey_hex": pub,
                "signature_hex": vote.signature_hex,
            },
        },
    )
    assert tofu_attempt["result"]["isError"] is True  # type: ignore[index]


def _desktop_req(req_id: str, command: str, payload: dict[str, object] | None = None) -> str:
    return json.dumps(
        {
            "protocol_version": 1,
            "schema": REQUEST_SCHEMA,
            "request_id": req_id,
            "command": command,
            "payload": payload or {},
        }
    )


def test_s3b_08_desktop_daemon_auth_and_objects_inspect_rpcs(tmp_path: Path) -> None:
    service = DesktopService(profile_root=tmp_path / "profile")
    try:
        # 1. objects.inspect RPCs for acp_agents, auth_status, session_telemetry
        acp_resp = json.loads(service.dispatch(_desktop_req("r1", "objects.inspect", {"kind": "acp_agents"})))
        assert acp_resp["status"] == "ok"
        assert {a["harness"] for a in acp_resp["result"]["agents"]} >= {"codex_acp", "gemini", "copilot", "claude_acp"}

        auth_resp = json.loads(service.dispatch(_desktop_req("r2", "objects.inspect", {"kind": "auth_status"})))
        assert auth_resp["status"] == "ok"
        assert "openai" in auth_resp["result"]["auth_flows"]

        service.record_api_telemetry(
            session_id="conv-telemetry",
            provider_kind="openai",
            cache_usage={"input_tokens": 1000, "cached_tokens": 800, "output_tokens": 100},
            response_headers={"x-ratelimit-remaining-requests": "99", "x-ratelimit-limit-requests": "100"},
        )
        tel_resp = json.loads(
            service.dispatch(
                _desktop_req("r3", "objects.inspect", {"kind": "session_telemetry", "session_id": "conv-telemetry"})
            )
        )
        assert tel_resp["status"] == "ok"
        assert tel_resp["result"]["cache_telemetry"]["cache_hit_ratio"] == 0.8
        assert tel_resp["result"]["rate_limits"]["openai"]["requests_remaining"] == "99"
    finally:
        service.close()


def _ws_send_masked(sock: socket.socket, text: str) -> None:
    payload = text.encode("utf-8")
    mask = b"\x11\x22\x33\x44"
    length = len(payload)
    header = bytes([0x81, 0x80 | length]) if length < 126 else b"\x81\xfe" + length.to_bytes(2, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(header + mask + masked)


def _ws_recv_text(sock: socket.socket) -> str:
    head = sock.recv(2)
    length = head[1] & 0x7F
    if length == 126:
        length = int.from_bytes(sock.recv(2), "big")
    elif length == 127:
        length = int.from_bytes(sock.recv(8), "big")
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        assert chunk
        buf.extend(chunk)
    return buf.decode("utf-8")


def test_s3b_08_daemon_blocks_shutdown_and_mcp_skill_self_approval(tmp_path: Path) -> None:
    service = DesktopService(profile_root=tmp_path / "profile")
    info, stop_daemon = service.serve_daemon(allowed_workspace_roots=[tmp_path], block=False)
    try:
        sock = socket.create_connection(("127.0.0.1", int(info["ws_port"])), timeout=5.0)
        try:
            sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
            sock.sendall(
                (
                    f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{info['ws_port']}\r\n"
                    f"Origin: tauri://localhost\r\n"
                    f"Authorization: Bearer {info['auth_token']}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            assert "101 Switching Protocols" in sock.recv(4096).decode("ascii")

            _ws_send_masked(sock, _desktop_req("d1", "service.shutdown"))
            r1 = json.loads(_ws_recv_text(sock))
            assert r1["status"] == "error"
            assert "native host confirmation" in r1["error"]["message"]

            _ws_send_masked(
                sock,
                _desktop_req("d2", "extensions.mcp_skill_set_state", {"skill_id": "x", "approved": True}),
            )
            r2 = json.loads(_ws_recv_text(sock))
            assert r2["status"] == "error"
            assert "cannot self-approve" in r2["error"]["message"]
        finally:
            sock.close()
    finally:
        stop_daemon()
        service.close()


def test_s3b_09_ssrf_and_dns_pinning_discovery_and_mcp_oauth(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # 1. discovery.py blocks IMDS / CGNAT / NAT64 IP literals and DNS resolutions to private/link-local IPs
    cgnat_host = ".".join(("100", "64", "0", "1"))
    for bad_endpoint in (
        "https://169.254.169.254/latest",
        "https://[fd00:ec2::254]/v1",
        f"https://{cgnat_host}/v1",
        "https://2852039166/v1",
    ):
        conn = ConnectionRecord("c1", "openai-compatible", bad_endpoint, "chat-completions", None, True, 1, 0)
        with pytest.raises(DiscoveryError):
            discover_connection_models(conn)

    monkeypatch.setattr(
        "core.python.aegis.discovery.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    conn_dns = ConnectionRecord(
        "c2", "openai-compatible", "https://api.attacker.example/v1", "chat-completions", None, True, 1, 0
    )
    with pytest.raises(DiscoveryError, match="resolved to"):
        discover_connection_models(conn_dns, egress_check=lambda _cid: True)

    # 2. mcp_oauth.py blocks IMDS literals & private DNS resolutions
    class _MemStore:
        def lookup(self, _ref: str) -> str | None:
            return None

        def store(self, _ref: str, _secret: str) -> None:
            pass

        def delete(self, _ref: str) -> None:
            pass

    with pytest.raises(McpOAuthError):
        McpOAuthClient(
            endpoint="https://169.254.169.254/mcp",
            server_id="s1",
            profile_id="p1",
            client_id="cid",
            secret_store=_MemStore(),
        )

    monkeypatch.setattr(
        "core.python.aegis.mcp_oauth.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(McpOAuthError, match="resolved to"):
        resolve_pinned_oauth_host("rebind.example", 443, allow_local=False)


def test_s3b_10_11_12_oauth_keeper_cache_model_norm_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # S3B-10: transient OSError must NOT quarantine private JSON; ValueError DOES quarantine
    locked_file = tmp_path / "oauth.json"
    locked_file.write_text('{"ok": true}', encoding="utf-8")
    monkeypatch.setattr("core.python.aegis.oauth_keeper._load_native_nerve", lambda: None)
    monkeypatch.setattr(Path, "read_text", lambda _self, **_kwargs: (_ for _ in ()).throw(PermissionError("locked")))
    with pytest.raises(PermissionError):
        read_private_json_or_quarantine(locked_file)
    assert locked_file.exists()

    monkeypatch.undo()
    corrupt_file = tmp_path / "corrupt_oauth.json"
    corrupt_file.write_text("{broken-json", encoding="utf-8")
    assert read_private_json_or_quarantine(corrupt_file) == {}
    assert not corrupt_file.exists()
    assert list(tmp_path.glob("corrupt_oauth.json.corrupt.*"))

    # S3B-11: CachePromptPlan model normalization strips whitespace and casefolds
    p1 = CachePromptPlan.from_parts(provider="openai", model="  GPT-5.4 ", namespace="ns", stable_prefix="sys")
    p2 = CachePromptPlan.from_parts(provider="openai", model="gpt-5.4", namespace="ns", stable_prefix="sys")
    assert p1.model == "gpt-5.4"
    assert p1.prefix_hash == p2.prefix_hash

    # S3B-12: CSPRNG http bearer token default, registry-backed LLM builders, ACP CLI dry-runs
    t1 = cli._resolve_mcp_http_auth_token(None, no_auth=False)
    t2 = cli._resolve_mcp_http_auth_token(None, no_auth=False)
    assert t1 is not None and len(t1) >= 32 and t1 != t2
    assert cli._resolve_mcp_http_auth_token(None, no_auth=True) is None

    assert isinstance(
        cli._build_llm_from_config({"llm": {"provider": "openai", "api_key": "sk-test"}}), OpenAIResponsesClient
    )
    assert isinstance(
        cli._build_llm_from_config({"llm": {"provider": "anthropic", "api_key": "sk-ant-test"}}),
        AnthropicMessagesClient,
    )
    assert isinstance(
        cli._build_llm_from_config({"llm": {"provider": "xai", "api_key": "xai-test"}}), XaiResponsesClient
    )
    assert isinstance(
        cli._build_llm_from_config({"llm": {"provider": "openrouter", "api_key": "sk-or-test"}}), OpenAICompatibleClient
    )

    assert cli.main(["acp-serve", "--dry-run", "--workspace", str(tmp_path)]) == 0
    assert cli.main(["acp-client", "--agent", "codex_acp", "--dry-run", "--workspace", str(tmp_path)]) == 0


def test_stream2_markdown_sections_symbol_slices_obs_delta_and_b6_cache(tmp_path: Path) -> None:
    doc = tmp_path / "GUIDE.md"
    doc.write_text(
        (
            "---\ntitle: Test\n# Fake Frontmatter Heading\n---\n\n"
            "# Overview\nIntro line\n\n"
            "```python\n# Not a Heading\ndef fake(): pass\n```\n\n"
            "## Setup\nStep 1\nStep 2\n"
        ),
        encoding="utf-8",
    )
    sections = extract_markdown_sections("GUIDE.md", doc.read_text(encoding="utf-8"))
    assert [s.title for s in sections] == ["Overview", "Setup"]
    assert sections[0].handle == "@sec:GUIDE.md#overview"

    sec_slice = read_markdown_section_slice(tmp_path, "GUIDE.md", "@sec:GUIDE.md#setup")
    assert sec_slice["title"] == "Setup"
    assert "L15: Step 1" in str(sec_slice["content"])
    with pytest.raises(CodeIntelligenceError):
        read_markdown_section_slice(tmp_path, "../outside.md", "setup")

    src = tmp_path / "mod.py"
    src.write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    sym_slice = read_symbol_slice(tmp_path, "mod.py", "compute")
    assert sym_slice["handle"].startswith("@sym:mod.py#compute@L")
    assert "return x + 1" in str(sym_slice["content"])
    assert estimate_bpe_calibrated_tokens("def compute(x: int) -> int:") > 0

    pack = ObservationPack(threshold_bytes=64, full_sends=0, excerpt_bytes=32)
    payload = "A" * 200
    first = pack.pack("call-1", payload)
    delta = pack.pack_delta("call-2", payload, previous_handle=first.recall_handle)
    assert delta.inline_text.startswith("@obs:")
    assert "unchanged" in delta.inline_text
    assert pack.recall(delta.recall_handle or "") == payload

    b6_turn1 = build_b6_cache_prompt_plan(
        provider="openai",
        model="gpt-5.4",
        namespace="repo",
        system_instructions="System rules",
        repo_skeleton="@file mod.py\n  @sym:function:compute@L1-L2",
        delta_handles=["@sym:mod.py#compute@L1-L2"],
        dynamic_query="Turn 1 query",
    )
    b6_turn2 = build_b6_cache_prompt_plan(
        provider="openai",
        model="gpt-5.4",
        namespace="repo",
        system_instructions="System rules",
        repo_skeleton="@file mod.py\n  @sym:function:compute@L1-L2",
        delta_handles=["@sec:GUIDE.md#setup"],
        dynamic_query="Turn 2 query",
    )
    assert b6_turn1.prefix_hash == b6_turn2.prefix_hash

    class _NoopLearning:
        def select_context_for_query(self, *_args: object, **_kwargs: object) -> tuple[()]:
            return ()

    compiled = ContextCompiler(_NoopLearning()).compile_with_cache_plan(
        "inspect setup",
        (),
        system_instructions="System rules",
        repo_skeleton="@file mod.py",
        delta_handles=[str(sec_slice["handle"]), str(sym_slice["handle"])],
    )
    assert compiled["delta_handles"] == [str(sec_slice["handle"]), str(sym_slice["handle"])]
    assert isinstance(compiled["cache_plan"], CachePromptPlan)
