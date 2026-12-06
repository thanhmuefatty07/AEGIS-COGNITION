"""Stream 4 end-to-end verification: Ed25519 split audit, BM25+PTC MCP, Peer Swarm, FastWorktree, Async Desktop IPC."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import queue
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from aegis_cognition.agent_efficiency import (
    FastWorktreeManager,
    is_worktree_path_allowed,
)
from aegis_cognition.desktop_service import (
    _ACTIVE_PROVIDER_TOOL_SCOPE,
    DesktopService,
    _normalize_windows_workspace_path,
    _ProviderToolTurnScope,
)
from aegis_cognition.runtime import _native_module
from aegis_cognition.desktop_services.workspace_svc import is_readable_indexed_source
from aegis_cognition.extensions import ExtensionError
from aegis_cognition.mcp_server import (
    CODE_MODE_TOOL_NAME,
    AegisAcpClient,
    AegisAcpServer,
    AegisMcpServer,
    HarnessDelegationAdapter,
    ProgressiveToolCatalog,
    _McpSessionState,
)
from aegis_cognition.subagents import (
    HeartbeatWatchdog,
    Principal,
    SwarmBoard,
)
from aegis_cognition.team_protocol import (
    AdversarialAuditGate,
    AgentCoordinationError,
    AuditVote,
    ChallengeFinding,
    ReconstructionObligationLedger,
    ed25519_public_from_seed,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)
from types import SimpleNamespace
from core.python.aegis.connection_clients import ProviderToolCall, ProviderTurn
import tests.test_desktop_protocol as desktop_fixtures


def _mcp_tool_call(srv: AegisMcpServer, tool_name: str, arguments: dict[str, object]) -> dict[str, object]:
    resp, _notes = srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )
    assert resp is not None
    result = resp["result"]
    if result.get("isError"):
        return {"isError": True, "text": result["content"][0]["text"]}
    return json.loads(result["content"][0]["text"])


# ---------------------------------------------------------------------------
# 1. Pure RFC 8032 Ed25519 + Hardened Split Audit Consensus
# ---------------------------------------------------------------------------


def test_rfc8032_ed25519_known_vector_and_tamper_rejection() -> None:
    # RFC 8032 Section 7.1 TEST 1 (empty message)
    seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    expected_pk_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    expected_sig_hex = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_from_seed(seed_hex) == expected_pk_hex
    sig_hex = ed25519_sign(seed_hex, b"")
    assert sig_hex == expected_sig_hex
    assert ed25519_verify(expected_pk_hex, b"", sig_hex) is True
    assert ed25519_verify(expected_pk_hex, b"tampered", sig_hex) is False
    forged_first = f"{int(sig_hex[:2], 16) ^ 0xFF:02x}" + sig_hex[2:]
    assert ed25519_verify(expected_pk_hex, b"", forged_first) is False


def test_split_audit_gate_enforces_author_separation_receipts_and_proof() -> None:
    packet = AdversarialAuditGate.blind_submission(
        spec_text="Verify lease TTL safety",
        diff_hunks=("+ ttl = 60",),
        evidence_handles=("@patch:" + "a" * 32,),
        raw_claims=("lease checks expire correctly",),
        author_agent_id="worker:coder-1",
    )
    assert packet.is_author("worker:coder-1") is True
    assert packet.is_author("worker:auditor-a") is False

    # Narrative FATAL_COUNTEREXAMPLE without command proof fails has_structured_command_proof()
    narrative_fatal = ChallengeFinding(
        severity="FATAL_COUNTEREXAMPLE",
        description="I think it crashes",
        reproducible_check="pytest -q",
    )
    assert narrative_fatal.has_structured_command_proof() is False

    # Real non-zero command proof
    proven_fatal = ChallengeFinding.from_command_result(
        "Regression test failed with exit_code=1",
        command="pytest -q",
        exit_code=1,
        output_bytes=b"AssertionError: lease expired\n",
    )
    assert proven_fatal.has_structured_command_proof() is True

    ledger = ReconstructionObligationLedger()
    receipt_digest = hashlib.sha256(b"pytest passed 6/6").hexdigest()
    ledger.record_verified_receipt("rcpt-1", output_digest=receipt_digest)
    ledger.register_obligation("Tests must pass", required_receipt_ids=("rcpt-1",))

    priv_a, _ = generate_ed25519_keypair()
    priv_b, _ = generate_ed25519_keypair()
    priv_self, _ = generate_ed25519_keypair()

    # Self-authored vote raises conflict of interest
    self_vote = AuditVote.signed(
        auditor_id="worker:coder-1",
        submission_digest=packet.submission_digest,
        approved=True,
        private_key_hex=priv_self,
        verified_receipt_ids=("rcpt-1",),
        verified_receipt_digests=(("rcpt-1", receipt_digest),),
    )
    with pytest.raises(AgentCoordinationError, match="cannot audit"):
        ledger.evaluate_consensus(
            packet=packet,
            votes=[self_vote],
            total_auditors=2,
            require_receipt_digests=True,
            require_signed_votes=True,
            require_distinct_author=True,
        )

    # Unverified receipt digest raises mismatch
    bad_digest_vote = AuditVote.signed(
        auditor_id="worker:auditor-a",
        submission_digest=packet.submission_digest,
        approved=True,
        private_key_hex=priv_a,
        verified_receipt_ids=("rcpt-1",),
        verified_receipt_digests=(("rcpt-1", "0" * 64),),
    )
    with pytest.raises(AgentCoordinationError, match="verified_receipt_digests mismatch"):
        ledger.evaluate_consensus(
            packet=packet,
            votes=[bad_digest_vote],
            total_auditors=2,
            require_receipt_digests=True,
            require_signed_votes=True,
        )

    # Unsigned vote rejected when require_signed_votes=True
    unsigned_vote = AuditVote(
        auditor_id="worker:auditor-a",
        submission_digest=packet.submission_digest,
        approved=True,
        verified_receipt_ids=("rcpt-1",),
        verified_receipt_digests=(("rcpt-1", receipt_digest),),
    )
    with pytest.raises(AgentCoordinationError, match="Ed25519 signature"):
        ledger.evaluate_consensus(
            packet=packet,
            votes=[unsigned_vote],
            total_auditors=2,
            require_signed_votes=True,
        )

    # Valid signed independent quorum passes
    v1 = AuditVote.signed(
        auditor_id="worker:auditor-a",
        submission_digest=packet.submission_digest,
        approved=True,
        private_key_hex=priv_a,
        verified_receipt_ids=("rcpt-1",),
        verified_receipt_digests=(("rcpt-1", receipt_digest),),
    )
    v2 = AuditVote.signed(
        auditor_id="worker:auditor-b",
        submission_digest=packet.submission_digest,
        approved=True,
        private_key_hex=priv_b,
        verified_receipt_ids=("rcpt-1",),
        verified_receipt_digests=(("rcpt-1", receipt_digest),),
    )
    verdict = ledger.evaluate_consensus(
        packet=packet,
        votes=[v1, v2],
        total_auditors=2,
        require_receipt_digests=True,
        require_signed_votes=True,
        require_distinct_author=True,
    )
    assert verdict.admitted is True
    assert verdict.status == "QUORUM_ADMITTED"


def test_mcp_split_audit_open_packet_and_role_scoped_cast_vote() -> None:
    srv = AegisMcpServer()
    opened = _mcp_tool_call(
        srv,
        "aegis_audit_open_packet",
        {
            "spec_text": "Check module isolation",
            "diff_hunks": ["+ safe_call()"],
            "evidence_handles": ["@patch:" + "b" * 32],
            "raw_claims": ["worker:author did clean edit"],
            "author_agent_id": "worker:author",
            "total_auditors": 2,
        },
    )
    packet_id = str(opened["packet_id"])
    submission_digest = str(opened["submission_digest"])

    priv_self, pub_self = generate_ed25519_keypair()
    self_vote = AuditVote.signed(
        auditor_id="worker:author",
        submission_digest=submission_digest,
        approved=True,
        private_key_hex=priv_self,
        voter_role="auditor",
    )
    self_err = _mcp_tool_call(
        srv,
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "worker:author",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": pub_self,
            "signature_hex": self_vote.signature_hex,
        },
    )
    assert self_err.get("isError") is True
    assert "author" in str(self_err.get("text", "")).lower()

    priv_1, pub_1 = generate_ed25519_keypair()
    priv_2, pub_2 = generate_ed25519_keypair()
    srv.register_trusted_auditor_key("worker:auditor-1", pub_1)
    srv.register_trusted_auditor_key("worker:auditor-2", pub_2)
    v1 = AuditVote.signed(
        auditor_id="worker:auditor-1",
        submission_digest=submission_digest,
        approved=True,
        private_key_hex=priv_1,
        voter_role="auditor",
    )
    v2 = AuditVote.signed(
        auditor_id="worker:auditor-2",
        submission_digest=submission_digest,
        approved=True,
        private_key_hex=priv_2,
        voter_role="verifier",
    )
    res1 = _mcp_tool_call(
        srv,
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "worker:auditor-1",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": pub_1,
            "signature_hex": v1.signature_hex,
        },
    )
    assert res1["status"] == "QUORUM_REJECTED"
    res2 = _mcp_tool_call(
        srv,
        "aegis_audit_cast_vote",
        {
            "packet_id": packet_id,
            "auditor_id": "worker:auditor-2",
            "voter_role": "verifier",
            "approved": True,
            "auditor_pubkey_hex": pub_2,
            "signature_hex": v2.signature_hex,
        },
    )
    assert res2["admitted"] is True
    assert res2["status"] == "QUORUM_ADMITTED"


# ---------------------------------------------------------------------------
# 2. BM25+Snowball Tool Search, 80 KiB Claude Cap, Code Mode & Harnesses
# ---------------------------------------------------------------------------


def test_mcp_server_hot_cold_default_bm25_inline_schema_and_claude_cap() -> None:
    default_srv = AegisMcpServer()
    assert default_srv.catalog.mode == "hot-cold"
    listed_resp, _ = default_srv.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    )
    assert listed_resp is not None
    listed_names = {t["name"] for t in listed_resp["result"]["tools"]}
    assert "aegis_discover_tools" in listed_names
    assert CODE_MODE_TOOL_NAME in listed_names

    full_srv = AegisMcpServer(catalog_mode="full")
    full_resp, _ = full_srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert full_resp is not None
    assert len(full_resp["result"]["tools"]) > len(listed_names)

    # BM25 + Snowball stemming returns inline inputSchema on search hits
    catalog = ProgressiveToolCatalog()
    catalog.register(
        name="custom.deployment.checker",
        description="Inspects deploying containers and verifies production health checks.",
        input_schema={"type": "object", "properties": {"env": {"type": "string"}}, "required": ["env"]},
        hot=False,
        read_only=True,
        handler=lambda _args, _sess: {"ok": True},
    )
    hits = catalog.discover_detailed("deployed verification", _McpSessionState("s1"), top_k=3)
    assert hits and hits[0]["name"] == "custom.deployment.checker"
    assert hits[0]["inputSchema"]["required"] == ["env"]

    # Claude Code client triggers 80 KiB response ceiling
    init_resp, _ = default_srv.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"clientInfo": {"name": "claude-code", "version": "1.0"}},
        },
        session_id="claude-sess",
    )
    assert init_resp is not None
    assert default_srv._sessions["claude-sess"].response_budget_bytes == 80 * 1024


def test_mcp_code_mode_ptc_and_40_60_artifact_spill() -> None:
    srv = AegisMcpServer()
    big_text = "HEAD_" + ("A" * 12_000) + "_TAIL"
    srv.catalog.register(
        name="fixture_big_payload",
        description="Returns large payload for 40/60 pruning check",
        input_schema={"type": "object", "properties": {}},
        hot=False,
        read_only=True,
        handler=lambda _args, _sess: {"content": big_text},
    )
    out = _mcp_tool_call(
        srv,
        CODE_MODE_TOOL_NAME,
        {"script": "res = call_tool('fixture_big_payload', {})\nresult = res\n", "max_inline_bytes": 1_536},
    )
    assert out["pruned"] is True
    assert out["head_tail_ratio"] == "40/60"
    handle = str(out["artifact_handle"])
    assert handle.startswith("@art:")
    assert "HEAD_" in str(out["compact_output"])
    assert "_TAIL" in str(out["compact_output"])

    # Paged lossless retrieval via aegis_artifact_read without re-triggering inline cap
    collected: list[str] = []
    offset = 0
    while True:
        chunk = _mcp_tool_call(srv, "aegis_artifact_read", {"handle": handle, "offset": offset, "limit": 4_096})
        part = str(chunk["content"])
        collected.append(part)
        if not chunk["has_more"]:
            break
        offset += len(part)
    full_restored = "".join(collected)
    assert big_text in full_restored

    # AST sandbox blocks format/attribute/f-string/type introspection escapes
    for escape_script in (
        'result = "{0.__class__.__mro__}".format("hi")',
        'result = "{x}".format_map({"x": 1})',
        "x = 10\nresult = f\"{'hi':{x}}\"",
        'result = type("hi")',
        "result = object()",
        "result = (lambda: 0).__code__",
        "result = [].__class__",
    ):
        denied = _mcp_tool_call(srv, CODE_MODE_TOOL_NAME, {"script": escape_script})
        assert denied.get("isError") is True, escape_script


def test_harness_delegation_agy_cli_patch_store_and_acp_roundtrip(tmp_path: Path) -> None:
    # Real temporary git repository
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "aegis@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "AEGIS"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    agy_cmd = HarnessDelegationAdapter.build_cli_command("antigravity", "check status")
    assert agy_cmd == ("agy", "-p", "check status")
    assert HarnessDelegationAdapter.build_cli_command("cursor", "fix test")[0] == "agent"
    assert HarnessDelegationAdapter.build_cli_command("grok_build", "audit")[:4] == (
        "grok",
        "agent",
        "--no-leader",
        "stdio",
    )
    assert HarnessDelegationAdapter.build_cli_command("hermes", "audit") == ("hermes", "acp")

    def _fake_runner(_cmd, cwd: Path, _timeout: float) -> tuple[int, str, str]:
        (cwd / "app.py").write_text("x = 2\n", encoding="utf-8")
        return (0, "edited app.py", "")

    srv = AegisMcpServer(workspace_root=repo)
    srv.delegation_adapter = HarnessDelegationAdapter(repo, runner=_fake_runner)
    with pytest.raises(ExtensionError, match="Dual-Mode ToS Policy Gate"):
        srv.delegation_adapter.delegate("antigravity", "update x")
    outcome = srv.delegation_adapter.delegate("codex", "update x")
    assert outcome.isolated_worktree_cleaned is True
    assert outcome.patch_persisted is True
    assert outcome.patch_handle.startswith("@patch:")

    patch_res = _mcp_tool_call(srv, "aegis_patch_read", {"patch_handle": outcome.patch_handle})
    assert "-x = 1" in str(patch_res["diff_text"]) and "+x = 2" in str(patch_res["diff_text"])

    # Native AEGIS ACP Server + Client round-trip
    acp_srv = AegisAcpServer(mcp_hub=srv)
    client = AegisAcpClient(("aegis", "acp-serve"), cwd=repo)
    acp_out = client.run_prompt("hello acp", in_process_server=acp_srv)
    assert acp_out["exit_code"] == 0
    assert acp_out["result"]["stopReason"] == "end_turn"


# ---------------------------------------------------------------------------
# 3. Peer Swarm Topology, SQLite SwarmBoard, Fork, Interjection & Watchdog
# ---------------------------------------------------------------------------


def test_swarm_board_sqlite_persistence_wait_fork_interjection_and_watchdog(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    board = SwarmBoard(db_path=db_path)
    p_coord = Principal.parse("coordinator")
    p_worker = Principal.parse("subagent:research-1")
    p_human = Principal.parse("human:desktop")

    board.post(p_coord, "BOARD_POST", "Start analysis", recipient="@all", mentions=("research-1",))
    dm = board.post(p_worker, "PEER_DM", "Need helper schema", recipient="subagent:coding-1")
    assert dm.message_kind == "PEER_DM"

    # Zero-cost async swarm_wait wakes up when mentioned from another thread
    async def _run_wait() -> list[str]:
        def _post_later() -> None:
            time.sleep(0.05)
            board.post(p_coord, "BOARD_POST", "@coding-1 proceed", recipient="coding-1", mentions=("coding-1",))

        t = threading.Thread(target=_post_later, daemon=True)
        t.start()
        page = await board.swarm_wait(
            "coding-1",
            since_seq=dm.seq,
            mentions_only=True,
            timeout_seconds=2.0,
        )
        t.join(timeout=2.0)
        return [entry.text for entry in page.entries]

    texts = asyncio.run(_run_wait())
    assert any("@coding-1 proceed" in txt for txt in texts)

    # Reload from SQLite WAL on fresh instance
    reloaded = SwarmBoard(db_path=db_path)
    assert len(reloaded.read_board(since_seq=0).entries) >= 3

    # Fork & mid-turn interjection
    reloaded.record_agent_state("research-1", history=[{"role": "assistant", "content": "Analyzed module A"}])
    forked = reloaded.fork(
        "research-1",
        "research-2",
        extra_instruction="Branching to verify security properties",
    )
    assert forked.source_agent_id == "research-1"
    board.interject(p_human, "research-1", "Pivot immediately to Ed25519 tests")
    interjections = board.drain_interjections("research-1")
    assert len(interjections) == 1
    assert "Pivot immediately" in interjections[0].instruction

    # Watchdog staleness detection
    wd = HeartbeatWatchdog(stale_after_ms=50)
    wd.beat("research-1", now_ms=1_000)
    assert wd.stale_workers(now_ms=1_020) == ()
    assert wd.stale_workers(now_ms=1_060) == ("research-1",)


def test_parallel_worktree_coding_workers_end_to_end(tmp_path: Path) -> None:
    repo = tmp_path / "code_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "aegis@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "AEGIS"], cwd=repo, check=True)
    (repo / "hello.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

    (repo / "deploy.pem").write_text("SECRET_PEM\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "add tracked pem c1"], cwd=repo, check=True, capture_output=True)
    (repo / "v2.txt").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "commit c2"], cwd=repo, check=True, capture_output=True)

    (repo / ".worktreeinclude").write_text("*\n*.txt\n.env*\n", encoding="utf-8")
    (repo / "notes.txt").write_text("local dev note\n", encoding="utf-8")
    (repo / ".env").write_text("RAW_ENV=1\n", encoding="utf-8")
    (repo / ".env.local").write_text("LOCAL_ENV=1\n", encoding="utf-8")
    (repo / ".env.production").write_text("PROD_ENV=1\n", encoding="utf-8")
    (repo / ".env.secret").write_text("DO_NOT_COPY\n", encoding="utf-8")
    (repo / ".env.example").write_text("EXAMPLE=1\n", encoding="utf-8")
    (repo / ".env.sample").write_text("SAMPLE=1\n", encoding="utf-8")
    (repo / ".env.template").write_text("TEMPLATE=1\n", encoding="utf-8")
    assert is_worktree_path_allowed("notes.txt") is True
    assert is_worktree_path_allowed(".env.example") is True
    assert is_worktree_path_allowed(".env.sample") is True
    assert is_worktree_path_allowed(".env.template") is True
    assert is_worktree_path_allowed(".env") is False
    assert is_worktree_path_allowed(".ENV") is False
    assert is_worktree_path_allowed(".env.local") is False
    assert is_worktree_path_allowed(".env.production") is False
    assert is_worktree_path_allowed(".env.secret") is False
    assert is_worktree_path_allowed(".ssh/id_rsa") is False

    fwm = FastWorktreeManager(repo, max_pool_size=2)
    try:
        wt1 = fwm.acquire(lease_id="worker-1")
        assert (wt1.path / "notes.txt").exists()
        assert (wt1.path / ".env.example").exists()
        assert (wt1.path / ".env.sample").exists()
        assert (wt1.path / ".env.template").exists()
        assert not (wt1.path / ".env").exists()
        assert not (wt1.path / ".env.local").exists()
        assert not (wt1.path / ".env.production").exists()
        assert not (wt1.path / ".env.secret").exists()
        assert not (wt1.path / "deploy.pem").exists()
        fwm.release(wt1, pool_reclaim=True)
        assert fwm.gc_idle_pool(max_idle_ms=0, now_ms=int(time.time() * 1000) + 10_000) >= 1

        # Even with `*` wildcard active, non-HEAD ref (`HEAD~1`) must not extract `v2.txt` or `deploy.pem`
        wt_old = fwm.acquire(base_ref="HEAD~1", lease_id="worker-old")
        assert (wt_old.path / "hello.txt").exists()
        assert not (wt_old.path / "v2.txt").exists()
        assert not (wt_old.path / "deploy.pem").exists()
        assert wt_old.stats.blocked_files >= 1
        assert fwm._is_clean(wt_old.path) is True
        fwm.release(wt_old, pool_reclaim=False)
    finally:
        fwm.close()


# ---------------------------------------------------------------------------
# 4. Async Multiplexed DesktopService, Modular Services & Code-Read Gate
# ---------------------------------------------------------------------------


def test_desktop_service_async_multiplexed_out_of_order_and_replay(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AEGIS_SESSION_DB_PATH", raising=False)
    monkeypatch.delenv("AEGIS_PROFILE_ID", raising=False)
    manager = desktop_fixtures._FakeConversationManager()
    slow_started = threading.Event()
    release_slow = threading.Event()

    svc = DesktopService(
        profile_root=tmp_path / "profile",
        manager_factory=lambda: manager,
        connection_catalog_factory=desktop_fixtures._ToolCapableConnectionCatalog,
        learning_factory=desktop_fixtures._FakeLearning,
        emit_async_events=True,
    )

    def _slow_handler(_payload: dict[str, object]) -> dict[str, object]:
        slow_started.set()
        release_slow.wait(timeout=5.0)
        return {"slow": "completed"}

    svc._router._handlers["projects.list"] = _slow_handler

    class _PipeReader:
        def __init__(self, q_in: queue.Queue[bytes]) -> None:
            self._q = q_in

        def readline(self, limit: int = -1) -> bytes:
            item = self._q.get(timeout=5.0)
            return item if limit < 0 else item[:limit]

    class _LockedBuffer:
        def __init__(self) -> None:
            self.lines: list[bytes] = []
            self.lock = threading.Lock()
            self.closed = False

        def write(self, data: bytes) -> int:
            with self.lock:
                self.lines.append(data)
            return len(data)

        def flush(self) -> None:
            return None

    in_q: queue.Queue[bytes] = queue.Queue()
    out_buf = _LockedBuffer()

    def _req_line(req_id: str, cmd: str, payload: dict[str, object] | None = None) -> bytes:
        return (
            json.dumps(
                {
                    "schema": "aegis-desktop-command-v1",
                    "protocol_version": 1,
                    "request_id": req_id,
                    "command": cmd,
                    "payload": payload or {},
                }
            ).encode("utf-8")
            + b"\n"
        )

    runner = threading.Thread(
        target=lambda: svc.run(
            input_stream=_PipeReader(in_q), output_stream=out_buf, multiplex=True, emit_async_events=True
        ),
        daemon=True,
    )
    runner.start()
    try:
        in_q.put(_req_line("req-slow", "projects.list"))
        assert slow_started.wait(timeout=3.0)
        in_q.put(_req_line("req-fast", "workspace.snapshot"))

        deadline = time.monotonic() + 3.0
        fast_seen = False
        while time.monotonic() < deadline:
            with out_buf.lock:
                parsed = [json.loads(raw.decode("utf-8")) for raw in out_buf.lines if raw.strip()]
            if any(frame.get("request_id") == "req-fast" for frame in parsed):
                fast_seen = True
                assert not any(frame.get("request_id") == "req-slow" for frame in parsed)
                break
            time.sleep(0.02)
        assert fast_seen is True
    finally:
        release_slow.set()
        in_q.put(_req_line("req-stop", "service.shutdown"))
        runner.join(timeout=5.0)


def test_desktop_code_read_gate_allows_rust_ts_js_and_service_daemon_ws(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AEGIS_SESSION_DB_PATH", raising=False)
    monkeypatch.delenv("AEGIS_PROFILE_ID", raising=False)

    assert (
        is_readable_indexed_source(
            SimpleNamespace(content_hash="abc", language="python", extraction_status="EXTRACTED"),
            path_allowed=True,
        )
        is True
    )
    assert (
        is_readable_indexed_source(
            SimpleNamespace(content_hash="abc", language="rust", extraction_status="LEXICAL_CANDIDATE"),
            path_allowed=True,
        )
        is True
    )
    assert (
        is_readable_indexed_source(
            SimpleNamespace(content_hash="abc", language="rust", extraction_status="SKIPPED_TOO_LARGE"),
            path_allowed=True,
        )
        is False
    )

    ws_root = _normalize_windows_workspace_path(tmp_path / "polyglot")
    ws_root.mkdir(parents=True)
    (ws_root / "lib.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { a + b }\n", encoding="utf-8")
    (ws_root / "mod.ts").write_text("export function sub(a: number, b: number) { return a - b; }\n", encoding="utf-8")
    (ws_root / "helper.js").write_text("export const mul = (a, b) => a * b;\n", encoding="utf-8")

    svc = DesktopService(profile_root=tmp_path / "profile", emit_async_events=True)
    try:
        assert svc.session_budgets.max_provider_tools >= 32
        assert svc.session_budgets.max_provider_tool_rounds >= 24
        assert svc.session_budgets.max_provider_tool_calls >= 96
        assert svc.session_budgets.max_delegations_per_turn >= 8
        assert svc.session_budgets.allow_dynamic_plans is True

        assert (
            json.loads(svc.dispatch(desktop_fixtures._request("workspace.open", {"workspace_path": str(ws_root)})))[
                "status"
            ]
            == "ok"
        )
        for rel in ("lib.rs", "mod.ts", "helper.js"):
            read_res = svc._read_provider_code({"relative_path": rel, "start_line": 1, "max_lines": 5})
            assert rel in json.dumps(read_res)
            assert "content" in read_res or "lines" in read_res

        def _ws_send_masked(s: socket.socket, text_payload: str | bytes) -> None:
            raw = text_payload if isinstance(text_payload, bytes) else text_payload.encode("utf-8")
            mask = b"\x11\x22\x33\x44"
            head = bytearray([0x81])
            if len(raw) < 126:
                head.append(0x80 | len(raw))
            else:
                head.append(0x80 | 126)
                head.extend(len(raw).to_bytes(2, "big"))
            head.extend(mask)
            masked = bytes(b ^ mask[idx % 4] for idx, b in enumerate(raw))
            s.sendall(bytes(head) + masked)

        def _ws_recv_text(s: socket.socket) -> str:
            head = s.recv(2)
            assert len(head) == 2
            length = head[1] & 0x7F
            if length == 126:
                length = int.from_bytes(s.recv(2), "big")
            elif length == 127:
                length = int.from_bytes(s.recv(8), "big")
            data = bytearray()
            while len(data) < length:
                chunk = s.recv(length - len(data))
                assert chunk
                data.extend(chunk)
            return bytes(data).decode("utf-8")

        info, stop_daemon = svc.serve_daemon(block=False)
        try:
            token = str(info["auth_token"])
            assert len(token) == 64
            port = int(info["ws_port"])

            # 1. Missing token -> 401 Unauthorized
            s_unauth = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            try:
                sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
                s_unauth.sendall(
                    (
                        f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii")
                )
                assert "401 Unauthorized" in s_unauth.recv(1024).decode("ascii")
            finally:
                s_unauth.close()

            # 2. Evil Origin -> 403 Forbidden (even with valid Bearer token)
            s_evil = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            try:
                sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
                s_evil.sendall(
                    (
                        f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Origin: https://evil.attacker.example\r\n"
                        f"Authorization: Bearer {token}\r\n"
                        f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii")
                )
                assert "403 Forbidden" in s_evil.recv(1024).decode("ascii")
            finally:
                s_evil.close()

            # 3. Valid Bearer token + exact loopback Origin -> 101 Switching Protocols, fail-closed workspace.open
            sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = (
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.sendall(req.encode("ascii"))
            resp = sock.recv(4096).decode("ascii")
            expected_accept = base64.b64encode(
                hashlib.sha1(f"{sec_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encode("ascii")).digest()
            ).decode("ascii")
            assert "101 Switching Protocols" in resp
            assert expected_accept in resp

            _ws_send_masked(sock, desktop_fixtures._request("workspace.open", {"workspace_path": str(ws_root)}))
            denied_reply = json.loads(_ws_recv_text(sock))
            assert denied_reply["status"] == "error"
            assert denied_reply["error"]["code"] == "WORKSPACE_AUTHORITY_DENIED"
            sock.close()
        finally:
            stop_daemon()

        # 4. Explicit allowed_workspace_roots permits allowlisted root and blocks sibling
        other_root = _normalize_windows_workspace_path(tmp_path / "other_ws")
        other_root.mkdir(parents=True)
        svc2 = DesktopService(profile_root=tmp_path / "profile2", emit_async_events=True)
        info2, stop_daemon2 = svc2.serve_daemon(allowed_workspace_roots=[ws_root], block=False)
        try:
            sock2 = socket.create_connection(("127.0.0.1", int(info2["ws_port"])), timeout=3.0)
            sec_key2 = base64.b64encode(os.urandom(16)).decode("ascii")
            sock2.sendall(
                (
                    f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{info2['ws_port']}\r\n"
                    f"Origin: tauri://localhost\r\n"
                    f"X-Aegis-Daemon-Token: {info2['auth_token']}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {sec_key2}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            assert "101 Switching Protocols" in sock2.recv(4096).decode("ascii")
            _ws_send_masked(sock2, desktop_fixtures._request("workspace.open", {"workspace_path": str(other_root)}))
            assert json.loads(_ws_recv_text(sock2))["error"]["code"] == "WORKSPACE_AUTHORITY_DENIED"
            _ws_send_masked(sock2, desktop_fixtures._request("workspace.open", {"workspace_path": str(ws_root)}))
            assert json.loads(_ws_recv_text(sock2))["status"] == "ok"
            sock2.close()
        finally:
            stop_daemon2()

        ev = svc._emit_desktop_event("turn/progress", {"conversation_id": "c1", "phase": "round_started"})
        replay_resp = json.loads(svc.dispatch(json.dumps({"type": "replay", "request_id": "rp-1", "since_seq": 0})))
        assert replay_resp["status"] == "ok"
        assert replay_resp["request_id"] == "rp-1"
        assert replay_resp["result"]["latest_seq"] >= ev["seq"]
    finally:
        svc.close()


def test_desktop_lifted_budgets_allow_multiple_delegations_and_coder_worktree(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AEGIS_SESSION_DB_PATH", raising=False)
    monkeypatch.delenv("AEGIS_PROFILE_ID", raising=False)

    repo = _normalize_windows_workspace_path(tmp_path / "coder_repo")
    repo.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "aegis@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "AEGIS"], cwd=repo, check=True)
    (repo / "main.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    class _ScriptedWorktreeCoderClient:
        requires_api_key = False

        def __init__(self) -> None:
            self.calls = 0

        def invoke_turn(self, prompt: str, *, tools, tool_history, **_kwargs):
            assert {t.name for t in tools} >= {"worktree_list", "worktree_read", "worktree_write", "worktree_replace"}
            self.calls += 1
            tag = "a" if "module A" in prompt else "b" if "module B" in prompt else "c" if "module C" in prompt else "d"
            if self.calls == 1:
                return ProviderTurn(
                    "",
                    (
                        ProviderToolCall(
                            "c-1",
                            "worktree_replace",
                            {"relative_path": "main.py", "old_text": "VALUE = 1", "new_text": f"VALUE = 42  # {tag}"},
                        ),
                        ProviderToolCall(
                            "c-2",
                            "worktree_write",
                            {"relative_path": f"generated_{tag}.py", "content": f"GENERATED = '{tag}'\n"},
                        ),
                        ProviderToolCall(
                            "c-3",
                            "worktree_write",
                            {"relative_path": "../escape.txt", "content": "BAD\n"},
                        ),
                        ProviderToolCall(
                            "c-4",
                            "worktree_write",
                            {"relative_path": ".env", "content": "SECRET=1\n"},
                        ),
                    ),
                    {"role": "assistant", "tool_calls": [{"id": "c-1", "type": "function"}]},
                    "tool_calls",
                )
            last_outputs = {out.call_id: json.loads(out.output) for out in tool_history[-1].outputs}
            assert "error" in last_outputs["c-3"]
            assert "error" in last_outputs["c-4"]
            assert last_outputs["c-1"]["replaced"] == 1
            return ProviderTurn(f"applied verified edits in worktree ({tag})", (), {}, "stop")

    svc = DesktopService(
        profile_root=tmp_path / "profile",
        connection_catalog_factory=desktop_fixtures._ToolCapableConnectionCatalog,
        client_factory=lambda *_args, **_kwargs: _ScriptedWorktreeCoderClient(),
        emit_async_events=True,
    )
    try:
        assert svc.session_budgets.max_delegations_per_turn == 8
        assert svc.session_budgets.allow_dynamic_plans is True
        assert svc.session_budgets.allow_worktree_coding_workers is True

        assert (
            json.loads(svc.dispatch(desktop_fixtures._request("workspace.open", {"workspace_path": str(repo)})))[
                "status"
            ]
            == "ok"
        )
        got_settings = json.loads(svc.dispatch(desktop_fixtures._request("settings.get", {})))
        rev = got_settings["result"]["revision"]
        upd = json.loads(
            svc.dispatch(
                desktop_fixtures._request(
                    "settings.update",
                    {"settings": {"parallel_workers_enabled": True}, "expected_revision": rev},
                )
            )
        )
        assert upd["status"] == "ok"

        anchor = svc.conversation_svc.advance_goal_round("conv-1", objective="Implement two isolated coder tasks")
        assert anchor.round_index == 2
        pack = svc.conversation_svc.build_observation_pack(
            query="coder",
            records=[
                {"path": "main.py", "summary": "VALUE = 1 baseline verified"},
                {"path": "helper.py", "summary": "isolated module target"},
            ],
        )
        assert pack["schema"] == "aegis-observation-pack-batch-v1"
        assert pack["count"] == 2
        assert len(pack["projections"]) == 2

        orig_run = svc._run_subagents

        def _worktree_run(payload: dict[str, object], **kwargs: object) -> dict[str, object]:
            assert payload["require_native_authority"] is True
            if _native_module() is None:
                payload = {**payload, "require_native_authority": False}
            return orig_run(payload, **kwargs)

        monkeypatch.setattr(svc, "_run_subagents", _worktree_run)

        scope = _ProviderToolTurnScope(
            connection_id="local",
            model_id="mock-model",
            owner_id="local-profile",
            catalog_revision=svc._extension_registry.catalog_revision,
            conversation_id="conv-1",
            execution_id="exec-lifted-1",
            max_delegations=svc.session_budgets.max_delegations_per_turn,
        )
        token = _ACTIVE_PROVIDER_TOOL_SCOPE.set(scope)
        try:
            first = asyncio.run(
                svc._delegate_provider_subagents(
                    {
                        "task": "Wave 1 parallel coder worktrees",
                        "workers": [
                            {"handler_key": "coder", "role": "coder-a", "prompt": "Prepare module A"},
                            {"handler_key": "coder", "role": "coder-b", "prompt": "Prepare module B"},
                        ],
                    }
                )
            )
            assert first["worker_count"] == 2
            assert first["failed_task_ids"] == []

            # Second delegation inside the SAME provider turn must succeed under lifted budget (default 8 > legacy 1)
            second = asyncio.run(
                svc._delegate_provider_subagents(
                    {
                        "task": "Wave 2 parallel coder worktrees",
                        "workers": [
                            {"handler_key": "coder", "role": "coder-c", "prompt": "Prepare module C"},
                            {"handler_key": "coder", "role": "coder-d", "prompt": "Prepare module D"},
                        ],
                    }
                )
            )
            assert second["worker_count"] == 2
            assert second["failed_task_ids"] == []
        finally:
            _ACTIVE_PROVIDER_TOOL_SCOPE.reset(token)

        delta = svc.swarm_svc.task_board.delta_since(0)
        assert len(delta.changed_tasks) >= 2

        # Real provider-driven coder edits materialized non-empty @patch: artifacts without mutating parent repo
        assert len(svc.swarm_svc.patch_store) >= 4
        all_diffs = b"\n".join(svc.swarm_svc.patch_store.values()).decode("utf-8", errors="replace")
        assert "VALUE = 42" in all_diffs
        assert "GENERATED = " in all_diffs
        assert (repo / "main.py").read_text(encoding="utf-8") == "VALUE = 1\n"
        assert not (repo / "generated_a.py").exists()

        replayed = json.loads(svc.dispatch(json.dumps({"type": "replay", "request_id": "rp-2", "since_seq": 0})))
        assert replayed["status"] == "ok"
        methods = [ev["event"] for ev in replayed["result"]["events"]]
        assert "turn/progress" in methods
        assert "team/board_delta" in methods
    finally:
        svc.close()

    # Also verify explicit host-injected worktree_coder_runner hook materializes @patch:
    hook_calls: list[str] = []

    def _custom_runner(context, wt_path: Path) -> str:
        hook_calls.append(context.prompt)
        (wt_path / "hook_file.txt").write_text("from hook\n", encoding="utf-8")
        return "custom runner patched"

    svc_hook = DesktopService(
        profile_root=tmp_path / "profile_hook",
        connection_catalog_factory=desktop_fixtures._ToolCapableConnectionCatalog,
        client_factory=lambda *_args, **_kwargs: desktop_fixtures._FakeSubagentClient(),
        worktree_coder_runner=_custom_runner,
    )
    try:
        assert (
            json.loads(svc_hook.dispatch(desktop_fixtures._request("workspace.open", {"workspace_path": str(repo)})))[
                "status"
            ]
            == "ok"
        )
        rev_h = json.loads(svc_hook.dispatch(desktop_fixtures._request("settings.get", {})))["result"]["revision"]
        assert (
            json.loads(
                svc_hook.dispatch(
                    desktop_fixtures._request(
                        "settings.update",
                        {"settings": {"parallel_workers_enabled": True}, "expected_revision": rev_h},
                    )
                )
            )["status"]
            == "ok"
        )
        orig_hook_run = svc_hook._run_subagents

        def _hook_run(payload: dict[str, object], **kwargs: object) -> dict[str, object]:
            assert payload["require_native_authority"] is True
            if _native_module() is None:
                payload = {**payload, "require_native_authority": False}
            return orig_hook_run(payload, **kwargs)

        monkeypatch.setattr(svc_hook, "_run_subagents", _hook_run)

        scope_h = _ProviderToolTurnScope(
            connection_id="local",
            model_id="mock-model",
            owner_id="local-profile",
            catalog_revision=svc_hook._extension_registry.catalog_revision,
            conversation_id="conv-1",
            execution_id="exec-hook-1",
            max_delegations=svc_hook.session_budgets.max_delegations_per_turn,
        )
        tok_h = _ACTIVE_PROVIDER_TOOL_SCOPE.set(scope_h)
        try:
            hook_out = asyncio.run(
                svc_hook._delegate_provider_subagents(
                    {
                        "task": "Hook coder test",
                        "workers": [
                            {"handler_key": "coder", "role": "hook-a", "prompt": "Write hook A"},
                            {"handler_key": "coder", "role": "hook-b", "prompt": "Write hook B"},
                        ],
                    }
                )
            )
            assert hook_out["failed_task_ids"] == []
            assert len(hook_calls) == 2
            assert any(b"from hook" in raw for raw in svc_hook.swarm_svc.patch_store.values())
        finally:
            _ACTIVE_PROVIDER_TOOL_SCOPE.reset(tok_h)
    finally:
        svc_hook.close()


def test_ed25519_verify_rejects_small_order_torsion_points_and_non_canonical_s() -> None:
    """SEC-SDK-003: ed25519_verify must reject identity/small-order torsion points, s==0, and s>=L."""

    from aegis_cognition.team_protocol import _ED25519_L

    identity_pt = bytes([1]) + bytes(31)
    order2_pt = bytes([0xEC]) + bytes([0xFF] * 30) + bytes([0x7F])
    # Known order-4 / order-8 low-order Edwards25519 canonical encodings
    order4_pt = bytes(32)
    zero_s = bytes(32)

    identity_hex = identity_pt.hex()
    order2_hex = order2_pt.hex()
    order4_hex = order4_pt.hex()
    zero_s_hex = zero_s.hex()

    for msg in (b"msg1", b"msg2", b"msg3"):
        assert ed25519_verify(identity_hex, msg, identity_hex + zero_s_hex) is False
        assert ed25519_verify(order2_hex, msg, identity_hex + zero_s_hex) is False
        assert ed25519_verify(order2_hex, msg, order2_hex + zero_s_hex) is False
        assert ed25519_verify(order4_hex, msg, identity_hex + zero_s_hex) is False

    # Valid signature positive control vs non-canonical s >= L
    priv_hex, pub_hex = generate_ed25519_keypair()
    sig_hex = ed25519_sign(priv_hex, b"valid-message")
    assert ed25519_verify(pub_hex, b"valid-message", sig_hex) is True
    sig_s_ge_l = sig_hex[:64] + _ED25519_L.to_bytes(32, "little").hex()
    assert ed25519_verify(pub_hex, b"valid-message", sig_s_ge_l) is False
    # Forged R=identity on valid pubkey must also fail
    assert ed25519_verify(pub_hex, b"valid-message", identity_hex + sig_hex[64:]) is False

    # End-to-end MCP aegis_audit_cast_vote rejects identity-point forgery even if key registered
    srv = AegisMcpServer()
    srv.register_trusted_auditor_key("aud-forger", identity_pt.hex())
    opened = _mcp_tool_call(
        srv,
        "aegis_audit_open_packet",
        {
            "spec_text": "Verify Ed25519 torsion rejection",
            "diff_hunks": ["+ safe()"],
            "evidence_handles": ["@patch:" + "f" * 32],
            "author_agent_id": "author-torsion",
            "total_auditors": 1,
        },
    )
    forged_res = _mcp_tool_call(
        srv,
        "aegis_audit_cast_vote",
        {
            "packet_id": opened["packet_id"],
            "auditor_id": "aud-forger",
            "voter_role": "auditor",
            "approved": True,
            "auditor_pubkey_hex": identity_pt.hex(),
            "signature_hex": (identity_pt + zero_s).hex(),
        },
    )
    assert forged_res.get("isError") is True


def test_audit_vote_signature_binds_finding_verdict_fingerprint_trace_conditions_and_stdout() -> None:
    """SEC-SDK-005: mutating verdict/fingerprint/trace/conditions/stdout_excerpt invalidates AuditVote signature."""

    from dataclasses import replace

    priv_hex, _pub_hex = generate_ed25519_keypair()
    finding = ChallengeFinding(
        severity="MINOR_RISK",
        description="edge case observed",
        reproducible_check="pytest tests/test_edge.py",
        exit_code=1,
        stdout_excerpt="AssertionError: expected 1",
        verdict="confirmed",
        fingerprint="fp-edge-001",
        trace=("step-a", "step-b"),
        conditions=("under_load",),
    )
    vote = AuditVote.signed(
        auditor_id="aud-sig-1",
        submission_digest="a" * 64,
        approved=True,
        private_key_hex=priv_hex,
        findings=(finding,),
    )
    assert vote.verify_signature() is True
    vote.validate()

    tampered_findings = [
        replace(finding, verdict="rejected"),
        replace(finding, fingerprint="fp-tampered"),
        replace(finding, trace=()),
        replace(finding, conditions=()),
        replace(finding, stdout_excerpt="all clean"),
    ]
    for mutated in tampered_findings:
        tampered_vote = replace(vote, findings=(mutated,))
        assert tampered_vote.signing_bytes() != vote.signing_bytes()
        assert tampered_vote.verify_signature() is False
        with pytest.raises(AgentCoordinationError, match=r"Ed25519|trace"):
            tampered_vote.validate()
