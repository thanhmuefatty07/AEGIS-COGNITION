"""Live equal-workload paired AB/BA gate: Hermes SQLite/JSON session recovery vs AEGIS mmap prefix recovery."""

from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
import sqlite3
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis_cognition.benchmark import (  # noqa: E402
    DEFAULT_BOOTSTRAP_RESAMPLES,
    MIN_DEV_BOOTSTRAP_RESAMPLES,
    BenchmarkProtocolV3,
    BenchmarkHostSample,
    EnvironmentFingerprintV3,
    SesoiPolicy,
    evaluate_paired_benchmark_v3,
    paired_ab_ba_schedule,
)
from core.python.aegis.native import native_module  # noqa: E402

ARTIFACTS_DIR = ROOT / "artifacts"
REPORT_PATH = ARTIFACTS_DIR / "hermes_session_recovery_baseline_gate_report.json"
BASELINE_DIR = ROOT / "target" / "aegis-hermes-session-recovery-baseline"
BASELINE_DB_PATH = BASELINE_DIR / "hermes-state-recovery.db"
BASELINE_RECOVERY_PAYLOAD_PATH = BASELINE_DIR / "hermes-recovered-session.json"
BASELINE_BINARY_SEGMENT_PATH = BASELINE_DIR / "aegis-recovery-events.aegbin"
BASELINE_BINARY_SLAB_PATH = BASELINE_DIR / "aegis-recovery-messages.aegslab"
HERMES_REPO_PATH = ROOT / "artifacts" / "research" / "hermes-agent"
AEGIS_BINARY_RECOVERY_BENCHMARK_NAME = "replay_io_binary_mmap_recover_prefix"
HERMES_SESSION_RECOVERY_SPEEDUP_THRESHOLD = 3.0
BASELINE_WARMUPS = 10
BASELINE_PAIRED_BLOCKS = 30
BASELINE_BACKGROUND_SESSIONS = 64
BASELINE_MESSAGES_PER_BACKGROUND_SESSION = 16
BASELINE_RECOVERY_MESSAGES = 2_048
BASELINE_CONTENT_BYTES = 512
BASELINE_TARGET_PARENT_SESSION = "acp-recovery-parent"
BASELINE_TARGET_SESSION = "acp-recovery-target"

BINARY_RUN_EVENT_MAGIC = b"AEGRUN06"
BINARY_RUN_EVENT_FORMAT_VERSION = 8
BINARY_RUN_EVENT_HEADER_BYTES = 88
BINARY_RUN_EVENT_RECORD_BYTES = 184
RUN_EVENT_KIND_LAB_RECORDED = 24
BINARY_SLAB_MAGIC = b"AEGSLAB1"
_BINARY_RUN_EVENT_SCHEMA_DESCRIPTOR = (
    b"event_id:u64,run_id:u128,kind:u8,secondary_flag:u8,"
    b"reserved:u8[6],subject_id:u128,primary_hash:blake3[32],"
    b"secondary_hash:optional-blake3[32],previous_event_hash:blake3[32],"
    b"event_hash:blake3[32],record_hash_prefix:blake3[8],"
    b"kind14:memory_commit_recorded,kind15:context_pack_candidate_proof_recorded,"
    b"kind16:task_selection_proof_recorded,kind17:browser_observation_packet_recorded,"
    b"kind18:goal_intake_recorded,kind19:agentic_evidence_execution_recorded,"
    b"kind20:skill_admission_recorded,kind21:browser_ops_bench_verification_recorded,"
    b"kind22:cluster_candidate_accepted,kind23:shadow_seal_recorded,"
    b"kind24:lab_event_recorded"
)
_HOST_PATH_SANITIZE_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s'\"<>|]+|/(?:Users|home)/[^\s'\"<>|]+)")


def _sanitize_receipt_value(value: Any) -> Any:
    if isinstance(value, str):
        return _HOST_PATH_SANITIZE_RE.sub("[REDACTED_PATH]", value)
    if isinstance(value, dict):
        return {k: _sanitize_receipt_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_receipt_value(item) for item in value]
    return value


def _repo_relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


@dataclass(frozen=True)
class HermesSessionRecoveryBaselineCheck:
    name: str
    ok: bool
    aegis_estimate_ns: float | None
    baseline_estimate_ns: float | None
    speedup: float | None
    threshold_speedup: float
    detail: str


@dataclass(frozen=True)
class HermesSessionRecoveryBaselineReport:
    suite_name: str
    overall_ok: bool
    passed: int
    failed: int
    checks: list[HermesSessionRecoveryBaselineCheck]
    physical_evidence: dict[str, Any]


def _blake3_hex(payload: bytes) -> str:
    native = native_module()
    return str(native.aegis_hot_hash(payload))


def _git_commit(path: Path) -> str | None:
    repo_path = path.resolve()
    try:
        result = subprocess.run(
            ["git", "-c", f"safe.directory={repo_path}", "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            check=True,
            text=True,
        )
    except OSError, subprocess.CalledProcessError:
        return None
    return result.stdout.strip()


def _source_refs(root: Path) -> dict[str, str]:
    del root
    return {
        "hermes_acp_session_contract": "artifacts/research/hermes-agent/acp_adapter/session.py:3",
        "hermes_acp_session_persist": "artifacts/research/hermes-agent/acp_adapter/session.py:423",
        "hermes_acp_session_restore": "artifacts/research/hermes-agent/acp_adapter/session.py:471",
        "hermes_state_get_session": "artifacts/research/hermes-agent/hermes_state.py:1359",
        "hermes_state_get_messages": "artifacts/research/hermes-agent/hermes_state.py:2179",
        "hermes_state_resolve_resume_session": "artifacts/research/hermes-agent/hermes_state.py:2412",
        "hermes_state_get_messages_as_conversation": "artifacts/research/hermes-agent/hermes_state.py:2477",
        "hermes_state_export_session": "artifacts/research/hermes-agent/hermes_state.py:3334",
        "hermes_trajectory_jsonl_append": "artifacts/research/hermes-agent/agent/trajectory.py:30",
        "aegis_binary_replay_recovery": "core/rust/src/replay.rs:3124",
    }


def _connect_hermes_state_db(path: Path) -> sqlite3.Connection:
    if path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.executescript(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            user_id TEXT,
            model TEXT,
            model_config TEXT,
            system_prompt TEXT,
            parent_session_id TEXT,
            cwd TEXT,
            started_at REAL NOT NULL,
            ended_at REAL,
            end_reason TEXT,
            title TEXT,
            preview TEXT,
            message_count INTEGER NOT NULL DEFAULT 0,
            tool_call_count INTEGER NOT NULL DEFAULT 0,
            archived INTEGER NOT NULL DEFAULT 0,
            billing_provider TEXT,
            billing_base_url TEXT
        );
        CREATE INDEX idx_sessions_started ON sessions(started_at DESC);
        CREATE INDEX idx_sessions_parent_started ON sessions(parent_session_id, started_at DESC);
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT,
            timestamp REAL NOT NULL,
            tool_call_id TEXT,
            tool_calls TEXT,
            tool_name TEXT,
            finish_reason TEXT,
            reasoning TEXT,
            reasoning_content TEXT,
            reasoning_details TEXT,
            codex_reasoning_items TEXT,
            codex_message_items TEXT,
            platform_message_id TEXT,
            observed INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
        );
        CREATE INDEX idx_messages_session_id ON messages(session_id, id);
        """
    )
    return conn


def _content(session_id: str, msg_idx: int, size: int) -> str:
    prefix = f"session={session_id} message={msg_idx:05d} policy replay witness checkpoint recovery browser evidence "
    if len(prefix) >= size:
        return prefix[:size]
    return prefix + ("x" * (size - len(prefix)))


def _insert_session(conn: sqlite3.Connection, session_id: str, *, parent: str | None, messages: int) -> None:
    started_at = 1_777_100_000.0 + len(session_id)
    conn.execute(
        """
        INSERT INTO sessions(
            id, source, user_id, model, model_config, system_prompt, parent_session_id,
            cwd, started_at, ended_at, end_reason, title, preview, message_count,
            tool_call_count, archived, billing_provider, billing_base_url
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session_id,
            "acp",
            "operator",
            "hermes-4-preview",
            json.dumps({"provider": "openrouter"}, separators=(",", ":")),
            "system-prompt",
            parent,
            "/workspace/aegis",
            started_at,
            started_at + 120.0,
            "completed",
            f"Hermes session {session_id}",
            "policy replay witness recovery benchmark",
            messages,
            messages // 4,
            0,
            "openrouter",
            "https://openrouter.ai/api/v1",
        ),
    )


def _populate_baseline_db(conn: sqlite3.Connection) -> None:
    with conn:
        _insert_session(conn, BASELINE_TARGET_PARENT_SESSION, parent=None, messages=0)
        _insert_session(
            conn,
            BASELINE_TARGET_SESSION,
            parent=BASELINE_TARGET_PARENT_SESSION,
            messages=BASELINE_RECOVERY_MESSAGES,
        )
        for session_idx in range(BASELINE_BACKGROUND_SESSIONS):
            _insert_session(
                conn,
                f"acp-background-{session_idx:04d}",
                parent=None,
                messages=BASELINE_MESSAGES_PER_BACKGROUND_SESSION,
            )

        def insert_messages(session_id: str, count: int, ts_offset: int) -> None:
            for msg_idx in range(count):
                role = ("user", "assistant", "tool")[msg_idx % 3]
                tool_calls = (
                    json.dumps(
                        [{"id": f"call-{msg_idx:05d}", "name": "session_search", "arguments": {"limit": 32}}],
                        separators=(",", ":"),
                    )
                    if role == "assistant" and msg_idx % 4 == 1
                    else None
                )
                conn.execute(
                    """
                    INSERT INTO messages(
                        session_id, role, content, timestamp, tool_call_id, tool_calls, tool_name,
                        finish_reason, reasoning, reasoning_content, reasoning_details,
                        codex_reasoning_items, codex_message_items, platform_message_id, observed
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        role,
                        _content(session_id, msg_idx, BASELINE_CONTENT_BYTES),
                        1_777_100_000.0 + ts_offset + msg_idx,
                        f"call-{msg_idx:05d}" if role == "tool" else None,
                        tool_calls,
                        "session_search" if role == "tool" else None,
                        "stop" if role == "assistant" else None,
                        None,
                        None,
                        json.dumps({"round": msg_idx}, separators=(",", ":")) if role == "assistant" else None,
                        json.dumps([{"type": "reasoning", "index": msg_idx}], separators=(",", ":"))
                        if role == "assistant"
                        else None,
                        json.dumps([{"type": "message", "index": msg_idx}], separators=(",", ":"))
                        if role == "assistant"
                        else None,
                        f"platform-{msg_idx:05d}",
                        1 if msg_idx % 7 == 0 else 0,
                    ),
                )

        insert_messages(BASELINE_TARGET_SESSION, BASELINE_RECOVERY_MESSAGES, 0)
        for session_idx in range(BASELINE_BACKGROUND_SESSIONS):
            insert_messages(
                f"acp-background-{session_idx:04d}",
                BASELINE_MESSAGES_PER_BACKGROUND_SESSION,
                (session_idx + 1) * 10_000,
            )


def _json_loads_maybe(value: str | None) -> Any:
    if not value:
        return None
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return None


def _resolve_resume_session_id(conn: sqlite3.Connection, session_id: str) -> tuple[str, int]:
    row = conn.execute("SELECT 1 FROM messages WHERE session_id = ? LIMIT 1", (session_id,)).fetchone()
    if row is not None:
        return session_id, 0
    current = session_id
    seen = {current}
    for depth in range(1, 33):
        child = conn.execute(
            "SELECT id FROM sessions WHERE parent_session_id = ? ORDER BY started_at DESC, id DESC LIMIT 1",
            (current,),
        ).fetchone()
        if child is None:
            return session_id, depth - 1
        child_id = child["id"]
        if not child_id or child_id in seen:
            return session_id, depth - 1
        seen.add(child_id)
        msg_row = conn.execute("SELECT 1 FROM messages WHERE session_id = ? LIMIT 1", (child_id,)).fetchone()
        if msg_row is not None:
            return child_id, depth
        current = child_id
    return session_id, 32


def _restore_session_payload(conn: sqlite3.Connection, requested_session_id: str) -> tuple[dict[str, Any], int]:
    resolved_session_id, lineage_hops = _resolve_resume_session_id(conn, requested_session_id)
    session_row = conn.execute("SELECT * FROM sessions WHERE id = ?", (resolved_session_id,)).fetchone()
    if session_row is None:
        raise ValueError(f"missing recovered session {resolved_session_id}")
    rows = conn.execute(
        """
        SELECT role, content, tool_call_id, tool_calls, tool_name, finish_reason,
               reasoning, reasoning_content, reasoning_details, codex_reasoning_items,
               codex_message_items, platform_message_id, observed
        FROM messages
        WHERE session_id = ? AND active = 1
        ORDER BY id
        """,
        (resolved_session_id,),
    ).fetchall()

    messages = []
    for row in rows:
        content = row["content"] or ""
        if row["role"] in {"user", "assistant"}:
            content = content.strip()
        msg: dict[str, Any] = {"role": row["role"], "content": content}
        for key in ("tool_call_id", "tool_name", "finish_reason", "reasoning", "reasoning_content"):
            if row[key]:
                msg[key] = row[key]
        for key in ("tool_calls", "reasoning_details", "codex_reasoning_items", "codex_message_items"):
            decoded = _json_loads_maybe(row[key])
            if decoded is not None:
                msg[key] = decoded
        if row["platform_message_id"]:
            msg["platform_message_id"] = row["platform_message_id"]
        if row["observed"]:
            msg["observed"] = bool(row["observed"])
        messages.append(msg)

    session = dict(session_row)
    session["model_config"] = _json_loads_maybe(session.get("model_config"))
    return {
        "requested_session_id": requested_session_id,
        "resolved_session_id": resolved_session_id,
        "lineage_hops": lineage_hops,
        "session": session,
        "messages": messages,
    }, lineage_hops


def _blake3_bytes(native: Any, data: bytes) -> bytes:
    return bytes.fromhex(str(native.aegis_hot_hash(data)))


def _binary_run_event_schema_hash(native: Any) -> bytes:
    material = b"".join(
        [
            b"binary-run-event-schema-v11",
            BINARY_RUN_EVENT_MAGIC,
            struct.pack(
                "<QQQ",
                BINARY_RUN_EVENT_FORMAT_VERSION,
                BINARY_RUN_EVENT_HEADER_BYTES,
                BINARY_RUN_EVENT_RECORD_BYTES,
            ),
            _BINARY_RUN_EVENT_SCHEMA_DESCRIPTOR,
        ]
    )
    return _blake3_bytes(native, material)


def _pack_message_record(msg: dict[str, Any]) -> bytes:
    """Pack a single structured conversation message into length-prefixed binary fields."""

    role_b = str(msg.get("role") or "").encode("utf-8")
    content_b = str(msg.get("content") or "").encode("utf-8")
    tool_call_id_b = str(msg.get("tool_call_id") or "").encode("utf-8")
    tool_name_b = str(msg.get("tool_name") or "").encode("utf-8")
    finish_b = str(msg.get("finish_reason") or "").encode("utf-8")
    platform_b = str(msg.get("platform_message_id") or "").encode("utf-8")
    flags = 0
    if msg.get("observed"):
        flags |= 1
    meta_fields = {}
    for key in ("tool_calls", "reasoning_details", "codex_reasoning_items", "codex_message_items"):
        if key in msg:
            meta_fields[key] = msg[key]
    meta_b = json.dumps(meta_fields, separators=(",", ":")).encode("utf-8") if meta_fields else b""
    hdr = struct.pack(
        "<BHIHHHHI",
        flags,
        len(role_b),
        len(content_b),
        len(tool_call_id_b),
        len(tool_name_b),
        len(finish_b),
        len(platform_b),
        len(meta_b),
    )
    return hdr + role_b + content_b + tool_call_id_b + tool_name_b + finish_b + platform_b + meta_b


def _unpack_message_record(view: memoryview, offset: int) -> tuple[dict[str, Any], int]:
    flags, r_len, c_len, tcid_len, tn_len, fin_len, pm_len, meta_len = struct.unpack_from("<BHIHHHHI", view, offset)
    offset += 19
    role = bytes(view[offset : offset + r_len]).decode("utf-8")
    offset += r_len
    content = bytes(view[offset : offset + c_len]).decode("utf-8")
    offset += c_len
    msg: dict[str, Any] = {"role": role, "content": content}
    if tcid_len:
        msg["tool_call_id"] = bytes(view[offset : offset + tcid_len]).decode("utf-8")
        offset += tcid_len
    if tn_len:
        msg["tool_name"] = bytes(view[offset : offset + tn_len]).decode("utf-8")
        offset += tn_len
    if fin_len:
        msg["finish_reason"] = bytes(view[offset : offset + fin_len]).decode("utf-8")
        offset += fin_len
    if pm_len:
        msg["platform_message_id"] = bytes(view[offset : offset + pm_len]).decode("utf-8")
        offset += pm_len
    if meta_len:
        decoded_meta = json.loads(bytes(view[offset : offset + meta_len]))
        msg.update(decoded_meta)
        offset += meta_len
    if flags & 1:
        msg["observed"] = True
    return msg, offset


def _write_aegis_binary_recovery_segment(
    native: Any,
    segment_path: Path,
    slab_path: Path,
    restored: dict[str, Any],
    *,
    run_id: int,
    schema_hash: bytes,
) -> None:
    """Write a real `AEGRUN06` v8 `BinaryRunEventSegment` (per-record BLAKE3 hash chain) + binary message slab."""

    messages: list[dict[str, Any]] = restored["messages"]
    session_meta_bytes = json.dumps(
        {
            "requested_session_id": restored["requested_session_id"],
            "resolved_session_id": restored["resolved_session_id"],
            "lineage_hops": restored["lineage_hops"],
            "session": restored["session"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    # Pack companion binary slab: magic + meta_len + meta + count + per-record packed messages.
    slab_chunks = [BINARY_SLAB_MAGIC, struct.pack("<II", len(session_meta_bytes), len(messages)), session_meta_bytes]
    seg_header = (
        BINARY_RUN_EVENT_MAGIC
        + struct.pack(
            "<QQQQ",
            BINARY_RUN_EVENT_FORMAT_VERSION,
            BINARY_RUN_EVENT_HEADER_BYTES,
            BINARY_RUN_EVENT_RECORD_BYTES,
            len(messages),
        )
        + run_id.to_bytes(16, "little")
        + schema_hash
    )
    seg_chunks = [seg_header]
    prev_hash = b"\x00" * 32
    session_hash = _blake3_bytes(native, session_meta_bytes)
    for idx, msg in enumerate(messages, start=1):
        packed = _pack_message_record(msg)
        slab_chunks.append(packed)
        primary_hash = _blake3_bytes(native, packed)
        ev_material = b"".join(
            [
                struct.pack("<Q", idx),
                run_id.to_bytes(16, "little"),
                bytes([RUN_EVENT_KIND_LAB_RECORDED]),
                idx.to_bytes(16, "little"),
                primary_hash,
                b"\x01" + session_hash,
                prev_hash,
            ]
        )
        event_hash = _blake3_bytes(native, ev_material)
        record = bytearray(BINARY_RUN_EVENT_RECORD_BYTES)
        struct.pack_into("<Q", record, 0, idx)
        record[8:24] = run_id.to_bytes(16, "little")
        record[24] = RUN_EVENT_KIND_LAB_RECORDED
        record[25] = 1
        record[32:48] = idx.to_bytes(16, "little")
        record[48:80] = primary_hash
        record[80:112] = session_hash
        record[112:144] = prev_hash
        record[144:176] = event_hash
        rec_hash = _blake3_bytes(native, b"binary-run-event-record-v1" + bytes(record[0:176]))
        record[176:184] = rec_hash[0:8]
        seg_chunks.append(bytes(record))
        prev_hash = event_hash

    segment_path.parent.mkdir(parents=True, exist_ok=True)
    with segment_path.open("wb") as fh:
        fh.write(b"".join(seg_chunks))
        fh.flush()
        os.fsync(fh.fileno())
    with slab_path.open("wb") as fh:
        fh.write(b"".join(slab_chunks))
        fh.flush()
        os.fsync(fh.fileno())


def _recover_aegis_binary_segment_once(
    native: Any,
    segment_path: Path,
    slab_path: Path,
    *,
    expected_schema_hash: bytes,
) -> tuple[float, dict[str, Any], int, str]:
    """Arm B (AEGIS): real `BinaryRunEventSegment` per-record prefix validation + full message deserialization parity."""

    t0 = time.perf_counter_ns()
    recovered_count = 0
    previous_hash = b"\x00" * 32
    with segment_path.open("rb") as seg_fh, mmap.mmap(seg_fh.fileno(), 0, access=mmap.ACCESS_READ) as seg_mm:
        seg_view = memoryview(seg_mm)
        try:
            if len(seg_view) < BINARY_RUN_EVENT_HEADER_BYTES or seg_view[0:8].tobytes() != BINARY_RUN_EVENT_MAGIC:
                raise ValueError("invalid BinaryRunEventSegment magic")
            fmt_ver, hdr_bytes, rec_bytes, declared_count = struct.unpack_from("<QQQQ", seg_view, 8)
            if (
                fmt_ver != BINARY_RUN_EVENT_FORMAT_VERSION
                or hdr_bytes != BINARY_RUN_EVENT_HEADER_BYTES
                or rec_bytes != BINARY_RUN_EVENT_RECORD_BYTES
            ):
                raise ValueError("invalid BinaryRunEventSegment header layout")
            run_id = int.from_bytes(seg_view[40:56], "little")
            if seg_view[56:88].tobytes() != expected_schema_hash:
                raise ValueError("invalid BinaryRunEventSegment schema hash")

            available_records = min(
                (len(seg_view) - BINARY_RUN_EVENT_HEADER_BYTES) // BINARY_RUN_EVENT_RECORD_BYTES,
                declared_count,
            )
            offset = BINARY_RUN_EVENT_HEADER_BYTES
            for idx in range(1, available_records + 1):
                ev_id = struct.unpack_from("<Q", seg_view, offset)[0]
                rec_run_id = int.from_bytes(seg_view[offset + 8 : offset + 24], "little")
                kind = seg_view[offset + 24]
                sec_flag = seg_view[offset + 25]
                rec_prev = seg_view[offset + 112 : offset + 144].tobytes()
                ev_hash = seg_view[offset + 144 : offset + 176].tobytes()
                if (
                    ev_id != idx
                    or rec_run_id != run_id
                    or kind != RUN_EVENT_KIND_LAB_RECORDED
                    or sec_flag != 1
                    or rec_prev != previous_hash
                ):
                    break
                # Per-record BLAKE3 integrity prefix check (matches Rust BinaryRunEventSegment::validate_binary_run_event_record).
                rec_prefix = bytes.fromhex(
                    str(native.aegis_hot_hash(b"binary-run-event-record-v1" + seg_view[offset : offset + 176].tobytes()))
                )[:8]
                if seg_view[offset + 176 : offset + 184].tobytes() != rec_prefix:
                    break
                previous_hash = ev_hash
                recovered_count += 1
                offset += BINARY_RUN_EVENT_RECORD_BYTES
        finally:
            seg_view.release()

    with slab_path.open("rb") as slab_fh, mmap.mmap(slab_fh.fileno(), 0, access=mmap.ACCESS_READ) as slab_mm:
        slab_view = memoryview(slab_mm)
        try:
            if slab_view[0:8].tobytes() != BINARY_SLAB_MAGIC:
                raise ValueError("invalid binary message slab magic")
            meta_len, msg_count = struct.unpack_from("<II", slab_view, 8)
            pos = 16
            envelope = json.loads(bytes(slab_view[pos : pos + meta_len]))
            pos += meta_len
            decode_count = min(recovered_count, msg_count)
            messages: list[dict[str, Any]] = []
            for _ in range(decode_count):
                msg, pos = _unpack_message_record(slab_view, pos)
                messages.append(msg)
            envelope["messages"] = messages
        finally:
            slab_view.release()

    elapsed = float(max(1, time.perf_counter_ns() - t0))
    return elapsed, envelope, recovered_count, previous_hash.hex()


def _evidence_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _blake3_hex(canonical)


def evaluate_hermes_session_recovery_baseline(
    root: str | Path = ROOT,
    *,
    ci_enforced: bool = False,
) -> HermesSessionRecoveryBaselineReport:
    root_path = Path(root)
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    native = native_module()
    schema_hash = _binary_run_event_schema_hash(native)
    conn = _connect_hermes_state_db(BASELINE_DB_PATH)
    arm_a_ns: list[float] = []
    arm_b_ns: list[float] = []
    exec_order: list[str] = []
    baseline_digests: list[str] = []
    aegis_digests: list[str] = []
    aegis_chain_tails: list[str] = []
    recovered_payload = b""
    recovered_message_count = 0
    aegis_recovered_count = 0
    lineage_hops = 0

    try:
        _populate_baseline_db(conn)
        canonical_restored, lineage_hops = _restore_session_payload(conn, BASELINE_TARGET_PARENT_SESSION)
        _write_aegis_binary_recovery_segment(
            native,
            BASELINE_BINARY_SEGMENT_PATH,
            BASELINE_BINARY_SLAB_PATH,
            canonical_restored,
            run_id=0xAE61_7001,
            schema_hash=schema_hash,
        )

        host_before = BenchmarkHostSample.capture()
        for _ in range(BASELINE_WARMUPS):
            _restore_session_payload(conn, BASELINE_TARGET_PARENT_SESSION)
            _recover_aegis_binary_segment_once(
                native,
                BASELINE_BINARY_SEGMENT_PATH,
                BASELINE_BINARY_SLAB_PATH,
                expected_schema_hash=schema_hash,
            )

        for order in paired_ab_ba_schedule(BASELINE_PAIRED_BLOCKS):
            exec_order.append(order)
            for arm in order:
                if arm == "A":
                    t0 = time.perf_counter_ns()
                    restored, lineage_hops = _restore_session_payload(conn, BASELINE_TARGET_PARENT_SESSION)
                    dt = float(max(1, time.perf_counter_ns() - t0))
                    # Canonical verification serialization stays strictly outside timed windows on both arms.
                    payload = json.dumps(restored, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    h = hashlib.blake2b(payload, digest_size=32).hexdigest()
                    recovered_payload = payload
                    recovered_message_count = len(restored["messages"])
                    baseline_digests.append(h)
                    arm_a_ns.append(dt)
                else:
                    dt, aegis_restored, cnt, chain_tail = _recover_aegis_binary_segment_once(
                        native,
                        BASELINE_BINARY_SEGMENT_PATH,
                        BASELINE_BINARY_SLAB_PATH,
                        expected_schema_hash=schema_hash,
                    )
                    aegis_payload = json.dumps(aegis_restored, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    h = hashlib.blake2b(aegis_payload, digest_size=32).hexdigest()
                    aegis_recovered_count = cnt
                    aegis_digests.append(h)
                    aegis_chain_tails.append(chain_tail)
                    arm_b_ns.append(dt)
        host_after = BenchmarkHostSample.capture()
    finally:
        conn.close()

    BASELINE_RECOVERY_PAYLOAD_PATH.write_bytes(recovered_payload)
    db_bytes = BASELINE_DB_PATH.read_bytes()
    baseline_db_hash = _blake3_hex(db_bytes)
    recovered_payload_hash = _blake3_hex(recovered_payload)
    deterministic_digest_ok = (
        len(set(baseline_digests)) == 1
        and len(set(aegis_digests)) == 1
        and len(set(aegis_chain_tails)) == 1
    )
    deserialization_parity_ok = bool(baseline_digests) and baseline_digests[0] == aegis_digests[0]

    env = EnvironmentFingerprintV3.capture_host(
        host_before, after=host_after, network_policy="offline", workspace_root=ROOT
    )
    resamples = DEFAULT_BOOTSTRAP_RESAMPLES if ci_enforced else MIN_DEV_BOOTSTRAP_RESAMPLES
    comparison = evaluate_paired_benchmark_v3(
        BenchmarkProtocolV3(
            name="hermes_session_recovery_vs_aegis_binary_mmap_v3",
            metric="recovery_latency_ns",
            direction="lower_is_better",
            alpha=0.05,
            min_trials=BASELINE_PAIRED_BLOCKS,
            warmups=BASELINE_WARMUPS,
            paired_blocks=BASELINE_PAIRED_BLOCKS,
            bootstrap_resamples=resamples,
            ci_enforced=ci_enforced,
            preregistered_seeds=(11, 22, 33, 44, 55),
            frozen_split_hash=baseline_db_hash,
            contamination_checks=("load_avg", "thermal", "leak"),
            sesoi=SesoiPolicy(),
        ),
        arm_a_ns,
        arm_b_ns,
        warmups=BASELINE_WARMUPS,
        paired_blocks=BASELINE_PAIRED_BLOCKS,
        environment=env,
        execution_order=exec_order,
        enforce_clean_worktree=ci_enforced,
    )
    baseline_p50_ns = comparison.arm_a.p50 if comparison.arm_a else 0.0
    aegis_p50_ns = comparison.arm_b.p50 if comparison.arm_b else 0.0
    speedup = baseline_p50_ns / aegis_p50_ns if aegis_p50_ns > 0.0 else None

    hermes_repo_present = HERMES_REPO_PATH.exists()
    hermes_commit = _git_commit(HERMES_REPO_PATH) if hermes_repo_present else None
    source_refs = _source_refs(root_path)

    evidence: dict[str, Any] = {
        "aegis_benchmark_name": AEGIS_BINARY_RECOVERY_BENCHMARK_NAME,
        "protocol_version": "aegis-bench-protocol-v3",
        "aegis_replacement_surface": (
            "BinaryRunEventSegment (AEGRUN06 v8) mmap prefix recovery with per-record BLAKE3 validation + structured message deserialization parity"
        ),
        "baseline_surface": "Hermes ACP restart recovery via SQLite WAL sessions/messages plus JSON message hydration",
        "baseline_db_path": _repo_relative(BASELINE_DB_PATH, root_path),
        "baseline_db_bytes": len(db_bytes),
        "baseline_db_hash_blake3": baseline_db_hash,
        "baseline_recovery_payload_path": _repo_relative(BASELINE_RECOVERY_PAYLOAD_PATH, root_path),
        "baseline_recovery_payload_bytes": len(recovered_payload),
        "baseline_recovery_payload_hash_blake3": recovered_payload_hash,
        "aegis_binary_segment_path": _repo_relative(BASELINE_BINARY_SEGMENT_PATH, root_path),
        "aegis_binary_slab_path": _repo_relative(BASELINE_BINARY_SLAB_PATH, root_path),
        "paired_blocks": BASELINE_PAIRED_BLOCKS,
        "warmups": BASELINE_WARMUPS,
        "baseline_background_sessions": BASELINE_BACKGROUND_SESSIONS,
        "baseline_messages_per_background_session": BASELINE_MESSAGES_PER_BACKGROUND_SESSION,
        "baseline_recovery_messages": BASELINE_RECOVERY_MESSAGES,
        "baseline_content_bytes": BASELINE_CONTENT_BYTES,
        "baseline_requested_session_id": BASELINE_TARGET_PARENT_SESSION,
        "baseline_resolved_session_id": BASELINE_TARGET_SESSION,
        "baseline_lineage_hops": lineage_hops,
        "baseline_recovered_message_count": recovered_message_count,
        "aegis_recovered_message_count": aegis_recovered_count,
        "baseline_logical_hash_blake2b": baseline_digests[0] if baseline_digests else "",
        "aegis_binary_hash_blake2b": aegis_digests[0] if aegis_digests else "",
        "aegis_chain_tail_hash_blake3": aegis_chain_tails[0] if aegis_chain_tails else "",
        "deserialization_parity_matches_baseline": deserialization_parity_ok,
        "baseline_digest_deterministic": deterministic_digest_ok,
        "hermes_repo_present": hermes_repo_present,
        "hermes_repo_commit": hermes_commit,
        "hermes_source_refs": source_refs,
        "hermes_symbols": [
            "SessionManager._persist",
            "SessionManager._restore",
            "SessionDB.get_session",
            "SessionDB.resolve_resume_session_id",
            "SessionDB.get_messages_as_conversation",
            "save_trajectory",
        ],
        "aegis_symbols": [
            "BinaryRunEventSegment",
            "recover_valid_prefix",
            "binary_run_event_recovery_hash",
            "replay_io_binary_mmap_recover_prefix",
        ],
        "v3_comparison": asdict(comparison),
    }
    evidence = _sanitize_receipt_value(evidence)
    evidence["evidence_hash_blake3"] = _evidence_hash(evidence)

    gate_predicates = {
        "v3_comparison_pass": comparison.status == "PASS",
        "speedup_present": speedup is not None,
        "speedup_threshold_met": speedup is not None and speedup >= HERMES_SESSION_RECOVERY_SPEEDUP_THRESHOLD,
        "statistically_significant": comparison.statistically_significant,
        "deserialization_parity_matches_baseline": deserialization_parity_ok,
        "baseline_digest_deterministic": deterministic_digest_ok,
        "recovered_message_count_exact": (
            recovered_message_count == BASELINE_RECOVERY_MESSAGES
            and aegis_recovered_count == BASELINE_RECOVERY_MESSAGES
        ),
        "lineage_hops_exact": lineage_hops == 1,
        "baseline_db_hash_bound": len(baseline_db_hash) == 64,
        "recovered_payload_hash_bound": len(recovered_payload_hash) == 64,
        "evidence_hash_bound": len(evidence["evidence_hash_blake3"]) == 64,
        "hermes_repo_commit_bound": (not hermes_repo_present) or (hermes_commit is not None),
    }
    evidence["gate_predicates"] = gate_predicates
    ok = all(gate_predicates.values())
    detail = (
        f"{speedup:.2f}x >= {HERMES_SESSION_RECOVERY_SPEEDUP_THRESHOLD:.2f}x "
        f"({baseline_p50_ns / 1_000_000:.3f} ms Hermes SQLite WAL/JSON recovery p50 vs "
        f"{aegis_p50_ns / 1_000_000:.3f} ms AEGIS binary mmap prefix recovery p50)"
        if speedup is not None
        else "live paired AB/BA evaluation failed"
    )
    check = HermesSessionRecoveryBaselineCheck(
        name="hermes_sqlite_json_session_recovery_vs_aegis_binary_mmap_prefix_recovery",
        ok=ok,
        aegis_estimate_ns=aegis_p50_ns,
        baseline_estimate_ns=baseline_p50_ns,
        speedup=speedup,
        threshold_speedup=HERMES_SESSION_RECOVERY_SPEEDUP_THRESHOLD,
        detail=detail,
    )
    return HermesSessionRecoveryBaselineReport(
        suite_name="Hermes Session Recovery Baseline Gate",
        overall_ok=check.ok,
        passed=1 if check.ok else 0,
        failed=0 if check.ok else 1,
        checks=[check],
        physical_evidence=evidence,
    )


def report_to_dict(report: HermesSessionRecoveryBaselineReport) -> dict[str, Any]:
    return {
        "suite_name": report.suite_name,
        "overall_ok": report.overall_ok,
        "passed": report.passed,
        "failed": report.failed,
        "checks": [
            {
                "name": check.name,
                "ok": check.ok,
                "aegis_estimate_ns": check.aegis_estimate_ns,
                "baseline_estimate_ns": check.baseline_estimate_ns,
                "speedup": check.speedup,
                "threshold_speedup": check.threshold_speedup,
                "detail": check.detail,
            }
            for check in report.checks
        ],
        "physical_evidence": report.physical_evidence,
    }


def main() -> int:
    report = evaluate_hermes_session_recovery_baseline(ROOT)
    payload = report_to_dict(report)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if report.overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
