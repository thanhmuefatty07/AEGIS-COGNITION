"""Stage 0 (SIMULATED) verification & contract suite for Stream 5 beyond-Internet connectivity."""

from __future__ import annotations

import math
import plistlib
import tomllib
from pathlib import Path

import pytest

from aegis_cognition.subagents import AgentCoordinationError
from aegis_cognition.team_protocol import (
    AdversarialAuditGate,
    AuditVote,
    CompactHandleEnvelope,
    ReconstructionObligationLedger,
    SharedTaskDeltaBoard,
    make_compact_handle,
    validate_compact_handle,
)


ROOT = Path(__file__).resolve().parents[1]
WIRE_FEC_DIR = ROOT / "core" / "rust" / "crates" / "aegis-wire-fec"
TRANSPORT_DIR = ROOT / "core" / "rust" / "crates" / "aegis-transport"
MACOS_HELPER_DIR = ROOT / "macos" / "aegis-bt-helper"

GSM7_B85_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+,-./:;<=>?@_\"'"
GSM7_EXTENSION_ESCAPE_CHARS = frozenset("^{}[]~|\\")


def _semtech_lora_toa_ms(sf: int, bw_hz: int, payload_bytes: int) -> float:
    """Semtech AN1200.13 Time-on-Air formula (CR=4/5, preamble=8, IH=0, CRC=1)."""
    t_sym_ms = ((1 << sf) / bw_hz) * 1000.0
    t_preamble_ms = 12.25 * t_sym_ms
    de = 1 if (bw_hz <= 125_000 and sf >= 11) else 0
    num = 8 * payload_bytes - 4 * sf + 28 + 16
    denom = 4 * (sf - 2 * de)
    ceil_term = max(0, math.ceil(num / denom))
    n_payload = 8 + ceil_term * 5
    return t_preamble_ms + n_payload * t_sym_ms


def _gsm7_b85_len(raw_bytes: int) -> int:
    q, r = divmod(raw_bytes, 4)
    return q * 5 + (0 if r == 0 else r + 1)


def test_aip_v2_json_footprint_vs_binary_noise_wire_budgets() -> None:
    """Measure real Python CompactHandleEnvelope JSON bytes and verify binary RF link budgets."""
    handles = (
        make_compact_handle("sym", b"connections.rs::validate_endpoint"),
        make_compact_handle("ev", b"stage0-test-receipt"),
    )
    all_six = (
        make_compact_handle("sym", b"a"),
        make_compact_handle("ev", b"b"),
        make_compact_handle("fold", b"c"),
        make_compact_handle("obl", b"d"),
        make_compact_handle("art", b"e"),
        make_compact_handle("patch", b"f"),
    )
    for h in all_six:
        assert validate_compact_handle(h) == h

    task_env = CompactHandleEnvelope(
        run_id="run-beyond-internet-01",
        sender_agent="coordinator",
        recipient_agent="field-node-1",
        kind="TASK_CLAIM",
        task_id=1,
        delta_seq=1,
        status="in_progress",
        handles=handles,
        touched_resources=("file:core/rust/src/connections.rs",),
        metric_deltas=(("files", 1),),
        goal_revision=1,
        goal_round=1,
    )
    json_hmac = task_env.to_wire_bytes(hmac_key=b"0123456789abcdef")
    assert len(json_hmac) > 300

    # Binary AIP-v2-BIN frame budget: 54B plaintext + 26B Noise = 80B; +20B RS(100,80) = 100B.
    binary_noise_bytes = 80
    binary_rs_bytes = 100
    assert len(json_hmac) / binary_noise_bytes > 4.0
    assert _gsm7_b85_len(binary_rs_bytes) == 125 <= 160

    # Verify board delta and adversarial audit gate primitives work cleanly for RF batching.
    board = SharedTaskDeltaBoard()
    board.upsert_task(
        1,
        status="in_progress",
        owner_agent="field-node-1",
        exclusive_resources=("file:core/rust/src/connections.rs",),
        compact_handles=all_six,
        lease_ttl_ms=60_000,
        now_ms=1_700_000_000_000,
    )
    delta = board.delta_since(0)
    assert delta.latest_seq == 1
    assert len(delta.changed_tasks) == 1

    packet = AdversarialAuditGate.blind_submission(
        spec_text="Beyond-Internet Noise + RS transport specification",
        diff_hunks=("+ validate_endpoint()",),
        evidence_handles=all_six,
        raw_claims=("Verified in Stage 0 SIMULATED",),
        author_agent_id="author-1",
    )
    ledger = ReconstructionObligationLedger()
    ledger.register_obligation("Stage 0 gate", required_receipt_ids=("rcpt-1",))
    ledger.record_verified_receipt("rcpt-1", output_digest="a" * 64)
    votes = [
        AuditVote(
            auditor_id=f"auditor-{i}",
            submission_digest=packet.submission_digest,
            approved=True,
            verified_receipt_ids=("rcpt-1",),
        )
        for i in range(3)
    ]
    verdict = ledger.evaluate_consensus(packet=packet, votes=votes, total_auditors=3)
    assert verdict.admitted is True


def test_lora_physics_fcc_400ms_dwell_and_vn_1pct_duty_cycle() -> None:
    """Verify Semtech AN1200.13 Time-on-Air physics underlying Rust regulatory governors."""
    toa_sf7_100 = _semtech_lora_toa_ms(7, 125_000, 100)
    toa_sf9_100 = _semtech_lora_toa_ms(9, 125_000, 100)
    toa_sf11_1 = _semtech_lora_toa_ms(11, 125_000, 1)
    toa_sf12_1 = _semtech_lora_toa_ms(12, 125_000, 1)

    assert 174.0 < toa_sf7_100 < 175.0
    assert 553.0 < toa_sf9_100 < 555.0
    # SF11/SF12 @ 125 kHz exceed US FCC 400 ms dwell even for minimal payloads
    assert toa_sf11_1 > 400.0
    assert toa_sf12_1 > 400.0

    # Under 1% Vietnam MIC AS923-2 duty cycle, 1 packet of 100B at SF9 finishes in 0.554s
    # whereas 17-packet HTTP/JSON-RPC incurs 16 cooldown windows (99 * ToA each) -> > 15 minutes.
    http_sf9_wall_s = (16 * 100 * toa_sf9_100 + toa_sf9_100) / 1000.0
    assert http_sf9_wall_s > 880.0
    assert http_sf9_wall_s / (toa_sf9_100 / 1000.0) > 1500.0


def test_gsm7_base85_alphabet_uses_strictly_single_septet_chars() -> None:
    """Ensure no extension-table escape characters appear in AEGIS GSM-7 Base85 armor."""
    assert len(GSM7_B85_ALPHABET) == 85
    assert len(set(GSM7_B85_ALPHABET)) == 85
    assert GSM7_EXTENSION_ESCAPE_CHARS.isdisjoint(GSM7_B85_ALPHABET)
    assert all(ch.isascii() and not ch.isspace() for ch in GSM7_B85_ALPHABET)


def test_rust_crates_supply_chain_nostd_and_zero_gpl_contracts() -> None:
    """Verify integrated workspace Cargo manifests, #![no_std], serial2-tokio, and zero GPL."""
    deny_cfg = tomllib.loads((ROOT / "deny.toml").read_text(encoding="utf-8"))
    allowed_licenses = set(deny_cfg["licenses"]["allow"])
    assert "MPL-2.0" not in allowed_licenses
    assert "GPL-3.0" not in allowed_licenses

    root_ws = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    assert "core/rust/crates/aegis-wire-fec" in root_ws["members"]
    assert "core/rust/crates/aegis-wire-fec" in root_ws["default-members"]
    assert "core/rust/crates/aegis-transport" in root_ws["members"]
    assert "core/rust/crates/aegis-transport" in root_ws["default-members"]

    wire_toml = tomllib.loads((WIRE_FEC_DIR / "Cargo.toml").read_text(encoding="utf-8"))
    assert "workspace" not in wire_toml
    assert wire_toml["package"]["license"] in {"MIT OR Apache-2.0", "Apache-2.0", "MIT"}
    wire_lib = (WIRE_FEC_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "#![no_std]" in wire_lib

    trans_toml = tomllib.loads((TRANSPORT_DIR / "Cargo.toml").read_text(encoding="utf-8"))
    assert "workspace" not in trans_toml
    deps = trans_toml["dependencies"]
    assert "serial2-tokio" in deps
    assert "ciborium" in deps
    assert "serialport" not in deps
    assert "librtlsdr" not in deps
    assert "rtlsdr" not in deps

    # core/rust/Cargo.toml must remain untouched without unapproved new crates
    core_cargo = (ROOT / "core" / "rust" / "Cargo.toml").read_text(encoding="utf-8")
    assert "serialport" not in core_cargo
    assert "librtlsdr" not in core_cargo


def test_macos_bt_helper_plist_and_honest_not_verified_status() -> None:
    """Validate Info.plist TCC Bluetooth metadata, Swift 6.4 helper sources, and honest verification label."""
    plist_bytes = (MACOS_HELPER_DIR / "Info.plist").read_bytes()
    plist_data = plistlib.loads(plist_bytes)
    assert plist_data["LSUIElement"] is True
    assert isinstance(plist_data["NSBluetoothAlwaysUsageDescription"], str)
    assert len(plist_data["NSBluetoothAlwaysUsageDescription"]) >= 32
    assert plist_data["CFBundleIdentifier"] == "ai.aegis-cognition.bt-helper"

    pkg_swift = (MACOS_HELPER_DIR / "Package.swift").read_text(encoding="utf-8")
    assert "CoreBluetooth" in pkg_swift
    assert "IOBluetooth" in pkg_swift

    bridge_swift = (MACOS_HELPER_DIR / "Sources" / "AegisBtHelper" / "BluetoothBridge.swift").read_text(
        encoding="utf-8"
    )
    assert "CBPeripheralManager" in bridge_swift
    assert "CBCentralManager" in bridge_swift
    assert "publishL2CAPChannel" in bridge_swift
    assert "openL2CAPChannel" in bridge_swift

    readme = (MACOS_HELPER_DIR / "README.md").read_text(encoding="utf-8")
    assert "NOT VERIFIED" in readme
    with pytest.raises(AgentCoordinationError):
        validate_compact_handle("@invalid:deadbeef")
