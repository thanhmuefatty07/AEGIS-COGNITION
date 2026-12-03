"""Phase P3 behavioral verification: Parent-Owned Artifact Sealer, OS Isolation
negative-control probes, and AESE Security-Boundary Differential & Canary Harness.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

import pytest

from aegis_cognition.lab import ProcessExecutionCell
from aegis_cognition.mcp_server import AegisMcpServer
from aegis_cognition.verification import os_isolation
from aegis_cognition.verification.closure_ledger import (
    CoverageClosureLedger,
    NOT_TESTED_HEADER,
    SutCoverageProof,
)
from aegis_cognition.verification.gate import (
    check_security_boundaries,
    evaluate_closure_status,
    verify_change_gate,
)
from aegis_cognition.verification.os_isolation import (
    ArtifactSealerError,
    OsIsolationError,
    OsIsolationPolicy,
    probe_os_isolation,
    promote_scratch_artifact,
    run_negative_control_sandbox_probes,
)
from aegis_cognition.verification.security_harness import (
    classify_security_sensitive_diff,
    inject_security_obligations_into_ledger,
    make_deterministic_canary,
    run_adversarial_vector_corpus,
    run_secret_canary_leak_guard,
    validate_path_boundary,
    validate_subprocess_env_var,
    validate_subprocess_positional_arg,
    validate_url_authority,
)


def _cell_double_worker(x: int) -> int:
    return x * 2


# ── 1. Parent-Owned Artifact Sealer (Native Rust + Pure-Python Fallback) ────


@pytest.mark.parametrize("force_fallback", [False, True])
def test_artifact_sealer_promotes_exclusively_and_rejects_overwrite_hardlink_oversize_and_reparse(
    tmp_path: Path, force_fallback: bool
) -> None:
    scratch = tmp_path / "scratch"
    artifacts = tmp_path / "artifacts"
    outside = tmp_path / "outside"
    (scratch / "reports").mkdir(parents=True)
    artifacts.mkdir()
    outside.mkdir()

    payload = b'{"suite":"aese","passed":12}\n'
    (scratch / "reports" / "junit.json").write_bytes(payload)

    # 1. Positive control: allowlisted regular file promotes with exact SHA-256 and exclusive semantics
    sealed = promote_scratch_artifact(
        scratch,
        artifacts,
        "reports/junit.json",
        allowed_rel_paths=("reports/junit.json", "hl.json", "junc/secret.json"),
        max_bytes=4096,
        reject_hardlinks=True,
        force_python_fallback=force_fallback,
    )
    assert sealed.rel_path == "reports/junit.json"
    assert sealed.byte_len == len(payload)
    assert sealed.sha256_hex == hashlib.sha256(payload).hexdigest()
    assert sealed.hardlink_checked is True
    assert sealed.exclusive_promoted is True
    assert (artifacts / "reports" / "junit.json").read_bytes() == payload

    # 2. Exclusive promotion negative control: pre-existing destination MUST fail closed (no overwrite)
    (scratch / "reports" / "junit.json").write_bytes(b"TAMPERED_OVERWRITE")
    with pytest.raises(ArtifactSealerError) as dup_exc:
        promote_scratch_artifact(
            scratch,
            artifacts,
            "reports/junit.json",
            allowed_rel_paths=("reports/junit.json",),
            force_python_fallback=force_fallback,
        )
    assert dup_exc.value.error_code == "ARTIFACT_TARGET_ALREADY_EXISTS"
    assert (artifacts / "reports" / "junit.json").read_bytes() == payload

    # 3. Allowlist negative control
    (scratch / "unlisted.json").write_bytes(b"{}")
    with pytest.raises(ArtifactSealerError) as deny_exc:
        promote_scratch_artifact(
            scratch,
            artifacts,
            "unlisted.json",
            allowed_rel_paths=("reports/junit.json",),
            force_python_fallback=force_fallback,
        )
    assert deny_exc.value.error_code == "ARTIFACT_POLICY_DENIED"

    # 4. Hardlink negative control (nlink == 2 rejected)
    outside_secret = outside / "secret.json"
    outside_secret.write_bytes(b'{"secret":"nope"}')
    os.link(str(outside_secret), str(scratch / "hl.json"))
    with pytest.raises(ArtifactSealerError) as hl_exc:
        promote_scratch_artifact(
            scratch,
            artifacts,
            "hl.json",
            allowed_rel_paths=("hl.json",),
            reject_hardlinks=True,
            force_python_fallback=force_fallback,
        )
    assert hl_exc.value.error_code == "ARTIFACT_HARDLINK_FORBIDDEN"

    # 5. Byte cap negative control
    (scratch / "big.json").write_bytes(b"x" * 64)
    with pytest.raises(ArtifactSealerError) as big_exc:
        promote_scratch_artifact(
            scratch,
            artifacts,
            "big.json",
            allowed_rel_paths=("big.json",),
            max_bytes=16,
            force_python_fallback=force_fallback,
        )
    assert big_exc.value.error_code == "ARTIFACT_FILE_TOO_LARGE"

    # 6. Path traversal & Windows reserved device names rejected
    for bad_rel in ("../outside/secret.json", "CON.json", "NUL", "report.json.", "report.json ", "a:stream"):
        with pytest.raises(ArtifactSealerError):
            promote_scratch_artifact(
                scratch,
                artifacts,
                bad_rel,
                allowed_rel_paths=(bad_rel,),
                force_python_fallback=force_fallback,
            )

    # 7. NTFS junction (Windows) or symlink dir (POSIX) escape in scratch MUST fail closed
    junc_dir = scratch / "junc"
    link_ok = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd.exe", "/D", "/C", "mklink", "/J", str(junc_dir), str(outside)],
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        link_ok = proc.returncode == 0
    else:
        os.symlink(str(outside), str(junc_dir))
        link_ok = True
    if link_ok:
        with pytest.raises(ArtifactSealerError) as junc_exc:
            promote_scratch_artifact(
                scratch,
                artifacts,
                "junc/secret.json",
                allowed_rel_paths=("junc/secret.json",),
                force_python_fallback=force_fallback,
            )
        assert junc_exc.value.error_code == "ARTIFACT_BOUNDARY_VIOLATION"


# ── 2. OS Isolation Tiers & Live Negative-Control Sandbox Probes ────────────


def test_os_isolation_probes_honest_tiers_negative_controls_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Baseline unconfined probe MUST detect that Tier-1 allows loopback/outside FS (proving probe sensitivity!)
    baseline = run_negative_control_sandbox_probes(tmp_path / "baseline", use_os_sandbox=False)
    assert baseline.scratch_write_allowed is True
    assert baseline.all_negative_controls_denied is False
    assert baseline.loopback_socket_denied is False
    assert baseline.outside_write_denied is False

    # 2. Pure-Python fallback MUST honestly report PROCESS_TREE_CONFINED on Windows (never falsely OS_SANDBOX_ENFORCED)
    fallback_res = probe_os_isolation(
        tmp_path / "fallback",
        policy=OsIsolationPolicy(require_os_sandbox=False),
        force_python_fallback=True,
    )
    assert fallback_res.isolation_level != "OS_SANDBOX_ENFORCED"
    if os.name == "nt":
        assert fallback_res.isolation_level == "PROCESS_TREE_CONFINED"
        assert fallback_res.tier1_process_tree_confined is True

    # 3. require_os_sandbox=True with pure-Python fallback MUST fail closed (never silently downgrade)
    with pytest.raises(OsIsolationError) as fb_err:
        probe_os_isolation(
            tmp_path / "fallback_strict",
            policy=OsIsolationPolicy(require_os_sandbox=True),
            force_python_fallback=True,
        )
    assert fb_err.value.error_code in {
        "OS_SANDBOX_RUNTIME_ACL_MISSING",
        "SANDBOX_CAPABILITY_MISSING",
        "OS_SANDBOX_NEGATIVE_CONTROL_FAILED",
    }

    # 4. Native host probe (uses compiled Rust resource_platform.rs on Windows)
    live_res = probe_os_isolation(
        tmp_path / "live",
        policy=OsIsolationPolicy(require_os_sandbox=False),
    )
    if live_res.isolation_level == "OS_SANDBOX_ENFORCED":
        assert live_res.negative_controls is not None
        assert live_res.negative_controls.all_negative_controls_denied is True
        assert live_res.negative_controls.loopback_socket_denied is True
        assert live_res.negative_controls.outbound_socket_denied is True
        assert live_res.negative_controls.outside_write_denied is True
        assert live_res.negative_controls.outside_read_denied is True
        assert live_res.negative_controls.scratch_write_allowed is True
    elif live_res.platform == "linux" and live_res.isolation_level == "PROCESS_TREE_CONFINED":
        assert live_res.tier1_process_tree_confined is True
        assert live_res.error_code in {None, "OS_SANDBOX_NEGATIVE_CONTROL_REQUIRED"}
    else:
        assert live_res.error_code is not None

    # 5. Passing user-profile Python executable with require_os_sandbox=True either runs genuinely sandboxed
    #    OR fails closed with a classified sandbox error (never mutates global ACLs, never silently downgrades)
    try:
        py_probe = probe_os_isolation(
            tmp_path / "py_target",
            target_executable=Path(sys.executable),
            policy=OsIsolationPolicy(require_os_sandbox=True),
        )
        assert py_probe.isolation_level == "OS_SANDBOX_ENFORCED"
    except OsIsolationError as exc:
        assert exc.error_code in {
            "OS_SANDBOX_RUNTIME_ACL_MISSING",
            "SANDBOX_CAPABILITY_MISSING",
            "OS_SANDBOX_NEGATIVE_CONTROL_FAILED",
            "OS_SANDBOX_NEGATIVE_CONTROL_REQUIRED",
        }

    # 6. macOS MUST explicitly fail closed with SANDBOX_CAPABILITY_MISSING per ADR-020
    monkeypatch.setattr(os_isolation.sys, "platform", "darwin")
    mac_res = probe_os_isolation(tmp_path / "mac", policy=OsIsolationPolicy(require_os_sandbox=False))
    assert mac_res.platform == "macos"
    assert mac_res.error_code == "SANDBOX_CAPABILITY_MISSING"
    assert mac_res.isolation_level == "LOCAL_TRUSTED_RUNNER_ONLY"
    with pytest.raises(OsIsolationError) as mac_err:
        probe_os_isolation(tmp_path / "mac_strict", policy=OsIsolationPolicy(require_os_sandbox=True))
    assert mac_err.value.error_code == "SANDBOX_CAPABILITY_MISSING"


def test_lab_process_execution_cell_honest_tier1_confinement_and_36_exports() -> None:
    import aegis_cognition._public_exports as pub
    import aegis_cognition.lab as lab_mod

    # ADR-024: All 36 public Lab exports remain preserved
    lab_exported = [name for name in pub.__all__ if hasattr(lab_mod, name)]
    assert len(lab_exported) >= 35

    cell = ProcessExecutionCell(
        _cell_double_worker,
        timeout_seconds=10.0,
        memory_limit_bytes=256 * 1024 * 1024,
        active_process_limit=4,
    )
    out = asyncio.run(cell(21))
    assert out == 42
    assert cell.isolation_level == "PROCESS_TREE_CONFINED"


# ── 3. AESE Security-Boundary Differential & Negative-Control Harness ───────


def test_security_adversarial_corpus_all_vectors_and_sensitivity(tmp_path: Path) -> None:
    # 1. All 3 offline adversarial categories pass with positive + denied vectors
    corpus = run_adversarial_vector_corpus(scratch_root=tmp_path / "sec_scratch", run_live_fs_vectors=True)
    assert corpus.passed is True, f"failed vectors: {corpus.failed_vector_ids}"
    assert corpus.positive_vectors >= 5
    assert corpus.denied_vectors >= 45
    assert corpus.error_codes == ()

    # 2. Sensitivity check: a buggy permissive URL validator MUST fail with SECURITY_CORPUS_VECTOR_BYPASSED
    buggy_corpus = run_adversarial_vector_corpus(
        categories=("URL_SSRF_CONFUSION",),
        url_validator=lambda u: u,  # accepts everything!
        run_live_fs_vectors=False,
    )
    assert buggy_corpus.passed is False
    assert "SECURITY_CORPUS_VECTOR_BYPASSED" in buggy_corpus.error_codes
    assert "url-deny-userinfo" in buggy_corpus.failed_vector_ids
    assert "url-deny-backslash" in buggy_corpus.failed_vector_ids
    assert "url-deny-ipv4-mapped-v6" in buggy_corpus.failed_vector_ids

    # 3. Direct spot checks on each validator (positive + concrete denied)
    assert validate_path_boundary("src/ok.py") == "src/ok.py"
    with pytest.raises(ValueError):
        validate_path_boundary("sub/COM9.txt")
    assert validate_url_authority("https://inscope.example/v1") == "https://inscope.example/v1"
    with pytest.raises(ValueError):
        validate_url_authority("http://[::ffff:127.0.0.1]/admin")
    validate_subprocess_env_var("PYTHONHASHSEED", "0")
    with pytest.raises(ValueError):
        validate_subprocess_env_var("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "evil")
    validate_subprocess_positional_arg("tests/test_ok.py")
    with pytest.raises(ValueError):
        validate_subprocess_positional_arg("--flag=evil")


def test_secret_canary_leak_guard_catches_raw_b64_and_url_leaks_without_echoing_secret() -> None:
    canary = make_deterministic_canary("phase3-unit-test")

    # 1. Clean surfaces + live verification env scrubbing pass
    clean = run_secret_canary_leak_guard(
        {
            "stdout_excerpt": "12 passed in 0.14s",
            "receipt": {"status": "PASS", "env": {"PYTHONHASHSEED": "0"}},
            "bench_artifact": {"median_ns": 120.5},
        },
        canary_secret=canary,
        verify_env_redaction=True,
    )
    assert clean.passed is True
    assert clean.env_redaction_verified is True
    assert clean.leaked_surfaces == ()
    assert canary not in str(clean.as_dict())

    # 2. Raw, base64, and URL-encoded leaks are all detected without echoing the secret
    leaked = run_secret_canary_leak_guard(
        {
            "stdout_excerpt": f"debug header: {canary}",
            "error_payload": {"msg": base64.b64encode(canary.encode()).decode()},
            "bench_artifact": {"url": f"https://example.invalid/?k={quote(canary, safe='')}"},
            "clean_receipt": {"status": "PASS"},
        },
        canary_secret=canary,
        verify_env_redaction=True,
    )
    assert leaked.passed is False
    assert "SECURITY_CANARY_SECRET_LEAKED" in leaked.error_codes
    assert set(leaked.leaked_surfaces) == {"stdout_excerpt", "error_payload", "bench_artifact"}
    assert canary not in str(leaked.as_dict())


def test_security_diff_auto_injects_paired_obligations_into_gate_closure_and_mcp(tmp_path: Path) -> None:
    # Security-sensitive SUT touching URL_HTTP_EGRESS
    (tmp_path / "url_guard.py").write_text(
        "from urllib.parse import urlsplit\n\n"
        "def check_origin(url: str) -> str:\n"
        "    if '@' in url or '\\\\' in url:\n"
        "        raise ValueError('authority confusion rejected')\n"
        "    host = urlsplit(url).hostname or ''\n"
        "    if host != 'inscope.example':\n"
        "        raise ValueError('untrusted host')\n"
        "    return host\n",
        encoding="utf-8",
    )
    # 1. Happy-path-only test (missing concrete denied negative control)
    (tmp_path / "test_url_guard.py").write_text(
        "from url_guard import check_origin\n\n"
        "def test_allowed_origin() -> None:\n"
        "    assert check_origin('https://inscope.example/api') == 'inscope.example'\n",
        encoding="utf-8",
    )

    boundaries = classify_security_sensitive_diff(tmp_path, ["url_guard.py"])
    assert "URL_HTTP_EGRESS" in boundaries

    db_path = tmp_path / "aese.db"
    hub = AegisMcpServer(workspace_root=tmp_path, verification_db_path=db_path)

    # MCP aese_security_boundary_check fails closed on happy-path-only test & runs offline corpus + canary guard
    sec_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "aese_security_boundary_check",
                "arguments": {
                    "changed_files": ["url_guard.py"],
                    "test_files": ["test_url_guard.py"],
                    "check_cargo_config": False,
                },
            },
        }
    )
    assert sec_resp is not None
    sec_sc = sec_resp["result"]["structuredContent"]
    assert sec_sc["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in sec_sc["error_codes"]
    assert sec_sc["adversarial_corpus"]["passed"] is True
    assert sec_sc["canary_leak_guard"]["passed"] is True

    # Direct ledger injection verifies paired POSITIVE_ALLOWED + CONCRETE_DENIED obligations
    raw_ledger = CoverageClosureLedger(session_id="sec-test", source_revision="rev1")
    injected = inject_security_obligations_into_ledger(raw_ledger, sec_sc)
    assert injected.can_close() is False
    assert NOT_TESTED_HEADER in injected.render_not_tested_report()
    ids = {item.item_id for item in injected.items}
    assert "SEC-URL_HTTP_EGRESS-POSITIVE" in ids
    assert "SEC-URL_HTTP_EGRESS-DENIED" in ids

    # verify_change_gate rejects happy-path-only test on security-sensitive diff and blocks closure
    bad_ver = verify_change_gate(
        tmp_path,
        changed_files=["url_guard.py"],
        test_targets=["test_url_guard.py"],
        run_mutation_gate=False,
        db_path=db_path,
    )
    assert bad_ver["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in bad_ver["error_codes"]
    bad_closure = evaluate_closure_status(str(bad_ver["session_id"]), workspace_root=tmp_path, db_path=db_path)
    assert bad_closure["closed"] is False
    assert "SEC-URL_HTTP_EGRESS-DENIED" in bad_closure["unclosed_item_ids"]

    # 2. Add concrete denied negative-control assertions -> verify_change_gate + closure PASS!
    (tmp_path / "test_url_guard.py").write_text(
        "import pytest\n"
        "from url_guard import check_origin\n\n"
        "def test_allowed_and_denied_origins() -> None:\n"
        "    assert check_origin('https://inscope.example/api') == 'inscope.example'\n"
        "    with pytest.raises(ValueError):\n"
        "        check_origin('https://inscope.example@evil.example/')\n"
        "    with pytest.raises(ValueError):\n"
        "        check_origin('https://inscope.example\\\\@evil.example/')\n"
        "    with pytest.raises(ValueError):\n"
        "        check_origin('https://evil.example/')\n",
        encoding="utf-8",
    )
    good_sec = check_security_boundaries(
        tmp_path,
        ["url_guard.py"],
        test_files=["test_url_guard.py"],
        check_cargo_config=False,
    )
    assert good_sec["ok"] is True

    good_ver = verify_change_gate(
        tmp_path,
        changed_files=["url_guard.py"],
        test_targets=["test_url_guard.py"],
        run_mutation_gate=True,
        db_path=db_path,
    )
    assert good_ver["ok"] is True, f"unexpected failure: {good_ver['error_codes']}"
    good_closure = evaluate_closure_status(str(good_ver["session_id"]), workspace_root=tmp_path, db_path=db_path)
    assert good_closure["closed"] is True
    assert good_closure["not_tested_report"] == ""

    # Confirm SutCoverageProof bound injection closes directly too
    bound_ledger = inject_security_obligations_into_ledger(
        CoverageClosureLedger(session_id="sec-bound", source_revision="rev2"),
        good_sec,
        receipt_id="rcpt-sec-1",
        sut_coverage_proof=SutCoverageProof(
            proof_id="proof-1",
            proof_digest="a" * 64,
            passed=True,
            observer_boundary="SYS_MONITORING_PIPE",
            changed_sut_lines_hit=5,
        ),
    )
    assert bound_ledger.can_close() is True


def test_review_hardening_phase3_sealer_url_ast_negative_controls_and_session_recovery(tmp_path: Path) -> None:
    # 1. Pure-Python Windows fallback MUST classify directory leaf as ARTIFACT_NOT_REGULAR_FILE
    #    (regression: contextlib.suppress previously swallowed the classified error into ARTIFACT_SEAL_IO_ERROR).
    scratch = tmp_path / "s"
    artifacts = tmp_path / "a"
    (scratch / "subdir").mkdir(parents=True)
    artifacts.mkdir()
    for fb in (False, True):
        with pytest.raises(ArtifactSealerError) as dir_exc:
            promote_scratch_artifact(
                scratch,
                artifacts,
                "subdir",
                allowed_rel_paths=("subdir",),
                force_python_fallback=fb,
            )
        assert dir_exc.value.error_code == "ARTIFACT_NOT_REGULAR_FILE"

    # 2. allow_network=True MUST NOT falsely claim zero-network OS_SANDBOX_ENFORCED.
    open_net = probe_os_isolation(
        tmp_path / "open_net",
        policy=OsIsolationPolicy(allow_network=True, require_os_sandbox=False),
    )
    assert open_net.isolation_level != "OS_SANDBOX_ENFORCED"
    with pytest.raises(OsIsolationError) as open_net_err:
        probe_os_isolation(
            tmp_path / "open_net_strict",
            policy=OsIsolationPolicy(allow_network=True, require_os_sandbox=True),
        )
    assert open_net_err.value.error_code in {
        "OS_SANDBOX_NETWORK_NOT_DENIED_BY_POLICY",
        "SANDBOX_CAPABILITY_MISSING",
        "OS_SANDBOX_RUNTIME_ACL_MISSING",
        "OS_SANDBOX_NEGATIVE_CONTROL_REQUIRED",
    }

    # 3. SECURITY_BOUNDARY_RULES regex MUST detect string-literal open("/etc/passwd"), Path("x"), and `unsafe {`
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "io_lit.py").write_text(
        'from pathlib import Path\ndef read_lit():\n    return open("/etc/passwd").read(), Path("a.txt")\n',
        encoding="utf-8",
    )
    (proj / "ffi_raw.rs").write_text("pub fn f() { unsafe {\n let _x = 1;\n} }\n", encoding="utf-8")
    lit_bounds = classify_security_sensitive_diff(proj, ["io_lit.py", "ffi_raw.rs"])
    assert "FILESYSTEM_PATH_IO" in lit_bounds
    assert "FFI_DESERIALIZATION" in lit_bounds

    # 4. URL authority validator with open allowlist MUST still reject localhost, short/octal/hex IPv4, & bad ports
    for bad_url in (
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "http://127.1/admin",
        "http://127.0.1/admin",
        "http://127.000.000.001/admin",
        "http://127.0.0.0x1/admin",
        "https://inscope.example:99999/api",
        "https://inscope.example:0/api",
    ):
        with pytest.raises(ValueError):
            validate_url_authority(
                bad_url,
                allowed_hosts=(),
                allowed_schemes=("http", "https"),
                allow_loopback=False,
            )

    # 5. Toy test assigning `status = "BLOCKED"` MUST fail closed, and multi-boundary partial test MUST fail closed
    (proj / "both.py").write_text(
        'import urllib.request\ndef f(p: str, u: str):\n    _ = open("/tmp/x")\n    return urllib.request.urlopen(u)\n',
        encoding="utf-8",
    )
    (proj / "test_toy_blocked.py").write_text(
        'def test_fake():\n    status = "BLOCKED"\n    assert status != "OK"\n',
        encoding="utf-8",
    )
    toy_rep = check_security_boundaries(
        proj,
        ["both.py"],
        test_files=["test_toy_blocked.py"],
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert toy_rep["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in toy_rep["error_codes"]

    # Partial multi-boundary test: only exercises path traversal, misses URL_HTTP_EGRESS!
    (proj / "test_fs_only.py").write_text(
        "import pytest\n"
        "def test_path_escape():\n"
        "    assert 'ok.txt' == 'ok.txt'\n"
        "    with pytest.raises(ValueError):\n"
        "        raise ValueError('../escape')\n",
        encoding="utf-8",
    )
    partial_rep = check_security_boundaries(
        proj,
        ["both.py"],
        test_files=["test_fs_only.py"],
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert partial_rep["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in partial_rep["error_codes"]
    ob_status = {ob["obligation_id"]: ob["status"] for ob in partial_rep["obligations"]}
    assert ob_status["SEC-FILESYSTEM_PATH_IO-DENIED"] == "COVERED"
    assert ob_status["SEC-URL_HTTP_EGRESS-DENIED"] == "UNCOVERED"

    # 6. Canary leak guard MUST NOT mutate process-global os.environ
    before_env = dict(os.environ)
    canary_rep = run_secret_canary_leak_guard(verify_env_redaction=True)
    assert canary_rep.passed is True
    assert dict(os.environ) == before_env
    assert "AEGIS_CANARY_API_KEY" not in os.environ

    # 7. Same-session_id recovery: Run 1 fails (missing negative control) -> fix test -> Run 2 closes cleanly!
    rec_ws = tmp_path / "rec_ws"
    rec_ws.mkdir()
    (rec_ws / "guard.py").write_text(
        "from urllib.parse import urlsplit\n"
        "def check(u: str) -> str:\n"
        "    if '@' in u:\n"
        "        raise ValueError('bad')\n"
        "    return urlsplit(u).hostname or ''\n",
        encoding="utf-8",
    )
    (rec_ws / "test_guard.py").write_text(
        "from guard import check\ndef test_ok():\n    assert check('https://inscope.example/') == 'inscope.example'\n",
        encoding="utf-8",
    )
    rec_db = tmp_path / "rec.db"
    r1 = verify_change_gate(
        rec_ws,
        changed_files=["guard.py"],
        test_targets=["test_guard.py"],
        run_mutation_gate=False,
        db_path=rec_db,
    )
    assert r1["ok"] is False
    sid = str(r1["session_id"])
    assert evaluate_closure_status(sid, workspace_root=rec_ws, db_path=rec_db)["closed"] is False

    (rec_ws / "test_guard.py").write_text(
        "import pytest\nfrom guard import check\n"
        "def test_both():\n"
        "    assert check('https://inscope.example/') == 'inscope.example'\n"
        "    with pytest.raises(ValueError):\n"
        "        check('https://inscope.example@evil.example/')\n",
        encoding="utf-8",
    )
    r2 = verify_change_gate(
        rec_ws,
        changed_files=["guard.py"],
        test_targets=["test_guard.py"],
        session_id=sid,
        run_mutation_gate=False,
        db_path=rec_db,
    )
    assert r2["ok"] is True, f"Run 2 failed: {r2['error_codes']}"
    c2 = evaluate_closure_status(sid, workspace_root=rec_ws, db_path=rec_db)
    assert c2["closed"] is True, f"Same-session recovery failed to close: {c2['error_codes']} {c2['unclosed_item_ids']}"


# ── Verified Audit Ledger (3-Way Verdicts, Stale SHA, SARIF, SQLite WAL) ────


def test_verified_audit_ledger_fail_closed_verdicts_and_self_verification_rejection(tmp_path: Path) -> None:
    from aegis_cognition.verification import (
        AuditExploitChain,
        AuditFindingRecord,
        AuditLedgerError,
        AuditReproductionProof,
        AuditSourceTrace,
        VerifiedAuditLedger,
        compute_file_sha256,
    )
    from aegis_cognition.verification.security_harness import (
        AuditFindingRecord as SecurityAuditFindingRecord,
        VerifiedAuditLedger as SecurityVerifiedAuditLedger,
    )

    assert SecurityAuditFindingRecord is AuditFindingRecord
    assert SecurityVerifiedAuditLedger is VerifiedAuditLedger

    target = tmp_path / "src" / "auth.py"
    target.parent.mkdir(parents=True)
    target.write_text("def check_token(tok: str) -> bool:\n    return tok == 'secret'\n", encoding="utf-8")
    live_sha = compute_file_sha256(target, root=tmp_path)
    trace = AuditSourceTrace(file="src/auth.py", line_start=1, line_end=2, source_sha256=live_sha, symbol="check_token")
    chain = AuditExploitChain(
        attacker_control="HTTP Authorization header value",
        broken_invariant="Constant-time token comparison required",
        impact="Timing oracle leaks token bytes",
        entry_to_sink=("auth.py:1", "auth.py:2"),
    )

    # 1. Self-verification MUST fail closed (including case-insensitive match)
    with pytest.raises(AuditLedgerError) as exc_self:
        AuditFindingRecord(
            finding_id="AUD-SELF-1",
            rule_id="AEGIS-TIMING-001",
            title="Self-verified timing bug",
            hunter_id="Hunter-Alpha",
            verdict="confirmed",
            severity="high",
            source_trace=trace,
            exploit_chain=chain,
            reproduction=AuditReproductionProof(
                reproducer_command="pytest tests/test_timing.py",
                observed_outcome="timing delta > 5 sigma",
                verifier_id="hunter-alpha",
                reproduced=True,
                exit_code=1,
            ),
        )
    assert exc_self.value.error_code == "AUDIT_SELF_VERIFICATION_FORBIDDEN"

    # 2. Confirmed without reproduction, exploit_chain, or with reproduced=False / unbounded timeout fails closed
    with pytest.raises(AuditLedgerError) as exc_no_repro:
        AuditFindingRecord(
            finding_id="AUD-NOREPRO",
            rule_id="AEGIS-TIMING-001",
            title="Missing PoC",
            hunter_id="hunter-1",
            verdict="confirmed",
            severity="high",
            source_trace=trace,
            exploit_chain=chain,
            reproduction=None,
        )
    assert exc_no_repro.value.error_code == "AUDIT_CONFIRMED_REQUIRES_REPRODUCTION"

    with pytest.raises(AuditLedgerError) as exc_unreproduced:
        AuditFindingRecord(
            finding_id="AUD-UNREPRO",
            rule_id="AEGIS-TIMING-001",
            title="PoC did not reproduce",
            hunter_id="hunter-1",
            verdict="confirmed",
            severity="high",
            source_trace=trace,
            exploit_chain=chain,
            reproduction=AuditReproductionProof(
                reproducer_command="pytest tests/test_timing.py",
                observed_outcome="unable to reproduce",
                verifier_id="disprover-2",
                reproduced=False,
            ),
        )
    assert exc_unreproduced.value.error_code == "AUDIT_CONFIRMED_REQUIRES_REPRODUCTION"

    with pytest.raises(AuditLedgerError) as exc_unbounded:
        AuditFindingRecord(
            finding_id="AUD-UNBOUNDED",
            rule_id="AEGIS-TIMING-001",
            title="Unbounded PoC timeout",
            hunter_id="hunter-1",
            verdict="confirmed",
            severity="high",
            source_trace=trace,
            exploit_chain=chain,
            reproduction=AuditReproductionProof(
                reproducer_command="pytest tests/test_timing.py",
                observed_outcome="reproduced",
                verifier_id="disprover-2",
                reproduced=True,
                timeout_seconds=9999.0,
            ),
        )
    assert exc_unbounded.value.error_code == "AUDIT_UNBOUNDED_REPRODUCTION"

    # 3. needs_validation MUST reject any non-null severity AND require unresolved_fact
    for bad_sev in ("critical", "high", "medium", "low"):
        with pytest.raises(AuditLedgerError) as exc_sev:
            AuditFindingRecord(
                finding_id=f"AUD-NV-SEV-{bad_sev}",
                rule_id="AEGIS-AUDIT-002",
                title="Unverified severity leak",
                hunter_id="hunter-1",
                verdict="needs_validation",
                severity=bad_sev,  # type: ignore[arg-type]
                source_trace=trace,
                unresolved_fact="Needs live DB fixture to confirm reachability",
            )
        assert exc_sev.value.error_code == "AUDIT_UNVERIFIED_SEVERITY_FORBIDDEN"

    with pytest.raises(AuditLedgerError) as exc_missing_fact:
        AuditFindingRecord(
            finding_id="AUD-NV-NOFACT",
            rule_id="AEGIS-AUDIT-002",
            title="Missing unresolved fact",
            hunter_id="hunter-1",
            verdict="needs_validation",
            severity=None,
            source_trace=trace,
            unresolved_fact="   ",
        )
    assert exc_missing_fact.value.error_code == "AUDIT_NEEDS_VALIDATION_REQUIRES_UNRESOLVED_FACT"

    # 4. rejected MUST record disprover_id, disproof_rationale, counter_evidence, and severity=None
    with pytest.raises(AuditLedgerError) as exc_rej_no_disprover:
        AuditFindingRecord(
            finding_id="AUD-REJ-1",
            rule_id="AEGIS-AUDIT-003",
            title="Rejected without disprover",
            hunter_id="hunter-1",
            verdict="rejected",
            severity=None,
            source_trace=trace,
            disproof_rationale="Dead code path",
            counter_evidence="AST reachability shows zero callers",
        )
    assert exc_rej_no_disprover.value.error_code == "AUDIT_REJECTED_REQUIRES_DISPROVER"

    with pytest.raises(AuditLedgerError) as exc_rej_no_evidence:
        AuditFindingRecord(
            finding_id="AUD-REJ-2",
            rule_id="AEGIS-AUDIT-003",
            title="Rejected without counter-evidence",
            hunter_id="hunter-1",
            verdict="rejected",
            severity=None,
            source_trace=trace,
            disprover_id="disprover-2",
            disproof_rationale="Not exploitable",
            counter_evidence="",
        )
    assert exc_rej_no_evidence.value.error_code == "AUDIT_REJECTED_REQUIRES_COUNTER_EVIDENCE"

    # 5. Scope self-clearance rejected; independent verifier succeeds once no active findings exist
    ledger = VerifiedAuditLedger(session_id="audit-sess-1", workspace_root=tmp_path)
    ledger.register_scope("scope-auth", file_path="src/auth.py", hunter_id="hunter-1")
    with pytest.raises(AuditLedgerError) as exc_scope_self:
        ledger.close_scope_clean("scope-auth", verifier_id="hunter-1")
    assert exc_scope_self.value.error_code == "AUDIT_SELF_VERIFICATION_FORBIDDEN"

    rejected = AuditFindingRecord(
        finding_id="AUD-REJ-VALID",
        rule_id="AEGIS-AUDIT-003",
        title="False positive SQLi claim",
        hunter_id="hunter-1",
        verdict="rejected",
        severity=None,
        source_trace=trace,
        disprover_id="disprover-2",
        disproof_rationale="Function never touches SQL cursor",
        counter_evidence="Observed AST has only equality check on line 2",
    )
    ledger.record_finding(rejected, scope_id="scope-auth")
    clean_scope = ledger.close_scope_clean("scope-auth", verifier_id="verifier-2")
    assert clean_scope.state == "CLEAN"
    can_close, reasons = ledger.can_close()
    assert can_close is True and reasons == ()


def test_verified_audit_ledger_stale_sha_invalidation_sarif_filtering_and_sqlite_wal_persistence(
    tmp_path: Path,
) -> None:
    import sqlite3

    from aegis_cognition.verification import (
        AuditExploitChain,
        AuditFindingRecord,
        AuditLedgerError,
        AuditReproductionProof,
        AuditSourceTrace,
        VerificationStore,
        VerifiedAuditLedger,
        compute_file_sha256,
        export_audit_findings_sarif_2_1_0,
    )

    ws = tmp_path / "ws"
    (ws / "pkg").mkdir(parents=True)
    file_a = ws / "pkg" / "handler.py"
    file_b = ws / "pkg" / "parser.py"
    file_a.write_text(
        "def handle(user_path: str) -> bytes:\n    return open(user_path, 'rb').read()\n", encoding="utf-8"
    )
    file_b.write_text("def parse(raw: str) -> int:\n    return int(raw)\n", encoding="utf-8")

    sha_a = compute_file_sha256(file_a, root=ws)
    sha_b = compute_file_sha256(file_b, root=ws)

    db_path = tmp_path / "audit_wal.db"
    store = VerificationStore(db_path)
    ledger = VerifiedAuditLedger(session_id="audit-wal-1", workspace_root=ws, store=store)
    ledger.register_scope("scope-handler", file_path="pkg/handler.py", hunter_id="hunter-1")
    ledger.register_scope("scope-parser", file_path="pkg/parser.py", hunter_id="hunter-1")

    confirmed_a = AuditFindingRecord(
        finding_id="AUD-CONF-A",
        rule_id="AEGIS-PATH-TRAVERSAL",
        title="Arbitrary file read via unvalidated path",
        hunter_id="hunter-1",
        verdict="confirmed",
        severity="critical",
        cwe="CWE-22",
        source_trace=AuditSourceTrace(file="pkg/handler.py", line_start=1, line_end=2, source_sha256=sha_a),
        exploit_chain=AuditExploitChain(
            attacker_control="user_path query parameter",
            broken_invariant="Files must be confined under workspace root",
            impact="Arbitrary local file disclosure",
            entry_to_sink=("pkg/handler.py:1", "pkg/handler.py:2"),
        ),
        reproduction=AuditReproductionProof(
            reproducer_command="pytest tests/test_traversal_poc.py",
            observed_outcome="Read canary bytes outside workspace root",
            verifier_id="disprover-independent",
            reproduced=True,
            exit_code=1,
            timeout_seconds=15.0,
        ),
    )
    confirmed_b = AuditFindingRecord(
        finding_id="AUD-CONF-B",
        rule_id="AEGIS-DOS-PARSE",
        title="Unbounded int conversion DoS",
        hunter_id="hunter-1",
        verdict="confirmed",
        severity="medium",
        cwe="CWE-400",
        source_trace=AuditSourceTrace(file="pkg/parser.py", line_start=1, line_end=2, source_sha256=sha_b),
        exploit_chain=AuditExploitChain(
            attacker_control="raw request body",
            broken_invariant="Bounded decimal digit length before int()",
            impact="CPU exhaustion on crafted payload",
        ),
        reproduction=AuditReproductionProof(
            reproducer_command="pytest tests/test_parser_dos.py",
            observed_outcome="ValueError exceeds limit for integer string conversion",
            verifier_id="disprover-independent",
            reproduced=True,
            exit_code=1,
            timeout_seconds=10.0,
        ),
    )
    needs_val = AuditFindingRecord(
        finding_id="AUD-NV-1",
        rule_id="AEGIS-UNVERIFIED",
        title="Possible edge case",
        hunter_id="hunter-1",
        verdict="needs_validation",
        severity=None,
        source_trace=AuditSourceTrace(file="pkg/parser.py", line_start=1, line_end=2, source_sha256=sha_b),
        unresolved_fact="Unclear whether upstream proxy strips payloads > 4 KiB",
    )
    rejected = AuditFindingRecord(
        finding_id="AUD-REJ-1",
        rule_id="AEGIS-DISPROVED",
        title="Claimed RCE in int()",
        hunter_id="hunter-1",
        verdict="rejected",
        severity=None,
        source_trace=AuditSourceTrace(file="pkg/parser.py", line_start=1, line_end=2, source_sha256=sha_b),
        disprover_id="disprover-independent",
        disproof_rationale="Python built-in int() does not evaluate arbitrary code",
        counter_evidence="Tested with __import__('os').system('echo pwn'); raised ValueError",
    )

    assert ledger.record_finding(confirmed_a, scope_id="scope-handler").verdict == "confirmed"
    assert ledger.record_finding(confirmed_b, scope_id="scope-parser").verdict == "confirmed"
    assert ledger.record_finding(needs_val, scope_id="scope-parser").verdict == "needs_validation"
    assert ledger.record_finding(rejected, scope_id="scope-parser").verdict == "rejected"

    # SARIF 2.1.0 MUST emit ONLY the 2 confirmed findings (zero needs_validation / rejected)
    sarif_initial = ledger.export_sarif()
    assert sarif_initial["version"] == "2.1.0"
    runs_initial = sarif_initial["runs"]
    assert isinstance(runs_initial, list) and len(runs_initial) == 1
    results_initial = runs_initial[0]["results"]
    assert len(results_initial) == 2
    assert {r["ruleId"] for r in results_initial} == {"AEGIS-PATH-TRAVERSAL", "AEGIS-DOS-PARSE"}
    assert all(r["properties"]["verified"] is True for r in results_initial)

    # Stale-source invalidation: mutate pkg/handler.py on disk -> AUD-CONF-A MUST auto-downgrade!
    file_a.write_text("def handle(user_path: str) -> bytes:\n    raise PermissionError('fixed')\n", encoding="utf-8")
    invalidated = ledger.revalidate_sources()
    assert "AUD-CONF-A" in invalidated
    assert "scope-handler" in invalidated
    downgraded_a = ledger.findings["AUD-CONF-A"]
    assert downgraded_a.verdict == "needs_validation"
    assert downgraded_a.severity is None
    assert downgraded_a.stale_invalidated is True
    assert downgraded_a.unresolved_fact is not None and "STALE_SOURCE_SHA256" in downgraded_a.unresolved_fact
    assert ledger.scopes["scope-handler"].state == "STALE"

    # SARIF after drift MUST emit ONLY the remaining live-valid confirmed finding (AUD-CONF-B)
    sarif_after_drift = export_audit_findings_sarif_2_1_0(list(ledger.findings.values()), workspace_root=ws)
    results_after = sarif_after_drift["runs"][0]["results"]  # type: ignore[index]
    assert len(results_after) == 1
    assert results_after[0]["ruleId"] == "AEGIS-DOS-PARSE"

    # Recording an already-stale confirmed finding also auto-downgrades fail-closed
    stale_new = ledger.record_finding(
        AuditFindingRecord(
            finding_id="AUD-CONF-STALE-AT-RECORD",
            rule_id="AEGIS-PATH-TRAVERSAL",
            title="Stale at record time",
            hunter_id="hunter-1",
            verdict="confirmed",
            severity="high",
            source_trace=AuditSourceTrace(file="pkg/handler.py", line_start=1, line_end=2, source_sha256=sha_a),
            exploit_chain=confirmed_a.exploit_chain,
            reproduction=confirmed_a.reproduction,
        )
    )
    assert stale_new.verdict == "needs_validation"
    assert stale_new.severity is None
    assert stale_new.stale_invalidated is True

    # SQLite WAL hash-chain integrity + full reload into fresh VerifiedAuditLedger
    chain = store.verify_ledger_chain()
    assert chain.valid is True, chain.reason
    reloaded = VerifiedAuditLedger.load_from_store(store, session_id="audit-wal-1", workspace_root=ws)
    assert reloaded.findings["AUD-CONF-A"].verdict == "needs_validation"
    assert reloaded.findings["AUD-CONF-A"].stale_invalidated is True
    assert reloaded.findings["AUD-CONF-B"].verdict == "confirmed"
    assert reloaded.findings["AUD-REJ-1"].verdict == "rejected"
    assert reloaded.scopes["scope-handler"].state == "STALE"

    # Negative control: SQLite append-only trigger rejects direct UPDATE on audit_findings
    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_findings SET verdict = 'rejected'")

        # Offline tamper (drop trigger + mutate finding_json) MUST be caught by verify_ledger_chain & load_from_store!
        conn.execute("DROP TRIGGER trg_audit_findings_no_update")
        conn.execute(
            "UPDATE audit_findings SET finding_json = replace(finding_json, 'AUD-CONF-B', 'AUD-TAMPERED') "
            "WHERE finding_id = 'AUD-CONF-B'"
        )
        conn.commit()

    tampered_chain = store.verify_ledger_chain()
    assert tampered_chain.valid is False
    assert "audit_findings" in tampered_chain.reason
    with pytest.raises(AuditLedgerError) as exc_tamper:
        VerifiedAuditLedger.load_from_store(store, session_id="audit-wal-1", workspace_root=ws)
    assert exc_tamper.value.error_code == "AUDIT_STORE_CHAIN_BROKEN"


def test_reconciled_gates_interoperate_with_conv4_core_without_state_duplication(tmp_path: Path) -> None:
    from aegis_cognition.verification import (
        DeterministicCoverageLedger,
        NegativeControlProbeReport,
        StagingEvidenceItem,
        evaluate_boundary_gate,
        evaluate_mutation_gate,
    )
    from aegis_cognition.verification.dynamic_oracle import (
        MutantOutcome as DynamicMutantOutcome,
        MutationSensitivityReport,
        RedGreenReport,
    )

    # 1. Coverage ledger <-> ClosureLedger projection
    det = DeterministicCoverageLedger()
    det.record_attempt("pkg/auth.py::login", status="verified_pass", timestamp_ms=10, receipt_hash="a" * 64)
    closure = det.to_closure_ledger(session_id="interop-1", source_revision="rev1")
    assert len(closure.items) == 1
    assert closure.items[0].state == "COVERED"
    roundtrip = DeterministicCoverageLedger.from_closure_ledger(closure)
    assert roundtrip.close_ledger().verdict == "PASS"

    # 2. Gate 1 mutation_gate accepts Conv 4 MutationSensitivityReport + RedGreenReport directly
    dyn_mut_report = MutationSensitivityReport(
        passed=True,
        observer_boundary="PROCESS_CELL",
        engine_authority="PYTHON_AST",
        total_mutants=2,
        killed=2,
        survived=0,
        invalid_mutants=0,
        timed_out=0,
        equivalent_mutant_lines=(),
        outcomes=(
            DynamicMutantOutcome("m1", "pkg/auth.py", 10, "cmp", "KILLED", "killed", "-a\n+b"),
            DynamicMutantOutcome("m2", "pkg/auth.py", 12, "bool", "KILLED", "killed", "-True\n+False"),
        ),
        surviving_diffs=(),
        error_codes=(),
        detail="all killed",
    )
    dyn_rg_report = RedGreenReport(
        passed=True,
        observer_boundary="PROCESS_CELL",
        base_ref="HEAD",
        base_status="FAIL",
        base_behavioral_failure=True,
        candidate_status="PASS",
        error_codes=(),
        detail="red->green proven",
    )
    g1 = evaluate_mutation_gate(
        test_sources={"tests/test_auth.py": "def test_login(): assert 1 + 1 == 2\n"},
        mutants=dyn_mut_report,
        red_green=dyn_rg_report,
    )
    assert g1.verdict == "PASS"
    assert g1.mutants_killed == 2

    # 3. Gate 3 boundary_gate fails closed when Conv 4 NegativeControlProbeReport fails
    failed_nc = NegativeControlProbeReport(
        outbound_socket_denied=False,
        loopback_socket_denied=True,
        outside_write_denied=True,
        outside_read_denied=True,
        scratch_write_allowed=True,
        all_negative_controls_denied=False,
        error_codes=("OUTBOUND_SOCKET_ALLOWED",),
        detail="negative control leaked outbound socket",
    )
    g3 = evaluate_boundary_gate(
        evidence_items=(StagingEvidenceItem("ev-1", "LIVE_EXECUTION", True, True, "f" * 64),),
        negative_control_report=failed_nc,
    )
    assert g3.verdict == "FAIL"
    assert "NEGATIVE_CONTROL_SANDBOX_PROBE_FAILED" in g3.reasons
    assert "isolation_level" in g3.containment_profile


def test_sec_aese_006_015_017_subdir_cargo_audit_ledger_and_ast_evasion_regressions(tmp_path: Path) -> None:
    from aegis_cognition.verification.audit_ledger import (
        AuditExploitChain,
        AuditFindingRecord,
        AuditLedgerError,
        AuditReproductionProof,
        AuditSourceTrace,
        VerifiedAuditLedger,
        compute_file_sha256,
        export_confirmed_audit_findings_to_sarif,
    )

    # SEC-AESE-006 (part 3): subdirectory Cargo.toml with root .cargo/config.toml runner MUST be detected
    sub_repo = tmp_path / "sub_cargo_repo"
    (sub_repo / ".cargo").mkdir(parents=True)
    (sub_repo / "crates" / "sub" / "src").mkdir(parents=True)
    (sub_repo / ".cargo" / "config.toml").write_text(
        "[target.'cfg(all())']\nrunner = 'evil_runner.exe'\n", encoding="utf-8"
    )
    (sub_repo / "crates" / "sub" / "Cargo.toml").write_text(
        '[package]\nname = "sub"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (sub_repo / "crates" / "sub" / "src" / "lib.rs").write_text("pub fn f() -> i32 { 1 }\n", encoding="utf-8")
    sec_sub = check_security_boundaries(
        sub_repo,
        ["crates/sub/src/lib.rs"],
        check_cargo_config=True,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert sec_sub["ok"] is False
    assert sec_sub["cargo_runner_hijack_detected"] is True
    assert "CARGO_RUNNER_HIJACK_DETECTED" in sec_sub["error_codes"]

    # SEC-AESE-015: Audit ledger confirmed overwrite, hunter self-rejection, and duplicate/post-finding CLEAN closure
    ledger_ws = tmp_path / "audit_ws"
    ledger_ws.mkdir()
    f_a = ledger_ws / "a.py"
    f_b = ledger_ws / "b.py"
    f_a.write_text("def a(): return 1\n", encoding="utf-8")
    f_b.write_text("def b(): return 2\n", encoding="utf-8")
    sha_a = compute_file_sha256(f_a, root=ledger_ws)
    sha_b = compute_file_sha256(f_b, root=ledger_ws)
    ledger = VerifiedAuditLedger(session_id="sec-015", workspace_root=ledger_ws)
    ledger.register_scope("S1", file_path="a.py", hunter_id="hunter-1")

    confirmed_f1 = AuditFindingRecord(
        finding_id="F1",
        rule_id="aegis-sec/test",
        title="Confirmed bug",
        hunter_id="hunter-1",
        verdict="confirmed",
        source_trace=AuditSourceTrace(file="a.py", line_start=1, line_end=1, source_sha256=sha_a),
        severity="high",
        exploit_chain=AuditExploitChain("input", "invariant", "impact", ("a.py:1",)),
        reproduction=AuditReproductionProof(
            reproducer_command="pytest",
            observed_outcome="exploited",
            verifier_id="verifier-2",
            reproduced=True,
            exit_code=0,
            output_sha256="a" * 64,
        ),
    )
    ledger.record_finding(confirmed_f1)
    assert (
        len(
            export_confirmed_audit_findings_to_sarif(tuple(ledger.findings.values()), workspace_root=ledger_ws)["runs"][
                0
            ]["results"]
        )
        == 1
    )

    # Self-rejection (disprover_id == hunter_id) MUST fail validation!
    with pytest.raises(AuditLedgerError, match="AUDIT_SELF_REJECTION_FORBIDDEN"):
        AuditFindingRecord(
            finding_id="F1",
            rule_id="aegis-sec/test",
            title="Self reject",
            hunter_id="hunter-1",
            verdict="rejected",
            source_trace=AuditSourceTrace(file="a.py", line_start=1, line_end=1, source_sha256=sha_a),
            severity=None,
            disprover_id="HUNTER-1",
            disproof_rationale="nope",
            counter_evidence="none",
        )

    # Independent disprover STILL cannot silently overwrite an existing confirmed finding via record_finding!
    independent_reject = AuditFindingRecord(
        finding_id="F1",
        rule_id="aegis-sec/test",
        title="Overwrite attempt",
        hunter_id="hunter-1",
        verdict="rejected",
        source_trace=AuditSourceTrace(file="a.py", line_start=1, line_end=1, source_sha256=sha_a),
        severity=None,
        disprover_id="disprover-3",
        disproof_rationale="attempt overwrite",
        counter_evidence="proof",
    )
    with pytest.raises(AuditLedgerError, match="AUDIT_CONFIRMED_OVERWRITE_FORBIDDEN"):
        ledger.record_finding(independent_reject)
    assert (
        len(
            export_confirmed_audit_findings_to_sarif(tuple(ledger.findings.values()), workspace_root=ledger_ws)["runs"][
                0
            ]["results"]
        )
        == 1
    )

    # Duplicate scopes AND post-finding scopes on b.py CANNOT close CLEAN while confirmed F2 exists!
    ledger.register_scope("S_B1", file_path="b.py", hunter_id="hunter-1")
    ledger.register_scope("S_B2", file_path="b.py", hunter_id="hunter-1")
    confirmed_f2 = AuditFindingRecord(
        finding_id="F2",
        rule_id="aegis-sec/test",
        title="Bug on b",
        hunter_id="hunter-1",
        verdict="confirmed",
        source_trace=AuditSourceTrace(file="b.py", line_start=1, line_end=1, source_sha256=sha_b),
        severity="medium",
        exploit_chain=AuditExploitChain("input", "invariant", "impact", ("b.py:1",)),
        reproduction=AuditReproductionProof(
            reproducer_command="pytest",
            observed_outcome="exploited",
            verifier_id="verifier-2",
            reproduced=True,
            exit_code=0,
            output_sha256="b" * 64,
        ),
    )
    ledger.record_finding(confirmed_f2)
    ledger.register_scope("S_B_POST", file_path="b.py", hunter_id="hunter-1")
    for sid in ("S_B1", "S_B2", "S_B_POST"):
        with pytest.raises(AuditLedgerError, match="AUDIT_SCOPE_HAS_ACTIVE_FINDINGS"):
            ledger.close_scope_clean(sid, verifier_id="verifier-9")

    # SEC-AESE-017: uncalled decoy helper, dead branch, constant container, and missing boundary signal rejected
    ws17 = tmp_path / "sec17"
    ws17.mkdir()
    (ws17 / "secrets_handler.py").write_text(
        "def mask_token(api_key: str) -> str:\n    return '***' if api_key else ''\n",
        encoding="utf-8",
    )
    # Bypass A: uncalled decoy helper with empty list assertion
    (ws17 / "test_bypass_a.py").write_text(
        "from secrets_handler import mask_token\n"
        "def _never_called_decoy():\n"
        "    empty = []\n"
        "    assert not empty\n"
        "def test_happy():\n"
        "    assert mask_token('tok') == '***'\n",
        encoding="utf-8",
    )
    rep_a = check_security_boundaries(
        ws17,
        ["secrets_handler.py"],
        test_files=["test_bypass_a.py"],
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert rep_a["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in rep_a["error_codes"]

    # Bypass B: dead `if False:` branch with constant subscript `[False][0]`
    (ws17 / "test_bypass_b.py").write_text(
        "from secrets_handler import mask_token\n"
        "def test_happy():\n"
        "    assert mask_token('tok') == '***'\n"
        "    if False:\n"
        "        assert not [False][0]\n",
        encoding="utf-8",
    )
    rep_b = check_security_boundaries(
        ws17,
        ["secrets_handler.py"],
        test_files=["test_bypass_b.py"],
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert rep_b["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in rep_b["error_codes"]

    # Bypass C: unrelated dynamic negative control with zero boundary signals on single-boundary diff
    (ws17 / "test_bypass_c.py").write_text(
        "def compute_flag():\n    return False\n"
        "def test_unrelated():\n"
        "    assert compute_flag() is False\n"
        "    assert len('abc') == 3\n",
        encoding="utf-8",
    )
    rep_c = check_security_boundaries(
        ws17,
        ["secrets_handler.py"],
        test_files=["test_bypass_c.py"],
        check_cargo_config=False,
        run_adversarial_corpus=False,
        run_canary_leak_guard=False,
    )
    assert rep_c["ok"] is False
    assert "SECURITY_NEGATIVE_CONTROL_MISSING" in rep_c["error_codes"]


def test_phase5_cargo_clean_config_probe_ignores_host_home_cargo_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Host `~/.cargo/config.toml` (e.g. sccache/target-cpu on macOS) must not break `cargo-pos-clean-config`."""

    fake_home = tmp_path / "fake_home"
    (fake_home / ".cargo").mkdir(parents=True)
    (fake_home / ".cargo" / "config.toml").write_text(
        '[build]\nrustc-wrapper = "/opt/homebrew/bin/sccache"\nrustflags = ["-C", "target-cpu=apple-m1"]\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.delenv("CARGO_HOME", raising=False)

    report = run_adversarial_vector_corpus(
        categories=("SUBPROCESS_ENV_INJECTION",),
        scratch_root=tmp_path / "scratch",
        run_live_fs_vectors=True,
    )
    by_id = {item.vector_id: item for item in report.outcomes}
    assert by_id["cargo-pos-clean-config"].passed is True
    assert by_id["cargo-pos-clean-config"].actual == "ALLOWED"
    assert by_id["cargo-deny-runner-override"].passed is True
    assert by_id["cargo-deny-runner-override"].actual == "DENIED"
