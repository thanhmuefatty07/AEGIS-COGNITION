"""Tests for P3 adversarial security audit, TOCTOU-safe scan_read, 48-pattern secrets & sandbox hardening."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from aegis_cognition.agent_efficiency import (
    SECRET_PATTERNS,
    DisposableWorktree,
    EvidencePreservingReducer,
    detect_secrets,
)
from aegis_cognition.mcp_server import AegisMcpServer
from aegis_cognition.team_protocol import (
    AgentCoordinationError,
    AuditCoverageLedger,
    ChallengeFinding,
)
from core.python.aegis.code_intelligence import CodeIntelligenceError, scan_read_beneath
from scripts.scan_identifier_hygiene import (
    hash_shingle,
    load_hashed_denylist,
    scan_text,
)


def test_scan_read_beneath_reads_regular_and_blocks_escapes_and_oversize(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "ok.py").write_bytes(b"print('ok')\n")
    outside = tmp_path / "secret.env"
    outside.write_bytes(b"SECRET=outside")

    assert scan_read_beneath(root, "src/ok.py") == b"print('ok')\n"

    with pytest.raises(CodeIntelligenceError):
        scan_read_beneath(root, "../secret.env")

    with pytest.raises(CodeIntelligenceError):
        scan_read_beneath(root, str(outside))

    with pytest.raises(CodeIntelligenceError):
        scan_read_beneath(root, "src/ok.py", max_bytes=4)

    if sys.platform != "win32":
        link = root / "src" / "escape.env"
        link.symlink_to(outside)
        with pytest.raises(CodeIntelligenceError):
            scan_read_beneath(root, "src/escape.env")
    else:
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "leak.txt").write_bytes(b"LEAK")
        junc = root / "junc_dir"
        proc = subprocess.run(
            ["cmd", "/C", "mklink", "/J", str(junc), str(outside_dir)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            with pytest.raises(CodeIntelligenceError):
                scan_read_beneath(root, "junc_dir/leak.txt")


def test_cloudflare_3_verdict_findings_coverage_ledger_and_mcp_audit(tmp_path: Path) -> None:
    # needs_validation forbids FATAL_COUNTEREXAMPLE severity
    with pytest.raises(AgentCoordinationError, match="needs_validation"):
        ChallengeFinding(
            severity="FATAL_COUNTEREXAMPLE",
            description="Unverified suspected bug",
            reproducible_check="pytest",
            verdict="needs_validation",
        ).validate()

    # confirmed requires non-empty trace (entrypoint -> propagation -> sink)
    with pytest.raises(AgentCoordinationError, match="trace"):
        ChallengeFinding(
            severity="MINOR_RISK",
            description="Missing trace",
            verdict="confirmed",
            trace=(),
        ).validate()

    valid_confirmed = ChallengeFinding(
        severity="FATAL_COUNTEREXAMPLE",
        description="Unsanitized SQL interpolation",
        reproducible_check="pytest tests/test_sql.py",
        verdict="confirmed",
        fingerprint="sqli-001",
        trace=("handler.py:12", "query_builder.py:45", "cursor.execute:88"),
        conditions=("attacker controls query param",),
    )
    valid_confirmed.validate()

    # Coverage ledger enforces CLOSE_CLEAN vs MARKED and finder != verifier
    ledger = AuditCoverageLedger()
    ledger.record_scope("auth_module", finder_agent_id="agent-finder-1")
    ledger.record_scope("graph_module", finder_agent_id="agent-finder-1")

    with pytest.raises(AgentCoordinationError, match="independent"):
        ledger.close_clean("graph_module", verifier_agent_id="agent-finder-1")

    ledger.close_clean("graph_module", verifier_agent_id="agent-verifier-2")
    assert ledger.can_close() is False  # auth_module still OPEN

    ledger.mark_finding("auth_module", verifier_agent_id="agent-verifier-2", finding=valid_confirmed)
    assert ledger.can_close() is False
    with pytest.raises(AgentCoordinationError, match="MARKED"):
        ledger.close_clean("auth_module", verifier_agent_id="agent-verifier-2")

    # MCP aegis_audit_evaluate accepts structured findings and vetoes on confirmed FATAL_COUNTEREXAMPLE
    hub = AegisMcpServer(workspace_root=tmp_path)
    resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": "Reject SQL injection",
                    "total_auditors": 3,
                    "votes": [
                        {
                            "auditor_id": "aud-1",
                            "approved": False,
                            "findings": [
                                {
                                    "severity": "FATAL_COUNTEREXAMPLE",
                                    "description": "SQL injection confirmed",
                                    "reproducible_check": "pytest -k sqli",
                                    "verdict": "confirmed",
                                    "fingerprint": "sqli-001",
                                    "trace": ["entry", "prop", "sink"],
                                }
                            ],
                        }
                    ],
                },
            },
        }
    )
    assert resp is not None
    structured = resp["result"]["structuredContent"]
    assert structured["status"] == "VETOED_COUNTEREXAMPLE"
    assert structured["admitted"] is False


def test_48_pattern_secret_detector_and_macos_seatbelt_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(SECRET_PATTERNS) == 48

    # Construct synthetic test fixtures dynamically so no raw credential literal exists in source
    samples = "\n".join(
        [
            "ok line",
            "AKIA" + "0123456789ABCDEF",
            "ghp_" + "a" * 36,
            "sk-proj-" + "b" * 24,
            "postgres://" + "admin:s3cr3tpass@db.local:5432/app",
            "-----BEGIN " + "PRIVATE KEY-----",
            "Authorization: Bearer tok_test_12345",
        ]
    )
    hits = detect_secrets(samples)
    rule_ids = {h.rule_id for h in hits}
    assert "aws_access_key_id" in rule_ids
    assert "github_pat_classic" in rule_ids
    assert "openai_project_key" in rule_ids
    assert "database_url_credentials" in rule_ids
    assert "pem_private_key_block" in rule_ids
    assert "authorization_bearer_header" in rule_ids
    # SecretDetectionHit must never echo raw secret values
    assert all(set(h.__slots__) == {"rule_id", "line"} for h in hits)

    reducer = EvidencePreservingReducer(minimum_bytes=16)
    red = reducer.reduce(samples + "\n" * 20, command="pytest", exit_code=1)
    assert red.used_reduction is False
    assert red.reason == "likely_secret_content"

    # macOS Seatbelt /tmp guard fails closed
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(sys, "platform", "darwin")
    wt = DisposableWorktree(repo)
    fake_tmp_path = Path("/private/tmp/aegis-worktree-bad")
    monkeypatch.setattr(wt, "_owned_scratch_root", lambda create=True: Path("/private/tmp"))
    monkeypatch.setattr("tempfile.mkdtemp", lambda prefix, dir: str(fake_tmp_path))
    monkeypatch.setattr(wt, "_assert_owned_temporary", lambda _t, _s: None)
    monkeypatch.setattr(wt, "_remove_temporary_directory", lambda _t, _s: None)
    monkeypatch.setattr(wt, "_git_repository_root", lambda: None)
    with pytest.raises(ValueError, match="macOS Seatbelt"):
        wt.__enter__()


def test_hashed_shingle_identifier_hygiene_and_sandbox_profiles(tmp_path: Path) -> None:
    # Plaintext denylist must fail closed
    bad_list = tmp_path / "bad.sha256"
    bad_list.write_text("plaintext_forbidden_word\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        load_hashed_denylist(bad_list)

    # Valid hashed 1-word and 2-word shingles detect matches without echoing raw strings
    h1 = hash_shingle("codenamealpha")
    h2 = hash_shingle("internal project")
    good_list = tmp_path / "good.sha256"
    good_list.write_text(f"# comment\n{h1}\n{h2}\n", encoding="utf-8")
    denied = load_hashed_denylist(good_list)
    hits = scan_text("sample.py", "x = 1\n# CodenameAlpha reference\n# INTERNAL_PROJECT notes\n", denied)
    assert {(h.line, h.shingle_sha256, h.ngram_width) for h in hits} == {
        (2, h1, 1),
        (3, h2, 2),
    }

    # Verify deploy/sandbox profiles exist and enforce high-risk syscall/capability blocks
    repo_root = Path(__file__).resolve().parents[1]
    seccomp = json.loads((repo_root / "deploy" / "sandbox" / "aegis-seccomp.json").read_text(encoding="utf-8"))
    assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
    denied_syscalls = {
        name for rule in seccomp["syscalls"] if rule["action"] == "SCMP_ACT_ERRNO" for name in rule["names"]
    }
    assert {"ptrace", "mount", "unshare", "bpf", "keyctl", "io_uring_setup"}.issubset(denied_syscalls)
    # `clone` MUST NOT be unconditionally allowed; it must gate namespace-creation flags via SCMP_CMP_MASKED_EQ
    unconditional_allows = {
        name
        for rule in seccomp["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args")
        for name in rule["names"]
    }
    assert "clone" not in unconditional_allows
    clone_rules = [
        rule for rule in seccomp["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" and "clone" in rule["names"]
    ]
    assert len(clone_rules) == 1
    assert clone_rules[0]["args"][0]["op"] == "SCMP_CMP_MASKED_EQ"
    assert clone_rules[0]["args"][0]["value"] == 2114060288

    apparmor = (repo_root / "deploy" / "sandbox" / "aegis-apparmor.profile").read_text(encoding="utf-8")
    assert "deny capability sys_admin," in apparmor
    assert "deny /proc/*/mem rwklx," in apparmor

    verify_sh = (repo_root / "deploy" / "sandbox" / "verify-container-sandbox.sh").read_text(encoding="utf-8")
    assert "EPERM" in verify_sh and "ptrace" in verify_sh and "CLONE_NEWUSER" in verify_sh


def test_audit_fail_closed_verdicts_coverage_ledger_and_scan_read_edge_cases(tmp_path: Path) -> None:
    from aegis_cognition.subagents import AgentCoordinationError
    from core.python.aegis.code_intelligence import CodeIntelligenceError, scan_read_beneath

    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

    # Missing file, NTFS ADS, reserved device name, and drive-relative paths raise CodeIntelligenceError
    for bad_rel in ("missing.py", "ok.py:evil", "NUL", "C:ok.py"):
        with pytest.raises(CodeIntelligenceError):
            scan_read_beneath(root, bad_rel)

    # Rejected finding cannot carry FATAL_COUNTEREXAMPLE severity
    with pytest.raises(AgentCoordinationError, match="FATAL_COUNTEREXAMPLE"):
        ChallengeFinding(
            severity="FATAL_COUNTEREXAMPLE",
            description="dismissed false positive",
            reproducible_check="pytest",
            verdict="rejected",
        ).validate()

    hub = AegisMcpServer(workspace_root=root)

    # Invalid verdict / severity must fail closed (isError=True) rather than silently coercing
    bad_sev_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": "Spec",
                    "total_auditors": 1,
                    "votes": [
                        {
                            "auditor_id": "aud-1",
                            "approved": True,
                            "findings": [{"severity": "BOGUS", "description": "x"}],
                        }
                    ],
                },
            },
        }
    )
    assert bad_sev_resp is not None and bad_sev_resp["result"]["isError"] is True

    # Coverage ledger wired into aegis_audit_evaluate: finder == verifier fails closed
    self_verify_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": "Spec",
                    "author_agent_id": "agent-a",
                    "coverage_scopes": ["core/rust/src/security/scan_read.rs"],
                    "total_auditors": 1,
                    "votes": [{"auditor_id": "agent-a", "approved": True}],
                },
            },
        }
    )
    assert self_verify_resp is not None and self_verify_resp["result"]["isError"] is True

    # Register an obligation and host-verified receipt on hub.audit_ledger for strict promotion_mode=True
    receipt_digest = "ab" * 32
    hub.audit_ledger.register_obligation("verify scan_read scope", required_receipt_ids=["rcpt-scan-read"])
    hub.audit_ledger.record_verified_receipt("rcpt-scan-read", output_digest=receipt_digest)

    # Independent auditor marking a confirmed finding keeps scope MARKED -> COVERAGE_INCOMPLETE (admitted=False)
    marked_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": "Spec",
                    "author_agent_id": "agent-a",
                    "coverage_scopes": ["core/rust/src/security/scan_read.rs"],
                    "total_auditors": 2,
                    "votes": [
                        {
                            "auditor_id": "aud-b",
                            "approved": True,
                            "verified_receipt_ids": ["rcpt-scan-read"],
                            "verified_receipt_digests": {"rcpt-scan-read": receipt_digest},
                            "findings": [
                                {
                                    "severity": "MINOR_RISK",
                                    "description": "unclosed edge case",
                                    "verdict": "confirmed",
                                    "trace": ["entry -> check -> sink"],
                                }
                            ],
                        },
                        {
                            "auditor_id": "aud-c",
                            "approved": True,
                            "verified_receipt_ids": ["rcpt-scan-read"],
                            "verified_receipt_digests": {"rcpt-scan-read": receipt_digest},
                        },
                    ],
                },
            },
        }
    )
    assert marked_resp is not None and marked_resp["result"]["isError"] is False
    marked_sc = marked_resp["result"]["structuredContent"]
    assert marked_sc["status"] == "COVERAGE_INCOMPLETE"
    assert marked_sc["admitted"] is False
    assert marked_sc["coverage_ledger"]["marked_scopes"] == ["core/rust/src/security/scan_read.rs"]

    # Independent auditors approving cleanly close scope CLOSE_CLEAN -> QUORUM_ADMITTED
    clean_resp, _ = hub.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "aegis_audit_evaluate",
                "arguments": {
                    "spec_text": "Spec",
                    "author_agent_id": "agent-a",
                    "coverage_scopes": ["core/rust/src/security/scan_read.rs"],
                    "total_auditors": 2,
                    "votes": [
                        {
                            "auditor_id": "aud-b",
                            "approved": True,
                            "verified_receipt_ids": ["rcpt-scan-read"],
                            "verified_receipt_digests": {"rcpt-scan-read": receipt_digest},
                        },
                        {
                            "auditor_id": "aud-c",
                            "approved": True,
                            "verified_receipt_ids": ["rcpt-scan-read"],
                            "verified_receipt_digests": {"rcpt-scan-read": receipt_digest},
                        },
                    ],
                },
            },
        }
    )
    assert clean_resp is not None and clean_resp["result"]["isError"] is False
    clean_sc = clean_resp["result"]["structuredContent"]
    assert clean_sc["status"] == "QUORUM_ADMITTED"
    assert clean_sc["admitted"] is True
    assert clean_sc["coverage_ledger"]["can_close"] is True


def test_sec_l3ci_014_and_015_release_oidc_isolation_and_ci_wheel_lock() -> None:
    """SEC-L3CI-014 & SEC-L3CI-015: Isolate OIDC permissions in release.yml and lock PR wheel-parity & artifacts/* scope."""
    import yaml

    repo_root = Path(__file__).resolve().parents[1]

    # SEC-L3CI-014: release.yml least-privilege top-level permissions and isolated attest job
    release_wf = yaml.safe_load((repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    assert release_wf["permissions"] == {"contents": "read"}
    jobs = release_wf["jobs"]
    assert "build" in jobs and "attest" in jobs
    build_perms = jobs["build"].get("permissions", {})
    assert "id-token" not in build_perms and "attestations" not in build_perms
    for step in jobs["build"]["steps"]:
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            assert step.get("with", {}).get("persist-credentials") is False
        assert "--upgrade pip" not in str(step.get("run", ""))
    attest_perms = jobs["attest"].get("permissions", {})
    assert attest_perms.get("id-token") == "write"
    assert attest_perms.get("attestations") == "write"
    assert jobs["attest"].get("needs") == "build"
    for step in jobs["attest"]["steps"]:
        run_cmd = str(step.get("run", ""))
        assert "pytest" not in run_cmd and "cargo test" not in run_cmd and "pip install" not in run_cmd
    assert any(
        str(step.get("uses", "")).startswith("actions/attest-build-provenance@") for step in jobs["attest"]["steps"]
    )

    # SEC-L3CI-015: ci.yml wheel-parity uses --require-hashes and --no-deps, and change-scope routes artifacts/*
    ci_wf = yaml.safe_load((repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    wheel_steps = ci_wf["jobs"]["wheel-parity"]["steps"]
    smoke_step = next(s for s in wheel_steps if s.get("name") == "Clean install/import/native metadata smoke")
    smoke_run = str(smoke_step["run"])
    assert "--require-hashes" in smoke_run
    assert "--no-deps artifacts/wheels/*.whl" in smoke_run
    classify_step = next(s for s in ci_wf["jobs"]["change-scope"]["steps"] if s.get("id") == "classify")
    classify_run = str(classify_step["run"])
    assert "artifacts/*|" in classify_run
    assert ".aegis/*|artifacts/*|.local/*" not in classify_run
