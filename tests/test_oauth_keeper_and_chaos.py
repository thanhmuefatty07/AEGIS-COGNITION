"""Non-toy tests and rotating-refresh-token chaos harness for P2 clean-room multi-provider auth."""

from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from email.utils import formatdate
import hashlib
import http.server
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from core.python.aegis.mcp_oauth import McpOAuthError, ssh_forward_hint, submit_manual_callback_url
from core.python.aegis.oauth_keeper import (
    GENERIC_BACKOFF_SECONDS,
    ROTATED_TOKEN_BACKOFF_SECONDS,
    CancellationToken,
    KeeperHttpResponse,
    OAuthKeeperError,
    OAuthTokenKeeper,
    atomic_write_private_json,
    build_hardened_ssh_projection_command,
    parse_retry_after,
    read_private_json_or_quarantine,
    sync_cli_delegated_credential,
)
from core.python.aegis.provider_registry import PROVIDER_SPECS, provider_auth_flows, provider_choices
from core.python.aegis.secrets import PlatformSecretStore, SecretStoreError, classify_macos_keychain_error
from core.python.chatgpt_web_client import ChatGPTWebClient, ChatGPTWebConfig, ChatGPTWebUnavailableError


class _InMemorySecretStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, str] = {}

    def lookup(self, secret_ref: str) -> str | None:
        with self._lock:
            return self._data.get(secret_ref)

    def store(self, secret_ref: str, secret: str) -> None:
        with self._lock:
            self._data[secret_ref] = secret

    def delete(self, secret_ref: str) -> None:
        with self._lock:
            self._data.pop(secret_ref, None)


class _FileBackedTestSecretStore:
    """Test-only store simulating shared OS keyring across spawned test subprocesses."""

    def __init__(self, vault_path: Path) -> None:
        self._path = vault_path

    def lookup(self, secret_ref: str) -> str | None:
        if not self._path.exists():
            return None
        data = json.loads(self._path.read_text(encoding="utf-8"))
        val = data.get(secret_ref)
        return val if isinstance(val, str) else None

    def store(self, secret_ref: str, secret: str) -> None:
        data = json.loads(self._path.read_text(encoding="utf-8")) if self._path.exists() else {}
        data[secret_ref] = secret
        atomic_write_private_json(self._path, data)

    def delete(self, secret_ref: str) -> None:
        if not self._path.exists():
            return
        data = json.loads(self._path.read_text(encoding="utf-8"))
        data.pop(secret_ref, None)
        atomic_write_private_json(self._path, data)


def _urllib_requester(
    method: str,
    url: str,
    headers: Any,
    body: bytes | None,
    timeout: float,
) -> KeeperHttpResponse:
    req = Request(url, data=body, headers=dict(headers), method=method)
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return KeeperHttpResponse(
                status=int(resp.status),
                headers=dict(resp.headers.items()),
                body=resp.read(),
            )
    except HTTPError as err:
        return KeeperHttpResponse(
            status=int(err.code),
            headers=dict(err.headers.items()) if err.headers else {},
            body=err.read(),
        )


def test_real_http_idp_rotating_refresh_token_16_workers_and_4_processes(tmp_path: Path) -> None:
    """Real loopback HTTP IdP strictly revoking any duplicate use of a single-use refresh token."""

    idp_lock = threading.Lock()
    state: dict[str, Any] = {
        "valid_refresh": "rt_gen_1",
        "used_refreshes": set(),
        "refresh_calls": 0,
        "revocations": 0,
        "gen": 1,
    }

    class _RotatingIdpHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = parse_qs(raw)
            rt = form.get("refresh_token", [""])[0]
            with idp_lock:
                state["refresh_calls"] += 1
                if rt != state["valid_refresh"] or rt in state["used_refreshes"]:
                    state["revocations"] += 1
                    payload = json.dumps({"error": "invalid_grant"}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                state["used_refreshes"].add(rt)
                state["gen"] += 1
                next_rt = f"rt_gen_{state['gen']}"
                next_at = f"at_gen_{state['gen']}"
                state["valid_refresh"] = next_rt
                payload = json.dumps(
                    {
                        "access_token": next_at,
                        "refresh_token": next_rt,
                        "token_type": "Bearer",
                        "expires_in": 7200,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RotatingIdpHandler)
    host, port = httpd.server_address[:2]
    token_url = f"http://{host}:{port}/oauth/token"
    srv = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv.start()
    try:
        # Phase A: 16 concurrent threads race on an expiring single-use refresh token
        state_dir_threads = tmp_path / "keeper_threads"
        store_threads = _InMemorySecretStore()
        keeper = OAuthTokenKeeper(
            state_dir=state_dir_threads,
            secret_store=store_threads,
            requester=_urllib_requester,
        )
        now = time.time()
        keeper.seed_token(
            provider_kind="openai",
            account_id="acct-1",
            access_token="at_gen_1",
            refresh_token="rt_gen_1",
            expires_at=now + 30.0,  # within 15m proactive lead
            token_generation=1,
        )

        def _worker(_idx: int) -> Any:
            return keeper.ensure_fresh_token(
                provider_kind="openai",
                account_id="acct-1",
                token_endpoint=token_url,
                client_id="aegis-public-client",
            )

        with ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(_worker, range(16)))

        assert state["revocations"] == 0
        assert state["refresh_calls"] == 1
        assert sum(o.upstream_calls for o in outcomes) == 1
        assert sum(1 for o in outcomes if o.absorbed_from_peer) >= 1
        assert all(o.record.access_token == "at_gen_2" for o in outcomes)
        assert all(o.record.token_generation == 2 for o in outcomes)

        # Verify ZERO plaintext tokens leaked into keeper metadata files on disk
        for meta_file in state_dir_threads.glob("meta_*.json"):
            content = meta_file.read_text(encoding="utf-8")
            assert "at_gen_" not in content
            assert "rt_gen_" not in content

        # Phase B: 4 independent OS subprocesses race on the next single-use refresh token!
        state_dir_procs = tmp_path / "keeper_procs"
        vault_file = tmp_path / "shared_vault_test_only.json"
        store_procs = _FileBackedTestSecretStore(vault_file)
        keeper_proc_seed = OAuthTokenKeeper(
            state_dir=state_dir_procs,
            secret_store=store_procs,
            requester=_urllib_requester,
        )
        keeper_proc_seed.seed_token(
            provider_kind="openai",
            account_id="acct-mp",
            access_token="at_gen_2",
            refresh_token="rt_gen_2",
            expires_at=time.time() + 10.0,
            token_generation=2,
        )

        worker_script = (
            "import json, sys, urllib.request, urllib.error\n"
            "from pathlib import Path\n"
            "from core.python.aegis.oauth_keeper import OAuthTokenKeeper, KeeperHttpResponse, atomic_write_private_json\n"
            "state_dir = Path(sys.argv[1])\n"
            "vault_path = Path(sys.argv[2])\n"
            "token_url = sys.argv[3]\n"
            "class Store:\n"
            "  def lookup(self, ref):\n"
            "    return json.loads(vault_path.read_text(encoding='utf-8')).get(ref) if vault_path.exists() else None\n"
            "  def store(self, ref, val):\n"
            "    d = json.loads(vault_path.read_text(encoding='utf-8')) if vault_path.exists() else {}\n"
            "    d[ref] = val\n"
            "    atomic_write_private_json(vault_path, d)\n"
            "  def delete(self, ref): pass\n"
            "def req(method, url, headers, body, timeout):\n"
            "  r = urllib.request.Request(url, data=body, headers=dict(headers), method=method)\n"
            "  op = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
            "  try:\n"
            "    with op.open(r, timeout=timeout) as resp:\n"
            "      return KeeperHttpResponse(resp.status, dict(resp.headers.items()), resp.read())\n"
            "  except urllib.error.HTTPError as e:\n"
            "    return KeeperHttpResponse(e.code, dict(e.headers.items()), e.read())\n"
            "k = OAuthTokenKeeper(state_dir=state_dir, secret_store=Store(), requester=req)\n"
            "out = k.ensure_fresh_token(provider_kind='openai', account_id='acct-mp', token_endpoint=token_url, client_id='c')\n"
            "print(json.dumps({'at': out.record.access_token, 'gen': out.record.token_generation, 'calls': out.upstream_calls}))\n"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", worker_script, str(state_dir_procs), str(vault_file), token_url],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(4)
        ]
        results = []
        for p in procs:
            out_s, err_s = p.communicate(timeout=30)
            assert p.returncode == 0, f"subprocess failed: {err_s}"
            results.append(json.loads(out_s.strip()))

        assert state["revocations"] == 0
        assert state["refresh_calls"] == 2  # exactly 1 from Phase A + 1 from Phase B!
        assert sum(r["calls"] for r in results) == 1
        assert all(r["at"] == "at_gen_3" and r["gen"] == 3 for r in results)
    finally:
        httpd.shutdown()
        httpd.server_close()
        srv.join(timeout=2.0)


def test_rfc9110_retry_after_persistent_backoff_device_flow_and_quarantine(tmp_path: Path) -> None:
    # RFC 9110 delta-seconds & HTTP-date (no artificial 0.2s cap!)
    assert parse_retry_after("120") == 120.0
    now = time.time()
    future_http_date = formatdate(now + 240.0, usegmt=True)
    parsed_date = parse_retry_after(future_http_date, now=now)
    assert parsed_date is not None and 235.0 <= parsed_date <= 245.0

    # 429 + Retry-After triggers persistent cooldown; invalid_grant triggers 60m backoff
    responses: list[KeeperHttpResponse] = [
        KeeperHttpResponse(429, {"Retry-After": "1200"}, b'{"error":"rate_limited"}'),
        KeeperHttpResponse(400, {}, b'{"error":"invalid_grant"}'),
    ]

    def _mock_req(_m: str, _u: str, _h: Any, _b: bytes | None, _t: float) -> KeeperHttpResponse:
        return responses.pop(0)

    store = _InMemorySecretStore()
    keeper = OAuthTokenKeeper(state_dir=tmp_path / "backoff", secret_store=store, requester=_mock_req)
    t0 = 1_750_000_000.0
    keeper.seed_token(
        provider_kind="openai",
        account_id="acct-rate",
        access_token="at0",
        refresh_token="rt0",
        expires_at=t0 + 10.0,
        token_generation=1,
    )
    with pytest.raises(OAuthKeeperError) as exc_429:
        keeper.ensure_fresh_token(
            provider_kind="openai",
            account_id="acct-rate",
            token_endpoint="https://auth.example.test/token",
            client_id="cid",
            now=t0,
        )
    assert exc_429.value.code == "rate_limited"
    assert exc_429.value.retry_after_seconds == 1200.0

    # Subsequent call during cooldown MUST NOT hit upstream (responses still has invalid_grant untouched)
    with pytest.raises(OAuthKeeperError) as exc_cool:
        keeper.ensure_fresh_token(
            provider_kind="openai",
            account_id="acct-rate",
            token_endpoint="https://auth.example.test/token",
            client_id="cid",
            now=t0 + 60.0,
        )
    assert exc_cool.value.code == "rate_limited"
    assert len(responses) == 1

    # After cooldown expires, invalid_grant persists 60m rotated-token backoff
    with pytest.raises(OAuthKeeperError) as exc_ig:
        keeper.ensure_fresh_token(
            provider_kind="openai",
            account_id="acct-rate",
            token_endpoint="https://auth.example.test/token",
            client_id="cid",
            now=t0 + 1201.0,
        )
    assert exc_ig.value.code == "invalid_grant"
    assert exc_ig.value.retry_after_seconds == ROTATED_TOKEN_BACKOFF_SECONDS
    assert GENERIC_BACKOFF_SECONDS == 900.0

    # Corrupt file quarantine
    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{truncated json", encoding="utf-8")
    assert read_private_json_or_quarantine(corrupt_path) == {}
    assert not corrupt_path.exists()
    assert list(tmp_path.glob("corrupt.json.corrupt.*"))

    # RFC 8628 Device Flow honoring authorization_pending + slow_down (+5s) + CancellationToken
    dev_responses = [
        KeeperHttpResponse(
            200,
            {},
            json.dumps(
                {
                    "device_code": "dc-1",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://auth.example.test/device",
                    "expires_in": 300,
                    "interval": 2,
                }
            ).encode(),
        ),
        KeeperHttpResponse(400, {}, b'{"error":"authorization_pending"}'),
        KeeperHttpResponse(400, {}, b'{"error":"slow_down"}'),
        KeeperHttpResponse(
            200,
            {},
            json.dumps({"access_token": "dev_at_1", "refresh_token": "dev_rt_1", "expires_in": 3600}).encode(),
        ),
    ]
    slept: list[float] = []
    dev_keeper = OAuthTokenKeeper(
        state_dir=tmp_path / "device",
        secret_store=store,
        requester=lambda _m, _u, _h, _b, _t: dev_responses.pop(0),
    )
    prompt = dev_keeper.start_device_flow(
        device_authorization_endpoint="https://auth.example.test/device/code",
        client_id="user-client-id",
        scopes=("openid", "profile"),
    )
    assert prompt.user_code == "ABCD-1234"
    tok = dev_keeper.poll_device_token(
        provider_kind="openai",
        account_id="acct-dev",
        token_endpoint="https://auth.example.test/token",
        client_id="user-client-id",
        prompt=prompt,
        cancel_token=CancellationToken(),
        sleep_fn=lambda s: (slept.append(s), False)[1],
    )
    assert tok.access_token == "dev_at_1"
    assert slept == [2.0, 7.0]  # 2s pending, then +5s slow_down = 7s


def test_manual_ssh_callback_cli_stdin_sync_ssh_projection_keychain_and_bridge(tmp_path: Path) -> None:
    # Headless SSH PKCE manual callback URL & port-forward hint
    code = submit_manual_callback_url(
        "http://127.0.0.1:43210/callback?code=authcode99&state=st123&iss=https%3A%2F%2Fauth.example.test",
        expected_state="st123",
        expected_issuer="https://auth.example.test",
        require_issuer=True,
    )
    assert code == "authcode99"
    with pytest.raises(McpOAuthError):
        submit_manual_callback_url("https://evil.example.test/cb?code=x&state=st123", expected_state="st123")
    assert (
        ssh_forward_hint(43210, remote_host="worker-host.example.invalid")
        == "ssh -N -L 43210:127.0.0.1:43210 worker-host.example.invalid"
    )

    # CLI-delegated stdin sync: never passes secret in argv, enforces supersession, activate-before-prune
    seen_stdin: list[str] = []
    res = sync_cli_delegated_credential(
        cli_binary="codex",
        login_args=("login", "--with-api-key"),
        token_value="ephemeral-token-value",
        managed_namespace="openai-prod",
        token_generation=3,
        previous_generation=2,
        previous_managed_id="aegis-managed:openai-prod:gen-2",
        runner=lambda argv, stdin_data, _t: (seen_stdin.append(stdin_data), (0, "ok", ""))[1],
    )
    assert res.activated is True
    assert res.pruned_previous_id == "aegis-managed:openai-prod:gen-2"
    assert seen_stdin == ["ephemeral-token-value\n"]
    with pytest.raises(OAuthKeeperError, match="argv"):
        sync_cli_delegated_credential(
            cli_binary="codex",
            login_args=("login", "secret-val"),
            token_value="secret-val",
            managed_namespace="openai-prod",
            token_generation=4,
            previous_generation=3,
        )

    # Hardened OpenSSH remote projection
    digest = hashlib.sha256(b"payload").hexdigest()
    argv, script = build_hardened_ssh_projection_command(
        ssh_target="worker-host.example.invalid",
        remote_dir="~/.aegis/projected",
        artifact_name="profile.meta",
        token_generation=5,
        payload_sha256=digest,
    )
    assert "BatchMode=yes" in argv
    assert "ClearAllForwardings=yes" in argv
    assert "IdentitiesOnly=yes" in argv
    assert "--" in argv and argv[argv.index("--") + 1] == "worker-host.example.invalid"
    assert "StrictHostKeyChecking=no" not in argv
    assert "umask 077" in script and "mktemp -d" in script and "MY_GEN=5" in script and "LOCK_DIR=" in script

    # Reject SSH option injection and traversal artifact names fail-closed
    with pytest.raises(OAuthKeeperError, match="SSH target"):
        build_hardened_ssh_projection_command(
            ssh_target="-oProxyCommand=sh",
            remote_dir="~/.aegis/projected",
            artifact_name="profile.meta",
            token_generation=1,
            payload_sha256=digest,
        )
    with pytest.raises(OAuthKeeperError, match="artifact filename"):
        build_hardened_ssh_projection_command(
            ssh_target="worker-host.example.invalid",
            remote_dir="~/.aegis/projected",
            artifact_name="..",
            token_generation=1,
            payload_sha256=digest,
        )

    # RFC 9110 naive asctime HTTP-date MUST be interpreted as UTC regardless of host timezone
    assert parse_retry_after("Sun Nov  6 08:49:37 1994", now=784111717.0) == 60.0

    # Short-lived IdP tokens (expires_in=300 < 900s default lead) must NOT cause a refresh storm
    short_calls = 0

    def _short_idp(_m: str, _u: str, _h: Mapping[str, str], _b: bytes, _t: float) -> KeeperHttpResponse:
        nonlocal short_calls
        short_calls += 1
        return KeeperHttpResponse(
            200,
            {},
            json.dumps(
                {
                    "access_token": f"short_at_{short_calls}",
                    "refresh_token": f"short_rt_{short_calls}",
                    "expires_in": 300,
                }
            ).encode(),
        )

    short_store = _InMemorySecretStore()
    short_keeper = OAuthTokenKeeper(state_dir=tmp_path / "short_ttl", secret_store=short_store, requester=_short_idp)
    base_now = 1_800_000_000.0
    short_keeper.seed_token(
        provider_kind="openai",
        account_id="acct-short",
        access_token="old_at",
        refresh_token="old_rt",
        expires_at=base_now + 10.0,
        token_generation=1,
    )
    first = short_keeper.ensure_fresh_token(
        provider_kind="openai",
        account_id="acct-short",
        token_endpoint="https://auth.example.test/token",
        client_id="cli",
        now=base_now,
    )
    assert first.upstream_calls == 1
    second = short_keeper.ensure_fresh_token(
        provider_kind="openai",
        account_id="acct-short",
        token_endpoint="https://auth.example.test/token",
        client_id="cli",
        now=base_now + 5.0,
    )
    assert second.upstream_calls == 0
    assert short_calls == 1

    # macOS Keychain OSStatus -25308 / -34018 fail-closed diagnostics
    diag_25308 = classify_macos_keychain_error(RuntimeError("Keychain error -25308"))
    assert diag_25308 is not None and diag_25308.symbol == "errSecInteractionNotAllowed"
    assert "security unlock-keychain" in diag_25308.remediation
    diag_34018 = classify_macos_keychain_error(-34018)
    assert diag_34018 is not None and diag_34018.symbol == "errSecMissingEntitlement"

    class _LockedMacKeyring:
        def get_password(self, _svc: str, _user: str) -> str | None:
            raise RuntimeError("SecKeychainCopyMatching failed (-25308)")

        def set_password(self, _svc: str, _user: str, _pw: str) -> None:
            raise RuntimeError("SecKeychainAddGenericPassword failed (-25308)")

        def delete_password(self, _svc: str, _user: str) -> None:
            raise RuntimeError("SecKeychainItemDelete failed (-25308)")

    secret_store = PlatformSecretStore(keyring_backend=_LockedMacKeyring())
    with pytest.raises(SecretStoreError) as exc_kc:
        secret_store.lookup("os-keyring:openai:primary")
    assert exc_kc.value.diagnostic is not None
    assert exc_kc.value.diagnostic.osstatus == -25308

    # Provider registry clean-room auth_flows without mutating legacy provider_choices keys
    choices = provider_choices()
    assert all(
        set(c.keys()) == {"provider_kind", "provider_label", "endpoint", "protocol", "requires_endpoint"}
        for c in choices
    )
    assert all(len(provider_auth_flows(spec.provider_kind)) >= 1 for spec in PROVIDER_SPECS)

    # ChatGPTWebClient non-redirecting loopback capability discovery
    class _BridgeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/aegis/connection":
                body = json.dumps(
                    {
                        "modelCatalog": ["chatgpt-web/high", "chatgpt-web/low"],
                        "budgetMicroUsd": 2500000,
                        "protocol": "openai-responses",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(302)
            self.send_header("Location", "https://external.example.test/")
            self.end_headers()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BridgeHandler)
    b_host, b_port = httpd.server_address[:2]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        client = ChatGPTWebClient(ChatGPTWebConfig(base_url=f"http://{b_host}:{b_port}/v1"))
        caps = client.discover_capabilities(timeout=2.0)
        assert caps["modelCatalog"] == ["chatgpt-web/high", "chatgpt-web/low"]
        assert caps["budgetMicroUsd"] == 2500000
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)

    # Non-redirecting guard rejects 302 fail-closed
    class _RedirectBridgeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "https://external.example.test/")
            self.end_headers()

    httpd_r = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectBridgeHandler)
    r_host, r_port = httpd_r.server_address[:2]
    tr = threading.Thread(target=httpd_r.serve_forever, daemon=True)
    tr.start()
    try:
        client_r = ChatGPTWebClient(ChatGPTWebConfig(base_url=f"http://{r_host}:{r_port}/v1"))
        with pytest.raises(ChatGPTWebUnavailableError, match="redirect"):
            client_r.discover_capabilities(timeout=2.0)
    finally:
        httpd_r.shutdown()
        httpd_r.server_close()
        tr.join(timeout=2.0)


def test_auth_keeper_pkce_bak_recovery_cancellation_and_native_parity(tmp_path: Path) -> None:
    from core.python.aegis.oauth_keeper import (
        InFlightRegistry,
        auth_keeper_authority,
        cross_process_file_lock,
        pkce_s256_challenge,
        verify_pkce_s256,
    )

    authority = auth_keeper_authority()
    assert authority in {"rust_native", "python_fallback"}

    # RFC 7636 Appendix B official PKCE S256 test vector
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert pkce_s256_challenge(verifier) == expected_challenge
    assert verify_pkce_s256(verifier, expected_challenge) is True
    assert verify_pkce_s256(verifier, "wrong-challenge") is False
    with pytest.raises(OAuthKeeperError):
        pkce_s256_challenge("short")

    # Atomic write creates `.bak`; corrupting primary quarantines it AND recovers `.bak`!
    state_file = tmp_path / "keeper_meta.json"
    atomic_write_private_json(state_file, {"gen": 1, "tier": "ok"})
    atomic_write_private_json(state_file, {"gen": 2, "tier": "ok"})
    state_file.write_text("{corrupt_primary_payload", encoding="utf-8")
    recovered = read_private_json_or_quarantine(state_file)
    assert recovered == {"gen": 1, "tier": "ok"}
    assert list(tmp_path.glob("keeper_meta.json.corrupt.*"))
    assert read_private_json_or_quarantine(state_file) == {"gen": 1, "tier": "ok"}

    # Monotonic CancellationToken wakes blocked waiter thread immediately on cancel()
    token = CancellationToken(generation=1)
    assert token.generation == 1
    assert token.is_stale(1) is False

    def _delayed_cancel() -> None:
        time.sleep(0.03)
        token.cancel()

    t = threading.Thread(target=_delayed_cancel, daemon=True)
    t.start()
    t0 = time.monotonic()
    assert token.wait_or_cancel(3.0) is True
    assert time.monotonic() - t0 < 1.5
    t.join(timeout=2.0)
    assert token.is_cancelled is True
    assert token.generation == 2
    assert token.is_stale(1) is True
    assert token.reset_for_new_attempt() == 3
    assert token.is_cancelled is False
    assert token.is_stale(3) is False

    # InFlightRegistry serializes concurrent callers for same key
    reg = InFlightRegistry()
    active = 0
    max_active = 0
    guard_lock = threading.Lock()

    def _work(_i: int) -> None:
        nonlocal active, max_active
        with reg.acquire("openai:acct-parity"):
            with guard_lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.01)
            with guard_lock:
                active -= 1

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_work, range(6)))
    assert max_active == 1

    # Cross-process file lock timeout raises typed OAuthKeeperError(code="lock_timeout")
    lock_path = tmp_path / ".locks" / "timeout.lock"
    with cross_process_file_lock(lock_path, timeout_seconds=2.0):
        with pytest.raises(OAuthKeeperError) as exc_to, cross_process_file_lock(lock_path, timeout_seconds=0.12):
            pass
        assert exc_to.value.code == "lock_timeout"

    # When compiled `aegis_nerve` is loaded, verify direct FFI functions exist and match parity
    if authority == "rust_native":
        from aegis_cognition import aegis_nerve  # type: ignore[import-not-found]

        assert aegis_nerve.aegis_auth_parse_retry_after("120", 1000.0) == 120.0
        assert aegis_nerve.aegis_auth_parse_retry_after("Sun Nov  6 08:49:37 1994", 784111717.0) == 60.0
        assert aegis_nerve.aegis_auth_pkce_s256_challenge(verifier) == expected_challenge
        proj = json.loads(
            aegis_nerve.aegis_auth_build_hardened_ssh_projection(
                "worker-host.example.invalid",
                "~/.aegis/proj",
                "meta.json",
                7,
                hashlib.sha256(b"x").hexdigest(),
                "yes",
                None,
            )
        )
        assert proj["ok"] is True and proj["authority"] == "rust_native"
        assert "MY_GEN=7" in proj["remote_script"]


def test_auth_keeper_adversarial_edge_cases_and_posix_shell_script(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    from core.python.aegis.oauth_keeper import (
        auth_keeper_authority,
        parse_manual_callback_url,
        quarantine_corrupt_file,
    )

    # Direct native .pyd/.so discovery must work in a fresh process WITHOUT importing `aegis_cognition` first
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "from core.python.aegis.oauth_keeper import auth_keeper_authority; print(auth_keeper_authority())",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if auth_keeper_authority() == "rust_native":
        assert probe.stdout.strip() == "rust_native"

    # Huge finite timeout (1e30) must never panic in Rust Duration/Instant math
    tok = CancellationToken(generation=1)

    def _cancel_soon() -> None:
        time.sleep(0.03)
        tok.cancel()

    ct = threading.Thread(target=_cancel_soon, daemon=True)
    ct.start()
    assert tok.wait_or_cancel(1e30) is True
    ct.join(timeout=2.0)

    # Hardened manual callback URL rejects port 0, CRLF, and NUL
    for bad_url in (
        "http://127.0.0.1:0/callback?code=abc&state=xyz",
        "http://127.0.0.1:8765/callback?code=abc&state=xyz\r\nX-Inject: 1",
        "http://127.0.0.1:8765/callback?code=abc&state=xyz\x00",
    ):
        with pytest.raises(OAuthKeeperError):
            parse_manual_callback_url(bad_url, expected_state="xyz")

    # RFC 9110 Retry-After rejects signed digit tokens in HTTP-dates
    assert parse_retry_after("Sun, +6 Nov 1994 08:49:37 GMT", now=784111717.0) is None
    assert parse_retry_after("Sun, 06 Nov 1994 08:+4:37 GMT", now=784111717.0) is None
    assert parse_retry_after("Sun, 06 Nov 1994 08:49:37 -500", now=784111717.0) is None

    # CLI delegated sync rejects empty binary or secret embedded in cli_binary
    with pytest.raises(OAuthKeeperError):
        sync_cli_delegated_credential(
            cli_binary="",
            login_args=("login", "--stdin"),
            token_value="tok_secret_value_12345",
            managed_namespace="openai",
            token_generation=2,
            previous_generation=1,
        )
    with pytest.raises(OAuthKeeperError):
        sync_cli_delegated_credential(
            cli_binary="cli --token=tok_secret_value_12345",
            login_args=("login", "--stdin"),
            token_value="tok_secret_value_12345",
            managed_namespace="openai",
            token_generation=2,
            previous_generation=1,
        )

    # Quarantine must refuse directories (returns None and leaves directory untouched)
    d = tmp_path / "not_a_file"
    d.mkdir()
    assert quarantine_corrupt_file(d) is None
    assert d.is_dir()

    # SSH projection script uses portable POSIX aegis_sha256 + injection-safe ~ expansion
    payload_bytes = b'{"provider":"openai","generation":2,"tier":"ok"}'
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    _argv, remote_script = build_hardened_ssh_projection_command(
        ssh_target="worker-host.example.invalid",
        remote_dir="~/.aegis/projected",
        artifact_name="meta.json",
        token_generation=2,
        payload_sha256=payload_sha,
    )
    assert "aegis_sha256()" in remote_script
    assert "command -v sha256sum" in remote_script
    assert 'DEST_DIR="$HOME/${DEST_DIR#??}"' in remote_script
    assert "sha256sum \"$TMP\" | awk '{print $1}' || shasum" not in remote_script

    # On POSIX (macOS / Linux), execute the generated remote_script end-to-end under real /bin/sh!
    if os.name != "nt":
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        env = {"HOME": str(fake_home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        r1 = subprocess.run(["/bin/sh", "-c", remote_script], input=payload_bytes, env=env, capture_output=True)
        assert r1.returncode == 0, r1.stderr.decode("utf-8", errors="replace")
        target = fake_home / ".aegis" / "projected" / "meta.json"
        assert target.read_bytes() == payload_bytes
        assert (target.stat().st_mode & 0o777) == 0o600
        assert (target.parent.stat().st_mode & 0o777) == 0o700
        # Corrupt payload fails closed with exit 42
        r_bad = subprocess.run(["/bin/sh", "-c", remote_script], input=b'{"tampered":1}', env=env, capture_output=True)
        assert r_bad.returncode == 42
        # Same-gen replay is idempotent (exit 0)
        r_same = subprocess.run(["/bin/sh", "-c", remote_script], input=payload_bytes, env=env, capture_output=True)
        assert r_same.returncode == 0
        # Stale generation rollback fails closed with exit 43
        stale_bytes = b'{"provider":"openai","generation":1,"tier":"old"}'
        _stale_argv, stale_script = build_hardened_ssh_projection_command(
            ssh_target="worker-host.example.invalid",
            remote_dir="~/.aegis/projected",
            artifact_name="meta.json",
            token_generation=1,
            payload_sha256=hashlib.sha256(stale_bytes).hexdigest(),
        )
        r_stale = subprocess.run(["/bin/sh", "-c", stale_script], input=stale_bytes, env=env, capture_output=True)
        assert r_stale.returncode == 43
        assert target.read_bytes() == payload_bytes


def test_oauth_keeper_secret_ref_collision_free_and_device_uri_hardening(tmp_path: Path) -> None:
    """SEC-SDK-013: length-prefixed secret_ref prevents collisions; device URIs & SSH hint reject unsafe inputs."""

    from core.python.aegis.oauth_keeper import build_ssh_port_forward_hint

    store = _InMemorySecretStore()
    keeper = OAuthTokenKeeper(state_dir=tmp_path / "sec_ref", secret_store=store, requester=_urllib_requester)

    ref_a = keeper.secret_ref("a:b", "c")
    ref_b = keeper.secret_ref("a", "b:c")
    assert ref_a != ref_b

    now = time.time()
    keeper.seed_token(
        provider_kind="a:b",
        account_id="c",
        access_token="tok-1",
        refresh_token="rt-1",
        expires_at=now + 3600,
    )
    keeper.seed_token(
        provider_kind="a",
        account_id="b:c",
        access_token="tok-2",
        refresh_token="rt-2",
        expires_at=now + 3600,
    )
    tok_a = keeper.read_token(provider_kind="a:b", account_id="c")
    tok_b = keeper.read_token(provider_kind="a", account_id="b:c")
    assert tok_a is not None and tok_a.access_token == "tok-1"
    assert tok_b is not None and tok_b.access_token == "tok-2"

    # Device authorization flow must reject non-HTTPS / credentialed / ANSI-injected URIs and user_code
    bad_payloads: list[dict[str, object]] = [
        {
            "device_code": "dc-1",
            "user_code": "ABCD-1234",
            "verification_uri": "javascript:void(0)",
            "expires_in": 600,
            "interval": 5,
        },
        {
            "device_code": "dc-2",
            "user_code": "ABCD-1234",
            "verification_uri": "https://auth.example/device",
            "verification_uri_complete": "file:///tmp/sample",
            "expires_in": 600,
            "interval": 5,
        },
        {
            "device_code": "dc-3",
            "user_code": "ABCD-1234",
            "verification_uri": "http://auth.example/device",
            "expires_in": 600,
            "interval": 5,
        },
        {
            "device_code": "dc-4",
            "user_code": "ABCD-1234",
            "verification_uri": "https://user:pass@auth.example/device",
            "expires_in": 600,
            "interval": 5,
        },
        {
            "device_code": "dc-5",
            "user_code": "ABCD\x1b[31m-1234",
            "verification_uri": "https://auth.example/device",
            "expires_in": 600,
            "interval": 5,
        },
    ]
    for bad in bad_payloads:
        payload_bytes = json.dumps(bad).encode("utf-8")

        def _req(
            _m: str, _u: str, _h: Any, _b: bytes | None, _t: float, body: bytes = payload_bytes
        ) -> KeeperHttpResponse:
            return KeeperHttpResponse(200, {"Content-Type": "application/json"}, body)

        k_dev = OAuthTokenKeeper(state_dir=tmp_path / "dev_bad", secret_store=_InMemorySecretStore(), requester=_req)
        with pytest.raises(OAuthKeeperError):
            k_dev.start_device_flow(
                device_authorization_endpoint="https://auth.example/device/code",
                client_id="cid",
            )

    # Positive control: clean HTTPS verification URI succeeds
    good_body = json.dumps(
        {
            "device_code": "dc-ok",
            "user_code": "WXYZ-9876",
            "verification_uri": "https://auth.example/device",
            "verification_uri_complete": "https://auth.example/device?user_code=WXYZ-9876",
            "expires_in": 600,
            "interval": 5,
        }
    ).encode("utf-8")
    k_ok = OAuthTokenKeeper(
        state_dir=tmp_path / "dev_ok",
        secret_store=_InMemorySecretStore(),
        requester=lambda *_a: KeeperHttpResponse(200, {"Content-Type": "application/json"}, good_body),
    )
    prompt = k_ok.start_device_flow(device_authorization_endpoint="https://auth.example/device/code", client_id="cid")
    assert prompt.verification_uri == "https://auth.example/device"
    assert prompt.verification_uri_complete == "https://auth.example/device?user_code=WXYZ-9876"

    # SSH port-forward hint uses an RFC 2606 safe default matching Rust FFI and rejects shell metacharacters/angles
    assert build_ssh_port_forward_hint(8765) == "ssh -N -L 8765:127.0.0.1:8765 remote-host.example"
    assert build_ssh_port_forward_hint(8765, remote_host="alice@box.example") == (
        "ssh -N -L 8765:127.0.0.1:8765 alice@box.example"
    )
    assert build_ssh_port_forward_hint(8765, remote_host="alice@[2001:db8::1]") == (
        "ssh -N -L 8765:127.0.0.1:8765 alice@[2001:db8::1]"
    )
    for bad_host in (
        "<remote-host>",
        "host;id",
        "host$(id)",
        "-oProxyCommand=sh",
        "host\x1b[31m",
        "host>out",
        "a@b@c",
        "-user@host.example",
        "user@-host.example",
        "[not-ipv6]",
    ):
        with pytest.raises(ValueError, match="remote_host"):
            build_ssh_port_forward_hint(8765, remote_host=bad_host)
