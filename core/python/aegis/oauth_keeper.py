"""Clean-room multi-provider OAuth token keeper, RFC 8628 device flow, and safe projection.

Delegates deterministic core engines (RFC 9110 Retry-After, RFC 7636 PKCE S256 & callback
validation, monotonic CancellationToken, single-flight & cross-process advisory file locks,
atomic `0o600` private JSON store with `.bak` & quarantine recovery, RFC 8628 device flow
state machine, refresh backoff classification, and hardened OpenSSH remote projection) to
native Rust (`aegis_nerve` / `core/rust/src/auth_keeper.rs`) first, while preserving an
identical API and pure-Python parity fallback when the compiled extension is absent.

All refresh tokens and access tokens are persisted strictly via `PlatformSecretStore`
(`os-keyring:` opaque references) or caller-provided secure store; metadata state files
store only non-secret monotonic generations, expiry timestamps, and persistent cooldowns.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator, Mapping, Sequence
import contextlib
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime
import errno
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from typing import Any, Literal, Protocol, cast
from urllib.parse import parse_qs, urlencode, urlsplit

GENERIC_BACKOFF_SECONDS = 900.0
ROTATED_TOKEN_BACKOFF_SECONDS = 3600.0
PROACTIVE_REFRESH_LEAD_SECONDS = 900.0
MAX_REFRESHES_PER_PROVIDER_PER_CYCLE = 3
MAX_RETRY_AFTER_SECONDS = 86_400.0


def _load_native_nerve() -> Any | None:
    cached = sys.modules.get("aegis_cognition.aegis_nerve") or sys.modules.get("aegis_nerve")
    if cached is not None:
        return cached
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or (".pyd" if os.name == "nt" else ".so")
    pkg_dir = Path(__file__).resolve().parents[3] / "aegis_cognition"
    ext_candidate = pkg_dir / f"aegis_nerve{ext_suffix}"
    if ext_candidate.is_file():
        try:
            spec = importlib.util.spec_from_file_location("aegis_nerve", str(ext_candidate))
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules["aegis_nerve"] = mod
                spec.loader.exec_module(mod)
                return mod
        except Exception:
            sys.modules.pop("aegis_nerve", None)
    try:
        import aegis_nerve  # type: ignore[import-not-found]

        return aegis_nerve
    except ImportError:
        try:
            from aegis_cognition import aegis_nerve  # type: ignore[import-not-found]

            return aegis_nerve
        except ImportError:
            return None


def auth_keeper_authority() -> Literal["rust_native", "python_fallback"]:
    """Report whether the pure-Rust `auth_keeper` native FFI engine is active."""

    nerve = _load_native_nerve()
    if (
        nerve is not None
        and callable(getattr(nerve, "aegis_auth_parse_retry_after", None))
        and hasattr(nerve, "AegisCancellationToken")
    ):
        return "rust_native"
    return "python_fallback"


class OAuthKeeperError(RuntimeError):
    """Typed, secret-free error raised by OAuth token keeper operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        retry_after_seconds: float | None = None,
    ) -> None:
        self.code = code
        self.retry_after_seconds = retry_after_seconds
        super().__init__(message)


class KeeperSecretStore(Protocol):
    def lookup(self, secret_ref: str) -> str | None: ...

    def store(self, secret_ref: str, secret: str) -> None: ...

    def delete(self, secret_ref: str) -> None: ...


@dataclass(frozen=True, slots=True)
class KeeperHttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


KeeperHttpRequester = Callable[
    [str, str, Mapping[str, str], bytes | None, float],
    KeeperHttpResponse,
]


def _has_control_or_ansi_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in value)


def _validate_device_prompt_token(raw: str, *, field_name: str) -> str:
    value = raw.strip()
    if not value or len(value) > 512 or _has_control_or_ansi_chars(value):
        raise OAuthKeeperError(
            f"Device authorization {field_name} contains invalid or control characters",
            code="invalid_response",
        )
    return value


def _validate_device_verification_uri(raw: str, *, field_name: str) -> str:
    value = raw.strip()
    if not value or len(value) > 2_048 or any(ch.isspace() for ch in value) or _has_control_or_ansi_chars(value):
        raise OAuthKeeperError(
            f"Device authorization {field_name} must be a valid HTTPS URL without whitespace or control characters",
            code="invalid_response",
        )
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise OAuthKeeperError(
            f"Device authorization {field_name} is not a valid URL",
            code="invalid_response",
        ) from exc
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise OAuthKeeperError(
            f"Device authorization {field_name} must use a credential-free https:// URL",
            code="invalid_response",
        )
    return value


def parse_retry_after(header_value: str | None, *, now: float | None = None) -> float | None:
    """Parse RFC 9110 `Retry-After` (delta-seconds or HTTP-date) without artificial sub-second caps."""

    if not header_value or not isinstance(header_value, str):
        return None
    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_parse_retry_after", None) if nerve is not None else None
    if callable(native_fn):
        res = native_fn(header_value, float(now) if now is not None else None)
        return float(res) if res is not None else None

    raw = header_value.strip()
    if not raw:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        delta = float(raw)
        return max(0.0, min(MAX_RETRY_AFTER_SECONDS, delta))
    # Reject signed digit tokens in HTTP-dates (e.g. "+6", "08:+4:37", "-500") matching Rust RFC 9110 parser.
    tokens = raw.split()
    if len(tokens) < 4:
        return None
    for idx, tok in enumerate(tokens):
        is_tz = idx == len(tokens) - 1
        if is_tz and re.fullmatch(r"[+-]\d{4}", tok):
            continue
        if is_tz and re.fullmatch(r"[+-]\d+", tok):
            return None
        if "+" in tok:
            return None
        if ":" in tok and not re.fullmatch(r"\d{2}:\d{2}:\d{2}", tok):
            return None
    try:
        target_dt = parsedate_to_datetime(raw)
    except TypeError, ValueError, IndexError:
        return None
    if target_dt is None:
        return None
    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=UTC)
    now_ts = time.time() if now is None else float(now)
    target_ts = target_dt.timestamp()
    return max(0.0, min(MAX_RETRY_AFTER_SECONDS, target_ts - now_ts))


def pkce_s256_challenge(verifier: str) -> str:
    """Compute RFC 7636 PKCE S256 challenge (`BASE64URL-NO-PAD(SHA-256(verifier))`)."""

    if not isinstance(verifier, str):
        raise OAuthKeeperError("PKCE verifier must be a string", code="invalid_pkce_verifier")
    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_pkce_s256_challenge", None) if nerve is not None else None
    if callable(native_fn):
        try:
            return str(native_fn(verifier))
        except ValueError as exc:
            raise OAuthKeeperError(str(exc), code="invalid_pkce_verifier") from None

    if not (43 <= len(verifier) <= 128) or not re.fullmatch(r"[A-Za-z0-9._~-]+", verifier):
        raise OAuthKeeperError(
            "PKCE code_verifier must be 43..=128 RFC 7636 unreserved ASCII characters",
            code="invalid_pkce_verifier",
        )
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(verifier: str, expected_challenge: str) -> bool:
    """Constant-time verification of an RFC 7636 PKCE S256 verifier against a challenge."""

    if not isinstance(verifier, str) or not isinstance(expected_challenge, str):
        return False
    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_verify_pkce_s256", None) if nerve is not None else None
    if callable(native_fn):
        return bool(native_fn(verifier, expected_challenge))
    try:
        actual = pkce_s256_challenge(verifier)
    except OAuthKeeperError:
        return False
    return hmac.compare_digest(actual, expected_challenge)


def _header_ci(headers: Mapping[str, str], name: str) -> str | None:
    needle = name.casefold()
    for key, val in headers.items():
        if key.casefold() == needle:
            return val
    return None


class CancellationToken:
    """Thread-safe cancellation fence with monotonic generation tracking (Rust-backed when available)."""

    def __init__(self, *, generation: int = 1) -> None:
        nerve = _load_native_nerve()
        native_cls = getattr(nerve, "AegisCancellationToken", None) if nerve is not None else None
        self._native: Any | None = native_cls(int(generation)) if native_cls is not None else None
        self._generation = int(generation)
        self._event = threading.Event()
        self._lock = threading.Lock()

    @property
    def generation(self) -> int:
        if self._native is not None:
            return int(self._native.generation)
        with self._lock:
            return self._generation

    @property
    def is_cancelled(self) -> bool:
        if self._native is not None:
            return bool(self._native.is_cancelled)
        return self._event.is_set()

    def cancel(self) -> int:
        if self._native is not None:
            return int(self._native.cancel())
        with self._lock:
            self._generation += 1
            self._event.set()
            return self._generation

    def reset_for_new_attempt(self) -> int:
        if self._native is not None:
            return int(self._native.reset_for_new_attempt())
        with self._lock:
            self._generation += 1
            self._event.clear()
            return self._generation

    def is_stale(self, observed_generation: int) -> bool:
        if self._native is not None:
            return bool(self._native.is_stale(int(observed_generation)))
        with self._lock:
            return self._event.is_set() or self._generation != observed_generation

    def wait_or_cancel(self, seconds: float) -> bool:
        """Sleep up to `seconds`; return True if cancelled early."""
        raw = float(seconds)
        max_wait = min(365.0 * 86400.0, max(1.0, float(getattr(threading, "TIMEOUT_MAX", 365.0 * 86400.0)) - 1.0))
        clamped = 0.0 if not math.isfinite(raw) or raw <= 0.0 else min(raw, max_wait)
        if self._native is not None:
            return bool(self._native.wait_or_cancel(clamped))
        return self._event.wait(clamped)


class InFlightRegistry:
    """RAII in-process per-key single-flight lock registry (Rust-backed when available)."""

    def __init__(self) -> None:
        nerve = _load_native_nerve()
        native_cls = getattr(nerve, "AegisInFlightRegistry", None) if nerve is not None else None
        self._native: Any | None = native_cls() if native_cls is not None else None
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}

    @contextlib.contextmanager
    def acquire(self, key: str) -> Iterator[None]:
        if self._native is not None:
            guard = self._native.acquire(str(key))
            try:
                yield
            finally:
                guard.release()
            return
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
        lock.acquire()
        try:
            yield
        finally:
            lock.release()


@contextlib.contextmanager
def cross_process_file_lock(lock_path: Path, *, timeout_seconds: float = 30.0) -> Iterator[None]:
    """Portable cross-process exclusive advisory lock (Rust `File::try_lock` fast path + Python fallback)."""

    nerve = _load_native_nerve()
    native_cls = getattr(nerve, "AegisCrossProcessFileLock", None) if nerve is not None else None
    if native_cls is not None:
        try:
            guard = native_cls(str(lock_path), float(timeout_seconds))
        except RuntimeError as exc:
            err_msg = str(exc)
            err_code = "lock_error"
            try:
                parsed = json.loads(err_msg)
                if isinstance(parsed, dict):
                    err_code = str(parsed.get("code") or err_code)
                    err_msg = str(parsed.get("message") or err_msg)
            except ValueError:
                pass
            raise OAuthKeeperError(err_msg, code=err_code) from None
        try:
            yield
        finally:
            guard.release()
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.is_symlink():
        raise OAuthKeeperError("Refusing to follow symlink for private auth state", code="symlink_forbidden")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", -1):
            raise OAuthKeeperError(
                "Refusing to follow symlink for private auth state", code="symlink_forbidden"
            ) from exc
        raise OAuthKeeperError(f"Failed to open lock file: {exc}", code="lock_io_error") from exc
    deadline = time.monotonic() + max(0.1, min(86_400.0, float(timeout_seconds)))
    try:
        if os.name == "nt":
            import msvcrt

            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\x00")
            while True:
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK, None}:
                        raise
                    if time.monotonic() >= deadline:
                        raise OAuthKeeperError(
                            "Timed out acquiring cross-process token lock",
                            code="lock_timeout",
                        ) from exc
                    time.sleep(0.01)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise OAuthKeeperError(
                            "Timed out acquiring cross-process token lock",
                            code="lock_timeout",
                        ) from exc
                    time.sleep(0.01)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _atomic_write_bytes_python(target: Path, encoded: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting private JSON")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
        if os.name != "nt":
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_private_json(target: Path, payload: Mapping[str, Any]) -> None:
    """Write JSON atomically with `0o600` permissions, `fsync`, `.bak` preservation, `os.replace`, and POSIX dir fsync."""

    encoded_str = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_atomic_write_private_json", None) if nerve is not None else None
    if callable(native_fn):
        native_fn(str(target), encoded_str)
        return

    if target.is_symlink():
        raise OSError("Refusing to follow symlink for private auth state")
    bak_path = target.with_name(f"{target.name}.bak")
    if bak_path.is_symlink():
        raise OSError("Refusing to follow symlink for private auth state")
    if target.is_file():
        with contextlib.suppress(OSError, ValueError):
            prev_raw = target.read_bytes()
            prev_obj = json.loads(prev_raw.decode("utf-8"))
            if isinstance(prev_obj, dict):
                _atomic_write_bytes_python(bak_path, prev_raw)
    _atomic_write_bytes_python(target, encoded_str.encode("utf-8"))


def quarantine_corrupt_file(path: Path) -> Path | None:
    """Move a corrupt metadata/envelope file aside instead of silently deleting evidence."""

    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_quarantine_corrupt_file", None) if nerve is not None else None
    if callable(native_fn):
        res = native_fn(str(path))
        return Path(res) if isinstance(res, str) else None

    if path.is_symlink() or not path.is_file():
        return None
    stamp = int(time.time() * 1000)
    quarantined = path.with_name(f"{path.name}.corrupt.{stamp}")
    try:
        os.replace(path, quarantined)
        return quarantined
    except OSError:
        return None


def read_private_json_or_quarantine(path: Path) -> dict[str, Any]:
    """Read JSON state safely, quarantining corrupt payloads and recovering from `.bak` when valid."""

    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_read_private_json_or_quarantine", None) if nerve is not None else None
    if callable(native_fn):
        raw_json = native_fn(str(path))
        decoded = json.loads(raw_json)
        return dict(decoded) if isinstance(decoded, dict) else {}

    if path.is_symlink() or not path.is_file():
        return {}
    try:
        raw = path.read_text(encoding="utf-8")
        decoded = json.loads(raw)
        if not isinstance(decoded, dict):
            raise ValueError("expected JSON object")
        return dict(decoded)
    except Exception as exc:
        if exc.__class__.__name__ in {"InvalidTag", "JSONDecodeError", "UnicodeDecodeError"} or isinstance(
            exc, (ValueError, OSError)
        ):
            quarantine_corrupt_file(path)
            bak_path = path.with_name(f"{path.name}.bak")
            if not bak_path.is_symlink() and bak_path.is_file():
                try:
                    bak_raw = bak_path.read_text(encoding="utf-8")
                    bak_decoded = json.loads(bak_raw)
                    if isinstance(bak_decoded, dict):
                        _atomic_write_bytes_python(
                            path,
                            json.dumps(bak_decoded, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
                                "utf-8"
                            ),
                        )
                        return dict(bak_decoded)
                except Exception:
                    quarantine_corrupt_file(bak_path)
            return {}
        raise


def parse_manual_callback_url(
    callback_url: str,
    *,
    expected_state: str,
    expected_issuer: str | None = None,
    require_issuer: bool = False,
) -> str:
    """Extract and validate an OAuth authorization code from a pasted loopback callback URL."""

    if not isinstance(callback_url, str) or not callback_url.strip():
        raise OAuthKeeperError("Callback URL is required", code="invalid_callback")
    if any(ch in callback_url for ch in ("\r", "\n", "\x00")):
        raise OAuthKeeperError("Callback URL contains forbidden control characters", code="invalid_callback")

    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_parse_manual_callback_url", None) if nerve is not None else None
    if callable(native_fn):
        res = json.loads(native_fn(callback_url, expected_state, expected_issuer, bool(require_issuer)))
        if res.get("ok"):
            return str(res["code"])
        raise OAuthKeeperError(
            str(res.get("message") or "Invalid OAuth callback"),
            code=str(res.get("code") or "invalid_callback"),
        )

    parsed = urlsplit(callback_url.strip())
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise OAuthKeeperError("Callback URL must target a loopback host", code="invalid_callback")
    try:
        port = parsed.port
    except ValueError as exc:
        raise OAuthKeeperError("Callback URL port is invalid", code="invalid_callback") from exc
    if port is not None and not (1 <= port <= 65535):
        raise OAuthKeeperError("Callback URL port must be in [1, 65535]", code="invalid_callback")
    query = parse_qs(parsed.query, keep_blank_values=False)
    err = query.get("error", [None])[0]
    if err:
        raise OAuthKeeperError(f"Authorization server denied sign-in: {err}", code=err)
    state = query.get("state", [None])[0]
    if not state or not hmac.compare_digest(state, expected_state):
        raise OAuthKeeperError("OAuth callback state mismatch", code="state_mismatch")
    iss = query.get("iss", [None])[0]
    if require_issuer and not iss:
        raise OAuthKeeperError("OAuth callback missing required issuer", code="issuer_mismatch")
    if iss is not None and expected_issuer is not None and iss != expected_issuer:
        raise OAuthKeeperError("OAuth callback issuer mismatch", code="issuer_mismatch")
    code = query.get("code", [None])[0]
    if not code or len(code) > 4096:
        raise OAuthKeeperError("OAuth callback missing authorization code", code="missing_code")
    return code


def _is_valid_ssh_remote_target(target: str) -> bool:
    """Validate `[user@]host` or `[user@][ipv6]` identically to Rust `auth_keeper::is_valid_ssh_remote_target`."""

    if not target or len(target) > 253 or target.startswith("-") or not target.isascii():
        return False
    if "@" in target:
        user, host = target.split("@", 1)
        if "@" in host:
            return False
        if not user or user.startswith("-") or not all(ch.isalnum() or ch in "._-" for ch in user):
            return False
    else:
        host = target
    if not host or host.startswith("-"):
        return False
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        return bool(inner) and ":" in inner and all(ch in "0123456789abcdefABCDEF:." for ch in inner)
    return all(ch.isalnum() or ch in "._-" for ch in host)


def build_ssh_port_forward_hint(port: int, *, remote_host: str = "remote-host.example") -> str:
    """Return a clean SSH local port-forwarding command for headless OAuth loopback sign-in."""

    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be in [1, 65535]")
    host_clean = remote_host.strip()
    if not _is_valid_ssh_remote_target(host_clean):
        raise ValueError("remote_host contains invalid characters")
    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_build_ssh_port_forward_hint", None) if nerve is not None else None
    if callable(native_fn):
        return str(native_fn(port, host_clean))
    return f"ssh -N -L {port}:127.0.0.1:{port} {host_clean}"


@dataclass(frozen=True, slots=True)
class DeviceAuthorizationPrompt:
    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None
    expires_in: int
    interval: int


@dataclass(frozen=True, slots=True)
class TokenRecord:
    access_token: str
    refresh_token: str | None
    expires_at: float
    token_generation: int


@dataclass(frozen=True, slots=True)
class RefreshOutcome:
    record: TokenRecord
    absorbed_from_peer: bool
    upstream_calls: int


class OAuthTokenKeeper:
    """Two-tier single-flight OAuth token keeper with absorb-before-rotate and persistent backoff."""

    def __init__(
        self,
        *,
        state_dir: Path,
        secret_store: KeeperSecretStore,
        requester: KeeperHttpRequester,
        proactive_lead_seconds: float = PROACTIVE_REFRESH_LEAD_SECONDS,
        generic_backoff_seconds: float = GENERIC_BACKOFF_SECONDS,
        rotated_backoff_seconds: float = ROTATED_TOKEN_BACKOFF_SECONDS,
        max_refreshes_per_provider_per_cycle: int = MAX_REFRESHES_PER_PROVIDER_PER_CYCLE,
    ) -> None:
        self._state_dir = state_dir.resolve()
        self._state_dir.mkdir(parents=True, exist_ok=True)
        self._secret_store = secret_store
        self._requester = requester
        self._proactive_lead = float(proactive_lead_seconds)
        self._generic_backoff = float(generic_backoff_seconds)
        self._rotated_backoff = float(rotated_backoff_seconds)
        self._max_per_cycle = max(1, int(max_refreshes_per_provider_per_cycle))
        self._in_flight = InFlightRegistry()
        self._cycle_lock = threading.Lock()
        self._cycle_counts: dict[str, int] = {}

    @staticmethod
    def _compute_secret_ref_v2(provider_kind: str, account_id: str) -> str:
        pk_bytes = provider_kind.encode("utf-8")
        aid_bytes = account_id.encode("utf-8")
        framed = (
            b"aegis-oauth-secret-ref-v2:"
            + f"{len(pk_bytes)}:".encode("ascii")
            + pk_bytes
            + f"{len(aid_bytes)}:".encode("ascii")
            + aid_bytes
        )
        digest = hashlib.sha256(framed).hexdigest()[:24]
        return f"os-keyring:oauth-keeper:{digest}"

    @staticmethod
    def secret_ref(provider_kind: str, account_id: str) -> str:
        nerve = _load_native_nerve()
        native_fn = getattr(nerve, "aegis_auth_secret_ref", None) if nerve is not None else None
        if callable(native_fn):
            # Guard against a stale prebuilt native wheel that predates v2 length-prefixed framing.
            expected_probe = OAuthTokenKeeper._compute_secret_ref_v2("a:b", "c")
            if str(native_fn("a:b", "c")) == expected_probe:
                return str(native_fn(provider_kind, account_id))
        return OAuthTokenKeeper._compute_secret_ref_v2(provider_kind, account_id)

    def _meta_path(self, provider_kind: str, account_id: str) -> Path:
        digest = self.secret_ref(provider_kind, account_id).rsplit(":", 1)[-1]
        return self._state_dir / f"meta_{digest}.json"

    def _lock_path(self, provider_kind: str, account_id: str) -> Path:
        digest = self.secret_ref(provider_kind, account_id).rsplit(":", 1)[-1]
        return self._state_dir / ".locks" / f"refresh_{digest}.lock"

    def reset_cycle_budget(self) -> None:
        with self._cycle_lock:
            self._cycle_counts.clear()

    def seed_token(
        self,
        *,
        provider_kind: str,
        account_id: str,
        access_token: str,
        refresh_token: str | None,
        expires_at: float,
        token_generation: int = 1,
        minted_at: float | None = None,
    ) -> TokenRecord:
        ref = self.secret_ref(provider_kind, account_id)
        updated_ts = time.time() if minted_at is None else float(minted_at)
        secret_payload = json.dumps(
            {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": float(expires_at),
                "token_generation": int(token_generation),
            },
            separators=(",", ":"),
        )
        self._secret_store.store(ref, secret_payload)
        atomic_write_private_json(
            self._meta_path(provider_kind, account_id),
            {
                "provider_kind": provider_kind,
                "account_id": account_id,
                "token_generation": int(token_generation),
                "expires_at": float(expires_at),
                "minted_at": float(minted_at) if minted_at is not None else None,
                "cooldown_until": None,
                "failure_tier": None,
                "updated_at": updated_ts,
            },
        )
        return TokenRecord(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=float(expires_at),
            token_generation=int(token_generation),
        )

    def read_token(self, provider_kind: str, account_id: str) -> TokenRecord | None:
        ref = self.secret_ref(provider_kind, account_id)
        raw = self._secret_store.lookup(ref)
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            return None
        return TokenRecord(
            access_token=data["access_token"],
            refresh_token=data.get("refresh_token") if isinstance(data.get("refresh_token"), str) else None,
            expires_at=float(data.get("expires_at", 0.0)),
            token_generation=int(data.get("token_generation", 0)),
        )

    def read_metadata(self, provider_kind: str, account_id: str) -> dict[str, Any]:
        return read_private_json_or_quarantine(self._meta_path(provider_kind, account_id))

    def _is_fresh(self, rec: TokenRecord, meta_doc: Mapping[str, Any], ts: float) -> bool:
        minted = meta_doc.get("minted_at")
        minted_f = float(minted) if isinstance(minted, (int, float)) else None
        nerve = _load_native_nerve()
        native_fn = getattr(nerve, "aegis_auth_is_token_fresh", None) if nerve is not None else None
        if callable(native_fn):
            return bool(native_fn(float(rec.expires_at), minted_f, float(ts), self._proactive_lead))
        if rec.expires_at <= ts:
            return False
        effective_lead = self._proactive_lead
        if minted_f is not None:
            lifetime = rec.expires_at - minted_f
            if 0.0 < lifetime <= self._proactive_lead:
                effective_lead = lifetime * 0.25
        return rec.expires_at > ts + effective_lead

    def ensure_fresh_token(
        self,
        *,
        provider_kind: str,
        account_id: str,
        token_endpoint: str,
        client_id: str,
        now: float | None = None,
        force_refresh: bool = False,
        timeout: float = 15.0,
    ) -> RefreshOutcome:
        """Return a valid access token using two-tier single-flight locking + absorb-before-rotate."""

        key = f"{provider_kind}:{account_id}"
        observed_now = time.time() if now is None else float(now)
        initial = self.read_token(provider_kind, account_id)
        initial_meta = self.read_metadata(provider_kind, account_id)

        if initial is not None and not force_refresh and self._is_fresh(initial, initial_meta, observed_now):
            return RefreshOutcome(record=initial, absorbed_from_peer=False, upstream_calls=0)

        initial_gen = initial.token_generation if initial is not None else 0
        nerve = _load_native_nerve()
        eval_pre_fn = getattr(nerve, "aegis_auth_evaluate_pre_refresh", None) if nerve is not None else None
        classify_fn = getattr(nerve, "aegis_auth_classify_refresh_response", None) if nerve is not None else None

        with self._in_flight.acquire(key), cross_process_file_lock(self._lock_path(provider_kind, account_id)):
            current_now = time.time() if now is None else float(now)
            # Absorb-before-rotate: re-read store AFTER acquiring both locks!
            latest = self.read_token(provider_kind, account_id)
            meta = self.read_metadata(provider_kind, account_id)
            if latest is None:
                raise OAuthKeeperError("No stored OAuth token for account", code="missing_token")

            minted = meta.get("minted_at")
            minted_f = float(minted) if isinstance(minted, (int, float)) else None
            cooldown_until = meta.get("cooldown_until")
            cooldown_f = float(cooldown_until) if isinstance(cooldown_until, (int, float)) else None
            failure_tier = str(meta.get("failure_tier")) if meta.get("failure_tier") is not None else None

            if callable(eval_pre_fn):
                pre_decision = cast(
                    dict[str, Any],
                    json.loads(
                        eval_pre_fn(
                            float(latest.expires_at),
                            max(0, int(latest.token_generation)),
                            max(0, int(initial_gen)),
                            bool(latest.refresh_token),
                            minted_f,
                            cooldown_f,
                            failure_tier,
                            float(current_now),
                            self._proactive_lead,
                            bool(force_refresh),
                        )
                    ),
                )
                action = pre_decision.get("action")
                if action == "absorb_from_peer":
                    return RefreshOutcome(record=latest, absorbed_from_peer=True, upstream_calls=0)
                if action == "in_cooldown":
                    raise OAuthKeeperError(
                        "OAuth refresh is in persistent backoff cooldown",
                        code=str(pre_decision.get("code") or "cooldown"),
                        retry_after_seconds=float(pre_decision.get("remaining_seconds", 0.0)),
                    )
                if action == "missing_refresh_token":
                    raise OAuthKeeperError("Refresh token unavailable", code="missing_refresh_token")
            else:
                if latest.token_generation > initial_gen and latest.expires_at > current_now:
                    return RefreshOutcome(record=latest, absorbed_from_peer=True, upstream_calls=0)
                if not force_refresh and self._is_fresh(latest, meta, current_now):
                    return RefreshOutcome(record=latest, absorbed_from_peer=True, upstream_calls=0)
                if cooldown_f is not None and cooldown_f > current_now:
                    raise OAuthKeeperError(
                        "OAuth refresh is in persistent backoff cooldown",
                        code=str(failure_tier or "cooldown"),
                        retry_after_seconds=cooldown_f - current_now,
                    )
                if not latest.refresh_token:
                    raise OAuthKeeperError("Refresh token unavailable", code="missing_refresh_token")

            assert latest.refresh_token is not None
            with self._cycle_lock:
                used = self._cycle_counts.get(provider_kind, 0)
                if used >= self._max_per_cycle:
                    raise OAuthKeeperError(
                        "Per-provider refresh cycle cap reached",
                        code="cycle_cap_exceeded",
                    )
                self._cycle_counts[provider_kind] = used + 1

            form_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": latest.refresh_token,
                    "client_id": client_id,
                }
            ).encode("utf-8")
            resp = self._requester(
                "POST",
                token_endpoint,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                form_body,
                timeout,
            )

            if callable(classify_fn):
                decision = cast(
                    dict[str, Any],
                    json.loads(
                        classify_fn(
                            int(resp.status),
                            _header_ci(resp.headers, "Retry-After"),
                            bytes(resp.body),
                            float(current_now),
                            self._generic_backoff,
                            self._rotated_backoff,
                            max(0, int(latest.token_generation)),
                            latest.refresh_token,
                        )
                    ),
                )
                if decision.get("outcome") == "backoff":
                    self._persist_backoff(
                        provider_kind,
                        account_id,
                        latest,
                        str(decision["failure_tier"]),
                        float(decision["cooldown_until"]),
                    )
                    raise OAuthKeeperError(
                        str(decision["message"]),
                        code=str(decision["error_code"]),
                        retry_after_seconds=float(decision["retry_after_seconds"]),
                    )
                updated = self.seed_token(
                    provider_kind=provider_kind,
                    account_id=account_id,
                    access_token=str(decision["access_token"]),
                    refresh_token=str(decision["refresh_token"]),
                    expires_at=float(decision["expires_at"]),
                    token_generation=int(decision["token_generation"]),
                    minted_at=float(decision["minted_at"]),
                )
                return RefreshOutcome(record=updated, absorbed_from_peer=False, upstream_calls=1)

            if resp.status in {429, 503}:
                retry_s = parse_retry_after(_header_ci(resp.headers, "Retry-After"), now=current_now)
                backoff_s = max(self._generic_backoff, retry_s or 0.0)
                self._persist_backoff(provider_kind, account_id, latest, "rate_limited", current_now + backoff_s)
                raise OAuthKeeperError(
                    f"Upstream token endpoint rate limited ({resp.status})",
                    code="rate_limited",
                    retry_after_seconds=backoff_s,
                )

            if resp.status >= 400:
                err_code = _extract_oauth_error_code(resp.body) or f"http_{resp.status}"
                if err_code in {"invalid_grant", "rotated_token"}:
                    self._persist_backoff(
                        provider_kind,
                        account_id,
                        latest,
                        "rotated_token",
                        current_now + self._rotated_backoff,
                    )
                    raise OAuthKeeperError(
                        "Refresh token was revoked or already rotated; re-authentication required",
                        code="invalid_grant",
                        retry_after_seconds=self._rotated_backoff,
                    )
                self._persist_backoff(
                    provider_kind,
                    account_id,
                    latest,
                    "generic",
                    current_now + self._generic_backoff,
                )
                raise OAuthKeeperError(
                    f"OAuth token refresh failed ({err_code})",
                    code=err_code,
                    retry_after_seconds=self._generic_backoff,
                )

            try:
                parsed = json.loads(resp.body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                self._persist_backoff(provider_kind, account_id, latest, "generic", current_now + self._generic_backoff)
                raise OAuthKeeperError("Token endpoint returned invalid JSON", code="invalid_response") from exc

            new_access = parsed.get("access_token") if isinstance(parsed, dict) else None
            if not isinstance(new_access, str) or not new_access.strip():
                self._persist_backoff(provider_kind, account_id, latest, "generic", current_now + self._generic_backoff)
                raise OAuthKeeperError("Token endpoint omitted access_token", code="invalid_response")

            new_refresh = parsed.get("refresh_token")
            effective_refresh = (
                new_refresh if isinstance(new_refresh, str) and new_refresh.strip() else latest.refresh_token
            )
            expires_in = parsed.get("expires_in", 3600)
            lifetime = float(expires_in) if isinstance(expires_in, (int, float)) and expires_in > 0 else 3600.0
            next_gen = latest.token_generation + 1
            updated = self.seed_token(
                provider_kind=provider_kind,
                account_id=account_id,
                access_token=new_access,
                refresh_token=effective_refresh,
                expires_at=current_now + lifetime,
                token_generation=next_gen,
                minted_at=current_now,
            )
            return RefreshOutcome(record=updated, absorbed_from_peer=False, upstream_calls=1)

    def _persist_backoff(
        self,
        provider_kind: str,
        account_id: str,
        latest: TokenRecord,
        failure_tier: str,
        cooldown_until: float,
    ) -> None:
        meta_path = self._meta_path(provider_kind, account_id)
        existing_meta = read_private_json_or_quarantine(meta_path)
        minted = existing_meta.get("minted_at")
        atomic_write_private_json(
            meta_path,
            {
                "provider_kind": provider_kind,
                "account_id": account_id,
                "token_generation": latest.token_generation,
                "expires_at": latest.expires_at,
                "minted_at": float(minted) if isinstance(minted, (int, float)) else None,
                "cooldown_until": float(cooldown_until),
                "failure_tier": failure_tier,
                "updated_at": time.time(),
            },
        )

    def start_device_flow(
        self,
        *,
        device_authorization_endpoint: str,
        client_id: str,
        scopes: Sequence[str] = (),
        timeout: float = 15.0,
    ) -> DeviceAuthorizationPrompt:
        """Initiate RFC 8628 Device Authorization Grant."""

        if not client_id.strip():
            raise OAuthKeeperError("RFC 8628 device flow requires a client_id", code="client_id_required")
        params: dict[str, str] = {"client_id": client_id.strip()}
        if scopes:
            params["scope"] = " ".join(s.strip() for s in scopes if s.strip())
        resp = self._requester(
            "POST",
            device_authorization_endpoint,
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            urlencode(params).encode("utf-8"),
            timeout,
        )

        nerve = _load_native_nerve()
        native_fn = getattr(nerve, "aegis_auth_validate_device_auth_prompt", None) if nerve is not None else None
        if callable(native_fn):
            parsed_res = cast(dict[str, Any], json.loads(native_fn(int(resp.status), bytes(resp.body))))
            if not parsed_res.get("ok"):
                raise OAuthKeeperError(
                    str(parsed_res.get("message") or "Device authorization failed"),
                    code=str(parsed_res.get("code") or "invalid_response"),
                )
            p = cast(dict[str, Any], parsed_res["prompt"])
            verification_uri = _validate_device_verification_uri(
                str(p["verification_uri"]), field_name="verification_uri"
            )
            raw_complete = p.get("verification_uri_complete")
            verification_uri_complete = (
                _validate_device_verification_uri(str(raw_complete), field_name="verification_uri_complete")
                if raw_complete is not None
                else None
            )
            device_code = _validate_device_prompt_token(str(p["device_code"]), field_name="device_code")
            user_code = _validate_device_prompt_token(str(p["user_code"]), field_name="user_code")
            return DeviceAuthorizationPrompt(
                device_code=device_code,
                user_code=user_code,
                verification_uri=verification_uri,
                verification_uri_complete=verification_uri_complete,
                expires_in=int(p["expires_in"]),
                interval=int(p["interval"]),
            )

        if resp.status >= 400:
            code = _extract_oauth_error_code(resp.body) or f"http_{resp.status}"
            raise OAuthKeeperError(f"Device authorization request failed ({code})", code=code)
        try:
            data = json.loads(resp.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise OAuthKeeperError(
                "Device authorization endpoint returned invalid JSON", code="invalid_response"
            ) from exc
        if not isinstance(data, dict):
            raise OAuthKeeperError("Device authorization response must be a JSON object", code="invalid_response")
        for req_key in ("device_code", "user_code", "verification_uri"):
            if not isinstance(data.get(req_key), str) or not data[req_key].strip():
                raise OAuthKeeperError(f"Device authorization response missing {req_key}", code="invalid_response")
        verification_uri = _validate_device_verification_uri(data["verification_uri"], field_name="verification_uri")
        raw_complete_fb = data.get("verification_uri_complete")
        if raw_complete_fb is not None and not isinstance(raw_complete_fb, str):
            raise OAuthKeeperError(
                "Device authorization verification_uri_complete must be a string", code="invalid_response"
            )
        verification_uri_complete = (
            _validate_device_verification_uri(raw_complete_fb, field_name="verification_uri_complete")
            if isinstance(raw_complete_fb, str) and raw_complete_fb.strip()
            else None
        )
        device_code = _validate_device_prompt_token(data["device_code"], field_name="device_code")
        user_code = _validate_device_prompt_token(data["user_code"], field_name="user_code")
        return DeviceAuthorizationPrompt(
            device_code=device_code,
            user_code=user_code,
            verification_uri=verification_uri,
            verification_uri_complete=verification_uri_complete,
            expires_in=max(30, int(data.get("expires_in", 600))),
            interval=max(1, int(data.get("interval", 5))),
        )

    def poll_device_token(
        self,
        *,
        provider_kind: str,
        account_id: str,
        token_endpoint: str,
        client_id: str,
        prompt: DeviceAuthorizationPrompt,
        cancel_token: CancellationToken | None = None,
        timeout: float = 15.0,
        sleep_fn: Callable[[float], bool] | None = None,
    ) -> TokenRecord:
        """Poll RFC 8628 token endpoint honoring `authorization_pending`, `slow_down`, and cancellation."""

        deadline = time.monotonic() + prompt.expires_in
        interval = float(prompt.interval)
        gen = cancel_token.generation if cancel_token is not None else 0
        wait_fn = sleep_fn or (
            cancel_token.wait_or_cancel if cancel_token is not None else (lambda s: (time.sleep(s), False)[1])
        )
        nerve = _load_native_nerve()
        step_fn = getattr(nerve, "aegis_auth_device_flow_poll_step", None) if nerve is not None else None

        while time.monotonic() < deadline:
            is_stale = cancel_token is not None and cancel_token.is_stale(gen)
            if is_stale:
                raise OAuthKeeperError("Device authorization cancelled", code="cancelled")
            body = urlencode(
                {
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": prompt.device_code,
                    "client_id": client_id.strip(),
                }
            ).encode("utf-8")
            resp = self._requester(
                "POST",
                token_endpoint,
                {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                body,
                timeout,
            )

            if callable(step_fn):
                decision = cast(
                    dict[str, Any],
                    json.loads(
                        step_fn(
                            int(resp.status),
                            bytes(resp.body),
                            float(interval),
                            float(time.monotonic()),
                            float(deadline),
                            bool(cancel_token is not None and cancel_token.is_stale(gen)),
                        )
                    ),
                )
                action = decision.get("action")
                if action == "complete":
                    access_token = str(decision["access_token"])
                    refresh_token = (
                        str(decision["refresh_token"]) if decision.get("refresh_token") is not None else None
                    )
                    expires_in = float(decision["expires_in"])
                    key = f"{provider_kind}:{account_id}"
                    with (
                        self._in_flight.acquire(key),
                        cross_process_file_lock(self._lock_path(provider_kind, account_id)),
                    ):
                        prev = self.read_token(provider_kind, account_id)
                        next_gen = (prev.token_generation + 1) if prev is not None else 1
                        now_ts = time.time()
                        return self.seed_token(
                            provider_kind=provider_kind,
                            account_id=account_id,
                            access_token=access_token,
                            refresh_token=refresh_token,
                            expires_at=now_ts + max(60.0, expires_in),
                            token_generation=next_gen,
                            minted_at=now_ts,
                        )
                if action == "wait":
                    interval = float(decision["next_interval"])
                    if wait_fn(float(decision["sleep_seconds"])):
                        raise OAuthKeeperError("Device authorization cancelled", code="cancelled")
                    continue
                raise OAuthKeeperError(
                    str(decision.get("message") or "Device authorization error"),
                    code=str(decision.get("code") or "device_error"),
                )

            if resp.status == 200:
                try:
                    parsed = json.loads(resp.body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise OAuthKeeperError(
                        "Device token endpoint returned invalid JSON", code="invalid_response"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise OAuthKeeperError("Device token response must be a JSON object", code="invalid_response")
                access_token = parsed.get("access_token")
                if not isinstance(access_token, str) or not access_token.strip():
                    raise OAuthKeeperError("Device token response missing access_token", code="invalid_response")
                refresh_token = parsed.get("refresh_token") if isinstance(parsed.get("refresh_token"), str) else None
                expires_in = float(parsed.get("expires_in", 3600))
                key = f"{provider_kind}:{account_id}"
                with self._in_flight.acquire(key), cross_process_file_lock(self._lock_path(provider_kind, account_id)):
                    prev = self.read_token(provider_kind, account_id)
                    next_gen = (prev.token_generation + 1) if prev is not None else 1
                    now_ts = time.time()
                    return self.seed_token(
                        provider_kind=provider_kind,
                        account_id=account_id,
                        access_token=access_token,
                        refresh_token=refresh_token,
                        expires_at=now_ts + max(60.0, expires_in),
                        token_generation=next_gen,
                        minted_at=now_ts,
                    )
            err = _extract_oauth_error_code(resp.body) or f"http_{resp.status}"
            if err == "authorization_pending":
                if wait_fn(interval):
                    raise OAuthKeeperError("Device authorization cancelled", code="cancelled")
                continue
            if err == "slow_down":
                interval += 5.0
                if wait_fn(interval):
                    raise OAuthKeeperError("Device authorization cancelled", code="cancelled")
                continue
            if err in {"access_denied", "expired_token"}:
                raise OAuthKeeperError(f"Device authorization failed: {err}", code=err)
            raise OAuthKeeperError(f"Device token polling error: {err}", code=err)
        raise OAuthKeeperError("Device code expired", code="expired_token")


def _extract_oauth_error_code(body: bytes) -> str | None:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except UnicodeDecodeError, ValueError:
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
        return parsed["error"].strip()
    return None


@dataclass(frozen=True, slots=True)
class CliDelegatedSyncResult:
    managed_id: str
    token_generation: int
    activated: bool
    pruned_previous_id: str | None


def sync_cli_delegated_credential(
    *,
    cli_binary: str,
    login_args: Sequence[str],
    token_value: str,
    managed_namespace: str,
    token_generation: int,
    previous_generation: int,
    previous_managed_id: str | None = None,
    runner: Callable[[Sequence[str], str, float], tuple[int, str, str]] | None = None,
    timeout_seconds: float = 15.0,
) -> CliDelegatedSyncResult:
    """Clean-room CLI-delegated stdin sync (never passes tokens in argv/env; activate-before-prune)."""

    nerve = _load_native_nerve()
    validate_fn = getattr(nerve, "aegis_auth_validate_cli_delegated_sync", None) if nerve is not None else None
    if callable(validate_fn):
        res = cast(
            dict[str, Any],
            json.loads(
                validate_fn(
                    str(cli_binary),
                    [str(a) for a in login_args],
                    str(token_value),
                    str(managed_namespace),
                    int(token_generation),
                    int(previous_generation),
                )
            ),
        )
        if not res.get("ok"):
            raise OAuthKeeperError(
                str(res.get("message") or "CLI delegated sync validation failed"),
                code=str(res.get("code") or "invalid_cli_sync"),
            )
        managed_id = str(res["managed_id"])
    else:
        if not cli_binary.strip() or "\x00" in cli_binary:
            raise OAuthKeeperError("CLI binary path is invalid", code="invalid_cli_binary")
        if not token_value or "\x00" in token_value:
            raise OAuthKeeperError("Delegated token value is invalid", code="invalid_token")
        if token_value in cli_binary:
            raise OAuthKeeperError("Secrets must never be placed in CLI argv", code="secret_in_argv")
        if token_generation <= previous_generation:
            raise OAuthKeeperError("Stale token_generation rejected by supersession guard", code="superseded")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", managed_namespace):
            raise OAuthKeeperError("Invalid managed_namespace", code="invalid_namespace")
        for arg in login_args:
            if token_value in arg:
                raise OAuthKeeperError("Secrets must never be placed in CLI argv", code="secret_in_argv")
        managed_id = f"aegis-managed:{managed_namespace}:gen-{token_generation}"

    cmd = [cli_binary, *login_args]

    def _default_run(argv: Sequence[str], stdin_data: str, timeout: float) -> tuple[int, str, str]:
        proc = subprocess.run(
            list(argv),
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return (proc.returncode, proc.stdout, proc.stderr)

    exec_fn = runner or _default_run
    rc, _stdout, _stderr = exec_fn(cmd, f"{token_value}\n", timeout_seconds)
    if rc != 0:
        raise OAuthKeeperError(f"CLI delegated credential activation failed (exit {rc})", code="cli_sync_failed")
    # Activate-before-prune: previous managed credential is only eligible for pruning AFTER exit 0
    return CliDelegatedSyncResult(
        managed_id=managed_id,
        token_generation=token_generation,
        activated=True,
        pruned_previous_id=previous_managed_id,
    )


def build_hardened_ssh_projection_command(
    *,
    ssh_target: str,
    remote_dir: str,
    artifact_name: str,
    token_generation: int,
    payload_sha256: str,
    strict_host_key_checking: Literal["yes", "accept-new"] = "yes",
    identity_file: str | None = None,
) -> tuple[list[str], str]:
    """Build hardened OpenSSH argv + atomic remote script with generation supersession & SHA-256 check."""

    if type(token_generation) is not int or token_generation < 1:
        raise OAuthKeeperError("token_generation must be positive", code="invalid_generation")

    nerve = _load_native_nerve()
    native_fn = getattr(nerve, "aegis_auth_build_hardened_ssh_projection", None) if nerve is not None else None
    if callable(native_fn):
        res = cast(
            dict[str, Any],
            json.loads(
                native_fn(
                    ssh_target,
                    remote_dir,
                    artifact_name,
                    token_generation,
                    payload_sha256,
                    strict_host_key_checking,
                    identity_file,
                )
            ),
        )
        if not res.get("ok"):
            raise OAuthKeeperError(
                str(res.get("message") or "Invalid SSH projection parameters"),
                code=str(res.get("code") or "invalid_ssh_projection"),
            )
        return ([str(x) for x in res["argv"]], str(res["remote_script"]))

    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._@:-]*", ssh_target):
        raise OAuthKeeperError("Invalid SSH target identifier", code="invalid_ssh_target")
    if not remote_dir.strip() or any(ch in remote_dir for ch in "\x00\n\r"):
        raise OAuthKeeperError("Invalid remote directory path", code="invalid_remote_dir")
    if artifact_name in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", artifact_name):
        raise OAuthKeeperError("Invalid remote artifact filename", code="invalid_artifact_name")
    if not re.fullmatch(r"[0-9a-f]{64}", payload_sha256):
        raise OAuthKeeperError("payload_sha256 must be 64 lowercase hex characters", code="invalid_digest")
    if strict_host_key_checking not in {"yes", "accept-new"}:
        raise OAuthKeeperError("StrictHostKeyChecking=no is strictly forbidden", code="insecure_ssh")
    if identity_file is not None and (
        not identity_file.strip() or identity_file.startswith("-") or any(ch in identity_file for ch in "\x00\n\r")
    ):
        raise OAuthKeeperError("Invalid SSH identity_file path", code="invalid_identity_file")

    ssh_argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "NumberOfPasswordPrompts=0",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ConnectTimeout=12",
        "-o",
        f"StrictHostKeyChecking={strict_host_key_checking}",
    ]
    if identity_file:
        ssh_argv.extend(["-i", identity_file])
    ssh_argv.extend(["--", ssh_target])

    q_dir = shlex.quote(remote_dir)
    q_name = shlex.quote(artifact_name)
    q_sha = shlex.quote(payload_sha256)
    remote_script = (
        "set -eu; umask 077; "
        "aegis_sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | awk '{print $1}'; "
        "else shasum -a 256 \"$1\" | awk '{print $1}'; fi; }; "
        f"DEST_DIR={q_dir}; "
        'case "$DEST_DIR" in "~") DEST_DIR="$HOME" ;; "~/"*) DEST_DIR="$HOME/${DEST_DIR#??}" ;; esac; '
        f'DEST_FILE="$DEST_DIR/"{q_name}; GEN_FILE="$DEST_FILE.gen"; '
        'LOCK_DIR="$DEST_DIR/.aegis_proj.lock"; '
        'mkdir -p "$DEST_DIR"; chmod 700 "$DEST_DIR"; '
        'TMP_DIR=$(mktemp -d "$DEST_DIR/.aegis_proj.XXXXXX"); '
        "GOT_LOCK=0; "
        'trap \'rm -rf "$TMP_DIR"; if [ "$GOT_LOCK" -eq 1 ]; then rmdir "$LOCK_DIR" 2>/dev/null || true; fi\' EXIT INT TERM; '
        'cat > "$TMP_DIR/payload"; chmod 600 "$TMP_DIR/payload"; '
        'PRE_SHA=$(aegis_sha256 "$TMP_DIR/payload"); '
        f'if [ "$PRE_SHA" != {q_sha} ]; then exit 42; fi; '
        'ATTEMPTS=0; while ! mkdir "$LOCK_DIR" 2>/dev/null; do '
        '  ATTEMPTS=$((ATTEMPTS + 1)); if [ "$ATTEMPTS" -ge 200 ]; then exit 45; fi; sleep 0.05; '
        "done; GOT_LOCK=1; "
        'CUR_GEN=0; if [ -f "$GEN_FILE" ]; then '
        "  RAW_GEN=$(tr -dc '0-9' < \"$GEN_FILE\"); CUR_GEN=${RAW_GEN:-0}; "
        "fi; "
        f"MY_GEN={token_generation}; "
        'if [ "$MY_GEN" -le "$CUR_GEN" ]; then '
        '  if [ -f "$DEST_FILE" ]; then '
        '    EXIST_SHA=$(aegis_sha256 "$DEST_FILE"); '
        f'    if [ "$EXIST_SHA" = {q_sha} ]; then exit 0; fi; '
        "  fi; "
        "  exit 43; "
        "fi; "
        "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$TMP_DIR/payload\" 2>/dev/null || true; "
        'mv -f "$TMP_DIR/payload" "$DEST_FILE"; '
        'POST_SHA=$(aegis_sha256 "$DEST_FILE"); '
        f'if [ "$POST_SHA" != {q_sha} ]; then exit 44; fi; '
        'printf \'%s\\n\' "$MY_GEN" > "$TMP_DIR/gen"; '
        "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$TMP_DIR/gen\" 2>/dev/null || true; "
        'mv -f "$TMP_DIR/gen" "$GEN_FILE"; '
        "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$DEST_DIR\" 2>/dev/null || true"
    )
    ssh_argv.append(remote_script)
    return ssh_argv, remote_script


__all__ = [
    "GENERIC_BACKOFF_SECONDS",
    "MAX_REFRESHES_PER_PROVIDER_PER_CYCLE",
    "PROACTIVE_REFRESH_LEAD_SECONDS",
    "ROTATED_TOKEN_BACKOFF_SECONDS",
    "CancellationToken",
    "CliDelegatedSyncResult",
    "DeviceAuthorizationPrompt",
    "InFlightRegistry",
    "KeeperHttpRequester",
    "KeeperHttpResponse",
    "KeeperSecretStore",
    "OAuthKeeperError",
    "OAuthTokenKeeper",
    "RefreshOutcome",
    "TokenRecord",
    "atomic_write_private_json",
    "auth_keeper_authority",
    "build_hardened_ssh_projection_command",
    "build_ssh_port_forward_hint",
    "cross_process_file_lock",
    "parse_manual_callback_url",
    "parse_retry_after",
    "pkce_s256_challenge",
    "quarantine_corrupt_file",
    "read_private_json_or_quarantine",
    "sync_cli_delegated_credential",
    "verify_pkce_s256",
]
