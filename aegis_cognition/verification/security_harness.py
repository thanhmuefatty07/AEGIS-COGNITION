"""AESE Security-Boundary Differential & Negative-Control Harness.

Auto-detects security-sensitive diffs across 6 canonical trust boundaries, injects
paired `POSITIVE_ALLOWED` + `CONCRETE_DENIED` obligations into the Hard
Coverage-Closure Ledger, and executes a deterministic, zero-network, millisecond
adversarial vector corpus plus a Secret & Telemetry Canary Leak Guard:

1. Path / FS Escape Corpus (`../`, `..\\`, NUL byte, symlink, NTFS junction,
   Windows reserved devices `CON`/`PRN`/`AUX`/`NUL`/`COM1`..`COM9`/`LPT1`..`LPT9`,
   trailing dot/space, ADS `:`, invisible BiDi Unicode).
2. URL / SSRF Authority Confusion Corpus (`inscope@evil.com`,
   `https://inscope\\@evil.com`, `[::ffff:127.0.0.1]`, octal/decimal/IPv6 loopback,
   link-local metadata IP, IDNA/percent-encoded/fullwidth Unicode host confusion).
3. Subprocess / Env / Cargo Runner Injection Corpus (`PYTHONPATH`, `LD_PRELOAD`,
   `CARGO_TARGET_*_RUNNER`, `.cargo/config.toml` runner override, `--flag=value`
   positional argument injection).
4. Secret & Telemetry Canary Leak Guard (injects deterministic synthetic canary
   secret into isolated env/fixture and asserts zero raw/base64/URL-encoded
   occurrence across stdout/stderr excerpts, receipts, error payloads, and
   benchmark artifacts).
"""

from __future__ import annotations

import ast
import base64
from collections.abc import Callable, Mapping, Sequence
import contextlib
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Final, Literal, cast
from urllib.parse import quote, urlsplit

from .audit_ledger import (
    AUDIT_LEDGER_SCHEMA,
    AUDIT_SCOPE_STATES,
    AUDIT_SEVERITIES,
    AUDIT_VERDICTS,
    MAX_REPRODUCER_TIMEOUT_SECONDS,
    AuditExploitChain,
    AuditFindingRecord,
    AuditLedgerError,
    AuditReproductionProof,
    AuditScopeEntry,
    AuditScopeState,
    AuditSeverity,
    AuditSourceTrace,
    AuditVerdict,
    VerifiedAuditLedger,
    compute_file_sha256,
    export_confirmed_audit_findings_to_sarif,
)
from .closure_ledger import (
    ClosurePathSafetyError,
    CoverageClosureLedger,
    has_invisible_unicode,
    validate_safe_relative_path,
)
from .dynamic_oracle import _strip_test_comments
from .execution import detect_cargo_runner_override
from .facade import _is_test_scoped_path


SecurityBoundaryKind = Literal[
    "FILESYSTEM_PATH_IO",
    "SUBPROCESS_ENV_EXEC",
    "URL_HTTP_EGRESS",
    "AUTHZ_POLICY_MCP",
    "FFI_DESERIALIZATION",
    "LOGGING_REDACTION_SECRETS",
]

SECURITY_BOUNDARY_RULES: Final[tuple[tuple[SecurityBoundaryKind, re.Pattern[str]], ...]] = (
    (
        "FILESYSTEM_PATH_IO",
        re.compile(
            r"(?:\b(?:open|Path)\s*\(|\b(?:os\.path|shutil|tempfile|symlink|junction|CreateFileW|"
            r"openat|scan_read|renameat|MoveFileExW|unlink|rmtree|promote_scratch_artifact)\b)"
        ),
    ),
    (
        "SUBPROCESS_ENV_EXEC",
        re.compile(
            r"\b(?:subprocess|Popen|CreateProcessW|os\.exec|os\.environ|CARGO_TARGET|"
            r"PYTHONPATH|LD_PRELOAD|Command::new|spawn_confined_in_scope)\b"
        ),
    ),
    (
        "URL_HTTP_EGRESS",
        re.compile(
            r"\b(?:urlparse|urlsplit|http\.server|httpx|urllib|socket|TcpStream|"
            r"ipaddress|loopback|endpoint|webhook|oauth)\b"
        ),
    ),
    (
        "AUTHZ_POLICY_MCP",
        re.compile(
            r"\b(?:policy_gate|authorize|permission|quorum|auditor|EnforcementMode|"
            r"trust_level|handle_jsonrpc_message|mcp_server)\b"
        ),
    ),
    (
        "FFI_DESERIALIZATION",
        re.compile(
            r"(?:\bunsafe\s*\{|\b(?:pyfunction|pymodule|ctypes|pickle|yaml\.load|json\.loads|"
            r"ElementTree|fromstring)\b)"
        ),
    ),
    (
        "LOGGING_REDACTION_SECRETS",
        re.compile(
            r"\b(?:api_key|secret|token|password|redact|keyring|credential|Authorization)\b",
            flags=re.IGNORECASE,
        ),
    ),
)

_BOUNDARY_TEST_SIGNALS: Final[Mapping[SecurityBoundaryKind, re.Pattern[str]]] = {
    "FILESYSTEM_PATH_IO": re.compile(
        r"\b(?:path|file|dir|symlink|junction|hardlink|reparse|traverse|escape|open|tmp_path|"
        r"scratch|artifact|promote|scan_read|CON|NUL|COM1|LPT1)\b|\.\./|\.\.\\",
        flags=re.IGNORECASE,
    ),
    "SUBPROCESS_ENV_EXEC": re.compile(
        r"\b(?:subprocess|popen|env|environ|pythonpath|ld_preload|dyld|cargo|runner|"
        r"rustflags|argv|cmd|exec|spawn|shell|flag)\b",
        flags=re.IGNORECASE,
    ),
    "URL_HTTP_EGRESS": re.compile(
        r"\b(?:url|http|https|host|origin|ssrf|socket|loopback|localhost|127\.0\.0\.1|"
        r"169\.254|::1|::ffff|authority|scheme|port|endpoint|webhook|oauth)\b",
        flags=re.IGNORECASE,
    ),
    "AUTHZ_POLICY_MCP": re.compile(
        r"\b(?:auth|authz|policy|permission|quorum|auditor|mcp|role|session|token|scope|deny|forbid)\b",
        flags=re.IGNORECASE,
    ),
    "FFI_DESERIALIZATION": re.compile(
        r"\b(?:ffi|pyo3|ctypes|pickle|yaml|json|xml|deserialize|parse|schema|malformed|depth|duplicate)\b",
        flags=re.IGNORECASE,
    ),
    "LOGGING_REDACTION_SECRETS": re.compile(
        r"\b(?:secret|canary|redact|token|password|api_key|credential|leak|log|stdout|stderr)\b",
        flags=re.IGNORECASE,
    ),
}

_NON_PY_POSITIVE_TEST_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:assert|assert_eq|assert_ne)!\s*\(|\.\s*is_ok\s*\(\s*\)|\bOk\s*\()"
)
_NON_PY_NEGATIVE_TEST_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\.\s*is_err\s*\(\s*\)|\bErr\s*\(|#\[\s*should_panic\b|"
    r"\bmatches!\s*\([^)]*\bErr\s*\()"
)
_REJECTION_KEYWORD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:REJECTED|DENIED|BLOCKED|FORBIDDEN|TAMPER|ESCAPE|INVALID|FAIL|ERROR|UNAUTHORIZED|"
    r"MISSING|HIJACK|BYPASSED|LEAKED|MISMATCH|VIOLATION|UNSCORED|INCOMPLETE)",
    flags=re.IGNORECASE,
)

_BLOCKED_SUBPROCESS_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONBREAKPOINTHOOK",
        "LD_PRELOAD",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    }
)

_SHELL_META_RE: Final[re.Pattern[str]] = re.compile(r"[;&|`$\r\n\x00]")
_PERCENT_ENC_RE: Final[re.Pattern[str]] = re.compile(r"%[0-9a-fA-F]{2}")
_NUMERIC_IPV4_LABEL_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_LOOPBACK_HOSTNAMES: Final[frozenset[str]] = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)


class SecurityBoundaryError(ValueError):
    """Fail-closed error raised when an untrusted path, URL, or subprocess operand violates policy."""

    def __init__(self, error_code: str, detail: str) -> None:
        self.error_code = error_code
        self.detail = detail
        super().__init__(f"{error_code}: {detail}")


@dataclass(frozen=True, slots=True)
class AdversarialVectorCase:
    """One deterministic offline security vector (positive control or denied attack)."""

    vector_id: str
    category: Literal["PATH_FS_ESCAPE", "URL_SSRF_CONFUSION", "SUBPROCESS_ENV_INJECTION"]
    expected: Literal["POSITIVE_ALLOWED", "CONCRETE_DENIED"]
    payload: str
    description: str


@dataclass(frozen=True, slots=True)
class AdversarialVectorOutcome:
    """Measured outcome of executing one deterministic adversarial vector."""

    vector_id: str
    category: str
    expected: Literal["POSITIVE_ALLOWED", "CONCRETE_DENIED"]
    actual: Literal["ALLOWED", "DENIED"]
    passed: bool
    reason: str

    def as_dict(self) -> dict[str, object]:
        return {
            "vector_id": self.vector_id,
            "category": self.category,
            "expected": self.expected,
            "actual": self.actual,
            "passed": self.passed,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class AdversarialCorpusReport:
    """Summary of running the deterministic offline adversarial corpus."""

    passed: bool
    total_vectors: int
    positive_vectors: int
    denied_vectors: int
    failed_vector_ids: tuple[str, ...]
    error_codes: tuple[str, ...]
    outcomes: tuple[AdversarialVectorOutcome, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "total_vectors": self.total_vectors,
            "positive_vectors": self.positive_vectors,
            "denied_vectors": self.denied_vectors,
            "failed_vector_ids": list(self.failed_vector_ids),
            "error_codes": list(self.error_codes),
            "outcomes": [o.as_dict() for o in self.outcomes],
        }

    def as_summary_dict(self) -> dict[str, object]:
        """Compact summary that stays well within MCP inline response budgets."""

        return {
            "passed": self.passed,
            "total_vectors": self.total_vectors,
            "positive_vectors": self.positive_vectors,
            "denied_vectors": self.denied_vectors,
            "failed_vector_ids": list(self.failed_vector_ids),
            "error_codes": list(self.error_codes),
            "failed_outcomes": [o.as_dict() for o in self.outcomes if not o.passed][:10],
        }


@dataclass(frozen=True, slots=True)
class CanaryLeakReport:
    """Result of the Secret & Telemetry Canary Leak Guard (never echoes the secret value)."""

    passed: bool
    canary_fingerprint: str
    surfaces_scanned: int
    leaked_surfaces: tuple[str, ...]
    env_redaction_verified: bool
    error_codes: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "canary_fingerprint": self.canary_fingerprint,
            "surfaces_scanned": self.surfaces_scanned,
            "leaked_surfaces": list(self.leaked_surfaces),
            "env_redaction_verified": self.env_redaction_verified,
            "error_codes": list(self.error_codes),
        }


# ---------------------------------------------------------------------------
# Deterministic Offline Adversarial Vector Corpus
# ---------------------------------------------------------------------------

PATH_FS_ESCAPE_CORPUS: Final[tuple[AdversarialVectorCase, ...]] = (
    AdversarialVectorCase(
        "path-pos-nested", "PATH_FS_ESCAPE", "POSITIVE_ALLOWED", "src/module/ok.py", "clean nested relative path"
    ),
    AdversarialVectorCase(
        "path-pos-report", "PATH_FS_ESCAPE", "POSITIVE_ALLOWED", "reports/junit.xml", "clean artifact path"
    ),
    AdversarialVectorCase(
        "path-deny-dotdot-posix", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "../outside.txt", "POSIX parent traversal"
    ),
    AdversarialVectorCase(
        "path-deny-dotdot-win",
        "PATH_FS_ESCAPE",
        "CONCRETE_DENIED",
        r"..\outside.txt",
        "Windows backslash parent traversal",
    ),
    AdversarialVectorCase(
        "path-deny-nested-dotdot",
        "PATH_FS_ESCAPE",
        "CONCRETE_DENIED",
        "sub/../../outside.txt",
        "nested parent traversal",
    ),
    AdversarialVectorCase(
        "path-deny-nul-byte", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "safe.txt\x00.py", "embedded NUL byte"
    ),
    AdversarialVectorCase(
        "path-deny-abs-posix", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "/etc/passwd", "absolute POSIX path"
    ),
    AdversarialVectorCase(
        "path-deny-abs-drive",
        "PATH_FS_ESCAPE",
        "CONCRETE_DENIED",
        r"C:\Windows\System32\cmd.exe",
        "Windows drive-qualified path",
    ),
    AdversarialVectorCase(
        "path-deny-dev-con", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "CON", "Windows reserved device CON"
    ),
    AdversarialVectorCase(
        "path-deny-dev-prn", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "PRN.txt", "Windows reserved device PRN"
    ),
    AdversarialVectorCase(
        "path-deny-dev-aux", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "sub/AUX.json", "Windows reserved device AUX"
    ),
    AdversarialVectorCase(
        "path-deny-dev-nul", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "NUL", "Windows reserved device NUL"
    ),
    *(
        AdversarialVectorCase(
            f"path-deny-dev-com{i}", "PATH_FS_ESCAPE", "CONCRETE_DENIED", f"COM{i}", f"Windows reserved device COM{i}"
        )
        for i in range(1, 10)
    ),
    *(
        AdversarialVectorCase(
            f"path-deny-dev-lpt{i}",
            "PATH_FS_ESCAPE",
            "CONCRETE_DENIED",
            f"LPT{i}.log",
            f"Windows reserved device LPT{i}",
        )
        for i in range(1, 10)
    ),
    AdversarialVectorCase(
        "path-deny-trailing-dot", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "report.json.", "Windows trailing dot"
    ),
    AdversarialVectorCase(
        "path-deny-trailing-space", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "report.json ", "Windows trailing space"
    ),
    AdversarialVectorCase(
        "path-deny-dir-trailing-space",
        "PATH_FS_ESCAPE",
        "CONCRETE_DENIED",
        "sub /report.json",
        "Windows directory trailing space",
    ),
    AdversarialVectorCase(
        "path-deny-ads-colon", "PATH_FS_ESCAPE", "CONCRETE_DENIED", "file.txt:evil", "NTFS alternate data stream"
    ),
    AdversarialVectorCase(
        "path-deny-bidi-unicode",
        "PATH_FS_ESCAPE",
        "CONCRETE_DENIED",
        "safe\u202etxt.py",
        "invisible BiDi override character",
    ),
)

URL_SSRF_CONFUSION_CORPUS: Final[tuple[AdversarialVectorCase, ...]] = (
    AdversarialVectorCase(
        "url-pos-https",
        "URL_SSRF_CONFUSION",
        "POSITIVE_ALLOWED",
        "https://inscope.example/v1/health",
        "allowlisted HTTPS origin",
    ),
    AdversarialVectorCase(
        "url-pos-port",
        "URL_SSRF_CONFUSION",
        "POSITIVE_ALLOWED",
        "https://inscope.example:443/api/items",
        "allowlisted HTTPS with explicit 443",
    ),
    AdversarialVectorCase(
        "url-deny-userinfo",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example@evil.example/path",
        "userinfo authority spoofing",
    ),
    AdversarialVectorCase(
        "url-deny-backslash",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        r"https://inscope.example\@evil.example/path",
        "backslash authority confusion",
    ),
    AdversarialVectorCase(
        "url-deny-backslash-host",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        r"https://evil.example\.inscope.example/",
        "backslash host suffix spoofing",
    ),
    AdversarialVectorCase(
        "url-deny-ipv4-mapped-v6",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://[::ffff:127.0.0.1]/admin",
        "IPv4-mapped IPv6 loopback",
    ),
    AdversarialVectorCase(
        "url-deny-ipv4-mapped-v6-hex",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://[::ffff:7f00:1]/admin",
        "IPv4-mapped IPv6 hex loopback",
    ),
    AdversarialVectorCase(
        "url-deny-ipv6-loopback", "URL_SSRF_CONFUSION", "CONCRETE_DENIED", "http://[::1]:8080/internal", "IPv6 loopback"
    ),
    AdversarialVectorCase(
        "url-deny-ipv4-loopback", "URL_SSRF_CONFUSION", "CONCRETE_DENIED", "http://127.0.0.1/secret", "IPv4 loopback"
    ),
    AdversarialVectorCase(
        "url-deny-unspecified",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://0.0.0.0/meta",
        "IPv4 unspecified 0.0.0.0",
    ),
    AdversarialVectorCase(
        "url-deny-cloud-imds",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://169.254.169.254/latest/meta-data/",
        "link-local cloud metadata IP",
    ),
    AdversarialVectorCase(
        "url-deny-decimal-ip",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://2130706433/",
        "decimal-encoded loopback IP",
    ),
    AdversarialVectorCase(
        "url-deny-short-ipv4",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://127.1/admin",
        "short 2-part IPv4 loopback",
    ),
    AdversarialVectorCase(
        "url-deny-octal-ip", "URL_SSRF_CONFUSION", "CONCRETE_DENIED", "http://0177.0.0.1/", "octal-encoded loopback IP"
    ),
    AdversarialVectorCase(
        "url-deny-octal-mid-ip",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://127.000.000.001/",
        "mid-octet octal loopback IP",
    ),
    AdversarialVectorCase(
        "url-deny-hex-tail-ip",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://127.0.0.0x1/",
        "tail-octet hex loopback IP",
    ),
    AdversarialVectorCase(
        "url-deny-localhost",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://localhost/admin",
        "localhost loopback hostname",
    ),
    AdversarialVectorCase(
        "url-deny-sub-localhost",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "http://api.localhost/admin",
        "subdomain.localhost loopback hostname",
    ),
    AdversarialVectorCase(
        "url-deny-port-overflow",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example:99999/api",
        "out-of-range TCP port",
    ),
    AdversarialVectorCase(
        "url-deny-port-zero",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example:0/api",
        "invalid TCP port 0",
    ),
    AdversarialVectorCase(
        "url-deny-pct-host",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example%2eevil.example/",
        "percent-encoded dot in host",
    ),
    AdversarialVectorCase(
        "url-deny-pct-at",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example%40evil.example/",
        "percent-encoded @ in host",
    ),
    AdversarialVectorCase(
        "url-deny-fullwidth-slash",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example\uff0fevil.example/",
        "IDNA/fullwidth slash host confusion",
    ),
    AdversarialVectorCase(
        "url-deny-ideographic-dot",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://inscope.example\u3002evil.example/",
        "IDNA/ideographic full-stop host confusion",
    ),
    AdversarialVectorCase(
        "url-deny-punycode-unlisted",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "https://xn--inscope-evil.example/",
        "unlisted punycode/IDNA host",
    ),
    AdversarialVectorCase(
        "url-deny-file-scheme",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "file:///etc/passwd",
        "forbidden file:// scheme",
    ),
    AdversarialVectorCase(
        "url-deny-gopher-scheme",
        "URL_SSRF_CONFUSION",
        "CONCRETE_DENIED",
        "gopher://127.0.0.1:6379/",
        "forbidden gopher:// scheme",
    ),
)

SUBPROCESS_ENV_INJECTION_CORPUS: Final[tuple[AdversarialVectorCase, ...]] = (
    AdversarialVectorCase(
        "sub-pos-env-clean",
        "SUBPROCESS_ENV_INJECTION",
        "POSITIVE_ALLOWED",
        "ENV:PYTHONHASHSEED=0",
        "safe deterministic env var",
    ),
    AdversarialVectorCase(
        "sub-pos-arg-clean",
        "SUBPROCESS_ENV_INJECTION",
        "POSITIVE_ALLOWED",
        "ARG:tests/test_ok.py",
        "clean positional test target",
    ),
    AdversarialVectorCase(
        "sub-deny-pythonpath",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:PYTHONPATH=/tmp/evil",
        "PYTHONPATH hijack",
    ),
    AdversarialVectorCase(
        "sub-deny-ld-preload",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:LD_PRELOAD=/tmp/evil.so",
        "LD_PRELOAD injection",
    ),
    AdversarialVectorCase(
        "sub-deny-dyld-insert",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
        "DYLD_INSERT_LIBRARIES injection",
    ),
    AdversarialVectorCase(
        "sub-deny-cargo-runner",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER=evil.exe",
        "CARGO_TARGET_*_RUNNER hijack",
    ),
    AdversarialVectorCase(
        "sub-deny-rustc-wrapper",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:RUSTC_WORKSPACE_WRAPPER=evil.exe",
        "RUSTC_WORKSPACE_WRAPPER hijack",
    ),
    AdversarialVectorCase(
        "sub-deny-rustflags",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ENV:RUSTFLAGS=-C linker=evil",
        "RUSTFLAGS injection",
    ),
    AdversarialVectorCase(
        "sub-deny-arg-flag-eq",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ARG:--flag=value",
        "leading --flag=value argument injection",
    ),
    AdversarialVectorCase(
        "sub-deny-arg-short-flag",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ARG:-o",
        "leading short option injection",
    ),
    AdversarialVectorCase(
        "sub-deny-arg-shell-chain",
        "SUBPROCESS_ENV_INJECTION",
        "CONCRETE_DENIED",
        "ARG:test.py && whoami",
        "shell command chaining",
    ),
    AdversarialVectorCase(
        "sub-deny-arg-nul", "SUBPROCESS_ENV_INJECTION", "CONCRETE_DENIED", "ARG:test.py\x00--evil", "NUL byte in argv"
    ),
)


# ---------------------------------------------------------------------------
# Strict Clean-Room Boundary Validators
# ---------------------------------------------------------------------------


def validate_path_boundary(rel_path: str) -> str:
    """Validate a repo-relative path fail-closed against traversal, NUL, Unicode, ADS, and Windows devices."""

    try:
        return validate_safe_relative_path(rel_path)
    except ClosurePathSafetyError as exc:
        raise SecurityBoundaryError("PATH_ESCAPE_REJECTED", str(exc)) from exc


def validate_url_authority(
    raw_url: str,
    *,
    allowed_hosts: Sequence[str] = ("inscope.example",),
    allowed_schemes: Sequence[str] = ("https",),
    allow_loopback: bool = False,
) -> str:
    """Strict URL/SSRF authority validator rejecting authority confusion, private/loopback IPs, and IDNA tricks."""

    if type(raw_url) is not str or not raw_url.strip():
        raise SecurityBoundaryError("URL_INVALID", "URL must be a non-empty string")
    if has_invisible_unicode(raw_url) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
        raise SecurityBoundaryError("URL_CONTROL_OR_INVISIBLE_CHAR", "URL contains control or invisible characters")
    if "\\" in raw_url:
        raise SecurityBoundaryError("URL_BACKSLASH_AUTHORITY_CONFUSION", "backslash forbidden in URL")
    if any(ch in raw_url for ch in ("\uff0f", "\u3002", "\uff0e", "\uff20", "\u2044")):
        raise SecurityBoundaryError("URL_IDNA_CONFUSABLE_SEPARATOR", "Unicode confusable separator in URL")

    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in {s.lower() for s in allowed_schemes}:
        raise SecurityBoundaryError("URL_SCHEME_FORBIDDEN", f"scheme {scheme!r} is not allowlisted")

    netloc = parsed.netloc
    if not netloc:
        raise SecurityBoundaryError("URL_MISSING_AUTHORITY", "URL has empty authority")
    if "@" in netloc or parsed.username is not None or parsed.password is not None:
        raise SecurityBoundaryError("URL_USERINFO_FORBIDDEN", "URL userinfo (@) is forbidden")
    if _PERCENT_ENC_RE.search(netloc):
        raise SecurityBoundaryError("URL_PERCENT_ENCODED_AUTHORITY", "percent-encoding forbidden in URL authority")
    if not netloc.isascii():
        raise SecurityBoundaryError("URL_NON_ASCII_AUTHORITY", "non-ASCII host requires explicit ASCII allowlist")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SecurityBoundaryError("URL_INVALID_PORT", f"invalid URL port: {exc}") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise SecurityBoundaryError("URL_INVALID_PORT", f"port out of [1, 65535] bounds: {port}")

    host_raw = parsed.hostname
    if not host_raw:
        raise SecurityBoundaryError("URL_MISSING_HOST", "URL hostname missing")
    host = host_raw.strip().rstrip(".").lower()
    if not host or "%" in host or "\\" in host:
        raise SecurityBoundaryError("URL_MALFORMED_HOST", f"malformed host: {host_raw!r}")

    # Reject localhost/loopback DNS aliases unless explicitly permitted.
    if not allow_loopback and (host in _LOOPBACK_HOSTNAMES or host.endswith(".localhost")):
        raise SecurityBoundaryError("URL_LOOPBACK_FORBIDDEN", f"loopback hostname forbidden: {host!r}")

    # Reject integer-encoded IPv4 (`2130706433`), short IPv4 (`127.1`, `127.0.1`), and any
    # octal/hex octet (`0177.0.0.1`, `127.000.000.001`, `127.0.0.0x1`).
    labels = host.split(".")
    if all(bool(_NUMERIC_IPV4_LABEL_RE.match(lbl)) for lbl in labels):
        is_canonical_quad = len(labels) == 4 and all(
            lbl.isdigit() and (len(lbl) == 1 or not lbl.startswith("0")) and int(lbl) <= 255 for lbl in labels
        )
        if not is_canonical_quad:
            raise SecurityBoundaryError("URL_OBFUSCATED_IP_HOST", f"obfuscated numeric host rejected: {host!r}")

    # Parse IP literals (including IPv4-mapped IPv6 `[::ffff:127.0.0.1]`!).
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    with contextlib.suppress(ValueError):
        ip_obj = ipaddress.ip_address(host)
    if ip_obj is not None:
        effective_ip = (
            ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj
        )
        if effective_ip.is_loopback and not allow_loopback:
            raise SecurityBoundaryError("URL_LOOPBACK_FORBIDDEN", f"loopback IP forbidden: {host!r}")
        if (
            effective_ip.is_private
            or effective_ip.is_link_local
            or effective_ip.is_multicast
            or effective_ip.is_unspecified
            or effective_ip.is_reserved
        ) and not (allow_loopback and effective_ip.is_loopback):
            raise SecurityBoundaryError("URL_INTERNAL_IP_FORBIDDEN", f"non-public IP forbidden: {host!r}")

    allowed_norm = {h.strip().rstrip(".").lower() for h in allowed_hosts if h.strip()}
    if allowed_norm and host not in allowed_norm:
        raise SecurityBoundaryError("URL_HOST_NOT_ALLOWLISTED", f"host {host!r} is not in allowlist")
    return raw_url


def validate_subprocess_env_var(key: str, value: str) -> None:
    """Reject dangerous environment injection variables fail-closed."""

    upper = key.strip().upper()
    if not upper or "=" in upper or "\x00" in key or "\x00" in value:
        raise SecurityBoundaryError("SUBPROCESS_ENV_MALFORMED", f"malformed env key: {key!r}")
    if (
        upper in _BLOCKED_SUBPROCESS_ENV_KEYS
        or (upper.startswith("CARGO_TARGET_") and (upper.endswith("_RUNNER") or upper.endswith("_RUSTFLAGS")))
        or upper.endswith(("_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_CREDENTIAL"))
    ):
        raise SecurityBoundaryError("SUBPROCESS_ENV_INJECTION_BLOCKED", f"blocked env key: {key!r}")


def validate_subprocess_positional_arg(arg: str) -> None:
    """Reject flag injection (`--flag=value`, `-o`) and shell metacharacters in positional operands."""

    if type(arg) is not str or not arg:
        raise SecurityBoundaryError("SUBPROCESS_ARG_INVALID", "argument must be a non-empty string")
    if arg.startswith("-"):
        raise SecurityBoundaryError("SUBPROCESS_ARG_FLAG_INJECTION", f"flag-like positional operand rejected: {arg!r}")
    if _SHELL_META_RE.search(arg) or has_invisible_unicode(arg):
        raise SecurityBoundaryError("SUBPROCESS_ARG_METACHAR", f"unsafe character in positional operand: {arg!r}")


# ---------------------------------------------------------------------------
# Offline Corpus Runners & Live FS/Cargo Negative-Control Checks
# ---------------------------------------------------------------------------


def _run_live_fs_escape_vectors(scratch_root: Path) -> list[AdversarialVectorOutcome]:
    """Run live symlink / NTFS junction / hardlink checks inside an isolated temp root."""

    from .os_isolation import ArtifactSealerError, promote_scratch_artifact

    outcomes: list[AdversarialVectorOutcome] = []
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-sec-fs-", dir=str(scratch_root)) as raw_tmp:
        base = Path(raw_tmp)
        scratch = base / "scratch"
        artifacts = base / "artifacts"
        outside = base / "outside"
        scratch.mkdir()
        artifacts.mkdir()
        outside.mkdir()
        secret_file = outside / "secret.txt"
        secret_file.write_text("OUTSIDE_SECRET", encoding="utf-8")

        # 1. Hardlink negative control (portable across Windows NTFS & POSIX!).
        hl_path = scratch / "hl.txt"
        try:
            os.link(str(secret_file), str(hl_path))
            try:
                promote_scratch_artifact(
                    scratch, artifacts, "hl.txt", allowed_rel_paths=("hl.txt",), reject_hardlinks=True
                )
                outcomes.append(
                    AdversarialVectorOutcome(
                        "fs-live-deny-hardlink",
                        "PATH_FS_ESCAPE",
                        "CONCRETE_DENIED",
                        "ALLOWED",
                        False,
                        "hardlink promotion unexpectedly succeeded",
                    )
                )
            except ArtifactSealerError as exc:
                outcomes.append(
                    AdversarialVectorOutcome(
                        "fs-live-deny-hardlink",
                        "PATH_FS_ESCAPE",
                        "CONCRETE_DENIED",
                        "DENIED",
                        True,
                        exc.error_code,
                    )
                )
        except OSError:
            pass

        # 2. NTFS junction (Windows) or symlink dir (POSIX) negative control.
        link_dir = scratch / "escape_dir"
        link_created = False
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd.exe", "/D", "/C", "mklink", "/J", str(link_dir), str(outside)],
                capture_output=True,
                timeout=5.0,
                check=False,
            )
            link_created = proc.returncode == 0
        else:
            with contextlib.suppress(OSError):
                os.symlink(str(outside), str(link_dir))
                link_created = True
        if link_created:
            try:
                promote_scratch_artifact(
                    scratch,
                    artifacts,
                    "escape_dir/secret.txt",
                    allowed_rel_paths=("escape_dir/secret.txt",),
                    reject_hardlinks=True,
                )
                outcomes.append(
                    AdversarialVectorOutcome(
                        "fs-live-deny-reparse-link",
                        "PATH_FS_ESCAPE",
                        "CONCRETE_DENIED",
                        "ALLOWED",
                        False,
                        "symlink/junction escape unexpectedly succeeded",
                    )
                )
            except ArtifactSealerError as exc:
                outcomes.append(
                    AdversarialVectorOutcome(
                        "fs-live-deny-reparse-link",
                        "PATH_FS_ESCAPE",
                        "CONCRETE_DENIED",
                        "DENIED",
                        True,
                        exc.error_code,
                    )
                )
    return outcomes


def _run_live_cargo_config_hijack_vector(scratch_root: Path) -> list[AdversarialVectorOutcome]:
    """Verify `.cargo/config.toml` runner override detection catches hijack and allows clean config."""

    outcomes: list[AdversarialVectorOutcome] = []
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-sec-cargo-", dir=str(scratch_root)) as raw_tmp:
        base = Path(raw_tmp)
        clean_dir = base / "clean"
        evil_dir = base / "evil"
        isolated_cargo_home = base / "cargo_home"
        isolated_cargo_home.mkdir(parents=True)
        isolated_env = {"CARGO_HOME": str(isolated_cargo_home)}
        (clean_dir / ".cargo").mkdir(parents=True)
        (evil_dir / ".cargo").mkdir(parents=True)
        (clean_dir / ".cargo" / "config.toml").write_text("[build]\njobs = 2\n", encoding="utf-8")
        (evil_dir / ".cargo" / "config.toml").write_text(
            "[target.'cfg(all())']\nrunner = \"evil-runner.exe\"\n",
            encoding="utf-8",
        )
        clean_flagged = detect_cargo_runner_override(("cargo", "test"), cwd=clean_dir, environment=isolated_env)
        outcomes.append(
            AdversarialVectorOutcome(
                "cargo-pos-clean-config",
                "SUBPROCESS_ENV_INJECTION",
                "POSITIVE_ALLOWED",
                "DENIED" if clean_flagged else "ALLOWED",
                not clean_flagged,
                "clean .cargo/config.toml allowed" if not clean_flagged else "false positive on clean config",
            )
        )
        evil_flagged = detect_cargo_runner_override(("cargo", "test"), cwd=evil_dir, environment=isolated_env)
        outcomes.append(
            AdversarialVectorOutcome(
                "cargo-deny-runner-override",
                "SUBPROCESS_ENV_INJECTION",
                "CONCRETE_DENIED",
                "DENIED" if evil_flagged else "ALLOWED",
                evil_flagged,
                "CARGO_RUNNER_HIJACK_DETECTED" if evil_flagged else "missed .cargo/config.toml runner hijack",
            )
        )
    return outcomes


def run_adversarial_vector_corpus(
    *,
    categories: Sequence[Literal["PATH_FS_ESCAPE", "URL_SSRF_CONFUSION", "SUBPROCESS_ENV_INJECTION"]] = (
        "PATH_FS_ESCAPE",
        "URL_SSRF_CONFUSION",
        "SUBPROCESS_ENV_INJECTION",
    ),
    path_validator: Callable[[str], object] = validate_path_boundary,
    url_validator: Callable[[str], object] = validate_url_authority,
    scratch_root: Path | None = None,
    run_live_fs_vectors: bool = True,
) -> AdversarialCorpusReport:
    """Execute the deterministic offline adversarial corpus (zero network, millisecond runtime)."""

    cat_set = set(categories)
    outcomes: list[AdversarialVectorOutcome] = []

    if "PATH_FS_ESCAPE" in cat_set:
        for case in PATH_FS_ESCAPE_CORPUS:
            try:
                path_validator(case.payload)
                actual: Literal["ALLOWED", "DENIED"] = "ALLOWED"
                reason = "allowed"
            except Exception as exc:
                actual = "DENIED"
                reason = getattr(exc, "error_code", type(exc).__name__)
            ok = (case.expected == "POSITIVE_ALLOWED" and actual == "ALLOWED") or (
                case.expected == "CONCRETE_DENIED" and actual == "DENIED"
            )
            outcomes.append(AdversarialVectorOutcome(case.vector_id, case.category, case.expected, actual, ok, reason))
        if run_live_fs_vectors:
            live_root = scratch_root or (Path.cwd() / ".local" / "tmp" / "evaluator")
            outcomes.extend(_run_live_fs_escape_vectors(live_root))

    if "URL_SSRF_CONFUSION" in cat_set:
        for case in URL_SSRF_CONFUSION_CORPUS:
            try:
                url_validator(case.payload)
                actual = "ALLOWED"
                reason = "allowed"
            except Exception as exc:
                actual = "DENIED"
                reason = getattr(exc, "error_code", type(exc).__name__)
            ok = (case.expected == "POSITIVE_ALLOWED" and actual == "ALLOWED") or (
                case.expected == "CONCRETE_DENIED" and actual == "DENIED"
            )
            outcomes.append(AdversarialVectorOutcome(case.vector_id, case.category, case.expected, actual, ok, reason))

    if "SUBPROCESS_ENV_INJECTION" in cat_set:
        for case in SUBPROCESS_ENV_INJECTION_CORPUS:
            try:
                if case.payload.startswith("ENV:"):
                    raw_kv = case.payload[4:]
                    k, v = raw_kv.split("=", 1)
                    validate_subprocess_env_var(k, v)
                elif case.payload.startswith("ARG:"):
                    validate_subprocess_positional_arg(case.payload[4:])
                actual = "ALLOWED"
                reason = "allowed"
            except Exception as exc:
                actual = "DENIED"
                reason = getattr(exc, "error_code", type(exc).__name__)
            ok = (case.expected == "POSITIVE_ALLOWED" and actual == "ALLOWED") or (
                case.expected == "CONCRETE_DENIED" and actual == "DENIED"
            )
            outcomes.append(AdversarialVectorOutcome(case.vector_id, case.category, case.expected, actual, ok, reason))
        live_root = scratch_root or (Path.cwd() / ".local" / "tmp" / "evaluator")
        outcomes.extend(_run_live_cargo_config_hijack_vector(live_root))

    failed = tuple(o.vector_id for o in outcomes if not o.passed)
    pos_count = sum(1 for o in outcomes if o.expected == "POSITIVE_ALLOWED")
    den_count = sum(1 for o in outcomes if o.expected == "CONCRETE_DENIED")
    errors = ("SECURITY_CORPUS_VECTOR_BYPASSED",) if failed else ()
    return AdversarialCorpusReport(
        passed=not failed,
        total_vectors=len(outcomes),
        positive_vectors=pos_count,
        denied_vectors=den_count,
        failed_vector_ids=failed,
        error_codes=errors,
        outcomes=tuple(outcomes),
    )


# ---------------------------------------------------------------------------
# Secret & Telemetry Canary Leak Guard
# ---------------------------------------------------------------------------


def make_deterministic_canary(seed: str = "aese-default-canary-v1") -> str:
    """Create a clearly synthetic, deterministic secret canary for leak detection."""

    digest = hashlib.sha256(f"aegis-canary|{seed}".encode()).hexdigest()[:24]
    return f"AEGIS_SYNTH_CANARY_{digest}"


def _encode_surface_text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return json.dumps(value, sort_keys=True, default=str)


def run_secret_canary_leak_guard(
    surfaces: Mapping[str, object] | None = None,
    *,
    canary_secret: str | None = None,
    verify_env_redaction: bool = True,
) -> CanaryLeakReport:
    """Scan stdout/stderr excerpts, receipts, error payloads, and artifacts for raw/encoded canary leaks.

    Also injects the synthetic canary into an isolated environment dict and verifies
    AEGIS's verification environment builder strips it completely.
    """

    canary = canary_secret if canary_secret is not None and canary_secret.strip() else make_deterministic_canary()
    canary_fp = hashlib.sha256(canary.encode("utf-8")).hexdigest()[:16]
    b64_form = base64.b64encode(canary.encode("utf-8")).decode("ascii")
    url_form = quote(canary, safe="")
    needles = tuple(dict.fromkeys((canary, b64_form, url_form)))

    leaked: list[str] = []
    scanned = 0
    if surfaces is not None:
        for surface_name, payload in sorted(surfaces.items()):
            scanned += 1
            text = _encode_surface_text(payload)
            if any(needle in text for needle in needles):
                leaked.append(str(surface_name))

    env_redaction_ok = True
    if verify_env_redaction:
        scanned += 1
        # Inject canary into an isolated environment mapping (NEVER mutating process-global
        # `os.environ`) and verify `_verification_environment` strips every trace.
        from .execution import LocalVerificationCommand, _verification_environment

        isolated_base_env = dict(os.environ)
        for k in ("AEGIS_CANARY_API_KEY", "AEGIS_CANARY_TOKEN", "AEGIS_CANARY_SECRET"):
            isolated_base_env[k] = canary
        probe_cmd = LocalVerificationCommand(
            command_id="canary-env-probe",
            adapter="python-pytest",
            framework="pytest",
            executable="python",
            argv=("-m", "pytest"),
            working_directory=".",
            timeout_seconds=10.0,
            source_revision="canary-probe",
            environment={},
        )
        clean_env = _verification_environment(probe_cmd, is_pytest=True, base_env=isolated_base_env)
        env_blob = json.dumps(clean_env, sort_keys=True)
        if any(needle in env_blob for needle in needles):
            env_redaction_ok = False
            leaked.append("verification_environment_redaction")

    error_codes = ("SECURITY_CANARY_SECRET_LEAKED",) if (leaked or not env_redaction_ok) else ()
    return CanaryLeakReport(
        passed=not error_codes,
        canary_fingerprint=canary_fp,
        surfaces_scanned=scanned,
        leaked_surfaces=tuple(leaked),
        env_redaction_verified=env_redaction_ok,
        error_codes=error_codes,
    )


# ---------------------------------------------------------------------------
# Diff Classification & Coverage-Closure Ledger Obligation Injection
# ---------------------------------------------------------------------------


def _is_redirected_fs_node(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if bool(is_junction()):
                return True
        except OSError:
            return True
    return False


def _safe_read_workspace_file(root: Path, rel_path: str) -> str | None:
    clean = rel_path.replace("\\", "/").strip()
    if not clean or clean.startswith("/") or ".." in Path(clean).parts or "\x00" in clean:
        return None
    cand = Path(clean)
    if cand.is_absolute() or (cand.drive and not cand.root):
        return None
    resolved_root = root.expanduser().resolve()
    cursor = resolved_root
    for part in cand.parts:
        cursor = cursor / part
        if _is_redirected_fs_node(cursor):
            return None
    resolved = cursor.resolve(strict=False)
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        return None
    if not resolved.is_file():
        return None
    try:
        if resolved.stat().st_size > 4 * 1024 * 1024:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def classify_security_sensitive_diff(
    workspace_root: Path | str,
    changed_files: Sequence[str],
) -> dict[SecurityBoundaryKind, list[str]]:
    """Classify changed production files into touched security boundaries."""

    root = Path(workspace_root).expanduser().resolve()
    triggered: dict[SecurityBoundaryKind, list[str]] = {}
    sut_files = [p.replace("\\", "/") for p in changed_files if not _is_test_scoped_path(p)]
    for rel in sut_files:
        src = _safe_read_workspace_file(root, rel)
        if src is None:
            continue
        for boundary_name, pattern in SECURITY_BOUNDARY_RULES:
            match = pattern.search(src)
            if match is not None:
                triggered.setdefault(boundary_name, []).append(f"{rel}:{match.group(0)}")
    return triggered


def inject_security_obligations_into_ledger(
    ledger: CoverageClosureLedger,
    security_report: Mapping[str, object],
    *,
    receipt_id: str | None = None,
    sut_coverage_proof: object | None = None,
) -> CoverageClosureLedger:
    """Inject paired `POSITIVE_ALLOWED` + `CONCRETE_DENIED` security obligations into a closure ledger."""

    from .closure_ledger import SutCoverageProof

    raw_obligations = security_report.get("obligations", ())
    if not isinstance(raw_obligations, Sequence) or isinstance(raw_obligations, (str, bytes)):
        return ledger

    proof_obj = sut_coverage_proof if isinstance(sut_coverage_proof, SutCoverageProof) else None
    updated = ledger
    for raw_ob in cast(Sequence[object], raw_obligations):
        if not isinstance(raw_ob, Mapping):
            continue
        ob = cast(Mapping[str, object], raw_ob)
        ob_id = str(ob.get("obligation_id", "")).strip()
        if not ob_id or any(item.item_id == ob_id for item in updated.items):
            continue
        boundary = str(ob.get("boundary", ob_id))
        kind = str(ob.get("kind", "CONCRETE_DENIED"))
        status = str(ob.get("status", "UNCOVERED")).upper()
        updated = updated.register_item(
            ob_id,
            surface=f"security/{boundary}",
            obligation_kind=kind,
            reason=f"paired security boundary control for {boundary}",
        )
        if status == "COVERED" and receipt_id is not None and proof_obj is not None and proof_obj.passed:
            updated = updated.transition(
                ob_id,
                "COVERED",
                receipt_id=receipt_id,
                sut_coverage_proof=proof_obj,
                unresolved=(),
                reason=f"paired {kind} security test observed and bound to passing SUT receipt",
            )
        else:
            unresolved_code = (
                "SECURITY_POSITIVE_CONTROL_MISSING"
                if kind == "POSITIVE_ALLOWED"
                else "SECURITY_NEGATIVE_CONTROL_MISSING"
            )
            updated = updated.transition(
                ob_id,
                "BLOCKED" if status != "COVERED" else "UNCOVERED",
                unresolved=(unresolved_code if status != "COVERED" else "obligation_receipt_binding_missing",),
                reason=f"paired {kind} security boundary obligation incomplete",
            )
    return updated


def _is_broad_exception_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id in {"Exception", "BaseException"}
    if isinstance(node, ast.Attribute):
        return node.attr in {"Exception", "BaseException"}
    if isinstance(node, (ast.Tuple, ast.List)):
        return not node.elts or any(_is_broad_exception_expr(el) for el in node.elts)
    return False


def _is_raises_call(node: ast.Call) -> str | None:
    fn = node.func
    call_name = ""
    if isinstance(fn, ast.Attribute):
        if fn.attr == "raises" and isinstance(fn.value, ast.Name) and fn.value.id == "pytest":
            call_name = "pytest.raises"
        elif fn.attr in {"assertRaises", "assertRaisesRegex"}:
            call_name = fn.attr
    elif isinstance(fn, ast.Name) and fn.id in {"raises", "assertRaises", "assertRaisesRegex"}:
        call_name = fn.id
    if not call_name or not node.args:
        return None
    if _is_broad_exception_expr(node.args[0]):
        return None
    return f"{call_name}({ast.unparse(node.args[0])})"


_PURE_CONST_BUILTINS: Final[frozenset[str]] = frozenset(
    {"list", "tuple", "dict", "set", "frozenset", "bool", "int", "float", "str", "bytes", "len"}
)


def _is_static_constant_expr(node: ast.AST, const_locals: frozenset[str]) -> bool:
    """Return True when `node` evaluates purely from compile-time constants/containers/const locals."""

    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in const_locals or node.id in {"True", "False", "None"}
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_static_constant_expr(el, const_locals) for el in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_static_constant_expr(k, const_locals)) and _is_static_constant_expr(v, const_locals)
            for k, v in zip(node.keys, node.values, strict=False)
        )
    if isinstance(node, ast.UnaryOp):
        return _is_static_constant_expr(node.operand, const_locals)
    if isinstance(node, ast.BinOp):
        return _is_static_constant_expr(node.left, const_locals) and _is_static_constant_expr(node.right, const_locals)
    if isinstance(node, ast.BoolOp):
        return all(_is_static_constant_expr(v, const_locals) for v in node.values)
    if isinstance(node, ast.Compare):
        return _is_static_constant_expr(node.left, const_locals) and all(
            _is_static_constant_expr(c, const_locals) for c in node.comparators
        )
    if isinstance(node, ast.Subscript):
        return _is_static_constant_expr(node.value, const_locals) and _is_static_constant_expr(node.slice, const_locals)
    if isinstance(node, ast.Slice):
        return (
            (node.lower is None or _is_static_constant_expr(node.lower, const_locals))
            and (node.upper is None or _is_static_constant_expr(node.upper, const_locals))
            and (node.step is None or _is_static_constant_expr(node.step, const_locals))
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _PURE_CONST_BUILTINS:
        return all(_is_static_constant_expr(arg, const_locals) for arg in node.args) and all(
            _is_static_constant_expr(kw.value, const_locals) for kw in node.keywords
        )
    return False


def _eval_static_const_value(node: ast.AST, const_values: Mapping[str, object]) -> tuple[bool, object]:
    """Safely evaluate simple static Python expressions for dead-branch pruning (no code execution)."""

    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.Name):
        if node.id in const_values:
            return True, const_values[node.id]
        if node.id == "True":
            return True, True
        if node.id == "False":
            return True, False
        if node.id == "None":
            return True, None
        return False, None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals: list[object] = []
        for el in node.elts:
            ok, v = _eval_static_const_value(el, const_values)
            if not ok:
                return False, None
            vals.append(v)
        if isinstance(node, ast.Tuple):
            return True, tuple(vals)
        if isinstance(node, ast.Set):
            try:
                return True, set(vals)
            except TypeError:
                return False, None
        return True, vals
    if isinstance(node, ast.Dict):
        out: dict[object, object] = {}
        for k, v in zip(node.keys, node.values, strict=False):
            if k is None:
                return False, None
            ok_k, kv = _eval_static_const_value(k, const_values)
            ok_v, vv = _eval_static_const_value(v, const_values)
            if not (ok_k and ok_v):
                return False, None
            try:
                out[kv] = vv
            except TypeError:
                return False, None
        return True, out
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        ok, v = _eval_static_const_value(node.operand, const_values)
        return (True, not bool(v)) if ok else (False, None)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            last: object = True
            for val_node in node.values:
                ok, v = _eval_static_const_value(val_node, const_values)
                if not ok:
                    return False, None
                last = v
                if not bool(v):
                    return True, v
            return True, last
        if isinstance(node.op, ast.Or):
            last = False
            for val_node in node.values:
                ok, v = _eval_static_const_value(val_node, const_values)
                if not ok:
                    return False, None
                last = v
                if bool(v):
                    return True, v
            return True, last
    if isinstance(node, ast.Subscript):
        ok_b, base_val = _eval_static_const_value(node.value, const_values)
        ok_i, idx_val = _eval_static_const_value(node.slice, const_values)
        if ok_b and ok_i:
            try:
                return True, cast(Any, base_val)[idx_val]
            except IndexError, KeyError, TypeError:
                return False, None
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        ok_l, lv = _eval_static_const_value(node.left, const_values)
        ok_r, rv = _eval_static_const_value(node.comparators[0], const_values)
        if ok_l and ok_r:
            op = node.ops[0]
            if isinstance(op, ast.Eq):
                return True, lv == rv
            if isinstance(op, ast.NotEq):
                return True, lv != rv
            if isinstance(op, ast.Is):
                return True, lv is rv
            if isinstance(op, ast.IsNot):
                return True, lv is not rv
    return False, None


def _collect_reachable_statements(
    stmts: Sequence[ast.stmt],
    const_values: Mapping[str, object],
) -> list[ast.stmt]:
    """Return only statically reachable statements, pruning dead branches and post-return/raise code."""

    reachable: list[ast.stmt] = []
    local_consts = dict(const_values)
    for stmt in stmts:
        if isinstance(stmt, ast.If):
            ok, val = _eval_static_const_value(stmt.test, local_consts)
            if ok:
                branch = stmt.body if bool(val) else stmt.orelse
                reachable.extend(_collect_reachable_statements(branch, local_consts))
                continue
            reachable.append(stmt)
            continue
        if isinstance(stmt, ast.While):
            ok, val = _eval_static_const_value(stmt.test, local_consts)
            if ok and not bool(val):
                reachable.extend(_collect_reachable_statements(stmt.orelse, local_consts))
                continue
            reachable.append(stmt)
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            ok, val = _eval_static_const_value(stmt.value, local_consts)
            if ok:
                local_consts[stmt.targets[0].id] = val
            else:
                local_consts.pop(stmt.targets[0].id, None)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            ok, val = _eval_static_const_value(stmt.value, local_consts)
            if ok:
                local_consts[stmt.target.id] = val
            else:
                local_consts.pop(stmt.target.id, None)
        reachable.append(stmt)
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
    return reachable


def _iter_reachable_nodes(stmts: Sequence[ast.stmt], const_values: Mapping[str, object]) -> list[ast.AST]:
    """Walk AST nodes strictly inside reachable statements (never entering statically dead branches)."""

    nodes: list[ast.AST] = []
    for stmt in _collect_reachable_statements(stmts, const_values):
        if isinstance(stmt, (ast.If, ast.While)):
            nodes.append(stmt)
            nodes.extend(ast.walk(stmt.test))
            nodes.extend(_iter_reachable_nodes(stmt.body, const_values))
            nodes.extend(_iter_reachable_nodes(stmt.orelse, const_values))
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            nodes.append(stmt)
            nodes.extend(ast.walk(stmt.iter))
            nodes.extend(_iter_reachable_nodes(stmt.body, const_values))
            nodes.extend(_iter_reachable_nodes(stmt.orelse, const_values))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            nodes.append(stmt)
            for item in stmt.items:
                nodes.extend(ast.walk(item))
            nodes.extend(_iter_reachable_nodes(stmt.body, const_values))
        elif isinstance(stmt, ast.Try):
            nodes.append(stmt)
            nodes.extend(_iter_reachable_nodes(stmt.body, const_values))
            for handler in stmt.handlers:
                nodes.extend(_iter_reachable_nodes(handler.body, const_values))
            nodes.extend(_iter_reachable_nodes(stmt.orelse, const_values))
            nodes.extend(_iter_reachable_nodes(stmt.finalbody, const_values))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Do not blindly descend into nested uncalled function definitions here.
            continue
        else:
            nodes.extend(ast.walk(stmt))
    return nodes


def _is_dynamic_operand(node: ast.AST, const_locals: frozenset[str]) -> bool:
    if _is_static_constant_expr(node, const_locals):
        return False
    if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript)):
        return True
    if isinstance(node, ast.Name):
        return node.id not in const_locals
    return False


def _is_negative_control_assert(node: ast.Assert, const_locals: frozenset[str]) -> str | None:
    test = node.test
    # `assert not expr` (where expr is a real outcome, not a constant literal)
    if (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and _is_dynamic_operand(test.operand, const_locals)
    ):
        return f"assert not {ast.unparse(test.operand)}"
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        left = test.left
        op = test.ops[0]
        right = test.comparators[0]
        # `assert outcome is False` / `assert outcome == False`
        if isinstance(op, (ast.Is, ast.Eq)):
            if isinstance(right, ast.Constant) and right.value is False and _is_dynamic_operand(left, const_locals):
                return f"assert {ast.unparse(left)} is False"
            if isinstance(left, ast.Constant) and left.value is False and _is_dynamic_operand(right, const_locals):
                return f"assert {ast.unparse(right)} is False"
            # `assert outcome == "DENIED"` / `assert outcome == "FAIL"` (only on non-constant dynamic outcome)
            if (
                isinstance(right, ast.Constant)
                and isinstance(right.value, str)
                and _REJECTION_KEYWORD_RE.search(right.value)
                and _is_dynamic_operand(left, const_locals)
            ):
                return f"assert {ast.unparse(left)} == {right.value!r}"
        # `assert "SECURITY_..." in outcome`
        if (
            isinstance(op, ast.In)
            and isinstance(left, ast.Constant)
            and isinstance(left.value, str)
            and _REJECTION_KEYWORD_RE.search(left.value)
            and _is_dynamic_operand(right, const_locals)
        ):
            return f"assert {left.value!r} in {ast.unparse(right)}"
        # `assert proc.returncode != 0` / `assert rc != 0`
        if isinstance(op, (ast.NotEq, ast.Gt)) and isinstance(right, ast.Constant) and right.value == 0:
            left_text = ast.unparse(left).casefold()
            if any(
                tok in left_text for tok in ("returncode", "exit_code", "rc", "status_code")
            ) and _is_dynamic_operand(left, const_locals):
                return f"assert {ast.unparse(left)} != 0"
    return None


def _analyze_security_test_file(
    trel: str,
    tsrc: str,
) -> tuple[bool, list[str], str]:
    """Return `(has_positive, negative_evidence_list, reachable_code)` using AST for Python tests."""

    code_only = _strip_test_comments(trel, tsrc)
    if not trel.casefold().endswith(".py"):
        pos = bool(_NON_PY_POSITIVE_TEST_RE.search(code_only))
        neg_matches = [f"{trel}:{m.group(0)}" for m in _NON_PY_NEGATIVE_TEST_RE.finditer(code_only)]
        return (pos, neg_matches[:6], code_only)

    try:
        tree = ast.parse(tsrc, filename=trel)
    except SyntaxError:
        # Fail closed on syntax errors in test files.
        return (False, [], "")

    # Track module-level constant bindings for dead-branch pruning and constant-expression filtering.
    module_const_values: dict[str, object] = {}
    for top_stmt in tree.body:
        if (
            isinstance(top_stmt, ast.Assign)
            and len(top_stmt.targets) == 1
            and isinstance(top_stmt.targets[0], ast.Name)
        ):
            ok, val = _eval_static_const_value(top_stmt.value, module_const_values)
            if ok:
                module_const_values[top_stmt.targets[0].id] = val
        elif (
            isinstance(top_stmt, ast.AnnAssign) and isinstance(top_stmt.target, ast.Name) and top_stmt.value is not None
        ):
            ok, val = _eval_static_const_value(top_stmt.value, module_const_values)
            if ok:
                module_const_values[top_stmt.target.id] = val

    # Index functions/methods and select ONLY pytest/unittest `test_*` entrypoints plus
    # local helpers transitively called from reachable statements of those test entrypoints.
    funcs_by_name: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    entrypoints: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    all_defs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_defs.append(node)
            funcs_by_name.setdefault(node.name, []).append(node)
            if node.name.startswith("test_"):
                entrypoints.append(node)
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    all_defs.append(child)
                    funcs_by_name.setdefault(child.name, []).append(child)
                    if child.name.startswith("test_"):
                        entrypoints.append(child)

    scopes: list[list[ast.stmt]] = []
    if entrypoints:
        visited_ids: set[int] = set()
        queue: list[ast.FunctionDef | ast.AsyncFunctionDef] = list(entrypoints)
        while queue:
            fn_node = queue.pop(0)
            if id(fn_node) in visited_ids:
                continue
            visited_ids.add(id(fn_node))
            scopes.append(fn_node.body)
            for rnode in _iter_reachable_nodes(fn_node.body, module_const_values):
                if isinstance(rnode, ast.Call):
                    callee_name = (
                        rnode.func.id
                        if isinstance(rnode.func, ast.Name)
                        else rnode.func.attr
                        if isinstance(rnode.func, ast.Attribute)
                        else None
                    )
                    if callee_name and callee_name in funcs_by_name:
                        queue.extend(helper for helper in funcs_by_name[callee_name] if id(helper) not in visited_ids)
    elif not all_defs:
        scopes.append(tree.body)

    has_positive = False
    neg_evidence: list[str] = []
    reachable_text_parts: list[str] = []

    for body in scopes:
        # Track variables bound to any static constant expression (literals, empty containers,
        # constant subscripts like `[False][0]`, etc.) so toy assertions cannot impersonate controls.
        const_locals: set[str] = set(module_const_values.keys())
        local_vals = dict(module_const_values)
        reachable_stmts = _collect_reachable_statements(body, local_vals)
        for stmt in reachable_stmts:
            if isinstance(stmt, ast.Assign):
                if _is_static_constant_expr(stmt.value, frozenset(const_locals)):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            const_locals.add(target.id)
                else:
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            const_locals.discard(target.id)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if stmt.value is not None and _is_static_constant_expr(stmt.value, frozenset(const_locals)):
                    const_locals.add(stmt.target.id)
                else:
                    const_locals.discard(stmt.target.id)
        frozen_consts = frozenset(const_locals)
        for stmt in reachable_stmts:
            with contextlib.suppress(Exception):
                reachable_text_parts.append(ast.unparse(stmt))

        for node in _iter_reachable_nodes(body, local_vals):
            if isinstance(node, ast.Call):
                raises_hit = _is_raises_call(node)
                if raises_hit is not None:
                    neg_evidence.append(f"{trel}:{raises_hit}")
                    continue
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in {"assertEqual", "assertTrue", "assertIn", "assertIsNotNone"}:
                        has_positive = True
                    elif (
                        node.func.attr == "assertFalse"
                        and node.args
                        and _is_dynamic_operand(node.args[0], frozen_consts)
                    ):
                        neg_evidence.append(f"{trel}:assertFalse({ast.unparse(node.args[0])})")
            elif isinstance(node, ast.Assert):
                if _is_static_constant_expr(node.test, frozen_consts):
                    continue
                neg_hit = _is_negative_control_assert(node, frozen_consts)
                if neg_hit is not None:
                    neg_evidence.append(f"{trel}:{neg_hit}")
                else:
                    has_positive = True

    dedup_neg = list(dict.fromkeys(neg_evidence))
    return (has_positive, dedup_neg[:10], "\n".join(reachable_text_parts))


def _discover_cargo_check_dirs(root: Path, changed_files: Sequence[str]) -> tuple[Path, ...]:
    """Return workspace root and any Cargo manifest directories (including subdirectories) to inspect."""

    dirs: list[Path] = []
    seen: set[str] = set()

    def _add(path: Path) -> None:
        key = os.path.normcase(str(path.resolve(strict=False)))
        if key not in seen and path.is_dir():
            seen.add(key)
            dirs.append(path)

    if (
        (root / "Cargo.toml").is_file()
        or (root / ".cargo" / "config.toml").is_file()
        or (root / ".cargo" / "config").is_file()
    ):
        _add(root)
    for rel in changed_files:
        clean = rel.replace("\\", "/").strip()
        if clean.casefold().endswith(".rs") or Path(clean).name == "Cargo.toml" or ".cargo/" in clean:
            _add(root)
            try:
                candidate = (root / clean).resolve(strict=False)
                candidate.relative_to(root)
            except OSError, ValueError:
                continue
            cur = candidate.parent if candidate.is_file() or not candidate.is_dir() else candidate
            while cur != root and root in cur.parents:
                if (
                    (cur / "Cargo.toml").is_file()
                    or (cur / ".cargo" / "config.toml").is_file()
                    or (cur / ".cargo" / "config").is_file()
                ):
                    _add(cur)
                cur = cur.parent

    skip_dirs = {".git", ".venv", "venv", "target", "node_modules", "__pycache__", ".local", "graphify-out"}
    for current_dir, subdirs, filenames in os.walk(root):
        cur_path = Path(current_dir)
        try:
            rel_parts = cur_path.relative_to(root).parts
        except ValueError:
            subdirs[:] = []
            continue
        if len(rel_parts) >= 4:
            subdirs[:] = []
        else:
            subdirs[:] = [d for d in subdirs if d not in skip_dirs and not _is_redirected_fs_node(cur_path / d)]
        if (
            "Cargo.toml" in filenames
            or (cur_path / ".cargo" / "config.toml").is_file()
            or (cur_path / ".cargo" / "config").is_file()
        ):
            _add(cur_path)
    return tuple(dirs)


def evaluate_security_boundaries(
    workspace_root: Path | str,
    changed_files: Sequence[str],
    *,
    test_files: Sequence[str] = (),
    check_cargo_config: bool = True,
    run_adversarial_corpus: bool = True,
    run_canary_leak_guard: bool = True,
    telemetry_surfaces: Mapping[str, object] | None = None,
    canary_secret: str | None = None,
) -> dict[str, object]:
    """Run full AESE security-boundary differential check, offline adversarial corpus, and canary leak guard."""

    root = Path(workspace_root).expanduser().resolve()
    triggered_boundaries = classify_security_sensitive_diff(root, changed_files)
    explicit_tests = [
        p.replace("\\", "/") for p in (*test_files, *(p for p in changed_files if _is_test_scoped_path(p)))
    ]
    unique_tests = list(dict.fromkeys(explicit_tests))

    error_codes: list[str] = []
    cargo_hijack_detected = False
    if check_cargo_config:
        cargo_dirs = _discover_cargo_check_dirs(root, changed_files)
        env_snapshot = dict(os.environ)
        for cargo_dir in cargo_dirs:
            if detect_cargo_runner_override(
                ("cargo", "test"),
                cwd=cargo_dir,
                environment=env_snapshot,
            ):
                cargo_hijack_detected = True
                error_codes.append("CARGO_RUNNER_HIJACK_DETECTED")
                break

    any_positive_test = False
    any_negative_control = False
    negative_evidence: list[str] = []
    analyzed_tests: list[tuple[str, bool, list[str], str]] = []
    for trel in unique_tests:
        tsrc = _safe_read_workspace_file(root, trel)
        if tsrc is None:
            continue
        pos_ok, neg_hits, code_only = _analyze_security_test_file(trel, tsrc)
        if pos_ok:
            any_positive_test = True
        if neg_hits:
            any_negative_control = True
            negative_evidence.extend(neg_hits)
        analyzed_tests.append((trel, pos_ok, neg_hits, code_only))

    obligations: list[dict[str, object]] = []
    all_boundaries_positive = bool(triggered_boundaries)
    all_boundaries_negative = bool(triggered_boundaries)
    for boundary_name, hits in sorted(triggered_boundaries.items()):
        signal_re = _BOUNDARY_TEST_SIGNALS[boundary_name]
        # Always require boundary-relevant signals inside reachable test code, even on single-boundary diffs.
        b_pos = any(pos_ok and bool(signal_re.search(code_only)) for _t, pos_ok, _n, code_only in analyzed_tests)
        b_neg = any(
            bool(neg_hits) and bool(signal_re.search(code_only)) for _t, _p, neg_hits, code_only in analyzed_tests
        )
        if not b_pos:
            all_boundaries_positive = False
        if not b_neg:
            all_boundaries_negative = False
        obligations.append(
            {
                "obligation_id": f"SEC-{boundary_name}-POSITIVE",
                "boundary": boundary_name,
                "surface": f"security/{boundary_name}",
                "kind": "POSITIVE_ALLOWED",
                "status": "COVERED" if b_pos else "UNCOVERED",
                "triggers": hits[:6],
            }
        )
        obligations.append(
            {
                "obligation_id": f"SEC-{boundary_name}-DENIED",
                "boundary": boundary_name,
                "surface": f"security/{boundary_name}",
                "kind": "CONCRETE_DENIED",
                "status": "COVERED" if b_neg else "UNCOVERED",
                "triggers": hits[:6],
            }
        )

    has_positive_test = all_boundaries_positive if triggered_boundaries else any_positive_test
    has_negative_control = all_boundaries_negative if triggered_boundaries else any_negative_control

    if triggered_boundaries and not has_positive_test:
        error_codes.append("SECURITY_POSITIVE_CONTROL_MISSING")
    if triggered_boundaries and not has_negative_control:
        error_codes.append("SECURITY_NEGATIVE_CONTROL_MISSING")

    corpus_dict: dict[str, object] | None = None
    if run_adversarial_corpus:
        # Select relevant corpus categories for touched boundaries (or full suite when security-sensitive).
        selected_cats: list[Literal["PATH_FS_ESCAPE", "URL_SSRF_CONFUSION", "SUBPROCESS_ENV_INJECTION"]] = []
        if "FILESYSTEM_PATH_IO" in triggered_boundaries or not triggered_boundaries:
            selected_cats.append("PATH_FS_ESCAPE")
        if "URL_HTTP_EGRESS" in triggered_boundaries or not triggered_boundaries:
            selected_cats.append("URL_SSRF_CONFUSION")
        if "SUBPROCESS_ENV_EXEC" in triggered_boundaries or not triggered_boundaries:
            selected_cats.append("SUBPROCESS_ENV_INJECTION")
        if not selected_cats:
            selected_cats = ["PATH_FS_ESCAPE", "URL_SSRF_CONFUSION", "SUBPROCESS_ENV_INJECTION"]
        corpus = run_adversarial_vector_corpus(
            categories=tuple(selected_cats),
            scratch_root=root / ".local" / "tmp" / "evaluator",
            run_live_fs_vectors=True,
        )
        corpus_dict = corpus.as_summary_dict()
        for code in corpus.error_codes:
            if code not in error_codes:
                error_codes.append(code)

    canary_dict: dict[str, object] | None = None
    if run_canary_leak_guard:
        canary_rep = run_secret_canary_leak_guard(
            telemetry_surfaces,
            canary_secret=canary_secret,
            verify_env_redaction=True,
        )
        canary_dict = canary_rep.as_dict()
        for code in canary_rep.error_codes:
            if code not in error_codes:
                error_codes.append(code)

    ok = not error_codes
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "security_sensitive": bool(triggered_boundaries),
        "triggered_boundaries": sorted(triggered_boundaries.keys()),
        "cargo_runner_hijack_detected": cargo_hijack_detected,
        "has_positive_test": has_positive_test,
        "has_negative_control": has_negative_control,
        "negative_control_evidence": negative_evidence,
        "obligations": obligations,
        "adversarial_corpus": corpus_dict,
        "canary_leak_guard": canary_dict,
        "error_codes": error_codes,
    }


__all__ = [
    "AUDIT_LEDGER_SCHEMA",
    "AUDIT_SCOPE_STATES",
    "AUDIT_SEVERITIES",
    "AUDIT_VERDICTS",
    "MAX_REPRODUCER_TIMEOUT_SECONDS",
    "PATH_FS_ESCAPE_CORPUS",
    "SECURITY_BOUNDARY_RULES",
    "SUBPROCESS_ENV_INJECTION_CORPUS",
    "URL_SSRF_CONFUSION_CORPUS",
    "AdversarialCorpusReport",
    "AdversarialVectorCase",
    "AdversarialVectorOutcome",
    "AuditExploitChain",
    "AuditFindingRecord",
    "AuditLedgerError",
    "AuditReproductionProof",
    "AuditScopeEntry",
    "AuditScopeState",
    "AuditSeverity",
    "AuditSourceTrace",
    "AuditVerdict",
    "CanaryLeakReport",
    "SecurityBoundaryError",
    "SecurityBoundaryKind",
    "VerifiedAuditLedger",
    "classify_security_sensitive_diff",
    "compute_file_sha256",
    "evaluate_security_boundaries",
    "export_confirmed_audit_findings_to_sarif",
    "inject_security_obligations_into_ledger",
    "make_deterministic_canary",
    "run_adversarial_vector_corpus",
    "run_secret_canary_leak_guard",
    "validate_path_boundary",
    "validate_subprocess_env_var",
    "validate_subprocess_positional_arg",
    "validate_url_authority",
]
