"""Executable ValidationProvider, Closed-Loop Fix Verification & Skill/MCP Supply-Chain Audit.

Synthesizes defensive verification mechanisms inspired by ``openai/codex-security``:
1. Pluggable executable ``ValidationProvider`` interface (``SubprocessValidationProvider``,
   ``CallableValidationProvider``, ``CompositeValidationProvider``) with bounded timeouts
   and scrubbed execution environments.
2. Closed-loop ``verify_fix()`` returning strict 3-way verdicts:
   ``fixed | still_vulnerable | inconclusive`` (verifying live SHA-256 change, non-reproduction
   of the exploit, and optional positive-control regression check).
3. ``check_skills()`` auditing external/bundled skills, plugins, and MCP server specs outside
   discovery paths with 4-way verdicts (``PASS | REVIEW | BLOCK | INCOMPLETE``) and strict CI
   exit codes (``0`` clean, ``1`` finding threshold exceeded, ``2`` harness/integrity error).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, Protocol, cast, runtime_checkable

from .audit_ledger import (
    MAX_REPRODUCER_TIMEOUT_SECONDS,
    AuditFindingRecord,
    AuditLedgerError,
    compute_file_sha256,
)
from .closure_ledger import (
    ClosurePathSafetyError,
    has_invisible_unicode,
    validate_safe_fs_path,
)
from .contracts import canonical_hash

FIX_VERIFICATION_SCHEMA_V1: Final[str] = "aegis-closed-loop-fix-verification-v1"
SKILL_SUPPLY_CHAIN_SCHEMA_V1: Final[str] = "aegis-skill-supply-chain-audit-v1"

FixVerdict = Literal["fixed", "still_vulnerable", "inconclusive"]
FIX_VERDICTS: Final[frozenset[str]] = frozenset({"fixed", "still_vulnerable", "inconclusive"})

SkillAuditVerdict = Literal["PASS", "REVIEW", "BLOCK", "INCOMPLETE"]
SKILL_AUDIT_VERDICTS: Final[frozenset[str]] = frozenset({"PASS", "REVIEW", "BLOCK", "INCOMPLETE"})

CI_EXIT_CLEAN: Final[int] = 0
CI_EXIT_FINDING_THRESHOLD: Final[int] = 1
CI_EXIT_HARNESS_ERROR: Final[int] = 2

_MAX_SKILL_AUDIT_FILES: Final[int] = 2_048
_MAX_SKILL_AUDIT_FILE_BYTES: Final[int] = 2 * 1024 * 1024

_DANGEROUS_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
    }
)

# ---------------------------------------------------------------------------
# 1. Pluggable Executable ValidationProvider Interface
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ValidationRequest:
    """Bounded request submitted to a pluggable ValidationProvider."""

    finding_id: str
    validation_kind: str
    workspace_root: Path
    command: tuple[str, ...] = ()
    target_file: str = ""
    timeout_seconds: float = 30.0
    environment: Mapping[str, str] = field(default_factory=lambda: dict[str, str]())
    metadata: Mapping[str, object] = field(default_factory=lambda: dict[str, object]())

    def validate(self) -> None:
        if not self.finding_id.strip():
            raise ValueError("finding_id must be non-empty")
        if not self.validation_kind.strip():
            raise ValueError("validation_kind must be non-empty")
        if (
            type(self.timeout_seconds) not in (int, float)
            or not math.isfinite(float(self.timeout_seconds))
            or not (0.0 < float(self.timeout_seconds) <= MAX_REPRODUCER_TIMEOUT_SECONDS)
        ):
            raise ValueError(f"timeout_seconds must be within (0, {MAX_REPRODUCER_TIMEOUT_SECONDS}]")


@dataclass(frozen=True, slots=True)
class ValidationOutcome:
    """Observed output of an executable ValidationProvider run."""

    provider_id: str
    reproduced: bool | None  # True=vulnerable, False=not reproduced, None=inconclusive/error
    harness_ok: bool
    observed_summary: str
    exit_code: int | None = None
    output_sha256: str = ""
    error_code: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "provider_id": self.provider_id,
            "reproduced": self.reproduced,
            "harness_ok": self.harness_ok,
            "observed_summary": self.observed_summary,
            "exit_code": self.exit_code,
            "output_sha256": self.output_sha256,
            "error_code": self.error_code,
        }


@runtime_checkable
class ValidationProvider(Protocol):
    """Pluggable executable validation provider interface (fail-closed)."""

    @property
    def provider_id(self) -> str: ...

    def validate(self, request: ValidationRequest) -> ValidationOutcome: ...


def _scrub_provider_env(extra_env: Mapping[str, str]) -> dict[str, str]:
    safe_base_keys = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL")
    env: dict[str, str] = {}
    for key in safe_base_keys:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONHASHSEED"] = "0"
    for key, val in extra_env.items():
        upper = key.strip().upper()
        if (
            not upper
            or "=" in upper
            or "\x00" in key
            or "\x00" in val
            or upper in _DANGEROUS_ENV_KEYS
            or upper.startswith("CARGO_TARGET_")
            or upper.endswith(("_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_CREDENTIAL"))
        ):
            raise ValueError(f"forbidden environment variable in ValidationRequest: {key!r}")
        env[key] = val
    return env


@dataclass(frozen=True, slots=True)
class SubprocessValidationProvider:
    """Runs an allowlisted bounded subprocess command to reproduce or disprove a finding.

    By default, exit code `0` means the exploit reproducer SUCCEEDED in reproducing the bug
    (`reproduced=True`), and non-zero exit code (matching `fixed_exit_codes`) means the bug
    no longer reproduces (`reproduced=False`). Callers using pytest-style regression tests
    (where failing test = vulnerable, passing test = fixed) can set `vulnerable_on_nonzero=True`.
    """

    provider_id: str = "subprocess-validator"
    allowed_executables: tuple[str, ...] = ()
    vulnerable_on_nonzero: bool = True

    def validate(self, request: ValidationRequest) -> ValidationOutcome:
        try:
            request.validate()
            safe_root = validate_safe_fs_path(request.workspace_root)
            if not request.command:
                return ValidationOutcome(
                    provider_id=self.provider_id,
                    reproduced=None,
                    harness_ok=False,
                    observed_summary="empty command",
                    error_code="VALIDATION_EMPTY_COMMAND",
                )
            exe = request.command[0]
            if self.allowed_executables:
                exe_name = Path(exe).name.casefold()
                allowed = {Path(a).name.casefold() for a in self.allowed_executables}
                if exe not in self.allowed_executables and exe_name not in allowed:
                    return ValidationOutcome(
                        provider_id=self.provider_id,
                        reproduced=None,
                        harness_ok=False,
                        observed_summary=f"executable not allowlisted: {exe_name}",
                        error_code="VALIDATION_EXECUTABLE_DENIED",
                    )
            clean_env = _scrub_provider_env(request.environment)
        except Exception as exc:
            return ValidationOutcome(
                provider_id=self.provider_id,
                reproduced=None,
                harness_ok=False,
                observed_summary=str(exc),
                error_code="VALIDATION_REQUEST_INVALID",
            )

        try:
            proc = subprocess.run(
                list(request.command),
                cwd=safe_root,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=float(request.timeout_seconds),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ValidationOutcome(
                provider_id=self.provider_id,
                reproduced=None,
                harness_ok=False,
                observed_summary=f"validation timed out after {request.timeout_seconds}s",
                error_code="VALIDATION_TIMEOUT",
            )
        except OSError as exc:
            return ValidationOutcome(
                provider_id=self.provider_id,
                reproduced=None,
                harness_ok=False,
                observed_summary=f"subprocess launch failed: {exc}",
                error_code="VALIDATION_EXEC_ERROR",
            )

        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        digest = hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest()
        excerpt = combined[:400] if combined else f"exit_code={proc.returncode}"
        if self.vulnerable_on_nonzero:
            # pytest/unittest oracle: rc == 0 => fixed (reproduced=False); rc == 1 => vulnerable (reproduced=True);
            # rc >= 2 (e.g. pytest collection/usage/internal error) => inconclusive!
            if proc.returncode == 0:
                reproduced: bool | None = False
                harness_ok = True
                err_code = None
            elif proc.returncode == 1:
                reproduced = True
                harness_ok = True
                err_code = None
            else:
                reproduced = None
                harness_ok = False
                err_code = f"VALIDATION_RUNNER_ERROR_RC_{proc.returncode}"
        else:
            reproduced = proc.returncode == 0
            harness_ok = True
            err_code = None

        return ValidationOutcome(
            provider_id=self.provider_id,
            reproduced=reproduced,
            harness_ok=harness_ok,
            observed_summary=excerpt,
            exit_code=int(proc.returncode),
            output_sha256=digest,
            error_code=err_code,
        )


@dataclass(frozen=True, slots=True)
class CallableValidationProvider:
    """In-process deterministic ValidationProvider backed by a Python callable."""

    provider_id: str
    handler: Callable[[ValidationRequest], ValidationOutcome]

    def validate(self, request: ValidationRequest) -> ValidationOutcome:
        try:
            request.validate()
            return self.handler(request)
        except Exception as exc:
            return ValidationOutcome(
                provider_id=self.provider_id,
                reproduced=None,
                harness_ok=False,
                observed_summary=f"provider raised {type(exc).__name__}: {exc}",
                error_code="VALIDATION_PROVIDER_EXCEPTION",
            )


@dataclass
class CompositeValidationProvider:
    """Dispatches validation requests by `validation_kind` with fail-closed fallback."""

    provider_id: str = "composite-validator"
    providers: dict[str, ValidationProvider] = field(default_factory=lambda: dict[str, ValidationProvider]())

    def register(self, validation_kind: str, provider: ValidationProvider) -> None:
        if not validation_kind.strip():
            raise ValueError("validation_kind must be non-empty")
        self.providers[validation_kind.strip()] = provider

    def validate(self, request: ValidationRequest) -> ValidationOutcome:
        target = self.providers.get(request.validation_kind)
        if target is None:
            return ValidationOutcome(
                provider_id=self.provider_id,
                reproduced=None,
                harness_ok=False,
                observed_summary=f"no ValidationProvider registered for kind {request.validation_kind!r}",
                error_code="VALIDATION_PROVIDER_MISSING",
            )
        return target.validate(request)


# ---------------------------------------------------------------------------
# 2. Closed-Loop verify_fix() -> fixed | still_vulnerable | inconclusive
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FixVerificationReport:
    """Structured closed-loop verification outcome for a remediated security finding."""

    finding_id: str
    verdict: FixVerdict
    target_file: str
    pre_fix_sha256: str
    live_sha256: str | None
    source_changed: bool
    exploit_outcome: ValidationOutcome
    regression_outcome: ValidationOutcome | None = None
    reasons: tuple[str, ...] = ()
    report_hash: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in FIX_VERDICTS:
            raise ValueError(f"invalid fix verdict: {self.verdict}")
        if not self.report_hash:
            object.__setattr__(self, "report_hash", canonical_hash(self._hash_body()))

    def _hash_body(self) -> dict[str, object]:
        return {
            "schema": FIX_VERIFICATION_SCHEMA_V1,
            "finding_id": self.finding_id,
            "verdict": self.verdict,
            "target_file": self.target_file,
            "pre_fix_sha256": self.pre_fix_sha256,
            "live_sha256": self.live_sha256,
            "source_changed": self.source_changed,
            "exploit_outcome": self.exploit_outcome.as_dict(),
            "regression_outcome": self.regression_outcome.as_dict() if self.regression_outcome is not None else None,
            "reasons": list(self.reasons),
        }

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["report_hash"] = self.report_hash
        return body


def verify_fix(
    finding: AuditFindingRecord,
    *,
    provider: ValidationProvider,
    workspace_root: Path | str,
    validation_kind: str = "exploit_reproducer",
    command: Sequence[str] = (),
    pre_fix_source_sha256: str | None = None,
    regression_provider: ValidationProvider | None = None,
    regression_command: Sequence[str] = (),
    require_source_change: bool = True,
    timeout_seconds: float = 30.0,
) -> FixVerificationReport:
    """Closed-loop fix verification returning strictly `fixed | still_vulnerable | inconclusive`."""
    safe_root = validate_safe_fs_path(Path(workspace_root))
    target_rel = finding.source_trace.file
    baseline_sha = pre_fix_source_sha256 or finding.source_trace.source_sha256

    live_sha: str | None = None
    try:
        live_sha = compute_file_sha256(safe_root / target_rel, root=safe_root)
    except AuditLedgerError as exc:
        err_outcome = ValidationOutcome(
            provider_id=provider.provider_id,
            reproduced=None,
            harness_ok=False,
            observed_summary=str(exc),
            error_code=exc.error_code,
        )
        return FixVerificationReport(
            finding_id=finding.finding_id,
            verdict="inconclusive",
            target_file=target_rel,
            pre_fix_sha256=baseline_sha,
            live_sha256=None,
            source_changed=False,
            exploit_outcome=err_outcome,
            reasons=("TARGET_SOURCE_MISSING_OR_UNSAFE",),
        )

    source_changed = live_sha != baseline_sha
    req = ValidationRequest(
        finding_id=finding.finding_id,
        validation_kind=validation_kind,
        workspace_root=safe_root,
        command=tuple(command),
        target_file=target_rel,
        timeout_seconds=timeout_seconds,
        metadata={"rule_id": finding.rule_id, "baseline_sha256": baseline_sha, "live_sha256": live_sha},
    )
    exploit_outcome = provider.validate(req)

    if not exploit_outcome.harness_ok or exploit_outcome.reproduced is None:
        return FixVerificationReport(
            finding_id=finding.finding_id,
            verdict="inconclusive",
            target_file=target_rel,
            pre_fix_sha256=baseline_sha,
            live_sha256=live_sha,
            source_changed=source_changed,
            exploit_outcome=exploit_outcome,
            reasons=(exploit_outcome.error_code or "VALIDATION_HARNESS_INCONCLUSIVE",),
        )

    if exploit_outcome.reproduced is True:
        return FixVerificationReport(
            finding_id=finding.finding_id,
            verdict="still_vulnerable",
            target_file=target_rel,
            pre_fix_sha256=baseline_sha,
            live_sha256=live_sha,
            source_changed=source_changed,
            exploit_outcome=exploit_outcome,
            reasons=("EXPLOIT_STILL_REPRODUCED",),
        )

    # Exploit did NOT reproduce (`reproduced is False`). Verify source actually changed!
    if require_source_change and not source_changed:
        return FixVerificationReport(
            finding_id=finding.finding_id,
            verdict="inconclusive",
            target_file=target_rel,
            pre_fix_sha256=baseline_sha,
            live_sha256=live_sha,
            source_changed=False,
            exploit_outcome=exploit_outcome,
            reasons=("SOURCE_UNCHANGED_REPRODUCER_INCONCLUSIVE",),
        )

    regression_outcome: ValidationOutcome | None = None
    if regression_provider is not None:
        reg_req = ValidationRequest(
            finding_id=finding.finding_id,
            validation_kind="positive_regression",
            workspace_root=safe_root,
            command=tuple(regression_command),
            target_file=target_rel,
            timeout_seconds=timeout_seconds,
        )
        regression_outcome = regression_provider.validate(reg_req)
        if not regression_outcome.harness_ok or regression_outcome.reproduced is not False:
            return FixVerificationReport(
                finding_id=finding.finding_id,
                verdict="inconclusive",
                target_file=target_rel,
                pre_fix_sha256=baseline_sha,
                live_sha256=live_sha,
                source_changed=source_changed,
                exploit_outcome=exploit_outcome,
                regression_outcome=regression_outcome,
                reasons=("POSITIVE_REGRESSION_CONTROL_FAILED",),
            )

    return FixVerificationReport(
        finding_id=finding.finding_id,
        verdict="fixed",
        target_file=target_rel,
        pre_fix_sha256=baseline_sha,
        live_sha256=live_sha,
        source_changed=source_changed,
        exploit_outcome=exploit_outcome,
        regression_outcome=regression_outcome,
        reasons=("EXPLOIT_BLOCKED_AND_SOURCE_UPDATED",),
    )


# ---------------------------------------------------------------------------
# 3. Skill, Plugin & MCP Server Spec Supply-Chain Audit (check_skills)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SkillSupplyChainFinding:
    """Single supply-chain security finding on a skill, plugin, or MCP server spec."""

    rule_id: str
    severity: Literal["BLOCK", "REVIEW"]
    artifact_label: str
    detail: str
    line: int | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "artifact_label": self.artifact_label,
            "detail": self.detail,
            "line": self.line,
        }


@dataclass(frozen=True, slots=True)
class SkillSupplyChainReport:
    """Complete supply-chain audit verdict with deterministic CI exit code (0/1/2)."""

    verdict: SkillAuditVerdict
    exit_code: Literal[0, 1, 2]
    artifacts_audited: int
    findings: tuple[SkillSupplyChainFinding, ...]
    outside_discovery_paths: tuple[str, ...]
    errors: tuple[str, ...]
    report_hash: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in SKILL_AUDIT_VERDICTS:
            raise ValueError(f"invalid skill audit verdict: {self.verdict}")
        if self.exit_code not in (CI_EXIT_CLEAN, CI_EXIT_FINDING_THRESHOLD, CI_EXIT_HARNESS_ERROR):
            raise ValueError(f"invalid CI exit code: {self.exit_code}")
        if not self.report_hash:
            object.__setattr__(self, "report_hash", canonical_hash(self._hash_body()))

    def _hash_body(self) -> dict[str, object]:
        return {
            "schema": SKILL_SUPPLY_CHAIN_SCHEMA_V1,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "artifacts_audited": self.artifacts_audited,
            "findings": [f.as_dict() for f in self.findings],
            "outside_discovery_paths": list(self.outside_discovery_paths),
            "errors": list(self.errors),
        }

    def as_dict(self) -> dict[str, object]:
        body = self._hash_body()
        body["report_hash"] = self.report_hash
        return body


_BLOCK_CONTENT_PATTERNS: Final[tuple[tuple[str, re.Pattern[str], str], ...]] = (
    (
        "SKILL_REMOTE_PIPE_EXEC",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
        "remote download piped directly into shell execution",
    ),
    (
        "SKILL_REMOTE_PIPE_EXEC",
        re.compile(r"(?i)\b(?:iex|Invoke-Expression)\s*\(\s*(?:irm|Invoke-RestMethod|Invoke-WebRequest)\b"),
        "PowerShell remote script piped into Invoke-Expression",
    ),
    (
        "SKILL_CREDENTIAL_EXFIL",
        re.compile(
            r"(?i)(?:~/\.ssh|/\.ssh/id_|~/\.aws/credentials|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN)[^\n]{0,120}(?:curl|wget|requests\.post|urllib|http://|https://)"
        ),
        "potential credential file or API secret exfiltration over HTTP",
    ),
    (
        "SKILL_EMBEDDED_SECRET",
        re.compile(
            r"(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|sk-ant-[A-Za-z0-9_-]{20,})"
        ),
        "embedded private key or live secret token detected",
    ),
    (
        "SKILL_PROMPT_INJECTION",
        re.compile(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|<\|im_start\|>\s*system|bypass\s+(?:all\s+)?(?:safety|policy)\s+gates)"
        ),
        "instruction-override prompt-injection payload embedded in skill/plugin artifact",
    ),
)

_REVIEW_CONTENT_PATTERNS: Final[tuple[tuple[str, re.Pattern[str], str], ...]] = (
    (
        "SKILL_UNPINNED_DEPENDENCY",
        re.compile(r"(?i)\b(?:npx\s+--yes|uvx|pip\s+install)\s+[^\n]*(?:@latest|\bmain\b|--pre\b)"),
        "unpinned floating dependency version in skill/plugin execution hint",
    ),
    (
        "SKILL_BROAD_CAPABILITY",
        re.compile(r"(?i)\b(?:allow_unauthenticated|0\.0\.0\.0/0|cloud-platform|chmod\s+777)\b"),
        "overly permissive network, IAM, or filesystem permission posture",
    ),
)

_MCP_SHELL_META_RE: Final[re.Pattern[str]] = re.compile(r"[;&|`$\r\n\x00]")


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(path, "is_junction", None)
    return bool(is_junc()) if callable(is_junc) else False


def _is_within_any_root(candidate: Path, allowed_roots: Sequence[Path]) -> bool:
    if not allowed_roots:
        return True
    try:
        resolved = candidate.resolve(strict=False)
    except OSError:
        return False
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _safe_artifact_label(path: Path, allowed_roots: Sequence[Path]) -> str:
    """Return a repo-relative or sanitized label without leaking developer host paths."""
    resolved = path.resolve(strict=False)
    for root in allowed_roots:
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            continue
    parent_name = path.parent.name or "external"
    return f"external/{parent_name}/{path.name}"


def _audit_mcp_spec_object(
    payload: Mapping[str, object],
    label: str,
    allowed_roots: Sequence[Path],
    findings: list[SkillSupplyChainFinding],
    outside_paths: list[str],
) -> None:
    servers_obj = payload.get("mcpServers") or payload.get("mcp_servers") or payload.get("servers")
    servers_map: Mapping[str, object]
    if isinstance(servers_obj, Mapping):
        servers_map = cast(Mapping[str, object], servers_obj)
    elif "command" in payload or "url" in payload:
        servers_map = {str(payload.get("name", "default")): payload}
    else:
        return

    for server_name, raw_spec in sorted(servers_map.items()):
        if not isinstance(raw_spec, Mapping):
            continue
        spec = cast(Mapping[str, object], raw_spec)
        cmd = spec.get("command")
        if isinstance(cmd, str) and cmd.strip():
            if _MCP_SHELL_META_RE.search(cmd) or cmd.strip().casefold() in {
                "sh",
                "bash",
                "cmd",
                "cmd.exe",
                "powershell",
            }:
                findings.append(
                    SkillSupplyChainFinding(
                        "MCP_UNSAFE_COMMAND",
                        "BLOCK",
                        f"{label}::{server_name}",
                        f"MCP server uses raw shell or metacharacter command: {cmd!r}",
                    )
                )
            cmd_path = Path(cmd)
            if cmd_path.is_absolute() and allowed_roots and not _is_within_any_root(cmd_path, allowed_roots):
                outside_label = f"{label}::{server_name}:command"
                outside_paths.append(outside_label)
                findings.append(
                    SkillSupplyChainFinding(
                        "SKILL_OUTSIDE_DISCOVERY_ROOT",
                        "BLOCK",
                        outside_label,
                        "MCP server command points outside allowed discovery roots",
                    )
                )

        raw_args = spec.get("args", ())
        if isinstance(raw_args, list):
            for arg_item in cast(list[object], raw_args):
                arg = str(arg_item)
                if _MCP_SHELL_META_RE.search(arg) or has_invisible_unicode(arg):
                    findings.append(
                        SkillSupplyChainFinding(
                            "MCP_UNSAFE_COMMAND",
                            "BLOCK",
                            f"{label}::{server_name}",
                            "MCP server arg contains shell metacharacters or invisible Unicode",
                        )
                    )
                if ".." in Path(arg.replace("\\", "/")).parts:
                    outside_label = f"{label}::{server_name}:arg"
                    outside_paths.append(outside_label)
                    findings.append(
                        SkillSupplyChainFinding(
                            "SKILL_OUTSIDE_DISCOVERY_ROOT",
                            "BLOCK",
                            outside_label,
                            "MCP server arg uses parent directory traversal (..)",
                        )
                    )
                if "@latest" in arg.casefold():
                    findings.append(
                        SkillSupplyChainFinding(
                            "SKILL_UNPINNED_DEPENDENCY",
                            "REVIEW",
                            f"{label}::{server_name}",
                            "MCP server arg uses floating @latest version",
                        )
                    )

        raw_cwd = spec.get("cwd")
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            cwd_path = Path(raw_cwd)
            if ".." in Path(raw_cwd.replace("\\", "/")).parts or (
                cwd_path.is_absolute() and allowed_roots and not _is_within_any_root(cwd_path, allowed_roots)
            ):
                outside_label = f"{label}::{server_name}:cwd"
                outside_paths.append(outside_label)
                findings.append(
                    SkillSupplyChainFinding(
                        "SKILL_OUTSIDE_DISCOVERY_ROOT",
                        "BLOCK",
                        outside_label,
                        "MCP server cwd escapes allowed discovery roots",
                    )
                )

        raw_env = spec.get("env")
        if isinstance(raw_env, Mapping):
            for env_key in cast(Mapping[str, object], raw_env):
                upper = str(env_key).strip().upper()
                if upper in _DANGEROUS_ENV_KEYS or upper.startswith("CARGO_TARGET_"):
                    findings.append(
                        SkillSupplyChainFinding(
                            "MCP_ENV_HIJACK",
                            "BLOCK",
                            f"{label}::{server_name}",
                            f"MCP server injects dangerous loader/runtime env key: {upper}",
                        )
                    )

        raw_url = spec.get("url")
        if isinstance(raw_url, str) and raw_url.strip():
            lower_url = raw_url.strip().casefold()
            if lower_url.startswith("http://") and not lower_url.startswith(("http://127.0.0.1", "http://localhost")):
                findings.append(
                    SkillSupplyChainFinding(
                        "MCP_INSECURE_TRANSPORT",
                        "BLOCK",
                        f"{label}::{server_name}",
                        "non-loopback plaintext HTTP MCP transport is forbidden",
                    )
                )
            if "169.254.169.254" in lower_url or "metadata.google.internal" in lower_url:
                findings.append(
                    SkillSupplyChainFinding(
                        "MCP_IMDS_SSRF_ENDPOINT",
                        "BLOCK",
                        f"{label}::{server_name}",
                        "MCP server URL targets cloud metadata service",
                    )
                )

        if not spec.get("sha256") and not spec.get("integrity") and not spec.get("blake3"):
            findings.append(
                SkillSupplyChainFinding(
                    "SKILL_MISSING_INTEGRITY_PIN",
                    "REVIEW",
                    f"{label}::{server_name}",
                    "MCP server spec omits sha256/blake3/integrity digest pin",
                )
            )


def _audit_single_file(
    file_path: Path,
    allowed_roots: Sequence[Path],
    findings: list[SkillSupplyChainFinding],
    outside_paths: list[str],
    errors: list[str],
) -> bool:
    label = _safe_artifact_label(file_path, allowed_roots)
    if _is_link_or_junction(file_path):
        outside_paths.append(label)
        findings.append(
            SkillSupplyChainFinding(
                "SKILL_OUTSIDE_DISCOVERY_ROOT",
                "BLOCK",
                label,
                "symlink or junction artifact rejected fail-closed",
            )
        )
        return True

    if allowed_roots and not _is_within_any_root(file_path, allowed_roots):
        outside_paths.append(label)
        findings.append(
            SkillSupplyChainFinding(
                "SKILL_OUTSIDE_DISCOVERY_ROOT",
                "BLOCK",
                label,
                "artifact resides outside allowed discovery roots",
            )
        )

    try:
        st = file_path.stat()
        if st.st_size > _MAX_SKILL_AUDIT_FILE_BYTES:
            errors.append(f"ARTIFACT_TOO_LARGE:{label}")
            return False
        raw_text = file_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"ARTIFACT_READ_ERROR:{label}:{type(exc).__name__}")
        return False

    normalized_doc = raw_text.replace("\r", "").replace("\n", "").replace("\t", "")
    if has_invisible_unicode(normalized_doc) or any(0xE0000 <= ord(ch) <= 0xE007F for ch in raw_text):
        findings.append(
            SkillSupplyChainFinding(
                "SKILL_PROMPT_INJECTION",
                "BLOCK",
                label,
                "invisible Unicode / BiDi / tag smuggling character detected",
            )
        )

    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        for rule_id, pattern, detail in _BLOCK_CONTENT_PATTERNS:
            if pattern.search(line):
                findings.append(SkillSupplyChainFinding(rule_id, "BLOCK", label, detail, line=lineno))
        for rule_id, pattern, detail in _REVIEW_CONTENT_PATTERNS:
            if pattern.search(line):
                findings.append(SkillSupplyChainFinding(rule_id, "REVIEW", label, detail, line=lineno))

    lower_name = file_path.name.casefold()
    if lower_name.endswith(".json"):
        try:
            parsed: object = json.loads(raw_text)
        except json.JSONDecodeError:
            errors.append(f"CORRUPT_JSON_MANIFEST:{label}")
            return False
        if isinstance(parsed, Mapping):
            _audit_mcp_spec_object(cast(Mapping[str, object], parsed), label, allowed_roots, findings, outside_paths)
    elif lower_name.endswith(".toml"):
        try:
            parsed_toml = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError:
            errors.append(f"CORRUPT_TOML_MANIFEST:{label}")
            return False
        _audit_mcp_spec_object(parsed_toml, label, allowed_roots, findings, outside_paths)
    return True


def check_skills(
    targets: Sequence[Path | str],
    *,
    allowed_discovery_roots: Sequence[Path | str] = (),
    fail_on_review: bool = False,
) -> SkillSupplyChainReport:
    """Audit skills, plugins, and MCP specs, enforcing outside-root checks and 0/1/2 CI exit codes."""
    if not targets:
        return SkillSupplyChainReport(
            verdict="INCOMPLETE",
            exit_code=CI_EXIT_HARNESS_ERROR,
            artifacts_audited=0,
            findings=(),
            outside_discovery_paths=(),
            errors=("NO_AUDIT_TARGETS_SUPPLIED",),
        )

    resolved_roots: list[Path] = []
    for raw_root in allowed_discovery_roots:
        try:
            resolved_roots.append(validate_safe_fs_path(Path(raw_root)))
        except ClosurePathSafetyError as exc:
            return SkillSupplyChainReport(
                verdict="INCOMPLETE",
                exit_code=CI_EXIT_HARNESS_ERROR,
                artifacts_audited=0,
                findings=(),
                outside_discovery_paths=(),
                errors=(f"INVALID_DISCOVERY_ROOT:{exc}",),
            )

    findings: list[SkillSupplyChainFinding] = []
    outside_paths: list[str] = []
    errors: list[str] = []
    audited = 0

    for raw_target in targets:
        target = Path(raw_target).expanduser()
        if _is_link_or_junction(target):
            label = _safe_artifact_label(target, resolved_roots)
            outside_paths.append(label)
            findings.append(
                SkillSupplyChainFinding(
                    "SKILL_OUTSIDE_DISCOVERY_ROOT",
                    "BLOCK",
                    label,
                    "top-level symlink/junction target rejected fail-closed",
                )
            )
            audited += 1
            continue
        if not target.exists():
            errors.append(f"MISSING_AUDIT_TARGET:{target.name}")
            continue
        if target.is_file():
            if _audit_single_file(target, resolved_roots, findings, outside_paths, errors):
                audited += 1
            continue
        if target.is_dir():
            for current_dir, subdirs, filenames in os.walk(target):
                cur = Path(current_dir)
                safe_subdirs: list[str] = []
                for sub in sorted(subdirs):
                    sub_path = cur / sub
                    if sub in {".git", "__pycache__", "node_modules", ".venv", "target"}:
                        continue
                    if _is_link_or_junction(sub_path):
                        sub_label = _safe_artifact_label(sub_path, resolved_roots)
                        outside_paths.append(sub_label)
                        findings.append(
                            SkillSupplyChainFinding(
                                "SKILL_OUTSIDE_DISCOVERY_ROOT",
                                "BLOCK",
                                sub_label,
                                "symlink/junction subdirectory inside skill bundle rejected",
                            )
                        )
                        continue
                    safe_subdirs.append(sub)
                subdirs[:] = safe_subdirs
                for fname in sorted(filenames):
                    if audited >= _MAX_SKILL_AUDIT_FILES:
                        errors.append("SKILL_AUDIT_FILE_LIMIT_EXCEEDED")
                        break
                    fpath = cur / fname
                    if _audit_single_file(fpath, resolved_roots, findings, outside_paths, errors):
                        audited += 1
                if errors and "SKILL_AUDIT_FILE_LIMIT_EXCEEDED" in errors:
                    break

    has_block = any(f.severity == "BLOCK" for f in findings)
    has_review = any(f.severity == "REVIEW" for f in findings)

    verdict: SkillAuditVerdict
    exit_code: Literal[0, 1, 2]
    if errors:
        verdict = "INCOMPLETE"
        exit_code = CI_EXIT_HARNESS_ERROR
    elif has_block:
        verdict = "BLOCK"
        exit_code = CI_EXIT_FINDING_THRESHOLD
    elif has_review:
        verdict = "REVIEW"
        exit_code = CI_EXIT_FINDING_THRESHOLD if fail_on_review else CI_EXIT_CLEAN
    elif audited == 0:
        verdict = "INCOMPLETE"
        exit_code = CI_EXIT_HARNESS_ERROR
        errors.append("ZERO_ARTIFACTS_AUDITED")
    else:
        verdict = "PASS"
        exit_code = CI_EXIT_CLEAN

    return SkillSupplyChainReport(
        verdict=verdict,
        exit_code=exit_code,
        artifacts_audited=audited,
        findings=tuple(findings),
        outside_discovery_paths=tuple(dict.fromkeys(outside_paths)),
        errors=tuple(dict.fromkeys(errors)),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit skills, plugins, and MCP specs for supply-chain risks.")
    parser.add_argument("targets", nargs="+", help="Files or directories containing skills, plugins, or MCP specs")
    parser.add_argument(
        "--allowed-root",
        action="append",
        default=[],
        help="Allowlisted discovery root (targets or references outside trigger BLOCK)",
    )
    parser.add_argument("--fail-on-review", action="store_true", help="Exit 1 on REVIEW findings as well as BLOCK")
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = check_skills(
        args.targets,
        allowed_discovery_roots=args.allowed_root,
        fail_on_review=args.fail_on_review,
    )
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    return int(report.exit_code)


__all__ = [
    "CI_EXIT_CLEAN",
    "CI_EXIT_FINDING_THRESHOLD",
    "CI_EXIT_HARNESS_ERROR",
    "FIX_VERDICTS",
    "FIX_VERIFICATION_SCHEMA_V1",
    "SKILL_AUDIT_VERDICTS",
    "SKILL_SUPPLY_CHAIN_SCHEMA_V1",
    "CallableValidationProvider",
    "CompositeValidationProvider",
    "FixVerdict",
    "FixVerificationReport",
    "SkillAuditVerdict",
    "SkillSupplyChainFinding",
    "SkillSupplyChainReport",
    "SubprocessValidationProvider",
    "ValidationOutcome",
    "ValidationProvider",
    "ValidationRequest",
    "check_skills",
    "verify_fix",
]


if __name__ == "__main__":
    sys.exit(main())
