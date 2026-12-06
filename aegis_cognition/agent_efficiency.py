"""Local, provider-neutral efficiency primitives based on cache-projection research.

These helpers are deliberately opt-in.  They reduce transport/context cost,
but they never replace the root agent's verification authority or turn a
candidate observation into an authoritative result.
"""

from __future__ import annotations

import contextlib
import ctypes
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from collections import OrderedDict, deque
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast


OBSERVATION_PACK_SCHEMA_V1 = "aegis-observation-pack-v1"
EVIDENCE_RECEIPT_SCHEMA_V1 = "aegis-evidence-receipt-v1"
ACTION_FUSION_SCHEMA_V1 = "aegis-action-fusion-v1"
CAPABILITY_EVALUATION_SCHEMA_V1 = "aegis-capability-evaluation-v1"


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_text(value: object, name: str, maximum: int) -> str:
    if type(value) is not str or not value.strip() or len(value.encode("utf-8")) > maximum:
        raise ValueError(f"{name} must be bounded non-empty text")
    return value


@dataclass(frozen=True, slots=True)
class ObservationProjection:
    schema: str
    tool_call_id: str
    content_hash: str
    byte_length: int
    line_count: int
    inline_text: str
    archived: bool
    recall_handle: str | None

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "tool_call_id": self.tool_call_id,
            "content_hash": self.content_hash,
            "byte_length": self.byte_length,
            "line_count": self.line_count,
            "inline_text": self.inline_text,
            "archived": self.archived,
            "recall_handle": self.recall_handle,
        }


class ObservationPack:
    """Keep large successful tool observations by hash and send a projection.

    The first two observations for a tool call remain full so the model can
    establish a local schema.  Later large observations become a bounded
    excerpt plus a verifiable recall handle.  Original bytes stay available in
    memory and optionally in a caller-owned archive directory.
    """

    def __init__(
        self,
        *,
        archive_root: Path | None = None,
        threshold_bytes: int = 10 * 1024,
        full_sends: int = 2,
        excerpt_bytes: int = 1_024,
        recall_max_bytes: int = 16 * 1024,
        recall_max_lines: int = 400,
        max_cache_entries: int = 512,
        max_cache_bytes: int = 32 * 1024 * 1024,
        max_tracked_calls: int = 4_096,
    ) -> None:
        if threshold_bytes < 1 or full_sends < 0 or excerpt_bytes < 1:
            raise ValueError("observation pack bounds are invalid")
        if recall_max_bytes < excerpt_bytes or recall_max_lines < 1:
            raise ValueError("observation recall bounds are invalid")
        if max_cache_entries < 1 or max_cache_bytes < 1 or max_tracked_calls < 1:
            raise ValueError("observation cache bounds are invalid")
        self.threshold_bytes = threshold_bytes
        self.full_sends = full_sends
        self.excerpt_bytes = excerpt_bytes
        self.recall_max_bytes = recall_max_bytes
        self.recall_max_lines = recall_max_lines
        self._max_cache_entries = max_cache_entries
        self._max_cache_bytes = max_cache_bytes
        self._max_tracked_calls = max_tracked_calls
        self._archive_root = archive_root.expanduser().resolve() if archive_root is not None else None
        self._objects: OrderedDict[str, bytes] = OrderedDict()
        self._cached_bytes = 0
        self._send_counts: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.RLock()
        if self._archive_root is not None:
            self._archive_root.mkdir(parents=True, exist_ok=True)
            if self._archive_root.is_symlink():
                raise ValueError("observation archive root must not be a symlink")

    def _evict_cache_locked(self) -> None:
        while self._objects and (
            len(self._objects) > self._max_cache_entries or self._cached_bytes > self._max_cache_bytes
        ):
            _, evicted = self._objects.popitem(last=False)
            self._cached_bytes = max(0, self._cached_bytes - len(evicted))

    def _store_cache_locked(self, content_hash: str, raw: bytes) -> None:
        if content_hash in self._objects:
            self._objects.move_to_end(content_hash)
            return
        if len(raw) <= self._max_cache_bytes:
            self._objects[content_hash] = raw
            self._cached_bytes += len(raw)
            self._evict_cache_locked()

    def pack(self, tool_call_id: str, text: str, *, successful_text: bool = True) -> ObservationProjection:
        _require_text(tool_call_id, "tool_call_id", 256)
        _require_text(text, "observation text", 64 * 1024 * 1024)
        raw = text.encode("utf-8")
        content_hash = _sha256_bytes(raw)
        line_count = text.count("\n") + 1
        with self._lock:
            self._persist(content_hash, raw)
            self._store_cache_locked(content_hash, raw)
            count = self._send_counts.get(tool_call_id, 0)
            self._send_counts[tool_call_id] = count + 1
            self._send_counts.move_to_end(tool_call_id)
            while len(self._send_counts) > self._max_tracked_calls:
                self._send_counts.popitem(last=False)
            recallable = self._archive_root is not None or content_hash in self._objects
            use_pack = successful_text and recallable and len(raw) > self.threshold_bytes and count >= self.full_sends
            inline = text if not use_pack else _bounded_utf8_excerpt(raw, self.excerpt_bytes)
            if use_pack:
                inline = f"[OBSERVATION_PACK sha256={content_hash} bytes={len(raw)} lines={line_count}]\n{inline}"
            return ObservationProjection(
                schema=OBSERVATION_PACK_SCHEMA_V1,
                tool_call_id=tool_call_id,
                content_hash=content_hash,
                byte_length=len(raw),
                line_count=line_count,
                inline_text=inline,
                archived=use_pack,
                recall_handle=f"observation:{content_hash}" if use_pack else None,
            )

    def pack_delta(
        self,
        tool_call_id: str,
        text: str,
        *,
        previous_handle: str | None = None,
        successful_text: bool = True,
    ) -> ObservationProjection:
        """Emit a compact `@obs:` unchanged stub when content matches `previous_handle`."""

        _require_text(tool_call_id, "tool_call_id", 256)
        _require_text(text, "observation text", 64 * 1024 * 1024)
        raw = text.encode("utf-8")
        content_hash = _sha256_bytes(raw)
        expected_handle = f"observation:{content_hash}"
        if successful_text and previous_handle == expected_handle:
            line_count = text.count("\n") + 1
            with self._lock:
                self._persist(content_hash, raw)
                self._store_cache_locked(content_hash, raw)
            return ObservationProjection(
                schema=OBSERVATION_PACK_SCHEMA_V1,
                tool_call_id=tool_call_id,
                content_hash=content_hash,
                byte_length=len(raw),
                line_count=line_count,
                inline_text=(
                    f"@obs:{content_hash[:12]} unchanged (sha256={content_hash} bytes={len(raw)} lines={line_count})"
                ),
                archived=True,
                recall_handle=expected_handle,
            )
        return self.pack(tool_call_id, text, successful_text=successful_text)

    def recall(self, handle: str) -> str:
        if type(handle) is not str or not handle.startswith("observation:"):
            raise ValueError("observation recall handle is invalid")
        content_hash = handle.removeprefix("observation:")
        if len(content_hash) != 64 or any(char not in "0123456789abcdef" for char in content_hash):
            raise ValueError("observation recall handle digest is invalid")
        with self._lock:
            raw = self._objects.get(content_hash)
            if raw is not None:
                self._objects.move_to_end(content_hash)
            elif self._archive_root is not None:
                path = self._archive_root / content_hash
                if path.is_symlink() or path.resolve().parent != self._archive_root:
                    raise ValueError("observation recall path escapes its archive root")
                raw = path.read_bytes()
                if _sha256_bytes(raw) != content_hash:
                    raise KeyError("observation object is unavailable or tampered")
                self._store_cache_locked(content_hash, raw)
            if raw is None or _sha256_bytes(raw) != content_hash:
                raise KeyError("observation object is unavailable or tampered")
        bounded = raw[: self.recall_max_bytes].decode("utf-8", errors="replace")
        lines = bounded.splitlines()
        return "\n".join(lines[: self.recall_max_lines])

    def _persist(self, content_hash: str, raw: bytes) -> None:
        if self._archive_root is None:
            return
        path = self._archive_root / content_hash
        if path.exists() and not path.is_file():
            raise ValueError("observation archive object path is not a regular file")
        if path.is_symlink() or path.resolve().parent != self._archive_root:
            raise ValueError("observation archive object path is unsafe")
        if not path.exists():
            temporary = self._archive_root / f".{content_hash}.tmp"
            temporary.write_bytes(raw)
            temporary.replace(path)


def _bounded_utf8_excerpt(raw: bytes, maximum: int) -> str:
    return raw[:maximum].decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class EvidenceReceipt:
    schema: str
    source_hash: str
    command: str
    exit_code: int
    status: str
    quotes: tuple[str, ...]
    summary: str

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "source_hash": self.source_hash,
            "command": self.command,
            "exit_code": self.exit_code,
            "status": self.status,
            "quotes": list(self.quotes),
            "summary": self.summary,
        }

    def verify(self, source: str) -> bool:
        if _sha256_bytes(source.encode("utf-8")) != self.source_hash:
            return False
        if self.status != ("PASSED" if self.exit_code == 0 else "FAILED"):
            return False
        if any(not quote or quote not in source for quote in self.quotes):
            return False
        return bool(self.summary.strip())


@dataclass(frozen=True, slots=True)
class EvidenceReduction:
    original: str
    reduced: str
    receipt: EvidenceReceipt | None
    used_reduction: bool
    reason: str


class EvidencePreservingReducer:
    """Reduce diagnostic output only when its source hash and quotes verify."""

    def __init__(self, *, minimum_bytes: int = 4_096, maximum_chars: int = 600_000) -> None:
        if minimum_bytes < 1 or maximum_chars < minimum_bytes:
            raise ValueError("evidence reducer bounds are invalid")
        self.minimum_bytes = minimum_bytes
        self.maximum_chars = maximum_chars

    def reduce(self, source: str, *, command: str, exit_code: int) -> EvidenceReduction:
        _require_text(source, "diagnostic source", self.maximum_chars)
        _require_text(command, "diagnostic command", 4_096)
        if type(exit_code) is not int:
            raise ValueError("exit_code must be an integer")
        if len(source.encode("utf-8")) < self.minimum_bytes:
            return EvidenceReduction(source, source, None, False, "below_minimum_size")
        if _contains_likely_secret(source):
            return EvidenceReduction(source, source, None, False, "likely_secret_content")
        lines = source.splitlines()
        selected: list[str] = []
        selected.extend(lines[:12])
        selected.extend(line for line in lines if _diagnostic_line(line))
        selected.extend(lines[-12:])
        quotes = tuple(dict.fromkeys(line for line in selected if line.strip()))
        if not quotes:
            return EvidenceReduction(source, source, None, False, "no_evidence_quotes")
        status = "PASSED" if exit_code == 0 else "FAILED"
        summary = f"diagnostic command {status.lower()} with {len(quotes)} exact evidence quote(s)"
        receipt = EvidenceReceipt(
            schema=EVIDENCE_RECEIPT_SCHEMA_V1,
            source_hash=_sha256_bytes(source.encode("utf-8")),
            command=command,
            exit_code=exit_code,
            status=status,
            quotes=quotes,
            summary=summary,
        )
        if not receipt.verify(source):
            return EvidenceReduction(source, source, None, False, "receipt_verification_failed")
        reduced = json.dumps(
            {"receipt": receipt.as_dict(), "exact_quotes": list(receipt.quotes)},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        if len(reduced.encode("utf-8")) >= len(source.encode("utf-8")):
            return EvidenceReduction(source, source, receipt, False, "reduction_not_smaller")
        return EvidenceReduction(source, reduced, receipt, True, "verified_exact_quote_reduction")


@dataclass(frozen=True, slots=True)
class SecretDetectionHit:
    """Secret-free detection hit reporting only rule_id and 1-based line number."""

    rule_id: str
    line: int


SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b")),
    ("aws_secret_assignment", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{32,}")),
    ("aws_session_token", re.compile(r"(?i)aws_session_token\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40,}")),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("gcp_oauth_access_token", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}\b")),
    ("gcp_service_account_key", re.compile(r'"type"\s*:\s*"service_account"')),
    ("github_pat_classic", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("github_oauth_token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b")),
    ("github_user_to_server", re.compile(r"\bghu_[A-Za-z0-9]{36}\b")),
    ("github_server_to_server", re.compile(r"\bghs_[A-Za-z0-9]{36}\b")),
    ("github_refresh_token", re.compile(r"\bghr_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("openai_project_key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
    ("openai_service_account_key", re.compile(r"\bsk-svcacct-[A-Za-z0-9_-]{20,}\b")),
    ("openai_admin_key", re.compile(r"\bsk-admin-[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}\b")),
    ("openrouter_api_key", re.compile(r"\bsk-or-v1-[0-9a-fA-F]{32,}\b")),
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{24,}\b")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9_-]{24,}\b")),
    ("perplexity_api_key", re.compile(r"\bpplx-[A-Za-z0-9]{24,}\b")),
    ("nvidia_nim_api_key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{24,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
    ("slack_bot_token", re.compile(r"\bxoxb-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{16,}\b")),
    ("slack_user_token", re.compile(r"\bxoxp-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9-]{16,}\b")),
    ("slack_app_token", re.compile(r"\bxapp-\d+-[A-Z0-9]+-\d+-[a-z0-9]+\b")),
    ("slack_webhook_url", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("stripe_live_secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("stripe_restricted_key", re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b")),
    ("twilio_api_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("sendgrid_api_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,}\b")),
    ("mailgun_api_key", re.compile(r"\bkey-[0-9a-fA-F]{32}\b")),
    ("npm_access_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("pypi_api_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{32,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("discord_bot_token", re.compile(r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b")),
    ("cloudflare_api_token", re.compile(r"(?i)cloudflare_api_token\s*[:=]\s*['\"]?[A-Za-z0-9_-]{32,}")),
    ("digitalocean_pat", re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
    ("jwt_compact_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("pem_private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("generic_private_key_marker", re.compile(r"(?i)\bprivate\s+key\b")),
    ("authorization_bearer_header", re.compile(r"(?i)\bauthorization\s*:\s*bearer\b")),
    ("authorization_basic_header", re.compile(r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/=]{12,}")),
    (
        "database_url_credentials",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@"),
    ),
    ("generic_api_key_assignment", re.compile(r"(?i)\bapi_key\s*=")),
    ("generic_secret_assignment", re.compile(r"(?i)\bsecret\s*=")),
    (
        "generic_password_assignment",
        re.compile(r"(?i)\b(?:db_password|client_secret|access_token|refresh_token)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
    ),
    ("azure_sas_signature", re.compile(r"(?i)[?&]sig=[A-Za-z0-9%+/=]{32,}")),
)


def detect_secrets(source: str) -> tuple[SecretDetectionHit, ...]:
    """Scan `source` with the 48-pattern structured secret detector without echoing raw secrets."""

    if not source:
        return ()
    hits: list[SecretDetectionHit] = []
    seen: set[tuple[str, int]] = set()
    for line_no, line in enumerate(source.splitlines(), start=1):
        for rule_id, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                key = (rule_id, line_no)
                if key not in seen:
                    seen.add(key)
                    hits.append(SecretDetectionHit(rule_id=rule_id, line=line_no))
    return tuple(hits)


def _contains_likely_secret(source: str) -> bool:
    return bool(detect_secrets(source))


def _diagnostic_line(line: str) -> bool:
    lowered = line.casefold()
    return any(marker in lowered for marker in ("error", "fail", "traceback", "warning", "passed", "test"))


@dataclass(frozen=True, slots=True)
class ActionFusionResult:
    schema: str
    path: str
    mutation_output: object
    command_output: object
    mutation_hash: str


class _PathLock:
    __slots__ = ("__weakref__", "lock")

    def __init__(self) -> None:
        self.lock = threading.RLock()


class ActionFusion:
    """Serialize a safe mutation→command pair for one file."""

    def __init__(self) -> None:
        self._guard = threading.RLock()
        self._locks: weakref.WeakValueDictionary[str, _PathLock] = weakref.WeakValueDictionary()

    def run(
        self,
        path: Path,
        mutation: Callable[[Path], object],
        command: Callable[[Path], object],
        *,
        requires_intermediate_inspection: bool = False,
        expected_pre_mutation_hash: str | None = None,
    ) -> ActionFusionResult:
        if requires_intermediate_inspection:
            raise ValueError("action fusion is unsafe when the command needs intermediate inspection")
        if not callable(mutation) or not callable(command):
            raise TypeError("mutation and command must be callable")
        expanded = path.expanduser()
        if expanded.is_symlink() or getattr(expanded, "is_junction", lambda: False)():
            raise ValueError("action fusion path must not be a symlink or junction")
        resolved = expanded.resolve()
        key = str(resolved)
        with self._guard:
            lock_holder = self._locks.get(key)
            if lock_holder is None:
                lock_holder = _PathLock()
                self._locks[key] = lock_holder
        with lock_holder.lock:
            if resolved.is_symlink() or getattr(resolved, "is_junction", lambda: False)():
                raise ValueError("action fusion path must be a regular non-symlink file")
            pre_mutation_hash = _file_hash(resolved) if resolved.exists() else None
            if expected_pre_mutation_hash is not None and pre_mutation_hash != expected_pre_mutation_hash:
                raise RuntimeError("target file changed before fused mutation")
            mutation_output = mutation(resolved)
            if expanded.is_symlink() or getattr(expanded, "is_junction", lambda: False)():
                raise RuntimeError("action fusion target became a symlink during mutation")
            mutation_hash = _file_hash(resolved)
            if _file_hash(resolved) != mutation_hash:
                raise RuntimeError("file changed between mutation and fused command")
            command_output = command(resolved)
            if _file_hash(resolved) != mutation_hash:
                raise RuntimeError("file changed during or after fused command")
        return ActionFusionResult(
            ACTION_FUSION_SCHEMA_V1, str(resolved), mutation_output, command_output, mutation_hash
        )


def _file_hash(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("action fusion path must be a regular non-symlink file")
    return _sha256_bytes(path.read_bytes())


_DISPOSABLE_COPY_IGNORED_NAMES = frozenset(
    {
        ".aws",
        ".azure",
        ".git",
        ".gnupg",
        ".local",
        ".pytest_cache",
        ".ruff_cache",
        ".ssh",
        ".venv",
        "__pycache__",
        "build",
        "credentials",
        "dist",
        "node_modules",
        "secrets",
        "target",
        "venv",
    }
)
_DISPOSABLE_COPY_IGNORED_FILES = frozenset(
    {"credentials.json", "id_ed25519", "id_rsa", "service-account.json", "token.json"}
)
_DISPOSABLE_COPY_IGNORED_SUFFIXES = frozenset(
    {".crt", ".jks", ".key", ".keystore", ".p12", ".p7b", ".p7c", ".pem", ".pfx"}
)


def _ignore_disposable_worktree_entries(directory: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        normalized = name.casefold()
        entry = Path(directory) / name
        is_junction = getattr(entry, "is_junction", lambda: False)()
        if (
            entry.is_symlink()
            or is_junction
            or normalized in _DISPOSABLE_COPY_IGNORED_NAMES
            or normalized in _DISPOSABLE_COPY_IGNORED_FILES
            or entry.suffix.casefold() in _DISPOSABLE_COPY_IGNORED_SUFFIXES
            or not is_worktree_path_allowed(name)
        ):
            ignored.add(name)
    return ignored


class DisposableWorktree:
    """Create a ref checkout or filtered working-tree copy under repository-local scratch."""

    def __init__(
        self,
        repository: Path,
        *,
        ref: str | None = None,
        lineage: str = "root",
        use_worktreeinclude: bool = False,
        lock_worktree: bool = False,
    ) -> None:
        self.repository = repository.expanduser().resolve()
        self.ref = "HEAD" if ref is None else _require_text(ref, "ref", 512)
        if "\x00" in self.ref:
            raise ValueError("ref must not contain NUL")
        if self.ref.startswith("-"):
            raise ValueError("ref must not start with '-' (git option injection rejected)")
        if any(ord(ch) < 0x20 or ch == "\x7f" or ch.isspace() for ch in self.ref):
            raise ValueError("ref must not contain whitespace or control characters")
        self._explicit_ref = ref is not None
        self.lineage = _require_text(lineage, "lineage", 512)
        self._use_worktreeinclude = use_worktreeinclude
        self._lock_worktree = lock_worktree
        self.path: Path | None = None
        self._scratch_root: Path | None = None
        self._temporary_root: Path | None = None
        self._git_worktree = False

    @staticmethod
    def _is_redirected_path(path: Path) -> bool:
        return path.is_symlink() or path.is_junction()

    def _owned_scratch_root(self, *, create: bool) -> Path:
        scratch_root = self.repository / ".local" / "tmp" / "worktrees"
        for directory in (
            self.repository / ".local",
            self.repository / ".local" / "tmp",
            scratch_root,
        ):
            if self._is_redirected_path(directory):
                raise ValueError("disposable worktree scratch path must not use a symlink or junction")
            if create:
                directory.mkdir(exist_ok=True)
            elif not directory.is_dir():
                raise RuntimeError("disposable worktree scratch root is no longer available")
            resolved = directory.resolve(strict=True)
            try:
                resolved.relative_to(self.repository)
            except ValueError as exc:
                raise ValueError("disposable worktree scratch path escaped the repository") from exc
        return scratch_root

    def _assert_owned_temporary(self, temporary: Path, scratch_root: Path) -> None:
        if self._is_redirected_path(temporary):
            raise RuntimeError("disposable worktree path became a symlink or junction")
        resolved_scratch = scratch_root.resolve(strict=True)
        expected_scratch = self.repository / ".local" / "tmp" / "worktrees"
        if resolved_scratch != expected_scratch:
            raise RuntimeError("disposable worktree scratch root changed after allocation")
        resolved_temporary = temporary.resolve(strict=False)
        if resolved_temporary.parent != resolved_scratch:
            raise RuntimeError("disposable worktree path escaped its owned scratch directory")
        if not temporary.name.startswith("aegis-worktree-"):
            raise RuntimeError("refusing to remove a path not allocated by this worktree")

    def _git_repository_root(self) -> Path | None:
        try:
            result = subprocess.run(
                ("git", "rev-parse", "--show-toplevel"),
                cwd=self.repository,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
        except FileNotFoundError:
            return None
        except subprocess.SubprocessError as exc:
            raise RuntimeError("could not determine the disposable worktree Git root") from exc
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return Path(result.stdout.strip()).resolve()

    def _git_worktree_is_registered(self, temporary: Path) -> bool:
        try:
            result = subprocess.run(
                ("git", "worktree", "list", "--porcelain", "-z"),
                cwd=self.repository,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("could not verify disposable Git worktree registration") from exc
        if result.returncode != 0:
            raise RuntimeError("could not verify disposable Git worktree registration")
        expected = temporary.resolve(strict=False)
        return any(
            Path(record.removeprefix("worktree ")).resolve(strict=False) == expected
            for record in result.stdout.split("\0")
            if record.startswith("worktree ")
        )

    def _remove_temporary_directory(self, temporary: Path, scratch_root: Path) -> None:
        self._assert_owned_temporary(temporary, scratch_root)
        if temporary.exists():
            shutil.rmtree(temporary)

    def _remove_git_worktree(self, temporary: Path, scratch_root: Path) -> None:
        self._assert_owned_temporary(temporary, scratch_root)
        if self._lock_worktree:
            subprocess.run(
                ("git", "worktree", "unlock", str(temporary)),
                cwd=self.repository,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
        try:
            result = subprocess.run(
                ("git", "worktree", "remove", "--force", str(temporary)),
                cwd=self.repository,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("failed to remove the owned disposable Git worktree") from exc
        if result.returncode != 0:
            raise RuntimeError("failed to remove the owned disposable Git worktree")
        if self._git_worktree_is_registered(temporary):
            raise RuntimeError("disposable Git worktree remains registered after removal")
        self._remove_temporary_directory(temporary, scratch_root)

    def _cleanup_failed_git_add(self, temporary: Path, scratch_root: Path) -> None:
        if self._git_worktree_is_registered(temporary):
            self._remove_git_worktree(temporary, scratch_root)
        else:
            self._remove_temporary_directory(temporary, scratch_root)

    def __enter__(self) -> Path:
        if not self.repository.is_dir():
            raise ValueError("disposable worktree repository must be a directory")
        git_root = self._git_repository_root()
        if self._explicit_ref and git_root != self.repository:
            raise RuntimeError("a requested Git ref requires the repository root to be a Git checkout")

        scratch_root = self._owned_scratch_root(create=True)
        if sys.platform == "darwin":
            root_raw = scratch_root.as_posix().rstrip("/")
            root_resolved = scratch_root.resolve(strict=False).as_posix().rstrip("/")
            if (
                root_raw in {"/tmp", "/private/tmp"}
                or root_raw.startswith(("/tmp/", "/private/tmp/"))
                or root_resolved in {"/tmp", "/private/tmp"}
                or root_resolved.startswith(("/tmp/", "/private/tmp/"))
            ):
                raise ValueError("macOS Seatbelt forbids disposable sandbox worktrees under /tmp or /private/tmp")
        temporary = Path(tempfile.mkdtemp(prefix="aegis-worktree-", dir=scratch_root))
        self._assert_owned_temporary(temporary, scratch_root)
        if sys.platform == "darwin":
            raw_posix = temporary.as_posix()
            resolved_posix = temporary.resolve(strict=False).as_posix()
            if raw_posix.startswith(("/tmp/", "/private/tmp/")) or resolved_posix.startswith(
                ("/tmp/", "/private/tmp/")
            ):
                self._remove_temporary_directory(temporary, scratch_root)
                raise ValueError("macOS Seatbelt forbids disposable sandbox worktrees under /tmp or /private/tmp")
        if git_root == self.repository:
            try:
                rev_check = subprocess.run(
                    ("git", "rev-parse", "--verify", "--end-of-options", f"{self.ref}^{{commit}}"),
                    cwd=self.repository,
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self._cleanup_failed_git_add(temporary, scratch_root)
                raise RuntimeError("could not resolve the requested Git ref to a commit") from exc
            resolved_commit = rev_check.stdout.strip()
            if (
                rev_check.returncode != 0
                or not resolved_commit
                or len(resolved_commit) not in {40, 64}
                or any(ch not in "0123456789abcdefABCDEF" for ch in resolved_commit)
            ):
                self._cleanup_failed_git_add(temporary, scratch_root)
                raise RuntimeError("could not resolve the requested Git ref to a commit")
            try:
                result = subprocess.run(
                    ("git", "worktree", "add", "--detach", "--", str(temporary), resolved_commit),
                    cwd=self.repository,
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self._cleanup_failed_git_add(temporary, scratch_root)
                raise RuntimeError("could not create the requested Git ref worktree") from exc
            if result.returncode != 0:
                self._cleanup_failed_git_add(temporary, scratch_root)
                raise RuntimeError("could not create the requested Git ref worktree")
            self._git_worktree = True
            if self._lock_worktree:
                lock_res = subprocess.run(
                    ("git", "worktree", "lock", "--reason", f"aegis:{self.lineage}", str(temporary)),
                    cwd=self.repository,
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
                if lock_res.returncode != 0:
                    self._cleanup_failed_git_add(temporary, scratch_root)
                    raise RuntimeError("could not lock disposable Git worktree")
            if self._use_worktreeinclude:
                _apply_worktreeinclude(self.repository, temporary, clone_policy="cow_or_copy")
        else:
            temporary.rmdir()
            try:
                shutil.copytree(self.repository, temporary, ignore=_ignore_disposable_worktree_entries)
            except BaseException:
                self._remove_temporary_directory(temporary, scratch_root)
                raise
        self._scratch_root = scratch_root
        self._temporary_root = temporary
        self.path = temporary
        return temporary

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        temporary = self._temporary_root
        scratch_root = self._scratch_root
        if temporary is None or scratch_root is None:
            return
        self._assert_owned_temporary(temporary, scratch_root)
        if self._git_worktree:
            self._remove_git_worktree(temporary, scratch_root)
        else:
            self._remove_temporary_directory(temporary, scratch_root)
        self.path = None
        self._scratch_root = None
        self._temporary_root = None
        self._git_worktree = False


_HARD_BLOCKED_SEGMENTS = frozenset({".git", ".ssh", ".aws", ".gnupg", ".netrc", ".npmrc", ".pypirc"})
_HARD_BLOCKED_FILES = frozenset(
    {"authorized_keys", "known_hosts", "service-account.json", "token.json", "credentials.json"}
)
_HARD_BLOCKED_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".p7b", ".p7c"})
_ENV_TEMPLATE_FILES = frozenset({".env.example", ".env.sample", ".env.template"})


def is_worktree_path_allowed(relative_path: str) -> bool:
    """Hard security guard matching core/rust fast_worktree.rs; rejects .env/.env.*, SSH keys, credentials."""

    if not relative_path or len(relative_path) > 1_024 or "\x00" in relative_path:
        return False
    if relative_path.startswith(("/", "\\")) or (len(relative_path) > 1 and relative_path[1] == ":"):
        return False
    normalized = relative_path.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return False
    lowered = [part.casefold() for part in parts]
    for idx, seg in enumerate(lowered):
        is_leaf = idx + 1 == len(lowered)
        if seg in _HARD_BLOCKED_SEGMENTS:
            return False
        if "secret" in seg or "credential" in seg or "password" in seg:
            return False
        if (seg == ".env" or seg.startswith(".env")) and not (is_leaf and seg in _ENV_TEMPLATE_FILES):
            return False
        if seg.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")) or seg in _HARD_BLOCKED_FILES:
            return False
        if is_leaf and any(seg.endswith(suffix) for suffix in _HARD_BLOCKED_SUFFIXES):
            return False
    return True


def _is_redirected(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def cow_clone_file(
    src: Path,
    dst: Path,
    *,
    policy: Literal["cow_or_copy", "cow_or_hardlink"] = "cow_or_copy",
) -> Literal["clonefile", "ficlone", "hardlink", "copy"]:
    """Clone regular file with OS CoW (`clonefile`/`FICLONE`) and isolated copy or hardlink fallback."""

    if _is_redirected(src) or not src.is_file():
        raise ValueError(f"cow_clone_file refuses non-regular or redirected file: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or _is_redirected(dst):
        dst.unlink(missing_ok=True)

    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL("libSystem.B.dylib")
            rc = libc.clonefile(os.fsencode(src), os.fsencode(dst), ctypes.c_uint32(0))
            if rc == 0:
                return "clonefile"
        except OSError:
            pass
    elif sys.platform.startswith("linux"):
        try:
            import fcntl

            ficlone_ioctl = 0x40049409
            ioctl_fn = getattr(fcntl, "ioctl", None)
            if callable(ioctl_fn):
                typed_ioctl = cast(Callable[[int, int, int], int], ioctl_fn)
                with src.open("rb") as src_f, dst.open("wb") as dst_f:
                    typed_ioctl(dst_f.fileno(), ficlone_ioctl, src_f.fileno())
                shutil.copymode(src, dst)
                return "ficlone"
        except OSError:
            dst.unlink(missing_ok=True)

    if policy == "cow_or_hardlink":
        try:
            os.link(src, dst)
            return "hardlink"
        except OSError:
            dst.unlink(missing_ok=True)

    shutil.copy2(src, dst)
    return "copy"


def _parse_worktreeinclude(repository: Path) -> list[str]:
    include_file = repository / ".worktreeinclude"
    if not include_file.exists() or _is_redirected(include_file) or not include_file.is_file():
        return []
    raw = include_file.read_text(encoding="utf-8", errors="replace")
    patterns: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        patterns.append(stripped.replace("\\", "/").removeprefix("./").rstrip("/"))
    return patterns


def _match_include_pattern(pattern: str, rel_path: str) -> bool:
    if not pattern:
        return False
    if rel_path == pattern or rel_path.startswith(f"{pattern}/"):
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        if rel_path == prefix or rel_path.startswith(f"{prefix}/"):
            return True
    if "/" not in pattern and fnmatch.fnmatch(Path(rel_path).name, pattern):
        return True
    return fnmatch.fnmatch(rel_path, pattern)


def _apply_worktreeinclude(
    repository: Path,
    target_root: Path,
    *,
    clone_policy: Literal["cow_or_copy", "cow_or_hardlink"] = "cow_or_copy",
    skip_paths: set[str] | None = None,
) -> tuple[int, int, int, int, int, set[str]]:
    patterns = _parse_worktreeinclude(repository)
    if not patterns:
        return (0, 0, 0, 0, 0, set())
    included = blocked = cow_count = hardlink_count = copy_count = 0
    included_paths: set[str] = set()
    seen_skipped = skip_paths or set()
    for root, dirs, files in os.walk(repository, topdown=True, followlinks=False):
        rel_dir = Path(root).relative_to(repository).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            rel = f"{rel_dir}/{dirname}" if rel_dir else dirname
            full = Path(root) / dirname
            if rel in {".git", ".local"} or rel.startswith((".git/", ".local/tmp/fast-worktrees")):
                continue
            if _is_redirected(full):
                if any(_match_include_pattern(pat, rel) for pat in patterns):
                    blocked += 1
                continue
            if not is_worktree_path_allowed(rel):
                if any(_match_include_pattern(pat, rel) for pat in patterns):
                    blocked += 1
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for fname in sorted(files):
            rel = f"{rel_dir}/{fname}" if rel_dir else fname
            if rel in seen_skipped:
                continue
            if not any(_match_include_pattern(pat, rel) for pat in patterns):
                continue
            full = Path(root) / fname
            if _is_redirected(full) or not is_worktree_path_allowed(rel):
                blocked += 1
                continue
            backend = cow_clone_file(full, target_root / rel, policy=clone_policy)
            included += 1
            included_paths.add(rel)
            if backend in {"clonefile", "ficlone"}:
                cow_count += 1
            elif backend == "hardlink":
                hardlink_count += 1
            else:
                copy_count += 1
    return (included, blocked, cow_count, hardlink_count, copy_count, included_paths)


@dataclass(frozen=True, slots=True)
class FastWorktreeStats:
    tracked_files: int
    included_files: int
    blocked_files: int
    cow_cloned_files: int
    hardlinked_files: int
    copied_files: int
    pool_hit: bool = False


@dataclass(frozen=True, slots=True)
class FastWorktreeHandle:
    worktree_id: str
    path: Path
    base_ref: str
    lock_reason: str
    locked: bool
    created_at_ms: int
    stats: FastWorktreeStats


class FastWorktreeManager:
    """CoW worktree pool using `git worktree add --no-checkout`, `git worktree lock`, `.worktreeinclude`, and GC."""

    def __init__(
        self,
        repository: Path,
        *,
        scratch_root: Path | None = None,
        tracked_clone_policy: Literal["cow_or_copy", "cow_or_hardlink"] = "cow_or_copy",
        include_clone_policy: Literal["cow_or_copy", "cow_or_hardlink"] = "cow_or_copy",
        max_pool_size: int = 4,
    ) -> None:
        raw_repo = repository.expanduser().resolve(strict=True)
        top_proc = self._git(raw_repo, ("rev-parse", "--show-toplevel"))
        self.repository = Path(top_proc.stdout.strip()).resolve(strict=True)
        target_scratch = scratch_root or (self.repository / ".local" / "tmp" / "fast-worktrees")
        for ancestor in (
            (
                self.repository / ".local",
                self.repository / ".local" / "tmp",
                target_scratch,
            )
            if scratch_root is None
            else (target_scratch,)
        ):
            if ancestor.exists() and _is_redirected(ancestor):
                raise ValueError("FastWorktreeManager scratch directory must not use symlink or junction")
            ancestor.mkdir(parents=True, exist_ok=True)
        self.scratch_root = target_scratch.resolve(strict=True)
        self.tracked_clone_policy: Literal["cow_or_copy", "cow_or_hardlink"] = tracked_clone_policy
        self.include_clone_policy: Literal["cow_or_copy", "cow_or_hardlink"] = include_clone_policy
        self.max_pool_size = max(0, min(16, int(max_pool_size)))
        self._lock = threading.RLock()
        self._seq = 0
        self._active: dict[Path, FastWorktreeHandle] = {}
        self._idle_pool: deque[tuple[str, Path, int, FastWorktreeStats]] = deque()
        self._included_by_wt: dict[Path, set[str]] = {}

    @staticmethod
    def _git(cwd: Path, args: tuple[str, ...], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            ("git", *args),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc

    @property
    def idle_pool_len(self) -> int:
        with self._lock:
            return len(self._idle_pool)

    @property
    def active_leases(self) -> tuple[FastWorktreeHandle, ...]:
        with self._lock:
            return tuple(self._active.values())

    def included_paths_for(self, wt_path: Path) -> set[str]:
        with self._lock:
            return set(self._included_by_wt.get(wt_path.resolve(strict=False), ()))

    def _is_clean(self, wt_path: Path) -> bool:
        proc = self._git(wt_path, ("status", "--porcelain", "-z", "--untracked-files=all"), check=False)
        if proc.returncode != 0:
            return False
        if not proc.stdout:
            return True
        allowed = self._included_by_wt.get(wt_path.resolve(strict=False), set())
        for entry in proc.stdout.split("\0"):
            if not entry:
                continue
            if not entry.startswith("?? ") or entry[3:] not in allowed:
                return False
        return True

    def acquire(
        self,
        *,
        base_ref: str = "HEAD",
        lease_id: str = "worker",
        reason: str = "subagent-execution",
    ) -> FastWorktreeHandle:
        clean_ref = _require_text(base_ref, "base_ref", 256)
        if clean_ref.startswith("-") or "\x00" in clean_ref or any(ch.isspace() for ch in clean_ref):
            raise ValueError("base_ref must be a safe Git ref")
        clean_lease = _require_text(lease_id, "lease_id", 48)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", clean_lease):
            raise ValueError("lease_id contains unsafe characters")
        lock_reason = f"aegis-fast-worktree:{clean_lease}:{reason.strip()[:128]}"
        now_ms = int(time.time() * 1000)

        with self._lock:
            for idx, (pooled_ref, pooled_path, _idle_since, pooled_stats) in enumerate(self._idle_pool):
                if pooled_ref == clean_ref:
                    del self._idle_pool[idx]
                    if pooled_path.exists() and self._is_clean(pooled_path):
                        self._git(self.repository, ("worktree", "lock", "--reason", lock_reason, str(pooled_path)))
                        handle = FastWorktreeHandle(
                            worktree_id=clean_lease,
                            path=pooled_path,
                            base_ref=clean_ref,
                            lock_reason=lock_reason,
                            locked=True,
                            created_at_ms=now_ms,
                            stats=FastWorktreeStats(
                                tracked_files=pooled_stats.tracked_files,
                                included_files=pooled_stats.included_files,
                                blocked_files=pooled_stats.blocked_files,
                                cow_cloned_files=pooled_stats.cow_cloned_files,
                                hardlinked_files=pooled_stats.hardlinked_files,
                                copied_files=pooled_stats.copied_files,
                                pool_hit=True,
                            ),
                        )
                        self._active[handle.path] = handle
                        return handle
                    self._remove_worktree_path(pooled_path)
                    break

            self._seq += 1
            worktree_id = f"{clean_lease}-{self._seq}"
            wt_path = self.scratch_root / f"wt-{worktree_id}"
            self._git(
                self.repository,
                ("worktree", "add", "--no-checkout", "--detach", str(wt_path), clean_ref),
            )
            try:
                self._git(self.repository, ("worktree", "lock", "--reason", lock_reason, str(wt_path)))
                tree_proc = self._git(self.repository, ("rev-parse", "--verify", f"{clean_ref}^{{tree}}"), check=False)
                if tree_proc.returncode == 0 and tree_proc.stdout.strip():
                    self._git(wt_path, ("read-tree", tree_proc.stdout.strip()))
                stats = self._populate_worktree(wt_path, clean_ref)
                self._git(wt_path, ("update-index", "--refresh", "-q"), check=False)
            except BaseException:
                self._remove_worktree_path(wt_path)
                raise
            resolved_wt = wt_path.resolve(strict=True)
            handle = FastWorktreeHandle(
                worktree_id=worktree_id,
                path=resolved_wt,
                base_ref=clean_ref,
                lock_reason=lock_reason,
                locked=True,
                created_at_ms=now_ms,
                stats=stats,
            )
            self._active[resolved_wt] = handle
            return handle

    @staticmethod
    def _git_with_stdin(cwd: Path, args: tuple[str, ...], input_bytes: bytes, *, check: bool = True) -> None:
        proc = subprocess.run(
            ("git", *args),
            cwd=cwd,
            input=input_bytes,
            capture_output=True,
            timeout=30.0,
            check=False,
        )
        if check and proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git {' '.join(args)} failed: {stderr}")

    def _populate_worktree(self, wt_path: Path, base_ref: str) -> FastWorktreeStats:
        head_oid = self._git(self.repository, ("rev-parse", "HEAD"), check=False).stdout.strip()
        ref_oid = self._git(self.repository, ("rev-parse", base_ref), check=False).stdout.strip()
        matches_head = bool(head_oid and head_oid == ref_oid)
        raw_entries: list[str] = []
        if self._git(self.repository, ("rev-parse", "--verify", f"{base_ref}^{{tree}}"), check=False).returncode == 0:
            ls_proc = self._git(self.repository, ("ls-tree", "-r", "-z", "--name-only", base_ref))
            raw_entries = [item for item in ls_proc.stdout.split("\0") if item]
        tracked_set: set[str] = set()
        allowed_paths: list[str] = []
        blocked_paths: list[str] = []
        tracked_files = blocked_files = cow_count = hardlink_count = copy_count = 0

        for rel in raw_entries:
            if not is_worktree_path_allowed(rel):
                blocked_files += 1
                blocked_paths.append(rel)
                continue
            tracked_set.add(rel)
            allowed_paths.append(rel)

        fallback_paths: list[str] = []
        if matches_head:
            for rel in allowed_paths:
                src = self.repository / rel
                if src.exists() and not _is_redirected(src) and src.is_file():
                    backend = cow_clone_file(src, wt_path / rel, policy=self.tracked_clone_policy)
                    tracked_files += 1
                    if backend in {"clonefile", "ficlone"}:
                        cow_count += 1
                    elif backend == "hardlink":
                        hardlink_count += 1
                    else:
                        copy_count += 1
                else:
                    fallback_paths.append(rel)
        else:
            fallback_paths.extend(allowed_paths)

        if fallback_paths:
            stdin_payload = ("\0".join(fallback_paths) + "\0").encode("utf-8")
            self._git_with_stdin(wt_path, ("checkout-index", "-q", "-f", "-z", "--stdin"), stdin_payload)
            tracked_files += len(fallback_paths)
        if blocked_paths:
            skip_payload = ("\0".join(blocked_paths) + "\0").encode("utf-8")
            self._git_with_stdin(
                wt_path,
                ("update-index", "--skip-worktree", "-z", "--stdin"),
                skip_payload,
                check=False,
            )

        include_skip_paths = set(tracked_set)
        parent_index_proc = self._git(self.repository, ("ls-files", "-z"), check=False)
        if parent_index_proc.returncode == 0 and parent_index_proc.stdout:
            include_skip_paths.update(item for item in parent_index_proc.stdout.split("\0") if item)
        inc_count, inc_blocked, inc_cow, inc_hard, inc_copy, inc_paths = _apply_worktreeinclude(
            self.repository,
            wt_path,
            clone_policy=self.include_clone_policy,
            skip_paths=include_skip_paths,
        )
        self._included_by_wt[wt_path.resolve(strict=False)] = inc_paths
        return FastWorktreeStats(
            tracked_files=tracked_files,
            included_files=inc_count,
            blocked_files=blocked_files + inc_blocked,
            cow_cloned_files=cow_count + inc_cow,
            hardlinked_files=hardlink_count + inc_hard,
            copied_files=copy_count + inc_copy,
            pool_hit=False,
        )

    def release(self, handle: FastWorktreeHandle, *, pool_reclaim: bool = False) -> None:
        with self._lock:
            self._active.pop(handle.path, None)
            if handle.locked:
                self._git(self.repository, ("worktree", "unlock", str(handle.path)), check=False)
            if (
                pool_reclaim
                and len(self._idle_pool) < self.max_pool_size
                and handle.path.exists()
                and self._is_clean(handle.path)
            ):
                self._idle_pool.append((handle.base_ref, handle.path, int(time.time() * 1000), handle.stats))
                return
            self._remove_worktree_path(handle.path)

    def gc_idle_pool(self, *, max_idle_ms: int = 300_000, now_ms: int | None = None) -> int:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        removed = 0
        with self._lock:
            kept: deque[tuple[str, Path, int, FastWorktreeStats]] = deque()
            while self._idle_pool:
                entry = self._idle_pool.popleft()
                if now - entry[2] >= max_idle_ms:
                    self._remove_worktree_path(entry[1])
                    removed += 1
                else:
                    kept.append(entry)
            self._idle_pool = kept
            self._git(self.repository, ("worktree", "prune"), check=False)
        return removed

    def _remove_worktree_path(self, wt_path: Path) -> None:
        resolved = wt_path.resolve(strict=False)
        self._included_by_wt.pop(resolved, None)
        if resolved != self.scratch_root and not resolved.is_relative_to(self.scratch_root):
            raise ValueError("refusing to remove worktree outside scratch_root")
        self._git(self.repository, ("worktree", "unlock", str(wt_path)), check=False)
        proc = self._git(self.repository, ("worktree", "remove", "--force", str(wt_path)), check=False)
        if proc.returncode != 0 or wt_path.exists():
            shutil.rmtree(wt_path, ignore_errors=True)
            self._git(self.repository, ("worktree", "prune"), check=False)

    def close(self) -> None:
        with self._lock:
            for handle in list(self._active.values()):
                self.release(handle, pool_reclaim=False)
            while self._idle_pool:
                _, pooled_path, _, _ = self._idle_pool.popleft()
                self._remove_worktree_path(pooled_path)

    def __enter__(self) -> FastWorktreeManager:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class CapabilityEvaluation:
    schema: str
    floor_passed: bool
    efficiency_improved: bool
    baseline_cost: float
    candidate_cost: float
    baseline_capability: Mapping[str, float]
    candidate_capability: Mapping[str, float]
    failed_tasks: tuple[str, ...]

    @property
    def capability_delta(self) -> float:
        if not self.baseline_capability:
            return 0.0
        return sum(
            self.candidate_capability[key] - self.baseline_capability[key] for key in self.baseline_capability
        ) / len(self.baseline_capability)


def evaluate_capability_floor(
    baseline_capability: Mapping[str, float],
    candidate_capability: Mapping[str, float],
    *,
    baseline_cost: float,
    candidate_cost: float,
    floor_ratio: float = 1.0,
) -> CapabilityEvaluation:
    if not baseline_capability:
        raise ValueError("baseline_capability must not be empty")
    if set(candidate_capability) != set(baseline_capability):
        raise ValueError("baseline and candidate capability keys must match")
    if floor_ratio < 0 or floor_ratio != floor_ratio:
        raise ValueError("floor_ratio must be finite and non-negative")
    if baseline_cost < 0 or candidate_cost < 0:
        raise ValueError("costs must be non-negative")
    failed = tuple(
        sorted(
            key for key, baseline in baseline_capability.items() if candidate_capability[key] < baseline * floor_ratio
        )
    )
    return CapabilityEvaluation(
        schema=CAPABILITY_EVALUATION_SCHEMA_V1,
        floor_passed=not failed,
        efficiency_improved=candidate_cost < baseline_cost,
        baseline_cost=baseline_cost,
        candidate_cost=candidate_cost,
        baseline_capability=dict(baseline_capability),
        candidate_capability=dict(candidate_capability),
        failed_tasks=failed,
    )


@contextlib.contextmanager
def managed_scratch_dir(
    subsystem: str = "evaluator",
    *,
    prefix: str = "scratch-",
    repository: Path | None = None,
    retain_on_failure: bool = True,
) -> Generator[Path]:
    """Managed temporary scratch directory strictly contained within .local/tmp/<subsystem>/ per docs/WORKSPACE_HYGIENE.md."""
    if not subsystem or not re.fullmatch(r"[A-Za-z0-9_-]+", subsystem):
        raise ValueError(f"invalid scratch subsystem: {subsystem!r}")
    repo = (repository or Path(__file__).resolve().parents[1]).resolve(strict=True)
    local_dir = repo / ".local"
    tmp_dir = local_dir / "tmp"
    subsystem_dir = tmp_dir / subsystem

    for directory in (local_dir, tmp_dir, subsystem_dir):
        if directory.is_symlink() or (hasattr(directory, "is_junction") and directory.is_junction()):
            raise ValueError(f"managed scratch path must not use a symlink or junction: {directory}")
        directory.mkdir(parents=True, exist_ok=True)
        resolved = directory.resolve(strict=True)
        try:
            resolved.relative_to(repo)
        except ValueError as exc:
            raise ValueError("managed scratch path escaped the repository") from exc

    resolved_subsystem = subsystem_dir.resolve(strict=True)
    temp_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=str(resolved_subsystem)))
    resolved_temp = temp_dir.resolve(strict=True)
    if resolved_temp.parent != resolved_subsystem:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise RuntimeError("managed scratch path escaped its subsystem directory")

    failed = False
    try:
        yield resolved_temp
    except BaseException:
        failed = True
        raise
    finally:
        if failed and retain_on_failure:
            pass  # Retain diagnostic artifacts on failure per docs/WORKSPACE_HYGIENE.md
        else:
            shutil.rmtree(temp_dir, ignore_errors=True)


__all__ = [
    "ACTION_FUSION_SCHEMA_V1",
    "CAPABILITY_EVALUATION_SCHEMA_V1",
    "EVIDENCE_RECEIPT_SCHEMA_V1",
    "OBSERVATION_PACK_SCHEMA_V1",
    "SECRET_PATTERNS",
    "ActionFusion",
    "ActionFusionResult",
    "CapabilityEvaluation",
    "DisposableWorktree",
    "EvidencePreservingReducer",
    "EvidenceReceipt",
    "EvidenceReduction",
    "FastWorktreeHandle",
    "FastWorktreeManager",
    "FastWorktreeStats",
    "ObservationPack",
    "ObservationProjection",
    "SecretDetectionHit",
    "cow_clone_file",
    "detect_secrets",
    "evaluate_capability_floor",
    "is_worktree_path_allowed",
    "managed_scratch_dir",
]
