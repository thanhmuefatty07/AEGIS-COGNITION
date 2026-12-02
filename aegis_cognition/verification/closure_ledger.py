"""Hard Coverage-Closure State Machine & Schema Validator for AESE.

Clean-room mechanical enforcement preventing silent omission of untested,
blocked, or oracle/sandbox-collapsed obligations:
- Strict JSON & filesystem boundary safety (symlink/junction rejection,
  4 MiB byte cap, invisible-Unicode stripping/rejection, Windows reserved
  device name rejection, duplicate-key and non-finite float rejection).
- Strict state machine (`PENDING`, `COVERED`, `UNCOVERED`, `BLOCKED`, `UNSCORED`):
  - `COVERED` requires a concrete `receipt_id`, a passing `SutCoverageProof`,
    `unresolved == ()`, and zero oracle/sandbox collapse.
  - Any oracle or sandbox collapse maps strictly to `UNSCORED` (never `COVERED`).
- Deterministic machine-generated `Not tested — do not read as passing` report
  block whenever any obligation item is not `COVERED` (or the ledger is empty).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path, PureWindowsPath
import re
from typing import Any, Final, Literal, cast
import unicodedata

from .contracts import canonical_hash


CLOSURE_LEDGER_SCHEMA: Final[str] = "aese-hard-coverage-closure-v1"
MAX_CLOSURE_LEDGER_BYTES: Final[int] = 4 * 1024 * 1024
MAX_JSON_NESTING_DEPTH: Final[int] = 32
NOT_TESTED_HEADER: Final[str] = "## Not tested — do not read as passing"

ClosureState = Literal["PENDING", "COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"]

VALID_CLOSURE_STATES: Final[frozenset[str]] = frozenset({"PENDING", "COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"})

ALLOWED_CLOSURE_TRANSITIONS: Final[Mapping[str, frozenset[str]]] = {
    "PENDING": frozenset({"COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"}),
    "UNCOVERED": frozenset({"COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"}),
    "BLOCKED": frozenset({"COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"}),
    "UNSCORED": frozenset({"COVERED", "UNCOVERED", "BLOCKED", "UNSCORED"}),
    "COVERED": frozenset({"UNCOVERED", "BLOCKED", "UNSCORED"}),
}

_WINDOWS_RESERVED_DEVICES: Final[frozenset[str]] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_ORACLE_COLLAPSE_CODES: Final[frozenset[str]] = frozenset(
    {
        "COVERAGE_MONITOR_TAMPERED",
        "MALFORMED_RESULT",
        "MALFORMED",
        "ZERO_TESTS",
        "INCOMPLETE_SKIPPED",
        "SKIP_DISALLOWED",
        "LEDGER_CHAIN_TAMPERED",
    }
)

_SANDBOX_COLLAPSE_CODES: Final[frozenset[str]] = frozenset(
    {
        "TIMEOUT",
        "OS_SANDBOX_RUNTIME_ACL_MISSING",
        "SANDBOX_CAPABILITY_MISSING",
        "CARGO_RUNNER_HIJACK_DETECTED",
    }
)

_DRIVE_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")


class ClosureLedgerError(ValueError):
    """Base fail-closed error for hard coverage-closure schema/path/state violations."""


class ClosurePathSafetyError(ClosureLedgerError):
    """Raised when a path fails symlink/junction, traversal, Unicode, or Windows device safety checks."""


class ClosureTransitionError(ClosureLedgerError):
    """Raised when a state transition violates the hard coverage-closure invariants."""


def _is_invisible_or_control(ch: str, *, allow_whitespace: bool = False) -> bool:
    code = ord(ch)
    if code == 0:
        return True
    if allow_whitespace and ch in ("\t", "\n", "\r"):
        return False
    cat = unicodedata.category(ch)
    if cat in {"Cf", "Cc", "Cs", "Zl", "Zp"}:
        return True
    if cat == "Zs" and ch != " ":
        return True
    return code in {0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF, 0xFFA0}


def strip_invisible_unicode(text: str) -> str:
    """Strip invisible format/BiDi/zero-width and control characters from prose strings."""

    if type(text) is not str:
        raise ClosureLedgerError("expected string for Unicode sanitization")
    cleaned = "".join(ch for ch in text if not _is_invisible_or_control(ch, allow_whitespace=True))
    return cleaned.strip()


def has_invisible_unicode(text: str) -> bool:
    return any(_is_invisible_or_control(ch, allow_whitespace=False) for ch in text)


def _check_windows_reserved_segment(segment: str) -> None:
    if not segment:
        return
    if segment.endswith(" ") or segment.endswith("."):
        raise ClosurePathSafetyError(f"path segment has forbidden trailing dot or space: {segment!r}")
    if ":" in segment:
        raise ClosurePathSafetyError(f"path segment contains forbidden stream separator ':': {segment!r}")
    stem = segment.split(".", 1)[0].rstrip(" .").upper()
    if stem in _WINDOWS_RESERVED_DEVICES:
        raise ClosurePathSafetyError(f"path segment matches Windows reserved device name: {segment!r}")


def validate_safe_relative_path(raw: str) -> str:
    """Validate and normalize a repo-relative path or surface identifier fail-closed."""

    if type(raw) is not str:
        raise ClosurePathSafetyError("relative path must be a string")
    if has_invisible_unicode(raw):
        raise ClosurePathSafetyError("relative path contains invisible Unicode or control characters")
    if not raw or not raw.strip():
        raise ClosurePathSafetyError("relative path cannot be empty")
    if raw != raw.strip():
        raise ClosurePathSafetyError(f"relative path has forbidden leading or trailing whitespace: {raw!r}")
    stripped = raw
    if stripped.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(stripped) or stripped.startswith("//"):
        raise ClosurePathSafetyError(f"absolute or drive-qualified path is forbidden: {raw!r}")
    unified = stripped.replace("\\", "/")
    parts = [seg for seg in unified.split("/") if seg]
    if not parts:
        raise ClosurePathSafetyError("relative path resolved to empty segments")
    for seg in parts:
        if seg in {".", ".."}:
            raise ClosurePathSafetyError(f"path traversal segment is forbidden: {raw!r}")
        _check_windows_reserved_segment(seg)
    return "/".join(parts)


def _is_reparse_or_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            return True
    except OSError:
        return True
    return False


def validate_safe_fs_path(path: Path | str, *, root: Path | str | None = None) -> Path:
    """Validate a filesystem path rejecting symlinks, junctions, traversal, Unicode, and reserved names."""

    raw_str = str(path)
    if has_invisible_unicode(raw_str):
        raise ClosurePathSafetyError("filesystem path contains invisible Unicode or control characters")
    if not raw_str.strip():
        raise ClosurePathSafetyError("filesystem path cannot be empty")
    if raw_str.startswith(("\\\\.\\", "\\\\?\\", "//./", "//?/", "\\\\", "//")):
        raise ClosurePathSafetyError(f"Windows device, extended-length, or UNC path is forbidden: {raw_str!r}")

    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p

    # Check every non-root path component for Windows reserved names and ADS colons.
    win_parts = PureWindowsPath(str(p)).parts
    for idx, part in enumerate(win_parts):
        if idx == 0 and (part.endswith(":\\") or part.endswith(":/") or part in {"\\", "/"}):
            continue
        if part == "..":
            raise ClosurePathSafetyError(f"parent traversal component forbidden in path: {raw_str!r}")
        _check_windows_reserved_segment(part)

    # Walk the path and every ancestor rejecting symlinks and NTFS junctions.
    current = p
    seen: set[str] = set()
    while True:
        key = os.path.normcase(str(current))
        if key in seen:
            break
        seen.add(key)
        if _is_reparse_or_link(current):
            raise ClosurePathSafetyError(f"refusing symlink or junction in path chain: {current}")
        parent = current.parent
        if parent == current:
            break
        current = parent

    resolved = p.resolve(strict=False)
    if root is not None:
        resolved_root = validate_safe_fs_path(root, root=None)
        try:
            resolved.relative_to(resolved_root)
        except ValueError as exc:
            raise ClosurePathSafetyError(f"path {resolved} escapes confined root {resolved_root}") from exc
    return resolved


def _check_json_depth(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_NESTING_DEPTH:
        raise ClosureLedgerError(f"JSON nesting depth exceeds limit {MAX_JSON_NESTING_DEPTH}")
    if isinstance(value, dict):
        for v in cast(dict[object, object], value).values():
            _check_json_depth(v, depth + 1)
    elif isinstance(value, list):
        for item in cast(list[object], value):
            _check_json_depth(item, depth + 1)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ClosureLedgerError(f"duplicate JSON key rejected: {key!r}")
        out[key] = val
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ClosureLedgerError(f"non-finite JSON constant rejected: {token!r}")


def loads_strict_json(raw_bytes: bytes | str, *, max_bytes: int = MAX_CLOSURE_LEDGER_BYTES) -> dict[str, Any]:
    """Parse JSON with byte cap, duplicate-key rejection, NaN/Inf rejection, and nesting cap."""

    encoded = raw_bytes.encode("utf-8") if isinstance(raw_bytes, str) else bytes(raw_bytes)
    if len(encoded) > max_bytes:
        raise ClosureLedgerError(f"JSON payload exceeds byte cap ({len(encoded)} > {max_bytes})")
    try:
        text = encoded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClosureLedgerError("JSON payload is not valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise ClosureLedgerError(f"malformed JSON payload: {exc}") from exc
    if type(parsed) is not dict:
        raise ClosureLedgerError("closure ledger JSON root must be an object")
    typed_parsed = cast(dict[str, Any], parsed)
    _check_json_depth(typed_parsed)
    return typed_parsed


@dataclass(frozen=True, slots=True)
class SutCoverageProof:
    """Binding proof that real SUT code executed under an observed coverage boundary."""

    proof_id: str
    proof_digest: str
    passed: bool
    observer_boundary: str
    changed_sut_lines_hit: int = 0

    def validate(self) -> None:
        if type(self.proof_id) is not str or not self.proof_id.strip() or has_invisible_unicode(self.proof_id):
            raise ClosureLedgerError("sut_coverage_proof.proof_id must be a clean non-empty string")
        if (
            type(self.proof_digest) is not str
            or not self.proof_digest.strip()
            or has_invisible_unicode(self.proof_digest)
        ):
            raise ClosureLedgerError("sut_coverage_proof.proof_digest must be a clean non-empty string")
        if type(self.passed) is not bool:
            raise ClosureLedgerError("sut_coverage_proof.passed must be a boolean")
        if (
            type(self.observer_boundary) is not str
            or not self.observer_boundary.strip()
            or has_invisible_unicode(self.observer_boundary)
        ):
            raise ClosureLedgerError("sut_coverage_proof.observer_boundary must be a clean non-empty string")
        if type(self.changed_sut_lines_hit) is not int or self.changed_sut_lines_hit < 0:
            raise ClosureLedgerError("sut_coverage_proof.changed_sut_lines_hit must be a non-negative integer")

    def as_dict(self) -> dict[str, object]:
        self.validate()
        return {
            "proof_id": self.proof_id,
            "proof_digest": self.proof_digest,
            "passed": self.passed,
            "observer_boundary": self.observer_boundary,
            "changed_sut_lines_hit": self.changed_sut_lines_hit,
        }

    @classmethod
    def from_dict(cls, value: object) -> SutCoverageProof:
        if type(value) is not dict:
            raise ClosureLedgerError("sut_coverage_proof must be a canonical object")
        payload = cast(dict[str, Any], value)
        expected = {"proof_id", "proof_digest", "passed", "observer_boundary", "changed_sut_lines_hit"}
        if set(payload) != expected:
            raise ClosureLedgerError("sut_coverage_proof schema keys are invalid")
        proof = cls(
            proof_id=payload["proof_id"],
            proof_digest=payload["proof_digest"],
            passed=payload["passed"],
            observer_boundary=payload["observer_boundary"],
            changed_sut_lines_hit=payload["changed_sut_lines_hit"],
        )
        proof.validate()
        return proof


@dataclass(frozen=True, slots=True)
class CoverageClosureItem:
    """One tracked verification/testing obligation under hard closure enforcement."""

    item_id: str
    surface: str
    obligation_kind: str
    state: ClosureState
    receipt_id: str | None = None
    sut_coverage_proof: SutCoverageProof | None = None
    unresolved: tuple[str, ...] = ()
    oracle_collapsed: bool = False
    sandbox_collapsed: bool = False
    reason: str = ""

    def validate(self) -> None:
        if type(self.item_id) is not str or not self.item_id.strip() or has_invisible_unicode(self.item_id):
            raise ClosureLedgerError("closure item_id must be a clean non-empty string")
        if type(self.surface) is not str or not self.surface.strip() or has_invisible_unicode(self.surface):
            raise ClosureLedgerError("closure surface must be a clean non-empty string")
        if (
            type(self.obligation_kind) is not str
            or not self.obligation_kind.strip()
            or has_invisible_unicode(self.obligation_kind)
        ):
            raise ClosureLedgerError("closure obligation_kind must be a clean non-empty string")
        if self.state not in VALID_CLOSURE_STATES:
            raise ClosureTransitionError(f"invalid closure state: {self.state!r}")
        if type(self.oracle_collapsed) is not bool or type(self.sandbox_collapsed) is not bool:
            raise ClosureLedgerError("collapse flags must be booleans")
        if type(self.unresolved) is not tuple or any(
            type(u) is not str or not u.strip() or has_invisible_unicode(u) for u in self.unresolved
        ):
            raise ClosureLedgerError("unresolved entries must be a tuple of clean non-empty strings")
        if type(self.reason) is not str:
            raise ClosureLedgerError("closure reason must be a string")
        if any(_is_invisible_or_control(ch, allow_whitespace=True) for ch in self.reason):
            raise ClosureLedgerError("closure reason contains forbidden invisible Unicode or control characters")
        if self.receipt_id is not None and (
            type(self.receipt_id) is not str or not self.receipt_id.strip() or has_invisible_unicode(self.receipt_id)
        ):
            raise ClosureLedgerError("receipt_id must be null or a clean non-empty string")
        if self.sut_coverage_proof is not None:
            if type(self.sut_coverage_proof) is not SutCoverageProof:
                raise ClosureLedgerError("sut_coverage_proof must use canonical SutCoverageProof")
            self.sut_coverage_proof.validate()

        # Hard invariant 1: Oracle or sandbox collapse maps STRICTLY to UNSCORED.
        if (self.oracle_collapsed or self.sandbox_collapsed) and self.state != "UNSCORED":
            raise ClosureTransitionError(
                f"item {self.item_id!r} experienced oracle/sandbox collapse and must map strictly to UNSCORED, got {self.state!r}"
            )

        # Hard invariant 2: COVERED requires receipt_id + passing sut_coverage_proof + unresolved == ().
        if self.state == "COVERED":
            if self.receipt_id is None:
                raise ClosureTransitionError(f"COVERED item {self.item_id!r} requires a non-empty receipt_id")
            if self.sut_coverage_proof is None or not self.sut_coverage_proof.passed:
                raise ClosureTransitionError(f"COVERED item {self.item_id!r} requires a passing sut_coverage_proof")
            if self.unresolved:
                raise ClosureTransitionError(
                    f"COVERED item {self.item_id!r} cannot have unresolved entries: {self.unresolved}"
                )

    def as_dict(self) -> dict[str, object]:
        self.validate()
        return {
            "item_id": self.item_id,
            "surface": self.surface,
            "obligation_kind": self.obligation_kind,
            "state": self.state,
            "receipt_id": self.receipt_id,
            "sut_coverage_proof": self.sut_coverage_proof.as_dict() if self.sut_coverage_proof is not None else None,
            "unresolved": list(self.unresolved),
            "oracle_collapsed": self.oracle_collapsed,
            "sandbox_collapsed": self.sandbox_collapsed,
            "reason": strip_invisible_unicode(self.reason),
        }

    @classmethod
    def from_dict(cls, value: object) -> CoverageClosureItem:
        if type(value) is not dict:
            raise ClosureLedgerError("closure item must be a canonical object")
        payload = cast(dict[str, Any], value)
        expected = {
            "item_id",
            "surface",
            "obligation_kind",
            "state",
            "receipt_id",
            "sut_coverage_proof",
            "unresolved",
            "oracle_collapsed",
            "sandbox_collapsed",
            "reason",
        }
        if set(payload) != expected:
            raise ClosureLedgerError("closure item schema keys are invalid")
        raw_unresolved = payload["unresolved"]
        if type(raw_unresolved) is not list:
            raise ClosureLedgerError("closure item unresolved must be a list")
        raw_proof = payload["sut_coverage_proof"]
        proof = SutCoverageProof.from_dict(raw_proof) if raw_proof is not None else None
        item = cls(
            item_id=payload["item_id"],
            surface=payload["surface"],
            obligation_kind=payload["obligation_kind"],
            state=payload["state"],
            receipt_id=payload["receipt_id"],
            sut_coverage_proof=proof,
            unresolved=tuple(cast(list[str], raw_unresolved)),
            oracle_collapsed=payload["oracle_collapsed"],
            sandbox_collapsed=payload["sandbox_collapsed"],
            reason=payload["reason"],
        )
        item.validate()
        return item


@dataclass(frozen=True, slots=True)
class CoverageClosureLedger:
    """Immutable, hash-bound hard coverage-closure state machine."""

    session_id: str
    source_revision: str
    items: tuple[CoverageClosureItem, ...] = ()

    def validate(self) -> None:
        if type(self.session_id) is not str or not self.session_id.strip() or has_invisible_unicode(self.session_id):
            raise ClosureLedgerError("closure ledger session_id must be a clean non-empty string")
        if (
            type(self.source_revision) is not str
            or not self.source_revision.strip()
            or has_invisible_unicode(self.source_revision)
        ):
            raise ClosureLedgerError("closure ledger source_revision must be a clean non-empty string")
        if type(self.items) is not tuple:
            raise ClosureLedgerError("closure ledger items must be a canonical tuple")
        seen: set[str] = set()
        for item in self.items:
            if type(item) is not CoverageClosureItem:
                raise ClosureLedgerError("closure ledger items must be CoverageClosureItem instances")
            item.validate()
            if item.item_id in seen:
                raise ClosureLedgerError(f"duplicate closure item_id: {item.item_id!r}")
            seen.add(item.item_id)

    def register_item(
        self,
        item_id: str,
        *,
        surface: str,
        obligation_kind: str = "REQUIREMENT",
        validate_surface_as_path: bool = False,
        reason: str = "",
    ) -> CoverageClosureLedger:
        self.validate()
        clean_surface = (
            validate_safe_relative_path(surface) if validate_surface_as_path else strip_invisible_unicode(surface)
        )
        clean_id = strip_invisible_unicode(item_id)
        if any(existing.item_id == clean_id for existing in self.items):
            raise ClosureLedgerError(f"duplicate closure item_id: {clean_id!r}")
        item = CoverageClosureItem(
            item_id=clean_id,
            surface=clean_surface,
            obligation_kind=strip_invisible_unicode(obligation_kind),
            state="PENDING",
            reason=strip_invisible_unicode(reason),
        )
        item.validate()
        updated = CoverageClosureLedger(
            session_id=self.session_id,
            source_revision=self.source_revision,
            items=(*self.items, item),
        )
        updated.validate()
        return updated

    def transition(
        self,
        item_id: str,
        target_state: ClosureState,
        *,
        receipt_id: str | None = None,
        sut_coverage_proof: SutCoverageProof | None = None,
        unresolved: Sequence[str] = (),
        oracle_collapsed: bool = False,
        sandbox_collapsed: bool = False,
        reason: str = "",
    ) -> CoverageClosureLedger:
        self.validate()
        if target_state not in VALID_CLOSURE_STATES:
            raise ClosureTransitionError(f"unknown target closure state: {target_state!r}")
        if (oracle_collapsed or sandbox_collapsed) and target_state != "UNSCORED":
            raise ClosureTransitionError(
                f"oracle/sandbox collapse for {item_id!r} must transition strictly to UNSCORED, not {target_state!r}"
            )
        clean_unresolved = tuple(
            dict.fromkeys(strip_invisible_unicode(u) for u in unresolved if strip_invisible_unicode(u))
        )
        clean_reason = strip_invisible_unicode(reason)
        found = False
        new_items: list[CoverageClosureItem] = []
        for existing in self.items:
            if existing.item_id != item_id:
                new_items.append(existing)
                continue
            found = True
            allowed = ALLOWED_CLOSURE_TRANSITIONS.get(existing.state, frozenset())
            if target_state not in allowed:
                raise ClosureTransitionError(
                    f"illegal closure state transition for {item_id!r}: {existing.state} -> {target_state}"
                )
            next_item = CoverageClosureItem(
                item_id=existing.item_id,
                surface=existing.surface,
                obligation_kind=existing.obligation_kind,
                state=target_state,
                receipt_id=receipt_id,
                sut_coverage_proof=sut_coverage_proof,
                unresolved=clean_unresolved,
                oracle_collapsed=oracle_collapsed,
                sandbox_collapsed=sandbox_collapsed,
                reason=clean_reason,
            )
            next_item.validate()
            new_items.append(next_item)
        if not found:
            raise ClosureTransitionError(f"unknown closure item_id: {item_id!r}")
        updated = CoverageClosureLedger(
            session_id=self.session_id,
            source_revision=self.source_revision,
            items=tuple(new_items),
        )
        updated.validate()
        return updated

    def can_close(self) -> bool:
        self.validate()
        return bool(self.items) and all(item.state == "COVERED" for item in self.items)

    def not_tested_items(self) -> tuple[CoverageClosureItem, ...]:
        self.validate()
        return tuple(sorted((item for item in self.items if item.state != "COVERED"), key=lambda x: x.item_id))

    def state_counts(self) -> dict[str, int]:
        counts = {state: 0 for state in ("PENDING", "COVERED", "UNCOVERED", "BLOCKED", "UNSCORED")}
        for item in self.items:
            counts[item.state] += 1
        return counts

    def render_not_tested_report(self) -> str:
        """Render deterministic machine-generated block whenever any item != COVERED (or ledger empty)."""

        self.validate()
        if self.can_close():
            return ""
        lines = [NOT_TESTED_HEADER]
        if not self.items:
            lines.append("- `[EMPTY_LEDGER]` No verification obligations registered; closure is blocked.")
            return "\n".join(lines) + "\n"
        for item in self.not_tested_items():
            detail_parts: list[str] = [
                f"state=`{item.state}`",
                f"surface=`{item.surface}`",
                f"kind=`{item.obligation_kind}`",
            ]
            if item.oracle_collapsed:
                detail_parts.append("collapse=`ORACLE_COLLAPSED`")
            if item.sandbox_collapsed:
                detail_parts.append("collapse=`SANDBOX_COLLAPSED`")
            if item.unresolved:
                detail_parts.append(f"unresolved=`{','.join(item.unresolved)}`")
            if item.reason:
                detail_parts.append(f"reason={strip_invisible_unicode(item.reason)}")
            lines.append(f"- `{item.item_id}`: " + "; ".join(detail_parts))
        return "\n".join(lines) + "\n"

    def _payload(self) -> dict[str, object]:
        ordered_items = sorted(self.items, key=lambda x: x.item_id)
        return {
            "schema": CLOSURE_LEDGER_SCHEMA,
            "session_id": self.session_id,
            "source_revision": self.source_revision,
            "items": [item.as_dict() for item in ordered_items],
        }

    @property
    def ledger_hash(self) -> str:
        self.validate()
        return canonical_hash(self._payload())

    def as_dict(self) -> dict[str, object]:
        self.validate()
        not_tested_block = self.render_not_tested_report()
        return {
            **self._payload(),
            "can_close": self.can_close(),
            "state_counts": self.state_counts(),
            "unclosed_item_ids": [item.item_id for item in self.not_tested_items()],
            "not_tested_report": not_tested_block,
            "ledger_hash": self.ledger_hash,
        }

    @classmethod
    def from_dict(cls, value: object) -> CoverageClosureLedger:
        if type(value) is not dict:
            raise ClosureLedgerError("closure ledger must be a canonical object")
        payload = cast(dict[str, Any], value)
        expected = {
            "schema",
            "session_id",
            "source_revision",
            "items",
            "can_close",
            "state_counts",
            "unclosed_item_ids",
            "not_tested_report",
            "ledger_hash",
        }
        if set(payload) != expected:
            raise ClosureLedgerError("closure ledger schema keys are invalid")
        if payload["schema"] != CLOSURE_LEDGER_SCHEMA:
            raise ClosureLedgerError(f"unsupported closure ledger schema: {payload['schema']!r}")
        raw_items = payload["items"]
        if type(raw_items) is not list:
            raise ClosureLedgerError("closure ledger items must be a list")
        items = tuple(CoverageClosureItem.from_dict(entry) for entry in cast(list[object], raw_items))
        ledger = cls(
            session_id=payload["session_id"],
            source_revision=payload["source_revision"],
            items=items,
        )
        ledger.validate()
        recorded_hash = payload["ledger_hash"]
        if type(recorded_hash) is not str or recorded_hash != ledger.ledger_hash:
            raise ClosureLedgerError("closure ledger hash mismatch")
        if payload["can_close"] is not ledger.can_close():
            raise ClosureLedgerError("closure ledger can_close flag disagrees with item states")
        if payload["state_counts"] != ledger.state_counts():
            raise ClosureLedgerError("closure ledger state_counts disagrees with item states")
        if payload["unclosed_item_ids"] != [item.item_id for item in ledger.not_tested_items()]:
            raise ClosureLedgerError("closure ledger unclosed_item_ids disagrees with item states")
        if payload["not_tested_report"] != ledger.render_not_tested_report():
            raise ClosureLedgerError("closure ledger not_tested_report disagrees with deterministic rendering")
        return ledger

    def save_json(self, path: Path | str, *, root: Path | str | None = None) -> Path:
        safe_path = validate_safe_fs_path(path, root=root)
        serialized = (
            json.dumps(self.as_dict(), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
        ).encode("utf-8")
        if len(serialized) > MAX_CLOSURE_LEDGER_BYTES:
            raise ClosureLedgerError(f"serialized closure ledger exceeds {MAX_CLOSURE_LEDGER_BYTES} bytes")
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        safe_path.write_bytes(serialized)
        return safe_path

    @classmethod
    def load_json(
        cls,
        path: Path | str,
        *,
        root: Path | str | None = None,
        max_bytes: int = MAX_CLOSURE_LEDGER_BYTES,
    ) -> CoverageClosureLedger:
        safe_path = validate_safe_fs_path(path, root=root)
        if not safe_path.is_file():
            raise ClosurePathSafetyError(f"closure ledger file does not exist: {safe_path}")
        stat_info = safe_path.stat()
        if stat_info.st_size > max_bytes:
            raise ClosureLedgerError(f"closure ledger file exceeds byte cap ({stat_info.st_size} > {max_bytes})")
        with safe_path.open("rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise ClosureLedgerError(f"closure ledger file exceeds byte cap ({len(raw_bytes)} > {max_bytes})")
        parsed = loads_strict_json(raw_bytes, max_bytes=max_bytes)
        return cls.from_dict(parsed)


def build_closure_ledger_from_session_report(
    report: Mapping[str, object],
    *,
    ledger_chain_valid: bool = True,
    require_enforced: bool = True,
    extra_obligations: Sequence[Mapping[str, object]] = (),
) -> CoverageClosureLedger:
    """Build a fail-closed Hard Coverage-Closure Ledger from a VerificationFacade session report."""

    session_map = cast(Mapping[str, object], report.get("session", {}))
    assessment = cast(Mapping[str, object], report.get("assessment", {}))
    session_id = str(session_map.get("session_id", "unknown-session"))
    source_revision = str(session_map.get("current_revision", session_map.get("source_revision", "UNKNOWN")))
    req_status = cast(Mapping[str, str], assessment.get("requirement_status", {}))
    assessment_errors = tuple(str(e) for e in cast(Sequence[object], assessment.get("error_codes", ())))
    receipt_ids = tuple(str(r) for r in cast(Sequence[object], assessment.get("receipt_ids", ())))
    bindings = cast(Sequence[object], report.get("bindings", ()))
    dynamic_proofs = cast(Sequence[object], report.get("dynamic_proofs", ()))

    proof_by_id: dict[str, Mapping[str, object]] = {}
    for raw_p in dynamic_proofs:
        if isinstance(raw_p, Mapping):
            pmap = cast(Mapping[str, object], raw_p)
            if pmap.get("proof_id"):
                proof_by_id[str(pmap["proof_id"])] = pmap
    bindings_by_req: dict[str, list[Mapping[str, object]]] = {}
    bindings_by_ob: dict[str, list[Mapping[str, object]]] = {}
    for raw_binding in bindings:
        if not isinstance(raw_binding, Mapping):
            continue
        binding = cast(Mapping[str, object], raw_binding)
        if binding.get("status") != "BOUND":
            continue
        if str(binding.get("receipt_id", "")) not in receipt_ids:
            continue
        for rid in cast(Sequence[object], binding.get("requirement_ids", ())):
            bindings_by_req.setdefault(str(rid), []).append(binding)
        for oid in cast(Sequence[object], binding.get("obligation_ids", ())):
            bindings_by_ob.setdefault(str(oid), []).append(binding)

    ledger = CoverageClosureLedger(session_id=session_id, source_revision=source_revision)
    all_error_set = set(assessment_errors)
    oracle_collapse_global = (not ledger_chain_valid) or bool(all_error_set & _ORACLE_COLLAPSE_CODES)
    sandbox_collapse_global = bool(all_error_set & _SANDBOX_COLLAPSE_CODES) or any(
        code.startswith("CAPABILITY_MISSING:") for code in all_error_set
    )

    def _proof_from_mapping(p: Mapping[str, object]) -> SutCoverageProof:
        summary = cast(Mapping[str, object], p.get("evidence_summary", {}))
        raw_hits = summary.get("changed_sut_lines_hit", 0)
        hits_int = int(raw_hits) if type(raw_hits) is int and raw_hits >= 0 else 0
        return SutCoverageProof(
            proof_id=str(p["proof_id"]),
            proof_digest=str(p.get("summary_digest", canonical_hash(summary))),
            passed=bool(p.get("passed", False)),
            observer_boundary=str(p.get("observer_boundary", "UNKNOWN")),
            changed_sut_lines_hit=hits_int,
        )

    for req_id, st in sorted(req_status.items()):
        ledger = ledger.register_item(req_id, surface=f"requirement/{req_id}", obligation_kind="REQUIREMENT")
        req_bindings = bindings_by_req.get(req_id, [])
        matched_receipt = str(req_bindings[-1]["receipt_id"]) if req_bindings else None
        active_bindings = (
            [b for b in req_bindings if str(b.get("receipt_id", "")) == matched_receipt]
            if matched_receipt is not None
            else []
        )
        sut_proof: SutCoverageProof | None = None
        any_sut_proof_failed = False
        any_dynamic_proof_failed = False
        req_errors: list[str] = list(assessment_errors)
        for b in active_bindings:
            for pid in cast(Sequence[object], b.get("dynamic_proof_ids", ())):
                p = proof_by_id.get(str(pid))
                if p is None:
                    continue
                p_kind = str(p.get("proof_kind", ""))
                p_passed = bool(p.get("passed", False))
                p_codes = [str(c) for c in cast(Sequence[object], p.get("error_codes", ())) if str(c).strip()]
                if p_kind == "SUT_COVERAGE":
                    candidate_proof = _proof_from_mapping(p)
                    if not candidate_proof.passed:
                        any_sut_proof_failed = True
                        sut_proof = candidate_proof
                        if not p_codes and "SUT_COVERAGE_FAILED" not in req_errors:
                            req_errors.append("SUT_COVERAGE_FAILED")
                    elif not any_sut_proof_failed:
                        sut_proof = candidate_proof
                elif not p_passed:
                    any_dynamic_proof_failed = True
                    fallback_code = f"{p_kind}_FAILED" if p_kind else "DYNAMIC_PROOF_FAILED"
                    if not p_codes and fallback_code not in req_errors:
                        req_errors.append(fallback_code)
                for pcode in p_codes:
                    if pcode not in req_errors:
                        req_errors.append(pcode)
        if sut_proof is None and matched_receipt is not None:
            for raw_p in dynamic_proofs:
                if not isinstance(raw_p, Mapping):
                    continue
                p = cast(Mapping[str, object], raw_p)
                if str(p.get("receipt_id", "")) == matched_receipt and str(p.get("proof_kind", "")) == "SUT_COVERAGE":
                    candidate_proof = _proof_from_mapping(p)
                    if not candidate_proof.passed:
                        any_sut_proof_failed = True
                        sut_proof = candidate_proof
                        if "SUT_COVERAGE_FAILED" not in req_errors:
                            req_errors.append("SUT_COVERAGE_FAILED")
                    elif not any_sut_proof_failed:
                        sut_proof = candidate_proof

        req_err_set = set(req_errors)
        is_oracle_collapsed = oracle_collapse_global or bool(req_err_set & _ORACLE_COLLAPSE_CODES)
        is_sandbox_collapsed = (
            sandbox_collapse_global
            or bool(req_err_set & _SANDBOX_COLLAPSE_CODES)
            or any(c.startswith("CAPABILITY_MISSING:") for c in req_err_set)
        )
        if is_oracle_collapsed or is_sandbox_collapsed:
            unresolved = tuple(
                dict.fromkeys(
                    [
                        *(("LEDGER_CHAIN_TAMPERED",) if not ledger_chain_valid else ()),
                        *req_errors,
                    ]
                )
            )
            ledger = ledger.transition(
                req_id,
                "UNSCORED",
                receipt_id=matched_receipt,
                sut_coverage_proof=sut_proof,
                unresolved=unresolved or ("oracle_or_sandbox_collapsed",),
                oracle_collapsed=is_oracle_collapsed,
                sandbox_collapsed=is_sandbox_collapsed,
                reason="oracle or sandbox collapse prevents scoring",
            )
        elif (
            ((st == "PASS") if require_enforced else (st in {"PASS", "PROVISIONAL_PASS"}))
            and matched_receipt is not None
            and sut_proof is not None
            and sut_proof.passed
            and not any_sut_proof_failed
            and not any_dynamic_proof_failed
            and not req_errors
        ):
            ledger = ledger.transition(
                req_id,
                "COVERED",
                receipt_id=matched_receipt,
                sut_coverage_proof=sut_proof,
                unresolved=(),
                reason="verified with bound passing receipt and SUT coverage proof",
            )
        elif (
            st == "FAIL"
            or any_sut_proof_failed
            or any_dynamic_proof_failed
            or bool(
                req_err_set
                & {
                    "ORACLE_MUTANT_SURVIVED",
                    "MOCK_OVERRIDES_SUT",
                    "RED_GREEN_NOT_OBSERVED",
                    "SECURITY_NEGATIVE_CONTROL_MISSING",
                    "SECURITY_POSITIVE_CONTROL_MISSING",
                    "SECURITY_CANARY_SECRET_LEAKED",
                    "SECURITY_CORPUS_VECTOR_BYPASSED",
                    "JUNIT_INVENTORY_REGRESSION",
                }
            )
        ):
            ledger = ledger.transition(
                req_id,
                "BLOCKED",
                receipt_id=matched_receipt,
                sut_coverage_proof=sut_proof,
                unresolved=tuple(dict.fromkeys(req_errors)) or ("verification_failed",),
                reason="blocked by failing verification or dynamic oracle check",
            )
        else:
            unresolved_reasons = list(dict.fromkeys(req_errors))
            if st == "PROVISIONAL_PASS" and require_enforced:
                unresolved_reasons.append("shadow_mode_provisional_only")
            if matched_receipt is None:
                unresolved_reasons.append("receipt_missing")
            if sut_proof is None or not sut_proof.passed:
                unresolved_reasons.append("sut_coverage_proof_missing_or_failed")
            ledger = ledger.transition(
                req_id,
                "UNCOVERED",
                receipt_id=matched_receipt,
                sut_coverage_proof=sut_proof,
                unresolved=tuple(dict.fromkeys(unresolved_reasons)) or ("requirement_incomplete",),
                reason="obligation lacks complete verified coverage proof",
            )

    covered_by_receipt: dict[str, CoverageClosureItem] = {
        it.receipt_id: it
        for it in ledger.items
        if it.state == "COVERED" and it.receipt_id is not None and it.sut_coverage_proof is not None
    }
    for raw_ob in extra_obligations:
        ob_id = str(raw_ob.get("obligation_id", "")).strip()
        if not ob_id or any(item.item_id == ob_id for item in ledger.items):
            continue
        ob_surface = str(raw_ob.get("surface", raw_ob.get("boundary", ob_id)))
        ob_kind = str(raw_ob.get("kind", "OBLIGATION"))
        ob_status = str(raw_ob.get("status", "UNCOVERED")).upper()
        ledger = ledger.register_item(ob_id, surface=ob_surface, obligation_kind=ob_kind)
        if oracle_collapse_global or sandbox_collapse_global:
            ledger = ledger.transition(
                ob_id,
                "UNSCORED",
                unresolved=("oracle_or_sandbox_collapsed",),
                oracle_collapsed=oracle_collapse_global,
                sandbox_collapsed=sandbox_collapse_global,
                reason="session oracle/sandbox collapsed",
            )
        elif ob_status == "COVERED":
            # Only allow COVERED if this specific obligation is bound to a verified passing receipt & SUT proof!
            ob_bindings = bindings_by_ob.get(ob_id, [])
            bound_item: CoverageClosureItem | None = None
            for b in reversed(ob_bindings):
                b_rcpt = str(b.get("receipt_id", ""))
                if b_rcpt in covered_by_receipt:
                    bound_item = covered_by_receipt[b_rcpt]
                    break
            if bound_item is None:
                explicit_rcpt = str(raw_ob.get("receipt_id", "")).strip()
                if explicit_rcpt and explicit_rcpt in covered_by_receipt:
                    bound_item = covered_by_receipt[explicit_rcpt]
            if bound_item is not None and bound_item.receipt_id and bound_item.sut_coverage_proof:
                ledger = ledger.transition(
                    ob_id,
                    "COVERED",
                    receipt_id=bound_item.receipt_id,
                    sut_coverage_proof=bound_item.sut_coverage_proof,
                    unresolved=(),
                    reason="obligation verified with explicitly bound SUT coverage proof",
                )
            else:
                ledger = ledger.transition(
                    ob_id,
                    "UNCOVERED",
                    unresolved=("obligation_receipt_binding_missing",),
                    reason="claimed covered without explicit obligation receipt binding",
                )
        elif ob_status == "BLOCKED":
            ledger = ledger.transition(ob_id, "BLOCKED", unresolved=("obligation_blocked",), reason="blocked")
        else:
            ledger = ledger.transition(ob_id, "UNCOVERED", unresolved=("obligation_uncovered",), reason="not covered")

    return ledger


__all__ = [
    "ALLOWED_CLOSURE_TRANSITIONS",
    "CLOSURE_LEDGER_SCHEMA",
    "MAX_CLOSURE_LEDGER_BYTES",
    "MAX_JSON_NESTING_DEPTH",
    "NOT_TESTED_HEADER",
    "VALID_CLOSURE_STATES",
    "ClosureLedgerError",
    "ClosurePathSafetyError",
    "ClosureState",
    "ClosureTransitionError",
    "CoverageClosureItem",
    "CoverageClosureLedger",
    "SutCoverageProof",
    "build_closure_ledger_from_session_report",
    "has_invisible_unicode",
    "loads_strict_json",
    "strip_invisible_unicode",
    "validate_safe_fs_path",
    "validate_safe_relative_path",
]
