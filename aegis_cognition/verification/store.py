"""Durable stdlib SQLite WAL verification store with monotonic hash-chain ledger.

Enforces WAL durability (`journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`),
explicit connection closing (`contextlib.closing`), cross-process advisory locking
(`msvcrt` on Windows / `fcntl` on POSIX), and a database-enforced append-only
hash-chain ledger (`prev_hash -> entry_hash`).
"""

from __future__ import annotations

import contextlib
from collections.abc import Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, cast

from .contracts import (
    ArtifactReference,
    DevelopmentVerificationSession,
    DynamicProofRecord,
    ExecutionReceipt,
    ObligationReceiptBinding,
    ProjectProfile,
    TestChangeProposal,
    VerificationEvent,
    VerificationPlan,
    VerificationRequirement,
    canonical_hash,
    canonical_json,
)


GENESIS_LEDGER_HASH = "0" * 64
DEFAULT_LOCK_TIMEOUT_SECONDS = 10.0
DEFAULT_BUSY_TIMEOUT_MS = 10_000

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_THREAD_LOCK_STATE = threading.local()


class VerificationStoreError(RuntimeError):
    """Raised when the durable verification store cannot guarantee integrity."""


@dataclass(frozen=True, slots=True)
class LedgerChainVerification:
    valid: bool
    entry_count: int
    head_hash: str
    broken_seq: int | None = None
    reason: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "entry_count": self.entry_count,
            "head_hash": self.head_hash,
            "broken_seq": self.broken_seq,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class PersistedSessionSnapshot:
    profile: ProjectProfile
    requirements: tuple[VerificationRequirement, ...]
    plan: VerificationPlan
    session: DevelopmentVerificationSession
    events: tuple[VerificationEvent, ...]
    proposals: dict[str, TestChangeProposal]
    feedback: list[dict[str, object]]
    runs: dict[str, dict[str, object]]
    receipts: dict[str, ExecutionReceipt]
    artifacts: dict[str, ArtifactReference]
    bindings: dict[str, ObligationReceiptBinding]
    dynamic_proofs: dict[str, DynamicProofRecord]
    observed_sut_paths: set[str]


def default_verification_db_path(workspace_root: Path | str | None = None) -> Path:
    root = Path(workspace_root).expanduser().resolve() if workspace_root is not None else Path.cwd().resolve()
    return root / ".local" / "state" / "aese_verification.db"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _process_lock_for(path_key: str) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(path_key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[path_key] = lock
        return lock


def _check_not_redirected(path: Path) -> None:
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        raise VerificationStoreError(f"verification store refuses symlink/junction path: {path}")


def _check_path_and_ancestors_not_redirected(path: Path) -> None:
    """Refuse symlinks/junctions at ``path`` or any ancestor directory."""

    candidate = path.expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    current = candidate
    seen: set[str] = set()
    while True:
        key = os.path.normcase(str(current))
        if key in seen:
            break
        seen.add(key)
        _check_not_redirected(current)
        parent = current.parent
        if parent == current:
            break
        current = parent


def _lock_fd(fd: int, *, timeout_seconds: float) -> None:
    deadline = time.monotonic() + timeout_seconds
    if os.name == "nt":
        import msvcrt

        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as error:
                if time.monotonic() >= deadline:
                    raise VerificationStoreError(
                        f"timed out acquiring cross-process advisory lock after {timeout_seconds:.1f}s"
                    ) from error
                time.sleep(0.01)
    else:
        import fcntl  # type: ignore[import-not-found]

        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
                return
            except OSError as error:
                if time.monotonic() >= deadline:
                    raise VerificationStoreError(
                        f"timed out acquiring cross-process advisory lock after {timeout_seconds:.1f}s"
                    ) from error
                time.sleep(0.01)


def _unlock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl  # type: ignore[import-not-found]

        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined]


def _compute_ledger_entry_hash(
    *,
    seq: int,
    session_id: str,
    entry_type: str,
    entity_id: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    return canonical_hash(
        {
            "seq": seq,
            "session_id": session_id,
            "entry_type": entry_type,
            "entity_id": entity_id,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
        }
    )


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    state TEXT NOT NULL,
    current_revision TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    profile_json TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    session_json TEXT NOT NULL,
    requirements_json TEXT NOT NULL,
    observed_sut_paths_json TEXT NOT NULL,
    feedback_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    run_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
    proposal_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    proposal_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    contract_hash TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    artifact_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS obligation_bindings (
    binding_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    receipt_id TEXT NOT NULL REFERENCES receipts(receipt_id) ON DELETE RESTRICT,
    binding_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dynamic_proofs (
    proof_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    receipt_id TEXT NOT NULL REFERENCES receipts(receipt_id) ON DELETE RESTRICT,
    proof_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE RESTRICT,
    cursor INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    event_json TEXT NOT NULL,
    PRIMARY KEY (session_id, cursor)
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    seq INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_ledger_entries_no_update
BEFORE UPDATE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_entries_no_delete
BEFORE DELETE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_receipts_no_update
BEFORE UPDATE ON receipts
BEGIN
    SELECT RAISE(ABORT, 'receipts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_receipts_no_delete
BEFORE DELETE ON receipts
BEGIN
    SELECT RAISE(ABORT, 'receipts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_obligation_bindings_no_update
BEFORE UPDATE ON obligation_bindings
BEGIN
    SELECT RAISE(ABORT, 'obligation_bindings is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_obligation_bindings_no_delete
BEFORE DELETE ON obligation_bindings
BEGIN
    SELECT RAISE(ABORT, 'obligation_bindings is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_dynamic_proofs_no_update
BEFORE UPDATE ON dynamic_proofs
BEGIN
    SELECT RAISE(ABORT, 'dynamic_proofs is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_dynamic_proofs_no_delete
BEFORE DELETE ON dynamic_proofs
BEGIN
    SELECT RAISE(ABORT, 'dynamic_proofs is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events is append-only');
END;

CREATE TABLE IF NOT EXISTS audit_findings (
    entry_key TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_scopes (
    entry_key TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    state TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_artifacts_no_update
BEFORE UPDATE ON artifacts
BEGIN
    SELECT RAISE(ABORT, 'artifacts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_artifacts_no_delete
BEFORE DELETE ON artifacts
BEGIN
    SELECT RAISE(ABORT, 'artifacts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_findings_no_update
BEFORE UPDATE ON audit_findings
BEGIN
    SELECT RAISE(ABORT, 'audit_findings is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_findings_no_delete
BEFORE DELETE ON audit_findings
BEGIN
    SELECT RAISE(ABORT, 'audit_findings is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_scopes_no_update
BEFORE UPDATE ON audit_scopes
BEGIN
    SELECT RAISE(ABORT, 'audit_scopes is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_scopes_no_delete
BEFORE DELETE ON audit_scopes
BEGIN
    SELECT RAISE(ABORT, 'audit_scopes is append-only');
END;
"""


class VerificationStore:
    """Durable SQLite WAL store for AESE sessions, receipts, bindings, and proofs."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
    ) -> None:
        raw_path = Path(db_path).expanduser()
        _check_path_and_ancestors_not_redirected(raw_path)
        self.db_path = raw_path.resolve(strict=False)
        self.lock_path = self.db_path.with_name(f"{self.db_path.name}.lock")
        self._lock_key = os.path.normcase(str(self.lock_path))
        self.busy_timeout_ms = max(100, int(busy_timeout_ms))
        self.lock_timeout_seconds = max(0.5, float(lock_timeout_seconds))
        self._thread_lock = _process_lock_for(self._lock_key)
        self._initialize()

    @classmethod
    def default_for_workspace(cls, workspace_root: Path | str | None = None) -> VerificationStore:
        return cls(default_verification_db_path(workspace_root))

    @contextlib.contextmanager
    def _advisory_lock(self) -> Generator[None]:
        parent = self.db_path.parent
        _check_path_and_ancestors_not_redirected(parent)
        parent.mkdir(parents=True, exist_ok=True)
        _check_path_and_ancestors_not_redirected(self.db_path)
        _check_not_redirected(self.lock_path)
        with self._thread_lock:
            depths: dict[str, int] = getattr(_THREAD_LOCK_STATE, "depths", None) or {}
            _THREAD_LOCK_STATE.depths = depths
            current_depth = depths.get(self._lock_key, 0)
            if current_depth > 0:
                depths[self._lock_key] = current_depth + 1
                try:
                    yield
                finally:
                    depths[self._lock_key] = current_depth
                return
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                # Ensure at least 1 byte exists for Windows byte-range advisory locking.
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\x00")
                _lock_fd(fd, timeout_seconds=self.lock_timeout_seconds)
                depths[self._lock_key] = 1
                try:
                    yield
                finally:
                    depths.pop(self._lock_key, None)
                    _unlock_fd(fd)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def _connection(self) -> Generator[sqlite3.Connection]:
        _check_path_and_ancestors_not_redirected(self.db_path)
        for suffix in ("-wal", "-shm"):
            _check_not_redirected(self.db_path.with_name(f"{self.db_path.name}{suffix}"))
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        with contextlib.closing(conn):
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            yield conn

    def _initialize(self) -> None:
        with self._advisory_lock(), self._connection() as conn:
            conn.executescript(_SCHEMA_SQL)
            mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).casefold()
            if mode != "wal":
                raise VerificationStoreError(f"failed to enable SQLite WAL journal_mode (got {mode!r})")

    def _append_ledger_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        session_id: str,
        entry_type: str,
        entity_id: str,
        payload_hash: str,
    ) -> str:
        row = conn.execute("SELECT seq, entry_hash FROM ledger_entries ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            next_seq = 1
            prev_hash = GENESIS_LEDGER_HASH
        else:
            next_seq = int(row["seq"]) + 1
            prev_hash = str(row["entry_hash"])
        entry_hash = _compute_ledger_entry_hash(
            seq=next_seq,
            session_id=session_id,
            entry_type=entry_type,
            entity_id=entity_id,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
        )
        conn.execute(
            """
            INSERT INTO ledger_entries (
                seq, session_id, entry_type, entity_id, payload_hash, prev_hash, entry_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (next_seq, session_id, entry_type, entity_id, payload_hash, prev_hash, entry_hash, _utc_now()),
        )
        return entry_hash

    def pragma_state(self) -> dict[str, object]:
        with self._advisory_lock(), self._connection() as conn:
            journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])
            synchronous = int(conn.execute("PRAGMA synchronous").fetchone()[0])
            foreign_keys = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
            busy_timeout = int(conn.execute("PRAGMA busy_timeout").fetchone()[0])
            return {
                "journal_mode": journal_mode,
                "synchronous": synchronous,
                "foreign_keys": foreign_keys,
                "busy_timeout": busy_timeout,
            }

    @staticmethod
    def _session_state_hash(
        *,
        profile: ProjectProfile,
        requirements: tuple[VerificationRequirement, ...],
        plan: VerificationPlan,
        session: DevelopmentVerificationSession,
        observed_sut_paths: set[str],
        feedback: list[dict[str, object]],
    ) -> str:
        return canonical_hash(
            {
                "session": session.contract_hash,
                "profile": profile.contract_hash,
                "plan": plan.contract_hash,
                "requirements": [req.contract_hash for req in requirements],
                "observed_sut_paths": sorted(observed_sut_paths),
                "feedback": feedback,
                "state": session.state,
                "current_revision": session.current_revision,
                "plan_hash": plan.plan_hash,
                "policy_hash": profile.policy_hash,
            }
        )

    def save_session(
        self,
        *,
        profile: ProjectProfile,
        requirements: tuple[VerificationRequirement, ...],
        plan: VerificationPlan,
        session: DevelopmentVerificationSession,
        observed_sut_paths: set[str],
        feedback: list[dict[str, object]],
        entry_type: str = "SESSION_UPSERT",
    ) -> str:
        profile.validate()
        plan.validate()
        session.validate()
        for req in requirements:
            req.validate()
        profile_json = canonical_json(profile.as_dict())
        plan_json = canonical_json(plan.as_dict())
        session_json = canonical_json(session.as_dict())
        req_json = canonical_json([req.as_dict() for req in requirements])
        sut_json = canonical_json(sorted(observed_sut_paths))
        feedback_json = canonical_json(feedback)
        payload_hash = self._session_state_hash(
            profile=profile,
            requirements=requirements,
            plan=plan,
            session=session,
            observed_sut_paths=observed_sut_paths,
            feedback=feedback,
        )
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, project_id, state, current_revision, plan_hash, policy_hash,
                        profile_json, plan_json, session_json, requirements_json,
                        observed_sut_paths_json, feedback_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        state=excluded.state,
                        current_revision=excluded.current_revision,
                        plan_hash=excluded.plan_hash,
                        policy_hash=excluded.policy_hash,
                        profile_json=excluded.profile_json,
                        plan_json=excluded.plan_json,
                        session_json=excluded.session_json,
                        requirements_json=excluded.requirements_json,
                        observed_sut_paths_json=excluded.observed_sut_paths_json,
                        feedback_json=excluded.feedback_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        session.session_id,
                        session.project_id,
                        session.state,
                        session.current_revision,
                        plan.plan_hash,
                        profile.policy_hash,
                        profile_json,
                        plan_json,
                        session_json,
                        req_json,
                        sut_json,
                        feedback_json,
                        _utc_now(),
                    ),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=session.session_id,
                    entry_type=entry_type,
                    entity_id=session.session_id,
                    payload_hash=payload_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def append_event(self, event: VerificationEvent) -> str:
        event.validate()
        event_json = canonical_json(event.as_dict())
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO events (session_id, cursor, event_id, event_json) VALUES (?, ?, ?, ?)",
                    (event.session_id, event.cursor, event.event_id, event_json),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=event.session_id,
                    entry_type=f"EVENT:{event.event_type}",
                    entity_id=event.event_id,
                    payload_hash=event.contract_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_proposal(self, proposal: TestChangeProposal) -> str:
        proposal.validate()
        proposal_json = canonical_json(proposal.as_dict())
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO proposals (proposal_id, session_id, proposal_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(proposal_id) DO UPDATE SET
                        proposal_json=excluded.proposal_json,
                        updated_at=excluded.updated_at
                    """,
                    (proposal.proposal_id, proposal.session_id, proposal_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=proposal.session_id,
                    entry_type=f"PROPOSAL:{proposal.status}",
                    entity_id=proposal.proposal_id,
                    payload_hash=proposal.contract_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_run(self, session_id: str, run: Mapping[str, object]) -> str:
        run_id = str(run.get("run_id", "")).strip()
        if not run_id:
            raise VerificationStoreError("run_id must be non-empty")
        run_json = canonical_json(dict(run))
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO runs (run_id, session_id, run_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        run_json=excluded.run_json,
                        updated_at=excluded.updated_at
                    """,
                    (run_id, session_id, run_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=session_id,
                    entry_type=f"RUN:{run.get('status', 'UNKNOWN')}",
                    entity_id=run_id,
                    payload_hash=canonical_hash(dict(run)),
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_receipt_and_artifacts(
        self,
        receipt_id: str,
        receipt: ExecutionReceipt,
        artifacts: Mapping[str, ArtifactReference],
    ) -> str:
        receipt.validate()
        for artifact in artifacts.values():
            artifact.validate()
        receipt_json = canonical_json(receipt.as_dict())
        now = _utc_now()
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for artifact_id, artifact in artifacts.items():
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO artifacts (artifact_id, session_id, artifact_json, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (artifact_id, receipt.session_id, canonical_json(artifact.as_dict()), now),
                    )
                conn.execute(
                    """
                    INSERT INTO receipts (receipt_id, session_id, run_id, contract_hash, receipt_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        receipt_id,
                        receipt.session_id,
                        receipt.run_id,
                        receipt.contract_hash,
                        receipt_json,
                        now,
                    ),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=receipt.session_id,
                    entry_type=f"RECEIPT:{receipt.status}",
                    entity_id=receipt_id,
                    payload_hash=receipt.contract_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_obligation_binding(self, binding: ObligationReceiptBinding) -> str:
        binding.validate()
        binding_json = canonical_json(binding.as_dict())
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO obligation_bindings (binding_id, session_id, receipt_id, binding_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (binding.binding_id, binding.session_id, binding.receipt_id, binding_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=binding.session_id,
                    entry_type=f"OBLIGATION_BINDING:{binding.status}",
                    entity_id=binding.binding_id,
                    payload_hash=binding.contract_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_dynamic_proof(self, proof: DynamicProofRecord) -> str:
        proof.validate()
        proof_json = canonical_json(proof.as_dict())
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO dynamic_proofs (proof_id, session_id, receipt_id, proof_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (proof.proof_id, proof.session_id, proof.receipt_id, proof_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=proof.session_id,
                    entry_type=f"DYNAMIC_PROOF:{proof.proof_kind}:{proof.status}",
                    entity_id=proof.proof_id,
                    payload_hash=proof.contract_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_audit_finding(
        self,
        *,
        session_id: str,
        finding_id: str,
        verdict: str,
        record_hash: str,
        finding_payload: Mapping[str, object],
    ) -> str:
        """Append an immutable audit finding record into SQLite WAL and hash-chain ledger_entries."""
        if not session_id.strip() or not finding_id.strip() or not verdict.strip() or len(record_hash) != 64:
            raise VerificationStoreError("invalid audit finding persistence parameters")
        finding_json = canonical_json(finding_payload)
        entry_key = f"{session_id}:{finding_id}:{record_hash}"
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT record_hash FROM audit_findings WHERE entry_key = ?",
                    (entry_key,),
                ).fetchone()
                if existing is not None:
                    row_ledger = conn.execute(
                        "SELECT entry_hash FROM ledger_entries WHERE entity_id = ? ORDER BY seq DESC LIMIT 1",
                        (entry_key,),
                    ).fetchone()
                    conn.execute("COMMIT")
                    return str(row_ledger["entry_hash"]) if row_ledger is not None else record_hash
                conn.execute(
                    """
                    INSERT INTO audit_findings (
                        entry_key, session_id, finding_id, verdict, record_hash, finding_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (entry_key, session_id, finding_id, verdict, record_hash, finding_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=session_id,
                    entry_type=f"AUDIT_FINDING:{verdict}",
                    entity_id=entry_key,
                    payload_hash=record_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def save_audit_scope(
        self,
        *,
        session_id: str,
        scope_id: str,
        state: str,
        scope_hash: str,
        scope_payload: Mapping[str, object],
    ) -> str:
        """Append an immutable audit coverage scope record into SQLite WAL and ledger_entries."""
        if not session_id.strip() or not scope_id.strip() or not state.strip() or len(scope_hash) != 64:
            raise VerificationStoreError("invalid audit scope persistence parameters")
        scope_json = canonical_json(scope_payload)
        entry_key = f"{session_id}:{scope_id}:{scope_hash}"
        with self._advisory_lock(), self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT scope_hash FROM audit_scopes WHERE entry_key = ?",
                    (entry_key,),
                ).fetchone()
                if existing is not None:
                    row_ledger = conn.execute(
                        "SELECT entry_hash FROM ledger_entries WHERE entity_id = ? ORDER BY seq DESC LIMIT 1",
                        (entry_key,),
                    ).fetchone()
                    conn.execute("COMMIT")
                    return str(row_ledger["entry_hash"]) if row_ledger is not None else scope_hash
                conn.execute(
                    """
                    INSERT INTO audit_scopes (
                        entry_key, session_id, scope_id, state, scope_hash, scope_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (entry_key, session_id, scope_id, state, scope_hash, scope_json, _utc_now()),
                )
                entry_hash = self._append_ledger_in_tx(
                    conn,
                    session_id=session_id,
                    entry_type=f"AUDIT_SCOPE:{state}",
                    entity_id=entry_key,
                    payload_hash=scope_hash,
                )
                conn.execute("COMMIT")
                return entry_hash
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def load_audit_findings(self, *, session_id: str | None = None) -> tuple[dict[str, object], ...]:
        """Load append-only persisted audit findings in chronological order."""
        with self._advisory_lock(), self._connection() as conn:
            if session_id is None:
                rows = conn.execute(
                    "SELECT finding_json FROM audit_findings ORDER BY rowid ASC",
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT finding_json FROM audit_findings WHERE session_id = ? ORDER BY rowid ASC",
                    (session_id,),
                ).fetchall()
            return tuple(cast(dict[str, object], json.loads(str(row["finding_json"]))) for row in rows)

    def load_audit_scopes(self, *, session_id: str | None = None) -> tuple[dict[str, object], ...]:
        """Load append-only persisted audit coverage scopes in chronological order."""
        with self._advisory_lock(), self._connection() as conn:
            if session_id is None:
                rows = conn.execute(
                    "SELECT scope_json FROM audit_scopes ORDER BY rowid ASC",
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT scope_json FROM audit_scopes WHERE session_id = ? ORDER BY rowid ASC",
                    (session_id,),
                ).fetchall()
            return tuple(cast(dict[str, object], json.loads(str(row["scope_json"]))) for row in rows)

    def load_session(self, session_id: str) -> PersistedSessionSnapshot | None:
        with self._advisory_lock(), self._connection() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                return None
            profile = ProjectProfile.from_dict(json.loads(str(row["profile_json"])))
            plan = VerificationPlan.from_dict(json.loads(str(row["plan_json"])))
            session = DevelopmentVerificationSession.from_dict(json.loads(str(row["session_json"])))
            raw_reqs = cast(list[object], json.loads(str(row["requirements_json"])))
            requirements = tuple(VerificationRequirement.from_dict(item) for item in raw_reqs)
            raw_suts = cast(list[object], json.loads(str(row["observed_sut_paths_json"])))
            observed_sut_paths = {str(p) for p in raw_suts}
            raw_feedback = cast(list[object], json.loads(str(row["feedback_json"])))
            feedback = [cast(dict[str, object], item) for item in raw_feedback if isinstance(item, dict)]

            events = tuple(
                VerificationEvent.from_dict(json.loads(str(ev["event_json"])))
                for ev in conn.execute(
                    "SELECT event_json FROM events WHERE session_id = ? ORDER BY cursor ASC",
                    (session_id,),
                ).fetchall()
            )
            proposals: dict[str, TestChangeProposal] = {}
            for prow in conn.execute(
                "SELECT proposal_id, proposal_json FROM proposals WHERE session_id = ?",
                (session_id,),
            ).fetchall():
                proposals[str(prow["proposal_id"])] = TestChangeProposal.from_dict(
                    json.loads(str(prow["proposal_json"]))
                )
            runs: dict[str, dict[str, object]] = {}
            for rrow in conn.execute(
                "SELECT run_id, run_json FROM runs WHERE session_id = ?",
                (session_id,),
            ).fetchall():
                parsed_run = cast(dict[str, object], json.loads(str(rrow["run_json"])))
                raw_rids = parsed_run.get("receipt_ids", ())
                if isinstance(raw_rids, list):
                    parsed_run["receipt_ids"] = tuple(str(x) for x in cast(list[object], raw_rids))
                runs[str(rrow["run_id"])] = parsed_run
            receipts: dict[str, ExecutionReceipt] = {}
            for rcrow in conn.execute(
                "SELECT receipt_id, receipt_json FROM receipts WHERE session_id = ? ORDER BY rowid ASC",
                (session_id,),
            ).fetchall():
                receipts[str(rcrow["receipt_id"])] = ExecutionReceipt.from_dict(json.loads(str(rcrow["receipt_json"])))
            artifacts: dict[str, ArtifactReference] = {}
            for arow in conn.execute(
                "SELECT artifact_id, artifact_json FROM artifacts WHERE session_id = ?",
                (session_id,),
            ).fetchall():
                artifacts[str(arow["artifact_id"])] = ArtifactReference.from_dict(
                    json.loads(str(arow["artifact_json"]))
                )
            bindings: dict[str, ObligationReceiptBinding] = {}
            for brow in conn.execute(
                "SELECT binding_id, binding_json FROM obligation_bindings WHERE session_id = ? ORDER BY rowid ASC",
                (session_id,),
            ).fetchall():
                bindings[str(brow["binding_id"])] = ObligationReceiptBinding.from_dict(
                    json.loads(str(brow["binding_json"]))
                )
            dynamic_proofs: dict[str, DynamicProofRecord] = {}
            for drow in conn.execute(
                "SELECT proof_id, proof_json FROM dynamic_proofs WHERE session_id = ? ORDER BY rowid ASC",
                (session_id,),
            ).fetchall():
                dynamic_proofs[str(drow["proof_id"])] = DynamicProofRecord.from_dict(
                    json.loads(str(drow["proof_json"]))
                )
            return PersistedSessionSnapshot(
                profile=profile,
                requirements=requirements,
                plan=plan,
                session=session,
                events=events,
                proposals=proposals,
                feedback=feedback,
                runs=runs,
                receipts=receipts,
                artifacts=artifacts,
                bindings=bindings,
                dynamic_proofs=dynamic_proofs,
                observed_sut_paths=observed_sut_paths,
            )

    def list_session_ids(self) -> tuple[str, ...]:
        with self._advisory_lock(), self._connection() as conn:
            rows = conn.execute("SELECT session_id FROM sessions ORDER BY updated_at DESC").fetchall()
            return tuple(str(row["session_id"]) for row in rows)

    def verify_ledger_chain(self) -> LedgerChainVerification:
        with self._advisory_lock(), self._connection() as conn:
            rows = conn.execute(
                """
                SELECT seq, session_id, entry_type, entity_id, payload_hash, prev_hash, entry_hash
                FROM ledger_entries
                ORDER BY seq ASC
                """
            ).fetchall()
            expected_seq = 1
            expected_prev = GENESIS_LEDGER_HASH
            for row in rows:
                seq = int(row["seq"])
                if seq != expected_seq:
                    return LedgerChainVerification(
                        valid=False,
                        entry_count=len(rows),
                        head_hash=expected_prev,
                        broken_seq=seq,
                        reason=f"sequence gap detected: expected seq={expected_seq}, found seq={seq}",
                    )
                prev_hash = str(row["prev_hash"])
                if prev_hash != expected_prev:
                    return LedgerChainVerification(
                        valid=False,
                        entry_count=len(rows),
                        head_hash=expected_prev,
                        broken_seq=seq,
                        reason=f"prev_hash mismatch at seq={seq}",
                    )
                recomputed = _compute_ledger_entry_hash(
                    seq=seq,
                    session_id=str(row["session_id"]),
                    entry_type=str(row["entry_type"]),
                    entity_id=str(row["entity_id"]),
                    payload_hash=str(row["payload_hash"]),
                    prev_hash=prev_hash,
                )
                entry_hash = str(row["entry_hash"])
                if entry_hash != recomputed:
                    return LedgerChainVerification(
                        valid=False,
                        entry_count=len(rows),
                        head_hash=expected_prev,
                        broken_seq=seq,
                        reason=f"entry_hash tamper detected at seq={seq}",
                    )
                expected_prev = entry_hash
                expected_seq += 1

            # Cross-verify BOTH immutable evidence tables and mutable state tables
            # (`sessions`, `runs`, `proposals`) against append-only `ledger_entries` so
            # direct SQLite edits, deletions, or rollbacks to earlier revisions cannot
            # evade tamper detection.
            expected_sessions: dict[str, tuple[int, str]] = {}
            expected_runs: dict[str, tuple[int, str]] = {}
            expected_proposals: dict[str, tuple[int, str]] = {}
            expected_receipts: dict[str, tuple[int, str]] = {}
            expected_bindings: dict[str, tuple[int, str]] = {}
            expected_proofs: dict[str, tuple[int, str]] = {}
            expected_events: dict[str, tuple[int, str]] = {}
            expected_audit_findings: dict[str, tuple[int, str]] = {}
            expected_audit_scopes: dict[str, tuple[int, str]] = {}
            for row in rows:
                seq = int(row["seq"])
                etype = str(row["entry_type"])
                eid = str(row["entity_id"])
                phash = str(row["payload_hash"])
                if etype.startswith("SESSION"):
                    expected_sessions[eid] = (seq, phash)
                elif etype.startswith("RUN:"):
                    expected_runs[eid] = (seq, phash)
                elif etype.startswith("PROPOSAL:"):
                    expected_proposals[eid] = (seq, phash)
                elif etype.startswith("RECEIPT:"):
                    expected_receipts[eid] = (seq, phash)
                elif etype.startswith("OBLIGATION_BINDING:"):
                    expected_bindings[eid] = (seq, phash)
                elif etype.startswith("DYNAMIC_PROOF:"):
                    expected_proofs[eid] = (seq, phash)
                elif etype.startswith("EVENT:"):
                    expected_events[eid] = (seq, phash)
                elif etype.startswith("AUDIT_FINDING:"):
                    expected_audit_findings[eid] = (seq, phash)
                elif etype.startswith("AUDIT_SCOPE:"):
                    expected_audit_scopes[eid] = (seq, phash)

            def _verify_immutable_table(
                table: str,
                id_col: str,
                json_col: str,
                expected_map: dict[str, tuple[int, str]],
                loader: Any,
            ) -> LedgerChainVerification | None:
                db_rows = conn.execute(f"SELECT {id_col}, {json_col} FROM {table}").fetchall()
                seen_ids: set[str] = set()
                for drow in db_rows:
                    eid = str(drow[id_col])
                    seen_ids.add(eid)
                    if eid not in expected_map:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=None,
                            reason=f"unlogged {table} row detected: {eid}",
                        )
                    seq_num, expected_hash = expected_map[eid]
                    try:
                        parsed = loader(json.loads(str(drow[json_col])))
                    except Exception as exc:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"{table} row {eid} failed contract validation: {exc}",
                        )
                    if str(parsed.contract_hash) != expected_hash:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"{table} row {eid} contract_hash disagrees with ledger seq={seq_num}",
                        )
                for eid, (seq_num, _) in expected_map.items():
                    if eid not in seen_ids:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"logged {table} row {eid} missing (deleted) from table",
                        )
                return None

            def _verify_hashed_json_table(
                table: str,
                id_col: str,
                hash_col: str,
                json_col: str,
                json_hash_field: str,
                expected_map: dict[str, tuple[int, str]],
            ) -> LedgerChainVerification | None:
                db_rows = conn.execute(f"SELECT {id_col}, {hash_col}, {json_col} FROM {table}").fetchall()
                seen_ids: set[str] = set()
                for drow in db_rows:
                    eid = str(drow[id_col])
                    seen_ids.add(eid)
                    if eid not in expected_map:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=None,
                            reason=f"unlogged {table} row detected: {eid}",
                        )
                    seq_num, expected_hash = expected_map[eid]
                    try:
                        parsed_obj = cast(dict[str, object], json.loads(str(drow[json_col])))
                    except Exception as exc:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"{table} row {eid} failed JSON parsing: {exc}",
                        )
                    recomputed_payload_hash = canonical_hash(
                        {k: v for k, v in parsed_obj.items() if k != json_hash_field}
                    )
                    if (
                        str(drow[hash_col]) != expected_hash
                        or str(parsed_obj.get(json_hash_field, "")) != expected_hash
                        or recomputed_payload_hash != expected_hash
                    ):
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"{table} row {eid} hash tamper detected vs ledger seq={seq_num}",
                        )
                for eid, (seq_num, _) in expected_map.items():
                    if eid not in seen_ids:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"logged {table} row {eid} missing (deleted) from table",
                        )
                return None

            def _verify_sessions_table() -> LedgerChainVerification | None:
                srows = conn.execute(
                    """
                    SELECT session_id, state, current_revision, plan_hash, policy_hash,
                           profile_json, plan_json, session_json, requirements_json,
                           observed_sut_paths_json, feedback_json
                    FROM sessions
                    """
                ).fetchall()
                seen_ids: set[str] = set()
                for srow in srows:
                    sid = str(srow["session_id"])
                    seen_ids.add(sid)
                    if sid not in expected_sessions:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=None,
                            reason=f"unlogged sessions row detected: {sid}",
                        )
                    seq_num, expected_hash = expected_sessions[sid]
                    try:
                        profile = ProjectProfile.from_dict(json.loads(str(srow["profile_json"])))
                        plan = VerificationPlan.from_dict(json.loads(str(srow["plan_json"])))
                        session = DevelopmentVerificationSession.from_dict(json.loads(str(srow["session_json"])))
                        raw_reqs = cast(list[object], json.loads(str(srow["requirements_json"])))
                        requirements = tuple(VerificationRequirement.from_dict(item) for item in raw_reqs)
                        raw_suts = cast(list[object], json.loads(str(srow["observed_sut_paths_json"])))
                        observed_suts = {str(p) for p in raw_suts}
                        raw_fb = cast(list[object], json.loads(str(srow["feedback_json"])))
                        feedback = [cast(dict[str, object], item) for item in raw_fb if isinstance(item, dict)]
                    except Exception as exc:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"sessions row {sid} failed contract validation: {exc}",
                        )
                    if (
                        str(srow["state"]) != session.state
                        or str(srow["current_revision"]) != session.current_revision
                        or str(srow["plan_hash"]) != plan.plan_hash
                        or str(srow["policy_hash"]) != profile.policy_hash
                    ):
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"sessions row {sid} columns disagree with contract JSON vs ledger seq={seq_num}",
                        )
                    recomputed_state_hash = self._session_state_hash(
                        profile=profile,
                        requirements=requirements,
                        plan=plan,
                        session=session,
                        observed_sut_paths=observed_suts,
                        feedback=feedback,
                    )
                    if recomputed_state_hash != expected_hash:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"sessions row {sid} state tamper or rollback detected vs ledger seq={seq_num}",
                        )
                for sid, (seq_num, _) in expected_sessions.items():
                    if sid not in seen_ids:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"logged sessions row {sid} missing (deleted) from table",
                        )
                return None

            def _verify_runs_table() -> LedgerChainVerification | None:
                rrows = conn.execute("SELECT run_id, session_id, run_json FROM runs").fetchall()
                seen_ids: set[str] = set()
                for rrow in rrows:
                    rid = str(rrow["run_id"])
                    seen_ids.add(rid)
                    if rid not in expected_runs:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=None,
                            reason=f"unlogged runs row detected: {rid}",
                        )
                    seq_num, expected_hash = expected_runs[rid]
                    try:
                        parsed_run: object = json.loads(str(rrow["run_json"]))
                    except Exception as exc:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"runs row {rid} failed JSON parsing: {exc}",
                        )
                    if (
                        not isinstance(parsed_run, dict)
                        or canonical_hash(cast(dict[str, object], parsed_run)) != expected_hash
                    ):
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"runs row {rid} tamper or rollback detected vs ledger seq={seq_num}",
                        )
                for rid, (seq_num, _) in expected_runs.items():
                    if rid not in seen_ids:
                        return LedgerChainVerification(
                            valid=False,
                            entry_count=len(rows),
                            head_hash=expected_prev,
                            broken_seq=seq_num,
                            reason=f"logged runs row {rid} missing (deleted) from table",
                        )
                return None

            for mismatch in (
                _verify_sessions_table(),
                _verify_runs_table(),
                _verify_immutable_table(
                    "proposals", "proposal_id", "proposal_json", expected_proposals, TestChangeProposal.from_dict
                ),
                _verify_immutable_table(
                    "receipts", "receipt_id", "receipt_json", expected_receipts, ExecutionReceipt.from_dict
                ),
                _verify_immutable_table(
                    "obligation_bindings",
                    "binding_id",
                    "binding_json",
                    expected_bindings,
                    ObligationReceiptBinding.from_dict,
                ),
                _verify_immutable_table(
                    "dynamic_proofs", "proof_id", "proof_json", expected_proofs, DynamicProofRecord.from_dict
                ),
                _verify_immutable_table(
                    "events", "event_id", "event_json", expected_events, VerificationEvent.from_dict
                ),
                _verify_hashed_json_table(
                    "audit_findings",
                    "entry_key",
                    "record_hash",
                    "finding_json",
                    "record_hash",
                    expected_audit_findings,
                ),
                _verify_hashed_json_table(
                    "audit_scopes",
                    "entry_key",
                    "scope_hash",
                    "scope_json",
                    "scope_hash",
                    expected_audit_scopes,
                ),
            ):
                if mismatch is not None:
                    return mismatch

            return LedgerChainVerification(
                valid=True,
                entry_count=len(rows),
                head_hash=expected_prev,
            )

    def ledger_entries(self, *, session_id: str | None = None) -> tuple[dict[str, Any], ...]:
        with self._advisory_lock(), self._connection() as conn:
            if session_id is None:
                rows = conn.execute("SELECT * FROM ledger_entries ORDER BY seq ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ledger_entries WHERE session_id = ? ORDER BY seq ASC",
                    (session_id,),
                ).fetchall()
            return tuple(dict(row) for row in rows)


__all__ = [
    "DEFAULT_BUSY_TIMEOUT_MS",
    "DEFAULT_LOCK_TIMEOUT_SECONDS",
    "GENESIS_LEDGER_HASH",
    "LedgerChainVerification",
    "PersistedSessionSnapshot",
    "VerificationStore",
    "VerificationStoreError",
    "default_verification_db_path",
]
