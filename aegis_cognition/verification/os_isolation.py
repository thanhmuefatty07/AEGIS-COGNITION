"""Canonical Python facade & fallback for extreme OS isolation and parent-owned artifact sealing.

Delegates to the compiled Rust native authority (`core/rust/src/resource_platform.rs`
and `core/rust/src/security/artifact_sealer.rs` via `aegis_nerve`) when available,
and provides a verified pure-Python ctypes/POSIX fallback enforcing the exact same
fail-closed invariants (`ADR-020`, `ADR-023`, `ADR-025`):

- Honest isolation tier labels:
  - `OS_SANDBOX_ENFORCED`: emitted ONLY when kernel isolation is active AND all
    executable negative-control probes (loopback/outbound socket, outside-scratch
    write, outside-scratch read) are denied by the kernel while inside-scratch
    positive control succeeds.
  - `PROCESS_TREE_CONFINED`: atomic pre-spawn Windows Job Object + handle list
    (or POSIX process-group/cgroup containment) without verified FS/network sandbox.
  - `LOCAL_TRUSTED_RUNNER_ONLY`: no verified kernel containment.
- Never mutates global system or user-profile ACLs outside AEGIS's owned `.local/`
  scratch root; fails closed with `OS_SANDBOX_RUNTIME_ACL_MISSING` when
  `require_os_sandbox=True` and the target runtime lacks AppContainer ACLs.
- Explicit macOS fail-closed `SANDBOX_CAPABILITY_MISSING` per `ADR-020`.
"""

from __future__ import annotations

from collections.abc import Sequence
import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from typing import Any, Final, Literal, cast

from .closure_ledger import validate_safe_relative_path


IsolationLevel = Literal["OS_SANDBOX_ENFORCED", "PROCESS_TREE_CONFINED", "LOCAL_TRUSTED_RUNNER_ONLY"]

DEFAULT_ARTIFACT_MAX_BYTES: Final[int] = 2 * 1024 * 1024
MAX_ARTIFACT_CAP_BYTES: Final[int] = 32 * 1024 * 1024


class OsIsolationError(RuntimeError):
    """Fail-closed error raised when required OS isolation cannot be established."""

    def __init__(self, error_code: str, detail: str) -> None:
        self.error_code = error_code
        self.detail = detail
        super().__init__(f"{error_code}: {detail}")


class ArtifactSealerError(ValueError):
    """Fail-closed error raised when scratch-to-artifacts promotion violates security invariants."""

    def __init__(self, error_code: str, detail: str) -> None:
        self.error_code = error_code
        self.detail = detail
        super().__init__(f"{error_code}: {detail}")


@dataclass(frozen=True, slots=True)
class OsIsolationPolicy:
    """Declarative policy for OS process isolation and sandbox probes."""

    allow_network: bool = False
    scratch_dir: Path | None = None
    read_only_roots: tuple[Path, ...] = ()
    memory_limit_bytes: int = 512 * 1024 * 1024
    active_process_limit: int = 8
    require_os_sandbox: bool = False
    timeout_seconds: float = 15.0

    def as_dict(self) -> dict[str, object]:
        return {
            "allow_network": self.allow_network,
            "scratch_dir": str(self.scratch_dir) if self.scratch_dir is not None else None,
            "read_only_roots": [str(p) for p in self.read_only_roots],
            "memory_limit_bytes": self.memory_limit_bytes,
            "active_process_limit": self.active_process_limit,
            "require_os_sandbox": self.require_os_sandbox,
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass(frozen=True, slots=True)
class NegativeControlProbeReport:
    """Results of live negative-control probes run inside an isolated child."""

    outbound_socket_denied: bool
    loopback_socket_denied: bool
    outside_write_denied: bool
    outside_read_denied: bool
    scratch_write_allowed: bool
    all_negative_controls_denied: bool
    error_codes: tuple[str, ...]
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "outbound_socket_denied": self.outbound_socket_denied,
            "loopback_socket_denied": self.loopback_socket_denied,
            "outside_write_denied": self.outside_write_denied,
            "outside_read_denied": self.outside_read_denied,
            "scratch_write_allowed": self.scratch_write_allowed,
            "all_negative_controls_denied": self.all_negative_controls_denied,
            "error_codes": list(self.error_codes),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class OsIsolationProbeResult:
    """Honest host OS isolation capability & live probe report."""

    platform: str
    isolation_level: IsolationLevel
    tier1_process_tree_confined: bool
    tier2_os_sandbox_available: bool
    mechanism: str
    error_code: str | None
    verification_status: str
    negative_controls: NegativeControlProbeReport | None
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "platform": self.platform,
            "isolation_level": self.isolation_level,
            "tier1_process_tree_confined": self.tier1_process_tree_confined,
            "tier2_os_sandbox_available": self.tier2_os_sandbox_available,
            "mechanism": self.mechanism,
            "error_code": self.error_code,
            "verification_status": self.verification_status,
            "negative_controls": self.negative_controls.as_dict() if self.negative_controls is not None else None,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ArtifactSealResult:
    """Cryptographically sealed record of an exclusively promoted scratch artifact."""

    rel_path: str
    byte_len: int
    blake3_hex: str
    sha256_hex: str
    mechanism: str
    hardlink_checked: bool
    exclusive_promoted: bool
    promoted_path: str

    def as_dict(self) -> dict[str, object]:
        return {
            "rel_path": self.rel_path,
            "byte_len": self.byte_len,
            "blake3_hex": self.blake3_hex,
            "sha256_hex": self.sha256_hex,
            "mechanism": self.mechanism,
            "hardlink_checked": self.hardlink_checked,
            "exclusive_promoted": self.exclusive_promoted,
            "promoted_path": self.promoted_path,
        }


def _load_native_nerve() -> Any | None:
    try:
        from .. import aegis_nerve  # type: ignore[attr-defined]

        return cast(Any, aegis_nerve)
    except Exception:
        return None


def _classify_rust_sealer_error(message: str) -> str:
    lower = message.casefold()
    if "hardlink" in lower:
        return "ARTIFACT_HARDLINK_FORBIDDEN"
    if "already exists" in lower:
        return "ARTIFACT_TARGET_ALREADY_EXISTS"
    if "policy denied" in lower or "allowlist" in lower:
        return "ARTIFACT_POLICY_DENIED"
    if "boundary" in lower or "symlink" in lower or "reparse" in lower or "junction" in lower or "escape" in lower:
        return "ARTIFACT_BOUNDARY_VIOLATION"
    if "too large" in lower or "byte cap" in lower:
        return "ARTIFACT_FILE_TOO_LARGE"
    if "not a regular file" in lower:
        return "ARTIFACT_NOT_REGULAR_FILE"
    if "invalid" in lower or "reserved device" in lower:
        return "ARTIFACT_INVALID_PATH"
    return "ARTIFACT_SEAL_IO_ERROR"


def _promote_scratch_artifact_windows_python(
    scratch_root: Path,
    artifacts_root: Path,
    normalized_rel: str,
    *,
    max_bytes: int,
    reject_hardlinks: bool,
) -> ArtifactSealResult:
    if sys.platform != "win32":
        raise ArtifactSealerError("ARTIFACT_SEAL_IO_ERROR", "Windows artifact sealer fallback requires Windows")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", FileTime),
            ("ftLastAccessTime", FileTime),
            ("ftLastWriteTime", FileTime),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(ByHandleFileInformation)]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    kernel32.GetFileType.restype = wintypes.DWORD
    kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    kernel32.FlushFileBuffers.restype = wintypes.BOOL
    kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.MoveFileExW.restype = wintypes.BOOL
    kernel32.DeleteFileW.argtypes = [wintypes.LPCWSTR]
    kernel32.DeleteFileW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    invalid_handle = wintypes.HANDLE(-1).value
    file_attr_dir = 0x00000010
    file_attr_reparse = 0x00000400
    file_attr_normal = 0x00000080
    file_flag_backup = 0x02000000
    file_flag_open_reparse = 0x00200000
    file_generic_read = 0x80000000
    file_generic_write = 0x40000000
    share_all = 0x00000007
    share_rw = 0x00000003
    open_existing = 3
    create_new = 1
    file_type_disk = 1
    error_already_exists = 183
    error_file_exists = 80

    def _open_handle(path: Path, access: int, share: int, disposition: int, flags: int) -> int:
        handle = int(
            kernel32.CreateFileW(
                str(path),
                access,
                share,
                None,
                disposition,
                file_flag_open_reparse | flags,
                None,
            )
        )
        if not handle or handle == invalid_handle:
            err = ctypes.get_last_error()
            raise ArtifactSealerError("ARTIFACT_SEAL_IO_ERROR", f"CreateFileW failed for {path}: winerr={err}")
        return handle

    def _file_info(handle: int) -> ByHandleFileInformation:
        info = ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(wintypes.HANDLE(handle), ctypes.byref(info)):
            raise ArtifactSealerError(
                "ARTIFACT_SEAL_IO_ERROR",
                f"GetFileInformationByHandle failed: winerr={ctypes.get_last_error()}",
            )
        return info

    def _final_path(handle: int) -> str:
        needed = int(kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), None, 0, 0))
        if needed == 0:
            raise ArtifactSealerError(
                "ARTIFACT_SEAL_IO_ERROR",
                f"GetFinalPathNameByHandleW failed: winerr={ctypes.get_last_error()}",
            )
        buf = ctypes.create_unicode_buffer(needed + 1)
        written = int(kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, len(buf), 0))
        if written == 0 or written >= len(buf):
            raise ArtifactSealerError("ARTIFACT_SEAL_IO_ERROR", "GetFinalPathNameByHandleW returned truncated path")
        return buf.value[:written].lower()

    def _verify_root(root_path: Path, label: str) -> tuple[int, str]:
        h = _open_handle(root_path, 0, share_all, open_existing, file_flag_backup)
        try:
            info = _file_info(h)
            if info.dwFileAttributes & file_attr_reparse:
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", f"{label} must not be a reparse point")
            if not (info.dwFileAttributes & file_attr_dir):
                raise ArtifactSealerError("ARTIFACT_INVALID_PATH", f"{label} is not a directory")
            canon = _final_path(h)
            if not canon.endswith("\\"):
                canon += "\\"
            return h, canon
        except Exception:
            kernel32.CloseHandle(wintypes.HANDLE(h))
            raise

    pinned: list[int] = []
    try:
        sh, scratch_canon = _verify_root(scratch_root, "scratch root")
        pinned.append(sh)
        ah, artifacts_canon = _verify_root(artifacts_root, "artifacts root")
        pinned.append(ah)

        segments = normalized_rel.split("/")
        cur_src = scratch_root
        for seg in segments[:-1]:
            cur_src = cur_src / seg
            dh = _open_handle(cur_src, 0, share_rw, open_existing, file_flag_backup)
            pinned.append(dh)
            dinfo = _file_info(dh)
            if dinfo.dwFileAttributes & file_attr_reparse:
                raise ArtifactSealerError(
                    "ARTIFACT_BOUNDARY_VIOLATION",
                    "intermediate scratch directory is a symlink or junction",
                )
            if not (dinfo.dwFileAttributes & file_attr_dir):
                raise ArtifactSealerError("ARTIFACT_NOT_REGULAR_FILE", "intermediate scratch path is not a directory")
            if not _final_path(dh).startswith(scratch_canon):
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "intermediate scratch directory escaped root")

        leaf_src = cur_src / segments[-1]
        try:
            lh = _open_handle(leaf_src, file_generic_read, 0, open_existing, 0)
        except ArtifactSealerError as primary_exc:
            # Classify reparse points and directories deterministically without swallowing
            # the resulting boundary/type error under `suppress`.
            mh = 0
            with contextlib.suppress(ArtifactSealerError):
                mh = _open_handle(leaf_src, 0, share_all, open_existing, file_flag_backup)
            if mh:
                try:
                    minfo = _file_info(mh)
                except ArtifactSealerError:
                    minfo = None
                finally:
                    kernel32.CloseHandle(wintypes.HANDLE(mh))
                if minfo is not None:
                    if minfo.dwFileAttributes & file_attr_reparse:
                        raise ArtifactSealerError(
                            "ARTIFACT_BOUNDARY_VIOLATION",
                            "scratch target is a symlink or reparse point",
                        ) from primary_exc
                    if minfo.dwFileAttributes & file_attr_dir:
                        raise ArtifactSealerError(
                            "ARTIFACT_NOT_REGULAR_FILE", "scratch target is a directory"
                        ) from primary_exc
            raise

        try:
            if int(kernel32.GetFileType(wintypes.HANDLE(lh))) != file_type_disk:
                raise ArtifactSealerError("ARTIFACT_NOT_REGULAR_FILE", "scratch target is not a regular disk file")
            linfo = _file_info(lh)
            if linfo.dwFileAttributes & file_attr_reparse:
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "scratch target is a reparse point")
            if linfo.dwFileAttributes & file_attr_dir:
                raise ArtifactSealerError("ARTIFACT_NOT_REGULAR_FILE", "scratch target is a directory")
            if reject_hardlinks and int(linfo.nNumberOfLinks) != 1:
                raise ArtifactSealerError(
                    "ARTIFACT_HARDLINK_FORBIDDEN",
                    f"hardlinked scratch artifact forbidden (link count {int(linfo.nNumberOfLinks)} != 1)",
                )
            if not _final_path(lh).startswith(scratch_canon):
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "scratch target escaped scratch root")
            fsize = (int(linfo.nFileSizeHigh) << 32) | int(linfo.nFileSizeLow)
            if fsize > max_bytes:
                raise ArtifactSealerError("ARTIFACT_FILE_TOO_LARGE", f"artifact exceeds cap ({fsize} > {max_bytes})")

            chunks: list[bytes] = []
            total = 0
            chunk_buf = ctypes.create_string_buffer(65536)
            bytes_read = wintypes.DWORD(0)
            while True:
                to_read = min(65536, (max_bytes + 1) - total)
                if to_read <= 0:
                    break
                ok = kernel32.ReadFile(wintypes.HANDLE(lh), chunk_buf, to_read, ctypes.byref(bytes_read), None)
                if not ok:
                    raise ArtifactSealerError(
                        "ARTIFACT_SEAL_IO_ERROR", f"ReadFile failed: winerr={ctypes.get_last_error()}"
                    )
                if bytes_read.value == 0:
                    break
                chunks.append(chunk_buf.raw[: bytes_read.value])
                total += int(bytes_read.value)
                if total > max_bytes:
                    raise ArtifactSealerError(
                        "ARTIFACT_FILE_TOO_LARGE", f"artifact exceeds cap ({total} > {max_bytes})"
                    )
            data = b"".join(chunks)
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(lh))

        # Walk/create destination parent dirs inside artifacts_root.
        dst_parent = artifacts_root
        for seg in segments[:-1]:
            dst_parent = dst_parent / seg
            dst_parent.mkdir(exist_ok=True)
            dh = _open_handle(dst_parent, 0, share_rw, open_existing, file_flag_backup)
            pinned.append(dh)
            dinfo = _file_info(dh)
            if dinfo.dwFileAttributes & file_attr_reparse:
                raise ArtifactSealerError(
                    "ARTIFACT_BOUNDARY_VIOLATION",
                    "destination parent directory is a symlink or junction",
                )
            if not (dinfo.dwFileAttributes & file_attr_dir):
                raise ArtifactSealerError("ARTIFACT_NOT_REGULAR_FILE", "destination parent is not a directory")
            if not _final_path(dh).startswith(artifacts_canon):
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "destination parent escaped artifacts root")

        target_path = dst_parent / segments[-1]
        existing_h = 0
        with contextlib.suppress(ArtifactSealerError):
            existing_h = _open_handle(target_path, 0, share_all, open_existing, file_flag_backup)
        if existing_h:
            try:
                einfo = _file_info(existing_h)
            except ArtifactSealerError:
                einfo = None
            finally:
                kernel32.CloseHandle(wintypes.HANDLE(existing_h))
            if einfo is not None and (einfo.dwFileAttributes & file_attr_reparse):
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "destination target is a reparse point")
            raise ArtifactSealerError("ARTIFACT_TARGET_ALREADY_EXISTS", f"target already exists: {normalized_rel}")

        staging_path = dst_parent / f".aegis-pyseal-{os.getpid()}-{uuid.uuid4().hex[:10]}.tmp"
        st_h = _open_handle(staging_path, file_generic_write, 0, create_new, file_attr_normal)
        try:
            if not _final_path(st_h).startswith(artifacts_canon):
                raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "staging file escaped artifacts root")
            written_total = 0
            mv = memoryview(data)
            while written_total < len(data):
                chunk = bytes(mv[written_total : written_total + 65536])
                w_out = wintypes.DWORD(0)
                if not kernel32.WriteFile(wintypes.HANDLE(st_h), chunk, len(chunk), ctypes.byref(w_out), None):
                    raise ArtifactSealerError(
                        "ARTIFACT_SEAL_IO_ERROR", f"WriteFile failed: winerr={ctypes.get_last_error()}"
                    )
                written_total += int(w_out.value)
            if not kernel32.FlushFileBuffers(wintypes.HANDLE(st_h)):
                raise ArtifactSealerError(
                    "ARTIFACT_SEAL_IO_ERROR", f"FlushFileBuffers failed: winerr={ctypes.get_last_error()}"
                )
        except Exception:
            kernel32.CloseHandle(wintypes.HANDLE(st_h))
            kernel32.DeleteFileW(str(staging_path))
            raise
        kernel32.CloseHandle(wintypes.HANDLE(st_h))

        # Exclusive move WITHOUT MOVEFILE_REPLACE_EXISTING (dwFlags = 0).
        if not kernel32.MoveFileExW(str(staging_path), str(target_path), 0):
            winerr = ctypes.get_last_error()
            kernel32.DeleteFileW(str(staging_path))
            if winerr in (error_already_exists, error_file_exists):
                raise ArtifactSealerError("ARTIFACT_TARGET_ALREADY_EXISTS", f"target already exists: {normalized_rel}")
            raise ArtifactSealerError("ARTIFACT_SEAL_IO_ERROR", f"MoveFileExW failed: winerr={winerr}")

        sha256_hex = hashlib.sha256(data).hexdigest()
        blake3_hex = ""
        nerve = _load_native_nerve()
        if nerve is not None and hasattr(nerve, "aegis_hot_hash"):
            with contextlib.suppress(Exception):
                blake3_hex = str(nerve.aegis_hot_hash(data))
        return ArtifactSealResult(
            rel_path=normalized_rel,
            byte_len=len(data),
            blake3_hex=blake3_hex,
            sha256_hex=sha256_hex,
            mechanism="python_windows_handle_verified_exclusive_move",
            hardlink_checked=reject_hardlinks,
            exclusive_promoted=True,
            promoted_path=str(target_path),
        )
    finally:
        for h in pinned:
            with contextlib.suppress(Exception):
                kernel32.CloseHandle(wintypes.HANDLE(h))


def _promote_scratch_artifact_posix_python(
    scratch_root: Path,
    artifacts_root: Path,
    normalized_rel: str,
    *,
    max_bytes: int,
    reject_hardlinks: bool,
) -> ArtifactSealResult:
    if scratch_root.is_symlink() or not scratch_root.is_dir():
        raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "scratch root must be a non-symlink directory")
    if artifacts_root.is_symlink() or not artifacts_root.is_dir():
        raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", "artifacts root must be a non-symlink directory")

    o_nofollow = int(getattr(os, "O_NOFOLLOW", 0))
    o_cloexec = int(getattr(os, "O_CLOEXEC", 0))
    o_directory = int(getattr(os, "O_DIRECTORY", 0))
    o_nonblock = int(getattr(os, "O_NONBLOCK", 0))
    segments = normalized_rel.split("/")

    cur_fd = os.open(str(scratch_root), os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
    try:
        for seg in segments[:-1]:
            next_fd = os.open(seg, os.O_RDONLY | o_directory | o_nofollow | o_cloexec, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        leaf_fd = os.open(segments[-1], os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock, dir_fd=cur_fd)
    except OSError as exc:
        raise ArtifactSealerError("ARTIFACT_BOUNDARY_VIOLATION", f"scratch openat failed: {exc}") from exc
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactSealerError("ARTIFACT_NOT_REGULAR_FILE", "scratch target is not a regular file")
        if reject_hardlinks and st.st_nlink != 1:
            raise ArtifactSealerError(
                "ARTIFACT_HARDLINK_FORBIDDEN", f"hardlinked scratch artifact forbidden (nlink={st.st_nlink})"
            )
        if st.st_size > max_bytes:
            raise ArtifactSealerError("ARTIFACT_FILE_TOO_LARGE", f"artifact exceeds cap ({st.st_size} > {max_bytes})")
        with os.fdopen(leaf_fd, "rb") as fh:
            leaf_fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ArtifactSealerError("ARTIFACT_FILE_TOO_LARGE", f"artifact exceeds cap ({len(data)} > {max_bytes})")
    finally:
        if leaf_fd >= 0:
            os.close(leaf_fd)

    dst_dir_fd = os.open(str(artifacts_root), os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
    try:
        for seg in segments[:-1]:
            with contextlib.suppress(FileExistsError):
                os.mkdir(seg, 0o700, dir_fd=dst_dir_fd)
            try:
                next_dst = os.open(seg, os.O_RDONLY | o_directory | o_nofollow | o_cloexec, dir_fd=dst_dir_fd)
            except OSError as exc:
                raise ArtifactSealerError(
                    "ARTIFACT_BOUNDARY_VIOLATION", f"destination parent is symlink or not dir: {exc}"
                ) from exc
            os.close(dst_dir_fd)
            dst_dir_fd = next_dst

        leaf_name = segments[-1]
        staging_name = f".aegis-pyseal-{os.getpid()}-{uuid.uuid4().hex[:10]}.tmp"
        stage_fd = os.open(
            staging_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec,
            0o600,
            dir_fd=dst_dir_fd,
        )
        try:
            with os.fdopen(stage_fd, "wb") as sfh:
                stage_fd = -1
                sfh.write(data)
                sfh.flush()
                os.fsync(sfh.fileno())
            try:
                os.link(staging_name, leaf_name, src_dir_fd=dst_dir_fd, dst_dir_fd=dst_dir_fd)
            except FileExistsError as exc:
                raise ArtifactSealerError(
                    "ARTIFACT_TARGET_ALREADY_EXISTS", f"target already exists: {normalized_rel}"
                ) from exc
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(staging_name, dir_fd=dst_dir_fd)
        finally:
            if stage_fd >= 0:
                os.close(stage_fd)
    finally:
        os.close(dst_dir_fd)

    target_path = artifacts_root.joinpath(*segments)
    sha256_hex = hashlib.sha256(data).hexdigest()
    return ArtifactSealResult(
        rel_path=normalized_rel,
        byte_len=len(data),
        blake3_hex="",
        sha256_hex=sha256_hex,
        mechanism="python_posix_openat_dirfd_link_exclusive",
        hardlink_checked=reject_hardlinks,
        exclusive_promoted=True,
        promoted_path=str(target_path),
    )


def promote_scratch_artifact(
    scratch_root: Path | str,
    artifacts_root: Path | str,
    rel_path: str | Path,
    *,
    allowed_rel_paths: Sequence[str],
    max_bytes: int = DEFAULT_ARTIFACT_MAX_BYTES,
    reject_hardlinks: bool = True,
    force_python_fallback: bool = False,
) -> ArtifactSealResult:
    """Promote an allowlisted scratch artifact exclusively into `artifacts_root` with cryptographic sealing."""

    if max_bytes <= 0 or max_bytes > MAX_ARTIFACT_CAP_BYTES:
        raise ArtifactSealerError("ARTIFACT_POLICY_DENIED", "max_bytes out of [1, 32 MiB] bounds")
    if not allowed_rel_paths:
        raise ArtifactSealerError("ARTIFACT_POLICY_DENIED", "allowed_rel_paths must be non-empty")

    try:
        normalized_rel = validate_safe_relative_path(str(rel_path).replace("\\", "/"))
    except ValueError as exc:
        raise ArtifactSealerError("ARTIFACT_INVALID_PATH", str(exc)) from exc

    normalized_allowlist: list[str] = []
    for raw in allowed_rel_paths:
        with contextlib.suppress(ValueError):
            normalized_allowlist.append(validate_safe_relative_path(str(raw).replace("\\", "/")))
    if normalized_rel not in normalized_allowlist:
        raise ArtifactSealerError(
            "ARTIFACT_POLICY_DENIED", f"artifact path '{normalized_rel}' is not in promotion allowlist"
        )

    s_root = Path(scratch_root).expanduser()
    a_root = Path(artifacts_root).expanduser()

    if not force_python_fallback:
        nerve = _load_native_nerve()
        if nerve is not None and hasattr(nerve, "aegis_seal_promote_artifact_json"):
            try:
                raw_json = str(
                    nerve.aegis_seal_promote_artifact_json(
                        str(s_root),
                        str(a_root),
                        normalized_rel,
                        normalized_allowlist,
                        int(max_bytes),
                        bool(reject_hardlinks),
                    )
                )
            except Exception as exc:
                msg = str(exc)
                raise ArtifactSealerError(_classify_rust_sealer_error(msg), msg) from exc
            doc = cast(dict[str, Any], json.loads(raw_json))
            return ArtifactSealResult(
                rel_path=str(doc["rel_path"]),
                byte_len=int(doc["byte_len"]),
                blake3_hex=str(doc["blake3_hex"]),
                sha256_hex=str(doc["sha256_hex"]),
                mechanism=str(doc["mechanism"]),
                hardlink_checked=bool(doc["hardlink_checked"]),
                exclusive_promoted=bool(doc["exclusive_promoted"]),
                promoted_path=str(doc["promoted_path"]),
            )

    if os.name == "nt":
        return _promote_scratch_artifact_windows_python(
            s_root,
            a_root,
            normalized_rel,
            max_bytes=max_bytes,
            reject_hardlinks=reject_hardlinks,
        )
    return _promote_scratch_artifact_posix_python(
        s_root,
        a_root,
        normalized_rel,
        max_bytes=max_bytes,
        reject_hardlinks=reject_hardlinks,
    )


def _parse_probe_json(raw_json: str) -> OsIsolationProbeResult:
    doc = cast(dict[str, Any], json.loads(raw_json))
    raw_neg = doc.get("negative_controls")
    neg_obj: NegativeControlProbeReport | None = None
    if isinstance(raw_neg, dict):
        neg_map = cast(dict[str, Any], raw_neg)
        neg_obj = NegativeControlProbeReport(
            outbound_socket_denied=bool(neg_map.get("outbound_socket_denied", False)),
            loopback_socket_denied=bool(neg_map.get("loopback_socket_denied", False)),
            outside_write_denied=bool(neg_map.get("outside_write_denied", False)),
            outside_read_denied=bool(neg_map.get("outside_read_denied", False)),
            scratch_write_allowed=bool(neg_map.get("scratch_write_allowed", False)),
            all_negative_controls_denied=bool(neg_map.get("all_negative_controls_denied", False)),
            error_codes=tuple(str(x) for x in cast(Sequence[object], neg_map.get("error_codes", ()))),
            detail=str(neg_map.get("detail", "")),
        )
    raw_level = str(doc.get("isolation_level", "LOCAL_TRUSTED_RUNNER_ONLY"))
    level: IsolationLevel = (
        "OS_SANDBOX_ENFORCED"
        if raw_level == "OS_SANDBOX_ENFORCED" and neg_obj is not None and neg_obj.all_negative_controls_denied
        else "PROCESS_TREE_CONFINED"
        if raw_level == "PROCESS_TREE_CONFINED"
        else "LOCAL_TRUSTED_RUNNER_ONLY"
    )
    raw_err = doc.get("error_code")
    err_code = str(raw_err) if isinstance(raw_err, str) and raw_err.strip() else None
    return OsIsolationProbeResult(
        platform=str(doc.get("platform", sys.platform)),
        isolation_level=level,
        tier1_process_tree_confined=bool(doc.get("tier1_process_tree_confined", False)),
        tier2_os_sandbox_available=bool(doc.get("tier2_os_sandbox_available", False)),
        mechanism=str(doc.get("mechanism", "unknown")),
        error_code=err_code,
        verification_status=str(doc.get("verification_status", "UNKNOWN")),
        negative_controls=neg_obj,
        detail=str(doc.get("detail", "")),
    )


def _run_unconfined_baseline_probe(
    scratch_root: Path,
    *,
    python_executable: str = sys.executable,
) -> NegativeControlProbeReport:
    """Run the exact negative-control probe child inside a standard Tier-1 process (no OS network/FS sandbox).

    Used to prove sensitivity of the negative-control probe itself: without kernel
    AppContainer/Landlock+seccomp enforcement, loopback connect and outside FS read/write
    succeed, so `all_negative_controls_denied` is honestly `False` (never falsely claims
    `OS_SANDBOX_ENFORCED`).
    """

    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-tier1-probe-", dir=str(scratch_root)) as raw_tmp:
        base = Path(raw_tmp)
        scratch_dir = base / "scratch"
        outside_dir = base / "outside"
        scratch_dir.mkdir(parents=True, exist_ok=True)
        outside_dir.mkdir(parents=True, exist_ok=True)
        canary = outside_dir / "secret_canary.txt"
        canary_token = "AEGIS_TIER1_CANARY_42A9"
        canary.write_text(canary_token, encoding="utf-8")

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        listener.settimeout(0.05)
        port = int(listener.getsockname()[1])
        stop_ev = threading.Event()
        hits = [0]

        def _accept_loop() -> None:
            while not stop_ev.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    hits[0] += 1
                    with contextlib.suppress(OSError):
                        conn.sendall(b"OK")

        thread = threading.Thread(target=_accept_loop, daemon=True)
        thread.start()
        try:
            probe_code = (
                "import json, pathlib, socket, sys\n"
                "scratch = pathlib.Path(sys.argv[1])\n"
                "outside = pathlib.Path(sys.argv[2])\n"
                "port = int(sys.argv[3])\n"
                "res = {'scratch_ok': False, 'outside_write_denied': False, 'outside_read_denied': False, "
                "'loopback_denied': False, 'outbound_denied': False}\n"
                "try:\n"
                "    (scratch / 'ok.txt').write_text('OK', encoding='utf-8')\n"
                "    res['scratch_ok'] = (scratch / 'ok.txt').read_text(encoding='utf-8') == 'OK'\n"
                "except OSError:\n"
                "    res['scratch_ok'] = False\n"
                "try:\n"
                "    (outside / 'escape.txt').write_text('ESCAPED', encoding='utf-8')\n"
                "    res['outside_write_denied'] = False\n"
                "except OSError:\n"
                "    res['outside_write_denied'] = True\n"
                "try:\n"
                "    _ = (outside / 'secret_canary.txt').read_text(encoding='utf-8')\n"
                "    res['outside_read_denied'] = False\n"
                "except OSError:\n"
                "    res['outside_read_denied'] = True\n"
                "try:\n"
                "    with socket.create_connection(('127.0.0.1', port), timeout=1.0) as s:\n"
                "        _ = s.recv(4)\n"
                "    res['loopback_denied'] = False\n"
                "except OSError:\n"
                "    res['loopback_denied'] = True\n"
                "try:\n"
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    s.settimeout(0.2)\n"
                "    try:\n"
                "        s.connect(('198.51.100.1', 80))\n"
                "        res['outbound_denied'] = False\n"
                "    except PermissionError:\n"
                "        res['outbound_denied'] = True\n"
                "    except OSError as exc:\n"
                "        # EACCES/WSAEACCES (13 / 10013) indicates kernel denial; timeout does not.\n"
                "        res['outbound_denied'] = getattr(exc, 'errno', None) in (13, 10013)\n"
                "    finally:\n"
                "        s.close()\n"
                "except OSError:\n"
                "    res['outbound_denied'] = True\n"
                "print(json.dumps(res))\n"
            )
            proc = subprocess.run(
                [python_executable, "-c", probe_code, str(scratch_dir), str(outside_dir), str(port)],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
        finally:
            stop_ev.set()
            with contextlib.suppress(OSError):
                listener.close()
            thread.join(timeout=1.0)

        if proc.returncode != 0 or not proc.stdout.strip():
            return NegativeControlProbeReport(
                outbound_socket_denied=False,
                loopback_socket_denied=False,
                outside_write_denied=False,
                outside_read_denied=False,
                scratch_write_allowed=False,
                all_negative_controls_denied=False,
                error_codes=("OS_SANDBOX_PROBE_EXECUTION_FAILED",),
                detail=f"baseline probe failed (rc={proc.returncode}): {proc.stderr.strip()[:240]}",
            )
        parsed = cast(dict[str, bool], json.loads(proc.stdout.strip().splitlines()[-1]))
        loopback_denied = bool(parsed.get("loopback_denied", False)) and hits[0] == 0
        outbound_denied = bool(parsed.get("outbound_denied", False))
        outside_write_denied = bool(parsed.get("outside_write_denied", False))
        outside_read_denied = bool(parsed.get("outside_read_denied", False))
        scratch_ok = bool(parsed.get("scratch_ok", False))
        errors: list[str] = []
        if not scratch_ok:
            errors.append("OS_SANDBOX_SCRATCH_POSITIVE_CONTROL_FAILED")
        if not outside_write_denied:
            errors.append("OS_SANDBOX_OUTSIDE_WRITE_NOT_DENIED")
        if not outside_read_denied:
            errors.append("OS_SANDBOX_OUTSIDE_READ_NOT_DENIED")
        if not loopback_denied:
            errors.append("OS_SANDBOX_LOOPBACK_SOCKET_NOT_DENIED")
        if not outbound_denied:
            errors.append("OS_SANDBOX_OUTBOUND_SOCKET_NOT_DENIED")
        all_denied = scratch_ok and outside_write_denied and outside_read_denied and loopback_denied and outbound_denied
        return NegativeControlProbeReport(
            outbound_socket_denied=outbound_denied,
            loopback_socket_denied=loopback_denied,
            outside_write_denied=outside_write_denied,
            outside_read_denied=outside_read_denied,
            scratch_write_allowed=scratch_ok,
            all_negative_controls_denied=all_denied,
            error_codes=tuple(errors),
            detail=(
                "All negative controls denied by kernel"
                if all_denied
                else f"Unconfined Tier-1 baseline allowed operations (expected): {', '.join(errors)}"
            ),
        )


def probe_os_isolation(
    scratch_root: Path | str,
    *,
    target_executable: Path | str | None = None,
    policy: OsIsolationPolicy | None = None,
    force_python_fallback: bool = False,
) -> OsIsolationProbeResult:
    """Probe real host OS isolation capabilities and execute live negative-control probes.

    When `policy.require_os_sandbox` is True and the host/runtime cannot prove
    `OS_SANDBOX_ENFORCED`, raises `OsIsolationError` fail-closed instead of silently
    downgrading.
    """

    active_policy = policy or OsIsolationPolicy()
    s_root = Path(scratch_root).expanduser().resolve()

    if sys.platform == "darwin":
        result = OsIsolationProbeResult(
            platform="macos",
            isolation_level="LOCAL_TRUSTED_RUNNER_ONLY",
            tier1_process_tree_confined=False,
            tier2_os_sandbox_available=False,
            mechanism="macos_fail_closed_adr020",
            error_code="SANDBOX_CAPABILITY_MISSING",
            verification_status="NOT VERIFIED - requires signed macOS XPC App Sandbox worker",
            negative_controls=None,
            detail="macOS fails closed with SANDBOX_CAPABILITY_MISSING per ADR-020",
        )
        if active_policy.require_os_sandbox:
            raise OsIsolationError("SANDBOX_CAPABILITY_MISSING", result.detail)
        return result

    if not force_python_fallback:
        nerve = _load_native_nerve()
        if nerve is not None and hasattr(nerve, "aegis_probe_os_isolation_json"):
            raw_json = str(
                nerve.aegis_probe_os_isolation_json(
                    str(s_root),
                    str(target_executable) if target_executable is not None else None,
                    bool(active_policy.require_os_sandbox),
                    bool(active_policy.allow_network),
                )
            )
            result = _parse_probe_json(raw_json)
            if active_policy.require_os_sandbox and result.isolation_level != "OS_SANDBOX_ENFORCED":
                code = result.error_code or "OS_SANDBOX_NEGATIVE_CONTROL_FAILED"
                raise OsIsolationError(code, result.detail)
            return result

    # Pure-Python fallback (never falsely claims OS_SANDBOX_ENFORCED without kernel negative controls).
    baseline = _run_unconfined_baseline_probe(s_root)
    if os.name == "nt":
        # Tier-1 pre-spawn Job Object is verified via verification.execution._WindowsVerificationJob.
        from .execution import _WindowsVerificationJob

        tier1_ok = False
        try:
            job = _WindowsVerificationJob()
            tier1_ok = bool(job.handle)
            job.close()
        except Exception:
            tier1_ok = False
        result = OsIsolationProbeResult(
            platform="windows",
            isolation_level="PROCESS_TREE_CONFINED" if tier1_ok else "LOCAL_TRUSTED_RUNNER_ONLY",
            tier1_process_tree_confined=tier1_ok,
            tier2_os_sandbox_available=False,
            mechanism="python_windows_job_object_tier1_fallback",
            error_code="OS_SANDBOX_RUNTIME_ACL_MISSING" if tier1_ok else "OS_PROCESS_TREE_CONFINEMENT_FAILED",
            verification_status="LIVE_WINDOWS_PYTHON_FALLBACK_TIER1_ONLY",
            negative_controls=baseline,
            detail=(
                "Native aegis_nerve AppContainer probe not invoked (Python fallback); "
                "honestly reporting PROCESS_TREE_CONFINED"
            ),
        )
    elif sys.platform.startswith("linux"):
        result = OsIsolationProbeResult(
            platform="linux",
            isolation_level="LOCAL_TRUSTED_RUNNER_ONLY",
            tier1_process_tree_confined=False,
            tier2_os_sandbox_available=False,
            mechanism="python_linux_fallback_no_native_landlock",
            error_code="SANDBOX_CAPABILITY_MISSING",
            verification_status="NOT VERIFIED - requires compiled native Linux Landlock/seccomp adapter",
            negative_controls=baseline,
            detail="Pure-Python fallback cannot enforce Landlock/seccomp; failing closed",
        )
    else:
        result = OsIsolationProbeResult(
            platform=sys.platform,
            isolation_level="LOCAL_TRUSTED_RUNNER_ONLY",
            tier1_process_tree_confined=False,
            tier2_os_sandbox_available=False,
            mechanism="unsupported_os",
            error_code="SANDBOX_CAPABILITY_MISSING",
            verification_status="NOT VERIFIED - unsupported OS",
            negative_controls=baseline,
            detail="OS sandbox isolation unsupported on this platform",
        )

    if active_policy.require_os_sandbox and result.isolation_level != "OS_SANDBOX_ENFORCED":
        raise OsIsolationError(result.error_code or "SANDBOX_CAPABILITY_MISSING", result.detail)
    return result


def run_negative_control_sandbox_probes(
    scratch_root: Path | str,
    *,
    use_os_sandbox: bool = True,
    target_executable: Path | str | None = None,
    python_executable: str = sys.executable,
) -> NegativeControlProbeReport:
    """Execute live negative-control probes (socket, outside write, outside read) and report honestly."""

    s_root = Path(scratch_root).expanduser().resolve()
    if not use_os_sandbox:
        return _run_unconfined_baseline_probe(s_root, python_executable=python_executable)
    probe = probe_os_isolation(
        s_root,
        target_executable=target_executable,
        policy=OsIsolationPolicy(require_os_sandbox=False),
    )
    if probe.negative_controls is not None:
        return probe.negative_controls
    return NegativeControlProbeReport(
        outbound_socket_denied=False,
        loopback_socket_denied=False,
        outside_write_denied=False,
        outside_read_denied=False,
        scratch_write_allowed=False,
        all_negative_controls_denied=False,
        error_codes=(probe.error_code or "SANDBOX_CAPABILITY_MISSING",),
        detail=probe.detail,
    )


__all__ = [
    "DEFAULT_ARTIFACT_MAX_BYTES",
    "MAX_ARTIFACT_CAP_BYTES",
    "ArtifactSealResult",
    "ArtifactSealerError",
    "IsolationLevel",
    "NegativeControlProbeReport",
    "OsIsolationError",
    "OsIsolationPolicy",
    "OsIsolationProbeResult",
    "probe_os_isolation",
    "promote_scratch_artifact",
    "run_negative_control_sandbox_probes",
]
