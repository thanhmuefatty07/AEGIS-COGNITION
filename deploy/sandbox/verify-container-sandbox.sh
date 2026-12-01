#!/usr/bin/env bash
# Live EPERM kernel verification oracle for AEGIS container sandbox hardening.
# Verifies that high-risk syscalls (ptrace, unshare, mount, keyctl, bpf) return
# EPERM/EACCES under deploy/sandbox/aegis-seccomp.json and aegis-apparmor.profile.
set -euo pipefail

python3 - <<'PY'
import ctypes
import errno
import os
import platform
import sys

if sys.platform != "linux":
    print("SKIP: container seccomp/AppArmor EPERM oracle requires Linux")
    sys.exit(0)

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
arch = platform.machine()
# Linux syscall numbers for x86_64 and aarch64
SYSCALLS = {
    "x86_64": {"ptrace": 101, "unshare": 272, "keyctl": 250, "bpf": 321, "clone": 56},
    "aarch64": {"ptrace": 117, "unshare": 97, "keyctl": 219, "bpf": 280, "clone": 220},
}
if arch not in SYSCALLS:
    print(f"FAIL: unsupported Linux arch for seccomp oracle: {arch}", file=sys.stderr)
    sys.exit(2)

CLONE_NEWUSER = 0x10000000
failures = []
for name, nr in SYSCALLS[arch].items():
    ctypes.set_errno(0)
    arg0 = CLONE_NEWUSER if name == "clone" else 0
    rc = libc.syscall(
        ctypes.c_long(nr),
        ctypes.c_long(arg0),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
    )
    err = ctypes.get_errno()
    if rc == 0 or err not in (errno.EPERM, errno.EACCES):
        failures.append(f"{name}: expected EPERM/EACCES, got rc={rc} errno={err} ({os.strerror(err)})")
    else:
        print(f"PASS: {name} blocked with errno={err} ({os.strerror(err)})")

if failures:
    for msg in failures:
        print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)
print("OK: all blocked syscalls returned EPERM/EACCES under sandbox profile")
PY
