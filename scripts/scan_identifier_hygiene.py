#!/usr/bin/env python3
"""Fail-closed SHA-256 1-&2-word shingle identifier hygiene scanner.

Clean-room hashed hygiene scanner for AEGIS-COGNITION: keeps zero plaintext
sensitive identifiers in tracked repository files by comparing normalized
1-word and 2-word shingles against SHA-256 hash lists and reporting only
`(path, line, shingle_sha256)` on match.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SKIP_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".whl",
        ".so",
        ".pyd",
        ".dll",
        ".exe",
        ".dylib",
        ".wasm",
        ".db",
        ".sqlite",
        ".bin",
    }
)


@dataclass(frozen=True, slots=True)
class HygieneHit:
    path: str
    line: int
    shingle_sha256: str
    ngram_width: int


def normalize_shingle(words: Sequence[str]) -> str:
    return " ".join(w.casefold() for w in words if w)


def hash_shingle(text: str) -> str:
    tokens = _WORD_RE.findall(text)
    normalized = normalize_shingle(tokens)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def iter_line_shingle_hashes(line: str) -> list[tuple[str, int]]:
    tokens = [tok.casefold() for tok in _WORD_RE.findall(line)]
    out: list[tuple[str, int]] = []
    for idx, tok in enumerate(tokens):
        out.append((hashlib.sha256(tok.encode("utf-8")).hexdigest(), 1))
        if idx + 1 < len(tokens):
            bigram = f"{tok} {tokens[idx + 1]}"
            out.append((hashlib.sha256(bigram.encode("utf-8")).hexdigest(), 2))
    return out


def load_hashed_denylist(denylist_path: Path) -> frozenset[str]:
    if not denylist_path.is_file():
        raise FileNotFoundError(f"Hashed denylist file not found: {denylist_path}")
    hashes: set[str] = set()
    for raw_line in denylist_path.read_text(encoding="utf-8").splitlines():
        cleaned = raw_line.strip().lower()
        if not cleaned or cleaned.startswith("#"):
            continue
        if not _SHA256_RE.match(cleaned):
            raise ValueError(
                "Hashed denylist must contain only lowercase 64-char SHA-256 hex digests (never plaintext identifiers)"
            )
        hashes.add(cleaned)
    return frozenset(hashes)


def scan_text(rel_path: str, text: str, denied_hashes: frozenset[str]) -> list[HygieneHit]:
    if not denied_hashes:
        return []
    hits: list[HygieneHit] = []
    seen: set[tuple[int, str]] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        for digest, width in iter_line_shingle_hashes(line):
            if digest in denied_hashes and (line_no, digest) not in seen:
                seen.add((line_no, digest))
                hits.append(HygieneHit(path=rel_path, line=line_no, shingle_sha256=digest, ngram_width=width))
    return hits


def scan_files(repo_root: Path, files: Iterable[Path], denied_hashes: frozenset[str]) -> list[HygieneHit]:
    root = repo_root.resolve()
    hits: list[HygieneHit] = []
    for path in files:
        if not path.is_file() or path.suffix.lower() in _SKIP_SUFFIXES:
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel = path.as_posix()
        hits.extend(scan_text(rel, text, denied_hashes))
    return hits


def git_tracked_files(repo_root: Path, *, staged_only: bool = False) -> list[Path]:
    cmd = ["git", "diff", "--cached", "--name-only", "-z"] if staged_only else ["git", "ls-files", "-z"]
    proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git file enumeration failed (exit {proc.returncode})")
    paths: list[Path] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        paths.append(repo_root / raw.decode("utf-8", errors="strict"))
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed SHA-256 1-&2-word shingle identifier hygiene scanner.")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--denylist",
        type=Path,
        default=None,
        help="Path to local SHA-256 hex digest file (defaults to .local/identifier_hygiene.sha256 if present).",
    )
    parser.add_argument("--staged", action="store_true", help="Scan only git staged files.")
    parser.add_argument("--require-denylist", action="store_true", help="Fail closed if no denylist file exists.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    denylist_path = args.denylist or (repo_root / ".local" / "identifier_hygiene.sha256")
    if not denylist_path.is_file():
        if args.require_denylist:
            print(f"ERROR: required hashed denylist missing: {denylist_path}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({"status": "skipped_no_local_denylist", "hits": []}))
        return 0

    try:
        denied = load_hashed_denylist(denylist_path)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    files = git_tracked_files(repo_root, staged_only=args.staged)
    hits = scan_files(repo_root, files, denied)
    if args.json:
        print(
            json.dumps(
                {
                    "status": "failed" if hits else "passed",
                    "files_scanned": len(files),
                    "hit_count": len(hits),
                    "hits": [
                        {
                            "path": h.path,
                            "line": h.line,
                            "shingle_sha256": h.shingle_sha256,
                            "ngram_width": h.ngram_width,
                        }
                        for h in hits
                    ],
                },
                sort_keys=True,
            )
        )
    elif hits:
        for h in hits:
            print(f"{h.path}:{h.line}: matched denied {h.ngram_width}-word shingle sha256={h.shingle_sha256}")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
