"""Research-grade Memory Hypergraph & AST Workspace Graph Engine for AEGIS-COGNITION.

Provides a unified Python API backed by native Rust (`aegis_nerve.aegis_hypergraph_analyze_json`)
when compiled, with deterministic pure-Python parity fallback for uninstalled/pure-Python test runs.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
import unicodedata
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any, Literal, cast

try:
    from core.python.aegis.code_intelligence import (
        SourceFileReadError,
        SourceMapper,
        SourceSnapshot,
        _mask_comments_and_strings,
        _mask_comments_only,
        read_file_beneath_root,
    )
except ImportError:  # pragma: no cover
    from aegis.code_intelligence import (
        SourceFileReadError,
        SourceMapper,
        SourceSnapshot,
        _mask_comments_and_strings,
        _mask_comments_only,
        read_file_beneath_root,
    )

HYPERGRAPH_SCHEMA_V1 = "aegis-hypergraph-analysis-v1"
AGW2_MAGIC = "@agw2"
type Agw2Mode = Literal["compact", "full"]
LSH_THRESHOLD = 0.7
ENTROPY_THRESHOLD = 2.5
SHORT_LABEL_MIN_CHARS = 6
MERGE_THRESHOLD = 92.0
COMMUNITY_BOOST = 5.0
MIN_COMMUNITY_COHESION = 0.05
HALF_LIFE_DEFAULT_DAYS = 30.0
MIN_REFLECT_CORROBORATION = 2
_NATIVE_SAFE_FRAME_BYTES = 12 * 1024 * 1024
_NATIVE_SINGLE_SHOT_NODE_LIMIT = 2_500
_NATIVE_NODE_CHUNK_SIZE = 2_500
_NATIVE_EDGE_CHUNK_SIZE = 5_000
MAX_HYPERGRAPH_DELTA_JSON_BYTES = 8 * 1024 * 1024
MAX_HYPERGRAPH_DELTA_NODES = 5_000
MAX_HYPERGRAPH_DELTA_EDGES = 20_000
MAX_HYPERGRAPH_DELTA_REMOVALS = 10_000
_NATIVE_REFLECT_CHUNK_SIZE = 5_000
_WORKSPACE_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".aegis",
        ".cache",
        ".git",
        ".hg",
        ".local",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".svn",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "target",
        "vendor",
        "venv",
    }
)
_SUPPORTED_SOURCE_EXTS: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".rs": "rust",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".sql": "sql",
    ".proto": "proto",
}

type ProvenanceKind = Literal["EXTRACTED", "INFERRED", "AMBIGUOUS"]
type NodeKindLiteral = Literal["symbol", "file", "module", "concept", "memory", "session", "task", "evidence"]

_VARIANT_ANTONYM_PAIRS: tuple[tuple[str, str], ...] = (
    ("read", "write"),
    ("reader", "writer"),
    ("encode", "decode"),
    ("encoder", "decoder"),
    ("serialize", "deserialize"),
    ("pack", "unpack"),
    ("push", "pop"),
    ("enqueue", "dequeue"),
    ("send", "recv"),
    ("sender", "receiver"),
    ("inbound", "outbound"),
    ("input", "output"),
    ("request", "response"),
    ("client", "server"),
    ("source", "target"),
    ("caller", "callee"),
    ("from", "to"),
    ("lock", "unlock"),
    ("acquire", "release"),
    ("allow", "deny"),
    ("accept", "reject"),
    ("enable", "disable"),
    ("enabled", "disabled"),
    ("start", "stop"),
    ("open", "close"),
    ("min", "max"),
    ("pre", "post"),
    ("before", "after"),
    ("hot", "cold"),
    ("sync", "async"),
    ("local", "remote"),
    ("public", "private"),
    ("mutable", "immutable"),
    ("true", "false"),
    ("left", "right"),
    ("up", "down"),
)

_STOP_CONNECTORS: frozenset[str] = frozenset({"a", "an", "the", "of", "for", "in", "on", "by", "with", "and", "or"})


def normalize_repo_relative_path(raw: str) -> str:
    unified = raw.strip().replace("\\", "/")
    if unified.startswith("./"):
        unified = unified[2:]
    return "/".join(seg for seg in unified.split("/") if seg and seg != ".")


def normalize_entity_label(raw: str) -> str:
    """Unicode NFKC + combining-mark-preserving (M*) + camelCase-splitting normalization."""
    nfkc = unicodedata.normalize("NFKC", raw)
    chars = list(nfkc)
    out: list[str] = []
    for idx, ch in enumerate(chars):
        if idx > 0 and ch.isupper():
            prev = chars[idx - 1]
            next_is_lower = idx + 1 < len(chars) and chars[idx + 1].islower()
            if prev.islower() or prev.isdigit() or (prev.isupper() and next_is_lower):
                out.append(" ")
        cat = unicodedata.category(ch)
        if ch.isalnum() or cat.startswith("M"):
            out.append(ch.lower())
        else:
            out.append(" ")
    return " ".join("".join(out).split())


def shannon_char_entropy(normalized: str) -> float:
    compact = [ch for ch in normalized if not ch.isspace()]
    total = len(compact)
    if total <= 1:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in compact:
        counts[ch] += 1
    inv = 1.0 / total
    return -sum((c * inv) * math.log2(c * inv) for c in counts.values())


def short_label_blocked(norm_a: str, norm_b: str) -> bool:
    if norm_a == norm_b:
        return False
    len_a = sum(1 for ch in norm_a if not ch.isspace())
    len_b = sum(1 for ch in norm_b if not ch.isspace())
    return len_a < SHORT_LABEL_MIN_CHARS or len_b < SHORT_LABEL_MIN_CHARS


def _extract_numeric_tokens(text: str) -> list[str]:
    runs = re.findall(r"[0-9]+", text)
    return [r.lstrip("0") or "0" for r in runs]


def numeric_tokens_differ(norm_a: str, norm_b: str) -> bool:
    nums_a = _extract_numeric_tokens(norm_a)
    nums_b = _extract_numeric_tokens(norm_b)
    if not nums_a and not nums_b:
        return False
    return nums_a != nums_b


def is_variant_pair(norm_a: str, norm_b: str) -> bool:
    toks_a = set(norm_a.split())
    toks_b = set(norm_b.split())
    only_a = toks_a - toks_b
    only_b = toks_b - toks_a
    if not only_a or not only_b:
        return False
    for left, right in _VARIANT_ANTONYM_PAIRS:
        if (left in only_a and right in only_b) or (right in only_a and left in only_b):
            return True
    return False


def content_token_swap(norm_a: str, norm_b: str) -> bool:
    if norm_a == norm_b:
        return False
    toks_a = [t for t in norm_a.split() if t not in _STOP_CONNECTORS]
    toks_b = [t for t in norm_b.split() if t not in _STOP_CONNECTORS]
    if len(toks_a) < 2 or len(toks_b) < 2:
        return False
    shared = set(toks_a) & set(toks_b)
    if len(shared) < 2:
        return False
    return [t for t in toks_a if t in shared] != [t for t in toks_b if t in shared]


def jaro_winkler_score_100(a: str, b: str) -> float:
    if a == b:
        return 100.0
    len_a, len_b = len(a), len(b)
    if len_a == 0 or len_b == 0:
        return 0.0
    match_dist = max(0, max(len_a, len_b) // 2 - 1)
    a_matched = [False] * len_a
    b_matched = [False] * len_b
    matches = 0
    for i in range(len_a):
        start = max(0, i - match_dist)
        end = min(len_b, i + match_dist + 1)
        for j in range(start, end):
            if not b_matched[j] and a[i] == b[j]:
                a_matched[i] = True
                b_matched[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    transpositions = 0
    k = 0
    for i in range(len_a):
        if not a_matched[i]:
            continue
        while not b_matched[k]:
            k += 1
        if a[i] != b[k]:
            transpositions += 1
        k += 1
    jaro = (matches / len_a + matches / len_b + (matches - transpositions / 2.0) / matches) / 3.0
    prefix = 0
    for ca, cb in zip(a[:4], b[:4], strict=False):
        if ca == cb:
            prefix += 1
        else:
            break
    return max(0.0, min(1.0, jaro + prefix * 0.1 * (1.0 - jaro))) * 100.0


@dataclass(slots=True)
class HypergraphNodeSpec:
    node_id: int
    label: str
    kind: NodeKindLiteral = "concept"
    summary: str = ""
    source_file: str | None = None
    ast_fingerprint: int = 0
    lifecycle_rank: int = 1
    is_synthetic: bool = False
    community_id: int | None = None
    created_at_ms: int = 1
    code_fingerprint: int | None = None

    def to_rust_dict(self) -> dict[str, Any]:
        return {
            "node_id": int(self.node_id),
            "label": self.label,
            "summary": self.summary,
            "kind": self.kind,
            "source_file": normalize_repo_relative_path(self.source_file) if self.source_file else None,
            "ast_fingerprint": int(self.ast_fingerprint) & 0xFFFF_FFFF_FFFF_FFFF,
            "lifecycle_rank": max(0, min(255, int(self.lifecycle_rank))),
            "is_synthetic": bool(self.is_synthetic),
            "community_id": self.community_id,
            "created_at_ms": max(1, int(self.created_at_ms)),
            "code_fingerprint": (
                int(self.code_fingerprint) & 0xFFFF_FFFF_FFFF_FFFF if self.code_fingerprint is not None else None
            ),
            "quantized_embedding": None,
        }


@dataclass(slots=True)
class HypergraphEdgeSpec:
    hyperedge_id: int
    relation: str
    sources: tuple[int, ...]
    targets: tuple[int, ...]
    provenance: ProvenanceKind = "EXTRACTED"
    confidence: float = 1.0
    weight: float = 1.0
    valid_from_ms: int = 1
    invalidated_at_ms: int | None = None
    code_fingerprint: int | None = None
    source_location: str | None = None
    source_revision: str | None = None

    def to_rust_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "hyperedge_id": int(self.hyperedge_id),
            "relation": self.relation,
            "sources": [int(s) for s in self.sources],
            "targets": [int(t) for t in self.targets],
            "provenance": self.provenance,
            "confidence": max(0.0, min(1.0, float(self.confidence))),
            "weight": max(0.0, min(1.0, float(self.weight))),
            "valid_from_ms": max(1, int(self.valid_from_ms)),
            "invalidated_at_ms": int(self.invalidated_at_ms) if self.invalidated_at_ms is not None else None,
            "code_fingerprint": (
                int(self.code_fingerprint) & 0xFFFF_FFFF_FFFF_FFFF if self.code_fingerprint is not None else None
            ),
        }
        if self.source_location is not None:
            out["source_location"] = self.source_location
        if self.source_revision is not None:
            out["source_revision"] = self.source_revision
        return out


@dataclass(frozen=True, slots=True)
class ReflectEvaluation:
    disposition: Literal[
        "NEUTRAL_UNVERIFIED",
        "CORROBORATED",
        "CONTESTED",
        "DEPRECATED",
        "STALE_CODE_FINGERPRINT",
    ]
    effective_score: float
    decayed_boost: float
    corroboration_count: int
    contradiction_count: int


def evaluate_experiential_reflect(
    base_fidelity: float,
    *,
    supporting_outcomes: int,
    contradicting_outcomes: int,
    elapsed_days: float,
    half_life_days: float = HALF_LIFE_DEFAULT_DAYS,
    code_fingerprint_current: bool = True,
) -> ReflectEvaluation:
    base = max(0.0, min(1.0, float(base_fidelity))) if math.isfinite(base_fidelity) else 0.0
    hl = half_life_days if math.isfinite(half_life_days) and half_life_days > 0 else HALF_LIFE_DEFAULT_DAYS
    if not code_fingerprint_current:
        return ReflectEvaluation(
            "STALE_CODE_FINGERPRINT", min(0.25, base * 0.25), 0.0, supporting_outcomes, contradicting_outcomes
        )
    if supporting_outcomes > 0 and contradicting_outcomes > 0:
        ratio = supporting_outcomes / (supporting_outcomes + contradicting_outcomes)
        return ReflectEvaluation(
            "CONTESTED", min(0.70, base * (0.40 + 0.35 * ratio)), 0.0, supporting_outcomes, contradicting_outcomes
        )
    if contradicting_outcomes > 0:
        raw_pen = 1.0 - math.exp(-0.45 * contradicting_outcomes)
        decay_factor = math.pow(2.0, -max(0.0, elapsed_days) / hl)
        pen = raw_pen * decay_factor
        return ReflectEvaluation(
            "DEPRECATED", max(0.0, min(1.0, base * (1.0 - 0.85 * pen))), -pen, 0, contradicting_outcomes
        )
    if supporting_outcomes < MIN_REFLECT_CORROBORATION:
        return ReflectEvaluation("NEUTRAL_UNVERIFIED", base, 0.0, supporting_outcomes, 0)
    raw_boost = min(0.50, 1.0 - math.exp(-0.30 * (supporting_outcomes - 1)))
    decayed_boost = raw_boost * math.pow(2.0, -max(0.0, elapsed_days) / hl)
    return ReflectEvaluation(
        "CORROBORATED",
        max(0.0, min(1.0, base + (1.0 - base) * decayed_boost)),
        decayed_boost,
        supporting_outcomes,
        0,
    )


def remap_communities_jaccard(
    previous_node_to_comm: dict[int, int],
    current_communities: dict[int, list[int]],
) -> dict[int, list[int]]:
    if not previous_node_to_comm:
        return {cid: list(members) for cid, members in current_communities.items()}
    prev_sets: dict[int, set[int]] = defaultdict(set)
    for nid, cid in previous_node_to_comm.items():
        prev_sets[int(cid)].add(int(nid))
    curr_sets = {int(cid): set(int(x) for x in members) for cid, members in current_communities.items()}
    candidates: list[tuple[float, int, int, int]] = []
    for pid, pset in prev_sets.items():
        for cid, cset in curr_sets.items():
            inter = len(pset & cset)
            if inter == 0:
                continue
            union = max(1, len(pset | cset))
            candidates.append((inter / union, inter, -pid, -cid))
    candidates.sort(reverse=True)
    used_prev: set[int] = set()
    assigned_curr: dict[int, int] = {}
    for _, _, neg_pid, neg_cid in candidates:
        pid, cid = -neg_pid, -neg_cid
        if pid in used_prev or cid in assigned_curr:
            continue
        used_prev.add(pid)
        assigned_curr[cid] = pid
    next_id = max(prev_sets.keys(), default=0) + 1
    remapped: dict[int, list[int]] = {}
    for cid, members in sorted(current_communities.items()):
        if cid in assigned_curr:
            target = assigned_curr[cid]
        else:
            while next_id in used_prev:
                next_id += 1
            target = next_id
            used_prev.add(target)
            next_id += 1
        remapped[target] = sorted(int(m) for m in members)
    return remapped


_BASE36_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def encode_base36(value: int) -> str:
    if value < 0:
        raise ValueError("base36 value must be non-negative")
    if value == 0:
        return "0"
    digits: list[str] = []
    cur = value
    while cur > 0:
        cur, rem = divmod(cur, 36)
        digits.append(_BASE36_DIGITS[rem])
    return "".join(reversed(digits))


def decode_base36(raw: str) -> int:
    if not raw or len(raw) > 13 or any(ch not in _BASE36_DIGITS for ch in raw):
        raise ValueError(f"invalid base36 token: {raw!r}")
    acc = 0
    for ch in raw:
        acc = acc * 36 + _BASE36_DIGITS.index(ch)
    return acc


def escape_agw2(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\0":
            out.append("\\0")
        elif ch == "\x1b":
            out.append("\\e")
        elif ch == ",":
            out.append("\\x2c")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def unescape_agw2(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    ascii_hex = "0123456789abcdefABCDEF"
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            raise ValueError("dangling escape in @agw2")
        esc = raw[i + 1]
        if esc == "\\":
            out.append("\\")
            i += 2
        elif esc == "t":
            out.append("\t")
            i += 2
        elif esc == "n":
            out.append("\n")
            i += 2
        elif esc == "r":
            out.append("\r")
            i += 2
        elif esc == "0":
            out.append("\0")
            i += 2
        elif esc == "e":
            out.append("\x1b")
            i += 2
        elif esc == "x":
            if i + 3 >= n:
                raise ValueError("truncated \\x escape in @agw2")
            h1, h2 = raw[i + 2], raw[i + 3]
            if h1 not in ascii_hex or h2 not in ascii_hex:
                raise ValueError("non-ASCII hex digit in @agw2 escape")
            out.append(chr(int(h1 + h2, 16)))
            i += 4
        else:
            raise ValueError(f"unknown @agw2 escape: \\{esc}")
    return "".join(out)


def utf8_byte_ceiling_tokens(text: str) -> int:
    """Mathematically sound upper bound for byte-level BPE tokenizers (`bpe(s) <= len(utf8(s))`)."""
    return len(text.encode("utf-8"))


@lru_cache(maxsize=4)
def make_tiktoken_counter(encoding_name: str = "cl100k_base") -> Callable[[str], int]:
    """Return a cached exact tiktoken token counter if installed, else the zero-overshoot UTF-8 byte ceiling."""
    try:
        import importlib

        tiktoken_mod = cast(Any, importlib.import_module("tiktoken"))
        enc: Any = tiktoken_mod.get_encoding(encoding_name)

        def _count(text: str) -> int:
            tokens: Sequence[int] = enc.encode(text, disallowed_special=())
            return len(tokens)

        return _count
    except Exception:
        return utf8_byte_ceiling_tokens


@lru_cache(maxsize=1)
def _default_bpe_token_counter() -> Callable[[str], int] | None:
    """Return a cached real `tiktoken` counter when installed, else `None` (standalone Rust ceiling fallback)."""
    counter = make_tiktoken_counter("cl100k_base")
    return None if counter is utf8_byte_ceiling_tokens else counter


def _format_compact_float(val: float) -> str:
    if not math.isfinite(val):
        return "0"
    rounded = round(val, 3)
    s = f"{rounded:.3f}".rstrip("0").rstrip(".")
    return "0" if not s or s == "-0" else s


def _prov_to_code(prov: str) -> str:
    if prov == "EXTRACTED":
        return "E"
    if prov == "INFERRED":
        return "I"
    if prov == "AMBIGUOUS":
        return "A"
    raise ValueError(f"invalid provenance: {prov!r}")


def _code_to_prov(code: str) -> ProvenanceKind:
    if code == "E":
        return "EXTRACTED"
    if code == "I":
        return "INFERRED"
    if code == "A":
        return "AMBIGUOUS"
    raise ValueError(f"invalid @agw2 provenance code: {code!r}")


def _render_agw2_raw(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    hyperedges: Sequence[Mapping[str, Any]],
    *,
    mode: Agw2Mode,
    dropped_nodes: int = 0,
    dropped_edges: int = 0,
    dropped_hyperedges: int = 0,
) -> str:
    file_counts: dict[str, int] = defaultdict(int)
    for node in nodes:
        sf = str(node.get("source_file") or "")
        if sf:
            file_counts[sf] += 1
    file_table = sorted(p for p, c in file_counts.items() if c >= 2)
    file_idx = {p: i for i, p in enumerate(file_table)}

    rel_counts: dict[str, int] = defaultdict(int)
    for edge in edges:
        rel_counts[str(edge["relation"])] += 1
    for he in hyperedges:
        rel_counts[str(he["relation"])] += 1
    rel_table = sorted(r for r, c in rel_counts.items() if c >= 2)
    rel_idx = {r: i for i, r in enumerate(rel_table)}

    m_code = "c" if mode == "compact" else "f"
    hdr = f"{AGW2_MAGIC}|m={m_code}|{len(nodes)}|{len(edges)}|{len(hyperedges)}"
    if dropped_nodes or dropped_edges or dropped_hyperedges:
        hdr += f"|clip:{dropped_nodes},{dropped_edges},{dropped_hyperedges}"
    lines = [hdr]
    if file_table:
        lines.append("@F")
        lines.extend(escape_agw2(p) for p in file_table)
    if rel_table:
        lines.append("@R")
        lines.extend(escape_agw2(r) for r in rel_table)
    if nodes:
        lines.append("@N")
        for node in nodes:
            sf = str(node.get("source_file") or "")
            if not sf:
                src_ref = ""
            elif sf in file_idx:
                src_ref = f"@{encode_base36(file_idx[sf])}"
            else:
                src_ref = f"={escape_agw2(sf)}"
            comm = "" if node.get("community") is None else str(node["community"])
            loc = escape_agw2(str(node.get("loc") or ""))
            lbl = escape_agw2(str(node.get("label") or ""))
            knd = escape_agw2(str(node.get("kind") or "concept"))
            if mode == "compact":
                lines.append(f"{lbl}\t{knd}\t{src_ref}\t{loc}\t{comm}")
            else:
                nid = escape_agw2(str(node.get("id") or ""))
                lines.append(f"{nid}\t{lbl}\t{knd}\t{src_ref}\t{loc}\t{comm}")
    if edges:
        lines.append("@E")
        for edge in edges:
            rel = str(edge["relation"])
            r_ref = f"@{encode_base36(rel_idx[rel])}" if rel in rel_idx else f"={escape_agw2(rel)}"
            src_b36 = encode_base36(int(edge["src_idx"]))
            tgt_b36 = encode_base36(int(edge["tgt_idx"]))
            p_code = _prov_to_code(str(edge.get("provenance", "EXTRACTED")))
            loc = escape_agw2(str(edge.get("loc") or ""))
            if mode == "compact":
                lines.append(f"{src_b36}\t{r_ref}\t{tgt_b36}\t{p_code}\t{loc}")
            else:
                conf = _format_compact_float(float(edge.get("confidence", 1.0)))
                wt = _format_compact_float(float(edge.get("weight", 1.0)))
                lines.append(f"{src_b36}\t{r_ref}\t{tgt_b36}\t{p_code}\t{conf}\t{wt}\t{loc}")
    if hyperedges:
        lines.append("@H")
        for he in hyperedges:
            rel = str(he["relation"])
            r_ref = f"@{encode_base36(rel_idx[rel])}" if rel in rel_idx else f"={escape_agw2(rel)}"
            srcs = ",".join(encode_base36(int(i)) for i in he["sources"])
            tgts = ",".join(encode_base36(int(i)) for i in he["targets"])
            p_code = _prov_to_code(str(he.get("provenance", "EXTRACTED")))
            conf = _format_compact_float(float(he.get("confidence", 1.0)))
            wt = _format_compact_float(float(he.get("weight", 1.0)))
            lines.append(f"{escape_agw2(str(he['id']))}\t{srcs}\t{r_ref}\t{tgts}\t{p_code}\t{conf}\t{wt}")
    return "\n".join(lines)


def encode_agw2(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    hyperedges: Sequence[Mapping[str, Any]] = (),
    *,
    mode: Agw2Mode = "compact",
    max_tokens: int | None = None,
    token_counter: Callable[[str], int] | None = None,
) -> tuple[str, dict[str, int]]:
    """Encode a subgraph into `@agw2` with interleaved node+edge zero-overshoot token clipping."""
    nerve = _load_native_nerve()
    native_encode = getattr(nerve, "aegis_agw2_encode_json", None) if nerve is not None else None
    if callable(native_encode):
        payload = json.dumps(
            {
                "nodes": [
                    {
                        "id": str(n.get("id") or ""),
                        "label": str(n.get("label") or ""),
                        "kind": str(n.get("kind") or "concept"),
                        "source_file": str(n.get("source_file") or ""),
                        "loc": str(n.get("loc") or ""),
                        "community": int(n["community"]) if n.get("community") is not None else None,
                        "priority": float(n.get("priority", 0.0)),
                    }
                    for n in nodes
                ],
                "edges": [
                    {
                        "src_idx": int(e["src_idx"]),
                        "tgt_idx": int(e["tgt_idx"]),
                        "relation": str(e["relation"]),
                        "provenance": str(e.get("provenance", "EXTRACTED")),
                        "confidence": float(e.get("confidence", 1.0)),
                        "weight": float(e.get("weight", 1.0)),
                        "loc": str(e.get("loc") or ""),
                    }
                    for e in edges
                ],
                "hyperedges": [
                    {
                        "id": str(h["id"]),
                        "sources": [int(i) for i in h["sources"]],
                        "relation": str(h["relation"]),
                        "targets": [int(i) for i in h["targets"]],
                        "provenance": str(h.get("provenance", "EXTRACTED")),
                        "confidence": float(h.get("confidence", 1.0)),
                        "weight": float(h.get("weight", 1.0)),
                    }
                    for h in hyperedges
                ],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        raw_res = native_encode(
            payload,
            "f" if mode == "full" else "c",
            int(max_tokens) if max_tokens is not None else None,
            token_counter,
        )
        if isinstance(raw_res, (str, bytes, bytearray)):
            parsed_res = cast(dict[str, Any], json.loads(raw_res))
            clip_raw = cast(Mapping[str, Any], parsed_res.get("clipped", {}))
            return (
                str(parsed_res["wire"]),
                {
                    "dropped_nodes": int(clip_raw.get("dropped_nodes", 0)),
                    "dropped_edges": int(clip_raw.get("dropped_edges", 0)),
                    "dropped_hyperedges": int(clip_raw.get("dropped_hyperedges", 0)),
                },
            )

    raw_counter: Callable[[str], Any] = token_counter or utf8_byte_ceiling_tokens

    def counter(text: str) -> int:
        val = raw_counter(text)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise TypeError(f"token_counter must return a non-negative int, got {type(val).__name__}: {val!r}")
        return val

    full = _render_agw2_raw(nodes, edges, hyperedges, mode=mode)
    if max_tokens is None or counter(full) <= max_tokens:
        return full, {"dropped_nodes": 0, "dropped_edges": 0, "dropped_hyperedges": 0}

    def _edge_priority(e: Mapping[str, Any]) -> float:
        return float(e.get("weight", 1.0)) * float(e.get("confidence", 1.0))

    order = sorted(range(len(nodes)), key=lambda i: (-float(nodes[i].get("priority", 0.0)), i))
    node_rank = {orig_idx: pos for pos, orig_idx in enumerate(order)}

    incident_edges: list[list[int]] = [[] for _ in range(len(nodes))]
    for ei, edge in enumerate(edges):
        s_i = int(edge["src_idx"])
        t_i = int(edge["tgt_idx"])
        if 0 <= s_i < len(nodes) and 0 <= t_i < len(nodes):
            incident_edges[s_i].append(ei)
            if t_i != s_i:
                incident_edges[t_i].append(ei)
    for lst in incident_edges:
        lst.sort(key=lambda ei: (-_edge_priority(edges[ei]), ei))

    incident_he: list[list[int]] = [[] for _ in range(len(nodes))]
    for hi, he in enumerate(hyperedges):
        seen_ep: set[int] = set()
        for ep in (*he["sources"], *he["targets"]):
            ep_i = int(ep)
            if 0 <= ep_i < len(nodes) and ep_i not in seen_ep:
                seen_ep.add(ep_i)
                incident_he[ep_i].append(hi)

    kept_nodes: list[Mapping[str, Any]] = []
    kept_edges: list[Mapping[str, Any]] = []
    kept_he: list[Mapping[str, Any]] = []
    orig_to_new: dict[int, int] = {}
    used_edges: set[int] = set()
    used_he: set[int] = set()

    best_clip = {
        "dropped_nodes": len(nodes),
        "dropped_edges": len(edges),
        "dropped_hyperedges": len(hyperedges),
    }
    best_wire = _render_agw2_raw((), (), (), mode=mode, **best_clip)
    best_tokens = counter(best_wire)
    if best_tokens > max_tokens:
        minimal = f"{AGW2_MAGIC}|m={'c' if mode == 'compact' else 'f'}|0|0|0"
        min_toks = counter(minimal)
        if min_toks <= max_tokens:
            return minimal, best_clip
        return "", best_clip

    def _collect_newly_closed(
        cand_map: dict[int, int],
        touched_orig: Sequence[int],
    ) -> tuple[list[int], list[int]]:
        e_ids: list[int] = []
        seen_e: set[int] = set()
        for orig in touched_orig:
            for ei in incident_edges[orig]:
                if ei in used_edges or ei in seen_e:
                    continue
                edge = edges[ei]
                if int(edge["src_idx"]) in cand_map and int(edge["tgt_idx"]) in cand_map:
                    seen_e.add(ei)
                    e_ids.append(ei)
        e_ids.sort(key=lambda ei: (-_edge_priority(edges[ei]), ei))

        h_ids: list[int] = []
        seen_h: set[int] = set()
        for orig in touched_orig:
            for hi in incident_he[orig]:
                if hi in used_he or hi in seen_h:
                    continue
                he = hyperedges[hi]
                if all(int(i) in cand_map for i in he["sources"]) and all(int(i) in cand_map for i in he["targets"]):
                    seen_h.add(hi)
                    h_ids.append(hi)
        h_ids.sort()
        return e_ids, h_ids

    def _remap_edge(ei: int, cmap: dict[int, int]) -> dict[str, Any]:
        edge = edges[ei]
        return {**edge, "src_idx": cmap[int(edge["src_idx"])], "tgt_idx": cmap[int(edge["tgt_idx"])]}

    def _remap_he(hi: int, cmap: dict[int, int]) -> dict[str, Any]:
        he = hyperedges[hi]
        return {
            **he,
            "sources": [cmap[int(i)] for i in he["sources"]],
            "targets": [cmap[int(i)] for i in he["targets"]],
        }

    def _try_render(
        c_nodes: list[Mapping[str, Any]],
        c_edges: list[Mapping[str, Any]],
        c_he: list[Mapping[str, Any]],
    ) -> tuple[str, dict[str, int], int] | None:
        clip = {
            "dropped_nodes": len(nodes) - len(c_nodes),
            "dropped_edges": len(edges) - len(c_edges),
            "dropped_hyperedges": len(hyperedges) - len(c_he),
        }
        wire = _render_agw2_raw(c_nodes, c_edges, c_he, mode=mode, **clip)
        toks = counter(wire)
        if toks <= max_tokens:
            return wire, clip, toks
        return None

    consecutive_rejects = 0
    for orig_idx in order:
        if orig_idx in orig_to_new:
            continue
        if best_tokens + 4 >= max_tokens or consecutive_rejects >= 8:
            break

        cand_nodes = [*kept_nodes, nodes[orig_idx]]
        cand_map = {**orig_to_new, orig_idx: len(kept_nodes)}
        new_e_ids, new_h_ids = _collect_newly_closed(cand_map, (orig_idx,))
        cand_edges = [*kept_edges, *(_remap_edge(ei, cand_map) for ei in new_e_ids)]
        cand_he = [*kept_he, *(_remap_he(hi, cand_map) for hi in new_h_ids)]

        res = _try_render(cand_nodes, cand_edges, cand_he)
        if res is not None:
            best_wire, best_clip, best_tokens = res
            kept_nodes = cand_nodes
            kept_edges = cand_edges
            kept_he = cand_he
            orig_to_new = cand_map
            used_edges.update(new_e_ids)
            used_he.update(new_h_ids)
            consecutive_rejects = 0
        else:
            node_only = _try_render(cand_nodes, kept_edges, kept_he)
            if node_only is None:
                consecutive_rejects += 1
                continue
            best_wire, best_clip, best_tokens = node_only
            kept_nodes = cand_nodes
            orig_to_new = cand_map
            consecutive_rejects = 0
            # Fit newly closed edges one-by-one by priority so edges are never starved
            for ei in new_e_ids:
                if best_tokens + 4 >= max_tokens:
                    break
                trial_edges = [*kept_edges, _remap_edge(ei, orig_to_new)]
                er = _try_render(kept_nodes, trial_edges, kept_he)
                if er is not None:
                    best_wire, best_clip, best_tokens = er
                    kept_edges = trial_edges
                    used_edges.add(ei)
            for hi in new_h_ids:
                if best_tokens + 4 >= max_tokens:
                    break
                trial_he = [*kept_he, _remap_he(hi, orig_to_new)]
                hr = _try_render(kept_nodes, kept_edges, trial_he)
                if hr is not None:
                    best_wire, best_clip, best_tokens = hr
                    kept_he = trial_he
                    used_he.add(hi)

        # Interleave: pull top-1 unvisited neighbor + its connecting edge together
        if best_tokens + 4 >= max_tokens:
            break
        best_nbr: tuple[int, int] | None = None
        for ei in incident_edges[orig_idx]:
            if ei in used_edges:
                continue
            edge = edges[ei]
            s_i, t_i = int(edge["src_idx"]), int(edge["tgt_idx"])
            nbr = t_i if s_i == orig_idx else s_i
            if (
                nbr != orig_idx
                and nbr not in orig_to_new
                and (best_nbr is None or node_rank.get(nbr, len(nodes)) < node_rank.get(best_nbr[0], len(nodes)))
            ):
                best_nbr = (nbr, ei)
        if best_nbr is not None:
            nbr_idx, _bridge_ei = best_nbr
            nbr_nodes = [*kept_nodes, nodes[nbr_idx]]
            nbr_map = {**orig_to_new, nbr_idx: len(kept_nodes)}
            nbr_e_ids, nbr_h_ids = _collect_newly_closed(nbr_map, (nbr_idx,))
            nbr_edges = [*kept_edges, *(_remap_edge(ei, nbr_map) for ei in nbr_e_ids)]
            nbr_he = [*kept_he, *(_remap_he(hi, nbr_map) for hi in nbr_h_ids)]
            nr = _try_render(nbr_nodes, nbr_edges, nbr_he)
            if nr is not None:
                best_wire, best_clip, best_tokens = nr
                kept_nodes = nbr_nodes
                kept_edges = nbr_edges
                kept_he = nbr_he
                orig_to_new = nbr_map
                used_edges.update(nbr_e_ids)
                used_he.update(nbr_h_ids)

    return best_wire, best_clip


def decode_agw2(wire: str) -> dict[str, Any]:
    """Decode `@agw2` wire text back into structured nodes/edges/hyperedges/clip metadata."""
    if not wire:
        raise ValueError("empty @agw2 wire payload")
    raw_trimmed = wire[:-1] if wire.endswith("\n") else wire
    lines = raw_trimmed.split("\n")
    if not lines or not lines[0]:
        raise ValueError("empty @agw2 wire payload")
    parts = lines[0].split("|")
    if len(parts) < 5 or parts[0] != AGW2_MAGIC or not parts[1].startswith("m="):
        raise ValueError("invalid @agw2 header")
    mode_code = parts[1][2:]
    if mode_code not in {"c", "f"}:
        raise ValueError(f"invalid @agw2 mode: {mode_code!r}")
    mode: Agw2Mode = "compact" if mode_code == "c" else "full"
    expected_n, expected_e, expected_h = int(parts[2]), int(parts[3]), int(parts[4])
    clip = {"dropped_nodes": 0, "dropped_edges": 0, "dropped_hyperedges": 0}
    if len(parts) >= 6 and parts[5].startswith("clip:"):
        c_parts = parts[5][5:].split(",")
        if len(c_parts) != 3:
            raise ValueError("invalid @agw2 clip metadata")
        clip = {
            "dropped_nodes": int(c_parts[0]),
            "dropped_edges": int(c_parts[1]),
            "dropped_hyperedges": int(c_parts[2]),
        }

    section: str | None = None
    files: list[str] = []
    rels: list[str] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    hyperedges: list[dict[str, Any]] = []

    def _resolve_ref(token: str, table: list[str], kind_name: str) -> str:
        if not token:
            return ""
        if token.startswith("@"):
            idx = decode_base36(token[1:])
            if idx >= len(table):
                raise ValueError(f"@agw2 {kind_name} reference out of bounds: {token}")
            return table[idx]
        if token.startswith("="):
            return unescape_agw2(token[1:])
        raise ValueError(f"@agw2 {kind_name} reference missing @ or = prefix: {token!r}")

    for line in lines[1:]:
        if line in {"@F", "@R", "@N", "@E", "@H"}:
            section = line
            continue
        if section == "@F":
            files.append(unescape_agw2(line))
        elif section == "@R":
            rels.append(unescape_agw2(line))
        elif section == "@N":
            cols = line.split("\t")
            if mode == "compact":
                if len(cols) != 5:
                    raise ValueError("compact @N row requires 5 columns")
                nodes.append(
                    {
                        "id": encode_base36(len(nodes)),
                        "label": unescape_agw2(cols[0]),
                        "kind": unescape_agw2(cols[1]),
                        "source_file": _resolve_ref(cols[2], files, "file"),
                        "loc": unescape_agw2(cols[3]),
                        "community": int(cols[4]) if cols[4] else None,
                    }
                )
            else:
                if len(cols) != 6:
                    raise ValueError("full @N row requires 6 columns")
                nodes.append(
                    {
                        "id": unescape_agw2(cols[0]),
                        "label": unescape_agw2(cols[1]),
                        "kind": unescape_agw2(cols[2]),
                        "source_file": _resolve_ref(cols[3], files, "file"),
                        "loc": unescape_agw2(cols[4]),
                        "community": int(cols[5]) if cols[5] else None,
                    }
                )
        elif section == "@E":
            cols = line.split("\t")
            if mode == "compact":
                if len(cols) != 5:
                    raise ValueError("compact @E row requires 5 columns")
                src_i, tgt_i = decode_base36(cols[0]), decode_base36(cols[2])
                if src_i >= len(nodes) or tgt_i >= len(nodes):
                    raise ValueError("@E endpoint out of range")
                edges.append(
                    {
                        "src_idx": src_i,
                        "relation": _resolve_ref(cols[1], rels, "relation"),
                        "tgt_idx": tgt_i,
                        "provenance": _code_to_prov(cols[3]),
                        "confidence": 1.0,
                        "weight": 1.0,
                        "loc": unescape_agw2(cols[4]),
                    }
                )
            else:
                if len(cols) != 7:
                    raise ValueError("full @E row requires 7 columns")
                src_i, tgt_i = decode_base36(cols[0]), decode_base36(cols[2])
                if src_i >= len(nodes) or tgt_i >= len(nodes):
                    raise ValueError("@E endpoint out of range")
                edges.append(
                    {
                        "src_idx": src_i,
                        "relation": _resolve_ref(cols[1], rels, "relation"),
                        "tgt_idx": tgt_i,
                        "provenance": _code_to_prov(cols[3]),
                        "confidence": float(cols[4]),
                        "weight": float(cols[5]),
                        "loc": unescape_agw2(cols[6]),
                    }
                )
        elif section == "@H":
            cols = line.split("\t")
            if len(cols) != 7:
                raise ValueError("@H row requires 7 columns")
            srcs = [decode_base36(t) for t in cols[1].split(",") if t]
            tgts = [decode_base36(t) for t in cols[3].split(",") if t]
            if any(i >= len(nodes) for i in (*srcs, *tgts)):
                raise ValueError("@H endpoint out of range")
            hyperedges.append(
                {
                    "id": unescape_agw2(cols[0]),
                    "sources": srcs,
                    "relation": _resolve_ref(cols[2], rels, "relation"),
                    "targets": tgts,
                    "provenance": _code_to_prov(cols[4]),
                    "confidence": float(cols[5]),
                    "weight": float(cols[6]),
                }
            )
        else:
            raise ValueError(f"unexpected @agw2 line outside section: {line!r}")

    if len(nodes) != expected_n or len(edges) != expected_e or len(hyperedges) != expected_h:
        raise ValueError("@agw2 header counts do not match decoded records")
    return {"mode": mode, "nodes": nodes, "edges": edges, "hyperedges": hyperedges, "clipped": clip}


def _load_native_nerve() -> object | None:
    top = sys.modules.get("aegis_nerve")
    if top is not None:
        return cast(object, top)
    pkg = sys.modules.get("aegis_cognition.aegis_nerve")
    if pkg is not None:
        return cast(object, pkg)
    try:
        from . import aegis_nerve  # type: ignore[attr-defined]

        return cast(object, aegis_nerve)
    except ImportError:
        try:
            import aegis_nerve  # type: ignore[import-not-found]

            return cast(object, aegis_nerve)
        except ImportError:
            return None


@dataclass
class HypergraphEngine:
    """Authoritative Python facade over the Rust MemoryHypergraph with pure-Python fallback."""

    nodes: dict[int, HypergraphNodeSpec] = field(
        default_factory=cast(Callable[[], dict[int, HypergraphNodeSpec]], dict)
    )
    hyperedges: dict[int, HypergraphEdgeSpec] = field(
        default_factory=cast(Callable[[], dict[int, HypergraphEdgeSpec]], dict)
    )
    reflections: dict[int, tuple[int, int, int, int | None]] = field(
        default_factory=cast(Callable[[], dict[int, tuple[int, int, int, int | None]]], dict)
    )
    _mutation_version: int = field(default=0, init=False, repr=False, compare=False)
    _native_session_id: str | None = field(default=None, init=False, repr=False, compare=False)
    _native_synced_state: tuple[int, int, int, int] | None = field(default=None, init=False, repr=False, compare=False)
    source_revision: str | None = field(default=None, init=False, repr=False, compare=False)
    source_snapshot: Any = field(default=None, init=False, repr=False, compare=False)
    dead_ends: dict[tuple[str, int], int] = field(default_factory=cast(Callable[[], dict[tuple[str, int], int]], dict))
    _native_handle_id: int | None = field(default=None, repr=False, compare=False)

    def _bump_version(self) -> None:
        self._mutation_version += 1

    def invalidate_file(
        self,
        relative_path: str,
        *,
        observed_at_ms: int = 1_700_000_000_000,
        remove_symbols: bool = True,
    ) -> int:
        """Invalidate or purge all nodes and edges associated with a stale/deleted/unreadable file."""
        norm_target = normalize_repo_relative_path(relative_path)
        if not norm_target:
            return 0
        affected_ids = {
            nid
            for nid, node in self.nodes.items()
            if node.source_file and normalize_repo_relative_path(node.source_file) == norm_target
        }
        if not affected_ids:
            return 0
        if remove_symbols:
            for nid in affected_ids:
                self.nodes.pop(nid, None)
                self.reflections.pop(nid, None)
            stale_edge_ids = [
                eid
                for eid, edge in self.hyperedges.items()
                if any(s in affected_ids for s in edge.sources) or any(t in affected_ids for t in edge.targets)
            ]
            for eid in stale_edge_ids:
                self.hyperedges.pop(eid, None)
        else:
            for nid in affected_ids:
                node = self.nodes[nid]
                node.code_fingerprint = ((node.code_fingerprint or 0) ^ 0xDEAD_BEEF) & 0xFFFF_FFFF_FFFF_FFFF
            for edge in self.hyperedges.values():
                if edge.invalidated_at_ms is None and (
                    any(s in affected_ids for s in edge.sources) or any(t in affected_ids for t in edge.targets)
                ):
                    edge.invalidated_at_ms = max(edge.valid_from_ms, int(observed_at_ms))
        self._bump_version()
        return len(affected_ids)

    @property
    def has_native_handle(self) -> bool:
        return self._native_handle_id is not None

    def upsert_node(self, spec: HypergraphNodeSpec) -> None:
        if spec.node_id <= 0 or not spec.label.strip():
            raise ValueError("node_id must be positive and label non-empty")
        existing = self.nodes.get(spec.node_id)
        if existing is not None:
            existing.lifecycle_rank = max(existing.lifecycle_rank, spec.lifecycle_rank)
            if spec.ast_fingerprint:
                existing.ast_fingerprint = spec.ast_fingerprint
            if spec.summary:
                existing.summary = spec.summary
            if spec.source_file:
                existing.source_file = normalize_repo_relative_path(spec.source_file)
            if spec.code_fingerprint is not None:
                existing.code_fingerprint = spec.code_fingerprint
            if spec.community_id is not None:
                existing.community_id = spec.community_id
            existing.label = spec.label
        else:
            if spec.source_file:
                spec.source_file = normalize_repo_relative_path(spec.source_file)
            self.nodes[spec.node_id] = spec
        self._bump_version()

    def upsert_edge(self, spec: HypergraphEdgeSpec) -> None:
        if spec.hyperedge_id <= 0 or not spec.relation.strip() or not spec.sources or not spec.targets:
            raise ValueError("invalid hyperedge spec")
        if len(spec.sources) == 1 and len(spec.targets) == 1 and spec.sources[0] == spec.targets[0]:
            raise ValueError("self-loop binary hyperedge is forbidden")
        for endpoint in (*spec.sources, *spec.targets):
            if endpoint not in self.nodes:
                raise ValueError(f"hyperedge endpoint {endpoint} missing from hypergraph")
        self.hyperedges[spec.hyperedge_id] = spec
        self._bump_version()

    def invalidate_edge(self, hyperedge_id: int, invalidated_at_ms: int) -> bool:
        edge = self.hyperedges.get(hyperedge_id)
        if edge is None:
            return False
        if invalidated_at_ms < edge.valid_from_ms:
            raise ValueError("invalidation timestamp precedes valid_from_ms")
        edge.invalidated_at_ms = invalidated_at_ms
        self._bump_version()
        return True

    def record_reflect(
        self,
        node_id: int,
        *,
        supporting: bool,
        observed_at_ms: int,
        code_fingerprint: int | None = None,
    ) -> ReflectEvaluation:
        if node_id not in self.nodes:
            raise KeyError(f"node {node_id} not found")
        sup, con, last_ms, fp = self.reflections.get(
            node_id, (0, 0, observed_at_ms, self.nodes[node_id].code_fingerprint)
        )
        if supporting:
            sup += 1
        else:
            con += 1
        last_ms = max(last_ms, observed_at_ms)
        if code_fingerprint is not None:
            fp = code_fingerprint
        self.reflections[node_id] = (sup, con, last_ms, fp)
        self._bump_version()
        return self.evaluate_reflect(node_id, now_ms=observed_at_ms)

    def _reflect_payload(self) -> dict[str, dict[str, int | None]]:
        return {
            str(nid): {
                "supporting_outcomes": int(sup),
                "contradicting_outcomes": int(con),
                "last_reflected_at_ms": max(1, int(last_ms)),
                "recorded_code_fingerprint": (int(fp) & 0xFFFF_FFFF_FFFF_FFFF if fp is not None else None),
            }
            for nid, (sup, con, last_ms, fp) in self.reflections.items()
        }

    def close_native_session(self) -> None:
        sid = self._native_session_id
        self._native_session_id = None
        self._native_synced_state = None
        if not sid:
            return
        try:
            try:
                import aegis_nerve  # type: ignore[import-not-found]
            except ImportError:
                from . import aegis_nerve  # type: ignore[attr-defined]
            fn = getattr(cast(object, aegis_nerve), "aegis_hypergraph_analyze_json", None)
            if callable(fn):
                fn(json.dumps({"op": "session_drop", "session_id": sid}, separators=(",", ":")))
        except Exception:
            pass

    def _analyze_via_native_json(
        self,
        fn: Callable[[str], Any],
        analysis_opts: dict[str, Any],
    ) -> dict[str, Any] | None:
        state_key = (len(self.nodes), len(self.hyperedges), len(self.reflections), self._mutation_version)
        if self._native_synced_state == state_key and self._native_session_id is not None:
            req = {"op": "session_analyze", "session_id": self._native_session_id, **analysis_opts}
            raw_res = fn(json.dumps(req, ensure_ascii=False, separators=(",", ":")))
            if isinstance(raw_res, (str, bytes, bytearray)):
                res = cast(dict[str, Any], json.loads(raw_res))
                if "session_v2" in res.get("native_capabilities", ()):
                    res["authority"] = "rust_native"
                    return res

        reflect_map = self._reflect_payload()
        use_chunked = (
            len(self.nodes) > _NATIVE_SINGLE_SHOT_NODE_LIMIT
            or len(self.hyperedges) > _NATIVE_SINGLE_SHOT_NODE_LIMIT * 4
        )
        if not use_chunked:
            single_payload: dict[str, Any] = {
                "nodes": [n.to_rust_dict() for n in self.nodes.values()],
                "hyperedges": [e.to_rust_dict() for e in self.hyperedges.values()],
                **({"reflect_records": reflect_map} if reflect_map else {}),
                **analysis_opts,
            }
            encoded = json.dumps(single_payload, ensure_ascii=False, separators=(",", ":"))
            if len(encoded.encode("utf-8")) <= _NATIVE_SAFE_FRAME_BYTES:
                raw_res = fn(encoded)
                if isinstance(raw_res, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw_res))
                    caps = res.get("native_capabilities", ())
                    if self.reflections and "reflect_records" not in caps:
                        return None
                    res["authority"] = "rust_native"
                    return res
                return None

        if self._native_session_id is not None:
            self.close_native_session()
        sid = f"py-hg-{id(self):x}-{self._mutation_version}"
        begin_raw = fn(
            json.dumps(
                {
                    "op": "session_begin",
                    "session_id": sid,
                    "graph_revision": f"v{self._mutation_version}-{len(self.nodes)}-{len(self.hyperedges)}",
                },
                separators=(",", ":"),
            )
        )
        if not isinstance(begin_raw, (str, bytes, bytearray)):
            return None
        begin_res = cast(dict[str, Any], json.loads(begin_raw))
        if "session_v2" not in begin_res.get("native_capabilities", ()):
            if not self.reflections and not use_chunked:
                return None
            return None
        if self.reflections and "reflect_records" not in begin_res.get("native_capabilities", ()):
            return None

        def _send_bounded_chunks(kind_key: str, items: list[Any], initial_batch: int) -> None:
            idx = 0
            total = len(items)
            while idx < total:
                batch_sz = min(initial_batch, total - idx)
                while True:
                    chunk = items[idx : idx + batch_sz]
                    frame = json.dumps(
                        {"op": "session_append", "session_id": sid, kind_key: chunk},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    if len(frame.encode("utf-8")) <= _NATIVE_SAFE_FRAME_BYTES or batch_sz <= 1:
                        fn(frame)
                        idx += len(chunk)
                        break
                    batch_sz = max(1, batch_sz // 2)

        try:
            node_dicts = [n.to_rust_dict() for n in self.nodes.values()]
            edge_dicts = [e.to_rust_dict() for e in self.hyperedges.values()]
            _send_bounded_chunks("nodes", node_dicts, _NATIVE_NODE_CHUNK_SIZE)
            _send_bounded_chunks("hyperedges", edge_dicts, _NATIVE_EDGE_CHUNK_SIZE)
            if reflect_map:
                reflect_items = list(reflect_map.items())
                r_idx = 0
                while r_idx < len(reflect_items):
                    chunk_dict = dict(reflect_items[r_idx : r_idx + _NATIVE_REFLECT_CHUNK_SIZE])
                    frame = json.dumps(
                        {"op": "session_append", "session_id": sid, "reflect_records": chunk_dict},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    fn(frame)
                    r_idx += _NATIVE_REFLECT_CHUNK_SIZE
            fn(
                json.dumps(
                    {
                        "op": "session_finalize",
                        "session_id": sid,
                        "graph_revision": f"v{self._mutation_version}",
                    },
                    separators=(",", ":"),
                )
            )
            self._native_session_id = sid
            self._native_synced_state = state_key
            raw_res = fn(
                json.dumps(
                    {"op": "session_analyze", "session_id": sid, **analysis_opts},
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            )
            if isinstance(raw_res, (str, bytes, bytearray)):
                res = cast(dict[str, Any], json.loads(raw_res))
                res["authority"] = "rust_native"
                return res
        except Exception:
            self.close_native_session()
            return None
        return None

    def record_dead_end(self, query: str, node_id: int, *, observed_at_ms: int | None = None) -> None:
        if node_id not in self.nodes:
            raise KeyError(f"node {node_id} not found")
        q_norm = normalize_entity_label(query)
        if not q_norm:
            raise ValueError("query must be non-empty")
        ts = observed_at_ms if observed_at_ms is not None else int(time.time() * 1000)
        self.dead_ends[(q_norm, node_id)] = max(1, int(ts))

    def is_dead_end_for_query(self, query: str, node_id: int, *, now_ms: int | None = None) -> bool:
        q_norm = normalize_entity_label(query)
        recorded = self.dead_ends.get((q_norm, node_id))
        if recorded is None:
            return False
        now_val = now_ms if now_ms is not None else int(time.time() * 1000)
        elapsed_days = max(0.0, (now_val - recorded) / 86_400_000.0)
        return elapsed_days <= HALF_LIFE_DEFAULT_DAYS * 2.0

    def shortest_path(
        self,
        source_id: int,
        target_id: int,
        *,
        max_hops: int = 6,
        at_timestamp_ms: int | None = None,
    ) -> tuple[list[int], list[int]] | None:
        if source_id not in self.nodes or target_id not in self.nodes:
            return None
        if source_id == target_id:
            return ([source_id], [])
        hop_cap = max(1, min(12, int(max_hops)))
        adj: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for e in self.hyperedges.values():
            active = (
                e.invalidated_at_ms is None
                if at_timestamp_ms is None
                else (
                    e.valid_from_ms <= at_timestamp_ms
                    and (e.invalidated_at_ms is None or at_timestamp_ms < e.invalidated_at_ms)
                )
            )
            if not active:
                continue
            for s in e.sources:
                for t in e.targets:
                    if s != t:
                        adj[s].append((t, e.hyperedge_id))
                        adj[t].append((s, e.hyperedge_id))
        for lst in adj.values():
            lst.sort()
        queue: deque[tuple[int, int]] = deque([(source_id, 0)])
        parent: dict[int, tuple[int, int]] = {}
        visited: set[int] = {source_id}
        found = False
        while queue:
            curr, depth = queue.popleft()
            if depth >= hop_cap:
                continue
            for nxt, eid in adj.get(curr, ()):
                if nxt in visited:
                    continue
                visited.add(nxt)
                parent[nxt] = (curr, eid)
                if nxt == target_id:
                    found = True
                    break
                queue.append((nxt, depth + 1))
            if found:
                break
        if not found:
            return None
        path_nodes: list[int] = []
        path_edges: list[int] = []
        cur = target_id
        while cur != source_id:
            path_nodes.append(cur)
            prev, eid = parent[cur]
            path_edges.append(eid)
            cur = prev
        path_nodes.append(source_id)
        path_nodes.reverse()
        path_edges.reverse()
        return (path_nodes, path_edges)

    def open_native_handle(
        self,
        *,
        db_path: Path | str | None = None,
        csr_path: Path | str | None = None,
    ) -> int | None:
        """Open a stateful Rust hypergraph handle avoiding stateless 16 MiB JSON re-serialization."""
        nerve = _load_native_nerve()
        fn = getattr(nerve, "aegis_hypergraph_open", None) if nerve is not None else None
        if not callable(fn):
            return None
        resolved_db = str(Path(db_path).resolve()) if db_path is not None else None
        if csr_path is not None:
            resolved_csr: str | None = str(Path(csr_path).resolve())
        elif resolved_db is not None:
            resolved_csr = f"{resolved_db}.aegcsr2"
        else:
            resolved_csr = None
        raw = fn(resolved_db, resolved_csr)
        if type(raw) is int and raw > 0:
            self._native_handle_id = raw
            try:
                if self.nodes or self.hyperedges:
                    self.upsert_delta_native(
                        nodes=list(self.nodes.values()),
                        edges=list(self.hyperedges.values()),
                    )
            except BaseException:
                with suppress(Exception):
                    self.close_native_handle()
                raise
            return raw
        return None

    def __enter__(self) -> HypergraphEngine:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        with suppress(Exception):
            self.close_native_handle()
        with suppress(Exception):
            self.close_native_session()

    def __del__(self) -> None:
        with suppress(Exception):
            self.close_native_handle()
        with suppress(Exception):
            self.close_native_session()

    def close_native_handle(self) -> bool:
        if self._native_handle_id is None:
            return False
        hid = self._native_handle_id
        self._native_handle_id = None
        nerve = _load_native_nerve()
        fn = getattr(nerve, "aegis_hypergraph_close", None) if nerve is not None else None
        if not callable(fn):
            return False
        return bool(fn(hid))

    def _encode_native_delta_batches(
        self,
        *,
        node_dicts: list[dict[str, Any]],
        edge_dicts: list[dict[str, Any]],
        rm_n: list[int],
        rm_e: list[int],
        deduplicate: bool,
        recluster: bool,
    ) -> list[str]:
        def _dump(
            n_slice: list[dict[str, Any]],
            e_slice: list[dict[str, Any]],
            rn_slice: list[int],
            re_slice: list[int],
            *,
            run_dedup: bool,
            run_recluster: bool,
        ) -> str:
            return json.dumps(
                {
                    "nodes": n_slice,
                    "hyperedges": e_slice,
                    "remove_node_ids": rn_slice,
                    "remove_edge_ids": re_slice,
                    "deduplicate": run_dedup,
                    "recluster": run_recluster,
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )

        raw_batches: list[tuple[list[dict[str, Any]], list[dict[str, Any]], list[int], list[int]]] = [
            ([], [], rm_n[idx : idx + MAX_HYPERGRAPH_DELTA_REMOVALS], rm_e[idx : idx + MAX_HYPERGRAPH_DELTA_REMOVALS])
            for idx in range(0, max(len(rm_n), len(rm_e)), MAX_HYPERGRAPH_DELTA_REMOVALS)
        ]
        raw_batches.extend(
            (node_dicts[idx : idx + MAX_HYPERGRAPH_DELTA_NODES], [], [], [])
            for idx in range(0, len(node_dicts), MAX_HYPERGRAPH_DELTA_NODES)
        )
        raw_batches.extend(
            ([], edge_dicts[idx : idx + MAX_HYPERGRAPH_DELTA_EDGES], [], [])
            for idx in range(0, len(edge_dicts), MAX_HYPERGRAPH_DELTA_EDGES)
        )
        if not raw_batches:
            raw_batches.append(([], [], [], []))

        sized_batches: list[tuple[list[dict[str, Any]], list[dict[str, Any]], list[int], list[int]]] = []
        stack = list(reversed(raw_batches))
        while stack:
            n_slice, e_slice, rn_slice, re_slice = stack.pop()
            encoded = _dump(n_slice, e_slice, rn_slice, re_slice, run_dedup=False, run_recluster=False)
            if len(encoded.encode("utf-8")) <= MAX_HYPERGRAPH_DELTA_JSON_BYTES:
                sized_batches.append((n_slice, e_slice, rn_slice, re_slice))
                continue
            total_items = len(n_slice) + len(e_slice) + len(rn_slice) + len(re_slice)
            if total_items <= 1:
                raise ValueError("single hypergraph delta record exceeds 8 MiB native JSON limit")
            if len(n_slice) > 1:
                mid = len(n_slice) // 2
                stack.append((n_slice[mid:], e_slice, [], []))
                stack.append((n_slice[:mid], [], rn_slice, re_slice))
            elif len(e_slice) > 1:
                mid = len(e_slice) // 2
                stack.append(([], e_slice[mid:], [], []))
                stack.append((n_slice, e_slice[:mid], rn_slice, re_slice))
            elif len(rn_slice) > 1:
                mid = len(rn_slice) // 2
                stack.append(([], [], rn_slice[mid:], re_slice))
                stack.append(([], [], rn_slice[:mid], []))
            else:
                mid = len(re_slice) // 2
                stack.append(([], [], [], re_slice[mid:]))
                stack.append(([], [], [], re_slice[:mid]))

        last_idx = len(sized_batches) - 1
        return [
            _dump(
                n_slice,
                e_slice,
                rn_slice,
                re_slice,
                run_dedup=(bool(deduplicate) and idx == last_idx),
                run_recluster=(bool(recluster) and idx == last_idx),
            )
            for idx, (n_slice, e_slice, rn_slice, re_slice) in enumerate(sized_batches)
        ]

    def upsert_delta_native(
        self,
        *,
        nodes: Sequence[HypergraphNodeSpec] = (),
        edges: Sequence[HypergraphEdgeSpec] = (),
        remove_node_ids: Iterable[int] = (),
        remove_edge_ids: Iterable[int] = (),
        deduplicate: bool = False,
        recluster: bool = False,
        db_path: Path | str | None = None,
    ) -> dict[str, Any]:
        for n in nodes:
            self.upsert_node(n)
        for e in edges:
            self.upsert_edge(e)
        rm_n = [int(i) for i in remove_node_ids]
        rm_e = [int(i) for i in remove_edge_ids]
        for nid in rm_n:
            self.nodes.pop(nid, None)
        for eid in rm_e:
            self.hyperedges.pop(eid, None)
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_upsert_delta", None) if nerve is not None else None
            if callable(fn):
                batches = self._encode_native_delta_batches(
                    node_dicts=[n.to_rust_dict() for n in nodes],
                    edge_dicts=[e.to_rust_dict() for e in edges],
                    rm_n=rm_n,
                    rm_e=rm_e,
                    deduplicate=deduplicate,
                    recluster=recluster,
                )
                resolved_db = str(Path(db_path).resolve()) if db_path is not None else None
                last_res: dict[str, Any] | None = None
                for idx, payload in enumerate(batches):
                    raw = fn(
                        self._native_handle_id,
                        payload,
                        resolved_db if idx == len(batches) - 1 else None,
                    )
                    if isinstance(raw, (str, bytes, bytearray)):
                        last_res = cast(dict[str, Any], json.loads(raw))
                if last_res is not None:
                    last_res["authority"] = "rust_stateful"
                    last_res["delta_batches"] = len(batches)
                    return last_res
        return {
            "authority": "python_fallback",
            "node_count": len(self.nodes),
            "hyperedge_count": len(self.hyperedges),
        }

    def sync_workspace_native(
        self,
        workspace_root: Path | str,
        *,
        exclude_globs: Sequence[str] = (),
        max_files: int = 2_000,
        db_path: Path | str | None = None,
        changed_paths: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if isinstance(changed_paths, (str, bytes)):
            raise TypeError("changed_paths must be a sequence of path strings, not str or bytes")
        root = Path(workspace_root).resolve()
        if self._native_handle_id is None:
            self.open_native_handle(db_path=db_path)
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_sync_workspace", None) if nerve is not None else None
            if callable(fn):
                changed_arg = [str(p) for p in changed_paths] if changed_paths is not None else None
                raw = (
                    fn(
                        self._native_handle_id,
                        str(root),
                        list(exclude_globs) if exclude_globs else None,
                        str(Path(db_path).resolve()) if db_path is not None else None,
                        changed_arg,
                    )
                    if changed_arg is not None
                    else fn(
                        self._native_handle_id,
                        str(root),
                        list(exclude_globs) if exclude_globs else None,
                        str(Path(db_path).resolve()) if db_path is not None else None,
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    rep_raw = res.get("report")
                    if isinstance(rep_raw, Mapping):
                        rep = cast(Mapping[str, Any], rep_raw)
                        for key in (
                            "files_scanned",
                            "files_reindexed",
                            "files_cached",
                            "files_unchanged",
                            "files_removed",
                        ):
                            if key in rep:
                                res.setdefault(key, rep[key])
                    return res
        extracted = build_workspace_hypergraph(root, exclude_globs=exclude_globs, max_files=max_files)
        self.nodes = extracted.nodes
        self.hyperedges = extracted.hyperedges
        file_count = sum(1 for n in self.nodes.values() if n.kind == "file")
        return {
            "authority": "python_fallback",
            "files_scanned": file_count,
            "files_reindexed": file_count,
            "files_unchanged": 0,
            "files_removed": 0,
            "node_count": len(self.nodes),
            "hyperedge_count": len(self.hyperedges),
        }

    def record_reflect_native(
        self,
        node_id: int,
        *,
        supporting: bool,
        observed_at_ms: int | None = None,
        code_fingerprint: int | None = None,
        query: str | None = None,
        dead_end: bool = False,
        db_path: Path | str | None = None,
    ) -> dict[str, Any]:
        ts = observed_at_ms if observed_at_ms is not None else int(time.time() * 1000)
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_record_reflect", None) if nerve is not None else None
            if callable(fn):
                raw = fn(
                    self._native_handle_id,
                    int(node_id),
                    bool(supporting),
                    int(ts),
                    int(code_fingerprint) if code_fingerprint is not None else None,
                    query if dead_end else None,
                    str(Path(db_path).resolve()) if db_path is not None else None,
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res["dead_end_recorded"] = bool(dead_end and query)
                    verdict_raw = res.get("verdict")
                    if isinstance(verdict_raw, Mapping):
                        verdict = cast(Mapping[str, Any], verdict_raw)
                        for key in (
                            "disposition",
                            "effective_score",
                            "decayed_boost",
                            "corroboration_count",
                            "contradiction_count",
                        ):
                            if key in verdict:
                                res.setdefault(key, verdict[key])
                    return res
        dead_end_recorded = False
        if dead_end and query:
            self.record_dead_end(query, node_id, observed_at_ms=ts)
            dead_end_recorded = True
        ev = self.record_reflect(
            node_id,
            supporting=supporting,
            observed_at_ms=ts,
            code_fingerprint=code_fingerprint,
        )
        out: dict[str, Any] = {
            "authority": "python_fallback",
            "node_id": node_id,
            "disposition": ev.disposition,
            "effective_score": ev.effective_score,
            "decayed_boost": ev.decayed_boost,
            "corroboration_count": ev.corroboration_count,
            "contradiction_count": ev.contradiction_count,
            "dead_end_recorded": dead_end_recorded,
        }
        if dead_end_recorded and query:
            out["query"] = query
        return out

    def node_native(self, node_id: int) -> dict[str, Any] | None:
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_node_json", None) if nerve is not None else None
            if callable(fn):
                try:
                    raw = fn(self._native_handle_id, int(node_id))
                except KeyError:
                    return None
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    return res
        node = self.nodes.get(int(node_id))
        if node is None:
            return None
        return {
            "authority": "python_fallback",
            "node_id": str(node.node_id),
            "label": node.label,
            "kind": node.kind,
            "source_file": node.source_file,
            "summary": node.summary,
            "community_id": node.community_id,
            "lifecycle_rank": node.lifecycle_rank,
        }

    def neighbors_agw2_native(
        self,
        node_id: int,
        *,
        depth: int = 1,
        mode: Agw2Mode = "compact",
        max_tokens: int | None = None,
        token_counter: Callable[[str], int] | None = None,
    ) -> dict[str, Any]:
        effective_counter = token_counter if token_counter is not None else _default_bpe_token_counter()
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_neighbors_agw2", None) if nerve is not None else None
            supports_counter = callable(getattr(nerve, "aegis_agw2_encode_json", None)) if nerve is not None else False
            if callable(fn) and (effective_counter is None or supports_counter):
                raw = (
                    fn(
                        self._native_handle_id,
                        int(node_id),
                        int(depth),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        effective_counter,
                    )
                    if supports_counter
                    else fn(
                        self._native_handle_id,
                        int(node_id),
                        int(depth),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res.setdefault("format", "agw2")
                    res.setdefault("mode", mode)
                    return res
        if int(node_id) not in self.nodes:
            raise KeyError(f"unknown graph node_id: {node_id}")
        nodes, edges, he = self._build_agw2_subgraph({int(node_id): 1.0}, depth=depth, at_timestamp_ms=None)
        wire, clipped = encode_agw2(
            nodes,
            edges,
            he,
            mode=mode,
            max_tokens=max_tokens,
            token_counter=effective_counter,
        )
        return {
            "authority": "python_fallback",
            "format": "agw2",
            "mode": mode,
            "wire": wire,
            "clipped": clipped,
        }

    def community_agw2_native(
        self,
        community_id: int,
        *,
        mode: Agw2Mode = "compact",
        max_tokens: int | None = None,
        token_counter: Callable[[str], int] | None = None,
    ) -> dict[str, Any]:
        effective_counter = token_counter if token_counter is not None else _default_bpe_token_counter()
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_community_agw2", None) if nerve is not None else None
            supports_counter = callable(getattr(nerve, "aegis_agw2_encode_json", None)) if nerve is not None else False
            if callable(fn) and (effective_counter is None or supports_counter):
                raw = (
                    fn(
                        self._native_handle_id,
                        int(community_id),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        effective_counter,
                    )
                    if supports_counter
                    else fn(
                        self._native_handle_id,
                        int(community_id),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res.setdefault("format", "agw2")
                    res.setdefault("mode", mode)
                    return res
        seeds = {nid: 1.0 for nid, n in self.nodes.items() if n.community_id == int(community_id)}
        nodes, edges, he = self._build_agw2_subgraph(seeds, depth=0, at_timestamp_ms=None)
        wire, clipped = encode_agw2(
            nodes,
            edges,
            he,
            mode=mode,
            max_tokens=max_tokens,
            token_counter=effective_counter,
        )
        return {
            "authority": "python_fallback",
            "format": "agw2",
            "mode": mode,
            "community_id": int(community_id),
            "member_count": len(seeds),
            "wire": wire,
            "clipped": clipped,
        }

    def _build_agw2_subgraph(
        self,
        seed_priorities: Mapping[int, float],
        *,
        depth: int,
        at_timestamp_ms: int | None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        priorities: dict[int, float] = {nid: float(sc) for nid, sc in seed_priorities.items() if nid in self.nodes}
        frontier = set(priorities.keys())
        for _ in range(max(0, min(4, int(depth)))):
            nxt: set[int] = set()
            for e in self.hyperedges.values():
                active = (
                    e.invalidated_at_ms is None
                    if at_timestamp_ms is None
                    else (
                        e.valid_from_ms <= at_timestamp_ms
                        and (e.invalidated_at_ms is None or at_timestamp_ms < e.invalidated_at_ms)
                    )
                )
                if not active:
                    continue
                endpoints = (*e.sources, *e.targets)
                if any(ep in frontier for ep in endpoints):
                    best_parent = max((priorities.get(ep, 0.0) for ep in endpoints if ep in frontier), default=0.0)
                    for ep in endpoints:
                        if ep in self.nodes and ep not in priorities:
                            priorities[ep] = best_parent * 0.65
                            nxt.add(ep)
            if not nxt:
                break
            frontier = nxt

        ordered_ids = sorted(priorities.keys(), key=lambda nid: (-priorities[nid], nid))
        id_to_idx = {nid: idx for idx, nid in enumerate(ordered_ids)}
        agw_nodes = [
            {
                "id": str(nid),
                "label": self.nodes[nid].label,
                "kind": self.nodes[nid].kind,
                "source_file": self.nodes[nid].source_file or "",
                "loc": "",
                "community": self.nodes[nid].community_id,
                "priority": priorities[nid],
            }
            for nid in ordered_ids
        ]
        agw_edges: list[dict[str, Any]] = []
        agw_he: list[dict[str, Any]] = []
        for e in sorted(self.hyperedges.values(), key=lambda x: x.hyperedge_id):
            active = (
                e.invalidated_at_ms is None
                if at_timestamp_ms is None
                else (
                    e.valid_from_ms <= at_timestamp_ms
                    and (e.invalidated_at_ms is None or at_timestamp_ms < e.invalidated_at_ms)
                )
            )
            if not active:
                continue
            if len(e.sources) == 1 and len(e.targets) == 1:
                s_i = id_to_idx.get(e.sources[0])
                t_i = id_to_idx.get(e.targets[0])
                if s_i is not None and t_i is not None:
                    agw_edges.append(
                        {
                            "src_idx": s_i,
                            "tgt_idx": t_i,
                            "relation": e.relation,
                            "provenance": e.provenance,
                            "confidence": e.confidence,
                            "weight": e.weight,
                            "loc": "",
                        }
                    )
            elif all(s in id_to_idx for s in e.sources) and all(t in id_to_idx for t in e.targets):
                agw_he.append(
                    {
                        "id": str(e.hyperedge_id),
                        "sources": [id_to_idx[s] for s in e.sources],
                        "relation": e.relation,
                        "targets": [id_to_idx[t] for t in e.targets],
                        "provenance": e.provenance,
                        "confidence": e.confidence,
                        "weight": e.weight,
                    }
                )
        return agw_nodes, agw_edges, agw_he

    def query_agw2(
        self,
        query: str,
        *,
        top_k: int = 8,
        depth: int = 1,
        mode: Agw2Mode = "compact",
        max_tokens: int | None = None,
        at_timestamp_ms: int | None = None,
        token_counter: Callable[[str], int] | None = None,
    ) -> dict[str, Any]:
        effective_counter = token_counter if token_counter is not None else _default_bpe_token_counter()
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_query_agw2", None) if nerve is not None else None
            supports_counter = callable(getattr(nerve, "aegis_agw2_encode_json", None)) if nerve is not None else False
            if callable(fn) and (effective_counter is None or supports_counter):
                raw = (
                    fn(
                        self._native_handle_id,
                        query,
                        int(top_k),
                        int(depth),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                        effective_counter,
                    )
                    if supports_counter
                    else fn(
                        self._native_handle_id,
                        query,
                        int(top_k),
                        int(depth),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res.setdefault("format", "agw2")
                    res.setdefault("mode", mode)
                    res.setdefault("hit_count", len(res.get("hits", [])))
                    return res
        report = self.analyze(
            deduplicate=False,
            cluster_leiden=False,
            query=query,
            top_k=top_k,
            at_timestamp_ms=at_timestamp_ms,
        )
        hits = report.get("retrieval_hits", [])
        seeds = {int(h["node_id"]): float(h.get("fused_score", 0.5)) for h in hits}
        nodes, edges, he = self._build_agw2_subgraph(seeds, depth=depth, at_timestamp_ms=at_timestamp_ms)
        wire, clipped = encode_agw2(
            nodes,
            edges,
            he,
            mode=mode,
            max_tokens=max_tokens,
            token_counter=effective_counter,
        )
        return {
            "authority": report.get("authority", "python_fallback"),
            "format": "agw2",
            "mode": mode,
            "wire": wire,
            "clipped": clipped,
            "hit_count": len(hits),
        }

    def impact_agw2(
        self,
        changed_paths: Sequence[str],
        *,
        max_hops: int = 3,
        mode: Agw2Mode = "compact",
        max_tokens: int | None = None,
        at_timestamp_ms: int | None = None,
        token_counter: Callable[[str], int] | None = None,
    ) -> dict[str, Any]:
        norm_paths = [normalize_repo_relative_path(p) for p in changed_paths if p.strip()]
        effective_counter = token_counter if token_counter is not None else _default_bpe_token_counter()
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_impact_agw2", None) if nerve is not None else None
            supports_counter = callable(getattr(nerve, "aegis_agw2_encode_json", None)) if nerve is not None else False
            if callable(fn) and (effective_counter is None or supports_counter):
                raw = (
                    fn(
                        self._native_handle_id,
                        norm_paths,
                        int(max_hops),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                        effective_counter,
                    )
                    if supports_counter
                    else fn(
                        self._native_handle_id,
                        norm_paths,
                        int(max_hops),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res.setdefault("format", "agw2")
                    res.setdefault("mode", mode)
                    res.setdefault("affected_count", len(res.get("affected_nodes", [])))
                    return res
        report = self.analyze(
            deduplicate=False,
            cluster_leiden=False,
            changed_paths=norm_paths,
            blast_max_hops=max_hops,
            at_timestamp_ms=at_timestamp_ms,
        )
        affected = report.get("affected_nodes", [])
        seeds = {int(a["node_id"]): float(a.get("impact_score", 0.5)) for a in affected}
        nodes, edges, he = self._build_agw2_subgraph(seeds, depth=0, at_timestamp_ms=at_timestamp_ms)
        wire, clipped = encode_agw2(
            nodes,
            edges,
            he,
            mode=mode,
            max_tokens=max_tokens,
            token_counter=effective_counter,
        )
        return {
            "authority": report.get("authority", "python_fallback"),
            "format": "agw2",
            "mode": mode,
            "wire": wire,
            "clipped": clipped,
            "affected_count": len(affected),
        }

    def path_agw2(
        self,
        source_id: int,
        target_id: int,
        *,
        max_hops: int = 6,
        mode: Agw2Mode = "compact",
        max_tokens: int | None = None,
        at_timestamp_ms: int | None = None,
        token_counter: Callable[[str], int] | None = None,
    ) -> dict[str, Any]:
        effective_counter = token_counter if token_counter is not None else _default_bpe_token_counter()
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_path_agw2", None) if nerve is not None else None
            supports_counter = callable(getattr(nerve, "aegis_agw2_encode_json", None)) if nerve is not None else False
            if callable(fn) and (effective_counter is None or supports_counter):
                raw = (
                    fn(
                        self._native_handle_id,
                        int(source_id),
                        int(target_id),
                        int(max_hops),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                        effective_counter,
                    )
                    if supports_counter
                    else fn(
                        self._native_handle_id,
                        int(source_id),
                        int(target_id),
                        int(max_hops),
                        int(max_tokens) if max_tokens is not None else None,
                        "f" if mode == "full" else "c",
                        int(at_timestamp_ms) if at_timestamp_ms is not None else None,
                    )
                )
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    res.setdefault("format", "agw2")
                    res.setdefault("mode", mode)
                    res.setdefault(
                        "hop_count",
                        max(0, len(res.get("path_node_ids", [])) - 1) if res.get("found") else 0,
                    )
                    return res
        found = self.shortest_path(source_id, target_id, max_hops=max_hops, at_timestamp_ms=at_timestamp_ms)
        if found is None:
            wire, clipped = encode_agw2(
                (),
                (),
                (),
                mode=mode,
                max_tokens=max_tokens,
                token_counter=effective_counter,
            )
            return {
                "authority": "python_fallback",
                "format": "agw2",
                "mode": mode,
                "found": False,
                "hop_count": 0,
                "wire": wire,
                "clipped": clipped,
            }
        path_nodes, path_edges = found
        seeds = {nid: 1.0 - idx * 0.05 for idx, nid in enumerate(path_nodes)}
        nodes, edges, he = self._build_agw2_subgraph(seeds, depth=0, at_timestamp_ms=at_timestamp_ms)
        wire, clipped = encode_agw2(
            nodes,
            edges,
            he,
            mode=mode,
            max_tokens=max_tokens,
            token_counter=effective_counter,
        )
        return {
            "authority": "python_fallback",
            "format": "agw2",
            "mode": mode,
            "found": True,
            "hop_count": len(path_edges),
            "wire": wire,
            "clipped": clipped,
        }

    def stats_native(self) -> dict[str, Any]:
        if self._native_handle_id is not None:
            nerve = _load_native_nerve()
            fn = getattr(nerve, "aegis_hypergraph_stats", None) if nerve is not None else None
            if callable(fn):
                raw = fn(self._native_handle_id)
                if isinstance(raw, (str, bytes, bytearray)):
                    res = cast(dict[str, Any], json.loads(raw))
                    res["authority"] = "rust_stateful"
                    return res
        communities = {n.community_id for n in self.nodes.values() if n.community_id is not None}
        return {
            "authority": "python_fallback",
            "node_count": len(self.nodes),
            "hyperedge_count": len(self.hyperedges),
            "community_count": len(communities),
            "reflect_count": len(self.reflections),
            "dead_end_count": len(self.dead_ends),
        }

    def evaluate_reflect(self, node_id: int, *, now_ms: int) -> ReflectEvaluation:
        node = self.nodes[node_id]
        base = 0.80 if node.lifecycle_rank >= 3 else 0.70 if node.lifecycle_rank == 2 else 0.55
        rec = self.reflections.get(node_id)
        if rec is None:
            return ReflectEvaluation("NEUTRAL_UNVERIFIED", base, 0.0, 0, 0)
        sup, con, last_ms, rec_fp = rec
        fp_ok = True
        if node.code_fingerprint is not None and rec_fp is not None:
            fp_ok = node.code_fingerprint == rec_fp
        elapsed_days = max(0.0, (now_ms - last_ms) / 86_400_000.0)
        return evaluate_experiential_reflect(
            base,
            supporting_outcomes=sup,
            contradicting_outcomes=con,
            elapsed_days=elapsed_days,
            code_fingerprint_current=fp_ok,
        )

    def diff(self, newer: HypergraphEngine) -> dict[str, Any]:
        """Compute structural graph_diff between `self` (baseline) and `newer` snapshot."""
        old_keys = {(n.kind, normalize_entity_label(n.label), n.source_file or ""): n for n in self.nodes.values()}
        new_keys = {(n.kind, normalize_entity_label(n.label), n.source_file or ""): n for n in newer.nodes.values()}
        added_nodes = sorted(new_keys[k].label for k in (set(new_keys) - set(old_keys)))
        removed_nodes = sorted(old_keys[k].label for k in (set(old_keys) - set(new_keys)))
        modified_nodes = sorted(
            new_keys[k].label
            for k in (set(old_keys) & set(new_keys))
            if old_keys[k].code_fingerprint != new_keys[k].code_fingerprint
            or old_keys[k].ast_fingerprint != new_keys[k].ast_fingerprint
            or old_keys[k].summary != new_keys[k].summary
        )

        def _edge_sigs(eng: HypergraphEngine) -> set[tuple[str, tuple[str, ...], tuple[str, ...], str]]:
            sigs: set[tuple[str, tuple[str, ...], tuple[str, ...], str]] = set()
            for e in eng.hyperedges.values():
                if e.invalidated_at_ms is not None:
                    continue
                s_lbls = tuple(sorted(eng.nodes[s].label for s in e.sources if s in eng.nodes))
                t_lbls = tuple(sorted(eng.nodes[t].label for t in e.targets if t in eng.nodes))
                sigs.add((e.relation, s_lbls, t_lbls, e.provenance))
            return sigs

        old_edges = _edge_sigs(self)
        new_edges = _edge_sigs(newer)
        return {
            "added_nodes": added_nodes,
            "removed_nodes": removed_nodes,
            "modified_nodes": modified_nodes,
            "added_edge_count": len(new_edges - old_edges),
            "removed_edge_count": len(old_edges - new_edges),
        }

    def analyze(
        self,
        *,
        deduplicate: bool = True,
        dedup_guards: dict[str, bool] | None = None,
        cluster_leiden: bool = True,
        max_community_size: int = 64,
        previous_communities: dict[int, int] | None = None,
        changed_paths: tuple[str, ...] | list[str] = (),
        blast_max_hops: int = 3,
        query: str | None = None,
        top_k: int = 10,
        at_timestamp_ms: int | None = None,
        retrieval_ablation: dict[str, bool] | None = None,
        prefer_native: bool = True,
    ) -> dict[str, Any]:
        merged_dedup_guards = (
            {
                "enable_entropy_guard": True,
                "enable_short_label_guard": True,
                "enable_numeric_guard": True,
                "enable_variant_guard": True,
                "enable_token_swap_guard": True,
                "enable_crossfile_guard": True,
                "enable_community_boost": True,
                **dedup_guards,
            }
            if dedup_guards is not None
            else None
        )
        merged_retrieval_ablation = (
            {
                "enable_bm25": True,
                "enable_vector": True,
                "enable_ppr": True,
                "enable_reflect": True,
                **retrieval_ablation,
            }
            if retrieval_ablation is not None
            else None
        )
        analysis_opts: dict[str, Any] = {
            "deduplicate": bool(deduplicate),
            "dedup_guards": merged_dedup_guards,
            "cluster_leiden": bool(cluster_leiden),
            "max_community_size": int(max_community_size),
            "previous_communities": (
                {str(k): int(v) for k, v in previous_communities.items()} if previous_communities else None
            ),
            "changed_paths": [normalize_repo_relative_path(p) for p in changed_paths],
            "blast_max_hops": int(blast_max_hops),
            "query": query,
            "top_k": int(top_k),
            "at_timestamp_ms": at_timestamp_ms,
            "retrieval_ablation": merged_retrieval_ablation,
            "reflections": (
                {
                    str(nid): {
                        "supporting_outcomes": int(sup),
                        "contradicting_outcomes": int(con),
                        "last_reflected_at_ms": int(last_ms),
                        "recorded_code_fingerprint": (int(fp) & 0xFFFF_FFFF_FFFF_FFFF if fp is not None else None),
                    }
                    for nid, (sup, con, last_ms, fp) in self.reflections.items()
                }
                if self.reflections
                else {}
            ),
            "dead_ends": (
                [[q, int(nid), int(ts)] for (q, nid), ts in self.dead_ends.items()] if self.dead_ends else []
            ),
        }
        if prefer_native:
            nerve = _load_native_nerve()
            if nerve is not None:
                fn = getattr(nerve, "aegis_hypergraph_analyze_json", None)
                if callable(fn):
                    if self.dead_ends:
                        analysis_opts["dead_ends"] = [
                            [q, int(nid), int(ts)] for (q, nid), ts in sorted(self.dead_ends.items())
                        ]
                    native_res = self._analyze_via_native_json(fn, analysis_opts)
                    if native_res is not None:
                        return native_res
        return self._analyze_python_fallback(
            deduplicate=deduplicate,
            dedup_guards=dedup_guards,
            cluster_leiden=cluster_leiden,
            max_community_size=max_community_size,
            previous_communities=previous_communities,
            changed_paths=changed_paths,
            blast_max_hops=blast_max_hops,
            query=query,
            top_k=top_k,
            at_timestamp_ms=at_timestamp_ms,
            retrieval_ablation=retrieval_ablation,
        )

    def _analyze_python_fallback(
        self,
        *,
        deduplicate: bool,
        dedup_guards: dict[str, bool] | None,
        cluster_leiden: bool,
        max_community_size: int,
        previous_communities: dict[int, int] | None,
        changed_paths: tuple[str, ...] | list[str],
        blast_max_hops: int,
        query: str | None,
        top_k: int,
        at_timestamp_ms: int | None,
        retrieval_ablation: dict[str, bool] | None,
    ) -> dict[str, Any]:
        guards = {
            "enable_entropy_guard": True,
            "enable_short_label_guard": True,
            "enable_numeric_guard": True,
            "enable_variant_guard": True,
            "enable_token_swap_guard": True,
            "enable_crossfile_guard": True,
            "enable_community_boost": True,
            **(dedup_guards or {}),
        }
        working_nodes = {
            nid: HypergraphNodeSpec(**{k: getattr(n, k) for k in n.__dataclass_fields__})
            for nid, n in self.nodes.items()
        }
        working_edges = {
            eid: HypergraphEdgeSpec(**{k: getattr(e, k) for k in e.__dataclass_fields__})
            for eid, e in self.hyperedges.items()
        }

        dedup_report: dict[str, Any] | None = None
        if deduplicate and len(working_nodes) > 1:
            ordered = sorted(working_nodes.keys())
            norms = {nid: normalize_entity_label(working_nodes[nid].label) for nid in ordered}
            ents = {nid: shannon_char_entropy(norms[nid]) for nid in ordered}
            parent = {nid: nid for nid in ordered}

            def find(x: int) -> int:
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
            for nid in ordered:
                pref = "".join(ch for ch in norms[nid] if not ch.isspace())[:4]
                buckets[(working_nodes[nid].kind, pref)].append(nid)
                buckets[(working_nodes[nid].kind, norms[nid])].append(nid)

            pairs: set[tuple[int, int]] = set()
            for b in buckets.values():
                uniq = sorted(set(b))[:64]
                for i in range(len(uniq)):
                    for j in range(i + 1, len(uniq)):
                        pairs.add((uniq[i], uniq[j]))

            for a, b in sorted(pairs):
                na, nb = working_nodes[a], working_nodes[b]
                if na.is_synthetic or nb.is_synthetic:
                    continue
                if (
                    guards["enable_crossfile_guard"]
                    and na.kind in {"symbol", "file"}
                    and nb.kind in {"symbol", "file"}
                    and na.source_file
                    and nb.source_file
                    and na.source_file != nb.source_file
                ):
                    continue
                norm_a, norm_b = norms[a], norms[b]
                if norm_a != norm_b:
                    if guards["enable_entropy_guard"] and (ents[a] < ENTROPY_THRESHOLD or ents[b] < ENTROPY_THRESHOLD):
                        continue
                    if guards["enable_short_label_guard"] and short_label_blocked(norm_a, norm_b):
                        continue
                    if guards["enable_numeric_guard"] and numeric_tokens_differ(norm_a, norm_b):
                        continue
                    if guards["enable_variant_guard"] and is_variant_pair(norm_a, norm_b):
                        continue
                    if guards["enable_token_swap_guard"] and content_token_swap(norm_a, norm_b):
                        continue
                    jw = jaro_winkler_score_100(norm_a, norm_b)
                    boost = (
                        COMMUNITY_BOOST
                        if guards["enable_community_boost"]
                        and na.community_id is not None
                        and na.community_id == nb.community_id
                        else 0.0
                    )
                    if jw + boost < MERGE_THRESHOLD:
                        continue
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)

            clusters: dict[int, list[int]] = defaultdict(list)
            for nid in ordered:
                clusters[find(nid)].append(nid)
            remap: dict[int, int] = {}
            surviving: dict[int, HypergraphNodeSpec] = {}
            for members in clusters.values():
                survivor_id = max(
                    members,
                    key=lambda m: (
                        working_nodes[m].lifecycle_rank,
                        int(working_nodes[m].ast_fingerprint != 0),
                        len(working_nodes[m].label),
                        -m,
                    ),
                )
                surviving[survivor_id] = working_nodes[survivor_id]
                for m in members:
                    remap[m] = survivor_id
            remapped_edges: dict[int, HypergraphEdgeSpec] = {}
            for eid, edge in working_edges.items():
                srcs = tuple(sorted({remap.get(s, s) for s in edge.sources}))
                tgts = tuple(sorted({remap.get(t, t) for t in edge.targets}))
                if len(srcs) == 1 and len(tgts) == 1 and srcs[0] == tgts[0]:
                    continue
                edge.sources = srcs
                edge.targets = tgts
                remapped_edges[eid] = edge
            dedup_report = {
                "initial_node_count": len(working_nodes),
                "final_node_count": len(surviving),
                "merged_node_count": len(working_nodes) - len(surviving),
                "candidate_pairs_evaluated": len(pairs),
                "canonical_remap": {str(k): v for k, v in remap.items()},
            }
            working_nodes = surviving
            working_edges = remapped_edges

        def edge_active(e: HypergraphEdgeSpec) -> bool:
            if at_timestamp_ms is None:
                return e.invalidated_at_ms is None
            return e.valid_from_ms <= at_timestamp_ms and (
                e.invalidated_at_ms is None or at_timestamp_ms < e.invalidated_at_ms
            )

        def edge_eff_weight(e: HypergraphEdgeSpec) -> float:
            mult = (
                1.0
                if e.provenance == "EXTRACTED"
                else 0.75 * e.confidence
                if e.provenance == "INFERRED"
                else min(0.35, 0.35 * e.confidence)
            )
            return max(0.0, min(1.0, e.weight * mult))

        # Connected-component / modularity clustering fallback
        communities_out: list[dict[str, Any]] = []
        if cluster_leiden and working_nodes:
            adj: dict[int, dict[int, float]] = {nid: defaultdict(float) for nid in working_nodes}
            for e in working_edges.values():
                if not edge_active(e):
                    continue
                w = edge_eff_weight(e)
                for s in e.sources:
                    for t in e.targets:
                        if s != t and s in adj and t in adj:
                            adj[s][t] += w
                            adj[t][s] += w
            comm = {nid: nid for nid in sorted(working_nodes)}
            deg = {nid: sum(adj[nid].values()) for nid in working_nodes}
            two_m = max(1e-9, sum(deg.values()))
            sigma = dict(deg)
            for _ in range(8):
                moved = False
                for u in sorted(working_nodes):
                    if deg[u] <= 0:
                        continue
                    old_c = comm[u]
                    sigma[old_c] -= deg[u]
                    c_weights: dict[int, float] = defaultdict(float)
                    for v, w in adj[u].items():
                        c_weights[comm[v]] += w
                    best_c = old_c
                    best_gain = c_weights.get(old_c, 0.0) - deg[u] * sigma[old_c] / two_m
                    for cand_c, w_in in sorted(c_weights.items()):
                        gain = w_in - deg[u] * sigma[cand_c] / two_m
                        if gain > best_gain + 1e-12:
                            best_gain = gain
                            best_c = cand_c
                    comm[u] = best_c
                    sigma[best_c] += deg[u]
                    moved = moved or (best_c != old_c)
                if not moved:
                    break
            raw_groups: dict[int, list[int]] = defaultdict(list)
            for nid, c in comm.items():
                raw_groups[c].append(nid)

            def _cohesion_and_conductance(members: list[int]) -> tuple[float, float]:
                if len(members) <= 1:
                    return (1.0, 0.0)
                mset = set(members)
                internal_pairs = 0
                cut_weight = 0.0
                vol = 0.0
                for u in members:
                    for v, w in adj[u].items():
                        vol += w
                        if v in mset:
                            if u < v:
                                internal_pairs += 1
                        else:
                            cut_weight += w
                max_pairs = len(members) * (len(members) - 1) // 2
                cohesion = internal_pairs / max(1, max_pairs)
                denom = min(vol, max(0.0, two_m - vol))
                conductance = cut_weight / denom if denom > 1e-9 else 0.0
                return (cohesion, conductance)

            split_groups: list[list[int]] = []
            max_cap = max(2, max_community_size)
            for _, members in sorted(raw_groups.items(), key=lambda kv: min(kv[1])):
                ordered_m = sorted(members)
                coh, cond = _cohesion_and_conductance(ordered_m)
                if len(ordered_m) > max_cap or (len(ordered_m) >= 12 and coh < MIN_COMMUNITY_COHESION and cond > 0.5):
                    chunk_sz = min(max_cap, max(2, len(ordered_m) // 2))
                    split_groups.extend(
                        ordered_m[start_i : start_i + chunk_sz] for start_i in range(0, len(ordered_m), chunk_sz)
                    )
                else:
                    split_groups.append(ordered_m)

            canonical_groups = {idx + 1: grp for idx, grp in enumerate(split_groups)}
            if previous_communities:
                canonical_groups = remap_communities_jaccard(previous_communities, canonical_groups)
            for cid, members in sorted(canonical_groups.items()):
                for m in members:
                    working_nodes[m].community_id = cid
                coh, cond = _cohesion_and_conductance(members)
                communities_out.append(
                    {
                        "community_id": cid,
                        "node_ids": members,
                        "internal_cohesion": round(coh, 6),
                        "conductance": round(cond, 6),
                    }
                )

        # Blast radius
        affected_out: list[dict[str, Any]] = []
        norm_paths = {normalize_repo_relative_path(p) for p in changed_paths if p.strip()}
        if norm_paths:
            best_imp: dict[int, tuple[int, float, str, str]] = {}
            frontier: list[tuple[int, float]] = []
            for nid, node in working_nodes.items():
                if (node.source_file and node.source_file in norm_paths) or (
                    node.kind == "file" and normalize_repo_relative_path(node.label) in norm_paths
                ):
                    best_imp[nid] = (0, 1.0, "direct_file_anchor", "EXTRACTED")
                    frontier.append((nid, 1.0))
            imp_adj: dict[int, list[tuple[int, float, str, str]]] = defaultdict(list)
            member_children: dict[int, list[int]] = defaultdict(list)
            supertype_links: dict[int, list[int]] = defaultdict(list)
            for e in working_edges.values():
                if not edge_active(e):
                    continue
                ew = edge_eff_weight(e)
                rel_lower = e.relation.lower()
                for s in e.sources:
                    for t in e.targets:
                        if s != t:
                            imp_adj[t].append((s, ew * 0.85, e.relation, e.provenance))
                            imp_adj[s].append((t, ew * 0.65, e.relation, e.provenance))
                            if rel_lower in {"has_method", "method", "contains", "defines"}:
                                member_children[s].append(t)
                            elif rel_lower in {"inherits", "extends", "implements"}:
                                supertype_links[s].append(t)
                                supertype_links[t].append(s)
            for seed_id, _ in list(frontier):
                for child_id in member_children.get(seed_id, ()):
                    if child_id not in best_imp:
                        best_imp[child_id] = (0, 0.95, "member_seed", "EXTRACTED")
                        frontier.append((child_id, 0.95))
            stepping_stones: set[int] = set()
            for hop in range(1, max(1, min(6, blast_max_hops)) + 1):
                expanded = list(frontier)
                for curr_id, curr_score in frontier:
                    for sup_id in supertype_links.get(curr_id, ()):
                        if sup_id not in best_imp and sup_id not in stepping_stones:
                            stepping_stones.add(sup_id)
                            expanded.append((sup_id, curr_score * 0.90))
                            for sm in member_children.get(sup_id, ()):
                                if sm not in best_imp and sm not in stepping_stones:
                                    stepping_stones.add(sm)
                                    expanded.append((sm, curr_score * 0.85))
                nxt: dict[int, float] = {}
                for curr_id, curr_score in expanded:
                    for nbr, mult, rel, prov in imp_adj.get(curr_id, ()):
                        sc = curr_score * mult
                        if sc < 0.05:
                            continue
                        prev = best_imp.get(nbr)
                        if prev is None or sc > prev[1] + 1e-9:
                            best_imp[nbr] = (hop, sc, rel, prov)
                            nxt[nbr] = max(nxt.get(nbr, 0.0), sc)
                if not nxt:
                    break
                frontier = list(nxt.items())
            for nid, (hop, sc, rel, prov) in best_imp.items():
                n = working_nodes[nid]
                affected_out.append(
                    {
                        "node_id": nid,
                        "label": n.label,
                        "kind": n.kind,
                        "source_file": n.source_file,
                        "hop_distance": hop,
                        "impact_score": sc,
                        "via_relation": rel,
                        "via_provenance": prov,
                    }
                )
            affected_out.sort(key=lambda x: (-x["impact_score"], x["hop_distance"], x["node_id"]))

        # Hybrid retrieval fallback (BM25 + char-shingle cosine + 15-step PPR + reflect)
        retrieval_hits: list[dict[str, Any]] = []
        if query and query.strip() and working_nodes:
            ab = {
                "enable_bm25": True,
                "enable_vector": True,
                "enable_ppr": True,
                "enable_reflect": True,
                **(retrieval_ablation or {}),
            }
            q_norm = normalize_entity_label(query)
            q_terms = q_norm.split()
            q_shingles = {q_norm[i : i + 3] for i in range(max(1, len(q_norm) - 2))}
            n_docs = len(working_nodes)
            tf_by_id: dict[int, dict[str, int]] = {}
            df: dict[str, int] = defaultdict(int)
            dl_by_id: dict[int, int] = {}
            for nid, node in working_nodes.items():
                doc = normalize_entity_label(f"{node.label} {node.label} {node.summary}")
                toks = doc.split()
                tf: dict[str, int] = defaultdict(int)
                for t in toks:
                    tf[t] += 1
                for t in tf:
                    df[t] += 1
                tf_by_id[nid] = tf
                dl_by_id[nid] = max(1, len(toks))
            avgdl = max(1.0, sum(dl_by_id.values()) / n_docs)
            bm25: dict[int, float] = {}
            vec_sc: dict[int, float] = {}
            for nid, node in working_nodes.items():
                if ab["enable_bm25"]:
                    s = 0.0
                    for qt in q_terms:
                        f = tf_by_id[nid].get(qt, 0)
                        if f > 0:
                            idf = math.log((n_docs - df[qt] + 0.5) / (df[qt] + 0.5) + 1.0)
                            s += idf * (f * 2.2) / (f + 1.2 * (0.25 + 0.75 * dl_by_id[nid] / avgdl))
                    bm25[nid] = s
                else:
                    bm25[nid] = 0.0
                if ab["enable_vector"]:
                    doc = normalize_entity_label(f"{node.label} {node.summary}")
                    d_shingles = {doc[i : i + 3] for i in range(max(1, len(doc) - 2))}
                    vec_sc[nid] = len(q_shingles & d_shingles) / math.sqrt(max(1, len(q_shingles) * len(d_shingles)))
                else:
                    vec_sc[nid] = 0.0
            max_b = max(bm25.values(), default=0.0) or 1.0
            max_v = max(vec_sc.values(), default=0.0) or 1.0
            for nid in working_nodes:
                bm25[nid] /= max_b
                vec_sc[nid] /= max_v

            ppr: dict[int, float] = {nid: 0.0 for nid in working_nodes}
            if ab["enable_ppr"]:
                seeds = {
                    nid: 0.65 * bm25[nid] + 0.35 * vec_sc[nid]
                    for nid in working_nodes
                    if (0.65 * bm25[nid] + 0.35 * vec_sc[nid]) > 0.05
                }
                seed_sum = sum(seeds.values())
                if seed_sum > 0:
                    seeds = {nid: val / seed_sum for nid, val in seeds.items()}
                    out_adj: dict[int, list[tuple[int, float]]] = defaultdict(list)
                    for e in working_edges.values():
                        if not edge_active(e):
                            continue
                        ew = edge_eff_weight(e)
                        for s in e.sources:
                            for t in e.targets:
                                if s != t and s in working_nodes and t in working_nodes:
                                    out_adj[s].append((t, ew))
                                    out_adj[t].append((s, ew * 0.85))
                    rank = {nid: seeds.get(nid, 0.0) for nid in working_nodes}
                    for _ in range(15):
                        nxt_r = {nid: 0.15 * seeds.get(nid, 0.0) for nid in working_nodes}
                        for u, r_val in rank.items():
                            nbrs = out_adj.get(u, [])
                            w_sum = sum(w for _, w in nbrs)
                            if w_sum > 0 and r_val > 0:
                                for v, w in nbrs:
                                    nxt_r[v] += 0.85 * r_val * (w / w_sum)
                            elif r_val > 0:
                                for s_id, s_mass in seeds.items():
                                    nxt_r[s_id] += 0.85 * r_val * s_mass
                        rank = nxt_r
                    max_p = max(rank.values(), default=0.0) or 1.0
                    ppr = {nid: val / max_p for nid, val in rank.items()}

            now_val = at_timestamp_ms if at_timestamp_ms is not None else int(time.time() * 1000)
            for nid, node in working_nodes.items():
                if node.is_synthetic:
                    continue
                b, v, p = bm25[nid], vec_sc[nid], ppr[nid]
                active_tiers = int(b > 0.01) + int(v > 0.01) + int(p > 0.01)
                if active_tiers == 0:
                    continue
                enable_b, enable_v, enable_p = ab["enable_bm25"], ab["enable_vector"], ab["enable_ppr"]
                if enable_b and enable_v and enable_p:
                    fused = 0.45 * b + 0.25 * v + 0.30 * p
                elif enable_b and enable_v:
                    fused = 0.65 * b + 0.35 * v
                elif enable_b and enable_p:
                    fused = 0.60 * b + 0.40 * p
                elif enable_v and enable_p:
                    fused = 0.55 * v + 0.45 * p
                elif enable_b:
                    fused = b
                elif enable_v:
                    fused = v
                elif enable_p:
                    fused = p
                else:
                    fused = 0.0
                ref_eval = (
                    self.evaluate_reflect(nid, now_ms=now_val)
                    if nid in self.nodes
                    else ReflectEvaluation("NEUTRAL_UNVERIFIED", 0.7, 0.0, 0, 0)
                )
                if ab["enable_reflect"]:
                    if ref_eval.disposition == "CORROBORATED":
                        fused *= 1.0 + 0.35 * ref_eval.decayed_boost
                    elif ref_eval.disposition == "CONTESTED":
                        fused *= 0.72
                    elif ref_eval.disposition == "DEPRECATED":
                        fused *= max(0.15, min(0.65, ref_eval.effective_score))
                    elif ref_eval.disposition == "STALE_CODE_FINGERPRINT":
                        fused *= 0.25
                    if self.is_dead_end_for_query(query, nid, now_ms=now_val):
                        fused *= 0.20
                retrieval_hits.append(
                    {
                        "node_id": nid,
                        "label": node.label,
                        "kind": node.kind,
                        "origin_tier": "HybridFused" if active_tiers >= 2 else "HotLexicalBm25",
                        "fused_score": fused,
                        "bm25_score": b,
                        "vector_score": v,
                        "ppr_score": p,
                        "reflect_disposition": ref_eval.disposition,
                    }
                )
            retrieval_hits.sort(key=lambda x: (-x["fused_score"], x["node_id"]))
            retrieval_hits = retrieval_hits[: max(1, top_k)]

        # God nodes (exclude synthetic and structural hub File/Module nodes) & surprising connections
        in_deg: dict[int, int] = defaultdict(int)
        out_deg: dict[int, int] = defaultdict(int)
        incident_he: dict[int, int] = defaultdict(int)
        comm_sizes: dict[int, int] = defaultdict(int)
        for node in working_nodes.values():
            if node.community_id is not None:
                comm_sizes[node.community_id] += 1
        for e in working_edges.values():
            if not edge_active(e):
                continue
            for s in e.sources:
                out_deg[s] += len(e.targets)
                incident_he[s] += 1
            for t in e.targets:
                in_deg[t] += len(e.sources)
                incident_he[t] += 1

        god_nodes_out: list[dict[str, Any]] = []
        for nid, node in working_nodes.items():
            if node.is_synthetic or node.kind in ("file", "module"):
                continue
            tot_deg = in_deg[nid] + out_deg[nid]
            if tot_deg == 0:
                continue
            god_nodes_out.append(
                {
                    "node_id": nid,
                    "label": node.label,
                    "kind": node.kind,
                    "in_degree": in_deg[nid],
                    "out_degree": out_deg[nid],
                    "total_degree": tot_deg,
                    "incident_hyperedges": incident_he[nid],
                    "centrality_score": round(tot_deg + 0.5 * incident_he[nid], 4),
                }
            )
        god_nodes_out.sort(key=lambda x: (-x["centrality_score"], x["node_id"]))
        god_nodes_out = god_nodes_out[: max(1, top_k)]

        surprising_out: list[dict[str, Any]] = []
        for e in working_edges.values():
            if not edge_active(e) or e.relation in ("contains", "defines", "has_method"):
                continue
            prov_factor = 1.35 if e.provenance == "INFERRED" else 1.15 if e.provenance == "AMBIGUOUS" else 1.0
            for s in e.sources:
                for t in e.targets:
                    ns = working_nodes.get(s)
                    nt = working_nodes.get(t)
                    if ns is None or nt is None or ns.is_synthetic or nt.is_synthetic:
                        continue
                    if ns.kind in ("file", "module") or nt.kind in ("file", "module"):
                        continue
                    cs, ct = ns.community_id, nt.community_id
                    if cs is None or ct is None or cs == ct:
                        continue
                    bridge_mass = math.log1p(comm_sizes[cs] * comm_sizes[ct])
                    specificity = 1.0 / math.sqrt(max(1, in_deg[s] + out_deg[s]) * max(1, in_deg[t] + out_deg[t]))
                    surprise = round(prov_factor * bridge_mass * (0.5 + specificity) * max(0.2, e.confidence), 6)
                    surprising_out.append(
                        {
                            "hyperedge_id": e.hyperedge_id,
                            "source_id": s,
                            "target_id": t,
                            "source_label": ns.label,
                            "target_label": nt.label,
                            "relation": e.relation,
                            "provenance": e.provenance,
                            "source_community": cs,
                            "target_community": ct,
                            "surprise_score": surprise,
                        }
                    )
        surprising_out.sort(key=lambda x: (-x["surprise_score"], x["hyperedge_id"]))
        surprising_out = surprising_out[: max(1, top_k)]

        return {
            "schema": HYPERGRAPH_SCHEMA_V1,
            "authority": "python_fallback",
            "node_count": len(working_nodes),
            "hyperedge_count": len(working_edges),
            "dedup_report": dedup_report,
            "communities": communities_out,
            "god_nodes": god_nodes_out,
            "surprising_connections": surprising_out,
            "affected_nodes": affected_out,
            "retrieval_hits": retrieval_hits,
        }


_RUST_CALL_IGNORED = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "match",
        "loop",
        "return",
        "fn",
        "let",
        "mut",
        "pub",
        "crate",
        "super",
        "struct",
        "enum",
        "trait",
        "impl",
        "mod",
        "use",
        "where",
        "async",
        "await",
        "unsafe",
        "move",
        "Some",
        "None",
        "Ok",
        "Err",
        "Box",
        "Vec",
        "Arc",
        "Rc",
        "sizeof",
    }
)
_TS_CALL_IGNORED = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "function",
        "class",
        "new",
        "typeof",
        "delete",
        "void",
        "await",
        "throw",
        "try",
        "super",
        "import",
        "export",
        "from",
        "require",
        "fetch",
        "invoke",
        "console",
        "Promise",
        "Array",
        "Object",
        "Number",
        "String",
        "Boolean",
    }
)
_GO_CALL_IGNORED = frozenset(
    {
        "if",
        "for",
        "switch",
        "select",
        "return",
        "func",
        "type",
        "struct",
        "interface",
        "go",
        "defer",
        "make",
        "new",
        "len",
        "cap",
        "append",
        "copy",
        "delete",
        "close",
        "panic",
        "recover",
    }
)
_COMMON_METHOD_NOISE = frozenset(
    {
        "append",
        "clear",
        "clone",
        "copy",
        "default",
        "expect",
        "extend",
        "filter",
        "fmt",
        "from",
        "get",
        "insert",
        "into",
        "is_empty",
        "items",
        "join",
        "keys",
        "len",
        "map",
        "pop",
        "push",
        "reduce",
        "set",
        "split",
        "strip",
        "to_string",
        "trim",
        "unwrap",
        "update",
        "values",
    }
)


_PY_GENERIC_ATTR_NAMES = frozenset(
    {
        "append",
        "apply",
        "build",
        "call",
        "check",
        "clear",
        "clone",
        "close",
        "copy",
        "create",
        "decode",
        "default",
        "delete",
        "emit",
        "encode",
        "execute",
        "expect",
        "extend",
        "filter",
        "finish",
        "fmt",
        "from",
        "get",
        "handle",
        "insert",
        "into",
        "is_empty",
        "items",
        "join",
        "keys",
        "len",
        "list",
        "load",
        "map",
        "name",
        "new",
        "open",
        "ping",
        "pop",
        "process",
        "push",
        "query",
        "read",
        "reduce",
        "reset",
        "run",
        "save",
        "send",
        "set",
        "split",
        "start",
        "state",
        "status",
        "stop",
        "strip",
        "to_string",
        "trim",
        "unwrap",
        "update",
        "validate",
        "values",
        "write",
    }
)
_RUST_PREV_ATTR_MODIFIERS = frozenset({"pub", "async", "unsafe", "const", "extern"})


def _language_for_path(rel: str) -> str:
    return _SUPPORTED_SOURCE_EXTS.get(Path(rel).suffix.casefold(), "")


def _family_for_lang(lang: str) -> str:
    if lang in {"typescript", "javascript"}:
        return "ts_js"
    return lang


def _depth_from_brace_list(brace_pos: list[int], brace_depths: list[int], pos: int) -> int:
    d = 0
    for bp, bd in zip(brace_pos, brace_depths, strict=True):
        if bp < pos:
            d = bd
        else:
            break
    return d


def _py_attr_chain(expr: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    else:
        parts.append("*")
    parts.reverse()
    return ".".join(parts)


def _extract_py_calls_in_scope(
    root_node: ast.AST,
    *,
    default_line: int = 1,
) -> list[tuple[str | None, str, int]]:
    out_calls: list[tuple[str | None, str, int]] = []
    stack: list[ast.AST] = list(ast.iter_child_nodes(root_node))
    while stack:
        cur = stack.pop()
        if cur is not root_node and isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Call):
            call_line = int(getattr(cur, "lineno", default_line))
            if isinstance(cur.func, ast.Name):
                out_calls.append((None, cur.func.id, call_line))
                if (
                    cur.func.id == "getattr"
                    and len(cur.args) >= 2
                    and isinstance(cur.args[1], ast.Constant)
                    and isinstance(cur.args[1].value, str)
                ):
                    attr_target = cur.args[1].value
                    recv_chain = _py_attr_chain(cur.args[0])
                    out_calls.append((f"getattr:{recv_chain}", attr_target, call_line))
            elif isinstance(cur.func, ast.Attribute):
                chain = _py_attr_chain(cur.func.value)
                owner = "self" if chain in {"self", "cls"} else f"attr:{chain}"
                out_calls.append((owner, cur.func.attr, call_line))
        stack.extend(ast.iter_child_nodes(cur))
    return out_calls


def _count_brackets_outside_strings(line: str) -> tuple[int, int]:
    opens = 0
    closes = 0
    in_str: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == '"':
            in_str = '"'
        elif ch == "[" and not (i > 0 and line[i - 1] == "'"):
            opens += 1
        elif ch == "]" and not (i > 0 and line[i - 1] == "'"):
            closes += 1
        elif ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        i += 1
    return opens, closes


def _extract_rust_preceding_attrs(raw_text: str, char_pos: int) -> list[str]:
    """Collect preceding `#[...]` attribute blocks for a Rust item without fixed byte caps."""
    line_idx = raw_text.count("\n", 0, max(0, char_pos))
    raw_lines = raw_text.splitlines()
    if line_idx >= len(raw_lines):
        return []
    line_start = raw_text.rfind("\n", 0, max(0, char_pos)) + 1
    col = max(0, char_pos - line_start)
    attrs: list[str] = []

    same_line_prefix = raw_lines[line_idx][:col].strip()
    if same_line_prefix and "#[" in same_line_prefix:
        attrs.extend(
            attr_m.group(0) for attr_m in re.finditer(r"#\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]", same_line_prefix)
        )

    min_line = max(0, line_idx - 80)
    bracket_balance = 0
    buf: list[str] = []
    in_block_comment = False
    i = line_idx - 1
    while i >= min_line:
        ln = raw_lines[i].strip()
        if in_block_comment:
            if "/*" in ln:
                in_block_comment = False
            i -= 1
            continue
        if bracket_balance > 0:
            buf.append(ln)
            opens, closes = _count_brackets_outside_strings(ln)
            bracket_balance += closes - opens
            if bracket_balance <= 0:
                joined = "\n".join(reversed(buf))
                buf.clear()
                if joined.lstrip().startswith("#[") and bracket_balance == 0:
                    attrs.append(joined)
                else:
                    break
            i -= 1
            continue
        if not ln or ln.startswith("//"):
            i -= 1
            continue
        if ln.endswith("*/"):
            if "/*" not in ln:
                in_block_comment = True
            i -= 1
            continue
        if ln.endswith("]"):
            opens, closes = _count_brackets_outside_strings(ln)
            if ln.startswith("#[") and opens == closes and opens > 0:
                attrs.append(ln)
                i -= 1
                continue
            if closes > 0:
                bracket_balance = closes - opens
                buf = [ln]
                i -= 1
                continue
        if all(
            tok in _RUST_PREV_ATTR_MODIFIERS or tok.startswith(("pub(", "("))
            for tok in ln.replace('extern "C"', "extern").split()
        ):
            i -= 1
            continue
        break
    return attrs


def _ts_skip_quoted(src: str, pos: int) -> int:
    quote = src[pos]
    i = pos + 1
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _ts_skip_balanced_parens(src: str, pos: int) -> int:
    if pos >= len(src) or src[pos] != "(":
        return -1
    depth = 0
    i = pos
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in {"'", '"', "`"}:
            i = _ts_skip_quoted(src, i)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _ts_skip_balanced_generics(src: str, pos: int, max_span: int = 512) -> int:
    if pos >= len(src) or src[pos] != "<":
        return -1
    angle_depth = 0
    inner_depth = 0
    i = pos
    limit = min(len(src), pos + max_span)
    while i < limit:
        ch = src[i]
        if ch in {"'", '"', "`"}:
            i = _ts_skip_quoted(src, i)
            continue
        if ch == "=" and i + 1 < limit and src[i + 1] == ">":
            i += 2
            continue
        if ch in {"(", "[", "{"}:
            inner_depth += 1
        elif ch in {")", "]", "}"}:
            if inner_depth == 0:
                return -1
            inner_depth -= 1
        elif ch == "<" and inner_depth == 0:
            angle_depth += 1
        elif ch == ">" and inner_depth == 0:
            angle_depth -= 1
            if angle_depth == 0:
                return i + 1
        elif ch == ";" and inner_depth == 0:
            return -1
        i += 1
    return -1


def _find_ts_concise_end(code: str, start: int) -> int:
    depth = 0
    i = start
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            if depth == 0:
                return i
            depth -= 1
        elif ch in {";", ","} and depth == 0:
            return i
        elif ch == "\n" and depth == 0:
            j = i + 1
            while j < n and code[j] in " \t":
                j += 1
            if j >= n or code[j] not in {".", "?", ":"}:
                return i
        i += 1
    return n


def _scan_ts_seams(comment_free: str) -> tuple[list[tuple[int, str, int]], list[tuple[int, str, int]]]:
    """Scan TypeScript/JavaScript text for Tauri `invoke<...>("cmd")` and `fetch("/path")` seams."""
    invokes: list[tuple[int, str, int]] = []
    fetches: list[tuple[int, str, int]] = []
    n = len(comment_free)
    arg_re = re.compile(r"\s*([\"'])([A-Za-z_][A-Za-z0-9_]*)\1")
    fetch_arg_re = re.compile(r"\s*([\"'`])(/[^\"'`\s?#)$]+)")

    for m in re.finditer(r"\binvoke\b", comment_free):
        p = m.end()
        while p < n and comment_free[p].isspace():
            p += 1
        if p < n and comment_free[p] == "<":
            p = _ts_skip_balanced_generics(comment_free, p)
            if p < 0:
                continue
            while p < n and comment_free[p].isspace():
                p += 1
        if p < n and comment_free[p] == "(":
            am = arg_re.match(comment_free, p + 1)
            if am:
                line_no = comment_free.count("\n", 0, m.start()) + 1
                invokes.append((m.start(), am.group(2), line_no))

    for m in re.finditer(r"\bfetch\b", comment_free):
        p = m.end()
        while p < n and comment_free[p].isspace():
            p += 1
        if p < n and comment_free[p] == "<":
            p = _ts_skip_balanced_generics(comment_free, p)
            if p < 0:
                continue
            while p < n and comment_free[p].isspace():
                p += 1
        if p < n and comment_free[p] == "(":
            fm = fetch_arg_re.match(comment_free, p + 1)
            if fm:
                line_no = comment_free.count("\n", 0, m.start()) + 1
                fetches.append((m.start(), fm.group(2), line_no))

    return invokes, fetches


def _parse_ts_arrow_after_eq(code: str, eq_pos: int) -> tuple[int, int, int] | None:
    """Parse `(async)? (<...>)? (<params> | ident) (: Ret)? => ({...} | expr)` starting after `=`."""
    n = len(code)
    p = eq_pos + 1
    while p < n and code[p].isspace():
        p += 1
    if code.startswith("async", p) and p + 5 < n and not (code[p + 5].isalnum() or code[p + 5] in {"_", "$"}):
        p += 5
        while p < n and code[p].isspace():
            p += 1
    if p < n and code[p] == "<":
        p = _ts_skip_balanced_generics(code, p)
        if p < 0:
            return None
        while p < n and code[p].isspace():
            p += 1
    if p < n and code[p] == "(":
        p = _ts_skip_balanced_parens(code, p)
        if p < 0:
            return None
    else:
        im = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", code[p:])
        if not im:
            return None
        p += im.end()
    while p < n and code[p].isspace():
        p += 1
    if p < n and code[p] == ":":
        # Skip return type annotation until `=>` at top paren/angle/brace depth
        p += 1
        paren_d = 0
        brace_d = 0
        bracket_d = 0
        angle_d = 0
        found_arrow = False
        limit = min(n, p + 512)
        while p < limit:
            ch = code[p]
            if (
                ch == "="
                and p + 1 < limit
                and code[p + 1] == ">"
                and paren_d == 0
                and brace_d == 0
                and bracket_d == 0
                and angle_d == 0
            ):
                found_arrow = True
                break
            if ch in {";", "\n"} and paren_d == 0 and brace_d == 0 and bracket_d == 0 and angle_d == 0:
                return None
            if ch == "(":
                paren_d += 1
            elif ch == ")" and paren_d > 0:
                paren_d -= 1
            elif ch == "{":
                brace_d += 1
            elif ch == "}" and brace_d > 0:
                brace_d -= 1
            elif ch == "[":
                bracket_d += 1
            elif ch == "]" and bracket_d > 0:
                bracket_d -= 1
            elif ch == "<":
                angle_d += 1
            elif ch == ">" and angle_d > 0:
                angle_d -= 1
            p += 1
        if not found_arrow:
            return None
    if not code.startswith("=>", p):
        return None
    arrow_end = p + 2
    while arrow_end < n and code[arrow_end].isspace():
        arrow_end += 1
    if arrow_end < n and code[arrow_end] == "{":
        return (arrow_end, arrow_end, -1)
    return (-1, arrow_end, _find_ts_concise_end(code, arrow_end))


def _scan_to_top_level_equals(code: str, start: int) -> int:
    """Find `=` on a `const|let|var name (: Type)? =` declaration at zero nesting depth."""
    n = min(len(code), start + 512)
    p = start
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    angle_d = 0
    while p < n:
        ch = code[p]
        if (
            ch == "="
            and p + 1 < n
            and code[p + 1] != ">"
            and paren_d == 0
            and brace_d == 0
            and bracket_d == 0
            and angle_d == 0
        ):
            return p
        if ch in {";", "\n"} and paren_d == 0 and brace_d == 0 and bracket_d == 0 and angle_d == 0:
            return -1
        if ch == "(":
            paren_d += 1
        elif ch == ")" and paren_d > 0:
            paren_d -= 1
        elif ch == "{":
            brace_d += 1
        elif ch == "}" and brace_d > 0:
            brace_d -= 1
        elif ch == "[":
            bracket_d += 1
        elif ch == "]" and bracket_d > 0:
            bracket_d -= 1
        elif ch == "<":
            angle_d += 1
        elif ch == ">" and angle_d > 0:
            angle_d -= 1
        p += 1
    return -1


def _glob_matches(rel: str, include_globs: tuple[str, ...]) -> bool:
    posix = PurePosixPath(rel)
    for raw_pat in include_globs:
        pat = normalize_repo_relative_path(raw_pat)
        if not pat:
            continue
        full_match = getattr(posix, "full_match", None)
        if callable(full_match):
            if full_match(pat):
                return True
        elif posix.match(pat) or fnmatch.fnmatch(rel, pat):
            return True
    return False


def _path_matches_excludes(rel: str, exclude_globs: Sequence[str]) -> bool:
    if not exclude_globs:
        return False
    segs = rel.split("/")
    for raw_pat in exclude_globs:
        pat = raw_pat.strip().replace("\\", "/")
        if not pat:
            continue
        if fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(seg, pat) for seg in segs):
            return True
    return False


def _git_ignored_supplemental(
    root: Path,
    rel_paths: list[str],
) -> set[str]:
    if not rel_paths or not (root / ".git").exists():
        return set()
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--stdin", "-z", "--no-index"],
            input=b"\0".join(os.fsencode(p) for p in rel_paths) + b"\0",
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode not in {0, 1}:
            return set()
        return {os.fsdecode(part) for part in proc.stdout.split(b"\0") if part}
    except OSError, subprocess.SubprocessError:
        return set()


def _discover_supplemental_files(
    root: Path,
    *,
    already_seen: set[str],
    use_gitignore: bool,
    include_globs: tuple[str, ...] | None,
    remaining_budget: int,
) -> list[str]:
    if remaining_budget <= 0:
        return []
    candidates: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d.casefold() not in _WORKSPACE_IGNORED_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if fname.casefold() == ".env" or fname.casefold().startswith(".env."):
                continue
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = normalize_repo_relative_path(full.relative_to(root).as_posix())
            if rel in already_seen:
                continue
            lang = _language_for_path(rel)
            if lang not in {"go", "sql", "proto"}:
                continue
            if include_globs is not None and not _glob_matches(rel, include_globs):
                continue
            candidates.append(rel)
    if use_gitignore and candidates:
        ignored = _git_ignored_supplemental(root, candidates)
        candidates = [c for c in candidates if c not in ignored]
    return candidates[:remaining_budget]


def _find_matching_braces(code: str) -> dict[int, int]:
    stack: list[int] = []
    close_for_open: dict[int, int] = {}
    for idx, ch in enumerate(code):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            close_for_open[stack.pop()] = idx
    return close_for_open


def _collect_body_calls(
    body_code: str,
    ignored: frozenset[str],
    base_line: int,
) -> list[tuple[str | None, str, int]]:
    calls: list[tuple[str | None, str, int]] = []
    for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:::|\.)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", body_code):
        recv, name = m.group(1), m.group(2)
        if name in ignored:
            continue
        call_line = base_line + body_code.count("\n", 0, m.start())
        if recv in {"self", "Self", "this"}:
            calls.append(("self", name, call_line))
        elif "::" in m.group(0):
            calls.append((f"scoped:{recv}", name, call_line))
        else:
            calls.append((f"attr:{recv}", name, call_line))
    for m in re.finditer(r"(?<![A-Za-z0-9_.:])([A-Za-z_][A-Za-z0-9_]*)\s*\(", body_code):
        name = m.group(1)
        if name not in ignored:
            call_line = base_line + body_code.count("\n", 0, m.start())
            calls.append((None, name, call_line))
    return calls


def _resolve_import_candidates(
    src_rel: str,
    src_family: str,
    mod_hint: str,
    file_node_by_rel: dict[str, int],
) -> list[str]:
    clean = normalize_repo_relative_path(mod_hint)
    if not clean:
        return []
    src_dir = normalize_repo_relative_path(Path(src_rel).parent.as_posix())
    if mod_hint.startswith("."):
        raw_joined = normalize_repo_relative_path((Path(src_rel).parent / mod_hint).as_posix())
        bases = [raw_joined, clean]
    else:
        bases = [clean]
        if src_dir:
            bases.append(normalize_repo_relative_path(f"{src_dir}/{clean}"))
        if src_family == "rust":
            bases.append(normalize_repo_relative_path(f"src/{clean}"))
            parts = src_rel.split("/")
            if "src" in parts:
                crate_src = "/".join(parts[: parts.index("src") + 1])
                bases.append(normalize_repo_relative_path(f"{crate_src}/{clean}"))

    suffix_exts = {
        "python": (".py", "/__init__.py", ".pyi"),
        "rust": (".rs", "/mod.rs"),
        "ts_js": (".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.tsx", "/index.js"),
        "go": (".go",),
    }.get(src_family, (".py", ".rs", ".ts", ".js", ".go"))

    hits: list[str] = []
    for base in bases:
        for ext in suffix_exts:
            cand = base if base.endswith(ext) else f"{base}{ext}"
            if cand in file_node_by_rel and cand not in hits:
                hits.append(cand)
        if base in file_node_by_rel and base not in hits:
            hits.append(base)
    if hits:
        return hits

    for ext in suffix_exts:
        cand_suffix = f"/{clean}{ext}" if not clean.endswith(ext) else f"/{clean}"
        suffix_matches = [
            rel
            for rel in file_node_by_rel
            if rel.endswith(cand_suffix) and _family_for_lang(_language_for_path(rel)) == src_family
        ]
        if len(suffix_matches) == 1:
            return suffix_matches
    return []


def build_workspace_hypergraph(
    workspace_root: Path,
    *,
    include_globs: tuple[str, ...] | None = None,
    max_files: int = 2000,
    watcher: Any = None,
    previous_snapshot: SourceSnapshot | None = None,
    exclude_globs: Sequence[str] = (),
) -> HypergraphEngine:
    """Extract a SourceMapper-backed, revision-bound polyglot hypergraph from any repository."""
    mapper = SourceMapper(workspace_root, max_files=max(1, int(max_files)))
    snapshot = mapper.snapshot(previous_snapshot, watcher=watcher)
    source_revision = snapshot.revision

    engine = HypergraphEngine()
    engine.source_snapshot = snapshot
    engine.source_revision = source_revision
    next_node_id = 1
    next_edge_id = 1
    file_node_by_rel: dict[str, int] = {}
    file_contents: dict[str, str] = {}

    skipped_statuses = frozenset({"READ_ERROR", "STAT_ERROR", "UNSAFE_PATH", "SIZE_LIMIT", "BINARY_OR_INVALID_UTF8"})
    for rec in snapshot.files:
        rel = normalize_repo_relative_path(rec.relative_path)
        if include_globs is not None and not _glob_matches(rel, include_globs):
            continue
        if exclude_globs and _path_matches_excludes(rel, exclude_globs):
            continue
        if rec.content_hash is None or rec.extraction_status in skipped_statuses or rec.error is not None:
            continue
        if not _language_for_path(rel):
            continue
        try:
            _, raw_bytes = read_file_beneath_root(mapper.root, rec.relative_path, max_bytes=mapper.max_file_bytes)
            text = raw_bytes.decode("utf-8")
        except SourceFileReadError, OSError, UnicodeDecodeError:
            continue
        file_contents[rel] = text
        fp = int.from_bytes(hashlib.blake2b(raw_bytes, digest_size=8).digest(), "little")
        fid = next_node_id
        next_node_id += 1
        file_node_by_rel[rel] = fid
        engine.upsert_node(
            HypergraphNodeSpec(
                node_id=fid,
                label=rel,
                kind="file",
                summary=f"Source file {rel} ({rec.extraction_status})",
                source_file=rel,
                ast_fingerprint=fp,
                lifecycle_rank=2,
                code_fingerprint=fp,
            )
        )

    supplemental_rels = _discover_supplemental_files(
        mapper.root,
        already_seen=set(file_contents),
        use_gitignore=snapshot.identity.vcs == "git",
        include_globs=include_globs,
        remaining_budget=max(0, mapper.max_files - len(file_contents)),
    )
    for rel in supplemental_rels:
        if exclude_globs and _path_matches_excludes(rel, exclude_globs):
            continue
        try:
            _, raw_bytes = read_file_beneath_root(mapper.root, rel, max_bytes=mapper.max_file_bytes)
            text = raw_bytes.decode("utf-8")
        except SourceFileReadError, OSError, UnicodeDecodeError:
            continue
        file_contents[rel] = text
        fp = int.from_bytes(hashlib.blake2b(raw_bytes, digest_size=8).digest(), "little")
        fid = next_node_id
        next_node_id += 1
        file_node_by_rel[rel] = fid
        engine.upsert_node(
            HypergraphNodeSpec(
                node_id=fid,
                label=rel,
                kind="file",
                summary=f"Source file {rel}",
                source_file=rel,
                ast_fingerprint=fp,
                lifecycle_rank=2,
                code_fingerprint=fp,
            )
        )

    sym_meta: dict[int, dict[str, Any]] = {}
    symbols_by_family_name: dict[tuple[str, str], list[int]] = defaultdict(list)
    symbols_by_file_name: dict[tuple[str, str], list[int]] = defaultdict(list)
    pyo3_rust_fns: dict[str, list[int]] = defaultdict(list)
    pyo3_rust_methods: dict[str, list[int]] = defaultdict(list)
    pymodule_names: set[str] = set()
    py_native_aliases_by_rel: dict[str, set[str]] = defaultdict(set)
    pending_py_module_aliases: list[tuple[str, str, str]] = []
    tauri_rust_cmds: dict[str, list[int]] = defaultdict(list)
    http_py_routes: dict[str, list[int]] = defaultdict(list)
    sql_tables: dict[str, list[int]] = defaultdict(list)

    # (src_sid, receiver, callee_name, src_family, src_rel, src_container, is_test, call_line)
    pending_calls: list[tuple[int, str | None, str, str, str, str | None, bool, int]] = []
    # (src_sid, base_name, src_family, src_rel, cls_line)
    pending_bases: list[tuple[int, str, str, str, int]] = []
    # (src_fid, src_rel, src_family, mod_hint, imp_line)
    pending_imports: list[tuple[int, str, str, str, int]] = []
    # (src_sid, name_or_path, call_line, src_rel)
    pending_tauri_invokes: list[tuple[int, str, int, str]] = []
    pending_http_fetches: list[tuple[int, str, int, str]] = []
    pending_sql_refs: list[tuple[int, str, int, str]] = []

    def _register_symbol(
        *,
        fid: int,
        rel: str,
        lang: str,
        name: str,
        summary: str,
        ast_fp: int,
        file_fp: int | None,
        line_no: int = 1,
        container: str | None = None,
        parent_sid: int | None = None,
        is_test: bool = False,
    ) -> int:
        nonlocal next_node_id, next_edge_id
        sid = next_node_id
        next_node_id += 1
        family = _family_for_lang(lang)
        engine.upsert_node(
            HypergraphNodeSpec(
                node_id=sid,
                label=name,
                kind="symbol",
                summary=summary[:240],
                source_file=rel,
                ast_fingerprint=ast_fp,
                lifecycle_rank=3,
                code_fingerprint=file_fp,
            )
        )
        sym_meta[sid] = {
            "rel": rel,
            "lang": lang,
            "family": family,
            "name": name,
            "container": container,
            "is_test": is_test,
        }
        symbols_by_family_name[(family, name)].append(sid)
        symbols_by_file_name[(rel, name)].append(sid)
        loc = f"{rel}:{max(1, line_no)}"
        engine.upsert_edge(
            HypergraphEdgeSpec(
                hyperedge_id=next_edge_id,
                relation="defines",
                sources=(fid,),
                targets=(sid,),
                provenance="EXTRACTED",
                confidence=1.0,
                weight=1.0,
                source_location=loc,
                source_revision=source_revision,
            )
        )
        next_edge_id += 1
        if parent_sid is not None and parent_sid != sid:
            engine.upsert_edge(
                HypergraphEdgeSpec(
                    hyperedge_id=next_edge_id,
                    relation="has_method",
                    sources=(parent_sid,),
                    targets=(sid,),
                    provenance="EXTRACTED",
                    confidence=1.0,
                    weight=0.95,
                    source_location=loc,
                    source_revision=source_revision,
                )
            )
            next_edge_id += 1
        return sid

    for rel, text in sorted(file_contents.items()):
        fid = file_node_by_rel[rel]
        file_fp = engine.nodes[fid].code_fingerprint
        lang = _language_for_path(rel)
        family = _family_for_lang(lang)
        is_test_file = (
            Path(rel).name.startswith("test_")
            or Path(rel).name.endswith("_test.py")
            or Path(rel).name.endswith("_test.go")
            or ".test." in Path(rel).name
            or ".spec." in Path(rel).name
            or "/tests/" in f"/{rel}"
        )

        if lang == "python":
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError:
                continue

            for recv, cname, cline in _extract_py_calls_in_scope(tree, default_line=1):
                pending_calls.append((fid, recv, cname, family, rel, None, is_test_file, cline))

            py_work: list[tuple[list[ast.stmt], int | None, str | None]] = [(tree.body, None, None)]
            while py_work:
                stmts, parent_cls_sid, parent_cls_name = py_work.pop()
                for node in stmts:
                    if isinstance(node, ast.Import):
                        imp_line = int(node.lineno)
                        for alias in node.names:
                            pending_imports.append((fid, rel, family, alias.name.replace(".", "/"), imp_line))
                            local_alias = alias.asname or alias.name.split(".")[0]
                            pending_py_module_aliases.append((rel, local_alias, alias.name.split(".")[-1]))
                    elif isinstance(node, ast.ImportFrom):
                        imp_line = int(node.lineno)
                        if node.module:
                            prefix = (
                                "../" * max(0, node.level - 1) if node.level > 1 else ("./" if node.level == 1 else "")
                            )
                            pending_imports.append(
                                (fid, rel, family, f"{prefix}{node.module.replace('.', '/')}", imp_line)
                            )
                            mod_leaf = node.module.split(".")[-1]
                            for alias in node.names:
                                local_alias = alias.asname or alias.name
                                if alias.name != "*":
                                    pending_py_module_aliases.append((rel, local_alias, alias.name))
                                    pending_py_module_aliases.append((rel, local_alias, mod_leaf))
                        elif node.level > 0:
                            prefix = "../" * max(0, node.level - 1) if node.level > 1 else "./"
                            for alias in node.names:
                                if alias.name != "*":
                                    pending_imports.append((fid, rel, family, f"{prefix}{alias.name}", imp_line))
                                    pending_py_module_aliases.append((rel, alias.asname or alias.name, alias.name))
                    elif isinstance(node, ast.ClassDef):
                        doc = ast.get_docstring(node) or ""
                        end_l = getattr(node, "end_lineno", node.lineno) or node.lineno
                        ast_fp = int.from_bytes(
                            hashlib.blake2b(
                                ast.dump(node, include_attributes=False).encode("utf-8"), digest_size=8
                            ).digest(),
                            "little",
                        )
                        summary = f"class {node.name} @L{node.lineno}-L{end_l}" + (f" | {doc}" if doc else "")
                        cls_sid = _register_symbol(
                            fid=fid,
                            rel=rel,
                            lang="python",
                            name=node.name,
                            summary=summary,
                            ast_fp=ast_fp,
                            file_fp=file_fp,
                            line_no=int(node.lineno),
                            container=parent_cls_name,
                            parent_sid=parent_cls_sid,
                        )
                        pending_bases.extend(
                            (cls_sid, base.id, "python", rel, int(node.lineno))
                            for base in node.bases
                            if isinstance(base, ast.Name)
                        )
                        py_work.append((node.body, cls_sid, node.name))
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        doc = ast.get_docstring(node) or ""
                        end_l = getattr(node, "end_lineno", node.lineno) or node.lineno
                        ast_fp = int.from_bytes(
                            hashlib.blake2b(
                                ast.dump(node, include_attributes=False).encode("utf-8"), digest_size=8
                            ).digest(),
                            "little",
                        )
                        prefix = f"{parent_cls_name}." if parent_cls_name else ""
                        summary = f"def {prefix}{node.name} @L{node.lineno}-L{end_l}" + (f" | {doc}" if doc else "")
                        is_test = is_test_file or node.name.startswith("test_")
                        fn_sid = _register_symbol(
                            fid=fid,
                            rel=rel,
                            lang="python",
                            name=node.name,
                            summary=summary,
                            ast_fp=ast_fp,
                            file_fp=file_fp,
                            line_no=int(node.lineno),
                            container=parent_cls_name,
                            parent_sid=parent_cls_sid,
                            is_test=is_test,
                        )
                        for dec in node.decorator_list:
                            if isinstance(dec, ast.Call) and dec.args:
                                arg0 = dec.args[0]
                                if (
                                    isinstance(arg0, ast.Constant)
                                    and isinstance(arg0.value, str)
                                    and arg0.value.startswith("/")
                                ):
                                    http_py_routes[arg0.value].append(fn_sid)
                        pending_calls.extend(
                            (fn_sid, recv, cname, family, rel, parent_cls_name, is_test, cline)
                            for recv, cname, cline in _extract_py_calls_in_scope(node, default_line=int(node.lineno))
                        )
                        fn_text = ast.unparse(node) if hasattr(ast, "unparse") else ""
                        pending_sql_refs.extend(
                            (fn_sid, tbl_m.group(1).casefold(), int(node.lineno), rel)
                            for tbl_m in re.finditer(
                                r"\b(?:FROM|INTO|JOIN|UPDATE|TABLE)\s+([A-Za-z_][A-Za-z0-9_]*)",
                                fn_text,
                                re.IGNORECASE,
                            )
                        )

        elif lang == "rust":
            code = _mask_comments_and_strings(text, language="rust")
            close_for_open = _find_matching_braces(code)

            type_sids: dict[str, int] = {}
            for m in re.finditer(r"\b(struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)", code):
                kind_kw, sym_name = m.group(1), m.group(2)
                line_no = code.count("\n", 0, m.start()) + 1
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::{sym_name}:{line_no}".encode(), digest_size=8).digest(), "little"
                )
                tsid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang="rust",
                    name=sym_name,
                    summary=f"Rust {kind_kw} {sym_name} @L{line_no} in {rel}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                )
                type_sids[sym_name] = tsid

            impl_spans: list[tuple[int, int, str, int | None]] = []
            pymethods_spans: list[tuple[int, int]] = []
            for m in re.finditer(
                r"\bimpl(?:<[^>\n{}]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_:]*\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)", code
            ):
                impl_owner = m.group(1)
                open_pos = code.find("{", m.end())
                if open_pos >= 0 and open_pos in close_for_open:
                    close_pos = close_for_open[open_pos]
                    impl_spans.append((open_pos, close_pos, impl_owner, type_sids.get(impl_owner)))
                    impl_attrs = _extract_rust_preceding_attrs(text, m.start())
                    if any("pymethods" in a for a in impl_attrs):
                        pymethods_spans.append((open_pos, close_pos))

            for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", code):
                sym_name = m.group(1)
                start_pos = m.start()
                line_no = code.count("\n", 0, start_pos) + 1
                fn_attrs = _extract_rust_preceding_attrs(text, start_pos)
                in_pymethods = any(op < start_pos < cl for op, cl in pymethods_spans)
                is_pymodule = any("pymodule" in a for a in fn_attrs)
                if is_pymodule:
                    pymod_name = sym_name
                    for attr in fn_attrs:
                        if "pyo3(" in attr:
                            nm = re.search(r'\bname\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)"', attr)
                            if nm:
                                pymod_name = nm.group(1)
                                break
                    pymodule_names.add(pymod_name.casefold())
                is_pyfunction = any("pyfunction" in a for a in fn_attrs)
                is_pymethod = in_pymethods or any("pymethods" in a for a in fn_attrs)
                is_tauri = any("tauri::command" in a for a in fn_attrs)
                is_test = (
                    is_test_file
                    or sym_name.startswith("test_")
                    or any("#[test]" in a or "::test]" in a for a in fn_attrs)
                )

                owner_name: str | None = None
                owner_sid: int | None = None
                best_len = 1 << 60
                for op, cl, oname, osid in impl_spans:
                    if op < start_pos < cl and (cl - op) < best_len:
                        best_len = cl - op
                        owner_name = oname
                        owner_sid = osid

                paren_d = 0
                bracket_d = 0
                idx = m.end()
                body_open: int | None = None
                while idx < len(code):
                    ch = code[idx]
                    if ch == "(":
                        paren_d += 1
                    elif ch == ")" and paren_d > 0:
                        paren_d -= 1
                    elif ch == "[":
                        bracket_d += 1
                    elif ch == "]" and bracket_d > 0:
                        bracket_d -= 1
                    elif paren_d == 0 and bracket_d == 0:
                        if ch == "{":
                            body_open = idx
                            break
                        if ch == ";":
                            break
                    idx += 1
                end_pos = (
                    close_for_open[body_open] if body_open is not None and body_open in close_for_open else start_pos
                )
                end_line = code.count("\n", 0, end_pos) + 1
                sym_fp = int.from_bytes(
                    hashlib.blake2b(
                        f"{rel}::{owner_name or ''}::{sym_name}:{line_no}".encode(), digest_size=8
                    ).digest(),
                    "little",
                )
                prefix = f"{owner_name}::" if owner_name else ""
                sid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang="rust",
                    name=sym_name,
                    summary=f"Rust fn {prefix}{sym_name} @L{line_no}-L{end_line} in {rel}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                    container=owner_name,
                    parent_sid=owner_sid,
                    is_test=is_test,
                )
                if is_pyfunction or is_pymethod:
                    target_map = pyo3_rust_fns if is_pyfunction else pyo3_rust_methods
                    target_map[sym_name].append(sid)
                    for attr in fn_attrs:
                        if "pyo3(" in attr:
                            nm = re.search(r'\bname\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)"', attr)
                            if nm and nm.group(1) != sym_name:
                                target_map[nm.group(1)].append(sid)
                if is_tauri:
                    tauri_rust_cmds[sym_name].append(sid)
                if body_open is not None and body_open in close_for_open:
                    body_line = code.count("\n", 0, body_open) + 1
                    body_code = code[body_open + 1 : close_for_open[body_open]]
                    pending_calls.extend(
                        (sid, recv, cname, family, rel, owner_name, is_test, cline)
                        for recv, cname, cline in _collect_body_calls(body_code, _RUST_CALL_IGNORED, body_line)
                    )

            for um in re.finditer(r"\buse\s+(?:crate|self|super)::([A-Za-z0-9_:]+)", code):
                mod_path = "/".join(um.group(1).split("::")[:3])
                if mod_path:
                    imp_line = code.count("\n", 0, um.start()) + 1
                    pending_imports.append((fid, rel, family, mod_path, imp_line))
            for mm in re.finditer(r"(?:^|[;\n])\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", code):
                imp_line = code.count("\n", 0, mm.start()) + 1
                pending_imports.append((fid, rel, family, f"./{mm.group(1)}", imp_line))

        elif lang in {"typescript", "javascript"}:
            code = _mask_comments_and_strings(text, language=lang)
            comment_free = _mask_comments_only(text, language=lang)
            close_for_open = _find_matching_braces(code)

            depth = 0
            brace_pos: list[int] = []
            brace_depths: list[int] = []
            for idx, ch in enumerate(code):
                if ch == "{":
                    depth += 1
                    brace_pos.append(idx)
                    brace_depths.append(depth)
                elif ch == "}":
                    depth = max(0, depth - 1)
                    brace_pos.append(idx)
                    brace_depths.append(depth)

            class_spans: list[tuple[int, int, int, str, int]] = []
            for m in re.finditer(r"\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)", code):
                cname = m.group(1)
                line_no = code.count("\n", 0, m.start()) + 1
                open_pos = code.find("{", m.end())
                end_line = code.count("\n", 0, close_for_open.get(open_pos, m.end())) + 1 if open_pos >= 0 else line_no
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::class::{cname}:{line_no}".encode(), digest_size=8).digest(), "little"
                )
                csid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang=lang,
                    name=cname,
                    summary=f"{lang} class {cname} @L{line_no}-L{end_line}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                )
                if open_pos >= 0 and open_pos in close_for_open:
                    class_spans.append(
                        (
                            open_pos,
                            close_for_open[open_pos],
                            _depth_from_brace_list(brace_pos, brace_depths, open_pos) + 1,
                            cname,
                            csid,
                        )
                    )

            ts_body_spans: list[tuple[int, int, int]] = []
            for m in re.finditer(r"\bfunction\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)", code):
                fname = m.group(1)
                line_no = code.count("\n", 0, m.start()) + 1
                open_pos = code.find("{", m.end())
                close_pos = close_for_open.get(open_pos, m.end()) if open_pos >= 0 else m.end()
                end_line = code.count("\n", 0, close_pos) + 1
                is_test = is_test_file or fname.startswith("test")
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::fn::{fname}:{line_no}".encode(), digest_size=8).digest(), "little"
                )
                fsid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang=lang,
                    name=fname,
                    summary=f"{lang} function {fname} @L{line_no}-L{end_line}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                    is_test=is_test,
                )
                if open_pos >= 0 and open_pos in close_for_open:
                    ts_body_spans.append((open_pos, close_pos, fsid))
                    body_line = code.count("\n", 0, open_pos) + 1
                    pending_calls.extend(
                        (fsid, recv, cname, family, rel, None, is_test, cline)
                        for recv, cname, cline in _collect_body_calls(
                            code[open_pos + 1 : close_pos], _TS_CALL_IGNORED, body_line
                        )
                    )

            method_re = re.compile(
                r"(?m)^[ \t]*(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*"
                r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>\n]*>)?\s*\([^;\n]*\)\s*(?::\s*[^={\n]+)?\s*\{"
            )
            prop_arrow_re = re.compile(r"(?m)^[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)\s*:")

            for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", code):
                if _depth_from_brace_list(brace_pos, brace_depths, m.start()) > 0:
                    continue
                decl_name = m.group(1)
                eq_pos = _scan_to_top_level_equals(code, m.end())
                if eq_pos < 0:
                    continue
                arrow_info = _parse_ts_arrow_after_eq(code, eq_pos)
                if arrow_info is not None:
                    open_pos, body_start, concise_end = arrow_info
                    close_pos = (
                        close_for_open.get(open_pos, open_pos)
                        if open_pos >= 0 and open_pos in close_for_open
                        else concise_end
                    )
                    line_no = code.count("\n", 0, m.start()) + 1
                    end_line = code.count("\n", 0, max(m.end(), close_pos)) + 1
                    sym_fp = int.from_bytes(
                        hashlib.blake2b(f"{rel}::arrow::{decl_name}:{line_no}".encode(), digest_size=8).digest(),
                        "little",
                    )
                    fsid = _register_symbol(
                        fid=fid,
                        rel=rel,
                        lang=lang,
                        name=decl_name,
                        summary=f"{lang} arrow {decl_name} @L{line_no}-L{end_line}",
                        ast_fp=sym_fp,
                        file_fp=file_fp,
                        line_no=line_no,
                        is_test=is_test_file,
                    )
                    if close_pos > body_start:
                        ts_body_spans.append((body_start, close_pos, fsid))
                        body_line = code.count("\n", 0, body_start) + 1
                        pending_calls.extend(
                            (fsid, recv, cname, family, rel, None, is_test_file, cline)
                            for recv, cname, cline in _collect_body_calls(
                                code[body_start:close_pos], _TS_CALL_IGNORED, body_line
                            )
                        )
                    continue

                # Top-level object literal `const api = { async method() { ... }, arrow: () => ... }`
                after_eq = eq_pos + 1
                while after_eq < len(code) and code[after_eq].isspace():
                    after_eq += 1
                if after_eq < len(code) and code[after_eq] == "{" and after_eq in close_for_open:
                    obj_open = after_eq
                    obj_close = close_for_open[obj_open]
                    obj_depth = _depth_from_brace_list(brace_pos, brace_depths, obj_open) + 1
                    seen_prop_lines: set[int] = set()
                    for mm in method_re.finditer(code, obj_open + 1, obj_close):
                        mname = mm.group(1)
                        if (
                            mname in _TS_CALL_IGNORED
                            or _depth_from_brace_list(brace_pos, brace_depths, mm.start()) != obj_depth
                        ):
                            continue
                        open_pos = mm.end() - 1
                        close_pos = close_for_open.get(open_pos, mm.end())
                        line_no = code.count("\n", 0, mm.start()) + 1
                        end_line = code.count("\n", 0, close_pos) + 1
                        seen_prop_lines.add(line_no)
                        sym_fp = int.from_bytes(
                            hashlib.blake2b(f"{rel}::{decl_name}.{mname}:{line_no}".encode(), digest_size=8).digest(),
                            "little",
                        )
                        msid = _register_symbol(
                            fid=fid,
                            rel=rel,
                            lang=lang,
                            name=mname,
                            summary=f"{lang} method {decl_name}.{mname} @L{line_no}-L{end_line}",
                            ast_fp=sym_fp,
                            file_fp=file_fp,
                            line_no=line_no,
                            container=decl_name,
                            is_test=is_test_file,
                        )
                        if open_pos in close_for_open:
                            ts_body_spans.append((open_pos, close_pos, msid))
                            body_line = code.count("\n", 0, open_pos) + 1
                            pending_calls.extend(
                                (msid, recv, cname, family, rel, decl_name, is_test_file, cline)
                                for recv, cname, cline in _collect_body_calls(
                                    code[open_pos + 1 : close_pos], _TS_CALL_IGNORED, body_line
                                )
                            )
                    for pm in prop_arrow_re.finditer(code, obj_open + 1, obj_close):
                        pname = pm.group(1)
                        if (
                            pname in _TS_CALL_IGNORED
                            or _depth_from_brace_list(brace_pos, brace_depths, pm.start()) != obj_depth
                        ):
                            continue
                        line_no = code.count("\n", 0, pm.start()) + 1
                        if line_no in seen_prop_lines:
                            continue
                        arrow_info = _parse_ts_arrow_after_eq(code, pm.end() - 1)
                        if arrow_info is None:
                            continue
                        open_pos, body_start, concise_end = arrow_info
                        close_pos = (
                            close_for_open.get(open_pos, open_pos)
                            if open_pos >= 0 and open_pos in close_for_open
                            else concise_end
                        )
                        end_line = code.count("\n", 0, max(pm.end(), close_pos)) + 1
                        sym_fp = int.from_bytes(
                            hashlib.blake2b(f"{rel}::{decl_name}.{pname}:{line_no}".encode(), digest_size=8).digest(),
                            "little",
                        )
                        msid = _register_symbol(
                            fid=fid,
                            rel=rel,
                            lang=lang,
                            name=pname,
                            summary=f"{lang} method {decl_name}.{pname} @L{line_no}-L{end_line}",
                            ast_fp=sym_fp,
                            file_fp=file_fp,
                            line_no=line_no,
                            container=decl_name,
                            is_test=is_test_file,
                        )
                        if close_pos > body_start:
                            ts_body_spans.append((body_start, close_pos, msid))
                            body_line = code.count("\n", 0, body_start) + 1
                            pending_calls.extend(
                                (msid, recv, cname, family, rel, decl_name, is_test_file, cline)
                                for recv, cname, cline in _collect_body_calls(
                                    code[body_start:close_pos], _TS_CALL_IGNORED, body_line
                                )
                            )

            for op, cl, bdepth, cls_name, cls_sid in class_spans:
                for mm in method_re.finditer(code, op + 1, cl):
                    mname = mm.group(1)
                    if (
                        mname in _TS_CALL_IGNORED
                        or _depth_from_brace_list(brace_pos, brace_depths, mm.start()) != bdepth
                    ):
                        continue
                    open_pos = mm.end() - 1
                    close_pos = close_for_open.get(open_pos, mm.end())
                    line_no = code.count("\n", 0, mm.start()) + 1
                    end_line = code.count("\n", 0, close_pos) + 1
                    sym_fp = int.from_bytes(
                        hashlib.blake2b(f"{rel}::{cls_name}.{mname}:{line_no}".encode(), digest_size=8).digest(),
                        "little",
                    )
                    msid = _register_symbol(
                        fid=fid,
                        rel=rel,
                        lang=lang,
                        name=mname,
                        summary=f"{lang} method {cls_name}.{mname} @L{line_no}-L{end_line}",
                        ast_fp=sym_fp,
                        file_fp=file_fp,
                        line_no=line_no,
                        container=cls_name,
                        parent_sid=cls_sid,
                        is_test=is_test_file,
                    )
                    if open_pos in close_for_open:
                        ts_body_spans.append((open_pos, close_pos, msid))
                        body_line = code.count("\n", 0, open_pos) + 1
                        for recv, cname, cline in _collect_body_calls(
                            code[open_pos + 1 : close_pos], _TS_CALL_IGNORED, body_line
                        ):
                            pending_calls.append((msid, recv, cname, family, rel, cls_name, is_test_file, cline))

            invokes, fetches = _scan_ts_seams(comment_free)

            def _owner_sid_for_pos(
                pos: int, _spans: list[tuple[int, int, int]] = ts_body_spans, _fid: int = fid
            ) -> int:
                best_sid = _fid
                best_width = 1 << 60
                for s_pos, e_pos, sym_id in _spans:
                    if s_pos <= pos <= e_pos and (e_pos - s_pos) < best_width:
                        best_width = e_pos - s_pos
                        best_sid = sym_id
                return best_sid

            for pos, cmd_name, inv_line in invokes:
                pending_tauri_invokes.append((_owner_sid_for_pos(pos), cmd_name, inv_line, rel))
            for pos, route_path, fetch_line in fetches:
                pending_http_fetches.append((_owner_sid_for_pos(pos), route_path, fetch_line, rel))

            for im in re.finditer(r"(?:\bfrom|\brequire\s*\(|\bimport)\s*[\"']([^\"'\n]+)[\"']", comment_free):
                imp_line = comment_free.count("\n", 0, im.start()) + 1
                pending_imports.append((fid, rel, family, im.group(1), imp_line))

        elif lang == "go":
            code = _mask_comments_and_strings(text, language="go")
            close_for_open = _find_matching_braces(code)
            go_types: dict[str, int] = {}
            for m in re.finditer(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b", code):
                tname = m.group(1)
                line_no = code.count("\n", 0, m.start()) + 1
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::type::{tname}:{line_no}".encode(), digest_size=8).digest(), "little"
                )
                go_types[tname] = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang="go",
                    name=tname,
                    summary=f"Go type {tname} @L{line_no}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                )
            for m in re.finditer(
                r"\bfunc\s+(?:\([^)]*\*?([A-Za-z_][A-Za-z0-9_]*)\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", code
            ):
                recv_type, fname = m.group(1), m.group(2)
                line_no = code.count("\n", 0, m.start()) + 1
                open_pos = code.find("{", m.end())
                close_pos = close_for_open.get(open_pos, m.end()) if open_pos >= 0 else m.end()
                end_line = code.count("\n", 0, close_pos) + 1
                is_test = is_test_file or fname.startswith("Test")
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::{recv_type or ''}::{fname}:{line_no}".encode(), digest_size=8).digest(),
                    "little",
                )
                fsid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang="go",
                    name=fname,
                    summary=f"Go func {fname} @L{line_no}-L{end_line}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                    container=recv_type,
                    parent_sid=go_types.get(recv_type) if recv_type else None,
                    is_test=is_test,
                )
                if open_pos >= 0 and open_pos in close_for_open:
                    body_line = code.count("\n", 0, open_pos) + 1
                    for recv, cname, cline in _collect_body_calls(
                        code[open_pos + 1 : close_pos], _GO_CALL_IGNORED, body_line
                    ):
                        pending_calls.append((fsid, recv, cname, family, rel, recv_type, is_test, cline))

        elif lang == "sql":
            for m in re.finditer(
                r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)",
                text,
                re.IGNORECASE,
            ):
                tname = m.group(1)
                line_no = text.count("\n", 0, m.start()) + 1
                sym_fp = int.from_bytes(
                    hashlib.blake2b(f"{rel}::sql::{tname}:{line_no}".encode(), digest_size=8).digest(), "little"
                )
                tsid = _register_symbol(
                    fid=fid,
                    rel=rel,
                    lang="sql",
                    name=tname,
                    summary=f"SQL table {tname} @L{line_no} in {rel}",
                    ast_fp=sym_fp,
                    file_fp=file_fp,
                    line_no=line_no,
                )
                sql_tables[tname.casefold()].append(tsid)

    seen_edges: set[tuple[int, int, str]] = set()

    def _emit_edge(
        src_id: int,
        tgt_id: int,
        relation: str,
        *,
        provenance: ProvenanceKind = "EXTRACTED",
        confidence: float = 1.0,
        weight: float = 0.90,
        source_location: str | None = None,
    ) -> None:
        nonlocal next_edge_id
        if src_id == tgt_id or (src_id, tgt_id, relation) in seen_edges:
            return
        seen_edges.add((src_id, tgt_id, relation))
        engine.upsert_edge(
            HypergraphEdgeSpec(
                hyperedge_id=next_edge_id,
                relation=relation,
                sources=(src_id,),
                targets=(tgt_id,),
                provenance=provenance,
                confidence=confidence,
                weight=weight,
                source_location=source_location,
                source_revision=source_revision,
            )
        )
        next_edge_id += 1

    # 1. Resolve file imports first so call resolution uses exact import edges
    imported_files_by_rel: dict[str, set[str]] = defaultdict(set)
    for src_fid, src_rel, src_family, mod_hint, imp_line in pending_imports:
        for tgt_rel in _resolve_import_candidates(src_rel, src_family, mod_hint, file_node_by_rel):
            tgt_fid = file_node_by_rel[tgt_rel]
            imported_files_by_rel[src_rel].add(tgt_rel)
            _emit_edge(
                src_fid,
                tgt_fid,
                "imports",
                provenance="EXTRACTED",
                confidence=1.0,
                weight=0.90,
                source_location=f"{src_rel}:{imp_line}",
            )

    # 2. Inheritance edges (same language family)
    for src_sid, base_name, src_family, src_rel, cls_line in pending_bases:
        cands = symbols_by_family_name.get((src_family, base_name), ())
        for tgt_sid in cands[:4]:
            _emit_edge(
                src_sid,
                tgt_sid,
                "inherits",
                provenance="EXTRACTED",
                confidence=1.0,
                weight=0.95,
                source_location=f"{src_rel}:{cls_line}",
            )

    for rel, local_alias, mod_leaf in pending_py_module_aliases:
        if mod_leaf.casefold() in pymodule_names:
            py_native_aliases_by_rel[rel].add(local_alias.casefold())

    # 3. Scoped intra-language call resolution + PyO3 seams + tested_by
    for src_sid, receiver, callee_name, src_family, src_rel, src_container, src_is_test, call_line in pending_calls:
        call_loc = f"{src_rel}:{call_line}"
        if src_family == "python" and (callee_name in pyo3_rust_fns or callee_name in pyo3_rust_methods):
            matched_rust_sids: list[int] | None = None
            if receiver is None and callee_name in pyo3_rust_fns:
                matched_rust_sids = pyo3_rust_fns[callee_name]
            elif receiver is not None and receiver.startswith(("attr:", "getattr:")):
                recv_kind, recv_chain = receiver.split(":", 1)
                recv_low = recv_chain.casefold()
                recv_parts = {p for p in recv_low.split(".") if p and p != "*"}
                native_aliases = py_native_aliases_by_rel.get(src_rel, set())
                is_native_recv = (
                    any(pm in recv_low for pm in pymodule_names)
                    or bool(recv_parts & native_aliases)
                    or any(tok in recv_low for tok in ("_native", "native", "rust", "ffi", "pyo3", "nerve"))
                )
                if callee_name in pyo3_rust_fns and (
                    is_native_recv
                    or callee_name.startswith("aegis_")
                    or (recv_kind == "getattr" and callee_name not in _PY_GENERIC_ATTR_NAMES)
                ):
                    matched_rust_sids = pyo3_rust_fns[callee_name]
                elif (
                    callee_name in pyo3_rust_methods
                    and is_native_recv
                    and (callee_name.startswith("aegis_") or callee_name not in _PY_GENERIC_ATTR_NAMES)
                ):
                    matched_rust_sids = pyo3_rust_methods[callee_name]

            if matched_rust_sids:
                for rsid in matched_rust_sids:
                    _emit_edge(
                        src_sid,
                        rsid,
                        "calls_pyo3_seam",
                        provenance="EXTRACTED",
                        confidence=0.96,
                        weight=0.95,
                        source_location=call_loc,
                    )
                    if src_is_test:
                        _emit_edge(
                            rsid,
                            src_sid,
                            "tested_by",
                            provenance="EXTRACTED",
                            confidence=0.90,
                            weight=0.85,
                            source_location=call_loc,
                        )
                continue
        if receiver is not None and receiver.startswith("getattr:"):
            continue

        cands = [tid for tid in symbols_by_family_name.get((src_family, callee_name), ()) if tid != src_sid]
        if not cands:
            continue

        is_attr_noise = receiver is not None and receiver.startswith("attr:") and callee_name in _COMMON_METHOD_NOISE
        imported_rels = imported_files_by_rel.get(src_rel, set())
        src_parts = src_rel.split("/")[:-1]

        scored: list[tuple[int, int, int]] = []
        for tid in cands:
            meta = sym_meta[tid]
            tgt_rel = str(meta["rel"])
            tgt_container = meta["container"]
            if receiver == "self" and tgt_rel == src_rel and src_container and tgt_container == src_container:
                tier = 0
            elif receiver and receiver.startswith("scoped:") and tgt_container == receiver.split(":", 1)[1]:
                tier = 1
            elif tgt_rel == src_rel and not is_attr_noise:
                tier = 2
            elif tgt_rel in imported_rels:
                tier = 3
            elif not is_attr_noise:
                tier = 4
            else:
                continue
            tgt_parts = tgt_rel.split("/")[:-1]
            common_prefix = 0
            for a, b in zip(src_parts, tgt_parts, strict=False):
                if a == b:
                    common_prefix += 1
                else:
                    break
            scored.append((tier, -common_prefix, tid))

        if not scored:
            continue
        scored.sort()
        best_tier = scored[0][0]
        top_matches = [tid for tier, _, tid in scored if tier == best_tier]
        if best_tier <= 3 or len(cands) == 1:
            chosen = top_matches[:4]
            prov: ProvenanceKind = "EXTRACTED" if best_tier <= 3 or len(chosen) == 1 else "INFERRED"
            conf = 0.96 if best_tier <= 1 else 0.92 if best_tier <= 3 else 0.88
        else:
            chosen = top_matches[:4]
            prov = "INFERRED"
            conf = round(max(0.45, 0.75 / len(chosen)), 3)

        for tgt_sid in chosen:
            _emit_edge(
                src_sid,
                tgt_sid,
                "calls",
                provenance=prov,
                confidence=conf,
                weight=0.85,
                source_location=call_loc,
            )
            if src_is_test and not sym_meta[tgt_sid]["is_test"]:
                _emit_edge(
                    tgt_sid,
                    src_sid,
                    "tested_by",
                    provenance=prov,
                    confidence=conf,
                    weight=0.85,
                    source_location=call_loc,
                )

    # 4. Tauri / HTTP / SQL seams
    for src_sid, cmd_name, call_line, src_rel in pending_tauri_invokes:
        for rsid in tauri_rust_cmds.get(cmd_name, ()):
            _emit_edge(
                src_sid,
                rsid,
                "calls_tauri_seam",
                provenance="EXTRACTED",
                confidence=0.95,
                weight=0.92,
                source_location=f"{src_rel}:{call_line}",
            )
    for src_sid, path, call_line, src_rel in pending_http_fetches:
        for rsid in http_py_routes.get(path, ()):
            _emit_edge(
                src_sid,
                rsid,
                "calls_http_seam",
                provenance="EXTRACTED",
                confidence=0.90,
                weight=0.88,
                source_location=f"{src_rel}:{call_line}",
            )
    for src_sid, tbl_name, call_line, src_rel in pending_sql_refs:
        for tsid in sql_tables.get(tbl_name, ()):
            _emit_edge(
                src_sid,
                tsid,
                "queries_table",
                provenance="INFERRED",
                confidence=0.85,
                weight=0.80,
                source_location=f"{src_rel}:{call_line}",
            )

    return engine


def refresh_workspace_hypergraph(
    engine: HypergraphEngine,
    workspace_root: Path,
    *,
    include_globs: tuple[str, ...] | None = None,
    max_files: int = 2000,
    watcher: Any = None,
) -> HypergraphEngine:
    """Re-index workspace via SourceMapper and purge deleted/edited/unreadable stale symbols."""
    prev_keys_by_nid = {nid: (node.kind, node.source_file or "", node.label) for nid, node in engine.nodes.items()}
    prev_reflects = {prev_keys_by_nid[nid]: rec for nid, rec in engine.reflections.items() if nid in prev_keys_by_nid}
    fresh = build_workspace_hypergraph(
        workspace_root,
        include_globs=include_globs,
        max_files=max_files,
        watcher=watcher,
        previous_snapshot=engine.source_snapshot if isinstance(engine.source_snapshot, SourceSnapshot) else None,
    )
    engine.close_native_session()
    engine.nodes = fresh.nodes
    engine.hyperedges = fresh.hyperedges
    engine.source_snapshot = fresh.source_snapshot
    engine.source_revision = fresh.source_revision
    engine.reflections = {
        nid: prev_reflects[(node.kind, node.source_file or "", node.label)]
        for nid, node in fresh.nodes.items()
        if (node.kind, node.source_file or "", node.label) in prev_reflects
    }
    engine._bump_version()
    return engine


def native_graph_core_query(
    workspace_root: Path,
    query: str,
    *,
    top_k: int = 12,
) -> dict[str, Any]:
    """Query the Rust `aegis-graph-core` engine directly when available, else Python hypergraph."""
    resolved = workspace_root.expanduser().resolve()
    bounded_k = max(1, min(256, int(top_k)))
    try:
        try:
            import aegis_nerve  # type: ignore[import-not-found]
        except ImportError:
            from . import aegis_nerve  # type: ignore[attr-defined]
        fn = getattr(cast(object, aegis_nerve), "aegis_graph_core_query_json", None)
        if callable(fn):
            raw = fn(str(resolved), str(query), bounded_k)
            if isinstance(raw, (str, bytes, bytearray)):
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return {"backend": "aegis-graph-core", **cast(dict[str, Any], parsed)}
    except Exception:
        pass
    engine = build_workspace_hypergraph(resolved)
    report = engine.analyze(
        deduplicate=False,
        cluster_leiden=False,
        query=query,
        top_k=bounded_k,
        prefer_native=False,
    )
    raw_hits = report.get("retrieval_hits", ())
    hits: list[dict[str, Any]] = []
    if isinstance(raw_hits, list):
        for item in cast(list[dict[str, Any]], raw_hits):
            raw_nid = item.get("node_id")
            nid = int(raw_nid) if isinstance(raw_nid, int) else -1
            node = engine.nodes.get(nid)
            hits.append(
                {
                    "sym_id": nid,
                    "qualname": str(item.get("label", "")),
                    "file_path": (node.source_file or "") if node is not None else "",
                    "fused_score": float(item.get("fused_score", 0.0)),
                }
            )
    return {
        "backend": "python-hypergraph-fallback",
        "status": {
            "file_count": sum(1 for n in engine.nodes.values() if n.kind == "file"),
            "symbol_count": sum(1 for n in engine.nodes.values() if n.kind != "file"),
            "edge_count": len(engine.hyperedges),
        },
        "hits": hits,
    }


__all__ = [
    "AGW2_MAGIC",
    "COMMUNITY_BOOST",
    "ENTROPY_THRESHOLD",
    "HALF_LIFE_DEFAULT_DAYS",
    "HYPERGRAPH_SCHEMA_V1",
    "LSH_THRESHOLD",
    "MERGE_THRESHOLD",
    "MIN_COMMUNITY_COHESION",
    "MIN_REFLECT_CORROBORATION",
    "Agw2Mode",
    "HypergraphEdgeSpec",
    "HypergraphEngine",
    "HypergraphNodeSpec",
    "ReflectEvaluation",
    "build_workspace_hypergraph",
    "content_token_swap",
    "decode_agw2",
    "decode_base36",
    "encode_agw2",
    "encode_base36",
    "escape_agw2",
    "evaluate_experiential_reflect",
    "is_variant_pair",
    "jaro_winkler_score_100",
    "make_tiktoken_counter",
    "native_graph_core_query",
    "normalize_entity_label",
    "normalize_repo_relative_path",
    "numeric_tokens_differ",
    "refresh_workspace_hypergraph",
    "remap_communities_jaccard",
    "shannon_char_entropy",
    "short_label_blocked",
    "unescape_agw2",
    "utf8_byte_ceiling_tokens",
]
