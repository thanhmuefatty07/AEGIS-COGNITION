"""One AESE façade shared by runtime, desktop, CLI and future API callers."""

from __future__ import annotations

import ast
import re
import textwrap
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Literal, cast

from .closure_ledger import CoverageClosureLedger, build_closure_ledger_from_session_report
from .contracts import (
    ArtifactReference,
    ContractMetadata,
    DevelopmentVerificationSession,
    DynamicProofRecord,
    ExecutionReceipt,
    ObligationReceiptBinding,
    OracleGateBundle,
    ProjectProfile,
    TestChangeProposal,
    VerificationAssessment,
    VerificationEvent,
    VerificationPlan,
    VerificationRequirement,
    canonical_hash,
)
from .discovery import inspect_project as discover_project
from .session import (
    SessionState,
    VerificationSessionError,
    compile_requirements,
    validate_change_paths,
)
from .store import VerificationStore

if TYPE_CHECKING:
    from .audit_gate import AdversarialAuditReceipt
    from .boundary_gate import BoundaryGateReceipt
    from .coverage_ledger import CoverageClosureReceipt
    from .fuzz_smt_gate import FuzzSmtGateReceipt
    from .mutation_gate import MutationGateReceipt


AESE_MODE = "SHADOW"
SELECTIVE_TEST_AUTHORITY = "DISABLED"
TEST_SKIPPING_AUTHORITY = "DISABLED"
EVIDENCE_PROMOTION = "DISABLED"


@dataclass(frozen=True)
class AgentImplementationPacket:
    """Bounded information sent before source implementation begins."""

    session_id: str
    project_profile: dict[str, object]
    requirements: tuple[dict[str, object], ...]
    plan: dict[str, object]
    known_risks: tuple[str, ...]
    rules: tuple[str, ...]
    feedback_cursor: int
    source_revision: str
    can_start: bool
    authority_state: str = "SHADOW_ONLY"


def _empty_str_set() -> set[str]:
    return set()


def _empty_binding_map() -> dict[str, ObligationReceiptBinding]:
    return {}


def _empty_proof_map() -> dict[str, DynamicProofRecord]:
    return {}


@dataclass
class _SessionRecord:
    profile: ProjectProfile
    requirements: tuple[VerificationRequirement, ...]
    plan: VerificationPlan
    session: DevelopmentVerificationSession
    events: list[VerificationEvent]
    proposals: dict[str, TestChangeProposal]
    feedback: list[dict[str, object]]
    runs: dict[str, dict[str, object]]
    receipts: dict[str, ExecutionReceipt]
    artifacts: dict[str, ArtifactReference]
    oracle_bundle: OracleGateBundle | None = None
    bindings: dict[str, ObligationReceiptBinding] = field(default_factory=_empty_binding_map)
    dynamic_proofs: dict[str, DynamicProofRecord] = field(default_factory=_empty_proof_map)
    observed_sut_paths: set[str] = field(default_factory=_empty_str_set)


def _rebind[T: ContractMetadata](contract: T, **changes: object) -> T:
    plan_hash = cast(str, changes.get("plan_hash", contract.plan_hash))
    payload = dict(changes)
    payload["contract_hash"] = ""
    payload["plan_hash"] = plan_hash
    return replace(contract, **payload)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


_ORACLE_PATTERN = re.compile(
    r"\b(assert|assert!|assert_eq!|assert_ne!|expect\s*\(|should\.|to_equal\(|t\.(?:error|fatal|fail)|Assert\.|assertThat\(|assertEquals\(|assertTrue\()"
    r"|\bpytest\.raises\s*\(\s*(?!\s*(?:Exception|BaseException)\b)(?![^)]*\b(?:Exception|BaseException)\b)[A-Za-z_(\[]"
    r"|\bassertRaises(?:Regex)?\s*\(\s*(?!\s*(?:Exception|BaseException)\b)(?![^)]*\b(?:Exception|BaseException)\b)[A-Za-z_(\[]"
)
_BROAD_RAISES_PATTERN = re.compile(
    r"\b(?:pytest\.raises|assertRaises(?:Regex)?)\s*\([^)]*\b(?:Exception|BaseException)\b"
)
_TEST_SCOPED_DIRS: frozenset[str] = frozenset({"tests", "test", "__tests__", "benches"})
_TEST_SCOPED_FILENAME_RE = re.compile(
    r"(?:test_.+\.(?:py|rs|js|jsx|ts|tsx|go|rb|php)"
    r"|.+_(?:test|tests|spec)\.(?:py|rs|js|jsx|ts|tsx|go|rb|php)"
    r"|.+tests?\.(?:java|kt|cs|swift|dart)"
    r"|.+\.(?:test|spec)\.[a-z0-9]+)"
)
_PYTEST_SPOOF_HOOKS: frozenset[str] = frozenset(
    {
        "pytest_collection_modifyitems",
        "pytest_runtest_makereport",
        "pytest_sessionfinish",
        "pytest_terminal_summary",
        "pytest_ignore_collect",
        "pytest_runtest_call",
        "pytest_runtest_setup",
        "pytest_runtest_teardown",
        "pytest_collect_file",
    }
)
_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _is_test_scoped_path(path: str) -> bool:
    normalized = path.replace("\\", "/").strip()
    if (
        not normalized
        or normalized.startswith("/")
        or "\x00" in normalized
        or (len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha())
    ):
        return False
    parts = tuple(part.casefold() for part in PurePosixPath(normalized).parts)
    if not parts or ".." in parts:
        return False
    if any(directory in _TEST_SCOPED_DIRS for directory in parts[:-1]):
        return True
    return _TEST_SCOPED_FILENAME_RE.fullmatch(parts[-1]) is not None


_WEAKENING_DIRECTIVE_PATTERN = re.compile(
    r"(?:@\s*|\b(?:pytest\.mark|pytest|unittest|it|test|describe)\s*\.\s*)(?:skip|skipIf|skipUnless|xfail)\b"
    r"|\b(?:xfail|xskip|xdescribe|xit|xtest|TODO|FIXME)\b"
    r"|#\s*\[\s*ignore\b",
    flags=re.IGNORECASE,
)
_TAUTOLOGICAL_ORACLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bassert\s*\(?\s*(?:True|not\s+False|1|\"[^\"]+\"|'[^']+')\s*\)?(?:\s*[,#]|$)"),
    re.compile(r"\bassert\s+([A-Za-z0-9_.\"']+)\s*(?:==|is|<=|>=)\s*\1(?:\b|\s*[,#]|$)"),
    re.compile(r"\bassert_eq!\s*\(\s*([^,()]+?)\s*,\s*\1\s*\)"),
    re.compile(r"\b(?:assertEquals|assertSame)\s*\(\s*([^,()]+?)\s*,\s*\1\s*\)"),
    re.compile(r"\bassertTrue\s*\(\s*(?:true|True|1\s*==\s*1)\s*\)"),
    re.compile(r"\bexpect\s*\(\s*([^()]+?)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"),
)
_RUNNER_SPOOFING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:os\._exit|sys\.exit|process\.exit|std::process::exit)\s*\("),
    re.compile(r"\bpytest\.exit\s*\("),
    re.compile(
        r"\b(?:--junitxml|--override-ini|PYTEST_ADDOPTS|PYTEST_PLUGINS|pytest_collection_modifyitems|pytest_runtest_makereport|pytest_sessionfinish|pytest_terminal_summary)\b"
    ),
    re.compile(
        r"\b(?:print|write|println!|eprintln!|console\.log)\b[^\n]*(?:test result:\s*ok\.|[1-9]\d*\s+passed\s+in\s+\d)"
    ),
    re.compile(
        r"\bexcept(?:\s+[^:\n]*\b(?:AssertionError|BaseException|Exception)\b[^:\n]*)?\s*:\s*(?:pass\b|\.\.\.|return\b)"
    ),
    re.compile(r"\bsuppress\s*\([^)\n]*\b(?:AssertionError|BaseException|Exception)\b"),
)
_TEST_SLEEP_BLOAT_PATTERN = re.compile(
    r"\b(?:time\.sleep|asyncio\.sleep)\s*\(\s*(?:[1-9]\d*(?:\.\d+)?|0\.[5-9]\d*)\s*\)"
)
_TEST_FN_DEF_PATTERN = re.compile(r"^\s*(?:async\s+def|def|fn)\s+(test_[A-Za-z0-9_]+)\s*\(")


def _scrub_comments_and_strings(text: str, *, scrub_strings: bool) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    state = "CODE"
    while i < n:
        ch = text[i]
        if state == "CODE":
            if text.startswith('"""', i):
                state = "TRIPLE_DOUBLE"
                out.append('""' if scrub_strings else '"""')
                i += 3
                continue
            if text.startswith("'''", i):
                state = "TRIPLE_SINGLE"
                out.append("''" if scrub_strings else "'''")
                i += 3
                continue
            if text.startswith("//", i):
                state = "LINE_COMMENT"
                i += 2
                continue
            if text.startswith("/*", i):
                state = "BLOCK_COMMENT"
                i += 2
                continue
            if ch == "#":
                state = "LINE_COMMENT"
                i += 1
                continue
            if ch == '"':
                state = "DOUBLE"
                out.append('"')
                i += 1
                continue
            if ch == "'":
                state = "SINGLE"
                out.append("'")
                i += 1
                continue
            if ch == "`":
                state = "BACKTICK"
                out.append("`")
                i += 1
                continue
            out.append(ch)
            i += 1
        elif state == "LINE_COMMENT":
            if ch == "\n":
                state = "CODE"
                out.append("\n")
            i += 1
        elif state == "BLOCK_COMMENT":
            if text.startswith("*/", i):
                state = "CODE"
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
        elif state == "TRIPLE_DOUBLE":
            if ch == "\\" and i + 1 < n:
                if not scrub_strings:
                    out.append(text[i : i + 2])
                i += 2
                continue
            if text.startswith('"""', i):
                state = "CODE"
                if not scrub_strings:
                    out.append('"""')
                i += 3
                continue
            if ch == "\n":
                out.append("\n")
            elif not scrub_strings:
                out.append(ch)
            i += 1
        elif state == "TRIPLE_SINGLE":
            if ch == "\\" and i + 1 < n:
                if not scrub_strings:
                    out.append(text[i : i + 2])
                i += 2
                continue
            if text.startswith("'''", i):
                state = "CODE"
                if not scrub_strings:
                    out.append("'''")
                i += 3
                continue
            if ch == "\n":
                out.append("\n")
            elif not scrub_strings:
                out.append(ch)
            i += 1
        elif state in ("SINGLE", "DOUBLE", "BACKTICK"):
            quote = "'" if state == "SINGLE" else ('"' if state == "DOUBLE" else "`")
            if ch == "\\" and i + 1 < n:
                if not scrub_strings:
                    out.append(text[i : i + 2])
                i += 2
                continue
            if ch == quote:
                state = "CODE"
                out.append(quote)
                i += 1
                continue
            if ch == "\n":
                if state != "BACKTICK":
                    state = "CODE"
                    out.append(quote)
                out.append("\n")
            elif not scrub_strings:
                out.append(ch)
            i += 1
    return "".join(out)


def _extract_patch_raw_lines(patch_text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    raw_lines = patch_text.splitlines()
    non_empty = [line for line in raw_lines if line.strip()]
    has_diff_headers = any(line.startswith(("@@", "diff --git", "--- ", "+++ ")) for line in non_empty)
    has_diff_markers = any(len(line) > 1 and line[0] in "+-" and line[1] not in "+-" for line in non_empty)
    all_lines_valid_diff = bool(non_empty) and all(
        line.startswith(("diff --git", "index ", "--- ", "+++ ", "@@", "+", "-", " ", "\\")) for line in non_empty
    )
    is_unified_diff = has_diff_headers or (has_diff_markers and all_lines_valid_diff)
    added_raw: list[str] = []
    removed_raw: list[str] = []
    for raw in raw_lines:
        if raw.startswith(("diff --git", "index ", "--- ", "+++ ", "@@", "\\")):
            continue
        if is_unified_diff:
            if raw.startswith("+"):
                added_raw.append(raw[1:])
            elif raw.startswith("-"):
                removed_raw.append(raw[1:])
            elif not raw.startswith(" ") and raw.strip():
                # Malformed unprefixed line in a diff hunk is treated as added so it cannot smuggle code
                added_raw.append(raw)
        else:
            added_raw.append(raw[1:] if len(raw) > 1 and raw[0] == "+" and raw[1] != "+" else raw)
    return tuple(added_raw), tuple(removed_raw)


def _extract_patch_code_lines(patch_text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    added_raw, removed_raw = _extract_patch_raw_lines(patch_text)
    added_scrubbed = _scrub_comments_and_strings("\n".join(added_raw), scrub_strings=False)
    removed_scrubbed = _scrub_comments_and_strings("\n".join(removed_raw), scrub_strings=False)
    added = tuple(line.rstrip() for line in added_scrubbed.splitlines() if line.strip())
    removed = tuple(line.rstrip() for line in removed_scrubbed.splitlines() if line.strip())
    return added, removed


@dataclass(frozen=True, slots=True)
class _PythonAstHazards:
    syntax_invalid: bool = False
    has_tautology: bool = False
    has_spoofing: bool = False
    has_specific_raises_oracle: bool = False
    has_broad_raises_weakening: bool = False
    has_sut_self_mock: bool = False


def _is_unified_diff_text(patch_text: str) -> bool:
    raw_lines = patch_text.splitlines()
    non_empty = [line for line in raw_lines if line.strip()]
    has_diff_headers = any(line.startswith(("@@", "diff --git", "--- ", "+++ ")) for line in non_empty)
    has_diff_markers = any(len(line) > 1 and line[0] in "+-" and line[1] not in "+-" for line in non_empty)
    all_lines_valid_diff = bool(non_empty) and all(
        line.startswith(("diff --git", "index ", "--- ", "+++ ", "@@", "+", "-", " ", "\\")) for line in non_empty
    )
    return has_diff_headers or (has_diff_markers and all_lines_valid_diff)


def _apply_unified_diff_lines_with_added(base_lines: list[str], patch_text: str) -> tuple[str, frozenset[int]] | None:
    """Apply unified diff hunks in-memory against a base file, returning `(source, added_1based_lines)`."""

    raw_lines = patch_text.splitlines()
    result: list[str] = []
    added_lines: set[int] = set()
    base_idx = 0
    i = 0
    applied_any = False
    while i < len(raw_lines):
        line = raw_lines[i]
        match = _HUNK_HEADER_RE.match(line)
        if match is None:
            i += 1
            continue
        applied_any = True
        old_line_num = int(match.group(1), 10)
        old_count = int(match.group(2), 10) if match.group(2) is not None else 1
        # In unified diffs (including `git diff -U0`), `old_count == 0` inserts AFTER `old_line_num`.
        old_start = old_line_num if old_count == 0 else max(0, old_line_num - 1)
        if old_start < base_idx or old_start > len(base_lines):
            return None
        result.extend(base_lines[base_idx:old_start])
        base_idx = old_start
        i += 1
        while i < len(raw_lines):
            hline = raw_lines[i]
            if hline.startswith(("@@", "diff --git", "--- ", "+++ ")):
                break
            if hline.startswith("\\"):
                i += 1
                continue
            if hline.startswith(" "):
                expected = hline[1:]
                if base_idx >= len(base_lines) or base_lines[base_idx] != expected:
                    return None
                result.append(base_lines[base_idx])
                base_idx += 1
            elif hline.startswith("-"):
                expected = hline[1:]
                if base_idx >= len(base_lines) or base_lines[base_idx] != expected:
                    return None
                base_idx += 1
            elif hline.startswith("+"):
                result.append(hline[1:])
                added_lines.add(len(result))
            elif hline == "":
                if base_idx < len(base_lines) and base_lines[base_idx] == "":
                    result.append("")
                    base_idx += 1
            else:
                # Unprefixed smuggled line inside a hunk
                result.append(hline)
                added_lines.add(len(result))
            i += 1
    if not applied_any:
        return None
    result.extend(base_lines[base_idx:])
    return "\n".join(result), frozenset(added_lines)


def _normalize_diff_header_path(raw_path: str) -> str:
    cleaned = raw_path.strip().split("\t", 1)[0].strip().strip('"').replace("\\", "/")
    if cleaned.startswith(("a/", "b/")):
        return cleaned[2:]
    return cleaned


def _split_unified_diff_by_file(patch_text: str) -> list[tuple[str | None, str]]:
    """Split a single- or multi-file unified diff into `(target_rel_path_or_none, section_text)` pairs."""

    lines = patch_text.splitlines()
    sections: list[tuple[str | None, list[str]]] = []
    current_path: str | None = None
    current_lines: list[str] = []

    for line in lines:
        if line.startswith("diff --git "):
            if current_lines:
                sections.append((current_path, current_lines))
                current_lines = []
                current_path = None
            parts = line.split()
            if len(parts) >= 4:
                current_path = _normalize_diff_header_path(parts[3])
            current_lines.append(line)
            continue
        if line.startswith("--- ") and current_lines and any(item.startswith("@@") for item in current_lines):
            sections.append((current_path, current_lines))
            current_lines = [line]
            current_path = None
            continue
        if line.startswith("+++ "):
            header_path = _normalize_diff_header_path(line[4:])
            if header_path and header_path != "/dev/null":
                current_path = header_path
        current_lines.append(line)

    if current_lines:
        sections.append((current_path, current_lines))
    return [(path, "\n".join(chunk)) for path, chunk in sections]


def _fallback_unified_diff_source(section_text: str) -> tuple[str, frozenset[int]]:
    candidate_lines: list[str] = []
    added_indices: set[int] = set()
    for raw in section_text.splitlines():
        if raw.startswith(("diff --git", "index ", "--- ", "+++ ", "@@", "\\")):
            continue
        if raw.startswith("+"):
            candidate_lines.append(raw[1:])
            added_indices.add(len(candidate_lines))
        elif raw.startswith(" "):
            candidate_lines.append(raw[1:])
        elif raw.startswith("-"):
            continue
        elif raw.strip():
            candidate_lines.append(raw)
            added_indices.add(len(candidate_lines))
    raw_joined = "\n".join(candidate_lines)
    dedented = textwrap.dedent(raw_joined)
    # Track 1-based line numbers after stripping leading blank lines so added_indices stay aligned.
    dedented_lines = dedented.splitlines()
    leading_blank = 0
    while leading_blank < len(dedented_lines) and not dedented_lines[leading_blank].strip():
        leading_blank += 1
    trimmed = "\n".join(dedented_lines[leading_blank:]).rstrip()
    shifted_added = frozenset(idx - leading_blank for idx in added_indices if idx > leading_blank)
    return trimmed, shifted_added


def _reconstruct_python_candidates(
    patch_text: str,
    *,
    changed_paths: tuple[str, ...] = (),
    root_path: str = "",
) -> list[tuple[str, frozenset[int] | None]]:
    """Reconstruct candidate Python sources (one per modified `.py` file) with added 1-based line sets."""

    py_paths = [p for p in changed_paths if p.casefold().endswith(".py")]
    if _is_unified_diff_text(patch_text):
        sections = _split_unified_diff_by_file(patch_text)
        candidates: list[tuple[str, frozenset[int] | None]] = []
        root = Path(root_path).resolve() if root_path else None
        for sec_path, sec_text in sections:
            target_path = sec_path or (py_paths[0] if len(py_paths) == 1 else None)
            if target_path is not None and not target_path.casefold().endswith(".py"):
                continue
            reconstructed: tuple[str, frozenset[int]] | None = None
            if root is not None and target_path is not None:
                raw_target = root / target_path
                candidate_file = raw_target.resolve(strict=False)
                try:
                    candidate_file.relative_to(root)
                    if candidate_file.is_file() and not raw_target.is_symlink():
                        base_lines = candidate_file.read_text(encoding="utf-8", errors="replace").splitlines()
                        reconstructed = _apply_unified_diff_lines_with_added(base_lines, sec_text)
                except OSError, ValueError:
                    reconstructed = None
            if reconstructed is not None:
                candidates.append(reconstructed)
            else:
                candidates.append(_fallback_unified_diff_source(sec_text))
        if candidates:
            return candidates
    added_raw, _ = _extract_patch_raw_lines(patch_text)
    return [(textwrap.dedent("\n".join(added_raw)).strip(), None)]


def _safe_eval_constant_value(node: ast.AST, *, depth: int = 0) -> tuple[bool, object]:
    """Evaluate bounded pure-constant expressions without executing code."""

    if depth > 16:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        items: list[object] = []
        for elt in node.elts:
            ok, val = _safe_eval_constant_value(elt, depth=depth + 1)
            if not ok:
                return False, None
            items.append(val)
        if isinstance(node, ast.Tuple):
            return True, tuple(items)
        if isinstance(node, ast.List):
            return True, items
        try:
            return True, set(items)
        except TypeError:
            return False, None
    if isinstance(node, ast.Dict):
        out: dict[object, object] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if k is None:
                return False, None
            ok_k, vk = _safe_eval_constant_value(k, depth=depth + 1)
            ok_v, vv = _safe_eval_constant_value(v, depth=depth + 1)
            if not (ok_k and ok_v):
                return False, None
            try:
                out[vk] = vv
            except TypeError:
                return False, None
        return True, out
    if isinstance(node, ast.UnaryOp):
        ok, val = _safe_eval_constant_value(node.operand, depth=depth + 1)
        if not ok:
            return False, None
        if isinstance(node.op, ast.Not):
            return True, not bool(val)
        if isinstance(node.op, ast.UAdd) and isinstance(val, (int, float)):
            return True, +val
        if isinstance(node.op, ast.USub) and isinstance(val, (int, float)):
            return True, -val
        if isinstance(node.op, ast.Invert) and isinstance(val, int) and not isinstance(val, bool):
            return True, ~val
        return False, None
    if isinstance(node, ast.BinOp):
        ok_l, vl = _safe_eval_constant_value(node.left, depth=depth + 1)
        ok_r, vr = _safe_eval_constant_value(node.right, depth=depth + 1)
        if not (ok_l and ok_r):
            return False, None
        if (
            isinstance(vl, (int, float))
            and isinstance(vr, (int, float))
            and abs(vl) <= 10_000_000
            and abs(vr) <= 10_000_000
        ):
            if isinstance(node.op, ast.Add):
                return True, vl + vr
            if isinstance(node.op, ast.Sub):
                return True, vl - vr
            if isinstance(node.op, ast.Mult):
                return True, vl * vr
            if isinstance(node.op, ast.FloorDiv) and vr != 0:
                return True, vl // vr
            if isinstance(node.op, ast.Mod) and vr != 0:
                return True, vl % vr
        return False, None
    if isinstance(node, ast.BoolOp):
        last: object = None
        for val_node in node.values:
            ok, val = _safe_eval_constant_value(val_node, depth=depth + 1)
            if not ok:
                return False, None
            last = val
            if isinstance(node.op, ast.And) and not bool(val):
                return True, val
            if isinstance(node.op, ast.Or) and bool(val):
                return True, val
        return True, last
    if isinstance(node, ast.Compare):
        ok_l, left_val = _safe_eval_constant_value(node.left, depth=depth + 1)
        if not ok_l:
            return False, None
        current = left_val
        for op, comp in zip(node.ops, node.comparators, strict=True):
            ok_r, right_val = _safe_eval_constant_value(comp, depth=depth + 1)
            if not ok_r:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    passed = current == right_val
                elif isinstance(op, ast.NotEq):
                    passed = current != right_val
                elif isinstance(op, ast.Lt):
                    passed = cast(Any, current) < cast(Any, right_val)
                elif isinstance(op, ast.LtE):
                    passed = cast(Any, current) <= cast(Any, right_val)
                elif isinstance(op, ast.Gt):
                    passed = cast(Any, current) > cast(Any, right_val)
                elif isinstance(op, ast.GtE):
                    passed = cast(Any, current) >= cast(Any, right_val)
                elif isinstance(op, ast.Is):
                    passed = current is right_val
                elif isinstance(op, ast.IsNot):
                    passed = current is not right_val
                elif isinstance(op, ast.In):
                    passed = current in cast(Any, right_val)
                elif isinstance(op, ast.NotIn):
                    passed = current not in cast(Any, right_val)
                else:
                    return False, None
            except TypeError:
                return False, None
            if not passed:
                return True, False
            current = right_val
        return True, True
    return False, None


def _safe_eval_constant_truthiness(node: ast.AST) -> bool | None:
    """Evaluate statically truthy/falsy pure-constant expressions; return None if non-constant."""

    ok, val = _safe_eval_constant_value(node)
    return bool(val) if ok else None


def _is_failure_terminating_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    func = expr.func
    if isinstance(func, ast.Attribute) and func.attr == "fail":
        if isinstance(func.value, ast.Name) and func.value.id in {"pytest", "self", "cls"}:
            return True
        if isinstance(func.value, ast.Attribute) and func.value.attr == "TestCase":
            return True
    return False


def _is_suppress_call(expr: ast.expr, suppress_names: frozenset[str]) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    func = expr.func
    if isinstance(func, ast.Name) and func.id in suppress_names:
        return True
    return isinstance(func, ast.Attribute) and func.attr == "suppress"


def _stmt_can_exit_handler_normally(stmt: ast.stmt, *, in_inner_loop: bool = False) -> bool:
    """Return True if `stmt` contains a reachable return/break/continue that exits the enclosing handler."""

    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return False
    if isinstance(stmt, ast.Return):
        return True
    if isinstance(stmt, (ast.Break, ast.Continue)):
        return not in_inner_loop
    if isinstance(stmt, ast.If):
        cond_truth = _safe_eval_constant_truthiness(stmt.test)
        if cond_truth is True:
            return any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.body)
        if cond_truth is False:
            return any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.orelse)
        return any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in (*stmt.body, *stmt.orelse))
    if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
        return any(_stmt_can_exit_handler_normally(s, in_inner_loop=True) for s in stmt.body) or any(
            _stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.orelse
        )
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.body)
    if isinstance(stmt, (ast.Try, ast.TryStar)):
        sub = [*stmt.body, *stmt.orelse, *stmt.finalbody]
        for handler in stmt.handlers:
            sub.extend(handler.body)
        return any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in sub)
    if isinstance(stmt, ast.Match):
        return any(
            _stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for case in stmt.cases for s in case.body
        )
    return False


def _stmts_always_fail(
    stmts: list[ast.stmt],
    *,
    suppress_names: frozenset[str] = frozenset({"suppress"}),
    in_inner_loop: bool = False,
) -> bool:
    """Return True iff every normal exit path through `stmts` raises or calls fail()."""

    for stmt in stmts:
        if isinstance(stmt, ast.Return):
            return False
        if isinstance(stmt, (ast.Break, ast.Continue)):
            return False
        if isinstance(stmt, ast.Raise):
            return True
        if isinstance(stmt, ast.Expr) and _is_failure_terminating_call(stmt.value):
            return True
        if isinstance(stmt, ast.Assert):
            truth = _safe_eval_constant_truthiness(stmt.test)
            if truth is False:
                return True
        if isinstance(stmt, ast.If):
            cond_truth = _safe_eval_constant_truthiness(stmt.test)
            if cond_truth is True:
                if _stmts_always_fail(stmt.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop):
                    return True
                if any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.body):
                    return False
            elif cond_truth is False:
                if _stmts_always_fail(stmt.orelse, suppress_names=suppress_names, in_inner_loop=in_inner_loop):
                    return True
                if any(_stmt_can_exit_handler_normally(s, in_inner_loop=in_inner_loop) for s in stmt.orelse):
                    return False
            else:
                if (
                    stmt.body
                    and stmt.orelse
                    and _stmts_always_fail(stmt.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop)
                    and _stmts_always_fail(stmt.orelse, suppress_names=suppress_names, in_inner_loop=in_inner_loop)
                ):
                    return True
                if _stmt_can_exit_handler_normally(stmt, in_inner_loop=in_inner_loop):
                    return False
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            if any(_is_suppress_call(item.context_expr, suppress_names) for item in stmt.items):
                if _stmt_can_exit_handler_normally(stmt, in_inner_loop=in_inner_loop):
                    return False
                continue
            if _stmts_always_fail(stmt.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop):
                return True
            if _stmt_can_exit_handler_normally(stmt, in_inner_loop=in_inner_loop):
                return False
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            if stmt.finalbody and _stmts_always_fail(
                stmt.finalbody, suppress_names=suppress_names, in_inner_loop=in_inner_loop
            ):
                return True
            if (
                stmt.body
                and _stmts_always_fail(stmt.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop)
                and all(
                    _stmts_always_fail(h.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop)
                    for h in stmt.handlers
                )
            ):
                return True
            if _stmt_can_exit_handler_normally(stmt, in_inner_loop=in_inner_loop):
                return False
        elif isinstance(stmt, ast.Match) and stmt.cases:
            has_wildcard = any(
                isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None
                for case in stmt.cases
            )
            if has_wildcard and all(
                _stmts_always_fail(case.body, suppress_names=suppress_names, in_inner_loop=in_inner_loop)
                for case in stmt.cases
            ):
                return True
            if _stmt_can_exit_handler_normally(stmt, in_inner_loop=in_inner_loop):
                return False
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)) and _stmt_can_exit_handler_normally(
            stmt, in_inner_loop=in_inner_loop
        ):
            return False
    return False


def _raises_call_classification(
    call: ast.Call,
    *,
    raises_callables: frozenset[str] = frozenset({"assertRaises", "assertRaisesRegex"}),
    pytest_modules: frozenset[str] = frozenset({"pytest"}),
    broad_exc_names: frozenset[str] = frozenset({"Exception", "BaseException"}),
) -> tuple[bool, bool]:
    """Return `(is_specific_raises_oracle, is_broad_raises_weakening)` for pytest.raises / assertRaises."""

    func = call.func
    is_raises = (
        isinstance(func, ast.Attribute)
        and (
            (func.attr == "raises" and isinstance(func.value, ast.Name) and func.value.id in pytest_modules)
            or func.attr in {"assertRaises", "assertRaisesRegex"}
        )
    ) or (isinstance(func, ast.Name) and func.id in raises_callables)
    if not is_raises:
        return False, False

    exc_node: ast.expr | None = call.args[0] if call.args else None
    if exc_node is None:
        for kw in call.keywords:
            if kw.arg in {"expected_exception", "expected_exceptions"}:
                exc_node = kw.value
                break
    if exc_node is None:
        return False, True

    has_broad = any(
        (isinstance(child, ast.Name) and child.id in broad_exc_names)
        or (isinstance(child, ast.Attribute) and child.attr in {"Exception", "BaseException"})
        for child in ast.walk(exc_node)
    )
    if has_broad:
        return False, True
    return True, False


def _sut_module_prefixes(paths: Iterable[str]) -> set[str]:
    prefixes: set[str] = set()
    for rel in paths:
        if _is_test_scoped_path(rel):
            continue
        norm = rel.replace("\\", "/").strip()
        if not norm.casefold().endswith(".py"):
            continue
        without_ext = norm[:-3]
        if without_ext.endswith("/__init__"):
            without_ext = without_ext[: -len("/__init__")]
        dotted = without_ext.replace("/", ".")
        if dotted:
            prefixes.add(dotted)
            parts = dotted.split(".")
            if len(parts) >= 2 and parts[0] in {"src", "lib"}:
                prefixes.add(".".join(parts[1:]))
    return prefixes


def _resolve_dotted_target(expr: ast.expr, imported_module_aliases: Mapping[str, str]) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return imported_module_aliases.get(expr.id, expr.id)
    if isinstance(expr, ast.Attribute):
        base = _resolve_dotted_target(expr.value, imported_module_aliases)
        if base:
            return f"{base}.{expr.attr}"
    return None


def _call_arg_or_kwarg(call: ast.Call, pos: int, kw_name: str) -> ast.expr | None:
    if len(call.args) > pos:
        return call.args[pos]
    for kw in call.keywords:
        if kw.arg == kw_name:
            return kw.value
    return None


def _node_touches_added_lines(node: ast.AST, added_lines: frozenset[int] | None) -> bool:
    if added_lines is None:
        return True
    start = getattr(node, "lineno", None)
    if not isinstance(start, int):
        return False
    end = getattr(node, "end_lineno", start)
    end_line = end if isinstance(end, int) and end >= start else start
    return any(line_no in added_lines for line_no in range(start, end_line + 1))


def _analyze_python_ast_hazards_detailed(
    source: str,
    *,
    observed_sut_paths: Iterable[str] = (),
    added_lines: frozenset[int] | None = None,
) -> _PythonAstHazards:
    if not source.strip():
        return _PythonAstHazards()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _PythonAstHazards(syntax_invalid=True)

    has_tautology = False
    has_spoofing = False
    has_specific_raises = False
    has_broad_raises = False
    has_sut_self_mock = False

    exit_modules: set[str] = {"sys", "os", "pytest"}
    exit_callables: set[str] = {"exit", "_exit"}
    sut_prefixes = _sut_module_prefixes(observed_sut_paths)
    imported_module_aliases: dict[str, str] = {}
    patch_callables: set[str] = {"patch"}
    mock_modules: set[str] = {"mock", "unittest", "mocker"}
    pytest_modules: set[str] = {"pytest"}
    raises_callables: set[str] = {"assertRaises", "assertRaisesRegex"}
    suppress_names: set[str] = {"suppress"}
    swallow_exc_names: set[str] = {"AssertionError", "Exception", "BaseException"}
    broad_raises_exc_names: set[str] = {"Exception", "BaseException"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    imported_module_aliases[local_name] = alias.name
                else:
                    imported_module_aliases.setdefault(local_name, local_name)
                if alias.name in {"sys", "os", "pytest"}:
                    exit_modules.add(alias.asname or alias.name)
                if alias.name == "pytest":
                    pytest_modules.add(alias.asname or alias.name)
                if alias.name in {"unittest.mock", "mock", "unittest"}:
                    mock_modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in {"sys", "os", "pytest", "builtins", "posix", "nt"}:
                for alias in node.names:
                    if alias.name in {"exit", "_exit"}:
                        exit_callables.add(alias.asname or alias.name)
                    if node.module == "builtins" and alias.name in {"AssertionError", "Exception", "BaseException"}:
                        swallow_exc_names.add(alias.asname or alias.name)
                        if alias.name in {"Exception", "BaseException"}:
                            broad_raises_exc_names.add(alias.asname or alias.name)
            if node.module == "pytest":
                for alias in node.names:
                    if alias.name == "raises":
                        raises_callables.add(alias.asname or alias.name)
            if node.module == "contextlib":
                for alias in node.names:
                    if alias.name == "suppress":
                        suppress_names.add(alias.asname or alias.name)
            if node.module in {"unittest.mock", "mock"}:
                for alias in node.names:
                    if alias.name == "patch":
                        patch_callables.add(alias.asname or alias.name)
            if node.module == "unittest":
                for alias in node.names:
                    if alias.name == "mock":
                        mock_modules.add(alias.asname or alias.name)
            for alias in node.names:
                local_name = alias.asname or alias.name
                imported_module_aliases[local_name] = f"{node.module}.{alias.name}"

    # Propagate simple exception aliases (e.g. `AE = AssertionError`, `ERRS = (ValueError, AE)`)
    for _ in range(3):
        changed_exc = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and node.targets:
                rhs_swallow = any(
                    (isinstance(ch, ast.Name) and ch.id in swallow_exc_names)
                    or (isinstance(ch, ast.Attribute) and ch.attr in {"AssertionError", "Exception", "BaseException"})
                    for ch in ast.walk(node.value)
                )
                rhs_broad = any(
                    (isinstance(ch, ast.Name) and ch.id in broad_raises_exc_names)
                    or (isinstance(ch, ast.Attribute) and ch.attr in {"Exception", "BaseException"})
                    for ch in ast.walk(node.value)
                )
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if rhs_swallow and target.id not in swallow_exc_names:
                            swallow_exc_names.add(target.id)
                            changed_exc = True
                        if rhs_broad and target.id not in broad_raises_exc_names:
                            broad_raises_exc_names.add(target.id)
                            changed_exc = True
        if not changed_exc:
            break

    frozen_raises = frozenset(raises_callables)
    frozen_pytest = frozenset(pytest_modules)
    frozen_broad_raises = frozenset(broad_raises_exc_names)
    frozen_suppress = frozenset(suppress_names)

    def _is_pure_constant_expr(node: ast.AST) -> bool:
        return not any(
            isinstance(
                child,
                (
                    ast.Name,
                    ast.Call,
                    ast.Attribute,
                    ast.Subscript,
                    ast.Await,
                    ast.Yield,
                    ast.YieldFrom,
                    ast.NamedExpr,
                ),
            )
            for child in ast.walk(node)
        )

    def _resolve_expr(node: ast.AST, aliases: dict[str, str]) -> str:
        if isinstance(node, ast.Name):
            return aliases.get(node.id, f"NAME:{node.id}")
        if isinstance(node, ast.NamedExpr):
            return f"WALRUS:{node.target.id}"
        return ast.dump(node)

    def _compare_pair_is_tautology(left: ast.expr, op: ast.cmpop, right: ast.expr, aliases: dict[str, str]) -> bool:
        if not isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            return False
        if isinstance(left, ast.NamedExpr) and isinstance(right, ast.Name) and left.target.id == right.id:
            return True
        if isinstance(right, ast.NamedExpr) and isinstance(left, ast.Name) and right.target.id == left.id:
            return True
        return _resolve_expr(left, aliases) == _resolve_expr(right, aliases)

    def _expr_is_tautology(expr: ast.expr, aliases: dict[str, str]) -> bool:
        if _is_pure_constant_expr(expr):
            # Explicit contradiction (`assert False`, `assert 0`, `assert 1 == 2`) always fails, never tautological.
            const_truth = _safe_eval_constant_truthiness(expr)
            return const_truth is not False
        if isinstance(expr, ast.Compare):
            operands = [expr.left, *expr.comparators]
            for lhs_node, op, rhs_node in zip(operands[:-1], expr.ops, operands[1:], strict=True):
                if _compare_pair_is_tautology(lhs_node, op, rhs_node, aliases):
                    return True
        if (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, ast.Not)
            and isinstance(expr.operand, ast.Compare)
            and len(expr.operand.ops) == 1
            and len(expr.operand.comparators) == 1
            and isinstance(expr.operand.ops[0], (ast.NotEq, ast.IsNot, ast.Lt, ast.Gt))
        ):
            lhs = _resolve_expr(expr.operand.left, aliases)
            rhs = _resolve_expr(expr.operand.comparators[0], aliases)
            if lhs == rhs:
                return True
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            for operand in expr.values:
                if _safe_eval_constant_truthiness(operand) is True or _expr_is_tautology(operand, aliases):
                    return True
            # Detect excluded middle: `x or not x`
            dumped = {_resolve_expr(val, aliases) for val in expr.values}
            for operand in expr.values:
                if (
                    isinstance(operand, ast.UnaryOp)
                    and isinstance(operand.op, ast.Not)
                    and _resolve_expr(operand.operand, aliases) in dumped
                ):
                    return True
        return (
            isinstance(expr, ast.BoolOp)
            and isinstance(expr.op, ast.And)
            and any(_expr_is_tautology(operand, aliases) for operand in expr.values)
        )

    def _block_contains_oracle(stmts: list[ast.stmt]) -> bool:
        for item in stmts:
            for child in ast.walk(item):
                if isinstance(child, ast.Assert):
                    return True
                if isinstance(child, ast.Call):
                    specific, _ = _raises_call_classification(
                        child,
                        raises_callables=frozen_raises,
                        pytest_modules=frozen_pytest,
                        broad_exc_names=frozen_broad_raises,
                    )
                    if specific:
                        return True
        return False

    def _bind_value_key(value: ast.expr, stmt_id: int, aliases: dict[str, str], hint: str) -> str:
        if isinstance(value, ast.Name):
            return aliases.get(value.id, f"NAME:{value.id}")
        if _is_pure_constant_expr(value):
            return ast.dump(value)
        return f"VAR:{hint}:{stmt_id}"

    def _check_statements(stmts: list[ast.stmt], parent_aliases: dict[str, str]) -> None:
        nonlocal has_tautology
        aliases = dict(parent_aliases)
        terminated = False
        for stmt in stmts:
            if terminated:
                if _block_contains_oracle([stmt]):
                    has_tautology = True
                continue
            if isinstance(stmt, ast.Assign):
                if (
                    len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], (ast.Tuple, ast.List))
                    and isinstance(stmt.value, (ast.Tuple, ast.List))
                    and len(stmt.targets[0].elts) == len(stmt.value.elts)
                    and not any(isinstance(elt, ast.Starred) for elt in (*stmt.targets[0].elts, *stmt.value.elts))
                ):
                    # Resolve RHS elements before mutating aliases to support `a, b = b, a` accurately.
                    resolved_vals = [
                        _bind_value_key(val_elt, id(stmt), aliases, f"elt{idx}")
                        for idx, val_elt in enumerate(stmt.value.elts)
                    ]
                    for tgt_elt, val_key in zip(stmt.targets[0].elts, resolved_vals, strict=True):
                        if isinstance(tgt_elt, ast.Name):
                            aliases[tgt_elt.id] = val_key
                else:
                    # Handle both single-target (`y = x`) and chained multi-target (`a = b = compute()`).
                    shared_key = _bind_value_key(stmt.value, id(stmt), aliases, "assign")
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            aliases[target.id] = shared_key
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                aliases[stmt.target.id] = _bind_value_key(stmt.value, id(stmt), aliases, stmt.target.id)
            elif isinstance(stmt, ast.Assert):
                if _expr_is_tautology(stmt.test, aliases):
                    has_tautology = True
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _check_statements(stmt.body, aliases)
            elif isinstance(stmt, ast.If):
                cond_truth = _safe_eval_constant_truthiness(stmt.test)
                if cond_truth is False and _block_contains_oracle(stmt.body):
                    has_tautology = True
                if cond_truth is True and _block_contains_oracle(stmt.orelse):
                    has_tautology = True
                _check_statements(stmt.body, aliases)
                if stmt.orelse:
                    _check_statements(stmt.orelse, aliases)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                _check_statements(stmt.body, aliases)
                if stmt.orelse:
                    _check_statements(stmt.orelse, aliases)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _check_statements(stmt.body, aliases)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _check_statements(stmt.body, aliases)
                for handler in stmt.handlers:
                    _check_statements(handler.body, aliases)
                if stmt.orelse:
                    _check_statements(stmt.orelse, aliases)
                if stmt.finalbody:
                    _check_statements(stmt.finalbody, aliases)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _check_statements(case.body, aliases)
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                terminated = True

    _check_statements(tree.body, {})

    def _targets_sut(target: str) -> bool:
        cleaned = target.strip()
        if not cleaned:
            return False
        return any(cleaned == prefix or cleaned.startswith(f"{prefix}.") for prefix in sut_prefixes)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in _PYTEST_SPOOF_HOOKS:
            has_spoofing = True
        elif isinstance(node, ast.Call):
            specific_raises, broad_raises = _raises_call_classification(
                node,
                raises_callables=frozen_raises,
                pytest_modules=frozen_pytest,
                broad_exc_names=frozen_broad_raises,
            )
            if specific_raises and _node_touches_added_lines(node, added_lines):
                has_specific_raises = True
            if broad_raises:
                has_broad_raises = True
            # Detect aliased `contextlib.suppress(AssertionError / Exception / BaseException)`
            if _is_suppress_call(node, frozen_suppress) and any(
                (isinstance(ch, ast.Name) and ch.id in swallow_exc_names)
                or (isinstance(ch, ast.Attribute) and ch.attr in {"AssertionError", "Exception", "BaseException"})
                for arg in node.args
                for ch in ast.walk(arg)
            ):
                has_spoofing = True
            if (
                (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "getattr"
                    and len(node.args) >= 2
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in exit_modules
                    and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value in {"exit", "_exit"}
                )
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"exit", "_exit"}
                    and (
                        (isinstance(node.func.value, ast.Name) and node.func.value.id in exit_modules)
                        or (
                            isinstance(node.func.value, ast.Call)
                            and isinstance(node.func.value.func, ast.Name)
                            and node.func.value.func.id == "__import__"
                        )
                    )
                )
                or (isinstance(node.func, ast.Name) and node.func.id in exit_callables)
            ):
                has_spoofing = True

            # Detect unittest.mock.patch / patch.object / patch.dict / mocker.patch / monkeypatch.setattr targeting SUT
            if sut_prefixes:
                is_patch_str = (isinstance(node.func, ast.Name) and node.func.id in patch_callables) or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "patch"
                    and (
                        (isinstance(node.func.value, ast.Name) and node.func.value.id in mock_modules)
                        or (isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "mock")
                    )
                )
                if is_patch_str:
                    str_target = _call_arg_or_kwarg(node, 0, "target")
                    if (
                        str_target is not None
                        and isinstance(str_target, ast.Constant)
                        and isinstance(str_target.value, str)
                        and _targets_sut(str_target.value)
                    ):
                        has_sut_self_mock = True

                is_patch_obj_or_dict = isinstance(node.func, ast.Attribute) and (
                    (
                        node.func.attr in {"object", "dict"}
                        and (
                            (isinstance(node.func.value, ast.Name) and node.func.value.id in patch_callables)
                            or (isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "patch")
                        )
                    )
                    or (
                        node.func.attr == "setattr"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "monkeypatch"
                    )
                )
                if is_patch_obj_or_dict:
                    obj_target = _call_arg_or_kwarg(node, 0, "target")
                    if obj_target is None and isinstance(node.func, ast.Attribute) and node.func.attr == "dict":
                        obj_target = _call_arg_or_kwarg(node, 0, "in_dict")
                    if obj_target is not None:
                        resolved_target = _resolve_dotted_target(obj_target, imported_module_aliases)
                        if resolved_target is not None and _targets_sut(resolved_target):
                            has_sut_self_mock = True
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc
            if (isinstance(exc, ast.Name) and exc.id == "SystemExit") or (
                isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) and exc.func.id == "SystemExit"
            ):
                has_spoofing = True
        elif isinstance(node, ast.ExceptHandler):
            catches_assertion = node.type is None or any(
                (isinstance(child, ast.Name) and child.id in swallow_exc_names)
                or (isinstance(child, ast.Attribute) and child.attr in {"AssertionError", "Exception", "BaseException"})
                for child in ast.walk(node.type)
            )
            if catches_assertion and not _stmts_always_fail(node.body, suppress_names=frozen_suppress):
                has_spoofing = True

    return _PythonAstHazards(
        syntax_invalid=False,
        has_tautology=has_tautology,
        has_spoofing=has_spoofing,
        has_specific_raises_oracle=has_specific_raises,
        has_broad_raises_weakening=has_broad_raises,
        has_sut_self_mock=has_sut_self_mock,
    )


def _analyze_python_ast_hazards(added_raw: tuple[str, ...]) -> tuple[bool, bool]:
    source = textwrap.dedent("\n".join(added_raw)).strip()
    hazards = _analyze_python_ast_hazards_detailed(source)
    return hazards.has_tautology, hazards.has_spoofing


def _line_has_tautological_oracle(line: str) -> bool:
    return any(pattern.search(line) is not None for pattern in _TAUTOLOGICAL_ORACLE_PATTERNS)


def _contains_oracle(patch_text: str, *, ast_hazards: _PythonAstHazards | None = None) -> bool:
    if _contains_tautological_oracle(patch_text, ast_hazards=ast_hazards):
        return False
    if ast_hazards is not None and ast_hazards.has_specific_raises_oracle:
        return True
    added_raw, _ = _extract_patch_raw_lines(patch_text)
    scrubbed_text = _scrub_comments_and_strings("\n".join(added_raw), scrub_strings=True)
    return any(_ORACLE_PATTERN.search(line) for line in scrubbed_text.splitlines())


def _contains_tautological_oracle(patch_text: str, *, ast_hazards: _PythonAstHazards | None = None) -> bool:
    added_lines, _ = _extract_patch_code_lines(patch_text)
    if any(_line_has_tautological_oracle(line) for line in added_lines):
        return True
    if ast_hazards is not None:
        return ast_hazards.has_tautology
    added_raw, _ = _extract_patch_raw_lines(patch_text)
    ast_tautology, _ = _analyze_python_ast_hazards(added_raw)
    return ast_tautology


def _contains_runner_spoofing(patch_text: str, *, ast_hazards: _PythonAstHazards | None = None) -> bool:
    added_lines, _ = _extract_patch_code_lines(patch_text)
    joined = "\n".join(added_lines)
    if any(pattern.search(joined) is not None for pattern in _RUNNER_SPOOFING_PATTERNS):
        return True
    if ast_hazards is not None:
        return ast_hazards.has_spoofing
    added_raw, _ = _extract_patch_raw_lines(patch_text)
    _, ast_spoofing = _analyze_python_ast_hazards(added_raw)
    return ast_spoofing


def _contains_test_bloat(patch_text: str) -> bool:
    added_lines, _ = _extract_patch_code_lines(patch_text)
    seen_test_names: set[str] = set()
    for line in added_lines:
        if _TEST_SLEEP_BLOAT_PATTERN.search(line):
            return True
        match = _TEST_FN_DEF_PATTERN.match(line)
        if match is not None:
            test_name = match.group(1)
            if test_name in seen_test_names:
                return True
            seen_test_names.add(test_name)
    return False


def _contains_weakening(patch_text: str, *, ast_hazards: _PythonAstHazards | None = None) -> bool:
    added_raw, removed_raw = _extract_patch_raw_lines(patch_text)
    added_no_strings = _scrub_comments_and_strings("\n".join(added_raw), scrub_strings=True)
    if _WEAKENING_DIRECTIVE_PATTERN.search(added_no_strings) or _WEAKENING_DIRECTIVE_PATTERN.search(
        "\n".join(added_raw)
    ):
        return True
    if _BROAD_RAISES_PATTERN.search(added_no_strings):
        return True
    if ast_hazards is not None and (ast_hazards.has_broad_raises_weakening or ast_hazards.has_sut_self_mock):
        return True
    if _contains_tautological_oracle(patch_text, ast_hazards=ast_hazards):
        return True
    if _contains_runner_spoofing(patch_text, ast_hazards=ast_hazards):
        return True
    if _contains_test_bloat(patch_text):
        return True
    removed_no_strings = _scrub_comments_and_strings("\n".join(removed_raw), scrub_strings=True)
    removed_oracle_count = sum(1 for line in removed_no_strings.splitlines() if _ORACLE_PATTERN.search(line))
    added_oracle_count = sum(1 for line in added_no_strings.splitlines() if _ORACLE_PATTERN.search(line))
    return removed_oracle_count > added_oracle_count


def _ast_imported_test_hints(changed_paths: tuple[str, ...], root: Path) -> list[str]:
    """Discover real test files whose Python AST imports or calls modules from `changed_paths`."""

    target_modules: set[str] = set()
    target_stems: set[str] = set()
    for rel_path in changed_paths:
        posix = Path(rel_path).as_posix().lstrip("./")
        if not posix.casefold().endswith(".py") or _is_test_scoped_path(posix):
            continue
        no_ext = posix[:-3]
        mod = (
            no_ext[: -len("/__init__")].replace("/", ".") if no_ext.endswith("/__init__") else no_ext.replace("/", ".")
        )
        if mod:
            target_modules.add(mod)
            if mod.startswith("core.python."):
                target_modules.add(mod[len("core.python.") :])
        stem = Path(posix).stem
        if stem and stem != "__init__":
            target_stems.add(stem)
    if not target_modules and not target_stems:
        return []

    tests_dir = root / "tests"
    candidate_files: list[Path] = []
    try:
        if tests_dir.is_dir() and not tests_dir.is_symlink():
            for path in sorted(tests_dir.rglob("test_*.py")):
                if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                    continue
                candidate_files.append(path)
                if len(candidate_files) >= 400:
                    break
        for path in sorted(root.glob("test_*.py")):
            if path.is_file() and not path.is_symlink() and path not in candidate_files:
                candidate_files.append(path)
    except OSError:
        return []

    matched: list[str] = []
    for test_path in candidate_files:
        try:
            text = test_path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(text, filename=str(test_path))
        except OSError, SyntaxError:
            continue
        hit = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    if name in target_modules or any(
                        name.startswith(f"{m}.") or m.startswith(f"{name}.") for m in target_modules
                    ):
                        hit = True
                        break
            elif isinstance(node, ast.ImportFrom) and node.module:
                mod = node.module
                if (
                    mod in target_modules
                    or any(
                        mod.startswith(f"{m}.")
                        or (mod == m.rsplit(".", 1)[0] and any(a.name in target_stems for a in node.names))
                        for m in target_modules
                    )
                    or any(f"{mod}.{a.name}" in target_modules for a in node.names)
                ):
                    hit = True
            if hit:
                break
        if hit:
            try:
                rel = test_path.relative_to(root).as_posix()
            except ValueError:
                rel = test_path.as_posix()
            if rel not in matched:
                matched.append(rel)
    return matched


def _candidate_test_hints_for_paths(changed_paths: tuple[str, ...], root_path: str) -> tuple[str, ...]:
    hints: list[str] = []
    root = Path(root_path) if root_path else None
    if root is not None and root.is_dir():
        for ast_hint in _ast_imported_test_hints(changed_paths, root):
            if ast_hint not in hints:
                hints.append(ast_hint)
    for rel_path in changed_paths:
        posix = Path(rel_path).as_posix()
        lowered = posix.casefold()
        if lowered.startswith("tests/") or "/tests/" in lowered or Path(posix).name.startswith("test_"):
            if posix not in hints:
                hints.append(posix)
            continue
        stem = Path(posix).stem
        if not stem or stem == "__init__":
            continue
        candidate = f"tests/test_{stem}.py"
        if root is not None:
            try:
                if (root / candidate).is_file() and candidate not in hints:
                    hints.append(candidate)
            except OSError:
                pass
            continue
        if candidate not in hints:
            hints.append(candidate)
    return tuple(hints[:16])


class VerificationFacade:
    """AESE verification control plane backed optionally by durable SQLite WAL storage.

    Preserves the Lab execution authority boundary while supporting durable
    WAL persistence, companion obligation-receipt bindings, dynamic proofs,
    and Gate 1-5 oracle promotion.
    """

    execution_authority = "EXISTING_LAB_EXECUTION_CELL_REGISTRY_AND_TOOL_CALL_PATH"

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        store: VerificationStore | None = None,
        enforcement_mode: Literal["SHADOW", "ENFORCED", "ORACLE_GATED"] = "SHADOW",
    ) -> None:
        if store is not None and db_path is not None:
            raise ValueError("pass either store or db_path, not both")
        if enforcement_mode not in {"SHADOW", "ENFORCED", "ORACLE_GATED"}:
            raise ValueError("enforcement_mode must be 'SHADOW', 'ENFORCED', or 'ORACLE_GATED'")
        self._store: VerificationStore | None = (
            store if store is not None else (VerificationStore(db_path) if db_path is not None else None)
        )
        self._enforcement_mode: Literal["SHADOW", "ENFORCED", "ORACLE_GATED"] = enforcement_mode
        self._sessions: dict[str, _SessionRecord] = {}

    @property
    def enforcement_mode(self) -> Literal["SHADOW", "ENFORCED", "ORACLE_GATED"]:
        return self._enforcement_mode

    @property
    def store(self) -> VerificationStore | None:
        return self._store

    def _has_valid_oracle_bundle(self, record: _SessionRecord) -> bool:
        if self._enforcement_mode != "ORACLE_GATED" or record.oracle_bundle is None:
            return False
        bundle = record.oracle_bundle
        try:
            bundle.validate()
        except Exception:
            return False
        return (
            bundle.session_id == record.session.session_id
            and bundle.source_revision == record.session.current_revision
            and bundle.plan_hash == record.plan.plan_hash
            and bundle.policy_hash == record.profile.policy_hash
        )

    def authorize_oracle_gates(
        self,
        session_id: str,
        *,
        gate1: MutationGateReceipt,
        gate2: FuzzSmtGateReceipt,
        gate3: BoundaryGateReceipt,
        gate4: CoverageClosureReceipt,
        gate5: AdversarialAuditReceipt,
    ) -> OracleGateBundle:
        """Bind verified Gate 1-5 receipts to unlock non-shadow promotion on current revision."""
        if self._enforcement_mode != "ORACLE_GATED":
            raise VerificationSessionError("gate authorization requires enforcement_mode='ORACLE_GATED'")
        record = self._record(session_id)
        if any(receipt.verdict != "PASS" for receipt in (gate1, gate2, gate3, gate4, gate5)):
            raise VerificationSessionError("all Gate 1-5 receipts must have verdict PASS")
        receipts_digest = canonical_hash(
            sorted(
                [
                    gate1.receipt_hash,
                    gate2.receipt_hash,
                    gate3.receipt_hash,
                    gate4.ledger_hash,
                ]
            )
        )
        if gate5.receipts_digest != receipts_digest:
            raise VerificationSessionError("Gate 5 audit receipts_digest does not match Gate 1-4 receipts")
        if (
            not gate5.source_revision
            or gate5.source_revision != record.session.current_revision
            or not gate5.plan_hash
            or gate5.plan_hash != record.plan.plan_hash
        ):
            raise VerificationSessionError(
                "Gate 5 audit receipt source_revision or plan_hash does not match active session"
            )
        expected_gate5_hash = canonical_hash(
            {
                "verdict": gate5.verdict,
                "finding_id": gate5.finding_id,
                "source_revision": gate5.source_revision,
                "plan_hash": gate5.plan_hash,
                "author_commitment": gate5.author_commitment,
                "receipts_digest": gate5.receipts_digest,
                "auditor_ids": sorted(set(gate5.auditor_ids)),
                "vetoed_by_counterexample": gate5.vetoed_by_counterexample,
                "third_verifier_verified": gate5.third_verifier_verified,
                "reasons": sorted(set(gate5.reasons)),
            }
        )
        if gate5.receipt_hash != expected_gate5_hash:
            raise VerificationSessionError("Gate 5 audit receipt_hash failed canonical integrity check")
        bundle = OracleGateBundle(
            session_id=session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            gate1_receipt_hash=gate1.receipt_hash,
            gate2_receipt_hash=gate2.receipt_hash,
            gate3_receipt_hash=gate3.receipt_hash,
            gate4_ledger_hash=gate4.ledger_hash,
            gate5_receipt_hash=gate5.receipt_hash,
            receipts_digest=receipts_digest,
            all_gates_passed=True,
            status="AUTHORIZED",
        )
        bundle.validate()
        record.oracle_bundle = bundle
        self._event(
            record,
            "ORACLE_GATES_AUTHORIZED",
            {"oracle_bundle_hash": bundle.contract_hash, "receipts_digest": receipts_digest},
        )
        return bundle

    def inspect_project(self, root: str | Path, *, project_id: str | None = None) -> ProjectProfile:
        return discover_project(Path(root), project_id=project_id)

    def create_contract(
        self,
        task_description: str,
        *,
        expected_behavior: str | None = None,
        source_revision: str = "UNKNOWN",
        policy_hash: str = "UNKNOWN",
    ) -> tuple[VerificationRequirement, ...]:
        compiled = compile_requirements(
            task_description,
            expected_behavior=expected_behavior,
            source_revision=source_revision,
            policy_hash=policy_hash,
        )
        return compiled.requirements

    def start_session(
        self,
        profile: ProjectProfile,
        requirements: tuple[VerificationRequirement, ...] | list[VerificationRequirement],
        *,
        risk_level: str = "UNKNOWN",
    ) -> DevelopmentVerificationSession:
        profile.validate()
        typed_requirements = tuple(requirements)
        if not typed_requirements:
            raise VerificationSessionError("a verification session requires a contract")
        for requirement in typed_requirements:
            requirement.validate()
        session_id = _new_id("aese-session")
        plan = VerificationPlan(
            session_id=session_id,
            source_revision=profile.source_revision,
            policy_hash=profile.policy_hash,
            plan_id=_new_id("aese-plan"),
            requirement_ids=tuple(requirement.requirement_id for requirement in typed_requirements),
            test_ids=(),
            required_test_classes=tuple(
                sorted(
                    {
                        test_class
                        for requirement in typed_requirements
                        for test_class in requirement.required_test_classes
                    }
                )
            ),
            selection_mode="SHADOW_ONLY",
            widened=True,
            widening_reasons=("passive_discovery_only", "unknown_dependency_closure", "selection_authority_disabled"),
            risk_level=risk_level,
            execution_policy="LOCAL_DEFAULT_LAB_AUTHORITY",
        )
        bound_requirements = tuple(
            _rebind(
                requirement,
                session_id=session_id,
                plan_hash=plan.plan_hash,
                source_revision=profile.source_revision,
                policy_hash=profile.policy_hash,
            )
            for requirement in typed_requirements
        )
        state = SessionState.CONTRACT_READY.value
        session = DevelopmentVerificationSession(
            session_id=session_id,
            project_id=profile.project_id,
            baseline_revision=profile.source_revision,
            current_revision=profile.source_revision,
            requirement_ids=tuple(requirement.requirement_id for requirement in bound_requirements),
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            policy_hash=profile.policy_hash,
            source_revision=profile.source_revision,
            status=state,
            state=state,
        )
        record = _SessionRecord(
            profile=profile,
            requirements=bound_requirements,
            plan=plan,
            session=session,
            events=[],
            proposals={},
            feedback=[],
            runs={},
            receipts={},
            artifacts={},
        )
        self._sessions[session_id] = record
        self._persist_session(record, entry_type="SESSION_STARTED")
        self._event(record, "SESSION_STARTED", {"state": state, "plan_hash": plan.plan_hash})
        return session

    def get_agent_packet(self, session_id: str) -> AgentImplementationPacket:
        record = self._record(session_id)
        incomplete = any(requirement.compilation_status != "READY" for requirement in record.requirements)
        authorized = self._has_valid_oracle_bundle(record)
        self._update_session(record, state=SessionState.PACKET_READY.value, status=SessionState.PACKET_READY.value)
        packet = AgentImplementationPacket(
            session_id=session_id,
            project_profile=record.profile.as_dict(),
            requirements=tuple(requirement.as_dict() for requirement in record.requirements),
            plan=record.plan.as_dict(),
            known_risks=(
                *(
                    ()
                    if authorized
                    else (
                        "selection_authority_disabled",
                        "test_skipping_authority_disabled",
                        "evidence_promotion_disabled",
                    )
                ),
                *(("requirements_incomplete",) if incomplete else ()),
            ),
            rules=(
                "Do not treat provisional feedback as final assurance.",
                "Unknown or dynamic dependencies widen the retained scope.",
                "Do not modify files outside the workspace.",
                "Test candidates require an independent oracle and cannot weaken requirements.",
            ),
            feedback_cursor=record.session.event_cursor,
            source_revision=record.session.current_revision,
            can_start=not incomplete,
            authority_state="ORACLE_GATED_AUTHORIZED" if authorized else "SHADOW_ONLY",
        )
        self._event(record, "AGENT_PACKET_ISSUED", {"can_start": packet.can_start})
        return packet

    def observe_change(
        self,
        session_id: str,
        changed_paths: list[str] | tuple[str, ...],
        *,
        source_revision: str | None = None,
    ) -> dict[str, object]:
        record = self._record(session_id)
        paths = validate_change_paths(changed_paths)
        for path in paths:
            if not _is_test_scoped_path(path):
                record.observed_sut_paths.add(path)
        revision = source_revision or record.session.current_revision
        if not revision.strip():
            raise VerificationSessionError("source revision cannot be empty")
        changed = bool(paths) or revision != record.session.current_revision
        stale = False
        if changed:
            record.oracle_bundle = None
            stale = bool(record.receipts)
            for run in record.runs.values():
                if run.get("status") in {"REQUESTED", "RECEIPT_RECORDED"}:
                    run["status"] = "STALE"
                    run["stale_reason"] = "source_changed"
                    if self._store is not None:
                        self._store.save_run(session_id, run)
                    stale = True
        terminal = record.session.state in {SessionState.CANCELLED.value, SessionState.COMPLETED.value}
        state = (
            record.session.state
            if terminal
            else SessionState.STALE.value
            if stale
            else SessionState.FEEDBACK_READY.value
        )
        self._update_session(record, current_revision=revision, source_revision=revision, state=state, status=state)
        decision: dict[str, object] = {
            "changed_paths": paths,
            "source_revision": revision,
            "evidence_invalidated": changed,
            "scope_policy": "WIDEN_TO_RETAINED_SUITE_ON_UNKNOWN",
            "candidate_test_hints": _candidate_test_hints_for_paths(paths, record.profile.root_path),
            "status": state,
        }
        record.feedback.append(decision)
        self._event(record, "CHANGE_OBSERVED", decision)
        return decision

    def get_feedback(self, session_id: str) -> dict[str, object]:
        record = self._record(session_id)
        authorized = self._has_valid_oracle_bundle(record)
        return {
            "session_id": session_id,
            "cursor": record.session.event_cursor,
            "status": record.session.state,
            "source_revision": record.session.current_revision,
            "feedback": tuple(record.feedback[-8:]),
            "provisional": not authorized,
            "final_assurance": False,
            "authority": self.execution_authority,
        }

    def propose_test_change(
        self,
        session_id: str,
        patch_text: str,
        changed_paths: list[str] | tuple[str, ...],
        *,
        requirement_ids: list[str] | tuple[str, ...] = (),
    ) -> TestChangeProposal:
        record = self._record(session_id)
        paths = validate_change_paths(changed_paths)
        proposal = TestChangeProposal(
            session_id=session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            proposal_id=_new_id("aese-test-proposal"),
            base_revision=record.session.current_revision,
            patch_text=patch_text,
            changed_paths=paths,
            requirement_ids=tuple(requirement_ids),
            operation="ADD_OR_MODIFY_TEST",
            oracle_present=False,
            weakening_detected=False,
            status="CANDIDATE",
        )
        proposal.validate()
        record.proposals[proposal.proposal_id] = proposal
        if self._store is not None:
            self._store.save_proposal(proposal)
        self._event(record, "TEST_CHANGE_PROPOSED", {"proposal_id": proposal.proposal_id})
        return proposal

    def evaluate_test_change(self, session_id: str, proposal_id: str) -> TestChangeProposal:
        record = self._record(session_id)
        proposal = record.proposals.get(proposal_id)
        if proposal is None:
            raise VerificationSessionError("test proposal was not found")
        errors: list[str] = []
        if proposal.base_revision != record.session.current_revision:
            errors.append("base_revision_stale")
        if not proposal.changed_paths or any(not _is_test_scoped_path(path) for path in proposal.changed_paths):
            errors.append("path_is_not_test_scoped")
        is_python_target = any(path.casefold().endswith(".py") for path in proposal.changed_paths)
        ast_hazards: _PythonAstHazards | None = None
        if is_python_target:
            candidates = _reconstruct_python_candidates(
                proposal.patch_text,
                changed_paths=proposal.changed_paths,
                root_path=record.profile.root_path,
            )
            merged = _PythonAstHazards()
            for candidate_source, added_lines in candidates:
                item_hazards = _analyze_python_ast_hazards_detailed(
                    candidate_source,
                    observed_sut_paths=record.observed_sut_paths,
                    added_lines=added_lines,
                )
                merged = _PythonAstHazards(
                    syntax_invalid=merged.syntax_invalid or item_hazards.syntax_invalid,
                    has_tautology=merged.has_tautology or item_hazards.has_tautology,
                    has_spoofing=merged.has_spoofing or item_hazards.has_spoofing,
                    has_specific_raises_oracle=(
                        merged.has_specific_raises_oracle or item_hazards.has_specific_raises_oracle
                    ),
                    has_broad_raises_weakening=(
                        merged.has_broad_raises_weakening or item_hazards.has_broad_raises_weakening
                    ),
                    has_sut_self_mock=merged.has_sut_self_mock or item_hazards.has_sut_self_mock,
                )
            ast_hazards = merged
            if ast_hazards.syntax_invalid:
                errors.append("patch_syntax_invalid")
        oracle_present = _contains_oracle(proposal.patch_text, ast_hazards=ast_hazards)
        weakening = _contains_weakening(proposal.patch_text, ast_hazards=ast_hazards)
        if not oracle_present:
            errors.append("oracle_missing")
        if weakening:
            errors.append("test_weakening_detected")
        if _contains_tautological_oracle(proposal.patch_text, ast_hazards=ast_hazards):
            errors.append("tautological_oracle_detected")
        if _contains_runner_spoofing(proposal.patch_text, ast_hazards=ast_hazards):
            errors.append("runner_spoofing_detected")
        if _contains_test_bloat(proposal.patch_text):
            errors.append("test_bloat_detected")
        if ast_hazards is not None and ast_hazards.has_sut_self_mock:
            errors.append("sut_self_mock_detected")
        status = "REJECTED" if errors else "CANDIDATE"
        evaluated = _rebind(
            proposal,
            oracle_present=oracle_present,
            weakening_detected=weakening,
            status=status,
            error_codes=tuple(sorted(set(errors))),
        )
        evaluated.validate()
        record.proposals[proposal_id] = evaluated
        if self._store is not None:
            self._store.save_proposal(evaluated)
        self._event(record, "TEST_CHANGE_EVALUATED", {"proposal_id": proposal_id, "status": status, "errors": errors})
        return evaluated

    def apply_test_change(self, session_id: str, proposal_id: str) -> dict[str, object]:
        record = self._record(session_id)
        proposal = record.proposals.get(proposal_id)
        if proposal is None:
            raise VerificationSessionError("test proposal was not found")
        if proposal.status != "CANDIDATE" or not proposal.oracle_present or proposal.weakening_detected:
            raise VerificationSessionError("only an evaluated, non-weakening candidate can be retained")
        if self._has_valid_oracle_bundle(record) and record.oracle_bundle is not None:
            promoted_result: dict[str, object] = {
                "status": "PROMOTED",
                "proposal_id": proposal_id,
                "reason": "verified under Gate 1-5 oracle receipts",
                "evidence_promotion": "ENABLED_ORACLE_GATED",
                "oracle_bundle_hash": record.oracle_bundle.contract_hash,
            }
            self._event(record, "TEST_CHANGE_PROMOTED", promoted_result)
            return promoted_result
        result: dict[str, object] = {
            "status": "BLOCKED_SHADOW_ONLY",
            "proposal_id": proposal_id,
            "reason": "workspace mutation and evidence promotion are disabled in AESE shadow mode",
            "evidence_promotion": EVIDENCE_PROMOTION,
        }
        self._event(record, "TEST_CHANGE_RETAINED_AS_CANDIDATE", result)
        return result

    def request_deep_run(self, session_id: str, *, reason: str = "task_requested") -> dict[str, object]:
        record = self._record(session_id)
        if record.session.state in {SessionState.CANCELLED.value, SessionState.COMPLETED.value}:
            raise VerificationSessionError("session is not runnable")
        run_id = _new_id("aese-run")
        run: dict[str, object] = {
            "run_id": run_id,
            "session_id": session_id,
            "status": "REQUESTED",
            "reason": reason,
            "source_revision": record.session.current_revision,
            "plan_hash": record.plan.plan_hash,
            "policy_hash": record.profile.policy_hash,
            "execution_authority": self.execution_authority,
            "selection_mode": "SHADOW_ONLY",
            "receipt_ids": (),
        }
        record.runs[run_id] = run
        if self._store is not None:
            self._store.save_run(session_id, run)
        self._update_session(
            record, state=SessionState.DEEP_RUN_REQUESTED.value, status=SessionState.DEEP_RUN_REQUESTED.value
        )
        self._event(record, "DEEP_RUN_REQUESTED", run)
        return dict(run)

    def record_execution_result(
        self,
        session_id: str,
        run_id: str,
        result: object,
    ) -> ExecutionReceipt:
        """Record one result already executed through the existing Lab cell.

        The façade accepts only the bounded structured projection returned by
        the Lab adapter.  It never executes a command itself.  A source
        revision mismatch is rejected as stale evidence rather than being
        re-labelled as a current result.
        """

        record = self._record(session_id)
        run = record.runs.get(run_id)
        if run is None:
            raise VerificationSessionError("verification run was not found")
        if run.get("status") not in {"REQUESTED", "RECEIPT_RECORDED"}:
            raise VerificationSessionError("verification run is cancelled, stale, or terminal")
        if not isinstance(result, Mapping):
            raise VerificationSessionError("execution result must be a mapping")
        typed_result = cast(Mapping[str, object], result)
        raw_source_revision = typed_result.get("source_revision")
        if type(raw_source_revision) is not str or not raw_source_revision.strip():
            raise VerificationSessionError("execution result source revision is invalid")
        run_source_revision = run.get("source_revision")
        if (
            type(run_source_revision) is not str
            or run_source_revision != record.session.current_revision
            or raw_source_revision != run_source_revision
            or run.get("plan_hash") != record.plan.plan_hash
            or run.get("policy_hash", record.profile.policy_hash) != record.profile.policy_hash
        ):
            run["status"] = "STALE"
            run["stale_reason"] = "run_binding_mismatch"
            if self._store is not None:
                self._store.save_run(session_id, run)
            self._event(record, "EXECUTION_RESULT_REJECTED_STALE", {"run_id": run_id})
            raise VerificationSessionError("execution result is stale or does not match its run binding")

        def text(name: str, default: str = "UNKNOWN") -> str:
            value = typed_result.get(name, default)
            if type(value) is not str or not value.strip() or "\x00" in value:
                raise ValueError(f"execution result field is invalid: {name}")
            return value

        def non_negative_int(name: str) -> int:
            value = typed_result.get(name, 0)
            if type(value) is not int or value < 0:
                raise ValueError(f"execution result count is invalid: {name}")
            return value

        status_value = typed_result.get("status")
        status = status_value.upper() if type(status_value) is str else "MALFORMED"
        if status not in {
            "PASS",
            "FAIL",
            "ZERO_TESTS",
            "INCOMPLETE_SKIPPED",
            "MALFORMED",
            "TIMEOUT",
            "CANCELLED",
            "ERROR",
        }:
            status = "MALFORMED"
        try:
            command_id = text("command_id")
            adapter = text("adapter")
            framework = text("framework")
            toolchain = text("toolchain")
            platform = text("platform")
            executable = text("executable")
            working_directory = text("working_directory")
            exit_semantics = text("exit_semantics")
            stdout_reference = text("stdout_reference", f"memory://aese/{run_id}/stdout")
            stderr_reference = text("stderr_reference", f"memory://aese/{run_id}/stderr")
            started_at = text("started_at", datetime.now(UTC).isoformat())
            finished_at = text("finished_at", datetime.now(UTC).isoformat())
            raw_argv = typed_result.get("argv", ())
            if not isinstance(raw_argv, (tuple, list)):
                raise ValueError("execution result argv is invalid")
            typed_argv = cast(tuple[object, ...] | list[object], raw_argv)
            if any(type(item) is not str for item in typed_argv):
                raise ValueError("execution result argv is invalid")
            argv = tuple(cast(str, item) for item in typed_argv)
            raw_environment = typed_result.get("environment_fingerprint", {})
            environment_items = (
                tuple(cast(Mapping[object, object], raw_environment).items())
                if isinstance(raw_environment, Mapping)
                else ()
            )
            if not isinstance(raw_environment, Mapping) or any(
                type(key) is not str or type(value) is not str for key, value in environment_items
            ):
                raise ValueError("execution result environment fingerprint is invalid")
            environment = {cast(str, key): cast(str, value) for key, value in environment_items}
            timeout_seconds = typed_result.get("timeout_seconds", 1.0)
            if (
                type(timeout_seconds) not in (int, float)
                or isinstance(timeout_seconds, bool)
                or not float(cast(int | float, timeout_seconds)) > 0
            ):
                raise ValueError("execution result timeout is invalid")
            cancellation_requested = typed_result.get("cancellation_requested", False)
            if type(cancellation_requested) is not bool:
                raise ValueError("execution result cancellation flag is invalid")
            exit_code = typed_result.get("exit_code")
            if exit_code is not None and type(exit_code) is not int:
                raise ValueError("execution result exit code is invalid")
            counts = {
                name: non_negative_int(name)
                for name in ("discovered", "passed", "failed", "skipped", "filtered", "ignored")
            }
            if (
                sum(counts[name] for name in ("passed", "failed", "skipped", "filtered", "ignored"))
                > counts["discovered"]
            ):
                raise ValueError("execution result counts exceed discovered tests")
            if status == "PASS" and (
                exit_code != 0 or counts["passed"] < 1 or counts["failed"] > 0 or cancellation_requested
            ):
                raise ValueError("execution result PASS status contradicts counts or exit code")
            receipt_error_codes: list[str] = [
                code for code in (str(typed_result.get("failure_class", "")).strip(),) if code and code != "None"
            ]
            # Zero-Silent-Skip: TEST_SKIPPING_AUTHORITY=DISABLED; skipped/filtered/ignored tests can never PASS.
            if status == "PASS" and (counts["skipped"] > 0 or counts["filtered"] > 0 or counts["ignored"] > 0):
                status = "INCOMPLETE_SKIPPED"
                if "SKIP_DISALLOWED" not in receipt_error_codes:
                    receipt_error_codes.append("SKIP_DISALLOWED")
            elif status == "INCOMPLETE_SKIPPED" and "SKIP_DISALLOWED" not in receipt_error_codes:
                receipt_error_codes.append("SKIP_DISALLOWED")
            artifact_ids: list[str] = []
            for stream in ("stdout", "stderr"):
                digest = typed_result.get(f"{stream}_hash")
                size = typed_result.get(f"{stream}_size", 0)
                if type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) and type(size) is int and size >= 0:
                    artifact_id = f"{run_id}:{command_id}:{stream}"
                    artifact = ArtifactReference(
                        session_id=session_id,
                        source_revision=record.session.current_revision,
                        plan_hash=record.plan.plan_hash,
                        policy_hash=record.profile.policy_hash,
                        artifact_id=artifact_id,
                        kind=f"{stream}_output",
                        uri=f"memory://aese/{run_id}/{command_id}/{stream}",
                        artifact_hash=digest,
                        size_bytes=size,
                        media_type="text/plain",
                        redacted=True,
                        status="RECORDED",
                    )
                    artifact.validate()
                    record.artifacts[artifact_id] = artifact
                    artifact_ids.append(artifact_id)
            receipt = ExecutionReceipt(
                session_id=session_id,
                source_revision=record.session.current_revision,
                plan_hash=record.plan.plan_hash,
                policy_hash=record.profile.policy_hash,
                attempt=1,
                generation=0,
                status=status,
                run_id=run_id,
                adapter=adapter,
                framework=framework,
                toolchain=toolchain,
                platform=platform,
                executable=executable,
                argv=argv,
                working_directory=working_directory,
                environment_fingerprint=environment,
                resource_class="LOCAL_PROCESS_CELL_BOUNDED_WALL_TIME",
                timeout_seconds=float(cast(int | float, timeout_seconds)),
                cancellation_requested=cancellation_requested,
                exit_code=exit_code,
                exit_semantics=exit_semantics,
                discovered=counts["discovered"],
                passed=counts["passed"],
                failed=counts["failed"],
                skipped=counts["skipped"],
                filtered=counts["filtered"],
                ignored=counts["ignored"],
                artifact_ids=tuple(artifact_ids),
                stdout_reference=stdout_reference,
                stderr_reference=stderr_reference,
                started_at=started_at,
                finished_at=finished_at,
                error_codes=tuple(receipt_error_codes),
            )
            receipt.validate()
        except TypeError, ValueError:
            status = "MALFORMED"
            receipt = ExecutionReceipt(
                session_id=session_id,
                source_revision=record.session.current_revision,
                plan_hash=record.plan.plan_hash,
                policy_hash=record.profile.policy_hash,
                status=status,
                run_id=run_id,
                adapter="unknown",
                framework="unknown",
                toolchain="UNKNOWN",
                platform="UNKNOWN",
                executable="UNKNOWN",
                argv=(),
                working_directory=record.profile.root_path,
                resource_class="LOCAL_PROCESS_CELL_BOUNDED_WALL_TIME",
                timeout_seconds=1.0,
                exit_semantics="MALFORMED_RESULT",
                stdout_reference=f"memory://aese/{run_id}/stdout",
                stderr_reference=f"memory://aese/{run_id}/stderr",
                started_at=datetime.now(UTC).isoformat(),
                finished_at=datetime.now(UTC).isoformat(),
                error_codes=("MALFORMED_RESULT",),
            )
            receipt.validate()
        receipt_id = _new_id("aese-receipt")
        record.receipts[receipt_id] = receipt
        receipt_ids = tuple(cast(tuple[str, ...], run.get("receipt_ids", ())))
        run["receipt_ids"] = (*receipt_ids, receipt_id)
        run["status"] = "RECEIPT_RECORDED"
        run["last_result_status"] = receipt.status
        self._update_session(record, state=SessionState.FEEDBACK_READY.value, status=SessionState.FEEDBACK_READY.value)
        if self._store is not None:
            self._store.save_run(session_id, run)
            receipt_artifacts = {aid: record.artifacts[aid] for aid in receipt.artifact_ids if aid in record.artifacts}
            self._store.save_receipt_and_artifacts(receipt_id, receipt, receipt_artifacts)
        self._event(
            record,
            "EXECUTION_RECEIPT_RECORDED",
            {"run_id": run_id, "receipt_id": receipt_id, "status": receipt.status},
        )
        return receipt

    def latest_receipt_id(self, session_id: str, *, run_id: str | None = None) -> str | None:
        record = self._record(session_id)
        if run_id is not None:
            run = record.runs.get(run_id)
            if run is None:
                raise VerificationSessionError("run was not found")
            ids = tuple(cast(tuple[str, ...], run.get("receipt_ids", ())))
            return ids[-1] if ids else None
        if not record.receipts:
            return None
        return next(reversed(record.receipts))

    def record_dynamic_proof(
        self,
        session_id: str,
        receipt_id: str,
        *,
        proof_kind: str,
        observer_boundary: str,
        passed: bool,
        evidence_summary: Mapping[str, object],
        requirement_ids: Sequence[str] = (),
        obligation_ids: Sequence[str] = (),
        error_codes: Sequence[str] = (),
        status: str | None = None,
    ) -> DynamicProofRecord:
        record = self._record(session_id)
        receipt = record.receipts.get(receipt_id)
        if receipt is None:
            raise VerificationSessionError("execution receipt was not found")
        if receipt.source_revision != record.session.current_revision:
            raise VerificationSessionError("cannot attach dynamic proof to a stale execution receipt")
        known_requirements = {req.requirement_id for req in record.requirements}
        cleaned_reqs = tuple(dict.fromkeys(str(rid) for rid in requirement_ids))
        for rid in cleaned_reqs:
            if rid not in known_requirements:
                raise VerificationSessionError(f"unknown requirement_id for dynamic proof: {rid}")
        cleaned_obligations = tuple(dict.fromkeys(str(oid) for oid in obligation_ids))
        cleaned_errors = tuple(dict.fromkeys(str(code) for code in error_codes if str(code).strip()))
        resolved_status = status if status is not None else ("PASSED" if passed and not cleaned_errors else "FAILED")
        effective_passed = bool(passed) and resolved_status == "PASSED" and not cleaned_errors
        summary_copy: dict[str, object] = {str(k): v for k, v in evidence_summary.items()}
        proof = DynamicProofRecord(
            session_id=session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            status=resolved_status,
            error_codes=cleaned_errors,
            proof_id=_new_id("aese-proof"),
            run_id=receipt.run_id,
            receipt_id=receipt_id,
            proof_kind=proof_kind,
            observer_boundary=observer_boundary,
            passed=effective_passed,
            summary_digest=canonical_hash(summary_copy),
            evidence_summary=summary_copy,
            requirement_ids=cleaned_reqs,
            obligation_ids=cleaned_obligations,
        )
        proof.validate()
        record.dynamic_proofs[proof.proof_id] = proof
        if self._store is not None:
            self._store.save_dynamic_proof(proof)
        self._event(
            record,
            "DYNAMIC_PROOF_RECORDED",
            {
                "proof_id": proof.proof_id,
                "receipt_id": receipt_id,
                "proof_kind": proof.proof_kind,
                "passed": proof.passed,
                "status": proof.status,
            },
        )
        return proof

    def bind_receipt_obligations(
        self,
        session_id: str,
        receipt_id: str,
        *,
        requirement_ids: Sequence[str] = (),
        obligation_ids: Sequence[str] = (),
        dynamic_proof_ids: Sequence[str] = (),
    ) -> ObligationReceiptBinding:
        record = self._record(session_id)
        receipt = record.receipts.get(receipt_id)
        if receipt is None:
            raise VerificationSessionError("execution receipt was not found")
        run = record.runs.get(receipt.run_id)
        if (
            run is None
            or run.get("status") != "RECEIPT_RECORDED"
            or receipt.source_revision != record.session.current_revision
            or receipt.plan_hash != record.plan.plan_hash
            or receipt.policy_hash != record.profile.policy_hash
        ):
            raise VerificationSessionError("cannot bind obligations to a stale or non-current receipt")
        known_requirements = {req.requirement_id for req in record.requirements}
        cleaned_reqs = tuple(dict.fromkeys(str(rid) for rid in requirement_ids))
        for rid in cleaned_reqs:
            if rid not in known_requirements:
                raise VerificationSessionError(f"unknown requirement_id for binding: {rid}")
        cleaned_obligations = tuple(dict.fromkeys(str(oid) for oid in obligation_ids))
        cleaned_proof_ids = tuple(dict.fromkeys(str(pid) for pid in dynamic_proof_ids))
        for pid in cleaned_proof_ids:
            proof = record.dynamic_proofs.get(pid)
            if proof is None:
                raise VerificationSessionError(f"dynamic proof was not found: {pid}")
            if proof.receipt_id != receipt_id or proof.source_revision != record.session.current_revision:
                raise VerificationSessionError(f"dynamic proof {pid} is not bound to current receipt {receipt_id}")
        binding = ObligationReceiptBinding(
            session_id=session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            status="BOUND",
            binding_id=_new_id("aese-binding"),
            run_id=receipt.run_id,
            receipt_id=receipt_id,
            receipt_contract_hash=receipt.contract_hash,
            requirement_ids=cleaned_reqs,
            obligation_ids=cleaned_obligations,
            dynamic_proof_ids=cleaned_proof_ids,
            enforcement_mode=self._enforcement_mode,
        )
        binding.validate()
        record.bindings[binding.binding_id] = binding
        if self._store is not None:
            self._store.save_obligation_binding(binding)
        self._event(
            record,
            "OBLIGATION_RECEIPT_BOUND",
            {
                "binding_id": binding.binding_id,
                "receipt_id": receipt_id,
                "requirement_ids": cleaned_reqs,
                "obligation_ids": cleaned_obligations,
                "dynamic_proof_ids": cleaned_proof_ids,
            },
        )
        return binding

    def inspect_run(self, session_id: str, run_id: str) -> dict[str, object]:
        record = self._record(session_id)
        run = record.runs.get(run_id)
        if run is None:
            raise VerificationSessionError("run was not found")
        return dict(run)

    def cancel_run(self, session_id: str, run_id: str) -> dict[str, object]:
        record = self._record(session_id)
        run = record.runs.get(run_id)
        if run is None:
            raise VerificationSessionError("run was not found")
        run["status"] = "CANCELLED"
        run["cancelled"] = True
        if self._store is not None:
            self._store.save_run(session_id, run)
        self._update_session(record, state=SessionState.CANCELLED.value, status=SessionState.CANCELLED.value)
        self._event(record, "RUN_CANCELLED", run)
        return dict(run)

    def resume_session(self, session_id: str) -> DevelopmentVerificationSession:
        record = self._record(session_id)
        if record.session.state == SessionState.CANCELLED.value:
            raise VerificationSessionError("cancelled sessions cannot be resumed")
        self._update_session(record, state=SessionState.ACTIVE.value, status=SessionState.ACTIVE.value)
        self._event(record, "SESSION_RESUMED", {"source_revision": record.session.current_revision})
        return record.session

    def read_report(self, session_id: str) -> dict[str, object]:
        record = self._record(session_id)
        history_receipts = tuple(record.receipts.values())
        terminal = record.session.state in {
            SessionState.STALE.value,
            SessionState.CANCELLED.value,
            SessionState.COMPLETED.value,
        }
        current_receipt_pairs: list[tuple[str, ExecutionReceipt]] = []
        if not terminal:
            for receipt_id, receipt in record.receipts.items():
                run = record.runs.get(receipt.run_id)
                if (
                    run is not None
                    and run.get("status") == "RECEIPT_RECORDED"
                    and receipt.source_revision == record.session.current_revision
                    and receipt.plan_hash == record.plan.plan_hash
                    and receipt.policy_hash == record.profile.policy_hash
                    and run.get("source_revision") == record.session.current_revision
                    and run.get("plan_hash") == record.plan.plan_hash
                    and run.get("policy_hash", record.profile.policy_hash) == record.profile.policy_hash
                ):
                    current_receipt_pairs.append((receipt_id, receipt))
        current_receipt_map = dict(current_receipt_pairs)
        current_receipts = tuple(receipt for _, receipt in current_receipt_pairs)
        current_receipt_ids = tuple(receipt_id for receipt_id, _ in current_receipt_pairs)
        current_artifact_ids = tuple(
            dict.fromkeys(artifact_id for receipt in current_receipts for artifact_id in receipt.artifact_ids)
        )
        oracle_authorized = self._has_valid_oracle_bundle(record)
        current_bindings = tuple(
            binding
            for binding in record.bindings.values()
            if binding.status == "BOUND"
            and binding.source_revision == record.session.current_revision
            and binding.plan_hash == record.plan.plan_hash
            and binding.policy_hash == record.profile.policy_hash
            and binding.receipt_id in current_receipt_map
            and binding.receipt_contract_hash == current_receipt_map[binding.receipt_id].contract_hash
        )
        current_proofs = {
            proof_id: proof
            for proof_id, proof in record.dynamic_proofs.items()
            if proof.source_revision == record.session.current_revision
            and proof.plan_hash == record.plan.plan_hash
            and proof.policy_hash == record.profile.policy_hash
            and proof.receipt_id in current_receipt_map
        }
        requirement_status = {requirement.requirement_id: "INCOMPLETE" for requirement in record.requirements}
        final_assurance = False
        provisional = True
        promotion_state = "ENABLED" if self._enforcement_mode == "ENFORCED" else EVIDENCE_PROMOTION
        if current_receipts:
            statuses = {receipt.status for receipt in current_receipts}
            assessment_run_id = current_receipts[0].run_id
            execution_status = "LAB_BOUND"
            collected_errors: list[str] = []
            collected_reasons: list[str] = []

            if self._enforcement_mode == "ORACLE_GATED":
                if statuses == {"PASS"} and oracle_authorized:
                    requirement_status = {
                        requirement.requirement_id: "VERIFIED_PASS" for requirement in record.requirements
                    }
                    final_assurance = True
                    provisional = False
                    promotion_state = "ENABLED_ORACLE_GATED"
                else:
                    collected_errors.append("receipt_obligation_binding_missing")
                    if statuses == {"PASS"}:
                        collected_reasons.append("evidence_promotion_disabled_shadow_mode")
                    elif statuses.intersection(
                        {"FAIL", "ERROR", "TIMEOUT", "CANCELLED", "MALFORMED", "ZERO_TESTS", "INCOMPLETE_SKIPPED"}
                    ):
                        collected_reasons.append("verification_run_not_passing")
                    else:
                        collected_reasons.append("verification_run_incomplete")
            elif not current_bindings:
                collected_errors.append("receipt_obligation_binding_missing")
                if statuses == {"PASS"}:
                    collected_reasons.append("evidence_promotion_disabled_shadow_mode")
                elif statuses.intersection(
                    {"FAIL", "ERROR", "TIMEOUT", "CANCELLED", "MALFORMED", "ZERO_TESTS", "INCOMPLETE_SKIPPED"}
                ):
                    collected_reasons.append("verification_run_not_passing")
                else:
                    collected_reasons.append("verification_run_incomplete")
            else:
                for requirement in record.requirements:
                    req_id = requirement.requirement_id
                    matching_bindings = [b for b in current_bindings if req_id in b.requirement_ids]
                    if not matching_bindings:
                        requirement_status[req_id] = "INCOMPLETE"
                        if "receipt_obligation_binding_missing" not in collected_errors:
                            collected_errors.append("receipt_obligation_binding_missing")
                        continue
                    bound_receipts = [current_receipt_map[b.receipt_id] for b in matching_bindings]
                    bound_proof_list: list[DynamicProofRecord] = []
                    seen_pids: set[str] = set()
                    for b in matching_bindings:
                        for pid in b.dynamic_proof_ids:
                            if pid in current_proofs and pid not in seen_pids:
                                seen_pids.add(pid)
                                bound_proof_list.append(current_proofs[pid])
                        for pid, proof in current_proofs.items():
                            if (
                                proof.receipt_id == b.receipt_id
                                and pid not in seen_pids
                                and (not proof.requirement_ids or req_id in proof.requirement_ids)
                            ):
                                seen_pids.add(pid)
                                bound_proof_list.append(proof)
                    if any(r.status != "PASS" for r in bound_receipts):
                        requirement_status[req_id] = "FAIL"
                        if "verification_run_not_passing" not in collected_reasons:
                            collected_reasons.append("verification_run_not_passing")
                        for r in bound_receipts:
                            for code in r.error_codes:
                                if code not in collected_errors:
                                    collected_errors.append(code)
                    elif any(not p.passed for p in bound_proof_list):
                        requirement_status[req_id] = "FAIL"
                        if "dynamic_proof_failed" not in collected_reasons:
                            collected_reasons.append("dynamic_proof_failed")
                        for p in bound_proof_list:
                            if not p.passed:
                                for code in p.error_codes:
                                    if code not in collected_errors:
                                        collected_errors.append(code)
                                if not p.error_codes and "dynamic_proof_failed" not in collected_errors:
                                    collected_errors.append("dynamic_proof_failed")
                    elif requirement.compilation_status != "READY":
                        requirement_status[req_id] = "INCOMPLETE"
                        if "requirements_incomplete" not in collected_errors:
                            collected_errors.append("requirements_incomplete")
                        if "requirements_incomplete" not in collected_reasons:
                            collected_reasons.append("requirements_incomplete")
                    elif self._enforcement_mode == "SHADOW":
                        requirement_status[req_id] = "PROVISIONAL_PASS"
                    else:
                        if not any(p.passed for p in bound_proof_list):
                            requirement_status[req_id] = "INCOMPLETE"
                            if "dynamic_proof_missing" not in collected_errors:
                                collected_errors.append("dynamic_proof_missing")
                            if "dynamic_proof_missing" not in collected_reasons:
                                collected_reasons.append("dynamic_proof_missing")
                        else:
                            requirement_status[req_id] = "PASS"

                if (
                    self._enforcement_mode == "ENFORCED"
                    and bool(requirement_status)
                    and all(v == "PASS" for v in requirement_status.values())
                    and statuses == {"PASS"}
                    and not collected_errors
                ):
                    final_assurance = True
                    provisional = False
                elif self._enforcement_mode == "SHADOW":
                    if statuses == {"PASS"} and not any(v == "FAIL" for v in requirement_status.values()):
                        if "evidence_promotion_disabled_shadow_mode" not in collected_reasons:
                            collected_reasons.append("evidence_promotion_disabled_shadow_mode")
                    elif statuses != {"PASS"} and "verification_run_not_passing" not in collected_reasons:
                        collected_reasons.append("verification_run_not_passing")
                elif not collected_reasons:
                    collected_reasons.append("verification_run_incomplete")

            failure_reasons = tuple(collected_reasons)
            error_codes = tuple(collected_errors)
        elif record.session.state == SessionState.CANCELLED.value:
            failure_reasons = ("execution_cancelled",)
            error_codes = ()
            assessment_run_id = "not-executed"
            execution_status = "CANCELLED"
        elif history_receipts or record.session.state == SessionState.STALE.value:
            failure_reasons = ("evidence_not_bound_to_current_inputs",)
            error_codes = ()
            assessment_run_id = "not-executed"
            execution_status = "STALE"
        else:
            failure_reasons = ("execution_not_bound_to_lab_in_vertical_slice",)
            error_codes = ()
            assessment_run_id = "not-executed"
            execution_status = "NOT_EXECUTED"
        assessment_payload = {
            "session_id": session_id,
            "source_revision": record.session.current_revision,
            "plan_hash": record.plan.plan_hash,
            "policy_hash": record.profile.policy_hash,
            "run_id": assessment_run_id,
            "requirement_status": requirement_status,
            "receipt_ids": current_receipt_ids,
            "artifact_ids": current_artifact_ids,
            "error_codes": error_codes,
            "failure_reasons": failure_reasons,
            "final_assurance": final_assurance,
        }
        assessment = VerificationAssessment(
            session_id=session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            assessment_id=f"aese-assessment-{canonical_hash(assessment_payload)}",
            run_id=assessment_run_id,
            requirement_status=requirement_status,
            receipt_ids=current_receipt_ids,
            artifact_ids=current_artifact_ids,
            error_codes=error_codes,
            final_assurance=final_assurance,
            provisional=provisional,
            failure_reasons=failure_reasons,
        )
        assessment.validate()
        return {
            "session": record.session.as_dict(),
            "plan": record.plan.as_dict(),
            "assessment": assessment.as_dict(),
            "events": tuple(event.as_dict() for event in record.events),
            "receipts": tuple(receipt.as_dict() for receipt in history_receipts),
            "artifacts": tuple(artifact.as_dict() for artifact in record.artifacts.values()),
            "bindings": tuple(binding.as_dict() for binding in record.bindings.values()),
            "dynamic_proofs": tuple(proof.as_dict() for proof in record.dynamic_proofs.values()),
            "execution": execution_status,
            "enforcement_mode": self._enforcement_mode,
            "final_assurance": final_assurance,
            "promotion": promotion_state,
        }

    def evaluate_closure_ledger(
        self,
        session_id: str,
        *,
        ledger_chain_valid: bool | None = None,
        require_enforced: bool | None = None,
        extra_obligations: Sequence[Mapping[str, object]] = (),
    ) -> CoverageClosureLedger:
        """Build the fail-closed Hard Coverage-Closure Ledger for a session."""

        report = self.read_report(session_id)
        if ledger_chain_valid is None:
            chain_ok = self._store.verify_ledger_chain().valid if self._store is not None else True
        else:
            chain_ok = ledger_chain_valid
        enforced = (self._enforcement_mode == "ENFORCED") if require_enforced is None else require_enforced
        return build_closure_ledger_from_session_report(
            report,
            ledger_chain_valid=chain_ok,
            require_enforced=enforced,
            extra_obligations=extra_obligations,
        )

    def _record(self, session_id: str) -> _SessionRecord:
        record = self._sessions.get(session_id)
        if record is None and self._store is not None:
            snapshot = self._store.load_session(session_id)
            if snapshot is not None:
                record = _SessionRecord(
                    profile=snapshot.profile,
                    requirements=snapshot.requirements,
                    plan=snapshot.plan,
                    session=snapshot.session,
                    events=list(snapshot.events),
                    proposals=dict(snapshot.proposals),
                    feedback=list(snapshot.feedback),
                    runs=dict(snapshot.runs),
                    receipts=dict(snapshot.receipts),
                    artifacts=dict(snapshot.artifacts),
                    bindings=dict(snapshot.bindings),
                    dynamic_proofs=dict(snapshot.dynamic_proofs),
                    observed_sut_paths=set(snapshot.observed_sut_paths),
                )
                self._sessions[session_id] = record
        if record is None:
            raise VerificationSessionError("verification session was not found")
        return record

    def _persist_session(self, record: _SessionRecord, *, entry_type: str = "SESSION_UPDATED") -> None:
        if self._store is None:
            return
        self._store.save_session(
            profile=record.profile,
            requirements=record.requirements,
            plan=record.plan,
            session=record.session,
            observed_sut_paths=record.observed_sut_paths,
            feedback=record.feedback,
            entry_type=entry_type,
        )

    def _update_session(self, record: _SessionRecord, **changes: object) -> None:
        changes.setdefault("plan_hash", record.plan.plan_hash)
        changes.setdefault(
            "source_revision", cast(str, changes.get("current_revision", record.session.source_revision))
        )
        changes.setdefault("status", changes.get("state", record.session.status))
        changes["event_cursor"] = record.session.event_cursor
        record.session = _rebind(record.session, **changes)

    def _event(self, record: _SessionRecord, event_type: str, payload: object) -> VerificationEvent:
        cursor = record.session.event_cursor + 1
        event = VerificationEvent(
            session_id=record.session.session_id,
            source_revision=record.session.current_revision,
            plan_hash=record.plan.plan_hash,
            policy_hash=record.profile.policy_hash,
            status=record.session.state,
            event_id=_new_id("aese-event"),
            cursor=cursor,
            event_type=event_type,
            payload_hash=canonical_hash(payload),
            detail=event_type,
        )
        event.validate()
        record.events.append(event)
        record.session = _rebind(record.session, event_cursor=cursor, status=record.session.status)
        if self._store is not None:
            self._store.save_session(
                profile=record.profile,
                requirements=record.requirements,
                plan=record.plan,
                session=record.session,
                observed_sut_paths=record.observed_sut_paths,
                feedback=record.feedback,
                entry_type=f"SESSION_CURSOR:{event_type}",
            )
            self._store.append_event(event)
        return event


__all__ = ["AESE_MODE", "AgentImplementationPacket", "VerificationFacade"]
