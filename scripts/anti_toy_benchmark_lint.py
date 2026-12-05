r"""Static CI linter banning toy Rust and Python benchmark anti-patterns.

Enforces:
- Rust (preferring native `syn 2.0` AST via `aegis_nerve.aegis_lint_rust_bench_json`
  with a comment-stripped Python fallback):
  - Rejects `.sample_size(N) < 100` including `const`/`static`/`let` indirection,
    and rejects comment-smuggled `// AEGIS_BENCH_QUICK` guards.
  - Rejects `let _ =` and statement `.ok();` result discarding, plus in-loop `.ok()`
    and `drop(...)` output discarding.
  - Rejects allocations & anti-patterns inside Criterion timed closures (`.clone()`,
    `vec![]`, `format!()`, `Vec::with_capacity`, `String::from`, `String::with_capacity`,
    `.to_string()`, `.to_owned()`, `remove_dir_all`, `bench_hash`) and missing `black_box(...)`.
  - Scans `core/rust/benches/**/*.rs`, `core/rust/crates/*/benches/**/*.rs`,
    `aegis-plugins/*/benches/**/*.rs`, and `benchmarks/**/*.rs`.
  - Rejects 2-byte partial touches on large buffers (> 4096 bytes) and absolute host
    paths (`C:\`, `/Users/`, `/home/`) emitted into receipts.
- Python (AST + constant-propagation dataflow):
  - Rejects `"PROVEN"` without AEGIS SUT import and unused AEGIS imports never invoked
    inside timed scopes (`PYTHON_SUT_NOT_INVOKED_IN_TIMED_SCOPE`).
  - Rejects `tracemalloc` sharing scope with latency timers.
  - Rejects cross-arm comparators reading Criterion `estimates.json`.
  - Rejects literal AND constant-propagated variable / `**kwargs` indirection into
    `BenchmarkHostSample` / telemetry fields (`PYTHON_FABRICATED_HOST_TELEMETRY`).
  - Rejects non-monotonic wall-clock latency subtraction (`time.time()`, `time.time_ns()`,
    `datetime.now()`), mocks (`MagicMock`/`Mock`/`AsyncMock`/`unittest.mock.patch`),
    `time.sleep`/`asyncio.sleep` inside timed measurement scopes, and swallowed
    exceptions inside timed loops.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, cast


ROOT = Path(__file__).resolve().parents[1]

_TIMER_CALL_NAMES = frozenset(
    {
        "perf_counter",
        "perf_counter_ns",
        "monotonic",
        "monotonic_ns",
        "process_time",
        "process_time_ns",
    }
)
_WALL_CLOCK_CALL_NAMES = frozenset({"time", "time_ns"})
_DATETIME_CLOCK_CALL_NAMES = frozenset({"now", "utcnow"})
_TRACEMALLOC_CALL_NAMES = frozenset(
    {
        "start",
        "get_traced_memory",
        "reset_peak",
        "take_snapshot",
    }
)
_MOCK_NAMES = frozenset({"MagicMock", "Mock", "AsyncMock", "NonCallableMock", "NonCallableMagicMock"})
_AEGIS_IMPORT_PREFIXES = ("aegis_cognition", "aegis_nerve", "core", "aegis")
_HARNESS_ONLY_MODULES = frozenset({"aegis_cognition.benchmark"})
_HARNESS_ONLY_SYMBOLS = frozenset({"managed_scratch_dir"})
_TIMED_HARNESS_CALLS = frozenset({"paired_ab_ba_schedule", "sweep_callable", "timeit", "repeat"})

_FABRICATED_NUMERIC_TELEMETRY_KEYS = frozenset(
    {
        "baseline_cpu_mhz",
        "measured_cpu_mhz",
        "pre_run_load_avg",
        "post_run_load_avg",
        "cpu_steal_ratio",
        "cpu_mhz",
        "load_avg",
    }
)
_FABRICATED_STRING_TELEMETRY_KEYS = frozenset({"thermal_state"})
_PAGE_BYTES = 4096
_HOST_PATH_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/]|/(?:Users|home)/)")
_REGEX_CALL_NAMES = frozenset({"compile", "sub", "subn", "search", "match", "fullmatch", "findall", "finditer"})


@dataclass(frozen=True)
class LintFinding:
    rule_id: str
    language: str
    path: str
    line: int
    message: str


@dataclass(frozen=True)
class LintReport:
    schema: str
    ok: bool
    rust_files_checked: int
    python_files_checked: int
    findings: tuple[LintFinding, ...]
    rust_engine: str = "python_fallback"


def _strip_rust_comments_only(source: str) -> str:
    """Strip Rust `//` and nested `/* ... */` comments while preserving strings and line numbers."""

    out = list(source)
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            depth = 1
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    depth += 1
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    depth -= 1
                else:
                    if source[i] != "\n":
                        out[i] = " "
                    i += 1
            continue
        # Preserve raw string literals intact
        if ch in {"r", "b"}:
            j = i + 1
            if ch == "b" and j < n and source[j] == "r":
                j += 1
            elif ch == "b":
                j = -1
            if j != -1:
                hashes = 0
                while j < n and source[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and source[j] == '"':
                    j += 1
                    while j < n:
                        if source[j] == '"':
                            matched = 0
                            while j + 1 + matched < n and matched < hashes and source[j + 1 + matched] == "#":
                                matched += 1
                            if matched == hashes:
                                i = j + 1 + hashes
                                break
                        j += 1
                    else:
                        i = n
                    continue
        # Preserve normal / byte strings intact
        if ch == '"' or (ch == "b" and i + 1 < n and source[i + 1] == '"'):
            if ch == "b":
                i += 1
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return "".join(out)


def _mask_rust_comments_and_strings(source: str) -> str:
    """Mask Rust comments and string/char literals with spaces while preserving line numbers."""

    out = list(source)
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            depth = 1
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    depth += 1
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    depth -= 1
                else:
                    if source[i] != "\n":
                        out[i] = " "
                    i += 1
            continue
        # Raw string r#"..."# / br#"..."#
        raw_start = i
        if ch in {"r", "b"}:
            j = i + 1
            if ch == "b" and j < n and source[j] == "r":
                j += 1
            elif ch == "b":
                j = -1
            if j != -1:
                hashes = 0
                while j < n and source[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and source[j] == '"':
                    j += 1
                    while j < n:
                        if source[j] == '"':
                            matched = 0
                            while j + 1 + matched < n and matched < hashes and source[j + 1 + matched] == "#":
                                matched += 1
                            if matched == hashes:
                                end = j + 1 + hashes
                                for k in range(raw_start, end):
                                    if out[k] != "\n":
                                        out[k] = " "
                                out[raw_start] = '"'
                                out[end - 1] = '"'
                                i = end
                                break
                        j += 1
                    else:
                        for k in range(raw_start, n):
                            if out[k] != "\n":
                                out[k] = " "
                        i = n
                    continue
        # Normal / byte string literal
        if ch == '"' or (ch == "b" and i + 1 < n and source[i + 1] == '"'):
            str_start = i
            if ch == "b":
                out[i] = " "
                i += 1
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    if out[i] != "\n":
                        out[i] = " "
                    if out[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                if out[i] != "\n":
                    out[i] = " "
                i += 1
            if str_start + 1 < i - 1:
                out[str_start] = '"'
            continue
        # Char literal vs lifetime ('a / 'static vs '\'' / 'x')
        if ch == "'" and i + 2 < n:
            if source[i + 1] == "\\":
                j = i + 2
                while j < n and source[j] != "'" and source[j] != "\n":
                    j += 1
                if j < n and source[j] == "'":
                    for k in range(i + 1, j):
                        out[k] = " "
                    i = j + 1
                    continue
            elif source[i + 2] == "'":
                out[i + 1] = " "
                i += 3
                continue
        i += 1
    return "".join(out)


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _extract_balanced_parens(text: str, open_paren_idx: int) -> tuple[str, int] | None:
    if open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 1
    i = open_paren_idx + 1
    n = len(text)
    while i < n and depth > 0:
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i], i + 1
        i += 1
    return None


def _split_top_level_args(arg_text: str) -> list[tuple[str, int]]:
    """Split comma-separated arguments at nesting depth 0, tracking closure param pipes."""

    args: list[tuple[str, int]] = []
    paren = 0
    brace = 0
    bracket = 0
    in_pipes = False
    start = 0
    n = len(arg_text)
    i = 0
    while i < n:
        c = arg_text[i]
        if c == "(":
            paren += 1
        elif c == ")":
            paren = max(0, paren - 1)
        elif c == "{":
            brace += 1
        elif c == "}":
            brace = max(0, brace - 1)
        elif c == "[":
            bracket += 1
        elif c == "]":
            bracket = max(0, bracket - 1)
        elif c == "|" and paren == 0 and brace == 0 and bracket == 0:
            if i + 1 < n and arg_text[i + 1] == "|":
                i += 1
            else:
                in_pipes = not in_pipes
        elif c == "," and paren == 0 and brace == 0 and bracket == 0 and not in_pipes:
            args.append((arg_text[start:i], start))
            start = i + 1
        i += 1
    args.append((arg_text[start:], start))
    return args


def _eval_rust_const_int(expr: str, env: dict[str, int]) -> int | None:
    cleaned = re.sub(r"\bas\s+[A-Za-z_][A-Za-z0-9_]*", "", expr).strip()
    cleaned = re.sub(r"\b([0-9][0-9_]*)_(?:usize|u64|u32|u16|u8|isize|i64|i32)\b", r"\1", cleaned)
    cleaned = re.sub(r"\b([0-9][0-9_]*)(?:usize|u64|u32|u16|u8|isize|i64|i32)\b", r"\1", cleaned)
    if not cleaned:
        return None
    try:
        node = ast.parse(cleaned, mode="eval").body
    except SyntaxError:
        return None

    def _eval(n: ast.AST, depth: int = 0) -> int | None:
        if depth > 12:
            return None
        if isinstance(n, ast.Constant) and isinstance(n.value, int) and not isinstance(n.value, bool):
            return int(n.value)
        if isinstance(n, ast.Name):
            return env.get(n.id)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub)):
            v = _eval(n.operand, depth + 1)
            if v is None:
                return None
            return -v if isinstance(n.op, ast.USub) else +v
        if isinstance(n, ast.BinOp):
            l_val = _eval(n.left, depth + 1)
            r_val = _eval(n.right, depth + 1)
            if l_val is None or r_val is None:
                return None
            if isinstance(n.op, ast.Add):
                return l_val + r_val
            if isinstance(n.op, ast.Sub):
                return l_val - r_val
            if isinstance(n.op, ast.Mult):
                return l_val * r_val
            if isinstance(n.op, (ast.FloorDiv, ast.Div)) and r_val != 0:
                return l_val // r_val
        return None

    return _eval(node)


def _try_native_rust_bench_lint(source: str, path: str) -> list[LintFinding] | None:
    try:
        from core.python.aegis.native import native_module

        native = native_module()
        fn = getattr(native, "aegis_lint_rust_bench_json", None)
        if not callable(fn):
            return None
        raw = cast(list[dict[str, Any]], json.loads(str(fn(source, path))))
        return [
            LintFinding(
                rule_id=str(item["rule_id"]),
                language=str(item.get("language", "rust")),
                path=str(item.get("path", path)),
                line=int(item.get("line", 1)),
                message=str(item.get("message", "")),
            )
            for item in raw
        ]
    except Exception:
        return None


def _is_positive_quick_expr(expr: str, quick_vars: set[str]) -> bool:
    """Return True only for positive checks that AEGIS_BENCH_QUICK is enabled."""

    cleaned = expr.strip()
    if not cleaned:
        return False
    # Reject explicit negations or error/none checks.
    if cleaned.startswith("!") or ".is_err(" in cleaned or ".is_none(" in cleaned or "!= " in cleaned:
        return False
    if '"AEGIS_BENCH_QUICK"' in cleaned:
        return bool(
            re.search(r"\.\s*(?:is_ok|is_some)\s*\(", cleaned)
            or re.search(r"\blet\s+(?:Ok|Some)\s*\(", cleaned)
            or re.search(r"==\s*(?:Ok|Some)\s*\(", cleaned)
            or re.search(r"\bmatches!\s*\([^)]*(?:Ok|Some)\s*\(", cleaned)
            or re.search(r"\.\s*(?:unwrap_or|map_or)\s*\(\s*false\b", cleaned)
        )
    return cleaned in quick_vars


def _is_inside_real_quick_guard(comments_stripped: str, offset: int, quick_vars: set[str]) -> bool:
    """Return True only if `offset` sits inside an active positive `AEGIS_BENCH_QUICK` branch."""

    prefix = comments_stripped[:offset]
    brace_depth = 0
    for idx in range(len(prefix) - 1, -1, -1):
        ch = prefix[idx]
        if ch == "}":
            brace_depth += 1
        elif ch == "{":
            if brace_depth > 0:
                brace_depth -= 1
            else:
                header_start = max(0, idx - 260)
                header = prefix[header_start:idx]
                for sep in (";", "{", "}"):
                    pos = header.rfind(sep)
                    if pos >= 0:
                        header = header[pos + 1 :]
                h_strip = header.strip()
                if h_strip.startswith("else"):
                    # Only an `else` block paired with a negated quick guard would be quick; fail closed here.
                    continue
                if_match = re.search(r"\bif\b(.*)$", h_strip, flags=re.DOTALL)
                if if_match and _is_positive_quick_expr(if_match.group(1), quick_vars):
                    return True
                # Match arm: `Ok(_) => {` inside a `match env::var("AEGIS_BENCH_QUICK")`
                if "=>" in h_strip:
                    pat_part = h_strip.rsplit("=>", 1)[0].strip()
                    if re.match(r"^(?:Ok|Some)\s*\(", pat_part):
                        # Verify enclosing match scrutinee checks AEGIS_BENCH_QUICK.
                        outer = prefix[max(0, idx - 512) : idx]
                        if re.search(r"\bmatch\b[^{]*\"AEGIS_BENCH_QUICK\"", outer):
                            return True
    return False


def _collect_rust_non_quick_ints(expr: str, env: dict[str, int], quick_vars: set[str]) -> list[int]:
    """Evaluate all reachable non-quick integer values of a Rust expression (handles `if cond { a } else { b }`)."""

    direct = _eval_rust_const_int(expr, env)
    if direct is not None:
        return [direct]
    stripped = expr.strip()
    if_match = re.match(r"^if\s+(.+?)\s*\{([^{}]*)\}\s*else\s*\{([^{}]*)\}$", stripped, flags=re.DOTALL)
    if if_match:
        cond_text = if_match.group(1).strip()
        then_val = _eval_rust_const_int(if_match.group(2).strip(), env)
        else_val = _eval_rust_const_int(if_match.group(3).strip(), env)
        vals: list[int] = []
        if not _is_positive_quick_expr(cond_text, quick_vars) and then_val is not None:
            vals.append(then_val)
        if else_val is not None:
            vals.append(else_val)
        return vals
    return []


def _lint_rust_extra_rules(source: str, path: str) -> list[LintFinding]:
    """Supplemental Rust lint rules run in both native syn-2.0 and fallback modes."""

    findings: list[LintFinding] = []
    comments_stripped = _strip_rust_comments_only(source)
    masked = _mask_rust_comments_and_strings(source)

    # Detect absolute host paths (`C:\`, `/Users/`, `/home/`) inside string literals
    # (excluding explicit leak-checker / host-path sanitizer functions and Regex::new patterns).
    _sanitizer_fn_re = re.compile(
        r"\bfn\s+(?:verify_zero_host_paths|check_no_host_paths|sanitize_\w*path\w*|redact_\w*path\w*|strip_host_path\w*)\b"
    )
    sanitizer_ranges: list[tuple[int, int]] = []
    for fn_match in _sanitizer_fn_re.finditer(comments_stripped):
        brace_idx = comments_stripped.find("{", fn_match.end())
        if brace_idx < 0:
            continue
        depth = 1
        pos = brace_idx + 1
        while pos < len(comments_stripped) and depth > 0:
            if comments_stripped[pos] == "{":
                depth += 1
            elif comments_stripped[pos] == "}":
                depth -= 1
            pos += 1
        sanitizer_ranges.append((fn_match.start(), pos))

    for smatch in re.finditer(r'(?<![A-Za-z0-9_])"((?:[^"\\]|\\.)*)"', comments_stripped):
        if any(lo <= smatch.start() < hi for lo, hi in sanitizer_ranges):
            continue
        prefix_ctx = comments_stripped[max(0, smatch.start() - 32) : smatch.start()]
        if "Regex::new" in prefix_ctx:
            continue
        raw_val = smatch.group(1)
        unescaped = raw_val.replace("\\\\", "\\")
        if _HOST_PATH_RE.search(unescaped):
            findings.append(
                LintFinding(
                    rule_id="RUST_HOST_PATH_IN_RECEIPT",
                    language="rust",
                    path=path,
                    line=_line_for_offset(comments_stripped, smatch.start()),
                    message="Absolute host path literal (`C:\\`, `/Users/`, `/home/`) must not be emitted into benchmark receipts.",
                )
            )

    # Detect 2-byte partial touches (`buf[0] ^ buf[buf.len() - 1]`) on large buffers (> 4096 B).
    rust_int_env: dict[str, int] = {}
    for bmatch in re.finditer(
        r"\b(?:const|static|let(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*([^;]+);",
        comments_stripped,
    ):
        val = _eval_rust_const_int(bmatch.group(2), rust_int_env)
        if val is not None:
            rust_int_env[bmatch.group(1)] = val
    has_large_buffer = any(v > _PAGE_BYTES for v in rust_int_env.values()) or any(
        int(m.group(1).replace("_", "")) > _PAGE_BYTES
        for m in re.finditer(r"\b([0-9][0-9_]{3,})(?:usize|u64|u32)?\b", masked)
    )
    if not has_large_buffer:
        for mul_match in re.finditer(r"\b([0-9][0-9_]*)\s*\*\s*([0-9][0-9_]*)\b", masked):
            lhs = int(mul_match.group(1).replace("_", ""))
            rhs = int(mul_match.group(2).replace("_", ""))
            if lhs * rhs > _PAGE_BYTES:
                has_large_buffer = True
                break
    if has_large_buffer:
        partial_xor_patterns = (
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*0\s*\]\s*\^\s*\1\s*\[\s*(?:\1\s*\.\s*len\s*\(\s*\)|[A-Za-z_][A-Za-z0-9_]*)\s*-\s*1\s*\]",
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(?:\1\s*\.\s*len\s*\(\s*\)|[A-Za-z_][A-Za-z0-9_]*)\s*-\s*1\s*\]\s*\^\s*\1\s*\[\s*0\s*\]",
        )
        full_scan_re = re.compile(r"\.\s*(?:step_by|chunks|chunks_exact|iter)\s*\(|blake3|for\s+")
        for match in re.finditer(
            r"\.\s*(iter_batched_ref|iter_batched|iter_with_setup|iter_with_large_drop|iter_custom|iter)\s*\(",
            masked,
        ):
            method = match.group(1)
            open_idx = match.end() - 1
            extracted = _extract_balanced_parens(masked, open_idx)
            if extracted is None:
                continue
            arg_text, _ = extracted
            args = _split_top_level_args(arg_text)
            if method in {"iter", "iter_custom", "iter_with_large_drop"}:
                if not arg_text.strip():
                    continue
                routine_body, routine_rel_offset = args[0]
            else:
                if len(args) < 2:
                    continue
                routine_body, routine_rel_offset = args[1]
            if full_scan_re.search(routine_body):
                continue
            routine_abs_offset = open_idx + 1 + routine_rel_offset
            for pat in partial_xor_patterns:
                findings.extend(
                    LintFinding(
                        rule_id="RUST_PARTIAL_BUFFER_TOUCH",
                        language="rust",
                        path=path,
                        line=_line_for_offset(masked, routine_abs_offset + hit.start()),
                        message=(
                            f"2-byte partial buffer touch on `{hit.group(1)}` for buffer > {_PAGE_BYTES} bytes; "
                            "touch every 4096-byte page (e.g. `.step_by(4096)`) or hash the full payload."
                        ),
                    )
                    for hit in re.finditer(pat, routine_body)
                )
    return findings


def lint_rust_bench_source(source: str, path: str = "<mem>", *, prefer_native: bool = True) -> list[LintFinding]:
    """Check a Rust Criterion benchmark source against anti-toy rules (native `syn 2.0` preferred)."""

    extra_findings = _lint_rust_extra_rules(source, path)
    if prefer_native:
        native_findings = _try_native_rust_bench_lint(source, path)
        if native_findings is not None:
            return native_findings + extra_findings

    comments_stripped = _strip_rust_comments_only(source)
    masked = _mask_rust_comments_and_strings(source)
    findings: list[LintFinding] = []

    # 0. Detect local `fn black_box` / `macro_rules! black_box` shadowing the real optimization barrier.
    black_box_shadowed = False
    for smatch in re.finditer(r"\b(?:fn|macro_rules!)\s+black_box\b", masked):
        black_box_shadowed = True
        findings.append(
            LintFinding(
                rule_id="RUST_SHADOWED_BLACK_BOX",
                language="rust",
                path=path,
                line=_line_for_offset(masked, smatch.start()),
                message="Local definition shadows `criterion::black_box` / `std::hint::black_box` optimization barrier.",
            )
        )

    # Collect positive `AEGIS_BENCH_QUICK` boolean bindings.
    quick_vars: set[str] = set()
    for qmatch in re.finditer(
        r"\blet(?:\s+mut)?\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*([^;]+);", comments_stripped
    ):
        if _is_positive_quick_expr(qmatch.group(2), quick_vars):
            quick_vars.add(qmatch.group(1))

    # Collect `const` / `static` / `let` integer bindings for constant propagation into `sample_size(N)`.
    rust_int_env: dict[str, int] = {}
    binding_re = re.compile(r"\b(?:const|static|let(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*([^;]+);")
    for _ in range(2):
        for bmatch in binding_re.finditer(comments_stripped):
            name = bmatch.group(1)
            vals = _collect_rust_non_quick_ints(bmatch.group(2), rust_int_env, quick_vars)
            if vals:
                rust_int_env[name] = min(vals)

    # 1. Check sample_size(expr) < 100 outside genuine AST-level positive `AEGIS_BENCH_QUICK` guards.
    for match in re.finditer(r"\.\s*sample_size\s*\(", comments_stripped):
        open_idx = match.end() - 1
        extracted = _extract_balanced_parens(comments_stripped, open_idx)
        if extracted is None:
            continue
        arg_text, _ = extracted
        vals = _collect_rust_non_quick_ints(arg_text, rust_int_env, quick_vars)
        bad_vals = [v for v in vals if v < 100]
        if bad_vals and not _is_inside_real_quick_guard(comments_stripped, match.start(), quick_vars):
            findings.append(
                LintFinding(
                    rule_id="RUST_SMALL_SAMPLE_SIZE",
                    language="rust",
                    path=path,
                    line=_line_for_offset(comments_stripped, match.start()),
                    message=(
                        f"Criterion sample_size({min(bad_vals)}) < 100 is rejected outside an AST AEGIS_BENCH_QUICK guard."
                    ),
                )
            )

    # 2. Check discarded Results (`let _ =` and statement `.ok();`).
    findings.extend(
        LintFinding(
            rule_id="RUST_DISCARDED_RESULT",
            language="rust",
            path=path,
            line=_line_for_offset(masked, match.start()),
            message="Benchmark uses `let _ =` discarding a fallible Result or value; handle or check explicitly.",
        )
        for match in re.finditer(r"\blet\s+_\s*=", masked)
    )
    for match in re.finditer(r"\.\s*ok\s*\(\s*\)\s*;", masked):
        # Ensure it's a statement expression (not `let x = foo().ok();` or `return foo().ok();`)
        line_start = masked.rfind("\n", 0, match.start()) + 1
        line_prefix = masked[line_start : match.start()].strip()
        if not re.match(r"^(?:let\b|return\b|assert\w*!\b|black_box\b)", line_prefix):
            findings.append(
                LintFinding(
                    rule_id="RUST_DISCARDED_RESULT",
                    language="rust",
                    path=path,
                    line=_line_for_offset(masked, match.start()),
                    message="Benchmark discards a fallible Result via statement `.ok();`; handle or check explicitly.",
                )
            )

    # 3. Inspect Criterion timed measurement bodies.
    timed_checks = (
        (r"\.\s*clone\s*\(", "RUST_CLONE_IN_ITER", "`.clone()` inside Criterion timed measurement closure."),
        (r"\bvec\s*!", "RUST_VEC_MACRO_IN_ITER", "`vec![]` allocation inside Criterion timed measurement closure."),
        (
            r"\bformat\s*!",
            "RUST_FORMAT_MACRO_IN_ITER",
            "`format!()` allocation inside Criterion timed measurement closure.",
        ),
        (
            r"\bVec\s*(?:::\s*<[^>]+>\s*)?::\s*with_capacity\s*\(",
            "RUST_ALLOC_IN_ITER",
            "`Vec::with_capacity()` heap allocation inside Criterion timed measurement closure.",
        ),
        (
            r"\bString\s*::\s*(?:from|with_capacity)\s*\(",
            "RUST_ALLOC_IN_ITER",
            "`String` heap allocation inside Criterion timed measurement closure.",
        ),
        (
            r"\.\s*(?:to_string|to_owned)\s*\(",
            "RUST_ALLOC_IN_ITER",
            "`.to_string()`/`.to_owned()` heap allocation inside Criterion timed measurement closure.",
        ),
        (
            r"\bremove_dir_all\b",
            "RUST_FS_DELETE_IN_ITER",
            "`remove_dir_all` inside Criterion timed measurement closure.",
        ),
        (
            r"\bbench_hash\s*\(",
            "RUST_HASH_IN_ITER",
            "`bench_hash()` inside Criterion timed measurement closure.",
        ),
        (
            r"\bdrop\s*\(",
            "RUST_DROP_IN_ITER",
            "`drop(...)` discards values inside Criterion timed measurement closure; consume via `black_box(...)`.",
        ),
        (
            r"\.\s*ok\s*\(\s*\)",
            "RUST_OK_DISCARD_IN_ITER",
            "`.ok()` inside Criterion timed measurement closure discards fallible Result errors.",
        ),
    )

    for match in re.finditer(
        r"\.\s*(iter_batched_ref|iter_batched|iter_with_setup|iter_with_large_drop|iter_custom|iter)\s*\(",
        masked,
    ):
        method = match.group(1)
        open_idx = match.end() - 1
        extracted = _extract_balanced_parens(masked, open_idx)
        if extracted is None:
            continue
        arg_text, _ = extracted
        args = _split_top_level_args(arg_text)
        if method in {"iter", "iter_custom", "iter_with_large_drop"}:
            if not arg_text.strip():
                continue
            routine_body, routine_rel_offset = args[0]
        else:
            if len(args) < 2:
                continue
            routine_body, routine_rel_offset = args[1]

        routine_abs_offset = open_idx + 1 + routine_rel_offset
        if not routine_body.strip():
            continue

        for pattern, rule_id, desc in timed_checks:
            findings.extend(
                LintFinding(
                    rule_id=rule_id,
                    language="rust",
                    path=path,
                    line=_line_for_offset(masked, routine_abs_offset + hit.start()),
                    message=desc,
                )
                for hit in re.finditer(pattern, routine_body)
            )

        has_real_bb = (
            bool(re.search(r"\b(?:criterion|hint|core|std)\s*::\s*black_box\s*\(", routine_body))
            if black_box_shadowed
            else bool(re.search(r"\bblack_box\s*\(", routine_body))
        )
        if not has_real_bb:
            findings.append(
                LintFinding(
                    rule_id="RUST_MISSING_BLACK_BOX",
                    language="rust",
                    path=path,
                    line=_line_for_offset(masked, routine_abs_offset),
                    message=f"Criterion `{method}` measurement closure is missing `black_box(...)` barrier.",
                )
            )

    return findings + extra_findings


def lint_receipt_host_paths(payload: object, *, path: str = "<receipt>") -> list[LintFinding]:
    """Recursively inspect a parsed JSON receipt and reject absolute host paths (`C:\\`, `/Users/`, `/home/`)."""

    findings: list[LintFinding] = []

    def _walk(value: object, field_path: str) -> None:
        if isinstance(value, str):
            if _HOST_PATH_RE.search(value):
                findings.append(
                    LintFinding(
                        rule_id="RECEIPT_HOST_PATH_LEAK",
                        language="json",
                        path=path,
                        line=1,
                        message=f"Receipt field `{field_path}` contains an absolute host path (`C:\\`, `/Users/`, `/home/`).",
                    )
                )
        elif isinstance(value, dict):
            for k, v in value.items():
                key_str = str(k)
                _walk(key_str, f"{field_path}.<key>")
                _walk(v, f"{field_path}.{key_str}")
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                _walk(item, f"{field_path}[{idx}]")

    _walk(payload, "$")
    return findings


def _collect_docstring_nodes(tree: ast.AST) -> set[int]:
    docstring_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                docstring_ids.add(id(first.value))
    return docstring_ids


def _collect_aegis_imports(tree: ast.AST) -> tuple[set[str], set[str]]:
    """Return ``(all_aegis_local_names, sut_aegis_local_names)``."""

    all_names: set[str] = set()
    sut_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in _AEGIS_IMPORT_PREFIXES or alias.name.startswith("core.python"):
                    local = alias.asname or root
                    all_names.add(local)
                    if alias.name not in _HARNESS_ONLY_MODULES:
                        sut_names.add(local)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in _AEGIS_IMPORT_PREFIXES or node.module.startswith("core.python"):
                is_harness_mod = node.module in _HARNESS_ONLY_MODULES
                for alias in node.names:
                    local = alias.asname or alias.name
                    all_names.add(local)
                    if not is_harness_mod and alias.name not in _HARNESS_ONLY_SYMBOLS:
                        sut_names.add(local)
    return all_names, sut_names


def _call_attr_and_module(node: ast.Call) -> tuple[str | None, str]:
    func = node.func
    if isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else None
        return owner, func.attr
    if isinstance(func, ast.Name):
        return None, func.id
    return None, ""


def _scope_contains_timer(nodes: Sequence[ast.stmt]) -> bool:
    for stmt in nodes:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Call):
                owner, attr = _call_attr_and_module(child)
                if attr in _TIMER_CALL_NAMES and owner in {None, "time"}:
                    return True
    return False


def _scope_contains_tracemalloc(nodes: Sequence[ast.stmt]) -> int | None:
    for stmt in nodes:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Call):
                owner, attr = _call_attr_and_module(child)
                if owner == "tracemalloc" and attr in _TRACEMALLOC_CALL_NAMES:
                    return child.lineno
    return None


def _dotted_call_name(expr: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    else:
        return ""
    return ".".join(reversed(parts))


def _is_wall_clock_call(
    node: ast.AST,
    time_aliases: set[str],
    dt_aliases: set[str],
    wall_callables: set[str] = frozenset(),  # type: ignore[assignment]
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in time_aliases and func.attr in _WALL_CLOCK_CALL_NAMES:
            return True
        if func.value.id in dt_aliases and func.attr in _DATETIME_CLOCK_CALL_NAMES:
            return True
    return isinstance(func, ast.Name) and (func.id in _WALL_CLOCK_CALL_NAMES or func.id in wall_callables)


def _is_monotonic_timer_call(
    node: ast.AST,
    time_aliases: set[str],
    monotonic_callables: set[str] = frozenset(),  # type: ignore[assignment]
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    owner, attr = _call_attr_and_module(node)
    return (attr in _TIMER_CALL_NAMES and (owner is None or owner in time_aliases)) or (
        owner is None and attr in monotonic_callables
    )


def _eval_py_const(node: ast.AST, env: dict[str, object], depth: int = 0) -> tuple[bool, object]:
    """Evaluate literal/constant-propagated Python expressions for telemetry dataflow checks."""

    if depth > 12:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return True, env[node.id]
        return False, None
    if isinstance(node, ast.UnaryOp):
        ok, val = _eval_py_const(node.operand, env, depth + 1)
        if not ok:
            return False, None
        if isinstance(node.op, ast.Not):
            return True, not bool(val)
        if isinstance(node.op, (ast.UAdd, ast.USub)) and isinstance(val, (int, float)) and not isinstance(val, bool):
            return True, (-val if isinstance(node.op, ast.USub) else +val)
        return False, None
    if isinstance(node, ast.BinOp):
        ok_l, vl = _eval_py_const(node.left, env, depth + 1)
        ok_r, vr = _eval_py_const(node.right, env, depth + 1)
        if ok_l and ok_r:
            if (
                isinstance(node.op, ast.Add)
                and isinstance(vl, str)
                and isinstance(vr, str)
                and len(vl) + len(vr) <= 1024
            ):
                return True, vl + vr
            if (
                isinstance(vl, (int, float))
                and isinstance(vr, (int, float))
                and not isinstance(vl, bool)
                and not isinstance(vr, bool)
            ):
                if isinstance(node.op, ast.Add):
                    return True, vl + vr
                if isinstance(node.op, ast.Sub):
                    return True, vl - vr
                if isinstance(node.op, ast.Mult):
                    return True, vl * vr
                if isinstance(node.op, ast.Div) and vr != 0:
                    return True, vl / vr
                if isinstance(node.op, ast.FloorDiv) and vr != 0:
                    return True, vl // vr
                if isinstance(node.op, ast.LShift) and isinstance(vl, int) and isinstance(vr, int) and 0 <= vr <= 40:
                    return True, vl << vr
        return False, None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for piece in node.values:
            if isinstance(piece, ast.Constant) and isinstance(piece.value, str):
                parts.append(piece.value)
            elif isinstance(piece, ast.FormattedValue) and piece.format_spec is None:
                ok_p, pv = _eval_py_const(piece.value, env, depth + 1)
                if not ok_p or not isinstance(pv, (str, int, float, bool)):
                    return False, None
                parts.append(str(pv))
            else:
                return False, None
        joined = "".join(parts)
        return (True, joined) if len(joined) <= 1024 else (False, None)
    if isinstance(node, (ast.List, ast.Tuple)):
        seq_items: list[object] = []
        for el in node.elts:
            ok_e, ev = _eval_py_const(el, env, depth + 1)
            if not ok_e:
                return False, None
            seq_items.append(ev)
        return True, tuple(seq_items) if isinstance(node, ast.Tuple) else seq_items
    if isinstance(node, ast.Dict):
        out: dict[str, object] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if k is None:
                ok_d, dv = _eval_py_const(v, env, depth + 1)
                if ok_d and isinstance(dv, dict):
                    out.update(cast(dict[str, object], dv))
                continue
            ok_k, kv = _eval_py_const(k, env, depth + 1)
            ok_v, vv = _eval_py_const(v, env, depth + 1)
            if ok_k and isinstance(kv, str) and ok_v:
                out[kv] = vv
        return (True, out) if (out or not node.keys) else (False, None)
    if isinstance(node, ast.DictComp):
        ok_k, kv = _eval_py_const(node.key, env, depth + 1)
        ok_v, vv = _eval_py_const(node.value, env, depth + 1)
        if ok_k and isinstance(kv, str) and ok_v:
            return True, {kv: vv}
        return False, None
    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and len(node.args) == 1
            and not node.keywords
        ):
            ok_sep, sep_val = _eval_py_const(node.func.value, env, depth + 1)
            ok_seq, seq_val = _eval_py_const(node.args[0], env, depth + 1)
            if (
                ok_sep
                and isinstance(sep_val, str)
                and ok_seq
                and isinstance(seq_val, (list, tuple))
                and all(isinstance(item, str) for item in cast(Sequence[object], seq_val))
            ):
                res_str = sep_val.join(cast(Sequence[str], seq_val))
                if len(res_str) <= 1024:
                    return True, res_str
        if isinstance(node.func, ast.Name) and node.func.id == "dict":
            out_call: dict[str, object] = {}
            for kw in node.keywords:
                if kw.arg is not None:
                    ok_v, vv = _eval_py_const(kw.value, env, depth + 1)
                    if ok_v:
                        out_call[kw.arg] = vv
            for arg in node.args:
                if isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) == 2:
                            ok_k, kv = _eval_py_const(elt.elts[0], env, depth + 1)
                            ok_v, vv = _eval_py_const(elt.elts[1], env, depth + 1)
                            if ok_k and isinstance(kv, str) and ok_v:
                                out_call[kv] = vv
            return (True, out_call) if (out_call or (not node.args and not node.keywords)) else (False, None)
    return False, None


def _prune_dead_py_stmts(stmts: Sequence[ast.stmt], env: dict[str, object]) -> list[ast.stmt]:
    """Return statically reachable statements, pruning `if False:` / `while False:` / post-return dead code."""

    reachable: list[ast.stmt] = []
    local_env = dict(env)
    for stmt in stmts:
        if isinstance(stmt, ast.If):
            ok, val = _eval_py_const(stmt.test, local_env)
            if ok:
                branch = stmt.body if bool(val) else stmt.orelse
                reachable.extend(_prune_dead_py_stmts(branch, local_env))
                continue
            reachable.append(stmt)
            continue
        if isinstance(stmt, ast.While):
            ok, val = _eval_py_const(stmt.test, local_env)
            if ok and not bool(val):
                reachable.extend(_prune_dead_py_stmts(stmt.orelse, local_env))
                continue
            reachable.append(stmt)
            continue
        reachable.append(stmt)
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
    return reachable


def _iter_reachable_py_nodes(stmts: Sequence[ast.stmt], env: dict[str, object]) -> list[ast.AST]:
    """Walk AST nodes strictly inside reachable statements (never entering statically dead branches)."""

    nodes: list[ast.AST] = []
    for stmt in _prune_dead_py_stmts(stmts, env):
        if isinstance(stmt, (ast.If, ast.While)):
            nodes.append(stmt)
            nodes.extend(ast.walk(stmt.test))
            nodes.extend(_iter_reachable_py_nodes(stmt.body, env))
            nodes.extend(_iter_reachable_py_nodes(stmt.orelse, env))
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            nodes.append(stmt)
            nodes.extend(ast.walk(stmt.iter))
            nodes.extend(_iter_reachable_py_nodes(stmt.body, env))
            nodes.extend(_iter_reachable_py_nodes(stmt.orelse, env))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            nodes.append(stmt)
            for item in stmt.items:
                nodes.extend(ast.walk(item))
            nodes.extend(_iter_reachable_py_nodes(stmt.body, env))
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            nodes.append(stmt)
            nodes.extend(_iter_reachable_py_nodes(stmt.body, env))
            for handler in stmt.handlers:
                nodes.extend(_iter_reachable_py_nodes(handler.body, env))
            nodes.extend(_iter_reachable_py_nodes(stmt.orelse, env))
            nodes.extend(_iter_reachable_py_nodes(stmt.finalbody, env))
        else:
            nodes.extend(ast.walk(stmt))
    return nodes


def _is_fabricated_value(key: str, val: object) -> bool:
    if key in _FABRICATED_NUMERIC_TELEMETRY_KEYS:
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if key in _FABRICATED_STRING_TELEMETRY_KEYS:
        return isinstance(val, str)
    return False


def _scope_has_latency_subtraction(
    stmts: Sequence[ast.stmt],
    time_aliases: set[str],
    dt_aliases: set[str],
    wall_callables: set[str] = frozenset(),  # type: ignore[assignment]
    monotonic_callables: set[str] = frozenset(),  # type: ignore[assignment]
) -> bool:
    """Return True if `stmts` computes an elapsed latency delta `t_end - t_start` (not a polling deadline)."""

    timer_vars: set[str] = set()
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Assign):
                if _is_monotonic_timer_call(node.value, time_aliases, monotonic_callables) or _is_wall_clock_call(
                    node.value, time_aliases, dt_aliases, wall_callables
                ):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            timer_vars.add(tgt.id)
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and isinstance(node.target, ast.Name)
                and (
                    _is_monotonic_timer_call(node.value, time_aliases, monotonic_callables)
                    or _is_wall_clock_call(node.value, time_aliases, dt_aliases, wall_callables)
                )
            ):
                timer_vars.add(node.target.id)
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
                lhs_timer = (
                    _is_monotonic_timer_call(node.left, time_aliases, monotonic_callables)
                    or _is_wall_clock_call(node.left, time_aliases, dt_aliases, wall_callables)
                    or (isinstance(node.left, ast.Name) and node.left.id in timer_vars)
                )
                rhs_timer = (
                    _is_monotonic_timer_call(node.right, time_aliases, monotonic_callables)
                    or _is_wall_clock_call(node.right, time_aliases, dt_aliases, wall_callables)
                    or (isinstance(node.right, ast.Name) and node.right.id in timer_vars)
                )
                if lhs_timer and rhs_timer:
                    return True
    return False


def _handler_swallows_silently(handler: ast.ExceptHandler) -> bool:
    """Return True if an `except` handler catches broad exceptions and silently swallows them."""

    catches_broad = handler.type is None or any(
        (isinstance(ch, ast.Name) and ch.id in {"Exception", "BaseException", "AssertionError"})
        for ch in ast.walk(handler.type)
    )
    if not catches_broad:
        return False
    for stmt in handler.body:
        if isinstance(stmt, ast.Raise):
            return False
        if isinstance(stmt, (ast.AugAssign, ast.Assign)):
            # Allow explicit error/rejection counters (e.g. `rejections += 1` or `error = str(exc)`),
            # but reject dummy `_ = ...` swallowing!
            if isinstance(stmt, ast.AugAssign):
                if isinstance(stmt.target, ast.Name) and stmt.target.id != "_":
                    return False
            else:
                if any(isinstance(t, ast.Name) and t.id != "_" for t in stmt.targets):
                    return False
        elif isinstance(stmt, ast.Expr):
            if isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
                continue
            if isinstance(stmt.value, ast.Call):
                owner, attr = _call_attr_and_module(stmt.value)
                if attr in {"append", "add", "fail"} or owner in {"pytest", "errors"}:
                    return False
        elif isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        else:
            return False
    return True


def _is_benchmark_or_eval_script(rel_path: str) -> bool:
    name = Path(rel_path).name
    if name in {
        "anti_toy_benchmark_lint.py",
        "benchmark_gate.py",
        "benchmark_preflight.py",
        "benchmark_wrapper.py",
    }:
        return name == "benchmark_gate.py"
    return (
        "benchmark" in name
        or name.endswith("_baseline_gate.py")
        or name == "extreme_testing_suite.py"
        or "live_eval" in name
    )


def _is_cross_arm_comparator_path(rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/")
    name = Path(normalized).name
    return (
        name == "sota_baseline_gate.py"
        or "/research/comparators/" in normalized
        or name.endswith("_baseline_gate.py")
        or name
        in {
            "extreme_testing_suite.py",
            "resource_policy_benchmark.py",
            "communication_payload_benchmark.py",
            "memory_context_benchmark.py",
            "memory_context_live_eval.py",
        }
    )


def lint_python_benchmark_source(
    source: str,
    path: str = "<mem>",
    *,
    is_cross_arm_comparator: bool = False,
) -> list[LintFinding]:
    """Check a Python benchmark/comparator script against all anti-toy rules."""

    tree = ast.parse(source, filename=path)
    docstring_ids = _collect_docstring_nodes(tree)
    all_aegis_names, sut_aegis_names = _collect_aegis_imports(tree)
    has_aegis = bool(all_aegis_names)
    findings: list[LintFinding] = []

    time_aliases: set[str] = {"time"}
    asyncio_aliases: set[str] = {"asyncio"}
    dt_aliases: set[str] = {"datetime"}
    wall_callables: set[str] = set()
    monotonic_callables: set[str] = set()
    sleep_callables: set[str] = set()
    telemetry_sample_aliases: set[str] = {"BenchmarkHostSample"}
    mock_imported_names: set[str] = set()
    patch_imported_names: set[str] = set()
    unittest_aliases: set[str] = {"unittest"}
    mock_module_aliases: set[str] = {"mock"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "time":
                    time_aliases.add(alias.asname or "time")
                elif alias.name == "asyncio":
                    asyncio_aliases.add(alias.asname or "asyncio")
                elif alias.name == "unittest":
                    unittest_aliases.add(alias.asname or "unittest")
                elif alias.name in {"unittest.mock", "mock"}:
                    mock_module_aliases.add(alias.asname or alias.name.rsplit(".", 1)[-1])
                    findings.append(
                        LintFinding(
                            rule_id="PYTHON_MOCK_IN_BENCHMARK",
                            language="python",
                            path=path,
                            line=node.lineno,
                            message=f"Mocking module `{alias.name}` is forbidden in benchmark scripts.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "time":
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "sleep":
                        sleep_callables.add(local)
                    elif alias.name in _WALL_CLOCK_CALL_NAMES:
                        wall_callables.add(local)
                    elif alias.name in _TIMER_CALL_NAMES:
                        monotonic_callables.add(local)
            elif node.module == "asyncio":
                for alias in node.names:
                    if alias.name == "sleep":
                        sleep_callables.add(alias.asname or alias.name)
            elif node.module == "datetime":
                for alias in node.names:
                    if alias.name == "datetime":
                        dt_aliases.add(alias.asname or "datetime")
            elif node.module.startswith(("aegis_cognition", "core.python.aegis")):
                for alias in node.names:
                    if alias.name == "BenchmarkHostSample":
                        telemetry_sample_aliases.add(alias.asname or alias.name)
            elif node.module == "unittest":
                for alias in node.names:
                    if alias.name == "mock":
                        mock_module_aliases.add(alias.asname or "mock")
                        findings.append(
                            LintFinding(
                                rule_id="PYTHON_MOCK_IN_BENCHMARK",
                                language="python",
                                path=path,
                                line=node.lineno,
                                message="Importing `mock` from `unittest` is forbidden in benchmark scripts.",
                            )
                        )
            elif node.module in {"unittest.mock", "mock"}:
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name in _MOCK_NAMES:
                        mock_imported_names.add(local)
                    if alias.name == "patch":
                        patch_imported_names.add(local)
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_MOCK_IN_BENCHMARK",
                        language="python",
                        path=path,
                        line=node.lineno,
                        message=f"Mocking import from `{node.module}` is forbidden in benchmark scripts.",
                    )
                )

    # Precompute module-level constants so string concatenation / variable indirection folds cleanly.
    module_const_env: dict[str, object] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            ok, val = _eval_py_const(stmt.value, module_const_env)
            if ok:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        module_const_env[tgt.id] = dict(cast(dict[str, object], val)) if isinstance(val, dict) else val
                    elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        existing_dict = module_const_env.get(tgt.value.id)
                        ok_k, k_val = _eval_py_const(tgt.slice, module_const_env)
                        if isinstance(existing_dict, dict) and ok_k and isinstance(k_val, str):
                            cast(dict[str, object], existing_dict)[k_val] = val
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
            ok, val = _eval_py_const(stmt.value, module_const_env)
            if ok:
                module_const_env[stmt.target.id] = dict(cast(dict[str, object], val)) if isinstance(val, dict) else val

    # 1. Fail if PROVEN claims are emitted (including folded string concat/f-string/join) while importing zero AEGIS modules.
    proven_lines: list[int] = []
    for node in ast.walk(tree):
        if id(node) in docstring_ids:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value == "PROVEN":
            proven_lines.append(node.lineno)
        elif isinstance(node, (ast.BinOp, ast.JoinedStr, ast.Call)):
            ok_s, s_val = _eval_py_const(node, module_const_env)
            if ok_s and isinstance(s_val, str) and s_val == "PROVEN":
                proven_lines.append(node.lineno)
    if proven_lines and not has_aegis:
        findings.append(
            LintFinding(
                rule_id="PYTHON_PROVEN_WITHOUT_AEGIS_IMPORT",
                language="python",
                path=path,
                line=proven_lines[0],
                message='Benchmark/gate emits "PROVEN" while importing zero AEGIS modules.',
            )
        )

    # 2. Fail if tracemalloc is active inside any function or loop that measures latency/wall/cpu time.
    scopes: list[tuple[str, Sequence[ast.stmt]]] = [("<module>", tree.body)]
    scopes.extend(
        (node.name, node.body) for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    for scope_name, body in scopes:
        if scope_name == "<module>":
            top_stmts = [s for s in body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            trace_line = _scope_contains_tracemalloc(top_stmts)
            if trace_line is not None and _scope_contains_timer(top_stmts):
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_TRACEMALLOC_IN_TIMED_LOOP",
                        language="python",
                        path=path,
                        line=trace_line,
                        message="tracemalloc instrumentation shares top-level scope with latency timers.",
                    )
                )
        else:
            trace_line = _scope_contains_tracemalloc(body)
            if trace_line is not None and _scope_contains_timer(body):
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_TRACEMALLOC_IN_TIMED_LOOP",
                        language="python",
                        path=path,
                        line=trace_line,
                        message=f"tracemalloc runs inside timed function `{scope_name}`; separate allocation pass from timing.",
                    )
                )

    # 3. Fail if cross-arm comparator reads Criterion estimates.json / target/criterion.
    if is_cross_arm_comparator:
        for node in ast.walk(tree):
            if id(node) in docstring_ids:
                continue
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and (node.value == "estimates.json" or "estimates.json" in node.value or node.value == "criterion")
            ):
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_CRITERION_CACHE_CROSS_ARM",
                        language="python",
                        path=path,
                        line=node.lineno,
                        message="Cross-arm comparator must not read cached Criterion `estimates.json`.",
                    )
                )
            elif isinstance(node, ast.FunctionDef) and node.name == "_criterion_estimate_ns":
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_CRITERION_CACHE_CROSS_ARM",
                        language="python",
                        path=path,
                        line=node.lineno,
                        message="Cross-arm comparator defines forbidden `_criterion_estimate_ns` cache reader.",
                    )
                )

    # 4. Constant-propagation / dataflow check for fabricated host telemetry (literals, aliases, dict mutations, **kwargs, BenchmarkHostSample).
    def _check_telemetry_in_stmts(stmts: Sequence[ast.stmt], parent_env: dict[str, object]) -> None:
        env: dict[str, object] = {
            k: (dict(cast(dict[str, object], v)) if isinstance(v, dict) else v) for k, v in parent_env.items()
        }
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _check_telemetry_in_stmts(stmt.body, env)
                continue
            if isinstance(stmt, ast.ClassDef):
                _check_telemetry_in_stmts(stmt.body, env)
                continue
            if isinstance(stmt, ast.Assign):
                ok, val = _eval_py_const(stmt.value, env)
                if ok:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            env[tgt.id] = dict(cast(dict[str, object], val)) if isinstance(val, dict) else val
                        elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                            target_dict = env.get(tgt.value.id)
                            ok_k, k_val = _eval_py_const(tgt.slice, env)
                            if isinstance(target_dict, dict) and ok_k and isinstance(k_val, str):
                                cast(dict[str, object], target_dict)[k_val] = val
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                ok, val = _eval_py_const(stmt.value, env)
                if ok:
                    env[stmt.target.id] = dict(cast(dict[str, object], val)) if isinstance(val, dict) else val
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call_node = stmt.value
                if (
                    isinstance(call_node.func, ast.Attribute)
                    and call_node.func.attr == "update"
                    and isinstance(call_node.func.value, ast.Name)
                    and isinstance(env.get(call_node.func.value.id), dict)
                ):
                    target_dict = cast(dict[str, object], env[call_node.func.value.id])
                    for arg in call_node.args:
                        ok_u, u_val = _eval_py_const(arg, env)
                        if ok_u and isinstance(u_val, dict):
                            target_dict.update(cast(dict[str, object], u_val))
                    for kw_u in call_node.keywords:
                        if kw_u.arg is not None:
                            ok_v, v_val = _eval_py_const(kw_u.value, env)
                            if ok_v:
                                target_dict[kw_u.arg] = v_val

            for sub in ast.walk(stmt):
                if not isinstance(sub, ast.Call):
                    continue
                _, sub_attr = _call_attr_and_module(sub)
                if sub_attr in telemetry_sample_aliases:
                    for pos_arg in sub.args:
                        ok_p, pval = _eval_py_const(pos_arg, env)
                        if ok_p and (
                            (isinstance(pval, (int, float)) and not isinstance(pval, bool))
                            or (isinstance(pval, str) and pval.casefold() in {"nominal", "cool", "normal", "ok"})
                        ):
                            findings.append(
                                LintFinding(
                                    rule_id="PYTHON_FABRICATED_HOST_TELEMETRY",
                                    language="python",
                                    path=path,
                                    line=pos_arg.lineno,
                                    message="Positional hardcoded/constant-propagated value in `BenchmarkHostSample(...)` fabricates host telemetry; use BenchmarkHostSample.capture().",
                                )
                            )
                for kw in sub.keywords:
                    if kw.arg is None:
                        # **kwargs dict unpacking
                        ok, dval = _eval_py_const(kw.value, env)
                        if ok and isinstance(dval, dict):
                            for dkey, ditem in cast(dict[str, object], dval).items():
                                if _is_fabricated_value(dkey, ditem):
                                    findings.append(
                                        LintFinding(
                                            rule_id="PYTHON_FABRICATED_HOST_TELEMETRY",
                                            language="python",
                                            path=path,
                                            line=kw.lineno,
                                            message=f"Constant-propagated `{dkey}` via **kwargs fabricates host telemetry; use BenchmarkHostSample.capture().",
                                        )
                                    )
                    elif kw.arg in _FABRICATED_NUMERIC_TELEMETRY_KEYS or kw.arg in _FABRICATED_STRING_TELEMETRY_KEYS:
                        ok, val = _eval_py_const(kw.value, env)
                        if ok and _is_fabricated_value(kw.arg, val):
                            findings.append(
                                LintFinding(
                                    rule_id="PYTHON_FABRICATED_HOST_TELEMETRY",
                                    language="python",
                                    path=path,
                                    line=kw.lineno,
                                    message=f"Hardcoded or constant-propagated `{kw.arg}` fabricates host telemetry; use BenchmarkHostSample.capture().",
                                )
                            )

    _check_telemetry_in_stmts(tree.body, module_const_env)

    # 5. Ban MagicMock / Mock / AsyncMock / patch calls even if aliased or accessed via nested dotted attributes.
    mock_call_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            owner, attr = _call_attr_and_module(node)
            dotted = _dotted_call_name(node.func)
            dotted_parts = dotted.split(".") if dotted else []
            is_nested_unittest_mock = (
                len(dotted_parts) >= 2
                and (
                    (dotted_parts[0] in unittest_aliases and "mock" in dotted_parts[1:])
                    or dotted_parts[0] in mock_module_aliases
                )
                and any(seg in (_MOCK_NAMES | {"patch"}) for seg in dotted_parts[1:])
            )
            if attr in _MOCK_NAMES or attr in mock_imported_names or attr in patch_imported_names:
                if node.lineno not in mock_call_lines:
                    mock_call_lines.add(node.lineno)
                    findings.append(
                        LintFinding(
                            rule_id="PYTHON_MOCK_IN_BENCHMARK",
                            language="python",
                            path=path,
                            line=node.lineno,
                            message=f"Mocking callable `{attr}` is forbidden in benchmark scripts.",
                        )
                    )
            elif (
                is_nested_unittest_mock or (owner in (mock_module_aliases | unittest_aliases) and attr == "patch")
            ) and node.lineno not in mock_call_lines:
                mock_call_lines.add(node.lineno)
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_MOCK_IN_BENCHMARK",
                        language="python",
                        path=path,
                        line=node.lineno,
                        message=f"Mocking callable `{dotted or attr}` is forbidden in benchmark scripts.",
                    )
                )

    # 6. Ban non-monotonic wall-clock subtraction (`time.time() - t0`, `time.time_ns() - start`, `datetime.now() - t0`).
    for _, body in scopes:
        wall_vars: set[str] = set()
        for stmt in body:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Assign) and _is_wall_clock_call(
                    node.value, time_aliases, dt_aliases, wall_callables
                ):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            wall_vars.add(tgt.id)
                elif (
                    isinstance(node, ast.AnnAssign)
                    and node.value is not None
                    and isinstance(node.target, ast.Name)
                    and _is_wall_clock_call(node.value, time_aliases, dt_aliases, wall_callables)
                ):
                    wall_vars.add(node.target.id)
        for stmt in body:
            for node in ast.walk(stmt):
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
                    lhs_wall = _is_wall_clock_call(node.left, time_aliases, dt_aliases, wall_callables) or (
                        isinstance(node.left, ast.Name) and node.left.id in wall_vars
                    )
                    rhs_wall = _is_wall_clock_call(node.right, time_aliases, dt_aliases, wall_callables) or (
                        isinstance(node.right, ast.Name) and node.right.id in wall_vars
                    )
                    if lhs_wall or rhs_wall:
                        findings.append(
                            LintFinding(
                                rule_id="PYTHON_WALL_CLOCK_TIMER",
                                language="python",
                                path=path,
                                line=node.lineno,
                                message="Non-monotonic wall clock (`time.time`/`time.time_ns`/`datetime.now`) used for latency delta; use `time.perf_counter_ns()`.",
                            )
                        )

    # 7. Ban `time.sleep` / `asyncio.sleep` and silently swallowed exceptions inside timed measurement spans.
    def _inspect_timed_body(stmts: Sequence[ast.stmt], *, in_timed_span: bool) -> None:
        span_timed = in_timed_span or _scope_has_latency_subtraction(
            stmts, time_aliases, dt_aliases, wall_callables, monotonic_callables
        )
        for stmt in stmts:
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                loop_timed = _scope_has_latency_subtraction(
                    stmt.body, time_aliases, dt_aliases, wall_callables, monotonic_callables
                )
                _inspect_timed_body(stmt.body, in_timed_span=span_timed or loop_timed)
                if stmt.orelse:
                    _inspect_timed_body(stmt.orelse, in_timed_span=span_timed)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _inspect_timed_body(stmt.body, in_timed_span=span_timed)
            elif isinstance(stmt, ast.If):
                _inspect_timed_body(stmt.body, in_timed_span=span_timed)
                if stmt.orelse:
                    _inspect_timed_body(stmt.orelse, in_timed_span=span_timed)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                if span_timed:
                    findings.extend(
                        LintFinding(
                            rule_id="PYTHON_SWALLOWED_EXCEPTION_IN_TIMED_LOOP",
                            language="python",
                            path=path,
                            line=handler.lineno,
                            message="Broad exception silently swallowed inside timed benchmark scope.",
                        )
                        for handler in stmt.handlers
                        if _handler_swallows_silently(handler)
                    )
                _inspect_timed_body(stmt.body, in_timed_span=span_timed)
                for handler in stmt.handlers:
                    _inspect_timed_body(handler.body, in_timed_span=span_timed)
                if stmt.orelse:
                    _inspect_timed_body(stmt.orelse, in_timed_span=span_timed)
                if stmt.finalbody:
                    _inspect_timed_body(stmt.finalbody, in_timed_span=span_timed)
            elif span_timed:
                for child in ast.walk(stmt):
                    if isinstance(child, ast.Call):
                        owner, attr = _call_attr_and_module(child)
                        if (attr == "sleep" and owner in (time_aliases | asyncio_aliases)) or (
                            owner is None and attr in sleep_callables
                        ):
                            findings.append(
                                LintFinding(
                                    rule_id="PYTHON_SLEEP_IN_TIMED_LOOP",
                                    language="python",
                                    path=path,
                                    line=child.lineno,
                                    message="`sleep()` inside timed benchmark measurement span contaminates latency.",
                                )
                            )

    for scope_name, body in scopes:
        if scope_name == "<module>":
            top_stmts = [s for s in body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            _inspect_timed_body(top_stmts, in_timed_span=False)
        else:
            _inspect_timed_body(body, in_timed_span=False)

    # 8. Verify imported AEGIS SUT symbols are actually invoked inside a timed scope (transitively).
    fn_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        node.name: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    class_defs: dict[str, ast.ClassDef] = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}

    # Map module-level dispatch dicts (e.g. `OPERATIONS = {"k": _helper}`) to their referenced functions.
    dispatch_tables: dict[str, set[str]] = {}
    for stmt in tree.body:
        dict_node: ast.Dict | None = None
        names_for_dict: list[str] = []
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
            dict_node = stmt.value
            names_for_dict = [tgt.id for tgt in stmt.targets if isinstance(tgt, ast.Name)]
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.value, ast.Dict) and isinstance(stmt.target, ast.Name):
            dict_node = stmt.value
            names_for_dict = [stmt.target.id]
        if dict_node is not None and names_for_dict:
            fns_in_dict = {v.id for v in dict_node.values if isinstance(v, ast.Name) and v.id in fn_defs}
            if fns_in_dict:
                for dname in names_for_dict:
                    dispatch_tables[dname] = fns_in_dict

    def _expr_references_sut(expr: ast.AST, sut_vars: set[str], sut_attrs: set[str]) -> bool:
        for child in ast.walk(expr):
            if isinstance(child, ast.Name) and child.id in sut_vars:
                return True
            if (
                isinstance(child, ast.Attribute)
                and isinstance(child.value, ast.Name)
                and child.value.id == "self"
                and child.attr in sut_attrs
            ):
                return True
        return False

    # Identify class attributes assigned from SUT imports/calls (e.g. `self.native = native_module()`).
    class_sut_attrs: dict[str, set[str]] = {}
    for cname, cnode in class_defs.items():
        attrs: set[str] = set()
        for child in ast.walk(cnode):
            if isinstance(child, ast.Assign) and _expr_references_sut(child.value, sut_aegis_names, attrs):
                for tgt in child.targets:
                    if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                        attrs.add(tgt.attr)
        class_sut_attrs[cname] = attrs

    def _scope_calls_and_sut_vars(
        stmts: Sequence[ast.stmt],
        initial_sut_vars: set[str],
        *,
        self_sut_attrs: set[str] = frozenset(),  # type: ignore[assignment]
    ) -> tuple[bool, set[str]]:
        sut_vars = set(initial_sut_vars)
        sut_attrs = set(self_sut_attrs)
        local_dispatch_vars: dict[str, set[str]] = {}
        invoked_sut = False
        called_funcs: set[str] = set()
        for child in _iter_reachable_py_nodes(stmts, module_const_env):
            if isinstance(child, ast.Assign):
                # Dispatch lookup: `op = OPERATIONS[mode]`
                if (
                    isinstance(child.value, ast.Subscript)
                    and isinstance(child.value.value, ast.Name)
                    and child.value.value.id in dispatch_tables
                ):
                    for tgt in child.targets:
                        if isinstance(tgt, ast.Name):
                            local_dispatch_vars[tgt.id] = dispatch_tables[child.value.value.id]
                if _expr_references_sut(child.value, sut_vars, sut_attrs):
                    for tgt in child.targets:
                        if isinstance(tgt, ast.Name):
                            sut_vars.add(tgt.id)
                        elif (
                            isinstance(tgt, ast.Attribute)
                            and isinstance(tgt.value, ast.Name)
                            and tgt.value.id == "self"
                        ):
                            sut_attrs.add(tgt.attr)
            elif isinstance(child, ast.Call):
                owner, attr = _call_attr_and_module(child)
                if (owner in sut_vars) or (owner is None and attr in sut_vars):
                    invoked_sut = True
                if isinstance(child.func, ast.Attribute):
                    base: ast.AST = child.func
                    while isinstance(base, ast.Attribute):
                        if isinstance(base.value, ast.Name) and base.value.id == "self" and base.attr in sut_attrs:
                            invoked_sut = True
                        base = base.value
                    if isinstance(base, ast.Name) and base.id in sut_vars:
                        invoked_sut = True
                if owner is None and attr in fn_defs:
                    called_funcs.add(attr)
                if owner is None and attr in local_dispatch_vars:
                    called_funcs.update(local_dispatch_vars[attr])
                if owner is None and attr in class_defs:
                    for item in class_defs[attr].body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            called_funcs.add(f"{attr}.{item.name}")
                # Callables passed as arguments to helpers / OpenLoopHarness / paired_ab_ba_schedule
                for arg in (*child.args, *(kw.value for kw in child.keywords)):
                    if isinstance(arg, ast.Name) and arg.id in fn_defs:
                        called_funcs.add(arg.id)
                    elif isinstance(arg, ast.Lambda):
                        for lchild in ast.walk(arg):
                            if isinstance(lchild, ast.Call):
                                l_owner, l_attr = _call_attr_and_module(lchild)
                                if (l_owner in sut_vars) or (l_owner is None and l_attr in sut_vars):
                                    invoked_sut = True
                                if l_owner is None and l_attr in fn_defs:
                                    called_funcs.add(l_attr)
        return invoked_sut, called_funcs

    # Seed module-level SUT variables (e.g., `NATIVE = native_module()`).
    module_sut_vars = set(sut_aegis_names)
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and _expr_references_sut(stmt.value, module_sut_vars, set()):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    module_sut_vars.add(tgt.id)

    fn_direct_sut: dict[str, bool] = {}
    fn_edges: dict[str, set[str]] = {}
    timed_scopes: list[tuple[str, int, Sequence[ast.stmt]]] = []

    for cname, cnode in class_defs.items():
        attrs = class_sut_attrs.get(cname, set())
        for item in cnode.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                m_sut, m_calls = _scope_calls_and_sut_vars(item.body, module_sut_vars, self_sut_attrs=attrs)
                fn_direct_sut[f"{cname}.{item.name}"] = m_sut
                fn_edges[f"{cname}.{item.name}"] = m_calls

    for scope_name, body in scopes:
        effective_body = (
            [s for s in body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            if scope_name == "<module>"
            else body
        )
        direct_sut, callees = _scope_calls_and_sut_vars(effective_body, module_sut_vars)
        if scope_name != "<module>":
            fn_direct_sut[scope_name] = fn_direct_sut.get(scope_name, False) or direct_sut
            fn_edges.setdefault(scope_name, set()).update(callees)
        is_timed = _scope_has_latency_subtraction(
            effective_body, time_aliases, dt_aliases, wall_callables, monotonic_callables
        ) or any(
            isinstance(n, ast.Call) and _call_attr_and_module(n)[1] in _TIMED_HARNESS_CALLS
            for stmt in effective_body
            for n in ast.walk(stmt)
        )
        if is_timed:
            first_line = effective_body[0].lineno if effective_body else 1
            timed_scopes.append((scope_name, first_line, effective_body))

    def _reaches_sut(start_fn: str) -> bool:
        visited: set[str] = set()
        stack = [start_fn]
        while stack:
            curr = stack.pop()
            if curr in visited:
                continue
            visited.add(curr)
            if fn_direct_sut.get(curr, False):
                return True
            stack.extend(fn_edges.get(curr, ()))
        return False

    if timed_scopes and (sut_aegis_names or proven_lines):
        any_timed_invokes_sut = False
        for _scope_name, _, effective_body in timed_scopes:
            direct_sut, callees = _scope_calls_and_sut_vars(effective_body, module_sut_vars)
            if direct_sut or any(_reaches_sut(c) for c in callees):
                any_timed_invokes_sut = True
                break
        if not any_timed_invokes_sut:
            findings.append(
                LintFinding(
                    rule_id="PYTHON_SUT_NOT_INVOKED_IN_TIMED_SCOPE",
                    language="python",
                    path=path,
                    line=timed_scopes[0][1],
                    message="Timed benchmark scope never invokes any imported AEGIS SUT symbol (dead/unused SUT import).",
                )
            )

    # 9. Detect 2-byte partial touches (`view[0] ^ view[-1]` or lone `view[0]`) on large buffers (> 4096 bytes).
    def _collect_max_int_in_value(val: object) -> int:
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, (list, tuple, set)):
            return max((_collect_max_int_in_value(item) for item in val), default=0)
        if isinstance(val, dict):
            return max((_collect_max_int_in_value(item) for item in val.values()), default=0)
        return 0

    def _collect_max_buffer_bytes(stmts: Sequence[ast.stmt], env: dict[str, object]) -> int:
        max_bytes = max((_collect_max_int_in_value(v) for v in env.values()), default=0)
        local_env = dict(env)
        for stmt in stmts:
            if isinstance(stmt, ast.Assign):
                ok_v, v = _eval_py_const(stmt.value, local_env)
                if ok_v:
                    max_bytes = max(max_bytes, _collect_max_int_in_value(v))
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            local_env[tgt.id] = v
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                ok_v, v = _eval_py_const(stmt.value, local_env)
                if ok_v:
                    max_bytes = max(max_bytes, _collect_max_int_in_value(v))
                    if isinstance(stmt.target, ast.Name):
                        local_env[stmt.target.id] = v
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.Constant, ast.BinOp)):
                    ok_s, sv = _eval_py_const(sub, local_env)
                    if ok_s and isinstance(sv, int) and not isinstance(sv, bool):
                        max_bytes = max(max_bytes, sv)
        return max_bytes

    def _subscript_target_and_index(node: ast.AST) -> tuple[str | None, str | None]:
        """Return (var_name, 'first'|'last') for `v[0]`, `v[-1]`, or `v[len(v) - 1]`."""
        if not isinstance(node, ast.Subscript) or not isinstance(node.value, ast.Name):
            return None, None
        var = node.value.id
        sl = node.slice
        if isinstance(sl, ast.Constant) and sl.value == 0 and not isinstance(sl.value, bool):
            return var, "first"
        if (
            isinstance(sl, ast.UnaryOp)
            and isinstance(sl.op, ast.USub)
            and isinstance(sl.operand, ast.Constant)
            and sl.operand.value == 1
        ):
            return var, "last"
        if (
            isinstance(sl, ast.BinOp)
            and isinstance(sl.op, ast.Sub)
            and isinstance(sl.right, ast.Constant)
            and sl.right.value == 1
            and isinstance(sl.left, ast.Call)
            and isinstance(sl.left.func, ast.Name)
            and sl.left.func.id == "len"
            and len(sl.left.args) == 1
            and isinstance(sl.left.args[0], ast.Name)
            and sl.left.args[0].id == var
        ):
            return var, "last"
        return None, None

    def _scope_has_full_page_touch(stmts: Sequence[ast.stmt], buf_var: str) -> bool:
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.For, ast.AsyncFor)):
                    for body_stmt in sub.body:
                        for n in ast.walk(body_stmt):
                            if (
                                isinstance(n, ast.Subscript)
                                and isinstance(n.value, ast.Name)
                                and n.value.id == buf_var
                                and not isinstance(n.slice, (ast.Constant, ast.UnaryOp))
                            ):
                                return True
                if (
                    isinstance(sub, ast.Subscript)
                    and isinstance(sub.value, ast.Name)
                    and sub.value.id == buf_var
                    and isinstance(sub.slice, ast.Slice)
                    and sub.slice.step is not None
                ):
                    return True
                if isinstance(sub, ast.Call):
                    _, attr = _call_attr_and_module(sub)
                    if attr in {
                        "blake2b",
                        "sha256",
                        "update",
                        "crc32",
                        "adler32",
                        "aegis_hot_hash",
                        "aegis_hot_commit_buffer",
                    } and any(isinstance(a, ast.Name) and a.id == buf_var for a in sub.args):
                        return True
        return False

    def _buffer_vars_in_scope(stmts: Sequence[ast.stmt]) -> set[str]:
        buf_vars: set[str] = set()
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
                    owner, attr = _call_attr_and_module(sub.value)
                    if attr in {"payload_view", "memoryview", "mmap", "bytearray", "bytes"} or owner == "mmap":
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                buf_vars.add(tgt.id)
                elif isinstance(sub, ast.With):
                    for item in sub.items:
                        if isinstance(item.context_expr, ast.Call):
                            _, attr = _call_attr_and_module(item.context_expr)
                            if attr in {"mmap", "MmapBridgeFrame"} and isinstance(item.optional_vars, ast.Name):
                                buf_vars.add(item.optional_vars.id)
        return buf_vars

    module_max_bytes = _collect_max_buffer_bytes(tree.body, module_const_env)
    for scope_name, body in scopes:
        effective_body = (
            [s for s in body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            if scope_name == "<module>"
            else body
        )
        scope_max_bytes = max(module_max_bytes, _collect_max_buffer_bytes(effective_body, module_const_env))
        if scope_max_bytes <= _PAGE_BYTES:
            continue
        buf_vars = _buffer_vars_in_scope(effective_body)
        flagged_partial_lines: set[int] = set()
        for stmt in effective_body:
            for node in ast.walk(stmt):
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitXor):
                    by_var: dict[str, set[str]] = {}
                    for sub in ast.walk(node):
                        vname, pos = _subscript_target_and_index(sub)
                        if vname and pos:
                            by_var.setdefault(vname, set()).add(pos)
                    for vname, positions in by_var.items():
                        if (
                            positions == {"first", "last"}
                            and not _scope_has_full_page_touch(effective_body, vname)
                            and node.lineno not in flagged_partial_lines
                        ):
                            flagged_partial_lines.add(node.lineno)
                            findings.append(
                                LintFinding(
                                    rule_id="PYTHON_PARTIAL_BUFFER_TOUCH",
                                    language="python",
                                    path=path,
                                    line=node.lineno,
                                    message=(
                                        f"2-byte partial touch (`{vname}[0] ^ {vname}[-1]`) on large buffer "
                                        f"(>{_PAGE_BYTES} bytes); touch every 4096-byte page across the full payload."
                                    ),
                                )
                            )
                if (
                    isinstance(node, ast.Assign)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == "_"
                ):
                    vname, pos = _subscript_target_and_index(node.value)
                    if (
                        vname in buf_vars
                        and pos == "first"
                        and not _scope_has_full_page_touch(effective_body, vname)
                        and node.lineno not in flagged_partial_lines
                    ):
                        flagged_partial_lines.add(node.lineno)
                        findings.append(
                            LintFinding(
                                rule_id="PYTHON_PARTIAL_BUFFER_TOUCH",
                                language="python",
                                path=path,
                                line=node.lineno,
                                message=(
                                    f"Single-byte touch (`_ = {vname}[0]`) on large buffer (>{_PAGE_BYTES} bytes); "
                                    "touch every 4096-byte page across the full payload."
                                ),
                            )
                        )

    # 10. Detect absolute host paths (`C:\`, `/Users/`, `/home/`) or raw host-path runtime calls emitted into receipts.
    regex_arg_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            owner, attr = _call_attr_and_module(node)
            if (owner == "re" or owner is None) and attr in _REGEX_CALL_NAMES and node.args:
                regex_arg_ids.add(id(node.args[0]))

    host_path_lines: set[int] = set()
    for node in ast.walk(tree):
        if id(node) in docstring_ids or id(node) in regex_arg_ids:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _HOST_PATH_RE.search(node.value) and node.lineno not in host_path_lines:
                host_path_lines.add(node.lineno)
                findings.append(
                    LintFinding(
                        rule_id="PYTHON_HOST_PATH_IN_RECEIPT",
                        language="python",
                        path=path,
                        line=node.lineno,
                        message="Absolute host path literal (`C:\\`, `/Users/`, `/home/`) must not be emitted into benchmark receipts.",
                    )
                )
        elif isinstance(node, ast.Dict):
            for val_node in node.values:
                if val_node is None or id(val_node) in regex_arg_ids:
                    continue
                ok_v, folded_val = _eval_py_const(val_node, module_const_env)
                if (
                    ok_v
                    and isinstance(folded_val, str)
                    and _HOST_PATH_RE.search(folded_val)
                    and val_node.lineno not in host_path_lines
                ):
                    host_path_lines.add(val_node.lineno)
                    findings.append(
                        LintFinding(
                            rule_id="PYTHON_HOST_PATH_IN_RECEIPT",
                            language="python",
                            path=path,
                            line=val_node.lineno,
                            message="Constant-propagated absolute host path emitted into receipt dictionary.",
                        )
                    )
                for sub in ast.walk(val_node):
                    if isinstance(sub, ast.Name) and sub.id == "__file__" and val_node.lineno not in host_path_lines:
                        host_path_lines.add(val_node.lineno)
                        findings.append(
                            LintFinding(
                                rule_id="PYTHON_HOST_PATH_IN_RECEIPT",
                                language="python",
                                path=path,
                                line=val_node.lineno,
                                message="Host `__file__` path must not be emitted into benchmark receipts; use repo-relative or basename.",
                            )
                        )
                        break
                    if isinstance(sub, ast.Call):
                        owner, attr = _call_attr_and_module(sub)
                        is_getattr_file = (
                            owner is None
                            and attr == "getattr"
                            and len(sub.args) >= 2
                            and isinstance(sub.args[1], ast.Constant)
                            and sub.args[1].value == "__file__"
                        )
                        is_host_dir_call = attr in {"getcwd", "home", "cwd", "expanduser"} and owner in {
                            "os",
                            "Path",
                            "path",
                            None,
                        }
                        if (is_getattr_file or is_host_dir_call) and val_node.lineno not in host_path_lines:
                            host_path_lines.add(val_node.lineno)
                            findings.append(
                                LintFinding(
                                    rule_id="PYTHON_HOST_PATH_IN_RECEIPT",
                                    language="python",
                                    path=path,
                                    line=val_node.lineno,
                                    message=(
                                        f"Host filesystem path call (`{attr}`) must not be emitted directly into benchmark receipts; "
                                        "strip host prefixes or emit repo-relative paths."
                                    ),
                                )
                            )
                            break

    return findings


def _discover_rust_bench_files(root: Path) -> list[Path]:
    rust_files: list[Path] = []
    core_benches = root / "core" / "rust" / "benches"
    if core_benches.exists():
        rust_files.extend(core_benches.rglob("*.rs"))
    crates_dir = root / "core" / "rust" / "crates"
    if crates_dir.exists():
        for crate_benches in crates_dir.glob("*/benches"):
            if crate_benches.is_dir():
                rust_files.extend(crate_benches.rglob("*.rs"))
    plugins_dir = root / "aegis-plugins"
    if plugins_dir.exists():
        for plugin_benches in plugins_dir.glob("*/benches"):
            if plugin_benches.is_dir():
                rust_files.extend(plugin_benches.rglob("*.rs"))
    benchmarks_dir = root / "benchmarks"
    if benchmarks_dir.exists():
        rust_files.extend(
            candidate
            for candidate in benchmarks_dir.rglob("*.rs")
            if "target" not in candidate.relative_to(benchmarks_dir).parts
        )
    return sorted(dict.fromkeys(rust_files))


def run_lint(root: Path = ROOT, *, target_paths: Sequence[Path | str] | None = None) -> LintReport:
    """Lint Rust benches (`core/rust/benches`, `core/rust/crates/*/benches`, `aegis-plugins/*/benches`, `benchmarks`) and Python benchmark scripts."""

    findings: list[LintFinding] = []
    rust_files: list[Path] = []
    python_files: list[Path] = []
    rust_engine = "python_fallback"

    try:
        from core.python.aegis.native import native_module

        if callable(getattr(native_module(), "aegis_lint_rust_bench_json", None)):
            rust_engine = "rust_syn2_native"
    except Exception:
        rust_engine = "python_fallback"

    _max_target_bytes = 4 * 1024 * 1024

    def _is_redirected(p: Path) -> bool:
        if p.is_symlink():
            return True
        is_junc = getattr(p, "is_junction", None)
        if callable(is_junc):
            try:
                if bool(is_junc()):
                    return True
            except OSError:
                return True
        return False

    def _confine_target_path(base_root: Path, raw_t: Path | str) -> Path | None:
        resolved_root = base_root.expanduser().resolve()
        raw_s = str(raw_t).strip()
        if not raw_s or "\x00" in raw_s:
            return None
        cand = Path(raw_t)
        if cand.drive and not cand.root:
            return None
        # Reject Windows drive-letter relative paths (e.g. `C:escape.py`) on POSIX hosts as well.
        if re.match(r"^[A-Za-z]:(?![\\/])", raw_s):
            return None
        if re.match(r"^[A-Za-z]:[\\/]", raw_s) and not cand.is_absolute():
            return None
        if ".." in cand.parts or ".." in Path(raw_s.replace("\\", "/")).parts:
            return None
        if cand.is_absolute():
            norm_root = tuple(os.path.normcase(part) for part in resolved_root.parts)
            norm_cand = tuple(os.path.normcase(part) for part in cand.parts)
            if len(norm_cand) < len(norm_root) or norm_cand[: len(norm_root)] != norm_root:
                return None
            rel_parts = cand.parts[len(resolved_root.parts) :]
        else:
            rel_parts = cand.parts
        if ".." in rel_parts:
            return None
        cursor = resolved_root
        for part in rel_parts:
            cursor = cursor / part
            if _is_redirected(cursor):
                return None
        try:
            final = cursor.resolve(strict=False)
            final.relative_to(resolved_root)
        except OSError, ValueError:
            return None
        return final

    if target_paths is not None:
        resolved_root = root.expanduser().resolve()
        for raw_target in target_paths:
            resolved = _confine_target_path(resolved_root, raw_target)
            if resolved is None:
                findings.append(
                    LintFinding(
                        rule_id="BENCH_TARGET_PATH_ESCAPE",
                        language="unknown",
                        path=str(raw_target),
                        line=1,
                        message=f"Explicit benchmark target escapes workspace root or traverses symlink/junction: {raw_target}",
                    )
                )
                continue
            if not resolved.is_file():
                findings.append(
                    LintFinding(
                        rule_id="BENCH_TARGET_MISSING",
                        language="unknown",
                        path=str(raw_target),
                        line=1,
                        message=f"Explicit benchmark target does not exist: {raw_target}",
                    )
                )
                continue
            try:
                if resolved.stat().st_size > _max_target_bytes:
                    findings.append(
                        LintFinding(
                            rule_id="BENCH_TARGET_TOO_LARGE",
                            language="unknown",
                            path=resolved.relative_to(resolved_root).as_posix(),
                            line=1,
                            message=f"Explicit benchmark target exceeds {_max_target_bytes} byte limit",
                        )
                    )
                    continue
            except OSError:
                findings.append(
                    LintFinding(
                        rule_id="BENCH_TARGET_MISSING",
                        language="unknown",
                        path=str(raw_target),
                        line=1,
                        message=f"Explicit benchmark target could not be statted: {raw_target}",
                    )
                )
                continue
            rel = resolved.relative_to(resolved_root).as_posix()
            if resolved.suffix.casefold() == ".rs":
                rust_files.append(resolved)
                findings.extend(lint_rust_bench_source(resolved.read_text(encoding="utf-8"), path=rel))
            elif resolved.suffix.casefold() == ".py":
                python_files.append(resolved)
                findings.extend(
                    lint_python_benchmark_source(
                        resolved.read_text(encoding="utf-8"),
                        path=rel,
                        is_cross_arm_comparator=_is_cross_arm_comparator_path(rel),
                    )
                )
            else:
                findings.append(
                    LintFinding(
                        rule_id="BENCH_TARGET_UNSUPPORTED",
                        language="unknown",
                        path=rel,
                        line=1,
                        message=f"Unsupported benchmark target extension: {resolved.suffix or '<none>'}",
                    )
                )
    else:
        rust_files = _discover_rust_bench_files(root)
        for rpath in rust_files:
            rel = rpath.relative_to(root).as_posix()
            findings.extend(lint_rust_bench_source(rpath.read_text(encoding="utf-8"), path=rel))

        scripts_dir = root / "scripts"
        if scripts_dir.exists():
            for ppath in sorted(scripts_dir.rglob("*.py")):
                rel = ppath.relative_to(root).as_posix()
                if _is_benchmark_or_eval_script(rel) or _is_cross_arm_comparator_path(rel):
                    python_files.append(ppath)
                    findings.extend(
                        lint_python_benchmark_source(
                            ppath.read_text(encoding="utf-8"),
                            path=rel,
                            is_cross_arm_comparator=_is_cross_arm_comparator_path(rel),
                        )
                    )

    return LintReport(
        schema="aegis-anti-toy-benchmark-lint-v1",
        ok=not findings,
        rust_files_checked=len(rust_files),
        python_files_checked=len(python_files),
        findings=tuple(findings),
        rust_engine=rust_engine,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static CI anti-toy benchmark linter")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--target", action="append", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = run_lint(args.root, target_paths=args.target)
    if args.json:
        payload = {
            "schema": report.schema,
            "ok": report.ok,
            "rust_engine": report.rust_engine,
            "rust_files_checked": report.rust_files_checked,
            "python_files_checked": report.python_files_checked,
            "finding_count": len(report.findings),
            "findings": [asdict(f) for f in report.findings],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"anti_toy_benchmark_lint: ok={report.ok} rust_engine={report.rust_engine} "
            f"rust_files={report.rust_files_checked} python_files={report.python_files_checked} "
            f"findings={len(report.findings)}"
        )
        for item in report.findings:
            print(f"  [{item.rule_id}] {item.path}:{item.line}: {item.message}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
