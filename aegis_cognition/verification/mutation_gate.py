"""Gate 1: Multi-language anti-toy AST tautology scanner, mutation kill gate & Red-Green oracle."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .contracts import canonical_hash

if TYPE_CHECKING:
    from .dynamic_oracle import (
        MutantOutcome as DynamicMutantOutcome,
        MutationSensitivityReport,
        RedGreenReport,
    )

_PYTHON_TAUTOLOGY_RULES = frozenset(
    {"TAUTOLOGY", "ZERO_ASSERTIONS", "EMPTY_TEST", "SWALLOWED_EXCEPTION", "SUT_SELF_MOCK", "WEAK_ASSERTION"}
)
_MIN_GENERAL_KILL_RATE = 0.85
_MIN_SECURITY_KILL_RATE = 1.0


@dataclass(frozen=True)
class AntiToyFinding:
    rule_id: str
    file_path: str
    symbol: str
    line: int
    detail: str
    severity: str = "ERROR"

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "symbol": self.symbol,
            "line": self.line,
            "detail": self.detail,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class MutantOutcome:
    mutant_id: str
    location: str
    operator: str
    status: str  # "KILLED" | "SURVIVED" | "TIMEOUT" | "UNTESTED"
    security_critical: bool = False

    def validate(self) -> None:
        if self.status not in {"KILLED", "SURVIVED", "TIMEOUT", "UNTESTED"}:
            raise ValueError(f"invalid mutant status: {self.status}")


@dataclass(frozen=True)
class RedGreenEvidence:
    reproducer_id: str
    pre_fix_status: str
    pre_fix_exit_code: int
    post_fix_status: str
    post_fix_exit_code: int
    discovered: int
    passed: int
    failed: int

    def verified(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.pre_fix_status != "FAIL" or self.pre_fix_exit_code == 0:
            reasons.append("REPRODUCER_PASSED_PRE_FIX")
        if self.post_fix_status != "PASS" or self.post_fix_exit_code != 0:
            reasons.append("POST_FIX_NOT_PASS")
        if self.discovered <= 0 or self.passed <= 0 or self.failed != 0:
            reasons.append("POST_FIX_COUNTS_INVALID")
        return not reasons, tuple(reasons)


@dataclass(frozen=True)
class MutationGateReceipt:
    verdict: str
    kill_rate: float
    security_kill_rate: float
    mutants_total: int
    mutants_killed: int
    mutants_survived: int
    findings: tuple[AntiToyFinding, ...]
    red_green_verified: bool
    reasons: tuple[str, ...]
    receipt_hash: str

    def as_dict(self) -> dict[str, object]:
        return {
            "gate": "GATE_1_MUTATION_AND_ANTI_TOY",
            "verdict": self.verdict,
            "kill_rate": self.kill_rate,
            "security_kill_rate": self.security_kill_rate,
            "mutants_total": self.mutants_total,
            "mutants_killed": self.mutants_killed,
            "mutants_survived": self.mutants_survived,
            "findings": [item.as_dict() for item in self.findings],
            "red_green_verified": self.red_green_verified,
            "reasons": list(self.reasons),
            "receipt_hash": self.receipt_hash,
        }


def _scan_python_anti_toy(
    source: str,
    *,
    file_path: str,
    sut_symbols: frozenset[str] = frozenset(),
) -> list[AntiToyFinding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [
            AntiToyFinding(
                rule_id="SYNTAX_ERROR",
                file_path=file_path,
                symbol="<module>",
                line=exc.lineno or 1,
                detail=f"unparseable Python test source: {exc.msg}",
            )
        ]

    findings: list[AntiToyFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        body_no_doc = [
            stmt
            for stmt in node.body
            if not (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            )
        ]
        if not body_no_doc or all(
            isinstance(stmt, ast.Pass)
            or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
            for stmt in body_no_doc
        ):
            findings.append(
                AntiToyFinding(
                    rule_id="EMPTY_TEST",
                    file_path=file_path,
                    symbol=node.name,
                    line=node.lineno,
                    detail="test function body contains no executable verification logic",
                )
            )
            continue

        assert_count = 0
        mock_only_calls = 0
        mocked_sut = False
        for child in ast.walk(node):
            if isinstance(child, ast.Assert):
                assert_count += 1
                test_expr = child.test
                if isinstance(test_expr, ast.Constant) and bool(test_expr.value):
                    findings.append(
                        AntiToyFinding(
                            rule_id="TAUTOLOGY",
                            file_path=file_path,
                            symbol=node.name,
                            line=child.lineno,
                            detail="literal truthy assertion always passes",
                        )
                    )
                elif (
                    isinstance(test_expr, ast.UnaryOp)
                    and isinstance(test_expr.op, ast.Not)
                    and isinstance(test_expr.operand, ast.Constant)
                    and not bool(test_expr.operand.value)
                ):
                    findings.append(
                        AntiToyFinding(
                            rule_id="TAUTOLOGY",
                            file_path=file_path,
                            symbol=node.name,
                            line=child.lineno,
                            detail="negated false constant always passes",
                        )
                    )
                elif isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and len(test_expr.comparators) == 1:
                    if isinstance(test_expr.ops[0], (ast.Eq, ast.Is)) and ast.dump(test_expr.left) == ast.dump(
                        test_expr.comparators[0]
                    ):
                        findings.append(
                            AntiToyFinding(
                                rule_id="TAUTOLOGY",
                                file_path=file_path,
                                symbol=node.name,
                                line=child.lineno,
                                detail="identical left/right comparison is a tautology",
                            )
                        )
                elif (
                    isinstance(test_expr, ast.Compare)
                    and len(test_expr.ops) == 1
                    and isinstance(test_expr.ops[0], ast.IsNot)
                    and isinstance(test_expr.comparators[0], ast.Constant)
                    and test_expr.comparators[0].value is None
                    and len(body_no_doc) == 1
                ):
                    findings.append(
                        AntiToyFinding(
                            rule_id="WEAK_ASSERTION",
                            file_path=file_path,
                            symbol=node.name,
                            line=child.lineno,
                            detail="sole `is not None` check misses semantic invariants",
                        )
                    )
            elif isinstance(child, ast.Call):
                func_name = _call_name(child.func)
                if func_name.endswith(("raises", "warns", "assertEqual", "assertTrue", "assertFalse", "assertRaises")):
                    assert_count += 1
                    if func_name.endswith("assertTrue") and child.args:
                        arg0 = child.args[0]
                        if isinstance(arg0, ast.Constant) and arg0.value is True:
                            findings.append(
                                AntiToyFinding(
                                    rule_id="TAUTOLOGY",
                                    file_path=file_path,
                                    symbol=node.name,
                                    line=child.lineno,
                                    detail="assertTrue(True) tautology",
                                )
                            )
                elif func_name.endswith(("assert_called", "assert_called_once", "assert_called_with")):
                    mock_only_calls += 1
                elif func_name in {"patch", "mock.patch", "unittest.mock.patch", "monkeypatch.setattr"}:
                    literal_args = [
                        arg.value for arg in child.args if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                    ]
                    if any(sym in arg_val for arg_val in literal_args for sym in sut_symbols):
                        mocked_sut = True
            elif isinstance(child, ast.ExceptHandler) and all(isinstance(s, ast.Pass) for s in child.body):
                findings.append(
                    AntiToyFinding(
                        rule_id="SWALLOWED_EXCEPTION",
                        file_path=file_path,
                        symbol=node.name,
                        line=child.lineno,
                        detail="except handler silently swallows exceptions via `pass`",
                    )
                )

        if mocked_sut:
            findings.append(
                AntiToyFinding(
                    rule_id="SUT_SELF_MOCK",
                    file_path=file_path,
                    symbol=node.name,
                    line=node.lineno,
                    detail="test mocks the declared Subject Under Test symbol itself",
                )
            )
        if assert_count == 0 and mock_only_calls == 0:
            findings.append(
                AntiToyFinding(
                    rule_id="ZERO_ASSERTIONS",
                    file_path=file_path,
                    symbol=node.name,
                    line=node.lineno,
                    detail="test contains zero assertions or expected-exception contracts",
                )
            )
        elif assert_count == 0 and mock_only_calls > 0:
            findings.append(
                AntiToyFinding(
                    rule_id="WEAK_ASSERTION",
                    file_path=file_path,
                    symbol=node.name,
                    line=node.lineno,
                    detail="test verifies only mock call counts without real behavioral oracle",
                )
            )
    return findings


def _call_name(expr: ast.expr) -> str:
    parts: list[str] = []
    cur = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


_MULTI_LANG_TAUTOLOGY_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("TAUTOLOGY", re.compile(r"\bassert!\s*\(\s*true\s*\)"), "Rust `assert!(true)` tautology"),
    (
        "TAUTOLOGY",
        re.compile(r"\bassert_eq!\s*\(\s*([A-Za-z0-9_]+)\s*,\s*\1\s*\)"),
        "Rust self-comparison `assert_eq!(x, x)`",
    ),
    (
        "TAUTOLOGY",
        re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.to(?:Be|Equal)\s*\(\s*true\s*\)"),
        "JS/TS `expect(true).toBe(true)` tautology",
    ),
    (
        "TAUTOLOGY",
        re.compile(r"\bexpect\s*\(\s*([A-Za-z0-9_]+)\s*\)\s*\.to(?:Be|Equal)\s*\(\s*\1\s*\)"),
        "JS/TS self-equality tautology",
    ),
    ("TAUTOLOGY", re.compile(r"\bAssert\.(?:IsTrue|True)\s*\(\s*true\s*\)"), ".NET/JVM `Assert.True(true)` tautology"),
)
_RUST_TEST_FN_RE = re.compile(r"#\[(?:tokio::)?test\]\s*(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*\{")


def _scan_generic_anti_toy(source: str, *, file_path: str) -> list[AntiToyFinding]:
    findings: list[AntiToyFinding] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        for rule_id, pattern, detail in _MULTI_LANG_TAUTOLOGY_PATTERNS:
            if pattern.search(line):
                findings.append(
                    AntiToyFinding(
                        rule_id=rule_id,
                        file_path=file_path,
                        symbol=file_path,
                        line=line_no,
                        detail=detail,
                    )
                )
    if file_path.endswith(".rs"):
        for match in _RUST_TEST_FN_RE.finditer(source):
            fn_name = match.group(1)
            body = _extract_brace_block(source, match.end() - 1)
            line_no = source[: match.start()].count("\n") + 1
            if "assert" not in body and "should_panic" not in body and "expect(" not in body and "unwrap(" not in body:
                findings.append(
                    AntiToyFinding(
                        rule_id="ZERO_ASSERTIONS",
                        file_path=file_path,
                        symbol=fn_name,
                        line=line_no,
                        detail="Rust #[test] contains zero assert/panic/expect checks",
                    )
                )
    return findings


def _extract_brace_block(source: str, open_idx: int) -> str:
    depth = 0
    for idx in range(open_idx, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[open_idx : idx + 1]
    return source[open_idx:]


def scan_anti_toy_violations(
    sources: dict[str, str],
    *,
    sut_symbols: Sequence[str] = (),
) -> tuple[AntiToyFinding, ...]:
    """Scan multi-language test sources for tautologies, empty tests, weak oracles, and SUT self-mocking."""
    sut_set = frozenset(sym for sym in sut_symbols if sym.strip())
    all_findings: list[AntiToyFinding] = []
    for path, content in sorted(sources.items()):
        if path.endswith(".py"):
            all_findings.extend(_scan_python_anti_toy(content, file_path=path, sut_symbols=sut_set))
        else:
            all_findings.extend(_scan_generic_anti_toy(content, file_path=path))
    return tuple(all_findings)


def run_python_ast_mutation_probe(
    target_source: str,
    *,
    function_name: str,
    oracle_predicate: Callable[[dict[str, object]], bool],
    security_critical: bool = False,
) -> tuple[MutantOutcome, ...]:
    """Generate and run live AST mutants on a Python function against a real behavioral oracle."""
    tree = ast.parse(target_source)
    target_fn = next(
        (node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == function_name),
        None,
    )
    if target_fn is None:
        return ()

    baseline_ns: dict[str, object] = {}
    exec(compile(tree, "<mutation-baseline>", "exec"), baseline_ns)
    if not oracle_predicate(baseline_ns):
        return (
            MutantOutcome(
                mutant_id="baseline-invalid",
                location=function_name,
                operator="baseline_check",
                status="SURVIVED",
                security_critical=security_critical,
            ),
        )

    outcomes: list[MutantOutcome] = []
    mutant_idx = 0

    for node_idx, node in enumerate(ast.walk(target_fn)):
        replacements: list[tuple[str, ast.AST, Callable[[ast.AST], ast.AST]]] = []
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            swaps: dict[type[ast.cmpop], ast.cmpop] = {
                ast.Eq: ast.NotEq(),
                ast.NotEq: ast.Eq(),
                ast.Lt: ast.GtE(),
                ast.LtE: ast.Gt(),
                ast.Gt: ast.LtE(),
                ast.GtE: ast.Lt(),
            }
            if type(op) in swaps:
                new_op = swaps[type(op)]
                replacements.append(
                    (
                        f"cmp_{type(op).__name__}",
                        node,
                        lambda m, idx=node_idx, rep=new_op: _mutate_nth_compare(m, idx, rep),
                    )
                )
        elif isinstance(node, ast.Constant) and type(node.value) is bool:
            flipped = not node.value
            replacements.append(
                (
                    f"bool_{node.value}_to_{flipped}",
                    node,
                    lambda m, idx=node_idx, val=flipped: _mutate_nth_bool(m, idx, val),
                )
            )
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            new_bool_op: ast.boolop = ast.Or() if isinstance(node.op, ast.And) else ast.And()
            replacements.append(
                (
                    f"boolop_{type(node.op).__name__}",
                    node,
                    lambda m, idx=node_idx, rep=new_bool_op: _mutate_nth_boolop(m, idx, rep),
                )
            )
        elif isinstance(node, ast.Return) and node.value is not None:
            replacements.append(
                (
                    "return_none",
                    node,
                    lambda m, idx=node_idx: _mutate_nth_return_none(m, idx),
                )
            )

        for op_name, _orig, mutator in replacements:
            mutant_idx += 1
            mutated_tree = ast.parse(target_source)
            mutated_fn = next(
                (n for n in mutated_tree.body if isinstance(n, ast.FunctionDef) and n.name == function_name),
                None,
            )
            if mutated_fn is None:
                continue
            mutator(mutated_fn)
            ast.fix_missing_locations(mutated_tree)
            ns: dict[str, object] = {}
            killed = False
            try:
                exec(compile(mutated_tree, f"<mutant-{mutant_idx}>", "exec"), ns)
                killed = not oracle_predicate(ns)
            except Exception:
                killed = True
            outcomes.append(
                MutantOutcome(
                    mutant_id=f"{function_name}-m{mutant_idx}",
                    location=f"{function_name}:{getattr(_orig, 'lineno', 0)}",
                    operator=op_name,
                    status="KILLED" if killed else "SURVIVED",
                    security_critical=security_critical,
                )
            )
    return tuple(outcomes)


def _mutate_nth_node(
    fn_node: ast.AST,
    target_walk_idx: int,
    apply: Callable[[ast.AST], None],
) -> ast.AST:
    for idx, node in enumerate(ast.walk(fn_node)):
        if idx == target_walk_idx:
            apply(node)
            break
    return fn_node


def _mutate_nth_compare(fn_node: ast.AST, target_walk_idx: int, new_op: ast.cmpop) -> ast.AST:
    def _apply(node: ast.AST) -> None:
        if isinstance(node, ast.Compare):
            node.ops = [new_op]

    return _mutate_nth_node(fn_node, target_walk_idx, _apply)


def _mutate_nth_bool(fn_node: ast.AST, target_walk_idx: int, new_val: bool) -> ast.AST:
    def _apply(node: ast.AST) -> None:
        if isinstance(node, ast.Constant):
            node.value = new_val

    return _mutate_nth_node(fn_node, target_walk_idx, _apply)


def _mutate_nth_boolop(fn_node: ast.AST, target_walk_idx: int, new_op: ast.boolop) -> ast.AST:
    def _apply(node: ast.AST) -> None:
        if isinstance(node, ast.BoolOp):
            node.op = new_op

    return _mutate_nth_node(fn_node, target_walk_idx, _apply)


def _mutate_nth_return_none(fn_node: ast.AST, target_walk_idx: int) -> ast.AST:
    def _apply(node: ast.AST) -> None:
        if isinstance(node, ast.Return):
            node.value = ast.Constant(value=None)

    return _mutate_nth_node(fn_node, target_walk_idx, _apply)


def mutant_outcomes_from_dynamic_report(
    report: MutationSensitivityReport,
    *,
    security_critical: bool = False,
) -> tuple[MutantOutcome, ...]:
    """Translate a Conv 4 dynamic_oracle MutationSensitivityReport into Gate 1 MutantOutcome entries."""
    status_map = {
        "KILLED": "KILLED",
        "SURVIVED": "SURVIVED",
        "TIMEOUT": "TIMEOUT",
        "INVALID_MUTANT": "UNTESTED",
    }
    return tuple(
        MutantOutcome(
            mutant_id=item.mutant_id,
            location=f"{item.file}:{item.line}",
            operator=item.operator,
            status=status_map.get(item.classification, "UNTESTED"),
            security_critical=security_critical,
        )
        for item in report.outcomes
    )


def red_green_from_dynamic_report(report: RedGreenReport) -> RedGreenEvidence:
    """Translate a Conv 4 dynamic_oracle RedGreenReport into Gate 1 RedGreenEvidence."""
    pre_failed = report.base_behavioral_failure
    post_passed = report.candidate_status == "PASS" and report.passed
    return RedGreenEvidence(
        reproducer_id=report.base_ref or "dynamic-red-green",
        pre_fix_status="FAIL" if pre_failed else "PASS",
        pre_fix_exit_code=1 if pre_failed else 0,
        post_fix_status="PASS" if post_passed else "FAIL",
        post_fix_exit_code=0 if post_passed else 1,
        discovered=1 if post_passed else 0,
        passed=1 if post_passed else 0,
        failed=0 if post_passed else 1,
    )


def evaluate_mutation_gate(
    *,
    test_sources: dict[str, str],
    mutants: Sequence[MutantOutcome | DynamicMutantOutcome] | MutationSensitivityReport,
    red_green: RedGreenEvidence | RedGreenReport | None = None,
    sut_symbols: Sequence[str] = (),
    min_kill_rate: float = _MIN_GENERAL_KILL_RATE,
    require_red_green: bool = True,
    security_critical_dynamic: bool = False,
) -> MutationGateReceipt:
    """Enforce Gate 1 anti-toy, mutation kill-rate, and Red-Green differential contracts.

    Accepts either Gate 1 MutantOutcome/RedGreenEvidence inputs or Conv 4 dynamic_oracle
    MutationSensitivityReport/RedGreenReport results directly.
    """
    findings = scan_anti_toy_violations(test_sources, sut_symbols=sut_symbols)
    reasons: list[str] = []
    if findings:
        reasons.append(f"ANTI_TOY_VIOLATIONS:{len(findings)}")

    from .dynamic_oracle import (
        MutantOutcome as DynamicMutantOutcome,
        MutationSensitivityReport,
        RedGreenReport,
    )

    normalized_mutants: list[MutantOutcome] = []
    if isinstance(mutants, MutationSensitivityReport):
        normalized_mutants.extend(
            mutant_outcomes_from_dynamic_report(mutants, security_critical=security_critical_dynamic)
        )
    else:
        for m in mutants:
            if isinstance(m, DynamicMutantOutcome):
                status = "UNTESTED" if m.classification == "INVALID_MUTANT" else m.classification
                normalized_mutants.append(
                    MutantOutcome(
                        mutant_id=m.mutant_id,
                        location=f"{m.file}:{m.line}",
                        operator=m.operator,
                        status=status,
                        security_critical=security_critical_dynamic,
                    )
                )
            else:
                normalized_mutants.append(m)

    for m in normalized_mutants:
        m.validate()

    total = len(normalized_mutants)
    killed = sum(1 for m in normalized_mutants if m.status in {"KILLED", "TIMEOUT"})
    survived = sum(1 for m in normalized_mutants if m.status == "SURVIVED")
    kill_rate = killed / total if total > 0 else 0.0

    sec_mutants = [m for m in normalized_mutants if m.security_critical]
    sec_killed = sum(1 for m in sec_mutants if m.status in {"KILLED", "TIMEOUT"})
    sec_kill_rate = sec_killed / len(sec_mutants) if sec_mutants else 1.0

    if total == 0:
        reasons.append("ZERO_MUTANTS_GENERATED")
    elif kill_rate < min_kill_rate:
        reasons.append(f"MUTATION_KILL_RATE_BELOW_FLOOR:{kill_rate:.3f}<{min_kill_rate:.3f}")
    if sec_mutants and sec_kill_rate < _MIN_SECURITY_KILL_RATE:
        reasons.append(f"SECURITY_PREDICATE_MUTANT_SURVIVED:{sec_kill_rate:.3f}")

    rg_evidence: RedGreenEvidence | None = (
        red_green_from_dynamic_report(red_green) if isinstance(red_green, RedGreenReport) else red_green
    )
    rg_ok = True
    if require_red_green:
        if rg_evidence is None:
            rg_ok = False
            reasons.append("RED_GREEN_EVIDENCE_MISSING")
        else:
            rg_ok, rg_reasons = rg_evidence.verified()
            if not rg_ok:
                reasons.extend(rg_reasons)

    verdict = "PASS" if not reasons else "FAIL"
    body = {
        "verdict": verdict,
        "kill_rate": round(kill_rate, 6),
        "security_kill_rate": round(sec_kill_rate, 6),
        "mutants_total": total,
        "mutants_killed": killed,
        "mutants_survived": survived,
        "findings": [f.as_dict() for f in findings],
        "red_green_verified": rg_ok,
        "reasons": reasons,
    }
    return MutationGateReceipt(
        verdict=verdict,
        kill_rate=kill_rate,
        security_kill_rate=sec_kill_rate,
        mutants_total=total,
        mutants_killed=killed,
        mutants_survived=survived,
        findings=findings,
        red_green_verified=rg_ok,
        reasons=tuple(reasons),
        receipt_hash=canonical_hash(body),
    )


__all__ = [
    "AntiToyFinding",
    "MutantOutcome",
    "MutationGateReceipt",
    "RedGreenEvidence",
    "evaluate_mutation_gate",
    "mutant_outcomes_from_dynamic_report",
    "red_green_from_dynamic_report",
    "run_python_ast_mutation_probe",
    "scan_anti_toy_violations",
]
