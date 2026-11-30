"""Gate 2: High-risk graph-trait property (>=200 cases), fuzz/sanitizer, and SMT/formal oracles."""

from __future__ import annotations

import itertools
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .contracts import ProjectProfile, canonical_hash

MIN_PROPERTY_CASES = 200
HIGH_RISK_TRAITS = frozenset(
    {
        "ffi_boundary",
        "parser_or_deserializer",
        "auth_or_crypto",
        "filesystem_or_path_promotion",
        "concurrency_or_ipc",
        "sandbox_or_process_isolation",
        "budget_or_resource_limits",
    }
)


@dataclass(frozen=True)
class PropertyOracleReceipt:
    property_name: str
    seed: int
    cases_executed: int
    passed: bool
    counterexample: str | None = None
    receipt_hash: str = ""

    def __post_init__(self) -> None:
        if not self.receipt_hash:
            object.__setattr__(
                self,
                "receipt_hash",
                canonical_hash(
                    {
                        "property_name": self.property_name,
                        "seed": self.seed,
                        "cases_executed": self.cases_executed,
                        "passed": self.passed,
                        "counterexample": self.counterexample,
                    }
                ),
            )


@dataclass(frozen=True)
class FuzzSanitizerReceipt:
    engine: str
    target: str
    executions: int
    crashes: int
    sanitizer_errors: int
    corpus_digest: str
    duration_seconds: float

    def validate(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.engine not in {
            "cargo-fuzz",
            "libfuzzer",
            "atheris",
            "jazzer",
            "go-fuzz",
            "asan-ubsan",
            "property-fuzz",
        }:
            reasons.append("UNKNOWN_FUZZ_ENGINE")
        if self.executions <= 0:
            reasons.append("ZERO_FUZZ_EXECUTIONS")
        if self.crashes > 0 or self.sanitizer_errors > 0:
            reasons.append("FUZZ_OR_SANITIZER_FAILURE")
        if not self.corpus_digest.strip():
            reasons.append("MISSING_CORPUS_DIGEST")
        return not reasons, tuple(reasons)


@dataclass(frozen=True)
class FormalSmtReceipt:
    solver: str
    property_id: str
    formula_hash: str
    status: str  # "UNSAT" | "VERIFIED" | "SAT_COUNTEREXAMPLE" | "UNKNOWN"
    counterexamples: int = 0

    def validate(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.solver not in {"z3", "cvc5", "kani", "miri", "tla+", "exhaustive-state-model"}:
            reasons.append("UNKNOWN_FORMAL_SOLVER")
        if not self.formula_hash.strip():
            reasons.append("MISSING_FORMULA_HASH")
        if self.status not in {"UNSAT", "VERIFIED"} or self.counterexamples > 0:
            reasons.append(f"FORMAL_CHECK_FAILED:{self.status}")
        return not reasons, tuple(reasons)


@dataclass(frozen=True)
class FuzzSmtGateReceipt:
    verdict: str
    triggered_traits: tuple[str, ...]
    property_receipts: tuple[PropertyOracleReceipt, ...]
    fuzz_receipts: tuple[FuzzSanitizerReceipt, ...]
    formal_receipts: tuple[FormalSmtReceipt, ...]
    reasons: tuple[str, ...]
    receipt_hash: str

    def as_dict(self) -> dict[str, object]:
        return {
            "gate": "GATE_2_PROPERTY_FUZZ_SMT",
            "verdict": self.verdict,
            "triggered_traits": list(self.triggered_traits),
            "property_count": len(self.property_receipts),
            "fuzz_count": len(self.fuzz_receipts),
            "formal_count": len(self.formal_receipts),
            "reasons": list(self.reasons),
            "receipt_hash": self.receipt_hash,
        }


def classify_high_risk_traits(
    *,
    profile: ProjectProfile | None = None,
    changed_paths: Sequence[str] = (),
    source_snippets: dict[str, str] | None = None,
) -> tuple[str, ...]:
    """Identify high-risk traits from project discovery, changed files, and source markers."""
    traits: set[str] = set()
    if profile is not None and profile.ffi_boundaries:
        traits.add("ffi_boundary")
    joined_paths = " ".join(changed_paths).lower()
    if any(k in joined_paths for k in ("ffi", "bridge", "mmap", "jni")):
        traits.add("ffi_boundary")
    if any(k in joined_paths for k in ("parse", "decode", "xml", "json", "sarif", "adapter")):
        traits.add("parser_or_deserializer")
    if any(k in joined_paths for k in ("auth", "audit", "crypt", "sign", "ed25519", "token", "secret")):
        traits.add("auth_or_crypto")
    if any(k in joined_paths for k in ("promotion", "artifact", "symlink", "path", "ledger")):
        traits.add("filesystem_or_path_promotion")
    if any(k in joined_paths for k in ("sandbox", "execution", "boundary", "process")):
        traits.add("sandbox_or_process_isolation")
    if any(k in joined_paths for k in ("budget", "cost", "lane", "quota")):
        traits.add("budget_or_resource_limits")
    if source_snippets:
        combined = "\n".join(source_snippets.values())
        if any(m in combined for m in ('extern "C"', "#[pyfunction]", 'import "C"', "ctypes")):
            traits.add("ffi_boundary")
        if any(m in combined for m in ("O_NOFOLLOW", "FILE_ATTRIBUTE_REPARSE_POINT", "unlink", "rename")):
            traits.add("filesystem_or_path_promotion")
        if any(m in combined for m in ("ed25519", "blake3", "hmac.compare_digest", "VerifyKey")):
            traits.add("auth_or_crypto")
        if any(m in combined for m in ("ElementTree", "json.loads", "fromstring")):
            traits.add("parser_or_deserializer")
    return tuple(sorted(traits & HIGH_RISK_TRAITS))


def _adversarial_string(rng: random.Random) -> str:
    atoms = [
        "",
        "a",
        "../",
        "..\\",
        "\x00",
        "CON",
        "NUL.txt",
        "%2e%2e",
        "<!DOCTYPE x>",
        "<!ENTITY y>",
        "$(whoami)",
        "&& rm -rf /",
        "a/b/c",
        "unicode-🔒",
        " ",
        "\r\n",
    ]
    if rng.random() < 0.4:
        return "".join(rng.choice(atoms) for _ in range(rng.randint(1, 4)))
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789/\\_.-%:\x00 "
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 32)))


def run_property_oracle(
    property_name: str,
    predicate: Callable[[object], bool],
    *,
    input_generator: Callable[[random.Random], object] | None = None,
    cases: int = MIN_PROPERTY_CASES,
    seed: int = 20261125,
) -> PropertyOracleReceipt:
    """Execute deterministic seeded property checks with adversarial edge-case inputs."""
    if cases < MIN_PROPERTY_CASES:
        return PropertyOracleReceipt(
            property_name=property_name,
            seed=seed,
            cases_executed=cases,
            passed=False,
            counterexample=f"insufficient property cases ({cases} < {MIN_PROPERTY_CASES})",
        )
    rng = random.Random(seed)
    gen = input_generator or _adversarial_string
    for idx in range(cases):
        candidate = gen(rng)
        try:
            ok = bool(predicate(candidate))
        except Exception as exc:
            return PropertyOracleReceipt(
                property_name=property_name,
                seed=seed,
                cases_executed=idx + 1,
                passed=False,
                counterexample=f"exception {type(exc).__name__}: {exc} on {candidate!r}",
            )
        if not ok:
            return PropertyOracleReceipt(
                property_name=property_name,
                seed=seed,
                cases_executed=idx + 1,
                passed=False,
                counterexample=f"predicate falsified on {candidate!r}",
            )
    return PropertyOracleReceipt(
        property_name=property_name,
        seed=seed,
        cases_executed=cases,
        passed=True,
        counterexample=None,
    )


def verify_state_machine_invariants(
    property_id: str,
    *,
    state_space: dict[str, Sequence[object]],
    invariant: Callable[[dict[str, object]], bool],
) -> FormalSmtReceipt:
    """Exhaustively model-check bounded discrete security policy states (UNSAT-style counterexample search)."""
    keys = sorted(state_space)
    domains = [list(state_space[k]) for k in keys]
    formula_hash = canonical_hash({"property_id": property_id, "keys": keys, "sizes": [len(d) for d in domains]})
    counterexamples = 0
    for combo in itertools.product(*domains):
        assignment = dict(zip(keys, combo, strict=True))
        if not bool(invariant(assignment)):
            counterexamples += 1
            break
    status = "VERIFIED" if counterexamples == 0 else "SAT_COUNTEREXAMPLE"
    return FormalSmtReceipt(
        solver="exhaustive-state-model",
        property_id=property_id,
        formula_hash=formula_hash,
        status=status,
        counterexamples=counterexamples,
    )


def evaluate_fuzz_smt_gate(
    *,
    triggered_traits: Sequence[str],
    property_receipts: Sequence[PropertyOracleReceipt] = (),
    fuzz_receipts: Sequence[FuzzSanitizerReceipt] = (),
    formal_receipts: Sequence[FormalSmtReceipt] = (),
) -> FuzzSmtGateReceipt:
    """Enforce Gate 2: high-risk traits MUST have passing property (>=200 cases) and fuzz/formal receipts."""
    reasons: list[str] = []
    traits = tuple(sorted(set(triggered_traits) & HIGH_RISK_TRAITS))

    for prop in property_receipts:
        if prop.cases_executed < MIN_PROPERTY_CASES:
            reasons.append(f"PROPERTY_BELOW_200_CASES:{prop.property_name}:{prop.cases_executed}")
        if not prop.passed:
            reasons.append(f"PROPERTY_FALSIFIED:{prop.property_name}")

    for fuzz in fuzz_receipts:
        ok, f_reasons = fuzz.validate()
        if not ok:
            reasons.extend(f_reasons)

    for smt in formal_receipts:
        ok, s_reasons = smt.validate()
        if not ok:
            reasons.extend(s_reasons)

    if traits:
        if not property_receipts:
            reasons.append("HIGH_RISK_TRAIT_MISSING_PROPERTY_ORACLE")
        if not fuzz_receipts and not formal_receipts:
            reasons.append("HIGH_RISK_TRAIT_MISSING_FUZZ_OR_FORMAL_ORACLE")

    verdict = "PASS" if not reasons else "FAIL"
    body = {
        "verdict": verdict,
        "triggered_traits": list(traits),
        "property_hashes": [p.receipt_hash for p in property_receipts],
        "fuzz_digests": [f.corpus_digest for f in fuzz_receipts],
        "formal_hashes": [s.formula_hash for s in formal_receipts],
        "reasons": reasons,
    }
    return FuzzSmtGateReceipt(
        verdict=verdict,
        triggered_traits=traits,
        property_receipts=tuple(property_receipts),
        fuzz_receipts=tuple(fuzz_receipts),
        formal_receipts=tuple(formal_receipts),
        reasons=tuple(reasons),
        receipt_hash=canonical_hash(body),
    )


__all__ = [
    "HIGH_RISK_TRAITS",
    "MIN_PROPERTY_CASES",
    "FormalSmtReceipt",
    "FuzzSanitizerReceipt",
    "FuzzSmtGateReceipt",
    "PropertyOracleReceipt",
    "classify_high_risk_traits",
    "evaluate_fuzz_smt_gate",
    "run_property_oracle",
    "verify_state_machine_invariants",
]
