# ADR-025: AESE mechanical test, benchmark, and security-boundary enforcement

## Status

Accepted (recorded 2026-12-01). Linked to `ADR-020` (OS process isolation),
`ADR-023` (execution lanes vs local verification command boundary), and
`ADR-024` (Lab deterministic state authority vs Python SDK cell facade).

## Context

Prior to this decision, AESE existed as a shadow-only, process-local control-plane
prototype fragmented across six disconnected subsystems:

1. `aegis_cognition/verification/` (shadow-only session state, static-only patch
   heuristics, post-spawn Windows Job attachment, denylist-only env scrubbing).
2. `aegis_cognition/application.py` (pre-edit verification command launch and
   post-execution `source_revision` overwrite masking TOCTOU drift).
3. `aegis_cognition/team_protocol.py` and `aegis_cognition/mcp_server.py`
   (blinded audit consensus ignoring verified receipt digests and allowing
   single-auditor inline self-votes).
4. `aegis_cognition/benchmark.py`, `aegis-plugins/aegis-bench`, and
   `scripts/benchmark_gate.py` (open-loop timeout-teleport queueing erasure,
   direction-blind practical significance, unhashed Holm-Bonferroni fields,
   missing in-loop output validation and SUT-bound fresh-input canaries).
5. `aegis_cognition/aese.py` (mean-only conservative Bonferroni stopping rule
   `alpha / max_observations`).
6. `scripts/aese_affected_closure.py` and `scripts/anti_toy_benchmark_lint.py`
   (static regex-only Rust benchmark linting and high `UNKNOWN` surface counts).

Prompt-only or system-prompt-only instructions cannot reliably prevent coding
agents from submitting toy tests, self-mocked assertions, silent skips/xfails,
swallowed assertion failures, dead-code or memoized benchmarks, or happy-path-only
security checks.

## Problem

How should AEGIS mechanically enforce fail-closed verification, statistically
calibrated benchmarking, tamper-evident artifact promotion, honest OS isolation
reporting, and security-boundary negative controls while preserving:

- backward compatibility for existing v1 `ExecutionReceipt` wire keys, V3
  benchmark protocol contracts, S3 affected-closure contracts, and all 36 public
  Lab exports (`ADR-024`);
- single execution authority via `Lab ExecutionCellRegistry` /
  `ProcessExecutionCell` and canonical `L0_core_rust` (`resource_platform.rs`,
  `execution.rs`, `security/`) boundaries (`ADR-020`, `ADR-023`);
- strict epistemological honesty (distinguishing mechanically enforced
  invariants from undecidable semantic completeness and platform-unverified
  kernel paths).

## Constraints

- **Zero new external runtime dependencies** for the verification ledger and
  cryptographic sealing (stdlib `sqlite3`, `ctypes`, `hashlib` in Python;
  existing `blake3`, `syn 2.0`, `windows-sys`, `libc` in Rust).
- **Strict typing and linting**: `pyright` strict mode (0 errors on
  `aegis_cognition`), `ruff check` (0 errors), `scripts/architecture_fitness.py`
  (27/27 ok), and `scripts/generate_capability_ownership.py --check`.
- **No global ACL mutation**: Windows AppContainer/LPAC scratch ACL grants must
  remain strictly confined inside AEGIS's owned `.local/` scratch root.
- **Honest platform boundaries**: never claim `OS_SANDBOX_ENFORCED` unless live
  kernel negative-control probes (loopback/outbound sockets, outside-scratch
  write, outside-scratch read) are actually denied by the kernel.

## Options considered

1. **Prompt-only / static-lint-only enforcement**:
   Rejected. Static regex/AST checks alone are trivially bypassed by runtime
   mocking, tautological execution paths, memoized single-input benchmarks, and
   dropped/skipped test counts.
2. **Duplicate sandbox / scheduler module (`security/process_isolation.rs`)**:
   Rejected. Violates `ADR-023` by introducing a second process-containment
   authority competing with `core/rust/src/resource_platform.rs` and
   `core/rust/src/execution.rs`.
3. **Mutating global Python/system directory ACLs for Windows AppContainer**:
   Rejected. Mutating ACLs outside AEGIS's owned `.local/` root introduces host
   security regressions and fails in non-admin environments.
4. **Unified mechanical control plane + durable SQLite WAL store + dynamic
   anti-toy oracle + canonical OS isolation tiers + parent-owned artifact sealer
   (Chosen)**:
   Converges all six silos into one fail-closed loop while keeping canonical
   ownership in `core/rust/src/{resource_platform,execution}.rs`,
   `core/rust/src/security/{scan_read,artifact_sealer,bench_lint}.rs`, and
   `aegis_cognition/verification/`.

## Decision

1. **Control-plane & mode authority**:
   - Keep `SHADOW` as the backward-compatible default for legacy `LabApplication`
     auto-entry while enabling explicit `ENFORCED` mode by default in the 5 MCP
     Enforcement Gateway tools (`aese_plan_obligations`, `aese_verify_change`,
     `aese_benchmark_gate`, `aese_closure_status`,
     `aese_security_boundary_check`), CLI gates (`aegis verify gate`,
     `aegis bench gate`), and `LabApplication(..., aese_mode="ENFORCED")`.
   - Keep `TEST_SKIPPING_AUTHORITY=DISABLED` across all modes.
2. **Durable ledger & companion contracts**:
   - Persist sessions, receipts, bindings, and dynamic proofs in a stdlib
     SQLite WAL store (`.local/state/aese_verification.db`) with
     `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, cross-process
     advisory locking (`msvcrt`/`fcntl`), and a monotonic hash chain.
   - Preserve exact v1 `ExecutionReceipt` wire keys and bind requirements,
     obligations, and dynamic proofs via versioned companion contracts
     (`ObligationReceiptBinding`, `DynamicProofRecord`).
3. **Dynamic anti-toy verification oracle**:
   - Execute Python tests under `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` with explicit
     allowlisted plugins (`-p pytest_asyncio` + parent-injected `sys.monitoring`
     bootstrap plugin with per-run nonce and inherited write-only pipe FD),
     `-o xfail_strict=true`, Zero-Silent-Skip (`skip`+`xfail`+`ignored`+`filtered`),
     anti-self-mock detection (`MOCK_OVERRIDES_SUT`), and teardown sentinel
     verification (`COVERAGE_MONITOR_TAMPERED`).
   - Run bounded delta-scoped AST mutation (Python `ast` + Rust `syn 2.0`) and
     Red-Green sensitivity checks inside `DisposableWorktree`, paired with a
     Semantic Boundary Partition Matrix, JUnit/Cargo multiset parity, and a
     Hard Coverage-Closure Ledger (`PENDING`/`COVERED`/`UNCOVERED`/`BLOCKED`/
     `UNSCORED`) emitting deterministic `Not tested — do not read as passing`
     blocks whenever any item is unclosed.
4. **Unified statistics & anti-toy benchmarking**:
   - Fix open-loop timeout-teleport queueing erasure in both Python
     (`benchmark.py`) and Rust (`aegis-bench/src/open_loop.rs`).
   - Require in-loop per-iteration output digest folding, external/callable
     output validation, and fresh-input/$N \to 2N$ SUT-bound canaries under
     `ci_enforced=True` / `scripts/benchmark_gate.py` (verifying both Python
     BLAKE2b and Rust `PairedComparisonV3` SHA-256 artifact hashes), paired
     matched rank-biserial $r_b$, post-Holm directional verdicts, and `syn 2.0`
     Rust + dataflow Python anti-toy benchmark linting.
   - Upgrade `aegis_cognition/aese.py` with Lan-DeMets O'Brien-Fleming
     alpha-spending (with Student-$t$ and finite-sample skewness safeguard) and
     Waudby-Smith & Ramdas (2024) Asymptotic Confidence Sequences.
5. **Parent-owned artifact sealing, canonical OS isolation & security harness**:
   - Add strict `nlink == 1` hardlink rejection to `scan_read.rs` and
     clean-room exclusive promotion (`artifact_sealer.rs` + PyO3 FFI + Python
     ctypes/POSIX fallback) using `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT,
     share=0)` + `MoveFileExW(..., 0)` on Windows and `dir_fd(O_CLOEXEC)` +
     `O_NOFOLLOW` + `renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)`
     on POSIX.
   - Upgrade canonical `resource_platform.rs`, `execution.rs`, `lab.py`, and
     `verification/os_isolation.py` with atomic pre-spawn Windows Job Object +
     handle list (`PROCESS_TREE_CONFINED`), Windows AppContainer zero-network +
     scoped `.local/` scratch ACL (`OS_SANDBOX_ENFORCED` only after live
     negative-control probes pass; fail-closed `OS_SANDBOX_RUNTIME_ACL_MISSING`
     when required and target runtime lacks ACLs), Linux Landlock + seccomp-bpf +
     `clone3(CLONE_INTO_CGROUP)` adapter, and explicit macOS fail-closed
     `SANDBOX_CAPABILITY_MISSING`.
   - Enforce paired `POSITIVE_ALLOWED` + `CONCRETE_DENIED` obligations, an
     offline deterministic adversarial vector corpus (path/FS, URL/SSRF,
     subprocess/env/Cargo runner), and a Secret & Telemetry Canary Leak Guard
     in `verification/security_harness.py`.

## Rationale

Mechanical fail-closed gates eliminate reward-hacking classes that prompt
instructions cannot prevent, while keeping every new component anchored to
existing canonical layer owners (`L0_core_rust` -> `L1_ffi_bridge` ->
`L2_python_sdk` -> `L3_surfaces`) and verifiable by deterministic tests.

## Trade-offs and epistemological boundaries

- **Undecidable completeness**: Per Rice's Theorem, the Oracle Problem (Barr et
  al., *IEEE TSE* 2015), and empirical mutation coupling limits (~27% of real
  faults uncoupled from syntactic mutants per Just et al., *FSE* 2014), no
  verification gate can mathematically prove 100% semantic absence of bugs.
  AEGIS pairs delta mutation with a Semantic Boundary Partition Matrix and
  explicit security negative controls rather than claiming exhaustive proof.
- **Observer boundary**: In-process Python `sys.monitoring` detects accidental
  and reward-hacking non-execution plus trivial teardown tampering via a
  pipe-bound nonce; full adversarial tamper resistance requires OS isolation
  and independent clean-worktree execution. Receipts explicitly label
  `observer_boundary` and `isolation_level`.
- **Cross-OS verification honesty**: Windows kernel paths are live-verified on
  Windows hosts; Linux (`Landlock`, `seccomp-bpf`, `clone3(CLONE_INTO_CGROUP)`,
  `renameat2(RENAME_NOREPLACE)`) and macOS (`renameatx_np(RENAME_EXCL)`,
  signed XPC App Sandbox worker) kernel syscalls remain explicitly marked
  `NOT VERIFIED` until executed on hosted Linux/macOS runners.

## Consequences

- Agents calling MCP or CLI gates cannot achieve `PASS` or `CLOSED` with toy
  tests, skipped tests, mocked SUTs, surviving-all delta mutants, unvalidated
  benchmarks, or missing security negative controls.
- Existing legacy callers, contracts, and all 36 public Lab exports remain
  backward-compatible with zero breaking wire changes.

## Migration, security, performance, operations, rollback

- **Migration**: Zero breaking schema changes. Legacy `LabApplication` callers
  default to `SHADOW`; `ENFORCED` is opt-in on `LabApplication` and default on
  the new MCP Enforcement Gateway tools and CLI `verify gate` / `bench gate`.
  SQLite WAL ledger tables are created lazily under `.local/state/` using
  additive schema versioning.
- **Security**: Eliminates post-spawn Job Object race windows, environment
  injection (`PYTHONPATH`, `LD_PRELOAD`, `CARGO_TARGET_*_RUNNER`,
  `.cargo/config.toml` runner hijack), hardlink/reparse artifact overwrites,
  audit digest forgery, and unredacted secret canary leaks. Global host ACLs
  outside `.local/` are never modified.
- **Performance**: Adversarial corpus and canary leak checks execute offline in
  milliseconds; Rust delta mutation reuses a shared `CARGO_TARGET_DIR` inside
  `DisposableWorktree`; statistical calibration improved `decision_resolution`
  while preserving `false_pass <= 0.05` and `coverage >= 0.90`.
- **Operations**: Verified continuously by `scripts/architecture_fitness.py`,
  `scripts/generate_capability_ownership.py --check`,
  `scripts/anti_toy_benchmark_lint.py`, `scripts/benchmark_gate.py`,
  `scripts/evidence_consistency_gate.py`, `pyright`, `ruff`, `pytest`, and
  `cargo test`. Disposable `.local/tmp/evaluator/` scratch directories are
  cleaned after green verification runs.
- **Rollback**: Reverting to `SHADOW` mode requires only passing
  `enforcement_mode="SHADOW"` to MCP/CLI/Lab callers; full rollback is a clean
  revert of the P0–P3 modules with no destructive migration of existing v1
  contracts or state databases.

## Evidence

- Control-plane, audit, and open-loop self-integrity tests:
  `tests/test_aese_self_integrity.py`.
- Durable WAL ledger, pipe-bound `sys.monitoring` SUT coverage, Python/Rust
  delta mutation, Red-Green check, JUnit parity, MCP & CLI enforcement tests:
  `tests/test_aese_dynamic_enforcement.py`, `tests/test_mcp_hub_and_harnesses.py`.
- Statistical calibration, V3 paired/validator/canary enforcement (including
  live subprocess `validator_command` and Rust `PairedComparisonV3` hash
  verification), AST-backed affected closure, and Hard Coverage-Closure Ledger:
  `tests/test_aese_phase2_statistics_and_closure.py`,
  `tests/test_benchmark_protocol_v3.py`, `scripts/aese_statistical_calibration.py`.
- Parent-owned artifact sealer, Windows pre-spawn Job Object + AppContainer
  negative-control probes, and security-boundary adversarial corpus + canary
  leak guard: `tests/test_aese_phase3_isolation_and_security.py`,
  `core/rust/src/security/{scan_read,artifact_sealer,bench_lint}.rs`,
  `core/rust/src/{resource_platform,execution}.rs`, and
  `aegis-plugins/aegis-bench`.
- Governance & registry drift verification: `scripts/architecture_fitness.py`,
  `scripts/generate_capability_ownership.py --check`,
  `scripts/anti_toy_benchmark_lint.py`, `scripts/evidence_consistency_gate.py`,
  and `tests/test_aese_{inventory,claim_graph,affected_closure,shadow_planner}.py`.
- Platform verification boundary: Windows paths live-verified on Windows;
  Linux kernel (`Landlock`/`seccomp-bpf`/`clone3`/`renameat2`) and macOS
  (`renameatx_np`/XPC App Sandbox) kernel execution explicitly recorded as
  `NOT VERIFIED` until executed on native Linux/macOS CI hosts.

## Sources

- `docs/adr/ADR-020-sandboxed-native-mcp-workers.md`
- `docs/adr/ADR-023-execution-boundary.md`
- `docs/adr/ADR-024-lab-authority-boundary.md`
- Just et al., *Are Mutants a Valid Substitute for Real Faults in Software Testing?*, FSE 2014.
- Petrović & Ivanković, *State of Mutation Testing at Google*, ICSE 2018.
- Barr et al., *The Oracle Problem in Software Testing: A Survey*, IEEE TSE 2015.
- Waudby-Smith & Ramdas, *Estimating Means of Bounded Random Variables by Betting / Asymptotic Confidence Sequences*, Annals of Statistics 2024.
- Lan & DeMets, *Discrete Sequential Boundaries for Clinical Trials*, Biometrika 1983.
