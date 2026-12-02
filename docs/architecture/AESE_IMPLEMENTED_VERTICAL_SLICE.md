# AESE integrated capability — implemented vertical slice & mechanical enforcement

This document records the currently implemented AESE verification, statistical
benchmarking, artifact sealing, OS isolation, and security-boundary enforcement
system (`ADR-020`, `ADR-023`, `ADR-024`, `ADR-025`).

## Runtime boundary

The shared control-plane façade is `aegis_cognition.verification.VerificationFacade`
backed by the durable stdlib SQLite WAL ledger (`aegis_cognition.verification.store.VerificationStore`
at `.local/state/aese_verification.db` with monotonic hash-chaining,
`PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, and cross-process advisory
locking via `msvcrt`/`fcntl`).

Agent runtime, desktop service, CLI (`aegis verify ...`, `aegis bench gate`),
and MCP Enforcement Gateway (`AegisMcpServer`) all use the same façade and gate
pipeline (`aegis_cognition.verification.gate`). Execution authority remains the
existing Lab and Rust resource-platform path (`ADR-023`, `ADR-024`):

```text
AESE control plane / MCP Enforcement Gateway / CLI Gate
  -> VerificationFacade + SQLite WAL Ledger + Hard Coverage-Closure Ledger
  -> AST-backed affected closure + Security-boundary & Semantic-partition triggers
  -> Lab ExecutionCellRegistry + ProcessExecutionCell / core/rust resource_platform.rs
  -> Dynamic Anti-Toy Oracle (pipe-bound sys.monitoring SUT coverage, anti-self-mock,
     Python AST + Rust syn 2.0 delta mutation in DisposableWorktree, Red-Green,
     JUnit/Cargo multiset parity)
  -> Benchmark Protocol V3 (paired AB/BA, matched rank-biserial, post-Holm directional
     verdicts, in-loop output digest validator, fresh-input/2x SUT-bound canary,
     timeout-accurate open-loop queueing, Lan-DeMets & Asymptotic CS)
  -> Parent-owned artifact sealer (scan_read.rs hardlink check + artifact_sealer.rs)
  -> Deterministic fail-closed Verdict, Machine-Signed ExecutionReceipt & Companion Proofs
```

The adapter accepts only an executable plus an `argv` tuple; it never constructs
a shell string. Environment scrubbing applies a strict allowlist plus explicit
denylist blocking `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE`, `LD_PRELOAD`,
`LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `CARGO_TARGET_*_RUNNER`,
`RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, and secret/token suffixes. `.cargo/config.toml`
is audited recursively for runner hijacks (`CARGO_RUNNER_HIJACK_DETECTED`).

## Safety state & enforcement modes

```text
Legacy LabApplication default: AESE_MODE=SHADOW (backward-compatible)
MCP Gateway / CLI gates / LabApplication(..., aese_mode="ENFORCED"): AESE_MODE=ENFORCED
SELECTIVE_TEST_AUTHORITY=DISABLED
TEST_SKIPPING_AUTHORITY=DISABLED (enforced across ALL modes via Zero-Silent-Skip)
```

- `SHADOW` mode preserves backward-compatible provisional reporting for legacy
  auto-triggered `LabApplication` workflows (`final_assurance=false`).
- `ENFORCED` mode (default on MCP tools `aese_plan_obligations`,
  `aese_verify_change`, `aese_benchmark_gate`, `aese_closure_status`,
  `aese_security_boundary_check`, and CLI commands `aegis verify gate` /
  `aegis bench gate`) fails closed on any toy test, 0 executed SUT diff lines
  (`SUT_NOT_EXECUTED`), SUT shadowing by mocks (`MOCK_OVERRIDES_SUT`), monitor
  tampering (`COVERAGE_MONITOR_TAMPERED`), surviving delta mutants
  (`ORACLE_MUTANT_SURVIVED`), missing Red-Green sensitivity
  (`RED_GREEN_NOT_OBSERVED`), silent skip/xfail/ignore/filter
  (`SKIP_DISALLOWED`), JUnit inventory regression (`JUNIT_INVENTORY_REGRESSION`),
  unclosed coverage obligations (`CLOSURE_INCOMPLETE`), missing security
  positive/negative controls (`SECURITY_POSITIVE_CONTROL_MISSING`,
  `SECURITY_NEGATIVE_CONTROL_MISSING`), leaked canary secrets
  (`SECURITY_CANARY_SECRET_LEAKED`), or unvalidated/memoized benchmarks
  (`BENCH_VALIDATOR_FAILED`, `BENCH_CANARY_INSENSITIVE`,
  `BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE`).
- Candidate test-change evaluation reconstructs full Python source in-memory,
  fails closed on `SyntaxError` (`patch_syntax_invalid`), inspects classes,
  `else`, `try`/`except`/`finally`, `match`, unreachable statements, and
  swallowed `AssertionError`/`Exception` handlers, and uses strict directory/
  filename test-scope rules rather than substring matching.

## Public operations & enforcement entrypoints

- **`VerificationFacade`**: `inspect_project`, `create_contract`, `start_session`,
  `get_agent_packet`, `observe_change`, `get_feedback`, `propose_test_change`,
  `evaluate_test_change`, `apply_test_change`, `request_deep_run`, `inspect_run`,
  `cancel_run`, `resume_session`, `read_report`, `record_dynamic_proof`,
  `bind_receipt_obligations`.
- **MCP Enforcement Gateway tools (`AegisMcpServer`)**:
  - `aese_plan_obligations`
  - `aese_verify_change`
  - `aese_benchmark_gate`
  - `aese_closure_status`
  - `aese_security_boundary_check`
- **CLI gates**:
  - `aegis verify inspect [path]`
  - `aegis verify start <task> --expected <behavior> [path]`
  - `aegis verify gate ...`
  - `aegis bench gate ...`
- **Security-boundary differential harness (`aegis_cognition.verification.security_harness`)**:
  classifies diffs across 6 boundaries (`FILESYSTEM_PATH_IO`,
  `SUBPROCESS_ENV_EXEC`, `URL_HTTP_EGRESS`, `AUTHZ_POLICY_MCP`,
  `FFI_DESERIALIZATION`, `LOGGING_REDACTION_SECRETS`), injects paired
  `POSITIVE_ALLOWED` + `CONCRETE_DENIED` obligations into `CoverageClosureLedger`,
  runs a deterministic offline adversarial corpus (path/FS escape, URL/SSRF
  authority confusion, subprocess/env/Cargo runner injection), and executes a
  Secret & Telemetry Canary Leak Guard.

## OS isolation tiers & artifact sealing (`ADR-020` / `ADR-023`)

- **Parent-owned artifact sealer (`core/rust/src/security/{scan_read,artifact_sealer}.rs` + `aegis_cognition.verification.os_isolation`)**:
  rejects symlinks, NTFS junctions, hardlinks (`nlink != 1`), non-regular files,
  oversized files, reserved Windows device names, and pre-existing target
  overwrites via `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT, share=0)` +
  `MoveFileExW(..., 0)` on Windows and `dir_fd(O_CLOEXEC)` + `O_NOFOLLOW` +
  `renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)` on POSIX.
- **Honest OS isolation labels (`core/rust/src/resource_platform.rs`, `execution.rs`, `lab.py`, `verification/os_isolation.py`)**:
  - `PROCESS_TREE_CONFINED`: Windows atomic pre-spawn `CreateProcessW` with
    `EXTENDED_STARTUPINFO_PRESENT`, `PROC_THREAD_ATTRIBUTE_JOB_LIST`,
    `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and Job limits (`KILL_ON_JOB_CLOSE`,
    memory cap, active process limit), or POSIX session/cgroup containment.
  - `OS_SANDBOX_ENFORCED`: emitted **only** when kernel isolation (Windows
    AppContainer zero-network + scoped `.local/` scratch ACL, or Linux Landlock
    + seccomp-bpf + `clone3(CLONE_INTO_CGROUP)`) actively passes executable
    negative-control probes (loopback/outbound socket denial, outside-scratch
    write denial, outside-scratch read denial, plus inside-scratch positive
    control). Global system/user ACLs outside `.local/` are never mutated;
    `require_os_sandbox=True` fails closed with `OS_SANDBOX_RUNTIME_ACL_MISSING`
    when a target runtime lacks AppContainer RX ACLs.
  - `LOCAL_TRUSTED_RUNNER_ONLY`: standard local execution without verified
    kernel containment (macOS fails closed with `SANDBOX_CAPABILITY_MISSING`
    per `ADR-020`).

## Adapter support matrix

| Adapter family | Current level | Meaning |
| --- | --- | --- |
| Python/pytest | L1 | bounded command execution with structured JUnit counts, pipe-bound `sys.monitoring` SUT coverage, and AST delta mutation |
| Rust/Cargo | L1 | bounded command execution with structured libtest counts, `syn 2.0` bench lint & delta mutation, optional `cargo-llvm-cov` |
| JavaScript/TypeScript | L0 | detection only |
| Go | L0 | detection only |
| .NET | L0 | detection only |
| JVM/JUnit | L0 | detection only |
| C/C++/CTest | L0 | detection only |
| Ruby/PHP/Swift/Dart | L0 | detection only |
| Custom | L1 | bounded command/result model only |

## Evidence contract & epistemological boundaries

- All contracts are versioned and canonical-hash bound. `ExecutionReceipt` v1
  preserves its exact wire key set; requirement/obligation/proof bindings live
  in versioned `ObligationReceiptBinding` and `DynamicProofRecord` records in
  the durable SQLite WAL store.
- A zero-test or skipped/xfailed result cannot be represented as `PASS`.
- Statistical calibration in `aegis_cognition/aese.py` uses Lan-DeMets
  O'Brien-Fleming alpha-spending (with Student-$t$ and finite-sample skewness
  safeguard) and Waudby-Smith & Ramdas (2024) Asymptotic Confidence Sequences,
  empirically gated by `scripts/aese_statistical_calibration.py`.
- **Platform verification boundary**: Windows pre-spawn Job Object, Windows
  AppContainer negative-control probes, Windows artifact sealing, Python suites,
  and Rust workspace tests are verified on Windows. Linux kernel syscalls
  (`Landlock`, `seccomp-bpf`, `clone3(CLONE_INTO_CGROUP)`, `renameat2`) and
  macOS (`renameatx_np`, signed XPC App Sandbox worker) remain explicitly
  `NOT VERIFIED` until executed on native Linux/macOS CI hosts.
