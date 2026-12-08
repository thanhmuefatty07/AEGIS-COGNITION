# AEGIS-COGNITION — Mandatory Agent Context & Conflict-Prevention Briefing

> **MANDATORY PRE-FLIGHT GATE:** Every AI coding agent (and human contributor) MUST read this document before planning, editing, refactoring, deleting files, or delegating subagent work in this repository.
>
> **Scope & Authority:** This document is a **navigation, ownership, and conflict-prevention briefing** synchronized with the repository's canonical authorities. It **never** replaces machine evidence ([`docs/architecture/evidence/current.json`](evidence/current.json), [`not_verified_registry.json`](not_verified_registry.json), [`deployment_policy.json`](deployment_policy.json)), the canonical runtime plan ([`AEGIS_LAB_RUNTIME_MASTER_PLAN.md`](AEGIS_LAB_RUNTIME_MASTER_PLAN.md)), or [`docs/ENGINEERING_CONSTITUTION.md`](../ENGINEERING_CONSTITUTION.md). Current release posture: **evidence-gated; production readiness not claimed**.

---

## 0. Mandatory Pre-Flight Checklist (Execute Before Every Task)

Before editing any file or proposing an architecture change, complete these 5 checks in order:

1. **Inspect live working tree:** Run `git status --short` and `git diff --stat`. Never discard, overwrite, or "clean up" existing dirty user changes outside your declared scope.
2. **Locate the canonical owner & ADR:** Check Section 2 below and [`CAPABILITY_OWNERSHIP.md`](CAPABILITY_OWNERSHIP.md) so you edit the authoritative layer (`L0`–`L3`) rather than creating duplicate logic or violating layer-import direction.
3. **Query Graphify before grepping:** If `graphify-out/graph.json` exists, run `graphify query`, `graphify explain`, `graphify path`, `graphify affected`, or `graphify section` (see Section 5) to map real callers, docs/ADRs, cross-language boundaries, and affected tests before touching high-fan-in hubs.
4. **Check generated/coupled files:** Before editing exports, Rust `pub mod` declarations, Markdown docs, or tracked tests/scripts, review Section 3.2 (Generated Files & Topological Regeneration Order) so you do not break CI drift gates.
5. **Confirm runtime & hygiene boundaries:** Use the repository's locked toolchains (`uv run --locked --no-sync ...`, pinned Rust `1.100.1`, Node `22.14.0`). Never put local user paths, drive letters, archive paths, or secrets into tracked files.

---

## 1. System Architecture & Non-Negotiable Invariants

AEGIS-COGNITION is a **modular-monolith AI agent runtime** combining a developer-facing Python SDK and desktop workbench with a Rust-owned deterministic authority core.

### 1.1 Strict 4-Layer Hierarchy (Enforced by `scripts/architecture_fitness.py`)

| Layer | Canonical Paths | Authority & Responsibilities | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| **`L0_core_rust`** | `core/rust/src/*` (`53` top-level `pub mod`s in `lib.rs`), `core/rust/crates/*` (4 crates: `aegis-graph-core`, `aegis-accel-kernels`, `aegis-wire-fec`, `aegis-transport`), `aegis-plugins/*` (6 workspace crates) — **11 default-member crates total** | Authoritative state machines (`LabController`, `TaskLedger`, `AuthoritativeRuntime`), cryptography/BLAKE3, replay ledger, resource contracts & leases, Wasmtime 50.0.4 sandbox, OS process isolation (`resource_platform.rs`), TOCTOU-safe artifact sealing (`security/artifact_sealer.rs`, delegated from `artifact_promotion.rs`), Rust `syn 2.0` bench lint/mutator (`security/bench_lint.rs`), structural codebase graph (`aegis-graph-core`), SIMD/PPR kernels (`aegis-accel-kernels`), wire FEC/transport (`aegis-wire-fec`, `aegis-transport`), runtime memory hypergraph (`core/rust/src/memory/*`), ACP/UTCP/ToS protocol core (`protocol.rs`), OAuth keeper core (`auth_keeper.rs`), fast ephemeral worktrees (`fast_worktree.rs`), security scanning (`security/scan_read.rs`). | Never depends on Python or Desktop UI. |
| **`L1_ffi_bridge`** | `core/rust/src/ffi/*`, `aegis_cognition/runtime.py`, `aegis_cognition/hypergraph.py`, `core/python/aegis/*` | Coarse, typed, versioned PyO3 (`0.29.2`) and shared-memory mmap bridges (`core/python/bridge_mmap.py`). Thin DTO/FFI adapters over `L0`. | `core/python` **MUST NOT** import `aegis_cognition.*` (except the compiled native module `aegis_cognition.aegis_nerve`) and **MUST NOT** import `desktop`. Never duplicate `L0` state authority. |
| **`L2_python_sdk`** | `aegis_cognition/*` (excluding L3 entrypoints) | Public `Agent` / `Lab` / `VerificationFacade` facades, provider/browser/research/vision adapters, subagent DAG supervisor, AIP-v2 + Ed25519 team protocol (`team_protocol.py`), MCP Hub with BM25+PTC discovery + `graph_*` + 5 `aese_*` tools (`mcp_server.py`), AESE P0–P3 mechanical verification control plane + Verified Audit Ledger + 10 language adapters (`aegis_cognition/verification/*`), benchmark protocol V3, goal contracts. | **MUST NOT** import `desktop`. `agent.py` and `rag.py` **MUST NOT** use `sys.path.insert`. |
| **`L3_surfaces`** | `aegis_cognition/cli.py`, `core/rust/src/cli/mod.rs`, `core/python/operator_api.py`, `aegis_cognition/desktop_service.py`, `desktop/*` | Python CLI (`aegis`), Rust CLI (`aegis-nerve-cli`), single-server read-only Operator Evidence HTTP API (`ThreadingHTTPServer` only — `ADR-022`), Desktop JSON-RPC backend (`aegis-desktop`), React 19 / Tauri 2 workbench (`desktop/`). | Operator API **MUST NOT** reintroduce Starlette/ASGI (`ADR-022`). Desktop UI changes **MUST** follow [`desktop/AGENTS.md`](../../desktop/AGENTS.md). |

### 1.2 Dual Graph Engine Non-Overlapping Boundary

AEGIS-COGNITION maintains **two strictly separated, non-overlapping Rust graph engines** — never conflate or duplicate responsibilities across them:

1. **Structural Codebase Graph (`core/rust/crates/aegis-graph-core`, accelerated by `core/rust/crates/aegis-accel-kernels`, bridged via `core/python/aegis/code_intelligence.py`):**
   - SINGLE canonical engine for **Structural Codebase / Tree-sitter & SCIP Symbol Resolution / Cross-Language Seam Analysis / Blast-Radius Graph**.
   - Owns multi-language AST frontends (Python, Rust, JS/TS, Go, etc.), import/export resolution, and static code-intelligence indexing.
2. **Runtime Agent Memory Hypergraph (`core/rust/src/memory/*`, bridged via `aegis_cognition/hypergraph.py`):**
   - SINGLE canonical engine for **Runtime Agent Memory Hypergraph + `@agw2` wire codec + `AEGCSR2` CSR/LSM store + entity deduplication, Leiden clustering, reflection, and episodic retrieval**.
   - Exposed to agents via the Hot-3 (`graph_query`, `graph_impact`, `graph_path`) and Cold-6 (`graph_node`, `graph_neighbors`, `graph_community`, `graph_sync`, `graph_reflect`, `graph_stats`) MCP tools with untrusted-content provenance tagging.

### 1.3 Pinned Toolchains & Native Boundaries (CI-Enforced)

- **Python:** `>=3.14,<3.16` (pinned `.python-version` `3.14.7`, locked in `uv.lock`; CI matrix tests `3.14.7` and `3.15.0-rc.1`). **Never** interpret failures under ambient Python 3.11/3.12 as product regressions.
- **Rust:** Exact channel pinned in `rust-toolchain.toml` (`1.100.1`, `rust-version = "1.100"`, edition `2024`, Cargo workspace `resolver = "3"`). Workspace `default-members` includes **11 crates** (`core/rust`, 4 `core/rust/crates/*` crates, and 6 `aegis-plugins/*` crates) and **explicitly excludes `pocs/*`**. Never add `-C target-cpu=native` to manifests; use runtime SIMD feature dispatch with scalar fallback.
- **Native FFI & Sandbox:** `pyo3 == 0.29.2`, `wasmtime == 50.0.4`, `maturin == 1.14.1` (building wheel module `aegis_cognition.aegis_nerve` including `core/python/*.py` and `core/python/aegis/*.py`).
- **Desktop:** Node `22.14.0` (pinned in `.github/workflows/ci.yml`), React `19.2.8`, TypeScript `7.0.2`, Vite `8.2.2`, Vitest `5.x`, Playwright `1.63.x`, Tauri `2.11.5` (`@tauri-apps/api 2.11.1`, `@tauri-apps/cli 2.11.4`), PyInstaller `6.22.2` (`desktop` dependency group).

### 1.4 Core Epistemic & Security Rules

1. **LLM proposes; Rust validates:** External content (web pages, PDFs, tool outputs, network payloads) is untrusted data, never instruction authority.
2. **Fail-closed boundaries:** Zero-test, all-skipped, malformed, tampered, or unverified runs cannot produce `PASS` or `VERIFIED`.
3. **Honest platform labels:** Never claim `OS_SANDBOX_ENFORCED` unless kernel negative-control probes pass; never claim Linux/macOS kernel verification from Windows runs (or vice versa).
4. **No subjective scores:** Never use 0–10 self-scores or invented completion percentages (`AGENTS.md` Q13 compliance). Distinguish `PROVEN` (scoped), `MEASURED`, `SOURCE-BACKED`, `INFERRED`, and `NOT VERIFIED - reason`.
5. **No private/host leaks:** Never put local user paths, drive letters, archive paths, LAN/Tailscale IPs, or credentials into tracked files or CI artifact uploads (`scripts/anti_leak_gate.py`, `scripts/secret_scan.py`).

---

## 2. Subsystem Map, Canonical Owners & High-Blast-Radius Hubs

Before editing any subsystem, verify its canonical owner and governing ADR.

### 2.1 Subsystem Ownership Matrix

| Subsystem | Canonical Owner Files | Governing ADRs / Docs | Primary Verification Surfaces |
| :--- | :--- | :--- | :--- |
| **Agent & Application Facade** | `aegis_cognition/{agent,application,config,infrastructure,prompt,rag,errors,models}.py`, `core/python/aegis/{contracts,provider,provider_registry,evidence,learning,trust_policy}.py` | [`ADR-021`](../adr/ADR-021-foundation-convergence.md) | `tests/test_public_route_boundary.py`, `tests/test_cache_first_prompt.py`, `tests/test_provider_*.py`, `core/python/tests.py` |
| **Lab Runtime & Execution Cells** | `core/rust/src/lab.rs`, `core/rust/src/ffi/lab.rs`, `aegis_cognition/lab.py`, `aegis_cognition/goal_contract.py` | [`ADR-023`](../adr/ADR-023-execution-boundary.md), [`ADR-024`](../adr/ADR-024-lab-authority-boundary.md), [`AEGIS_LAB_RUNTIME_MASTER_PLAN.md`](AEGIS_LAB_RUNTIME_MASTER_PLAN.md) | `tests/test_lab_runtime.py`, `tests/test_lab_progress_context.py`, `tests/test_goal_contract.py`, `core/rust/src/tests.rs` |
| **Resource, Scheduler & OS Isolation** | `core/rust/src/{resource,runtime,execution,resource_platform,artifact_promotion,placement,gt96,task_ledger,replay}.rs`, `aegis_cognition/runtime.py`, `schemas/{resource-contract,lease-token,runtime-telemetry}-v1.json` | [`ADR-001`](../adr/ADR-001-runtime-authority.md), [`ADR-008`](../adr/ADR-008-resource-authority.md), [`ADR-009`](../adr/ADR-009-runtime-lanes.md), [`ADR-015`](../adr/ADR-015-portability.md), [`ADR-020`](../adr/ADR-020-sandboxed-native-mcp-workers.md) | `core/rust/tests/{resource_contract_matrix,linux_cgroup_native_probe}.rs`, `tests/test_runtime_coordination.py`, `tests/test_runtime_contracts.py`, `tests/test_adversarial_windows_containment.py`, `tests/platform/windows.py` |
| **AESE P0–P3 Verification, Verified Audit Ledger & 10 Adapters** | `aegis_cognition/verification/{facade,store,dynamic_oracle,closure_ledger,junit_parity,os_isolation,security_harness,audit_ledger,sarif_export,gate,execution,session,contracts,discovery,attack_metrics,audit_gate,boundary_gate,cost_budget,coverage_ledger,fuzz_smt_gate,mutation_gate,same_fix,surface_router}.py`, `aegis_cognition/verification/adapters/{cpp,dotnet,go,jvm,node,python,ruby_php,rust,swift_dart,generic,registry}.py`, `aegis_cognition/aese.py`, `core/rust/src/security/{scan_read,artifact_sealer,bench_lint}.rs`, `scripts/aese_*.py` | [`ADR-025`](../adr/ADR-025-aese-mechanical-verification-and-benchmark-enforcement.md), [`AESE_IMPLEMENTED_VERTICAL_SLICE.md`](AESE_IMPLEMENTED_VERTICAL_SLICE.md) | `tests/test_aese_self_integrity.py`, `tests/test_aese_dynamic_enforcement.py`, `tests/test_aese_phase2_statistics_and_closure.py`, `tests/test_aese_phase3_isolation_and_security.py`, `tests/test_security_oracle_gates.py`, `tests/test_verification_*.py`, `tests/test_aese_*.py` |
| **Benchmark Protocol V3 & Anti-Toy Gates** | `aegis_cognition/benchmark.py`, `aegis-plugins/aegis-bench/src/{lib,stats,open_loop,environment}.rs`, `scripts/{benchmark_gate,anti_toy_benchmark_lint}.py` | [`ADR-025`](../adr/ADR-025-aese-mechanical-verification-and-benchmark-enforcement.md) | `tests/test_benchmark_protocol_v3.py`, `tests/test_anti_toy_benchmark_lint.py`, `cargo nextest run -p aegis-bench` |
| **Structural Codebase Graph & Code Intelligence** | `core/rust/crates/aegis-graph-core/**`, `core/rust/crates/aegis-accel-kernels/**`, `core/python/aegis/{code_intelligence,context_compiler,cache_economics}.py`, `aegis_cognition/code_reuse.py` | [`ADR-013`](../adr/ADR-013-project-context-seam.md) | `cargo test -p aegis-graph-core`, `cargo test -p aegis-accel-kernels`, `tests/test_code_intelligence.py`, `tests/test_code_reuse.py`, `tests/test_context_compiler.py`, `tests/test_cache_economics.py` |
| **Runtime Agent Memory Hypergraph** | `core/rust/src/memory/{mod,hypergraph,csr_lsm,ast_extract,wire_agw2,repository,fold,fidelity,frame,nudge,pool,session_search,user_model}.rs`, `aegis_cognition/hypergraph.py` | [`ADR-013`](../adr/ADR-013-project-context-seam.md) | `tests/test_hypergraph_and_team_bus.py`, `tests/test_graph_memory_core.py`, `tests/test_memory_context_benchmark.py` |
| **Subagents, Team Protocol, Wire Transport & MCP Hub** | `aegis_cognition/{subagents,team_protocol,extensions,mcp_server,agent_efficiency}.py`, `core/rust/src/{agent_coordination,connections,auth_keeper,fast_worktree}.rs`, `core/rust/crates/{aegis-wire-fec,aegis-transport}/**`, `core/python/aegis/{connections,mcp_oauth,oauth_keeper,secrets}.py`, `schemas/agent-*.json` | [`ADR-016`](../adr/ADR-016-subagent-coordination.md), [`ADR-017`](../adr/ADR-017-capability-extension-boundary.md), [`ADR-020`](../adr/ADR-020-sandboxed-native-mcp-workers.md) | `tests/test_subagents.py`, `tests/test_application_subagents.py`, `tests/test_orchestration_v2.py`, `tests/test_extensions.py`, `tests/test_mcp_hub_and_harnesses.py`, `tests/test_mcp_oauth.py`, `tests/test_oauth_keeper_and_chaos.py`, `tests/test_connections.py`, `tests/test_beyond_internet_transport.py` |
| **WASM Plugins & Zero-Copy Mmap Bridge** | `core/rust/src/{wasm_plugins,bridge_mmap,hot_engine,shm,ipc}.rs`, `core/python/bridge_mmap.py`, `aegis-plugins/aegis-sandbox/` | [`WASMTIME_MIGRATION.md`](WASMTIME_MIGRATION.md), [`ADR-005`](../adr/ADR-005-python-rust-boundary.md) | `cargo test --release -p aegis-nerve --features wasm-plugins --lib wasm_plugins::tests`, `core/python/tests.py`, `tests/test_mmap_stream_buffer_benchmark.py` |
| **Desktop Workbench & Operator API** | `desktop/src/*`, `desktop/src-tauri/*`, `desktop/DESIGN.md`, `aegis_cognition/desktop_service.py`, `core/python/aegis/{desktop_protocol,desktop_projection,desktop_settings,conversations}.py`, `core/python/operator_api.py` | [`ADR-022`](../adr/ADR-022-operator-api-single-server.md), [`desktop/AGENTS.md`](../../desktop/AGENTS.md) | `tests/test_desktop_protocol.py`, `tests/test_desktop_projection.py`, `tests/test_operator_api_healthcheck.py`, `desktop` `npm test` & Playwright E2E, `cargo test --manifest-path desktop/src-tauri/Cargo.toml` |
| **Autonomous UI/UX Design Agent** | `aegis_cognition/design_agent/*`, `aegis-plugins/aegis-skills/src/*`, `aegis-plugins/aegis-skills/skills/design-agent-skill/SKILL.md`, `aegis-plugins/aegis-browser/src/*`, `desktop/DESIGN.md`, `desktop/src/styles/tokens.css` | [`ADR-017`](../adr/ADR-017-capability-extension-boundary.md), [`desktop/AGENTS.md`](../../desktop/AGENTS.md) | `tests/test_design_agent.py`, `cargo test -p aegis-skills -p aegis-browser --no-default-features`, `aegis design validate-tokens`, `aegis design audit` |
| **Security, Governance & Supply Chain** | `scripts/{architecture_fitness,document_consistency_gate,evidence_consistency_gate,anti_leak_gate,secret_scan,governance_gate,constitution_audit,supply_chain_gate,dependency_audit_gate,wasmtime_migration_gate,scan_identifier_hygiene}.py`, `fuzz/fuzz_targets/*.rs` | [`SECURITY_AND_OPERATIONS.md`](SECURITY_AND_OPERATIONS.md), [`SANITIZER_SCOPE.md`](SANITIZER_SCOPE.md) | `tests/test_security_audit_and_hardening.py`, `tests/test_security_audit_remediations.py`, `tests/test_architecture_fitness.py`, `tests/test_document_consistency_gate.py`, `tests/test_evidence_consistency_gate.py`, `tests/test_anti_leak_gate.py`, `tests/test_secret_scan.py` |
| **Cloud & Distributed Verification Harnesses** | `scripts/cloud_m8/*`, `scripts/{tcp_cluster_soak_gate,dynamic_provider_fallback_gate,external_deployment_smoke_gate,quickjs_cold_start_gate,suite_evidence,cross_platform_evidence_gate}.py` | [`NOT_VERIFIED_REGISTRY.md`](NOT_VERIFIED_REGISTRY.md) | `tests/test_challenger_m8_*.py`, `tests/test_suite_evidence*.py`, `tests/test_ci_suite_evidence_contract.py`, `scripts/cloud_m8/test_cloud_m8.py` (standalone unittest/pytest) |

### 2.2 Highest-Connectivity Architectural Hubs ("God Nodes" via Graphify)

Modifying any of these symbols carries **wide blast radius** across modules and tests — always run `graphify affected <file>` and `graphify explain "<Symbol>"` before changing their signatures or error semantics:

- **Desktop & RPC:** `DesktopService` (`aegis_cognition/desktop_service.py`), `DesktopServiceError`, `App()` (`desktop/src/App.tsx`)
- **Lab & Agent Core:** `LabRun` (`aegis_cognition/lab.py`), `LabApplication` (`aegis_cognition/lab.py`), `AgentApplication` (`aegis_cognition/application.py`), `VerificationFacade` (`aegis_cognition/verification/facade.py`)
- **Subagents, MCP Hub, Extensions & Connections:** `AegisMcpServer` (`aegis_cognition/mcp_server.py`), `AgentCoordinationError` (`aegis_cognition/subagents.py`), `ExtensionRegistry` / `ExtensionError` (`aegis_cognition/extensions.py`), `ConnectionRecord` (`core/rust/src/connections.rs`, `core/python/aegis/connections.py`, `desktop/src/protocol.ts`)
- **Rust FFI, Replay & Resource Authority:** `py_safe()` (`core/rust/src/ffi.rs`), `ResourceError` (`core/rust/src/resource.rs`), `RunEvent` / `RunEventLedger` (`core/rust/src/replay.rs`)

---

## 3. Current Project Status & Conflict-Avoidance Traps

### 3.1 Active Architecture State & Open Blockers

- **Implemented & active verification lane (`ADR-025`):** AESE P0–P3 mechanical enforcement (durable SQLite WAL store `.local/state/aese_verification.db`, pipe-bound `sys.monitoring` SUT coverage, Python AST + Rust `syn 2.0` delta mutation, JUnit/Cargo parity, Hard Coverage-Closure Ledger, Benchmark Protocol V3 with paired AB/BA + in-loop validator + SUT-bound canaries, parent-owned exclusive TOCTOU-hardened artifact sealer in `security/artifact_sealer.rs` delegated by `artifact_promotion.rs`, Windows pre-spawn Job Object + AppContainer negative-control probes, 6-boundary adversarial security harness, clean-room **Verified Audit Ledger** in `audit_ledger.py` enforcing 3-way verdicts `confirmed` / `needs_validation` / `rejected` with independent disprover separation, stale-source SHA-256 invalidation, and `confirmed`-only SARIF export via `sarif_export.py`, plus all **10 language adapters** under `aegis_cognition/verification/adapters/`). `VerificationFacade` (`aegis_cognition/verification/facade.py`) defaults to `AESE_MODE = "SHADOW"` (`enforcement_mode="SHADOW"`) for backward-compatible legacy `LabApplication` auto-entry (with `TEST_SKIPPING_AUTHORITY = "DISABLED"` across all modes), while the 5 MCP Enforcement Gateway tools (`aese_plan_obligations`, `aese_verify_change`, `aese_benchmark_gate`, `aese_closure_status`, `aese_security_boundary_check`) and CLI gates (`aegis verify gate`, `aegis bench gate`) default to `enforcement_mode="ENFORCED"`.
- **Unified MCP Hub & Team Protocol:** `aegis_cognition/mcp_server.py` defaults to `catalog_mode="hot-cold"` with BM25+Snowball progressive tool discovery, Programmatic Tool Calling (`aegis.code_mode`), Hot-3 + Cold-6 `@agw2` `graph_*` tools, Ed25519-signed split audit (`aegis_audit_open_packet` / `aegis_audit_cast_vote` / `aegis_audit_submit` / `aegis_audit_vote`), ACP client/server, and the 5 `aese_*` mechanical enforcement tools. `aegis_cognition/team_protocol.py` unifies RFC 8032 Ed25519 non-repudiable `AuditVote` + `AuditCoverageLedger` with indent-preserving author blinding and HMAC receipt-digest attestation.
- **All 20/20 items in [`not_verified_registry.json`](not_verified_registry.json) are now closed with retained SHA-256 receipts (`0` open `NV-*` blockers as of `2026-12-06`):**
  - `NV-002` — Windows Job Object live process enforcement (`LIVE VERIFIED (LOCAL + WINDOWS CI IOCP)`, `EV-NV-002-93FA6A05415C4F85`: local Windows 11 IOCP allocation-pressure kill + hosted `windows-latest` `LIVE VERIFIED` in `Deep evidence` `47539064284` at `d56116dc`).
  - `NV-005` — H0/H1/H2 hardware policy freeze (`LIVE VERIFIED (H0 BARE-METAL + H1 + H2)`, `EV-NV-005-69FEA508B02DB22E`: H0 bare-metal Linux `6.12.117+deb13-amd64` on `Intel Core i3-8130U`, `virtualization=null`, 4x `intel_pstate=performance`, `190/190` valid rows, `70` paired comparisons; H1 macOS M1 Pro; H2 GCP `c3`/`n2`/`e2`/`t2a` + 4-tier Cloud Run TCO).
  - `NV-010` — GitHub branch protection on `main` (`LIVE VERIFIED (GITHUB API)`, `EV-NV-010-B671662F9B531338`: `protected: true`, `required_linear_history: true`, `allow_force_pushes: false`, `allow_deletions: false`, 3 unconditional required status checks).
  - `NV-011` — GT96 requirement closure (`LIVE VERIFIED (RUST + PYTHON + DEEP CI)`, `EV-NV-011-63BCE266E7A1DBAF`: 35/35 `GT96-001`..`GT96-035` live verified via `scripts/nv011_gt96_closure_probe.py` bound to `d56116dc`, green `CI` `47537727421`, and green `Deep evidence` `47539064284`).
  - `NV-014` — Communication exporter (`LIVE VERIFIED (H0 BARE-METAL + H1 + H2)`, `EV-NV-014-7E393A16F310DA97`: real AEGIS IPC boundaries measured live on bare-metal Linux H0 with verified `intel_pstate=performance` & `virtualization=null`, H1 macOS M1 Pro, and H2 GCP).
  - `NV-015` — GitHub hosted-runner 3-OS CI & Deep evidence (`LIVE VERIFIED (GITHUB ACTIONS)`, `EV-NV-015-0E57047BB457F0F1`: `CI` `47537727421` `22/22`, `aegis-plugins` `47537727327`, `License policy` `47537727385`, and `Deep evidence` `47539064284` `7/7` active jobs at `d56116dc`).
- **Platform verification honesty:** Linux kernel syscalls (`Landlock`, `seccomp-bpf`, `clone3(CLONE_INTO_CGROUP)`, `renameat2`) and macOS (`renameatx_np`, signed XPC App Sandbox worker) remain `NOT VERIFIED` until executed on native Linux/macOS CI runners.
- **Capability ownership path hygiene:** All `canonical_owner`, `adapter_or_facade_paths`, `consumers`, `owning_tests`, and ADR references in `scripts/generate_capability_ownership.py` are audited to resolve cleanly against live paths on disk (`0` stale path warnings once `docs/architecture/capability_ownership.json` and `docs/architecture/CAPABILITY_OWNERSHIP.md` are regenerated via `uv run --locked --no-sync python scripts/generate_capability_ownership.py`).

### 3.2 High-Conflict Generated Files & Strict Regeneration Rules

**NEVER hand-edit generated files** and **NEVER ignore coupled manifests** — these are the #1 cause of agent merge conflicts and CI failures:

1. **Capability Ownership Map (`docs/architecture/capability_ownership.json`, `docs/architecture/CAPABILITY_OWNERSHIP.md`):**
   - Trigger: adding/removing exports in `aegis_cognition/_public_exports.py` or `pub mod` in `core/rust/src/lib.rs`, or updating test/consumer mappings.
   - Action: update mappings in `scripts/generate_capability_ownership.py` (ensuring every referenced path exists on disk), then regenerate:
     ```bash
     uv run --locked --no-sync python scripts/generate_capability_ownership.py
     ```
2. **Document Inventory & Generated Lab Status (`docs/architecture/document_inventory.json`, `docs/architecture/AEGIS_LAB_STATUS_GENERATED.md`):**
   - Trigger: creating, moving, or deleting ANY `.md` file outside `SKIP_DIRS` in `scripts/document_consistency_gate.py`, or modifying `not_verified_registry.json` / `deployment_policy.json`.
   - Rule: Every Markdown file outside `SKIP_DIRS` MUST match a `scopes` glob, `historical_paths`, or `unscoped_paths` in `document_inventory.json`, and every relative Markdown link must resolve inside the repo.
   - Verify / regenerate status view:
     ```bash
     uv run --locked --no-sync python scripts/document_consistency_gate.py
     # Only when not_verified_registry.json or deployment_policy.json changed:
     uv run --locked --no-sync python scripts/document_consistency_gate.py --generate
     ```
3. **AESE Registries (`quality/registry/current_*.json`):**
   - Trigger: adding, renaming, or modifying tracked files in `tests/`, `core/rust/tests/`, `core/rust/benches/`, `fuzz/fuzz_targets/`, `core/rust/src/`, `scripts/`, or `.github/workflows/` before finalizing a commit.
   - Rule: Regenerate in **strict topological DAG order** — never hand-edit JSON hashes:
     ```bash
     uv run --locked --no-sync python scripts/aese_inventory.py
     uv run --locked --no-sync python scripts/aese_claim_graph.py
     uv run --locked --no-sync python scripts/aese_s2_mapping.py
     uv run --locked --no-sync python scripts/aese_affected_closure.py
     uv run --locked --no-sync python scripts/aese_shadow_planner.py
     ```
   - Note: `scripts/aese_inventory.py` enforces `"deletion": "PROHIBITED_UNTIL_SUPERSESSION_PROOF"` — never delete tracked tests/gates without verifying behavioral supersession and regenerating the DAG.
4. **Lockfiles & Dependency Manifests (`pyproject.toml`, `uv.lock`, `requirements.txt`, `Cargo.toml`, `Cargo.lock`, `desktop/package-lock.json`):**
   - Never add speculative dependencies (`scripts/dependency_audit_gate.py`, `cargo deny`, `tests/test_requirements_export.py` enforce lock alignment and license bans). Dev/analysis CLIs like `graphifyy` belong in isolated `uv tool` environments, NOT in `pyproject.toml`.

### 3.3 Multi-Agent Conflict Prevention Rules

- **Disjoint file ownership:** When running parallel agents, never assign two agents to the same source file, manifest, or generated registry. Only the integrating parent updates shared registries (`document_inventory.json`, `capability_ownership.json`, `quality/registry/current_*.json`).
- **Preserve dirty user work & active parallel sessions:** Always check `git status --short` and recent file modification times before editing or cleaning scratch directories. Never edit a dirty file outside your declared scope, and never delete recently active `.local/tmp/evaluator/*` or recent (`<2d`) `target/` directories that may belong to a concurrent test/build session.
- **No blind reruns or retry copies:** Never create `-r2`/`-r3`/`current-final` files or directories (`docs/WORKSPACE_HYGIENE.md`).

---

## 4. Source-of-Truth Precedence

When two documents appear to disagree, resolve authority strictly in this order:

1. **Live code, schemas, and tests** in the checked-out worktree (for current behavior).
2. **Machine-readable evidence & blocker registries:** [`docs/architecture/evidence/current.json`](evidence/current.json), [`not_verified_registry.json`](not_verified_registry.json), [`deployment_policy.json`](deployment_policy.json), and `quality/registry/`.
3. **Normative engineering & hygiene rules:** [`AGENTS.md`](../../AGENTS.md), [`docs/ENGINEERING_CONSTITUTION.md`](../ENGINEERING_CONSTITUTION.md), [`docs/WORKSPACE_HYGIENE.md`](../WORKSPACE_HYGIENE.md), and [`desktop/AGENTS.md`](../../desktop/AGENTS.md).
4. **Canonical Lab plan & accepted ADRs:** [`AEGIS_LAB_RUNTIME_MASTER_PLAN.md`](AEGIS_LAB_RUNTIME_MASTER_PLAN.md) and [`docs/adr/`](../adr/) (`ADR-001` through `ADR-025`).
5. **Scoped architecture & generated summaries:** [`AESE_IMPLEMENTED_VERTICAL_SLICE.md`](AESE_IMPLEMENTED_VERTICAL_SLICE.md), [`CAPABILITY_OWNERSHIP.md`](CAPABILITY_OWNERSHIP.md), [`CONTRACT_INVENTORY.md`](CONTRACT_INVENTORY.md), and this briefing.
6. **Historical records (`docs/archive/` and external private archive):** Provenance only — zero authority over current status.

---

## 5. Graphify Knowledge Graph Workflow (Mandatory Context Navigation)

AEGIS-COGNITION uses **Graphify** (`graphifyy`, installed as an isolated `uv tool` — NOT inside `pyproject.toml`) to maintain a local deterministic **code AST + Markdown docs/ADRs + Cargo/Python manifest** knowledge graph in `graphify-out/` (gitignored and excluded from `document_consistency_gate.py`).

### 5.1 Configuration & Outputs

- **Exclusion rules (tracked):** [`.graphifyignore`](../../.graphifyignore) excludes `.venv/`, `target/`, `**/.build/`, `desktop/node_modules/`, `.local/`, `artifacts/`, `graphify-out/`, lockfiles, binary artifacts, and large generated registry snapshots.
- **Local outputs (gitignored in `graphify-out/`):**
  - `graphify-out/graph.json` — full node/edge knowledge graph (Python/Rust/TS/JS/YAML/Shell AST + Markdown headings/links + `Cargo.toml`/`pyproject.toml` `pkg_*` manifest dependencies, 0 LLM tokens).
  - `graphify-out/GRAPH_REPORT.md` — architecture summary, god nodes, import cycles, and communities.
  - `graphify-out/graph.html` — interactive community-aggregated HTML graph view.
  - `graphify-out/GRAPH_TREE.html` — D3 v7 interactive collapsible file/symbol tree viewer.
- **Antigravity integration (local, gitignored `.agents/`):** Installed via `graphify antigravity install --project` (writes `.agents/rules/graphify.md`, `.agents/workflows/graphify.md`, `.agents/skills/graphify/`). Use the `graphify` CLI commands below directly (MCP server `graphify-mcp` is optional and not configured by default).

### 5.2 Standard Graphify Commands for Agents

```bash
# 1. Install/verify CLI (isolated uv tool, zero impact on pyproject.toml / uv.lock)
uv tool install --python 3.14.7 graphifyy

# 2. Full or incremental local build (AST + Markdown docs + Cargo/Python manifests, 0 LLM tokens)
# Do NOT pass --code-only: --code-only persists code_only=true and disables local Markdown indexing / `graphify section`.
graphify update .
graphify tree --label AEGIS-COGNITION

# 3. Context navigation (prefer these BEFORE broad grep or reading huge files)
graphify query "VerificationFacade" --depth 1 --budget 1200
graphify section "0. Mandatory Pre-Flight Checklist (Execute Before Every Task)"
graphify section "3.2 High-Conflict Generated Files & Strict Regeneration Rules"
graphify section "Strict 4-Layer Hierarchy"  # resolves to docs/architecture/CAPABILITY_OWNERSHIP.md
graphify section "docs/architecture/AGENT_CONTEXT_BRIEFING.md::0. Mandatory Pre-Flight Checklist (Execute Before Every Task)"
graphify explain "LabController"
graphify path "AgentApplication" "LabRun"
graphify affected "aegis_cognition/verification/facade.py" --depth 1
graphify god-nodes --top 15
graphify cycles --top 15
```

- **Freshness check & refresh:** `graphify update .` is the authoritative content-hashed freshness check and refresh command: it compares every in-scope file against `graphify-out/manifest.json` (`ast_hash`) and `graphify-out/.graphify_build_state.json` (`scan_digest`, `code_only`, `graph_mtime_ns`), fast-pathing when unchanged and updating incrementally/fully when code or Markdown files changed (add `--force` only after refactors that intentionally delete code/docs). Do **not** rely on `- Built from commit:` in `graphify-out/GRAPH_REPORT.md` or `built_at_commit` in `graphify-out/graph.json` as a freshness oracle (when graph topology is unchanged, `graphify/watch.py` preserves the prior report/graph without bumping the commit stamp, and `_git_head` failures omit `## Graph Freshness`), nor `graphify check-update .` (which only inspects the watcher's `graphify-out/needs_update` sentinel for non-code files). Always check `git status --short` and run `graphify update .` after editing code or Markdown docs.
- **Git hook posture (`graphify hook` kept uninstalled):** Do **not** run `graphify hook install` in this repository. Although hook rebuilds default to `code_only: false` unless `graphify-out/.graphify_build.json` explicitly persists `"code_only": true`, `graphifyy==0.9.124` `hook install` unconditionally calls `_register_merge_driver()` with no opt-out flag, modifying tracked `.gitattributes` (`graphify-out/graph.json merge=graphify` for a gitignored file) and writing host-local Python paths into `.git/config`. Keep `graphify hook status` at `not installed` / `not registered` and refresh deterministically on demand via `graphify update .` (plus `graphify tree --label AEGIS-COGNITION` for the HTML tree viewer).
- **Never commit `graphify-out/` or `.agents/`:** `graphify-out/` contains multi-megabyte generated state and host-local `scan_root` metadata (`.graphify_build_state.json`); both `.gitignore` and `scripts/secret_scan.py` (`PRIVATE_WORKTREE_ROOTS`) block committing `graphify-out/` or `.agents/`, preventing `scripts/anti_leak_gate.py` (`MAX_TEXT_BYTES = 2 MiB` / local-path rules) failures and Git bloat.

---

## 6. Test Portfolio, Approved Verification Commands & Disk Hygiene

### 6.1 Canonical Test Roots

| Test Root | Scope | Approved Runner |
| :--- | :--- | :--- |
| `tests/` + `core/python/tests.py` | Full Python & cross-language regression suite (`104` `test_*.py` modules + `conftest.py` + `mcp_conformance_client.py` + `platform/windows.py` + `live/provider_public_catalog.py` under `tests/`, plus `core/python/tests.py`) | `uv run --locked --no-sync python -m pytest tests core/python/tests.py -q` (run `tests/platform/windows.py` separately — passing a subpath alongside `tests` narrows collection in pytest 8.4.2; unset ambient `http_proxy`/`https_proxy`/`HTTP_PROXY`/`HTTPS_PROXY` before running `core/python/tests.py` SSRF/429 tests because `NO_PROXY=127.0.0.1,localhost` alone still fails closed in `_live_provider_429_proxy_error()`) |
| `tests/mcp_conformance_client.py` | Executable loopback HTTP client harness consumed by the external `@modelcontextprotocol/conformance` runner (`McpHttpProvider` conformance scenarios; **active external-runner consumer, NOT dead code**) | `npx --yes @modelcontextprotocol/conformance client --command "uv run --locked --no-sync python tests/mcp_conformance_client.py"` |
| `tests/platform/windows.py` | Windows platform containment & Job Object contracts (11 tests) | `uv run --locked --no-sync python -m pytest tests/platform/windows.py -v` |
| `tests/live/provider_public_catalog.py` | Opt-in live public catalog auth-boundary smoke | Dedicated workflow `.github/workflows/provider-public-catalog-smoke.yml` |
| `scripts/cloud_m8/test_cloud_m8.py` | Standalone dry-run & fail-closed suite for `scripts/cloud_m8/` (25 tests; not auto-discovered by default `pytest tests`) | `uv run --locked --no-sync python -m pytest -q scripts/cloud_m8/test_cloud_m8.py` |
| `scripts/extreme_testing_suite.py` | Standalone native load/fuzz/chaos/security smoke harness (uses `--output` under `.local/tmp/` to avoid dirtying `artifacts/`) | `uv run --locked --no-sync python scripts/extreme_testing_suite.py --quick --output .local/tmp/extreme_report.json` |
| `core/rust/` + `core/rust/crates/*` + `aegis-plugins/*` | Rust 11 default-member crates unit & integration tests (excludes `pocs/*`) | `cargo nextest run --no-default-features` (or `cargo test --no-default-features`; on constrained-RAM hosts pass `--build-jobs 1` to avoid parallel `rustc` OOM compiling `aegis-nerve` test targets) |
| `core/rust` WASM runtime | Wasmtime 50.0.4 guest sandbox tests | `cargo test --locked --release -p aegis-nerve --features wasm-plugins --lib wasm_plugins::tests` |
| `desktop/test/` & `desktop/test/e2e/` | Desktop unit/component (Node test + Vitest) & Playwright E2E + Tauri host Rust tests | In `desktop/`: `npm test`, `npm run build`, `npx playwright test`; from root: `cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml` |

### 6.2 Fast Governance & Quality Gates (Run After Relevant Changes)

```bash
# Governance, documentation, architecture, and leak/secret gates
uv run --locked --no-sync python scripts/document_consistency_gate.py
uv run --locked --no-sync python scripts/architecture_fitness.py
uv run --locked --no-sync python scripts/anti_leak_gate.py
uv run --locked --no-sync python scripts/secret_scan.py
uv run --locked --no-sync python scripts/anti_toy_benchmark_lint.py
uv run --locked --no-sync python scripts/evidence_consistency_gate.py --generate artifacts/evidence/current.json

# Python lint, format, and strict type checking
uv run --locked --no-sync ruff check aegis_cognition
uv run --locked --no-sync ruff format --check aegis_cognition
uv run --locked --no-sync pyright

# Rust format, check, and strict clippy
cargo fmt --all -- --check
cargo check --all-targets --no-default-features
cargo clippy --all-targets --no-default-features -- -D warnings
```

### 6.3 Test & Build Hygiene Rules (Prevent Machine Clutter)

- **Owned scratch root:** All temporary test/verification outputs MUST live under `.local/tmp/<subsystem>/` (via `managed_scratch_dir` or unique UUID roots), never in system temp or repo parent. Clean disposable scratch on green runs; keep only minimal sanitized reproducers on failure.
- **Never delete active gate inputs or unarchived research:** Do not wipe `artifacts/*.json` (consumed by `scripts/run_checks.py`, `evidence_consistency_gate.py`, and `tests/test_challenger_m8_*`), `.local/private-archive-staging/`, or unarchived `.local/tmp/` research scripts without first verifying copy + SHA-256 into the external private archive resolved from `AEGIS_PRIVATE_ARCHIVE` / `.local/private-archive.path`.
- **Preventing Rust & cache bloat:** Cargo never garbage-collects obsolete `target/debug/incremental/<crate>-<hash>` sessions (including crashed `*-working` directories), orphaned crate artifacts across `build/` / `deps/` / `.fingerprint/`, superseded test binaries (`*.exe`, `*.pdb`) in `deps/`, or regenerated benchmark scratch outputs (`target/aegis-hermes-rpc-baseline/`, `target/aegis-sota-baseline/`). For zero-recompilation cleanup, prune confirmed orphaned crates verified absent from `cargo metadata` (across workspace, `desktop/src-tauri`, `fuzz`, and `pocs`), crashed `*-working` incremental sessions (`>2h` with no running `rustc`), superseded duplicate incremental sessions (`>48h` when an active `<24h` session exists), and superseded test `.exe`/`.pdb` binaries (matched by `.fingerprint/` target kind); avoid pruning active-crate `*/build/` or library `.rlib`/`.rmeta` hashes in `deps/` unless disk pressure justifies rebuilding other feature/test profiles (`cargo check` vs `cargo nextest` vs `--features wasm-plugins`), and avoid running ambient non-3.14 Python interpreters that drop stale `.cpython-311.pyc` files.

---

## 7. Keeping This Briefing Accurate (Maintenance Trigger)

Update this document in the same change whenever you:

1. Accept a new ADR (`docs/adr/ADR-*.md`) or change layer/ownership boundaries (`L0`–`L3`).
2. Add, merge, remove, or rename a top-level subsystem, test root, or CI/governance gate.
3. Close or reopen an `NV-*` blocker in `not_verified_registry.json` or change default AESE/Lab enforcement modes.
4. Change pinned toolchains (`.python-version`, `rust-toolchain.toml`, PyO3/Wasmtime/Maturin versions) or Graphify workflow configuration (`.graphifyignore`).
