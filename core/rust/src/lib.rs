// The core exposes a compatibility-heavy proof/hash API and intentionally
// keeps several nested state-validation branches readable. Keep the pinned
// Clippy policy strict for new lint classes while documenting this bounded
// legacy allow-list explicitly.
#![allow(
    clippy::collapsible_if,
    clippy::len_without_is_empty,
    clippy::manual_range_contains,
    clippy::needless_question_mark,
    clippy::new_without_default,
    clippy::redundant_closure,
    clippy::redundant_pattern_matching,
    clippy::unnecessary_map_or,
    clippy::unnecessary_sort_by,
    clippy::too_many_arguments
)]

pub mod agent_coordination;
pub mod artifact_promotion;
pub mod auth_keeper;
pub mod bridge_mmap;
pub mod browser_witness;
pub mod circuit_breaker;
pub mod cli;
pub mod connections;
pub mod context;
pub mod conversations;
pub mod descriptor;
pub mod distributed;
pub mod eac;
pub mod evidence_index;
pub mod execution;
pub mod fast_worktree;
pub mod ffi;
pub mod goal_intake;
pub mod governance;
pub mod gt96;
pub mod guardrail;
pub mod harness;
pub mod hot_engine;
pub mod integrations;
pub mod ipc;
pub mod lab;
pub mod layout;
pub mod learning;
pub mod licensing;
pub mod llm;
pub mod memory;
pub mod message;
pub mod mvcc;
pub mod orchestrator;
pub mod physical;
pub mod placement;
pub mod policy;
pub mod protocol;
pub mod replay;
pub mod resource;
pub mod resource_platform;
pub mod runtime;
pub mod sac;
pub mod sandbox;
pub mod schema;
pub mod security;
pub mod shm;
pub mod skill_registry;
pub mod speculative;
pub mod task_ledger;
pub mod telemetry;
pub mod tool_gateway;
#[cfg(feature = "wasm-plugins")]
pub mod wasm_plugins;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_proptest_extended;

pub use cli::run as run_cli;

pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
}
