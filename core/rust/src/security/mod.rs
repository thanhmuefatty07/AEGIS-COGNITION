//! Security boundary primitives for AEGIS-COGNITION.
//!
//! Provides OS-native TOCTOU-safe file reading (`scan_read`), parent-owned
//! exclusive artifact promotion & sealing (`artifact_sealer`), plus `syn 2.0`-backed
//! Rust anti-toy benchmark linting and delta-scoped AST mutation (`bench_lint`).

pub mod artifact_sealer;
pub mod bench_lint;
pub mod scan_read;

pub use artifact_sealer::{
    ArtifactPromotionPolicy, ArtifactSealError, SealedArtifactBatch, SealedArtifactRecord,
    promote_scratch_artifact, promote_scratch_artifacts_batch, sha256_hex,
};
pub use bench_lint::{
    RustBenchLintFinding, RustDeltaMutant, RustMutantGenerationResult,
    generate_rust_delta_mutants_ast, lint_rust_bench_source_ast,
};
pub use scan_read::{
    DEFAULT_SCAN_READ_MAX_BYTES, MAX_SCAN_READ_CAP_BYTES, ScanReadError, ScanReadOptions,
    ScanReadResult, scan_read_beneath, scan_read_beneath_with_options,
};
