//! Deterministic, hash-bound multi-scale benchmark corpus generators for AEGIS-COGNITION.
//!
//! Every generator uses [`SplitMix64`] with unbiased Lemire range sampling and binds its
//! emitted artifacts to a [`DatasetManifest`] carrying both `BLAKE3-256` and `SHA-256`
//! digests across [`ScaleTier`] (`S = 1k`, `M = 10k`, `L = 100k`, `XL = 1M`).

pub mod adversarial;
pub mod envelopes;
pub mod graph;
pub mod payloads;
pub mod prng;
pub mod search;

pub use adversarial::{
    AdversarialCorpus, ArrivalProcessKind, ArrivalSchedule, DEFAULT_UTILIZATION_SWEEP,
    MalformedFrameCase, generate_adversarial_corpus, generate_mmpp_arrivals_ns,
    generate_poisson_arrivals_ns,
};
pub use envelopes::{AgentTraceEnvelope, DiffHunk, TraceSpan, generate_trace_envelopes};
pub use graph::{
    CodeGraphCorpus, GraphDegreeStats, GraphEdgeRecord, GraphNodeRecord, extract_repo_ast_graph,
    generate_scale_free_graph,
};
pub use payloads::{EntropyClass, PayloadRecord, generate_mixed_entropy_payloads};
pub use prng::{SplitMix64, hex_encode, manifest_from_chunks};
pub use search::{
    IrMetrics, MultilingualSearchCorpus, QrelJudgement, SearchDocument, SearchQuery,
    evaluate_ranking, generate_multilingual_search_corpus,
};

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

pub const DATASET_MANIFEST_SCHEMA_V3: &str = "aegis-bench-dataset-manifest-v3";

#[derive(Debug, Error)]
pub enum DatasetError {
    #[error("invalid scale tier: {0}")]
    InvalidScaleTier(String),
    #[error("invalid generator parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("I/O error while reading repository corpus: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonical multi-scale corpus tiers (`1k`, `10k`, `100k`, `1M` base records).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
pub enum ScaleTier {
    S,
    M,
    L,
    XL,
}

impl ScaleTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S => "S",
            Self::M => "M",
            Self::L => "L",
            Self::XL => "XL",
        }
    }

    /// Canonical base record count (`S=1_000`, `M=10_000`, `L=100_000`, `XL=1_000_000`).
    pub const fn record_count(self) -> usize {
        match self {
            Self::S => 1_000,
            Self::M => 10_000,
            Self::L => 100_000,
            Self::XL => 1_000_000,
        }
    }

    /// Bounded sample/query count appropriate for statistical latency runs at each tier.
    pub const fn query_count(self) -> usize {
        match self {
            Self::S => 64,
            Self::M => 128,
            Self::L => 256,
            Self::XL => 512,
        }
    }

    /// Bounded heavy-envelope batch count keeping serialization & storage memory bounded
    /// while scaling monotonically across tiers.
    pub const fn envelope_batch_count(self) -> usize {
        match self {
            Self::S => 256,
            Self::M => 2_048,
            Self::L => 16_384,
            Self::XL => 65_536,
        }
    }
}

impl fmt::Display for ScaleTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScaleTier {
    type Err = DatasetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "S" | "SMALL" => Ok(Self::S),
            "M" | "MEDIUM" => Ok(Self::M),
            "L" | "LARGE" => Ok(Self::L),
            "XL" | "XLARGE" => Ok(Self::XL),
            other => Err(DatasetError::InvalidScaleTier(other.to_string())),
        }
    }
}

/// Deterministic cryptographic manifest binding a generated corpus to exact digests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatasetManifest {
    pub schema: String,
    pub dataset_name: String,
    pub scale_tier: ScaleTier,
    pub seed: u64,
    pub record_count: usize,
    pub total_bytes: u64,
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub provenance: String,
}
