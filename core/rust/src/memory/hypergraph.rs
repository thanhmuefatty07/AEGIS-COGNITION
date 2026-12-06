//! Research-grade Memory Hypergraph Engine.
//!
//! Clean-room structural memory hypergraph combining entity deduplication
//! guards, Leiden/modularity clustering with low-cohesion re-split and Jaccard
//! community remapping, god-node / surprising-bridge / blast-radius analytics,
//! and AEGIS invariants: typed epistemic provenance (`Extracted` / `Inferred` /
//! `Ambiguous`), bi-temporal edge validity, AST/lifecycle survivor tie-breaking,
//! hybrid BM25 + `i8`-quantized vector + multi-seed Personalized PageRank
//! retrieval, and 30-day half-life `reflect` scoring.

use crate::memory::ast_extract::{
    FileManifestEntry, WorkspaceExtractReport, extract_workspace_incremental_with_paths,
    resolve_workspace_cross_file_edges_for_graph,
};
use crate::memory::csr_lsm::{CsrLsmEngine, CsrLsmError, TraversalScratch, dot_i8_64_simd};
use crate::memory::fidelity::{
    ExperientialReflectVerdict, HALF_LIFE_DEFAULT_DAYS, ReflectDisposition,
    compute_experiential_reflect_score,
};
use crate::memory::frame::EdgeProvenance;
use crate::memory::wire_agw2::{
    Agw2ClipStats, Agw2Edge, Agw2Graph, Agw2Hyperedge, Agw2Mode, Agw2Node, TokenCounter,
    Utf8ByteCeilingCounter, encode_agw2_with_counter,
};
use blake3::Hasher;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub fn utc_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(1)
        .max(1)
}

pub const LSH_THRESHOLD: f64 = 0.7;
pub const MINHASH_PERMUTATIONS: usize = 128;
const LSH_BANDS: usize = 16;
const LSH_ROWS_PER_BAND: usize = MINHASH_PERMUTATIONS / LSH_BANDS;
pub const ENTROPY_THRESHOLD: f64 = 2.5;
pub const SHORT_LABEL_MIN_CHARS: usize = 6;
pub const MERGE_THRESHOLD: f64 = 92.0;
pub const COMMUNITY_BOOST: f64 = 5.0;
pub const MIN_COMMUNITY_COHESION: f64 = 0.05;
pub const DEFAULT_MAX_COMMUNITY_SIZE: usize = 64;
pub const QUANTIZED_VECTOR_DIM: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HyperNodeKind {
    Symbol,
    File,
    Module,
    Concept,
    Memory,
    Session,
    Task,
    Evidence,
}

impl HyperNodeKind {
    pub fn is_file_anchored(self) -> bool {
        matches!(self, Self::Symbol | Self::File)
    }

    pub fn family_id(self) -> u8 {
        match self {
            Self::Symbol => 1,
            Self::File => 2,
            Self::Module => 3,
            Self::Concept | Self::Memory => 4,
            Self::Session => 5,
            Self::Task => 6,
            Self::Evidence => 7,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Symbol => "symbol",
            Self::File => "file",
            Self::Module => "module",
            Self::Concept => "concept",
            Self::Memory => "memory",
            Self::Session => "session",
            Self::Task => "task",
            Self::Evidence => "evidence",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HyperNode {
    pub node_id: u128,
    pub label: String,
    pub summary: String,
    pub kind: HyperNodeKind,
    pub source_file: Option<String>,
    pub ast_fingerprint: u64,
    pub lifecycle_rank: u8,
    pub is_synthetic: bool,
    pub community_id: Option<u32>,
    pub created_at_ms: u64,
    pub code_fingerprint: Option<u64>,
    pub quantized_embedding: Option<Vec<i8>>,
}

impl HyperNode {
    pub fn new(node_id: u128, label: impl Into<String>, kind: HyperNodeKind) -> Self {
        Self {
            node_id,
            label: label.into(),
            summary: String::new(),
            kind,
            source_file: None,
            ast_fingerprint: 0,
            lifecycle_rank: 1,
            is_synthetic: false,
            community_id: None,
            created_at_ms: 1,
            code_fingerprint: None,
            quantized_embedding: None,
        }
    }

    pub fn normalized_source_file(&self) -> Option<String> {
        self.source_file
            .as_deref()
            .map(normalize_repo_relative_path)
            .filter(|path| !path.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HyperEdge {
    pub hyperedge_id: u128,
    pub relation: String,
    pub sources: Vec<u128>,
    pub targets: Vec<u128>,
    pub provenance: EdgeProvenance,
    pub confidence: f32,
    pub weight: f32,
    pub valid_from_ms: u64,
    pub invalidated_at_ms: Option<u64>,
    pub code_fingerprint: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
}

impl HyperEdge {
    pub fn binary(
        hyperedge_id: u128,
        from_node: u128,
        to_node: u128,
        relation: impl Into<String>,
        provenance: EdgeProvenance,
        confidence: f32,
        weight: f32,
        valid_from_ms: u64,
    ) -> Self {
        Self {
            hyperedge_id,
            relation: relation.into(),
            sources: vec![from_node],
            targets: vec![to_node],
            provenance,
            confidence: confidence.clamp(0.0, 1.0),
            weight: weight.clamp(0.0, 1.0),
            valid_from_ms: valid_from_ms.max(1),
            invalidated_at_ms: None,
            code_fingerprint: None,
            source_location: None,
            source_revision: None,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.hyperedge_id > 0
            && !self.relation.trim().is_empty()
            && !self.sources.is_empty()
            && !self.targets.is_empty()
            && self.sources.iter().all(|&id| id > 0)
            && self.targets.iter().all(|&id| id > 0)
            && !(self.sources.len() == 1
                && self.targets.len() == 1
                && self.sources[0] == self.targets[0])
            && self.confidence.is_finite()
            && (0.0..=1.0).contains(&self.confidence)
            && self.weight.is_finite()
            && self.weight >= 0.0
            && self.valid_from_ms > 0
            && self
                .invalidated_at_ms
                .is_none_or(|inv| inv >= self.valid_from_ms)
    }

    pub fn is_active_at(&self, timestamp_ms: Option<u64>) -> bool {
        match timestamp_ms {
            Some(ts) => {
                ts >= self.valid_from_ms && self.invalidated_at_ms.is_none_or(|inv| ts < inv)
            }
            None => self.invalidated_at_ms.is_none(),
        }
    }

    pub fn effective_weight(&self) -> f32 {
        (self.weight * self.provenance.transition_multiplier(self.confidence)).clamp(0.0, 1.0)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeReflectRecord {
    pub supporting_outcomes: u32,
    pub contradicting_outcomes: u32,
    pub last_reflected_at_ms: u64,
    pub recorded_code_fingerprint: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DedupGuardConfig {
    pub enable_entropy_guard: bool,
    pub enable_short_label_guard: bool,
    pub enable_numeric_guard: bool,
    pub enable_variant_guard: bool,
    pub enable_token_swap_guard: bool,
    pub enable_crossfile_guard: bool,
    pub enable_community_boost: bool,
}

impl Default for DedupGuardConfig {
    fn default() -> Self {
        Self {
            enable_entropy_guard: true,
            enable_short_label_guard: true,
            enable_numeric_guard: true,
            enable_variant_guard: true,
            enable_token_swap_guard: true,
            enable_crossfile_guard: true,
            enable_community_boost: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DedupMergeReport {
    pub initial_node_count: usize,
    pub final_node_count: usize,
    pub merged_node_count: usize,
    pub candidate_pairs_evaluated: usize,
    pub canonical_remap: BTreeMap<u128, u128>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommunitySummary {
    pub community_id: u32,
    pub node_ids: Vec<u128>,
    pub internal_cohesion: f64,
    pub conductance: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GodNodeEntry {
    pub node_id: u128,
    pub label: String,
    pub kind: HyperNodeKind,
    pub weighted_degree: f64,
    pub bridged_communities: usize,
    pub incident_hyperedges: usize,
    pub hub_score: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SurprisingConnectionEntry {
    pub hyperedge_id: u128,
    pub from_node: u128,
    pub to_node: u128,
    pub relation: String,
    pub provenance: EdgeProvenance,
    pub from_community: Option<u32>,
    pub to_community: Option<u32>,
    pub surprise_score: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AffectedNodeEntry {
    pub node_id: u128,
    pub label: String,
    pub kind: HyperNodeKind,
    pub source_file: Option<String>,
    pub hop_distance: u8,
    pub impact_score: f64,
    pub via_relation: String,
    pub via_provenance: EdgeProvenance,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HypergraphDiff {
    pub added_nodes: Vec<u128>,
    pub removed_nodes: Vec<u128>,
    pub modified_nodes: Vec<u128>,
    pub added_edges: Vec<u128>,
    pub removed_edges: Vec<u128>,
    pub invalidated_edges: Vec<u128>,
    pub community_stability_jaccard: f64,
    pub diff_digest: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum RetrievalTierOrigin {
    HotLexicalBm25,
    WarmGraphPpr,
    ColdVectorQuantized,
    HybridFused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RetrievalAblationConfig {
    pub enable_bm25: bool,
    pub enable_vector: bool,
    pub enable_ppr: bool,
    pub enable_reflect: bool,
}

impl Default for RetrievalAblationConfig {
    fn default() -> Self {
        Self {
            enable_bm25: true,
            enable_vector: true,
            enable_ppr: true,
            enable_reflect: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HybridRetrievalHit {
    pub node_id: u128,
    pub label: String,
    pub kind: HyperNodeKind,
    pub origin_tier: RetrievalTierOrigin,
    pub fused_score: f64,
    pub bm25_score: f64,
    pub vector_score: f64,
    pub ppr_score: f64,
    pub reflect_disposition: ReflectDisposition,
}

#[inline]
fn is_already_normalized_rel_path(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s.contains('\\')
        && !s.starts_with('/')
        && !s.starts_with("./")
        && !s.ends_with('/')
        && !s.ends_with("/.")
        && !s.contains("//")
        && !s.contains("/./")
        && s != "."
}

pub fn normalize_repo_relative_path(raw: &str) -> String {
    if is_already_normalized_rel_path(raw) {
        return raw.to_string();
    }
    let unified = raw.trim().replace('\\', "/");
    let stripped = unified.strip_prefix("./").unwrap_or(&unified);
    let mut parts = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        parts.push(segment);
    }
    parts.join("/")
}

/// Stage 1: Unicode `NFKC` + combining-mark-preserving (`M*`) + camelCase-aware normalization.
pub fn normalize_entity_label(raw: &str) -> String {
    let nfkc: String = raw.nfkc().collect();
    let chars: Vec<char> = nfkc.chars().collect();
    let mut expanded = String::with_capacity(nfkc.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        if idx > 0 && ch.is_uppercase() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(|c| c.is_lowercase());
            if prev.is_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_uppercase() && next_is_lower)
            {
                expanded.push(' ');
            }
        }
        if ch.is_alphanumeric() || is_combining_mark(ch) {
            for lower in ch.to_lowercase() {
                expanded.push(lower);
            }
        } else {
            expanded.push(' ');
        }
    }
    expanded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Stage 4: Shannon character entropy in bits per character.
pub fn shannon_char_entropy(normalized: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut total = 0usize;
    for ch in normalized.chars().filter(|c| !c.is_whitespace()) {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total <= 1 {
        return 0.0;
    }
    let inv_total = 1.0 / (total as f64);
    let mut entropy = 0.0f64;
    for count in counts.values() {
        let p = (*count as f64) * inv_total;
        entropy -= p * p.log2();
    }
    entropy
}

/// Stage 5: Short-label guard (`< 6` non-space characters cannot fuzzy-merge).
pub fn short_label_blocked(norm_a: &str, norm_b: &str) -> bool {
    if norm_a == norm_b {
        return false;
    }
    let len_a = norm_a.chars().filter(|c| !c.is_whitespace()).count();
    let len_b = norm_b.chars().filter(|c| !c.is_whitespace()).count();
    len_a < SHORT_LABEL_MIN_CHARS || len_b < SHORT_LABEL_MIN_CHARS
}

fn extract_numeric_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            let trimmed = current.trim_start_matches('0');
            out.push(if trimmed.is_empty() {
                "0".to_owned()
            } else {
                trimmed.to_owned()
            });
            current.clear();
        }
    }
    if !current.is_empty() {
        let trimmed = current.trim_start_matches('0');
        out.push(if trimmed.is_empty() {
            "0".to_owned()
        } else {
            trimmed.to_owned()
        });
    }
    out
}

/// Stage 6: Numeric token divergence guard (`v1` vs `v2`, `sha256` vs `sha512`, `stage_1` vs `stage_2`).
pub fn numeric_tokens_differ(norm_a: &str, norm_b: &str) -> bool {
    let nums_a = extract_numeric_tokens(norm_a);
    let nums_b = extract_numeric_tokens(norm_b);
    if nums_a.is_empty() && nums_b.is_empty() {
        return false;
    }
    nums_a != nums_b
}

const VARIANT_ANTONYM_PAIRS: &[(&str, &str)] = &[
    ("read", "write"),
    ("reader", "writer"),
    ("encode", "decode"),
    ("encoder", "decoder"),
    ("serialize", "deserialize"),
    ("pack", "unpack"),
    ("push", "pop"),
    ("enqueue", "dequeue"),
    ("send", "recv"),
    ("sender", "receiver"),
    ("inbound", "outbound"),
    ("input", "output"),
    ("request", "response"),
    ("client", "server"),
    ("source", "target"),
    ("caller", "callee"),
    ("from", "to"),
    ("lock", "unlock"),
    ("acquire", "release"),
    ("allow", "deny"),
    ("accept", "reject"),
    ("enable", "disable"),
    ("enabled", "disabled"),
    ("start", "stop"),
    ("open", "close"),
    ("min", "max"),
    ("pre", "post"),
    ("before", "after"),
    ("hot", "cold"),
    ("sync", "async"),
    ("local", "remote"),
    ("public", "private"),
    ("mutable", "immutable"),
    ("true", "false"),
    ("left", "right"),
    ("up", "down"),
];

/// Stage 7: Directional / antonym / variant pair guard.
pub fn is_variant_pair(norm_a: &str, norm_b: &str) -> bool {
    let tokens_a: BTreeSet<&str> = norm_a.split_whitespace().collect();
    let tokens_b: BTreeSet<&str> = norm_b.split_whitespace().collect();
    let only_a: BTreeSet<&str> = tokens_a.difference(&tokens_b).copied().collect();
    let only_b: BTreeSet<&str> = tokens_b.difference(&tokens_a).copied().collect();
    if only_a.is_empty() || only_b.is_empty() {
        return false;
    }
    for &(left, right) in VARIANT_ANTONYM_PAIRS {
        if (only_a.contains(left) && only_b.contains(right))
            || (only_a.contains(right) && only_b.contains(left))
        {
            return true;
        }
    }
    false
}

fn is_stop_connector(token: &str) -> bool {
    matches!(
        token,
        "a" | "an" | "the" | "of" | "for" | "in" | "on" | "by" | "with" | "and" | "or"
    )
}

/// Stage 8: Content-token swap guard (`memory_to_file` vs `file_to_memory`).
pub fn content_token_swap(norm_a: &str, norm_b: &str) -> bool {
    if norm_a == norm_b {
        return false;
    }
    let toks_a: Vec<&str> = norm_a
        .split_whitespace()
        .filter(|t| !is_stop_connector(t))
        .collect();
    let toks_b: Vec<&str> = norm_b
        .split_whitespace()
        .filter(|t| !is_stop_connector(t))
        .collect();
    if toks_a.len() < 2 || toks_b.len() < 2 {
        return false;
    }
    let set_a: BTreeSet<&str> = toks_a.iter().copied().collect();
    let set_b: BTreeSet<&str> = toks_b.iter().copied().collect();
    let shared: BTreeSet<&str> = set_a.intersection(&set_b).copied().collect();
    if shared.len() < 2 {
        return false;
    }
    let order_a: Vec<&str> = toks_a.into_iter().filter(|t| shared.contains(t)).collect();
    let order_b: Vec<&str> = toks_b.into_iter().filter(|t| shared.contains(t)).collect();
    order_a != order_b
}

/// Stage 9: Cross-file file-anchored symbol guard.
pub fn crossfile_fileanchored_blocked(node_a: &HyperNode, node_b: &HyperNode) -> bool {
    if !node_a.kind.is_file_anchored() || !node_b.kind.is_file_anchored() {
        return false;
    }
    match (
        node_a.normalized_source_file(),
        node_b.normalized_source_file(),
    ) {
        (Some(file_a), Some(file_b)) => file_a != file_b,
        _ => false,
    }
}

/// Stage 10: Jaro-Winkler similarity scaled to `[0.0, 100.0]`.
pub fn jaro_winkler_score_100(a: &str, b: &str) -> f64 {
    if a == b {
        return 100.0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let len_a = a_chars.len();
    let len_b = b_chars.len();
    if len_a == 0 || len_b == 0 {
        return 0.0;
    }
    let match_distance = (len_a.max(len_b) / 2).saturating_sub(1);
    let mut a_matched = vec![false; len_a];
    let mut b_matched = vec![false; len_b];
    let mut matches = 0usize;

    for i in 0..len_a {
        let start = i.saturating_sub(match_distance);
        let end = (i + match_distance + 1).min(len_b);
        for j in start..end {
            if !b_matched[j] && a_chars[i] == b_chars[j] {
                a_matched[i] = true;
                b_matched[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return 0.0;
    }
    let mut transpositions = 0usize;
    let mut k = 0usize;
    for i in 0..len_a {
        if !a_matched[i] {
            continue;
        }
        while !b_matched[k] {
            k += 1;
        }
        if a_chars[i] != b_chars[k] {
            transpositions += 1;
        }
        k += 1;
    }
    let m = matches as f64;
    let jaro =
        (m / (len_a as f64) + m / (len_b as f64) + (m - (transpositions as f64) / 2.0) / m) / 3.0;
    let prefix = a_chars
        .iter()
        .zip(b_chars.iter())
        .take(4)
        .take_while(|(ca, cb)| ca == cb)
        .count() as f64;
    (jaro + prefix * 0.1 * (1.0 - jaro)).clamp(0.0, 1.0) * 100.0
}

fn char_shingles_3(normalized: &str) -> Vec<String> {
    let padded = format!("^{normalized}$");
    let chars: Vec<char> = padded.chars().collect();
    if chars.len() <= 3 {
        return vec![padded];
    }
    let mut shingles = Vec::with_capacity(chars.len() - 2);
    for window in chars.windows(3) {
        let mut s = String::with_capacity(6);
        for &c in window {
            s.push(c);
        }
        shingles.push(s);
    }
    shingles.sort_unstable();
    shingles.dedup();
    shingles
}

fn compute_minhash_signature(normalized: &str) -> [u64; MINHASH_PERMUTATIONS] {
    let shingles = char_shingles_3(normalized);
    let mut sig = [u64::MAX; MINHASH_PERMUTATIONS];
    for shingle in &shingles {
        let bytes = shingle.as_bytes();
        for (perm, slot) in sig.iter_mut().enumerate() {
            let h = xxh3_64_with_seed(bytes, (perm as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            if h < *slot {
                *slot = h;
            }
        }
    }
    sig
}

fn minhash_jaccard_estimate(
    sig_a: &[u64; MINHASH_PERMUTATIONS],
    sig_b: &[u64; MINHASH_PERMUTATIONS],
) -> f64 {
    let equal = sig_a
        .iter()
        .zip(sig_b.iter())
        .filter(|(a, b)| a == b)
        .count();
    (equal as f64) / (MINHASH_PERMUTATIONS as f64)
}

pub fn deterministic_quantized_embedding(text: &str) -> Vec<i8> {
    let normalized = normalize_entity_label(text);
    let mut accum = [0i32; QUANTIZED_VECTOR_DIM];
    for token in normalized.split_whitespace() {
        let h1 = xxh3_64_with_seed(token.as_bytes(), 0xA361_5EED_0001);
        let h2 = xxh3_64_with_seed(token.as_bytes(), 0xA361_5EED_0002);
        let dim1 = (h1 as usize) % QUANTIZED_VECTOR_DIM;
        let sign1 = if (h1 >> 63) == 0 { 16 } else { -16 };
        accum[dim1] += sign1;
        let dim2 = (h2 as usize) % QUANTIZED_VECTOR_DIM;
        let sign2 = if (h2 >> 63) == 0 { 8 } else { -8 };
        accum[dim2] += sign2;
    }
    let mut chars: Vec<char> = Vec::with_capacity(normalized.len() + 2);
    chars.push('^');
    chars.extend(normalized.chars());
    chars.push('$');
    let mut buf = [0u8; 12];
    if chars.len() <= 3 {
        let mut len = 0usize;
        for &c in &chars {
            len += c.encode_utf8(&mut buf[len..]).len();
        }
        let h = xxh3_64_with_seed(&buf[..len], 0xA361_5EED_0003);
        let dim = (h as usize) % QUANTIZED_VECTOR_DIM;
        let sign = if (h >> 63) == 0 { 3 } else { -3 };
        accum[dim] += sign;
    } else {
        let mut shingles: Vec<[char; 3]> = chars.windows(3).map(|w| [w[0], w[1], w[2]]).collect();
        shingles.sort_unstable();
        shingles.dedup();
        for [c0, c1, c2] in shingles {
            let l0 = c0.encode_utf8(&mut buf[..]).len();
            let l1 = c1.encode_utf8(&mut buf[l0..]).len();
            let l2 = c2.encode_utf8(&mut buf[l0 + l1..]).len();
            let h = xxh3_64_with_seed(&buf[..l0 + l1 + l2], 0xA361_5EED_0003);
            let dim = (h as usize) % QUANTIZED_VECTOR_DIM;
            let sign = if (h >> 63) == 0 { 3 } else { -3 };
            accum[dim] += sign;
        }
    }
    let max_abs = accum.iter().map(|v| v.abs()).max().unwrap_or(1).max(1);
    accum
        .iter()
        .map(|&v| ((v * 127) / max_abs).clamp(-127, 127) as i8)
        .collect()
}

fn dot_i8_i64(a: &[i8], b: &[i8]) -> i64 {
    a.chunks(65_536)
        .zip(b.chunks(65_536))
        .map(|(ca, cb)| i64::from(aegis_accel_kernels::dot_i8(ca, cb)))
        .sum()
}

fn quantized_cosine_similarity(a: &[i8], b: &[i8]) -> f64 {
    if let (Ok(va), Ok(vb)) = (
        <&[i8; QUANTIZED_VECTOR_DIM]>::try_from(a),
        <&[i8; QUANTIZED_VECTOR_DIM]>::try_from(b),
    ) {
        let dot = dot_i8_64_simd(va, vb) as f64;
        let norm_a = dot_i8_64_simd(va, va) as f64;
        let norm_b = dot_i8_64_simd(vb, vb) as f64;
        if norm_a <= 0.0 || norm_b <= 0.0 {
            return 0.0;
        }
        return (dot / (norm_a.sqrt() * norm_b.sqrt())).clamp(-1.0, 1.0);
    }
    let len = a.len().min(b.len());
    if len == 0 {
        return 0.0;
    }
    let sa = &a[..len];
    let sb = &b[..len];
    let dot = dot_i8_i64(sa, sb);
    let norm_a = dot_i8_i64(sa, sa);
    let norm_b = dot_i8_i64(sb, sb);
    if norm_a == 0 || norm_b == 0 {
        return 0.0;
    }
    ((dot as f64) / ((norm_a as f64).sqrt() * (norm_b as f64).sqrt())).clamp(-1.0, 1.0)
}

struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let grand = self.parent[self.parent[x]];
            self.parent[x] = grand;
            x = grand;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            if ra < rb {
                self.parent[rb] = ra;
            } else {
                self.parent[ra] = rb;
            }
        }
    }
}

fn push_unique_str_id(map: &mut HashMap<String, Vec<u128>>, key: String, id: u128) {
    let entry = map.entry(key).or_default();
    if !entry.contains(&id) {
        entry.push(id);
    }
}

fn push_unique_u128_id(map: &mut HashMap<u128, Vec<u128>>, key: u128, id: u128) {
    let entry = map.entry(key).or_default();
    if !entry.contains(&id) {
        entry.push(id);
    }
}

fn remove_str_index_id(map: &mut HashMap<String, Vec<u128>>, key: &str, id: u128) {
    if let Some(list) = map.get_mut(key) {
        if let Some(pos) = list.iter().position(|&x| x == id) {
            list.swap_remove(pos);
        }
        if list.is_empty() {
            map.remove(key);
        }
    }
}

fn remove_u128_index_id(map: &mut HashMap<u128, Vec<u128>>, key: u128, id: u128) {
    if let Some(list) = map.get_mut(&key) {
        if let Some(pos) = list.iter().position(|&x| x == id) {
            list.swap_remove(pos);
        }
        if list.is_empty() {
            map.remove(&key);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryHypergraph {
    nodes: BTreeMap<u128, HyperNode>,
    hyperedges: BTreeMap<u128, HyperEdge>,
    reflect_records: BTreeMap<u128, NodeReflectRecord>,
    #[serde(default)]
    dead_ends: BTreeMap<(u64, u128), u64>,
    #[serde(skip)]
    indexes_built: bool,
    #[serde(skip)]
    file_to_nodes: HashMap<String, Vec<u128>>,
    #[serde(skip)]
    node_out_edges: HashMap<u128, Vec<u128>>,
    #[serde(skip)]
    node_in_edges: HashMap<u128, Vec<u128>>,
    #[serde(skip)]
    symbol_name_to_ids: HashMap<String, Vec<u128>>,
    #[serde(skip)]
    file_key_to_ids: HashMap<String, Vec<u128>>,
}

impl Default for MemoryHypergraph {
    fn default() -> Self {
        Self {
            nodes: BTreeMap::new(),
            hyperedges: BTreeMap::new(),
            reflect_records: BTreeMap::new(),
            dead_ends: BTreeMap::new(),
            indexes_built: true,
            file_to_nodes: HashMap::new(),
            node_out_edges: HashMap::new(),
            node_in_edges: HashMap::new(),
            symbol_name_to_ids: HashMap::new(),
            file_key_to_ids: HashMap::new(),
        }
    }
}

impl MemoryHypergraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_indexes(&self) -> bool {
        self.indexes_built
    }

    fn index_node_entry(
        file_to_nodes: &mut HashMap<String, Vec<u128>>,
        symbol_name_to_ids: &mut HashMap<String, Vec<u128>>,
        file_key_to_ids: &mut HashMap<String, Vec<u128>>,
        node: &HyperNode,
    ) {
        let nid = node.node_id;
        let norm_sf = node.normalized_source_file();
        if let Some(ref sf) = norm_sf {
            push_unique_str_id(file_to_nodes, sf.clone(), nid);
        }
        match node.kind {
            HyperNodeKind::File => {
                if let Some(ref sf) = norm_sf {
                    let stem = Path::new(sf)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if !stem.is_empty() && stem != "mod" && stem != "__init__" && stem != "index" {
                        push_unique_str_id(file_key_to_ids, stem.to_string(), nid);
                    }
                    let mod_key = sf
                        .trim_end_matches(".rs")
                        .trim_end_matches(".py")
                        .trim_end_matches(".ts")
                        .trim_end_matches(".tsx")
                        .trim_end_matches(".js")
                        .trim_end_matches(".jsx")
                        .replace('/', ".");
                    if !mod_key.is_empty() {
                        push_unique_str_id(file_key_to_ids, mod_key, nid);
                    }
                }
            }
            HyperNodeKind::Symbol => {
                push_unique_str_id(symbol_name_to_ids, node.label.clone(), nid);
                if let Some(short) = node
                    .label
                    .rsplit("::")
                    .next()
                    .and_then(|s| s.rsplit('.').next())
                    .filter(|s| *s != node.label)
                {
                    push_unique_str_id(symbol_name_to_ids, short.to_string(), nid);
                }
            }
            _ => {}
        }
    }

    fn unindex_node_entry(
        file_to_nodes: &mut HashMap<String, Vec<u128>>,
        symbol_name_to_ids: &mut HashMap<String, Vec<u128>>,
        file_key_to_ids: &mut HashMap<String, Vec<u128>>,
        node: &HyperNode,
    ) {
        let nid = node.node_id;
        let norm_sf = node.normalized_source_file();
        if let Some(ref sf) = norm_sf {
            remove_str_index_id(file_to_nodes, sf, nid);
        }
        match node.kind {
            HyperNodeKind::File => {
                if let Some(ref sf) = norm_sf {
                    let stem = Path::new(sf)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if !stem.is_empty() && stem != "mod" && stem != "__init__" && stem != "index" {
                        remove_str_index_id(file_key_to_ids, stem, nid);
                    }
                    let mod_key = sf
                        .trim_end_matches(".rs")
                        .trim_end_matches(".py")
                        .trim_end_matches(".ts")
                        .trim_end_matches(".tsx")
                        .trim_end_matches(".js")
                        .trim_end_matches(".jsx")
                        .replace('/', ".");
                    if !mod_key.is_empty() {
                        remove_str_index_id(file_key_to_ids, &mod_key, nid);
                    }
                }
            }
            HyperNodeKind::Symbol => {
                remove_str_index_id(symbol_name_to_ids, &node.label, nid);
                if let Some(short) = node
                    .label
                    .rsplit("::")
                    .next()
                    .and_then(|s| s.rsplit('.').next())
                    .filter(|s| *s != node.label)
                {
                    remove_str_index_id(symbol_name_to_ids, short, nid);
                }
            }
            _ => {}
        }
    }

    fn index_edge_entry(
        node_out_edges: &mut HashMap<u128, Vec<u128>>,
        node_in_edges: &mut HashMap<u128, Vec<u128>>,
        edge: &HyperEdge,
    ) {
        let eid = edge.hyperedge_id;
        for &s in &edge.sources {
            push_unique_u128_id(node_out_edges, s, eid);
        }
        for &t in &edge.targets {
            push_unique_u128_id(node_in_edges, t, eid);
        }
    }

    fn unindex_edge_entry(
        node_out_edges: &mut HashMap<u128, Vec<u128>>,
        node_in_edges: &mut HashMap<u128, Vec<u128>>,
        edge: &HyperEdge,
    ) {
        let eid = edge.hyperedge_id;
        for &s in &edge.sources {
            remove_u128_index_id(node_out_edges, s, eid);
        }
        for &t in &edge.targets {
            remove_u128_index_id(node_in_edges, t, eid);
        }
    }

    pub fn rebuild_indexes(&mut self) {
        self.file_to_nodes.clear();
        self.node_out_edges.clear();
        self.node_in_edges.clear();
        self.symbol_name_to_ids.clear();
        self.file_key_to_ids.clear();
        for node in self.nodes.values() {
            Self::index_node_entry(
                &mut self.file_to_nodes,
                &mut self.symbol_name_to_ids,
                &mut self.file_key_to_ids,
                node,
            );
        }
        for edge in self.hyperedges.values() {
            Self::index_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, edge);
        }
        self.indexes_built = true;
    }

    fn ensure_indexes(&mut self) {
        if !self.indexes_built {
            self.rebuild_indexes();
        }
    }

    pub fn node_ids_for_file(&self, file_path: &str) -> Option<&[u128]> {
        if !self.indexes_built {
            return None;
        }
        if is_already_normalized_rel_path(file_path) {
            self.file_to_nodes.get(file_path).map(Vec::as_slice)
        } else {
            let norm = normalize_repo_relative_path(file_path);
            self.file_to_nodes.get(&norm).map(Vec::as_slice)
        }
    }

    pub fn outgoing_edge_ids_for_nodes(&self, node_ids: &HashSet<u128>) -> Option<Vec<u128>> {
        if !self.indexes_built {
            return None;
        }
        let mut out = Vec::new();
        for &nid in node_ids {
            if let Some(edges) = self.node_out_edges.get(&nid) {
                out.extend_from_slice(edges);
            }
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    pub fn symbol_ids_by_name(&self, name: &str) -> Option<&[u128]> {
        if !self.indexes_built {
            return None;
        }
        self.symbol_name_to_ids.get(name).map(Vec::as_slice)
    }

    pub fn file_ids_by_key(&self, key: &str) -> Option<&[u128]> {
        if !self.indexes_built {
            return None;
        }
        self.file_key_to_ids.get(key).map(Vec::as_slice)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn hyperedge_count(&self) -> usize {
        self.hyperedges.len()
    }

    pub fn get_node(&self, node_id: u128) -> Option<&HyperNode> {
        self.nodes.get(&node_id)
    }

    pub fn get_hyperedge(&self, hyperedge_id: u128) -> Option<&HyperEdge> {
        self.hyperedges.get(&hyperedge_id)
    }

    pub fn nodes(&self) -> &BTreeMap<u128, HyperNode> {
        &self.nodes
    }

    pub fn hyperedges(&self) -> &BTreeMap<u128, HyperEdge> {
        &self.hyperedges
    }

    pub fn reflect_records(&self) -> &BTreeMap<u128, NodeReflectRecord> {
        &self.reflect_records
    }

    pub fn set_reflect_record(
        &mut self,
        node_id: u128,
        record: NodeReflectRecord,
    ) -> Result<(), &'static str> {
        if !self.nodes.contains_key(&node_id) {
            return Err("cannot reflect on missing hypernode");
        }
        self.reflect_records.insert(node_id, record);
        Ok(())
    }

    pub fn upsert_node(&mut self, mut node: HyperNode) -> Result<(), &'static str> {
        if node.node_id == 0 || node.label.trim().is_empty() {
            return Err("invalid hypernode identity or empty label");
        }
        if !self.indexes_built {
            self.rebuild_indexes();
        }
        if node.quantized_embedding.is_none() {
            let text = if node.summary.is_empty() {
                node.label.clone()
            } else {
                format!("{} {}", node.label, node.summary)
            };
            node.quantized_embedding = Some(deterministic_quantized_embedding(&text));
        }
        if let Some(existing) = self.nodes.get_mut(&node.node_id) {
            let key_changed = existing.label != node.label
                || (node.source_file.is_some() && existing.source_file != node.source_file);
            if key_changed {
                Self::unindex_node_entry(
                    &mut self.file_to_nodes,
                    &mut self.symbol_name_to_ids,
                    &mut self.file_key_to_ids,
                    existing,
                );
            }
            existing.lifecycle_rank = existing.lifecycle_rank.max(node.lifecycle_rank);
            if node.ast_fingerprint != 0 {
                existing.ast_fingerprint = node.ast_fingerprint;
            }
            if !node.summary.is_empty() {
                existing.summary = node.summary;
            }
            if node.source_file.is_some() {
                existing.source_file = node.source_file;
            }
            if node.code_fingerprint.is_some() {
                existing.code_fingerprint = node.code_fingerprint;
            }
            if node.community_id.is_some() {
                existing.community_id = node.community_id;
            }
            existing.label = node.label;
            existing.quantized_embedding = node.quantized_embedding;
            if key_changed {
                Self::index_node_entry(
                    &mut self.file_to_nodes,
                    &mut self.symbol_name_to_ids,
                    &mut self.file_key_to_ids,
                    existing,
                );
            }
        } else {
            Self::index_node_entry(
                &mut self.file_to_nodes,
                &mut self.symbol_name_to_ids,
                &mut self.file_key_to_ids,
                &node,
            );
            self.nodes.insert(node.node_id, node);
        }
        Ok(())
    }

    pub fn upsert_hyperedge(&mut self, edge: HyperEdge) -> Result<(), &'static str> {
        if !edge.is_valid() {
            return Err("invalid hyperedge");
        }
        if !self.indexes_built {
            self.rebuild_indexes();
        }
        for endpoint in edge.sources.iter().chain(edge.targets.iter()) {
            if !self.nodes.contains_key(endpoint) {
                return Err("hyperedge references missing node");
            }
        }
        if let Some(existing) = self.hyperedges.get_mut(&edge.hyperedge_id) {
            existing.weight = existing.weight.max(edge.weight).clamp(0.0, 1.0);
            existing.confidence = existing.confidence.max(edge.confidence).clamp(0.0, 1.0);
            if edge.provenance < existing.provenance {
                existing.provenance = edge.provenance;
            }
            existing.invalidated_at_ms = edge.invalidated_at_ms;
            existing.code_fingerprint = edge.code_fingerprint.or(existing.code_fingerprint);
        } else {
            Self::index_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, &edge);
            self.hyperedges.insert(edge.hyperedge_id, edge);
        }
        Ok(())
    }

    pub fn invalidate_hyperedge(
        &mut self,
        hyperedge_id: u128,
        invalidated_at_ms: u64,
    ) -> Result<bool, &'static str> {
        let Some(edge) = self.hyperedges.get_mut(&hyperedge_id) else {
            return Ok(false);
        };
        if invalidated_at_ms < edge.valid_from_ms {
            return Err("invalidation timestamp precedes valid_from_ms");
        }
        edge.invalidated_at_ms = Some(invalidated_at_ms);
        Ok(true)
    }

    pub fn dead_ends(&self) -> &BTreeMap<(u64, u128), u64> {
        &self.dead_ends
    }

    pub fn set_dead_end_raw(&mut self, query_hash: u64, node_id: u128, observed_at_ms: u64) {
        if self.nodes.contains_key(&node_id) {
            self.dead_ends
                .insert((query_hash, node_id), observed_at_ms.max(1));
        }
    }

    pub fn remove_node(&mut self, node_id: u128) -> bool {
        self.ensure_indexes();
        let Some(node) = self.nodes.remove(&node_id) else {
            return false;
        };
        Self::unindex_node_entry(
            &mut self.file_to_nodes,
            &mut self.symbol_name_to_ids,
            &mut self.file_key_to_ids,
            &node,
        );
        self.reflect_records.remove(&node_id);
        if !self.dead_ends.is_empty() {
            self.dead_ends.retain(|&(_, nid), _| nid != node_id);
        }
        let mut incident = Vec::new();
        if let Some(out) = self.node_out_edges.remove(&node_id) {
            incident.extend(out);
        }
        if let Some(inc) = self.node_in_edges.remove(&node_id) {
            incident.extend(inc);
        }
        for eid in incident {
            if let Some(edge) = self.hyperedges.remove(&eid) {
                Self::unindex_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, &edge);
            }
        }
        true
    }

    pub fn remove_hyperedge(&mut self, hyperedge_id: u128) -> bool {
        self.ensure_indexes();
        let Some(edge) = self.hyperedges.remove(&hyperedge_id) else {
            return false;
        };
        Self::unindex_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, &edge);
        true
    }

    pub fn dead_end_query_hash(query: &str) -> u64 {
        xxh3_64_with_seed(normalize_entity_label(query).as_bytes(), 0xDEAD_E4D1)
    }

    pub fn record_dead_end(
        &mut self,
        query: &str,
        node_id: u128,
        observed_at_ms: u64,
    ) -> Result<(), &'static str> {
        if !self.nodes.contains_key(&node_id) {
            return Err("cannot mark dead_end on missing hypernode");
        }
        let qh = Self::dead_end_query_hash(query);
        self.dead_ends.insert((qh, node_id), observed_at_ms.max(1));
        Ok(())
    }

    #[inline]
    pub fn is_dead_end_for_query_hash(&self, query_hash: u64, node_id: u128, now_ms: u64) -> bool {
        if self.dead_ends.is_empty() {
            return false;
        }
        let Some(&recorded_ms) = self.dead_ends.get(&(query_hash, node_id)) else {
            return false;
        };
        let elapsed_days = (now_ms.saturating_sub(recorded_ms) as f64) / 86_400_000.0;
        elapsed_days <= HALF_LIFE_DEFAULT_DAYS * 2.0
    }

    pub fn is_dead_end_for_query(&self, query: &str, node_id: u128, now_ms: u64) -> bool {
        if self.dead_ends.is_empty() {
            return false;
        }
        let qh = Self::dead_end_query_hash(query);
        self.is_dead_end_for_query_hash(qh, node_id, now_ms)
    }

    pub fn remove_nodes_for_file(&mut self, file_path: &str) -> Vec<u128> {
        self.ensure_indexes();
        let norm = normalize_repo_relative_path(file_path);
        let mut removed: Vec<u128> = self.file_to_nodes.get(&norm).cloned().unwrap_or_default();
        removed.sort_unstable();
        if removed.is_empty() {
            return removed;
        }
        let mut incident_edges: Vec<u128> = Vec::new();
        for &id in &removed {
            if let Some(node) = self.nodes.remove(&id) {
                Self::unindex_node_entry(
                    &mut self.file_to_nodes,
                    &mut self.symbol_name_to_ids,
                    &mut self.file_key_to_ids,
                    &node,
                );
            }
            self.reflect_records.remove(&id);
            if let Some(out) = self.node_out_edges.remove(&id) {
                incident_edges.extend(out);
            }
            if let Some(inc) = self.node_in_edges.remove(&id) {
                incident_edges.extend(inc);
            }
        }
        for eid in incident_edges {
            if let Some(edge) = self.hyperedges.remove(&eid) {
                Self::unindex_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, &edge);
            }
        }
        if !self.dead_ends.is_empty() {
            let removed_set: HashSet<u128> = removed.iter().copied().collect();
            self.dead_ends
                .retain(|&(_, nid), _| !removed_set.contains(&nid));
        }
        removed
    }

    /// Incrementally replace symbols/edges belonging to `file_path` while PRESERVING
    /// incoming cross-file edges and reflection history on surviving `node_id`s.
    pub fn replace_file_subgraph(
        &mut self,
        file_path: &str,
        new_nodes: &[HyperNode],
        new_edges: &[HyperEdge],
    ) -> Result<(), &'static str> {
        self.ensure_indexes();
        let norm = normalize_repo_relative_path(file_path);
        let new_ids: HashSet<u128> = new_nodes.iter().map(|n| n.node_id).collect();
        let old_file_ids: Vec<u128> = self.file_to_nodes.get(&norm).cloned().unwrap_or_default();
        let deleted_ids: Vec<u128> = old_file_ids
            .iter()
            .copied()
            .filter(|id| !new_ids.contains(id))
            .collect();

        // Remove edges originating in `file_path` (will be replaced by `new_edges`) and edges
        // pointing to deleted nodes, while PRESERVING incoming cross-file edges onto surviving nodes!
        let mut edges_to_remove: Vec<u128> = Vec::new();
        for &id in &old_file_ids {
            if let Some(out) = self.node_out_edges.get(&id) {
                edges_to_remove.extend_from_slice(out);
            }
        }
        for &id in &deleted_ids {
            if let Some(inc) = self.node_in_edges.get(&id) {
                edges_to_remove.extend_from_slice(inc);
            }
        }
        for eid in edges_to_remove {
            if let Some(edge) = self.hyperedges.remove(&eid) {
                Self::unindex_edge_entry(&mut self.node_out_edges, &mut self.node_in_edges, &edge);
            }
        }

        for &id in &deleted_ids {
            if let Some(node) = self.nodes.remove(&id) {
                Self::unindex_node_entry(
                    &mut self.file_to_nodes,
                    &mut self.symbol_name_to_ids,
                    &mut self.file_key_to_ids,
                    &node,
                );
            }
            self.reflect_records.remove(&id);
            self.node_out_edges.remove(&id);
            self.node_in_edges.remove(&id);
        }
        if !deleted_ids.is_empty() && !self.dead_ends.is_empty() {
            let deleted_set: HashSet<u128> = deleted_ids.iter().copied().collect();
            self.dead_ends
                .retain(|&(_, nid), _| !deleted_set.contains(&nid));
        }
        for node in new_nodes {
            self.upsert_node(node.clone())?;
        }
        for edge in new_edges {
            let _ = self.upsert_hyperedge(edge.clone());
        }
        Ok(())
    }

    pub fn record_reflect_outcome(
        &mut self,
        node_id: u128,
        supporting: bool,
        observed_at_ms: u64,
        code_fingerprint: Option<u64>,
    ) -> Result<ExperientialReflectVerdict, &'static str> {
        let Some(node) = self.nodes.get(&node_id) else {
            return Err("cannot reflect on missing hypernode");
        };
        let entry = self
            .reflect_records
            .entry(node_id)
            .or_insert(NodeReflectRecord {
                supporting_outcomes: 0,
                contradicting_outcomes: 0,
                last_reflected_at_ms: observed_at_ms.max(1),
                recorded_code_fingerprint: code_fingerprint.or(node.code_fingerprint),
            });
        if supporting {
            entry.supporting_outcomes = entry.supporting_outcomes.saturating_add(1);
        } else {
            entry.contradicting_outcomes = entry.contradicting_outcomes.saturating_add(1);
        }
        entry.last_reflected_at_ms = observed_at_ms.max(entry.last_reflected_at_ms);
        if code_fingerprint.is_some() {
            entry.recorded_code_fingerprint = code_fingerprint;
        }
        Ok(self.evaluate_node_reflect(node_id, observed_at_ms))
    }

    pub fn evaluate_node_reflect(&self, node_id: u128, now_ms: u64) -> ExperientialReflectVerdict {
        let Some(node) = self.nodes.get(&node_id) else {
            return ExperientialReflectVerdict {
                disposition: ReflectDisposition::NeutralUnverified,
                effective_score: 0.0,
                decayed_boost: 0.0,
                corroboration_count: 0,
                contradiction_count: 0,
            };
        };
        let base_fidelity = match node.lifecycle_rank {
            3.. => 0.80,
            2 => 0.70,
            1 => 0.55,
            _ => 0.40,
        };
        let Some(record) = self.reflect_records.get(&node_id) else {
            return ExperientialReflectVerdict {
                disposition: ReflectDisposition::NeutralUnverified,
                effective_score: base_fidelity,
                decayed_boost: 0.0,
                corroboration_count: 0,
                contradiction_count: 0,
            };
        };
        let fp_current = match (node.code_fingerprint, record.recorded_code_fingerprint) {
            (Some(current_fp), Some(recorded_fp)) => current_fp == recorded_fp,
            _ => true,
        };
        let elapsed_ms = now_ms.saturating_sub(record.last_reflected_at_ms);
        let elapsed_days = (elapsed_ms as f64) / 86_400_000.0;
        compute_experiential_reflect_score(
            base_fidelity,
            record.supporting_outcomes,
            record.contradicting_outcomes,
            elapsed_days,
            HALF_LIFE_DEFAULT_DAYS,
            fp_current,
        )
    }

    fn node_incident_degrees(&self) -> BTreeMap<u128, usize> {
        let mut degrees: BTreeMap<u128, usize> =
            self.nodes.keys().copied().map(|id| (id, 0usize)).collect();
        for edge in self.hyperedges.values() {
            if edge.invalidated_at_ms.is_some() {
                continue;
            }
            for &id in edge.sources.iter().chain(edge.targets.iter()) {
                if let Some(deg) = degrees.get_mut(&id) {
                    *deg += 1;
                }
            }
        }
        degrees
    }

    /// Full 10-stage entity deduplicator with configurable guard toggles for ablation.
    pub fn deduplicate_entities(&mut self, guards: DedupGuardConfig) -> DedupMergeReport {
        let initial_count = self.nodes.len();
        if initial_count <= 1 {
            return DedupMergeReport {
                initial_node_count: initial_count,
                final_node_count: initial_count,
                merged_node_count: 0,
                candidate_pairs_evaluated: 0,
                canonical_remap: self.nodes.keys().copied().map(|id| (id, id)).collect(),
            };
        }

        let ordered_ids: Vec<u128> = self.nodes.keys().copied().collect();
        let degrees = self.node_incident_degrees();

        let precomputed: Vec<(String, f64, [u64; MINHASH_PERMUTATIONS])> =
            if ordered_ids.len() >= 128 {
                ordered_ids
                    .par_iter()
                    .map(|id| {
                        let node = &self.nodes[id];
                        let norm = normalize_entity_label(&node.label);
                        let ent = shannon_char_entropy(&norm);
                        let sig = compute_minhash_signature(&norm);
                        (norm, ent, sig)
                    })
                    .collect()
            } else {
                ordered_ids
                    .iter()
                    .map(|id| {
                        let node = &self.nodes[id];
                        let norm = normalize_entity_label(&node.label);
                        let ent = shannon_char_entropy(&norm);
                        let sig = compute_minhash_signature(&norm);
                        (norm, ent, sig)
                    })
                    .collect()
            };

        // Stage 2 & 3: Exact normalized buckets + 16-band LSH + 4-char prefix blocks
        let mut exact_buckets: BTreeMap<(u8, String), Vec<usize>> = BTreeMap::new();
        let mut lsh_buckets: BTreeMap<(u8, usize, u64), Vec<usize>> = BTreeMap::new();
        let mut prefix_buckets: BTreeMap<(u8, String), Vec<usize>> = BTreeMap::new();

        for (idx, id) in ordered_ids.iter().enumerate() {
            let family = self.nodes[id].kind.family_id();
            let (ref norm, _, ref sig) = precomputed[idx];
            if norm.is_empty() {
                continue;
            }
            exact_buckets
                .entry((family, norm.clone()))
                .or_default()
                .push(idx);

            let prefix: String = norm
                .chars()
                .filter(|c| !c.is_whitespace())
                .take(4)
                .collect();
            if prefix.chars().count() >= 3 {
                prefix_buckets
                    .entry((family, prefix))
                    .or_default()
                    .push(idx);
            }

            for band in 0..LSH_BANDS {
                let start = band * LSH_ROWS_PER_BAND;
                let mut band_bytes = [0u8; LSH_ROWS_PER_BAND * 8];
                for row in 0..LSH_ROWS_PER_BAND {
                    let bytes = sig[start + row].to_le_bytes();
                    band_bytes[row * 8..(row + 1) * 8].copy_from_slice(&bytes);
                }
                let band_hash = xxh3_64_with_seed(&band_bytes, band as u64);
                lsh_buckets
                    .entry((family, band, band_hash))
                    .or_default()
                    .push(idx);
            }
        }

        let mut candidate_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        const MAX_BUCKET_FANOUT: usize = 64;
        for bucket in exact_buckets
            .values()
            .chain(lsh_buckets.values())
            .chain(prefix_buckets.values())
        {
            if bucket.len() < 2 {
                continue;
            }
            let cap = bucket.len().min(MAX_BUCKET_FANOUT);
            for i in 0..cap {
                for j in (i + 1)..cap {
                    let a = bucket[i].min(bucket[j]);
                    let b = bucket[i].max(bucket[j]);
                    candidate_pairs.insert((a, b));
                }
            }
        }

        let mut dsu = DisjointSet::new(ordered_ids.len());
        let candidate_pairs_evaluated = candidate_pairs.len();

        for (i, j) in candidate_pairs {
            let node_a = &self.nodes[&ordered_ids[i]];
            let node_b = &self.nodes[&ordered_ids[j]];
            if node_a.is_synthetic || node_b.is_synthetic {
                continue;
            }
            let (ref norm_a, ent_a, ref sig_a) = precomputed[i];
            let (ref norm_b, ent_b, ref sig_b) = precomputed[j];

            // Stage 9: Cross-file file-anchored guard applies even to exact symbol names
            if guards.enable_crossfile_guard && crossfile_fileanchored_blocked(node_a, node_b) {
                continue;
            }

            let is_exact = norm_a == norm_b;
            if !is_exact {
                // Stage 3 threshold check: MinHash Jaccard >= 0.7 OR high prefix Jaro-Winkler candidate
                let minhash_sim = minhash_jaccard_estimate(sig_a, sig_b);
                let jw_raw = jaro_winkler_score_100(norm_a, norm_b);
                if minhash_sim < LSH_THRESHOLD && jw_raw < MERGE_THRESHOLD {
                    continue;
                }
                // Stage 4: Shannon entropy guard
                if guards.enable_entropy_guard
                    && (ent_a < ENTROPY_THRESHOLD || ent_b < ENTROPY_THRESHOLD)
                {
                    continue;
                }
                // Stage 5: Short-label guard
                if guards.enable_short_label_guard && short_label_blocked(norm_a, norm_b) {
                    continue;
                }
                // Stage 6: Numeric token divergence guard
                if guards.enable_numeric_guard && numeric_tokens_differ(norm_a, norm_b) {
                    continue;
                }
                // Stage 7: Variant / antonym guard
                if guards.enable_variant_guard && is_variant_pair(norm_a, norm_b) {
                    continue;
                }
                // Stage 8: Content-token swap guard
                if guards.enable_token_swap_guard && content_token_swap(norm_a, norm_b) {
                    continue;
                }
                // Stage 10: Jaro-Winkler + community boost
                let boost = if guards.enable_community_boost
                    && node_a.community_id.is_some()
                    && node_a.community_id == node_b.community_id
                {
                    COMMUNITY_BOOST
                } else {
                    0.0
                };
                if jw_raw + boost < MERGE_THRESHOLD {
                    continue;
                }
            }
            dsu.union(i, j);
        }

        let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for idx in 0..ordered_ids.len() {
            clusters.entry(dsu.find(idx)).or_default().push(idx);
        }

        let mut canonical_remap: BTreeMap<u128, u128> = BTreeMap::new();
        let mut surviving_nodes: BTreeMap<u128, HyperNode> = BTreeMap::new();

        for member_indices in clusters.values() {
            let best_idx = *member_indices
                .iter()
                .max_by(|&&ia, &&ib| {
                    let na = &self.nodes[&ordered_ids[ia]];
                    let nb = &self.nodes[&ordered_ids[ib]];
                    let deg_a = degrees.get(&na.node_id).copied().unwrap_or(0);
                    let deg_b = degrees.get(&nb.node_id).copied().unwrap_or(0);
                    (
                        na.lifecycle_rank,
                        u8::from(na.ast_fingerprint != 0),
                        deg_a,
                        na.label.len(),
                        std::cmp::Reverse(na.node_id),
                    )
                        .cmp(&(
                            nb.lifecycle_rank,
                            u8::from(nb.ast_fingerprint != 0),
                            deg_b,
                            nb.label.len(),
                            std::cmp::Reverse(nb.node_id),
                        ))
                })
                .expect("cluster non-empty");

            let survivor_id = ordered_ids[best_idx];
            let mut survivor = self.nodes[&survivor_id].clone();
            for &idx in member_indices {
                let member_id = ordered_ids[idx];
                canonical_remap.insert(member_id, survivor_id);
                if member_id != survivor_id {
                    let other = &self.nodes[&member_id];
                    if survivor.summary.is_empty() && !other.summary.is_empty() {
                        survivor.summary = other.summary.clone();
                    }
                    if survivor.ast_fingerprint == 0 && other.ast_fingerprint != 0 {
                        survivor.ast_fingerprint = other.ast_fingerprint;
                    }
                    if survivor.source_file.is_none() && other.source_file.is_some() {
                        survivor.source_file = other.source_file.clone();
                    }
                    if let Some(other_ref) = self.reflect_records.remove(&member_id) {
                        let surv_ref =
                            self.reflect_records
                                .entry(survivor_id)
                                .or_insert(NodeReflectRecord {
                                    supporting_outcomes: 0,
                                    contradicting_outcomes: 0,
                                    last_reflected_at_ms: other_ref.last_reflected_at_ms,
                                    recorded_code_fingerprint: other_ref.recorded_code_fingerprint,
                                });
                        surv_ref.supporting_outcomes = surv_ref
                            .supporting_outcomes
                            .saturating_add(other_ref.supporting_outcomes);
                        surv_ref.contradicting_outcomes = surv_ref
                            .contradicting_outcomes
                            .saturating_add(other_ref.contradicting_outcomes);
                        surv_ref.last_reflected_at_ms = surv_ref
                            .last_reflected_at_ms
                            .max(other_ref.last_reflected_at_ms);
                    }
                }
            }
            surviving_nodes.insert(survivor_id, survivor);
        }

        // Remap hyperedge endpoints and drop collapsed self-loops
        let mut remapped_edges: BTreeMap<u128, HyperEdge> = BTreeMap::new();
        let mut dedup_sig_to_edge_id: BTreeMap<(String, Vec<u128>, Vec<u128>), u128> =
            BTreeMap::new();
        for edge in self.hyperedges.values() {
            let mut sources: Vec<u128> = edge
                .sources
                .iter()
                .map(|id| canonical_remap.get(id).copied().unwrap_or(*id))
                .collect();
            sources.sort_unstable();
            sources.dedup();
            let mut targets: Vec<u128> = edge
                .targets
                .iter()
                .map(|id| canonical_remap.get(id).copied().unwrap_or(*id))
                .collect();
            targets.sort_unstable();
            targets.dedup();
            if sources.len() == 1 && targets.len() == 1 && sources[0] == targets[0] {
                continue;
            }
            let sig = (edge.relation.clone(), sources.clone(), targets.clone());
            if let Some(&existing_id) = dedup_sig_to_edge_id.get(&sig) {
                let existing = remapped_edges
                    .get_mut(&existing_id)
                    .expect("existing edge present");
                existing.weight = existing.weight.max(edge.weight);
                existing.confidence = existing.confidence.max(edge.confidence);
                if edge.provenance < existing.provenance {
                    existing.provenance = edge.provenance;
                }
            } else {
                let mut updated = edge.clone();
                updated.sources = sources;
                updated.targets = targets;
                dedup_sig_to_edge_id.insert(sig, updated.hyperedge_id);
                remapped_edges.insert(updated.hyperedge_id, updated);
            }
        }

        self.nodes = surviving_nodes;
        self.hyperedges = remapped_edges;
        self.rebuild_indexes();

        let final_count = self.nodes.len();
        DedupMergeReport {
            initial_node_count: initial_count,
            final_node_count: final_count,
            merged_node_count: initial_count.saturating_sub(final_count),
            candidate_pairs_evaluated,
            canonical_remap,
        }
    }

    fn build_undirected_weighted_adj(&self) -> (Vec<u128>, Vec<Vec<(usize, f64)>>) {
        let node_ids: Vec<u128> = self.nodes.keys().copied().collect();
        let id_to_idx: BTreeMap<u128, usize> = node_ids
            .iter()
            .copied()
            .enumerate()
            .map(|(i, id)| (id, i))
            .collect();
        let mut adj_map: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); node_ids.len()];
        for edge in self.hyperedges.values() {
            if edge.invalidated_at_ms.is_some() {
                continue;
            }
            let w = edge.effective_weight() as f64;
            if w <= 0.0 {
                continue;
            }
            let pair_scale = 1.0 / ((edge.sources.len() * edge.targets.len()).max(1) as f64);
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s == t {
                        continue;
                    }
                    if let (Some(&u), Some(&v)) = (id_to_idx.get(&s), id_to_idx.get(&t)) {
                        *adj_map[u].entry(v).or_insert(0.0) += w * pair_scale;
                        *adj_map[v].entry(u).or_insert(0.0) += w * pair_scale;
                    }
                }
            }
        }
        let adj = adj_map
            .into_iter()
            .map(|m| m.into_iter().collect::<Vec<_>>())
            .collect();
        (node_ids, adj)
    }

    /// Deterministic multi-level Leiden modularity clustering with connected-subgraph
    /// refinement, coarsened super-node aggregation, oversized/low-cohesion re-split,
    /// and optional Jaccard remapping to previous communities.
    pub fn detect_communities_leiden(
        &mut self,
        max_community_size: usize,
        previous_communities: Option<&BTreeMap<u128, u32>>,
    ) -> Vec<CommunitySummary> {
        let effective_max_size = max_community_size.max(2);
        let (node_ids, adj) = self.build_undirected_weighted_adj();
        let n = node_ids.len();
        if n == 0 {
            return Vec::new();
        }

        // True multi-level Leiden: local moving -> connected refinement -> graph aggregation
        let mut level_adj = adj.clone();
        let mut node_to_current: Vec<usize> = (0..n).collect();
        for _level in 0..6 {
            let cur_n = level_adj.len();
            if cur_n <= 1 {
                break;
            }
            let degrees: Vec<f64> = level_adj
                .iter()
                .map(|nbrs| nbrs.iter().map(|(_, w)| *w).sum())
                .collect();
            let two_m: f64 = degrees.iter().sum::<f64>().max(1e-9);
            let mut comm: Vec<usize> = (0..cur_n).collect();
            let mut sigma_tot: Vec<f64> = degrees.clone();

            let mut any_moved = false;
            for _pass in 0..12 {
                let mut moved = false;
                for u in 0..cur_n {
                    let old_c = comm[u];
                    let k_u = degrees[u];
                    if k_u <= 0.0 {
                        continue;
                    }
                    sigma_tot[old_c] -= k_u;
                    let mut comm_weights: BTreeMap<usize, f64> = BTreeMap::new();
                    for &(v, w) in &level_adj[u] {
                        if v != u {
                            *comm_weights.entry(comm[v]).or_insert(0.0) += w;
                        }
                    }
                    let old_w = comm_weights.get(&old_c).copied().unwrap_or(0.0);
                    let mut best_c = old_c;
                    let mut best_gain = old_w - k_u * sigma_tot[old_c] / two_m;

                    for (cand_c, k_u_in) in comm_weights {
                        let gain = k_u_in - k_u * sigma_tot[cand_c] / two_m;
                        if gain > best_gain + 1e-12
                            || ((gain - best_gain).abs() <= 1e-12 && cand_c < best_c)
                        {
                            best_gain = gain;
                            best_c = cand_c;
                        }
                    }
                    comm[u] = best_c;
                    sigma_tot[best_c] += k_u;
                    if best_c != old_c {
                        moved = true;
                        any_moved = true;
                    }
                }
                if !moved {
                    break;
                }
            }

            // Leiden connected-subgraph refinement on this level
            let mut next_comm_id = cur_n;
            let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (u, &c) in comm.iter().enumerate() {
                grouped.entry(c).or_default().push(u);
            }
            for members in grouped.values() {
                if members.len() <= 1 {
                    continue;
                }
                let member_set: HashSet<usize> = members.iter().copied().collect();
                let mut visited: HashSet<usize> = HashSet::new();
                let mut comp_idx = 0usize;
                for &seed in members {
                    if !visited.insert(seed) {
                        continue;
                    }
                    let assigned = if comp_idx == 0 {
                        comm[seed]
                    } else {
                        let fresh = next_comm_id;
                        next_comm_id += 1;
                        fresh
                    };
                    comp_idx += 1;
                    let mut queue = VecDeque::new();
                    queue.push_back(seed);
                    while let Some(curr) = queue.pop_front() {
                        comm[curr] = assigned;
                        for &(nbr, _) in &level_adj[curr] {
                            if member_set.contains(&nbr) && visited.insert(nbr) {
                                queue.push_back(nbr);
                            }
                        }
                    }
                }
            }

            // Renumber super-nodes deterministically
            let mut remap_level: BTreeMap<usize, usize> = BTreeMap::new();
            for &c in &comm {
                let next_idx = remap_level.len();
                remap_level.entry(c).or_insert(next_idx);
            }
            let super_n = remap_level.len();
            for slot in &mut node_to_current {
                *slot = remap_level[&comm[*slot]];
            }
            if !any_moved || super_n == cur_n {
                break;
            }

            // Aggregate coarsened super-node graph (preserving self-loop internal mass)
            let mut super_adj_map: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); super_n];
            for (u, nbrs) in level_adj.iter().enumerate() {
                let su = remap_level[&comm[u]];
                for &(v, w) in nbrs {
                    let sv = remap_level[&comm[v]];
                    *super_adj_map[su].entry(sv).or_insert(0.0) += w;
                }
            }
            level_adj = super_adj_map
                .into_iter()
                .map(|m| m.into_iter().collect())
                .collect();
        }

        // Phase C: Re-split oversized OR truly sparse/high-conductance clusters
        let mut partition_queue: VecDeque<Vec<usize>> = {
            let mut m: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (u, &c) in node_to_current.iter().enumerate() {
                m.entry(c).or_default().push(u);
            }
            m.into_values().collect()
        };
        let mut final_partitions: Vec<Vec<usize>> = Vec::new();
        while let Some(mut part) = partition_queue.pop_front() {
            part.sort_unstable();
            let cohesion = subgraph_cohesion(&part, &adj);
            let conductance = subgraph_conductance(&part, &adj);
            let needs_split = part.len() > effective_max_size
                || (part.len() >= 12 && cohesion < MIN_COMMUNITY_COHESION && conductance > 0.5);
            if !needs_split {
                final_partitions.push(part);
                continue;
            }
            let (left, right) = deterministic_bisect(&part, &adj);
            if left.is_empty() || right.is_empty() {
                final_partitions.push(part);
            } else {
                partition_queue.push_back(left);
                partition_queue.push_back(right);
            }
        }

        // Canonicalize raw partition ordering deterministically by smallest node_id
        final_partitions.sort_by_key(|part| part.first().copied().unwrap_or(usize::MAX));
        let mut raw_communities: BTreeMap<u32, Vec<u128>> = BTreeMap::new();
        for (idx, part) in final_partitions.iter().enumerate() {
            let cid = (idx as u32) + 1;
            raw_communities.insert(cid, part.iter().map(|&u| node_ids[u]).collect());
        }

        let remapped = if let Some(prev) = previous_communities {
            remap_communities_to_previous(prev, &raw_communities)
        } else {
            raw_communities
        };

        for node in self.nodes.values_mut() {
            node.community_id = None;
        }
        let idx_by_id: BTreeMap<u128, usize> = node_ids
            .iter()
            .copied()
            .enumerate()
            .map(|(i, id)| (id, i))
            .collect();
        let mut summaries = Vec::with_capacity(remapped.len());
        for (cid, mut members) in remapped {
            members.sort_unstable();
            for &nid in &members {
                if let Some(node) = self.nodes.get_mut(&nid) {
                    node.community_id = Some(cid);
                }
            }
            let indices: Vec<usize> = members
                .iter()
                .filter_map(|nid| idx_by_id.get(nid).copied())
                .collect();
            let internal_cohesion = subgraph_cohesion(&indices, &adj);
            let conductance = subgraph_conductance(&indices, &adj);
            summaries.push(CommunitySummary {
                community_id: cid,
                node_ids: members,
                internal_cohesion,
                conductance,
            });
        }
        summaries.sort_by_key(|s| s.community_id);
        summaries
    }

    pub fn god_nodes(&self, top_k: usize) -> Vec<GodNodeEntry> {
        if top_k == 0 {
            return Vec::new();
        }
        let mut entries = Vec::new();
        let mut weighted_deg: BTreeMap<u128, f64> = BTreeMap::new();
        let mut incident_edges: BTreeMap<u128, usize> = BTreeMap::new();
        let mut neighbor_comms: BTreeMap<u128, BTreeSet<u32>> = BTreeMap::new();

        for edge in self.hyperedges.values() {
            if edge.invalidated_at_ms.is_some() {
                continue;
            }
            let w = edge.effective_weight() as f64;
            let all_endpoints: Vec<u128> = edge
                .sources
                .iter()
                .chain(edge.targets.iter())
                .copied()
                .collect();
            for &u in &all_endpoints {
                *weighted_deg.entry(u).or_insert(0.0) += w;
                *incident_edges.entry(u).or_insert(0) += 1;
                for &v in &all_endpoints {
                    if u != v {
                        if let Some(comm_v) = self.nodes.get(&v).and_then(|n| n.community_id) {
                            neighbor_comms.entry(u).or_default().insert(comm_v);
                        }
                    }
                }
            }
        }

        for node in self.nodes.values() {
            if node.is_synthetic || matches!(node.kind, HyperNodeKind::File | HyperNodeKind::Module)
            {
                continue;
            }
            let deg = weighted_deg.get(&node.node_id).copied().unwrap_or(0.0);
            let inc = incident_edges.get(&node.node_id).copied().unwrap_or(0);
            let bridged = neighbor_comms
                .get(&node.node_id)
                .map(|set| {
                    if let Some(own) = node.community_id {
                        set.iter().filter(|&&c| c != own).count()
                    } else {
                        set.len()
                    }
                })
                .unwrap_or(0);
            let hub_score = deg * (1.0 + 0.35 * (bridged as f64)) + 0.25 * (inc as f64);
            entries.push(GodNodeEntry {
                node_id: node.node_id,
                label: node.label.clone(),
                kind: node.kind,
                weighted_degree: deg,
                bridged_communities: bridged,
                incident_hyperedges: inc,
                hub_score,
            });
        }

        entries.sort_by(|a, b| {
            b.hub_score
                .total_cmp(&a.hub_score)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        entries.truncate(top_k);
        entries
    }

    pub fn surprising_connections(&self, top_k: usize) -> Vec<SurprisingConnectionEntry> {
        if top_k == 0 {
            return Vec::new();
        }
        let degrees = self.node_incident_degrees();
        let mut neighbors_by_node: BTreeMap<u128, BTreeSet<u128>> = BTreeMap::new();
        for edge in self.hyperedges.values() {
            if edge.invalidated_at_ms.is_some() {
                continue;
            }
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s != t {
                        neighbors_by_node.entry(s).or_default().insert(t);
                        neighbors_by_node.entry(t).or_default().insert(s);
                    }
                }
            }
        }

        let mut results = Vec::new();
        for edge in self.hyperedges.values() {
            if edge.invalidated_at_ms.is_some()
                || matches!(
                    edge.relation.as_str(),
                    "contains" | "defines" | "has_method"
                )
            {
                continue;
            }
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s == t {
                        continue;
                    }
                    let (Some(ns), Some(nt)) = (self.nodes.get(&s), self.nodes.get(&t)) else {
                        continue;
                    };
                    if ns.is_synthetic
                        || nt.is_synthetic
                        || matches!(ns.kind, HyperNodeKind::File | HyperNodeKind::Module)
                        || matches!(nt.kind, HyperNodeKind::File | HyperNodeKind::Module)
                    {
                        continue;
                    }
                    let cross_community = match (ns.community_id, nt.community_id) {
                        (Some(ca), Some(cb)) => ca != cb,
                        _ => false,
                    };
                    if !cross_community {
                        continue;
                    }
                    let common = match (neighbors_by_node.get(&s), neighbors_by_node.get(&t)) {
                        (Some(na), Some(nb)) => na.intersection(nb).count(),
                        _ => 0,
                    };
                    let deg_s = degrees.get(&s).copied().unwrap_or(1) as f64;
                    let deg_t = degrees.get(&t).copied().unwrap_or(1) as f64;
                    let prov_novelty = match edge.provenance {
                        EdgeProvenance::Inferred => 1.35,
                        EdgeProvenance::Ambiguous => 1.15,
                        EdgeProvenance::Extracted => 1.0,
                    };
                    let surprise_score = prov_novelty
                        * (1.0 + deg_s).ln()
                        * (1.0 + deg_t).ln()
                        * (edge.confidence.max(0.2) as f64)
                        / (1.0 + (common as f64));
                    results.push(SurprisingConnectionEntry {
                        hyperedge_id: edge.hyperedge_id,
                        from_node: s,
                        to_node: t,
                        relation: edge.relation.clone(),
                        provenance: edge.provenance,
                        from_community: ns.community_id,
                        to_community: nt.community_id,
                        surprise_score,
                    });
                }
            }
        }

        results.sort_by(|a, b| {
            b.surprise_score
                .total_cmp(&a.surprise_score)
                .then_with(|| a.hyperedge_id.cmp(&b.hyperedge_id))
        });
        results.truncate(top_k);
        results
    }

    pub fn graph_diff(&self, newer: &MemoryHypergraph) -> HypergraphDiff {
        let mut added_nodes = Vec::new();
        let mut removed_nodes = Vec::new();
        let mut modified_nodes = Vec::new();

        for (&id, new_node) in &newer.nodes {
            match self.nodes.get(&id) {
                None => added_nodes.push(id),
                Some(old_node) => {
                    if old_node.label != new_node.label
                        || old_node.ast_fingerprint != new_node.ast_fingerprint
                        || old_node.code_fingerprint != new_node.code_fingerprint
                        || old_node.summary != new_node.summary
                    {
                        modified_nodes.push(id);
                    }
                }
            }
        }
        for &id in self.nodes.keys() {
            if !newer.nodes.contains_key(&id) {
                removed_nodes.push(id);
            }
        }

        let mut added_edges = Vec::new();
        let mut removed_edges = Vec::new();
        let mut invalidated_edges = Vec::new();
        for (&eid, new_edge) in &newer.hyperedges {
            match self.hyperedges.get(&eid) {
                None => added_edges.push(eid),
                Some(old_edge) => {
                    if old_edge.invalidated_at_ms.is_none() && new_edge.invalidated_at_ms.is_some()
                    {
                        invalidated_edges.push(eid);
                    }
                }
            }
        }
        for &eid in self.hyperedges.keys() {
            if !newer.hyperedges.contains_key(&eid) {
                removed_edges.push(eid);
            }
        }

        let shared_ids: Vec<u128> = self
            .nodes
            .keys()
            .filter(|id| newer.nodes.contains_key(id))
            .copied()
            .collect();
        let mut same_pair = 0usize;
        let mut union_pair = 0usize;
        let sample_cap = shared_ids.len().min(512);
        for i in 0..sample_cap {
            for j in (i + 1)..sample_cap {
                let old_same = self.nodes[&shared_ids[i]].community_id.is_some()
                    && self.nodes[&shared_ids[i]].community_id
                        == self.nodes[&shared_ids[j]].community_id;
                let new_same = newer.nodes[&shared_ids[i]].community_id.is_some()
                    && newer.nodes[&shared_ids[i]].community_id
                        == newer.nodes[&shared_ids[j]].community_id;
                if old_same || new_same {
                    union_pair += 1;
                    if old_same && new_same {
                        same_pair += 1;
                    }
                }
            }
        }
        let community_stability_jaccard = if union_pair == 0 {
            1.0
        } else {
            (same_pair as f64) / (union_pair as f64)
        };

        let mut hasher = Hasher::new();
        hasher.update(b"aegis-hypergraph-diff-v1");
        for list in [
            &added_nodes,
            &removed_nodes,
            &modified_nodes,
            &added_edges,
            &removed_edges,
            &invalidated_edges,
        ] {
            hasher.update(&(list.len() as u64).to_le_bytes());
            for &id in list {
                hasher.update(&id.to_le_bytes());
            }
        }
        let diff_digest = hasher.finalize().to_hex().to_string();

        HypergraphDiff {
            added_nodes,
            removed_nodes,
            modified_nodes,
            added_edges,
            removed_edges,
            invalidated_edges,
            community_stability_jaccard,
            diff_digest,
        }
    }

    /// Repo-relative blast-radius analysis (`affected_nodes`) propagating from changed files.
    pub fn affected_nodes(
        &self,
        changed_repo_paths: &[String],
        max_hops: u8,
        at_timestamp_ms: Option<u64>,
    ) -> Vec<AffectedNodeEntry> {
        let normalized_targets: BTreeSet<String> = changed_repo_paths
            .iter()
            .map(|p| normalize_repo_relative_path(p))
            .filter(|p| !p.is_empty())
            .collect();
        if normalized_targets.is_empty() {
            return Vec::new();
        }

        let mut best_impact: BTreeMap<u128, (u8, f64, String, EdgeProvenance)> = BTreeMap::new();
        let mut frontier: Vec<(u128, f64)> = Vec::new();

        for node in self.nodes.values() {
            let direct_hit = node
                .normalized_source_file()
                .is_some_and(|sf| normalized_targets.contains(&sf))
                || (node.kind == HyperNodeKind::File
                    && normalized_targets.contains(&normalize_repo_relative_path(&node.label)));
            if direct_hit {
                best_impact.insert(
                    node.node_id,
                    (
                        0,
                        1.0,
                        "direct_file_anchor".to_owned(),
                        EdgeProvenance::Extracted,
                    ),
                );
                frontier.push((node.node_id, 1.0));
            }
        }

        // Seed member nodes (`has_method` / `contains` / `defines`) and track
        // same-depth supertype override stepping stones (`inherits` / `extends` / `implements`).
        let mut member_children: BTreeMap<u128, Vec<u128>> = BTreeMap::new();
        let mut supertype_links: BTreeMap<u128, Vec<u128>> = BTreeMap::new();
        let mut impact_adj: BTreeMap<u128, Vec<(u128, f64, String, EdgeProvenance)>> =
            BTreeMap::new();
        for edge in self.hyperedges.values() {
            if !edge.is_active_at(at_timestamp_ms) {
                continue;
            }
            let mult = edge.effective_weight() as f64;
            if mult <= 0.0 {
                continue;
            }
            let is_member_rel = matches!(
                edge.relation.as_str(),
                "has_method" | "method" | "contains" | "defines"
            );
            let is_supertype_rel = matches!(
                edge.relation.as_str(),
                "inherits" | "extends" | "implements"
            );
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s == t {
                        continue;
                    }
                    if is_member_rel {
                        member_children.entry(s).or_default().push(t);
                    }
                    if is_supertype_rel {
                        supertype_links.entry(s).or_default().push(t);
                        supertype_links.entry(t).or_default().push(s);
                    }
                    impact_adj.entry(t).or_default().push((
                        s,
                        mult * 0.85,
                        edge.relation.clone(),
                        edge.provenance,
                    ));
                    impact_adj.entry(s).or_default().push((
                        t,
                        mult * 0.65,
                        edge.relation.clone(),
                        edge.provenance,
                    ));
                }
            }
        }

        // Expand direct seeds with their owned member methods at hop 0
        let initial_seeds: Vec<u128> = frontier.iter().map(|(id, _)| *id).collect();
        for seed in initial_seeds {
            if let Some(children) = member_children.get(&seed) {
                for &child in children {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        best_impact.entry(child)
                    {
                        slot.insert((0, 0.95, "member_seed".to_owned(), EdgeProvenance::Extracted));
                        frontier.push((child, 0.95));
                    }
                }
            }
        }

        let hop_cap = max_hops.clamp(1, 6);
        let mut stepping_stones: HashSet<u128> = HashSet::new();
        for hop in 1..=hop_cap {
            // Same-depth supertype stepping stones: expand override/trait dispatch targets
            // at the current frontier depth without charging an extra hop.
            let mut expanded_frontier: Vec<(u128, f64)> = frontier.clone();
            for &(curr_id, curr_score) in &frontier {
                if let Some(supers) = supertype_links.get(&curr_id) {
                    for &sup_id in supers {
                        if !best_impact.contains_key(&sup_id) && stepping_stones.insert(sup_id) {
                            expanded_frontier.push((sup_id, curr_score * 0.90));
                            if let Some(sup_members) = member_children.get(&sup_id) {
                                for &sm in sup_members {
                                    if !best_impact.contains_key(&sm) && stepping_stones.insert(sm)
                                    {
                                        expanded_frontier.push((sm, curr_score * 0.85));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let mut next_frontier: BTreeMap<u128, f64> = BTreeMap::new();
            for &(curr_id, curr_score) in &expanded_frontier {
                let Some(neighbors) = impact_adj.get(&curr_id) else {
                    continue;
                };
                for (nbr_id, edge_mult, rel, prov) in neighbors {
                    let cand_score = curr_score * (*edge_mult);
                    if cand_score < 0.05 {
                        continue;
                    }
                    let update = match best_impact.get(nbr_id) {
                        None => true,
                        Some((prev_hop, prev_score, _, _)) => {
                            cand_score > *prev_score + 1e-9
                                || ((cand_score - *prev_score).abs() <= 1e-9 && hop < *prev_hop)
                        }
                    };
                    if update {
                        best_impact.insert(*nbr_id, (hop, cand_score, rel.clone(), *prov));
                        let entry = next_frontier.entry(*nbr_id).or_insert(0.0);
                        if cand_score > *entry {
                            *entry = cand_score;
                        }
                    }
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            frontier = next_frontier.into_iter().collect();
        }

        let mut results: Vec<AffectedNodeEntry> = best_impact
            .into_iter()
            .filter_map(|(nid, (hop, score, rel, prov))| {
                let node = self.nodes.get(&nid)?;
                Some(AffectedNodeEntry {
                    node_id: nid,
                    label: node.label.clone(),
                    kind: node.kind,
                    source_file: node.normalized_source_file(),
                    hop_distance: hop,
                    impact_score: score,
                    via_relation: rel,
                    via_provenance: prov,
                })
            })
            .collect();
        results.sort_by(|a, b| {
            b.impact_score
                .total_cmp(&a.impact_score)
                .then_with(|| a.hop_distance.cmp(&b.hop_distance))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        results
    }

    /// Hybrid 3-tier retrieval: Okapi BM25 + `i8`-quantized vector cosine + Multi-Seed
    /// Personalized PageRank + `reflect` experiential half-life weighting.
    pub fn hybrid_retrieve(
        &self,
        query: &str,
        top_k: usize,
        at_timestamp_ms: Option<u64>,
        ablation: RetrievalAblationConfig,
    ) -> Vec<HybridRetrievalHit> {
        if top_k == 0 || query.trim().is_empty() || self.nodes.is_empty() {
            return Vec::new();
        }

        let node_ids: Vec<u128> = self.nodes.keys().copied().collect();
        let n = node_ids.len();
        let id_to_idx: BTreeMap<u128, usize> = node_ids
            .iter()
            .copied()
            .enumerate()
            .map(|(i, id)| (id, i))
            .collect();

        // 1. Okapi BM25 lexical tier (`k1 = 1.2, b = 0.75`)
        let mut bm25_scores = vec![0.0f64; n];
        if ablation.enable_bm25 {
            let query_norm = normalize_entity_label(query);
            let query_terms: Vec<&str> = query_norm.split_whitespace().collect();
            if !query_terms.is_empty() {
                let mut doc_term_maps: Vec<BTreeMap<String, usize>> = Vec::with_capacity(n);
                let mut doc_lens: Vec<usize> = Vec::with_capacity(n);
                let mut df: BTreeMap<String, usize> = BTreeMap::new();

                for &nid in &node_ids {
                    let node = &self.nodes[&nid];
                    let doc_norm = normalize_entity_label(&format!(
                        "{} {} {}",
                        node.label, node.label, node.summary
                    ));
                    let mut tf: BTreeMap<String, usize> = BTreeMap::new();
                    let mut dlen = 0usize;
                    for tok in doc_norm.split_whitespace() {
                        *tf.entry(tok.to_owned()).or_insert(0) += 1;
                        dlen += 1;
                    }
                    for unique_tok in tf.keys() {
                        *df.entry(unique_tok.clone()).or_insert(0) += 1;
                    }
                    doc_term_maps.push(tf);
                    doc_lens.push(dlen.max(1));
                }

                let avgdl = (doc_lens.iter().sum::<usize>() as f64 / (n as f64)).max(1.0);
                let k1 = 1.2f64;
                let b = 0.75f64;
                for (i, tf_map) in doc_term_maps.iter().enumerate() {
                    let dl = doc_lens[i] as f64;
                    let mut raw = 0.0f64;
                    for &qterm in &query_terms {
                        let freq = tf_map.get(qterm).copied().unwrap_or(0) as f64;
                        if freq <= 0.0 {
                            continue;
                        }
                        let doc_freq = df.get(qterm).copied().unwrap_or(0) as f64;
                        let idf = (((n as f64) - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                        let denom = freq + k1 * (1.0 - b + b * (dl / avgdl));
                        raw += idf * ((freq * (k1 + 1.0)) / denom);
                    }
                    bm25_scores[i] = raw;
                }
                let max_bm25 = bm25_scores.iter().copied().fold(0.0f64, f64::max);
                if max_bm25 > 0.0 {
                    for s in &mut bm25_scores {
                        *s /= max_bm25;
                    }
                }
            }
        }

        // 2. Cold `i8`-quantized dense vector tier
        let mut vector_scores = vec![0.0f64; n];
        if ablation.enable_vector {
            let query_vec = deterministic_quantized_embedding(query);
            for (i, &nid) in node_ids.iter().enumerate() {
                if let Some(ref emb) = self.nodes[&nid].quantized_embedding {
                    let sim = quantized_cosine_similarity(&query_vec, emb);
                    vector_scores[i] = sim.max(0.0);
                }
            }
            let max_vec = vector_scores.iter().copied().fold(0.0f64, f64::max);
            if max_vec > 0.0 {
                for s in &mut vector_scores {
                    *s /= max_vec;
                }
            }
        }

        // 3. Multi-seed Personalized PageRank over temporally-valid provenance-weighted hyperedges
        let mut ppr_scores = vec![0.0f64; n];
        if ablation.enable_ppr {
            let mut seed_mass = vec![0.0f64; n];
            for i in 0..n {
                let seed_signal = if ablation.enable_bm25 && ablation.enable_vector {
                    0.65 * bm25_scores[i] + 0.35 * vector_scores[i]
                } else if ablation.enable_bm25 {
                    bm25_scores[i]
                } else if ablation.enable_vector {
                    vector_scores[i]
                } else {
                    1.0 / (n as f64)
                };
                if seed_signal > 0.05 {
                    seed_mass[i] = seed_signal;
                }
            }
            let seed_sum: f64 = seed_mass.iter().sum();
            if seed_sum > 0.0 {
                for m in &mut seed_mass {
                    *m /= seed_sum;
                }
                // Build transition list
                let mut out_edges: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
                let mut out_sum = vec![0.0f64; n];
                for edge in self.hyperedges.values() {
                    if !edge.is_active_at(at_timestamp_ms) {
                        continue;
                    }
                    let w = edge.effective_weight() as f64;
                    if w <= 0.0 {
                        continue;
                    }
                    for &s in &edge.sources {
                        for &t in &edge.targets {
                            if s == t {
                                continue;
                            }
                            if let (Some(&u), Some(&v)) = (id_to_idx.get(&s), id_to_idx.get(&t)) {
                                out_edges[u].push((v, w));
                                out_sum[u] += w;
                                out_edges[v].push((u, w * 0.85));
                                out_sum[v] += w * 0.85;
                            }
                        }
                    }
                }

                let alpha = 0.85f64;
                let mut rank = seed_mass.clone();
                let mut next_rank = vec![0.0f64; n];
                for _iter in 0..20 {
                    let mut dangling_mass = 0.0f64;
                    for u in 0..n {
                        if out_sum[u] <= 0.0 {
                            dangling_mass += rank[u];
                        }
                    }
                    for i in 0..n {
                        next_rank[i] = (1.0 - alpha + alpha * dangling_mass) * seed_mass[i];
                    }
                    for u in 0..n {
                        if out_sum[u] <= 0.0 || rank[u] <= 0.0 {
                            continue;
                        }
                        let scale = alpha * rank[u] / out_sum[u];
                        for &(v, w) in &out_edges[u] {
                            next_rank[v] += scale * w;
                        }
                    }
                    let diff: f64 = rank
                        .iter()
                        .zip(next_rank.iter())
                        .map(|(a, b)| (a - b).abs())
                        .sum();
                    std::mem::swap(&mut rank, &mut next_rank);
                    if diff < 1e-6 {
                        break;
                    }
                }
                let max_ppr = rank.iter().copied().fold(0.0f64, f64::max);
                if max_ppr > 0.0 {
                    for (i, r) in rank.into_iter().enumerate() {
                        ppr_scores[i] = r / max_ppr;
                    }
                }
            }
        }

        // 4. Fuse tiers + apply `reflect` experiential multiplier + query-scoped dead_end penalty
        let now_ms = at_timestamp_ms.unwrap_or_else(utc_now_ms);
        let dead_end_qh = if ablation.enable_reflect && !self.dead_ends.is_empty() {
            Some(Self::dead_end_query_hash(query))
        } else {
            None
        };
        let mut hits = Vec::new();
        for (i, &nid) in node_ids.iter().enumerate() {
            let node = &self.nodes[&nid];
            if node.is_synthetic {
                continue;
            }
            let b = bm25_scores[i];
            let v = vector_scores[i];
            let p = ppr_scores[i];
            let active_tier_count =
                usize::from(b > 0.01) + usize::from(v > 0.01) + usize::from(p > 0.01);
            if active_tier_count == 0 {
                continue;
            }

            let raw_fused = match (
                ablation.enable_bm25,
                ablation.enable_vector,
                ablation.enable_ppr,
            ) {
                (true, true, true) => 0.45 * b + 0.25 * v + 0.30 * p,
                (true, true, false) => 0.65 * b + 0.35 * v,
                (true, false, true) => 0.60 * b + 0.40 * p,
                (false, true, true) => 0.55 * v + 0.45 * p,
                (true, false, false) => b,
                (false, true, false) => v,
                (false, false, true) => p,
                (false, false, false) => 0.0,
            };

            let reflect_verdict = self.evaluate_node_reflect(nid, now_ms);
            let mut fused_score = if ablation.enable_reflect {
                let multiplier = match reflect_verdict.disposition {
                    ReflectDisposition::Corroborated => {
                        1.0 + 0.35 * (reflect_verdict.decayed_boost as f64)
                    }
                    ReflectDisposition::NeutralUnverified => 1.0,
                    ReflectDisposition::Contested => 0.72,
                    ReflectDisposition::Deprecated => {
                        (reflect_verdict.effective_score as f64).clamp(0.15, 0.65)
                    }
                    ReflectDisposition::StaleCodeFingerprint => 0.25,
                };
                raw_fused * multiplier
            } else {
                raw_fused
            };
            if let Some(qh) = dead_end_qh
                && self.is_dead_end_for_query_hash(qh, nid, now_ms)
            {
                fused_score *= 0.20;
            }

            let origin_tier = if active_tier_count >= 2 {
                RetrievalTierOrigin::HybridFused
            } else if b >= v && b >= p {
                RetrievalTierOrigin::HotLexicalBm25
            } else if p >= v {
                RetrievalTierOrigin::WarmGraphPpr
            } else {
                RetrievalTierOrigin::ColdVectorQuantized
            };

            hits.push(HybridRetrievalHit {
                node_id: nid,
                label: node.label.clone(),
                kind: node.kind,
                origin_tier,
                fused_score,
                bm25_score: b,
                vector_score: v,
                ppr_score: p,
                reflect_disposition: reflect_verdict.disposition,
            });
        }

        hits.sort_by(|a, b| {
            b.fused_score
                .total_cmp(&a.fused_score)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        hits.truncate(top_k);
        hits
    }

    pub fn shortest_path(
        &self,
        src_id: u128,
        dst_id: u128,
        max_hops: u8,
        at_timestamp_ms: Option<u64>,
    ) -> Option<(Vec<u128>, Vec<u128>)> {
        if !self.nodes.contains_key(&src_id) || !self.nodes.contains_key(&dst_id) {
            return None;
        }
        if src_id == dst_id {
            return Some((vec![src_id], Vec::new()));
        }
        let hop_limit = max_hops.clamp(1, 12);
        let mut adj: HashMap<u128, Vec<(u128, u128)>> = HashMap::new();
        for edge in self.hyperedges.values() {
            if !edge.is_active_at(at_timestamp_ms) {
                continue;
            }
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s != t {
                        adj.entry(s).or_default().push((t, edge.hyperedge_id));
                        adj.entry(t).or_default().push((s, edge.hyperedge_id));
                    }
                }
            }
        }
        for list in adj.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        let mut parent: HashMap<u128, (u128, u128)> = HashMap::new();
        let mut visited: HashSet<u128> = HashSet::from([src_id]);
        let mut queue: VecDeque<(u128, u8)> = VecDeque::from([(src_id, 0)]);
        while let Some((curr, depth)) = queue.pop_front() {
            if depth >= hop_limit {
                continue;
            }
            if let Some(nbrs) = adj.get(&curr) {
                for &(nxt, eid) in nbrs {
                    if !visited.insert(nxt) {
                        continue;
                    }
                    parent.insert(nxt, (curr, eid));
                    if nxt == dst_id {
                        let mut path_nodes = vec![dst_id];
                        let mut path_edges = Vec::new();
                        let mut cur = dst_id;
                        while let Some(&(prev, peid)) = parent.get(&cur) {
                            path_nodes.push(prev);
                            path_edges.push(peid);
                            cur = prev;
                        }
                        path_nodes.reverse();
                        path_edges.reverse();
                        return Some((path_nodes, path_edges));
                    }
                    queue.push_back((nxt, depth + 1));
                }
            }
        }
        None
    }

    pub fn build_agw2_subgraph(
        &self,
        selected_ids: &[(u128, f64)],
        at_timestamp_ms: Option<u64>,
    ) -> Agw2Graph {
        let mut id_to_idx: HashMap<u128, usize> = HashMap::with_capacity(selected_ids.len());
        let mut nodes = Vec::with_capacity(selected_ids.len());
        for &(nid, priority) in selected_ids {
            if id_to_idx.contains_key(&nid) {
                continue;
            }
            let Some(node) = self.nodes.get(&nid) else {
                continue;
            };
            let idx = nodes.len();
            id_to_idx.insert(nid, idx);
            nodes.push(Agw2Node {
                id: nid.to_string(),
                label: node.label.clone(),
                kind: node.kind.as_str().to_owned(),
                source_file: node.normalized_source_file().unwrap_or_default(),
                loc: String::new(),
                community: node.community_id,
                priority,
            });
        }

        let mut edges = Vec::new();
        let mut hyperedges = Vec::new();
        for edge in self.hyperedges.values() {
            if !edge.is_active_at(at_timestamp_ms) {
                continue;
            }
            if edge.sources.len() == 1 && edge.targets.len() == 1 {
                if let (Some(&s), Some(&t)) = (
                    id_to_idx.get(&edge.sources[0]),
                    id_to_idx.get(&edge.targets[0]),
                ) {
                    edges.push(Agw2Edge {
                        src_idx: s,
                        tgt_idx: t,
                        relation: edge.relation.clone(),
                        provenance: edge.provenance,
                        confidence: edge.confidence,
                        weight: edge.weight,
                        loc: String::new(),
                    });
                }
            } else {
                let srcs: Option<Vec<usize>> = edge
                    .sources
                    .iter()
                    .map(|id| id_to_idx.get(id).copied())
                    .collect();
                let tgts: Option<Vec<usize>> = edge
                    .targets
                    .iter()
                    .map(|id| id_to_idx.get(id).copied())
                    .collect();
                if let (Some(sources), Some(targets)) = (srcs, tgts) {
                    hyperedges.push(Agw2Hyperedge {
                        id: edge.hyperedge_id.to_string(),
                        sources,
                        relation: edge.relation.clone(),
                        targets,
                        provenance: edge.provenance,
                        confidence: edge.confidence,
                        weight: edge.weight,
                    });
                }
            }
        }
        Agw2Graph {
            nodes,
            edges,
            hyperedges,
        }
    }

    pub fn query_agw2_subgraph(
        &self,
        query: &str,
        top_k: usize,
        depth: u8,
        at_timestamp_ms: Option<u64>,
    ) -> (Agw2Graph, Vec<HybridRetrievalHit>) {
        let hits = self.hybrid_retrieve(
            query,
            top_k.clamp(1, 200),
            at_timestamp_ms,
            RetrievalAblationConfig::default(),
        );
        let mut selected: BTreeMap<u128, f64> = BTreeMap::new();
        let mut frontier: Vec<(u128, f64)> = Vec::new();
        for hit in &hits {
            selected.insert(hit.node_id, hit.fused_score.max(0.01));
            frontier.push((hit.node_id, hit.fused_score.max(0.01)));
        }

        let hops = depth.min(3);
        if hops > 0 && !frontier.is_empty() {
            let mut adj: HashMap<u128, Vec<(u128, f64)>> = HashMap::new();
            for edge in self.hyperedges.values() {
                if !edge.is_active_at(at_timestamp_ms) {
                    continue;
                }
                let w = edge.effective_weight() as f64;
                for &s in &edge.sources {
                    for &t in &edge.targets {
                        if s != t {
                            adj.entry(s).or_default().push((t, w));
                            adj.entry(t).or_default().push((s, w));
                        }
                    }
                }
            }
            for _ in 0..hops {
                let mut next = Vec::new();
                for &(nid, score) in &frontier {
                    if let Some(nbrs) = adj.get(&nid) {
                        for &(nbr, w) in nbrs {
                            let cand = score * 0.65 * w;
                            let entry = selected.entry(nbr).or_insert(0.0);
                            if cand > *entry {
                                *entry = cand;
                                next.push((nbr, cand));
                            }
                        }
                    }
                }
                frontier = next;
                if selected.len() >= top_k.saturating_mul(6).max(64) {
                    break;
                }
            }
        }

        let mut ranked: Vec<(u128, f64)> = selected.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let sub = self.build_agw2_subgraph(&ranked, at_timestamp_ms);
        (sub, hits)
    }

    pub fn query_agw2<C: TokenCounter>(
        &self,
        query: &str,
        top_k: usize,
        depth: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        at_timestamp_ms: Option<u64>,
        counter: &C,
    ) -> (String, Agw2ClipStats, Vec<HybridRetrievalHit>) {
        let (sub, hits) = self.query_agw2_subgraph(query, top_k, depth, at_timestamp_ms);
        let (wire, clip) = encode_agw2_with_counter(&sub, mode, max_tokens, counter);
        (wire, clip, hits)
    }

    pub fn impact_agw2_subgraph(
        &self,
        changed_repo_paths: &[String],
        max_hops: u8,
        at_timestamp_ms: Option<u64>,
    ) -> (Agw2Graph, Vec<AffectedNodeEntry>) {
        let affected = self.affected_nodes(changed_repo_paths, max_hops, at_timestamp_ms);
        let ranked: Vec<(u128, f64)> = affected
            .iter()
            .map(|a| (a.node_id, a.impact_score))
            .collect();
        let sub = self.build_agw2_subgraph(&ranked, at_timestamp_ms);
        (sub, affected)
    }

    pub fn impact_agw2<C: TokenCounter>(
        &self,
        changed_repo_paths: &[String],
        max_hops: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        at_timestamp_ms: Option<u64>,
        counter: &C,
    ) -> (String, Agw2ClipStats, Vec<AffectedNodeEntry>) {
        let (sub, affected) =
            self.impact_agw2_subgraph(changed_repo_paths, max_hops, at_timestamp_ms);
        let (wire, clip) = encode_agw2_with_counter(&sub, mode, max_tokens, counter);
        (wire, clip, affected)
    }

    pub fn path_agw2_subgraph(
        &self,
        src_id: u128,
        dst_id: u128,
        max_hops: u8,
        at_timestamp_ms: Option<u64>,
    ) -> Option<(Agw2Graph, Vec<u128>)> {
        let (path_nodes, _) = self.shortest_path(src_id, dst_id, max_hops, at_timestamp_ms)?;
        let ranked: Vec<(u128, f64)> = path_nodes
            .iter()
            .enumerate()
            .map(|(i, &nid)| (nid, 1.0 / (1.0 + (i as f64))))
            .collect();
        let sub = self.build_agw2_subgraph(&ranked, at_timestamp_ms);
        Some((sub, path_nodes))
    }

    pub fn path_agw2<C: TokenCounter>(
        &self,
        src_id: u128,
        dst_id: u128,
        max_hops: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        at_timestamp_ms: Option<u64>,
        counter: &C,
    ) -> Option<(String, Agw2ClipStats, Vec<u128>)> {
        let (sub, path_nodes) =
            self.path_agw2_subgraph(src_id, dst_id, max_hops, at_timestamp_ms)?;
        let (wire, clip) = encode_agw2_with_counter(&sub, mode, max_tokens, counter);
        Some((wire, clip, path_nodes))
    }
}

/// Stateful Rust-owned Memory Hypergraph Engine backing incremental AST sync,
/// persistent deduplicated/clustered state, LSM `AEGCSR2` `mmap` snapshots, and
/// zero-overshoot `@agw2` queries without stateless 16 MiB JSON rebuilds.
pub struct StatefulHypergraphEngine {
    pub graph: MemoryHypergraph,
    pub csr_lsm: CsrLsmEngine,
    pub file_manifest: BTreeMap<String, FileManifestEntry>,
    pub csr_path: Option<PathBuf>,
    pub db_repo: Option<(PathBuf, crate::memory::repository::MemoryRepository)>,
    pub dirty_communities: bool,
    pub revision: u64,
}

impl Default for StatefulHypergraphEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

pub type SyncWorkspaceOutcome = (
    crate::memory::ast_extract::WorkspaceExtractReport,
    Vec<String>,
    Vec<String>,
    bool,
);

impl StatefulHypergraphEngine {
    pub fn try_new(csr_path: Option<PathBuf>) -> Result<Self, CsrLsmError> {
        let csr_lsm = match csr_path.as_deref().filter(|p| p.is_file()) {
            Some(p) => CsrLsmEngine::open_base_with_delta(p)?,
            None => CsrLsmEngine::new(),
        };
        Ok(Self {
            graph: MemoryHypergraph::new(),
            csr_lsm,
            file_manifest: BTreeMap::new(),
            csr_path,
            db_repo: None,
            dirty_communities: false,
            revision: 0,
        })
    }

    pub fn new(csr_path: Option<PathBuf>) -> Self {
        let csr_lsm = csr_path
            .as_deref()
            .filter(|p| p.is_file())
            .and_then(|p| CsrLsmEngine::open_base_with_delta(p).ok())
            .unwrap_or_default();
        Self {
            graph: MemoryHypergraph::new(),
            csr_lsm,
            file_manifest: BTreeMap::new(),
            csr_path,
            db_repo: None,
            dirty_communities: false,
            revision: 0,
        }
    }

    /// Deterministic BLAKE3 digest of the workspace file manifest for CSR freshness checks.
    pub fn manifest_digest(&self) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(b"aegis-hypergraph-manifest-v1\0");
        for (path, entry) in &self.file_manifest {
            hasher.update(path.as_bytes());
            hasher.update(&[0]);
            hasher.update(entry.blake3_hex.as_bytes());
            hasher.update(&[0]);
            hasher.update(&entry.extractor_ver.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    /// Reuse an open WAL SQLite `MemoryRepository` for `db_path` across incremental syncs,
    /// avoiding per-sync DDL migration and WAL close-checkpoint overhead.
    pub fn ensure_db_repo(
        &mut self,
        db_path: &Path,
    ) -> Result<
        &mut crate::memory::repository::MemoryRepository,
        crate::memory::repository::MemoryRepositoryError,
    > {
        let needs_open = self
            .db_repo
            .as_ref()
            .is_none_or(|(cached_path, _)| cached_path != db_path);
        if needs_open {
            let repo = crate::memory::repository::MemoryRepository::open(db_path)?;
            self.db_repo = Some((db_path.to_path_buf(), repo));
        }
        Ok(&mut self.db_repo.as_mut().expect("db_repo initialized").1)
    }

    pub fn upsert_delta(
        &mut self,
        nodes: Vec<HyperNode>,
        edges: Vec<HyperEdge>,
        deduplicate: bool,
        recluster: bool,
    ) -> Result<(usize, usize), &'static str> {
        self.upsert_delta_with_removals(nodes, edges, &[], &[], deduplicate, recluster)
    }

    pub fn upsert_delta_with_removals(
        &mut self,
        nodes: Vec<HyperNode>,
        edges: Vec<HyperEdge>,
        remove_node_ids: &[u128],
        remove_edge_ids: &[u128],
        deduplicate: bool,
        recluster: bool,
    ) -> Result<(usize, usize), &'static str> {
        let mut touched_files: HashSet<String> = HashSet::new();
        for &nid in remove_node_ids {
            let sf = self
                .graph
                .get_node(nid)
                .and_then(HyperNode::normalized_source_file)
                .unwrap_or_default();
            touched_files.insert(sf);
            self.graph.remove_node(nid);
        }
        for &eid in remove_edge_ids {
            if let Some(edge) = self.graph.get_hyperedge(eid) {
                for &src in &edge.sources {
                    let sf = self
                        .graph
                        .get_node(src)
                        .and_then(HyperNode::normalized_source_file)
                        .unwrap_or_default();
                    touched_files.insert(sf);
                }
            }
            self.graph.remove_hyperedge(eid);
        }
        for node in &nodes {
            // Track both the node's previous source file (if moved/cleared) and its new source file.
            if let Some(existing) = self.graph.get_node(node.node_id) {
                touched_files.insert(existing.normalized_source_file().unwrap_or_default());
            }
            touched_files.insert(node.normalized_source_file().unwrap_or_default());
        }
        let n_added = nodes.len();
        let e_added = edges.len();
        for node in nodes {
            self.graph.upsert_node(node)?;
        }
        for edge in edges {
            self.graph.upsert_hyperedge(edge)?;
        }
        if deduplicate {
            self.graph.deduplicate_entities(DedupGuardConfig::default());
        }
        if recluster {
            let prev: BTreeMap<u128, u32> = self
                .graph
                .nodes()
                .iter()
                .filter_map(|(&id, n)| n.community_id.map(|c| (id, c)))
                .collect();
            self.graph.detect_communities_leiden(
                DEFAULT_MAX_COMMUNITY_SIZE,
                if prev.is_empty() { None } else { Some(&prev) },
            );
            self.dirty_communities = false;
        } else {
            self.dirty_communities = true;
        }
        // Propagate incremental per-file (and fileless `""`) updates to LSM overlay
        for file in touched_files {
            let f_nodes: Vec<HyperNode> = if file.is_empty() {
                self.graph
                    .nodes()
                    .values()
                    .filter(|n| n.normalized_source_file().is_none())
                    .cloned()
                    .collect()
            } else if let Some(ids) = self.graph.node_ids_for_file(&file) {
                ids.iter()
                    .filter_map(|id| self.graph.get_node(*id).cloned())
                    .collect()
            } else {
                self.graph
                    .nodes()
                    .values()
                    .filter(|n| n.normalized_source_file().as_deref() == Some(file.as_str()))
                    .cloned()
                    .collect()
            };
            let f_ids: HashSet<u128> = f_nodes.iter().map(|n| n.node_id).collect();
            let f_edges: Vec<HyperEdge> =
                if let Some(eids) = self.graph.outgoing_edge_ids_for_nodes(&f_ids) {
                    eids.into_iter()
                        .filter_map(|eid| self.graph.get_hyperedge(eid).cloned())
                        .collect()
                } else {
                    self.graph
                        .hyperedges()
                        .values()
                        .filter(|e| e.sources.iter().any(|s| f_ids.contains(s)))
                        .cloned()
                        .collect()
                };
            self.csr_lsm.apply_file_delta(&file, f_nodes, f_edges);
        }
        self.revision = self.revision.saturating_add(1);
        Ok((n_added, e_added))
    }

    pub fn sync_workspace(
        &mut self,
        workspace_root: &Path,
        exclude_patterns: &[String],
        now_ms: Option<u64>,
    ) -> Result<WorkspaceExtractReport, &'static str> {
        let (report, _, _, _) =
            self.sync_workspace_detailed(workspace_root, exclude_patterns, None, now_ms)?;
        Ok(report)
    }

    pub fn sync_workspace_detailed(
        &mut self,
        workspace_root: &Path,
        exclude_patterns: &[String],
        changed_paths: Option<&[String]>,
        now_ms: Option<u64>,
    ) -> Result<SyncWorkspaceOutcome, &'static str> {
        let ts = now_ms.unwrap_or_else(utc_now_ms);
        let (mut updated_files, removed_files, next_manifest, mut report) =
            extract_workspace_incremental_with_paths(
                workspace_root,
                &self.file_manifest,
                exclude_patterns,
                changed_paths,
                ts,
            );

        for removed in &removed_files {
            self.graph.remove_nodes_for_file(removed);
            self.csr_lsm
                .apply_file_delta(removed, Vec::new(), Vec::new());
        }
        for extracted in &mut updated_files {
            for node in &mut extracted.nodes {
                if node.quantized_embedding.is_none() {
                    node.quantized_embedding = Some(if node.summary.is_empty() {
                        deterministic_quantized_embedding(&node.label)
                    } else {
                        deterministic_quantized_embedding(&format!(
                            "{} {}",
                            node.label, node.summary
                        ))
                    });
                }
            }
        }
        let changed_paths: Vec<String> = updated_files
            .iter()
            .map(|f| f.relative_path.clone())
            .collect();
        for extracted in &updated_files {
            self.graph.replace_file_subgraph(
                &extracted.relative_path,
                &extracted.nodes,
                &extracted.edges,
            )?;
        }

        // Resolve cross-file imports, supertypes, and calls across the updated workspace
        let cross_edges =
            resolve_workspace_cross_file_edges_for_graph(&self.graph, &updated_files, ts);
        let mut cross_by_source: HashMap<u128, Vec<HyperEdge>> = HashMap::new();
        for edge in cross_edges {
            if self.graph.upsert_hyperedge(edge.clone()).is_ok() {
                report.edges_extracted = report.edges_extracted.saturating_add(1);
                for &src in &edge.sources {
                    cross_by_source.entry(src).or_default().push(edge.clone());
                }
            }
        }

        for extracted in updated_files {
            let mut file_edges = extracted.edges;
            for node in &extracted.nodes {
                if let Some(extra) = cross_by_source.remove(&node.node_id) {
                    file_edges.extend(extra);
                }
            }
            self.csr_lsm
                .apply_file_delta(&extracted.relative_path, extracted.nodes, file_edges);
        }
        self.file_manifest = next_manifest;

        let mut full_compacted = false;
        if report.files_reindexed > 0 || report.files_removed > 0 {
            let small_incremental = self.csr_lsm.base().is_some()
                && !self.csr_lsm.needs_compaction()
                && (report.files_reindexed + report.files_removed) <= 16;
            if small_incremental {
                self.dirty_communities = true;
                if let Some(path) = self.csr_path.clone() {
                    let digest = self.manifest_digest();
                    let _ = self.csr_lsm.save_delta_sidecar(&path, digest);
                }
            } else {
                self.graph.deduplicate_entities(DedupGuardConfig::default());
                let prev: BTreeMap<u128, u32> = self
                    .graph
                    .nodes()
                    .iter()
                    .filter_map(|(&id, n)| n.community_id.map(|c| (id, c)))
                    .collect();
                self.graph.detect_communities_leiden(
                    DEFAULT_MAX_COMMUNITY_SIZE,
                    if prev.is_empty() { None } else { Some(&prev) },
                );
                self.dirty_communities = false;
                if let Some(path) = self.csr_path.clone() {
                    if self.compact_csr_to(&path).is_ok() {
                        full_compacted = true;
                    }
                }
            }
            self.revision = self.revision.saturating_add(1);
        }
        Ok((report, changed_paths, removed_files, full_compacted))
    }

    pub fn compact_csr_to(&mut self, path: &Path) -> Result<(), CsrLsmError> {
        let staged_tmp =
            CsrLsmEngine::stage_base_temp(path, self.graph.nodes(), self.graph.hyperedges())?;
        // Release existing Mmap handle only after temp staging succeeds, preserving
        // delta overlay state if rename fails (e.g. directory or permissions error).
        let prev_base = self.csr_lsm.take_base_for_replace();
        if let Err(err) = CsrLsmEngine::commit_staged_base(&staged_tmp, path) {
            self.csr_lsm.restore_base(prev_base);
            return Err(err);
        }
        match CsrLsmEngine::open_base(path) {
            Ok(next_engine) => {
                self.csr_lsm = next_engine;
            }
            Err(err) => {
                self.csr_lsm.restore_base(prev_base);
                return Err(err);
            }
        }
        CsrLsmEngine::remove_delta_sidecar(path);
        self.csr_path = Some(path.to_path_buf());
        if !self.file_manifest.is_empty() {
            let digest = self.manifest_digest();
            self.csr_lsm.save_delta_sidecar(path, digest)?;
        }
        Ok(())
    }

    /// Hot-path `@agw2` subgraph extraction accelerated directly by `MmapCsrBase` + `.csr.delta`
    /// (embedded O(postings) BM25F + NEON/AVX2 SIMD + local CSR PPR + induced edge fetch).
    pub fn query_agw2_subgraph(
        &self,
        query: &str,
        top_k: usize,
        depth: u8,
        at_timestamp_ms: Option<u64>,
    ) -> (Agw2Graph, Vec<HybridRetrievalHit>) {
        if self.csr_lsm.base().is_none()
            || at_timestamp_ms.is_some()
            || self.graph.node_count() < 64
        {
            return self
                .graph
                .query_agw2_subgraph(query, top_k, depth, at_timestamp_ms);
        }

        let k = top_k.clamp(1, 200);
        let candidates = self
            .csr_lsm
            .bm25_and_simd_candidates(query, k.saturating_mul(4).max(32));
        if candidates.is_empty() {
            return (Agw2Graph::default(), Vec::new());
        }

        // Local multi-seed PPR strictly within 2-hop CSR neighborhood of top deterministic seeds
        let cand_len = candidates.len();
        let max_local = k.saturating_mul(16).clamp(128, 1024);
        let mut local_nodes: Vec<u128> = Vec::with_capacity(max_local);
        let mut local_bm25: Vec<f64> = Vec::with_capacity(cand_len);
        let mut local_vec: Vec<f64> = Vec::with_capacity(cand_len);
        let mut local_idx: HashMap<u128, usize> = HashMap::with_capacity(max_local);
        let mut seed_entries: Vec<(usize, f64)> = Vec::with_capacity(cand_len);
        let mut seed_total = 0.0f64;
        let mut frontier: Vec<usize> = Vec::with_capacity(24);
        let mut in_bfs: Vec<bool> = vec![false; cand_len];
        in_bfs.reserve(max_local.saturating_sub(cand_len));

        for (i, &(nid, b, v)) in candidates.iter().enumerate() {
            local_idx.insert(nid, i);
            local_nodes.push(nid);
            local_bm25.push(b);
            local_vec.push(v);
            let sig = 0.65 * b + 0.35 * v;
            if sig > 0.05 {
                seed_entries.push((i, sig));
                seed_total += sig;
                if frontier.len() < 24 {
                    in_bfs[i] = true;
                    frontier.push(i);
                }
            }
        }

        // Fused 2-hop BFS + contiguous flat CSR adjacency construction (single neighbor pass per expanded node)
        let mut adj_edges: Vec<(usize, f64)> = Vec::with_capacity(max_local.saturating_mul(6));
        let mut adj_ranges: Vec<(u32, u32)> = vec![(0, 0); cand_len];
        adj_ranges.reserve(max_local.saturating_sub(cand_len));
        let mut out_sum: Vec<f64> = vec![0.0; cand_len];
        out_sum.reserve(max_local.saturating_sub(cand_len));
        let mut adj_built: Vec<bool> = vec![false; cand_len];
        adj_built.reserve(max_local.saturating_sub(cand_len));

        for hop in 0..2 {
            let mut next_frontier = Vec::new();
            for u in frontier {
                if adj_built[u] {
                    continue;
                }
                adj_built[u] = true;
                let nid = local_nodes[u];
                let start = adj_edges.len() as u32;
                let mut sum = 0.0f64;
                self.csr_lsm
                    .for_each_active_weighted_neighbor(nid, |nbr, w| {
                        let v_opt = if let Some(&existing) = local_idx.get(&nbr) {
                            if hop == 0 && !in_bfs[existing] {
                                in_bfs[existing] = true;
                                next_frontier.push(existing);
                            }
                            Some(existing)
                        } else if local_nodes.len() < max_local {
                            let idx = local_nodes.len();
                            local_idx.insert(nbr, idx);
                            local_nodes.push(nbr);
                            adj_ranges.push((0, 0));
                            out_sum.push(0.0);
                            adj_built.push(false);
                            in_bfs.push(true);
                            if hop == 0 {
                                next_frontier.push(idx);
                            }
                            Some(idx)
                        } else {
                            None
                        };
                        if w > 0.0
                            && let Some(v) = v_opt
                        {
                            adj_edges.push((v, w));
                            sum += w;
                        }
                    });
                adj_ranges[u] = (start, adj_edges.len() as u32);
                out_sum[u] = sum;
            }
            frontier = next_frontier;
            if frontier.is_empty() || local_nodes.len() >= max_local {
                break;
            }
        }

        let ln = local_nodes.len();
        for (u, &nid) in local_nodes.iter().enumerate() {
            if adj_built[u] {
                continue;
            }
            let start = adj_edges.len() as u32;
            let mut sum = 0.0f64;
            self.csr_lsm
                .for_each_active_weighted_neighbor(nid, |nbr, w| {
                    if w > 0.0
                        && let Some(&v) = local_idx.get(&nbr)
                    {
                        adj_edges.push((v, w));
                        sum += w;
                    }
                });
            adj_ranges[u] = (start, adj_edges.len() as u32);
            out_sum[u] = sum;
        }

        let mut ppr_scores = vec![0.0f64; ln];
        if seed_total > 0.0 {
            let mut seed_vec = vec![0.0f64; ln];
            let inv_seed_total = 1.0 / seed_total;
            for &(idx, mass) in &seed_entries {
                seed_vec[idx] = mass * inv_seed_total;
            }
            let alpha = 0.85f64;
            let mut rank = seed_vec.clone();
            let mut next_rank = vec![0.0f64; ln];
            for _ in 0..12 {
                let mut dangling = 0.0f64;
                for u in 0..ln {
                    if out_sum[u] <= 0.0 {
                        dangling += rank[u];
                    }
                }
                let teleport = 1.0 - alpha + alpha * dangling;
                for i in 0..ln {
                    next_rank[i] = teleport * seed_vec[i];
                }
                for u in 0..ln {
                    if out_sum[u] <= 0.0 || rank[u] <= 0.0 {
                        continue;
                    }
                    let scale = alpha * rank[u] / out_sum[u];
                    let (s, e) = adj_ranges[u];
                    for &(v, w) in &adj_edges[s as usize..e as usize] {
                        next_rank[v] += scale * w;
                    }
                }
                let diff: f64 = rank
                    .iter()
                    .zip(next_rank.iter())
                    .map(|(a, b)| (a - b).abs())
                    .sum();
                std::mem::swap(&mut rank, &mut next_rank);
                if diff < 1e-5 {
                    break;
                }
            }
            let max_p = rank.iter().copied().fold(0.0f64, f64::max);
            if max_p > 0.0 {
                let inv_max_p = 1.0 / max_p;
                for (i, r) in rank.into_iter().enumerate() {
                    ppr_scores[i] = r * inv_max_p;
                }
            }
        }

        let has_reflect = !self.graph.reflect_records().is_empty();
        let dead_end_qh = if self.graph.dead_ends().is_empty() {
            None
        } else {
            Some(MemoryHypergraph::dead_end_query_hash(query))
        };
        let now_ms = if has_reflect || dead_end_qh.is_some() {
            utc_now_ms()
        } else {
            0
        };

        struct ScoredHit {
            node_id: u128,
            fused_score: f64,
            bm25_score: f64,
            vector_score: f64,
            ppr_score: f64,
            origin_tier: RetrievalTierOrigin,
            reflect_disposition: ReflectDisposition,
        }

        let mut scored: Vec<ScoredHit> = Vec::with_capacity(ln);
        for (i, &nid) in local_nodes.iter().enumerate() {
            if self.csr_lsm.is_synthetic_node(nid) == Some(true) {
                continue;
            }
            let b = if i < cand_len { local_bm25[i] } else { 0.0 };
            let v = if i < cand_len { local_vec[i] } else { 0.0 };
            let p = ppr_scores[i];
            let active_tiers =
                usize::from(b > 0.01) + usize::from(v > 0.01) + usize::from(p > 0.01);
            if active_tiers == 0 {
                continue;
            }
            let raw_fused = 0.45 * b + 0.25 * v + 0.30 * p;
            let (reflect_disposition, mult) =
                if has_reflect && self.graph.reflect_records().contains_key(&nid) {
                    let reflect_verdict = self.graph.evaluate_node_reflect(nid, now_ms);
                    let m = match reflect_verdict.disposition {
                        ReflectDisposition::Corroborated => {
                            1.0 + 0.35 * (reflect_verdict.decayed_boost as f64)
                        }
                        ReflectDisposition::NeutralUnverified => 1.0,
                        ReflectDisposition::Contested => 0.72,
                        ReflectDisposition::Deprecated => {
                            (reflect_verdict.effective_score as f64).clamp(0.15, 0.65)
                        }
                        ReflectDisposition::StaleCodeFingerprint => 0.25,
                    };
                    (reflect_verdict.disposition, m)
                } else {
                    (ReflectDisposition::NeutralUnverified, 1.0)
                };
            let mut fused_score = raw_fused * mult;
            if let Some(qh) = dead_end_qh
                && self.graph.is_dead_end_for_query_hash(qh, nid, now_ms)
            {
                fused_score *= 0.20;
            }
            let origin_tier = if active_tiers >= 2 {
                RetrievalTierOrigin::HybridFused
            } else if b >= v && b >= p {
                RetrievalTierOrigin::HotLexicalBm25
            } else if p >= v {
                RetrievalTierOrigin::WarmGraphPpr
            } else {
                RetrievalTierOrigin::ColdVectorQuantized
            };
            scored.push(ScoredHit {
                node_id: nid,
                fused_score,
                bm25_score: b,
                vector_score: v,
                ppr_score: p,
                origin_tier,
                reflect_disposition,
            });
        }
        scored.sort_by(|a, b| {
            b.fused_score
                .total_cmp(&a.fused_score)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let mut hits = Vec::with_capacity(k);
        for item in scored {
            let Some(node) = self.graph.get_node(item.node_id) else {
                continue;
            };
            if node.is_synthetic {
                continue;
            }
            hits.push(HybridRetrievalHit {
                node_id: item.node_id,
                label: node.label.clone(),
                kind: node.kind,
                origin_tier: item.origin_tier,
                fused_score: item.fused_score,
                bm25_score: item.bm25_score,
                vector_score: item.vector_score,
                ppr_score: item.ppr_score,
                reflect_disposition: item.reflect_disposition,
            });
            if hits.len() >= k {
                break;
            }
        }

        // Expand k-hop neighborhood using zero-copy CSR adjacency (zero full-graph edge scan!)
        let max_nodes = k.saturating_mul(6).max(64);
        let mut selected: HashMap<u128, f64> = HashMap::with_capacity(max_nodes);
        let mut exp_frontier: Vec<(u128, f64)> = Vec::with_capacity(hits.len());
        for hit in &hits {
            let sc = hit.fused_score.max(0.01);
            selected.insert(hit.node_id, sc);
            exp_frontier.push((hit.node_id, sc));
        }
        for _ in 0..depth.min(3) {
            let mut next = Vec::new();
            for &(nid, sc) in &exp_frontier {
                self.csr_lsm
                    .for_each_active_weighted_neighbor(nid, |nbr, w| {
                        let cand = sc * 0.65 * w;
                        if cand <= 0.0 {
                            return;
                        }
                        if let Some(existing) = selected.get_mut(&nbr) {
                            if cand > *existing {
                                *existing = cand;
                                next.push((nbr, cand));
                            }
                        } else if selected.len() < max_nodes {
                            selected.insert(nbr, cand);
                            next.push((nbr, cand));
                        }
                    });
            }
            exp_frontier = next;
            if exp_frontier.is_empty() || selected.len() >= max_nodes {
                break;
            }
        }

        let mut ranked: Vec<(u128, f64)> = selected.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let sub = self.build_agw2_subgraph_fast(&ranked);
        (sub, hits)
    }

    pub fn query_agw2_with_counter<C: TokenCounter>(
        &self,
        query: &str,
        top_k: usize,
        depth: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        at_timestamp_ms: Option<u64>,
        counter: &C,
    ) -> (String, Agw2ClipStats, Vec<HybridRetrievalHit>) {
        let (sub, hits) = self.query_agw2_subgraph(query, top_k, depth, at_timestamp_ms);
        let (wire, clip) = encode_agw2_with_counter(&sub, mode, max_tokens, counter);
        (wire, clip, hits)
    }

    pub fn query_agw2_default(
        &self,
        query: &str,
        top_k: usize,
        depth: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        at_timestamp_ms: Option<u64>,
    ) -> (String, Agw2ClipStats, Vec<HybridRetrievalHit>) {
        self.query_agw2_with_counter(
            query,
            top_k,
            depth,
            mode,
            max_tokens,
            at_timestamp_ms,
            &Utf8ByteCeilingCounter,
        )
    }

    fn build_agw2_subgraph_fast(&self, ranked: &[(u128, f64)]) -> Agw2Graph {
        let mut id_to_idx: HashMap<u128, usize> = HashMap::with_capacity(ranked.len());
        let mut nodes = Vec::with_capacity(ranked.len());
        for &(nid, priority) in ranked {
            if id_to_idx.contains_key(&nid) {
                continue;
            }
            let Some(node) = self.graph.get_node(nid) else {
                continue;
            };
            let idx = nodes.len();
            id_to_idx.insert(nid, idx);
            nodes.push(Agw2Node {
                id: nid.to_string(),
                label: node.label.clone(),
                kind: node.kind.as_str().to_owned(),
                source_file: node.normalized_source_file().unwrap_or_default(),
                loc: String::new(),
                community: node.community_id,
                priority,
            });
        }
        let edges: Vec<Agw2Edge> = self
            .csr_lsm
            .collect_induced_edges_indexed(&id_to_idx)
            .into_iter()
            .map(|(src_idx, tgt_idx, rel, prov, w)| Agw2Edge {
                src_idx,
                tgt_idx,
                relation: rel,
                provenance: prov,
                confidence: prov.default_confidence(),
                weight: w,
                loc: String::new(),
            })
            .collect();
        Agw2Graph {
            nodes,
            edges,
            hyperedges: Vec::new(),
        }
    }

    pub fn neighbors_agw2_subgraph(&self, node_id: u128, depth: u8) -> Option<Agw2Graph> {
        self.graph.get_node(node_id)?;
        let hops = depth.clamp(1, 4);
        let ranked: Vec<(u128, f64)> = if self.csr_lsm.base().is_some() {
            let mut scratch = TraversalScratch::default();
            self.csr_lsm
                .bfs_k_hops(node_id, hops, &mut scratch)
                .into_iter()
                .map(|(nid, d)| (nid, 1.0 / (1.0 + f64::from(d))))
                .collect()
        } else {
            let mut visited: BTreeMap<u128, f64> = BTreeMap::from([(node_id, 1.0)]);
            let mut frontier = vec![node_id];
            for step in 1..=hops {
                let mut next = Vec::new();
                for edge in self.graph.hyperedges().values() {
                    if edge.invalidated_at_ms.is_some() {
                        continue;
                    }
                    let hits_frontier = edge
                        .sources
                        .iter()
                        .chain(edge.targets.iter())
                        .any(|id| frontier.contains(id));
                    if hits_frontier {
                        for &ep in edge.sources.iter().chain(edge.targets.iter()) {
                            if !visited.contains_key(&ep) && self.graph.get_node(ep).is_some() {
                                visited.insert(ep, 1.0 / (1.0 + f64::from(step)));
                                next.push(ep);
                            }
                        }
                    }
                }
                frontier = next;
                if frontier.is_empty() {
                    break;
                }
            }
            let mut v: Vec<(u128, f64)> = visited.into_iter().collect();
            v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v
        };
        let sub = if self.csr_lsm.base().is_some() {
            self.build_agw2_subgraph_fast(&ranked)
        } else {
            self.graph.build_agw2_subgraph(&ranked, None)
        };
        Some(sub)
    }

    pub fn neighbors_agw2_with_counter<C: TokenCounter>(
        &self,
        node_id: u128,
        depth: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        counter: &C,
    ) -> Option<(String, Agw2ClipStats)> {
        let sub = self.neighbors_agw2_subgraph(node_id, depth)?;
        Some(encode_agw2_with_counter(&sub, mode, max_tokens, counter))
    }

    pub fn neighbors_agw2(
        &self,
        node_id: u128,
        depth: u8,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
    ) -> Option<(String, Agw2ClipStats)> {
        self.neighbors_agw2_with_counter(node_id, depth, mode, max_tokens, &Utf8ByteCeilingCounter)
    }

    pub fn community_agw2_subgraph(&self, community_id: u32) -> (Agw2Graph, usize) {
        let ranked: Vec<(u128, f64)> = self
            .graph
            .nodes()
            .values()
            .filter(|n| n.community_id == Some(community_id))
            .map(|n| (n.node_id, 1.0))
            .collect();
        let member_count = ranked.len();
        let sub = if self.csr_lsm.base().is_some() {
            self.build_agw2_subgraph_fast(&ranked)
        } else {
            self.graph.build_agw2_subgraph(&ranked, None)
        };
        (sub, member_count)
    }

    pub fn community_agw2_with_counter<C: TokenCounter>(
        &self,
        community_id: u32,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
        counter: &C,
    ) -> (String, Agw2ClipStats, usize) {
        let (sub, member_count) = self.community_agw2_subgraph(community_id);
        let (wire, clip) = encode_agw2_with_counter(&sub, mode, max_tokens, counter);
        (wire, clip, member_count)
    }

    pub fn community_agw2(
        &self,
        community_id: u32,
        mode: Agw2Mode,
        max_tokens: Option<usize>,
    ) -> (String, Agw2ClipStats, usize) {
        self.community_agw2_with_counter(community_id, mode, max_tokens, &Utf8ByteCeilingCounter)
    }
}

fn subgraph_cohesion(members: &[usize], adj: &[Vec<(usize, f64)>]) -> f64 {
    let k = members.len();
    if k <= 1 {
        return 1.0;
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    let mut internal_edges = 0usize;
    for &u in members {
        for &(v, w) in &adj[u] {
            if v > u && w > 0.0 && set.contains(&v) {
                internal_edges += 1;
            }
        }
    }
    let max_possible = k * (k - 1) / 2;
    (internal_edges as f64) / (max_possible as f64)
}

fn subgraph_conductance(members: &[usize], adj: &[Vec<(usize, f64)>]) -> f64 {
    if members.is_empty() {
        return 0.0;
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    let mut cut = 0.0f64;
    let mut vol = 0.0f64;
    for &u in members {
        for &(v, w) in &adj[u] {
            vol += w;
            if !set.contains(&v) {
                cut += w;
            }
        }
    }
    if vol <= 0.0 {
        0.0
    } else {
        (cut / vol).clamp(0.0, 1.0)
    }
}

fn deterministic_bisect(members: &[usize], adj: &[Vec<(usize, f64)>]) -> (Vec<usize>, Vec<usize>) {
    if members.len() < 2 {
        return (members.to_vec(), Vec::new());
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    // Seed A = first member, Seed B = farthest member in induced subgraph
    let seed_a = members[0];
    let mut dist: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();
    dist.insert(seed_a, 0);
    queue.push_back(seed_a);
    while let Some(u) = queue.pop_front() {
        let du = dist[&u];
        for &(v, _) in &adj[u] {
            if set.contains(&v) && !dist.contains_key(&v) {
                dist.insert(v, du + 1);
                queue.push_back(v);
            }
        }
    }
    let seed_b = *members
        .iter()
        .max_by_key(|&&u| (dist.get(&u).copied().unwrap_or(usize::MAX), u))
        .unwrap_or(&members[members.len() - 1]);
    if seed_a == seed_b {
        let mid = members.len() / 2;
        return (members[..mid].to_vec(), members[mid..].to_vec());
    }

    let mut side_a: BTreeSet<usize> = BTreeSet::from([seed_a]);
    let mut side_b: BTreeSet<usize> = BTreeSet::from([seed_b]);
    for &u in members {
        if u == seed_a || u == seed_b {
            continue;
        }
        let wa: f64 = adj[u]
            .iter()
            .filter(|(v, _)| side_a.contains(v))
            .map(|(_, w)| *w)
            .sum();
        let wb: f64 = adj[u]
            .iter()
            .filter(|(v, _)| side_b.contains(v))
            .map(|(_, w)| *w)
            .sum();
        if wa > wb || ((wa - wb).abs() <= 1e-12 && side_a.len() <= side_b.len()) {
            side_a.insert(u);
        } else {
            side_b.insert(u);
        }
    }
    (side_a.into_iter().collect(), side_b.into_iter().collect())
}

/// Greedy maximum-Jaccard community ID stabilization across incremental graph builds.
pub fn remap_communities_to_previous(
    previous_node_to_comm: &BTreeMap<u128, u32>,
    current_communities: &BTreeMap<u32, Vec<u128>>,
) -> BTreeMap<u32, Vec<u128>> {
    if previous_node_to_comm.is_empty() {
        return current_communities.clone();
    }
    let mut prev_sets: BTreeMap<u32, BTreeSet<u128>> = BTreeMap::new();
    for (&nid, &cid) in previous_node_to_comm {
        prev_sets.entry(cid).or_default().insert(nid);
    }
    let curr_sets: BTreeMap<u32, BTreeSet<u128>> = current_communities
        .iter()
        .map(|(&cid, nodes)| (cid, nodes.iter().copied().collect()))
        .collect();

    let mut candidates: Vec<(f64, usize, u32, u32)> = Vec::new();
    for (&prev_id, pset) in &prev_sets {
        for (&curr_id, cset) in &curr_sets {
            let inter = pset.intersection(cset).count();
            if inter == 0 {
                continue;
            }
            let union = pset.union(cset).count().max(1);
            let jaccard = (inter as f64) / (union as f64);
            candidates.push((jaccard, inter, prev_id, curr_id));
        }
    }

    candidates.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    let mut used_prev: BTreeSet<u32> = BTreeSet::new();
    let mut assigned_curr: BTreeMap<u32, u32> = BTreeMap::new();
    for (_, _, prev_id, curr_id) in candidates {
        if used_prev.contains(&prev_id) || assigned_curr.contains_key(&curr_id) {
            continue;
        }
        used_prev.insert(prev_id);
        assigned_curr.insert(curr_id, prev_id);
    }

    let mut next_fresh_id = prev_sets
        .keys()
        .copied()
        .max()
        .and_then(|m| m.checked_add(1))
        .unwrap_or(1);
    let mut remapped: BTreeMap<u32, Vec<u128>> = BTreeMap::new();
    for (&curr_id, members) in current_communities {
        let target_id = if let Some(&pid) = assigned_curr.get(&curr_id) {
            pid
        } else {
            while used_prev.contains(&next_fresh_id) {
                next_fresh_id = next_fresh_id.checked_add(1).unwrap_or(1);
            }
            let id = next_fresh_id;
            used_prev.insert(id);
            next_fresh_id = next_fresh_id.checked_add(1).unwrap_or(1);
            id
        };
        remapped.insert(target_id, members.clone());
    }
    remapped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_guards_block_false_merges_and_merge_true_aliases() {
        let mut hg = MemoryHypergraph::new();

        // True alias pair: ContextGovernor vs context_governor (same concept, high entropy)
        let mut n1 = HyperNode::new(1, "ContextGovernorSelector", HyperNodeKind::Concept);
        n1.lifecycle_rank = 3;
        n1.ast_fingerprint = 42;
        let n2 = HyperNode::new(2, "context_governor_selector", HyperNodeKind::Concept);
        hg.upsert_node(n1).unwrap();
        hg.upsert_node(n2).unwrap();

        // Numeric divergence: protocol_schema_v1 vs protocol_schema_v2 -> MUST NOT MERGE
        hg.upsert_node(HyperNode::new(
            3,
            "protocol_schema_version_1",
            HyperNodeKind::Concept,
        ))
        .unwrap();
        hg.upsert_node(HyperNode::new(
            4,
            "protocol_schema_version_2",
            HyperNodeKind::Concept,
        ))
        .unwrap();

        // Variant pair: serialize_frame_payload vs deserialize_frame_payload -> MUST NOT MERGE
        hg.upsert_node(HyperNode::new(
            5,
            "serialize_frame_payload",
            HyperNodeKind::Concept,
        ))
        .unwrap();
        hg.upsert_node(HyperNode::new(
            6,
            "deserialize_frame_payload",
            HyperNodeKind::Concept,
        ))
        .unwrap();

        // Token swap: file_to_memory_relation vs memory_to_file_relation -> MUST NOT MERGE
        hg.upsert_node(HyperNode::new(
            7,
            "file_to_memory_relation",
            HyperNodeKind::Concept,
        ))
        .unwrap();
        hg.upsert_node(HyperNode::new(
            8,
            "memory_to_file_relation",
            HyperNodeKind::Concept,
        ))
        .unwrap();

        // Cross-file file-anchored symbols with identical name -> MUST NOT MERGE
        let mut s1 = HyperNode::new(9, "validate_frame", HyperNodeKind::Symbol);
        s1.source_file = Some("core/rust/src/ipc.rs".to_owned());
        let mut s2 = HyperNode::new(10, "validate_frame", HyperNodeKind::Symbol);
        s2.source_file = Some("core/rust/src/shm.rs".to_owned());
        hg.upsert_node(s1).unwrap();
        hg.upsert_node(s2).unwrap();

        let report = hg.deduplicate_entities(DedupGuardConfig::default());
        assert_eq!(report.canonical_remap[&1], 1);
        assert_eq!(report.canonical_remap[&2], 1); // merged into higher-lifecycle AST node 1!
        assert_ne!(report.canonical_remap[&3], report.canonical_remap[&4]);
        assert_ne!(report.canonical_remap[&5], report.canonical_remap[&6]);
        assert_ne!(report.canonical_remap[&7], report.canonical_remap[&8]);
        assert_ne!(report.canonical_remap[&9], report.canonical_remap[&10]);
    }

    #[test]
    fn unicode_combining_marks_and_diacritics_are_preserved() {
        // Decomposed NFD Vietnamese combining marks must normalize cleanly without stripping diacritics
        let a = normalize_entity_label("ha\u{0300}m_ki\u{0309}em_tra");
        let b = normalize_entity_label("ha\u{0323}n_ki\u{0309}em_tra");
        assert_ne!(a, b);
    }

    #[test]
    fn leiden_clustering_jaccard_remap_and_hybrid_ppr_reflect_work() {
        let mut hg = MemoryHypergraph::new();
        for id in 1..=6 {
            let mut node = HyperNode::new(
                id,
                format!("hypergraph_module_component_{id}"),
                HyperNodeKind::Symbol,
            );
            node.source_file = Some(if id <= 3 {
                "core/rust/src/memory/frame.rs".to_owned()
            } else {
                "core/rust/src/ipc.rs".to_owned()
            });
            node.code_fingerprint = Some(0xABCD);
            hg.upsert_node(node).unwrap();
        }
        hg.nodes.get_mut(&2).unwrap().summary =
            "multi-hop Personalized PageRank memory retrieval bridge".to_owned();
        // Clique 1..=3 and Clique 4..=6 with one inferred cross-community bridge 3 -> 4
        let mut eid = 1u128;
        for (u, v) in [(1, 2), (2, 3), (1, 3), (4, 5), (5, 6), (4, 6)] {
            hg.upsert_hyperedge(HyperEdge::binary(
                eid,
                u,
                v,
                "calls",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                100,
            ))
            .unwrap();
            eid += 1;
        }
        hg.upsert_hyperedge(HyperEdge::binary(
            eid,
            3,
            4,
            "semantic_bridge",
            EdgeProvenance::Inferred,
            0.85,
            0.8,
            100,
        ))
        .unwrap();

        let summaries = hg.detect_communities_leiden(16, None);
        assert_eq!(summaries.len(), 2);
        let prev_map: BTreeMap<u128, u32> = hg
            .nodes()
            .iter()
            .filter_map(|(&id, n)| n.community_id.map(|c| (id, c + 40)))
            .collect();
        let remapped = hg.detect_communities_leiden(16, Some(&prev_map));
        assert_eq!(remapped.len(), 2);
        for (&nid, &expected_cid) in &prev_map {
            assert_eq!(hg.get_node(nid).unwrap().community_id, Some(expected_cid));
        }

        let surprises = hg.surprising_connections(3);
        assert!(!surprises.is_empty());
        assert_eq!(surprises[0].relation, "semantic_bridge");

        let blast = hg.affected_nodes(
            &["core\\rust\\src\\memory\\frame.rs".to_owned()],
            2,
            Some(200),
        );
        assert!(
            blast
                .iter()
                .any(|entry| entry.node_id == 4 && entry.hop_distance >= 1)
        );

        // Corroborate node 2 twice (>= MIN_CORROBORATION)
        hg.record_reflect_outcome(2, true, 1_000, Some(0xABCD))
            .unwrap();
        let verdict = hg
            .record_reflect_outcome(2, true, 2_000, Some(0xABCD))
            .unwrap();
        assert_eq!(verdict.disposition, ReflectDisposition::Corroborated);

        let hits = hg.hybrid_retrieve(
            "Personalized PageRank memory retrieval",
            5,
            Some(2_500),
            RetrievalAblationConfig::default(),
        );
        assert!(!hits.is_empty());
        assert_eq!(hits[0].node_id, 2);
        // Neighboring nodes 1 and 3 get WarmGraphPpr activation even without query terms!
        assert!(hits.iter().any(|h| h.node_id == 1 || h.node_id == 3));

        // Dead-end query-scoped reflection demotes node 2 strictly for the marked query
        hg.record_dead_end("Personalized PageRank memory retrieval", 2, 2_600)
            .unwrap();
        let after_dead_end = hg.hybrid_retrieve(
            "Personalized PageRank memory retrieval",
            6,
            Some(2_700),
            RetrievalAblationConfig::default(),
        );
        assert_ne!(after_dead_end[0].node_id, 2);
        let old_score = hits.iter().find(|h| h.node_id == 2).unwrap().fused_score;
        let new_score = after_dead_end
            .iter()
            .find(|h| h.node_id == 2)
            .unwrap()
            .fused_score;
        assert!(new_score < old_score * 0.5);
        // Unrelated query is unaffected by node 2's dead-end mark on the first query
        assert!(!hg.is_dead_end_for_query("totally different query", 2, 2_700));
    }

    #[test]
    fn surprising_connections_ignores_unclustered_nodes_and_affected_walks_supertypes() {
        let mut hg = MemoryHypergraph::new();
        let mut base = HyperNode::new(1, "BaseAuth", HyperNodeKind::Symbol);
        base.source_file = Some("src/base.py".to_string());
        let mut base_m = HyperNode::new(2, "BaseAuth.verify", HyperNodeKind::Symbol);
        base_m.source_file = Some("src/base.py".to_string());
        let mut child = HyperNode::new(3, "OAuthClient", HyperNodeKind::Symbol);
        child.source_file = Some("src/oauth.py".to_string());
        let mut caller = HyperNode::new(4, "handle_request", HyperNodeKind::Symbol);
        caller.source_file = Some("src/server.py".to_string());
        for n in [base, base_m, child, caller] {
            hg.upsert_node(n).unwrap();
        }
        hg.upsert_hyperedge(HyperEdge::binary(
            10,
            1,
            2,
            "has_method",
            EdgeProvenance::Extracted,
            1.0,
            1.0,
            1,
        ))
        .unwrap();
        hg.upsert_hyperedge(HyperEdge::binary(
            11,
            3,
            1,
            "inherits",
            EdgeProvenance::Extracted,
            1.0,
            1.0,
            1,
        ))
        .unwrap();
        hg.upsert_hyperedge(HyperEdge::binary(
            12,
            4,
            2,
            "calls",
            EdgeProvenance::Extracted,
            1.0,
            1.0,
            1,
        ))
        .unwrap();

        // Without clustering, community_id is None -> must NOT fabricate cross-community surprises
        assert!(hg.surprising_connections(5).is_empty());

        // Changing src/oauth.py walks supertype stepping_stone BaseAuth -> BaseAuth.verify -> handle_request in 1 hop!
        let affected = hg.affected_nodes(&["src/oauth.py".to_string()], 1, None);
        assert!(
            affected
                .iter()
                .any(|a| a.node_id == 4 && a.hop_distance == 1),
            "caller of overridden base method must be reached via same-depth stepping stone"
        );

        let (wire, _clip, path) = hg
            .path_agw2(
                4,
                3,
                4,
                Agw2Mode::Compact,
                Some(512),
                None,
                &Utf8ByteCeilingCounter,
            )
            .unwrap();
        assert_eq!(path.first().copied(), Some(4));
        assert_eq!(path.last().copied(), Some(3));
        assert!(wire.starts_with("@agw2|m=c|"));
        assert!(wire.len() <= 512);
    }

    #[test]
    fn stateful_engine_cross_file_sync_preserves_incoming_edges_csr_query_and_repeated_compaction()
    {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("pkg")).unwrap();
        std::fs::write(
            ws.join("pkg/auth.py"),
            "class AuthBase:\n    def verify_token(self):\n        return True\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("pkg/client.py"),
            "from pkg.auth import AuthBase\nclass OAuthClient(AuthBase):\n    def login(self):\n        return verify_token()\n",
        )
        .unwrap();
        // Rust file with impl BEFORE struct tests deferred has_method resolution
        std::fs::write(
            ws.join("pkg/store.rs"),
            "impl TokenStore {\n    pub fn refresh(&self) {}\n}\npub struct TokenStore {}\n",
        )
        .unwrap();

        let csr_path = dir.path().join("graph.csr");
        let mut engine = StatefulHypergraphEngine::new(Some(csr_path.clone()));
        let (rep1, _, _, _) = engine
            .sync_workspace_detailed(&ws, &[], None, None)
            .unwrap();
        assert_eq!(rep1.files_scanned, 3);
        assert_eq!(rep1.files_reindexed, 3);

        // Verify deferred Rust impl->struct has_method edge exists
        let has_rust_method = engine
            .graph
            .hyperedges
            .values()
            .any(|e| e.relation == "has_method");
        assert!(
            has_rust_method,
            "deferred impl-before-struct must emit has_method edge"
        );

        // Verify cross-file edges were resolved (client.py -> auth.py)
        let cross_file_calls = engine.graph.hyperedges.values().any(|e| {
            e.relation == "calls"
                && e.sources.iter().any(|s| {
                    engine
                        .graph
                        .get_node(*s)
                        .and_then(|n| n.source_file.as_deref())
                        == Some("pkg/client.py")
                })
                && e.targets.iter().any(|t| {
                    engine
                        .graph
                        .get_node(*t)
                        .and_then(|n| n.source_file.as_deref())
                        == Some("pkg/auth.py")
                })
        });
        assert!(
            cross_file_calls,
            "cross-file call edge client.py -> auth.py must exist"
        );

        // Exercise CSR-accelerated query_agw2_default
        assert!(engine.csr_lsm.live_node_count() > 0);
        let (wire_q, _clip_q, hits_q) = engine.query_agw2_default(
            "verify_token AuthBase",
            5,
            1,
            Agw2Mode::Compact,
            Some(512),
            None,
        );
        assert!(wire_q.starts_with("@agw2|m=c|"));
        assert!(!hits_q.is_empty());

        // Edit ONLY pkg/auth.py -> incremental sync must preserve incoming cross-file edge from client.py!
        std::fs::write(
            ws.join("pkg/auth.py"),
            "class AuthBase:\n    def verify_token(self):\n        return 1\n    def revoke(self):\n        return 0\n",
        )
        .unwrap();
        let (rep2, changed, removed, _) = engine
            .sync_workspace_detailed(&ws, &[], None, None)
            .unwrap();
        assert_eq!(rep2.files_reindexed, 1);
        assert_eq!(changed, vec!["pkg/auth.py".to_string()]);
        assert!(removed.is_empty());

        let preserved_cross_call = engine.graph.hyperedges.values().any(|e| {
            e.relation == "calls"
                && e.sources.iter().any(|s| {
                    engine
                        .graph
                        .get_node(*s)
                        .and_then(|n| n.source_file.as_deref())
                        == Some("pkg/client.py")
                })
                && e.targets.iter().any(|t| {
                    engine
                        .graph
                        .get_node(*t)
                        .and_then(|n| n.source_file.as_deref())
                        == Some("pkg/auth.py")
                })
        });
        assert!(
            preserved_cross_call,
            "1-file incremental edit must preserve incoming cross-file calls edge with original relation"
        );
        // CSR delta must NOT contain placeholder relation names
        assert!(
            !engine
                .graph
                .hyperedges
                .values()
                .any(|e| e.relation == "preserved_cross_file")
        );

        // Repeated compaction over an already-mapped CSR file must succeed (critical on Windows!)
        engine.compact_csr_to(&csr_path).unwrap();
        engine.compact_csr_to(&csr_path).unwrap();

        let first_id = hits_q[0].node_id;
        let (nbr_wire, _nbr_clip) = engine
            .neighbors_agw2(first_id, 1, Agw2Mode::Compact, Some(512))
            .unwrap();
        assert!(nbr_wire.starts_with("@agw2|m=c|"));

        if let Some(cid) = engine.graph.get_node(first_id).and_then(|n| n.community_id) {
            let (comm_wire, _comm_clip, count) =
                engine.community_agw2(cid, Agw2Mode::Compact, Some(512));
            assert!(count >= 1);
            assert!(comm_wire.starts_with("@agw2|m=c|"));
        }
    }

    #[test]
    fn deterministic_embedding_matches_char_shingles_reference_bit_for_bit() {
        let samples = [
            "",
            "a",
            "x",
            "verify_token AuthBase",
            "ha\u{0300}m_ki\u{0309}em_tra",
            "alpha beta 🚀 gamma",
            "ContextGovernorSelector summary with repeated tokens tokens",
        ];
        for sample in samples {
            let normalized = normalize_entity_label(sample);
            let mut accum = [0i32; QUANTIZED_VECTOR_DIM];
            for token in normalized.split_whitespace() {
                let h1 = xxh3_64_with_seed(token.as_bytes(), 0xA361_5EED_0001);
                let h2 = xxh3_64_with_seed(token.as_bytes(), 0xA361_5EED_0002);
                accum[(h1 as usize) % QUANTIZED_VECTOR_DIM] +=
                    if (h1 >> 63) == 0 { 16 } else { -16 };
                accum[(h2 as usize) % QUANTIZED_VECTOR_DIM] += if (h2 >> 63) == 0 { 8 } else { -8 };
            }
            for shingle in char_shingles_3(&normalized) {
                let h = xxh3_64_with_seed(shingle.as_bytes(), 0xA361_5EED_0003);
                accum[(h as usize) % QUANTIZED_VECTOR_DIM] += if (h >> 63) == 0 { 3 } else { -3 };
            }
            let max_abs = accum.iter().map(|v| v.abs()).max().unwrap_or(1).max(1);
            let expected: Vec<i8> = accum
                .iter()
                .map(|&v| ((v * 127) / max_abs).clamp(-127, 127) as i8)
                .collect();
            assert_eq!(
                deterministic_quantized_embedding(sample),
                expected,
                "embedding mismatch for sample {sample:?}"
            );
        }
    }

    #[test]
    fn targeted_changed_paths_sync_updates_deletes_and_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("pkg")).unwrap();
        std::fs::write(
            ws.join("pkg/auth.py"),
            "class AuthBase:\n    def verify_token(self):\n        return True\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("pkg/client.py"),
            "from pkg.auth import AuthBase\ndef run_client():\n    return verify_token()\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("pkg/extra.py"),
            "def temp_helper():\n    return 42\n",
        )
        .unwrap();

        let csr_path = dir.path().join("graph.csr");
        let mut engine = StatefulHypergraphEngine::new(Some(csr_path));
        let (rep_init, _, _, _) = engine
            .sync_workspace_detailed(&ws, &[], None, Some(100))
            .unwrap();
        assert_eq!(rep_init.files_scanned, 3);
        assert_eq!(rep_init.files_reindexed, 3);

        std::fs::write(
            ws.join("pkg/auth.py"),
            "class AuthBase:\n    def verify_token(self):\n        return 2\n    def refresh_token(self):\n        return 3\n",
        )
        .unwrap();
        let targets = vec![
            "pkg/auth.py".to_string(),
            "../outside.py".to_string(),
            "/etc/passwd".to_string(),
            "C:\\Windows\\System32\\cmd.exe".to_string(),
        ];
        let (rep_inc, changed, removed, _) = engine
            .sync_workspace_detailed(&ws, &[], Some(&targets), Some(200))
            .unwrap();
        assert_eq!(rep_inc.files_scanned, 1);
        assert_eq!(rep_inc.files_reindexed, 1);
        assert_eq!(changed, vec!["pkg/auth.py".to_string()]);
        assert!(removed.is_empty());
        assert!(
            engine
                .graph
                .nodes()
                .values()
                .any(|n| n.label.contains("refresh_token"))
        );
        assert!(
            engine.graph.hyperedges().values().any(|e| {
                e.relation == "calls"
                    && e.sources.iter().any(|s| {
                        engine
                            .graph
                            .get_node(*s)
                            .and_then(|n| n.source_file.as_deref())
                            == Some("pkg/client.py")
                    })
                    && e.targets.iter().any(|t| {
                        engine
                            .graph
                            .get_node(*t)
                            .and_then(|n| n.source_file.as_deref())
                            == Some("pkg/auth.py")
                    })
            }),
            "targeted 1-file sync must preserve incoming cross-file calls edge"
        );

        // Delete pkg/extra.py via targeted changed_paths
        std::fs::remove_file(ws.join("pkg/extra.py")).unwrap();
        let del_targets = vec!["pkg/extra.py".to_string()];
        let (rep_del, changed_del, removed_del, _) = engine
            .sync_workspace_detailed(&ws, &[], Some(&del_targets), Some(300))
            .unwrap();
        assert_eq!(rep_del.files_removed, 1);
        assert!(changed_del.is_empty());
        assert_eq!(removed_del, vec!["pkg/extra.py".to_string()]);
        assert!(
            !engine
                .graph
                .nodes()
                .values()
                .any(|n| n.source_file.as_deref() == Some("pkg/extra.py"))
        );

        // Serde round-trip restores secondary indexes automatically on first mutation
        let json = serde_json::to_string(&engine.graph).unwrap();
        let mut restored: MemoryHypergraph = serde_json::from_str(&json).unwrap();
        assert!(!restored.has_indexes());
        let removed_ids = restored.remove_nodes_for_file("pkg/client.py");
        assert!(restored.has_indexes());
        assert!(!removed_ids.is_empty());
    }

    #[test]
    fn compact_csr_to_preserves_lsm_state_when_write_fails() {
        let mut engine = StatefulHypergraphEngine::new(None);
        let mut node = HyperNode::new(1, "SurvivingNode", HyperNodeKind::Symbol);
        node.source_file = Some("src/a.rs".to_string());
        engine
            .upsert_delta(vec![node], Vec::new(), false, false)
            .unwrap();
        let before_live = engine.csr_lsm.live_node_count();
        assert_eq!(before_live, 1);
        let bad_path = std::env::temp_dir();
        assert!(engine.compact_csr_to(&bad_path).is_err());
        assert_eq!(engine.csr_lsm.live_node_count(), before_live);
    }

    #[test]
    fn upsert_delta_tracks_moved_and_fileless_nodes_in_csr_lsm() {
        let mut engine = StatefulHypergraphEngine::new(None);
        let mut moved = HyperNode::new(1, "MovedSym", HyperNodeKind::Symbol);
        moved.source_file = Some("a.rs".to_string());
        let fileless = HyperNode::new(2, "ConceptMemory", HyperNodeKind::Concept);
        engine
            .upsert_delta(vec![moved, fileless], Vec::new(), false, false)
            .unwrap();
        assert_eq!(engine.csr_lsm.live_node_count(), 2);

        let mut moved_to_b = HyperNode::new(1, "MovedSym", HyperNodeKind::Symbol);
        moved_to_b.source_file = Some("b.rs".to_string());
        engine
            .upsert_delta(vec![moved_to_b], Vec::new(), false, false)
            .unwrap();

        // Removing a.rs must not drop node 1 now residing in b.rs
        let mut dummy_a = HyperNode::new(3, "TempA", HyperNodeKind::Symbol);
        dummy_a.source_file = Some("a.rs".to_string());
        engine
            .upsert_delta(vec![dummy_a], Vec::new(), false, false)
            .unwrap();
        engine
            .upsert_delta_with_removals(Vec::new(), Vec::new(), &[3], &[], false, false)
            .unwrap();
        assert_eq!(engine.csr_lsm.live_node_count(), 2);
    }

    #[test]
    fn remap_communities_handles_u32_max_without_overflow() {
        let prev = BTreeMap::from([(1u128, u32::MAX)]);
        let curr = BTreeMap::from([(1u32, vec![2u128])]);
        let remapped = remap_communities_to_previous(&prev, &curr);
        assert_eq!(remapped.len(), 1);
    }
}
