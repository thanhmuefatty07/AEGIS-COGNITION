//! Realistic nested JSON-RPC / MCP / agent tool-call trace envelopes with correlation IDs,
//! span hierarchies, bounded parameter payloads, and unified diffs.
//!
//! Derives `serde::Serialize`/`Deserialize`, `rkyv::Archive`/`Serialize`/`Deserialize`, AND
//! `prost::Message` so every serialization comparator encodes/decodes the EXACT same model.

use crate::prng::{ManifestHasher, SplitMix64};
use crate::{DatasetManifest, ScaleTier};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

#[derive(
    Clone,
    PartialEq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
    prost::Message,
)]
pub struct DiffHunk {
    #[prost(string, tag = "1")]
    pub file_path: String,
    #[prost(uint32, tag = "2")]
    pub old_start: u32,
    #[prost(uint32, tag = "3")]
    pub new_start: u32,
    #[prost(string, repeated, tag = "4")]
    pub removed_lines: Vec<String>,
    #[prost(string, repeated, tag = "5")]
    pub added_lines: Vec<String>,
}

#[derive(
    Clone,
    PartialEq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
    prost::Message,
)]
pub struct TraceSpan {
    #[prost(string, tag = "1")]
    pub span_id: String,
    #[prost(string, tag = "2")]
    pub parent_span_id: String,
    #[prost(string, tag = "3")]
    pub operation: String,
    #[prost(uint64, tag = "4")]
    pub start_us: u64,
    #[prost(uint64, tag = "5")]
    pub duration_us: u64,
    #[prost(string, tag = "6")]
    pub status: String,
    #[prost(string, repeated, tag = "7")]
    pub tags: Vec<String>,
}

#[derive(
    Clone,
    PartialEq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
    prost::Message,
)]
pub struct KeyValueEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(
    Clone,
    PartialEq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
    prost::Message,
)]
pub struct AgentTraceEnvelope {
    #[prost(string, tag = "1")]
    pub jsonrpc: String,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(string, tag = "3")]
    pub correlation_id: String,
    #[prost(string, tag = "4")]
    pub session_id: String,
    #[prost(string, tag = "5")]
    pub method: String,
    #[prost(string, tag = "6")]
    pub tool_name: String,
    #[prost(uint64, tag = "7")]
    pub timestamp_ms: u64,
    #[prost(uint32, tag = "8")]
    pub token_budget: u32,
    #[prost(double, tag = "9")]
    pub confidence: f64,
    #[prost(bool, tag = "10")]
    pub policy_approved: bool,
    #[prost(message, repeated, tag = "11")]
    pub params: Vec<KeyValueEntry>,
    #[prost(message, repeated, tag = "12")]
    pub spans: Vec<TraceSpan>,
    #[prost(message, repeated, tag = "13")]
    pub diffs: Vec<DiffHunk>,
    #[prost(bytes = "vec", tag = "14")]
    pub payload_bytes: Vec<u8>,
}

const MCP_METHODS: [&str; 6] = [
    "tools/call",
    "resources/read",
    "aese/verify_change",
    "graph/impact",
    "aegis/audit_vote",
    "sandbox/execute",
];

const TOOL_NAMES: [&str; 8] = [
    "graph_query",
    "graph_impact",
    "aese_verify_change",
    "aese_benchmark_gate",
    "sandbox_exec",
    "read_file",
    "search_evidence",
    "seal_artifact",
];

const FILES: [&str; 6] = [
    "core/rust/src/replay.rs",
    "core/rust/src/shm.rs",
    "core/rust/src/mvcc.rs",
    "core/rust/src/memory/hypergraph.rs",
    "aegis_cognition/verification/facade.py",
    "aegis_cognition/mcp_server.py",
];

/// Generate deterministic realistic JSON-RPC/MCP/agent tool-call trace envelopes
/// paired with a cryptographic [`DatasetManifest`].
pub fn generate_trace_envelopes(
    tier: ScaleTier,
    seed: u64,
    override_count: Option<usize>,
) -> (Vec<AgentTraceEnvelope>, DatasetManifest) {
    let count = override_count.unwrap_or_else(|| tier.envelope_batch_count());
    let mut rng = SplitMix64::from_label(seed, "mcp-agent-trace-envelopes", count as u64);
    let mut envelopes = Vec::with_capacity(count);
    let mut hasher = ManifestHasher::new();

    for i in 0..count {
        let method = MCP_METHODS[rng.bounded_usize(MCP_METHODS.len())].to_string();
        let tool_name = TOOL_NAMES[rng.bounded_usize(TOOL_NAMES.len())].to_string();
        let corr_hi = rng.next_u64();
        let corr_lo = rng.next_u64();
        let correlation_id = format!("corr-{corr_hi:016x}-{corr_lo:08x}");
        let session_id = format!("sess-{:08x}", (i / 16) as u32 ^ 0xAE61);
        let span_count = 2 + rng.bounded_usize(4);
        let mut spans = Vec::with_capacity(span_count);
        let base_us = 1_733_400_000_000_000u64 + (i as u64) * 1_250;
        for s in 0..span_count {
            spans.push(TraceSpan {
                span_id: format!("sp-{i:06}-{s}"),
                parent_span_id: if s == 0 {
                    "root".to_string()
                } else {
                    format!("sp-{i:06}-{}", s - 1)
                },
                operation: format!("{tool_name}::stage_{s}"),
                start_us: base_us + (s as u64) * 140,
                duration_us: 45 + (rng.next_u64() % 1_800),
                status: if s + 1 == span_count && i % 19 == 0 {
                    "RETRY_BACKOFF".to_string()
                } else {
                    "OK".to_string()
                },
                tags: vec![
                    format!("tier={}", tier.as_str()),
                    format!("lane={}", if i % 4 == 0 { "critical" } else { "normal" }),
                    format!("worker={}", i % 8),
                ],
            });
        }

        let diff_count = 1 + rng.bounded_usize(2);
        let mut diffs = Vec::with_capacity(diff_count);
        for d in 0..diff_count {
            let file_path = FILES[(i + d) % FILES.len()].to_string();
            let line = 40 + (rng.next_u32() % 600);
            diffs.push(DiffHunk {
                file_path,
                old_start: line,
                new_start: line,
                removed_lines: vec![format!("- let old_limit_{d} = config.max_retries.min(4);")],
                added_lines: vec![
                    format!("+ let bounded_limit_{d} = config.max_retries.clamp(1, 16);"),
                    format!("+ audit_receipt.record_bound({i}, bounded_limit_{d});"),
                ],
            });
        }

        let payload_len = rng.next_log_normal_usize(6.0, 0.75, 128, 4096);
        let mut payload_bytes = vec![0u8; payload_len];
        rng.fill_bytes(&mut payload_bytes);

        let params = vec![
            KeyValueEntry {
                key: "query".to_string(),
                value: format!("impact closure for {tool_name} epoch {i}"),
            },
            KeyValueEntry {
                key: "scope".to_string(),
                value: "USER_PRIVATE".to_string(),
            },
            KeyValueEntry {
                key: "max_hops".to_string(),
                value: ((i % 4) + 1).to_string(),
            },
            KeyValueEntry {
                key: "strict_fail_closed".to_string(),
                value: "true".to_string(),
            },
        ];

        hasher.update_u64(i as u64);
        hasher.update(correlation_id.as_bytes());
        hasher.update(method.as_bytes());
        hasher.update(&payload_bytes);

        envelopes.push(AgentTraceEnvelope {
            jsonrpc: "2.0".to_string(),
            request_id: (i as u64) + 1,
            correlation_id,
            session_id,
            method,
            tool_name,
            timestamp_ms: 1_733_400_000_000u64 + (i as u64) * 15,
            token_budget: 2048 + ((i % 8) as u32) * 512,
            confidence: 0.65 + (rng.next_f64_unit() * 0.34),
            policy_approved: i % 13 != 0,
            params,
            spans,
            diffs,
            payload_bytes,
        });
    }

    let manifest = hasher.finalize(
        "mcp_agent_trace_envelopes",
        tier,
        seed,
        envelopes.len(),
        "jsonrpc_mcp_nested_spans_diffs_lognormal_payload",
    );
    (envelopes, manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn envelopes_roundtrip_across_serde_rkyv_and_prost() {
        let (envs, manifest) = generate_trace_envelopes(ScaleTier::S, 99, Some(8));
        assert_eq!(envs.len(), 8);
        assert_eq!(manifest.record_count, 8);
        let first = &envs[0];

        let json = serde_json::to_vec(first).unwrap();
        let from_json: AgentTraceEnvelope = serde_json::from_slice(&json).unwrap();
        assert_eq!(&from_json, first);

        let rkyv_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(first).unwrap();
        let archived =
            rkyv::access::<ArchivedAgentTraceEnvelope, rkyv::rancor::Error>(&rkyv_bytes).unwrap();
        let from_rkyv: AgentTraceEnvelope =
            rkyv::deserialize::<AgentTraceEnvelope, rkyv::rancor::Error>(archived).unwrap();
        assert_eq!(&from_rkyv, first);

        let pb = first.encode_to_vec();
        let from_pb = AgentTraceEnvelope::decode(pb.as_slice()).unwrap();
        assert_eq!(&from_pb, first);
    }
}
