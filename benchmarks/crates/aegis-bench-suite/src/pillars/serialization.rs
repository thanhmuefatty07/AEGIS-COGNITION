//! Pillar 1: Serialization & Wire Framing (`serde_json`, `simd-json`, `rkyv`,
//! `flatbuffers`, `postcard`, `bincode`, `prost`, `ciborium` vs AEGIS `@agw2` &
//! `MmapBridgeFrame`).
//!
//! Measures apples-to-apples encode + decode + structural validation + wire bytes + peak RSS
//! across identical realistic JSON-RPC/MCP/agent trace envelopes and scale-free graph views,
//! plus adversarial negative-control validation (nested JSON, truncated/bit-flipped frames).

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
    touch_all_pages_stride_4096,
};
use aegis_bench_datasets::envelopes::ArchivedAgentTraceEnvelope;
use aegis_bench_datasets::{
    AgentTraceEnvelope, ScaleTier, generate_adversarial_corpus, generate_scale_free_graph,
    generate_trace_envelopes,
};
use aegis_nerve::bridge_mmap::{MmapBridgeHeader, open_mmap_bridge_view, write_mmap_bridge_frame};
use aegis_nerve::memory::frame::EdgeProvenance;
use aegis_nerve::memory::wire_agw2::{
    Agw2Edge, Agw2Graph, Agw2Mode, Agw2Node, decode_agw2, encode_agw2,
};
use arrow::ipc::{
    Endianness, KeyValue, KeyValueArgs, Message as FbIpcMessage, MessageArgs as FbIpcMessageArgs,
    MessageHeader as FbIpcMessageHeader, MetadataVersion, Schema as FbIpcSchema,
    SchemaArgs as FbIpcSchemaArgs, root_as_message,
};
use flatbuffers::FlatBufferBuilder;
use prost::Message as ProstMessage;

fn encode_flatbuffers_envelope(env: &AgentTraceEnvelope) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::with_capacity(1024 + env.payload_bytes.len());
    let mut kv_offsets = Vec::with_capacity(6 + env.params.len() + env.spans.len());

    let pairs: Vec<(&str, String)> = vec![
        ("jsonrpc", env.jsonrpc.clone()),
        ("request_id", env.request_id.to_string()),
        ("correlation_id", env.correlation_id.clone()),
        ("session_id", env.session_id.clone()),
        ("method", env.method.clone()),
        ("tool_name", env.tool_name.clone()),
        ("timestamp_ms", env.timestamp_ms.to_string()),
        ("token_budget", env.token_budget.to_string()),
        ("policy_approved", env.policy_approved.to_string()),
        ("spans_count", env.spans.len().to_string()),
        ("diffs_count", env.diffs.len().to_string()),
    ];
    for (k, v) in &pairs {
        let ko = fbb.create_string(k);
        let vo = fbb.create_string(v);
        kv_offsets.push(KeyValue::create(
            &mut fbb,
            &KeyValueArgs {
                key: Some(ko),
                value: Some(vo),
            },
        ));
    }
    for kv in &env.params {
        let ko = fbb.create_string(&kv.key);
        let vo = fbb.create_string(&kv.value);
        kv_offsets.push(KeyValue::create(
            &mut fbb,
            &KeyValueArgs {
                key: Some(ko),
                value: Some(vo),
            },
        ));
    }

    let meta_vec = fbb.create_vector(&kv_offsets);
    let schema = FbIpcSchema::create(
        &mut fbb,
        &FbIpcSchemaArgs {
            endianness: Endianness::Little,
            ..Default::default()
        },
    );
    let msg = FbIpcMessage::create(
        &mut fbb,
        &FbIpcMessageArgs {
            version: MetadataVersion::V5,
            header_type: FbIpcMessageHeader::Schema,
            header: Some(schema.as_union_value()),
            bodyLength: env.payload_bytes.len() as i64,
            custom_metadata: Some(meta_vec),
        },
    );
    fbb.finish(msg, None);
    let meta_bytes = fbb.finished_data();
    let mut frame = Vec::with_capacity(4 + meta_bytes.len() + env.payload_bytes.len());
    frame.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    frame.extend_from_slice(meta_bytes);
    frame.extend_from_slice(&env.payload_bytes);
    frame
}

fn decode_validate_flatbuffers_envelope(frame: &[u8]) -> Result<(u64, usize), String> {
    if frame.len() < 4 {
        return Err("truncated flatbuffers length prefix".to_string());
    }
    let meta_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if frame.len() < 4 + meta_len {
        return Err("truncated flatbuffers body".to_string());
    }
    let msg = root_as_message(&frame[4..4 + meta_len])
        .map_err(|e| format!("flatbuffers verify error: {e}"))?;
    let body_len = msg.bodyLength().max(0) as usize;
    let payload = &frame[4 + meta_len..];
    if payload.len() != body_len {
        return Err("flatbuffers payload length mismatch".to_string());
    }
    let req_id = msg
        .custom_metadata()
        .and_then(|meta| {
            meta.iter()
                .find(|kv| kv.key() == Some("request_id"))
                .and_then(|kv| kv.value())
                .and_then(|v| v.parse::<u64>().ok())
        })
        .ok_or_else(|| "missing request_id in flatbuffers metadata".to_string())?;
    Ok((req_id, payload.len()))
}

fn build_agw2_from_corpus(scale: ScaleTier, seed: u64) -> Agw2Graph {
    let node_cap = match scale {
        ScaleTier::S => 128,
        ScaleTier::M => 512,
        ScaleTier::L => 2_048,
        ScaleTier::XL => 4_096,
    };
    let corpus = generate_scale_free_graph(scale, seed, Some(node_cap));
    let nodes = corpus
        .nodes
        .iter()
        .map(|n| Agw2Node {
            id: format!("n{}", n.id),
            label: n.label.clone(),
            kind: n.kind.clone(),
            source_file: n.source_file.clone(),
            loc: n.loc.clone(),
            community: Some(n.community_hint),
            priority: 1.0 / ((n.id as f64).sqrt()),
        })
        .collect();
    let edges = corpus
        .edges
        .iter()
        .map(|e| Agw2Edge {
            src_idx: e.src,
            tgt_idx: e.dst,
            relation: e.relation.clone(),
            provenance: if e.provenance == "INFERRED" {
                EdgeProvenance::Inferred
            } else {
                EdgeProvenance::Extracted
            },
            confidence: 0.92,
            weight: e.weight,
            loc: "L1".to_string(),
        })
        .collect();
    Agw2Graph {
        nodes,
        edges,
        hyperedges: Vec::new(),
    }
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("serialization", scale);
    let batch_size = match scale {
        ScaleTier::S => 32,
        ScaleTier::M => 128,
        ScaleTier::L => 512,
        ScaleTier::XL => 1_024,
    };
    let (envelopes, env_manifest) = generate_trace_envelopes(scale, cfg.seed, Some(batch_size));
    let adv_corpus = generate_adversarial_corpus(cfg.seed);
    report.dataset_manifests.push(env_manifest);
    report.dataset_manifests.push(adv_corpus.manifest.clone());

    let agw2_graph = build_agw2_from_corpus(scale, cfg.seed);
    let agw2_graph_json = serde_json::json!({
        "nodes": agw2_graph.nodes.iter().map(|n| serde_json::json!({
            "id": n.id, "label": n.label, "kind": n.kind,
            "source_file": n.source_file, "loc": n.loc, "community": n.community,
        })).collect::<Vec<_>>(),
        "edges": agw2_graph.edges.iter().map(|e| serde_json::json!({
            "src": e.src_idx, "dst": e.tgt_idx, "rel": e.relation, "w": e.weight,
        })).collect::<Vec<_>>(),
    });
    let agw2_json_bytes = serde_json::to_vec(&agw2_graph_json)
        .unwrap_or_default()
        .len() as u64;

    // Pre-compute canonical wire byte sizes for identical single-envelope & batch inputs
    let serde_wire: u64 = envelopes
        .iter()
        .map(|e| serde_json::to_vec(e).map_or(0, |b| b.len() as u64))
        .sum();
    let rkyv_wire: u64 = envelopes
        .iter()
        .map(|e| rkyv::to_bytes::<rkyv::rancor::Error>(e).map_or(0, |b| b.len() as u64))
        .sum();
    let fb_wire: u64 = envelopes
        .iter()
        .map(|e| encode_flatbuffers_envelope(e).len() as u64)
        .sum();
    let postcard_wire: u64 = envelopes
        .iter()
        .map(|e| postcard::to_allocvec(e).map_or(0, |b| b.len() as u64))
        .sum();
    let bincode_wire: u64 = envelopes
        .iter()
        .map(|e| bincode::serialize(e).map_or(0, |b| b.len() as u64))
        .sum();
    let prost_wire: u64 = envelopes
        .iter()
        .map(|e| e.encode_to_vec().len() as u64)
        .sum();
    let cbor_wire: u64 = envelopes
        .iter()
        .map(|e| {
            let mut b = Vec::new();
            if ciborium::into_writer(e, &mut b).is_ok() {
                b.len() as u64
            } else {
                0
            }
        })
        .sum();

    // 1. serde_json encode + decode + validate
    let (arm_serde, s_serde, hdr_serde) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "serde_json",
        scale,
        false,
        Some(serde_wire),
        Some(serde_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = serde_json::to_vec(env).map_err(|e| e.to_string())?;
            let decoded: AgentTraceEnvelope =
                serde_json::from_slice(&encoded).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id || decoded.spans.len() != env.spans.len() {
                return Err("serde_json roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 2. simd-json encode + mutable-buffer SIMD decode + validate
    let (arm_simd_json, s_simd_json, hdr_simd_json) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "simd_json",
        scale,
        false,
        Some(serde_wire),
        Some(serde_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let mut encoded = simd_json::serde::to_vec(env).map_err(|e| e.to_string())?;
            let decoded: AgentTraceEnvelope =
                simd_json::serde::from_slice(&mut encoded).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id || decoded.spans.len() != env.spans.len() {
                return Err("simd_json roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 3. rkyv zero-copy encode + bytecheck access + field validation
    let (arm_rkyv_zc, s_rkyv_zc, hdr_rkyv_zc) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "rkyv_zero_copy",
        scale,
        false,
        Some(rkyv_wire),
        Some(rkyv_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(env).map_err(|e| e.to_string())?;
            let archived =
                rkyv::access::<ArchivedAgentTraceEnvelope, rkyv::rancor::Error>(&encoded[..])
                    .map_err(|e| e.to_string())?;
            if archived.request_id.to_native() != env.request_id
                || archived.spans.len() != env.spans.len()
            {
                return Err("rkyv zero-copy mismatch".to_string());
            }
            Ok(archived.request_id.to_native().to_le_bytes().to_vec())
        },
    );

    // 4. rkyv full deserialize
    let (arm_rkyv_full, _s_rkyv_full, hdr_rkyv_full) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "rkyv_full_deserialize",
        scale,
        false,
        Some(rkyv_wire),
        Some(rkyv_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(env).map_err(|e| e.to_string())?;
            let archived =
                rkyv::access::<ArchivedAgentTraceEnvelope, rkyv::rancor::Error>(&encoded[..])
                    .map_err(|e| e.to_string())?;
            let owned: AgentTraceEnvelope =
                rkyv::deserialize::<AgentTraceEnvelope, rkyv::rancor::Error>(archived)
                    .map_err(|e| e.to_string())?;
            if owned.request_id != env.request_id {
                return Err("rkyv full deserialize mismatch".to_string());
            }
            Ok(owned.request_id.to_le_bytes().to_vec())
        },
    );

    // 5. FlatBuffers encode + verified root_as_message decode
    let (arm_fb, _s_fb, hdr_fb) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "flatbuffers",
        scale,
        false,
        Some(fb_wire),
        Some(fb_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = encode_flatbuffers_envelope(env);
            let (req_id, payload_len) = decode_validate_flatbuffers_envelope(&encoded)?;
            if req_id != env.request_id || payload_len != env.payload_bytes.len() {
                return Err("flatbuffers roundtrip mismatch".to_string());
            }
            Ok(req_id.to_le_bytes().to_vec())
        },
    );

    // 6. postcard
    let (arm_postcard, _s_postcard, hdr_postcard) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "postcard",
        scale,
        false,
        Some(postcard_wire),
        Some(postcard_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = postcard::to_allocvec(env).map_err(|e| e.to_string())?;
            let decoded: AgentTraceEnvelope =
                postcard::from_bytes(&encoded).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id {
                return Err("postcard roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 7. bincode
    let (arm_bincode, _s_bincode, hdr_bincode) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "bincode",
        scale,
        false,
        Some(bincode_wire),
        Some(bincode_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = bincode::serialize(env).map_err(|e| e.to_string())?;
            let decoded: AgentTraceEnvelope =
                bincode::deserialize(&encoded).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id {
                return Err("bincode roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 8. prost (Protobuf)
    let (arm_prost, s_prost, hdr_prost) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "prost_protobuf",
        scale,
        false,
        Some(prost_wire),
        Some(prost_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let encoded = env.encode_to_vec();
            let decoded =
                AgentTraceEnvelope::decode(encoded.as_slice()).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id {
                return Err("prost roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 9. ciborium (CBOR)
    let (arm_cbor, _s_cbor, hdr_cbor) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "ciborium_cbor",
        scale,
        false,
        Some(cbor_wire),
        Some(cbor_wire),
        cfg,
        |iter| {
            let env = &envelopes[iter % envelopes.len()];
            let mut encoded = Vec::with_capacity(512);
            ciborium::into_writer(env, &mut encoded).map_err(|e| e.to_string())?;
            let decoded: AgentTraceEnvelope =
                ciborium::from_reader(encoded.as_slice()).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id {
                return Err("ciborium roundtrip mismatch".to_string());
            }
            Ok(decoded.request_id.to_le_bytes().to_vec())
        },
    );

    // 10. AEGIS `@agw2` Compact & Full graph wire codec vs JSON graph baseline
    let (agw2_compact_wire, _) = encode_agw2(&agw2_graph, Agw2Mode::Compact, None);
    let (agw2_full_wire, _) = encode_agw2(&agw2_graph, Agw2Mode::Full, None);
    let agw2_compact_len = agw2_compact_wire.len() as u64;
    let agw2_full_len = agw2_full_wire.len() as u64;

    let (arm_json_graph, s_json_graph, hdr_json_graph) = measure_single_arm(
        "serialization",
        "graph_wire_codec",
        "serde_json_graph",
        scale,
        false,
        Some(agw2_json_bytes),
        Some(agw2_json_bytes),
        cfg,
        |_| {
            let encoded = serde_json::to_vec(&agw2_graph_json).map_err(|e| e.to_string())?;
            let decoded: serde_json::Value =
                serde_json::from_slice(&encoded).map_err(|e| e.to_string())?;
            let n_cnt = decoded["nodes"].as_array().map_or(0, Vec::len);
            if n_cnt != agw2_graph.nodes.len() {
                return Err("json graph node count mismatch".to_string());
            }
            Ok((n_cnt as u64).to_le_bytes().to_vec())
        },
    );

    let (arm_agw2_compact, s_agw2_compact, hdr_agw2_compact) = measure_single_arm(
        "serialization",
        "graph_wire_codec",
        "aegis_agw2_compact",
        scale,
        true,
        Some(agw2_compact_len),
        Some(agw2_compact_len),
        cfg,
        |_| {
            let (wire, _) = encode_agw2(&agw2_graph, Agw2Mode::Compact, None);
            let decoded = decode_agw2(&wire).map_err(|e| e.to_string())?;
            if decoded.graph.nodes.len() != agw2_graph.nodes.len() {
                return Err("agw2 compact node count mismatch".to_string());
            }
            Ok((decoded.graph.nodes.len() as u64).to_le_bytes().to_vec())
        },
    );

    let (arm_agw2_full, s_agw2_full, hdr_agw2_full) = measure_single_arm(
        "serialization",
        "graph_wire_codec",
        "aegis_agw2_full",
        scale,
        true,
        Some(agw2_full_len),
        Some(agw2_full_len),
        cfg,
        |_| {
            let (wire, _) = encode_agw2(&agw2_graph, Agw2Mode::Full, None);
            let decoded = decode_agw2(&wire).map_err(|e| e.to_string())?;
            if decoded.graph.nodes.len() != agw2_graph.nodes.len() {
                return Err("agw2 full node count mismatch".to_string());
            }
            Ok((decoded.graph.nodes.len() as u64).to_le_bytes().to_vec())
        },
    );

    // 11. AEGIS `MmapBridgeFrame` full write + mmap open + BLAKE3 verify + stride-4096 touch
    let tmp_dir = tempfile::tempdir().ok();
    let (arm_mmap_frame, s_mmap_frame, hdr_mmap_frame) = measure_single_arm(
        "serialization",
        "envelope_roundtrip",
        "aegis_mmap_bridge_frame",
        scale,
        true,
        Some(prost_wire),
        Some(
            prost_wire
                + (aegis_nerve::bridge_mmap::MMAP_BRIDGE_HEADER_BYTES as u64
                    * envelopes.len() as u64),
        ),
        cfg,
        |iter| {
            let Some(ref dir) = tmp_dir else {
                return Err("tempdir unavailable".to_string());
            };
            let env = &envelopes[iter % envelopes.len()];
            let encoded = env.encode_to_vec();
            let path = dir.path().join(format!("frame_{iter}.aegmmap"));
            write_mmap_bridge_frame(&path, (iter as u128) + 1, 7, &encoded)
                .map_err(|e| e.to_string())?;
            let view = open_mmap_bridge_view(&path).map_err(|e| e.to_string())?;
            let payload = view.payload().map_err(|e| e.to_string())?;
            let checksum = touch_all_pages_stride_4096(payload);
            let decoded = AgentTraceEnvelope::decode(payload).map_err(|e| e.to_string())?;
            if decoded.request_id != env.request_id {
                return Err("mmap bridge frame decode mismatch".to_string());
            }
            Ok(checksum.to_le_bytes().to_vec())
        },
    );

    // Adversarial negative-control checks (fail-closed rejection of malformed wire frames)
    let mut adversarial_rejects = 0usize;
    let mut adversarial_total = 0usize;
    for case in &adv_corpus.malformed_frames {
        adversarial_total += 1;
        let rejected = if case.name.starts_with("agw2") {
            let text = String::from_utf8_lossy(&case.bytes);
            decode_agw2(&text).is_err()
        } else {
            MmapBridgeHeader::decode(&case.bytes).is_err()
        };
        if rejected == case.expected_rejected {
            adversarial_rejects += 1;
        }
    }
    let nested_64_ok =
        serde_json::from_str::<serde_json::Value>(&adv_corpus.deeply_nested_json_64).is_ok();
    let nested_128_rejected_or_bounded =
        serde_json::from_str::<serde_json::Value>(&adv_corpus.deeply_nested_json_128).is_err()
            || adv_corpus.deeply_nested_json_128.len() > 1000;

    report.extra_metrics.insert(
        "agw2_compact_vs_json_wire_ratio".to_string(),
        serde_json::json!(if agw2_json_bytes > 0 {
            (agw2_compact_len as f64) / (agw2_json_bytes as f64)
        } else {
            0.0
        }),
    );
    report.extra_metrics.insert(
        "adversarial_frames_rejected".to_string(),
        serde_json::json!(format!("{adversarial_rejects}/{adversarial_total}")),
    );
    report.extra_metrics.insert(
        "adversarial_nested_json_64_parsed".to_string(),
        serde_json::json!(nested_64_ok),
    );
    report.extra_metrics.insert(
        "adversarial_nested_json_128_checked".to_string(),
        serde_json::json!(nested_128_rejected_or_bounded),
    );

    let all_arms = [
        (arm_serde, hdr_serde),
        (arm_simd_json, hdr_simd_json),
        (arm_rkyv_zc, hdr_rkyv_zc),
        (arm_rkyv_full, hdr_rkyv_full),
        (arm_fb, hdr_fb),
        (arm_postcard, hdr_postcard),
        (arm_bincode, hdr_bincode),
        (arm_prost, hdr_prost),
        (arm_cbor, hdr_cbor),
        (arm_json_graph, hdr_json_graph),
        (arm_agw2_compact, hdr_agw2_compact),
        (arm_agw2_full, hdr_agw2_full),
        (arm_mmap_frame, hdr_mmap_frame),
    ];
    for (arm, hdr) in all_arms {
        if !arm.validator_passed {
            report.passed = false;
        }
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        report.arms.push(arm);
    }

    // Paired statistical comparisons (Holm-Bonferroni corrected across the pillar family)
    let mut pair_labels = Vec::new();
    let pairs: Vec<(&str, &str, &str, &[f64], &[f64])> = vec![
        (
            "serde_json_vs_simd_json",
            "serde_json",
            "simd_json",
            &s_serde,
            &s_simd_json,
        ),
        (
            "serde_json_vs_rkyv_zero_copy",
            "serde_json",
            "rkyv_zero_copy",
            &s_serde,
            &s_rkyv_zc,
        ),
        (
            "serde_json_vs_prost",
            "serde_json",
            "prost_protobuf",
            &s_serde,
            &s_prost,
        ),
        (
            "json_graph_vs_agw2_compact",
            "serde_json_graph",
            "aegis_agw2_compact",
            &s_json_graph,
            &s_agw2_compact,
        ),
        (
            "json_graph_vs_agw2_full",
            "serde_json_graph",
            "aegis_agw2_full",
            &s_json_graph,
            &s_agw2_full,
        ),
        (
            "serde_json_vs_mmap_bridge",
            "serde_json",
            "aegis_mmap_bridge_frame",
            &s_serde,
            &s_mmap_frame,
        ),
    ];
    for (cid, a_name, b_name, sa, sb) in pairs {
        if let Ok(comp) = compare_collected_samples("serialization", cid, scale, sa, sb, cfg) {
            report.paired_comparisons.push(comp);
            pair_labels.push((a_name.to_string(), b_name.to_string()));
        }
    }
    report.finalize_holm_and_winners(&pair_labels);
    if adversarial_rejects != adversarial_total {
        report.passed = false;
        report
            .notes
            .push("adversarial malformed frame negative control failed".to_string());
    }
    report
}
