//! Pillar 4: Dual Graph Engines (`aegis-graph-core` structural codebase graph +
//! `core/rust/src/memory/hypergraph` + `aegis-accel-kernels` CSR 20-iter PPR).
//!
//! Benchmarks power-law scale-free code graphs (`S..XL`) covering:
//! - CSR build & mmap snapshot (`AEGCSR2`)
//! - 20-iter Personalized PageRank: **Scalar vs Rayon+SIMD vs Metal 4 GPU (`macos`)**
//!   with numerical parity verification (`max_abs_diff < 1e-4`)
//! - Leiden community clustering
//! - Entity deduplication guard ablation (full guards vs ablated guards)
//! - Multi-hop blast-radius impact closure (`affected_nodes` + `GraphEngine::blast_radius`)

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
};
use aegis_accel_kernels::{CsrGraph, CsrPprScratch, metal_backend};
use aegis_bench_datasets::{ScaleTier, extract_repo_ast_graph, generate_scale_free_graph};
use aegis_graph_core::GraphEngine;
use aegis_nerve::memory::csr_lsm::serialize_aegcsr2;
use aegis_nerve::memory::frame::EdgeProvenance;
use aegis_nerve::memory::hypergraph::{
    DedupGuardConfig, HyperEdge, HyperNode, HyperNodeKind, MemoryHypergraph,
};
use std::fs;
use std::time::Instant;

fn build_memory_hypergraph(
    nodes: &[aegis_bench_datasets::GraphNodeRecord],
    edges: &[aegis_bench_datasets::GraphEdgeRecord],
) -> MemoryHypergraph {
    let mut hg = MemoryHypergraph::new();
    for n in nodes {
        let mut hn = HyperNode::new(n.id as u128, n.label.clone(), HyperNodeKind::Symbol);
        hn.source_file = Some(n.source_file.clone());
        hn.summary = n.summary.clone();
        hn.community_id = Some(n.community_hint);
        if hg.upsert_node(hn).is_err() {
            continue;
        }
    }
    for (idx, e) in edges.iter().enumerate() {
        let he = HyperEdge::binary(
            (idx as u128) + 1,
            (e.src as u128) + 1,
            (e.dst as u128) + 1,
            e.relation.clone(),
            if e.provenance == "INFERRED" {
                EdgeProvenance::Inferred
            } else {
                EdgeProvenance::Extracted
            },
            0.92,
            e.weight,
            1_733_400_000_000,
        );
        if hg.upsert_hyperedge(he).is_err() {
            continue;
        }
    }
    hg
}

fn create_synthetic_codebase_dir(file_count: usize) -> Result<tempfile::TempDir, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;
    for i in 0..file_count {
        let prev = if i > 0 { i - 1 } else { 0 };
        let hub = i % 5;
        let code = format!(
            "use crate::mod_{prev}::compute_{prev};\n\
             use crate::mod_{hub}::compute_{hub};\n\
             pub struct Service{i} {{ pub id: u64 }}\n\
             pub fn compute_{i}(x: u64) -> u64 {{ compute_{prev}(x) + compute_{hub}(x) + {i} }}\n"
        );
        fs::write(src_dir.join(format!("mod_{i}.rs")), code).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("graph_engines", scale);
    let ppr_nodes = match scale {
        ScaleTier::S => 2_000,
        ScaleTier::M => 10_000,
        ScaleTier::L => 50_000,
        ScaleTier::XL => 100_000,
    };
    let graph_corpus = generate_scale_free_graph(scale, cfg.seed, Some(ppr_nodes));
    report.dataset_manifests.push(graph_corpus.manifest.clone());

    if let Some(ref repo_root) = cfg.repo_root
        && let Ok(repo_graph) = extract_repo_ast_graph(repo_root, 128, cfg.seed)
    {
        report.extra_metrics.insert(
            "repo_ast_graph_stats".to_string(),
            serde_json::json!(repo_graph.stats),
        );
        report.dataset_manifests.push(repo_graph.manifest);
    }

    report.extra_metrics.insert(
        "scale_free_degree_stats".to_string(),
        serde_json::json!(graph_corpus.stats),
    );

    // -----------------------------------------------------------------------
    // 1. `aegis-accel-kernels` CSR Build + 20-iter PPR (Scalar vs Rayon SIMD vs Metal GPU)
    // -----------------------------------------------------------------------
    let directed_edges: Vec<(usize, usize, f32)> = graph_corpus
        .edges
        .iter()
        .map(|e| (e.src, e.dst, e.weight))
        .collect();

    let (arm_csr_build, _s_csr_build, hdr_csr_build) = measure_single_arm(
        "graph_engines",
        "csr_build",
        "aegis_accel_csr_build",
        scale,
        true,
        Some((directed_edges.len() * 12) as u64),
        None,
        cfg,
        |_| {
            let g = CsrGraph::from_directed_edges(ppr_nodes, &directed_edges)
                .map_err(|e| e.to_string())?;
            Ok((g.nnz() as u64).to_le_bytes().to_vec())
        },
    );

    let csr_graph = CsrGraph::from_directed_edges(ppr_nodes, &directed_edges).expect("csr graph");
    let mut seed_mass = vec![0.0f32; ppr_nodes];
    let seed_w = 1.0 / (graph_corpus.seed_nodes.len().max(1) as f32);
    for &s in &graph_corpus.seed_nodes {
        seed_mass[s % ppr_nodes] += seed_w;
    }

    // Scalar oracle PPR (20 iters)
    let mut scalar_ref_scores = vec![0.0f32; ppr_nodes];
    let mut scratch = CsrPprScratch::with_nodes(ppr_nodes);
    let (arm_ppr_scalar, s_ppr_scalar, hdr_ppr_scalar) = measure_single_arm(
        "graph_engines",
        "csr_ppr_20iters",
        "aegis_ppr_scalar_oracle",
        scale,
        true,
        Some((csr_graph.nnz() * 20 * 8) as u64),
        None,
        cfg,
        |_| {
            csr_graph
                .csr_ppr_20iters_scalar_oracle(
                    &seed_mass,
                    0.85,
                    &mut scalar_ref_scores,
                    &mut scratch,
                )
                .map_err(|e| e.to_string())?;
            let sum: f32 = scalar_ref_scores.iter().take(64).sum();
            Ok(sum.to_le_bytes().to_vec())
        },
    );

    // Rayon + CPU SIMD (NEON FMA / AVX2+FMA)
    let mut cpu_scores = vec![0.0f32; ppr_nodes];
    let mut cpu_backend_name = "cpu";
    let (arm_ppr_cpu, s_ppr_cpu, hdr_ppr_cpu) = measure_single_arm(
        "graph_engines",
        "csr_ppr_20iters",
        "aegis_ppr_rayon_simd",
        scale,
        true,
        Some((csr_graph.nnz() * 20 * 8) as u64),
        None,
        cfg,
        |_| {
            let backend = csr_graph
                .csr_ppr_20iters_cpu_into(&seed_mass, 0.85, &mut cpu_scores, &mut scratch)
                .map_err(|e| e.to_string())?;
            cpu_backend_name = backend.as_str();
            let sum: f32 = cpu_scores.iter().take(64).sum();
            Ok(sum.to_le_bytes().to_vec())
        },
    );

    let cpu_max_diff = scalar_ref_scores
        .iter()
        .zip(cpu_scores.iter())
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    if cpu_max_diff > 1e-4 {
        report.passed = false;
        report.notes.push(format!(
            "CSR PPR CPU SIMD parity drift exceeded 1e-4: {cpu_max_diff}"
        ));
    }

    // Apple Metal 4 GPU direct dispatch on macOS (honestly tagged when absent on Linux/Windows)
    let metal_available = metal_backend::is_metal_available();
    let mut s_ppr_metal_opt: Option<Vec<f64>> = None;
    let mut metal_max_diff: Option<f32> = None;
    if metal_available {
        let mut metal_scores = vec![0.0f32; ppr_nodes];
        let (arm_ppr_metal, s_ppr_metal, hdr_ppr_metal) = measure_single_arm(
            "graph_engines",
            "csr_ppr_20iters",
            "aegis_ppr_apple_metal_gpu",
            scale,
            true,
            Some((csr_graph.nnz() * 20 * 8) as u64),
            None,
            cfg,
            |_| {
                metal_backend::try_csr_ppr_20iters(
                    csr_graph.num_nodes(),
                    csr_graph.row_offsets(),
                    csr_graph.col_indices(),
                    csr_graph.norm_weights(),
                    csr_graph.dangling_mask(),
                    &seed_mass,
                    0.85,
                    &mut metal_scores,
                )
                .ok_or_else(|| "metal csr ppr dispatch returned None".to_string())?;
                let sum: f32 = metal_scores.iter().take(64).sum();
                Ok(sum.to_le_bytes().to_vec())
            },
        );
        let diff = scalar_ref_scores
            .iter()
            .zip(metal_scores.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        metal_max_diff = Some(diff);
        if diff > 1e-4 {
            report.passed = false;
            report.notes.push(format!(
                "Metal GPU PPR numerical drift exceeded 1e-4: {diff}"
            ));
        }
        if let Some(ref rel) = arm_ppr_metal.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr_ppr_metal));
        }
        report.arms.push(arm_ppr_metal);
        s_ppr_metal_opt = Some(s_ppr_metal);
    }

    report.extra_metrics.insert(
        "ppr_backends".to_string(),
        serde_json::json!({
            "cpu_simd_backend": cpu_backend_name,
            "cpu_vs_scalar_max_abs_diff": cpu_max_diff,
            "metal_available": metal_available,
            "metal_vs_scalar_max_abs_diff": metal_max_diff,
        }),
    );

    // -----------------------------------------------------------------------
    // 2. Runtime Memory Hypergraph: AEGCSR2 build, Leiden clustering, Dedup ablation, Blast Radius
    // -----------------------------------------------------------------------
    let hg_cap = match scale {
        ScaleTier::S => 400,
        ScaleTier::M => 1_500,
        ScaleTier::L => 4_000,
        ScaleTier::XL => 8_000,
    };
    let hg_sub = generate_scale_free_graph(scale, cfg.seed ^ 0x55, Some(hg_cap));
    let base_hg = build_memory_hypergraph(&hg_sub.nodes, &hg_sub.edges);

    let (arm_aegcsr2_ser, _s_aegcsr2_ser, hdr_aegcsr2_ser) = measure_single_arm(
        "graph_engines",
        "hypergraph_csr_serialize",
        "aegis_hypergraph_aegcsr2_build",
        scale,
        true,
        None,
        None,
        cfg,
        |_| {
            let bytes = serialize_aegcsr2(base_hg.nodes(), base_hg.hyperedges());
            Ok((bytes.len() as u64).to_le_bytes().to_vec())
        },
    );

    let (arm_leiden, _s_leiden, hdr_leiden) = measure_single_arm(
        "graph_engines",
        "leiden_community_detection",
        "aegis_hypergraph_leiden",
        scale,
        true,
        None,
        None,
        cfg,
        |_| {
            let mut hg_clone = base_hg.clone();
            let comms = hg_clone.detect_communities_leiden(64, None);
            Ok((comms.len() as u64).to_le_bytes().to_vec())
        },
    );

    // Dedup ablation: full guards vs all-guards-disabled on graph with injected near-duplicate entities
    let mut dedup_base = base_hg.clone();
    let base_id_start = (hg_cap as u128) + 10_000;
    for k in 0..64u128 {
        let mut a = HyperNode::new(
            base_id_start + k * 2,
            format!("policy_v{}", k + 1),
            HyperNodeKind::Concept,
        );
        a.source_file = Some("core/rust/src/policy.rs".to_string());
        let mut b = HyperNode::new(
            base_id_start + k * 2 + 1,
            format!("policy_v{}", k + 2),
            HyperNodeKind::Concept,
        );
        b.source_file = Some("core/rust/src/replay.rs".to_string());
        if dedup_base.upsert_node(a).is_err() || dedup_base.upsert_node(b).is_err() {
            continue;
        }
    }

    let mut full_merged_last = 0usize;
    let (arm_dedup_full, s_dedup_full, hdr_dedup_full) = measure_single_arm(
        "graph_engines",
        "entity_dedup_ablation",
        "aegis_dedup_full_guards",
        scale,
        true,
        None,
        None,
        cfg,
        |_| {
            let mut g = dedup_base.clone();
            let rep = g.deduplicate_entities(DedupGuardConfig::default());
            full_merged_last = rep.merged_node_count;
            Ok((rep.final_node_count as u64).to_le_bytes().to_vec())
        },
    );

    let ablated_cfg = DedupGuardConfig {
        enable_entropy_guard: false,
        enable_short_label_guard: false,
        enable_numeric_guard: false,
        enable_variant_guard: false,
        enable_token_swap_guard: false,
        enable_crossfile_guard: false,
        enable_community_boost: false,
    };
    let mut ablated_merged_last = 0usize;
    let (arm_dedup_ablated, s_dedup_ablated, hdr_dedup_ablated) = measure_single_arm(
        "graph_engines",
        "entity_dedup_ablation",
        "aegis_dedup_guards_ablated",
        scale,
        true,
        None,
        None,
        cfg,
        |_| {
            let mut g = dedup_base.clone();
            let rep = g.deduplicate_entities(ablated_cfg);
            ablated_merged_last = rep.merged_node_count;
            Ok((rep.final_node_count as u64).to_le_bytes().to_vec())
        },
    );

    report.extra_metrics.insert(
        "dedup_ablation".to_string(),
        serde_json::json!({
            "full_guards_merged": full_merged_last,
            "ablated_guards_merged": ablated_merged_last,
            "false_merges_prevented": ablated_merged_last.saturating_sub(full_merged_last),
        }),
    );

    // Multi-hop blast radius on MemoryHypergraph
    let changed_files = vec!["core/rust/src/replay.rs".to_string()];
    let (arm_blast_hg, _s_blast_hg, hdr_blast_hg) = measure_single_arm(
        "graph_engines",
        "blast_radius_3hop",
        "aegis_hypergraph_affected_nodes",
        scale,
        true,
        None,
        None,
        cfg,
        |_| {
            let affected = base_hg.affected_nodes(&changed_files, 3, None);
            Ok((affected.len() as u64).to_le_bytes().to_vec())
        },
    );

    // -----------------------------------------------------------------------
    // 3. Structural Codebase Graph (`aegis-graph-core::GraphEngine`)
    // -----------------------------------------------------------------------
    let synth_files = match scale {
        ScaleTier::S => 32,
        ScaleTier::M => 96,
        ScaleTier::L => 192,
        ScaleTier::XL => 256,
    };
    if let Ok(code_dir) = create_synthetic_codebase_dir(synth_files) {
        let build_t0 = Instant::now();
        match GraphEngine::build(code_dir.path(), false) {
            Ok(engine) => {
                let build_ms = build_t0.elapsed().as_secs_f64() * 1000.0;
                let status = engine.status();
                report.extra_metrics.insert(
                    "aegis_graph_core_status".to_string(),
                    serde_json::json!({
                        "file_count": status.file_count,
                        "symbol_count": status.symbol_count,
                        "edge_count": status.edge_count,
                        "community_count": status.community_count,
                        "build_time_ms": build_ms,
                    }),
                );
                let target_changed = vec!["src/mod_0.rs".to_string()];
                let (mut arm_gc_blast, _s_gc_blast, hdr_gc_blast) = measure_single_arm(
                    "graph_engines",
                    "blast_radius_3hop",
                    "aegis_graph_core_blast_radius",
                    scale,
                    true,
                    None,
                    None,
                    cfg,
                    |_| {
                        let (res, skeleton) = engine.blast_radius(&target_changed, 3, true, true);
                        Ok(((res.impacted_syms.len() + skeleton.len()) as u64)
                            .to_le_bytes()
                            .to_vec())
                    },
                );
                arm_gc_blast.build_time_ms = Some(build_ms);
                if let Some(ref rel) = arm_gc_blast.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr_gc_blast));
                }
                report.arms.push(arm_gc_blast);
            }
            Err(e) => {
                report
                    .notes
                    .push(format!("aegis-graph-core build skipped: {e}"));
            }
        }
    }

    let all_arms = [
        (arm_csr_build, hdr_csr_build),
        (arm_ppr_scalar, hdr_ppr_scalar),
        (arm_ppr_cpu, hdr_ppr_cpu),
        (arm_aegcsr2_ser, hdr_aegcsr2_ser),
        (arm_leiden, hdr_leiden),
        (arm_dedup_full, hdr_dedup_full),
        (arm_dedup_ablated, hdr_dedup_ablated),
        (arm_blast_hg, hdr_blast_hg),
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

    let mut pair_labels = Vec::new();
    if let Ok(comp) = compare_collected_samples(
        "graph_engines",
        "ppr_scalar_vs_rayon_simd",
        scale,
        &s_ppr_scalar,
        &s_ppr_cpu,
        cfg,
    ) {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "aegis_ppr_scalar_oracle".to_string(),
            "aegis_ppr_rayon_simd".to_string(),
        ));
    }
    if let Some(ref s_metal) = s_ppr_metal_opt {
        if let Ok(comp) = compare_collected_samples(
            "graph_engines",
            "ppr_rayon_simd_vs_metal_gpu",
            scale,
            &s_ppr_cpu,
            s_metal,
            cfg,
        ) {
            report.paired_comparisons.push(comp);
            pair_labels.push((
                "aegis_ppr_rayon_simd".to_string(),
                "aegis_ppr_apple_metal_gpu".to_string(),
            ));
        }
        if let Ok(comp) = compare_collected_samples(
            "graph_engines",
            "ppr_scalar_vs_metal_gpu",
            scale,
            &s_ppr_scalar,
            s_metal,
            cfg,
        ) {
            report.paired_comparisons.push(comp);
            pair_labels.push((
                "aegis_ppr_scalar_oracle".to_string(),
                "aegis_ppr_apple_metal_gpu".to_string(),
            ));
        }
    }
    if let Ok(comp) = compare_collected_samples(
        "graph_engines",
        "dedup_ablated_vs_full_guards",
        scale,
        &s_dedup_ablated,
        &s_dedup_full,
        cfg,
    ) {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "aegis_dedup_guards_ablated".to_string(),
            "aegis_dedup_full_guards".to_string(),
        ));
    }

    report.finalize_holm_and_winners(&pair_labels);
    report
}
