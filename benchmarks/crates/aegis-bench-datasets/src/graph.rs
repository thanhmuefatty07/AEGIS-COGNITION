//! Power-law scale-free code/dependency graph generator (Holme-Kim preferential attachment
//! with triadic closure) AND repo-relative AST/import graph extractor from live source trees.

use crate::prng::{ManifestHasher, SplitMix64};
use crate::{DatasetError, DatasetManifest, ScaleTier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphNodeRecord {
    pub id: u64,
    pub label: String,
    pub kind: String,
    pub source_file: String,
    pub loc: String,
    pub community_hint: u32,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphEdgeRecord {
    pub src: usize,
    pub dst: usize,
    pub relation: String,
    pub weight: f32,
    pub provenance: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphDegreeStats {
    pub num_nodes: usize,
    pub num_edges: usize,
    pub max_in_degree: usize,
    pub max_out_degree: usize,
    pub mean_degree: f64,
    pub p99_degree: usize,
    pub dangling_sink_count: usize,
    pub approx_clustering_coeff: f64,
    pub power_law_hub_ratio: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeGraphCorpus {
    pub manifest: DatasetManifest,
    pub nodes: Vec<GraphNodeRecord>,
    pub edges: Vec<GraphEdgeRecord>,
    pub stats: GraphDegreeStats,
    pub seed_nodes: Vec<usize>,
}

const MODULES: [&str; 16] = [
    "core/rust/src/replay.rs",
    "core/rust/src/resource.rs",
    "core/rust/src/runtime.rs",
    "core/rust/src/lab.rs",
    "core/rust/src/mvcc.rs",
    "core/rust/src/gt96.rs",
    "core/rust/src/sandbox.rs",
    "core/rust/src/bridge_mmap.rs",
    "core/rust/src/memory/hypergraph.rs",
    "core/rust/src/memory/csr_lsm.rs",
    "core/rust/src/memory/wire_agw2.rs",
    "core/rust/src/evidence_index.rs",
    "aegis_cognition/agent.py",
    "aegis_cognition/verification/facade.py",
    "aegis_cognition/mcp_server.py",
    "desktop/src/App.tsx",
];

const RELATIONS: [&str; 6] = [
    "calls",
    "imports",
    "defines",
    "verifies",
    "bridges_ffi",
    "depends_on",
];

const SYMBOL_PREFIXES: [&str; 12] = [
    "verify", "compile", "dispatch", "admit", "seal", "resolve", "hydrate", "index", "encode",
    "decode", "schedule", "compact",
];

/// Generate a realistic Holme-Kim power-law scale-free directed code graph with
/// preferential attachment + triadic closure (`p_triangle = 0.35`) + dangling sink leaves.
///
/// Unlike uniform degree-8 synthetic graphs, this produces heavy-tailed degree distributions
/// with god-node hubs (`power_law_hub_ratio >> 5.0`), non-trivial triangle clustering, and
/// ~7% dangling sink nodes that stress PPR teleportation and CSR row-length imbalance.
pub fn generate_scale_free_graph(
    tier: ScaleTier,
    seed: u64,
    override_nodes: Option<usize>,
) -> CodeGraphCorpus {
    let n = override_nodes
        .unwrap_or_else(|| tier.record_count())
        .max(32);
    let m_attach: usize = 4; // average ~4 outgoing edges per non-dangling node -> realistic sparsity
    let p_triangle = 0.35f64;
    let m0 = 12usize.min(n);

    let mut rng = SplitMix64::from_label(seed, "scale-free-code-graph", n as u64);
    let mut nodes = Vec::with_capacity(n);
    let community_count = ((n as f64).sqrt().round() as u32).clamp(4, 128);

    for i in 0..n {
        let comm = (i as u32) % community_count;
        let mod_idx = (i / 17 + comm as usize) % MODULES.len();
        let pref = SYMBOL_PREFIXES[(i * 7 + comm as usize) % SYMBOL_PREFIXES.len()];
        let kind = match i % 10 {
            0 => "file",
            1 => "module",
            2 => "concept",
            _ => "symbol",
        };
        let label = format!("{pref}_c{comm:03}_n{i:06}");
        let loc = format!("L{}:L{}", 10 + (i % 400), 20 + (i % 400));
        let summary = format!(
            "deterministic {kind} {label} in {} cluster {comm}",
            MODULES[mod_idx]
        );
        nodes.push(GraphNodeRecord {
            id: (i as u64) + 1,
            label,
            kind: kind.to_string(),
            source_file: MODULES[mod_idx].to_string(),
            loc,
            community_hint: comm,
            summary,
        });
    }

    // Preferential attachment stub pool (each edge endpoint contributes a stub to `stubs`
    // so sampling uniformly from `stubs` selects targets strictly proportional to degree).
    let mut stubs: Vec<usize> = Vec::with_capacity(n * m_attach * 2);
    let mut out_neighbors: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut edges: Vec<GraphEdgeRecord> = Vec::with_capacity(n * m_attach);

    // Seed initial connected clique / core of size m0
    for u in 0..m0 {
        for v in (u + 1)..m0 {
            let rel = RELATIONS[(u + v) % RELATIONS.len()].to_string();
            edges.push(GraphEdgeRecord {
                src: u,
                dst: v,
                relation: rel,
                weight: 0.95,
                provenance: "EXTRACTED".to_string(),
            });
            out_neighbors[u].push(v);
            stubs.push(u);
            stubs.push(v);
        }
    }

    for u in m0..n {
        // Leave ~7% leaf/sink nodes with zero outgoing edges to exercise dangling mass redistribution.
        if u % 14 == 0 {
            // Still attach one incoming edge from a hub so the sink is reachable
            let hub = stubs[rng.bounded_usize(stubs.len())];
            if hub != u {
                edges.push(GraphEdgeRecord {
                    src: hub,
                    dst: u,
                    relation: "calls".to_string(),
                    weight: 0.65,
                    provenance: "EXTRACTED".to_string(),
                });
                out_neighbors[hub].push(u);
                stubs.push(hub);
                stubs.push(u);
            }
            continue;
        }

        let mut chosen = [usize::MAX; 8];
        let mut chosen_len = 0usize;
        let target_deg = if u % 23 == 0 {
            (m_attach + 3).min(7)
        } else {
            m_attach
        };
        let mut last_anchor: Option<usize> = None;

        for attempt in 0..(target_deg * 3) {
            if chosen_len >= target_deg {
                break;
            }
            let cand = if attempt > 0
                && let Some(anchor) = last_anchor
                && !out_neighbors[anchor].is_empty()
                && rng.next_f64_unit() < p_triangle
            {
                // Triad formation step (Holme-Kim): connect to a neighbor of the previous target
                let nbrs = &out_neighbors[anchor];
                nbrs[rng.bounded_usize(nbrs.len())]
            } else {
                // Preferential attachment step
                stubs[rng.bounded_usize(stubs.len())]
            };

            if cand == u || chosen[..chosen_len].contains(&cand) {
                continue;
            }
            chosen[chosen_len] = cand;
            chosen_len += 1;
            last_anchor = Some(cand);

            let rel = RELATIONS[(u + cand) % RELATIONS.len()].to_string();
            let weight = 0.45 + ((u.wrapping_mul(31) ^ cand) % 55) as f32 * 0.01;
            let prov = if (u + cand) % 11 == 0 {
                "INFERRED"
            } else {
                "EXTRACTED"
            };
            edges.push(GraphEdgeRecord {
                src: u,
                dst: cand,
                relation: rel,
                weight,
                provenance: prov.to_string(),
            });
            out_neighbors[u].push(cand);
            stubs.push(u);
            stubs.push(cand);
        }
    }

    let stats = compute_degree_stats(n, &edges, &out_neighbors);
    let seed_nodes = vec![0, 1, (n / 5).min(n - 1), (n / 2).min(n - 1)];

    let mut hasher = ManifestHasher::new();
    hasher.update_u64(n as u64);
    hasher.update_u64(edges.len() as u64);
    for node in &nodes {
        hasher.update_u64(node.id);
        hasher.update(node.label.as_bytes());
        hasher.update(node.source_file.as_bytes());
    }
    for edge in &edges {
        hasher.update_u64(edge.src as u64);
        hasher.update_u64(edge.dst as u64);
        hasher.update(&edge.weight.to_le_bytes());
    }
    let manifest = hasher.finalize(
        "scale_free_code_graph",
        tier,
        seed,
        n,
        "holme_kim_preferential_attachment_p_triad_0.35",
    );

    CodeGraphCorpus {
        manifest,
        nodes,
        edges,
        stats,
        seed_nodes,
    }
}

fn compute_degree_stats(
    n: usize,
    edges: &[GraphEdgeRecord],
    out_neighbors: &[Vec<usize>],
) -> GraphDegreeStats {
    let mut in_deg = vec![0usize; n];
    let mut out_deg = vec![0usize; n];
    for e in edges {
        out_deg[e.src] += 1;
        in_deg[e.dst] += 1;
    }
    let max_in_degree = in_deg.iter().copied().max().unwrap_or(0);
    let max_out_degree = out_deg.iter().copied().max().unwrap_or(0);
    let dangling_sink_count = out_deg.iter().filter(|&&d| d == 0).count();

    let mut total_deg: Vec<usize> = in_deg
        .iter()
        .zip(out_deg.iter())
        .map(|(a, b)| a + b)
        .collect();
    let sum_deg: usize = total_deg.iter().sum();
    let mean_degree = if n > 0 {
        (sum_deg as f64) / (n as f64)
    } else {
        0.0
    };
    total_deg.sort_unstable();
    let p99_degree = total_deg[((n * 99) / 100).min(n.saturating_sub(1))];
    let max_total = *total_deg.last().unwrap_or(&0);
    let power_law_hub_ratio = if mean_degree > 0.0 {
        (max_total as f64) / mean_degree
    } else {
        1.0
    };

    // Sampled local directed triangle clustering over first 512 nodes with out-degree >= 2
    let sample_limit = n.min(512);
    let mut coeff_sum = 0.0f64;
    let mut coeff_cnt = 0usize;
    for nbrs in out_neighbors.iter().take(sample_limit) {
        let k = nbrs.len();
        if k < 2 {
            continue;
        }
        let mut triangles = 0usize;
        let cap = k.min(32);
        for i in 0..cap {
            let a = nbrs[i];
            for &b in &nbrs[(i + 1)..cap] {
                if out_neighbors[a].contains(&b) || out_neighbors[b].contains(&a) {
                    triangles += 1;
                }
            }
        }
        let pairs = (cap * (cap - 1)) / 2;
        if pairs > 0 {
            coeff_sum += (triangles as f64) / (pairs as f64);
            coeff_cnt += 1;
        }
    }
    let approx_clustering_coeff = if coeff_cnt > 0 {
        coeff_sum / (coeff_cnt as f64)
    } else {
        0.0
    };

    GraphDegreeStats {
        num_nodes: n,
        num_edges: edges.len(),
        max_in_degree,
        max_out_degree,
        mean_degree,
        p99_degree,
        dangling_sink_count,
        approx_clustering_coeff,
        power_law_hub_ratio,
    }
}

/// Extract a real repo-relative file/import/symbol graph from a local source repository
/// (Rust + Python + TS files), emitting strictly relative POSIX paths (zero host paths!).
pub fn extract_repo_ast_graph(
    repo_root: &Path,
    max_files: usize,
    seed: u64,
) -> Result<CodeGraphCorpus, DatasetError> {
    let mut rel_files: Vec<String> = Vec::new();
    collect_source_files(repo_root, repo_root, &mut rel_files, max_files.max(16))?;
    rel_files.sort();

    let mut nodes: Vec<GraphNodeRecord> = Vec::new();
    let mut edges: Vec<GraphEdgeRecord> = Vec::new();
    let mut file_stem_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut sym_name_to_idx: BTreeMap<String, usize> = BTreeMap::new();

    for (f_idx, rel) in rel_files.iter().enumerate() {
        let node_idx = nodes.len();
        let stem = Path::new(rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_string();
        file_stem_to_idx.entry(stem.clone()).or_insert(node_idx);
        nodes.push(GraphNodeRecord {
            id: (node_idx as u64) + 1,
            label: stem,
            kind: "file".to_string(),
            source_file: rel.clone(),
            loc: "L1:L1".to_string(),
            community_hint: (f_idx % 16) as u32,
            summary: format!("repo source file {rel}"),
        });

        let full = repo_root.join(rel);
        let Ok(content) = std::fs::read_to_string(&full) else {
            continue;
        };
        for (line_no, line) in content.lines().enumerate().take(400) {
            let trimmed = line.trim();
            let sym = extract_symbol_name(trimmed);
            if let Some(name) = sym {
                let s_idx = nodes.len();
                sym_name_to_idx.entry(name.clone()).or_insert(s_idx);
                nodes.push(GraphNodeRecord {
                    id: (s_idx as u64) + 1,
                    label: name,
                    kind: "symbol".to_string(),
                    source_file: rel.clone(),
                    loc: format!("L{}:L{}", line_no + 1, line_no + 1),
                    community_hint: (f_idx % 16) as u32,
                    summary: format!("symbol in {rel}"),
                });
                edges.push(GraphEdgeRecord {
                    src: node_idx,
                    dst: s_idx,
                    relation: "defines".to_string(),
                    weight: 1.0,
                    provenance: "EXTRACTED".to_string(),
                });
            }
        }
    }

    // Second pass: link real `use`/`import`/`from` statements to discovered file/symbol targets
    let mut seen_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (f_idx, rel) in rel_files.iter().enumerate() {
        let full = repo_root.join(rel);
        let Ok(content) = std::fs::read_to_string(&full) else {
            continue;
        };
        let src_file_node = nodes
            .iter()
            .position(|n| n.kind == "file" && n.source_file == *rel)
            .unwrap_or(f_idx.min(nodes.len().saturating_sub(1)));
        for line in content.lines().take(200) {
            let trimmed = line.trim();
            if !(trimmed.starts_with("use ")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("from "))
            {
                continue;
            }
            for token in trimmed
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| t.len() >= 4)
            {
                if let Some(&dst) = file_stem_to_idx
                    .get(token)
                    .or_else(|| sym_name_to_idx.get(token))
                    && dst != src_file_node
                    && seen_edges.insert((src_file_node, dst))
                {
                    edges.push(GraphEdgeRecord {
                        src: src_file_node,
                        dst,
                        relation: "imports".to_string(),
                        weight: 0.85,
                        provenance: "EXTRACTED".to_string(),
                    });
                }
            }
        }
    }

    let n = nodes.len().max(1);
    let mut out_neighbors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &edges {
        if e.src < n && e.dst < n {
            out_neighbors[e.src].push(e.dst);
        }
    }
    let stats = compute_degree_stats(n, &edges, &out_neighbors);
    let seed_nodes = if nodes.len() >= 3 {
        vec![0, nodes.len() / 2, nodes.len() - 1]
    } else {
        vec![0]
    };

    let mut hasher = ManifestHasher::new();
    for node in &nodes {
        hasher.update(node.source_file.as_bytes());
        hasher.update(node.label.as_bytes());
    }
    for edge in &edges {
        hasher.update_u64(edge.src as u64);
        hasher.update_u64(edge.dst as u64);
    }
    let manifest = hasher.finalize(
        "repo_ast_code_graph",
        ScaleTier::S,
        seed,
        nodes.len(),
        "real_repo_relative_source_extraction",
    );

    Ok(CodeGraphCorpus {
        manifest,
        nodes,
        edges,
        stats,
        seed_nodes,
    })
}

fn collect_source_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    limit: usize,
) -> Result<(), DatasetError> {
    if out.len() >= limit {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git"
                | "target"
                | "node_modules"
                | ".venv"
                | ".local"
                | "graphify-out"
                | ".agents"
                | "artifacts"
                | "fuzz"
        ) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_source_files(root, &path, out, limit)?;
        } else if ft.is_file()
            && matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("rs" | "py" | "ts" | "tsx")
            )
            && let Ok(rel) = path.strip_prefix(root)
        {
            let posix = rel.to_string_lossy().replace('\\', "/");
            out.push(posix);
        }
    }
    Ok(())
}

fn extract_symbol_name(trimmed: &str) -> Option<String> {
    for prefix in [
        "pub fn ",
        "pub async fn ",
        "pub struct ",
        "pub enum ",
        "def ",
        "async def ",
        "class ",
        "export function ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if ident.len() >= 3 {
                return Some(ident);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_free_graph_exhibits_heavy_tail_and_clustering() {
        let g = generate_scale_free_graph(ScaleTier::S, 7, Some(2_000));
        assert_eq!(g.nodes.len(), 2_000);
        assert!(
            g.stats.power_law_hub_ratio > 5.0,
            "expected hub skew: {:?}",
            g.stats
        );
        assert!(g.stats.dangling_sink_count > 50);
        assert!(g.stats.approx_clustering_coeff > 0.01);
    }
}
