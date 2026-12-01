//! Sparse CSR Multi-Seed Personalized PageRank and exact blast-radius / affected-tests closure.

use crate::coverage::static_map::format_test_command;
use crate::model::{RelKind, SymKind, sym_flags};
use crate::store::overlay::GraphSnapshot;
use std::collections::{BTreeMap, BTreeSet};

/// Execute sparse Multi-Seed Personalized PageRank directly over `GraphSnapshot` dual CSR + overlay.
pub fn sparse_ppr(
    snapshot: &GraphSnapshot,
    seeds: &[(u32, f64)],
    alpha: f64,
    iterations: usize,
) -> Vec<f64> {
    let n = snapshot.total_sym_capacity() as usize;
    if n == 0 || seeds.is_empty() {
        return vec![0.0; n];
    }
    let mut seed_mass = vec![0.0f64; n];
    let mut total_seed = 0.0f64;
    let mut active_seeds = Vec::new();
    for &(sid, w) in seeds {
        let idx = sid as usize;
        if idx < n && w > 0.0 && snapshot.is_sym_alive(sid) {
            seed_mass[idx] += w;
            total_seed += w;
        }
    }
    if total_seed <= 0.0 {
        return vec![0.0; n];
    }
    for (idx, val) in seed_mass.iter_mut().enumerate() {
        if *val > 0.0 {
            *val /= total_seed;
            active_seeds.push((idx, *val));
        }
    }

    let mut rank = seed_mass.clone();
    let mut next_rank = vec![0.0f64; n];
    // Precompute outgoing weighted degree per alive node
    let mut out_weight_sum = vec![0.0f64; n];
    let mut alive = vec![false; n];
    for sid in 0..n as u32 {
        if !snapshot.is_sym_alive(sid) {
            continue;
        }
        alive[sid as usize] = true;
        let mut sum = 0.0f64;
        for (dst, meta) in snapshot.fwd_edges(sid) {
            if snapshot.is_sym_alive(dst) {
                sum += f64::from(meta.effective_weight());
            }
        }
        for (src, meta) in snapshot.rev_edges(sid) {
            if snapshot.is_sym_alive(src) {
                sum += f64::from(meta.effective_weight()) * 0.85;
            }
        }
        out_weight_sum[sid as usize] = sum;
    }

    for _ in 0..iterations {
        let mut dangling_mass = 0.0f64;
        for u in 0..n {
            if alive[u] && out_weight_sum[u] <= 0.0 {
                dangling_mass += rank[u];
            }
        }
        next_rank.fill(0.0);
        let teleport_coeff = 1.0 - alpha + alpha * dangling_mass;
        for &(idx, sm) in &active_seeds {
            next_rank[idx] += teleport_coeff * sm;
        }
        for u in 0..n {
            let w_sum = out_weight_sum[u];
            let r_u = rank[u];
            if w_sum <= 0.0 || r_u <= 0.0 {
                continue;
            }
            let scale = alpha * r_u / w_sum;
            let sid = u as u32;
            for (dst, meta) in snapshot.fwd_edges(sid) {
                if alive[dst as usize] {
                    next_rank[dst as usize] += scale * f64::from(meta.effective_weight());
                }
            }
            for (src, meta) in snapshot.rev_edges(sid) {
                if alive[src as usize] {
                    next_rank[src as usize] += scale * f64::from(meta.effective_weight()) * 0.85;
                }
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

    let max_r = rank.iter().copied().fold(0.0f64, f64::max);
    if max_r > 0.0 {
        for v in &mut rank {
            *v /= max_r;
        }
    }
    rank
}

/// Impacted symbol entry in blast radius.
#[derive(Clone, Debug)]
pub struct ImpactedSymbol {
    pub sym_id: u32,
    pub hop: u8,
    pub impact_score: f64,
    pub via_rel: RelKind,
}

/// Touched cross-language seam edge discovered in blast radius.
#[derive(Clone, Debug)]
pub struct TouchedSeam {
    pub src_sym_id: u32,
    pub dst_sym_id: u32,
    pub rel_kind: RelKind,
}

/// Complete blast radius + seam + affected test result.
#[derive(Clone, Debug)]
pub struct BlastRadiusResult {
    pub changed_files: Vec<String>,
    pub impacted_syms: Vec<ImpactedSymbol>,
    pub touched_seams: Vec<TouchedSeam>,
    pub affected_test_syms: Vec<u32>,
    pub affected_test_commands: Vec<String>,
}

/// Compute multi-hop blast radius, crossed seams, and affected tests from changed relative paths.
pub fn compute_blast_radius(
    snapshot: &GraphSnapshot,
    changed_paths: &[String],
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
) -> BlastRadiusResult {
    let normalized_targets: BTreeSet<String> = changed_paths
        .iter()
        .map(|p| {
            p.trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned()
        })
        .filter(|p| !p.is_empty())
        .collect();

    let mut direct_fids: BTreeSet<u32> = BTreeSet::new();
    for f in snapshot.live_files() {
        if normalized_targets.contains(&f.rel_path) {
            direct_fids.insert(f.file_id);
        }
    }

    let mut best: BTreeMap<u32, (u8, f64, RelKind)> = BTreeMap::new();
    let mut frontier: Vec<(u32, f64)> = Vec::new();
    for fid in &direct_fids {
        if let Some(sids) = snapshot.overlay.syms_by_file.get(fid) {
            for &sid in sids {
                if snapshot.is_sym_alive(sid) {
                    best.insert(sid, (0, 1.0, RelKind::Defines));
                    frontier.push((sid, 1.0));
                }
            }
        }
    }
    // Fallback linear scan if base CSR has syms not populated in syms_by_file
    if frontier.is_empty() && !direct_fids.is_empty() {
        for s in snapshot.live_syms() {
            if direct_fids.contains(&s.file_id) {
                best.insert(s.sym_id, (0, 1.0, RelKind::Defines));
                frontier.push((s.sym_id, 1.0));
            }
        }
    }

    let mut touched_seams = Vec::new();
    let mut seen_seams: BTreeSet<(u32, u32, u8)> = BTreeSet::new();
    let mut test_syms: BTreeSet<u32> = BTreeSet::new();

    let collect_seams_and_tests = |sid: u32,
                                   touched: &mut Vec<TouchedSeam>,
                                   seen: &mut BTreeSet<(u32, u32, u8)>,
                                   tests: &mut BTreeSet<u32>| {
        if let Some(sv) = snapshot.sym(sid)
            && (sv.kind == SymKind::Test || (sv.flags & sym_flags::IS_TEST) != 0)
        {
            tests.insert(sid);
        }
        for (dst, meta) in snapshot.fwd_edges(sid) {
            let rel = meta.rel_kind();
            if include_seams && rel.is_seam() && seen.insert((sid, dst, rel.code())) {
                touched.push(TouchedSeam {
                    src_sym_id: sid,
                    dst_sym_id: dst,
                    rel_kind: rel,
                });
            }
            if include_tests
                && matches!(rel, RelKind::TestedBy | RelKind::DynamicCovered)
                && let Some(dv) = snapshot.sym(dst)
                && (dv.kind == SymKind::Test || (dv.flags & sym_flags::IS_TEST) != 0)
            {
                tests.insert(dst);
            }
        }
        for (src, meta) in snapshot.rev_edges(sid) {
            let rel = meta.rel_kind();
            if include_seams && rel.is_seam() && seen.insert((src, sid, rel.code())) {
                touched.push(TouchedSeam {
                    src_sym_id: src,
                    dst_sym_id: sid,
                    rel_kind: rel,
                });
            }
            if include_tests && matches!(rel, RelKind::TestedBy | RelKind::DynamicCovered) {
                tests.insert(src);
            }
        }
    };

    for &(sid, _) in &frontier {
        collect_seams_and_tests(sid, &mut touched_seams, &mut seen_seams, &mut test_syms);
    }

    let hop_cap = max_hops.clamp(1, 6);
    for hop in 1..=hop_cap {
        let mut next_frontier: BTreeMap<u32, f64> = BTreeMap::new();
        for &(curr, score) in &frontier {
            // Reverse edges (callers / dependents) carry strong impact
            for (src, meta) in snapshot.rev_edges(curr) {
                let rel = meta.rel_kind();
                if matches!(
                    rel,
                    RelKind::Defines | RelKind::TestedBy | RelKind::DynamicCovered
                ) {
                    continue;
                }
                let mult = if rel.is_seam() { 0.92 } else { 0.86 };
                let cand = score * f64::from(meta.effective_weight()) * mult;
                if cand < 0.05 {
                    continue;
                }
                let should_update = best.get(&src).is_none_or(|&(ph, ps, _)| {
                    cand > ps + 1e-9 || ((cand - ps).abs() <= 1e-9 && hop < ph)
                });
                if should_update {
                    best.insert(src, (hop, cand, rel));
                    let entry = next_frontier.entry(src).or_insert(0.0);
                    if cand > *entry {
                        *entry = cand;
                    }
                }
            }
            // Forward seams & callees
            for (dst, meta) in snapshot.fwd_edges(curr) {
                let rel = meta.rel_kind();
                if matches!(
                    rel,
                    RelKind::Defines | RelKind::TestedBy | RelKind::DynamicCovered
                ) {
                    continue;
                }
                let mult = if rel.is_seam() { 0.90 } else { 0.65 };
                let cand = score * f64::from(meta.effective_weight()) * mult;
                if cand < 0.05 {
                    continue;
                }
                let should_update = best.get(&dst).is_none_or(|&(ph, ps, _)| {
                    cand > ps + 1e-9 || ((cand - ps).abs() <= 1e-9 && hop < ph)
                });
                if should_update {
                    best.insert(dst, (hop, cand, rel));
                    let entry = next_frontier.entry(dst).or_insert(0.0);
                    if cand > *entry {
                        *entry = cand;
                    }
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        for &sid in next_frontier.keys() {
            collect_seams_and_tests(sid, &mut touched_seams, &mut seen_seams, &mut test_syms);
        }
        frontier = next_frontier.into_iter().collect();
    }

    let mut impacted_syms: Vec<ImpactedSymbol> = best
        .into_iter()
        .map(|(sym_id, (hop, impact_score, via_rel))| ImpactedSymbol {
            sym_id,
            hop,
            impact_score,
            via_rel,
        })
        .collect();
    impacted_syms.sort_by(|a, b| {
        b.impact_score
            .total_cmp(&a.impact_score)
            .then_with(|| a.hop.cmp(&b.hop))
            .then_with(|| a.sym_id.cmp(&b.sym_id))
    });

    let mut commands = BTreeSet::new();
    let affected_test_syms: Vec<u32> = test_syms.into_iter().collect();
    for &tid in &affected_test_syms {
        if let Some(sv) = snapshot.sym(tid)
            && let Some(fv) = snapshot.file(sv.file_id)
        {
            commands.insert(format_test_command(
                &fv.rel_path,
                fv.lang,
                if sv.kind == SymKind::File {
                    None
                } else {
                    Some(&sv.short_name)
                },
            ));
        }
    }

    BlastRadiusResult {
        changed_files: normalized_targets.into_iter().collect(),
        impacted_syms,
        touched_seams,
        affected_test_syms,
        affected_test_commands: commands.into_iter().collect(),
    }
}
