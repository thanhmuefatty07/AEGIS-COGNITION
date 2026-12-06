//! Deterministic Leiden-refined modularity clustering + Jaccard community stabilization.

use crate::model::{ResolvedEdge, SymKind};
use crate::store::format::SymBuildRecord;
use crate::store::overlay::GraphSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MIN_COMMUNITY_COHESION: f64 = 0.05;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommunitySummary {
    pub community_id: u32,
    pub sym_ids: Vec<u32>,
    pub internal_cohesion: f64,
    pub conductance: f64,
}

/// Flat CSR adjacency representation avoiding `N` per-vertex heap `Vec` allocations.
struct FlatAdj {
    ranges: Vec<(usize, usize)>,
    edges: Vec<(usize, f64)>,
}

impl FlatAdj {
    #[inline]
    fn neighbors(&self, u: usize) -> &[(usize, f64)] {
        let (s, e) = self.ranges[u];
        &self.edges[s..e]
    }
}

/// Reusable scratch buffers eliminating per-community `BTreeSet` / `BTreeMap` / `VecDeque`
/// heap allocations across Leiden refinement, cohesion/conductance, and bisection.
struct LeidenScratch {
    member_stamp: Vec<u32>,
    visit_stamp: Vec<u32>,
    dist_stamp: Vec<u32>,
    dist_val: Vec<usize>,
    side_stamp: Vec<u32>,
    bfs_q: VecDeque<usize>,
    gen_id: u32,
}

impl LeidenScratch {
    fn new(n: usize) -> Self {
        Self {
            member_stamp: vec![0; n],
            visit_stamp: vec![0; n],
            dist_stamp: vec![0; n],
            dist_val: vec![0; n],
            side_stamp: vec![0; n],
            bfs_q: VecDeque::with_capacity(64),
            gen_id: 0,
        }
    }

    #[inline]
    fn next_stamp(&mut self) -> u32 {
        self.gen_id = self.gen_id.wrapping_add(1);
        if self.gen_id == 0 {
            self.member_stamp.fill(0);
            self.visit_stamp.fill(0);
            self.dist_stamp.fill(0);
            self.side_stamp.fill(0);
            self.gen_id = 1;
        }
        self.gen_id
    }
}

fn build_flat_adj_from_snapshot(
    snapshot: &GraphSnapshot,
    syms: &[u32],
    sid_to_idx: &[u32],
) -> FlatAdj {
    let n = syms.len();
    let mut counts = vec![0usize; n];
    for (u_idx, &u_sid) in syms.iter().enumerate() {
        snapshot.for_each_fwd_edge(u_sid, |v_sid, _| {
            let v_slot = *sid_to_idx.get(v_sid as usize).unwrap_or(&u32::MAX);
            if v_slot != u32::MAX {
                let v_idx = v_slot as usize;
                if u_idx != v_idx {
                    counts[u_idx] += 1;
                    counts[v_idx] += 1;
                }
            }
        });
    }

    let mut offsets = Vec::with_capacity(n + 1);
    let mut total = 0usize;
    for &c in &counts {
        offsets.push(total);
        total += c;
    }
    offsets.push(total);

    let mut cursor = offsets[..n].to_vec();
    let mut edges = vec![(0usize, 0.0f64); total];
    for (u_idx, &u_sid) in syms.iter().enumerate() {
        snapshot.for_each_fwd_edge(u_sid, |v_sid, meta| {
            let v_slot = *sid_to_idx.get(v_sid as usize).unwrap_or(&u32::MAX);
            if v_slot != u32::MAX {
                let v_idx = v_slot as usize;
                if u_idx != v_idx {
                    let w = f64::from(meta.effective_weight());
                    let ui = cursor[u_idx];
                    cursor[u_idx] += 1;
                    edges[ui] = (v_idx, w);
                    let vi = cursor[v_idx];
                    cursor[v_idx] += 1;
                    edges[vi] = (u_idx, w);
                }
            }
        });
    }

    let ranges = coalesce_flat_adj(n, &offsets, &mut edges);
    FlatAdj { ranges, edges }
}

fn build_flat_adj_from_edges(n: usize, edges_in: &[ResolvedEdge], sid_to_idx: &[u32]) -> FlatAdj {
    let mut counts = vec![0usize; n];
    for e in edges_in {
        let u_slot = *sid_to_idx.get(e.src_sym_id as usize).unwrap_or(&u32::MAX);
        let v_slot = *sid_to_idx.get(e.dst_sym_id as usize).unwrap_or(&u32::MAX);
        if u_slot != u32::MAX && v_slot != u32::MAX && u_slot != v_slot {
            counts[u_slot as usize] += 1;
            counts[v_slot as usize] += 1;
        }
    }

    let mut offsets = Vec::with_capacity(n + 1);
    let mut total = 0usize;
    for &c in &counts {
        offsets.push(total);
        total += c;
    }
    offsets.push(total);

    let mut cursor = offsets[..n].to_vec();
    let mut edges = vec![(0usize, 0.0f64); total];
    for e in edges_in {
        let u_slot = *sid_to_idx.get(e.src_sym_id as usize).unwrap_or(&u32::MAX);
        let v_slot = *sid_to_idx.get(e.dst_sym_id as usize).unwrap_or(&u32::MAX);
        if u_slot != u32::MAX && v_slot != u32::MAX && u_slot != v_slot {
            let u_idx = u_slot as usize;
            let v_idx = v_slot as usize;
            let w = f64::from(e.meta.effective_weight());
            let ui = cursor[u_idx];
            cursor[u_idx] += 1;
            edges[ui] = (v_idx, w);
            let vi = cursor[v_idx];
            cursor[v_idx] += 1;
            edges[vi] = (u_idx, w);
        }
    }

    let ranges = coalesce_flat_adj(n, &offsets, &mut edges);
    FlatAdj { ranges, edges }
}

fn coalesce_flat_adj(
    n: usize,
    offsets: &[usize],
    edges: &mut [(usize, f64)],
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::with_capacity(n);
    for u in 0..n {
        let start = offsets[u];
        let end = offsets[u + 1];
        let slice = &mut edges[start..end];
        if slice.len() > 1 {
            slice.sort_unstable_by_key(|&(v, _)| v);
            let mut write = 0usize;
            for read in 1..slice.len() {
                if slice[read].0 == slice[write].0 {
                    slice[write].1 += slice[read].1;
                } else {
                    write += 1;
                    slice[write] = slice[read];
                }
            }
            ranges.push((start, start + write + 1));
        } else {
            ranges.push((start, end));
        }
    }
    ranges
}

/// Detect deterministic Leiden communities directly from pre-CSR `SymBuildRecord`s and edges
/// so `GraphEngine::build()` persists real non-zero `community_id`s inside `.aegis/graph.csr`.
pub fn detect_communities_from_build(
    syms_build: &[SymBuildRecord],
    edges: &[ResolvedEdge],
    max_community_size: usize,
    previous_communities: Option<&BTreeMap<u32, u32>>,
) -> (BTreeMap<u32, u32>, Vec<CommunitySummary>) {
    let cap = syms_build.len();
    let mut syms: Vec<u32> = Vec::with_capacity(cap);
    let mut sid_to_idx: Vec<u32> = vec![u32::MAX; cap];
    for (sid, s) in syms_build.iter().enumerate() {
        if s.kind != SymKind::File {
            sid_to_idx[sid] = syms.len() as u32;
            syms.push(sid as u32);
        }
    }
    if syms.is_empty() {
        return (BTreeMap::new(), Vec::new());
    }
    let adj = build_flat_adj_from_edges(syms.len(), edges, &sid_to_idx);
    detect_communities_core(
        &syms,
        &sid_to_idx,
        &adj,
        max_community_size,
        previous_communities,
    )
}

/// Reconstruct `CommunitySummary` values for communities already persisted in CSR without
/// re-running the 12-pass Leiden optimization.
pub fn summarize_persisted_communities(
    snapshot: &GraphSnapshot,
    sym_to_comm: &BTreeMap<u32, u32>,
) -> Vec<CommunitySummary> {
    if sym_to_comm.is_empty() {
        return Vec::new();
    }
    let cap = snapshot.total_sym_capacity() as usize;
    let mut syms: Vec<u32> = Vec::with_capacity(cap);
    let mut sid_to_idx: Vec<u32> = vec![u32::MAX; cap];
    for sid in 0..cap as u32 {
        if let Some(kind) = snapshot.sym_kind(sid)
            && kind != SymKind::File
        {
            sid_to_idx[sid as usize] = syms.len() as u32;
            syms.push(sid);
        }
    }
    if syms.is_empty() {
        return Vec::new();
    }
    let adj = build_flat_adj_from_snapshot(snapshot, &syms, &sid_to_idx);
    let mut scratch = LeidenScratch::new(syms.len());
    let mut by_comm: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&sid, &cid) in sym_to_comm {
        if snapshot.is_sym_alive(sid) {
            by_comm.entry(cid).or_default().push(sid);
        }
    }
    build_summaries(by_comm, &sid_to_idx, &adj, &mut scratch)
}

/// Detect deterministic Leiden communities over non-file symbols in `snapshot`.
pub fn detect_communities(
    snapshot: &GraphSnapshot,
    max_community_size: usize,
    previous_communities: Option<&BTreeMap<u32, u32>>,
) -> (BTreeMap<u32, u32>, Vec<CommunitySummary>) {
    let cap = snapshot.total_sym_capacity() as usize;
    let mut syms: Vec<u32> = Vec::with_capacity(cap);
    let mut sid_to_idx: Vec<u32> = vec![u32::MAX; cap];
    for sid in 0..cap as u32 {
        if let Some(kind) = snapshot.sym_kind(sid)
            && kind != SymKind::File
        {
            sid_to_idx[sid as usize] = syms.len() as u32;
            syms.push(sid);
        }
    }
    if syms.is_empty() {
        return (BTreeMap::new(), Vec::new());
    }
    let adj = build_flat_adj_from_snapshot(snapshot, &syms, &sid_to_idx);
    detect_communities_core(
        &syms,
        &sid_to_idx,
        &adj,
        max_community_size,
        previous_communities,
    )
}

fn detect_communities_core(
    syms: &[u32],
    sid_to_idx: &[u32],
    adj: &FlatAdj,
    max_community_size: usize,
    previous_communities: Option<&BTreeMap<u32, u32>>,
) -> (BTreeMap<u32, u32>, Vec<CommunitySummary>) {
    let max_cap = max_community_size.max(2);
    let n = syms.len();
    let degrees: Vec<f64> = (0..n)
        .map(|u| adj.neighbors(u).iter().map(|(_, w)| *w).sum())
        .collect();
    let two_m: f64 = degrees.iter().sum::<f64>().max(1e-9);

    let mut comm: Vec<usize> = (0..n).collect();
    let mut sigma: Vec<f64> = degrees.clone();
    // Reusable flat scratch buffers eliminate `12 * N` BTreeMap allocations in the hot Leiden loop.
    let mut comm_weights: Vec<f64> = vec![0.0; n];
    let mut comm_stamp: Vec<u32> = vec![0; n];
    let mut touched_comms: Vec<usize> = Vec::with_capacity(64);
    let mut cur_stamp = 0u32;

    for _ in 0..12 {
        let mut moved = false;
        for u in 0..n {
            let k_u = degrees[u];
            if k_u <= 0.0 {
                continue;
            }
            let old_c = comm[u];
            sigma[old_c] -= k_u;
            cur_stamp = cur_stamp.wrapping_add(1);
            if cur_stamp == 0 {
                comm_stamp.fill(0);
                cur_stamp = 1;
            }
            touched_comms.clear();
            for &(v, w) in adj.neighbors(u) {
                let cv = comm[v];
                if comm_stamp[cv] != cur_stamp {
                    comm_stamp[cv] = cur_stamp;
                    comm_weights[cv] = w;
                    touched_comms.push(cv);
                } else {
                    comm_weights[cv] += w;
                }
            }
            let old_w = if comm_stamp[old_c] == cur_stamp {
                comm_weights[old_c]
            } else {
                0.0
            };
            let mut best_c = old_c;
            let mut best_gain = old_w - k_u * sigma[old_c] / two_m;
            touched_comms.sort_unstable();
            for &cand_c in &touched_comms {
                let w_in = comm_weights[cand_c];
                let gain = w_in - k_u * sigma[cand_c] / two_m;
                if gain > best_gain + 1e-12
                    || ((gain - best_gain).abs() <= 1e-12 && cand_c < best_c)
                {
                    best_gain = gain;
                    best_c = cand_c;
                }
            }
            comm[u] = best_c;
            sigma[best_c] += k_u;
            if best_c != old_c {
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }

    let mut scratch = LeidenScratch::new(n);

    // Connected-subgraph refinement using reusable stamp arrays (zero per-community BTreeSet)
    let mut next_cid = n;
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in comm.iter().enumerate() {
        grouped.entry(c).or_default().push(u);
    }
    for members in grouped.values() {
        if members.len() <= 1 {
            continue;
        }
        let m_stamp = scratch.next_stamp();
        for &m in members {
            scratch.member_stamp[m] = m_stamp;
        }
        let v_stamp = scratch.next_stamp();
        for (comp_i, &seed) in members.iter().enumerate() {
            if scratch.visit_stamp[seed] == v_stamp {
                continue;
            }
            scratch.visit_stamp[seed] = v_stamp;
            let cid = if comp_i == 0 {
                comm[seed]
            } else {
                let fresh = next_cid;
                next_cid += 1;
                fresh
            };
            scratch.bfs_q.clear();
            scratch.bfs_q.push_back(seed);
            while let Some(curr) = scratch.bfs_q.pop_front() {
                comm[curr] = cid;
                for &(nbr, _) in adj.neighbors(curr) {
                    if scratch.member_stamp[nbr] == m_stamp && scratch.visit_stamp[nbr] != v_stamp {
                        scratch.visit_stamp[nbr] = v_stamp;
                        scratch.bfs_q.push_back(nbr);
                    }
                }
            }
        }
    }

    // Recursive split of oversized or low-cohesion partitions
    let mut queue: VecDeque<Vec<usize>> = {
        let mut by_c: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (u, &c) in comm.iter().enumerate() {
            by_c.entry(c).or_default().push(u);
        }
        by_c.into_values().collect()
    };
    let mut final_parts: Vec<Vec<usize>> = Vec::new();
    while let Some(mut part) = queue.pop_front() {
        part.sort_unstable();
        let coh = cohesion(&part, adj, &mut scratch);
        if part.len() > max_cap || (part.len() >= 6 && coh < MIN_COMMUNITY_COHESION) {
            let (l, r) = bisect(&part, adj, &mut scratch);
            if !l.is_empty() && !r.is_empty() {
                queue.push_back(l);
                queue.push_back(r);
                continue;
            }
        }
        final_parts.push(part);
    }
    final_parts.sort_by_key(|p| p.first().copied().unwrap_or(usize::MAX));

    let mut raw: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (idx, part) in final_parts.iter().enumerate() {
        raw.insert((idx + 1) as u32, part.iter().map(|&u| syms[u]).collect());
    }

    let stabilized = if let Some(prev) = previous_communities {
        remap_jaccard(prev, &raw)
    } else {
        raw
    };

    let mut sym_to_comm = BTreeMap::new();
    for (&cid, members) in &stabilized {
        for &sid in members {
            sym_to_comm.insert(sid, cid);
        }
    }
    let summaries = build_summaries(stabilized, sid_to_idx, adj, &mut scratch);
    (sym_to_comm, summaries)
}

fn build_summaries(
    stabilized: BTreeMap<u32, Vec<u32>>,
    sid_to_idx: &[u32],
    adj: &FlatAdj,
    scratch: &mut LeidenScratch,
) -> Vec<CommunitySummary> {
    let mut summaries = Vec::with_capacity(stabilized.len());
    let mut idxs = Vec::new();
    for (cid, mut members) in stabilized {
        members.sort_unstable();
        idxs.clear();
        for &sid in &members {
            if let Some(&slot) = sid_to_idx.get(sid as usize)
                && slot != u32::MAX
            {
                idxs.push(slot as usize);
            }
        }
        summaries.push(CommunitySummary {
            community_id: cid,
            sym_ids: members,
            internal_cohesion: cohesion(&idxs, adj, scratch),
            conductance: conductance(&idxs, adj, scratch),
        });
    }
    summaries.sort_by_key(|s| s.community_id);
    summaries
}

fn cohesion(members: &[usize], adj: &FlatAdj, scratch: &mut LeidenScratch) -> f64 {
    let k = members.len();
    if k <= 1 {
        return 1.0;
    }
    let stamp = scratch.next_stamp();
    for &u in members {
        scratch.member_stamp[u] = stamp;
    }
    let mut edges = 0usize;
    for &u in members {
        for &(v, w) in adj.neighbors(u) {
            if v > u && w > 0.0 && scratch.member_stamp[v] == stamp {
                edges += 1;
            }
        }
    }
    edges as f64 / (k * (k - 1) / 2) as f64
}

fn conductance(members: &[usize], adj: &FlatAdj, scratch: &mut LeidenScratch) -> f64 {
    if members.is_empty() {
        return 0.0;
    }
    let stamp = scratch.next_stamp();
    for &u in members {
        scratch.member_stamp[u] = stamp;
    }
    let (mut cut, mut vol) = (0.0, 0.0);
    for &u in members {
        for &(v, w) in adj.neighbors(u) {
            vol += w;
            if scratch.member_stamp[v] != stamp {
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

fn bisect(
    members: &[usize],
    adj: &FlatAdj,
    scratch: &mut LeidenScratch,
) -> (Vec<usize>, Vec<usize>) {
    if members.len() < 2 {
        return (members.to_vec(), Vec::new());
    }
    let m_stamp = scratch.next_stamp();
    for &u in members {
        scratch.member_stamp[u] = m_stamp;
    }
    let d_stamp = scratch.next_stamp();
    let seed_a = members[0];
    scratch.dist_stamp[seed_a] = d_stamp;
    scratch.dist_val[seed_a] = 0;
    scratch.bfs_q.clear();
    scratch.bfs_q.push_back(seed_a);
    while let Some(u) = scratch.bfs_q.pop_front() {
        let du = scratch.dist_val[u];
        for &(v, _) in adj.neighbors(u) {
            if scratch.member_stamp[v] == m_stamp && scratch.dist_stamp[v] != d_stamp {
                scratch.dist_stamp[v] = d_stamp;
                scratch.dist_val[v] = du + 1;
                scratch.bfs_q.push_back(v);
            }
        }
    }
    let seed_b = *members
        .iter()
        .max_by_key(|&&u| {
            let d = if scratch.dist_stamp[u] == d_stamp {
                scratch.dist_val[u]
            } else {
                usize::MAX
            };
            (d, u)
        })
        .unwrap_or(&members[members.len() - 1]);
    if seed_a == seed_b {
        let mid = members.len() / 2;
        return (members[..mid].to_vec(), members[mid..].to_vec());
    }

    let a_stamp = scratch.next_stamp();
    let b_stamp = scratch.next_stamp();
    scratch.side_stamp[seed_a] = a_stamp;
    scratch.side_stamp[seed_b] = b_stamp;
    let mut a = Vec::with_capacity(members.len() / 2 + 1);
    let mut b = Vec::with_capacity(members.len() / 2 + 1);
    a.push(seed_a);
    b.push(seed_b);

    for &u in members {
        if u == seed_a || u == seed_b {
            continue;
        }
        let mut wa = 0.0f64;
        let mut wb = 0.0f64;
        for &(v, w) in adj.neighbors(u) {
            let side = scratch.side_stamp[v];
            if side == a_stamp {
                wa += w;
            } else if side == b_stamp {
                wb += w;
            }
        }
        if wa > wb || ((wa - wb).abs() <= 1e-12 && a.len() <= b.len()) {
            scratch.side_stamp[u] = a_stamp;
            a.push(u);
        } else {
            scratch.side_stamp[u] = b_stamp;
            b.push(u);
        }
    }
    (a, b)
}

fn remap_jaccard(
    prev_sym_to_comm: &BTreeMap<u32, u32>,
    current: &BTreeMap<u32, Vec<u32>>,
) -> BTreeMap<u32, Vec<u32>> {
    if prev_sym_to_comm.is_empty() {
        return current.clone();
    }
    let mut prev_sets: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for (&sid, &cid) in prev_sym_to_comm {
        prev_sets.entry(cid).or_default().insert(sid);
    }
    let curr_sets: BTreeMap<u32, BTreeSet<u32>> = current
        .iter()
        .map(|(&cid, sids)| (cid, sids.iter().copied().collect()))
        .collect();
    let mut cands: Vec<(f64, usize, u32, u32)> = Vec::new();
    for (&pid, pset) in &prev_sets {
        for (&cid, cset) in &curr_sets {
            let inter = pset.intersection(cset).count();
            if inter == 0 {
                continue;
            }
            let union = pset.union(cset).count().max(1);
            cands.push((inter as f64 / union as f64, inter, pid, cid));
        }
    }
    cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    let mut used_prev = BTreeSet::new();
    let mut assigned_curr = BTreeMap::new();
    for (_, _, pid, cid) in cands {
        if used_prev.insert(pid) && !assigned_curr.contains_key(&cid) {
            assigned_curr.insert(cid, pid);
        } else if assigned_curr.contains_key(&cid) {
            used_prev.remove(&pid);
        }
    }
    let mut next_id = prev_sets.keys().copied().max().unwrap_or(0) + 1;
    let mut out = BTreeMap::new();
    for (&cid, members) in current {
        let target = if let Some(&pid) = assigned_curr.get(&cid) {
            pid
        } else {
            while used_prev.contains(&next_id) {
                next_id += 1;
            }
            let fresh = next_id;
            used_prev.insert(fresh);
            next_id += 1;
            fresh
        };
        out.insert(target, members.clone());
    }
    out
}
