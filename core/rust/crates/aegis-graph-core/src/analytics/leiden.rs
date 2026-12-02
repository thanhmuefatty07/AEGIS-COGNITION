//! Deterministic Leiden-refined modularity clustering + Jaccard community stabilization.

use crate::model::SymKind;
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

/// Detect deterministic Leiden communities over non-file symbols in `snapshot`.
pub fn detect_communities(
    snapshot: &GraphSnapshot,
    max_community_size: usize,
    previous_communities: Option<&BTreeMap<u32, u32>>,
) -> (BTreeMap<u32, u32>, Vec<CommunitySummary>) {
    let max_cap = max_community_size.max(2);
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
    let n = syms.len();
    if n == 0 {
        return (BTreeMap::new(), Vec::new());
    }

    let mut adj_raw: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for (u_idx, &u_sid) in syms.iter().enumerate() {
        snapshot.for_each_fwd_edge(u_sid, |v_sid, meta| {
            let v_slot = *sid_to_idx.get(v_sid as usize).unwrap_or(&u32::MAX);
            if v_slot != u32::MAX {
                let v_idx = v_slot as usize;
                if u_idx != v_idx {
                    let w = f64::from(meta.effective_weight());
                    adj_raw[u_idx].push((v_idx, w));
                    adj_raw[v_idx].push((u_idx, w));
                }
            }
        });
    }
    let adj: Vec<Vec<(usize, f64)>> = adj_raw
        .into_iter()
        .map(|mut list| {
            if list.len() > 1 {
                list.sort_unstable_by_key(|&(v, _)| v);
                let mut write = 0usize;
                for read in 1..list.len() {
                    if list[read].0 == list[write].0 {
                        list[write].1 += list[read].1;
                    } else {
                        write += 1;
                        list[write] = list[read];
                    }
                }
                list.truncate(write + 1);
            }
            list
        })
        .collect();
    let degrees: Vec<f64> = adj
        .iter()
        .map(|nbrs| nbrs.iter().map(|(_, w)| *w).sum())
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
            for &(v, w) in &adj[u] {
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

    // Connected-subgraph refinement
    let mut next_cid = n;
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, &c) in comm.iter().enumerate() {
        grouped.entry(c).or_default().push(u);
    }
    for members in grouped.values() {
        if members.len() <= 1 {
            continue;
        }
        let mset: BTreeSet<usize> = members.iter().copied().collect();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        for (comp_i, &seed) in members.iter().enumerate() {
            if !visited.insert(seed) {
                continue;
            }
            let cid = if comp_i == 0 {
                comm[seed]
            } else {
                let fresh = next_cid;
                next_cid += 1;
                fresh
            };
            let mut q = VecDeque::from([seed]);
            while let Some(curr) = q.pop_front() {
                comm[curr] = cid;
                for &(nbr, _) in &adj[curr] {
                    if mset.contains(&nbr) && visited.insert(nbr) {
                        q.push_back(nbr);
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
        let coh = cohesion(&part, &adj);
        if part.len() > max_cap || (part.len() >= 6 && coh < MIN_COMMUNITY_COHESION) {
            let (l, r) = bisect(&part, &adj);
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
    let mut summaries = Vec::with_capacity(stabilized.len());
    for (cid, mut members) in stabilized {
        members.sort_unstable();
        for &sid in &members {
            sym_to_comm.insert(sid, cid);
        }
        let idxs: Vec<usize> = members
            .iter()
            .filter_map(|&sid| {
                let slot = *sid_to_idx.get(sid as usize)?;
                if slot == u32::MAX {
                    None
                } else {
                    Some(slot as usize)
                }
            })
            .collect();
        summaries.push(CommunitySummary {
            community_id: cid,
            sym_ids: members,
            internal_cohesion: cohesion(&idxs, &adj),
            conductance: conductance(&idxs, &adj),
        });
    }
    summaries.sort_by_key(|s| s.community_id);
    (sym_to_comm, summaries)
}

fn cohesion(members: &[usize], adj: &[Vec<(usize, f64)>]) -> f64 {
    let k = members.len();
    if k <= 1 {
        return 1.0;
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    let mut edges = 0usize;
    for &u in members {
        for &(v, w) in &adj[u] {
            if v > u && w > 0.0 && set.contains(&v) {
                edges += 1;
            }
        }
    }
    edges as f64 / (k * (k - 1) / 2) as f64
}

fn conductance(members: &[usize], adj: &[Vec<(usize, f64)>]) -> f64 {
    if members.is_empty() {
        return 0.0;
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    let (mut cut, mut vol) = (0.0, 0.0);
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

fn bisect(members: &[usize], adj: &[Vec<(usize, f64)>]) -> (Vec<usize>, Vec<usize>) {
    if members.len() < 2 {
        return (members.to_vec(), Vec::new());
    }
    let set: BTreeSet<usize> = members.iter().copied().collect();
    let seed_a = members[0];
    let mut dist: BTreeMap<usize, usize> = BTreeMap::from([(seed_a, 0)]);
    let mut q = VecDeque::from([seed_a]);
    while let Some(u) = q.pop_front() {
        let du = dist[&u];
        for &(v, _) in &adj[u] {
            if set.contains(&v) && !dist.contains_key(&v) {
                dist.insert(v, du + 1);
                q.push_back(v);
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
    let mut a = BTreeSet::from([seed_a]);
    let mut b = BTreeSet::from([seed_b]);
    for &u in members {
        if u == seed_a || u == seed_b {
            continue;
        }
        let wa: f64 = adj[u]
            .iter()
            .filter(|(v, _)| a.contains(v))
            .map(|(_, w)| *w)
            .sum();
        let wb: f64 = adj[u]
            .iter()
            .filter(|(v, _)| b.contains(v))
            .map(|(_, w)| *w)
            .sum();
        if wa > wb || ((wa - wb).abs() <= 1e-12 && a.len() <= b.len()) {
            a.insert(u);
        } else {
            b.insert(u);
        }
    }
    (a.into_iter().collect(), b.into_iter().collect())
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
