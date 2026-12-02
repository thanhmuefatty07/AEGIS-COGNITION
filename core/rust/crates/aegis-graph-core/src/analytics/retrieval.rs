//! Identifier-aware BM25 + Exact xxHash3 Ident + Trigram Substring + Sparse CSR Multi-Seed PPR retrieval.
//!
//! Explicitly avoids 64-dim hash sketch embeddings.

use crate::analytics::ppr::sparse_ppr;
use crate::model::SymKind;
use crate::store::bitemporal::{BiTemporalReflectStore, ReflectDisposition};
use crate::store::overlay::GraphSnapshot;

#[derive(Clone, Debug)]
pub struct RetrievalHit {
    pub sym_id: u32,
    pub fused_score: f64,
    pub exact_score: f64,
    pub bm25_score: f64,
    pub trigram_score: f64,
    pub ppr_score: f64,
}

/// Zero-allocation streaming identifier-aware tokenizer producing the exact same token
/// sequence as [`tokenize_identifier_aware`] using a caller-owned scratch `String`.
fn for_each_identifier_token<F: FnMut(&str)>(raw: &str, scratch: &mut String, mut emit: F) {
    scratch.clear();
    let mut iter = raw.chars().peekable();
    let mut prev: Option<char> = None;
    while let Some(ch) = iter.next() {
        if ch.is_alphanumeric() {
            if let Some(p) = prev
                && ch.is_uppercase()
            {
                let next_lower = iter.peek().is_some_and(|c| c.is_lowercase());
                if (p.is_lowercase() || p.is_ascii_digit() || (p.is_uppercase() && next_lower))
                    && !scratch.is_empty()
                {
                    emit(scratch.as_str());
                    scratch.clear();
                }
            }
            scratch.push(ch.to_ascii_lowercase());
        } else if !scratch.is_empty() {
            emit(scratch.as_str());
            scratch.clear();
        }
        prev = Some(ch);
    }
    if !scratch.is_empty() {
        emit(scratch.as_str());
        scratch.clear();
    }
    // Preserve snake_case joined raw token hits for exact symbol-fragment matching
    for raw_part in raw.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let trimmed = raw_part.trim();
        if trimmed.len() >= 2 && trimmed.contains('_') {
            scratch.clear();
            for ch in trimmed.chars() {
                scratch.push(ch.to_ascii_lowercase());
            }
            emit(scratch.as_str());
        }
    }
}

/// Split camelCase, snake_case, `::`, `.`, `/` into lowercase searchable terms.
pub fn tokenize_identifier_aware(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut scratch = String::with_capacity(32);
    for_each_identifier_token(raw, &mut scratch, |tok| out.push(tok.to_owned()));
    out
}

fn fill_char_trigrams(text: &str, out: &mut Vec<[u8; 3]>) {
    out.clear();
    let bytes = text.as_bytes();
    if bytes.len() < 3 {
        return;
    }
    for win in bytes.windows(3) {
        let b0 = win[0].to_ascii_lowercase();
        let b1 = win[1].to_ascii_lowercase();
        let b2 = win[2].to_ascii_lowercase();
        if (b0.is_ascii_alphanumeric() || b0 == b'_')
            || (b1.is_ascii_alphanumeric() || b1 == b'_')
            || (b2.is_ascii_alphanumeric() || b2 == b'_')
        {
            out.push([b0, b1, b2]);
        }
    }
    out.sort_unstable();
    out.dedup();
}

#[inline]
fn sorted_trigram_intersection(a: &[[u8; 3]], b: &[[u8; 3]]) -> usize {
    let (mut i, mut j, mut count) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                count += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    count
}

/// Retrieve ranked symbols using Exact Hash + Identifier BM25 + Trigram + Sparse CSR Multi-Seed PPR.
pub fn hybrid_retrieve(
    snapshot: &GraphSnapshot,
    query: &str,
    top_k: usize,
    reflect: Option<&BiTemporalReflectStore>,
    now_ms: u64,
) -> Vec<RetrievalHit> {
    if top_k == 0 || query.trim().is_empty() {
        return Vec::new();
    }
    let cap = snapshot.total_sym_capacity() as usize;
    if cap == 0 {
        return Vec::new();
    }

    let mut q_uniq = tokenize_identifier_aware(query);
    if q_uniq.is_empty() {
        return Vec::new();
    }
    q_uniq.sort_unstable();
    q_uniq.dedup();
    let q_len = q_uniq.len();

    let mut q_trigrams = Vec::with_capacity(query.len());
    fill_char_trigrams(query, &mut q_trigrams);

    // 1. O(1) Exact identifier lookup via CSR open-addressed hash table
    let mut exact_scores = vec![0.0f64; cap];
    for raw_tok in query.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ':')) {
        let clean = raw_tok.trim();
        if clean.len() < 2 {
            continue;
        }
        for sid in snapshot.lookup_ident(clean) {
            if (sid as usize) < cap {
                exact_scores[sid as usize] = 1.0;
            }
        }
    }

    // Flat file_id -> &str lookup table (zero String cloning!)
    let file_cap = snapshot.total_file_capacity() as usize;
    let mut file_paths: Vec<&str> = vec![""; file_cap];
    snapshot.for_each_live_file(|fid, rel_path| {
        if (fid as usize) < file_cap {
            file_paths[fid as usize] = rel_path;
        }
    });

    // 2. Streaming query-filtered Identifier-aware BM25 (ZERO per-symbol format!/BTreeMap allocations!)
    let mut df: Vec<usize> = vec![0; q_len];
    let mut cur_tf: Vec<u32> = vec![0; q_len];
    let mut tok_scratch = String::with_capacity(64);
    let mut doc_tri_scratch: Vec<[u8; 3]> = Vec::with_capacity(64);

    // Sparse postings for matched docs only: `(sym_id, dlen, sparse_range_start, sparse_range_len)`
    let mut matched_docs: Vec<(u32, usize, usize, usize)> = Vec::new();
    let mut sparse_tfs: Vec<(usize, u32)> = Vec::new();
    let mut live_meta: Vec<(u32, SymKind, u64)> = Vec::with_capacity(cap);
    let mut trigram_scores = vec![0.0f64; cap];
    let mut total_len = 0usize;

    snapshot.for_each_live_sym(|s| {
        let idx = s.sym_id as usize;
        live_meta.push((s.sym_id, s.kind, s.ast_hash));
        let path_str = file_paths.get(s.file_id as usize).copied().unwrap_or("");
        let mut dlen = 0usize;
        let mut any_hit = false;
        for field in [s.short_name, s.qualname, s.signature, path_str] {
            for_each_identifier_token(field, &mut tok_scratch, |tok| {
                dlen += 1;
                if let Ok(qi) = q_uniq.binary_search_by(|q| q.as_str().cmp(tok)) {
                    cur_tf[qi] += 1;
                    any_hit = true;
                }
            });
        }
        let dlen = dlen.max(1);
        total_len += dlen;
        if any_hit {
            let start = sparse_tfs.len();
            for (qi, tf_slot) in cur_tf.iter_mut().enumerate() {
                if *tf_slot > 0 {
                    df[qi] += 1;
                    sparse_tfs.push((qi, *tf_slot));
                    *tf_slot = 0;
                }
            }
            matched_docs.push((s.sym_id, dlen, start, sparse_tfs.len() - start));
        }
        if (any_hit || exact_scores[idx] > 0.0) && !q_trigrams.is_empty() {
            fill_char_trigrams(s.qualname, &mut doc_tri_scratch);
            if !doc_tri_scratch.is_empty() {
                let inter = sorted_trigram_intersection(&q_trigrams, &doc_tri_scratch) as f64;
                trigram_scores[idx] =
                    inter / ((q_trigrams.len() * doc_tri_scratch.len()) as f64).sqrt();
            }
        }
    });

    let n_docs = live_meta.len();
    if n_docs == 0 {
        return Vec::new();
    }

    let avgdl = (total_len as f64 / n_docs as f64).max(1.0);
    let mut bm25_scores = vec![0.0f64; cap];
    let k1 = 1.2f64;
    let b = 0.75f64;
    let k1_const = k1 * (1.0 - b);
    let k1_slope = k1 * b / avgdl;
    let idfs: Vec<f64> = df
        .iter()
        .map(|&doc_freq| {
            let df_f = doc_freq as f64;
            (((n_docs as f64) - df_f + 0.5) / (df_f + 0.5) + 1.0).ln()
        })
        .collect();

    let mut max_bm25 = 1e-9f64;
    for &(sid, dlen, start, len) in &matched_docs {
        let mut raw = 0.0f64;
        let len_term = k1_const + k1_slope * (dlen as f64);
        for &(qi, tf_u32) in &sparse_tfs[start..start + len] {
            let f = tf_u32 as f64;
            raw += idfs[qi] * (f * (k1 + 1.0)) / (f + len_term);
        }
        bm25_scores[sid as usize] = raw;
        if raw > max_bm25 {
            max_bm25 = raw;
        }
    }
    let inv_max_bm25 = 1.0 / max_bm25;
    for &(sid, _, _, _) in &matched_docs {
        bm25_scores[sid as usize] *= inv_max_bm25;
    }

    // 3. Multi-seed Sparse CSR PPR seeded from top lexical + exact hits
    let mut seed_pairs: Vec<(u32, f64)> = live_meta
        .iter()
        .filter_map(|&(sym_id, _, _)| {
            let idx = sym_id as usize;
            let seed =
                0.45 * exact_scores[idx] + 0.45 * bm25_scores[idx] + 0.10 * trigram_scores[idx];
            if seed > 0.08 {
                Some((sym_id, seed))
            } else {
                None
            }
        })
        .collect();
    seed_pairs.sort_by(|a, b| b.1.total_cmp(&a.1));
    seed_pairs.truncate(16);

    let ppr_scores = sparse_ppr(snapshot, &seed_pairs, 0.85, 18);

    // 4. Fuse signals cleanly (preferring symbol nodes over bare File hubs unless no symbol hits)
    let mut hits = Vec::new();
    for &(sym_id, kind, ast_hash) in &live_meta {
        let idx = sym_id as usize;
        let e = exact_scores[idx];
        let bm = bm25_scores[idx];
        let tg = trigram_scores[idx];
        let pp = ppr_scores[idx];
        if e <= 0.0 && bm < 0.02 && pp < 0.04 {
            continue;
        }
        let kind_weight = match kind {
            SymKind::File => 0.45,
            SymKind::Fn
            | SymKind::Method
            | SymKind::Class
            | SymKind::Struct
            | SymKind::Trait
            | SymKind::Endpoint => 1.05,
            _ => 1.0,
        };
        let mut fused = (0.35 * e + 0.35 * bm + 0.10 * tg + 0.25 * pp) * kind_weight;
        if let Some(ref_store) = reflect {
            let verdict = ref_store.evaluate(sym_id, now_ms, Some(ast_hash));
            match verdict.disposition {
                ReflectDisposition::Corroborated => {
                    fused *= 1.0 + 0.35 * f64::from(verdict.decayed_boost);
                }
                ReflectDisposition::Contested => fused *= 0.72,
                ReflectDisposition::Deprecated => {
                    fused *= f64::from(verdict.effective_score).clamp(0.15, 0.65);
                }
                ReflectDisposition::StaleCodeFingerprint => fused *= 0.25,
                ReflectDisposition::NeutralUnverified => {}
            }
        }
        hits.push(RetrievalHit {
            sym_id,
            fused_score: fused,
            exact_score: e,
            bm25_score: bm,
            trigram_score: tg,
            ppr_score: pp,
        });
    }

    hits.sort_by(|a, b| {
        b.fused_score
            .total_cmp(&a.fused_score)
            .then_with(|| a.sym_id.cmp(&b.sym_id))
    });
    hits.truncate(top_k);
    hits
}
