//! Identifier-aware BM25 + Exact xxHash3 Ident + Trigram Substring + Sparse CSR Multi-Seed PPR retrieval.
//!
//! Explicitly avoids 64-dim hash sketch embeddings.

use crate::analytics::ppr::sparse_ppr;
use crate::model::SymKind;
use crate::store::bitemporal::{BiTemporalReflectStore, ReflectDisposition};
use crate::store::overlay::GraphSnapshot;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct RetrievalHit {
    pub sym_id: u32,
    pub fused_score: f64,
    pub exact_score: f64,
    pub bm25_score: f64,
    pub trigram_score: f64,
    pub ppr_score: f64,
}

/// Split camelCase, snake_case, `::`, `.`, `/` into lowercase searchable terms.
pub fn tokenize_identifier_aware(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut cur = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_alphanumeric() {
            if idx > 0 && ch.is_uppercase() {
                let prev = chars[idx - 1];
                let next_lower = chars.get(idx + 1).is_some_and(|c| c.is_lowercase());
                if (prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_uppercase() && next_lower))
                    && !cur.is_empty()
                {
                    out.push(cur.to_ascii_lowercase());
                    cur.clear();
                }
            }
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    // Also preserve snake/camel joined raw token hits for exact symbol-fragment matching
    for raw_part in raw.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let clean = raw_part.trim().to_ascii_lowercase();
        if clean.len() >= 2 && clean.contains('_') {
            out.push(clean);
        }
    }
    out
}

fn char_trigrams(text: &str) -> BTreeSet<[u8; 3]> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut set = BTreeSet::new();
    if bytes.len() < 3 {
        return set;
    }
    for win in bytes.windows(3) {
        if win.iter().any(|&b| b.is_ascii_alphanumeric() || b == b'_') {
            set.insert([win[0], win[1], win[2]]);
        }
    }
    set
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
    let syms = snapshot.live_syms();
    if syms.is_empty() {
        return Vec::new();
    }

    let q_terms = tokenize_identifier_aware(query);
    if q_terms.is_empty() {
        return Vec::new();
    }
    let q_trigrams = char_trigrams(query);
    let cap = snapshot.total_sym_capacity() as usize;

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

    // Also resolve file paths cache
    let mut file_paths: BTreeMap<u32, String> = BTreeMap::new();
    for f in snapshot.live_files() {
        file_paths.insert(f.file_id, f.rel_path);
    }

    // 2. Identifier-aware BM25
    let n_docs = syms.len();
    let mut df: BTreeMap<String, usize> = BTreeMap::new();
    let mut doc_tf: Vec<(u32, BTreeMap<String, usize>, usize, &str)> = Vec::with_capacity(n_docs);
    let mut total_len = 0usize;

    for s in &syms {
        let path_str = file_paths.get(&s.file_id).map(String::as_str).unwrap_or("");
        let doc_str = format!(
            "{} {} {} {}",
            s.short_name, s.qualname, s.signature, path_str
        );
        let toks = tokenize_identifier_aware(&doc_str);
        let mut tf: BTreeMap<String, usize> = BTreeMap::new();
        for t in &toks {
            *tf.entry(t.clone()).or_insert(0) += 1;
        }
        for uniq in tf.keys() {
            *df.entry(uniq.clone()).or_insert(0) += 1;
        }
        let dlen = toks.len().max(1);
        total_len += dlen;
        doc_tf.push((s.sym_id, tf, dlen, &s.qualname));
    }

    let avgdl = (total_len as f64 / n_docs as f64).max(1.0);
    let mut bm25_scores = vec![0.0f64; cap];
    let mut trigram_scores = vec![0.0f64; cap];

    let k1 = 1.2;
    let b = 0.75;
    let q_term_set: BTreeSet<&str> = q_terms.iter().map(String::as_str).collect();

    for (sid, tf, dlen, qualname) in &doc_tf {
        let mut raw = 0.0f64;
        for &qt in &q_term_set {
            let f = tf.get(qt).copied().unwrap_or(0) as f64;
            if f <= 0.0 {
                continue;
            }
            let doc_freq = df.get(qt).copied().unwrap_or(0) as f64;
            let idf = (((n_docs as f64) - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
            raw += idf * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * (*dlen as f64 / avgdl)));
        }
        let idx = *sid as usize;
        bm25_scores[idx] = raw;

        if raw > 0.0 || exact_scores[idx] > 0.0 {
            let dt = char_trigrams(qualname);
            if !q_trigrams.is_empty() && !dt.is_empty() {
                let inter = q_trigrams.intersection(&dt).count() as f64;
                trigram_scores[idx] = inter / ((q_trigrams.len() * dt.len()) as f64).sqrt();
            }
        }
    }

    let max_bm25 = bm25_scores.iter().copied().fold(0.0f64, f64::max).max(1e-9);
    for v in &mut bm25_scores {
        *v /= max_bm25;
    }

    // 3. Multi-seed Sparse CSR PPR seeded from top lexical + exact hits
    let mut seed_pairs: Vec<(u32, f64)> = syms
        .iter()
        .filter_map(|s| {
            let idx = s.sym_id as usize;
            let seed =
                0.45 * exact_scores[idx] + 0.45 * bm25_scores[idx] + 0.10 * trigram_scores[idx];
            if seed > 0.08 {
                Some((s.sym_id, seed))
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
    for s in &syms {
        let idx = s.sym_id as usize;
        let e = exact_scores[idx];
        let bm = bm25_scores[idx];
        let tg = trigram_scores[idx];
        let pp = ppr_scores[idx];
        if e <= 0.0 && bm < 0.02 && pp < 0.04 {
            continue;
        }
        let kind_weight = match s.kind {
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
            let verdict = ref_store.evaluate(s.sym_id, now_ms, Some(s.ast_hash));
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
            sym_id: s.sym_id,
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
