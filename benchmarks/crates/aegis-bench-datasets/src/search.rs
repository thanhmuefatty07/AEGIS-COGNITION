//! Multilingual (English + Vietnamese + CJK + emoji) Zipfian (`α=0.99`, `α=1.2`) search
//! corpus generator with selective multi-term queries (`0.1%–1%` hit rate), aligned dense
//! `int8`/`f32` semantic embeddings, deterministic `qrels`, and IR metrics (`NDCG@10`, `MRR`,
//! `Recall@10`).

use crate::prng::{ManifestHasher, SplitMix64, ZipfSampler};
use crate::{DatasetManifest, ScaleTier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchDocument {
    pub doc_id: u64,
    pub language: String,
    pub topic_id: usize,
    pub title: String,
    pub body: String,
    pub embedding_i8: Vec<i8>,
    pub embedding_f32: Vec<f32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchQuery {
    pub query_id: usize,
    pub text: String,
    pub terms: Vec<String>,
    pub topic_id: usize,
    pub target_selectivity: f64,
    pub embedding_i8: Vec<i8>,
    pub embedding_f32: Vec<f32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QrelJudgement {
    pub query_id: usize,
    pub doc_id: u64,
    pub relevance: u8, // 0 = non-relevant, 1 = relevant, 2 = highly relevant
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IrMetrics {
    pub ndcg_at_10: f64,
    pub mrr: f64,
    pub recall_at_10: f64,
    pub queries_evaluated: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultilingualSearchCorpus {
    pub manifest: DatasetManifest,
    pub zipf_alpha: f64,
    pub embedding_dim: usize,
    pub documents: Vec<SearchDocument>,
    pub queries: Vec<SearchQuery>,
    pub qrels: Vec<QrelJudgement>,
}

// Rich multilingual Zipfian vocabulary spanning English, Vietnamese (diacritics), CJK, and emoji.
const EN_TERMS: [&str; 40] = [
    "replay",
    "ledger",
    "sandbox",
    "wasmtime",
    "seqlock",
    "mmap",
    "blake3",
    "arrow",
    "hypergraph",
    "leiden",
    "pagerank",
    "kernel",
    "landlock",
    "seccomp",
    "cgroup",
    "policy",
    "witness",
    "artifact",
    "sealer",
    "quorum",
    "fountain",
    "raptorq",
    "reedsolomon",
    "mvcc",
    "snapshot",
    "telemetry",
    "canary",
    "bootstrap",
    "wilcoxon",
    "holm",
    "latency",
    "sojourn",
    "backpressure",
    "admission",
    "checkpoint",
    "provenance",
    "citation",
    "context",
    "governor",
    "compiler",
];

const VI_TERMS: [&str; 24] = [
    "kiểm_chứng",
    "bảo_mật",
    "truy_xuất",
    "đồng_bộ",
    "bộ_nhớ",
    "đồ_thị",
    "nhật_ký",
    "phục_hồi",
    "cách_ly",
    "tài_nguyên",
    "ngân_sách",
    "chứng_cứ",
    "mạng_lưới",
    "truyền_tải",
    "hiệu_năng",
    "độ_trễ",
    "băng_thông",
    "xác_thực",
    "chữ_ký",
    "phân_cụm",
    "ngữ_cảnh",
    "truy_vấn",
    "chỉ_mục",
    "tối_ưu",
];

const CJK_TERMS: [&str; 20] = [
    "検証", "隔離", "暗号", "索引", "分散", "記憶", "遅延", "監査", "経路", "署名", "快照", "调度",
    "并发", "回放", "图谱", "检索", "缓存", "预算", "沙箱", "协议",
];

const EMOJI_MARKERS: [&str; 8] = ["🔒", "⚡", "🧪", "🧭", "📦", "🛰️", "📊", "🛡️"];

/// Generate a multilingual Zipfian search corpus (`α = 0.99` or `1.2`) with selective
/// multi-term queries hitting `~0.1%–1%` of the corpus and deterministic `qrels`.
pub fn generate_multilingual_search_corpus(
    tier: ScaleTier,
    zipf_alpha: f64,
    embedding_dim: usize,
    seed: u64,
    override_docs: Option<usize>,
) -> MultilingualSearchCorpus {
    let n_docs = override_docs
        .unwrap_or_else(|| tier.record_count())
        .max(200);
    let n_queries = tier.query_count().min(n_docs / 4).max(16);
    let dim = embedding_dim.max(32);
    let mut rng = SplitMix64::from_label(
        seed,
        &format!("multilingual-zipf-{zipf_alpha:.2}"),
        n_docs as u64,
    );

    // Build unified 256-term Zipfian vocabulary (English + Vietnamese + CJK + technical compounds)
    let mut vocab: Vec<String> = Vec::with_capacity(256);
    for t in EN_TERMS {
        vocab.push(t.to_string());
    }
    for t in VI_TERMS {
        vocab.push(t.to_string());
    }
    for t in CJK_TERMS {
        vocab.push(t.to_string());
    }
    while vocab.len() < 256 {
        let idx = vocab.len();
        vocab.push(format!("{}_{:03}", EN_TERMS[idx % EN_TERMS.len()], idx));
    }

    let zipf = ZipfSampler::new(vocab.len(), zipf_alpha);

    // Build 32 topic centroids in R^dim so dense vector search & lexical search share ground truth
    let n_topics = 32usize;
    let mut topic_centroids: Vec<Vec<f32>> = Vec::with_capacity(n_topics);
    let mut topic_anchors: Vec<(String, String, String)> = Vec::with_capacity(n_topics);
    for t in 0..n_topics {
        let mut c = Vec::with_capacity(dim);
        let mut norm_sq = 0.0f32;
        for _ in 0..dim {
            let v = rng.next_normal() as f32;
            norm_sq += v * v;
            c.push(v);
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for x in &mut c {
            *x *= inv;
        }
        topic_centroids.push(c);
        topic_anchors.push((
            format!("topic{:02}_{}", t, EN_TERMS[t % EN_TERMS.len()]),
            VI_TERMS[t % VI_TERMS.len()].to_string(),
            CJK_TERMS[t % CJK_TERMS.len()].to_string(),
        ));
    }

    // Reserve deterministic rare selective sub-topic markers (`0.1% - 1%` hit rate) for each query!
    let mut query_rare_markers: Vec<(usize, String, String)> = Vec::with_capacity(n_queries);
    let mut query_doc_assignments: BTreeMap<usize, Vec<(u64, u8)>> = BTreeMap::new();
    for q in 0..n_queries {
        let topic = q % n_topics;
        let rare_a = format!("qsig{q:04}alpha");
        let rare_b = format!("qsig{q:04}beta");
        query_rare_markers.push((topic, rare_a, rare_b));

        // Select 0.2%..0.8% of docs (at least 3, at most 32) as true relevant targets for query `q`
        let target_hits = ((n_docs as f64) * (0.002 + ((q % 6) as f64) * 0.001))
            .round()
            .clamp(3.0, 32.0) as usize;
        let mut assigned = Vec::with_capacity(target_hits);
        let mut seen = Vec::with_capacity(target_hits);
        for rank in 0..target_hits {
            let mut d = rng.bounded_usize(n_docs);
            while seen.contains(&d) {
                d = (d + 7) % n_docs;
            }
            seen.push(d);
            let rel_grade = if rank < (target_hits / 3).max(1) {
                2
            } else {
                1
            };
            assigned.push(((d as u64) + 1, rel_grade));
        }
        query_doc_assignments.insert(q, assigned);
    }

    // Invert assignment map: doc_idx -> list of (query_id, relevance)
    let mut doc_to_qrels: HashMap<usize, Vec<(usize, u8)>> = HashMap::new();
    for (&q, list) in &query_doc_assignments {
        for &(doc_id, rel) in list {
            doc_to_qrels
                .entry((doc_id - 1) as usize)
                .or_default()
                .push((q, rel));
        }
    }

    let mut documents = Vec::with_capacity(n_docs);
    let mut hasher = ManifestHasher::new();

    for d in 0..n_docs {
        let assigned = doc_to_qrels.get(&d);
        let topic_id = assigned
            .and_then(|v| v.first())
            .map(|&(q, _)| query_rare_markers[q].0)
            .unwrap_or_else(|| rng.bounded_usize(n_topics));

        let lang = match d % 4 {
            0 => "en",
            1 => "vi",
            2 => "cjk",
            _ => "mixed",
        };
        let emoji = EMOJI_MARKERS[d % EMOJI_MARKERS.len()];
        let (ref anchor_en, ref anchor_vi, ref anchor_cjk) = topic_anchors[topic_id];

        let mut tokens: Vec<String> = Vec::with_capacity(32);
        tokens.push(anchor_en.clone());
        match lang {
            "vi" => tokens.push(anchor_vi.clone()),
            "cjk" => tokens.push(anchor_cjk.clone()),
            "mixed" => {
                tokens.push(anchor_vi.clone());
                tokens.push(anchor_cjk.clone());
            }
            _ => {}
        }

        // Inject exact selective query markers into relevant documents so BM25 & lexical engines
        // have an unambiguous 0.1%-1% selectivity oracle!
        if let Some(qlist) = assigned {
            for &(q, grade) in qlist {
                let (_, ref ra, ref rb) = query_rare_markers[q];
                tokens.push(ra.clone());
                if grade >= 2 {
                    tokens.push(rb.clone());
                    tokens.push(ra.clone()); // higher TF for grade-2 highly relevant docs
                }
            }
        }

        let body_len = 14 + rng.bounded_usize(18);
        for _ in 0..body_len {
            let idx = zipf.sample(&mut rng);
            tokens.push(vocab[idx].clone());
        }

        let title = format!("{emoji} doc_{d:06} {anchor_en} {anchor_vi}");
        let body = tokens.join(" ");

        // Build topic-aligned dense embedding with controlled Gaussian noise (higher SNR for grade-2)
        let noise_scale = if assigned.is_some_and(|v| v.iter().any(|&(_, g)| g >= 2)) {
            0.12f32
        } else {
            0.35f32
        };
        let (embedding_f32, embedding_i8) =
            sample_aligned_embedding(&topic_centroids[topic_id], noise_scale, &mut rng);

        hasher.update_u64((d as u64) + 1);
        hasher.update(body.as_bytes());

        documents.push(SearchDocument {
            doc_id: (d as u64) + 1,
            language: lang.to_string(),
            topic_id,
            title,
            body,
            embedding_i8,
            embedding_f32,
        });
    }

    let mut queries = Vec::with_capacity(n_queries);
    let mut qrels = Vec::new();

    for (q, (topic, ra, rb)) in query_rare_markers.iter().enumerate() {
        let (ref anchor_en, ref anchor_vi, _) = topic_anchors[*topic];
        let terms = vec![ra.clone(), rb.clone(), anchor_en.clone(), anchor_vi.clone()];
        let text = terms.join(" ");
        let (embedding_f32, embedding_i8) =
            sample_aligned_embedding(&topic_centroids[*topic], 0.05, &mut rng);
        let hits = query_doc_assignments.get(&q).map_or(0, Vec::len);
        let target_selectivity = (hits as f64) / (n_docs as f64);

        if let Some(list) = query_doc_assignments.get(&q) {
            for &(doc_id, rel) in list {
                qrels.push(QrelJudgement {
                    query_id: q,
                    doc_id,
                    relevance: rel,
                });
            }
        }

        hasher.update(text.as_bytes());
        queries.push(SearchQuery {
            query_id: q,
            text,
            terms,
            topic_id: *topic,
            target_selectivity,
            embedding_i8,
            embedding_f32,
        });
    }

    let manifest = hasher.finalize(
        format!("multilingual_zipf_a{zipf_alpha:.2}"),
        tier,
        seed,
        documents.len(),
        "en_vi_cjk_emoji_zipfian_selective_qrels",
    );

    MultilingualSearchCorpus {
        manifest,
        zipf_alpha,
        embedding_dim: dim,
        documents,
        queries,
        qrels,
    }
}

fn sample_aligned_embedding(
    centroid: &[f32],
    noise_scale: f32,
    rng: &mut SplitMix64,
) -> (Vec<f32>, Vec<i8>) {
    let mut f32_vec = Vec::with_capacity(centroid.len());
    let mut norm_sq = 0.0f32;
    for &c in centroid {
        let v = c + (rng.next_normal() as f32) * noise_scale;
        norm_sq += v * v;
        f32_vec.push(v);
    }
    let inv = 1.0 / norm_sq.sqrt().max(1e-6);
    let mut max_abs = 0.0f32;
    for v in &mut f32_vec {
        *v *= inv;
        max_abs = max_abs.max(v.abs());
    }
    let q_scale = if max_abs > 1e-6 { 127.0 / max_abs } else { 1.0 };
    let i8_vec: Vec<i8> = f32_vec
        .iter()
        .map(|&v| (v * q_scale).round().clamp(-127.0, 127.0) as i8)
        .collect();
    (f32_vec, i8_vec)
}

/// Evaluate ranked document ID lists (`query_id -> Vec<doc_id>`) against ground-truth `qrels`,
/// returning macro-averaged `NDCG@10`, `MRR`, and `Recall@10`.
pub fn evaluate_ranking(
    rankings: &BTreeMap<usize, Vec<u64>>,
    qrels: &[QrelJudgement],
) -> IrMetrics {
    let mut rel_by_query: BTreeMap<usize, HashMap<u64, u8>> = BTreeMap::new();
    for q in qrels {
        if q.relevance > 0 {
            rel_by_query
                .entry(q.query_id)
                .or_default()
                .insert(q.doc_id, q.relevance);
        }
    }
    if rel_by_query.is_empty() {
        return IrMetrics::default();
    }

    let mut ndcg_sum = 0.0f64;
    let mut mrr_sum = 0.0f64;
    let mut recall_sum = 0.0f64;
    let mut count = 0usize;

    for (qid, rel_map) in &rel_by_query {
        let ranked = rankings.get(qid).map(Vec::as_slice).unwrap_or(&[]);
        let k = 10usize;

        // DCG@10
        let mut dcg = 0.0f64;
        let mut first_rr = 0.0f64;
        let mut hits_at_10 = 0usize;
        for (rank_idx, &doc_id) in ranked.iter().take(k).enumerate() {
            if let Some(&grade) = rel_map.get(&doc_id) {
                let gain = ((1u32 << grade) - 1) as f64;
                dcg += gain / ((rank_idx + 2) as f64).log2();
                if first_rr == 0.0 {
                    first_rr = 1.0 / ((rank_idx + 1) as f64);
                }
                hits_at_10 += 1;
            }
        }

        // IDCG@10
        let mut ideal_grades: Vec<u8> = rel_map.values().copied().collect();
        ideal_grades.sort_unstable_by(|a, b| b.cmp(a));
        let mut idcg = 0.0f64;
        for (rank_idx, &grade) in ideal_grades.iter().take(k).enumerate() {
            let gain = ((1u32 << grade) - 1) as f64;
            idcg += gain / ((rank_idx + 2) as f64).log2();
        }
        let ndcg = if idcg > 0.0 { dcg / idcg } else { 0.0 };
        let denom_rel = rel_map.len().min(k).max(1) as f64;
        let recall = (hits_at_10 as f64) / denom_rel;

        ndcg_sum += ndcg;
        mrr_sum += first_rr;
        recall_sum += recall;
        count += 1;
    }

    let denom = count.max(1) as f64;
    IrMetrics {
        ndcg_at_10: ndcg_sum / denom,
        mrr: mrr_sum / denom,
        recall_at_10: recall_sum / denom,
        queries_evaluated: count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multilingual_corpus_has_valid_selectivity_and_ir_metrics() {
        let corpus = generate_multilingual_search_corpus(ScaleTier::S, 1.2, 64, 123, Some(500));
        assert_eq!(corpus.documents.len(), 500);
        assert!(!corpus.queries.is_empty());
        assert!(!corpus.qrels.is_empty());
        for q in &corpus.queries {
            assert!(q.target_selectivity >= 0.001 && q.target_selectivity <= 0.07);
        }
        // Perfect oracle ranking must yield NDCG@10 == 1.0, MRR == 1.0, Recall@10 == 1.0
        let mut oracle: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        for qrel in &corpus.qrels {
            oracle.entry(qrel.query_id).or_default().push(qrel.doc_id);
        }
        for (qid, docs) in &mut oracle {
            let grades: HashMap<u64, u8> = corpus
                .qrels
                .iter()
                .filter(|r| r.query_id == *qid)
                .map(|r| (r.doc_id, r.relevance))
                .collect();
            docs.sort_by(|a, b| grades[b].cmp(&grades[a]));
        }
        let m = evaluate_ranking(&oracle, &corpus.qrels);
        assert!((m.ndcg_at_10 - 1.0).abs() < 1e-9);
        assert!((m.mrr - 1.0).abs() < 1e-9);
        assert!((m.recall_at_10 - 1.0).abs() < 1e-9);
    }
}
