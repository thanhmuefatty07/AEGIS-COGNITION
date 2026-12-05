//! Pillar 3: Lexical, Dense Vector & Hybrid Search (`rusqlite` FTS5 ID-only & hydrated,
//! `tantivy` BM25, brute-force `f32`, `instant-distance` HNSW vs AEGIS `HotEvidenceIndex`,
//! `HotLexicalIndex`, `SessionSearchIndex`, and `aegis-accel-kernels` Int8 SIMD Scalar vs
//! NEON/AVX2/AVX-512 VNNI).
//!
//! Outputs latency (`p50/p95/p99`), QPS, build time, peak RSS, AND retrieval quality
//! (`NDCG@10`, `MRR`, `Recall@10`) across Zipfian (`α = 0.99`, `α = 1.2`) multilingual corpora!

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
};
use aegis_accel_kernels::{Int8EmbeddingSlab, Int8KernelBackend};
use aegis_bench_datasets::{ScaleTier, evaluate_ranking, generate_multilingual_search_corpus};
use aegis_nerve::evidence_index::{HotEvidenceIndex, HotLexicalIndex};
use aegis_nerve::learning::LearningLedger;
use aegis_nerve::memory::session_search::SessionSearchIndex;
use instant_distance::{Builder as HnswBuilder, HnswMap, Point as HnswPoint, Search as HnswSearch};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::time::Instant;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::{STORED, Schema as TantivySchema, TEXT, Value as TantivyValue};
use tantivy::{Index as TantivyIndex, TantivyDocument, doc};

#[derive(Clone, Debug)]
struct CosinePoint(Vec<f32>);

impl HnswPoint for CosinePoint {
    fn distance(&self, other: &Self) -> f32 {
        let mut dot = 0.0f32;
        for (&a, &b) in self.0.iter().zip(other.0.iter()) {
            dot += a * b;
        }
        (1.0 - dot).max(0.0)
    }
}

fn sanitize_fts5_query(terms: &[String]) -> String {
    terms
        .iter()
        .map(|t| format!("\"{}\"", t.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn brute_force_f32_top_k(docs: &[(u64, &[f32])], query: &[f32], k: usize) -> Vec<u64> {
    let mut scored: Vec<(u64, f32)> = docs
        .iter()
        .map(|&(id, v)| {
            let mut dot = 0.0f32;
            for (&a, &b) in v.iter().zip(query.iter()) {
                dot += a * b;
            }
            (id, dot)
        })
        .collect();
    let keep = k.min(scored.len());
    if keep < scored.len() {
        scored.select_nth_unstable_by(keep, |a, b| b.1.total_cmp(&a.1));
        scored.truncate(keep);
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    scored.into_iter().map(|(id, _)| id).collect()
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("search_hybrid", scale);
    let doc_count = match scale {
        ScaleTier::S => 1_000,
        ScaleTier::M => 10_000,
        ScaleTier::L => 50_000,
        ScaleTier::XL => 100_000,
    };
    let dim = 64usize;

    // Generate BOTH α=0.99 and α=1.2 multilingual Zipfian corpora; primary benchmark runs α=1.2,
    // secondary quality/latency check runs α=0.99!
    let corpus = generate_multilingual_search_corpus(scale, 1.2, dim, cfg.seed, Some(doc_count));
    let corpus_a99 = generate_multilingual_search_corpus(
        scale,
        0.99,
        dim,
        cfg.seed ^ 0x99,
        Some(doc_count.min(4_000)),
    );
    report.dataset_manifests.push(corpus.manifest.clone());
    report.dataset_manifests.push(corpus_a99.manifest.clone());

    let top_k = 10usize;
    let index_epoch = *blake3::hash(corpus.manifest.blake3_hex.as_bytes()).as_bytes();

    // -----------------------------------------------------------------------
    // 1. SQLite FTS5 (ID-only & Hydrated)
    // -----------------------------------------------------------------------
    let fts_build_t0 = Instant::now();
    let fts_conn = match Connection::open_in_memory() {
        Ok(c) => c,
        Err(e) => {
            report.passed = false;
            report.notes.push(format!("sqlite in-memory failed: {e}"));
            return report;
        }
    };
    if let Err(e) = fts_conn.execute_batch(
        "CREATE TABLE docs (doc_id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL);
         CREATE VIRTUAL TABLE docs_fts USING fts5(doc_id UNINDEXED, body);",
    ) {
        report.passed = false;
        report.notes.push(format!("sqlite fts5 schema failed: {e}"));
        return report;
    }
    if let Ok(tx) = fts_conn.unchecked_transaction() {
        for d in &corpus.documents {
            if tx
                .execute(
                    "INSERT INTO docs (doc_id, title, body) VALUES (?1, ?2, ?3)",
                    params![d.doc_id as i64, &d.title, &d.body],
                )
                .is_err()
                || tx
                    .execute(
                        "INSERT INTO docs_fts (doc_id, body) VALUES (?1, ?2)",
                        params![d.doc_id as i64, &d.body],
                    )
                    .is_err()
            {
                report.passed = false;
                break;
            }
        }
        if tx.commit().is_err() {
            report.passed = false;
        }
    }
    let fts_build_ms = fts_build_t0.elapsed().as_secs_f64() * 1000.0;

    // Evaluate FTS5 IR quality across ALL queries
    let mut fts_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let fts_q = sanitize_fts5_query(&q.terms);
        let mut ids = Vec::new();
        if let Ok(mut stmt) = fts_conn.prepare_cached(
            "SELECT doc_id FROM docs_fts WHERE docs_fts MATCH ?1 ORDER BY bm25(docs_fts) LIMIT ?2",
        ) && let Ok(rows) = stmt.query_map(params![&fts_q, top_k as i64], |r| r.get::<_, i64>(0))
        {
            for r in rows.flatten() {
                ids.push(r as u64);
            }
        }
        fts_rankings.insert(q.query_id, ids);
    }
    let fts_ir = evaluate_ranking(&fts_rankings, &corpus.qrels);

    let (mut arm_fts_id, s_fts_id, hdr_fts_id) = measure_single_arm(
        "search_hybrid",
        "lexical_top10",
        "sqlite_fts5_id_only",
        scale,
        false,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let fts_q = sanitize_fts5_query(&q.terms);
            let mut stmt = fts_conn
                .prepare_cached(
                    "SELECT doc_id FROM docs_fts WHERE docs_fts MATCH ?1 ORDER BY bm25(docs_fts) LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            let ids: Vec<u64> = stmt
                .query_map(params![&fts_q, top_k as i64], |r| r.get::<_, i64>(0))
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .map(|v| v as u64)
                .collect();
            let mut out = Vec::with_capacity(ids.len() * 8 + 1);
            out.push(ids.len() as u8);
            for id in ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_fts_id.build_time_ms = Some(fts_build_ms);
    arm_fts_id.quality_metrics = Some(fts_ir);

    let (mut arm_fts_hyd, _s_fts_hyd, hdr_fts_hyd) = measure_single_arm(
        "search_hybrid",
        "lexical_top10_hydrated",
        "sqlite_fts5_hydrated",
        scale,
        false,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let fts_q = sanitize_fts5_query(&q.terms);
            let mut stmt = fts_conn
                .prepare_cached(
                    "SELECT d.doc_id, d.body FROM docs_fts f JOIN docs d ON d.doc_id = f.doc_id WHERE docs_fts MATCH ?1 ORDER BY bm25(docs_fts) LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            let rows: Vec<(u64, usize)> = stmt
                .query_map(params![&fts_q, top_k as i64], |r| {
                    let id: i64 = r.get(0)?;
                    let body: String = r.get(1)?;
                    Ok((id as u64, body.len()))
                })
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .collect();
            let total_bytes: u64 = rows.iter().map(|(_, l)| *l as u64).sum();
            Ok(total_bytes.to_le_bytes().to_vec())
        },
    );
    arm_fts_hyd.build_time_ms = Some(fts_build_ms);
    arm_fts_hyd.quality_metrics = Some(fts_ir);

    // -----------------------------------------------------------------------
    // 2. Tantivy BM25
    // -----------------------------------------------------------------------
    let tantivy_dir = tempfile::tempdir().ok();
    let tantivy_build_t0 = Instant::now();
    let mut sb = TantivySchema::builder();
    let f_doc_id = sb.add_u64_field("doc_id", STORED);
    let f_body = sb.add_text_field("body", TEXT);
    let t_schema = sb.build();
    let t_index = match tantivy_dir
        .as_ref()
        .map(|d| TantivyIndex::create_in_dir(d.path(), t_schema.clone()))
        .unwrap_or_else(|| Ok(TantivyIndex::create_in_ram(t_schema.clone())))
    {
        Ok(idx) => idx,
        Err(e) => {
            report.passed = false;
            report.notes.push(format!("tantivy create failed: {e}"));
            return report;
        }
    };
    if let Ok(mut writer) = t_index.writer::<TantivyDocument>(32_000_000) {
        for d in &corpus.documents {
            if writer
                .add_document(doc!(f_doc_id => d.doc_id, f_body => d.body.as_str()))
                .is_err()
            {
                report.passed = false;
                break;
            }
        }
        if writer.commit().is_err() {
            report.passed = false;
        }
    }
    let tantivy_build_ms = tantivy_build_t0.elapsed().as_secs_f64() * 1000.0;
    let t_reader = t_index.reader().expect("tantivy reader");
    let t_searcher = t_reader.searcher();
    let t_parser = QueryParser::for_index(&t_index, vec![f_body]);

    let mut tantivy_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let mut ids = Vec::new();
        if let Ok(parsed) = t_parser.parse_query(&q.text)
            && let Ok(top) = t_searcher.search(&parsed, &TopDocs::with_limit(top_k))
        {
            for (_score, addr) in top {
                if let Ok(doc) = t_searcher.doc::<TantivyDocument>(addr)
                    && let Some(id) = doc.get_first(f_doc_id).and_then(|v| v.as_u64())
                {
                    ids.push(id);
                }
            }
        }
        tantivy_rankings.insert(q.query_id, ids);
    }
    let tantivy_ir = evaluate_ranking(&tantivy_rankings, &corpus.qrels);

    let (mut arm_tantivy, s_tantivy, hdr_tantivy) = measure_single_arm(
        "search_hybrid",
        "lexical_top10",
        "tantivy_bm25",
        scale,
        false,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let parsed = t_parser.parse_query(&q.text).map_err(|e| e.to_string())?;
            let top = t_searcher
                .search(&parsed, &TopDocs::with_limit(top_k))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(top.len() * 8 + 1);
            out.push(top.len() as u8);
            for (_score, addr) in top {
                let doc = t_searcher
                    .doc::<TantivyDocument>(addr)
                    .map_err(|e| e.to_string())?;
                let id = doc
                    .get_first(f_doc_id)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_tantivy.build_time_ms = Some(tantivy_build_ms);
    arm_tantivy.quality_metrics = Some(tantivy_ir);

    // -----------------------------------------------------------------------
    // 3. AEGIS `HotLexicalIndex`, `SessionSearchIndex`, and `HotEvidenceIndex`
    // -----------------------------------------------------------------------
    let lex_t0 = Instant::now();
    let mut hot_lex = HotLexicalIndex::new(index_epoch).expect("hot lexical");
    for d in &corpus.documents {
        let ref_hash = *blake3::hash(&d.doc_id.to_le_bytes()).as_bytes();
        let terms: Vec<&str> = d.body.split_whitespace().collect();
        if hot_lex.insert_document(ref_hash, d.doc_id, &terms).is_err() {
            report.passed = false;
        }
    }
    let hot_lex_build_ms = lex_t0.elapsed().as_secs_f64() * 1000.0;

    let mut hot_lex_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let term_refs: Vec<&str> = q.terms.iter().map(String::as_str).collect();
        let hits = hot_lex.query_bm25_top_k(&term_refs, top_k);
        hot_lex_rankings.insert(q.query_id, hits.into_iter().map(|c| c.segment_id).collect());
    }
    let hot_lex_ir = evaluate_ranking(&hot_lex_rankings, &corpus.qrels);

    let mut lex_scratch = hot_lex.query_scratch();
    let (mut arm_hot_lex, s_hot_lex, hdr_hot_lex) = measure_single_arm(
        "search_hybrid",
        "lexical_top10",
        "aegis_hot_lexical_index",
        scale,
        true,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let term_refs: Vec<&str> = q.terms.iter().map(String::as_str).collect();
            let hits = hot_lex.query_bm25_top_k_into_scratch(&term_refs, top_k, &mut lex_scratch);
            let mut out = Vec::with_capacity(hits.len() * 8 + 1);
            out.push(hits.len() as u8);
            for h in hits {
                out.extend_from_slice(&h.segment_id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_hot_lex.build_time_ms = Some(hot_lex_build_ms);
    arm_hot_lex.quality_metrics = Some(hot_lex_ir);

    // SessionSearchIndex (full-corpus in-memory BM25 projection; no artificial 10k cap now that O(N^2) hash is fixed)
    let sess_cap = corpus.documents.len();
    let sess_t0 = Instant::now();
    let mut sess_idx = SessionSearchIndex::new(index_epoch).expect("session search");
    let mut learn_ledger = LearningLedger::new();
    for d in &corpus.documents[..sess_cap] {
        if sess_idx
            .index_session(
                d.doc_id as u128,
                &d.body,
                1_733_400_000_000 + d.doc_id,
                &mut learn_ledger,
                None,
            )
            .is_err()
        {
            report.passed = false;
        }
    }
    let sess_build_ms = sess_t0.elapsed().as_secs_f64() * 1000.0;
    let mut sess_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let hits = sess_idx.search_sessions(&q.text, top_k);
        sess_rankings.insert(q.query_id, hits.into_iter().map(|c| c.segment_id).collect());
    }
    let sess_ir = evaluate_ranking(&sess_rankings, &corpus.qrels);

    let (mut arm_sess, s_sess, hdr_sess) = measure_single_arm(
        "search_hybrid",
        "lexical_top10",
        "aegis_session_search_index",
        scale,
        true,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let hits = sess_idx.search_sessions(&q.text, top_k);
            let mut out = Vec::with_capacity(hits.len() * 8 + 1);
            out.push(hits.len() as u8);
            for h in hits {
                out.extend_from_slice(&h.segment_id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_sess.build_time_ms = Some(sess_build_ms);
    arm_sess.quality_metrics = Some(sess_ir);

    // HotEvidenceIndex (exact Aho-Corasick literal rerank on α=0.99 corpus)
    let exact_cap = corpus_a99.documents.len().min(2_000);
    let exact_t0 = Instant::now();
    let mut hot_ev = HotEvidenceIndex::new(index_epoch).expect("hot evidence");
    for d in &corpus_a99.documents[..exact_cap] {
        let h1 = *blake3::hash(&d.doc_id.to_le_bytes()).as_bytes();
        let h2 = *blake3::hash(d.body.as_bytes()).as_bytes();
        if hot_ev
            .insert_artifact_document(h1, d.doc_id, h2, h1, &d.body)
            .is_err()
        {
            report.passed = false;
        }
    }
    let exact_build_ms = exact_t0.elapsed().as_secs_f64() * 1000.0;
    let mut ev_scratch = hot_ev.query_scratch();
    let (mut arm_hot_ev, _s_hot_ev, hdr_hot_ev) = measure_single_arm(
        "search_hybrid",
        "exact_literal_rerank_a0.99",
        "aegis_hot_evidence_index",
        scale,
        true,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus_a99.queries[iter % corpus_a99.queries.len()];
            let pats: Vec<&str> = q.terms.iter().take(2).map(String::as_str).collect();
            let hits =
                hot_ev.query_exact_literals_into_scratch(&pats, None, top_k, &mut ev_scratch);
            let mut out = Vec::with_capacity(hits.len() * 8 + 1);
            out.push(hits.len() as u8);
            for h in hits {
                out.extend_from_slice(&h.segment_id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_hot_ev.build_time_ms = Some(exact_build_ms);

    // -----------------------------------------------------------------------
    // 4. Dense Vector Search: Brute-force f32 vs HNSW (`instant-distance`) vs
    //    AEGIS `Int8EmbeddingSlab` (Scalar vs NEON/AVX2/AVX-512 SIMD)
    // -----------------------------------------------------------------------
    let vec_cap = corpus.documents.len().min(20_000);
    let f32_refs: Vec<(u64, &[f32])> = corpus.documents[..vec_cap]
        .iter()
        .map(|d| (d.doc_id, d.embedding_f32.as_slice()))
        .collect();

    let (arm_bf_f32, s_bf_f32, hdr_bf_f32) = measure_single_arm(
        "search_hybrid",
        "dense_vector_top10",
        "brute_force_f32",
        scale,
        false,
        Some((vec_cap * dim * 4) as u64),
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let ids = brute_force_f32_top_k(&f32_refs, &q.embedding_f32, top_k);
            let mut out = Vec::with_capacity(ids.len() * 8);
            for id in ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            Ok(out)
        },
    );

    // HNSW (`instant-distance`)
    let hnsw_t0 = Instant::now();
    let hnsw_points: Vec<CosinePoint> = corpus.documents[..vec_cap]
        .iter()
        .map(|d| CosinePoint(d.embedding_f32.clone()))
        .collect();
    let hnsw_vals: Vec<u64> = corpus.documents[..vec_cap]
        .iter()
        .map(|d| d.doc_id)
        .collect();
    let hnsw_map: HnswMap<CosinePoint, u64> = HnswBuilder::default().build(hnsw_points, hnsw_vals);
    let hnsw_build_ms = hnsw_t0.elapsed().as_secs_f64() * 1000.0;

    let mut hnsw_search_buf = HnswSearch::default();
    let mut hnsw_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let qp = CosinePoint(q.embedding_f32.clone());
        let ids: Vec<u64> = hnsw_map
            .search(&qp, &mut hnsw_search_buf)
            .take(top_k)
            .map(|item| *item.value)
            .collect();
        hnsw_rankings.insert(q.query_id, ids);
    }
    let hnsw_ir = evaluate_ranking(&hnsw_rankings, &corpus.qrels);

    let (mut arm_hnsw, s_hnsw, hdr_hnsw) = measure_single_arm(
        "search_hybrid",
        "dense_vector_top10",
        "instant_distance_hnsw",
        scale,
        false,
        None,
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let qp = CosinePoint(q.embedding_f32.clone());
            let ids: Vec<u64> = hnsw_map
                .search(&qp, &mut hnsw_search_buf)
                .take(top_k)
                .map(|item| *item.value)
                .collect();
            let mut out = Vec::with_capacity(ids.len() * 8 + 1);
            out.push(ids.len() as u8);
            for id in ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_hnsw.build_time_ms = Some(hnsw_build_ms);
    arm_hnsw.quality_metrics = Some(hnsw_ir);

    // AEGIS `Int8EmbeddingSlab`: Scalar vs Detected SIMD (NEON dotprod / AVX2 / AVX-512 VNNI)
    let slab_t0 = Instant::now();
    let row_refs: Vec<&[i8]> = corpus.documents[..vec_cap]
        .iter()
        .map(|d| d.embedding_i8.as_slice())
        .collect();
    let row_ids: Vec<u64> = corpus.documents[..vec_cap]
        .iter()
        .map(|d| d.doc_id)
        .collect();
    let slab = Int8EmbeddingSlab::from_rows(&row_refs, &row_ids).expect("int8 slab");
    let slab_build_ms = slab_t0.elapsed().as_secs_f64() * 1000.0;
    let detected_backend = Int8KernelBackend::detect();

    let mut slab_rankings: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for q in &corpus.queries {
        let hits = slab
            .cosine_top_k_with_backend(&q.embedding_i8, top_k, detected_backend)
            .unwrap_or_default();
        slab_rankings.insert(q.query_id, hits.into_iter().map(|n| n.row_id).collect());
    }
    let slab_ir = evaluate_ranking(&slab_rankings, &corpus.qrels);

    let (mut arm_i8_scalar, s_i8_scalar, hdr_i8_scalar) = measure_single_arm(
        "search_hybrid",
        "dense_vector_top10",
        "aegis_int8_slab_scalar",
        scale,
        true,
        Some((vec_cap * dim) as u64),
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let hits = slab
                .cosine_top_k_with_backend(&q.embedding_i8, top_k, Int8KernelBackend::Scalar)
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(hits.len() * 8);
            for h in hits {
                out.extend_from_slice(&h.row_id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_i8_scalar.build_time_ms = Some(slab_build_ms);
    arm_i8_scalar.quality_metrics = Some(slab_ir);

    let simd_arm_id = format!(
        "aegis_int8_slab_{}",
        detected_backend.as_str().replace('-', "_")
    );
    let (mut arm_i8_simd, s_i8_simd, hdr_i8_simd) = measure_single_arm(
        "search_hybrid",
        "dense_vector_top10",
        &simd_arm_id,
        scale,
        true,
        Some((vec_cap * dim) as u64),
        None,
        cfg,
        |iter| {
            let q = &corpus.queries[iter % corpus.queries.len()];
            let hits = slab
                .cosine_top_k_with_backend(&q.embedding_i8, top_k, detected_backend)
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(hits.len() * 8);
            for h in hits {
                out.extend_from_slice(&h.row_id.to_le_bytes());
            }
            Ok(out)
        },
    );
    arm_i8_simd.build_time_ms = Some(slab_build_ms);
    arm_i8_simd.quality_metrics = Some(slab_ir);

    report.extra_metrics.insert(
        "int8_detected_backend".to_string(),
        serde_json::json!(detected_backend.as_str()),
    );
    report.extra_metrics.insert(
        "apple_metal_available".to_string(),
        serde_json::json!(aegis_accel_kernels::metal_backend::is_metal_available()),
    );
    report.extra_metrics.insert(
        "quality_summary".to_string(),
        serde_json::json!({
            "sqlite_fts5": fts_ir,
            "tantivy_bm25": tantivy_ir,
            "aegis_hot_lexical": hot_lex_ir,
            "aegis_session_search": sess_ir,
            "instant_distance_hnsw": hnsw_ir,
            "aegis_int8_slab": slab_ir,
        }),
    );

    let all_arms = [
        (arm_fts_id, hdr_fts_id),
        (arm_fts_hyd, hdr_fts_hyd),
        (arm_tantivy, hdr_tantivy),
        (arm_hot_lex, hdr_hot_lex),
        (arm_sess, hdr_sess),
        (arm_hot_ev, hdr_hot_ev),
        (arm_bf_f32, hdr_bf_f32),
        (arm_hnsw, hdr_hnsw),
        (arm_i8_scalar, hdr_i8_scalar),
        (arm_i8_simd, hdr_i8_simd),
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
    let pairs: Vec<(&str, &str, &str, &[f64], &[f64])> = vec![
        (
            "fts5_vs_aegis_hot_lexical",
            "sqlite_fts5_id_only",
            "aegis_hot_lexical_index",
            &s_fts_id,
            &s_hot_lex,
        ),
        (
            "tantivy_vs_aegis_hot_lexical",
            "tantivy_bm25",
            "aegis_hot_lexical_index",
            &s_tantivy,
            &s_hot_lex,
        ),
        (
            "fts5_vs_aegis_session_search",
            "sqlite_fts5_id_only",
            "aegis_session_search_index",
            &s_fts_id,
            &s_sess,
        ),
        (
            "brute_force_f32_vs_aegis_int8_simd",
            "brute_force_f32",
            simd_arm_id.as_str(),
            &s_bf_f32,
            &s_i8_simd,
        ),
        (
            "aegis_int8_scalar_vs_simd",
            "aegis_int8_slab_scalar",
            simd_arm_id.as_str(),
            &s_i8_scalar,
            &s_i8_simd,
        ),
        (
            "hnsw_vs_aegis_int8_simd",
            "instant_distance_hnsw",
            simd_arm_id.as_str(),
            &s_hnsw,
            &s_i8_simd,
        ),
    ];
    for (cid, a_name, b_name, sa, sb) in pairs {
        if let Ok(comp) = compare_collected_samples("search_hybrid", cid, scale, sa, sb, cfg) {
            report.paired_comparisons.push(comp);
            pair_labels.push((a_name.to_string(), b_name.to_string()));
        }
    }
    report.finalize_holm_and_winners(&pair_labels);
    report
}
