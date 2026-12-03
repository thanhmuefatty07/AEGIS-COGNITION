//! Unified zero-copy structural graph core (`GraphEngine`) for AEGIS-COGNITION.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod analytics;
pub mod coverage;
pub mod frontend;
pub mod model;
pub mod protocol;
pub mod seams;
pub mod security;
pub mod store;
pub mod watcher;

use crate::analytics::leiden::{CommunitySummary, detect_communities};
use crate::analytics::ppr::BlastRadiusResult;
use crate::analytics::retrieval::{RetrievalHit, hybrid_retrieve};
use crate::coverage::dynamic_ingest::{DynamicCoverageReport, ingest_coverage_artifact};
use crate::coverage::static_map::build_static_tested_by_edges;
use crate::frontend::extract_files_parallel;
use crate::frontend::resolver::resolve_intra_language;
use crate::frontend::scip::{ScipError, ScipIngestReport, decode_scip_index, resolve_scip_edges};
use crate::frontend::treesitter;
use crate::model::{
    ExtractedFile, GraphStatus, HydratedSpan, Lang, ResolvedEdge, SymKind, surface_tags,
};
use crate::protocol::{hydrate_handles, render_l0_skeleton, render_l2_blast_radius};
use crate::seams::{SeamLinker, default_seam_linkers, link_all_seams};
use crate::security::{
    ContainmentError, WalkLimits, compute_merkle_root, normalize_rel_path, read_contained_file,
    validate_root_dir, walk_workspace_files,
};
use crate::store::bitemporal::{BiTemporalReflectStore, ReflectVerdict};
use crate::store::format::{FileBuildRecord, SymBuildRecord, build_csr_bytes};
use crate::store::mmap_csr::{CsrError, MmapCsr};
use crate::store::overlay::{DeltaOverlay, GraphSnapshot, OverlayFile, OverlaySym};
use crate::watcher::GraphWatcher;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GraphEngineError {
    #[error("containment violation: {0}")]
    Containment(#[from] ContainmentError),
    #[error("CSR store error: {0}")]
    Csr(#[from] CsrError),
    #[error("SCIP decode error: {0}")]
    Scip(#[from] ScipError),
    #[error("watcher error: {0}")]
    Watcher(#[from] notify::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary of an incremental delta patch.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IncrementalUpdateStats {
    pub files_checked: usize,
    pub files_reparsed: usize,
    pub files_unchanged_short_circuit: usize,
    pub files_deleted: usize,
    pub reverse_importers_reresolved: usize,
    pub epoch: u64,
}

/// Thread-safe lock-free graph engine backed by `ArcSwap<GraphSnapshot>` and `.aegis/graph.csr`.
pub struct GraphEngine {
    workspace_root: PathBuf,
    snapshot: ArcSwap<GraphSnapshot>,
    write_lock: Mutex<()>,
    reflect: Mutex<BiTemporalReflectStore>,
    seam_linkers: Vec<Box<dyn SeamLinker>>,
    communities_cache: Mutex<Vec<CommunitySummary>>,
}

impl GraphEngine {
    /// Build a fresh in-memory + disk-persisted `.aegis/graph.csr` snapshot for any workspace root.
    pub fn build(workspace_root: &Path, persist_csr: bool) -> Result<Arc<Self>, GraphEngineError> {
        let canon_root = validate_root_dir(workspace_root)?;
        let walk = walk_workspace_files(&canon_root, WalkLimits::default())?;
        let extracted = extract_files_parallel(&walk.files);
        let seam_linkers = default_seam_linkers();

        let mut file_sym_offsets = Vec::with_capacity(extracted.len());
        let mut cursor = 0u32;
        for f in &extracted {
            file_sym_offsets.push(cursor);
            cursor += f.symbols.len() as u32;
        }

        let res_out = resolve_intra_language(&extracted, &file_sym_offsets);
        let seam_edges = link_all_seams(&seam_linkers, &extracted, &file_sym_offsets);

        let mut all_edges = res_out.edges;
        all_edges.extend(seam_edges);
        let tested_by = build_static_tested_by_edges(&extracted, &file_sym_offsets, &all_edges);
        all_edges.extend(tested_by);

        let mut files_build = Vec::with_capacity(extracted.len());
        let mut syms_build = Vec::with_capacity(cursor as usize);
        let mut extracted_cache = BTreeMap::new();
        let mut sym_to_fid: Vec<u32> = Vec::with_capacity(cursor as usize);
        let mut file_imports_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut rev_importers_map: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();

        for (fid, f) in extracted.into_iter().enumerate() {
            let base_gid = file_sym_offsets[fid];
            files_build.push(FileBuildRecord {
                rel_path: f.rel_path.clone(),
                lang: f.lang,
                flags: u8::from(f.is_test_file),
                blake3_hash: f.blake3_hash,
            });
            for sym in &f.symbols {
                let parent_sym_id = sym.parent_sym_id_with(base_gid).unwrap_or(u32::MAX);
                syms_build.push(SymBuildRecord {
                    file_id: fid as u32,
                    parent_sym_id,
                    short_name: sym.name.clone(),
                    qualname: sym.qualname.clone(),
                    signature: sym.signature.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    kind: sym.kind,
                    lang: sym.lang,
                    flags: sym.flags,
                    community_id: 0,
                    ast_hash: sym.ast_hash,
                });
                sym_to_fid.push(fid as u32);
            }
            file_imports_map.insert(
                fid as u32,
                res_out.file_imports[fid]
                    .iter()
                    .map(|&x| x as u32)
                    .collect(),
            );
            rev_importers_map.insert(
                fid as u32,
                res_out.reverse_importers[fid]
                    .iter()
                    .map(|&x| x as u32)
                    .collect(),
            );
            extracted_cache.insert(fid as u32, Arc::new(f));
        }
        // Index cross-file call / seam / test neighbors in file_imports & reverse_importers for fast <5ms dirty closure
        for edge in &all_edges {
            if let (Some(&sf), Some(&df)) = (
                sym_to_fid.get(edge.src_sym_id as usize),
                sym_to_fid.get(edge.dst_sym_id as usize),
            ) && sf != df
            {
                rev_importers_map.entry(df).or_default().insert(sf);
                let imps = file_imports_map.entry(sf).or_default();
                if !imps.contains(&df) {
                    imps.push(df);
                }
            }
        }

        let csr_bytes = build_csr_bytes(1, walk.merkle_root, &files_build, &syms_build, &all_edges);
        let base_csr = if persist_csr {
            let csr_path = persist_csr_generation(&canon_root, 1, &csr_bytes)?;
            Arc::new(MmapCsr::open_mmap(&csr_path)?)
        } else {
            Arc::new(MmapCsr::from_vec(csr_bytes)?)
        };

        let mut overlay = DeltaOverlay::for_base(Some(&base_csr));
        overlay.extracted_cache = extracted_cache;
        overlay.file_imports = file_imports_map;
        overlay.reverse_importers = rev_importers_map;

        let mut initial_snap = GraphSnapshot {
            epoch: 1,
            merkle_root: walk.merkle_root,
            base: Some(base_csr),
            overlay: Arc::new(overlay),
        };

        let (sym_to_comm, summaries) = detect_communities(&initial_snap, 64, None);
        let mut ov_with_comm = (*initial_snap.overlay).clone();
        ov_with_comm.communities = sym_to_comm;
        initial_snap.overlay = Arc::new(ov_with_comm);

        Ok(Arc::new(Self {
            workspace_root: canon_root,
            snapshot: ArcSwap::from_pointee(initial_snap),
            write_lock: Mutex::new(()),
            reflect: Mutex::new(BiTemporalReflectStore::new()),
            seam_linkers,
            communities_cache: Mutex::new(summaries),
        }))
    }

    /// Open an existing `.aegis/graph.csr` snapshot (verifying BLAKE3 integrity), or build fresh.
    pub fn open_or_build(workspace_root: &Path) -> Result<Arc<Self>, GraphEngineError> {
        let canon_root = validate_root_dir(workspace_root)?;
        if let Some(csr) = try_open_latest_csr(&canon_root)? {
            let epoch = csr.header().epoch;
            let merkle = csr.header().merkle_root;
            let overlay = DeltaOverlay::for_base(Some(&csr));
            let snap = GraphSnapshot {
                epoch,
                merkle_root: merkle,
                base: Some(csr),
                overlay: Arc::new(overlay),
            };
            let (sym_to_comm, summaries) = detect_communities(&snap, 64, None);
            let mut ov = (*snap.overlay).clone();
            ov.communities = sym_to_comm;
            let snap_final = GraphSnapshot {
                epoch,
                merkle_root: merkle,
                base: snap.base,
                overlay: Arc::new(ov),
            };
            return Ok(Arc::new(Self {
                workspace_root: canon_root,
                snapshot: ArcSwap::from_pointee(snap_final),
                write_lock: Mutex::new(()),
                reflect: Mutex::new(BiTemporalReflectStore::new()),
                seam_linkers: default_seam_linkers(),
                communities_cache: Mutex::new(summaries),
            }));
        }
        Self::build(&canon_root, true)
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn snapshot(&self) -> Arc<GraphSnapshot> {
        self.snapshot.load_full()
    }

    /// Apply `<5ms` incremental `DeltaOverlay` patch for changed/created/deleted relative paths.
    pub fn apply_dirty_paths(
        &self,
        dirty_rel_paths: &[&str],
    ) -> Result<IncrementalUpdateStats, GraphEngineError> {
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let mut next_overlay = (*cur.overlay).clone();
        let mut stats = IncrementalUpdateStats {
            epoch: cur.epoch + 1,
            ..IncrementalUpdateStats::default()
        };

        let mut reparsed_fids: Vec<u32> = Vec::new();
        let mut touched_fids: BTreeSet<u32> = BTreeSet::new();

        for &raw in dirty_rel_paths {
            stats.files_checked += 1;
            let Ok(rel) = normalize_rel_path(raw) else {
                continue;
            };
            let Some(lang) = Lang::from_path(&rel) else {
                continue;
            };
            let old_fid_opt = next_overlay.file_by_path.get(&rel).copied();
            match read_contained_file(&self.workspace_root, &rel, 2 * 1024 * 1024) {
                Ok(contained) => {
                    if let Some(old_fid) = old_fid_opt
                        && let Some(old_rec) = cur.file(old_fid)
                        && old_rec.blake3_hash == contained.blake3_hash
                    {
                        stats.files_unchanged_short_circuit += 1;
                        continue;
                    }
                    let Ok(text) = String::from_utf8(contained.bytes) else {
                        continue;
                    };
                    let extracted =
                        treesitter::extract_file(&rel, lang, contained.blake3_hash, &text);
                    let mut old_sym_refs: Vec<(u32, SymKind, String, String)> = Vec::new();
                    if let Some(old_fid) = old_fid_opt {
                        if let Some(old_sids) = next_overlay.syms_by_file.get(&old_fid) {
                            for &old_sid in old_sids {
                                if let Some(sym) = cur.sym(old_sid) {
                                    old_sym_refs.push((
                                        old_sid,
                                        sym.kind,
                                        sym.qualname.clone(),
                                        sym.short_name.clone(),
                                    ));
                                }
                            }
                        }
                        if let Some(rev) = next_overlay.reverse_importers.get(&old_fid).cloned() {
                            touched_fids.extend(rev);
                        }
                        next_overlay.tombstone_file(old_fid);
                        next_overlay.extracted_cache.remove(&old_fid);
                    }

                    let new_fid = next_overlay.next_file_id();
                    next_overlay.added_files.push(OverlayFile {
                        file_id: new_fid,
                        rel_path: rel.clone(),
                        lang,
                        flags: u8::from(extracted.is_test_file),
                        blake3_hash: contained.blake3_hash,
                    });
                    next_overlay.file_by_path.insert(rel.clone(), new_fid);

                    let base_gid = next_overlay.next_sym_id();
                    let mut new_sids = Vec::with_capacity(extracted.symbols.len());
                    for sym in &extracted.symbols {
                        let sid = base_gid + sym.local_idx as u32;
                        let parent_sym_id = sym.parent_sym_id_with(base_gid);
                        next_overlay.added_syms.push(OverlaySym {
                            sym_id: sid,
                            file_id: new_fid,
                            parent_sym_id,
                            short_name: sym.name.clone(),
                            qualname: sym.qualname.clone(),
                            signature: sym.signature.clone(),
                            start_line: sym.start_line,
                            end_line: sym.end_line,
                            kind: sym.kind,
                            lang: sym.lang,
                            flags: sym.flags,
                            community_id: 0,
                            ast_hash: sym.ast_hash,
                        });
                        if sym.kind != SymKind::File {
                            next_overlay
                                .added_ident
                                .entry(sym.name.to_ascii_lowercase())
                                .or_default()
                                .push(sid);
                        }
                        new_sids.push(sid);
                    }
                    if !old_sym_refs.is_empty() {
                        let mut ref_store = self.reflect.lock();
                        for (old_sid, old_kind, old_qual, old_short) in &old_sym_refs {
                            let matched = extracted
                                .symbols
                                .iter()
                                .find(|s| s.kind == *old_kind && s.qualname == *old_qual)
                                .or_else(|| {
                                    extracted
                                        .symbols
                                        .iter()
                                        .find(|s| s.kind == *old_kind && s.name == *old_short)
                                });
                            if let Some(new_sym) = matched {
                                let new_sid = base_gid + new_sym.local_idx as u32;
                                let _ = ref_store.transfer_with_ast_check(
                                    *old_sid,
                                    new_sid,
                                    new_sym.ast_hash,
                                );
                            } else {
                                let _ = ref_store.invalidate_if_ast_changed(*old_sid, 0);
                            }
                        }
                    }
                    next_overlay.syms_by_file.insert(new_fid, new_sids);
                    next_overlay
                        .extracted_cache
                        .insert(new_fid, Arc::new(extracted));
                    if let Some(old_fid) = old_fid_opt {
                        if let Some(old_imps) = next_overlay.file_imports.remove(&old_fid) {
                            for target_fid in &old_imps {
                                if let Some(rev) =
                                    next_overlay.reverse_importers.get_mut(target_fid)
                                {
                                    rev.remove(&old_fid);
                                    rev.insert(new_fid);
                                }
                            }
                            next_overlay.file_imports.insert(new_fid, old_imps);
                        }
                        if let Some(old_rev) = next_overlay.reverse_importers.remove(&old_fid) {
                            for src_fid in &old_rev {
                                if let Some(imps) = next_overlay.file_imports.get_mut(src_fid) {
                                    for slot in imps.iter_mut() {
                                        if *slot == old_fid {
                                            *slot = new_fid;
                                        }
                                    }
                                }
                            }
                            next_overlay.reverse_importers.insert(new_fid, old_rev);
                        }
                    }
                    reparsed_fids.push(new_fid);
                    touched_fids.insert(new_fid);
                    stats.files_reparsed += 1;
                }
                Err(_) => {
                    if let Some(old_fid) = old_fid_opt {
                        if let Some(rev) = next_overlay.reverse_importers.get(&old_fid).cloned() {
                            touched_fids.extend(rev);
                        }
                        next_overlay.tombstone_file(old_fid);
                        next_overlay.file_by_path.remove(&rel);
                        next_overlay.extracted_cache.remove(&old_fid);
                        next_overlay.file_imports.remove(&old_fid);
                        next_overlay.reverse_importers.remove(&old_fid);
                        stats.files_deleted += 1;
                    }
                }
            }
        }

        if stats.files_reparsed == 0 && stats.files_deleted == 0 {
            return Ok(stats);
        }

        // Re-resolve ONLY dirty files + cached reverse-importer / direct-import closure without touching clean repo files
        stats.reverse_importers_reresolved = touched_fids.len().saturating_sub(reparsed_fids.len());

        let mut scope_fids: Vec<u32> = Vec::new();
        let mut scope_files: Vec<ExtractedFile> = Vec::new();
        let mut scope_offsets: Vec<u32> = Vec::new();
        let mut seen_scope: BTreeSet<u32> = BTreeSet::new();

        let mut expanded_fids = touched_fids.clone();
        for &fid in &touched_fids {
            if let Some(imps) = next_overlay.file_imports.get(&fid) {
                expanded_fids.extend(imps.iter().copied());
            }
            if let Some(revs) = next_overlay.reverse_importers.get(&fid) {
                expanded_fids.extend(revs.iter().copied());
            }
        }
        // Only fall back to seam-provider scan when dirty files created brand-new unresolved files without edges yet
        if reparsed_fids.iter().any(|fid| {
            !next_overlay.file_imports.contains_key(fid)
                && next_overlay.extracted_cache.get(fid).is_some_and(|f| {
                    !f.seams.is_empty() || !f.calls.is_empty() || !f.imports.is_empty()
                })
        }) && next_overlay.extracted_cache.len() <= 256
        {
            expanded_fids.extend(next_overlay.extracted_cache.keys().copied());
        }

        for fid in expanded_fids {
            if !seen_scope.insert(fid) {
                continue;
            }
            if let Some(ext) = next_overlay.extracted_cache.get(&fid)
                && let Some(sids) = next_overlay.syms_by_file.get(&fid)
                && let Some(&first_sid) = sids.first()
            {
                scope_fids.push(fid);
                scope_offsets.push(first_sid);
                scope_files.push((**ext).clone());
            }
        }

        if !scope_files.is_empty() {
            let scoped_edges = resolve_scoped_overlay_subset(
                &scope_files,
                &scope_offsets,
                &self.seam_linkers,
                &touched_fids,
                &scope_fids,
            );
            for edge in scoped_edges {
                next_overlay.add_edge(edge);
            }
        }

        // Recompute Merkle root over live files
        let new_merkle = compute_merkle_root(
            next_overlay
                .extracted_cache
                .values()
                .map(|ext| (ext.rel_path.as_str(), &ext.blake3_hash)),
        );

        let next_snap = GraphSnapshot {
            epoch: stats.epoch,
            merkle_root: new_merkle,
            base: cur.base.clone(),
            overlay: Arc::new(next_overlay),
        };
        self.snapshot.store(Arc::new(next_snap));
        Ok(stats)
    }

    /// Compact base CSR + live `DeltaOverlay` into a fresh tombstone-free `.aegis/graph.csr` image.
    pub fn compact(&self, persist_csr: bool) -> Result<(), GraphEngineError> {
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let next_epoch = cur.epoch + 1;
        let bytes = cur.compact_to_bytes();
        let new_csr = if persist_csr {
            let path = persist_csr_generation(&self.workspace_root, next_epoch, &bytes)?;
            Arc::new(MmapCsr::open_mmap(&path)?)
        } else {
            Arc::new(MmapCsr::from_vec(bytes)?)
        };
        let mut next_overlay = DeltaOverlay::for_base(Some(&new_csr));
        let mut new_fid_by_path = BTreeMap::new();
        for fid in 0..new_csr.header().file_count {
            if let Some(fv) = new_csr.file(fid) {
                new_fid_by_path.insert(fv.rel_path.to_owned(), fid);
            }
        }
        let mut old_to_new_fid = BTreeMap::new();
        for (&old_fid, ext) in &cur.overlay.extracted_cache {
            if let Some(&nfid) = new_fid_by_path.get(&ext.rel_path) {
                old_to_new_fid.insert(old_fid, nfid);
                next_overlay.extracted_cache.insert(nfid, Arc::clone(ext));
            }
        }
        for (&old_fid, imps) in &cur.overlay.file_imports {
            if let Some(&nfid) = old_to_new_fid.get(&old_fid) {
                next_overlay.file_imports.insert(
                    nfid,
                    imps.iter()
                        .filter_map(|o| old_to_new_fid.get(o).copied())
                        .collect(),
                );
            }
        }
        for (&old_fid, revs) in &cur.overlay.reverse_importers {
            if let Some(&nfid) = old_to_new_fid.get(&old_fid) {
                next_overlay.reverse_importers.insert(
                    nfid,
                    revs.iter()
                        .filter_map(|o| old_to_new_fid.get(o).copied())
                        .collect(),
                );
            }
        }
        let temp_snap = GraphSnapshot {
            epoch: next_epoch,
            merkle_root: cur.merkle_root,
            base: Some(new_csr),
            overlay: Arc::new(next_overlay),
        };
        let (sym_to_comm, summaries) =
            detect_communities(&temp_snap, 64, Some(&cur.overlay.communities));
        let mut ov_final = (*temp_snap.overlay).clone();
        ov_final.communities = sym_to_comm;
        *self.communities_cache.lock() = summaries;

        self.snapshot.store(Arc::new(GraphSnapshot {
            epoch: next_epoch,
            merkle_root: cur.merkle_root,
            base: temp_snap.base,
            overlay: Arc::new(ov_final),
        }));
        Ok(())
    }

    /// Ingest a binary `.scip` protobuf payload and upgrade matching edges to `COMPILER_PROVEN`.
    pub fn ingest_scip_bytes(
        &self,
        scip_bytes: &[u8],
    ) -> Result<ScipIngestReport, GraphEngineError> {
        let index = decode_scip_index(scip_bytes)?;
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let (files, offsets) = collect_cached_files_and_offsets(&cur);
        let (edges, report) = resolve_scip_edges(&index, &files, &offsets);
        let mut next_ov = (*cur.overlay).clone();
        for edge in edges {
            next_ov.add_edge(edge);
        }
        self.snapshot.store(Arc::new(GraphSnapshot {
            epoch: cur.epoch + 1,
            merkle_root: cur.merkle_root,
            base: cur.base.clone(),
            overlay: Arc::new(next_ov),
        }));
        Ok(report)
    }

    /// Ingest dynamic runtime coverage (`llvm-cov`, `coverage.py`, V8/Istanbul, or LCOV).
    pub fn ingest_coverage_bytes(&self, cov_bytes: &[u8]) -> DynamicCoverageReport {
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let (files, offsets) = collect_cached_files_and_offsets(&cur);
        let (edges, report) = ingest_coverage_artifact(cov_bytes, &files, &offsets);
        let mut next_ov = (*cur.overlay).clone();
        for edge in edges {
            next_ov.add_edge(edge);
        }
        self.snapshot.store(Arc::new(GraphSnapshot {
            epoch: cur.epoch + 1,
            merkle_root: cur.merkle_root,
            base: cur.base.clone(),
            overlay: Arc::new(next_ov),
        }));
        report
    }

    /// Start background debounced `notify` watcher on this engine.
    pub fn start_watcher(self: &Arc<Self>) -> Result<GraphWatcher, GraphEngineError> {
        Ok(GraphWatcher::start(Arc::clone(self))?)
    }

    /// L0: Silent Agent-Only Compact Handle Skeleton (`@sym:...`).
    pub fn query_skeleton(
        &self,
        query: &str,
        token_budget: usize,
        hops: u8,
        include_tests: bool,
    ) -> String {
        let snap = self.snapshot.load_full();
        let ref_store = self.reflect.lock();
        render_l0_skeleton(
            &snap,
            query,
            token_budget,
            hops,
            include_tests,
            Some(&ref_store),
            1_700_000_000_000,
        )
    }

    /// Retrieve ranked symbol hits directly.
    pub fn retrieve(&self, query: &str, top_k: usize) -> Vec<RetrievalHit> {
        let snap = self.snapshot.load_full();
        let ref_store = self.reflect.lock();
        hybrid_retrieve(&snap, query, top_k, Some(&ref_store), 1_700_000_000_000)
    }

    /// L1: Hash-verified line-span hydration for chosen `@sym:` handles.
    pub fn hydrate_handles(
        &self,
        sym_ids: &[u32],
        context_lines: u32,
        max_bytes: usize,
    ) -> Result<Vec<HydratedSpan>, GraphEngineError> {
        let snap = self.snapshot.load_full();
        Ok(hydrate_handles(
            &self.workspace_root,
            &snap,
            sym_ids,
            context_lines,
            max_bytes,
        )?)
    }

    /// L2: Impact closure + touched cross-language seams + affected runnable test commands.
    pub fn blast_radius(
        &self,
        changed_paths: &[String],
        max_hops: u8,
        include_seams: bool,
        include_tests: bool,
    ) -> (BlastRadiusResult, String) {
        let snap = self.snapshot.load_full();
        render_l2_blast_radius(&snap, changed_paths, max_hops, include_seams, include_tests)
    }

    /// Query security-surface routing tags (`@surf:*`) for a symbol.
    pub fn surface_tags_for(&self, sym_id: u32) -> Vec<String> {
        let snap = self.snapshot.load_full();
        snap.sym(sym_id)
            .map(|s| surface_tags(s.flags, &[]))
            .unwrap_or_default()
    }

    /// Record experiential outcome on a symbol.
    pub fn record_reflect(
        &self,
        sym_id: u32,
        supporting: bool,
        observed_at_ms: u64,
    ) -> ReflectVerdict {
        let snap = self.snapshot.load_full();
        let ast_hash = snap.sym(sym_id).map(|s| s.ast_hash);
        self.reflect
            .lock()
            .record_outcome(sym_id, supporting, observed_at_ms, ast_hash)
    }

    /// Evaluate current experiential reflect verdict for a symbol.
    pub fn reflect_verdict(&self, sym_id: u32, now_ms: u64) -> ReflectVerdict {
        let snap = self.snapshot.load_full();
        let ast_hash = snap.sym(sym_id).map(|s| s.ast_hash);
        self.reflect.lock().evaluate(sym_id, now_ms, ast_hash)
    }

    pub fn communities(&self) -> Vec<CommunitySummary> {
        self.communities_cache.lock().clone()
    }

    pub fn status(&self) -> GraphStatus {
        let snap = self.snapshot.load_full();
        let mut merkle_hex = String::with_capacity(64);
        for b in snap.merkle_root {
            merkle_hex.push_str(&format!("{b:02x}"));
        }
        GraphStatus {
            epoch: snap.epoch,
            merkle_root: merkle_hex,
            file_count: snap.live_files().len(),
            symbol_count: snap.live_syms().len(),
            edge_count: snap.live_edge_count(),
            overlay_tombstoned_syms: snap.overlay.tombstoned_syms.count_ones(..)
                + snap.overlay.added_tombstones_overlay_syms.len(),
            overlay_added_syms: snap.overlay.added_syms.len(),
            scip_edges: snap.overlay.scip_edge_count,
            dynamic_coverage_edges: snap.overlay.dynamic_cov_edge_count,
            community_count: self.communities_cache.lock().len(),
        }
    }
}

trait ExtractedSymHelper {
    fn parent_sym_id_with(&self, base_gid: u32) -> Option<u32>;
}

impl ExtractedSymHelper for crate::model::ExtractedSymbol {
    fn parent_sym_id_with(&self, base_gid: u32) -> Option<u32> {
        self.parent_local_idx.map(|p| base_gid + p as u32)
    }
}

fn collect_cached_files_and_offsets(snap: &GraphSnapshot) -> (Vec<ExtractedFile>, Vec<u32>) {
    let mut files = Vec::new();
    let mut offsets = Vec::new();
    for (&fid, ext) in &snap.overlay.extracted_cache {
        if !snap.is_file_alive(fid) {
            continue;
        }
        if let Some(sids) = snap.overlay.syms_by_file.get(&fid)
            && let Some(&first_sid) = sids.first()
        {
            files.push((**ext).clone());
            offsets.push(first_sid);
        }
    }
    (files, offsets)
}

fn resolve_scoped_overlay_subset(
    scope_files: &[ExtractedFile],
    scope_offsets: &[u32],
    seam_linkers: &[Box<dyn SeamLinker>],
    touched_fids: &BTreeSet<u32>,
    scope_fids: &[u32],
) -> Vec<ResolvedEdge> {
    // Re-run resolver & seams over the touched closure, mapping local contiguous indices back to real sym_ids
    let mut flat_offsets = Vec::with_capacity(scope_files.len());
    let mut sid_map: Vec<u32> = Vec::new();
    for (idx, f) in scope_files.iter().enumerate() {
        flat_offsets.push(sid_map.len() as u32);
        let base = scope_offsets[idx];
        for sym in &f.symbols {
            sid_map.push(base + sym.local_idx as u32);
        }
    }
    let res = resolve_intra_language(scope_files, &flat_offsets);
    let seams = link_all_seams(seam_linkers, scope_files, &flat_offsets);
    let mut combined = res.edges;
    combined.extend(seams);
    let tested = build_static_tested_by_edges(scope_files, &flat_offsets, &combined);
    combined.extend(tested);

    // Filter edges touching at least one sym belonging to `touched_fids` (plus map flat IDs -> real sym_ids)
    let mut touched_sym_ids = BTreeSet::new();
    for (idx, &fid) in scope_fids.iter().enumerate() {
        if touched_fids.contains(&fid) {
            let base = scope_offsets[idx];
            for sym in &scope_files[idx].symbols {
                touched_sym_ids.insert(base + sym.local_idx as u32);
            }
        }
    }

    combined
        .into_iter()
        .filter_map(|e| {
            let real_src = *sid_map.get(e.src_sym_id as usize)?;
            let real_dst = *sid_map.get(e.dst_sym_id as usize)?;
            if touched_sym_ids.contains(&real_src) || touched_sym_ids.contains(&real_dst) {
                Some(ResolvedEdge {
                    src_sym_id: real_src,
                    dst_sym_id: real_dst,
                    meta: e.meta,
                })
            } else {
                None
            }
        })
        .collect()
}

const MAX_GRAPH_LATEST_BYTES: usize = 256;
static CSR_TMP_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(windows)]
fn is_reparse_or_symlink_meta(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn is_reparse_or_symlink_meta(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn is_single_normal_filename(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name == "."
        || name == ".."
    {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn is_safe_csr_filename(name: &str) -> bool {
    if !is_single_normal_filename(name) {
        return false;
    }
    if name == "graph.csr" {
        return true;
    }
    name.strip_prefix("graph.")
        .and_then(|rest| rest.strip_suffix(".csr"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn verify_dir_contained(canon_root: &Path, dir: &Path) -> Result<PathBuf, GraphEngineError> {
    let meta = std::fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink_meta(&meta) || !meta.is_dir() {
        return Err(GraphEngineError::Containment(
            ContainmentError::ReparseOrSymlink(dir.display().to_string()),
        ));
    }
    let canon_dir = std::fs::canonicalize(dir)?;
    if canon_dir != canon_root.join(".aegis") || !canon_dir.starts_with(canon_root) {
        return Err(GraphEngineError::Containment(
            ContainmentError::ReparseOrSymlink(dir.display().to_string()),
        ));
    }
    Ok(canon_dir)
}

fn validate_aegis_dir(root: &Path, create: bool) -> Result<Option<PathBuf>, GraphEngineError> {
    let canon_root = validate_root_dir(root)?;
    let dir = canon_root.join(".aegis");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if is_reparse_or_symlink_meta(&meta) || !meta.is_dir() {
                return Err(GraphEngineError::Containment(
                    ContainmentError::ReparseOrSymlink(dir.display().to_string()),
                ));
            }
            Ok(Some(verify_dir_contained(&canon_root, &dir)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            match std::fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(GraphEngineError::Io(e)),
            }
            Ok(Some(verify_dir_contained(&canon_root, &dir)?))
        }
        Err(err) => Err(GraphEngineError::Io(err)),
    }
}

fn reject_symlink_or_non_file_if_exists(path: &Path) -> Result<(), GraphEngineError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
                return Err(GraphEngineError::Containment(
                    ContainmentError::ReparseOrSymlink(path.display().to_string()),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(GraphEngineError::Io(err)),
    }
}

fn open_contained_aegis_file_read(
    canon_root: &Path,
    canon_dir: &Path,
    name: &str,
) -> Result<Option<std::fs::File>, GraphEngineError> {
    if !is_single_normal_filename(name) {
        return Err(GraphEngineError::Containment(ContainmentError::UnsafePath(
            name.to_owned(),
        )));
    }
    let _ = verify_dir_contained(canon_root, canon_dir)?;
    let path = canon_dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
                return Err(GraphEngineError::Containment(
                    ContainmentError::ReparseOrSymlink(path.display().to_string()),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GraphEngineError::Io(err)),
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(GraphEngineError::Containment(
                ContainmentError::ReparseOrSymlink(path.display().to_string()),
            ));
        }
        Err(err) => return Err(GraphEngineError::Io(err)),
    };
    let meta = file.metadata()?;
    if is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
        return Err(GraphEngineError::Containment(
            ContainmentError::ReparseOrSymlink(path.display().to_string()),
        ));
    }
    let canon_file = std::fs::canonicalize(&path)?;
    if !canon_file.starts_with(canon_dir) {
        return Err(GraphEngineError::Containment(
            ContainmentError::ReparseOrSymlink(path.display().to_string()),
        ));
    }
    Ok(Some(file))
}

fn atomic_write_contained_aegis_file(
    canon_root: &Path,
    canon_dir: &Path,
    final_name: &str,
    bytes: &[u8],
) -> Result<PathBuf, GraphEngineError> {
    use std::io::Write;

    if !is_single_normal_filename(final_name) {
        return Err(GraphEngineError::Containment(ContainmentError::UnsafePath(
            final_name.to_owned(),
        )));
    }
    let _ = verify_dir_contained(canon_root, canon_dir)?;
    let final_path = canon_dir.join(final_name);
    reject_symlink_or_non_file_if_exists(&final_path)?;

    let pid = std::process::id();
    let nonce = CSR_TMP_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(".{final_name}.{pid}.{nonce}.tmp");
    let tmp_path = canon_dir.join(&tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> Result<(), GraphEngineError> {
        let meta = file.metadata()?;
        if is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
            return Err(GraphEngineError::Containment(
                ContainmentError::ReparseOrSymlink(tmp_path.display().to_string()),
            ));
        }
        file.write_all(bytes)?;
        file.flush()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = verify_dir_contained(canon_root, canon_dir)
        .and_then(|_| reject_symlink_or_non_file_if_exists(&final_path))
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(GraphEngineError::Io(err));
    }
    Ok(final_path)
}

fn persist_csr_generation(
    root: &Path,
    epoch: u64,
    bytes: &[u8],
) -> Result<PathBuf, GraphEngineError> {
    let canon_root = validate_root_dir(root)?;
    let canon_dir = validate_aegis_dir(&canon_root, true)?.ok_or_else(|| {
        GraphEngineError::Containment(ContainmentError::UnsafePath(
            canon_root.join(".aegis").display().to_string(),
        ))
    })?;
    let gen_name = format!("graph.{epoch}.csr");
    let csr_path = atomic_write_contained_aegis_file(&canon_root, &canon_dir, &gen_name, bytes)?;

    // Best-effort canonical alias; reject symlinks/reparse points if pre-planted at `graph.csr`.
    reject_symlink_or_non_file_if_exists(&canon_dir.join("graph.csr"))?;
    let _ = atomic_write_contained_aegis_file(&canon_root, &canon_dir, "graph.csr", bytes);

    atomic_write_contained_aegis_file(
        &canon_root,
        &canon_dir,
        "graph.latest",
        gen_name.as_bytes(),
    )?;
    Ok(csr_path)
}

fn try_open_latest_csr(root: &Path) -> Result<Option<Arc<MmapCsr>>, GraphEngineError> {
    use std::io::Read;

    let canon_root = validate_root_dir(root)?;
    let Some(canon_dir) = validate_aegis_dir(&canon_root, false)? else {
        return Ok(None);
    };

    if let Some(head_file) =
        open_contained_aegis_file_read(&canon_root, &canon_dir, "graph.latest")?
    {
        let mut buf = Vec::with_capacity(64);
        head_file
            .take((MAX_GRAPH_LATEST_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_GRAPH_LATEST_BYTES {
            return Err(GraphEngineError::Containment(ContainmentError::UnsafePath(
                "graph.latest exceeds maximum pointer size".to_owned(),
            )));
        }
        let raw = std::str::from_utf8(&buf)
            .map_err(|_| GraphEngineError::Containment(ContainmentError::UnsupportedContent))?;
        let name = raw.trim();
        if !is_safe_csr_filename(name) {
            return Err(GraphEngineError::Containment(ContainmentError::UnsafePath(
                name.to_owned(),
            )));
        }
        if let Some(csr_file) = open_contained_aegis_file_read(&canon_root, &canon_dir, name)?
            && let Ok(csr) = MmapCsr::open_mmap_file(csr_file)
        {
            return Ok(Some(Arc::new(csr)));
        }
    }

    if let Some(canon_file) = open_contained_aegis_file_read(&canon_root, &canon_dir, "graph.csr")?
        && let Ok(csr) = MmapCsr::open_mmap_file(canon_file)
    {
        return Ok(Some(Arc::new(csr)));
    }
    Ok(None)
}

#[cfg(test)]
mod containment_tests {
    use super::*;

    #[test]
    fn try_open_latest_csr_rejects_path_traversal_and_absolute_pointers() {
        let outer = tempfile::tempdir().expect("tempdir");
        let ws = outer.path().join("ws");
        let aegis_dir = ws.join(".aegis");
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&aegis_dir).expect("mkdir .aegis");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let csr_bytes = build_csr_bytes(7, [3u8; 32], &[], &[], &[]);
        let outside_csr = outside_dir.join("crafted.csr");
        std::fs::write(&outside_csr, &csr_bytes).expect("write outside csr");

        for bad_pointer in [
            "../../outside/crafted.csr".to_owned(),
            "../outside/crafted.csr".to_owned(),
            outside_csr.display().to_string(),
            "sub/graph.1.csr".to_owned(),
            "graph..csr".to_owned(),
            "evil.csr".to_owned(),
        ] {
            std::fs::write(aegis_dir.join("graph.latest"), &bad_pointer)
                .expect("write poisoned graph.latest");
            let res = try_open_latest_csr(&ws);
            assert!(
                matches!(res, Err(GraphEngineError::Containment(_))),
                "expected containment error for `{bad_pointer}`, got err={:?}",
                res.err()
            );
        }
    }

    #[test]
    fn persist_and_open_reject_symlink_or_junction_aegis_dir() {
        let outer = tempfile::tempdir().expect("tempdir");
        let ws = outer.path().join("ws");
        let outside_target = outer.path().join("outside_write_target");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        std::fs::create_dir_all(&outside_target).expect("mkdir outside");
        let aegis_link = ws.join(".aegis");

        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &aegis_link.to_string_lossy(),
                    &outside_target.to_string_lossy(),
                ])
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_target, &aegis_link).expect("symlink");
        }

        let csr_bytes = build_csr_bytes(9, [9u8; 32], &[], &[], &[]);
        let persist_res = persist_csr_generation(&ws, 9, &csr_bytes);
        assert!(
            matches!(persist_res, Err(GraphEngineError::Containment(_))),
            "persist must reject junction/symlink .aegis, got {persist_res:?}"
        );
        assert!(
            !outside_target.join("graph.9.csr").exists(),
            "outside target must never receive persisted CSR"
        );
        assert!(
            !outside_target.join("graph.latest").exists(),
            "outside target must never receive graph.latest"
        );

        let open_res = try_open_latest_csr(&ws);
        assert!(
            matches!(open_res, Err(GraphEngineError::Containment(_))),
            "try_open_latest_csr must reject junction/symlink .aegis, got err={:?}",
            open_res.err()
        );
    }

    #[test]
    fn persist_and_open_succeed_for_contained_aegis_dir() {
        let outer = tempfile::tempdir().expect("tempdir");
        let ws = outer.path().join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let csr_bytes = build_csr_bytes(4, [4u8; 32], &[], &[], &[]);
        let written = persist_csr_generation(&ws, 4, &csr_bytes).expect("contained persist");
        assert!(written.is_file());
        let opened = try_open_latest_csr(&ws)
            .expect("contained open")
            .expect("some csr");
        assert_eq!(opened.header().epoch, 4);
    }
}
