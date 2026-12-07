//! Live generational `DeltaOverlay` + `GraphSnapshot` uniting `MmapCsr` with `<5ms` incremental patches.

use crate::model::{
    ExtractedFile, Lang, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SymKind,
    derive_short_name,
};
use crate::store::format::{FileBuildRecord, SymBuildRecord, build_csr_bytes};
use crate::store::mmap_csr::MmapCsr;
use fixedbitset::FixedBitSet;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct OverlayFile {
    pub file_id: u32,
    pub rel_path: String,
    pub lang: Lang,
    pub flags: u8,
    pub blake3_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct OverlaySym {
    pub sym_id: u32,
    pub file_id: u32,
    pub parent_sym_id: Option<u32>,
    pub short_name: String,
    pub qualname: String,
    pub signature: String,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymKind,
    pub lang: Lang,
    pub flags: u16,
    pub community_id: u32,
    pub ast_hash: u64,
}

/// Owned snapshot view returned across base CSR and delta overlay.
#[derive(Clone, Debug)]
pub struct SymRecord {
    pub sym_id: u32,
    pub file_id: u32,
    pub parent_sym_id: Option<u32>,
    pub short_name: String,
    pub qualname: String,
    pub signature: String,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymKind,
    pub lang: Lang,
    pub flags: u16,
    pub community_id: u32,
    pub ast_hash: u64,
}

/// Owned file view across base CSR and delta overlay.
#[derive(Clone, Debug)]
pub struct FileRecord {
    pub file_id: u32,
    pub rel_path: String,
    pub lang: Lang,
    pub blake3_hash: [u8; 32],
}

/// Generational delta overlay with bitset tombstones for base CSR records.
#[derive(Clone, Debug)]
pub struct DeltaOverlay {
    pub base_file_count: u32,
    pub base_sym_count: u32,
    pub tombstoned_files: FixedBitSet,
    pub tombstoned_syms: FixedBitSet,
    pub added_files: Vec<OverlayFile>,
    pub added_syms: Vec<OverlaySym>,
    pub added_tombstones_overlay_files: BTreeSet<u32>,
    pub added_tombstones_overlay_syms: BTreeSet<u32>,
    pub added_fwd: BTreeMap<u32, Vec<(u32, PackedEdgeMeta)>>,
    pub added_rev: BTreeMap<u32, Vec<(u32, PackedEdgeMeta)>>,
    pub added_ident: BTreeMap<String, Vec<u32>>,
    pub file_by_path: BTreeMap<String, u32>,
    pub syms_by_file: BTreeMap<u32, Vec<u32>>,
    pub extracted_cache: BTreeMap<u32, Arc<ExtractedFile>>,
    pub file_imports: BTreeMap<u32, Vec<u32>>,
    pub reverse_importers: BTreeMap<u32, BTreeSet<u32>>,
    pub communities: BTreeMap<u32, u32>,
    pub scip_edge_count: usize,
    pub dynamic_cov_edge_count: usize,
}

impl DeltaOverlay {
    pub fn for_base(base: Option<&MmapCsr>) -> Self {
        let base_file_count = base.map_or(0, |b| b.header().file_count);
        let base_sym_count = base.map_or(0, |b| b.header().sym_count);
        let mut file_by_path = BTreeMap::new();
        let mut syms_by_file: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut communities = BTreeMap::new();
        let mut file_imports: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut reverse_importers: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();

        if let Some(csr) = base {
            for fid in 0..base_file_count {
                if let Some(fv) = csr.file(fid) {
                    file_by_path.insert(fv.rel_path.to_owned(), fid);
                }
            }
            let mut sym_to_fid = vec![u32::MAX; base_sym_count as usize];
            for sid in 0..base_sym_count {
                if let Some(sv) = csr.sym(sid) {
                    sym_to_fid[sid as usize] = sv.file_id;
                    syms_by_file.entry(sv.file_id).or_default().push(sid);
                    if sv.community_id != 0 {
                        communities.insert(sid, sv.community_id);
                    }
                }
            }
            // Restore cross-file import / caller dependencies directly from persisted CSR edges
            // so cold `open_or_build()` supports <5ms incremental reverse-importer closure.
            let mut file_imp_sets: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
            for sid in 0..base_sym_count {
                let sf = sym_to_fid[sid as usize];
                if sf == u32::MAX {
                    continue;
                }
                csr.for_each_fwd_edge(sid, |dst, _| {
                    if let Some(&df) = sym_to_fid.get(dst as usize)
                        && df != u32::MAX
                        && df != sf
                    {
                        file_imp_sets.entry(sf).or_default().insert(df);
                        reverse_importers.entry(df).or_default().insert(sf);
                    }
                });
            }
            for (sf, targets) in file_imp_sets {
                file_imports.insert(sf, targets.into_iter().collect());
            }
        }

        Self {
            base_file_count,
            base_sym_count,
            tombstoned_files: FixedBitSet::with_capacity(base_file_count as usize),
            tombstoned_syms: FixedBitSet::with_capacity(base_sym_count as usize),
            added_files: Vec::new(),
            added_syms: Vec::new(),
            added_tombstones_overlay_files: BTreeSet::new(),
            added_tombstones_overlay_syms: BTreeSet::new(),
            added_fwd: BTreeMap::new(),
            added_rev: BTreeMap::new(),
            added_ident: BTreeMap::new(),
            file_by_path,
            syms_by_file,
            extracted_cache: BTreeMap::new(),
            file_imports,
            reverse_importers,
            communities,
            scip_edge_count: 0,
            dynamic_cov_edge_count: 0,
        }
    }

    pub fn tombstone_ratio(&self) -> f64 {
        let total = self.base_sym_count as usize + self.added_syms.len();
        if total == 0 {
            return 0.0;
        }
        let dead = self.tombstoned_syms.count_ones(..) + self.added_tombstones_overlay_syms.len();
        dead as f64 / total as f64
    }

    pub fn next_file_id(&self) -> u32 {
        self.base_file_count + self.added_files.len() as u32
    }

    pub fn next_sym_id(&self) -> u32 {
        self.base_sym_count + self.added_syms.len() as u32
    }

    pub fn tombstone_file(&mut self, file_id: u32) {
        if file_id < self.base_file_count {
            self.tombstoned_files.insert(file_id as usize);
        } else {
            self.added_tombstones_overlay_files.insert(file_id);
        }
        if let Some(sids) = self.syms_by_file.remove(&file_id) {
            for sid in sids {
                self.tombstone_sym(sid);
            }
        }
    }

    pub fn tombstone_sym(&mut self, sym_id: u32) {
        if sym_id < self.base_sym_count {
            self.tombstoned_syms.insert(sym_id as usize);
        } else {
            self.added_tombstones_overlay_syms.insert(sym_id);
        }
        self.communities.remove(&sym_id);
    }

    pub fn add_edge(&mut self, edge: ResolvedEdge) {
        if edge.src_sym_id == edge.dst_sym_id {
            return;
        }
        let mut inserted_new = false;
        let mut upgraded_to_scip = false;
        let mut upgraded_to_dyn = false;

        let fwd_list = self.added_fwd.entry(edge.src_sym_id).or_default();
        if let Some((_, existing_meta)) = fwd_list
            .iter_mut()
            .find(|(t, m)| *t == edge.dst_sym_id && m.rel_kind() == edge.meta.rel_kind())
        {
            if is_stronger_edge_meta(edge.meta, *existing_meta) {
                if edge.meta.provenance() == Provenance::CompilerProven
                    && existing_meta.provenance() != Provenance::CompilerProven
                {
                    upgraded_to_scip = true;
                } else if edge.meta.rel_kind() == RelKind::DynamicCovered
                    && existing_meta.rel_kind() != RelKind::DynamicCovered
                {
                    upgraded_to_dyn = true;
                }
                *existing_meta = edge.meta;
            }
        } else {
            fwd_list.push((edge.dst_sym_id, edge.meta));
            inserted_new = true;
        }

        let rev_list = self.added_rev.entry(edge.dst_sym_id).or_default();
        if let Some((_, existing_meta)) = rev_list
            .iter_mut()
            .find(|(s, m)| *s == edge.src_sym_id && m.rel_kind() == edge.meta.rel_kind())
        {
            if is_stronger_edge_meta(edge.meta, *existing_meta) {
                *existing_meta = edge.meta;
            }
        } else {
            rev_list.push((edge.src_sym_id, edge.meta));
        }

        if (inserted_new && edge.meta.provenance() == Provenance::CompilerProven)
            || upgraded_to_scip
        {
            self.scip_edge_count += 1;
        } else if (inserted_new && edge.meta.rel_kind() == RelKind::DynamicCovered)
            || upgraded_to_dyn
        {
            self.dynamic_cov_edge_count += 1;
        }
    }
}

#[inline]
fn provenance_strength(prov: Provenance) -> u8 {
    match prov {
        Provenance::CompilerProven => 3,
        Provenance::DynamicCovered => 2,
        Provenance::Extracted => 1,
        Provenance::Inferred => 0,
    }
}

#[inline]
fn is_stronger_edge_meta(new_meta: PackedEdgeMeta, old_meta: PackedEdgeMeta) -> bool {
    let new_rank = provenance_strength(new_meta.provenance());
    let old_rank = provenance_strength(old_meta.provenance());
    new_rank > old_rank
        || (new_rank == old_rank && new_meta.effective_weight() > old_meta.effective_weight())
}

/// Borrowed zero-copy view of one live symbol across base CSR and delta overlay.
#[derive(Clone, Copy, Debug)]
pub struct LiveSymRef<'a> {
    pub sym_id: u32,
    pub file_id: u32,
    pub short_name: &'a str,
    pub qualname: &'a str,
    pub signature: &'a str,
    pub kind: SymKind,
    pub flags: u16,
    pub ast_hash: u64,
}

/// Immutable point-in-time graph snapshot published via `ArcSwap`.
#[derive(Clone)]
pub struct GraphSnapshot {
    pub epoch: u64,
    pub merkle_root: [u8; 32],
    pub base: Option<Arc<MmapCsr>>,
    pub overlay: Arc<DeltaOverlay>,
}

impl GraphSnapshot {
    pub fn total_sym_capacity(&self) -> u32 {
        self.overlay.next_sym_id()
    }

    pub fn total_file_capacity(&self) -> u32 {
        self.overlay.next_file_id()
    }

    pub fn is_file_alive(&self, file_id: u32) -> bool {
        if file_id < self.overlay.base_file_count {
            !self.overlay.tombstoned_files.contains(file_id as usize)
        } else {
            let idx = (file_id - self.overlay.base_file_count) as usize;
            idx < self.overlay.added_files.len()
                && !self
                    .overlay
                    .added_tombstones_overlay_files
                    .contains(&file_id)
        }
    }

    pub fn is_sym_alive(&self, sym_id: u32) -> bool {
        if sym_id < self.overlay.base_sym_count {
            !self.overlay.tombstoned_syms.contains(sym_id as usize)
        } else {
            let idx = (sym_id - self.overlay.base_sym_count) as usize;
            idx < self.overlay.added_syms.len()
                && !self.overlay.added_tombstones_overlay_syms.contains(&sym_id)
        }
    }

    pub fn file(&self, file_id: u32) -> Option<FileRecord> {
        if !self.is_file_alive(file_id) {
            return None;
        }
        if file_id < self.overlay.base_file_count {
            let fv = self.base.as_ref()?.file(file_id)?;
            Some(FileRecord {
                file_id,
                rel_path: fv.rel_path.to_owned(),
                lang: fv.lang,
                blake3_hash: *fv.blake3_hash,
            })
        } else {
            let idx = (file_id - self.overlay.base_file_count) as usize;
            let ov = self.overlay.added_files.get(idx)?;
            Some(FileRecord {
                file_id: ov.file_id,
                rel_path: ov.rel_path.clone(),
                lang: ov.lang,
                blake3_hash: ov.blake3_hash,
            })
        }
    }

    pub fn sym(&self, sym_id: u32) -> Option<SymRecord> {
        if !self.is_sym_alive(sym_id) {
            return None;
        }
        let comm = self.overlay.communities.get(&sym_id).copied();
        if sym_id < self.overlay.base_sym_count {
            let sv = self.base.as_ref()?.sym(sym_id)?;
            let short = derive_short_name(sv.kind, sv.qualname).to_owned();
            Some(SymRecord {
                sym_id,
                file_id: sv.file_id,
                parent_sym_id: sv.parent_sym_id,
                short_name: short,
                qualname: sv.qualname.to_owned(),
                signature: sv.signature.to_owned(),
                start_line: sv.start_line,
                end_line: sv.end_line,
                kind: sv.kind,
                lang: sv.lang,
                flags: sv.flags,
                community_id: comm.unwrap_or(sv.community_id),
                ast_hash: sv.ast_hash,
            })
        } else {
            let idx = (sym_id - self.overlay.base_sym_count) as usize;
            let ov = self.overlay.added_syms.get(idx)?;
            Some(SymRecord {
                sym_id: ov.sym_id,
                file_id: ov.file_id,
                parent_sym_id: ov.parent_sym_id,
                short_name: ov.short_name.clone(),
                qualname: ov.qualname.clone(),
                signature: ov.signature.clone(),
                start_line: ov.start_line,
                end_line: ov.end_line,
                kind: ov.kind,
                lang: ov.lang,
                flags: ov.flags,
                community_id: comm.unwrap_or(ov.community_id),
                ast_hash: ov.ast_hash,
            })
        }
    }

    /// Zero-allocation symbol kind lookup (avoids cloning `qualname`/`signature`).
    #[inline]
    pub fn sym_kind(&self, sym_id: u32) -> Option<SymKind> {
        if !self.is_sym_alive(sym_id) {
            return None;
        }
        if sym_id < self.overlay.base_sym_count {
            self.base.as_ref()?.sym_kind(sym_id)
        } else {
            let idx = (sym_id - self.overlay.base_sym_count) as usize;
            self.overlay.added_syms.get(idx).map(|ov| ov.kind)
        }
    }

    /// Zero-allocation visitor over live forward edges for `sym_id`.
    #[inline]
    pub fn for_each_fwd_edge<F: FnMut(u32, PackedEdgeMeta)>(&self, sym_id: u32, mut f: F) {
        if !self.is_sym_alive(sym_id) {
            return;
        }
        if sym_id < self.overlay.base_sym_count
            && let Some(ref base) = self.base
        {
            base.for_each_fwd_edge(sym_id, |dst, meta| {
                if self.is_sym_alive(dst) {
                    f(dst, meta);
                }
            });
        }
        if !self.overlay.added_fwd.is_empty()
            && let Some(extra) = self.overlay.added_fwd.get(&sym_id)
        {
            for &(dst, meta) in extra {
                if self.is_sym_alive(dst) {
                    f(dst, meta);
                }
            }
        }
    }

    /// Zero-allocation visitor over live reverse edges for `sym_id`.
    #[inline]
    pub fn for_each_rev_edge<F: FnMut(u32, PackedEdgeMeta)>(&self, sym_id: u32, mut f: F) {
        if !self.is_sym_alive(sym_id) {
            return;
        }
        if sym_id < self.overlay.base_sym_count
            && let Some(ref base) = self.base
        {
            base.for_each_rev_edge(sym_id, |src, meta| {
                if self.is_sym_alive(src) {
                    f(src, meta);
                }
            });
        }
        if !self.overlay.added_rev.is_empty()
            && let Some(extra) = self.overlay.added_rev.get(&sym_id)
        {
            for &(src, meta) in extra {
                if self.is_sym_alive(src) {
                    f(src, meta);
                }
            }
        }
    }

    /// Zero-copy visitor over all live symbols (avoids allocating `String`s per symbol).
    pub fn for_each_live_sym<'a, F: FnMut(LiveSymRef<'a>)>(&'a self, mut f: F) {
        if let Some(ref base) = self.base {
            for sid in 0..self.overlay.base_sym_count {
                if !self.overlay.tombstoned_syms.contains(sid as usize)
                    && let Some(sv) = base.sym(sid)
                {
                    let short = derive_short_name(sv.kind, sv.qualname);
                    f(LiveSymRef {
                        sym_id: sid,
                        file_id: sv.file_id,
                        short_name: short,
                        qualname: sv.qualname,
                        signature: sv.signature,
                        kind: sv.kind,
                        flags: sv.flags,
                        ast_hash: sv.ast_hash,
                    });
                }
            }
        }
        for ov in &self.overlay.added_syms {
            if !self
                .overlay
                .added_tombstones_overlay_syms
                .contains(&ov.sym_id)
            {
                f(LiveSymRef {
                    sym_id: ov.sym_id,
                    file_id: ov.file_id,
                    short_name: ov.short_name.as_str(),
                    qualname: ov.qualname.as_str(),
                    signature: ov.signature.as_str(),
                    kind: ov.kind,
                    flags: ov.flags,
                    ast_hash: ov.ast_hash,
                });
            }
        }
    }

    /// Zero-copy visitor over all live files `(file_id, rel_path)`.
    pub fn for_each_live_file<'a, F: FnMut(u32, &'a str)>(&'a self, mut f: F) {
        if let Some(ref base) = self.base {
            for fid in 0..self.overlay.base_file_count {
                if !self.overlay.tombstoned_files.contains(fid as usize)
                    && let Some(fv) = base.file(fid)
                {
                    f(fid, fv.rel_path);
                }
            }
        }
        for ov in &self.overlay.added_files {
            if !self
                .overlay
                .added_tombstones_overlay_files
                .contains(&ov.file_id)
            {
                f(ov.file_id, ov.rel_path.as_str());
            }
        }
    }

    pub fn fwd_edges(&self, sym_id: u32) -> Vec<(u32, PackedEdgeMeta)> {
        let mut out = Vec::new();
        self.for_each_fwd_edge(sym_id, |dst, meta| out.push((dst, meta)));
        out
    }

    pub fn rev_edges(&self, sym_id: u32) -> Vec<(u32, PackedEdgeMeta)> {
        let mut out = Vec::new();
        self.for_each_rev_edge(sym_id, |src, meta| out.push((src, meta)));
        out
    }

    pub fn lookup_ident(&self, short_name: &str) -> Vec<u32> {
        let mut out = Vec::new();
        if let Some(ref base) = self.base {
            for sid in base.lookup_ident(short_name) {
                if self.is_sym_alive(sid) {
                    out.push(sid);
                }
            }
        }
        let lower = short_name.to_ascii_lowercase();
        if let Some(extra) = self.overlay.added_ident.get(&lower) {
            for &sid in extra {
                if self.is_sym_alive(sid) {
                    out.push(sid);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn live_syms(&self) -> Vec<SymRecord> {
        let cap = self.total_sym_capacity();
        let mut out = Vec::new();
        for sid in 0..cap {
            if let Some(s) = self.sym(sid) {
                out.push(s);
            }
        }
        out
    }

    pub fn live_files(&self) -> Vec<FileRecord> {
        let cap = self.total_file_capacity();
        let mut out = Vec::new();
        for fid in 0..cap {
            if let Some(f) = self.file(fid) {
                out.push(f);
            }
        }
        out
    }

    pub fn live_edge_count(&self) -> usize {
        let cap = self.total_sym_capacity();
        let mut count = 0usize;
        for sid in 0..cap {
            self.for_each_fwd_edge(sid, |_, _| count += 1);
        }
        count
    }

    /// Compact base CSR + live overlay into a fresh tombstone-free binary CSR image.
    pub fn compact_to_bytes(&self) -> Vec<u8> {
        self.compact_to_bytes_with_remap(None).0
    }

    /// Compact base CSR + live overlay into a fresh tombstone-free binary CSR image,
    /// returning `(csr_bytes, old_to_new_sid)` and optionally overriding `community_id`s.
    pub fn compact_to_bytes_with_remap(
        &self,
        community_override: Option<&BTreeMap<u32, u32>>,
    ) -> (Vec<u8>, BTreeMap<u32, u32>) {
        let mut old_to_new_fid: BTreeMap<u32, u32> = BTreeMap::new();
        let mut files = Vec::new();
        for f in self.live_files() {
            let new_fid = files.len() as u32;
            old_to_new_fid.insert(f.file_id, new_fid);
            files.push(FileBuildRecord {
                rel_path: f.rel_path,
                lang: f.lang,
                flags: 0,
                blake3_hash: f.blake3_hash,
            });
        }

        let mut old_to_new_sid: BTreeMap<u32, u32> = BTreeMap::new();
        let live_s = self.live_syms();
        for (idx, s) in live_s.iter().enumerate() {
            old_to_new_sid.insert(s.sym_id, idx as u32);
        }

        let mut syms = Vec::with_capacity(live_s.len());
        for s in &live_s {
            let new_fid = old_to_new_fid.get(&s.file_id).copied().unwrap_or(0);
            let new_parent = s
                .parent_sym_id
                .and_then(|p| old_to_new_sid.get(&p).copied())
                .unwrap_or(u32::MAX);
            let comm_id = community_override
                .and_then(|m| m.get(&s.sym_id).copied())
                .unwrap_or(s.community_id);
            syms.push(SymBuildRecord {
                file_id: new_fid,
                parent_sym_id: new_parent,
                short_name: s.short_name.clone(),
                qualname: s.qualname.clone(),
                signature: s.signature.clone(),
                start_line: s.start_line,
                end_line: s.end_line,
                kind: s.kind,
                lang: s.lang,
                flags: s.flags,
                community_id: comm_id,
                ast_hash: s.ast_hash,
            });
        }

        let mut edges = Vec::new();
        for s in &live_s {
            let new_src = old_to_new_sid[&s.sym_id];
            self.for_each_fwd_edge(s.sym_id, |dst, meta| {
                if let Some(&new_dst) = old_to_new_sid.get(&dst) {
                    edges.push(ResolvedEdge {
                        src_sym_id: new_src,
                        dst_sym_id: new_dst,
                        meta,
                    });
                }
            });
        }

        let bytes = build_csr_bytes(self.epoch, self.merkle_root, &files, &syms, &edges);
        (bytes, old_to_new_sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_overlay_add_edge_upgrades_provenance_to_compiler_proven() {
        let mut ov = DeltaOverlay::for_base(None);
        ov.add_edge(ResolvedEdge {
            src_sym_id: 1,
            dst_sym_id: 2,
            meta: PackedEdgeMeta::pack(RelKind::Calls, Provenance::Extracted, 0.85, 0),
        });
        assert_eq!(ov.scip_edge_count, 0);
        assert_eq!(ov.added_fwd[&1][0].1.provenance(), Provenance::Extracted);

        // S3A-GC-05: stronger CompilerProven provenance must upgrade existing overlay edge
        ov.add_edge(ResolvedEdge {
            src_sym_id: 1,
            dst_sym_id: 2,
            meta: PackedEdgeMeta::pack(RelKind::Calls, Provenance::CompilerProven, 1.0, 0),
        });
        assert_eq!(ov.scip_edge_count, 1);
        assert_eq!(
            ov.added_fwd[&1][0].1.provenance(),
            Provenance::CompilerProven
        );
        assert_eq!(
            ov.added_rev[&2][0].1.provenance(),
            Provenance::CompilerProven
        );
    }
}
