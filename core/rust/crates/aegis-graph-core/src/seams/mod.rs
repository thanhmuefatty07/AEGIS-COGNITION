//! Pluggable cross-language seam linkers (`pyo3`, `tauri_rpc`, `mcp_http`, `ffi_sql`).

pub mod ffi_sql;
pub mod mcp_http;
pub mod pyo3;
pub mod tauri_rpc;

use crate::model::{
    ExtractedFile, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SeamMarkerKind, SeamRole,
};
use std::collections::{BTreeMap, BTreeSet};

/// Trait implemented by every cross-language seam linker.
pub trait SeamLinker: Send + Sync {
    fn name(&self) -> &'static str;
    fn link(&self, files: &[ExtractedFile], file_sym_offsets: &[u32]) -> Vec<ResolvedEdge>;
}

/// Build the default registry of pluggable cross-language seam linkers.
pub fn default_seam_linkers() -> Vec<Box<dyn SeamLinker>> {
    vec![
        Box::new(pyo3::Pyo3SeamLinker),
        Box::new(tauri_rpc::TauriRpcSeamLinker),
        Box::new(mcp_http::McpHttpSeamLinker),
        Box::new(ffi_sql::FfiSqlSeamLinker),
    ]
}

/// Run all seam linkers (plus any custom linkers) and deduplicate resolved edges.
pub fn link_all_seams(
    linkers: &[Box<dyn SeamLinker>],
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
) -> Vec<ResolvedEdge> {
    let mut seen: BTreeSet<(u32, u32, u8)> = BTreeSet::new();
    let mut edges = Vec::new();
    for linker in linkers {
        for edge in linker.link(files, file_sym_offsets) {
            if edge.src_sym_id != edge.dst_sym_id
                && seen.insert((
                    edge.src_sym_id,
                    edge.dst_sym_id,
                    edge.meta.rel_kind().code(),
                ))
            {
                edges.push(edge);
            }
        }
    }
    edges
}

/// Shared key-based linker connecting `Consumer` markers to matching `Provider` markers.
pub(crate) fn link_markers_by_key(
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
    marker_kind: SeamMarkerKind,
    rel_kind: RelKind,
    normalize_key: fn(&str) -> String,
) -> Vec<ResolvedEdge> {
    let mut providers: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut consumers: Vec<(String, u32)> = Vec::new();

    for (file_idx, file) in files.iter().enumerate() {
        let base_gid = file_sym_offsets[file_idx];
        for marker in &file.seams {
            if marker.kind != marker_kind {
                continue;
            }
            let key = normalize_key(&marker.key);
            if key.is_empty() {
                continue;
            }
            let gid = base_gid + marker.owner_local_idx as u32;
            match marker.role {
                SeamRole::Provider => providers.entry(key).or_default().push(gid),
                SeamRole::Consumer => consumers.push((key, gid)),
            }
        }
    }

    let mut edges = Vec::new();
    for (key, consumer_gid) in consumers {
        if let Some(prov_gids) = providers.get(&key) {
            let conf = if prov_gids.len() == 1 { 0.96 } else { 0.85 };
            for &prov_gid in prov_gids {
                if consumer_gid != prov_gid {
                    edges.push(ResolvedEdge {
                        src_sym_id: consumer_gid,
                        dst_sym_id: prov_gid,
                        meta: PackedEdgeMeta::pack(rel_kind, Provenance::Extracted, conf, 0),
                    });
                }
            }
        }
    }
    edges
}
