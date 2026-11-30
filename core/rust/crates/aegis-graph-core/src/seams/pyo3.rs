//! PyO3 Rust <-> Python FFI seam linker.

use crate::model::{
    ExtractedFile, Lang, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SeamMarkerKind,
    SeamRole, sym_flags,
};
use crate::seams::{SeamLinker, link_markers_by_key};
use std::collections::BTreeMap;

pub struct Pyo3SeamLinker;

impl SeamLinker for Pyo3SeamLinker {
    fn name(&self) -> &'static str {
        "pyo3"
    }

    fn link(&self, files: &[ExtractedFile], file_sym_offsets: &[u32]) -> Vec<ResolvedEdge> {
        let mut edges = link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::Pyo3,
            RelKind::Pyo3Seam,
            |k| k.trim().to_owned(),
        );

        // Also match Python calls/imports referencing exported `#[pyfunction]` / `#[pymethods]` symbols.
        let mut pyo3_exports: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
        for (file_idx, file) in files.iter().enumerate() {
            if file.lang != Lang::Rust {
                continue;
            }
            let base = file_sym_offsets[file_idx];
            for marker in &file.seams {
                if marker.kind == SeamMarkerKind::Pyo3 && marker.role == SeamRole::Provider {
                    pyo3_exports
                        .entry(marker.key.as_str())
                        .or_default()
                        .push(base + marker.owner_local_idx as u32);
                }
            }
            for sym in &file.symbols {
                if sym.flags & sym_flags::PYO3_EXPORT != 0 {
                    pyo3_exports
                        .entry(sym.name.as_str())
                        .or_default()
                        .push(base + sym.local_idx as u32);
                }
            }
        }

        if pyo3_exports.is_empty() {
            return edges;
        }

        for (file_idx, file) in files.iter().enumerate() {
            if file.lang != Lang::Python {
                continue;
            }
            let base = file_sym_offsets[file_idx];
            for call in &file.calls {
                if let Some(targets) = pyo3_exports.get(call.callee_name.as_str()) {
                    let caller_gid = base + call.caller_local_idx as u32;
                    for &dst_gid in targets {
                        if caller_gid != dst_gid {
                            edges.push(ResolvedEdge {
                                src_sym_id: caller_gid,
                                dst_sym_id: dst_gid,
                                meta: PackedEdgeMeta::pack(
                                    RelKind::Pyo3Seam,
                                    Provenance::Extracted,
                                    0.94,
                                    0,
                                ),
                            });
                        }
                    }
                }
            }
            for imp in &file.imports {
                for name in &imp.imported_names {
                    if let Some(targets) = pyo3_exports.get(name.as_str()) {
                        for &dst_gid in targets {
                            if base != dst_gid {
                                edges.push(ResolvedEdge {
                                    src_sym_id: base,
                                    dst_sym_id: dst_gid,
                                    meta: PackedEdgeMeta::pack(
                                        RelKind::Pyo3Seam,
                                        Provenance::Extracted,
                                        0.92,
                                        0,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        edges
    }
}
