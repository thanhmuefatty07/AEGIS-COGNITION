//! C/Rust extern FFI and SQL DDL <-> ORM/query seam linker.

use crate::model::{ExtractedFile, RelKind, ResolvedEdge, SeamMarkerKind};
use crate::seams::{SeamLinker, link_markers_by_key};

pub struct FfiSqlSeamLinker;

impl SeamLinker for FfiSqlSeamLinker {
    fn name(&self) -> &'static str {
        "ffi_sql"
    }

    fn link(&self, files: &[ExtractedFile], file_sym_offsets: &[u32]) -> Vec<ResolvedEdge> {
        let mut edges = link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::ExternC,
            RelKind::FfiSeam,
            |k| k.trim().to_owned(),
        );
        edges.extend(link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::SqlTable,
            RelKind::SqlSeam,
            normalize_table,
        ));
        edges
    }
}

fn normalize_table(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == '[' || c == ']')
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}
