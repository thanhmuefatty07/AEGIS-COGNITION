//! Tauri IPC command (`#[tauri::command]` <-> `invoke()`) and JSON-RPC seam linker.

use crate::model::{ExtractedFile, RelKind, ResolvedEdge, SeamMarkerKind};
use crate::seams::{SeamLinker, link_markers_by_key};

pub struct TauriRpcSeamLinker;

impl SeamLinker for TauriRpcSeamLinker {
    fn name(&self) -> &'static str {
        "tauri_rpc"
    }

    fn link(&self, files: &[ExtractedFile], file_sym_offsets: &[u32]) -> Vec<ResolvedEdge> {
        let mut edges = link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::TauriCmd,
            RelKind::TauriIpcSeam,
            normalize_cmd,
        );
        edges.extend(link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::RpcMethod,
            RelKind::RpcSeam,
            normalize_cmd,
        ));
        edges
    }
}

fn normalize_cmd(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_ascii_lowercase()
}
