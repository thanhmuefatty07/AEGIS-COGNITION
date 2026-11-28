//! MCP tool registration and HTTP/REST route seam linker.

use crate::model::{ExtractedFile, RelKind, ResolvedEdge, SeamMarkerKind};
use crate::seams::{SeamLinker, link_markers_by_key};

pub struct McpHttpSeamLinker;

impl SeamLinker for McpHttpSeamLinker {
    fn name(&self) -> &'static str {
        "mcp_http"
    }

    fn link(&self, files: &[ExtractedFile], file_sym_offsets: &[u32]) -> Vec<ResolvedEdge> {
        let mut edges = link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::McpTool,
            RelKind::McpSeam,
            normalize_tool,
        );
        edges.extend(link_markers_by_key(
            files,
            file_sym_offsets,
            SeamMarkerKind::HttpRoute,
            RelKind::HttpSeam,
            normalize_route,
        ));
        edges
    }
}

fn normalize_tool(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_ascii_lowercase()
}

fn normalize_route(raw: &str) -> String {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    let without_query = cleaned.split('?').next().unwrap_or(cleaned);
    let mut normalized = Vec::new();
    for seg in without_query.split('/').filter(|s| !s.is_empty()) {
        if (seg.starts_with('{') && seg.ends_with('}'))
            || (seg.starts_with("${") && seg.ends_with('}'))
            || seg.starts_with(':')
        {
            normalized.push(":param".to_owned());
        } else {
            normalized.push(seg.to_ascii_lowercase());
        }
    }
    if normalized.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", normalized.join("/"))
    }
}
