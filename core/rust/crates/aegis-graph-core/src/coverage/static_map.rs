//! Static 1-2 hop test-to-production `TESTED_BY` mapper and command emitter.

use crate::model::{
    ExtractedFile, Lang, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SymKind, sym_flags,
};
use std::collections::{BTreeMap, BTreeSet};

/// Compute 1-2 hop `TESTED_BY` edges from test symbols to production symbols.
pub fn build_static_tested_by_edges(
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
    existing_edges: &[ResolvedEdge],
) -> Vec<ResolvedEdge> {
    let mut adj: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for edge in existing_edges {
        let rel = edge.meta.rel_kind();
        if rel == RelKind::Calls || rel.is_seam() || rel == RelKind::References {
            adj.entry(edge.src_sym_id)
                .or_default()
                .push(edge.dst_sym_id);
        }
    }

    let mut is_test_sym: BTreeSet<u32> = BTreeSet::new();
    let mut test_gids: Vec<u32> = Vec::new();
    for (file_idx, file) in files.iter().enumerate() {
        let base = file_sym_offsets[file_idx];
        for sym in &file.symbols {
            let gid = base + sym.local_idx as u32;
            if sym.kind == SymKind::Test || (sym.flags & sym_flags::IS_TEST) != 0 {
                if sym.kind != SymKind::File {
                    is_test_sym.insert(gid);
                    test_gids.push(gid);
                }
            } else if file.is_test_file && matches!(sym.kind, SymKind::Fn | SymKind::Method) {
                is_test_sym.insert(gid);
                test_gids.push(gid);
            }
        }
    }

    let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut out = Vec::new();

    for test_gid in test_gids {
        // Hop 1
        let mut hop1_targets = Vec::new();
        if let Some(nbrs) = adj.get(&test_gid) {
            for &prod_gid in nbrs {
                if !is_test_sym.contains(&prod_gid) && seen.insert((prod_gid, test_gid)) {
                    out.push(ResolvedEdge {
                        src_sym_id: prod_gid,
                        dst_sym_id: test_gid,
                        meta: PackedEdgeMeta::pack(
                            RelKind::TestedBy,
                            Provenance::Extracted,
                            0.95,
                            0,
                        ),
                    });
                    hop1_targets.push(prod_gid);
                }
            }
        }
        // Hop 2
        for mid_gid in hop1_targets {
            if let Some(nbrs2) = adj.get(&mid_gid) {
                for &prod2_gid in nbrs2 {
                    if !is_test_sym.contains(&prod2_gid) && seen.insert((prod2_gid, test_gid)) {
                        out.push(ResolvedEdge {
                            src_sym_id: prod2_gid,
                            dst_sym_id: test_gid,
                            meta: PackedEdgeMeta::pack(
                                RelKind::TestedBy,
                                Provenance::Inferred,
                                0.72,
                                0,
                            ),
                        });
                    }
                }
            }
        }
    }

    out
}

/// Format a deterministic runnable test command for a test file/symbol.
pub fn format_test_command(rel_path: &str, lang: Lang, sym_name: Option<&str>) -> String {
    match lang {
        Lang::Python => match sym_name {
            Some(name) if !name.is_empty() => format!("pytest {rel_path}::{name}"),
            _ => format!("pytest {rel_path}"),
        },
        Lang::Rust => match sym_name {
            Some(name) if !name.is_empty() => format!("cargo test {name}"),
            _ => "cargo test".to_owned(),
        },
        Lang::Go => match sym_name {
            Some(name) if !name.is_empty() => format!("go test ./... -run {name}"),
            _ => "go test ./...".to_owned(),
        },
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript => format!("npx vitest run {rel_path}"),
        _ => format!("test {rel_path}"),
    }
}
