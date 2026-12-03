//! Silent Agent-Only L0/L1/L2 Protocol: `@sym:` skeletons, hash-verified span hydration, and `@surf:*` surface routing.

use crate::analytics::ppr::{BlastRadiusResult, compute_blast_radius};
use crate::analytics::retrieval::hybrid_retrieve;
use crate::model::{HydratedSpan, RelKind, SymKind, surface_tags, sym_flags};
use crate::security::{ContainmentError, read_contained_file};
use crate::store::bitemporal::BiTemporalReflectStore;
use crate::store::overlay::{GraphSnapshot, SymRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Conservative provider-neutral token estimator matching `ContextCompiler._estimate_tokens`.
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Format a canonical compact `@sym:` handle.
pub fn format_sym_handle(sym_id: u32) -> String {
    format!("@sym:{sym_id:04x}")
}

/// Parse `@sym:<hex>`, `@s<hex>`, or decimal `sym_id`.
pub fn parse_sym_handle(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("@sym:") {
        u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
    } else if let Some(hex) = trimmed.strip_prefix("@s") {
        u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
    } else if let Some(hex) = trimmed.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

/// Render L0 Silent Agent-Only Compact Handle Skeleton within `token_budget`.
pub fn render_l0_skeleton(
    snapshot: &GraphSnapshot,
    query: &str,
    token_budget: usize,
    hops: u8,
    include_tests: bool,
    reflect: Option<&BiTemporalReflectStore>,
    now_ms: u64,
) -> String {
    let budget = token_budget.max(32);
    let seed_cap = (budget / 28).clamp(4, 32);
    let hits = hybrid_retrieve(snapshot, query, seed_cap, reflect, now_ms);

    let mut ordered_sids: Vec<u32> = Vec::new();
    let mut seen_sids: BTreeSet<u32> = BTreeSet::new();
    for hit in &hits {
        if seen_sids.insert(hit.sym_id) {
            ordered_sids.push(hit.sym_id);
        }
        if hops > 0 {
            for (dst, meta) in snapshot.fwd_edges(hit.sym_id) {
                if ordered_sids.len() >= seed_cap * 2 {
                    break;
                }
                let rel = meta.rel_kind();
                if (rel == RelKind::Calls || rel.is_seam())
                    && seen_sids.insert(dst)
                    && snapshot.sym(dst).is_some_and(|s| s.kind != SymKind::File)
                {
                    ordered_sids.push(dst);
                }
            }
            for (src, meta) in snapshot.rev_edges(hit.sym_id) {
                if ordered_sids.len() >= seed_cap * 2 {
                    break;
                }
                let rel = meta.rel_kind();
                if (rel == RelKind::Calls || rel.is_seam())
                    && seen_sids.insert(src)
                    && snapshot.sym(src).is_some_and(|s| s.kind != SymKind::File)
                {
                    ordered_sids.push(src);
                }
            }
        }
    }

    if ordered_sids.is_empty() {
        return String::new();
    }

    let mut file_aliases: BTreeMap<u32, usize> = BTreeMap::new();
    let mut file_header_parts: Vec<String> = Vec::new();
    let mut register_file = |fid: u32| -> usize {
        if let Some(&idx) = file_aliases.get(&fid) {
            return idx;
        }
        let idx = file_header_parts.len();
        let path = snapshot
            .file(fid)
            .map(|f| f.rel_path)
            .unwrap_or_else(|| format!("file_{fid}"));
        file_aliases.insert(fid, idx);
        file_header_parts.push(format!("f{idx}={path}"));
        idx
    };

    let mut lines: Vec<String> = Vec::new();
    for &sid in &ordered_sids {
        let Some(sym) = snapshot.sym(sid) else {
            continue;
        };
        let f_idx = register_file(sym.file_id);
        let seam_tags = collect_seam_badges(snapshot, &sym);
        let kind_tag = if seam_tags.is_empty() {
            sym.kind.label().to_owned()
        } else {
            format!("{}[{}]", sym.kind.label(), seam_tags.join(","))
        };

        let mut callers = Vec::new();
        for (src, meta) in snapshot.rev_edges(sid) {
            let rel = meta.rel_kind();
            if rel == RelKind::Calls || rel.is_seam() {
                callers.push(format!("{}{}", format_sym_handle(src), rel.short_tag()));
                if callers.len() >= 5 {
                    break;
                }
            }
        }
        let mut callees = Vec::new();
        for (dst, meta) in snapshot.fwd_edges(sid) {
            let rel = meta.rel_kind();
            if rel == RelKind::Calls || rel.is_seam() {
                callees.push(format!("{}{}", format_sym_handle(dst), rel.short_tag()));
                if callees.len() >= 5 {
                    break;
                }
            }
        }

        let mut tests_by_file: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        if include_tests {
            for (dst, meta) in snapshot.fwd_edges(sid) {
                if matches!(meta.rel_kind(), RelKind::TestedBy | RelKind::DynamicCovered)
                    && let Some(tsv) = snapshot.sym(dst)
                    && (tsv.kind == SymKind::Test || (tsv.flags & sym_flags::IS_TEST) != 0)
                {
                    let tf_idx = register_file(tsv.file_id);
                    tests_by_file
                        .entry(tf_idx)
                        .or_default()
                        .push(tsv.start_line);
                }
            }
        }

        let mut line = format!(
            "{} {} {} @f{}:L{}-{}",
            format_sym_handle(sid),
            kind_tag,
            sym.signature,
            f_idx,
            sym.start_line,
            sym.end_line
        );
        if !callers.is_empty() {
            line.push_str(&format!(" | <{}", callers.join(",")));
        }
        if !callees.is_empty() {
            line.push_str(&format!(" | >{}", callees.join(",")));
        }
        if !tests_by_file.is_empty() {
            let tparts: Vec<String> = tests_by_file
                .into_iter()
                .take(3)
                .map(|(tf, mut lns)| {
                    lns.sort_unstable();
                    lns.dedup();
                    let lstr: Vec<String> =
                        lns.into_iter().take(4).map(|l| l.to_string()).collect();
                    format!("f{tf}:L{}", lstr.join("/"))
                })
                .collect();
            line.push_str(&format!(" | T:{}", tparts.join(",")));
        }
        let surfs = surface_tags(sym.flags, &[]);
        if !surfs.is_empty() {
            line.push_str(&format!(" | {}", surfs.join(",")));
        }
        lines.push(line);
    }

    // Greedily pack file table + skeleton lines inside `budget`
    let header = format!("F {}", file_header_parts.join(" "));
    let mut selected = Vec::new();
    let mut cur_bytes = header.len();
    for line in lines {
        let trial_bytes = cur_bytes + 1 + line.len();
        if trial_bytes.div_ceil(4) <= budget || selected.is_empty() {
            cur_bytes = trial_bytes;
            selected.push(line);
        } else {
            break;
        }
    }

    if selected.is_empty() {
        String::new()
    } else {
        let mut out = String::with_capacity(cur_bytes + 8);
        out.push_str(&header);
        for l in selected {
            out.push('\n');
            out.push_str(&l);
        }
        out
    }
}

fn collect_seam_badges(snapshot: &GraphSnapshot, sym: &SymRecord) -> Vec<&'static str> {
    let mut set = BTreeSet::new();
    if sym.flags & sym_flags::PYO3_EXPORT != 0 {
        set.insert("pyo3");
    }
    if sym.flags & sym_flags::TAURI_CMD != 0 {
        set.insert("tauri");
    }
    if sym.flags & sym_flags::MCP_TOOL != 0 {
        set.insert("mcp");
    }
    if sym.flags & sym_flags::HTTP_ROUTE != 0 {
        set.insert("http");
    }
    if sym.flags & sym_flags::RPC_HANDLER != 0 {
        set.insert("rpc");
    }
    if sym.flags & sym_flags::FFI_EXTERN != 0 {
        set.insert("ffi");
    }
    for (dst, meta) in snapshot.fwd_edges(sym.sym_id) {
        let _ = dst;
        if let Some(name) = meta.rel_kind().seam_name() {
            set.insert(name);
        }
    }
    for (src, meta) in snapshot.rev_edges(sym.sym_id) {
        let _ = src;
        if let Some(name) = meta.rel_kind().seam_name() {
            set.insert(name);
        }
    }
    set.into_iter().collect()
}

/// L1: Hash-verified exact line-span hydration for chosen `@sym:` handles.
pub fn hydrate_handles(
    workspace_root: &Path,
    snapshot: &GraphSnapshot,
    sym_ids: &[u32],
    context_lines: u32,
    max_bytes: usize,
) -> Result<Vec<HydratedSpan>, ContainmentError> {
    let mut out = Vec::new();
    let mut remaining = max_bytes;
    let mut cached_files: BTreeMap<u32, (String, [u8; 32], Vec<String>)> = BTreeMap::new();

    for &sid in sym_ids {
        let Some(sym) = snapshot.sym(sid) else {
            continue;
        };
        let Some(file_rec) = snapshot.file(sym.file_id) else {
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(e) = cached_files.entry(sym.file_id) {
            let contained =
                read_contained_file(workspace_root, &file_rec.rel_path, 4 * 1024 * 1024)?;
            // Verify disk bytes match snapshot BLAKE3 hash (fail-closed against stale reads)
            if contained.blake3_hash != file_rec.blake3_hash {
                return Err(ContainmentError::UnsupportedContent);
            }
            let text = String::from_utf8(contained.bytes)
                .map_err(|_| ContainmentError::UnsupportedContent)?;
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            e.insert((file_rec.rel_path, file_rec.blake3_hash, lines));
        }

        let (rel_path, hash, lines) = &cached_files[&sym.file_id];
        if lines.is_empty() {
            continue;
        }
        let max_lines = lines.len();
        let s_line = sym.start_line.saturating_sub(context_lines).max(1);
        let e_line = sym
            .end_line
            .saturating_add(context_lines)
            .min(max_lines as u32);
        let start_idx = (s_line as usize).saturating_sub(1).min(max_lines);
        let end_idx = (e_line as usize).min(max_lines).max(start_idx);
        let mut snippet = lines[start_idx..end_idx].join("\n");
        let mut truncated = false;
        if snippet.len() > remaining {
            let mut cut = remaining;
            while cut > 0 && !snippet.is_char_boundary(cut) {
                cut -= 1;
            }
            snippet.truncate(cut);
            truncated = true;
        }
        remaining = remaining.saturating_sub(snippet.len());
        let mut hex_hash = String::with_capacity(64);
        for b in hash {
            hex_hash.push_str(&format!("{b:02x}"));
        }
        out.push(HydratedSpan {
            sym_handle: format_sym_handle(sid),
            sym_id: sid,
            qualname: sym.qualname,
            relative_path: rel_path.clone(),
            start_line: s_line,
            end_line: e_line,
            file_blake3: hex_hash,
            text: snippet,
            truncated,
        });
        if remaining == 0 {
            break;
        }
    }
    Ok(out)
}

/// L2: Render silent compact blast-radius report with touched seams, `@surf:*` tags, and test commands.
pub fn render_l2_blast_radius(
    snapshot: &GraphSnapshot,
    changed_paths: &[String],
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
) -> (BlastRadiusResult, String) {
    let blast = compute_blast_radius(
        snapshot,
        changed_paths,
        max_hops,
        include_seams,
        include_tests,
    );
    let mut lines = Vec::new();
    lines.push(format!("CHANGED {}", blast.changed_files.join(",")));

    for imp in blast.impacted_syms.iter().take(48) {
        if let Some(sv) = snapshot.sym(imp.sym_id) {
            if sv.kind == SymKind::File && imp.hop > 0 {
                continue;
            }
            let path = snapshot
                .file(sv.file_id)
                .map(|f| f.rel_path)
                .unwrap_or_default();
            let surfs = surface_tags(sv.flags, &[]);
            let surf_part = if surfs.is_empty() {
                String::new()
            } else {
                format!(" {}", surfs.join(","))
            };
            lines.push(format!(
                "IMPACT h{} {} {} {} @ {}:L{}-{}{}",
                imp.hop,
                format_sym_handle(imp.sym_id),
                sv.kind.label(),
                sv.qualname,
                path,
                sv.start_line,
                sv.end_line,
                surf_part
            ));
        }
    }

    for seam in &blast.touched_seams {
        let src_name = snapshot
            .sym(seam.src_sym_id)
            .map(|s| s.qualname)
            .unwrap_or_default();
        let dst_name = snapshot
            .sym(seam.dst_sym_id)
            .map(|s| s.qualname)
            .unwrap_or_default();
        lines.push(format!(
            "SEAM [{}] {} {} -> {} {}",
            seam.rel_kind.seam_name().unwrap_or("seam"),
            format_sym_handle(seam.src_sym_id),
            src_name,
            format_sym_handle(seam.dst_sym_id),
            dst_name
        ));
    }

    for cmd in &blast.affected_test_commands {
        lines.push(format!("RUN {cmd}"));
    }

    let rendered = lines.join("\n");
    (blast, rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Lang, SymKind};
    use crate::store::format::{FileBuildRecord, SymBuildRecord, build_csr_bytes};
    use crate::store::mmap_csr::MmapCsr;
    use crate::store::overlay::DeltaOverlay;
    use std::sync::Arc;

    #[test]
    fn hydrate_handles_clamps_out_of_range_and_inverted_line_spans_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("short.rs");
        let body = b"line1\nline2\nline3\n";
        std::fs::write(&src_path, body).expect("write short.rs");
        let hash = *blake3::hash(body).as_bytes();

        let files = vec![FileBuildRecord {
            rel_path: "short.rs".to_owned(),
            lang: Lang::Rust,
            flags: 0,
            blake3_hash: hash,
        }];
        let syms = vec![SymBuildRecord {
            file_id: 0,
            parent_sym_id: u32::MAX,
            short_name: "oob_fn".to_owned(),
            qualname: "short::oob_fn".to_owned(),
            signature: "fn oob_fn()".to_owned(),
            start_line: 50,
            end_line: 55,
            kind: SymKind::Fn,
            lang: Lang::Rust,
            flags: 0,
            community_id: 0,
            ast_hash: 7,
        }];
        let csr_bytes = build_csr_bytes(1, [0u8; 32], &files, &syms, &[]);
        let csr = Arc::new(MmapCsr::from_vec(csr_bytes).expect("valid csr"));
        let overlay = DeltaOverlay::for_base(Some(&csr));
        let snap = GraphSnapshot {
            epoch: 1,
            merkle_root: [0u8; 32],
            base: Some(csr),
            overlay: Arc::new(overlay),
        };

        let spans = hydrate_handles(dir.path(), &snap, &[0], 1, 4096).expect("must not panic");
        assert_eq!(spans.len(), 1);
        assert!(spans[0].text.is_empty());
    }
}
