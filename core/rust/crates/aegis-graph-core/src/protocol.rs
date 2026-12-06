//! Silent Agent-Only L0/L1/L2 Protocol: `@sym:` skeletons, `@sec:` section slices,
//! hash-verified span hydration, and `@surf:*` surface routing.

use crate::analytics::ppr::{BlastRadiusResult, compute_blast_radius};
use crate::analytics::retrieval::hybrid_retrieve;
use crate::model::{HydratedSpan, RelKind, SectionSlice, SymKind, surface_tags, sym_flags};
use crate::security::{ContainmentError, read_contained_file};
use crate::store::bitemporal::BiTemporalReflectStore;
use crate::store::overlay::{GraphSnapshot, SymRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::NumBuffer;
use std::path::Path;

/// Maximum character count returned by [`query_section`].
pub const MAX_SECTION_CHARS: usize = 8_000;
/// Default calibrated token cap for [`render_l2_blast_radius`].
pub const DEFAULT_L2_BLAST_TOKEN_BUDGET: usize = 384;

#[inline]
pub const fn estimate_tokens_for_bytes(byte_len: usize) -> usize {
    // Calibrated ~1.2x BPE factor over naive `len/4` (`(len * 3).div_ceil(10)`).
    byte_len.saturating_mul(3).div_ceil(10)
}

/// BPE-calibrated provider-neutral token estimator (~1.2x factor over naive `bytes/4`).
pub fn estimate_tokens(text: &str) -> usize {
    estimate_tokens_for_bytes(text.len())
}

#[inline]
fn push_u32(out: &mut String, n: u32) {
    let mut buf = NumBuffer::new();
    out.push_str(n.format_into(&mut buf));
}

#[inline]
fn push_usize(out: &mut String, n: usize) {
    let mut buf = NumBuffer::new();
    out.push_str(n.format_into(&mut buf));
}

#[inline]
fn push_sym_handle(out: &mut String, sym_id: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("@sym:");
    if sym_id <= 0xFFFF {
        let b = [
            HEX[((sym_id >> 12) & 0xF) as usize],
            HEX[((sym_id >> 8) & 0xF) as usize],
            HEX[((sym_id >> 4) & 0xF) as usize],
            HEX[(sym_id & 0xF) as usize],
        ];
        // SAFETY: `HEX` contains strictly ASCII bytes.
        out.push_str(unsafe { std::str::from_utf8_unchecked(&b) });
    } else {
        let mut nibbles = [0u8; 8];
        let mut v = sym_id;
        let mut len = 0usize;
        while v > 0 {
            nibbles[7 - len] = HEX[(v & 0xF) as usize];
            v >>= 4;
            len += 1;
        }
        let start = (8 - len).min(4);
        for d in &mut nibbles[start..8 - len] {
            *d = b'0';
        }
        // SAFETY: `nibbles[start..]` contains strictly ASCII hex bytes.
        out.push_str(unsafe { std::str::from_utf8_unchecked(&nibbles[start..]) });
    }
}

#[inline]
fn push_blake3_hex(out: &mut String, hash: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in hash {
        let pair = [HEX[(byte >> 4) as usize], HEX[(byte & 0xF) as usize]];
        // SAFETY: `HEX` contains strictly ASCII bytes.
        out.push_str(unsafe { std::str::from_utf8_unchecked(&pair) });
    }
}

/// Format a canonical compact `@sym:` handle.
pub fn format_sym_handle(sym_id: u32) -> String {
    let mut out = String::with_capacity(13);
    push_sym_handle(&mut out, sym_id);
    out
}

/// Format a lowercase GitHub-style slug for a Markdown heading title.
pub fn format_section_slug(title: &str) -> String {
    let mut out = String::with_capacity(title.len());
    let mut last_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch.is_whitespace() || ch == '-' || ch == '_') && !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Format a canonical `@sec:<rel_path>#<slug>` handle.
pub fn format_sec_handle(rel_path: &str, title: &str) -> String {
    let slug = format_section_slug(title);
    let mut out = String::with_capacity(6 + rel_path.len() + slug.len());
    out.push_str("@sec:");
    out.push_str(rel_path);
    out.push('#');
    out.push_str(&slug);
    out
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
        let path = snapshot.file(fid).map(|f| f.rel_path).unwrap_or_else(|| {
            let mut s = String::with_capacity(16);
            s.push_str("file_");
            push_u32(&mut s, fid);
            s
        });
        file_aliases.insert(fid, idx);
        let mut entry = String::with_capacity(path.len() + 8);
        entry.push('f');
        push_usize(&mut entry, idx);
        entry.push('=');
        entry.push_str(&path);
        file_header_parts.push(entry);
        idx
    };

    let mut lines: Vec<String> = Vec::new();
    let mut line = String::with_capacity(160);
    for &sid in &ordered_sids {
        let Some(sym) = snapshot.sym(sid) else {
            continue;
        };
        let f_idx = register_file(sym.file_id);
        let seam_tags = collect_seam_badges(snapshot, &sym);

        line.clear();
        push_sym_handle(&mut line, sid);
        line.push(' ');
        line.push_str(sym.kind.label());
        if !seam_tags.is_empty() {
            line.push('[');
            for (i, tag) in seam_tags.iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                line.push_str(tag);
            }
            line.push(']');
        }
        line.push(' ');
        line.push_str(&sym.signature);
        line.push_str(" @f");
        push_usize(&mut line, f_idx);
        line.push_str(":L");
        push_u32(&mut line, sym.start_line);
        line.push('-');
        push_u32(&mut line, sym.end_line);

        let mut caller_count = 0usize;
        for (src, meta) in snapshot.rev_edges(sid) {
            let rel = meta.rel_kind();
            if rel == RelKind::Calls || rel.is_seam() {
                if caller_count == 0 {
                    line.push_str(" | <");
                } else {
                    line.push(',');
                }
                push_sym_handle(&mut line, src);
                line.push_str(rel.short_tag());
                caller_count += 1;
                if caller_count >= 5 {
                    break;
                }
            }
        }
        let mut callee_count = 0usize;
        for (dst, meta) in snapshot.fwd_edges(sid) {
            let rel = meta.rel_kind();
            if rel == RelKind::Calls || rel.is_seam() {
                if callee_count == 0 {
                    line.push_str(" | >");
                } else {
                    line.push(',');
                }
                push_sym_handle(&mut line, dst);
                line.push_str(rel.short_tag());
                callee_count += 1;
                if callee_count >= 5 {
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

        if !tests_by_file.is_empty() {
            line.push_str(" | T:");
            for (t_idx, (tf, mut lns)) in tests_by_file.into_iter().take(3).enumerate() {
                if t_idx > 0 {
                    line.push(',');
                }
                lns.sort_unstable();
                lns.dedup();
                line.push('f');
                push_usize(&mut line, tf);
                line.push_str(":L");
                for (li, &ln) in lns.iter().take(4).enumerate() {
                    if li > 0 {
                        line.push('/');
                    }
                    push_u32(&mut line, ln);
                }
            }
        }
        let surfs = surface_tags(sym.flags, &[]);
        if !surfs.is_empty() {
            line.push_str(" | ");
            for (i, s) in surfs.iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                line.push_str(s);
            }
        }
        lines.push(line.clone());
    }

    // Greedily pack file table + skeleton lines inside calibrated BPE `budget`
    let mut header = String::with_capacity(file_header_parts.len() * 24 + 4);
    header.push_str("F ");
    for (i, part) in file_header_parts.iter().enumerate() {
        if i > 0 {
            header.push(' ');
        }
        header.push_str(part);
    }

    let mut selected = Vec::new();
    let mut cur_bytes = header.len();
    for l in lines {
        let trial_bytes = cur_bytes + 1 + l.len();
        if estimate_tokens_for_bytes(trial_bytes) <= budget || selected.is_empty() {
            cur_bytes = trial_bytes;
            selected.push(l);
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
        push_blake3_hex(&mut hex_hash, hash);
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

/// L1b: Bounded (`<= 8000` chars), line-numbered, hash-verified Markdown section slice (`@sec:`).
pub fn query_section(
    workspace_root: &Path,
    snapshot: &GraphSnapshot,
    target: &str,
    max_chars: usize,
) -> Result<Option<SectionSlice>, ContainmentError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some(sym) = resolve_section_symbol(snapshot, trimmed) else {
        return Ok(None);
    };
    let Some(file_rec) = snapshot.file(sym.file_id) else {
        return Ok(None);
    };
    let contained = read_contained_file(workspace_root, &file_rec.rel_path, 4 * 1024 * 1024)?;
    if contained.blake3_hash != file_rec.blake3_hash {
        return Err(ContainmentError::UnsupportedContent);
    }
    let raw_text =
        String::from_utf8(contained.bytes).map_err(|_| ContainmentError::UnsupportedContent)?;
    let lines: Vec<&str> = raw_text.lines().collect();
    if lines.is_empty() {
        return Ok(None);
    }

    let max_lines = lines.len();
    let s_line = sym.start_line.max(1).min(max_lines as u32);
    let e_line = sym.end_line.max(s_line).min(max_lines as u32);
    let start_idx = (s_line as usize).saturating_sub(1);
    let end_idx = (e_line as usize).min(max_lines);

    let char_cap = max_chars.clamp(1, MAX_SECTION_CHARS);
    let mut rendered = String::with_capacity(char_cap.min(2048));
    let mut chars_used = 0usize;
    let mut truncated = false;

    for (offset, &raw_line) in lines[start_idx..end_idx].iter().enumerate() {
        let line_no = s_line + offset as u32;
        let mut prefix = String::with_capacity(12);
        prefix.push('L');
        push_u32(&mut prefix, line_no);
        prefix.push_str(": ");

        let prefix_chars = prefix.chars().count();
        let need_nl = usize::from(!rendered.is_empty());
        if chars_used + need_nl + prefix_chars >= char_cap {
            truncated = true;
            break;
        }
        if need_nl > 0 {
            rendered.push('\n');
            chars_used += 1;
        }
        rendered.push_str(&prefix);
        chars_used += prefix_chars;

        for ch in raw_line.chars() {
            // Strip terminal control escapes while keeping tab (`\t`).
            if ch.is_control() && ch != '\t' {
                continue;
            }
            if chars_used >= char_cap {
                truncated = true;
                break;
            }
            rendered.push(ch);
            chars_used += 1;
        }
        if truncated {
            break;
        }
    }

    let mut hex_hash = String::with_capacity(64);
    push_blake3_hex(&mut hex_hash, &file_rec.blake3_hash);
    Ok(Some(SectionSlice {
        section_handle: format_sec_handle(&file_rec.rel_path, &sym.short_name),
        sym_id: sym.sym_id,
        title: sym.short_name,
        relative_path: file_rec.rel_path,
        start_line: s_line,
        end_line: e_line,
        file_blake3: hex_hash,
        text: rendered,
        truncated,
    }))
}

fn resolve_section_symbol(snapshot: &GraphSnapshot, target: &str) -> Option<SymRecord> {
    if let Some(sid) = parse_sym_handle(target)
        && let Some(sv) = snapshot.sym(sid)
        && sv.kind == SymKind::Section
    {
        return Some(sv);
    }

    let clean = target.strip_prefix("@sec:").unwrap_or(target).trim();
    let mut sections: Vec<(SymRecord, String)> = Vec::new();
    snapshot.for_each_live_sym(|s| {
        if s.kind == SymKind::Section
            && let Some(sym) = snapshot.sym(s.sym_id)
        {
            let path = snapshot
                .file(sym.file_id)
                .map(|f| f.rel_path)
                .unwrap_or_default();
            sections.push((sym, path));
        }
    });
    if sections.is_empty() {
        return None;
    }

    let path_matches = |rel_path: &str, wanted: &str| -> bool {
        let w = wanted.trim().trim_start_matches("./").replace('\\', "/");
        rel_path == w || rel_path.ends_with(&format!("/{w}"))
    };

    if let Some((path_part, anchor)) = clean.split_once('#').or_else(|| clean.split_once("::")) {
        let anchor_slug = format_section_slug(anchor);
        if let Some((sym, _)) = sections.iter().find(|(s, p)| {
            path_matches(p, path_part)
                && (s.short_name.eq_ignore_ascii_case(anchor.trim())
                    || format_section_slug(&s.short_name) == anchor_slug)
        }) {
            return Some(sym.clone());
        }
    }

    let wanted_slug = format_section_slug(clean);
    if let Some((sym, _)) = sections.iter().find(|(s, _)| {
        s.short_name.eq_ignore_ascii_case(clean)
            || (!wanted_slug.is_empty() && format_section_slug(&s.short_name) == wanted_slug)
    }) {
        return Some(sym.clone());
    }

    // Fallback: hybrid_retrieve filtered to SymKind::Section
    for hit in hybrid_retrieve(snapshot, clean, 16, None, 0) {
        if let Some(sym) = snapshot.sym(hit.sym_id)
            && sym.kind == SymKind::Section
        {
            return Some(sym);
        }
    }

    let lower = clean.to_ascii_lowercase();
    sections
        .into_iter()
        .find(|(s, _)| s.short_name.to_ascii_lowercase().contains(&lower))
        .map(|(s, _)| s)
}

/// L2: Render silent compact blast-radius report within [`DEFAULT_L2_BLAST_TOKEN_BUDGET`].
pub fn render_l2_blast_radius(
    snapshot: &GraphSnapshot,
    changed_paths: &[String],
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
) -> (BlastRadiusResult, String) {
    render_l2_blast_radius_with_budget(
        snapshot,
        changed_paths,
        max_hops,
        include_seams,
        include_tests,
        DEFAULT_L2_BLAST_TOKEN_BUDGET,
    )
}

/// L2: Render silent compact blast-radius report strictly capped within `token_budget`
/// calibrated to BPE (~1.2x), eliminating multi-thousand-token blast dumps.
pub fn render_l2_blast_radius_with_budget(
    snapshot: &GraphSnapshot,
    changed_paths: &[String],
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
    token_budget: usize,
) -> (BlastRadiusResult, String) {
    let blast = compute_blast_radius(
        snapshot,
        changed_paths,
        max_hops,
        include_seams,
        include_tests,
    );
    let budget = token_budget.max(48);

    // Pre-build candidate lines per section so seams & test commands get guaranteed budget share.
    let mut changed_line = String::from("CHANGED ");
    for (i, p) in blast.changed_files.iter().take(6).enumerate() {
        if i > 0 {
            changed_line.push(',');
        }
        changed_line.push_str(p);
    }
    if blast.changed_files.len() > 6 {
        changed_line.push_str(" (+");
        push_usize(&mut changed_line, blast.changed_files.len() - 6);
        changed_line.push(')');
    }

    let mut impact_lines = Vec::new();
    let mut line = String::with_capacity(160);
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
            line.clear();
            line.push_str("IMPACT h");
            push_u32(&mut line, u32::from(imp.hop));
            line.push(' ');
            push_sym_handle(&mut line, imp.sym_id);
            line.push(' ');
            line.push_str(sv.kind.label());
            line.push(' ');
            line.push_str(&sv.qualname);
            line.push_str(" @ ");
            line.push_str(&path);
            line.push_str(":L");
            push_u32(&mut line, sv.start_line);
            line.push('-');
            push_u32(&mut line, sv.end_line);
            if !surfs.is_empty() {
                line.push(' ');
                for (i, s) in surfs.iter().enumerate() {
                    if i > 0 {
                        line.push(',');
                    }
                    line.push_str(s);
                }
            }
            impact_lines.push(line.clone());
        }
    }

    let mut seam_lines = Vec::with_capacity(blast.touched_seams.len().min(16));
    for seam in blast.touched_seams.iter().take(16) {
        let src_name = snapshot
            .sym(seam.src_sym_id)
            .map(|s| s.qualname)
            .unwrap_or_default();
        let dst_name = snapshot
            .sym(seam.dst_sym_id)
            .map(|s| s.qualname)
            .unwrap_or_default();
        line.clear();
        line.push_str("SEAM [");
        line.push_str(seam.rel_kind.seam_name().unwrap_or("seam"));
        line.push_str("] ");
        push_sym_handle(&mut line, seam.src_sym_id);
        line.push(' ');
        line.push_str(&src_name);
        line.push_str(" -> ");
        push_sym_handle(&mut line, seam.dst_sym_id);
        line.push(' ');
        line.push_str(&dst_name);
        seam_lines.push(line.clone());
    }

    let mut cmd_lines = Vec::with_capacity(blast.affected_test_commands.len().min(16));
    for cmd in blast.affected_test_commands.iter().take(16) {
        line.clear();
        line.push_str("RUN ");
        line.push_str(cmd);
        cmd_lines.push(line.clone());
    }

    let mut selected_lines = vec![changed_line];
    let mut cur_bytes = selected_lines[0].len();

    // Reserve token headroom for seams and test commands so high-impact symbols never starve them.
    let seam_reserve = if seam_lines.is_empty() {
        0
    } else {
        (budget / 5).max(32)
    };
    let cmd_reserve = if cmd_lines.is_empty() {
        0
    } else {
        (budget / 5).max(32)
    };
    let impact_cap = budget.saturating_sub(seam_reserve + cmd_reserve);

    let mut shown_impacts = 0usize;
    for l in &impact_lines {
        let trial = cur_bytes + 1 + l.len();
        if estimate_tokens_for_bytes(trial) <= impact_cap || shown_impacts == 0 {
            if estimate_tokens_for_bytes(trial) > budget && shown_impacts > 0 {
                break;
            }
            cur_bytes = trial;
            selected_lines.push(l.clone());
            shown_impacts += 1;
        } else {
            break;
        }
    }

    let mut shown_seams = 0usize;
    let seam_cap = budget.saturating_sub(cmd_reserve);
    for l in &seam_lines {
        let trial = cur_bytes + 1 + l.len();
        if estimate_tokens_for_bytes(trial) <= seam_cap
            || (shown_seams == 0 && estimate_tokens_for_bytes(trial) <= budget)
        {
            cur_bytes = trial;
            selected_lines.push(l.clone());
            shown_seams += 1;
        } else {
            break;
        }
    }

    let mut shown_cmds = 0usize;
    for l in &cmd_lines {
        let trial = cur_bytes + 1 + l.len();
        if estimate_tokens_for_bytes(trial) <= budget {
            cur_bytes = trial;
            selected_lines.push(l.clone());
            shown_cmds += 1;
        } else {
            break;
        }
    }

    let omitted_impacts = blast.impacted_syms.len().saturating_sub(shown_impacts);
    let omitted_seams = blast.touched_seams.len().saturating_sub(shown_seams);
    let omitted_cmds = blast
        .affected_test_commands
        .len()
        .saturating_sub(shown_cmds);
    if omitted_impacts > 0 || omitted_seams > 0 || omitted_cmds > 0 {
        line.clear();
        line.push_str("... (+");
        push_usize(&mut line, omitted_impacts);
        line.push_str(" impacts, +");
        push_usize(&mut line, omitted_seams);
        line.push_str(" seams, +");
        push_usize(&mut line, omitted_cmds);
        line.push_str(" tests)");
        if estimate_tokens_for_bytes(cur_bytes + 1 + line.len()) <= budget {
            selected_lines.push(line);
        }
    }

    let rendered = selected_lines.join("\n");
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
