//! Scoped intra-language symbol, import, inheritance, and call resolver.
//!
//! Never links calls blindly across languages (e.g. Python `list.append` -> Rust `append`)
//! and never drops common imported user functions at an arbitrary `len(targets) > 4` cliff.

use crate::model::{
    ExtractedFile, ExtractedSymbol, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SymKind,
};
use std::collections::{BTreeMap, BTreeSet};

const BUILTIN_NOISE_CALLS: &[&str] = &[
    "all",
    "any",
    "append",
    "assert",
    "clear",
    "clone",
    "close",
    "collect",
    "contains",
    "copy",
    "debug",
    "default",
    "ends_with",
    "err",
    "error",
    "expect",
    "extend",
    "filter",
    "find",
    "flush",
    "format",
    "from",
    "get",
    "info",
    "insert",
    "into",
    "into_iter",
    "is_empty",
    "items",
    "iter",
    "join",
    "keys",
    "len",
    "log",
    "map",
    "max",
    "min",
    "new",
    "none",
    "ok",
    "open",
    "pop",
    "print",
    "println",
    "push",
    "read",
    "remove",
    "replace",
    "reverse",
    "set",
    "some",
    "sort",
    "split",
    "starts_with",
    "strip",
    "sum",
    "to_owned",
    "to_string",
    "trim",
    "try_from",
    "try_into",
    "unwrap",
    "update",
    "values",
    "warn",
    "write",
];

fn is_builtin_noise(name: &str) -> bool {
    BUILTIN_NOISE_CALLS.binary_search(&name).is_ok()
}

/// Complete resolved intra-language edges plus reverse-importer index for incremental updates.
#[derive(Clone, Debug, Default)]
pub struct ResolutionOutput {
    pub edges: Vec<ResolvedEdge>,
    pub file_imports: Vec<Vec<usize>>,
    pub reverse_importers: Vec<Vec<usize>>,
}

struct SymbolRecord<'a> {
    gid: u32,
    file_idx: usize,
    family: u8,
    sym: &'a ExtractedSymbol,
    parent_gid: Option<u32>,
}

/// Resolve intra-language `defines`, `has_method`, `imports`, `inherits`, `implements`, and `calls`.
pub fn resolve_intra_language(
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
) -> ResolutionOutput {
    let total_syms: usize = files.iter().map(|f| f.symbols.len()).sum();
    let mut records: Vec<SymbolRecord<'_>> = Vec::with_capacity(total_syms);
    let mut by_family_name: BTreeMap<(u8, &str), Vec<u32>> = BTreeMap::new();
    let mut by_file_name: BTreeMap<(usize, &str), Vec<u32>> = BTreeMap::new();
    let mut by_parent_name: BTreeMap<(u32, &str), Vec<u32>> = BTreeMap::new();

    for (file_idx, file) in files.iter().enumerate() {
        let base_gid = file_sym_offsets[file_idx];
        let family = file.lang.family();
        for sym in &file.symbols {
            let gid = base_gid + sym.local_idx as u32;
            let parent_gid = sym.parent_local_idx.map(|p| base_gid + p as u32);
            records.push(SymbolRecord {
                gid,
                file_idx,
                family,
                sym,
                parent_gid,
            });
            if sym.kind != SymKind::File {
                by_family_name
                    .entry((family, sym.name.as_str()))
                    .or_default()
                    .push(gid);
                by_file_name
                    .entry((file_idx, sym.name.as_str()))
                    .or_default()
                    .push(gid);
                if let Some(pgid) = parent_gid {
                    by_parent_name
                        .entry((pgid, sym.name.as_str()))
                        .or_default()
                        .push(gid);
                }
            }
        }
    }

    let (file_imports, reverse_importers) = resolve_import_graph(files);
    let mut seen: BTreeSet<(u32, u32, u8)> = BTreeSet::new();
    let mut edges = Vec::with_capacity(total_syms * 2);

    let mut push_edge = |src: u32, dst: u32, rel: RelKind, prov: Provenance, conf: f32| {
        if src == dst {
            return;
        }
        if seen.insert((src, dst, rel.code())) {
            edges.push(ResolvedEdge {
                src_sym_id: src,
                dst_sym_id: dst,
                meta: PackedEdgeMeta::pack(rel, prov, conf, 0),
            });
        }
    };

    // 1. Defines, HasMethod, Imports
    for (file_idx, file) in files.iter().enumerate() {
        let file_gid = file_sym_offsets[file_idx];
        for sym in &file.symbols {
            if sym.kind == SymKind::File {
                continue;
            }
            let gid = file_sym_offsets[file_idx] + sym.local_idx as u32;
            push_edge(file_gid, gid, RelKind::Defines, Provenance::Extracted, 1.0);
            if let Some(p_local) = sym.parent_local_idx {
                let parent_gid = file_sym_offsets[file_idx] + p_local as u32;
                push_edge(
                    parent_gid,
                    gid,
                    RelKind::HasMethod,
                    Provenance::Extracted,
                    1.0,
                );
            }
        }
        for &imp_file_idx in &file_imports[file_idx] {
            let dst_file_gid = file_sym_offsets[imp_file_idx];
            push_edge(
                file_gid,
                dst_file_gid,
                RelKind::Imports,
                Provenance::Extracted,
                1.0,
            );
        }
    }

    // 2. Inherits & Implements (scoped to language family)
    let mut inherited_parents: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for rec in &records {
        for base in &rec.sym.base_names {
            let short = base.rsplit(['.', ':', '/']).next().unwrap_or(base);
            if let Some(target_gid) = resolve_scoped_symbol(
                rec.file_idx,
                rec.family,
                short,
                &file_imports[rec.file_idx],
                &by_file_name,
                &by_family_name,
                true,
            )
            .into_iter()
            .next()
            {
                let target_rec = &records[target_gid as usize];
                let rel = if target_rec.sym.kind == SymKind::Trait
                    || target_rec.sym.kind == SymKind::Interface
                {
                    RelKind::Implements
                } else {
                    RelKind::Inherits
                };
                push_edge(rec.gid, target_gid, rel, Provenance::Extracted, 0.95);
                inherited_parents
                    .entry(rec.gid)
                    .or_default()
                    .push(target_gid);
            }
        }
    }

    // 3. Scoped intra-language Call resolution
    for (file_idx, file) in files.iter().enumerate() {
        let base_gid = file_sym_offsets[file_idx];
        let family = file.lang.family();
        let imports = &file_imports[file_idx];

        for call in &file.calls {
            let caller_gid = base_gid + call.caller_local_idx as u32;
            let caller_parent_gid = records[caller_gid as usize].parent_gid;
            let callee = call.callee_name.as_str();

            // Tier A: `self.method()` / `this.method()` / `Self::method()`
            if call.is_self_or_this
                && let Some(pgid) = caller_parent_gid
            {
                if let Some(targets) = by_parent_name.get(&(pgid, callee)) {
                    for &dst in targets {
                        push_edge(caller_gid, dst, RelKind::Calls, Provenance::Extracted, 0.95);
                    }
                    continue;
                }
                if let Some(bases) = inherited_parents.get(&pgid) {
                    let mut hit = false;
                    for &base_gid_t in bases {
                        if let Some(targets) = by_parent_name.get(&(base_gid_t, callee)) {
                            for &dst in targets {
                                push_edge(
                                    caller_gid,
                                    dst,
                                    RelKind::Calls,
                                    Provenance::Inferred,
                                    0.85,
                                );
                                hit = true;
                            }
                        }
                    }
                    if hit {
                        continue;
                    }
                }
            }

            // Tier B: Explicit receiver hint (`obj.fn()` or `mod::fn()`)
            if let Some(ref recv) = call.receiver_hint {
                let recv_short = recv.rsplit(['.', ':']).next().unwrap_or(recv);
                let mut matched = false;
                if let Some(cands) = by_family_name.get(&(family, callee)) {
                    for &dst in cands {
                        let dst_rec = &records[dst as usize];
                        let in_scope =
                            dst_rec.file_idx == file_idx || imports.contains(&dst_rec.file_idx);
                        if !in_scope {
                            continue;
                        }
                        let parent_matches = dst_rec.parent_gid.is_some_and(|pg| {
                            records[pg as usize]
                                .sym
                                .name
                                .eq_ignore_ascii_case(recv_short)
                        });
                        let file_stem_matches = files[dst_rec.file_idx]
                            .rel_path
                            .rsplit('/')
                            .next()
                            .and_then(|f| f.split('.').next())
                            .is_some_and(|stem| stem.eq_ignore_ascii_case(recv_short));
                        if parent_matches || file_stem_matches {
                            push_edge(caller_gid, dst, RelKind::Calls, Provenance::Extracted, 0.92);
                            matched = true;
                        }
                    }
                }
                if matched {
                    continue;
                }
            }

            // Tier C: Same-file definition in same language
            if let Some(local_targets) = by_file_name.get(&(file_idx, callee)) {
                // Avoid wiring bare receiver calls like `x.get()` to a random local method unless no receiver
                let allow_local = call.receiver_hint.is_none() || !is_builtin_noise(callee);
                if allow_local {
                    for &dst in local_targets {
                        push_edge(caller_gid, dst, RelKind::Calls, Provenance::Extracted, 0.92);
                    }
                    continue;
                }
            }

            // Tier D: Imported files in same language (never gated by `len > 4`!)
            let mut imported_hits = Vec::new();
            for &imp_file in imports {
                if files[imp_file].lang.family() != family {
                    continue;
                }
                if let Some(cands) = by_file_name.get(&(imp_file, callee)) {
                    imported_hits.extend_from_slice(cands);
                }
            }
            if !imported_hits.is_empty() {
                // If an imported file explicitly defines `callee`, prefer top-level/free symbols or matching alias
                let conf = if imported_hits.len() == 1 { 0.90 } else { 0.78 };
                let prov = if imported_hits.len() == 1 {
                    Provenance::Extracted
                } else {
                    Provenance::Inferred
                };
                for dst in imported_hits.into_iter().take(4) {
                    push_edge(caller_gid, dst, RelKind::Calls, prov, conf);
                }
                continue;
            }

            // Tier E: Unimported global match within SAME language ONLY, strictly filtering stdlib noise!
            if is_builtin_noise(callee) {
                continue;
            }
            if let Some(cands) = by_family_name.get(&(family, callee)) {
                if cands.len() == 1 {
                    push_edge(
                        caller_gid,
                        cands[0],
                        RelKind::Calls,
                        Provenance::Inferred,
                        0.70,
                    );
                } else if cands.len() <= 3 && call.receiver_hint.is_none() {
                    let caller_dir = files[file_idx]
                        .rel_path
                        .rsplit_once('/')
                        .map(|(d, _)| d)
                        .unwrap_or("");
                    for &dst in cands {
                        let dst_dir = files[records[dst as usize].file_idx]
                            .rel_path
                            .rsplit_once('/')
                            .map(|(d, _)| d)
                            .unwrap_or("");
                        if dst_dir == caller_dir {
                            push_edge(caller_gid, dst, RelKind::Calls, Provenance::Inferred, 0.60);
                        }
                    }
                }
            }
        }
    }

    ResolutionOutput {
        edges,
        file_imports,
        reverse_importers,
    }
}

fn resolve_scoped_symbol(
    file_idx: usize,
    family: u8,
    name: &str,
    imports: &[usize],
    by_file_name: &BTreeMap<(usize, &str), Vec<u32>>,
    by_family_name: &BTreeMap<(u8, &str), Vec<u32>>,
    allow_global_unique: bool,
) -> Vec<u32> {
    if let Some(local) = by_file_name.get(&(file_idx, name)) {
        return local.clone();
    }
    let mut from_imports = Vec::new();
    for &imp_idx in imports {
        if let Some(cands) = by_file_name.get(&(imp_idx, name)) {
            from_imports.extend_from_slice(cands);
        }
    }
    if !from_imports.is_empty() {
        return from_imports;
    }
    if allow_global_unique
        && let Some(cands) = by_family_name.get(&(family, name))
        && cands.len() == 1
    {
        return cands.clone();
    }
    Vec::new()
}

fn resolve_import_graph(files: &[ExtractedFile]) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let mut by_rel: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_stem_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_dotted: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_filename_stem: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, file) in files.iter().enumerate() {
        let rel = file.rel_path.clone();
        by_rel.insert(rel.clone(), idx);

        let no_ext = strip_known_ext(&rel);
        by_stem_path.entry(no_ext.to_owned()).or_default().push(idx);
        let trimmed_init = no_ext
            .strip_suffix("/__init__")
            .or_else(|| no_ext.strip_suffix("/mod"))
            .or_else(|| no_ext.strip_suffix("/index"))
            .unwrap_or(no_ext);
        if trimmed_init != no_ext {
            by_stem_path
                .entry(trimmed_init.to_owned())
                .or_default()
                .push(idx);
        }
        let dotted = trimmed_init.replace('/', ".");
        by_dotted.entry(dotted.clone()).or_default().push(idx);
        // Also index trailing module segments so subdirectory crates/packages resolve cleanly
        let parts: Vec<&str> = trimmed_init.split('/').collect();
        for start in 1..parts.len() {
            let suffix = parts[start..].join("/");
            by_stem_path.entry(suffix.clone()).or_default().push(idx);
            by_dotted
                .entry(suffix.replace('/', "."))
                .or_default()
                .push(idx);
        }
        if let Some(stem) = parts.last() {
            by_filename_stem
                .entry((*stem).to_owned())
                .or_default()
                .push(idx);
        }
    }

    let mut file_imports: Vec<Vec<usize>> = vec![Vec::new(); files.len()];
    let mut rev_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); files.len()];

    for (src_idx, file) in files.iter().enumerate() {
        let src_dir = file.rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        let src_family = file.lang.family();

        for imp in &file.imports {
            let raw = imp.raw_module.trim();
            if raw.is_empty() {
                continue;
            }
            // Relative path imports (JS/TS `./foo`, `../bar`, Python `.foo`, Rust `super::foo`/`self::foo`)
            let mut candidates: Vec<String> = Vec::new();
            if raw.starts_with("./") || raw.starts_with("../") {
                if let Some(joined) = join_rel(src_dir, raw) {
                    candidates.push(joined);
                }
            } else if raw.starts_with("super::") {
                if let Some((parent_dir, _)) = src_dir.rsplit_once('/') {
                    let rest = raw.trim_start_matches("super::").replace("::", "/");
                    if let Some(joined) = join_rel(parent_dir, &rest) {
                        candidates.push(joined);
                    }
                }
            } else if let Some(rest) = raw.strip_prefix("self::") {
                let rel_mod = rest.replace("::", "/");
                if let Some(joined) = join_rel(src_dir, &rel_mod) {
                    candidates.push(joined);
                }
            } else if raw.starts_with('.') {
                let dots = raw.chars().take_while(|&c| c == '.').count();
                let mut base = src_dir.to_owned();
                for _ in 1..dots {
                    base = base
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_owned())
                        .unwrap_or_default();
                }
                let rest = raw[dots..].replace('.', "/");
                if !rest.is_empty() {
                    if let Some(joined) = join_rel(&base, &rest) {
                        candidates.push(joined);
                    }
                } else if !base.is_empty() {
                    candidates.push(base);
                }
            }

            let normalized = raw
                .trim_start_matches("crate::")
                .replace("::", "/")
                .replace('.', "/");
            candidates.push(normalized.clone());
            // Also try prefixing individual imported names (`from pkg import mod_a`)
            for name in &imp.imported_names {
                if !name.is_empty() && name != "*" {
                    candidates.push(format!("{normalized}/{name}"));
                }
            }
            // If crate-prefixed / package-prefixed, also try stripping first segment (e.g. `my_crate/foo/bar` -> `foo/bar`)
            if let Some((_, tail)) = normalized.split_once('/') {
                candidates.push(tail.to_owned());
            }

            for cand in candidates {
                let clean = strip_known_ext(cand.trim_end_matches('/'));
                if let Some(&exact) = by_rel.get(&cand)
                    && exact != src_idx
                {
                    targets.insert(exact);
                }
                if let Some(list) = by_stem_path.get(clean) {
                    for &dst in list {
                        if dst != src_idx
                            && compatible_import_lang(src_family, files[dst].lang.family())
                        {
                            targets.insert(dst);
                        }
                    }
                } else if let Some(list) = by_dotted.get(&clean.replace('/', ".")) {
                    for &dst in list {
                        if dst != src_idx
                            && compatible_import_lang(src_family, files[dst].lang.family())
                        {
                            targets.insert(dst);
                        }
                    }
                } else if !clean.contains('/')
                    && let Some(list) = by_filename_stem.get(clean)
                    && list.len() == 1
                    && list[0] != src_idx
                    && compatible_import_lang(src_family, files[list[0]].lang.family())
                {
                    targets.insert(list[0]);
                }
            }
        }

        for &dst in &targets {
            rev_sets[dst].insert(src_idx);
        }
        file_imports[src_idx] = targets.into_iter().collect();
    }

    let reverse_importers = rev_sets
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();
    (file_imports, reverse_importers)
}

fn compatible_import_lang(src_family: u8, dst_family: u8) -> bool {
    src_family == dst_family
}

fn strip_known_ext(path: &str) -> &str {
    for ext in [
        ".py", ".pyi", ".rs", ".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs", ".go",
        ".cpp", ".hpp", ".cc", ".cxx", ".c", ".h", ".java", ".cs", ".rb", ".php", ".sql", ".proto",
    ] {
        if let Some(stripped) = path.strip_suffix(ext) {
            return stripped;
        }
    }
    path
}

fn join_rel(base: &str, rel: &str) -> Option<String> {
    let mut stack: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').filter(|s| !s.is_empty()).collect()
    };
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            p => stack.push(p),
        }
    }
    Some(stack.join("/"))
}
