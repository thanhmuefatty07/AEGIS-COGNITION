//! Scoped intra-language symbol, import, inheritance, and call resolver.
//!
//! Never links calls blindly across languages (e.g. Python `list.append` -> Rust `append`)
//! and never drops common imported user functions at an arbitrary `len(targets) > 4` cliff.

use crate::model::{
    ExtractedFile, ExtractedSymbol, ImportBindingKind, PackedEdgeMeta, Provenance, RelKind,
    ResolvedEdge, SymKind,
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

    let import_graph = resolve_import_graph(files);
    let mut seen: BTreeSet<(u32, u32, u8)> = BTreeSet::new();
    let mut edges = Vec::with_capacity(total_syms * 2);

    let res_ctx = ResolutionCtx {
        files,
        file_sym_offsets,
        by_file_name: &by_file_name,
        by_parent_name: &by_parent_name,
        import_graph: &import_graph,
    };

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

    // 1. Defines, HasMethod / RequiresEnv, Imports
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
                let rel = if sym.kind == SymKind::Const && sym.name.starts_with("env:") {
                    RelKind::RequiresEnv
                } else {
                    RelKind::HasMethod
                };
                push_edge(parent_gid, gid, rel, Provenance::Extracted, 1.0);
            }
        }
        for &imp_file_idx in &import_graph.file_imports[file_idx] {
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

    // 2. Inherits & Implements (scoped to language family, import-binding & re-export aware)
    let mut inherited_parents: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut implemented_traits: Vec<(u32, u32)> = Vec::new();
    for rec in &records {
        for base in &rec.sym.base_names {
            let short = base.rsplit(['.', ':', '/']).next().unwrap_or(base);
            let target_opt = res_ctx
                .resolve_ident_in_file(rec.file_idx, short, 0, &mut BTreeSet::new())
                .into_iter()
                .next()
                .or_else(|| {
                    resolve_scoped_symbol(
                        rec.file_idx,
                        rec.family,
                        short,
                        &import_graph.file_imports[rec.file_idx],
                        &by_file_name,
                        &by_family_name,
                        true,
                    )
                    .into_iter()
                    .next()
                });
            if let Some(target_gid) = target_opt {
                let target_rec = &records[target_gid as usize];
                let is_trait_or_iface = target_rec.sym.kind == SymKind::Trait
                    || target_rec.sym.kind == SymKind::Interface;
                let rel = if is_trait_or_iface {
                    RelKind::Implements
                } else {
                    RelKind::Inherits
                };
                push_edge(rec.gid, target_gid, rel, Provenance::Extracted, 0.95);
                if is_trait_or_iface {
                    implemented_traits.push((rec.gid, target_gid));
                }
                inherited_parents
                    .entry(rec.gid)
                    .or_default()
                    .push(target_gid);
            }
        }
    }

    // 2b. Interface/Trait method -> concrete implementation `DispatchesTo` edges
    for (impl_gid, trait_gid) in implemented_traits {
        let impl_file_idx = records[impl_gid as usize].file_idx;
        let base = file_sym_offsets[impl_file_idx];
        // Find methods belonging to `trait_gid`
        let trait_file_idx = records[trait_gid as usize].file_idx;
        let trait_base = file_sym_offsets[trait_file_idx];
        for tsym in &files[trait_file_idx].symbols {
            if tsym.parent_local_idx.map(|p| trait_base + p as u32) == Some(trait_gid)
                && matches!(tsym.kind, SymKind::Method | SymKind::Fn)
            {
                let tmethod_gid = trait_base + tsym.local_idx as u32;
                if let Some(impl_methods) = by_parent_name.get(&(impl_gid, tsym.name.as_str())) {
                    for &imethod_gid in impl_methods {
                        push_edge(
                            tmethod_gid,
                            imethod_gid,
                            RelKind::DispatchesTo,
                            Provenance::Inferred,
                            0.85,
                        );
                    }
                } else {
                    // Fallback: match same-named method in `impl_file_idx` whose parent is `impl_gid`
                    for isym in &files[impl_file_idx].symbols {
                        if isym.name == tsym.name
                            && isym.parent_local_idx.map(|p| base + p as u32) == Some(impl_gid)
                        {
                            let imethod_gid = base + isym.local_idx as u32;
                            push_edge(
                                tmethod_gid,
                                imethod_gid,
                                RelKind::DispatchesTo,
                                Provenance::Inferred,
                                0.85,
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Scoped intra-language Call resolution
    for (file_idx, file) in files.iter().enumerate() {
        let base_gid = file_sym_offsets[file_idx];
        let family = file.lang.family();
        let imports = &import_graph.file_imports[file_idx];

        for call in &file.calls {
            let caller_gid = base_gid + call.caller_local_idx as u32;
            let caller_parent_gid = records[caller_gid as usize].parent_gid;
            let callee = call.callee_name.as_str();

            // Tier 0: Exact import binding, default export, barrel re-export, namespace, and local alias resolution
            if !call.is_self_or_this {
                if let Some(ref recv) = call.receiver_hint {
                    let ns =
                        res_ctx.resolve_namespace_target(file_idx, recv, 0, &mut BTreeSet::new());
                    let mut bound_hits = Vec::new();
                    for tf in ns.files {
                        bound_hits.extend(res_ctx.resolve_exported_symbol(
                            tf,
                            callee,
                            0,
                            &mut BTreeSet::new(),
                        ));
                    }
                    for ts in ns.syms {
                        if let Some(methods) = by_parent_name.get(&(ts, callee)) {
                            bound_hits.extend_from_slice(methods);
                        }
                    }
                    if !bound_hits.is_empty() {
                        for dst in bound_hits.into_iter().take(4) {
                            push_edge(caller_gid, dst, RelKind::Calls, Provenance::Extracted, 0.94);
                        }
                        continue;
                    }
                } else {
                    let bound_hits =
                        res_ctx.resolve_ident_in_file(file_idx, callee, 0, &mut BTreeSet::new());
                    if !bound_hits.is_empty() {
                        for dst in bound_hits.into_iter().take(4) {
                            push_edge(caller_gid, dst, RelKind::Calls, Provenance::Extracted, 0.95);
                        }
                        continue;
                    }
                }
            }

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

            // Tier D: Imported files (including transitive barrel re-exports) in same language
            let mut imported_hits = Vec::new();
            for &imp_file in imports {
                if files[imp_file].lang.family() != family {
                    continue;
                }
                if let Some(cands) = by_file_name.get(&(imp_file, callee)) {
                    imported_hits.extend_from_slice(cands);
                } else {
                    let reexp =
                        res_ctx.resolve_exported_symbol(imp_file, callee, 0, &mut BTreeSet::new());
                    imported_hits.extend(reexp);
                }
            }
            if !imported_hits.is_empty() {
                // If an imported file explicitly defines or re-exports `callee`, link directly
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

    // 3b. Rare-symbol literal caller fallback (catches callbacks, macro args, trait-object calls)
    for (file_idx, file) in files.iter().enumerate() {
        let base_gid = file_sym_offsets[file_idx];
        let family = file.lang.family();
        for lit in &file.literal_refs {
            if is_builtin_noise(&lit.ident) || lit.ident.len() < 5 {
                continue;
            }
            if let Some(cands) = by_family_name.get(&(family, lit.ident.as_str()))
                && cands.len() == 1
            {
                let caller_gid = base_gid + lit.caller_local_idx as u32;
                let dst = cands[0];
                if caller_gid != dst {
                    push_edge(caller_gid, dst, RelKind::Calls, Provenance::Inferred, 0.68);
                }
            }
        }
    }

    // 4. Workspace Manifest Dependencies (`Cargo.toml`, `pyproject.toml`, `package.json`, MCP args)
    let mut file_imports_out = import_graph.file_imports;
    let mut rev_sets_out: Vec<BTreeSet<usize>> = import_graph
        .reverse_importers
        .into_iter()
        .map(|v| v.into_iter().collect())
        .collect();
    resolve_manifest_and_mcp_edges(
        files,
        file_sym_offsets,
        &mut file_imports_out,
        &mut rev_sets_out,
        &mut push_edge,
    );

    // 5. Markdown doc -> code `References` edges (`path::Symbol` & bare callable)
    resolve_markdown_reference_edges(files, file_sym_offsets, &mut push_edge);

    let reverse_importers_out = rev_sets_out
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();

    ResolutionOutput {
        edges,
        file_imports: file_imports_out,
        reverse_importers: reverse_importers_out,
    }
}

fn resolve_manifest_and_mcp_edges(
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
    file_imports: &mut [Vec<usize>],
    rev_sets: &mut [BTreeSet<usize>],
    push_edge: &mut impl FnMut(u32, u32, RelKind, Provenance, f32),
) {
    let mut cargo_crates: BTreeMap<String, (usize, u32)> = BTreeMap::new();
    let mut cargo_by_dir: BTreeMap<String, usize> = BTreeMap::new();
    let mut pypi_pkgs: BTreeMap<String, (usize, u32)> = BTreeMap::new();
    let mut npm_pkgs: BTreeMap<String, (usize, u32)> = BTreeMap::new();
    let mut by_rel_path: BTreeMap<&str, usize> = BTreeMap::new();

    for (fidx, f) in files.iter().enumerate() {
        by_rel_path.insert(f.rel_path.as_str(), fidx);
        let base_gid = file_sym_offsets[fidx];
        let fname = f.rel_path.rsplit('/').next().unwrap_or("");
        if fname == "Cargo.toml" {
            let dir = f.rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            cargo_by_dir.insert(dir.to_owned(), fidx);
        }
        for sym in &f.symbols {
            let gid = base_gid + sym.local_idx as u32;
            if let Some(c) = sym.qualname.strip_prefix("cargo:") {
                cargo_crates.insert(c.to_owned(), (fidx, gid));
            } else if let Some(p) = sym.qualname.strip_prefix("pypi:") {
                pypi_pkgs.insert(p.to_ascii_lowercase().replace('_', "-"), (fidx, gid));
            } else if let Some(n) = sym.qualname.strip_prefix("npm:") {
                npm_pkgs.insert(n.to_owned(), (fidx, gid));
            }
        }
    }

    let mut link_file_dep = |src_fidx: usize, dst_fidx: usize| {
        if src_fidx != dst_fidx {
            if !file_imports[src_fidx].contains(&dst_fidx) {
                file_imports[src_fidx].push(dst_fidx);
            }
            rev_sets[dst_fidx].insert(src_fidx);
        }
    };

    // Connect each Cargo.toml to its crate root `.rs` files (`src/lib.rs`, `src/main.rs`)
    for (dir, &cargo_fidx) in &cargo_by_dir {
        let cargo_gid = file_sym_offsets[cargo_fidx];
        for entry_rel in ["src/lib.rs", "src/main.rs"] {
            let full = if dir.is_empty() {
                entry_rel.to_owned()
            } else {
                format!("{dir}/{entry_rel}")
            };
            if let Some(&rs_fidx) = by_rel_path.get(full.as_str()) {
                let rs_gid = file_sym_offsets[rs_fidx];
                push_edge(
                    cargo_gid,
                    rs_gid,
                    RelKind::Imports,
                    Provenance::Extracted,
                    0.90,
                );
                link_file_dep(cargo_fidx, rs_fidx);
            }
        }
    }

    for (fidx, f) in files.iter().enumerate() {
        let file_gid = file_sym_offsets[fidx];
        let src_dir = f.rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        for imp in &f.imports {
            if let Some(crate_name) = imp.raw_module.strip_prefix("cargo:") {
                if let Some(&(dst_fidx, dst_gid)) = cargo_crates.get(crate_name)
                    && dst_fidx != fidx
                {
                    push_edge(
                        file_gid,
                        dst_gid,
                        RelKind::DependsOn,
                        Provenance::Extracted,
                        0.95,
                    );
                    link_file_dep(fidx, dst_fidx);
                }
                if let Some(rel_path) = imp.imported_names.first()
                    && let Some(joined) = join_rel(src_dir, rel_path)
                    && let Some(&dst_fidx) = cargo_by_dir.get(&joined)
                    && dst_fidx != fidx
                {
                    let dst_gid = file_sym_offsets[dst_fidx];
                    push_edge(
                        file_gid,
                        dst_gid,
                        RelKind::DependsOn,
                        Provenance::Extracted,
                        0.95,
                    );
                    link_file_dep(fidx, dst_fidx);
                }
            } else if let Some(pkg) = imp.raw_module.strip_prefix("pypi:") {
                if let Some(&(dst_fidx, dst_gid)) = pypi_pkgs.get(pkg)
                    && dst_fidx != fidx
                {
                    push_edge(
                        file_gid,
                        dst_gid,
                        RelKind::DependsOn,
                        Provenance::Extracted,
                        0.95,
                    );
                    link_file_dep(fidx, dst_fidx);
                }
            } else if let Some(pkg) = imp.raw_module.strip_prefix("npm:") {
                if let Some(&(dst_fidx, dst_gid)) = npm_pkgs.get(pkg)
                    && dst_fidx != fidx
                {
                    push_edge(
                        file_gid,
                        dst_gid,
                        RelKind::DependsOn,
                        Provenance::Extracted,
                        0.95,
                    );
                    link_file_dep(fidx, dst_fidx);
                }
            } else if let Some(arg_path) = imp.raw_module.strip_prefix("mcp_arg:") {
                let clean = arg_path.trim_start_matches("./").replace('\\', "/");
                let target_fidx = by_rel_path.get(clean.as_str()).copied().or_else(|| {
                    let suffix = format!("/{clean}");
                    by_rel_path
                        .iter()
                        .find(|(p, _)| p.ends_with(&suffix))
                        .map(|(_, &idx)| idx)
                });
                if let Some(dst_fidx) = target_fidx
                    && dst_fidx != fidx
                {
                    let dst_gid = file_sym_offsets[dst_fidx];
                    push_edge(
                        file_gid,
                        dst_gid,
                        RelKind::References,
                        Provenance::Extracted,
                        0.90,
                    );
                    link_file_dep(fidx, dst_fidx);
                }
            }
        }
    }
}

fn resolve_markdown_reference_edges(
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
    push_edge: &mut impl FnMut(u32, u32, RelKind, Provenance, f32),
) {
    let has_md = files.iter().any(|f| f.lang == crate::model::Lang::Markdown);
    if !has_md {
        return;
    }

    let mut code_by_name: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    let mut code_by_file_name: BTreeMap<(usize, &str), Vec<u32>> = BTreeMap::new();
    let mut code_files: Vec<(usize, &str)> = Vec::new();

    for (fidx, f) in files.iter().enumerate() {
        if f.lang == crate::model::Lang::Markdown {
            continue;
        }
        code_files.push((fidx, f.rel_path.as_str()));
        let base_gid = file_sym_offsets[fidx];
        for sym in &f.symbols {
            if sym.kind == SymKind::File || sym.kind == SymKind::Section {
                continue;
            }
            let gid = base_gid + sym.local_idx as u32;
            code_by_name.entry(sym.name.as_str()).or_default().push(gid);
            code_by_file_name
                .entry((fidx, sym.name.as_str()))
                .or_default()
                .push(gid);
        }
    }

    for (fidx, f) in files.iter().enumerate() {
        if f.lang != crate::model::Lang::Markdown {
            continue;
        }
        let base_gid = file_sym_offsets[fidx];
        for call in &f.calls {
            let src_gid = base_gid + call.caller_local_idx as u32;
            if let Some(ref path_hint) = call.receiver_hint {
                let norm_hint = path_hint.trim_start_matches("./").replace('\\', "/");
                let suffix = format!("/{norm_hint}");
                let matched_file = code_files
                    .iter()
                    .find(|(_, p)| *p == norm_hint || p.ends_with(&suffix))
                    .map(|&(idx, _)| idx);
                if let Some(tf) = matched_file {
                    if call.callee_name.is_empty() {
                        push_edge(
                            src_gid,
                            file_sym_offsets[tf],
                            RelKind::References,
                            Provenance::Extracted,
                            0.95,
                        );
                    } else if let Some(targets) =
                        code_by_file_name.get(&(tf, call.callee_name.as_str()))
                    {
                        for &dst in targets.iter().take(4) {
                            push_edge(
                                src_gid,
                                dst,
                                RelKind::References,
                                Provenance::Extracted,
                                1.0,
                            );
                        }
                    } else {
                        // Link at least to the referenced file if symbol name didn't match directly
                        push_edge(
                            src_gid,
                            file_sym_offsets[tf],
                            RelKind::References,
                            Provenance::Inferred,
                            0.85,
                        );
                    }
                    continue;
                }
            }

            if !call.callee_name.is_empty()
                && !is_builtin_noise(&call.callee_name)
                && call.callee_name.len() >= 3
                && let Some(cands) = code_by_name.get(call.callee_name.as_str())
            {
                if cands.len() == 1 {
                    push_edge(
                        src_gid,
                        cands[0],
                        RelKind::References,
                        Provenance::Inferred,
                        0.95,
                    );
                } else if cands.len() <= 3 {
                    for &dst in cands {
                        push_edge(
                            src_gid,
                            dst,
                            RelKind::References,
                            Provenance::Inferred,
                            0.80,
                        );
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct NamespaceTarget {
    files: Vec<usize>,
    syms: Vec<u32>,
}

struct ResolutionCtx<'a> {
    files: &'a [ExtractedFile],
    file_sym_offsets: &'a [u32],
    by_file_name: &'a BTreeMap<(usize, &'a str), Vec<u32>>,
    by_parent_name: &'a BTreeMap<(u32, &'a str), Vec<u32>>,
    import_graph: &'a ImportGraph<'a>,
}

impl<'a> ResolutionCtx<'a> {
    /// Resolve a local identifier in `file_idx` through local destructuring/aliases and import bindings.
    fn resolve_ident_in_file(
        &self,
        file_idx: usize,
        ident: &str,
        depth: u8,
        visited: &mut BTreeSet<(usize, String)>,
    ) -> Vec<u32> {
        if depth > 8 || !visited.insert((file_idx, format!("ident:{ident}"))) {
            return Vec::new();
        }
        let file = &self.files[file_idx];

        // 1. Local destructuring/alias (`const { group, indent: ind } = builders;` or `const fnAlias = imported;`)
        for alias in &file.local_aliases {
            if alias.local_name != ident {
                continue;
            }
            if let Some(ref prop) = alias.property {
                let ns = self.resolve_namespace_target(
                    file_idx,
                    &alias.source_chain,
                    depth + 1,
                    visited,
                );
                let mut hits = Vec::new();
                for tf in ns.files {
                    hits.extend(self.resolve_exported_symbol(tf, prop, depth + 1, visited));
                }
                for ts in ns.syms {
                    if let Some(methods) = self.by_parent_name.get(&(ts, prop.as_str())) {
                        hits.extend_from_slice(methods);
                    }
                }
                if !hits.is_empty() {
                    return hits;
                }
            } else if let Some((recv, prop)) = alias.source_chain.rsplit_once('.') {
                let ns = self.resolve_namespace_target(file_idx, recv, depth + 1, visited);
                let mut hits = Vec::new();
                for tf in ns.files {
                    hits.extend(self.resolve_exported_symbol(tf, prop, depth + 1, visited));
                }
                for ts in ns.syms {
                    if let Some(methods) = self.by_parent_name.get(&(ts, prop)) {
                        hits.extend_from_slice(methods);
                    }
                }
                if !hits.is_empty() {
                    return hits;
                }
            } else {
                let direct =
                    self.resolve_ident_in_file(file_idx, &alias.source_chain, depth + 1, visited);
                if !direct.is_empty() {
                    return direct;
                }
                if let Some(local) = self
                    .by_file_name
                    .get(&(file_idx, alias.source_chain.as_str()))
                {
                    return local.clone();
                }
            }
        }

        // 2. Direct import binding (`import foo from ...`, `import { orig as foo } from ...`, `require(...)`)
        let mut hits = Vec::new();
        for (imp_idx, imp) in file.imports.iter().enumerate() {
            let targets = &self.import_graph.per_import_targets[file_idx][imp_idx];
            if targets.is_empty() {
                continue;
            }
            for binding in &imp.bindings {
                if binding.local_name != ident {
                    continue;
                }
                match binding.kind {
                    ImportBindingKind::Named => {
                        if let Some(ref orig) = binding.imported_name {
                            for &tf in targets {
                                hits.extend(self.resolve_exported_symbol(
                                    tf,
                                    orig,
                                    depth + 1,
                                    visited,
                                ));
                            }
                        }
                    }
                    ImportBindingKind::Default => {
                        for &tf in targets {
                            hits.extend(self.resolve_exported_symbol(
                                tf,
                                "default",
                                depth + 1,
                                visited,
                            ));
                        }
                    }
                    ImportBindingKind::Namespace => {}
                }
            }
        }
        hits
    }

    /// Resolve a receiver expression chain (`doc`, `doc.builders`, `utils`) to target module files and/or object/class symbols.
    fn resolve_namespace_target(
        &self,
        file_idx: usize,
        chain: &str,
        depth: u8,
        visited: &mut BTreeSet<(usize, String)>,
    ) -> NamespaceTarget {
        if depth > 8 || chain.is_empty() || !visited.insert((file_idx, format!("ns:{chain}"))) {
            return NamespaceTarget::default();
        }
        let mut parts = chain.split('.');
        let Some(head) = parts.next() else {
            return NamespaceTarget::default();
        };
        let rest: Vec<&str> = parts.collect();
        let file = &self.files[file_idx];

        let mut cur = NamespaceTarget::default();

        // Check local aliases for `head` (e.g. `const { builders } = doc;` or `const b = doc.builders;`)
        for alias in &file.local_aliases {
            if alias.local_name != head {
                continue;
            }
            let expanded = match &alias.property {
                Some(prop) => format!("{}.{prop}", alias.source_chain),
                None => alias.source_chain.clone(),
            };
            let sub = self.resolve_namespace_target(file_idx, &expanded, depth + 1, visited);
            cur.files.extend(sub.files);
            cur.syms.extend(sub.syms);
        }

        // Check import bindings for `head`
        for (imp_idx, imp) in file.imports.iter().enumerate() {
            let targets = &self.import_graph.per_import_targets[file_idx][imp_idx];
            if targets.is_empty() {
                continue;
            }
            for binding in &imp.bindings {
                if binding.local_name != head {
                    continue;
                }
                match binding.kind {
                    ImportBindingKind::Namespace | ImportBindingKind::Default => {
                        for &tf in targets {
                            if !cur.files.contains(&tf) {
                                cur.files.push(tf);
                            }
                            if binding.kind == ImportBindingKind::Default {
                                for sym_id in
                                    self.resolve_exported_symbol(tf, "default", depth + 1, visited)
                                {
                                    if !cur.syms.contains(&sym_id) {
                                        cur.syms.push(sym_id);
                                    }
                                }
                            }
                        }
                    }
                    ImportBindingKind::Named => {
                        if let Some(ref orig) = binding.imported_name {
                            for &tf in targets {
                                for ns_file in self.resolve_exported_namespace_files(
                                    tf,
                                    orig,
                                    depth + 1,
                                    visited,
                                ) {
                                    if !cur.files.contains(&ns_file) {
                                        cur.files.push(ns_file);
                                    }
                                }
                                for sym_id in
                                    self.resolve_exported_symbol(tf, orig, depth + 1, visited)
                                {
                                    if !cur.syms.contains(&sym_id) {
                                        cur.syms.push(sym_id);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Local module-level object or class symbol matching `head`
        if cur.files.is_empty()
            && cur.syms.is_empty()
            && let Some(local_syms) = self.by_file_name.get(&(file_idx, head))
        {
            cur.syms.extend_from_slice(local_syms);
        }

        // Walk remaining `.seg` components (`doc.builders.xxx`)
        for seg in rest {
            let mut next = NamespaceTarget::default();
            for tf in &cur.files {
                for ns_file in self.resolve_exported_namespace_files(*tf, seg, depth + 1, visited) {
                    if !next.files.contains(&ns_file) {
                        next.files.push(ns_file);
                    }
                }
                for sym_id in self.resolve_exported_symbol(*tf, seg, depth + 1, visited) {
                    if !next.syms.contains(&sym_id) {
                        next.syms.push(sym_id);
                    }
                }
            }
            for ts in &cur.syms {
                if let Some(children) = self.by_parent_name.get(&(*ts, seg)) {
                    for &c in children {
                        if !next.syms.contains(&c) {
                            next.syms.push(c);
                        }
                    }
                }
            }
            cur = next;
            if cur.files.is_empty() && cur.syms.is_empty() {
                break;
            }
        }

        cur
    }

    /// Resolve a namespace export (e.g. `export * as builders from "./builders.js"` or `import * as builders from ...; export { builders };`).
    fn resolve_exported_namespace_files(
        &self,
        target_file: usize,
        exported_name: &str,
        depth: u8,
        visited: &mut BTreeSet<(usize, String)>,
    ) -> Vec<usize> {
        if depth > 8 || !visited.insert((target_file, format!("exp_ns:{exported_name}"))) {
            return Vec::new();
        }
        let file = &self.files[target_file];
        let mut out = Vec::new();
        for exp in &file.exports {
            if exp.exported_name == exported_name {
                if let Some(ref reexp_mod) = exp.reexport_module {
                    if let Some(reexp_targets) =
                        self.import_graph.by_module_spec[target_file].get(reexp_mod.as_str())
                    {
                        if exp.is_namespace {
                            for &rf in reexp_targets {
                                if !out.contains(&rf) {
                                    out.push(rf);
                                }
                            }
                        } else {
                            for &rf in reexp_targets {
                                for sub in self.resolve_exported_namespace_files(
                                    rf,
                                    &exp.local_name,
                                    depth + 1,
                                    visited,
                                ) {
                                    if !out.contains(&sub) {
                                        out.push(sub);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Local export of an imported namespace (`import * as builders from "./builders.js"; export { builders };`)
                    let ns = self.resolve_namespace_target(
                        target_file,
                        &exp.local_name,
                        depth + 1,
                        visited,
                    );
                    for rf in ns.files {
                        if !out.contains(&rf) {
                            out.push(rf);
                        }
                    }
                }
            } else if exp.exported_name == "*"
                && !exp.is_namespace
                && let Some(ref reexp_mod) = exp.reexport_module
                && let Some(reexp_targets) =
                    self.import_graph.by_module_spec[target_file].get(reexp_mod.as_str())
            {
                for &rf in reexp_targets {
                    for sub in
                        self.resolve_exported_namespace_files(rf, exported_name, depth + 1, visited)
                    {
                        if !out.contains(&sub) {
                            out.push(sub);
                        }
                    }
                }
            }
        }
        out
    }

    /// Resolve a named or `"default"` export from `target_file`, transparently following barrel re-exports and local export aliases.
    fn resolve_exported_symbol(
        &self,
        target_file: usize,
        exported_name: &str,
        depth: u8,
        visited: &mut BTreeSet<(usize, String)>,
    ) -> Vec<u32> {
        if depth > 8 || !visited.insert((target_file, format!("exp:{exported_name}"))) {
            return Vec::new();
        }
        let file = &self.files[target_file];
        let base_gid = self.file_sym_offsets[target_file];
        let mut hits = Vec::new();

        // 1. Explicit export / re-export declarations matching `exported_name`
        for exp in &file.exports {
            if exp.exported_name != exported_name {
                continue;
            }
            if let Some(ref reexp_mod) = exp.reexport_module {
                if !exp.is_namespace
                    && let Some(reexp_targets) =
                        self.import_graph.by_module_spec[target_file].get(reexp_mod.as_str())
                {
                    for &rf in reexp_targets {
                        hits.extend(self.resolve_exported_symbol(
                            rf,
                            &exp.local_name,
                            depth + 1,
                            visited,
                        ));
                    }
                }
            } else if let Some(lidx) = exp.target_local_idx {
                hits.push(base_gid + lidx as u32);
            } else if let Some(local) = self
                .by_file_name
                .get(&(target_file, exp.local_name.as_str()))
            {
                hits.extend_from_slice(local);
            } else {
                // Re-export via local import binding (`import foo from "./foo.js"; export default foo;`)
                hits.extend(self.resolve_ident_in_file(
                    target_file,
                    &exp.local_name,
                    depth + 1,
                    visited,
                ));
            }
        }
        if !hits.is_empty() {
            return hits;
        }

        // 2. Direct definition in `target_file` for non-default named exports
        if exported_name != "default"
            && let Some(local) = self.by_file_name.get(&(target_file, exported_name))
        {
            return local.clone();
        }

        // 3. Wildcard re-exports (`export * from "./sub.js"`) for non-default named exports
        if exported_name != "default" {
            for exp in &file.exports {
                if exp.exported_name == "*"
                    && !exp.is_namespace
                    && let Some(ref reexp_mod) = exp.reexport_module
                    && let Some(reexp_targets) =
                        self.import_graph.by_module_spec[target_file].get(reexp_mod.as_str())
                {
                    for &rf in reexp_targets {
                        hits.extend(self.resolve_exported_symbol(
                            rf,
                            exported_name,
                            depth + 1,
                            visited,
                        ));
                    }
                }
            }
        }

        hits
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

struct ImportGraph<'a> {
    file_imports: Vec<Vec<usize>>,
    reverse_importers: Vec<Vec<usize>>,
    per_import_targets: Vec<Vec<Vec<usize>>>,
    by_module_spec: Vec<BTreeMap<&'a str, Vec<usize>>>,
}

fn resolve_import_graph<'a>(files: &'a [ExtractedFile]) -> ImportGraph<'a> {
    let mut by_rel: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_full_stem: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_suffix_stem: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_dotted: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_filename_stem: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, file) in files.iter().enumerate() {
        let rel = file.rel_path.clone();
        by_rel.insert(rel.clone(), idx);

        let no_ext = strip_known_ext(&rel);
        by_full_stem.entry(no_ext.to_owned()).or_default().push(idx);
        let trimmed_init = no_ext
            .strip_suffix("/__init__")
            .or_else(|| no_ext.strip_suffix("/mod"))
            .or_else(|| no_ext.strip_suffix("/index"))
            .unwrap_or(no_ext);
        if trimmed_init != no_ext {
            by_full_stem
                .entry(trimmed_init.to_owned())
                .or_default()
                .push(idx);
        }
        let dotted = trimmed_init.replace('/', ".");
        by_dotted.entry(dotted).or_default().push(idx);
        // Index trailing module segments separately so relative imports never collide with unrelated directories
        let parts: Vec<&str> = trimmed_init.split('/').collect();
        for start in 1..parts.len() {
            let suffix = parts[start..].join("/");
            by_suffix_stem.entry(suffix.clone()).or_default().push(idx);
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
    let mut per_import_targets: Vec<Vec<Vec<usize>>> = Vec::with_capacity(files.len());
    let mut by_module_spec: Vec<BTreeMap<&'a str, Vec<usize>>> = Vec::with_capacity(files.len());

    for (src_idx, file) in files.iter().enumerate() {
        let src_dir = file.rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut file_targets: BTreeSet<usize> = BTreeSet::new();
        let src_family = file.lang.family();
        let is_js_ts = src_family == 3;

        let mut imp_targets_vec: Vec<Vec<usize>> = Vec::with_capacity(file.imports.len());
        let mut spec_map: BTreeMap<&'a str, Vec<usize>> = BTreeMap::new();

        for imp in &file.imports {
            let raw = imp.raw_module.trim();
            if raw.is_empty() {
                imp_targets_vec.push(Vec::new());
                continue;
            }
            let mut single_targets: BTreeSet<usize> = BTreeSet::new();

            // 1. Strict relative path imports (`./foo`, `../bar`, `.`, `..`)
            let is_posix_rel =
                raw == "." || raw == ".." || raw.starts_with("./") || raw.starts_with("../");
            if is_posix_rel {
                if let Some(joined) = join_rel(src_dir, raw) {
                    if joined.is_empty() {
                        if let Some(list) = by_full_stem.get("index") {
                            for &dst in list {
                                if dst != src_idx
                                    && compatible_import_lang(src_family, files[dst].lang.family())
                                {
                                    single_targets.insert(dst);
                                }
                            }
                        }
                    } else {
                        if let Some(&exact) = by_rel.get(&joined)
                            && exact != src_idx
                            && compatible_import_lang(src_family, files[exact].lang.family())
                        {
                            single_targets.insert(exact);
                        }
                        if single_targets.is_empty() {
                            let clean = strip_known_ext(joined.trim_end_matches('/'));
                            if let Some(list) = by_full_stem.get(clean) {
                                for &dst in list {
                                    if dst != src_idx
                                        && compatible_import_lang(
                                            src_family,
                                            files[dst].lang.family(),
                                        )
                                    {
                                        single_targets.insert(dst);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if is_js_ts {
                // 2. Non-relative JS/TS imports: subpath `#foo/bar.js`, tsconfig alias `@/foo`, `~/foo`, self-package `pkg/sub`
                // NEVER replace `.` with `/` on JS/TS module paths (that destroys `.js`/`.ts`/`.mjs`/`.cjs` extensions!).
                let mut candidates: Vec<String> = Vec::new();
                let cleaned_raw = raw
                    .strip_prefix("#/")
                    .or_else(|| raw.strip_prefix('#'))
                    .or_else(|| raw.strip_prefix("@/"))
                    .or_else(|| raw.strip_prefix("~/"))
                    .unwrap_or(raw);
                candidates.push(cleaned_raw.to_owned());
                if let Some((_, tail)) = cleaned_raw.split_once('/') {
                    candidates.push(tail.to_owned());
                }
                for cand in candidates {
                    if let Some(&exact) = by_rel.get(&cand)
                        && exact != src_idx
                        && compatible_import_lang(src_family, files[exact].lang.family())
                    {
                        single_targets.insert(exact);
                        break;
                    }
                    let clean = strip_known_ext(cand.trim_end_matches('/'));
                    if let Some(list) = by_full_stem.get(clean) {
                        for &dst in list {
                            if dst != src_idx
                                && compatible_import_lang(src_family, files[dst].lang.family())
                            {
                                single_targets.insert(dst);
                            }
                        }
                        if !single_targets.is_empty() {
                            break;
                        }
                    }
                    if let Some(list) = by_suffix_stem.get(clean) {
                        for &dst in list {
                            if dst != src_idx
                                && compatible_import_lang(src_family, files[dst].lang.family())
                            {
                                single_targets.insert(dst);
                            }
                        }
                        if !single_targets.is_empty() {
                            break;
                        }
                    }
                }
            } else {
                // 3. Python, Rust, Go, C/C++, Java, Ruby, Bash, Proto module resolution
                let mut candidates: Vec<String> = Vec::new();
                if raw.starts_with("super::") {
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
                // If crate-prefixed / package-prefixed, also try stripping first segment (`my_crate/foo/bar` -> `foo/bar`)
                if let Some((_, tail)) = normalized.split_once('/') {
                    candidates.push(tail.to_owned());
                }

                for cand in candidates {
                    let clean = strip_known_ext(cand.trim_end_matches('/'));
                    if let Some(&exact) = by_rel.get(&cand)
                        && exact != src_idx
                    {
                        single_targets.insert(exact);
                    }
                    if let Some(list) = by_full_stem.get(clean) {
                        for &dst in list {
                            if dst != src_idx
                                && compatible_import_lang(src_family, files[dst].lang.family())
                            {
                                single_targets.insert(dst);
                            }
                        }
                    } else if let Some(list) = by_suffix_stem.get(clean) {
                        for &dst in list {
                            if dst != src_idx
                                && compatible_import_lang(src_family, files[dst].lang.family())
                            {
                                single_targets.insert(dst);
                            }
                        }
                    } else if let Some(list) = by_dotted.get(&clean.replace('/', ".")) {
                        for &dst in list {
                            if dst != src_idx
                                && compatible_import_lang(src_family, files[dst].lang.family())
                            {
                                single_targets.insert(dst);
                            }
                        }
                    } else if !clean.contains('/')
                        && let Some(list) = by_filename_stem.get(clean)
                        && list.len() == 1
                        && list[0] != src_idx
                        && compatible_import_lang(src_family, files[list[0]].lang.family())
                    {
                        single_targets.insert(list[0]);
                    }
                }
            }

            let resolved_vec: Vec<usize> = single_targets.iter().copied().collect();
            if !resolved_vec.is_empty() {
                file_targets.extend(&resolved_vec);
                let entry = spec_map.entry(imp.raw_module.as_str()).or_default();
                for &dst in &resolved_vec {
                    if !entry.contains(&dst) {
                        entry.push(dst);
                    }
                }
            }
            imp_targets_vec.push(resolved_vec);
        }

        for &dst in &file_targets {
            rev_sets[dst].insert(src_idx);
        }
        file_imports[src_idx] = file_targets.into_iter().collect();
        per_import_targets.push(imp_targets_vec);
        by_module_spec.push(spec_map);
    }

    let reverse_importers = rev_sets
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();
    ImportGraph {
        file_imports,
        reverse_importers,
        per_import_targets,
        by_module_spec,
    }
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
