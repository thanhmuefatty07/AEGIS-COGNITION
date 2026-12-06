//! Deterministic pure-Rust incremental AST & structural workspace extractor.
//!
//! - Parses Rust (`.rs`) files through `syn 2.0` (`syn::visit::Visit`), capturing
//!   structs, enums, traits, impls, methods, functions, `implements` supertype
//!   edges, `use` imports, and `calls` references.
//! - Parses Python (`.py`) and TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`)
//!   deterministically in pure Rust without external C grammar dependencies,
//!   capturing classes + `inherits` supertype edges, methods (`has_method`),
//!   functions, imports, and call sites.
//! - Enforces pre-traversal directory/glob `--exclude` filtering and maintains an
//!   incremental `(mtime_ns, size_bytes, blake3, extractor_version)` manifest.

use crate::memory::frame::EdgeProvenance;
use crate::memory::hypergraph::{
    HyperEdge, HyperNode, HyperNodeKind, MemoryHypergraph, normalize_repo_relative_path,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;
use syn::visit::{self, Visit};
use xxhash_rust::xxh3::xxh3_128;

pub const AST_EXTRACTOR_VERSION: u32 = 1;
const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "target",
    "node_modules",
    ".local",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "artifacts",
];

fn read_source_file_nofollow(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_dir_reparse(&meta) || !meta.is_file() {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if is_symlink_or_dir_reparse(&opened_meta) || !opened_meta.is_file() {
        return None;
    }
    if opened_meta.len() > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    use std::io::Read as _;
    let mut buf = Vec::with_capacity(opened_meta.len().min(MAX_SOURCE_FILE_BYTES) as usize);
    let mut limited = file.take(MAX_SOURCE_FILE_BYTES + 1);
    limited.read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    Some(buf)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileManifestEntry {
    pub relative_path: String,
    pub mtime_ns: u64,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub extractor_ver: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ExtractedFileGraph {
    pub relative_path: String,
    pub manifest: Option<FileManifestEntry>,
    pub nodes: Vec<HyperNode>,
    pub edges: Vec<HyperEdge>,
    pub imports: Vec<(u128, String)>,
    pub unresolved_calls: Vec<(u128, String)>,
    pub unresolved_supertypes: Vec<(u128, String, &'static str)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WorkspaceExtractReport {
    pub files_scanned: usize,
    pub files_reindexed: usize,
    pub files_cached: usize,
    pub files_removed: usize,
    pub nodes_extracted: usize,
    pub edges_extracted: usize,
}

pub fn stable_symbol_id(kind: &str, rel_path: &str, symbol: &str) -> u128 {
    let key = format!("aegis-ast-node-v1|{kind}|{rel_path}|{symbol}");
    let h = (xxh3_128(key.as_bytes()) as u64) & 0x7FFF_FFFF_FFFF_FFFF;
    if h == 0 { 1 } else { u128::from(h) }
}

pub fn stable_edge_id(src: u128, rel: &str, dst: u128) -> u128 {
    let mut bytes = Vec::with_capacity(32 + rel.len() + 16);
    bytes.extend_from_slice(b"aegis-ast-edge-v1|");
    bytes.extend_from_slice(&src.to_le_bytes());
    bytes.extend_from_slice(rel.as_bytes());
    bytes.extend_from_slice(&dst.to_le_bytes());
    let h = (xxh3_128(&bytes) as u64) & 0x7FFF_FFFF_FFFF_FFFF;
    if h == 0 { 1 } else { u128::from(h) }
}

fn code_fingerprint_u64(bytes: &[u8]) -> u64 {
    let digest = blake3::hash(bytes);
    let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn path_matches_exclude(rel_path: &str, exclude_patterns: &[String]) -> bool {
    let norm = normalize_repo_relative_path(rel_path);
    for pat in exclude_patterns {
        let p = normalize_repo_relative_path(pat);
        if p.is_empty() {
            continue;
        }
        let trimmed = p.trim_end_matches('/');
        if norm == trimmed
            || norm.starts_with(&format!("{trimmed}/"))
            || norm.contains(&format!("/{trimmed}/"))
        {
            return true;
        }
        if let Some(suffix) = p.strip_prefix('*')
            && norm.ends_with(suffix)
        {
            return true;
        }
    }
    false
}

struct RustAstCollector {
    rel_path: String,
    file_node_id: u128,
    code_fp: u64,
    now_ms: u64,
    nodes: Vec<HyperNode>,
    edges: Vec<HyperEdge>,
    defined_by_name: HashMap<String, u128>,
    pending_methods: Vec<(String, u128)>,
    pending_calls: Vec<(u128, String)>,
    pending_impls: Vec<(String, String)>,
    imports: Vec<(u128, String)>,
    current_owner: Option<u128>,
    current_fn: Option<u128>,
}

fn collect_use_tree_targets(tree: &syn::UseTree, prefix: &str, out: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(p) => {
            let seg = p.ident.to_string();
            let next = if prefix.is_empty() {
                seg
            } else {
                format!("{prefix}::{seg}")
            };
            collect_use_tree_targets(&p.tree, &next, out);
        }
        syn::UseTree::Name(n) => {
            let seg = n.ident.to_string();
            if seg != "self" {
                let full = if prefix.is_empty() {
                    seg
                } else {
                    format!("{prefix}::{seg}")
                };
                out.push(full);
            } else if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
        syn::UseTree::Rename(r) => {
            let seg = r.ident.to_string();
            let full = if prefix.is_empty() {
                seg
            } else {
                format!("{prefix}::{seg}")
            };
            out.push(full);
        }
        syn::UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_targets(item, prefix, out);
            }
        }
    }
}

impl RustAstCollector {
    fn add_symbol(&mut self, name: &str, summary: &str, parent_owner: Option<u128>) -> u128 {
        let id = stable_symbol_id("symbol", &self.rel_path, name);
        let mut node = HyperNode::new(id, name, HyperNodeKind::Symbol);
        node.source_file = Some(self.rel_path.clone());
        node.summary = summary.to_string();
        node.ast_fingerprint = self.code_fp;
        node.code_fingerprint = Some(self.code_fp);
        node.created_at_ms = self.now_ms;
        self.nodes.push(node);
        self.defined_by_name.entry(name.to_string()).or_insert(id);

        let def_eid = stable_edge_id(self.file_node_id, "defines", id);
        self.edges.push(HyperEdge::binary(
            def_eid,
            self.file_node_id,
            id,
            "defines",
            EdgeProvenance::Extracted,
            1.0,
            1.0,
            self.now_ms,
        ));
        if let Some(owner_id) = parent_owner
            && owner_id != id
        {
            let hm_eid = stable_edge_id(owner_id, "has_method", id);
            self.edges.push(HyperEdge::binary(
                hm_eid,
                owner_id,
                id,
                "has_method",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                self.now_ms,
            ));
        }
        id
    }
}

fn type_tail_ident(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(tp) = ty {
        tp.path.segments.last().map(|s| s.ident.to_string())
    } else {
        None
    }
}

impl<'ast> Visit<'ast> for RustAstCollector {
    fn visit_item_struct(&mut self, i: &'ast syn::ItemStruct) {
        let name = i.ident.to_string();
        self.add_symbol(&name, "rust struct", None);
        visit::visit_item_struct(self, i);
    }

    fn visit_item_enum(&mut self, i: &'ast syn::ItemEnum) {
        let name = i.ident.to_string();
        self.add_symbol(&name, "rust enum", None);
        visit::visit_item_enum(self, i);
    }

    fn visit_item_trait(&mut self, i: &'ast syn::ItemTrait) {
        let name = i.ident.to_string();
        let trait_id = self.add_symbol(&name, "rust trait", None);
        let prev_owner = self.current_owner.replace(trait_id);
        for item in &i.items {
            if let syn::TraitItem::Fn(tfn) = item {
                let mname = format!("{name}::{}", tfn.sig.ident);
                self.add_symbol(&mname, "rust trait method", Some(trait_id));
            }
        }
        self.current_owner = prev_owner;
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        let name = i.sig.ident.to_string();
        let fn_id = self.add_symbol(&name, "rust fn", None);
        let prev_fn = self.current_fn.replace(fn_id);
        visit::visit_block(self, &i.block);
        self.current_fn = prev_fn;
    }

    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        let mut targets = Vec::new();
        collect_use_tree_targets(&i.tree, "", &mut targets);
        for tgt in targets {
            self.imports.push((self.file_node_id, tgt));
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let self_ty = type_tail_ident(&i.self_ty);
        let trait_ty = i
            .trait_
            .as_ref()
            .and_then(|(_, path, _)| path.segments.last().map(|s| s.ident.to_string()));
        if let (Some(st), Some(tr)) = (&self_ty, &trait_ty) {
            self.pending_impls.push((st.clone(), tr.clone()));
        }
        let owner_id = self_ty
            .as_deref()
            .and_then(|name| self.defined_by_name.get(name).copied());
        let prev_owner = self.current_owner;
        self.current_owner = owner_id;
        for item in &i.items {
            if let syn::ImplItem::Fn(mfn) = item {
                let qualified = match &self_ty {
                    Some(st) => format!("{st}::{}", mfn.sig.ident),
                    None => mfn.sig.ident.to_string(),
                };
                let mid = self.add_symbol(&qualified, "rust method", owner_id);
                if owner_id.is_none()
                    && let Some(ref st) = self_ty
                {
                    self.pending_methods.push((st.clone(), mid));
                }
                let prev_fn = self.current_fn.replace(mid);
                visit::visit_block(self, &mfn.block);
                self.current_fn = prev_fn;
            }
        }
        self.current_owner = prev_owner;
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if let Some(caller) = self.current_fn
            && let syn::Expr::Path(ep) = &*i.func
            && let Some(seg) = ep.path.segments.last()
        {
            self.pending_calls.push((caller, seg.ident.to_string()));
        }
        visit::visit_expr_call(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if let Some(caller) = self.current_fn {
            self.pending_calls.push((caller, i.method.to_string()));
        }
        visit::visit_expr_method_call(self, i);
    }
}

pub fn extract_rust_source(rel_path: &str, source: &str, now_ms: u64) -> ExtractedFileGraph {
    let norm_path = normalize_repo_relative_path(rel_path);
    let code_fp = code_fingerprint_u64(source.as_bytes());
    let file_id = stable_symbol_id("file", &norm_path, &norm_path);
    let mut file_node = HyperNode::new(file_id, norm_path.clone(), HyperNodeKind::File);
    file_node.source_file = Some(norm_path.clone());
    file_node.code_fingerprint = Some(code_fp);
    file_node.ast_fingerprint = code_fp;
    file_node.created_at_ms = now_ms.max(1);

    let mut collector = RustAstCollector {
        rel_path: norm_path.clone(),
        file_node_id: file_id,
        code_fp,
        now_ms: now_ms.max(1),
        nodes: vec![file_node],
        edges: Vec::new(),
        defined_by_name: HashMap::new(),
        pending_methods: Vec::new(),
        pending_calls: Vec::new(),
        pending_impls: Vec::new(),
        imports: Vec::new(),
        current_owner: None,
        current_fn: None,
    };

    if let Ok(parsed) = syn::parse_file(source) {
        collector.visit_file(&parsed);
    }

    for (owner_name, mid) in collector.pending_methods {
        if let Some(&owner_id) = collector.defined_by_name.get(&owner_name)
            && owner_id != mid
        {
            let hm_eid = stable_edge_id(owner_id, "has_method", mid);
            collector.edges.push(HyperEdge::binary(
                hm_eid,
                owner_id,
                mid,
                "has_method",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                now_ms.max(1),
            ));
        }
    }

    let mut short_index: HashMap<String, u128> = HashMap::new();
    for (k, &v) in &collector.defined_by_name {
        let short = k.rsplit("::").next().unwrap_or(k);
        short_index.entry(short.to_string()).or_insert(v);
    }

    let mut unresolved_supertypes: Vec<(u128, String, &'static str)> = Vec::new();
    for (struct_name, trait_name) in collector.pending_impls {
        if let Some(&s_id) = collector.defined_by_name.get(&struct_name) {
            if let Some(&t_id) = collector.defined_by_name.get(&trait_name) {
                if s_id != t_id {
                    let eid = stable_edge_id(s_id, "implements", t_id);
                    collector.edges.push(HyperEdge::binary(
                        eid,
                        s_id,
                        t_id,
                        "implements",
                        EdgeProvenance::Extracted,
                        1.0,
                        1.0,
                        now_ms.max(1),
                    ));
                }
            } else {
                unresolved_supertypes.push((s_id, trait_name, "implements"));
            }
        }
    }

    let mut seen_calls: HashSet<(u128, u128)> = HashSet::new();
    let mut unresolved_calls: Vec<(u128, String)> = Vec::new();
    for (caller, callee_name) in collector.pending_calls {
        if let Some(&callee) = collector
            .defined_by_name
            .get(&callee_name)
            .or_else(|| short_index.get(&callee_name))
        {
            if caller != callee && seen_calls.insert((caller, callee)) {
                let eid = stable_edge_id(caller, "calls", callee);
                collector.edges.push(HyperEdge::binary(
                    eid,
                    caller,
                    callee,
                    "calls",
                    EdgeProvenance::Extracted,
                    0.95,
                    0.9,
                    now_ms.max(1),
                ));
            }
        } else {
            unresolved_calls.push((caller, callee_name));
        }
    }

    ExtractedFileGraph {
        relative_path: norm_path,
        manifest: None,
        nodes: collector.nodes,
        edges: collector.edges,
        imports: collector.imports,
        unresolved_calls,
        unresolved_supertypes,
    }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_ident_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut end = 0;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    if end > 0 && !bytes[0].is_ascii_digit() {
        Some(&s[..end])
    } else {
        None
    }
}

pub fn extract_python_source(rel_path: &str, source: &str, now_ms: u64) -> ExtractedFileGraph {
    let norm_path = normalize_repo_relative_path(rel_path);
    let code_fp = code_fingerprint_u64(source.as_bytes());
    let ts = now_ms.max(1);
    let file_id = stable_symbol_id("file", &norm_path, &norm_path);
    let mut file_node = HyperNode::new(file_id, norm_path.clone(), HyperNodeKind::File);
    file_node.source_file = Some(norm_path.clone());
    file_node.code_fingerprint = Some(code_fp);
    file_node.ast_fingerprint = code_fp;
    file_node.created_at_ms = ts;

    let mut nodes = vec![file_node];
    let mut edges = Vec::new();
    let mut defined: HashMap<String, u128> = HashMap::new();
    let mut pending_inherits: Vec<(u128, String)> = Vec::new();
    let mut pending_calls: Vec<(u128, String)> = Vec::new();
    let mut imports: Vec<(u128, String)> = Vec::new();
    let mut current_class: Option<(usize, String, u128)> = None;
    let mut current_fn: Option<(usize, u128)> = None;

    for line in source.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if let Some(rest) = trimmed.strip_prefix("from ")
            && let Some((mod_path, names)) = rest.split_once(" import ")
        {
            let mod_clean = mod_path.trim().trim_start_matches('.');
            if !mod_clean.is_empty() {
                imports.push((file_id, mod_clean.to_string()));
            }
            for raw_sym in names.split(',') {
                let sym = raw_sym
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if !sym.is_empty() && sym != "*" {
                    imports.push((file_id, sym.to_string()));
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("import ") {
            for raw_mod in rest.split(',') {
                let mod_name = raw_mod.split_whitespace().next().unwrap_or("");
                if !mod_name.is_empty() {
                    imports.push((file_id, mod_name.to_string()));
                }
            }
            continue;
        }
        if let Some((c_indent, _, _)) = &current_class
            && indent <= *c_indent
            && !trimmed.starts_with('@')
        {
            current_class = None;
        }
        if let Some((f_indent, _)) = &current_fn
            && indent <= *f_indent
            && !trimmed.starts_with('@')
        {
            current_fn = None;
        }

        if let Some(rest) = trimmed.strip_prefix("class ") {
            if let Some(cname) = extract_ident_prefix(rest) {
                let cid = stable_symbol_id("symbol", &norm_path, cname);
                let mut n = HyperNode::new(cid, cname, HyperNodeKind::Symbol);
                n.source_file = Some(norm_path.clone());
                n.summary = "python class".to_string();
                n.code_fingerprint = Some(code_fp);
                n.ast_fingerprint = code_fp;
                n.created_at_ms = ts;
                nodes.push(n);
                defined.entry(cname.to_string()).or_insert(cid);
                edges.push(HyperEdge::binary(
                    stable_edge_id(file_id, "defines", cid),
                    file_id,
                    cid,
                    "defines",
                    EdgeProvenance::Extracted,
                    1.0,
                    1.0,
                    ts,
                ));
                if let Some(after) = rest[cname.len()..].strip_prefix('(')
                    && let Some(bases_raw) = after.split(')').next()
                {
                    for base in bases_raw.split(',') {
                        let base_clean = base
                            .trim()
                            .split('[')
                            .next()
                            .unwrap_or("")
                            .rsplit('.')
                            .next()
                            .unwrap_or("")
                            .trim();
                        if !base_clean.is_empty() && base_clean != "object" {
                            pending_inherits.push((cid, base_clean.to_string()));
                        }
                    }
                }
                current_class = Some((indent, cname.to_string(), cid));
            }
            continue;
        }

        let def_rest = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "));
        if let Some(rest) = def_rest {
            if let Some(fname) = extract_ident_prefix(rest) {
                let (label, owner) = match &current_class {
                    Some((c_ind, cname, cid)) if indent > *c_ind => {
                        (format!("{cname}.{fname}"), Some(*cid))
                    }
                    _ => (fname.to_string(), None),
                };
                let fid = stable_symbol_id("symbol", &norm_path, &label);
                let mut n = HyperNode::new(fid, label.clone(), HyperNodeKind::Symbol);
                n.source_file = Some(norm_path.clone());
                n.summary = if owner.is_some() {
                    "python method".to_string()
                } else {
                    "python function".to_string()
                };
                n.code_fingerprint = Some(code_fp);
                n.ast_fingerprint = code_fp;
                n.created_at_ms = ts;
                nodes.push(n);
                defined.entry(label).or_insert(fid);
                defined.entry(fname.to_string()).or_insert(fid);
                edges.push(HyperEdge::binary(
                    stable_edge_id(file_id, "defines", fid),
                    file_id,
                    fid,
                    "defines",
                    EdgeProvenance::Extracted,
                    1.0,
                    1.0,
                    ts,
                ));
                if let Some(cid) = owner
                    && cid != fid
                {
                    edges.push(HyperEdge::binary(
                        stable_edge_id(cid, "has_method", fid),
                        cid,
                        fid,
                        "has_method",
                        EdgeProvenance::Extracted,
                        1.0,
                        1.0,
                        ts,
                    ));
                }
                current_fn = Some((indent, fid));
            }
            continue;
        }

        if let Some((_, caller)) = current_fn {
            let bytes = trimmed.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'(' && i > 0 {
                    let mut start = i;
                    while start > 0 && is_ident_char(bytes[start - 1]) {
                        start -= 1;
                    }
                    if start < i && !bytes[start].is_ascii_digit() {
                        let tok = &trimmed[start..i];
                        if !matches!(
                            tok,
                            "if" | "for" | "while" | "return" | "def" | "class" | "print" | "len"
                        ) {
                            pending_calls.push((caller, tok.to_string()));
                        }
                    }
                }
                i += 1;
            }
        }
    }

    let mut unresolved_supertypes: Vec<(u128, String, &'static str)> = Vec::new();
    for (child, base_name) in pending_inherits {
        if let Some(&parent) = defined.get(&base_name) {
            if child != parent {
                edges.push(HyperEdge::binary(
                    stable_edge_id(child, "inherits", parent),
                    child,
                    parent,
                    "inherits",
                    EdgeProvenance::Extracted,
                    1.0,
                    1.0,
                    ts,
                ));
            }
        } else {
            unresolved_supertypes.push((child, base_name, "inherits"));
        }
    }
    let mut seen_calls = HashSet::new();
    let mut unresolved_calls: Vec<(u128, String)> = Vec::new();
    for (caller, callee_name) in pending_calls {
        if let Some(&callee) = defined.get(&callee_name) {
            if caller != callee && seen_calls.insert((caller, callee)) {
                edges.push(HyperEdge::binary(
                    stable_edge_id(caller, "calls", callee),
                    caller,
                    callee,
                    "calls",
                    EdgeProvenance::Extracted,
                    0.9,
                    0.85,
                    ts,
                ));
            }
        } else {
            unresolved_calls.push((caller, callee_name));
        }
    }

    ExtractedFileGraph {
        relative_path: norm_path,
        manifest: None,
        nodes,
        edges,
        imports,
        unresolved_calls,
        unresolved_supertypes,
    }
}

pub fn extract_ts_js_source(rel_path: &str, source: &str, now_ms: u64) -> ExtractedFileGraph {
    let norm_path = normalize_repo_relative_path(rel_path);
    let code_fp = code_fingerprint_u64(source.as_bytes());
    let ts = now_ms.max(1);
    let file_id = stable_symbol_id("file", &norm_path, &norm_path);
    let mut file_node = HyperNode::new(file_id, norm_path.clone(), HyperNodeKind::File);
    file_node.source_file = Some(norm_path.clone());
    file_node.code_fingerprint = Some(code_fp);
    file_node.ast_fingerprint = code_fp;
    file_node.created_at_ms = ts;

    let mut nodes = vec![file_node];
    let mut edges = Vec::new();
    let mut defined: HashMap<String, u128> = HashMap::new();
    let mut pending_extends: Vec<(u128, String)> = Vec::new();
    let mut imports: Vec<(u128, String)> = Vec::new();

    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("import ")
            && let Some((_, after_from)) = trimmed.split_once(" from ")
        {
            let target = after_from
                .trim()
                .trim_end_matches(';')
                .trim_matches(|c| c == '\'' || c == '"');
            if !target.is_empty() {
                imports.push((file_id, target.to_string()));
            }
            continue;
        }
        let cleaned = trimmed
            .strip_prefix("export default ")
            .or_else(|| trimmed.strip_prefix("export "))
            .unwrap_or(trimmed);
        let cleaned = cleaned.strip_prefix("async ").unwrap_or(cleaned);
        if let Some(rest) = cleaned.strip_prefix("class ")
            && let Some(cname) = extract_ident_prefix(rest)
        {
            let cid = stable_symbol_id("symbol", &norm_path, cname);
            let mut n = HyperNode::new(cid, cname, HyperNodeKind::Symbol);
            n.source_file = Some(norm_path.clone());
            n.summary = "ts/js class".to_string();
            n.code_fingerprint = Some(code_fp);
            n.created_at_ms = ts;
            nodes.push(n);
            defined.entry(cname.to_string()).or_insert(cid);
            edges.push(HyperEdge::binary(
                stable_edge_id(file_id, "defines", cid),
                file_id,
                cid,
                "defines",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                ts,
            ));
            if let Some(ext_pos) = rest.find(" extends ")
                && let Some(parent_name) = extract_ident_prefix(rest[ext_pos + 9..].trim_start())
            {
                pending_extends.push((cid, parent_name.to_string()));
            }
        } else if let Some(rest) = cleaned
            .strip_prefix("function ")
            .or_else(|| cleaned.strip_prefix("interface "))
            && let Some(fname) = extract_ident_prefix(rest)
        {
            let fid = stable_symbol_id("symbol", &norm_path, fname);
            let mut n = HyperNode::new(fid, fname, HyperNodeKind::Symbol);
            n.source_file = Some(norm_path.clone());
            n.summary = "ts/js symbol".to_string();
            n.code_fingerprint = Some(code_fp);
            n.created_at_ms = ts;
            nodes.push(n);
            defined.entry(fname.to_string()).or_insert(fid);
            edges.push(HyperEdge::binary(
                stable_edge_id(file_id, "defines", fid),
                file_id,
                fid,
                "defines",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                ts,
            ));
        }
    }

    let mut unresolved_supertypes: Vec<(u128, String, &'static str)> = Vec::new();
    for (child, parent_name) in pending_extends {
        if let Some(&parent) = defined.get(&parent_name) {
            if child != parent {
                edges.push(HyperEdge::binary(
                    stable_edge_id(child, "extends", parent),
                    child,
                    parent,
                    "extends",
                    EdgeProvenance::Extracted,
                    1.0,
                    1.0,
                    ts,
                ));
            }
        } else {
            unresolved_supertypes.push((child, parent_name, "extends"));
        }
    }

    ExtractedFileGraph {
        relative_path: norm_path,
        manifest: None,
        nodes,
        edges,
        imports,
        unresolved_calls: Vec::new(),
        unresolved_supertypes,
    }
}

/// Resolve cross-file `imports`, supertype (`inherits`/`extends`/`implements`), and `calls`
/// edges across the global workspace node table without creating ambiguous false links.
pub fn resolve_workspace_cross_file_edges(
    all_nodes: &BTreeMap<u128, HyperNode>,
    extracted_files: &[ExtractedFileGraph],
    now_ms: u64,
) -> Vec<HyperEdge> {
    if extracted_files.is_empty() || all_nodes.is_empty() {
        return Vec::new();
    }
    let ts = now_ms.max(1);
    let incremental_filter = extracted_files.len() <= 16;
    let mut wanted_files: HashSet<String> = HashSet::new();
    let mut wanted_symbols: HashSet<&str> = HashSet::new();
    if incremental_filter {
        for file in extracted_files {
            for (_, target) in &file.imports {
                let tail = target
                    .rsplit([':', '.', '/'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(".rs")
                    .trim_end_matches(".py")
                    .trim_end_matches(".ts")
                    .trim_end_matches(".js");
                if !tail.is_empty() {
                    wanted_files.insert(tail.to_string());
                }
                let dotted = target.replace("::", ".").replace('/', ".");
                if !dotted.is_empty() {
                    wanted_files.insert(dotted);
                }
            }
            for (_, base_name, _) in &file.unresolved_supertypes {
                wanted_symbols.insert(base_name.as_str());
            }
            for (_, callee_name) in &file.unresolved_calls {
                if callee_name.len() >= 3 {
                    wanted_symbols.insert(callee_name.as_str());
                }
            }
        }
        if wanted_files.is_empty() && wanted_symbols.is_empty() {
            return Vec::new();
        }
    }

    let mut file_by_stem: HashMap<String, Vec<u128>> = HashMap::new();
    let mut symbol_by_name: HashMap<String, Vec<(u128, String)>> = HashMap::new();
    for node in all_nodes.values() {
        match node.kind {
            HyperNodeKind::File => {
                if incremental_filter && wanted_files.is_empty() {
                    continue;
                }
                if let Some(sf) = node.normalized_source_file() {
                    let stem = Path::new(&sf)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let stem_inserted = !stem.is_empty()
                        && stem != "mod"
                        && stem != "__init__"
                        && stem != "index"
                        && (!incremental_filter || wanted_files.contains(stem));
                    if stem_inserted {
                        file_by_stem
                            .entry(stem.to_string())
                            .or_default()
                            .push(node.node_id);
                    }
                    let mod_key = sf
                        .trim_end_matches(".rs")
                        .trim_end_matches(".py")
                        .trim_end_matches(".ts")
                        .trim_end_matches(".tsx")
                        .trim_end_matches(".js")
                        .trim_end_matches(".jsx")
                        .replace('/', ".");
                    if !mod_key.is_empty()
                        && (!stem_inserted || mod_key != stem)
                        && (!incremental_filter || wanted_files.contains(&mod_key))
                    {
                        file_by_stem.entry(mod_key).or_default().push(node.node_id);
                    }
                }
            }
            HyperNodeKind::Symbol => {
                if incremental_filter && wanted_symbols.is_empty() {
                    continue;
                }
                let full_wanted =
                    !incremental_filter || wanted_symbols.contains(node.label.as_str());
                let short_opt = node
                    .label
                    .rsplit("::")
                    .next()
                    .and_then(|s| s.rsplit('.').next())
                    .filter(|s| *s != node.label);
                let short_wanted = short_opt
                    .is_some_and(|short| !incremental_filter || wanted_symbols.contains(short));
                if !full_wanted && !short_wanted {
                    continue;
                }
                let sf = node.normalized_source_file().unwrap_or_default();
                if full_wanted {
                    symbol_by_name
                        .entry(node.label.clone())
                        .or_default()
                        .push((node.node_id, sf.clone()));
                }
                if short_wanted && let Some(short) = short_opt {
                    symbol_by_name
                        .entry(short.to_string())
                        .or_default()
                        .push((node.node_id, sf));
                }
            }
            _ => {}
        }
    }

    resolve_cross_file_edges_from_tables(&file_by_stem, &symbol_by_name, extracted_files, ts)
}

fn resolve_cross_file_edges_from_tables(
    file_by_stem: &HashMap<String, Vec<u128>>,
    symbol_by_name: &HashMap<String, Vec<(u128, String)>>,
    extracted_files: &[ExtractedFileGraph],
    ts: u64,
) -> Vec<HyperEdge> {
    let mut resolved: Vec<HyperEdge> = Vec::new();
    let mut seen: HashSet<(u128, &'static str, u128)> = HashSet::new();
    for file in extracted_files {
        let mut imported_stems: HashSet<String> = HashSet::new();
        for (file_nid, target) in &file.imports {
            let tail = target
                .rsplit([':', '.', '/'])
                .next()
                .unwrap_or("")
                .trim_end_matches(".rs")
                .trim_end_matches(".py")
                .trim_end_matches(".ts")
                .trim_end_matches(".js");
            if !tail.is_empty() {
                imported_stems.insert(tail.to_string());
            }
            let dotted = target.replace("::", ".").replace('/', ".");
            if let Some(cands) = file_by_stem.get(&dotted).or_else(|| file_by_stem.get(tail))
                && cands.len() == 1
            {
                let dst = cands[0];
                if *file_nid != dst && seen.insert((*file_nid, "imports", dst)) {
                    resolved.push(HyperEdge::binary(
                        stable_edge_id(*file_nid, "imports", dst),
                        *file_nid,
                        dst,
                        "imports",
                        EdgeProvenance::Extracted,
                        0.95,
                        0.85,
                        ts,
                    ));
                }
            }
        }

        let pick_symbol = |name: &str, own_file: &str| -> Option<u128> {
            let cands = symbol_by_name.get(name)?;
            let external: Vec<&(u128, String)> =
                cands.iter().filter(|(_, sf)| sf != own_file).collect();
            if external.len() == 1 {
                return Some(external[0].0);
            }
            if external.len() > 1 && !imported_stems.is_empty() {
                let imported_matches: Vec<u128> = external
                    .iter()
                    .filter(|(_, sf)| {
                        imported_stems.contains(name)
                            || Path::new(sf)
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .is_some_and(|st| imported_stems.contains(st))
                    })
                    .map(|(id, _)| *id)
                    .collect();
                if imported_matches.len() == 1 {
                    return Some(imported_matches[0]);
                }
            }
            None
        };

        for (child_id, base_name, rel) in &file.unresolved_supertypes {
            if let Some(parent_id) = pick_symbol(base_name, &file.relative_path)
                && *child_id != parent_id
                && seen.insert((*child_id, *rel, parent_id))
            {
                resolved.push(HyperEdge::binary(
                    stable_edge_id(*child_id, rel, parent_id),
                    *child_id,
                    parent_id,
                    *rel,
                    EdgeProvenance::Extracted,
                    0.95,
                    1.0,
                    ts,
                ));
            }
        }

        for (caller_id, callee_name) in &file.unresolved_calls {
            if callee_name.len() < 3 {
                continue;
            }
            if let Some(callee_id) = pick_symbol(callee_name, &file.relative_path)
                && *caller_id != callee_id
                && seen.insert((*caller_id, "calls", callee_id))
            {
                resolved.push(HyperEdge::binary(
                    stable_edge_id(*caller_id, "calls", callee_id),
                    *caller_id,
                    callee_id,
                    "calls",
                    EdgeProvenance::Inferred,
                    0.85,
                    0.8,
                    ts,
                ));
            }
        }
    }
    resolved
}

/// Resolve cross-file edges in O(|wanted|) for small incremental batches using
/// `MemoryHypergraph`'s secondary symbol/file lookup indexes.
pub fn resolve_workspace_cross_file_edges_for_graph(
    graph: &MemoryHypergraph,
    extracted_files: &[ExtractedFileGraph],
    now_ms: u64,
) -> Vec<HyperEdge> {
    if extracted_files.is_empty() || graph.node_count() == 0 {
        return Vec::new();
    }
    if extracted_files.len() > 16 || !graph.has_indexes() {
        return resolve_workspace_cross_file_edges(graph.nodes(), extracted_files, now_ms);
    }
    let ts = now_ms.max(1);
    let mut wanted_files: HashSet<String> = HashSet::new();
    let mut wanted_symbols: HashSet<&str> = HashSet::new();
    for file in extracted_files {
        for (_, target) in &file.imports {
            let tail = target
                .rsplit([':', '.', '/'])
                .next()
                .unwrap_or("")
                .trim_end_matches(".rs")
                .trim_end_matches(".py")
                .trim_end_matches(".ts")
                .trim_end_matches(".js");
            if !tail.is_empty() {
                wanted_files.insert(tail.to_string());
            }
            let dotted = target.replace("::", ".").replace('/', ".");
            if !dotted.is_empty() {
                wanted_files.insert(dotted);
            }
        }
        for (_, base_name, _) in &file.unresolved_supertypes {
            wanted_symbols.insert(base_name.as_str());
        }
        for (_, callee_name) in &file.unresolved_calls {
            if callee_name.len() >= 3 {
                wanted_symbols.insert(callee_name.as_str());
            }
        }
    }
    if wanted_files.is_empty() && wanted_symbols.is_empty() {
        return Vec::new();
    }

    let mut file_by_stem: HashMap<String, Vec<u128>> = HashMap::with_capacity(wanted_files.len());
    for key in &wanted_files {
        if let Some(ids) = graph.file_ids_by_key(key)
            && !ids.is_empty()
        {
            file_by_stem.insert(key.clone(), ids.to_vec());
        }
    }
    let mut symbol_by_name: HashMap<String, Vec<(u128, String)>> =
        HashMap::with_capacity(wanted_symbols.len());
    for &sym in &wanted_symbols {
        if let Some(ids) = graph.symbol_ids_by_name(sym)
            && !ids.is_empty()
        {
            let mut entries = Vec::with_capacity(ids.len());
            for &nid in ids {
                if let Some(node) = graph.get_node(nid) {
                    entries.push((nid, node.normalized_source_file().unwrap_or_default()));
                }
            }
            if !entries.is_empty() {
                symbol_by_name.insert(sym.to_string(), entries);
            }
        }
    }
    resolve_cross_file_edges_from_tables(&file_by_stem, &symbol_by_name, extracted_files, ts)
}

#[cfg(windows)]
fn is_symlink_or_dir_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink()
        || (meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
}

#[cfg(not(windows))]
fn is_symlink_or_dir_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn strip_windows_drive_verbatim(unified: &str) -> &str {
    if let Some(rest) = unified.strip_prefix("//?/") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/'
        {
            return rest;
        }
    }
    unified
}

#[cfg(windows)]
fn strip_root_case_insensitive_windows(raw: &str, root: &Path) -> Option<String> {
    let cand_u = raw.replace('\\', "/");
    let root_u = root.to_string_lossy().replace('\\', "/");
    let cand_clean = strip_windows_drive_verbatim(&cand_u);
    let root_clean = strip_windows_drive_verbatim(&root_u);
    let cand_segs: Vec<&str> = cand_clean.split('/').filter(|s| !s.is_empty()).collect();
    let root_segs: Vec<&str> = root_clean.split('/').filter(|s| !s.is_empty()).collect();
    if root_segs.is_empty() || cand_segs.len() <= root_segs.len() {
        return None;
    }
    if !root_segs
        .iter()
        .zip(cand_segs.iter())
        .all(|(r, c)| r.eq_ignore_ascii_case(c))
    {
        return None;
    }
    let tail = &cand_segs[root_segs.len()..];
    if tail.contains(&"..") {
        return None;
    }
    Some(normalize_repo_relative_path(&tail.join("/")))
}

fn validate_rel_segments(rel_str: &str) -> bool {
    if rel_str.is_empty() {
        return false;
    }
    for seg in rel_str.split('/') {
        if seg.is_empty()
            || seg == ".."
            || seg.contains(':')
            || DEFAULT_IGNORED_DIRS
                .iter()
                .any(|&ign| ign.eq_ignore_ascii_case(seg))
        {
            return false;
        }
    }
    true
}

fn resolve_targeted_rel_path(
    workspace_root: &Path,
    canon_root: &mut Option<std::path::PathBuf>,
    previous_manifest: &BTreeMap<String, FileManifestEntry>,
    raw: &str,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let p = Path::new(trimmed);
    let rel_str = if p.is_absolute() {
        if let Ok(stripped) = p.strip_prefix(workspace_root) {
            normalize_repo_relative_path(&stripped.to_string_lossy())
        } else {
            let croot = canon_root
                .get_or_insert_with(|| {
                    fs::canonicalize(workspace_root)
                        .unwrap_or_else(|_| workspace_root.to_path_buf())
                })
                .as_path();
            if let Ok(stripped) = p.strip_prefix(croot) {
                normalize_repo_relative_path(&stripped.to_string_lossy())
            } else {
                #[cfg(windows)]
                {
                    strip_root_case_insensitive_windows(trimmed, workspace_root)
                        .or_else(|| strip_root_case_insensitive_windows(trimmed, croot))?
                }
                #[cfg(not(windows))]
                {
                    return None;
                }
            }
        }
    } else {
        let drive_prefix = trimmed.as_bytes().get(1) == Some(&b':')
            && trimmed
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic);
        if drive_prefix || trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return None;
        }
        normalize_repo_relative_path(trimmed)
    };
    if !validate_rel_segments(&rel_str) {
        return None;
    }
    // Reject any symlink or directory reparse point component beneath workspace_root
    let mut probe = workspace_root.to_path_buf();
    let mut leaf_exists = false;
    let segments: Vec<&str> = rel_str.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        probe.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&probe) {
            if is_symlink_or_dir_reparse(&meta) {
                return None;
            }
            if idx + 1 == segments.len() {
                leaf_exists = true;
            }
        }
    }
    if leaf_exists {
        let croot = canon_root.get_or_insert_with(|| {
            fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf())
        });
        let canon_file = fs::canonicalize(&probe).ok()?;
        let stripped = canon_file.strip_prefix(croot).ok()?;
        let canon_rel = normalize_repo_relative_path(&stripped.to_string_lossy());
        if !validate_rel_segments(&canon_rel) {
            return None;
        }
        return Some(canon_rel);
    }
    if previous_manifest.contains_key(&rel_str) {
        return Some(rel_str);
    }
    #[cfg(windows)]
    if let Some(existing_key) = previous_manifest
        .keys()
        .find(|k| k.eq_ignore_ascii_case(&rel_str))
    {
        return Some(existing_key.clone());
    }
    Some(rel_str)
}

/// Incrementally walk `workspace_root` (when `changed_paths` is `None`) or inspect ONLY
/// `changed_paths` (when `Some`), skipping excluded directories before I/O and using
/// `(mtime_ns, size_bytes, blake3, extractor_ver)` to avoid reparsing unchanged files.
pub fn extract_workspace_incremental_with_paths(
    workspace_root: &Path,
    previous_manifest: &BTreeMap<String, FileManifestEntry>,
    exclude_patterns: &[String],
    changed_paths: Option<&[String]>,
    now_ms: u64,
) -> (
    Vec<ExtractedFileGraph>,
    Vec<String>,
    BTreeMap<String, FileManifestEntry>,
    WorkspaceExtractReport,
) {
    if let Some(targets) = changed_paths {
        let mut report = WorkspaceExtractReport::default();
        let mut updated_files = Vec::new();
        let mut removed_files = Vec::new();
        let mut next_manifest = previous_manifest.clone();
        let mut canon_root = None;
        let mut unique_rels: BTreeSet<String> = BTreeSet::new();
        for raw in targets {
            if let Some(rel_str) =
                resolve_targeted_rel_path(workspace_root, &mut canon_root, previous_manifest, raw)
                && !path_matches_exclude(&rel_str, exclude_patterns)
            {
                unique_rels.insert(rel_str);
            }
        }
        for rel_str in unique_rels {
            let path = workspace_root.join(&rel_str);
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "rs" | "py" | "ts" | "tsx" | "js" | "jsx") {
                if next_manifest.remove(&rel_str).is_some() {
                    removed_files.push(rel_str);
                }
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                if next_manifest.remove(&rel_str).is_some() {
                    removed_files.push(rel_str);
                }
                continue;
            };
            if is_symlink_or_dir_reparse(&meta) || !meta.is_file() {
                if next_manifest.remove(&rel_str).is_some() {
                    removed_files.push(rel_str);
                }
                continue;
            }
            report.files_scanned += 1;
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                if next_manifest.remove(&rel_str).is_some() {
                    removed_files.push(rel_str);
                }
                continue;
            }
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            let size_bytes = meta.len();

            if let Some(prev) = previous_manifest.get(&rel_str)
                && prev.mtime_ns == mtime_ns
                && prev.size_bytes == size_bytes
                && prev.extractor_ver == AST_EXTRACTOR_VERSION
            {
                report.files_cached += 1;
                continue;
            }

            let Some(bytes) = read_source_file_nofollow(&path) else {
                if next_manifest.remove(&rel_str).is_some() {
                    removed_files.push(rel_str);
                }
                continue;
            };
            let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
            let manifest_entry = FileManifestEntry {
                relative_path: rel_str.clone(),
                mtime_ns,
                size_bytes,
                blake3_hex: blake3_hex.clone(),
                extractor_ver: AST_EXTRACTOR_VERSION,
            };
            if let Some(prev) = previous_manifest.get(&rel_str)
                && prev.blake3_hex == blake3_hex
                && prev.extractor_ver == AST_EXTRACTOR_VERSION
            {
                next_manifest.insert(rel_str, manifest_entry);
                report.files_cached += 1;
                continue;
            }

            let source = String::from_utf8_lossy(&bytes);
            let mut extracted = match ext.as_str() {
                "rs" => extract_rust_source(&rel_str, &source, now_ms),
                "py" => extract_python_source(&rel_str, &source, now_ms),
                _ => extract_ts_js_source(&rel_str, &source, now_ms),
            };
            report.files_reindexed += 1;
            report.nodes_extracted += extracted.nodes.len();
            report.edges_extracted += extracted.edges.len();
            extracted.manifest = Some(manifest_entry.clone());
            next_manifest.insert(rel_str, manifest_entry);
            updated_files.push(extracted);
        }
        report.files_removed = removed_files.len();
        return (updated_files, removed_files, next_manifest, report);
    }

    let mut report = WorkspaceExtractReport::default();
    let mut updated_files = Vec::new();
    let mut next_manifest: BTreeMap<String, FileManifestEntry> = BTreeMap::new();
    let mut stack = vec![workspace_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let Ok(rel) = path.strip_prefix(workspace_root) else {
                continue;
            };
            let rel_str = normalize_repo_relative_path(&rel.to_string_lossy());
            if rel_str.is_empty() || path_matches_exclude(&rel_str, exclude_patterns) {
                continue;
            }
            if ft.is_dir() {
                let name = entry.file_name();
                if DEFAULT_IGNORED_DIRS
                    .iter()
                    .any(|&ign| ign.eq_ignore_ascii_case(&name.to_string_lossy()))
                {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "rs" | "py" | "ts" | "tsx" | "js" | "jsx") {
                continue;
            }
            report.files_scanned += 1;
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                continue;
            }
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            let size_bytes = meta.len();

            if let Some(prev) = previous_manifest.get(&rel_str)
                && prev.mtime_ns == mtime_ns
                && prev.size_bytes == size_bytes
                && prev.extractor_ver == AST_EXTRACTOR_VERSION
            {
                next_manifest.insert(rel_str, prev.clone());
                report.files_cached += 1;
                continue;
            }

            let Some(bytes) = read_source_file_nofollow(&path) else {
                continue;
            };
            let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
            let manifest_entry = FileManifestEntry {
                relative_path: rel_str.clone(),
                mtime_ns,
                size_bytes,
                blake3_hex: blake3_hex.clone(),
                extractor_ver: AST_EXTRACTOR_VERSION,
            };
            if let Some(prev) = previous_manifest.get(&rel_str)
                && prev.blake3_hex == blake3_hex
                && prev.extractor_ver == AST_EXTRACTOR_VERSION
            {
                next_manifest.insert(rel_str, manifest_entry);
                report.files_cached += 1;
                continue;
            }

            let source = String::from_utf8_lossy(&bytes);
            let mut extracted = match ext.as_str() {
                "rs" => extract_rust_source(&rel_str, &source, now_ms),
                "py" => extract_python_source(&rel_str, &source, now_ms),
                _ => extract_ts_js_source(&rel_str, &source, now_ms),
            };
            report.files_reindexed += 1;
            report.nodes_extracted += extracted.nodes.len();
            report.edges_extracted += extracted.edges.len();
            extracted.manifest = Some(manifest_entry.clone());
            next_manifest.insert(rel_str, manifest_entry);
            updated_files.push(extracted);
        }
    }

    let removed_files: Vec<String> = previous_manifest
        .keys()
        .filter(|path| !next_manifest.contains_key(*path))
        .cloned()
        .collect();
    report.files_removed = removed_files.len();

    (updated_files, removed_files, next_manifest, report)
}

/// Incrementally walk `workspace_root`, skipping excluded directories before I/O,
/// using `(mtime_ns, size_bytes, blake3, extractor_ver)` to avoid reparsing unchanged files.
pub fn extract_workspace_incremental(
    workspace_root: &Path,
    previous_manifest: &BTreeMap<String, FileManifestEntry>,
    exclude_patterns: &[String],
    now_ms: u64,
) -> (
    Vec<ExtractedFileGraph>,
    Vec<String>,
    BTreeMap<String, FileManifestEntry>,
    WorkspaceExtractReport,
) {
    extract_workspace_incremental_with_paths(
        workspace_root,
        previous_manifest,
        exclude_patterns,
        None,
        now_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rust_syn_and_python_extractors_capture_supertypes_methods_calls_and_incremental_cache() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        let tests_dir = dir.path().join("tests");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&tests_dir).unwrap();

        fs::write(
            src.join("engine.rs"),
            r#"
            pub trait Evaluator {
                fn score(&self) -> f64;
            }
            pub struct FastEngine;
            impl Evaluator for FastEngine {
                fn score(&self) -> f64 {
                    helper_calc()
                }
            }
            fn helper_calc() -> f64 { 1.0 }
            "#,
        )
        .unwrap();
        fs::write(
            src.join("service.py"),
            r#"
class BaseAuth:
    def verify(self):
        return True

class OAuthClient(BaseAuth):
    def verify(self):
        return helper_check()

def helper_check():
    return True
"#,
        )
        .unwrap();
        fs::write(tests_dir.join("test_noise.py"), "def test_skip(): pass\n").unwrap();

        let excludes = vec!["tests/".to_string()];
        let (updated, removed, manifest, report) = extract_workspace_incremental(
            dir.path(),
            &BTreeMap::new(),
            &excludes,
            1_750_000_000_000,
        );
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.files_reindexed, 2);
        assert_eq!(report.files_cached, 0);
        assert!(removed.is_empty());

        let rs_file = updated
            .iter()
            .find(|f| f.relative_path == "src/engine.rs")
            .unwrap();
        assert!(rs_file.edges.iter().any(|e| e.relation == "implements"));
        assert!(rs_file.edges.iter().any(|e| e.relation == "has_method"));
        assert!(rs_file.edges.iter().any(|e| e.relation == "calls"));

        let py_file = updated
            .iter()
            .find(|f| f.relative_path == "src/service.py")
            .unwrap();
        assert!(py_file.edges.iter().any(|e| e.relation == "inherits"));
        assert!(py_file.edges.iter().any(|e| e.relation == "has_method"));
        assert!(py_file.edges.iter().any(|e| e.relation == "calls"));

        // Second pass with unchanged files hits 100% stat cache
        let (updated2, removed2, _, report2) =
            extract_workspace_incremental(dir.path(), &manifest, &excludes, 1_750_000_000_001);
        assert!(updated2.is_empty());
        assert!(removed2.is_empty());
        assert_eq!(report2.files_cached, 2);
        assert_eq!(report2.files_reindexed, 0);
    }

    #[test]
    fn root_level_file_imports_match_between_full_and_incremental_resolution() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        fs::write(
            ws.join("core_util.py"),
            "def shared_util():\n    return 1\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer.py"),
            "import core_util\ndef run():\n    return core_util.shared_util()\n",
        )
        .unwrap();
        for i in 0..16 {
            fs::write(
                ws.join(format!("filler_{i:02}.py")),
                format!("def f_{i}():\n    return {i}\n"),
            )
            .unwrap();
        }
        let (updated, _, _, _) = extract_workspace_incremental(ws, &BTreeMap::new(), &[], 100);
        assert!(updated.len() > 16);
        let mut graph = MemoryHypergraph::new();
        for f in &updated {
            for n in &f.nodes {
                graph.upsert_node(n.clone()).unwrap();
            }
        }
        let full_edges = resolve_workspace_cross_file_edges(graph.nodes(), &updated, 100);
        let consumer_only: Vec<ExtractedFileGraph> = updated
            .iter()
            .filter(|f| f.relative_path == "consumer.py")
            .cloned()
            .collect();
        let inc_edges = resolve_workspace_cross_file_edges_for_graph(&graph, &consumer_only, 100);
        let full_imports: Vec<u128> = full_edges
            .iter()
            .filter(|e| e.relation == "imports")
            .map(|e| e.hyperedge_id)
            .collect();
        let inc_imports: Vec<u128> = inc_edges
            .iter()
            .filter(|e| e.relation == "imports")
            .map(|e| e.hyperedge_id)
            .collect();
        assert_eq!(full_imports.len(), 1);
        assert_eq!(full_imports, inc_imports);
    }

    #[cfg(windows)]
    #[test]
    fn targeted_sync_normalizes_windows_mixed_case_and_mixed_parent_absolute_paths() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("pkg")).unwrap();
        fs::write(
            ws.join("pkg/auth.py"),
            "def verify_alpha():\n    return 1\n",
        )
        .unwrap();
        let (_, _, manifest1, rep1) =
            extract_workspace_incremental(&ws, &BTreeMap::new(), &[], 100);
        assert_eq!(rep1.files_reindexed, 1);
        assert!(manifest1.contains_key("pkg/auth.py"));

        // Edit via mixed-case relative path -> must resolve to canonical "pkg/auth.py" (no duplicates!)
        fs::write(
            ws.join("pkg/auth.py"),
            "def verify_alpha():\n    return 2\ndef extra_sym():\n    return 3\n",
        )
        .unwrap();
        let (upd2, rem2, manifest2, rep2) = extract_workspace_incremental_with_paths(
            &ws,
            &manifest1,
            &[],
            Some(&["PKG\\Auth.py".to_string()]),
            200,
        );
        assert_eq!(rep2.files_reindexed, 1);
        assert!(rem2.is_empty());
        assert_eq!(upd2.len(), 1);
        assert_eq!(upd2[0].relative_path, "pkg/auth.py");
        assert_eq!(manifest2.len(), 1);
        assert!(manifest2.contains_key("pkg/auth.py"));

        // Edit via absolute path with mixed-case ancestor dir
        fs::write(
            ws.join("pkg/auth.py"),
            "def verify_alpha():\n    return 4\n",
        )
        .unwrap();
        let abs_mixed = ws
            .join("pkg/auth.py")
            .to_string_lossy()
            .replace("\\ws\\", "\\WS\\");
        let (upd3, _, manifest3, rep3) =
            extract_workspace_incremental_with_paths(&ws, &manifest2, &[], Some(&[abs_mixed]), 300);
        assert_eq!(rep3.files_reindexed, 1);
        assert_eq!(upd3[0].relative_path, "pkg/auth.py");
        assert_eq!(manifest3.len(), 1);

        // Delete file and notify via mixed-case path -> removes canonical "pkg/auth.py"
        fs::remove_file(ws.join("pkg/auth.py")).unwrap();
        let (upd4, rem4, manifest4, rep4) = extract_workspace_incremental_with_paths(
            &ws,
            &manifest3,
            &[],
            Some(&["PKG/AUTH.PY".to_string()]),
            400,
        );
        assert!(upd4.is_empty());
        assert_eq!(rep4.files_removed, 1);
        assert_eq!(rem4, vec!["pkg/auth.py".to_string()]);
        assert!(manifest4.is_empty());
    }
}
