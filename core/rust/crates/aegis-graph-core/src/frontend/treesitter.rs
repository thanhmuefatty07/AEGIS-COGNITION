//! Tier-1 in-process C-ABI `tree-sitter` extractors + structural fallbacks.

use crate::model::{
    ExtractedCallSite, ExtractedExport, ExtractedFile, ExtractedImport, ExtractedImportBinding,
    ExtractedLiteralRef, ExtractedLocalAlias, ExtractedSeamMarker, ExtractedSymbol,
    ImportBindingKind, Lang, SeamMarkerKind, SeamRole, SymKind, sym_flags,
};
use std::cell::RefCell;
use std::collections::BTreeSet;
use tree_sitter::{Language, Node, Parser};
use xxhash_rust::xxh3::xxh3_64_with_seed;

thread_local! {
    static THREAD_PARSER: RefCell<(Option<Lang>, Parser)> = RefCell::new((None, Parser::new()));
}

fn ts_language(lang: Lang) -> Option<Language> {
    match lang {
        Lang::Python => Some(tree_sitter_python::LANGUAGE.into()),
        Lang::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        Lang::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        Lang::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        Lang::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        Lang::Go => Some(tree_sitter_go::LANGUAGE.into()),
        Lang::C => Some(tree_sitter_c::LANGUAGE.into()),
        Lang::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        Lang::Java => Some(tree_sitter_java::LANGUAGE.into()),
        Lang::CSharp => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        Lang::Json => Some(tree_sitter_json::LANGUAGE.into()),
        Lang::Bash => Some(tree_sitter_bash::LANGUAGE.into()),
        Lang::Ruby => Some(tree_sitter_ruby::LANGUAGE.into()),
        Lang::Php => Some(tree_sitter_php::LANGUAGE_PHP.into()),
        _ => None,
    }
}

/// Extract AST symbols, imports, calls, seam markers, and `@surf:*` hints from one file.
pub fn extract_file(
    rel_path: &str,
    lang: Lang,
    blake3_hash: [u8; 32],
    text: &str,
) -> ExtractedFile {
    let line_count = text.lines().count().max(1) as u32;
    let is_test_file = is_likely_test_path(rel_path);
    let file_ast_hash = xxh3_64_with_seed(text.as_bytes(), 0xAE61_5001);

    let mut ctx = ParseCtx::new(
        rel_path,
        lang,
        blake3_hash,
        text,
        line_count,
        is_test_file,
        file_ast_hash,
    );

    if let Some(ts_lang) = ts_language(lang) {
        let parsed = THREAD_PARSER.with(|cell| {
            let mut guard = cell.borrow_mut();
            if guard.0 != Some(lang) {
                if guard.1.set_language(&ts_lang).is_err() {
                    return None;
                }
                guard.0 = Some(lang);
            }
            guard.1.parse(text, None)
        });
        if let Some(tree) = parsed {
            let root = tree.root_node();
            match lang {
                Lang::Python => walk_python(&mut ctx, root),
                Lang::Rust => walk_rust(&mut ctx, root, false),
                Lang::TypeScript | Lang::Tsx | Lang::JavaScript => {
                    walk_js_ts(&mut ctx, root, false)
                }
                Lang::Go => walk_go(&mut ctx, root),
                Lang::C | Lang::Cpp => walk_c_cpp(&mut ctx, root, false),
                Lang::Java | Lang::CSharp => walk_java_cs(&mut ctx, root),
                Lang::Ruby => walk_ruby(&mut ctx, root),
                Lang::Php => walk_php(&mut ctx, root),
                Lang::Bash => walk_bash(&mut ctx, root),
                Lang::Json => walk_json(&mut ctx, root),
                _ => {}
            }
            return ctx.file;
        }
    }

    extract_structural_fallback(&mut ctx);
    ctx.file
}

fn is_likely_test_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.contains("__tests__/")
        || filename.starts_with("test_")
        || filename.ends_with("_test.py")
        || filename.ends_with("_test.rs")
        || filename.ends_with("_test.go")
        || filename.ends_with(".test.ts")
        || filename.ends_with(".test.tsx")
        || filename.ends_with(".test.js")
        || filename.ends_with(".test.jsx")
        || filename.ends_with(".test.mjs")
        || filename.ends_with(".test.cjs")
        || filename.ends_with(".spec.ts")
        || filename.ends_with(".spec.tsx")
        || filename.ends_with(".spec.js")
        || filename.ends_with(".spec.jsx")
        || filename.ends_with(".spec.mjs")
        || filename.ends_with(".spec.cjs")
}

struct ParseCtx<'a> {
    source: &'a str,
    bytes: &'a [u8],
    file: ExtractedFile,
    scope_stack: Vec<usize>,
    class_stack: Vec<usize>,
}

impl<'a> ParseCtx<'a> {
    fn new(
        rel_path: &str,
        lang: Lang,
        blake3_hash: [u8; 32],
        source: &'a str,
        line_count: u32,
        is_test_file: bool,
        file_ast_hash: u64,
    ) -> Self {
        let file_sym = ExtractedSymbol {
            local_idx: 0,
            parent_local_idx: None,
            name: rel_path.rsplit('/').next().unwrap_or(rel_path).to_owned(),
            qualname: rel_path.to_owned(),
            signature: rel_path.to_owned(),
            start_line: 1,
            end_line: line_count,
            kind: SymKind::File,
            lang,
            flags: if is_test_file { sym_flags::IS_TEST } else { 0 },
            ast_hash: file_ast_hash,
            base_names: Vec::new(),
            surface_hints: Vec::new(),
        };
        Self {
            source,
            bytes: source.as_bytes(),
            file: ExtractedFile {
                rel_path: rel_path.to_owned(),
                lang,
                blake3_hash,
                line_count,
                is_test_file,
                symbols: vec![file_sym],
                imports: Vec::new(),
                exports: Vec::new(),
                local_aliases: Vec::new(),
                calls: Vec::new(),
                seams: Vec::new(),
                literal_refs: Vec::new(),
            },
            scope_stack: vec![0],
            class_stack: Vec::new(),
        }
    }

    fn text(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.bytes).unwrap_or("")
    }

    fn field_text(&self, node: Node<'_>, field: &str) -> Option<&str> {
        node.child_by_field_name(field).map(|n| self.text(n))
    }

    fn current_scope(&self) -> usize {
        *self.scope_stack.last().unwrap_or(&0)
    }

    fn current_class(&self) -> Option<usize> {
        self.class_stack.last().copied()
    }

    #[allow(clippy::too_many_arguments)]
    fn push_symbol(
        &mut self,
        node: Node<'_>,
        name: String,
        kind: SymKind,
        signature: String,
        parent_local_idx: Option<usize>,
        flags: u16,
        base_names: Vec<String>,
    ) -> usize {
        let idx = self.file.symbols.len();
        let qualname = if let Some(p_idx) = parent_local_idx {
            let p_name = &self.file.symbols[p_idx].qualname;
            let sep = match self.file.lang {
                Lang::Rust | Lang::Cpp | Lang::Php => "::",
                _ => ".",
            };
            format!("{p_name}{sep}{name}")
        } else {
            name.clone()
        };
        let raw_text = self.text(node);
        let ast_hash = xxh3_64_with_seed(raw_text.as_bytes(), 0xAE61_5A57 ^ (idx as u64));
        let start_line = node.start_position().row as u32 + 1;
        let end_line = (node.end_position().row as u32 + 1).max(start_line);
        self.file.symbols.push(ExtractedSymbol {
            local_idx: idx,
            parent_local_idx,
            name,
            qualname,
            signature: compact_sig(&signature),
            start_line,
            end_line,
            kind,
            lang: self.file.lang,
            flags,
            ast_hash,
            base_names,
            surface_hints: Vec::new(),
        });
        idx
    }

    fn push_call(
        &mut self,
        callee_name: String,
        receiver_hint: Option<String>,
        line: u32,
        is_self: bool,
    ) {
        if callee_name.is_empty() {
            return;
        }
        let caller_local_idx = self.current_scope();
        // Record security surface hints on the enclosing symbol for high-risk sinks
        let lower_callee = callee_name.to_ascii_lowercase();
        let lower_recv = receiver_hint.as_deref().unwrap_or("").to_ascii_lowercase();
        if matches!(
            lower_recv.as_str(),
            "subprocess" | "command" | "std::process::command"
        ) || matches!(
            lower_callee.as_str(),
            "system" | "popen" | "exec" | "eval" | "spawn"
        ) {
            self.add_surface_flag(caller_local_idx, sym_flags::PROCESS_EXEC);
        }
        if lower_recv.contains("sqlite")
            || matches!(
                lower_callee.as_str(),
                "execute" | "executemany" | "query" | "query_row"
            )
        {
            self.add_surface_flag(caller_local_idx, sym_flags::FS_IO);
        }
        if matches!(
            lower_recv.as_str(),
            "hashlib" | "hmac" | "blake3" | "ed25519" | "ring"
        ) || lower_callee.contains("verify_sig")
            || lower_callee.contains("decrypt")
            || lower_callee.contains("encrypt")
        {
            self.add_surface_flag(caller_local_idx, sym_flags::CRYPTO_AUTH);
        }
        self.file.calls.push(ExtractedCallSite {
            caller_local_idx,
            callee_name,
            receiver_hint,
            line,
            is_self_or_this: is_self,
        });
    }

    fn add_surface_flag(&mut self, sym_idx: usize, flag: u16) {
        if let Some(sym) = self.file.symbols.get_mut(sym_idx) {
            sym.flags |= flag;
        }
    }

    fn push_literal_ref(&mut self, ident: &str, line: u32) {
        let clean = ident.trim();
        if clean.len() < 5
            || matches!(
                clean,
                "self"
                    | "Self"
                    | "this"
                    | "true"
                    | "false"
                    | "None"
                    | "Some"
                    | "super"
                    | "crate"
                    | "async"
                    | "await"
                    | "return"
            )
        {
            return;
        }
        let caller_local_idx = self.current_scope();
        if caller_local_idx == 0 {
            return;
        }
        self.file.literal_refs.push(ExtractedLiteralRef {
            caller_local_idx,
            ident: clean.to_owned(),
            line,
        });
    }

    fn collect_arg_literal_refs(
        &mut self,
        container: Node<'_>,
        line: u32,
        member_kind: &str,
        member_field: &str,
    ) {
        let mut collected: Vec<String> = Vec::new();
        let mut cursor = container.walk();
        for arg in container.named_children(&mut cursor) {
            if arg.kind() == "identifier" {
                collected.push(self.text(arg).to_owned());
            } else if arg.kind() == member_kind
                && let Some(prop) = self.field_text(arg, member_field)
            {
                collected.push(prop.to_owned());
            }
        }
        for ident in collected {
            self.push_literal_ref(&ident, line);
        }
    }

    fn push_seam(
        &mut self,
        kind: SeamMarkerKind,
        key: String,
        owner_local_idx: usize,
        role: SeamRole,
        line: u32,
    ) {
        let cleaned = key
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
            .to_owned();
        if cleaned.is_empty() {
            return;
        }
        let flag = match kind {
            SeamMarkerKind::Pyo3 => sym_flags::PYO3_EXPORT,
            SeamMarkerKind::TauriCmd => sym_flags::TAURI_CMD,
            SeamMarkerKind::RpcMethod => sym_flags::RPC_HANDLER,
            SeamMarkerKind::McpTool => sym_flags::MCP_TOOL,
            SeamMarkerKind::HttpRoute => sym_flags::HTTP_ROUTE,
            SeamMarkerKind::ExternC => sym_flags::FFI_EXTERN,
            SeamMarkerKind::SqlTable => sym_flags::SQL_ENTITY,
        };
        if role == SeamRole::Provider {
            self.add_surface_flag(owner_local_idx, flag);
        }
        self.file.seams.push(ExtractedSeamMarker {
            kind,
            key: cleaned,
            owner_local_idx,
            role,
            line,
        });
    }
}

fn compact_sig(raw: &str) -> String {
    let single_line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.len() > 140 {
        let mut end = 137;
        while end > 0 && !single_line.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &single_line[..end])
    } else {
        single_line
    }
}

fn unquote_str(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 {
        let first = trimmed.as_bytes()[0];
        let last = trimmed.as_bytes()[trimmed.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return trimmed[1..trimmed.len() - 1].to_owned();
        }
    }
    trimmed.to_owned()
}

fn first_string_arg(ctx: &ParseCtx<'_>, args_node: Node<'_>) -> Option<String> {
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        let k = child.kind();
        if k == "string" || k == "string_literal" || k == "template_string" {
            return Some(unquote_str(ctx.text(child)));
        }
    }
    None
}

const MAX_AST_WALK_STEPS: usize = 2_000_000;
const MAX_USE_EXPANSION_DEPTH: usize = 32;
const MAX_USE_EXPANSION_ITEMS: usize = 1024;
const MAX_PATTERN_ALIAS_DEPTH: usize = 32;
const MAX_C_DECL_STEPS: usize = 4_096;

enum WalkAction<'tree, S = ()> {
    Visit(Node<'tree>, S),
    PopScope,
    PopClass,
    PopScopeAndClass,
}

#[inline]
fn push_named_children<'tree, S: Copy>(
    stack: &mut Vec<WalkAction<'tree, S>>,
    node: Node<'tree>,
    state: S,
) {
    let base = stack.len();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        stack.push(WalkAction::Visit(child, state));
    }
    stack[base..].reverse();
}

// ---------------------------------------------------------------------------
// Python Extractor (iterative work-stack, O(1) Rust call stack)
// ---------------------------------------------------------------------------

fn walk_python(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                let kind = node.kind();
                match kind {
                    "decorated_definition" => {
                        let mut decorators = Vec::new();
                        let mut def_nodes = Vec::new();
                        let mut cursor = node.walk();
                        for child in node.named_children(&mut cursor) {
                            if child.kind() == "decorator" {
                                decorators.push(ctx.text(child).to_owned());
                            } else if child.kind() == "function_definition"
                                || child.kind() == "class_definition"
                            {
                                def_nodes.push(child);
                            }
                        }
                        for def_node in def_nodes.into_iter().rev() {
                            push_python_def(ctx, def_node, &decorators, &mut stack);
                        }
                        continue;
                    }
                    "function_definition" | "class_definition" => {
                        push_python_def(ctx, node, &[], &mut stack);
                        continue;
                    }
                    "import_statement" => {
                        let line = node.start_position().row as u32 + 1;
                        let mut cursor = node.walk();
                        for child in node.named_children(&mut cursor) {
                            let target = if child.kind() == "aliased_name" {
                                ctx.field_text(child, "name").unwrap_or("")
                            } else {
                                ctx.text(child)
                            };
                            if !target.is_empty() {
                                ctx.file.imports.push(ExtractedImport {
                                    raw_module: target.to_owned(),
                                    imported_names: Vec::new(),
                                    bindings: Vec::new(),
                                    line,
                                });
                            }
                        }
                        continue;
                    }
                    "import_from_statement" => {
                        let line = node.start_position().row as u32 + 1;
                        let module = ctx
                            .field_text(node, "module_name")
                            .map(str::to_owned)
                            .unwrap_or_default();
                        let mut names = Vec::new();
                        let mut bindings = Vec::new();
                        let mut cursor = node.walk();
                        for child in node.named_children(&mut cursor) {
                            if child.kind() == "dotted_name" || child.kind() == "aliased_name" {
                                let (orig_txt, local_txt) = if child.kind() == "aliased_name" {
                                    let orig = ctx.field_text(child, "name").unwrap_or("");
                                    let alias = ctx.field_text(child, "alias").unwrap_or(orig);
                                    (orig, alias)
                                } else {
                                    let t = ctx.text(child);
                                    (t, t)
                                };
                                if orig_txt != module && !orig_txt.is_empty() {
                                    names.push(orig_txt.to_owned());
                                    bindings.push(ExtractedImportBinding {
                                        local_name: local_txt.to_owned(),
                                        imported_name: Some(orig_txt.to_owned()),
                                        kind: ImportBindingKind::Named,
                                    });
                                }
                            }
                        }
                        if !module.is_empty() || !names.is_empty() {
                            ctx.file.imports.push(ExtractedImport {
                                raw_module: module,
                                imported_names: names,
                                bindings,
                                line,
                            });
                        }
                        continue;
                    }
                    "call" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            match func.kind() {
                                "identifier" => {
                                    let name = ctx.text(func).to_owned();
                                    check_python_call_seams(ctx, &name, None, node, line);
                                    ctx.push_call(name, None, line, false);
                                }
                                "attribute" => {
                                    let obj =
                                        ctx.field_text(func, "object").unwrap_or("").to_owned();
                                    let attr =
                                        ctx.field_text(func, "attribute").unwrap_or("").to_owned();
                                    let is_self = obj == "self" || obj == "cls";
                                    check_python_call_seams(ctx, &attr, Some(&obj), node, line);
                                    ctx.push_call(attr, Some(obj), line, is_self);
                                }
                                _ => {}
                            }
                        }
                        if let Some(args) = node.child_by_field_name("arguments") {
                            ctx.collect_arg_literal_refs(args, line, "attribute", "attribute");
                        }
                    }
                    _ => {}
                }

                push_named_children(&mut stack, node, ());
            }
        }
    }
}

fn push_python_def<'tree>(
    ctx: &mut ParseCtx<'_>,
    node: Node<'tree>,
    decorators: &[String],
    stack: &mut Vec<WalkAction<'tree, ()>>,
) {
    let line = node.start_position().row as u32 + 1;
    let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
    if name.is_empty() {
        return;
    }
    let parent_class = ctx.current_class();

    if node.kind() == "class_definition" {
        let mut bases = Vec::new();
        if let Some(supers) = node.child_by_field_name("superclasses") {
            let mut c = supers.walk();
            for arg in supers.named_children(&mut c) {
                if arg.kind() == "identifier" || arg.kind() == "attribute" {
                    bases.push(ctx.text(arg).to_owned());
                }
            }
        }
        let is_test = name.starts_with("Test") && ctx.file.is_test_file;
        let flags = if is_test { sym_flags::IS_TEST } else { 0 };
        let sym_idx = ctx.push_symbol(
            node,
            name.clone(),
            SymKind::Class,
            format!("class {name}"),
            parent_class,
            flags,
            bases,
        );
        if let Some(body) = node.child_by_field_name("body") {
            ctx.scope_stack.push(sym_idx);
            ctx.class_stack.push(sym_idx);
            stack.push(WalkAction::PopScopeAndClass);
            stack.push(WalkAction::Visit(body, ()));
        }
        return;
    }

    // Function or Method
    let params = ctx.field_text(node, "parameters").unwrap_or("()");
    let ret = ctx
        .field_text(node, "return_type")
        .map(|r| format!(" -> {r}"))
        .unwrap_or_default();
    let is_async = ctx.text(node).trim_start().starts_with("async ");
    let has_pytest_dec = decorators.iter().any(|d| d.contains("pytest"));
    let is_test =
        (name.starts_with("test_") && (ctx.file.is_test_file || has_pytest_dec)) || has_pytest_dec;

    let mut flags = 0u16;
    if is_async {
        flags |= sym_flags::ASYNC;
    }
    if is_test {
        flags |= sym_flags::IS_TEST;
    }
    if !name.starts_with('_') {
        flags |= sym_flags::PUBLIC;
    }

    let kind = if is_test {
        SymKind::Test
    } else if parent_class.is_some() && ctx.current_scope() == parent_class.unwrap_or(0) {
        SymKind::Method
    } else {
        SymKind::Fn
    };
    let sig_prefix = if is_async { "async def" } else { "def" };
    let sym_idx = ctx.push_symbol(
        node,
        name.clone(),
        kind,
        format!("{sig_prefix} {name}{params}{ret}"),
        parent_class,
        flags,
        Vec::new(),
    );

    // Check decorators for HTTP routes or MCP tools
    for dec in decorators {
        if let Some(route) = extract_quoted_arg(dec) {
            if dec.contains(".get(")
                || dec.contains(".post(")
                || dec.contains(".put(")
                || dec.contains(".delete(")
                || dec.contains(".route(")
            {
                ctx.push_seam(
                    SeamMarkerKind::HttpRoute,
                    route,
                    sym_idx,
                    SeamRole::Provider,
                    line,
                );
            } else if dec.contains("tool") {
                ctx.push_seam(
                    SeamMarkerKind::McpTool,
                    route,
                    sym_idx,
                    SeamRole::Provider,
                    line,
                );
            }
        } else if dec.contains("mcp.tool") {
            ctx.push_seam(
                SeamMarkerKind::McpTool,
                name.clone(),
                sym_idx,
                SeamRole::Provider,
                line,
            );
        }
    }
    // Check method prefix `_tool_` as MCP tool handler convention
    if let Some(tool_suffix) = name.strip_prefix("_tool_") {
        ctx.push_seam(
            SeamMarkerKind::McpTool,
            format!("aegis_{tool_suffix}"),
            sym_idx,
            SeamRole::Provider,
            line,
        );
        ctx.push_seam(
            SeamMarkerKind::McpTool,
            tool_suffix.to_owned(),
            sym_idx,
            SeamRole::Provider,
            line,
        );
    }

    if let Some(body) = node.child_by_field_name("body") {
        ctx.scope_stack.push(sym_idx);
        stack.push(WalkAction::PopScope);
        stack.push(WalkAction::Visit(body, ()));
    }
}

fn check_python_call_seams(
    ctx: &mut ParseCtx<'_>,
    callee: &str,
    recv: Option<&str>,
    call_node: Node<'_>,
    line: u32,
) {
    let owner = ctx.current_scope();
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return;
    };
    if callee == "getattr" {
        let mut cursor = args.walk();
        let named: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
        if named.len() >= 2 && named[1].kind() == "string" {
            let fn_name = unquote_str(ctx.text(named[1]));
            ctx.push_seam(
                SeamMarkerKind::Pyo3,
                fn_name,
                owner,
                SeamRole::Consumer,
                line,
            );
        }
    } else if callee == "call_tool" || callee == "register_tool" {
        if let Some(arg) = first_string_arg(ctx, args) {
            let role = if callee == "register_tool" {
                SeamRole::Provider
            } else {
                SeamRole::Consumer
            };
            ctx.push_seam(SeamMarkerKind::McpTool, arg, owner, role, line);
        }
    } else if let Some(r) = recv
        && (r.contains("native") || r.contains("aegis_nerve"))
        && !callee.is_empty()
    {
        ctx.push_seam(
            SeamMarkerKind::Pyo3,
            callee.to_owned(),
            owner,
            SeamRole::Consumer,
            line,
        );
    }
    if matches!(callee, "execute" | "executemany" | "executescript")
        && let Some(sql_txt) = first_string_arg(ctx, args)
    {
        for tbl in extract_sql_table_refs(&sql_txt) {
            ctx.push_seam(
                SeamMarkerKind::SqlTable,
                tbl,
                owner,
                SeamRole::Consumer,
                line,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Rust Extractor (iterative work-stack; handles `'a` lifetimes and raw strings)
// ---------------------------------------------------------------------------

fn walk_rust(ctx: &mut ParseCtx<'_>, root: Node<'_>, initial_pymethods: bool) {
    let mut stack: Vec<WalkAction<'_, bool>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, initial_pymethods));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, in_pymethods) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                let kind = node.kind();
                match kind {
                    "function_item" => {
                        let line = node.start_position().row as u32 + 1;
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if name.is_empty() {
                            continue;
                        }
                        let attrs = collect_preceding_rust_attrs(ctx, node);
                        let params = ctx.field_text(node, "parameters").unwrap_or("()");
                        let ret = ctx
                            .field_text(node, "return_type")
                            .map(|r| format!(" {r}"))
                            .unwrap_or_default();
                        let header_text = ctx.text(node);
                        let is_async = header_text.contains("async fn ");
                        let is_pub = header_text.trim_start().starts_with("pub");
                        let is_unsafe = header_text.contains("unsafe fn ");
                        let is_extern = header_text.contains("extern \"C\"");
                        let is_test = attrs.iter().any(|a| a.contains("test"));
                        let is_pyfunction =
                            attrs.iter().any(|a| a.contains("pyfunction")) || in_pymethods;
                        let is_tauri = attrs.iter().any(|a| a.contains("tauri::command"));

                        let mut flags = 0u16;
                        if is_pub {
                            flags |= sym_flags::PUBLIC;
                        }
                        if is_async {
                            flags |= sym_flags::ASYNC;
                        }
                        if is_test {
                            flags |= sym_flags::IS_TEST;
                        }
                        if is_pyfunction {
                            flags |= sym_flags::PYO3_EXPORT;
                        }
                        if is_tauri {
                            flags |= sym_flags::TAURI_CMD;
                        }
                        if is_unsafe {
                            flags |= sym_flags::UNSAFE_BLOCK;
                        }
                        if is_extern {
                            flags |= sym_flags::FFI_EXTERN;
                        }

                        let parent_class = ctx.current_class();
                        let sym_kind = if is_test {
                            SymKind::Test
                        } else if parent_class.is_some() {
                            SymKind::Method
                        } else {
                            SymKind::Fn
                        };
                        let prefix = if is_async { "async fn" } else { "fn" };
                        let sym_idx = ctx.push_symbol(
                            node,
                            name.clone(),
                            sym_kind,
                            format!("{prefix} {name}{params}{ret}"),
                            parent_class,
                            flags,
                            Vec::new(),
                        );

                        if is_pyfunction {
                            let export_name = attrs
                                .iter()
                                .find_map(|a| {
                                    if a.contains("pyo3(name") {
                                        extract_quoted_arg(a)
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or_else(|| name.clone());
                            ctx.push_seam(
                                SeamMarkerKind::Pyo3,
                                export_name,
                                sym_idx,
                                SeamRole::Provider,
                                line,
                            );
                        }
                        if is_tauri {
                            ctx.push_seam(
                                SeamMarkerKind::TauriCmd,
                                name.clone(),
                                sym_idx,
                                SeamRole::Provider,
                                line,
                            );
                        }
                        if is_extern {
                            ctx.push_seam(
                                SeamMarkerKind::ExternC,
                                name,
                                sym_idx,
                                SeamRole::Provider,
                                line,
                            );
                        }

                        if let Some(body) = node.child_by_field_name("body") {
                            ctx.scope_stack.push(sym_idx);
                            stack.push(WalkAction::PopScope);
                            stack.push(WalkAction::Visit(body, false));
                        }
                        continue;
                    }
                    "function_signature_item" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let params = ctx.field_text(node, "parameters").unwrap_or("()");
                            let ret = ctx
                                .field_text(node, "return_type")
                                .map(|r| format!(" {r}"))
                                .unwrap_or_default();
                            ctx.push_symbol(
                                node,
                                name.clone(),
                                SymKind::Method,
                                format!("fn {name}{params}{ret}"),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                        }
                        continue;
                    }
                    "struct_item" | "enum_item" | "trait_item" | "mod_item" | "type_item" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let sym_kind = match kind {
                                "struct_item" => SymKind::Struct,
                                "enum_item" => SymKind::Enum,
                                "trait_item" => SymKind::Trait,
                                "mod_item" => SymKind::Module,
                                _ => SymKind::Const,
                            };
                            let is_pub = ctx.text(node).trim_start().starts_with("pub");
                            let flags = if is_pub { sym_flags::PUBLIC } else { 0 };
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                sym_kind,
                                format!("{} {name}", sym_kind.label()),
                                None,
                                flags,
                                Vec::new(),
                            );
                            if kind == "mod_item"
                                && let Some(body) = node.child_by_field_name("body")
                            {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, false));
                            } else if kind == "trait_item"
                                && let Some(body) = node.child_by_field_name("body")
                            {
                                ctx.class_stack.push(sym_idx);
                                stack.push(WalkAction::PopClass);
                                stack.push(WalkAction::Visit(body, false));
                            }
                        }
                        continue;
                    }
                    "impl_item" => {
                        let attrs = collect_preceding_rust_attrs(ctx, node);
                        let impl_pymethods = attrs.iter().any(|a| a.contains("pymethods"));
                        let ty_name = ctx
                            .field_text(node, "type")
                            .map(|t| t.split('<').next().unwrap_or(t).trim().to_owned())
                            .unwrap_or_default();
                        let trait_name = ctx
                            .field_text(node, "trait")
                            .map(|t| t.split('<').next().unwrap_or(t).trim().to_owned());
                        if !ty_name.is_empty() {
                            let target_idx = ctx
                                .file
                                .symbols
                                .iter()
                                .find(|s| {
                                    matches!(
                                        s.kind,
                                        SymKind::Struct | SymKind::Enum | SymKind::Trait
                                    ) && s.name == ty_name
                                })
                                .map(|s| s.local_idx)
                                .unwrap_or_else(|| {
                                    ctx.push_symbol(
                                        node,
                                        ty_name.clone(),
                                        SymKind::Struct,
                                        format!("impl {ty_name}"),
                                        None,
                                        if impl_pymethods {
                                            sym_flags::PYO3_EXPORT
                                        } else {
                                            0
                                        },
                                        trait_name.into_iter().collect(),
                                    )
                                });
                            if let Some(tr) = ctx.field_text(node, "trait") {
                                let clean_tr = tr.split('<').next().unwrap_or(tr).trim().to_owned();
                                if !clean_tr.is_empty()
                                    && !ctx.file.symbols[target_idx].base_names.contains(&clean_tr)
                                {
                                    ctx.file.symbols[target_idx].base_names.push(clean_tr);
                                }
                            }
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.class_stack.push(target_idx);
                                stack.push(WalkAction::PopClass);
                                stack.push(WalkAction::Visit(body, impl_pymethods));
                            }
                            continue;
                        }
                    }
                    "use_declaration" => {
                        let line = node.start_position().row as u32 + 1;
                        let raw = ctx.text(node);
                        for path in expand_rust_use_paths(raw) {
                            ctx.file.imports.push(ExtractedImport {
                                raw_module: path,
                                imported_names: Vec::new(),
                                bindings: Vec::new(),
                                line,
                            });
                        }
                        continue;
                    }
                    "call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            match func.kind() {
                                "identifier" => {
                                    ctx.push_call(ctx.text(func).to_owned(), None, line, false);
                                }
                                "scoped_identifier" => {
                                    let full = ctx.text(func);
                                    let name =
                                        ctx.field_text(func, "name").unwrap_or("").to_owned();
                                    let path = ctx.field_text(func, "path").unwrap_or("");
                                    let is_self = path == "Self";
                                    let recv = if path.is_empty() {
                                        full.rsplit_once("::").map(|(p, _)| p.to_owned())
                                    } else {
                                        Some(path.to_owned())
                                    };
                                    ctx.push_call(name, recv, line, is_self);
                                }
                                "field_expression" => {
                                    let val =
                                        ctx.field_text(func, "value").unwrap_or("").to_owned();
                                    let field =
                                        ctx.field_text(func, "field").unwrap_or("").to_owned();
                                    ctx.push_call(field, Some(val.clone()), line, val == "self");
                                }
                                _ => {}
                            }
                        }
                        if let Some(args) = node.child_by_field_name("arguments") {
                            ctx.collect_arg_literal_refs(args, line, "scoped_identifier", "name");
                        }
                    }
                    "method_call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        let recv = ctx.field_text(node, "value").map(str::to_owned);
                        let is_self = recv.as_deref() == Some("self");
                        ctx.push_call(name, recv, line, is_self);
                        if let Some(args) = node.child_by_field_name("arguments") {
                            ctx.collect_arg_literal_refs(args, line, "scoped_identifier", "name");
                        }
                    }
                    "macro_invocation" => {
                        let line = node.start_position().row as u32 + 1;
                        let mac = ctx.field_text(node, "macro").unwrap_or("").to_owned();
                        if mac == "wrap_pyfunction" {
                            let raw = ctx.text(node);
                            if let Some(inner) = raw.split('(').nth(1) {
                                let sym = inner
                                    .split(',')
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .trim_end_matches(')');
                                let short = sym.rsplit("::").next().unwrap_or(sym).to_owned();
                                let owner = ctx.current_scope();
                                ctx.push_seam(
                                    SeamMarkerKind::Pyo3,
                                    short,
                                    owner,
                                    SeamRole::Provider,
                                    line,
                                );
                            }
                        } else {
                            let toks: Vec<String> = ctx
                                .text(node)
                                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .filter(|tok| *tok != mac)
                                .map(str::to_owned)
                                .collect();
                            for tok in toks {
                                ctx.push_literal_ref(&tok, line);
                            }
                        }
                    }
                    "unsafe_block" => {
                        let scope = ctx.current_scope();
                        ctx.add_surface_flag(scope, sym_flags::UNSAFE_BLOCK);
                    }
                    _ => {}
                }

                push_named_children(&mut stack, node, in_pymethods);
            }
        }
    }
}

fn collect_preceding_rust_attrs(ctx: &ParseCtx<'_>, node: Node<'_>) -> Vec<String> {
    let mut attrs = Vec::new();
    let mut prev = node.prev_named_sibling();
    while let Some(p) = prev {
        match p.kind() {
            "attribute_item" => attrs.push(ctx.text(p).to_owned()),
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = p.prev_named_sibling();
    }
    attrs
}

fn expand_rust_use_paths(raw: &str) -> Vec<String> {
    let cleaned = raw
        .trim()
        .trim_start_matches("pub")
        .trim()
        .trim_start_matches("use")
        .trim()
        .trim_end_matches(';')
        .trim();
    let mut out = Vec::new();
    expand_braced_use(cleaned, &mut out);
    out
}

fn expand_braced_use(root_expr: &str, out: &mut Vec<String>) {
    let mut stack: Vec<(String, usize)> = vec![(root_expr.to_owned(), 0)];
    while let Some((expr, cur_depth)) = stack.pop() {
        if out.len() >= MAX_USE_EXPANSION_ITEMS {
            break;
        }
        if let Some(open) = expr.find('{')
            && let Some(close) = expr.rfind('}')
            && close > open
        {
            if cur_depth >= MAX_USE_EXPANSION_DEPTH {
                continue;
            }
            let prefix = expr[..open].trim().trim_end_matches("::");
            let inner = &expr[open + 1..close];
            let mut depth = 0usize;
            let mut start = 0usize;
            let mut parts: Vec<&str> = Vec::new();
            for (i, ch) in inner.char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        parts.push(inner[start..i].trim());
                        start = i + 1;
                        if parts.len() >= MAX_USE_EXPANSION_ITEMS {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if parts.len() < MAX_USE_EXPANSION_ITEMS {
                parts.push(inner[start..].trim());
            }
            let base = stack.len();
            for part in parts {
                if part.is_empty() {
                    continue;
                }
                if part == "self" {
                    if !prefix.is_empty() && out.len() < MAX_USE_EXPANSION_ITEMS {
                        out.push(prefix.to_owned());
                    }
                } else {
                    let combined = if prefix.is_empty() {
                        part.to_owned()
                    } else {
                        format!("{prefix}::{part}")
                    };
                    if stack.len() < MAX_USE_EXPANSION_ITEMS {
                        stack.push((combined, cur_depth + 1));
                    }
                }
            }
            stack[base..].reverse();
            continue;
        }
        let clean = expr.split(" as ").next().unwrap_or(&expr).trim();
        if !clean.is_empty() {
            out.push(clean.to_owned());
        }
    }
}

// ---------------------------------------------------------------------------
// TypeScript / TSX / JavaScript Extractor (iterative work-stack, O(1) call stack)
// ---------------------------------------------------------------------------

enum JsWalkAction<'tree> {
    Visit(Node<'tree>, bool),
    ObjectMember {
        node: Node<'tree>,
        export_props: bool,
    },
    VarDeclarator {
        node: Node<'tree>,
        exported: bool,
        line: u32,
    },
    PopScope,
    PopClass,
    PopScopeAndClass,
}

#[inline]
fn push_js_named_children<'tree>(
    stack: &mut Vec<JsWalkAction<'tree>>,
    node: Node<'tree>,
    exported: bool,
) {
    let base = stack.len();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        stack.push(JsWalkAction::Visit(child, exported));
    }
    stack[base..].reverse();
}

fn walk_js_ts(ctx: &mut ParseCtx<'_>, root: Node<'_>, initial_exported: bool) {
    let mut stack: Vec<JsWalkAction<'_>> = Vec::with_capacity(128);
    stack.push(JsWalkAction::Visit(root, initial_exported));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            JsWalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            JsWalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            JsWalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            JsWalkAction::ObjectMember { node, export_props } => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                handle_js_object_member(ctx, node, export_props, &mut stack);
            }
            JsWalkAction::VarDeclarator {
                node,
                exported,
                line,
            } => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                handle_js_variable_declarator(ctx, node, exported, line, &mut stack);
            }
            JsWalkAction::Visit(node, exported) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                let kind = node.kind();
                match kind {
                    "export_statement" => {
                        push_js_export_statement(ctx, node, &mut stack);
                        continue;
                    }
                    "import_statement" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(src) = node.child_by_field_name("source") {
                            let raw_module = unquote_str(ctx.text(src));
                            let mut names = Vec::new();
                            let mut bindings = Vec::new();
                            collect_js_import_bindings(ctx, node, &mut names, &mut bindings);
                            ctx.file.imports.push(ExtractedImport {
                                raw_module,
                                imported_names: names,
                                bindings,
                                line,
                            });
                        }
                        continue;
                    }
                    "class_declaration" | "abstract_class_declaration" | "class" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let cls_idx =
                                extract_js_class(ctx, node, name.clone(), exported, &mut stack);
                            if exported {
                                ctx.file.exports.push(ExtractedExport {
                                    exported_name: name.clone(),
                                    local_name: name,
                                    target_local_idx: Some(cls_idx),
                                    reexport_module: None,
                                    is_namespace: false,
                                });
                            }
                            continue;
                        }
                    }
                    "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let sym_kind = match kind {
                                "interface_declaration" => SymKind::Interface,
                                "enum_declaration" => SymKind::Enum,
                                _ => SymKind::Const,
                            };
                            let flags = if exported { sym_flags::PUBLIC } else { 0 };
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                sym_kind,
                                format!("{} {name}", sym_kind.label()),
                                None,
                                flags,
                                Vec::new(),
                            );
                            if exported {
                                ctx.file.exports.push(ExtractedExport {
                                    exported_name: name.clone(),
                                    local_name: name,
                                    target_local_idx: Some(sym_idx),
                                    reexport_module: None,
                                    is_namespace: false,
                                });
                            }
                            if kind == "interface_declaration"
                                && let Some(body) = node.child_by_field_name("body")
                            {
                                ctx.class_stack.push(sym_idx);
                                stack.push(JsWalkAction::PopClass);
                                stack.push(JsWalkAction::Visit(body, false));
                            }
                        }
                        continue;
                    }
                    "method_signature" => {
                        let name = ctx
                            .field_text(node, "name")
                            .map(unquote_str)
                            .unwrap_or_default();
                        if !name.is_empty() {
                            let params = ctx.field_text(node, "parameters").unwrap_or("()");
                            ctx.push_symbol(
                                node,
                                name.clone(),
                                SymKind::Method,
                                format!("{name}{params}"),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                        }
                        continue;
                    }
                    "function_declaration" | "generator_function_declaration" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let sym_idx =
                                extract_js_fn(ctx, node, name.clone(), exported, &mut stack);
                            if exported {
                                ctx.file.exports.push(ExtractedExport {
                                    exported_name: name.clone(),
                                    local_name: name,
                                    target_local_idx: Some(sym_idx),
                                    reexport_module: None,
                                    is_namespace: false,
                                });
                            }
                            continue;
                        }
                    }
                    "method_definition" => {
                        let name = ctx
                            .field_text(node, "name")
                            .map(unquote_str)
                            .unwrap_or_default();
                        if !name.is_empty() {
                            let params = ctx.field_text(node, "parameters").unwrap_or("()");
                            let is_async = ctx.text(node).trim_start().starts_with("async ");
                            let mut flags = if is_async { sym_flags::ASYNC } else { 0 };
                            if exported {
                                flags |= sym_flags::PUBLIC;
                            }
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                SymKind::Method,
                                format!("{name}{params}"),
                                ctx.current_class(),
                                flags,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(JsWalkAction::PopScope);
                                stack.push(JsWalkAction::Visit(body, false));
                            }
                            continue;
                        }
                    }
                    "field_definition" | "public_field_definition" => {
                        let name = ctx
                            .field_text(node, "property")
                            .or_else(|| ctx.field_text(node, "name"))
                            .map(unquote_str)
                            .unwrap_or_default();
                        if !name.is_empty()
                            && let Some(val_raw) = node.child_by_field_name("value")
                        {
                            let val = unwrap_js_expr(val_raw);
                            if is_js_fn_expr(val) {
                                let params = ctx.field_text(val, "parameters").unwrap_or("()");
                                let is_async = ctx.text(val).trim_start().starts_with("async ");
                                let flags = if is_async { sym_flags::ASYNC } else { 0 };
                                let sym_idx = ctx.push_symbol(
                                    node,
                                    name.clone(),
                                    SymKind::Method,
                                    format!("{name}{params}"),
                                    ctx.current_class(),
                                    flags,
                                    Vec::new(),
                                );
                                if let Some(body) = val.child_by_field_name("body") {
                                    ctx.scope_stack.push(sym_idx);
                                    stack.push(JsWalkAction::PopScope);
                                    stack.push(JsWalkAction::Visit(body, false));
                                }
                                continue;
                            }
                        }
                    }
                    // Only emit module-scope `const`/`let`/`var` (NEVER local variables inside function bodies!)
                    "lexical_declaration" | "variable_declaration" => {
                        push_js_variable_declaration(node, exported, &mut stack);
                        continue;
                    }
                    "assignment_expression" => {
                        if try_extract_cjs_assignment_export(ctx, node, &mut stack) {
                            continue;
                        }
                    }
                    "new_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(ctor) = node.child_by_field_name("constructor") {
                            match ctor.kind() {
                                "identifier" => {
                                    let name = ctx.text(ctor).to_owned();
                                    ctx.push_call(name, None, line, false);
                                }
                                "member_expression" => {
                                    let obj = normalize_js_receiver(
                                        ctx.field_text(ctor, "object").unwrap_or(""),
                                    );
                                    let prop =
                                        ctx.field_text(ctor, "property").unwrap_or("").to_owned();
                                    let is_self = obj == "this";
                                    ctx.push_call(prop, Some(obj), line, is_self);
                                }
                                _ => {}
                            }
                        }
                        if let Some(args) = node.child_by_field_name("arguments") {
                            ctx.collect_arg_literal_refs(
                                args,
                                line,
                                "member_expression",
                                "property",
                            );
                        }
                    }
                    "call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            match func.kind() {
                                "import" => {
                                    if let Some(args) = node.child_by_field_name("arguments")
                                        && let Some(mod_path) = first_string_arg(ctx, args)
                                    {
                                        ctx.file.imports.push(ExtractedImport {
                                            raw_module: mod_path,
                                            imported_names: Vec::new(),
                                            bindings: Vec::new(),
                                            line,
                                        });
                                    }
                                }
                                "identifier" => {
                                    let name = ctx.text(func).to_owned();
                                    if name == "require" {
                                        if let Some(args) = node.child_by_field_name("arguments")
                                            && let Some(mod_path) = first_string_arg(ctx, args)
                                        {
                                            ctx.file.imports.push(ExtractedImport {
                                                raw_module: mod_path,
                                                imported_names: Vec::new(),
                                                bindings: Vec::new(),
                                                line,
                                            });
                                        }
                                        continue;
                                    }
                                    if check_js_call_seams(ctx, &name, None, node, line, &mut stack)
                                    {
                                        continue;
                                    }
                                    ctx.push_call(name, None, line, false);
                                }
                                "member_expression" => {
                                    if let Some(obj_node) = func.child_by_field_name("object")
                                        && let Some(req_mod) =
                                            extract_require_or_import_module(ctx, obj_node)
                                    {
                                        let prop = ctx
                                            .field_text(func, "property")
                                            .unwrap_or("")
                                            .to_owned();
                                        let synth = format!("__inline_req_{line}");
                                        ctx.file.imports.push(ExtractedImport {
                                            raw_module: req_mod,
                                            imported_names: if prop.is_empty() {
                                                Vec::new()
                                            } else {
                                                vec![prop.clone()]
                                            },
                                            bindings: vec![
                                                ExtractedImportBinding {
                                                    local_name: synth.clone(),
                                                    imported_name: None,
                                                    kind: ImportBindingKind::Namespace,
                                                },
                                                ExtractedImportBinding {
                                                    local_name: synth.clone(),
                                                    imported_name: None,
                                                    kind: ImportBindingKind::Default,
                                                },
                                            ],
                                            line,
                                        });
                                        if !prop.is_empty() {
                                            ctx.push_call(prop, Some(synth), line, false);
                                        }
                                        if let Some(args) = node.child_by_field_name("arguments") {
                                            stack.push(JsWalkAction::Visit(args, false));
                                        }
                                        continue;
                                    }
                                    let obj = normalize_js_receiver(
                                        ctx.field_text(func, "object").unwrap_or(""),
                                    );
                                    let prop =
                                        ctx.field_text(func, "property").unwrap_or("").to_owned();
                                    let is_self = obj == "this";
                                    if check_js_call_seams(
                                        ctx,
                                        &prop,
                                        Some(&obj),
                                        node,
                                        line,
                                        &mut stack,
                                    ) {
                                        continue;
                                    }
                                    ctx.push_call(prop, Some(obj), line, is_self);
                                }
                                _ => {}
                            }
                        }
                        if let Some(args) = node.child_by_field_name("arguments") {
                            ctx.collect_arg_literal_refs(
                                args,
                                line,
                                "member_expression",
                                "property",
                            );
                        }
                    }
                    "jsx_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        ctx.collect_arg_literal_refs(node, line, "member_expression", "property");
                    }
                    _ => {}
                }

                push_js_named_children(&mut stack, node, false);
            }
        }
    }
}

fn unwrap_js_expr(mut node: Node<'_>) -> Node<'_> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let mut c = node.walk();
                if let Some(inner) = node.named_children(&mut c).next() {
                    node = inner;
                    continue;
                }
            }
            "as_expression" | "satisfies_expression" | "non_null_expression" => {
                if let Some(inner) = node
                    .child_by_field_name("expression")
                    .or_else(|| node.named_child(0))
                {
                    node = inner;
                    continue;
                }
            }
            _ => {}
        }
        return node;
    }
}

fn is_js_fn_expr(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function" | "generator_function"
    )
}

fn normalize_js_receiver(raw: &str) -> String {
    raw.replace("?.", ".")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn extract_js_class<'tree>(
    ctx: &mut ParseCtx<'_>,
    node: Node<'tree>,
    name: String,
    exported: bool,
    stack: &mut Vec<JsWalkAction<'tree>>,
) -> usize {
    let mut bases = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "class_heritage" || child.kind() == "extends_clause" {
            let txt = ctx.text(child);
            for tok in txt.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$') {
                if !tok.is_empty() && tok != "extends" && tok != "implements" {
                    bases.push(tok.to_owned());
                }
            }
        }
    }
    let flags = if exported { sym_flags::PUBLIC } else { 0 };
    let cls_idx = ctx.push_symbol(
        node,
        name.clone(),
        SymKind::Class,
        format!("class {name}"),
        None,
        flags,
        bases,
    );
    if let Some(body) = node.child_by_field_name("body") {
        ctx.scope_stack.push(cls_idx);
        ctx.class_stack.push(cls_idx);
        stack.push(JsWalkAction::PopScopeAndClass);
        stack.push(JsWalkAction::Visit(body, false));
    }
    cls_idx
}

fn extract_js_fn<'tree>(
    ctx: &mut ParseCtx<'_>,
    node: Node<'tree>,
    name: String,
    exported: bool,
    stack: &mut Vec<JsWalkAction<'tree>>,
) -> usize {
    let params = ctx.field_text(node, "parameters").unwrap_or("()");
    let ret = ctx
        .field_text(node, "return_type")
        .map(|r| format!(": {r}"))
        .unwrap_or_default();
    let is_async = ctx.text(node).trim_start().starts_with("async ");
    let mut flags = if exported { sym_flags::PUBLIC } else { 0 };
    if is_async {
        flags |= sym_flags::ASYNC;
    }
    let prefix = if is_async { "async fn" } else { "fn" };
    let sym_idx = ctx.push_symbol(
        node,
        name.clone(),
        SymKind::Fn,
        format!("{prefix} {name}{params}{ret}"),
        None,
        flags,
        Vec::new(),
    );
    if let Some(body) = node.child_by_field_name("body") {
        ctx.scope_stack.push(sym_idx);
        stack.push(JsWalkAction::PopScope);
        stack.push(JsWalkAction::Visit(body, false));
    }
    sym_idx
}

fn push_js_object_members<'tree>(
    ctx: &mut ParseCtx<'_>,
    obj_node: Node<'tree>,
    export_props: bool,
    parent_sym_idx: Option<usize>,
    stack: &mut Vec<JsWalkAction<'tree>>,
) {
    if let Some(pidx) = parent_sym_idx {
        ctx.class_stack.push(pidx);
        stack.push(JsWalkAction::PopClass);
    }
    let base = stack.len();
    let mut cursor = obj_node.walk();
    for child in obj_node.named_children(&mut cursor) {
        stack.push(JsWalkAction::ObjectMember {
            node: child,
            export_props,
        });
    }
    stack[base..].reverse();
}

fn handle_js_object_member<'tree>(
    ctx: &mut ParseCtx<'_>,
    child: Node<'tree>,
    export_props: bool,
    stack: &mut Vec<JsWalkAction<'tree>>,
) {
    match child.kind() {
        "shorthand_property_identifier" => {
            let ident = ctx.text(child).trim().to_owned();
            if export_props && !ident.is_empty() {
                ctx.file.exports.push(ExtractedExport {
                    exported_name: ident.clone(),
                    local_name: ident,
                    target_local_idx: None,
                    reexport_module: None,
                    is_namespace: false,
                });
            }
        }
        "method_definition" => {
            let name = ctx
                .field_text(child, "name")
                .map(unquote_str)
                .unwrap_or_default();
            if !name.is_empty() {
                let params = ctx.field_text(child, "parameters").unwrap_or("()");
                let is_async = ctx.text(child).trim_start().starts_with("async ");
                let mut flags = if is_async { sym_flags::ASYNC } else { 0 };
                if export_props {
                    flags |= sym_flags::PUBLIC;
                }
                let sym_idx = ctx.push_symbol(
                    child,
                    name.clone(),
                    SymKind::Method,
                    format!("{name}{params}"),
                    ctx.current_class(),
                    flags,
                    Vec::new(),
                );
                if export_props {
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: name.clone(),
                        local_name: name,
                        target_local_idx: Some(sym_idx),
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
                if let Some(body) = child.child_by_field_name("body") {
                    ctx.scope_stack.push(sym_idx);
                    stack.push(JsWalkAction::PopScope);
                    stack.push(JsWalkAction::Visit(body, false));
                }
            }
        }
        "pair" => {
            let key = ctx
                .field_text(child, "key")
                .map(unquote_str)
                .unwrap_or_default();
            let Some(val_raw) = child.child_by_field_name("value") else {
                return;
            };
            let val = unwrap_js_expr(val_raw);
            if !key.is_empty() && is_js_fn_expr(val) {
                let params = ctx.field_text(val, "parameters").unwrap_or("()");
                let is_async = ctx.text(val).trim_start().starts_with("async ");
                let mut flags = if is_async { sym_flags::ASYNC } else { 0 };
                if export_props {
                    flags |= sym_flags::PUBLIC;
                }
                let kind = if ctx.current_class().is_some() {
                    SymKind::Method
                } else {
                    SymKind::Fn
                };
                let sym_idx = ctx.push_symbol(
                    child,
                    key.clone(),
                    kind,
                    format!("fn {key}{params}"),
                    ctx.current_class(),
                    flags,
                    Vec::new(),
                );
                if export_props {
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: key.clone(),
                        local_name: key,
                        target_local_idx: Some(sym_idx),
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
                if let Some(body) = val.child_by_field_name("body") {
                    ctx.scope_stack.push(sym_idx);
                    stack.push(JsWalkAction::PopScope);
                    stack.push(JsWalkAction::Visit(body, false));
                }
            } else if !key.is_empty() && val.kind() == "identifier" {
                let local = ctx.text(val).trim().to_owned();
                if export_props && !local.is_empty() {
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: key,
                        local_name: local,
                        target_local_idx: None,
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
            } else {
                stack.push(JsWalkAction::Visit(val, false));
            }
        }
        _ => {
            stack.push(JsWalkAction::Visit(child, false));
        }
    }
}

fn push_js_export_statement<'tree>(
    ctx: &mut ParseCtx<'_>,
    node: Node<'tree>,
    stack: &mut Vec<JsWalkAction<'tree>>,
) {
    let line = node.start_position().row as u32 + 1;
    let mut is_default = false;
    let mut has_wildcard = false;
    {
        let mut raw_cursor = node.walk();
        for ch in node.children(&mut raw_cursor) {
            if ch.kind() == "default" {
                is_default = true;
            } else if ch.kind() == "*" {
                has_wildcard = true;
            }
        }
    }

    let source_mod = node
        .child_by_field_name("source")
        .or_else(|| {
            let mut c = node.walk();
            node.named_children(&mut c).find(|ch| ch.kind() == "string")
        })
        .map(|s| unquote_str(ctx.text(s)));

    // 1. Re-export statement (`export { a as b } from "./x"`, `export * from "./x"`, `export * as ns from "./x"`)
    if let Some(raw_module) = source_mod {
        let mut imported_names = Vec::new();
        let mut found_clause = false;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "export_clause" => {
                    found_clause = true;
                    let mut ec = child.walk();
                    for spec in child.named_children(&mut ec) {
                        if spec.kind() == "export_specifier"
                            && let Some(orig) = ctx.field_text(spec, "name").map(unquote_str)
                            && !orig.is_empty()
                        {
                            let alias = ctx
                                .field_text(spec, "alias")
                                .map(unquote_str)
                                .filter(|a| !a.is_empty())
                                .unwrap_or_else(|| orig.clone());
                            imported_names.push(orig.clone());
                            ctx.file.exports.push(ExtractedExport {
                                exported_name: alias,
                                local_name: orig,
                                target_local_idx: None,
                                reexport_module: Some(raw_module.clone()),
                                is_namespace: false,
                            });
                        }
                    }
                }
                "namespace_export" => {
                    found_clause = true;
                    let mut nc = child.walk();
                    if let Some(id_node) = child.named_children(&mut nc).next() {
                        let ns_name = unquote_str(ctx.text(id_node));
                        if !ns_name.is_empty() {
                            ctx.file.exports.push(ExtractedExport {
                                exported_name: ns_name,
                                local_name: "*".to_owned(),
                                target_local_idx: None,
                                reexport_module: Some(raw_module.clone()),
                                is_namespace: true,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if !found_clause && has_wildcard {
            ctx.file.exports.push(ExtractedExport {
                exported_name: "*".to_owned(),
                local_name: "*".to_owned(),
                target_local_idx: None,
                reexport_module: Some(raw_module.clone()),
                is_namespace: false,
            });
        }
        ctx.file.imports.push(ExtractedImport {
            raw_module,
            imported_names,
            bindings: Vec::new(),
            line,
        });
        return;
    }

    // 2. `export default ...`
    if is_default {
        let val_node = node
            .child_by_field_name("declaration")
            .or_else(|| node.child_by_field_name("value"))
            .or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c).next()
            });
        if let Some(raw_val) = val_node {
            let val = unwrap_js_expr(raw_val);
            match val.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "function"
                | "generator_function"
                | "arrow_function" => {
                    let sym_name = ctx
                        .field_text(val, "name")
                        .filter(|n| !n.is_empty())
                        .unwrap_or("default")
                        .to_owned();
                    let sym_idx = extract_js_fn(ctx, val, sym_name.clone(), true, stack);
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: "default".to_owned(),
                        local_name: sym_name,
                        target_local_idx: Some(sym_idx),
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
                "class_declaration" | "abstract_class_declaration" | "class" => {
                    let sym_name = ctx
                        .field_text(val, "name")
                        .filter(|n| !n.is_empty())
                        .unwrap_or("default")
                        .to_owned();
                    let cls_idx = extract_js_class(ctx, val, sym_name.clone(), true, stack);
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: "default".to_owned(),
                        local_name: sym_name,
                        target_local_idx: Some(cls_idx),
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
                "identifier" => {
                    let local = ctx.text(val).trim().to_owned();
                    if !local.is_empty() {
                        ctx.file.exports.push(ExtractedExport {
                            exported_name: "default".to_owned(),
                            local_name: local,
                            target_local_idx: None,
                            reexport_module: None,
                            is_namespace: false,
                        });
                    }
                }
                "object" => {
                    push_js_object_members(ctx, val, true, None, stack);
                }
                _ => {
                    stack.push(JsWalkAction::Visit(val, true));
                }
            }
        }
        return;
    }

    // 3. Local named exports (`export { a, b as c }`) or exported declarations
    let base = stack.len();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "export_clause" {
            let mut ec = child.walk();
            for spec in child.named_children(&mut ec) {
                if spec.kind() == "export_specifier"
                    && let Some(orig) = ctx.field_text(spec, "name").map(unquote_str)
                    && !orig.is_empty()
                {
                    let alias = ctx
                        .field_text(spec, "alias")
                        .map(unquote_str)
                        .filter(|a| !a.is_empty())
                        .unwrap_or_else(|| orig.clone());
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: alias,
                        local_name: orig,
                        target_local_idx: None,
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
            }
        } else {
            stack.push(JsWalkAction::Visit(child, true));
        }
    }
    stack[base..].reverse();
}

fn push_js_variable_declaration<'tree>(
    node: Node<'tree>,
    exported: bool,
    stack: &mut Vec<JsWalkAction<'tree>>,
) {
    let line = node.start_position().row as u32 + 1;
    let base = stack.len();
    let mut cursor = node.walk();
    for decl in node.named_children(&mut cursor) {
        if decl.kind() == "variable_declarator" {
            stack.push(JsWalkAction::VarDeclarator {
                node: decl,
                exported,
                line,
            });
        }
    }
    stack[base..].reverse();
}

fn handle_js_variable_declarator<'tree>(
    ctx: &mut ParseCtx<'_>,
    decl: Node<'tree>,
    exported: bool,
    line: u32,
    stack: &mut Vec<JsWalkAction<'tree>>,
) {
    let is_module_scope = ctx.scope_stack.len() == 1;
    let Some(name_node) = decl.child_by_field_name("name") else {
        return;
    };
    let value_raw = decl.child_by_field_name("value");
    let value = value_raw.map(unwrap_js_expr);

    // 1. Check CommonJS `require("...")` / `await import("...")` / `require("...").prop`
    if let Some(val_node) = value {
        let unwrapped_await = if val_node.kind() == "await_expression" {
            val_node
                .named_child(0)
                .map(unwrap_js_expr)
                .unwrap_or(val_node)
        } else {
            val_node
        };
        if let Some((raw_module, member_prop)) =
            extract_require_or_import_target(ctx, unwrapped_await)
        {
            let mut imported_names = Vec::new();
            let mut bindings = Vec::new();
            match name_node.kind() {
                "identifier" => {
                    let local = ctx.text(name_node).trim().to_owned();
                    if !local.is_empty() {
                        if let Some(prop) = member_prop {
                            imported_names.push(prop.clone());
                            bindings.push(ExtractedImportBinding {
                                local_name: local,
                                imported_name: Some(prop),
                                kind: ImportBindingKind::Named,
                            });
                        } else {
                            bindings.push(ExtractedImportBinding {
                                local_name: local.clone(),
                                imported_name: None,
                                kind: ImportBindingKind::Default,
                            });
                            bindings.push(ExtractedImportBinding {
                                local_name: local,
                                imported_name: None,
                                kind: ImportBindingKind::Namespace,
                            });
                        }
                    }
                }
                "object_pattern" => {
                    if let Some(prop) = member_prop {
                        let synth = format!("__cjs_prop_{line}_{prop}");
                        imported_names.push(prop.clone());
                        bindings.push(ExtractedImportBinding {
                            local_name: synth.clone(),
                            imported_name: Some(prop),
                            kind: ImportBindingKind::Named,
                        });
                        collect_object_pattern_aliases(ctx, name_node, &synth);
                    } else {
                        collect_require_object_pattern(
                            ctx,
                            name_node,
                            line,
                            &mut imported_names,
                            &mut bindings,
                        );
                    }
                }
                _ => {}
            }
            ctx.file.imports.push(ExtractedImport {
                raw_module,
                imported_names,
                bindings,
                line,
            });
            return;
        }
    }

    // 2. Destructuring of an identifier or member chain (`const { group, indent: ind } = builders;` or `doc.builders`)
    if name_node.kind() == "object_pattern" {
        if let Some(val_node) = value {
            if matches!(val_node.kind(), "identifier" | "member_expression") {
                let chain = normalize_js_receiver(ctx.text(val_node));
                if !chain.is_empty() {
                    collect_object_pattern_aliases(ctx, name_node, &chain);
                }
            }
            stack.push(JsWalkAction::Visit(val_node, false));
        }
        return;
    }

    // 3. Normal identifier binding
    let name = if name_node.kind() == "identifier" {
        ctx.text(name_node).trim().to_owned()
    } else {
        String::new()
    };

    let is_arrow_or_fn = value.is_some_and(is_js_fn_expr);
    if is_module_scope && !name.is_empty() {
        let sym_kind = if is_arrow_or_fn {
            SymKind::Fn
        } else {
            SymKind::Const
        };
        let is_async =
            is_arrow_or_fn && value.is_some_and(|v| ctx.text(v).trim_start().starts_with("async "));
        let sig = if is_arrow_or_fn {
            let params = value
                .and_then(|v| ctx.field_text(v, "parameters"))
                .unwrap_or("()");
            let prefix = if is_async { "async fn" } else { "fn" };
            format!("{prefix} {name}{params}")
        } else {
            format!("const {name}")
        };
        let mut flags = if exported { sym_flags::PUBLIC } else { 0 };
        if is_async {
            flags |= sym_flags::ASYNC;
        }
        let sym_idx = ctx.push_symbol(decl, name.clone(), sym_kind, sig, None, flags, Vec::new());
        if exported {
            ctx.file.exports.push(ExtractedExport {
                exported_name: name.clone(),
                local_name: name.clone(),
                target_local_idx: Some(sym_idx),
                reexport_module: None,
                is_namespace: false,
            });
        }
        if let Some(val_node) = value {
            if val_node.kind() == "object" {
                ctx.scope_stack.push(sym_idx);
                stack.push(JsWalkAction::PopScope);
                push_js_object_members(ctx, val_node, false, Some(sym_idx), stack);
            } else {
                if matches!(val_node.kind(), "identifier" | "member_expression") {
                    let chain = normalize_js_receiver(ctx.text(val_node));
                    if !chain.is_empty() && chain != name {
                        ctx.file.local_aliases.push(ExtractedLocalAlias {
                            local_name: name,
                            source_chain: chain,
                            property: None,
                        });
                    }
                }
                ctx.scope_stack.push(sym_idx);
                stack.push(JsWalkAction::PopScope);
                stack.push(JsWalkAction::Visit(val_node, false));
            }
        }
    } else if let Some(val_node) = value {
        stack.push(JsWalkAction::Visit(val_node, false));
    }
}

fn try_extract_cjs_assignment_export<'tree>(
    ctx: &mut ParseCtx<'_>,
    node: Node<'tree>,
    stack: &mut Vec<JsWalkAction<'tree>>,
) -> bool {
    let Some(left) = node.child_by_field_name("left") else {
        return false;
    };
    if left.kind() != "member_expression" {
        return false;
    }
    let Some(right_raw) = node.child_by_field_name("right") else {
        return false;
    };
    let right = unwrap_js_expr(right_raw);
    let left_txt = normalize_js_receiver(ctx.text(left));

    if left_txt == "module.exports" {
        match right.kind() {
            "identifier" => {
                let local = ctx.text(right).trim().to_owned();
                if !local.is_empty() {
                    ctx.file.exports.push(ExtractedExport {
                        exported_name: "default".to_owned(),
                        local_name: local,
                        target_local_idx: None,
                        reexport_module: None,
                        is_namespace: false,
                    });
                }
            }
            "arrow_function" | "function_expression" | "function" | "generator_function" => {
                let sym_name = ctx
                    .field_text(right, "name")
                    .filter(|n| !n.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let sym_idx = extract_js_fn(ctx, right, sym_name.clone(), true, stack);
                ctx.file.exports.push(ExtractedExport {
                    exported_name: "default".to_owned(),
                    local_name: sym_name,
                    target_local_idx: Some(sym_idx),
                    reexport_module: None,
                    is_namespace: false,
                });
            }
            "class" | "class_declaration" => {
                let sym_name = ctx
                    .field_text(right, "name")
                    .filter(|n| !n.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let cls_idx = extract_js_class(ctx, right, sym_name.clone(), true, stack);
                ctx.file.exports.push(ExtractedExport {
                    exported_name: "default".to_owned(),
                    local_name: sym_name,
                    target_local_idx: Some(cls_idx),
                    reexport_module: None,
                    is_namespace: false,
                });
            }
            "object" => {
                push_js_object_members(ctx, right, true, None, stack);
            }
            _ => {
                stack.push(JsWalkAction::Visit(right, false));
            }
        }
        return true;
    }

    let prop_opt = left_txt
        .strip_prefix("module.exports.")
        .or_else(|| left_txt.strip_prefix("exports."));
    if let Some(prop) = prop_opt
        && !prop.is_empty()
        && !prop.contains('.')
    {
        if is_js_fn_expr(right) {
            let sym_idx = extract_js_fn(ctx, right, prop.to_owned(), true, stack);
            ctx.file.exports.push(ExtractedExport {
                exported_name: prop.to_owned(),
                local_name: prop.to_owned(),
                target_local_idx: Some(sym_idx),
                reexport_module: None,
                is_namespace: false,
            });
            return true;
        }
        if right.kind() == "identifier" {
            let local = ctx.text(right).trim().to_owned();
            if !local.is_empty() {
                ctx.file.exports.push(ExtractedExport {
                    exported_name: prop.to_owned(),
                    local_name: local,
                    target_local_idx: None,
                    reexport_module: None,
                    is_namespace: false,
                });
            }
            return true;
        }
        if right.kind() == "object" {
            let sym_idx = ctx.push_symbol(
                node,
                prop.to_owned(),
                SymKind::Const,
                format!("const {prop}"),
                None,
                sym_flags::PUBLIC,
                Vec::new(),
            );
            ctx.file.exports.push(ExtractedExport {
                exported_name: prop.to_owned(),
                local_name: prop.to_owned(),
                target_local_idx: Some(sym_idx),
                reexport_module: None,
                is_namespace: false,
            });
            ctx.scope_stack.push(sym_idx);
            stack.push(JsWalkAction::PopScope);
            push_js_object_members(ctx, right, false, Some(sym_idx), stack);
            return true;
        }
    }

    false
}

fn extract_require_or_import_module(ctx: &ParseCtx<'_>, node: Node<'_>) -> Option<String> {
    let n = unwrap_js_expr(node);
    if n.kind() != "call_expression" {
        return None;
    }
    let func = n.child_by_field_name("function")?;
    let is_loader =
        func.kind() == "import" || (func.kind() == "identifier" && ctx.text(func) == "require");
    if !is_loader {
        return None;
    }
    let args = n.child_by_field_name("arguments")?;
    first_string_arg(ctx, args)
}

fn extract_require_or_import_target(
    ctx: &ParseCtx<'_>,
    node: Node<'_>,
) -> Option<(String, Option<String>)> {
    if let Some(m) = extract_require_or_import_module(ctx, node) {
        return Some((m, None));
    }
    if node.kind() == "member_expression"
        && let Some(obj) = node.child_by_field_name("object")
        && let Some(m) = extract_require_or_import_module(ctx, obj)
    {
        let prop = ctx
            .field_text(node, "property")
            .map(str::to_owned)
            .filter(|p| !p.is_empty());
        return Some((m, prop));
    }
    None
}

fn collect_require_object_pattern(
    ctx: &mut ParseCtx<'_>,
    pattern: Node<'_>,
    line: u32,
    imported_names: &mut Vec<String>,
    bindings: &mut Vec<ExtractedImportBinding>,
) {
    let mut cursor = pattern.walk();
    for child in pattern.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                let name = ctx.text(child).trim().to_owned();
                if !name.is_empty() {
                    imported_names.push(name.clone());
                    bindings.push(ExtractedImportBinding {
                        local_name: name.clone(),
                        imported_name: Some(name),
                        kind: ImportBindingKind::Named,
                    });
                }
            }
            "object_assignment_pattern" => {
                if let Some(left) = child.child_by_field_name("left") {
                    let name = ctx.text(left).trim().to_owned();
                    if !name.is_empty() {
                        imported_names.push(name.clone());
                        bindings.push(ExtractedImportBinding {
                            local_name: name.clone(),
                            imported_name: Some(name),
                            kind: ImportBindingKind::Named,
                        });
                    }
                }
            }
            "pair_pattern" => {
                let key = ctx
                    .field_text(child, "key")
                    .map(unquote_str)
                    .unwrap_or_default();
                let Some(val) = child.child_by_field_name("value") else {
                    continue;
                };
                if key.is_empty() {
                    continue;
                }
                let val_target = if val.kind() == "assignment_pattern" {
                    val.child_by_field_name("left").unwrap_or(val)
                } else {
                    val
                };
                match val_target.kind() {
                    "identifier" => {
                        let local = ctx.text(val_target).trim().to_owned();
                        if !local.is_empty() {
                            imported_names.push(key.clone());
                            bindings.push(ExtractedImportBinding {
                                local_name: local,
                                imported_name: Some(key),
                                kind: ImportBindingKind::Named,
                            });
                        }
                    }
                    "object_pattern" => {
                        let synth = format!("__cjs_nested_{line}_{key}");
                        imported_names.push(key.clone());
                        bindings.push(ExtractedImportBinding {
                            local_name: synth.clone(),
                            imported_name: Some(key),
                            kind: ImportBindingKind::Named,
                        });
                        collect_object_pattern_aliases(ctx, val_target, &synth);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn collect_object_pattern_aliases(
    ctx: &mut ParseCtx<'_>,
    root_pattern: Node<'_>,
    root_source_chain: &str,
) {
    let mut stack: Vec<(Node<'_>, String, usize)> =
        vec![(root_pattern, root_source_chain.to_owned(), 0)];
    while let Some((pattern, source_chain, depth)) = stack.pop() {
        let mut nested: Vec<(Node<'_>, String, usize)> = Vec::new();
        let mut cursor = pattern.walk();
        for child in pattern.named_children(&mut cursor) {
            match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = ctx.text(child).trim().to_owned();
                    if !name.is_empty() {
                        ctx.file.local_aliases.push(ExtractedLocalAlias {
                            local_name: name.clone(),
                            source_chain: source_chain.clone(),
                            property: Some(name),
                        });
                    }
                }
                "object_assignment_pattern" => {
                    if let Some(left) = child.child_by_field_name("left") {
                        let name = ctx.text(left).trim().to_owned();
                        if !name.is_empty() {
                            ctx.file.local_aliases.push(ExtractedLocalAlias {
                                local_name: name.clone(),
                                source_chain: source_chain.clone(),
                                property: Some(name),
                            });
                        }
                    }
                }
                "pair_pattern" => {
                    let key = ctx
                        .field_text(child, "key")
                        .map(unquote_str)
                        .unwrap_or_default();
                    let Some(val) = child.child_by_field_name("value") else {
                        continue;
                    };
                    if key.is_empty() {
                        continue;
                    }
                    let val_target = if val.kind() == "assignment_pattern" {
                        val.child_by_field_name("left").unwrap_or(val)
                    } else {
                        val
                    };
                    match val_target.kind() {
                        "identifier" => {
                            let local = ctx.text(val_target).trim().to_owned();
                            if !local.is_empty() {
                                ctx.file.local_aliases.push(ExtractedLocalAlias {
                                    local_name: local,
                                    source_chain: source_chain.clone(),
                                    property: Some(key),
                                });
                            }
                        }
                        "object_pattern" if depth < MAX_PATTERN_ALIAS_DEPTH => {
                            let nested_chain = format!("{source_chain}.{key}");
                            nested.push((val_target, nested_chain, depth + 1));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        for item in nested.into_iter().rev() {
            stack.push(item);
        }
    }
}

fn collect_js_import_bindings(
    ctx: &ParseCtx<'_>,
    root: Node<'_>,
    out_names: &mut Vec<String>,
    out_bindings: &mut Vec<ExtractedImportBinding>,
) {
    let mut stack = vec![root];
    let mut steps = 0usize;
    while let Some(node) = stack.pop() {
        steps += 1;
        if steps > MAX_AST_WALK_STEPS {
            break;
        }
        match node.kind() {
            "import_clause" => {
                let base = stack.len();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "identifier" {
                        let local = ctx.text(child).trim().to_owned();
                        if !local.is_empty() {
                            out_bindings.push(ExtractedImportBinding {
                                local_name: local,
                                imported_name: None,
                                kind: ImportBindingKind::Default,
                            });
                        }
                    } else {
                        stack.push(child);
                    }
                }
                stack[base..].reverse();
                continue;
            }
            "namespace_import" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "identifier" {
                        let local = ctx.text(child).trim().to_owned();
                        if !local.is_empty() {
                            out_bindings.push(ExtractedImportBinding {
                                local_name: local,
                                imported_name: None,
                                kind: ImportBindingKind::Namespace,
                            });
                        }
                    }
                }
                continue;
            }
            "import_specifier" => {
                if let Some(orig) = ctx.field_text(node, "name").map(unquote_str)
                    && !orig.is_empty()
                {
                    let local = ctx
                        .field_text(node, "alias")
                        .map(unquote_str)
                        .filter(|a| !a.is_empty())
                        .unwrap_or_else(|| orig.clone());
                    if orig == "default" {
                        out_bindings.push(ExtractedImportBinding {
                            local_name: local,
                            imported_name: None,
                            kind: ImportBindingKind::Default,
                        });
                    } else {
                        out_names.push(orig.clone());
                        out_bindings.push(ExtractedImportBinding {
                            local_name: local,
                            imported_name: Some(orig),
                            kind: ImportBindingKind::Named,
                        });
                    }
                }
                continue;
            }
            _ => {}
        }
        let base = stack.len();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
        stack[base..].reverse();
    }
}

fn check_js_call_seams<'tree>(
    ctx: &mut ParseCtx<'_>,
    callee: &str,
    recv: Option<&str>,
    call_node: Node<'tree>,
    line: u32,
    stack: &mut Vec<JsWalkAction<'tree>>,
) -> bool {
    let owner = ctx.current_scope();
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    if callee == "invoke" {
        if let Some(cmd) = first_string_arg(ctx, args) {
            ctx.push_seam(
                SeamMarkerKind::TauriCmd,
                cmd,
                owner,
                SeamRole::Consumer,
                line,
            );
        }
    } else if matches!(callee, "request" | "dispatch" | "invokeRpc" | "rpcCall") {
        if let Some(method) = first_string_arg(ctx, args) {
            ctx.push_seam(
                SeamMarkerKind::RpcMethod,
                method,
                owner,
                SeamRole::Consumer,
                line,
            );
        }
    } else if callee == "fetch"
        || (recv.is_some() && matches!(callee, "get" | "post" | "put" | "delete" | "patch"))
    {
        if let Some(arg) = first_string_arg(ctx, args)
            && arg.starts_with('/')
        {
            let role = if recv.is_some_and(|r| r == "app" || r == "router") {
                SeamRole::Provider
            } else {
                SeamRole::Consumer
            };
            ctx.push_seam(SeamMarkerKind::HttpRoute, arg, owner, role, line);
        }
    } else if matches!(callee, "it" | "test" | "describe")
        && ctx.file.is_test_file
        && let Some(title) = first_string_arg(ctx, args)
    {
        let sym_name = title
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();
        if !sym_name.is_empty() {
            let sym_idx = ctx.push_symbol(
                call_node,
                sym_name,
                SymKind::Test,
                format!("{callee}({title})"),
                None,
                sym_flags::IS_TEST,
                Vec::new(),
            );
            ctx.scope_stack.push(sym_idx);
            stack.push(JsWalkAction::PopScope);
            let base = stack.len();
            let mut cursor = args.walk();
            for ch in args.named_children(&mut cursor) {
                if is_js_fn_expr(ch) {
                    stack.push(JsWalkAction::Visit(ch, false));
                }
            }
            stack[base..].reverse();
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Go Extractor (iterative work-stack)
// ---------------------------------------------------------------------------

fn walk_go(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "import_spec" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(path) = ctx.field_text(node, "path") {
                            ctx.file.imports.push(ExtractedImport {
                                raw_module: unquote_str(path),
                                imported_names: Vec::new(),
                                bindings: Vec::new(),
                                line,
                            });
                        }
                        continue;
                    }
                    "type_spec" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let is_iface = node
                                .child_by_field_name("type")
                                .is_some_and(|t| t.kind() == "interface_type");
                            let kind = if is_iface {
                                SymKind::Interface
                            } else {
                                SymKind::Struct
                            };
                            let flags = if name.chars().next().is_some_and(|c| c.is_uppercase()) {
                                sym_flags::PUBLIC
                            } else {
                                0
                            };
                            ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("type {name}"),
                                None,
                                flags,
                                Vec::new(),
                            );
                        }
                        continue;
                    }
                    "function_declaration" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let params = ctx.field_text(node, "parameters").unwrap_or("()");
                            let is_test = name.starts_with("Test") || name.starts_with("Benchmark");
                            let kind = if is_test { SymKind::Test } else { SymKind::Fn };
                            let mut flags = if is_test { sym_flags::IS_TEST } else { 0 };
                            if name.chars().next().is_some_and(|c| c.is_uppercase()) {
                                flags |= sym_flags::PUBLIC;
                            }
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("func {name}{params}"),
                                None,
                                flags,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "method_declaration" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        let recv_txt = ctx.field_text(node, "receiver").unwrap_or("");
                        let recv_ty = recv_txt
                            .split_whitespace()
                            .last()
                            .unwrap_or("")
                            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
                        let parent = ctx
                            .file
                            .symbols
                            .iter()
                            .find(|s| s.name == recv_ty)
                            .map(|s| s.local_idx);
                        let params = ctx.field_text(node, "parameters").unwrap_or("()");
                        let sym_idx = ctx.push_symbol(
                            node,
                            name.clone(),
                            SymKind::Method,
                            format!("func ({recv_ty}) {name}{params}"),
                            parent,
                            0,
                            Vec::new(),
                        );
                        if let Some(body) = node.child_by_field_name("body") {
                            ctx.scope_stack.push(sym_idx);
                            stack.push(WalkAction::PopScope);
                            stack.push(WalkAction::Visit(body, ()));
                        }
                        continue;
                    }
                    "call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            match func.kind() {
                                "identifier" => {
                                    ctx.push_call(ctx.text(func).to_owned(), None, line, false)
                                }
                                "selector_expression" => {
                                    let op =
                                        ctx.field_text(func, "operand").unwrap_or("").to_owned();
                                    let fld =
                                        ctx.field_text(func, "field").unwrap_or("").to_owned();
                                    ctx.push_call(fld, Some(op), line, false);
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, ());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// C / C++ Extractor (iterative work-stack)
// ---------------------------------------------------------------------------

fn walk_c_cpp(ctx: &mut ParseCtx<'_>, root: Node<'_>, initial_extern_c: bool) {
    let mut stack: Vec<WalkAction<'_, bool>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, initial_extern_c));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, in_extern_c) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "preproc_include" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(path) = ctx.field_text(node, "path") {
                            let clean = path
                                .trim_matches(|c| c == '"' || c == '<' || c == '>')
                                .to_owned();
                            ctx.file.imports.push(ExtractedImport {
                                raw_module: clean,
                                imported_names: Vec::new(),
                                bindings: Vec::new(),
                                line,
                            });
                        }
                        continue;
                    }
                    "linkage_specification" => {
                        let is_c = ctx.text(node).contains("\"C\"");
                        push_named_children(&mut stack, node, in_extern_c || is_c);
                        continue;
                    }
                    "class_specifier" | "struct_specifier" | "enum_specifier" => {
                        if let Some(name) = ctx.field_text(node, "name") {
                            let kind = match node.kind() {
                                "class_specifier" => SymKind::Class,
                                "enum_specifier" => SymKind::Enum,
                                _ => SymKind::Struct,
                            };
                            let cls_idx = ctx.push_symbol(
                                node,
                                name.to_owned(),
                                kind,
                                format!("{} {name}", kind.label()),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(cls_idx);
                                ctx.class_stack.push(cls_idx);
                                stack.push(WalkAction::PopScopeAndClass);
                                stack.push(WalkAction::Visit(body, in_extern_c));
                            }
                            continue;
                        }
                    }
                    "function_definition" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(decl) = node.child_by_field_name("declarator")
                            && let Some(name) = extract_c_fn_name(ctx, decl)
                        {
                            let flags = if in_extern_c {
                                sym_flags::PUBLIC | sym_flags::FFI_EXTERN
                            } else {
                                sym_flags::PUBLIC
                            };
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                if ctx.current_class().is_some() {
                                    SymKind::Method
                                } else {
                                    SymKind::Fn
                                },
                                format!("fn {name}()"),
                                ctx.current_class(),
                                flags,
                                Vec::new(),
                            );
                            if in_extern_c {
                                ctx.push_seam(
                                    SeamMarkerKind::ExternC,
                                    name,
                                    sym_idx,
                                    SeamRole::Provider,
                                    line,
                                );
                            }
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, false));
                            }
                            continue;
                        }
                    }
                    "call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            let raw = ctx.text(func);
                            let name = raw.rsplit(['.', ':', '>']).next().unwrap_or(raw).to_owned();
                            ctx.push_call(name, None, line, false);
                        }
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, in_extern_c);
            }
        }
    }
}

fn extract_c_fn_name(ctx: &ParseCtx<'_>, root_decl: Node<'_>) -> Option<String> {
    let mut stack = vec![root_decl];
    let mut steps = 0usize;
    while let Some(decl) = stack.pop() {
        steps += 1;
        if steps > MAX_C_DECL_STEPS {
            break;
        }
        if matches!(
            decl.kind(),
            "identifier" | "field_identifier" | "qualified_identifier"
        ) {
            let raw = ctx.text(decl);
            return Some(raw.rsplit("::").next().unwrap_or(raw).to_owned());
        }
        if let Some(inner) = decl.child_by_field_name("declarator") {
            stack.push(inner);
            continue;
        }
        let base = stack.len();
        let mut cursor = decl.walk();
        for ch in decl.named_children(&mut cursor) {
            stack.push(ch);
        }
        stack[base..].reverse();
    }
    None
}

// ---------------------------------------------------------------------------
// Java / C# Extractor (iterative work-stack)
// ---------------------------------------------------------------------------

fn walk_java_cs(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "import_declaration" | "using_directive" => {
                        let line = node.start_position().row as u32 + 1;
                        let clean = ctx
                            .text(node)
                            .trim_start_matches("import")
                            .trim_start_matches("using")
                            .trim_start_matches("static")
                            .trim()
                            .trim_end_matches(';')
                            .trim()
                            .to_owned();
                        if !clean.is_empty() {
                            ctx.file.imports.push(ExtractedImport {
                                raw_module: clean,
                                imported_names: Vec::new(),
                                bindings: Vec::new(),
                                line,
                            });
                        }
                        continue;
                    }
                    "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration" => {
                        if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                            let kind = match node.kind() {
                                "interface_declaration" => SymKind::Interface,
                                "enum_declaration" => SymKind::Enum,
                                _ => SymKind::Class,
                            };
                            let cls_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("{} {name}", kind.label()),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(cls_idx);
                                ctx.class_stack.push(cls_idx);
                                stack.push(WalkAction::PopScopeAndClass);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "method_declaration" | "constructor_declaration" => {
                        if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                            let txt = ctx.text(node);
                            let is_test = txt.contains("@Test")
                                || txt.contains("[Fact]")
                                || txt.contains("[Test]");
                            let kind = if is_test {
                                SymKind::Test
                            } else {
                                SymKind::Method
                            };
                            let flags = if is_test { sym_flags::IS_TEST } else { 0 };
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("method {name}()"),
                                ctx.current_class(),
                                flags,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "method_invocation" | "invocation_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        let name = ctx
                            .field_text(node, "name")
                            .or_else(|| {
                                node.child_by_field_name("function")
                                    .map(|f| ctx.text(f).rsplit('.').next().unwrap_or(""))
                            })
                            .unwrap_or("")
                            .to_owned();
                        let obj = ctx.field_text(node, "object").map(str::to_owned);
                        let is_self = obj.as_deref() == Some("this");
                        ctx.push_call(name, obj, line, is_self);
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, ());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Ruby / PHP / Bash / JSON Extractors (iterative work-stack)
// ---------------------------------------------------------------------------

fn walk_ruby(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "class" | "module" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let kind = if node.kind() == "module" {
                                SymKind::Module
                            } else {
                                SymKind::Class
                            };
                            let cls_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("{} {name}", kind.label()),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(cls_idx);
                                ctx.class_stack.push(cls_idx);
                                stack.push(WalkAction::PopScopeAndClass);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "method" | "singleton_method" => {
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        if !name.is_empty() {
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                if ctx.current_class().is_some() {
                                    SymKind::Method
                                } else {
                                    SymKind::Fn
                                },
                                format!("def {name}"),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "call" => {
                        let line = node.start_position().row as u32 + 1;
                        let method = ctx.field_text(node, "method").unwrap_or("").to_owned();
                        if method == "require" || method == "require_relative" {
                            if let Some(args) = node.child_by_field_name("arguments")
                                && let Some(mod_path) = first_string_arg(ctx, args)
                            {
                                ctx.file.imports.push(ExtractedImport {
                                    raw_module: mod_path,
                                    imported_names: Vec::new(),
                                    bindings: Vec::new(),
                                    line,
                                });
                            }
                        } else {
                            let recv = ctx.field_text(node, "receiver").map(str::to_owned);
                            ctx.push_call(method, recv, line, false);
                        }
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, ());
            }
        }
    }
}

fn walk_php(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "class_declaration" | "interface_declaration" | "trait_declaration" => {
                        if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                            let kind = match node.kind() {
                                "interface_declaration" => SymKind::Interface,
                                "trait_declaration" => SymKind::Trait,
                                _ => SymKind::Class,
                            };
                            let cls_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                kind,
                                format!("{} {name}", kind.label()),
                                None,
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(cls_idx);
                                ctx.class_stack.push(cls_idx);
                                stack.push(WalkAction::PopScopeAndClass);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "function_definition" | "method_declaration" => {
                        if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                if node.kind() == "method_declaration" {
                                    SymKind::Method
                                } else {
                                    SymKind::Fn
                                },
                                format!("function {name}()"),
                                ctx.current_class(),
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "function_call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(func) = node.child_by_field_name("function") {
                            ctx.push_call(ctx.text(func).to_owned(), None, line, false);
                        }
                    }
                    "member_call_expression" => {
                        let line = node.start_position().row as u32 + 1;
                        let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
                        let obj = ctx.field_text(node, "object").map(str::to_owned);
                        let is_self = obj.as_deref() == Some("$this");
                        ctx.push_call(name, obj, line, is_self);
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, ());
            }
        }
    }
}

fn walk_bash(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let mut stack: Vec<WalkAction<'_, ()>> = Vec::with_capacity(64);
    stack.push(WalkAction::Visit(root, ()));
    let mut steps = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            WalkAction::PopScope => {
                ctx.scope_stack.pop();
            }
            WalkAction::PopClass => {
                ctx.class_stack.pop();
            }
            WalkAction::PopScopeAndClass => {
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
            }
            WalkAction::Visit(node, ()) => {
                steps += 1;
                if steps > MAX_AST_WALK_STEPS {
                    break;
                }
                match node.kind() {
                    "function_definition" => {
                        if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                            let sym_idx = ctx.push_symbol(
                                node,
                                name.clone(),
                                SymKind::Fn,
                                format!("fn {name}()"),
                                None,
                                sym_flags::PUBLIC,
                                Vec::new(),
                            );
                            if let Some(body) = node.child_by_field_name("body") {
                                ctx.scope_stack.push(sym_idx);
                                stack.push(WalkAction::PopScope);
                                stack.push(WalkAction::Visit(body, ()));
                            }
                            continue;
                        }
                    }
                    "command" => {
                        let line = node.start_position().row as u32 + 1;
                        if let Some(name_node) = node.child_by_field_name("name") {
                            let name = ctx.text(name_node).to_owned();
                            if matches!(name.as_str(), "source" | ".") {
                                let mut cursor = node.walk();
                                if let Some(arg) = node.named_children(&mut cursor).nth(1) {
                                    ctx.file.imports.push(ExtractedImport {
                                        raw_module: unquote_str(ctx.text(arg)),
                                        imported_names: Vec::new(),
                                        bindings: Vec::new(),
                                        line,
                                    });
                                }
                            } else {
                                ctx.push_call(name, None, line, false);
                            }
                        }
                    }
                    _ => {}
                }
                push_named_children(&mut stack, node, ());
            }
        }
    }
}

fn walk_json(ctx: &mut ParseCtx<'_>, root: Node<'_>) {
    let fname = ctx.file.rel_path.rsplit('/').next().unwrap_or("");
    let is_mcp_file = matches!(
        fname,
        "mcp.json" | ".mcp.json" | "claude_desktop_config.json" | "mcp_servers.json"
    ) || fname.contains("mcp");
    let is_package_json = fname == "package.json";
    if !is_package_json && !is_mcp_file && !matches!(fname, "tauri.conf.json" | "Cargo.json") {
        return;
    }

    let mut stack: Vec<Node<'_>> = Vec::with_capacity(64);
    stack.push(root);
    let mut steps = 0usize;
    while let Some(node) = stack.pop() {
        steps += 1;
        if steps > MAX_AST_WALK_STEPS {
            break;
        }
        if node.kind() == "pair" {
            let line = node.start_position().row as u32 + 1;
            let key = ctx
                .field_text(node, "key")
                .map(unquote_str)
                .unwrap_or_default();

            if is_package_json
                && key == "name"
                && !ctx
                    .file
                    .symbols
                    .iter()
                    .any(|s| s.qualname.starts_with("npm:"))
            {
                if let Some(val) = node.child_by_field_name("value")
                    && val.kind() == "string"
                {
                    let pkg = unquote_str(ctx.text(val));
                    if !pkg.is_empty() {
                        let idx = ctx.file.symbols.len();
                        let ast_hash = xxh3_64_with_seed(pkg.as_bytes(), 0xAE61_4901);
                        ctx.file.symbols.push(ExtractedSymbol {
                            local_idx: idx,
                            parent_local_idx: None,
                            name: pkg.clone(),
                            qualname: format!("npm:{pkg}"),
                            signature: format!("npm {pkg}"),
                            start_line: line,
                            end_line: line,
                            kind: SymKind::Module,
                            lang: ctx.file.lang,
                            flags: sym_flags::PUBLIC,
                            ast_hash,
                            base_names: Vec::new(),
                            surface_hints: Vec::new(),
                        });
                    }
                }
                continue;
            }

            if is_mcp_file && matches!(key.as_str(), "mcpServers" | "servers") {
                if let Some(val) = node.child_by_field_name("value") {
                    let mut cursor = val.walk();
                    for child in val.named_children(&mut cursor) {
                        if child.kind() == "pair"
                            && let Some(key_node) = child.child_by_field_name("key")
                        {
                            let server_name = unquote_str(ctx.text(key_node));
                            if server_name.is_empty() {
                                continue;
                            }
                            // Hash only the server key node to never touch nested secret env values.
                            let server_idx = ctx.push_symbol(
                                key_node,
                                server_name.clone(),
                                SymKind::Endpoint,
                                format!("mcpServers.{server_name}"),
                                None,
                                sym_flags::MCP_TOOL,
                                Vec::new(),
                            );
                            if let Some(srv_obj) = child.child_by_field_name("value") {
                                extract_mcp_server_entry(ctx, srv_obj, server_idx);
                            }
                        }
                    }
                }
                continue;
            }

            if matches!(
                key.as_str(),
                "scripts"
                    | "mcpServers"
                    | "dependencies"
                    | "devDependencies"
                    | "peerDependencies"
                    | "optionalDependencies"
            ) {
                let is_npm_dep = is_package_json
                    && matches!(
                        key.as_str(),
                        "dependencies"
                            | "devDependencies"
                            | "peerDependencies"
                            | "optionalDependencies"
                    );
                if let Some(val) = node.child_by_field_name("value") {
                    let mut cursor = val.walk();
                    for child in val.named_children(&mut cursor) {
                        if child.kind() == "pair"
                            && let Some(subk) = ctx.field_text(child, "key").map(unquote_str)
                        {
                            let child_line = child.start_position().row as u32 + 1;
                            ctx.push_symbol(
                                child,
                                subk.clone(),
                                SymKind::Const,
                                format!("{key}.{subk}"),
                                None,
                                0,
                                Vec::new(),
                            );
                            if is_npm_dep && !subk.is_empty() {
                                ctx.file.imports.push(ExtractedImport {
                                    raw_module: format!("npm:{subk}"),
                                    imported_names: Vec::new(),
                                    bindings: Vec::new(),
                                    line: child_line,
                                });
                            }
                        }
                    }
                }
                continue;
            }
        }
        let base = stack.len();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
        stack[base..].reverse();
    }
}

fn extract_mcp_server_entry(ctx: &mut ParseCtx<'_>, srv_obj: Node<'_>, server_idx: usize) {
    let mut cursor = srv_obj.walk();
    for field_pair in srv_obj.named_children(&mut cursor) {
        if field_pair.kind() != "pair" {
            continue;
        }
        let Some(fkey) = ctx.field_text(field_pair, "key").map(unquote_str) else {
            continue;
        };
        let line = field_pair.start_position().row as u32 + 1;
        match fkey.as_str() {
            "command" => {
                if let Some(val) = field_pair.child_by_field_name("value")
                    && val.kind() == "string"
                {
                    let cmd = unquote_str(ctx.text(val));
                    if !cmd.is_empty() {
                        ctx.file.imports.push(ExtractedImport {
                            raw_module: format!("mcp_cmd:{cmd}"),
                            imported_names: Vec::new(),
                            bindings: Vec::new(),
                            line,
                        });
                    }
                }
            }
            "args" => {
                if let Some(arr) = field_pair.child_by_field_name("value") {
                    let mut ac = arr.walk();
                    for item in arr.named_children(&mut ac) {
                        if item.kind() == "string" {
                            let arg = unquote_str(ctx.text(item));
                            if !arg.is_empty() && !arg.starts_with('-') && !arg.contains('=') {
                                ctx.file.imports.push(ExtractedImport {
                                    raw_module: format!("mcp_arg:{arg}"),
                                    imported_names: vec![arg],
                                    bindings: Vec::new(),
                                    line,
                                });
                            }
                        }
                    }
                }
            }
            "env" => {
                // SECURITY: extract ONLY env variable key names; NEVER read, hash, or store values.
                if let Some(env_obj) = field_pair.child_by_field_name("value") {
                    let mut ec = env_obj.walk();
                    for env_pair in env_obj.named_children(&mut ec) {
                        if env_pair.kind() == "pair"
                            && let Some(env_key_node) = env_pair.child_by_field_name("key")
                        {
                            let env_key = unquote_str(ctx.text(env_key_node));
                            if !env_key.is_empty() {
                                ctx.push_symbol(
                                    env_key_node,
                                    format!("env:{env_key}"),
                                    SymKind::Const,
                                    format!("env {env_key}"),
                                    Some(server_idx),
                                    0,
                                    Vec::new(),
                                );
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Structural Fallback Extractor (SQL, Proto, YAML, TOML, Markdown, Kotlin/Swift/Dart/Zig/Lua)
// ---------------------------------------------------------------------------

fn extract_structural_fallback(ctx: &mut ParseCtx<'_>) {
    match ctx.file.lang {
        Lang::Markdown => {
            extract_markdown(ctx);
            return;
        }
        Lang::Toml => {
            extract_toml_manifest(ctx);
            return;
        }
        _ => {}
    }

    let text = ctx.source;
    let lang = ctx.file.lang;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("//")
            || line.starts_with('#')
            || line.starts_with("--")
        {
            continue;
        }
        match lang {
            Lang::Sql => extract_sql_line(ctx, line, line_no),
            Lang::Proto => extract_proto_line(ctx, line, line_no),
            Lang::Yaml => {
                if line.starts_with('[') && line.ends_with(']') {
                    let sec = line.trim_matches(|c| c == '[' || c == ']').to_owned();
                    ctx.push_line_sym(sec, SymKind::Module, line_no);
                }
            }
            _ => extract_generic_code_line(ctx, line, line_no),
        }
    }
}

fn md_fence_open(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let info = &trimmed[count..];
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, count))
}

fn md_fence_closes(line: &str, open: (char, usize)) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == open.0).count();
    count >= open.1 && trimmed[count..].trim().is_empty()
}

fn parse_atx_heading(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let level = trimmed.bytes().take_while(|&b| b == b'#').count();
    if level == 0 || level > 6 {
        return None;
    }
    let after = &trimmed[level..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let mut title = after.trim();
    // Strip optional CommonMark ATX closing `#` sequence preceded by whitespace
    let without_hashes = title.trim_end_matches('#');
    if without_hashes.len() < title.len()
        && (without_hashes.is_empty()
            || without_hashes.ends_with(' ')
            || without_hashes.ends_with('\t'))
    {
        title = without_hashes.trim();
    }
    if title.is_empty() {
        return None;
    }
    Some((level as u32, title.to_owned()))
}

fn extract_markdown(ctx: &mut ParseCtx<'_>) {
    let lines: Vec<&str> = ctx.source.lines().collect();
    if lines.is_empty() {
        return;
    }

    // Detect YAML frontmatter (`---` at line 1 until closing `---` or `...`).
    let mut body_start = 0usize;
    if lines[0].trim() == "---" {
        for (idx, l) in lines.iter().enumerate().skip(1) {
            let t = l.trim();
            if t == "---" || t == "..." {
                body_start = idx + 1;
                break;
            }
        }
    }

    let mut fence: Option<(char, usize)> = None;
    let mut open_stack: Vec<(u32, usize)> = Vec::new();
    let mut current_sec_idx = 0usize;
    let total_lines = ctx.file.line_count.max(lines.len() as u32);

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if let Some(active) = fence {
            if md_fence_closes(raw_line, active) {
                fence = None;
                continue;
            }
            if idx >= body_start {
                extract_markdown_refs(ctx, raw_line, line_no, current_sec_idx);
            }
            continue;
        }
        if let Some(opened) = md_fence_open(raw_line) {
            fence = Some(opened);
            continue;
        }
        if idx < body_start {
            continue;
        }

        if let Some((level, title)) = parse_atx_heading(raw_line) {
            while let Some(&(prev_lvl, prev_idx)) = open_stack.last() {
                if prev_lvl >= level {
                    open_stack.pop();
                    let start = ctx.file.symbols[prev_idx].start_line;
                    ctx.file.symbols[prev_idx].end_line = line_no.saturating_sub(1).max(start);
                } else {
                    break;
                }
            }
            let parent_idx = open_stack.last().map(|&(_, p)| p);
            let sym_idx = ctx.file.symbols.len();
            let ast_hash =
                xxh3_64_with_seed(title.as_bytes(), u64::from(line_no) ^ u64::from(level));
            let sig = format!("{} {title}", "#".repeat(level as usize));
            ctx.file.symbols.push(ExtractedSymbol {
                local_idx: sym_idx,
                parent_local_idx: parent_idx,
                name: title.clone(),
                qualname: format!("{}#{title}", ctx.file.rel_path),
                signature: compact_sig(&sig),
                start_line: line_no,
                end_line: total_lines,
                kind: SymKind::Section,
                lang: Lang::Markdown,
                flags: sym_flags::PUBLIC,
                ast_hash,
                base_names: Vec::new(),
                surface_hints: Vec::new(),
            });
            open_stack.push((level, sym_idx));
            current_sec_idx = sym_idx;
        }

        extract_markdown_refs(ctx, raw_line, line_no, current_sec_idx);
    }
}

fn is_ident_token(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn looks_like_code_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    s.contains('/')
        || [
            ".rs", ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".c", ".h",
            ".cc", ".cpp", ".hpp", ".java", ".cs", ".rb", ".php", ".sql", ".proto", ".toml",
            ".json",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn extract_markdown_refs(ctx: &mut ParseCtx<'_>, line: &str, line_no: u32, sec_idx: usize) {
    let mut seen_line_refs: BTreeSet<(Option<String>, String)> = BTreeSet::new();
    let mut push_ref = |path_hint: Option<String>, sym_name: String| {
        if sym_name.is_empty() && path_hint.is_none() {
            return;
        }
        if seen_line_refs.insert((path_hint.clone(), sym_name.clone())) {
            ctx.file.calls.push(ExtractedCallSite {
                caller_local_idx: sec_idx,
                callee_name: sym_name,
                receiver_hint: path_hint,
                line: line_no,
                is_self_or_this: false,
            });
        }
    };

    // 1. Markdown links `[label](target)`
    let mut rest = line;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        if let Some(close) = after.find(')') {
            let target = after[..close].trim();
            if !target.starts_with("http://")
                && !target.starts_with("https://")
                && !target.starts_with("mailto:")
                && !target.starts_with('#')
            {
                let (path_part, anchor) = target.split_once('#').unwrap_or((target, ""));
                let clean_path = path_part.trim().trim_start_matches("./");
                if looks_like_code_path(clean_path) {
                    let sym = if !anchor.is_empty() && is_ident_token(anchor) {
                        anchor.to_owned()
                    } else {
                        String::new()
                    };
                    push_ref(Some(clean_path.to_owned()), sym);
                }
            }
            rest = &after[close + 1..];
        } else {
            break;
        }
    }

    // 2. Backtick inline code `` `...` ``
    let mut bt = line;
    while let Some(s) = bt.find('`') {
        let after = &bt[s + 1..];
        if let Some(e) = after.find('`') {
            let span = after[..e].trim();
            if !span.is_empty() && span.len() <= 160 && !span.contains(' ') {
                if let Some((left, right)) = span.rsplit_once("::") {
                    let sym = right.trim_end_matches("()");
                    if looks_like_code_path(left) && is_ident_token(sym) {
                        push_ref(Some(left.to_owned()), sym.to_owned());
                    } else if is_ident_token(sym) && sym.len() >= 3 {
                        push_ref(None, sym.to_owned());
                    }
                } else if let Some((left, right)) = span.split_once('#') {
                    let sym = right.trim_end_matches("()");
                    if looks_like_code_path(left) && is_ident_token(sym) {
                        push_ref(Some(left.to_owned()), sym.to_owned());
                    }
                } else {
                    let clean = span.trim_end_matches("()");
                    if is_ident_token(clean) && clean.len() >= 3 {
                        push_ref(None, clean.to_owned());
                    }
                }
            }
            bt = &after[e + 1..];
        } else {
            break;
        }
    }

    // 3. `path::Symbol` & bare `callable()` tokens in line text
    for raw_tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '`' | '<' | '>' | '[' | ']')
    }) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '(' | ')' | '.' | ':'));
        if tok.is_empty() {
            continue;
        }
        if let Some((left, right)) = tok.rsplit_once("::") {
            let sym = right.split('(').next().unwrap_or("");
            if looks_like_code_path(left) && is_ident_token(sym) {
                push_ref(Some(left.to_owned()), sym.to_owned());
                continue;
            }
        }
        if let Some((left, _)) = raw_tok.split_once('(') {
            let clean = left.rsplit(['.', ':']).next().unwrap_or(left).trim();
            if is_ident_token(clean) && clean.len() >= 3 {
                push_ref(None, clean.to_owned());
            }
        }
    }
}

fn extract_toml_manifest(ctx: &mut ParseCtx<'_>) {
    let fname = ctx.file.rel_path.rsplit('/').next().unwrap_or("");
    let is_cargo = fname == "Cargo.toml";
    let is_pyproject = fname == "pyproject.toml";

    let mut cur_section = String::new();
    let mut in_pyproject_deps_array = false;

    for (idx, raw_line) in ctx.source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        // Strip inline TOML `#` comments outside quotes simply
        let no_comment = strip_toml_comment(raw_line);
        let line = no_comment.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            in_pyproject_deps_array = false;
            cur_section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_owned();
            if !cur_section.is_empty() {
                ctx.push_line_sym(cur_section.clone(), SymKind::Module, line_no);
            }
            continue;
        }

        if is_cargo {
            if cur_section == "package"
                && let Some((k, v)) = line.split_once('=')
                && k.trim() == "name"
            {
                let pkg = unquote_str(v.trim());
                if !pkg.is_empty() {
                    let sym_idx = ctx.file.symbols.len();
                    let ast_hash = xxh3_64_with_seed(pkg.as_bytes(), u64::from(line_no));
                    ctx.file.symbols.push(ExtractedSymbol {
                        local_idx: sym_idx,
                        parent_local_idx: None,
                        name: pkg.clone(),
                        qualname: format!("cargo:{pkg}"),
                        signature: format!("crate {pkg}"),
                        start_line: line_no,
                        end_line: line_no,
                        kind: SymKind::Module,
                        lang: Lang::Toml,
                        flags: sym_flags::PUBLIC,
                        ast_hash,
                        base_names: Vec::new(),
                        surface_hints: Vec::new(),
                    });
                }
            } else if is_cargo_dep_section(&cur_section)
                && let Some((k, rhs)) = line.split_once('=')
            {
                let dep_key = unquote_str(k.trim());
                if !dep_key.is_empty() {
                    let real_pkg =
                        extract_toml_inline_str(rhs, "package").unwrap_or_else(|| dep_key.clone());
                    let path_opt = extract_toml_inline_str(rhs, "path");
                    ctx.push_line_sym(format!("dep:{dep_key}"), SymKind::Const, line_no);
                    ctx.file.imports.push(ExtractedImport {
                        raw_module: format!("cargo:{real_pkg}"),
                        imported_names: path_opt.into_iter().collect(),
                        bindings: Vec::new(),
                        line: line_no,
                    });
                }
            }
        } else if is_pyproject {
            if (cur_section == "project" || cur_section == "tool.poetry")
                && let Some((k, v)) = line.split_once('=')
                && k.trim() == "name"
            {
                let pkg = unquote_str(v.trim());
                if !pkg.is_empty() {
                    let sym_idx = ctx.file.symbols.len();
                    let ast_hash = xxh3_64_with_seed(pkg.as_bytes(), u64::from(line_no));
                    ctx.file.symbols.push(ExtractedSymbol {
                        local_idx: sym_idx,
                        parent_local_idx: None,
                        name: pkg.clone(),
                        qualname: format!("pypi:{pkg}"),
                        signature: format!("pkg {pkg}"),
                        start_line: line_no,
                        end_line: line_no,
                        kind: SymKind::Module,
                        lang: Lang::Toml,
                        flags: sym_flags::PUBLIC,
                        ast_hash,
                        base_names: Vec::new(),
                        surface_hints: Vec::new(),
                    });
                }
            }
            if cur_section == "project"
                && let Some((k, rhs)) = line.split_once('=')
                && k.trim() == "dependencies"
            {
                let trimmed_rhs = rhs.trim();
                if trimmed_rhs.starts_with('[') {
                    extract_pep508_items(ctx, trimmed_rhs, line_no);
                    in_pyproject_deps_array = !trimmed_rhs.ends_with(']');
                }
                continue;
            }
            if in_pyproject_deps_array {
                extract_pep508_items(ctx, line, line_no);
                if line.contains(']') {
                    in_pyproject_deps_array = false;
                }
                continue;
            }
            if cur_section == "tool.poetry.dependencies"
                && let Some((k, _)) = line.split_once('=')
            {
                let pkg = unquote_str(k.trim());
                if !pkg.is_empty() && pkg != "python" {
                    ctx.file.imports.push(ExtractedImport {
                        raw_module: format!("pypi:{}", pkg.to_ascii_lowercase().replace('_', "-")),
                        imported_names: Vec::new(),
                        bindings: Vec::new(),
                        line: line_no,
                    });
                }
            }
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_sq = false;
    let mut in_dq = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_sq && !in_dq => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn is_cargo_dep_section(sec: &str) -> bool {
    matches!(
        sec,
        "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
    ) || (sec.starts_with("target.")
        && (sec.ends_with(".dependencies")
            || sec.ends_with(".dev-dependencies")
            || sec.ends_with(".build-dependencies")))
}

fn extract_toml_inline_str(rhs: &str, field: &str) -> Option<String> {
    let mut search = rhs;
    while let Some(pos) = search.find(field) {
        let before_ok = pos == 0
            || !search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && search.as_bytes()[pos - 1] != b'_';
        let after = &search[pos + field.len()..];
        let trimmed = after.trim_start();
        if before_ok && let Some(val_part) = trimmed.strip_prefix('=') {
            let v = val_part.trim_start();
            if let Some(q) = v.chars().next().filter(|&c| c == '"' || c == '\'')
                && let Some(end) = v[1..].find(q)
            {
                return Some(v[1..1 + end].to_owned());
            }
        }
        search = after;
    }
    None
}

fn extract_pep508_items(ctx: &mut ParseCtx<'_>, text: &str, line_no: u32) {
    for part in text.split(',') {
        let clean = part
            .trim()
            .trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'');
        if clean.is_empty() {
            continue;
        }
        let pkg = clean
            .split(['>', '<', '=', '~', '!', '[', ';', '@', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !pkg.is_empty() {
            ctx.file.imports.push(ExtractedImport {
                raw_module: format!("pypi:{}", pkg.to_ascii_lowercase().replace('_', "-")),
                imported_names: Vec::new(),
                bindings: Vec::new(),
                line: line_no,
            });
        }
    }
}

impl<'a> ParseCtx<'a> {
    fn push_line_sym(&mut self, name: String, kind: SymKind, line_no: u32) -> usize {
        let idx = self.file.symbols.len();
        let ast_hash = xxh3_64_with_seed(name.as_bytes(), u64::from(line_no));
        self.file.symbols.push(ExtractedSymbol {
            local_idx: idx,
            parent_local_idx: None,
            name: name.clone(),
            qualname: name.clone(),
            signature: format!("{} {name}", kind.label()),
            start_line: line_no,
            end_line: line_no,
            kind,
            lang: self.file.lang,
            flags: sym_flags::PUBLIC,
            ast_hash,
            base_names: Vec::new(),
            surface_hints: Vec::new(),
        });
        idx
    }
}

fn extract_sql_line(ctx: &mut ParseCtx<'_>, line: &str, line_no: u32) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("CREATE") {
        let mut idx = 1;
        while idx < tokens.len()
            && (tokens[idx].eq_ignore_ascii_case("OR")
                || tokens[idx].eq_ignore_ascii_case("REPLACE")
                || tokens[idx].eq_ignore_ascii_case("TEMP")
                || tokens[idx].eq_ignore_ascii_case("TEMPORARY")
                || tokens[idx].eq_ignore_ascii_case("IF")
                || tokens[idx].eq_ignore_ascii_case("NOT")
                || tokens[idx].eq_ignore_ascii_case("EXISTS"))
        {
            idx += 1;
        }
        if idx + 1 < tokens.len()
            && (tokens[idx].eq_ignore_ascii_case("TABLE")
                || tokens[idx].eq_ignore_ascii_case("VIEW"))
        {
            idx += 1;
            while idx < tokens.len()
                && (tokens[idx].eq_ignore_ascii_case("IF")
                    || tokens[idx].eq_ignore_ascii_case("NOT")
                    || tokens[idx].eq_ignore_ascii_case("EXISTS"))
            {
                idx += 1;
            }
            if let Some(raw_tbl) = tokens.get(idx) {
                let tbl = raw_tbl
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '"' || c == '`' || c == ';')
                    .to_owned();
                if !tbl.is_empty() {
                    let sym_idx = ctx.push_line_sym(tbl.clone(), SymKind::Table, line_no);
                    ctx.push_seam(
                        SeamMarkerKind::SqlTable,
                        tbl,
                        sym_idx,
                        SeamRole::Provider,
                        line_no,
                    );
                }
            }
        }
    }
}

fn extract_proto_line(ctx: &mut ParseCtx<'_>, line: &str, line_no: u32) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() >= 2 {
        match tokens[0] {
            "import" => {
                ctx.file.imports.push(ExtractedImport {
                    raw_module: unquote_str(tokens[1].trim_end_matches(';')),
                    imported_names: Vec::new(),
                    bindings: Vec::new(),
                    line: line_no,
                });
            }
            "service" => {
                let name = tokens[1].trim_end_matches('{').to_owned();
                ctx.push_line_sym(name, SymKind::Interface, line_no);
            }
            "message" => {
                let name = tokens[1].trim_end_matches('{').to_owned();
                ctx.push_line_sym(name, SymKind::Struct, line_no);
            }
            "rpc" => {
                let name = tokens[1].split('(').next().unwrap_or("").to_owned();
                if !name.is_empty() {
                    let sym_idx = ctx.push_line_sym(name.clone(), SymKind::Endpoint, line_no);
                    ctx.push_seam(
                        SeamMarkerKind::RpcMethod,
                        name,
                        sym_idx,
                        SeamRole::Provider,
                        line_no,
                    );
                }
            }
            _ => {}
        }
    }
}

fn extract_generic_code_line(ctx: &mut ParseCtx<'_>, line: &str, line_no: u32) {
    let tokens: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == ':')
        .filter(|t| !t.is_empty())
        .collect();
    for win in tokens.windows(2) {
        let kind = match win[0] {
            "class" => Some(SymKind::Class),
            "struct" => Some(SymKind::Struct),
            "enum" => Some(SymKind::Enum),
            "interface" | "protocol" => Some(SymKind::Interface),
            "trait" => Some(SymKind::Trait),
            "fn" | "fun" | "func" | "def" | "function" => Some(SymKind::Fn),
            _ => None,
        };
        if let Some(k) = kind {
            let clean = win[1].trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            if !clean.is_empty() {
                ctx.push_line_sym(clean.to_owned(), k, line_no);
            }
            break;
        }
    }
}

fn extract_quoted_arg(text: &str) -> Option<String> {
    for q in ['"', '\''] {
        if let Some(start) = text.find(q)
            && let Some(rel_end) = text[start + 1..].find(q)
        {
            return Some(text[start + 1..start + 1 + rel_end].to_owned());
        }
    }
    None
}

fn extract_sql_table_refs(sql: &str) -> Vec<String> {
    let mut tables = BTreeSet::new();
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        if (tok.eq_ignore_ascii_case("FROM")
            || tok.eq_ignore_ascii_case("JOIN")
            || tok.eq_ignore_ascii_case("INTO")
            || tok.eq_ignore_ascii_case("UPDATE"))
            && i + 1 < tokens.len()
        {
            let cand = tokens[i + 1]
                .split(['(', ',', ';'])
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '\'' || c == '`');
            if !cand.is_empty()
                && cand
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
            {
                tables.insert(cand.to_owned());
            }
        }
    }
    tables.into_iter().collect()
}
